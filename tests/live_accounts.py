"""Check live account changes through direct and TLS-passthrough HTTP/2 paths."""

import argparse
import base64
import collections
import contextlib
import select
import socketserver
import uuid
from urllib.parse import unquote, urlsplit
import http.client
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time

from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import DataReceived, ResponseReceived, StreamEnded, StreamReset


ROOT = Path(__file__).resolve().parents[1]


def tls_context(alpn):
    ctx = ssl._create_unverified_context()  # The fixtures use Caddy's local CA.
    ctx.set_alpn_protocols([alpn])
    return ctx


class Proxy:
    def __init__(self, port):
        tcp = socket.create_connection(("127.0.0.1", port), timeout=5)
        self.socket = tls_context("h2").wrap_socket(tcp, server_hostname="127.0.0.1")
        assert self.socket.selected_alpn_protocol() == "h2"
        self.h2 = H2Connection(config=H2Configuration(header_encoding="utf-8"))
        self.headers = {}
        self.data = collections.defaultdict(bytearray)
        self.ended = set()
        self.h2.initiate_connection()
        self.flush()

    def flush(self):
        self.socket.sendall(self.h2.data_to_send())

    def receive(self):
        payload = self.socket.recv(65536)
        assert payload, "Caddy closed the original HTTP/2 connection"
        for event in self.h2.receive_data(payload):
            if isinstance(event, ResponseReceived):
                self.headers[event.stream_id] = dict(event.headers)
            elif isinstance(event, DataReceived):
                self.data[event.stream_id].extend(event.data)
                self.h2.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
            elif isinstance(event, (StreamEnded, StreamReset)):
                self.ended.add(event.stream_id)
        self.flush()

    def open(self, target, credentials, accepted=True, spoof=False):
        stream = self.h2.get_next_available_stream_id()
        auth = base64.b64encode(credentials.encode()).decode()
        self.h2.send_headers(stream, [
            (":method", "CONNECT"), (":authority", target),
            ("authorization" if spoof else "proxy-authorization", "Basic " + auth),
        ])
        self.flush()
        while stream not in self.headers and stream not in self.ended:
            self.receive()
        response = self.headers.get(stream, {})
        if accepted:
            assert response.get(":status") == "200" and "padding" in response, response
        else:
            # Probe resistance can return the public fallback page instead of 407.
            assert "padding" not in response, "Disabled credentials opened a new tunnel"
            while stream not in self.ended:
                self.receive()
        return stream

    def send(self, stream, data):
        if data:
            self.h2.send_data(stream, data)
            self.flush()

    def read(self, stream, size=None):
        while not self.data[stream] or (size is not None and len(self.data[stream]) < size):
            assert stream not in self.ended, f"Existing tunnel {stream} ended"
            self.receive()
        amount = size if size is not None else len(self.data[stream])
        result = bytes(self.data[stream][:amount])
        del self.data[stream][:amount]
        return result


def https_stream(proxy, stream, port):
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = tls_context("http/1.1").wrap_bio(incoming, outgoing, server_hostname="127.0.0.1")

    def pump(operation):
        while True:
            try:
                result = operation()
            except ssl.SSLWantReadError:
                proxy.send(stream, outgoing.read())
                incoming.write(proxy.read(stream))
            else:
                proxy.send(stream, outgoing.read())
                return result

    pump(tls.do_handshake)

    def check():
        request = f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n".encode()
        pump(lambda: tls.write(request))
        response = b""
        while b"\r\n\r\n" not in response:
            response += pump(lambda: tls.read(4096))
        headers, body = response.split(b"\r\n\r\n", 1)
        assert headers.startswith(b"HTTP/1.1 200"), headers
        while len(body) < len(b"origin"):
            body += pump(lambda: tls.read(4096))
        assert body == b"origin", body

    return check


def caddy_config(auth, proxy, origin, relay, panel):
    config = (ROOT / "deploy/exit/caddy/Caddyfile").read_text()
    config = config.replace("admin off", "admin off\n default_bind 127.0.0.1\n skip_install_trust\n auto_https disable_redirects")
    config = config.replace("email {$ACME_EMAIL}", "")
    config = config.replace(":443, {$NAIVE_DOMAIN}", f"https://:{proxy}, https://127.0.0.1:{proxy}")
    start = config.index("tls {")
    end = config.index("@uot", start)
    config = config[:start] + "tls internal\n" + config[end:]
    config = config.replace("auth:8081", f"127.0.0.1:{auth}").replace("uot:1080", f"127.0.0.1:{relay}")
    config = config.replace("acl {", f"ports {origin}\n acl {{\n allow 127.0.0.1")
    start = config.index("root * /srv")
    config = config[:start] + f"""handle /subscriptions/* {{
    reverse_proxy 127.0.0.1:{panel} {{
        header_up Host 127.0.0.1:{panel}
    }}
}}
respond "blog"
}}
https://127.0.0.1:{origin} {{
    tls internal
    respond "origin"
}}
"""
    return config


class Hop(socketserver.ThreadingTCPServer):
    daemon_threads = True
    def __init__(self, to):
        self.target = ("127.0.0.1", to)
        super().__init__(("127.0.0.1", 0), Bridge)


class Bridge(socketserver.BaseRequestHandler):
    def handle(self):
        with socket.create_connection(self.server.target) as upstream:
            peers = {self.request: upstream, upstream: self.request}
            while True:
                ready, _, _ = select.select(list(peers), [], [])
                for peer in ready:
                    try:
                        data = peer.recv(65536)
                    except ConnectionResetError:
                        return
                    if not data:
                        return
                    peers[peer].sendall(data)


def credentials(directory):
    result = {}
    for row in (directory / ".state/users").read_text().splitlines():
        name, user, secret, *_ = row.split(":")
        result[name] = f"{user}:{secret}"
    return result


def exercise(directory, sh, direct, relay, parallel, chain, tail, origin, udp, auth, panel):
    def stack(*args):
        return subprocess.check_output([sh, str(directory / "ctl"), *args], cwd=directory, timeout=30)

    def call(method, path, body=None, cookie=None, operation=None):
        with contextlib.closing(http.client.HTTPConnection("127.0.0.1", panel, timeout=10)) as conn:
            headers = {"Content-Type": "application/json"}
            if cookie:
                headers["Cookie"] = cookie
            if operation:
                headers["X-Panel-Operation"] = operation
            conn.request(method, path, body, headers)
            response = conn.getresponse()
            return response.status, response.read(), response.getheader("Set-Cookie")

    status, _, cookie = call("POST", "/session", "{}")
    assert status == 204, status
    cookie = cookie.split(";", 1)[0]

    assert call("GET", "/setup")[0] == 401
    status, config, _ = call("GET", "/setup", cookie=cookie)
    assert status == 200 and json.loads(config) == {
        "exit": "notes.example.com", "relay": "192.0.2.10", "ingress": "bundled",
        "routes": [
            {"id": "relay", "hops": ["192.0.2.10:443"]},
            {"id": "parallel", "hops": [f"127.0.0.1:{parallel.server_address[1]}"]},
            {"id": "chain", "hops": [f"127.0.0.1:{chain.server_address[1]}", f"127.0.0.1:{tail.server_address[1]}"]},
        ]
    }

    subscription = "/users/temporary/subscription/"
    assert call("POST", subscription + "copy", "{}")[0] == 401
    status, message, _ = call("POST", subscription + "copy", "{}", cookie)
    assert status == 200
    url = json.loads(message)["link"]
    assert stack("user", "subscription", "temporary").decode().strip() == url
    feed = urlsplit(url).path

    def check_feed(path, username="temporary"):
        connection = http.client.HTTPSConnection("127.0.0.1", direct, context=tls_context("http/1.1"), timeout=15)
        with contextlib.closing(connection):
            connection.request("GET", path)
            response = connection.getresponse()
            assert response.status == 200
            assert response.getheader("Cache-Control") == "no-store"
            message = response.read()
        assert base64.b64decode(message, validate=True).splitlines() == stack("user", "link", username).splitlines()

    check_feed(feed)
    all_links = stack("user", "link", "temporary").splitlines()
    for route_id, expected in zip(("direct", "relay", "parallel", "chain"), all_links, strict=True):
        status, message, _ = call("POST", "/users/temporary/link/" + route_id, "{}", cookie)
        assert status == 200 and json.loads(message)["link"].encode() == expected
    routes_file = directory / "routes.conf"
    saved_routes = routes_file.read_text()
    routes_file.unlink()
    env = directory / ".env"
    settings = env.read_text()
    env.write_text(settings.replace("RELAY_ADDRESS=192.0.2.10", "RELAY_ADDRESS="))
    try:
        check_feed(feed)
        status, config, _ = call("GET", "/setup", cookie=cookie)
        assert status == 200 and json.loads(config)["relay"] == ""
        assert len(base64.b64decode(call("GET", feed)[1]).splitlines()) == 1
    finally:
        env.write_text(settings)
        routes_file.write_text(saved_routes)
    check_feed(feed)
    def save_route(action, route_id, label, hops, session=cookie):
        payload = json.dumps({"action": action, "id": route_id, "label": label, "hops": hops})
        return call("POST", "/setup/routes", payload, session)[0]

    legacy = stack("user", "link", "temporary", "relay")
    assert save_route("edit", "relay", "Two-hop", ["192.0.2.10:443"]) == 204
    assert stack("user", "link", "temporary", "relay") == legacy
    assert stack("user", "subscription", "temporary").decode().strip() == url
    check_feed(feed)
    assert save_route("edit", "relay", "Two-hop", ["192.0.2.11:8443", "192.0.2.10:443"]) == 204
    updated = stack("user", "link", "temporary", "relay").decode().strip()
    assert urlsplit(updated).hostname == "192.0.2.11"
    assert urlsplit(updated).port == 8443
    assert urlsplit(updated).fragment == urlsplit(legacy.decode().strip()).fragment
    assert (directory / "clients/temporary/share-link-2hop.txt").read_text().strip() == updated
    assert save_route("edit", "direct", "Direct", ["192.0.2.11"]) == 409
    assert save_route("edit", "relay", "Two-hop", ["192.0.2.10:443"]) == 204

    assert save_route("rename", "direct", "Home exit", [], session=None) == 401
    assert save_route("rename", "direct", "Home exit", []) == 204
    assert save_route("rename", "chain", "Chained entry", []) == 204
    assert save_route("create", "preview", "Alternate entry", ["192.0.2.45:8443"]) == 204
    assert save_route("edit", "preview", "Alternate chained", ["192.0.2.46", f"127.0.0.1:{tail.server_address[1]}"]) == 204
    assert save_route("edit", "preview", "Broken", ["192.0.2.46", "192.0.2.46"]) == 409
    assert save_route("create", "preview", "Duplicate", ["192.0.2.47"]) == 409
    assert routes_file.read_text() == saved_routes
    assert (directory / ".state/routes.conf").is_file()
    status, config, _ = call("GET", "/setup", cookie=cookie)
    assert status == 200 and json.loads(config)["labels"] == {
        "direct": "Home exit", "chain": "Chained entry", "preview": "Alternate chained"
    }
    assert stack("user", "subscription", "temporary").decode().strip() == url
    check_feed(feed)
    link = stack("user", "link", "temporary", "preview").decode().strip()
    assert urlsplit(link).hostname == "192.0.2.46" and unquote(urlsplit(link).fragment) == "Alternate chained"

    stack("user", "rename", "temporary", "renamed")
    check_feed(feed, "renamed")
    stack("user", "rename", "renamed", "temporary")

    def change(path, body):
        operation = str(uuid.uuid4())
        status, message, _ = call("POST", path, body, cookie, operation)
        assert status == 202, (status, message)
        for _ in range(150):
            status, message, _ = call("GET", "/operations/" + operation, cookie=cookie)
            if status == 200 and json.loads(message).get("done"):
                result = json.loads(message)
                assert not result.get("error"), result
                return
            time.sleep(.05)
        raise AssertionError("panel operation did not complete")

    accounts = credentials(directory)
    target = f"127.0.0.1:{origin}"
    uot_target = "sp.v2.udp-over-tcp.arpa:0"
    connections = [Proxy(port) for port in (direct, relay, parallel.server_address[1], chain.server_address[1])]
    checks = []

    def datagram(proxy, stream, message):
        proxy.send(stream, struct.pack("!H", len(message)) + message)
        size = struct.unpack("!H", proxy.read(stream, 2))[0]
        assert proxy.read(stream, size) == message

    def blog():
        with contextlib.closing(http.client.HTTPSConnection("127.0.0.1", direct,
            context=tls_context("http/1.1"), timeout=5)) as web:
            web.request("GET", "/")
            response = web.getresponse()
            assert response.status == 200 and response.read() == b"blog"

    try:
        for proxy in connections:
            proxy.open(target, accounts["default"], accepted=False, spoof=True)
            for name in ("default", "temporary"):
                check = https_stream(proxy, proxy.open(target, accounts[name]), origin)
                stream = proxy.open(uot_target, accounts[name])
                proxy.send(stream, b"\x01\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", udp))
                check()
                datagram(proxy, stream, b"before")
                checks.append((proxy, check, stream))
        blog()

        change("/users/temporary/access/disable", "{}")
        assert b"temporary:disabled" in stack("user", "details")
        assert call("GET", feed)[0] == 404
        for proxy in connections:
            proxy.open(target, accounts["temporary"], accepted=False)
            proxy.open(uot_target, accounts["temporary"], accepted=False)
            proxy.open(target, accounts["default"])
        for proxy, check, stream in checks:
            check()
            datagram(proxy, stream, b"after disabling")
        blog()

        stack("user", "enable", "temporary")
        check_feed(feed)
        status, message, _ = call("GET", "/details", cookie=cookie)
        assert status == 200 and any(row["name"] == "temporary" and row["enabled"] for row in json.loads(message)["users"])
        for proxy in connections:
            proxy.open(target, accounts["temporary"])
            proxy.open(uot_target, accounts["temporary"])

        status, message, _ = call("POST", subscription + "rotate", "{}", cookie)
        assert status == 200
        replacement = urlsplit(json.loads(message)["link"]).path
        assert replacement != feed and call("GET", feed)[0] == 404
        check_feed(replacement)
        assert call("POST", subscription + "revoke", "{}", cookie)[0] == 204
        assert call("GET", replacement)[0] == 404
        feed = urlsplit(stack("user", "subscription", "temporary").decode().strip()).path
        check_feed(feed)
        stack("user", "remove", "temporary")
        assert call("GET", feed)[0] == 404
        for proxy in connections:
            proxy.open(target, accounts["temporary"], accepted=False)
        parallel.shutdown()
        parallel.server_close()
        alternate = Proxy(chain.server_address[1])
        try:
            alternate.open(target, accounts["default"])
        finally:
            alternate.socket.close()
        auth.terminate()
        auth.wait(timeout=10)
        for proxy in connections:
            proxy.open(target, accounts["default"], accepted=False)
            proxy.open(uot_target, accounts["default"], accepted=False)
        for proxy, check, stream in checks:
            check()
            datagram(proxy, stream, b"authorizer offline")
        blog()
    finally:
        for proxy in connections:
            proxy.socket.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("caddy", type=lambda path: Path(path).resolve())
    parser.add_argument("sing_box", type=lambda path: Path(path).resolve())
    parser.add_argument("--authorizer", required=True, type=lambda path: Path(path).resolve())
    parser.add_argument("--panel", required=True, type=lambda path: Path(path).resolve())
    parser.add_argument("--shell", default="sh")
    args = parser.parse_args()

    with tempfile.TemporaryDirectory() as temp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        directory = Path(temp)
        (directory / ".env").write_text("NAIVE_DOMAIN=notes.example.com\nACME_EMAIL=admin@example.com\nRELAY_ADDRESS=192.0.2.10\n")
        # ctl resolves its own directory, so the fixture needs a scratch checkout.
        shutil.copy(ROOT / "ctl", directory)
        shutil.copytree(ROOT / "lib", directory / "lib")
        for command in (("generate",), ("user", "add", "temporary")):
            subprocess.run([args.shell, str(directory / "ctl"), *command],
                           capture_output=True, check=True, timeout=30)

        sockets = [socket.socket() for _ in range(5)]
        for listener in sockets:
            listener.bind(("127.0.0.1", 0))
        blog_port, origin_port, relay_port, auth_port, panel_port = [listener.getsockname()[1] for listener in sockets]
        for listener in sockets:
            listener.close()
        udp.bind(("127.0.0.1", 0))
        udp_port = udp.getsockname()[1]
        udp.settimeout(.1)
        done = threading.Event()

        def echo():
            while not done.is_set():
                try:
                    message, address = udp.recvfrom(65536)
                except TimeoutError:
                    continue
                udp.sendto(message, address)

        worker = threading.Thread(target=echo)
        worker.start()
        relay = json.loads((ROOT / "deploy/exit/uot/config.json").read_text())
        relay["inbounds"][0].update(listen="127.0.0.1", listen_port=relay_port)
        (directory / "uot.json").write_text(json.dumps(relay))
        hop = Hop(blog_port)
        parallel = Hop(blog_port)
        tail = Hop(blog_port)
        chain = Hop(tail.server_address[1])
        relays = [hop, parallel, tail, chain]
        route_workers = [threading.Thread(target=proxy.serve_forever) for proxy in relays]
        for route_worker in route_workers:
            route_worker.start()
        (directory / "routes.conf").write_text(
            f"parallel 127.0.0.1:{parallel.server_address[1]}\n"
            f"chain 127.0.0.1:{chain.server_address[1]} 127.0.0.1:{tail.server_address[1]}\n"
        )
        (directory / "Caddyfile").write_text(caddy_config(auth_port, blog_port, origin_port, relay_port, panel_port))
        env = {**os.environ, "XDG_DATA_HOME": str(directory / "data"),
               "XDG_CONFIG_HOME": str(directory / "config")}
        processes = []
        try:
            for command in (
                [args.authorizer, "-listen", f"127.0.0.1:{auth_port}"],
                [args.panel, "-shell", args.shell, "-port", str(panel_port)],
                [args.sing_box, "run", "-c", "uot.json"],
                [args.caddy, "run", "--config", "Caddyfile", "--adapter", "caddyfile"],
            ):
                log = directory / (Path(command[0]).stem + ".log")
                with log.open("wb") as output:
                    child = subprocess.Popen(command, cwd=directory, env=env,
                                             stdout=output, stderr=subprocess.STDOUT)
                processes.append((child, log))
            for _ in range(100):
                try:
                    with socket.create_connection(("127.0.0.1", blog_port), timeout=.1):
                        break
                except OSError:
                    if any(child.poll() is not None for child, _ in processes):
                        raise RuntimeError("Caddy or sing-box stopped during startup")
                    time.sleep(.1)
            else:
                raise RuntimeError("Caddy did not open the test listener")
            exercise(directory, args.shell, blog_port, hop.server_address[1], parallel, chain, tail, origin_port, udp_port, processes[0][0], panel_port)
            assert all(child.poll() is None for child, _ in processes[1:])
        except Exception:
            for _, log in processes:
                print(log.read_text(errors="replace")[-12000:])
            raise
        finally:
            for child, _ in processes:
                child.terminate()
            for child, _ in processes:
                child.wait(timeout=10)
            done.set()
            worker.join()
            for proxy in relays:
                proxy.shutdown()
                proxy.server_close()
            for route_worker in route_workers:
                route_worker.join()
    print("PASS: direct, parallel and chained HTTPS/UoT, live panel disable, CLI enable/revoke, subscriptions, blog, and authorizer outage")


if __name__ == "__main__":
    main()
