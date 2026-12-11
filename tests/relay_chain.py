"""Exercise the four exit-lab transports through zero, one and two fixed relays."""

import base64
import contextlib
import http.client
import json
import os
import secrets
import socket
import ssl
import struct
import subprocess
import tempfile
import time
import uuid
from pathlib import Path
from urllib.parse import urlsplit

from live_accounts import Proxy, ROOT


PORTS = {"naive": 18446, "trojan": 18443, "anytls": 18444, "hysteria2": 18445}
PATHS = ("direct", "one-relay", "two-relays")
ORIGIN = "198.18.35.10"
ORIGIN_PORT = 8443
ECHO_PORT = 5353
SING_BOX = "ghcr.io/sagernet/sing-box:v1.14.5"


def relay(directory, name, networks, upstream):
    config = directory / f"{name}.conf"
    servers = []
    for protocol, port in PORTS.items():
        host = upstream[protocol]
        udp = protocol == "hysteria2"
        listen = f"{port} udp reuseport" if udp else str(port)
        servers.append(f"server {{ listen {listen}; proxy_pass {host}:{port}; }}")
    config.write_text("events {}\nstream {\n" + "\n".join(servers) + "\n}\n")
    return {
        "image": "nginx:stable-alpine",
        "entrypoint": ["nginx", "-g", "daemon off;"],
        "volumes": [f"{config}:/etc/nginx/nginx.conf:ro"],
        "ports": [f"127.0.0.1::{port}/{'udp' if protocol == 'hysteria2' else 'tcp'}"
                  for protocol, port in PORTS.items()],
        "depends_on": sorted(set(upstream.values())),
        "networks": networks,
    }


def overlay(directory, state, owner):
    # A has no route to the exit network, and B has no route to the origins.
    final = {protocol: "naive" if protocol == "naive" else "exit" for protocol in PORTS}
    origin_config = directory / "origin.Caddyfile"
    origin_config.write_text(
        "{\n admin off\n auto_https disable_redirects\n}\n"
        "https://:8443 {\n tls /tls/cert.pem /tls/key.pem\n respond origin\n}\n"
    )
    udp_ip = "198.18.35.11"
    services = {
        "naive": {"networks": ["direct-entry", "relay-uplink"]},
        "panel": {"user": owner},
        "policy": {"user": owner},
        "exit": {
            "user": owner,
            "networks": ["direct-entry", "relay-uplink"],
        },
        "relay-a": relay(directory, "relay-a", ["two-relay-entry", "transit"],
                         dict.fromkeys(PORTS, "relay-b")),
        "relay-b": relay(directory, "relay-b", ["one-relay-entry", "transit", "relay-uplink"], final),
        "origin": {
            "image": "caddy:2.11.9-alpine",
            "volumes": [f"{origin_config}:/etc/caddy/Caddyfile:ro",
                        f"{state}/cert.pem:/tls/cert.pem:ro", f"{state}/key.pem:/tls/key.pem:ro"],
            "networks": {"egress": {"ipv4_address": ORIGIN}},
        },
        "udp-echo": {
            "image": "python:3.13-alpine",
            "command": ["python", "-u", "-c",
                        "import socket\n"
                        "with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:\n"
                        f"    sock.bind(('0.0.0.0', {ECHO_PORT}))\n"
                        "    while True:\n"
                        "        data, address = sock.recvfrom(1024)\n"
                        "        sock.sendto(data, address)\n"],
            "networks": {"egress": {"ipv4_address": udp_ip}},
        },
    }
    return {
        "services": services,
        "networks": {
            "direct-entry": {},
            "one-relay-entry": {},
            "two-relay-entry": {},
            "transit": {"internal": True},
            "relay-uplink": {"internal": True},
            "egress": {"ipam": {"config": [{"subnet": "198.18.35.0/24"}]}},
        },
    }, udp_ip


def command(*args, timeout=300, **kwargs):
    try:
        return subprocess.run(args, check=True, text=True, timeout=timeout, **kwargs)
    except subprocess.CalledProcessError as error:
        if error.stderr:
            error.add_note(error.stderr.strip())
        raise


def wait_for(description, check, timeout=30):
    deadline = time.monotonic() + timeout
    while True:
        try:
            return check()
        except (AssertionError, OSError, subprocess.CalledProcessError) as error:
            if time.monotonic() >= deadline:
                raise AssertionError(f"{description}: {error}") from error
            time.sleep(.25)


def client_config(directory, endpoints, users):
    config = {"inbounds": [], "outbounds": [], "route": {"rules": []}}
    socks = {}
    with contextlib.ExitStack() as reservations:
        for path, ports in endpoints.items():
            for name, (_, password) in users.items():
                for protocol in ("trojan", "anytls", "hysteria2"):
                    reservation = reservations.enter_context(socket.socket())
                    reservation.bind(("127.0.0.1", 0))
                    port = reservation.getsockname()[1]
                    socks[path, name, protocol] = port
                    tag = f"{path}-{name}-{protocol}"
                    tls = {"enabled": True, "server_name": "lab.example.com",
                           "certificate_path": "/state/cert.pem"}
                    if protocol == "trojan":
                        tls["alpn"] = ["http/1.1"]
                    config["inbounds"].append({
                        "type": "mixed", "tag": tag, "listen": "127.0.0.1", "listen_port": port,
                    })
                    config["outbounds"].append({
                        "type": protocol, "tag": tag, "server": "127.0.0.1",
                        "server_port": ports[protocol], "password": password, "tls": tls,
                    })
                    config["route"]["rules"].append(
                        {"inbound": [tag], "action": "route", "outbound": tag}
                    )
        (directory / "client.json").write_text(json.dumps(config))
    return socks


def naive_udp(proxy_port, credentials, ca, destination, accepted):
    proxy = Proxy(proxy_port, ca=ca)
    with contextlib.closing(proxy.socket):
        stream = proxy.open("sp.v2.udp-over-tcp.arpa:0", credentials, accepted=accepted)
        if accepted:
            target = b"\x01\x01" + socket.inet_aton(destination) + struct.pack("!H", ECHO_PORT)
            payload = secrets.token_bytes(16)
            proxy.send(stream, target)
            proxy.send(stream, struct.pack("!H", len(payload)) + payload)
            size = struct.unpack("!H", proxy.read(stream, 2))[0]
            assert proxy.read(stream, size) == payload, "unexpected UDP echo"


def socks_udp(port, destination):
    target = b"\x00\x00\x00\x01" + socket.inet_aton(destination) + struct.pack("!H", ECHO_PORT)
    payload = secrets.token_bytes(16)
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=2) as control:
            with control.makefile("rb") as reply, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                control.sendall(b"\x05\x01\x00")
                if reply.read(2) != b"\x05\x00":
                    return False
                control.sendall(b"\x05\x03\x00\x01" + bytes(6))
                if reply.read(4) != b"\x05\x00\x00\x01":
                    return False
                address = socket.inet_ntoa(reply.read(4))
                (udp_port,) = struct.unpack("!H", reply.read(2))
                udp.settimeout(2)
                udp.sendto(target + payload, ("127.0.0.1" if address == "0.0.0.0" else address, udp_port))
                return udp.recv(1024) == target + payload
    except (OSError, struct.error):
        return False


def check_subscription(port, ca, url):
    with contextlib.closing(http.client.HTTPSConnection(
        "127.0.0.1", port, context=ssl.create_default_context(cafile=str(ca)), timeout=5
    )) as connection:
        connection.request("GET", urlsplit(url).path, headers={"Host": "lab.example.com:18446"})
        response = connection.getresponse()
        assert response.status == 200, response.status
        profiles = base64.b64decode(response.read()).decode().splitlines()
    assert [urlsplit(profile).scheme for profile in profiles] == [
        "naive+https", "trojan", "anytls", "hysteria2",
    ]


def exercise(compose, directory, state, udp_ip, project):
    services = {"direct": None, "one-relay": "relay-b", "two-relays": "relay-a"}
    endpoints = {}
    for path, service in services.items():
        ports = {}
        for protocol, port in PORTS.items():
            direct = "naive" if protocol == "naive" else "exit"
            transport = "udp" if protocol == "hysteria2" else "tcp"
            result = command(*compose, "port", "--protocol", transport, service or direct,
                             str(port), capture_output=True)
            ports[protocol] = int(result.stdout.strip().rsplit(":", 1)[1])
        endpoints[path] = ports
    users = {row[0]: row[1:3] for row in
             (line.split(":") for line in (state / ".state/users").read_text().splitlines())}
    ca = state / "cert.pem"
    socks = client_config(directory, endpoints, users)
    client = project + "-client"
    command("docker", "run", "-d", "--name", client, "--network", "host",
            "-v", f"{directory}:/fixture:ro", "-v", f"{state}:/state:ro",
            SING_BOX, "run", "-c", "/fixture/client.json")
    try:
        url = command(*compose, "exec", "-T", "panel", "sh", "ctl", "user", "subscription", "lab",
                      capture_output=True).stdout.strip()
        wait_for("subscription", lambda: check_subscription(endpoints["direct"]["naive"], ca, url))

        def verify(path, protocol, name, allowed):
            login, password = users[name]
            args = ["curl", "-fsS", "--max-time", "3", "--noproxy", "", "--cacert", str(ca),
                    "--connect-to", f"lab.example.com:{ORIGIN_PORT}:{ORIGIN}:{ORIGIN_PORT}"]
            if protocol == "naive":
                port = endpoints[path][protocol]
                args += ["--proxy-http2", "--proxy", f"https://127.0.0.1:{port}",
                         "--proxy-cacert", str(ca), "--proxy-user", f"{login}:{password}"]
            else:
                port = socks[path, name, protocol]
                args += ["--socks5-hostname", f"127.0.0.1:{port}"]
            result = subprocess.run(args + [f"https://lab.example.com:{ORIGIN_PORT}/"],
                                    text=True, capture_output=True, timeout=5)
            assert (result.returncode == 0 and result.stdout == "origin") == allowed, result.stderr
            if protocol == "naive":
                naive_udp(port, f"{login}:{password}", ca, udp_ip, allowed)
            else:
                assert socks_udp(port, udp_ip) == allowed, "unexpected UDP result"

        def verify_all(allowed):
            for path in PATHS:
                for protocol in PORTS:
                    for name in users:
                        permit = allowed or name == "control"
                        wait_for(f"{path}/{protocol}/{name} allowed={permit}",
                                 lambda: verify(path, protocol, name, permit))
                    print(f"{path}/{protocol}: both accounts checked (lab allowed={allowed})", flush=True)

        verify_all(True)
        command(*compose, "exec", "-T", "panel", "sh", "ctl", "user", "disable", "lab")
        verify_all(False)
    except BaseException:
        subprocess.run(["docker", "logs", "--tail", "100", client], timeout=15)
        raise
    finally:
        command("docker", "rm", "-f", client)


def main():
    project = "relay-chain-" + uuid.uuid4().hex[:8]
    with tempfile.TemporaryDirectory(prefix=project) as tmp:
        directory = Path(tmp)
        state = directory / "state"
        command("go", "-C", str(ROOT / "apps"), "run", "./cmd/exit-lab", str(state))
        overlay_file = directory / "compose.json"
        config, udp_ip = overlay(directory, state, f"{os.getuid()}:{os.getgid()}")
        overlay_file.write_text(json.dumps(config))
        compose = ["docker", "compose", "-p", project, "-f",
                   str(ROOT / "deploy/exit-lab/compose.yaml"), "-f", str(overlay_file)]
        try:
            os.environ["EXIT_LAB_STATE"] = str(state)
            command(*compose, "config", "--quiet")
            command(*compose, "build", timeout=600)
            command(*compose, "up", "-d", "--no-build")
            exercise(compose, directory, state, udp_ip, project)
        except BaseException:
            subprocess.run([*compose, "logs", "--tail", "100"], timeout=30)
            raise
        finally:
            command(*compose, "down", "-v", "--remove-orphans")


if __name__ == "__main__":
    main()
