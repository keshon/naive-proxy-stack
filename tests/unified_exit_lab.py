import base64
import json
import os
import subprocess as sp
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

root = Path(sys.argv[1])
os.chdir(root)
lab = root / "deploy/exit-lab"
state = lab / "state"
compose = ["docker", "compose", "-f", str(lab / "compose.yaml")]
image = "ghcr.io/sagernet/sing-box:v1.14.5"
def checked(*argv):
    return sp.check_output(argv, stderr=sp.PIPE, text=True, timeout=100).strip()
if not state.exists():
    checked("docker", "run", "--rm", "--network", "none", "-v", f"{lab}:/setup",
            "naive-exit-lab-policy", "/setup/state")
checked(*compose, "run", "--rm", "--no-deps", "exit", "check", "-c", "/lab/config.json")
checked(*compose, "up", "-d", "--no-build")
checked(*compose, "exec", "-T", "panel", "sh", "ctl", "user", "enable", "lab")
users = {row[0]: row[1:3] for row in (line.split(":") for line in (state/".state/users").read_text().splitlines())}
cert = state / "cert.pem"
inbounds, outbounds, rules = [], [], []
ports = {}
for offset, (name, (_, secret)) in enumerate(users.items()):
    for index, proto in enumerate(("trojan","anytls","hysteria2")):
        tag = f"{name}-{proto}"
        ports[name, proto] = 18500 + offset*3 + index
        inbounds.append(dict(type="mixed", tag=tag, listen="127.0.0.1", listen_port=ports[name,proto]))
        tls = dict(enabled=True, server_name="lab.example.com", certificate_path="/fixture/cert.pem")
        if proto == "trojan":
            tls["alpn"] = ["http/1.1"]
        outbounds.append(dict(type=proto, tag=tag, server="127.0.0.1", server_port=18443+index,
                              password=secret, tls=tls))
        rules.append(dict(inbound=[tag],action="route",outbound=tag))
(state/"client.json").write_text(json.dumps(dict(inbounds=inbounds,outbounds=outbounds,route=dict(rules=rules))))
client = "naive-unified-lab-client"
checked("docker","run","-d","--name",client,"--network","host","-v",f"{state}:/fixture:ro",image,"run","-c","/fixture/client.json")
try:
    def probe(name, proto):
        args = ["curl", "-fsS", "--max-time", "5", "--noproxy", "", "-o", "/dev/null"]
        if proto == "naive":
            login, password = users[name]
            args += ["--proxy-http2", "--proxy", "https://lab.example.com:18446", "--resolve", "lab.example.com:18446:127.0.0.1",
                     "--proxy-cacert", str(cert), "--proxy-user", f"{login}:{password}"]
        else:
            args += ["--socks5-hostname", f"127.0.0.1:{ports[name,proto]}"]
        return sp.run(args + ["https://example.com/"], stdout=sp.DEVNULL,stderr=sp.DEVNULL).returncode == 0
    protos = ("naive","trojan","anytls","hysteria2")
    url = checked(*compose,"exec","-T","panel","sh","ctl","user","subscription","lab")
    # Use the same public subscription handler as production.
    response = checked("curl","-fsS","--cacert",str(cert),"--resolve","lab.example.com:18446:127.0.0.1",url)
    lines = base64.b64decode(response).decode().splitlines()
    assert [urlsplit(line).scheme for line in lines] == ["naive+https","trojan","anytls","hysteria2"]
    for proto in protos:
        assert probe("lab",proto) and probe("control",proto), f"{proto}: baseline failed"
        print(f"{proto}: both accounts work before revoke",flush=True)
    ids = checked(*compose,"ps","-q")
    checked(*compose,"exec","-T","panel","sh","ctl","user","disable","lab")
    time.sleep(4)
    for proto in protos:
        assert not probe("lab",proto), f"{proto}: revoked credentials still work"
        assert probe("control",proto), f"{proto}: control account blocked"
        print(f"{proto}: revoked account blocked; control account still works",flush=True)
    assert ids == checked(*compose,"ps","-q"), "server containers changed"
    print("Combined subscription and revocation without container replacement passed",flush=True)
finally:
    sp.run([*compose, "exec", "-T", "panel", "sh", "ctl", "user", "enable", "lab"], stdout=sp.DEVNULL)
    sp.run(["docker","rm","-f",client],stdout=sp.DEVNULL)
