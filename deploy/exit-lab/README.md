# Unified exit lab

This Compose project runs NaïveProxy, Trojan, AnyTLS and Hysteria 2 on one
direct exit. It binds only to host loopback. NaïveProxy uses the same Caddy
CONNECT handler, authorizer, UoT service, panel and `ctl` as the main stack.

From the repository root:

```sh
go -C apps run ./cmd/exit-lab ../deploy/exit-lab/state
docker compose -f deploy/exit-lab/compose.yaml run --rm --no-deps exit check -c /lab/config.json
docker compose -f deploy/exit-lab/compose.yaml up -d --build
```

Map `lab.example.com` to `127.0.0.1` on the test machine. Use the generated
`state/cert.pem` as the lab trust anchor and leave certificate validation
enabled. Open `https://lab.example.com:18446/panel/` locally. Get an account's
single feed from the panel or generate it with:

```sh
docker compose -f deploy/exit-lab/compose.yaml exec -T panel sh ctl user subscription lab
```

The accounts `lab` and `control` both have four direct profiles. The
authorizer reads the same registry as the policy watcher. For sing-box,
the watcher translates that registry into per-account routing rule sets.
Once the rule set reloads, a disabled account's new traffic is rejected.
Existing sing-box credentials are fixed at lab initialization. Account
creation and password replacement for sing-box need a separate lifecycle
design before production.

After building the images, run the TCP revocation check on a Linux Docker host:

```sh
python3 tests/unified_exit_lab.py "$PWD"
```

To exercise live revocation manually, open all four profiles for both accounts,
disable only `lab` using the panel or `sh ctl user disable lab` in the
panel container, and check new flows for both accounts. NaïveProxy listens
on TCP 18446, Trojan on TCP 18443, AnyTLS on TCP 18444 and Hysteria 2 on UDP
18445. The lab does not participate in the production relay chain.

Stop it with `docker compose -f deploy/exit-lab/compose.yaml down`.
