# Exit transport lab

This independent Compose project tests Trojan, AnyTLS and Hysteria 2 on
one direct exit. It binds to host loopback only. Its account and short-lived
TLS identity are disposable and separate from the production registry.
The lab has no access to the production state or Docker socket.

From the repository root, with Go and Docker Compose installed:

```sh
go -C apps run ./cmd/exit-lab ../deploy/exit-lab/state
docker compose -f deploy/exit-lab/compose.yaml run --rm --no-deps exit check -c /lab/config.json
docker compose -f deploy/exit-lab/compose.yaml up -d
```

Open `deploy/exit-lab/state/profiles.txt` privately. Configure the test client
to trust only the generated certificate for the lab connection. The profiles
use the host's loopback address, so run the test client on the same host as
Docker. Keep certificate verification enabled. The certificate lasts seven
days.

Trojan listens on TCP 18443 and sends ordinary HTTP/1.1 requests to the
static sample site. AnyTLS listens on TCP 18444. Hysteria 2 listens on
UDP 18445 and serves the same static site for its HTTP/3 fallback.

Stop the lab with:

```sh
docker compose -f deploy/exit-lab/compose.yaml down
```

The lab deliberately uses sing-box's static users. It does not publish
these profiles to a production subscription or import real credentials.
Production integration requires node enrollment, a local applied policy
version and a way to enforce revocation on newly opened streams. Test TCP
and UDP on each protocol with a disposable client before evaluating that
integration.
