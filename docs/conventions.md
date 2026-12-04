# Development

`compose.yaml` wires the exit services and `Dockerfile` builds the Caddy and
authorizer images. `deploy/exit/` holds the Caddyfile, UDP-over-TCP configuration
and starter site. `relay/` is the standalone entry relay deployment.

`apps/cmd/panel/` contains the Go panel and its embedded assets. It calls `ctl` for
account operations. `apps/cmd/authorizer/` checks new tunnels against the registry.
`lib/users.sh` owns user storage, migration, exports and mutation
rollback. `ctl` owns setup and commands; it parses `.env` as data and never
sources it. Keep new settings in its allowlist and document them in `running.md`.

## Public examples

This repository is public. Use reserved example domains (`example.com`) and
documentation IP addresses (`192.0.2.0/24`) in guides and sample configurations.
Do not include real deployment domains, server IP addresses, SSH key names,
workstation paths or deployment records. Keep those in private operator notes
outside this repository.

## Checks

```sh
for script in ctl lib/users.sh tests/run.sh; do sh -n "$script"; done
sh tests/run.sh
go -C apps test ./...
go -C apps vet ./...
```

The shell tests use isolated temporary directories and a Docker command stub.
They check credential persistence, legacy migration, per-user exports, list/link
commands, revocation, registry publication rollback, input rejection, command
selection and mode-switch handling. They do not establish that Docker, ACME,
Traefik or an authenticated public tunnel works.

On a Docker host:

```sh
NAIVE_DOMAIN=notes.example.com ACME_EMAIL=you@example.com sh ctl generate
sh ctl validate
```

Validation builds the pinned plugin and authorizer images and validates the real Caddy config.
It creates the configured network if needed in bundled mode but starts no service
listeners. CI runs the shell and Go tests, renders both Compose profiles, builds
the images, validates Caddy and checks private bind mounts. The live-account
regression uses built Caddy and sing-box binaries, a loopback TCP passthrough
relay, and a disposable registry:

```sh
python3 -m pip install h2==4.4.1
go -C apps build -o /tmp/naive-authorizer ./cmd/authorizer
go -C apps build -o /tmp/naive-panel ./cmd/panel
python3 tests/live_accounts.py /path/to/caddy /path/to/sing-box \
  --authorizer /tmp/naive-authorizer --panel /tmp/naive-panel
```
Public certificate issuance and ISP connectivity
require the separate deployment/client checks in the operating guides.

Add `--route-policy-proof` to run the live route authorization tests.
The fixture binds separate exit listeners to loopback and sets a fixed
`X-Naive-Ingress` value on each listener's private authorization request.
It updates an account through `ctl` and the panel API, then checks the
subscription feed, exports, existing HTTP/2 sessions, and fresh connections.
The same atomic user registry update controls all of them. The loopback
fixture models ingress isolation.

To exercise the authenticated transport as well, build the relay and append
`--route-relay /tmp/naive-route-relay` to the route authorization test command. The fixture
requires OpenSSL to issue disposable server and client certificates.

```sh
go -C apps build -o /tmp/naive-route-relay ./cmd/route-relay
```

The two chained paths then carry the original client TLS session inside
mutual TLS. The fixture checks that the receiver rejects a connection with
no certificate and one with a valid certificate assigned to another route.

Run the shared-gateway enrollment test with the same Caddy, sing-box,
authorizer, panel, and relay binaries:

```sh
python3 tests/relay_enrollment.py --caddy /path/to/caddy --sing-box /path/to/sing-box \
  --authorizer /tmp/naive-authorizer --panel /tmp/naive-panel \
  --relay /tmp/naive-route-relay --openssl "$(command -v openssl)"
```

The fixture enrolls a second entry and renews the first entry's certificate
while HTTPS and UoT streams remain open. It checks pending route denial,
publication through the panel, token replay, and a key presented for a
different route during connection and renewal. It also checks gateway
certificate reload, overlapping CA bundles, and new handshakes after the
old CA is removed while the original streams remain open.

Keep the forwardproxy reference pinned to a reviewed commit on its `naive`
branch. A stock Caddy image or the original forwardproxy module is not a substitute
for the padding-enabled fork. After dependency changes, repeat image build and
Caddy validation before deployment. Image tags are version pinned, not digest
pinned; base-image bytes can change when publishers rebuild tags.
