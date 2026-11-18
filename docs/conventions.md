# Development

`compose.yaml` owns service wiring. `Dockerfile` owns the Caddy and forwardproxy
pins. `caddy/Caddyfile` owns TLS, authentication, destination ACLs and public site
handling. `stack.sh` owns setup and commands; it parses `.env` as data and never
sources it. Keep new settings in its allowlist and document them in `running.md`.

## Checks

```sh
sh -n stack.sh tests/run.sh
sh tests/run.sh
```

The shell tests use isolated temporary directories and a Docker command stub.
They check credential persistence, client generation, input rejection, command
selection and mode-switch handling. They do not establish that Docker, ACME,
Traefik or an authenticated public tunnel works.

On a Docker host:

```sh
NAIVE_DOMAIN=notes.example.com ACME_EMAIL=you@example.com sh stack.sh generate
sh stack.sh validate
```

Validation builds the pinned plugin image and validates the real Caddy config.
It creates the configured network if needed in bundled mode but starts no service
listeners. CI runs the shell tests, renders both Compose profiles, builds the
image, validates Caddy, and checks read/write access to the private bind mounts.
Public certificate issuance and ISP connectivity
require the separate deployment/client checks in the operating guides.

Keep the forwardproxy reference pinned to a reviewed commit on its `naive`
branch. A stock Caddy image or the original forwardproxy module is not a substitute
for the padding-enabled fork. After dependency changes, repeat image build and
Caddy validation before deployment. Image tags are version pinned, not digest
pinned; base-image bytes can change when publishers rebuild tags.
