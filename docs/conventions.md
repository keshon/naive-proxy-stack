# Development

`compose.yaml` owns service wiring. `Dockerfile` owns the Caddy and forwardproxy
pins. `caddy/Caddyfile` owns TLS, authentication, destination ACLs and public site
handling. `lib/users.sh` owns user storage, migration, exports and mutation
rollback. `stack.sh` owns setup and commands; it parses `.env` as data and never
sources it. Keep new settings in its allowlist and document them in `running.md`.

## Public examples

This repository is public. Use reserved example domains (`example.com`) and
documentation IP addresses (`192.0.2.0/24`) in guides and sample configurations.
Do not include real deployment domains, server IP addresses, SSH key names,
workstation paths or deployment records. Keep those in private operator notes
outside this repository.

## Checks

```sh
for script in stack.sh lib/users.sh tests/run.sh; do sh -n "$script"; done
sh tests/run.sh
```

The shell tests use isolated temporary directories and a Docker command stub.
They check credential persistence, legacy migration, per-user exports, list/link
commands, revocation, validation failure rollback, input rejection, command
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
