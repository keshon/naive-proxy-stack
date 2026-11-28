# Running and recovery

## Requirements

- Linux VPS, POSIX shell and standard utilities (`od`, `tr`, `sed`, `grep`,
  `mktemp`). `curl` is needed for the public website check.
- Docker Engine and Compose v2 supporting `up --wait --wait-timeout`.
  Follow the [Docker Engine installation guide](https://docs.docker.com/engine/install/).
  The helper does not install Docker or alter your firewall.
- A public DNS hostname you control, resolving directly to the VPS. Use a DNS-only
  record, without an HTTP CDN proxy. If you publish AAAA, IPv6 must also reach it.
- Public inbound TCP 80 and 443. Outbound DNS, HTTPS and destination traffic must
  work. Builds need access to Docker registries and Go module sources.
- In bundled mode, no other process may own TCP 80 or 443. If Traefik already
  runs on the server, use external mode instead.

Run all commands from this project directory, with a user that can access Docker.
Access to the Docker socket is privileged even when mounted read-only; the
bundled Traefik uses it for discovery, following the reference project's model.

## Initial setup

```sh
sh stack.sh setup
```

For unattended setup, set the two required values before the first run:

```sh
NAIVE_DOMAIN=notes.example.com ACME_EMAIL=you@example.com sh stack.sh setup
```

Or copy `.env.example` to `.env`, edit it, then run `sh stack.sh up`.
An existing `.env` takes precedence over inherited settings. Values are literal
unquoted strings: do not use shell expressions, inline comments or `export`.
Unknown setting names are rejected. Credentials are generated independently of
`.env` and kept under `.state/`.

Setup builds and validates before starting containers. A failed setup leaves its
configuration and credentials in place for correction and retry. If startup
partially succeeds, inspect `sh stack.sh logs`, correct the issue and rerun `up`,
or use `down` to stop this project's containers.

## Settings

| Setting | Purpose |
| --- | --- |
| `RELAY_ADDRESS` | Optional entry VPS IPv4 address for two-hop links |
| `NAIVE_DOMAIN` | Required lowercase public hostname; also used for the site and client connection |
| `ACME_EMAIL` | Required certificate contact email |
| `TRAEFIK_MODE` | `bundled` starts the included Traefik; `external` starts only Caddy |
| `PROXY_NETWORK` | Shared external Docker network, default `proxy` |
| `HTTP_ENTRYPOINT` | Traefik HTTP entrypoint name, default `http` |
| `HTTPS_ENTRYPOINT` | Traefik TLS entrypoint name, default `https` |
| `TRAEFIK_IMAGE` | Bundled Traefik image; version default lives in Compose and the helper |
| `TZ` | Container timezone, default `Europe/Moscow` in the helper |

Bundled mode requires the default entrypoint names. Image and plugin build pins
live in `Dockerfile`. This stack supports one hostname and multiple named users.

## Existing Traefik

Use these settings with your usual `traefik-compose-generator` deployment:

```dotenv
TRAEFIK_MODE=external
PROXY_NETWORK=proxy
HTTP_ENTRYPOINT=http
HTTPS_ENTRYPOINT=https
```

The existing Traefik must have Docker discovery enabled, be attached to that
network, accept HTTP on public 80 and TLS on public 443, and discover this
project's labeled Caddy container. Account for any provider label constraints.
No Caddy ports are published directly to the host. Existing Traefik owns its
own certificates; Caddy owns the certificate for the NaïveProxy hostname.

Do not create another router with the same hostname. Avoid global HTTP redirects
that take priority over the ACME HTTP-01 challenge route, and avoid a catch-all
TCP router that captures this hostname. The reference's `XRAY_MODE=true` puts
Traefik behind Xray on a private port; that topology is not supported by this
stack's external-mode recipe. Use a Traefik instance directly reachable on
public 443 for the passthrough route.

When switching modes, run `sh stack.sh down` first, edit `.env`, arrange the
external Traefik if needed, and run `up`. The helper refuses to switch a recorded
running deployment's mode without stopping it first. `down` targets only the
`naive-proxy-stack` Compose project, never an independently deployed Traefik.

## Commands

| Command | Effect |
| --- | --- |
| `sh stack.sh setup` | Configure a fresh deployment, build, validate and start |
| `sh stack.sh generate` | Configure and generate private client files without Docker |
| `sh stack.sh validate` | Generate client files, ensure network, build image and validate Caddy without starting services |
| `sh stack.sh up` | Build, validate and start configured services |
| `sh stack.sh status` | Show this project's containers |
| `sh stack.sh logs` | Show the last 100 lines of container logs |
| `sh stack.sh client` | Regenerate all users' client files using saved credentials |
| `sh stack.sh user add NAME` | Create credentials and client files for one user |
| `sh stack.sh user rename NAME NEW_NAME` | Rename an account and keep its credentials |
| `sh stack.sh user disable NAME` | Suspend proxy access and remove the account's exports |
| `sh stack.sh user enable NAME` | Restore proxy access and exports using the same credentials |
| `sh stack.sh user details` | List account status and known creation dates without credentials |
| `sh stack.sh user remove NAME` | Revoke a user and remove their generated client files |
| `sh stack.sh user link NAME` | Print that user's private connection link |
| `sh stack.sh user list` / `sh stack.sh users` | List names without passwords |
| `sh stack.sh check` | Request the public website with normal certificate verification |
| `sh stack.sh down` | Remove this project's containers; keep external network and persistent files |

Do not use shell tracing (`sh -x`) when handling credentials. The helper does not
print client contents, but the exported files contain the proxy password. Its
`.state/lock` directory prevents overlapping credential generation and deployment.
If a process was killed, verify it has stopped before removing that empty lock
directory with `rmdir .state/lock`.

## Users

Fresh installations create a `default` account. Existing installations migrate
the old `.state/credentials` file to `.state/users` on the first generation or
user command, keeping the login and password as `default`. The obsolete file is
removed after the registry is validated. Existing imported profiles keep working.

```sh
sh stack.sh user add mom
sh stack.sh user add dad
sh stack.sh user list
# The shorter alias:
sh stack.sh users
sh stack.sh user link mom
sh stack.sh user remove dad
```

Names are local labels of 1-32 lowercase letters, digits, underscores or hyphens,
starting with a letter. Each receives an independent random login and password.
The same person's profile can be used on several devices. Duplicate names,
unknown users and removal of the last remaining user are rejected.

Exports live at `clients/NAME/naive.json` and `clients/NAME/share-link.txt`.
With `RELAY_ADDRESS` configured, `sh stack.sh client` also creates
`clients/NAME/share-link-2hop.txt` for every existing user. This command
uses saved credentials and requires no proxy restart. See the
[two-hop client setup](clients.md#optional-two-hop-profile).
The original `clients/naive.json` and `clients/share-link.txt` remain aliases for
`default` while that account exists. Removing `default` removes those exports.
Listing users shows names only; `user link NAME` deliberately prints a secret.

For a running deployment, adding, revoking, enabling or disabling a user validates the new Caddy config and recreates
only Caddy. This briefly interrupts all users' tunnels; clients may reconnect.
Recreation also disconnects sessions authenticated with revoked credentials.
Traefik is left running. A validation or startup failure restores the previous
registry and exports and attempts to restart Caddy with the previous credentials.
If recovery cannot start Caddy, the command reports that `up` is needed.

Before initial deployment, or while Caddy is stopped, changes are saved for the
next `up`. User commands do not build images or start a stopped deployment.
If a deployment is recorded but Docker is unavailable, mutations fail before
changing users. Listing and exporting links do not need Docker.

## Certificates and public content

Caddy requests and renews its own certificate using HTTP-01 through Traefik's
HTTP router. TLS-ALPN challenges are disabled so they do not depend on Traefik's
handling of the ACME ALPN. TCP 80 must remain reachable for renewals. Certificate
storage is `data/caddy/`; do not delete it during routine updates. Caddy's
automatic HTTPS redirect handles normal HTTP requests.

The `site/` directory is the public document root. Only put publishable files in
it. The starter page is a small placeholder; replace it with your own content.
Static content changes do not require an image rebuild.

## Verification and troubleshooting

Run `sh stack.sh check` after certificate issuance. A trusted public HTTPS
response checks DNS, reachability, the TLS route and the website, but does not
check authentication, proxy forwarding or your Russian ISP's filtering.
Complete the [authenticated client test](clients.md#verification) separately.

- **Port already allocated:** inspect the existing listener or Docker port
  mappings. If it is your Traefik, use external mode rather than stopping it.
- **Certificate issuance fails:** inspect Caddy logs; check A/AAAA records,
  public TCP 80, CAA records and competing HTTP routers. Fix the cause and retry.
  Avoid repeatedly deleting certificate data or restarting into issuance limits.
- **Website works, tunnel fails:** verify the client actually supports NaïveProxy,
  imports the right credentials and uses HTTPS/HTTP2. Check another network to
  distinguish server configuration from ISP filtering.
- **External mode gives 404 or the wrong certificate:** verify the Docker network,
  provider constraints, entrypoint names and conflicting routers. TLS must pass
  through to Caddy for this hostname.
- **Validation fails after an interrupted first run:** restore matching secrets
  if available. The helper refuses malformed credentials rather than replacing
  them silently.

## Updates, backups and recovery

Back up `.env`, `.state/users`, `data/caddy/`, `site/` and any local config
changes to private storage. Stop the stack for a consistent file backup; start
again with `up`. `clients/` and `.state/auth.caddy` can be regenerated from the
saved credentials. On another host, restore these files, secure their permissions,
update DNS and run `up`. Changing the hostname requires regenerating client files.

Review dependency changes, update the image/plugin pins, then run `validate` and
`up`. Keep NaïveProxy client cores updated independently. `up` rebuilds from the
Dockerfile but does not automatically select newer dependency versions. For a
rollback, restore the previous source/pins and run `up`; preserve certificate data.

To replace a person's credentials, remove and re-add that user, then distribute
their new link. Keep at least one other account while doing this; removal of the
last account is blocked. Deleting only client exports does not rotate credentials.
