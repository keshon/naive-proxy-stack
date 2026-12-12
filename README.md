# OREM UI

![OREM UI logo](apps/cmd/panel/orem-ui.svg)

OREM UI manages NaïveProxy routes across relays and exits, with a web panel and a command-line tool. Deploy it with Docker Compose, Caddy and Traefik. Traefik passes TLS
through to Caddy, which serves a public website and an authenticated forward
proxy on the same hostname. The stack uses HTTP/2 over TCP, with automatic
Let's Encrypt certificates and private client configuration files.

![OREM UI Setup showing relay and exit routes in streamer mode](assets/orem-ui-setup.png)

## Quick start

On a Linux VPS with Docker Engine and the Compose v2 plugin installed, point a
domain or subdomain directly at the VPS and allow inbound TCP 80 and 443.
Upload or clone this project, enter its directory, then run:

```sh
sh ctl setup
```

Enter the hostname and certificate contact email when prompted. The script
generates credentials, builds Caddy with the NaïveProxy plugin, validates the
configuration and starts the bundled Traefik and Caddy services. Repeat runs
keep the existing credentials and certificates.

```sh
sh ctl check
sh ctl status
```

The first account is named `default`. Add family members and list accounts with:

```sh
sh ctl user add mom
sh ctl user add dad
sh ctl users
sh ctl user link mom
```

Client files are saved under `clients/NAME/`. Only `user link NAME` explicitly
prints a connection link, which contains a password. Account and route access changes apply to new connections without restarting
Caddy. Open tunnels can finish.
See [user management](docs/running.md#users) for removal and existing deployments.
Replace the starter page under `deploy/exit/site/` with your own public content.
Successful container health checks do not establish that a tunnel works from
your ISP. No transport here guarantees passage through censorship or allowlists.

## Guides

- [Running and recovery](docs/running.md): prerequisites, settings, existing
  Traefik, commands, certificates, updates and backups.
- [Clients](docs/clients.md): desktop and Android setup, [split tunneling](docs/clients.md#split-tunneling-for-russian-sites), and tunnel verification.
- [Decoy site](docs/decoy-site.md): static files or a separate HTTP service behind Caddy.
- [Architecture](docs/architecture.md): routing, certificate ownership and state.
- [Relay deployment](relay/README.md) covers two-hop and chained profiles, plus
  authenticated relay ingress for per-user route access.
- [Optional users panel](docs/users-panel.md) for local browser-based account management.
- [Development](docs/conventions.md): checks, pinned dependencies and CI.

Traefik conventions are adapted from `traefik-compose-generator`. This is a
self-contained project; the reference checkout is not required at deployment.
See [NOTICE](NOTICE) for provenance and [LICENSE](LICENSE) for the license.
