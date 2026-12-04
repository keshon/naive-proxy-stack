# Optional users panel

Run the proxy bootstrap on the Linux host as described in [Running and recovery](running.md).
Use the same checkout for the proxy and panel. The panel source is in `apps/cmd/panel/`,
and the built binary and any panel-specific rollback files belong in
`.state/panel/`. Both features use the same user registry. A server used only
as an entry relay does not need the panel.

Build the panel with Docker from the repository root on the exit VPS.
The builder runs as your operator account and writes the binary into the
checkout. The build runs on the VPS architecture by default.

```sh
install -d -m 700 .state/panel
docker run --rm \
  --user "$(id -u):$(id -g)" \
  -e CGO_ENABLED=0 -e GOCACHE=/tmp/go-build \
  --mount "type=bind,src=$PWD,dst=/src" \
  --workdir /src \
  golang:1.26 \
  go -C apps build -o ../.state/panel/users-panel ./cmd/panel

./.state/panel/users-panel -stack "$PWD" -port 8090
```

Run the panel as a dedicated account with access to the stack registry and
exports. It does not need Docker access. The build container needs no Docker
socket. If you already have
Go 1.25 or later locally, `go -C apps build -o ../.state/panel/users-panel ./cmd/panel` also works.

The HTML, CSS and JavaScript are embedded. The VPS needs the binary and the
existing shell stack. The Docker image supplies Go for the build. For evaluation,
run it in an SSH session. If you want it running continuously, use a host
service manager with the absolute path to that binary and the same operator account.

From your workstation, open a tunnel and visit `http://127.0.0.1:8090/`:

```sh
ssh -N -L 8090:127.0.0.1:8090 user@exit.example.com
```

The panel listens on IPv4 loopback. SSH controls remote access, and users
with access to that loopback listener can manage proxy accounts. For optional
HTTPS access, use the authenticated Caddy route below. The panel issues an
eight-hour browser session after sign-in. Logging out invalidates that panel
session. Caddy's separate Basic Auth challenge remains subject to the
browser's credential cache.

The panel uses the same registry as the CLI. Renaming an account keeps its
credentials. Disabling removes access and exports while preserving the account,
so enabling it again restores its existing credentials. Add, enable, disable
and revoke apply to new tunnels without a proxy restart. Existing tunnels can
drain. The stack keeps at least one enabled account. Link responses contain passwords. Legacy accounts
have no recorded creation date.

To evaluate locally, point the panel at a scratch copy of the stack with
an example `.env` and run `sh ctl generate` in that copy. Then run
`go -C apps run ./cmd/panel -stack /path/to/scratch-stack` from this repository. Set
`RELAY_ADDRESS` in the scratch `.env` to try both profiles in the picker.

On Windows with Git for Windows, add
`-shell "C:/Program Files/Git/bin/sh.exe"` to the preview command.

## Optional HTTPS access through Caddy

In the bundled stack, Traefik passes encrypted traffic for the proxy hostname
through to Caddy. Caddy terminates TLS, serves the site and applies Basic Auth
to `/panel/`. The panel uses the existing HTTPS route and certificate.

On a systemd host, run the panel with `-public-host` set to the proxy hostname.
A private Unix socket in Caddy's existing `/data` mount connects Caddy to the
panel's loopback port. Use the absolute path to the existing stack checkout.
These example units use `/opt/naive-proxy-stack`, `notes.example.com`, and
port `8091`. Adjust the path, hostname and operator account for your host.

`/etc/systemd/system/naive-users-panel.service`

```ini
[Unit]
Description=NaiveProxy users panel

[Service]
User=naiveops
Group=naiveops
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/opt/naive-proxy-stack/.state /opt/naive-proxy-stack/clients
ExecStart=/opt/naive-proxy-stack/.state/panel/users-panel -stack /opt/naive-proxy-stack -port 8091 -public-host notes.example.com
Restart=on-failure
UMask=0077

[Install]
WantedBy=multi-user.target
```

`/etc/systemd/system/naive-users-panel-bridge.socket`

```ini
[Unit]
Description=Private Caddy socket for the NaiveProxy users panel

[Socket]
ListenStream=/opt/naive-proxy-stack/data/caddy/panel.sock
SocketMode=0600
DirectoryMode=0700
RemoveOnStop=yes

[Install]
WantedBy=sockets.target
```

`/etc/systemd/system/naive-users-panel-bridge.service`

```ini
[Unit]
Description=Forward the Caddy socket to the loopback panel
Requires=naive-users-panel.service
After=naive-users-panel.service

[Service]
ExecStart=/usr/lib/systemd/systemd-socket-proxyd 127.0.0.1:8091
NoNewPrivileges=yes
```

Create the `naiveops` system account without a login shell or Docker group
membership. Keep the checkout and panel binary root-owned. The panel account
needs to traverse the checkout, read `.env`, and write `.state/` and
`clients/` to publish changes. For a root-operated stack:

```sh
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin naiveops
sudo chgrp naiveops .env
sudo chmod 640 .env
sudo chown naiveops:naiveops .state .state/users
sudo chown -R naiveops:naiveops clients
```

Keep the Caddy override outside the panel's writable directories. The example
below stores it under `data/config/`. Run manual account changes as
`sudo -u naiveops sh ctl user …` so both writers use the same permissions.
After a root-run restore or setup, verify ownership before restarting the panel.
Check the path to `systemd-socket-proxyd` for your distribution.

Start the units from the host:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now naive-users-panel.service naive-users-panel-bridge.socket
```

Copy the Caddyfile to `data/config/operator.Caddyfile` and add the following inside its proxy
site block. Keep its existing forward-proxy and website handlers in place. The Basic Auth snippet should
contain a dedicated username and a hash generated interactively with
`docker compose exec naive caddy hash-password --algorithm bcrypt`.
Save the line as `USERNAME HASH` in `data/caddy/panel-auth.caddy`, readable
only by the Caddy operator. This path is outside tracked Git files.

```caddyfile
redir /panel /panel/ 308
handle_path /panel/* {
	basic_auth {
		import /data/panel-auth.caddy
	}
	reverse_proxy unix//data/panel.sock {
		header_up -Authorization
	}
}
```

In the stack checkout, add the following to `compose.override.yaml` so
`sh ctl` and direct Compose commands use the same host-specific Caddyfile.
This override and the files under `.state/` are ignored by Git.

```yaml
services:
  naive:
    volumes:
      - ./data/config/operator.Caddyfile:/etc/caddy/Caddyfile:ro
```

From the same checkout, verify the socket and validate the Caddyfile before
recreating Caddy:

```sh
curl --unix-socket data/caddy/panel.sock -H 'Host: notes.example.com' http://localhost/
sh ctl validate
docker compose up -d --no-deps --force-recreate --wait naive
```

Verify that the panel and its API challenge unauthenticated requests, that
the site still loads, and that every configured profile can reach an external
endpoint. Recreating Caddy can interrupt existing tunnels.

## Setup view

Open **Setup** to see the configured routes branch from the device and converge
at the same exit. On mobile, expand a route to see its ordered Device, Relay,
and Exit cards. **Copy profile**
selects an individual route. Use **Add entry** for a relay that forwards to the
exit, **Extend route** to prepend an entry to an existing path, and **Edit** to
change a relay route, including the original Two-hop profile. **Rename** on
Direct changes its displayed name. In the route review, expand a relay and select
**Standalone Docker** or **Existing Traefik**. Check the upstream, listen port
and, for Traefik, the TLS hostname, Docker network and entrypoint. **Copy relay
command** copies the displayed command for that host. Run the commands
starting with the relay closest to the exit. Saving in the panel records the
route separately. With [one-command enrollment](../relay/README.md#one-command-enrollment)
configured, generate a first-hop invitation before copying the command. Saving
checks the enrolled entry before publishing it. Without enrollment, the
copied command sets up a transparent relay.
Setup shows the configured topology.

## Allowed routes

With [authenticated route ingress](../relay/README.md#authenticated-transport)
enabled, **Allowed routes** in the user's menu controls both connection access
and which profiles appear in that user's picker and subscription. **Allow all
configured routes** includes future routes. A selected list keeps its route
IDs across name changes. Open streams can drain after a route is removed,
while new streams through that route are denied. See [relay deployment](../relay/README.md#authenticated-transport)
for ingress setup and the matching CLI commands.

## Private subscriptions

**Copy profile** selects one allowed route. **Subscription** copies the user's
private subscription URL. Use the row menu to replace or revoke it. The
equivalents over SSH are:

```sh
sh ctl user subscription NAME
sh ctl user subscription-rotate NAME
sh ctl user subscription-revoke NAME
```

Creating or copying reuses the same URL until you replace or revoke it. The
feed contains all configured routes for unrestricted users and the selected
profiles for restricted users.
Renaming preserves the URL, disabling pauses it, and removing the account
invalidates it. The token is backed up as part of `.state/users`.

To publish feeds, add a separate route to the private Caddyfile. Put it outside
the authenticated `/panel/*` route. Keep the path unchanged so the panel can
match it. If you enable access logging, omit this route from the log because its
path contains a bearer token. The panel sets `Cache-Control: no-store`.

```caddyfile
log_skip /subscriptions/*
handle /subscriptions/* {
	reverse_proxy unix//data/panel.sock
}
```

The optional panel service must be running to refresh feeds. Treat the URL like
a password. Anyone holding it can fetch the credentials. Replacing or revoking
the URL stops future downloads. For credentials already downloaded, disable the
user or replace their proxy credentials. See [subscription imports](clients.md#subscriptions).

## UI preview

Open the [UI kit preview](uikit/naive-proxy-stack.html) in a browser to try the
Users page with sample accounts. Add `?relay=off` for direct-only or `?routes=parallel` for parallel entries.
The default example includes a chain. Add `?routes=long` to preview eight relays. Changes in the preview are reset when you refresh the page.
