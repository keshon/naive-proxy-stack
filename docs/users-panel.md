# Optional users panel

Run the proxy bootstrap on the Linux host as described in [Running and recovery](running.md).
Use the same checkout for the proxy and panel. The panel source is in `panel/`,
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
  go build -o .state/panel/users-panel ./panel

./.state/panel/users-panel -stack "$PWD" -port 8090
```

Run the binary as the operator who owns the stack and can run its Docker
commands. The build container needs no Docker socket. If you already have
Go 1.25 or later locally, `go build -o .state/panel/users-panel ./panel` also works.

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
and revoke can recreate Caddy and interrupt connections. The panel waits for
these changes to finish across a Caddy reconnect. The stack keeps at
least one enabled account. Link responses contain passwords. Legacy accounts
have no recorded creation date.

To evaluate locally, point the panel at a scratch copy of the stack with
an example `.env` and run `sh ctl generate` in that copy. Then run
`go run ./panel -stack /path/to/scratch-stack` from this repository. Set
`RELAY_ADDRESS` in the scratch `.env` to try both copy buttons.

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
After=docker.service

[Service]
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

The examples use the systemd system account defaults and a stack owned by
root. If your stack uses a different operator account, set the panel service's
`User=` and grant the Caddy container user access to the socket. Check the
location of `systemd-socket-proxyd` if it differs on your distribution.
Start the two units from the host:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now naive-users-panel.service naive-users-panel-bridge.socket
```

Copy the Caddyfile to `.state/Caddyfile` and add the following inside its proxy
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
      - ./.state/Caddyfile:/etc/caddy/Caddyfile:ro
```

From the same checkout, verify the socket and validate the Caddyfile before
recreating Caddy:

```sh
curl --unix-socket data/caddy/panel.sock -H 'Host: notes.example.com' http://localhost/
sh ctl validate
docker compose up -d --no-deps --force-recreate --wait naive
```

Verify that the panel and its API challenge unauthenticated requests, that
the site still loads, and that both proxy profiles can reach an external
endpoint. Recreating Caddy can interrupt existing tunnels.
