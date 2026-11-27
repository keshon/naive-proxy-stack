# Optional users panel

Run the proxy bootstrap on the Linux host as described in [Running and recovery](running.md).
The panel uses the same stack directory, users and credentials. A server used
only as an entry relay does not need the panel.

Build the panel with Docker from the repository root on the exit VPS.
The builder runs as your operator account and writes the binary into the
checkout. The build runs on the VPS architecture by default.

```sh
docker run --rm \
  --user "$(id -u):$(id -g)" \
  -e CGO_ENABLED=0 -e GOCACHE=/tmp/go-build \
  --mount "type=bind,src=$PWD,dst=/src" \
  --workdir /src \
  golang:1.26 \
  go build -o users-panel ./panel

./users-panel -stack "$PWD" -port 8090
```

Run the binary as the operator who owns the stack and can run its Docker
commands. The build container needs no Docker socket. If you already have
Go 1.25 or later locally, `go build -o users-panel ./panel` also works.

The HTML, CSS and JavaScript are embedded. The VPS needs the binary and the
existing shell stack. The Docker image supplies Go for the build. For evaluation,
run it in an SSH session. If you want it running continuously, use a host
service manager with that command and the same operator account.

From your workstation, open a tunnel and visit `http://127.0.0.1:8090/`:

```sh
ssh -N -L 8090:127.0.0.1:8090 user@exit.example.com
```

The panel listens on IPv4 loopback. SSH controls remote access, and users
with access to that loopback listener can manage proxy accounts. Leave the
panel off public reverse proxies. Add and revoke may recreate Caddy and
interrupt existing connections. Link responses contain passwords.

To evaluate locally, point the panel at a scratch copy of the stack with
an example `.env` and run `sh stack.sh generate` in that copy. Then run
`go run ./panel -stack /path/to/scratch-stack` from this repository. Set
`RELAY_ADDRESS` in the scratch `.env` to try both copy buttons.

On Windows with Git for Windows, add
`-shell "C:/Program Files/Git/bin/sh.exe"` to the preview command.
