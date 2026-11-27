# Optional users panel

Run the proxy bootstrap on the Linux host as described in [Running and recovery](running.md).
The panel uses the same stack directory, users and credentials. A server used
only as an entry relay does not need the panel.

Build the binary from the repository root on a machine with Go 1.25 or later.
For a Linux VPS on an x86-64 processor, run this in a POSIX shell:

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o users-panel ./panel
```

Use `GOARCH=arm64` for an ARM64 VPS. Copy the binary to the exit VPS and
run it as the operator who owns the stack and can run its Docker commands:

```sh
./users-panel -stack /opt/naive-proxy-stack -port 8090
```

The HTML, CSS and JavaScript are embedded. The VPS needs the binary and the
existing shell stack. Go is only needed where you build it. For evaluation,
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
