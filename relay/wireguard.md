# Keep a fixed relay chain running after reboot

Use the Linux WireGuard interface for the private links and the existing
Compose projects for the relay listeners and route-scoped exit engines. The
[systemd unit](naive-route@.service) starts one Compose project after its
interface and Docker are ready. Each unit works with a single route, so the
existing relay listeners and exit projects can keep their own configuration.

## Set up the links

Use a Linux host with WireGuard, the distribution's `wireguard-tools` package
and Docker Compose. Pick an unused interface name of up to 15 characters on
each host. The examples below use `np-chain` and an unused private subnet.

1. Generate each host's private key on that host. Keep it in the root-owned
   `/etc/wireguard/np-chain.conf` with mode `0600`. Exchange public keys with
   adjacent hosts. Keep private keys out of repository files, Compose env
   files and terminal output.
2. Assign one private address per node. Add each adjacent node as a peer with
   that peer's address as a single `/32` in `AllowedIPs`. Relay the four
   protocols through the Compose listeners. The system routing table needs
   only the adjacent peers' tunnel addresses.
3. If one side listens on a public UDP port, allow that port from the adjacent
   peer's public address. Set `Endpoint` on the initiating peer. Use
   `PersistentKeepalive = 25` for an initiating peer behind NAT.

For the intermediate node, a config can look like this. Replace placeholders
locally before starting the service.

```ini
[Interface]
Address = 10.245.100.2/32
ListenPort = 29546
PrivateKey = <generated on this host>
MTU = 1360

[Peer]
PublicKey = <entry relay public key>
AllowedIPs = 10.245.100.1/32

[Peer]
PublicKey = <exit public key>
AllowedIPs = 10.245.100.3/32
Endpoint = 192.0.2.30:29546
```

In the VPS pilot, an MTU of 1360 passed the Hysteria 2 handshake. At 1280,
the exit sent UDP payloads too large for the path. Check both HTTPS and full
Hysteria 2 connections after changing the MTU or the underlying link.

## Start the project

On each node, create `/opt/dockers/naive-route-np-chain`. Put the Compose files
and a private `.env` there. Set `COMPOSE_FILE` in `.env` when the project
uses non-default filenames or an overlay. Use the same files and settings as
the [fixed route instructions](README.md#fixed-multi-protocol-routes).
Configure upstreams to reach the next peer through WireGuard. Bind transit
listeners and dedicated exit engines to their private link addresses.

Pull or build the route images first. Then install and start the template
as root from the repository root.

```sh
install -m 0644 relay/naive-route@.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now naive-route@np-chain.service
```

Start the exit, intermediate relay and entry relay in that order. On each
host, verify the project and WireGuard peer handshakes.

```sh
systemctl is-active naive-route@np-chain.service wg-quick@np-chain.service
wg show np-chain latest-handshakes
```

Run client HTTPS and UDP probes through the public entry before publishing
profiles. Repeat the probes after restarting the route unit, one host at
a time. Compose startup checks the containers. The client probes test the
whole chain and its route permissions.

To roll back, remove the extra profiles from the subscription, then stop
and disable this route's unit on each host. Start with the entry. Stop
`wg-quick@np-chain.service` after the route has stopped. The local project
and keys remain available for recovery.
