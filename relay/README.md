# TCP entry relay

The relay uses the entry VPS's existing Traefik Docker provider and external
proxy network. An exact HostSNI rule on the HTTPS entrypoint forwards encrypted
TCP to the exit VPS. The exit handles TLS, the public website, authentication,
and UDP over TCP. Keep the existing proxy hostname's DNS pointed at the exit
for direct profiles and certificate renewal.

Copy this directory to the entry VPS and copy `.env.example` to `.env`.
Set `NAIVE_DOMAIN` to the exit's TLS hostname and `NAIVE_UPSTREAM` to the exit's
address and port. Match `PROXY_NETWORK` and `HTTPS_ENTRYPOINT` to the entry's
Traefik configuration. Use a hostname that has no conflicting route on the entry.

```sh
docker compose config --quiet
docker compose run --rm --no-deps relay haproxy -c -f /usr/local/etc/haproxy/haproxy.cfg
docker compose up -d
```

Verify the relayed site with `curl --resolve HOST:443:ENTRY_IP https://HOST/`,
then check the existing entry site and the direct exit path. Use a relayed
client profile to verify the exit IP and a voice call before retiring any
temporary relay. Run `docker compose down` in this directory to remove the
relay and its Traefik route.

Set `RELAY_ADDRESS` on the exit stack to generate
[optional relay links](../docs/clients.md#optional-two-hop-profile).

For a chained route, point `NAIVE_UPSTREAM` to the next relay's reachable
listener. Keep each relay's TLS routing configured for the exit hostname.
Only the final endpoint terminates TLS. Use one upstream per listener and
document the path in the exit's [named routes](../docs/running.md#named-routes).
