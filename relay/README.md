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

## Authenticated transport

The opt-in `route-relay` Docker build target wraps the client's existing
TLS stream in mutual TLS from the first relay to a receiver at the exit.
Intermediate relays forward that connection as opaque TCP. Traefik on the
first relay still matches the client's original SNI and forwards to
`route-relay` in entry mode. The receiver unwraps the outer TLS layer and
forwards to that route's private Caddy listener. Client profiles keep their
existing address, SNI and credentials.

Issue an exit certificate with a DNS SAN and server-auth usage, and a distinct
client-auth key pair per route. Keep each entry key on its own first relay.
The exit receiver checks the entry certificate chain and the pinned entry
public-key hash. To calculate that hash from the entry **certificate**:

```sh
openssl x509 -in entry.pem -pubkey -noout |
  openssl pkey -pubin -outform DER |
  openssl dgst -sha256
```

Build the image with `docker build --target route-relay -t naive-route-relay .`
from the repository root. Start a receiver per route using
`-mode exit -listen ADDRESS -target PRIVATE_CADDY_ADDRESS -cert CERT -key KEY
-ca CA -peer-key-sha256 HASH`. At the first hop use
`-mode entry -listen ADDRESS -target NEXT_HOP_ADDRESS -cert CERT -key KEY
-ca CA -server-name EXIT_CERT_NAME`. Mount only the files each role needs,
read-only. An entry without an intermediate relay targets its receiver.

An enforced rollout must isolate each Caddy receiver-facing listener so only
its authenticated receiver can reach it. For example, run the receiver in the
exit Caddy network namespace, bind the Caddy listener to loopback, and publish
only the receiver's outer mTLS port. Mount the private listener definitions
at `/etc/caddy/route-ingress.caddy` through a Compose override. Move the
public site's ACME issuer settings into the Caddy global `cert_issuer` option
so the public and private listeners share one TLS automation policy. In the
stock Caddyfile, move `issuer acme { disable_tlsalpn_challenge }` from the site
TLS block to a global `cert_issuer acme` block with the same option.

For the route ID `relay-west`, add a catch-all listener on a private port:

```caddyfile
https://:9443 {
	bind 127.0.0.1
	import naive_connect relay-west
	respond 404
}
```

The shared snippet overwrites `X-Naive-Ingress` on the private authorization
request. Public ingress uses `direct`. The client TLS certificate on each
listener must cover the existing profile hostname. Use the same public site
handler in the private listener if clients should see that site through the relay.

Check every configured entry before enabling `ROUTE_ACCESS=on` in the exit's
`.env`. A leftover transparent relay to the public exit arrives as Direct and
would give users with Direct access an alternate way through that relay.
Remove those forwarding paths before offering route restrictions. If an old
relay is unreachable, remove its catalog entry and block its known source
addresses at the public exit until you can confirm its legacy forwarder has
been removed. The default
is `off`, which keeps the editor hidden and refuses new restrictions in
`ctl`. Existing restrictions remain enforced if the editor is later turned off.

The authorizer and profile exports read the same user registry. Use the
user's **Allowed routes** action or `sh ctl user routes NAME ROUTE...` to
publish a restricted list. Use `sh ctl user routes NAME --all` to restore access
to all current and future routes. An update applies to new proxy streams
without restarting the stack. Subscription refreshes use the same policy.

For an existing deployment, stage the authenticated receivers and private
listeners before replacing an entry's forwarding command. Keep the public
hostname, port, and SNI of each entry. Start with one relay, verify the site
and an authenticated HTTPS and UoT connection through it, and then migrate
the other entries. If Traefik already routes the hostname, stage the replacement
with a distinct router and service name and a higher priority. Verify the
certificate and HTTP/2 through the public entry before stopping the old
container, and repeat the check after stopping it. A gap between TCP routers
can cause Traefik to serve its default certificate. Check Direct separately. Before
turning on the editor, use a test account to verify that denying each route
blocks a saved profile for that entry, including when Direct is allowed.
Verify that each private Caddy listener is unreachable from outside its
receiver's network namespace. A site with Caddy's admin API disabled needs
a one-time Caddy restart to add the listeners. Later user policy edits do
not require a restart.
