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

## One-command enrollment

The shared gateway supports new entry routes without adding a Caddy listener
per route. Set it up once before enabling enrollment in the panel. Existing
fixed listeners and manually provisioned entries can stay in service alongside it.

- Use the `route-relay` image. Run an issuer with `-mode issuer`, the private
  enrollment state directory, and the relay CA certificate and signing key.
  Bind it on a private interface or network. Expose only its `POST /enroll`
  and `POST /renew` handlers through the exit's HTTPS site. Use a rewrite
  from the panel's configured enrollment path to `/enroll`, and from
  `/relay-renew` to `/renew`.
- Run `-mode gateway` with the same enrollment state, the gateway's TLS
  certificate and key, and the relay CA certificate. Publish the gateway's
  outer mTLS port. Set its target to the fixed private Caddy listener.
  The gateway needs read access to enrollment state and no signing key.
- Share the exit's `.state/relay-enrollment/` between the panel, issuer,
  gateway, and authorizer. Keep the signer separate from the gateway and
  authorizer. The shipped Compose file gives the authorizer read-only access
  through the existing state mount.
  Run the issuer and gateway with the panel's UID and GID when it owns
  the private state directory. Mount that directory read-only in the gateway.
  Check access from inside the container with its final UID and capabilities.
- Configure the panel with `-relay-enrollment-url`, `-relay-gateway`
  (host and port), `-relay-gateway-name` (the gateway certificate's DNS name),
  and `-relay-image` (an image reachable from entry hosts). Use the exit's
  public TLS hostname in the enrollment URL. The panel verifies entry TLS
  with the system trust store or the optional `-relay-probe-ca`.
  Without a registry, serve a versioned `docker save` archive over HTTPS
  and set `-relay-image-archive` and `-relay-image-sha256`. The command checks
  the archive digest before loading it. This option needs `curl` and
  `sha256sum` on the entry and an image built for that host's architecture.

The gateway must be the only workload with access to the private listener.
For example, share Caddy's network namespace with the gateway, bind the
listener to loopback, and leave that listener's port unpublished.
Add this Caddy global server option for the private listener only:

```caddyfile
servers 127.0.0.1:9443 {
	protocols h1 h2
	listener_wrappers {
		proxy_protocol {
			fallback_policy require
		}
		tls
	}
}
```

In the private site block, replace the fixed route ID with the authenticated
gateway marker and expose the verification handler there:

```caddyfile
https://:9443 {
	bind 127.0.0.1
	import naive_connect enrolled:{remote_host}
	handle /.well-known/naive-relay-ready {
		reverse_proxy auth:8081 {
			rewrite /relay-ready
			header_up X-Naive-Ingress enrolled:{remote_host}
		}
	}
	respond 404
}
```

Keep the public listener's `direct` marker. The PROXY wrapper belongs only on
the gateway-facing listener. Apply the Caddy configuration once and check that
the private port is unreachable from outside its namespace.

In **Setup**, review the new route and generate an invitation on its first hop.
Copy the command and run it on the entry. It creates a private key in a Docker
volume and exchanges the invitation for a certificate. An invitation expires
after ten minutes and can be used once. Save the route after the entry starts.
The panel checks the public endpoint's TLS certificate and the route identity
before publishing profiles. Middle hops carry the gateway TLS connection and
match the gateway's SNI if they use Traefik.

The entry certificate lasts up to 90 days. The entry checks hourly, starts
renewing 30 days before expiry, and switches new connections to the renewed
certificate without closing active streams. Keep its identity volume
writable and persistent. Renewal proves possession of the existing
route key. It uses no invitation token.

If enrollment succeeded and Docker failed to start the entry, correct the
Docker error and retry with the same identity volume. If Docker already
created a stopped container, start it after correcting the conflict. Back up
the entry volume and the exit enrollment state. A lost private key requires
operator recovery and a new enrollment.

### Gateway renewal

Run `route-relay -mode renew-gateway` from a daily timer on the exit. It
reuses the gateway key and only signs a new certificate inside the final
30 days. Mount the gateway identity directory read-write on the renewal job
and read-only on the gateway. Give the signing key to the renewal job only.
Use a directory mount so the gateway sees the atomic certificate replacement.

```sh
route-relay -mode renew-gateway -server-name route-gateway.example.com \
  -cert /gateway/gateway.pem -key /gateway/gateway.key \
  -signer-cert /signer/ca.pem -signer-key /signer/ca.key
```

The gateway and entries check their TLS files every 15 seconds by default.
They keep their last working configuration if a replacement file is invalid.
New connections use the reloaded material. Open TLS connections keep running.
Check the timer's exit status and alert before the active CA expires.

### Private CA rotation

1. Back up the current signer and trust bundles. Put both CA certificates in
   each gateway and entry trust file. Replace the files atomically and allow
   the reload interval to pass.
2. Switch the issuer to the new signing CA. Restart the issuer alone to load
   its new signing files. Run gateway renewal with `-force-renew` and the new
   signer paths.
3. Write a new rotation identifier to `renew-now` beside each entry
   certificate. Each entry checks for it on its next renewal poll. Verify that
   the gateway and each entry now present certificates under the new CA.
4. Verify fresh HTTPS and UoT connections through every route. Remove the old
   CA from the live bundles after the rollback window. Keep the public TLS
   hostname, profile endpoints, and route IDs stable.

The issuer is separate from the traffic path. Existing tunnels do not depend
on the issuer staying online during the signing switch.
