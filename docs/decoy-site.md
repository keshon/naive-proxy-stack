# Serve a decoy site through Caddy

The bundled decoy site lives under `deploy/exit/site/`. Replace its files to
serve your own static site. If the site runs as a separate HTTP service, attach
it to the same Docker proxy network as Caddy and use it as the website
upstream.

Traefik passes TLS to Caddy. Caddy handles authenticated proxy requests and
serves the decoy site for ordinary web requests.

## Use a separate site service

Attach the site container to the shared network with an alias such as
`decoy-site`. The service can listen on an internal port without publishing
it to the host. Check that Caddy can reach it from the proxy checkout:

```sh
docker compose exec -T naive wget -q -O /dev/null http://decoy-site:8080/
```

Save the deployed Caddyfile before editing. In the public site block, replace
the static website handler with:

```caddyfile
encode gzip
reverse_proxy decoy-site:8080
```

Keep the CONNECT authorization, TLS, and any panel, subscription, or relay
handlers in place. If an authenticated relay should serve the same site, use
the same website upstream in its private listener.

Validate the candidate using the running container's Caddy build:

```sh
docker compose exec -T naive caddy validate --config - --adapter caddyfile \
  < deploy/exit/caddy/Caddyfile.next
```

The example assumes the default Compose configuration. If you use an override,
validate and update the Caddyfile it actually mounts. Keep private deployment
details outside the repository. Apply the validated configuration during a
maintenance window. Recreating Caddy can interrupt active tunnels.

## Verify and roll back

Check the public HTTPS response and a known page or asset. Then test the panel
if enabled, Direct, and every relay profile. See [client verification](clients.md#verification).

Update the decoy container independently for routine site releases. If the new
upstream fails, restore the saved Caddyfile and reapply it. The bundled static
files remain available as a fallback.
