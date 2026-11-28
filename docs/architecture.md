# Architecture

```text
Client -- TCP 443 / TLS --> Traefik -- encrypted TCP --> Caddy + forwardproxy
                                                         |-- public site
                                                         `-- authenticated tunnel --> Internet
ACME   -- TCP 80 / HTTP --> Traefik -- HTTP -----------> Caddy HTTP-01 handler
```

Traefik uses a TCP HostSNI router for the configured hostname. It never terminates
that TLS connection. Caddy terminates TLS and provides the NaïveProxy padding
protocol through klzgrad's forwardproxy fork. An unauthenticated browser receives
the public site. `probe_resistance` conceals the usual proxy authentication
challenge; it does not establish invisibility to traffic analysis.

Bundled Traefik follows the reference project's Docker discovery, `proxy` network,
`http`/`https` entrypoint names, optional file routes and bounded Docker logs.
It has no dashboard or certificate resolver because this stack delegates its
certificate to Caddy. External mode uses another Traefik with the same discovery
contract. Neither mode supports QUIC/HTTP3 in this recipe.

The public website can also be a separate Go service on the shared network.
The optional [blog integration](notes-blog.md) replaces only Caddy's static
website handler with a reverse proxy and explicitly orders `forward_proxy`
before it. The generic configuration in this repository keeps the static site.

## State ownership

| Path | Owner and lifetime |
| --- | --- |
| `.env` | Operator settings; created once, then edited by the operator |
| `.state/users` | Named users and random logins/passwords, preserved across runs |
| `.state/auth.caddy` | Derived Caddy authentication snippet |
| `.state/deployed-mode` | Last successfully started mode; removed by `down` |
| `clients/NAME/` | Derived private client configuration and share link per user |
| `data/caddy/` | Caddy certificate keys, ACME account and renewal state |
| `data/config/` | Caddy runtime configuration storage |
| `site/` | Operator-owned public files |
| `traefik/dynamic/` | Optional operator-owned Traefik file-provider routes |

Private files use restrictive POSIX permissions when generated on Linux. Caddy
runs as container root with `NET_BIND_SERVICE` and `DAC_OVERRIDE`; the latter
allows it to read owner-only credentials and write owner-only certificate
directories belonging to the deploying host user. The credential mount is still
read-only. Traefik retains only `NET_BIND_SERVICE`. Only Traefik
publishes host ports; the Caddy admin endpoint is disabled and its liveness
endpoint listens on container loopback. Website access logging is not enabled;
Caddy HTTP error logs are excluded following upstream's example. Operational
logs and public certificate records can still reveal deployment information.

The forward proxy requires authentication and denies local/private destination
ranges in its ACL, including cloud link-local metadata addresses. This is not an
egress firewall or tenant isolation boundary. Only give credentials to trusted
users. Keep private files outside `site/`.

`lib/users.sh` owns the registry, migration from the old two-line credential file,
client exports and user changes. Mutations share the deployment lock, atomically
replace the registry and update the authentication snippet when credentials or
access change. Those changes recreate running Caddy to remount its
authentication file. Renaming updates exports and preserves active sessions. Failed validation/startup
restores the previous registry and regenerates exports. There are no per-user
quotas, expiry dates or device limits.

An IP block affects every protocol sharing that IP. Traefik does not change this
failure domain. The default deployment provides one endpoint. The [optional TCP relay](../relay/README.md)
adds a second path to the same exit.
