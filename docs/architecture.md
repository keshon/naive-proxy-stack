# Architecture

```text
Client -- TCP 443 / TLS --> Traefik -- encrypted TCP --> Caddy + forwardproxy
                                                         |-- public site
                                                         `-- authenticated tunnel --> Internet
ACME   -- TCP 80 / HTTP --> Traefik -- HTTP -----------> Caddy HTTP-01 handler
```

Traefik uses a TCP HostSNI router for the configured hostname. It never terminates
that TLS connection. Caddy terminates TLS and provides the NaГЇveProxy padding
protocol through klzgrad's forwardproxy fork. An unauthenticated browser receives
the public site. A CONNECT with rejected credentials falls through to the
website handler without sending a proxy authentication challenge.

Bundled Traefik reads `traefik/dynamic/exit.yaml` and reaches Caddy over the
shared `proxy` network. It has no Docker socket mount, dashboard or certificate
resolver. Caddy manages the certificate. External mode leaves ingress discovery
to the existing Traefik and supplies Docker labels on Caddy. Neither mode supports QUIC/HTTP3 in this recipe.

The public website can also be a separate Go service on the shared network.
The optional [blog integration](notes-blog.md) replaces only Caddy's static
website handler with a reverse proxy and keeps the CONNECT authorization route
ahead of it. The generic configuration in this repository keeps the static site.

## State ownership

| Path | Owner and lifetime |
| --- | --- |
| `.env` | Operator settings; created once, then edited by the operator |
| `.state/users` | Named users and random logins/passwords, preserved across runs |
| `.state/live-auth` | Records a successful startup with live authorization |
| `.state/deployed-mode` | Last successfully started mode; removed by `down` |
| `clients/NAME/` | Derived private client configuration and share link per user |
| `data/caddy/` | Caddy certificate keys, ACME account and renewal state |
| `data/config/` | Caddy runtime configuration storage |
| `deploy/exit/site/` | Operator-owned public files |
| `traefik/dynamic/` | Optional operator-owned Traefik file-provider routes |

Private files use restrictive POSIX permissions when generated on Linux. Caddy
runs as container root with `NET_BIND_SERVICE` and `DAC_OVERRIDE`; the latter
allows it to write owner-only certificate directories belonging to the
deploying host user. The authorizer has a read-only mount of `.state/`
and shares a private network with Caddy. Traefik retains only `NET_BIND_SERVICE`. Only Traefik
publishes host ports; the Caddy admin endpoint is disabled and its liveness
endpoint listens on container loopback. Website access logging is not enabled;
Caddy HTTP error logs are excluded following upstream's example. Operational
logs and public certificate records can still reveal deployment information.

The forward proxy requires authentication and denies local/private destination
ranges in its ACL, including cloud link-local metadata addresses. This is not an
egress firewall or tenant isolation boundary. Only give credentials to trusted
users. Keep private files outside `deploy/exit/site/`.

`lib/users.sh` owns the registry, migration from the old two-line credential file,
client exports and user changes. The panel calls the same commands as the CLI.
Under the deployment lock, a mutation prepares exports before publishing the
registry with an atomic rename. If publication fails, the previous registry
remains active and the command attempts to restore its exports.

Caddy checks each new CONNECT with the Go authorizer on the exit server.
The authorizer opens the current registry for each request. It runs independently
of the optional admin panel, so restarting or omitting the panel leaves tunnel
authorization available. An accepted tunnel
can continue after its credential is disabled or revoked. If the authorizer is
unreachable, new tunnels fail closed while existing tunnels and the site
continue. The TCP relay passes TLS through to the same exit. There are no
per-user quotas, expiry dates or device limits.

An IP block affects every protocol sharing that IP. Traefik does not change this
failure domain. The default deployment provides one endpoint. The [optional TCP relay](../relay/README.md)
adds a second path to the same exit.
