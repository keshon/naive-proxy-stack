# Exit policy replication

An exit can consume a signed registry from a master and keep authorizing
traffic if the master is unavailable. The authorizer still reads
`.state/users` on new CONNECT requests. Run the existing stack with
`deploy/exit/node-policy.compose.yaml` as an explicit Compose overlay on
a **dedicated exit** with its own empty state directory and no panel. The node
agent owns that exit's registry. Do not edit users locally after the agent
has been enabled.

The Go command has three modes:

- `publish` signs a node-specific registry using an Ed25519 key. Use a
  strictly increasing version and publish to a private file. The registry
  contains proxy credentials and route grants. Subscription tokens are
  removed before signing.
- `serve` serves one signed snapshot at `GET /policy` over TLS. Set
  `EXIT_NODE_TOKEN` to a separate random value for each node. A node
  acknowledges its applied version on its next poll. The publisher logs
  acknowledgements.
- `sync` polls the HTTPS endpoint, checks the signature and node ID, and
  atomically applies newer state. It refuses to roll back to an older
  version. The last signed state can repair an interrupted local install
  even while the master is unavailable.

On the exit, set `EXIT_NODE_ID` and `EXIT_NODE_POLICY_URL` for Compose.
Keep the pinned hex Ed25519 public key in
`data/node-policy/public.key` and the bearer token in `.env.node` with
mode `0600`. If both Compose settings are also in `.env.node`, pass
`--env-file .env --env-file .env.node` to Compose. Keep the signing private
key on the master. The node
container needs outbound HTTPS. It has no Docker socket or published port.

## Panel registration and automatic publication

Start the panel with `deploy/exit/master-policy.compose.yaml` as an overlay,
or with `-exit-policy-key` pointing to its master signing key. The overlay
reads `data/node-policy/signing.key` from the master checkout.
In the panel, open **Setup → Add node → Exit** and select the users
whose credentials this exit should receive. The same action is available through
`POST /setup/exits/{id}` and a JSON body such as `{"users":["alice"]}`.
The panel returns a dedicated bearer token once and the pinned public key.
The selected account's stable login survives a rename.

Proxy only `GET /exit-policy/{id}` to the panel on the public HTTPS
listener. Keep `/setup/exits/` behind the existing admin boundary.
The node polls the policy URL. The panel reads the latest registry on each
authorized poll and advances the signed version only when relevant access
data changed. `GET /setup/exits/{id}` reports the latest version the node
acknowledged. Exit ID and user selection are set at registration. Re-enrollment is not yet available.

Attach the registered exit in **Setup → Add direct route**. Select the
node and enter its public hostname. The four profiles appear in **Copy
profile** and in the subscription for users who can use that route and
were selected during registration. Select a node in Setup and use
**Rename node** in its drawer to change its display name. Existing profile
URLs and subscriptions keep their IDs.

Direct routes use the default protocol ports. Relay routes to managed exits
carry NaïveProxy HTTPS and UDP over TCP.

## Headless exit with four client protocols

Use [the managed exit Compose file](../deploy/exit/managed/compose.yaml) on a
dedicated exit host. Register it from **Setup → Add node → Exit** on the
master. Save the settings and public key on the exit, using
[the environment example](../deploy/exit/managed/env.example) for the file
paths and listener settings. Keep the token file private.

On a new exit, **Copy install command** writes the registration and
starts Compose from the checkout. Adjust the TLS directory and bind address
in the command for that host. Reusing the same registration preserves the
named state volume. The installer refuses to overwrite a different
registration.

Place the exit hostname's TLS certificate chain and key in the configured
TLS directory as `cert.pem` and `key.pem`. By default the client listeners
bind to loopback. Set `EXIT_BIND` to the exit's serving IP for a public
deployment. The defaults are NaïveProxy on TCP 443, Trojan on TCP 18443,
AnyTLS on TCP 18444 and Hysteria 2 on UDP 18445.

From the checkout:

```sh
docker compose --env-file /srv/proxy-exit/.env.node \
  -f deploy/exit/managed/compose.yaml up -d --build
```

The `state` volume holds the last signed policy. Keep it across upgrades.
The exit agent manages Xray's Trojan users, serves Hysteria's HTTP auth,
and hosts the AnyTLS listener. The Caddy authorizer reads the same local
registry. A private sing-box listener handles egress for the additional
transports. View the applied policy version on the master.

## Send a relay route to a managed exit

On the exit host, set `ENROLLMENT_GATEWAY_NAME` in the node's env file to
the hostname in its direct route. Allow TCP `EXIT_RELAY_PORT` (default
17442) to the exit.
Initialize the exit's private relay CA and add the relay overlay:

```sh
ENROLLMENT_GATEWAY_NAME=exit.example.com sh deploy/exit/init-relay-pki.sh
docker compose --env-file /srv/proxy-exit/.env.node \
  -f deploy/exit/managed/compose.yaml \
  -f deploy/exit/managed/relay.compose.yaml up -d --build
```

Keep the existing `state` volume, `.state/relay-enrollment` and the
`data/relay-*` directories across upgrades. The gateway renewal service
maintains the gateway certificate and private CA. Its optional alert
settings are read from `.env.alerts` in the checkout.

Once the exit acknowledges the signed gateway policy, open **Setup → Add
node → Relay for a new route** and select it. Copy and run the commands on the
relays, then save the route. The panel verifies the entry against the
selected exit. The exit picks up policy changes on its next poll. Access
requires both the user's route grant and inclusion in that exit's
registration.

To move existing paths, select their shared relay in the Setup graph and
choose **Reconnect**. Review the current and proposed paths. The selected
relay becomes the final hop before the new exit, so the preview includes
every path through it. Prepare the replacement entry using the commands
in the review. An entry behind Traefik can serve the new TLS hostname on
the same port alongside the old hostname. Intermediate relays use a
separate TCP transit port for the new path.

**Apply** checks each entry against the target gateway before saving the
paths. It preserves route IDs and eligible users, including eligible
users outside the new exit's direct route. The subscription URL stays
the same. Refresh the subscription to pick up the new TLS hostname once
the exit has applied its policy.
