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
In the panel, open **Setup → Exit nodes → Add exit** and select the users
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

Multi-exit profile generation and live creation of sing-box credentials
are separate pieces. Keep all four protocols on the lab until those pieces
and credential-change tests are in place.
