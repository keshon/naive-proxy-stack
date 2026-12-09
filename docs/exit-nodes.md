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
mode `0600`. Keep the signing private key on the master. The node
container needs outbound HTTPS. It has no Docker socket or published port.

This is the policy link for the first managed exit. The current master
CLI publishes one snapshot at a time. Automatic registration and
publication from the panel, multi-exit profiles, and live creation of
sing-box credentials are separate pieces of the rollout. Keep the four
protocols on the lab until those pieces and revoke tests are in place.
