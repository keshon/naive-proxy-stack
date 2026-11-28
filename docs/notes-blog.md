# Serve a Go blog through the existing proxy stack

The blog runs in a separate Compose project on the existing `proxy` network.
Traefik passes TLS traffic to Caddy. Caddy handles authenticated NaiveProxy
requests and forwards ordinary website requests to `notes-blog:8080`.

The proxy stack's Compose file, TLS storage, user registry and client exports
stay unchanged. The static `site/` mount remains available for rollback. Do not
run this stack's `down` command to update the blog.

All addresses and paths below are examples. Keep actual hostnames, server
addresses, SSH key paths and deployment records outside this public repository.
The example public origin is `https://blog.example.com`; the example SSH host
is `root@192.0.2.10`.

## Prepare the independent blog

The blog source repository supplies these deployment files:

```text
deploy/notes/Dockerfile
deploy/notes/compose.yaml
deploy/notes/ctl
deploy/notes/package.py
```

Copy `compose.yaml` and `ctl` to the blog's own deployment directory, for example
`/opt/dockers/notes-blog`. The blog's operations guide owns the complete install,
content migration, backup, recovery and client setup procedures.

The current layout separates engine releases from persistent content:

```text
/opt/dockers/notes-blog/
  compose.yaml
  ctl
  .env                     RELEASE=YYYYMMDD-NN
  .state/mcp-token         private bearer token
  data/content/            Markdown, drafts and article media
  releases/YYYYMMDD-NN/    binary, Dockerfile and site configuration
  backups/content/         private content snapshots
```

The service runs as UID/GID `65532:65532`, has no published host ports and uses
a read-only root filesystem. Only its persistent content mount is writable.
The token is mounted read-only. The proxy network must already exist.

For a new installation, build the initial package in the blog checkout:

```powershell
go test ./...
go vet ./...
py -3 -X utf8 deploy/notes/package.py --release 20261120-01 --include-content
```

Upload the archive, verify its checksum, and extract it into a fresh
`releases/20261120-01` directory. Set `RELEASE=20261120-01` in the blog's `.env`.
The package's site configuration must use the intended public origin.
On the server, from the blog directory:

```sh
sh ctl setup
sh ctl up
sh ctl status
```

`setup` seeds `data/content` once and creates the private MCP token. Subsequent
engine packages omit content; upload and extract a new release, then run:

```sh
sh ctl backup
sh ctl deploy 20261120-02
```

The engine validates live content before switching. `sh ctl rollback` selects
the previous compatible engine without reverting articles. `sh ctl prune`
keeps current and previous release directories/archives, preserving content and
backups. Older deployments that mounted content from a release require the
migration procedure in the blog's operations guide before using this Compose.

## HTTPS publishing endpoint

The blog can expose an authenticated `/mcp` endpoint through the same HTTPS
upstream. It requires `Authorization: Bearer <token>`. Do not add an unauthenticated
MCP listener or a published Docker port. The blog's loopback MCP interface is a
separate development option.

Caddy must preserve the Authorization header for ordinary website requests.
The website's MCP bearer token is independent of proxy user credentials.
`sh ctl client` in the blog directory creates a private `.state/mcp-client.json`
with an `mcpServers` entry, HTTPS URL and Authorization header. It prints only the
file path. Copy the JSON to your client and import it; keep it outside this public
repository because it contains a live token. `sh ctl token rotate` revokes old access and signed previews.

MCP publication updates the persistent article files and the running snapshot;
it does not require a container rebuild or proxy reload. Private previews are
served by the blog under `/preview/` using expiring signed links. Their contents
must not be cached by an additional proxy layer.

Before changing Caddy routing, check the upstream from the proxy directory:

```sh
docker compose exec -T naive wget -q -O /dev/null http://notes-blog:8080/
```

## Switch Caddy from static files to the blog

This is a **one-time integration step**. Blog releases after it do not require a
Caddy reload. The server's deployed Caddyfile is operator-customized; the generic
repository Caddyfile continues to serve the bundled starter site.

Before changing routing, verify an authenticated tunnel with the existing client
as described in [client verification](clients.md#verification). Save the current
Caddyfile and starter page on the VPS:

```sh
cd /opt/dockers/naive-proxy-stack
backup=/opt/dockers/notes-blog/backups/initial-switch
mkdir -p "$backup"
cp caddy/Caddyfile "$backup/Caddyfile"
cp site/index.html "$backup/site-index.html"
cp caddy/Caddyfile caddy/Caddyfile.next
```

Edit **`caddy/Caddyfile.next`**, leaving the `forward_proxy` block, its auth
import, ACLs, TLS settings and container-local health endpoint intact.

Change the global order:

```caddyfile
order forward_proxy before reverse_proxy
```

Replace this website handler:

```caddyfile
root * /srv
encode gzip
file_server
```

with:

```caddyfile
encode gzip
reverse_proxy notes-blog:8080
```

The explicit order matters: Caddy must handle forward-proxy traffic before the
website reverse proxy. Validate the candidate inside the existing container, so
the same plugin, environment and private auth mount are used:

```sh
docker compose exec -T naive caddy validate --config - --adapter caddyfile \
  < caddy/Caddyfile.next
```

Only after validation succeeds, update the existing file **in place** and reload:

```sh
cat caddy/Caddyfile.next > caddy/Caddyfile
docker compose kill -s SIGUSR1 naive
```

Do not replace the mounted file with `mv` or an editor's atomic-save operation.
Docker binds this individual file; replacing its inode can leave the container
reading the old file. Writing through the existing file preserves that mount.

`docker compose kill -s SIGUSR1` sends a reload signal; Compose may print
"Killed", but this signal does not stop Caddy. This requires Caddy to have been
started with `caddy run --config ...`, without `--resume` or an API-managed config.
That is the startup mode used here. The admin API remains disabled.

## Verify the public site and proxy

```sh
curl --fail --silent --show-error https://blog.example.com/ > /tmp/notes-home.html
grep -q 'notes.css' /tmp/notes-home.html
# Replace these example article and image paths with published content.
curl --fail --head https://blog.example.com/articles/example-post
curl --fail --head https://blog.example.com/media/example-post/cover.jpg
curl --fail https://blog.example.com/robots.txt
curl --fail https://blog.example.com/rss.xml
curl --fail https://blog.example.com/sitemap.xml
docker compose ps
```

Open the site in a browser to check styles, Cyrillic fonts and images. Check a
tag and a full-text search. A nonexistent URL should return HTTP 404. Production
HTML and response headers should not contain `noindex`; robots.txt should allow
indexing.

Then repeat the authenticated test from a machine running the actual NaïveProxy
client and its existing private JSON configuration:

```sh
# Terminal 1: use the actual path to the upstream client and private configuration.
naive clients/default/naive.json

# Terminal 2: the generated client listens on local SOCKS port 1080.
curl --fail --proxy socks5h://127.0.0.1:1080 https://example.com/
```

Do not print the JSON or place its proxy URL/password in shell command arguments.
Use another existing account in place of `default` when appropriate. Run this
check before and after switching website routing. A test on the VPS establishes
authenticated transport and server egress; also test from the network where you
intend to use the proxy.

## Updates

Prepare a fresh archive and use the container installation steps above. Rebuilding
the binary also packages template/CSS changes because they are embedded in it.
The Go process loads published content on startup, so article changes also require
recreating the blog container with the new release. Neither Traefik nor Caddy
needs a restart or config change for routine blog updates.

MCP is disabled in production. Publish locally, then ship a release. Do not expose
the publishing endpoint by adding a public port or Caddy route.

## Rollback

To undo a blog release, restore the previous `.env` or set its known release ID:

```sh
cd /opt/dockers/notes-blog
cp .env.previous .env
docker compose up -d --no-build --wait --wait-timeout 90
```

Keep the previous image and release directory until the update is verified.

To restore the original static website, use the Caddyfile saved before the
routing switch:

```sh
cd /opt/dockers/naive-proxy-stack
backup=/opt/dockers/notes-blog/backups/initial-switch
docker compose exec -T naive caddy validate --config - --adapter caddyfile \
  < "$backup/Caddyfile"
cat "$backup/Caddyfile" > caddy/Caddyfile
docker compose kill -s SIGUSR1 naive
curl --fail https://blog.example.com/
```

The original `site/` mount was never removed. Once the static website and tunnel
are verified, the blog can be stopped independently:

```sh
cd /opt/dockers/notes-blog
docker compose stop notes-blog
```

To stop the blog independently, run the command above from the blog checkout.
Running `sh ctl down` from the proxy checkout stops the proxy stack. If the blog is unavailable while Caddy still points to it,
ordinary website requests can return 502; use the static-site rollback to restore
the starter page.

## References

- [Compose: existing networks](https://docs.docker.com/compose/how-tos/networking/#use-an-existing-network)
- [Caddy: signal reload requirements](https://caddyserver.com/docs/command-line#signals)
- [Forwardproxy: directive ordering](https://github.com/klzgrad/forwardproxy#quick-start)
