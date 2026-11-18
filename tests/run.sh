#!/bin/sh
set -eu
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/project" "$work/bin"
cp "$ROOT/stack.sh" "$ROOT/compose.yaml" "$work/project/"
cd "$work/project"
export NAIVE_DOMAIN=notes.example.com ACME_EMAIL=test@example.com
export DOCKER_CALLS="$work/docker-calls"
export PATH="$work/bin:$PATH"
cat > "$work/bin/docker" <<'SH'
#!/bin/sh
printf '%s\n' "$*" >> "$DOCKER_CALLS"
case "$*" in 'network inspect '*) [ "${MISSING_NETWORK:-false}" != true ] ;; esac
SH
chmod +x "$work/bin/docker"

fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
reject() {
    if sh stack.sh "$1" > "$work/rejected" 2>&1; then fail "Unexpected success: $1"; fi
}

sh stack.sh generate > "$work/output"
[ -s .state/credentials ] && [ -s .state/auth.caddy ] && [ -s clients/naive.json ] || fail 'Missing generated files'
cp .state/credentials "$work/credentials"
cp .env "$work/env"
password=$(sed -n '2p' .state/credentials)
if grep -Fq "$password" "$work/output"; then fail 'Password printed during generation'; fi
grep -Fq '"listen": "socks://127.0.0.1:1080"' clients/naive.json || fail 'Client listener is not loopback'
grep -Fq '@notes.example.com' clients/share-link.txt || fail 'Share link hostname missing'
sh stack.sh generate >/dev/null
cmp .state/credentials "$work/credentials" || fail 'Repeat generation rotated credentials'
[ ! -e .state/lock ] || fail 'Lock was not released'
[ ! -e "$DOCKER_CALLS" ] || fail 'Generate invoked Docker'

printf '\nUNRECOGNIZED=value\n' >> .env
reject generate
cp "$work/env" .env
printf 'NAIVE_DOMAIN=$(touch injected)\n' > .env
reject generate
[ ! -e injected ] || fail 'Shell expression executed'
cp "$work/env" .env
printf 'NAIVE_DOMAIN=bad..example.com\n' > .env
reject generate
cp "$work/env" .env
printf '\nHTTPS_ENTRYPOINT=http\n' >> .env
reject generate
cp "$work/env" .env

mkdir .state/lock
reject generate
rmdir .state/lock
printf 'malformed\n' > .state/credentials
reject client
cp "$work/credentials" .state/credentials
sh stack.sh client >/dev/null

sh stack.sh validate > "$work/output"
grep -Fq -- '--profile bundled build naive' "$DOCKER_CALLS" || fail 'Bundled build profile missing'
grep -Fq 'caddy validate --config /etc/caddy/Caddyfile' "$DOCKER_CALLS" || fail 'Caddy validation missing'
if grep -Fq 'up -d' "$DOCKER_CALLS"; then fail 'Validation started services'; fi

sh stack.sh up >/dev/null
grep -Fq 'up -d --wait --wait-timeout 180' "$DOCKER_CALLS" || fail 'Startup does not wait'
[ "$(cat .state/deployed-mode)" = bundled ] || fail 'Missing deployed-mode marker'
printf '\nTRAEFIK_MODE=external\n' >> .env
reject up
sh stack.sh down >/dev/null
[ ! -e .state/deployed-mode ] || fail 'Down retained deployed-mode marker'
cmp .state/credentials "$work/credentials" || fail 'Down changed credentials'
if grep -Eq 'down .*--volumes|down .*-v' "$DOCKER_CALLS"; then fail 'Down deletes volumes'; fi

: > "$DOCKER_CALLS"
export MISSING_NETWORK=true
reject up
if grep -Fq 'network create' "$DOCKER_CALLS"; then fail 'External mode created a network'; fi
export MISSING_NETWORK=false
: > "$DOCKER_CALLS"
sh stack.sh up >/dev/null
if grep -Fq -- '--profile bundled' "$DOCKER_CALLS"; then fail 'External startup enabled bundled Traefik'; fi
cmp .state/credentials "$work/credentials" || fail 'External deployment changed credentials'
if grep -Fq "$password" "$DOCKER_CALLS"; then fail 'Password exposed in Docker arguments'; fi
printf 'PASS: generation, persistence, validation, lifecycle and external mode\n'
