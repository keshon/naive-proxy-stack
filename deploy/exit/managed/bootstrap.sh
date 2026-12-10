#!/bin/sh
set -eu
umask 077

fail() { printf '%s\n' "$*" >&2; exit 1; }
root=$(CDPATH='' cd -- "$(dirname -- "$0")/../../.." && pwd)
cd "$root"

IFS= read -r node && IFS= read -r source && IFS= read -r token &&
    IFS= read -r public_key || fail 'Expected node ID, policy URL, token and public key on stdin'
printf '%s\n' "$node" | grep -Eq '^[a-z][a-z0-9-]{0,62}$' || fail 'Invalid node ID'
printf '%s\n' "$source" | grep -Eq "^https://[a-zA-Z0-9.-]+/exit-policy/$node$" || fail 'Invalid policy URL'
for value in "$token" "$public_key"; do
    printf '%s\n' "$value" | grep -Eq '^[a-f0-9]{64}$' || fail 'Invalid registration token or public key'
done

tls=${EXIT_TLS_DIR:-"$root/tls"}
[ -s "$tls/cert.pem" ] && [ -s "$tls/key.pem" ] || fail 'Set EXIT_TLS_DIR to a directory containing cert.pem and key.pem'
tls=$(CDPATH='' cd -- "$tls" && pwd)
bind=${EXIT_BIND:-127.0.0.1}
printf '%s\n' "$bind" | grep -Eq '^[0-9.]+$' || fail 'Set EXIT_BIND to the serving IPv4 address'
case "$root:$tls" in *[!a-zA-Z0-9/_:.,-]*) fail 'Checkout and TLS paths must use letters, digits, or /_.,:-' ;; esac

dir=data/node-policy
for path in data "$dir" .env.node "$dir/public.key"; do
    [ ! -L "$path" ] || fail "Refusing a symbolic link at $path"
done
mkdir -p "$dir"
work=$(mktemp -d "$root/.exit-bootstrap.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
printf '%s\n' "$public_key" > "$work/public.key"
printf 'EXIT_NODE_ID=%s\nEXIT_NODE_POLICY_URL=%s\nEXIT_NODE_TOKEN=%s\n' "$node" "$source" "$token" > "$work/node.env"
printf 'EXIT_NODE_ENV_FILE=%s\nEXIT_PUBLIC_KEY=%s\nEXIT_TLS_DIR=%s\nEXIT_BIND=%s\n' \
    "$root/.env.node" "$root/$dir/public.key" "$tls" "$bind" >> "$work/node.env"
check_existing() {
    if [ -e "$2" ] && ! cmp -s "$1" "$2"; then
        fail "Existing $2 differs. Keep the existing registration and use its Compose configuration."
    fi
}
check_existing "$work/node.env" .env.node
check_existing "$work/public.key" "$dir/public.key"
EXIT_NODE_ENV_FILE="$work/node.env" docker compose --env-file "$work/node.env" -f deploy/exit/managed/compose.yaml config --quiet
if [ ! -e "$dir/public.key" ]; then ln "$work/public.key" "$dir/public.key"; fi
if [ ! -e .env.node ]; then ln "$work/node.env" .env.node; fi
docker compose --env-file .env.node -f deploy/exit/managed/compose.yaml up -d --build
