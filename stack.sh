#!/bin/sh
set -eu
umask 077
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
cd "$ROOT"
die() { printf 'Error: %s\n' "$*" >&2; exit 1; }
usage() {
    printf '%s\n' 'Usage: sh stack.sh [setup|generate|validate|up|down|status|logs|client|check]' \
        '  setup     Prompt for initial settings, build and start (default).' \
        '  generate  Prepare private credentials and client files without Docker.' \
        '  validate  Build image, validate Compose and Caddy; do not start services.' \
        '  up        Build, validate and start configured services.' \
        '  down      Stop this project; preserve certificates and credentials.' \
        '  client    Regenerate private client files; print their paths only.' \
        '  check     Check the public HTTPS site; not an authenticated tunnel test.'
}
action=${1:-setup}
[ "$#" -le 1 ] || die 'Expected one command'
case "$action" in
    setup|generate|validate|up|down|status|logs|client|check) ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; exit 1 ;;
esac

load_env() {
    [ -f .env ] || return 0
    while IFS= read -r line || [ -n "$line" ]; do
        line=$(printf '%s' "$line" | tr -d '\r' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
        case "$line" in ''|'#'*) continue ;; esac
        case "$line" in *=*) ;; *) die '.env requires KEY=value lines' ;; esac
        key=${line%%=*}; value=${line#*=}
        case "$key" in
            NAIVE_DOMAIN|ACME_EMAIL|TRAEFIK_MODE|PROXY_NETWORK|HTTP_ENTRYPOINT|HTTPS_ENTRYPOINT|TRAEFIK_IMAGE|TZ) ;;
            *) die "Unknown .env setting: $key" ;;
        esac
        # Deliberately no sourcing, expansion, quoted strings or inline comments.
        export "$key=$value"
    done < .env
}

defaults() {
    : "${NAIVE_DOMAIN:=}" "${ACME_EMAIL:=}" "${TRAEFIK_MODE:=bundled}"
    : "${PROXY_NETWORK:=proxy}" "${HTTP_ENTRYPOINT:=http}" "${HTTPS_ENTRYPOINT:=https}"
    : "${TRAEFIK_IMAGE:=traefik:v3.7.17}" "${TZ:=Europe/Moscow}"
}

validate_settings() {
    [ "${#NAIVE_DOMAIN}" -le 253 ] || die 'Hostname is too long'
    printf '%s\n' "$NAIVE_DOMAIN" | grep -Eq '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$' ||
        die 'NAIVE_DOMAIN must be a lowercase public DNS hostname'
    printf '%s\n' "$ACME_EMAIL" | grep -Eq '^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}$' ||
        die 'Set a valid ACME_EMAIL'
    case "$TRAEFIK_MODE" in bundled|external) ;; *) die 'TRAEFIK_MODE must be bundled or external' ;; esac
    for identifier in "$PROXY_NETWORK" "$HTTP_ENTRYPOINT" "$HTTPS_ENTRYPOINT"; do
        printf '%s\n' "$identifier" | grep -Eq '^[a-zA-Z0-9][a-zA-Z0-9_.-]*$' || die 'Invalid network or entrypoint name'
    done
    [ "$HTTP_ENTRYPOINT" != "$HTTPS_ENTRYPOINT" ] || die 'HTTP and HTTPS entrypoints must differ'
    if [ "$TRAEFIK_MODE" = bundled ]; then
        [ "$HTTP_ENTRYPOINT:$HTTPS_ENTRYPOINT" = http:https ] || die 'Bundled Traefik uses http and https entrypoints'
    fi
    printf '%s\n' "$TRAEFIK_IMAGE" | grep -Eq '^[a-zA-Z0-9][a-zA-Z0-9_./:@-]*$' || die 'Invalid TRAEFIK_IMAGE'
    printf '%s\n' "$TZ" | grep -Eq '^[A-Za-z0-9_+/-]+$' || die 'Invalid TZ'
    export NAIVE_DOMAIN ACME_EMAIL TRAEFIK_MODE PROXY_NETWORK HTTP_ENTRYPOINT HTTPS_ENTRYPOINT TRAEFIK_IMAGE TZ
}

configure() {
    if [ ! -f .env ]; then
        if [ -z "$NAIVE_DOMAIN" ]; then
            printf 'Public hostname (for example notes.example.com): '
            IFS= read -r NAIVE_DOMAIN || die 'Set NAIVE_DOMAIN for unattended setup'
        fi
        if [ -z "$ACME_EMAIL" ]; then
            printf 'Certificate contact email: '
            IFS= read -r ACME_EMAIL || die 'Set ACME_EMAIL for unattended setup'
        fi
        validate_settings
        config_tmp=$(mktemp "$ROOT/.env.XXXXXX")
        {
            printf 'NAIVE_DOMAIN=%s\nACME_EMAIL=%s\nTRAEFIK_MODE=%s\n' "$NAIVE_DOMAIN" "$ACME_EMAIL" "$TRAEFIK_MODE"
            printf 'PROXY_NETWORK=%s\nHTTP_ENTRYPOINT=%s\nHTTPS_ENTRYPOINT=%s\n' "$PROXY_NETWORK" "$HTTP_ENTRYPOINT" "$HTTPS_ENTRYPOINT"
            printf 'TRAEFIK_IMAGE=%s\nTZ=%s\n' "$TRAEFIK_IMAGE" "$TZ"
        } > "$config_tmp"
        mv "$config_tmp" .env
    fi
}

credentials() {
    [ ! -L .state ] && [ ! -L clients ] || die 'Private directories must not be symlinks'
    mkdir -p .state clients
    chmod 700 .state clients
    if [ ! -e .state/credentials ]; then
        [ ! -e .state/auth.caddy ] || die 'auth.caddy exists without credentials; restore matching credentials from backup'
        username="u$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
        password=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')
        [ "${#username}:${#password}" = 17:64 ] || die 'Could not generate credentials'
        credential_tmp=$(mktemp "$ROOT/.state/credentials.XXXXXX")
        printf '%s\n%s\n' "$username" "$password" > "$credential_tmp"
        mv "$credential_tmp" .state/credentials
    fi
    [ ! -L .state/credentials ] && [ ! -L .state/auth.caddy ] || die 'Credential files must not be symlinks'
    username=$(sed -n '1p' .state/credentials)
    password=$(sed -n '2p' .state/credentials)
    printf '%s\n' "$username" | grep -Eq '^u[0-9a-f]{16}$' || die 'Invalid saved username'
    printf '%s\n' "$password" | grep -Eq '^[0-9a-f]{64}$' || die 'Invalid saved password'
    chmod 600 .state/credentials
    auth_tmp=$(mktemp "$ROOT/.state/auth.XXXXXX")
    printf 'basic_auth %s %s\n' "$username" "$password" > "$auth_tmp"
    mv "$auth_tmp" .state/auth.caddy
    client_tmp=$(mktemp "$ROOT/clients/.naive.XXXXXX")
    printf '{\n  "listen": "socks://127.0.0.1:1080",\n  "proxy": "https://%s:%s@%s"\n}\n' \
        "$username" "$password" "$NAIVE_DOMAIN" > "$client_tmp"
    mv "$client_tmp" clients/naive.json
    link_tmp=$(mktemp "$ROOT/clients/.link.XXXXXX")
    printf 'naive+https://%s:%s@%s:443#NaiveProxy\n' "$username" "$password" "$NAIVE_DOMAIN" > "$link_tmp"
    mv "$link_tmp" clients/share-link.txt
    printf 'Private client files: %s/clients/naive.json and share-link.txt\n' "$ROOT"
}

docker_required() {
    command -v docker >/dev/null 2>&1 || die 'Install Docker Engine and Compose v2 first; see docs/running.md'
    docker compose version >/dev/null 2>&1 || die 'Docker Compose v2 is required'
    docker info >/dev/null 2>&1 || die 'Docker daemon is unavailable or your user cannot access it'
}

compose() {
    if [ "$TRAEFIK_MODE" = bundled ]; then set -- --profile bundled "$@"; fi
    # Ignore an inherited COMPOSE_FILE or implicit override from another project.
    docker compose --project-directory "$ROOT" --env-file "$ROOT/.env" -p naive-proxy-stack \
        -f "$ROOT/compose.yaml" "$@"
}

prepare_network() {
    if ! docker network inspect "$PROXY_NETWORK" >/dev/null 2>&1; then
        [ "$TRAEFIK_MODE" = bundled ] || die 'External proxy network does not exist; set PROXY_NETWORK to the existing network'
        docker network create "$PROXY_NETWORK" >/dev/null
    fi
}

validate_caddy() {
    # No published ports and no certificate issuance during configuration validation.
    compose run --rm --no-deps naive caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile
}

load_env
defaults
if [ "$action" = setup ] || [ "$action" = generate ]; then configure; fi
[ -f .env ] || die 'Run sh stack.sh setup or copy .env.example to .env'
validate_settings

case "$action" in
    setup|generate|client|validate|up)
        [ ! -L .state ] || die '.state must not be a symlink'
        mkdir -p .state
        mkdir .state/lock 2>/dev/null || die 'Another setup is running (or remove a stale .state/lock after checking)'
        trap 'rmdir "$ROOT/.state/lock"' EXIT
        credentials
        ;;
esac

case "$action" in
    generate|client) exit 0 ;;
    check)
        command -v curl >/dev/null 2>&1 || die 'curl is required'
        curl --fail --silent --show-error --connect-timeout 10 --max-time 30 "https://$NAIVE_DOMAIN/" >/dev/null
        printf 'Public HTTPS site responds with a trusted certificate. Test the authenticated tunnel from your client separately.\n'
        exit 0
        ;;
esac

docker_required
compose config --quiet
case "$action" in
    setup|up|validate)
        if [ "$action" != validate ] && [ -f .state/deployed-mode ] &&
            [ "$(cat .state/deployed-mode)" != "$TRAEFIK_MODE" ]; then
            die 'Stop the previous deployment with sh stack.sh down before switching TRAEFIK_MODE'
        fi
        prepare_network
        [ ! -L data ] && [ ! -L data/caddy ] && [ ! -L data/config ] || die 'Data directories must not be symlinks'
        mkdir -p data/caddy data/config
        chmod 700 data data/caddy data/config
        compose build naive
        validate_caddy
        [ "$action" != validate ] || exit 0
        compose up -d --wait --wait-timeout 180
        printf '%s\n' "$TRAEFIK_MODE" > .state/deployed-mode
        printf 'Containers are healthy. Certificate issuance may still be in progress.\nRun: sh stack.sh check\n'
        ;;
    down)
        compose --profile bundled down
        rm -f .state/deployed-mode
        ;;
    status) compose ps ;;
    logs) compose logs --tail 100 ;;
esac
