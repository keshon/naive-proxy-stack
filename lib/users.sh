#!/bin/sh
# Registry rows are name:login:password; only validated values reach config files.
user_backup=
users_running=false

valid_user_name() {
    case "$1" in ''|[!a-z]*|*[!a-z0-9_-]*) return 1 ;; esac
    [ "${#1}" -le 32 ]
}

users_validate() {
    [ -s "$1" ] || die 'The user registry must contain at least one user'
    awk -F: 'NF != 3 {exit 1}' "$1" || die 'Invalid user registry row'
    seen_names=' '
    seen_logins=' '
    while IFS=: read -r name login secret extra || [ -n "$name$login$secret$extra" ]; do
        valid_user_name "$name" || die 'Invalid name in user registry'
        printf '%s\n' "$login" | grep -Eq '^u[0-9a-f]{16}$' || die 'Invalid saved login'
        printf '%s\n' "$secret" | grep -Eq '^[0-9a-f]{64}$' || die 'Invalid saved password'
        [ -z "$extra" ] || die 'Invalid user registry row'
        case "$seen_names" in *" $name "*) die 'Duplicate user name in registry' ;; esac
        case "$seen_logins" in *" $login "*) die 'Duplicate login in registry' ;; esac
        seen_names="$seen_names$name "
        seen_logins="$seen_logins$login "
    done < "$1"
}

new_login() {
    login="u$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
    secret=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')
    [ "${#login}:${#secret}" = 17:64 ] || die 'Could not generate credentials'
}

users_prepare() {
    [ ! -L clients ] && [ ! -L .state/users ] && [ ! -L .state/credentials ] &&
        [ ! -L .state/auth.caddy ] || die 'Private paths must not be symlinks'
    mkdir -p clients
    chmod 700 .state clients
    if [ ! -e .state/users ]; then
        if [ -f .state/credentials ]; then
            login=$(sed -n '1p' .state/credentials)
            secret=$(sed -n '2p' .state/credentials)
            [ "$(wc -l < .state/credentials | tr -d ' ')" = 2 ] || die 'Invalid legacy credentials'
        else
            [ ! -e .state/auth.caddy ] || die 'Authentication config exists without a user registry; restore from backup'
            new_login
        fi
        registry_tmp=$(mktemp "$ROOT/.state/users.XXXXXX")
        printf 'default:%s:%s\n' "$login" "$secret" > "$registry_tmp"
        users_validate "$registry_tmp"
        mv "$registry_tmp" .state/users
    fi
    users_validate .state/users
    chmod 600 .state/users
    # Remove the obsolete single-user store only after a valid registry exists.
    rm -f .state/credentials
    for directory in clients/*/; do
        [ -d "$directory" ] || continue
        [ ! -L "${directory%/}" ] || die 'Client directories must not be symlinks'
    done
}

write_client() {
    target=$1
    client_tmp=$(mktemp "$target/.naive.XXXXXX")
    printf '{\n  "listen": "socks://127.0.0.1:1080",\n  "proxy": "https://%s:%s@%s"\n}\n' \
        "$login" "$secret" "$NAIVE_DOMAIN" > "$client_tmp"
    mv "$client_tmp" "$target/naive.json"
    link_tmp=$(mktemp "$target/.link.XXXXXX")
    printf 'naive+https://%s:%s@%s:443#NaiveProxy-%s\n' "$login" "$secret" "$NAIVE_DOMAIN" "$name" > "$link_tmp"
    mv "$link_tmp" "$target/share-link.txt"
    if [ -n "$RELAY_ADDRESS" ]; then
        link_tmp=$(mktemp "$target/.link.XXXXXX")
        printf 'naive+https://%s:%s@%s:443?sni=%s#NaiveProxy-%s-2hop\n' \
            "$login" "$secret" "$RELAY_ADDRESS" "$NAIVE_DOMAIN" "$name" > "$link_tmp"
        mv "$link_tmp" "$target/share-link-2hop.txt"
    else
        rm -f "$target/share-link-2hop.txt"
    fi
}

users_generate() {
    auth_tmp=$(mktemp "$ROOT/.state/auth.XXXXXX")
    while IFS=: read -r name login secret; do
        printf 'basic_auth %s %s\n' "$login" "$secret" >> "$auth_tmp"
        mkdir -p "clients/$name"
        chmod 700 "clients/$name"
        write_client "$ROOT/clients/$name"
        # Keep old paths working for existing deployments until default is removed.
        if [ "$name" = default ]; then write_client "$ROOT/clients"; fi
    done < .state/users
    # Keep the live bind mount on the same inode when credentials are unchanged.
    if cmp -s "$auth_tmp" .state/auth.caddy; then
        rm -f "$auth_tmp"
    else
        mv "$auth_tmp" .state/auth.caddy
    fi
    for directory in clients/*/; do
        [ -d "$directory" ] || continue
        folder=${directory%/}; folder=${folder##*/}
        valid_user_name "$folder" || continue
        if ! grep -q "^$folder:" .state/users; then
            rm -f "$directory/naive.json" "$directory/share-link.txt" "$directory/share-link-2hop.txt"
            rmdir "$directory" 2>/dev/null || :
        fi
    done
    if ! grep -q '^default:' .state/users; then
        rm -f clients/naive.json clients/share-link.txt clients/share-link-2hop.txt
    fi
}

users_restart() {
    # Recreate so Docker remounts the atomically replaced auth.caddy inode.
    compose up -d --no-deps --force-recreate --wait --wait-timeout 180 naive
}

users_cleanup() {
    result=$?
    if [ -n "$user_backup" ]; then
        mv "$user_backup" "$ROOT/.state/users"
        users_generate || printf 'Could not regenerate restored client files; run sh stack.sh client.\n' >&2
        if [ "$users_running" = true ]; then
            users_restart || printf 'Could not restart restored Caddy; run sh stack.sh up.\n' >&2
        fi
        printf 'User change failed; previous credentials restored.\n' >&2
    fi
    rmdir "$ROOT/.state/lock"
    exit "$result"
}

users_command() {
    if [ "$user_action" = list ]; then
        printf 'USER\n'
        cut -d: -f1 .state/users
        return
    fi
    valid_user_name "$user_name" || die 'Use a name of 1-32 lowercase letters, digits, underscores or hyphens, starting with a letter'
    case "$user_action" in
        add)
            if grep -q "^$user_name:" .state/users; then die "User already exists: $user_name"; fi
            ;;
        remove|link)
            grep -q "^$user_name:" .state/users || die "Unknown user: $user_name"
            ;;
    esac
    if [ "$user_action" = link ]; then
        users_generate
        cat "clients/$user_name/share-link.txt"
        if [ -n "$RELAY_ADDRESS" ]; then
            cat "clients/$user_name/share-link-2hop.txt"
        fi
        return
    fi
    if [ "$user_action" = remove ]; then
        [ "$(wc -l < .state/users | tr -d ' ')" -gt 1 ] || die 'Cannot remove the last user'
    fi
    if [ -f .state/deployed-mode ]; then
        [ "$(cat .state/deployed-mode)" = "$TRAEFIK_MODE" ] || die 'Restore the deployed TRAEFIK_MODE or stop the stack before editing users'
        docker_required
        running_id=$(compose ps --status running -q naive) || die 'Could not inspect running Caddy'
        if [ -n "$running_id" ]; then users_running=true; fi
    fi
    candidate=$(mktemp "$ROOT/.state/users.XXXXXX")
    if [ "$user_action" = add ]; then
        cp .state/users "$candidate"
        new_login
        printf '%s:%s:%s\n' "$user_name" "$login" "$secret" >> "$candidate"
    else
        grep -v "^$user_name:" .state/users > "$candidate"
    fi
    users_validate "$candidate"
    user_backup=$(mktemp "$ROOT/.state/rollback.XXXXXX")
    cp .state/users "$user_backup"
    mv "$candidate" .state/users
    users_generate
    if [ "$users_running" = true ]; then
        validate_caddy
        users_restart
    fi
    rm -f "$user_backup"
    user_backup=
    if [ "$user_action" = add ]; then
        printf 'Added %s. Private exports: clients/%s/\n' "$user_name" "$user_name"
    else
        printf 'Removed %s and its generated client files.\n' "$user_name"
    fi
    if [ "$users_running" = true ]; then
        printf 'Applied to Caddy. Existing connections may reconnect.\n'
    else
        printf 'Saved locally. Run sh stack.sh up to apply when the server is ready.\n'
    fi
}
