#!/bin/sh
# Legacy rows end at password. New rows add enabled/disabled and an optional creation date subscription token, and allowed route IDs.
candidate=
route_candidate=
route_exports_dirty=false

valid_user_name() {
    case "$1" in ''|[!a-z]*|*[!a-z0-9_-]*) return 1 ;; esac
    [ "${#1}" -le 32 ]
}

users_validate() {
    [ -s "$1" ] || die 'The user registry must contain at least one user'
    awk -F: '
        NF == 3 {next}
        (NF != 5 && NF != 6 && NF != 7) || ($4 != "enabled" && $4 != "disabled") {exit 1}
        NF == 7 {
            n=split($7, ids, ",")
            if (!n) exit 1
            for (i=1; i<=n; i++) {
                if (ids[i] !~ /^[a-z][a-z0-9-]*$/ || length(ids[i])>32 || seen_route[NR,ids[i]]++) exit 1
            }
        }
        $5 != "" && $5 !~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]$/ {exit 1}
    ' "$1" || die 'Invalid user registry row'
    awk -F: '$4 != "disabled" {active=1} END {exit !active}' "$1" ||
        die 'Keep at least one enabled user'
    seen_names=' '
    seen_tokens=' '
    seen_logins=' '
    while IFS=: read -r name login secret state created token allowed_routes || [ -n "$name$login$secret$state$created$token$allowed_routes" ]; do
        valid_user_name "$name" || die 'Invalid name in user registry'
        printf '%s\n' "$login" | grep -Eq '^u[0-9a-f]{16}$' || die 'Invalid saved login'
        printf '%s\n' "$secret" | grep -Eq '^[0-9a-f]{64}$' || die 'Invalid saved password'
        if [ -n "$token" ]; then
            printf '%s\n' "$token" | grep -Eq '^[0-9a-f]{64}$' || die 'Invalid subscription token'
            case "$seen_tokens" in *" $token "*) die 'Duplicate subscription token' ;; esac
            seen_tokens="$seen_tokens$token "
        fi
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
        created=
        if [ -f .state/credentials ]; then
            login=$(sed -n '1p' .state/credentials)
            secret=$(sed -n '2p' .state/credentials)
            [ "$(wc -l < .state/credentials | tr -d ' ')" = 2 ] || die 'Invalid legacy credentials'
        else
            [ ! -e .state/auth.caddy ] || die 'Authentication config exists without a user registry; restore from backup'
            new_login
            created=$(date -u +%F)
        fi
        registry_tmp=$(mktemp "$ROOT/.state/users.XXXXXX")
        if [ -n "$created" ]; then
            printf 'default:%s:%s:enabled:%s\n' "$login" "$secret" "$created" > "$registry_tmp"
        else
            printf 'default:%s:%s\n' "$login" "$secret" > "$registry_tmp"
        fi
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

route_allowed() {
    [ -n "$allowed_routes" ] || return 0
    case ",$allowed_routes," in *",$1,"*) return 0 ;; esac
    return 1
}

share_link() {
    if [ "${EXIT_LAB:-off}:$1" = on:direct ]; then
        host=127.0.0.1 port=18446
        if [ "${EXIT_LAB_PUBLIC:-off}" = on ]; then host=$NAIVE_DOMAIN port=443; fi
        printf 'naive+https://%s:%s@%s:%s?sni=%s#NaiveProxy-lab\n' "$login" "$secret" "$host" "$port" "$NAIVE_DOMAIN"
        return
    fi
    fragment=$(route_label_fragment "$1")
    if [ -n "$fragment" ]; then
        if [ "$1" = direct ]; then
            printf 'naive+https://%s:%s@%s:443#%s\n' "$login" "$secret" "$NAIVE_DOMAIN" "$fragment"
        else
            printf 'naive+https://%s:%s@%s?sni=%s#%s\n' "$login" "$secret" "$2" "${3:-$NAIVE_DOMAIN}" "$fragment"
        fi
        return
    fi
    case "$1" in
        direct) printf 'naive+https://%s:%s@%s:443#NaiveProxy-%s\n' "$login" "$secret" "$NAIVE_DOMAIN" "$name" ;;
        relay) printf 'naive+https://%s:%s@%s?sni=%s#NaiveProxy-%s-2hop\n' "$login" "$secret" "$2" "${3:-$NAIVE_DOMAIN}" "$name" ;;
        *) printf 'naive+https://%s:%s@%s?sni=%s#NaiveProxy-%s-via-%s\n' "$login" "$secret" "$2" "${3:-$NAIVE_DOMAIN}" "$name" "$1" ;;
    esac
}

subscription_feed() {
    IFS= read -r token || exit 1
    printf '%s\n' "$token" | grep -Eq '^[0-9a-f]{64}$' || exit 1
    account=$(printf '%s\n' "$token" | awk -F: 'NR == 1 {token=$0; next}
        NF >= 6 && ("t" $6) == ("t" token) && $4 == "enabled" {print; exit}' - .state/users)
    [ -n "$account" ] || exit 1
    IFS=: read -r name login secret state created token allowed_routes <<EOF
$account
EOF
    route_links
}

replace_user_registry() {
    if [ "$(id -u)" = 0 ]; then
        chown --reference=.state/users "$1" || die 'Could not preserve the registry owner'
    fi
    mv "$1" .state/users
}

subscription_host() {
    if [ "${EXIT_LAB:-off}:${EXIT_LAB_PUBLIC:-off}" = on:off ]; then printf '%s:18446' "$NAIVE_DOMAIN"; return; fi
    printf '%s' "$NAIVE_DOMAIN"
}

subscription_command() {
    token=$(awk -F: -v user="$user_name" '$1 == user {print $6; exit}' .state/users)
    if [ "$user_action" != subscription-revoke ]; then
        user_enabled "$user_name" || die "User is disabled: $user_name"
    fi
    case "$user_action:$token" in
        subscription:?*) printf 'https://%s/subscriptions/%s\n' "$(subscription_host)" "$token"; return ;;
        subscription-revoke:) return ;;
    esac
    replacement=
    if [ "$user_action" != subscription-revoke ]; then
        replacement=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')
        [ "${#replacement}" -eq 64 ] || die 'Could not generate subscription token'
    fi
    candidate=$(mktemp "$ROOT/.state/users.XXXXXX")
    # Read the token from stdin so it is absent from process arguments.
    printf '%s\n' "$replacement" | awk -F: -v OFS=: -v user="$user_name" '
        NR == 1 {token=$0; next}
        $1 == user {if (NF == 3) $4="enabled"; $6=token}
        {print}' - .state/users > "$candidate"
    users_validate "$candidate"
    replace_user_registry "$candidate"
    candidate=
    if [ -n "$replacement" ]; then
        printf 'https://%s/subscriptions/%s\n' "$(subscription_host)" "$replacement"
    fi
}

write_client() {
    target=$1
    if route_allowed direct; then
        client_tmp=$(mktemp "$target/.naive.XXXXXX") || return 1
        printf '{\n  "listen": "socks://127.0.0.1:1080",\n  "proxy": "https://%s:%s@%s"\n}\n' \
            "$login" "$secret" "$NAIVE_DOMAIN" > "$client_tmp" || return 1
        mv "$client_tmp" "$target/naive.json" || return 1
        link_tmp=$(mktemp "$target/.link.XXXXXX") || return 1
        share_link direct > "$link_tmp" || return 1
        mv "$link_tmp" "$target/share-link.txt" || return 1
    else
        rm -f "$target/naive.json" "$target/share-link.txt" || return 1
    fi
    if [ -n "$relay_endpoint" ] && route_allowed relay; then
        link_tmp=$(mktemp "$target/.link.XXXXXX") || return 1
        if relay_route_link relay "$relay_endpoint" > "$link_tmp"; then
            mv "$link_tmp" "$target/share-link-2hop.txt" || return 1
        else
            [ "$?" -eq 2 ] || return 1
            rm -f "$link_tmp" "$target/share-link-2hop.txt" || return 1
        fi
    else
        rm -f "$target/share-link-2hop.txt" || return 1
    fi
    for export_file in "$target"/share-link-route-*.txt; do
        [ -f "$export_file" ] || continue
        rm -f "$export_file" || return 1
    done
    if [ -n "$exit_routes" ]; then
        while read -r route_id node profile_host route_logins; do
            route_allowed "$route_id" && exit_route_granted "$route_logins" || continue
            link_tmp=$(mktemp "$target/.link.XXXXXX") || return 1
            exit_route_links "$route_id" "$profile_host" > "$link_tmp" || return 1
            mv "$link_tmp" "$target/share-link-route-$route_id.txt" || return 1
        done <<EOF
$exit_routes
EOF
    fi
    [ -n "$routes" ] || return 0
    while read -r route_id entry following; do
        [ "$route_id" != relay ] && route_allowed "$route_id" || continue
        link_tmp=$(mktemp "$target/.link.XXXXXX") || return 1
        if relay_route_link "$route_id" "$entry" > "$link_tmp"; then
            mv "$link_tmp" "$target/share-link-route-$route_id.txt" || return 1
        else
            [ "$?" -eq 2 ] || return 1
            rm -f "$link_tmp"
        fi
    done <<EOF
$routes
EOF
}

user_enabled() {
    awk -F: -v user="$1" '$1 == user && $4 != "disabled" {found=1} END {exit !found}' "${2:-.state/users}"
}

users_generate() (
    registry=$1
    while IFS=: read -r name login secret state created token allowed_routes || [ -n "$name$login$secret$state$created$token$allowed_routes" ]; do
        [ "$state" != disabled ] || continue
        mkdir -p "clients/$name" || exit 1
        chmod 700 "clients/$name" || exit 1
        write_client "$ROOT/clients/$name" || exit 1
        # Keep old paths working for existing deployments until default is removed.
        if [ "$name" = default ]; then write_client "$ROOT/clients" || exit 1; fi
    done < "$registry"
    for directory in clients/*/; do
        [ -d "$directory" ] || continue
        folder=${directory%/}; folder=${folder##*/}
        valid_user_name "$folder" || continue
        if ! user_enabled "$folder" "$registry"; then
            rm -f "$directory/naive.json" "$directory/share-link.txt" "$directory/share-link-2hop.txt" "$directory"/share-link-route-*.txt || exit 1
            rmdir "$directory" 2>/dev/null || :
        fi
    done
    if ! user_enabled default "$registry"; then
        rm -f clients/naive.json clients/share-link.txt clients/share-link-2hop.txt clients/share-link-route-*.txt || exit 1
    fi
)

users_cleanup() {
    result=$?
    if [ -n "$candidate" ]; then
        rm -f "$candidate" || printf 'Could not remove the unpublished registry candidate.\n' >&2
        users_generate .state/users || printf 'Could not restore client files; run sh ctl client.\n' >&2
    fi
    if [ -n "$route_candidate" ]; then
        rm -f "$route_candidate" || :
        if [ "$route_exports_dirty" = true ]; then
            (routes_load; users_generate .state/users) ||
                printf 'Could not restore route exports; run sh ctl client.\n' >&2
        fi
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
    if [ "$user_action" = details ] && [ "${3:-}" = --routes ]; then
        if [ -n "$relay_endpoint" ]; then printf 'relay:%s\n' "$ROUTE_ACCESS"; else printf 'direct:%s\n' "$ROUTE_ACCESS"; fi
        awk -F: '{print $1 ":" ($4 == "disabled" ? "disabled" : "enabled") ":" $5 ":" $7}' .state/users
        return
    fi
    if [ "$user_action" = details ]; then
        if [ -n "$relay_endpoint" ]; then printf 'relay\n'; else printf 'direct\n'; fi
        awk -F: '{print $1 ":" ($4 == "disabled" ? "disabled" : "enabled") ":" $5}' .state/users
        return
    fi
    valid_user_name "$user_name" || die 'Use a name of 1-32 lowercase letters, digits, underscores or hyphens, starting with a letter'
    case "$user_action" in
        add)
            if grep -q "^$user_name:" .state/users; then die "User already exists: $user_name"; fi
            ;;
        remove|link|rename|enable|disable|password-rotate|routes|subscription|subscription-rotate|subscription-revoke)
            grep -q "^$user_name:" .state/users || die "Unknown user: $user_name"
            ;;
    esac
    case "$user_action" in
        subscription|subscription-rotate|subscription-revoke) subscription_command; return ;;
    esac
    if [ "$user_action" = routes ]; then
        if [ -z "$selected_routes" ]; then
            awk -F: -v user="$user_name" '$1==user {print $7=="" ? "--all" : $7; exit}' .state/users
            return
        fi
        [ "$ROUTE_ACCESS" = on ] || [ "$selected_routes" = --all ] || die 'Enable trusted route ingress before restricting access'
        selected=
        if [ "$selected_routes" != --all ]; then
            for id in $selected_routes; do
                if [ "$id" != direct ]; then
                    route_exists "$id" || die "Unknown route: $id"
                fi
                case ",$selected," in *",$id,"*) die "Duplicate route: $id" ;; esac
                selected=${selected:+$selected,}$id
            done
            [ -n "$selected" ] || die 'Select at least one route'
        fi
    fi
    if [ "$user_action" = link ]; then
        user_enabled "$user_name" || die "User is disabled: $user_name"
        IFS=: read -r name login secret state created token allowed_routes <<EOF
$(awk -F: -v user="$user_name" '$1 == user {print; exit}' .state/users)
EOF
        [ -z "$profile_route" ] || route_allowed "$profile_route" || die "Route is not allowed: $profile_route"
        case "$profile_route" in
            direct) share_link direct ;;
            '') route_links ;;
            *)
                valid_user_name "$profile_route" || die 'Invalid route ID'
                spec=$(printf '%s\n' "$exit_routes" | awk -v id="$profile_route" '$1==id {print $3, $4; exit}')
                if [ -n "$spec" ]; then
                    exit_route_granted "${spec#* }" || die "Route is not allowed: $profile_route"
                    exit_route_links "$profile_route" "${spec%% *}"
                    return
                fi
                entry=$(printf '%s\n' "$routes" | awk -v id="$profile_route" '$1==id {print $2; exit}')
                [ -n "$entry" ] || die "Unknown route: $profile_route"
                relay_route_link "$profile_route" "$entry" || die "Route is not allowed: $profile_route" ;;
        esac
        return
    fi
    if [ "$user_action" = remove ]; then
        [ "$(wc -l < .state/users | tr -d ' ')" -gt 1 ] || die 'Cannot remove the last user'
    fi
    if [ "$user_action" = rename ]; then
        valid_user_name "$new_name" || die 'Invalid new username'
        [ "$user_name" != "$new_name" ] || return 0
        if grep -q "^$new_name:" .state/users; then die "User already exists: $new_name"; fi
    fi
    case "$user_action" in
        enable) if user_enabled "$user_name"; then return 0; fi ;;
        disable) if ! user_enabled "$user_name"; then return 0; fi ;;
    esac
    case "$user_action" in
        disable|remove)
            awk -F: -v user="$user_name" '$1 != user && $4 != "disabled" {found=1} END {exit !found}' .state/users ||
                die 'Keep at least one enabled user'
            ;;
    esac
    if [ "$user_action" != rename ] && [ -f .state/deployed-mode ] && [ ! -f .state/live-auth ]; then
        die 'Run sh ctl up once to activate live authorization before changing access'
    fi
    candidate=$(mktemp "$ROOT/.state/users.XXXXXX")
    case "$user_action" in
        routes)
            awk -F: -v OFS=: -v user="$user_name" -v selected="$selected" '
                $1==user {
                    if (NF==3) $4="enabled"
                    if (selected!="") $7=selected
                    else if (NF==7) {$7=""; NF=6}
                }
                {print}' .state/users > "$candidate"
            ;;
        add)
            cp .state/users "$candidate"
            new_login
            printf '%s:%s:%s:enabled:%s\n' "$user_name" "$login" "$secret" "$(date -u +%F)" >> "$candidate"
            ;;
        remove) grep -v "^$user_name:" .state/users > "$candidate" ;;
        rename)
            awk -F: -v OFS=: -v old="$user_name" -v new="$new_name" '$1 == old {$1=new} {print}' .state/users > "$candidate"
            ;;
        password-rotate)
            replacement=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')
            [ "${#replacement}" -eq 64 ] || die 'Could not generate replacement password'
            printf '%s\n' "$replacement" | awk -F: -v OFS=: -v user="$user_name" '
                NR==1 {password=$0; next}
                $1==user {$3=password}
                {print}' - .state/users > "$candidate"
            ;;
        enable|disable)
            awk -F: -v OFS=: -v user="$user_name" -v state="${user_action}d" \
                '$1 == user {$4=state; $5=$5} {print}' .state/users > "$candidate"
            ;;
    esac
    users_validate "$candidate"
    users_generate "$candidate"
    replace_user_registry "$candidate"
    candidate=
    case "$user_action" in
        add) printf 'Added %s. Private exports: clients/%s/\n' "$user_name" "$user_name" ;;
        remove) printf 'Removed %s and its generated client files.\n' "$user_name" ;;
        password-rotate) printf 'Replaced password for %s. Refresh their profiles.\n' "$user_name" ;;
        rename) printf 'Renamed %s to %s.\n' "$user_name" "$new_name" ;;
        enable|disable) printf '%s %sd.\n' "$user_name" "$user_action" ;;
    esac
}
