# One normalized row per route, including the legacy relay when configured.
routes_load() {
    route_file=${1:-routes.conf}
    if [ "$#" -eq 0 ] && { [ -e .state/routes.conf ] || [ -L .state/routes.conf ]; }; then
        route_file=.state/routes.conf
    fi
    [ ! -L "$route_file" ] || die 'Route configuration must not be a symlink'
    if [ -e "$route_file" ]; then
        [ -f "$route_file" ] || die 'Route configuration must be a regular file'
    else
        route_file=/dev/null
    fi
    routes=$(
        awk -v legacy="$RELAY_ADDRESS" '
            function endpoint(value, parts, ip, n, i, port) {
                n=split(value, parts, ":")
                if (n > 2 || split(parts[1], ip, /[.]/) != 4) return ""
                for (i=1; i<=4; i++)
                    if (ip[i] !~ /^[0-9]+$/ || length(ip[i])>3 || ip[i]>255 || ip[i] ~ /^0[0-9]/) return ""
                port=n==2 ? parts[2] : "443"
                if (port !~ /^[1-9][0-9]*$/ || length(port)>5 || port>65535) return ""
                return parts[1] ":" port
            }
            { sub(/\r$/, ""); sub(/^[[:space:]]+/, "") }
            /^# label / {
                id=$3
                if (NF<4 || id !~ /^[a-z][a-z0-9-]*$/ || length(id)>32 || labels[id]++) exit 1
                value=$0
                sub(/^# label [a-z0-9-]+ +/, "", value)
                if (length(value)>192 || value ~ /[[:cntrl:]]/) exit 1
                next
            }
            /^#/ || NF==0 {next}
            {
                if (NF<2 || NF>9 || $1 !~ /^[a-z][a-z0-9-]*$/ || length($1)>32 ||
                    $1=="direct" || $1=="routes" || names[$1]++) exit 1
                row=$1
                previous=""
                for (i=2; i<=NF; i++) {
                    hop=endpoint($i)
                    if (hop=="" || visited[NR,hop]++) exit 1
                    if (i==2 && entries[hop]++) exit 1
                    if (previous!="") {
                        if (previous in downstream && downstream[previous]!=hop) exit 1
                        downstream[previous]=hop
                    }
                    previous=hop
                    row=row " " hop
                }
                if (previous in downstream && downstream[previous]!="exit") exit 1
                downstream[previous]="exit"
                rows[$1]=row
                order[++count]=$1
            }
            END {
                if (!("relay" in rows) && legacy != "") {
                    entry=legacy ":443"
                    if (entries[entry] || (entry in downstream && downstream[entry]!="exit")) exit 1
                    rows["relay"]="relay " entry
                }
                if ("relay" in rows) print rows["relay"]
                for (j=1; j<=count; j++)
                    if (order[j]!="relay") print rows[order[j]]
                for (id in labels)
                    if (id!="direct" && id!="relay" && !(id in names)) exit 1
            }
        ' "$route_file"
    ) || die 'Invalid routes.conf: check route IDs, endpoints, loops and shared relay next hops'
    relay_endpoint=$(printf '%s\n' "$routes" | awk '$1=="relay" {print $2; exit}')
    route_labels=$(awk '
        { sub(/\r$/, ""); sub(/^[[:space:]]+/, "") }
        /^# label / {
            id=$3; sub(/^# label [a-z0-9-]+ +/, ""); printf "%s\t%s\n",id,$0
        }' "$route_file")
}

route_links() {
    if route_allowed direct; then
        share_link direct
        if [ "${EXIT_LAB:-off}" = on ]; then
            profile_host=127.0.0.1
            if [ "${EXIT_LAB_PUBLIC:-off}" = on ]; then profile_host=$NAIVE_DOMAIN; fi
            printf 'trojan://%s@%s:18443?sni=%s#Trojan-lab\n' "$secret" "$profile_host" "$NAIVE_DOMAIN"
            printf 'anytls://%s@%s:18444?sni=%s#AnyTLS-lab\n' "$secret" "$profile_host" "$NAIVE_DOMAIN"
            printf 'hysteria2://%s@%s:18445?sni=%s#Hysteria2-lab\n' "$secret" "$profile_host" "$NAIVE_DOMAIN"
        fi
    fi
    [ -n "$routes" ] || return 0
    while read -r route_id entry following; do
        route_allowed "$route_id" || continue
        share_link "$route_id" "$entry"
    done <<EOF
$routes
EOF
}

route_display_label() {
    printf '%s\n' "$route_labels" | awk -F '\t' -v id="$1" '$1==id {print $2; exit}'
}

route_label_fragment() {
    [ -n "$route_labels" ] || return 0
    label=$(route_display_label "$1")
    [ -n "$label" ] || return 0
    printf '%s' "$label" | od -An -v -tx1 | awk '{for (i=1;i<=NF;i++) printf "%%%s", toupper($i)}'
}

route_command() {
    op=$1
    id=$2
    new_label=$3
    shift 3
    case "$id" in ''|[!a-z]*|*[!a-z0-9-]*|routes) die 'Invalid route ID' ;; esac
    [ "${#id}" -le 32 ] || die 'Invalid route ID'
    # Keep records one line each, and keep TSV delimiters out of display names.
    case "$new_label" in ''|*[[:cntrl:]]*) die 'Invalid route display name' ;; esac
    [ "${#new_label}" -le 192 ] || die 'Invalid route display name'
    if [ "$id" = direct ]; then
        exists=true
    else
        exists=false
        if printf '%s\n' "$routes" | awk -v id="$id" '$1==id {found=1} END {exit !found}'; then exists=true; fi
    fi
    case "$op" in
        create) [ "$exists" = false ] || die 'Route ID already exists'
                [ "$id" != relay ] && [ "$#" -gt 0 ] || die 'A new route needs an entry endpoint' ;;
        edit) [ "$exists" = true ] || die 'Unknown route'
              [ "$id" != direct ] && [ "$#" -gt 0 ] || die 'Direct always connects to the exit' ;;
        rename) [ "$exists" = true ] && [ "$#" -eq 0 ] || die 'Unknown route or unexpected endpoints' ;;
    esac
    for hop do
        case "$hop" in ''|*[!0-9.:]*) die 'Invalid relay endpoint' ;; esac
    done

    route_candidate=$(mktemp "$ROOT/.state/routes.XXXXXX")
    row=$id
    for hop do row="$row $hop"; done
    awk -v id="$id" -v op="$op" -v row="$row" '
        $1=="#" && $2=="label" && $3==id {next}
        op=="edit" && $1==id {print row; replaced=1; next}
        {print}
        END {if (op=="create" || (op=="edit" && !replaced)) print row}
    ' "$route_file" > "$route_candidate"
    # The first edit can move the legacy path into managed state without changing its link fragment.
    if [ "$op:$id:$new_label" != 'edit:relay:Two-hop' ] || [ -n "$(route_display_label relay)" ]; then
        printf '# label %s %s\n' "$id" "$new_label" >> "$route_candidate"
    fi
    routes_load "$route_candidate"
    route_exports_dirty=true
    users_generate .state/users
    mv "$route_candidate" .state/routes.conf
    route_candidate=
    route_exports_dirty=false
}
