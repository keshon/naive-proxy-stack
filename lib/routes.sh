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
            /^# exit-route / {
                id=$3; node=$4; host=$5; logins=$6
                if (NF!=6 || id !~ /^[a-z][a-z0-9-]*$/ || length(id)>32 ||
                    id=="direct" || id=="relay" || id=="routes" || names[id]++ ||
                    node !~ /^[a-z][a-z0-9-]*$/ || length(node)>63 || exits[node]++ ||
                    host !~ /^[a-z0-9][a-z0-9.-]*[a-z0-9]$/ || length(host)>253 || host !~ /[.]/ || host ~ /[.][.]/ || hosts[host]++) exit 1
                n=split(logins, login, ",")
                if (!n) exit 1
                for (i=1; i<=n; i++)
                    if (login[i] !~ /^u[0-9a-f]+$/ || length(login[i])!=17 || seen_login[NR,login[i]]++) exit 1
                next
            }
            /^# node-label / {
                key=$3
                if (NF<4 || key !~ /^(exit:[a-z][a-z0-9-]*|relay:[0-9.]+:[0-9]+)$/ || node_labels[key]++) exit 1
                value=$0
                sub(/^# node-label [^ ]+ +/, "", value)
                if (length(value)>192 || value ~ /[[:cntrl:]]/) exit 1
                next
            }
            /^# label / {
                id=$3
                if (NF<4 || id !~ /^[a-z][a-z0-9-]*$/ || length(id)>32 || labels[id]++) exit 1
                value=$0
                sub(/^# label [a-z0-9-]+ +/, "", value)
                if (length(value)>192 || value ~ /[[:cntrl:]]/) exit 1
                next
            }
            /^# relay-transports / {
                id=$3
                if (NF!=6 || id !~ /^[a-z][a-z0-9-]*$/ || length(id)>32 || transport_rows[id]++) exit 1
                for (i=4; i<=6; i++)
                    if ($i !~ /^[1-9][0-9]*$/ || length($i)>5 || $i<1024 || $i>65535 || transport_ports[id,$i]++) exit 1
                next
            }
            (/^#/ && !/^# relay-exit /) || NF==0 {next}
            {
                id=$1; start=2
                if ($1=="#") {
                    id=$3; start=5
                    relay_exits[id]=$4
                    if ($5 ~ /^@/) {
                        scope=substr($5, 2)
                        if (scope!="*") {
                            n=split(scope, login, ",")
                            if (!n) exit 1
                            for (i=1; i<=n; i++)
                                if (login[i] !~ /^u[0-9a-f]+$/ || length(login[i])!=17 || seen_login[NR,login[i]]++) exit 1
                        }
                        start++
                    }
                }
                if (NF<start || NF>=start+8 || id !~ /^[a-z][a-z0-9-]*$/ || length(id)>32 ||
                    id=="direct" || id=="routes" || names[id]++) exit 1
                row=id
                previous=""
                for (i=start; i<=NF; i++) {
                    hop=endpoint($i)
                    if (hop=="" || visited[NR,hop]++) exit 1
                    if (i==start && entries[hop]++) exit 1
                    if (previous!="") {
                        if (previous in downstream && downstream[previous]!=hop) exit 1
                        downstream[previous]=hop
                    }
                    previous=hop
                    row=row " " hop
                }
                last[id]=previous
                rows[id]=row
                order[++count]=id
            }
            END {
                for (id in relay_exits)
                    if (!(id in rows) || !(relay_exits[id] in exits)) exit 1
                for (id in transport_rows)
                    if (!(id in relay_exits)) exit 1
                for (id in last) {
                    hop=last[id]
                    target="exit:" ((id in relay_exits) ? relay_exits[id] : "local")
                    if (hop in downstream && downstream[hop]!=target) exit 1
                    downstream[hop]=target
                }
                if (!("relay" in rows) && legacy != "") {
                    entry=legacy ":443"
                    if (entries[entry] || (entry in downstream && downstream[entry]!="exit:local")) exit 1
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
    relay_transports=$(awk '/^# relay-transports / {print $3, $4, $5, $6}' "$route_file")
    relay_endpoint=$(printf '%s\n' "$routes" | awk '$1=="relay" {print $2; exit}')
    route_labels=$(awk '
        { sub(/\r$/, ""); sub(/^[[:space:]]+/, "") }
        /^# label / {
            id=$3; sub(/^# label [a-z0-9-]+ +/, ""); printf "%s\t%s\n",id,$0
        }' "$route_file")
    exit_routes=$(awk '/^# exit-route / {print $3, $4, $5, $6}' "$route_file")
    relay_exits=$(awk '
        { sub(/\r$/, ""); sub(/^[[:space:]]+/, "") }
        /^# exit-route / {host[$4]=$5; logins[$4]=$6}
        /^# relay-exit / {
            node[$3]=$4; order[++count]=$3
            if ($5 ~ /^@/) members[$3]=substr($5,2)
        }
        END {for (i=1; i<=count; i++) {
            id=order[i]; print id, node[id], host[node[id]], (id in members ? members[id] : logins[node[id]])
        }}
    ' "$route_file")
    node_labels=$(awk '
        /^# node-label / {
            key=$3; sub(/^# node-label [^ ]+ +/, ""); printf "%s\t%s\n",key,$0
        }' "$route_file")

}

routes_topology() {
    printf '%s\t%s\t%s\n' "$NAIVE_DOMAIN" "${relay_endpoint%:*}" "$TRAEFIK_MODE"
    if [ -n "$routes" ]; then printf '%s\n' "$routes"; fi
    if [ -n "$route_labels" ]; then
        printf '%s\n' "$route_labels" | awk '{print "@label\t" $0}'
    fi
    if [ -n "$exit_routes" ]; then printf '%s\n' "$exit_routes" | awk '{printf "@exit-route\t%s\t%s\t%s\n",$1,$2,$3}'; fi
    if [ -n "$relay_exits" ]; then printf '%s\n' "$relay_exits" | awk '{printf "@relay-exit\t%s\t%s\t%s\n",$1,$2,$3}'; fi
    if [ -n "$relay_transports" ]; then printf '%s\n' "$relay_transports" | awk '{printf "@relay-transports\t%s\n",$1}'; fi
    if [ -n "$node_labels" ]; then printf '%s\n' "$node_labels" | awk '{print "@node-label\t" $0}'; fi
}

routes_reconnect() {
    reconnect_action=$1
    shift
    reconnect_hop=$1 reconnect_exit=$2 expected_revision=$3 transit_port=${4:-0}
    case "$reconnect_hop:$reconnect_exit" in *[!0-9.a-z:-]*) die 'Invalid relay or exit ID' ;; esac
    printf '%s\n' "$transit_port" | grep -Eq '^(0|[1-9][0-9]{0,4})$' &&
        [ "$transit_port" -le 65535 ] || die 'Invalid transit port'
    revision=$(routes_topology | sha256sum)
    [ "${revision%% *}" = "$expected_revision" ] || die 'Setup changed. Review the affected routes again.'
    moved=$(printf '%s\n' "$relay_exits" '@routes' "$routes" | awk -v hop="$reconnect_hop" -v target="$reconnect_exit" -v port="$transit_port" '
        $0=="@routes" {route=1; next}
        !route && NF {exit_id[$1]=$2; members[$1]=$4; next}
        route && NF {
            path=""
            for (i=2; i<=NF; i++) {
                endpoint=$i
                if (i>2 && port!=0) sub(/:[0-9]+$/, ":" port, endpoint)
                path=path " " endpoint
                if ($i!=hop) continue
                if (exit_id[$1]==target) exit 1
                print "# relay-exit " $1 " " target " @" ($1 in members ? members[$1] : "*") path
                break
            }
        }
    ') || die 'A path through this relay already uses the selected exit'
    [ -n "$moved" ] || die 'No routes use this relay'
    route_candidate=$(mktemp "$ROOT/.state/routes.XXXXXX")
    awk -v moved="$moved" '
        BEGIN {
            n=split(moved, rows, "\n")
            for (i=1; i<=n; i++) {
                split(rows[i], fields, " ")
                affected[fields[3]]=1
            }
        }
        $1=="#" && $2=="relay-exit" && ($3 in affected) {next}
        $1=="#" && $2=="relay-transports" && ($3 in affected) {next}
        $1!="#" && ($1 in affected) {next}
        {print}
        END {print moved}
    ' "$route_file" > "$route_candidate"
    routes_load "$route_candidate"
    if [ "$reconnect_action" = plan-reconnect ]; then
        cat "$route_candidate"
        return
    fi
    route_exports_dirty=true
    users_generate .state/users
    mv "$route_candidate" .state/routes.conf
    route_candidate=
    route_exports_dirty=false
}

route_links() {
    if route_allowed direct; then
        share_link direct
        if [ "${STACK_TRANSPORTS:-off}" = on ]; then
            exit_fragment=$(route_label_fragment direct)
            transport_links "$NAIVE_DOMAIN" "${exit_fragment:-Direct}"
        elif [ "${EXIT_LAB:-off}" = on ]; then
            profile_host=127.0.0.1
            if [ "${EXIT_LAB_PUBLIC:-off}" = on ]; then profile_host=$NAIVE_DOMAIN; fi
            printf 'trojan://%s@%s:18443?sni=%s#Trojan-lab\n' "$secret" "$profile_host" "$NAIVE_DOMAIN"
            printf 'anytls://%s@%s:18444?sni=%s#AnyTLS-lab\n' "$secret" "$profile_host" "$NAIVE_DOMAIN"
            printf 'hysteria2://%s@%s:18445?sni=%s#Hysteria2-lab\n' "$secret" "$profile_host" "$NAIVE_DOMAIN"
        fi
    fi
    if [ -n "$exit_routes" ]; then
        while read -r route_id node profile_host route_logins; do
            route_allowed "$route_id" || continue
            exit_route_granted "$route_logins" || continue
            exit_route_links "$route_id" "$profile_host"
        done <<EOF
$exit_routes
EOF
    fi
    [ -n "$routes" ] || return 0
    while read -r route_id entry following; do
        route_allowed "$route_id" || continue
        relay_route_link "$route_id" "$entry" || [ "$?" -eq 2 ] || return 1
    done <<EOF
$routes
EOF
}

relay_route_link() {
    relay_link_spec=$(printf '%s\n' "$relay_exits" | awk -v id="$1" '$1==id {print $3, $4; exit}')
    if [ -n "$relay_link_spec" ]; then
        exit_route_granted "${relay_link_spec#* }" || return 2
        share_link "$1" "$2" "${relay_link_spec%% *}"
        relay_ports=$(printf '%s\n' "$relay_transports" | awk -v id="$1" '$1==id {print $2, $3, $4; exit}')
        if [ -n "$relay_ports" ]; then
            relay_fragment=$(route_label_fragment "$1")
            relay_host=${2%:*}
            relay_sni=${relay_link_spec%% *}
            read -r relay_trojan_port relay_anytls_port relay_hysteria_port <<EOF
$relay_ports
EOF
            transport_links "$relay_host" "${relay_fragment:-$1}" "$relay_sni" \
                "$relay_trojan_port" "$relay_anytls_port" "$relay_hysteria_port"
        fi
    else
        share_link "$1" "$2"
    fi
}

exit_route_granted() {
    [ "$1" != '*' ] || return 0
    case ",$1," in *",$login,"*) return 0 ;; esac
    return 1
}

exit_route_links() {
    exit_fragment=$(route_label_fragment "$1")
    exit_fragment=${exit_fragment:-$1}
    printf 'naive+https://%s:%s@%s:443#%s%%20NaiveProxy\n' "$login" "$secret" "$2" "$exit_fragment"
    transport_links "$2" "$exit_fragment"
}

transport_links() {
    printf 'trojan://%s@%s:%s?sni=%s#%s%%20Trojan\n' "$secret" "$1" "${4:-18443}" "${3:-$1}" "$2"
    printf 'anytls://%s@%s:%s?sni=%s#%s%%20AnyTLS\n' "$secret" "$1" "${5:-18444}" "${3:-$1}" "$2"
    printf 'hysteria2://%s@%s:%s?sni=%s#%s%%20Hysteria%%202\n' "$secret" "$1" "${6:-18445}" "${3:-$1}" "$2"
}

route_exists() {
    printf '%s\n' "$routes" "$exit_routes" | awk -v id="$1" '$1==id {found=1} END {exit !found}'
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

route_publish_transports() {
    operation=$1
    id=$2
    expected_revision=$3
    shift 3
    case "$id" in ''|[!a-z]*|*[!a-z0-9-]*) die 'Invalid route ID' ;; esac
    case "$expected_revision" in ''|*[!a-f0-9]*) die 'Invalid route revision' ;; esac
    revision=$(routes_topology | sha256sum)
    [ "${revision%% *}" = "$expected_revision" ] || die 'Setup changed. Verify the current route again.'
    printf '%s\n' "$relay_exits" | awk -v id="$id" '$1==id {found=1} END {exit !found}' ||
        die 'Choose a relay route to a managed exit'

    route_candidate=$(mktemp "$ROOT/.state/routes.XXXXXX")
    awk -v id="$id" '!($1=="#" && $2=="relay-transports" && $3==id)' "$route_file" > "$route_candidate"
    if [ "$operation" = publish-transports ]; then
        for port do
            case "$port" in ''|*[!0-9]*) die 'Invalid transport port' ;; esac
        done
        printf '# relay-transports %s %s %s %s\n' "$id" "$1" "$2" "$3" >> "$route_candidate"
    fi
    routes_load "$route_candidate"
    if [ "$(id -u)" = 0 ]; then
        chown --reference="$ROOT/.state/routes.conf" "$route_candidate" || die 'Could not preserve the route file owner'
    fi
    route_exports_dirty=true
    users_generate .state/users
    mv "$route_candidate" .state/routes.conf
    route_candidate=
    route_exports_dirty=false
}

route_remove() {
    id=$1
    case "$id" in ''|[!a-z]*|*[!a-z0-9-]*|direct|relay|routes) die 'Choose a named relay route' ;; esac
    printf '%s\n' "$routes" | awk -v id="$id" '$1==id {found=1} END {exit !found}' || die 'Unknown relay route'
    if awk -F: -v id="$id" 'NF==7 {n=split($7, rules, ","); for (i=1; i<=n; i++) if (rules[i]==id) found=1}
        END {exit !found}' .state/users; then
        die 'Remove this route from explicit user grants first'
    fi
    route_candidate=$(mktemp "$ROOT/.state/routes.XXXXXX")
    awk -v id="$id" '$1==id {next}
        $1=="#" && ($2=="relay-exit" || $2=="label" || $2=="relay-transports") && $3==id {next}
        {print}' "$route_file" > "$route_candidate"
    routes_load "$route_candidate"
    # The panel may run unprivileged while ctl is invoked as root.
    if [ "$(id -u)" = 0 ]; then
        owner=$(stat -c '%u:%g' .state/users) || die 'Could not read the stack state owner'
        if [ "$owner" != 0:0 ]; then
            chown "$owner" "$route_candidate" || die 'Could not preserve the route file owner'
        fi
    fi
    route_exports_dirty=true
    users_generate .state/users
    mv "$route_candidate" .state/routes.conf
    route_candidate=
    route_exports_dirty=false
}

route_command() {
    op=$1
    id=$2
    new_label=$3
    shift 3
    # Keep records one line each, and keep TSV delimiters out of display names.
    case "$new_label" in ''|*[[:cntrl:]]*) die 'Invalid route display name' ;; esac
    [ "${#new_label}" -le 192 ] || die 'Invalid route display name'
    if [ "$op" = node-label ]; then
        printf '%s\n' "$id" | grep -Eq '^(exit:[a-z][a-z0-9-]{0,62}|relay:[0-9.]+:[0-9]{1,5})$' ||
            die 'Invalid node ID'
        case "$id" in *[!a-z0-9.:-]*) die 'Invalid node ID' ;; esac
        route_candidate=$(mktemp "$ROOT/.state/routes.XXXXXX")
        awk -v key="$id" '!($1=="#" && $2=="node-label" && $3==key)' "$route_file" > "$route_candidate"
        printf '# node-label %s %s\n' "$id" "$new_label" >> "$route_candidate"
        routes_load "$route_candidate"
        mv "$route_candidate" .state/routes.conf
        route_candidate=
        return
    fi

    case "$id" in ''|[!a-z]*|*[!a-z0-9-]*|routes) die 'Invalid route ID' ;; esac
    [ "${#id}" -le 32 ] || die 'Invalid route ID'
    relay_node=
    if [ "$op" = create-to ]; then
        relay_node=$1
        shift
        [ "$id" != relay ] && printf '%s\n' "$relay_node" | grep -Eq '^[a-z][a-z0-9-]{0,62}$' ||
            die 'Choose a managed exit node'
        op=create
    fi
    exists=false
    if [ "$id" = direct ] || route_exists "$id"; then exists=true; fi
    case "$op" in
        exit)
            [ "$exists" = false ] || die 'Route ID already exists'
            [ "$id" != relay ] && [ "$#" -eq 3 ] || die 'Enter exit ID, hostname and access list'
            case "$1:$2:$3" in *[!a-z0-9.,:-]*) die 'Invalid exit route data' ;; esac
            [ "$2" != "$NAIVE_DOMAIN" ] || die 'Use the built-in exit for the stack hostname'
            route_candidate=$(mktemp "$ROOT/.state/routes.XXXXXX")
            cat "$route_file" > "$route_candidate"
            printf '\n# exit-route %s %s %s %s\n# label %s %s\n' "$id" "$1" "$2" "$3" "$id" "$new_label" >> "$route_candidate"
            routes_load "$route_candidate"
            route_exports_dirty=true
            users_generate .state/users
            mv "$route_candidate" .state/routes.conf
            route_candidate=
            route_exports_dirty=false
            return
            ;;
        create) [ "$exists" = false ] || die 'Route ID already exists'
                [ "$id" != relay ] && [ "$#" -gt 0 ] || die 'A new route needs an entry endpoint' ;;
        edit) [ "$exists" = true ] || die 'Unknown route'
              [ "$id" != direct ] && [ "$#" -gt 0 ] || die 'Direct always connects to the exit'
              if printf '%s\n' "$exit_routes" | awk -v id="$id" '$1==id {found=1} END {exit !found}'; then
                  die 'An external exit currently supports direct routes only'
              fi ;;
        rename) [ "$exists" = true ] && [ "$#" -eq 0 ] || die 'Unknown route or unexpected endpoints' ;;
    esac
    for hop do
        case "$hop" in ''|*[!0-9.:]*) die 'Invalid relay endpoint' ;; esac
    done

    route_candidate=$(mktemp "$ROOT/.state/routes.XXXXXX")
    row=$id
    if [ -n "$relay_node" ]; then
        row="# relay-exit $id $relay_node"
    fi
    for hop do row="$row $hop"; done
    awk -v id="$id" -v op="$op" -v row="$row" '
        $1=="#" && $2=="label" && $3==id {next}
        op=="edit" && $1=="#" && $2=="relay-transports" && $3==id {next}
        op=="edit" && $1=="#" && $2=="relay-exit" && $3==id {
            sub("^[^ ]+ ", "", row)
            print "# relay-exit " id " " $4 " " ($5 ~ /^@/ ? $5 " " : "") row
            replaced=1
            next
        }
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
