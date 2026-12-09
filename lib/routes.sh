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
            (/^#/ && !/^# relay-exit /) || NF==0 {next}
            {
                id=$1; start=2
                if ($1=="#") {
                    id=$3; start=5
                    if (id=="relay") exit 1
                    relay_exits[id]=$4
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
        /^# relay-exit / {node[$3]=$4; order[++count]=$3}
        END {for (i=1; i<=count; i++) { id=order[i]; print id, node[id], host[node[id]], logins[node[id]] }}
    ' "$route_file")
    node_labels=$(awk '
        /^# node-label / {
            key=$3; sub(/^# node-label [^ ]+ +/, ""); printf "%s\t%s\n",key,$0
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
    else
        share_link "$1" "$2"
    fi
}

exit_route_granted() {
    case ",$1," in *",$login,"*) return 0 ;; esac
    return 1
}

exit_route_links() {
    exit_fragment=$(route_label_fragment "$1")
    exit_fragment=${exit_fragment:-$1}
    printf 'naive+https://%s:%s@%s:443#%s%%20NaiveProxy\n' "$login" "$secret" "$2" "$exit_fragment"
    printf 'trojan://%s@%s:18443?sni=%s#%s%%20Trojan\n' "$secret" "$2" "$2" "$exit_fragment"
    printf 'anytls://%s@%s:18444?sni=%s#%s%%20AnyTLS\n' "$secret" "$2" "$2" "$exit_fragment"
    printf 'hysteria2://%s@%s:18445?sni=%s#%s%%20Hysteria%%202\n' "$secret" "$2" "$2" "$exit_fragment"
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
        op=="edit" && $1=="#" && $2=="relay-exit" && $3==id {
            sub("^[^ ]+ ", "", row)
            print "# relay-exit " id " " $4 " " row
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
