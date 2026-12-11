nodes_command() (
    operation=$1
    shift
    if [ "$operation" = list ]; then
        endpoint=setup
    elif [ "$operation" = remove-route ]; then
        printf '%s\n' "$1" | grep -Eq '^[a-z][a-z0-9-]{0,31}$' || die 'Invalid route ID'
        endpoint=setup/routes
        body=$(printf '{"action":"remove","id":"%s"}' "$1")
    elif [ "$operation" = register-relay ] || [ "$operation" = upstream ]; then
        id=$1
        printf '%s\n' "$id" | grep -Eq '^[a-z][a-z0-9-]{0,62}$' || die 'Invalid node ID'
        for value in "$2" "$3"; do
            case "$value" in ''|*[!0-9a-zA-Z.:\[\]-]*) die 'Invalid route or endpoint' ;; esac
        done
        endpoint="setup/relays/$id"
        if [ "$operation" = register-relay ]; then
            body=$(printf '{"route":"%s","upstream":"%s"}' "$2" "$3")
        else
            endpoint="$endpoint/upstream"
            body=$(printf '{"expected":"%s","upstream":"%s"}' "$2" "$3")
        fi
    else
        hop=$1 exit_node=$2 port=${3:-0} revision=${4:-}
        printf '%s\n' "$hop" | grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}:[0-9]{1,5}$' || die 'Invalid relay endpoint'
        printf '%s\n' "$exit_node" | grep -Eq '^[a-z][a-z0-9-]{0,62}$' || die 'Invalid exit ID'
        printf '%s\n' "$port" | grep -Eq '^(0|[1-9][0-9]{0,4})$' &&
            [ "$port" -le 65535 ] || die 'Invalid transit port'
        route=${5:-}
        if [ "$operation" = apply ] || [ "$operation" = replace-key ] || [ "$operation" = prepare-identity ]; then
            printf '%s\n' "$revision" | grep -Eq '^[a-f0-9]{64}$' || die 'Invalid reviewed revision'
        else
            operation=preview
        fi
        if [ "$operation" = replace-key ] || [ "$operation" = prepare-identity ]; then
            printf '%s\n' "$route" | grep -Eq '^[a-z][a-z0-9-]{0,31}$' || die 'Invalid route ID'
            [ "$operation" != replace-key ] || operation=replace
        fi
        endpoint="setup/reconnect/$operation"
        body=$(printf '{"hop":"%s","exitId":"%s","transitPort":%s,"revision":"%s","route":"%s"}' "$hop" "$exit_node" "$port" "$revision" "$route")
    fi

    cookie=$(mktemp)
    trap 'rm -f -- "$cookie"' EXIT
    base=http://127.0.0.1:8090
    curl --noproxy '*' --fail --silent --show-error --max-time 5 -c "$cookie" \
        -H 'Content-Type: application/json' --data '{}' "$base/session" ||
        die 'The local panel controller is unavailable'
    if [ "$operation" = list ]; then
        curl --noproxy '*' --fail-with-body --silent --show-error --max-time 10 -b "$cookie" "$base/$endpoint"
    else
        curl --noproxy '*' --fail-with-body --silent --show-error --max-time 90 -b "$cookie" \
            -H 'Content-Type: application/json' --data "$body" "$base/$endpoint"
    fi
)
