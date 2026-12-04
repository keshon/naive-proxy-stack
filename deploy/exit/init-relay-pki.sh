#!/bin/sh
set -eu
umask 077

signer=data/relay-signer
gateway=data/relay-gateway
peers=.state/relay-enrollment
uid=${STACK_UID:-0}
gid=${STACK_GID:-0}
name=${ENROLLMENT_GATEWAY_NAME:?Set ENROLLMENT_GATEWAY_NAME in .env}

for dir in data/relay-observations data/relay-rotation; do
    [ ! -L "$dir" ] || { printf 'Relay state directory must not be a symlink\n' >&2; exit 1; }
    if [ ! -d "$dir" ]; then
        install -d -m 700 -o "$uid" -g "$gid" "$dir"
    fi
done

if [ -L "$signer/rotation" ]; then
    printf 'Signer rotation directory must not be a symlink\n' >&2
    exit 1
fi

if [ -d "$signer" ] || [ -d "$gateway" ]; then
    for file in "$signer/ca.pem" "$signer/ca.key" "$gateway/ca.pem" "$gateway/gateway.pem" "$gateway/gateway.key"; do
        [ -s "$file" ] || { printf 'Missing relay identity: %s\n' "$file" >&2; exit 1; }
    done
    [ -d "$peers" ] || { printf 'Missing relay enrollment state: %s\n' "$peers" >&2; exit 1; }
    if [ ! -d "$signer/rotation" ]; then
        install -d -m 700 -o "$uid" -g "$gid" "$signer/rotation"
    fi
    exit 0
fi

work=$(mktemp -d data/relay-pki.XXXXXX)
trap 'rm -rf "$work"' EXIT
mkdir "$work/signer" "$work/signer/rotation" "$work/gateway"
openssl req -new -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -days 1825 -subj '/CN=Naive route transport CA' \
    -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' \
    -keyout "$work/signer/ca.key" -out "$work/signer/ca.pem"
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -subj '/CN=Naive relay gateway' -keyout "$work/gateway/gateway.key" -out "$work/gateway.csr"
printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\nkeyUsage=digitalSignature\n' "$name" > "$work/gateway.ext"
openssl x509 -req -in "$work/gateway.csr" -CA "$work/signer/ca.pem" -CAkey "$work/signer/ca.key" \
    -CAcreateserial -days 90 -extfile "$work/gateway.ext" -out "$work/gateway/gateway.pem"
cp "$work/signer/ca.pem" "$work/gateway/ca.pem"
rm "$work/signer/ca.srl"
mkdir -p "$peers"
chown -R "$uid:$gid" "$work/signer" "$work/gateway" "$peers"
mv "$work/signer" "$signer"
mv "$work/gateway" "$gateway"
