#!/bin/sh
set -eu

root=$1
uid=$2
gid=$3
name=$4
case "$root" in *[!a-zA-Z0-9_./-]*) exit 1 ;; esac
case "$uid:$gid" in *[!0-9:]*|:*) exit 1 ;; esac
case "$name" in ''|*[!a-zA-Z0-9.-]*) exit 1 ;; esac

units=/etc/systemd/system
src=$root/deploy/exit/systemd
install -d -m 755 "$units/naive-gateway-renewal.service.d"
for unit in naive-gateway-renewal.service naive-renewal-alert@.service; do
    tmp=$(mktemp "$units/.naive-unit.XXXXXX")
    sed -e "s|@STACK_ROOT@|$root|g" -e "s|@STACK_UID@|$uid|g" -e "s|@STACK_GID@|$gid|g" \
        -e "s|@GATEWAY_NAME@|$name|g" "$src/$unit" > "$tmp"
    chmod 644 "$tmp"
    mv "$tmp" "$units/$unit"
done
install -m 644 "$src/naive-gateway-renewal.timer" "$units/"
install -m 644 "$src/naive-gateway-renewal.service.d/alert.conf" "$units/naive-gateway-renewal.service.d/"
systemctl daemon-reload
systemctl enable --now naive-gateway-renewal.timer
