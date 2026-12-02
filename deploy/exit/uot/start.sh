#!/bin/sh
set -eu

# Apply destination restrictions to every datagram, including multi-target UoT.
if nft list table inet naive_uot >/dev/null 2>&1; then
    nft delete table inet naive_uot
fi
nft -f /etc/uot/egress.nft
exec su -s /bin/sh nobody -c 'exec sing-box run -c /etc/uot/config.json'
