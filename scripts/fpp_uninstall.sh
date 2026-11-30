#!/bin/bash
# Remove the "ipscan" link only if it is ours.
BASEDIR=$(cd "$(dirname "$0")/.." && pwd)
if [ -L /usr/local/bin/ipscan ] && [ "$(readlink /usr/local/bin/ipscan)" = "$BASEDIR/scripts/ipscan.py" ]; then
    rm -f /usr/local/bin/ipscan
fi
MEDIA=${MEDIADIR:-/home/fpp/media}
rm -rf "$MEDIA/plugindata/fpp-plugin-ipscan"
