#!/bin/bash
set -e
# Nothing to build: the scanner is plain Python 3 (standard library only).
BASEDIR=$(cd "$(dirname "$0")/.." && pwd)
chmod +x "$BASEDIR/scripts/ipscan.py"

# Make the command line tool available as "ipscan". Install scripts run as
# root, so no sudo is needed (FPP plugin guidelines §2.4).
ln -sf "$BASEDIR/scripts/ipscan.py" /usr/local/bin/ipscan || true

MEDIA=${MEDIADIR:-/home/fpp/media}
mkdir -p "$MEDIA/plugindata/fpp-plugin-ipscan"
chown -R fpp:fpp "$MEDIA/plugindata/fpp-plugin-ipscan" 2>/dev/null || true
