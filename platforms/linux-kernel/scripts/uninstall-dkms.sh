#!/usr/bin/env bash
# Remove aivpn.ko DKMS registration and unload the module. Run as root.
set -euo pipefail

MODNAME="aivpn"
VERSION=${1:-}
if [[ -z $VERSION ]]; then
    VERSION=$(dkms status -m "$MODNAME" | awk -F'[,/:[:space:]]+' -v mod="$MODNAME" '$1 == mod {print $2}' | sort -u)
fi
if [[ ! $VERSION =~ ^[a-zA-Z0-9][a-zA-Z0-9._+~-]*$ ]]; then
    echo "ERROR: pass one registered module version." >&2
    exit 1
fi

if [[ -d /sys/module/$MODNAME ]]; then
    echo "[aivpn] Unloading module..."
    modprobe -r "${MODNAME}"
fi

echo "[aivpn] dkms remove..."
dkms remove -m "${MODNAME}" -v "${VERSION}" --all

echo "[aivpn] Removing source tree..."
rm -rf "/usr/src/${MODNAME}-${VERSION}"

echo "[aivpn] Done."
