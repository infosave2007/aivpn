#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
#
# smoke-test.sh — safe insmod → observe → rmmod cycle for aivpn.ko.
#
# Loads the freshly-built module WITHOUT wiring any socket/TUN (so no packet
# ever traverses the data path), confirms /proc/aivpn/stats appears, then
# unloads it. Prints any kernel oops/warning that appeared during the window so
# a C bug shows up immediately instead of silently wedging the live kernel.
#
# Usage:  sudo ./scripts/smoke-test.sh
set -euo pipefail

HERE="$(cd "$(dirname "$0")/.." && pwd)"
KO="$HERE/aivpn.ko"

if [[ $EUID -ne 0 ]]; then
	echo "must run as root (insmod/rmmod)" >&2
	exit 1
fi
if [[ ! -f "$KO" ]]; then
	echo "module not built: $KO — run 'make' first" >&2
	exit 1
fi
if [[ -d /sys/module/aivpn ]]; then
	echo "aivpn already loaded — rmmod first" >&2
	exit 1
fi

MARK="aivpn-smoke-$$"
echo "$MARK begin" > /dev/kmsg
loaded=false
trap 'if [[ $loaded == true ]]; then rmmod aivpn; fi' EXIT

echo "== insmod =="
insmod "$KO"
loaded=true

echo "== /proc/aivpn/stats =="
cat /proc/aivpn/stats

echo "== lsmod =="
lsmod | grep '^aivpn '

echo "== rmmod =="
rmmod aivpn
loaded=false

echo "$MARK end" > /dev/kmsg

echo "== kernel messages during window =="
dmesg | awk -v mark="$MARK" '
    index($0, mark " begin") { active = 1 }
    active {
        line = tolower($0)
        if (line ~ /oops:|warning:|bug:|kernel panic|call trace:/) { bad = 1; print }
        else if (line ~ /aivpn/) { print }
    }
    active && index($0, mark " end") { done = 1; active = 0 }
    END { if (!done || bad) exit 1 }
'

echo "OK: load/observe/unload cycle completed cleanly"
