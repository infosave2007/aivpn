#!/usr/bin/env bash
# Проверяет клиент и сервер через два TUN в одноразовых сетевых пространствах.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
bin=$(realpath "${1:-${CARGO_TARGET_DIR:-$root/target}/debug}")
bwrap --die-with-parent --unshare-user --uid 0 --gid 0 --cap-add ALL \
    --clearenv --setenv PATH /usr/sbin:/usr/bin:/sbin:/bin --unshare-net --unshare-pid --ro-bind / / --proc /proc --dev /dev \
    --dev-bind /dev/net/tun /dev/net/tun --tmpfs /run --tmpfs /tmp --tmpfs /etc \
    --ro-bind /etc/passwd /etc/passwd --ro-bind /etc/group /etc/group \
    --ro-bind "$bin" /run/aivpn-bin --dir /etc/aivpn --tmpfs /root --setenv HOME /root --chdir /etc/aivpn \
    python3 "$root/deploy/ci/client-reconnect-lab.py" /run/aivpn-bin "$root/assets/masks" "${@:2}"
