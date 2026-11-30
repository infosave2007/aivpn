#!/usr/bin/env bash
# Проверяет клиент и сервер через два TUN в одноразовых сетевых пространствах.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
bin=$(realpath "${1:-${CARGO_TARGET_DIR:-$root/target}/debug}")
# От root отдельный user namespace не нужен и закрыл бы доступ к файлам runner.
user=(--unshare-user --uid 0 --gid 0)
[[ $EUID -eq 0 ]] && user=()
bwrap --die-with-parent "${user[@]}" --cap-add ALL \
    --clearenv --setenv PATH /usr/sbin:/usr/bin:/sbin:/bin --unshare-net --unshare-pid --ro-bind / / --proc /proc --dev /dev \
    --dev-bind /dev/net/tun /dev/net/tun --tmpfs /run --tmpfs /tmp --tmpfs /etc \
    --ro-bind /etc/passwd /etc/passwd --ro-bind /etc/group /etc/group \
    --dir /etc/aivpn --tmpfs /root --setenv HOME /root --chdir /etc/aivpn \
    python3 "$root/deploy/ci/client-reconnect-lab.py" "$bin" "$root/assets/masks"
