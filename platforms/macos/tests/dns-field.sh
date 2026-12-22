#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
{
  echo 'import Foundation'
  sed -n '/^func tunnelDnsArgument(/,/^}/p' aivpn-helper/main.swift
  cat <<'SWIFT'
precondition(tunnelDnsArgument("System") == "system")
precondition(tunnelDnsArgument(" 9.9.9.9, 1.1.1.1") == "9.9.9.9,1.1.1.1")
for invalid in ["", "1.1.1.1,", "dns.example", "127.0.0.1", "1.1.1", "--full-tunnel",
                "1.1.1.1,1.0.0.1,8.8.8.8,8.8.4.4,9.9.9.9"] {
    precondition(tunnelDnsArgument(invalid) == nil, invalid)
}
print("macOS DNS field checks passed")
SWIFT
} > "$tmp/main.swift"
swiftc "$tmp/main.swift" -o "$tmp/check"
"$tmp/check"
