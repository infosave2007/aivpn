#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cat > "$tmp/main.swift" <<'SWIFT'
import Foundation
let path = CommandLine.arguments[1]
var state = SessionStatusLog()
let writer = FileHandle(fileDescriptor: try openSessionLog(path), closeOnDealloc: true)
func append(_ text: String) throws {
    try writer.write(contentsOf: Data(text.utf8))
    try state.update(path)
}
try append("Connected to server at 192.0.2.1:443\n")
precondition(!state.connected)
try append("AIVPN-STATUS conn")
precondition(!state.connected)
try append("ected 10.0.0.2\n")
precondition(state.connected)
try append(String(repeating: "ordinary record\n", count: 80000))
precondition(state.connected)
let tail = try recentSessionLog(path)
precondition(!tail.contains("AIVPN-STATUS") && tail.hasSuffix("ordinary record\n"))
try append("AIVPN-STATUS reconnecting\nConnected to server at 192.0.2.1:443\n")
precondition(!state.connected)
try append("AIVPN-STATUS connected 10.0.0.2\nAIVPN-STATUS rejected expired\n")
precondition(!state.connected && state.rejection == "expired")
try writer.close()
let next = FileHandle(fileDescriptor: try openSessionLog(path), closeOnDealloc: true)
try next.write(contentsOf: Data("Created TUN device\n".utf8))
try state.update(path)
precondition(state.rejection == nil && !state.connected && state.createdTunnel)
try next.close()
SWIFT
swiftc aivpn-helper/SessionLog.swift "$tmp/main.swift" -o "$tmp/check"
"$tmp/check" "$tmp/client.log"
