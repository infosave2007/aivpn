#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cat > "$tmp/main.swift" <<'SWIFT'
import Foundation
let path = URL(fileURLWithPath: CommandLine.arguments[1]).appendingPathComponent("client.log")
let archive = URL(fileURLWithPath: path.path + ".previous")
for reason in ["first disconnect", "second disconnect", "last disconnect"] {
    let writer = FileHandle(fileDescriptor: try openSessionLog(path.path), closeOnDealloc: true)
    let content = try Data(contentsOf: path)
    precondition(content.isEmpty)
    try writer.write(contentsOf: Data(reason.utf8))
    try writer.close()
}
let history = try String(contentsOf: archive, encoding: .utf8)
precondition(history.contains("first disconnect") && history.contains("second disconnect"))
try Data(repeating: 65, count: 2 * 1024 * 1024).write(to: path)
let next = FileHandle(fileDescriptor: try openSessionLog(path.path), closeOnDealloc: true)
try next.close()
let saved = try Data(contentsOf: archive)
precondition(saved.count == 1024 * 1024 && saved.allSatisfy { $0 == 65 })
for url in [path, archive] {
    let attrs = try FileManager.default.attributesOfItem(atPath: url.path)
    precondition((attrs[.posixPermissions] as? NSNumber)?.intValue == 0o600)
}
SWIFT
swiftc aivpn-helper/SessionLog.swift "$tmp/main.swift" -o "$tmp/check"
"$tmp/check" "$tmp"
