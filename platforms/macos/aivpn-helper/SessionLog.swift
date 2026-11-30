import Foundation
#if canImport(Darwin)
import Darwin
#else
import Glibc
#endif

// История хранится отдельно: статус helper читает только из журнала текущего процесса.
func openSessionLog(_ path: String) throws -> Int32 {
    let limit = 1024 * 1024
    func fileError() -> POSIXError {
        POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
    }
    func tail(_ fd: Int32, limit: Int) throws -> Data {
        var info = stat()
        guard fstat(fd, &info) == 0 else { throw fileError() }
        guard info.st_mode & mode_t(S_IFMT) == mode_t(S_IFREG),
              info.st_uid == geteuid(), info.st_nlink == 1 else { throw POSIXError(.EPERM) }
        let offset = max(0, info.st_size - off_t(limit))
        let reader = FileHandle(fileDescriptor: fd, closeOnDealloc: false)
        try reader.seek(toOffset: UInt64(offset))
        return try reader.read(upToCount: limit) ?? Data()
    }
    let fd = open(path, O_RDWR | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0o600)
    guard fd >= 0 else { throw fileError() }
    do {
        let recent = try tail(fd, limit: limit)
        guard fchmod(fd, 0o600) == 0 else { throw fileError() }
        guard !recent.isEmpty else { return fd }
        let archive = path + ".previous"
        let marker = Data("\n--- AIVPN ---\n".utf8)
        var history = Data()
        let available = limit - recent.count - marker.count
        if available > 0 {
            let previous = open(archive, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
            if previous >= 0 {
                defer { close(previous) }
                history = try tail(previous, limit: available)
                if !history.isEmpty { history.append(marker) }
            } else if errno != ENOENT { throw fileError() }
        }
        history.append(recent)
        let temporary = archive + "." + UUID().uuidString
        let out = open(temporary, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0o600)
        guard out >= 0 else { throw fileError() }
        defer { unlink(temporary) }
        let writer = FileHandle(fileDescriptor: out, closeOnDealloc: true)
        try writer.write(contentsOf: history)
        try writer.close()
        guard rename(temporary, archive) == 0, ftruncate(fd, 0) == 0 else { throw fileError() }
        return fd
    } catch {
        close(fd)
        throw error
    }
}

// При опросе меню читаем только дописанные байты. Строка статуса может
// оказаться на границе двух записей в журнал.
struct SessionStatusLog {
    private(set) var connected = false
    private(set) var rejection: String?
    private(set) var createdTunnel = false
    private(set) var lastLine = ""
    private var offset: UInt64 = 0
    private var inode: ino_t?
    private var fragment = Data()
    private var oversized = false

    mutating func update(_ path: String) throws {
        let reader = try FileHandle(forReadingFrom: URL(fileURLWithPath: path))
        defer { try? reader.close() }
        var info = stat()
        guard fstat(reader.fileDescriptor, &info) == 0 else { throw POSIXError(.EIO) }
        if inode != info.st_ino || UInt64(info.st_size) < offset {
            self = SessionStatusLog()
            inode = info.st_ino
        }
        try reader.seek(toOffset: offset)
        let end = UInt64(info.st_size)
        while offset < end {
            guard let bytes = try reader.read(upToCount: Int(min(end - offset, 65536))),
                  !bytes.isEmpty else { break }
            offset += UInt64(bytes.count)
            var start = bytes.startIndex
            while start < bytes.endIndex {
                let newline = bytes[start...].firstIndex(of: 10)
                let stop = newline ?? bytes.endIndex
                if !oversized {
                    if fragment.count + stop - start <= 16384 {
                        fragment.append(contentsOf: bytes[start..<stop])
                    } else {
                        oversized = true
                    }
                }
                guard let newline = newline else { break }
                if !oversized && !fragment.isEmpty {
                    observe(String(decoding: fragment, as: UTF8.self))
                }
                fragment.removeAll(keepingCapacity: true)
                oversized = false
                start = newline + 1
            }
        }
    }

    private mutating func observe(_ line: String) {
        lastLine = line.trimmingCharacters(in: .whitespacesAndNewlines)
        if lastLine.hasPrefix("AIVPN-STATUS connected ") {
            connected = true
            rejection = nil
        } else if lastLine == "AIVPN-STATUS reconnecting" || lastLine == "AIVPN-STATUS disconnected" {
            connected = false
            rejection = nil
        } else if lastLine.hasPrefix("AIVPN-STATUS rejected ") {
            connected = false
            rejection = String(lastLine.dropFirst("AIVPN-STATUS rejected ".count))
        } else if lastLine.contains("Created TUN device") {
            createdTunnel = true
        }
    }
}

func recentSessionLog(_ path: String) throws -> String {
    let reader = try FileHandle(forReadingFrom: URL(fileURLWithPath: path))
    defer { try? reader.close() }
    let size = try reader.seekToEnd()
    let count = min(size, 1024 * 1024)
    try reader.seek(toOffset: size - count)
    let bytes = try reader.read(upToCount: Int(count)) ?? Data()
    if size > count, let newline = bytes.firstIndex(of: 10) {
        return String(decoding: bytes.suffix(from: newline + 1), as: UTF8.self)
    }
    return String(decoding: bytes, as: UTF8.self)
}
