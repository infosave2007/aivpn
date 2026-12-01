import Foundation

/// Подтверждаем смену физической сети после того, как уведомления ОС утихнут.
struct NetworkPathChanges {
    enum Path: Equatable {
        case offline
        case online(String?)
    }

    private var stable: Path?
    private(set) var pending: Path?

    /// Возвращает true, когда отложенную проверку нужно отменить или перенести.
    mutating func update(satisfied: Bool, interfaces: [String]) -> Bool {
        let path: Path
        if satisfied {
            if case let .online(previous?) = stable,
               interfaces.contains(previous) || interfaces.isEmpty {
                path = .online(previous)
            } else {
                path = .online(interfaces.first)
            }
        } else {
            path = .offline
        }

        guard let current = stable else {
            stable = path
            return false
        }
        // Первый известный физический интерфейс уточняет начальную оценку.
        if current == .online(nil), case .online = path {
            stable = path
        }
        let next = path == stable ? nil : path
        guard next != pending else { return false }
        pending = next
        return true
    }

    /// Исчезновение сети само по себе не перезапускает туннель в пустоту.
    mutating func confirm(_ path: Path) -> Bool {
        guard pending == path else { return false }
        stable = path
        pending = nil
        if case .online = path { return true }
        return false
    }
}
