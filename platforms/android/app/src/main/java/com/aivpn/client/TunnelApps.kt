package com.aivpn.client

// Пустая настройка разрешает все приложения. Недоступный список не должен
// превращаться в пустую настройку при передаче в VpnService.Builder.
internal fun resolveTunnelApps(selected: Set<String>, add: (String) -> Boolean): Set<String>? {
    if (selected.isEmpty()) return emptySet()
    return selected.filterTo(linkedSetOf(), add).takeIf { it.isNotEmpty() }
}
