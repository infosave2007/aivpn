package com.aivpn.client

import org.junit.Assert.*
import org.junit.Test

class TunnelAppsTest {
    @Test fun noSelectionAllowsAll() {
        assertEquals(emptySet<String>(), resolveTunnelApps(emptySet()) { error("Unexpected call") })
    }

    @Test fun missingSelectionStopsWithoutClearingSettings() {
        val apps = linkedSetOf("a", "b")
        assertNull(resolveTunnelApps(apps) { false })
        assertEquals(setOf("a", "b"), apps)
        assertEquals(setOf("b"), resolveTunnelApps(apps) { it == "b" })
        assertEquals(apps, resolveTunnelApps(apps) { true })
    }
}
