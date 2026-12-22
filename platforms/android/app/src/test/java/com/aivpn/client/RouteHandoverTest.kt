package com.aivpn.client

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress

class RouteHandoverTest {
    @Test fun waitsUntilTheConditionHolds() = runBlocking {
        var checks = 0
        assertTrue(awaitCondition(5_000) { ++checks == 3 })
        assertEquals(3, checks)
    }

    @Test fun givesUpAfterTheTimeout() = runBlocking {
        assertFalse(awaitCondition(50) { false })
    }

    @Test fun onlyABrokenSessionRebuildsTheInterface() {
        assertTrue(shouldRebuildTun(sessionEstablished = true, networkChanged = false, accessPaused = false))
        assertFalse(shouldRebuildTun(sessionEstablished = true, networkChanged = true, accessPaused = false))
        assertFalse(shouldRebuildTun(sessionEstablished = true, networkChanged = false, accessPaused = true))
        assertFalse(shouldRebuildTun(sessionEstablished = false, networkChanged = false, accessPaused = false))
    }

    @Test fun missingVpnAddressIsDetected() {
        val assigned = listOf("10.0.0.2", "fd00::2").map(InetAddress::getByName)
        assertTrue(hasAddresses(assigned, listOf("10.0.0.2")))
        assertTrue(hasAddresses(assigned, listOf("10.0.0.2", "fd00:0:0::2")))
        assertFalse(hasAddresses(assigned, listOf("10.0.0.3")))
        assertFalse(hasAddresses(emptyList(), listOf("10.0.0.2")))
    }
}
