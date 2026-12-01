package com.aivpn.client

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class UnderlyingNetworkTest {
    @Test fun captiveWifiDoesNotReplaceWorkingCellular() {
        assertFalse(shouldSwitchUnderlyingNetwork(currentUsable = true, wifiUpgrade = true, captivePortal = true))
        assertTrue(shouldSwitchUnderlyingNetwork(currentUsable = true, wifiUpgrade = true, captivePortal = false))
        assertFalse(shouldSwitchUnderlyingNetwork(currentUsable = true, wifiUpgrade = false, captivePortal = false))
    }

    @Test fun losingTheActiveNetworkStillAllowsFallback() {
        assertTrue(shouldSwitchUnderlyingNetwork(currentUsable = false, wifiUpgrade = false, captivePortal = true))
    }
}
