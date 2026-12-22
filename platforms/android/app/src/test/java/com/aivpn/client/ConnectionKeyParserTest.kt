package com.aivpn.client

import java.util.Base64
import org.junit.Assert.*
import org.junit.Test

class ConnectionKeyParserTest {
    private fun parse(fields: String): ParsedConnectionKey? {
        val key = Base64.getEncoder().encodeToString(ByteArray(32))
        val json = """{"s":"vpn.example:443","k":"$key",$fields}"""
        return ConnectionKeyParser.parse("aivpn://" + Base64.getUrlEncoder().withoutPadding().encodeToString(json.toByteArray()))
    }

    private fun network(client: String, gateway: String, prefix: Int = 24) =
        parse(""""n":{"client_ip":"$client","server_vpn_ip":"$gateway","prefix_len":$prefix}""")

    @Test fun legacyAndExplicitNetworks() {
        assertEquals("10.7.0.2", parse(""""i":"10.7.0.2"""")?.vpnIp)
        assertEquals(20, network("10.7.3.9", "10.7.0.1", 20)?.prefixLen)
        assertEquals(30, network("192.168.3.2", "192.168.3.1", 30)?.prefixLen)
    }

    @Test fun rejectUnusableNetworkAssignments() {
        for (ip in listOf("10.0.0.0", "10.0.0.255", "10.0.0.1", "10.1.0.2", "10.0.0.+2", "10.0.0.002")) {
            assertNull(ip, network(ip, "10.0.0.1"))
            assertNull(ip, network("10.0.0.1", ip))
        }
        assertNull(network("169.254.1.2", "169.254.1.1"))
        assertNull(network("126.0.0.2", "126.0.0.1", 7))
        assertNull(network("10.0.0.2", "10.0.0.1", 31))
    }
}
