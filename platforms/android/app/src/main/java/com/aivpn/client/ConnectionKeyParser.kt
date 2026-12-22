package com.aivpn.client

import java.util.Base64
import org.json.JSONObject

data class ParsedConnectionKey(
    val server: String,
    val serverKey: String,
    val psk: String?,
    val vpnIp: String,
    val serverVpnIp: String,
    val prefixLen: Int,
    val mtu: Int,
    /** Base64 (standard) ed25519 server signing/verifying key, or null. Enables
     * signature verification of ServerHello / MaskUpdate / bootstrap descriptors. */
    val serverSigningKey: String? = null,
    /** Base64 (standard) ed25519 mask-operator verifying key ("mop" field), or null.
     * Enables artifact-level signature verification of MaskUpdate profiles — distinct
     * from [serverSigningKey], which authenticates the transport push, not the mask
     * artifact itself. Mirrors desktop's `--mask-operator-pubkey` / `mop` sourcing. */
    val maskOperatorPubkey: String? = null,
)

object ConnectionKeyParser {

    /**
     * Parse connection key: aivpn://BASE64URL({"s":"host:port","k":"...","p":"...","i":"...","n":{...}})
     * Returns null on any parse/validation error.
     */
    fun parse(key: String): ParsedConnectionKey? {
        val raw = key.trim()
        val payload = if (raw.startsWith("aivpn://")) raw.removePrefix("aivpn://") else raw
        return try {
            val jsonBytes = Base64.getUrlDecoder().decode(payload.filterNot { it.isWhitespace() })
            val json = JSONObject(String(jsonBytes))
            val server = json.getString("s")
            val serverKey = json.getString("k")
            fun optionalKey(field: String): String? {
                val value = if (json.has(field) && !json.isNull(field)) json.getString(field) else null
                decodeOptionalKey(value, field)
                return value
            }
            val psk = optionalKey("p")
            val serverSigningKey = optionalKey("sk")
            val maskOperatorPubkey = optionalKey("mop")
            val networkConfig = if (json.isNull("n")) null else json.getJSONObject("n")
            val vpnIp = networkConfig?.getString("client_ip") ?: json.getString("i")
            val serverVpnIp = networkConfig?.getString("server_vpn_ip") ?: "10.0.0.1"
            val prefixLen = networkConfig?.get("prefix_len")?.toString()?.toIntOrNull()
                ?: if (networkConfig == null) 24 else return null
            val mtu = if (networkConfig?.has("mtu") == true) {
                networkConfig.get("mtu").toString().toIntOrNull() ?: return null
            } else TunnelMtu.DEFAULT
            if (mtu !in 576..1500 || !validNetwork(vpnIp, serverVpnIp, prefixLen, networkConfig != null)) {
                return null
            }

            ParsedConnectionKey(
                server, serverKey, psk, vpnIp, serverVpnIp, prefixLen, mtu,
                serverSigningKey, maskOperatorPubkey,
            )
        } catch (_: Exception) {
            null
        }
    }

    /** Extract the server host (without port) from a connection key string, or "" on failure. */
    fun serverAddrFrom(key: String): String {
        val parsed = parse(key) ?: return ""
        val server = parsed.server
        // IPv6 bracketed notation: [::1]:443 -> ::1
        if (server.startsWith("[")) {
            val end = server.indexOf(']')
            return if (end > 1) server.substring(1, end) else server
        }
        return server.substringBeforeLast(':').ifEmpty { server }
    }

    private fun ipv4(value: String): Long? {
        val parts = value.split('.')
        if (parts.size != 4) return null
        var address = 0L
        for (part in parts) {
            val octet = part.toIntOrNull() ?: return null
            if (octet !in 0..255 || octet.toString() != part) return null
            address = (address shl 8) or octet.toLong()
        }
        return address
    }

    private fun validNetwork(clientIp: String, serverIp: String, prefix: Int, explicit: Boolean): Boolean {
        if (prefix !in 1..30) return false
        val client = ipv4(clientIp) ?: return false
        val server = ipv4(serverIp) ?: return false
        val hostMask = (1L shl (32 - prefix)) - 1
        val first = client and hostMask.inv()
        val last = first or hostMask
        // Старые ключи без блока n не задают адрес шлюза.
        if (client == first || client == last || client == server) return false
        if (explicit && (server <= first || server >= last)) return false
        return first > 0x00ff_ffffL && last < 0xe000_0000L &&
            (last < 0x7f00_0000L || first > 0x7fff_ffffL) &&
            (last < 0xa9fe_0000L || first > 0xa9fe_ffffL)
    }
}
