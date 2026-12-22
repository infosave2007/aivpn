package com.aivpn.client

import android.net.Network
import androidx.appcompat.app.AppCompatActivity

/** Необязательный поставщик транспорта для конкретной сборки приложения. */
internal interface TransportExtension {
    fun removeProfile(context: android.content.Context, id: String)
    fun settings(activity: AppCompatActivity)
    fun session(service: AivpnService, profile: SecureStorage.ConnectionProfile): TransportSession
}

internal interface TransportSession {
    fun select(network: Network): TransportChoice?
    fun pathFailed(wasEstablished: Boolean)
    fun connected(stable: Boolean)
    suspend fun refreshConnected(service: AivpnService, current: () -> Boolean)
    suspend fun refresh(service: AivpnService, network: Network, current: () -> Boolean): Boolean
}

internal class TransportConfigurationException(message: String) : Exception(message)
