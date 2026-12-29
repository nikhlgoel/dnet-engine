package io.github.nikhlgoel.dnet.vpn

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.os.Handler
import android.os.Looper
import java.net.Inet4Address

/** The phone's own networks, never the tunnel: what the core dials out through and is told about. */
class Networks(context: Context, private val changed: (Network?) -> Unit) {
    private val connectivity = context.getSystemService(ConnectivityManager::class.java)

    @Volatile
    var current: Network? = connectivity.activeNetwork?.takeIf { underlying(it) }
        private set

    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) = take(network)
        override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) = take(network)
        override fun onLinkPropertiesChanged(network: Network, link: LinkProperties) = take(network)
        override fun onLost(network: Network) {
            if (current == network) {
                current = null
                changed(null)
            }
        }
    }

    private fun take(network: Network) {
        current = network
        changed(network)
    }

    private fun underlying(network: Network): Boolean =
        connectivity.getNetworkCapabilities(network)?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) == true

    fun start() {
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val handler = Handler(Looper.getMainLooper())
        if (Build.VERSION.SDK_INT >= 31) {
            connectivity.registerBestMatchingNetworkCallback(request, callback, handler)
        } else {
            connectivity.requestNetwork(request, callback, handler)
        }
    }

    fun stop() {
        runCatching { connectivity.unregisterNetworkCallback(callback) }
    }

    fun link(): LinkProperties? = current?.let { connectivity.getLinkProperties(it) }

    /** Which network it is and what it gives: differs only when a connection made before may no longer work. */
    fun key(): String? = current?.let { network ->
        val link = connectivity.getLinkProperties(network)
        "$network ${link?.linkAddresses} ${link?.dnsServers} ${link?.privateDnsServerName}"
    }

    /** The kind of network, in a person's words; null when there is none. */
    fun kind(): String? = current?.let { network ->
        val has = connectivity.getNetworkCapabilities(network) ?: return null
        when {
            has.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "Wi-Fi"
            has.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "mobile data"
            has.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "a wired network"
            else -> "another network"
        }
    }

    /** The address of a server, looked up outside the tunnel. */
    fun resolve(host: String): String {
        val network = current ?: throw IllegalStateException("there is no network")
        return network.getAllByName(host).filterIsInstance<Inet4Address>().firstOrNull()?.hostAddress
            ?: throw IllegalStateException("the server's address could not be found")
    }
}
