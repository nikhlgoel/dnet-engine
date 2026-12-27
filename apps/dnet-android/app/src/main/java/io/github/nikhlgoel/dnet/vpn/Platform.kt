package io.github.nikhlgoel.dnet.vpn

import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.IpPrefix
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.Process
import android.system.OsConstants
import io.nekohasekai.libbox.BridgeOptions
import io.nekohasekai.libbox.BridgeSession
import io.nekohasekai.libbox.ConnectionOwner
import io.nekohasekai.libbox.InterfaceUpdateListener
import io.nekohasekai.libbox.LocalDNSTransport
import io.nekohasekai.libbox.NeighborUpdateListener
import io.nekohasekai.libbox.NetworkInterface
import io.nekohasekai.libbox.NetworkInterfaceIterator
import io.nekohasekai.libbox.Notification
import io.nekohasekai.libbox.PlatformInterface
import io.nekohasekai.libbox.PlatformUser
import io.nekohasekai.libbox.RoutePrefixIterator
import io.nekohasekai.libbox.ShellSession
import io.nekohasekai.libbox.StringIterator
import io.nekohasekai.libbox.TunOptions
import io.nekohasekai.libbox.WIFIState
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface as JavaInterface

/** What the core asks of Android: the tunnel, the networks, who opened a connection. */
class Platform(private val service: DnetVpnService) : PlatformInterface {
    private var listener: InterfaceUpdateListener? = null
    private val resolver = Resolver { service.networks.current }

    /**
     * The tunnel's handle, kept here as well as by the core (which works on a copy). While it is held, traffic stays
     * captured: a core that restarts or fails lets nothing out around it.
     */
    private var tunnel: ParcelFileDescriptor? = null

    fun closeTunnel() {
        runCatching { tunnel?.close() }
        tunnel = null
    }

    /**
     * A tunnel that goes nowhere, for when DNet is meant to be on and cannot yet be: traffic waits in it instead of
     * going out around the server. DNet's own connections stay outside, so it can still reach the server.
     */
    fun hold() {
        if (tunnel != null) return
        check(VpnService.prepare(service) == null) { "Android has not allowed DNet to make a VPN" }
        tunnel = service.newBuilder()
            .setSession("DNet")
            .setMetered(false)
            .addAddress("172.19.0.1", 30)
            .addAddress("fdfe:dcba:9876::1", 126)
            .addRoute("0.0.0.0", 0)
            .addRoute("::", 0)
            .addDisallowedApplication(service.packageName)
            .establish()
    }

    override fun openTun(options: TunOptions): Int {
        check(VpnService.prepare(service) == null) { "Android has not allowed DNet to make a VPN" }
        val builder = service.newBuilder()
            .setSession("DNet")
            .setMtu(options.mtu)
            .setMetered(false)
        var four = false
        var six = false
        options.inet4Address.forEach { builder.addAddress(it.address(), it.prefix()); four = true }
        options.inet6Address.forEach { builder.addAddress(it.address(), it.prefix()); six = true }
        if (options.autoRoute) {
            options.dnsServerAddress.strings().forEach(builder::addDnsServer)
            if (Build.VERSION.SDK_INT >= 33) {
                var routed4 = false
                options.inet4RouteAddress.forEach { builder.addRoute(prefix(it.address(), it.prefix())); routed4 = true }
                if (!routed4 && four) builder.addRoute("0.0.0.0", 0)
                var routed6 = false
                options.inet6RouteAddress.forEach { builder.addRoute(prefix(it.address(), it.prefix())); routed6 = true }
                if (!routed6 && six) builder.addRoute("::", 0)
                options.inet4RouteExcludeAddress.forEach { builder.excludeRoute(prefix(it.address(), it.prefix())) }
                options.inet6RouteExcludeAddress.forEach { builder.excludeRoute(prefix(it.address(), it.prefix())) }
            } else {
                // Before Android 13 there is no "exclude": the core works out the routes around them.
                options.inet4RouteRange.forEach { builder.addRoute(it.address(), it.prefix()) }
                options.inet6RouteRange.forEach { builder.addRoute(it.address(), it.prefix()) }
            }
            options.includePackage.strings().forEach {
                try { builder.addAllowedApplication(it) } catch (_: PackageManager.NameNotFoundException) {}
            }
            options.excludePackage.strings().forEach {
                try { builder.addDisallowedApplication(it) } catch (_: PackageManager.NameNotFoundException) {}
            }
        }
        val opened = builder.establish() ?: error("Android would not make the tunnel")
        // The new one is in before the old one goes, so there is no moment without a tunnel.
        closeTunnel()
        tunnel = opened
        return opened.fd
    }

    private fun prefix(address: String, length: Int) = IpPrefix(InetAddress.getByName(address), length)

    override fun usePlatformAutoDetectInterfaceControl(): Boolean = true

    /** The core's own connections must not go back into the tunnel. */
    override fun autoDetectInterfaceControl(fd: Int) {
        check(service.protect(fd)) { "a connection could not be kept outside the tunnel" }
    }

    override fun startDefaultInterfaceMonitor(listener: InterfaceUpdateListener) {
        this.listener = listener
        networkChanged()
    }

    override fun closeDefaultInterfaceMonitor(listener: InterfaceUpdateListener) {
        this.listener = null
    }

    fun networkChanged() {
        val listener = listener ?: return
        val network = service.networks.current
        val name = service.networks.link()?.interfaceName
        if (network == null || name == null) {
            listener.updateDefaultInterface("", -1, false, false)
            return
        }
        val index = runCatching { JavaInterface.getByName(name)?.index }.getOrNull() ?: return
        val capabilities = service.getSystemService(ConnectivityManager::class.java).getNetworkCapabilities(network)
        val metered = capabilities?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED) != true
        listener.updateDefaultInterface(name, index, metered, false)
    }

    override fun getInterfaces(): NetworkInterfaceIterator {
        val connectivity = service.getSystemService(ConnectivityManager::class.java)
        @Suppress("DEPRECATION")
        val found = connectivity.allNetworks.mapNotNull { network ->
            val capabilities = connectivity.getNetworkCapabilities(network) ?: return@mapNotNull null
            if (!capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) return@mapNotNull null
            val link = connectivity.getLinkProperties(network) ?: return@mapNotNull null
            val name = link.interfaceName ?: return@mapNotNull null
            val java = runCatching { JavaInterface.getByName(name) }.getOrNull() ?: return@mapNotNull null
            NetworkInterface().apply {
                this.name = name
                index = java.index
                mtu = runCatching { java.mtu }.getOrDefault(1500)
                addresses = Strings(java.interfaceAddresses.mapNotNull { a ->
                    a.address.hostAddress?.substringBefore('%')?.let { "$it/${a.networkPrefixLength}" }
                })
                flags = OsConstants.IFF_UP or OsConstants.IFF_RUNNING or
                    (if (java.supportsMulticast()) OsConstants.IFF_MULTICAST else 0)
                type = when {
                    capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> 0
                    capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> 1
                    capabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> 2
                    else -> 3
                }
                dnsServer = Strings(link.dnsServers.mapNotNull { it.hostAddress })
                gateway = Strings(link.routes.filter { it.isDefaultRoute }.mapNotNull { it.gateway?.hostAddress })
                metered = !capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
            }
        }
        return object : NetworkInterfaceIterator {
            private val rest = found.iterator()
            override fun hasNext() = rest.hasNext()
            override fun next(): NetworkInterface = rest.next()
        }
    }

    override fun findConnectionOwner(
        ipProtocol: Int,
        sourceAddress: String,
        sourcePort: Int,
        destinationAddress: String,
        destinationPort: Int,
    ): ConnectionOwner {
        val uid = service.getSystemService(ConnectivityManager::class.java).getConnectionOwnerUid(
            ipProtocol,
            InetSocketAddress(sourceAddress, sourcePort),
            InetSocketAddress(destinationAddress, destinationPort),
        )
        check(uid != Process.INVALID_UID) { "no app owns this connection" }
        val packages = service.packageManager.getPackagesForUid(uid)?.toList().orEmpty()
        return ConnectionOwner().apply {
            userId = uid
            userName = packages.firstOrNull().orEmpty()
            setAndroidPackageNames(Strings(packages))
        }
    }

    override fun localDNSTransport(): LocalDNSTransport = resolver

    override fun includeAllNetworks(): Boolean = false

    override fun underNetworkExtension(): Boolean = false

    /** The Wi-Fi name would need the location permission, which DNet never asks for. */
    override fun readWIFIState(): WIFIState? = null

    override fun clearDNSCache() {}

    override fun registerMyInterface(name: String) {}

    override fun sendNotification(notification: Notification) {}

    override fun cancelNotification(identifier: String, typeID: Int) {}

    override fun startNeighborMonitor(listener: NeighborUpdateListener) {}

    override fun closeNeighborMonitor(listener: NeighborUpdateListener) {}

    // Nothing below is used: the app runs no shell, no SSH server and no bridge.
    override fun usePlatformShell(): Boolean = false
    override fun checkPlatformShell() = error("not available")
    override fun openShellSession(
        user: PlatformUser, command: String, environ: StringIterator, term: String, rows: Int, cols: Int,
    ): ShellSession = error("not available")
    override fun lookupUser(username: String): PlatformUser = error("not available")
    override fun lookupSFTPServer(): String = error("not available")
    override fun readSystemSSHHostKey(): String = error("not available")
    override fun tailscaleHostname(): String = ""
    override fun usePlatformBridge(): Boolean = false
    override fun createBridge(options: BridgeOptions): BridgeSession = error("not available")
}

/** A list in the form the core reads. */
class Strings(private val items: List<String>) : StringIterator {
    private var at = 0
    override fun hasNext(): Boolean = at < items.size
    override fun len(): Int = items.size
    override fun next(): String = items[at++]
}

fun StringIterator?.strings(): List<String> {
    if (this == null) return emptyList()
    val all = mutableListOf<String>()
    while (hasNext()) all.add(next())
    return all
}

private inline fun RoutePrefixIterator?.forEach(action: (io.nekohasekai.libbox.RoutePrefix) -> Unit) {
    if (this == null) return
    while (hasNext()) action(next())
}
