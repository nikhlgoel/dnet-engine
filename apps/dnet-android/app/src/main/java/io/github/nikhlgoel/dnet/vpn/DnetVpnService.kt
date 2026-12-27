package io.github.nikhlgoel.dnet.vpn

import android.app.AlarmManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.PowerManager
import android.util.Log
import io.github.nikhlgoel.dnet.Core
import io.github.nikhlgoel.dnet.Fetch
import io.github.nikhlgoel.dnet.Notify
import io.github.nikhlgoel.dnet.PageFilter
import io.github.nikhlgoel.dnet.R
import io.github.nikhlgoel.dnet.Repo
import io.github.nikhlgoel.dnet.Updater
import io.nekohasekai.libbox.CommandClient
import io.nekohasekai.libbox.CommandClientHandler
import io.nekohasekai.libbox.CommandClientOptions
import io.nekohasekai.libbox.CommandServer
import io.nekohasekai.libbox.CommandServerHandler
import io.nekohasekai.libbox.ConnectionEvents
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.LogIterator
import io.nekohasekai.libbox.OutboundGroupItemIterator
import io.nekohasekai.libbox.OutboundGroupIterator
import io.nekohasekai.libbox.OverrideOptions
import io.nekohasekai.libbox.StatusMessage
import io.nekohasekai.libbox.StringIterator
import io.nekohasekai.libbox.SystemProxyStatus
import org.json.JSONArray
import org.json.JSONObject
import java.net.ServerSocket
import java.net.InetAddress
import java.io.File
import java.net.Inet4Address
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit

/**
 * The tunnel, running whether or not any screen is open. Android starts it when the person turns DNet on, from the
 * tile, or by itself when "Always-on VPN" is set.
 *
 * Fail closed: when the server cannot be reached, or the core fails, the tunnel stays up and traffic waits in it. It
 * comes down only when the person turns DNet off, or Android takes the VPN away.
 */
class DnetVpnService : VpnService(), CommandServerHandler {
    // Every change to the tunnel happens here, one at a time.
    private val engine = Executors.newSingleThreadScheduledExecutor()
    lateinit var networks: Networks
        private set
    private lateinit var platform: Platform
    private var server: CommandServer? = null
    /** Set when Android is taking the service away: nothing new is done, only what clears up. */
    @Volatile private var destroyed = false
    private var client: CommandClient? = null
    private var watch: ScheduledFuture<*>? = null
    private var running = false
    private var findingSince = 0L
    private var misses = 0
    private var retry: ScheduledFuture<*>? = null
    private var retryIn = RETRY_FIRST_S
    // One session is from turning DNet on to turning it off; the core starts its totals again at every reload.
    private var sessionSince = 0L
    private var baseDown = 0L
    private var baseUp = 0L
    private var lastDown = 0L
    private var lastUp = 0L
    private var savedDown = 0L
    private var savedUp = 0L
    private var ticks = 0
    private var reports = 0
    private var lostAt = 0L
    private var reloading = false
    /** While above zero the tunnel is down because the person asked for a pause, and nothing but its end brings it back. */
    private var pausedUntil = 0L
    private var resume: ScheduledFuture<*>? = null
    private val speed = Speed()
    private var link: String? = null
    private var kind: String? = null

    private val screen = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            when (intent.action) {
                Intent.ACTION_SCREEN_ON -> onEngine {
                    if (running) { listen(); test() }
                    // A sleeping phone can run the pause's timer late: looking at the screen puts that right.
                    if (pausedUntil > 0 && System.currentTimeMillis() >= pausedUntil) resumeNow()
                }
                // Nothing is measured while nobody is looking: the radio is left alone.
                Intent.ACTION_SCREEN_OFF -> onEngine { deafen() }
                PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED -> onEngine {
                    val idle = context.getSystemService(PowerManager::class.java).isDeviceIdleMode
                    if (idle) server?.pause() else server?.wake()
                }
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        networks = Networks(this) { onEngine { networkChanged() } }
        platform = Platform(this)
        networks.start()
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_ON)
            addAction(Intent.ACTION_SCREEN_OFF)
            addAction(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED)
        }
        registerReceiver(screen, filter)
        // While DNet runs for days with no screen open, its lists and its own version still stay current.
        engine.scheduleWithFixedDelay({
            Thread {
                runCatching {
                    Updater.maybeCheck(this)
                    if (Fetch.listsIfDue(this)) reload(this)
                }
            }.start()
        }, 2, 6 * 60, TimeUnit.MINUTES)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            OFF -> {
                onEngine { stop("off") }
                return START_NOT_STICKY
            }
            RELOAD, TEST -> {
                // Ask what the person wants, never whether it is running: a start may still be under way, and ending
                // the service then would tear it down and leave traffic going around the server.
                if (!Repo.read().optBoolean("wanted")) {
                    stopSelf(startId)
                    return START_NOT_STICKY
                }
                // Queued behind that start. After a start that failed, both mean: try again. A pause is left alone:
                // what changed is picked up when it ends.
                onEngine { if (pausedUntil == 0L) { if (intent.action == TEST && running) test() else start() } }
            }
            PAUSE -> onEngine { pause() }
            // The pause is over, or was cut short. It never turns on what has since been turned off.
            RESUME -> {
                if (!Repo.read().optBoolean("wanted")) {
                    stopSelf(startId)
                    return START_NOT_STICKY
                }
                foreground()
                onEngine { if (pausedUntil > 0) resumeNow() else if (!running) start() }
            }
            else -> {
                // Asked by the app or the tile, or started by Android itself (always-on, or after being killed).
                if (intent == null && !Repo.read().optBoolean("wanted")) {
                    stopSelf(startId)
                    return START_NOT_STICKY
                }
                foreground()
                Repo.edit { it.put("wanted", true).put("bootCount", ResumeReceiver.bootCount(this)) }
                onEngine { start() }
            }
        }
        return START_STICKY
    }

    private fun foreground() {
        val notification = Notify.ongoing(this)
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(Notify.ONGOING, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED)
        } else {
            startForeground(Notify.ONGOING, notification)
        }
    }

    private fun onEngine(work: () -> Unit) {
        if (destroyed) return
        engine.execute {
            if (destroyed) return@execute
            try {
                work()
            } catch (e: Throwable) {
                Log.e(TAG, "engine", e)
                fail(e.message ?: e.javaClass.simpleName)
            }
        }
    }

    private fun start() {
        val chosen = Repo.selected() ?: run {
            fail("Add a server first.")
            stop("off")
            return
        }
        val label = chosen.optString("label")
        endPause()
        findingSince = System.currentTimeMillis()
        misses = 0
        reloading = running
        if (sessionSince == 0L) {
            sessionSince = findingSince
            baseDown = 0; baseUp = 0; savedDown = 0; savedUp = 0
            speed.clear()
            lostAt = 0
            kind = networks.kind()
        } else {
            baseDown += lastDown
            baseUp += lastUp
        }
        lastDown = 0
        lastUp = 0
        Repo.setConnection {
            it.copy(state = "finding", since = findingSince, server = label, method = "", delayMs = 0, reason = "",
                sessionSince = sessionSince, sessionDown = baseDown, sessionUp = baseUp, pausedUntil = 0,
                lockdown = isLockdownEnabled, alwaysOn = isAlwaysOn, privateDns = privateDns())
        }
        foreground()

        val config = config(chosen)
        val server = this.server ?: CommandServer(this, platform).also {
            it.start()
            this.server = it
        }
        server.startOrReloadService(
            config,
            OverrideOptions().apply {
                includePackage = Strings(emptyList())
                excludePackage = Strings(emptyList())
            },
        )
        running = true
        retry?.cancel(false)
        retryIn = RETRY_FIRST_S
        listen()
        schedule()
        engine.schedule({ onEngine { test() } }, 700, TimeUnit.MILLISECONDS)
    }

    private fun config(chosen: JSONObject): String {
        val state = Repo.read()
        val settings = Repo.settings()
        val args = JSONObject()
        args.put("server", JSONObject()
            .put("address", networks.resolve(chosen.getString("host")))
            .put("credentials", chosen.getString("credentials")))
        args.put("method", settings.getString("method"))
        // One half of the placeholder pool for as long as the tunnel stays on; the other after it was turned off.
        args.put("fakeip", if (state.optBoolean("fakeipSecond")) "second" else "first")
        args.put("rules", state.optJSONArray("rules") ?: JSONArray())
        val apps = JSONArray()
        state.optJSONObject("apps")?.let { map ->
            map.keys().forEach { apps.put(JSONObject().put("package", it).put("action", map.getString(it))) }
        }
        args.put("apps", apps)
        state.optJSONObject("second")?.let { second ->
            val details = second.getJSONObject("second")
            args.put("second", details)
            // Looked up outside the tunnel; a second server that cannot be found must not stop the first.
            runCatching { networks.resolve(details.getString("host")) }.getOrNull()
                ?.let { args.put("secondAddress", it) }
        }
        // With Private DNS set to a named host, refusing encrypted lookups would leave the phone with no names at all.
        args.put("encryptedDnsBlock", settings.getBoolean("encryptedDnsBlock") && privateDns().isEmpty())
        val list = File(filesDir, "lists/blocked.srs")
        if (settings.getString("protection") != "off" && list.exists()) args.put("blockList", list.path)
        val inUse = JSONArray()
        networks.link()?.linkAddresses?.filter { it.address is Inet4Address }?.forEach {
            inUse.put(JSONArray().put(it.address.hostAddress).put(it.prefixLength))
        }
        args.put("inUse", inUse)
        PageFilter.start(this)?.let { args.put("filter", it) }
        Repo.toServer = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { it.localPort }
        args.put("toServer", Repo.toServer)
        return Core.ask("config", args).getString("config")
    }

    private fun privateDns(): String = networks.link()?.privateDnsServerName.orEmpty()

    private fun networkChanged() {
        // Android also says "changed" for a signal bar; open connections are only dropped when the network differs.
        val now = networks.key()
        if (now == link) return
        link = now
        noteNetwork()
        platform.networkChanged()
        setUnderlyingNetworks(networks.current?.let { arrayOf(it) })
        Repo.setConnection { it.copy(privateDns = privateDns()) }
        if (!running) {
            // A start that failed for want of a network is tried again as soon as there is one; a pause is not one.
            if (pausedUntil == 0L && networks.current != null && Repo.read().optBoolean("wanted")) start()
            return
        }
        if (networks.current == null) {
            Repo.setConnection { it.copy(state = "finding", delayMs = 0, reason = "Waiting for a network.") }
            foreground()
            findingSince = System.currentTimeMillis()
        } else {
            server?.resetNetwork()
            engine.schedule({ onEngine { test() } }, 500, TimeUnit.MILLISECONDS)
        }
    }

    private fun noteNetwork() {
        val now = networks.kind()
        if (sessionSince == 0L || now == kind) return
        Repo.note("network", if (now == null) "The network went away" else "Now on $now")
        kind = now
    }

    private fun traffic(down: Long, up: Long, downTotal: Long, upTotal: Long) {
        if (sessionSince == 0L || !running) return
        speed.add(down, up)
        lastDown = downTotal
        lastUp = upTotal
        val refused = if (PageFilter.running) runCatching { Core.ask("filter_stats", JSONObject()).getLong("refused") }.getOrDefault(0) else 0
        Repo.setConnection {
            it.copy(down = down, up = up, downTotal = downTotal, upTotal = upTotal,
                sessionDown = baseDown + downTotal, sessionUp = baseUp + upTotal, refused = refused,
                unsavedDown = maxOf(baseDown + downTotal - savedDown, 0), unsavedUp = maxOf(baseUp + upTotal - savedUp, 0),
                peak = speed.peak, average = speed.average)
        }
        // The reports only come while the screen is on, so the notification's figures move only when they can be seen.
        if (++reports % 2 == 0) Notify.update(this)
    }

    /**
     * Take the tunnel down for a while because the person asked. It is theirs to ask: this is not what happens when a
     * server cannot be reached, where traffic is held back.
     */
    private fun pause() {
        // With Android set to block everything outside the VPN, a pause would only cut the internet off.
        if (!running || isLockdownEnabled) return
        saveUsage()
        pausedUntil = System.currentTimeMillis() + PAUSE_MS
        running = false
        takeDown()
        val until = pausedUntil
        Repo.setConnection { it.copy(state = "paused", pausedUntil = until, delayMs = 0, down = 0, up = 0, reason = "") }
        Repo.note("paused", "Paused", "Traffic goes directly until DNet turns back on.")
        foreground()
        resume = engine.schedule({ onEngine { if (pausedUntil > 0) resumeNow() } }, PAUSE_MS, TimeUnit.MILLISECONDS)
        getSystemService(AlarmManager::class.java).setAndAllowWhileIdle(AlarmManager.RTC_WAKEUP, until, resumeAlarm())
    }

    private fun resumeNow() {
        endPause()
        // Another VPN app may have taken over during the pause; taking it back needs the person.
        if (prepare(this) != null) {
            stop("revoked")
            Notify.revoked(this)
        } else {
            start()
        }
    }

    private fun endPause() {
        if (pausedUntil == 0L) return
        pausedUntil = 0
        resume?.cancel(false)
        getSystemService(AlarmManager::class.java).cancel(resumeAlarm())
    }

    private fun resumeAlarm(): PendingIntent = PendingIntent.getForegroundService(
        this, 5, intent(this, RESUME), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
    )

    /** Close the core and the tunnel, and forget which name each placeholder stood for. */
    private fun takeDown() {
        watch?.cancel(false)
        retry?.cancel(false)
        deafen()
        runCatching { server?.closeService() }
        platform.closeTunnel()
        PageFilter.stop()
        File(filesDir, "core/names.db").delete()
        Repo.edit { it.put("fakeipSecond", !it.optBoolean("fakeipSecond")) }
    }

    /** Put what has passed since the last time into today's figures. Not every second: saving is sealed and costs. */
    private fun saveUsage() {
        val down = baseDown + lastDown - savedDown
        val up = baseUp + lastUp - savedUp
        if (down <= 0 && up <= 0) return
        savedDown += down
        savedUp += up
        Repo.addUsage(maxOf(down, 0), maxOf(up, 0))
        Repo.setConnection { it.copy(unsavedDown = 0, unsavedUp = 0) }
    }

    /** Ask the core to time the methods again. Its answer arrives through [Groups]. */
    private fun test() {
        if (running) runCatching { client?.urlTest(GROUP) }
    }

    private fun schedule() {
        watch?.cancel(false)
        watch = engine.scheduleWithFixedDelay({
            onEngine {
                // A certificate removed while the filter runs would leave every page with a warning: take the filter out.
                if (running && PageFilter.running && System.currentTimeMillis() / 1000 % 60 < 5 && !PageFilter.installed()) {
                    start()
                    return@onEngine
                }
                if (!running || client == null) return@onEngine
                if (++ticks % 6 == 0) saveUsage()
                val connection = Repo.connection
                if (connection.state == "connected") {
                    // Every twenty seconds: the response time on screen is then never much out of date.
                    if (ticks % 4 == 0) test()
                } else {
                    if (connection.state == "finding" && System.currentTimeMillis() - findingSince > GIVE_UP_MS) {
                        unreachable()
                    }
                    test()
                }
            }
        }, 5, 5, TimeUnit.SECONDS)
    }

    private fun unreachable() {
        val reason = if (networks.current == null) "There is no network."
        else "The server did not answer. Your traffic is held back until it does, or until you turn DNet off."
        Repo.setConnection { it.copy(state = "failed", delayMs = 0, reason = reason) }
        Repo.note("failed", "Could not reach the server", reason)
        if (Repo.settings().getBoolean("alertLost")) Notify.lost(this)
        foreground()
    }

    private fun measured(method: String, delay: Int) {
        if (!running) return
        val before = Repo.connection
        if (delay > 0) {
            misses = 0
            val time = System.currentTimeMillis()
            val since = if (before.state == "connected") before.since else time
            Repo.setConnection { it.copy(state = "connected", since = since, method = method, delayMs = delay, reason = "") }
            Notify.settled(this)
            if (before.state != "connected") {
                when {
                    lostAt > 0 -> Repo.note("back", "Connected again", "Using ${methodName(method)}.", mapOf("seconds" to (time - lostAt) / 1000))
                    // A changed setting restarts the core: that is not news.
                    !reloading -> Repo.note("connected", "Connected to ${before.server}", "Using ${methodName(method)}.",
                        mapOf("seconds" to (time - findingSince) / 1000))
                }
                lostAt = 0
                reloading = false
                foreground()
                // The first answer includes setting up the connection to the server; ask again now that it is there.
                engine.schedule({ onEngine { test() } }, 3, TimeUnit.SECONDS)
            } else if (before.method.isNotEmpty() && before.method != method) {
                Repo.note("connected", "Switched to another way to the server", "Now using ${methodName(method)}.")
            }
        } else if (before.state == "connected" && ++misses < 3) {
            // One lost answer is not a lost connection: ask again straight away.
            engine.schedule({ onEngine { test() } }, 2, TimeUnit.SECONDS)
        } else if (before.state == "connected") {
            findingSince = System.currentTimeMillis()
            lostAt = findingSince
            Repo.setConnection { it.copy(state = "finding", delayMs = 0, since = findingSince) }
            Repo.note("lost", "The connection stopped answering", "Looking for a way through again.")
            foreground()
        }
    }

    private fun methodName(tag: String) = when (tag) {
        "hy2" -> "the fast way"
        "reality" -> "the disguised way"
        else -> tag
    }

    private fun listen() {
        deafen()
        if (!getSystemService(PowerManager::class.java).isInteractive) return
        val options = CommandClientOptions().apply {
            addCommand(Libbox.CommandStatus)
            addCommand(Libbox.CommandGroup)
            addCommand(Libbox.CommandLog)
            statusInterval = TimeUnit.SECONDS.toNanos(1)
        }
        client = CommandClient(Groups(), options).also { it.connect() }
    }

    private fun deafen() {
        runCatching { client?.disconnect() }
        client = null
    }

    private fun fail(reason: String) {
        Repo.setConnection { it.copy(state = "failed", delayMs = 0, reason = reason) }
        Repo.note("failed", "DNet could not connect", reason)
        // The next try gets a new port and passwords for the page filter: another app may have taken the old port.
        PageFilter.stop()
        if (!Repo.read().optBoolean("wanted")) return
        runCatching { foreground() }
        // Fail closed: what cannot go through the server waits; it does not go around it.
        runCatching { platform.hold() }.onFailure { Log.e(TAG, "hold", it) }
        retry?.cancel(false)
        retry = engine.schedule({ onEngine { if (Repo.read().optBoolean("wanted")) start() } }, retryIn, TimeUnit.SECONDS)
        retryIn = minOf(retryIn * 2, RETRY_MOST_S)
    }

    /** Take the tunnel down: the person turned DNet off, or Android took the VPN away. */
    private fun stop(state: String) {
        val paused = pausedUntil > 0
        val was = running || paused
        // Turning off answers the warnings; being turned off by Android raises its own after this.
        Notify.settled(this)
        endPause()
        saveUsage()
        val numbers = mapOf(
            "seconds" to if (sessionSince == 0L) 0 else (System.currentTimeMillis() - sessionSince) / 1000,
            "down" to baseDown + lastDown,
            "up" to baseUp + lastUp,
        )
        sessionSince = 0
        lastDown = 0
        lastUp = 0
        running = false
        // A pause has already taken it down; doing so again would hand the next session the old placeholders.
        if (!paused) takeDown()
        Repo.edit { it.put("wanted", false) }
        Repo.setConnection { io.github.nikhlgoel.dnet.Connection(state = state, lockdown = it.lockdown, alwaysOn = it.alwaysOn) }
        if (was) {
            if (state == "revoked") Repo.note("revoked", "Turned off by Android", "Another VPN app, or Android’s settings, took over.", numbers)
            else Repo.note("off", "Turned off", "", numbers)
        }
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    fun newBuilder(): Builder = Builder()

    override fun onRevoke() {
        onEngine {
            stop("revoked")
            Notify.revoked(this)
        }
    }

    override fun onDestroy() {
        runCatching { unregisterReceiver(screen) }
        networks.stop()
        destroyed = true
        // Behind whatever is under way, which finishes first: shutting the worker down from here would fail that half
        // way, with its tunnel half made.
        engine.execute {
            watch?.cancel(false)
            retry?.cancel(false)
            deafen()
            runCatching { server?.closeService() }
            runCatching { server?.close() }
            server = null
            platform.closeTunnel()
            PageFilter.stop()
            engine.shutdown()
        }
        super.onDestroy()
    }

    // What the core may ask of its host.
    override fun serviceStop() = onEngine { stop("off") }
    override fun serviceReload() = onEngine { start() }
    override fun getSystemProxyStatus(): SystemProxyStatus = SystemProxyStatus()
    override fun setSystemProxyEnabled(enabled: Boolean) {}
    override fun triggerNativeCrash() {}
    override fun writeDebugMessage(message: String) = CoreLog.add(message)
    override fun connectSSHAgent(): Int = error("not available")

    /** What the core reports while someone is looking. */
    private inner class Groups : CommandClientHandler {
        override fun connected() {
            onEngine { test() }
        }

        override fun disconnected(message: String) {}

        override fun writeGroups(message: OutboundGroupIterator) {
            while (message.hasNext()) {
                val group = message.next()
                if (group.tag != GROUP) continue
                val items = group.items
                var delay = 0
                while (items.hasNext()) {
                    val item = items.next()
                    if (item.tag == group.selected) delay = item.urlTestDelay
                }
                val selected = group.selected
                onEngine { measured(selected, delay) }
            }
        }

        override fun writeStatus(message: StatusMessage) {
            if (!message.trafficAvailable) return
            val down = message.downlink
            val up = message.uplink
            val downTotal = message.downlinkTotal
            val upTotal = message.uplinkTotal
            onEngine { traffic(down, up, downTotal, upTotal) }
        }

        override fun writeLogs(messageList: LogIterator) {
            while (messageList.hasNext()) CoreLog.add(messageList.next().message)
        }

        override fun clearLogs() {}
        override fun setDefaultLogLevel(level: Int) {}
        override fun initializeClashMode(modeList: StringIterator, currentMode: String) {}
        override fun updateClashMode(newMode: String) {}
        override fun writeConnectionEvents(events: ConnectionEvents) {}
        override fun writeOutbounds(message: OutboundGroupItemIterator) {}
    }

    companion object {
        const val ON = "io.github.nikhlgoel.dnet.ON"
        const val OFF = "io.github.nikhlgoel.dnet.OFF"
        const val RELOAD = "io.github.nikhlgoel.dnet.RELOAD"
        const val TEST = "io.github.nikhlgoel.dnet.TEST"
        const val PAUSE = "io.github.nikhlgoel.dnet.PAUSE"
        const val RESUME = "io.github.nikhlgoel.dnet.RESUME"
        const val PAUSE_MS = 5 * 60 * 1000L
        private const val GROUP = "proxy"
        private const val GIVE_UP_MS = 20_000L
        private const val RETRY_FIRST_S = 3L
        private const val RETRY_MOST_S = 60L
        private const val TAG = "dnet"

        private fun intent(context: Context, action: String) =
            Intent(context, DnetVpnService::class.java).setAction(action)

        fun on(context: Context) {
            context.startForegroundService(intent(context, ON))
        }

        fun off(context: Context) {
            context.startService(intent(context, OFF))
        }

        /** Apply changed settings to a running tunnel; nothing when it is off. */
        fun reload(context: Context) {
            val state = Repo.connection.state
            if (state != "off" && state != "revoked") context.startService(intent(context, RELOAD))
        }
    }
}

/** The last lines the core wrote, for the problem report. Kept in memory only. */
object CoreLog {
    private val COLOUR = Regex("\u001B\\[[0-9;]*m")
    private val lines = ArrayDeque<String>()

    @Synchronized
    fun add(line: String) {
        // The core colours its lines for a terminal; the report is read by a person.
        lines.addLast(line.replace(COLOUR, ""))
        while (lines.size > 200) lines.removeFirst()
    }

    @Synchronized
    fun all(): List<String> = lines.toList()
}
