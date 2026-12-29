package io.github.nikhlgoel.dnet

import android.content.Context
import android.os.Handler
import android.os.Looper
import org.json.JSONArray
import org.json.JSONObject
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * The app's one memory: what is kept (sealed) and what is only true now (the connection). Screens, the tile and the
 * service all read it here, and are told when it changes.
 */
object Repo {
    private lateinit var store: Store
    private var kept = JSONObject()
    private val main = Handler(Looper.getMainLooper())
    /** Goes up with every change to what is kept, so a watcher can tell without copying it. */
    @Volatile var revision = 0L
        private set
    private val listeners = mutableListOf<() -> Unit>()

    /** True now, never saved: the connection as the service sees it. */
    var connection = Connection()
        private set
    var update: JSONObject? = null
        private set
    /** The port on this phone that leads to the connected server's door, for adding people (ADR-0019). */
    @Volatile var toServer = 0

    /** An invite that has been read and waits for the person to say yes. */
    var draft: JSONObject? = null
        set(value) {
            field = value
            changed()
        }

    @Synchronized
    fun init(context: Context) {
        store = Store(context)
        kept = store.load()
        // T269: the screens that held a private key while waiting are gone, and so is what they held.
        if (kept.has("pending") || kept.has("codeJoin")) {
            kept.remove("pending")
            kept.remove("codeJoin")
            store.save(kept)
        }
    }

    /** A copy of what is kept. */
    @Synchronized
    fun read(): JSONObject = JSONObject(kept.toString())

    fun settings(): JSONObject {
        val given = read().optJSONObject("settings") ?: JSONObject()
        val all = JSONObject()
            .put("method", "auto")
            .put("protection", "strong")
            .put("pageFilter", false)
            .put("encryptedDnsBlock", true)
            .put("theme", "system")
            .put("autoUpdate", true)
            .put("alertLost", true)
            .put("reduceMotion", false)
            .put("solid", false)
            .put("consentedUse", false)
        given.keys().forEach { all.put(it, given.get(it)) }
        return all
    }

    /** Change what is kept, save it, and tell whoever is watching. */
    fun edit(change: (JSONObject) -> Unit) {
        synchronized(this) {
            val next = JSONObject(kept.toString())
            change(next)
            store.save(next)
            kept = next
            revision++
        }
        changed()
    }

    /** One line of what happened. Numbers travel as numbers; the page puts them into words. */
    fun note(kind: String, title: String, detail: String = "", numbers: Map<String, Long> = emptyMap()) {
        edit { state ->
            val old = state.optJSONArray("activity") ?: JSONArray()
            val entry = JSONObject().put("at", System.currentTimeMillis()).put("kind", kind).put("title", title).put("detail", detail)
            numbers.forEach { (name, value) -> entry.put(name, value) }
            val next = JSONArray().put(entry)
            for (i in 0 until minOf(old.length(), ACTIVITY - 1)) next.put(old.get(i))
            state.put("activity", next)
        }
    }

    /** Add to today's traffic through the tunnel; the last [DAYS] days are kept. */
    fun addUsage(down: Long, up: Long) {
        val day = SimpleDateFormat("yyyy-MM-dd", Locale.US).format(Date())
        edit { state ->
            val held = state.optJSONArray("usage") ?: JSONArray()
            val days = (0 until held.length()).map { held.getJSONObject(it) }.toMutableList()
            val today = days.lastOrNull()?.takeIf { it.optString("day") == day }
                ?: JSONObject().put("day", day).put("down", 0L).put("up", 0L).also { days.add(it) }
            today.put("down", today.optLong("down") + down).put("up", today.optLong("up") + up)
            state.put("usage", JSONArray(days.takeLast(DAYS)))
        }
    }

    /** Everything through the tunnel today, saved already or not yet. */
    @Synchronized
    fun usedToday(): Long {
        val days = kept.optJSONArray("usage")
        val last = days?.optJSONObject(days.length() - 1)
        val today = SimpleDateFormat("yyyy-MM-dd", Locale.US).format(Date())
        val saved = if (last?.optString("day") == today) last.optLong("down") + last.optLong("up") else 0
        return saved + connection.unsavedDown + connection.unsavedUp
    }

    fun server(id: String?): JSONObject? {
        val servers = read().optJSONArray("servers") ?: return null
        return (0 until servers.length()).map { servers.getJSONObject(it) }.firstOrNull { it.optString("id") == id }
    }

    fun selected(): JSONObject? {
        val state = read()
        val servers = state.optJSONArray("servers") ?: return null
        if (servers.length() == 0) return null
        return server(state.optString("selected")) ?: servers.getJSONObject(0)
    }

    fun setConnection(change: (Connection) -> Connection) {
        synchronized(this) { connection = change(connection) }
        changed()
    }

    fun setUpdate(value: JSONObject?) {
        update = value
        changed()
    }

    fun forgetEverything() {
        synchronized(this) {
            store.clear()
            kept = JSONObject()
            revision++
            draft = null
            update = null
        }
        changed()
    }

    fun watch(listener: () -> Unit): () -> Unit {
        listeners.add(listener)
        return { listeners.remove(listener) }
    }

    fun changed() {
        main.post { listeners.toList().forEach { it() } }
    }

    private const val ACTIVITY = 200
    private const val DAYS = 7
}

/** What the home screen says. `state` is off, finding, connected, failed, paused or revoked. */
data class Connection(
    val state: String = "off",
    val since: Long = 0,
    val server: String = "",
    val method: String = "",
    val delayMs: Int = 0,
    val down: Long = 0,
    val up: Long = 0,
    val downTotal: Long = 0,
    val upTotal: Long = 0,
    /** Since the person turned DNet on; it outlives the reloads that restart the core's own totals. */
    val sessionSince: Long = 0,
    val sessionDown: Long = 0,
    val sessionUp: Long = 0,
    /** The part of the session not yet written into today's figures. */
    val unsavedDown: Long = 0,
    val unsavedUp: Long = 0,
    /** Requests for adverts and trackers the browser filter has stopped. */
    val refused: Long = 0,
    val reason: String = "",
    /** When a pause ends and DNet turns itself back on; 0 when not paused. */
    val pausedUntil: Long = 0,
    /** Fastest second of the session and the mean of the seconds in which something moved, in bytes a second. */
    val peak: Long = 0,
    val average: Long = 0,
    /** Android's "Block connections without VPN", as last seen by the service: its own kill switch. */
    val lockdown: Boolean? = null,
    val alwaysOn: Boolean? = null,
    /** Android's Private DNS, when set to a named host: it looks names up in place of the tunnel's own. */
    val privateDns: String = "",
) {
    fun json(): JSONObject = JSONObject()
        .put("state", state).put("since", since).put("server", server).put("method", method)
        .put("delayMs", delayMs).put("down", down).put("up", up).put("downTotal", downTotal).put("upTotal", upTotal)
        .put("sessionSince", sessionSince).put("sessionDown", sessionDown).put("sessionUp", sessionUp).put("refused", refused).put("unsavedDown", unsavedDown).put("unsavedUp", unsavedUp)
        .put("reason", reason).put("pausedUntil", pausedUntil).put("lockdown", lockdown ?: JSONObject.NULL).put("alwaysOn", alwaysOn ?: JSONObject.NULL)
        .put("privateDns", privateDns)
}
