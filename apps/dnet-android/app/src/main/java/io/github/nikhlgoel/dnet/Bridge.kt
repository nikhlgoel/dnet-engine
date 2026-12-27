package io.github.nikhlgoel.dnet

import android.Manifest
import android.app.UiModeManager
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.Canvas
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.os.PowerManager
import android.util.Base64
import android.util.Log
import android.webkit.WebView
import androidx.webkit.JavaScriptReplyProxy
import androidx.webkit.WebMessageCompat
import androidx.webkit.WebViewCompat
import io.github.nikhlgoel.dnet.vpn.CoreLog
import io.github.nikhlgoel.dnet.vpn.DnetVpnService
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.util.UUID
import java.util.concurrent.Executors

/**
 * The page's only door. It asks by name; keys and passwords never cross it: the page is told a server's name and
 * address, not what opens it.
 */
class Bridge(private val activity: MainActivity) : WebViewCompat.WebMessageListener {
    private val main = Handler(Looper.getMainLooper())
    private val work = Executors.newSingleThreadExecutor()
    /** Asking a server takes as long as the server does: it must not hold up everything else the page asks for. */
    private val far = Executors.newSingleThreadExecutor()
    private var page: JavaScriptReplyProxy? = null

    override fun onPostMessage(
        view: WebView,
        message: WebMessageCompat,
        sourceOrigin: Uri,
        isMainFrame: Boolean,
        replyProxy: JavaScriptReplyProxy,
    ) {
        if (!isMainFrame) return
        page = replyProxy
        val request = runCatching { JSONObject(message.data.orEmpty()) }.getOrNull() ?: return
        val id = request.optInt("id")
        val command = request.optString("command")
        val args = request.optJSONObject("args") ?: JSONObject()
        fun answer(result: Any?) = send(JSONObject().put("id", id).put("ok", true).put("result", result ?: JSONObject.NULL))
        fun refuse(e: Throwable) {
            Log.w("dnet", command, e)
            val reason = if (e is Refused) e.message else "That did not work: ${e.message ?: e.javaClass.simpleName}."
            send(JSONObject().put("id", id).put("ok", false).put("reason", reason))
        }
        try {
            // Answered only once the splash picture is off the screen, so the opening is not played behind it.
            if (command == "ready") activity.shown { answer(null) }
            else if (command in ON_SCREEN) answer(onScreen(command, args))
            else (if (command in FAR) far else work).execute { runCatching { answer(run(command, args)) }.onFailure(::refuse) }
        } catch (e: Exception) {
            refuse(e)
        }
    }

    private fun send(value: JSONObject) {
        main.post { runCatching { page?.postMessage(value.toString()) } }
    }

    fun push() {
        work.execute { send(JSONObject().put("event", "state").put("value", state())) }
    }

    fun event(name: String, value: Any) = send(JSONObject().put("event", name).put("value", value))

    fun maybeLists() {
        work.execute {
            if (Fetch.listsIfDue(activity.applicationContext)) DnetVpnService.reload(activity)
        }
    }

    private var certificateSeen: Boolean? = null

    /** The certificate is added or removed in Android's settings: start or stop filtering pages to match. */
    fun followCertificate() {
        work.execute {
            val now = PageFilter.installed()
            if (certificateSeen != null && now != certificateSeen) {
                Repo.note("blocking", if (now) "Certificate added" else "Certificate removed",
                    if (now) "Ads can be removed inside web pages." else "Ads inside web pages are no longer removed.")
            }
            if (now != certificateSeen && Repo.settings().getBoolean("pageFilter") && now != PageFilter.running) {
                DnetVpnService.reload(activity)
            }
            certificateSeen = now
        }
    }

    /** What must happen on the screen's own thread. */
    private fun onScreen(command: String, args: JSONObject): Any? {
        when (command) {
            "connect" -> activity.connect()
            "disconnect" -> DnetVpnService.off(activity)
            "test" -> activity.startService(Intent(activity, DnetVpnService::class.java).setAction(DnetVpnService.TEST))
            "scan" -> activity.scan { event("scanned", it) }
            "open_file" -> {
                val purpose = args.optString("for")
                activity.pickFile { event("file", JSONObject().put("for", purpose).put("text", it)) }
            }
            "notifications" -> activity.askNotifications()
            "open" -> activity.open(args.getString("which"))
            "chrome" -> activity.chrome(args.getBoolean("dark"))
            "secure" -> activity.secure(args.getBoolean("on"))
            "exit" -> activity.moveTaskToBack(true)
            "share" -> activity.startActivity(
                Intent.createChooser(
                    Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, args.getString("text")),
                    null,
                ),
            )
            "copy" -> clipboard().setPrimaryClip(
                ClipData.newPlainText("DNet", args.getString("text")).apply {
                    // Kept out of the clipboard's on-screen preview.
                    if (Build.VERSION.SDK_INT >= 33) {
                        description.extras = PersistableBundle().apply { putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true) }
                    }
                },
            )
            "paste" -> return clipboard().primaryClip?.getItemAt(0)?.coerceToText(activity)?.toString().orEmpty()
        }
        return null
    }

    private fun clipboard() = activity.getSystemService(ClipboardManager::class.java)

    private fun run(command: String, args: JSONObject): Any? {
        val context = activity.applicationContext
        when (command) {
            "state" -> return state()
            "join_request" -> return joinRequest(args.optString("name"))
            "read_invite" -> return readInvite(args.getString("invite"))
            "forget_invite" -> Repo.draft = null
            "add_server" -> addServer()
            "join_code" -> joinWithCode(args.getString("code"), args.optString("name"))
            "members" -> return Core.ask("members", forServer(args.getString("id"))).apply { remove("ok") }
            "member_code" -> return Core.ask(
                "member_code",
                forServer(args.getString("id")).put("canInvite", args.optBoolean("canInvite")),
            ).apply { remove("ok") }
            "member_change" -> changeMember(args.getString("id"), args.getString("change"), args.optString("key"))
            "select_server" -> {
                Repo.edit { it.put("selected", args.getString("id")) }
                Repo.note("change", "Server changed", "Now using ${Repo.selected()?.optString("label").orEmpty()}.")
                DnetVpnService.reload(context)
            }
            "rename_server" -> editServers { servers ->
                servers.map { if (it.getString("id") == args.getString("id")) it.put("label", label(args.getString("label"))) else it }
            }
            "remove_server" -> removeServer(args.getString("id"), "Server removed")
            "set" -> {
                val key = args.getString("key")
                require(key in SETTINGS) { "not a setting" }
                Repo.edit { state ->
                    val settings = state.optJSONObject("settings") ?: JSONObject()
                    state.put("settings", settings.put(key, args.get("value")))
                }
                if (key == "method" || key == "protection" || key == "encryptedDnsBlock" || key == "pageFilter") {
                    DnetVpnService.reload(context)
                }
                if (key == "protection" || key == "pageFilter") maybeLists()
                noteSetting(key, args.get("value"))
                if (key == "theme") followTheme(args.getString("value"))
            }
            "save_certificate" -> {
                PageFilter.saveCertificate(context)
                return PageFilter.CERTIFICATE_FILE
            }
            "add_unfiltered", "remove_unfiltered" -> {
                val site = Core.ask("check_rule", JSONObject().put("kind", "domain_suffix").put("value", args.getString("value")))
                    .getString("value")
                Repo.edit { state ->
                    val held = state.optJSONArray("unfiltered") ?: JSONArray()
                    val kept = (0 until held.length()).map { held.getString(it) }.filter { it != site }
                    val next = if (command == "add_unfiltered") kept + site else kept
                    if (next.size > RULES_MAX) throw Refused("There are already $RULES_MAX sites. Remove one first.")
                    state.put("unfiltered", JSONArray(next))
                }
                DnetVpnService.reload(context)
            }
            "add_rule" -> {
                val kind = args.getString("kind")
                val value = Core.ask("check_rule", JSONObject().put("kind", kind).put("value", args.getString("value"))).getString("value")
                val action = args.getString("action")
                require(action in setOf("tunnel", "bypass", "second")) { "not a choice" }
                Repo.edit { state ->
                    val rules = state.optJSONArray("rules") ?: JSONArray()
                    val kept = objects(rules).filter { it.getString("value") != value }
                    if (kept.size >= RULES_MAX) throw Refused("There are already $RULES_MAX rules. Remove one first.")
                    state.put("rules", JSONArray(kept + JSONObject().put("kind", kind).put("value", value).put("action", action)))
                }
                Repo.note("change", "Rule for $value", way(action))
                DnetVpnService.reload(context)
            }
            "remove_rule" -> {
                val value = args.getString("value")
                Repo.edit { state ->
                    state.put("rules", JSONArray(objects(state.optJSONArray("rules")).filter { it.getString("value") != value }))
                }
                DnetVpnService.reload(context)
            }
            "apps" -> return apps()
            "set_app" -> {
                val name = args.getString("package")
                val action = args.optString("action")
                Repo.edit { state ->
                    val apps = state.optJSONObject("apps") ?: JSONObject()
                    if (action == "direct" || action == "second") apps.put(name, action) else apps.remove(name)
                    state.put("apps", apps)
                }
                val title = runCatching {
                    context.packageManager.run { getApplicationLabel(getApplicationInfo(name, 0)).toString() }
                }.getOrDefault(name)
                Repo.note("change", title, way(action))
                DnetVpnService.reload(context)
            }
            "second_import" -> {
                val checked = Core.ask("check_second", JSONObject().put("text", args.getString("text")))
                checked.remove("ok")
                Repo.edit { it.put("second", checked) }
                Repo.note("change", "Second connection added", checked.getString("host"))
                DnetVpnService.reload(context)
            }
            "second_remove" -> {
                Repo.edit { it.remove("second") }
                Repo.note("change", "Second connection removed")
                DnetVpnService.reload(context)
            }
            "lists_update" -> {
                val names = try {
                    Fetch.lists(context)
                } catch (e: java.io.IOException) {
                    Log.w("dnet", "lists", e)
                    throw Refused("The lists could not be downloaded. Check the connection and try again.")
                }
                DnetVpnService.reload(context)
                return names
            }
            "update_check" -> Updater.check(context, asked = true)
            "update_install" -> {
                if (!context.packageManager.canRequestPackageInstalls()) main.post { activity.open("install") }
                else Updater.install(context)
            }
            "report" -> return report()
            "clear_activity" -> Repo.edit { it.remove("activity") }
            "welcomed" -> Repo.edit { it.put("welcomed", true) }
            "reset" -> {
                DnetVpnService.off(context)
                Repo.forgetEverything()
                java.io.File(context.filesDir, "lists").deleteRecursively()
                java.io.File(context.filesDir, "core").deleteRecursively()
                java.io.File(context.filesDir, "core").mkdirs()
            }
            else -> error("unknown request")
        }
        return null
    }

    /** Tell Android which theme this app uses, so the splash picture of the next start matches it. */
    fun followTheme(theme: String) {
        if (Build.VERSION.SDK_INT < 31) return
        activity.getSystemService(UiModeManager::class.java).setApplicationNightMode(
            when (theme) {
                "light" -> UiModeManager.MODE_NIGHT_NO
                "dark" -> UiModeManager.MODE_NIGHT_YES
                else -> UiModeManager.MODE_NIGHT_AUTO
            },
        )
    }

    private fun way(action: String) = when (action) {
        "direct", "bypass" -> "Goes around DNet, on your normal network."
        "second" -> "Goes through the second connection."
        else -> "Goes through your server."
    }

    private fun noteSetting(key: String, value: Any) {
        val on = value == true
        when (key) {
            "protection" -> Repo.note(
                "blocking",
                mapOf("off" to "Blocking turned off", "basic" to "Blocking set to Basic", "strong" to "Blocking set to Strong", "max" to "Blocking set to Maximum")
                    .getValue(value.toString()),
            )
            "pageFilter" -> Repo.note("blocking", if (on) "Ad removal in browsers turned on" else "Ad removal in browsers turned off")
            "encryptedDnsBlock" -> Repo.note("blocking", if (on) "Apps’ own encrypted lookups blocked" else "Apps’ own encrypted lookups allowed")
        }
    }

    private fun label(text: String) = text.trim().filter { !it.isISOControl() }.take(48).ifEmpty { "My server" }

    /** This phone's key for the next server: made once, kept until an invite has used it. */
    private fun joinRequest(name: String): JSONObject {
        val wanted = name.trim().ifEmpty { Build.MODEL }
        var pending = Repo.read().optJSONObject("pending")
        if (pending == null || pending.getString("name") != wanted.take(pending.getString("name").length)) {
            val made = Core.ask("join_request", JSONObject().put("name", wanted))
            made.remove("ok")
            Repo.edit { it.put("pending", made) }
            pending = made
        }
        return JSONObject().put("name", pending.getString("name")).put("text", pending.getString("text"))
    }

    private fun readInvite(invite: String): JSONObject {
        val pending = Repo.read().optJSONObject("pending")
            ?: throw Refused("Make this phone's request first: the invite answers it.")
        val read = Core.ask("read_invite", JSONObject().put("invite", invite).put("privateKey", pending.getString("privateKey")))
        read.remove("ok")
        Repo.draft = read
        return visible(read)
    }

    private fun visible(server: JSONObject) = JSONObject()
        .put("label", server.getString("label"))
        .put("host", server.getString("host"))
        .put("methods", server.getJSONArray("methods"))

    private fun addServer() {
        saveServer(Repo.draft ?: throw Refused("Open the invite again."), "pending")
        Repo.draft = null
    }

    /** Keep a server just added, make it the one in use, and forget the key that was waiting for it. */
    private fun saveServer(draft: JSONObject, waiting: String, replaces: Boolean = true) {
        val id = UUID.randomUUID().toString()
        Repo.edit { state ->
            val host = draft.getString("host")
            // A second invite from the same server replaces the first. A code never does: it is refused when the
            // phone already has that server, so a server it names by another's address is added beside it.
            val kept = objects(state.optJSONArray("servers")).filter { !replaces || it.getString("host") != host }
            val server = JSONObject(draft.toString()).put("id", id).put("label", label(draft.getString("label")))
            state.put("servers", JSONArray(kept + server))
            state.put("selected", id)
            state.remove(waiting)
        }
        Repo.note("change", "Server added", Repo.selected()?.optString("label").orEmpty())
        maybeLists()
        DnetVpnService.reload(activity.applicationContext)
    }

    private fun removeServer(id: String, what: String) {
        val context = activity.applicationContext
        val wasSelected = Repo.selected()?.optString("id") == id
        Repo.note("change", what, Repo.server(id)?.optString("label").orEmpty())
        editServers { servers -> servers.filter { it.getString("id") != id } }
        if (Repo.selected() == null) DnetVpnService.off(context) else if (wasSelected) DnetVpnService.reload(context)
    }

    /**
     * Join with a code (ADR-0018). The key made for a code is kept until the server is saved: the server answers the
     * same key again, so a join that was cut off is finished with the same code.
     */
    private fun joinWithCode(typed: String, name: String) {
        val code = typed.uppercase().filter { it.isLetterOrDigit() }
        val wanted = name.trim().ifEmpty { Build.MODEL }
        var waiting = Repo.read().optJSONObject("codeJoin")
        if (waiting == null || waiting.optString("code") != code || waiting.optString("name") != wanted) {
            val keys = Core.ask("join_request", JSONObject().put("name", wanted))
            waiting = JSONObject().put("code", code).put("name", wanted).put("privateKey", keys.getString("privateKey"))
            val made = waiting
            Repo.edit { it.put("codeJoin", made) }
        }
        val held = JSONArray(objects(Repo.read().optJSONArray("servers")).map { it.getString("host") })
        val joined = Core.ask(
            "join_code",
            JSONObject().put("code", code).put("name", wanted).put("privateKey", waiting.getString("privateKey")).put("held", held),
        )
        joined.remove("ok")
        saveServer(joined, "codeJoin", replaces = false)
    }

    /** What the shared code needs to ask a server's door as this phone. */
    private fun forServer(id: String): JSONObject {
        val server = Repo.server(id) ?: throw Refused("That server is no longer on this phone.")
        return JSONObject()
            .put("host", server.getString("host"))
            .put("label", server.getString("label"))
            .put("credentials", server.getString("credentials"))
            .put("connected", Repo.connection.state == "connected" && Repo.selected()?.optString("id") == id)
    }

    private fun changeMember(id: String, change: String, key: String) {
        Core.ask("member_change", forServer(id).put("change", change).put("key", key))
        if (change == "leave") removeServer(id, "Left the server")
    }

    private fun editServers(change: (List<JSONObject>) -> List<JSONObject>) {
        Repo.edit { it.put("servers", JSONArray(change(objects(it.optJSONArray("servers"))))) }
    }

    private fun objects(array: JSONArray?): List<JSONObject> =
        if (array == null) emptyList() else (0 until array.length()).map { array.getJSONObject(it) }

    private fun state(): JSONObject {
        val state = Repo.read()
        val context = activity.applicationContext
        val servers = JSONArray(objects(state.optJSONArray("servers")).map { visible(it).put("id", it.getString("id")) })
        val permissions = JSONObject()
            .put("notifications", Build.VERSION.SDK_INT < 33 || activity.allowed(Manifest.permission.POST_NOTIFICATIONS))
            .put("camera", activity.allowed(Manifest.permission.CAMERA))
            .put("install", context.packageManager.canRequestPackageInstalls())
            .put("vpn", android.net.VpnService.prepare(context) == null)
            .put("battery", context.getSystemService(PowerManager::class.java).isIgnoringBatteryOptimizations(context.packageName))
        val second = state.optJSONObject("second")?.let {
            JSONObject().put("host", it.getString("host")).put("ignored", it.optJSONArray("ignored") ?: JSONArray())
        }
        return JSONObject()
            .put("connection", Repo.connection.json())
            .put("settings", Repo.settings())
            .put("servers", servers)
            .put("selected", Repo.selected()?.optString("id") ?: "")
            .put("second", second ?: JSONObject.NULL)
            .put("rules", state.optJSONArray("rules") ?: JSONArray())
            .put("apps", state.optJSONObject("apps") ?: JSONObject())
            .put("activity", state.optJSONArray("activity") ?: JSONArray())
            .put("usage", state.optJSONArray("usage") ?: JSONArray())
            .put("lists", state.optJSONObject("lists") ?: JSONObject.NULL)
            .put(
                "pages",
                JSONObject()
                    .put("installed", PageFilter.installed())
                    .put("browsers", PageFilter.browsers(context))
                    .put("unfiltered", state.optJSONArray("unfiltered") ?: JSONArray()),
            )
            .put("update", Repo.update ?: JSONObject.NULL)
            .put("permissions", permissions)
            .put("welcomed", state.optBoolean("welcomed"))
            .put("draft", Repo.draft?.let(::visible) ?: JSONObject.NULL)
            .put("version", BuildConfig.VERSION_NAME)
            .put("device", Build.MODEL)
            .put("splashShift", activity.splashShift)
    }

    /** The apps with an icon on the home screen, which is what a person means by "my apps". */
    private fun apps(): JSONArray {
        val manager = activity.packageManager
        val launcher = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        val found = manager.queryIntentActivities(launcher, 0)
            .map { it.activityInfo.applicationInfo }
            .distinctBy { it.packageName }
            .filter { it.packageName != activity.packageName }
            .map { Triple(it.packageName, manager.getApplicationLabel(it).toString(), it) }
            .sortedBy { it.second.lowercase() }
        return JSONArray(found.map { (name, title, info) ->
            val picture = Bitmap.createBitmap(ICON, ICON, Bitmap.Config.ARGB_8888)
            manager.getApplicationIcon(info).apply { setBounds(0, 0, ICON, ICON) }.draw(Canvas(picture))
            val png = ByteArrayOutputStream()
            picture.compress(Bitmap.CompressFormat.PNG, 100, png)
            picture.recycle()
            JSONObject().put("package", name).put("label", title)
                .put("icon", "data:image/png;base64," + Base64.encodeToString(png.toByteArray(), Base64.NO_WRAP))
        })
    }

    /** What to send when something is wrong. No key, password or invite is in it, and no address or site name. */
    private fun report(): String {
        val connection = Repo.connection
        val settings = Repo.settings()
        val state = Repo.read()
        return buildString {
            appendLine("DNet ${BuildConfig.VERSION_NAME} on Android ${Build.VERSION.RELEASE} (${Build.MANUFACTURER} ${Build.MODEL})")
            appendLine("State: ${connection.state} ${connection.method} ${connection.delayMs} ms. ${unnamed(connection.reason)}")
            appendLine("Settings: $settings")
            appendLine("Servers: ${state.optJSONArray("servers")?.length() ?: 0}, rules: ${state.optJSONArray("rules")?.length() ?: 0}, apps set: ${state.optJSONObject("apps")?.length() ?: 0}, second connection: ${state.has("second")}")
            appendLine("Always-on: ${connection.alwaysOn}, block without VPN: ${connection.lockdown}, Private DNS: ${connection.privateDns.isNotEmpty()}")
            appendLine()
            CoreLog.all().takeLast(80).forEach { appendLine(unnamed(it)) }
        }
    }

    /** The line with every address and site name taken out: they say where the person has been. */
    private fun unnamed(line: String) = line.replace(ADDRESS, "[address]")

    private companion object {
        val ON_SCREEN = setOf(
            "connect", "disconnect", "test", "scan", "open_file", "notifications", "open", "chrome", "secure", "exit",
            "share", "copy", "paste",
        )
        val SETTINGS = setOf(
            "method", "protection", "encryptedDnsBlock", "theme", "autoUpdate", "alertLost", "reduceMotion", "solid", "consentedUse", "pageFilter",
        )
        val FAR = setOf("join_code", "members", "member_code", "member_change")
        const val RULES_MAX = 200
        val ADDRESS = Regex(
            """\b(?:\d{1,3}\.){3}\d{1,3}\b|\[[0-9a-fA-F:.]+]|\b(?:[0-9a-fA-F]{1,4}:){3,}[0-9a-fA-F:]*|\b(?:[A-Za-z0-9_-]+\.)+[A-Za-z]{2,}\b""",
        )
        const val ICON = 72
    }
}
