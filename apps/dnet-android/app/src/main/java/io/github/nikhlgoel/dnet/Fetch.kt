package io.github.nikhlgoel.dnet

import android.content.Context
import android.net.ConnectivityManager
import android.util.Base64
import io.nekohasekai.libbox.Libbox
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest

/** The only things the app downloads: the blocking lists and the newest release. Both over HTTPS, both bounded. */
object Fetch {
    private const val RELEASES = "https://github.com/nikhlgoel/dnet-engine/releases/latest/download/"
    private const val LIST_MAX = 16L * 1024 * 1024
    private const val APP_MAX = 200L * 1024 * 1024
    private const val SMALL_MAX = 16L * 1024

    private fun <T> get(url: String, read: (InputStream) -> T): T {
        var at = URL(url)
        repeat(5) {
            require(at.protocol == "https") { "only HTTPS is used" }
            val connection = at.openConnection() as HttpURLConnection
            connection.connectTimeout = 15_000
            connection.readTimeout = 30_000
            connection.instanceFollowRedirects = false
            connection.setRequestProperty("User-Agent", "dnet-engine-android")
            try {
                val code = connection.responseCode
                if (code in 300..399) {
                    at = URL(at, connection.getHeaderField("Location") ?: error("a redirect led nowhere"))
                } else {
                    check(code == 200) { "the server answered $code" }
                    return connection.inputStream.use(read)
                }
            } finally {
                connection.disconnect()
            }
        }
        error("too many redirects")
    }

    private fun save(url: String, to: File, max: Long, progress: (Long) -> Unit = {}): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val part = File(to.path + ".part")
        get(url) { from ->
            part.outputStream().use { out ->
                val buffer = ByteArray(64 * 1024)
                var total = 0L
                while (true) {
                    val n = from.read(buffer)
                    if (n < 0) break
                    total += n
                    check(total <= max) { "the download is too large" }
                    out.write(buffer, 0, n)
                    digest.update(buffer, 0, n)
                    progress(total)
                }
            }
        }
        check(part.renameTo(to)) { "the download could not be kept" }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }

    private fun small(asset: String): ByteArray = get(RELEASES + asset) { from ->
        val bytes = from.upTo(SMALL_MAX.toInt() + 1)
        check(bytes.size <= SMALL_MAX) { "the release notes are too large" }
        bytes
    }

    /**
     * Download what blocking is turned on for: the names blocked in every app, and the rules for inside web pages.
     * Returns how many names are blocked.
     */
    @Synchronized
    fun lists(context: Context): Int {
        if (Repo.settings().getBoolean("pageFilter")) pageLists(context)
        return nameLists(context)
    }

    private fun pageLists(context: Context) {
        val folder = PageFilter.listFolder(context).apply { mkdirs() }
        val sources = Core.ask("info").getJSONArray("pageLists")
        for (i in 0 until sources.length()) {
            val source = sources.getJSONObject(i)
            save(source.getString("url"), File(folder, source.getString("file")), LIST_MAX)
        }
        Repo.edit { it.put("pageListsAt", System.currentTimeMillis()) }
    }

    /** The names, made into the one file the core reads. */
    private fun nameLists(context: Context): Int {
        val folder = File(context.filesDir, "lists").apply { mkdirs() }
        val level = Repo.settings().getString("protection")
        val sources = Core.ask("info", JSONObject().put("level", level)).getJSONArray("lists")
        if (sources.length() == 0) return 0
        val inputs = JSONArray()
        for (i in 0 until sources.length()) {
            val to = File(context.cacheDir, "list-$i.txt")
            save(sources.getString(i), to, LIST_MAX)
            inputs.put(to.path)
        }
        val written = File(folder, "blocked.txt")
        val names = Core.ask("blocklist", JSONObject().put("inputs", inputs).put("output", written.path)).getInt("names")
        // Compiled once here: read as text on every connect it cost seconds each time.
        Libbox.compileNames(written.path, File(folder, "blocked.srs").path)
        written.delete()
        for (i in 0 until inputs.length()) File(inputs.getString(i)).delete()
        Repo.edit { it.put("lists", JSONObject().put("names", names).put("at", System.currentTimeMillis()).put("level", level)) }
        Repo.note("blocking", "Blocking lists updated", "", mapOf("names" to names.toLong()))
        return names
    }

    /**
     * Fetch what is wanted and missing, of another level, or a day old. True when new lists are in place. The widest
     * level is several times the download, so its daily refresh waits for an unmetered network.
     */
    fun listsIfDue(context: Context): Boolean {
        val level = Repo.settings().getString("protection")
        val pages = Repo.settings().getBoolean("pageFilter")
        val state = Repo.read()
        if ((state.optJSONArray("servers")?.length() ?: 0) == 0) return false
        val day = 24 * 60 * 60 * 1000L
        var fresh = false
        if (pages && System.currentTimeMillis() - state.optLong("pageListsAt") >= day) {
            fresh = runCatching { pageLists(context) }.onFailure { android.util.Log.w("dnet", "page lists", it) }.isSuccess
        }
        if (level == "off") return fresh
        val held = state.optJSONObject("lists")
        if (held?.optString("level") == level) {
            if (System.currentTimeMillis() - held.optLong("at") < day) return fresh
            val network = context.getSystemService(ConnectivityManager::class.java)
            if (level == "max" && network.isActiveNetworkMetered) return fresh
        }
        return runCatching { nameLists(context) }.onFailure { android.util.Log.w("dnet", "lists", it) }.isSuccess || fresh
    }

    /** Ask whether there is a newer release, and believe only what the project's key signed. */
    @Synchronized
    fun check(): JSONObject? {
        val manifest = try {
            String(small("update-android.json"))
        } catch (e: IllegalStateException) {
            // A release that carries no Android file yet: say that, not the web's number for it.
            if (e.message?.endsWith("404") == true) error("no Android version has been published yet") else throw e
        }
        val signature = small("update-android.json.sig")
        val reply = Core.ask(
            "update",
            JSONObject()
                .put("manifest", manifest)
                .put("signature", Base64.encodeToString(signature, Base64.NO_WRAP))
                .put("current", BuildConfig.VERSION_NAME),
        )
        Repo.edit { it.put("checkedAt", System.currentTimeMillis()) }
        return reply.optJSONObject("offer")
    }

    fun apk(context: Context, offer: JSONObject) = File(context.cacheDir, "update-${offer.getString("version")}.apk")

    /** Download the release and accept it only when it is the very file that was signed for. */
    @Synchronized
    fun download(context: Context, offer: JSONObject, progress: (Int) -> Unit): File {
        val to = apk(context, offer)
        val size = offer.getLong("size")
        context.cacheDir.listFiles { f -> f.name.startsWith("update-") && f != to }?.forEach { it.delete() }
        if (to.exists() && digest(to) == offer.getString("sha256")) return to
        var shown = -1
        val digest = save(RELEASES + offer.getString("file"), to, minOf(size, APP_MAX)) { done ->
            val percent = (done * 100 / maxOf(size, 1)).toInt()
            if (percent != shown) {
                shown = percent
                progress(percent)
            }
        }
        if (digest != offer.getString("sha256") || to.length() != size) {
            to.delete()
            error("the download is not the file the release was signed for")
        }
        return to
    }

    fun digest(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { from ->
            val buffer = ByteArray(64 * 1024)
            while (true) {
                val n = from.read(buffer)
                if (n < 0) break
                digest.update(buffer, 0, n)
            }
        }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }
}

/** At most [max] bytes of the stream. Java's own method for this is missing before Android 13. */
fun InputStream.upTo(max: Int): ByteArray {
    val out = ByteArrayOutputStream()
    val buffer = ByteArray(8 * 1024)
    while (out.size() < max) {
        val n = read(buffer, 0, minOf(buffer.size, max - out.size()))
        if (n < 0) break
        out.write(buffer, 0, n)
    }
    return out.toByteArray()
}
