package io.github.nikhlgoel.dnet

import android.content.ContentValues
import android.content.Context
import android.provider.MediaStore
import android.util.Base64
import android.util.Log
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.InetAddress
import java.net.ServerSocket
import java.security.KeyStore
import java.security.SecureRandom
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

/**
 * Ads inside web pages, for browsers (ADR-0017). The filter itself is in the shared library; this keeps the phone's
 * own certificate authority, knows whether the person installed it, and starts and stops the filter beside the tunnel.
 */
object PageFilter {
    /** Browsers that accept a certificate the person added. Firefox does not, unless told to in its own settings. */
    private val BROWSERS = listOf(
        "com.android.chrome", "com.chrome.beta", "com.chrome.dev", "com.microsoft.emmx", "com.sec.android.app.sbrowser",
        "com.brave.browser", "com.opera.browser", "com.vivaldi.browser", "com.kiwibrowser.browser",
    )
    const val CERTIFICATE_FILE = "DNet-filter.crt"

    /** True while the filter is listening. */
    @Volatile
    var running = false
        private set

    /** What the running filter was started from, and how the tunnel reaches it. */
    private var startedFrom = ""
    private var reachedBy: JSONObject? = null

    /** This phone's authority, made the first time it is asked for. The key stays in the sealed state. */
    @Synchronized
    private fun authority(): JSONObject {
        Repo.read().optJSONObject("ca")?.let { return it }
        val made = Core.ask("ca_generate")
        made.remove("ok")
        Repo.edit { it.put("ca", made) }
        return made
    }

    private fun certificate(pem: String) = CertificateFactory.getInstance("X.509")
        .generateCertificate(pem.byteInputStream()) as X509Certificate

    /** Whether the person has added this phone's certificate in Android's settings. */
    fun installed(): Boolean {
        val pem = Repo.read().optJSONObject("ca")?.optString("cert") ?: return false
        return runCatching {
            val ours = certificate(pem)
            val store = KeyStore.getInstance("AndroidCAStore").apply { load(null) }
            store.aliases().toList().any { it.startsWith("user:") && store.getCertificate(it) == ours }
        }.getOrDefault(false)
    }

    /** Put the certificate (never the key) in Downloads, where Android's installer can pick it. */
    fun saveCertificate(context: Context) {
        val pem = authority().getString("cert")
        val resolver = context.contentResolver
        val values = ContentValues().apply {
            put(MediaStore.Downloads.DISPLAY_NAME, CERTIFICATE_FILE)
            put(MediaStore.Downloads.MIME_TYPE, "application/x-x509-ca-cert")
        }
        val at = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
            ?: throw Refused("The certificate could not be saved to Downloads.")
        resolver.openOutputStream(at)?.use { it.write(certificate(pem).encoded) }
            ?: throw Refused("The certificate could not be saved to Downloads.")
    }

    fun browsers(context: Context): JSONArray {
        val manager = context.packageManager
        return JSONArray(
            BROWSERS.mapNotNull { name ->
                runCatching { manager.getApplicationLabel(manager.getApplicationInfo(name, 0)).toString() }.getOrNull()
            },
        )
    }

    fun listFolder(context: Context) = File(context.filesDir, "lists/page")

    /**
     * Start the filter when the person wants it and it can work. Returns what the tunnel's settings need to send the
     * browsers through it, or null when pages are not to be filtered. A filter already running on the same rules is
     * kept: a new one would listen elsewhere while the old tunnel settings were still pointing at it.
     */
    @Synchronized
    fun start(context: Context): JSONObject? {
        if (!Repo.settings().getBoolean("pageFilter") || !installed()) {
            stop()
            return null
        }
        val folder = listFolder(context)
        val scriptlets = File(context.filesDir, "lists/page-scripts.json")
        val lists = JSONArray()
        val trusted = JSONArray()
        val sources = Core.ask("info").getJSONArray("pageLists")
        for (i in 0 until sources.length()) {
            val source = sources.getJSONObject(i)
            val file = File(folder, source.getString("file"))
            if (file.exists()) (if (source.getBoolean("trusted")) trusted else lists).put(file.path)
        }
        if (lists.length() + trusted.length() == 0) {
            stop()
            return null
        }
        val never = Repo.read().optJSONArray("unfiltered") ?: JSONArray()
        val from = authority().getString("cert") + never +
            (folder.listFiles().orEmpty().sortedBy { it.name }.joinToString { "${it.name}:${it.lastModified()}" })
        reachedBy?.let { if (running && from == startedFrom) return it }
        stop()
        return runCatching {
            scriptlets.parentFile?.mkdirs()
            context.assets.open("page-scripts.json").use { from -> scriptlets.outputStream().use { from.copyTo(it) } }
            val ca = authority()
            // New names and passwords every time: they only ever pass between the two halves of this app.
            val door = secret()
            val back = secret()
            val backPort = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { it.localPort }
            val started = Core.ask(
                "filter_start",
                JSONObject()
                    .put("cert", ca.getString("cert"))
                    .put("key", ca.getString("key"))
                    .put("user", "core")
                    .put("password", door)
                    .put("upstreamPort", backPort)
                    .put("upstreamUser", "filter")
                    .put("upstreamPassword", back)
                    .put("never", never)
                    .put("lists", lists)
                    .put("trusted", trusted)
                    .put("scriptlets", scriptlets.path),
            )
            running = true
            startedFrom = from
            JSONObject()
                .put("port", started.getInt("port"))
                .put("user", "core")
                .put("password", door)
                .put("inPort", backPort)
                .put("inUser", "filter")
                .put("inPassword", back)
                .put("packages", JSONArray(BROWSERS))
                .also { reachedBy = it }
        }.onFailure {
            // Pages then load unfiltered; the tunnel is not held up for it.
            Log.w("dnet", "page filter", it)
            Repo.note("failed", "Ads inside pages are not being removed", it.message.orEmpty())
        }.getOrNull()
    }

    @Synchronized
    fun stop() {
        if (!running) return
        running = false
        runCatching { Core.ask("filter_stop") }
    }

    private fun secret(): String {
        val bytes = ByteArray(24).also { SecureRandom().nextBytes(it) }
        return Base64.encodeToString(bytes, Base64.NO_WRAP or Base64.URL_SAFE)
    }
}
