package io.github.nikhlgoel.dnet

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.util.Log
import org.json.JSONObject
import java.util.concurrent.Executors

/**
 * The app's own update: check, download, verify, and hand to Android's installer. Installing never happens by
 * itself: Android asks the person, and refuses a package signed by anyone but the one installed.
 */
object Updater {
    private val work = Executors.newSingleThreadExecutor()

    /** Where the update stands: what the screen shows. `phase` is idle, checking, current, downloading, ready or failed. */
    private fun show(phase: String, offer: JSONObject? = null, percent: Int = 0, reason: String = "") {
        val status = JSONObject().put("phase", phase).put("percent", percent).put("reason", reason)
        if (offer != null) status.put("version", offer.getString("version")).put("size", offer.getLong("size"))
        Repo.setUpdate(status)
    }

    /** `asked`: the person pressed the button, so say how it went even when nothing changed. */
    fun check(context: Context, asked: Boolean) {
        val app = context.applicationContext
        work.execute {
            if (asked) show("checking")
            try {
                val offer = Fetch.check()
                if (offer == null) {
                    if (asked) show("current") else Repo.setUpdate(null)
                    return@execute
                }
                show("downloading", offer)
                Fetch.download(app, offer) { show("downloading", offer, it) }
                val version = offer.getString("version")
                if (Repo.read().optJSONObject("offer")?.optString("version") != version) Repo.note("update", "Version $version is ready to install")
                Repo.edit { it.put("offer", offer) }
                show("ready", offer, 100)
                if (!asked) Notify.updateReady(app, offer.getString("version"))
            } catch (e: Exception) {
                Log.w("dnet", "update", e)
                if (asked) show("failed", reason = words(e))
            }
        }
    }

    /** Look on our own at most every six hours, when the person has left automatic updates on. */
    fun maybeCheck(context: Context) {
        if (!Repo.settings().getBoolean("autoUpdate")) return
        if (System.currentTimeMillis() - Repo.read().optLong("checkedAt") < 6 * 60 * 60 * 1000L) return
        check(context, false)
    }

    fun install(context: Context) {
        val app = context.applicationContext
        work.execute {
            try {
                val offer = Repo.read().optJSONObject("offer") ?: error("there is no update to install")
                val apk = Fetch.apk(app, offer)
                check(apk.exists() && Fetch.digest(apk) == offer.getString("sha256")) {
                    "the downloaded file is not the one that was checked"
                }
                val installer = app.packageManager.packageInstaller
                val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL)
                params.setAppPackageName(app.packageName)
                val id = installer.createSession(params)
                installer.openSession(id).use { session ->
                    session.openWrite("app", 0, apk.length()).use { out ->
                        apk.inputStream().use { it.copyTo(out) }
                        session.fsync(out)
                    }
                    val done = PendingIntent.getBroadcast(
                        app, id, Intent(app, UpdateReceiver::class.java),
                        PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE,
                    )
                    session.commit(done.intentSender)
                }
            } catch (e: Exception) {
                Log.w("dnet", "install", e)
                show("failed", reason = words(e))
            }
        }
    }

    fun failed(reason: String) = show("failed", reason = reason)

    private fun words(e: Exception): String = when (e) {
        is java.net.UnknownHostException -> "The release page could not be reached. Check the connection and try again."
        is java.io.IOException -> "The download did not finish: ${e.message}."
        else -> e.message?.replaceFirstChar { it.uppercase() }?.trimEnd('.')?.plus(".") ?: "Something went wrong."
    }
}

/** Android's answer to an install: usually "ask the person", which only a screen can do. */
class UpdateReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        when (intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)) {
            PackageInstaller.STATUS_PENDING_USER_ACTION -> {
                @Suppress("DEPRECATION")
                val ask = intent.getParcelableExtra<Intent>(Intent.EXTRA_INTENT) ?: return
                context.startActivity(ask.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            }
            PackageInstaller.STATUS_SUCCESS -> {}
            PackageInstaller.STATUS_FAILURE_ABORTED -> Updater.failed("The update was not installed.")
            else -> Updater.failed(
                intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE) ?: "Android did not install the update.",
            )
        }
    }
}
