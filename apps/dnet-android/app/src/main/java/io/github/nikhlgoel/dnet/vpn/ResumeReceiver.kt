package io.github.nikhlgoel.dnet.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.provider.Settings
import android.util.Log
import io.github.nikhlgoel.dnet.Repo

/**
 * Android stops the tunnel when the app is replaced by a newer version and when the phone restarts, and starts nothing
 * again by itself. If the person had DNet on and did not turn it off, turn it on again: otherwise their traffic would
 * go direct without their knowing.
 */
class ResumeReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_MY_PACKAGE_REPLACED && intent.action != Intent.ACTION_BOOT_COMPLETED) return
        val kept = Repo.read()
        if (!kept.optBoolean("wanted")) return
        // Android 15 also sends "booted" when a force-stopped app is next opened. Force stop means off.
        if (intent.action == Intent.ACTION_BOOT_COMPLETED && !rebooted(context, kept.optInt("bootCount", -1))) return
        // Another VPN app may have taken over since; asking again needs the person, so leave it.
        if (VpnService.prepare(context) != null) {
            Repo.note("off", "DNet did not start again", "Android no longer allows it to. Open DNet and turn it on.")
            return
        }
        runCatching { DnetVpnService.on(context) }.onFailure { Log.w("dnet", "resume", it) }
    }

    /**
     * The phone has restarted since DNet was turned on. However long ago: the message arrives only once the phone is
     * first unlocked, which may be hours after it started.
     */
    private fun rebooted(context: Context, turnedOnAt: Int) = bootCount(context) != turnedOnAt

    companion object {
        fun bootCount(context: Context): Int = Settings.Global.getInt(context.contentResolver, Settings.Global.BOOT_COUNT, 0)
    }
}
