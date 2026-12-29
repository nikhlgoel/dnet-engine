package io.github.nikhlgoel.dnet

import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import io.github.nikhlgoel.dnet.vpn.DnetVpnService

/** The Quick Settings tile: on and off without opening the app. */
class TileService : android.service.quicksettings.TileService() {
    private var stop: (() -> Unit)? = null

    override fun onStartListening() {
        stop = Repo.watch(::draw)
        draw()
    }

    override fun onStopListening() {
        stop?.invoke()
        stop = null
    }

    override fun onClick() {
        // Paused: a tap ends the pause, which is what someone reaching for the tile then wants.
        if (Repo.connection.state !in listOf("off", "revoked", "paused")) {
            // Turning it off takes the protection away: from a locked phone that needs unlocking first.
            if (isLocked) unlockAndRun { DnetVpnService.off(this) } else DnetVpnService.off(this)
        } else if (VpnService.prepare(this) == null && Repo.selected() != null) {
            DnetVpnService.on(this)
        } else {
            // The system's question, or adding a server, needs a screen.
            val open = Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            if (Build.VERSION.SDK_INT >= 34) {
                startActivityAndCollapse(PendingIntent.getActivity(this, 0, open, PendingIntent.FLAG_IMMUTABLE))
            } else {
                @Suppress("DEPRECATION")
                startActivityAndCollapse(open)
            }
        }
    }

    private fun draw() {
        val tile = qsTile ?: return
        val state = Repo.connection.state
        tile.state = if (state == "off" || state == "revoked" || state == "paused") Tile.STATE_INACTIVE else Tile.STATE_ACTIVE
        tile.label = getString(R.string.app_name)
        tile.subtitle = if (state == "paused") getString(R.string.notify_paused) else null
        tile.updateTile()
    }
}
