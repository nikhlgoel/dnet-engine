package io.github.nikhlgoel.dnet

import android.app.Notification
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.text.format.Formatter
import android.view.View
import android.widget.RemoteViews
import io.github.nikhlgoel.dnet.vpn.DnetVpnService

object Notify {
    const val CONNECTION = "connection"
    const val ALERTS = "alerts"
    const val UPDATES = "updates"
    const val ONGOING = 1
    private const val REVOKED = 2
    private const val UPDATE = 3
    private const val LOST = 4

    fun lost(context: Context) = alert(
        context, LOST, ALERTS,
        context.getString(R.string.notify_lost_title), context.getString(R.string.notify_lost_text),
    )

    /** The warning that the server was lost, or that Android took the VPN away, once it is no longer true. */
    fun settled(context: Context) {
        val manager = context.getSystemService(NotificationManager::class.java)
        manager.cancel(LOST)
        manager.cancel(REVOKED)
    }

    private fun open(context: Context): PendingIntent = PendingIntent.getActivity(
        context, 0, Intent(context, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE,
    )

    /**
     * T270 - the notification Android requires while DNet is on, as slim as it can be: how it is going, the server
     * under it, and pause and power as icons. No speeds: the clock in its corner and what the session has used are
     * all the figures it carries.
     */
    fun ongoing(context: Context): Notification {
        val now = Repo.connection
        val server = now.server
        val title = context.getString(
            when (now.state) {
                "connected" -> R.string.notify_connected
                "paused" -> R.string.notify_paused
                "failed" -> R.string.notify_failed
                else -> R.string.notify_connecting
            },
        )
        // Where traffic is not protected, or is being held, that matters more than the server's name.
        val line = when (now.state) {
            "connected" -> "$server · ${size(context, now.sessionDown + now.sessionUp)}"
            "paused" -> context.getString(R.string.notify_paused_say)
            "failed" -> context.getString(R.string.notify_failed_say)
            else -> server
        }
        val row = RemoteViews(context.packageName, R.layout.notification_session)
        row.setTextViewText(R.id.title, title)
        row.setTextViewText(R.id.line, line)
        // With Android blocking everything outside the VPN, a pause would be an internet cut: it is not offered.
        val pausable = now.state == "connected" && now.lockdown != true
        row.setViewVisibility(R.id.hold, if (pausable || now.state == "paused") View.VISIBLE else View.GONE)
        if (now.state == "paused") {
            row.setImageViewResource(R.id.hold, R.drawable.ic_resume)
            row.setContentDescription(R.id.hold, context.getString(R.string.notify_resume))
            row.setOnClickPendingIntent(R.id.hold, service(context, 3, DnetVpnService.RESUME))
        } else {
            row.setContentDescription(R.id.hold, context.getString(R.string.notify_pause))
            row.setOnClickPendingIntent(R.id.hold, unlocked(context, 2, DnetVpnService.PAUSE))
        }
        row.setContentDescription(R.id.power, context.getString(R.string.notify_disconnect))
        row.setOnClickPendingIntent(R.id.power, unlocked(context, 1, DnetVpnService.OFF))

        val builder = Notification.Builder(context, CONNECTION)
            .setSmallIcon(R.drawable.ic_status)
            // The words again, for what reads notifications without drawing them.
            .setContentTitle(title)
            .setContentText(line)
            .setContentIntent(open(context))
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setCategory(Notification.CATEGORY_SERVICE)
            .setStyle(Notification.DecoratedCustomViewStyle())
            .setCustomContentView(row)
            .setCustomBigContentView(row)
        // The system draws the clock: the session's age, or the time left of a pause counting down.
        when (now.state) {
            "connected" -> builder.setShowWhen(true).setUsesChronometer(true).setWhen(now.sessionSince)
            "paused" -> builder.setShowWhen(true).setUsesChronometer(true).setChronometerCountDown(true).setWhen(now.pausedUntil)
            else -> builder.setShowWhen(false)
        }
        return builder.build()
    }

    private var shown = ""

    /** Redraw, but only when something it says has changed: waking the phone's screen painter costs battery. */
    fun update(context: Context) {
        val now = Repo.connection
        val next = "${now.state}|${now.server}|${size(context, now.sessionDown + now.sessionUp)}|${now.lockdown}|${now.sessionSince}|${now.pausedUntil}"
        if (next == shown) return
        shown = next
        context.getSystemService(NotificationManager::class.java).notify(ONGOING, ongoing(context))
    }

    fun size(context: Context, bytes: Long): String = Formatter.formatShortFileSize(context, bytes)

    private fun service(context: Context, code: Int, action: String): PendingIntent = PendingIntent.getService(
        context, code, Intent(context, DnetVpnService::class.java).setAction(action), PendingIntent.FLAG_IMMUTABLE,
    )

    /** What takes the protection away goes through a screen, so that a locked phone asks to be unlocked first. */
    private fun unlocked(context: Context, code: Int, action: String): PendingIntent = PendingIntent.getActivity(
        context, code,
        Intent(context, QuickActivity::class.java).setAction(action).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
        PendingIntent.FLAG_IMMUTABLE,
    )

    fun revoked(context: Context) = alert(
        context, REVOKED, ALERTS,
        context.getString(R.string.notify_revoked_title), context.getString(R.string.notify_revoked_text),
    )

    fun updateReady(context: Context, version: String) = alert(
        context, UPDATE, UPDATES, context.getString(R.string.notify_update), version,
    )

    fun alert(context: Context, id: Int, channel: String, title: String, text: String) {
        context.getSystemService(NotificationManager::class.java).notify(
            id,
            Notification.Builder(context, channel)
                .setSmallIcon(R.drawable.ic_status)
                .setContentTitle(title)
                .setContentText(text)
                .setStyle(Notification.BigTextStyle().bigText(text))
                .setContentIntent(open(context))
                .setAutoCancel(true)
                .build(),
        )
    }
}
