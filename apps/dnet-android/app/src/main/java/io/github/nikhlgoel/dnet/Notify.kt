package io.github.nikhlgoel.dnet

import android.app.Notification
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import android.graphics.drawable.Icon
import android.text.format.Formatter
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
     * T264 - the notification Android requires while DNet is on: how it is going, what the session has used and how
     * fast it has been, with pausing and disconnecting from there.
     */
    fun ongoing(context: Context): Notification {
        val now = Repo.connection
        val title = when (now.state) {
            "connected" -> context.getString(R.string.notify_connected, now.server)
            "paused" -> context.getString(R.string.notify_paused)
            "failed" -> context.getString(R.string.notify_failed)
            else -> context.getString(R.string.notify_connecting)
        }
        val line = when (now.state) {
            "connected" -> context.getString(R.string.notify_speeds, rate(context, now.down), rate(context, now.up))
            "paused" -> context.getString(R.string.notify_paused_say)
            else -> ""
        }
        val builder = Notification.Builder(context, CONNECTION)
            .setSmallIcon(R.drawable.ic_status)
            .setLargeIcon(Icon.createWithResource(context, R.drawable.ic_mark_3d))
            .setContentTitle(title)
            .setContentIntent(open(context))
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setCategory(Notification.CATEGORY_SERVICE)
        if (line.isNotEmpty()) builder.setContentText(line)
        // The system draws the clock: the session's age, or the time left of a pause counting down.
        when (now.state) {
            "connected" -> builder.setShowWhen(true).setUsesChronometer(true).setWhen(now.sessionSince)
            "paused" -> builder.setShowWhen(true).setUsesChronometer(true).setChronometerCountDown(true).setWhen(now.pausedUntil)
            else -> builder.setShowWhen(false)
        }
        if (now.sessionSince > 0) {
            val big = RemoteViews(context.packageName, R.layout.notification_session)
            big.setTextViewText(R.id.title, title)
            big.setTextViewText(R.id.line, line)
            big.setTextViewText(R.id.used, size(context, now.sessionDown + now.sessionUp))
            big.setTextViewText(R.id.peak, rate(context, now.peak))
            big.setTextViewText(R.id.average, rate(context, now.average))
            builder.setStyle(Notification.DecoratedCustomViewStyle()).setCustomBigContentView(big)
        }
        // With Android blocking everything outside the VPN, a pause would be an internet cut: it is not offered.
        if (now.state == "connected" && now.lockdown != true) {
            builder.addAction(action(context, R.string.notify_pause, service(context, 2, DnetVpnService.PAUSE), guarded = true))
        }
        if (now.state == "paused") {
            builder.addAction(action(context, R.string.notify_resume, service(context, 3, DnetVpnService.RESUME)))
        }
        builder.addAction(action(context, R.string.notify_disconnect, service(context, 1, DnetVpnService.OFF), guarded = true))
        return builder.build()
    }

    fun update(context: Context) = context.getSystemService(NotificationManager::class.java)
        .notify(ONGOING, ongoing(context))

    fun size(context: Context, bytes: Long): String = Formatter.formatShortFileSize(context, bytes)

    private fun rate(context: Context, bytes: Long) = context.getString(R.string.notify_rate, size(context, bytes))

    private fun service(context: Context, code: Int, action: String): PendingIntent = PendingIntent.getService(
        context, code, Intent(context, DnetVpnService::class.java).setAction(action), PendingIntent.FLAG_IMMUTABLE,
    )

    /** [guarded]: what takes the protection away asks for the phone to be unlocked first. */
    private fun action(context: Context, label: Int, then: PendingIntent, guarded: Boolean = false): Notification.Action {
        val builder = Notification.Action.Builder(null, context.getString(label), then)
        if (guarded && Build.VERSION.SDK_INT >= 31) builder.setAuthenticationRequired(true)
        return builder.build()
    }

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
