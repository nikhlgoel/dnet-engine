package io.github.nikhlgoel.dnet

import android.app.KeyguardManager
import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.widget.RemoteViews
import io.github.nikhlgoel.dnet.vpn.DnetVpnService

/**
 * T265, T271 - the home-screen widget: an arch of glass whose door is the switch, with how DNet is, the server, and
 * what has gone through it today. One row tall, it is the same door beside two lines. Not exported: only this app and
 * Android's own widget messages reach it, so no other app can work the switch.
 */
class Widget : AppWidgetProvider() {
    override fun onUpdate(context: Context, manager: AppWidgetManager, ids: IntArray) {
        ids.forEach { show(context, manager, it) }
    }

    override fun onAppWidgetOptionsChanged(context: Context, manager: AppWidgetManager, id: Int, options: Bundle) {
        show(context, manager, id)
    }

    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != TOGGLE) return super.onReceive(context, intent)
        when (Repo.connection.state) {
            "off", "revoked", "paused" -> if (ready(context)) DnetVpnService.on(context)
            // A widget drawn before DNet came on: a locked phone still may not turn it off.
            else -> if (!context.getSystemService(KeyguardManager::class.java).isDeviceLocked) DnetVpnService.off(context)
        }
    }

    companion object {
        private const val TOGGLE = "io.github.nikhlgoel.dnet.TOGGLE"
        private const val TALL_DP = 110
        private var shown = ""

        /** Redraw, but only when something the widget says has changed: the connection reports every second. */
        fun refresh(context: Context) {
            val now = Repo.connection
            val next = "${Repo.revision}|${now.state}|${Notify.size(context, Repo.usedToday())}"
            if (next == shown) return
            shown = next
            val manager = AppWidgetManager.getInstance(context)
            manager.getAppWidgetIds(ComponentName(context, Widget::class.java)).forEach { show(context, manager, it) }
        }

        /** Draw one widget in the shape its size on this screen calls for. */
        private fun show(context: Context, manager: AppWidgetManager, id: Int) {
            val height = manager.getAppWidgetOptions(id).getInt(AppWidgetManager.OPTION_APPWIDGET_MAX_HEIGHT)
            manager.updateAppWidget(id, draw(context, tall = height == 0 || height >= TALL_DP))
        }

        /** On can be done from here: there is a server, and Android has already been asked about the VPN. */
        private fun ready(context: Context) = Repo.selected() != null && VpnService.prepare(context) == null

        private fun draw(context: Context, tall: Boolean): RemoteViews {
            val now = Repo.connection
            val server = Repo.selected()?.optString("label")
            val on = now.state !in listOf("off", "revoked", "paused")
            val views = RemoteViews(context.packageName, if (tall) R.layout.widget else R.layout.widget_row)
            views.setTextViewText(
                R.id.status,
                context.getString(
                    when {
                        server == null -> R.string.widget_no_server
                        now.state == "connected" -> R.string.widget_connected
                        now.state == "finding" -> R.string.widget_finding
                        now.state == "failed" -> R.string.widget_failed
                        now.state == "paused" -> R.string.notify_paused
                        else -> R.string.widget_off
                    },
                ),
            )
            val used = context.getString(R.string.widget_used, Notify.size(context, Repo.usedToday()))
            views.setTextViewText(R.id.server, server ?: context.getString(R.string.app_name))
            if (tall) views.setTextViewText(R.id.used, used)
            views.setImageViewResource(
                R.id.power,
                when {
                    now.state == "finding" || now.state == "failed" -> R.drawable.door_busy
                    on -> R.drawable.door_on
                    else -> R.drawable.door_off
                },
            )
            views.setContentDescription(R.id.power, context.getString(if (on) R.string.widget_turn_off else R.string.widget_turn_on))
            val open = PendingIntent.getActivity(
                context, 0, Intent(context, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE,
            )
            views.setOnClickPendingIntent(R.id.card, open)
            // Turning on for the first time raises Android's own question, which needs a screen: open the app then.
            // Turning off goes through a screen, so that a locked phone asks to be unlocked first.
            views.setOnClickPendingIntent(
                R.id.power,
                when {
                    on -> PendingIntent.getActivity(
                        context, 5,
                        Intent(context, QuickActivity::class.java).setAction(DnetVpnService.OFF)
                            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                        PendingIntent.FLAG_IMMUTABLE,
                    )
                    ready(context) -> PendingIntent.getBroadcast(
                        context, 4, Intent(context, Widget::class.java).setAction(TOGGLE), PendingIntent.FLAG_IMMUTABLE,
                    )
                    else -> open
                },
            )
            return views
        }
    }
}
