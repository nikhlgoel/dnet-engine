package io.github.nikhlgoel.dnet

import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.widget.RemoteViews
import io.github.nikhlgoel.dnet.vpn.DnetVpnService

/**
 * T265 - the home-screen widget: how DNet is, what has gone through it today, and the same short switch as Home. Not
 * exported: only this app and Android's own widget messages reach it, so no other app can work the switch.
 */
class Widget : AppWidgetProvider() {
    override fun onUpdate(context: Context, manager: AppWidgetManager, ids: IntArray) {
        manager.updateAppWidget(ids, draw(context))
    }

    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != TOGGLE) return super.onReceive(context, intent)
        when (Repo.connection.state) {
            "off", "revoked", "paused" -> if (ready(context)) DnetVpnService.on(context)
            else -> DnetVpnService.off(context)
        }
    }

    companion object {
        private const val TOGGLE = "io.github.nikhlgoel.dnet.TOGGLE"
        private var shown = ""

        /** Redraw, but only when something the widget says has changed: the connection reports every second. */
        fun refresh(context: Context) {
            val now = Repo.connection
            val next = "${Repo.revision}|${now.state}|${Notify.size(context, Repo.usedToday())}"
            if (next == shown) return
            shown = next
            AppWidgetManager.getInstance(context).updateAppWidget(ComponentName(context, Widget::class.java), draw(context))
        }

        /** On can be done from here: there is a server, and Android has already been asked about the VPN. */
        private fun ready(context: Context) = Repo.selected() != null && VpnService.prepare(context) == null

        private fun draw(context: Context): RemoteViews {
            val now = Repo.connection
            val server = Repo.selected()?.optString("label")
            val on = now.state !in listOf("off", "revoked", "paused")
            val views = RemoteViews(context.packageName, R.layout.widget)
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
            views.setTextViewText(R.id.used, context.getString(R.string.widget_used, Notify.size(context, Repo.usedToday())))
            views.setImageViewResource(
                R.id.power,
                when {
                    now.state == "finding" || now.state == "failed" -> R.drawable.switch_busy
                    on -> R.drawable.switch_on
                    else -> R.drawable.switch_off
                },
            )
            views.setContentDescription(R.id.power, context.getString(if (on) R.string.widget_turn_off else R.string.widget_turn_on))
            val open = PendingIntent.getActivity(
                context, 0, Intent(context, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE,
            )
            views.setOnClickPendingIntent(R.id.card, open)
            // Turning on for the first time raises Android's own question, which needs a screen: open the app then.
            views.setOnClickPendingIntent(
                R.id.power,
                if (on || ready(context)) {
                    PendingIntent.getBroadcast(
                        context, 4, Intent(context, Widget::class.java).setAction(TOGGLE), PendingIntent.FLAG_IMMUTABLE,
                    )
                } else {
                    open
                },
            )
            return views
        }
    }
}
