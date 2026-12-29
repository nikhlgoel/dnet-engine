package io.github.nikhlgoel.dnet

import android.app.Application
import android.app.NotificationChannel
import android.app.NotificationManager
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.SetupOptions
import java.io.File
import java.util.UUID

class App : Application() {
    override fun onCreate() {
        super.onCreate()
        Repo.init(this)
        Repo.watch { Widget.refresh(this) }
        val notifications = getSystemService(NotificationManager::class.java)
        notifications.createNotificationChannels(
            listOf(
                NotificationChannel(Notify.CONNECTION, getString(R.string.channel_connection), NotificationManager.IMPORTANCE_LOW),
                NotificationChannel(Notify.ALERTS, getString(R.string.channel_alerts), NotificationManager.IMPORTANCE_HIGH),
                NotificationChannel(Notify.UPDATES, getString(R.string.channel_updates), NotificationManager.IMPORTANCE_DEFAULT),
            ),
        )
        val work = File(filesDir, "core").apply { mkdirs() }
        Libbox.setup(
            SetupOptions().apply {
                basePath = filesDir.path
                workingPath = work.path
                tempPath = cacheDir.path
                // The core's own command channel is a socket file only this app can open, never a network port.
                commandServerListenPort = 0
                commandServerSecret = UUID.randomUUID().toString()
                logMaxLines = 300
                crashReportSource = "dnet"
                appVersion = BuildConfig.VERSION_CODE.toString()
                appMarketingVersion = BuildConfig.VERSION_NAME
            },
        )
    }
}
