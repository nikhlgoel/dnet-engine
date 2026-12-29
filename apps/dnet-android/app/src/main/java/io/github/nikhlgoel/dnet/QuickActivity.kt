package io.github.nikhlgoel.dnet

import android.app.Activity
import android.app.KeyguardManager
import android.content.Intent
import android.os.Bundle
import io.github.nikhlgoel.dnet.vpn.DnetVpnService

/**
 * T270 - the notification's pause and power-off icons, and the widget's door when it turns DNet off. It draws nothing. It exists because Android asks for the
 * phone to be unlocked before it opens a screen from a notification, and not before it runs a button drawn by an
 * app: without it, anyone holding a locked phone could take the protection away. Not exported.
 */
class QuickActivity : Activity() {
    override fun onCreate(saved: Bundle?) {
        super.onCreate(saved)
        // Checked here too: whoever else gets to send this tap (an app allowed to act on notifications) may not ask.
        val locked = getSystemService(KeyguardManager::class.java).isDeviceLocked
        when (intent?.action.takeUnless { locked }) {
            DnetVpnService.OFF -> DnetVpnService.off(this)
            DnetVpnService.PAUSE -> startService(Intent(this, DnetVpnService::class.java).setAction(DnetVpnService.PAUSE))
        }
        finish()
    }
}
