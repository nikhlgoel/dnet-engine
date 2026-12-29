package io.github.nikhlgoel.dnet

import android.view.WindowInsets
import com.journeyapps.barcodescanner.CaptureActivity
import com.journeyapps.barcodescanner.DecoratedBarcodeView

/** The library's scanner, with its one line of instruction kept clear of the navigation bar (T260). */
class ScanActivity : CaptureActivity() {
    override fun initializeContent(): DecoratedBarcodeView {
        val scanner = super.initializeContent()
        scanner.setOnApplyWindowInsetsListener { _, insets ->
            // Android 15 and later draw this screen under the bars; older versions report nothing here.
            @Suppress("DEPRECATION")
            val bar = insets.systemWindowInsetBottom
            val gap = if (bar > 0) bar + SPACE_DP * resources.displayMetrics.density else 0f
            scanner.statusView.translationY = -gap.toFloat()
            WindowInsets(insets)
        }
        return scanner
    }

    private companion object {
        const val SPACE_DP = 24
    }
}
