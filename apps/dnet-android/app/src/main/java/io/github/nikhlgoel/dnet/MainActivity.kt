package io.github.nikhlgoel.dnet

import android.Manifest
import android.annotation.SuppressLint
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.view.ViewTreeObserver
import android.view.WindowManager
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.FrameLayout
import android.widget.TextView
import androidx.activity.ComponentActivity
import androidx.activity.OnBackPressedCallback
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import androidx.webkit.WebViewAssetLoader
import androidx.webkit.WebViewCompat
import androidx.webkit.WebViewFeature
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import io.github.nikhlgoel.dnet.vpn.DnetVpnService
import java.io.ByteArrayInputStream
import kotlin.math.roundToInt

/** The one screen: a page from the app's own files, and the things only an Activity can ask Android for. */
class MainActivity : ComponentActivity() {
    private lateinit var root: FrameLayout
    private var web: WebView? = null
    private var bridge: Bridge? = null
    private var stopWatching: (() -> Unit)? = null
    private var pageDrawn = false
    private var lifted = false
    private var whenLifted: (() -> Unit)? = null

    /** How far the page's middle is from the screen's, in dp: the splash picture sits in the screen's middle. */
    var splashShift = 0
        private set

    private var whenAllowed: (() -> Unit)? = null
    private var whenPicked: ((String) -> Unit)? = null
    private var whenScanned: ((String) -> Unit)? = null

    private val vpnQuestion = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        if (result.resultCode == RESULT_OK) whenAllowed?.invoke()
        else Repo.note("off", "Android did not allow the VPN", "Turn DNet on again and choose OK to allow it.")
        whenAllowed = null
        bridge?.push()
    }

    private val notificationQuestion = registerForActivityResult(ActivityResultContracts.RequestPermission()) {
        // Connected or not, the answer does not change what DNet does; carry on with what was asked.
        afterNotificationQuestion?.invoke()
        afterNotificationQuestion = null
        bridge?.push()
    }
    private var afterNotificationQuestion: (() -> Unit)? = null

    private val cameraQuestion = registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        if (granted) launchScanner() else bridge?.event("scanRefused", "")
        bridge?.push()
    }

    private val scanner = registerForActivityResult(ScanContract()) { result ->
        result.contents?.let { whenScanned?.invoke(it) }
        whenScanned = null
    }

    private val picker = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        val text = uri?.let(::readSmall)
        if (text != null) whenPicked?.invoke(text)
        whenPicked = null
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        WindowCompat.setDecorFitsSystemWindows(window, false)
        root = FrameLayout(this)
        setContentView(root)
        ViewCompat.setOnApplyWindowInsetsListener(root) { view, insets ->
            val bars = insets.getInsets(
                WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout() or
                    WindowInsetsCompat.Type.ime(),
            )
            view.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            splashShift = ((bars.bottom - bars.top) / 2 / resources.displayMetrics.density).roundToInt()
            WindowInsetsCompat.CONSUMED
        }
        chrome(resources.configuration.uiMode and 0x30 == 0x20)
        if (!WebViewFeature.isFeatureSupported(WebViewFeature.WEB_MESSAGE_LISTENER)) {
            root.addView(TextView(this).apply {
                text = "Update Android System WebView from your app store, then open DNet again."
                setPadding(48, 48, 48, 48)
            })
            return
        }
        web = page().also(root::addView)
        bridge?.followTheme(Repo.read().optJSONObject("settings")?.optString("theme").orEmpty())
        holdSplash()
        // The page's opening begins with the same picture, in the same place. Keep the splash on top for a moment while
        // the page paints beneath it, then cut to the page: no blank frame and no fade between the two.
        if (Build.VERSION.SDK_INT >= 31) {
            splashScreen.setOnExitAnimationListener { splash ->
                splash.postDelayed({
                    splash.remove()
                    lift()
                }, SETTLE_MS)
            }
        }
        stopWatching = Repo.watch { bridge?.push() }
        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                bridge?.event("back", "")
            }
        })
    }

    /** The splash picture stays until the page has its first screen, so nothing blank shows between the two. */
    private fun holdSplash() {
        root.viewTreeObserver.addOnPreDrawListener(object : ViewTreeObserver.OnPreDrawListener {
            override fun onPreDraw(): Boolean {
                if (!pageDrawn) return false
                root.viewTreeObserver.removeOnPreDrawListener(this)
                return true
            }
        })
        // A page that never says so must not leave the app looking frozen. The web engine alone can take over a second
        // to start on a slow phone, so this is long enough not to beat a page that is merely slow.
        root.postDelayed({ release() }, 5000)
    }

    /** The page says its first screen is in place. Wait until that is really painted, then let go of the splash. */
    fun shown(uncovered: () -> Unit) {
        val page = web
        if (lifted || page == null) return uncovered()
        whenLifted = uncovered
        page.postVisualStateCallback(0, object : WebView.VisualStateCallback() {
            override fun onComplete(requestId: Long) {
                release()
                // Where Android shows no splash of its own, nothing else would say that the page is uncovered.
                page.postDelayed({ lift() }, SETTLE_MS * 3)
            }
        })
    }

    private fun lift() {
        lifted = true
        web?.settings?.offscreenPreRaster = false
        whenLifted?.invoke()
        whenLifted = null
    }

    private fun release() {
        pageDrawn = true
        root.invalidate()
    }

    override fun onResume() {
        super.onResume()
        // Permissions and Android's own switches can have changed while the person was away.
        bridge?.push()
        Updater.maybeCheck(this)
        bridge?.maybeLists()
        bridge?.followCertificate()
    }

    override fun onDestroy() {
        stopWatching?.invoke()
        web?.destroy()
        web = null
        super.onDestroy()
    }

    @SuppressLint("SetJavaScriptEnabled")
    private fun page(): WebView {
        val assets = WebViewAssetLoader.Builder()
            .addPathHandler("/assets/", WebViewAssetLoader.AssetsPathHandler(this))
            .build()
        return WebView(this).apply {
            setBackgroundColor(Color.TRANSPARENT)
            settings.javaScriptEnabled = true
            settings.domStorageEnabled = true
            // Paint while the splash still covers it, or the first frame shows with its lower half missing.
            settings.offscreenPreRaster = true
            settings.allowFileAccess = false
            settings.allowContentAccess = false
            isVerticalScrollBarEnabled = false
            webViewClient = object : WebViewClient() {
                // The page is the app's own files and nothing else: no request leaves through it.
                override fun shouldInterceptRequest(view: WebView, request: WebResourceRequest): WebResourceResponse =
                    assets.shouldInterceptRequest(request.url)
                        ?: WebResourceResponse("text/plain", "utf-8", 404, "Not Found", null, ByteArrayInputStream(ByteArray(0)))

                override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean = true
            }
            val made = Bridge(this@MainActivity)
            bridge = made
            WebViewCompat.addWebMessageListener(this, "dnetNative", setOf(ORIGIN), made)
            loadUrl("$ORIGIN/assets/web/index.html")
        }
    }

    /** Match the system bars and the edge around the page to the theme in use. */
    fun chrome(dark: Boolean) {
        root.setBackgroundColor(Color.parseColor(if (dark) "#18211E" else "#E2E5DA"))
        WindowCompat.getInsetsController(window, root).apply {
            isAppearanceLightStatusBars = !dark
            isAppearanceLightNavigationBars = !dark
        }
    }

    /** Keep a screen that shows a secret out of screenshots and the recent-apps picture. */
    fun secure(on: Boolean) {
        if (on) window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        else window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
    }

    /** Turn DNet on, asking Android's two questions first where they have not been answered. */
    fun connect() {
        val start = {
            val question = VpnService.prepare(this)
            if (question == null) DnetVpnService.on(this)
            else {
                whenAllowed = { DnetVpnService.on(this) }
                vpnQuestion.launch(question)
            }
        }
        val state = Repo.read()
        if (Build.VERSION.SDK_INT >= 33 && !allowed(Manifest.permission.POST_NOTIFICATIONS) && !state.optBoolean("askedNotifications")) {
            Repo.edit { it.put("askedNotifications", true) }
            afterNotificationQuestion = start
            notificationQuestion.launch(Manifest.permission.POST_NOTIFICATIONS)
        } else {
            start()
        }
    }

    fun allowed(permission: String) = checkSelfPermission(permission) == PackageManager.PERMISSION_GRANTED

    fun askNotifications() {
        if (Build.VERSION.SDK_INT >= 33 && shouldShowRequestPermissionRationale(Manifest.permission.POST_NOTIFICATIONS) ||
            Build.VERSION.SDK_INT >= 33 && !Repo.read().optBoolean("askedNotifications")
        ) {
            Repo.edit { it.put("askedNotifications", true) }
            notificationQuestion.launch(Manifest.permission.POST_NOTIFICATIONS)
        } else {
            open("notifications")
        }
    }

    fun scan(found: (String) -> Unit) {
        whenScanned = found
        if (allowed(Manifest.permission.CAMERA)) launchScanner() else cameraQuestion.launch(Manifest.permission.CAMERA)
    }

    private fun launchScanner() {
        scanner.launch(
            ScanOptions()
                .setCaptureActivity(ScanActivity::class.java)
                .setDesiredBarcodeFormats(ScanOptions.QR_CODE)
                .setPrompt("Point at the invite's QR code")
                .setBeepEnabled(false)
                .setOrientationLocked(false),
        )
    }

    fun pickFile(found: (String) -> Unit) {
        whenPicked = found
        picker.launch(arrayOf("*/*"))
    }

    /** A connection file or an invite is a few lines; anything larger is not one. */
    private fun readSmall(uri: Uri): String? = runCatching {
        contentResolver.openInputStream(uri)?.use {
            val bytes = it.upTo(FILE_MAX + 1)
            if (bytes.size > FILE_MAX) null else String(bytes)
        }
    }.getOrNull().also { if (it == null) bridge?.event("fileRefused", "") }

    /** One of Android's own settings pages. */
    fun open(which: String) {
        val mine = Uri.parse("package:$packageName")
        val intent = when (which) {
            "vpn" -> Intent(Settings.ACTION_VPN_SETTINGS)
            "network" -> Intent(Settings.ACTION_WIRELESS_SETTINGS)
            "battery" -> Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)
            "notifications" -> Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE, packageName)
            "install" -> Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, mine)
            "security" -> Intent(Settings.ACTION_SECURITY_SETTINGS)
            "releases" -> Intent(Intent.ACTION_VIEW, Uri.parse("https://github.com/nikhlgoel/dnet-engine/releases/latest"))
            "source" -> Intent(Intent.ACTION_VIEW, Uri.parse("https://github.com/nikhlgoel/dnet-engine"))
            else -> Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, mine)
        }
        runCatching { startActivity(intent) }
            .onFailure { startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, mine)) }
    }

    private companion object {
        const val ORIGIN = "https://appassets.androidplatform.net"
        const val FILE_MAX = 64 * 1024
        const val SETTLE_MS = 250L
    }
}
