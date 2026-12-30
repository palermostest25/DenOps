package io.github.palermostest25.denops

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.content.Intent
import android.graphics.Color
import android.graphics.drawable.GradientDrawable
import android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_STRONG
import android.hardware.biometrics.BiometricManager.Authenticators.DEVICE_CREDENTIAL
import android.hardware.biometrics.BiometricPrompt
import android.net.Uri
import android.net.http.SslError
import android.os.Build
import android.os.Bundle
import android.os.CancellationSignal
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.view.WindowInsets
import android.view.WindowInsetsController
import android.webkit.CookieManager
import android.webkit.JavascriptInterface
import android.webkit.SslErrorHandler
import android.webkit.WebResourceError
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Button
import android.widget.FrameLayout
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.window.OnBackInvokedDispatcher
import com.google.mlkit.vision.barcode.common.Barcode
import com.google.mlkit.vision.codescanner.GmsBarcodeScannerOptions
import com.google.mlkit.vision.codescanner.GmsBarcodeScanning
import org.json.JSONObject
import kotlin.concurrent.thread

class MainActivity : Activity() {
    private lateinit var store: Store
    private lateinit var root: FrameLayout
    private var web: WebView? = null

    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        store = Store(this)
        root = FrameLayout(this)
        root.setOnApplyWindowInsetsListener { v, insets ->
            val i = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout() or WindowInsets.Type.ime())
            v.setPadding(i.left, i.top, i.right, i.bottom)
            WindowInsets.CONSUMED
        }
        setContentView(root)
        window.setDecorFitsSystemWindows(false)
        if (Build.VERSION.SDK_INT >= 33) onBackInvokedDispatcher.registerOnBackInvokedCallback(OnBackInvokedDispatcher.PRIORITY_DEFAULT) { back() }
        if (!opened(intent)) if (store.token == null) pairing() else open("")
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        opened(intent)
    }

    override fun onResume() {
        super.onResume()
        web?.onResume()
    }

    override fun onPause() {
        web?.onPause()
        super.onPause()
    }

    /** A pairing code or a tapped notification. */
    private fun opened(i: Intent?): Boolean {
        i?.dataString?.let { text -> Link.parse(text)?.let { offer(it); return true } }
        val link = i?.getStringExtra("link")?.takeIf { Regex("#[\\w/:.-]+").matches(it) } ?: return false
        if (store.token == null) return false
        web?.evaluateJavascript("location.hash = ${JSONObject.quote(link)}", null) ?: open(link)
        return true
    }

    @Deprecated("Used before Android 13; newer versions use the callback registered in onCreate")
    @SuppressLint("GestureBackNavigation")
    override fun onBackPressed() = back()

    private fun back() {
        val w = web ?: return finish()
        w.evaluateJavascript("(() => { const d = document.querySelector('dialog[open]'); if (d) { d.querySelector('[data-act=close],[data-act=confirm-cancel]').click(); return 1 } if (location.hash && location.hash !== '#overview') { location.hash = 'overview'; return 1 } return 0 })()") { if (it != "1") moveTaskToBack(true) }
    }

    // ------------------------------------------------------------ the app itself
    @SuppressLint("SetJavaScriptEnabled")
    private fun open(hash: String) {
        val token = store.token ?: return pairing()
        val home = Uri.parse(store.url)
        web?.destroy()
        root.removeAllViews()
        val w = WebView(this)
        web = w
        bars(store.dark)
        w.setBackgroundColor(ground(store.dark))
        w.settings.javaScriptEnabled = true
        w.settings.domStorageEnabled = true
        w.settings.allowFileAccess = false
        w.settings.allowContentAccess = false
        w.settings.textZoom = (100 * resources.configuration.fontScale).toInt().coerceAtMost(150)
        w.addJavascriptInterface(Bridge(), "DenOpsNative")
        w.webViewClient = object : WebViewClient() {
            override fun shouldOverrideUrlLoading(v: WebView, r: WebResourceRequest): Boolean {
                if (r.url.scheme == home.scheme && r.url.authority == home.authority) return false
                if (r.url.scheme in setOf("https", "http")) runCatching { startActivity(Intent(Intent.ACTION_VIEW, r.url)) }
                return true
            }

            override fun onReceivedSslError(v: WebView, h: SslErrorHandler, e: SslError) {
                val ok = runCatching {
                    check(Uri.parse(e.url).authority == home.authority)
                    Trust.check(e.certificate.x509Certificate!!, store.ca!!, home.host!!)
                }.isSuccess
                if (ok) h.proceed() else { h.cancel(); trouble("The server’s certificate isn’t the one this phone was paired with. If you reinstalled DenOps, pair again.") }
            }

            override fun onReceivedError(v: WebView, r: WebResourceRequest, e: WebResourceError) {
                if (r.isForMainFrame) trouble("Check that this phone is on the home network, or that your VPN is on.")
            }
        }
        val cookies = CookieManager.getInstance()
        cookies.setAcceptCookie(true)
        cookies.setCookie(store.url, "__Host-denops=$token; Secure; HttpOnly; Path=/; SameSite=Strict; Max-Age=31536000") {
            w.loadUrl(store.url + "/" + hash)
        }
        root.addView(w, MATCH_PARENT, MATCH_PARENT)
        AlertJob.schedule(this)
        if (Build.VERSION.SDK_INT >= 33) requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 1)
    }

    inner class Bridge {
        @JavascriptInterface
        fun confirm(id: String) = runOnUiThread { confirmPerson { ok -> web?.evaluateJavascript("denopsNativeReply(${JSONObject.quote(id)}, $ok)", null) } }

        @JavascriptInterface
        fun signedOut() = runOnUiThread { forget() }

        @JavascriptInterface
        fun theme(name: String) = runOnUiThread { store.dark = name != "paper"; bars(store.dark); web?.setBackgroundColor(ground(store.dark)) }
    }

    /** Fingerprint, face or screen lock, then the server is told using a secret only that unlocks. */
    private fun confirmPerson(done: (Boolean) -> Unit) {
        if (!store.canConfirm) {
            say("Set a screen lock on this phone, then pair it again to confirm changes here.")
            return done(false)
        }
        BiometricPrompt.Builder(this).setTitle("Confirm it’s you").setSubtitle("DenOps needs this for a sensitive change.").setAllowedAuthenticators(BIOMETRIC_STRONG or DEVICE_CREDENTIAL).build()
            .authenticate(CancellationSignal(), mainExecutor, object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(r: BiometricPrompt.AuthenticationResult) {
                    thread {
                        val ok = runCatching { Api.call(store, "/api/elevate", JSONObject().put("confirm", store.confirm())) }.isSuccess
                        runOnUiThread { done(ok) }
                    }
                }

                override fun onAuthenticationError(code: Int, text: CharSequence) = done(false)
            })
    }

    private fun forget() {
        CookieManager.getInstance().removeAllCookies(null)
        store.forget()
        pairing("This phone was signed out. Pair it again to continue.")
    }

    // ------------------------------------------------------------ native screens
    private fun trouble(why: String): Unit = screen("Can’t reach DenOps", why) {
        button("Try again", true) { open("") }
        button("Pair again", false) { pairing() }
    }

    private fun offer(link: Link): Unit = screen("Pair with DenOps?", "This phone will be able to see and control the DenOps server at ${link.url.removePrefix("https://")}. Only continue if you just opened the code yourself.") {
        lateinit var b: Button
        val error = note("")
        b = button("Pair this phone", true) {
            b.isEnabled = false
            b.text = "Pairing…"
            error.text = ""
            thread {
                val r = runCatching { Api.pair(link, store) }
                runOnUiThread {
                    if (r.isSuccess) return@runOnUiThread open("")
                    b.isEnabled = true
                    b.text = "Pair this phone"
                    error.text = (r.exceptionOrNull() as? Refused)?.message ?: "That server can’t be reached, or it isn’t the one in the code."
                }
            }
        }
        button("Cancel", false) { if (store.token != null) open("") else pairing() }
    }

    private fun pairing(why: String = "In DenOps on a computer, open Settings and choose Add the phone app."): Unit = screen("DenOps", why) {
        button("Scan the code", true) {
            GmsBarcodeScanning.getClient(this@MainActivity, GmsBarcodeScannerOptions.Builder().setBarcodeFormats(Barcode.FORMAT_QR_CODE).build()).startScan()
                .addOnSuccessListener { code -> Link.parse(code.rawValue.orEmpty())?.let(::offer) ?: say("That isn’t a DenOps pairing code.") }
                .addOnFailureListener { say("The scanner isn’t available here. Open the code with your camera app.") }
        }
    }

    private fun say(text: String) = android.widget.Toast.makeText(this, text, android.widget.Toast.LENGTH_LONG).show()

    private fun ground(dark: Boolean) = Color.parseColor(if (dark) "#121618" else "#f2f3ee")

    private fun bars(dark: Boolean) {
        root.setBackgroundColor(ground(dark))
        val light = WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS or WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS
        window.insetsController?.setSystemBarsAppearance(if (dark) 0 else light, light)
    }

    private fun dp(n: Int) = TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, n.toFloat(), resources.displayMetrics).toInt()

    private fun screen(title: String, text: String, build: LinearLayout.() -> Unit) {
        web?.let { root.removeView(it); it.destroy() }
        web = null
        root.removeAllViews()
        bars(resources.configuration.isNightModeActive)
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(28), dp(28), dp(28), dp(28))
            addView(ImageView(context).apply { setImageResource(R.drawable.ic_logo) }, LinearLayout.LayoutParams(dp(56), dp(56)))
            addView(TextView(context).apply { this.text = title; textSize = 30f; setTextColor(getColor(R.color.ink)); setPadding(0, dp(22), 0, dp(6)); isAccessibilityHeading = true; typeface = android.graphics.Typeface.create("sans-serif-condensed", android.graphics.Typeface.BOLD) })
            addView(TextView(context).apply { this.text = text; textSize = 16f; setTextColor(getColor(R.color.muted)); setLineSpacing(0f, 1.15f); setPadding(0, 0, 0, dp(20)) })
            build()
        }
        root.addView(ScrollView(this).apply { isFillViewport = true; addView(box, MATCH_PARENT, WRAP_CONTENT) }, FrameLayout.LayoutParams(minOf(dp(480), resources.displayMetrics.widthPixels), MATCH_PARENT, Gravity.CENTER_HORIZONTAL))
    }

    private fun LinearLayout.note(text: String) = TextView(context).apply { this.text = text; textSize = 15f; setTextColor(getColor(R.color.bad)); accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE }.also { addView(it) }

    private fun LinearLayout.button(text: String, main: Boolean, act: () -> Unit) = Button(context).apply {
        this.text = text
        isAllCaps = false
        textSize = 16f
        stateListAnimator = null
        setTextColor(getColor(if (main) R.color.on_accent else R.color.ink))
        background = android.graphics.drawable.RippleDrawable(android.content.res.ColorStateList.valueOf(0x33888888), GradientDrawable().apply {
            cornerRadius = dp(12).toFloat()
            setColor(getColor(if (main) R.color.accent else R.color.surface))
            if (!main) setStroke(dp(1), getColor(R.color.line))
        }, null)
        setOnClickListener { act() }
    }.also { addView(it, LinearLayout.LayoutParams(MATCH_PARENT, dp(52)).apply { topMargin = dp(12) }) }
}
