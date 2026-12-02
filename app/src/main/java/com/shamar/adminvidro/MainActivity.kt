package com.shamar.adminvidro

import android.annotation.SuppressLint
import android.app.AlertDialog
import android.content.ContentValues
import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Bundle
import android.os.Environment
import android.provider.MediaStore
import android.text.InputType
import android.util.Base64
import android.view.Gravity
import android.view.View
import android.webkit.JavascriptInterface
import android.webkit.JsResult
import android.webkit.ValueCallback
import android.webkit.WebChromeClient
import android.webkit.WebResourceError
import android.webkit.WebResourceRequest
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.TextView
import android.widget.Toast
import androidx.activity.OnBackPressedCallback
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import org.json.JSONObject
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Vidro Admin: the license admin panel (https://<your worker>/admin) shown full screen in the app.
 * Nothing is stored here except the server address. The admin password is typed on the panel's own
 * login screen and is forgotten when the app is closed.
 */
class MainActivity : AppCompatActivity() {

    companion object {
        /** Put your Worker address here if you want the app to start with it filled in, e.g. "https://vidro-license.xxx.workers.dev" */
        const val DEFAULT_SERVER = ""

        private const val BG = "#101715"
        private const val CARD = "#1D2924"
        private const val LINE = "#324139"
        private const val TEXT = "#EDF1EA"
        private const val MUTED = "#A3AEA5"
        private const val ACCENT = "#3D8062"
    }

    private lateinit var web: WebView
    private lateinit var bar: ProgressBar
    private lateinit var errBox: LinearLayout
    private lateinit var errText: TextView
    private var pageFailed = false
    private var fileCallback: ValueCallback<Array<Uri>>? = null
    private var dialog: AlertDialog? = null

    private val prefs by lazy { getSharedPreferences("adminvidro", MODE_PRIVATE) }

    private val picker = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { res ->
        fileCallback?.onReceiveValue(WebChromeClient.FileChooserParams.parseResult(res.resultCode, res.data))
        fileCallback = null
    }

    private fun px(v: Int) = (v * resources.displayMetrics.density).toInt()

    private fun round(fill: Int, radius: Int, stroke: Int = 0) = GradientDrawable().apply {
        setColor(fill)
        cornerRadius = radius * resources.displayMetrics.density
        if (stroke != 0) setStroke(px(1), stroke)
    }

    private fun txt(t: String, size: Float, color: String, bold: Boolean = false) = TextView(this).apply {
        text = t
        textSize = size
        setTextColor(Color.parseColor(color))
        if (bold) typeface = Typeface.DEFAULT_BOLD
    }

    private fun btn(t: String, primary: Boolean, onClick: () -> Unit) = txt(t, 15f, TEXT, true).apply {
        gravity = Gravity.CENTER
        background = if (primary) round(Color.parseColor(ACCENT), 14) else round(Color.TRANSPARENT, 14, Color.parseColor(LINE))
        setPadding(px(18), px(13), px(18), px(13))
        setOnClickListener { onClick() }
    }

    // ---- server address ----

    private fun server(): String = prefs.getString("server", "") ?: ""

    /** "my-worker.workers.dev" or "https://x.y/admin/" -> "https://my-worker.workers.dev/admin" */
    private fun normalize(raw: String): String {
        var s = raw.trim().replace(" ", "")
        if (s.isEmpty()) return ""
        if (!s.startsWith("http://") && !s.startsWith("https://")) s = "https://$s"
        if (s.startsWith("http://")) s = "https://" + s.removePrefix("http://")
        s = s.substringBefore("#").substringBefore("?").trimEnd('/')
        if (s.endsWith("/admin")) s = s.removeSuffix("/admin")
        return "$s/admin"
    }

    private fun askServer(firstTime: Boolean) {
        dialog?.dismiss()
        val input = EditText(this).apply {
            hint = "https://your-worker.workers.dev"
            setText(server().removeSuffix("/admin").ifEmpty { DEFAULT_SERVER })
            setSingleLine(true)
            inputType = InputType.TYPE_TEXT_VARIATION_URI
            setTextColor(Color.parseColor(TEXT))
            setHintTextColor(Color.parseColor(MUTED))
            background = round(Color.parseColor(BG), 10, Color.parseColor(LINE))
            setPadding(px(12), px(10), px(12), px(10))
        }
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(px(22), px(8), px(22), 0)
            addView(txt("The address of your Cloudflare Worker (the same one you open /admin on).", 13f, MUTED))
            addView(input, LinearLayout.LayoutParams(-1, -2).apply { topMargin = px(12) })
        }
        val b = AlertDialog.Builder(this, androidx.appcompat.R.style.Theme_AppCompat_Dialog_Alert)
            .setTitle("Server address")
            .setView(box)
            .setCancelable(!firstTime)
            .setPositiveButton("Save", null)
        if (!firstTime) b.setNegativeButton("Cancel", null)
        val d = b.create()
        d.setOnShowListener {
            d.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener {
                val url = normalize(input.text.toString())
                if (url.isEmpty()) {
                    input.error = "Enter the address"
                } else {
                    prefs.edit().putString("server", url).apply()
                    d.dismiss()
                    load()
                }
            }
        }
        dialog = d
        d.show()
    }

    // ---- page ----

    private fun load() {
        val url = server()
        if (url.isEmpty()) { askServer(true); return }
        pageFailed = false
        errBox.visibility = View.GONE
        web.visibility = View.VISIBLE
        web.loadUrl(url)
    }

    private fun showError(msg: String) {
        pageFailed = true
        web.visibility = View.INVISIBLE
        bar.visibility = View.GONE
        errText.text = msg
        errBox.visibility = View.VISIBLE
    }

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.statusBarColor = Color.parseColor("#18211E")
        window.navigationBarColor = Color.parseColor("#18211E")
        androidx.core.view.WindowCompat.getInsetsController(window, window.decorView).apply {
            isAppearanceLightStatusBars = false
            isAppearanceLightNavigationBars = false
        }

        val root = FrameLayout(this).apply { setBackgroundColor(Color.parseColor(BG)) }

        web = WebView(this).apply {
            setBackgroundColor(Color.parseColor(BG))
            settings.apply {
                javaScriptEnabled = true
                domStorageEnabled = true
                allowFileAccess = false
                mediaPlaybackRequiresUserGesture = false
                mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
                setSupportZoom(false)
            }
            addJavascriptInterface(Saver(), "AdminApp")
            webViewClient = object : WebViewClient() {
                override fun shouldOverrideUrlLoading(view: WebView?, request: WebResourceRequest?): Boolean {
                    val u = request?.url ?: return false
                    val mine = Uri.parse(server()).host
                    if (u.host == mine) return false
                    try { startActivity(Intent(Intent.ACTION_VIEW, u)) } catch (_: Exception) { }
                    return true
                }
                override fun onReceivedError(view: WebView?, request: WebResourceRequest?, error: WebResourceError?) {
                    if (request?.isForMainFrame == true) {
                        showError("Cannot open the admin panel.\n${error?.description ?: ""}\n\nCheck the internet and the server address.")
                    }
                }
                override fun onPageFinished(view: WebView?, url: String?) {
                    bar.visibility = View.GONE
                }
            }
            webChromeClient = object : WebChromeClient() {
                override fun onProgressChanged(view: WebView?, newProgress: Int) {
                    if (pageFailed) return
                    bar.progress = newProgress
                    bar.visibility = if (newProgress in 1..99) View.VISIBLE else View.GONE
                }
                // photo button in the Support reply box
                override fun onShowFileChooser(
                    w: WebView?, cb: ValueCallback<Array<Uri>>?, params: FileChooserParams?,
                ): Boolean {
                    fileCallback?.onReceiveValue(null)
                    fileCallback = cb
                    val made: Intent? = try { params?.createIntent() } catch (_: Exception) { null }
                    val intent = made ?: Intent(Intent.ACTION_GET_CONTENT).apply {
                        addCategory(Intent.CATEGORY_OPENABLE)
                        type = "image/*"
                    }
                    return try { picker.launch(intent); true } catch (_: Exception) {
                        fileCallback = null
                        false
                    }
                }
                override fun onJsAlert(view: WebView?, url: String?, message: String?, result: JsResult): Boolean {
                    AlertDialog.Builder(this@MainActivity).setMessage(message)
                        .setPositiveButton("OK") { _, _ -> result.confirm() }
                        .setOnCancelListener { result.cancel() }.show()
                    return true
                }
                override fun onJsConfirm(view: WebView?, url: String?, message: String?, result: JsResult): Boolean {
                    AlertDialog.Builder(this@MainActivity).setMessage(message)
                        .setPositiveButton("OK") { _, _ -> result.confirm() }
                        .setNegativeButton("Cancel") { _, _ -> result.cancel() }
                        .setOnCancelListener { result.cancel() }.show()
                    return true
                }
            }
            // "Export CSV" in the Keys tab makes a blob: file; fetch it in the page and save it to Downloads
            setDownloadListener { url, _, _, mime, _ ->
                if (url.startsWith("blob:")) {
                    val m = JSONObject.quote(mime ?: "text/csv")
                    evaluateJavascript(
                        "(function(){fetch(${JSONObject.quote(url)}).then(function(r){return r.blob()}).then(function(b){" +
                            "var f=new FileReader();f.onloadend=function(){AdminApp.save(f.result,$m)};f.readAsDataURL(b)})})()",
                        null,
                    )
                } else {
                    try { startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url))) } catch (_: Exception) { }
                }
            }
        }
        root.addView(web, FrameLayout.LayoutParams(-1, -1))

        bar = ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal).apply {
            max = 100
            visibility = View.GONE
            progressTintList = android.content.res.ColorStateList.valueOf(Color.parseColor(ACCENT))
        }
        root.addView(bar, FrameLayout.LayoutParams(-1, px(3)))

        errText = txt("", 14f, MUTED).apply { gravity = Gravity.CENTER }
        errBox = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            visibility = View.GONE
            setPadding(px(28), px(28), px(28), px(28))
            addView(txt("Vidro Admin", 22f, TEXT, true))
            addView(errText, LinearLayout.LayoutParams(-2, -2).apply { topMargin = px(14) })
            addView(btn("Try again", true) { load() }, LinearLayout.LayoutParams(-1, -2).apply { topMargin = px(24) })
            addView(btn("Change server address", false) { askServer(false) }, LinearLayout.LayoutParams(-1, -2).apply { topMargin = px(10) })
        }
        root.addView(errBox, FrameLayout.LayoutParams(-1, -1))
        setContentView(root)

        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                if (web.canGoBack() && !pageFailed) web.goBack() else { isEnabled = false; onBackPressedDispatcher.onBackPressed() }
            }
        })

        if (intent?.action == "com.shamar.adminvidro.SETUP") askServer(false) else load()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        if (intent.action == "com.shamar.adminvidro.SETUP") askServer(false)
    }

    override fun onResume() {
        super.onResume()
        web.onResume()
    }

    override fun onPause() {
        web.onPause()
        super.onPause()
    }

    override fun onDestroy() {
        dialog?.dismiss()
        web.destroy()
        super.onDestroy()
    }

    /** Called from the page (blob download): writes the file into the phone's Downloads folder. */
    inner class Saver {
        @JavascriptInterface
        fun save(dataUrl: String, mime: String) {
            try {
                val bytes = Base64.decode(dataUrl.substringAfter(","), Base64.DEFAULT)
                val ext = when {
                    mime.contains("csv") -> "csv"
                    mime.contains("json") -> "json"
                    else -> "txt"
                }
                val name = "vidro-" + SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(Date()) + "." + ext
                val values = ContentValues().apply {
                    put(MediaStore.Downloads.DISPLAY_NAME, name)
                    put(MediaStore.Downloads.MIME_TYPE, mime)
                    put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS)
                }
                val uri = contentResolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values) ?: throw Exception("no uri")
                contentResolver.openOutputStream(uri)?.use { it.write(bytes) }
                runOnUiThread { Toast.makeText(this@MainActivity, "Saved to Downloads: $name", Toast.LENGTH_LONG).show() }
            } catch (e: Exception) {
                runOnUiThread { Toast.makeText(this@MainActivity, "Could not save the file", Toast.LENGTH_LONG).show() }
            }
        }
    }
}
