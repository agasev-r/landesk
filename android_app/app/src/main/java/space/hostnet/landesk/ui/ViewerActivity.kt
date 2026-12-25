package space.hostnet.landesk.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.pm.ActivityInfo
import android.os.Bundle
import android.view.View
import android.view.WindowManager
import android.view.inputmethod.EditorInfo
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.PopupMenu
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import com.google.android.material.button.MaterialButton
import space.hostnet.landesk.R
import space.hostnet.landesk.core.I18n
import space.hostnet.landesk.core.RemoteClient

/**
 * Full-screen remote desktop viewer (Android -> PC / Android -> Android).
 * Compact single-row toolbar with Edge-to-Edge safe insets, Rotate, Collapse, and Overflow Menu.
 */
class ViewerActivity : AppCompatActivity() {

    private lateinit var remoteView: RemoteSurfaceView
    private lateinit var topBar: LinearLayout
    private lateinit var btnShowBar: MaterialButton
    private lateinit var tvStats: TextView
    private lateinit var btnToggleMode: MaterialButton
    private lateinit var btnToggleViewOnly: MaterialButton
    private lateinit var keysPanel: LinearLayout
    private lateinit var etSendText: EditText

    private var client: RemoteClient? = null
    private var viewOnly = false
    private var landscapeLocked = false
    private var currentMonitor = 0
    private var currentQualityIdx = 1 // 0=Fast, 1=Balanced, 2=High

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        setContentView(R.layout.activity_viewer)

        val root = findViewById<View>(R.id.viewerRoot)
        remoteView = findViewById(R.id.remoteView)
        topBar = findViewById(R.id.viewerTopBar)
        btnShowBar = findViewById(R.id.btnShowBar)
        tvStats = findViewById(R.id.tvViewerStats)
        btnToggleMode = findViewById(R.id.btnToggleMode)
        btnToggleViewOnly = findViewById(R.id.btnToggleViewOnly)
        keysPanel = findViewById(R.id.keysPanel)
        etSendText = findViewById(R.id.etSendText)

        applySafeInsets(root)

        viewOnly = intent.getBooleanExtra(EXTRA_VIEW_ONLY, false)
        remoteView.viewOnly = viewOnly

        val btnBack = findViewById<MaterialButton>(R.id.btnViewerBack)
        val btnKeys = findViewById<MaterialButton>(R.id.btnToggleKeys)
        val btnRotate = findViewById<MaterialButton>(R.id.btnRotate)
        val btnMenu = findViewById<MaterialButton>(R.id.btnViewerMenu)
        val btnHideBar = findViewById<MaterialButton>(R.id.btnHideBar)
        val btnSendText = findViewById<MaterialButton>(R.id.btnSendText)

        etSendText.hint = I18n.t("v_type_hint")
        btnSendText.text = I18n.t("v_send_text")
        updateModeButtons()

        btnBack.setOnClickListener { finish() }
        btnToggleMode.setOnClickListener {
            remoteView.trackpadMode = !remoteView.trackpadMode
            updateModeButtons()
            Toast.makeText(
                this,
                if (remoteView.trackpadMode) I18n.t("v_trackpad") else I18n.t("v_touch"),
                Toast.LENGTH_SHORT,
            ).show()
            remoteView.invalidate()
        }
        btnToggleViewOnly.setOnClickListener {
            viewOnly = !viewOnly
            remoteView.viewOnly = viewOnly
            updateModeButtons()
            Toast.makeText(
                this,
                if (viewOnly) I18n.t("v_view_only") else I18n.t("v_control"),
                Toast.LENGTH_SHORT,
            ).show()
        }
        btnKeys.setOnClickListener {
            keysPanel.visibility = if (keysPanel.visibility == View.VISIBLE) View.GONE else View.VISIBLE
        }
        btnRotate.setOnClickListener {
            landscapeLocked = !landscapeLocked
            requestedOrientation = if (landscapeLocked) {
                ActivityInfo.SCREEN_ORIENTATION_SENSOR_LANDSCAPE
            } else {
                ActivityInfo.SCREEN_ORIENTATION_UNSPECIFIED
            }
        }
        btnMenu.setOnClickListener { showOverflowMenu(it) }
        btnHideBar.setOnClickListener {
            topBar.visibility = View.GONE
            btnShowBar.visibility = View.VISIBLE
        }
        btnShowBar.setOnClickListener {
            btnShowBar.visibility = View.GONE
            topBar.visibility = View.VISIBLE
        }

        val sendTextAction = {
            val txt = etSendText.text?.toString().orEmpty()
            if (txt.isNotEmpty() && !viewOnly) {
                client?.sendUnicode(txt)
                etSendText.setText("")
            }
        }
        btnSendText.setOnClickListener { sendTextAction() }
        etSendText.setOnEditorActionListener { _, actionId, _ ->
            if (actionId == EditorInfo.IME_ACTION_DONE || actionId == EditorInfo.IME_ACTION_SEND) {
                sendTextAction()
                if (!viewOnly) {
                    client?.sendKey("down", 0x0D)
                    client?.sendKey("up", 0x0D)
                }
                true
            } else false
        }

        buildSpecialKeysRow()

        remoteView.onMouseEvent = { action, x, y, button, delta ->
            if (!viewOnly) {
                client?.sendMouse(action, x, y, button, delta)
            }
        }

        val rc = activeClient
        if (rc == null || !rc.isConnected) {
            finish()
            return
        }
        client = rc
        rc.onFrameUpdated = { bmp ->
            runOnUiThread {
                if (!isFinishing && !isDestroyed) {
                    remoteView.frameBitmap = bmp
                } else {
                    bmp.recycle()
                }
            }
        }
        rc.onLatencyUpdated = { ms, fps ->
            runOnUiThread {
                if (!isFinishing && !isDestroyed) {
                    tvStats.text = String.format(java.util.Locale.US, "%dms • %.0ffps", ms, fps)
                }
            }
        }
        rc.onClipboardReceived = { text ->
            runOnUiThread {
                val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                cm.setPrimaryClip(ClipData.newPlainText("LanDesk", text))
                Toast.makeText(this, "${I18n.t("copied")}: ${text.take(40)}", Toast.LENGTH_SHORT).show()
            }
        }
        rc.onDisconnected = { reason ->
            runOnUiThread {
                if (!isFinishing && !isDestroyed) {
                    Toast.makeText(this, reason, Toast.LENGTH_LONG).show()
                    finish()
                }
            }
        }
    }

    private fun applySafeInsets(root: View) {
        val baseLeft = topBar.paddingLeft
        val baseRight = topBar.paddingRight
        val baseTop = topBar.paddingTop
        val baseBottom = topBar.paddingBottom
        val showMargin = (10 * resources.displayMetrics.density).toInt()

        ViewCompat.setOnApplyWindowInsetsListener(root) { _, insets ->
            val sys = insets.getInsets(WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout())
            topBar.setPadding(baseLeft + sys.left, baseTop + sys.top, baseRight + sys.right, baseBottom)
            val lp = btnShowBar.layoutParams as FrameLayout.LayoutParams
            lp.topMargin = sys.top + showMargin
            lp.rightMargin = sys.right + showMargin
            btnShowBar.layoutParams = lp
            insets
        }
        ViewCompat.requestApplyInsets(root)
    }

    private fun updateModeButtons() {
        btnToggleMode.text = if (remoteView.trackpadMode) "🖱" else "👆"
        btnToggleViewOnly.text = if (viewOnly) "👁" else "🔓"
        btnToggleMode.contentDescription = if (remoteView.trackpadMode) I18n.t("v_trackpad") else I18n.t("v_touch")
        btnToggleViewOnly.contentDescription = if (viewOnly) I18n.t("v_view_only") else I18n.t("v_control")
    }

    private fun showOverflowMenu(anchor: View) {
        val menu = PopupMenu(this, anchor)
        menu.menu.add(0, 1, 0, I18n.t("v_monitor"))
        menu.menu.add(0, 2, 1, I18n.t("v_quality"))
        menu.menu.add(0, 3, 2, I18n.t("v_clip_send"))
        menu.menu.add(0, 4, 3, I18n.t("v_clip_get"))
        menu.setOnMenuItemClickListener { item ->
            when (item.itemId) {
                1 -> showMonitorPicker()
                2 -> showQualityPicker()
                3 -> {
                    val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                    val text = cm.primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(this)?.toString().orEmpty()
                    if (text.isNotEmpty()) {
                        client?.sendClipboard(text)
                        Toast.makeText(this, I18n.t("copied"), Toast.LENGTH_SHORT).show()
                    }
                }
                4 -> client?.requestClipboard()
            }
            true
        }
        menu.show()
    }

    private fun buildSpecialKeysRow() {
        val row = findViewById<LinearLayout>(R.id.specialKeysRow)
        val keys: List<Pair<String, () -> Unit>> = listOf(
            "Esc" to { sendTapVk(0x1B) },
            "Tab" to { sendTapVk(0x09) },
            "Enter" to { sendTapVk(0x0D) },
            "⌫" to { sendTapVk(0x08) },
            "Win" to { client?.sendCombo("win") },
            "Alt+Tab" to { client?.sendCombo("alt_tab") },
            "Alt+F4" to { client?.sendCombo("alt_f4") },
            "Ctrl+Alt+Del" to { client?.sendCombo("ctrl_alt_del") },
            "Alt+Shift" to { client?.sendCombo("alt_shift") },
            "↑" to { sendTapVk(0x26) },
            "↓" to { sendTapVk(0x28) },
            "←" to { sendTapVk(0x25) },
            "→" to { sendTapVk(0x27) },
        )
        for ((label, action) in keys) {
            val btn = MaterialButton(this).apply {
                text = label
                textSize = 11f
                isAllCaps = false
                setTextColor(0xFFFFFFFF.toInt())
                setBackgroundColor(0xFF334155.toInt())
                minimumWidth = 0
                minWidth = 0
                setPadding(20, 4, 20, 4)
                val lp = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                    (34 * resources.displayMetrics.density).toInt(),
                ).apply { marginEnd = (6 * resources.displayMetrics.density).toInt() }
                layoutParams = lp
                setOnClickListener {
                    if (!viewOnly) action()
                }
            }
            row.addView(btn)
        }
    }

    private fun sendTapVk(vk: Int) {
        client?.sendKey("down", vk)
        client?.sendKey("up", vk)
    }

    private fun showMonitorPicker() {
        val mons = client?.monitors.orEmpty()
        if (mons.isEmpty()) return
        val names = mons.map { it.name }.toTypedArray()
        AlertDialog.Builder(this)
            .setTitle(I18n.t("v_monitor"))
            .setSingleChoiceItems(names, currentMonitor.coerceIn(0, names.lastIndex)) { dlg, idx ->
                currentMonitor = mons[idx].index
                client?.setStreamConfig(monitor = currentMonitor)
                dlg.dismiss()
            }
            .show()
    }

    private fun showQualityPicker() {
        val labels = arrayOf("Fast (45%, 0.6x)", "Balanced (65%, 0.85x)", "High (82%, 1.0x)")
        AlertDialog.Builder(this)
            .setTitle(I18n.t("v_quality"))
            .setSingleChoiceItems(labels, currentQualityIdx) { dlg, idx ->
                currentQualityIdx = idx
                when (idx) {
                    0 -> client?.setStreamConfig(quality = 45, scale = 0.6, fps = 12)
                    1 -> client?.setStreamConfig(quality = 65, scale = 0.85, fps = 16)
                    else -> client?.setStreamConfig(quality = 82, scale = 1.0, fps = 20)
                }
                dlg.dismiss()
            }
            .show()
    }

    override fun onDestroy() {
        val rc = client
        client = null
        rc?.onFrameUpdated = null
        rc?.onLatencyUpdated = null
        rc?.onClipboardReceived = null
        rc?.onDisconnected = null
        rc?.disconnect()
        if (activeClient === rc) activeClient = null
        super.onDestroy()
    }

    companion object {
        const val EXTRA_VIEW_ONLY = "view_only"

        @Volatile
        var activeClient: RemoteClient? = null
    }
}
