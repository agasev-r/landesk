package space.hostnet.landesk.ui

import android.Manifest
import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.media.projection.MediaProjectionManager
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.text.Editable
import android.text.InputType
import android.text.TextWatcher
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.AdapterView
import android.widget.ArrayAdapter
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.Spinner
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.google.android.material.bottomnavigation.BottomNavigationView
import com.google.android.material.button.MaterialButton
import space.hostnet.landesk.BuildConfig
import space.hostnet.landesk.R
import space.hostnet.landesk.core.AppConfig
import space.hostnet.landesk.core.AppPrefs
import space.hostnet.landesk.core.CloudApiClient
import space.hostnet.landesk.core.CloudApiException
import space.hostnet.landesk.core.ContactItem
import space.hostnet.landesk.core.I18n
import space.hostnet.landesk.core.NetUtil
import space.hostnet.landesk.core.RelayStatus
import space.hostnet.landesk.core.RemoteClient
import space.hostnet.landesk.host.IncomingSessionInfo
import space.hostnet.landesk.host.RemoteControlAccessibilityService
import space.hostnet.landesk.host.ScreenShareService

class MainActivity : AppCompatActivity() {

    private lateinit var prefs: AppPrefs
    private val api = CloudApiClient()

    private var cloudGroups: List<String> = emptyList()
    private var cloudContacts: List<ContactItem> = emptyList()
    private var localContacts: MutableList<ContactItem> = mutableListOf()
    private var historyList: MutableList<ContactItem> = mutableListOf()
    private var onlineMap: Map<String, Boolean> = emptyMap()
    private var previewPin: String = NetUtil.generateDynamicPin()

    private lateinit var contactAdapter: ContactAdapter
    private lateinit var historyAdapter: ContactAdapter

    private val notifPermLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { _ -> requestScreenCapture() }

    private val captureLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK && result.data != null) {
            val intent = Intent(this, ScreenShareService::class.java).apply {
                action = ScreenShareService.ACTION_START
                putExtra(ScreenShareService.EXTRA_RESULT_CODE, result.resultCode)
                putExtra(ScreenShareService.EXTRA_RESULT_DATA, result.data)
            }
            ContextCompat.startForegroundService(this, intent)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        prefs = AppPrefs(this)
        I18n.lang = prefs.language
        setContentView(R.layout.activity_main)
        applySystemBarInsets()

        localContacts = prefs.loadLocalContacts()
        historyList = prefs.loadHistory()

        setupTabs()
        setupDeviceTab()
        setupConnectTab()
        setupContactsTab()
        applyLocalizedTexts()
        refreshDeviceState()
        refreshContactsView()
        refreshHistoryView()
        bindServiceCallbacks()

        if (prefs.cloudToken.isNotBlank()) {
            syncCloudAsync()
        } else {
            refreshOnlineAsync()
        }
    }

    override fun onResume() {
        super.onResume()
        refreshDeviceState()
        historyList = prefs.loadHistory()
        refreshHistoryView()
    }

    override fun onDestroy() {
        super.onDestroy()
        ScreenShareService.onRunningChanged = null
        ScreenShareService.onPinUpdated = null
        ScreenShareService.onSessionsUpdated = null
        ScreenShareService.onRelayStatusUpdated = null
        RemoteControlAccessibilityService.onStateChanged = null
    }

    private fun bindServiceCallbacks() {
        ScreenShareService.onRunningChanged = { _ -> runOnUiThread { refreshDeviceState() } }
        ScreenShareService.onPinUpdated = { pin ->
            previewPin = pin
            runOnUiThread { refreshDeviceState() }
        }
        ScreenShareService.onSessionsUpdated = { list -> runOnUiThread { renderSessions(list) } }
        ScreenShareService.onRelayStatusUpdated = { st -> runOnUiThread { renderTopStatus(st) } }
        RemoteControlAccessibilityService.onStateChanged = { _ -> runOnUiThread { refreshAccessibilityStatus() } }
    }

    private fun setupTabs() {
        val nav = findViewById<BottomNavigationView>(R.id.bottomNav)
        val tabDevice = findViewById<View>(R.id.tabDevice)
        val tabConnect = findViewById<View>(R.id.tabConnect)
        val tabContacts = findViewById<View>(R.id.tabContacts)

        nav.setOnItemSelectedListener { item ->
            tabDevice.visibility = if (item.itemId == R.id.nav_device) View.VISIBLE else View.GONE
            tabConnect.visibility = if (item.itemId == R.id.nav_connect) View.VISIBLE else View.GONE
            tabContacts.visibility = if (item.itemId == R.id.nav_contacts) View.VISIBLE else View.GONE
            if (item.itemId == R.id.nav_contacts) {
                refreshOnlineAsync()
            }
            true
        }

        findViewById<MaterialButton>(R.id.btnLang).setOnClickListener {
            val next = if (I18n.lang == "uk") "en" else "uk"
            I18n.lang = next
            prefs.language = next
            applyLocalizedTexts()
            refreshDeviceState()
            refreshContactsView()
        }
    }

    private fun setupDeviceTab() {
        findViewById<MaterialButton>(R.id.btnCopyId).setOnClickListener {
            copyToClipboard(NetUtil.formatDeviceId(prefs.deviceId))
        }
        findViewById<MaterialButton>(R.id.btnCopyIp).setOnClickListener {
            copyToClipboard(NetUtil.getLocalIpAddress())
        }
        findViewById<MaterialButton>(R.id.btnCopyPin).setOnClickListener {
            copyToClipboard(currentPin())
        }
        findViewById<MaterialButton>(R.id.btnNewPin).setOnClickListener {
            val svc = ScreenShareService.activeService
            previewPin = svc?.hostServer?.regeneratePin() ?: NetUtil.generateDynamicPin()
            refreshDeviceState()
        }

        val etCustomPw = findViewById<EditText>(R.id.etCustomPw)
        etCustomPw.setText(prefs.customPassword)
        findViewById<MaterialButton>(R.id.btnSaveCustomPw).setOnClickListener {
            prefs.customPassword = etCustomPw.text?.toString().orEmpty()
            Toast.makeText(this, I18n.t("pw_saved"), Toast.LENGTH_SHORT).show()
        }

        val chkBoth = findViewById<CheckBox>(R.id.chkBothPw)
        val chkRotate = findViewById<CheckBox>(R.id.chkRotatePin)
        chkBoth.isChecked = prefs.allowBothPasswords
        chkRotate.isChecked = prefs.rotateOnDisconnect
        chkBoth.setOnCheckedChangeListener { _, checked -> prefs.allowBothPasswords = checked }
        chkRotate.setOnCheckedChangeListener { _, checked -> prefs.rotateOnDisconnect = checked }

        findViewById<MaterialButton>(R.id.btnToggleShare).setOnClickListener {
            if (ScreenShareService.isRunning) {
                startService(Intent(this, ScreenShareService::class.java).setAction(ScreenShareService.ACTION_STOP))
            } else {
                startShareFlow()
            }
        }

        val cardAcc = findViewById<View>(R.id.cardAccessibility)
        cardAcc.visibility = if (BuildConfig.HAS_ACCESSIBILITY_CONTROL) View.VISIBLE else View.GONE
        val btnOpenAcc = findViewById<MaterialButton>(R.id.btnOpenAcc)
        btnOpenAcc.visibility = if (BuildConfig.HAS_ACCESSIBILITY_CONTROL) View.VISIBLE else View.GONE
        btnOpenAcc.setOnClickListener {
            try {
                startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
            } catch (_: Exception) {
            }
        }
    }

    private fun applySystemBarInsets() {
        val root = findViewById<View>(R.id.mainRoot)
        val topBar = findViewById<View>(R.id.topBar)
        val bottomNav = findViewById<View>(R.id.bottomNav)
        val baseTop = topBar.paddingTop
        val baseBottom = topBar.paddingBottom
        val baseLeft = topBar.paddingLeft
        val baseRight = topBar.paddingRight
        val navBaseBottom = bottomNav.paddingBottom

        ViewCompat.setOnApplyWindowInsetsListener(root) { _, insets ->
            val sys = insets.getInsets(WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout())
            topBar.setPadding(baseLeft + sys.left, baseTop + sys.top, baseRight + sys.right, baseBottom)
            bottomNav.setPadding(sys.left, 0, sys.right, navBaseBottom + sys.bottom)
            insets
        }
        ViewCompat.requestApplyInsets(root)
    }

    private fun startShareFlow() {
        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            notifPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            return
        }
        requestScreenCapture()
    }

    private fun requestScreenCapture() {
        val mpm = getSystemService(Context.MEDIA_PROJECTION_SERVICE) as MediaProjectionManager
        captureLauncher.launch(mpm.createScreenCaptureIntent())
    }

    private fun currentPin(): String {
        return ScreenShareService.activeService?.hostServer?.dynamicPin ?: previewPin
    }

    private fun refreshDeviceState() {
        findViewById<TextView>(R.id.tvMyId).text = NetUtil.formatDeviceId(prefs.deviceId)
        findViewById<TextView>(R.id.tvMyIp).text = NetUtil.getLocalIpAddress()
        findViewById<TextView>(R.id.tvMyPin).text = NetUtil.formatPin(currentPin())

        val running = ScreenShareService.isRunning
        val btnShare = findViewById<MaterialButton>(R.id.btnToggleShare)
        btnShare.text = I18n.t(if (running) "btn_stop_share" else "btn_start_share")
        btnShare.setBackgroundColor(ContextCompat.getColor(this, if (running) R.color.text_secondary else R.color.accent))

        val relaySt = ScreenShareService.activeService?.hostServer?.relayAgent?.status ?: RelayStatus()
        renderTopStatus(relaySt)
        refreshAccessibilityStatus()
        renderSessions(ScreenShareService.activeService?.hostServer?.getSessions().orEmpty())
    }

    private fun renderTopStatus(st: RelayStatus) {
        val tv = findViewById<TextView>(R.id.tvTopStatus)
        when (st.state) {
            "online" -> {
                tv.text = "● ${I18n.t("status_online")}"
                tv.setBackgroundResource(R.drawable.bg_badge_online)
                tv.setTextColor(ContextCompat.getColor(this, R.color.success))
            }
            "connecting" -> {
                tv.text = "● ${I18n.t("status_connecting")}"
                tv.setBackgroundResource(R.drawable.bg_badge_warn)
                tv.setTextColor(ContextCompat.getColor(this, R.color.warning))
            }
            else -> {
                tv.text = "● ${I18n.t("status_offline")}"
                tv.setBackgroundResource(R.drawable.bg_badge_neutral)
                tv.setTextColor(ContextCompat.getColor(this, R.color.text_muted))
            }
        }
    }

    private fun refreshAccessibilityStatus() {
        if (!BuildConfig.HAS_ACCESSIBILITY_CONTROL) {
            return
        }
        val tv = findViewById<TextView>(R.id.tvAccStatus)
        val hint = findViewById<TextView>(R.id.tvAccHint)
        val enabled = RemoteControlAccessibilityService.isEnabled
        tv.text = I18n.t(if (enabled) "acc_enabled" else "acc_disabled")
        tv.setTextColor(ContextCompat.getColor(this, if (enabled) R.color.success else R.color.warning))
        hint.text = I18n.t("acc_hint")
    }

    private fun renderSessions(list: List<IncomingSessionInfo>) {
        val box = findViewById<LinearLayout>(R.id.sessionsContainer)
        box.removeAllViews()
        if (list.isEmpty()) {
            box.addView(TextView(this).apply {
                text = I18n.t("no_sessions")
                setTextColor(ContextCompat.getColor(context, R.color.text_muted))
                textSize = 12f
            })
            return
        }
        for (s in list) {
            val row = LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
                setBackgroundResource(R.drawable.bg_badge_online)
                setPadding(24, 14, 20, 14)
                val lp = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                ).apply { bottomMargin = 8 }
                layoutParams = lp
                gravity = android.view.Gravity.CENTER_VERTICAL
            }
            row.addView(TextView(this).apply {
                text = "● ${s.clientName} (${s.address}) • ${s.connectedAt}"
                setTextColor(ContextCompat.getColor(context, R.color.success))
                textSize = 12f
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
            })
            row.addView(MaterialButton(this).apply {
                text = I18n.t("btn_drop")
                textSize = 11f
                setTextColor(0xFFFFFFFF.toInt())
                setBackgroundColor(ContextCompat.getColor(context, R.color.accent))
                setOnClickListener { ScreenShareService.activeService?.hostServer?.disconnectSession(s.sessionId) }
            })
            box.addView(row)
        }
    }

    private fun setupConnectTab() {
        historyAdapter = ContactAdapter(
            onConnect = { item, vo -> connectTo(item.host, item.password, item.name, vo) },
            onLongClick = { /* history item */ },
        )
        val rv = findViewById<RecyclerView>(R.id.rvHistory)
        rv.layoutManager = LinearLayoutManager(this)
        rv.adapter = historyAdapter

        findViewById<MaterialButton>(R.id.btnQcConnect).setOnClickListener {
            val target = findViewById<EditText>(R.id.etQcTarget).text?.toString()?.trim().orEmpty()
            val pw = findViewById<EditText>(R.id.etQcPassword).text?.toString().orEmpty()
            val vo = findViewById<CheckBox>(R.id.chkQcViewOnly).isChecked
            if (target.isEmpty()) {
                Toast.makeText(this, I18n.t("err_enter_addr"), Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            connectTo(target, pw, target, vo)
        }

        findViewById<MaterialButton>(R.id.btnClearHistory).setOnClickListener {
            prefs.clearHistory()
            historyList.clear()
            refreshHistoryView()
        }
    }

    private fun setupContactsTab() {
        contactAdapter = ContactAdapter(
            onConnect = { item, vo -> connectTo(item.host, item.password, item.name, vo) },
            onLongClick = { item ->
                if (!item.isShared) showContactDialog(item)
            },
        )
        val rv = findViewById<RecyclerView>(R.id.rvContacts)
        rv.layoutManager = LinearLayoutManager(this)
        rv.adapter = contactAdapter

        findViewById<MaterialButton>(R.id.btnCloudAuth).setOnClickListener {
            if (prefs.cloudToken.isNotBlank()) {
                val tok = prefs.cloudToken
                Thread { api.logout(tok) }.start()
                prefs.cloudToken = ""
                prefs.cloudUsername = ""
                prefs.cloudEmail = ""
                cloudContacts = emptyList()
                cloudGroups = emptyList()
                refreshContactsView()
            } else {
                showLoginDialog()
            }
        }

        findViewById<MaterialButton>(R.id.btnCloudSync).setOnClickListener {
            syncCloudAsync()
        }

        findViewById<MaterialButton>(R.id.btnAddContact).setOnClickListener {
            showContactDialog(null)
        }

        findViewById<EditText>(R.id.etSearchContacts).addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}
            override fun afterTextChanged(s: Editable?) { renderFilteredContacts() }
        })

        findViewById<Spinner>(R.id.spinnerGroup).onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: AdapterView<*>?, view: View?, position: Int, id: Long) {
                renderFilteredContacts()
            }
            override fun onNothingSelected(parent: AdapterView<*>?) {}
        }
    }

    private fun activeContacts(): List<ContactItem> {
        return if (prefs.cloudToken.isNotBlank()) cloudContacts else localContacts
    }

    private fun refreshContactsView() {
        val loggedIn = prefs.cloudToken.isNotBlank()
        findViewById<TextView>(R.id.tvCloudInfo).text = if (loggedIn) {
            "☁ ${prefs.cloudUsername} (${cloudContacts.size})"
        } else {
            I18n.t("cloud_local_mode")
        }
        findViewById<MaterialButton>(R.id.btnCloudSync).visibility = if (loggedIn) View.VISIBLE else View.GONE
        findViewById<MaterialButton>(R.id.btnCloudAuth).text = I18n.t(if (loggedIn) "cloud_logout" else "cloud_sign_in")

        val spinner = findViewById<Spinner>(R.id.spinnerGroup)
        val grpSet = LinkedHashSet<String>()
        grpSet.add(I18n.t("group_all"))
        if (loggedIn) grpSet.addAll(cloudGroups)
        for (c in activeContacts()) {
            if (c.group.isNotBlank()) grpSet.add(c.group)
        }
        val arr = grpSet.toList()
        spinner.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item, arr)
        renderFilteredContacts()
    }

    private fun renderFilteredContacts() {
        val query = findViewById<EditText>(R.id.etSearchContacts).text?.toString()?.trim()?.lowercase().orEmpty()
        val selectedGroup = findViewById<Spinner>(R.id.spinnerGroup).selectedItem?.toString().orEmpty()
        val allLabel = I18n.t("group_all")

        val filtered = activeContacts().filter { c ->
            val groupOk = selectedGroup.isEmpty() || selectedGroup == allLabel || c.group == selectedGroup
            val queryOk = query.isEmpty() ||
                c.name.lowercase().contains(query) ||
                c.host.lowercase().contains(query) ||
                c.group.lowercase().contains(query)
            groupOk && queryOk
        }
        contactAdapter.submit(filtered, onlineMap)
        findViewById<TextView>(R.id.tvContactsEmpty).visibility = if (filtered.isEmpty()) View.VISIBLE else View.GONE
    }

    private fun refreshHistoryView() {
        historyAdapter.submit(historyList, onlineMap)
        findViewById<TextView>(R.id.tvHistoryEmpty).visibility = if (historyList.isEmpty()) View.VISIBLE else View.GONE
    }

    private fun syncCloudAsync() {
        val tok = prefs.cloudToken
        if (tok.isBlank()) return
        Thread {
            try {
                val book = api.listContacts(tok)
                runOnUiThread {
                    cloudGroups = book.groups
                    cloudContacts = book.contacts
                    refreshContactsView()
                    refreshOnlineAsync()
                }
            } catch (e: CloudApiException) {
                runOnUiThread {
                    if (e.status == 401 || e.status == 403) {
                        prefs.cloudToken = ""
                        refreshContactsView()
                    }
                    Toast.makeText(this, e.message, Toast.LENGTH_SHORT).show()
                }
            }
        }.start()
    }

    private fun refreshOnlineAsync() {
        val rooms = (activeContacts() + historyList).mapNotNull { NetUtil.parseRelayRoomId(it.host) }.distinct()
        if (rooms.isEmpty()) return
        Thread {
            val map = api.checkOnline(rooms)
            runOnUiThread {
                onlineMap = map
                renderFilteredContacts()
                refreshHistoryView()
            }
        }.start()
    }

    private fun connectTo(host: String, password: String, displayName: String, viewOnly: Boolean) {
        val btn = findViewById<MaterialButton>(R.id.btnQcConnect)
        btn.isEnabled = false
        btn.text = I18n.t("connecting")
        val clientName = "${Build.MANUFACTURER} ${Build.MODEL}".trim().ifEmpty { "Android" }

        var cancelled = false
        var rcRef: RemoteClient? = null
        val waitHandler = android.os.Handler(android.os.Looper.getMainLooper())
        var waitTicker: Runnable? = null

        val dlgTitle = TextView(this).apply {
            text = I18n.t("connecting")
            textSize = 17f
            setTypeface(typeface, android.graphics.Typeface.BOLD)
            setTextColor(ContextCompat.getColor(context, R.color.text_primary))
            setPadding(52, 40, 52, 12)
        }
        val dlgMsg = TextView(this).apply {
            text = displayName
            textSize = 14f
            setTextColor(ContextCompat.getColor(context, R.color.text_secondary))
            setPadding(52, 0, 52, 24)
        }
        val dlgBox = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            addView(dlgTitle)
            addView(dlgMsg)
        }
        val statusDialog = AlertDialog.Builder(this)
            .setView(dlgBox)
            .setCancelable(false)
            .setNegativeButton(I18n.t("btn_cancel")) { _, _ ->
                cancelled = true
                waitTicker?.let { waitHandler.removeCallbacks(it) }
                rcRef?.disconnect()
                btn.isEnabled = true
                btn.text = I18n.t("btn_connect")
            }
            .create()
        statusDialog.show()

        fun dismissStatus() {
            waitTicker?.let { waitHandler.removeCallbacks(it) }
            waitTicker = null
            if (statusDialog.isShowing && !isFinishing && !isDestroyed) {
                try { statusDialog.dismiss() } catch (_: Exception) {}
            }
        }

        Thread {
            val rc = RemoteClient(
                target = host,
                password = password,
                clientName = clientName,
                callerId = prefs.deviceId,
            )
            rcRef = rc
            rc.onWaitingConfirmation = { hostName, timeoutSec ->
                runOnUiThread {
                    if (cancelled || isFinishing || isDestroyed) return@runOnUiThread
                    waitTicker?.let { waitHandler.removeCallbacks(it) }
                    var left = timeoutSec
                    val labelHost = hostName.ifBlank { displayName }
                    dlgTitle.text = I18n.t("waiting_confirm")
                    dlgTitle.setTextColor(ContextCompat.getColor(this, R.color.warning))
                    val tick = object : Runnable {
                        override fun run() {
                            if (cancelled || !statusDialog.isShowing) return
                            dlgMsg.text = I18n.t("waiting_confirm_sub", "host" to labelHost, "sec" to left)
                            if (left > 0) {
                                left--
                                waitHandler.postDelayed(this, 1000L)
                            }
                        }
                    }
                    waitTicker = tick
                    tick.run()
                }
            }
            try {
                rc.connect(timeoutSec = 10)
                if (cancelled) {
                    rc.disconnect()
                    return@Thread
                }
                prefs.recordHistory(host, AppConfig.DEFAULT_PORT, displayName, password)
                runOnUiThread {
                    dismissStatus()
                    btn.isEnabled = true
                    btn.text = I18n.t("btn_connect")
                    ViewerActivity.activeClient = rc
                    startActivity(
                        Intent(this, ViewerActivity::class.java)
                            .putExtra(ViewerActivity.EXTRA_VIEW_ONLY, viewOnly)
                    )
                }
            } catch (e: Exception) {
                rc.disconnect()
                runOnUiThread {
                    dismissStatus()
                    btn.isEnabled = true
                    btn.text = I18n.t("btn_connect")
                    if (!cancelled) {
                        Toast.makeText(this, e.message ?: "Connection failed", Toast.LENGTH_LONG).show()
                    }
                }
            }
        }.start()
    }

    private fun showLoginDialog() {
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 24, 48, 8)
        }
        val etUser = EditText(this).apply { hint = I18n.t("dlg_login_hint") }
        val etPass = EditText(this).apply {
            hint = I18n.t("dlg_pw_hint")
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
        }
        box.addView(etUser)
        box.addView(etPass)

        AlertDialog.Builder(this)
            .setTitle(I18n.t("dlg_login_title"))
            .setView(box)
            .setNegativeButton(I18n.t("dlg_cancel"), null)
            .setPositiveButton(I18n.t("dlg_login_btn")) { _, _ ->
                val login = etUser.text?.toString()?.trim().orEmpty()
                val pw = etPass.text?.toString().orEmpty()
                if (login.isEmpty() || pw.isEmpty()) return@setPositiveButton
                Thread {
                    try {
                        val res = api.login(login, pw)
                        prefs.cloudToken = res.userToken
                        prefs.cloudUsername = res.username
                        prefs.cloudEmail = res.email
                        runOnUiThread {
                            cloudGroups = res.book.groups
                            cloudContacts = res.book.contacts
                            refreshContactsView()
                            refreshOnlineAsync()
                        }
                    } catch (e: Exception) {
                        runOnUiThread {
                            Toast.makeText(this, e.message ?: "Login error", Toast.LENGTH_LONG).show()
                        }
                    }
                }.start()
            }
            .show()
    }

    private fun showContactDialog(existing: ContactItem?) {
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 20, 48, 8)
        }
        val etName = EditText(this).apply {
            hint = I18n.t("dlg_name_hint")
            setText(existing?.name.orEmpty())
        }
        val etHost = EditText(this).apply {
            hint = I18n.t("qc_addr_hint")
            setText(existing?.host.orEmpty())
        }
        val etPw = EditText(this).apply {
            hint = I18n.t("dlg_pw_hint")
            setText(existing?.password.orEmpty())
        }
        val etGroup = EditText(this).apply {
            hint = I18n.t("dlg_group_hint")
            setText(existing?.group ?: "Загальні")
        }
        box.addView(etName); box.addView(etHost); box.addView(etPw); box.addView(etGroup)

        val builder = AlertDialog.Builder(this)
            .setTitle(I18n.t("dlg_contact_title"))
            .setView(box)
            .setNegativeButton(I18n.t("dlg_cancel"), null)
            .setPositiveButton(I18n.t("btn_save")) { _, _ ->
                val item = ContactItem(
                    id = existing?.id ?: if (prefs.cloudToken.isNotBlank()) "" else "local:${System.currentTimeMillis()}",
                    name = etName.text?.toString()?.trim().orEmpty().ifEmpty { etHost.text?.toString()?.trim().orEmpty() },
                    host = etHost.text?.toString()?.trim().orEmpty(),
                    password = etPw.text?.toString().orEmpty(),
                    group = etGroup.text?.toString()?.trim().orEmpty().ifEmpty { "Загальні" },
                )
                if (item.host.isEmpty()) return@setPositiveButton
                if (prefs.cloudToken.isNotBlank()) {
                    val tok = prefs.cloudToken
                    Thread {
                        try {
                            val book = api.saveContact(tok, item)
                            runOnUiThread {
                                cloudGroups = book.groups
                                cloudContacts = book.contacts
                                refreshContactsView()
                                refreshOnlineAsync()
                            }
                        } catch (e: Exception) {
                            runOnUiThread { Toast.makeText(this, e.message, Toast.LENGTH_SHORT).show() }
                        }
                    }.start()
                } else {
                    if (existing != null) localContacts.removeAll { it.id == existing.id }
                    localContacts.add(item)
                    prefs.saveLocalContacts(localContacts)
                    refreshContactsView()
                    refreshOnlineAsync()
                }
            }
        if (existing != null) {
            builder.setNeutralButton(I18n.t("dlg_delete")) { _, _ ->
                if (prefs.cloudToken.isNotBlank()) {
                    val tok = prefs.cloudToken
                    Thread {
                        try {
                            val book = api.deleteContact(tok, existing.id)
                            runOnUiThread {
                                cloudGroups = book.groups
                                cloudContacts = book.contacts
                                refreshContactsView()
                            }
                        } catch (e: Exception) {
                            runOnUiThread { Toast.makeText(this, e.message, Toast.LENGTH_SHORT).show() }
                        }
                    }.start()
                } else {
                    localContacts.removeAll { it.id == existing.id }
                    prefs.saveLocalContacts(localContacts)
                    refreshContactsView()
                }
            }
        }
        builder.show()
    }

    private fun applyLocalizedTexts() {
        findViewById<MaterialButton>(R.id.btnLang).text = if (I18n.lang == "uk") "UA" else "EN"
        val nav = findViewById<BottomNavigationView>(R.id.bottomNav)
        nav.menu.findItem(R.id.nav_device).title = I18n.t("tab_device")
        nav.menu.findItem(R.id.nav_connect).title = I18n.t("tab_connect")
        nav.menu.findItem(R.id.nav_contacts).title = I18n.t("tab_contacts")

        findViewById<TextView>(R.id.tvShareSubtitle).text = I18n.t("share_subtitle")
        findViewById<TextView>(R.id.tvLabelId).text = I18n.t("label_id")
        findViewById<TextView>(R.id.tvLabelIp).text = I18n.t("label_ip")
        findViewById<TextView>(R.id.tvLabelPin).text = I18n.t("label_pin")
        findViewById<MaterialButton>(R.id.btnCopyId).text = I18n.t("btn_copy")
        findViewById<MaterialButton>(R.id.btnCopyIp).text = I18n.t("btn_copy")
        findViewById<MaterialButton>(R.id.btnCopyPin).text = I18n.t("btn_copy")
        findViewById<MaterialButton>(R.id.btnNewPin).text = I18n.t("btn_new_pin")
        findViewById<TextView>(R.id.tvLabelCustomPw).text = I18n.t("label_custom_pw")
        findViewById<EditText>(R.id.etCustomPw).hint = I18n.t("hint_custom_pw")
        findViewById<MaterialButton>(R.id.btnSaveCustomPw).text = I18n.t("btn_save")
        findViewById<CheckBox>(R.id.chkBothPw).text = I18n.t("chk_both_pw")
        findViewById<CheckBox>(R.id.chkRotatePin).text = I18n.t("chk_rotate_pin")
        findViewById<TextView>(R.id.tvAccTitle).text = I18n.t("acc_title")
        findViewById<TextView>(R.id.tvAccHint).text = I18n.t("acc_hint")
        findViewById<MaterialButton>(R.id.btnOpenAcc).text = I18n.t("acc_btn")
        findViewById<TextView>(R.id.tvSessionsTitle).text = I18n.t("active_sessions")

        findViewById<TextView>(R.id.tvQcTitle).text = I18n.t("qc_title")
        findViewById<EditText>(R.id.etQcTarget).hint = I18n.t("qc_addr_hint")
        findViewById<EditText>(R.id.etQcPassword).hint = I18n.t("qc_pw_hint")
        findViewById<CheckBox>(R.id.chkQcViewOnly).text = I18n.t("qc_view_only")
        findViewById<MaterialButton>(R.id.btnQcConnect).text = I18n.t("btn_connect")
        findViewById<TextView>(R.id.tvHistoryTitle).text = I18n.t("history_title")
        findViewById<MaterialButton>(R.id.btnClearHistory).text = I18n.t("btn_clear")
        findViewById<TextView>(R.id.tvHistoryEmpty).text = I18n.t("no_history")

        findViewById<MaterialButton>(R.id.btnCloudSync).text = I18n.t("cloud_sync")
        findViewById<EditText>(R.id.etSearchContacts).hint = I18n.t("search_hint")
        findViewById<MaterialButton>(R.id.btnAddContact).text = I18n.t("btn_add")
        findViewById<TextView>(R.id.tvContactsEmpty).text = I18n.t("no_contacts")
    }

    private fun copyToClipboard(text: String) {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText("LanDesk", text))
        Toast.makeText(this, "${I18n.t("copied")}: $text", Toast.LENGTH_SHORT).show()
    }

    private class ContactAdapter(
        private val onConnect: (ContactItem, Boolean) -> Unit,
        private val onLongClick: (ContactItem) -> Unit,
    ) : RecyclerView.Adapter<ContactAdapter.VH>() {

        private var items: List<ContactItem> = emptyList()
        private var online: Map<String, Boolean> = emptyMap()

        fun submit(list: List<ContactItem>, onlineMap: Map<String, Boolean>) {
            items = list
            online = onlineMap
            notifyDataSetChanged()
        }

        class VH(v: View) : RecyclerView.ViewHolder(v) {
            val dot: View = v.findViewById(R.id.viewOnlineDot)
            val name: TextView = v.findViewById(R.id.tvItemName)
            val host: TextView = v.findViewById(R.id.tvItemHost)
            val group: TextView = v.findViewById(R.id.tvItemGroup)
            val btnVo: MaterialButton = v.findViewById(R.id.btnItemViewOnly)
            val btnGo: MaterialButton = v.findViewById(R.id.btnItemConnect)
        }

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH {
            val v = LayoutInflater.from(parent.context).inflate(R.layout.item_contact, parent, false)
            return VH(v)
        }

        override fun getItemCount(): Int = items.size

        override fun onBindViewHolder(holder: VH, position: Int) {
            val item = items[position]
            holder.name.text = item.name
            holder.host.text = NetUtil.formatDeviceId(item.host)
            holder.group.text = item.group

            val roomId = NetUtil.parseRelayRoomId(item.host)
            val isOn = roomId != null && online[roomId] == true
            holder.dot.setBackgroundResource(if (isOn) R.drawable.bg_badge_online else R.drawable.bg_badge_neutral)
            if (isOn) {
                holder.dot.backgroundTintList = android.content.res.ColorStateList.valueOf(0xFF16A34A.toInt())
            } else {
                holder.dot.backgroundTintList = android.content.res.ColorStateList.valueOf(0xFFCBD5E1.toInt())
            }

            holder.btnGo.setOnClickListener { onConnect(item, false) }
            holder.btnVo.setOnClickListener { onConnect(item, true) }
            holder.itemView.setOnLongClickListener {
                onLongClick(item)
                true
            }
        }
    }
}
