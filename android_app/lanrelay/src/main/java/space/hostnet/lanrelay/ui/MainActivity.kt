package space.hostnet.lanrelay.ui

import android.Manifest
import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.graphics.Typeface
import android.view.Gravity
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.AdapterView
import android.widget.ArrayAdapter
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
import com.google.android.material.switchmaterial.SwitchMaterial
import space.hostnet.lanrelay.R
import space.hostnet.lanrelay.core.I18n
import space.hostnet.lanrelay.core.LanRelayApiClient
import space.hostnet.lanrelay.core.NetHelper
import space.hostnet.lanrelay.core.RelayGroup
import space.hostnet.lanrelay.core.RelayPeer
import space.hostnet.lanrelay.core.RelayPrefs
import space.hostnet.lanrelay.core.VrfRouteRule
import space.hostnet.lanrelay.core.VrfRouter
import space.hostnet.lanrelay.vpn.LanRelayVpnService
import space.hostnet.lanrelay.vpn.TunnelSnapshot

class MainActivity : AppCompatActivity() {

    private lateinit var prefs: RelayPrefs
    private val api = LanRelayApiClient()
    private lateinit var peerAdapter: PeerAdapter
    private lateinit var groupAdapter: GroupAdapter

    private var currentSnap: TunnelSnapshot = LanRelayVpnService.latestSnapshot
    private var exitSpinnerValues: List<String> = emptyList()
    private var routeGwSpinnerValues: List<String> = emptyList()
    private var cachedCloudRoutes: List<VrfRouteRule> = emptyList()
    private var suppressExitSpinner = false
    private var suppressFwSwitches = false

    private val snapListener: (TunnelSnapshot) -> Unit = { snap ->
        runOnUiThread {
            currentSnap = snap
            renderSnapshot(snap)
        }
    }

    private val notifPermLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { _ -> prepareAndStartVpn() }

    private val vpnPermLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            sendVpnAction(LanRelayVpnService.ACTION_START)
        } else {
            Toast.makeText(this, I18n.t("vpn_denied"), Toast.LENGTH_SHORT).show()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        prefs = RelayPrefs(this)
        I18n.lang = prefs.language
        setContentView(R.layout.activity_main)
        applySystemBarInsets()

        peerAdapter = PeerAdapter { vip -> copyText(vip) }
        groupAdapter = GroupAdapter { group -> confirmLeaveGroup(group) }

        findViewById<RecyclerView>(R.id.rvPeers).apply {
            layoutManager = LinearLayoutManager(this@MainActivity)
            adapter = peerAdapter
        }
        findViewById<RecyclerView>(R.id.rvGroups).apply {
            layoutManager = LinearLayoutManager(this@MainActivity)
            adapter = groupAdapter
        }

        setupControls()
        applyTranslations()
        cachedCloudRoutes = currentSnap.vrfRoutes.filter { !it.local }
        val local = prefs.localRoutes
        if (currentSnap.vrfRoutes.isEmpty() && local.isNotEmpty()) {
            currentSnap = currentSnap.copy(vrfRoutes = local)
        }
        renderSnapshot(currentSnap)

        // Pre-register & fetch initial group/IP info even before tunnel starts
        if (currentSnap.state == "stopped") {
            refreshIdleInfo()
        }
    }

    override fun onStart() {
        super.onStart()
        LanRelayVpnService.addListener(snapListener)
    }

    override fun onStop() {
        LanRelayVpnService.removeListener(snapListener)
        super.onStop()
    }

    private fun applySystemBarInsets() {
        val topBar = findViewById<View>(R.id.topBar)
        val bottomNav = findViewById<View>(R.id.bottomNav)
        val origTopPad = topBar.paddingTop
        val origBottomPad = bottomNav.paddingBottom
        ViewCompat.setOnApplyWindowInsetsListener(findViewById(R.id.rootLayout)) { _, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars())
            topBar.setPadding(topBar.paddingLeft, origTopPad + bars.top, topBar.paddingRight, topBar.paddingBottom)
            bottomNav.setPadding(bottomNav.paddingLeft, bottomNav.paddingTop, bottomNav.paddingRight, origBottomPad + bars.bottom)
            insets
        }
    }

    private fun setupControls() {
        val bottomNav = findViewById<BottomNavigationView>(R.id.bottomNav)
        val tabNetwork = findViewById<View>(R.id.tabNetwork)
        val tabPeers = findViewById<View>(R.id.tabPeers)
        val tabRoutes = findViewById<View>(R.id.tabRoutes)
        val tabFirewall = findViewById<View>(R.id.tabFirewall)
        bottomNav.setOnItemSelectedListener { item ->
            tabNetwork.visibility = if (item.itemId == R.id.nav_network) View.VISIBLE else View.GONE
            tabPeers.visibility = if (item.itemId == R.id.nav_peers) View.VISIBLE else View.GONE
            tabRoutes.visibility = if (item.itemId == R.id.nav_routes) View.VISIBLE else View.GONE
            tabFirewall.visibility = if (item.itemId == R.id.nav_firewall) View.VISIBLE else View.GONE
            true
        }

        findViewById<MaterialButton>(R.id.btnLang).setOnClickListener {
            val next = if (prefs.language == "uk") "en" else "uk"
            prefs.language = next
            I18n.lang = next
            applyTranslations()
            renderSnapshot(currentSnap)
        }

        findViewById<MaterialButton>(R.id.btnConnect).setOnClickListener {
            if (currentSnap.state == "active" || currentSnap.state == "starting") {
                sendVpnAction(LanRelayVpnService.ACTION_STOP)
            } else {
                requestNotifThenStartVpn()
            }
        }

        findViewById<View>(R.id.cardVpnIp).setOnClickListener {
            val ip = currentSnap.virtualIp.ifBlank { prefs.virtualIp }
            if (ip.isNotBlank()) copyText(ip)
        }
        findViewById<View>(R.id.btnCopyIp).setOnClickListener {
            val ip = currentSnap.virtualIp.ifBlank { prefs.virtualIp }
            if (ip.isNotBlank()) copyText(ip)
        }
        findViewById<View>(R.id.btnCopyId).setOnClickListener {
            copyText(NetHelper.formatDeviceId(prefs.deviceId))
        }

        findViewById<MaterialButton>(R.id.btnRefresh).setOnClickListener {
            if (currentSnap.state == "active" || currentSnap.state == "starting") {
                sendVpnAction(LanRelayVpnService.ACTION_REFRESH)
            } else {
                refreshIdleInfo()
            }
        }

        findViewById<MaterialButton>(R.id.btnJoin).setOnClickListener {
            val code = findViewById<EditText>(R.id.etJoinCode).text?.toString()?.trim()?.uppercase().orEmpty()
            if (code.isEmpty()) {
                Toast.makeText(this, I18n.t("join_empty"), Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            Thread {
                try {
                    api.joinGroup(prefs.deviceId, code)
                    runOnUiThread {
                        findViewById<EditText>(R.id.etJoinCode).setText("")
                        Toast.makeText(this, I18n.t("join_ok"), Toast.LENGTH_SHORT).show()
                    }
                    if (currentSnap.state == "active" || currentSnap.state == "starting") {
                        sendVpnAction(LanRelayVpnService.ACTION_REFRESH)
                    } else {
                        refreshIdleInfo()
                    }
                } catch (e: Exception) {
                    runOnUiThread {
                        Toast.makeText(this, e.message ?: "Error", Toast.LENGTH_LONG).show()
                    }
                }
            }.start()
        }

        findViewById<Spinner>(R.id.spinnerExitNode).onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: AdapterView<*>?, view: View?, position: Int, id: Long) {
                if (suppressExitSpinner) return
                val mode = exitSpinnerValues.getOrNull(position) ?: return
                if (mode != prefs.exitNodeMode) {
                    prefs.exitNodeMode = mode
                    if (currentSnap.state == "active" || currentSnap.state == "starting") {
                        sendVpnAction(LanRelayVpnService.ACTION_APPLY_ROUTING)
                    }
                }
            }

            override fun onNothingSelected(parent: AdapterView<*>?) {}
        }

        val swFw = findViewById<SwitchMaterial>(R.id.swFwEnabled)
        val swIcmp = findViewById<SwitchMaterial>(R.id.swFwIcmp)
        swFw.setOnCheckedChangeListener { _, checked ->
            if (suppressFwSwitches) return@setOnCheckedChangeListener
            prefs.fwEnabled = checked
            pushFirewallConfig()
        }
        swIcmp.setOnCheckedChangeListener { _, checked ->
            if (suppressFwSwitches) return@setOnCheckedChangeListener
            prefs.fwAllowIcmp = checked
            pushFirewallConfig()
        }

        findViewById<MaterialButton>(R.id.btnPresetOpen).setOnClickListener {
            prefs.fwDefaultIn = "allow"
            prefs.fwAllowIcmp = true
            pushFirewallConfig()
            syncFirewallSwitches()
        }
        findViewById<MaterialButton>(R.id.btnPresetStrict).setOnClickListener {
            prefs.fwDefaultIn = "deny"
            prefs.fwAllowIcmp = true
            pushFirewallConfig()
            syncFirewallSwitches()
        }
        findViewById<MaterialButton>(R.id.btnPresetStealth).setOnClickListener {
            prefs.fwDefaultIn = "deny"
            prefs.fwAllowIcmp = false
            pushFirewallConfig()
            syncFirewallSwitches()
        }

        findViewById<MaterialButton>(R.id.btnAddRoute).setOnClickListener {
            addLocalRoute()
        }
    }

    private fun mergeRoutes(cloud: List<VrfRouteRule>, local: List<VrfRouteRule>): List<VrfRouteRule> {
        val out = ArrayList<VrfRouteRule>(cloud.size + local.size)
        for (rt in cloud) {
            if (!rt.local) out.add(rt)
        }
        for (lr in local) {
            out.add(lr.copy(local = true))
        }
        return out
    }

    private fun addLocalRoute() {
        val kindSpinner = findViewById<Spinner>(R.id.spinnerRouteKind)
        val etTarget = findViewById<EditText>(R.id.etRouteTarget)
        val gwSpinner = findViewById<Spinner>(R.id.spinnerRouteGateway)

        val kind = if (kindSpinner.selectedItemPosition == 1) "domain" else "subnet"
        val rawTarget = etTarget.text?.toString().orEmpty().trim()
        val normalized = if (kind == "domain") {
            VrfRouter.normalizeDomain(rawTarget)
        } else {
            VrfRouter.normalizeSubnet(rawTarget)
        }
        if (normalized == null) {
            Toast.makeText(this, I18n.t("route_invalid"), Toast.LENGTH_SHORT).show()
            return
        }

        val gwIp = routeGwSpinnerValues.getOrNull(gwSpinner.selectedItemPosition).orEmpty()
        if (gwIp.isBlank()) {
            Toast.makeText(this, I18n.t("route_no_gw"), Toast.LENGTH_SHORT).show()
            return
        }

        val updated = prefs.localRoutes
            .filterNot { it.kind == kind && it.target.equals(normalized, ignoreCase = true) }
            .toMutableList()
        updated.add(
            VrfRouteRule(
                kind = kind,
                target = normalized,
                primaryDeviceId = "",
                primaryIp = gwIp,
                backupIp = "",
                local = true,
            )
        )
        prefs.localRoutes = updated
        etTarget.setText("")
        Toast.makeText(this, I18n.t("route_added"), Toast.LENGTH_SHORT).show()
        applyRouteChanges()
    }

    private fun deleteLocalRoute(kind: String, target: String) {
        val updated = prefs.localRoutes.filterNot {
            it.kind == kind && it.target.equals(target, ignoreCase = true)
        }
        prefs.localRoutes = updated
        applyRouteChanges()
    }

    private fun applyRouteChanges() {
        if (currentSnap.state == "active" || currentSnap.state == "starting") {
            sendVpnAction(LanRelayVpnService.ACTION_APPLY_ROUTING)
        }
        currentSnap = currentSnap.copy(vrfRoutes = mergeRoutes(cachedCloudRoutes, prefs.localRoutes))
        renderSnapshot(currentSnap)
    }

    private fun pushFirewallConfig() {
        if (currentSnap.state == "active" || currentSnap.state == "starting") {
            sendVpnAction(LanRelayVpnService.ACTION_APPLY_ROUTING)
        }
    }

    private fun syncFirewallSwitches() {
        suppressFwSwitches = true
        findViewById<SwitchMaterial>(R.id.swFwEnabled).isChecked = prefs.fwEnabled
        findViewById<SwitchMaterial>(R.id.swFwIcmp).isChecked = prefs.fwAllowIcmp
        suppressFwSwitches = false
    }

    private fun requestNotifThenStartVpn() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            notifPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            return
        }
        prepareAndStartVpn()
    }

    private fun prepareAndStartVpn() {
        val intent = VpnService.prepare(this)
        if (intent != null) {
            vpnPermLauncher.launch(intent)
        } else {
            sendVpnAction(LanRelayVpnService.ACTION_START)
        }
    }

    private fun sendVpnAction(action: String) {
        val intent = Intent(this, LanRelayVpnService::class.java).apply { this.action = action }
        if (action == LanRelayVpnService.ACTION_START) {
            ContextCompat.startForegroundService(this, intent)
        } else {
            startService(intent)
        }
    }

    private fun refreshIdleInfo() {
        Thread {
            try {
                val crypto = prefs.loadOrCreateCrypto()
                val regIp = api.registerDeviceKey(
                    deviceId = prefs.deviceId,
                    pubKeyB64 = crypto.publicKeyB64(),
                    hostname = NetHelper.getDeviceHostname(),
                    localIp = NetHelper.getLocalIpAddress(),
                    isGateway = false,
                )
                val cfg = api.getDeviceConfig(prefs.deviceId)
                val vip = cfg.virtualIp.ifBlank { regIp }
                if (vip.isNotBlank()) prefs.virtualIp = vip
                runOnUiThread {
                    if (currentSnap.state == "stopped" || currentSnap.state == "error") {
                        cachedCloudRoutes = cfg.vrfRoutes
                        val merged = mergeRoutes(cfg.vrfRoutes, prefs.localRoutes)
                        val bypass = cfg.bypassDomains.ifEmpty { VrfRouter.DEFAULT_BYPASS_DOMAINS }
                        currentSnap = currentSnap.copy(
                            virtualIp = vip,
                            deviceId = prefs.deviceId,
                            groups = cfg.groups,
                            peers = cfg.peers,
                            vrfRoutes = merged,
                            bypassDomains = bypass,
                            exitNodeMode = prefs.exitNodeMode,
                        )
                        renderSnapshot(currentSnap)
                    }
                }
            } catch (_: Exception) {
            }
        }.start()
    }

    private fun confirmLeaveGroup(group: RelayGroup) {
        AlertDialog.Builder(this)
            .setTitle(I18n.t("leave_confirm_title"))
            .setMessage(I18n.t("leave_confirm_msg", group.name))
            .setNegativeButton(I18n.t("cancel"), null)
            .setPositiveButton(I18n.t("btn_leave")) { _, _ ->
                Thread {
                    try {
                        api.leaveGroup(prefs.deviceId, group.id)
                        if (currentSnap.state == "active" || currentSnap.state == "starting") {
                            sendVpnAction(LanRelayVpnService.ACTION_REFRESH)
                        } else {
                            refreshIdleInfo()
                        }
                    } catch (e: Exception) {
                        runOnUiThread {
                            Toast.makeText(this, e.message ?: "Error", Toast.LENGTH_LONG).show()
                        }
                    }
                }.start()
            }
            .show()
    }

    private fun applyTranslations() {
        findViewById<MaterialButton>(R.id.btnLang).text = if (prefs.language == "uk") "EN" else "UA"
        val menu = findViewById<BottomNavigationView>(R.id.bottomNav).menu
        menu.findItem(R.id.nav_network).title = I18n.t("tab_network")
        menu.findItem(R.id.nav_peers).title = I18n.t("tab_peers")
        menu.findItem(R.id.nav_routes).title = I18n.t("tab_routes")
        menu.findItem(R.id.nav_firewall).title = I18n.t("tab_firewall")

        val kindSpinner = findViewById<Spinner>(R.id.spinnerRouteKind)
        val prevKindPos = kindSpinner.selectedItemPosition.takeIf { it >= 0 } ?: 0
        kindSpinner.adapter = ArrayAdapter(
            this,
            android.R.layout.simple_spinner_dropdown_item,
            listOf(I18n.t("route_kind_subnet"), I18n.t("route_kind_domain")),
        )
        kindSpinner.setSelection(prevKindPos.coerceIn(0, 1), false)
        routeGwSpinnerValues = emptyList()
        exitSpinnerValues = emptyList()

        findViewById<TextView>(R.id.lblVpnIp).text = I18n.t("lbl_vpn_ip")
        findViewById<MaterialButton>(R.id.btnCopyIp).text = I18n.t("btn_copy")
        findViewById<TextView>(R.id.lblDeviceId).text = I18n.t("lbl_device_id")
        findViewById<MaterialButton>(R.id.btnCopyId).text = I18n.t("btn_copy")
        findViewById<TextView>(R.id.lblTx).text = I18n.t("lbl_tx")
        findViewById<TextView>(R.id.lblRx).text = I18n.t("lbl_rx")
        findViewById<TextView>(R.id.lblExitNode).text = I18n.t("lbl_exit_node")
        findViewById<TextView>(R.id.lblJoinCard).text = I18n.t("lbl_join_card")
        findViewById<EditText>(R.id.etJoinCode).hint = I18n.t("join_hint")
        findViewById<MaterialButton>(R.id.btnJoin).text = I18n.t("btn_join")
        findViewById<TextView>(R.id.lblGroups).text = I18n.t("lbl_groups")
        findViewById<MaterialButton>(R.id.btnRefresh).text = I18n.t("btn_refresh")
        findViewById<TextView>(R.id.tvNoGroups).text = I18n.t("no_groups")
        findViewById<TextView>(R.id.tvNoPeers).text = I18n.t("no_peers")
        findViewById<TextView>(R.id.lblAddRoute).text = I18n.t("lbl_add_route")
        findViewById<EditText>(R.id.etRouteTarget).hint = I18n.t("route_target_hint")
        findViewById<MaterialButton>(R.id.btnAddRoute).text = I18n.t("btn_add_route")
        findViewById<TextView>(R.id.lblVrfRoutes).text = I18n.t("lbl_vrf_routes")

        findViewById<TextView>(R.id.lblFwTitle).text = I18n.t("fw_title")
        findViewById<SwitchMaterial>(R.id.swFwEnabled).text = I18n.t("fw_enabled")
        findViewById<TextView>(R.id.lblFwPresets).text = I18n.t("fw_presets")
        findViewById<MaterialButton>(R.id.btnPresetOpen).text = I18n.t("fw_open")
        findViewById<MaterialButton>(R.id.btnPresetStrict).text = I18n.t("fw_strict")
        findViewById<MaterialButton>(R.id.btnPresetStealth).text = I18n.t("fw_stealth")
        findViewById<SwitchMaterial>(R.id.swFwIcmp).text = I18n.t("fw_icmp")
        findViewById<TextView>(R.id.lblFwInAllow).text = I18n.t("fw_allowed_in")
        findViewById<TextView>(R.id.lblFwInBlock).text = I18n.t("fw_blocked_in")
        findViewById<TextView>(R.id.lblFwOutAllow).text = I18n.t("fw_allowed_out")
        findViewById<TextView>(R.id.lblFwOutBlock).text = I18n.t("fw_blocked_out")
        findViewById<TextView>(R.id.lblFwRecent).text = I18n.t("fw_recent")
        syncFirewallSwitches()
    }

    private fun renderSnapshot(snap: TunnelSnapshot) {
        val statusBadge = findViewById<TextView>(R.id.tvStatusBadge)
        val btnConnect = findViewById<MaterialButton>(R.id.btnConnect)
        val tvError = findViewById<TextView>(R.id.tvError)

        when (snap.state) {
            "active" -> {
                statusBadge.text = I18n.t("status_active")
                statusBadge.setBackgroundResource(R.drawable.bg_badge_online)
                statusBadge.setTextColor(ContextCompat.getColor(this, R.color.success))
                btnConnect.text = I18n.t("btn_disconnect")
                btnConnect.backgroundTintList = ContextCompat.getColorStateList(this, R.color.danger)
            }
            "starting" -> {
                statusBadge.text = I18n.t("status_starting")
                statusBadge.setBackgroundResource(R.drawable.bg_badge_warn)
                statusBadge.setTextColor(ContextCompat.getColor(this, R.color.warn))
                btnConnect.text = I18n.t("btn_disconnect")
                btnConnect.backgroundTintList = ContextCompat.getColorStateList(this, R.color.warn)
            }
            "error" -> {
                statusBadge.text = I18n.t("status_error")
                statusBadge.setBackgroundResource(R.drawable.bg_badge_danger)
                statusBadge.setTextColor(ContextCompat.getColor(this, R.color.danger))
                btnConnect.text = I18n.t("btn_connect")
                btnConnect.backgroundTintList = ContextCompat.getColorStateList(this, R.color.teal_primary)
            }
            else -> {
                statusBadge.text = I18n.t("status_stopped")
                statusBadge.setBackgroundResource(R.drawable.bg_badge_neutral)
                statusBadge.setTextColor(ContextCompat.getColor(this, R.color.text_secondary))
                btnConnect.text = I18n.t("btn_connect")
                btnConnect.backgroundTintList = ContextCompat.getColorStateList(this, R.color.teal_primary)
            }
        }

        if (snap.lastError.isNotBlank()) {
            tvError.text = snap.lastError
            tvError.visibility = View.VISIBLE
        } else {
            tvError.visibility = View.GONE
        }

        val vip = snap.virtualIp.ifBlank { prefs.virtualIp }
        findViewById<TextView>(R.id.tvVpnIp).text = vip.ifBlank { I18n.t("lbl_ip_pending") }
        findViewById<TextView>(R.id.tvDeviceId).text = NetHelper.formatDeviceId(prefs.deviceId)
        findViewById<TextView>(R.id.tvTxBytes).text = NetHelper.formatBytes(snap.txBytes)
        findViewById<TextView>(R.id.tvRxBytes).text = NetHelper.formatBytes(snap.rxBytes)

        // Exit node spinner
        val labels = ArrayList<String>()
        val values = ArrayList<String>()
        labels.add(I18n.t("exit_off"))
        values.add("off")
        labels.add(I18n.t("exit_auto"))
        values.add("auto")
        for (p in snap.peers) {
            if (p.virtualIp.isNotEmpty() && p.deviceId != prefs.deviceId) {
                val tag = if (p.isGateway) "GW" else if (p.online) I18n.t("online") else I18n.t("offline")
                labels.add(I18n.t("exit_manual_fmt", p.hostname, "${p.virtualIp} · $tag"))
                values.add(p.virtualIp)
            }
        }
        val curMode = prefs.exitNodeMode
        if (values != exitSpinnerValues) {
            suppressExitSpinner = true
            exitSpinnerValues = values
            val spinner = findViewById<Spinner>(R.id.spinnerExitNode)
            spinner.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item, labels)
            val idx = values.indexOf(curMode).takeIf { it >= 0 } ?: 1
            spinner.setSelection(idx, false)
            suppressExitSpinner = false
        }
        findViewById<TextView>(R.id.tvExitStatus).text = if (snap.activeExitHop.isNotEmpty()) {
            I18n.t("exit_active_fmt", snap.activeExitHop)
        } else {
            I18n.t("exit_none")
        }

        // Groups
        groupAdapter.submit(snap.groups)
        findViewById<TextView>(R.id.tvNoGroups).visibility = if (snap.groups.isEmpty()) View.VISIBLE else View.GONE

        // Peers
        peerAdapter.submit(snap.peers)
        findViewById<TextView>(R.id.tvNoPeers).visibility = if (snap.peers.isEmpty()) View.VISIBLE else View.GONE

        // Route gateway spinner
        val gwLabels = ArrayList<String>()
        val gwValues = ArrayList<String>()
        for (p in snap.peers) {
            if (p.virtualIp.isNotEmpty() && p.deviceId != prefs.deviceId) {
                val tag = if (p.isGateway) "GW" else if (p.online) I18n.t("online") else I18n.t("offline")
                gwLabels.add("${p.hostname} (${p.virtualIp} · $tag)")
                gwValues.add(p.virtualIp)
            }
        }
        if (gwValues.isEmpty()) {
            gwLabels.add(I18n.t("route_gw_empty"))
            gwValues.add("")
        }
        if (gwValues != routeGwSpinnerValues) {
            val gwSpinner = findViewById<Spinner>(R.id.spinnerRouteGateway)
            val prevIp = routeGwSpinnerValues.getOrNull(gwSpinner.selectedItemPosition).orEmpty()
            routeGwSpinnerValues = gwValues
            gwSpinner.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item, gwLabels)
            val selIdx = if (prevIp.isNotEmpty()) gwValues.indexOf(prevIp).takeIf { it >= 0 } ?: 0 else 0
            gwSpinner.setSelection(selIdx, false)
        }

        cachedCloudRoutes = snap.vrfRoutes.filter { !it.local }

        // VRF + Local routes box
        val vrfBox = findViewById<LinearLayout>(R.id.vrfRoutesBox)
        vrfBox.removeAllViews()
        val displayRoutes = snap.vrfRoutes
        if (displayRoutes.isEmpty()) {
            vrfBox.addView(TextView(this).apply {
                text = I18n.t("no_vrf")
                textSize = 12f
                setTextColor(ContextCompat.getColor(this@MainActivity, R.color.text_muted))
            })
        } else {
            val dp = resources.displayMetrics.density
            for (rt in displayRoutes) {
                val row = LinearLayout(this).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                    setBackgroundColor(ContextCompat.getColor(this@MainActivity, R.color.bg_alt))
                    setPadding((10 * dp).toInt(), (8 * dp).toInt(), (8 * dp).toInt(), (8 * dp).toInt())
                    layoutParams = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT,
                    ).apply {
                        bottomMargin = (6 * dp).toInt()
                    }
                }
                val dst = rt.primaryIp.ifBlank { rt.primaryDeviceId }
                val textTv = TextView(this).apply {
                    text = "${rt.kind.uppercase()}: ${rt.target} → $dst"
                    textSize = 12f
                    typeface = Typeface.MONOSPACE
                    setTextColor(ContextCompat.getColor(this@MainActivity, R.color.text_primary))
                    layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f)
                }
                row.addView(textTv)

                val tagTv = TextView(this).apply {
                    text = if (rt.local) I18n.t("route_tag_local") else "${I18n.t("route_tag_cloud")} · D:${rt.groupDistance}"
                    textSize = 10f
                    setPadding((6 * dp).toInt(), (2 * dp).toInt(), (6 * dp).toInt(), (2 * dp).toInt())
                    setBackgroundResource(if (rt.local) R.drawable.bg_gw_badge else R.drawable.bg_badge_neutral)
                    setTextColor(
                        ContextCompat.getColor(
                            this@MainActivity,
                            if (rt.local) R.color.teal_dark else R.color.text_secondary,
                        )
                    )
                    layoutParams = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.WRAP_CONTENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT,
                    ).apply {
                        marginStart = (6 * dp).toInt()
                    }
                }
                row.addView(tagTv)

                if (rt.local) {
                    val delBtn = MaterialButton(this).apply {
                        text = "✕"
                        textSize = 12f
                        minWidth = 0
                        minimumWidth = 0
                        insetTop = 0
                        insetBottom = 0
                        setPadding((8 * dp).toInt(), 0, (8 * dp).toInt(), 0)
                        setTextColor(ContextCompat.getColor(this@MainActivity, R.color.danger))
                        backgroundTintList = ContextCompat.getColorStateList(this@MainActivity, R.color.bg_card)
                        layoutParams = LinearLayout.LayoutParams(
                            LinearLayout.LayoutParams.WRAP_CONTENT,
                            (30 * dp).toInt(),
                        ).apply {
                            marginStart = (6 * dp).toInt()
                        }
                        setOnClickListener { deleteLocalRoute(rt.kind, rt.target) }
                    }
                    row.addView(delBtn)
                }
                vrfBox.addView(row)
            }
        }
        val bypass = snap.bypassDomains.ifEmpty { VrfRouter.DEFAULT_BYPASS_DOMAINS }.joinToString(", ")
        findViewById<TextView>(R.id.tvBypassDomains).text = I18n.t("route_bypass_fmt", bypass)

        // Firewall stats
        val fw = snap.fwStats
        findViewById<TextView>(R.id.tvFwInAllow).text = fw.allowedIn.toString()
        findViewById<TextView>(R.id.tvFwInBlock).text = fw.blockedIn.toString()
        findViewById<TextView>(R.id.tvFwOutAllow).text = fw.allowedOut.toString()
        findViewById<TextView>(R.id.tvFwOutBlock).text = fw.blockedOut.toString()

        val recentBox = findViewById<LinearLayout>(R.id.fwRecentBox)
        recentBox.removeAllViews()
        if (fw.recentBlocked.isEmpty()) {
            recentBox.addView(TextView(this).apply {
                text = I18n.t("fw_no_blocks")
                textSize = 12f
                setTextColor(ContextCompat.getColor(this@MainActivity, R.color.text_muted))
            })
        } else {
            for (entry in fw.recentBlocked.take(15)) {
                recentBox.addView(TextView(this).apply {
                    text = "[${entry.ts}] ${entry.dir.uppercase()} ${entry.peer}:${entry.port} (${entry.proto}) · ${entry.reason}"
                    textSize = 11f
                    typeface = android.graphics.Typeface.MONOSPACE
                    setPadding(0, 3, 0, 3)
                    setTextColor(ContextCompat.getColor(this@MainActivity, R.color.danger))
                })
            }
        }
    }

    private fun copyText(value: String) {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText("LanRelay", value))
        Toast.makeText(this, "${I18n.t("copied")}: $value", Toast.LENGTH_SHORT).show()
    }

    private class PeerAdapter(
        private val onCopyIp: (String) -> Unit,
    ) : RecyclerView.Adapter<PeerAdapter.VH>() {
        private var items: List<RelayPeer> = emptyList()

        fun submit(list: List<RelayPeer>) {
            items = list
            notifyDataSetChanged()
        }

        class VH(v: View) : RecyclerView.ViewHolder(v) {
            val dot: View = v.findViewById(R.id.vOnlineDot)
            val name: TextView = v.findViewById(R.id.tvPeerName)
            val meta: TextView = v.findViewById(R.id.tvPeerMeta)
            val ip: TextView = v.findViewById(R.id.tvPeerIp)
            val gw: TextView = v.findViewById(R.id.tvGwBadge)
        }

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH {
            val v = LayoutInflater.from(parent.context).inflate(R.layout.item_peer, parent, false)
            return VH(v)
        }

        override fun getItemCount(): Int = items.size

        override fun onBindViewHolder(holder: VH, position: Int) {
            val p = items[position]
            holder.name.text = p.hostname
            val stateTxt = if (p.online) I18n.t("online") else I18n.t("offline")
            holder.meta.text = "ID ${NetHelper.formatDeviceId(p.deviceId)} · $stateTxt"
            holder.ip.text = p.virtualIp.ifBlank { "—" }
            holder.gw.visibility = if (p.isGateway) View.VISIBLE else View.GONE
            holder.dot.setBackgroundResource(if (p.online) R.drawable.dot_online else R.drawable.dot_offline)
            holder.itemView.setOnClickListener {
                if (p.virtualIp.isNotBlank()) onCopyIp(p.virtualIp)
            }
        }
    }

    private class GroupAdapter(
        private val onLeave: (RelayGroup) -> Unit,
    ) : RecyclerView.Adapter<GroupAdapter.VH>() {
        private var items: List<RelayGroup> = emptyList()

        fun submit(list: List<RelayGroup>) {
            items = list
            notifyDataSetChanged()
        }

        class VH(v: View) : RecyclerView.ViewHolder(v) {
            val name: TextView = v.findViewById(R.id.tvGroupName)
            val mode: TextView = v.findViewById(R.id.tvGroupMode)
            val btnLeave: MaterialButton = v.findViewById(R.id.btnLeaveGroup)
        }

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH {
            val v = LayoutInflater.from(parent.context).inflate(R.layout.item_group, parent, false)
            return VH(v)
        }

        override fun getItemCount(): Int = items.size

        override fun onBindViewHolder(holder: VH, position: Int) {
            val g = items[position]
            holder.name.text = g.name
            holder.mode.text = "${g.mode.uppercase()} · D:${g.distance}"
            holder.btnLeave.text = I18n.t("btn_leave")
            holder.btnLeave.setOnClickListener { onLeave(g) }
        }
    }
}
