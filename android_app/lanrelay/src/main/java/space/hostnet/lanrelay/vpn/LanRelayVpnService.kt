package space.hostnet.lanrelay.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import org.json.JSONObject
import space.hostnet.lanrelay.R
import space.hostnet.lanrelay.core.DnsPacketHelper
import space.hostnet.lanrelay.core.FirewallStats
import space.hostnet.lanrelay.core.I18n
import space.hostnet.lanrelay.core.LanRelayApiClient
import space.hostnet.lanrelay.core.LanRelayFirewall
import space.hostnet.lanrelay.core.NetHelper
import space.hostnet.lanrelay.core.PeerCrypto
import space.hostnet.lanrelay.core.RelayConfig
import space.hostnet.lanrelay.core.RelayGroup
import space.hostnet.lanrelay.core.RelayPeer
import space.hostnet.lanrelay.core.RelayPrefs
import space.hostnet.lanrelay.core.VrfRouteRule
import space.hostnet.lanrelay.core.VrfRouter
import space.hostnet.lanrelay.ui.MainActivity
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.SocketTimeoutException
import java.util.concurrent.CopyOnWriteArraySet
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

data class TunnelSnapshot(
    val state: String = "stopped", // "stopped" | "starting" | "active" | "error"
    val lastError: String = "",
    val virtualIp: String = "",
    val deviceId: String = "",
    val activeExitHop: String = "",
    val exitNodeMode: String = "auto",
    val groups: List<RelayGroup> = emptyList(),
    val peers: List<RelayPeer> = emptyList(),
    val vrfRoutes: List<VrfRouteRule> = emptyList(),
    val bypassDomains: List<String> = VrfRouter.DEFAULT_BYPASS_DOMAINS,
    val txBytes: Long = 0L,
    val rxBytes: Long = 0L,
    val fwStats: FirewallStats = FirewallStats(true, "allow", true, 0, 0, 0, 0, emptyList()),
)

class LanRelayVpnService : VpnService() {

    private lateinit var prefs: RelayPrefs
    private lateinit var crypto: PeerCrypto
    private lateinit var api: LanRelayApiClient
    private lateinit var router: VrfRouter
    private lateinit var firewall: LanRelayFirewall

    private val running = AtomicBoolean(false)
    private val tunLoopStop = AtomicBoolean(true)
    private val txBytes = AtomicLong(0L)
    private val rxBytes = AtomicLong(0L)

    private val tunWriteLock = Any()

    @Volatile
    private var tunPfd: ParcelFileDescriptor? = null

    @Volatile
    private var tunOutput: FileOutputStream? = null

    @Volatile
    private var udpSocket: DatagramSocket? = null

    @Volatile
    private var udpServerAddr: InetSocketAddress? = null

    @Volatile
    private var appliedRouteSig: String = ""

    @Volatile
    private var peerPubByIp: Map<String, String> = emptyMap()

    @Volatile
    private var currentGroups: List<RelayGroup> = emptyList()

    @Volatile
    private var currentPeers: List<RelayPeer> = emptyList()

    @Volatile
    private var currentCloudRoutes: List<VrfRouteRule> = emptyList()

    @Volatile
    private var currentBypassDomains: List<String> = VrfRouter.DEFAULT_BYPASS_DOMAINS

    @Volatile
    private var currentRoutes: List<VrfRouteRule> = emptyList()

    @Volatile
    private var currentVirtualIp: String = ""

    @Volatile
    private var currentState: String = "stopped"

    @Volatile
    private var lastError: String = ""

    private val dnsExecutor = Executors.newFixedThreadPool(4) { r ->
        Thread(r, "LanRelayDns").apply { isDaemon = true }
    }
    private var pollThread: Thread? = null
    private var txThread: Thread? = null
    private var rxThread: Thread? = null

    override fun onCreate() {
        super.onCreate()
        prefs = RelayPrefs(this)
        I18n.lang = prefs.language
        crypto = prefs.loadOrCreateCrypto()
        api = LanRelayApiClient()
        router = VrfRouter(prefs.deviceId)
        router.setExitNodeMode(prefs.exitNodeMode)
        val local = prefs.localRoutes
        currentRoutes = local
        router.update(local, currentPeers, currentBypassDomains)
        firewall = LanRelayFirewall(
            enabled = prefs.fwEnabled,
            defaultIn = prefs.fwDefaultIn,
            allowIcmp = prefs.fwAllowIcmp,
        )
        currentVirtualIp = prefs.virtualIp
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        I18n.lang = prefs.language
        when (intent?.action) {
            ACTION_STOP -> {
                stopTunnel()
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_REFRESH -> {
                Thread {
                    refreshFromServer(rebuildIfChanged = running.get())
                }.start()
                return START_STICKY
            }
            ACTION_APPLY_ROUTING -> {
                router.setExitNodeMode(prefs.exitNodeMode)
                val merged = mergeRoutes(currentCloudRoutes, prefs.localRoutes)
                currentRoutes = merged
                router.update(merged, currentPeers, currentBypassDomains)
                firewall.configure(prefs.fwEnabled, prefs.fwDefaultIn, prefs.fwAllowIcmp)
                if (running.get()) {
                    Thread {
                        rebuildTunIfNeeded(force = false)
                        resolveStaticDomainRoutesAsync()
                        emitSnapshot()
                        updateForegroundNotification()
                    }.start()
                } else {
                    emitSnapshot()
                }
                return START_STICKY
            }
            else -> {
                startTunnel()
                return START_STICKY
            }
        }
    }

    override fun onRevoke() {
        stopTunnel()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopTunnel()
        try {
            dnsExecutor.shutdownNow()
        } catch (_: Exception) {
        }
        super.onDestroy()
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

    private fun resolveStaticDomainRoutesAsync() {
        val targets = router.staticDomainTargets()
        if (targets.isEmpty() || !running.get()) return
        try {
            dnsExecutor.submit {
                var anyChanged = false
                for ((domain, nh) in targets) {
                    if (!running.get()) return@submit
                    try {
                        val addrs = InetAddress.getAllByName(domain)
                        val ipv4s = addrs.mapNotNull { (it as? Inet4Address)?.hostAddress }
                        if (ipv4s.isNotEmpty() && router.registerDomainIps(ipv4s, nh)) {
                            anyChanged = true
                        }
                    } catch (_: Exception) {
                    }
                }
                if (anyChanged && running.get()) {
                    rebuildTunIfNeeded(force = false)
                    emitSnapshot()
                }
            }
        } catch (_: Exception) {
        }
    }

    private fun startTunnel() {
        if (!running.compareAndSet(false, true)) {
            emitSnapshot()
            return
        }
        currentState = "starting"
        lastError = ""
        txBytes.set(0L)
        rxBytes.set(0L)
        startForegroundCompat(buildNotification())
        emitSnapshot()

        pollThread = Thread({
            var lastStunMs = 0L
            while (running.get()) {
                try {
                    val ok = refreshFromServer(rebuildIfChanged = true)
                    if (!ok && currentVirtualIp.isBlank()) {
                        currentState = "error"
                        if (lastError.isBlank()) lastError = I18n.t("err_no_ip")
                        emitSnapshot()
                    } else if (currentVirtualIp.isNotBlank() && tunPfd == null) {
                        openTunAndLoops()
                    }

                    val now = System.currentTimeMillis()
                    if (now - lastStunMs >= 25_000L) {
                        sendUdpRegister()
                        lastStunMs = now
                    }
                    emitSnapshot()
                } catch (e: Exception) {
                    lastError = e.message ?: e.javaClass.simpleName
                    emitSnapshot()
                }
                try {
                    Thread.sleep(10_000L)
                } catch (_: InterruptedException) {
                    break
                }
            }
        }, "LanRelayPoll").apply {
            isDaemon = true
            start()
        }
    }

    private fun stopTunnel() {
        running.set(false)
        closeTunAndLoops()
        try {
            pollThread?.interrupt()
        } catch (_: Exception) {
        }
        pollThread = null
        try {
            udpSocket?.close()
        } catch (_: Exception) {
        }
        udpSocket = null
        udpServerAddr = null
        appliedRouteSig = ""
        currentState = "stopped"
        emitSnapshot()
        try {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } catch (_: Exception) {
        }
    }

    private fun refreshFromServer(rebuildIfChanged: Boolean): Boolean {
        return try {
            val regIp = api.registerDeviceKey(
                deviceId = prefs.deviceId,
                pubKeyB64 = crypto.publicKeyB64(),
                hostname = NetHelper.getDeviceHostname(),
                localIp = NetHelper.getLocalIpAddress(),
                isGateway = false,
            )
            val cfg = api.getDeviceConfig(prefs.deviceId)
            val vip = cfg.virtualIp.ifBlank { regIp }.ifBlank { currentVirtualIp }
            if (vip.isNotBlank()) {
                currentVirtualIp = vip
                prefs.virtualIp = vip
            }
            currentCloudRoutes = cfg.vrfRoutes
            currentBypassDomains = cfg.bypassDomains.ifEmpty { VrfRouter.DEFAULT_BYPASS_DOMAINS }
            val mergedRoutes = mergeRoutes(currentCloudRoutes, prefs.localRoutes)
            router.setExitNodeMode(prefs.exitNodeMode)
            router.update(mergedRoutes, cfg.peers, currentBypassDomains)

            val pubMap = HashMap<String, String>()
            for (p in cfg.peers) {
                if (p.virtualIp.isNotEmpty() && p.pubKey.isNotEmpty()) {
                    pubMap[p.virtualIp] = p.pubKey
                }
            }
            currentGroups = cfg.groups
            currentPeers = cfg.peers
            currentRoutes = mergedRoutes
            peerPubByIp = pubMap
            lastError = ""
            if (rebuildIfChanged && running.get() && currentVirtualIp.isNotBlank()) {
                if (tunPfd != null) {
                    rebuildTunIfNeeded(force = false)
                }
                resolveStaticDomainRoutesAsync()
                updateForegroundNotification()
            }
            emitSnapshot()
            true
        } catch (e: Exception) {
            lastError = e.message ?: "Network error"
            emitSnapshot()
            false
        }
    }

    private fun computeRouteSignature(): String {
        val subs = router.subnetCidrs().joinToString(",") { "${it.first}/${it.second}" }
        val domHosts = router.domainHostRoutes().joinToString(",") { "${it.first}/${it.second}" }
        val exitHop = router.activeExitNextHop()
        val hasExit = exitHop.isNotEmpty()
        val hasDomainDns = !hasExit && router.hasDomainRoutes()
        return "$currentVirtualIp|exit=$hasExit|domDns=$hasDomainDns|subs=$subs|doms=$domHosts"
    }

    private fun ensureUdpSocket(): DatagramSocket? {
        val existing = udpSocket
        if (existing != null && !existing.isClosed && udpServerAddr != null) {
            return existing
        }
        return try {
            val addr = InetAddress.getByName(RelayConfig.UDP_HOST)
            udpServerAddr = InetSocketAddress(addr, RelayConfig.UDP_PORT)
            val sock = DatagramSocket()
            // CRITICAL: prevent VPN routing loop for tunnel UDP socket
            protect(sock)
            sock.soTimeout = 1000
            sock.receiveBufferSize = 2 * 1024 * 1024
            sock.sendBufferSize = 2 * 1024 * 1024
            udpSocket = sock
            sock
        } catch (e: Exception) {
            lastError = e.message ?: "UDP socket error"
            null
        }
    }

    private fun sendUdpRegister() {
        val dev = prefs.deviceId.filter { it.isDigit() }
        if (dev.length != 9) return
        val sock = ensureUdpSocket() ?: return
        val dst = udpServerAddr ?: return
        try {
            val pkt = ByteArray(14)
            System.arraycopy(UDP_MAGIC, 0, pkt, 0, 4)
            pkt[4] = UDP_TYPE_REGISTER
            System.arraycopy(dev.toByteArray(Charsets.US_ASCII), 0, pkt, 5, 9)
            sock.send(DatagramPacket(pkt, pkt.size, dst))
        } catch (_: Exception) {
        }
    }

    @Synchronized
    private fun rebuildTunIfNeeded(force: Boolean) {
        val sig = computeRouteSignature()
        if (!force && sig == appliedRouteSig && tunPfd != null) return
        openTunAndLoops()
    }

    @Synchronized
    private fun openTunAndLoops() {
        if (!running.get() || currentVirtualIp.isBlank()) return
        closeTunAndLoops()

        val exitHop = router.activeExitNextHop()
        val builder = Builder()
            .setSession("LanRelay")
            .setMtu(1380)
            .addAddress(currentVirtualIp, 10)
            .addRoute("100.64.0.0", 10)

        // CRITICAL: exclude our own app from VPN so HTTPS control API never loops into tunnel
        try {
            builder.addDisallowedApplication(packageName)
        } catch (_: Exception) {
        }

        for ((netAddr, prefix) in router.subnetCidrs()) {
            try {
                builder.addRoute(netAddr, prefix)
            } catch (_: Exception) {
            }
        }
        for ((ip, prefix) in router.domainHostRoutes()) {
            try {
                builder.addRoute(ip, prefix)
            } catch (_: Exception) {
            }
        }
        if (exitHop.isNotEmpty()) {
            try {
                builder.addRoute("0.0.0.0", 0)
                builder.addDnsServer("1.1.1.1")
                builder.addDnsServer("8.8.8.8")
            } catch (_: Exception) {
            }
        } else if (router.hasDomainRoutes()) {
            try {
                builder.addDnsServer(VIRTUAL_DNS_IP)
            } catch (_: Exception) {
            }
        }

        val pfd = try {
            builder.establish()
        } catch (e: Exception) {
            lastError = e.message ?: I18n.t("err_tun")
            currentState = "error"
            emitSnapshot()
            return
        }
        if (pfd == null) {
            lastError = I18n.t("err_tun")
            currentState = "error"
            emitSnapshot()
            return
        }

        ensureUdpSocket()
        sendUdpRegister()

        tunPfd = pfd
        synchronized(tunWriteLock) {
            tunOutput = FileOutputStream(pfd.fileDescriptor)
        }
        appliedRouteSig = computeRouteSignature()
        tunLoopStop.set(false)
        currentState = "active"
        lastError = ""
        updateForegroundNotification()
        emitSnapshot()

        val fd = pfd.fileDescriptor
        txThread = Thread({ runTxLoop(fd) }, "LanRelayTx").apply {
            isDaemon = true
            start()
        }
        rxThread = Thread({ runRxLoop(fd) }, "LanRelayRx").apply {
            isDaemon = true
            start()
        }
        resolveStaticDomainRoutesAsync()
    }

    private fun writeTunPacket(pkt: ByteArray) {
        synchronized(tunWriteLock) {
            try {
                tunOutput?.write(pkt)
            } catch (_: Exception) {
            }
        }
    }

    @Synchronized
    private fun closeTunAndLoops() {
        tunLoopStop.set(true)
        synchronized(tunWriteLock) {
            try {
                tunOutput?.close()
            } catch (_: Exception) {
            }
            tunOutput = null
        }
        try {
            tunPfd?.close()
        } catch (_: Exception) {
        }
        tunPfd = null
        try {
            txThread?.interrupt()
            rxThread?.interrupt()
        } catch (_: Exception) {
        }
        txThread = null
        rxThread = null
    }

    private fun handleVirtualDnsQuery(srcIpBytes: ByteArray, srcPort: Int, dnsPayload: ByteArray) {
        val upstreams = arrayOf("1.1.1.1", "8.8.8.8")
        var replyBytes: ByteArray? = null
        for (upIp in upstreams) {
            var sock: DatagramSocket? = null
            try {
                sock = DatagramSocket()
                protect(sock)
                sock.soTimeout = 2500
                val dst = InetSocketAddress(InetAddress.getByName(upIp), 53)
                sock.send(DatagramPacket(dnsPayload, dnsPayload.size, dst))
                val respBuf = ByteArray(4096)
                val respPkt = DatagramPacket(respBuf, respBuf.size)
                sock.receive(respPkt)
                replyBytes = respBuf.copyOf(respPkt.length)
                break
            } catch (_: Exception) {
            } finally {
                try {
                    sock?.close()
                } catch (_: Exception) {
                }
            }
        }
        val resp = replyBytes ?: return
        try {
            val (qname, aIps) = DnsPacketHelper.parseDnsAAnswers(resp)
            if (qname.isNotEmpty() && aIps.isNotEmpty()) {
                val dec = router.resolveDomainRoute(qname)
                if (dec.action == "tunnel" && dec.kind == "domain" && dec.nextHop.isNotEmpty()) {
                    val changed = router.registerDomainIps(aIps, dec.nextHop)
                    if (changed && running.get() && router.activeExitNextHop().isEmpty()) {
                        rebuildTunIfNeeded(force = false)
                    }
                }
            }
        } catch (_: Exception) {
        }
        val replyPkt = DnsPacketHelper.buildIpv4UdpPacket(
            srcIp = VIRTUAL_DNS_IP_BYTES,
            dstIp = srcIpBytes,
            srcPort = 53,
            dstPort = srcPort,
            payload = resp,
        )
        writeTunPacket(replyPkt)
    }

    private fun runTxLoop(fd: java.io.FileDescriptor) {
        val input = FileInputStream(fd)
        val buf = ByteArray(32767)
        while (running.get() && !tunLoopStop.get()) {
            val n = try {
                input.read(buf)
            } catch (_: Exception) {
                break
            }
            if (n <= 0) continue
            if (n < 20 || ((buf[0].toInt() and 0xF0) ushr 4) != 4) continue

            val ihl = (buf[0].toInt() and 0x0F) * 4
            val proto = buf[9].toInt() and 0xFF
            val srcIp = "${buf[12].toInt() and 0xFF}.${buf[13].toInt() and 0xFF}.${buf[14].toInt() and 0xFF}.${buf[15].toInt() and 0xFF}"
            val dstIp = "${buf[16].toInt() and 0xFF}.${buf[17].toInt() and 0xFF}.${buf[18].toInt() and 0xFF}.${buf[19].toInt() and 0xFF}"

            // Intercept in-tunnel DNS queries sent to 100.64.0.53:53 for domain-based routing
            if (proto == 17 && dstIp == VIRTUAL_DNS_IP && n >= ihl + 8) {
                val dstPort = ((buf[ihl + 2].toInt() and 0xFF) shl 8) or (buf[ihl + 3].toInt() and 0xFF)
                if (dstPort == 53) {
                    val srcPort = ((buf[ihl].toInt() and 0xFF) shl 8) or (buf[ihl + 1].toInt() and 0xFF)
                    val udpLen = ((buf[ihl + 4].toInt() and 0xFF) shl 8) or (buf[ihl + 5].toInt() and 0xFF)
                    val dnsLen = (udpLen - 8).coerceAtMost(n - ihl - 8)
                    if (dnsLen >= 12) {
                        val srcIpBytes = buf.copyOfRange(12, 16)
                        val dnsPayload = buf.copyOfRange(ihl + 8, ihl + 8 + dnsLen)
                        try {
                            dnsExecutor.submit { handleVirtualDnsQuery(srcIpBytes, srcPort, dnsPayload) }
                        } catch (_: Exception) {
                        }
                    }
                    continue
                }
            }

            if (!firewall.checkPacket(buf, n, "out")) continue

            val nextHop = if (VrfRouter.isInLanRelayCidr(dstIp)) {
                dstIp
            } else {
                val dec = router.resolveIpRoute(dstIp)
                if (dec.action != "tunnel" || dec.nextHop.isEmpty()) continue
                dec.nextHop
            }

            val peerPub = peerPubByIp[nextHop] ?: continue
            val sock = udpSocket ?: continue
            val serverAddr = udpServerAddr ?: continue
            try {
                val pktBytes = buf.copyOf(n)
                val enc = crypto.encryptForPeer(peerPub, pktBytes)
                val out = ByteArray(13 + enc.size)
                System.arraycopy(UDP_MAGIC, 0, out, 0, 4)
                out[4] = UDP_TYPE_RELAY
                out[5] = buf[12]; out[6] = buf[13]; out[7] = buf[14]; out[8] = buf[15]
                val nhLong = VrfRouter.ipv4ToLong(nextHop) ?: continue
                out[9] = ((nhLong shr 24) and 0xFF).toByte()
                out[10] = ((nhLong shr 16) and 0xFF).toByte()
                out[11] = ((nhLong shr 8) and 0xFF).toByte()
                out[12] = (nhLong and 0xFF).toByte()
                System.arraycopy(enc, 0, out, 13, enc.size)
                sock.send(DatagramPacket(out, out.size, serverAddr))
                txBytes.addAndGet(n.toLong())
            } catch (_: Exception) {
                // Keep loop alive on transient socket errors
                val _unused = srcIp
            }
        }
    }

    private fun runRxLoop(fd: java.io.FileDescriptor) {
        val buf = ByteArray(65535)
        while (running.get() && !tunLoopStop.get()) {
            val sock = udpSocket ?: break
            val dgram = DatagramPacket(buf, buf.size)
            try {
                sock.receive(dgram)
            } catch (_: SocketTimeoutException) {
                continue
            } catch (_: Exception) {
                if (!running.get() || tunLoopStop.get()) break
                continue
            }
            val n = dgram.length
            if (n < 14) continue
            if (buf[0] != UDP_MAGIC[0] || buf[1] != UDP_MAGIC[1] || buf[2] != UDP_MAGIC[2] || buf[3] != UDP_MAGIC[3]) {
                continue
            }
            when (buf[4]) {
                UDP_TYPE_REG_RESP -> {
                    try {
                        val json = JSONObject(String(buf, 5, n - 5, Charsets.UTF_8))
                        val vip = json.optString("virtual_ip").trim()
                        if (json.optBoolean("ok", false) && vip.isNotEmpty() && currentVirtualIp.isBlank()) {
                            currentVirtualIp = vip
                            prefs.virtualIp = vip
                        }
                    } catch (_: Exception) {
                    }
                }
                UDP_TYPE_RELAY -> {
                    val srcIp = "${buf[5].toInt() and 0xFF}.${buf[6].toInt() and 0xFF}.${buf[7].toInt() and 0xFF}.${buf[8].toInt() and 0xFF}"
                    val peerPub = peerPubByIp[srcIp] ?: continue
                    try {
                        val blob = buf.copyOfRange(13, n)
                        val plain = crypto.decryptFromPeer(peerPub, blob)
                        if (!firewall.checkPacket(plain, plain.size, "in")) continue
                        // Passively inspect DNS responses arriving over Exit Node for per-domain gateway overrides
                        if (plain.size >= 28 && ((plain[0].toInt() and 0xF0) ushr 4) == 4 && (plain[9].toInt() and 0xFF) == 17) {
                            val ihl = (plain[0].toInt() and 0x0F) * 4
                            if (plain.size >= ihl + 20) {
                                val srcPort = ((plain[ihl].toInt() and 0xFF) shl 8) or (plain[ihl + 1].toInt() and 0xFF)
                                if (srcPort == 53) {
                                    val dnsOff = ihl + 8
                                    val (qname, aIps) = DnsPacketHelper.parseDnsAAnswers(plain, dnsOff, plain.size - dnsOff)
                                    if (qname.isNotEmpty() && aIps.isNotEmpty()) {
                                        val dec = router.resolveDomainRoute(qname)
                                        if (dec.action == "tunnel" && dec.kind == "domain" && dec.nextHop.isNotEmpty()) {
                                            router.registerDomainIps(aIps, dec.nextHop)
                                        }
                                    }
                                }
                            }
                        }
                        writeTunPacket(plain)
                        rxBytes.addAndGet(plain.size.toLong())
                    } catch (_: Exception) {
                    }
                }
            }
        }
        val _unusedFd = fd
    }

    private fun emitSnapshot() {
        val snap = TunnelSnapshot(
            state = currentState,
            lastError = lastError,
            virtualIp = currentVirtualIp,
            deviceId = prefs.deviceId,
            activeExitHop = router.activeExitNextHop(),
            exitNodeMode = prefs.exitNodeMode,
            groups = currentGroups,
            peers = currentPeers,
            vrfRoutes = currentRoutes,
            bypassDomains = currentBypassDomains,
            txBytes = txBytes.get(),
            rxBytes = rxBytes.get(),
            fwStats = firewall.stats(),
        )
        latestSnapshot = snap
        for (listener in listeners) {
            try {
                listener(snap)
            } catch (_: Exception) {
            }
        }
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java)
            val ch = NotificationChannel(
                CHANNEL_ID,
                I18n.t("notif_channel"),
                NotificationManager.IMPORTANCE_LOW,
            )
            nm.createNotificationChannel(ch)
        }
    }

    private fun buildNotification(): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, LanRelayVpnService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val ipLabel = currentVirtualIp.ifBlank { "100.64.x.y" }
        val exitHop = router.activeExitNextHop()
        val text = if (exitHop.isNotEmpty()) {
            I18n.t("notif_text_exit", ipLabel, exitHop)
        } else {
            I18n.t("notif_text_lan", ipLabel)
        }
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_lanrelay_logo)
            .setContentTitle(I18n.t("notif_title"))
            .setContentText(text)
            .setContentIntent(openIntent)
            .setOngoing(true)
            .addAction(0, I18n.t("notif_disconnect"), stopIntent)
            .build()
    }

    private fun startForegroundCompat(notif: Notification) {
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, notif)
        }
    }

    private fun updateForegroundNotification() {
        if (!running.get()) return
        try {
            val nm = getSystemService(NotificationManager::class.java)
            nm.notify(NOTIF_ID, buildNotification())
        } catch (_: Exception) {
        }
    }

    companion object {
        const val ACTION_START = "space.hostnet.lanrelay.action.START"
        const val ACTION_STOP = "space.hostnet.lanrelay.action.STOP"
        const val ACTION_REFRESH = "space.hostnet.lanrelay.action.REFRESH"
        const val ACTION_APPLY_ROUTING = "space.hostnet.lanrelay.action.APPLY_ROUTING"

        private const val CHANNEL_ID = "lanrelay_vpn"
        private const val NOTIF_ID = 4201
        private const val VIRTUAL_DNS_IP = "100.64.0.53"
        private val VIRTUAL_DNS_IP_BYTES = byteArrayOf(100, 64, 0, 53)
        private val UDP_MAGIC = "LDR1".toByteArray(Charsets.US_ASCII)
        private const val UDP_TYPE_REGISTER: Byte = 0x01
        private const val UDP_TYPE_REG_RESP: Byte = 0x02
        private const val UDP_TYPE_RELAY: Byte = 0x03

        @Volatile
        var latestSnapshot: TunnelSnapshot = TunnelSnapshot()
            private set

        private val listeners = CopyOnWriteArraySet<(TunnelSnapshot) -> Unit>()

        fun addListener(listener: (TunnelSnapshot) -> Unit) {
            listeners.add(listener)
            listener(latestSnapshot)
        }

        fun removeListener(listener: (TunnelSnapshot) -> Unit) {
            listeners.remove(listener)
        }
    }
}
