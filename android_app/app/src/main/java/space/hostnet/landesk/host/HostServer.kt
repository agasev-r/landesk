package space.hostnet.landesk.host

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.graphics.Bitmap
import android.os.Build
import org.json.JSONArray
import org.json.JSONObject
import space.hostnet.landesk.core.AndroidTileDiffer
import space.hostnet.landesk.core.AppConfig
import space.hostnet.landesk.core.AppPrefs
import space.hostnet.landesk.core.EncryptedChannel
import space.hostnet.landesk.core.FrameTransport
import space.hostnet.landesk.core.MsgType
import space.hostnet.landesk.core.NetUtil
import space.hostnet.landesk.core.RelayHostAgent
import space.hostnet.landesk.core.RelayStatus
import space.hostnet.landesk.core.TcpFrameTransport
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

data class IncomingSessionInfo(
    val sessionId: String,
    val clientName: String,
    val address: String,
    val connectedAt: String,
)

/**
 * Embedded host server inside Android: accepts connections over LAN TCP (:5980)
 * and via `https://desk.hostnet.space/relay.php` (9-digit ID).
 */
class HostServer(
    private val context: Context,
    private val prefs: AppPrefs,
    private val frameProvider: () -> Bitmap?,
    private val screenSizeProvider: () -> Pair<Int, Int>,
) {
    private val sessions = ConcurrentHashMap<String, ClientSession>()
    private val failedAttempts = ConcurrentHashMap<String, MutableList<Long>>()
    private val lockouts = ConcurrentHashMap<String, Long>()
    private val running = AtomicBoolean(false)

    private var serverSocket: ServerSocket? = null
    private var acceptThread: Thread? = null
    private val clipboardManager = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager

    @Volatile
    var dynamicPin: String = NetUtil.generateDynamicPin()
        private set

    var onPinChanged: ((String) -> Unit)? = null
    var onSessionsChanged: ((List<IncomingSessionInfo>) -> Unit)? = null
    var onRelayStatusChanged: ((RelayStatus) -> Unit)? = null

    val relayAgent = RelayHostAgent(
        onIncomingSession = { transport, label -> handleTransport(transport, label) },
        onStatusChanged = { st -> onRelayStatusChanged?.invoke(st) },
        onBlocked = { disconnectRelaySessions() },
    )

    val isRunning: Boolean
        get() = running.get()

    fun regeneratePin(): String {
        val next = NetUtil.generateDynamicPin()
        dynamicPin = next
        onPinChanged?.invoke(next)
        return next
    }

    fun getSessions(): List<IncomingSessionInfo> = sessions.values.map { it.info }

    fun start(port: Int = AppConfig.DEFAULT_PORT) {
        if (running.getAndSet(true)) return

        // Start LAN TCP listener
        try {
            val ss = ServerSocket()
            ss.reuseAddress = true
            ss.bind(InetSocketAddress("0.0.0.0", port))
            ss.soTimeout = 500
            serverSocket = ss
            acceptThread = Thread({ acceptLoop(ss) }, "LanDesk-HostAccept").apply {
                isDaemon = true
                start()
            }
        } catch (_: Exception) {
            // Relay still works even if LAN port is busy
        }

        // Start Relay host agent (9-digit ID)
        val model = "${Build.MANUFACTURER} ${Build.MODEL}".trim().ifEmpty { "Android" }
        relayAgent.start(
            relayUrl = AppConfig.RELAY_URL,
            token = AppConfig.RELAY_TOKEN,
            roomId = prefs.deviceId,
            hostname = model,
            localIp = NetUtil.getLocalIpAddress(),
            appVersion = AppConfig.APP_VERSION,
        )
    }

    fun stop() {
        running.set(false)
        try { serverSocket?.close() } catch (_: Exception) {}
        serverSocket = null
        acceptThread = null
        relayAgent.stop()
        for (sess in sessions.values.toList()) {
            sess.close("Server stopped")
        }
        sessions.clear()
        onSessionsChanged?.invoke(emptyList())
    }

    fun disconnectSession(sessionId: String) {
        sessions[sessionId]?.close("Disconnected by phone owner")
    }

    private fun disconnectRelaySessions() {
        for (s in sessions.values.toList()) {
            if (s.info.address.startsWith("relay:")) {
                s.close("Device blocked")
            }
        }
    }

    private fun acceptLoop(ss: ServerSocket) {
        while (running.get()) {
            try {
                val sock = ss.accept()
                sock.soTimeout = 10_000
                val ip = sock.inetAddress?.hostAddress ?: "lan"
                Thread({
                    handleTransport(TcpFrameTransport(sock), ip)
                }, "LanDesk-HostSess-$ip").apply {
                    isDaemon = true
                    start()
                }
            } catch (_: java.net.SocketTimeoutException) {
            } catch (_: Exception) {
                if (!running.get()) break
            }
        }
    }

    private fun getAcceptedPasswords(): List<String> {
        val list = ArrayList<String>(2)
        val custom = prefs.customPassword
        if (prefs.allowBothPasswords) {
            list.add(dynamicPin)
            if (custom.isNotEmpty() && custom != dynamicPin) list.add(custom)
        } else if (custom.isNotEmpty()) {
            list.add(custom)
        } else {
            list.add(dynamicPin)
        }
        return list
    }

    private fun isLockedOut(addr: String): Boolean {
        val until = lockouts[addr] ?: return false
        if (System.currentTimeMillis() < until) return true
        lockouts.remove(addr)
        return false
    }

    private fun recordFailed(addr: String): Boolean {
        val now = System.currentTimeMillis()
        val list = failedAttempts.getOrPut(addr) { ArrayList() }
        synchronized(list) {
            list.removeAll { now - it > 60_000L }
            list.add(now)
            if (list.size >= 5) {
                list.clear()
                lockouts[addr] = now + 60_000L
                return true
            }
        }
        return false
    }

    private fun handleTransport(transport: FrameTransport, addr: String) {
        val ch = EncryptedChannel(transport, isServer = true)
        try {
            ch.handshake()
            val (mt, req) = ch.recvJson()
            if (mt != MsgType.AUTH_REQ) {
                ch.close()
                return
            }
            if (isLockedOut(addr)) {
                ch.sendJson(MsgType.AUTH_RESP, JSONObject().put("ok", false).put("reason", "Too many failed attempts. Try later."))
                ch.close()
                return
            }

            val provided = req.optString("password", "").toByteArray(Charsets.UTF_8)
            val clientName = req.optString("client_name", addr).take(64)
            val accepted = getAcceptedPasswords()
            val ok = accepted.any { MessageDigest.isEqual(provided, it.toByteArray(Charsets.UTF_8)) }

            if (!ok) {
                val lockedNow = recordFailed(addr)
                val msg = if (lockedNow) "Wrong password. Locked for 60s." else "Wrong password."
                ch.sendJson(MsgType.AUTH_RESP, JSONObject().put("ok", false).put("reason", msg))
                ch.close()
                return
            }
            failedAttempts.remove(addr)

            val (sw, sh) = screenSizeProvider()
            val monitors = JSONArray().put(
                JSONObject().apply {
                    put("index", 0)
                    put("name", "Android Screen (${sw}x${sh})")
                    put("left", 0)
                    put("top", 0)
                    put("width", sw)
                    put("height", sh)
                    put("is_primary", true)
                }
            )
            val model = "${Build.MANUFACTURER} ${Build.MODEL}".trim().ifEmpty { "Android" }
            ch.sendJson(
                MsgType.AUTH_RESP,
                JSONObject().apply {
                    put("ok", true)
                    put("host_name", model)
                    put("monitors", monitors)
                }
            )

            val info = IncomingSessionInfo(
                sessionId = UUID.randomUUID().toString(),
                clientName = clientName,
                address = addr,
                connectedAt = SimpleDateFormat("HH:mm:ss", Locale.US).format(Date()),
            )
            val sess = ClientSession(ch, info)
            sessions[info.sessionId] = sess
            onSessionsChanged?.invoke(getSessions())

            try {
                sess.run()
            } finally {
                sessions.remove(info.sessionId)
                onSessionsChanged?.invoke(getSessions())
                if (prefs.rotateOnDisconnect) {
                    regeneratePin()
                }
            }
        } catch (_: Exception) {
            ch.close()
        }
    }

    private inner class ClientSession(
        private val ch: EncryptedChannel,
        val info: IncomingSessionInfo,
    ) {
        private val stop = AtomicBoolean(false)
        private val inFlight = AtomicInteger(0)
        @Volatile
        private var lastSendMs = 0L
        @Volatile
        private var quality = 58
        @Volatile
        private var fps = 10
        private val differ = AndroidTileDiffer(128)
        private val ackLock = Object()

        fun close(reason: String) {
            if (stop.getAndSet(true)) return
            synchronized(ackLock) { ackLock.notifyAll() }
            Thread {
                try {
                    ch.sendJson(MsgType.DISCONNECT, JSONObject().put("reason", reason))
                } catch (_: Exception) {
                }
                ch.close()
            }.start()
        }

        fun run() {
            val streamThread = Thread({ streamLoop() }, "LanDesk-AndStream").apply {
                isDaemon = true
                start()
            }
            try {
                controlLoop()
            } finally {
                stop.set(true)
                synchronized(ackLock) { ackLock.notifyAll() }
                ch.close()
                try { streamThread.join(1500) } catch (_: Exception) {}
            }
        }

        private fun streamLoop() {
            while (!stop.get() && running.get()) {
                val t0 = System.currentTimeMillis()
                if (inFlight.get() >= 2) {
                    if (t0 - lastSendMs < 1500L) {
                        synchronized(ackLock) {
                            try { ackLock.wait(60L) } catch (_: InterruptedException) {}
                        }
                        continue
                    } else {
                        inFlight.set(0)
                    }
                }
                val bmp = frameProvider()
                if (bmp != null && !bmp.isRecycled) {
                    try {
                        val encoded = differ.encodeDiff(bmp, 0, quality)
                        if (encoded != null) {
                            val (mt, payload) = encoded
                            ch.send(mt, payload)
                            inFlight.incrementAndGet()
                            lastSendMs = System.currentTimeMillis()
                        }
                    } catch (_: Exception) {
                        stop.set(true)
                        break
                    } finally {
                        try { bmp.recycle() } catch (_: Exception) {}
                    }
                }
                val interval = (1000L / fps.coerceIn(2, 20))
                val sleep = interval - (System.currentTimeMillis() - t0)
                if (sleep > 0) {
                    try { Thread.sleep(sleep) } catch (_: InterruptedException) { break }
                }
            }
        }

        private fun controlLoop() {
            while (!stop.get() && running.get()) {
                val (mt, payload) = ch.recv()
                when (mt) {
                    MsgType.FRAME_ACK -> {
                        inFlight.updateAndGet { maxOf(0, it - 1) }
                        synchronized(ackLock) { ackLock.notifyAll() }
                    }
                    MsgType.PING -> ch.send(MsgType.PONG, payload)
                    MsgType.DISCONNECT -> break
                    MsgType.MOUSE_EVENT -> {
                        val acc = RemoteControlAccessibilityService.instance ?: continue
                        val o = JSONObject(String(payload, Charsets.UTF_8))
                        val (sw, sh) = screenSizeProvider()
                        acc.handleMouse(
                            action = o.optString("action", ""),
                            normX = o.optDouble("x", 0.0).toFloat(),
                            normY = o.optDouble("y", 0.0).toFloat(),
                            button = o.optString("button", "left"),
                            delta = o.optInt("delta", 0),
                            screenW = sw,
                            screenH = sh,
                        )
                    }
                    MsgType.KEY_EVENT -> {
                        val acc = RemoteControlAccessibilityService.instance ?: continue
                        val o = JSONObject(String(payload, Charsets.UTF_8))
                        acc.handleKey(
                            action = o.optString("action", ""),
                            vk = o.optInt("vk", 0),
                            text = o.optString("text", ""),
                            combo = o.optString("name", ""),
                        )
                    }
                    MsgType.STREAM_CONFIG -> {
                        val o = JSONObject(String(payload, Charsets.UTF_8))
                        if (o.has("quality")) quality = o.optInt("quality", quality).coerceIn(20, 88)
                        if (o.has("fps")) fps = o.optInt("fps", fps).coerceIn(2, 20)
                    }
                    MsgType.CLIPBOARD_SET -> {
                        val text = String(payload, Charsets.UTF_8)
                        clipboardManager.setPrimaryClip(ClipData.newPlainText("LanDesk", text))
                    }
                    MsgType.CLIPBOARD_GET -> {
                        val clip = clipboardManager.primaryClip
                        val text = if (clip != null && clip.itemCount > 0) {
                            clip.getItemAt(0).coerceToText(context)?.toString().orEmpty()
                        } else ""
                        ch.send(MsgType.CLIPBOARD_SET, text.toByteArray(Charsets.UTF_8))
                    }
                    else -> {}
                }
            }
        }
    }
}
