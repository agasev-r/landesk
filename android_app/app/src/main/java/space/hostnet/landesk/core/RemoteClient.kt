package space.hostnet.landesk.core

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Canvas
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.ByteBuffer
import java.util.ArrayDeque
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

class AuthException(message: String) : Exception(message)

data class MonitorDesc(
    val index: Int,
    val name: String,
    val width: Int,
    val height: Int,
    val isPrimary: Boolean,
)

/**
 * Full-featured remote desktop client (Android -> PC / Android -> Android).
 * Wire-compatible with Python `landesk.client.RemoteClient`.
 */
class RemoteClient(
    val target: String,
    val password: String,
    val clientName: String,
    val relayUrl: String = AppConfig.RELAY_URL,
    val relayToken: String = AppConfig.RELAY_TOKEN,
    val callerId: String = "",
) {
    private val httpClient: OkHttpClient = PhpRelayTransport.createHttpClient()
    private val sendExecutor = Executors.newSingleThreadExecutor { r ->
        Thread(r, "LanDesk-ClientSend").apply { isDaemon = true }
    }

    private val stopFlag = AtomicBoolean(false)
    @Volatile
    private var connected = false
    private var channel: EncryptedChannel? = null
    private var recvThread: Thread? = null
    private var pingThread: Thread? = null

    private val frameLock = Any()
    private var framebuffer: Bitmap? = null
    private var frameVersion = 0L
    private val frameTimes = ArrayDeque<Long>()

    @Volatile
    var hostName: String = ""
        private set

    @Volatile
    var monitors: List<MonitorDesc> = emptyList()
        private set

    @Volatile
    var latencyMs: Long = 0L
        private set

    var onFrameUpdated: ((Bitmap) -> Unit)? = null
    var onClipboardReceived: ((String) -> Unit)? = null
    var onDisconnected: ((String) -> Unit)? = null
    var onLatencyUpdated: ((Long, Float) -> Unit)? = null
    var onWaitingConfirmation: ((hostName: String, timeoutSec: Int) -> Unit)? = null

    @Volatile
    private var pendingChannel: EncryptedChannel? = null

    val isConnected: Boolean
        get() = connected && !stopFlag.get()

    val fps: Float
        get() = synchronized(frameLock) {
            if (frameTimes.size < 2) return 0f
            val spanMs = frameTimes.last - frameTimes.first
            if (spanMs <= 1L) return 0f
            ((frameTimes.size - 1) * 1000f) / spanMs.toFloat()
        }

    fun connect(timeoutSec: Int = 8) {
        val relayRoom = NetUtil.parseRelayRoomId(target)
        val ch: EncryptedChannel
        var rawSocket: Socket? = null

        try {
            if (relayRoom != null) {
                val sid = requestRelaySession(relayRoom, timeoutSec)
                val transport = PhpRelayTransport(
                    httpClient = httpClient,
                    relayUrl = relayUrl,
                    token = relayToken,
                    sessionId = sid,
                    isServer = false,
                    pullWaitSec = 2.0,
                )
                ch = EncryptedChannel(transport, isServer = false)
            } else {
                val (host, port) = NetUtil.parseHostPort(target, AppConfig.DEFAULT_PORT)
                rawSocket = Socket()
                rawSocket.connect(InetSocketAddress(host, port), timeoutSec * 1000)
                rawSocket.soTimeout = timeoutSec * 1000
                ch = EncryptedChannel(TcpFrameTransport(rawSocket), isServer = false)
            }

            pendingChannel = ch
            if (stopFlag.get()) {
                ch.close()
                throw ConnectionClosedException("Connection cancelled")
            }
            ch.handshake()
            val authReq = JSONObject().apply {
                put("password", password)
                put("client_name", clientName)
            }
            ch.sendJson(MsgType.AUTH_REQ, authReq)
            var resp: JSONObject
            while (true) {
                val (respType, rObj) = ch.recvJson()
                if (respType != MsgType.AUTH_RESP) {
                    ch.close()
                    throw AuthException("Unexpected server auth response")
                }
                if (rObj.optBoolean("pending", false)) {
                    val waitSec = rObj.optInt("timeout", 45).coerceIn(10, 120)
                    rawSocket?.soTimeout = (waitSec + 10) * 1000
                    onWaitingConfirmation?.invoke(rObj.optString("host_name", ""), waitSec)
                    continue
                }
                resp = rObj
                break
            }
            if (!resp.optBoolean("ok", false)) {
                val reason = resp.optString("reason", "Connection rejected")
                ch.close()
                throw AuthException(reason)
            }

            pendingChannel = null
            rawSocket?.soTimeout = 0
            hostName = resp.optString("host_name", target)
            monitors = parseMonitors(resp.optJSONArray("monitors"))
            channel = ch
            stopFlag.set(false)
            connected = true

            recvThread = Thread({ recvLoop(ch) }, "LanDesk-ClientRecv").apply {
                isDaemon = true
                start()
            }
            pingThread = Thread({ pingLoop(ch) }, "LanDesk-ClientPing").apply {
                isDaemon = true
                start()
            }
        } catch (e: AuthException) {
            throw e
        } catch (e: Exception) {
            try { rawSocket?.close() } catch (_: Exception) {}
            throw e
        }
    }

    private fun requestRelaySession(roomId: String, timeoutSec: Int): String {
        val base = relayUrl.toHttpUrlOrNull()
            ?: throw ProtocolException("Invalid server URL")
        val url = base.newBuilder()
            .addQueryParameter("action", "client_connect")
            .addQueryParameter("room", roomId)
            .apply { if (callerId.isNotBlank()) addQueryParameter("caller", callerId) }
            .build()
        val client = httpClient.newBuilder()
            .callTimeout(timeoutSec.toLong(), TimeUnit.SECONDS)
            .build()
        val req = Request.Builder()
            .url(url)
            .header("X-Relay-Token", relayToken)
            .post(ByteArray(0).toRequestBody(null))
            .build()
        client.newCall(req).execute().use { resp ->
            val raw = resp.body?.string().orEmpty()
            val obj = try { JSONObject(raw) } catch (_: Exception) { JSONObject() }
            val sid = obj.optString("sid", "")
            if (resp.code != 200 || !obj.optBoolean("ok", false) || sid.isEmpty()) {
                val err = obj.optString("error", "HTTP ${resp.code}")
                throw ProtocolException(err)
            }
            return sid
        }
    }

    private fun parseMonitors(arr: JSONArray?): List<MonitorDesc> {
        if (arr == null) return emptyList()
        val list = ArrayList<MonitorDesc>(arr.length())
        for (i in 0 until arr.length()) {
            val o = arr.optJSONObject(i) ?: continue
            list.add(
                MonitorDesc(
                    index = o.optInt("index", i),
                    name = o.optString("name", "Monitor ${i + 1}"),
                    width = o.optInt("width", 1280),
                    height = o.optInt("height", 720),
                    isPrimary = o.optBoolean("is_primary", i == 0),
                )
            )
        }
        return list
    }

    private fun recvLoop(ch: EncryptedChannel) {
        var reason = ""
        try {
            while (!stopFlag.get()) {
                val (msgType, payload) = ch.recv()
                when (msgType) {
                    MsgType.FRAME_FULL -> {
                        applyFullFrame(payload)
                        ch.send(MsgType.FRAME_ACK)
                    }
                    MsgType.FRAME_TILES -> {
                        applyTilesFrame(payload)
                        ch.send(MsgType.FRAME_ACK)
                    }
                    MsgType.PONG -> {
                        if (payload.size == 8) {
                            val sentNs = ByteBuffer.wrap(payload).long
                            val rttMs = (System.nanoTime() - sentNs) / 1_000_000L
                            if (rttMs in 0..60_000) {
                                latencyMs = rttMs
                                onLatencyUpdated?.invoke(rttMs, fps)
                            }
                        }
                    }
                    MsgType.CLIPBOARD_SET -> {
                        val text = String(payload, Charsets.UTF_8)
                        onClipboardReceived?.invoke(text)
                    }
                    MsgType.DISCONNECT -> {
                        reason = try {
                            JSONObject(String(payload, Charsets.UTF_8)).optString("reason", "Disconnected")
                        } catch (_: Exception) {
                            "Disconnected"
                        }
                        break
                    }
                    else -> {}
                }
            }
        } catch (_: Exception) {
            if (!stopFlag.get()) {
                reason = "Connection lost"
            }
        } finally {
            val wasStopped = stopFlag.getAndSet(true)
            connected = false
            ch.close()
            if (!wasStopped) {
                onDisconnected?.invoke(reason.ifEmpty { "Disconnected" })
            }
        }
    }

    private fun pingLoop(ch: EncryptedChannel) {
        while (!stopFlag.get()) {
            try {
                Thread.sleep(2000)
            } catch (_: InterruptedException) {
                break
            }
            if (stopFlag.get()) break
            try {
                val buf = ByteBuffer.allocate(8).putLong(System.nanoTime()).array()
                ch.send(MsgType.PING, buf)
            } catch (_: Exception) {
                break
            }
        }
    }

    private fun applyFullFrame(payload: ByteArray) {
        val frame = FrameCodec.unpackFrameFull(payload)
        val decoded = BitmapFactory.decodeByteArray(frame.jpegBytes, 0, frame.jpegBytes.size) ?: return
        val mutable = if (decoded.isMutable && decoded.config == Bitmap.Config.ARGB_8888) {
            decoded
        } else {
            val copy = decoded.copy(Bitmap.Config.ARGB_8888, true)
            decoded.recycle()
            copy
        }
        val now = System.currentTimeMillis()
        val snap: Bitmap
        synchronized(frameLock) {
            val old = framebuffer
            framebuffer = mutable
            frameVersion++
            frameTimes.addLast(now)
            while (frameTimes.size > 40) frameTimes.removeFirst()
            snap = mutable.copy(Bitmap.Config.ARGB_8888, false)
            if (old != null && old !== mutable) old.recycle()
        }
        onFrameUpdated?.invoke(snap)
    }

    private fun applyTilesFrame(payload: ByteArray) {
        val frame = FrameCodec.unpackFrameTiles(payload)
        val now = System.currentTimeMillis()
        val snap: Bitmap
        synchronized(frameLock) {
            var base = framebuffer
            if (base == null || base.width != frame.width || base.height != frame.height || !base.isMutable) {
                val created = Bitmap.createBitmap(
                    maxOf(1, frame.width),
                    maxOf(1, frame.height),
                    Bitmap.Config.ARGB_8888,
                )
                base?.recycle()
                base = created
                framebuffer = base
            }
            val canvas = Canvas(base)
            for (tile in frame.tiles) {
                val bmp = BitmapFactory.decodeByteArray(tile.jpegBytes, 0, tile.jpegBytes.size) ?: continue
                canvas.drawBitmap(bmp, tile.tx.toFloat(), tile.ty.toFloat(), null)
                bmp.recycle()
            }
            frameVersion++
            frameTimes.addLast(now)
            while (frameTimes.size > 40) frameTimes.removeFirst()
            snap = base.copy(Bitmap.Config.ARGB_8888, false)
        }
        onFrameUpdated?.invoke(snap)
    }

    private fun sendJsonAsync(msgType: MsgType, obj: JSONObject) {
        if (!isConnected) return
        val ch = channel ?: return
        try {
            sendExecutor.execute {
                if (!isConnected) return@execute
                try {
                    ch.sendJson(msgType, obj)
                } catch (_: Exception) {
                    stopFlag.set(true)
                }
            }
        } catch (_: Exception) {
        }
    }

    fun sendMouse(action: String, x: Float, y: Float, button: String = "left", delta: Int = 0) {
        val obj = JSONObject().apply {
            put("action", action)
            put("x", x.coerceIn(0f, 1f).toDouble())
            put("y", y.coerceIn(0f, 1f).toDouble())
            if (action == "down" || action == "up") put("button", button)
            if (action == "wheel") put("delta", delta)
        }
        sendJsonAsync(MsgType.MOUSE_EVENT, obj)
    }

    fun sendKey(action: String, vk: Int) {
        sendJsonAsync(MsgType.KEY_EVENT, JSONObject().apply {
            put("action", action)
            put("vk", vk)
        })
    }

    fun sendUnicode(text: String) {
        if (text.isEmpty()) return
        sendJsonAsync(MsgType.KEY_EVENT, JSONObject().apply {
            put("action", "unicode")
            put("text", text)
        })
    }

    fun sendCombo(name: String) {
        sendJsonAsync(MsgType.KEY_EVENT, JSONObject().apply {
            put("action", "combo")
            put("name", name)
        })
    }

    fun setStreamConfig(
        monitor: Int? = null,
        quality: Int? = null,
        scale: Double? = null,
        fps: Int? = null,
    ) {
        val obj = JSONObject()
        if (monitor != null) obj.put("monitor", monitor)
        if (quality != null) obj.put("quality", quality)
        if (scale != null) obj.put("scale", scale)
        if (fps != null) obj.put("fps", fps)
        sendJsonAsync(MsgType.STREAM_CONFIG, obj)
    }

    fun sendClipboard(text: String) {
        if (!isConnected) return
        val ch = channel ?: return
        try {
            sendExecutor.execute {
                try {
                    ch.send(MsgType.CLIPBOARD_SET, text.toByteArray(Charsets.UTF_8))
                } catch (_: Exception) {
                }
            }
        } catch (_: Exception) {
        }
    }

    fun requestClipboard() {
        if (!isConnected) return
        val ch = channel ?: return
        try {
            sendExecutor.execute {
                try {
                    ch.send(MsgType.CLIPBOARD_GET, ByteArray(0))
                } catch (_: Exception) {
                }
            }
        } catch (_: Exception) {
        }
    }

    fun disconnect() {
        if (stopFlag.getAndSet(true)) return
        connected = false
        val pending = pendingChannel
        pendingChannel = null
        val ch = channel
        channel = null
        Thread {
            try { pending?.close() } catch (_: Exception) {}
            try {
                ch?.sendJson(MsgType.DISCONNECT, JSONObject().put("reason", "Closed by client"))
            } catch (_: Exception) {
            }
            try { ch?.close() } catch (_: Exception) {}
        }.start()
        try { sendExecutor.shutdownNow() } catch (_: Exception) {}
        synchronized(frameLock) {
            framebuffer?.recycle()
            framebuffer = null
        }
    }
}
