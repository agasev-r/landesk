package space.hostnet.landesk.core

import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

data class RelayStatus(
    val state: String = "offline", // offline | connecting | online | error
    val message: String = "",
)

/**
 * Keeps the Android device online on `https://desk.hostnet.space/relay.php`
 * and dispatches incoming sessions to `HostServer`.
 */
class RelayHostAgent(
    private val onIncomingSession: (FrameTransport, String) -> Unit,
    private val onStatusChanged: (RelayStatus) -> Unit,
    private val onBlocked: () -> Unit,
) {
    private val httpClient: OkHttpClient = PhpRelayTransport.createHttpClient()
    private val stopFlag = AtomicBoolean(true)
    private var thread: Thread? = null
    private var relayUrl = ""
    private var token = ""
    private var roomId = ""

    @Volatile
    var status: RelayStatus = RelayStatus()
        private set

    fun start(
        relayUrl: String,
        token: String,
        roomId: String,
        hostname: String,
        localIp: String,
        appVersion: String = AppConfig.APP_VERSION,
    ) {
        stop()
        this.relayUrl = relayUrl
        this.token = token
        this.roomId = roomId
        stopFlag.set(false)
        setStatus(RelayStatus("connecting", "Connecting..."))

        thread = Thread({
            pollLoop(hostname, localIp, appVersion)
        }, "LanDesk-RelayHost").apply {
            isDaemon = true
            start()
        }
    }

    fun stop() {
        val wasRunning = !stopFlag.getAndSet(true)
        thread?.interrupt()
        thread = null
        if (wasRunning && relayUrl.isNotBlank() && roomId.isNotBlank()) {
            val url = relayUrl
            val tok = token
            val rm = roomId
            Thread {
                try {
                    val base = url.toHttpUrlOrNull() ?: return@Thread
                    val full = base.newBuilder()
                        .addQueryParameter("action", "host_offline")
                        .addQueryParameter("room", rm)
                        .build()
                    val req = Request.Builder()
                        .url(full)
                        .header("X-Relay-Token", tok)
                        .post(ByteArray(0).toRequestBody(null))
                        .build()
                    httpClient.newBuilder()
                        .callTimeout(2, TimeUnit.SECONDS)
                        .build()
                        .newCall(req)
                        .execute()
                        .close()
                } catch (_: Exception) {
                }
            }.start()
        }
        setStatus(RelayStatus("offline", "Offline"))
    }

    private fun setStatus(st: RelayStatus) {
        status = st
        onStatusChanged(st)
    }

    private fun pollLoop(hostname: String, localIp: String, appVersion: String) {
        var firstOk = false
        var backoffMs = 1000L
        val pollClient = httpClient.newBuilder()
            .readTimeout(12, TimeUnit.SECONDS)
            .build()

        while (!stopFlag.get()) {
            try {
                val base = relayUrl.toHttpUrlOrNull()
                    ?: throw ProtocolException("Invalid relay URL")
                val url = base.newBuilder()
                    .addQueryParameter("action", "host_poll")
                    .addQueryParameter("room", roomId)
                    .addQueryParameter("wait", "3.0")
                    .addQueryParameter("hostname", hostname.take(128))
                    .addQueryParameter("local_ip", localIp.take(64))
                    .addQueryParameter("ver", appVersion.take(32))
                    .build()
                val req = Request.Builder()
                    .url(url)
                    .header("X-Relay-Token", token)
                    .get()
                    .build()

                pollClient.newCall(req).execute().use { resp ->
                    val code = resp.code
                    val raw = resp.body?.string().orEmpty()
                    if (code != 200) {
                        val err = try {
                            JSONObject(raw).optString("error", "HTTP $code")
                        } catch (_: Exception) {
                            "HTTP $code"
                        }
                        firstOk = false
                        setStatus(RelayStatus("error", err))
                        if (code == 403) {
                            onBlocked()
                            sleepQuiet(20_000L)
                            return@use
                        }
                        if (code == 400) {
                            stopFlag.set(true)
                            return
                        }
                        sleepQuiet(backoffMs)
                        backoffMs = minOf(10_000L, (backoffMs * 1.5).toLong())
                        return@use
                    }

                    backoffMs = 1000L
                    if (!firstOk) {
                        firstOk = true
                        setStatus(RelayStatus("online", "Online • ${NetUtil.formatDeviceId(roomId)}"))
                    }

                    val sessions = try {
                        JSONObject(raw).optJSONArray("sessions")
                    } catch (_: Exception) {
                        null
                    }
                    if (sessions != null) {
                        for (i in 0 until sessions.length()) {
                            val item = sessions.optJSONObject(i) ?: continue
                            val sid = item.optString("sid", "").trim()
                            if (sid.isEmpty()) continue
                            val clientIp = item.optString("client_ip", "relay")
                            val transport = PhpRelayTransport(
                                httpClient = httpClient,
                                relayUrl = relayUrl,
                                token = token,
                                sessionId = sid,
                                isServer = true,
                                pullWaitSec = 2.0,
                            )
                            Thread({
                                onIncomingSession(transport, "relay:$clientIp")
                            }, "LanDesk-RelaySess-${sid.take(6)}").apply {
                                isDaemon = true
                                start()
                            }
                        }
                    }
                }
            } catch (e: Exception) {
                if (stopFlag.get()) break
                firstOk = false
                setStatus(RelayStatus("error", e.message ?: "No connection"))
                sleepQuiet(backoffMs)
                backoffMs = minOf(10_000L, (backoffMs * 1.5).toLong())
            }
        }
    }

    private fun sleepQuiet(ms: Long) {
        try {
            Thread.sleep(ms)
        } catch (_: InterruptedException) {
        }
    }
}
