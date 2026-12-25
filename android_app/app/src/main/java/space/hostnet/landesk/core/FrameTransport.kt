package space.hostnet.landesk.core

import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.EOFException
import java.io.IOException
import java.net.Socket
import java.nio.ByteBuffer
import java.util.concurrent.TimeUnit

interface FrameTransport {
    fun sendRawFrame(data: ByteArray)
    fun recvRawFrame(): ByteArray
    fun close()
}

/**
 * Direct TCP framing (4-byte big-endian length prefix).
 */
class TcpFrameTransport(private val socket: Socket) : FrameTransport {
    private val input = DataInputStream(socket.getInputStream())
    private val output = DataOutputStream(socket.getOutputStream())
    private val writeLock = Any()
    private val readLock = Any()
    @Volatile
    private var closed = false

    init {
        try {
            socket.tcpNoDelay = true
        } catch (_: Exception) {
        }
    }

    override fun sendRawFrame(data: ByteArray) {
        if (data.size > LanDeskCrypto.MAX_FRAME_SIZE) {
            throw ProtocolException("Frame exceeds size limit: ${data.size}")
        }
        synchronized(writeLock) {
            if (closed) throw ConnectionClosedException("TCP transport closed")
            try {
                output.writeInt(data.size)
                output.write(data)
                output.flush()
            } catch (e: IOException) {
                throw ConnectionClosedException("Failed to send TCP frame", e)
            }
        }
    }

    override fun recvRawFrame(): ByteArray {
        synchronized(readLock) {
            if (closed) throw ConnectionClosedException("TCP transport closed")
            try {
                val len = input.readInt()
                if (len < 0 || len > LanDeskCrypto.MAX_FRAME_SIZE) {
                    throw ProtocolException("Invalid TCP frame length: $len")
                }
                val buf = ByteArray(len)
                input.readFully(buf)
                return buf
            } catch (e: EOFException) {
                throw ConnectionClosedException("Remote side closed TCP connection", e)
            } catch (e: IOException) {
                throw ConnectionClosedException("TCP read error: ${e.message}", e)
            }
        }
    }

    override fun close() {
        closed = true
        try {
            socket.shutdownInput()
        } catch (_: Exception) {
        }
        try {
            socket.shutdownOutput()
        } catch (_: Exception) {
        }
        try {
            socket.close()
        } catch (_: Exception) {
        }
    }
}

/**
 * Full-duplex binary frame transport over `https://desk.hostnet.space/relay.php` (push / pull).
 * Wire-compatible with Python `landesk.relay.PhpRelayTransport`.
 */
class PhpRelayTransport(
    private val httpClient: OkHttpClient,
    private val relayUrl: String,
    private val token: String,
    val sessionId: String,
    val isServer: Boolean,
    private val pullWaitSec: Double = 2.0,
) : FrameTransport {
    private val pushDir = if (isServer) "s2c" else "c2s"
    private val pullDir = if (isServer) "c2s" else "s2c"
    private val pushLock = Any()
    private val pullLock = Any()
    private var recvBuf = ByteArray(0)
    private var recvPos = 0
    @Volatile
    private var closed = false

    private val octetMedia = "application/octet-stream".toMediaType()

    private fun buildUrl(params: Map<String, String>): String {
        val base = relayUrl.toHttpUrlOrNull()
            ?: throw ProtocolException("Invalid relay URL: $relayUrl")
        val b = base.newBuilder()
        for ((k, v) in params) {
            b.addQueryParameter(k, v)
        }
        return b.build().toString()
    }

    override fun sendRawFrame(data: ByteArray) {
        if (data.size > LanDeskCrypto.MAX_FRAME_SIZE) {
            throw ProtocolException("Frame exceeds size limit: ${data.size}")
        }
        val framed = ByteArray(4 + data.size)
        ByteBuffer.wrap(framed).putInt(data.size)
        System.arraycopy(data, 0, framed, 4, data.size)

        val url = buildUrl(
            mapOf(
                "action" to "push",
                "sid" to sessionId,
                "dir" to pushDir,
            )
        )
        synchronized(pushLock) {
            if (closed) throw ConnectionClosedException("Relay channel closed")
            val req = Request.Builder()
                .url(url)
                .header("X-Relay-Token", token)
                .post(framed.toRequestBody(octetMedia))
                .build()
            try {
                httpClient.newCall(req).execute().use { resp ->
                    val code = resp.code
                    if (code == 410) {
                        closed = true
                        throw ConnectionClosedException("Relay session closed by remote peer")
                    }
                    if (code != 200 && code != 204) {
                        throw ConnectionClosedException("Relay push returned HTTP $code")
                    }
                }
            } catch (e: ConnectionClosedException) {
                throw e
            } catch (e: IOException) {
                throw ConnectionClosedException("Relay push error: ${e.message}", e)
            }
        }
    }

    private fun availableBytes(): Int = recvBuf.size - recvPos

    private fun appendBytes(chunk: ByteArray) {
        if (chunk.isEmpty()) return
        val rem = availableBytes()
        if (rem == 0) {
            recvBuf = chunk
            recvPos = 0
        } else {
            val out = ByteArray(rem + chunk.size)
            System.arraycopy(recvBuf, recvPos, out, 0, rem)
            System.arraycopy(chunk, 0, out, rem, chunk.size)
            recvBuf = out
            recvPos = 0
        }
    }

    private fun readExact(n: Int): ByteArray {
        val out = ByteArray(n)
        System.arraycopy(recvBuf, recvPos, out, 0, n)
        recvPos += n
        if (recvPos == recvBuf.size) {
            recvBuf = ByteArray(0)
            recvPos = 0
        }
        return out
    }

    private fun pullMore() {
        val url = buildUrl(
            mapOf(
                "action" to "pull",
                "sid" to sessionId,
                "dir" to pullDir,
                "wait" to String.format(java.util.Locale.US, "%.1f", pullWaitSec),
            )
        )
        while (!closed) {
            val req = Request.Builder()
                .url(url)
                .header("X-Relay-Token", token)
                .get()
                .build()
            try {
                httpClient.newCall(req).execute().use { resp ->
                    val code = resp.code
                    if (code == 200) {
                        val bytes = resp.body?.bytes() ?: ByteArray(0)
                        if (bytes.isNotEmpty()) {
                            appendBytes(bytes)
                            return
                        }
                    } else if (code == 204) {
                        // Long-poll timeout, retry
                    } else if (code == 410) {
                        closed = true
                        throw ConnectionClosedException("Relay session closed by remote peer")
                    } else {
                        throw ConnectionClosedException("Relay pull returned HTTP $code")
                    }
                }
            } catch (e: ConnectionClosedException) {
                throw e
            } catch (e: IOException) {
                if (closed) throw ConnectionClosedException("Relay channel closed")
                throw ConnectionClosedException("Relay pull error: ${e.message}", e)
            }
        }
        throw ConnectionClosedException("Relay channel closed")
    }

    override fun recvRawFrame(): ByteArray {
        synchronized(pullLock) {
            while (availableBytes() < 4) {
                if (closed) throw ConnectionClosedException("Relay channel closed")
                pullMore()
            }
            val lenBytes = readExact(4)
            val length = ByteBuffer.wrap(lenBytes).int
            if (length < 0 || length > LanDeskCrypto.MAX_FRAME_SIZE) {
                throw ProtocolException("Invalid relay frame length: $length")
            }
            while (availableBytes() < length) {
                if (closed) throw ConnectionClosedException("Relay channel closed")
                pullMore()
            }
            return readExact(length)
        }
    }

    override fun close() {
        if (closed) return
        closed = true
        val url = buildUrl(mapOf("action" to "close", "sid" to sessionId))
        val closeClient = httpClient.newBuilder()
            .callTimeout(2, TimeUnit.SECONDS)
            .build()
        Thread {
            try {
                val req = Request.Builder()
                    .url(url)
                    .header("X-Relay-Token", token)
                    .post(ByteArray(0).toRequestBody(null))
                    .build()
                closeClient.newCall(req).execute().close()
            } catch (_: Exception) {
            }
        }.start()
    }

    companion object {
        fun createHttpClient(): OkHttpClient {
            return OkHttpClient.Builder()
                .connectTimeout(8, TimeUnit.SECONDS)
                .readTimeout(15, TimeUnit.SECONDS)
                .writeTimeout(15, TimeUnit.SECONDS)
                .retryOnConnectionFailure(true)
                .build()
        }
    }
}
