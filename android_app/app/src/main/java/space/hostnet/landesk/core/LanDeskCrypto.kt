package space.hostnet.landesk.core

import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.nio.ByteBuffer
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

open class ProtocolException(message: String, cause: Throwable? = null) : IOException(message, cause)

class ConnectionClosedException(message: String, cause: Throwable? = null) : ProtocolException(message, cause)

enum class MsgType(val code: Int) {
    AUTH_REQ(0x01),
    AUTH_RESP(0x02),
    FRAME_FULL(0x03),
    FRAME_TILES(0x04),
    FRAME_ACK(0x05),
    MOUSE_EVENT(0x06),
    KEY_EVENT(0x07),
    STREAM_CONFIG(0x08),
    CLIPBOARD_SET(0x09),
    CLIPBOARD_GET(0x0A),
    FILE_START(0x0B),
    FILE_CHUNK(0x0C),
    FILE_END(0x0D),
    PING(0x0E),
    PONG(0x0F),
    DISCONNECT(0x10),
    FS_REQ(0x11),
    FS_RESP(0x12),
    FILE_DL_START(0x13),
    FILE_DL_CHUNK(0x14),
    FILE_DL_END(0x15);

    companion object {
        private val BY_CODE = values().associateBy { it.code }
        fun fromByte(b: Byte): MsgType {
            val code = b.toInt() and 0xFF
            return BY_CODE[code] ?: throw ProtocolException("Unknown message type: $code")
        }
    }
}

object LanDeskCrypto {
    val PROTOCOL_MAGIC: ByteArray = "LDK1".toByteArray(Charsets.US_ASCII)
    val HKDF_INFO: ByteArray = "LanDesk-E2E-v1".toByteArray(Charsets.US_ASCII)
    const val MAX_FRAME_SIZE = 32 * 1024 * 1024
    private const val GCM_TAG_BITS = 128

    fun hkdfSha256(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray {
        val effSalt = if (salt.isEmpty()) ByteArray(32) else salt
        val macExtract = Mac.getInstance("HmacSHA256")
        macExtract.init(SecretKeySpec(effSalt, "HmacSHA256"))
        val prk = macExtract.doFinal(ikm)

        val out = ByteArrayOutputStream(length)
        var t = ByteArray(0)
        var counter = 1
        while (out.size() < length) {
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(prk, "HmacSHA256"))
            mac.update(t)
            mac.update(info)
            mac.update(counter.toByte())
            t = mac.doFinal()
            out.write(t)
            counter++
        }
        return out.toByteArray().copyOf(length)
    }

    fun seqToNonce(seq: Long): ByteArray {
        val buf = ByteBuffer.allocate(12)
        buf.putInt(0)
        buf.putLong(seq)
        return buf.array()
    }

    fun encryptGcm(key: SecretKeySpec, nonce: ByteArray, plaintext: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, nonce))
        return cipher.doFinal(plaintext)
    }

    fun decryptGcm(key: SecretKeySpec, nonce: ByteArray, ciphertext: ByteArray): ByteArray {
        try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, nonce))
            return cipher.doFinal(ciphertext)
        } catch (e: Exception) {
            throw ProtocolException("Encrypted packet authentication failed", e)
        }
    }

    fun matchesMagic(frame: ByteArray): Boolean {
        if (frame.size < 4) return false
        return frame[0] == PROTOCOL_MAGIC[0] &&
            frame[1] == PROTOCOL_MAGIC[1] &&
            frame[2] == PROTOCOL_MAGIC[2] &&
            frame[3] == PROTOCOL_MAGIC[3]
    }
}

/**
 * Bidirectional E2E-encrypted channel (X25519 + HKDF-SHA256 + AES-256-GCM).
 * Wire-compatible with Python `landesk.network.EncryptedChannel`.
 */
class EncryptedChannel(
    private val transport: FrameTransport,
    private val isServer: Boolean,
) {
    private val sendLock = Any()
    private val recvLock = Any()
    private var sendKey: SecretKeySpec? = null
    private var recvKey: SecretKeySpec? = null
    private var sendSeq: Long = 0L
    private var recvSeq: Long = 0L
    @Volatile
    private var closed: Boolean = false

    fun handshake() {
        val priv = X25519.generatePrivateKey()
        val pub = X25519.publicFromPrivate(priv)
        val peerPub: ByteArray
        val salt: ByteArray

        if (isServer) {
            val clientHello = transport.recvRawFrame()
            if (clientHello.size != 4 + 32 || !LanDeskCrypto.matchesMagic(clientHello)) {
                throw ProtocolException("Invalid client hello")
            }
            peerPub = clientHello.copyOfRange(4, 36)
            salt = ByteArray(16).also { SecureRandom().nextBytes(it) }
            val serverHello = ByteArray(4 + 32 + 16)
            System.arraycopy(LanDeskCrypto.PROTOCOL_MAGIC, 0, serverHello, 0, 4)
            System.arraycopy(pub, 0, serverHello, 4, 32)
            System.arraycopy(salt, 0, serverHello, 36, 16)
            transport.sendRawFrame(serverHello)
        } else {
            val clientHello = ByteArray(4 + 32)
            System.arraycopy(LanDeskCrypto.PROTOCOL_MAGIC, 0, clientHello, 0, 4)
            System.arraycopy(pub, 0, clientHello, 4, 32)
            transport.sendRawFrame(clientHello)

            val serverHello = transport.recvRawFrame()
            if (serverHello.size != 4 + 32 + 16 || !LanDeskCrypto.matchesMagic(serverHello)) {
                throw ProtocolException("Invalid server hello")
            }
            peerPub = serverHello.copyOfRange(4, 36)
            salt = serverHello.copyOfRange(36, 52)
        }

        val shared = X25519.sharedSecret(priv, peerPub)
        val keyMaterial = LanDeskCrypto.hkdfSha256(shared, salt, LanDeskCrypto.HKDF_INFO, 64)
        val c2sKey = SecretKeySpec(keyMaterial.copyOfRange(0, 32), "AES")
        val s2cKey = SecretKeySpec(keyMaterial.copyOfRange(32, 64), "AES")

        if (isServer) {
            recvKey = c2sKey
            sendKey = s2cKey
        } else {
            sendKey = c2sKey
            recvKey = s2cKey
        }
        sendSeq = 0L
        recvSeq = 0L
    }

    fun send(msgType: MsgType, payload: ByteArray = ByteArray(0)) {
        val key = sendKey ?: throw ProtocolException("Handshake not completed")
        synchronized(sendLock) {
            if (closed) throw ConnectionClosedException("Channel closed")
            val seq = sendSeq
            sendSeq += 1L
            val nonce = LanDeskCrypto.seqToNonce(seq)
            val plaintext = ByteArray(1 + payload.size)
            plaintext[0] = msgType.code.toByte()
            if (payload.isNotEmpty()) {
                System.arraycopy(payload, 0, plaintext, 1, payload.size)
            }
            val ciphertext = LanDeskCrypto.encryptGcm(key, nonce, plaintext)
            transport.sendRawFrame(ciphertext)
        }
    }

    fun sendJson(msgType: MsgType, obj: JSONObject) {
        send(msgType, obj.toString().toByteArray(Charsets.UTF_8))
    }

    fun recv(): Pair<MsgType, ByteArray> {
        val key = recvKey ?: throw ProtocolException("Handshake not completed")
        synchronized(recvLock) {
            if (closed) throw ConnectionClosedException("Channel closed")
            val ciphertext = transport.recvRawFrame()
            val seq = recvSeq
            recvSeq += 1L
            val nonce = LanDeskCrypto.seqToNonce(seq)
            val plaintext = LanDeskCrypto.decryptGcm(key, nonce, ciphertext)
            if (plaintext.isEmpty()) {
                throw ProtocolException("Received empty packet")
            }
            val msgType = MsgType.fromByte(plaintext[0])
            val payload = if (plaintext.size > 1) plaintext.copyOfRange(1, plaintext.size) else ByteArray(0)
            return msgType to payload
        }
    }

    fun recvJson(): Pair<MsgType, JSONObject> {
        val (msgType, payload) = recv()
        return try {
            msgType to JSONObject(String(payload, Charsets.UTF_8))
        } catch (e: Exception) {
            throw ProtocolException("Malformed JSON packet", e)
        }
    }

    fun close() {
        closed = true
        try {
            transport.close()
        } catch (_: Exception) {
        }
    }
}
