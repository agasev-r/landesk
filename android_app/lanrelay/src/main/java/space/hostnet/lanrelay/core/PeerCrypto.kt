package space.hostnet.lanrelay.core

import java.io.ByteArrayOutputStream
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * E2E peer packet encryption wire-compatible with Python `landesk.lanrelay.PeerCrypto`:
 * X25519 + HKDF-SHA256 (empty salt -> 32 zero bytes, info = "LanDesk-LanRelay-v1") + AES-256-GCM
 * Blob format: 12-byte random nonce + ciphertext + 16-byte GCM tag.
 */
class PeerCrypto(privateKeyRaw: ByteArray? = null) {
    private val privKey: ByteArray = if (privateKeyRaw != null && privateKeyRaw.size == 32) {
        privateKeyRaw.copyOf()
    } else {
        X25519.generatePrivateKey()
    }
    private val pubKey: ByteArray = X25519.publicFromPrivate(privKey)
    private val keyCache = ConcurrentHashMap<String, SecretKeySpec>()
    private val rng = SecureRandom()

    fun privateKeyBytes(): ByteArray = privKey.copyOf()

    fun privateKeyB64(): String = Base64.getEncoder().encodeToString(privKey)

    fun publicKeyB64(): String = Base64.getEncoder().encodeToString(pubKey)

    private fun deriveKey(peerPubB64: String): SecretKeySpec {
        keyCache[peerPubB64]?.let { return it }
        val peerRaw = Base64.getDecoder().decode(peerPubB64)
        require(peerRaw.size == 32) { "Invalid peer X25519 public key length" }
        val shared = X25519.sharedSecret(privKey, peerRaw)
        val okm = hkdfSha256(shared, ByteArray(0), HKDF_INFO, 32)
        val spec = SecretKeySpec(okm, "AES")
        keyCache[peerPubB64] = spec
        return spec
    }

    fun encryptForPeer(peerPubB64: String, plaintext: ByteArray): ByteArray {
        val key = deriveKey(peerPubB64)
        val nonce = ByteArray(12).also { rng.nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, nonce))
        val ct = cipher.doFinal(plaintext)
        val out = ByteArray(12 + ct.size)
        System.arraycopy(nonce, 0, out, 0, 12)
        System.arraycopy(ct, 0, out, 12, ct.size)
        return out
    }

    fun decryptFromPeer(peerPubB64: String, blob: ByteArray): ByteArray {
        require(blob.size >= 28) { "Ciphertext too short" }
        val key = deriveKey(peerPubB64)
        val nonce = blob.copyOfRange(0, 12)
        val ct = blob.copyOfRange(12, blob.size)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, nonce))
        return cipher.doFinal(ct)
    }

    companion object {
        private val HKDF_INFO = "LanDesk-LanRelay-v1".toByteArray(Charsets.US_ASCII)
        private const val GCM_TAG_BITS = 128

        fun fromPrivateKeyB64(b64: String?): PeerCrypto {
            if (!b64.isNullOrBlank()) {
                try {
                    val raw = Base64.getDecoder().decode(b64)
                    if (raw.size == 32) return PeerCrypto(raw)
                } catch (_: Exception) {
                }
            }
            return PeerCrypto(null)
        }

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
    }
}
