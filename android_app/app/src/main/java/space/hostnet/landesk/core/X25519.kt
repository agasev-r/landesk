package space.hostnet.landesk.core

import java.math.BigInteger
import java.security.SecureRandom

/**
 * Pure-Kotlin RFC 7748 X25519 Montgomery ladder (zero external crypto dependencies).
 * Matches Python `cryptography.hazmat.primitives.asymmetric.x25519` byte-for-byte.
 */
object X25519 {
    private val P: BigInteger = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19))
    private val A24: BigInteger = BigInteger.valueOf(121665)
    private val BASE_POINT: ByteArray = ByteArray(32).also { it[0] = 9 }
    private val RNG = SecureRandom()

    fun generatePrivateKey(): ByteArray {
        val k = ByteArray(32)
        RNG.nextBytes(k)
        clamp(k)
        return k
    }

    fun publicFromPrivate(privateKey: ByteArray): ByteArray {
        return scalarMult(privateKey, BASE_POINT)
    }

    fun sharedSecret(privateKey: ByteArray, peerPublicKey: ByteArray): ByteArray {
        require(privateKey.size == 32) { "X25519 private key must be 32 bytes" }
        require(peerPublicKey.size == 32) { "X25519 public key must be 32 bytes" }
        val out = scalarMult(privateKey, peerPublicKey)
        var nonZero = 0
        for (b in out) nonZero = nonZero or (b.toInt() and 0xFF)
        if (nonZero == 0) {
            throw ProtocolException("Invalid X25519 low-order peer public key")
        }
        return out
    }

    private fun clamp(k: ByteArray) {
        k[0] = (k[0].toInt() and 248).toByte()
        k[31] = ((k[31].toInt() and 127) or 64).toByte()
    }

    private fun decodeLittleEndian(bytes: ByteArray, maskTopBit: Boolean): BigInteger {
        val copy = bytes.copyOf(32)
        if (maskTopBit) {
            copy[31] = (copy[31].toInt() and 0x7F).toByte()
        }
        // Reverse little-endian -> big-endian unsigned
        val be = ByteArray(32)
        for (i in 0 until 32) {
            be[i] = copy[31 - i]
        }
        return BigInteger(1, be)
    }

    private fun encodeLittleEndian(v: BigInteger): ByteArray {
        val mod = v.mod(P)
        val be = mod.toByteArray()
        val out = ByteArray(32)
        // Copy from the end of `be` (least significant bytes) into `out[0..31]`
        var srcIdx = be.size - 1
        var dstIdx = 0
        while (srcIdx >= 0 && dstIdx < 32) {
            out[dstIdx] = be[srcIdx]
            srcIdx--
            dstIdx++
        }
        return out
    }

    private fun scalarMult(kBytes: ByteArray, uBytes: ByteArray): ByteArray {
        val kClamped = kBytes.copyOf(32)
        clamp(kClamped)
        val k = decodeLittleEndian(kClamped, maskTopBit = false)
        val u = decodeLittleEndian(uBytes, maskTopBit = true).mod(P)

        var x1 = u
        var x2 = BigInteger.ONE
        var z2 = BigInteger.ZERO
        var x3 = u
        var z3 = BigInteger.ONE
        var swap = 0

        for (t in 254 downTo 0) {
            val kt = if (k.testBit(t)) 1 else 0
            swap = swap xor kt
            if (swap != 0) {
                var tmp = x2; x2 = x3; x3 = tmp
                tmp = z2; z2 = z3; z3 = tmp
            }
            swap = kt

            val a = x2.add(z2).mod(P)
            val aa = a.multiply(a).mod(P)
            val b = x2.subtract(z2).mod(P)
            val bb = b.multiply(b).mod(P)
            val e = aa.subtract(bb).mod(P)
            val c = x3.add(z3).mod(P)
            val d = x3.subtract(z3).mod(P)
            val da = d.multiply(a).mod(P)
            val cb = c.multiply(b).mod(P)

            val sum = da.add(cb).mod(P)
            val diff = da.subtract(cb).mod(P)
            x3 = sum.multiply(sum).mod(P)
            z3 = x1.multiply(diff.multiply(diff).mod(P)).mod(P)
            x2 = aa.multiply(bb).mod(P)
            z2 = e.multiply(aa.add(A24.multiply(e).mod(P)).mod(P)).mod(P)
        }

        if (swap != 0) {
            val tx = x2; x2 = x3; x3 = tx
            val tz = z2; z2 = z3; z3 = tz
        }

        val invZ2 = z2.modPow(P.subtract(BigInteger.valueOf(2)), P)
        return encodeLittleEndian(x2.multiply(invZ2).mod(P))
    }
}
