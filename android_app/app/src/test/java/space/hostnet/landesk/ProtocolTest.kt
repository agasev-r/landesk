package space.hostnet.landesk

import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import space.hostnet.landesk.core.EncryptedChannel
import space.hostnet.landesk.core.FrameCodec
import space.hostnet.landesk.core.FrameTransport
import space.hostnet.landesk.core.MsgType
import space.hostnet.landesk.core.NetUtil
import space.hostnet.landesk.core.ProtocolException
import space.hostnet.landesk.core.TcpFrameTransport
import space.hostnet.landesk.core.TileChunk
import space.hostnet.landesk.core.X25519
import java.net.Socket
import java.util.concurrent.LinkedBlockingQueue

class ProtocolTest {

    private fun hexToBytes(hex: String): ByteArray {
        val clean = hex.replace(" ", "")
        return ByteArray(clean.length / 2) { i ->
            clean.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }

    private fun bytesToHex(bytes: ByteArray): String {
        return bytes.joinToString("") { "%02x".format(it) }
    }

    @Test
    fun x25519Rfc7748Vectors() {
        // Official RFC 7748 Section 6.1 test vectors
        val alicePriv = hexToBytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        val alicePubExpected = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        val bobPriv = hexToBytes("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
        val bobPubExpected = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
        val sharedExpected = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"

        val alicePub = X25519.publicFromPrivate(alicePriv)
        val bobPub = X25519.publicFromPrivate(bobPriv)
        assertEquals(alicePubExpected, bytesToHex(alicePub))
        assertEquals(bobPubExpected, bytesToHex(bobPub))

        val sharedA = X25519.sharedSecret(alicePriv, bobPub)
        val sharedB = X25519.sharedSecret(bobPriv, alicePub)
        assertEquals(sharedExpected, bytesToHex(sharedA))
        assertArrayEquals(sharedA, sharedB)
    }

    @Test
    fun encryptedChannelRoundtripAndTamperRejection() {
        val c2s = LinkedBlockingQueue<ByteArray>()
        val s2c = LinkedBlockingQueue<ByteArray>()

        val clientTransport = object : FrameTransport {
            override fun sendRawFrame(data: ByteArray) { c2s.put(data) }
            override fun recvRawFrame(): ByteArray = s2c.take()
            override fun close() {}
        }
        val serverTransport = object : FrameTransport {
            override fun sendRawFrame(data: ByteArray) { s2c.put(data) }
            override fun recvRawFrame(): ByteArray = c2s.take()
            override fun close() {}
        }

        val serverCh = EncryptedChannel(serverTransport, isServer = true)
        val clientCh = EncryptedChannel(clientTransport, isServer = false)

        val t = Thread { serverCh.handshake() }
        t.start()
        clientCh.handshake()
        t.join(3000)

        clientCh.sendJson(MsgType.AUTH_REQ, JSONObject().put("password", "7419").put("client_name", "Android"))
        val (mt, obj) = serverCh.recvJson()
        assertEquals(MsgType.AUTH_REQ, mt)
        assertEquals("7419", obj.getString("password"))

        // Tamper test
        serverCh.send(MsgType.PONG, byteArrayOf(1, 2, 3, 4))
        val raw = s2c.take()
        raw[raw.size - 1] = (raw[raw.size - 1].toInt() xor 0xFF).toByte()
        s2c.put(raw)
        try {
            clientCh.recv()
            fail("Expected ProtocolException on tampered ciphertext")
        } catch (_: ProtocolException) {
            // Expected
        }
    }

    @Test
    fun frameCodecPackUnpack() {
        val jpeg = byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0x01, 0x02, 0xFF.toByte(), 0xD9.toByte())
        val packedFull = FrameCodec.packFrameFull(2, 1280, 720, jpeg)
        val full = FrameCodec.unpackFrameFull(packedFull)
        assertEquals(2, full.monitorIdx)
        assertEquals(1280, full.width)
        assertEquals(720, full.height)
        assertArrayEquals(jpeg, full.jpegBytes)

        val tiles = listOf(TileChunk(0, 128, jpeg), TileChunk(256, 384, jpeg))
        val packedTiles = FrameCodec.packFrameTiles(1, 1920, 1080, tiles)
        val unpacked = FrameCodec.unpackFrameTiles(packedTiles)
        assertEquals(1, unpacked.monitorIdx)
        assertEquals(1920, unpacked.width)
        assertEquals(1080, unpacked.height)
        assertEquals(2, unpacked.tiles.size)
        assertEquals(256, unpacked.tiles[1].tx)
        assertEquals(384, unpacked.tiles[1].ty)
    }

    @Test
    fun netUtilParsing() {
        assertEquals("482910345", NetUtil.parseRelayRoomId("482 910 345"))
        assertEquals("482910345", NetUtil.parseRelayRoomId("relay:482-910-345"))
        assertEquals(null, NetUtil.parseRelayRoomId("192.168.1.50"))
        assertEquals("192.168.1.50" to 5980, NetUtil.parseHostPort("192.168.1.50"))
        assertEquals("192.168.1.50" to 6123, NetUtil.parseHostPort("192.168.1.50:6123"))
        assertEquals("482 910 345", NetUtil.formatDeviceId("482910345"))
    }

    @Test
    fun liveCrossLanguagePythonHostIntegration() {
        val portStr = System.getenv("LANDESK_PY_HOST_PORT") ?: return
        val pin = System.getenv("LANDESK_PY_HOST_PIN") ?: return
        val port = portStr.toInt()

        Socket("127.0.0.1", port).use { sock ->
            sock.soTimeout = 5000
            val ch = EncryptedChannel(TcpFrameTransport(sock), isServer = false)
            ch.handshake()
            ch.sendJson(
                MsgType.AUTH_REQ,
                JSONObject().put("password", pin).put("client_name", "Kotlin-E2E-Test")
            )
            val (authType, authResp) = ch.recvJson()
            assertEquals(MsgType.AUTH_RESP, authType)
            assertTrue("Auth failed: $authResp", authResp.optBoolean("ok", false))
            assertTrue(authResp.getJSONArray("monitors").length() >= 1)

            // Receive first real JPEG FRAME_FULL from Python HostServer
            val (frameType, framePayload) = ch.recv()
            assertEquals(MsgType.FRAME_FULL, frameType)
            val frame = FrameCodec.unpackFrameFull(framePayload)
            assertTrue(frame.width > 0 && frame.height > 0)
            assertEquals(0xFF.toByte(), frame.jpegBytes[0])
            assertEquals(0xD8.toByte(), frame.jpegBytes[1])
            ch.send(MsgType.FRAME_ACK)
            ch.sendJson(MsgType.DISCONNECT, JSONObject().put("reason", "test done"))
        }
    }
}
