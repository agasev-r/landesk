package space.hostnet.lanrelay

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import space.hostnet.lanrelay.core.LanRelayFirewall
import space.hostnet.lanrelay.core.PeerCrypto
import space.hostnet.lanrelay.core.RelayPeer
import space.hostnet.lanrelay.core.VrfRouteRule
import space.hostnet.lanrelay.core.VrfRouter

class LanRelayCoreTest {

    @Test
    fun peerCryptoRoundTripAndTamperRejection() {
        val alice = PeerCrypto()
        val bob = PeerCrypto()
        val msg = "hello-lanrelay-vpn-packet".toByteArray(Charsets.UTF_8)

        val blob = alice.encryptForPeer(bob.publicKeyB64(), msg)
        val decrypted = bob.decryptFromPeer(alice.publicKeyB64(), blob)
        assertArrayEquals(msg, decrypted)

        // Flip a byte in ciphertext -> must fail GCM authentication
        val tampered = blob.copyOf()
        tampered[tampered.size - 1] = (tampered[tampered.size - 1].toInt() xor 0xFF).toByte()
        var failed = false
        try {
            bob.decryptFromPeer(alice.publicKeyB64(), tampered)
        } catch (_: Exception) {
            failed = true
        }
        assertTrue("Tampered ciphertext must fail authentication", failed)
    }

    @Test
    fun vrfRouterSubnetLongestPrefixAndExitFailover() {
        val router = VrfRouter(selfDeviceId = "111222333")
        val peers = listOf(
            RelayPeer("200000001", "GW-Primary", "100.64.0.10", "pub1", online = false, isGateway = true, groupIds = listOf("g1")),
            RelayPeer("200000002", "GW-Backup", "100.64.0.20", "pub2", online = true, isGateway = true, groupIds = listOf("g1")),
            RelayPeer("200000003", "Office-LAN", "100.64.0.30", "pub3", online = true, isGateway = true, groupIds = listOf("g1")),
        )
        val routes = listOf(
            VrfRouteRule("subnet", "192.168.10.0/24", "200000003", "100.64.0.30", ""),
            VrfRouteRule("subnet", "192.168.0.0/16", "200000002", "100.64.0.20", ""),
            VrfRouteRule("exit", "0.0.0.0/0", "200000001", "100.64.0.10", "100.64.0.20"),
        )
        router.update(routes, peers)

        // Longest prefix match wins
        val d1 = router.resolveIpRoute("192.168.10.55")
        assertEquals("tunnel", d1.action)
        assertEquals("100.64.0.30", d1.nextHop)

        // Auto exit fails over to backup because primary is offline
        router.setExitNodeMode("auto")
        assertEquals("100.64.0.20", router.activeExitNextHop())
        assertEquals("100.64.0.20", router.resolveIpRoute("8.8.8.8").nextHop)

        // Off mode disables 0.0.0.0/0 exit routing
        router.setExitNodeMode("off")
        assertEquals("", router.activeExitNextHop())
        assertEquals("direct", router.resolveIpRoute("8.8.8.8").action)

        // Manual override selects explicit peer
        router.setExitNodeMode("100.64.0.30")
        assertEquals("100.64.0.30", router.activeExitNextHop())

        assertTrue(VrfRouter.isInLanRelayCidr("100.64.0.1"))
        assertTrue(VrfRouter.isInLanRelayCidr("100.127.255.254"))
        assertFalse(VrfRouter.isInLanRelayCidr("100.128.0.1"))
        assertFalse(VrfRouter.isInLanRelayCidr("192.168.1.1"))
    }

    private fun buildTcpPacket(src: ByteArray, dst: ByteArray, srcPort: Int, dstPort: Int, flags: Int): ByteArray {
        val pkt = ByteArray(40)
        pkt[0] = 0x45 // IPv4, IHL=5 (20 bytes)
        pkt[9] = 6    // TCP
        System.arraycopy(src, 0, pkt, 12, 4)
        System.arraycopy(dst, 0, pkt, 16, 4)
        pkt[20] = ((srcPort shr 8) and 0xFF).toByte()
        pkt[21] = (srcPort and 0xFF).toByte()
        pkt[22] = ((dstPort shr 8) and 0xFF).toByte()
        pkt[23] = (dstPort and 0xFF).toByte()
        pkt[33] = (flags and 0xFF).toByte()
        return pkt
    }

    private fun buildIcmpPacket(src: ByteArray, dst: ByteArray): ByteArray {
        val pkt = ByteArray(28)
        pkt[0] = 0x45
        pkt[9] = 1 // ICMP
        System.arraycopy(src, 0, pkt, 12, 4)
        System.arraycopy(dst, 0, pkt, 16, 4)
        return pkt
    }

    @Test
    fun firewallPresetsAndStatefulReply() {
        val phone = byteArrayOf(100, 64, 0, 5)
        val pc = byteArrayOf(100, 64, 0, 9)
        val fw = LanRelayFirewall(enabled = true, defaultIn = "allow", allowIcmp = true)

        // Open preset permits unsolicited inbound SYN
        val synIn = buildTcpPacket(pc, phone, 50000, 8080, 0x02)
        assertTrue(fw.checkPacket(synIn, synIn.size, "in", nowMs = 1000L))

        // Strict preset blocks unsolicited inbound SYN, allows ICMP
        fw.applyPreset("strict")
        assertFalse(fw.checkPacket(synIn, synIn.size, "in", nowMs = 2000L))
        val ping = buildIcmpPacket(pc, phone)
        assertTrue(fw.checkPacket(ping, ping.size, "in", nowMs = 2000L))

        // Outbound TCP SYN registers flow; reply SYN-ACK is allowed in strict mode
        val synOut = buildTcpPacket(phone, pc, 44444, 3389, 0x02)
        assertTrue(fw.checkPacket(synOut, synOut.size, "out", nowMs = 3000L))
        val synAckIn = buildTcpPacket(pc, phone, 3389, 44444, 0x12)
        assertTrue(fw.checkPacket(synAckIn, synAckIn.size, "in", nowMs = 3500L))

        // Stealth preset blocks ICMP too
        fw.applyPreset("stealth")
        assertFalse(fw.checkPacket(ping, ping.size, "in", nowMs = 4000L))
        assertTrue(fw.stats().blockedIn >= 2L)
    }
}
