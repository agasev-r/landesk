package space.hostnet.lanrelay

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import space.hostnet.lanrelay.core.DnsPacketHelper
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

    @Test
    fun vrfRouterDomainMatchingBypassAndDynamicIpRoutes() {
        assertEquals("192.168.10.0/24", VrfRouter.normalizeSubnet("192.168.10.55/24"))
        assertEquals("10.20.30.40/32", VrfRouter.normalizeSubnet("10.20.30.40"))
        assertEquals(null, VrfRouter.normalizeSubnet("999.1.1.1/24"))

        assertEquals("*.corp.local", VrfRouter.normalizeDomain("*.Corp.LOCAL."))
        assertEquals("erp.company.ua", VrfRouter.normalizeDomain("https://erp.company.ua:8443/login"))
        assertEquals(null, VrfRouter.normalizeDomain("*."))
        assertEquals(null, VrfRouter.normalizeDomain("not a domain"))

        val router = VrfRouter(selfDeviceId = "111222333")
        val peers = listOf(
            RelayPeer("200000001", "GW-Office", "100.64.0.10", "pub1", online = true, isGateway = true, groupIds = listOf("g1")),
            RelayPeer("200000002", "GW-Home", "100.64.0.20", "pub2", online = true, isGateway = true, groupIds = listOf("g1")),
        )
        val routes = listOf(
            VrfRouteRule("domain", "erp.corp.local", "", "100.64.0.20", "", local = true),
            VrfRouteRule("domain", "*.corp.local", "", "100.64.0.10", "", local = true),
            VrfRouteRule("subnet", "198.51.100.0/24", "", "100.64.0.10", ""),
            VrfRouteRule("exit", "0.0.0.0/0", "200000001", "100.64.0.10", ""),
        )
        router.update(routes, peers)

        // Exact rule takes precedence over wildcard
        assertEquals("100.64.0.20", router.resolveDomainRoute("erp.corp.local").nextHop)
        assertEquals("100.64.0.10", router.resolveDomainRoute("wiki.corp.local").nextHop)
        assertEquals("100.64.0.10", router.resolveDomainRoute("corp.local").nextHop)

        // Bypass guard always keeps *.hostnet.space direct
        val bypass = router.resolveDomainRoute("relay.hostnet.space")
        assertEquals("direct", bypass.action)
        assertEquals("bypass", bypass.kind)

        // Register dynamic /32 IP for domain -> takes priority over subnet & exit
        assertTrue(router.registerDomainIps(listOf("198.51.100.42", "100.64.5.5"), "100.64.0.20"))
        assertFalse(router.registerDomainIps(listOf("198.51.100.42"), "100.64.0.20"))
        assertEquals(listOf("198.51.100.42" to 32), router.domainHostRoutes())
        val ipDec = router.resolveIpRoute("198.51.100.42")
        assertEquals("domain", ipDec.kind)
        assertEquals("100.64.0.20", ipDec.nextHop)

        // Removing domain rule clears stale dynamic /32 routes
        router.update(emptyList(), peers)
        assertTrue(router.domainHostRoutes().isEmpty())
    }

    @Test
    fun dnsPacketHelperParsesARecordsAndBuildsValidUdpPacket() {
        // Build DNS query for "erp.corp.local"
        val qBytes = java.io.ByteArrayOutputStream()
        // Header (12 bytes): tx=0x1234, flags=0x8180, qd=1, an=1, ns=0, ar=0
        qBytes.write(byteArrayOf(0x12, 0x34, 0x81.toByte(), 0x80.toByte(), 0, 1, 0, 1, 0, 0, 0, 0))
        // QNAME: erp.corp.local
        for (lbl in listOf("erp", "corp", "local")) {
            qBytes.write(lbl.length)
            qBytes.write(lbl.toByteArray(Charsets.US_ASCII))
        }
        qBytes.write(0)
        // QTYPE=A (1), QCLASS=IN (1)
        qBytes.write(byteArrayOf(0, 1, 0, 1))
        // Answer: ptr to 12 (0xC00C), TYPE=A(1), CLASS=IN(1), TTL=60, RDLEN=4, 198.51.100.77
        qBytes.write(
            byteArrayOf(
                0xC0.toByte(), 0x0C,
                0, 1, 0, 1,
                0, 0, 0, 60,
                0, 4,
                198.toByte(), 51, 100, 77,
            )
        )
        val dns = qBytes.toByteArray()
        assertEquals("erp.corp.local", DnsPacketHelper.parseDnsQueryName(dns))
        val (qname, ips) = DnsPacketHelper.parseDnsAAnswers(dns)
        assertEquals("erp.corp.local", qname)
        assertEquals(listOf("198.51.100.77"), ips)

        val pkt = DnsPacketHelper.buildIpv4UdpPacket(
            srcIp = byteArrayOf(100, 64, 0, 53),
            dstIp = byteArrayOf(100, 78, 208.toByte(), 61),
            srcPort = 53,
            dstPort = 45678,
            payload = dns,
        )
        assertEquals(20 + 8 + dns.size, pkt.size)
        assertEquals(0x45, pkt[0].toInt() and 0xFF)
        assertEquals(17, pkt[9].toInt() and 0xFF)
        assertEquals(53, ((pkt[20].toInt() and 0xFF) shl 8) or (pkt[21].toInt() and 0xFF))
        assertEquals(45678, ((pkt[22].toInt() and 0xFF) shl 8) or (pkt[23].toInt() and 0xFF))
        // Verify IPv4 header checksum validates to 0
        assertEquals(0, DnsPacketHelper.computeIpv4HeaderChecksum(pkt, 20))
        // Verify UDP checksum is non-zero
        val udpCksum = ((pkt[26].toInt() and 0xFF) shl 8) or (pkt[27].toInt() and 0xFF)
        assertTrue(udpCksum != 0)
    }

    @Test
    fun vrfRouterGroupDistancePriorityAndFailover() {
        val router = VrfRouter(selfDeviceId = "111222333")
        val peersOnline = listOf(
            RelayPeer("200000001", "GW-Fast", "100.64.0.10", "pub1", online = true, isGateway = true, groupIds = listOf("g-fast")),
            RelayPeer("200000002", "GW-Slow", "100.64.0.20", "pub2", online = true, isGateway = true, groupIds = listOf("g-slow")),
        )
        val routes = listOf(
            VrfRouteRule("subnet", "10.50.0.0/16", "200000002", "100.64.0.20", "", groupDistance = 50),
            VrfRouteRule("subnet", "10.50.0.0/16", "200000001", "100.64.0.10", "", groupDistance = 5),
            VrfRouteRule("domain", "app.corp.ua", "200000002", "100.64.0.20", "", groupDistance = 40),
            VrfRouteRule("domain", "app.corp.ua", "200000001", "100.64.0.10", "", groupDistance = 8),
            VrfRouteRule("exit", "0.0.0.0/0", "200000002", "100.64.0.20", "", groupDistance = 100),
            VrfRouteRule("exit", "0.0.0.0/0", "200000001", "100.64.0.10", "", groupDistance = 10),
        )
        router.update(routes, peersOnline)
        assertEquals("100.64.0.10", router.resolveIpRoute("10.50.1.5").nextHop)
        assertEquals("100.64.0.10", router.resolveDomainRoute("app.corp.ua").nextHop)
        assertEquals("100.64.0.10", router.activeExitNextHop())

        // When primary group (lower distance) goes offline -> fail over to higher-distance online group
        val peersFailover = listOf(
            RelayPeer("200000001", "GW-Fast", "100.64.0.10", "pub1", online = false, isGateway = true, groupIds = listOf("g-fast")),
            RelayPeer("200000002", "GW-Slow", "100.64.0.20", "pub2", online = true, isGateway = true, groupIds = listOf("g-slow")),
        )
        router.update(routes, peersFailover)
        assertEquals("100.64.0.20", router.resolveIpRoute("10.50.1.5").nextHop)
        assertEquals("100.64.0.20", router.resolveDomainRoute("app.corp.ua").nextHop)
        assertEquals("100.64.0.20", router.activeExitNextHop())
    }
}
