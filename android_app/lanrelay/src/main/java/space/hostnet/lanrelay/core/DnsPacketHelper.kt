package space.hostnet.lanrelay.core

import java.util.Locale

/**
 * Pure Kotlin RFC 1035 DNS parser and IPv4/UDP packet builder
 * used by LanRelayVpnService for domain-based VRF routing.
 */
object DnsPacketHelper {

    private fun readU16(buf: ByteArray, pos: Int): Int {
        return ((buf[pos].toInt() and 0xFF) shl 8) or (buf[pos + 1].toInt() and 0xFF)
    }

    private fun writeU16(buf: ByteArray, pos: Int, value: Int) {
        buf[pos] = ((value ushr 8) and 0xFF).toByte()
        buf[pos + 1] = (value and 0xFF).toByte()
    }

    private fun readDnsName(buf: ByteArray, baseOffset: Int, endOffset: Int, startPos: Int): Pair<String, Int> {
        val labels = ArrayList<String>()
        var pos = startPos
        var nextPos = startPos
        var jumped = false
        val seen = HashSet<Int>()

        while (pos in baseOffset until endOffset) {
            if (!seen.add(pos)) break
            val len = buf[pos].toInt() and 0xFF
            if (len == 0) {
                if (!jumped) nextPos = pos + 1
                break
            }
            if ((len and 0xC0) == 0xC0) {
                if (pos + 1 >= endOffset) break
                val ptr = ((len and 0x3F) shl 8) or (buf[pos + 1].toInt() and 0xFF)
                if (!jumped) nextPos = pos + 2
                jumped = true
                pos = baseOffset + ptr
                continue
            }
            pos += 1
            if (pos + len > endOffset) break
            val label = String(buf, pos, len, Charsets.US_ASCII)
            labels.add(label)
            pos += len
        }
        val name = labels.joinToString(".").lowercase(Locale.US).trimEnd('.')
        return name to nextPos
    }

    fun parseDnsQueryName(dns: ByteArray, offset: Int = 0, len: Int = dns.size): String? {
        val end = offset + len
        if (offset < 0 || len < 12 || end > dns.size) return null
        val qdCount = readU16(dns, offset + 4)
        if (qdCount < 1) return null
        val (name, after) = readDnsName(dns, offset, end, offset + 12)
        if (name.isEmpty() || after + 4 > end) return null
        return name
    }

    fun parseDnsAAnswers(dns: ByteArray, offset: Int = 0, len: Int = dns.size): Pair<String, List<String>> {
        val end = offset + len
        if (offset < 0 || len < 12 || end > dns.size) return "" to emptyList()
        val qdCount = readU16(dns, offset + 4)
        val anCount = readU16(dns, offset + 6)
        var pos = offset + 12
        var qname = ""
        for (i in 0 until qdCount) {
            val (name, next) = readDnsName(dns, offset, end, pos)
            if (i == 0) qname = name
            pos = next + 4
            if (pos > end) return qname to emptyList()
        }

        val ips = ArrayList<String>()
        for (i in 0 until anCount) {
            if (pos >= end) break
            val (_, afterName) = readDnsName(dns, offset, end, pos)
            pos = afterName
            if (pos + 10 > end) break
            val rType = readU16(dns, pos)
            val rdLen = readU16(dns, pos + 8)
            pos += 10
            if (pos + rdLen > end) break
            if (rType == 1 && rdLen == 4) {
                val b0 = dns[pos].toInt() and 0xFF
                val b1 = dns[pos + 1].toInt() and 0xFF
                val b2 = dns[pos + 2].toInt() and 0xFF
                val b3 = dns[pos + 3].toInt() and 0xFF
                ips.add("$b0.$b1.$b2.$b3")
            }
            pos += rdLen
        }
        return qname to ips
    }

    private fun onesComplementSum(buf: ByteArray, start: Int, length: Int, initialSum: Long = 0L): Long {
        var sum = initialSum
        var i = start
        val end = start + length
        while (i + 1 < end) {
            sum += (((buf[i].toInt() and 0xFF) shl 8) or (buf[i + 1].toInt() and 0xFF)).toLong()
            i += 2
        }
        if (i < end) {
            sum += ((buf[i].toInt() and 0xFF) shl 8).toLong()
        }
        return sum
    }

    private fun foldChecksum(rawSum: Long): Int {
        var sum = rawSum
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFFL) + (sum ushr 16)
        }
        return sum.inv().toInt() and 0xFFFF
    }

    fun computeIpv4HeaderChecksum(pkt: ByteArray, headerLen: Int = 20): Int {
        return foldChecksum(onesComplementSum(pkt, 0, headerLen))
    }

    fun computeUdpChecksum(srcIp: ByteArray, dstIp: ByteArray, udpSegment: ByteArray): Int {
        var sum = 0L
        sum = onesComplementSum(srcIp, 0, 4, sum)
        sum = onesComplementSum(dstIp, 0, 4, sum)
        sum += 17L // IPPROTO_UDP
        sum += udpSegment.size.toLong()
        sum = onesComplementSum(udpSegment, 0, udpSegment.size, sum)
        val cksum = foldChecksum(sum)
        return if (cksum == 0) 0xFFFF else cksum
    }

    fun buildIpv4UdpPacket(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray,
    ): ByteArray {
        require(srcIp.size == 4 && dstIp.size == 4) { "IPv4 addresses must be 4 bytes" }
        val udpLen = 8 + payload.size
        val totalLen = 20 + udpLen
        val pkt = ByteArray(totalLen)

        // IPv4 header (20 bytes)
        pkt[0] = 0x45.toByte() // Version 4, IHL 5
        pkt[1] = 0x00.toByte()
        writeU16(pkt, 2, totalLen)
        writeU16(pkt, 4, 0)
        writeU16(pkt, 6, 0x4000) // Don't Fragment
        pkt[8] = 64.toByte() // TTL
        pkt[9] = 17.toByte() // UDP
        writeU16(pkt, 10, 0)
        System.arraycopy(srcIp, 0, pkt, 12, 4)
        System.arraycopy(dstIp, 0, pkt, 16, 4)
        val ipCksum = computeIpv4HeaderChecksum(pkt, 20)
        writeU16(pkt, 10, ipCksum)

        // UDP header (8 bytes) + payload
        writeU16(pkt, 20, srcPort)
        writeU16(pkt, 22, dstPort)
        writeU16(pkt, 24, udpLen)
        writeU16(pkt, 26, 0)
        System.arraycopy(payload, 0, pkt, 28, payload.size)

        val udpSeg = pkt.copyOfRange(20, totalLen)
        val udpCksum = computeUdpChecksum(srcIp, dstIp, udpSeg)
        writeU16(pkt, 26, udpCksum)
        return pkt
    }
}
