package space.hostnet.lanrelay.core

import java.text.SimpleDateFormat
import java.util.ArrayDeque
import java.util.Date
import java.util.Locale

data class BlockedEntry(
    val ts: String,
    val dir: String,
    val peer: String,
    val proto: String,
    val port: Int,
    val reason: String,
)

data class FirewallStats(
    val enabled: Boolean,
    val defaultIn: String,
    val allowIcmp: Boolean,
    val allowedIn: Long,
    val blockedIn: Long,
    val allowedOut: Long,
    val blockedOut: Long,
    val recentBlocked: List<BlockedEntry>,
)

data class ParsedIpv4(
    val srcIp: String,
    val dstIp: String,
    val proto: String,
    val srcPort: Int,
    val dstPort: Int,
    val isSynOnly: Boolean,
)

/**
 * Lightweight stateful IPv4 firewall matching Python `landesk.lanrelay_fw.LanRelayFirewall`.
 */
class LanRelayFirewall(
    enabled: Boolean = true,
    defaultIn: String = "allow",
    allowIcmp: Boolean = true,
) {
    private val lock = Any()
    private var enabledFlag: Boolean = enabled
    private var defaultInPolicy: String = if (defaultIn.lowercase() == "deny") "deny" else "allow"
    private var allowIcmpFlag: Boolean = allowIcmp

    private val flows = HashMap<String, Long>()
    private var lastGcMs: Long = 0L
    private var allowedIn: Long = 0L
    private var blockedIn: Long = 0L
    private var allowedOut: Long = 0L
    private var blockedOut: Long = 0L
    private val recentBlocked = ArrayDeque<BlockedEntry>(MAX_RECENT)
    private val timeFmt = SimpleDateFormat("HH:mm:ss", Locale.US)

    fun configure(enabled: Boolean, defaultIn: String, allowIcmp: Boolean) {
        synchronized(lock) {
            enabledFlag = enabled
            defaultInPolicy = if (defaultIn.lowercase() == "deny") "deny" else "allow"
            allowIcmpFlag = allowIcmp
        }
    }

    fun applyPreset(preset: String) {
        synchronized(lock) {
            when (preset.lowercase()) {
                "open" -> {
                    defaultInPolicy = "allow"
                    allowIcmpFlag = true
                }
                "strict" -> {
                    defaultInPolicy = "deny"
                    allowIcmpFlag = true
                }
                "stealth" -> {
                    defaultInPolicy = "deny"
                    allowIcmpFlag = false
                }
            }
        }
    }

    fun stats(): FirewallStats {
        synchronized(lock) {
            return FirewallStats(
                enabled = enabledFlag,
                defaultIn = defaultInPolicy,
                allowIcmp = allowIcmpFlag,
                allowedIn = allowedIn,
                blockedIn = blockedIn,
                allowedOut = allowedOut,
                blockedOut = blockedOut,
                recentBlocked = recentBlocked.toList(),
            )
        }
    }

    private fun gcFlowsLocked(nowMs: Long) {
        if (nowMs - lastGcMs < 30_000L) return
        lastGcMs = nowMs
        val cutoff = nowMs - FLOW_TTL_MS
        val it = flows.entries.iterator()
        while (it.hasNext()) {
            if (it.next().value < cutoff) it.remove()
        }
    }

    private fun recordBlockLocked(dir: String, peer: String, proto: String, port: Int, reason: String) {
        if (dir == "in") blockedIn++ else blockedOut++
        if (recentBlocked.size >= MAX_RECENT) recentBlocked.removeLast()
        recentBlocked.addFirst(
            BlockedEntry(
                ts = timeFmt.format(Date()),
                dir = dir,
                peer = peer,
                proto = proto,
                port = port,
                reason = reason,
            )
        )
    }

    fun checkPacket(pkt: ByteArray, length: Int, direction: String, nowMs: Long = System.currentTimeMillis()): Boolean {
        val dir = if (direction == "out") "out" else "in"
        synchronized(lock) {
            if (!enabledFlag) {
                if (dir == "in") allowedIn++ else allowedOut++
                return true
            }
            val parsed = parseIpv4Packet(pkt, length)
            if (parsed == null) {
                recordBlockLocked(dir, "?", "non-ipv4", 0, "invalid")
                return false
            }
            gcFlowsLocked(nowMs)

            if (dir == "out") {
                if ((parsed.proto == "tcp" || parsed.proto == "udp") && parsed.srcPort > 0 && parsed.dstPort > 0) {
                    val key = "${parsed.proto}:${parsed.srcPort}->${parsed.dstIp}:${parsed.dstPort}"
                    flows[key] = nowMs
                }
                allowedOut++
                return true
            }

            // Stateful return-traffic check for outbound flows initiated by this phone
            if ((parsed.proto == "tcp" || parsed.proto == "udp") && !parsed.isSynOnly) {
                val revKey = "${parsed.proto}:${parsed.dstPort}->${parsed.srcIp}:${parsed.srcPort}"
                val ts = flows[revKey]
                if (ts != null && (nowMs - ts) <= FLOW_TTL_MS) {
                    flows[revKey] = nowMs
                    allowedIn++
                    return true
                }
            }

            if (parsed.proto == "icmp") {
                return if (allowIcmpFlag) {
                    allowedIn++
                    true
                } else {
                    recordBlockLocked("in", parsed.srcIp, "icmp", 0, "icmp_blocked")
                    false
                }
            }

            return if (defaultInPolicy == "allow") {
                allowedIn++
                true
            } else {
                recordBlockLocked("in", parsed.srcIp, parsed.proto, parsed.dstPort, "default_deny")
                false
            }
        }
    }

    companion object {
        private const val FLOW_TTL_MS = 120_000L
        private const val MAX_RECENT = 30

        fun parseIpv4Packet(pkt: ByteArray, length: Int = pkt.size): ParsedIpv4? {
            if (length < 20 || pkt.size < length) return null
            val version = (pkt[0].toInt() and 0xF0) ushr 4
            if (version != 4) return null
            val ihl = (pkt[0].toInt() and 0x0F) * 4
            if (ihl < 20 || length < ihl) return null

            val protoNum = pkt[9].toInt() and 0xFF
            val proto = when (protoNum) {
                1 -> "icmp"
                6 -> "tcp"
                17 -> "udp"
                else -> "ip:$protoNum"
            }
            val srcIp = "${pkt[12].toInt() and 0xFF}.${pkt[13].toInt() and 0xFF}.${pkt[14].toInt() and 0xFF}.${pkt[15].toInt() and 0xFF}"
            val dstIp = "${pkt[16].toInt() and 0xFF}.${pkt[17].toInt() and 0xFF}.${pkt[18].toInt() and 0xFF}.${pkt[19].toInt() and 0xFF}"
            var srcPort = 0
            var dstPort = 0
            var isSynOnly = false
            if ((proto == "tcp" || proto == "udp") && length >= ihl + 4) {
                srcPort = ((pkt[ihl].toInt() and 0xFF) shl 8) or (pkt[ihl + 1].toInt() and 0xFF)
                dstPort = ((pkt[ihl + 2].toInt() and 0xFF) shl 8) or (pkt[ihl + 3].toInt() and 0xFF)
                if (proto == "tcp" && length >= ihl + 14) {
                    val flags = pkt[ihl + 13].toInt() and 0xFF
                    isSynOnly = (flags and 0x02) != 0 && (flags and 0x10) == 0
                }
            }
            return ParsedIpv4(srcIp, dstIp, proto, srcPort, dstPort, isSynOnly)
        }
    }
}
