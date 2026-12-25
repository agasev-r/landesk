package space.hostnet.lanrelay.core

data class SubnetEntry(
    val cidr: String,
    val networkAddr: String,
    val networkInt: Long,
    val maskInt: Long,
    val prefixLen: Int,
    val rule: VrfRouteRule,
)

data class RouteDecision(
    val action: String, // "tunnel" | "direct"
    val kind: String = "",
    val nextHop: String = "",
    val failover: Boolean = false,
)

/**
 * Mirrors Python `landesk.fqdn_dns.VrfRouterTable` with mobile Exit Node override:
 * - "off": private LAN (100.64.0.0/10) + VRF subnets only (no 0.0.0.0/0)
 * - "auto": use VRF exit route from web account with primary -> backup failover
 * - "<ip>": force 0.0.0.0/0 through that peer virtual IP
 */
class VrfRouter(selfDeviceId: String = "") {
    private val selfId = selfDeviceId.filter { it.isDigit() }
    private val lock = Any()
    private var subnetRoutes: List<SubnetEntry> = emptyList()
    private var exitRoute: VrfRouteRule? = null
    private var onlineByIp: Map<String, Boolean> = emptyMap()
    private var peerIps: Set<String> = emptySet()
    private var exitNodeMode: String = "auto"

    fun setExitNodeMode(mode: String) {
        synchronized(lock) {
            exitNodeMode = mode.ifBlank { "off" }
        }
    }

    fun getExitNodeMode(): String = synchronized(lock) { exitNodeMode }

    fun update(routes: List<VrfRouteRule>, peers: List<RelayPeer>) {
        val onlineMap = HashMap<String, Boolean>()
        val validIps = HashSet<String>()
        for (p in peers) {
            if (p.virtualIp.isNotEmpty()) {
                onlineMap[p.virtualIp] = p.online
                if (p.pubKey.isNotEmpty()) validIps.add(p.virtualIp)
            }
        }
        val subs = ArrayList<SubnetEntry>()
        var exitRt: VrfRouteRule? = null
        for (rt in routes) {
            when (rt.kind) {
                "subnet" -> {
                    parseCidr(rt.target)?.let { (netAddr, netInt, maskInt, prefix) ->
                        subs.add(SubnetEntry(rt.target, netAddr, netInt, maskInt, prefix, rt))
                    }
                }
                "exit" -> {
                    if (selfId.isNotEmpty() && rt.primaryDeviceId == selfId) continue
                    exitRt = rt
                }
            }
        }
        // Longest prefix match first
        subs.sortByDescending { it.prefixLen }

        synchronized(lock) {
            subnetRoutes = subs
            exitRoute = exitRt
            onlineByIp = onlineMap
            peerIps = validIps
        }
    }

    private fun pickNextHopLocked(rt: VrfRouteRule): Pair<String, Boolean> {
        val p = rt.primaryIp
        val b = rt.backupIp
        if (p.isNotEmpty() && (onlineByIp[p] ?: true)) return p to false
        if (b.isNotEmpty() && (onlineByIp[b] == true)) return b to true
        if (p.isNotEmpty()) return p to false
        if (b.isNotEmpty()) return b to true
        return "" to false
    }

    fun activeExitNextHop(): String {
        synchronized(lock) {
            return when (exitNodeMode) {
                "off" -> ""
                "auto" -> {
                    val rt = exitRoute ?: return ""
                    pickNextHopLocked(rt).first
                }
                else -> {
                    if (peerIps.isEmpty() || peerIps.contains(exitNodeMode)) exitNodeMode else ""
                }
            }
        }
    }

    fun subnetCidrs(): List<Pair<String, Int>> {
        synchronized(lock) {
            return subnetRoutes.map { it.networkAddr to it.prefixLen }
        }
    }

    fun resolveIpRoute(ipStr: String): RouteDecision {
        val ipLong = ipv4ToLong(ipStr) ?: return RouteDecision(action = "direct")
        synchronized(lock) {
            for (sub in subnetRoutes) {
                if ((ipLong and sub.maskInt) == sub.networkInt) {
                    val (nh, failover) = pickNextHopLocked(sub.rule)
                    if (nh.isNotEmpty()) {
                        return RouteDecision("tunnel", "subnet", nh, failover)
                    }
                }
            }
            when (exitNodeMode) {
                "off" -> return RouteDecision(action = "direct")
                "auto" -> {
                    val rt = exitRoute ?: return RouteDecision(action = "direct")
                    val (nh, failover) = pickNextHopLocked(rt)
                    if (nh.isNotEmpty()) return RouteDecision("tunnel", "exit", nh, failover)
                }
                else -> {
                    if (exitNodeMode.isNotEmpty() && (peerIps.isEmpty() || peerIps.contains(exitNodeMode))) {
                        return RouteDecision("tunnel", "exit", exitNodeMode, false)
                    }
                }
            }
            return RouteDecision(action = "direct")
        }
    }

    companion object {
        fun isInLanRelayCidr(ipStr: String): Boolean {
            val v = ipv4ToLong(ipStr) ?: return false
            // 100.64.0.0/10 => 100.64.0.0 .. 100.127.255.255
            val mask = 0xFFC00000L
            val net = (100L shl 24) or (64L shl 16)
            return (v and mask) == net
        }

        fun ipv4ToLong(ip: String): Long? {
            val parts = ip.trim().split('.')
            if (parts.size != 4) return null
            var out = 0L
            for (p in parts) {
                val n = p.toIntOrNull() ?: return null
                if (n !in 0..255) return null
                out = (out shl 8) or n.toLong()
            }
            return out
        }

        fun longToIpv4(v: Long): String {
            return "${(v shr 24) and 0xFF}.${(v shr 16) and 0xFF}.${(v shr 8) and 0xFF}.${v and 0xFF}"
        }

        fun parseCidr(cidr: String): Quad? {
            val slash = cidr.indexOf('/')
            val ipPart = (if (slash > 0) cidr.substring(0, slash) else cidr).trim()
            val prefix = if (slash > 0) cidr.substring(slash + 1).trim().toIntOrNull() ?: return null else 32
            if (prefix !in 0..32) return null
            val ipLong = ipv4ToLong(ipPart) ?: return null
            val mask = if (prefix == 0) 0L else (0xFFFFFFFFL shl (32 - prefix)) and 0xFFFFFFFFL
            val net = ipLong and mask
            return Quad(longToIpv4(net), net, mask, prefix)
        }

        data class Quad(val networkAddr: String, val networkInt: Long, val maskInt: Long, val prefixLen: Int)
    }
}
