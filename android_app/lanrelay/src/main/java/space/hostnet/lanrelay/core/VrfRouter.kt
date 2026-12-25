package space.hostnet.lanrelay.core

import java.util.Locale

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
 * Mirrors Python `landesk.fqdn_dns.VrfRouterTable` with mobile Exit Node override,
 * bypass guard (*.hostnet.space), domain/wildcard rules, and dynamic /32 IP mappings.
 */
class VrfRouter(selfDeviceId: String = "") {
    private val selfId = selfDeviceId.filter { it.isDigit() }
    private val lock = Any()
    private var subnetRoutes: List<SubnetEntry> = emptyList()
    private var domainRoutes: List<VrfRouteRule> = emptyList()
    private var domainRulesSig: Set<String> = emptySet()
    private val domainIpNextHop = LinkedHashMap<String, String>()
    private var bypassDomains: List<String> = DEFAULT_BYPASS_DOMAINS
    private var exitRoutes: List<VrfRouteRule> = emptyList()
    private var onlineByIp: Map<String, Boolean> = emptyMap()
    private var peerIps: Set<String> = emptySet()
    private var exitNodeMode: String = "auto"

    fun setExitNodeMode(mode: String) {
        synchronized(lock) {
            exitNodeMode = mode.ifBlank { "off" }
        }
    }

    fun getExitNodeMode(): String = synchronized(lock) { exitNodeMode }

    fun update(
        routes: List<VrfRouteRule>,
        peers: List<RelayPeer>,
        bypassDomains: List<String> = DEFAULT_BYPASS_DOMAINS,
    ) {
        val onlineMap = HashMap<String, Boolean>()
        val validIps = HashSet<String>()
        for (p in peers) {
            if (p.virtualIp.isNotEmpty()) {
                onlineMap[p.virtualIp] = p.online
                if (p.pubKey.isNotEmpty()) validIps.add(p.virtualIp)
            }
        }

        val bypassList = ArrayList<String>(DEFAULT_BYPASS_DOMAINS)
        for (bd in bypassDomains) {
            val norm = normalizeDomain(bd) ?: continue
            if (norm !in bypassList) bypassList.add(norm)
        }

        val subs = ArrayList<SubnetEntry>()
        val doms = ArrayList<VrfRouteRule>()
        val newSig = HashSet<String>()
        val exits = ArrayList<VrfRouteRule>()
        for (rt in routes) {
            val gd = rt.groupDistance.coerceIn(1, 255)
            val normRt = rt.copy(groupDistance = gd)
            when (normRt.kind) {
                "subnet" -> {
                    parseCidr(normRt.target)?.let { (netAddr, netInt, maskInt, prefix) ->
                        subs.add(SubnetEntry(normRt.target, netAddr, netInt, maskInt, prefix, normRt))
                    }
                }
                "domain" -> {
                    val norm = normalizeDomain(normRt.target) ?: continue
                    val normalized = normRt.copy(target = norm)
                    doms.add(normalized)
                    newSig.add("${normalized.target}|${normalized.primaryIp}|${normalized.backupIp}|$gd")
                }
                "exit" -> {
                    if (selfId.isNotEmpty() && normRt.primaryDeviceId == selfId) continue
                    exits.add(normRt)
                }
            }
        }
        // Longest prefix match first, then lowest groupDistance
        subs.sortWith(compareByDescending<SubnetEntry> { it.prefixLen }.thenBy { it.rule.groupDistance })
        // Exact domains before wildcards, then lowest groupDistance
        doms.sortWith(compareBy<VrfRouteRule> { if (it.target.startsWith("*.")) 1 else 0 }.thenBy { it.groupDistance }.thenBy { it.target })
        // Exit nodes ordered by lowest groupDistance
        exits.sortBy { it.groupDistance }

        synchronized(lock) {
            subnetRoutes = subs
            domainRoutes = doms
            if (newSig != domainRulesSig) {
                domainIpNextHop.clear()
                domainRulesSig = newSig
            }
            this.bypassDomains = bypassList
            exitRoutes = exits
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

    private fun pickBestRouteLocked(candidates: List<VrfRouteRule>): Pair<String, Boolean> {
        if (candidates.isEmpty()) return "" to false
        for (rt in candidates) {
            val p = rt.primaryIp
            val b = rt.backupIp
            if (p.isNotEmpty() && (onlineByIp[p] ?: true)) return p to false
            if (b.isNotEmpty() && (onlineByIp[b] == true)) return b to true
        }
        return pickNextHopLocked(candidates[0])
    }

    private fun isBypassedLocked(domain: String): Boolean {
        for (pat in bypassDomains) {
            if (matchDomainPattern(domain, pat)) return true
        }
        return false
    }

    fun hasDomainRoutes(): Boolean = synchronized(lock) { domainRoutes.isNotEmpty() }

    fun getBypassDomains(): List<String> = synchronized(lock) { ArrayList(bypassDomains) }

    fun staticDomainTargets(): List<Pair<String, String>> {
        synchronized(lock) {
            val byTarget = LinkedHashMap<String, MutableList<VrfRouteRule>>()
            for (rt in domainRoutes) {
                val target = rt.target
                if (target.startsWith("*.")) continue
                if (isBypassedLocked(target)) continue
                byTarget.getOrPut(target) { ArrayList() }.add(rt)
            }
            val out = ArrayList<Pair<String, String>>()
            for ((target, candidates) in byTarget) {
                val nh = pickBestRouteLocked(candidates).first
                if (nh.isNotEmpty()) out.add(target to nh)
            }
            return out
        }
    }

    fun resolveDomainRoute(domain: String): RouteDecision {
        val d = domain.trim().lowercase(Locale.US).trimEnd('.')
        if (d.isEmpty()) return RouteDecision(action = "direct")
        synchronized(lock) {
            if (isBypassedLocked(d)) {
                return RouteDecision(action = "direct", kind = "bypass")
            }
            val exactHits = domainRoutes.filter { !it.target.startsWith("*.") && matchDomainPattern(d, it.target) }
            val wildHits = domainRoutes.filter { it.target.startsWith("*.") && matchDomainPattern(d, it.target) }
            val hits = if (exactHits.isNotEmpty()) exactHits else wildHits
            if (hits.isNotEmpty()) {
                val (nh, failover) = pickBestRouteLocked(hits)
                if (nh.isNotEmpty()) {
                    return RouteDecision("tunnel", "domain", nh, failover)
                }
            }
            when (exitNodeMode) {
                "off" -> return RouteDecision(action = "direct")
                "auto" -> {
                    val (nh, failover) = pickBestRouteLocked(exitRoutes)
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

    fun registerDomainIps(ips: List<String>, nextHop: String): Boolean {
        val nh = nextHop.trim()
        if (nh.isEmpty() || ipv4ToLong(nh) == null) return false
        var changed = false
        synchronized(lock) {
            for (raw in ips) {
                val ip = raw.trim()
                if (ipv4ToLong(ip) == null) continue
                if (isInLanRelayCidr(ip)) continue
                val prev = domainIpNextHop[ip]
                if (prev != nh) {
                    domainIpNextHop[ip] = nh
                    changed = true
                }
            }
        }
        return changed
    }

    fun domainHostRoutes(): List<Pair<String, Int>> {
        synchronized(lock) {
            return domainIpNextHop.keys.sorted().map { it to 32 }
        }
    }

    fun domainResolvedIpsForHop(nextHop: String): List<String> {
        synchronized(lock) {
            return domainIpNextHop.entries.filter { it.value == nextHop }.map { it.key }.sorted()
        }
    }

    fun activeExitNextHop(): String {
        synchronized(lock) {
            return when (exitNodeMode) {
                "off" -> ""
                "auto" -> pickBestRouteLocked(exitRoutes).first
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
        val cleanIp = ipStr.trim()
        val ipLong = ipv4ToLong(cleanIp) ?: return RouteDecision(action = "direct")
        synchronized(lock) {
            val domHop = domainIpNextHop[cleanIp]
            if (!domHop.isNullOrEmpty()) {
                return RouteDecision("tunnel", "domain", domHop, false)
            }
            val subHits = ArrayList<VrfRouteRule>()
            var bestPrefix = -1
            for (sub in subnetRoutes) {
                if ((ipLong and sub.maskInt) == sub.networkInt) {
                    if (bestPrefix < 0) bestPrefix = sub.prefixLen
                    if (sub.prefixLen == bestPrefix) {
                        subHits.add(sub.rule)
                    } else {
                        break
                    }
                }
            }
            if (subHits.isNotEmpty()) {
                val (nh, failover) = pickBestRouteLocked(subHits)
                if (nh.isNotEmpty()) {
                    return RouteDecision("tunnel", "subnet", nh, failover)
                }
            }
            when (exitNodeMode) {
                "off" -> return RouteDecision(action = "direct")
                "auto" -> {
                    val (nh, failover) = pickBestRouteLocked(exitRoutes)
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
        val DEFAULT_BYPASS_DOMAINS = listOf("*.hostnet.space")
        private val DOMAIN_LABEL_REGEX = Regex("^[a-z0-9]([a-z0-9-]*[a-z0-9])?$")

        fun normalizeSubnet(raw: String): String? {
            val q = parseCidr(raw.trim()) ?: return null
            return "${q.networkAddr}/${q.prefixLen}"
        }

        fun normalizeDomain(raw: String): String? {
            var s = raw.trim().lowercase(Locale.US)
            if (s.isEmpty()) return null
            if (s.startsWith("http://")) s = s.substring(7)
            else if (s.startsWith("https://")) s = s.substring(8)
            val slash = s.indexOf('/')
            if (slash >= 0) s = s.substring(0, slash)
            val qm = s.indexOf('?')
            if (qm >= 0) s = s.substring(0, qm)
            val colon = s.indexOf(':')
            if (colon >= 0) s = s.substring(0, colon)
            s = s.trim().trimEnd('.')
            if (s.isEmpty() || s.contains(' ')) return null
            val wildcard = s.startsWith("*.")
            val body = if (wildcard) s.substring(2) else s
            if (body.isEmpty() || !body.contains('.') || body.startsWith(".") || body.contains("..")) return null
            val labels = body.split('.')
            for (lbl in labels) {
                if (lbl.isEmpty() || lbl.length > 63 || !DOMAIN_LABEL_REGEX.matches(lbl)) return null
            }
            return if (wildcard) "*.$body" else body
        }

        fun matchDomainPattern(domain: String, pattern: String): Boolean {
            val d = domain.trim().lowercase(Locale.US).trimEnd('.')
            val p = pattern.trim().lowercase(Locale.US).trimEnd('.')
            if (d.isEmpty() || p.isEmpty()) return false
            return if (p.startsWith("*.")) {
                val suffix = p.substring(2)
                suffix.isNotEmpty() && (d == suffix || d.endsWith(".$suffix"))
            } else {
                d == p
            }
        }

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
