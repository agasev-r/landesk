package space.hostnet.lanrelay.core

import android.annotation.SuppressLint
import android.content.Context
import android.content.SharedPreferences
import android.os.Build
import android.provider.Settings
import org.json.JSONArray
import org.json.JSONObject
import java.math.BigInteger
import java.net.Inet4Address
import java.net.NetworkInterface
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Locale

object RelayConfig {
    const val APP_NAME = "LanRelay"
    const val APP_VERSION = "2.3.0-android"
    const val RELAY_BASE_URL = "https://relay.hostnet.space"
    const val UDP_HOST = "relay.hostnet.space"
    const val UDP_PORT = 5981
    const val RELAY_TOKEN = "1eed8f958d5b1d08af3f90857c4301ac"
}

object NetHelper {
    private val RNG = SecureRandom()

    fun generateDeviceId(): String {
        val n = 100_000_000 + RNG.nextInt(900_000_000)
        return n.toString()
    }

    @SuppressLint("HardwareIds")
    fun deriveAndroidDeviceId(context: Context): String {
        return try {
            val aid = Settings.Secure.getString(context.contentResolver, Settings.Secure.ANDROID_ID)?.trim().orEmpty()
            if (aid.isBlank() || aid.equals("9774d56d682e549c", ignoreCase = true)) {
                return ""
            }
            val raw = "LanRelay-AndroidID-v1:$aid|${Build.BRAND}|${Build.HARDWARE}|${Build.MODEL}"
            val digest = MessageDigest.getInstance("SHA-256").digest(raw.toByteArray(Charsets.UTF_8))
            val num = BigInteger(1, digest.copyOfRange(0, 8))
                .mod(BigInteger.valueOf(900_000_000L))
                .toLong() + 100_000_000L
            String.format(Locale.US, "%09d", num)
        } catch (_: Exception) {
            ""
        }
    }

    fun formatDeviceId(raw: String): String {
        val digits = raw.filter { it.isDigit() }
        return if (digits.length == 9) {
            "${digits.substring(0, 3)} ${digits.substring(3, 6)} ${digits.substring(6, 9)}"
        } else {
            raw.trim()
        }
    }

    fun getDeviceHostname(): String {
        val m = Build.MODEL?.trim().orEmpty()
        val b = Build.BRAND?.trim().orEmpty()
        return when {
            m.isNotEmpty() && b.isNotEmpty() && !m.startsWith(b, ignoreCase = true) -> "$b $m"
            m.isNotEmpty() -> m
            else -> "Android"
        }
    }

    fun getLocalIpAddress(): String {
        try {
            val interfaces = NetworkInterface.getNetworkInterfaces()
            while (interfaces.hasMoreElements()) {
                val nif = interfaces.nextElement()
                if (!nif.isUp || nif.isLoopback) continue
                if (nif.name.startsWith("tun")) continue
                val addrs = nif.inetAddresses
                while (addrs.hasMoreElements()) {
                    val addr = addrs.nextElement()
                    if (addr is Inet4Address && !addr.isLoopbackAddress && !addr.isLinkLocalAddress) {
                        val ip = addr.hostAddress ?: continue
                        if (!ip.startsWith("100.")) {
                            return ip
                        }
                    }
                }
            }
        } catch (_: Exception) {
        }
        return "0.0.0.0"
    }

    fun formatBytes(bytes: Long): String {
        if (bytes < 1024L) return "$bytes B"
        val kb = bytes / 1024.0
        if (kb < 1024.0) return String.format(Locale.US, "%.1f KB", kb)
        val mb = kb / 1024.0
        if (mb < 1024.0) return String.format(Locale.US, "%.1f MB", mb)
        return String.format(Locale.US, "%.2f GB", mb / 1024.0)
    }
}

class RelayPrefs(context: Context) {
    private val appContext: Context = context.applicationContext
    private val sp: SharedPreferences = appContext.getSharedPreferences("lanrelay_prefs", Context.MODE_PRIVATE)

    var deviceId: String
        get() {
            val hwId = NetHelper.deriveAndroidDeviceId(appContext)
            if (hwId.length == 9) {
                val cur = sp.getString("device_id", null)
                if (cur != hwId) {
                    sp.edit().putString("device_id", hwId).apply()
                }
                return hwId
            }
            var id = sp.getString("device_id", null)
            if (id.isNullOrBlank() || id.length != 9) {
                id = NetHelper.generateDeviceId()
                sp.edit().putString("device_id", id).apply()
            }
            return id
        }
        set(value) {
            sp.edit().putString("device_id", value.filter { it.isDigit() }.take(9)).apply()
        }

    fun loadOrCreateCrypto(): PeerCrypto {
        val saved = sp.getString("x25519_priv_b64", null)
        val crypto = PeerCrypto.fromPrivateKeyB64(saved)
        if (saved.isNullOrBlank()) {
            sp.edit().putString("x25519_priv_b64", crypto.privateKeyB64()).apply()
        }
        return crypto
    }

    var language: String
        get() = sp.getString("language", "uk") ?: "uk"
        set(value) = sp.edit().putString("language", if (value == "en") "en" else "uk").apply()

    var virtualIp: String
        get() = sp.getString("virtual_ip", "") ?: ""
        set(value) = sp.edit().putString("virtual_ip", value).apply()

    /**
     * Exit Node mode:
     * - "off": private LAN 100.64.0.0/10 (+ VRF subnets) only
     * - "auto": follow VRF exit route from web account (primary -> backup failover)
     * - "<ip>": route all internet (0.0.0.0/0) through the specified peer virtual IP
     */
    var exitNodeMode: String
        get() = sp.getString("exit_node_mode", "auto") ?: "auto"
        set(value) = sp.edit().putString("exit_node_mode", value.ifBlank { "off" }).apply()

    var fwEnabled: Boolean
        get() = sp.getBoolean("fw_enabled", true)
        set(value) = sp.edit().putBoolean("fw_enabled", value).apply()

    var fwDefaultIn: String
        get() = sp.getString("fw_default_in", "allow") ?: "allow"
        set(value) = sp.edit().putString("fw_default_in", if (value == "deny") "deny" else "allow").apply()

    var fwAllowIcmp: Boolean
        get() = sp.getBoolean("fw_allow_icmp", true)
        set(value) = sp.edit().putBoolean("fw_allow_icmp", value).apply()

    var localRoutes: List<VrfRouteRule>
        get() {
            val raw = sp.getString("local_routes_json", null) ?: return emptyList()
            return try {
                val arr = JSONArray(raw)
                val out = ArrayList<VrfRouteRule>()
                for (i in 0 until arr.length()) {
                    val o = arr.optJSONObject(i) ?: continue
                    val kind = o.optString("kind").trim().lowercase(Locale.US)
                    val target = o.optString("target").trim()
                    val pip = o.optString("primary_ip").trim()
                    if (kind !in setOf("subnet", "domain") || target.isEmpty() || pip.isEmpty()) continue
                    out.add(
                        VrfRouteRule(
                            kind = kind,
                            target = target,
                            primaryDeviceId = "",
                            primaryIp = pip,
                            backupIp = "",
                            local = true,
                        )
                    )
                }
                out
            } catch (_: Exception) {
                emptyList()
            }
        }
        set(value) {
            val arr = JSONArray()
            for (rt in value) {
                val kind = rt.kind.trim().lowercase(Locale.US)
                val target = rt.target.trim()
                val pip = rt.primaryIp.trim()
                if (kind !in setOf("subnet", "domain") || target.isEmpty() || pip.isEmpty()) continue
                val o = JSONObject().apply {
                    put("kind", kind)
                    put("target", target)
                    put("primary_ip", pip)
                }
                arr.put(o)
            }
            sp.edit().putString("local_routes_json", arr.toString()).apply()
        }
}
