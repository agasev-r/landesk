package space.hostnet.landesk.core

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
import java.util.UUID

object AppConfig {
    const val APP_NAME = "LanDesk"
    const val APP_VERSION = "2.1.0-android"
    const val DEFAULT_PORT = 5980
    const val RELAY_URL = "https://relay.hostnet.space/relay.php"
    const val API_URL = "https://desk.hostnet.space/api.php"
    const val RELAY_TOKEN = "1eed8f958d5b1d08af3f90857c4301ac"
}

data class ContactItem(
    val id: String = UUID.randomUUID().toString(),
    val name: String,
    val host: String,
    val port: Int = AppConfig.DEFAULT_PORT,
    val password: String = "",
    val group: String = "Загальні",
    val notes: String = "",
    val lastConnected: String = "",
) {
    val isShared: Boolean
        get() = id.startsWith("shared:") || group.startsWith("🤝")

    fun toJson(): JSONObject = JSONObject().apply {
        put("id", id)
        put("name", name)
        put("host", host)
        put("port", port)
        put("password", password)
        put("group", group)
        put("notes", notes)
        put("last_connected", lastConnected)
    }

    companion object {
        fun fromJson(o: JSONObject): ContactItem = ContactItem(
            id = o.optString("id", UUID.randomUUID().toString()),
            name = o.optString("name", o.optString("host", "")),
            host = o.optString("host", ""),
            port = o.optInt("port", AppConfig.DEFAULT_PORT),
            password = o.optString("password", ""),
            group = o.optString("group", "Загальні"),
            notes = o.optString("notes", ""),
            lastConnected = o.optString("last_connected", ""),
        )
    }
}

object NetUtil {
    private val NINE_DIGITS = Regex("^\\d{9}$")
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
            val raw = "LanDesk-AndroidID-v1:$aid|${Build.BRAND}|${Build.HARDWARE}|${Build.MODEL}"
            val digest = MessageDigest.getInstance("SHA-256").digest(raw.toByteArray(Charsets.UTF_8))
            val num = BigInteger(1, digest.copyOfRange(0, 8))
                .mod(BigInteger.valueOf(900_000_000L))
                .toLong() + 100_000_000L
            String.format(java.util.Locale.US, "%09d", num)
        } catch (_: Exception) {
            ""
        }
    }

    fun generateDynamicPin(): String {
        return String.format(java.util.Locale.US, "%04d", RNG.nextInt(10000))
    }

    fun formatDeviceId(raw: String): String {
        val digits = raw.filter { it.isDigit() }
        return if (digits.length == 9) {
            "${digits.substring(0, 3)} ${digits.substring(3, 6)} ${digits.substring(6, 9)}"
        } else {
            raw.trim()
        }
    }

    fun formatPin(pin: String): String {
        return if (pin.length == 4 && pin.all { it.isDigit() }) {
            pin.toCharArray().joinToString(" ")
        } else {
            pin
        }
    }

    fun parseRelayRoomId(input: String): String? {
        val s = input.trim()
        if (s.isEmpty()) return null
        val cleaned = if (s.startsWith("relay:", ignoreCase = true)) s.substring(6).trim() else s
        val compact = cleaned.replace(Regex("[\\s-]+"), "")
        if (NINE_DIGITS.matches(compact)) return compact
        if (s.startsWith("relay:", ignoreCase = true) && compact.length >= 2) return compact
        return null
    }

    fun parseHostPort(input: String, defaultPort: Int = AppConfig.DEFAULT_PORT): Pair<String, Int> {
        val s = input.trim()
        if (s.isEmpty()) throw IllegalArgumentException("Address is empty")
        val colon = s.lastIndexOf(':')
        if (colon > 0 && colon < s.length - 1) {
            val host = s.substring(0, colon).trim()
            val port = s.substring(colon + 1).trim().toIntOrNull()
                ?: throw IllegalArgumentException("Invalid port")
            if (port !in 1..65535) throw IllegalArgumentException("Invalid port: $port")
            return host to port
        }
        return s to defaultPort
    }

    fun getLocalIpAddress(): String {
        try {
            val interfaces = NetworkInterface.getNetworkInterfaces()
            while (interfaces.hasMoreElements()) {
                val nif = interfaces.nextElement()
                if (!nif.isUp || nif.isLoopback) continue
                val addrs = nif.inetAddresses
                while (addrs.hasMoreElements()) {
                    val addr = addrs.nextElement()
                    if (addr is Inet4Address && !addr.isLoopbackAddress && !addr.isLinkLocalAddress) {
                        val ip = addr.hostAddress ?: continue
                        if (ip.startsWith("192.168.") || ip.startsWith("10.") || ip.startsWith("172.")) {
                            return ip
                        }
                    }
                }
            }
        } catch (_: Exception) {
        }
        return "127.0.0.1"
    }
}

class AppPrefs(context: Context) {
    private val appContext: Context = context.applicationContext
    private val sp: SharedPreferences = appContext.getSharedPreferences("landesk_prefs", Context.MODE_PRIVATE)

    var deviceId: String
        get() {
            val src = sp.getString("id_source", "hardware") ?: "hardware"
            var id = sp.getString("device_id", null)
            if (src != "custom") {
                val hwId = NetUtil.deriveAndroidDeviceId(appContext)
                if (hwId.length == 9) {
                    if (id != hwId) {
                        sp.edit().putString("device_id", hwId).putString("id_source", "hardware").apply()
                    }
                    return hwId
                }
            }
            if (id.isNullOrBlank() || id.length != 9) {
                id = NetUtil.generateDeviceId()
                sp.edit().putString("device_id", id).putString("id_source", "hardware").apply()
            }
            return id
        }
        set(value) {
            val digits = value.filter { it.isDigit() }.take(9)
            val hwId = NetUtil.deriveAndroidDeviceId(appContext)
            val src = if (hwId.length == 9 && digits == hwId) "hardware" else "custom"
            sp.edit().putString("device_id", digits).putString("id_source", src).apply()
        }

    var customPassword: String
        get() = sp.getString("custom_password", "") ?: ""
        set(value) = sp.edit().putString("custom_password", value).apply()

    var allowBothPasswords: Boolean
        get() = sp.getBoolean("allow_both_passwords", true)
        set(value) = sp.edit().putBoolean("allow_both_passwords", value).apply()

    var rotateOnDisconnect: Boolean
        get() = sp.getBoolean("rotate_on_disconnect", true)
        set(value) = sp.edit().putBoolean("rotate_on_disconnect", value).apply()

    var language: String
        get() = sp.getString("language", "uk") ?: "uk"
        set(value) = sp.edit().putString("language", if (value == "en") "en" else "uk").apply()

    var cloudToken: String
        get() = sp.getString("cloud_token", "") ?: ""
        set(value) = sp.edit().putString("cloud_token", value).apply()

    var cloudUsername: String
        get() = sp.getString("cloud_username", "") ?: ""
        set(value) = sp.edit().putString("cloud_username", value).apply()

    var cloudEmail: String
        get() = sp.getString("cloud_email", "") ?: ""
        set(value) = sp.edit().putString("cloud_email", value).apply()

    fun loadLocalContacts(): MutableList<ContactItem> {
        val raw = sp.getString("local_contacts", "[]") ?: "[]"
        val out = ArrayList<ContactItem>()
        try {
            val arr = JSONArray(raw)
            for (i in 0 until arr.length()) {
                out.add(ContactItem.fromJson(arr.getJSONObject(i)))
            }
        } catch (_: Exception) {
        }
        return out
    }

    fun saveLocalContacts(list: List<ContactItem>) {
        val arr = JSONArray()
        for (c in list) arr.put(c.toJson())
        sp.edit().putString("local_contacts", arr.toString()).apply()
    }

    fun loadHistory(): MutableList<ContactItem> {
        val raw = sp.getString("history", "[]") ?: "[]"
        val out = ArrayList<ContactItem>()
        try {
            val arr = JSONArray(raw)
            for (i in 0 until arr.length()) {
                out.add(ContactItem.fromJson(arr.getJSONObject(i)))
            }
        } catch (_: Exception) {
        }
        return out
    }

    fun recordHistory(host: String, port: Int, name: String, password: String) {
        val list = loadHistory()
        val key = host.replace(Regex("\\s+"), "")
        list.removeAll { it.host.replace(Regex("\\s+"), "") == key }
        list.add(
            0,
            ContactItem(
                id = "hist:${UUID.randomUUID()}",
                name = name.ifBlank { NetUtil.formatDeviceId(host) },
                host = host,
                port = port,
                password = password,
                group = "History",
                lastConnected = java.text.SimpleDateFormat("dd.MM HH:mm", java.util.Locale.US).format(java.util.Date()),
            )
        )
        val trimmed = list.take(30)
        val arr = JSONArray()
        for (c in trimmed) arr.put(c.toJson())
        sp.edit().putString("history", arr.toString()).apply()
    }

    fun clearHistory() {
        sp.edit().putString("history", "[]").apply()
    }
}
