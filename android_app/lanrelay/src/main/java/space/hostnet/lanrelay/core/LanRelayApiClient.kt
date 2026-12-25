package space.hostnet.lanrelay.core

import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException
import java.util.concurrent.TimeUnit

data class RelayGroup(
    val id: String,
    val name: String,
    val mode: String,
    val distance: Int = 10,
)

data class RelayPeer(
    val deviceId: String,
    val hostname: String,
    val virtualIp: String,
    val pubKey: String,
    val online: Boolean,
    val isGateway: Boolean,
    val groupIds: List<String>,
)

data class VrfRouteRule(
    val kind: String,
    val target: String,
    val primaryDeviceId: String,
    val primaryIp: String,
    val backupIp: String,
    val local: Boolean = false,
    val groupDistance: Int = 10,
)

data class DeviceRelayConfig(
    val virtualIp: String,
    val groups: List<RelayGroup>,
    val peers: List<RelayPeer>,
    val vrfRoutes: List<VrfRouteRule>,
    val bypassDomains: List<String>,
)

class LanRelayApiException(message: String) : IOException(message)

class LanRelayApiClient(
    private val baseUrl: String = RelayConfig.RELAY_BASE_URL,
    private val token: String = RelayConfig.RELAY_TOKEN,
) {
    private val jsonType = "application/json; charset=utf-8".toMediaType()
    private val client = OkHttpClient.Builder()
        .connectTimeout(7, TimeUnit.SECONDS)
        .readTimeout(10, TimeUnit.SECONDS)
        .writeTimeout(10, TimeUnit.SECONDS)
        .build()

    private fun request(method: String, path: String, payload: JSONObject? = null): JSONObject {
        val url = baseUrl.trimEnd('/') + path
        val body = payload?.toString()?.toRequestBody(jsonType)
        val req = Request.Builder()
            .url(url)
            .header("X-Relay-Token", token)
            .header("Accept", "application/json")
            .method(method, body)
            .build()

        client.newCall(req).execute().use { resp ->
            val raw = resp.body?.string().orEmpty()
            val obj = try {
                JSONObject(raw)
            } catch (e: Exception) {
                throw LanRelayApiException("Invalid server response (${resp.code})")
            }
            if (!resp.isSuccessful || !obj.optBoolean("ok", false)) {
                throw LanRelayApiException(obj.optString("error", "HTTP ${resp.code}"))
            }
            return obj
        }
    }

    fun registerDeviceKey(
        deviceId: String,
        pubKeyB64: String,
        hostname: String,
        localIp: String,
        isGateway: Boolean = false,
    ): String {
        val dev = deviceId.filter { it.isDigit() }
        val payload = JSONObject().apply {
            put("pub_key", pubKeyB64)
            put("hostname", hostname)
            put("local_ip", localIp)
            put("is_gateway", isGateway)
        }
        val resp = request("POST", "/lanrelay/device/$dev/key", payload)
        return resp.optJSONObject("device")?.optString("virtual_ip").orEmpty()
    }

    fun getDeviceConfig(deviceId: String): DeviceRelayConfig {
        val dev = deviceId.filter { it.isDigit() }
        val resp = request("GET", "/lanrelay/device/$dev/config")
        val cfg = resp.optJSONObject("config") ?: JSONObject()

        val groups = parseGroups(cfg.optJSONArray("groups"))
        val peers = parsePeers(cfg.optJSONArray("peers"))
        val routes = parseRoutes(cfg.optJSONArray("vrf_routes"))
        val bypass = ArrayList<String>()
        val bypassArr = cfg.optJSONArray("bypass_domains")
        if (bypassArr != null) {
            for (i in 0 until bypassArr.length()) {
                val s = bypassArr.optString(i).trim()
                if (s.isNotEmpty()) bypass.add(s)
            }
        }
        return DeviceRelayConfig(
            virtualIp = cfg.optString("virtual_ip").trim(),
            groups = groups,
            peers = peers,
            vrfRoutes = routes,
            bypassDomains = bypass,
        )
    }

    fun joinGroup(deviceId: String, joinCode: String, role: String = "member"): JSONObject {
        val dev = deviceId.filter { it.isDigit() }
        val payload = JSONObject().apply {
            put("device_id", dev)
            put("join_code", joinCode.trim().uppercase())
            put("role", role)
        }
        return request("POST", "/lanrelay/join", payload)
    }

    fun leaveGroup(deviceId: String, groupId: String): JSONObject {
        val dev = deviceId.filter { it.isDigit() }
        val payload = JSONObject().apply {
            put("device_id", dev)
            put("group_id", groupId)
        }
        return request("POST", "/lanrelay/leave", payload)
    }

    companion object {
        private fun parseGroups(arr: JSONArray?): List<RelayGroup> {
            val out = ArrayList<RelayGroup>()
            if (arr == null) return out
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                val id = o.optString("id").trim()
                if (id.isEmpty()) continue
                out.add(
                    RelayGroup(
                        id = id,
                        name = o.optString("name", id),
                        mode = o.optString("mode", "mesh"),
                        distance = o.optInt("distance", 10).coerceIn(1, 255),
                    )
                )
            }
            return out
        }

        private fun parsePeers(arr: JSONArray?): List<RelayPeer> {
            val out = ArrayList<RelayPeer>()
            if (arr == null) return out
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                val gids = ArrayList<String>()
                val ga = o.optJSONArray("group_ids")
                if (ga != null) {
                    for (j in 0 until ga.length()) {
                        val g = ga.optString(j).trim()
                        if (g.isNotEmpty()) gids.add(g)
                    }
                }
                val devId = o.optString("device_id").trim()
                out.add(
                    RelayPeer(
                        deviceId = devId,
                        hostname = o.optString("hostname", devId).ifBlank { devId },
                        virtualIp = o.optString("virtual_ip").trim(),
                        pubKey = o.optString("pub_key").trim(),
                        online = o.optBoolean("online", false),
                        isGateway = o.optBoolean("is_gateway", false),
                        groupIds = gids,
                    )
                )
            }
            return out
        }

        private fun parseRoutes(arr: JSONArray?): List<VrfRouteRule> {
            val out = ArrayList<VrfRouteRule>()
            if (arr == null) return out
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                val kind = o.optString("kind").trim().lowercase()
                val target = o.optString("target").trim()
                if (kind.isEmpty() || target.isEmpty()) continue
                out.add(
                    VrfRouteRule(
                        kind = kind,
                        target = target,
                        primaryDeviceId = o.optString("primary_device_id").trim(),
                        primaryIp = o.optString("primary_ip").trim(),
                        backupIp = o.optString("backup_ip").trim(),
                        groupDistance = o.optInt("group_distance", 10).coerceIn(1, 255),
                    )
                )
            }
            return out
        }
    }
}
