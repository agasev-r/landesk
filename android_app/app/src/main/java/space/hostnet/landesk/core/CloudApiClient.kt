package space.hostnet.landesk.core

import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import java.util.concurrent.TimeUnit

class CloudApiException(message: String, val status: Int = 0) : Exception(message)

data class CloudBook(
    val groups: List<String>,
    val contacts: List<ContactItem>,
)

data class LoginResult(
    val userToken: String,
    val username: String,
    val email: String,
    val book: CloudBook,
)

/**
 * HTTPS client for `https://desk.hostnet.space/api.php` and online status checks.
 */
class CloudApiClient(
    private val apiUrl: String = AppConfig.API_URL,
    private val relayUrl: String = AppConfig.RELAY_URL,
    private val relayToken: String = AppConfig.RELAY_TOKEN,
) {
    private val jsonMedia = "application/json; charset=utf-8".toMediaType()
    private val client = OkHttpClient.Builder()
        .connectTimeout(8, TimeUnit.SECONDS)
        .readTimeout(12, TimeUnit.SECONDS)
        .writeTimeout(12, TimeUnit.SECONDS)
        .build()

    private fun call(
        action: String,
        payload: JSONObject? = null,
        userToken: String = "",
        method: String = "POST",
    ): JSONObject {
        val base = apiUrl.toHttpUrlOrNull()
            ?: throw CloudApiException("Invalid API URL")
        val url = base.newBuilder().addQueryParameter("action", action).build()

        val reqBuilder = Request.Builder()
            .url(url)
            .header("X-Relay-Token", relayToken)
        if (userToken.isNotBlank()) {
            reqBuilder.header("X-User-Token", userToken)
        }
        if (method.equals("GET", ignoreCase = true)) {
            reqBuilder.get()
        } else {
            val bodyStr = (payload ?: JSONObject()).toString()
            reqBuilder.post(bodyStr.toRequestBody(jsonMedia))
        }

        val resp = try {
            client.newCall(reqBuilder.build()).execute()
        } catch (e: Exception) {
            throw CloudApiException("Network error: ${e.message}")
        }
        resp.use { r ->
            val raw = r.body?.string().orEmpty()
            val obj = try { JSONObject(raw) } catch (_: Exception) { JSONObject() }
            if (r.code >= 400 || !obj.optBoolean("ok", false)) {
                throw CloudApiException(obj.optString("error", "HTTP ${r.code}"), r.code)
            }
            return obj
        }
    }

    private fun parseBook(data: JSONObject): CloudBook {
        val groups = ArrayList<String>()
        val gArr = data.optJSONArray("groups")
        if (gArr != null) {
            for (i in 0 until gArr.length()) {
                val g = gArr.optJSONObject(i) ?: continue
                val name = g.optString("name", "")
                if (name.isNotBlank()) groups.add(name)
            }
        }
        val contacts = ArrayList<ContactItem>()
        val cArr = data.optJSONArray("contacts")
        if (cArr != null) {
            for (i in 0 until cArr.length()) {
                val c = cArr.optJSONObject(i) ?: continue
                contacts.add(
                    ContactItem(
                        id = c.optString("id", ""),
                        name = c.optString("name", c.optString("host", "")),
                        host = c.optString("host", ""),
                        port = c.optInt("port", AppConfig.DEFAULT_PORT),
                        password = c.optString("password", ""),
                        group = c.optString("group", "Загальні"),
                        notes = c.optString("notes", ""),
                        lastConnected = c.optString("last_connected", ""),
                    )
                )
            }
        }
        return CloudBook(groups, contacts)
    }

    fun login(login: String, password: String): LoginResult {
        val obj = call("login", JSONObject().apply {
            put("login", login)
            put("password", password)
        })
        val user = obj.optJSONObject("user") ?: JSONObject()
        val token = obj.optString("user_token", obj.optString("token", ""))
        return LoginResult(
            userToken = token,
            username = user.optString("username", login),
            email = user.optString("email", ""),
            book = parseBook(obj),
        )
    }

    fun logout(userToken: String) {
        try {
            call("logout", JSONObject(), userToken = userToken)
        } catch (_: Exception) {
        }
    }

    fun listContacts(userToken: String): CloudBook {
        return parseBook(call("contacts_list", userToken = userToken, method = "GET"))
    }

    fun saveContact(userToken: String, item: ContactItem): CloudBook {
        val payload = JSONObject().apply {
            if (item.id.isNotBlank() && !item.id.startsWith("local:")) put("id", item.id)
            put("name", item.name)
            put("host", item.host)
            put("port", item.port)
            put("password", item.password)
            put("group", item.group)
            put("notes", item.notes)
        }
        return parseBook(call("contact_save", payload, userToken = userToken))
    }

    fun deleteContact(userToken: String, contactId: String): CloudBook {
        return parseBook(call("contact_delete", JSONObject().put("id", contactId), userToken = userToken))
    }

    fun checkOnline(roomIds: List<String>): Map<String, Boolean> {
        val cleaned = roomIds.mapNotNull { NetUtil.parseRelayRoomId(it) }.distinct().take(200)
        if (cleaned.isEmpty()) return emptyMap()
        val base = relayUrl.toHttpUrlOrNull() ?: return emptyMap()
        val url = base.newBuilder()
            .addQueryParameter("action", "check_online")
            .addQueryParameter("rooms", cleaned.joinToString(","))
            .build()
        val req = Request.Builder()
            .url(url)
            .header("X-Relay-Token", relayToken)
            .get()
            .build()
        return try {
            client.newCall(req).execute().use { resp ->
                if (resp.code != 200) return emptyMap()
                val obj = JSONObject(resp.body?.string().orEmpty())
                val online = obj.optJSONObject("online") ?: return emptyMap()
                val result = HashMap<String, Boolean>()
                for (key in online.keys()) {
                    result[key] = online.optBoolean(key, false)
                }
                result
            }
        } catch (_: Exception) {
            emptyMap()
        }
    }
}
