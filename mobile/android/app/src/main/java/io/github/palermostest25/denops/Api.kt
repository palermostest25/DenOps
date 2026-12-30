package io.github.palermostest25.denops

import android.os.Build
import org.json.JSONObject
import java.net.URL
import javax.net.ssl.HttpsURLConnection

class Refused(message: String, val code: Int) : Exception(message)

object Api {
    private fun call(url: String, path: String, body: JSONObject?, token: String?, setup: HttpsURLConnection.() -> Unit): JSONObject {
        val c = URL(url + path).openConnection() as HttpsURLConnection
        c.setup()
        c.connectTimeout = 8000
        c.readTimeout = 15000
        c.instanceFollowRedirects = false
        token?.let { c.setRequestProperty("Authorization", "Bearer $it") }
        try {
            if (body != null) {
                c.requestMethod = "POST"
                c.doOutput = true
                c.setRequestProperty("Content-Type", "application/json")
                c.outputStream.use { it.write(body.toString().toByteArray()) }
            }
            val code = c.responseCode
            val text = (if (code < 400) c.inputStream else c.errorStream)?.use { it.readBytes().decodeToString() }.orEmpty()
            val json = runCatching { JSONObject(text) }.getOrDefault(JSONObject())
            if (code >= 400) throw Refused(json.optString("detail", "DenOps answered with an error ($code)."), code)
            return json
        } finally {
            c.disconnect()
        }
    }

    /** For a paired server the pinned authority decides; a public certificate uses the phone's own list. */
    fun call(store: Store, path: String, body: JSONObject? = null): JSONObject {
        val ca = store.ca
        return call(store.url, path, body, store.token) { if (ca != null) trust(URL(store.url).host, "", ca) }
    }

    private fun HttpsURLConnection.trust(host: String, pin: String, ca: java.security.cert.X509Certificate?, seen: (java.security.cert.X509Certificate) -> Unit = {}) {
        sslSocketFactory = Trust.sockets(host, pin, ca, seen)
        setHostnameVerifier { _, _ -> true }      // Trust.check already compared the address
    }

    fun pair(link: Link, store: Store) {
        var root: ByteArray? = null
        val r = call(link.url, "/api/pair", JSONObject().put("code", link.code).put("name", Build.MODEL), null) {
            if (link.pin.isNotEmpty()) trust(link.url.removePrefix("https://").substringBefore(':'), link.pin, null) { root = it.encoded }
        }
        store.save(link.url, root, r.getString("token"), r.getString("confirm"))
        store.last = call(store, "/api/alerts").getLong("last")
    }
}
