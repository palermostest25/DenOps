package io.github.palermostest25.denops

import java.net.URI
import java.net.URLDecoder

/** What the pairing QR code carries: denops://pair?url=…&code=…&pin=… */
data class Link(val url: String, val code: String, val pin: String) {
    companion object {
        fun parse(text: String): Link? = runCatching {
            val u = URI(text.trim())
            if (u.scheme != "denops" || u.host != "pair") return null
            val q = u.rawQuery.split('&').associate { it.substringBefore('=') to URLDecoder.decode(it.substringAfter('=', ""), "UTF-8") }
            of(q["url"].orEmpty(), q["code"].orEmpty(), q["pin"].orEmpty())
        }.getOrNull()

        fun of(address: String, code: String, pin: String = ""): Link? = runCatching {
            val typed = address.trim().trimEnd('/')
            val u = URI(if ("://" in typed) typed else "https://$typed")
            val clean = code.uppercase().filter { it.isLetterOrDigit() }
            if (u.scheme != "https" || u.host.isNullOrEmpty() || !u.path.isNullOrEmpty() || u.userInfo != null || clean.length != 10 || (pin.isNotEmpty() && !Regex("[0-9a-f]{64}").matches(pin))) return null
            Link("https://${u.host}${if (u.port > 0) ":${u.port}" else ""}", clean, pin)
        }.getOrNull()
    }
}
