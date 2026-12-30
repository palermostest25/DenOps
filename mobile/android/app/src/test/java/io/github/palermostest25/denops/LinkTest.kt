package io.github.palermostest25.denops

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test
import java.security.cert.X509Certificate

class LinkTest {
    private val pin = "a1".repeat(32)
    private fun cert(name: String): X509Certificate = Trust.read(javaClass.getResourceAsStream("/$name")!!.readBytes())

    @Test
    fun readsAPairingCode() = assertEquals(Link("https://192.0.2.10:8443", "ABCDE23456", pin), Link.parse("denops://pair?url=https%3A%2F%2F192.0.2.10%3A8443&code=ABCDE23456&pin=$pin"))

    @Test
    fun refusesAnythingElse() = listOf(
        "", "https://example.com", "denops://open?url=x", "denops://pair", "denops://pair?url=http%3A%2F%2F192.0.2.10&code=ABCDE23456&pin=$pin", "denops://pair?url=https%3A%2F%2Fa%40b.example&code=ABCDE23456&pin=$pin",
        "denops://pair?url=https%3A%2F%2F192.0.2.10%2Fx&code=ABCDE23456&pin=$pin", "denops://pair?url=https%3A%2F%2F192.0.2.10&code=ABC&pin=$pin", "denops://pair?url=https%3A%2F%2F192.0.2.10&code=ABCDE23456&pin=zz",
    ).forEach { assertNull(it, Link.parse(it)) }

    @Test
    fun trustsOnlyThePairedServer() {
        val ca = cert("ca.pem")
        Trust.check(cert("server.pem"), ca, "192.0.2.10")
        assertThrows(Exception::class.java) { Trust.check(cert("server.pem"), ca, "192.0.2.11") }
        assertThrows(Exception::class.java) { Trust.check(cert("server.pem"), cert("other-ca.pem"), "192.0.2.10") }
        assertThrows(Exception::class.java) { Trust.check(cert("server.pem"), cert("server.pem"), "192.0.2.10") }
    }
}
