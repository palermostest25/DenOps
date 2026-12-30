package io.github.palermostest25.denops

import java.io.ByteArrayInputStream
import java.net.InetAddress
import java.net.Socket
import java.security.MessageDigest
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.X509ExtendedTrustManager

/** Trusts one DenOps server: its certificate must be signed by the private authority this phone was paired with. */
object Trust {
    fun sha256(c: X509Certificate) = MessageDigest.getInstance("SHA-256").digest(c.encoded).joinToString("") { "%02x".format(it) }

    fun read(der: ByteArray) = CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(der)) as X509Certificate

    /** Throws unless [leaf] is current, names [host] and was signed by [ca]. */
    fun check(leaf: X509Certificate, ca: X509Certificate, host: String) {
        ca.checkValidity()
        leaf.checkValidity()
        if (ca.basicConstraints < 0) throw CertificateException("Not an authority")
        leaf.verify(ca.publicKey)
        val named = leaf.subjectAlternativeNames.orEmpty().any { (kind, value) ->
            when (kind) {
                2 -> host.equals(value as String, true)
                7 -> host.first().let { it.isDigit() || it == '[' } && InetAddress.getByName(host.trim('[', ']')) == InetAddress.getByName(value as String)
                else -> false
            }
        }
        if (!named) throw CertificateException("The certificate is for another address")
    }

    /** [ca] when paired; before that, [pin] picks the authority out of the chain and [seen] receives it. */
    fun sockets(host: String, pin: String, ca: X509Certificate?, seen: (X509Certificate) -> Unit = {}) = SSLContext.getInstance("TLS").apply {
        init(null, arrayOf(object : X509ExtendedTrustManager() {
            fun server(chain: Array<X509Certificate>) {
                val root = ca ?: chain.firstOrNull { sha256(it) == pin } ?: throw CertificateException("This is not the server in the pairing code")
                check(chain[0], root, host)
                seen(root)
            }

            override fun checkServerTrusted(chain: Array<X509Certificate>, type: String) = server(chain)
            override fun checkServerTrusted(chain: Array<X509Certificate>, type: String, socket: Socket) = server(chain)
            override fun checkServerTrusted(chain: Array<X509Certificate>, type: String, engine: SSLEngine) = server(chain)
            override fun checkClientTrusted(chain: Array<X509Certificate>, type: String) = throw CertificateException()
            override fun checkClientTrusted(chain: Array<X509Certificate>, type: String, socket: Socket) = throw CertificateException()
            override fun checkClientTrusted(chain: Array<X509Certificate>, type: String, engine: SSLEngine) = throw CertificateException()
            override fun getAcceptedIssuers() = emptyArray<X509Certificate>()
        }), null)
    }.socketFactory
}
