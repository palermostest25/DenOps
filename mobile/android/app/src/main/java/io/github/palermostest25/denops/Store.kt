package io.github.palermostest25.denops

import android.content.Context
import android.content.SharedPreferences
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.spec.MGF1ParameterSpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource

/** The server, its certificate and this phone's tokens. Tokens are encrypted by keys that never leave the phone's secure hardware. */
class Store(context: Context) {
    private val prefs = context.getSharedPreferences("denops", Context.MODE_PRIVATE)
    private val keys = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    private val oaep = OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA1, PSource.PSpecified.DEFAULT)

    private fun edit(change: SharedPreferences.Editor.() -> Unit) { prefs.edit().apply(change).commit() }

    val url get() = prefs.getString("url", "").orEmpty()
    val ca get() = prefs.getString("ca", null)?.let { Trust.read(Base64.decode(it, 0)) }
    var last
        get() = prefs.getLong("last", 0)
        set(v) = edit { putLong("last", v) }
    var dark
        get() = prefs.getBoolean("dark", true)
        set(v) = edit { putBoolean("dark", v) }
    val canConfirm get() = prefs.contains("confirm")

    val token: String?
        get() = runCatching {
            val raw = Base64.decode(prefs.getString("token", null) ?: return null, 0)
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.DECRYPT_MODE, keys.getKey("token", null) as SecretKey, GCMParameterSpec(128, raw, 0, 12))
            String(c.doFinal(raw, 12, raw.size - 12))
        }.getOrNull()

    fun save(url: String, ca: ByteArray?, token: String, confirm: String) {
        forget()
        val aes = KeyGenerator.getInstance("AES", "AndroidKeyStore").apply {
            init(KeyGenParameterSpec.Builder("token", KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT).setBlockModes("GCM").setEncryptionPaddings("NoPadding").build())
        }.generateKey()
        val c = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, aes) }
        edit {
            putString("url", url)
            ca?.let { putString("ca", Base64.encodeToString(it, 0)) }
            putString("token", Base64.encodeToString(c.iv + c.doFinal(token.toByteArray()), 0))
        }
        // Opening this one needs a fingerprint, face or the screen lock. Without a screen lock it can't be made, so approvals that need it stay on the web.
        runCatching {
            val pair = KeyPairGenerator.getInstance("RSA", "AndroidKeyStore").apply {
                initialize(KeyGenParameterSpec.Builder("confirm", KeyProperties.PURPOSE_DECRYPT).setDigests("SHA-256").setEncryptionPaddings("OAEPPadding").setKeySize(2048)
                    .setUserAuthenticationRequired(true).setUserAuthenticationParameters(20, KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL).build())
            }.generateKeyPair()
            val open = KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(pair.public.encoded))
            val sealed = Cipher.getInstance("RSA/ECB/OAEPPadding").apply { init(Cipher.ENCRYPT_MODE, open, oaep) }.doFinal(confirm.toByteArray())
            edit { putString("confirm", Base64.encodeToString(sealed, 0)) }
        }
    }

    /** Only works in the seconds after the person unlocked it. */
    fun confirm(): String = Cipher.getInstance("RSA/ECB/OAEPPadding").run {
        init(Cipher.DECRYPT_MODE, keys.getKey("confirm", null) as PrivateKey, oaep)
        String(doFinal(Base64.decode(prefs.getString("confirm", ""), 0)))
    }

    fun forget() {
        edit { listOf("url", "ca", "token", "confirm", "last").forEach { remove(it) } }
        listOf("token", "confirm").forEach { if (keys.containsAlias(it)) keys.deleteEntry(it) }
    }
}
