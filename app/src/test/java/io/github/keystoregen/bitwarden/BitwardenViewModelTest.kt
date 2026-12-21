package io.github.keystoregen.bitwarden

import android.app.Application
import android.content.SharedPreferences
import android.content.SharedPreferences.OnSharedPreferenceChangeListener
import android.content.SharedPreferences.Editor
import io.github.keystoregen.BitwardenExport
import io.github.keystoregen.KeyType
import io.github.keystoregen.KeystoreGenerator
import io.github.keystoregen.SecretNames
import io.github.keystoregen.Subject
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import java.util.Base64
import java.util.Collections
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

@OptIn(ExperimentalCoroutinesApi::class)
class BitwardenViewModelTest {

    // ── Fake Android infrastructure ────────────────────────────────────────

    /** Minimal SharedPreferences backed by a ConcurrentHashMap. */
    private class FakeSharedPreferences : SharedPreferences {
        private val map = ConcurrentHashMap<String, Any>()
        override fun getAll(): MutableMap<String, *> = Collections.unmodifiableMap(map)
        override fun getString(key: String?, defValue: String?): String? = (map[key] as? String) ?: defValue
        @Suppress("UNCHECKED_CAST")
        override fun getStringSet(key: String?, defValues: MutableSet<String>?): MutableSet<String>? =
            (map[key] as? MutableSet<String>) ?: defValues
        override fun getInt(key: String?, defValue: Int): Int = map[key] as? Int ?: defValue
        override fun getLong(key: String?, defValue: Long): Long = map[key] as? Long ?: defValue
        override fun getFloat(key: String?, defValue: Float): Float = map[key] as? Float ?: defValue
        override fun getBoolean(key: String?, defValue: Boolean): Boolean = map[key] as? Boolean ?: defValue
        override fun contains(key: String?): Boolean = map.containsKey(key)
        override fun registerOnSharedPreferenceChangeListener(l: OnSharedPreferenceChangeListener?): Unit = Unit
        override fun unregisterOnSharedPreferenceChangeListener(l: OnSharedPreferenceChangeListener?): Unit = Unit
        override fun edit(): Editor = FakeEditor()

        inner class FakeEditor : Editor {
            private val pending = mutableMapOf<String, Any?>()
            private var cleared = false
            override fun putString(key: String?, value: String?): Editor { if (key != null) pending[key] = value; return this }
            override fun putStringSet(key: String?, values: MutableSet<String>?): Editor { if (key != null) pending[key] = values; return this }
            override fun putInt(key: String?, value: Int): Editor { if (key != null) pending[key] = value; return this }
            override fun putLong(key: String?, value: Long): Editor { if (key != null) pending[key] = value; return this }
            override fun putFloat(key: String?, value: Float): Editor { if (key != null) pending[key] = value; return this }
            override fun putBoolean(key: String?, value: Boolean): Editor { if (key != null) pending[key] = value; return this }
            override fun remove(key: String?): Editor { if (key != null) pending.remove(key); return this }
            override fun clear(): Editor { cleared = true; return this }
            override fun commit(): Boolean { apply(); return true }
            override fun apply() {
                if (cleared) map.clear()
                pending.filterValues { it != null }.forEach { (k, v) -> map[k] = v!! }
                pending.clear()
                cleared = false
            }
        }
    }

    /** Application stub that returns a FakeSharedPreferences. */
    private class TestApplication : Application() {
        private val prefs = FakeSharedPreferences()
        override fun getSharedPreferences(name: String, mode: Int): SharedPreferences = prefs
    }

    // ── Test fixtures ──────────────────────────────────────────────────────

    private lateinit var http: FakeHttpServer
    private val cipherBodies = Collections.synchronizedList(mutableListOf<String>())
    private lateinit var testServer: BitwardenServer
    private val password = "correct horse battery staple"
    private val email = "user@example.com"
    private val userKey = ByteArray(64).also(SecureRandom()::nextBytes)
    private val kdfIterations = 5_000

    private fun stretchedKey() =
        BitwardenExport.stretch(BitwardenExport.Kdf(BitwardenExport.Kdf.PBKDF2, kdfIterations).masterKey(password, email))

    private fun encryptUserKey() =
        encryptWithStretched(userKey, stretchedKey())

    private fun encryptWithStretched(raw: ByteArray, key: BitwardenExport.Key): String {
        val iv = ByteArray(16).also(SecureRandom()::nextBytes)
        val ct = Cipher.getInstance("AES/CBC/PKCS5Padding").run {
            init(Cipher.ENCRYPT_MODE, SecretKeySpec(key.enc, "AES"), IvParameterSpec(iv))
            doFinal(raw)
        }
        val mac = Mac.getInstance("HmacSHA256").run {
            init(SecretKeySpec(key.mac, "HmacSHA256"))
            doFinal(iv + ct)
        }
        val b = Base64.getEncoder()
        return "2.${b.encodeToString(iv)}|${b.encodeToString(ct)}|${b.encodeToString(mac)}"
    }

    @Before
    fun setUp() {
        Dispatchers.setMain(UnconfinedTestDispatcher())
        http = FakeHttpServer()
        http.filter = { ex ->
            if (ex.header("Bitwarden-Client-Version").isNullOrEmpty() ||
                ex.header("Bitwarden-Client-Name").isNullOrEmpty()
            ) {
                400 to """{"message":"No client version header found","validationErrors":null,"object":"error"}"""
            } else {
                null
            }
        }
        val kdfType = BitwardenExport.Kdf.PBKDF2
        http.route("/identity/accounts/prelogin") { ex ->
            assertEquals("""{"email":"${email.lowercase()}"}""", ex.body)
            200 to """{"kdf":$kdfType,"kdfIterations":$kdfIterations}"""
        }
        http.route("/identity/connect/token") { ex ->
            val parts = ex.body.split('&').map { it.split('=', limit = 2) }
            val form = parts.associate { it[0] to java.net.URLDecoder.decode(it[1], "UTF-8") }
            if (form["twoFactorToken"] != null || form["newDeviceOtp"] != null) {
                200 to okToken()
            } else {
                val hash = form["password"]!!
                val expectedHash = BitwardenExport.masterPasswordHash(
                    BitwardenExport.Kdf(kdfType, kdfIterations).masterKey(password, email),
                    password,
                )
                if (hash == expectedHash) {
                    200 to okToken()
                } else {
                    400 to """{"error":"invalid_grant","error_description":"invalid_username_or_password"}"""
                }
            }
        }
        http.route("/api/two-factor/send-email-login") { 200 to "{}" }
        http.route("/api/ciphers") { ex ->
            cipherBodies.add(ex.body)
            201 to """{"id":"cipher-1"}"""
        }
        http.start()
        val base = "http://127.0.0.1:${http.port}"
        testServer = BitwardenServer("$base/identity", "$base/api", "test")
    }

    private fun okToken(): String {
        val enc = encryptUserKey()
        return """{"access_token":"tok-1","token_type":"Bearer","Key":"$enc","Kdf":${BitwardenExport.Kdf.PBKDF2},"KdfIterations":$kdfIterations}"""
    }

    private fun model(server: BitwardenServer = testServer) =
        BitwardenViewModel(TestApplication()) { _, _ -> server }

    private fun sessionFor(server: BitwardenServer = testServer) = BitwardenSession(
        server, email, "tok-1",
        BitwardenExport.Key(userKey.copyOfRange(0, 32), userKey.copyOfRange(32, 64)),
    )

    @After
    fun tearDown() {
        Dispatchers.resetMain()
        http.stop()
    }

    private fun waitFor(what: String, condition: () -> Boolean) {
        val end = System.currentTimeMillis() + 15_000
        while (!condition() && System.currentTimeMillis() < end) Thread.sleep(5)
        assertTrue("timed out: $what", condition())
    }

    // ─── Sign-in ────────────────────────────────────────────────────────────

    @Test
    fun signInSuccessCleansUpAndStoresSession() {
        val vm = model().also {
            it.email = email
            it.masterPassword = password
            it.clientSecret = "api-secret"
            it.signIn()
        }
        waitFor("session") { vm.session != null }
        assertEquals(email.lowercase(), vm.session!!.email)
        assertEquals("", vm.masterPassword)
        assertEquals("", vm.clientSecret)
        assertEquals("", vm.code)
        assertNull(vm.challenge)
        assertNull(vm.error)
    }

    @Test
    fun signInWrongPasswordFailsCleanlyAndNeverLeaksPassword() {
        val wrong = "wrong-PASSWORD-123"
        val vm = model().also {
            it.email = email
            it.masterPassword = wrong
            it.signIn()
        }
        waitFor("done") { !vm.busy && vm.error != null }
        assertEquals("Wrong email or master password", vm.error)
        assertNull(vm.session)
        assertFalse((vm.info ?: "").contains(wrong))
        // Decision kept from the existing UI: the field stays filled so a typo can be fixed.
        // signOut and a successful sign-in clear it.
    }

    // ─── 2FA ────────────────────────────────────────────────────────────────

    @Test
    fun signIn2FAThenEmailCodeThenSuccess() {
        http.route("/identity/connect/token") { ex ->
            val form = ex.body.split('&').map { it.split('=', limit = 2) }
                .associate { it[0] to java.net.URLDecoder.decode(it[1], "UTF-8") }
            if (form["twoFactorToken"] != null) {
                assertEquals("123456", form["twoFactorToken"])
                200 to okToken()
            } else {
                400 to """{"error":"invalid_grant","error_description":"Two factor required.","TwoFactorProviders":["0","1"],"TwoFactorProviders2":{"0":null,"1":{"Email":"u***@example.com"}}}"""
            }
        }

        val vm = model()
        vm.email = email
        vm.masterPassword = password
        vm.signIn()
        waitFor("challenge") { vm.challenge != null }
        assertTrue(vm.challenge is LoginChallenge.TwoFactor)
        assertNull(vm.session)

        vm.sendEmailCode()
        waitFor("info") { vm.info != null }
        assertEquals("Code sent to u***@example.com", vm.info)

        vm.code = "123456"
        vm.twoFactorProvider = 1
        vm.signIn()
        waitFor("session") { vm.session != null }
        assertNull(vm.challenge)
        assertEquals("", vm.code)
        assertEquals("", vm.masterPassword)
    }

    @Test
    fun cancelSignInResetsState() {
        val vm = model()
        vm.challenge = LoginChallenge.TwoFactor(listOf(1), "u***@x.com")
        vm.code = "123456"
        vm.info = "some info"
        vm.error = "some error"

        vm.cancelSignIn()

        assertNull(vm.challenge)
        assertEquals("", vm.code)
        assertNull(vm.info)
        assertNull(vm.error)
    }

    // ─── Sign-out ───────────────────────────────────────────────────────────

    @Test
    fun signOutClearsSessionAndSecrets() {
        val vm = model()
        vm.email = email
        vm.masterPassword = password
        vm.signIn()
        waitFor("session") { vm.session != null }
        // Secrets that may be present in state when the user signs out.
        vm.masterPassword = "again"
        vm.clientSecret = "api-secret"
        vm.code = "654321"
        vm.save = VaultSave.Saved("item")

        vm.signOut()

        assertNull(vm.session)
        assertEquals("", vm.masterPassword)
        assertEquals("", vm.clientSecret)
        assertEquals("", vm.code)
        assertNull(vm.challenge)
        assertEquals(VaultSave.Idle, vm.save)
        assertEquals(email.lowercase(), vm.email) // non-secret data preserved
    }

    // ─── Save keystore ──────────────────────────────────────────────────────

    private val storePassword = "s3cur3-st0r3-p@ss"
    private fun keystore() =
        KeystoreGenerator.generate("release", storePassword, Subject("App"), 25, KeyType.RSA_4096)

    @Test
    fun saveKeystoreSuccessSendsOnlyEncryptedData() {
        val vm = model()
        vm.session = sessionFor()
        val ks = keystore()

        vm.saveKeystore(ks, "Test keystore", SecretNames("WEAR_"))

        waitFor("saved") { vm.save is VaultSave.Saved }
        assertEquals("Test keystore", (vm.save as VaultSave.Saved).itemName)
        assertEquals(1, cipherBodies.size)
        val body = cipherBodies[0]
        assertFalse("keystore data sent in clear", body.contains(ks.base64))
        assertFalse("store password sent in clear", body.contains(storePassword))
        assertFalse("item name sent in clear", body.contains("Test keystore"))
        assertTrue(body.contains("\"notes\":\"2."))
    }

    @Test
    fun saveKeystoreRejectedRequestFailsWithoutLeaking() {
        val vm = model()
        http.route("/api/ciphers") { 403 to """{"message":"Forbidden"}""" }
        vm.session = sessionFor()
        val ks = keystore()

        vm.saveKeystore(ks, "Test", SecretNames())

        waitFor("failed") { vm.save is VaultSave.Failed }
        val msg = (vm.save as VaultSave.Failed).message
        assertEquals("Forbidden", msg)
        assertFalse(msg.contains(storePassword))
        assertFalse(msg.contains(ks.base64))
        assertNotNull(vm.session)
    }

    @Test
    fun saveKeystoreServerErrorSetsFailedState() {
        val vm = model()
        http.route("/api/ciphers") { 500 to """{"message":"boom"}""" }
        vm.session = sessionFor()

        vm.saveKeystore(keystore(), "Test", SecretNames())

        waitFor("failed") { vm.save is VaultSave.Failed }
        assertEquals("boom", (vm.save as VaultSave.Failed).message)
    }

    @Test
    fun saveKeystoreNetworkErrorSetsFailedAndKeepsSession() {
        val dead = java.net.ServerSocket(0).use { it.localPort } // nothing listens here any more
        val deadServer = BitwardenServer("http://127.0.0.1:$dead/identity", "http://127.0.0.1:$dead/api", "dead")
        val vm = model(deadServer)
        vm.session = sessionFor(deadServer)
        val ks = keystore()

        vm.saveKeystore(ks, "Test", SecretNames())

        waitFor("failed") { vm.save is VaultSave.Failed }
        val msg = (vm.save as VaultSave.Failed).message
        assertTrue(msg.isNotEmpty())
        assertFalse(msg.contains(storePassword))
        assertFalse(msg.contains(ks.base64))
        assertNotNull(vm.session)
    }

    @Test
    fun saveKeystoreUnauthorizedClearsSession() {
        val vm = model()
        http.route("/api/ciphers") { 401 to """{"message":"Unauthorized"}""" }
        vm.session = sessionFor()

        vm.saveKeystore(keystore(), "Test", SecretNames())

        waitFor("no-session") { vm.session == null }
        assertEquals(
            "The Bitwarden session expired. Sign in again.",
            (vm.save as VaultSave.Failed).message,
        )
    }

    @Test
    fun saveKeystoreWithoutSessionDoesNothing() {
        val vm = model()
        vm.saveKeystore(keystore(), "Test", SecretNames())
        assertEquals(VaultSave.Idle, vm.save)
        assertTrue(cipherBodies.isEmpty())
    }

    @Test
    fun resetSaveReturnsToIdle() {
        val vm = model()
        vm.save = VaultSave.Failed("x")
        vm.resetSave()
        assertEquals(VaultSave.Idle, vm.save)
    }
}
