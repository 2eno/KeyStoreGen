package io.github.keystoregen.bitwarden

import android.app.Application
import android.content.Context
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
        override fun getAll(): Map<String, Any?> = Collections.unmodifiableMap(map)
        override fun getString(key: String?, defValue: String?): String? = map[key] as? String ?: defValue
        override fun getStringSet(key: String?, defValues: MutableSet<String>?): MutableSet<String>? =
            map[key] as? MutableSet<String> ?: defValues
        override fun getInt(key: String?, defValue: Int): Int = map[key] as? Int ?: defValue
        override fun getLong(key: String?, defValue: Long): Long = map[key] as? Long ?: defValue
        override fun getFloat(key: String?, defValue: Float): Float = map[key] as? Float ?: defValue
        override fun getBoolean(key: String?, defValue: Boolean): Boolean = map[key] as? Boolean ?: defValue
        override fun contains(key: String?): Boolean = map.contains(key)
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

        companion object {
            @JvmStatic val realMap: ConcurrentHashMap<String, Any>
                get() = _realMap
            private val _realMap = ConcurrentHashMap<String, Any>()
            fun clear() = _realMap.clear()
        }
    }

    /** Application stub that returns a FakeSharedPreferences. */
    private class TestApplication : Application() {
        override fun getSharedPreferences(name: String, mode: Int) = FakeSharedPreferences()
    }

    // ── Test fixtures ──────────────────────────────────────────────────────

    private lateinit var http: FakeHttpServer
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
        FakeSharedPreferences.clear()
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
        http.route("/accounts/prelogin") { ex ->
            assertEquals("""{"email":"${email.lowercase()}"}""", ex.body)
            200 to """{"kdf":$kdfType,"kdfIterations":$kdfIterations}"""
        }
        http.route("/connect/token") { ex ->
            val parts = ex.body.split('&').map { it.split('=', limit = 2) }
            val form = parts.associate { it[0] to it[1] }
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
        http.route("/two-factor/send-email-login") { 200 to "{}" }
        http.route("/ciphers") { ex ->
            201 to """{"id":"cipher-1"}"""
        }
        http.start()
    }

    private fun okToken(): String {
        val enc = encryptUserKey()
        return """{"access_token":"tok-1","token_type":"Bearer","Key":"$enc","Kdf":$kdfIterations,"KdfIterations":$kdfIterations}"""
    }

    private fun model(region: Region = Region.SELF_HOSTED, selfHostedUrl: String = ""): BitwardenViewModel {
        val vm = BitwardenViewModel(TestApplication())
        vm.region = region
        if (region == Region.SELF_HOSTED) {
            vm.selfHostedUrl = if (selfHostedUrl.isEmpty()) "http://127.0.0.1:${http.port}" else selfHostedUrl
        }
        return vm
    }

    /** Helper to read a property via reflection, handling Kotlin delegates. */
    @Suppress("UNCHECKED_CAST")
    private fun <T> getProp(vm: Any, name: String): T {
        val cls = vm.javaClass
        // Try direct field first
        val directField = runCatching { cls.getDeclaredField(name) }.getOrNull()
        if (directField != null) {
            directField.isAccessible = true
            return directField.get(vm) as T
        }
        // Try delegate backing field (e.g. session -> session\$delegate)
        val delegateField = runCatching { cls.getDeclaredField("${name}\$delegate") }.getOrNull()
        if (delegateField != null) {
            delegateField.isAccessible = true
            val delegate = delegateField.get(vm)
            val valueProp = delegate.javaClass.getDeclaredField("value")
            valueProp.isAccessible = true
            return valueProp.get(delegate) as T
        }
        // Try public getter (e.g. getSession)
        val getter = runCatching { cls.getMethod(name) }.getOrNull()
        if (getter != null) {
            return getter.invoke(vm) as T
        }
        throw IllegalArgumentException("Property $name not found on ${vm.javaClass}")
    }

    /** Helper to write a property via reflection, handling Kotlin delegates. */
    private fun setProp(vm: Any, name: String, value: Any?) {
        val cls = vm.javaClass
        // Try delegate backing field first (most common: by mutableStateOf())
        val delegateField = runCatching { cls.getDeclaredField("${name}\$delegate") }.getOrNull()
        if (delegateField != null) {
            delegateField.isAccessible = true
            val delegate = delegateField.get(vm)
            val valueProp = delegate.javaClass.getDeclaredField("value")
            valueProp.isAccessible = true
            valueProp.set(delegate, value)
            return
        }
        // Try direct field
        val directField = runCatching { cls.getDeclaredField(name) }.getOrNull()
        if (directField != null) {
            directField.isAccessible = true
            directField.set(vm, value)
            return
        }
        throw IllegalArgumentException("Cannot set property $name on ${vm.javaClass}")
    }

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
            it.signIn()
        }
        waitFor("session") { getProp<BitwardenSession?>(vm, "session") != null }
        val session = getProp<BitwardenSession?>(vm, "session")!!
        assertEquals(email.lowercase(), session.email)
        assertEquals("", vm.masterPassword)
        assertEquals("", vm.code)
        assertNull(getProp<LoginChallenge?>(vm, "challenge"))
        assertEquals(email.lowercase(), vm.email)
    }

    @Test
    fun signInWrongPasswordFailsCleanly() {
        val vm = model().also {
            it.email = email
            it.masterPassword = "wrong password"
            it.signIn()
        }
        waitFor("busy") { !vm.busy }
        assertNotNull(getProp<String?>(vm, "error"))
        assertNull(getProp<BitwardenSession?>(vm, "session"))
        assertEquals("", vm.masterPassword)
    }

    // ─── 2FA ────────────────────────────────────────────────────────────────

    @Test
    fun signIn2FAThenEmailCodeThenSuccess() {
        http.route("/connect/token") { ex ->
            val parts = ex.body.split('&').map { it.split('=', limit = 2) }
            val form = parts.associate { it[0] to it[1] }
            if (form["twoFactorToken"] != null) {
                200 to okToken()
            } else {
                400 to """{"error":"invalid_grant","error_description":"Two factor required.","TwoFactorProviders":["0","1"],"TwoFactorProviders2":{"0":null,"1":{"Email":"u***@example.com"}}}"""
            }
        }

        val vm = model()
        vm.email = email
        vm.masterPassword = password
        vm.signIn()
        waitFor("challenge") { getProp<LoginChallenge?>(vm, "challenge") != null }
        assertTrue(getProp<LoginChallenge?>(vm, "challenge") is LoginChallenge.TwoFactor)

        // Request the email code
        vm.sendEmailCode()
        waitFor("info") { getProp<String?>(vm, "info") != null }
        assertEquals("Code sent to user@example.com", getProp<String?>(vm, "info"))

        // Submit the code
        vm.code = "123456"
        vm.twoFactorProvider = 1
        vm.signIn()
        waitFor("session") { getProp<BitwardenSession?>(vm, "session") != null }
    }

    @Test
    fun cancelSignInResetsState() {
        val vm = model()
        setProp(vm, "challenge", LoginChallenge.TwoFactor(listOf(1), "u***@x.com"))
        vm.code = "123456"
        setProp(vm, "info", "some info")
        setProp(vm, "error", "some error")

        vm.cancelSignIn()

        assertNull(getProp<LoginChallenge?>(vm, "challenge"))
        assertEquals("", vm.code)
        assertNull(getProp<String?>(vm, "info"))
        assertNull(getProp<String?>(vm, "error"))
    }

    // ─── Sign-out ───────────────────────────────────────────────────────────

    @Test
    fun signOutClearsSessionAndSecrets() {
        val vm = model()
        vm.email = email
        vm.masterPassword = password
        vm.signIn()
        waitFor("session") { getProp<BitwardenSession?>(vm, "session") != null }

        vm.signOut()

        assertNull(getProp<BitwardenSession?>(vm, "session"))
        assertEquals("", vm.masterPassword)
        assertEquals(email, vm.email) // non-secret data preserved
    }

    // ─── Save keystore ──────────────────────────────────────────────────────

    @Test
    fun saveKeystoreSuccessUpdatesState() {
        val vm = model()
        val session = BitwardenSession(
            BitwardenServer.US, email, "tok-1",
            BitwardenExport.Key(userKey.copyOfRange(0, 32), userKey.copyOfRange(32, 64)),
        )
        setProp(vm, "session", session)

        val keystore = KeystoreGenerator.generate("release", "storepass", Subject("App"), 25, KeyType.RSA_4096)
        vm.saveKeystore(keystore, "Test keystore", SecretNames("WEAR_"))

        waitFor("saved") { getProp<VaultSave>(vm, "save") is VaultSave.Saved }
        val saved = getProp<VaultSave>(vm, "save") as VaultSave.Saved
        assertEquals("Test keystore", saved.itemName)
    }

    @Test
    fun saveKeystoreFailureSetsFailedState() {
        val vm = model()
        http.route("/ciphers") { 500 to """{"message":"boom"}""" }
        val session = BitwardenSession(
            BitwardenServer.US, email, "tok-1",
            BitwardenExport.Key(userKey.copyOfRange(0, 32), userKey.copyOfRange(32, 64)),
        )
        setProp(vm, "session", session)

        val keystore = KeystoreGenerator.generate("release", "storepass", Subject("App"), 25, KeyType.RSA_4096)
        vm.saveKeystore(keystore, "Test", SecretNames())

        waitFor("failed") { getProp<VaultSave>(vm, "save") is VaultSave.Failed }
        assertTrue(getProp<VaultSave>(vm, "save") is VaultSave.Failed)
    }

    @Test
    fun saveKeystoreUnauthorizedClearsSession() {
        val vm = model()
        http.route("/ciphers") { 401 to """{"message":"Unauthorized"}""" }
        val session = BitwardenSession(
            BitwardenServer.US, email, "tok-1",
            BitwardenExport.Key(userKey.copyOfRange(0, 32), userKey.copyOfRange(32, 64)),
        )
        setProp(vm, "session", session)

        val keystore = KeystoreGenerator.generate("release", "storepass", Subject("App"), 25, KeyType.RSA_4096)
        vm.saveKeystore(keystore, "Test", SecretNames())

        waitFor("no-session") { getProp<BitwardenSession?>(vm, "session") == null }
        assertTrue(getProp<VaultSave>(vm, "save") is VaultSave.Failed)
    }

    @Test
    fun resetSaveReturnsToIdle() {
        val vm = model()
        setProp(vm, "save", VaultSave.Saved("item"))
        vm.resetSave()
        assertEquals(VaultSave.Idle, getProp<VaultSave>(vm, "save"))
    }

    // ─── Security: no secrets in failure messages ───────────────────────────

    @Test
    fun signInErrorNeverLeaksPassword() {
        val vm = model()
        val secret = "hunter2-SECRET-PASSWORD"
        vm.email = email
        vm.masterPassword = secret
        vm.signIn()
        waitFor("done") { !vm.busy }
        val msg = (getProp<String?>(vm, "error") ?: getProp<String?>(vm, "info")) ?: ""
        assertFalse("error/info must not contain password: $msg", msg.contains(secret))
    }

    @Test
    fun saveKeystoreFailureNeverLeaksKeystoreData() {
        val vm = model()
        val secretStorePassword = "s3cur3-st0r3-p@ss"
        http.route("/ciphers") { 403 to """{"message":"Forbidden"}""" }
        val session = BitwardenSession(
            BitwardenServer.US, email, "tok-1",
            BitwardenExport.Key(userKey.copyOfRange(0, 32), userKey.copyOfRange(32, 64)),
        )
        setProp(vm, "session", session)

        val keystore = KeystoreGenerator.generate("release", secretStorePassword, Subject("App"), 25, KeyType.RSA_4096)
        vm.saveKeystore(keystore, "Test", SecretNames())

        waitFor("failed") { getProp<VaultSave>(vm, "save") is VaultSave.Failed }
        val failed = getProp<VaultSave>(vm, "save") as VaultSave.Failed
        val msg = failed.message
        assertFalse("failure message must not contain store password: $msg", msg.contains(secretStorePassword))
    }
}
