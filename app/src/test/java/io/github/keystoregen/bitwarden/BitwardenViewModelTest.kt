package io.github.keystoregen.bitwarden

import android.app.Application
import android.content.SharedPreferences
import io.github.keystoregen.BitwardenExport
import io.github.keystoregen.BitwardenExport.Kdf
import io.github.keystoregen.SecretNames
import io.github.keystoregen.SigningKeystore
import io.github.keystoregen.testKeystore
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class BitwardenViewModelTest {
    /** Empty preferences that drop every write; android.jar only has stubs on the JVM. */
    private class NoPrefs : SharedPreferences, SharedPreferences.Editor {
        override fun getAll() = emptyMap<String, Any?>()
        override fun getString(key: String?, defValue: String?) = defValue
        override fun getStringSet(key: String?, defValues: MutableSet<String>?) = defValues
        override fun getInt(key: String?, defValue: Int) = defValue
        override fun getLong(key: String?, defValue: Long) = defValue
        override fun getFloat(key: String?, defValue: Float) = defValue
        override fun getBoolean(key: String?, defValue: Boolean) = defValue
        override fun contains(key: String?) = false
        override fun edit() = this
        override fun registerOnSharedPreferenceChangeListener(l: SharedPreferences.OnSharedPreferenceChangeListener?) = Unit
        override fun unregisterOnSharedPreferenceChangeListener(l: SharedPreferences.OnSharedPreferenceChangeListener?) = Unit
        override fun putString(key: String?, value: String?) = this
        override fun putStringSet(key: String?, values: MutableSet<String>?) = this
        override fun putInt(key: String?, value: Int) = this
        override fun putLong(key: String?, value: Long) = this
        override fun putFloat(key: String?, value: Float) = this
        override fun putBoolean(key: String?, value: Boolean) = this
        override fun remove(key: String?) = this
        override fun clear() = this
        override fun commit() = true
        override fun apply() = Unit
    }

    private class FakeApplication : Application() {
        override fun getSharedPreferences(name: String?, mode: Int): SharedPreferences = NoPrefs()
    }

    private val key = testKeystore()
    private val newKey = testKeystore()
    private lateinit var http: FakeHttpServer

    @Before
    fun setUp() {
        Dispatchers.setMain(UnconfinedTestDispatcher())
        http = FakeHttpServer().also { it.start() }
        http.route("/identity/accounts/prelogin") {
            200 to """{"kdf":1,"kdfIterations":3,"kdfMemory":1024,"kdfParallelism":4}"""
        }
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
        http.stop()
    }

    @Test
    fun argon2OutOfMemoryDuringSignInShowsAnError() {
        val base = "http://127.0.0.1:${http.port}"
        val vm = BitwardenViewModel(FakeApplication(), BitwardenServer("$base/identity", "$base/api", "test"))
        vm.email = "user@example.com"
        vm.masterPassword = "correct horse battery staple"
        val real = Kdf.argon2
        Kdf.argon2 = { _, _, _ -> throw OutOfMemoryError("Java heap space") }
        try {
            vm.signIn()
            val end = System.currentTimeMillis() + 15_000
            while (vm.busy && System.currentTimeMillis() < end) Thread.sleep(5)
            assertFalse("still busy", vm.busy)
        } finally {
            Kdf.argon2 = real
        }
        assertTrue(vm.error.orEmpty(), vm.error.orEmpty().contains("1024 MiB"))
        assertNull(vm.session)
    }

    private fun signedIn(release: CountDownLatch = CountDownLatch(0), status: Int = 200): BitwardenViewModel {
        http.route("/api/ciphers") {
            release.await(10, TimeUnit.SECONDS)
            status to """{"id":"cipher-1","message":"boom"}"""
        }
        val base = "http://127.0.0.1:${http.port}"
        return BitwardenViewModel(FakeApplication()).also {
            it.session = BitwardenSession(
                BitwardenServer("$base/identity", "$base/api", "test"), "user@example.com", "token",
                BitwardenExport.Key(ByteArray(32) { 1 }, ByteArray(32) { 2 }),
            )
        }
    }

    private fun BitwardenViewModel.save(keystore: SigningKeystore) = saveKeystore(keystore, "item", SecretNames(""))

    private fun waitFor(what: String, condition: () -> Boolean) {
        val end = System.currentTimeMillis() + 15_000
        while (!condition() && System.currentTimeMillis() < end) Thread.sleep(5)
        assertTrue("timed out: $what", condition())
    }

    @Test
    fun finishedSaveIsNotShownForAReplacedKey() {
        val vm = signedIn()
        vm.save(key)
        waitFor("save") { vm.saveFor(key) is VaultSave.Saved }

        assertEquals(VaultSave.Idle, vm.saveFor(newKey))
    }

    @Test
    fun saveFinishingAfterTheKeyWasReplacedIsNotShownForTheNewKey() {
        val release = CountDownLatch(1)
        val vm = signedIn(release)
        vm.save(key)

        assertEquals(VaultSave.Saving, vm.saveFor(newKey))
        assertTrue(vm.isForPreviousKey(newKey))
        release.countDown()
        waitFor("save") { vm.saveFor(key) is VaultSave.Saved }

        assertEquals(VaultSave.Idle, vm.saveFor(newKey))
    }

    @Test
    fun failedSaveOfAReplacedKeyIsKeptAndLabelled() {
        val vm = signedIn(status = 500)
        vm.save(key)
        waitFor("save") { vm.saveFor(key) is VaultSave.Failed }

        assertEquals(false, (vm.saveFor(key) as VaultSave.Failed).previousKey)
        assertEquals(true, (vm.saveFor(newKey) as VaultSave.Failed).previousKey)
    }
}
