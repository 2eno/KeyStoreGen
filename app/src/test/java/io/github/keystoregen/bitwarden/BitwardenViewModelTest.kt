package io.github.keystoregen.bitwarden

import android.app.Application
import android.content.SharedPreferences
import io.github.keystoregen.BitwardenExport.Kdf
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import org.junit.After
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
}
