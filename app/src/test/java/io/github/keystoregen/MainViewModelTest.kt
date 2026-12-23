package io.github.keystoregen

import org.junit.Assert.assertEquals
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

class MainViewModelTest {
    @Before
    fun setUp() = Dispatchers.setMain(UnconfinedTestDispatcher())

    @After
    fun tearDown() = Dispatchers.resetMain()

    private fun path(input: String) = MainViewModel().apply { repository = input }.repositoryPath

    @Test
    fun repositoryAcceptsUrlsRemotesAndPaths() {
        assertEquals("owner/repo", path("owner/repo"))
        assertEquals("owner/repo", path("https://github.com/owner/repo"))
        assertEquals("owner/repo", path("https://github.com/owner/repo/"))
        assertEquals("owner/my.repo", path("git@github.com:owner/my.repo.git"))
        assertNull(path(""))
        assertNull(path("just-a-name"))
    }

    @Test
    fun repositoryErrorOnlyForUnparsableInput() {
        val vm = MainViewModel()
        assertNull(vm.repositoryError)
        vm.repository = "  "
        assertNull(vm.repositoryError)
        vm.repository = "https://gitlab.com/me/app"
        assertEquals("Not a GitHub repository", vm.repositoryError)
        vm.repository = "me/app"
        assertNull(vm.repositoryError)
    }

    @Test
    fun secretPrefixes() {
        assertEquals("KEYSTORE_ALIAS_PASSWORD", SecretNames().aliasPassword)
        assertEquals("WEAR_KEYSTORE", SecretNames("WEAR_").keystore)
        assertEquals(false, SecretNames.isValidPrefix("1A"))
        assertEquals(false, SecretNames.isValidPrefix("A-B"))
    }

    @Test
    fun customPasswordNeedsMinimumLength() {
        val min = KeystoreGenerator.MIN_PASSWORD_LENGTH
        val vm = MainViewModel().apply { customPassword = true }
        vm.password = "x".repeat(min - 1)
        assertEquals("At least $min characters", vm.passwordError)
        vm.password = "x".repeat(min)
        assertNull(vm.passwordError)
    }

    @Test
    fun successfulExportClearsTypedPasswords() {
        val min = KeystoreGenerator.MIN_PASSWORD_LENGTH
        val vm = MainViewModel().apply { customPassword = true }
        vm.useKeystore(KeystoreGenerator.generate("a", "x".repeat(min), Subject("a"), 1, KeyType.EC_P256), null)
        vm.password = "x".repeat(min)
        vm.filePassword = "f".repeat(min)
        vm.filePasswordConfirm = "f".repeat(min)

        val done = CompletableFuture<Result<ByteArray>>()
        vm.exportBitwarden { done.complete(it) }

        assertTrue(done.get(60, TimeUnit.SECONDS).isSuccess)
        assertEquals("", vm.password)
        assertEquals("", vm.filePassword)
        assertEquals("", vm.filePasswordConfirm)
    }

    @Test
    fun closingNeedsNoConfirmationWithoutKeystore() {
        assertEquals(false, MainViewModel().closingLosesKey)
    }

    @Test
    fun closingWhileGeneratingLosesKey() {
        // A queued dispatcher keeps the generation pending.
        Dispatchers.setMain(StandardTestDispatcher())
        val vm = MainViewModel()

        vm.generate { throw it }

        assertNull(vm.keystore)
        assertTrue(vm.closingLosesKey)
    }

    @Test
    fun closingWithKeystoreLosesKey() {
        val vm = MainViewModel()
        vm.useKeystore(KeystoreGenerator.generate("a", "x".repeat(KeystoreGenerator.MIN_PASSWORD_LENGTH), Subject("a"), 1, KeyType.EC_P256), null)

        assertTrue(vm.closingLosesKey)
    }

    @Test
    fun exportWithoutKeystoreReportsFailure() {
        var done: Result<ByteArray>? = null
        MainViewModel().exportBitwarden { done = it }

        assertTrue(done?.isFailure == true)
    }

    @Test
    fun importDuringGenerationKeepsImportedKeystore() {
        val generation = StandardTestDispatcher()
        val vm = MainViewModel(generation).apply { keyType = KeyType.EC_P256 }
        val imported = KeystoreGenerator.generate(
            "imported", "x".repeat(KeystoreGenerator.MIN_PASSWORD_LENGTH), Subject("a"), 1, KeyType.EC_P256,
        )
        var error: Throwable? = null

        vm.generate { error = it }
        assertTrue(vm.generating)
        vm.useKeystore(imported, null)
        generation.scheduler.advanceUntilIdle()

        assertSame(imported, vm.keystore)
        assertFalse(vm.generating)
        assertNull(error)
    }
}
