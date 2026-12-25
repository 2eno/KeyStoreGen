package io.github.keystoregen.importing

import io.github.keystoregen.BitwardenExport.Kdf
import io.github.keystoregen.KeyType
import io.github.keystoregen.KeystoreGenerator
import io.github.keystoregen.SigningKeystore
import java.util.Base64
import kotlin.coroutines.CoroutineContext
import kotlinx.coroutines.CoroutineDispatcher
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

@OptIn(ExperimentalCoroutinesApi::class)
class ImportViewModelTest {
    private val generated = KeystoreGenerator.generate("upload", "store-password", io.github.keystoregen.Subject("Test"), 25, KeyType.RSA_2048)
    private val vm get() = model

    private lateinit var model: ImportViewModel

    @Before
    fun setUp() {
        Dispatchers.setMain(UnconfinedTestDispatcher())
        model = ImportViewModel()
    }

    @After
    fun tearDown() = Dispatchers.resetMain()

    /** The work runs on Dispatchers.Default; wait for it to hand back. */
    private fun settle() {
        val end = System.currentTimeMillis() + 30_000
        while (vm.busy && System.currentTimeMillis() < end) Thread.sleep(5)
        assertFalse("still busy", vm.busy)
    }

    private fun assertNoSecrets() {
        assertFalse(vm.hasKeystore)
        assertEquals("", vm.storePassword)
        assertEquals("", vm.keyPassword)
        assertEquals("", vm.filePassword)
        assertEquals("", vm.pasted)
        assertTrue(vm.entries.isEmpty())
        assertTrue(vm.items.isEmpty())
        assertNull(vm.selectedItem)
        assertNull(vm.alias)
    }

    private fun finish(): Pair<SigningKeystore?, String?> {
        var result: SigningKeystore? = null
        var prefix: String? = null
        vm.finish { k, p -> result = k; prefix = p }
        settle()
        return result to prefix
    }

    @Test
    fun fileImportSucceedsAndClearsSecretsOnceHandedOver() {
        vm.fileLoaded("release.p12", generated.bytes)
        assertTrue(vm.hasKeystore)
        vm.storePassword = "store-password"
        vm.unlock()
        settle()
        assertEquals(listOf("upload"), vm.entries.map { it.alias })
        assertEquals("upload", vm.alias)

        val (keystore, _) = finish()
        assertNotNull(keystore)
        assertEquals("upload", keystore!!.alias)
        assertNull(vm.error)
        assertNoSecrets()
    }

    @Test
    fun wrongStorePasswordFailsWithoutListingKeys() {
        vm.fileLoaded("release.p12", generated.bytes)
        vm.storePassword = "nope"
        vm.unlock()
        settle()
        assertNotNull(vm.error)
        assertTrue(vm.entries.isEmpty())
        assertNull(vm.alias)
        assertFalse(vm.busy)
    }

    @Test
    fun wrongKeyPasswordFailsAndKeepsStateForRetry() {
        vm.fileLoaded("release.p12", generated.bytes)
        vm.storePassword = "store-password"
        vm.unlock()
        settle()
        vm.separateKeyPassword = true
        vm.keyPassword = "wrong"
        val (keystore, _) = finish()
        assertNull(keystore)
        assertNotNull(vm.error)
        // The user can retry without picking the file again.
        assertTrue(vm.hasKeystore)
        // Leaving the flow wipes everything.
        vm.reset()
        assertNoSecrets()
    }

    @Test
    fun corruptFileIsRejectedAndNotKept() {
        vm.fileLoaded("notes.txt", "hello, definitely not a keystore".toByteArray())
        assertNotNull(vm.error)
        assertFalse(vm.hasKeystore)
        vm.fileLoaded("empty.jks", ByteArray(0))
        assertNotNull(vm.error)
        assertFalse(vm.hasKeystore)
    }

    @Test
    fun pastedBase64ImportsAndIsClearedAfterwards() {
        vm.selectSource(ImportSource.PASTE)
        vm.pasted = Base64.getMimeEncoder().encodeToString(generated.bytes)
        vm.usePasted()
        assertTrue(vm.hasKeystore)
        vm.storePassword = "store-password"
        vm.unlock()
        settle()
        val (keystore, _) = finish()
        assertNotNull(keystore)
        assertNoSecrets()
    }

    @Test
    fun pastedGarbageIsRejected() {
        vm.selectSource(ImportSource.PASTE)
        vm.pasted = "!!! not base64 !!!"
        vm.usePasted()
        assertEquals("That isn't base64", vm.error)
        assertFalse(vm.hasKeystore)
        // Valid base64 that isn't a keystore.
        vm.pasted = Base64.getEncoder().encodeToString("plain text".toByteArray())
        vm.usePasted()
        assertNotNull(vm.error)
        assertFalse(vm.hasKeystore)
    }

    @Test
    fun notABitwardenExportIsRejected() {
        vm.selectSource(ImportSource.BITWARDEN)
        vm.fileLoaded("export.json", """{"hello":"world"}""".toByteArray())
        settle()
        assertEquals("This isn't a Bitwarden JSON export", vm.error)
        assertFalse(vm.hasKeystore)
        assertTrue(vm.items.isEmpty())
    }

    @Test
    fun argon2OutOfMemoryDuringImportShowsAnError() {
        val export = """{"encrypted":true,"passwordProtected":true,"salt":"c2FsdA==","kdfType":1,""" +
            """"kdfIterations":3,"kdfMemory":1024,"kdfParallelism":4,""" +
            """"encKeyValidation_DO_NOT_EDIT":"unused","data":"unused"}"""
        val real = Kdf.argon2
        Kdf.argon2 = { _, _, _ -> throw OutOfMemoryError("Java heap space") }
        try {
            vm.selectSource(ImportSource.BITWARDEN)
            vm.fileLoaded("export.json", export.toByteArray())
            vm.filePassword = "a long file password"
            vm.readBitwarden()
            settle()
        } finally {
            Kdf.argon2 = real
        }
        assertTrue(vm.error.orEmpty(), vm.error.orEmpty().contains("1024 MiB"))
        // Nothing was read, and the password prompt stays for another export or attempt.
        assertTrue(vm.needsFilePassword)
        assertTrue(vm.items.isEmpty())
    }

    @Test
    fun switchingSourceDropsTheLoadedKeystore() {
        vm.fileLoaded("release.p12", generated.bytes)
        vm.storePassword = "store-password"
        vm.selectSource(ImportSource.PASTE)
        assertNoSecrets()
        assertNull(vm.fileName)
    }

    /** Queues the slow work instead of running it, so a test decides when each step finishes. */
    private class HeldDispatcher : CoroutineDispatcher() {
        private val queue = ArrayDeque<Runnable>()

        override fun dispatch(context: CoroutineContext, block: Runnable) {
            queue.addLast(block)
        }

        fun step() = queue.removeFirst().run()

        fun run() {
            while (queue.isNotEmpty()) step()
        }
    }

    private fun heldModel(): HeldDispatcher {
        val held = HeldDispatcher()
        model = ImportViewModel(held)
        return held
    }

    private fun bitwardenExport(vararg names: String): ByteArray {
        val notes = Base64.getEncoder().encodeToString(generated.bytes)
        val items = names.joinToString(",") {
            """{"name":"$it","notes":"$notes","fields":[{"name":"KEYSTORE_PASSWORD","value":"store-password"}]}"""
        }
        return """{"encrypted":false,"items":[$items]}""".toByteArray()
    }

    /** Loads the generated keystore and lists its keys, leaving nothing pending. */
    private fun HeldDispatcher.unlockFile() {
        vm.fileLoaded("release.p12", generated.bytes)
        vm.storePassword = "store-password"
        vm.unlock()
        run()
        assertEquals("upload", vm.alias)
    }

    @Test
    fun switchingSourceDiscardsAPendingBitwardenRead() {
        val held = heldModel()
        vm.selectSource(ImportSource.BITWARDEN)
        vm.fileLoaded("export.json", bitwardenExport("old"))
        assertTrue(vm.busy)

        vm.selectSource(ImportSource.PASTE)
        assertFalse(vm.busy)
        held.run()

        assertEquals(ImportSource.PASTE, vm.source)
        assertNoSecrets()
        assertNull(vm.error)
    }

    @Test
    fun loadingAnotherFileDiscardsAPendingBitwardenRead() {
        val held = heldModel()
        vm.selectSource(ImportSource.BITWARDEN)
        vm.fileLoaded("old.json", bitwardenExport("old-1", "old-2"))
        // Needs a file password first, so nothing newer overwrites what the old read would leave.
        vm.fileLoaded("new.json", """{"encrypted":true,"passwordProtected":true}""".toByteArray())
        held.run()

        assertEquals("new.json", vm.fileName)
        assertTrue(vm.needsFilePassword)
        assertNoSecrets()
        assertFalse(vm.busy)
    }

    @Test
    fun switchingSourceDiscardsAPendingUnlock() {
        val held = heldModel()
        vm.fileLoaded("release.p12", generated.bytes)
        vm.storePassword = "store-password"
        vm.unlock()

        vm.selectSource(ImportSource.PASTE)
        held.run()

        assertNoSecrets()
        assertFalse(vm.busy)
    }

    @Test
    fun loadingAnotherFileDiscardsAPendingUnlockAndItsError() {
        val held = heldModel()
        vm.fileLoaded("old.p12", generated.bytes)
        vm.storePassword = "nope"
        vm.unlock()

        vm.fileLoaded("new.p12", generated.bytes)
        held.run()

        assertNull(vm.error)
        assertTrue(vm.entries.isEmpty())
        assertNull(vm.alias)
        assertTrue(vm.hasKeystore)
        assertFalse(vm.busy)
    }

    @Test
    fun pastingAnotherKeystoreDiscardsAPendingUnlock() {
        val held = heldModel()
        vm.selectSource(ImportSource.PASTE)
        vm.pasted = Base64.getEncoder().encodeToString(generated.bytes)
        vm.usePasted()
        vm.storePassword = "store-password"
        vm.unlock()

        vm.usePasted()
        held.run()

        assertTrue(vm.entries.isEmpty())
        assertNull(vm.alias)
        assertFalse(vm.busy)
    }

    @Test
    fun switchingSourceDiscardsAPendingFinish() {
        val held = heldModel()
        held.unlockFile()
        var handedOver = false
        vm.finish { _, _ -> handedOver = true }

        vm.selectSource(ImportSource.PASTE)
        vm.pasted = "newer input"
        held.run()

        assertFalse(handedOver)
        assertEquals("newer input", vm.pasted)
        assertFalse(vm.busy)
    }

    @Test
    fun loadingAnotherFileDiscardsAPendingFinish() {
        val held = heldModel()
        held.unlockFile()
        var handedOver = false
        vm.finish { _, _ -> handedOver = true }

        vm.fileLoaded("new.p12", generated.bytes)
        held.run()

        assertFalse(handedOver)
        assertEquals("new.p12", vm.fileName)
        assertTrue(vm.hasKeystore)
        assertFalse(vm.busy)
    }

    @Test
    fun selectingAnotherItemDiscardsThePendingUnlockOfThePreviousOne() {
        val held = heldModel()
        vm.selectSource(ImportSource.BITWARDEN)
        vm.fileLoaded("export.json", bitwardenExport("first", "second"))
        held.run()
        var handedOver = false

        vm.selectItem(vm.items[0])
        vm.selectItem(vm.items[1])
        // The first unlock coming back must not end the busy state of the second.
        held.step()
        assertTrue(vm.busy)
        held.run()

        assertEquals("second", vm.selectedItem?.itemName)
        assertEquals("upload", vm.alias)
        assertFalse(vm.busy)
        vm.finish { _, _ -> handedOver = true }
        held.run()
        assertTrue(handedOver)
    }

    @Test
    fun staysBusyWhileTheSingleBitwardenItemIsBeingUnlocked() {
        val held = heldModel()
        vm.selectSource(ImportSource.BITWARDEN)
        vm.fileLoaded("export.json", bitwardenExport("only"))
        // The read finishes and starts the unlock, which is still pending.
        held.step()
        assertTrue(vm.busy)
        held.step()

        assertEquals("upload", vm.alias)
        assertFalse(vm.busy)
    }
}
