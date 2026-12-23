package io.github.keystoregen.ui

import io.github.keystoregen.KeyType
import io.github.keystoregen.KeystoreGenerator
import io.github.keystoregen.MainViewModel
import io.github.keystoregen.Subject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class SaveHandlerTest {
    /** Documents by name, standing in for what the file picker hands back. */
    private class FakeFiles(vararg initial: Pair<String, String>) : SaveFiles<String> {
        val documents = initial.associate { it.first to it.second.toByteArray() }.toMutableMap()
        var deletable = true

        override fun write(uri: String, bytes: ByteArray) {
            documents[uri] = bytes
        }

        override fun isEmpty(uri: String) = documents.getValue(uri).isEmpty()

        override fun delete(uri: String): Boolean {
            if (deletable) documents.remove(uri)
            return deletable
        }
    }

    private val messages = mutableListOf<String>()
    private val errors = mutableListOf<Throwable>()

    private fun handler(files: FakeFiles, vm: MainViewModel = MainViewModel()) =
        SaveHandler(vm, files, { messages += it }, { errors += it })

    private val saves: List<SaveHandler<String>.(String?) -> Unit> =
        listOf({ saveKeystore(it) }, { saveSigningProperties(it) }, { saveBitwarden(it) })

    @Test
    fun everySaveWithoutKeystoreReportsAnErrorAndRemovesTheEmptyDocument() {
        for (save in saves) {
            val files = FakeFiles("new" to "")
            errors.clear()

            handler(files).save("new")

            assertEquals(1, errors.size)
            assertTrue(errors.single().message!!.startsWith("Nothing was saved."))
            assertTrue(files.documents.isEmpty())
            assertTrue(messages.isEmpty())
        }
    }

    @Test
    fun existingContentIsNeverRemoved() {
        for (save in saves) {
            val files = FakeFiles("old" to "backup")
            errors.clear()

            handler(files).save("old")

            assertEquals(1, errors.size)
            assertArrayEquals("backup".toByteArray(), files.documents["old"])
        }
    }

    @Test
    fun errorMentionsADocumentThatCouldNotBeRemoved() {
        val files = FakeFiles("new" to "").apply { deletable = false }

        handler(files).saveKeystore("new")

        assertTrue(errors.single().message!!.contains("does not hold this key"))
    }

    @Test
    fun cancelledPickerStaysSilent() {
        for (save in saves) handler(FakeFiles()).save(null)

        assertTrue(errors.isEmpty())
        assertTrue(messages.isEmpty())
    }

    @Test
    fun keystoreIsWrittenWhenPresent() {
        val vm = MainViewModel()
        val keystore = KeystoreGenerator.generate(
            "a", "x".repeat(KeystoreGenerator.MIN_PASSWORD_LENGTH), Subject("a"), 1, KeyType.EC_P256,
        )
        vm.useKeystore(keystore, null)
        val files = FakeFiles("new" to "")

        handler(files, vm).saveKeystore("new")

        assertArrayEquals(keystore.bytes, files.documents["new"])
        assertEquals(listOf("Keystore saved"), messages)
        assertTrue(errors.isEmpty())
    }
}
