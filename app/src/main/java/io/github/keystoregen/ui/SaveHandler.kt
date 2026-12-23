package io.github.keystoregen.ui

import io.github.keystoregen.KeystoreLostException
import io.github.keystoregen.MainViewModel
import io.github.keystoregen.SigningKeystore
import io.github.keystoregen.Snippets

/** The documents the file picker hands back; [U] is a Uri, except in tests. */
interface SaveFiles<U> {
    fun write(uri: U, bytes: ByteArray)
    fun isEmpty(uri: U): Boolean
    fun delete(uri: U): Boolean
}

/**
 * What happens when a "save as" picker returns. Android may have killed the process while the
 * picker was open, and with it the key, which is deliberately never persisted.
 */
class SaveHandler<U>(
    private val vm: MainViewModel,
    private val files: SaveFiles<U>,
    private val message: (String) -> Unit,
    private val onError: (Throwable) -> Unit,
) {
    fun saveKeystore(uri: U?) = withKeystore(uri) { target, keystore ->
        write(target, keystore.bytes, "Keystore saved")
    }

    fun saveSigningProperties(uri: U?) = withKeystore(uri) { target, keystore ->
        write(target, Snippets.signingProperties(keystore, vm.secretNames).toByteArray(), "signing.properties saved")
    }

    fun saveBitwarden(uri: U?) = withKeystore(uri) { target, _ ->
        message("Encrypting…")
        vm.exportBitwarden { result ->
            result.onSuccess { write(target, it, "Bitwarden export saved") }.onFailure(onError)
        }
    }

    private fun withKeystore(uri: U?, save: (U, SigningKeystore) -> Unit) {
        if (uri == null) return
        val keystore = vm.keystore
        if (keystore != null) return save(uri, keystore)
        // CreateDocument has already created the file. Remove it only while it is empty: the
        // user may have picked an existing file, and when in doubt it stays.
        val removed = runCatching { files.isEmpty(uri) && files.delete(uri) }.getOrDefault(false)
        onError(KeystoreLostException(fileLeftBehind = !removed))
    }

    private fun write(uri: U, bytes: ByteArray, done: String) {
        runCatching { files.write(uri, bytes) }.onSuccess { message(done) }.onFailure(onError)
    }
}
