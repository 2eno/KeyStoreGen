package io.github.keystoregen

import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * A password-protected Bitwarden JSON export holding one secure note: the notes are the
 * base64 keystore, the custom fields hold the other secrets. Import it at
 * vault.bitwarden.com → Tools → Import data → "Bitwarden (json)".
 *
 * The format follows Bitwarden's own exporter: PBKDF2-SHA256 over the file password with
 * the base64 salt string as salt, HKDF-expanded into an AES-256-CBC key and an
 * HMAC-SHA256 key, every value an "EncString" of type 2.
 */
object BitwardenExport {
    const val KDF_ITERATIONS = 600_000

    private const val CIPHER_SECURE_NOTE = 2
    private const val FIELD_TEXT = 0
    private const val FIELD_HIDDEN = 1

    private val random = SecureRandom()
    private val b64 = Base64.getEncoder()

    class Key(val enc: ByteArray, val mac: ByteArray)

    /** The custom fields of the secure note as (name, value, type); shared by the export file and the API upload. */
    fun itemFields(keystore: SigningKeystore, names: SecretNames): List<Triple<String, String, Int>> = listOf(
        Triple(names.password, keystore.password, FIELD_HIDDEN),
        Triple(names.alias, keystore.alias, FIELD_TEXT),
        Triple(names.aliasPassword, keystore.keyPassword, FIELD_HIDDEN),
        Triple("SHA-256 fingerprint", keystore.sha256, FIELD_TEXT),
        Triple("SHA-1 fingerprint", keystore.sha1, FIELD_TEXT),
        Triple("Valid until", keystore.certificate.notAfter.toInstant().toString(), FIELD_TEXT),
    )

    fun plainJson(keystore: SigningKeystore, itemName: String, names: SecretNames): String {
        val fields = itemFields(keystore, names).joinToString(",") { (name, value, type) ->
            """{"name":${str(name)},"value":${str(value)},"type":$type,"linkedId":null}"""
        }
        return """{"encrypted":false,"folders":[],"items":[{"id":null,"organizationId":null,""" +
            """"folderId":null,"collectionIds":null,"type":$CIPHER_SECURE_NOTE,"reprompt":0,""" +
            """"name":${str(itemName)},"notes":${str(keystore.base64)},"favorite":false,""" +
            """"secureNote":{"type":0},"fields":[$fields]}]}"""
    }

    fun encryptedJson(plainJson: String, filePassword: String): String {
        require(filePassword.length >= KeystoreGenerator.MIN_PASSWORD_LENGTH) {
            "The file password needs at least ${KeystoreGenerator.MIN_PASSWORD_LENGTH} characters"
        }
        val salt = b64.encodeToString(ByteArray(16).also(random::nextBytes))
        val key = deriveKey(filePassword, salt, KDF_ITERATIONS)
        return """{"encrypted":true,"passwordProtected":true,"salt":${str(salt)},"kdfType":0,""" +
            """"kdfIterations":$KDF_ITERATIONS,""" +
            """"encKeyValidation_DO_NOT_EDIT":${str(encrypt(UUID.randomUUID().toString(), key))},""" +
            """"data":${str(encrypt(plainJson, key))}}"""
    }

    fun deriveKey(password: String, salt: String, iterations: Int): Key =
        stretch(Kdf(Kdf.PBKDF2, iterations).masterKey(password, salt))

    /** Argon2id, which Bitwarden accounts can choose instead of PBKDF2. */
    fun deriveKeyArgon2(password: String, salt: String, iterations: Int, memoryMiB: Int, parallelism: Int): Key =
        stretch(Kdf(Kdf.ARGON2ID, iterations, memoryMiB, parallelism).masterKey(password, salt))

    /** Bitwarden's KDF settings, the same for accounts and password-protected exports. */
    data class Kdf(val type: Int, val iterations: Int, val memoryMiB: Int? = null, val parallelism: Int? = null) {
        init {
            // Settings come from untrusted servers and files: bound them before any work or allocation.
            val safe = when (type) {
                PBKDF2 -> iterations in 1..MAX_PBKDF2_ITERATIONS
                ARGON2ID -> iterations in 1..MAX_ARGON2_ITERATIONS &&
                    memoryMiB != null && memoryMiB in MIN_ARGON2_MEMORY_MIB..MAX_ARGON2_MEMORY_MIB &&
                    parallelism != null && parallelism in 1..MAX_ARGON2_PARALLELISM
                else -> true // an unknown type is rejected by masterKey
            }
            require(safe) { "Unsupported or unsafe KDF settings" }
        }

        /**
         * The 32-byte master key. [salt] is the export's salt string, or the account's
         * email (trimmed, lower case); Argon2id takes its SHA-256.
         */
        fun masterKey(password: String, salt: String): ByteArray = when (type) {
            PBKDF2 -> pbkdf2(password.toByteArray(), salt.toByteArray(), iterations)
            ARGON2ID -> {
                val params = org.bouncycastle.crypto.params.Argon2Parameters.Builder(org.bouncycastle.crypto.params.Argon2Parameters.ARGON2_id)
                    .withVersion(org.bouncycastle.crypto.params.Argon2Parameters.ARGON2_VERSION_13)
                    .withSalt(MessageDigest.getInstance("SHA-256").digest(salt.toByteArray()))
                    .withIterations(iterations)
                    .withMemoryAsKB(requireNotNull(memoryMiB) { "Argon2id needs a memory size" } * 1024)
                    .withParallelism(requireNotNull(parallelism) { "Argon2id needs a parallelism" })
                    .build()
                try {
                    ByteArray(32).also { argon2(params, password.toByteArray(), it) }
                } catch (e: OutOfMemoryError) {
                    // An Error would get past the callers' error handling and crash the app, losing an unsaved key.
                    throw IllegalArgumentException(
                        "Argon2id with $memoryMiB MiB of memory is too much for this device. " +
                            "In your Bitwarden security settings, lower the KDF memory or switch to PBKDF2, then try again. " +
                            "To import a keystore, you can also use a plain or PBKDF2-protected export.",
                        e,
                    )
                }
            }
            else -> throw IllegalArgumentException("Unknown Bitwarden KDF $type")
        }

        companion object {
            const val PBKDF2 = 0
            const val ARGON2ID = 1
            const val MAX_PBKDF2_ITERATIONS = 10_000_000
            const val MAX_ARGON2_ITERATIONS = 100
            const val MIN_ARGON2_MEMORY_MIB = 8
            const val MAX_ARGON2_MEMORY_MIB = 1024
            const val MAX_ARGON2_PARALLELISM = 16

            /** Fills the last argument with the hash; replaceable so tests can make the allocation fail. */
            @Volatile
            internal var argon2: (org.bouncycastle.crypto.params.Argon2Parameters, ByteArray, ByteArray) -> Unit =
                { params, password, out ->
                    org.bouncycastle.crypto.generators.Argon2BytesGenerator().apply { init(params) }
                        .generateBytes(password, out)
                }
        }
    }

    /** HKDF-expands a master key into the AES and HMAC keys that open the vault key. */
    fun stretch(master: ByteArray) = Key(hkdfExpand(master, "enc"), hkdfExpand(master, "mac"))

    /** What the server checks at login instead of the master password: one PBKDF2 round over the master key. */
    fun masterPasswordHash(masterKey: ByteArray, password: String): String =
        b64.encodeToString(pbkdf2(masterKey, password.toByteArray(), 1))

    fun encrypt(plain: String, key: Key): String {
        val iv = ByteArray(16).also(random::nextBytes)
        val ct = Cipher.getInstance("AES/CBC/PKCS5Padding").run {
            init(Cipher.ENCRYPT_MODE, SecretKeySpec(key.enc, "AES"), IvParameterSpec(iv))
            doFinal(plain.toByteArray())
        }
        val mac = hmac(key.mac, iv + ct)
        return "2." + b64.encodeToString(iv) + "|" + b64.encodeToString(ct) + "|" + b64.encodeToString(mac)
    }

    fun decrypt(encString: String, key: Key): String = String(decryptBytes(encString, key))

    /**
     * Opens an EncString: type 2 (AES-CBC with HMAC) with [key], or the type 0 of very old
     * accounts (AES-CBC without MAC), which only ever held a vault key under the bare master key.
     */
    fun decryptBytes(encString: String, key: Key, masterKey: ByteArray? = null): ByteArray {
        val type = encString.substringBefore('.', "")
        val parts = encString.substringAfter('.').split('|').map(Base64.getDecoder()::decode)
        val (iv, ct) = parts
        val aesKey = when (type) {
            "2" -> {
                require(parts.size == 3 && MessageDigest.isEqual(hmac(key.mac, iv + ct), parts[2])) { "Bad MAC" }
                key.enc
            }
            "0" -> requireNotNull(masterKey) { "Unsupported EncString type" }
            else -> throw IllegalArgumentException("Unsupported EncString type")
        }
        return Cipher.getInstance("AES/CBC/PKCS5Padding").run {
            init(Cipher.DECRYPT_MODE, SecretKeySpec(aesKey, "AES"), IvParameterSpec(iv))
            doFinal(ct)
        }
    }

    /** PBKDF2-HMAC-SHA256 with one output block, which is all a 32-byte key needs. */
    private fun pbkdf2(password: ByteArray, salt: ByteArray, iterations: Int): ByteArray {
        val mac = Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(password, "HmacSHA256")) }
        var u = mac.doFinal(salt + byteArrayOf(0, 0, 0, 1))
        val out = u.copyOf()
        repeat(iterations - 1) {
            u = mac.doFinal(u)
            for (i in out.indices) out[i] = (out[i].toInt() xor u[i].toInt()).toByte()
        }
        return out
    }

    private fun hkdfExpand(prk: ByteArray, info: String) = hmac(prk, info.toByteArray() + byteArrayOf(1))

    private fun hmac(key: ByteArray, data: ByteArray): ByteArray =
        Mac.getInstance("HmacSHA256").run {
            init(SecretKeySpec(key, "HmacSHA256"))
            doFinal(data)
        }

    private fun str(value: String) = buildString {
        append('"')
        for (c in value) when {
            c == '"' -> append("\\\"")
            c == '\\' -> append("\\\\")
            c < ' ' -> append("\\u%04x".format(c.code))
            else -> append(c)
        }
        append('"')
    }
}
