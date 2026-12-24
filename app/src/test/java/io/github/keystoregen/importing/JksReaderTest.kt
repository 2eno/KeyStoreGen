package io.github.keystoregen.importing

import io.github.keystoregen.KeyType
import io.github.keystoregen.KeystoreGenerator
import io.github.keystoregen.Subject
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.security.KeyStore
import java.security.MessageDigest
import java.security.cert.Certificate
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class JksReaderTest {
    private val pass = "store-password"
    private val cert: Certificate = KeystoreGenerator.generate("upload", pass, Subject("Test"), 25, KeyType.EC_P256).let {
        KeyStore.getInstance("PKCS12").apply { load(ByteArrayInputStream(it.bytes), pass.toCharArray()) }.getCertificate("upload")
    }

    /** Appends the JKS integrity hash, so manipulated bodies still pass the password check. */
    private fun sign(body: ByteArray): ByteArray {
        val md = MessageDigest.getInstance("SHA-1")
        md.update(pass.flatMap { listOf((it.code shr 8).toByte(), it.code.toByte()) }.toByteArray())
        md.update("Mighty Aphrodite".toByteArray())
        return body + md.digest(body)
    }

    private fun body(version: Int = 2, block: DataOutputStream.() -> Unit): ByteArray {
        val out = ByteArrayOutputStream()
        DataOutputStream(out).apply { writeInt(0xFEEDFEED.toInt()); writeInt(version); block() }
        return out.toByteArray()
    }

    private fun DataOutputStream.certificate(version: Int = 2) {
        if (version == 2) writeUTF("X.509")
        cert.encoded.let { writeInt(it.size); write(it) }
    }

    private fun assertRejected(bytes: ByteArray, part: String) {
        try {
            JksReader.read(bytes, pass)
            fail("expected IllegalArgumentException")
        } catch (e: IllegalArgumentException) {
            assertTrue(e.message, e.message!!.contains(part))
        }
    }

    @Test
    fun rejectsHugeEntryCount() = assertRejected(sign(body { writeInt(Int.MAX_VALUE) }), "entry count")

    @Test
    fun rejectsNegativeEntryCount() = assertRejected(sign(body { writeInt(-1) }), "entry count")

    @Test
    fun rejectsNegativeKeyLength() = assertRejected(sign(body {
        writeInt(1); writeInt(1); writeUTF("a"); writeLong(0); writeInt(-5)
    }), "private key length")

    @Test
    fun rejectsHugeKeyLength() = assertRejected(sign(body {
        writeInt(1); writeInt(1); writeUTF("a"); writeLong(0); writeInt(Int.MAX_VALUE)
    }), "private key length")

    @Test
    fun rejectsHugeChainCount() = assertRejected(sign(body {
        writeInt(1); writeInt(1); writeUTF("a"); writeLong(0); writeInt(0); writeInt(Int.MAX_VALUE)
    }), "certificate count")

    @Test
    fun rejectsNegativeCertificateLength() = assertRejected(sign(body {
        writeInt(1); writeInt(2); writeUTF("c"); writeLong(0); writeUTF("X.509"); writeInt(-1)
    }), "certificate length")

    @Test
    fun rejectsTruncatedBody() = assertRejected(sign(body {
        writeInt(1); writeInt(2); writeUTF("c"); writeLong(0)
    }), "truncated")

    @Test
    fun rejectsTruncatedHeader() = assertRejected(sign(byteArrayOf(0xFE.toByte(), 0xED.toByte(), 0xFE.toByte(), 0xED.toByte(), 0, 0)), "truncated")

    @Test
    fun rejectsUnknownVersion() = assertRejected(sign(body(3) { writeInt(0) }), "version 3")

    private fun der(tag: Int, content: ByteArray) = byteArrayOf(tag.toByte(), content.size.toByte()) + content

    /** OID 1.3.6.1.4.1.42.2.17.1.1, Sun's KeyProtector. */
    private val keyProtectorOid = byteArrayOf(0x2B, 6, 1, 4, 1, 0x2A, 2, 0x11, 1, 1)

    private fun assertKeyRejected(protectedKey: ByteArray, message: String) {
        try {
            JksReader.privateKey(JksReader.Entry("a", protectedKey, emptyList()), "x")
            fail("expected IllegalArgumentException")
        } catch (e: IllegalArgumentException) {
            assertEquals(message, e.message)
        }
    }

    @Test
    fun rejectsTooShortProtectedKey() {
        val info = der(0x30, der(0x30, der(0x06, keyProtectorOid)) + der(0x04, ByteArray(39)))
        assertKeyRejected(info, "Corrupt JKS keystore: protected key too short")
    }

    @Test
    fun rejectsDerWithMissingOrImpossibleLength() {
        listOf(
            byteArrayOf(0x30), // no length byte
            byteArrayOf(0x30, 0x82.toByte(), 1), // length bytes cut off
            byteArrayOf(0x30, 0x84.toByte(), -1, -1, -1, -1), // negative length
            byteArrayOf(0x30, 0x84.toByte(), 0x7F, -1, -1, -1), // length overflows the position
        ).forEach { assertKeyRejected(it, "Malformed key data") }
    }

    /** The JDK's own JKS writer protects the key, independently of [JksReader]. */
    @Test
    fun recoversPrivateKeyWrittenByTheJdk() {
        val source = KeyStore.getInstance("PKCS12").apply {
            load(ByteArrayInputStream(KeystoreGenerator.generate("upload", pass, Subject("Test"), 25, KeyType.EC_P256).bytes), pass.toCharArray())
        }
        val key = source.getKey("upload", pass.toCharArray())
        val bytes = ByteArrayOutputStream().also { out ->
            KeyStore.getInstance("JKS").apply {
                load(null, null)
                setKeyEntry("upload", key, "key-pass".toCharArray(), source.getCertificateChain("upload"))
            }.store(out, pass.toCharArray())
        }.toByteArray()

        val entry = JksReader.read(bytes, pass).single()

        assertArrayEquals(key.encoded, JksReader.privateKey(entry, "key-pass").encoded)
        assertThrows(WrongPasswordException::class.java) { JksReader.privateKey(entry, "wrong") }
    }

    @Test
    fun readsTrustedCertsAndKeysInBothVersions() {
        for (version in 1..2) {
            val bytes = sign(body(version) {
                writeInt(2)
                writeInt(2); writeUTF("trusted"); writeLong(0); certificate(version)
                writeInt(1); writeUTF("key"); writeLong(0); writeInt(3); write(byteArrayOf(1, 2, 3))
                writeInt(1); certificate(version)
            })
            val entry = JksReader.read(bytes, pass).single()
            assertEquals("key", entry.alias)
            assertEquals(cert, entry.chain.single())
        }
    }

    @Test
    fun trustedCertOnlyYieldsNoKeys() {
        val bytes = sign(body { writeInt(1); writeInt(2); writeUTF("t"); writeLong(0); certificate() })
        assertTrue(JksReader.read(bytes, pass).isEmpty())
    }
}
