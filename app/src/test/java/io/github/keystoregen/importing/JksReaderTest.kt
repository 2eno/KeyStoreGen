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
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class JksReaderTest {
    private val pass = "store-pass"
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

    @Test
    fun rejectsTooShortProtectedKey() {
        val entry = JksReader.Entry("a", byteArrayOf(0x30, 0x00), emptyList())
        try {
            JksReader.privateKey(entry, "x")
            fail("expected exception")
        } catch (e: IllegalArgumentException) {
            // Malformed DER is reported as IllegalArgumentException too.
        }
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
