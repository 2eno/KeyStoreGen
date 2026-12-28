package io.github.keystoregen

import java.io.ByteArrayInputStream
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.cert.X509Certificate
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class KeystoreGeneratorTest {
    private fun load(generated: SigningKeystore): KeyStore =
        KeyStore.getInstance("PKCS12").apply {
            load(ByteArrayInputStream(generated.bytes), generated.password.toCharArray())
        }

    @Test
    fun rsaKeystoreLoadsAndSigns() {
        val generated = KeystoreGenerator.generate(
            "release", "secret-password", Subject("My App", organization = "Me", country = "de"), 30, KeyType.RSA_2048,
        )
        val keyStore = load(generated)
        val key = keyStore.getKey("release", "secret-password".toCharArray()) as PrivateKey
        val cert = keyStore.getCertificate("release") as X509Certificate

        assertEquals("RSA", key.algorithm)
        assertEquals("CN=My App,O=Me,C=DE", cert.subjectX500Principal.name)
        assertEquals(cert.subjectX500Principal, cert.issuerX500Principal)
        assertEquals(3, cert.version)
        cert.checkValidity()
        cert.verify(cert.publicKey)

        val data = "hello".toByteArray()
        val sig = Signature.getInstance("SHA256withRSA").run { initSign(key); update(data); sign() }
        assertTrue(Signature.getInstance("SHA256withRSA").run { initVerify(cert); update(data); verify(sig) })
    }

    @Test
    fun ecKeystoreLoads() {
        val generated = KeystoreGenerator.generate("ec", "secret-password", Subject("EC"), 2080 - 2026, KeyType.EC_P256)
        val cert = load(generated).getCertificate("ec") as X509Certificate
        assertEquals("EC", cert.publicKey.algorithm)
        assertEquals("SHA256withECDSA", cert.sigAlgName)
        // Past 2049 the end date must be a GeneralizedTime, and still parse.
        assertTrue(cert.notAfter.toInstant().toString().startsWith("2080"))
    }

    @Test
    fun fingerprintsHaveTheKeytoolFormat() {
        val generated = KeystoreGenerator.generate("a", "secret-password", Subject("a"), 1, KeyType.EC_P256)
        assertTrue(Regex("([0-9A-F]{2}:){31}[0-9A-F]{2}").matches(generated.sha256))
        assertTrue(Regex("([0-9A-F]{2}:){19}[0-9A-F]{2}").matches(generated.sha1))
    }

    @Test
    fun randomPasswordsAvoidLookAlikes() {
        val password = KeystoreGenerator.randomPassword()
        assertEquals(32, password.length)
        assertTrue(password.none { it in "0O1lI" })
    }

    @Test
    fun randomPasswordHasExpectedLengthAndAlphabet() {
        val alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
        for (length in listOf(1, 16, 32, 64)) {
            val password = KeystoreGenerator.randomPassword(length)
            assertEquals(length, password.length)
            assertTrue(password.all { it in alphabet })
        }
        assertTrue(KeystoreGenerator.randomPassword() != KeystoreGenerator.randomPassword())
    }

    @Test
    fun passwordStaysIntactAfterWipingTemporaryBuffer() {
        val password = KeystoreGenerator.randomPassword()
        val generated = KeystoreGenerator.generate("a", password, Subject("X"), 1, KeyType.EC_P256)
        assertEquals(password, generated.password)
        assertEquals(32, generated.password.length)
        // The keystore must open with the original password, not a zeroed buffer.
        assertTrue(load(generated).getKey("a", password.toCharArray()) is PrivateKey)
    }

    @Test
    fun passwordOfMinimumLengthIsAcceptedAndShorterRejected() {
        val min = KeystoreGenerator.MIN_PASSWORD_LENGTH
        assertTrue(min >= 12)
        KeystoreGenerator.generate("a", "x".repeat(min), Subject("X"), 1, KeyType.EC_P256)
        val e = org.junit.Assert.assertThrows(IllegalArgumentException::class.java) {
            KeystoreGenerator.generate("a", "x".repeat(min - 1), Subject("X"), 1, KeyType.EC_P256)
        }
        assertTrue(e.message!!.contains("$min"))
    }

    private fun gen(
        alias: String = "a",
        password: String = "secret-password",
        subject: Subject = Subject("X"),
        years: Int = 1,
    ) = KeystoreGenerator.generate(alias, password, subject, years, KeyType.EC_P256)

    private fun assertRejected(message: String, block: () -> Unit) {
        val e = assertThrows(IllegalArgumentException::class.java) { block() }
        assertEquals(message, e.message)
    }

    @Test
    fun blankAliasIsRejected() {
        for (alias in listOf("", " ", "\t\n")) {
            assertRejected("The alias is empty") { gen(alias = alias) }
        }
    }

    @Test
    fun oneCharacterAliasIsAccepted() {
        assertEquals("a", gen(alias = "a").alias)
    }

    @Test
    fun passwordShorterThanMinimumIsRejected() {
        val min = KeystoreGenerator.MIN_PASSWORD_LENGTH
        val message = "The password needs at least $min characters"
        assertRejected(message) { gen(password = "") }
        assertRejected(message) { gen(password = "x".repeat(min - 1)) }
    }

    @Test
    fun passwordOfExactlyMinimumLengthOpensTheKeystore() {
        val password = "x".repeat(KeystoreGenerator.MIN_PASSWORD_LENGTH)
        val generated = gen(password = password)
        assertTrue(load(generated).getKey("a", password.toCharArray()) is PrivateKey)
    }

    @Test
    fun blankCommonNameIsRejected() {
        for (cn in listOf("", "   ")) {
            assertRejected("The certificate name is empty") { gen(subject = Subject(cn, organization = "Me")) }
        }
    }

    @Test
    fun singleCharacterCommonNameIsAccepted() {
        val cert = load(gen(subject = Subject("Z"))).getCertificate("a") as X509Certificate
        assertEquals("CN=Z", cert.subjectX500Principal.name)
    }

    @Test
    fun validityOutsideOneToThousandYearsIsRejected() {
        for (years in listOf(Int.MIN_VALUE, -1, 0, 1001, Int.MAX_VALUE)) {
            assertRejected("The validity must be 1 to 1000 years") { gen(years = years) }
        }
    }

    @Test
    fun validityBoundariesAreAccepted() {
        for (years in listOf(1, 1000)) {
            val cert = load(gen(years = years)).getCertificate("a") as X509Certificate
            val lifetimeYears = (cert.notAfter.time - cert.notBefore.time) / (365.25 * 24 * 3600 * 1000)
            assertEquals(years.toDouble(), lifetimeYears, 1.0)
        }
    }
}
