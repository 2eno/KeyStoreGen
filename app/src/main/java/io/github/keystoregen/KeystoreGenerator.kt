package io.github.keystoregen

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.time.ZoneOffset
import java.time.ZonedDateTime

enum class KeyType(val label: String, val detail: String) {
    RSA_4096("RSA 4096", "Recommended, same as keytool -keysize 4096"),
    RSA_3072("RSA 3072", "Smaller signatures, still strong"),
    RSA_2048("RSA 2048", "keytool's default size"),
    EC_P256("EC P-256", "Small and fast; not accepted by some older tools"),
}

/** The subject of the self-signed certificate. Only the common name is required. */
data class Subject(
    val commonName: String,
    val organizationalUnit: String = "",
    val organization: String = "",
    val locality: String = "",
    val state: String = "",
    val country: String = "",
) {
    /** RFC 4514 style, the way keytool prints it: CN first. */
    val distinguishedName: String
        get() = listOf(
            "CN" to commonName, "OU" to organizationalUnit, "O" to organization,
            "L" to locality, "ST" to state, "C" to country,
        ).filter { it.second.isNotBlank() }.joinToString(", ") { "${it.first}=${it.second}" }
}

/** Where a keystore came from; imported ones keep their original file and format. */
enum class KeystoreFormat(val label: String) { PKCS12("PKCS#12"), JKS("JKS") }

/** A keystore with one key entry, generated here or imported, plus everything CI needs. */
class SigningKeystore(
    /** The keystore file exactly as saved and uploaded. */
    val bytes: ByteArray,
    val alias: String,
    /** The keystore password. */
    val password: String,
    /** The key password; for PKCS#12 keystores always the keystore password. */
    val keyPassword: String,
    val certificate: X509Certificate,
    val format: KeystoreFormat = KeystoreFormat.PKCS12,
    val imported: Boolean = false,
) {
    val base64: String get() = java.util.Base64.getEncoder().encodeToString(bytes)
    val sha256: String get() = fingerprint("SHA-256")
    val sha1: String get() = fingerprint("SHA-1")

    /** "RSA 4096", "EC P-256" and so on, read from the certificate. */
    val algorithm: String
        get() = when (val key = certificate.publicKey) {
            is java.security.interfaces.RSAPublicKey -> "RSA ${key.modulus.bitLength()}"
            is java.security.interfaces.ECPublicKey -> when (key.params.curve.field.fieldSize) {
                256 -> "EC P-256"
                384 -> "EC P-384"
                521 -> "EC P-521"
                else -> "EC ${key.params.curve.field.fieldSize}"
            }
            else -> key.algorithm
        }

    private fun fingerprint(algorithm: String): String =
        MessageDigest.getInstance(algorithm).digest(certificate.encoded)
            .joinToString(":") { "%02X".format(it) }
}

object KeystoreGenerator {
    /** Minimum length for keystore, key and export-file passwords. */
    const val MIN_PASSWORD_LENGTH = 12

    private const val PASSWORD_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
    private val random = SecureRandom()

    /** Without look-alike characters (0/O, 1/l/I), so it can be typed off a screen. */
    fun randomPassword(length: Int = 32): String {
        val chars = CharArray(length) { PASSWORD_ALPHABET[random.nextInt(PASSWORD_ALPHABET.length)] }
        try {
            // Limitation: the returned String is immutable and cannot be wiped. The password
            // travels as a String through the UI, SigningKeystore and the export code, so only
            // this intermediate buffer can be zeroed (best effort; the GC may have copied it).
            return String(chars)
        } finally {
            chars.fill('\u0000')
        }
    }

    /**
     * The equivalent of `keytool -genkeypair -storetype PKCS12`: a new key pair and a
     * self-signed certificate in a PKCS#12 keystore. Keystore and key share one password,
     * as PKCS#12 keystores require.
     */
    fun generate(
        alias: String,
        password: String,
        subject: Subject,
        validityYears: Int,
        keyType: KeyType = KeyType.RSA_4096,
    ): SigningKeystore {
        require(alias.isNotBlank()) { "The alias is empty" }
        require(password.length >= MIN_PASSWORD_LENGTH) { "The password needs at least $MIN_PASSWORD_LENGTH characters" }
        require(subject.commonName.isNotBlank()) { "The certificate name is empty" }
        require(validityYears in 1..1000) { "The validity must be 1 to 1000 years" }

        val (generator, signatureAlgorithm, algorithmId) = when (keyType) {
            KeyType.EC_P256 -> Triple(
                KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1"), random) },
                "SHA256withECDSA",
                Der.seq(Der.oid("1.2.840.10045.4.3.2")),
            )
            else -> Triple(
                KeyPairGenerator.getInstance("RSA").apply {
                    initialize(keyType.name.removePrefix("RSA_").toInt(), random)
                },
                "SHA256withRSA",
                Der.seq(Der.oid("1.2.840.113549.1.1.11"), Der.NULL),
            )
        }
        val keyPair = generator.generateKeyPair()

        val now = ZonedDateTime.now(ZoneOffset.UTC).withNano(0)
        val name = Der.name(subject.toAttributes())
        val tbs = Der.seq(
            Der.explicit(0, Der.integer(BigInteger.valueOf(2))), // v3
            Der.integer(BigInteger(63, random).add(BigInteger.ONE)),
            algorithmId,
            name,
            Der.seq(Der.time(now), Der.time(now.plusYears(validityYears.toLong()))),
            name,
            keyPair.public.encoded,
        )
        val signature = Signature.getInstance(signatureAlgorithm).run {
            initSign(keyPair.private)
            update(tbs)
            sign()
        }
        val certificate = CertificateFactory.getInstance("X.509")
            .generateCertificate(ByteArrayInputStream(Der.seq(tbs, algorithmId, Der.bitString(signature))))
            as X509Certificate
        certificate.verify(keyPair.public)

        // The password arrives and is returned as a String (see SigningKeystore), which cannot
        // be wiped; only this temporary CharArray copy is zeroed once the keystore is written.
        val chars = password.toCharArray()
        val bytes = try {
            val keyStore = KeyStore.getInstance("PKCS12").apply {
                load(null, null)
                setKeyEntry(alias, keyPair.private, chars, arrayOf(certificate))
            }
            ByteArrayOutputStream().also { keyStore.store(it, chars) }.toByteArray()
        } finally {
            chars.fill('\u0000')
        }
        return SigningKeystore(bytes, alias, password, password, certificate)
    }

    private fun Subject.toAttributes(): List<Pair<String, ByteArray>> = buildList {
        // Most significant first, which is the reverse of how keytool prints it.
        if (country.isNotBlank()) add("2.5.4.6" to Der.printable(country.uppercase()))
        if (state.isNotBlank()) add("2.5.4.8" to Der.utf8(state))
        if (locality.isNotBlank()) add("2.5.4.7" to Der.utf8(locality))
        if (organization.isNotBlank()) add("2.5.4.10" to Der.utf8(organization))
        if (organizationalUnit.isNotBlank()) add("2.5.4.11" to Der.utf8(organizationalUnit))
        add("2.5.4.3" to Der.utf8(commonName))
    }
}
