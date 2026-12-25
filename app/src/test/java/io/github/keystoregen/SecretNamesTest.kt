package io.github.keystoregen

import java.nio.file.Files
import java.util.Base64
import java.util.Properties
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SecretNamesTest {

    // A cheap EC key, only used as a certificate carrier.
    private val base = KeystoreGenerator.generate("base", "secret-password", Subject("T"), 1, KeyType.EC_P256)

    private fun keystore(
        alias: String = "release",
        password: String = "store-pw",
        keyPassword: String = password,
        bytes: ByteArray = byteArrayOf(1, 2, 3, -1, 0, 127),
    ) = SigningKeystore(bytes, alias, password, keyPassword, base.certificate)

    // ─── Names ──────────────────────────────────────────────────────────

    @Test fun `default names match the common release workflow`() {
        val n = SecretNames()
        assertEquals("KEYSTORE", n.keystore)
        assertEquals("KEYSTORE_PASSWORD", n.password)
        assertEquals("KEYSTORE_ALIAS", n.alias)
        assertEquals("KEYSTORE_ALIAS_PASSWORD", n.aliasPassword)
    }

    @Test fun `prefix is prepended to all four names`() {
        val n = SecretNames("MYAPP_")
        assertEquals("MYAPP_KEYSTORE", n.keystore)
        assertEquals("MYAPP_KEYSTORE_PASSWORD", n.password)
        assertEquals("MYAPP_KEYSTORE_ALIAS", n.alias)
        assertEquals("MYAPP_KEYSTORE_ALIAS_PASSWORD", n.aliasPassword)
    }

    @Test fun `prefix is used verbatim without normalisation`() {
        assertEquals("my app-KEYSTORE", SecretNames("my app-").keystore)
        assertEquals("myappKEYSTORE", SecretNames("myapp").keystore)
    }

    @Test fun `very long prefix is kept in full`() {
        val prefix = "A".repeat(10_000) + "_"
        assertEquals(prefix + "KEYSTORE_ALIAS_PASSWORD", SecretNames(prefix).aliasPassword)
        assertTrue(SecretNames.isValidPrefix(prefix))
    }

    // ─── isValidPrefix ──────────────────────────────────────────────────

    @Test fun `empty prefix is valid`() {
        assertTrue(SecretNames.isValidPrefix(""))
    }

    @Test fun `letters digits and underscores are valid`() {
        assertTrue(SecretNames.isValidPrefix("MYAPP_"))
        assertTrue(SecretNames.isValidPrefix("app2_"))
        assertTrue(SecretNames.isValidPrefix("_"))
        assertTrue(SecretNames.isValidPrefix("_1"))
        assertTrue(SecretNames.isValidPrefix("a"))
    }

    @Test fun `prefix starting with a digit is invalid`() {
        assertFalse(SecretNames.isValidPrefix("1APP_"))
        assertFalse(SecretNames.isValidPrefix("9"))
    }

    @Test fun `special characters are invalid`() {
        for (p in listOf("my-app", "my app", "app.", "app/", "app$", "a=b", "app-", "a\$b", "'", "\"", "%")) {
            assertFalse("'$p' should be invalid", SecretNames.isValidPrefix(p))
        }
    }

    @Test fun `whitespace and newlines are invalid`() {
        for (p in listOf(" ", "\t", "\n", "APP\n", "\nAPP", "APP ", " APP")) {
            assertFalse("'${p.replace("\n", "\\n")}' should be invalid", SecretNames.isValidPrefix(p))
        }
    }

    @Test fun `non-ascii letters and digits are invalid`() {
        assertFalse(SecretNames.isValidPrefix("äpp"))
        assertFalse(SecretNames.isValidPrefix("APP_é"))
        assertFalse(SecretNames.isValidPrefix("_٣")) // Arabic-Indic digit
        assertFalse(SecretNames.isValidPrefix("日本"))
        assertFalse(SecretNames.isValidPrefix("A😀"))
    }

    @Test fun `very long valid and invalid prefixes`() {
        assertTrue(SecretNames.isValidPrefix("a".repeat(100_000)))
        assertFalse(SecretNames.isValidPrefix("a".repeat(100_000) + "-"))
    }

    @Test fun `names built from a valid prefix are valid secret names`() {
        val n = SecretNames("MY_")
        for (name in listOf(n.keystore, n.password, n.alias, n.aliasPassword)) {
            assertTrue(SecretNames.isValidPrefix(name))
        }
    }

    // ─── Secret values ──────────────────────────────────────────────────

    @Test fun `secrets come in a fixed order with default names`() {
        val s = keystore().secrets(SecretNames())
        assertEquals(
            listOf("KEYSTORE", "KEYSTORE_PASSWORD", "KEYSTORE_ALIAS", "KEYSTORE_ALIAS_PASSWORD"),
            s.map { it.name },
        )
    }

    @Test fun `secrets use the prefixed names`() {
        val s = keystore().secrets(SecretNames("X_"))
        assertEquals(
            listOf("X_KEYSTORE", "X_KEYSTORE_PASSWORD", "X_KEYSTORE_ALIAS", "X_KEYSTORE_ALIAS_PASSWORD"),
            s.map { it.name },
        )
    }

    @Test fun `secret values are base64 password alias and key password`() {
        val bytes = ByteArray(300) { it.toByte() }
        val ks = keystore(alias = "my-key", password = "storepw", keyPassword = "keypw", bytes = bytes)
        val s = ks.secrets(SecretNames())
        assertEquals(Base64.getEncoder().encodeToString(bytes), s[0].value)
        assertEquals("storepw", s[1].value)
        assertEquals("my-key", s[2].value)
        assertEquals("keypw", s[3].value)
    }

    @Test fun `keystore value is single-line standard base64 that round-trips`() {
        val bytes = ByteArray(5000) { (it * 31).toByte() }
        val value = keystore(bytes = bytes).secrets(SecretNames())[0].value
        assertFalse(value.contains("\n"))
        assertFalse(value.contains("\r"))
        assertTrue(value.matches(Regex("[A-Za-z0-9+/]*={0,2}")))
        assertTrue(Base64.getDecoder().decode(value).contentEquals(bytes))
    }

    @Test fun `empty keystore bytes give an empty base64 value`() {
        assertEquals("", keystore(bytes = ByteArray(0)).secrets(SecretNames())[0].value)
    }

    @Test fun `only the alias is not sensitive`() {
        val s = keystore().secrets(SecretNames())
        assertEquals(listOf(true, true, false, true), s.map { it.sensitive })
    }

    @Test fun `hints describe each secret`() {
        val s = keystore().secrets(SecretNames())
        assertEquals("The keystore file, base64-encoded", s[0].hint)
        assertEquals("Keystore password", s[1].hint)
        assertEquals("Key alias", s[2].hint)
    }

    @Test fun `key password hint depends on whether it matches the keystore password`() {
        assertEquals(
            "Key password (same as the keystore's)",
            keystore(password = "same", keyPassword = "same").secrets(SecretNames())[3].hint,
        )
        assertEquals(
            "Key password",
            keystore(password = "one", keyPassword = "two").secrets(SecretNames())[3].hint,
        )
    }

    @Test fun `special characters in values are passed through unchanged`() {
        val pw = "p@ss w\"rd'\$`\\\n日本😀"
        val alias = "Ключ key.1"
        val s = keystore(alias = alias, password = pw).secrets(SecretNames())
        assertEquals(pw, s[1].value)
        assertEquals(alias, s[2].value)
        assertEquals(pw, s[3].value)
    }

    @Test fun `empty and very long values are passed through`() {
        val long = "x".repeat(100_000)
        val s = keystore(alias = "", password = long, keyPassword = "").secrets(SecretNames())
        assertEquals(long, s[1].value)
        assertEquals("", s[2].value)
        assertEquals("", s[3].value)
        assertEquals("Key password", s[3].hint)
    }

    // ─── Snippets ───────────────────────────────────────────────────────

    @Test fun `signingProperties uses prefixed names and relative keystore path`() {
        val text = Snippets.signingProperties(keystore(alias = "rel", password = "a", keyPassword = "b"), SecretNames("P_"))
        assertEquals(
            "P_KEYSTORE_PASSWORD=a\nP_KEYSTORE_ALIAS=rel\nP_KEYSTORE_ALIAS_PASSWORD=b\nKEYSTORE_FILE=../rel.jks\n",
            text,
        )
    }

    // ─── signing.properties escaping ────────────────────────────────────

    /** Loads the text the way the Gradle snippet does: the saved UTF-8 bytes via Properties.load(InputStream). */
    private fun load(text: String) = Properties().apply { load(text.toByteArray().inputStream()) }

    private fun assertRoundTrips(password: String, keyPassword: String, alias: String) {
        val p = load(Snippets.signingProperties(keystore(alias, password, keyPassword), SecretNames()))
        assertEquals(password, p.getProperty("KEYSTORE_PASSWORD"))
        assertEquals(keyPassword, p.getProperty("KEYSTORE_ALIAS_PASSWORD"))
        assertEquals(alias, p.getProperty("KEYSTORE_ALIAS"))
        assertEquals("../$alias.jks", p.getProperty("KEYSTORE_FILE"))
    }

    @Test fun `non-ascii values load unchanged`() {
        assertRoundTrips("pässwörd-日本😀", "schlüssel€", "Ключ")
    }

    @Test fun `backslashes load unchanged`() {
        assertRoundTrips("pa\\ss\\nword\\", "\\u0041\\\\key", "my\\alias")
    }

    @Test fun `leading spaces load unchanged`() {
        assertRoundTrips("  secret pw ", " key pw", " alias")
    }

    @Test fun `control characters and separators load unchanged`() {
        assertRoundTrips("\tpw\n\r\u000c\u007f", "=:#! pw", "a=b:c")
    }

    @Test fun `preview masks both passwords`() {
        val passwords = listOf(
            "pässwörd-日本😀" to "schlüssel€",
            "pa\\ss\\word" to "key\\pw",
            "  secret pw" to " key pw",
        )
        for ((password, keyPassword) in passwords) {
            val text = Snippets.signingPropertiesPreview(keystore("rel", password, keyPassword), SecretNames())
            assertEquals(
                "KEYSTORE_PASSWORD=••••••••\nKEYSTORE_ALIAS=rel\nKEYSTORE_ALIAS_PASSWORD=••••••••\nKEYSTORE_FILE=../rel.jks\n",
                text,
            )
        }
    }

    @Test fun `keytool command per key type`() {
        assertEquals(
            "keytool -genkeypair -v -keystore k.jks -alias k \\\n  -keyalg RSA -keysize 4096 -validity 3650",
            Snippets.keytool("k", 10, KeyType.RSA_4096),
        )
        assertTrue(Snippets.keytool("k", 1, KeyType.RSA_3072).contains("-keysize 3072 -validity 365"))
        assertTrue(Snippets.keytool("k", 1, KeyType.RSA_2048).contains("-keysize 2048"))
        assertTrue(Snippets.keytool("k", 25, KeyType.EC_P256).contains("-keyalg EC -groupname secp256r1 -validity 9125"))
    }

    @Test fun `keytool and base64 commands embed the alias`() {
        assertTrue(Snippets.keytool("my-alias", 1, KeyType.EC_P256).contains("-keystore my-alias.jks -alias my-alias"))
        val b = Snippets.base64Commands("my-alias")
        assertEquals(
            "base64 -w0 my-alias.jks > keystore.txt      # Linux\n" +
                "base64 -i my-alias.jks -o keystore.txt      # macOS\n",
            b,
        )
    }

    // ─── Shell quoting ──────────────────────────────────────────────────

    /**
     * Runs [script] in a real POSIX shell, with [command] replaced by a function that records
     * its arguments, and returns them per call.
     */
    private fun shellArguments(command: String, script: String): List<List<String>> {
        val dir = Files.createTempDirectory("snippet").toFile()
        try {
            val stub = "$command() { { printf '%s\\0' \"$@\"; printf '\\001'; } >&2; }\n"
            val process = ProcessBuilder("sh", "-c", stub + script).directory(dir).redirectErrorStream(true).start()
            val output = process.inputStream.readBytes().decodeToString()
            assertEquals(output, 0, process.waitFor())
            // keystore.txt comes from the redirect in the base64 commands.
            assertTrue(dir.list()!!.all { it == "keystore.txt" })
            return output.split('\u0001').dropLast(1).map { it.split('\u0000').dropLast(1) }
        } finally {
            dir.deleteRecursively()
        }
    }

    private fun assertLiteralAlias(alias: String) {
        val keytool = shellArguments("keytool", Snippets.keytool(alias, 1, KeyType.EC_P256)).single()
        assertEquals("$alias.jks", keytool[keytool.indexOf("-keystore") + 1])
        assertEquals(alias, keytool[keytool.indexOf("-alias") + 1])
        assertEquals("-keyalg", keytool[keytool.indexOf("-alias") + 2])
        assertEquals(
            listOf(listOf("-w0", "$alias.jks"), listOf("-i", "$alias.jks", "-o", "keystore.txt")),
            shellArguments("base64", Snippets.base64Commands(alias)),
        )
    }

    @Test fun `alias with a space is one literal argument`() {
        assertLiteralAlias("My Key")
    }

    @Test fun `alias with a single quote is one literal argument`() {
        assertLiteralAlias("bob's key")
        assertLiteralAlias("'; touch pwned; '")
    }

    @Test fun `alias with a semicolon is one literal argument`() {
        assertLiteralAlias("key;touch pwned")
    }

    @Test fun `alias with command substitution is one literal argument`() {
        assertLiteralAlias("$(touch pwned)")
        assertLiteralAlias("`touch pwned`")
    }

    @Test fun `gradle snippet reads the prefixed names`() {
        val g = Snippets.gradle(SecretNames("P_"))
        assertTrue(g.contains("storePassword = signing(\"P_KEYSTORE_PASSWORD\")"))
        assertTrue(g.contains("keyAlias = signing(\"P_KEYSTORE_ALIAS\")"))
        assertTrue(g.contains("keyPassword = signing(\"P_KEYSTORE_ALIAS_PASSWORD\")"))
        assertTrue(g.contains("signing(\"KEYSTORE_FILE\")"))
    }

    @Test fun `workflow step references secrets with the prefixed names`() {
        val w = Snippets.workflowStep(SecretNames("P_"))
        assertTrue(w.contains("P_KEYSTORE: \${{ secrets.P_KEYSTORE }}"))
        assertTrue(w.contains("P_KEYSTORE_PASSWORD: \${{ secrets.P_KEYSTORE_PASSWORD }}"))
        assertTrue(w.contains("P_KEYSTORE_ALIAS: \${{ secrets.P_KEYSTORE_ALIAS }}"))
        assertTrue(w.contains("P_KEYSTORE_ALIAS_PASSWORD: \${{ secrets.P_KEYSTORE_ALIAS_PASSWORD }}"))
        assertTrue(w.contains("echo \"\$P_KEYSTORE\" | base64 -d"))
    }

    @Test fun `workflow step with default names`() {
        val w = Snippets.workflowStep(SecretNames())
        assertTrue(w.contains("KEYSTORE: \${{ secrets.KEYSTORE }}"))
        assertTrue(w.startsWith("- name: Decode keystore"))
    }
}
