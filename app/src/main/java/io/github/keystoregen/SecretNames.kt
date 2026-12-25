package io.github.keystoregen

/**
 * Names of the four CI secrets. The defaults match the common Android release workflow
 * (and this repo's own); a prefix helps when one repository signs several apps.
 */
data class SecretNames(val prefix: String = "") {
    val keystore get() = "${prefix}KEYSTORE"
    val password get() = "${prefix}KEYSTORE_PASSWORD"
    val alias get() = "${prefix}KEYSTORE_ALIAS"
    val aliasPassword get() = "${prefix}KEYSTORE_ALIAS_PASSWORD"

    companion object {
        /** Secret names may only hold letters, digits and underscores, and can't start with a digit. */
        fun isValidPrefix(prefix: String) = prefix.isEmpty() || Regex("[A-Za-z_][A-Za-z0-9_]*").matches(prefix)
    }
}

/** A secret the user copies into GitHub, with the value it gets. */
data class Secret(val name: String, val value: String, val sensitive: Boolean, val hint: String)

fun SigningKeystore.secrets(names: SecretNames) = listOf(
    Secret(names.keystore, base64, true, "The keystore file, base64-encoded"),
    Secret(names.password, password, true, "Keystore password"),
    Secret(names.alias, alias, false, "Key alias"),
    Secret(
        names.aliasPassword, keyPassword, true,
        if (keyPassword == password) "Key password (same as the keystore's)" else "Key password",
    ),
)

object Snippets {
    /** signing.properties for local builds; the path is relative to the app/ module. */
    fun signingProperties(keystore: SigningKeystore, names: SecretNames) =
        properties(keystore.alias, names, escape(keystore.password), escape(keystore.keyPassword))

    /** [signingProperties] as shown on screen, with both passwords masked. */
    fun signingPropertiesPreview(keystore: SigningKeystore, names: SecretNames) =
        properties(keystore.alias, names, MASK, MASK)

    private const val MASK = "••••••••"

    /** [password] and [keyPassword] are inserted as they are. */
    private fun properties(alias: String, names: SecretNames, password: String, keyPassword: String) = """
        |${names.password}=$password
        |${names.alias}=${escape(alias)}
        |${names.aliasPassword}=$keyPassword
        |KEYSTORE_FILE=${escape("../$alias.jks")}
        |""".trimMargin()

    /**
     * Escapes a value for java.util.Properties.load(InputStream), which reads ISO-8859-1,
     * treats backslashes as escapes and skips whitespace in front of a value.
     */
    private fun escape(value: String) = buildString {
        value.forEachIndexed { i, c ->
            when {
                c == '\\' -> append("\\\\")
                c == ' ' && i == 0 -> append("\\ ")
                c in ' '..'~' -> append(c)
                else -> append("\\u").append(c.code.toString(16).padStart(4, '0'))
            }
        }
    }

    fun keytool(alias: String, years: Int, keyType: KeyType): String {
        val algorithm = when (keyType) {
            KeyType.EC_P256 -> "-keyalg EC -groupname secp256r1"
            else -> "-keyalg RSA -keysize ${keyType.name.removePrefix("RSA_")}"
        }
        return "keytool -genkeypair -v -keystore ${shellQuote("$alias.jks")} -alias ${shellQuote(alias)} \\\n  $algorithm -validity ${years * 365}"
    }

    fun base64Commands(alias: String): String {
        val file = shellQuote("$alias.jks")
        // Not trimMargin: a line break in the alias must not let it strip parts of the file name.
        return "base64 -w0 $file > keystore.txt      # Linux\n" +
            "base64 -i $file -o keystore.txt      # macOS\n"
    }

    /** One literal POSIX shell word; an imported alias can hold spaces or shell metacharacters. */
    private fun shellQuote(value: String) =
        if (SHELL_SAFE.matches(value)) value else "'${value.replace("'", "'\\''")}'"

    private val SHELL_SAFE = Regex("[A-Za-z0-9._-]*")

    fun gradle(names: SecretNames) = """
        |// app/build.gradle.kts
        |val signingProps = java.util.Properties().apply {
        |    rootProject.file("signing.properties").takeIf { it.exists() }?.inputStream()?.use(::load)
        |}
        |fun signing(name: String) = signingProps.getProperty(name) ?: System.getenv(name)
        |
        |android {
        |    signingConfigs {
        |        create("release") {
        |            storeFile = signing("KEYSTORE_FILE")?.let(::file)
        |            storePassword = signing("${names.password}")
        |            keyAlias = signing("${names.alias}")
        |            keyPassword = signing("${names.aliasPassword}")
        |        }
        |    }
        |    buildTypes {
        |        release { signingConfig = signingConfigs.getByName("release") }
        |    }
        |}
        |""".trimMargin()

    fun workflowStep(names: SecretNames) = """
        |- name: Decode keystore
        |  env:
        |    ${names.keystore}: ${'$'}{{ secrets.${names.keystore} }}
        |  run: |
        |    if [ -n "${'$'}${names.keystore}" ]; then
        |      echo "${'$'}${names.keystore}" | base64 -d > "${'$'}RUNNER_TEMP/release.jks"
        |      echo "KEYSTORE_FILE=${'$'}RUNNER_TEMP/release.jks" >> "${'$'}GITHUB_ENV"
        |    fi
        |
        |- name: Build release APK
        |  env:
        |    ${names.password}: ${'$'}{{ secrets.${names.password} }}
        |    ${names.alias}: ${'$'}{{ secrets.${names.alias} }}
        |    ${names.aliasPassword}: ${'$'}{{ secrets.${names.aliasPassword} }}
        |  run: ./gradlew assembleRelease
        |""".trimMargin()
}
