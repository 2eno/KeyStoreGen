package io.github.keystoregen

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private val GITHUB_PREFIX = Regex(
    """^(?:(?:https?://(?:[^/@?#]+@)?)?(?:www\.)?github\.com/|(?:ssh://)?git@github\.com[:/])""",
    RegexOption.IGNORE_CASE,
)
// Owners have no dots, so a host name can't pass as one.
private val OWNER = Regex("[A-Za-z0-9_-]+")
private val REPO_NAME = Regex("[A-Za-z0-9_.-]+")
private val DOT_SEGMENTS = setOf(".", "..")

private fun parseRepository(input: String): String? {
    val prefix = GITHUB_PREFIX.find(input)
    val path = if (prefix == null) input else {
        input.substring(prefix.value.length).substringBefore('?').substringBefore('#')
    }
    val segments = path.removeSuffix("/").split('/')
    // Only a URL may go deeper than owner/name.
    if (segments.size < 2 || (prefix == null && segments.size > 2)) return null
    if (segments.any { it in DOT_SEGMENTS }) return null
    val owner = segments[0]
    val name = segments[1].removeSuffix(".git")
    if (!OWNER.matches(owner) || !REPO_NAME.matches(name) || name in DOT_SEGMENTS) return null
    return "$owner/$name"
}

/** A save was asked for, but the key is gone: it only lives as long as the app process. */
class KeystoreLostException(fileLeftBehind: Boolean = false) : IllegalStateException(
    "Nothing was saved. The signing key is no longer in memory, most likely because Android closed " +
        "the app in the meantime. Create or import the key again, then save it." +
        if (fileLeftBehind) " The file you picked is still there, but it does not hold this key." else ""
)

/**
 * Holds the form and the generated key. The key lives only in memory: it survives
 * rotation, but is gone once the app process ends, unless the user saved it.
 */
class MainViewModel(
    private val generationDispatcher: CoroutineDispatcher = Dispatchers.Default,
) : ViewModel() {
    /** Generate a new key, or bring in an existing one. */
    var importing by mutableStateOf(false)

    // Key
    var alias by mutableStateOf("release")
    var validityYears by mutableStateOf("100")
    var keyType by mutableStateOf(KeyType.RSA_4096)

    // Certificate subject
    var commonName by mutableStateOf("")
    var organizationalUnit by mutableStateOf("")
    var organization by mutableStateOf("")
    var locality by mutableStateOf("")
    var state by mutableStateOf("")
    var country by mutableStateOf("")

    // Password
    var customPassword by mutableStateOf(false)
    var password by mutableStateOf("")

    // CI
    var secretPrefix by mutableStateOf("")
    var repository by mutableStateOf("")

    // Bitwarden export
    var filePassword by mutableStateOf("")
    var filePasswordConfirm by mutableStateOf("")

    var keystore by mutableStateOf<SigningKeystore?>(null)
        private set
    var generating by mutableStateOf(false)
        private set
    var exporting by mutableStateOf(false)
        private set
    private var generation: Job? = null

    /** A held or pending key dies with the activity. Saving or uploading doesn't clear this. */
    val closingLosesKey get() = keystore != null || generating

    val secretNames get() = SecretNames(secretPrefix.trim())
    val years get() = validityYears.toIntOrNull()

    /**
     * The owner/name the secrets go to, from owner/name, a github.com URL (deeper links too) or a
     * git remote. Null if it isn't clearly a GitHub repository.
     */
    val repositoryPath: String? get() = parseRepository(repository.trim())
    val repositoryError get() =
        if (repository.isBlank() || repositoryPath != null) null else "Not a GitHub repository"

    val aliasError get() = when {
        alias.isBlank() -> "Required"
        alias.any { it.isWhitespace() } -> "No spaces"
        else -> null
    }
    val yearsError get() = if (years?.let { it in 1..1000 } == true) null else "1 to 1000"
    val countryError get() = if (country.isEmpty() || Regex("[A-Za-z]{2}").matches(country)) null else "Two letters, e.g. DE"
    val passwordError get() = if (!customPassword || password.length >= KeystoreGenerator.MIN_PASSWORD_LENGTH) null else "At least ${KeystoreGenerator.MIN_PASSWORD_LENGTH} characters"
    val prefixError get() = if (SecretNames.isValidPrefix(secretPrefix.trim())) null else "Letters, digits and _ only"

    val canGenerate get() = !generating && listOf(aliasError, yearsError, countryError, passwordError).all { it == null }

    val filePasswordError get() = when {
        filePassword.isNotEmpty() && filePassword.length < KeystoreGenerator.MIN_PASSWORD_LENGTH ->
            "At least ${KeystoreGenerator.MIN_PASSWORD_LENGTH} characters"
        else -> null
    }
    val filePasswordConfirmError get() =
        if (filePasswordConfirm.isNotEmpty() && filePasswordConfirm != filePassword) "Doesn't match" else null
    val canExport get() = !exporting && keystore != null &&
        filePassword.length >= KeystoreGenerator.MIN_PASSWORD_LENGTH && filePassword == filePasswordConfirm

    /** [onGenerated] runs once the new key has taken the current one's place, not if generation fails. */
    fun generate(onGenerated: () -> Unit = {}, onError: (Throwable) -> Unit) {
        val years = years ?: return
        val alias = alias.trim()
        val password = if (customPassword) password else KeystoreGenerator.randomPassword()
        val subject = Subject(
            commonName = commonName.trim().ifEmpty { alias },
            organizationalUnit = organizationalUnit.trim(),
            organization = organization.trim(),
            locality = locality.trim(),
            state = state.trim(),
            country = country.trim(),
        )
        val type = keyType
        generating = true
        generation = viewModelScope.launch {
            val result = runCatching {
                withContext(generationDispatcher) {
                    KeystoreGenerator.generate(alias, password, subject, years, type)
                }
            }
            // Cancelled by an import: the result must not replace the imported key.
            ensureActive()
            result.onSuccess {
                keystore = it
                onGenerated()
            }.onFailure(onError)
            generating = false
        }
    }

    /** Takes over an imported keystore, and the secret prefix it was stored under, if any. */
    fun useKeystore(imported: SigningKeystore, prefix: String?) {
        generation?.cancel()
        generating = false
        keystore = imported
        alias = imported.alias
        if (prefix != null && SecretNames.isValidPrefix(prefix)) secretPrefix = prefix
        filePassword = ""
        filePasswordConfirm = ""
    }

    private fun clearTypedSecrets() {
        password = ""
        filePassword = ""
        filePasswordConfirm = ""
    }

    fun bitwardenItemName(keystore: SigningKeystore): String {
        val app = repositoryPath?.substringAfter('/') ?: commonName.trim().ifEmpty { null }
        return if (app != null) "$app signing key (${keystore.alias})" else "Signing key (${keystore.alias})"
    }

    fun exportBitwarden(onDone: (Result<ByteArray>) -> Unit) {
        val keystore = keystore ?: return onDone(Result.failure(KeystoreLostException()))
        val password = filePassword
        val itemName = bitwardenItemName(keystore)
        val names = secretNames
        exporting = true
        viewModelScope.launch {
            val result = runCatching {
                withContext(Dispatchers.Default) {
                    BitwardenExport.encryptedJson(BitwardenExport.plainJson(keystore, itemName, names), password)
                        .toByteArray()
                }
            }
            exporting = false
            // The export is encrypted and handed over; the typed secrets are no longer needed.
            if (result.isSuccess) clearTypedSecrets()
            onDone(result)
        }
    }
}
