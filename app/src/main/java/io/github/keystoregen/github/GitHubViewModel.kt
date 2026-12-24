package io.github.keystoregen.github

import android.app.Application
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import io.github.keystoregen.BuildConfig
import io.github.keystoregen.SigningKeystore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

sealed interface Upload {
    data object Idle : Upload
    data object Checking : Upload
    /** Some of the secrets already exist; replacing them needs a yes from the user. */
    data class ConfirmOverwrite(val repo: String, val existing: List<String>) : Upload
    data class Uploading(val repo: String, val done: Set<String>) : Upload
    data class Done(val repo: String, val names: List<String>) : Upload
    /**
     * [written] and [missing] are secret names, never values. Both are empty if no write was attempted.
     * [missing] names got no success answer: one whose write was sent may still have been applied by
     * GitHub, the ones after it were never sent.
     */
    data class Failed(
        val message: String,
        val written: List<String> = emptyList(),
        val missing: List<String> = emptyList(),
        val repo: String = "",
        /** The key this upload was for has since been replaced. */
        val previousKey: Boolean = false,
    ) : Upload
}

class GitHubViewModel @JvmOverloads constructor(
    app: Application,
    private val store: TokenStorage = TokenStore(app),
) : AndroidViewModel(app) {
    /** Device flow needs the client ID of an OAuth app; without one, only tokens work. */
    val clientId: String = BuildConfig.GITHUB_CLIENT_ID
    val deviceFlowAvailable get() = clientId.isNotBlank()

    var token by mutableStateOf<String?>(null)
        private set
    var login by mutableStateOf<String?>(null)
        private set

    /** The token being typed into the sign-in dialog. Held here so it never enters saved instance state. */
    var typedToken by mutableStateOf("")

    var deviceCode by mutableStateOf<DeviceCode?>(null)
        private set
    var signingIn by mutableStateOf(false)
        private set
    var signInError by mutableStateOf<String?>(null)
        private set

    var repos by mutableStateOf<List<Repo>>(emptyList())
        private set
    var loadingRepos by mutableStateOf(false)
        private set
    var reposError by mutableStateOf<String?>(null)
        private set

    /** The last upload's state, together with the key it was started for. */
    private var keyedUpload by mutableStateOf<Pair<SigningKeystore?, Upload>>(null to Upload.Idle)

    /** Whatever key it belongs to; anything shown to the user goes through [uploadFor]. */
    val upload: Upload get() = keyedUpload.second

    private var signInJob: Job? = null

    init {
        store.load()?.let { saved ->
            token = saved
            viewModelScope.launch {
                runCatching { io { GitHubApi.user(saved) } }
                    .onSuccess { login = it; loadRepos() }
                    .onFailure { e ->
                        // A revoked token: forget it. Offline: keep it and try again later.
                        if ((e as? GitHubException)?.status == 401) signOut()
                    }
            }
        }
    }

    fun startDeviceFlow() {
        signInJob?.cancel()
        signInError = null
        signingIn = true
        signInJob = viewModelScope.launch {
            try {
                val code = io { GitHubApi.requestDeviceCode(clientId) }
                deviceCode = code
                var interval = code.intervalSeconds
                val deadline = System.currentTimeMillis() + code.expiresInSeconds * 1000L
                while (System.currentTimeMillis() < deadline) {
                    delay(interval * 1000L)
                    when (val poll = io { GitHubApi.pollToken(clientId, code.deviceCode) }) {
                        is TokenPoll.Token -> return@launch finishSignIn(poll.accessToken)
                        TokenPoll.Pending -> Unit
                        TokenPoll.SlowDown -> interval += 5
                        is TokenPoll.Failed -> throw GitHubException(poll.reason)
                    }
                }
                throw GitHubException("The code expired. Start again.")
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                signInError = e.message ?: e.toString()
            } finally {
                deviceCode = null
                signingIn = false
            }
        }
    }

    fun signInWithToken(value: String) {
        signInJob?.cancel()
        signInError = null
        signingIn = true
        signInJob = viewModelScope.launch {
            try {
                finishSignIn(value.trim())
            } catch (e: Exception) {
                signInError = e.message ?: e.toString()
            } finally {
                signingIn = false
            }
        }
    }

    fun cancelSignIn() {
        signInJob?.cancel()
        deviceCode = null
        signingIn = false
        signInError = null
        typedToken = ""
    }

    private suspend fun finishSignIn(newToken: String) {
        val name = io { GitHubApi.user(newToken) }
        store.save(newToken)
        token = newToken
        typedToken = ""
        login = name
        loadRepos()
    }

    fun signOut() {
        store.clear()
        token = null
        login = null
        repos = emptyList()
        dismissUpload()
    }

    fun loadRepos() {
        val token = token ?: return
        loadingRepos = true
        reposError = null
        viewModelScope.launch {
            runCatching { io { GitHubApi.repos(token) } }
                .onSuccess { repos = it }
                .onFailure { reposError = it.message }
            loadingRepos = false
        }
    }

    /**
     * What to show while [keystore] is the current key. Of a replaced key's upload, only two things
     * remain: that it is still running (so no second one can interleave with it), and a failure that
     * may have left the repository partly written.
     */
    fun uploadFor(keystore: SigningKeystore): Upload {
        val state = upload
        return when {
            !isForPreviousKey(keystore) -> state
            state is Upload.Checking || state is Upload.Uploading -> state
            state is Upload.Failed && state.missing.isNotEmpty() -> state.copy(previousKey = true)
            else -> Upload.Idle
        }
    }

    fun isForPreviousKey(keystore: SigningKeystore): Boolean = keyedUpload.first.let { it != null && it !== keystore }

    /** Checks for secrets of the same names first, unless [overwrite] says that's settled. */
    fun uploadSecrets(keystore: SigningKeystore, repo: String, secrets: List<Pair<String, String>>, overwrite: Boolean = false) {
        val token = token ?: return
        val names = secrets.map { it.first }
        fun show(state: Upload) {
            keyedUpload = keystore to state
        }
        viewModelScope.launch {
            val written = mutableListOf<String>()
            var writing = false
            try {
                if (!overwrite) {
                    show(Upload.Checking)
                    val existing = io { GitHubApi.secretNames(token, repo) }.let { have -> names.filter { name -> have.any { it.equals(name, ignoreCase = true) } } }
                    if (existing.isNotEmpty()) {
                        show(Upload.ConfirmOverwrite(repo, existing))
                        return@launch
                    }
                }
                show(Upload.Uploading(repo, emptySet()))
                io {
                    GitHubApi.putSecrets(token, repo, secrets, onWrite = { writing = true }) { name ->
                        written += name
                        val current = upload
                        if (current is Upload.Uploading) show(current.copy(done = current.done + name))
                    }
                }
                show(Upload.Done(repo, names))
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                val missing = if (writing) names - written.toSet() else emptyList()
                show(Upload.Failed(e.message ?: e.toString(), written, missing, repo))
            }
        }
    }

    fun dismissUpload() {
        keyedUpload = null to Upload.Idle
    }

    private suspend fun <T> io(block: () -> T): T = withContext(Dispatchers.IO) { block() }
}
