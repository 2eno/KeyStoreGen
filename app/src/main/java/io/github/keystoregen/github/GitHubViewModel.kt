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
import kotlinx.coroutines.ensureActive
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

    /** The current token couldn't be stored, so this sign-in ends with the app process. */
    var signInNotSaved by mutableStateOf(false)
        private set

    var deviceCode by mutableStateOf<DeviceCode?>(null)
        private set
    var signingIn by mutableStateOf(false)
        private set
    var signInError by mutableStateOf<String?>(null)
        private set

    /** Why the app signed out by itself; null after a sign-out by the user. */
    var signOutReason by mutableStateOf<String?>(null)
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
    private var reposJob: Job? = null
    private var uploadJob: Job? = null

    init {
        store.load()?.let { saved ->
            token = saved
            viewModelScope.launch {
                runCatching { io { GitHubApi.user(saved) } }
                    // Answered after a sign-out or a new sign-in: not about the current token.
                    .onSuccess { if (token == saved) { login = it; loadRepos() } }
                    .onFailure { e ->
                        // A revoked token: forget it. Offline: keep it and try again later.
                        if (e.isRejectedToken()) signOutRejected(saved, e)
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
        signInNotSaved = !store.save(newToken)
        signOutReason = null
        token = newToken
        typedToken = ""
        login = name
        loadRepos()
    }

    /** Cancels what is still running with the token; a request already in flight may finish. */
    fun signOut() {
        reposJob?.cancel()
        uploadJob?.cancel()
        store.clear()
        signInNotSaved = false
        token = null
        login = null
        repos = emptyList()
        loadingRepos = false
        reposError = null
        keyedUpload = null to Upload.Idle
        signOutReason = null
    }

    private fun Throwable.isRejectedToken() = (this as? GitHubException)?.status == 401

    /** Does nothing if [rejected] is no longer the current token: a newer sign-in stays valid. */
    private fun signOutRejected(rejected: String, cause: Throwable) {
        if (token != rejected) return
        signOut()
        signOutReason = cause.message
    }

    fun loadRepos() {
        val token = token ?: return
        loadingRepos = true
        reposError = null
        reposJob?.cancel()
        reposJob = viewModelScope.launch {
            try {
                repos = io { GitHubApi.repos(token) { ensureActive() } }
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                // A request that fails after cancellation throws its own error, not a CancellationException.
                ensureActive()
                if (e.isRejectedToken()) return@launch signOutRejected(token, e)
                reposError = e.message
            }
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
        // A running write is never restarted or cancelled from here, see [dismissUpload].
        if (upload is Upload.Uploading) return
        val names = secrets.map { it.first }
        uploadJob?.cancel()
        fun show(state: Upload) {
            keyedUpload = keystore to state
        }
        uploadJob = viewModelScope.launch {
            val written = mutableListOf<String>()
            var writing = false
            try {
                if (!overwrite) {
                    show(Upload.Checking)
                    val existing = io { GitHubApi.secretNames(token, repo) { ensureActive() } }.let { have -> names.filter { name -> have.any { it.equals(name, ignoreCase = true) } } }
                    if (existing.isNotEmpty()) {
                        show(Upload.ConfirmOverwrite(repo, existing))
                        return@launch
                    }
                }
                show(Upload.Uploading(repo, emptySet()))
                io {
                    // The blocking loop doesn't notice cancellation, so it is checked before every write.
                    val onWrite = {
                        ensureActive()
                        writing = true
                    }
                    GitHubApi.putSecrets(token, repo, secrets, onWrite) { name ->
                        written += name
                        // On the main thread and only while not cancelled, so it can't undo a sign-out.
                        launch {
                            val current = upload
                            if (current is Upload.Uploading) show(current.copy(done = current.done + name))
                        }
                    }
                }
                show(Upload.Done(repo, names))
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                // As in [loadRepos]: after a sign-out this failure is no longer reported.
                ensureActive()
                val missing = if (writing) names - written.toSet() else emptyList()
                if (e.isRejectedToken()) signOutRejected(token, e)
                // Set after a sign-out too: it says which secrets were already written.
                show(Upload.Failed(e.message ?: e.toString(), written, missing, repo))
            }
        }
    }

    /**
     * Drops the check or the report of the last upload. Once secrets are being written it does nothing:
     * stopping halfway would leave the repository with a mix of old and new ones. Only [signOut] does that.
     */
    fun dismissUpload() {
        if (upload is Upload.Uploading) return
        uploadJob?.cancel()
        keyedUpload = null to Upload.Idle
    }

    /**
     * Another key took the place of the current one. A check still in flight is cancelled, so it can't
     * go on to write the replaced key; everything else is left to [uploadFor].
     */
    fun keyReplaced() {
        if (upload is Upload.Checking) dismissUpload()
    }

    private suspend fun <T> io(block: () -> T): T = withContext(Dispatchers.IO) { block() }
}
