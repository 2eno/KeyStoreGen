package io.github.keystoregen.github

import android.app.Application
import androidx.lifecycle.viewModelScope
import io.github.keystoregen.KeyType
import io.github.keystoregen.MainViewModel
import io.github.keystoregen.bitwarden.FakeHttpServer
import io.github.keystoregen.testKeystore
import java.util.Base64
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.job
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class GitHubViewModelTest {
    private class MemoryStore(var token: String? = null) : TokenStorage {
        override fun load() = token
        override fun save(token: String): Boolean { this.token = token; return true }
        override fun clear() { token = null }
    }

    private val key = testKeystore()
    private lateinit var http: FakeHttpServer
    private val store = MemoryStore()

    @Before
    fun setUp() {
        Dispatchers.setMain(UnconfinedTestDispatcher())
        http = FakeHttpServer().also { it.start() }
        GitHubApi.apiBase = "http://127.0.0.1:${http.port}"
        GitHubApi.oauthBase = "http://127.0.0.1:${http.port}"
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
        http.stop()
        GitHubApi.apiBase = "https://api.github.com"
        GitHubApi.oauthBase = "https://github.com"
    }

    private fun model() = GitHubViewModel(Application(), store)

    private fun waitFor(what: String, condition: () -> Boolean) {
        val end = System.currentTimeMillis() + 15_000
        while (!condition() && System.currentTimeMillis() < end) Thread.sleep(5)
        assertTrue("timed out: $what", condition())
    }

    private fun signedIn(): GitHubViewModel {
        http.route("/user") { 200 to """{"login":"octo"}""" }
        http.route("/user/repos") { 200 to "[]" }
        // Signing in also starts loading the repos; let that request finish so tests don't record it.
        return model().also { it.signInWithToken("  ghp_TOKEN  ") ; waitFor("sign-in") { !it.signingIn && !it.loadingRepos } }
    }

    @Test
    fun tokenSignInStoresTrimmedTokenAndSignOutWipesIt() {
        val vm = signedIn()
        assertEquals("octo", vm.login)
        assertEquals("ghp_TOKEN", vm.token)
        assertEquals("ghp_TOKEN", store.token)

        vm.signOut()
        assertNull(vm.token)
        assertNull(vm.login)
        assertNull(store.token)
        assertTrue(vm.repos.isEmpty())
        assertEquals(Upload.Idle, vm.upload)
    }

    @Test
    fun rejectedTokenIsNeitherKeptNorSaved() {
        http.route("/user") { 401 to """{"message":"Bad credentials"}""" }
        val vm = model()
        vm.signInWithToken("ghp_BAD")
        waitFor("sign-in") { !vm.signingIn }
        assertNotNull(vm.signInError)
        assertNull(vm.token)
        assertNull(store.token)
    }

    @Test
    fun successfulSignInDropsTheTypedToken() {
        http.route("/user") { 200 to """{"login":"octo"}""" }
        http.route("/user/repos") { 200 to "[]" }
        val vm = model()
        vm.typedToken = "ghp_TOKEN"
        vm.signInWithToken(vm.typedToken)
        waitFor("sign-in") { !vm.signingIn }
        assertEquals("ghp_TOKEN", vm.token)
        assertEquals("", vm.typedToken)
    }

    @Test
    fun rejectedTokenStaysInTheFieldUntilTheDialogIsDismissed() {
        http.route("/user") { 401 to """{"message":"Bad credentials"}""" }
        val vm = model()
        vm.typedToken = "ghp_BAD"
        vm.signInWithToken(vm.typedToken)
        waitFor("sign-in") { !vm.signingIn }
        assertEquals("ghp_BAD", vm.typedToken)

        vm.cancelSignIn()
        assertEquals("", vm.typedToken)
    }

    @Test
    fun oversizedResponseFailsSignIn() {
        http.route("/user") { 200 to """{"login":"${"x".repeat(2 shl 20)}"}""" }
        val vm = model()
        vm.signInWithToken("ghp_TOKEN")
        waitFor("sign-in") { !vm.signingIn }
        assertNotNull(vm.signInError)
        assertNull(vm.token)
        assertNull(store.token)
    }

    @Test
    fun revokedSavedTokenIsForgottenAtStartup() {
        store.token = "ghp_OLD"
        http.route("/user") { 401 to """{"message":"Bad credentials"}""" }
        val vm = model()
        waitFor("signOut") { vm.token == null }
        assertNull(store.token)
    }

    @Test
    fun cancellingDeviceFlowLeavesNothingBehind() {
        http.route("/login/device/code") {
            200 to """{"device_code":"dc","user_code":"ABCD-1234","verification_uri":"https://example.test","expires_in":900,"interval":5}"""
        }
        http.route("/user") { 200 to """{"login":"octo"}""" }
        val vm = model()
        vm.startDeviceFlow()
        waitFor("device code") { vm.deviceCode != null }
        assertTrue(vm.signingIn)

        vm.cancelSignIn()
        assertNull(vm.deviceCode)
        assertFalse(vm.signingIn)
        assertNull(vm.signInError)
        assertNull(vm.token)
        assertNull(store.token)
    }

    @Test
    fun deviceFlowSignsIn() {
        http.route("/login/device/code") {
            200 to """{"device_code":"dc","user_code":"ABCD-1234","verification_uri":"https://example.test","expires_in":900,"interval":0}"""
        }
        http.route("/login/oauth/access_token") { 200 to """{"access_token":"gho_TOKEN"}""" }
        http.route("/user/repos") { 200 to "[]" }
        http.route("/user") { 200 to """{"login":"octo"}""" }
        val vm = model()
        vm.startDeviceFlow()
        waitFor("sign-in") { vm.token != null && !vm.signingIn }
        assertEquals("gho_TOKEN", store.token)
        assertNull(vm.deviceCode)
        assertNull(vm.signInError)
    }

    @Test
    fun deniedDeviceFlowShowsErrorAndClearsCode() {
        http.route("/login/device/code") {
            200 to """{"device_code":"dc","user_code":"ABCD-1234","verification_uri":"https://example.test","expires_in":900,"interval":0}"""
        }
        http.route("/login/oauth/access_token") { 200 to """{"error":"access_denied"}""" }
        val vm = model()
        vm.startDeviceFlow()
        waitFor("failure") { vm.signInError != null && !vm.signingIn }
        assertNull(vm.deviceCode)
        assertNull(vm.token)
    }

    @Test
    fun failedUploadReportsErrorWithoutLeakingSecretValues() {
        val vm = signedIn()
        http.route("/repos/o/r/actions/secrets") { 500 to """{"message":"boom"}""" }
        vm.uploadSecrets(key, "o/r", listOf("KEY_PASSWORD" to "hunter2-SECRET"), overwrite = true)
        waitFor("upload") { vm.upload is Upload.Failed }
        val failed = vm.upload as Upload.Failed
        assertFalse(failed.message.contains("hunter2-SECRET"))
        assertFalse(vm.upload.toString().contains("hunter2-SECRET"))
    }

    @Test
    fun partialUploadFailureListsWrittenAndMissingNamesWithoutValues() {
        val vm = signedIn()
        val publicKey = Base64.getEncoder().encodeToString(ByteArray(32) { 9 })
        http.route("/repos/o/r/actions/secrets/public-key") { 200 to """{"key_id":"kid","key":"$publicKey"}""" }
        http.route("/repos/o/r/actions/secrets/A") { 204 to "" }
        http.route("/repos/o/r/actions/secrets/B") { 204 to "" }
        http.route("/repos/o/r/actions/secrets/C") { 500 to """{"message":"boom"}""" }
        http.route("/repos/o/r/actions/secrets/D") { 204 to "" }
        val secrets = listOf("A", "B", "C", "D").map { it to "value-of-$it" }

        vm.uploadSecrets(key, "o/r", secrets, overwrite = true)
        waitFor("upload") { vm.upload is Upload.Failed }

        val failed = vm.upload as Upload.Failed
        assertEquals(listOf("A", "B"), failed.written)
        assertEquals(listOf("C", "D"), failed.missing)
        assertFalse(failed.toString().contains("value-of-"))
    }

    @Test
    fun publicKeyFailureListsNoSecretsBecauseNothingWasSent() {
        val vm = signedIn()
        http.route("/repos/o/r/actions/secrets/public-key") { 403 to """{"message":"nope"}""" }

        vm.uploadSecrets(key, "o/r", listOf("A" to "value-of-A", "B" to "value-of-B"), overwrite = true)
        waitFor("upload") { vm.upload is Upload.Failed }

        val failed = vm.upload as Upload.Failed
        assertTrue(failed.written.isEmpty())
        assertTrue(failed.missing.isEmpty())
    }

    @Test
    fun lowerCasePrefixStillAsksBeforeReplacingAnExistingSecret() {
        val vm = signedIn()
        http.route("/repos/o/r/actions/secrets") {
            200 to """{"total_count":1,"secrets":[{"name":"WEAR_KEYSTORE"}]}"""
        }
        val methods = mutableListOf<String>()
        http.filter = { methods += it.method; null }

        vm.uploadSecrets(key, "o/r", listOf("wear_KEYSTORE" to "value"))
        waitFor("check") { vm.upload !is Upload.Checking }

        assertEquals(Upload.ConfirmOverwrite("o/r", listOf("wear_KEYSTORE")), vm.upload)
        assertEquals(listOf("GET"), methods)
    }

    private fun publicKeyRoute() {
        val key = Base64.getEncoder().encodeToString(ByteArray(32) { 9 })
        http.route("/repos/o/r/actions/secrets/public-key") { 200 to """{"key_id":"kid","key":"$key"}""" }
    }

    /** All coroutines of the model have ended, so no further request or state change can follow. */
    private fun waitForIdle(vm: GitHubViewModel) =
        waitFor("coroutines") { vm.viewModelScope.coroutineContext.job.children.none() }

    @Test
    fun signOutDuringFirstSecretWriteSendsNoFurtherWrites() {
        val vm = signedIn()
        val puts = CopyOnWriteArrayList<String>()
        http.route("/repos/o/r/actions/secrets/") {
            puts += it.path.substringAfterLast('/')
            vm.signOut()
            204 to ""
        }
        // The public key shares the writes' prefix, so it has to be answered before the routes.
        val publicKey = Base64.getEncoder().encodeToString(ByteArray(32) { 9 })
        http.filter = { if (it.path.endsWith("/public-key")) 200 to """{"key_id":"kid","key":"$publicKey"}""" else null }

        vm.uploadSecrets(key, "o/r", listOf("A", "B", "C", "D").map { it to "value-of-$it" }, overwrite = true)
        waitFor("first write") { puts.isNotEmpty() }
        waitForIdle(vm)

        assertEquals(listOf("A"), puts.toList())
        assertEquals(Upload.Idle, vm.upload)
        assertTrue(vm.repos.isEmpty())
        assertNull(vm.signOutReason)
    }

    @Test
    fun signOutDuringRepositoryListingKeepsTheListEmpty() {
        val vm = signedIn()
        waitForIdle(vm)
        http.filter = {
            if (!it.path.startsWith("/user/repos")) null
            else {
                vm.signOut()
                200 to """[{"full_name":"o/r","permissions":{"push":true}}]"""
            }
        }

        vm.loadRepos()
        waitFor("sign-out") { vm.token == null }
        waitForIdle(vm)

        assertTrue(vm.repos.isEmpty())
        assertNull(vm.reposError)
        assertFalse(vm.loadingRepos)
    }

    @Test
    fun dismissingDuringTheCheckDropsItsResult() {
        val vm = signedIn()
        http.route("/repos/o/r/actions/secrets") {
            vm.dismissUpload()
            200 to """{"secrets":[{"name":"A"}]}"""
        }

        vm.uploadSecrets(key, "o/r", listOf("A" to "value-of-A"))
        waitForIdle(vm)

        assertEquals(Upload.Idle, vm.upload)
    }

    @Test
    fun replacingTheKeyDuringTheCheckDropsItsResult() {
        val vm = signedIn()
        http.route("/repos/o/r/actions/secrets") {
            vm.keyReplaced()
            200 to """{"secrets":[]}"""
        }

        vm.uploadSecrets(key, "o/r", listOf("A" to "value-of-A"))
        waitForIdle(vm)

        assertEquals(Upload.Idle, vm.upload)
    }

    @Test
    fun generatingANewKeyDuringTheCheckWritesNothing() {
        val vm = signedIn()
        val main = MainViewModel().apply { keyType = KeyType.EC_P256 }
        val replaced = CountDownLatch(1)
        val puts = CopyOnWriteArrayList<String>()
        publicKeyRoute()
        http.route("/repos/o/r/actions/secrets/A") {
            puts += "A"
            204 to ""
        }
        http.route("/repos/o/r/actions/secrets") {
            main.generate(onGenerated = { vm.keyReplaced(); replaced.countDown() }) { throw it }
            replaced.await(15, TimeUnit.SECONDS)
            200 to """{"secrets":[]}"""
        }

        vm.uploadSecrets(key, "o/r", listOf("A" to "value-of-A"))
        assertTrue(replaced.await(15, TimeUnit.SECONDS))
        waitForIdle(vm)

        assertNotNull(main.keystore)
        assertTrue(puts.isEmpty())
        assertEquals(Upload.Idle, vm.upload)
    }

    @Test
    fun rejectedTokenDuringRepositoryListingSignsOutAndSaysWhy() {
        val vm = signedIn()
        waitForIdle(vm)
        http.filter = { if (it.path.startsWith("/user/repos")) 401 to """{"message":"Bad credentials"}""" else null }

        vm.loadRepos()
        waitFor("sign-out") { vm.token == null }
        waitForIdle(vm)

        assertNull(store.token)
        assertNull(vm.login)
        assertFalse(vm.loadingRepos)
        assertNotNull(vm.signOutReason)
    }

    @Test
    fun rejectedTokenDuringUploadSignsOutAndKeepsTheReport() {
        val vm = signedIn()
        publicKeyRoute()
        http.route("/repos/o/r/actions/secrets/A") { 204 to "" }
        http.route("/repos/o/r/actions/secrets/B") { 401 to """{"message":"Bad credentials"}""" }

        vm.uploadSecrets(key, "o/r", listOf("A" to "value-of-A", "B" to "value-of-B"), overwrite = true)
        waitFor("sign-out") { vm.token == null }
        waitForIdle(vm)

        assertNull(store.token)
        assertNotNull(vm.signOutReason)
        val failed = vm.upload as Upload.Failed
        assertEquals(listOf("A"), failed.written)
        assertEquals(listOf("B"), failed.missing)
    }

    @Test
    fun signingInAgainClearsTheSignOutReason() {
        store.token = "ghp_OLD"
        http.route("/user") { 401 to """{"message":"Bad credentials"}""" }
        val vm = model()
        waitFor("signOut") { vm.token == null }
        waitForIdle(vm)
        assertNotNull(vm.signOutReason)

        http.route("/user") { 200 to """{"login":"octo"}""" }
        vm.signInWithToken("ghp_NEW")
        waitFor("sign-in") { !vm.signingIn }
        assertNull(vm.signOutReason)
    }

    /** Signs out while the first page of a full (100 entries) listing is in flight. */
    private fun signOutOnFirstPage(vm: GitHubViewModel, pathPrefix: String, page: String): List<String> {
        val requests = CopyOnWriteArrayList<String>()
        http.filter = {
            if (!it.path.startsWith(pathPrefix)) null
            else {
                requests += it.path
                vm.signOut()
                200 to page
            }
        }
        return requests
    }

    @Test
    fun signOutDuringRepositoryListingRequestsNoFurtherPages() {
        val vm = signedIn()
        waitForIdle(vm)
        val page = List(100) { """{"full_name":"o/r$it","permissions":{"push":true}}""" }.joinToString(",", "[", "]")
        val requests = signOutOnFirstPage(vm, "/user/repos", page)

        vm.loadRepos()
        waitFor("sign-out") { vm.token == null }
        waitForIdle(vm)

        assertEquals(1, requests.size)
    }

    @Test
    fun signOutDuringTheSecretCheckRequestsNoFurtherPages() {
        val vm = signedIn()
        waitForIdle(vm)
        val page = List(100) { """{"name":"S$it"}""" }.joinToString(",", """{"secrets":[""", "]}")
        val requests = signOutOnFirstPage(vm, "/repos/o/r/actions/secrets", page)

        vm.uploadSecrets(key, "o/r", listOf("A" to "value-of-A"))
        waitFor("sign-out") { vm.token == null }
        waitForIdle(vm)

        assertEquals(1, requests.size)
        assertEquals(Upload.Idle, vm.upload)
    }

    /** Runs [action] during the first of four secret writes and returns the names written. */
    private fun uploadWithActionDuringFirstWrite(vm: GitHubViewModel, action: () -> Unit): List<String> {
        val puts = CopyOnWriteArrayList<String>()
        publicKeyRoute()
        listOf("A", "B", "C", "D").forEach { name ->
            http.route("/repos/o/r/actions/secrets/$name") {
                if (name == "A") action()
                puts += name
                204 to ""
            }
        }
        vm.uploadSecrets(key, "o/r", listOf("A", "B", "C", "D").map { it to "value-of-$it" }, overwrite = true)
        waitFor("upload") { vm.upload is Upload.Done }
        waitForIdle(vm)
        return puts.toList()
    }

    @Test
    fun dismissingDuringAWriteDoesNotStopTheUpload() {
        val vm = signedIn()

        val puts = uploadWithActionDuringFirstWrite(vm) { vm.dismissUpload() }

        assertEquals(listOf("A", "B", "C", "D"), puts)
        assertFalse(vm.isForPreviousKey(key))
    }

    @Test
    fun replacingTheKeyDuringAWriteFinishesTheUploadAndHidesItsSuccess() {
        val vm = signedIn()

        val puts = uploadWithActionDuringFirstWrite(vm) { vm.keyReplaced() }

        assertEquals(listOf("A", "B", "C", "D"), puts)
        val newKey = testKeystore()
        assertTrue(vm.isForPreviousKey(newKey))
        assertEquals(Upload.Idle, vm.uploadFor(newKey))
    }

    @Test
    fun replacingTheKeyAfterAnUploadClearsItsReport() {
        val vm = signedIn()
        uploadWithActionDuringFirstWrite(vm) {}

        vm.keyReplaced()

        assertEquals(Upload.Idle, vm.uploadFor(testKeystore()))
    }

    @Test
    fun signingOutAfterTheKeyWasReplacedDuringAWriteClearsTheNote() {
        val vm = signedIn()
        uploadWithActionDuringFirstWrite(vm) { vm.keyReplaced() }

        vm.signOut()

        assertFalse(vm.isForPreviousKey(testKeystore()))
    }

    @Test
    fun signingOutDuringAWriteAfterTheKeyWasReplacedClearsTheNote() {
        val vm = signedIn()
        publicKeyRoute()
        val written = CountDownLatch(1)
        http.route("/repos/o/r/actions/secrets/A") {
            vm.keyReplaced()
            vm.signOut()
            written.countDown()
            204 to ""
        }

        vm.uploadSecrets(key, "o/r", listOf("A" to "value-of-A", "B" to "value-of-B"), overwrite = true)
        assertTrue(written.await(15, TimeUnit.SECONDS))
        waitForIdle(vm)

        assertEquals(Upload.Idle, vm.upload)
        assertFalse(vm.isForPreviousKey(testKeystore()))
    }

    @Test
    fun rejectedTokenDuringAWriteAfterTheKeyWasReplacedKeepsTheNoteOnTheReport() {
        val vm = signedIn()
        publicKeyRoute()
        http.route("/repos/o/r/actions/secrets/A") {
            vm.keyReplaced()
            204 to ""
        }
        http.route("/repos/o/r/actions/secrets/B") { 401 to """{"message":"Bad credentials"}""" }

        vm.uploadSecrets(key, "o/r", listOf("A" to "value-of-A", "B" to "value-of-B"), overwrite = true)
        waitFor("sign-out") { vm.token == null }
        waitForIdle(vm)

        assertTrue((vm.uploadFor(testKeystore()) as Upload.Failed).previousKey)
    }

    @Test
    fun startupCheckAnsweredAfterSignOutDoesNotSetTheLogin() {
        store.token = "ghp_OLD"
        val answer = CountDownLatch(1)
        http.route("/user") {
            answer.await(15, TimeUnit.SECONDS)
            200 to """{"login":"octo"}"""
        }
        val vm = model()

        vm.signOut()
        answer.countDown()
        waitForIdle(vm)

        assertNull(vm.login)
    }

    /**
     * Resumes on a main thread of its own, like Android. The unconfined dispatcher checks for cancellation
     * once more when it resumes and so hides a request that fails after its job was cancelled.
     */
    private fun withMainThread(test: () -> Unit) {
        Executors.newSingleThreadExecutor().asCoroutineDispatcher().use {
            Dispatchers.setMain(it)
            test()
        }
    }

    /** Signs out during the first secret write, which is then answered with an error [status]. */
    private fun signOutDuringWriteAnsweredWith(status: Int) = withMainThread {
        val vm = signedIn()
        publicKeyRoute()
        val puts = CopyOnWriteArrayList<String>()
        listOf("A", "B").forEach { name ->
            http.route("/repos/o/r/actions/secrets/$name") {
                puts += name
                vm.signOut()
                status to """{"message":"boom"}"""
            }
        }

        vm.uploadSecrets(key, "o/r", listOf("A" to "value-of-A", "B" to "value-of-B"), overwrite = true)
        waitFor("first write") { puts.isNotEmpty() }
        waitForIdle(vm)

        assertEquals(listOf("A"), puts.toList())
        assertEquals(Upload.Idle, vm.upload)
        assertNull(vm.signOutReason)
    }

    @Test
    fun writeFailingAfterSignOutLeavesNoReport() = signOutDuringWriteAnsweredWith(500)

    @Test
    fun writeRejectedAfterSignOutLeavesNoReportOrReason() = signOutDuringWriteAnsweredWith(401)

    /** Starts a request with [start], replaces the session while it is in flight, then rejects the old token. */
    private fun rejectOldTokenAfterNewSignIn(pathPrefix: String, start: (GitHubViewModel) -> Unit) = withMainThread {
        val vm = signedIn()
        waitForIdle(vm)
        val oldRequest = CountDownLatch(1)
        val answer = CountDownLatch(1)
        http.filter = {
            if (it.path.startsWith(pathPrefix) && oldRequest.count > 0L) {
                oldRequest.countDown()
                answer.await(15, TimeUnit.SECONDS)
                401 to """{"message":"Bad credentials"}"""
            } else if (it.path.startsWith("/user/repos")) {
                // The new session's listing; the "/user" route would match it first.
                200 to "[]"
            } else null
        }
        start(vm)
        assertTrue(oldRequest.await(15, TimeUnit.SECONDS))

        vm.signOut()
        vm.signInWithToken("ghp_NEW")
        waitFor("new sign-in") { vm.token == "ghp_NEW" && !vm.signingIn }
        answer.countDown()
        waitForIdle(vm)

        assertEquals("ghp_NEW", vm.token)
        assertEquals("ghp_NEW", store.token)
        assertEquals("octo", vm.login)
        assertNull(vm.signOutReason)
        assertNull(vm.reposError)
        assertEquals(Upload.Idle, vm.upload)
    }

    @Test
    fun oldListingRejectedAfterANewSignInKeepsTheNewSession() =
        rejectOldTokenAfterNewSignIn("/user/repos") { it.loadRepos() }

    @Test
    fun oldUploadRejectedAfterANewSignInKeepsTheNewSession() =
        rejectOldTokenAfterNewSignIn("/repos/o/r/actions/secrets") {
            it.uploadSecrets(key, "o/r", listOf("A" to "value-of-A"))
        }

    @Test
    fun supersededListingThatFailsDoesNotTouchTheRunningOne() = withMainThread {
        val vm = signedIn()
        waitForIdle(vm)
        val arrived = List(2) { CountDownLatch(1) }
        val answer = List(2) { CountDownLatch(1) }
        val requests = AtomicInteger()
        http.filter = {
            if (!it.path.startsWith("/user/repos")) null
            else {
                val n = requests.getAndIncrement()
                arrived[n].countDown()
                answer[n].await(15, TimeUnit.SECONDS)
                if (n == 0) 500 to """{"message":"boom"}""" else 200 to "[]"
            }
        }
        val jobs = { vm.viewModelScope.coroutineContext.job.children.count() }

        vm.loadRepos()
        assertTrue(arrived[0].await(15, TimeUnit.SECONDS))
        vm.loadRepos()
        assertTrue(arrived[1].await(15, TimeUnit.SECONDS))
        answer[0].countDown()
        waitFor("end of the first listing") { jobs() == 1 }

        assertNull(vm.reposError)
        assertTrue(vm.loadingRepos)

        answer[1].countDown()
        waitForIdle(vm)
        assertNull(vm.reposError)
        assertFalse(vm.loadingRepos)
    }

    /** Routes for one secret "A"; the write waits for [release] and answers [status]. */
    private fun routeUpload(release: CountDownLatch = CountDownLatch(0), status: Int = 204) {
        val publicKey = Base64.getEncoder().encodeToString(ByteArray(32) { 9 })
        http.route("/repos/o/r/actions/secrets/public-key") { 200 to """{"key_id":"kid","key":"$publicKey"}""" }
        http.route("/repos/o/r/actions/secrets/A") {
            release.await(10, TimeUnit.SECONDS)
            status to ""
        }
    }

    @Test
    fun finishedUploadIsNotShownForAReplacedKey() {
        val vm = signedIn()
        routeUpload()
        vm.uploadSecrets(key, "o/r", listOf("A" to "value"), overwrite = true)
        waitFor("upload") { vm.uploadFor(key) is Upload.Done }

        assertEquals(Upload.Idle, vm.uploadFor(testKeystore()))
    }

    @Test
    fun uploadFinishingAfterTheKeyWasReplacedIsNotShownForTheNewKey() {
        val vm = signedIn()
        val release = CountDownLatch(1)
        routeUpload(release)
        val newKey = testKeystore()
        vm.uploadSecrets(key, "o/r", listOf("A" to "value"), overwrite = true)
        waitFor("write") { vm.uploadFor(key) is Upload.Uploading }

        // Still shown as running, so no second upload can interleave with this one.
        assertTrue(vm.uploadFor(newKey) is Upload.Uploading)
        assertTrue(vm.isForPreviousKey(newKey))
        release.countDown()
        waitFor("upload") { vm.uploadFor(key) is Upload.Done }

        assertEquals(Upload.Idle, vm.uploadFor(newKey))
    }

    @Test
    fun partialFailureOfAReplacedKeyIsKeptAndLabelled() {
        val vm = signedIn()
        val release = CountDownLatch(1)
        routeUpload(release, status = 500)
        val newKey = testKeystore()
        vm.uploadSecrets(key, "o/r", listOf("A" to "value"), overwrite = true)
        release.countDown()
        waitFor("upload") { vm.uploadFor(key) is Upload.Failed }

        assertFalse((vm.uploadFor(key) as Upload.Failed).previousKey)
        val failed = vm.uploadFor(newKey) as Upload.Failed
        assertTrue(failed.previousKey)
        assertEquals("o/r", failed.repo)
        assertEquals(listOf("A"), failed.missing)
    }

    @Test
    fun failureOfAReplacedKeyThatSentNothingIsHidden() {
        val vm = signedIn()
        http.route("/repos/o/r/actions/secrets/public-key") { 403 to """{"message":"nope"}""" }
        vm.uploadSecrets(key, "o/r", listOf("A" to "value"), overwrite = true)
        waitFor("upload") { vm.uploadFor(key) is Upload.Failed }

        assertEquals(Upload.Idle, vm.uploadFor(testKeystore()))
    }

    @Test
    fun overwriteQuestionOfAReplacedKeyIsNotAsked() {
        val vm = signedIn()
        http.route("/repos/o/r/actions/secrets") { 200 to """{"total_count":1,"secrets":[{"name":"A"}]}""" }
        vm.uploadSecrets(key, "o/r", listOf("A" to "value"))
        waitFor("check") { vm.uploadFor(key) is Upload.ConfirmOverwrite }

        assertEquals(Upload.Idle, vm.uploadFor(testKeystore()))
    }

    private class FakeBlobStorage : TokenBlobStorage {
        var value: String? = null
        var failPut = false
        override fun get() = value
        override fun put(value: String): Boolean {
            if (!failPut) this.value = value
            return !failPut
        }
        override fun remove() { value = null }
    }

    private object PlainCipher : TokenCipher {
        override fun encrypt(plain: ByteArray) = plain
        override fun decrypt(data: ByteArray) = data
        override fun resetKey() = Unit
        override fun deleteLegacyKey() = Unit
        override fun isKeyOutdated() = false
    }

    private val blobs = FakeBlobStorage()

    /** Uses the real [TokenStore], so a failed write shows up the way it does in the app. */
    private fun modelWithTokenStore(): GitHubViewModel {
        http.route("/user") { 200 to """{"login":"octo"}""" }
        http.route("/user/repos") { 200 to "[]" }
        return GitHubViewModel(Application(), TokenStore(blobs, PlainCipher))
    }

    private fun GitHubViewModel.signInAndWait(token: String) {
        signInWithToken(token)
        waitFor("sign-in") { !signingIn && !loadingRepos }
    }

    @Test
    fun savedSignInShowsNoWarning() {
        val vm = modelWithTokenStore()
        vm.signInAndWait("new")
        assertEquals("new", vm.token)
        assertFalse(vm.signInNotSaved)

        val restarted = modelWithTokenStore()
        assertEquals("new", restarted.token)
        waitFor("restart") { restarted.login != null && !restarted.loadingRepos }
    }

    @Test
    fun unsavedSignInWorksButWarns() {
        val vm = modelWithTokenStore()
        vm.signInAndWait("old")
        blobs.failPut = true
        vm.signInAndWait("new")
        assertEquals("new", vm.token)
        assertEquals("octo", vm.login)
        assertNull(vm.signInError)
        assertTrue(vm.signInNotSaved)
        assertNull("after a restart nobody is signed in", modelWithTokenStore().token)
    }

    @Test
    fun warningGoesAwayOnSignOutAndOnSavedSignIn() {
        val vm = modelWithTokenStore()
        blobs.failPut = true
        vm.signInAndWait("a")
        vm.signOut()
        assertFalse(vm.signInNotSaved)
        vm.signInAndWait("b")
        assertTrue(vm.signInNotSaved)
        blobs.failPut = false
        vm.signInAndWait("c")
        assertFalse(vm.signInNotSaved)
    }
}
