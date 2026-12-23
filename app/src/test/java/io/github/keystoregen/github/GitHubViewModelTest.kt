package io.github.keystoregen.github

import android.app.Application
import io.github.keystoregen.bitwarden.FakeHttpServer
import io.github.keystoregen.testKeystore
import java.util.Base64
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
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
        override fun save(token: String) { this.token = token }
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
        return model().also { it.signInWithToken("  ghp_TOKEN  ") ; waitFor("sign-in") { !it.signingIn } }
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
}
