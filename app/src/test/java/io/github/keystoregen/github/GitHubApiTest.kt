package io.github.keystoregen.github

import io.github.keystoregen.bitwarden.FakeHttpServer
import java.security.SecureRandom
import java.util.Base64
import org.bouncycastle.math.ec.rfc7748.X25519
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test

class GitHubApiTest {
    private val token = "ghp_SECRET_TOKEN_123"
    private lateinit var http: FakeHttpServer
    private val requests = mutableListOf<FakeHttpServer.Request>()
    private val secret = ByteArray(32).also { X25519.generatePrivateKey(SecureRandom(), it) }
    private val public = ByteArray(32).also { X25519.generatePublicKey(secret, 0, it, 0) }

    @Before
    fun start() {
        http = FakeHttpServer()
        http.filter = { requests += it; null }
        http.start()
        GitHubApi.apiBase = "http://127.0.0.1:${http.port}"
        GitHubApi.oauthBase = "http://127.0.0.1:${http.port}"
    }

    @After
    fun stop() {
        http.stop()
        GitHubApi.apiBase = "https://api.github.com"
        GitHubApi.oauthBase = "https://github.com"
    }

    private fun keyJson() =
        """{"key_id":"kid-1","key":"${Base64.getEncoder().encodeToString(public)}"}"""

    @Test
    fun putSecretsSealsToPublicKeyAndSendsBearerToken() {
        http.route("/repos/o/r/actions/secrets/public-key") { 200 to keyJson() }
        http.route("/repos/o/r/actions/secrets/KEY_PASSWORD") { 204 to "" }
        val done = mutableListOf<String>()
        GitHubApi.putSecrets(token, "o/r", listOf("KEY_PASSWORD" to "hunter2"), onEach = { done += it })

        assertEquals(listOf("KEY_PASSWORD"), done)
        val put = requests.single { it.method == "PUT" }
        assertEquals("Bearer $token", put.header("Authorization"))
        val body = JSONObject(put.body)
        assertEquals("kid-1", body.getString("key_id"))
        val sealed = Base64.getDecoder().decode(body.getString("encrypted_value"))
        assertEquals("hunter2", String(SealedBox.open(sealed, secret)))
        assertFalse(put.body.contains("hunter2"))
    }

    @Test
    fun noContentResponseIsSuccess() {
        http.route("/repos/o/r/actions/secrets/public-key") { 200 to keyJson() }
        http.route("/repos/o/r/actions/secrets/A") { 204 to "" }
        GitHubApi.putSecrets(token, "o/r", listOf("A" to "x"))
    }

    @Test
    fun createdResponseIsSuccess() {
        http.route("/repos/o/r/actions/secrets/public-key") { 200 to keyJson() }
        http.route("/repos/o/r/actions/secrets/A") { 201 to "" }
        GitHubApi.putSecrets(token, "o/r", listOf("A" to "x"))
    }

    private fun failure(status: Int, body: String): GitHubException {
        http.route("/user") { status to body }
        try {
            GitHubApi.user(token)
        } catch (e: GitHubException) {
            return e
        }
        fail("expected GitHubException")
        throw AssertionError()
    }

    @Test
    fun unauthorizedAsksToSignInAgain() {
        val e = failure(401, """{"message":"Bad credentials"}""")
        assertEquals(401, e.status)
        assertTrue(e.message!!.contains("Sign in again"))
    }

    @Test
    fun forbiddenIncludesServerMessage() {
        val e = failure(403, """{"message":"Resource not accessible by integration"}""")
        assertEquals(403, e.status)
        assertTrue(e.message!!.contains("Resource not accessible by integration"))
    }

    @Test
    fun unprocessableReportsStatusAndMessage() {
        val e = failure(422, """{"message":"Validation Failed"}""")
        assertEquals(422, e.status)
        assertTrue(e.message!!.contains("422"))
        assertTrue(e.message!!.contains("Validation Failed"))
    }

    @Test
    fun errorWithNonJsonBodyStillThrowsGitHubException() {
        val e = failure(502, "<html>Bad gateway</html>")
        assertEquals(502, e.status)
    }

    @Test
    fun putSecretFailureOn422StopsAndHidesToken() {
        http.route("/repos/o/r/actions/secrets/public-key") { 200 to keyJson() }
        http.route("/repos/o/r/actions/secrets/") { 422 to """{"message":"Invalid secret name"}""" }
        val done = mutableListOf<String>()
        try {
            GitHubApi.putSecrets(token, "o/r", listOf("A" to "x", "B" to "y"), onEach = { done += it })
            fail("expected GitHubException")
        } catch (e: GitHubException) {
            assertEquals(422, e.status)
        }
        assertTrue(done.isEmpty())
    }

    @Test
    fun tokenNeverAppearsInErrorMessages() {
        for (status in listOf(401, 403, 404, 422, 500)) {
            val e = failure(status, """{"message":"nope"}""")
            assertFalse("status $status", e.message!!.contains(token))
        }
    }

    @Test
    fun missingPublicKeyIs404() {
        try {
            GitHubApi.putSecrets(token, "o/r", listOf("A" to "x"))
            fail("expected GitHubException")
        } catch (e: GitHubException) {
            assertEquals(404, e.status)
            assertNotNull(e.message)
        }
    }

    @Test
    fun secretNamesPaginates() {
        http.route("/repos/o/r/actions/secrets") { ex ->
            val names = if (ex.path.endsWith("page=1")) (1..100).map { "S$it" } else listOf("LAST")
            200 to JSONObject().put("secrets", org.json.JSONArray(names.map { JSONObject().put("name", it) })).toString()
        }
        val names = GitHubApi.secretNames(token, "o/r")
        assertEquals(101, names.size)
        assertTrue("LAST" in names)
    }

    @Test
    fun redirectIsNotFollowedAndTokenIsNotForwarded() {
        http.route("/user") { 302 to "/elsewhere" }
        http.route("/elsewhere") { 200 to "{}" }
        val e = failure(302, "")
        assertTrue(e.message!!.contains("redirect"))
        assertEquals(listOf("/user"), requests.map { it.path })
        assertEquals(1, requests.count { it.header("Authorization") != null })
    }
}
