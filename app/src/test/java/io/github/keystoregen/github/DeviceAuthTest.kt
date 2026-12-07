package io.github.keystoregen.github

import io.github.keystoregen.bitwarden.FakeHttpServer
import java.net.URLDecoder
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test

/** The OAuth device flow (code request and token polling) against a fake GitHub. */
class DeviceAuthTest {
    private lateinit var http: FakeHttpServer
    private var lastForm = emptyMap<String, String>()

    @Before
    fun start() {
        http = FakeHttpServer()
        http.start()
        GitHubApi.oauthBase = "http://127.0.0.1:${http.port}"
    }

    @After
    fun stop() {
        http.stop()
        GitHubApi.oauthBase = "https://github.com"
    }

    private fun answer(path: String, status: Int, body: String) = http.route(path) { ex ->
        lastForm = ex.body.split('&').associate {
            val (k, v) = it.split('=', limit = 2); k to URLDecoder.decode(v, "UTF-8")
        }
        status to body
    }

    private fun poll(status: Int, body: String): TokenPoll {
        answer("/login/oauth/access_token", status, body)
        return GitHubApi.pollToken("client-1", "dev-code")
    }

    @Test
    fun requestsDeviceCode() {
        answer(
            "/login/device/code", 200,
            """{"device_code":"dc","user_code":"ABCD-1234","verification_uri":"https://github.com/login/device","expires_in":900,"interval":5}""",
        )
        val code = GitHubApi.requestDeviceCode("client-1")
        assertEquals(DeviceCode("dc", "ABCD-1234", "https://github.com/login/device", 900, 5), code)
        assertEquals("client-1", lastForm["client_id"])
        assertEquals(GitHubApi.SCOPE, lastForm["scope"])
    }

    @Test
    fun deviceCodeIntervalDefaultsToFive() {
        answer("/login/device/code", 200, """{"device_code":"dc","user_code":"U","verification_uri":"v","expires_in":60}""")
        assertEquals(5, GitHubApi.requestDeviceCode("c").intervalSeconds)
    }

    @Test
    fun disabledDeviceFlowGivesHelpfulMessage() {
        answer("/login/device/code", 200, """{"error":"device_flow_disabled"}""")
        try {
            GitHubApi.requestDeviceCode("c")
            fail("expected GitHubException")
        } catch (e: GitHubException) {
            assertTrue(e.message!!.contains("Device flow is off"))
        }
    }

    @Test
    fun unknownClientIdGivesHelpfulMessage() {
        answer("/login/device/code", 404, """{"error":"incorrect_client_credentials"}""")
        try {
            GitHubApi.requestDeviceCode("c")
            fail("expected GitHubException")
        } catch (e: GitHubException) {
            assertTrue(e.message!!.contains("client ID"))
        }
    }

    @Test
    fun nonJsonResponseIsAnError() {
        answer("/login/device/code", 500, "oops")
        try {
            GitHubApi.requestDeviceCode("c")
            fail("expected GitHubException")
        } catch (e: GitHubException) {
            assertEquals(500, e.status)
        }
    }

    @Test
    fun grantedTokenIsReturned() {
        assertEquals(TokenPoll.Token("gho_abc"), poll(200, """{"access_token":"gho_abc","token_type":"bearer","scope":"repo"}"""))
        assertEquals("dev-code", lastForm["device_code"])
        assertEquals("urn:ietf:params:oauth:grant-type:device_code", lastForm["grant_type"])
        assertEquals("client-1", lastForm["client_id"])
    }

    @Test
    fun pending() {
        assertEquals(TokenPoll.Pending, poll(200, """{"error":"authorization_pending"}"""))
    }

    @Test
    fun slowDown() {
        assertEquals(TokenPoll.SlowDown, poll(200, """{"error":"slow_down","interval":10}"""))
    }

    @Test
    fun expired() {
        val result = poll(200, """{"error":"expired_token"}""")
        assertTrue(result is TokenPoll.Failed)
        assertTrue((result as TokenPoll.Failed).reason.contains("expired"))
    }

    @Test
    fun denied() {
        val result = poll(200, """{"error":"access_denied"}""")
        assertTrue(result is TokenPoll.Failed)
        assertTrue((result as TokenPoll.Failed).reason.contains("cancelled"))
    }

    @Test
    fun unknownErrorUsesDescriptionAndNeverCountsAsToken() {
        val result = poll(200, """{"error":"weird","error_description":"Something broke"}""")
        assertEquals(TokenPoll.Failed("Something broke"), result)
        assertFalse(result is TokenPoll.Token)
    }

    @Test
    fun pendingThenGranted() {
        var calls = 0
        http.route("/login/oauth/access_token") {
            200 to if (++calls < 3) """{"error":"authorization_pending"}""" else """{"access_token":"gho_x"}"""
        }
        val results = List(3) { GitHubApi.pollToken("c", "d") }
        assertEquals(listOf(TokenPoll.Pending, TokenPoll.Pending, TokenPoll.Token("gho_x")), results)
    }
}
