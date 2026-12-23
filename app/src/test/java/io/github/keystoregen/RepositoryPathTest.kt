package io.github.keystoregen

import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.junit.runners.Parameterized
import org.junit.runners.Parameterized.Parameters

@RunWith(Parameterized::class)
class RepositoryPathTest(private val input: String, private val expected: String?) {
    @Test
    fun parsesRepository() {
        assertEquals(expected, MainViewModel().apply { repository = input }.repositoryPath)
    }

    companion object {
        @JvmStatic
        @Parameters(name = "\"{0}\" -> {1}")
        fun cases() = listOf(
            // Accepted forms
            "me/app" to "me/app",
            "  me/app/  " to "me/app",
            "me/app.git" to "me/app",
            "my-org_x/my.app_2" to "my-org_x/my.app_2",
            "me/.github" to "me/.github",
            "github.com/me/app" to "me/app",
            "www.github.com/me/app" to "me/app",
            "http://github.com/me/app" to "me/app",
            "https://GitHub.com/me/app" to "me/app",
            "https://github.com/me/app" to "me/app",
            "https://github.com/me/app/" to "me/app",
            "https://github.com/me/app.git" to "me/app",
            "https://user@github.com/me/app.git" to "me/app",
            "git@github.com:me/app.git" to "me/app",
            "ssh://git@github.com/me/app.git" to "me/app",
            // Deep links
            "https://github.com/me/app/tree/main" to "me/app",
            "https://github.com/me/app/settings/secrets/actions" to "me/app",
            "https://github.com/me/app?tab=readme-ov-file" to "me/app",
            "https://github.com/me/app#readme" to "me/app",
            // Other hosts
            "https://gitlab.com/me/app" to null,
            "git@gitlab.com:me/app.git" to null,
            "gitlab.com/me/app" to null,
            "gitlab.com/app" to null,
            "https://github.com.example.org/me/app" to null,
            "https://example.org/github.com/me/app" to null,
            "https://github.com@example.org/me/app" to null,
            "https://notgithub.com/me/app" to null,
            // Dot segments
            "../app" to null,
            "me/.." to null,
            "me/." to null,
            "me/...git" to null,
            "https://github.com/../app" to null,
            "https://github.com/me/.." to null,
            "https://github.com/me/app/../other" to null,
            "https://github.com/me/app/./x" to null,
            // Not a repository
            "" to null,
            "just-a-name" to null,
            "me/app/extra" to null,
            "me/my app" to null,
            "https://github.com/me" to null,
            "https://github.com//app" to null,
        ).map { arrayOf(it.first, it.second) }
    }
}
