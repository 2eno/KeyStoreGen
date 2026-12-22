package io.github.keystoregen.ui

import io.github.keystoregen.github.Upload
import org.junit.Assert.assertEquals
import org.junit.Test

class UploadFailureNoteTest {
    @Test
    fun partialFailureShowsBothListsAndRetryHint() {
        assertEquals(
            "boom\nWritten: A, B\nNot confirmed: C, D\nRetrying writes all 4 again.",
            failureNote(Upload.Failed("boom", written = listOf("A", "B"), missing = listOf("C", "D"))),
        )
    }

    @Test
    fun failureOnFirstSecretShowsNoneWritten() {
        assertEquals(
            "boom\nWritten: none\nNot confirmed: A, B\nRetrying writes all 2 again.",
            failureNote(Upload.Failed("boom", missing = listOf("A", "B"))),
        )
    }

    @Test
    fun failureBeforeUploadingShowsOnlyTheMessage() {
        assertEquals("boom", failureNote(Upload.Failed("boom")))
    }
}
