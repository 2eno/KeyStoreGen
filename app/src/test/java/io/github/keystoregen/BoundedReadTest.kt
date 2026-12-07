package io.github.keystoregen

import org.junit.Assert.assertEquals
import org.junit.Assert.fail
import org.junit.Test

class BoundedReadTest {
    @Test
    fun readsUpToTheLimit() {
        assertEquals("héllo", readBounded("héllo".byteInputStream(), 10))
        assertEquals("a".repeat(100), readBounded("a".repeat(100).byteInputStream(), 100))
    }

    @Test
    fun throwsAboveTheLimit() {
        try {
            readBounded("a".repeat(101).byteInputStream(), 100)
            fail()
        } catch (e: ResponseTooLargeException) {
            assertEquals(100, e.maxBytes)
        }
    }
}
