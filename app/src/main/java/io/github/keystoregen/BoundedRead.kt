package io.github.keystoregen

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream

const val MAX_RESPONSE_BYTES = 1 shl 20

class ResponseTooLargeException(val maxBytes: Int) :
    IOException("The server's response is larger than ${maxBytes / 1024} KiB and was rejected. Check the server address.")

/** Reads [stream] as UTF-8 text, failing instead of buffering more than [maxBytes]. */
fun readBounded(stream: InputStream, maxBytes: Int = MAX_RESPONSE_BYTES): String {
    val out = ByteArrayOutputStream()
    val buffer = ByteArray(8192)
    while (true) {
        val n = stream.read(buffer)
        if (n == -1) break
        if (out.size() + n > maxBytes) throw ResponseTooLargeException(maxBytes)
        out.write(buffer, 0, n)
    }
    return out.toString(Charsets.UTF_8.name())
}
