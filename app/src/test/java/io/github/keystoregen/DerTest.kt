package io.github.keystoregen

import java.math.BigInteger
import java.time.ZoneOffset
import java.time.ZonedDateTime
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class DerTest {

    // ─── TLV Length Encoding ────────────────────────────────────────────

    /** Short form: length < 127 → single byte */
    @Test
    fun tlvLengthShortForm1Byte() {
        val content = ByteArray(10)
        val result = Der.tlv(0x04, content)
        assertEquals(12, result.size)
        assertEquals(0x04, result[0].toInt() and 0xFF)
        assertEquals(10, result[1].toInt() and 0xFF)
    }

    /** Boundary: exactly 127 bytes → short form */
    @Test
    fun tlvLengthShortForm127Bytes() {
        val content = ByteArray(127)
        val result = Der.tlv(0x04, content)
        assertEquals(129, result.size)
        assertEquals(127, result[1].toInt() and 0xFF)
    }

    /** Boundary: 128 bytes → long form 1 (0x81 + length byte) */
    @Test
    fun tlvLengthLongForm1Byte128() {
        val content = ByteArray(128)
        val result = Der.tlv(0x04, content)
        // tag(1) + 0x81(1) + length(1) + content(128) = 131 bytes
        assertEquals(131, result.size)
        assertEquals(0x81, result[1].toInt() and 0xFF)
        assertEquals(128, result[2].toInt() and 0xFF)
    }

    /** Boundary: 255 bytes → long form 1 (0x81 + length byte) */
    @Test
    fun tlvLengthLongForm1Byte255() {
        val content = ByteArray(255)
        val result = Der.tlv(0x04, content)
        // tag(1) + 0x81(1) + length(1) + content(255) = 258 bytes
        assertEquals(258, result.size)
        assertEquals(0x81, result[1].toInt() and 0xFF)
        assertEquals(255, result[2].toInt() and 0xFF)
    }

    /** Boundary: 256 bytes → long form 2 (0x82 + two length bytes) */
    @Test
    fun tlvLengthLongForm2Byte256() {
        val content = ByteArray(256)
        val result = Der.tlv(0x04, content)
        // tag(1) + 0x82(1) + length(2) + content(256) = 260 bytes
        assertEquals(260, result.size)
        assertEquals(0x82, result[1].toInt() and 0xFF)
        assertEquals(0x01, result[2].toInt() and 0xFF)
        assertEquals(0x00, result[3].toInt() and 0xFF)
    }

    /** Boundary: 65535 bytes → long form 2 */
    @Test
    fun tlvLengthLongForm2Byte65535() {
        val content = ByteArray(65535)
        val result = Der.tlv(0x04, content)
        // tag(1) + 0x82(1) + length(2) + content(65535) = 65539 bytes
        assertEquals(65539, result.size)
        assertEquals(0x82, result[1].toInt() and 0xFF)
        assertEquals(0xFF, result[2].toInt() and 0xFF)
        assertEquals(0xFF, result[3].toInt() and 0xFF)
    }

    // ─── OID Encoding ───────────────────────────────────────────────────

    /** Standard OID: first arc 0, second arc 2, encoded as 0x02 (0*40+2=2) */
    @Test
    fun oidFirstTwoArcs0and2() {
        val result = Der.oid("0.2")
        // tag 0x06, length 1, value 0x02
        assertArrayEquals(
            byteArrayOf(0x06, 0x01, 0x02),
            result
        )
    }

    /** First two arcs: 1.2 — encoded as 0x2a (1*40+2=42) */
    @Test
    fun oidFirstTwoArcs1and2() {
        val result = Der.oid("1.2")
        assertArrayEquals(
            byteArrayOf(0x06, 0x01, 0x2a),
            result
        )
    }

    /** Arc >= 128 needs multi-byte base-128 encoding: 128 = 0x81 0x00 */
    @Test
    fun oidArc128MultiByteEncoding() {
        val result = Der.oid("1.2.128")
        // 0x06 0x03 0x2a 0x81 0x00
        assertArrayEquals(
            byteArrayOf(0x06, 0x03, 0x2a, 0x81.toByte(), 0x00.toByte()),
            result
        )
    }

    /** Arc 130 = 128+2 — encoded as 0x81 0x02 */
    @Test
    fun oidArc130MultiByteEncoding() {
        val result = Der.oid("1.2.130")
        assertArrayEquals(
            byteArrayOf(0x06, 0x03, 0x2a, 0x81.toByte(), 0x02.toByte()),
            result
        )
    }

    /** Arc 160 — large multi-byte: 160 = 0x81 0x20 */
    @Test
    fun oidArc160MultiByteEncoding() {
        val result = Der.oid("1.2.160")
        assertArrayEquals(
            byteArrayOf(0x06, 0x03, 0x2a, 0x81.toByte(), 0x20.toByte()),
            result
        )
    }

    /** Invalid: missing second arc should throw */
    @Test(expected = IndexOutOfBoundsException::class)
    fun oidSingleArcThrows() {
        Der.oid("1")
    }

    /** Invalid: empty string should throw NumberFormatException */
    @Test(expected = NumberFormatException::class)
    fun oidEmptyStringThrows() {
        Der.oid("")
    }

    // ─── UTCTime vs GeneralizedTime ─────────────────────────────────────

    /** Year 2049 → UTCTime (tag 0x17) */
    @Test
    fun time2049UsesUTCTime() {
        val dt = ZonedDateTime.of(2049, 12, 31, 23, 59, 59, 0, ZoneOffset.UTC)
        val result = Der.time(dt)
        assertEquals(0x17, result[0].toInt() and 0xFF)
        // UTCTime format: "yyMMddHHmmss'Z'" = 13 bytes
        assertEquals(15, result.size)
        val content = result.sliceArray(2 until result.size)
        assertArrayEquals("491231235959Z".toByteArray(Charsets.UTF_8), content)
    }

    /** Year 2050 → GeneralizedTime (tag 0x18) */
    @Test
    fun time2050UsesGeneralizedTime() {
        val dt = ZonedDateTime.of(2050, 1, 1, 0, 0, 0, 0, ZoneOffset.UTC)
        val result = Der.time(dt)
        assertEquals(0x18, result[0].toInt() and 0xFF)
        // GeneralizedTime format: "yyyyMMddHHmmss'Z'" = 15 bytes
        assertEquals(17, result.size)
        val content = result.sliceArray(2 until result.size)
        assertArrayEquals("20500101000000Z".toByteArray(Charsets.UTF_8), content)
    }

    /** Year 2000 → UTCTime, should wrap year to 00 */
    @Test
    fun time2000UTCTimeWrapsYear() {
        val dt = ZonedDateTime.of(2000, 1, 1, 0, 0, 0, 0, ZoneOffset.UTC)
        val result = Der.time(dt)
        assertEquals(0x17, result[0].toInt() and 0xFF)
        assertTrue(result.decodeToString().contains("000101000000Z"))
    }

    // ─── INTEGER ────────────────────────────────────────────────────────

    /** Value with high bit set (>= 0x80) should get a leading 0x00 byte */
    @Test
    fun integerWithHighBitGetsZeroPrefix() {
        val value = BigInteger.valueOf(0x80L)
        val result = Der.integer(value)
        // Must be 0x02 0x02 0x00 0x80 — leading 0x00 to avoid sign interpretation
        assertArrayEquals(
            byteArrayOf(0x02, 0x02, 0x00, 0x80.toByte()),
            result
        )
    }

    /** Value exactly 0x7F — no leading zero needed */
    @Test
    fun integerMaxNoPrefix() {
        val value = BigInteger.valueOf(0x7FL)
        val result = Der.integer(value)
        assertArrayEquals(
            byteArrayOf(0x02, 0x01, 0x7F),
            result
        )
    }

    /** Zero encodes correctly */
    @Test
    fun integerZero() {
        val result = Der.integer(BigInteger.ZERO)
        assertArrayEquals(
            byteArrayOf(0x02, 0x01, 0x00),
            result
        )
    }

    // ─── NULL ───────────────────────────────────────────────────────────

    @Test
    fun nullValue() {
        assertArrayEquals(
            byteArrayOf(0x05, 0x00),
            Der.NULL
        )
    }
}
