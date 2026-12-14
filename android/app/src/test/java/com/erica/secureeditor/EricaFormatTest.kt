package com.erica.secureeditor

import com.erica.secureeditor.crypto.EricaCrypto
import com.erica.secureeditor.crypto.InvalidFileFormatException
import com.erica.secureeditor.model.HtmlCodec
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class EricaFormatTest {
    @Test
    fun packAndUnpackImagePayloadMatchesWindowsFormat() {
        val sample = byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47, 0x01, 0x02, 0x03)
        val packed = EricaCrypto.packImagePayload(sample, ".png")
        assertTrue(String(packed, 0, 9, Charsets.US_ASCII) == "ERICAIMG1")
        assertEquals(4, packed[9].toInt())
        val unpacked = EricaCrypto.unpackImagePayload(packed)
        assertEquals(".png", unpacked.extension)
        assertArrayEquals(sample, unpacked.imageBytes)
    }

    @Test(expected = InvalidFileFormatException::class)
    fun unpackImageRejectsBadMagic() {
        EricaCrypto.unpackImagePayload("NOT_ERICA_IMG".toByteArray(Charsets.US_ASCII))
    }

    @Test
    fun htmlRoundTripPreservesLinesAndSpecialChars() {
        val original = "Hello <Erica> & \"World\"\nSecond line\n\nFourth line"
        val html = HtmlCodec.plainTextToEricaHtml(original)
        assertTrue(HtmlCodec.looksLikeHtml(html))
        val back = HtmlCodec.htmlToPlainText(html)
        assertEquals(original, back)
    }
}
