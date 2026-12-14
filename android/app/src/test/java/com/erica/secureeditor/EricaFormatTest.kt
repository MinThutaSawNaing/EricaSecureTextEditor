package com.erica.secureeditor

import com.erica.secureeditor.crypto.EricaCrypto
import com.erica.secureeditor.crypto.InvalidFileFormatException
import com.erica.secureeditor.model.HtmlCodec
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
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

    @Test
    fun isSafeExternalUrlMatchesDesktopRules() {
        assertTrue(HtmlCodec.isSafeExternalUrl("https://example.com/path?a=1"))
        assertTrue(HtmlCodec.isSafeExternalUrl("http://example.org"))
        assertFalse(HtmlCodec.isSafeExternalUrl("javascript:alert(1)"))
        assertFalse(HtmlCodec.isSafeExternalUrl("file:///etc/passwd"))
        assertFalse(HtmlCodec.isSafeExternalUrl("content://com.example/doc"))
        assertFalse(HtmlCodec.isSafeExternalUrl(""))
        assertFalse(HtmlCodec.isSafeExternalUrl("https://"))
    }

    @Test
    fun sanitizeForEditorRemovesScriptsAndKeepsTablesAndFormatting() {
        val qtHtml = """
            <!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.0//EN">
            <html><head><style>p{margin:0;}</style></head>
            <body>
            <p onclick="evil()"><b>Bold</b> and <a href="javascript:alert(1)">bad</a></p>
            <script>alert('xss')</script>
            <table border="1"><tr><td style="background-color:#245a81">Header</td></tr></table>
            </body></html>
        """.trimIndent()
        val sanitized = HtmlCodec.sanitizeForEditor(qtHtml)
        assertFalse(sanitized.contains("<script", ignoreCase = true))
        assertFalse(sanitized.contains("onclick", ignoreCase = true))
        assertFalse(sanitized.contains("javascript:", ignoreCase = true))
        assertTrue(sanitized.contains("<b>Bold</b>"))
        assertTrue(sanitized.contains("<table"))
        assertTrue(sanitized.contains("#245a81"))
    }

    @Test
    fun wrapEricaDocumentHtmlProducesDesktopCompatibleEnvelope() {
        val wrapped = HtmlCodec.wrapEricaDocumentHtml("<p><b>Hello</b></p><table><tr><td>A</td></tr></table>")
        assertTrue(wrapped.startsWith("<!DOCTYPE HTML"))
        assertTrue(wrapped.contains("<body>"))
        assertTrue(wrapped.contains("<b>Hello</b>"))
        assertTrue(wrapped.contains("<table><tr><td>A</td></tr></table>"))
        assertTrue(wrapped.endsWith("</body></html>"))
    }
}
