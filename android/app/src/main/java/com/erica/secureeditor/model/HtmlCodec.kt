package com.erica.secureeditor.model

import com.erica.secureeditor.crypto.EricaNativeBridge
import java.net.URI

data class HtmlAnalysis(
    val wordCount: Int,
    val hasContent: Boolean
)

/**
 * Bidirectional HTML utility matching Erica Secure Text Editor's UTF-8 HTML document format
 * (used by Qt QTextDocument on Windows) with safe sanitization for offline rich-text editing.
 *
 * On Android devices, all operations execute in Rust (`native/erica_storage/src/html.rs`)
 * using a zero-regex O(n) linear-time engine with zero JVM Regex/GC pressure.
 * Lightweight JVM fallbacks are retained solely for host JUnit tests where Android `.so` is absent.
 */
object HtmlCodec {
    private val HTML_TAG_REGEX by lazy { Regex("<[^>]+>") }
    private val STYLE_OR_HEAD_REGEX by lazy { Regex("(?is)<(head|style|script)[^>]*>.*?</\\1>") }
    private val DANGEROUS_TAGS_REGEX by lazy {
        Regex("(?is)<(script|iframe|object|embed|applet|form|base|link|meta)[^>]*>.*?</\\1>|<(script|iframe|object|embed|applet|base|link|meta)[^>]*/?>")
    }
    private val INLINE_EVENT_ATTR_REGEX by lazy {
        Regex("(?i)\\s+on[a-z]+\\s*=\\s*(\"[^\"]*\"|'[^']*'|[^\\s>]+)")
    }
    private val UNSAFE_URI_ATTR_REGEX by lazy {
        Regex("(?i)(href|src)\\s*=\\s*([\"'])\\s*(javascript|vbscript|file):[^\"']*\\2")
    }
    private val BODY_EXTRACT_REGEX by lazy { Regex("(?is)<body\\b[^>]*>(.*)</body>") }
    private val EMPTY_PARAGRAPH_REGEX by lazy { Regex("(?i)<p\\b[^>]*>\\s*<br\\s*/?>\\s*</p>") }
    private val BLOCK_BREAK_REGEX by lazy { Regex("(?i)</?(p|div|br|li|tr|h[1-6])\\b[^>]*>") }
    private val INTER_TAG_NEWLINES_REGEX by lazy { Regex(">\\s*\\n\\s*<") }

    fun looksLikeHtml(text: String): Boolean {
        if (EricaNativeBridge.isLoaded) {
            return EricaNativeBridge.nativeLooksLikeHtml(text)
        }
        val trimmed = text.trimStart()
        return trimmed.startsWith("<!DOCTYPE", ignoreCase = true) ||
            trimmed.startsWith("<html", ignoreCase = true) ||
            trimmed.startsWith("<p", ignoreCase = true) ||
            trimmed.startsWith("<div", ignoreCase = true) ||
            trimmed.startsWith("<table", ignoreCase = true) ||
            trimmed.startsWith("<ul", ignoreCase = true) ||
            trimmed.startsWith("<ol", ignoreCase = true)
    }

    /**
     * Exact match with desktop `is_safe_external_url`: only `http://` and `https://`
     * URLs with a non-empty host are permitted to open externally.
     */
    fun isSafeExternalUrl(url: String): Boolean {
        if (EricaNativeBridge.isLoaded) {
            return EricaNativeBridge.nativeIsSafeExternalUrl(url)
        }
        val trimmed = url.trim()
        if (trimmed.isEmpty()) return false
        return runCatching {
            val uri = URI(trimmed)
            val scheme = uri.scheme?.lowercase() ?: return false
            (scheme == "http" || scheme == "https") && !uri.host.isNullOrBlank()
        }.getOrDefault(false)
    }

    /**
     * Single-pass zero-allocation Rust analysis of HTML returning `(wordCount, hasContent)`.
     * Avoids storing duplicate `plainText` copies in RAM or calling WebView `innerText`.
     */
    fun analyzeHtml(html: String): HtmlAnalysis {
        if (html.isEmpty()) return HtmlAnalysis(0, false)
        if (EricaNativeBridge.isLoaded) {
            val packed = EricaNativeBridge.nativeAnalyzeHtml(html)
            val hasContent = (packed ushr 62) != 0L
            val wordCount = (packed and 0x3FFF_FFFF_FFFF_FFFFL).toInt()
            return HtmlAnalysis(wordCount = wordCount, hasContent = hasContent)
        }
        val plain = htmlToPlainText(html)
        val words = if (plain.isBlank()) 0 else plain.trim().split(Regex("\\s+")).count { it.isNotEmpty() }
        val hasContent = plain.isNotBlank() || html.contains("<table", ignoreCase = true)
        return HtmlAnalysis(wordCount = words, hasContent = hasContent)
    }

    fun sanitizeForEditor(raw: String): String {
        if (raw.isEmpty()) return ""
        if (EricaNativeBridge.isLoaded) {
            return EricaNativeBridge.nativeSanitizeForEditor(raw)
        }
        if (!looksLikeHtml(raw)) {
            return plainTextToBodyHtml(raw)
        }
        val bodyMatch = BODY_EXTRACT_REGEX.find(raw)
        val inner = bodyMatch?.groupValues?.get(1) ?: STYLE_OR_HEAD_REGEX.replace(raw, "")
        val noDangerousTags = DANGEROUS_TAGS_REGEX.replace(inner, "")
        val noEvents = INLINE_EVENT_ATTR_REGEX.replace(noDangerousTags, "")
        return UNSAFE_URI_ATTR_REGEX.replace(noEvents, "$1=$2#$2").trim()
    }

    fun wrapEricaDocumentHtml(bodyInnerHtml: String): String {
        if (EricaNativeBridge.isLoaded) {
            return EricaNativeBridge.nativeWrapEricaDocumentHtml(bodyInnerHtml)
        }
        val noTags = DANGEROUS_TAGS_REGEX.replace(bodyInnerHtml, "")
        val noEvents = INLINE_EVENT_ATTR_REGEX.replace(noTags, "")
        val cleaned = UNSAFE_URI_ATTR_REGEX.replace(noEvents, "$1=$2#$2")
        return buildString {
            append("<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 4.0//EN\" \"http://www.w3.org/TR/REC-html40/strict.dtd\">\n")
            append("<html><head><meta charset=\"utf-8\" /><style type=\"text/css\">p, li { white-space: pre-wrap; }</style></head><body>\n")
            append(cleaned)
            append("\n</body></html>")
        }
    }

    fun htmlToPlainText(raw: String): String {
        if (EricaNativeBridge.isLoaded) {
            return EricaNativeBridge.nativeHtmlToPlainText(raw)
        }
        if (!looksLikeHtml(raw)) return raw
        val normalized = raw.replace("\r\n", "\n")
        val withoutHead = STYLE_OR_HEAD_REGEX.replace(normalized, "")
        val compact = INTER_TAG_NEWLINES_REGEX.replace(withoutHead, "><")
        val emptyParagraphsHandled = EMPTY_PARAGRAPH_REGEX.replace(compact, "\n")
        val withNewlines = BLOCK_BREAK_REGEX.replace(emptyParagraphsHandled) { match ->
            val tag = match.value.lowercase()
            when {
                tag.startsWith("<br") -> "\n"
                tag.startsWith("</p") || tag.startsWith("</div") ||
                    tag.startsWith("</li") || tag.startsWith("</tr") ||
                    tag.startsWith("</h") -> "\n"
                else -> ""
            }
        }
        val stripped = HTML_TAG_REGEX.replace(withNewlines, "")
        return unescapeHtmlEntities(stripped)
            .removePrefix("\n")
            .removeSuffix("\n")
    }

    fun plainTextToEricaHtml(text: String): String {
        if (EricaNativeBridge.isLoaded) {
            return EricaNativeBridge.nativePlainTextToEricaHtml(text)
        }
        return buildString {
            append("<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 4.0//EN\" \"http://www.w3.org/TR/REC-html40/strict.dtd\">\n")
            append("<html><head><meta charset=\"utf-8\" /></head><body>\n")
            append(plainTextToBodyHtml(text))
            append("\n</body></html>")
        }
    }

    private fun plainTextToBodyHtml(text: String): String {
        val normalized = text.replace("\r\n", "\n")
        return normalized.split("\n").joinToString("\n") { line ->
            if (line.isEmpty()) {
                "<p style=\"margin:0;\"><br /></p>"
            } else {
                "<p style=\"margin:0;\">${escapeHtml(line)}</p>"
            }
        }
    }

    fun escapeHtml(text: String): String {
        if (EricaNativeBridge.isLoaded) {
            return EricaNativeBridge.nativeEscapeHtml(text)
        }
        return buildString(text.length + 16) {
            for (ch in text) {
                when (ch) {
                    '&' -> append("&amp;")
                    '<' -> append("&lt;")
                    '>' -> append("&gt;")
                    '"' -> append("&quot;")
                    '\'' -> append("&#39;")
                    else -> append(ch)
                }
            }
        }
    }

    fun unescapeHtmlEntities(text: String): String {
        if (EricaNativeBridge.isLoaded) {
            return EricaNativeBridge.nativeUnescapeHtmlEntities(text)
        }
        return text
            .replace("&nbsp;", " ")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&#39;", "'")
            .replace("&apos;", "'")
            .replace("&amp;", "&")
    }
}
