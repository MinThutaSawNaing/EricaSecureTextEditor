package com.erica.secureeditor.model

import java.net.URI

/**
 * Bidirectional HTML utility matching Erica Secure Text Editor's UTF-8 HTML document format
 * (used by Qt QTextDocument on Windows) with safe sanitization for offline rich-text editing.
 */
object HtmlCodec {
    private val HTML_TAG_REGEX = Regex("<[^>]+>")
    private val STYLE_OR_HEAD_REGEX = Regex("(?is)<(head|style|script)[^>]*>.*?</\\1>")
    private val DANGEROUS_TAGS_REGEX = Regex("(?is)<(script|iframe|object|embed|applet|form|base|link|meta)[^>]*>.*?</\\1>|<(script|iframe|object|embed|applet|base|link|meta)[^>]*/?>")
    private val INLINE_EVENT_ATTR_REGEX = Regex("(?i)\\s+on[a-z]+\\s*=\\s*(\"[^\"]*\"|'[^']*'|[^\\s>]+)")
    private val UNSAFE_URI_ATTR_REGEX = Regex("(?i)(href|src)\\s*=\\s*([\"'])\\s*(javascript|vbscript|file):[^\"']*\\2")
    private val BODY_EXTRACT_REGEX = Regex("(?is)<body\\b[^>]*>(.*)</body>")
    private val EMPTY_PARAGRAPH_REGEX = Regex("(?i)<p\\b[^>]*>\\s*<br\\s*/?>\\s*</p>")
    private val BLOCK_BREAK_REGEX = Regex("(?i)</?(p|div|br|li|tr|h[1-6])\\b[^>]*>")
    private val INTER_TAG_NEWLINES_REGEX = Regex(">\\s*\\n\\s*<")

    fun looksLikeHtml(text: String): Boolean {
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
        val trimmed = url.trim()
        if (trimmed.isEmpty()) return false
        return runCatching {
            val uri = URI(trimmed)
            val scheme = uri.scheme?.lowercase() ?: return false
            (scheme == "http" || scheme == "https") && !uri.host.isNullOrBlank()
        }.getOrDefault(false)
    }

    /**
     * Extracts and sanitizes inner body HTML from a Windows Qt/Erica HTML document
     * or converts plain text into safe HTML paragraphs for the rich-text editor.
     */
    fun sanitizeForEditor(raw: String): String {
        if (raw.isEmpty()) return ""
        if (!looksLikeHtml(raw)) {
            return plainTextToBodyHtml(raw)
        }
        val bodyMatch = BODY_EXTRACT_REGEX.find(raw)
        val inner = bodyMatch?.groupValues?.get(1) ?: STYLE_OR_HEAD_REGEX.replace(raw, "")
        val noDangerousTags = DANGEROUS_TAGS_REGEX.replace(inner, "")
        val noEvents = INLINE_EVENT_ATTR_REGEX.replace(noDangerousTags, "")
        return UNSAFE_URI_ATTR_REGEX.replace(noEvents, "$1=$2#$2").trim()
    }

    /**
     * Wraps inner body HTML into a full UTF-8 Erica HTML document compatible with
     * Windows Erica Secure Text Editor (Qt QTextBrowser).
     */
    fun wrapEricaDocumentHtml(bodyInnerHtml: String): String {
        val cleaned = sanitizeForEditor(
            if (looksLikeHtml(bodyInnerHtml)) bodyInnerHtml else "<div>$bodyInnerHtml</div>"
        ).let {
            if (!looksLikeHtml(bodyInnerHtml) && it.startsWith("<div>") && it.endsWith("</div>")) {
                it.removePrefix("<div>").removeSuffix("</div>")
            } else {
                bodyInnerHtml.let { raw ->
                    val noTags = DANGEROUS_TAGS_REGEX.replace(raw, "")
                    val noEvents = INLINE_EVENT_ATTR_REGEX.replace(noTags, "")
                    UNSAFE_URI_ATTR_REGEX.replace(noEvents, "$1=$2#$2")
                }
            }
        }
        return buildString {
            append("<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 4.0//EN\" \"http://www.w3.org/TR/REC-html40/strict.dtd\">\n")
            append("<html><head><meta charset=\"utf-8\" /><style type=\"text/css\">p, li { white-space: pre-wrap; }</style></head><body>\n")
            append(cleaned)
            append("\n</body></html>")
        }
    }

    fun htmlToPlainText(raw: String): String {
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

    fun escapeHtml(text: String): String = buildString(text.length + 16) {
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

    fun unescapeHtmlEntities(text: String): String {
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
