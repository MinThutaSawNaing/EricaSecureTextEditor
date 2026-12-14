package com.erica.secureeditor.model

/**
 * Bidirectional converter between Erica's UTF-8 HTML document format (used by Qt QTextDocument
 * on Windows) and plain/editable text on Android.
 *
 * Ensures documents saved on Android open cleanly in Windows Erica Secure Text Editor and
 * documents saved on Windows open readably on Android.
 */
object HtmlCodec {
    private val HTML_TAG_REGEX = Regex("<[^>]+>")
    private val STYLE_OR_HEAD_REGEX = Regex("(?is)<(head|style|script)[^>]*>.*?</\\1>")
    private val EMPTY_PARAGRAPH_REGEX = Regex("(?i)<p\\b[^>]*>\\s*<br\\s*/?>\\s*</p>")
    private val BLOCK_BREAK_REGEX = Regex("(?i)</?(p|div|br|li|tr|h[1-6])\\b[^>]*>")
    private val INTER_TAG_NEWLINES_REGEX = Regex(">\\s*\\n\\s*<")

    fun looksLikeHtml(text: String): Boolean {
        val trimmed = text.trimStart()
        return trimmed.startsWith("<!DOCTYPE", ignoreCase = true) ||
            trimmed.startsWith("<html", ignoreCase = true) ||
            trimmed.startsWith("<p", ignoreCase = true) ||
            trimmed.startsWith("<div", ignoreCase = true)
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
        val normalized = text.replace("\r\n", "\n")
        val paragraphs = normalized.split("\n").joinToString("\n") { line ->
            if (line.isEmpty()) {
                "<p style=\"margin:0;\"><br /></p>"
            } else {
                "<p style=\"margin:0;\">${escapeHtml(line)}</p>"
            }
        }
        return buildString {
            append("<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 4.0//EN\" \"http://www.w3.org/TR/REC-html40/strict.dtd\">\n")
            append("<html><head><meta charset=\"utf-8\" /></head><body>\n")
            append(paragraphs)
            append("\n</body></html>")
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
