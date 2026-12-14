//! Zero-regex, linear-time HTML sanitizer, converter, URL validator, and word/content analyzer
//! for Erica Secure Text Editor documents (UTF-8 HTML compatible with Windows Qt QTextDocument).
//!
//! Designed for low-end Android devices: avoids JVM Regex backtracking, intermediate full-document
//! string allocations, and WebView DOM layout reflows (`innerText`).

#![cfg_attr(not(any(target_os = "android", test)), allow(dead_code))]

use crate::python_whitespace;

const ERICA_DOC_PREFIX: &str = "<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 4.0//EN\" \"http://www.w3.org/TR/REC-html40/strict.dtd\">\n<html><head><meta charset=\"utf-8\" /><style type=\"text/css\">p, li { white-space: pre-wrap; }</style></head><body>\n";
const ERICA_PLAIN_PREFIX: &str = "<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 4.0//EN\" \"http://www.w3.org/TR/REC-html40/strict.dtd\">\n<html><head><meta charset=\"utf-8\" /></head><body>\n";
const ERICA_DOC_SUFFIX: &str = "\n</body></html>";

#[inline]
fn starts_with_ignore_ascii_case(haystack: &str, prefix: &str) -> bool {
    haystack.len() >= prefix.len()
        && haystack.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

pub(crate) fn looks_like_html(text: &str) -> bool {
    let trimmed = text.trim_start();
    starts_with_ignore_ascii_case(trimmed, "<!DOCTYPE")
        || starts_with_ignore_ascii_case(trimmed, "<html")
        || starts_with_ignore_ascii_case(trimmed, "<p")
        || starts_with_ignore_ascii_case(trimmed, "<div")
        || starts_with_ignore_ascii_case(trimmed, "<table")
        || starts_with_ignore_ascii_case(trimmed, "<ul")
        || starts_with_ignore_ascii_case(trimmed, "<ol")
}

/// Exact match with desktop `is_safe_external_url`: only `http://` and `https://`
/// URLs with a non-empty host are permitted to open externally.
pub(crate) fn is_safe_external_url(url: &str) -> bool {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return false;
    }
    let rest = if starts_with_ignore_ascii_case(trimmed, "https://") {
        &trimmed[8..]
    } else if starts_with_ignore_ascii_case(trimmed, "http://") {
        &trimmed[7..]
    } else {
        return false;
    };
    if rest.is_empty() {
        return false;
    }
    // Reject ASCII control chars or whitespace anywhere in the URL.
    if trimmed.bytes().any(|b| b <= 0x20 || b == 0x7F) {
        return false;
    }
    // Authority ends at '/', '?', or '#'.
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() {
        return false;
    }
    // Strip optional userinfo@
    let hostport = match authority.rfind('@') {
        Some(idx) => &authority[idx + 1..],
        None => authority,
    };
    if hostport.is_empty() {
        return false;
    }
    if hostport.starts_with('[') {
        // IPv6 literal: [addr] or [addr]:port
        let Some(close) = hostport.find(']') else {
            return false;
        };
        if close <= 1 {
            return false;
        }
        let after = &hostport[close + 1..];
        if !after.is_empty() {
            let Some(port) = after.strip_prefix(':') else {
                return false;
            };
            if !port.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
        }
        return true;
    }
    let (host, port) = match hostport.find(':') {
        Some(idx) => (&hostport[..idx], Some(&hostport[idx + 1..])),
        None => (hostport, None),
    };
    if host.is_empty() {
        return false;
    }
    if let Some(p) = port {
        if !p.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    // Reject characters invalid in URI host names.
    !host.bytes().any(|b| {
        matches!(
            b,
            b'<' | b'>' | b'"' | b'{' | b'}' | b'|' | b'\\' | b'^' | b'`'
        )
    })
}

#[cfg_attr(not(target_os = "android"), allow(dead_code))]
pub(crate) fn escape_html(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 16);
    escape_html_into(text, &mut out);
    out
}

fn escape_html_into(text: &str, out: &mut String) {
    let bytes = text.as_bytes();
    let mut last = 0;
    for (i, &b) in bytes.iter().enumerate() {
        let replacement = match b {
            b'&' => "&amp;",
            b'<' => "&lt;",
            b'>' => "&gt;",
            b'"' => "&quot;",
            b'\'' => "&#39;",
            _ => continue,
        };
        if i > last {
            out.push_str(&text[last..i]);
        }
        out.push_str(replacement);
        last = i + 1;
    }
    if last < text.len() {
        out.push_str(&text[last..]);
    }
}

/// Decode a single HTML entity starting at `&` in `s`, returning `(decoded_char, consumed_bytes)`.
fn decode_entity_at(s: &str) -> Option<(char, usize)> {
    let bytes = s.as_bytes();
    if bytes.first() != Some(&b'&') {
        return None;
    }
    // Limit lookahead to 10 bytes for entities.
    let limit = bytes.len().min(12);
    let semi = bytes[1..limit].iter().position(|&b| b == b';')? + 1;
    let name = &s[1..semi];
    let ch = match name {
        "nbsp" => ' ',
        "lt" => '<',
        "gt" => '>',
        "quot" => '"',
        "apos" => '\'',
        "amp" => '&',
        _ if name.starts_with('#') => {
            let num_str = &name[1..];
            let code = if let Some(hex) = num_str
                .strip_prefix('x')
                .or_else(|| num_str.strip_prefix('X'))
            {
                u32::from_str_radix(hex, 16).ok()?
            } else {
                num_str.parse::<u32>().ok()?
            };
            char::from_u32(code)?
        }
        _ => return None,
    };
    Some((ch, semi + 1))
}

#[cfg_attr(not(target_os = "android"), allow(dead_code))]
pub(crate) fn unescape_html_entities(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let bytes = text.as_bytes();
    let mut i = 0;
    let mut last = 0;
    while i < bytes.len() {
        if bytes[i] == b'&' {
            if let Some((ch, consumed)) = decode_entity_at(&text[i..]) {
                if i > last {
                    out.push_str(&text[last..i]);
                }
                out.push(ch);
                i += consumed;
                last = i;
                continue;
            }
        }
        i += 1;
    }
    if last < text.len() {
        out.push_str(&text[last..]);
    }
    out
}

fn plain_text_to_body_html_into(text: &str, out: &mut String) {
    let bytes = text.as_bytes();
    let mut line_start = 0;
    let mut first = true;
    let mut i = 0;
    while i <= bytes.len() {
        let is_end = i == bytes.len();
        let is_crlf = !is_end && bytes[i] == b'\r' && i + 1 < bytes.len() && bytes[i + 1] == b'\n';
        let is_lf = !is_end && bytes[i] == b'\n';
        if is_end || is_crlf || is_lf {
            if !first {
                out.push('\n');
            }
            first = false;
            let line = &text[line_start..i];
            if line.is_empty() {
                out.push_str("<p style=\"margin:0;\"><br /></p>");
            } else {
                out.push_str("<p style=\"margin:0;\">");
                escape_html_into(line, out);
                out.push_str("</p>");
            }
            if is_end {
                break;
            }
            i += if is_crlf { 2 } else { 1 };
            line_start = i;
        } else {
            i += 1;
        }
    }
}

pub(crate) fn plain_text_to_erica_html(text: &str) -> String {
    let mut out =
        String::with_capacity(ERICA_PLAIN_PREFIX.len() + text.len() + 64 + ERICA_DOC_SUFFIX.len());
    out.push_str(ERICA_PLAIN_PREFIX);
    plain_text_to_body_html_into(text, &mut out);
    out.push_str(ERICA_DOC_SUFFIX);
    out
}

/// Find the end of an HTML tag starting at `start` (pointing at `<`), respecting quoted attributes.
fn find_tag_end(s: &str, start: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = start + 1;
    let mut quote: u8 = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if quote != 0 {
            if b == quote {
                quote = 0;
            }
        } else if b == b'"' || b == b'\'' {
            quote = b;
        } else if b == b'>' {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Find the case-insensitive closing tag `</tag_name...>` starting at `from`.
/// Returns byte index right after the closing `>`.
fn find_closing_tag_end(s: &str, from: usize, tag_name: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let tbytes = tag_name.as_bytes();
    let mut i = from;
    while i + 2 + tbytes.len() < bytes.len() {
        if bytes[i] == b'<'
            && bytes[i + 1] == b'/'
            && bytes[i + 2..i + 2 + tbytes.len()].eq_ignore_ascii_case(tbytes)
        {
            let after_name = i + 2 + tbytes.len();
            if after_name < bytes.len()
                && (bytes[after_name] == b'>' || bytes[after_name].is_ascii_whitespace())
            {
                if let Some(gt) = bytes[after_name..].iter().position(|&b| b == b'>') {
                    return Some(after_name + gt + 1);
                }
            }
        }
        i += 1;
    }
    None
}

fn is_dangerous_container_tag(name: &str) -> bool {
    name.eq_ignore_ascii_case("head")
        || name.eq_ignore_ascii_case("style")
        || name.eq_ignore_ascii_case("script")
        || name.eq_ignore_ascii_case("iframe")
        || name.eq_ignore_ascii_case("object")
        || name.eq_ignore_ascii_case("applet")
        || name.eq_ignore_ascii_case("form")
}

fn is_dangerous_void_tag(name: &str) -> bool {
    name.eq_ignore_ascii_case("embed")
        || name.eq_ignore_ascii_case("base")
        || name.eq_ignore_ascii_case("link")
        || name.eq_ignore_ascii_case("meta")
}

fn is_unsafe_uri_value(val: &str) -> bool {
    let trimmed = val.trim_start_matches(|c: char| c.is_ascii_whitespace() || c.is_ascii_control());
    starts_with_ignore_ascii_case(trimmed, "javascript:")
        || starts_with_ignore_ascii_case(trimmed, "vbscript:")
        || starts_with_ignore_ascii_case(trimmed, "file:")
}

/// Extract inner HTML between `<body ...>` and the last `</body>` (case-insensitive).
fn extract_body(raw: &str) -> Option<&str> {
    let bytes = raw.as_bytes();
    let mut body_content_start = None;
    let mut i = 0;
    while i + 5 < bytes.len() {
        if bytes[i] == b'<'
            && bytes[i + 1..i + 5].eq_ignore_ascii_case(b"body")
            && (bytes[i + 5] == b'>' || bytes[i + 5].is_ascii_whitespace())
        {
            if let Some(end_gt) = find_tag_end(raw, i) {
                body_content_start = Some(end_gt + 1);
                break;
            }
        }
        i += 1;
    }
    let start = body_content_start?;
    // Find last `</body>`
    let mut j = bytes.len();
    while j >= start + 7 {
        j -= 1;
        if bytes[j] == b'<'
            && j + 7 <= bytes.len()
            && bytes[j + 1..j + 7].eq_ignore_ascii_case(b"/body>")
        {
            return Some(&raw[start..j]);
        }
    }
    None
}

/// Sanitize a single safe opening tag `<tagname attrs...>` by removing `on*=` attributes
/// and neutralizing `javascript:`/`vbscript:`/`file:` in `href`/`src`.
fn write_sanitized_tag(tag_slice: &str, out: &mut String) {
    let bytes = tag_slice.as_bytes();
    if bytes.len() < 3 || bytes[0] != b'<' || bytes[bytes.len() - 1] != b'>' {
        out.push_str(tag_slice);
        return;
    }
    // Closing tag `</...>` has no attributes to sanitize.
    if bytes[1] == b'/' {
        out.push_str(tag_slice);
        return;
    }
    let inner_end = if bytes[bytes.len() - 2] == b'/' {
        bytes.len() - 2
    } else {
        bytes.len() - 1
    };
    let self_closing = inner_end == bytes.len() - 2;

    // Parse tag name
    let mut i = 1;
    while i < inner_end && !bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    out.push('<');
    out.push_str(&tag_slice[1..i]);

    while i < inner_end {
        // Skip whitespace before attribute name
        let ws_start = i;
        while i < inner_end && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= inner_end {
            if self_closing && i > ws_start {
                out.push(' ');
            }
            break;
        }
        let attr_name_start = i;
        while i < inner_end && !bytes[i].is_ascii_whitespace() && bytes[i] != b'=' {
            i += 1;
        }
        let attr_name = &tag_slice[attr_name_start..i];

        // Check for '='
        let after_name = i;
        while i < inner_end && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let (has_value, val_quote, val_slice, attr_end) = if i < inner_end && bytes[i] == b'=' {
            i += 1;
            while i < inner_end && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < inner_end && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let q = bytes[i];
                let v_start = i + 1;
                i += 1;
                while i < inner_end && bytes[i] != q {
                    i += 1;
                }
                let v_end = i;
                if i < inner_end && bytes[i] == q {
                    i += 1;
                }
                (true, Some(q as char), &tag_slice[v_start..v_end], i)
            } else {
                let v_start = i;
                while i < inner_end && !bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                (true, None, &tag_slice[v_start..i], i)
            }
        } else {
            i = after_name;
            (false, None, "", i)
        };

        // Drop inline event handlers: on[a-z]+
        let is_inline_event = attr_name.len() >= 3
            && attr_name.as_bytes()[..2].eq_ignore_ascii_case(b"on")
            && attr_name.as_bytes()[2..]
                .iter()
                .all(u8::is_ascii_alphabetic);
        if is_inline_event && has_value {
            continue;
        }

        // Sanitize href / src
        if has_value
            && (attr_name.eq_ignore_ascii_case("href") || attr_name.eq_ignore_ascii_case("src"))
            && is_unsafe_uri_value(val_slice)
        {
            out.push(' ');
            out.push_str(attr_name);
            out.push('=');
            let q = val_quote.unwrap_or('"');
            out.push(q);
            out.push('#');
            out.push(q);
            continue;
        }

        // Preserve attribute verbatim with normalized single leading space
        out.push(' ');
        out.push_str(&tag_slice[attr_name_start..attr_end]);
    }

    if self_closing {
        out.push_str("/>");
    } else {
        out.push('>');
    }
}

fn sanitize_html_fragment_into(raw: &str, out: &mut String) {
    let bytes = raw.as_bytes();
    let mut i = 0;
    let mut text_start = 0;

    while i < bytes.len() {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        // Flush pending text
        if i > text_start {
            out.push_str(&raw[text_start..i]);
        }

        // Handle HTML comments `<!-- ... -->`
        if raw[i..].starts_with("<!--") {
            if let Some(end_rel) = raw[i + 4..].find("-->") {
                i = i + 4 + end_rel + 3;
                text_start = i;
                continue;
            } else {
                // Unterminated comment: drop rest safely
                return;
            }
        }

        // Handle DOCTYPE or processing instructions `<!...>` / `<?...>`
        if i + 1 < bytes.len() && (bytes[i + 1] == b'!' || bytes[i + 1] == b'?') {
            if let Some(gt) = find_tag_end(raw, i) {
                i = gt + 1;
                text_start = i;
                continue;
            }
        }

        let Some(tag_end) = find_tag_end(raw, i) else {
            // Bare `<` with no closing `>`: keep as literal text
            out.push('<');
            i += 1;
            text_start = i;
            continue;
        };

        let tag_slice = &raw[i..=tag_end];
        let is_closing = bytes[i + 1] == b'/';
        let name_start = i + 1 + usize::from(is_closing);
        let mut name_end = name_start;
        while name_end < tag_end
            && (bytes[name_end].is_ascii_alphanumeric()
                || bytes[name_end] == b'-'
                || bytes[name_end] == b':')
        {
            name_end += 1;
        }
        let tag_name = &raw[name_start..name_end];
        if tag_name.is_empty() {
            // Not a valid HTML tag (e.g. `< 5`)
            out.push_str(tag_slice);
            i = tag_end + 1;
            text_start = i;
            continue;
        }

        let self_closing = tag_end >= 2 && bytes[tag_end - 1] == b'/';

        if is_dangerous_void_tag(tag_name) {
            if !is_closing && !self_closing && tag_name.eq_ignore_ascii_case("embed") {
                if let Some(close_end) = find_closing_tag_end(raw, tag_end + 1, tag_name) {
                    i = close_end;
                    text_start = i;
                    continue;
                }
            }
            i = tag_end + 1;
            text_start = i;
            continue;
        }

        if is_dangerous_container_tag(tag_name) {
            if is_closing || self_closing {
                i = tag_end + 1;
                text_start = i;
                continue;
            }
            if let Some(close_end) = find_closing_tag_end(raw, tag_end + 1, tag_name) {
                i = close_end;
            } else {
                // Unclosed dangerous container tag: drop only the opening tag or until EOF for script/style
                if tag_name.eq_ignore_ascii_case("script") || tag_name.eq_ignore_ascii_case("style")
                {
                    return;
                }
                i = tag_end + 1;
            }
            text_start = i;
            continue;
        }

        // Safe tag: strip inline event attributes and unsafe URIs
        write_sanitized_tag(tag_slice, out);
        i = tag_end + 1;
        text_start = i;
    }

    if text_start < raw.len() {
        out.push_str(&raw[text_start..]);
    }
}

pub(crate) fn sanitize_for_editor(raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }
    if !looks_like_html(raw) {
        let mut out = String::with_capacity(raw.len() + 32);
        plain_text_to_body_html_into(raw, &mut out);
        return out;
    }
    let inner = extract_body(raw).unwrap_or(raw);
    let mut out = String::with_capacity(inner.len());
    sanitize_html_fragment_into(inner, &mut out);
    let trimmed = out.trim();
    if trimmed.len() == out.len() {
        out
    } else {
        trimmed.to_string()
    }
}

pub(crate) fn wrap_erica_document_html(body_inner_html: &str) -> String {
    let source = extract_body(body_inner_html).unwrap_or(body_inner_html);
    let mut out =
        String::with_capacity(ERICA_DOC_PREFIX.len() + source.len() + ERICA_DOC_SUFFIX.len());
    out.push_str(ERICA_DOC_PREFIX);
    sanitize_html_fragment_into(source, &mut out);
    out.push_str(ERICA_DOC_SUFFIX);
    out
}

fn is_skipped_plain_block(name: &str) -> bool {
    name.eq_ignore_ascii_case("head")
        || name.eq_ignore_ascii_case("style")
        || name.eq_ignore_ascii_case("script")
}

fn is_block_close_newline_tag(name: &str) -> bool {
    name.eq_ignore_ascii_case("p")
        || name.eq_ignore_ascii_case("div")
        || name.eq_ignore_ascii_case("li")
        || name.eq_ignore_ascii_case("tr")
        || (name.len() == 2
            && name.as_bytes()[0].eq_ignore_ascii_case(&b'h')
            && matches!(name.as_bytes()[1], b'1'..=b'6'))
}

fn is_word_boundary_tag(name: &str) -> bool {
    is_block_close_newline_tag(name)
        || name.eq_ignore_ascii_case("br")
        || name.eq_ignore_ascii_case("td")
        || name.eq_ignore_ascii_case("th")
        || name.eq_ignore_ascii_case("table")
}

/// Convert Erica HTML back to plain text in a single linear pass, matching `HtmlCodec.htmlToPlainText`.
pub(crate) fn html_to_plain_text(raw: &str) -> String {
    if !looks_like_html(raw) {
        return raw.to_string();
    }
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len() / 2);
    let mut i = 0;
    let mut after_tag = false;
    // Track `<p ...>` followed only by whitespace and `<br>` then `</p>` -> single `\n`
    let mut in_empty_p_stage: u8 = 0; // 0=none, 1=saw <p>, 2=saw <p><br>

    while i < bytes.len() {
        if bytes[i] == b'<' {
            if raw[i..].starts_with("<!--") {
                if let Some(end_rel) = raw[i + 4..].find("-->") {
                    i = i + 4 + end_rel + 3;
                    after_tag = true;
                    continue;
                }
                break;
            }
            let Some(tag_end) = find_tag_end(raw, i) else {
                out.push('<');
                i += 1;
                after_tag = false;
                in_empty_p_stage = 0;
                continue;
            };
            let is_closing = i + 1 < tag_end && bytes[i + 1] == b'/';
            let name_start = i + 1 + usize::from(is_closing);
            let mut name_end = name_start;
            while name_end < tag_end
                && (bytes[name_end].is_ascii_alphanumeric() || bytes[name_end] == b'-')
            {
                name_end += 1;
            }
            let tag_name = &raw[name_start..name_end];
            let self_closing = tag_end >= 2 && bytes[tag_end - 1] == b'/';

            if !is_closing && !self_closing && is_skipped_plain_block(tag_name) {
                if let Some(close_end) = find_closing_tag_end(raw, tag_end + 1, tag_name) {
                    i = close_end;
                    after_tag = true;
                    in_empty_p_stage = 0;
                    continue;
                }
            }

            if !is_closing && tag_name.eq_ignore_ascii_case("p") {
                in_empty_p_stage = 1;
            } else if !is_closing && tag_name.eq_ignore_ascii_case("br") {
                if in_empty_p_stage == 1 {
                    in_empty_p_stage = 2;
                } else {
                    out.push('\n');
                    in_empty_p_stage = 0;
                }
            } else if is_closing && tag_name.eq_ignore_ascii_case("p") {
                if in_empty_p_stage == 2 {
                    // Empty `<p><br /></p>` emits exactly ONE newline
                    out.push('\n');
                } else {
                    out.push('\n');
                }
                in_empty_p_stage = 0;
            } else {
                if in_empty_p_stage == 2 {
                    out.push('\n');
                }
                in_empty_p_stage = 0;
                if is_closing && is_block_close_newline_tag(tag_name) {
                    out.push('\n');
                }
            }

            i = tag_end + 1;
            after_tag = true;
            continue;
        }

        // Collapse inter-tag newlines (`>\s*\n\s*<`) just like HtmlCodec.INTER_TAG_NEWLINES_REGEX
        if after_tag {
            let ws_start = i;
            let mut saw_newline = false;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                if bytes[i] == b'\n' || bytes[i] == b'\r' {
                    saw_newline = true;
                }
                i += 1;
            }
            if saw_newline && i < bytes.len() && bytes[i] == b'<' {
                continue;
            }
            if in_empty_p_stage > 0 && i < bytes.len() && bytes[i] == b'<' {
                continue;
            }
            // Otherwise restore and emit the text normally
            i = ws_start;
            after_tag = false;
        }

        if in_empty_p_stage == 2 {
            out.push('\n');
        }
        in_empty_p_stage = 0;

        if bytes[i] == b'\r' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                i += 2;
            } else {
                i += 1;
            }
            out.push('\n');
            continue;
        }

        if bytes[i] == b'&' {
            if let Some((ch, consumed)) = decode_entity_at(&raw[i..]) {
                out.push(ch);
                i += consumed;
                continue;
            }
        }

        // Copy UTF-8 char
        let ch = raw[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    if in_empty_p_stage == 2 {
        out.push('\n');
    }

    let trimmed = out
        .strip_prefix('\n')
        .unwrap_or(&out)
        .strip_suffix('\n')
        .unwrap_or(out.strip_prefix('\n').unwrap_or(&out));
    if trimmed.len() == out.len() {
        out
    } else {
        trimmed.to_string()
    }
}

#[inline]
fn char_is_erica_whitespace(ch: char) -> bool {
    let cp = ch as u32;
    cp <= 0xFFFF && python_whitespace(cp as u16)
}

/// Analyze HTML in a single O(n) pass with ZERO heap allocations:
/// returns `(word_count, has_content)`.
/// `has_content` is true if the document contains any non-whitespace visible character OR a `<table>`.
pub(crate) fn analyze_html(raw: &str) -> (usize, bool) {
    if raw.is_empty() {
        return (0, false);
    }
    let bytes = raw.as_bytes();
    let mut i = 0;
    let mut words: usize = 0;
    let mut in_word = false;
    let mut has_content = false;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'<' {
            if raw[i..].starts_with("<!--") {
                if let Some(end_rel) = raw[i + 4..].find("-->") {
                    i = i + 4 + end_rel + 3;
                    continue;
                }
                break;
            }
            if let Some(tag_end) = find_tag_end(raw, i) {
                let is_closing = i + 1 < tag_end && bytes[i + 1] == b'/';
                let name_start = i + 1 + usize::from(is_closing);
                let mut name_end = name_start;
                while name_end < tag_end
                    && (bytes[name_end].is_ascii_alphanumeric() || bytes[name_end] == b'-')
                {
                    name_end += 1;
                }
                let tag_name = &raw[name_start..name_end];
                if !tag_name.is_empty() {
                    let self_closing = tag_end >= 2 && bytes[tag_end - 1] == b'/';
                    if !is_closing && !self_closing && is_skipped_plain_block(tag_name) {
                        if let Some(close_end) = find_closing_tag_end(raw, tag_end + 1, tag_name) {
                            in_word = false;
                            i = close_end;
                            continue;
                        }
                    }
                    if !is_closing && tag_name.eq_ignore_ascii_case("table") {
                        has_content = true;
                    }
                    if is_word_boundary_tag(tag_name) {
                        in_word = false;
                    }
                    i = tag_end + 1;
                    continue;
                }
            }
        }

        let ch = if b == b'&' {
            if let Some((decoded, consumed)) = decode_entity_at(&raw[i..]) {
                i += consumed;
                decoded
            } else {
                i += 1;
                '&'
            }
        } else if b < 0x80 {
            i += 1;
            b as char
        } else {
            let c = raw[i..].chars().next().unwrap();
            i += c.len_utf8();
            c
        };

        // Ignore zero-width space injected as cursor anchor by WebView font-size helper.
        if ch == '\u{200B}' {
            continue;
        }

        let nonspace = !char_is_erica_whitespace(ch);
        if nonspace {
            has_content = true;
            if !in_word {
                words += 1;
            }
        }
        in_word = nonspace;
    }

    (words, has_content)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_round_trip_preserves_lines_and_special_chars() {
        let original = "Hello <Erica> & \"World\"\nSecond line\n\nFourth line";
        let html = plain_text_to_erica_html(original);
        assert!(looks_like_html(&html));
        let back = html_to_plain_text(&html);
        assert_eq!(original, back);
    }

    #[test]
    fn safe_external_url_matches_desktop_rules() {
        assert!(is_safe_external_url("https://example.com/path?a=1"));
        assert!(is_safe_external_url("http://example.org"));
        assert!(is_safe_external_url("https://[::1]:8443/test"));
        assert!(!is_safe_external_url("javascript:alert(1)"));
        assert!(!is_safe_external_url("file:///etc/passwd"));
        assert!(!is_safe_external_url("content://com.example/doc"));
        assert!(!is_safe_external_url(""));
        assert!(!is_safe_external_url("https://"));
        assert!(!is_safe_external_url("https://example.com/bad space"));
    }

    #[test]
    fn sanitize_for_editor_removes_scripts_events_and_unsafe_uris() {
        let qt_html = "\
<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 4.0//EN\">
<html><head><style>p{margin:0;}</style></head>
<body>
<p onclick=\"evil()\"><b>Bold</b> and <a href=\"javascript:alert(1)\">bad</a></p>
<script>alert('xss')</script>
<table border=\"1\"><tr><td style=\"background-color:#245a81\">Header</td></tr></table>
</body></html>";
        let sanitized = sanitize_for_editor(qt_html);
        assert!(!sanitized.to_ascii_lowercase().contains("<script"));
        assert!(!sanitized.to_ascii_lowercase().contains("onclick"));
        assert!(!sanitized.to_ascii_lowercase().contains("javascript:"));
        assert!(sanitized.contains("<b>Bold</b>"));
        assert!(sanitized.contains("<table"));
        assert!(sanitized.contains("#245a81"));
        assert!(sanitized.contains("href=\"#\""));
    }

    #[test]
    fn wrap_erica_document_html_produces_desktop_envelope() {
        let wrapped =
            wrap_erica_document_html("<p><b>Hello</b></p><table><tr><td>A</td></tr></table>");
        assert!(wrapped.starts_with("<!DOCTYPE HTML"));
        assert!(wrapped.contains("<body>"));
        assert!(wrapped.contains("<b>Hello</b>"));
        assert!(wrapped.contains("<table><tr><td>A</td></tr></table>"));
        assert!(wrapped.ends_with("</body></html>"));
    }

    #[test]
    fn escape_and_unescape_entities_roundtrip() {
        let raw = "5 < 6 & \"7\" > '4'\u{00A0}";
        let escaped = escape_html(raw);
        assert_eq!(
            escaped,
            "5 &lt; 6 &amp; &quot;7&quot; &gt; &#39;4&#39;\u{00A0}"
        );
        assert_eq!(unescape_html_entities(&escaped), raw);
        assert_eq!(unescape_html_entities("A&nbsp;B&apos;C&#39;D"), "A B'C'D");
    }

    #[test]
    fn analyze_html_counts_words_and_tables_zero_alloc() {
        assert_eq!(analyze_html(""), (0, false));
        assert_eq!(analyze_html("<p><br></p>"), (0, false));
        assert_eq!(analyze_html("<p>Hello&nbsp;<b>World</b>!</p>"), (2, true));
        assert_eq!(
            analyze_html("<table><tr><td>A</td><td>B</td></tr></table>"),
            (2, true)
        );
        assert_eq!(
            analyze_html("<table><tr><td><br></td></tr></table>"),
            (0, true)
        );
        assert_eq!(
            analyze_html(
                "<head><style>body{color:red}</style></head><body><p>မြန်မာ 日本語 🔒</p></body>"
            ),
            (3, true)
        );
    }
}
