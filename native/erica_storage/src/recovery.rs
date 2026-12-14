//! Native Rust encrypted recovery snapshot serializer, parser, and atomic disk store.
//!
//! Preserves 100% wire compatibility with existing `recovery.enc` JSON format:
//! `{"version":2,"tabs":[{"title":...,"html":...,"uri":...|null,"protection_mode":...|null}]}`
//! encrypted with Erica's password-mode AES-256-CBC + HMAC-SHA256 envelope.
//!
//! Uses a compact binary framing format across JNI so Kotlin never allocates `JSONObject`/`JSONArray`
//! or holds encrypted recovery bytes on the JVM heap.

#![cfg_attr(not(any(target_os = "android", test)), allow(dead_code))]

use std::fs;
use std::io::Write;
use std::path::Path;

use crate::crypto::{decrypt_password_bytes, encrypt_password_bytes, INVALID};
use crate::html::{looks_like_html, wrap_erica_document_html};
use crate::organization::IO;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RecoveryTab {
    pub(crate) title: String,
    pub(crate) html: String,
    pub(crate) uri: Option<String>,
    pub(crate) protection_mode: Option<String>,
}

// --- Compact binary JNI wire codec ---
// Format:
//   count: u32 LE
//   repeated `count` times:
//     title: u32 LE len + UTF-8 bytes
//     html:  u32 LE len + UTF-8 bytes
//     uri:   u8 (0=None, 1=Some -> u32 LE len + UTF-8 bytes)
//     mode:  u8 (0=None, 1=Some -> u32 LE len + UTF-8 bytes)

fn read_u32_le(data: &[u8], pos: &mut usize) -> Result<u32, u32> {
    let end = pos
        .checked_add(4)
        .filter(|&e| e <= data.len())
        .ok_or(INVALID)?;
    let val = u32::from_le_bytes(data[*pos..end].try_into().map_err(|_| INVALID)?);
    *pos = end;
    Ok(val)
}

fn read_str(data: &[u8], pos: &mut usize) -> Result<String, u32> {
    let len = read_u32_le(data, pos)? as usize;
    let end = pos
        .checked_add(len)
        .filter(|&e| e <= data.len())
        .ok_or(INVALID)?;
    let s = std::str::from_utf8(&data[*pos..end])
        .map_err(|_| INVALID)?
        .to_string();
    *pos = end;
    Ok(s)
}

fn read_opt_str(data: &[u8], pos: &mut usize) -> Result<Option<String>, u32> {
    if *pos >= data.len() {
        return Err(INVALID);
    }
    let tag = data[*pos];
    *pos += 1;
    match tag {
        0 => Ok(None),
        1 => Ok(Some(read_str(data, pos)?)),
        _ => Err(INVALID),
    }
}

fn write_str(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&(s.len() as u32).to_le_bytes());
    out.extend_from_slice(s.as_bytes());
}

fn write_opt_str(out: &mut Vec<u8>, opt: Option<&str>) {
    match opt {
        None => out.push(0),
        Some(s) => {
            out.push(1);
            write_str(out, s);
        }
    }
}

pub(crate) fn decode_tabs_binary(data: &[u8]) -> Result<Vec<RecoveryTab>, u32> {
    if data.is_empty() {
        return Ok(Vec::new());
    }
    let mut pos = 0;
    let count = read_u32_le(data, &mut pos)? as usize;
    if count > 4096 {
        return Err(INVALID);
    }
    let mut tabs = Vec::with_capacity(count);
    for _ in 0..count {
        let title = read_str(data, &mut pos)?;
        let html = read_str(data, &mut pos)?;
        let uri = read_opt_str(data, &mut pos)?;
        let protection_mode = read_opt_str(data, &mut pos)?;
        tabs.push(RecoveryTab {
            title,
            html,
            uri,
            protection_mode,
        });
    }
    if pos != data.len() {
        return Err(INVALID);
    }
    Ok(tabs)
}

pub(crate) fn encode_tabs_binary(tabs: &[RecoveryTab]) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + tabs.len() * 128);
    out.extend_from_slice(&(tabs.len() as u32).to_le_bytes());
    for tab in tabs {
        write_str(&mut out, &tab.title);
        write_str(&mut out, &tab.html);
        write_opt_str(&mut out, tab.uri.as_deref());
        write_opt_str(&mut out, tab.protection_mode.as_deref());
    }
    out
}

// --- Zero-dependency RFC 8259 JSON serializer & parser for `recovery.enc` ---

fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn push_json_opt_str(out: &mut String, opt: Option<&str>) {
    match opt {
        Some(s) => push_json_str(out, s),
        None => out.push_str("null"),
    }
}

pub(crate) fn serialize_recovery_json(tabs: &[RecoveryTab]) -> String {
    let mut out = String::with_capacity(64 + tabs.len() * 256);
    out.push_str("{\"version\":2,\"tabs\":[");
    for (idx, tab) in tabs.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let wrapped_html;
        let html_ref = if looks_like_html(&tab.html) {
            tab.html.as_str()
        } else {
            wrapped_html = wrap_erica_document_html(&tab.html);
            wrapped_html.as_str()
        };
        out.push_str("{\"title\":");
        push_json_str(&mut out, &tab.title);
        out.push_str(",\"html\":");
        push_json_str(&mut out, html_ref);
        out.push_str(",\"uri\":");
        push_json_opt_str(&mut out, tab.uri.as_deref());
        out.push_str(",\"protection_mode\":");
        push_json_opt_str(&mut out, tab.protection_mode.as_deref());
        out.push('}');
    }
    out.push_str("]}");
    out
}

struct JsonParser<'a> {
    src: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            src: s.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.src.len()
            && matches!(self.src[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.src.get(self.pos).copied()
    }

    fn expect(&mut self, b: u8) -> Option<()> {
        self.skip_ws();
        if self.src.get(self.pos) == Some(&b) {
            self.pos += 1;
            Some(())
        } else {
            None
        }
    }

    fn parse_hex4(&mut self) -> Option<u16> {
        if self.pos + 4 > self.src.len() {
            return None;
        }
        let s = std::str::from_utf8(&self.src[self.pos..self.pos + 4]).ok()?;
        let v = u16::from_str_radix(s, 16).ok()?;
        self.pos += 4;
        Some(v)
    }

    fn parse_string(&mut self) -> Option<String> {
        self.expect(b'"')?;
        let mut out = String::new();
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Some(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = *self.src.get(self.pos)?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0c'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code1 = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code1) {
                            if self.src.get(self.pos..self.pos + 2) == Some(b"\\u") {
                                self.pos += 2;
                                let code2 = self.parse_hex4()?;
                                if (0xDC00..=0xDFFF).contains(&code2) {
                                    let combined = 0x10000
                                        + ((u32::from(code1 - 0xD800)) << 10)
                                        + u32::from(code2 - 0xDC00);
                                    out.push(char::from_u32(combined)?);
                                    continue;
                                }
                            }
                            out.push(char::REPLACEMENT_CHARACTER);
                        } else {
                            out.push(
                                char::from_u32(u32::from(code1))
                                    .unwrap_or(char::REPLACEMENT_CHARACTER),
                            );
                        }
                    }
                    _ => return None,
                }
            } else if b < 0x80 {
                out.push(b as char);
                self.pos += 1;
            } else {
                let s = std::str::from_utf8(&self.src[self.pos..]).ok()?;
                let ch = s.chars().next()?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        None
    }

    fn parse_opt_string(&mut self) -> Option<Option<String>> {
        match self.peek()? {
            b'"' => self.parse_string().map(Some),
            b'n' => {
                if self.src.get(self.pos..self.pos + 4) == Some(b"null") {
                    self.pos += 4;
                    Some(None)
                } else {
                    None
                }
            }
            _ => {
                self.skip_value()?;
                Some(None)
            }
        }
    }

    fn skip_value(&mut self) -> Option<()> {
        match self.peek()? {
            b'"' => {
                self.parse_string()?;
                Some(())
            }
            b'{' => {
                self.pos += 1;
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Some(());
                }
                loop {
                    self.parse_string()?;
                    self.expect(b':')?;
                    self.skip_value()?;
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b'}' => {
                            self.pos += 1;
                            return Some(());
                        }
                        _ => return None,
                    }
                }
            }
            b'[' => {
                self.pos += 1;
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Some(());
                }
                loop {
                    self.skip_value()?;
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b']' => {
                            self.pos += 1;
                            return Some(());
                        }
                        _ => return None,
                    }
                }
            }
            b't' if self.src.get(self.pos..self.pos + 4) == Some(b"true") => {
                self.pos += 4;
                Some(())
            }
            b'f' if self.src.get(self.pos..self.pos + 5) == Some(b"false") => {
                self.pos += 5;
                Some(())
            }
            b'n' if self.src.get(self.pos..self.pos + 4) == Some(b"null") => {
                self.pos += 4;
                Some(())
            }
            b'-' | b'0'..=b'9' => {
                while self.pos < self.src.len()
                    && matches!(
                        self.src[self.pos],
                        b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9'
                    )
                {
                    self.pos += 1;
                }
                Some(())
            }
            _ => None,
        }
    }

    fn parse_tab_object(&mut self) -> Option<RecoveryTab> {
        self.expect(b'{')?;
        let mut title = String::from("Recovered");
        let mut html = String::new();
        let mut uri = None;
        let mut protection_mode = None;

        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Some(RecoveryTab {
                title,
                html,
                uri,
                protection_mode,
            });
        }
        loop {
            let key = self.parse_string()?;
            self.expect(b':')?;
            match key.as_str() {
                "title" => {
                    if let Some(v) = self.parse_opt_string()? {
                        title = v;
                    }
                }
                "html" => {
                    if let Some(v) = self.parse_opt_string()? {
                        html = v;
                    }
                }
                "uri" => {
                    uri = self.parse_opt_string()?;
                }
                "protection_mode" => {
                    protection_mode = self.parse_opt_string()?;
                }
                _ => self.skip_value()?,
            }
            match self.peek()? {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    return Some(RecoveryTab {
                        title,
                        html,
                        uri,
                        protection_mode,
                    });
                }
                _ => return None,
            }
        }
    }

    fn parse_tabs_array(&mut self) -> Option<Vec<RecoveryTab>> {
        self.expect(b'[')?;
        let mut tabs = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Some(tabs);
        }
        loop {
            tabs.push(self.parse_tab_object()?);
            match self.peek()? {
                b',' => self.pos += 1,
                b']' => {
                    self.pos += 1;
                    return Some(tabs);
                }
                _ => return None,
            }
        }
    }

    fn parse_root(&mut self) -> Option<Vec<RecoveryTab>> {
        self.expect(b'{')?;
        let mut tabs = Vec::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Some(tabs);
        }
        loop {
            let key = self.parse_string()?;
            self.expect(b':')?;
            if key == "tabs" {
                tabs = self.parse_tabs_array()?;
            } else {
                self.skip_value()?;
            }
            match self.peek()? {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    return Some(tabs);
                }
                _ => return None,
            }
        }
    }
}

pub(crate) fn parse_recovery_json(json: &str) -> Vec<RecoveryTab> {
    JsonParser::new(json).parse_root().unwrap_or_default()
}

fn write_atomic_private(path: &Path, data: &[u8]) -> Result<(), u32> {
    let mut tmp = path.as_os_str().to_os_string();
    tmp.push(".tmp");
    let tmp_path = std::path::PathBuf::from(tmp);

    let write_res = (|| -> std::io::Result<()> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, path)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
        return Err(IO);
    }
    Ok(())
}

pub(crate) fn save_recovery_file(path: &Path, key: &[u8], tabs: &[RecoveryTab]) -> Result<(), u32> {
    if tabs.is_empty() {
        let _ = fs::remove_file(path);
        let mut tmp = path.as_os_str().to_os_string();
        tmp.push(".tmp");
        let _ = fs::remove_file(Path::new(&tmp));
        return Ok(());
    }
    let json = serialize_recovery_json(tabs);
    let encrypted = encrypt_password_bytes(key, json.as_bytes())?;
    write_atomic_private(path, &encrypted)
}

pub(crate) fn load_recovery_file(path: &Path, key: &[u8]) -> Result<Vec<RecoveryTab>, u32> {
    let data = match fs::read(path) {
        Ok(b) if !b.is_empty() => b,
        _ => return Ok(Vec::new()),
    };
    let plain = decrypt_password_bytes(key, &data)?;
    let Ok(json) = std::str::from_utf8(&plain) else {
        return Ok(Vec::new());
    };
    Ok(parse_recovery_json(json))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_and_json_roundtrip_with_unicode_and_nulls() {
        let tabs = vec![
            RecoveryTab {
                title: "Secret \"Note\" 1".to_string(),
                html: "<p>Hello မြန်မာ 🔒\nLine 2</p>".to_string(),
                uri: Some("content://provider/doc/1".to_string()),
                protection_mode: Some("organization".to_string()),
            },
            RecoveryTab {
                title: "Untitled".to_string(),
                html: "Plain snippet".to_string(),
                uri: None,
                protection_mode: None,
            },
        ];

        let bin = encode_tabs_binary(&tabs);
        let decoded_bin = decode_tabs_binary(&bin).unwrap();
        assert_eq!(decoded_bin, tabs);

        let json = serialize_recovery_json(&tabs);
        let parsed = parse_recovery_json(&json);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].title, tabs[0].title);
        assert_eq!(parsed[0].html, tabs[0].html);
        assert_eq!(parsed[0].uri, tabs[0].uri);
        assert_eq!(parsed[0].protection_mode, tabs[0].protection_mode);
        assert!(parsed[1].html.starts_with("<!DOCTYPE HTML"));
        assert!(parsed[1].html.contains("Plain snippet"));
        assert_eq!(parsed[1].uri, None);
        assert_eq!(parsed[1].protection_mode, None);
    }

    #[test]
    fn encrypted_recovery_file_roundtrip_and_clear() {
        let path =
            std::env::temp_dir().join(format!("erica-recovery-test-{}.enc", std::process::id()));
        let key = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let tabs = vec![RecoveryTab {
            title: "Draft.erica".to_string(),
            html: "<p>Top secret</p>".to_string(),
            uri: None,
            protection_mode: Some("password".to_string()),
        }];

        save_recovery_file(&path, key, &tabs).unwrap();
        let loaded = load_recovery_file(&path, key).unwrap();
        assert_eq!(loaded, tabs);

        // Empty list clears the file
        save_recovery_file(&path, key, &[]).unwrap();
        assert!(!path.exists());
    }
}
