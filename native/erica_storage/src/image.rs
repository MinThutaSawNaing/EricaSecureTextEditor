//! Encrypted image (`.eimg`) wire framing and low-memory POSIX file-descriptor streaming
//! for Android SAF (`ParcelFileDescriptor`) so large images & documents never allocate on the JVM heap.
//!
//! Wire format matches Windows Erica `.eimg`:
//! `plaintext = b"ERICAIMG1" || ext_len:u8 || ext_utf8 || raw_image_bytes`
//! wrapped in either Password Mode (AES-256-CBC + HMAC-SHA256) or Organization Mode (AES-256-GCM).

#![cfg_attr(not(any(unix, test)), allow(dead_code))]

#[cfg(any(unix, test))]
use zeroize::Zeroizing;

use crate::crypto::{decrypt_password_in_place, ENVELOPE, INVALID};
#[cfg(any(unix, test))]
use crate::crypto::{encrypt_password_in_place_prefixed, PASSWORD_PREFIX_LEN};
use crate::organization::decrypt_in_place as org_decrypt_in_place;
#[cfg(any(unix, test))]
use crate::organization::{
    encrypt_in_place_prefixed as org_encrypt_in_place_prefixed, ORG_HEADER_LEN,
};

pub(crate) const IMAGE_MAGIC: &[u8; 9] = b"ERICAIMG1";
pub(crate) const MODE_PASSWORD: u32 = 0;
pub(crate) const MODE_ORGANIZATION: u32 = 1;

fn normalize_extension(extension: &str) -> Result<String, u32> {
    let normalized = if !extension.is_empty() && !extension.starts_with('.') {
        format!(".{extension}")
    } else {
        extension.to_string()
    };
    if normalized.len() > 255 {
        return Err(INVALID);
    }
    Ok(normalized)
}

pub(crate) fn pack_image_payload(image_bytes: &[u8], extension: &str) -> Result<Vec<u8>, u32> {
    let ext = normalize_extension(extension)?;
    let ext_bytes = ext.as_bytes();
    let total = IMAGE_MAGIC
        .len()
        .checked_add(1)
        .and_then(|n| n.checked_add(ext_bytes.len()))
        .and_then(|n| n.checked_add(image_bytes.len()))
        .ok_or(INVALID)?;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(IMAGE_MAGIC);
    out.push(ext_bytes.len() as u8);
    out.extend_from_slice(ext_bytes);
    out.extend_from_slice(image_bytes);
    Ok(out)
}

/// Parse `ERICAIMG1` header from `payload`, returning `(extension, data_start_offset)`.
pub(crate) fn parse_image_header(payload: &[u8]) -> Result<(String, usize), u32> {
    if payload.len() <= IMAGE_MAGIC.len() || !payload.starts_with(IMAGE_MAGIC) {
        return Err(ENVELOPE);
    }
    let ext_len = usize::from(payload[IMAGE_MAGIC.len()]);
    let data_start = IMAGE_MAGIC.len() + 1 + ext_len;
    if data_start > payload.len() {
        return Err(ENVELOPE);
    }
    let ext = std::str::from_utf8(&payload[IMAGE_MAGIC.len() + 1..data_start])
        .map_err(|_| ENVELOPE)?
        .to_string();
    Ok((ext, data_start))
}

#[cfg(test)]
pub(crate) fn unpack_image_payload(payload: &[u8]) -> Result<(String, Vec<u8>), u32> {
    let (ext, data_start) = parse_image_header(payload)?;
    Ok((ext, payload[data_start..].to_vec()))
}

/// Single-buffer pack + encrypt for raw image bytes in either Password or Organization mode.
#[cfg(test)]
pub(crate) fn pack_and_encrypt_image_bytes(
    mode: u32,
    secret: &[u8],
    extension: &str,
    image_bytes: &[u8],
) -> Result<Vec<u8>, u32> {
    let ext = normalize_extension(extension)?;
    let ext_bytes = ext.as_bytes();
    let prefix_len = match mode {
        MODE_PASSWORD => PASSWORD_PREFIX_LEN,
        MODE_ORGANIZATION => ORG_HEADER_LEN,
        _ => return Err(INVALID),
    };
    let total_plain_plus_prefix = prefix_len
        .checked_add(IMAGE_MAGIC.len() + 1 + ext_bytes.len())
        .and_then(|n| n.checked_add(image_bytes.len()))
        .and_then(|n| n.checked_add(48)) // headroom for padding + MAC/GCM tag
        .ok_or(INVALID)?;
    let mut buf = Zeroizing::new(Vec::with_capacity(total_plain_plus_prefix));
    buf.resize(prefix_len, 0u8);
    buf.extend_from_slice(IMAGE_MAGIC);
    buf.push(ext_bytes.len() as u8);
    buf.extend_from_slice(ext_bytes);
    buf.extend_from_slice(image_bytes);

    match mode {
        MODE_PASSWORD => encrypt_password_in_place_prefixed(secret, buf),
        MODE_ORGANIZATION => org_encrypt_in_place_prefixed(secret, buf),
        _ => Err(INVALID),
    }
}

/// In-place decrypt an owned ciphertext buffer and parse its `ERICAIMG1` header,
/// returning `(extension, image_byte_range)` inside `buf` with ZERO extra full-size allocations.
pub(crate) fn decrypt_image_buffer_in_place(
    mode: u32,
    secret: &[u8],
    buf: &mut [u8],
) -> Result<(String, std::ops::Range<usize>), u32> {
    let plain_range = match mode {
        MODE_PASSWORD => decrypt_password_in_place(secret, buf)?,
        MODE_ORGANIZATION => org_decrypt_in_place(secret, buf)?,
        _ => return Err(INVALID),
    };
    let (ext, rel_start) = parse_image_header(&buf[plain_range.clone()])?;
    let abs_start = plain_range.start + rel_start;
    Ok((ext, abs_start..plain_range.end))
}

#[cfg(unix)]
pub(crate) mod fd_io {
    use super::*;
    use crate::organization::{is_org_magic, DESTINATION, IO};
    use std::fs::{File, OpenOptions};
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::FromRawFd;
    use std::path::Path;

    extern "C" {
        fn dup(oldfd: i32) -> i32;
    }

    /// Duplicate an Android/POSIX file descriptor into a Rust-owned `File` so closing `File`
    /// never double-closes Kotlin's `ParcelFileDescriptor`.
    pub(crate) fn dup_file(fd: i32) -> Result<File, u32> {
        if fd < 0 {
            return Err(INVALID);
        }
        // SAFETY: POSIX `dup` checks fd validity and returns -1 on error.
        let new_fd = unsafe { dup(fd) };
        if new_fd < 0 {
            return Err(IO);
        }
        // SAFETY: `new_fd` is a freshly duplicated owned file descriptor.
        Ok(unsafe { File::from_raw_fd(new_fd) })
    }

    /// Read up to 8 bytes from the start of `fd` to classify Password vs Organization mode
    /// without loading the entire file into RAM.
    pub(crate) fn inspect_fd_header(fd: i32) -> Result<(bool, bool), u32> {
        let mut file = dup_file(fd)?;
        let _ = file.seek(SeekFrom::Start(0));
        let mut header = [0u8; 8];
        let mut count = 0;
        while count < 8 {
            match file.read(&mut header[count..]) {
                Ok(0) => break,
                Ok(n) => count += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return Err(IO),
            }
        }
        let is_empty = count == 0;
        let is_org = count == 8 && is_org_magic(&header);
        Ok((is_empty, is_org))
    }

    /// Read all bytes from `fd` (starting at offset 0 if seekable) into a `Zeroizing<Vec<u8>>`.
    pub(crate) fn read_fd_all(fd: i32) -> Result<Zeroizing<Vec<u8>>, u32> {
        let mut file = dup_file(fd)?;
        let _ = file.seek(SeekFrom::Start(0));
        let hint = file.metadata().ok().map_or(0, |m| m.len() as usize);
        let mut buf = Zeroizing::new(Vec::with_capacity(hint.min(64 * 1024 * 1024)));
        file.read_to_end(&mut buf).map_err(|_| IO)?;
        Ok(buf)
    }

    /// Write all bytes to `fd` (truncating/seeking to 0 when supported) and flush.
    pub(crate) fn write_fd_all(fd: i32, data: &[u8]) -> Result<(), u32> {
        let mut file = dup_file(fd)?;
        let _ = file.seek(SeekFrom::Start(0));
        let _ = file.set_len(0);
        file.write_all(data).map_err(|_| IO)?;
        file.flush().map_err(|_| IO)?;
        Ok(())
    }

    /// Verify destination FD does not violate cross-mode overwrite protection.
    /// In Password mode, reads ONLY 8 bytes (instead of the entire file!).
    pub(crate) fn verify_destination_fd(
        fd: i32,
        target_mode: u32,
        tokens: Option<&[u8]>,
    ) -> Result<(), u32> {
        let (is_empty, existing_is_org) = inspect_fd_header(fd)?;
        if is_empty {
            return Ok(());
        }
        match target_mode {
            MODE_PASSWORD => {
                if existing_is_org {
                    return Err(DESTINATION);
                }
                Ok(())
            }
            MODE_ORGANIZATION => {
                if !existing_is_org {
                    return Err(DESTINATION);
                }
                let tok = tokens.ok_or(INVALID)?;
                let mut existing = read_fd_all(fd)?;
                org_decrypt_in_place(tok, &mut existing).map_err(|_| DESTINATION)?;
                Ok(())
            }
            _ => Err(INVALID),
        }
    }

    /// Single-buffer FD-to-FD image encryption: reads source image directly after the
    /// crypto+`ERICAIMG1` prefix, encrypts IN-PLACE, and writes directly to `dest_fd`.
    /// ZERO image bytes touch the JVM heap!
    pub(crate) fn encrypt_image_fd(
        mode: u32,
        secret: &[u8],
        extension: &str,
        src_fd: i32,
        dest_fd: i32,
    ) -> Result<(), u32> {
        let ext = normalize_extension(extension)?;
        let ext_bytes = ext.as_bytes();
        let prefix_len = match mode {
            MODE_PASSWORD => PASSWORD_PREFIX_LEN,
            MODE_ORGANIZATION => ORG_HEADER_LEN,
            _ => return Err(INVALID),
        };

        let mut src = dup_file(src_fd)?;
        let _ = src.seek(SeekFrom::Start(0));
        let file_hint = src.metadata().ok().map_or(0, |m| m.len() as usize);
        let header_total = prefix_len + IMAGE_MAGIC.len() + 1 + ext_bytes.len();
        let mut buf = Zeroizing::new(Vec::with_capacity(
            header_total.saturating_add(file_hint).saturating_add(48),
        ));
        buf.resize(prefix_len, 0u8);
        buf.extend_from_slice(IMAGE_MAGIC);
        buf.push(ext_bytes.len() as u8);
        buf.extend_from_slice(ext_bytes);
        src.read_to_end(&mut buf).map_err(|_| IO)?;

        let encrypted = match mode {
            MODE_PASSWORD => encrypt_password_in_place_prefixed(secret, buf)?,
            MODE_ORGANIZATION => org_encrypt_in_place_prefixed(secret, buf)?,
            _ => return Err(INVALID),
        };
        write_fd_all(dest_fd, &encrypted)
    }

    /// Single-buffer FD-to-temp-file `.eimg` decryption: reads ciphertext from `src_fd`,
    /// decrypts IN-PLACE, parses `ERICAIMG1`, writes raw image bytes directly to `dest_path`
    /// with `0600` permissions, and returns ONLY the extension string!
    pub(crate) fn decrypt_image_fd_to_file(
        mode: u32,
        secret: &[u8],
        src_fd: i32,
        dest_path: &Path,
    ) -> Result<String, u32> {
        let mut cipher = read_fd_all(src_fd)?;
        let (ext, img_range) = decrypt_image_buffer_in_place(mode, secret, &mut cipher)?;
        let mut out = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(dest_path)
            .map_err(|_| IO)?;
        out.write_all(&cipher[img_range]).map_err(|_| IO)?;
        out.flush().map_err(|_| IO)?;
        Ok(ext)
    }

    /// Stream a temporary file directly to a SAF `dest_fd` in 64 KB stack chunks
    /// (zero large heap allocations) and remove the temporary file.
    pub(crate) fn copy_file_to_fd_and_remove(src_path: &Path, dest_fd: i32) -> Result<(), u32> {
        let mut src = File::open(src_path).map_err(|_| IO)?;
        let mut dst = dup_file(dest_fd)?;
        let _ = dst.seek(SeekFrom::Start(0));
        let _ = dst.set_len(0);
        let mut chunk = [0u8; 64 * 1024];
        loop {
            let n = src.read(&mut chunk).map_err(|_| IO)?;
            if n == 0 {
                break;
            }
            dst.write_all(&chunk[..n]).map_err(|_| IO)?;
        }
        dst.flush().map_err(|_| IO)?;
        let _ = std::fs::remove_file(src_path);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pack_and_unpack_matches_windows_format() {
        let sample = [0x89u8, 0x50, 0x4E, 0x47, 0x01, 0x02, 0x03];
        let packed = pack_image_payload(&sample, "png").unwrap();
        assert_eq!(&packed[..9], b"ERICAIMG1");
        assert_eq!(packed[9], 4);
        let (ext, bytes) = unpack_image_payload(&packed).unwrap();
        assert_eq!(ext, ".png");
        assert_eq!(bytes, sample);
    }

    #[test]
    fn unpack_rejects_bad_magic() {
        assert_eq!(
            unpack_image_payload(b"NOT_ERICA_IMG").unwrap_err(),
            ENVELOPE
        );
    }

    #[test]
    fn fused_password_and_org_image_roundtrip_in_place() {
        let sample: Vec<u8> = (0..5000).map(|i| (i % 251) as u8).collect();
        let enc_pw =
            pack_and_encrypt_image_bytes(MODE_PASSWORD, b"Str0ng!Pass", ".jpg", &sample).unwrap();
        let mut buf_pw = enc_pw.clone();
        let (ext_pw, range_pw) =
            decrypt_image_buffer_in_place(MODE_PASSWORD, b"Str0ng!Pass", &mut buf_pw).unwrap();
        assert_eq!(ext_pw, ".jpg");
        assert_eq!(&buf_pw[range_pw], sample.as_slice());

        let pair = b"01234567890123459876543210987654";
        let enc_org =
            pack_and_encrypt_image_bytes(MODE_ORGANIZATION, pair, ".webp", &sample).unwrap();
        let mut buf_org = enc_org.clone();
        let (ext_org, range_org) =
            decrypt_image_buffer_in_place(MODE_ORGANIZATION, pair, &mut buf_org).unwrap();
        assert_eq!(ext_org, ".webp");
        assert_eq!(&buf_org[range_org], sample.as_slice());
    }
}
