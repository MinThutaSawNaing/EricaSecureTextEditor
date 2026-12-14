//! Native Rust password-mode cryptography (PBKDF2-HMAC-SHA256, AES-256-CBC,
//! PKCS#7, HMAC-SHA256), SHA-256 digesting, and password strength scoring.
//!
//! Wire format matches legacy Erica `.erica` / `.enc` and `recovery.enc` files:
//! `salt (16) || iv (16) || aes256_cbc_pkcs7(key, iv, plain) || hmac_sha256(key, salt || iv || ciphertext)`
//!
//! All sensitive buffers are wrapped in `Zeroizing` and wiped on drop.
//! All exported FFI entry points catch Rust unwinding panics.

use aes::cipher::{generic_array::GenericArray, BlockDecrypt, BlockEncrypt, KeyInit};
use aes::Aes256;
use sha2::{Digest, Sha256};
use std::{panic::catch_unwind, ptr};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

pub(crate) const OK: u32 = 0;
pub(crate) const INVALID: u32 = 1;
pub(crate) const ENVELOPE: u32 = 2;
pub(crate) const INTEGRITY: u32 = 3;
pub(crate) const SYSTEM: u32 = 5;
const PANIC: u32 = 1359;

const PBKDF2_ITERATIONS: u32 = 100_000;
const BLOCK_SIZE: usize = 16;
pub(crate) const SALT_LEN: usize = 16;
pub(crate) const IV_LEN: usize = 16;
pub(crate) const TAG_LEN: usize = 32;
pub(crate) const PASSWORD_PREFIX_LEN: usize = SALT_LEN + IV_LEN; // 32
const MIN_ENVELOPE_LEN: usize = SALT_LEN + IV_LEN + BLOCK_SIZE + TAG_LEN; // 80

type Result<T> = std::result::Result<T, u32>;

/// Return crypto ABI version 1.
#[no_mangle]
pub extern "C" fn erica_crypto_abi_version() -> u32 {
    catch_unwind(|| 1).unwrap_or(1)
}

#[cfg(windows)]
fn random_fill(out: &mut [u8]) -> Result<()> {
    #[link(name = "bcrypt")]
    extern "system" {
        fn BCryptGenRandom(
            algorithm: *mut std::ffi::c_void,
            buffer: *mut u8,
            len: u32,
            flags: u32,
        ) -> i32;
    }
    for chunk in out.chunks_mut(u32::MAX as usize) {
        // SAFETY: BCRYPT_USE_SYSTEM_PREFERRED_RNG (2) uses null algorithm; chunk is writable.
        if unsafe { BCryptGenRandom(ptr::null_mut(), chunk.as_mut_ptr(), chunk.len() as u32, 2) }
            < 0
        {
            return Err(SYSTEM);
        }
    }
    Ok(())
}

#[cfg(unix)]
fn random_fill(out: &mut [u8]) -> Result<()> {
    use std::io::Read;
    let mut file = std::fs::File::open("/dev/urandom").map_err(|_| SYSTEM)?;
    file.read_exact(out).map_err(|_| SYSTEM)
}

#[cfg(not(any(windows, unix)))]
fn random_fill(_: &mut [u8]) -> Result<()> {
    Err(SYSTEM)
}

/// Precomputed HMAC-SHA256 inner/outer hasher pair for fast repeated MACs (e.g. PBKDF2).
struct HmacSha256Key {
    inner: Sha256,
    outer: Sha256,
}

impl HmacSha256Key {
    fn new(key: &[u8]) -> Self {
        let mut block = Zeroizing::new([0u8; 64]);
        if key.len() > 64 {
            let digest = Sha256::digest(key);
            block[..32].copy_from_slice(&digest);
        } else {
            block[..key.len()].copy_from_slice(key);
        }

        let mut ipad = Zeroizing::new([0x36u8; 64]);
        let mut opad = Zeroizing::new([0x5cu8; 64]);
        for i in 0..64 {
            ipad[i] ^= block[i];
            opad[i] ^= block[i];
        }

        let mut inner = Sha256::new();
        inner.update(*ipad);
        let mut outer = Sha256::new();
        outer.update(*opad);
        Self { inner, outer }
    }

    #[inline]
    fn mac(&self, data: &[u8]) -> [u8; 32] {
        let mut inner = self.inner.clone();
        inner.update(data);
        let mut inner_hash = inner.finalize();

        let mut outer = self.outer.clone();
        outer.update(inner_hash);
        inner_hash.as_mut_slice().zeroize();

        let mut out = [0u8; 32];
        out.copy_from_slice(&outer.finalize());
        out
    }

    #[inline]
    fn mac_two(&self, part1: &[u8], part2: &[u8]) -> [u8; 32] {
        let mut inner = self.inner.clone();
        inner.update(part1);
        inner.update(part2);
        let mut inner_hash = inner.finalize();

        let mut outer = self.outer.clone();
        outer.update(inner_hash);
        inner_hash.as_mut_slice().zeroize();

        let mut out = [0u8; 32];
        out.copy_from_slice(&outer.finalize());
        out
    }
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    HmacSha256Key::new(key).mac(data)
}

/// PBKDF2-HMAC-SHA256 deriving a 32-byte key with 100,000 iterations.
/// Precomputes the HMAC ipad/opad SHA-256 states once outside the loop.
fn derive_key_32(password: &[u8], salt: &[u8]) -> Zeroizing<[u8; 32]> {
    let prf = HmacSha256Key::new(password);
    let mut u = Zeroizing::new(prf.mac_two(salt, &1u32.to_be_bytes()));
    let mut acc = Zeroizing::new(*u);
    for _ in 1..PBKDF2_ITERATIONS {
        *u = prf.mac(&*u);
        for (a, b) in acc.iter_mut().zip(u.iter()) {
            *a ^= *b;
        }
    }
    acc
}

fn aes256_cbc_encrypt_blocks_in_place(key: &[u8; 32], iv: &[u8; 16], blocks: &mut [u8]) {
    let cipher = Aes256::new(GenericArray::from_slice(key));
    let mut prev = *iv;
    for chunk in blocks.as_chunks_mut::<BLOCK_SIZE>().0 {
        for (b, p) in chunk.iter_mut().zip(prev.iter()) {
            *b ^= *p;
        }
        cipher.encrypt_block(GenericArray::from_mut_slice(chunk));
        prev.copy_from_slice(chunk);
    }
    prev.zeroize();
}

fn aes256_cbc_decrypt_pkcs7_in_place(
    key: &[u8; 32],
    iv: &[u8; 16],
    buf: &mut [u8],
) -> Result<usize> {
    if buf.is_empty() || !buf.len().is_multiple_of(BLOCK_SIZE) {
        return Err(ENVELOPE);
    }
    let cipher = Aes256::new(GenericArray::from_slice(key));
    let mut prev = *iv;
    let mut next_prev = [0u8; BLOCK_SIZE];
    for chunk in buf.as_chunks_mut::<BLOCK_SIZE>().0 {
        next_prev.copy_from_slice(chunk);
        cipher.decrypt_block(GenericArray::from_mut_slice(chunk));
        for (b, p) in chunk.iter_mut().zip(prev.iter()) {
            *b ^= *p;
        }
        prev = next_prev;
    }
    prev.zeroize();
    next_prev.zeroize();

    let pad_byte = *buf.last().ok_or(INTEGRITY)?;
    let pad_len = usize::from(pad_byte);
    if pad_len == 0 || pad_len > BLOCK_SIZE || pad_len > buf.len() {
        return Err(INTEGRITY);
    }
    let pad_start = buf.len() - pad_len;
    let mut pad_bad = 0u8;
    for &b in &buf[pad_start..] {
        pad_bad |= b ^ pad_byte;
    }
    if pad_bad != 0 {
        return Err(INTEGRITY);
    }
    Ok(pad_start)
}

fn aes256_cbc_decrypt_pkcs7(
    key: &[u8; 32],
    iv: &[u8; 16],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(BLOCK_SIZE) {
        return Err(ENVELOPE);
    }
    let mut plain = Zeroizing::new(ciphertext.to_vec());
    let pad_start = aes256_cbc_decrypt_pkcs7_in_place(key, iv, &mut plain)?;
    plain.truncate(pad_start);
    Ok(plain)
}

fn encrypt_with_fixed(
    password: &[u8],
    plain: &[u8],
    salt: &[u8; SALT_LEN],
    iv: &[u8; IV_LEN],
) -> Result<Vec<u8>> {
    let pad_len = BLOCK_SIZE - (plain.len() % BLOCK_SIZE);
    let cipher_len = plain.len().checked_add(pad_len).ok_or(INVALID)?;
    let body_len = PASSWORD_PREFIX_LEN.checked_add(cipher_len).ok_or(INVALID)?;
    let total_len = body_len
        .checked_add(TAG_LEN)
        .filter(|&n| n <= isize::MAX as usize)
        .ok_or(INVALID)?;

    let key = derive_key_32(password, salt);
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(salt);
    out.extend_from_slice(iv);
    out.extend_from_slice(plain);
    out.resize(body_len, pad_len as u8);
    aes256_cbc_encrypt_blocks_in_place(&key, iv, &mut out[PASSWORD_PREFIX_LEN..body_len]);
    let tag = hmac_sha256(&*key, &out[..body_len]);
    out.extend_from_slice(&tag);
    Ok(out)
}

/// Encrypt a plaintext buffer in-place when `buf` already has `PASSWORD_PREFIX_LEN` (32)
/// reserved bytes at the front (`buf[32..]` holds the plaintext). Avoids allocating a
/// second full-size copy for large images/documents on low-RAM Android devices.
#[cfg_attr(not(any(unix, test)), allow(dead_code))]
pub(crate) fn encrypt_password_in_place_prefixed(
    password: &[u8],
    mut buf: Zeroizing<Vec<u8>>,
) -> Result<Vec<u8>> {
    if buf.len() < PASSWORD_PREFIX_LEN {
        return Err(INVALID);
    }
    let plain_len = buf.len() - PASSWORD_PREFIX_LEN;
    let pad_len = BLOCK_SIZE - (plain_len % BLOCK_SIZE);
    let body_len = buf.len().checked_add(pad_len).ok_or(INVALID)?;
    let total_len = body_len
        .checked_add(TAG_LEN)
        .filter(|&n| n <= isize::MAX as usize)
        .ok_or(INVALID)?;

    let mut random = Zeroizing::new([0u8; SALT_LEN + IV_LEN]);
    random_fill(random.as_mut())?;
    let salt: &[u8; SALT_LEN] = random[..SALT_LEN].try_into().map_err(|_| SYSTEM)?;
    let iv: &[u8; IV_LEN] = random[SALT_LEN..].try_into().map_err(|_| SYSTEM)?;

    let key = derive_key_32(password, salt);
    let extra = total_len - buf.len();
    buf.reserve(extra);
    buf[..SALT_LEN].copy_from_slice(salt);
    buf[SALT_LEN..PASSWORD_PREFIX_LEN].copy_from_slice(iv);
    buf.resize(body_len, pad_len as u8);
    aes256_cbc_encrypt_blocks_in_place(&key, iv, &mut buf[PASSWORD_PREFIX_LEN..body_len]);
    let tag = hmac_sha256(&*key, &buf[..body_len]);
    buf.extend_from_slice(&tag);
    Ok(std::mem::take(&mut *buf))
}

/// Decrypt a password-mode envelope in-place, returning the range of plaintext bytes
/// inside `buf` (`PASSWORD_PREFIX_LEN..plain_end`). Zero extra full-buffer copies!
#[cfg_attr(not(any(unix, test)), allow(dead_code))]
pub(crate) fn decrypt_password_in_place(
    password: &[u8],
    buf: &mut [u8],
) -> Result<std::ops::Range<usize>> {
    if buf.len() < MIN_ENVELOPE_LEN || !(buf.len() - 64).is_multiple_of(BLOCK_SIZE) {
        return Err(ENVELOPE);
    }
    let body_end = buf.len() - TAG_LEN;
    let key = derive_key_32(password, &buf[..SALT_LEN]);
    let expected_tag = hmac_sha256(&*key, &buf[..body_end]);
    if !bool::from(buf[body_end..].ct_eq(&expected_tag)) {
        return Err(INTEGRITY);
    }
    let iv: [u8; IV_LEN] = buf[SALT_LEN..PASSWORD_PREFIX_LEN]
        .try_into()
        .map_err(|_| ENVELOPE)?;
    let plain_len =
        aes256_cbc_decrypt_pkcs7_in_place(&key, &iv, &mut buf[PASSWORD_PREFIX_LEN..body_end])?;
    Ok(PASSWORD_PREFIX_LEN..PASSWORD_PREFIX_LEN + plain_len)
}

pub(crate) fn encrypt_password_bytes(password: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
    let mut random = Zeroizing::new([0u8; SALT_LEN + IV_LEN]);
    random_fill(random.as_mut())?;
    let salt: &[u8; SALT_LEN] = random[..SALT_LEN].try_into().map_err(|_| SYSTEM)?;
    let iv: &[u8; IV_LEN] = random[SALT_LEN..].try_into().map_err(|_| SYSTEM)?;
    encrypt_with_fixed(password, plain, salt, iv)
}

pub(crate) fn decrypt_password_bytes(password: &[u8], data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if data.len() < MIN_ENVELOPE_LEN || !(data.len() - 64).is_multiple_of(BLOCK_SIZE) {
        return Err(ENVELOPE);
    }
    let salt = &data[..SALT_LEN];
    let iv: &[u8; IV_LEN] = data[SALT_LEN..SALT_LEN + IV_LEN]
        .try_into()
        .map_err(|_| ENVELOPE)?;
    let body_end = data.len() - TAG_LEN;
    let ciphertext = &data[SALT_LEN + IV_LEN..body_end];
    let tag = &data[body_end..];

    let key = derive_key_32(password, salt);
    let expected_tag = hmac_sha256(&*key, &data[..body_end]);
    if !bool::from(tag.ct_eq(&expected_tag)) {
        return Err(INTEGRITY);
    }
    aes256_cbc_decrypt_pkcs7(&key, iv, ciphertext)
}

pub(crate) fn password_strength_score(password: &str) -> u32 {
    let mut char_count: usize = 0;
    let mut has_lower = false;
    let mut has_upper = false;
    let mut has_digit = false;
    let mut has_special = false;

    for ch in password.chars() {
        char_count += 1;
        if ch.is_ascii_lowercase() {
            has_lower = true;
        } else if ch.is_ascii_uppercase() {
            has_upper = true;
        } else if ch.is_ascii_digit() {
            has_digit = true;
        } else if matches!(
            ch,
            '!' | '@'
                | '#'
                | '$'
                | '%'
                | '^'
                | '&'
                | '*'
                | '('
                | ')'
                | ','
                | '.'
                | '?'
                | '"'
                | ':'
                | '{'
                | '}'
                | '|'
                | '<'
                | '>'
        ) {
            has_special = true;
        }
    }

    let score = u32::from(char_count >= 8)
        + u32::from(has_lower)
        + u32::from(has_upper)
        + u32::from(has_digit)
        + u32::from(has_special);
    score * 20
}

fn region(pointer: usize, len: usize) -> Option<std::ops::Range<usize>> {
    pointer.checked_add(len).map(|end| pointer..end)
}

fn overlaps(a: &std::ops::Range<usize>, b: &std::ops::Range<usize>) -> bool {
    a.start < b.end && b.start < a.end
}

unsafe fn read_slice<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8]> {
    if len > isize::MAX as usize || (ptr.is_null() && len != 0) {
        return Err(INVALID);
    }
    if len == 0 {
        Ok(&[])
    } else {
        // SAFETY: caller guarantees readable bytes; null and bounds checked above.
        Ok(unsafe { std::slice::from_raw_parts(ptr, len) })
    }
}

unsafe fn write_output(out: *mut *mut u8, out_len: *mut usize, mut data: Vec<u8>) -> u32 {
    if data.len() > isize::MAX as usize {
        data.zeroize();
        return SYSTEM;
    }
    if !data.is_empty() {
        let boxed = data.into_boxed_slice();
        let len = boxed.len();
        let pointer = Box::into_raw(boxed).cast::<u8>();
        // SAFETY: caller validated out and out_len as aligned, disjoint writable slots.
        unsafe {
            out.write(pointer);
            out_len.write(len);
        }
    }
    OK
}

unsafe fn init_out_slots(out: *mut *mut u8, out_len: *mut usize) -> bool {
    let valid_out =
        !out.is_null() && (out as usize).is_multiple_of(std::mem::align_of::<*mut u8>());
    let valid_len =
        !out_len.is_null() && (out_len as usize).is_multiple_of(std::mem::align_of::<usize>());
    // SAFETY: each slot is checked for non-null and alignment before writing.
    unsafe {
        if valid_out {
            out.write(ptr::null_mut());
        }
        if valid_len {
            out_len.write(0);
        }
    }
    valid_out && valid_len
}

/// Free a buffer allocated by `erica_password_encrypt` or `erica_password_decrypt`,
/// wiping its contents before deallocation.
///
/// # Safety
/// `pointer` and `len` must match a previous successful call's output and be freed at most once.
#[no_mangle]
pub unsafe extern "C" fn erica_crypto_free(pointer: *mut u8, len: usize) {
    let _ = catch_unwind(|| {
        if !pointer.is_null() && len != 0 && len <= isize::MAX as usize {
            // SAFETY: pointer/len came from Box::into_raw on a boxed slice.
            let mut slice =
                unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(pointer, len)) };
            slice.zeroize();
        }
    });
}

/// Derive a 32-byte PBKDF2-HMAC-SHA256 key (100,000 iterations).
///
/// # Safety
/// `password` and `salt` must be readable for their lengths; `out_key` must be writable for 32 bytes.
#[no_mangle]
pub unsafe extern "C" fn erica_password_derive_key(
    password: *const u8,
    password_len: usize,
    salt: *const u8,
    salt_len: usize,
    out_key: *mut u8,
) -> u32 {
    catch_unwind(|| {
        if out_key.is_null() {
            return INVALID;
        }
        let Ok(pw) = (unsafe { read_slice(password, password_len) }) else {
            return INVALID;
        };
        let Ok(s) = (unsafe { read_slice(salt, salt_len) }) else {
            return INVALID;
        };
        let key = derive_key_32(pw, s);
        // SAFETY: caller guarantees 32 writable bytes at out_key.
        unsafe {
            ptr::copy_nonoverlapping(key.as_ptr(), out_key, 32);
        }
        OK
    })
    .unwrap_or(PANIC)
}

/// Compute a 32-byte HMAC-SHA256 tag.
///
/// # Safety
/// `key` and `data` must be readable for their lengths; `out_tag` must be writable for 32 bytes.
#[no_mangle]
pub unsafe extern "C" fn erica_password_hmac_sha256(
    key: *const u8,
    key_len: usize,
    data: *const u8,
    data_len: usize,
    out_tag: *mut u8,
) -> u32 {
    catch_unwind(|| {
        if out_tag.is_null() {
            return INVALID;
        }
        let Ok(k) = (unsafe { read_slice(key, key_len) }) else {
            return INVALID;
        };
        let Ok(d) = (unsafe { read_slice(data, data_len) }) else {
            return INVALID;
        };
        let tag = hmac_sha256(k, d);
        // SAFETY: caller guarantees 32 writable bytes at out_tag.
        unsafe {
            ptr::copy_nonoverlapping(tag.as_ptr(), out_tag, 32);
        }
        OK
    })
    .unwrap_or(PANIC)
}

/// Compute a 32-byte SHA-256 digest.
///
/// # Safety
/// `data` must be readable for `data_len` bytes; `out_digest` must be writable for 32 bytes.
#[no_mangle]
pub unsafe extern "C" fn erica_sha256(
    data: *const u8,
    data_len: usize,
    out_digest: *mut u8,
) -> u32 {
    catch_unwind(|| {
        if out_digest.is_null() {
            return INVALID;
        }
        let Ok(d) = (unsafe { read_slice(data, data_len) }) else {
            return INVALID;
        };
        let digest = Sha256::digest(d);
        // SAFETY: caller guarantees 32 writable bytes at out_digest.
        unsafe {
            ptr::copy_nonoverlapping(digest.as_ptr(), out_digest, 32);
        }
        OK
    })
    .unwrap_or(PANIC)
}

/// Encrypt raw bytes with a UTF-8 password into the legacy Erica envelope format.
///
/// # Safety
/// Input pointers must be readable; `out` and `out_len` must be disjoint aligned writable slots.
#[no_mangle]
pub unsafe extern "C" fn erica_password_encrypt(
    password: *const u8,
    password_len: usize,
    plain: *const u8,
    plain_len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> u32 {
    catch_unwind(|| {
        if !unsafe { init_out_slots(out, out_len) } {
            return INVALID;
        }
        let Some(a) = region(out as usize, std::mem::size_of::<*mut u8>()) else {
            return INVALID;
        };
        let Some(b) = region(out_len as usize, std::mem::size_of::<usize>()) else {
            return INVALID;
        };
        if overlaps(&a, &b) {
            return INVALID;
        }
        let Ok(pw) = (unsafe { read_slice(password, password_len) }) else {
            return INVALID;
        };
        let Ok(raw) = (unsafe { read_slice(plain, plain_len) }) else {
            return INVALID;
        };
        match encrypt_password_bytes(pw, raw) {
            Ok(encrypted) => unsafe { write_output(out, out_len, encrypted) },
            Err(code) => code,
        }
    })
    .unwrap_or(PANIC)
}

/// Decrypt a legacy Erica password-mode envelope.
///
/// # Safety
/// Input pointers must be readable; `out` and `out_len` must be disjoint aligned writable slots.
#[no_mangle]
pub unsafe extern "C" fn erica_password_decrypt(
    password: *const u8,
    password_len: usize,
    data: *const u8,
    data_len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> u32 {
    catch_unwind(|| {
        if !unsafe { init_out_slots(out, out_len) } {
            return INVALID;
        }
        let Some(a) = region(out as usize, std::mem::size_of::<*mut u8>()) else {
            return INVALID;
        };
        let Some(b) = region(out_len as usize, std::mem::size_of::<usize>()) else {
            return INVALID;
        };
        if overlaps(&a, &b) {
            return INVALID;
        }
        let Ok(pw) = (unsafe { read_slice(password, password_len) }) else {
            return INVALID;
        };
        let Ok(raw) = (unsafe { read_slice(data, data_len) }) else {
            return INVALID;
        };
        match decrypt_password_bytes(pw, raw) {
            Ok(mut plain) => unsafe { write_output(out, out_len, std::mem::take(&mut *plain)) },
            Err(code) => code,
        }
    })
    .unwrap_or(PANIC)
}

/// Score UTF-8 password strength in a single O(n) pass, returning 0..=100 in steps of 20.
///
/// # Safety
/// For nonempty input, `password` must point to `len` readable UTF-8 bytes.
#[no_mangle]
pub unsafe extern "C" fn erica_password_strength_utf8(password: *const u8, len: usize) -> u32 {
    catch_unwind(|| {
        let Ok(bytes) = (unsafe { read_slice(password, len) }) else {
            return 0;
        };
        let Ok(text) = std::str::from_utf8(bytes) else {
            return 0;
        };
        password_strength_score(text)
    })
    .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_hex(hex: &str) -> Vec<u8> {
        hex.as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| {
                let s = std::str::from_utf8(pair).unwrap();
                u8::from_str_radix(s, 16).unwrap()
            })
            .collect()
    }

    #[test]
    fn decrypts_known_legacy_python_fixture() {
        let encrypted = decode_hex(
            "bfb7b408993be6aa29866c14019a484b773243a22fa7722bb7ee6e5140e42fb64d\
             74dc1f02e4232fc8452317b9ee4a4690867babe3a40efcab119967997dd8644d6\
             6113e14619fa594c0c82860eba936775ddca663f8b4e09d9830fcee49c1cd",
        );
        let plain = decrypt_password_bytes(b"Legacy-fixture-123!", &encrypted).unwrap();
        assert_eq!(&*plain, b"Legacy compatibility fixture");
    }

    #[test]
    fn roundtrip_block_boundaries_and_empty() {
        let salt = [0x11u8; 16];
        let iv = [0x22u8; 16];
        for size in [0, 1, 15, 16, 17, 31, 32, 33, 4096] {
            let payload: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            let enc = encrypt_with_fixed(b"Str0ng!Pass", &payload, &salt, &iv).unwrap();
            assert!(enc.len() >= MIN_ENVELOPE_LEN);
            assert_eq!((enc.len() - 64) % BLOCK_SIZE, 0);
            let dec = decrypt_password_bytes(b"Str0ng!Pass", &enc).unwrap();
            assert_eq!(&*dec, payload.as_slice());
        }
    }

    #[test]
    fn tamper_and_wrong_password_rejected() {
        let salt = [0x42u8; 16];
        let iv = [0x99u8; 16];
        let enc = encrypt_with_fixed(b"CorrectHorse9!", b"secret table data", &salt, &iv).unwrap();

        assert_eq!(
            decrypt_password_bytes(b"WrongPassword!", &enc).unwrap_err(),
            INTEGRITY
        );
        for index in [0, 16, 32, enc.len() - 1] {
            let mut tampered = enc.clone();
            tampered[index] ^= 0x01;
            assert_eq!(
                decrypt_password_bytes(b"CorrectHorse9!", &tampered).unwrap_err(),
                INTEGRITY
            );
        }
        assert_eq!(
            decrypt_password_bytes(b"CorrectHorse9!", &enc[..79]).unwrap_err(),
            ENVELOPE
        );
    }

    #[test]
    fn password_strength_matches_rules() {
        assert_eq!(password_strength_score(""), 0);
        assert_eq!(password_strength_score("abc"), 20);
        assert_eq!(password_strength_score("abcdefgh"), 40);
        assert_eq!(password_strength_score("Abcdefgh"), 60);
        assert_eq!(password_strength_score("Abcdefg1"), 80);
        assert_eq!(password_strength_score("Abcdefg1!"), 100);
        assert_eq!(password_strength_score("🔒🔒🔒🔒🔒🔒🔒🔒"), 20);
    }

    #[test]
    fn ffi_abi_and_invalid_args() {
        assert_eq!(erica_crypto_abi_version(), 1);
        let mut out: *mut u8 = ptr::null_mut();
        let mut out_len: usize = 0;
        unsafe {
            assert_eq!(
                erica_password_encrypt(ptr::null(), 1, ptr::null(), 0, &mut out, &mut out_len),
                INVALID
            );
            assert_eq!(
                erica_password_decrypt(ptr::null(), 0, ptr::null(), 0, &mut out, &mut out_len),
                ENVELOPE
            );
            assert_eq!(
                erica_password_derive_key(ptr::null(), 0, ptr::null(), 0, ptr::null_mut()),
                INVALID
            );
            assert_eq!(erica_sha256(ptr::null(), 0, ptr::null_mut()), INVALID);
            let mut digest = [0u8; 32];
            assert_eq!(erica_sha256(b"abc".as_ptr(), 3, digest.as_mut_ptr()), OK);
            assert_eq!(
                digest.as_slice(),
                decode_hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
                    .as_slice()
            );
            assert_eq!(erica_password_strength_utf8(b"Abcdef1!".as_ptr(), 8), 100);
            assert_eq!(erica_password_strength_utf8(ptr::null(), 5), 0);
        }
    }
}
