//! Minimal zero-dependency JNI bridge for Android (`com.erica.secureeditor.crypto.EricaNativeBridge`).
//!
//! All JNI function table indices are verified directly against Android NDK `jni.h`:
//! - 163: NewString          (UTF-16 `jchar*`, 100% lossless for emojis & embedded NULs)
//! - 164: GetStringLength
//! - 171: GetArrayLength
//! - 176: NewByteArray
//! - 200: GetByteArrayRegion
//! - 208: SetByteArrayRegion
//! - 211: SetIntArrayRegion
//! - 220: GetStringRegion
//!
//! Output status codes are written into a caller-supplied `IntArray` so byte-returning
//! calls return the exact payload `ByteArray` directly without a Kotlin `copyOfRange` copy.

use std::ffi::c_void;
use std::panic::catch_unwind;
use std::path::Path;
use std::ptr;
use zeroize::Zeroizing;

use crate::crypto::{
    decrypt_password_bytes, decrypt_password_in_place, encrypt_password_bytes,
    password_strength_score, ENVELOPE, INVALID, OK,
};
use crate::html::{
    analyze_html, escape_html, html_to_plain_text, is_safe_external_url, looks_like_html,
    plain_text_to_erica_html, sanitize_for_editor, unescape_html_entities,
    wrap_erica_document_html,
};
use crate::image::fd_io::{
    copy_file_to_fd_and_remove, decrypt_image_fd_to_file, encrypt_image_fd, inspect_fd_header,
    read_fd_all, verify_destination_fd, write_fd_all,
};
use crate::image::{pack_image_payload, parse_image_header, MODE_ORGANIZATION, MODE_PASSWORD};
use crate::organization::{
    decrypt as org_decrypt, decrypt_in_place as org_decrypt_in_place, encrypt as org_encrypt,
    erica_org_call, erica_org_free, is_org_magic,
};
use crate::python_whitespace;
use crate::recovery::{
    decode_tabs_binary, encode_tabs_binary, load_recovery_file, save_recovery_file,
};

type JniEnv = *const *const *const c_void;
type JObject = *mut c_void;
type JString = *mut c_void;
type JByteArray = *mut c_void;
type JIntArray = *mut c_void;
type JBoolean = u8;
type JChar = u16;
type JSize = i32;
type JInt = i32;
type JLong = i64;
type JByte = i8;

const IDX_NEW_STRING: usize = 163;
const IDX_GET_STRING_LENGTH: usize = 164;
const IDX_GET_ARRAY_LENGTH: usize = 171;
const IDX_NEW_BYTE_ARRAY: usize = 176;
const IDX_GET_BYTE_ARRAY_REGION: usize = 200;
const IDX_SET_BYTE_ARRAY_REGION: usize = 208;
const IDX_SET_INT_ARRAY_REGION: usize = 211;
const IDX_GET_STRING_REGION: usize = 220;

const STATUS_OK: JInt = 0;
const STATUS_INVALID: JInt = 1;
const STATUS_PANIC: JInt = 255;

type NewStringFn = unsafe extern "C" fn(JniEnv, *const JChar, JSize) -> JString;
type GetStringLengthFn = unsafe extern "C" fn(JniEnv, JString) -> JSize;
type GetArrayLengthFn = unsafe extern "C" fn(JniEnv, JByteArray) -> JSize;
type NewByteArrayFn = unsafe extern "C" fn(JniEnv, JSize) -> JByteArray;
type GetByteArrayRegionFn = unsafe extern "C" fn(JniEnv, JByteArray, JSize, JSize, *mut JByte);
type SetByteArrayRegionFn = unsafe extern "C" fn(JniEnv, JByteArray, JSize, JSize, *const JByte);
type SetIntArrayRegionFn = unsafe extern "C" fn(JniEnv, JIntArray, JSize, JSize, *const JInt);
type GetStringRegionFn = unsafe extern "C" fn(JniEnv, JString, JSize, JSize, *mut JChar);

unsafe fn jni_fn<T: Copy>(env: JniEnv, index: usize) -> Option<T> {
    if env.is_null() {
        return None;
    }
    let table = *env;
    if table.is_null() {
        return None;
    }
    let fn_ptr = *table.add(index);
    if fn_ptr.is_null() {
        return None;
    }
    Some(std::mem::transmute_copy::<*const c_void, T>(&fn_ptr))
}

unsafe fn set_int_at(env: JniEnv, array: JIntArray, index: JSize, value: JInt) {
    if array.is_null() {
        return;
    }
    let Some(get_len): Option<GetArrayLengthFn> = jni_fn(env, IDX_GET_ARRAY_LENGTH) else {
        return;
    };
    if index < 0 || index >= get_len(env, array) {
        return;
    }
    if let Some(set_region) = jni_fn::<SetIntArrayRegionFn>(env, IDX_SET_INT_ARRAY_REGION) {
        set_region(env, array, index, 1, &value);
    }
}

unsafe fn read_jbyte_array(env: JniEnv, array: JByteArray) -> Option<Zeroizing<Vec<u8>>> {
    if array.is_null() {
        return None;
    }
    let get_len: GetArrayLengthFn = jni_fn(env, IDX_GET_ARRAY_LENGTH)?;
    let get_region: GetByteArrayRegionFn = jni_fn(env, IDX_GET_BYTE_ARRAY_REGION)?;
    let len = get_len(env, array);
    if len < 0 {
        return None;
    }
    let mut buf = Zeroizing::new(vec![0u8; len as usize]);
    if len > 0 {
        get_region(env, array, 0, len, buf.as_mut_ptr() as *mut JByte);
    }
    Some(buf)
}

unsafe fn make_jbyte_array(env: JniEnv, data: &[u8]) -> JByteArray {
    let Ok(len) = JSize::try_from(data.len()) else {
        return ptr::null_mut();
    };
    let Some(new_arr): Option<NewByteArrayFn> = jni_fn(env, IDX_NEW_BYTE_ARRAY) else {
        return ptr::null_mut();
    };
    let result = new_arr(env, len);
    if result.is_null() {
        return ptr::null_mut();
    }
    if !data.is_empty() {
        if let Some(set_region) = jni_fn::<SetByteArrayRegionFn>(env, IDX_SET_BYTE_ARRAY_REGION) {
            set_region(env, result, 0, len, data.as_ptr() as *const JByte);
        }
    }
    result
}

unsafe fn read_jstring(env: JniEnv, s: JString) -> Option<String> {
    if s.is_null() {
        return None;
    }
    let get_len: GetStringLengthFn = jni_fn(env, IDX_GET_STRING_LENGTH)?;
    let get_region: GetStringRegionFn = jni_fn(env, IDX_GET_STRING_REGION)?;
    let len = get_len(env, s);
    if len < 0 {
        return None;
    }
    if len == 0 {
        return Some(String::new());
    }
    let mut units = vec![0u16; len as usize];
    get_region(env, s, 0, len, units.as_mut_ptr());
    Some(String::from_utf16_lossy(&units))
}

unsafe fn make_jstring(env: JniEnv, s: &str) -> JString {
    let Some(new_str): Option<NewStringFn> = jni_fn(env, IDX_NEW_STRING) else {
        return ptr::null_mut();
    };
    if s.is_empty() {
        let empty = 0u16;
        return new_str(env, &empty, 0);
    }
    let units: Vec<u16> = s.encode_utf16().collect();
    let Ok(len) = JSize::try_from(units.len()) else {
        return ptr::null_mut();
    };
    new_str(env, units.as_ptr(), len)
}

fn map_code(code: u32) -> JInt {
    if code <= 254 {
        code as JInt
    } else {
        STATUS_PANIC
    }
}

// ============================================================================
// 1. Password & Organization Cryptography (Zero-Copy Payload Return)
// ============================================================================

#[no_mangle]
pub unsafe extern "C" fn Java_com_erica_secureeditor_crypto_EricaNativeBridge_nativePasswordEncrypt(
    env: JniEnv,
    _cls: JObject,
    password_bytes: JByteArray,
    plain_bytes: JByteArray,
    status_out: JIntArray,
) -> JByteArray {
    catch_unwind(|| {
        let Some(password) = read_jbyte_array(env, password_bytes) else {
            set_int_at(env, status_out, 0, STATUS_INVALID);
            return make_jbyte_array(env, &[]);
        };
        let Some(plain) = read_jbyte_array(env, plain_bytes) else {
            set_int_at(env, status_out, 0, STATUS_INVALID);
            return make_jbyte_array(env, &[]);
        };
        match encrypt_password_bytes(&password, &plain) {
            Ok(encrypted) => {
                set_int_at(env, status_out, 0, STATUS_OK);
                make_jbyte_array(env, &encrypted)
            }
            Err(code) => {
                set_int_at(env, status_out, 0, map_code(code));
                make_jbyte_array(env, &[])
            }
        }
    })
    .unwrap_or_else(|_| {
        set_int_at(env, status_out, 0, STATUS_PANIC);
        make_jbyte_array(env, &[])
    })
}

#[no_mangle]
pub unsafe extern "C" fn Java_com_erica_secureeditor_crypto_EricaNativeBridge_nativePasswordDecrypt(
    env: JniEnv,
    _cls: JObject,
    password_bytes: JByteArray,
    cipher_bytes: JByteArray,
    status_out: JIntArray,
) -> JByteArray {
    catch_unwind(|| {
        let Some(password) = read_jbyte_array(env, password_bytes) else {
            set_int_at(env, status_out, 0, STATUS_INVALID);
            return make_jbyte_array(env, &[]);
        };
        let Some(cipher) = read_jbyte_array(env, cipher_bytes) else {
            set_int_at(env, status_out, 0, STATUS_INVALID);
            return make_jbyte_array(env, &[]);
        };
        match decrypt_password_bytes(&password, &cipher) {
            Ok(plain) => {
                set_int_at(env, status_out, 0, STATUS_OK);
                make_jbyte_array(env, &plain)
            }
            Err(code) => {
                set_int_at(env, status_out, 0, map_code(code));
                make_jbyte_array(env, &[])
            }
        }
    })
    .unwrap_or_else(|_| {
        set_int_at(env, status_out, 0, STATUS_PANIC);
        make_jbyte_array(env, &[])
    })
}

#[no_mangle]
pub unsafe extern "C" fn Java_com_erica_secureeditor_crypto_EricaNativeBridge_nativePasswordStrength(
    env: JniEnv,
    _cls: JObject,
    password_bytes: JByteArray,
) -> JInt {
    catch_unwind(|| {
        let Some(password) = read_jbyte_array(env, password_bytes) else {
            return 0;
        };
        let Ok(text) = std::str::from_utf8(&password) else {
            return 0;
        };
        password_strength_score(text) as JInt
    })
    .unwrap_or(0)
}

#[no_mangle]
pub unsafe extern "C" fn Java_com_erica_secureeditor_crypto_EricaNativeBridge_nativeOrgCall(
    env: JniEnv,
    _cls: JObject,
    op: JInt,
    payload_bytes: JByteArray,
    status_out: JIntArray,
) -> JByteArray {
    catch_unwind(|| {
        if op < 0 {
            set_int_at(env, status_out, 0, STATUS_INVALID);
            return make_jbyte_array(env, &[]);
        }
        let payload = if payload_bytes.is_null() {
            Zeroizing::new(Vec::new())
        } else {
            match read_jbyte_array(env, payload_bytes) {
                Some(buf) => buf,
                None => {
                    set_int_at(env, status_out, 0, STATUS_INVALID);
                    return make_jbyte_array(env, &[]);
                }
            }
        };
        let mut out_ptr: *mut u8 = ptr::null_mut();
        let mut out_len: usize = 0;
        let code = erica_org_call(
            op as u32,
            payload.as_ptr(),
            payload.len(),
            &mut out_ptr,
            &mut out_len,
        );
        let resp = if code == 0 && (out_len == 0 || !out_ptr.is_null()) {
            set_int_at(env, status_out, 0, STATUS_OK);
            let slice = if out_len == 0 {
                &[]
            } else {
                std::slice::from_raw_parts(out_ptr, out_len)
            };
            make_jbyte_array(env, slice)
        } else {
            set_int_at(env, status_out, 0, map_code(code));
            make_jbyte_array(env, &[])
        };
        if !out_ptr.is_null() {
            erica_org_free(out_ptr, out_len);
        }
        resp
    })
    .unwrap_or_else(|_| {
        set_int_at(env, status_out, 0, STATUS_PANIC);
        make_jbyte_array(env, &[])
    })
}

/// Separate-argument organization encrypt: avoids allocating a `32 + plain.len()` copy in Kotlin.
#[no_mangle]
pub unsafe extern "C" fn Java_com_erica_secureeditor_crypto_EricaNativeBridge_nativeOrgEncrypt(
    env: JniEnv,
    _cls: JObject,
    tokens32: JByteArray,
    plain_bytes: JByteArray,
    status_out: JIntArray,
) -> JByteArray {
    catch_unwind(|| {
        let Some(tokens) = read_jbyte_array(env, tokens32) else {
            set_int_at(env, status_out, 0, STATUS_INVALID);
            return make_jbyte_array(env, &[]);
        };
        let Some(plain) = read_jbyte_array(env, plain_bytes) else {
            set_int_at(env, status_out, 0, STATUS_INVALID);
            return make_jbyte_array(env, &[]);
        };
        match org_encrypt(&tokens, &plain) {
            Ok(encrypted) => {
                set_int_at(env, status_out, 0, STATUS_OK);
                make_jbyte_array(env, &encrypted)
            }
            Err(code) => {
                set_int_at(env, status_out, 0, map_code(code));
                make_jbyte_array(env, &[])
            }
        }
    })
    .unwrap_or_else(|_| {
        set_int_at(env, status_out, 0, STATUS_PANIC);
        make_jbyte_array(env, &[])
    })
}

/// Separate-argument organization decrypt: avoids allocating a `32 + cipher.len()` copy in Kotlin.
#[no_mangle]
pub unsafe extern "C" fn Java_com_erica_secureeditor_crypto_EricaNativeBridge_nativeOrgDecrypt(
    env: JniEnv,
    _cls: JObject,
    tokens32: JByteArray,
    cipher_bytes: JByteArray,
    status_out: JIntArray,
) -> JByteArray {
    catch_unwind(|| {
        let Some(tokens) = read_jbyte_array(env, tokens32) else {
            set_int_at(env, status_out, 0, STATUS_INVALID);
            return make_jbyte_array(env, &[]);
        };
        let Some(cipher) = read_jbyte_array(env, cipher_bytes) else {
            set_int_at(env, status_out, 0, STATUS_INVALID);
            return make_jbyte_array(env, &[]);
        };
        match org_decrypt(&tokens, &cipher) {
            Ok(plain) => {
                set_int_at(env, status_out, 0, STATUS_OK);
                make_jbyte_array(env, &plain)
            }
            Err(code) => {
                set_int_at(env, status_out, 0, map_code(code));
                make_jbyte_array(env, &[])
            }
        }
    })
    .unwrap_or_else(|_| {
        set_int_at(env, status_out, 0, STATUS_PANIC);
        make_jbyte_array(env, &[])
    })
}

/// Fast 8-byte header check for `ERICAORG` magic without copying the entire file.
#[no_mangle]
pub unsafe extern "C" fn Java_com_erica_secureeditor_crypto_EricaNativeBridge_nativeIsOrgData(
    env: JniEnv,
    _cls: JObject,
    data: JByteArray,
) -> JBoolean {
    catch_unwind(|| {
        if data.is_null() {
            return 0;
        }
        let Some(get_len): Option<GetArrayLengthFn> = jni_fn(env, IDX_GET_ARRAY_LENGTH) else {
            return 0;
        };
        let Some(get_region): Option<GetByteArrayRegionFn> = jni_fn(env, IDX_GET_BYTE_ARRAY_REGION)
        else {
            return 0;
        };
        if get_len(env, data) < 8 {
            return 0;
        }
        let mut header = [0u8; 8];
        get_region(env, data, 0, 8, header.as_mut_ptr() as *mut JByte);
        JBoolean::from(is_org_magic(&header))
    })
    .unwrap_or(0)
}

// ============================================================================
// 2. Zero-Allocation Word Count & Zero-Regex HTML Engine
// ============================================================================

/// Zero-heap-allocation word counter scanning a Java `String` directly in 4096-unit stack chunks.
#[no_mangle]
pub unsafe extern "C" fn Java_com_erica_secureeditor_crypto_EricaNativeBridge_nativeCountWordsString(
    env: JniEnv,
    _cls: JObject,
    text: JString,
) -> JInt {
    catch_unwind(|| {
        if text.is_null() {
            return 0;
        }
        let Some(get_len): Option<GetStringLengthFn> = jni_fn(env, IDX_GET_STRING_LENGTH) else {
            return 0;
        };
        let Some(get_region): Option<GetStringRegionFn> = jni_fn(env, IDX_GET_STRING_REGION) else {
            return 0;
        };
        let total = get_len(env, text);
        if total <= 0 {
            return 0;
        }
        const CHUNK: usize = 4096;
        let mut stack_buf = [0u16; CHUNK];
        let mut offset: JSize = 0;
        let mut count: usize = 0;
        let mut in_word = false;
        while offset < total {
            let take = (total - offset).min(CHUNK as JSize);
            get_region(env, text, offset, take, stack_buf.as_mut_ptr());
            for &unit in &stack_buf[..take as usize] {
                let nonspace = !python_whitespace(unit);
                count += usize::from(nonspace && !in_word);
                in_word = nonspace;
            }
            offset += take;
        }
        count.min(JInt::MAX as usize) as JInt
    })
    .unwrap_or(0)
}

#[no_mangle]
pub unsafe extern "C" fn Java_com_erica_secureeditor_crypto_EricaNativeBridge_nativeLooksLikeHtml(
    env: JniEnv,
    _cls: JObject,
    text: JString,
) -> JBoolean {
    catch_unwind(|| {
        let Some(s) = read_jstring(env, text) else {
            return 0;
        };
        JBoolean::from(looks_like_html(&s))
    })
    .unwrap_or(0)
}

#[no_mangle]
pub unsafe extern "C" fn Java_com_erica_secureeditor_crypto_EricaNativeBridge_nativeIsSafeExternalUrl(
    env: JniEnv,
    _cls: JObject,
    url: JString,
) -> JBoolean {
    catch_unwind(|| {
        let Some(s) = read_jstring(env, url) else {
            return 0;
        };
        JBoolean::from(is_safe_external_url(&s))
    })
    .unwrap_or(0)
}

#[no_mangle]
pub unsafe extern "C" fn Java_com_erica_secureeditor_crypto_EricaNativeBridge_nativeSanitizeForEditor(
    env: JniEnv,
    _cls: JObject,
    raw: JString,
) -> JString {
    catch_unwind(|| {
        let Some(s) = read_jstring(env, raw) else {
            return make_jstring(env, "");
        };
        let sanitized = sanitize_for_editor(&s);
        make_jstring(env, &sanitized)
    })
    .unwrap_or_else(|_| make_jstring(env, ""))
}

#[no_mangle]
pub unsafe extern "C" fn Java_com_erica_secureeditor_crypto_EricaNativeBridge_nativeWrapEricaDocumentHtml(
    env: JniEnv,
    _cls: JObject,
    body_html: JString,
) -> JString {
    catch_unwind(|| {
        let Some(s) = read_jstring(env, body_html) else {
            return make_jstring(env, "");
        };
        let wrapped = wrap_erica_document_html(&s);
        make_jstring(env, &wrapped)
    })
    .unwrap_or_else(|_| make_jstring(env, ""))
}

#[no_mangle]
pub unsafe extern "C" fn Java_com_erica_secureeditor_crypto_EricaNativeBridge_nativeHtmlToPlainText(
    env: JniEnv,
    _cls: JObject,
    raw: JString,
) -> JString {
    catch_unwind(|| {
        let Some(s) = read_jstring(env, raw) else {
            return make_jstring(env, "");
        };
        let plain = html_to_plain_text(&s);
        make_jstring(env, &plain)
    })
    .unwrap_or_else(|_| make_jstring(env, ""))
}

#[no_mangle]
pub unsafe extern "C" fn Java_com_erica_secureeditor_crypto_EricaNativeBridge_nativePlainTextToEricaHtml(
    env: JniEnv,
    _cls: JObject,
    text: JString,
) -> JString {
    catch_unwind(|| {
        let Some(s) = read_jstring(env, text) else {
            return make_jstring(env, "");
        };
        let html = plain_text_to_erica_html(&s);
        make_jstring(env, &html)
    })
    .unwrap_or_else(|_| make_jstring(env, ""))
}

#[no_mangle]
pub unsafe extern "C" fn Java_com_erica_secureeditor_crypto_EricaNativeBridge_nativeEscapeHtml(
    env: JniEnv,
    _cls: JObject,
    text: JString,
) -> JString {
    catch_unwind(|| {
        let Some(s) = read_jstring(env, text) else {
            return make_jstring(env, "");
        };
        make_jstring(env, &escape_html(&s))
    })
    .unwrap_or_else(|_| make_jstring(env, ""))
}

#[no_mangle]
pub unsafe extern "C" fn Java_com_erica_secureeditor_crypto_EricaNativeBridge_nativeUnescapeHtmlEntities(
    env: JniEnv,
    _cls: JObject,
    text: JString,
) -> JString {
    catch_unwind(|| {
        let Some(s) = read_jstring(env, text) else {
            return make_jstring(env, "");
        };
        make_jstring(env, &unescape_html_entities(&s))
    })
    .unwrap_or_else(|_| make_jstring(env, ""))
}

/// Returns packed positive `jlong`: bit 62 = `hasContent`, lower 62 bits = `wordCount`.
#[no_mangle]
pub unsafe extern "C" fn Java_com_erica_secureeditor_crypto_EricaNativeBridge_nativeAnalyzeHtml(
    env: JniEnv,
    _cls: JObject,
    html: JString,
) -> JLong {
    catch_unwind(|| {
        let Some(s) = read_jstring(env, html) else {
            return 0;
        };
        let (words, has_content) = analyze_html(&s);
        let packed_words = (words as u64) & 0x3FFF_FFFF_FFFF_FFFF;
        let content_bit = if has_content { 1u64 << 62 } else { 0 };
        (packed_words | content_bit) as JLong
    })
    .unwrap_or(0)
}

// ============================================================================
// 3. Image Framing & Direct Android SAF File-Descriptor Pipeline
// ============================================================================

#[no_mangle]
pub unsafe extern "C" fn Java_com_erica_secureeditor_crypto_EricaNativeBridge_nativePackImagePayload(
    env: JniEnv,
    _cls: JObject,
    image_bytes: JByteArray,
    extension: JString,
    status_out: JIntArray,
) -> JByteArray {
    catch_unwind(|| {
        let Some(img) = read_jbyte_array(env, image_bytes) else {
            set_int_at(env, status_out, 0, STATUS_INVALID);
            return make_jbyte_array(env, &[]);
        };
        let Some(ext) = read_jstring(env, extension) else {
            set_int_at(env, status_out, 0, STATUS_INVALID);
            return make_jbyte_array(env, &[]);
        };
        match pack_image_payload(&img, &ext) {
            Ok(packed) => {
                set_int_at(env, status_out, 0, STATUS_OK);
                make_jbyte_array(env, &packed)
            }
            Err(code) => {
                set_int_at(env, status_out, 0, map_code(code));
                make_jbyte_array(env, &[])
            }
        }
    })
    .unwrap_or_else(|_| {
        set_int_at(env, status_out, 0, STATUS_PANIC);
        make_jbyte_array(env, &[])
    })
}

/// Inspect the first 8 bytes of `fd` without loading the file.
/// Returns: `-1` = I/O error, `0` = empty file, `1` = Password Mode, `2` = Organization Mode.
#[no_mangle]
pub unsafe extern "C" fn Java_com_erica_secureeditor_crypto_EricaNativeBridge_nativeInspectFdHeader(
    _env: JniEnv,
    _cls: JObject,
    fd: JInt,
) -> JInt {
    catch_unwind(|| match inspect_fd_header(fd) {
        Ok((true, _)) => 0,
        Ok((false, false)) => 1,
        Ok((false, true)) => 2,
        Err(_) => -1,
    })
    .unwrap_or(-1)
}

/// Cross-mode overwrite guard directly on an Android SAF file descriptor.
#[no_mangle]
pub unsafe extern "C" fn Java_com_erica_secureeditor_crypto_EricaNativeBridge_nativeVerifyDestinationFd(
    env: JniEnv,
    _cls: JObject,
    fd: JInt,
    target_mode: JInt,
    tokens_or_null: JByteArray,
) -> JInt {
    catch_unwind(|| {
        let tokens = if tokens_or_null.is_null() {
            None
        } else {
            match read_jbyte_array(env, tokens_or_null) {
                Some(t) => Some(t),
                None => return STATUS_INVALID,
            }
        };
        match verify_destination_fd(fd, target_mode as u32, tokens.as_deref().map(Vec::as_slice)) {
            Ok(()) => STATUS_OK,
            Err(code) => map_code(code),
        }
    })
    .unwrap_or(STATUS_PANIC)
}

/// Fused document save: wrap HTML -> encrypt in-place -> write directly to `dest_fd`.
/// Zero ciphertext bytes touch the JVM heap!
#[no_mangle]
pub unsafe extern "C" fn Java_com_erica_secureeditor_crypto_EricaNativeBridge_nativeSaveDocumentToFd(
    env: JniEnv,
    _cls: JObject,
    mode: JInt,
    secret_bytes: JByteArray,
    body_html: JString,
    dest_fd: JInt,
) -> JInt {
    catch_unwind(|| {
        let Some(secret) = read_jbyte_array(env, secret_bytes) else {
            return STATUS_INVALID;
        };
        let Some(body) = read_jstring(env, body_html) else {
            return STATUS_INVALID;
        };
        let wrapped = Zeroizing::new(wrap_erica_document_html(&body));
        let encrypted = match mode as u32 {
            MODE_PASSWORD => encrypt_password_bytes(&secret, wrapped.as_bytes()),
            MODE_ORGANIZATION => org_encrypt(&secret, wrapped.as_bytes()).map(|z| z.to_vec()),
            _ => Err(INVALID),
        };
        let encrypted = match encrypted {
            Ok(data) => data,
            Err(code) => return map_code(code),
        };
        match write_fd_all(dest_fd, &encrypted) {
            Ok(()) => STATUS_OK,
            Err(code) => map_code(code),
        }
    })
    .unwrap_or(STATUS_PANIC)
}

/// Fused document open: read `src_fd` -> decrypt in-place -> sanitize for editor -> analyze words.
/// `out_meta` (length >= 3) receives `[status, wordCount, hasContent (0|1)]`.
/// Returns sanitized body HTML `String` (or empty string on failure).
#[no_mangle]
pub unsafe extern "C" fn Java_com_erica_secureeditor_crypto_EricaNativeBridge_nativeOpenDocumentFromFd(
    env: JniEnv,
    _cls: JObject,
    mode: JInt,
    secret_bytes: JByteArray,
    src_fd: JInt,
    out_meta: JIntArray,
) -> JString {
    catch_unwind(|| {
        let Some(secret) = read_jbyte_array(env, secret_bytes) else {
            set_int_at(env, out_meta, 0, STATUS_INVALID);
            return make_jstring(env, "");
        };
        let mut raw_cipher = match read_fd_all(src_fd) {
            Ok(b) => b,
            Err(code) => {
                set_int_at(env, out_meta, 0, map_code(code));
                return make_jstring(env, "");
            }
        };
        let plain_range = match mode as u32 {
            MODE_PASSWORD => decrypt_password_in_place(&secret, &mut raw_cipher),
            MODE_ORGANIZATION => org_decrypt_in_place(&secret, &mut raw_cipher),
            _ => Err(INVALID),
        };
        let plain_range = match plain_range {
            Ok(r) => r,
            Err(code) => {
                set_int_at(env, out_meta, 0, map_code(code));
                return make_jstring(env, "");
            }
        };
        let Ok(raw_html) = std::str::from_utf8(&raw_cipher[plain_range]) else {
            set_int_at(env, out_meta, 0, map_code(ENVELOPE));
            return make_jstring(env, "");
        };
        let sanitized = sanitize_for_editor(raw_html);
        let (words, has_content) = analyze_html(&sanitized);
        set_int_at(env, out_meta, 0, STATUS_OK);
        set_int_at(env, out_meta, 1, words.min(JInt::MAX as usize) as JInt);
        set_int_at(env, out_meta, 2, JInt::from(has_content));
        make_jstring(env, &sanitized)
    })
    .unwrap_or_else(|_| {
        set_int_at(env, out_meta, 0, STATUS_PANIC);
        make_jstring(env, "")
    })
}

/// Fused single-buffer FD-to-FD `.eimg` image encryption. Zero image bytes on JVM heap!
#[no_mangle]
pub unsafe extern "C" fn Java_com_erica_secureeditor_crypto_EricaNativeBridge_nativeEncryptImageFd(
    env: JniEnv,
    _cls: JObject,
    mode: JInt,
    secret_bytes: JByteArray,
    extension: JString,
    src_fd: JInt,
    dest_fd: JInt,
) -> JInt {
    catch_unwind(|| {
        let Some(secret) = read_jbyte_array(env, secret_bytes) else {
            return STATUS_INVALID;
        };
        let Some(ext) = read_jstring(env, extension) else {
            return STATUS_INVALID;
        };
        match encrypt_image_fd(mode as u32, &secret, &ext, src_fd, dest_fd) {
            Ok(()) => STATUS_OK,
            Err(code) => map_code(code),
        }
    })
    .unwrap_or(STATUS_PANIC)
}

/// Fused single-buffer FD-to-private-file `.eimg` image decryption.
/// Returns the extracted extension (e.g. `.png`) while writing image bytes directly to `dest_path`.
#[no_mangle]
pub unsafe extern "C" fn Java_com_erica_secureeditor_crypto_EricaNativeBridge_nativeDecryptImageFdToFile(
    env: JniEnv,
    _cls: JObject,
    mode: JInt,
    secret_bytes: JByteArray,
    src_fd: JInt,
    dest_path: JString,
    status_out: JIntArray,
) -> JString {
    catch_unwind(|| {
        let Some(secret) = read_jbyte_array(env, secret_bytes) else {
            set_int_at(env, status_out, 0, STATUS_INVALID);
            return make_jstring(env, "");
        };
        let Some(path) = read_jstring(env, dest_path) else {
            set_int_at(env, status_out, 0, STATUS_INVALID);
            return make_jstring(env, "");
        };
        match decrypt_image_fd_to_file(mode as u32, &secret, src_fd, Path::new(&path)) {
            Ok(ext) => {
                set_int_at(env, status_out, 0, STATUS_OK);
                make_jstring(env, &ext)
            }
            Err(code) => {
                set_int_at(env, status_out, 0, map_code(code));
                make_jstring(env, "")
            }
        }
    })
    .unwrap_or_else(|_| {
        set_int_at(env, status_out, 0, STATUS_PANIC);
        make_jstring(env, "")
    })
}

/// Stream a private temp file into a SAF `dest_fd` in 64 KB stack chunks and remove the temp file.
#[no_mangle]
pub unsafe extern "C" fn Java_com_erica_secureeditor_crypto_EricaNativeBridge_nativeCopyFileToFdAndRemove(
    env: JniEnv,
    _cls: JObject,
    src_path: JString,
    dest_fd: JInt,
) -> JInt {
    catch_unwind(|| {
        let Some(path) = read_jstring(env, src_path) else {
            return STATUS_INVALID;
        };
        match copy_file_to_fd_and_remove(Path::new(&path), dest_fd) {
            Ok(()) => STATUS_OK,
            Err(code) => map_code(code),
        }
    })
    .unwrap_or(STATUS_PANIC)
}

/// Fallback byte-array image unpack helper (returns extension string + writes payload slice).
#[no_mangle]
pub unsafe extern "C" fn Java_com_erica_secureeditor_crypto_EricaNativeBridge_nativeUnpackImageHeader(
    env: JniEnv,
    _cls: JObject,
    payload: JByteArray,
    out_meta: JIntArray,
) -> JString {
    catch_unwind(|| {
        let Some(buf) = read_jbyte_array(env, payload) else {
            set_int_at(env, out_meta, 0, STATUS_INVALID);
            return make_jstring(env, "");
        };
        match parse_image_header(&buf) {
            Ok((ext, data_start)) => {
                set_int_at(env, out_meta, 0, STATUS_OK);
                set_int_at(env, out_meta, 1, data_start as JInt);
                make_jstring(env, &ext)
            }
            Err(code) => {
                set_int_at(env, out_meta, 0, map_code(code));
                make_jstring(env, "")
            }
        }
    })
    .unwrap_or_else(|_| {
        set_int_at(env, out_meta, 0, STATUS_PANIC);
        make_jstring(env, "")
    })
}

// ============================================================================
// 4. Native Rust Recovery Snapshot Engine
// ============================================================================

#[no_mangle]
pub unsafe extern "C" fn Java_com_erica_secureeditor_crypto_EricaNativeBridge_nativeSaveRecoveryFile(
    env: JniEnv,
    _cls: JObject,
    path: JString,
    key_bytes: JByteArray,
    packed_tabs: JByteArray,
) -> JInt {
    catch_unwind(|| {
        let Some(path_str) = read_jstring(env, path) else {
            return STATUS_INVALID;
        };
        let Some(key) = read_jbyte_array(env, key_bytes) else {
            return STATUS_INVALID;
        };
        let Some(bin) = read_jbyte_array(env, packed_tabs) else {
            return STATUS_INVALID;
        };
        let tabs = match decode_tabs_binary(&bin) {
            Ok(t) => t,
            Err(code) => return map_code(code),
        };
        match save_recovery_file(Path::new(&path_str), &key, &tabs) {
            Ok(()) => OK as JInt,
            Err(code) => map_code(code),
        }
    })
    .unwrap_or(STATUS_PANIC)
}

#[no_mangle]
pub unsafe extern "C" fn Java_com_erica_secureeditor_crypto_EricaNativeBridge_nativeLoadRecoveryFile(
    env: JniEnv,
    _cls: JObject,
    path: JString,
    key_bytes: JByteArray,
    status_out: JIntArray,
) -> JByteArray {
    catch_unwind(|| {
        let Some(path_str) = read_jstring(env, path) else {
            set_int_at(env, status_out, 0, STATUS_INVALID);
            return make_jbyte_array(env, &[]);
        };
        let Some(key) = read_jbyte_array(env, key_bytes) else {
            set_int_at(env, status_out, 0, STATUS_INVALID);
            return make_jbyte_array(env, &[]);
        };
        match load_recovery_file(Path::new(&path_str), &key) {
            Ok(tabs) => {
                set_int_at(env, status_out, 0, STATUS_OK);
                let encoded = encode_tabs_binary(&tabs);
                make_jbyte_array(env, &encoded)
            }
            Err(code) => {
                set_int_at(env, status_out, 0, map_code(code));
                make_jbyte_array(env, &[])
            }
        }
    })
    .unwrap_or_else(|_| {
        set_int_at(env, status_out, 0, STATUS_PANIC);
        make_jbyte_array(env, &[])
    })
}
