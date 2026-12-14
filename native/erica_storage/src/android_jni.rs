//! Minimal zero-dependency JNI bridge for Android (`com.erica.secureeditor.crypto.EricaNativeBridge`).
//!
//! Uses standard JNI function table indices verified against Android NDK `jni.h`:
//! - 171: GetArrayLength
//! - 176: NewByteArray
//! - 200: GetByteArrayRegion
//! - 208: SetByteArrayRegion
//!
//! All byte-returning calls return `[status_u8, payload...]` so Kotlin can translate
//! native status codes cleanly without allocating JNI exception classes.

use std::ffi::c_void;
use std::panic::catch_unwind;
use std::ptr;
use zeroize::Zeroizing;

use crate::crypto::{
    erica_crypto_free, erica_password_decrypt, erica_password_encrypt, erica_password_strength_utf8,
};
use crate::erica_count_words_utf16;
use crate::organization::{erica_org_call, erica_org_free};

type JniEnv = *const *const *const c_void;
type JObject = *mut c_void;
type JByteArray = *mut c_void;
type JSize = i32;
type JInt = i32;
type JLong = i64;
type JByte = i8;

const IDX_GET_ARRAY_LENGTH: usize = 171;
const IDX_NEW_BYTE_ARRAY: usize = 176;
const IDX_GET_BYTE_ARRAY_REGION: usize = 200;
const IDX_SET_BYTE_ARRAY_REGION: usize = 208;

const STATUS_OK: u8 = 0;
const STATUS_INVALID: u8 = 1;
const STATUS_PANIC: u8 = 255;

type GetArrayLengthFn = unsafe extern "C" fn(JniEnv, JByteArray) -> JSize;
type NewByteArrayFn = unsafe extern "C" fn(JniEnv, JSize) -> JByteArray;
type GetByteArrayRegionFn = unsafe extern "C" fn(JniEnv, JByteArray, JSize, JSize, *mut JByte);
type SetByteArrayRegionFn = unsafe extern "C" fn(JniEnv, JByteArray, JSize, JSize, *const JByte);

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

unsafe fn make_status_response(env: JniEnv, status: u8, payload: &[u8]) -> JByteArray {
    let total_len = match payload.len().checked_add(1).and_then(|n| JSize::try_from(n).ok()) {
        Some(n) => n,
        None => return ptr::null_mut(),
    };
    let Some(new_arr): Option<NewByteArrayFn> = jni_fn(env, IDX_NEW_BYTE_ARRAY) else {
        return ptr::null_mut();
    };
    let Some(set_region): Option<SetByteArrayRegionFn> = jni_fn(env, IDX_SET_BYTE_ARRAY_REGION)
    else {
        return ptr::null_mut();
    };
    let result = new_arr(env, total_len);
    if result.is_null() {
        return ptr::null_mut();
    }
    let status_byte = status as JByte;
    set_region(env, result, 0, 1, &status_byte);
    if !payload.is_empty() {
        set_region(
            env,
            result,
            1,
            payload.len() as JSize,
            payload.as_ptr() as *const JByte,
        );
    }
    result
}

fn clamp_status(code: u32) -> u8 {
    if code <= 254 {
        code as u8
    } else {
        STATUS_PANIC
    }
}

#[no_mangle]
pub unsafe extern "C" fn Java_com_erica_secureeditor_crypto_EricaNativeBridge_nativePasswordEncrypt(
    env: JniEnv,
    _cls: JObject,
    password_bytes: JByteArray,
    plain_bytes: JByteArray,
) -> JByteArray {
    catch_unwind(|| {
        let Some(password) = read_jbyte_array(env, password_bytes) else {
            return make_status_response(env, STATUS_INVALID, &[]);
        };
        let Some(plain) = read_jbyte_array(env, plain_bytes) else {
            return make_status_response(env, STATUS_INVALID, &[]);
        };
        let mut out_ptr: *mut u8 = ptr::null_mut();
        let mut out_len: usize = 0;
        let code = erica_password_encrypt(
            password.as_ptr(),
            password.len(),
            plain.as_ptr(),
            plain.len(),
            &mut out_ptr,
            &mut out_len,
        );
        let resp = if code == 0 && (out_len == 0 || !out_ptr.is_null()) {
            let slice = if out_len == 0 {
                &[]
            } else {
                std::slice::from_raw_parts(out_ptr, out_len)
            };
            make_status_response(env, STATUS_OK, slice)
        } else {
            make_status_response(env, clamp_status(code), &[])
        };
        if !out_ptr.is_null() {
            erica_crypto_free(out_ptr, out_len);
        }
        resp
    })
    .unwrap_or_else(|_| make_status_response(env, STATUS_PANIC, &[]))
}

#[no_mangle]
pub unsafe extern "C" fn Java_com_erica_secureeditor_crypto_EricaNativeBridge_nativePasswordDecrypt(
    env: JniEnv,
    _cls: JObject,
    password_bytes: JByteArray,
    cipher_bytes: JByteArray,
) -> JByteArray {
    catch_unwind(|| {
        let Some(password) = read_jbyte_array(env, password_bytes) else {
            return make_status_response(env, STATUS_INVALID, &[]);
        };
        let Some(cipher) = read_jbyte_array(env, cipher_bytes) else {
            return make_status_response(env, STATUS_INVALID, &[]);
        };
        let mut out_ptr: *mut u8 = ptr::null_mut();
        let mut out_len: usize = 0;
        let code = erica_password_decrypt(
            password.as_ptr(),
            password.len(),
            cipher.as_ptr(),
            cipher.len(),
            &mut out_ptr,
            &mut out_len,
        );
        let resp = if code == 0 && (out_len == 0 || !out_ptr.is_null()) {
            let slice = if out_len == 0 {
                &[]
            } else {
                std::slice::from_raw_parts(out_ptr, out_len)
            };
            make_status_response(env, STATUS_OK, slice)
        } else {
            make_status_response(env, clamp_status(code), &[])
        };
        if !out_ptr.is_null() {
            erica_crypto_free(out_ptr, out_len);
        }
        resp
    })
    .unwrap_or_else(|_| make_status_response(env, STATUS_PANIC, &[]))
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
        erica_password_strength_utf8(password.as_ptr(), password.len()) as JInt
    })
    .unwrap_or(0)
}

#[no_mangle]
pub unsafe extern "C" fn Java_com_erica_secureeditor_crypto_EricaNativeBridge_nativeOrgCall(
    env: JniEnv,
    _cls: JObject,
    op: JInt,
    payload_bytes: JByteArray,
) -> JByteArray {
    catch_unwind(|| {
        if op < 0 {
            return make_status_response(env, STATUS_INVALID, &[]);
        }
        let payload = if payload_bytes.is_null() {
            Zeroizing::new(Vec::new())
        } else {
            match read_jbyte_array(env, payload_bytes) {
                Some(buf) => buf,
                None => return make_status_response(env, STATUS_INVALID, &[]),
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
            let slice = if out_len == 0 {
                &[]
            } else {
                std::slice::from_raw_parts(out_ptr, out_len)
            };
            make_status_response(env, STATUS_OK, slice)
        } else {
            make_status_response(env, clamp_status(code), &[])
        };
        if !out_ptr.is_null() {
            erica_org_free(out_ptr, out_len);
        }
        resp
    })
    .unwrap_or_else(|_| make_status_response(env, STATUS_PANIC, &[]))
}

#[no_mangle]
pub unsafe extern "C" fn Java_com_erica_secureeditor_crypto_EricaNativeBridge_nativeCountWordsUtf16(
    env: JniEnv,
    _cls: JObject,
    utf16_le_bytes: JByteArray,
) -> JLong {
    catch_unwind(|| {
        let Some(bytes) = read_jbyte_array(env, utf16_le_bytes) else {
            return 0;
        };
        if bytes.len() < 2 || bytes.len() % 2 != 0 {
            return 0;
        }
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        erica_count_words_utf16(units.as_ptr(), units.len()) as JLong
    })
    .unwrap_or(0)
}
