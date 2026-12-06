"""Small, typed interface to the required Windows Rust storage library.

Storage payloads, password-mode cryptography, SHA-256 digests, password
strength scoring, and UTF-16 word-count buffers cross this seam. Organization
encryption uses the Rust exports bound by erica_organization. No Python write
or crypto fallback bypasses native guarantees.
"""

import ctypes
import os
from pathlib import Path
import sys


class CryptoIntegrityError(ValueError):
    """Raised when native password-mode authentication or padding verification fails."""


_library = None


def _native():
    global _library
    if _library is None:
        if sys.platform != "win32":
            raise OSError("The Erica Rust storage module requires Windows.")
        directory = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
        path = directory / "erica_storage.dll"
        try:
            library = ctypes.CDLL(str(path))
        except OSError as exc:
            raise OSError(f"Cannot load Rust storage module at {path}. Run build_native.ps1 first.") from exc
        library.erica_storage_abi_version.argtypes = []
        library.erica_storage_abi_version.restype = ctypes.c_uint32
        library.erica_validate_encrypted.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        library.erica_validate_encrypted.restype = ctypes.c_int32
        library.erica_atomic_write.argtypes = [ctypes.POINTER(ctypes.c_uint16), ctypes.c_size_t,
                                              ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int32]
        library.erica_atomic_write.restype = ctypes.c_uint32
        if library.erica_storage_abi_version() != 1:
            raise OSError("Incompatible Rust storage module; rebuild with build_native.ps1.")
        try:
            counter = library.erica_count_words_utf16
            crypto_abi = library.erica_crypto_abi_version
            crypto_free = library.erica_crypto_free
            derive = library.erica_password_derive_key
            hmac_fn = library.erica_password_hmac_sha256
            sha_fn = library.erica_sha256
            enc_fn = library.erica_password_encrypt
            dec_fn = library.erica_password_decrypt
            strength_fn = library.erica_password_strength_utf8
        except AttributeError as exc:
            raise OSError("Rust storage module lacks required native exports; rebuild with build_native.ps1.") from exc
        counter.argtypes = [ctypes.POINTER(ctypes.c_uint16), ctypes.c_size_t]
        counter.restype = ctypes.c_size_t
        crypto_abi.argtypes = []
        crypto_abi.restype = ctypes.c_uint32
        if crypto_abi() != 1:
            raise OSError("Incompatible Rust crypto ABI; rebuild with build_native.ps1.")
        crypto_free.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        crypto_free.restype = None
        derive.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p]
        derive.restype = ctypes.c_uint32
        hmac_fn.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p]
        hmac_fn.restype = ctypes.c_uint32
        sha_fn.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p]
        sha_fn.restype = ctypes.c_uint32
        enc_fn.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t,
                           ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_size_t)]
        enc_fn.restype = ctypes.c_uint32
        dec_fn.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t,
                           ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_size_t)]
        dec_fn.restype = ctypes.c_uint32
        strength_fn.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        strength_fn.restype = ctypes.c_uint32
        _library = library
    return _library


def crypto_backend_version():
    return _native().erica_crypto_abi_version()


def _encode_password(password):
    if not isinstance(password, str):
        raise TypeError("Password must be str.")
    return password.encode("utf-8")


def _call_crypto_alloc(fn, password_bytes, payload_bytes):
    library = _native()
    out_ptr = ctypes.c_void_p()
    out_len = ctypes.c_size_t()
    status = fn(
        password_bytes,
        len(password_bytes),
        payload_bytes,
        len(payload_bytes),
        ctypes.byref(out_ptr),
        ctypes.byref(out_len),
    )
    try:
        if status == 0:
            if out_len.value == 0:
                return b""
            if not out_ptr.value:
                raise OSError("Native crypto returned null for non-empty output.")
            return ctypes.string_at(out_ptr.value, out_len.value)
        if status == 2:
            raise ValueError("Invalid encrypted file layout (minimum 80 bytes and aligned ciphertext required).")
        if status == 3:
            raise CryptoIntegrityError("Integrity check failed.")
        if status == 1:
            raise ValueError("Invalid cryptographic input.")
        raise OSError(f"Native crypto operation failed with status {status}.")
    finally:
        if out_ptr.value:
            library.erica_crypto_free(out_ptr.value, out_len.value)


def derive_key_native(password, salt):
    pw = _encode_password(password)
    _require_bytes(salt)
    out = (ctypes.c_ubyte * 32)()
    status = _native().erica_password_derive_key(pw, len(pw), salt, len(salt), out)
    if status != 0:
        raise OSError(f"Native key derivation failed with status {status}.")
    return bytes(out)


def hmac_sha256_native(key, data):
    _require_bytes(key)
    _require_bytes(data)
    out = (ctypes.c_ubyte * 32)()
    status = _native().erica_password_hmac_sha256(key, len(key), data, len(data), out)
    if status != 0:
        raise OSError(f"Native HMAC-SHA256 failed with status {status}.")
    return bytes(out)


def sha256_native(data):
    _require_bytes(data)
    out = (ctypes.c_ubyte * 32)()
    status = _native().erica_sha256(data, len(data), out)
    if status != 0:
        raise OSError(f"Native SHA-256 failed with status {status}.")
    return bytes(out)


def encrypt_password_bytes(raw, password):
    _require_bytes(raw)
    pw = _encode_password(password)
    return _call_crypto_alloc(_native().erica_password_encrypt, pw, raw)


def decrypt_password_bytes(data, password):
    _require_bytes(data)
    pw = _encode_password(password)
    return _call_crypto_alloc(_native().erica_password_decrypt, pw, data)


def password_strength(password):
    pw = _encode_password(password)
    return int(_native().erica_password_strength_utf8(pw, len(pw)))


def backend_version():
    return _native().erica_storage_abi_version()


def count_words(text):
    """Return len(text.split()) using native UTF-16 scanning without word lists.

    Accepts str, including embedded NUL and lone surrogates. A copied buffer
    remains live throughout the call; no CPython string-layout assumptions.
    """
    if not isinstance(text, str):
        raise TypeError("Word-count text must be str.")
    encoded = text.encode("utf-16-le", errors="surrogatepass")
    units = (ctypes.c_uint16 * (len(encoded) // 2)).from_buffer_copy(encoded)
    return _native().erica_count_words_utf16(units, len(units))


def _require_bytes(data):
    if not isinstance(data, bytes):
        raise TypeError("Storage payload must be bytes.")


def validate_encrypted(data):
    """Check legacy envelope structure, not password validity or authenticity."""
    _require_bytes(data)
    if _native().erica_validate_encrypted(data, len(data)) != 0:
        raise ValueError("Invalid encrypted file layout (minimum 80 bytes and aligned ciphertext required).")


def atomic_write(path, data, *, read_only=False, encrypted=False):
    """Replace a file using a synchronized same-directory native temporary file.

    Parent directory must already exist and be trusted. Failure before replacement
    leaves original bytes intact. Existing DACL policy/protection is copied to
    the empty temp before writing. Other metadata (owner, audit policy, streams)
    is not preserved. This does not authenticate bytes or guarantee power-loss recovery.
    """
    _require_bytes(data)
    path = os.fsdecode(os.fspath(path))
    if not path or "\0" in path:
        raise ValueError("A nonempty path without NUL characters is required.")
    absolute = os.path.abspath(path)
    encoded = absolute.encode("utf-16-le")
    units = (ctypes.c_uint16 * (len(encoded) // 2)).from_buffer_copy(encoded)
    if encrypted:
        validate_encrypted(data)
    code = _native().erica_atomic_write(units, len(units), data, len(data), int(bool(read_only)))
    if code:
        error = ctypes.WinError(code)
        error.filename = absolute
        raise error