package com.erica.secureeditor.crypto

/**
 * Direct JNI bridge into `liberica_storage.so`, built from `native/erica_storage`.
 *
 * Every byte-returning native method returns `[status_u8, ...payload]`:
 * - `0` = OK
 * - `1` = Invalid input
 * - `2` = Invalid envelope / unsupported file layout
 * - `3` = Integrity / authentication failure (wrong password/tokens or tampered file)
 * - `4` = Platform secret protection error
 * - `5` = System / RNG / crypto internal error
 * - `6` = Protection mode mismatch
 * - `7` = I/O error
 */
object EricaNativeBridge {
    init {
        System.loadLibrary("erica_storage")
    }

    external fun nativePasswordEncrypt(passwordUtf8: ByteArray, plainBytes: ByteArray): ByteArray
    external fun nativePasswordDecrypt(passwordUtf8: ByteArray, cipherBytes: ByteArray): ByteArray
    external fun nativePasswordStrength(passwordUtf8: ByteArray): Int
    external fun nativeOrgCall(op: Int, payload: ByteArray): ByteArray
    external fun nativeCountWordsUtf16(utf16LeBytes: ByteArray): Long
}
