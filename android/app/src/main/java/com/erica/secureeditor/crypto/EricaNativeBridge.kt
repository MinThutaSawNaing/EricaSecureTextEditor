package com.erica.secureeditor.crypto

/**
 * Direct JNI bridge into `liberica_storage.so`, built from `native/erica_storage`.
 *
 * All native operations write their status code into `statusOut[0]` (or return it directly):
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
    val isLoaded: Boolean = try {
        System.loadLibrary("erica_storage")
        true
    } catch (_: UnsatisfiedLinkError) {
        // Host JVM unit tests run without Android ELF `.so` libraries.
        false
    }

    // --- Crypto & Organization ---
    external fun nativePasswordEncrypt(
        passwordUtf8: ByteArray,
        plainBytes: ByteArray,
        statusOut: IntArray
    ): ByteArray

    external fun nativePasswordDecrypt(
        passwordUtf8: ByteArray,
        cipherBytes: ByteArray,
        statusOut: IntArray
    ): ByteArray

    external fun nativePasswordStrength(passwordUtf8: ByteArray): Int

    external fun nativeOrgCall(
        op: Int,
        payload: ByteArray,
        statusOut: IntArray
    ): ByteArray

    external fun nativeOrgEncrypt(
        tokens32: ByteArray,
        plainBytes: ByteArray,
        statusOut: IntArray
    ): ByteArray

    external fun nativeOrgDecrypt(
        tokens32: ByteArray,
        cipherBytes: ByteArray,
        statusOut: IntArray
    ): ByteArray

    external fun nativeIsOrgData(data: ByteArray): Boolean

    // --- Word Count & HTML Engine ---
    external fun nativeCountWordsString(text: String): Int
    external fun nativeLooksLikeHtml(text: String): Boolean
    external fun nativeIsSafeExternalUrl(url: String): Boolean
    external fun nativeSanitizeForEditor(raw: String): String
    external fun nativeWrapEricaDocumentHtml(bodyHtml: String): String
    external fun nativeHtmlToPlainText(raw: String): String
    external fun nativePlainTextToEricaHtml(text: String): String
    external fun nativeEscapeHtml(text: String): String
    external fun nativeUnescapeHtmlEntities(text: String): String

    /** Packed positive Long: bit 62 = hasContent, lower 62 bits = wordCount. */
    external fun nativeAnalyzeHtml(html: String): Long

    // --- Image Framing & Direct Android SAF File-Descriptor Pipeline ---
    external fun nativePackImagePayload(
        imageBytes: ByteArray,
        extension: String,
        statusOut: IntArray
    ): ByteArray

    external fun nativeUnpackImageHeader(
        payload: ByteArray,
        outMeta: IntArray
    ): String

    /** Returns -1 on I/O error, 0 if empty, 1 if Password Mode, 2 if Organization Mode. */
    external fun nativeInspectFdHeader(fd: Int): Int

    external fun nativeVerifyDestinationFd(
        fd: Int,
        targetMode: Int,
        tokensOrNull: ByteArray?
    ): Int

    external fun nativeSaveDocumentToFd(
        mode: Int,
        secretUtf8: ByteArray,
        bodyHtml: String,
        destFd: Int
    ): Int

    /**
     * Reads, decrypts in-place, sanitizes for editor, and analyzes words in one Rust call.
     * `outMeta` (length >= 3) receives `[status, wordCount, hasContent (0|1)]`.
     */
    external fun nativeOpenDocumentFromFd(
        mode: Int,
        secretUtf8: ByteArray,
        srcFd: Int,
        outMeta: IntArray
    ): String

    external fun nativeEncryptImageFd(
        mode: Int,
        secretUtf8: ByteArray,
        extension: String,
        srcFd: Int,
        destFd: Int
    ): Int

    external fun nativeDecryptImageFdToFile(
        mode: Int,
        secretUtf8: ByteArray,
        srcFd: Int,
        destPath: String,
        statusOut: IntArray
    ): String

    external fun nativeCopyFileToFdAndRemove(
        srcPath: String,
        destFd: Int
    ): Int

    // --- Recovery Snapshot Engine ---
    external fun nativeSaveRecoveryFile(
        path: String,
        keyUtf8: ByteArray,
        packedTabs: ByteArray
    ): Int

    external fun nativeLoadRecoveryFile(
        path: String,
        keyUtf8: ByteArray,
        statusOut: IntArray
    ): ByteArray
}
