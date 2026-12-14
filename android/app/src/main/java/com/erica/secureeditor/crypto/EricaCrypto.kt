package com.erica.secureeditor.crypto

import java.io.IOException
import java.nio.charset.StandardCharsets

class CryptoIntegrityException(message: String) : Exception(message)
class InvalidFileFormatException(message: String) : Exception(message)
class ProtectionModeMismatchException(message: String) : Exception(message)

data class OrganizationTokenPair(
    val token1: String,
    val token2: String
)

data class EncryptedImagePayload(
    val extension: String,
    val imageBytes: ByteArray
)

data class OpenedNativeDocument(
    val sanitizedBodyHtml: String,
    val wordCount: Int,
    val hasContent: Boolean
)

/**
 * Thin zero-copy Kotlin wrapper around Erica's Rust cryptographic, HTML, image, and I/O engine.
 * Guarantees wire-level compatibility with Windows `.erica`, `.enc`, and `.eimg` files.
 */
object EricaCrypto {
    private const val OP_VALIDATE_TOKENS = 1
    private const val OP_CHECK_VALUE = 2
    private const val OP_VALIDATE_CHECKS = 3
    private const val OP_GENERATE_TOKENS = 4

    const val MODE_PASSWORD = 0
    const val MODE_ORGANIZATION = 1

    private val IMAGE_MAGIC = "ERICAIMG1".toByteArray(StandardCharsets.US_ASCII)

    fun encryptPasswordBytes(plain: ByteArray, password: String): ByteArray {
        val pwBytes = password.toByteArray(StandardCharsets.UTF_8)
        val status = IntArray(1)
        return try {
            val result = EricaNativeBridge.nativePasswordEncrypt(pwBytes, plain, status)
            checkStatus(status[0], isOrg = false)
            result
        } finally {
            pwBytes.fill(0)
        }
    }

    fun decryptPasswordBytes(cipher: ByteArray, password: String): ByteArray {
        val pwBytes = password.toByteArray(StandardCharsets.UTF_8)
        val status = IntArray(1)
        return try {
            val result = EricaNativeBridge.nativePasswordDecrypt(pwBytes, cipher, status)
            checkStatus(status[0], isOrg = false)
            result
        } finally {
            pwBytes.fill(0)
        }
    }

    fun encryptPasswordText(html: String, password: String): ByteArray =
        encryptPasswordBytes(html.toByteArray(StandardCharsets.UTF_8), password)

    fun decryptPasswordText(cipher: ByteArray, password: String): String =
        String(decryptPasswordBytes(cipher, password), StandardCharsets.UTF_8)

    /** Returns a score from 0 to 100 (steps of 20) matching Erica's Rust password strength scorer. */
    fun passwordStrength(password: String): Int {
        val pwBytes = password.toByteArray(StandardCharsets.UTF_8)
        return try {
            EricaNativeBridge.nativePasswordStrength(pwBytes)
        } finally {
            pwBytes.fill(0)
        }
    }

    fun isOrganizationData(data: ByteArray): Boolean {
        if (data.size < 8) return false
        return if (EricaNativeBridge.isLoaded) {
            EricaNativeBridge.nativeIsOrgData(data)
        } else {
            data[0] == 'E'.code.toByte() &&
                data[1] == 'R'.code.toByte() &&
                data[2] == 'I'.code.toByte() &&
                data[3] == 'C'.code.toByte() &&
                data[4] == 'A'.code.toByte() &&
                data[5] == 'O'.code.toByte() &&
                data[6] == 'R'.code.toByte() &&
                data[7] == 'G'.code.toByte()
        }
    }

    fun generateOrganizationTokens(): OrganizationTokenPair {
        val status = IntArray(1)
        val raw = EricaNativeBridge.nativeOrgCall(OP_GENERATE_TOKENS, ByteArray(0), status)
        checkStatus(status[0], isOrg = true)
        return try {
            parseTokenPair(raw)
        } finally {
            raw.fill(0)
        }
    }

    fun validateOrganizationTokens(token1: String, token2: String): OrganizationTokenPair {
        val payload = encodeTokenPair(token1, token2)
        val status = IntArray(1)
        return try {
            val raw = EricaNativeBridge.nativeOrgCall(OP_VALIDATE_TOKENS, payload, status)
            checkStatus(status[0], isOrg = true)
            try {
                parseTokenPair(raw)
            } finally {
                raw.fill(0)
            }
        } finally {
            payload.fill(0)
        }
    }

    fun tokenCheckValue(token: String): String {
        val bytes = encodeAsciiFixed(token, 16)
        val status = IntArray(1)
        return try {
            val raw = EricaNativeBridge.nativeOrgCall(OP_CHECK_VALUE, bytes, status)
            checkStatus(status[0], isOrg = true)
            String(raw, StandardCharsets.US_ASCII)
        } finally {
            bytes.fill(0)
        }
    }

    fun validateOrganizationChecks(
        token1: String,
        check1: String,
        token2: String,
        check2: String
    ): OrganizationTokenPair {
        val pair = encodeTokenPair(token1, token2)
        val c1 = encodeAsciiFixed(check1, 5)
        val c2 = encodeAsciiFixed(check2, 5)
        val payload = ByteArray(42)
        System.arraycopy(pair, 0, payload, 0, 32)
        System.arraycopy(c1, 0, payload, 32, 5)
        System.arraycopy(c2, 0, payload, 37, 5)
        pair.fill(0)
        val status = IntArray(1)
        return try {
            val raw = EricaNativeBridge.nativeOrgCall(OP_VALIDATE_CHECKS, payload, status)
            checkStatus(status[0], isOrg = true)
            try {
                parseTokenPair(raw)
            } finally {
                raw.fill(0)
            }
        } finally {
            payload.fill(0)
        }
    }

    fun encryptOrganizationBytes(plain: ByteArray, tokens: OrganizationTokenPair): ByteArray {
        val pair = encodeTokenPair(tokens.token1, tokens.token2)
        val status = IntArray(1)
        return try {
            val result = EricaNativeBridge.nativeOrgEncrypt(pair, plain, status)
            checkStatus(status[0], isOrg = true)
            result
        } finally {
            pair.fill(0)
        }
    }

    fun decryptOrganizationBytes(cipher: ByteArray, tokens: OrganizationTokenPair): ByteArray {
        val pair = encodeTokenPair(tokens.token1, tokens.token2)
        val status = IntArray(1)
        return try {
            val result = EricaNativeBridge.nativeOrgDecrypt(pair, cipher, status)
            checkStatus(status[0], isOrg = true)
            result
        } finally {
            pair.fill(0)
        }
    }

    fun encryptOrganizationText(html: String, tokens: OrganizationTokenPair): ByteArray =
        encryptOrganizationBytes(html.toByteArray(StandardCharsets.UTF_8), tokens)

    fun decryptOrganizationText(cipher: ByteArray, tokens: OrganizationTokenPair): String =
        String(decryptOrganizationBytes(cipher, tokens), StandardCharsets.UTF_8)

    fun countWords(text: String): Int {
        if (text.isEmpty()) return 0
        return EricaNativeBridge.nativeCountWordsString(text)
    }

    // --- Direct Android SAF File-Descriptor Operations (Zero Large JVM Heap Buffers) ---

    /** Returns 0 if empty, 1 if Password Mode, 2 if Organization Mode. Throws IOException on error. */
    fun inspectFdHeader(fd: Int): Int {
        val res = EricaNativeBridge.nativeInspectFdHeader(fd)
        if (res < 0) throw IOException("Unable to inspect file header.")
        return res
    }

    fun verifyDestinationFd(fd: Int, targetMode: Int, tokens: OrganizationTokenPair?) {
        val pair = tokens?.let { encodeTokenPair(it.token1, it.token2) }
        try {
            val status = EricaNativeBridge.nativeVerifyDestinationFd(fd, targetMode, pair)
            checkStatus(status, isOrg = targetMode == MODE_ORGANIZATION)
        } finally {
            pair?.fill(0)
        }
    }

    fun saveDocumentToFd(
        mode: Int,
        password: String?,
        tokens: OrganizationTokenPair?,
        bodyHtml: String,
        destFd: Int
    ) {
        val secret = encodeSecret(mode, password, tokens)
        try {
            val status = EricaNativeBridge.nativeSaveDocumentToFd(mode, secret, bodyHtml, destFd)
            checkStatus(status, isOrg = mode == MODE_ORGANIZATION)
        } finally {
            secret.fill(0)
        }
    }

    fun openDocumentFromFd(
        mode: Int,
        password: String?,
        tokens: OrganizationTokenPair?,
        srcFd: Int
    ): OpenedNativeDocument {
        val secret = encodeSecret(mode, password, tokens)
        val meta = IntArray(3)
        return try {
            val sanitizedHtml = EricaNativeBridge.nativeOpenDocumentFromFd(mode, secret, srcFd, meta)
            checkStatus(meta[0], isOrg = mode == MODE_ORGANIZATION)
            OpenedNativeDocument(
                sanitizedBodyHtml = sanitizedHtml,
                wordCount = meta[1],
                hasContent = meta[2] != 0
            )
        } finally {
            secret.fill(0)
        }
    }

    fun encryptImageFd(
        mode: Int,
        password: String?,
        tokens: OrganizationTokenPair?,
        extension: String,
        srcFd: Int,
        destFd: Int
    ) {
        val secret = encodeSecret(mode, password, tokens)
        try {
            val status = EricaNativeBridge.nativeEncryptImageFd(mode, secret, extension, srcFd, destFd)
            checkStatus(status, isOrg = mode == MODE_ORGANIZATION)
        } finally {
            secret.fill(0)
        }
    }

    fun decryptImageFdToFile(
        mode: Int,
        password: String?,
        tokens: OrganizationTokenPair?,
        srcFd: Int,
        destPath: String
    ): String {
        val secret = encodeSecret(mode, password, tokens)
        val status = IntArray(1)
        return try {
            val ext = EricaNativeBridge.nativeDecryptImageFdToFile(mode, secret, srcFd, destPath, status)
            checkStatus(status[0], isOrg = mode == MODE_ORGANIZATION)
            ext
        } finally {
            secret.fill(0)
        }
    }

    fun copyFileToFdAndRemove(srcPath: String, destFd: Int) {
        val status = EricaNativeBridge.nativeCopyFileToFdAndRemove(srcPath, destFd)
        checkStatus(status, isOrg = false)
    }

    // --- Image Wire Framing ---

    fun packImagePayload(imageBytes: ByteArray, extension: String): ByteArray {
        if (EricaNativeBridge.isLoaded) {
            val status = IntArray(1)
            val result = EricaNativeBridge.nativePackImagePayload(imageBytes, extension, status)
            checkStatus(status[0], isOrg = false)
            return result
        }
        val normalizedExt = if (extension.isNotEmpty() && !extension.startsWith(".")) {
            ".$extension"
        } else {
            extension
        }
        val extBytes = normalizedExt.toByteArray(StandardCharsets.UTF_8)
        require(extBytes.size <= 255) { "Image extension is too long." }
        val out = ByteArray(IMAGE_MAGIC.size + 1 + extBytes.size + imageBytes.size)
        System.arraycopy(IMAGE_MAGIC, 0, out, 0, IMAGE_MAGIC.size)
        out[IMAGE_MAGIC.size] = extBytes.size.toByte()
        System.arraycopy(extBytes, 0, out, IMAGE_MAGIC.size + 1, extBytes.size)
        System.arraycopy(imageBytes, 0, out, IMAGE_MAGIC.size + 1 + extBytes.size, imageBytes.size)
        return out
    }

    fun unpackImagePayload(payload: ByteArray): EncryptedImagePayload {
        if (EricaNativeBridge.isLoaded) {
            val meta = IntArray(2)
            val ext = EricaNativeBridge.nativeUnpackImageHeader(payload, meta)
            checkStatus(meta[0], isOrg = false)
            val dataStart = meta[1]
            return EncryptedImagePayload(
                extension = ext,
                imageBytes = payload.copyOfRange(dataStart, payload.size)
            )
        }
        if (payload.size <= IMAGE_MAGIC.size) {
            throw InvalidFileFormatException("Invalid encrypted image format.")
        }
        for (i in IMAGE_MAGIC.indices) {
            if (payload[i] != IMAGE_MAGIC[i]) {
                throw InvalidFileFormatException("Invalid encrypted image format.")
            }
        }
        val extLen = payload[IMAGE_MAGIC.size].toInt() and 0xFF
        val dataStart = IMAGE_MAGIC.size + 1 + extLen
        if (dataStart > payload.size) {
            throw InvalidFileFormatException("Corrupted encrypted image payload.")
        }
        val extension = String(payload, IMAGE_MAGIC.size + 1, extLen, StandardCharsets.UTF_8)
        val imageBytes = payload.copyOfRange(dataStart, payload.size)
        return EncryptedImagePayload(extension = extension, imageBytes = imageBytes)
    }

    private fun encodeSecret(
        mode: Int,
        password: String?,
        tokens: OrganizationTokenPair?
    ): ByteArray = when (mode) {
        MODE_PASSWORD -> requireNotNull(password) { "Password is required." }
            .toByteArray(StandardCharsets.UTF_8)
        MODE_ORGANIZATION -> {
            val pair = requireNotNull(tokens) { "Organization tokens are not configured." }
            encodeTokenPair(pair.token1, pair.token2)
        }
        else -> throw IllegalArgumentException("Unsupported encryption mode.")
    }

    private fun encodeAsciiFixed(value: String, expectedLen: Int): ByteArray {
        if (value.length != expectedLen) {
            throw IllegalArgumentException("Expected exactly $expectedLen ASCII characters.")
        }
        val out = ByteArray(expectedLen)
        for (i in 0 until expectedLen) {
            val c = value[i].code
            if (c > 0x7F) {
                throw IllegalArgumentException("Input must contain ASCII characters only.")
            }
            out[i] = c.toByte()
        }
        return out
    }

    private fun encodeTokenPair(token1: String, token2: String): ByteArray {
        val t1 = encodeAsciiFixed(token1, 16)
        val t2 = encodeAsciiFixed(token2, 16)
        val out = ByteArray(32)
        System.arraycopy(t1, 0, out, 0, 16)
        System.arraycopy(t2, 0, out, 16, 16)
        t1.fill(0)
        t2.fill(0)
        return out
    }

    private fun parseTokenPair(raw: ByteArray): OrganizationTokenPair {
        if (raw.size != 32) {
            throw IllegalStateException("Unexpected token pair length from native backend.")
        }
        val text = String(raw, StandardCharsets.US_ASCII)
        return OrganizationTokenPair(text.substring(0, 16), text.substring(16, 32))
    }

    internal fun checkStatus(status: Int, isOrg: Boolean) {
        when (status) {
            0 -> return
            1 -> throw IllegalArgumentException(
                if (isOrg) {
                    "Each token requires exactly 16 ASCII decimal digits (0-9), and the two tokens must be distinct."
                } else {
                    "Invalid cryptographic input."
                }
            )
            2 -> throw InvalidFileFormatException(
                if (isOrg) "Invalid or unsupported organization file."
                else "Invalid encrypted file layout."
            )
            3 -> throw CryptoIntegrityException(
                if (isOrg) "Organization authentication failed: wrong tokens or damaged file."
                else "Integrity check failed: wrong password or damaged file."
            )
            6 -> throw ProtectionModeMismatchException(
                "Protection modes differ. Save As to a new filename to convert this file."
            )
            7 -> throw IOException("Native file I/O operation failed.")
            else -> throw IllegalStateException("Native crypto operation failed with status $status.")
        }
    }
}
