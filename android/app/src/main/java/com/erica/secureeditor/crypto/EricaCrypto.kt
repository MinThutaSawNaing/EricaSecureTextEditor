package com.erica.secureeditor.crypto

import java.nio.ByteBuffer
import java.nio.ByteOrder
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

/**
 * High-level Kotlin wrapper around Erica's Rust cryptographic and organization engine.
 * Guarantees wire-level compatibility with Windows `.erica`, `.enc`, and `.eimg` files.
 */
object EricaCrypto {
    private const val OP_VALIDATE_TOKENS = 1
    private const val OP_CHECK_VALUE = 2
    private const val OP_VALIDATE_CHECKS = 3
    private const val OP_GENERATE_TOKENS = 4
    private const val OP_IS_ORG_DATA = 5
    private const val OP_ORG_ENCRYPT = 6
    private const val OP_ORG_DECRYPT = 7

    private val IMAGE_MAGIC = "ERICAIMG1".toByteArray(StandardCharsets.US_ASCII)

    fun encryptPasswordBytes(plain: ByteArray, password: String): ByteArray {
        val pwBytes = password.toByteArray(StandardCharsets.UTF_8)
        return try {
            unwrapResponse(
                EricaNativeBridge.nativePasswordEncrypt(pwBytes, plain),
                isOrg = false
            )
        } finally {
            pwBytes.fill(0)
        }
    }

    fun decryptPasswordBytes(cipher: ByteArray, password: String): ByteArray {
        val pwBytes = password.toByteArray(StandardCharsets.UTF_8)
        return try {
            unwrapResponse(
                EricaNativeBridge.nativePasswordDecrypt(pwBytes, cipher),
                isOrg = false
            )
        } finally {
            pwBytes.fill(0)
        }
    }

    fun encryptPasswordText(html: String, password: String): ByteArray =
        encryptPasswordBytes(html.toByteArray(StandardCharsets.UTF_8), password)

    fun decryptPasswordText(cipher: ByteArray, password: String): String =
        String(decryptPasswordBytes(cipher, password), StandardCharsets.UTF_8)

    /** Returns a score from 0 to 5 matching Erica's Rust password strength scorer. */
    fun passwordStrength(password: String): Int {
        val pwBytes = password.toByteArray(StandardCharsets.UTF_8)
        return try {
            EricaNativeBridge.nativePasswordStrength(pwBytes)
        } finally {
            pwBytes.fill(0)
        }
    }

    fun isOrganizationData(data: ByteArray): Boolean {
        val result = unwrapResponse(
            EricaNativeBridge.nativeOrgCall(OP_IS_ORG_DATA, data),
            isOrg = true
        )
        return result.size == 1 && result[0].toInt() == 1
    }

    fun generateOrganizationTokens(): OrganizationTokenPair {
        val raw = unwrapResponse(
            EricaNativeBridge.nativeOrgCall(OP_GENERATE_TOKENS, ByteArray(0)),
            isOrg = true
        )
        return try {
            parseTokenPair(raw)
        } finally {
            raw.fill(0)
        }
    }

    fun validateOrganizationTokens(token1: String, token2: String): OrganizationTokenPair {
        val payload = encodeTokenPair(token1, token2)
        return try {
            val raw = unwrapResponse(
                EricaNativeBridge.nativeOrgCall(OP_VALIDATE_TOKENS, payload),
                isOrg = true
            )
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
        return try {
            val raw = unwrapResponse(
                EricaNativeBridge.nativeOrgCall(OP_CHECK_VALUE, bytes),
                isOrg = true
            )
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
        return try {
            val raw = unwrapResponse(
                EricaNativeBridge.nativeOrgCall(OP_VALIDATE_CHECKS, payload),
                isOrg = true
            )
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
        val payload = ByteArray(32 + plain.size)
        System.arraycopy(pair, 0, payload, 0, 32)
        System.arraycopy(plain, 0, payload, 32, plain.size)
        pair.fill(0)
        return try {
            unwrapResponse(
                EricaNativeBridge.nativeOrgCall(OP_ORG_ENCRYPT, payload),
                isOrg = true
            )
        } finally {
            payload.fill(0)
        }
    }

    fun decryptOrganizationBytes(cipher: ByteArray, tokens: OrganizationTokenPair): ByteArray {
        val pair = encodeTokenPair(tokens.token1, tokens.token2)
        val payload = ByteArray(32 + cipher.size)
        System.arraycopy(pair, 0, payload, 0, 32)
        System.arraycopy(cipher, 0, payload, 32, cipher.size)
        pair.fill(0)
        return try {
            unwrapResponse(
                EricaNativeBridge.nativeOrgCall(OP_ORG_DECRYPT, payload),
                isOrg = true
            )
        } finally {
            payload.fill(0)
        }
    }

    fun encryptOrganizationText(html: String, tokens: OrganizationTokenPair): ByteArray =
        encryptOrganizationBytes(html.toByteArray(StandardCharsets.UTF_8), tokens)

    fun decryptOrganizationText(cipher: ByteArray, tokens: OrganizationTokenPair): String =
        String(decryptOrganizationBytes(cipher, tokens), StandardCharsets.UTF_8)

    fun countWords(text: String): Int {
        if (text.isEmpty()) return 0
        val buf = ByteBuffer.allocate(text.length * 2).order(ByteOrder.LITTLE_ENDIAN)
        for (ch in text) {
            buf.putShort(ch.code.toShort())
        }
        return EricaNativeBridge.nativeCountWordsUtf16(buf.array()).toInt()
    }

    fun packImagePayload(imageBytes: ByteArray, extension: String): ByteArray {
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

    private fun unwrapResponse(response: ByteArray, isOrg: Boolean): ByteArray {
        if (response.isEmpty()) {
            throw IllegalStateException("Native crypto backend returned empty response.")
        }
        val status = response[0].toInt() and 0xFF
        if (status == 0) {
            return if (response.size == 1) ByteArray(0) else response.copyOfRange(1, response.size)
        }
        when (status) {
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
            else -> throw IllegalStateException("Native crypto operation failed with status $status.")
        }
    }
}
