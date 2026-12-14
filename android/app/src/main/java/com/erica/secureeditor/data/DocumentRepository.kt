package com.erica.secureeditor.data

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import com.erica.secureeditor.crypto.EricaCrypto
import com.erica.secureeditor.crypto.EricaNativeBridge
import com.erica.secureeditor.crypto.OpenedNativeDocument
import com.erica.secureeditor.crypto.OrganizationTokenPair
import com.erica.secureeditor.crypto.ProtectionModeMismatchException
import com.erica.secureeditor.model.HtmlCodec
import com.erica.secureeditor.model.ProtectionMode
import java.io.File
import java.io.IOException
import java.util.UUID

data class DecryptedImageTempResult(
    val extension: String,
    val tempFile: File
)

/**
 * Handles Android SAF Uri I/O for `.erica`, `.enc`, and `.eimg` files.
 *
 * Uses direct `ParcelFileDescriptor` -> Rust POSIX FD operations whenever the SAF provider
 * supports file descriptors, keeping encrypted documents and multi-megabyte images completely
 * off the JVM heap for smooth operation on low-RAM devices.
 */
class DocumentRepository(private val context: Context) {

    fun queryDisplayName(uri: Uri): String {
        context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
            ?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (idx >= 0) {
                        val name = cursor.getString(idx)
                        if (!name.isNullOrBlank()) return name
                    }
                }
            }
        return uri.lastPathSegment?.substringAfterLast('/') ?: "Document.erica"
    }

    /**
     * Classifies a file's encryption mode by reading ONLY its first 8 bytes (via Rust FD),
     * avoiding loading megabytes of ciphertext into JVM memory just to check the magic header.
     */
    fun inspectProtectionMode(uri: Uri): ProtectionMode {
        if (EricaNativeBridge.isLoaded) {
            val fdResult = runCatching {
                context.contentResolver.openFileDescriptor(uri, "r")?.use { pfd ->
                    EricaCrypto.inspectFdHeader(pfd.fd)
                }
            }.getOrNull()
            if (fdResult != null) {
                return if (fdResult == 2) ProtectionMode.ORGANIZATION else ProtectionMode.PASSWORD
            }
        }
        val header = ByteArray(8)
        var read = 0
        context.contentResolver.openInputStream(uri)?.use { stream ->
            while (read < 8) {
                val n = stream.read(header, read, 8 - read)
                if (n <= 0) break
                read += n
            }
        } ?: throw IOException("Unable to open file for reading.")
        return if (read == 8 && EricaCrypto.isOrganizationData(header)) {
            ProtectionMode.ORGANIZATION
        } else {
            ProtectionMode.PASSWORD
        }
    }

    /**
     * Opens, decrypts in-place, sanitizes HTML, and computes word count in ONE Rust call from FD.
     */
    fun openDocument(
        uri: Uri,
        mode: ProtectionMode,
        password: String?,
        tokens: OrganizationTokenPair?
    ): OpenedNativeDocument {
        val nativeMode = toNativeMode(mode)
        if (EricaNativeBridge.isLoaded) {
            val pfd = runCatching { context.contentResolver.openFileDescriptor(uri, "r") }.getOrNull()
            if (pfd != null) {
                pfd.use {
                    return EricaCrypto.openDocumentFromFd(
                        mode = nativeMode,
                        password = password,
                        tokens = tokens,
                        srcFd = it.fd
                    )
                }
            }
        }
        // Stream fallback for virtual SAF providers without a real FD
        val cipherBytes = readBytesStream(uri)
        val rawHtml = when (mode) {
            ProtectionMode.PASSWORD -> EricaCrypto.decryptPasswordText(cipherBytes, requireNotNull(password))
            ProtectionMode.ORGANIZATION -> EricaCrypto.decryptOrganizationText(cipherBytes, requireNotNull(tokens))
        }
        val sanitized = HtmlCodec.sanitizeForEditor(rawHtml)
        val analysis = HtmlCodec.analyzeHtml(sanitized)
        return OpenedNativeDocument(sanitized, analysis.wordCount, analysis.hasContent)
    }

    fun writePasswordDocument(uri: Uri, bodyHtml: String, password: String) {
        verifyDestinationNotDifferentMode(uri, targetMode = ProtectionMode.PASSWORD, tokens = null)
        if (EricaNativeBridge.isLoaded) {
            val pfd = runCatching { context.contentResolver.openFileDescriptor(uri, "wt") }.getOrNull()
            if (pfd != null) {
                pfd.use {
                    EricaCrypto.saveDocumentToFd(
                        mode = EricaCrypto.MODE_PASSWORD,
                        password = password,
                        tokens = null,
                        bodyHtml = bodyHtml,
                        destFd = it.fd
                    )
                }
                return
            }
        }
        val documentHtml = HtmlCodec.wrapEricaDocumentHtml(bodyHtml)
        val encrypted = EricaCrypto.encryptPasswordText(documentHtml, password)
        writeBytesStream(uri, encrypted)
    }

    fun writeOrganizationDocument(uri: Uri, bodyHtml: String, tokens: OrganizationTokenPair) {
        verifyDestinationNotDifferentMode(uri, targetMode = ProtectionMode.ORGANIZATION, tokens = tokens)
        if (EricaNativeBridge.isLoaded) {
            val pfd = runCatching { context.contentResolver.openFileDescriptor(uri, "wt") }.getOrNull()
            if (pfd != null) {
                pfd.use {
                    EricaCrypto.saveDocumentToFd(
                        mode = EricaCrypto.MODE_ORGANIZATION,
                        password = null,
                        tokens = tokens,
                        bodyHtml = bodyHtml,
                        destFd = it.fd
                    )
                }
                return
            }
        }
        val documentHtml = HtmlCodec.wrapEricaDocumentHtml(bodyHtml)
        val encrypted = EricaCrypto.encryptOrganizationText(documentHtml, tokens)
        writeBytesStream(uri, encrypted)
    }

    /**
     * Encrypts an image directly from source SAF FD to destination SAF FD inside a single Rust buffer.
     * Zero image bytes ever touch the JVM heap!
     */
    fun encryptImageToUri(
        sourceImageUri: Uri,
        destUri: Uri,
        mode: ProtectionMode,
        password: String?,
        tokens: OrganizationTokenPair?
    ) {
        val sourceName = queryDisplayName(sourceImageUri)
        val extension = sourceName.substringAfterLast('.', missingDelimiterValue = "png")
            .let { ".$it" }
        verifyDestinationNotDifferentMode(destUri, mode, if (mode == ProtectionMode.ORGANIZATION) tokens else null)

        if (EricaNativeBridge.isLoaded) {
            val srcPfd = runCatching { context.contentResolver.openFileDescriptor(sourceImageUri, "r") }.getOrNull()
            val dstPfd = if (srcPfd != null) {
                runCatching { context.contentResolver.openFileDescriptor(destUri, "wt") }.getOrNull()
            } else {
                null
            }
            if (srcPfd != null && dstPfd != null) {
                srcPfd.use { s ->
                    dstPfd.use { d ->
                        EricaCrypto.encryptImageFd(
                            mode = toNativeMode(mode),
                            password = password,
                            tokens = tokens,
                            extension = extension,
                            srcFd = s.fd,
                            destFd = d.fd
                        )
                    }
                }
                return
            } else {
                srcPfd?.close()
                dstPfd?.close()
            }
        }

        // Fallback if either SAF provider does not support FDs
        val rawImage = readBytesStream(sourceImageUri)
        val payload = EricaCrypto.packImagePayload(rawImage, extension)
        val encrypted = when (mode) {
            ProtectionMode.PASSWORD -> EricaCrypto.encryptPasswordBytes(payload, requireNotNull(password))
            ProtectionMode.ORGANIZATION -> EricaCrypto.encryptOrganizationBytes(payload, requireNotNull(tokens))
        }
        writeBytesStream(destUri, encrypted)
    }

    /**
     * Decrypts an `.eimg` file into an app-private `0600` cache file directly inside Rust,
     * returning ONLY the extension and temp file handle (never holding megabytes in `EricaUiState`).
     */
    fun decryptImageToTempFile(
        sourceUri: Uri,
        mode: ProtectionMode,
        password: String?,
        tokens: OrganizationTokenPair?
    ): DecryptedImageTempResult {
        val tempFile = File(context.applicationContext.cacheDir, "erica_dec_${UUID.randomUUID()}.tmp")
        try {
            if (EricaNativeBridge.isLoaded) {
                val pfd = runCatching { context.contentResolver.openFileDescriptor(sourceUri, "r") }.getOrNull()
                if (pfd != null) {
                    val ext = pfd.use {
                        EricaCrypto.decryptImageFdToFile(
                            mode = toNativeMode(mode),
                            password = password,
                            tokens = tokens,
                            srcFd = it.fd,
                            destPath = tempFile.absolutePath
                        )
                    }
                    return DecryptedImageTempResult(extension = ext, tempFile = tempFile)
                }
            }
            val encryptedBytes = readBytesStream(sourceUri)
            val plain = when (mode) {
                ProtectionMode.ORGANIZATION -> EricaCrypto.decryptOrganizationBytes(
                    encryptedBytes,
                    requireNotNull(tokens) { "This image requires the original organization token pair." }
                )
                ProtectionMode.PASSWORD -> EricaCrypto.decryptPasswordBytes(
                    encryptedBytes,
                    requireNotNull(password) { "Password is required to decrypt this image." }
                )
            }
            val unpacked = EricaCrypto.unpackImagePayload(plain)
            tempFile.writeBytes(unpacked.imageBytes)
            return DecryptedImageTempResult(extension = unpacked.extension, tempFile = tempFile)
        } catch (err: Throwable) {
            runCatching { tempFile.delete() }
            throw err
        }
    }

    /**
     * Streams a decrypted temporary image file to the user's chosen SAF URI via Rust 64 KB chunks
     * and removes the temp file.
     */
    fun writeTempFileToUriAndDelete(tempFile: File, destUri: Uri) {
        try {
            if (EricaNativeBridge.isLoaded) {
                val pfd = runCatching { context.contentResolver.openFileDescriptor(destUri, "wt") }.getOrNull()
                if (pfd != null) {
                    pfd.use {
                        EricaCrypto.copyFileToFdAndRemove(tempFile.absolutePath, it.fd)
                    }
                    return
                }
            }
            context.contentResolver.openOutputStream(destUri, "wt")?.use { out ->
                tempFile.inputStream().use { input ->
                    input.copyTo(out, bufferSize = 64 * 1024)
                }
                out.flush()
            } ?: throw IOException("Unable to open file for writing.")
        } finally {
            runCatching { tempFile.delete() }
        }
    }

    fun cleanupStaleTempImages() {
        runCatching {
            context.applicationContext.cacheDir
                .listFiles { file -> file.name.startsWith("erica_dec_") && file.name.endsWith(".tmp") }
                ?.forEach { it.delete() }
        }
    }

    private fun readBytesStream(uri: Uri): ByteArray {
        return context.contentResolver.openInputStream(uri)?.use { it.readBytes() }
            ?: throw IOException("Unable to open file for reading.")
    }

    private fun writeBytesStream(uri: Uri, data: ByteArray) {
        context.contentResolver.openOutputStream(uri, "wt")?.use { out ->
            out.write(data)
            out.flush()
        } ?: throw IOException("Unable to open file for writing.")
    }

    /**
     * Mirrors Erica's Windows destination guard: refuses silent cross-mode overwrites
     * and refuses overwriting an organization file belonging to a different token pair.
     */
    private fun verifyDestinationNotDifferentMode(
        uri: Uri,
        targetMode: ProtectionMode,
        tokens: OrganizationTokenPair?
    ) {
        if (EricaNativeBridge.isLoaded) {
            val pfd = runCatching { context.contentResolver.openFileDescriptor(uri, "r") }.getOrNull()
            if (pfd != null) {
                pfd.use {
                    EricaCrypto.verifyDestinationFd(it.fd, toNativeMode(targetMode), tokens)
                }
                return
            }
        }
        val existing = runCatching { readBytesStream(uri) }.getOrNull() ?: return
        if (existing.isEmpty()) return

        val existingIsOrg = EricaCrypto.isOrganizationData(existing)
        if (targetMode == ProtectionMode.PASSWORD && existingIsOrg) {
            throw ProtectionModeMismatchException(
                "Existing file uses Organization Token Mode. Save As to a new filename to convert."
            )
        }
        if (targetMode == ProtectionMode.ORGANIZATION && !existingIsOrg) {
            throw ProtectionModeMismatchException(
                "Existing file uses Password Mode. Save As to a new filename to convert."
            )
        }
        if (targetMode == ProtectionMode.ORGANIZATION && existingIsOrg && tokens != null) {
            runCatching { EricaCrypto.decryptOrganizationBytes(existing, tokens) }
                .onFailure {
                    throw ProtectionModeMismatchException(
                        "Existing organization file belongs to a different token pair. Save As to a new filename."
                    )
                }
        }
    }

    private fun toNativeMode(mode: ProtectionMode): Int = when (mode) {
        ProtectionMode.PASSWORD -> EricaCrypto.MODE_PASSWORD
        ProtectionMode.ORGANIZATION -> EricaCrypto.MODE_ORGANIZATION
    }
}
