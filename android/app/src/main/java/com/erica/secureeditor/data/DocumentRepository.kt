package com.erica.secureeditor.data

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import com.erica.secureeditor.crypto.EricaCrypto
import com.erica.secureeditor.crypto.EncryptedImagePayload
import com.erica.secureeditor.crypto.OrganizationTokenPair
import com.erica.secureeditor.crypto.ProtectionModeMismatchException
import com.erica.secureeditor.model.ProtectionMode
import java.io.IOException

sealed class DocumentOpenInspection {
    data class OrganizationFile(val bytes: ByteArray) : DocumentOpenInspection()
    data class PasswordFile(val bytes: ByteArray) : DocumentOpenInspection()
}

/**
 * Handles SAF Uri I/O for `.erica`, `.enc`, and `.eimg` files, enforcing Erica's
 * cross-mode overwrite protection before writing.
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

    fun readBytes(uri: Uri): ByteArray {
        return context.contentResolver.openInputStream(uri)?.use { it.readBytes() }
            ?: throw IOException("Unable to open file for reading.")
    }

    fun inspectFile(uri: Uri): DocumentOpenInspection {
        val bytes = readBytes(uri)
        return if (EricaCrypto.isOrganizationData(bytes)) {
            DocumentOpenInspection.OrganizationFile(bytes)
        } else {
            DocumentOpenInspection.PasswordFile(bytes)
        }
    }

    fun writePasswordDocument(uri: Uri, html: String, password: String) {
        verifyDestinationNotDifferentMode(uri, targetMode = ProtectionMode.PASSWORD, tokens = null)
        val encrypted = EricaCrypto.encryptPasswordText(html, password)
        writeBytes(uri, encrypted)
    }

    fun writeOrganizationDocument(uri: Uri, html: String, tokens: OrganizationTokenPair) {
        verifyDestinationNotDifferentMode(uri, targetMode = ProtectionMode.ORGANIZATION, tokens = tokens)
        val encrypted = EricaCrypto.encryptOrganizationText(html, tokens)
        writeBytes(uri, encrypted)
    }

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
        val rawImage = readBytes(sourceImageUri)
        val payload = EricaCrypto.packImagePayload(rawImage, extension)
        val encrypted = when (mode) {
            ProtectionMode.PASSWORD -> {
                val pw = requireNotNull(password) { "Password is required." }
                verifyDestinationNotDifferentMode(destUri, ProtectionMode.PASSWORD, null)
                EricaCrypto.encryptPasswordBytes(payload, pw)
            }
            ProtectionMode.ORGANIZATION -> {
                val pair = requireNotNull(tokens) { "Organization tokens are not configured." }
                verifyDestinationNotDifferentMode(destUri, ProtectionMode.ORGANIZATION, pair)
                EricaCrypto.encryptOrganizationBytes(payload, pair)
            }
        }
        writeBytes(destUri, encrypted)
    }

    fun decryptImageBytes(
        encryptedBytes: ByteArray,
        password: String?,
        tokens: OrganizationTokenPair?
    ): EncryptedImagePayload {
        val plain = if (EricaCrypto.isOrganizationData(encryptedBytes)) {
            val pair = requireNotNull(tokens) {
                "This image requires the original organization token pair."
            }
            EricaCrypto.decryptOrganizationBytes(encryptedBytes, pair)
        } else {
            val pw = requireNotNull(password) { "Password is required to decrypt this image." }
            EricaCrypto.decryptPasswordBytes(encryptedBytes, pw)
        }
        return EricaCrypto.unpackImagePayload(plain)
    }

    fun writeBytes(uri: Uri, data: ByteArray) {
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
        val existing = runCatching { readBytes(uri) }.getOrNull() ?: return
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
}
