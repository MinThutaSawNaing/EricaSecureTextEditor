package com.erica.secureeditor.data

import android.content.Context
import com.erica.secureeditor.crypto.EricaCrypto
import com.erica.secureeditor.crypto.EricaNativeBridge
import com.erica.secureeditor.crypto.KeystoreTokenVault
import com.erica.secureeditor.model.RecoveryTabSnapshot
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets

/**
 * Periodically persists unsaved tabs into an app-private `recovery.enc` file.
 *
 * JSON serialization, HTML wrapping, AES-256-CBC + HMAC-SHA256 encryption, atomic `0600`
 * disk write (`fsync` + `rename`), decryption, and parsing all execute natively in Rust
 * (`native/erica_storage/src/recovery.rs`) with zero `JSONObject` or ciphertext allocations on JVM.
 */
class RecoveryManager(
    context: Context,
    private val vault: KeystoreTokenVault
) {
    private val recoveryFile = File(context.applicationContext.filesDir, "recovery.enc")
    private val tempFile = File(context.applicationContext.filesDir, "recovery.enc.tmp")

    fun hasSnapshot(): Boolean = recoveryFile.exists() && recoveryFile.length() > 0

    @Synchronized
    fun saveSnapshot(tabs: List<RecoveryTabSnapshot>) {
        if (tabs.isEmpty()) {
            clearSnapshot()
            return
        }
        val keyBytes = vault.getOrCreateRecoveryKeyBytes()
        try {
            val packed = encodeTabsBinary(tabs)
            val status = EricaNativeBridge.nativeSaveRecoveryFile(
                recoveryFile.absolutePath,
                keyBytes,
                packed
            )
            EricaCrypto.checkStatus(status, isOrg = false)
        } finally {
            keyBytes.fill(0)
        }
    }

    @Synchronized
    fun loadSnapshot(): List<RecoveryTabSnapshot> {
        if (!hasSnapshot()) return emptyList()
        val keyBytes = vault.getOrCreateRecoveryKeyBytes()
        return try {
            runCatching {
                val status = IntArray(1)
                val packed = EricaNativeBridge.nativeLoadRecoveryFile(
                    recoveryFile.absolutePath,
                    keyBytes,
                    status
                )
                if (status[0] != 0 || packed.isEmpty()) {
                    emptyList()
                } else {
                    decodeTabsBinary(packed)
                }
            }.getOrDefault(emptyList())
        } finally {
            keyBytes.fill(0)
        }
    }

    @Synchronized
    fun clearSnapshot() {
        runCatching { recoveryFile.delete() }
        runCatching { tempFile.delete() }
    }

    private fun encodeTabsBinary(tabs: List<RecoveryTabSnapshot>): ByteArray {
        val out = ByteArrayOutputStream(64 + tabs.size * 128)
        writeIntLe(out, tabs.size)
        for (tab in tabs) {
            writeUtf8(out, tab.title)
            writeUtf8(out, tab.html)
            writeOptUtf8(out, tab.uriString)
            writeOptUtf8(out, tab.protectionMode)
        }
        return out.toByteArray()
    }

    private fun decodeTabsBinary(data: ByteArray): List<RecoveryTabSnapshot> {
        val buf = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN)
        if (buf.remaining() < 4) return emptyList()
        val count = buf.int
        if (count <= 0 || count > 4096) return emptyList()
        return buildList(count) {
            for (i in 0 until count) {
                val title = readUtf8(buf)
                val html = readUtf8(buf)
                val uri = readOptUtf8(buf)
                val mode = readOptUtf8(buf)
                add(
                    RecoveryTabSnapshot(
                        title = title,
                        html = html,
                        uriString = uri,
                        protectionMode = mode
                    )
                )
            }
        }
    }

    private fun writeIntLe(out: ByteArrayOutputStream, value: Int) {
        out.write(value and 0xFF)
        out.write((value ushr 8) and 0xFF)
        out.write((value ushr 16) and 0xFF)
        out.write((value ushr 24) and 0xFF)
    }

    private fun writeUtf8(out: ByteArrayOutputStream, value: String) {
        val bytes = value.toByteArray(StandardCharsets.UTF_8)
        writeIntLe(out, bytes.size)
        out.write(bytes)
    }

    private fun writeOptUtf8(out: ByteArrayOutputStream, value: String?) {
        if (value == null) {
            out.write(0)
        } else {
            out.write(1)
            writeUtf8(out, value)
        }
    }

    private fun readUtf8(buf: ByteBuffer): String {
        val len = buf.int
        if (len <= 0) return ""
        val bytes = ByteArray(len)
        buf.get(bytes)
        return String(bytes, StandardCharsets.UTF_8)
    }

    private fun readOptUtf8(buf: ByteBuffer): String? {
        val flag = buf.get().toInt()
        return if (flag == 1) readUtf8(buf) else null
    }
}
