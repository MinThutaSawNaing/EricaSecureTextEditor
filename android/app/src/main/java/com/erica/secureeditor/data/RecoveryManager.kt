package com.erica.secureeditor.data

import android.content.Context
import com.erica.secureeditor.crypto.EricaCrypto
import com.erica.secureeditor.crypto.KeystoreTokenVault
import com.erica.secureeditor.model.RecoveryTabSnapshot
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

/**
 * Periodically persists unsaved tabs into an app-private `recovery.enc` file encrypted
 * with a Keystore-protected local recovery key via Rust password-mode AES-256-CBC + HMAC.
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
        val array = JSONArray()
        for (tab in tabs) {
            array.put(
                JSONObject().apply {
                    put("title", tab.title)
                    put("html", tab.html)
                    put("uri", tab.uriString ?: JSONObject.NULL)
                    put("protection_mode", tab.protectionMode ?: JSONObject.NULL)
                }
            )
        }
        val root = JSONObject().apply {
            put("version", 2)
            put("tabs", array)
        }
        val key = vault.getOrCreateRecoveryKey()
        val encrypted = EricaCrypto.encryptPasswordText(root.toString(), key)
        tempFile.writeBytes(encrypted)
        if (!tempFile.renameTo(recoveryFile)) {
            recoveryFile.writeBytes(encrypted)
            tempFile.delete()
        }
    }

    @Synchronized
    fun loadSnapshot(): List<RecoveryTabSnapshot> {
        if (!hasSnapshot()) return emptyList()
        return runCatching {
            val key = vault.getOrCreateRecoveryKey()
            val json = EricaCrypto.decryptPasswordText(recoveryFile.readBytes(), key)
            val root = JSONObject(json)
            val tabsArray = root.optJSONArray("tabs") ?: return emptyList()
            buildList {
                for (i in 0 until tabsArray.length()) {
                    val obj = tabsArray.getJSONObject(i)
                    add(
                        RecoveryTabSnapshot(
                            title = obj.optString("title", "Recovered"),
                            html = obj.optString("html", ""),
                            uriString = if (obj.isNull("uri")) null else obj.optString("uri"),
                            protectionMode = if (obj.isNull("protection_mode")) null else obj.optString("protection_mode")
                        )
                    )
                }
            }
        }.getOrDefault(emptyList())
    }

    @Synchronized
    fun clearSnapshot() {
        runCatching { recoveryFile.delete() }
        runCatching { tempFile.delete() }
    }
}
