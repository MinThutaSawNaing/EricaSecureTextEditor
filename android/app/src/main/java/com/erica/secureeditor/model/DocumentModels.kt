package com.erica.secureeditor.model

import android.net.Uri
import java.util.UUID

enum class ProtectionMode(val label: String) {
    PASSWORD("Password Mode"),
    ORGANIZATION("Organization Token Mode")
}

data class EditorTab(
    val id: String = UUID.randomUUID().toString(),
    val title: String = "Untitled",
    val content: String = "",
    val uri: Uri? = null,
    val protectionMode: ProtectionMode? = null,
    val cachedPassword: String? = null,
    val isDirty: Boolean = false,
    val wordCount: Int = 0
)

data class RecoveryTabSnapshot(
    val title: String,
    val html: String,
    val uriString: String?
)
