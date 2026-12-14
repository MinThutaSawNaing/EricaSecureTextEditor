package com.erica.secureeditor.model

import android.net.Uri
import androidx.compose.runtime.Immutable
import java.util.UUID

enum class ProtectionMode(val label: String, val shortLabel: String) {
    PASSWORD("Password Mode", "Password"),
    ORGANIZATION("Organization Token Mode", "Organization")
}

@Immutable
data class EditorTab(
    val id: String = UUID.randomUUID().toString(),
    val title: String = "Untitled",
    val html: String = "",
    val hasContent: Boolean = false,
    val uri: Uri? = null,
    val protectionMode: ProtectionMode? = null,
    val isDirty: Boolean = false,
    val isReadOnly: Boolean = false,
    val wordCount: Int = 0,
    val cursorLine: Int = 1,
    val cursorCol: Int = 1,
    val loadGeneration: Int = 0
)

@Immutable
data class EditorFormatState(
    val bold: Boolean = false,
    val italic: Boolean = false,
    val underline: Boolean = false,
    val strikethrough: Boolean = false,
    val fontFamily: String = "Fira Code",
    val fontSizePt: Float = 12f,
    val alignment: String = "left",
    val canUndo: Boolean = false,
    val canRedo: Boolean = false,
    val selectedText: String = "",
    val inTable: Boolean = false,
    val tableRows: Int = 0,
    val tableCols: Int = 0,
    val cellRow: Int = 0,
    val cellCol: Int = 0,
    val canMerge: Boolean = false,
    val canSplit: Boolean = false,
    val tableBorderPx: Int = 1,
    val tablePaddingPx: Int = 6,
    val tableWidthPct: Int = 100,
    val tableHasHeader: Boolean = false
) {
    val tableStateLabel: String
        get() = if (inTable && tableRows > 0 && tableCols > 0) {
            "${tableRows}×${tableCols} · R${cellRow + 1} C${cellCol + 1}"
        } else {
            "No table"
        }
}

@Immutable
data class RecentFileEntry(
    val uriString: String,
    val displayName: String
)

@Immutable
data class RecoveryTabSnapshot(
    val title: String,
    val html: String,
    val uriString: String?,
    val protectionMode: String? = null
)
