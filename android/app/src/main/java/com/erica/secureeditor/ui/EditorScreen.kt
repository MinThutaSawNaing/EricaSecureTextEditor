package com.erica.secureeditor.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.displayCutoutPadding
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.FormatAlignLeft
import androidx.compose.material.icons.automirrored.filled.FormatAlignRight
import androidx.compose.material.icons.automirrored.filled.FormatListBulleted
import androidx.compose.material.icons.automirrored.filled.Redo
import androidx.compose.material.icons.automirrored.filled.Undo
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.BorderColor
import androidx.compose.material.icons.filled.DarkMode
import androidx.compose.material.icons.filled.FolderOpen
import androidx.compose.material.icons.filled.FormatAlignCenter
import androidx.compose.material.icons.filled.FormatAlignJustify
import androidx.compose.material.icons.filled.FormatBold
import androidx.compose.material.icons.filled.FormatClear
import androidx.compose.material.icons.filled.FormatColorFill
import androidx.compose.material.icons.filled.FormatColorText
import androidx.compose.material.icons.filled.FormatItalic
import androidx.compose.material.icons.filled.FormatListNumbered
import androidx.compose.material.icons.filled.FormatStrikethrough
import androidx.compose.material.icons.filled.FormatUnderlined
import androidx.compose.material.icons.filled.GridOn
import androidx.compose.material.icons.filled.LightMode
import androidx.compose.material.icons.filled.Link
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Save
import androidx.compose.material.icons.filled.TextFormat
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.MenuDefaults
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.erica.secureeditor.R
import com.erica.secureeditor.model.EditorFormatState
import com.erica.secureeditor.model.ProtectionMode
import com.erica.secureeditor.model.RecentFileEntry
import com.erica.secureeditor.ui.theme.LocalEricaColors

private enum class ActiveMenu {
    FILE, SECURITY, EDIT, FORMAT, VIEW, TIMER, HELP
}

private enum class EditorModal {
    INSERT_TABLE,
    TABLE_PROPERTIES,
    TABLES_MENU,
    INSERT_LINK,
    FONT_FAMILY,
    FONT_SIZE,
    TEXT_COLOR,
    HIGHLIGHT_COLOR,
    CELL_BG_COLOR,
    ROW_BG_COLOR,
    RESIZE_COLUMN,
    RESIZE_ROW,
    RESIZE_CELL_PADDING,
    RECENT_FILES
}

@Composable
fun EditorScreen(
    state: EricaUiState,
    editorController: RichTextEditorController,
    onDocumentChanged: (tabId: String, bodyHtml: String, plainText: String, line: Int, col: Int, isDirty: Boolean) -> Unit,
    onFormatStateChanged: (EditorFormatState, line: Int, col: Int) -> Unit,
    onLinkClicked: (String) -> Unit,
    onSecureCopyPayload: (plain: String, html: String, message: String) -> Unit,
    onPasteRequested: () -> Unit,
    onSecureClearEditor: () -> Unit,
    onInfoMessage: (title: String, message: String) -> Unit,
    onNewTab: () -> Unit,
    onSelectTab: (Int) -> Unit,
    onCloseTab: (Int) -> Unit,
    onOpenDocument: () -> Unit,
    onOpenRecentFile: (RecentFileEntry) -> Unit,
    onReopenLastSession: () -> Unit,
    onSaveDocument: () -> Unit,
    onSaveAsDocument: () -> Unit,
    onEncryptImage: () -> Unit,
    onDecryptImage: () -> Unit,
    onLockFile: () -> Unit,
    onUnlockFile: () -> Unit,
    onExitApp: () -> Unit,
    onSetNewFileMode: (ProtectionMode) -> Unit,
    onConfigureOrgTokens: () -> Unit,
    onRemoveOrgTokens: () -> Unit,
    onToggleScreenProtection: () -> Unit,
    onZoomIn: () -> Unit,
    onZoomOut: () -> Unit,
    onResetZoom: () -> Unit,
    onToggleTheme: () -> Unit,
    onToggleFormatToolbar: () -> Unit,
    onSetIdleTimeout: (Int) -> Unit,
    onShowAbout: () -> Unit,
    onDismissStatus: () -> Unit
) {
    val colors = LocalEricaColors.current
    val snackbarHostState = remember { SnackbarHostState() }
    var openMenu by remember { mutableStateOf<ActiveMenu?>(null) }
    var activeModal by remember { mutableStateOf<EditorModal?>(null) }

    LaunchedEffect(state.statusMessage) {
        val msg = state.statusMessage
        if (msg != null) {
            snackbarHostState.showSnackbar(msg)
            onDismissStatus()
        }
    }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(colors.windowBg)
            .imePadding()
    ) {
        Column(modifier = Modifier.fillMaxSize()) {
            // 1. Top Title Bar with real Erica parrot-padlock logo + quick actions
            Surface(
                color = colors.chromeBg,
                contentColor = colors.chromeText,
                modifier = Modifier.fillMaxWidth()
            ) {
                BoxWithConstraints(
                    modifier = Modifier
                        .fillMaxWidth()
                        .statusBarsPadding()
                        .displayCutoutPadding()
                        .padding(horizontal = 10.dp, vertical = 6.dp)
                ) {
                    val isWide = maxWidth >= 520.dp
                    val isMedium = maxWidth >= 380.dp

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            modifier = Modifier.weight(1f)
                        ) {
                            Image(
                                painter = painterResource(R.drawable.erica_logo),
                                contentDescription = "Erica Logo",
                                modifier = Modifier
                                    .size(28.dp)
                                    .clip(RoundedCornerShape(6.dp))
                            )
                            Text(
                                text = when {
                                    isWide -> "Erica Secure Text Editor 3.6"
                                    isMedium -> "Erica Secure Editor"
                                    else -> "Erica 3.6"
                                },
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.SemiBold,
                                color = colors.toolbarText,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }

                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            HeaderIconButton(
                                icon = Icons.Default.Add,
                                contentDescription = "New File",
                                onClick = onNewTab
                            )
                            HeaderIconButton(
                                icon = Icons.Default.FolderOpen,
                                contentDescription = "Open Encrypted",
                                onClick = onOpenDocument
                            )
                            HeaderIconButton(
                                icon = Icons.Default.Save,
                                contentDescription = "Save Encrypted",
                                onClick = onSaveDocument
                            )
                            HeaderIconButton(
                                icon = Icons.Default.TextFormat,
                                contentDescription = "Toggle Formatting Toolbar",
                                active = state.showFormatToolbar,
                                onClick = onToggleFormatToolbar
                            )
                            if (isMedium) {
                                HeaderIconButton(
                                    icon = if (state.isDarkTheme) Icons.Default.LightMode else Icons.Default.DarkMode,
                                    contentDescription = "Toggle Theme",
                                    onClick = onToggleTheme
                                )
                            }
                        }
                    }
                }
            }

            HorizontalDivider(color = colors.border, thickness = 1.dp)

            // 2. Desktop-parity Menu Bar (File | Security | Edit | Format | View | Timer | Help)
            DesktopMenuBar(
                state = state,
                openMenu = openMenu,
                onOpenMenu = { openMenu = it },
                onDismissMenu = { openMenu = null },
                editorController = editorController,
                onOpenModal = { activeModal = it },
                onNewTab = onNewTab,
                onOpenDocument = onOpenDocument,
                onReopenLastSession = onReopenLastSession,
                onSaveDocument = onSaveDocument,
                onSaveAsDocument = onSaveAsDocument,
                onEncryptImage = onEncryptImage,
                onDecryptImage = onDecryptImage,
                onLockFile = onLockFile,
                onUnlockFile = onUnlockFile,
                onExitApp = onExitApp,
                onSetNewFileMode = onSetNewFileMode,
                onConfigureOrgTokens = onConfigureOrgTokens,
                onRemoveOrgTokens = onRemoveOrgTokens,
                onToggleScreenProtection = onToggleScreenProtection,
                onPasteRequested = onPasteRequested,
                onSecureClearEditor = onSecureClearEditor,
                onZoomIn = onZoomIn,
                onZoomOut = onZoomOut,
                onResetZoom = onResetZoom,
                onToggleTheme = onToggleTheme,
                onToggleFormatToolbar = onToggleFormatToolbar,
                onSetIdleTimeout = onSetIdleTimeout,
                onShowAbout = onShowAbout
            )

            HorizontalDivider(color = colors.border, thickness = 1.dp)

            // 3. Collapsible Formatting Toolbar (matching erica_formatting.py)
            if (state.showFormatToolbar) {
                FormattingQuickToolbar(
                    formatState = state.formatState,
                    isReadOnly = state.activeTab.isReadOnly,
                    editorController = editorController,
                    onOpenModal = { activeModal = it },
                    onResetSize = { editorController.setFontSizePt(12f) }
                )
                HorizontalDivider(color = colors.toolbarBorder, thickness = 1.dp)
            }

            // 4. Contextual Table Quick Bar (auto-appears when cursor is inside a table)
            if (state.formatState.inTable && !state.activeTab.isReadOnly) {
                ContextualTableBar(
                    formatState = state.formatState,
                    editorController = editorController,
                    onOpenModal = { activeModal = it }
                )
                HorizontalDivider(color = colors.toolbarBorder, thickness = 1.dp)
            }

            // 5. Multi-Tab Strip (exact desktop QTabBar colors + real closebutton.png)
            TabStrip(
                tabs = state.tabs,
                activeTabIndex = state.activeTabIndex,
                onSelectTab = onSelectTab,
                onCloseTab = onCloseTab,
                onNewTab = onNewTab
            )

            // 6. Rich-Text Document Editor Surface (fills remaining space responsively)
            val activeTab = state.activeTab
            Box(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth()
                    .background(colors.editorBg)
                    .border(1.dp, colors.border)
            ) {
                RichTextEditorView(
                    controller = editorController,
                    tabId = activeTab.id,
                    tabHtml = activeTab.html,
                    tabLoadGeneration = activeTab.loadGeneration,
                    isReadOnly = activeTab.isReadOnly,
                    isDarkTheme = state.isDarkTheme,
                    zoomPercent = state.zoomPercent,
                    onDocumentChanged = onDocumentChanged,
                    onFormatStateChanged = onFormatStateChanged,
                    onLinkClicked = onLinkClicked,
                    onSecureCopyPayload = onSecureCopyPayload,
                    onInfoMessage = onInfoMessage,
                    modifier = Modifier.fillMaxSize()
                )
            }

            // 7. Bottom Status Bar (exact desktop QStatusBar: Ln/Col/Words | Mode | Lock countdown)
            StatusBar(
                state = state,
                onClickTimer = { openMenu = ActiveMenu.TIMER }
            )
        }

        // Snackbar anchored cleanly above status bar
        SnackbarHost(
            hostState = snackbarHostState,
            modifier = Modifier
                .align(Alignment.BottomCenter)
                .navigationBarsPadding()
                .padding(bottom = 36.dp)
        )

        // Busy overlay during background Rust encryption/decryption
        if (state.isBusy) {
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .background(Color.Black.copy(alpha = 0.5f)),
                contentAlignment = Alignment.Center
            ) {
                Surface(
                    shape = RoundedCornerShape(8.dp),
                    color = colors.dialogBg,
                    contentColor = colors.dialogText,
                    border = BorderStroke(1.dp, colors.border),
                    shadowElevation = 8.dp
                ) {
                    Column(
                        modifier = Modifier.padding(horizontal = 28.dp, vertical = 22.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        CircularProgressIndicator(color = colors.accent)
                        Text(
                            text = state.busyMessage.ifBlank { "Working..." },
                            style = MaterialTheme.typography.bodyMedium,
                            color = colors.dialogText
                        )
                    }
                }
            }
        }
    }

    // --- Formatting, Table & Recent Files Modals ---
    when (activeModal) {
        EditorModal.INSERT_TABLE -> {
            InsertTableDialog(
                onDismiss = { activeModal = null },
                onInsert = { rows, cols, style, header ->
                    activeModal = null
                    editorController.insertTable(rows, cols, style, header)
                }
            )
        }
        EditorModal.TABLE_PROPERTIES -> {
            TablePropertiesDialog(
                initialBorder = state.formatState.tableBorderPx,
                initialPadding = state.formatState.tablePaddingPx,
                initialWidthPct = state.formatState.tableWidthPct,
                initialHeader = state.formatState.tableHasHeader,
                onDismiss = { activeModal = null },
                onApply = { b, p, w, h ->
                    activeModal = null
                    editorController.setTableProperties(b, p, w, h)
                }
            )
        }
        EditorModal.TABLES_MENU -> {
            TablesMasterDialog(
                formatState = state.formatState,
                onDismiss = { activeModal = null },
                onAction = { action ->
                    activeModal = null
                    when (action) {
                        "insert" -> activeModal = EditorModal.INSERT_TABLE
                        "delete_table" -> editorController.deleteCurrentTable()
                        "copy_table" -> editorController.copyCurrentTable()
                        "cut_table" -> editorController.cutCurrentTable()
                        "row_above" -> editorController.insertRowAbove()
                        "row_below" -> editorController.insertRowBelow()
                        "row_delete" -> editorController.deleteCurrentRow()
                        "col_left" -> editorController.insertColLeft()
                        "col_right" -> editorController.insertColRight()
                        "col_delete" -> editorController.deleteCurrentCol()
                        "merge" -> editorController.mergeSelectedCells()
                        "split" -> editorController.splitCurrentCell()
                        "align_left" -> editorController.alignCurrentCell("left")
                        "align_center" -> editorController.alignCurrentCell("center")
                        "align_right" -> editorController.alignCurrentCell("right")
                        "resize_col" -> activeModal = EditorModal.RESIZE_COLUMN
                        "resize_row" -> activeModal = EditorModal.RESIZE_ROW
                        "resize_cell" -> activeModal = EditorModal.RESIZE_CELL_PADDING
                        "cell_bg" -> activeModal = EditorModal.CELL_BG_COLOR
                        "row_bg" -> activeModal = EditorModal.ROW_BG_COLOR
                        "style_plain" -> editorController.applyTableStyle("Plain")
                        "style_blue" -> editorController.applyTableStyle("Blue header")
                        "style_band" -> editorController.applyTableStyle("Banded rows")
                        "fit_width" -> editorController.fitTableWidth()
                        "equal_cols" -> editorController.equalTableColumns()
                        "properties" -> activeModal = EditorModal.TABLE_PROPERTIES
                        "select_table" -> editorController.selectTablePart("Table")
                        "select_row" -> editorController.selectTablePart("Row")
                        "select_col" -> editorController.selectTablePart("Column")
                    }
                }
            )
        }
        EditorModal.INSERT_LINK -> {
            InsertLinkDialog(
                initialText = state.formatState.selectedText,
                onDismiss = { activeModal = null },
                onInsert = { text, url ->
                    activeModal = null
                    editorController.insertLink(text, url)
                }
            )
        }
        EditorModal.FONT_FAMILY -> {
            FontFamilyDialog(
                currentFamily = state.formatState.fontFamily,
                onDismiss = { activeModal = null },
                onSelect = { family ->
                    activeModal = null
                    editorController.setFontFamily(family)
                }
            )
        }
        EditorModal.FONT_SIZE -> {
            FontSizeDialog(
                currentSizePt = state.formatState.fontSizePt,
                onDismiss = { activeModal = null },
                onApply = { pt ->
                    activeModal = null
                    editorController.setFontSizePt(pt)
                }
            )
        }
        EditorModal.TEXT_COLOR -> {
            ColorPickerDialog(
                title = "Text Color",
                allowClear = false,
                onDismiss = { activeModal = null },
                onColorSelected = { hex ->
                    activeModal = null
                    if (hex.isNotEmpty()) editorController.setTextColor(hex)
                }
            )
        }
        EditorModal.HIGHLIGHT_COLOR -> {
            ColorPickerDialog(
                title = "Highlight Color",
                allowClear = true,
                onDismiss = { activeModal = null },
                onColorSelected = { hex ->
                    activeModal = null
                    editorController.setHighlightColor(hex)
                }
            )
        }
        EditorModal.CELL_BG_COLOR -> {
            ColorPickerDialog(
                title = "Select Cell Background",
                allowClear = true,
                onDismiss = { activeModal = null },
                onColorSelected = { hex ->
                    activeModal = null
                    editorController.setCurrentCellBackground(hex)
                }
            )
        }
        EditorModal.ROW_BG_COLOR -> {
            ColorPickerDialog(
                title = "Select Row Background",
                allowClear = true,
                onDismiss = { activeModal = null },
                onColorSelected = { hex ->
                    activeModal = null
                    editorController.setCurrentRowBackground(hex)
                }
            )
        }
        EditorModal.RESIZE_COLUMN -> {
            NumberInputDialog(
                title = "Resize Column",
                label = "Column width (40–800 px)",
                initialValue = 140,
                minValue = 40,
                maxValue = 800,
                step = 20,
                onDismiss = { activeModal = null },
                onApply = { w ->
                    activeModal = null
                    editorController.resizeCurrentColumn(w)
                }
            )
        }
        EditorModal.RESIZE_ROW -> {
            NumberInputDialog(
                title = "Resize Row",
                label = "Row height (18–300 px)",
                initialValue = 28,
                minValue = 18,
                maxValue = 300,
                step = 8,
                onDismiss = { activeModal = null },
                onApply = { h ->
                    activeModal = null
                    editorController.resizeCurrentRow(h)
                }
            )
        }
        EditorModal.RESIZE_CELL_PADDING -> {
            NumberInputDialog(
                title = "Resize Cell",
                label = "Cell padding (0–40 px)",
                initialValue = state.formatState.tablePaddingPx,
                minValue = 0,
                maxValue = 40,
                step = 2,
                onDismiss = { activeModal = null },
                onApply = { p ->
                    activeModal = null
                    editorController.resizeCurrentCellPadding(p)
                }
            )
        }
        EditorModal.RECENT_FILES -> {
            RecentFilesDialog(
                recentFiles = state.recentFiles,
                onDismiss = { activeModal = null },
                onSelect = { entry ->
                    activeModal = null
                    onOpenRecentFile(entry)
                }
            )
        }
        null -> Unit
    }
}

@Composable
private fun HeaderIconButton(
    icon: ImageVector,
    contentDescription: String,
    active: Boolean = false,
    onClick: () -> Unit
) {
    val colors = LocalEricaColors.current
    Box(
        modifier = Modifier
            .size(34.dp)
            .clip(RoundedCornerShape(4.dp))
            .background(if (active) colors.activeBg else Color.Transparent)
            .border(
                width = if (active) 1.dp else 0.dp,
                color = if (active) colors.accent else Color.Transparent,
                shape = RoundedCornerShape(4.dp)
            )
            .clickable(onClick = onClick),
        contentAlignment = Alignment.Center
    ) {
        Icon(
            imageVector = icon,
            contentDescription = contentDescription,
            tint = if (active) colors.accent else colors.toolbarText,
            modifier = Modifier.size(19.dp)
        )
    }
}

@Composable
private fun DesktopMenuBar(
    state: EricaUiState,
    openMenu: ActiveMenu?,
    onOpenMenu: (ActiveMenu) -> Unit,
    onDismissMenu: () -> Unit,
    editorController: RichTextEditorController,
    onOpenModal: (EditorModal) -> Unit,
    onNewTab: () -> Unit,
    onOpenDocument: () -> Unit,
    onReopenLastSession: () -> Unit,
    onSaveDocument: () -> Unit,
    onSaveAsDocument: () -> Unit,
    onEncryptImage: () -> Unit,
    onDecryptImage: () -> Unit,
    onLockFile: () -> Unit,
    onUnlockFile: () -> Unit,
    onExitApp: () -> Unit,
    onSetNewFileMode: (ProtectionMode) -> Unit,
    onConfigureOrgTokens: () -> Unit,
    onRemoveOrgTokens: () -> Unit,
    onToggleScreenProtection: () -> Unit,
    onPasteRequested: () -> Unit,
    onSecureClearEditor: () -> Unit,
    onZoomIn: () -> Unit,
    onZoomOut: () -> Unit,
    onResetZoom: () -> Unit,
    onToggleTheme: () -> Unit,
    onToggleFormatToolbar: () -> Unit,
    onSetIdleTimeout: (Int) -> Unit,
    onShowAbout: () -> Unit
) {
    val colors = LocalEricaColors.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .background(colors.chromeBg)
            .horizontalScroll(rememberScrollState())
            .padding(horizontal = 6.dp, vertical = 3.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(2.dp)
    ) {
        // FILE
        MenuBarAnchor("File", openMenu == ActiveMenu.FILE, { onOpenMenu(ActiveMenu.FILE) }, onDismissMenu) {
            EricaMenuItem("New") { onDismissMenu(); onNewTab() }
            EricaMenuItem("Open Encrypted") { onDismissMenu(); onOpenDocument() }
            EricaMenuItem("Reopen Last Session") { onDismissMenu(); onReopenLastSession() }
            EricaMenuItem("Recent Files (${state.recentFiles.size})") {
                onDismissMenu()
                onOpenModal(EditorModal.RECENT_FILES)
            }
            EricaMenuItem("Save Encrypted") { onDismissMenu(); onSaveDocument() }
            EricaMenuItem("Save As Encrypted") { onDismissMenu(); onSaveAsDocument() }
            HorizontalDivider(color = colors.border)
            EricaMenuItem("Encrypt Image (.eimg)") { onDismissMenu(); onEncryptImage() }
            EricaMenuItem("Decrypt Image (.eimg)") { onDismissMenu(); onDecryptImage() }
            HorizontalDivider(color = colors.border)
            EricaMenuItem("Unlock File") { onDismissMenu(); onUnlockFile() }
            EricaMenuItem("Lock File") { onDismissMenu(); onLockFile() }
            HorizontalDivider(color = colors.border)
            EricaMenuItem("Exit") { onDismissMenu(); onExitApp() }
        }

        // SECURITY
        MenuBarAnchor("Security", openMenu == ActiveMenu.SECURITY, { onOpenMenu(ActiveMenu.SECURITY) }, onDismissMenu) {
            EricaMenuItem(
                if (state.newFileMode == ProtectionMode.PASSWORD) "✓ Mode: Password Mode" else "Mode: Password Mode"
            ) { onDismissMenu(); onSetNewFileMode(ProtectionMode.PASSWORD) }
            EricaMenuItem(
                if (state.newFileMode == ProtectionMode.ORGANIZATION) "✓ Mode: Organization Token Mode" else "Mode: Organization Token Mode"
            ) { onDismissMenu(); onSetNewFileMode(ProtectionMode.ORGANIZATION) }
            HorizontalDivider(color = colors.border)
            EricaMenuItem("Configure Organization Tokens...") { onDismissMenu(); onConfigureOrgTokens() }
            EricaMenuItem("Remove Local Organization Tokens...") { onDismissMenu(); onRemoveOrgTokens() }
            HorizontalDivider(color = colors.border)
            EricaMenuItem(
                if (state.isScreenProtected) "✓ Block Screenshots" else "Block Screenshots"
            ) { onDismissMenu(); onToggleScreenProtection() }
        }

        // EDIT
        MenuBarAnchor("Edit", openMenu == ActiveMenu.EDIT, { onOpenMenu(ActiveMenu.EDIT) }, onDismissMenu) {
            EricaMenuItem("Undo") { onDismissMenu(); editorController.undo() }
            EricaMenuItem("Redo") { onDismissMenu(); editorController.redo() }
            HorizontalDivider(color = colors.border)
            EricaMenuItem("Cut") { onDismissMenu(); editorController.cutSelection() }
            EricaMenuItem("Copy (Auto-Clear 5m)") { onDismissMenu(); editorController.copySelection() }
            EricaMenuItem("Paste") { onDismissMenu(); onPasteRequested() }
            EricaMenuItem("Select All") { onDismissMenu(); editorController.selectAll() }
            HorizontalDivider(color = colors.border)
            EricaMenuItem("Clear Editor Contents") { onDismissMenu(); onSecureClearEditor() }
        }

        // FORMAT
        MenuBarAnchor("Format", openMenu == ActiveMenu.FORMAT, { onOpenMenu(ActiveMenu.FORMAT) }, onDismissMenu) {
            EricaMenuItem("Choose Font…") { onDismissMenu(); onOpenModal(EditorModal.FONT_FAMILY) }
            EricaMenuItem("Font Size…") { onDismissMenu(); onOpenModal(EditorModal.FONT_SIZE) }
            EricaMenuItem(if (state.formatState.bold) "✓ Bold" else "Bold") {
                onDismissMenu(); editorController.toggleBold()
            }
            EricaMenuItem(if (state.formatState.italic) "✓ Italic" else "Italic") {
                onDismissMenu(); editorController.toggleItalic()
            }
            EricaMenuItem(if (state.formatState.underline) "✓ Underline" else "Underline") {
                onDismissMenu(); editorController.toggleUnderline()
            }
            EricaMenuItem(if (state.formatState.strikethrough) "✓ Strikethrough" else "Strikethrough") {
                onDismissMenu(); editorController.toggleStrikethrough()
            }
            EricaMenuItem("Increase Size") {
                onDismissMenu(); editorController.setFontSizePt((state.formatState.fontSizePt + 1f).coerceAtMost(200f))
            }
            EricaMenuItem("Decrease Size") {
                onDismissMenu(); editorController.setFontSizePt((state.formatState.fontSizePt - 1f).coerceAtLeast(1f))
            }
            EricaMenuItem("Reset Size (12 pt)") {
                onDismissMenu(); editorController.setFontSizePt(12f)
            }
            EricaMenuItem("Text Color…") { onDismissMenu(); onOpenModal(EditorModal.TEXT_COLOR) }
            EricaMenuItem("Highlight Color…") { onDismissMenu(); onOpenModal(EditorModal.HIGHLIGHT_COLOR) }
            HorizontalDivider(color = colors.border)
            EricaMenuItem("Align Left") { onDismissMenu(); editorController.setAlignment("left") }
            EricaMenuItem("Center") { onDismissMenu(); editorController.setAlignment("center") }
            EricaMenuItem("Align Right") { onDismissMenu(); editorController.setAlignment("right") }
            EricaMenuItem("Justify") { onDismissMenu(); editorController.setAlignment("justify") }
            EricaMenuItem("Bulleted List") { onDismissMenu(); editorController.toggleBulletList() }
            EricaMenuItem("Numbered List") { onDismissMenu(); editorController.toggleNumberedList() }
            HorizontalDivider(color = colors.border)
            EricaMenuItem("Tables… (All Table Tools)") { onDismissMenu(); onOpenModal(EditorModal.TABLES_MENU) }
            EricaMenuItem("Insert Link…") { onDismissMenu(); onOpenModal(EditorModal.INSERT_LINK) }
            HorizontalDivider(color = colors.border)
            EricaMenuItem("Clear Formatting") { onDismissMenu(); editorController.clearFormatting() }
        }

        // VIEW
        MenuBarAnchor("View", openMenu == ActiveMenu.VIEW, { onOpenMenu(ActiveMenu.VIEW) }, onDismissMenu) {
            EricaMenuItem("Zoom In") { onDismissMenu(); onZoomIn() }
            EricaMenuItem("Zoom Out") { onDismissMenu(); onZoomOut() }
            EricaMenuItem("Reset Zoom (${state.zoomPercent}%)") { onDismissMenu(); onResetZoom() }
            HorizontalDivider(color = colors.border)
            EricaMenuItem("Toggle Dark Mode") { onDismissMenu(); onToggleTheme() }
            EricaMenuItem(
                if (state.showFormatToolbar) "✓ Formatting Toolbar" else "Formatting Toolbar"
            ) { onDismissMenu(); onToggleFormatToolbar() }
        }

        // TIMER
        MenuBarAnchor("Timer", openMenu == ActiveMenu.TIMER, { onOpenMenu(ActiveMenu.TIMER) }, onDismissMenu) {
            listOf(
                "15 Minutes" to 900,
                "30 Minutes" to 1800,
                "60 Minutes" to 3600,
                "120 Minutes" to 7200
            ).forEach { (label, secs) ->
                val active = state.timeoutSeconds == secs
                EricaMenuItem(if (active) "✓ $label" else label) {
                    onDismissMenu()
                    onSetIdleTimeout(secs)
                }
            }
        }

        // HELP
        MenuBarAnchor("Help", openMenu == ActiveMenu.HELP, { onOpenMenu(ActiveMenu.HELP) }, onDismissMenu) {
            EricaMenuItem("About Erica") { onDismissMenu(); onShowAbout() }
        }
    }
}

@Composable
private fun MenuBarAnchor(
    label: String,
    expanded: Boolean,
    onClick: () -> Unit,
    onDismiss: () -> Unit,
    content: @Composable () -> Unit
) {
    val colors = LocalEricaColors.current
    Box {
        Box(
            modifier = Modifier
                .clip(RoundedCornerShape(4.dp))
                .background(if (expanded) colors.hoverBg else Color.Transparent)
                .clickable(onClick = onClick)
                .padding(horizontal = 10.dp, vertical = 6.dp)
        ) {
            Text(
                text = label,
                style = MaterialTheme.typography.labelMedium,
                color = colors.chromeText,
                fontWeight = if (expanded) FontWeight.SemiBold else FontWeight.Normal
            )
        }
        DropdownMenu(
            expanded = expanded,
            onDismissRequest = onDismiss,
            modifier = Modifier
                .background(colors.menuBg)
                .border(1.dp, colors.border, RoundedCornerShape(4.dp))
        ) {
            content()
        }
    }
}

@Composable
private fun EricaMenuItem(
    text: String,
    onClick: () -> Unit
) {
    val colors = LocalEricaColors.current
    DropdownMenuItem(
        text = {
            Text(
                text = text,
                style = MaterialTheme.typography.bodySmall,
                color = colors.menuText
            )
        },
        onClick = onClick,
        colors = MenuDefaults.itemColors(textColor = colors.menuText),
        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 6.dp)
    )
}

@Composable
private fun FormattingQuickToolbar(
    formatState: EditorFormatState,
    isReadOnly: Boolean,
    editorController: RichTextEditorController,
    onOpenModal: (EditorModal) -> Unit,
    onResetSize: () -> Unit
) {
    val colors = LocalEricaColors.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .background(colors.toolbarBg)
            .horizontalScroll(rememberScrollState())
            .padding(horizontal = 6.dp, vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(4.dp)
    ) {
        ToolIconBtn(Icons.AutoMirrored.Filled.Undo, "Undo", enabled = !isReadOnly && formatState.canUndo) {
            editorController.undo()
        }
        ToolIconBtn(Icons.AutoMirrored.Filled.Redo, "Redo", enabled = !isReadOnly && formatState.canRedo) {
            editorController.redo()
        }
        ToolbarDivider()
        ToolPillBtn(
            label = formatState.fontFamily.take(10),
            enabled = !isReadOnly,
            onClick = { onOpenModal(EditorModal.FONT_FAMILY) }
        )
        ToolPillBtn(
            label = "−",
            enabled = !isReadOnly,
            onClick = { editorController.setFontSizePt((formatState.fontSizePt - 1f).coerceAtLeast(1f)) }
        )
        ToolPillBtn(
            label = "${formatState.fontSizePt.toInt()}pt",
            enabled = !isReadOnly,
            onClick = { onOpenModal(EditorModal.FONT_SIZE) }
        )
        ToolPillBtn(
            label = "+",
            enabled = !isReadOnly,
            onClick = { editorController.setFontSizePt((formatState.fontSizePt + 1f).coerceAtMost(200f)) }
        )
        ToolbarDivider()
        ToolIconBtn(Icons.Default.FormatBold, "Bold", checked = formatState.bold, enabled = !isReadOnly) {
            editorController.toggleBold()
        }
        ToolIconBtn(Icons.Default.FormatItalic, "Italic", checked = formatState.italic, enabled = !isReadOnly) {
            editorController.toggleItalic()
        }
        ToolIconBtn(Icons.Default.FormatUnderlined, "Underline", checked = formatState.underline, enabled = !isReadOnly) {
            editorController.toggleUnderline()
        }
        ToolIconBtn(Icons.Default.FormatStrikethrough, "Strikethrough", checked = formatState.strikethrough, enabled = !isReadOnly) {
            editorController.toggleStrikethrough()
        }
        ToolIconBtn(Icons.Default.FormatColorText, "Text Color", enabled = !isReadOnly) {
            onOpenModal(EditorModal.TEXT_COLOR)
        }
        ToolIconBtn(Icons.Default.BorderColor, "Highlight", enabled = !isReadOnly) {
            onOpenModal(EditorModal.HIGHLIGHT_COLOR)
        }
        ToolbarDivider()
        ToolIconBtn(Icons.AutoMirrored.Filled.FormatAlignLeft, "Align Left", checked = formatState.alignment == "left", enabled = !isReadOnly) {
            editorController.setAlignment("left")
        }
        ToolIconBtn(Icons.Default.FormatAlignCenter, "Center", checked = formatState.alignment == "center", enabled = !isReadOnly) {
            editorController.setAlignment("center")
        }
        ToolIconBtn(Icons.AutoMirrored.Filled.FormatAlignRight, "Align Right", checked = formatState.alignment == "right", enabled = !isReadOnly) {
            editorController.setAlignment("right")
        }
        ToolIconBtn(Icons.Default.FormatAlignJustify, "Justify", checked = formatState.alignment == "justify", enabled = !isReadOnly) {
            editorController.setAlignment("justify")
        }
        ToolbarDivider()
        ToolIconBtn(Icons.AutoMirrored.Filled.FormatListBulleted, "Bulleted List", enabled = !isReadOnly) {
            editorController.toggleBulletList()
        }
        ToolIconBtn(Icons.Default.FormatListNumbered, "Numbered List", enabled = !isReadOnly) {
            editorController.toggleNumberedList()
        }
        ToolIconBtn(Icons.Default.Link, "Insert Link", enabled = !isReadOnly) {
            onOpenModal(EditorModal.INSERT_LINK)
        }
        ToolIconBtn(Icons.Default.GridOn, "Tables", checked = formatState.inTable, enabled = !isReadOnly) {
            onOpenModal(EditorModal.TABLES_MENU)
        }
        ToolIconBtn(Icons.Default.FormatClear, "Clear Formatting", enabled = !isReadOnly) {
            editorController.clearFormatting()
            onResetSize()
        }
    }
}

@Composable
private fun ContextualTableBar(
    formatState: EditorFormatState,
    editorController: RichTextEditorController,
    onOpenModal: (EditorModal) -> Unit
) {
    val colors = LocalEricaColors.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .background(colors.toolbarBg)
            .horizontalScroll(rememberScrollState())
            .padding(horizontal = 6.dp, vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(4.dp)
    ) {
        Box(
            modifier = Modifier
                .clip(RoundedCornerShape(4.dp))
                .background(colors.progressAccent)
                .padding(horizontal = 8.dp, vertical = 4.dp)
        ) {
            Text(
                text = formatState.tableStateLabel,
                style = MaterialTheme.typography.labelSmall,
                fontWeight = FontWeight.SemiBold,
                color = Color.White
            )
        }
        ToolPillBtn("+Row↑", true) { editorController.insertRowAbove() }
        ToolPillBtn("+Row↓", true) { editorController.insertRowBelow() }
        ToolPillBtn("-Row", true) { editorController.deleteCurrentRow() }
        ToolPillBtn("+Col←", true) { editorController.insertColLeft() }
        ToolPillBtn("+Col→", true) { editorController.insertColRight() }
        ToolPillBtn("-Col", true) { editorController.deleteCurrentCol() }
        ToolPillBtn("Merge", formatState.canMerge) { editorController.mergeSelectedCells() }
        ToolPillBtn("Split", formatState.canSplit) { editorController.splitCurrentCell() }
        ToolIconBtn(Icons.Default.FormatColorFill, "Cell Shading", enabled = true) {
            onOpenModal(EditorModal.CELL_BG_COLOR)
        }
        ToolPillBtn("Props", true) { onOpenModal(EditorModal.TABLE_PROPERTIES) }
        ToolPillBtn("All…", true) { onOpenModal(EditorModal.TABLES_MENU) }
    }
}

@Composable
private fun ToolIconBtn(
    icon: ImageVector,
    contentDescription: String,
    checked: Boolean = false,
    enabled: Boolean = true,
    onClick: () -> Unit
) {
    val colors = LocalEricaColors.current
    Box(
        modifier = Modifier
            .size(32.dp)
            .clip(RoundedCornerShape(4.dp))
            .background(if (checked) colors.activeBg else Color.Transparent)
            .border(
                width = if (checked) 1.dp else 0.dp,
                color = if (checked) colors.accent else Color.Transparent,
                shape = RoundedCornerShape(4.dp)
            )
            .clickable(enabled = enabled, onClick = onClick),
        contentAlignment = Alignment.Center
    ) {
        Icon(
            imageVector = icon,
            contentDescription = contentDescription,
            tint = when {
                !enabled -> Color(0xFF888888)
                checked -> colors.accent
                else -> colors.toolbarText
            },
            modifier = Modifier.size(18.dp)
        )
    }
}

@Composable
private fun ToolPillBtn(
    label: String,
    enabled: Boolean,
    onClick: () -> Unit
) {
    val colors = LocalEricaColors.current
    Box(
        modifier = Modifier
            .height(30.dp)
            .clip(RoundedCornerShape(4.dp))
            .background(colors.dialogSurface)
            .border(1.dp, colors.toolbarBorder, RoundedCornerShape(4.dp))
            .clickable(enabled = enabled, onClick = onClick)
            .padding(horizontal = 8.dp),
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = if (enabled) colors.toolbarText else Color(0xFF888888),
            maxLines = 1
        )
    }
}

@Composable
private fun ToolbarDivider() {
    val colors = LocalEricaColors.current
    Box(
        modifier = Modifier
            .padding(horizontal = 2.dp)
            .width(1.dp)
            .height(20.dp)
            .background(colors.toolbarBorder)
    )
}

@Composable
private fun TabStrip(
    tabs: List<com.erica.secureeditor.model.EditorTab>,
    activeTabIndex: Int,
    onSelectTab: (Int) -> Unit,
    onCloseTab: (Int) -> Unit,
    onNewTab: () -> Unit
) {
    val colors = LocalEricaColors.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .background(colors.chromeBg)
            .horizontalScroll(rememberScrollState())
            .padding(start = 6.dp, end = 6.dp, top = 4.dp),
        verticalAlignment = Alignment.Bottom,
        horizontalArrangement = Arrangement.spacedBy(3.dp)
    ) {
        tabs.forEachIndexed { index, tab ->
            val selected = index == activeTabIndex
            val tabShape = RoundedCornerShape(topStart = 4.dp, topEnd = 4.dp)
            Column(
                modifier = Modifier
                    .clip(tabShape)
                    .background(if (selected) colors.editorBg else colors.chromeBg)
                    .border(1.dp, colors.border, tabShape)
                    .clickable { onSelectTab(index) }
            ) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(2.dp)
                        .background(if (selected) colors.progressAccent else Color.Transparent)
                )
                Row(
                    modifier = Modifier.padding(start = 10.dp, end = 6.dp, top = 6.dp, bottom = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    if (tab.isReadOnly) {
                        Icon(
                            imageVector = Icons.Default.Lock,
                            contentDescription = "Read-Only",
                            tint = colors.accent,
                            modifier = Modifier.size(13.dp)
                        )
                    }
                    Text(
                        text = (if (tab.isDirty) "• " else "") + tab.title,
                        style = MaterialTheme.typography.labelMedium,
                        color = if (selected) colors.editorText else colors.chromeText,
                        fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.widthIn(min = 52.dp, max = 180.dp)
                    )
                    // Real desktop closebutton.png asset
                    Image(
                        painter = painterResource(R.drawable.ic_tab_close),
                        contentDescription = "Close Tab",
                        modifier = Modifier
                            .size(15.dp)
                            .clip(RoundedCornerShape(3.dp))
                            .clickable { onCloseTab(index) }
                    )
                }
            }
        }

        Box(
            modifier = Modifier
                .padding(bottom = 4.dp, start = 2.dp)
                .size(28.dp)
                .clip(RoundedCornerShape(4.dp))
                .background(colors.hoverBg)
                .clickable(onClick = onNewTab),
            contentAlignment = Alignment.Center
        ) {
            Icon(
                imageVector = Icons.Default.Add,
                contentDescription = "New Tab",
                tint = colors.toolbarText,
                modifier = Modifier.size(16.dp)
            )
        }
    }
}

@Composable
private fun StatusBar(
    state: EricaUiState,
    onClickTimer: () -> Unit
) {
    val colors = LocalEricaColors.current
    val tab = state.activeTab
    val mins = state.remainingLockSeconds / 60
    val secs = state.remainingLockSeconds % 60
    val timerText = "⏱ %d:%02d".format(mins, secs)

    Surface(
        color = colors.chromeBg,
        contentColor = colors.chromeText,
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.fillMaxWidth()) {
            HorizontalDivider(color = colors.border, thickness = 1.dp)
            BoxWithConstraints(
                modifier = Modifier
                    .fillMaxWidth()
                    .navigationBarsPadding()
                    .padding(horizontal = 10.dp, vertical = 5.dp)
            ) {
                val isWide = maxWidth >= 500.dp
                val modeLabel = if (isWide) {
                    if (state.newFileMode == ProtectionMode.ORGANIZATION) "New files: Organization"
                    else "New files: Password"
                } else {
                    state.newFileMode.shortLabel
                }
                val roBadge = if (tab.isReadOnly) " [RO]" else ""

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text(
                        text = "Ln ${tab.cursorLine}, Col ${tab.cursorCol} | Words: ${tab.wordCount}$roBadge",
                        style = MaterialTheme.typography.labelSmall.copy(fontSize = 11.sp),
                        fontFamily = FontFamily.Monospace,
                        color = colors.chromeText,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f)
                    )
                    Spacer(Modifier.width(8.dp))
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Text(
                            text = modeLabel,
                            style = MaterialTheme.typography.labelSmall.copy(fontSize = 11.sp),
                            color = colors.accent,
                            maxLines = 1
                        )
                        Text(
                            text = timerText,
                            style = MaterialTheme.typography.labelSmall.copy(fontSize = 11.sp),
                            fontFamily = FontFamily.Monospace,
                            color = if (state.remainingLockSeconds <= 120) colors.error else colors.chromeText,
                            modifier = Modifier
                                .clip(RoundedCornerShape(3.dp))
                                .clickable(onClick = onClickTimer)
                                .padding(horizontal = 4.dp, vertical = 1.dp)
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun TablesMasterDialog(
    formatState: EditorFormatState,
    onDismiss: () -> Unit,
    onAction: (String) -> Unit
) {
    val colors = LocalEricaColors.current
    val inTable = formatState.inTable

    EricaDialogContainer(
        title = "Tables (${formatState.tableStateLabel})",
        onDismissRequest = onDismiss,
        maxWidth = 480.dp,
        actions = {
            OutlinedButton(
                onClick = onDismiss,
                border = BorderStroke(1.dp, colors.inputBorder),
                shape = RoundedCornerShape(4.dp)
            ) { Text("Close", color = colors.dialogText) }
        }
    ) {
        TableActionSection("Create & Clipboard") {
            TableMenuRow("Insert Table…", enabled = true) { onAction("insert") }
            TableMenuRow("Copy Current Table", enabled = inTable) { onAction("copy_table") }
            TableMenuRow("Cut Current Table", enabled = inTable) { onAction("cut_table") }
            TableMenuRow("Delete Current Table", enabled = inTable, isError = true) { onAction("delete_table") }
        }
        TableActionSection("Rows & Columns") {
            TableMenuRow("Insert Row Above", enabled = inTable) { onAction("row_above") }
            TableMenuRow("Insert Row Below", enabled = inTable) { onAction("row_below") }
            TableMenuRow("Delete Current Row", enabled = inTable) { onAction("row_delete") }
            TableMenuRow("Insert Column Left", enabled = inTable) { onAction("col_left") }
            TableMenuRow("Insert Column Right", enabled = inTable) { onAction("col_right") }
            TableMenuRow("Delete Current Column", enabled = inTable) { onAction("col_delete") }
        }
        TableActionSection("Cells & Alignment") {
            TableMenuRow("Merge Selected Cells", enabled = inTable && formatState.canMerge) { onAction("merge") }
            TableMenuRow("Split Current Cell", enabled = inTable && formatState.canSplit) { onAction("split") }
            TableMenuRow("Align Current Cell Left", enabled = inTable) { onAction("align_left") }
            TableMenuRow("Align Current Cell Center", enabled = inTable) { onAction("align_center") }
            TableMenuRow("Align Current Cell Right", enabled = inTable) { onAction("align_right") }
        }
        TableActionSection("Size & Shading") {
            TableMenuRow("Resize Current Column…", enabled = inTable) { onAction("resize_col") }
            TableMenuRow("Resize Current Row…", enabled = inTable) { onAction("resize_row") }
            TableMenuRow("Resize Current Cell Padding…", enabled = inTable) { onAction("resize_cell") }
            TableMenuRow("Set Current Cell Background…", enabled = inTable) { onAction("cell_bg") }
            TableMenuRow("Set Current Row Background…", enabled = inTable) { onAction("row_bg") }
        }
        TableActionSection("Appearance & Selection") {
            TableMenuRow("Style: Plain", enabled = inTable) { onAction("style_plain") }
            TableMenuRow("Style: Blue header", enabled = inTable) { onAction("style_blue") }
            TableMenuRow("Style: Banded rows", enabled = inTable) { onAction("style_band") }
            TableMenuRow("Fit Width (100%)", enabled = inTable) { onAction("fit_width") }
            TableMenuRow("Equal Columns", enabled = inTable) { onAction("equal_cols") }
            TableMenuRow("Table Properties…", enabled = inTable) { onAction("properties") }
            TableMenuRow("Select Table", enabled = inTable) { onAction("select_table") }
            TableMenuRow("Select Row", enabled = inTable) { onAction("select_row") }
            TableMenuRow("Select Column", enabled = inTable) { onAction("select_col") }
        }
    }
}

@Composable
private fun TableActionSection(
    title: String,
    content: @Composable () -> Unit
) {
    val colors = LocalEricaColors.current
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text(
            text = title,
            style = MaterialTheme.typography.labelMedium,
            fontWeight = FontWeight.SemiBold,
            color = colors.accent
        )
        content()
    }
}

@Composable
private fun TableMenuRow(
    label: String,
    enabled: Boolean,
    isError: Boolean = false,
    onClick: () -> Unit
) {
    val colors = LocalEricaColors.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(4.dp))
            .background(colors.dialogSurface)
            .border(1.dp, colors.border, RoundedCornerShape(4.dp))
            .clickable(enabled = enabled, onClick = onClick)
            .padding(horizontal = 12.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodySmall,
            color = when {
                !enabled -> colors.mutedText.copy(alpha = 0.45f)
                isError -> colors.error
                else -> colors.dialogText
            }
        )
    }
}

@Composable
private fun RecentFilesDialog(
    recentFiles: List<RecentFileEntry>,
    onDismiss: () -> Unit,
    onSelect: (RecentFileEntry) -> Unit
) {
    val colors = LocalEricaColors.current
    EricaDialogContainer(
        title = "Recent Files",
        onDismissRequest = onDismiss,
        maxWidth = 440.dp,
        actions = {
            OutlinedButton(
                onClick = onDismiss,
                border = BorderStroke(1.dp, colors.inputBorder),
                shape = RoundedCornerShape(4.dp)
            ) { Text("Close", color = colors.dialogText) }
        }
    ) {
        if (recentFiles.isEmpty()) {
            Text(
                text = "No Recent Files",
                style = MaterialTheme.typography.bodyMedium,
                color = colors.mutedText
            )
        } else {
            recentFiles.forEach { entry ->
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(4.dp))
                        .background(colors.dialogSurface)
                        .border(1.dp, colors.border, RoundedCornerShape(4.dp))
                        .clickable { onSelect(entry) }
                        .padding(horizontal = 12.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = entry.displayName,
                        style = MaterialTheme.typography.bodyMedium,
                        color = colors.dialogText,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
        }
    }
}
