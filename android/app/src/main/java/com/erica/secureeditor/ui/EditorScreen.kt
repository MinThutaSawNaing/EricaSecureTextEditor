package com.erica.secureeditor.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.DarkMode
import androidx.compose.material.icons.filled.FolderOpen
import androidx.compose.material.icons.filled.Image
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.LightMode
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material.icons.filled.Save
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material.icons.filled.ZoomIn
import androidx.compose.material.icons.filled.ZoomOut
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.erica.secureeditor.model.ProtectionMode

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun EditorScreen(
    state: EricaUiState,
    onNewTab: () -> Unit,
    onSelectTab: (Int) -> Unit,
    onCloseTab: (Int) -> Unit,
    onContentChange: (String) -> Unit,
    onOpenDocument: () -> Unit,
    onSaveDocument: () -> Unit,
    onSaveAsDocument: () -> Unit,
    onSetNewFileMode: (ProtectionMode) -> Unit,
    onOpenOrgDialog: () -> Unit,
    onEncryptImage: () -> Unit,
    onDecryptImage: () -> Unit,
    onToggleTheme: () -> Unit,
    onToggleScreenProtection: () -> Unit,
    onZoomIn: () -> Unit,
    onZoomOut: () -> Unit,
    onDismissStatus: () -> Unit
) {
    val snackbarHostState = remember { SnackbarHostState() }
    var overflowExpanded by remember { mutableStateOf(false) }

    LaunchedEffect(state.statusMessage) {
        val msg = state.statusMessage
        if (msg != null) {
            snackbarHostState.showSnackbar(msg)
            onDismissStatus()
        }
    }

    Scaffold(
        modifier = Modifier
            .fillMaxSize()
            .imePadding(),
        snackbarHost = { SnackbarHost(snackbarHostState) },
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text(
                            text = "Erica Secure Editor",
                            style = MaterialTheme.typography.titleMedium,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Text(
                            text = state.newFileMode.label,
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.primary
                        )
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.surface
                ),
                actions = {
                    IconButton(onClick = onOpenDocument) {
                        Icon(Icons.Default.FolderOpen, contentDescription = "Open Encrypted")
                    }
                    IconButton(onClick = onSaveDocument) {
                        Icon(Icons.Default.Save, contentDescription = "Save Encrypted")
                    }
                    Box {
                        IconButton(onClick = { overflowExpanded = true }) {
                            Icon(Icons.Default.MoreVert, contentDescription = "Menu")
                        }
                        DropdownMenu(
                            expanded = overflowExpanded,
                            onDismissRequest = { overflowExpanded = false }
                        ) {
                            DropdownMenuItem(
                                text = { Text("Save As Encrypted (.erica)") },
                                leadingIcon = { Icon(Icons.Default.Save, null) },
                                onClick = {
                                    overflowExpanded = false
                                    onSaveAsDocument()
                                }
                            )
                            HorizontalDivider()
                            DropdownMenuItem(
                                text = {
                                    Text(
                                        if (state.newFileMode == ProtectionMode.PASSWORD)
                                            "✓ New Files: Password Mode"
                                        else
                                            "New Files: Password Mode"
                                    )
                                },
                                leadingIcon = { Icon(Icons.Default.Lock, null) },
                                onClick = {
                                    overflowExpanded = false
                                    onSetNewFileMode(ProtectionMode.PASSWORD)
                                }
                            )
                            DropdownMenuItem(
                                text = {
                                    Text(
                                        if (state.newFileMode == ProtectionMode.ORGANIZATION)
                                            "✓ New Files: Organization Mode"
                                        else
                                            "New Files: Organization Mode"
                                    )
                                },
                                leadingIcon = { Icon(Icons.Default.Security, null) },
                                onClick = {
                                    overflowExpanded = false
                                    onSetNewFileMode(ProtectionMode.ORGANIZATION)
                                }
                            )
                            DropdownMenuItem(
                                text = { Text("Configure Organization Tokens") },
                                leadingIcon = { Icon(Icons.Default.Key, null) },
                                onClick = {
                                    overflowExpanded = false
                                    onOpenOrgDialog()
                                }
                            )
                            HorizontalDivider()
                            DropdownMenuItem(
                                text = { Text("Encrypt Image (.eimg)") },
                                leadingIcon = { Icon(Icons.Default.Image, null) },
                                onClick = {
                                    overflowExpanded = false
                                    onEncryptImage()
                                }
                            )
                            DropdownMenuItem(
                                text = { Text("Decrypt Image (.eimg)") },
                                leadingIcon = { Icon(Icons.Default.Image, null) },
                                onClick = {
                                    overflowExpanded = false
                                    onDecryptImage()
                                }
                            )
                            HorizontalDivider()
                            DropdownMenuItem(
                                text = { Text("Zoom In") },
                                leadingIcon = { Icon(Icons.Default.ZoomIn, null) },
                                onClick = {
                                    overflowExpanded = false
                                    onZoomIn()
                                }
                            )
                            DropdownMenuItem(
                                text = { Text("Zoom Out") },
                                leadingIcon = { Icon(Icons.Default.ZoomOut, null) },
                                onClick = {
                                    overflowExpanded = false
                                    onZoomOut()
                                }
                            )
                            DropdownMenuItem(
                                text = {
                                    Text(if (state.isDarkTheme) "Light Theme" else "Dark Theme")
                                },
                                leadingIcon = {
                                    Icon(
                                        if (state.isDarkTheme) Icons.Default.LightMode else Icons.Default.DarkMode,
                                        null
                                    )
                                },
                                onClick = {
                                    overflowExpanded = false
                                    onToggleTheme()
                                }
                            )
                            DropdownMenuItem(
                                text = {
                                    Text(
                                        if (state.isScreenProtected)
                                            "✓ Block Screenshots"
                                        else
                                            "Block Screenshots"
                                    )
                                },
                                leadingIcon = { Icon(Icons.Default.VisibilityOff, null) },
                                onClick = {
                                    overflowExpanded = false
                                    onToggleScreenProtection()
                                }
                            )
                        }
                    }
                }
            )
        },
        bottomBar = {
            val tab = state.activeTab
            val docModeLabel = tab.protectionMode?.label ?: "Unsaved (${state.newFileMode.label})"
            Surface(
                color = MaterialTheme.colorScheme.surfaceVariant,
                tonalElevation = 2.dp
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 12.dp, vertical = 6.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = docModeLabel,
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f)
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = "${tab.wordCount} words  •  ${tab.content.length} chars",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }
    ) { innerPadding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
        ) {
            Column(modifier = Modifier.fillMaxSize()) {
                // Multi-tab strip
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.6f))
                        .horizontalScroll(rememberScrollState())
                        .padding(horizontal = 6.dp, vertical = 4.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    state.tabs.forEachIndexed { index, tab ->
                        val selected = index == state.activeTabIndex
                        val bg = if (selected) {
                            MaterialTheme.colorScheme.primaryContainer
                        } else {
                            MaterialTheme.colorScheme.surface
                        }
                        val fg = if (selected) {
                            MaterialTheme.colorScheme.onPrimaryContainer
                        } else {
                            MaterialTheme.colorScheme.onSurface
                        }
                        Row(
                            modifier = Modifier
                                .clip(RoundedCornerShape(8.dp))
                                .background(bg)
                                .clickable { onSelectTab(index) }
                                .padding(start = 10.dp, end = 4.dp, top = 6.dp, bottom = 6.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = (if (tab.isDirty) "• " else "") + tab.title,
                                style = MaterialTheme.typography.labelMedium,
                                color = fg,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            Spacer(Modifier.width(4.dp))
                            Icon(
                                imageVector = Icons.Default.Close,
                                contentDescription = "Close Tab",
                                tint = fg.copy(alpha = 0.7f),
                                modifier = Modifier
                                    .size(16.dp)
                                    .clickable { onCloseTab(index) }
                            )
                        }
                    }
                    IconButton(
                        onClick = onNewTab,
                        modifier = Modifier.size(32.dp)
                    ) {
                        Icon(
                            imageVector = Icons.Default.Add,
                            contentDescription = "New Tab",
                            modifier = Modifier.size(18.dp)
                        )
                    }
                }

                HorizontalDivider()

                // Document editor surface
                val activeTab = state.activeTab
                val editorScroll = rememberScrollState()
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .background(MaterialTheme.colorScheme.background)
                        .verticalScroll(editorScroll)
                        .padding(16.dp)
                ) {
                    if (activeTab.content.isEmpty()) {
                        Text(
                            text = "Start writing your encrypted note...",
                            style = TextStyle(
                                fontSize = state.editorFontSizeSp.sp,
                                color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.55f),
                                fontFamily = FontFamily.SansSerif
                            )
                        )
                    }
                    BasicTextField(
                        value = activeTab.content,
                        onValueChange = onContentChange,
                        textStyle = TextStyle(
                            fontSize = state.editorFontSizeSp.sp,
                            lineHeight = (state.editorFontSizeSp * 1.45f).sp,
                            color = MaterialTheme.colorScheme.onBackground,
                            fontFamily = FontFamily.SansSerif
                        ),
                        cursorBrush = SolidColor(MaterialTheme.colorScheme.primary),
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(640.dp)
                    )
                }
            }

            if (state.isBusy) {
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .background(MaterialTheme.colorScheme.scrim.copy(alpha = 0.45f)),
                    contentAlignment = Alignment.Center
                ) {
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        tonalElevation = 6.dp
                    ) {
                        Column(
                            modifier = Modifier.padding(24.dp),
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.spacedBy(12.dp)
                        ) {
                            CircularProgressIndicator()
                            Text(
                                text = state.busyMessage.ifBlank { "Working..." },
                                style = MaterialTheme.typography.bodyMedium
                            )
                        }
                    }
                }
            }
        }
    }
}
