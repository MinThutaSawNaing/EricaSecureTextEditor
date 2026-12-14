package com.erica.secureeditor

import android.content.Intent
import android.graphics.Color
import android.net.Uri
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.erica.secureeditor.model.HtmlCodec
import com.erica.secureeditor.ui.AboutEricaDialog
import com.erica.secureeditor.ui.ConfirmAlertDialog
import com.erica.secureeditor.ui.ConfirmDialogState
import com.erica.secureeditor.ui.EditorScreen
import com.erica.secureeditor.ui.EricaViewModel
import com.erica.secureeditor.ui.InfoAlertDialog
import com.erica.secureeditor.ui.InfoDialogState
import com.erica.secureeditor.ui.OrganizationTokenDialog
import com.erica.secureeditor.ui.PasswordPromptDialog
import com.erica.secureeditor.ui.RecoveryRestoreDialog
import com.erica.secureeditor.ui.RichTextEditorController
import com.erica.secureeditor.ui.UnsavedChangesDialog
import com.erica.secureeditor.ui.theme.EricaTheme

class MainActivity : ComponentActivity() {
    private val viewModel: EricaViewModel by viewModels()
    private val editorController = RichTextEditorController()

    private var pendingImageSourceUri: Uri? = null

    private val openDocumentLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            runCatching {
                contentResolver.takePersistableUriPermission(
                    uri,
                    Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION
                )
            }
            viewModel.onOpenDocumentUri(uri)
        }
    }

    private val createDocumentLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri ->
        if (uri != null) {
            runCatching {
                contentResolver.takePersistableUriPermission(
                    uri,
                    Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION
                )
            }
            viewModel.onSaveAsUriSelected(uri)
        } else {
            viewModel.dismissCloseTabPrompt()
        }
    }

    private val pickImageToEncryptLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { sourceUri ->
        if (sourceUri != null) {
            pendingImageSourceUri = sourceUri
            createEncryptedImageLauncher.launch("encrypted_image.eimg")
        }
    }

    private val createEncryptedImageLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { destUri ->
        val source = pendingImageSourceUri
        pendingImageSourceUri = null
        if (source != null && destUri != null) {
            viewModel.onEncryptImageUrisSelected(source, destUri)
        }
    }

    private val pickEimgToDecryptLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { sourceUri ->
        if (sourceUri != null) {
            viewModel.onDecryptImageSourceSelected(sourceUri)
        }
    }

    private val createDecryptedImageLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("image/*")
    ) { destUri ->
        if (destUri != null) {
            viewModel.onDecryptedImageDestinationSelected(destUri)
        } else {
            viewModel.cancelPendingDecryptedImageSave()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()

        handleIncomingIntent(intent)

        setContent {
            val state by viewModel.uiState.collectAsStateWithLifecycle()

            LaunchedEffect(state.isDarkTheme) {
                if (state.isDarkTheme) {
                    enableEdgeToEdge(
                        statusBarStyle = SystemBarStyle.dark(Color.parseColor("#2D2D30")),
                        navigationBarStyle = SystemBarStyle.dark(Color.parseColor("#2D2D30"))
                    )
                } else {
                    enableEdgeToEdge(
                        statusBarStyle = SystemBarStyle.light(
                            Color.parseColor("#E0E0E0"),
                            Color.parseColor("#2D2D30")
                        ),
                        navigationBarStyle = SystemBarStyle.light(
                            Color.parseColor("#E0E0E0"),
                            Color.parseColor("#2D2D30")
                        )
                    )
                }
            }

            LaunchedEffect(state.isScreenProtected) {
                if (state.isScreenProtected) {
                    window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                } else {
                    window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
                }
            }

            // Launch Save Decrypted Image picker once decryption extracts original extension
            LaunchedEffect(state.pendingDecryptedImage) {
                val pending = state.pendingDecryptedImage
                if (pending != null) {
                    createDecryptedImageLauncher.launch(pending.suggestedFileName)
                }
            }

            EricaTheme(darkTheme = state.isDarkTheme) {
                EditorScreen(
                    state = state,
                    remainingLockSecondsFlow = viewModel.remainingLockSeconds,
                    editorController = editorController,
                    onDocumentChanged = viewModel::onEditorDocumentChanged,
                    onFormatStateChanged = viewModel::onFormatStateChanged,
                    onLinkClicked = { url ->
                        if (HtmlCodec.isSafeExternalUrl(url)) {
                            runCatching {
                                startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
                            }.onFailure {
                                viewModel.showInfoDialog("Link Error", "Could not open link in browser.")
                            }
                        } else {
                            viewModel.showInfoDialog(
                                "Blocked Link",
                                "Only http:// and https:// links can be opened."
                            )
                        }
                    },
                    onSecureCopyPayload = viewModel::performSecureCopy,
                    onPasteRequested = {
                        val (plain, html) = viewModel.readClipboardForPaste()
                        editorController.pastePayload(plain, html)
                    },
                    onSecureClearEditor = {
                        editorController.secureClear()
                        viewModel.markActiveTabClearedAfterSecureClear()
                    },
                    onInfoMessage = viewModel::showInfoDialog,
                    onNewTab = {
                        editorController.flushDocument { viewModel.newTab() }
                    },
                    onSelectTab = { idx ->
                        editorController.flushDocument { viewModel.selectTab(idx) }
                    },
                    onCloseTab = { idx ->
                        editorController.flushDocument { viewModel.requestCloseTab(idx) }
                    },
                    onOpenDocument = {
                        openDocumentLauncher.launch(arrayOf("*/*"))
                    },
                    onOpenRecentFile = { entry ->
                        viewModel.onOpenDocumentUri(Uri.parse(entry.uriString))
                    },
                    onReopenLastSession = viewModel::reopenLastSession,
                    onSaveDocument = {
                        editorController.flushDocument {
                            val active = viewModel.uiState.value.activeTab
                            if (active.uri != null) {
                                viewModel.onSaveCurrentTabToExistingUri()
                            } else {
                                val suggested = viewModel.suggestEricaFilename(active.title)
                                createDocumentLauncher.launch(suggested)
                            }
                        }
                    },
                    onSaveAsDocument = {
                        editorController.flushDocument {
                            val active = viewModel.uiState.value.activeTab
                            val suggested = viewModel.suggestEricaFilename(active.title)
                            createDocumentLauncher.launch(suggested)
                        }
                    },
                    onEncryptImage = {
                        pickImageToEncryptLauncher.launch(arrayOf("image/*"))
                    },
                    onDecryptImage = {
                        pickEimgToDecryptLauncher.launch(arrayOf("*/*"))
                    },
                    onLockFile = viewModel::requestLockActiveFile,
                    onUnlockFile = viewModel::requestUnlockActiveFile,
                    onExitApp = {
                        editorController.flushDocument {
                            viewModel.onAppBackgrounded()
                            finishAndRemoveTask()
                        }
                    },
                    onSetNewFileMode = viewModel::setNewFileMode,
                    onConfigureOrgTokens = viewModel::requestConfigureOrganizationTokens,
                    onRemoveOrgTokens = viewModel::requestRemoveOrganizationTokens,
                    onToggleScreenProtection = viewModel::toggleScreenProtection,
                    onZoomIn = viewModel::zoomIn,
                    onZoomOut = viewModel::zoomOut,
                    onResetZoom = viewModel::resetZoom,
                    onToggleTheme = viewModel::toggleTheme,
                    onToggleFormatToolbar = viewModel::toggleFormatToolbar,
                    onSetIdleTimeout = viewModel::setIdleTimeoutSeconds,
                    onShowAbout = viewModel::showAboutDialog,
                    onDismissStatus = viewModel::clearStatusMessage
                )

                // Organization Token Enrollment Dialog
                if (state.showOrgDialog) {
                    OrganizationTokenDialog(
                        isCurrentlyEnrolled = state.isOrgEnrolled,
                        onDismiss = viewModel::dismissOrganizationDialog,
                        onSave = viewModel::saveOrganizationEnrollment,
                        onRemove = {
                            viewModel.dismissOrganizationDialog()
                            viewModel.requestRemoveOrganizationTokens()
                        }
                    )
                }

                // Password Prompt Dialog
                val prompt = state.passwordPrompt
                if (prompt != null) {
                    PasswordPromptDialog(
                        action = prompt,
                        onDismiss = viewModel::dismissPasswordPrompt,
                        onSubmit = viewModel::submitPasswordPrompt
                    )
                }

                // Recovery Snapshot Dialog
                if (state.pendingRecoveryTabs.isNotEmpty()) {
                    RecoveryRestoreDialog(
                        tabCount = state.pendingRecoveryTabs.size,
                        onRestore = viewModel::restoreRecoverySnapshot,
                        onDiscard = viewModel::discardRecoverySnapshot
                    )
                }

                // Unsaved Changes Prompt on Tab Close
                val pendingClose = state.pendingCloseTab
                if (pendingClose != null) {
                    UnsavedChangesDialog(
                        tabTitle = pendingClose.title,
                        onSave = {
                            viewModel.saveAndClosePendingTab { suggested ->
                                createDocumentLauncher.launch(suggested)
                            }
                        },
                        onDiscard = viewModel::discardAndClosePendingTab,
                        onCancel = viewModel::dismissCloseTabPrompt
                    )
                }

                // Post-save "Clear Editor?" Prompt (exact desktop behavior)
                if (state.pendingClearAfterSavePrompt) {
                    ConfirmAlertDialog(
                        state = ConfirmDialogState(
                            title = "Clear Editor?",
                            message = "File saved. Clear editor content?",
                            confirmLabel = "Yes",
                            dismissLabel = "No",
                            onConfirm = {
                                editorController.secureClear()
                                viewModel.markActiveTabClearedAfterSecureClear()
                            }
                        ),
                        onDismiss = viewModel::dismissClearAfterSavePrompt
                    )
                }

                // Generic Confirm Dialog (Lock/Unlock/Replace/Remove Org Tokens)
                val confirm = state.confirmDialog
                if (confirm != null) {
                    ConfirmAlertDialog(
                        state = confirm,
                        onDismiss = viewModel::dismissConfirmDialog
                    )
                }

                // Generic Info / Warning Dialog
                val info = state.infoDialog
                if (info != null) {
                    InfoAlertDialog(
                        state = info,
                        onDismiss = viewModel::dismissInfoDialog
                    )
                }

                // About Erica Dialog (with real logo + exact credits)
                if (state.showAboutDialog) {
                    AboutEricaDialog(onDismiss = viewModel::dismissAboutDialog)
                }

                // Idle Auto-Lock Timeout Reached Dialog
                if (state.autoLockTriggered) {
                    InfoAlertDialog(
                        state = InfoDialogState(
                            title = "Auto Lock",
                            message = "Timer exceeded. Erica will now close."
                        ),
                        onDismiss = {
                            viewModel.onAppBackgrounded()
                            finishAndRemoveTask()
                        }
                    )
                }
            }
        }
    }

    override fun onStop() {
        super.onStop()
        editorController.flushDocument {
            viewModel.onAppBackgrounded()
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleIncomingIntent(intent)
    }

    private fun handleIncomingIntent(intent: Intent?) {
        if (intent?.action == Intent.ACTION_VIEW) {
            intent.data?.let(viewModel::onOpenDocumentUri)
        }
    }
}
