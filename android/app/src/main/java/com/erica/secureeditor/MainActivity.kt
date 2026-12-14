package com.erica.secureeditor

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.erica.secureeditor.ui.EditorScreen
import com.erica.secureeditor.ui.EricaViewModel
import com.erica.secureeditor.ui.OrganizationTokenDialog
import com.erica.secureeditor.ui.PasswordPromptDialog
import com.erica.secureeditor.ui.RecoveryRestoreDialog
import com.erica.secureeditor.ui.theme.EricaTheme

class MainActivity : ComponentActivity() {
    private val viewModel: EricaViewModel by viewModels()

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
            viewModel.onSaveAsUriSelected(uri)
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
            pendingImageSourceUri = sourceUri
            createDecryptedImageLauncher.launch("decrypted_image.png")
        }
    }

    private val createDecryptedImageLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("image/*")
    ) { destUri ->
        val source = pendingImageSourceUri
        pendingImageSourceUri = null
        if (source != null && destUri != null) {
            viewModel.onDecryptImageUrisSelected(source, destUri)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        handleIncomingIntent(intent)

        setContent {
            val state by viewModel.uiState.collectAsStateWithLifecycle()

            LaunchedEffect(state.isScreenProtected) {
                if (state.isScreenProtected) {
                    window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                } else {
                    window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
                }
            }

            EricaTheme(darkTheme = state.isDarkTheme) {
                EditorScreen(
                    state = state,
                    onNewTab = viewModel::newTab,
                    onSelectTab = viewModel::selectTab,
                    onCloseTab = viewModel::closeTab,
                    onContentChange = viewModel::updateActiveContent,
                    onOpenDocument = {
                        openDocumentLauncher.launch(arrayOf("*/*"))
                    },
                    onSaveDocument = {
                        if (state.activeTab.uri != null) {
                            viewModel.onSaveCurrentTabToExistingUri()
                        } else {
                            val suggested = suggestEricaFilename(state.activeTab.title)
                            createDocumentLauncher.launch(suggested)
                        }
                    },
                    onSaveAsDocument = {
                        val suggested = suggestEricaFilename(state.activeTab.title)
                        createDocumentLauncher.launch(suggested)
                    },
                    onSetNewFileMode = viewModel::setNewFileMode,
                    onOpenOrgDialog = viewModel::openOrganizationDialog,
                    onEncryptImage = {
                        pickImageToEncryptLauncher.launch(arrayOf("image/*"))
                    },
                    onDecryptImage = {
                        pickEimgToDecryptLauncher.launch(arrayOf("*/*"))
                    },
                    onToggleTheme = viewModel::toggleTheme,
                    onToggleScreenProtection = viewModel::toggleScreenProtection,
                    onZoomIn = { viewModel.adjustFontSize(2f) },
                    onZoomOut = { viewModel.adjustFontSize(-2f) },
                    onDismissStatus = viewModel::clearStatusMessage
                )

                if (state.showOrgDialog) {
                    OrganizationTokenDialog(
                        isCurrentlyEnrolled = state.isOrgEnrolled,
                        onDismiss = viewModel::dismissOrganizationDialog,
                        onSave = viewModel::saveOrganizationEnrollment,
                        onRemove = viewModel::removeOrganizationEnrollment
                    )
                }

                val prompt = state.passwordPrompt
                if (prompt != null) {
                    PasswordPromptDialog(
                        action = prompt,
                        onDismiss = viewModel::dismissPasswordPrompt,
                        onSubmit = viewModel::submitPasswordPrompt
                    )
                }

                if (state.pendingRecoveryTabs.isNotEmpty()) {
                    RecoveryRestoreDialog(
                        tabCount = state.pendingRecoveryTabs.size,
                        onRestore = viewModel::restoreRecoverySnapshot,
                        onDiscard = viewModel::discardRecoverySnapshot
                    )
                }
            }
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

    private fun suggestEricaFilename(title: String): String {
        val base = title.trim().ifEmpty { "document" }
        return if (base.endsWith(".erica", ignoreCase = true)) base else "$base.erica"
    }
}
