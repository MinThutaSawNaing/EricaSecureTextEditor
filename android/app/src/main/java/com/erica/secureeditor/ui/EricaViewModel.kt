package com.erica.secureeditor.ui

import android.app.Application
import android.content.Context
import android.net.Uri
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.erica.secureeditor.crypto.EricaCrypto
import com.erica.secureeditor.crypto.KeystoreTokenVault
import com.erica.secureeditor.crypto.OrganizationTokenPair
import com.erica.secureeditor.data.DocumentOpenInspection
import com.erica.secureeditor.data.DocumentRepository
import com.erica.secureeditor.data.RecoveryManager
import com.erica.secureeditor.model.EditorTab
import com.erica.secureeditor.model.HtmlCodec
import com.erica.secureeditor.model.ProtectionMode
import com.erica.secureeditor.model.RecoveryTabSnapshot
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

sealed class PasswordPromptAction {
    data class OpenDocument(val uri: Uri, val displayName: String, val cipherBytes: ByteArray) : PasswordPromptAction()
    data class SaveDocument(val uri: Uri, val tabId: String, val isSaveAs: Boolean) : PasswordPromptAction()
    data class EncryptImage(val sourceImageUri: Uri, val destUri: Uri) : PasswordPromptAction()
    data class DecryptImage(val sourceEimgUri: Uri, val cipherBytes: ByteArray, val destUri: Uri) : PasswordPromptAction()
}

data class EricaUiState(
    val tabs: List<EditorTab> = listOf(EditorTab()),
    val activeTabIndex: Int = 0,
    val newFileMode: ProtectionMode = ProtectionMode.PASSWORD,
    val isOrgEnrolled: Boolean = false,
    val isDarkTheme: Boolean = true,
    val isScreenProtected: Boolean = true,
    val editorFontSizeSp: Float = 15f,
    val isBusy: Boolean = false,
    val busyMessage: String = "",
    val statusMessage: String? = null,
    val showOrgDialog: Boolean = false,
    val passwordPrompt: PasswordPromptAction? = null,
    val pendingRecoveryTabs: List<RecoveryTabSnapshot> = emptyList()
) {
    val activeTab: EditorTab
        get() = tabs.getOrElse(activeTabIndex) { tabs.first() }
}

class EricaViewModel(application: Application) : AndroidViewModel(application) {
    private val prefs = application.getSharedPreferences("erica_ui_prefs", Context.MODE_PRIVATE)
    private val vault = KeystoreTokenVault(application)
    private val repository = DocumentRepository(application)
    private val recoveryManager = RecoveryManager(application, vault)

    private val _uiState = MutableStateFlow(
        EricaUiState(
            isOrgEnrolled = vault.hasOrganizationTokens(),
            newFileMode = if (vault.hasOrganizationTokens() && prefs.getBoolean("use_org_mode", false)) {
                ProtectionMode.ORGANIZATION
            } else {
                ProtectionMode.PASSWORD
            },
            isDarkTheme = prefs.getBoolean("dark_theme", true),
            isScreenProtected = prefs.getBoolean("screen_protected", true),
            editorFontSizeSp = prefs.getFloat("font_size_sp", 15f)
        )
    )
    val uiState: StateFlow<EricaUiState> = _uiState.asStateFlow()

    private var recoveryAutosaveJob: Job? = null

    init {
        checkRecoverySnapshot()
    }

    private fun checkRecoverySnapshot() {
        viewModelScope.launch {
            val recovered = withContext(Dispatchers.IO) {
                if (recoveryManager.hasSnapshot()) recoveryManager.loadSnapshot() else emptyList()
            }
            if (recovered.isNotEmpty()) {
                _uiState.update { it.copy(pendingRecoveryTabs = recovered) }
            }
        }
    }

    fun restoreRecoverySnapshot() {
        val snapshots = _uiState.value.pendingRecoveryTabs
        if (snapshots.isEmpty()) return
        val restoredTabs = snapshots.map { snap ->
            val plain = HtmlCodec.htmlToPlainText(snap.html)
            EditorTab(
                title = snap.title,
                content = plain,
                uri = snap.uriString?.let(Uri::parse),
                isDirty = true,
                wordCount = runCatching { EricaCrypto.countWords(plain) }.getOrDefault(0)
            )
        }
        _uiState.update {
            it.copy(
                tabs = restoredTabs,
                activeTabIndex = 0,
                pendingRecoveryTabs = emptyList(),
                statusMessage = "Restored ${restoredTabs.size} tab(s) from encrypted recovery snapshot."
            )
        }
        viewModelScope.launch(Dispatchers.IO) { recoveryManager.clearSnapshot() }
    }

    fun discardRecoverySnapshot() {
        _uiState.update { it.copy(pendingRecoveryTabs = emptyList()) }
        viewModelScope.launch(Dispatchers.IO) { recoveryManager.clearSnapshot() }
    }

    fun newTab() {
        _uiState.update { state ->
            val updated = state.tabs + EditorTab(title = "Untitled ${state.tabs.size + 1}")
            state.copy(tabs = updated, activeTabIndex = updated.lastIndex)
        }
    }

    fun selectTab(index: Int) {
        _uiState.update { state ->
            if (index in state.tabs.indices) state.copy(activeTabIndex = index) else state
        }
    }

    fun closeTab(index: Int) {
        _uiState.update { state ->
            if (state.tabs.size <= 1) {
                state.copy(tabs = listOf(EditorTab()), activeTabIndex = 0)
            } else {
                val updated = state.tabs.toMutableList().apply { removeAt(index) }
                val nextIndex = state.activeTabIndex.coerceAtMost(updated.lastIndex)
                state.copy(tabs = updated, activeTabIndex = nextIndex)
            }
        }
        scheduleRecoveryAutosave()
    }

    fun updateActiveContent(newText: String) {
        val words = runCatching { EricaCrypto.countWords(newText) }
            .getOrDefault(newText.trim().split(Regex("\\s+")).count { it.isNotEmpty() })
        _uiState.update { state ->
            val tabs = state.tabs.toMutableList()
            val idx = state.activeTabIndex.coerceIn(tabs.indices)
            tabs[idx] = tabs[idx].copy(content = newText, isDirty = true, wordCount = words)
            state.copy(tabs = tabs)
        }
        scheduleRecoveryAutosave()
    }

    fun adjustFontSize(delta: Float) {
        _uiState.update { state ->
            val next = (state.editorFontSizeSp + delta).coerceIn(11f, 28f)
            prefs.edit().putFloat("font_size_sp", next).apply()
            state.copy(editorFontSizeSp = next)
        }
    }

    fun toggleTheme() {
        _uiState.update { state ->
            val next = !state.isDarkTheme
            prefs.edit().putBoolean("dark_theme", next).apply()
            state.copy(isDarkTheme = next)
        }
    }

    fun toggleScreenProtection() {
        _uiState.update { state ->
            val next = !state.isScreenProtected
            prefs.edit().putBoolean("screen_protected", next).apply()
            state.copy(
                isScreenProtected = next,
                statusMessage = if (next) "Screen privacy enabled (screenshots blocked)." else "Screen privacy disabled."
            )
        }
    }

    fun setNewFileMode(mode: ProtectionMode) {
        if (mode == ProtectionMode.ORGANIZATION && !vault.hasOrganizationTokens()) {
            _uiState.update {
                it.copy(
                    showOrgDialog = true,
                    statusMessage = "Configure organization tokens before selecting Organization Token Mode."
                )
            }
            return
        }
        prefs.edit().putBoolean("use_org_mode", mode == ProtectionMode.ORGANIZATION).apply()
        _uiState.update {
            it.copy(
                newFileMode = mode,
                statusMessage = "New files will use ${mode.label}."
            )
        }
    }

    fun openOrganizationDialog() {
        _uiState.update { it.copy(showOrgDialog = true) }
    }

    fun dismissOrganizationDialog() {
        _uiState.update { it.copy(showOrgDialog = false) }
    }

    fun saveOrganizationEnrollment(token1: String, token2: String) {
        viewModelScope.launch {
            runCatching {
                withContext(Dispatchers.Default) {
                    val validated = EricaCrypto.validateOrganizationTokens(token1, token2)
                    vault.saveOrganizationTokens(validated)
                }
            }.onSuccess {
                prefs.edit().putBoolean("use_org_mode", true).apply()
                _uiState.update {
                    it.copy(
                        isOrgEnrolled = true,
                        newFileMode = ProtectionMode.ORGANIZATION,
                        showOrgDialog = false,
                        statusMessage = "Organization tokens saved in Android Keystore. Organization Token Mode active."
                    )
                }
            }.onFailure { err ->
                _uiState.update { it.copy(statusMessage = err.message ?: "Failed to save organization tokens.") }
            }
        }
    }

    fun removeOrganizationEnrollment() {
        vault.clearOrganizationTokens()
        prefs.edit().putBoolean("use_org_mode", false).apply()
        _uiState.update {
            it.copy(
                isOrgEnrolled = false,
                newFileMode = ProtectionMode.PASSWORD,
                showOrgDialog = false,
                statusMessage = "Local organization tokens removed. Switched new files to Password Mode."
            )
        }
    }

    fun onOpenDocumentUri(uri: Uri) {
        viewModelScope.launch {
            setBusy(true, "Inspecting encrypted file...")
            val result = runCatching {
                withContext(Dispatchers.IO) {
                    val name = repository.queryDisplayName(uri)
                    val inspection = repository.inspectFile(uri)
                    name to inspection
                }
            }
            result.onFailure { err ->
                setBusy(false)
                _uiState.update { it.copy(statusMessage = "Failed to open file: ${err.message}") }
            }.onSuccess { (name, inspection) ->
                when (inspection) {
                    is DocumentOpenInspection.OrganizationFile -> {
                        val tokens = vault.loadOrganizationTokens()
                        if (tokens == null) {
                            setBusy(false)
                            _uiState.update {
                                it.copy(statusMessage = "This file requires Organization Token Mode. Configure your organization tokens first.")
                            }
                            return@onSuccess
                        }
                        setBusy(true, "Decrypting organization document...")
                        val decrypted = runCatching {
                            withContext(Dispatchers.Default) {
                                EricaCrypto.decryptOrganizationText(inspection.bytes, tokens)
                            }
                        }
                        setBusy(false)
                        decrypted.onSuccess { html ->
                            openTabWithContent(uri, name, html, ProtectionMode.ORGANIZATION, password = null)
                        }.onFailure { err ->
                            _uiState.update { it.copy(statusMessage = err.message ?: "Organization decryption failed.") }
                        }
                    }
                    is DocumentOpenInspection.PasswordFile -> {
                        setBusy(false)
                        _uiState.update {
                            it.copy(
                                passwordPrompt = PasswordPromptAction.OpenDocument(
                                    uri = uri,
                                    displayName = name,
                                    cipherBytes = inspection.bytes
                                )
                            )
                        }
                    }
                }
            }
        }
    }

    fun onSaveCurrentTabToExistingUri() {
        val tab = _uiState.value.activeTab
        val uri = tab.uri ?: return
        val mode = tab.protectionMode ?: _uiState.value.newFileMode
        when (mode) {
            ProtectionMode.ORGANIZATION -> saveTabWithOrganization(uri, tab.id)
            ProtectionMode.PASSWORD -> {
                val cachedPw = tab.cachedPassword
                if (cachedPw != null) {
                    saveTabWithPassword(uri, tab.id, cachedPw)
                } else {
                    _uiState.update {
                        it.copy(passwordPrompt = PasswordPromptAction.SaveDocument(uri, tab.id, isSaveAs = false))
                    }
                }
            }
        }
    }

    fun onSaveAsUriSelected(uri: Uri) {
        val tab = _uiState.value.activeTab
        when (_uiState.value.newFileMode) {
            ProtectionMode.ORGANIZATION -> saveTabWithOrganization(uri, tab.id)
            ProtectionMode.PASSWORD -> {
                _uiState.update {
                    it.copy(passwordPrompt = PasswordPromptAction.SaveDocument(uri, tab.id, isSaveAs = true))
                }
            }
        }
    }

    fun onEncryptImageUrisSelected(sourceImageUri: Uri, destEimgUri: Uri) {
        when (_uiState.value.newFileMode) {
            ProtectionMode.ORGANIZATION -> {
                val tokens = vault.loadOrganizationTokens()
                if (tokens == null) {
                    _uiState.update { it.copy(statusMessage = "Configure organization tokens first.") }
                    return
                }
                encryptImage(sourceImageUri, destEimgUri, ProtectionMode.ORGANIZATION, null, tokens)
            }
            ProtectionMode.PASSWORD -> {
                _uiState.update {
                    it.copy(passwordPrompt = PasswordPromptAction.EncryptImage(sourceImageUri, destEimgUri))
                }
            }
        }
    }

    fun onDecryptImageUrisSelected(sourceEimgUri: Uri, destImageUri: Uri) {
        viewModelScope.launch {
            setBusy(true, "Inspecting encrypted image...")
            val bytesResult = runCatching {
                withContext(Dispatchers.IO) { repository.readBytes(sourceEimgUri) }
            }
            bytesResult.onFailure { err ->
                setBusy(false)
                _uiState.update { it.copy(statusMessage = "Cannot read image: ${err.message}") }
            }.onSuccess { bytes ->
                if (EricaCrypto.isOrganizationData(bytes)) {
                    val tokens = vault.loadOrganizationTokens()
                    if (tokens == null) {
                        setBusy(false)
                        _uiState.update { it.copy(statusMessage = "This encrypted image requires Organization Token Mode.") }
                        return@onSuccess
                    }
                    decryptImage(bytes, destImageUri, password = null, tokens = tokens)
                } else {
                    setBusy(false)
                    _uiState.update {
                        it.copy(passwordPrompt = PasswordPromptAction.DecryptImage(sourceEimgUri, bytes, destImageUri))
                    }
                }
            }
        }
    }

    fun submitPasswordPrompt(password: String) {
        val action = _uiState.value.passwordPrompt ?: return
        _uiState.update { it.copy(passwordPrompt = null) }
        when (action) {
            is PasswordPromptAction.OpenDocument -> {
                viewModelScope.launch {
                    setBusy(true, "Decrypting document...")
                    val result = runCatching {
                        withContext(Dispatchers.Default) {
                            EricaCrypto.decryptPasswordText(action.cipherBytes, password)
                        }
                    }
                    setBusy(false)
                    result.onSuccess { html ->
                        openTabWithContent(action.uri, action.displayName, html, ProtectionMode.PASSWORD, password)
                    }.onFailure { err ->
                        _uiState.update { it.copy(statusMessage = err.message ?: "Incorrect password or corrupted file.") }
                    }
                }
            }
            is PasswordPromptAction.SaveDocument -> {
                saveTabWithPassword(action.uri, action.tabId, password)
            }
            is PasswordPromptAction.EncryptImage -> {
                encryptImage(action.sourceImageUri, action.destUri, ProtectionMode.PASSWORD, password, null)
            }
            is PasswordPromptAction.DecryptImage -> {
                decryptImage(action.cipherBytes, action.destUri, password = password, tokens = null)
            }
        }
    }

    fun dismissPasswordPrompt() {
        _uiState.update { it.copy(passwordPrompt = null) }
    }

    fun clearStatusMessage() {
        _uiState.update { it.copy(statusMessage = null) }
    }

    private fun saveTabWithPassword(uri: Uri, tabId: String, password: String) {
        val tab = _uiState.value.tabs.firstOrNull { it.id == tabId } ?: return
        val html = HtmlCodec.plainTextToEricaHtml(tab.content)
        viewModelScope.launch {
            setBusy(true, "Encrypting & saving...")
            val result = runCatching {
                withContext(Dispatchers.IO) {
                    repository.writePasswordDocument(uri, html, password)
                    repository.queryDisplayName(uri)
                }
            }
            setBusy(false)
            result.onSuccess { name ->
                markTabSaved(tabId, uri, name, ProtectionMode.PASSWORD, password)
            }.onFailure { err ->
                _uiState.update { it.copy(statusMessage = err.message ?: "Failed to save encrypted document.") }
            }
        }
    }

    private fun saveTabWithOrganization(uri: Uri, tabId: String) {
        val tab = _uiState.value.tabs.firstOrNull { it.id == tabId } ?: return
        val tokens = vault.loadOrganizationTokens()
        if (tokens == null) {
            _uiState.update { it.copy(statusMessage = "Organization tokens are not configured.") }
            return
        }
        val html = HtmlCodec.plainTextToEricaHtml(tab.content)
        viewModelScope.launch {
            setBusy(true, "Encrypting with organization tokens...")
            val result = runCatching {
                withContext(Dispatchers.IO) {
                    repository.writeOrganizationDocument(uri, html, tokens)
                    repository.queryDisplayName(uri)
                }
            }
            setBusy(false)
            result.onSuccess { name ->
                markTabSaved(tabId, uri, name, ProtectionMode.ORGANIZATION, password = null)
            }.onFailure { err ->
                _uiState.update { it.copy(statusMessage = err.message ?: "Failed to save organization document.") }
            }
        }
    }

    private fun encryptImage(
        sourceImageUri: Uri,
        destUri: Uri,
        mode: ProtectionMode,
        password: String?,
        tokens: OrganizationTokenPair?
    ) {
        viewModelScope.launch {
            setBusy(true, "Encrypting image...")
            val result = runCatching {
                withContext(Dispatchers.IO) {
                    repository.encryptImageToUri(sourceImageUri, destUri, mode, password, tokens)
                }
            }
            setBusy(false)
            result.onSuccess {
                _uiState.update { it.copy(statusMessage = "Encrypted image (.eimg) saved successfully.") }
            }.onFailure { err ->
                _uiState.update { it.copy(statusMessage = err.message ?: "Failed to encrypt image.") }
            }
        }
    }

    private fun decryptImage(
        cipherBytes: ByteArray,
        destUri: Uri,
        password: String?,
        tokens: OrganizationTokenPair?
    ) {
        viewModelScope.launch {
            setBusy(true, "Decrypting image...")
            val result = runCatching {
                withContext(Dispatchers.IO) {
                    val unpacked = repository.decryptImageBytes(cipherBytes, password, tokens)
                    repository.writeBytes(destUri, unpacked.imageBytes)
                    unpacked.extension
                }
            }
            setBusy(false)
            result.onSuccess { ext ->
                _uiState.update { it.copy(statusMessage = "Decrypted image ($ext) saved. Protect the decrypted output.") }
            }.onFailure { err ->
                _uiState.update { it.copy(statusMessage = err.message ?: "Failed to decrypt image.") }
            }
        }
    }

    private fun openTabWithContent(
        uri: Uri,
        title: String,
        html: String,
        mode: ProtectionMode,
        password: String?
    ) {
        val plain = HtmlCodec.htmlToPlainText(html)
        val words = runCatching { EricaCrypto.countWords(plain) }.getOrDefault(0)
        _uiState.update { state ->
            val newTab = EditorTab(
                title = title,
                content = plain,
                uri = uri,
                protectionMode = mode,
                cachedPassword = password,
                isDirty = false,
                wordCount = words
            )
            val tabs = if (state.tabs.size == 1 && state.tabs[0].uri == null && !state.tabs[0].isDirty && state.tabs[0].content.isEmpty()) {
                listOf(newTab)
            } else {
                state.tabs + newTab
            }
            state.copy(
                tabs = tabs,
                activeTabIndex = tabs.lastIndex,
                statusMessage = "Opened $title (${mode.label})."
            )
        }
    }

    private fun markTabSaved(
        tabId: String,
        uri: Uri,
        title: String,
        mode: ProtectionMode,
        password: String?
    ) {
        _uiState.update { state ->
            val updated = state.tabs.map { tab ->
                if (tab.id == tabId) {
                    tab.copy(
                        title = title,
                        uri = uri,
                        protectionMode = mode,
                        cachedPassword = password,
                        isDirty = false
                    )
                } else {
                    tab
                }
            }
            state.copy(tabs = updated, statusMessage = "Saved $title (${mode.label}).")
        }
        scheduleRecoveryAutosave()
    }

    private fun scheduleRecoveryAutosave() {
        recoveryAutosaveJob?.cancel()
        recoveryAutosaveJob = viewModelScope.launch {
            delay(4_000)
            val dirtyTabs = _uiState.value.tabs.filter { it.isDirty && it.content.isNotEmpty() }
            withContext(Dispatchers.IO) {
                if (dirtyTabs.isEmpty()) {
                    recoveryManager.clearSnapshot()
                } else {
                    val snapshots = dirtyTabs.map {
                        RecoveryTabSnapshot(
                            title = it.title,
                            html = HtmlCodec.plainTextToEricaHtml(it.content),
                            uriString = it.uri?.toString()
                        )
                    }
                    recoveryManager.saveSnapshot(snapshots)
                }
            }
        }
    }

    private fun setBusy(busy: Boolean, message: String = "") {
        _uiState.update { it.copy(isBusy = busy, busyMessage = message) }
    }
}
