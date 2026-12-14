package com.erica.secureeditor.ui

import android.app.Application
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.net.Uri
import android.os.Build
import androidx.compose.runtime.Immutable
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.erica.secureeditor.crypto.EricaCrypto
import com.erica.secureeditor.crypto.KeystoreTokenVault
import com.erica.secureeditor.crypto.OrganizationTokenPair
import com.erica.secureeditor.data.DocumentRepository
import com.erica.secureeditor.data.RecoveryManager
import com.erica.secureeditor.model.EditorFormatState
import com.erica.secureeditor.model.EditorTab
import com.erica.secureeditor.model.HtmlCodec
import com.erica.secureeditor.model.ProtectionMode
import com.erica.secureeditor.model.RecentFileEntry
import com.erica.secureeditor.model.RecoveryTabSnapshot
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.concurrent.atomic.AtomicLong

@Immutable
sealed class PasswordPromptAction {
    data class OpenDocument(val uri: Uri, val displayName: String) : PasswordPromptAction()
    data class SaveDocument(
        val uri: Uri,
        val tabId: String,
        val isSaveAs: Boolean,
        val requireConfirmation: Boolean,
        val closeTabAfterSave: Boolean = false
    ) : PasswordPromptAction()
    data class EncryptImage(val sourceImageUri: Uri, val destUri: Uri) : PasswordPromptAction()
    data class DecryptImage(val sourceUri: Uri, val sourceDisplayName: String) : PasswordPromptAction()
}

@Immutable
data class PendingDecryptedImageSave(
    val suggestedFileName: String,
    val extension: String,
    val tempFile: File
)

@Immutable
data class PendingCloseTabPrompt(
    val tabIndex: Int,
    val tabId: String,
    val title: String
)

@Immutable
data class ConfirmDialogState(
    val title: String,
    val message: String,
    val confirmLabel: String = "Yes",
    val dismissLabel: String = "No",
    val isDestructive: Boolean = false,
    val onConfirm: () -> Unit
)

@Immutable
data class InfoDialogState(
    val title: String,
    val message: String
)

@Immutable
data class EricaUiState(
    val tabs: List<EditorTab> = listOf(EditorTab()),
    val activeTabIndex: Int = 0,
    val formatState: EditorFormatState = EditorFormatState(),
    val newFileMode: ProtectionMode = ProtectionMode.PASSWORD,
    val isOrgEnrolled: Boolean = false,
    val isDarkTheme: Boolean = true,
    val isScreenProtected: Boolean = true,
    val showFormatToolbar: Boolean = true,
    val zoomPercent: Int = 100,
    val timeoutSeconds: Int = 3600,
    val autoLockTriggered: Boolean = false,
    val recentFiles: List<RecentFileEntry> = emptyList(),
    val isBusy: Boolean = false,
    val busyMessage: String = "",
    val statusMessage: String? = null,
    val showOrgDialog: Boolean = false,
    val showAboutDialog: Boolean = false,
    val passwordPrompt: PasswordPromptAction? = null,
    val pendingRecoveryTabs: List<RecoveryTabSnapshot> = emptyList(),
    val pendingCloseTab: PendingCloseTabPrompt? = null,
    val pendingSaveAsForCloseTabId: String? = null,
    val pendingDecryptedImage: PendingDecryptedImageSave? = null,
    val pendingClearAfterSavePrompt: Boolean = false,
    val confirmDialog: ConfirmDialogState? = null,
    val infoDialog: InfoDialogState? = null
) {
    val activeTab: EditorTab
        get() = tabs.getOrElse(activeTabIndex) { tabs.first() }
}

class EricaViewModel(application: Application) : AndroidViewModel(application) {
    companion object {
        private const val RECENT_FILES_LIMIT = 10
        private const val CLIPBOARD_CLEAR_MS = 5 * 60 * 1000L // 5 minutes matching desktop
        private const val RECOVERY_AUTOSAVE_INTERVAL_MS = 60 * 1000L // 60 seconds matching desktop
        private const val DEFAULT_TIMEOUT_SECONDS = 3600 // 60 minutes matching desktop
    }

    private val appContext = application.applicationContext
    private val prefs = application.getSharedPreferences("erica_ui_prefs", Context.MODE_PRIVATE)
    private val vault = KeystoreTokenVault(application)
    private val repository = DocumentRepository(application)
    private val recoveryManager = RecoveryManager(application, vault)

    private val initialTimeoutSeconds = prefs.getInt("idle_timeout_seconds", DEFAULT_TIMEOUT_SECONDS)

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
            showFormatToolbar = prefs.getBoolean("show_format_toolbar", true),
            zoomPercent = prefs.getInt("zoom_percent", 100).coerceIn(60, 240),
            timeoutSeconds = initialTimeoutSeconds,
            recentFiles = loadRecentFilesFromPrefs()
        )
    )
    val uiState: StateFlow<EricaUiState> = _uiState.asStateFlow()

    /**
     * Separate 1Hz countdown flow collected ONLY by the status bar timer badge so ticking every
     * second never triggers recomposition of EditorScreen, toolbars, tabs, or WebView.
     */
    private val _remainingLockSeconds = MutableStateFlow(initialTimeoutSeconds)
    val remainingLockSeconds: StateFlow<Int> = _remainingLockSeconds.asStateFlow()

    private var recoveryDebounceJob: Job? = null
    private var clipboardClearJob: Job? = null
    private var idleTimerJob: Job? = null
    private var periodicRecoveryJob: Job? = null
    private var analyzeJob: Job? = null

    // Tracks whether any tab content changed since the last recovery.enc write,
    // avoiding wasteful 100k-iteration PBKDF2 runs every 60 seconds when idle.
    private val recoveryRevision = AtomicLong(0L)
    private val lastSavedRecoveryRevision = AtomicLong(0L)

    init {
        viewModelScope.launch(Dispatchers.IO) { repository.cleanupStaleTempImages() }
        checkRecoverySnapshot()
        startIdleLockTimer()
        startPeriodicRecoveryTimer()
    }

    override fun onCleared() {
        super.onCleared()
        _uiState.value.pendingDecryptedImage?.tempFile?.let { runCatching { it.delete() } }
        vault.wipeMemoryCaches()
    }

    // --- Timers (Idle Auto-Lock & 60s Recovery & 5-min Clipboard Clear) ---

    private fun startIdleLockTimer() {
        idleTimerJob?.cancel()
        idleTimerJob = viewModelScope.launch {
            while (isActive) {
                delay(1_000L)
                val cur = _uiState.value
                if (cur.isBusy || cur.autoLockTriggered) continue
                val next = _remainingLockSeconds.value - 1
                if (next <= 0) {
                    _remainingLockSeconds.value = 0
                    saveRecoverySnapshotNow(force = false)
                    _uiState.update { it.copy(autoLockTriggered = true) }
                    break
                } else {
                    _remainingLockSeconds.value = next
                }
            }
        }
    }

    private fun startPeriodicRecoveryTimer() {
        periodicRecoveryJob?.cancel()
        periodicRecoveryJob = viewModelScope.launch {
            while (isActive) {
                delay(RECOVERY_AUTOSAVE_INTERVAL_MS)
                saveRecoverySnapshotNow(force = false)
            }
        }
    }

    fun resetIdleTimer() {
        val state = _uiState.value
        if (!state.autoLockTriggered) {
            _remainingLockSeconds.value = state.timeoutSeconds
        }
    }

    fun setIdleTimeoutSeconds(seconds: Int) {
        val clamped = seconds.coerceIn(60, 7200)
        prefs.edit().putInt("idle_timeout_seconds", clamped).apply()
        _remainingLockSeconds.value = clamped
        _uiState.update {
            it.copy(
                timeoutSeconds = clamped,
                infoDialog = InfoDialogState("Timer", "Auto-lock set to ${clamped / 60} min.")
            )
        }
    }

    fun performSecureCopy(plain: String, html: String, feedbackMessage: String) {
        resetIdleTimer()
        val clipboard = appContext.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
        if (clipboard != null) {
            val clip = ClipData.newHtmlText("Erica Secure Text", plain, html)
            clipboard.setPrimaryClip(clip)
        }
        clipboardClearJob?.cancel()
        clipboardClearJob = viewModelScope.launch {
            delay(CLIPBOARD_CLEAR_MS)
            clearSystemClipboard()
            _uiState.update {
                it.copy(statusMessage = "Clipboard cleared.")
            }
        }
        _uiState.update { it.copy(statusMessage = feedbackMessage) }
    }

    private fun clearSystemClipboard() {
        val clipboard = appContext.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                clipboard.clearPrimaryClip()
            } else {
                clipboard.setPrimaryClip(ClipData.newPlainText("", ""))
            }
        }
    }

    fun readClipboardForPaste(): Pair<String, String?> {
        resetIdleTimer()
        val clipboard = appContext.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
            ?: return "" to null
        val clip = clipboard.primaryClip ?: return "" to null
        if (clip.itemCount == 0) return "" to null
        val item = clip.getItemAt(0)
        val plain = item.coerceToText(appContext)?.toString().orEmpty()
        val html = item.htmlText
        return plain to html
    }

    // --- Recovery & Session Persistence ---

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
        viewModelScope.launch {
            val restoredTabs = withContext(Dispatchers.Default) {
                snapshots.map { snap ->
                    val safeBody = HtmlCodec.sanitizeForEditor(snap.html)
                    val stats = HtmlCodec.analyzeHtml(safeBody)
                    val mode = when (snap.protectionMode) {
                        "organization" -> ProtectionMode.ORGANIZATION
                        "password" -> ProtectionMode.PASSWORD
                        else -> null
                    }
                    EditorTab(
                        title = snap.title,
                        html = safeBody,
                        hasContent = stats.hasContent,
                        uri = snap.uriString?.let(Uri::parse),
                        protectionMode = mode,
                        isDirty = true,
                        wordCount = stats.wordCount,
                        loadGeneration = 1
                    )
                }
            }
            _uiState.update {
                it.copy(
                    tabs = restoredTabs,
                    activeTabIndex = 0,
                    pendingRecoveryTabs = emptyList(),
                    statusMessage = "Recovered unsaved workspace."
                )
            }
            markRecoveryDirty()
            withContext(Dispatchers.IO) { recoveryManager.clearSnapshot() }
            scheduleRecoveryAutosave()
        }
    }

    fun discardRecoverySnapshot() {
        _uiState.update { it.copy(pendingRecoveryTabs = emptyList()) }
        viewModelScope.launch(Dispatchers.IO) { recoveryManager.clearSnapshot() }
    }

    fun onAppBackgrounded() {
        updateSessionMetadata()
        viewModelScope.launch {
            saveRecoverySnapshotNow(force = false)
        }
    }

    private fun markRecoveryDirty() {
        recoveryRevision.incrementAndGet()
    }

    private suspend fun saveRecoverySnapshotNow(force: Boolean) {
        val currentRev = recoveryRevision.get()
        if (!force && currentRev == lastSavedRecoveryRevision.get()) {
            return
        }
        val state = _uiState.value
        val dirtyTabs = state.tabs.filter { tab ->
            tab.hasContent && (tab.isDirty || tab.uri == null)
        }
        withContext(Dispatchers.IO) {
            if (dirtyTabs.isEmpty()) {
                recoveryManager.clearSnapshot()
            } else {
                val snapshots = dirtyTabs.map { tab ->
                    RecoveryTabSnapshot(
                        title = tab.title,
                        html = tab.html,
                        uriString = tab.uri?.toString(),
                        protectionMode = when (tab.protectionMode ?: state.newFileMode) {
                            ProtectionMode.ORGANIZATION -> "organization"
                            ProtectionMode.PASSWORD -> "password"
                        }
                    )
                }
                recoveryManager.saveSnapshot(snapshots)
            }
            lastSavedRecoveryRevision.set(currentRev)
        }
    }

    private fun scheduleRecoveryAutosave() {
        recoveryDebounceJob?.cancel()
        recoveryDebounceJob = viewModelScope.launch {
            delay(4_000L)
            saveRecoverySnapshotNow(force = false)
        }
    }

    private fun loadRecentFilesFromPrefs(): List<RecentFileEntry> {
        val raw = prefs.getString("recent_files_json", null) ?: return emptyList()
        return runCatching {
            val arr = JSONArray(raw)
            buildList {
                for (i in 0 until arr.length()) {
                    val obj = arr.getJSONObject(i)
                    val uri = obj.optString("uri")
                    val name = obj.optString("name")
                    if (uri.isNotBlank() && name.isNotBlank()) {
                        add(RecentFileEntry(uri, name))
                    }
                }
            }
        }.getOrDefault(emptyList())
    }

    private fun recordRecentFile(uri: Uri, displayName: String) {
        val uriStr = uri.toString()
        val updated = buildList {
            add(RecentFileEntry(uriStr, displayName))
            _uiState.value.recentFiles
                .filter { it.uriString != uriStr }
                .take(RECENT_FILES_LIMIT - 1)
                .forEach { add(it) }
        }
        val arr = JSONArray()
        updated.forEach { entry ->
            arr.put(JSONObject().apply {
                put("uri", entry.uriString)
                put("name", entry.displayName)
            })
        }
        prefs.edit().putString("recent_files_json", arr.toString()).apply()
        _uiState.update { it.copy(recentFiles = updated) }
    }

    private fun updateSessionMetadata() {
        val uris = _uiState.value.tabs.mapNotNull { it.uri?.toString() }.distinct()
        val arr = JSONArray()
        uris.forEach { arr.put(it) }
        prefs.edit().putString("last_session_uris_json", arr.toString()).apply()
    }

    fun reopenLastSession() {
        resetIdleTimer()
        val raw = prefs.getString("last_session_uris_json", null)
        val uris = runCatching {
            if (raw == null) emptyList()
            else {
                val arr = JSONArray(raw)
                List(arr.length()) { arr.optString(it) }.filter { it.isNotBlank() }
            }
        }.getOrDefault(emptyList())

        if (uris.isEmpty()) {
            _uiState.update {
                it.copy(infoDialog = InfoDialogState("Last Session", "No previous session files were found."))
            }
            return
        }
        uris.firstOrNull()?.let { first ->
            onOpenDocumentUri(Uri.parse(first))
        }
    }

    // --- Tab Management ---

    fun newTab() {
        resetIdleTimer()
        _uiState.update { state ->
            val updated = state.tabs + EditorTab(title = "Untitled", loadGeneration = 1)
            state.copy(
                tabs = updated,
                activeTabIndex = updated.lastIndex,
                statusMessage = "New file started"
            )
        }
    }

    fun selectTab(index: Int) {
        resetIdleTimer()
        _uiState.update { state ->
            if (index in state.tabs.indices && index != state.activeTabIndex) {
                state.copy(activeTabIndex = index)
            } else {
                state
            }
        }
    }

    fun requestCloseTab(index: Int) {
        resetIdleTimer()
        val state = _uiState.value
        val tab = state.tabs.getOrNull(index) ?: return
        if (tab.isDirty) {
            _uiState.update {
                it.copy(
                    pendingCloseTab = PendingCloseTabPrompt(
                        tabIndex = index,
                        tabId = tab.id,
                        title = tab.title
                    )
                )
            }
        } else {
            forceCloseTabById(tab.id)
        }
    }

    fun dismissCloseTabPrompt() {
        _uiState.update { it.copy(pendingCloseTab = null, pendingSaveAsForCloseTabId = null) }
    }

    fun discardAndClosePendingTab() {
        val pending = _uiState.value.pendingCloseTab ?: return
        _uiState.update { it.copy(pendingCloseTab = null) }
        forceCloseTabById(pending.tabId)
    }

    fun saveAndClosePendingTab(onNeedSaveAs: (suggestedName: String) -> Unit) {
        val pending = _uiState.value.pendingCloseTab ?: return
        val tab = _uiState.value.tabs.firstOrNull { it.id == pending.tabId } ?: return
        _uiState.update { it.copy(pendingCloseTab = null) }

        val existingUri = tab.uri
        if (existingUri == null) {
            _uiState.update { it.copy(pendingSaveAsForCloseTabId = tab.id) }
            onNeedSaveAs(suggestEricaFilename(tab.title))
        } else {
            val mode = tab.protectionMode ?: _uiState.value.newFileMode
            when (mode) {
                ProtectionMode.ORGANIZATION -> saveTabWithOrganization(existingUri, tab.id, closeAfterSave = true)
                ProtectionMode.PASSWORD -> {
                    _uiState.update {
                        it.copy(
                            passwordPrompt = PasswordPromptAction.SaveDocument(
                                uri = existingUri,
                                tabId = tab.id,
                                isSaveAs = false,
                                requireConfirmation = true,
                                closeTabAfterSave = true
                            )
                        )
                    }
                }
            }
        }
    }

    private fun forceCloseTabById(tabId: String) {
        _uiState.update { state ->
            val idx = state.tabs.indexOfFirst { it.id == tabId }
            if (idx == -1) return@update state
            if (state.tabs.size <= 1) {
                state.copy(
                    tabs = listOf(EditorTab(loadGeneration = 1)),
                    activeTabIndex = 0
                )
            } else {
                val updated = state.tabs.toMutableList().apply { removeAt(idx) }
                val nextIdx = state.activeTabIndex.coerceAtMost(updated.lastIndex)
                state.copy(tabs = updated, activeTabIndex = nextIdx)
            }
        }
        markRecoveryDirty()
        updateSessionMetadata()
        scheduleRecoveryAutosave()
    }

    // --- Editor Document & Format Sync ---

    fun onEditorDocumentChanged(
        tabId: String,
        bodyHtml: String,
        line: Int,
        col: Int,
        markDirty: Boolean
    ) {
        resetIdleTimer()
        // Update HTML & cursor immediately without blocking the main thread on word counting.
        _uiState.update { state ->
            val idx = state.tabs.indexOfFirst { it.id == tabId }
            if (idx == -1) return@update state
            val cur = state.tabs[idx]
            val nextDirty = if (markDirty) true else cur.isDirty
            if (cur.html == bodyHtml && cur.cursorLine == line && cur.cursorCol == col && cur.isDirty == nextDirty) {
                return@update state
            }
            val tabs = state.tabs.toMutableList()
            tabs[idx] = cur.copy(
                html = bodyHtml,
                hasContent = bodyHtml.isNotEmpty(),
                cursorLine = line,
                cursorCol = col,
                isDirty = nextDirty
            )
            state.copy(tabs = tabs)
        }

        // Compute exact word count & content flag in Rust off the main thread.
        analyzeJob?.cancel()
        analyzeJob = viewModelScope.launch {
            val stats = withContext(Dispatchers.Default) {
                HtmlCodec.analyzeHtml(bodyHtml)
            }
            _uiState.update { state ->
                val idx = state.tabs.indexOfFirst { it.id == tabId }
                if (idx == -1) return@update state
                val cur = state.tabs[idx]
                if (cur.html != bodyHtml) return@update state
                if (cur.wordCount == stats.wordCount && cur.hasContent == stats.hasContent) {
                    return@update state
                }
                val tabs = state.tabs.toMutableList()
                tabs[idx] = cur.copy(
                    wordCount = stats.wordCount,
                    hasContent = stats.hasContent
                )
                state.copy(tabs = tabs)
            }
        }

        if (markDirty) {
            markRecoveryDirty()
            scheduleRecoveryAutosave()
        }
    }

    fun onFormatStateChanged(formatState: EditorFormatState, line: Int, col: Int) {
        _uiState.update { state ->
            val idx = state.activeTabIndex.coerceIn(state.tabs.indices)
            val curTab = state.tabs[idx]
            val sameFormat = state.formatState == formatState
            val sameCursor = curTab.cursorLine == line && curTab.cursorCol == col
            if (sameFormat && sameCursor) return@update state

            if (sameCursor) {
                state.copy(formatState = formatState)
            } else {
                val tabs = state.tabs.toMutableList()
                tabs[idx] = curTab.copy(cursorLine = line, cursorCol = col)
                state.copy(formatState = formatState, tabs = tabs)
            }
        }
    }

    fun markActiveTabClearedAfterSecureClear() {
        _uiState.update { state ->
            val tabs = state.tabs.toMutableList()
            val idx = state.activeTabIndex.coerceIn(tabs.indices)
            val cur = tabs[idx]
            tabs[idx] = cur.copy(
                title = "Untitled",
                html = "",
                hasContent = false,
                uri = null,
                protectionMode = null,
                isDirty = false,
                isReadOnly = false,
                wordCount = 0,
                cursorLine = 1,
                cursorCol = 1,
                loadGeneration = cur.loadGeneration + 1
            )
            state.copy(
                tabs = tabs,
                infoDialog = InfoDialogState(
                    "Clear Editor",
                    "Editor contents cleared from the current session."
                )
            )
        }
        markRecoveryDirty()
        updateSessionMetadata()
        scheduleRecoveryAutosave()
    }

    // --- File Lock / Unlock (Read-Only Parity) ---

    fun requestLockActiveFile() {
        resetIdleTimer()
        val tab = _uiState.value.activeTab
        if (tab.uri == null && !tab.hasContent) {
            _uiState.update { it.copy(infoDialog = InfoDialogState("No File", "No file to lock.")) }
            return
        }
        _uiState.update {
            it.copy(
                confirmDialog = ConfirmDialogState(
                    title = "Lock File",
                    message = "Make file read-only in this editor session?",
                    confirmLabel = "Lock",
                    dismissLabel = "Cancel",
                    onConfirm = {
                        setActiveTabReadOnly(true)
                        _uiState.update { s ->
                            s.copy(infoDialog = InfoDialogState("Locked", "File is now read-only."))
                        }
                    }
                )
            )
        }
    }

    fun requestUnlockActiveFile() {
        resetIdleTimer()
        val tab = _uiState.value.activeTab
        if (tab.uri == null && !tab.isReadOnly) {
            _uiState.update { it.copy(infoDialog = InfoDialogState("No File", "No file to unlock.")) }
            return
        }
        _uiState.update {
            it.copy(
                confirmDialog = ConfirmDialogState(
                    title = "Unlock File",
                    message = "Remove read-only protection?",
                    confirmLabel = "Unlock",
                    dismissLabel = "Cancel",
                    onConfirm = {
                        setActiveTabReadOnly(false)
                        _uiState.update { s ->
                            s.copy(infoDialog = InfoDialogState("Unlocked", "File is now writable."))
                        }
                    }
                )
            )
        }
    }

    private fun setActiveTabReadOnly(readOnly: Boolean) {
        _uiState.update { state ->
            val tabs = state.tabs.toMutableList()
            val idx = state.activeTabIndex.coerceIn(tabs.indices)
            tabs[idx] = tabs[idx].copy(isReadOnly = readOnly)
            state.copy(tabs = tabs)
        }
    }

    // --- View Settings (Zoom, Theme, Toolbar, Screen Protection) ---

    fun zoomIn() {
        resetIdleTimer()
        setZoomPercent(_uiState.value.zoomPercent + 15)
    }

    fun zoomOut() {
        resetIdleTimer()
        setZoomPercent(_uiState.value.zoomPercent - 15)
    }

    fun resetZoom() {
        resetIdleTimer()
        setZoomPercent(100)
    }

    private fun setZoomPercent(pct: Int) {
        val clamped = pct.coerceIn(60, 240)
        prefs.edit().putInt("zoom_percent", clamped).apply()
        _uiState.update { it.copy(zoomPercent = clamped) }
    }

    fun toggleTheme() {
        resetIdleTimer()
        _uiState.update { state ->
            val next = !state.isDarkTheme
            prefs.edit().putBoolean("dark_theme", next).apply()
            state.copy(isDarkTheme = next)
        }
    }

    fun toggleFormatToolbar() {
        resetIdleTimer()
        _uiState.update { state ->
            val next = !state.showFormatToolbar
            prefs.edit().putBoolean("show_format_toolbar", next).apply()
            state.copy(showFormatToolbar = next)
        }
    }

    fun toggleScreenProtection() {
        resetIdleTimer()
        _uiState.update { state ->
            val next = !state.isScreenProtected
            prefs.edit().putBoolean("screen_protected", next).apply()
            state.copy(
                isScreenProtected = next,
                statusMessage = if (next) "Screen privacy enabled (screenshots blocked)." else "Screen privacy disabled."
            )
        }
    }

    // --- Security & Organization Enrollment ---

    fun setNewFileMode(mode: ProtectionMode) {
        resetIdleTimer()
        if (mode == ProtectionMode.ORGANIZATION && !vault.hasOrganizationTokens()) {
            _uiState.update {
                it.copy(
                    infoDialog = InfoDialogState(
                        "Encryption Mode",
                        "Configure both organization tokens under Security > Configure Organization Tokens first."
                    )
                )
            }
            return
        }
        prefs.edit().putBoolean("use_org_mode", mode == ProtectionMode.ORGANIZATION).apply()
        _uiState.update {
            it.copy(
                newFileMode = mode,
                statusMessage = if (mode == ProtectionMode.ORGANIZATION) {
                    "New files use Organization Token Mode."
                } else {
                    "New files use Password Mode."
                }
            )
        }
    }

    fun requestConfigureOrganizationTokens() {
        resetIdleTimer()
        if (vault.hasOrganizationTokens()) {
            _uiState.update {
                it.copy(
                    confirmDialog = ConfirmDialogState(
                        title = "Replace Organization Tokens?",
                        message = "Old files still require the original tokens. Back them up before replacing them. Continue?",
                        confirmLabel = "Yes",
                        dismissLabel = "No",
                        onConfirm = {
                            _uiState.update { s -> s.copy(showOrgDialog = true) }
                        }
                    )
                )
            }
        } else {
            _uiState.update { it.copy(showOrgDialog = true) }
        }
    }

    fun requestRemoveOrganizationTokens() {
        resetIdleTimer()
        _uiState.update {
            it.copy(
                confirmDialog = ConfirmDialogState(
                    title = "Remove Local Organization Tokens?",
                    message = "This removes this device's saved tokens, not access on other devices or copies of files. " +
                        "Open tabs and locally encrypted recovery snapshots are not erased. " +
                        "Existing files still need the original tokens. Continue only if you have a secure backup.",
                    confirmLabel = "Yes",
                    dismissLabel = "No",
                    isDestructive = true,
                    onConfirm = { removeOrganizationEnrollment() }
                )
            )
        }
    }

    fun dismissOrganizationDialog() {
        _uiState.update { it.copy(showOrgDialog = false) }
    }

    fun saveOrganizationEnrollment(token1: String, check1: String, token2: String, check2: String) {
        viewModelScope.launch {
            runCatching {
                withContext(Dispatchers.Default) {
                    val validated = EricaCrypto.validateOrganizationChecks(token1, check1, token2, check2)
                    vault.saveOrganizationTokens(validated)
                }
            }.onSuccess {
                prefs.edit().putBoolean("use_org_mode", true).apply()
                _uiState.update {
                    it.copy(
                        isOrgEnrolled = true,
                        newFileMode = ProtectionMode.ORGANIZATION,
                        showOrgDialog = false,
                        statusMessage = "Organization tokens protected locally. New files use Organization Token Mode."
                    )
                }
            }.onFailure { err ->
                _uiState.update {
                    it.copy(
                        infoDialog = InfoDialogState(
                            "Organization Setup",
                            err.message ?: "Failed to save organization tokens."
                        )
                    )
                }
            }
        }
    }

    private fun removeOrganizationEnrollment() {
        vault.clearOrganizationTokens()
        prefs.edit().putBoolean("use_org_mode", false).apply()
        _uiState.update {
            it.copy(
                isOrgEnrolled = false,
                newFileMode = ProtectionMode.PASSWORD,
                showOrgDialog = false,
                statusMessage = "Local organization tokens removed; new files use Password Mode."
            )
        }
    }

    // --- File Open / Save / Image Encrypt & Decrypt (Rust FD Pipeline) ---

    fun onOpenDocumentUri(uri: Uri) {
        resetIdleTimer()
        val existingIdx = _uiState.value.tabs.indexOfFirst { it.uri == uri }
        if (existingIdx >= 0) {
            val existingTitle = _uiState.value.tabs[existingIdx].title
            _uiState.update {
                it.copy(
                    activeTabIndex = existingIdx,
                    infoDialog = InfoDialogState("File Already Open", "'$existingTitle' is already open.")
                )
            }
            return
        }

        viewModelScope.launch {
            setBusy(true, "Inspecting encrypted file...")
            val result = runCatching {
                withContext(Dispatchers.IO) {
                    val name = repository.queryDisplayName(uri)
                    val mode = repository.inspectProtectionMode(uri)
                    name to mode
                }
            }
            result.onFailure { err ->
                setBusy(false)
                _uiState.update {
                    it.copy(infoDialog = InfoDialogState("Error", "Decryption failed: ${err.message}"))
                }
            }.onSuccess { (name, mode) ->
                when (mode) {
                    ProtectionMode.ORGANIZATION -> {
                        val tokens = withContext(Dispatchers.IO) { vault.loadOrganizationTokens() }
                        if (tokens == null) {
                            setBusy(false)
                            _uiState.update {
                                it.copy(
                                    infoDialog = InfoDialogState(
                                        "Organization Required",
                                        "Configure both organization tokens under Security > Configure Organization Tokens first."
                                    )
                                )
                            }
                            return@onSuccess
                        }
                        setBusy(true, "Decrypting organization document...")
                        val opened = runCatching {
                            withContext(Dispatchers.IO) {
                                repository.openDocument(uri, ProtectionMode.ORGANIZATION, null, tokens)
                            }
                        }
                        setBusy(false)
                        opened.onSuccess { doc ->
                            openTabWithNativeDoc(
                                uri = uri,
                                title = name,
                                safeBodyHtml = doc.sanitizedBodyHtml,
                                wordCount = doc.wordCount,
                                hasContent = doc.hasContent,
                                mode = ProtectionMode.ORGANIZATION
                            )
                        }.onFailure { err ->
                            _uiState.update {
                                it.copy(
                                    infoDialog = InfoDialogState(
                                        "Error",
                                        err.message ?: "Organization decryption failed."
                                    )
                                )
                            }
                        }
                    }
                    ProtectionMode.PASSWORD -> {
                        setBusy(false)
                        _uiState.update {
                            it.copy(
                                passwordPrompt = PasswordPromptAction.OpenDocument(
                                    uri = uri,
                                    displayName = name
                                )
                            )
                        }
                    }
                }
            }
        }
    }

    fun onSaveCurrentTabToExistingUri() {
        resetIdleTimer()
        val tab = _uiState.value.activeTab
        val uri = tab.uri ?: return
        val mode = tab.protectionMode ?: _uiState.value.newFileMode
        when (mode) {
            ProtectionMode.ORGANIZATION -> saveTabWithOrganization(uri, tab.id, closeAfterSave = false)
            ProtectionMode.PASSWORD -> {
                _uiState.update {
                    it.copy(
                        passwordPrompt = PasswordPromptAction.SaveDocument(
                            uri = uri,
                            tabId = tab.id,
                            isSaveAs = false,
                            requireConfirmation = false,
                            closeTabAfterSave = false
                        )
                    )
                }
            }
        }
    }

    fun onSaveAsUriSelected(uri: Uri) {
        resetIdleTimer()
        val closeTabId = _uiState.value.pendingSaveAsForCloseTabId
        val tab = if (closeTabId != null) {
            _uiState.value.tabs.firstOrNull { it.id == closeTabId } ?: _uiState.value.activeTab
        } else {
            _uiState.value.activeTab
        }
        val closeAfter = closeTabId != null
        _uiState.update { it.copy(pendingSaveAsForCloseTabId = null) }

        when (_uiState.value.newFileMode) {
            ProtectionMode.ORGANIZATION -> saveTabWithOrganization(uri, tab.id, closeAfterSave = closeAfter)
            ProtectionMode.PASSWORD -> {
                _uiState.update {
                    it.copy(
                        passwordPrompt = PasswordPromptAction.SaveDocument(
                            uri = uri,
                            tabId = tab.id,
                            isSaveAs = true,
                            requireConfirmation = true,
                            closeTabAfterSave = closeAfter
                        )
                    )
                }
            }
        }
    }

    fun onEncryptImageUrisSelected(sourceImageUri: Uri, destEimgUri: Uri) {
        resetIdleTimer()
        when (_uiState.value.newFileMode) {
            ProtectionMode.ORGANIZATION -> {
                viewModelScope.launch {
                    val tokens = withContext(Dispatchers.IO) { vault.loadOrganizationTokens() }
                    if (tokens == null) {
                        _uiState.update {
                            it.copy(
                                infoDialog = InfoDialogState(
                                    "Encryption Mode",
                                    "Configure both organization tokens under Security > Configure Organization Tokens first."
                                )
                            )
                        }
                    } else {
                        encryptImage(sourceImageUri, destEimgUri, ProtectionMode.ORGANIZATION, null, tokens)
                    }
                }
            }
            ProtectionMode.PASSWORD -> {
                _uiState.update {
                    it.copy(passwordPrompt = PasswordPromptAction.EncryptImage(sourceImageUri, destEimgUri))
                }
            }
        }
    }

    fun onDecryptImageSourceSelected(sourceEimgUri: Uri) {
        resetIdleTimer()
        viewModelScope.launch {
            setBusy(true, "Inspecting encrypted image...")
            val result = runCatching {
                withContext(Dispatchers.IO) {
                    val name = repository.queryDisplayName(sourceEimgUri)
                    val mode = repository.inspectProtectionMode(sourceEimgUri)
                    name to mode
                }
            }
            result.onFailure { err ->
                setBusy(false)
                _uiState.update {
                    it.copy(infoDialog = InfoDialogState("Error", "Image decryption failed: ${err.message}"))
                }
            }.onSuccess { (name, mode) ->
                if (mode == ProtectionMode.ORGANIZATION) {
                    val tokens = withContext(Dispatchers.IO) { vault.loadOrganizationTokens() }
                    if (tokens == null) {
                        setBusy(false)
                        _uiState.update {
                            it.copy(
                                infoDialog = InfoDialogState(
                                    "Organization Required",
                                    "This image requires the original organization token pair."
                                )
                            )
                        }
                        return@onSuccess
                    }
                    decryptImageToPendingSave(
                        sourceUri = sourceEimgUri,
                        sourceDisplayName = name,
                        mode = ProtectionMode.ORGANIZATION,
                        password = null,
                        tokens = tokens
                    )
                } else {
                    setBusy(false)
                    _uiState.update {
                        it.copy(
                            passwordPrompt = PasswordPromptAction.DecryptImage(
                                sourceUri = sourceEimgUri,
                                sourceDisplayName = name
                            )
                        )
                    }
                }
            }
        }
    }

    fun onDecryptedImageDestinationSelected(destUri: Uri) {
        val pending = _uiState.value.pendingDecryptedImage ?: return
        _uiState.update { it.copy(pendingDecryptedImage = null) }
        viewModelScope.launch {
            setBusy(true, "Saving decrypted image...")
            val result = runCatching {
                withContext(Dispatchers.IO) {
                    repository.writeTempFileToUriAndDelete(pending.tempFile, destUri)
                    repository.queryDisplayName(destUri)
                }
            }
            setBusy(false)
            result.onSuccess { savedName ->
                _uiState.update {
                    it.copy(
                        statusMessage = "Decrypted image: $savedName",
                        infoDialog = InfoDialogState("Image Decrypted", "Image decrypted successfully.")
                    )
                }
            }.onFailure { err ->
                _uiState.update {
                    it.copy(infoDialog = InfoDialogState("Error", "Image decryption failed: ${err.message}"))
                }
            }
        }
    }

    fun cancelPendingDecryptedImageSave() {
        val pending = _uiState.value.pendingDecryptedImage
        _uiState.update { it.copy(pendingDecryptedImage = null) }
        if (pending != null) {
            viewModelScope.launch(Dispatchers.IO) { runCatching { pending.tempFile.delete() } }
        }
    }

    fun submitPasswordPrompt(password: String) {
        resetIdleTimer()
        val action = _uiState.value.passwordPrompt ?: return
        _uiState.update { it.copy(passwordPrompt = null) }
        when (action) {
            is PasswordPromptAction.OpenDocument -> {
                viewModelScope.launch {
                    setBusy(true, "Decrypting document...")
                    val result = runCatching {
                        withContext(Dispatchers.IO) {
                            repository.openDocument(action.uri, ProtectionMode.PASSWORD, password, null)
                        }
                    }
                    setBusy(false)
                    result.onSuccess { doc ->
                        openTabWithNativeDoc(
                            uri = action.uri,
                            title = action.displayName,
                            safeBodyHtml = doc.sanitizedBodyHtml,
                            wordCount = doc.wordCount,
                            hasContent = doc.hasContent,
                            mode = ProtectionMode.PASSWORD
                        )
                    }.onFailure { err ->
                        _uiState.update {
                            it.copy(
                                infoDialog = InfoDialogState(
                                    "Integrity Error",
                                    err.message ?: "File appears tampered with or corrupted."
                                )
                            )
                        }
                    }
                }
            }
            is PasswordPromptAction.SaveDocument -> {
                saveTabWithPassword(
                    uri = action.uri,
                    tabId = action.tabId,
                    password = password,
                    closeAfterSave = action.closeTabAfterSave,
                    isSaveAs = action.isSaveAs
                )
            }
            is PasswordPromptAction.EncryptImage -> {
                encryptImage(action.sourceImageUri, action.destUri, ProtectionMode.PASSWORD, password, null)
            }
            is PasswordPromptAction.DecryptImage -> {
                decryptImageToPendingSave(
                    sourceUri = action.sourceUri,
                    sourceDisplayName = action.sourceDisplayName,
                    mode = ProtectionMode.PASSWORD,
                    password = password,
                    tokens = null
                )
            }
        }
    }

    fun dismissPasswordPrompt() {
        _uiState.update { it.copy(passwordPrompt = null) }
    }

    fun showAboutDialog() {
        resetIdleTimer()
        _uiState.update { it.copy(showAboutDialog = true) }
    }

    fun dismissAboutDialog() {
        _uiState.update { it.copy(showAboutDialog = false) }
    }

    fun showInfoDialog(title: String, message: String) {
        _uiState.update { it.copy(infoDialog = InfoDialogState(title, message)) }
    }

    fun dismissInfoDialog() {
        _uiState.update { it.copy(infoDialog = null) }
    }

    fun dismissConfirmDialog() {
        _uiState.update { it.copy(confirmDialog = null) }
    }

    fun dismissClearAfterSavePrompt() {
        _uiState.update { it.copy(pendingClearAfterSavePrompt = false) }
    }

    fun clearStatusMessage() {
        _uiState.update { it.copy(statusMessage = null) }
    }

    private fun saveTabWithPassword(
        uri: Uri,
        tabId: String,
        password: String,
        closeAfterSave: Boolean,
        isSaveAs: Boolean
    ) {
        val tabHtml = _uiState.value.tabs.firstOrNull { it.id == tabId }?.html ?: return
        viewModelScope.launch {
            setBusy(true, "Encrypting & saving...")
            val result = runCatching {
                withContext(Dispatchers.IO) {
                    repository.writePasswordDocument(uri, tabHtml, password)
                    repository.queryDisplayName(uri)
                }
            }
            setBusy(false)
            result.onSuccess { name ->
                markTabSaved(tabId, uri, name, ProtectionMode.PASSWORD, isSaveAs, closeAfterSave)
            }.onFailure { err ->
                _uiState.update {
                    it.copy(
                        infoDialog = InfoDialogState(
                            "Error",
                            "Save failed: ${err.message ?: "Unknown error"}"
                        )
                    )
                }
            }
        }
    }

    private fun saveTabWithOrganization(uri: Uri, tabId: String, closeAfterSave: Boolean) {
        val tabHtml = _uiState.value.tabs.firstOrNull { it.id == tabId }?.html ?: return
        viewModelScope.launch {
            val tokens = withContext(Dispatchers.IO) { vault.loadOrganizationTokens() }
            if (tokens == null) {
                _uiState.update {
                    it.copy(
                        infoDialog = InfoDialogState(
                            "Organization Required",
                            "Configure both organization tokens under Security > Configure Organization Tokens first."
                        )
                    )
                }
                return@launch
            }
            setBusy(true, "Encrypting with organization tokens...")
            val result = runCatching {
                withContext(Dispatchers.IO) {
                    repository.writeOrganizationDocument(uri, tabHtml, tokens)
                    repository.queryDisplayName(uri)
                }
            }
            setBusy(false)
            result.onSuccess { name ->
                markTabSaved(tabId, uri, name, ProtectionMode.ORGANIZATION, isSaveAs = false, closeAfterSave = closeAfterSave)
            }.onFailure { err ->
                _uiState.update {
                    it.copy(
                        infoDialog = InfoDialogState(
                            "Error",
                            "Save failed: ${err.message ?: "Unknown error"}"
                        )
                    )
                }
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
                    repository.queryDisplayName(destUri)
                }
            }
            setBusy(false)
            result.onSuccess { savedName ->
                _uiState.update {
                    it.copy(
                        statusMessage = "Encrypted image: $savedName",
                        infoDialog = InfoDialogState(
                            "Image Encrypted",
                            "Encrypted copy created successfully. The original plaintext image was not removed."
                        )
                    )
                }
            }.onFailure { err ->
                _uiState.update {
                    it.copy(infoDialog = InfoDialogState("Error", "Image encryption failed: ${err.message}"))
                }
            }
        }
    }

    private fun decryptImageToPendingSave(
        sourceUri: Uri,
        sourceDisplayName: String,
        mode: ProtectionMode,
        password: String?,
        tokens: OrganizationTokenPair?
    ) {
        viewModelScope.launch {
            setBusy(true, "Decrypting image...")
            val result = runCatching {
                withContext(Dispatchers.IO) {
                    repository.decryptImageToTempFile(sourceUri, mode, password, tokens)
                }
            }
            setBusy(false)
            result.onSuccess { tempResult ->
                val stem = sourceDisplayName.substringBeforeLast('.', sourceDisplayName).ifBlank { "decrypted_image" }
                val ext = tempResult.extension.ifBlank { ".png" }
                val normalizedExt = if (ext.startsWith(".")) ext else ".$ext"
                _uiState.update {
                    it.copy(
                        pendingDecryptedImage = PendingDecryptedImageSave(
                            suggestedFileName = "$stem$normalizedExt",
                            extension = normalizedExt,
                            tempFile = tempResult.tempFile
                        )
                    )
                }
            }.onFailure { err ->
                _uiState.update {
                    it.copy(
                        infoDialog = InfoDialogState(
                            "Integrity Error",
                            err.message ?: "Encrypted image is tampered with or corrupted."
                        )
                    )
                }
            }
        }
    }

    private fun openTabWithNativeDoc(
        uri: Uri,
        title: String,
        safeBodyHtml: String,
        wordCount: Int,
        hasContent: Boolean,
        mode: ProtectionMode
    ) {
        _uiState.update { state ->
            val current = state.activeTab
            val reuseCurrent = current.uri == null && !current.isDirty && !current.hasContent
            if (reuseCurrent) {
                val tabs = state.tabs.toMutableList()
                val idx = state.activeTabIndex.coerceIn(tabs.indices)
                tabs[idx] = current.copy(
                    title = title,
                    html = safeBodyHtml,
                    hasContent = hasContent,
                    uri = uri,
                    protectionMode = mode,
                    isDirty = false,
                    isReadOnly = false,
                    wordCount = wordCount,
                    loadGeneration = current.loadGeneration + 1
                )
                state.copy(tabs = tabs, statusMessage = "Opened: $title")
            } else {
                val newTab = EditorTab(
                    title = title,
                    html = safeBodyHtml,
                    hasContent = hasContent,
                    uri = uri,
                    protectionMode = mode,
                    isDirty = false,
                    isReadOnly = false,
                    wordCount = wordCount,
                    loadGeneration = 1
                )
                val tabs = state.tabs + newTab
                state.copy(
                    tabs = tabs,
                    activeTabIndex = tabs.lastIndex,
                    statusMessage = "Opened: $title"
                )
            }
        }
        recordRecentFile(uri, title)
        updateSessionMetadata()
    }

    private fun markTabSaved(
        tabId: String,
        uri: Uri,
        title: String,
        mode: ProtectionMode,
        isSaveAs: Boolean,
        closeAfterSave: Boolean
    ) {
        _uiState.update { state ->
            val updated = state.tabs.map { tab ->
                if (tab.id == tabId) {
                    tab.copy(
                        title = title,
                        uri = uri,
                        protectionMode = mode,
                        isDirty = false
                    )
                } else {
                    tab
                }
            }
            val label = if (isSaveAs) "Saved As: $title" else "Saved: $title"
            state.copy(tabs = updated, statusMessage = label)
        }
        markRecoveryDirty()
        recordRecentFile(uri, title)
        updateSessionMetadata()
        scheduleRecoveryAutosave()

        if (closeAfterSave) {
            forceCloseTabById(tabId)
        } else {
            _uiState.update { it.copy(pendingClearAfterSavePrompt = true) }
        }
    }

    fun suggestEricaFilename(title: String): String {
        val base = title.trim().ifEmpty { "document" }
        return if (base.endsWith(".erica", ignoreCase = true)) base else "$base.erica"
    }

    private fun setBusy(busy: Boolean, message: String = "") {
        _uiState.update { it.copy(isBusy = busy, busyMessage = message) }
    }
}
