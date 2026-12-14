package com.erica.secureeditor.ui

import android.annotation.SuppressLint
import android.graphics.Color
import android.os.Handler
import android.os.Looper
import android.view.ViewGroup
import android.webkit.JavascriptInterface
import android.webkit.WebResourceRequest
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.viewinterop.AndroidView
import com.erica.secureeditor.model.EditorFormatState
import com.erica.secureeditor.model.HtmlCodec
import org.json.JSONObject

class RichTextEditorController {
    private var webView: WebView? = null
    private var isReady: Boolean = false
    private val pendingScripts = ArrayDeque<String>()
    private var loadedTabId: String? = null
    private var loadedGeneration: Int = -1
    private var loadedReadOnly: Boolean? = null

    internal fun attach(view: WebView) {
        webView = view
        isReady = false
    }

    internal fun detach() {
        val view = webView
        webView = null
        isReady = false
        pendingScripts.clear()
        loadedTabId = null
        loadedGeneration = -1
        loadedReadOnly = null
        if (view != null) {
            runCatching {
                view.stopLoading()
                view.removeJavascriptInterface("EricaBridge")
                view.loadUrl("about:blank")
                view.clearHistory()
                view.destroy()
            }
        }
    }

    internal fun markReady() {
        isReady = true
        val view = webView ?: return
        while (pendingScripts.isNotEmpty()) {
            val script = pendingScripts.removeFirst()
            view.evaluateJavascript(script, null)
        }
    }

    private fun runJs(script: String) {
        val view = webView
        if (view != null && isReady) {
            view.evaluateJavascript(script, null)
        } else {
            pendingScripts.addLast(script)
        }
    }

    fun syncTabDocument(tabId: String, rawHtml: String, generation: Int, isReadOnly: Boolean) {
        if (loadedTabId != tabId || loadedGeneration != generation) {
            loadedTabId = tabId
            loadedGeneration = generation
            loadedReadOnly = isReadOnly
            val safeBody = if (rawHtml.isEmpty()) "" else HtmlCodec.sanitizeForEditor(rawHtml)
            runJs(
                "window.EricaEditor && window.EricaEditor.loadDocument(" +
                    "${JSONObject.quote(tabId)}, ${JSONObject.quote(safeBody)}, $isReadOnly);"
            )
        } else if (loadedReadOnly != isReadOnly) {
            loadedReadOnly = isReadOnly
            runJs("window.EricaEditor && window.EricaEditor.setReadOnly($isReadOnly);")
        }
    }

    fun setTheme(isDark: Boolean) {
        webView?.setBackgroundColor(if (isDark) Color.parseColor("#252526") else Color.WHITE)
        runJs("window.EricaEditor && window.EricaEditor.setTheme($isDark);")
    }

    fun setZoomPercent(percent: Int) {
        runJs("window.EricaEditor && window.EricaEditor.setZoomPercent($percent);")
    }

    /**
     * Deterministically flushes any debounced keystrokes from WebView JS to Kotlin before
     * running [onFlushed] (used before Save, Save As, Tab Switch, and Exit).
     */
    fun flushDocument(onFlushed: (() -> Unit)? = null) {
        val view = webView
        if (view != null && isReady) {
            view.evaluateJavascript("window.EricaEditor && window.EricaEditor.flushDocument();") {
                if (onFlushed != null) {
                    view.post { onFlushed() }
                }
            }
        } else {
            onFlushed?.invoke()
        }
    }

    fun undo() = runJs("window.EricaEditor && window.EricaEditor.undo();")
    fun redo() = runJs("window.EricaEditor && window.EricaEditor.redo();")
    fun cutSelection() = runJs("window.EricaEditor && window.EricaEditor.cutSelection();")
    fun copySelection() = runJs("window.EricaEditor && window.EricaEditor.copySelection();")
    fun selectAll() = runJs("window.EricaEditor && window.EricaEditor.selectAll();")

    fun pastePayload(plain: String, html: String?) {
        val safeHtml = html?.let { HtmlCodec.sanitizeForEditor(it) } ?: ""
        runJs(
            "window.EricaEditor && window.EricaEditor.pastePayload(" +
                "${JSONObject.quote(plain)}, ${JSONObject.quote(safeHtml)});"
        )
    }

    fun secureClear() {
        runJs("window.EricaEditor && window.EricaEditor.secureClear();")
        webView?.clearCache(true)
        webView?.clearHistory()
    }

    fun toggleBold() = runJs("window.EricaEditor && window.EricaEditor.toggleBold();")
    fun toggleItalic() = runJs("window.EricaEditor && window.EricaEditor.toggleItalic();")
    fun toggleUnderline() = runJs("window.EricaEditor && window.EricaEditor.toggleUnderline();")
    fun toggleStrikethrough() = runJs("window.EricaEditor && window.EricaEditor.toggleStrikethrough();")
    fun setFontFamily(family: String) =
        runJs("window.EricaEditor && window.EricaEditor.setFontFamily(${JSONObject.quote(family)});")
    fun setFontSizePt(pt: Float) =
        runJs("window.EricaEditor && window.EricaEditor.setFontSizePt($pt);")
    fun setTextColor(hex: String) =
        runJs("window.EricaEditor && window.EricaEditor.setTextColor(${JSONObject.quote(hex)});")
    fun setHighlightColor(hex: String) =
        runJs("window.EricaEditor && window.EricaEditor.setHighlightColor(${JSONObject.quote(hex)});")
    fun setAlignment(align: String) =
        runJs("window.EricaEditor && window.EricaEditor.setAlignment(${JSONObject.quote(align)});")
    fun toggleBulletList() = runJs("window.EricaEditor && window.EricaEditor.toggleBulletList();")
    fun toggleNumberedList() = runJs("window.EricaEditor && window.EricaEditor.toggleNumberedList();")
    fun insertLink(text: String, url: String) =
        runJs(
            "window.EricaEditor && window.EricaEditor.insertLink(" +
                "${JSONObject.quote(text)}, ${JSONObject.quote(url)});"
        )
    fun clearFormatting() = runJs("window.EricaEditor && window.EricaEditor.clearFormatting();")

    // Table operations (full desktop parity)
    fun insertTable(rows: Int, cols: Int, style: String, hasHeader: Boolean) =
        runJs(
            "window.EricaEditor && window.EricaEditor.insertTable(" +
                "$rows, $cols, ${JSONObject.quote(style)}, $hasHeader);"
        )
    fun insertRowAbove() = runJs("window.EricaEditor && window.EricaEditor.insertRowAbove();")
    fun insertRowBelow() = runJs("window.EricaEditor && window.EricaEditor.insertRowBelow();")
    fun deleteCurrentRow() = runJs("window.EricaEditor && window.EricaEditor.deleteCurrentRow();")
    fun insertColLeft() = runJs("window.EricaEditor && window.EricaEditor.insertColLeft();")
    fun insertColRight() = runJs("window.EricaEditor && window.EricaEditor.insertColRight();")
    fun deleteCurrentCol() = runJs("window.EricaEditor && window.EricaEditor.deleteCurrentCol();")
    fun deleteCurrentTable() = runJs("window.EricaEditor && window.EricaEditor.deleteCurrentTable();")
    fun copyCurrentTable() = runJs("window.EricaEditor && window.EricaEditor.copyCurrentTable();")
    fun cutCurrentTable() = runJs("window.EricaEditor && window.EricaEditor.cutCurrentTable();")
    fun mergeSelectedCells() = runJs("window.EricaEditor && window.EricaEditor.mergeSelectedCells();")
    fun splitCurrentCell() = runJs("window.EricaEditor && window.EricaEditor.splitCurrentCell();")
    fun alignCurrentCell(align: String) =
        runJs("window.EricaEditor && window.EricaEditor.alignCurrentCell(${JSONObject.quote(align)});")
    fun resizeCurrentColumn(widthPx: Int) =
        runJs("window.EricaEditor && window.EricaEditor.resizeCurrentColumn($widthPx);")
    fun resizeCurrentRow(heightPx: Int) =
        runJs("window.EricaEditor && window.EricaEditor.resizeCurrentRow($heightPx);")
    fun resizeCurrentCellPadding(paddingPx: Int) =
        runJs("window.EricaEditor && window.EricaEditor.resizeCurrentCellPadding($paddingPx);")
    fun setCurrentCellBackground(hex: String) =
        runJs("window.EricaEditor && window.EricaEditor.setCurrentCellBackground(${JSONObject.quote(hex)});")
    fun setCurrentRowBackground(hex: String) =
        runJs("window.EricaEditor && window.EricaEditor.setCurrentRowBackground(${JSONObject.quote(hex)});")
    fun applyTableStyle(style: String) =
        runJs("window.EricaEditor && window.EricaEditor.applyTableStyle(${JSONObject.quote(style)});")
    fun fitTableWidth() = runJs("window.EricaEditor && window.EricaEditor.fitTableWidth();")
    fun equalTableColumns() = runJs("window.EricaEditor && window.EricaEditor.equalTableColumns();")
    fun setTableProperties(borderPx: Int, paddingPx: Int, widthPct: Int, hasHeader: Boolean) =
        runJs("window.EricaEditor && window.EricaEditor.setTableProperties($borderPx, $paddingPx, $widthPct, $hasHeader);")
    fun selectTablePart(kind: String) =
        runJs("window.EricaEditor && window.EricaEditor.selectTablePart(${JSONObject.quote(kind)});")
}

@SuppressLint("SetJavaScriptEnabled")
@Composable
fun RichTextEditorView(
    controller: RichTextEditorController,
    tabId: String,
    tabHtml: String,
    tabLoadGeneration: Int,
    isReadOnly: Boolean,
    isDarkTheme: Boolean,
    zoomPercent: Int,
    onDocumentChanged: (tabId: String, bodyHtml: String, line: Int, col: Int, isDirty: Boolean) -> Unit,
    onFormatStateChanged: (EditorFormatState, line: Int, col: Int) -> Unit,
    onLinkClicked: (String) -> Unit,
    onSecureCopyPayload: (plain: String, html: String, message: String) -> Unit,
    onInfoMessage: (title: String, message: String) -> Unit,
    modifier: Modifier = Modifier
) {
    val mainHandler = remember { Handler(Looper.getMainLooper()) }

    val callbacks = remember {
        object {
            var onDocChanged = onDocumentChanged
            var onFmtChanged = onFormatStateChanged
            var onLink = onLinkClicked
            var onCopy = onSecureCopyPayload
            var onInfo = onInfoMessage
        }
    }
    callbacks.onDocChanged = onDocumentChanged
    callbacks.onFmtChanged = onFormatStateChanged
    callbacks.onLink = onLinkClicked
    callbacks.onCopy = onSecureCopyPayload
    callbacks.onInfo = onInfoMessage

    LaunchedEffect(tabId, tabLoadGeneration, isReadOnly) {
        controller.syncTabDocument(tabId, tabHtml, tabLoadGeneration, isReadOnly)
    }

    LaunchedEffect(isDarkTheme) {
        controller.setTheme(isDarkTheme)
    }

    LaunchedEffect(zoomPercent) {
        controller.setZoomPercent(zoomPercent)
    }

    DisposableEffect(controller) {
        onDispose {
            controller.detach()
        }
    }

    AndroidView(
        modifier = modifier,
        factory = { context ->
            WebView(context).apply {
                layoutParams = ViewGroup.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.MATCH_PARENT
                )
                setBackgroundColor(if (isDarkTheme) Color.parseColor("#252526") else Color.WHITE)
                isFocusable = true
                isFocusableInTouchMode = true

                settings.apply {
                    javaScriptEnabled = true
                    blockNetworkLoads = true
                    blockNetworkImage = true
                    allowFileAccess = false
                    allowContentAccess = false
                    domStorageEnabled = false
                    databaseEnabled = false
                    @Suppress("DEPRECATION")
                    saveFormData = false
                    builtInZoomControls = false
                    displayZoomControls = false
                    cacheMode = WebSettings.LOAD_NO_CACHE
                    mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
                }

                webViewClient = object : WebViewClient() {
                    override fun shouldOverrideUrlLoading(
                        view: WebView?,
                        request: WebResourceRequest?
                    ): Boolean {
                        val url = request?.url?.toString().orEmpty()
                        if (url.isNotEmpty() && !url.startsWith("https://erica.local/")) {
                            mainHandler.post { callbacks.onLink(url) }
                        }
                        return true
                    }
                }

                addJavascriptInterface(
                    object {
                        @JavascriptInterface
                        fun onEditorReady() {
                            mainHandler.post {
                                controller.markReady()
                                controller.setTheme(isDarkTheme)
                                controller.setZoomPercent(zoomPercent)
                                controller.syncTabDocument(tabId, tabHtml, tabLoadGeneration, isReadOnly)
                            }
                        }

                        @JavascriptInterface
                        fun onDocumentChanged(
                            changedTabId: String,
                            bodyHtml: String,
                            line: Int,
                            col: Int,
                            isDirty: Boolean
                        ) {
                            mainHandler.post {
                                callbacks.onDocChanged(changedTabId, bodyHtml, line, col, isDirty)
                            }
                        }

                        @JavascriptInterface
                        fun onDocumentFlushed(
                            changedTabId: String,
                            bodyHtml: String,
                            line: Int,
                            col: Int,
                            isDirty: Boolean
                        ) {
                            mainHandler.post {
                                callbacks.onDocChanged(changedTabId, bodyHtml, line, col, isDirty)
                            }
                        }

                        @JavascriptInterface
                        fun onFormatStateChanged(json: String) {
                            mainHandler.post {
                                runCatching {
                                    val obj = JSONObject(json)
                                    val state = EditorFormatState(
                                        bold = obj.optBoolean("bold", false),
                                        italic = obj.optBoolean("italic", false),
                                        underline = obj.optBoolean("underline", false),
                                        strikethrough = obj.optBoolean("strikethrough", false),
                                        fontFamily = obj.optString("fontFamily", "Fira Code"),
                                        fontSizePt = obj.optDouble("fontSizePt", 12.0).toFloat(),
                                        alignment = obj.optString("alignment", "left"),
                                        canUndo = obj.optBoolean("canUndo", false),
                                        canRedo = obj.optBoolean("canRedo", false),
                                        selectedText = obj.optString("selectedText", ""),
                                        inTable = obj.optBoolean("inTable", false),
                                        tableRows = obj.optInt("tableRows", 0),
                                        tableCols = obj.optInt("tableCols", 0),
                                        cellRow = obj.optInt("cellRow", 0),
                                        cellCol = obj.optInt("cellCol", 0),
                                        canMerge = obj.optBoolean("canMerge", false),
                                        canSplit = obj.optBoolean("canSplit", false),
                                        tableBorderPx = obj.optInt("tableBorderPx", 1),
                                        tablePaddingPx = obj.optInt("tablePaddingPx", 6),
                                        tableWidthPct = obj.optInt("tableWidthPct", 100),
                                        tableHasHeader = obj.optBoolean("tableHasHeader", false)
                                    )
                                    callbacks.onFmtChanged(
                                        state,
                                        obj.optInt("line", 1),
                                        obj.optInt("col", 1)
                                    )
                                }
                            }
                        }

                        @JavascriptInterface
                        fun onLinkClicked(href: String) {
                            mainHandler.post { callbacks.onLink(href) }
                        }

                        @JavascriptInterface
                        fun onSecureCopyPayload(plain: String, html: String, message: String) {
                            mainHandler.post { callbacks.onCopy(plain, html, message) }
                        }

                        @JavascriptInterface
                        fun onInfoMessage(title: String, message: String) {
                            mainHandler.post { callbacks.onInfo(title, message) }
                        }
                    },
                    "EricaBridge"
                )

                controller.attach(this)
                val template = context.assets.open("erica_editor.html").bufferedReader().use { it.readText() }
                loadDataWithBaseURL("https://erica.local/", template, "text/html", "UTF-8", null)
            }
        }
    )
}
