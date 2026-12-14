package com.erica.secureeditor.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color

/**
 * Exact desktop Erica Secure Text Editor v3.6 color tokens from
 * erica_secure_text_editor.py and erica_organization_ui.py.
 */
@Immutable
data class EricaColors(
    val isDark: Boolean,
    val windowBg: Color,
    val editorBg: Color,
    val editorText: Color,
    val chromeBg: Color,
    val chromeText: Color,
    val toolbarBg: Color,
    val toolbarText: Color,
    val hoverBg: Color,
    val activeBg: Color,
    val menuBg: Color,
    val menuText: Color,
    val dialogBg: Color,
    val dialogSurface: Color,
    val dialogText: Color,
    val mutedText: Color,
    val border: Color,
    val toolbarBorder: Color,
    val inputBorder: Color,
    val accent: Color,
    val onAccent: Color,
    val progressAccent: Color,
    val error: Color,
    val ready: Color,
    val tableBorder: Color
)

val EricaDarkColors = EricaColors(
    isDark = true,
    windowBg = Color(0xFF1E1E1E),
    editorBg = Color(0xFF252526),
    editorText = Color(0xFFD4D4D4),
    chromeBg = Color(0xFF2D2D30),
    chromeText = Color(0xFFCCCCCC),
    toolbarBg = Color(0xFF2D2D30),
    toolbarText = Color(0xFFEEEEEE),
    hoverBg = Color(0xFF3A3A3D),
    activeBg = Color(0xFF45454A),
    menuBg = Color(0xFF2D2D30),
    menuText = Color(0xFFCCCCCC),
    dialogBg = Color(0xFF252526),
    dialogSurface = Color(0xFF303033),
    dialogText = Color(0xFFF0F0F0),
    mutedText = Color(0xFFBCBDC3),
    border = Color(0xFF444444),
    toolbarBorder = Color(0xFF555555),
    inputBorder = Color(0xFF73737B),
    accent = Color(0xFF8AB4F8),
    onAccent = Color(0xFF182337),
    progressAccent = Color(0xFF007ACC),
    error = Color(0xFFFFB4AB),
    ready = Color(0xFFB8D8B3),
    tableBorder = Color(0xFF6C757D)
)

val EricaLightColors = EricaColors(
    isDark = false,
    windowBg = Color(0xFFF0F0F0),
    editorBg = Color(0xFFFFFFFF),
    editorText = Color(0xFF000000),
    chromeBg = Color(0xFFE0E0E0),
    chromeText = Color(0xFF333333),
    toolbarBg = Color(0xFFF5F6F8),
    toolbarText = Color(0xFF202124),
    hoverBg = Color(0xFFDDDDDD),
    activeBg = Color(0xFFDCE8F5),
    menuBg = Color(0xFFFFFFFF),
    menuText = Color(0xFF333333),
    dialogBg = Color(0xFFF0F0F0),
    dialogSurface = Color(0xFFFFFFFF),
    dialogText = Color(0xFF202124),
    mutedText = Color(0xFF555A63),
    border = Color(0xFFCCCCCC),
    toolbarBorder = Color(0xFFC8CCD0),
    inputBorder = Color(0xFF92969E),
    accent = Color(0xFF245EA8),
    onAccent = Color(0xFFFFFFFF),
    progressAccent = Color(0xFF007ACC),
    error = Color(0xFFA12622),
    ready = Color(0xFF326438),
    tableBorder = Color(0xFF6C757D)
)

val LocalEricaColors = staticCompositionLocalOf { EricaDarkColors }

private val MaterialDarkColors = darkColorScheme(
    primary = EricaDarkColors.accent,
    onPrimary = EricaDarkColors.onAccent,
    primaryContainer = Color(0xFF245A81),
    onPrimaryContainer = Color(0xFFFFFFFF),
    secondary = EricaDarkColors.progressAccent,
    onSecondary = Color(0xFFFFFFFF),
    background = EricaDarkColors.windowBg,
    onBackground = EricaDarkColors.dialogText,
    surface = EricaDarkColors.editorBg,
    onSurface = EricaDarkColors.dialogText,
    surfaceVariant = EricaDarkColors.chromeBg,
    onSurfaceVariant = EricaDarkColors.mutedText,
    surfaceContainer = EricaDarkColors.chromeBg,
    surfaceContainerHigh = EricaDarkColors.dialogSurface,
    surfaceContainerHighest = EricaDarkColors.hoverBg,
    outline = EricaDarkColors.inputBorder,
    outlineVariant = EricaDarkColors.border,
    error = EricaDarkColors.error,
    onError = Color(0xFF410E0B)
)

private val MaterialLightColors = lightColorScheme(
    primary = EricaLightColors.accent,
    onPrimary = EricaLightColors.onAccent,
    primaryContainer = EricaLightColors.activeBg,
    onPrimaryContainer = Color(0xFF1C4B87),
    secondary = EricaLightColors.progressAccent,
    onSecondary = Color(0xFFFFFFFF),
    background = EricaLightColors.windowBg,
    onBackground = EricaLightColors.dialogText,
    surface = EricaLightColors.editorBg,
    onSurface = EricaLightColors.dialogText,
    surfaceVariant = EricaLightColors.chromeBg,
    onSurfaceVariant = EricaLightColors.mutedText,
    surfaceContainer = EricaLightColors.toolbarBg,
    surfaceContainerHigh = EricaLightColors.chromeBg,
    surfaceContainerHighest = EricaLightColors.hoverBg,
    outline = EricaLightColors.inputBorder,
    outlineVariant = EricaLightColors.border,
    error = EricaLightColors.error,
    onError = Color(0xFFFFFFFF)
)

@Composable
fun EricaTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit
) {
    val ericaColors = if (darkTheme) EricaDarkColors else EricaLightColors
    CompositionLocalProvider(LocalEricaColors provides ericaColors) {
        MaterialTheme(
            colorScheme = if (darkTheme) MaterialDarkColors else MaterialLightColors,
            content = content
        )
    }
}
