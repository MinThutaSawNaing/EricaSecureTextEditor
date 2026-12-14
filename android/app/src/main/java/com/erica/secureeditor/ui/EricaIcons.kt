package com.erica.secureeditor.ui

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.PathParser
import androidx.compose.ui.unit.dp

/**
 * Lightweight inline Material Design 24dp vector icons used by Erica's toolbar.
 *
 * Replaces `androidx.compose.material:material-icons-extended` (~15-25 MB of unused icon classes),
 * dramatically shrinking APK size, DEX verification time, and cold-start RAM on low-end devices
 * while keeping the exact same Material icons pixel-for-pixel.
 */
internal object EricaIcons {
    private val fill = SolidColor(Color.Black)

    private fun icon(
        name: String,
        pathData: String,
        autoMirror: Boolean = false
    ): ImageVector {
        val nodes = PathParser().parsePathString(pathData).toNodes()
        return ImageVector.Builder(
            name = name,
            defaultWidth = 24.dp,
            defaultHeight = 24.dp,
            viewportWidth = 24f,
            viewportHeight = 24f,
            autoMirror = autoMirror
        ).addPath(
            pathData = nodes,
            fill = fill
        ).build()
    }

    val FolderOpen: ImageVector by lazy {
        icon(
            "FolderOpen",
            "M20,6h-8l-2,-2H4C2.9,4 2.01,4.9 2.01,6L2,18c0,1.1 0.9,2 2,2h16c1.1,0 2,-0.9 2,-2V8C22,6.9 21.1,6 20,6zM20,18H4V8h16V18z"
        )
    }

    val Save: ImageVector by lazy {
        icon(
            "Save",
            "M17,3H5c-1.11,0 -2,0.9 -2,2v14c0,1.1 0.89,2 2,2h14c1.1,0 2,-0.9 2,-2V7L17,3zM12,19c-1.66,0 -3,-1.34 -3,-3s1.34,-3 3,-3 3,1.34 3,3 -1.34,3 -3,3zM15,9H5V5h10V9z"
        )
    }

    val TextFormat: ImageVector by lazy {
        icon(
            "TextFormat",
            "M5,17v2h14v-2H5zM9.5,12.8h5l0.9,2.2h2.1L12.75,4h-1.5L6.5,15h2.1L9.5,12.8zM12,5.98L13.87,11h-3.74L12,5.98z"
        )
    }

    val LightMode: ImageVector by lazy {
        icon(
            "LightMode",
            "M12,7c-2.76,0 -5,2.24 -5,5s2.24,5 5,5 5,-2.24 5,-5 -2.24,-5 -5,-5zM2,13h2c0.55,0 1,-0.45 1,-1s-0.45,-1 -1,-1H2c-0.55,0 -1,0.45 -1,1s0.45,1 1,1zM20,13h2c0.55,0 1,-0.45 1,-1s-0.45,-1 -1,-1h-2c-0.55,0 -1,0.45 -1,1s0.45,1 1,1zM11,2v2c0,0.55 0.45,1 1,1s1,-0.45 1,-1V2c0,-0.55 -0.45,-1 -1,-1s-1,0.45 -1,1zM11,20v2c0,0.55 0.45,1 1,1s1,-0.45 1,-1v-2c0,-0.55 -0.45,-1 -1,-1s-1,0.45 -1,1zM5.99,4.58c-0.39,-0.39 -1.03,-0.39 -1.41,0 -0.39,0.39 -0.39,1.03 0,1.41l1.06,1.06c0.39,0.39 1.03,0.39 1.41,0s0.39,-1.03 0,-1.41L5.99,4.58zM18.36,16.95c-0.39,-0.39 -1.03,-0.39 -1.41,0 -0.39,0.39 -0.39,1.03 0,1.41l1.06,1.06c0.39,0.39 1.03,0.39 1.41,0 0.39,-0.39 0.39,-1.03 0,-1.41L18.36,16.95zM19.42,5.99c0.39,-0.39 0.39,-1.03 0,-1.41 -0.39,-0.39 -1.03,-0.39 -1.41,0l-1.06,1.06c-0.39,0.39 -0.39,1.03 0,1.41s1.03,0.39 1.41,0L19.42,5.99zM7.05,18.36c0.39,-0.39 0.39,-1.03 0,-1.41 -0.39,-0.39 -1.03,-0.39 -1.41,0l-1.06,1.06c-0.39,0.39 -0.39,1.03 0,1.41s1.03,0.39 1.41,0L7.05,18.36z"
        )
    }

    val DarkMode: ImageVector by lazy {
        icon(
            "DarkMode",
            "M12,3c-4.97,0 -9,4.03 -9,9s4.03,9 9,9 9,-4.03 9,-9c0,-0.46 -0.04,-0.92 -0.1,-1.36 -0.98,1.37 -2.58,2.26 -4.4,2.26 -2.98,0 -5.4,-2.42 -5.4,-5.4 0,-1.81 0.89,-3.42 2.26,-4.4C12.92,3.04 12.46,3 12,3L12,3z"
        )
    }

    val Undo: ImageVector by lazy {
        icon(
            "Undo",
            "M12.5,8c-2.65,0 -5.05,0.99 -6.9,2.6L2,7v9h9l-3.62,-3.62c1.39,-1.16 3.16,-1.88 5.12,-1.88 3.54,0 6.55,2.31 7.6,5.5l2.37,-0.78C21.08,11.03 17.15,8 12.5,8z",
            autoMirror = true
        )
    }

    val Redo: ImageVector by lazy {
        icon(
            "Redo",
            "M18.4,10.6C16.55,8.99 14.15,8 11.5,8c-4.65,0 -8.58,3.03 -9.96,7.22L3.9,16c1.05,-3.19 4.05,-5.5 7.6,-5.5 1.95,0 3.73,0.72 5.12,1.88L13,16h9V7L18.4,10.6z",
            autoMirror = true
        )
    }

    val FormatBold: ImageVector by lazy {
        icon(
            "FormatBold",
            "M15.6,10.79c0.97,-0.67 1.65,-1.77 1.65,-2.79 0,-2.26 -1.75,-4 -4,-4H7v14h7.04c2.09,0 3.71,-1.7 3.71,-3.79 0,-1.52 -0.86,-2.82 -2.15,-3.42zM10,6.5h3c0.83,0 1.5,0.67 1.5,1.5s-0.67,1.5 -1.5,1.5h-3V6.5zM13.5,15.5H10v-3h3.5c0.83,0 1.5,0.67 1.5,1.5S14.33,15.5 13.5,15.5z"
        )
    }

    val FormatItalic: ImageVector by lazy {
        icon(
            "FormatItalic",
            "M10,4v3h2.21l-3.42,8H6v3h8v-3h-2.21l3.42,-8H18V4H10z"
        )
    }

    val FormatUnderlined: ImageVector by lazy {
        icon(
            "FormatUnderlined",
            "M12,17c3.31,0 6,-2.69 6,-6V3h-2.5v8c0,1.93 -1.57,3.5 -3.5,3.5S8.5,12.93 8.5,11V3H6v8C6,14.31 8.69,17 12,17zM5,19v2h14v-2H5z"
        )
    }

    val FormatStrikethrough: ImageVector by lazy {
        icon(
            "FormatStrikethrough",
            "M10,19h4v-3h-4V19zM5,4v3h5v3h4V7h5V4H5zM3,14h18v-2H3V14z"
        )
    }

    val FormatColorText: ImageVector by lazy {
        icon(
            "FormatColorText",
            "M2,20h20v4H2V20zM5.49,17h2.42l1.27,-3.58h5.65L16.09,17h2.42L13.25,3h-2.5L5.49,17zM9.91,11.39l2.03,-5.79h0.12l2.03,5.79H9.91z"
        )
    }

    val BorderColor: ImageVector by lazy {
        icon(
            "BorderColor",
            "M22,24H2v-4h20V24zM13.06,5.19l3.75,3.75L7.75,18H4v-3.75L13.06,5.19zM17.88,7.87l-3.75,-3.75l1.83,-1.83c0.39,-0.39 1.02,-0.39 1.41,0l2.34,2.34c0.39,0.39 0.39,1.02 0,1.41L17.88,7.87z"
        )
    }

    val FormatAlignLeft: ImageVector by lazy {
        icon(
            "FormatAlignLeft",
            "M15,15H3v2h12V15zM15,7H3v2h12V7zM3,13h18v-2H3V13zM3,21h18v-2H3V21zM3,3v2h18V3H3z",
            autoMirror = true
        )
    }

    val FormatAlignCenter: ImageVector by lazy {
        icon(
            "FormatAlignCenter",
            "M7,15v2h10v-2H7zM3,21h18v-2H3V21zM3,13h18v-2H3V13zM7,7v2h10V7H7zM3,3v2h18V3H3z"
        )
    }

    val FormatAlignRight: ImageVector by lazy {
        icon(
            "FormatAlignRight",
            "M3,21h18v-2H3V21zM9,17h12v-2H9V17zM3,13h18v-2H3V13zM9,9h12V7H9V9zM3,3v2h18V3H3z",
            autoMirror = true
        )
    }

    val FormatAlignJustify: ImageVector by lazy {
        icon(
            "FormatAlignJustify",
            "M3,21h18v-2H3V21zM3,17h18v-2H3V17zM3,13h18v-2H3V13zM3,9h18V7H3V9zM3,3v2h18V3H3z"
        )
    }

    val FormatListBulleted: ImageVector by lazy {
        icon(
            "FormatListBulleted",
            "M4,10.5c-0.83,0 -1.5,0.67 -1.5,1.5s0.67,1.5 1.5,1.5 1.5,-0.67 1.5,-1.5 -0.67,-1.5 -1.5,-1.5zM4,4.5c-0.83,0 -1.5,0.67 -1.5,1.5S3.17,7.5 4,7.5 5.5,6.83 5.5,6 4.83,4.5 4,4.5zM4,16.5c-0.83,0 -1.5,0.68 -1.5,1.5s0.68,1.5 1.5,1.5 1.5,-0.68 1.5,-1.5 -0.67,-1.5 -1.5,-1.5zM7,19h14v-2H7V19zM7,13h14v-2H7V13zM7,5v2h14V5H7z",
            autoMirror = true
        )
    }

    val FormatListNumbered: ImageVector by lazy {
        icon(
            "FormatListNumbered",
            "M2,17h2v0.5H3v1h1V19H2v1h3v-4H2V17zM3,8h1V4H2v1h1V8zM2,11h1.8L2,13.1v0.9h3v-1H3.2L5,10.9V10H2V11zM7,5v2h14V5H7zM7,19h14v-2H7V19zM7,13h14v-2H7V13z"
        )
    }

    val Link: ImageVector by lazy {
        icon(
            "Link",
            "M3.9,12c0,-1.71 1.39,-3.1 3.1,-3.1h4V7H7c-2.76,0 -5,2.24 -5,5s2.24,5 5,5h4v-1.9H7C5.29,15.1 3.9,13.71 3.9,12zM8,13h8v-2H8V13zM17,7h-4v1.9h4c1.71,0 3.1,1.39 3.1,3.1s-1.39,3.1 -3.1,3.1h-4V17h4c2.76,0 5,-2.24 5,-5S19.76,7 17,7z"
        )
    }

    val GridOn: ImageVector by lazy {
        icon(
            "GridOn",
            "M20,2H4C2.9,2 2,2.9 2,4v16c0,1.1 0.9,2 2,2h16c1.1,0 2,-0.9 2,-2V4C22,2.9 21.1,2 20,2zM8,20H4v-4h4V20zM8,14H4v-4h4V14zM8,8H4V4h4V8zM14,20h-4v-4h4V20zM14,14h-4v-4h4V14zM14,8h-4V4h4V8zM20,20h-4v-4h4V20zM20,14h-4v-4h4V14zM20,8h-4V4h4V8z"
        )
    }

    val FormatClear: ImageVector by lazy {
        icon(
            "FormatClear",
            "M3.27,5L2,6.27l6.97,6.97L6.5,19h3l1.57,-3.66L16.73,21 18,19.73 3.55,5.27 3.27,5zM6,5v0.18L8.82,8h2.4l-0.72,1.68 2.1,2.1L14.21,8H20V5H6z"
        )
    }

    val FormatColorFill: ImageVector by lazy {
        icon(
            "FormatColorFill",
            "M16.56,8.94L7.62,0 6.21,1.41l2.38,2.38 -5.15,5.15c-0.59,0.59 -0.59,1.54 0,2.12l5.5,5.5c0.29,0.29 0.68,0.44 1.06,0.44s0.77,-0.15 1.06,-0.44l5.5,-5.5C17.15,10.48 17.15,9.53 16.56,8.94zM5.21,10L10,5.21 14.79,10H5.21zM19,11.5c0,0 -2,2.17 -2,3.5 0,1.1 0.9,2 2,2s2,-0.9 2,-2C21,13.67 19,11.5 19,11.5zM2,20h20v4H2V20z"
        )
    }
}
