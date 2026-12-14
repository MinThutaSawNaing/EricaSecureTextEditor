package com.erica.secureeditor.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import com.erica.secureeditor.ui.theme.LocalEricaColors

val ERICA_TABLE_STYLES = listOf("Plain", "Blue header", "Banded rows")

val ERICA_FONT_FAMILIES = listOf(
    "Fira Code",
    "Sans-Serif",
    "Serif",
    "Monospace",
    "Arial",
    "Georgia",
    "Times New Roman",
    "Courier New",
    "Verdana"
)

private val HEX_COLOR_REGEX = Regex("^#[0-9A-Fa-f]{6}$")

private val COLOR_SWATCHES = listOf(
    "#000000" to Color(0xFF000000),
    "#FFFFFF" to Color(0xFFFFFFFF),
    "#D4D4D4" to Color(0xFFD4D4D4),
    "#6C757D" to Color(0xFF6C757D),
    "#202124" to Color(0xFF202124),
    "#E53935" to Color(0xFFE53935),
    "#D81B60" to Color(0xFFD81B60),
    "#8E24AA" to Color(0xFF8E24AA),
    "#5E35B1" to Color(0xFF5E35B1),
    "#3949AB" to Color(0xFF3949AB),
    "#1E88E5" to Color(0xFF1E88E5),
    "#245A81" to Color(0xFF245A81),
    "#007ACC" to Color(0xFF007ACC),
    "#00897B" to Color(0xFF00897B),
    "#43A047" to Color(0xFF43A047),
    "#7CB342" to Color(0xFF7CB342),
    "#FDD835" to Color(0xFFFDD835),
    "#FB8C00" to Color(0xFFFB8C00),
    "#F4511E" to Color(0xFFF4511E),
    "#EAF2F8" to Color(0xFFEAF2F8),
    "#FFF59D" to Color(0xFFFFF59D),
    "#C8E6C9" to Color(0xFFC8E6C9),
    "#FFCDD2" to Color(0xFFFFCDD2),
    "#D1C4E9" to Color(0xFFD1C4E9),
    "#B3E5FC" to Color(0xFFB3E5FC)
)

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun InsertTableDialog(
    onDismiss: () -> Unit,
    onInsert: (rows: Int, cols: Int, style: String, hasHeader: Boolean) -> Unit
) {
    val colors = LocalEricaColors.current
    var rows by remember { mutableIntStateOf(3) }
    var cols by remember { mutableIntStateOf(3) }
    var style by remember { mutableStateOf("Plain") }
    var hasHeader by remember { mutableStateOf(false) }

    val styleDesc = when (style) {
        "Blue header" -> "Blue first row with contrasting text"
        "Banded rows" -> "Alternating pale blue rows"
        else -> "No added colouring"
    }
    val preview = "$rows rows × $cols columns. $styleDesc. " +
        if (hasHeader) "First row repeats as a header." else "No repeating header."

    EricaDialogContainer(
        title = "Insert Table",
        onDismissRequest = onDismiss,
        maxWidth = 460.dp,
        actions = {
            OutlinedButton(
                onClick = onDismiss,
                border = BorderStroke(1.dp, colors.inputBorder),
                colors = ButtonDefaults.outlinedButtonColors(
                    containerColor = colors.dialogSurface,
                    contentColor = colors.dialogText
                ),
                shape = RoundedCornerShape(4.dp)
            ) { Text("Cancel") }
            Button(
                onClick = { onInsert(rows, cols, style, hasHeader) },
                colors = ButtonDefaults.buttonColors(
                    containerColor = colors.accent,
                    contentColor = colors.onAccent
                ),
                shape = RoundedCornerShape(4.dp)
            ) { Text("OK") }
        }
    ) {
        IntStepperRow("Rows (1–50)", rows, 1, 50) { rows = it }
        IntStepperRow("Columns (1–50)", cols, 1, 50) { cols = it }

        Text("Style", style = MaterialTheme.typography.labelMedium, color = colors.mutedText)
        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            ERICA_TABLE_STYLES.forEach { option ->
                val selected = style == option
                FilterChip(
                    selected = selected,
                    onClick = { style = option },
                    label = { Text(option) },
                    colors = FilterChipDefaults.filterChipColors(
                        selectedContainerColor = colors.accent,
                        selectedLabelColor = colors.onAccent,
                        containerColor = colors.dialogSurface,
                        labelColor = colors.dialogText
                    )
                )
            }
        }

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(4.dp))
                .clickable { hasHeader = !hasHeader },
            verticalAlignment = Alignment.CenterVertically
        ) {
            Checkbox(
                checked = hasHeader,
                onCheckedChange = { hasHeader = it },
                colors = CheckboxDefaults.colors(
                    checkedColor = colors.accent,
                    checkmarkColor = colors.onAccent,
                    uncheckedColor = colors.inputBorder
                )
            )
            Spacer(Modifier.width(4.dp))
            Text("Header row", style = MaterialTheme.typography.bodyMedium, color = colors.dialogText)
        }

        Text(
            text = preview,
            style = MaterialTheme.typography.bodySmall,
            color = colors.mutedText,
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(4.dp))
                .background(colors.dialogSurface)
                .border(1.dp, colors.border, RoundedCornerShape(4.dp))
                .padding(10.dp)
        )
    }
}

@Composable
fun TablePropertiesDialog(
    initialBorder: Int,
    initialPadding: Int,
    initialWidthPct: Int,
    initialHeader: Boolean,
    onDismiss: () -> Unit,
    onApply: (border: Int, padding: Int, widthPct: Int, header: Boolean) -> Unit
) {
    val colors = LocalEricaColors.current
    var border by remember { mutableIntStateOf(initialBorder.coerceIn(0, 5)) }
    var padding by remember { mutableIntStateOf(initialPadding.coerceIn(0, 20)) }
    var widthPct by remember { mutableIntStateOf(initialWidthPct.coerceIn(20, 100)) }
    var header by remember { mutableStateOf(initialHeader) }

    EricaDialogContainer(
        title = "Table Properties",
        onDismissRequest = onDismiss,
        maxWidth = 440.dp,
        actions = {
            OutlinedButton(
                onClick = onDismiss,
                border = BorderStroke(1.dp, colors.inputBorder),
                colors = ButtonDefaults.outlinedButtonColors(
                    containerColor = colors.dialogSurface,
                    contentColor = colors.dialogText
                ),
                shape = RoundedCornerShape(4.dp)
            ) { Text("Cancel") }
            Button(
                onClick = { onApply(border, padding, widthPct, header) },
                colors = ButtonDefaults.buttonColors(
                    containerColor = colors.accent,
                    contentColor = colors.onAccent
                ),
                shape = RoundedCornerShape(4.dp)
            ) { Text("OK") }
        }
    ) {
        IntStepperRow("Border width (0–5 px)", border, 0, 5) { border = it }
        IntStepperRow("Cell padding (0–20 px)", padding, 0, 20) { padding = it }
        IntStepperRow("Table width (20–100%)", widthPct, 20, 100, step = 5, suffix = "%") { widthPct = it }
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(4.dp))
                .clickable { header = !header },
            verticalAlignment = Alignment.CenterVertically
        ) {
            Checkbox(
                checked = header,
                onCheckedChange = { header = it },
                colors = CheckboxDefaults.colors(
                    checkedColor = colors.accent,
                    checkmarkColor = colors.onAccent,
                    uncheckedColor = colors.inputBorder
                )
            )
            Spacer(Modifier.width(4.dp))
            Text("Header row", style = MaterialTheme.typography.bodyMedium, color = colors.dialogText)
        }
    }
}

@Composable
fun InsertLinkDialog(
    initialText: String,
    onDismiss: () -> Unit,
    onInsert: (linkText: String, url: String) -> Unit
) {
    val colors = LocalEricaColors.current
    var linkText by remember { mutableStateOf(initialText) }
    var url by remember { mutableStateOf("https://") }
    val canSubmit = linkText.isNotBlank() && url.isNotBlank()

    EricaDialogContainer(
        title = "Insert Link",
        onDismissRequest = onDismiss,
        maxWidth = 440.dp,
        actions = {
            OutlinedButton(
                onClick = onDismiss,
                border = BorderStroke(1.dp, colors.inputBorder),
                colors = ButtonDefaults.outlinedButtonColors(
                    containerColor = colors.dialogSurface,
                    contentColor = colors.dialogText
                ),
                shape = RoundedCornerShape(4.dp)
            ) { Text("Cancel") }
            Button(
                enabled = canSubmit,
                onClick = {
                    val trimmedUrl = url.trim()
                    val finalUrl = if (trimmedUrl.startsWith("http://", ignoreCase = true) ||
                        trimmedUrl.startsWith("https://", ignoreCase = true)
                    ) {
                        trimmedUrl
                    } else {
                        "https://$trimmedUrl"
                    }
                    onInsert(linkText.trim(), finalUrl)
                },
                colors = ButtonDefaults.buttonColors(
                    containerColor = colors.accent,
                    contentColor = colors.onAccent
                ),
                shape = RoundedCornerShape(4.dp)
            ) { Text("Insert") }
        }
    ) {
        OutlinedTextField(
            value = linkText,
            onValueChange = { linkText = it },
            label = { Text("Link text") },
            singleLine = true,
            colors = OutlinedTextFieldDefaults.colors(
                focusedContainerColor = colors.dialogSurface,
                unfocusedContainerColor = colors.dialogSurface,
                focusedTextColor = colors.dialogText,
                unfocusedTextColor = colors.dialogText,
                focusedBorderColor = colors.accent,
                unfocusedBorderColor = colors.inputBorder
            ),
            modifier = Modifier.fillMaxWidth()
        )
        OutlinedTextField(
            value = url,
            onValueChange = { url = it },
            label = { Text("URL") },
            singleLine = true,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
            colors = OutlinedTextFieldDefaults.colors(
                focusedContainerColor = colors.dialogSurface,
                unfocusedContainerColor = colors.dialogSurface,
                focusedTextColor = colors.dialogText,
                unfocusedTextColor = colors.dialogText,
                focusedBorderColor = colors.accent,
                unfocusedBorderColor = colors.inputBorder
            ),
            modifier = Modifier.fillMaxWidth()
        )
    }
}

@Composable
fun FontFamilyDialog(
    currentFamily: String,
    onDismiss: () -> Unit,
    onSelect: (String) -> Unit
) {
    val colors = LocalEricaColors.current
    EricaDialogContainer(
        title = "Choose Font",
        onDismissRequest = onDismiss,
        maxWidth = 400.dp,
        actions = {
            OutlinedButton(
                onClick = onDismiss,
                border = BorderStroke(1.dp, colors.inputBorder),
                colors = ButtonDefaults.outlinedButtonColors(
                    containerColor = colors.dialogSurface,
                    contentColor = colors.dialogText
                ),
                shape = RoundedCornerShape(4.dp)
            ) { Text("Cancel") }
        }
    ) {
        ERICA_FONT_FAMILIES.forEach { family ->
            val selected = family.equals(currentFamily, ignoreCase = true)
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(4.dp))
                    .background(if (selected) colors.activeBg else colors.dialogSurface)
                    .border(
                        1.dp,
                        if (selected) colors.accent else colors.border,
                        RoundedCornerShape(4.dp)
                    )
                    .clickable { onSelect(family) }
                    .padding(horizontal = 14.dp, vertical = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text(
                    text = family,
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal,
                    color = colors.dialogText
                )
                if (selected) {
                    Text("✓", color = colors.accent, fontWeight = FontWeight.Bold)
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun FontSizeDialog(
    currentSizePt: Float,
    onDismiss: () -> Unit,
    onApply: (Float) -> Unit
) {
    val colors = LocalEricaColors.current
    var inputText by remember { mutableStateOf(currentSizePt.toString().removeSuffix(".0")) }
    val parsed = inputText.toFloatOrNull()
    val valid = parsed != null && parsed in 1f..200f

    EricaDialogContainer(
        title = "Font Size",
        onDismissRequest = onDismiss,
        maxWidth = 400.dp,
        actions = {
            OutlinedButton(
                onClick = onDismiss,
                border = BorderStroke(1.dp, colors.inputBorder),
                colors = ButtonDefaults.outlinedButtonColors(
                    containerColor = colors.dialogSurface,
                    contentColor = colors.dialogText
                ),
                shape = RoundedCornerShape(4.dp)
            ) { Text("Cancel") }
            Button(
                enabled = valid,
                onClick = { parsed?.let(onApply) },
                colors = ButtonDefaults.buttonColors(
                    containerColor = colors.accent,
                    contentColor = colors.onAccent
                ),
                shape = RoundedCornerShape(4.dp)
            ) { Text("Apply") }
        }
    ) {
        OutlinedTextField(
            value = inputText,
            onValueChange = { inputText = it },
            label = { Text("Size in points (1–200)") },
            singleLine = true,
            isError = !valid,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Decimal),
            colors = OutlinedTextFieldDefaults.colors(
                focusedContainerColor = colors.dialogSurface,
                unfocusedContainerColor = colors.dialogSurface,
                focusedTextColor = colors.dialogText,
                unfocusedTextColor = colors.dialogText,
                focusedBorderColor = colors.accent,
                unfocusedBorderColor = colors.inputBorder
            ),
            modifier = Modifier.fillMaxWidth()
        )
        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            listOf(10, 12, 14, 16, 18, 22, 28, 36).forEach { preset ->
                FilterChip(
                    selected = parsed == preset.toFloat(),
                    onClick = { inputText = preset.toString() },
                    label = { Text("${preset}pt") },
                    colors = FilterChipDefaults.filterChipColors(
                        selectedContainerColor = colors.accent,
                        selectedLabelColor = colors.onAccent,
                        containerColor = colors.dialogSurface,
                        labelColor = colors.dialogText
                    )
                )
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ColorPickerDialog(
    title: String,
    allowClear: Boolean,
    onDismiss: () -> Unit,
    onColorSelected: (String) -> Unit
) {
    val colors = LocalEricaColors.current
    var hexInput by remember { mutableStateOf("#") }

    EricaDialogContainer(
        title = title,
        onDismissRequest = onDismiss,
        maxWidth = 420.dp,
        actions = {
            if (allowClear) {
                OutlinedButton(
                    onClick = { onColorSelected("") },
                    border = BorderStroke(1.dp, colors.inputBorder),
                    colors = ButtonDefaults.outlinedButtonColors(
                        containerColor = colors.dialogSurface,
                        contentColor = colors.dialogText
                    ),
                    shape = RoundedCornerShape(4.dp)
                ) { Text("Clear") }
            }
            OutlinedButton(
                onClick = onDismiss,
                border = BorderStroke(1.dp, colors.inputBorder),
                colors = ButtonDefaults.outlinedButtonColors(
                    containerColor = colors.dialogSurface,
                    contentColor = colors.dialogText
                ),
                shape = RoundedCornerShape(4.dp)
            ) { Text("Cancel") }
            Button(
                enabled = HEX_COLOR_REGEX.matches(hexInput.trim()),
                onClick = { onColorSelected(hexInput.trim()) },
                colors = ButtonDefaults.buttonColors(
                    containerColor = colors.accent,
                    contentColor = colors.onAccent
                ),
                shape = RoundedCornerShape(4.dp)
            ) { Text("Apply Hex") }
        }
    ) {
        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(10.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
            modifier = Modifier.fillMaxWidth()
        ) {
            COLOR_SWATCHES.forEach { (hex, swatchColor) ->
                Box(
                    modifier = Modifier
                        .size(36.dp)
                        .clip(RoundedCornerShape(6.dp))
                        .background(swatchColor)
                        .border(1.5.dp, colors.inputBorder, RoundedCornerShape(6.dp))
                        .clickable { onColorSelected(hex) }
                )
            }
        }
        OutlinedTextField(
            value = hexInput,
            onValueChange = { hexInput = it.take(7) },
            label = { Text("Custom Hex (e.g. #245A81)") },
            singleLine = true,
            colors = OutlinedTextFieldDefaults.colors(
                focusedContainerColor = colors.dialogSurface,
                unfocusedContainerColor = colors.dialogSurface,
                focusedTextColor = colors.dialogText,
                unfocusedTextColor = colors.dialogText,
                focusedBorderColor = colors.accent,
                unfocusedBorderColor = colors.inputBorder
            ),
            modifier = Modifier.fillMaxWidth()
        )
    }
}

@Composable
fun NumberInputDialog(
    title: String,
    label: String,
    initialValue: Int,
    minValue: Int,
    maxValue: Int,
    step: Int = 10,
    suffix: String = " px",
    onDismiss: () -> Unit,
    onApply: (Int) -> Unit
) {
    val colors = LocalEricaColors.current
    var value by remember { mutableIntStateOf(initialValue.coerceIn(minValue, maxValue)) }

    EricaDialogContainer(
        title = title,
        onDismissRequest = onDismiss,
        maxWidth = 400.dp,
        actions = {
            OutlinedButton(
                onClick = onDismiss,
                border = BorderStroke(1.dp, colors.inputBorder),
                colors = ButtonDefaults.outlinedButtonColors(
                    containerColor = colors.dialogSurface,
                    contentColor = colors.dialogText
                ),
                shape = RoundedCornerShape(4.dp)
            ) { Text("Cancel") }
            Button(
                onClick = { onApply(value) },
                colors = ButtonDefaults.buttonColors(
                    containerColor = colors.accent,
                    contentColor = colors.onAccent
                ),
                shape = RoundedCornerShape(4.dp)
            ) { Text("OK") }
        }
    ) {
        IntStepperRow(label, value, minValue, maxValue, step, suffix) { value = it }
    }
}

@Composable
private fun IntStepperRow(
    label: String,
    value: Int,
    minValue: Int,
    maxValue: Int,
    step: Int = 1,
    suffix: String = "",
    onChange: (Int) -> Unit
) {
    val colors = LocalEricaColors.current
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodyMedium,
            color = colors.dialogText,
            modifier = Modifier.weight(1f)
        )
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            OutlinedButton(
                enabled = value > minValue,
                onClick = { onChange((value - step).coerceAtLeast(minValue)) },
                border = BorderStroke(1.dp, colors.inputBorder),
                colors = ButtonDefaults.outlinedButtonColors(
                    containerColor = colors.dialogSurface,
                    contentColor = colors.dialogText
                ),
                shape = RoundedCornerShape(4.dp)
            ) { Text("−") }

            Text(
                text = "$value$suffix",
                style = MaterialTheme.typography.bodyMedium,
                fontWeight = FontWeight.SemiBold,
                color = colors.dialogText,
                modifier = Modifier.padding(horizontal = 4.dp)
            )

            OutlinedButton(
                enabled = value < maxValue,
                onClick = { onChange((value + step).coerceAtMost(maxValue)) },
                border = BorderStroke(1.dp, colors.inputBorder),
                colors = ButtonDefaults.outlinedButtonColors(
                    containerColor = colors.dialogSurface,
                    contentColor = colors.dialogText
                ),
                shape = RoundedCornerShape(4.dp)
            ) { Text("+") }
        }
    }
}
