package com.erica.secureeditor.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import com.erica.secureeditor.crypto.EricaCrypto
import com.erica.secureeditor.ui.theme.LocalEricaColors

private fun isValidSixteenDigits(value: String): Boolean =
    value.length == 16 && value.all { it in '0'..'9' }

@Composable
fun OrganizationTokenDialog(
    isCurrentlyEnrolled: Boolean,
    onDismiss: () -> Unit,
    onSave: (token1: String, check1: String, token2: String, check2: String) -> Unit,
    onRemove: () -> Unit
) {
    val colors = LocalEricaColors.current
    val clipboard = LocalClipboardManager.current

    var token1 by remember { mutableStateOf("") }
    var token2 by remember { mutableStateOf("") }
    var showTokens by remember { mutableStateOf(false) }
    var backupConfirmed by remember { mutableStateOf(false) }
    var validationError by remember { mutableStateOf<String?>(null) }

    val t1Valid = isValidSixteenDigits(token1)
    val t2Valid = isValidSixteenDigits(token2)
    val distinct = token1 != token2

    val check1 = remember(token1) {
        if (t1Valid) runCatching { EricaCrypto.tokenCheckValue(token1) }.getOrNull() else null
    }
    val check2 = remember(token2) {
        if (t2Valid) runCatching { EricaCrypto.tokenCheckValue(token2) }.getOrNull() else null
    }

    val canSave = t1Valid && t2Valid && distinct && check1 != null && check2 != null && backupConfirmed

    EricaDialogContainer(
        title = "Configure Organization Tokens",
        onDismissRequest = onDismiss,
        maxWidth = 600.dp,
        actions = {
            if (isCurrentlyEnrolled) {
                TextButton(onClick = onRemove) {
                    Text("Remove Tokens", color = colors.error)
                }
                Spacer(Modifier.weight(1f))
            }
            OutlinedButton(
                onClick = onDismiss,
                border = BorderStroke(1.dp, colors.inputBorder),
                colors = ButtonDefaults.outlinedButtonColors(
                    containerColor = colors.dialogSurface,
                    contentColor = colors.dialogText
                ),
                shape = RoundedCornerShape(4.dp)
            ) {
                Text("Cancel")
            }
            Button(
                enabled = canSave,
                onClick = {
                    if (check1 != null && check2 != null) {
                        onSave(token1, check1, token2, check2)
                    } else {
                        validationError = "Enter two distinct 16-digit tokens and confirm backup."
                    }
                },
                colors = ButtonDefaults.buttonColors(
                    containerColor = colors.accent,
                    contentColor = colors.onAccent
                ),
                shape = RoundedCornerShape(4.dp)
            ) {
                Text("Save")
            }
        }
    ) {
        Text(
            text = "Use the same two tokens, in the same order, on each authorized device. " +
                "Erica generates a read-only, five-digit check for each token. " +
                "Compare checks with your administrator's trusted backup.",
            style = MaterialTheme.typography.bodySmall,
            color = colors.dialogText
        )

        TokenFieldGroup(
            index = 1,
            value = token1,
            checkValue = check1,
            showTokens = showTokens,
            statusMessage = when {
                token1.isEmpty() -> "Requires exactly 16 digits (0-9). Leading zeros matter."
                t1Valid && check1 != null -> "16 digits entered. Compare the check with your trusted backup."
                else -> "Warning: requires exactly 16 digits (0-9); ${token1.length} characters entered."
            },
            isReady = t1Valid && check1 != null,
            isError = token1.isNotEmpty() && !t1Valid,
            onValueChange = {
                token1 = it.filter { ch -> ch in '0'..'9' }.take(16)
                backupConfirmed = false
                validationError = null
            },
            onCopyCheck = { c -> clipboard.setText(AnnotatedString(c)) }
        )

        TokenFieldGroup(
            index = 2,
            value = token2,
            checkValue = check2,
            showTokens = showTokens,
            statusMessage = when {
                token2.isEmpty() -> "Requires exactly 16 digits (0-9). Leading zeros matter."
                t2Valid && t1Valid && !distinct -> "Warning: Token 2 must be different from Token 1."
                t2Valid && check2 != null -> "16 digits entered. Compare the check with your trusted backup."
                else -> "Warning: requires exactly 16 digits (0-9); ${token2.length} characters entered."
            },
            isReady = t2Valid && distinct && check2 != null,
            isError = (token2.isNotEmpty() && !t2Valid) || (t1Valid && t2Valid && !distinct),
            onValueChange = {
                token2 = it.filter { ch -> ch in '0'..'9' }.take(16)
                backupConfirmed = false
                validationError = null
            },
            onCopyCheck = { c -> clipboard.setText(AnnotatedString(c)) }
        )

        // Exact desktop bordered "Show tokens (keep your screen private)" row
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(4.dp))
                .background(colors.dialogSurface)
                .border(1.dp, colors.inputBorder, RoundedCornerShape(4.dp))
                .clickable { showTokens = !showTokens }
                .padding(horizontal = 8.dp, vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Checkbox(
                checked = showTokens,
                onCheckedChange = { showTokens = it },
                colors = CheckboxDefaults.colors(
                    checkedColor = colors.accent,
                    checkmarkColor = colors.onAccent,
                    uncheckedColor = colors.inputBorder
                )
            )
            Spacer(Modifier.width(4.dp))
            Text(
                text = "Show tokens (keep your screen private)",
                style = MaterialTheme.typography.bodySmall,
                fontWeight = FontWeight.SemiBold,
                color = colors.dialogText
            )
        }

        OutlinedButton(
            onClick = {
                runCatching { EricaCrypto.generateOrganizationTokens() }
                    .onSuccess { generated ->
                        token1 = generated.token1
                        token2 = generated.token2
                        showTokens = true
                        backupConfirmed = false
                        validationError = null
                    }
                    .onFailure { err ->
                        validationError = err.message ?: "Failed to generate tokens."
                    }
            },
            modifier = Modifier.fillMaxWidth(),
            border = BorderStroke(1.dp, colors.inputBorder),
            colors = ButtonDefaults.outlinedButtonColors(
                containerColor = colors.dialogSurface,
                contentColor = colors.dialogText
            ),
            shape = RoundedCornerShape(4.dp)
        ) {
            Text("Generate a new organization token pair")
        }

        Text(
            text = "Important: generating a pair creates a NEW organization. Back up both " +
                "tokens and checks securely. Lost tokens cannot be recovered; replacing " +
                "them does not convert old files. Anyone with both tokens can open the " +
                "files. Five-digit checks can collide: they detect some entry mistakes, " +
                "not identity or authorization. This is not a hardware HSM. Keep checks " +
                "private; they allow token guesses to be tested offline.",
            style = MaterialTheme.typography.labelSmall,
            color = colors.mutedText
        )

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(4.dp))
                .clickable { backupConfirmed = !backupConfirmed }
                .padding(vertical = 2.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Checkbox(
                checked = backupConfirmed,
                onCheckedChange = { backupConfirmed = it },
                colors = CheckboxDefaults.colors(
                    checkedColor = colors.accent,
                    checkmarkColor = colors.onAccent,
                    uncheckedColor = colors.inputBorder
                )
            )
            Spacer(Modifier.width(4.dp))
            Text(
                text = "I have securely backed up both tokens and checks.",
                style = MaterialTheme.typography.bodySmall,
                color = colors.dialogText
            )
        }

        if (validationError != null) {
            Text(
                text = validationError.orEmpty(),
                style = MaterialTheme.typography.bodySmall,
                color = colors.error
            )
        }
    }
}

@Composable
private fun TokenFieldGroup(
    index: Int,
    value: String,
    checkValue: String?,
    showTokens: Boolean,
    statusMessage: String,
    isReady: Boolean,
    isError: Boolean,
    onValueChange: (String) -> Unit,
    onCopyCheck: (String) -> Unit
) {
    val colors = LocalEricaColors.current
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        OutlinedTextField(
            value = value,
            onValueChange = onValueChange,
            label = { Text("Token $index") },
            placeholder = { Text("Exactly 16 digits (0-9)", color = colors.mutedText) },
            singleLine = true,
            isError = isError,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
            visualTransformation = if (showTokens) VisualTransformation.None else PasswordVisualTransformation(),
            colors = OutlinedTextFieldDefaults.colors(
                focusedContainerColor = colors.dialogSurface,
                unfocusedContainerColor = colors.dialogSurface,
                focusedTextColor = colors.dialogText,
                unfocusedTextColor = colors.dialogText,
                focusedBorderColor = colors.accent,
                unfocusedBorderColor = colors.inputBorder,
                errorBorderColor = colors.error,
                focusedLabelColor = colors.accent,
                unfocusedLabelColor = colors.mutedText
            ),
            modifier = Modifier.fillMaxWidth()
        )
        Text(
            text = statusMessage,
            style = MaterialTheme.typography.labelSmall,
            color = when {
                isError -> colors.error
                isReady -> colors.ready
                else -> colors.mutedText
            }
        )
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Row(
                modifier = Modifier
                    .weight(1f)
                    .clip(RoundedCornerShape(4.dp))
                    .background(colors.dialogBg)
                    .border(1.dp, colors.inputBorder, RoundedCornerShape(4.dp))
                    .padding(horizontal = 12.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text(
                    text = "Check value $index:",
                    style = MaterialTheme.typography.labelMedium,
                    color = colors.mutedText
                )
                Text(
                    text = checkValue ?: "5-digit check",
                    style = MaterialTheme.typography.bodyMedium,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.SemiBold,
                    color = if (checkValue != null) colors.dialogText else colors.mutedText
                )
            }
            OutlinedButton(
                enabled = checkValue != null,
                onClick = { checkValue?.let(onCopyCheck) },
                border = BorderStroke(1.dp, colors.inputBorder),
                colors = ButtonDefaults.outlinedButtonColors(
                    containerColor = colors.dialogSurface,
                    contentColor = colors.dialogText
                ),
                shape = RoundedCornerShape(4.dp)
            ) {
                Text("Copy")
            }
        }
    }
}
