package com.erica.secureeditor.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Checkbox
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import com.erica.secureeditor.crypto.EricaCrypto

private fun isValidSixteenDigits(value: String): Boolean =
    value.length == 16 && value.all { it in '0'..'9' }

@Composable
fun OrganizationTokenDialog(
    isCurrentlyEnrolled: Boolean,
    onDismiss: () -> Unit,
    onSave: (token1: String, token2: String) -> Unit,
    onRemove: () -> Unit
) {
    val clipboard = LocalClipboardManager.current
    var token1 by remember { mutableStateOf("") }
    var token2 by remember { mutableStateOf("") }
    var showTokens by remember { mutableStateOf(false) }
    var backupConfirmed by remember { mutableStateOf(false) }
    var generatedBanner by remember { mutableStateOf(false) }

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

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Configure Organization Tokens") },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Text(
                    text = "Enter two distinct 16-digit decimal tokens in the exact order used by your organization. Tokens are encrypted in Android Keystore.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                OutlinedButton(
                    onClick = {
                        val generated = EricaCrypto.generateOrganizationTokens()
                        token1 = generated.token1
                        token2 = generated.token2
                        showTokens = true
                        backupConfirmed = false
                        generatedBanner = true
                    },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("Generate New Organization Token Pair")
                }

                if (generatedBanner) {
                    Text(
                        text = "Generated tokens are visible below. Verify you are on a private screen and back up both tokens and checks securely.",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.primary
                    )
                }

                TokenInputRow(
                    label = "Token 1 (16 digits)",
                    value = token1,
                    checkValue = check1,
                    showTokens = showTokens,
                    warning = when {
                        token1.isEmpty() -> null
                        !t1Valid -> "Must be exactly 16 digits (0-9)."
                        else -> null
                    },
                    onValueChange = {
                        token1 = it.filter { ch -> ch in '0'..'9' }.take(16)
                        backupConfirmed = false
                    },
                    onCopyCheck = { check -> clipboard.setText(AnnotatedString(check)) }
                )

                TokenInputRow(
                    label = "Token 2 (16 digits)",
                    value = token2,
                    checkValue = check2,
                    showTokens = showTokens,
                    warning = when {
                        token2.isEmpty() -> null
                        !t2Valid -> "Must be exactly 16 digits (0-9)."
                        t1Valid && !distinct -> "Token 2 must differ from Token 1."
                        else -> null
                    },
                    onValueChange = {
                        token2 = it.filter { ch -> ch in '0'..'9' }.take(16)
                        backupConfirmed = false
                    },
                    onCopyCheck = { check -> clipboard.setText(AnnotatedString(check)) }
                )

                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(checked = showTokens, onCheckedChange = { showTokens = it })
                    Text("Show tokens", style = MaterialTheme.typography.bodySmall)
                }

                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(checked = backupConfirmed, onCheckedChange = { backupConfirmed = it })
                    Text(
                        "I have securely backed up both ordered tokens and their 5-digit checks",
                        style = MaterialTheme.typography.bodySmall
                    )
                }

                if (isCurrentlyEnrolled) {
                    Spacer(Modifier.height(4.dp))
                    TextButton(onClick = onRemove) {
                        Text(
                            "Remove Local Organization Tokens",
                            color = MaterialTheme.colorScheme.error
                        )
                    }
                }
            }
        },
        confirmButton = {
            TextButton(
                enabled = canSave,
                onClick = { onSave(token1, token2) }
            ) {
                Text("Save")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Cancel")
            }
        }
    )
}

@Composable
private fun TokenInputRow(
    label: String,
    value: String,
    checkValue: String?,
    showTokens: Boolean,
    warning: String?,
    onValueChange: (String) -> Unit,
    onCopyCheck: (String) -> Unit
) {
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        OutlinedTextField(
            value = value,
            onValueChange = onValueChange,
            label = { Text(label) },
            singleLine = true,
            isError = warning != null,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
            visualTransformation = if (showTokens) VisualTransformation.None else PasswordVisualTransformation(),
            supportingText = if (warning != null) {
                { Text(warning) }
            } else {
                { Text("${value.length}/16 digits") }
            },
            modifier = Modifier.fillMaxWidth()
        )
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
            modifier = Modifier.fillMaxWidth()
        ) {
            Text(
                text = "5-digit check: ${checkValue ?: "-----"}",
                style = MaterialTheme.typography.labelMedium,
                fontFamily = FontFamily.Monospace
            )
            Spacer(Modifier.width(8.dp))
            TextButton(
                enabled = checkValue != null,
                onClick = { checkValue?.let(onCopyCheck) }
            ) {
                Text("Copy Check")
            }
        }
    }
}
