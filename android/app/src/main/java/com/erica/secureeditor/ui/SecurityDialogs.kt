package com.erica.secureeditor.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Checkbox
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import com.erica.secureeditor.crypto.EricaCrypto

@Composable
fun PasswordPromptDialog(
    action: PasswordPromptAction,
    onDismiss: () -> Unit,
    onSubmit: (String) -> Unit
) {
    val isEncrypting = action is PasswordPromptAction.SaveDocument || action is PasswordPromptAction.EncryptImage
    val title = when (action) {
        is PasswordPromptAction.OpenDocument -> "Unlock ${action.displayName}"
        is PasswordPromptAction.SaveDocument -> if (action.isSaveAs) "Save As Encrypted" else "Save Encrypted"
        is PasswordPromptAction.EncryptImage -> "Encrypt Image (.eimg)"
        is PasswordPromptAction.DecryptImage -> "Decrypt Image (.eimg)"
    }

    var password by remember { mutableStateOf("") }
    var confirmPassword by remember { mutableStateOf("") }
    var showPassword by remember { mutableStateOf(false) }

    val strength = remember(password) {
        if (isEncrypting && password.isNotEmpty()) {
            runCatching { EricaCrypto.passwordStrength(password) }.getOrDefault(0)
        } else {
            0
        }
    }

    val passwordsMatch = !isEncrypting || password == confirmPassword
    val canSubmit = password.isNotEmpty() && passwordsMatch

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                OutlinedTextField(
                    value = password,
                    onValueChange = { password = it },
                    label = { Text("Password") },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                    visualTransformation = if (showPassword) VisualTransformation.None else PasswordVisualTransformation(),
                    modifier = Modifier.fillMaxWidth()
                )

                if (isEncrypting) {
                    val (label, color) = when (strength) {
                        0, 1 -> "Weak" to MaterialTheme.colorScheme.error
                        2, 3 -> "Moderate" to Color(0xFFFFA726)
                        else -> "Strong" to Color(0xFF66BB6A)
                    }
                    LinearProgressIndicator(
                        progress = { (strength / 5f).coerceIn(0f, 1f) },
                        color = color,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Text(
                        text = "Strength: $label ($strength/5)",
                        style = MaterialTheme.typography.labelSmall,
                        color = color
                    )

                    OutlinedTextField(
                        value = confirmPassword,
                        onValueChange = { confirmPassword = it },
                        label = { Text("Confirm Password") },
                        singleLine = true,
                        isError = confirmPassword.isNotEmpty() && !passwordsMatch,
                        supportingText = if (confirmPassword.isNotEmpty() && !passwordsMatch) {
                            { Text("Passwords do not match.") }
                        } else {
                            null
                        },
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                        visualTransformation = if (showPassword) VisualTransformation.None else PasswordVisualTransformation(),
                        modifier = Modifier.fillMaxWidth()
                    )
                }

                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(checked = showPassword, onCheckedChange = { showPassword = it })
                    Text("Show password", style = MaterialTheme.typography.bodySmall)
                }
            }
        },
        confirmButton = {
            TextButton(enabled = canSubmit, onClick = { onSubmit(password) }) {
                Text(if (isEncrypting) "Encrypt" else "Decrypt")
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
fun RecoveryRestoreDialog(
    tabCount: Int,
    onRestore: () -> Unit,
    onDiscard: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDiscard,
        title = { Text("Restore Unsaved Work?") },
        text = {
            Text(
                "Erica found an encrypted local recovery snapshot with $tabCount unsaved tab(s). Would you like to restore them?"
            )
        },
        confirmButton = {
            TextButton(onClick = onRestore) {
                Text("Restore")
            }
        },
        dismissButton = {
            TextButton(onClick = onDiscard) {
                Text("Discard")
            }
        }
    )
}
