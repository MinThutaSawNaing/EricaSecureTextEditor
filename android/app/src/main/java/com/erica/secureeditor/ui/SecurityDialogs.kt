package com.erica.secureeditor.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.LinearProgressIndicator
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
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import com.erica.secureeditor.R
import com.erica.secureeditor.crypto.EricaCrypto
import com.erica.secureeditor.ui.theme.LocalEricaColors

@Composable
fun PasswordPromptDialog(
    action: PasswordPromptAction,
    onDismiss: () -> Unit,
    onSubmit: (String) -> Unit
) {
    val colors = LocalEricaColors.current
    val requireConfirmation = when (action) {
        is PasswordPromptAction.SaveDocument -> action.requireConfirmation
        is PasswordPromptAction.EncryptImage -> true
        else -> false
    }
    val title = when (action) {
        is PasswordPromptAction.OpenDocument -> "Decrypt File — ${action.displayName}"
        is PasswordPromptAction.SaveDocument -> if (action.isSaveAs) "Encrypt File" else "Enter Password"
        is PasswordPromptAction.EncryptImage -> "Encrypt Image"
        is PasswordPromptAction.DecryptImage -> "Decrypt Image — ${action.sourceDisplayName}"
    }

    var password by remember { mutableStateOf("") }
    var confirmPassword by remember { mutableStateOf("") }
    var showPassword by remember { mutableStateOf(false) }

    // Rust erica_password_strength_utf8 returns 0..100 in steps of 20 (matching desktop!)
    val strengthPercent = remember(password) {
        if (requireConfirmation && password.isNotEmpty()) {
            runCatching { EricaCrypto.passwordStrength(password).coerceIn(0, 100) }.getOrDefault(0)
        } else {
            0
        }
    }

    val passwordsMatch = !requireConfirmation || password == confirmPassword
    val canSubmit = password.isNotEmpty() && passwordsMatch

    EricaDialogContainer(
        title = title,
        onDismissRequest = onDismiss,
        maxWidth = 420.dp,
        actions = {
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
                enabled = canSubmit,
                onClick = { onSubmit(password) },
                colors = ButtonDefaults.buttonColors(
                    containerColor = colors.accent,
                    contentColor = colors.onAccent
                ),
                shape = RoundedCornerShape(4.dp)
            ) {
                Text("OK")
            }
        }
    ) {
        OutlinedTextField(
            value = password,
            onValueChange = { password = it },
            label = { Text("Password") },
            placeholder = { Text("Enter your password...", color = colors.mutedText) },
            singleLine = true,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
            visualTransformation = if (showPassword) VisualTransformation.None else PasswordVisualTransformation(),
            colors = OutlinedTextFieldDefaults.colors(
                focusedContainerColor = colors.dialogSurface,
                unfocusedContainerColor = colors.dialogSurface,
                focusedTextColor = colors.dialogText,
                unfocusedTextColor = colors.dialogText,
                focusedBorderColor = colors.accent,
                unfocusedBorderColor = colors.inputBorder,
                focusedLabelColor = colors.accent,
                unfocusedLabelColor = colors.mutedText
            ),
            modifier = Modifier.fillMaxWidth()
        )

        if (requireConfirmation) {
            OutlinedTextField(
                value = confirmPassword,
                onValueChange = { confirmPassword = it },
                label = { Text("Confirm Password") },
                placeholder = { Text("Confirm your password...", color = colors.mutedText) },
                singleLine = true,
                isError = confirmPassword.isNotEmpty() && !passwordsMatch,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                visualTransformation = if (showPassword) VisualTransformation.None else PasswordVisualTransformation(),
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

            // Exact desktop #007acc 0-100% strength meter
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                LinearProgressIndicator(
                    progress = { (strengthPercent / 100f).coerceIn(0f, 1f) },
                    color = if (!passwordsMatch && confirmPassword.isNotEmpty()) colors.error else colors.progressAccent,
                    trackColor = colors.border,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(8.dp)
                        .clip(RoundedCornerShape(4.dp))
                )
                Text(
                    text = if (!passwordsMatch && confirmPassword.isNotEmpty()) {
                        "Passwords do not match"
                    } else {
                        "$strengthPercent% Strength"
                    },
                    style = MaterialTheme.typography.labelSmall,
                    color = if (!passwordsMatch && confirmPassword.isNotEmpty()) colors.error else colors.mutedText
                )
            }
        }

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(4.dp))
                .clickable { showPassword = !showPassword }
                .padding(vertical = 2.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Checkbox(
                checked = showPassword,
                onCheckedChange = { showPassword = it },
                colors = CheckboxDefaults.colors(
                    checkedColor = colors.accent,
                    checkmarkColor = colors.onAccent,
                    uncheckedColor = colors.inputBorder
                )
            )
            Spacer(Modifier.width(4.dp))
            Text(
                text = "Show password",
                style = MaterialTheme.typography.bodySmall,
                color = colors.dialogText
            )
        }
    }
}

@Composable
fun RecoveryRestoreDialog(
    tabCount: Int,
    onRestore: () -> Unit,
    onDiscard: () -> Unit
) {
    val colors = LocalEricaColors.current
    EricaDialogContainer(
        title = "Recovery Available",
        onDismissRequest = onDiscard,
        maxWidth = 440.dp,
        actions = {
            OutlinedButton(
                onClick = onDiscard,
                border = BorderStroke(1.dp, colors.inputBorder),
                colors = ButtonDefaults.outlinedButtonColors(
                    containerColor = colors.dialogSurface,
                    contentColor = colors.dialogText
                ),
                shape = RoundedCornerShape(4.dp)
            ) {
                Text("No")
            }
            Button(
                onClick = onRestore,
                colors = ButtonDefaults.buttonColors(
                    containerColor = colors.accent,
                    contentColor = colors.onAccent
                ),
                shape = RoundedCornerShape(4.dp)
            ) {
                Text("Yes, Restore")
            }
        }
    ) {
        Text(
            text = "An encrypted recovery snapshot with $tabCount unsaved tab(s) was found. Restore your unsaved work?",
            style = MaterialTheme.typography.bodyMedium,
            color = colors.dialogText
        )
    }
}

@Composable
fun UnsavedChangesDialog(
    tabTitle: String,
    onSave: () -> Unit,
    onDiscard: () -> Unit,
    onCancel: () -> Unit
) {
    val colors = LocalEricaColors.current
    EricaDialogContainer(
        title = "Save Changes?",
        onDismissRequest = onCancel,
        maxWidth = 440.dp,
        actions = {
            TextButton(onClick = onCancel) {
                Text("Cancel", color = colors.mutedText)
            }
            OutlinedButton(
                onClick = onDiscard,
                border = BorderStroke(1.dp, colors.error),
                colors = ButtonDefaults.outlinedButtonColors(
                    containerColor = colors.dialogSurface,
                    contentColor = colors.error
                ),
                shape = RoundedCornerShape(4.dp)
            ) {
                Text("Discard")
            }
            Button(
                onClick = onSave,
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
            text = "Save changes to $tabTitle?",
            style = MaterialTheme.typography.bodyMedium,
            color = colors.dialogText
        )
    }
}

@Composable
fun ConfirmAlertDialog(
    state: ConfirmDialogState,
    onDismiss: () -> Unit
) {
    val colors = LocalEricaColors.current
    EricaDialogContainer(
        title = state.title,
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
            ) {
                Text(state.dismissLabel)
            }
            Button(
                onClick = {
                    val action = state.onConfirm
                    onDismiss()
                    action()
                },
                colors = ButtonDefaults.buttonColors(
                    containerColor = if (state.isDestructive) colors.error else colors.accent,
                    contentColor = if (state.isDestructive) colors.dialogBg else colors.onAccent
                ),
                shape = RoundedCornerShape(4.dp)
            ) {
                Text(state.confirmLabel)
            }
        }
    ) {
        Text(
            text = state.message,
            style = MaterialTheme.typography.bodyMedium,
            color = colors.dialogText
        )
    }
}

@Composable
fun InfoAlertDialog(
    state: InfoDialogState,
    onDismiss: () -> Unit
) {
    val colors = LocalEricaColors.current
    EricaDialogContainer(
        title = state.title,
        onDismissRequest = onDismiss,
        maxWidth = 440.dp,
        actions = {
            Button(
                onClick = onDismiss,
                colors = ButtonDefaults.buttonColors(
                    containerColor = colors.accent,
                    contentColor = colors.onAccent
                ),
                shape = RoundedCornerShape(4.dp)
            ) {
                Text("OK")
            }
        }
    ) {
        Text(
            text = state.message,
            style = MaterialTheme.typography.bodyMedium,
            color = colors.dialogText
        )
    }
}

@Composable
fun AboutEricaDialog(
    onDismiss: () -> Unit
) {
    val colors = LocalEricaColors.current
    EricaDialogContainer(
        title = "About Erica",
        onDismissRequest = onDismiss,
        maxWidth = 520.dp,
        headerExtra = {
            Image(
                painter = painterResource(R.drawable.erica_logo),
                contentDescription = "Erica Logo",
                modifier = Modifier
                    .size(34.dp)
                    .clip(RoundedCornerShape(8.dp))
            )
        },
        actions = {
            Button(
                onClick = onDismiss,
                colors = ButtonDefaults.buttonColors(
                    containerColor = colors.accent,
                    contentColor = colors.onAccent
                ),
                shape = RoundedCornerShape(4.dp)
            ) {
                Text("Close")
            }
        }
    ) {
        Text(
            text = "Erica Secure Text Editor v3.6",
            style = MaterialTheme.typography.titleSmall,
            fontWeight = FontWeight.Bold,
            color = colors.dialogText
        )
        Text(
            text = "This application was proudly developed by Min Thuta Saw Naing (Eric), " +
                "a Network Security Engineer from Myanmar.\n\n" +
                "Erica empowers users with local-only, secure text encryption — designed " +
                "to be simple, elegant, and professionally hardened.",
            style = MaterialTheme.typography.bodySmall,
            color = colors.dialogText
        )
        Text(
            text = "Key Features in v3.6:",
            style = MaterialTheme.typography.labelLarge,
            fontWeight = FontWeight.SemiBold,
            color = colors.accent
        )
        Text(
            text = "• Password Mode: AES-256 encryption with HMAC-SHA256 integrity\n" +
                "• Organization Token Mode with authenticated AES-GCM encryption\n" +
                "• Idle auto-lock timer with encrypted recovery snapshots\n" +
                "• Clipboard auto-clear after 5 minutes\n" +
                "• Full rich-text formatting and table editing compatible with Windows .erica files\n" +
                "• Password strength meter during encryption setup\n" +
                "• Editor content clearing after saving\n" +
                "• Multi-tab support for concurrent editing\n" +
                "• Encrypted image vault (.eimg) support",
            style = MaterialTheme.typography.bodySmall,
            color = colors.dialogText
        )
        Text(
            text = "Special Thanks:\n" +
                "• Sai Nay Zin Tun – Penetration Tester, for security audit and reporting\n" +
                "  sainayzintun@skillforgemm.com\n" +
                "• Bhone Pyae Thway – Software Tester, for QA and functional testing\n" +
                "  bhonepyae359@gmail.com\n\n" +
                "Website developed by Wai Yan Htun\n" +
                "Contact: waiyantun2919@gmail.com\n\n" +
                "For more apps or inquiries: minthuta2612@gmail.com",
            style = MaterialTheme.typography.bodySmall,
            color = colors.mutedText
        )
    }
}
