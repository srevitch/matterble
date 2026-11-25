package app.matterble.ui

import app.matterble.R
import app.matterble.scan.CodeAgreement
import app.matterble.wifi.isStartableCredential
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.QrCode
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType

/**
 * Step 2: pairing code entry — paste `MT:` QR text or type the manual code, or read it with the camera, whose control
 * sits inside the field's own trailing slot. An act that writes this field belongs in it rather than under it, the way
 * the kept network's draft carries its code scan and the password below it carries its reveal control — and a
 * full-width button under the box competes with the one control on the screen that actually starts anything.
 *
 * What the field says under itself is one of three answers and never two at once: a refusal of the text's shape, a
 * disagreement between the code and the beacon of the device it was asked for, or the moment this phone learned the
 * code that is already sitting in the field.
 */
@Composable
fun SetupCodeScreen(state: UiState, viewModel: MatterViewModel) {
    // Scrolls for the same reason as the Wi-Fi form: the keyboard would otherwise cover the continue button.
    ScreenColumn(scroll = true) {
        ScreenTitle(
            text = stringResource(R.string.title_setup_code),
            onBack = viewModel::backToScanFromCode,
        )
        BodyText(stringResource(R.string.body_setup_code))
        state.selected?.let { device ->
            Text(
                text = stringResource(R.string.label_selected_device, device.identityDescription),
                style = MaterialTheme.typography.labelLarge,
            )
        }
        OutlinedTextField(
            value = state.setupCodeRaw,
            onValueChange = viewModel::onSetupCodeChanged,
            // The box needs a name for the screen reader and for the floating label, and the screen's own title is
            // already printed two lines above it — repeating that word here is one more thing on the screen that
            // says *pairing code* without saying anything about the box.
            label = { Text(stringResource(R.string.label_setup_code)) },
            placeholder = { Text(stringResource(R.string.hint_setup_code)) },
            isError = state.setupCodeError != null,
            supportingText = {
                state.setupCodeError?.let { ErrorText(it) }
                CodeAgainstDevice(state)
            },
            trailingIcon = {
                IconButton(onClick = { viewModel.openQrScanner(QrTarget.MATTER_CODE) }) {
                    Icon(
                        imageVector = Icons.Filled.QrCode,
                        contentDescription = stringResource(R.string.action_scan_qr),
                    )
                }
            },
            singleLine = true,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Ascii, imeAction = ImeAction.Done),
            keyboardActions = KeyboardActions(onDone = { viewModel.submitSetupCode() }),
            modifier = Modifier.fillMaxWidth(),
        )
        // Whether the next press walks to the network form or to a run over this phone's kept settings — asked between
        // the code and the control that spends it, because it is an answer about what that control does next. It is
        // only the person's to give while there is a kept network to spend: with none, every press goes to the form
        // whichever way the box stands, so the line shows that answer as already given — greyed, unpressable, and
        // saying under itself what would hand the choice back. Hiding the row instead would leave the screen silent
        // about a decision it has just made for the reader.
        val offered = isStartableCredential(state.storedCredential)
        CheckboxRow(
            // An untick given before a network was forgotten has nothing left to spend, so the locked row shows the
            // answer *Continue* will act on rather than the one the box was left holding.
            checked = !offered || state.customizeCommissioning,
            enabled = offered,
            onCheckedChange = viewModel::onCustomizeCommissioningToggled,
            label = stringResource(R.string.checkbox_customize_commissioning),
            supporting = when {
                !offered -> stringResource(R.string.note_commissioning_settings_forced)
                state.commissioningSettingsMissing -> stringResource(R.string.note_commissioning_settings_missing)
                else -> null
            },
        )
        Button(
            onClick = viewModel::submitSetupCode,
            modifier = Modifier
                .fillMaxWidth()
                .touchTarget(),
        ) {
            Text(stringResource(R.string.action_continue))
        }
    }
}

/**
 * What the last *Continue* heard about this code and the device it was asked for, or — where there was nothing to
 * hear — where the text in the field came from. Neither is a refusal of the text, which parsed both times, so neither
 * wears a refusal's colour.
 *
 * The disagreement states the advertised number rather than the code's own, because the code's number is what is on
 * screen and the beacon's is what the person cannot see without going back a screen; the second press is the answer to
 * it, and the line says so because the control that answers looks exactly like the one that just asked.
 */
@Composable
private fun CodeAgainstDevice(state: UiState) {
    when (state.setupCodeDisagreement) {
        CodeAgreement.DISCRIMINATOR -> state.selected?.let { device ->
            AdvisoryText(stringResource(R.string.warn_setup_code_discriminator, device.longDiscriminator))
        }
        CodeAgreement.VENDOR_PRODUCT -> AdvisoryText(stringResource(R.string.warn_setup_code_vendor_product))
        else -> state.keptDeviceCode?.let { kept ->
            AdvisoryText(stringResource(R.string.note_setup_code_kept, kept.atText))
        }
    }
}

/** One advisory line: the colour a warning wears in this app, and the size every secondary line is set in. */
@Composable
private fun AdvisoryText(text: String) {
    Text(
        text = text,
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.tertiary,
    )
}
