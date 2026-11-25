package app.matterble.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.QrCode
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusDirection
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import app.matterble.R
import app.matterble.wifi.WifiSecurityType
import app.matterble.wifi.WifiPrefill
import app.matterble.wifi.isRawHexKey

/**
 * Which of the two surfaces a network editor is filling. The fields, the helpers and the file's three answers are
 * the same on both, and the two slots they read and write are deliberately separate — looking at what is stored must
 * not rewrite a form somebody is typing into — so the surfaces differ by binding and by nothing a reader can see.
 */
enum class NetworkSurface { RUN_FORM, KEPT_DRAFT }

/**
 * The network: helpers that fill the name, the name itself, whether it broadcasts, the cipher it is read with, and
 * the kept file's answers. One editor for both surfaces because a person arriving at either has the same thing in
 * front of them, and a control that exists inside only one of them gets retyped into the other with a different hit
 * target — which is how the run's form came to hold a *needs a password* checkbox while the settings tab held a
 * choice of two, for the same value.
 *
 * The draft opens filled with what the file holds, so the fields are the statement of what is kept and nothing above
 * them repeats it; the one answer they cannot give is *this draft is not what the file holds*, and that is what
 * *Revert* and the save's own answer are for. The reveal is a property of whichever screen is holding the field and
 * of that visit to it, which is why it is remembered here rather than in the state the log mirrors.
 */
@Composable
fun NetworkFieldsSection(
    state: UiState,
    viewModel: MatterViewModel,
    surface: NetworkSurface,
    onImeAction: () -> Unit,
) {
    // Moves focus where a field's action key says *next*, rather than leaving the key to do nothing.
    val focusManager = LocalFocusManager.current
    var passphraseVisible by rememberSaveable { mutableStateOf(false) }
    val ops = networkSurfaceOps(state, viewModel, surface)

    Text(
        text = stringResource(R.string.header_stored_network),
        style = MaterialTheme.typography.labelLarge,
        modifier = Modifier.semantics { heading() },
    )
    // Three ways of filling the name that cost no typing: this phone's own connection, the radio's scan, a router's
    // code (the icon in the field below). Both helpers ask the radio and so share one busy state and one refusal.
    Row(horizontalArrangement = SpacedBy8) {
        TextButton(onClick = ops.useCurrent, modifier = Modifier.touchTarget()) {
            Text(stringResource(R.string.action_use_current))
        }
        // The same control and the same two labels on either surface: this press asks the radio, spins while the
        // radio is busy, and cannot be pressed twice into Android's scan rate limit.
        TextButton(
            onClick = ops.loadNearby,
            enabled = !state.nearbyScanning,
            modifier = Modifier.touchTarget(),
        ) {
            if (state.nearbyScanning) {
                CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp)
                Spacer(modifier = Modifier.width(8.dp))
            }
            Text(stringResource(if (state.nearbyScanning) R.string.label_nearby_scanning else R.string.action_load_nearby))
        }
    }
    UseCurrentPrompt(
        pending = ops.pendingUseCurrent,
        onConfirm = viewModel::confirmUseCurrentNetwork,
        onDismiss = viewModel::dismissUseCurrentNetwork,
    )
    // Whose radio the permission behind this control belongs to, said before the dialog rather than after: the device
    // beside the person can also list what it hears, and that answer costs no permission at all.
    if (state.nearbyNetworks.isEmpty()) SupportText(stringResource(R.string.note_nearby_ask))
    // A helper's empty answer reads under the helper that got it, on the slot this surface owns.
    NearbyScanOutcome(ops.notice)
    NearbyNetworkChips(ops.ssid, state.nearbyNetworks) { ops.choose(it) }
    // Everything above this line is a way of filling the name — this phone's own connection, the radio's scan, a
    // router's code — so the field is the last thing in the group and the first thing the choice below it is about.
    // The camera is one more way of writing that name, so it sits in the field's own trailing slot, where the reveal
    // control sits on the password below: an act that changes the field belongs inside it, not beside it.
    OutlinedTextField(
        value = ops.ssid,
        onValueChange = ops.onSsid,
        label = { Text(stringResource(R.string.label_ssid)) },
        singleLine = true,
        keyboardOptions = KeyboardOptions(imeAction = ImeAction.Next),
        keyboardActions = KeyboardActions(onNext = { focusManager.moveFocus(FocusDirection.Next) }),
        // The undisclosed-name refusal is about this field's content, and an address refusal belongs under the
        // address box rather than at the foot of a scrolling section. The advisory is a fact about the name, so the
        // field carries the warning wherever the name is edited.
        isError = ops.notice == "SSID_MISSING" || ops.notice == "SSID_UNDISCLOSED",
        supportingText = {
            when {
                ops.notice == "SSID_MISSING" -> ErrorText(stringResource(R.string.error_ssid_missing))
                ops.notice == "SSID_UNDISCLOSED" -> ErrorText(stringResource(R.string.error_ssid_undisclosed))
                ops.needsEnterpriseWarning ->
                    Text(
                        text = stringResource(R.string.warn_enterprise_ssid),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.tertiary,
                    )
            }
        },
        trailingIcon = {
            IconButton(onClick = { ops.openQr() }) {
                Icon(
                    imageVector = Icons.Filled.QrCode,
                    contentDescription = stringResource(R.string.action_scan_wifi_qr),
                )
            }
        },
        modifier = Modifier.fillMaxWidth(),
    )
    // What a scan wrote, or refused, reads under the field it was read into.
    WifiQrOutcome(state.qrNotice)
    // Whether the network broadcasts is a claim about the name, so it is asked before the cipher that name is read
    // with. Its label is part of its target, as it is everywhere else: a box beside an inert word has no announced
    // name, and a finger can miss the box.
    CheckboxRow(
        checked = ops.hidden,
        onCheckedChange = ops.onHidden,
        label = stringResource(R.string.label_hidden_network),
    )
    // The cipher choice carries no heading, but it is still one choice and not two checkboxes: the group is what makes
    // a screen reader say which of the two this surface holds, so it keeps the group and takes its name as a spoken
    // label rather than as a word on the screen.
    val securityGroupLabel = stringResource(R.string.label_security)
    Row(
        horizontalArrangement = SpacedBy8,
        modifier = Modifier
            .selectableGroup()
            .semantics { contentDescription = securityGroupLabel },
    ) {
        FilterChip(
            selected = ops.security == WifiSecurityType.WPA,
            onClick = { ops.onSecurity(WifiSecurityType.WPA) },
            label = { Text(stringResource(R.string.option_security_wpa)) },
            modifier = Modifier.touchTarget(),
        )
        FilterChip(
            selected = ops.security == WifiSecurityType.OPEN,
            onClick = { ops.onSecurity(WifiSecurityType.OPEN) },
            label = { Text(stringResource(R.string.option_security_open)) },
            modifier = Modifier.touchTarget(),
        )
    }
    if (ops.security != WifiSecurityType.OPEN) {
        // The reveal is a display choice alone: the same characters go into the command either way, and the refusals
        // submit answers with read on the field they refuse. A raw key is not a refusal but is worth saying, so it
        // reads here too.
        SecretField(
            value = ops.passphrase,
            onValueChange = ops.onPassphrase,
            label = stringResource(R.string.label_passphrase),
            revealed = passphraseVisible,
            onRevealChanged = { passphraseVisible = it },
            imeAction = ImeAction.Done,
            onImeAction = onImeAction,
            supportingText = {
                when (ops.notice) {
                    "PASSPHRASE_MISSING" -> ErrorText(stringResource(R.string.error_passphrase_missing))
                    "PASSPHRASE_LENGTH" -> ErrorText(stringResource(R.string.error_passphrase_length))
                    else -> if (isRawHexKey(ops.passphrase)) {
                        SupportText(stringResource(R.string.note_raw_hex_key))
                    }
                }
            },
        )
    }
    // The file's three answers, on one line: what it holds now, what it held before the last press, and its absence.
    // *Forget* can only delete a file that exists, so it is dim rather than absent while the store is empty.
    Row(horizontalArrangement = SpacedBy8) {
        Button(onClick = ops.save, modifier = Modifier.touchTarget()) {
            Text(stringResource(R.string.action_save_settings_network))
        }
        OutlinedButton(onClick = ops.revert, modifier = Modifier.touchTarget()) {
            Text(stringResource(R.string.action_reload_settings_network))
        }
        OutlinedButton(
            onClick = ops.forget,
            enabled = state.storedCredential != null,
            modifier = Modifier.touchTarget(),
        ) {
            Text(stringResource(R.string.action_forget_stored_network))
        }
    }
    CredentialStoreOutcome(ops.outcome)
    SupportText(stringResource(R.string.note_settings_network))
}

/**
 * One surface's values and acts, gathered once so the editor above is written against a single shape. The two slots
 * and the two sets of acts already exist — the run's worksheet and the kept draft are separate on purpose — and this
 * is the only place that knows which pair belongs to which surface.
 */
private class NetworkSurfaceOps(
    val ssid: String,
    val hidden: Boolean,
    val security: WifiSecurityType,
    val passphrase: String,
    val needsEnterpriseWarning: Boolean,
    val notice: String?,
    val outcome: String?,
    val pendingUseCurrent: PendingUseCurrent?,
    val onSsid: (String) -> Unit,
    val onHidden: (Boolean) -> Unit,
    val onSecurity: (WifiSecurityType) -> Unit,
    val onPassphrase: (String) -> Unit,
    val useCurrent: () -> Unit,
    val loadNearby: () -> Unit,
    val choose: (WifiPrefill.NetworkEntry) -> Unit,
    val openQr: () -> Unit,
    val save: () -> Unit,
    val revert: () -> Unit,
    val forget: () -> Unit,
)

private fun networkSurfaceOps(
    state: UiState,
    viewModel: MatterViewModel,
    surface: NetworkSurface,
): NetworkSurfaceOps = when (surface) {
    NetworkSurface.RUN_FORM -> {
        // The run's worksheet refuses on the field it refused and answers about the file beside the control that
        // touched it, so it keeps two channels where the kept draft has one.
        NetworkSurfaceOps(
            ssid = state.ssid,
            hidden = state.hiddenNetwork,
            security = state.security,
            passphrase = state.passphrase,
            needsEnterpriseWarning = state.ssidNeedsEnterpriseWarning,
            notice = state.formError,
            outcome = state.storeNotice,
            pendingUseCurrent = state.pendingUseCurrent?.takeIf { it.target == UseCurrentTarget.RUN_FORM },
            onSsid = viewModel::onSsidChanged,
            onHidden = viewModel::onHiddenToggled,
            onSecurity = viewModel::onSecurityChanged,
            onPassphrase = viewModel::onPassphraseChanged,
            useCurrent = viewModel::useCurrentNetwork,
            loadNearby = { viewModel.loadNearbyNetworks() },
            choose = viewModel::chooseNetwork,
            openQr = { viewModel.openQrScanner(QrTarget.WIFI_FORM) },
            save = viewModel::saveFormCredentials,
            revert = viewModel::loadStoredCredentials,
            forget = viewModel::forgetStoredCredential,
        )
    }
    NetworkSurface.KEPT_DRAFT -> NetworkSurfaceOps(
        ssid = state.settingsSsid,
        hidden = state.settingsHiddenNetwork,
        security = state.settingsSecurity,
        passphrase = state.settingsPassphrase,
        needsEnterpriseWarning = state.settingsSsidNeedsEnterpriseWarning,
        notice = state.settingsNotice,
        outcome = state.settingsNotice,
        pendingUseCurrent = state.pendingUseCurrent?.takeIf { it.target == UseCurrentTarget.KEPT_SETTINGS },
        onSsid = viewModel::onSettingsSsidChanged,
        onHidden = viewModel::onSettingsHiddenToggled,
        onSecurity = viewModel::onSettingsSecurityChanged,
        onPassphrase = viewModel::onSettingsPassphraseChanged,
        useCurrent = viewModel::useCurrentNetworkInSettings,
        loadNearby = { viewModel.loadNearbyNetworksForSettings() },
        choose = viewModel::chooseNetworkForSettings,
        openQr = { viewModel.openQrScanner(QrTarget.WIFI_DRAFT) },
        save = viewModel::saveSettingsCredentials,
        revert = viewModel::loadSettingsCredentials,
        forget = viewModel::forgetStoredCredential,
    )
}

private val SpacedBy8 = Arrangement.spacedBy(8.dp)
