package app.matterble.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.focus.FocusDirection
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import app.matterble.R
import app.matterble.protocol.cluster.RegulatoryLocationType

/**
 * Step 3: network credentials.
 *
 * The order is the order of the task, not the order of the stores behind it: the network itself (its name, the
 * helpers that fill it, whether it broadcasts, the cipher it is read with), then the regulatory pair (country, device
 * location §11.10.7.4) that describes the device rather than the network and is prefilled sensibly, then what the run
 * does at its end, then the control that starts it. The regulatory pair sits behind a disclosure that states its
 * current values without opening, because changing them is an exception rather than the rule.
 *
 * The network block is [NetworkFieldsSection] — the same editor the Settings tab and the introduction draw — bound to
 * this run's worksheet rather than to the kept draft. It arrives filled: what this phone keeps, or, with nothing
 * kept, the network this phone is connected to, whose password still has to be typed. That is the fast path stated
 * as a default rather than offered as a button, and *Revert* and *Forget* stay on the section so the file's answer is
 * still editable from the form that opens with it.
 *
 * Automatic hand-off, when a server is configured, is offered as a checkbox beside the submit button because it
 * changes what the run does at its end; toggling it here writes the kept setting at once, as the Settings tab's own
 * switch only does on save.
 */
@Composable
fun WifiScreen(state: UiState, viewModel: MatterViewModel) {
    // Whether the regulatory group is open belongs to this visit and not to the run: what decides the run is the
    // country value, not whether the group was open when submit was pressed.
    var deviceOptionsOpen by rememberSaveable { mutableStateOf(false) }
    // Scrolls: the form is taller than the screen once the keyboard is up, and the submit button has to stay reachable.
    ScreenColumn(scroll = true) {
        ScreenTitle(
            text = stringResource(
                if (state.networkType == NetworkType.THREAD) R.string.title_thread else R.string.title_wifi,
            ),
            onBack = viewModel::backToCodeFromWifi,
        )
        BodyText(
            stringResource(
                if (state.networkType == NetworkType.THREAD) R.string.body_thread else R.string.body_wifi,
            ),
        )
        // Which network this run joins. The two answers are two forms over the same question - which network, and
        // with what credentials - and this chip row is the choice between them: Wi-Fi credentials, or a border
        // router's Thread operational dataset. Each form keeps its own answers, so switching back and forth loses
        // nothing, and the run branches on the choice to send one kind of credential or the other.
        Row(
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            modifier = Modifier.selectableGroup(),
        ) {
            FilterChip(
                selected = state.networkType == NetworkType.WIFI,
                onClick = { viewModel.onNetworkTypeChanged(NetworkType.WIFI) },
                label = { Text(stringResource(R.string.option_network_wifi)) },
                modifier = Modifier.touchTarget(),
            )
            FilterChip(
                selected = state.networkType == NetworkType.THREAD,
                onClick = { viewModel.onNetworkTypeChanged(NetworkType.THREAD) },
                label = { Text(stringResource(R.string.option_network_thread)) },
                modifier = Modifier.touchTarget(),
            )
        }
        when (state.networkType) {
            // The network, on the same editor the Settings tab uses — the same helpers, the same choice of cipher,
            // the same three answers about the kept file — because the two surfaces ask for the same four values and
            // a form that draws them differently is a form whose answers mean slightly different things. It arrives
            // filled with what this phone keeps, or with the network this phone is on, so the usual press is *Start*.
            NetworkType.WIFI -> NetworkFieldsSection(
                state = state,
                viewModel = viewModel,
                surface = NetworkSurface.RUN_FORM,
                onImeAction = viewModel::startProvisioning,
            )
            NetworkType.THREAD -> ThreadDatasetSection(state = state, viewModel = viewModel)
        }

        DeviceOptionsSection(
            state = state,
            viewModel = viewModel,
            // A refused country has to show the refusal where the value is edited, which means opening for it.
            open = deviceOptionsOpen || state.formError == "COUNTRY_INVALID",
            onOpenChange = { deviceOptionsOpen = it },
        )

        // Whether the run ends in a hand-off is this run's answer and nobody else's, so it is asked beside the
        // control that starts the run — and only when there is a server to hand to, since a checkbox that changes
        // nothing is a lie with a label. It opens ticked where this phone holds what a hand-off needs, because pairing
        // with a server was already the decision; unticking is the one press that leaves a bench run's device behind.
        if (state.handoffSettings.isConfigured) {
            CheckboxRow(
                checked = state.handsOffWhenFinished,
                onCheckedChange = viewModel::onRunHandoffToggled,
                label = stringResource(R.string.checkbox_auto_handoff),
            )
            // Where the record would actually go, spelled out from the credentials rather than from the address
            // box: an event carrier has no URL at all, and a person about to start a run is exactly the reader who
            // needs to be told which of the two this is.
            handoffTargetSentence(state.handoffSettings)?.let { SupportText(it) }
        }

        Button(
            onClick = viewModel::startProvisioning,
            modifier = Modifier
                .fillMaxWidth()
                .touchTarget(),
        ) {
            Text(stringResource(R.string.action_start_provisioning))
        }
    }
}

/**
 * The regulatory pair, behind a disclosure header that states their current values while closed: a control group
 * whose contents decide what goes on the wire has to show what it holds without being opened first. The country
 * field keeps its own refusal inline; the location choice needs none, being a pick one of three.
 */
@Composable
private fun DeviceOptionsSection(
    state: UiState,
    viewModel: MatterViewModel,
    open: Boolean,
    onOpenChange: (Boolean) -> Unit,
) {
    // The *next* action key on the country field has to land somewhere, and the chip row is the next control.
    val focusManager = LocalFocusManager.current
    val locationLabel = stringResource(
        when (state.location) {
            RegulatoryLocationType.INDOOR -> R.string.option_location_indoor
            RegulatoryLocationType.OUTDOOR -> R.string.option_location_outdoor
            else -> R.string.option_location_either
        },
    )
    val summary = listOfNotNull(state.country.takeIf { it.isNotBlank() }, locationLabel).joinToString(" · ")
    DisclosureHeader(
        label = stringResource(R.string.disclosure_more_options),
        summary = summary,
        open = open,
        onToggle = { onOpenChange(!open) },
    )
    if (open) {
        OutlinedTextField(
            value = state.country,
            onValueChange = viewModel::onCountryChanged,
            label = { Text(stringResource(R.string.label_country)) },
            placeholder = { Text(stringResource(R.string.hint_country)) },
            singleLine = true,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Ascii, imeAction = ImeAction.Next),
            keyboardActions = KeyboardActions(onNext = { focusManager.moveFocus(FocusDirection.Next) }),
            isError = state.formError == "COUNTRY_INVALID",
            supportingText = {
                if (state.formError == "COUNTRY_INVALID") ErrorText(stringResource(R.string.error_country_invalid))
            },
            modifier = Modifier.fillMaxWidth(),
        )
        // The regulatory location the run declares (§11.10.7.4). Offered as a choice rather than fixed to
        // "indoor or outdoor" because a device is allowed to refuse a declaration it thinks impossible for its
        // own hardware, and then the refusal is about a decision the user can still change.
        Text(
            stringResource(R.string.header_location),
            style = MaterialTheme.typography.labelLarge,
            modifier = Modifier.semantics { heading() },
        )
        // One single-choice set rather than three independent toggles: without the group, a screen reader reads
        // checked/unchecked per chip and never says that one of three was picked.
        Row(
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            modifier = Modifier.selectableGroup(),
        ) {
            FilterChip(
                selected = state.location == RegulatoryLocationType.INDOOR,
                onClick = { viewModel.onLocationChanged(RegulatoryLocationType.INDOOR) },
                label = { Text(stringResource(R.string.option_location_indoor)) },
                modifier = Modifier.touchTarget(),
            )
            FilterChip(
                selected = state.location == RegulatoryLocationType.OUTDOOR,
                onClick = { viewModel.onLocationChanged(RegulatoryLocationType.OUTDOOR) },
                label = { Text(stringResource(R.string.option_location_outdoor)) },
                modifier = Modifier.touchTarget(),
            )
            FilterChip(
                selected = state.location == RegulatoryLocationType.INDOOR_OR_OUTDOOR,
                onClick = { viewModel.onLocationChanged(RegulatoryLocationType.INDOOR_OR_OUTDOOR) },
                label = { Text(stringResource(R.string.option_location_either)) },
                modifier = Modifier.touchTarget(),
            )
        }
        SupportText(stringResource(R.string.note_location))
    }
}

/**
 * The Thread dataset field: what the person pastes from their border router, and the dataset the run would actually
 * send, read back off the parse. The field parses on every change, so a refusal shows here beside the text rather
 * than being held for the submit press, and the summary is the dataset's own fields - the network name, the channel
 * it names or the flag that it names none, and the identifiers - not a restatement of the paste. The network key is
 * quoted only as its first four bytes: enough to tell two datasets apart in a trail, not the key itself.
 */
@Composable
private fun ThreadDatasetSection(state: UiState, viewModel: MatterViewModel) {
    OutlinedTextField(
        value = state.threadDatasetInput,
        onValueChange = viewModel::onThreadDatasetChanged,
        label = { Text(stringResource(R.string.label_thread_dataset)) },
        placeholder = { Text(stringResource(R.string.hint_thread_dataset)) },
        minLines = 3,
        maxLines = 6,
        isError = state.threadDatasetError != null || state.formError == "THREAD_DATASET_MISSING",
        supportingText = {
            when {
                state.threadDatasetError != null -> ErrorText(state.threadDatasetError!!)
                state.formError == "THREAD_DATASET_MISSING" -> ErrorText(stringResource(R.string.error_thread_dataset_missing))
            }
        },
        modifier = Modifier.fillMaxWidth(),
    )
    SupportText(stringResource(R.string.note_thread_dataset_source))
    val dataset = state.threadDataset
    if (dataset != null) {
        SupportText(
            stringResource(
                R.string.thread_summary_network,
                dataset.networkName,
                dataset.channel?.toString() ?: "—",
            ),
        )
        SupportText(
            stringResource(
                R.string.thread_summary_ids,
                "0x" + dataset.panId.toString(16).padStart(4, '0'),
                dataset.extendedPanIdHex,
                dataset.networkKeyFingerprint,
            ),
        )
        if (dataset.channel == null) SupportText(stringResource(R.string.thread_note_no_channel))
        if (dataset.looksPending) SupportText(stringResource(R.string.thread_note_pending))
    }
}
