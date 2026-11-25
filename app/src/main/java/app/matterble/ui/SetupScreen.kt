package app.matterble.ui

import app.matterble.R
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import app.matterble.setup.BluetoothAction
import app.matterble.setup.SetupPage
import app.matterble.setup.SetupRow
import app.matterble.setup.SetupRowState
import app.matterble.setup.SetupRowView
import app.matterble.setup.bluetoothActionOf

/**
 * The introduction: the surface a phone this app has never been shown on opens onto, and the answer to the question
 * the scanner cannot ask for itself — *is this thing ready, and does the person know what it is about to do*.
 *
 * It is a checklist rather than a page-swipe tour for one reason: the rows already say what is left, so a pager would
 * add a page you cannot leave without pressing the right thing and take away the answer the screen exists to give.
 * Nothing here holds the person behind a requirement either. The primary control is on screen from the first frame,
 * and leaving with the Bluetooth row still unanswered is not a failure but the ordinary case the scan screen was
 * built for — the row's job is to say what will happen next, not to veto it.
 *
 * The bottom bar is deliberately absent while this is up: every tab behind it is a screen about runs, fabrics and
 * history, which is a vocabulary this surface exists not to require. It comes back when the gate opens and not before,
 * so the first thing a person sees is never a control whose contents they have no context for.
 */
@Composable
fun SetupScreen(state: UiState, viewModel: MatterViewModel) {
    when (state.setupPage) {
        SetupPage.CHECKLIST -> SetupChecklistScreen(state, viewModel)
        SetupPage.NETWORK -> SetupWifiEditor(state, viewModel)
        SetupPage.SERVER -> SetupServerEditor(state, viewModel)
    }
    // Back steps out of an editor and does not exit the app, because the draft in one of them is text somebody
    // typed and an app that swallows a system Back press at the top of a wizard is the trap this design avoids. At
    // the checklist itself Back exits the way it exits every home surface: the introduction is not a modal. An editor
    // holding text the file does not asks first — see [MatterViewModel.leaveSetupEditor].
    BackHandler(enabled = state.setupPage != SetupPage.CHECKLIST) { viewModel.leaveSetupEditor() }
    SetupLeaveDialog(state, viewModel)
}

/**
 * The prompt in front of a discard: leaving an editor puts back what the file holds the next time the form opens, so
 * the typed text has no future here. One dialog for both editors, because the two differ in what was typed and not in
 * what leaving costs; the sentence names the form being left so the answer is about the thing on screen.
 */
@Composable
private fun SetupLeaveDialog(state: UiState, viewModel: MatterViewModel) {
    if (!state.setupLeaveConfirmOwed) return
    AlertDialog(
        onDismissRequest = viewModel::dismissLeaveSetupEditor,
        title = { Text(stringResource(R.string.title_setup_leave)) },
        text = {
            Text(
                stringResource(
                    if (state.setupPage == SetupPage.SERVER) R.string.notice_setup_leave_server
                    else R.string.notice_setup_leave_network,
                ),
            )
        },
        confirmButton = {
            TextButton(onClick = viewModel::confirmLeaveSetupEditor) {
                Text(stringResource(R.string.action_leave_anyway))
            }
        },
        dismissButton = {
            TextButton(onClick = viewModel::dismissLeaveSetupEditor) {
                Text(stringResource(R.string.action_keep_typing))
            }
        },
    )
}

/** The checklist: what the app is for, what it will take, and the three things it asks for. */
@Composable
private fun SetupChecklistScreen(state: UiState, viewModel: MatterViewModel) {
    // Scrolls: at the largest text size this screen is prose plus three cards plus the one control that
    // leaves them. The caveats that used to sit under that control are gone, so what a run costs is read off
    // the rows in front of the person; the scroll stays because a checklist unreachable at the largest text
    // size is not a checklist.
    ScreenColumn(scroll = true) {
        ScreenTitle(stringResource(R.string.title_setup))
        BodyText(stringResource(R.string.body_setup))

        Column(verticalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
            state.setupRows.forEach { row -> SetupRowCard(row, state, viewModel) }
        }

        state.bluetoothAutoOffMinutes?.let { minutes ->
            Surface(color = MaterialTheme.colorScheme.surfaceVariant, shape = MaterialTheme.shapes.medium) {
                Column(
                    modifier = Modifier.fillMaxWidth().padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text(stringResource(R.string.advisory_bluetooth_auto_off, minutes), style = MaterialTheme.typography.bodyMedium)
                    OutlinedButton(onClick = viewModel::requestBluetoothSettings, modifier = Modifier.touchTarget()) {
                        Text(stringResource(R.string.action_open_bluetooth_settings))
                    }
                }
            }
        }

        Button(
            onClick = viewModel::finishIntroductionAndScan,
            modifier = Modifier
                .fillMaxWidth()
                .touchTarget(),
        ) {
            Text(stringResource(R.string.action_setup_done))
        }
    }
}

/**
 * One row: what it is about, its state in words, the sentence that state carries, and the one control that changes
 * it. The state is a word rather than a colour because a colour says *green* to a person using a screen reader and
 * nothing at all to a phone in inverted contrast; the colour beside it is decoration, and nothing reads it alone.
 */
@Composable
private fun SetupRowCard(row: SetupRowView, state: UiState, viewModel: MatterViewModel) {
    Surface(color = MaterialTheme.colorScheme.surfaceVariant, shape = MaterialTheme.shapes.medium) {
        Column(
            modifier = Modifier.fillMaxWidth().padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Text(
                text = stringResource(titleOf(row.row)),
                style = MaterialTheme.typography.titleMedium,
                modifier = Modifier.semantics { heading() },
            )
            Text(
                text = stringResource(stateWordOf(row.state)),
                style = MaterialTheme.typography.labelMedium,
                color = stateColorOf(row.state),
            )
            Text(text = stringResource(detailOf(row, state), argumentOf(row, state)), style = MaterialTheme.typography.bodyMedium)
            // The permission's own reason, reused from the scan screen's card rather than paraphrased here: two
            // copies of why location is not involved is two chances to disagree about it.
            if (row.row == SetupRow.BLUETOOTH && state.blePermissionsMissing) {
                Text(
                    text = stringResource(R.string.body_permission),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            rowActionOf(row, state, viewModel)?.let { action ->
                Row {
                    OutlinedButton(onClick = action.onAct, modifier = Modifier.touchTarget()) { Text(stringResource(action.labelRes)) }
                }
            }
        }
    }
}

/** One row's control: its label, and what pressing it asks the ViewModel for. */
private class RowAction(val labelRes: Int, val onAct: () -> Unit)

/** The words the phone holds, where a row's answer is a fact rather than a state. The server row names the *server*
 * rather than the URL a post would go to: every server, found or typed, has a name or a host, and it is the sentence
 * below this one that states which door the record goes through. */
private fun argumentOf(row: SetupRowView, state: UiState): String = when {
    row.row == SetupRow.NETWORK && state.storedCredential != null -> state.storedCredential.ssid
    row.row == SetupRow.SERVER -> state.handoffSettings.displayName
    else -> ""
}

private fun titleOf(row: SetupRow): Int = when (row) {
    SetupRow.BLUETOOTH -> R.string.row_bluetooth
    SetupRow.NETWORK -> R.string.row_network
    SetupRow.SERVER -> R.string.row_server
}

/**
 * The state word, coloured: green where this phone holds an answer, red where a run would still be asked something.
 * The word stays beside it, so colour never carries the meaning alone — and the two hues are this file's own rather
 * than scheme slots, because the app paints itself with the wallpaper's palette (`dynamicColorScheme`,
 * `ui/MainActivity.kt:234`) and neither a green nor a red is promised by it. The dark pair is the same hue at the
 * lighter step, for contrast against the card's `surfaceVariant`.
 */
@Composable
private fun stateColorOf(state: SetupRowState): Color = when (state) {
    SetupRowState.ANSWERED, SetupRowState.DECLINED -> if (isSystemInDarkTheme()) STATE_GREEN_ON_DARK else STATE_GREEN
    SetupRowState.NEEDED, SetupRowState.REFUSED -> if (isSystemInDarkTheme()) STATE_RED_ON_DARK else STATE_RED
}

private val STATE_GREEN = Color(0xFF2E7D32)
private val STATE_GREEN_ON_DARK = Color(0xFF81C784)
private val STATE_RED = Color(0xFFC62828)
private val STATE_RED_ON_DARK = Color(0xFFE57373)

private fun stateWordOf(state: SetupRowState): Int = when (state) {
    SetupRowState.NEEDED -> R.string.setup_state_needed
    SetupRowState.ANSWERED -> R.string.setup_state_answered
    SetupRowState.DECLINED -> R.string.setup_state_declined
    SetupRowState.REFUSED -> R.string.setup_state_refused
}

private fun detailOf(row: SetupRowView, state: UiState): Int = when (row.row) {
    SetupRow.BLUETOOTH -> when {
        row.state == SetupRowState.ANSWERED -> R.string.row_bluetooth_answered
        row.state == SetupRowState.REFUSED -> R.string.row_bluetooth_refused
        else -> R.string.row_bluetooth_todo
    }

    SetupRow.NETWORK -> when (row.state) {
        SetupRowState.ANSWERED -> R.string.row_network_answered
        SetupRowState.DECLINED -> R.string.row_network_declined
        else -> R.string.row_network_todo
    }

    // The state stays *answered*, because a server was named; what the row states is what that server can be asked
    // for and which half of a credential is missing. A named address with no token behind it cannot be handed a
    // device at all, because a hand-off is an event fired over the socket the token pays for.
    SetupRow.SERVER -> when (row.state) {
        SetupRowState.ANSWERED ->
            if (state.handoffSettings.isSignedIn) R.string.row_server_answered_event
            else R.string.row_server_answered_unsigned

        SetupRowState.REFUSED -> R.string.row_server_refused
        SetupRowState.DECLINED -> R.string.row_server_declined
        else -> R.string.row_server_todo
    }
}

/**
 * The kept network and the hand-off server as the introduction's two editors, each the same section the Settings tab
 * draws — one widget, one validation, one convention for what is typed and what is kept — plus the decline that only
 * this surface offers. The decline sits inside the editor rather than on the checklist because a person who has
 * opened the form has read the question and is exactly the person entitled to answer *not this*.
 */
@Composable
private fun SetupWifiEditor(state: UiState, viewModel: MatterViewModel) {
    ScreenColumn(scroll = true) {
        ScreenTitle(text = stringResource(R.string.title_setup_network), onBack = viewModel::leaveSetupEditor)
        BodyText(stringResource(R.string.body_setup_network))
        NetworkFieldsSection(
            state = state,
            viewModel = viewModel,
            surface = NetworkSurface.KEPT_DRAFT,
            onImeAction = viewModel::saveSettingsCredentials,
        )
        OutlinedButton(onClick = viewModel::declineSetupNetwork, modifier = Modifier.touchTarget()) {
            Text(stringResource(R.string.action_keep_none))
        }
    }
}

/** The hand-off server, and *No app to hand to*: the run's finish screen prints the record either way, so declining is
 * a choice about a convenience and not about whether the device is ever handed on. */
@Composable
private fun SetupServerEditor(state: UiState, viewModel: MatterViewModel) {
    ScreenColumn(scroll = true) {
        ScreenTitle(text = stringResource(R.string.title_setup_server), onBack = viewModel::leaveSetupEditor)
        BodyText(stringResource(R.string.body_setup_server))
        ServerDraftSection(state, viewModel)
        OutlinedButton(onClick = viewModel::declineSetupServer, modifier = Modifier.touchTarget()) {
            Text(stringResource(R.string.action_no_server))
        }
    }
}

/**
 * The same three rows as sentences, for the Settings tab — and the caller draws them only while one of them is still
 * a gap, because a line whose whole content is *allowed* is not worth this tab's header. Read-only and derived from the
 * very same function the checklist renders, which is the point of leaving them here: a person who finished the
 * introduction keeps the state of it where the settings that answer it are edited, and the two screens cannot be caught
 * disagreeing.
 */
@Composable
fun SetupChecklistSummary(state: UiState) {
    state.setupRows.forEach { row ->
        Text(
            text = stringResource(titleOf(row.row)) + ": " + stringResource(detailOf(row, state), argumentOf(row, state)),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.fillMaxWidth(),
        )
    }
}

/** The Bluetooth row's control, decided by [app.matterble.setup.bluetoothActionOf] and labelled by this screen. */
private fun bluetoothRowAction(state: UiState): BluetoothAction? = bluetoothActionOf(state.setupFacts())

/**
 * The one control a row offers, or null when its state needs none. A refused grant still offers the grant until
 * Android stops asking, and then it offers the settings page instead — see
 * [app.matterble.setup.PermissionRefusal] for why only the app can know that moment has arrived.
 */
private fun rowActionOf(row: SetupRowView, state: UiState, viewModel: MatterViewModel): RowAction? = when (row.row) {
    SetupRow.BLUETOOTH -> when (bluetoothRowAction(state)) {
        BluetoothAction.GRANT -> RowAction(R.string.action_grant_bluetooth, viewModel::requestBlePermissions)
        BluetoothAction.ENABLE -> RowAction(R.string.action_enable_bluetooth, viewModel::requestBluetoothEnable)
        BluetoothAction.OPEN_SETTINGS -> RowAction(R.string.action_open_app_settings, viewModel::requestAppPermissionSettings)
        null -> null
    }

    SetupRow.NETWORK -> RowAction(
        labelRes = if (row.state == SetupRowState.ANSWERED) R.string.action_setup_network_change else R.string.action_setup_network,
        onAct = { viewModel.openSetupPage(SetupPage.NETWORK) },
    )

    SetupRow.SERVER -> RowAction(
        labelRes = if (row.state == SetupRowState.ANSWERED) R.string.action_setup_server_change else R.string.action_setup_server,
        onAct = { viewModel.openSetupPage(SetupPage.SERVER) },
    )
}
