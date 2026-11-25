package app.matterble.ui

import app.matterble.R
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import app.matterble.history.CommissioningHistoryEntry
import app.matterble.history.CommissioningHistoryStore
import app.matterble.history.OUTCOME_CODE_STOPPED

/**
 * The History tab: every run this phone finished, newest first, with what each one left behind.
 *
 * A row is written when a run *ends*, not when it starts, so nothing here is a promise about a device that is still
 * being talked to. What a row can say depends on how far that run got — which is the same reason the finish screen has
 * nine titles: a run that stopped before the commit knows the device's Bluetooth address and nothing else, and a row
 * that filled the gaps with zeros would be a row of invented facts.
 *
 * The list keeps a row to the three facts that decide whether a record is the one somebody is after, and the rest of
 * the record opens on press: a run that learned thirteen things used to push the two above it off the screen, and the
 * screen is read by scanning down a list, not by reading one run at a time.
 */
@Composable
fun HistoryScreen(state: UiState, viewModel: MatterViewModel) {
    // Which record is open, by id: the row that is gone has to take its dialog with it, and that follows by reading
    // the open id back out of the list rather than from a second copy of the entry nothing keeps in step.
    var openedId by rememberSaveable { mutableStateOf<String?>(null) }
    state.history.firstOrNull { it.id == openedId }?.let { entry ->
        HistoryEntryDialog(
            entry = entry,
            busy = state.handoffBusy,
            forgetConfirmOwed = state.historyForgetConfirmOwed == entry.id,
            onDismiss = { openedId = null },
            onCopy = { viewModel.historyCopied() },
            // The dialog stays open across the first press: the row is still there, and the sentence asking to be
            // pressed again has to be on the screen the reader is looking at.
            onForget = { viewModel.forgetHistoryEntry(entry.id, state.historyForgetConfirmOwed == entry.id) },
            onForgetDone = { openedId = null },
            onSend = { viewModel.resendHistoryHandoff(entry) },
        )
    }
    ScreenColumn {
        // The whole screen is one list, count and controls included: with those fixed above it, a large font scale
        // would leave the run rows no height at all and nothing to scroll to reach them.
        LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
            item { ScreenTitle(stringResource(R.string.title_history)) }
            item { BodyText(stringResource(R.string.body_history)) }

            if (state.history.isEmpty()) {
                item { BodyText(stringResource(R.string.empty_history)) }
                // The count goes under the empty line rather than beside a button with nothing left to clear: the
                // press has to be answered where it was made, and *two rows went* is a different answer than this
                // line gives.
                item { HistoryClearedCount(state.historyCleared) }
            } else {
                item {
                    Text(
                        // The bound is the phone's rule rather than this list's length: five rows kept under a cap of
                        // sixty is not a list about to fall off its own end, and a sentence naming only the first number
                        // reads like one.
                        text = stringResource(R.string.label_history_count, state.history.size, CommissioningHistoryStore.MAX_ENTRIES),
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.announcedChange(),
                    )
                }
                item {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        OutlinedButton(onClick = viewModel::clearHistory, modifier = Modifier.touchTarget()) {
                            Text(stringResource(R.string.action_clear_history))
                        }
                        HistoryClearedCount(state.historyCleared)
                    }
                }
                // *Clear the list* costs the only record these runs left on the phone — the devices themselves keep their
                // own state, and the fabrics keep theirs — so the first press asks and the second one does it. The prompt
                // is a question rather than a refusal, so it is not dressed as one.
                if (state.historyClearConfirmOwed) {
                    item { SupportText(stringResource(R.string.confirm_clear_history)) }
                }
                state.historyNotice?.let { code ->
                    item {
                        Text(
                            text = when (code) {
                                "HISTORY_FORGOT" -> stringResource(R.string.notice_history_forgotten)
                                "HISTORY_ABSENT" -> stringResource(R.string.notice_history_absent)
                                "HISTORY_COPIED" -> stringResource(R.string.notice_history_copied)
                                else -> stringResource(R.string.notice_unplanned)
                            },
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.announcedChange(),
                        )
                    }
                }

                items(state.history, key = { it.id }) { entry ->
                    HistoryEntryRow(entry) { openedId = entry.id }
                }
            }
        }
    }
}

/** How many rows the last *Clear the list* took, or nothing when no clear has been answered on this screen yet. */
@Composable
private fun HistoryClearedCount(cleared: Int?) {
    if (cleared == null) return
    Text(
        text = pluralStringResource(R.plurals.notice_history_cleared, cleared, cleared),
        style = MaterialTheme.typography.bodySmall,
        modifier = Modifier.announcedChange(),
    )
}

/**
 * One finished run, as far as the list will carry it: the device's identity and the moment, then the ending, then one
 * line of the run's own words beside the identity it advertised. The question this screen is asked standing up is
 * "when did I do this, and did it work", and a row that answered anything else cost a list a tenth its length to read.
 * The record behind the press carries what is left out here.
 */
@Composable
private fun HistoryEntryRow(entry: CommissioningHistoryEntry, onOpen: () -> Unit) {
    // The run's own words and the identity its advertisement carried, either of which may be all there is; the line
    // breaks rather than wraps, because a row of three lines is still a row and one of six is a card again.
    val contextLine = listOfNotNull(entry.detail, entry.vendorProductHex).joinToString(" · ")
    Card(modifier = Modifier.fillMaxWidth().clickable(role = Role.Button, onClick = onOpen)) {
        Column(
            modifier = Modifier.fillMaxWidth().padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(2.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Text(
                    text = entry.deviceLabel,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                Text(
                    text = entry.atText,
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Text(text = outcomeTitle(entry.outcomeCode), style = MaterialTheme.typography.bodyMedium)
            if (contextLine.isNotEmpty()) {
                SupportText(contextLine, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
        }
    }
}

/**
 * The whole record of one run: every field it learned, everything it did not learn left out rather than written as
 * empty, and the two things a reader does with a record — take it somewhere, or forget it. It opens on the row's own
 * outcome and identity so the record read here is the row that was pressed.
 *
 * *Copy* leaves the dialog open, because the record is the thing being read and the answer to the copy is the notice
 * the list behind already carries. *Forget* closes it: the record is gone, and a dialog about a row that is no longer
 * in the list is a dialog about nothing.
 */
@Composable
private fun HistoryEntryDialog(
    entry: CommissioningHistoryEntry,
    busy: Boolean,
    forgetConfirmOwed: Boolean,
    onDismiss: () -> Unit,
    onCopy: () -> Unit,
    onForget: () -> Unit,
    onForgetDone: () -> Unit,
    onSend: () -> Unit,
) {
    val clipboard = LocalClipboardManager.current
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(outcomeTitle(entry.outcomeCode)) },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                Text(
                    text = entry.deviceLabel,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                )
                SupportText(entry.atText)
                entry.detail?.let { SupportText(it) }
                entry.vendorProductHex?.let { SupportText(it) }
                entry.discriminator?.let { SupportText(stringResource(R.string.label_history_discriminator, it)) }
                entry.bleAddress?.let { SupportText(stringResource(R.string.label_history_ble, it)) }
                entry.ssid?.let {
                    SupportText(
                        if (entry.hiddenNetwork) {
                            stringResource(R.string.label_history_network_hidden, it)
                        } else {
                            stringResource(R.string.label_history_network, it)
                        },
                    )
                }
                entry.fabricIdHex?.let { SupportText(stringResource(R.string.label_history_fabric, it)) }
                entry.deviceFabricIndex?.let {
                    SupportText(stringResource(R.string.label_history_fabric_index, it))
                }
                entry.deviceAddress?.let { SupportText(stringResource(R.string.label_history_device_address, it)) }
                // A run that took its own fabric back off the device spent the code its window stood on, so the
                // record says that rather than advertising a press nobody can make. The deadline and the code stay in
                // the entry - *Copy* carries them the same way this line does, as a receipt of a run that ended, not
                // as an invitation.
                if (entry.pairingCodeIsSpent && (entry.windowExpiresAtText != null || entry.pairingCode != null)) {
                    SupportText(stringResource(R.string.label_history_code_spent))
                } else {
                    entry.windowExpiresAtText?.let {
                        SupportText(
                            stringResource(
                                if (entry.windowLapsed) R.string.label_history_window_lapsed
                                else R.string.label_history_window_open,
                                it,
                            ),
                        )
                    }
                    entry.pairingCode?.let { SupportText(stringResource(R.string.label_history_pairing_code, it)) }
                }
                // The hand-off answer belongs to the run, not to the screen that asked for it: a post made from
                // Settings an hour later rewrites this record, and the record is where somebody looking back will
                // read it.
                HandoffNoticeText(entry.handoffCode, entry.handoffDetail)
                // The ask reads inside the dialog rather than as a replacement title: the reader has to see the record
                // being given up while deciding to give it up, and a dialog whose subject changed under them is a
                // dialog about something else.
                if (forgetConfirmOwed) {
                    SupportText(stringResource(R.string.confirm_forget_entry))
                }
            }
        },
        confirmButton = {
            Row(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                TextButton(
                    onClick = {
                        clipboard.setText(AnnotatedString(entry.summaryForCopy))
                        onCopy()
                    },
                ) {
                    Text(stringResource(R.string.action_copy_entry))
                }
                // A run whose hand-off was refused is the one entry in this list a reader can still act on — the
                // window it names may still be standing — so the record it kept gets a press here rather than only the
                // receipt. It appears on the rows that kept a record, which is every run this build finished; an older
                // row says so when it is pressed instead of posting an empty body.
                if (entry.handoffRecordText != null) {
                    TextButton(onClick = onSend, enabled = !busy, modifier = Modifier.touchTarget()) {
                        Text(stringResource(R.string.action_resend_handoff))
                    }
                }
                // A named action, because a dialog's action row is a sentence of labelled buttons and a trash can
                // with no words says *delete* without saying what it costs. The second press is the one that closes:
                // the first only asked, and a dialog about a row still in the list is still worth reading.
                TextButton(
                    onClick = {
                        onForget()
                        if (forgetConfirmOwed) onForgetDone()
                    },
                    modifier = Modifier.touchTarget(),
                ) {
                    Text(
                        stringResource(
                            if (forgetConfirmOwed) R.string.action_forget_row_anyway else R.string.action_forget_entry,
                        ),
                    )
                }
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text(stringResource(R.string.action_close)) }
        },
    )
}

/**
 * The run's ending, in the same words the finish screen used for it: the history stores that screen's state name, so
 * the titles below are that screen's own table looked up by state rather than a second table spelled out per code
 * here, which is two chances for a row and the screen it came from to disagree. `"FAILED"` is the one row a run
 * reports for itself when it never reached a state at all, and an unknown code — a row written by a newer build —
 * says so instead of picking the closest title.
 */
@Composable
private fun outcomeTitle(code: String): String {
    val state = FinishState.values().firstOrNull { it.name == code }
    return stringResource(
        when {
            state != null -> finishTitleRes(state)
            code == OUTCOME_CODE_STOPPED -> R.string.outcome_stopped
            code == HISTORY_FAILED -> R.string.outcome_failed
            else -> R.string.outcome_unknown
        },
    )
}

/** The outcome a run that threw reports, which is the one code not spelled by [FinishState]. */
private const val HISTORY_FAILED = "FAILED"
