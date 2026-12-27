package app.matterble.ui

import app.matterble.R
import app.matterble.history.outcomeCodeSpendsPairingCode
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusManager
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.hapticfeedback.HapticFeedback
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import app.matterble.fabric.HandoffField
import app.matterble.fabric.HandoffRecordView
import app.matterble.fabric.HandoffSection
import app.matterble.fabric.StoredFabric
import app.matterble.fabric.WindowState
import app.matterble.protocol.commission.FabricBatchRemoval
import app.matterble.protocol.net.MATTER_PORT
import app.matterble.protocol.net.PortAnswer

/**
 * What a run leaves behind — the four facts of an ending, drawn as a block inside [CommissioningScreen] under that
 * run's own name.
 *
 * The block is not a screen, and that is a real difference rather than a rename: the ending's name is drawn by
 * [EndingHeading] and its clock by [EndingClock], both one level up, because a deadline is only a claim about a row
 * somebody can see and because the ring above this block is the same run under its other heading. What stays here is
 * what the ending is made of, and the order it is made of it in.
 *
 * The four facts sit in the order they are acted on: the commissioning window and its deadline, because it is the
 * only one with a clock running; the pairing code, rendered as the sticker a vendor would print and copyable as the
 * record it came from; the network the device joined and whether anything can reach it; and this phone's claim on the
 * device, with the press that ends the run. The first two of them are one artefact rather than two rows: the deadline
 * counts the life of that code, so the window is drawn where the code can still be handed on and never apart from the
 * sticker. Each fact carries its own answer where it has one — a window refusal under the window, a batch receipt
 * under the fabric — because one notice strip shared by four actions prints whichever answer arrived last.
 *
 * Everything that is only ever read goes behind one disclosure. This is a debug surface, so the raw fields stay
 * reachable, but as an exposure and not a second screen: the copy control has to work without opening it, and the
 * record has to survive closing it.
 *
 * Where the ending owes a press or an artefact this block is on the screen. Where it owes nothing the screen puts a
 * disclosure in front of it, which is also why the block takes no part in that decision and holds no state of its
 * own: the whole of it is drawn or it is not, and an ending that opened halfway and reopened as something else would
 * be a second reading of one run.
 */
@Composable
internal fun RunCompletionSection(state: UiState, viewModel: MatterViewModel) {
    val focus = LocalFocusManager.current

    state.handoffError?.let { reason ->
        ErrorText(stringResource(R.string.note_handoff_unparsed) + " " + reason)
    }
    // What the hand-off server and the device behind it answered, beside the same record the hand-off was meant to
    // replace: a server that never took the job leaves this record as the only way the device gets commissioned, and
    // the ending has to say which of the two happened rather than stay silent.
    HandoffNoticeText(state.handoffNotice, state.handoffDetail)
    // The take is a second question, asked over its own socket after the delivery, and it gets its own line in the
    // table that has words for it: one slot for two sequential answers is how a hand-off a server took came to be
    // printed as a socket that refused a token it was never offered.
    state.takeNotice?.let { HandoffNoticeText(it.code, it.detail) }

    val info = state.success
    // The sticker and the deadline are one decision. The clock counts how long this code can still be redeemed,
    // so it is drawn on the card's terms rather than the record's, and the two are never on the screen apart.
    val codeRedeemable = pairingCodeIsRedeemable(state)
    val pairingCode = state.handoff?.takeIf { codeRedeemable }
    if (info != null) {
        // The deadline is the sticker's clock, so the row that holds it is drawn with the sticker rather than
        // above it unconditionally: a window nobody can hand a code to has nothing left to act on it. The code
        // goes under the deadline and above everything else, because it is the one artefact somebody else has
        // to physically take from this screen, and the facts that explain it can be reached by scrolling.
        if (pairingCode != null) {
            WindowRow(state, viewModel, pairingCode, info.completedCommissioning)
            PairingCodeCard(state, viewModel, pairingCode)
        } else if (codeRedeemable) {
            BodyText(stringResource(R.string.body_no_record))
        }
        NetworkRow(state, viewModel, info)
        FabricRow(state, viewModel, focus)
    } else {
        // A record with no run behind it is drive mode's render leg or an import, and the card still owes the
        // sticker: what was parsed is what the next commissioner is handed.
        if (pairingCode != null) PairingCodeCard(state, viewModel, pairingCode)
    }

    state.handoff?.let { record -> Diagnostics(viewModel, state, record) }
}

/**
 * Which of the finish states this is, in the words README §"Usage" uses for it. One state needs a second pair of
 * words: README §"Stage C" says removing the throwaway fabric puts the device *back to uncommissioned*, which is the
 * opposite of the sentence a cleaned-up run otherwise tells — that the device stayed committed under somebody
 * else's keys — and only the count the device gave afterwards says which of the two happened.
 */
internal fun finishTitle(state: UiState): Int =
    if (state.finishState == FinishState.CLEANED_UP && deviceIsUncommissioned(state)) {
        R.string.title_cleaned_up_uncommissioned
    } else {
        finishTitleRes(state.finishState)
    }

/**
 * Which title a finish state wears. Shared with the History tab, whose rows store this screen's state name: a second
 * table spelled out per code there is two chances for a row and the screen it came from to disagree about what the
 * run did. The one state needing a second pair of words — a cleaned-up run whose count says the device went back to
 * uncommissioned rather than staying committed under other keys — is decided by the caller above, because only the
 * screen has the count to read it from.
 */
internal fun finishTitleRes(state: FinishState): Int = when (state) {
    FinishState.COMMITTED_WINDOW_OPEN -> R.string.title_committed_open
    FinishState.COMMITTED_WINDOW_LAPSED -> R.string.title_committed_lapsed
    FinishState.COMMITTED_NO_WINDOW -> R.string.title_committed_no_window
    FinishState.REMOVAL_OWED -> R.string.title_removal_owed
    FinishState.CLEANED_UP -> R.string.title_cleaned_up
    FinishState.COMMITTED_WITHOUT_KEYS -> R.string.title_committed_without_keys
    FinishState.STAGED_AND_HELD -> R.string.title_staged_held
    FinishState.STAGED_AND_GIVEN_UP -> R.string.title_staged_given_up
    FinishState.STAGED_CLOSE_REFUSED -> R.string.title_staged_close_refused
}

/** The sentence under the ending's name: the state's own words. */
internal fun finishNote(state: UiState): Int = when (state.finishState) {
    FinishState.COMMITTED_WINDOW_OPEN -> R.string.note_committed_open
    FinishState.COMMITTED_WINDOW_LAPSED -> R.string.note_committed_lapsed
    FinishState.COMMITTED_NO_WINDOW -> R.string.note_committed_no_window
    FinishState.REMOVAL_OWED -> R.string.note_removal_owed
    FinishState.CLEANED_UP ->
        if (deviceIsUncommissioned(state)) R.string.note_cleaned_up_uncommissioned else R.string.note_cleaned_up
    FinishState.COMMITTED_WITHOUT_KEYS -> R.string.note_committed_without_keys
    FinishState.STAGED_AND_HELD -> R.string.note_staged_held
    FinishState.STAGED_AND_GIVEN_UP -> R.string.note_staged_given_up
    FinishState.STAGED_CLOSE_REFUSED -> R.string.note_staged_close_refused
}

/**
 * Whether the device counts no fabric at all. Only an explicit zero counts as an answer: the count is unread in the
 * common case where the device dropped the session on the way back from removing its own fabric, and an unread count
 * has to leave the softer wording standing rather than declare the device factory-fresh.
 */
private fun deviceIsUncommissioned(state: UiState): Boolean = state.fabricsOnDevice == 0

/**
 * Whether the pairing-code sticker can still be redeemed, which is what decides whether it is on this screen at
 * all. The rule is the record's own - [app.matterble.history.outcomeCodeSpendsPairingCode], which the History row
 * applies to the same run years later - and this line exists so the finish screen states it in the screen's terms:
 * a code is a claim about a fabric and a window, and once this phone's fabric is off the device (Stage C done, which
 * README §"Stage C" calls going *back to uncommissioned*) there is no fabric left for the code to create, so a
 * sticker saying *pair this device* is the screen asking for a press that cannot work. The record itself survives as
 * a receipt, copyable from the raw record below. The window row goes with the sticker rather than outliving it: a
 * deadline is only worth counting while somebody can still act on the code it counts down to.
 */
private fun pairingCodeIsRedeemable(state: UiState): Boolean =
    !outcomeCodeSpendsPairingCode(state.finishState.name)

// --------------------------------------------------------------------------------------------- the four facts

/**
 * What Stage B left open. [notice] is the window control's own answer — the refusal the device gave, or that the
 * press found no fabric to open a window on — kept beside the control that caused it rather than in a strip the
 * removal control writes over.
 */
private sealed class WindowStatus(val notice: WireNotice?) {
    class Open(val expiresAtEpochSeconds: Long, notice: WireNotice?) : WindowStatus(notice)
    class Lapsed(notice: WireNotice?) : WindowStatus(notice)
    class NothingOpen(val staged: Boolean, notice: WireNotice?) : WindowStatus(notice)

    fun remainingSeconds(nowEpochSeconds: Long): Int = when (this) {
        is Open -> (expiresAtEpochSeconds - nowEpochSeconds).toInt().coerceAtLeast(0)
        else -> 0
    }
}

/**
 * Where the commissioning window stands, and what is owed it. A record that names no deadline answers *nothing
 * open*, in the staged run's words or the committed one's: on a commit that gap is the record's and not the device's
 * answer. Whether opening again is on the table at all is the fabric's doing — Stage B runs over CASE, so with no
 * CASE identity there is nothing to open a window on, which is stated rather than left as a dead button.
 */
private fun windowStatusOf(state: UiState, record: HandoffRecordView, committed: Boolean): WindowStatus {
    // Only the window's own answers read here. The fabric exits answer through [fabricNotice], and no producer ever
    // put a WINDOW_-prefixed code in that field, so falling back to it only ever re-worded a fabric's own news.
    val notice = state.windowNotice
    return when (record.windowStateAt(state.nowEpochSeconds)) {
        WindowState.OPEN -> WindowStatus.Open(record.windowExpiresAtEpochSeconds ?: 0L, notice)
        WindowState.CLOSED -> WindowStatus.Lapsed(notice)
        WindowState.UNKNOWN -> WindowStatus.NothingOpen(staged = !committed, notice = notice)
    }
}

@Composable
private fun WindowRow(
    state: UiState,
    viewModel: MatterViewModel,
    record: HandoffRecordView,
    committed: Boolean,
) {
    val window = windowStatusOf(state, record, committed)
    val busy = state.windowBusy
    val canReopen = keptFabricFor(state, record) != null
    // The press that reopens the window sits under the clock it acts on, and it is owed once that clock has run out:
    // a lapsed window is the case the press exists for, and reopening costs neither the pairing button nor Bluetooth.
    val reopenOwed = when (window) {
        is WindowStatus.Open -> window.remainingSeconds(state.nowEpochSeconds) <= REOPEN_SOON_SECONDS
        is WindowStatus.Lapsed -> true
        else -> false
    }
    FactRow(viewModel, stringResource(R.string.label_window), window.notice, busy) {
        Column(Modifier.fillMaxWidth()) {
            WindowReadout(state, window)
            if (reopenOwed) {
                ReopenControl(viewModel, busy, canReopen)
            }
        }
    }
}

/**
 * The deadline as a clock rather than as a sentence of seconds. A remaining time is read at a glance and usually
 * while the reader is holding a device or a cable, so it gets a line of its own in fixed-width digits inside the
 * framing of a readout; the sentence about what the deadline is for stays underneath at full width, where prose
 * wraps instead of squeezing the digits into a column.
 *
 * The clock is the pairing code's life, and the row that carries it is drawn with the sticker and never apart from
 * it: no sticker means no code left to redeem and no deadline left to beat. Where it is drawn it stops at zero — the
 * device closing the window is the event, and how long ago it did so is the record's business, not a number to watch
 * climb.
 */
@Composable
private fun WindowReadout(state: UiState, window: WindowStatus) {
    // Where the record leaves nothing to count, the row says why in the record's own words rather than showing a
    // clock that never starts, and it keeps a staged run's wording apart from a committed one's.
    if (window is WindowStatus.NothingOpen) {
        Text(
            stringResource(if (window.staged) R.string.label_window_staged else R.string.label_window_none),
            style = MaterialTheme.typography.bodyLarge,
        )
        return
    }
    val open = window is WindowStatus.Open
    val counting = if (open) window.remainingSeconds(state.nowEpochSeconds) else 0
    // A window inside the reopen threshold is already news and a closed one is later news of the same kind, so both
    // wear the colour the reopen control under them is offered in.
    val urgent = !open || counting <= REOPEN_SOON_SECONDS
    val digits = if (open) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error
    Surface(
        color = MaterialTheme.colorScheme.surface,
        shape = RoundedCornerShape(10.dp),
        border = BorderStroke(1.dp, if (urgent) digits else MaterialTheme.colorScheme.outlineVariant),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(Modifier.padding(horizontal = 12.dp, vertical = 8.dp)) {
            Text(
                stringResource(R.string.label_window_time_left),
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Text(
                text = countdownWords(counting),
                style = MaterialTheme.typography.headlineMedium,
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.SemiBold,
                color = digits,
            )
            Text(
                stringResource(if (open) R.string.note_window_deadline else R.string.note_window_lapsed),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                // The digits themselves stay plain text — a magnified reader is owed the exact seconds — but the one
                // change on this card that happens without being asked is this line flipping, so that is what gets
                // read out. A live region on the clock would speak every second.
                modifier = Modifier.announcedChange(),
            )
        }
    }
}

/**
 * [seconds] as a clock face: minutes and seconds while that holds, hours once it does not, and zero once the
 * deadline has gone by — a closed window is closed, and the clock does not run up from the deadline it stopped at.
 * Minutes always hold two digits so the readout keeps its width as it ticks.
 */
internal fun countdownWords(seconds: Int): String {
    val left = seconds.coerceAtLeast(0)
    val hours = left / 3600
    val minutes = (left % 3600) / 60
    val secs = left % 60
    return if (hours > 0) {
        "$hours:${minutes.toString().padStart(2, '0')}:${secs.toString().padStart(2, '0')}"
    } else {
        "${minutes.toString().padStart(2, '0')}:${secs.toString().padStart(2, '0')}"
    }
}

/**
 * Reopening is offered near the deadline rather than at the last second, because a window that lapses on a bench
 * where nobody was watching is the case the control exists for. With no fabric to act on the button says so instead
 * of being greyed out: a disabled control cannot explain that the reason is the missing CASE identity.
 */
@Composable
private fun ReopenControl(viewModel: MatterViewModel, busy: Boolean, canReopen: Boolean) {
    if (busy) {
        Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.padding(top = 4.dp)) {
            BusySpinner()
            Spacer(Modifier.width(8.dp))
            Text(
                stringResource(R.string.label_window_busy),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
    OutlinedButton(
        onClick = viewModel::reopenKeptFabric,
        enabled = !busy,
        modifier = Modifier
            .padding(top = 4.dp)
            .touchTarget(),
    ) {
        Text(stringResource(if (canReopen) R.string.action_reopen_window else R.string.label_reopen_no_fabric))
    }
}

/**
 * The pairing code as the artefact it is: a scannable symbol with the manual code under it, on white, because that is
 * the only way this screen can be pointed at another commissioner's camera. A sticker keeps its own paper — a decoder
 * judges dark against a running average of the frame it was handed, so a theme-coloured code is one that does not
 * scan — and the busy scrim goes over the symbol rather than replacing it, since the digits below have to stay
 * readable while the window is being reopened.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun PairingCodeCard(state: UiState, viewModel: MatterViewModel, record: HandoffRecordView) {
    val qrText = record.qrCode
    Surface(
        color = Color.White,
        // The paper stays white because a decoder judges dark against the average of the frame, but the words on it
        // are the theme's own dark-on-white rather than hand-picked grays that fail their contrast.
        contentColor = Color(0xDE000000),
        shape = RoundedCornerShape(14.dp),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Box {
            Column(
                horizontalAlignment = Alignment.CenterHorizontally,
                modifier = Modifier.fillMaxWidth().padding(vertical = 14.dp, horizontal = 12.dp),
            ) {
                Text(
                    stringResource(if (record.handsOffNothingNew) R.string.body_handoff_basic else R.string.header_pairing_code),
                    style = MaterialTheme.typography.labelMedium,
                    textAlign = TextAlign.Center,
                )
                // The symbol is drawn as large as the paper it sits on: the width this card has is measured here and
                // becomes the module size, so the code fills the sticker rather than sitting inside it.
                BoxWithConstraints(Modifier.fillMaxWidth()) {
                    // The paper's width, capped: the symbol is generated at the module size this layout asks for, so
                    // an uncapped one at a large system font setting pushed the digits and their note past the fold of
                    // a screen that had just told the person to go and scan them. A code that has to be scrolled to
                    // is a code that has to be held at arm's length; this keeps symbol and digits in one view.
                    val sidePx = minOf(
                        constraints.maxWidth,
                        with(LocalDensity.current) { SYMBOL_MAX_SIDE.roundToPx() },
                    )
                    val symbol = qrText?.let { rememberQrImageForWidth(it, sidePx) }
                    if (symbol != null) {
                        QrImage(
                            bitmap = symbol,
                            contentDescription = stringResource(R.string.desc_qr_symbol),
                            // Laid out at the raster's own size, because the symbol is drawn nearest-neighbour and a
                            // symbol laid out at a fraction of a module is a symbol with smeared edges.
                            modifier = Modifier.padding(top = 8.dp)
                                .size(with(LocalDensity.current) { symbol.width.toDp() }),
                        )
                    } else {
                        // No symbol is a claim about the payload, not an image still loading: say the record carries
                        // nothing scannable and hand back the text, rather than drawing an empty white square.
                        Text(
                            stringResource(R.string.body_qr_unrendered),
                            style = MaterialTheme.typography.bodySmall,
                            textAlign = TextAlign.Center,
                            modifier = Modifier.fillMaxWidth().padding(top = 8.dp),
                        )
                    }
                }
                Text(
                    groupManualCode(record.manualCode ?: qrText?.removePrefix("MT:") ?: "—"),
                    style = MaterialTheme.typography.titleLarge,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.SemiBold,
                    color = Color.Black,
                    textAlign = TextAlign.Center,
                    modifier = Modifier.fillMaxWidth().padding(top = 10.dp),
                )
                Text(
                    stringResource(R.string.note_code_capitalisation),
                    style = MaterialTheme.typography.labelMedium,
                    modifier = Modifier.padding(top = 2.dp),
                )
            }
            if (state.windowBusy) {
                Surface(color = Color.White.copy(alpha = 0.72f), modifier = Modifier.matchParentSize()) {
                    Column(
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.Center,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        BusySpinner(tint = Color.Black)
                    }
                }
            }
        }
    }

    // The sticker carries no controls: it is drawn to be photographed and pointed at another camera, and a press
    // printed on it is something a decoder has to learn to ignore. The presses live under the paper, in the theme's
    // own colours where they are legible, and the copy hands over the pairing code rather than this app's record —
    // the code is what a second commissioner's paste field takes.
    FlowRow(
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        modifier = Modifier.padding(top = 4.dp),
    ) {
        // One of these is the next step, and which one is the hand-off's answer: a server that took the device leaves
        // the code as a receipt and the instance's own page as the place to look; no server did, and the code is the
        // only way the device gets commissioned. Eight controls of equal weight made that decision the reader's.
        val serverTookIt = state.handoffNotice != null && state.handoffNotice !in HANDOFF_NOT_TAKEN
        if (serverTookIt) {
            FinishInHomeAssistant(viewModel, record, primary = true)
            CopyCodeButton(viewModel, record)
        } else {
            CopyCodeButton(viewModel, record, primary = qrText != null || record.manualCode != null)
            FinishInHomeAssistant(viewModel, record)
        }
        if (qrText != null) {
            TextButton(
                onClick = { viewModel.savePairingCode(record, viewModel::pairingCodeSaved) },
                enabled = !state.pairingSaving,
                modifier = Modifier.touchTarget(),
            ) {
                if (state.pairingSaving) {
                    BusySpinner()
                    Spacer(Modifier.width(8.dp))
                }
                Text(stringResource(R.string.action_save_image))
            }
        }
        CopyAnswer(viewModel, state)
    }
}

/**
 * The network the device joined, the address this run reached it on, and whether this phone could reach the port
 * anything else would connect to. The verdict is the row's value and the addresses are its object: a list of
 * addresses without a reachability answer is a list of things that might not work. The address named is the run's,
 * not the first the device enumerated — a desktop's emulator reports its container bridges beside its real lease, and
 * what a person copies out of this screen has to be the one an install went in over.
 */
@Composable
private fun NetworkRow(state: UiState, viewModel: MatterViewModel, info: SuccessInfo) {
    val clipboard = LocalClipboardManager.current
    val reported = info.deviceAddresses.filter { !it.startsWith("127.") && !it.startsWith("::1") }
    // The address the run dialled, asked of the list this screen is allowed to show; the head of that list is the
    // fallback only where the run's own answer was a loopback this screen does not print.
    val preferred = info.reachableAddress?.takeIf { it in reported } ?: reported.firstOrNull()
    val others = reported.filterNot { it == preferred }
    FactRow(viewModel, stringResource(R.string.label_network), null) {
        Column(Modifier.fillMaxWidth()) {
            // The device's own answer, or the absence of one: a run that only has the command's word behind the join
            // says what was sent rather than what the device is doing, because the device never said.
            Text(
                stringResource(
                    if (info.joinConfirmed) R.string.label_joined else R.string.label_joined_unconfirmed,
                    info.networkName,
                ),
                style = MaterialTheme.typography.bodyLarge,
                modifier = Modifier.announcedChange(),
            )
            if (preferred == null) {
                Text(
                    stringResource(R.string.label_network_no_address),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            } else {
                Text(
                    preferred,
                    style = MaterialTheme.typography.bodyMedium,
                    fontFamily = FontFamily.Monospace,
                )
                if (!preferred.contains(':')) {
                    Text(
                        stringResource(R.string.note_ipv4_only),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                }
                if (others.isNotEmpty()) {
                    Text(
                        pluralStringResource(R.plurals.label_more_addresses, others.size, others.size),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
            info.networkPort?.let { answer ->
                Text(
                    stringResource(portAnswerLabel(answer), MATTER_PORT),
                    style = MaterialTheme.typography.bodyMedium,
                    color = portAnswerColour(answer),
                )
                if (answer != PortAnswer.OPEN) {
                    Text(
                        stringResource(R.string.note_port_vantage),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
            // A clipboard chip drawn by the system over a screen the reader has already looked away from is not a
            // result this app owns. The count is on the control, and the press answers beside it.
            if (reported.size > 1) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    TextButton(
                        onClick = {
                            clipboard.setText(AnnotatedString(reported.joinToString("\n")))
                            viewModel.addressesCopied(reported.size)
                        },
                        modifier = Modifier.touchTarget(),
                    ) {
                        Text(stringResource(R.string.action_copy_addresses))
                    }
                    CopyAnswer(viewModel, state)
                }
            }
        }
    }
}

@Composable
private fun portAnswerLabel(answer: PortAnswer): Int = when (answer) {
    PortAnswer.OPEN -> R.string.label_port_open
    PortAnswer.REFUSED -> R.string.label_port_refused
    PortAnswer.SILENT -> R.string.label_port_silent
    PortAnswer.UNREACHABLE -> R.string.label_port_unreachable
    PortAnswer.DENIED -> R.string.label_port_denied
}

@Composable
private fun portAnswerColour(answer: PortAnswer): Color = when (answer) {
    PortAnswer.OPEN -> Color.Unspecified
    PortAnswer.REFUSED, PortAnswer.SILENT -> MaterialTheme.colorScheme.error
    else -> MaterialTheme.colorScheme.tertiary
}

/**
 * This phone's claim on the device: one count and the press that ends the run. The count carries [FabricPresence]
 * because *none* means several different things — never in, gone off the device, read before this run installed
 * anything — and the difference decides whether the row says the run is over or that a device still holds a fabric
 * with this phone's keys in it.
 */
@Composable
private fun FabricRow(state: UiState, viewModel: MatterViewModel, focus: FocusManager) {
    // The fabric this card can act on, not whether this phone's store is empty: the store may hold records of
    // fabrics other runs made, and those must not keep a fabric this run already gave back drawn as still held.
    val keptForThisRun = keptFabricForThisRun(state)
    val presence = fabricPresence(
        keptForThisRun = keptForThisRun != null,
        fabricsReadSince = state.fabricsOnDevice ?: state.success?.deviceFabricCount,
        installedThisRun = state.success?.installedFabricId != null,
        removedThisSession = state.removedFabricHex != null,
    )
    val busy = state.fabricBusy
    val rows = state.removalRows
    FactRow(viewModel, stringResource(R.string.label_fabric), state.removalNotice, busy) {
        Column(Modifier.fillMaxWidth()) {
            // The receipt outranks the store while it stands. The store's own claim — *this phone holds the keys and
            // the device counts the fabric* — is a statement about the last run, and a batch that came back with
            // nothing cleared has already contradicted it on this very screen; the summary above the rows used to keep
            // advertising the fabric as removable minutes after the rows below said the device would not take it back.
            val cleared = rows.count { it.cleared }
            Text(
                if (rows.isEmpty()) {
                    stringResource(fabricPresenceLabel(presence), keptForThisRun?.fabricIdHex ?: "—")
                } else {
                    stringResource(
                        when {
                            cleared == rows.size -> R.string.label_fabric_receipt_cleared
                            cleared == 0 -> R.string.label_fabric_receipt_kept
                            else -> R.string.label_fabric_receipt_partial
                        },
                        cleared,
                        rows.size,
                    )
                },
                style = MaterialTheme.typography.bodyLarge,
            )
            if (state.removalConfirmOwed) {
                Confirmation(
                    text = stringResource(R.string.note_removal_uncommissioned),
                    onAccept = { viewModel.removeKeptFabrics(acceptUncommission = true) },
                    onDecline = { viewModel.dismiss("REMOVAL_CONFIRM_OWED") },
                )
            } else if (state.fabrics.isNotEmpty()) {
                Button(
                    onClick = {
                        focus.clearFocus()
                        viewModel.removeKeptFabrics()
                    },
                    enabled = !busy,
                    modifier = Modifier.padding(top = 4.dp),
                ) {
                    Text(
                        if (busy) stringResource(R.string.label_fabric_busy)
                        else if (keptForThisRun != null) stringResource(R.string.action_remove_fabric)
                        else stringResource(R.string.action_remove_kept_fabrics),
                    )
                }
            }
            rows.forEach { row -> RemovalRowLine(viewModel, row) }
        }
    }
}

/**
 * One row of the receipt, and the press that ends it. A row is a verdict on one fabric at one address; the reading of
 * that verdict is a sentence, not the device's hex, which is on the trail where a hex belongs. The rows that can
 * never be cleared by pressing again — the device answered and did not know the fabric, or the record was never able
 * to open a session — carry *Stop claiming this one*, because without that press a permanently stuck row is a
 * permanent contradiction of the headline above it, and the only alternative this screen offered was forgetting the
 * whole run's record, pairing code included.
 */
@Composable
private fun RemovalRowLine(viewModel: MatterViewModel, row: RemovalRow) {
    Column(Modifier.fillMaxWidth().padding(top = 6.dp)) {
        Text(
            stringResource(R.string.label_removal_row, row.fabricHex, row.address, verdictWords(row)),
            style = MaterialTheme.typography.bodySmall,
            color = if (row.cleared) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error,
        )
        if (row.verdict in DROPPABLE_VERDICTS) {
            TextButton(onClick = { viewModel.forgetClaimedFabric(row.fabricHex) }, modifier = Modifier.touchTarget()) {
                Text(stringResource(R.string.action_drop_claim))
            }
        }
    }
}

/** Verdicts where the wire has already answered and answering again cannot change the answer. */
private val DROPPABLE_VERDICTS = setOf(
    FabricBatchRemoval.Verdict.UNREACHABLE,
    FabricBatchRemoval.Verdict.NO_CASE_IDENTITY,
)

/** A verdict in the words the receipt table prints: the enum's own name is a protocol artefact, not a sentence. */
@Composable
private fun verdictWords(row: RemovalRow): String = when (row.verdict) {
    FabricBatchRemoval.Verdict.REMOVED -> stringResource(R.string.verdict_removed)
    FabricBatchRemoval.Verdict.ALREADY_GONE -> stringResource(R.string.verdict_already_gone)
    FabricBatchRemoval.Verdict.FORGOTTEN -> stringResource(R.string.verdict_forgotten)
    // The audit's *unreachable is the wrong word for a device that answers*: a handshake that was refused is an
    // answer, and the answer this one carries — no shared trust root — means the device reset itself out from under
    // this record. Saying so is what lets a person stop retrying a wire that is working perfectly.
    FabricBatchRemoval.Verdict.UNREACHABLE -> stringResource(R.string.verdict_unreachable)
    FabricBatchRemoval.Verdict.NO_CASE_IDENTITY -> stringResource(R.string.verdict_no_identity)
    FabricBatchRemoval.Verdict.REFUSED ->
        if (row.detail?.contains("trust root") == true || row.detail?.contains("NO_SHARED_ROOT") == true) {
            stringResource(R.string.verdict_reset)
        } else {
            stringResource(R.string.verdict_refused)
        }
    FabricBatchRemoval.Verdict.CONFIRM_UNCOMMISSION -> stringResource(R.string.verdict_confirm_owed)
}

// --------------------------------------------------------------------------------------------- diagnostics

/**
 * The record as one blob on the clipboard: the whole object, not the fields a screen happened to show. What it
 * answered is reported by [CopyAnswer] beside whichever control was pressed.
 */
@Composable
private fun CopyRecordButton(viewModel: MatterViewModel, record: HandoffRecordView) {
    val clipboard = LocalClipboardManager.current
    TextButton(onClick = {
        clipboard.setText(AnnotatedString(record.copyBlob))
        viewModel.handoffCopied()
    }) {
        Text(stringResource(R.string.action_copy_record))
    }
}

/**
 * The pairing code as one line of text on the clipboard: the scannable payload when the record carries one, the
 * manual digits when it does not, because a commissioner that cannot scan still has a field to paste into. Not the
 * record - that is this app's own object, copied from inside the diagnostics where its shape is a documented thing.
 */
@Composable
private fun CopyCodeButton(viewModel: MatterViewModel, record: HandoffRecordView, primary: Boolean = false) {
    val clipboard = LocalClipboardManager.current
    val onClick = {
        clipboard.setText(AnnotatedString(pairingPayload(record)))
        viewModel.pairingCodeCopied(record.qrCode != null)
    }
    // The answer names the *form* that reached the clipboard — the scannable payload carries a vendor and product the
    // manual digits cannot express — because "copied" that does not say what was copied is an answer nobody can act
    // on when the receiver's paste field rejects the first thing they try.
    if (primary) {
        Button(onClick = onClick, modifier = Modifier.touchTarget()) {
            Text(stringResource(R.string.action_copy_code))
        }
    } else {
        TextButton(onClick = onClick, modifier = Modifier.touchTarget()) {
            Text(stringResource(R.string.action_copy_code))
        }
    }
}

/**
 * The one payload every press under the sticker hands over: the scannable text when the record carries it, the manual
 * digits when it does not, because a commissioner that cannot scan still has a field to paste into. Two controls copy
 * it and they must not disagree about what *the pairing code* is, which is why neither computes it.
 */
private fun pairingPayload(record: HandoffRecordView): String = record.qrCode ?: record.manualCode.orEmpty()

/**
 * The pairing code onto the clipboard and Home Assistant asked for the device, in one press: the finish screen walks
 * the person to the instance's own Matter page rather than handing them a blob and a hope
 * (`HANDOFF-PAIRING-PLAN.md` §2, *Tier 0*). It sits beside *Copy the pairing code* and copies the same payload through
 * the same clipboard, because the page on the other end of that jump is a paste field — and the copy is what makes the
 * jump finishable one-handed on a phone holding nothing but a device and a screen. Which instance's page opens, and
 * whether one opens at all when no server was ever named, is the answer the notice under this card quotes.
 */
@Composable
private fun FinishInHomeAssistant(viewModel: MatterViewModel, record: HandoffRecordView, primary: Boolean = false) {
    val clipboard = LocalClipboardManager.current
    val onClick = {
        clipboard.setText(AnnotatedString(pairingPayload(record)))
        viewModel.finishInHomeAssistant()
    }
    if (primary) {
        Button(onClick = onClick, modifier = Modifier.touchTarget()) {
            Text(stringResource(R.string.action_finish_in_ha))
        }
    } else {
        TextButton(onClick = onClick, modifier = Modifier.touchTarget()) {
            Text(stringResource(R.string.action_finish_in_ha))
        }
    }
}

/** What the copy, or a saved sticker, answered — kept beside the control that caused it rather than in a strip. */
@Composable
private fun CopyAnswer(viewModel: MatterViewModel, state: UiState) {
    state.fabricNotice
        ?.takeIf { it in COPY_ANSWER_CODES }
        ?.let { code -> WireNoticeText(viewModel, WireNotice(code, state.fabricDetail, severityOf(code))) }
}

/**
 * The codes a copy or a saved sticker answers with, which are the only ones this answer quotes. The import's three
 * answers are deliberately absent: they belong under the field that took the paste, not beside a copy button. Every
 * copy control quotes through this one set, so a press anywhere under the sticker cannot be answered by a line that
 * belongs to a different control.
 */
private val COPY_ANSWER_CODES = setOf(
    "HANDOFF_COPIED", "PAIRING_COPIED", "MANUAL_COPIED", "PAIRING_SAVED", "PAIRING_SAVE_FAILED", "ADDRESSES_COPIED",
)

/**
 * Hand-off answers that did *not* put the device in front of a server: a refusal, a silence, a missing credential, a
 * status line that proves only that an address is alive, or no answer because nothing was ever configured. Everything
 * else in that table — an event that fired, an automation seen running behind it — leaves this screen with a device
 * somebody else is about to commission, which is what decides which control under the sticker is the next step rather
 * than one more equal-weight press.
 */
private val HANDOFF_NOT_TAKEN = setOf(
    "HA_REFUSED", "HA_DENIED", "HA_UNREACHABLE", "HA_URL_MISSING", "HA_NO_TOKEN", "HA_NOT_CONFIGURED",
    "HA_NEEDS_CREDENTIAL", "HA_REACHABLE",
)

/**
 * The record's own copy, one blob, from inside the disclosure. The press under the sticker hands over something
 * else - the pairing code as a single line, which is what a commissioner pastes - and this is not a second way to
 * do that: the record outlives the code, and once the code has been spent this is the only part of the run that can
 * still leave the phone.
 */
@Composable
private fun RecordCopyRow(viewModel: MatterViewModel, state: UiState, record: HandoffRecordView) {
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
        CopyRecordButton(viewModel, record)
        CopyAnswer(viewModel, state)
    }
}

/**
 * The raw record and the run's own readings, one disclosure deep. Left open it costs a scroll and hides the exits;
 * kept always open it makes this screen a field dump again, which is what it was. It carries the copy control too:
 * a pairing code that died with its fabric takes the sticker off the screen, and what is left of the run is still a
 * record somebody has to be able to take away.
 */
@Composable
private fun Diagnostics(viewModel: MatterViewModel, state: UiState, record: HandoffRecordView) {
    val info = state.success
    val focus = LocalFocusManager.current
    val open = state.showDiagnostics
    TextButton(
        onClick = {
            focus.clearFocus()
            if (open) viewModel.closeDiagnostics() else viewModel.openDiagnostics()
        },
    ) {
        Text(stringResource(if (open) R.string.action_hide_details else R.string.action_show_details))
    }
    if (!open) return
    Card {
        Column(Modifier.fillMaxWidth().padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            RecordCopyRow(viewModel, state, record)
            (record.sections() + info?.let { listOf(runSection(it)) }.orEmpty()).forEach { section ->
                Text(
                    section.header,
                    style = MaterialTheme.typography.labelLarge,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier.semantics { heading() },
                )
                section.fields.forEach { field ->
                    Text("${field.label}: ${field.value}", style = MaterialTheme.typography.bodySmall)
                }
            }
            state.unreadableFabrics.forEach { unreadable ->
                Text(stringResource(R.string.label_fabric_unreadable, unreadable.keyHint, unreadable.reason),
                    style = MaterialTheme.typography.bodySmall)
            }
            ImportRecord(viewModel, state)
        }
    }
}


/**
 * What this run did that a hand-off record cannot say: how many networks the device could see, how many it kept
 * afterwards, and how long the next commissioner has if the commit did not happen. These belong behind the
 * disclosure rather than on the card because they explain a run rather than drive one — and because the record the
 * next commissioner needs is not the same object.
 */
private fun runSection(info: SuccessInfo): HandoffSection = HandoffSection(
    "This run",
    listOf(
        HandoffField("Networks the device saw", info.deviceSawNetworks.toString()),
        HandoffField("Networks it kept", info.storedNetworks.toString()),
        HandoffField(
            "Transaction left armed",
            info.failSafeSecondsHeld?.let { "$it s" }
                ?: if (info.failSafeCloseAccepted == false) "yes, against a refused close" else "no",
        ),
        HandoffField("Commissioned fabrics read", info.deviceFabricCount?.toString() ?: "not read"),
        HandoffField("Fabric this run installed", info.installedFabricId?.let { unsignedHex(it) } ?: "none"),
    ),
)

/**
 * A record produced elsewhere, taken in. Drive mode's door rather than the user's — the app stopped exporting when it
 * stopped needing to — but the one way to finish a run whose storage is gone is to re-import the record, so the box
 * stays, and a record naming a fabric this phone already holds is not overwritten without a second press.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ImportRecord(viewModel: MatterViewModel, state: UiState) {
    // The draft is this box's own: nothing outside it reads the text, and the text is worth only the press that
    // follows it — so it lives here, and goes when the box does.
    var draft by rememberSaveable { mutableStateOf("") }
    OutlinedTextField(
        value = draft,
        onValueChange = {
            draft = it
            viewModel.dismiss("IMPORT_HELD")
        },
        label = { Text(stringResource(R.string.label_import_record)) },
        minLines = 2,
        // The import's three answers read here, under the field that took the text: which fabric was kept, which one
        // this phone already holds, and what about the paste was not a record at all.
        supportingText = {
            when (state.fabricNotice) {
                "IMPORT_KEPT" -> SupportText(stringResource(R.string.notice_import_kept, state.fabricDetail ?: "—"))
                "IMPORT_HELD" -> ErrorText(stringResource(R.string.notice_import_held, state.fabricDetail ?: "—"))
                "IMPORT_REFUSED" -> ErrorText(stringResource(R.string.notice_import_refused, state.fabricDetail ?: "—"))
            }
        },
        modifier = Modifier.fillMaxWidth(),
    )
    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        OutlinedButton(onClick = { viewModel.importFabricRecord(draft) }, modifier = Modifier.touchTarget()) {
            Text(stringResource(R.string.action_import_record))
        }
        if (state.fabricNotice == "IMPORT_HELD") {
            OutlinedButton(onClick = { viewModel.replaceImportedFabric(draft) }, modifier = Modifier.touchTarget()) {
                Text(stringResource(R.string.action_import_replace))
            }
        }
    }
}

// --------------------------------------------------------------------------------------------- the exits

/**
 * What ends a run. The diagnostic options and the network form survive it, because the loop they exist for is
 * "run that again with `tolerate_no_case`" on the next device; what goes is this run's outcome, which belongs to a
 * device that is somebody else's problem now. One exit leaves the screen, and it starts scanning the moment it is
 * pressed: a scan list that waits for a second press to begin is a list that has already wasted the user's glance.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun RunExits(viewModel: MatterViewModel, haptics: HapticFeedback, state: UiState) {
    FlowRow(
        horizontalArrangement = Arrangement.spacedBy(10.dp),
        modifier = Modifier.padding(top = 8.dp),
    ) {
        // The safe exit is the primary one and the irreversible one is the outlined one: a filled button on
        // *Forget this device* asks a filled button to carry a consequence its label alone already states.
        Button(
            onClick = viewModel::provisionAnotherDevice,
            modifier = Modifier.touchTarget(),
        ) {
            Text(stringResource(R.string.action_provision_another))
        }
        OutlinedButton(
            onClick = {
                haptics.performHapticFeedback(HapticFeedbackType.LongPress)
                keptFabricForThisRun(state)?.let { viewModel.forgetFabric(it.fabricId) } ?: viewModel.provisionAnotherDevice()
            },
            modifier = Modifier.touchTarget(),
        ) {
            Text(stringResource(R.string.action_forget_device))
        }
    }
}

/**
 * The dialog this screen cannot collapse: forgetting a record while the device still holds the fabric. The device's
 * own index is quoted, because once the record is gone the index is the only name either party has for what is left.
 */
@Composable
internal fun ConfirmationDialogs(state: UiState, viewModel: MatterViewModel, focus: FocusManager) {
    val owed = state.forgetConfirmOwed ?: return
    AlertDialog(
        onDismissRequest = viewModel::dismissForgetConfirmation,
        title = { Text(stringResource(R.string.title_forget_owed)) },
        text = { Text(stringResource(R.string.notice_forget_needs_abandonment, state.fabricDetail ?: "—")) },
        confirmButton = {
            TextButton(
                onClick = {
                    focus.clearFocus()
                    viewModel.confirmForgetAbandonment()
                },
                modifier = Modifier.touchTarget(),
            ) {
                Text(stringResource(R.string.action_forget_anyway))
            }
        },
        dismissButton = {
            TextButton(onClick = viewModel::dismissForgetConfirmation, modifier = Modifier.touchTarget()) {
                Text(stringResource(R.string.action_keep_record))
            }
        },
    )
}

// --------------------------------------------------------------------------------------------- row furniture

/**
 * One fact: its name, its answer if it has one, and whether it is on the wire. The busy indicator replaces nothing —
 * the value stays on screen while the request runs, because what is being waited on is a change to that value and a
 * spinner alone says only that something was asked.
 */
@Composable
private fun FactRow(
    viewModel: MatterViewModel,
    label: String,
    notice: WireNotice?,
    busy: Boolean = false,
    value: @Composable () -> Unit,
) {
    Column(Modifier.fillMaxWidth().padding(top = 4.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(
                label,
                style = MaterialTheme.typography.labelLarge,
                fontWeight = FontWeight.SemiBold,
                modifier = Modifier.semantics { heading() },
            )
            if (busy) {
                Spacer(Modifier.width(8.dp))
                BusySpinner()
            }
        }
        value()
        notice?.let { WireNoticeText(viewModel, it) }
    }
}

/**
 * One answer in words, the device's own text quoted beneath, and the press that retires it. Severity colours the
 * sentence and the sentence states the severity's consequence too, because a colour is lost on a screen reader and
 * this screen is read out loud over a bench.
 */
@Composable
private fun WireNoticeText(viewModel: MatterViewModel, notice: WireNotice) {
    // The two lines are stacked and the text block is what takes the row's weight: side by side, a sentence long
    // enough to fill the screen leaves the device's own words one character to the line, which is a quote nobody can
    // read beside a dismiss button that had room to spare.
    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.padding(top = 2.dp)) {
        Column(Modifier.weight(1f)) {
            Text(
                text = stringResource(noticeMessage(notice.code)),
                style = MaterialTheme.typography.bodySmall,
                color = noticeColour(notice.severity),
                modifier = Modifier.announcedChange(),
            )
            notice.detail?.let {
                Text(
                    text = "— $it",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.announcedChange(),
                )
            }
        }
        TextButton(onClick = { viewModel.dismiss(notice.code) }, modifier = Modifier.touchTarget()) {
            Text(stringResource(R.string.action_dismiss))
        }
    }
}

/** The sentence a code is rendered with; anything unrecognised reads as an answer the screen has no words for. */
private fun noticeMessage(code: String): Int = when (code) {
    "WINDOW_REOPENED" -> R.string.notice_window_reopened
    "WINDOW_REFUSED" -> R.string.notice_window_refused
    "WINDOW_UNREACHABLE" -> R.string.notice_window_unreachable
    "WINDOW_NO_FABRIC" -> R.string.notice_window_no_fabric
    "WINDOW_AMBIGUOUS_FABRIC" -> R.string.notice_window_ambiguous_fabric
    "REMOVAL_CONFIRM_OWED" -> R.string.notice_removal_confirm_owed
    "REMOVAL_DONE" -> R.string.notice_removal_done
    "REMOVAL_ALL_CLEARED" -> R.string.notice_removal_all_cleared
    "REMOVAL_NOTHING_KEPT" -> R.string.notice_removal_nothing_kept
    "REMOVAL_UNREACHABLE" -> R.string.notice_removal_unreachable
    "REMOVAL_REFUSED" -> R.string.notice_removal_refused
    "REMOVAL_PART" -> R.string.notice_removal_part
    "FABRIC_KEPT" -> R.string.notice_fabric_kept
    "FABRIC_ABSENT" -> R.string.notice_fabric_absent
    "HANDOFF_COPIED" -> R.string.notice_handoff_copied
    "PAIRING_COPIED" -> R.string.notice_pairing_code_copied
    "MANUAL_COPIED" -> R.string.notice_manual_code_copied
    "PAIRING_SAVED" -> R.string.notice_pairing_saved
    "PAIRING_SAVE_FAILED" -> R.string.notice_pairing_save_failed
    "IMPORT_KEPT" -> R.string.notice_import_kept
    "IMPORT_HELD" -> R.string.notice_import_held
    "IMPORT_REFUSED" -> R.string.notice_import_refused
    "FORGET_NEEDS_ABANDONMENT" -> R.string.notice_forget_needs_abandonment
    "FORGET_ABANDONED" -> R.string.notice_forget_abandoned
    "FORGET_CLEAN" -> R.string.notice_forget_clean
    "FABRIC_CLAIM_DROPPED" -> R.string.notice_fabric_claim_dropped
    "ADDRESSES_COPIED" -> R.string.notice_addresses_copied
    "ADDRESSES_NONE" -> R.string.notice_addresses_none
    // A code with no sentence of its own is still an answer: the screen quotes it rather than staying silent, which
    // is what the audit's *unplanned* notice exists for.
    else -> R.string.notice_unplanned
}

@Composable
private fun noticeColour(severity: NoticeSeverity): Color = when (severity) {
    NoticeSeverity.NEUTRAL -> MaterialTheme.colorScheme.primary
    NoticeSeverity.WARNING -> MaterialTheme.colorScheme.tertiary
    NoticeSeverity.ERROR -> MaterialTheme.colorScheme.error
}

@Composable
private fun BusySpinner(tint: Color = Color.Unspecified) {
    CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp, color = tint)
}

/** A press whose consequence is not yet decided: the text states what the second press would accept. */
@Composable
private fun Confirmation(text: String, onAccept: () -> Unit, onDecline: () -> Unit) {
    // A `background` on the column leaves the words inside it keeping the screen's content colour; the container has
    // to carry its own, because this is a question drawn on a tinted panel.
    Surface(
        color = MaterialTheme.colorScheme.surfaceVariant,
        modifier = Modifier
            .fillMaxWidth()
            .padding(top = 4.dp),
    ) {
        Column {
            Text(text, style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(8.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.padding(start = 8.dp)) {
                Button(onClick = onAccept, modifier = Modifier.touchTarget()) {
                    Text(stringResource(R.string.action_remove_anyway))
                }
                TextButton(onClick = onDecline, modifier = Modifier.touchTarget()) {
                    Text(stringResource(R.string.action_keep_record))
                }
            }
        }
    }
}

/**
 * The fabric the window control acts on: this run's if it named one, else a record the hand-off points at, else a
 * lone record, else none. One card cannot show several, so the choice is [reopenTargetFor]'s rather than a second
 * opinion — the row and the window control have to act on the same device.
 */
private fun keptFabricFor(state: UiState, record: HandoffRecordView?): StoredFabric? =
    reopenTargetFor(state.success?.installedFabricId, record?.address, state.fabrics)

/** The record the *forget* exit has to act on, which is the same choice with no record in hand. */
private fun keptFabricForThisRun(state: UiState): StoredFabric? =
    keptFabricFor(state, state.handoff)

/** What the fabric count on this screen is allowed to say; see [fabricPresence]. */
internal enum class FabricPresence {
    HELD,
    ON_DEVICE,
    NONE_GONE,
    NONE_KEPT,
    ORPHAN,
    NONE_READ_BEFORE_INSTALL,
    UNREAD,
}

/**
 * What the absence of a fabric means, which is the only reason the count is not printed as a bare number: no Stage C
 * is owed if the device never had one, and none is owed either if the run staged without committing — but both read
 * as zero, and only the run's own step says which. [keptForThisRun] comes first because a finished Stage C leaves the
 * run's own readings on screen with the fabric already gone: a row that read those readings alone would go on offering
 * a removal of nothing. It is the fabric this card can act on, not the store's emptiness — a phone that commissioned
 * other devices keeps records of their fabrics, and those say nothing about whether this run still holds one.
 */
internal fun fabricPresence(
    keptForThisRun: Boolean,
    fabricsReadSince: Int?,
    installedThisRun: Boolean,
    removedThisSession: Boolean,
): FabricPresence = when {
    !keptForThisRun && removedThisSession -> FabricPresence.NONE_GONE
    !keptForThisRun && (fabricsReadSince ?: 0) > 0 -> FabricPresence.ORPHAN
    !keptForThisRun -> FabricPresence.NONE_KEPT
    fabricsReadSince == null -> FabricPresence.UNREAD
    fabricsReadSince > 0 -> if (installedThisRun) FabricPresence.HELD else FabricPresence.ON_DEVICE
    installedThisRun -> FabricPresence.NONE_READ_BEFORE_INSTALL
    else -> FabricPresence.NONE_GONE
}

private fun fabricPresenceLabel(presence: FabricPresence): Int = when (presence) {
    FabricPresence.HELD -> R.string.label_fabric_held
    FabricPresence.ON_DEVICE -> R.string.label_fabric_on_device
    FabricPresence.NONE_GONE -> R.string.label_fabric_off_device
    FabricPresence.NONE_KEPT -> R.string.label_fabric_none_kept
    FabricPresence.ORPHAN -> R.string.label_fabric_orphan
    FabricPresence.NONE_READ_BEFORE_INSTALL -> R.string.label_fabric_read_before_install
    FabricPresence.UNREAD -> R.string.note_fabric_unverified
}

/** Below this the reopen control appears: long enough to act on a window the user did not open themselves. */
private const val REOPEN_SOON_SECONDS = 120

/** The largest side this card will draw a symbol at, whatever width it is given. */
private val SYMBOL_MAX_SIDE = 240.dp
