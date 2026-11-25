package app.matterble.ui

import app.matterble.R
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.HorizontalRule
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.res.colorResource
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import kotlin.math.roundToInt

/**
 * Steps 4 and 5 as one screen: how far the run has come, and what it left behind.
 *
 * The run and its ending were two screens over one state. The step the flow took from one to the other changed nothing
 * the state did not already carry — [UiState.success] is written in the same update that filled the ring in — and what
 * a screen swap cost was the thread a person was following: the ring said *this run is doing these things*, the next
 * screen was about the same run under a different heading, and the figure that had been the largest thing on the phone
 * vanished on the one event it existed to describe. So the ending is content here and not navigation, and [UiStep]
 * stops at this screen.
 *
 * What the ring is asked changes when the run stops, and the screen follows that rather than one rule about keeping
 * the indicator. While a run is on the wire the arc answers *how much of this plan is left*, and a failure keeps the
 * arc frozen at the step it stopped on because where a run stopped is the first fact about it. Once a run has ended
 * the arc has nothing left to measure, and the ending's own name — [finishTitle], the state README §"Usage" insists
 * on — says what happened better than a full circle does. So the ring is drawn at an ending only where the ending
 * leaves nothing to do here: the arc retires behind the pairing code wherever that code is the one artefact somebody
 * has to carry off this screen, because the code's own size cap (`SYMBOL_MAX_SIDE`, see
 * [RunCompletionSection]) and a 300 dp ring are competing for the same fold.
 *
 * Four readings of the same arc, and one component drawn to all of them: a partial arc is a run still moving, a full
 * arc under a check is an ending that left the device operational, a full arc under a dash is an ending the device
 * left a wait in — and the arc's colour is a statement of its own, [RingTone] decided by [ringTone]: the scheme's own
 * error where the run halted on an answer it did not want, and the palette's fixed green where the device is sitting
 * on a fabric that works. The green is a colour resource rather than a scheme slot for the reason
 * [app.matterble.R.color.status_success] records — Material3 1.4.0 ships no `success` token, this app's whole scheme is
 * built from the wallpaper, and `primary` is the colour of the button under the ring, which would make a good answer
 * look like part of a control. Red is a slot, because the failure card beside the arc is painted from `error` already
 * and an arc that disagreed with the card next to it would be the screen contradicting itself.
 *
 * Neither channel is alone in saying anything: the glyph carries the shape of the answer, the named ending under it
 * carries the words, and the ring's own description stays the step count, so a tone somebody cannot see — or a colour
 * reader that never renders one — loses no fact that the sentence above it does not also state.
 *
 * The one affordance that leaves the device waiting is not offered here. Mid-run a stop can only abandon this phone's
 * work — the device keeps the wait it was armed with either way — so the choice that actually ends that wait sits with
 * the ending, where it can be honoured, and the stop button says plainly what it does instead.
 */
@Composable
fun CommissioningScreen(state: UiState, viewModel: MatterViewModel) {
    val haptics = LocalHapticFeedback.current
    val focus = LocalFocusManager.current
    // Whether the run has ended, and whether its ending still owes a press or an artefact to the person using it.
    // Read at the top rather than inside the column: the ring's place, the block's exposure and the dialog host at
    // the bottom of this function all answer to these three, and a reading taken twice is a rule stated twice.
    val ended = state.success != null
    val owed = ended && endingOwesAction(state)
    val endingOnScreen = ended || state.handoff != null
    EndingClock(viewModel, endingOnScreen)

    // The arc's paint, decided once at the top: the ring and the heading's glyph are drawn from this one reading, so
    // the colour a tone gives cannot disagree with the shape a verdict gives halfway through a frame.
    val paint = ringColor(ringTone(state))

    // Scrolls: at a large font scale the failure card and its two buttons would otherwise be pushed off a screen
    // with nothing to scroll, which is the one moment a person has to reach them.
    ScreenColumn(scroll = true) {
        ScreenTitle(stringResource(R.string.title_progress))
        // The instruction is about a run under way. An ending has nothing left to keep open, and a screen that still
        // asks to be watched after the device has answered is a screen that has not read its own state.
        if (state.provisioning) BodyText(stringResource(R.string.body_progress_hint))

        // The ring, and the step it is standing on. No progress is no ring: a record reached without a run — drive
        // mode's render leg, or a pasted fabric record — has no plan to draw an arc against, and a full circle over it
        // would claim a run this phone never watched.
        state.progress?.let { progress ->
            if (!owed) {
                val doneLabel = stringResource(R.string.label_steps_done, progress.completedCount, progress.planned.size)
                RunProgressRing(progress = progress, valueLabel = doneLabel, verdict = endingRingOf(state), color = paint)
                if (!ended) {
                    progress.current?.let { step ->
                        Text(
                            text = stringResource(commissioningStepLabel(step)),
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Medium,
                            modifier = Modifier.announcedChange(),
                        )
                    }
                    Text(
                        text = doneLabel,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.announcedChange(),
                    )
                }
            }
        }

        if (state.provisioning) {
            OutlinedButton(onClick = viewModel::cancelProvisioning, modifier = Modifier.touchTarget()) {
                Text(stringResource(R.string.action_stop_run))
            }
            Text(
                stringResource(R.string.hint_stop_run),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }

        state.error?.let { message ->
            // The container has to be the card's own: a `background` modifier draws behind the card's opaque
            // surface, so the failure reads as an ordinary card and its text keeps the wrong content pairing.
            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(
                    containerColor = MaterialTheme.colorScheme.errorContainer,
                    contentColor = MaterialTheme.colorScheme.onErrorContainer,
                ),
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text(stringResource(R.string.title_failed), style = MaterialTheme.typography.titleMedium)
                    // One sentence, the run's own. The device's raw status name and its driver's numeric value are on
                    // the trail, not appended to this string: the card used to carry the same clause as a question, a
                    // quotation and a certainty at once, with the hex between two of them, because the run built its
                    // failure message by concatenating what the device reported onto what it had just said.
                    Text(message, style = MaterialTheme.typography.bodyMedium)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        // A failure that happened at the network steps is a thing to correct, not a thing to repeat:
                        // the form that holds the credential is one press away, and without that press the only way
                        // out of a wrong passphrase is a retry that fails on it again.
                        if (state.progress?.current in NETWORK_STEPS) {
                            Button(onClick = viewModel::editNetworkFromProgress, modifier = Modifier.touchTarget()) {
                                Text(stringResource(R.string.action_fix_network))
                            }
                        }
                        Button(onClick = viewModel::startProvisioning, modifier = Modifier.touchTarget()) {
                            Text(stringResource(R.string.action_retry))
                        }
                        OutlinedButton(onClick = viewModel::backToScanFromProgress, modifier = Modifier.touchTarget()) {
                            Text(stringResource(R.string.action_back_scan))
                        }
                    }
                }
            }
        }

        if (endingOnScreen) {
            // The ending is named before it is detailed, and named in the state's own words. This is the line the run
            // arrives at, and it is read out when it appears: the ending of a commissioning run is often noticed by
            // ear first, because the phone is in a hand and the device is across the room.
            EndingHeading(state, endingRingOf(state), paint)
            BodyText(stringResource(finishNote(state)))
            if (owed) {
                // Something here is still to be done — a code to hand over, a window to open again, a fabric to take
                // back — so the facts are on the screen and not behind a press, and the ring gave up its space to them.
                RunCompletionSection(state, viewModel)
            } else {
                // Nothing is owed, so the details are the run's own record and one press deep. The disclosure keeps
                // the exits above the fold, which is the trade this screen makes on purpose.
                var revealed by rememberSaveable { mutableStateOf(false) }
                DisclosureHeader(
                    label = stringResource(R.string.header_run_left_behind),
                    summary = null,
                    open = revealed,
                    onToggle = { revealed = !revealed },
                )
                if (revealed) RunCompletionSection(state, viewModel)
            }
            RunExits(viewModel, haptics, state)
        }
    }

    if (endingOnScreen) ConfirmationDialogs(state, viewModel, focus)
}

/**
 * Whether the ending this screen has arrived at still owes a press or an artefact to the person using it.
 *
 * The distinction is what decides the screen's layout, and it is not the same question as *was the run successful*:
 * every committed ending here is a success, and half of them still leave something to do. An ending that owes
 * something puts its rows on the screen, because a pairing code behind a disclosure is a code that has to be
 * remembered rather than scanned; an ending that owes nothing puts one line there instead, because what it left is a
 * receipt. The three staged endings owe no press here for the reason their own notes state — what is left is a wait
 * the device owns, and the next move costs a press of the device's pairing button rather than of this screen.
 *
 * Only asked once a run has ended: asked of a state with no run behind it, [UiState.finishState] answers with the
 * staged give-up row whatever the truth, because that is what an absence falls through to.
 */
internal fun endingOwesAction(state: UiState): Boolean = when (state.finishState) {
    FinishState.COMMITTED_WINDOW_OPEN -> true
    FinishState.COMMITTED_WINDOW_LAPSED -> true
    FinishState.COMMITTED_NO_WINDOW -> true
    FinishState.REMOVAL_OWED -> true
    FinishState.COMMITTED_WITHOUT_KEYS -> true
    FinishState.CLEANED_UP,
    FinishState.STAGED_AND_HELD,
    FinishState.STAGED_AND_GIVEN_UP,
    FinishState.STAGED_CLOSE_REFUSED,
    -> false
}

/** How an arc is drawn once it stops moving: still a figure, or ended, or ended with the device left holding a wait. */
internal enum class EndingRing {
    /** The run is on the wire or stopped short of its plan: the arc is its figure and the percentage its own digits. */
    PARTIAL,

    /** An ending that left nothing owed here, drawn full and under a check. */
    DONE,

    /**
     * `STAGED_CLOSE_REFUSED`: the run finished and the device refused the close, so the staged network and the armed
     * fail-safe both stand until that timer expires and the unit is claimable by nobody until then. Ended is true and
     * clean is not, so the centre carries a dash rather than a check.
     */
    BLOCKED,
}

/**
 * Which of those this state is. A run that has not ended has not earned a verdict yet, which is why a failure and a
 * run still moving share the first case: the arc under both is the plan's own figure, and the sentence underneath is
 * what says which of the two happened.
 */
internal fun endingRingOf(state: UiState): EndingRing = when {
    state.success == null -> EndingRing.PARTIAL
    state.finishState == FinishState.STAGED_CLOSE_REFUSED -> EndingRing.BLOCKED
    else -> EndingRing.DONE
}

/**
 * What the arc is painted for: what the run left the device sitting on, which is a different question from how far
 * along the run looked. Four answers because four are being given, and a single colour cannot carry all of them
 * without the sentence underneath having to contradict it.
 */
internal enum class RingTone {
    /** The run is on the wire, so the arc is a figure and the scheme's accent is what a figure is drawn in. */
    RUNNING,

    /**
     * The run halted on an answer it did not want and has no ending to fall back on. The arc keeps its digits — where a
     * run stopped is the first fact about it — and takes the colour of the failure card beneath it.
     */
    FAULT,

    /** The device is left operational on a fabric this run installed, whatever else the ending still owes. */
    SUCCESS,

    /**
     * Ended with neither answer: nothing was committed, so the device stands on a staged network and somebody else's
     * timer, or the record on this screen was never this phone's run at all. Neither is a fault, so neither is red.
     */
    RESTING,
}

/**
 * Which of those the state is. An ending outranks a failure sentence where both are on the screen: a run that
 * committed the device and then failed to give its own fabric back leaves a device that works behind it, and the red
 * in that case belongs to the row about the fabric rather than to the whole screen.
 *
 * The three staged endings and a record reached without a run are the resting case for the same reason in both
 * directions: painting them green would thank this phone for a device it left on somebody else's timer, and painting
 * them red would blame it for an answer the device never gave.
 */
internal fun ringTone(state: UiState): RingTone = when {
    state.provisioning -> RingTone.RUNNING
    state.success == null && state.error != null -> RingTone.FAULT
    state.success == null -> RingTone.RESTING
    state.finishState in COMMITTED_ENDINGS -> RingTone.SUCCESS
    else -> RingTone.RESTING
}

/** The endings where the device was left commissioned, which is the only thing this screen can call a success. */
private val COMMITTED_ENDINGS = setOf(
    FinishState.COMMITTED_WINDOW_OPEN,
    FinishState.COMMITTED_WINDOW_LAPSED,
    FinishState.COMMITTED_NO_WINDOW,
    FinishState.REMOVAL_OWED,
    FinishState.COMMITTED_WITHOUT_KEYS,
    FinishState.CLEANED_UP,
)

/**
 * The ending's name, with the same glyph that stood in the middle of the ring where the ring retired. The shape is the
 * continuity, not the circle: an ending always carries it, and only an ending with nothing owed carries it as an arc.
 * It is also the first thing said aloud, which is why the announcement rides this line and not the rows under it — a
 * whole card read out at once on a screen somebody is already scrolling is a card they stop listening to.
 */
@Composable
private fun EndingHeading(state: UiState, verdict: EndingRing, color: Color) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Icon(
            imageVector = endingGlyph(verdict),
            // Decorative, because the ring already carries the step count as its description and this line names the
            // state: a described glyph would have a screen reader say the ending a third time.
            contentDescription = null,
            tint = color,
            modifier = Modifier.size(24.dp).padding(end = 4.dp),
        )
        Text(
            text = stringResource(finishTitle(state)),
            style = MaterialTheme.typography.titleLarge,
            fontWeight = FontWeight.SemiBold,
            modifier = Modifier.semantics { heading() }.announcedChange(),
        )
    }
}

/** The shape an ending is drawn with: what a run that finished leaves behind is a check, and what the device left a
 *  wait in is a dash. A partial arc is still a figure and carries neither, and a heading only ever stands under an
 *  ended run, so the first case is the ring's digits and nothing else. */
private fun endingGlyph(verdict: EndingRing): ImageVector =
    if (verdict == EndingRing.BLOCKED) Icons.Filled.HorizontalRule else Icons.Filled.Check

/**
 * The tone as paint. A green has to be a resource and not a slot, and a red does not: see this file's header for why
 * the two are treated differently, and [SettingsScreen]'s `Matter integration: yes` for the other place that green is
 * spent — it is the palette's one status colour, and it is spent on an answer rather than on a figure.
 */
@Composable
private fun ringColor(tone: RingTone): Color = when (tone) {
    RingTone.RUNNING -> MaterialTheme.colorScheme.primary
    RingTone.FAULT -> MaterialTheme.colorScheme.error
    RingTone.SUCCESS -> colorResource(R.color.status_success)
    RingTone.RESTING -> MaterialTheme.colorScheme.onSurfaceVariant
}

/**
 * The screen owns the one-second clock only while an ending is on it. A window lapsing is the device's act, and a
 * screen that cannot notice it keeps saying *open* about a device that stopped meaning it minutes ago — while a ticker
 * running on a screen that shows no deadline is a wake-up nobody asked for.
 */
@Composable
private fun EndingClock(viewModel: MatterViewModel, running: Boolean) {
    DisposableEffect(running) {
        if (running) viewModel.startClock()
        onDispose { viewModel.stopClock() }
    }
}

/**
 * How far the run has come, drawn as a ring — the largest thing on this screen while a run is on the wire, on
 * purpose. The question this screen is asked while a device is being commissioned is how much of the run is left, and
 * a figure small enough to be read as decoration is one a person looks at once and then stops trusting.
 *
 * The arc is drawn against this run's own plan: [RunProgress.fraction] counts the steps it *finished* out of the ones
 * it intended to walk, so a run that never meant to commit fills its own shorter ring instead of sitting at
 * three-quarters of the eleven-step one it was never going to finish, and a run standing on its last planned step is
 * one step short of full. The sweep animates because the figure moves in jumps of one step at a time and a ring that
 * snaps from one to the next reads as a redraw rather than as progress. The digits in the middle are the figure the
 * sweep is settling on and never the frame being drawn, and the spoken announcement stays on the count underneath —
 * a screen reader says that steps are done, not that a number is moving.
 *
 * An ended run's ring holds no digits: [Running] is what a percentage says about a run that will do nothing further,
 * so the centre states the ending instead — a check, or a dash where the device kept the transaction. The sweep to
 * full still happens, because the last step closing is the moment the person was watching for.
 */
@Composable
private fun RunProgressRing(progress: RunProgress, valueLabel: String, verdict: EndingRing, color: Color) {
    BoxWithConstraints(modifier = Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
        // As wide as the screen allows, capped where a hand would cover it: the ring is to fill a phone without
        // becoming a billboard on a tablet. The stroke is stated against the diameter so a small ring is not drawn
        // with the same heavy band as a large one.
        val diameter = (maxWidth * 0.78f).coerceIn(160.dp, 300.dp)
        val sweep = animateFloatAsState(
            targetValue = progress.fraction,
            animationSpec = tween(durationMillis = 700, easing = FastOutSlowInEasing),
            label = "commissioning run progress",
        )
        CircularProgressIndicator(
            progress = { sweep.value },
            modifier = Modifier
                .size(diameter)
                .semantics { contentDescription = valueLabel },
            color = color,
            strokeWidth = diameter / 10,
        )
        if (verdict == EndingRing.PARTIAL) {
            Text(
                text = stringResource(R.string.label_progress_percent, (progress.fraction * 100).roundToInt()),
                style = MaterialTheme.typography.displaySmall,
                fontWeight = FontWeight.SemiBold,
            )
        } else {
            Icon(
                imageVector = endingGlyph(verdict),
                contentDescription = null,
                tint = color,
                modifier = Modifier.size(diameter / 3),
            )
        }
    }
}

/** The steps whose failure is a statement about the network, and not about the wire or the server. */
private val NETWORK_STEPS = setOf(
    CommissioningStep.SCANNING_NETWORKS,
    CommissioningStep.SENDING_CREDENTIALS,
    CommissioningStep.JOINING_NETWORK,
)
