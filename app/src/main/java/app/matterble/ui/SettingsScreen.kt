package app.matterble.ui

import app.matterble.BuildConfig
import app.matterble.R
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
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
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.colorResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import app.matterble.handoff.DiscoveredInstance
import app.matterble.handoff.HomeAssistantSettings
import app.matterble.handoff.MatterProbe
import app.matterble.handoff.hostOf
import app.matterble.handoff.isStillSettingUp
import app.matterble.handoff.preferredBaseUrl
import app.matterble.setup.SetupRow
import app.matterble.setup.SetupRowState

/**
 * The Settings tab: the two things this phone keeps between runs.
 *
 * The kept network is shown and edited here as its own draft, deliberately *not* the commissioning form's fields. The
 * form is a worksheet for one device; the kept set is what the next device loads. Folding the two together would mean
 * that looking at what is saved rewrites a passphrase a finger is part-way through typing, which is the one edit on
 * this screen nobody intended. *Revert* is the other direction: it discards what is typed here and puts back what the
 * file holds, which is the only answer to "wait, what was saved before I started changing things?".
 *
 * The second half is the hand-off server, and it is paired rather than filled in: the address is heard on the LAN the
 * same way the Wi-Fi name is, and the credential comes back from Home Assistant's own sign-in page. The address is
 * still checked when it is saved rather than when it is used, because a URL that lost its scheme is worth being told
 * about while the field is in front of you, minutes before a run would have tried to reach it.
 *
 * What is on top is the introduction's readings, and only while one of them is still open: the permission and radio
 * reading the introduction was built from is repeated here as sentences until it is answered, because a screen that
 * reports a gap a run would trip over is worth its space and a screen that reports a granted permission is not. One
 * control hands the introduction back, and the two halves below are the same two sections the introduction's editors
 * open, which is why this tab and that workflow cannot come to disagree about what the phone holds.
 */
@Composable
fun SettingsScreen(state: UiState, viewModel: MatterViewModel) {
    ScreenColumn(scroll = true) {
        ScreenTitle(stringResource(R.string.title_settings))
        BodyText(stringResource(R.string.body_settings))

        // A granted pair and a live radio are not news. The readings stand down until one of them is missing, which is
        // the only state where this block says something a finger can still act on.
        val bluetoothAnswered = state.setupRows.any {
            it.row == SetupRow.BLUETOOTH && it.state == SetupRowState.ANSWERED
        }
        if (!bluetoothAnswered) {
            Text(
                text = stringResource(R.string.header_setup_checklist),
                style = MaterialTheme.typography.labelLarge,
                modifier = Modifier.semantics { heading() },
            )
            SetupChecklistSummary(state)
        }
        OutlinedButton(onClick = viewModel::reopenIntroduction, modifier = Modifier.touchTarget()) {
            Text(stringResource(R.string.action_setup_again))
        }

        HorizontalDivider()
        NetworkFieldsSection(
            state = state,
            viewModel = viewModel,
            surface = NetworkSurface.KEPT_DRAFT,
            onImeAction = viewModel::saveSettingsCredentials,
        )

        HorizontalDivider()
        ServerDraftSection(state, viewModel)

        SupportText(stringResource(R.string.label_app_version, BuildConfig.VERSION_NAME))
    }
}


/**
 * The hand-off server as a pairing rather than as a form: one control that finds the instance, one that signs in to
 * it, and a card that says what the instance turned out to be.
 *
 * The fields this section used to hold are not shorter ones now — they are gone, because Home Assistant answers two
 * of them itself. It announces `_home-assistant._tcp.local.` on the LAN with a name, a uuid and a URL, which is the
 * address field heard rather than typed (the same reason the Wi-Fi row has chips instead of a blank), and it is an
 * OAuth server with a login page the person already knows the password to, which is the token field pressed rather
 * than transcribed. What is left under *More commissioning options* is that token, for the person who would rather
 * paste one off Home Assistant's own Security page than open a browser: the token is the whole of the routing
 * decision now, because a hand-off is an event fired over the socket the token pays for.
 *
 * Shared with the introduction's editor for the same reason the network draft is, and the controls that only a run can
 * answer for — *Send the last record* — stay here, where a record exists to send. The typed address never goes away:
 * an instance on a network with no working multicast, or an address behind a proxy path, is the case the browse
 * cannot reach, and a form that only works when discovery works is a form with two failure modes.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ServerDraftSection(state: UiState, viewModel: MatterViewModel) {
    // Reveal and disclosure state belong to whichever screen is holding the field, and to that visit to it.
    var tokenVisible by rememberSaveable { mutableStateOf(false) }
    var typingAddress by rememberSaveable { mutableStateOf(false) }
    var moreOptionsOpen by rememberSaveable { mutableStateOf(false) }
    val kept = state.handoffSettings
    val draft = state.handoffDraft
    val busy = state.handoffBusy

    Text(
        text = stringResource(R.string.header_home_assistant),
        style = MaterialTheme.typography.labelLarge,
        modifier = Modifier.semantics { heading() },
    )
    BodyText(handoffSectionProse(draft))

    // Signed in is the one line between a server this phone holds a credential for and an address it merely knows,
    // and the screen reads differently on either side of it: a paired instance is reported, a typed address is edited.
    if (kept.isSignedIn) {
        ConnectedInstanceCard(state, viewModel)
    } else {
        // A flowing row rather than a `Row`: two buttons on one line each get half the phone, which is where a label
        // that fits on its own comes to wrap inside its own control — and a label that wraps stops being a label.
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            // Browsing and stopping the browse are the same press read back, which is why one control carries both
            // labels rather than a second button appearing next to the first.
            Button(
                onClick = { if (state.discovering) viewModel.stopDiscovery() else viewModel.discoverInstances() },
                enabled = !busy,
                modifier = Modifier.touchTarget(),
            ) {
                Text(stringResource(if (state.discovering) R.string.action_ha_find_stop else R.string.action_ha_find))
            }
            OutlinedButton(onClick = { typingAddress = !typingAddress }, modifier = Modifier.touchTarget()) {
                Text(stringResource(R.string.action_ha_type))
            }
        }
        if (state.discovering) SupportText(stringResource(R.string.label_ha_discovering))
        // An empty browse answers at the foot of this section, under the control that got it: the answer is about the
        // network, not about the field, and typing an address was already offered in the same row as the browse.
        // The chip IS the sign-in: pressing one fills the draft with the address that instance announced and hands the
        // browser to its login page, so the pick and the credential are one act rather than a pick that then has to be
        // confirmed by a second control.
        LabeledChoiceChips(
            header = stringResource(R.string.header_ha_found),
            selected = draft.instanceUuid,
            choices = state.discovered.map { LabeledChoice(it.uuid, it.name.ifBlank { "${it.host}:${it.port}" }, it) },
            onPick = viewModel::beginSignIn,
        )
        ChosenInstanceNote(state.discovered.firstOrNull { it.uuid == draft.instanceUuid })
        // The address a person typed has to be visible to be corrected, so a draft that already holds one opens the
        // field without waiting for the press — a hidden field holding text is the one thing worse than a closed one.
        if (typingAddress || draft.serverUrl.isNotBlank()) {
            OutlinedTextField(
                value = draft.serverUrl,
                onValueChange = viewModel::onHandoffUrlChanged,
                label = { Text(stringResource(R.string.label_ha_url)) },
                placeholder = { Text(stringResource(R.string.hint_ha_url)) },
                singleLine = true,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, imeAction = ImeAction.Done),
                keyboardActions = KeyboardActions(onDone = { viewModel.signInToTypedAddress() }),
                isError = state.handoffNotice in URL_REFUSALS,
                supportingText = {
                    if (state.handoffNotice in URL_REFUSALS) {
                        state.handoffNotice?.let { ErrorText(handoffNoticeMessage(it) ?: stringResource(R.string.notice_unplanned)) }
                    }
                },
                modifier = Modifier.fillMaxWidth(),
            )
            Button(
                onClick = viewModel::signInToTypedAddress,
                enabled = !busy && draft.serverUrl.isNotBlank(),
                modifier = Modifier.touchTarget(),
            ) {
                Text(stringResource(R.string.action_ha_connect_typed))
            }
        }
    }

    // The leg as a state on this screen rather than as a service Android holds: the wait belongs to a browser this app
    // cannot see into, so the honest statement is what is being waited for, where the answer will land, and the one
    // thing the person can still do about it from here.
    state.signInLegUrl?.let { url ->
        SupportText(stringResource(R.string.body_signin_leg_waiting, url))
        TextButton(onClick = viewModel::giveUpSignIn, modifier = Modifier.touchTarget()) {
            Text(stringResource(R.string.action_give_up_signin))
        }
    }

    DisclosureHeader(
        label = stringResource(R.string.disclosure_more_options),
        summary = moreOptionsSummary(draft),
        open = moreOptionsOpen,
        onToggle = { moreOptionsOpen = !moreOptionsOpen },
    )
    if (moreOptionsOpen) {
        Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
            SecretField(
                value = draft.accessToken,
                onValueChange = viewModel::onHandoffTokenChanged,
                label = stringResource(R.string.label_ha_token),
                placeholder = { Text(stringResource(R.string.hint_ha_token)) },
                revealed = tokenVisible,
                onRevealChanged = { tokenVisible = it },
                imeAction = ImeAction.Done,
                onImeAction = viewModel::saveHandoffSettings,
            )
            handoffTargetSentence(draft)?.let { SupportText(it) }
            Button(onClick = viewModel::saveHandoffSettings, enabled = !busy, modifier = Modifier.touchTarget()) {
                Text(stringResource(R.string.action_save_server))
            }
        }
    }

    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        // Only the not-paired half of this section needs a *Forget*: a paired instance already has *Disconnect* on its
        // card, and the two are the same act — this app keeps nothing about a server that survives either press.
        if (kept.isConfigured && !kept.isSignedIn) {
            OutlinedButton(
                onClick = viewModel::forgetHandoffServer,
                enabled = !busy,
                modifier = Modifier.touchTarget(),
            ) {
                Text(stringResource(R.string.action_forget_server))
            }
        }
    }
    // Every answer this section's controls can produce, at the foot of the section where a press can be read against
    // the thing it answered: the audit found *Saved* sitting in the trail below the fold while the screen looked inert.
    // The two refusals the address field carries under itself are excluded, so the same answer cannot be printed twice.
    HandoffNoticeText(
        code = state.handoffNotice,
        detail = state.handoffDetail,
        shownOnField = URL_REFUSALS,
    )
}

/**
 * The paired instance, as four readings rather than as prose: that a credential is held, the host that credential is
 * spent against, the version that answered, and whether the Matter integration is loaded.
 *
 * The host rather than the announced name, because the address is the thing a person still checks or points a browser
 * at, and an instance that took a new lease is the same instance at a different one. Matter is read from the last
 * answer rather than believed: an instance without the integration is connected, useful for an event, and unable to
 * take the device, which is worth one line before a run rather than two minutes into one. *Test* is the press that
 * moves either reading on this card — the status question over HTTP and the Matter question over the socket — and so
 * is also the whole answer to *I have just installed the integration over there*.
 */
@Composable
private fun ConnectedInstanceCard(state: UiState, viewModel: MatterViewModel) {
    val kept = state.handoffSettings
    Surface(color = MaterialTheme.colorScheme.surfaceVariant, shape = MaterialTheme.shapes.medium, modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier.fillMaxWidth().padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Text(
                text = stringResource(R.string.card_ha_connected),
                style = MaterialTheme.typography.titleMedium,
                modifier = Modifier.semantics { heading() },
            )
            hostOf(kept.serverUrl).takeIf { it.isNotBlank() }?.let {
                SupportText(stringResource(R.string.card_ha_host, it))
            }
            kept.instanceVersion.takeIf { it.isNotBlank() }?.let {
                SupportText(stringResource(R.string.tag_ha_version, it))
            }
            SupportText(stringResource(matterProbeWord(kept.matter)))
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = viewModel::testHandoffServer, enabled = !state.handoffBusy, modifier = Modifier.touchTarget()) {
                    Text(stringResource(R.string.action_test_server))
                }
                OutlinedButton(onClick = viewModel::forgetHandoffServer, enabled = !state.handoffBusy, modifier = Modifier.touchTarget()) {
                    Text(stringResource(R.string.action_ha_disconnect))
                }
            }
            if (state.handoffTestOk) {
                // A refusal gets a sentence at the foot of the section, where the thing to act on can be named; a
                // success gets the one word it is owed, in the colour that says *worked*, and then fades.
                Text(
                    text = stringResource(R.string.notice_ha_test_ok),
                    style = MaterialTheme.typography.labelLarge,
                    color = colorResource(R.color.status_success),
                    modifier = Modifier.announcedChange(),
                )
            }
        }
    }
}

/** Whether the Matter integration is loaded, in the three words the three answers deserve — the third of which is
 * *nobody has asked*, which is not the same claim as *it is not there*. */
private fun matterProbeWord(probe: MatterProbe): Int = when (probe) {
    MatterProbe.PRESENT -> R.string.tag_ha_matter_yes
    MatterProbe.ABSENT -> R.string.tag_ha_matter_no
    MatterProbe.UNKNOWN -> R.string.tag_ha_matter_unknown
}

/**
 * One sentence about where a hand-off goes: the event this app fires, named rather than described as an address,
 * because the record goes onto the instance's own bus and not to a path on it. Null is a real answer too — with no
 * server named there is no route to describe, and *not yet* is worth a line less than a half-sentence about nothing.
 */
@Composable
fun handoffTargetSentence(settings: HomeAssistantSettings): String? =
    settings.handoffTarget?.let { stringResource(R.string.label_handoff_event, it) }

/**
 * The section's prose, read off whether this phone can hand anything over: with a token it is the sentence about the
 * event and the take that follows it, and without one the section says what a run does on its own. Narrating the first
 * to a phone that cannot fire anything is the audit's *prose that describes the wrong route*.
 */
@Composable
private fun handoffSectionProse(settings: HomeAssistantSettings): String =
    if (settings.canUseSocket) stringResource(R.string.body_ha_event) else stringResource(R.string.body_home_assistant)

/** What the closed disclosure holds, stated while it is shut: whether a token is kept, named by its existence and not
 * by its characters, because a closed group is exactly when a secret stays hidden and a line above a field has no
 * business revealing it. */
@Composable
private fun moreOptionsSummary(draft: HomeAssistantSettings): String =
    if (draft.accessToken.isNotBlank()) stringResource(R.string.tag_ha_token_kept) else stringResource(R.string.tag_ha_token_none)

/**
 * What the chosen instance is: the address a sign-in would be exchanged with — a uuid is an identity, and an exchange
 * still happens with some host on some port, which is the thing worth seeing under a name — and the truth about one
 * that announced version `0000.0.0`, which is a landing page rather than an instance and will refuse the sign-in for
 * the plain reason that nothing is installed to answer it yet.
 */
@Composable
private fun ChosenInstanceNote(instance: DiscoveredInstance?) {
    if (instance == null) return
    SupportText(instance.preferredBaseUrl())
    if (instance.isStillSettingUp) SupportText(stringResource(R.string.note_ha_still_setting_up))
}

/** One pick the app was handed rather than one a person typed: the words shown, and the answer pressing it gives back
 * to the caller — the instance behind it. */
private class LabeledChoice<T>(val id: String, val label: String, val value: T)

/**
 * A row of chips for a set this app heard somewhere — Home Assistant instances on the LAN — and
 * nothing else: the empty answer belongs to whichever control went and looked, and a pick of one is a statement about
 * what was found rather than a field to fill. The layout is deliberately the nearby-networks row's, because a person
 * who has used one has used all of them.
 */
@Composable
private fun <T> LabeledChoiceChips(
    header: String,
    selected: String,
    choices: List<LabeledChoice<T>>,
    onPick: (T) -> Unit,
) {
    if (choices.isEmpty()) return
    Text(text = header, style = MaterialTheme.typography.labelLarge, modifier = Modifier.semantics { heading() })
    LazyRow(
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        modifier = Modifier
            .fillMaxWidth()
            .selectableGroup(),
    ) {
        items(choices, key = { it.id }) { choice ->
            FilterChip(
                selected = selected == choice.id,
                onClick = { onPick(choice.value) },
                label = { Text(choice.label) },
                modifier = Modifier.touchTarget(),
            )
        }
    }
}

/** The refusals an address can be met with. The sentence reads under the address box, which is the thing it refuses,
 * and the field takes the colour; the section's own answer line skips these codes, so the refusal is said once and
 * said where the reader can act on it. */
private val URL_REFUSALS = setOf("HA_URL_MISSING", "HA_URL_SCHEME", "HA_URL_HOST", "HA_URL_SPACE")
