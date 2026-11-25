package app.matterble.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.KeyboardArrowDown
import androidx.compose.material.icons.filled.KeyboardArrowUp
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.Button
import androidx.compose.material3.TextButton
import androidx.compose.material3.Checkbox
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import app.matterble.R
import app.matterble.wifi.WifiPrefill

@Composable
fun ScreenColumn(scroll: Boolean = false, content: @Composable ColumnScope.() -> Unit) {
    // Edge-to-edge is not opt-out from API 35 on, so every screen has to clear the system bars itself: the safe-drawing
    // insets cover the status bar, the navigation bar, any cutout and the keyboard, and they are applied outside the
    // content padding so neither is doubled. What the tab bar already pads for is consumed upstream, in
    // [app.matterble.ui.RootScreen], rather than subtracted here a second time.
    val base = Modifier
        .fillMaxSize()
        .safeDrawingPadding()
        .padding(20.dp)
    Column(
        modifier = if (scroll) base.verticalScroll(rememberScrollState()) else base,
        verticalArrangement = Arrangement.spacedBy(14.dp),
        content = content,
    )
}

/**
 * A screen heading. Passing an [onBack] is what puts the arrow beside it: a screen either returns somewhere or it
 * does not, and no screen ever asked for the arrow without a destination to go back to, which is the case the second
 * flag used to guard against.
 */
@Composable
fun ScreenTitle(text: String, onBack: (() -> Unit)? = null) {
    if (onBack == null) {
        Text(
            text = text,
            style = MaterialTheme.typography.headlineSmall,
            fontWeight = FontWeight.SemiBold,
            modifier = Modifier.semantics { heading() },
        )
        return
    }
    Row(verticalAlignment = Alignment.CenterVertically) {
        IconButton(onClick = onBack) {
            Icon(
                imageVector = Icons.AutoMirrored.Filled.ArrowBack,
                contentDescription = stringResource(R.string.desc_back),
            )
        }
        Text(
            text = text,
            style = MaterialTheme.typography.headlineSmall,
            fontWeight = FontWeight.SemiBold,
            modifier = Modifier.semantics { heading() },
        )
    }
}

@Composable
fun BodyText(text: String) {
    Text(
        text = text,
        style = MaterialTheme.typography.bodyMedium,
        modifier = Modifier.fillMaxWidth(),
    )
}

/** One secondary line: a note, an explanation, a fact about the row above it. Screens that each hold
 * their own copy of this widget drift apart in size and colour for no reason a reader can see. A caller that
 * cannot spare the height caps the line count itself, so the cap says what the layout decided. */
@Composable
fun SupportText(
    text: String,
    maxLines: Int = Int.MAX_VALUE,
    overflow: TextOverflow = TextOverflow.Clip,
) {
    Text(
        text = text,
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        maxLines = maxLines,
        overflow = overflow,
        modifier = Modifier.fillMaxWidth(),
    )
}

/**
 * One refusal, stated on the field or the control it refuses — and read out loud when it arrives, because a refusal
 * answers a press made a moment ago rather than something the reader has to go looking for.
 */
@Composable
fun ErrorText(text: String) {
    Text(
        text = text,
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.error,
        modifier = Modifier.announcedChange(),
    )
}

/**
 * A stop that one tap can clear: what is missing, why it matters here, and the control that resolves
 * it. The scan uses this for both a permission refusal and an adapter that is off, because each is
 * recoverable in one press, and the press belongs on the message rather than somewhere down the page.
 */
@Composable
fun RationaleCard(titleRes: Int, bodyRes: Int, actionLabelRes: Int, onAct: () -> Unit) {
    Surface(color = MaterialTheme.colorScheme.surfaceVariant, shape = MaterialTheme.shapes.medium) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Text(stringResource(titleRes), style = MaterialTheme.typography.titleMedium)
            Text(stringResource(bodyRes), style = MaterialTheme.typography.bodyMedium)
            Button(onClick = onAct, modifier = Modifier.touchTarget()) { Text(stringResource(actionLabelRes)) }
        }
    }
}

/**
 * A secret entry field with its own reveal switch: a password, a token, whatever must not be shoulder-surfed
 * but may be checked while it is typed. The reveal state belongs to the screen holding the field — it is a
 * display choice and not a fact about the run — so this owns none of it, and the control leaves composition
 * along with the form that asked for it rather than nursing a state nothing reads once the form has gone.
 */
@Composable
fun SecretField(
    value: String,
    onValueChange: (String) -> Unit,
    label: String,
    revealed: Boolean,
    onRevealChanged: (Boolean) -> Unit,
    isError: Boolean = false,
    imeAction: ImeAction = ImeAction.Default,
    onImeAction: () -> Unit = {},
    placeholder: @Composable () -> Unit = {},
    supportingText: @Composable () -> Unit = {},
) {
    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        label = { Text(label) },
        placeholder = placeholder,
        singleLine = true,
        visualTransformation = if (revealed) VisualTransformation.None else PasswordVisualTransformation(),
        // A revealed secret typed into a password IME loses suggestions and correction for no reason: the field is
        // showing plaintext by the reader's own choice, so the keyboard has to behave as though it is.
        keyboardOptions = KeyboardOptions(
            keyboardType = if (revealed) KeyboardType.Text else KeyboardType.Password,
            imeAction = imeAction,
        ),
        keyboardActions = KeyboardActions(onNext = { onImeAction() }, onGo = { onImeAction() }, onDone = { onImeAction() }),
        trailingIcon = {
            IconButton(onClick = { onRevealChanged(!revealed) }) {
                Icon(
                    imageVector = if (revealed) Icons.Default.VisibilityOff else Icons.Default.Visibility,
                    contentDescription = stringResource(
                        if (revealed) R.string.action_hide_password else R.string.action_show_password,
                    ),
                )
            }
        },
        isError = isError,
        supportingText = supportingText,
        modifier = Modifier.fillMaxWidth(),
    )
}

/**
 * What the last thing asked of the kept credential answered, shown beside the buttons that asked it — refusals
 * included, because the refusal line at the foot of a scrolling screen is nowhere near a finger that has just
 * pressed *Save form*. A refusal wears the error colour and a success is plain text, because the sentence says what
 * the store did and `tertiary` at this size is not owed its contrast against a tinted container. Both are answers
 * about the store, and neither is a refusal of the run, whose own ones stay below the fields.
 */
@Composable
fun CredentialStoreOutcome(code: String?) {
    val message = when (code) {
        "LOADED" -> stringResource(R.string.notice_stored_loaded)
        "SAVED" -> stringResource(R.string.notice_stored_saved)
        "REPLACED" -> stringResource(R.string.notice_stored_replaced)
        "STORE_EMPTY" -> stringResource(R.string.error_stored_empty)
        "STORE_NAME_MISSING" -> stringResource(R.string.error_ssid_missing)
        "STORE_PASSPHRASE_LENGTH" -> stringResource(R.string.error_passphrase_length)
        "STORE_FORGOT" -> stringResource(R.string.notice_stored_forgotten)
        // The question the first press asks is not a refusal, so it stays out of [STORE_REFUSALS] and reads plain.
        "STORE_FORGET_OWE" -> stringResource(R.string.notice_store_forget_owe)
        else -> null
    }
    val refused = code in STORE_REFUSALS
    if (message == null) return
    Text(
        text = message,
        style = MaterialTheme.typography.bodySmall,
        color = if (refused) MaterialTheme.colorScheme.error else Color.Unspecified,
        modifier = Modifier.announcedChange(),
    )
}

/** The answers that mean *the store refused*, as against *the store did it*: one is red, the other is not. */
private val STORE_REFUSALS = setOf("STORE_EMPTY", "STORE_NAME_MISSING", "STORE_PASSPHRASE_LENGTH")

/**
 * What the last camera scan answered, beside the control that asked. One widget because the act is one and both
 * network surfaces draw it — the run's form and the kept-network draft. A fill names which of its three outcomes
 * this was (a code that carried a password, a code that says the network wants none, a code that named a secured
 * network and carried no key) and a refusal says what the payload was not; a 802.1X code is nobody's business here,
 * because that warning is about the name and the name's own field already carries it. A fill is a fact in plain
 * text and a refusal the error colour, exactly as the answers about the kept credential are, and either is announced
 * because it arrives after the press that asked for it.
 */
@Composable
fun WifiQrOutcome(code: String?) {
    val message = when (code) {
        "QR_FILLED" -> stringResource(R.string.notice_qr_filled)
        "QR_FILLED_OPEN" -> stringResource(R.string.notice_qr_filled_open)
        "QR_FILLED_WITHOUT_PASSWORD" -> stringResource(R.string.notice_qr_filled_without_password)
        "QR_NOT_NETWORK" -> stringResource(R.string.error_qr_not_network)
        "QR_NO_NAME" -> stringResource(R.string.error_qr_no_name)
        "QR_NAME_TOO_LONG" -> stringResource(R.string.error_qr_name_too_long)
        else -> null
    }
    if (message == null) return
    Text(
        text = message,
        style = MaterialTheme.typography.bodySmall,
        color = if (code in QR_REFUSALS) MaterialTheme.colorScheme.error else Color.Unspecified,
        modifier = Modifier.announcedChange(),
    )
}

/** The scan answers that mean *the code refused*, as against *the code filled the form*. */
private val QR_REFUSALS = setOf("QR_NOT_NETWORK", "QR_NO_NAME", "QR_NAME_TOO_LONG")

/**
 * What a *Nearby networks* press says when it comes back with nothing, one sentence per reason this phone gave. Four
 * sentences rather than the one this replaced because the refusals ask different things of the person reading them:
 * a grant to go and allow, a minute to wait before pressing again, a network name to type. The token is the reason
 * ([app.matterble.scan.noticeToken]) and it travels in whichever notice slot the surface that asked owns, so the
 * refusal of the run's form stays on the form and the refusal of the draft stays on the draft. The picker itself says
 * nothing either way, because an empty chip row is invisible by design and a sentence about no names beside a row of
 * names would contradict the row.
 */
@Composable
fun NearbyScanOutcome(notice: String?) {
    val message = when (notice) {
        "NEARBY_PERMISSION_DENIED" -> stringResource(R.string.error_nearby_permission_denied)
        "NEARBY_SCAN_REFUSED" -> stringResource(R.string.error_nearby_scan_refused)
        "NEARBY_SCAN_SILENT" -> stringResource(R.string.error_nearby_scan_silent)
        "NEARBY_NO_LISTING" -> stringResource(R.string.error_nearby_no_listing)
        else -> null
    }
    if (message == null) return
    ErrorText(message)
}

/**
 * The question a *Use current network* press asks when the field already holds a different name: both names, in the
 * words the person used, and the two answers. It is one composable with two callers because the run's worksheet and
 * the kept draft are two fields with the same thing at stake, and a prompt worded differently on either is a prompt
 * that teaches nothing.
 */
@Composable
fun UseCurrentPrompt(pending: PendingUseCurrent?, onConfirm: () -> Unit, onDismiss: () -> Unit) {
    if (pending == null) return
    // A panel rather than a dialog: the field it is about is behind it, and a person deciding between two names
    // has to be able to see the one they are keeping.
    Surface(
        color = MaterialTheme.colorScheme.surfaceVariant,
        modifier = Modifier
            .fillMaxWidth()
            .padding(top = 4.dp),
    ) {
        Column {
            Text(
                text = stringResource(R.string.prompt_use_current, pending.typed, pending.current),
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.padding(8.dp),
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.padding(start = 8.dp)) {
                Button(onClick = onConfirm, modifier = Modifier.touchTarget()) {
                    Text(stringResource(R.string.action_use_it_anyway))
                }
                TextButton(onClick = onDismiss, modifier = Modifier.touchTarget()) {
                    Text(stringResource(R.string.action_keep_typed))
                }
            }
        }
    }
}

/**
 * The names Android reported, offered as a row of chips, and nothing else: the empty answer belongs to whichever
 * surface asked — one reports it on the run's worksheet, the other on the settings draft — while the picker itself is
 * one layout with two callers. A second copy of a helper like this is how a form ends up with two pickers that
 * scroll differently, so the form's and the draft's both come through here.
 *
 * The selection is the name the caller is holding rather than a security choice, because the scan says what a
 * network advertises and nothing about what the person holds for it.
 */
@Composable
fun NearbyNetworkChips(selectedSsid: String, networks: List<WifiPrefill.NetworkEntry>, onPick: (WifiPrefill.NetworkEntry) -> Unit) {
    if (networks.isEmpty()) return
    Text(
        text = stringResource(R.string.header_nearby),
        style = MaterialTheme.typography.labelLarge,
        modifier = Modifier.semantics { heading() },
    )
    LazyRow(
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        modifier = Modifier
            .fillMaxWidth()
            .selectableGroup(),
    ) {
        items(networks, key = { it.ssid }) { entry ->
            FilterChip(
                selected = selectedSsid == entry.ssid,
                onClick = { onPick(entry) },
                label = { Text(entry.ssid) },
                modifier = Modifier.touchTarget(),
            )
        }
    }
}

/**
 * A checkbox with its label on the same line and the whole line as the touch target, plus the explanation a choice
 * sometimes owes: a checkbox that needs a sentence still needs a box, and the sentence belongs under the thing it
 * explains. Two screens ask this app's questions with a checkbox — the run's form and the settings that hold the same
 * answer — and a control that only exists inside one of them gets retyped into the other with a different hit target.
 *
 * A row drawn [enabled] = false is the answer a screen already holds and the person does not get to change: the line
 * greys, the press does nothing, and accessibility says so rather than offering a control that refuses to move. That
 * is a different thing from a hidden row, which would leave the screen silent about a decision it has already made.
 */
@Composable
fun CheckboxRow(
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    label: String,
    supporting: String? = null,
    enabled: Boolean = true,
) {
    Column {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .toggleable(
                    value = checked,
                    enabled = enabled,
                    role = Role.Checkbox,
                    onValueChange = onCheckedChange,
                )
                // The line is one control, and a control has to be able to say its own name: `toggleable` carries the
                // role and the checked state, but the label beside it is a separate node, so a screen reader landing
                // on the row announced *checkbox, not checked* with nothing to say what was being checked.
                .semantics { contentDescription = label },
            verticalAlignment = Alignment.CenterVertically,
        ) {
            // The box is the state, not a second control: a `Checkbox` that still handles its own clicks puts two
            // focusable toggles on one line, which TalkBack announces twice over with two activation paths.
            Checkbox(checked = checked, onCheckedChange = null, enabled = enabled)
            Text(
                text = label,
                style = MaterialTheme.typography.bodyMedium,
                // A disabled label goes to the muted ink rather than the row's own: the grey has to be readable as
                // *not yours* at a glance, which an alpha fade over the same colour does not say on a dark theme.
                color = if (enabled) Color.Unspecified else MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        if (supporting != null) SupportText(supporting)
    }
}

/**
 * The header of a group of controls worth showing only to somebody who wants them, drawn so the closed group still
 * answers the question that decides whether to open it: a disclosure whose header says nothing is a drawer, and one
 * that states what it holds needs no opening to tell a person whether anything is set in it. Both disclosures this
 * app has — the regulatory pair on the run's form, and the hand-off routing behind the server — draw through here so
 * the open and closed halves cannot come to look like two different features.
 */
@Composable
fun DisclosureHeader(
    label: String,
    summary: String?,
    open: Boolean,
    onToggle: () -> Unit,
) {
    val openState = stringResource(if (open) R.string.state_expanded else R.string.state_collapsed)
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .touchTarget()
            .clickable(role = Role.Button) { onToggle() }
            // The chevron is decorative, so the open/closed answer has to travel as state or the disclosure is a
            // drawer to a screen-reader user: pressing it says nothing about what it just did.
            .semantics { stateDescription = openState },
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(label, style = MaterialTheme.typography.labelLarge)
            if (summary != null) SupportText(summary)
        }
        Icon(
            imageVector = if (open) Icons.Filled.KeyboardArrowUp else Icons.Filled.KeyboardArrowDown,
            contentDescription = null,
        )
    }
}

/**
 * TalkBack reads a change inside this node out loud, wherever the focus happens to be. The notices this app draws
 * are answers to a press that already happened — a save, a scan, a decode — so without this they arrive as a silent
 * repaint on a screen a screen-reader user has already moved away from.
 */
internal fun Modifier.announcedChange(): Modifier = semantics { liveRegion = LiveRegionMode.Polite }

/**
 * Material 3's `Button` and `FilterChip` lay out at 40dp and 32dp tall and — unlike `IconButton` and `Checkbox` —
 * never expand themselves to the 48dp touch target Android expects, so every press here would otherwise fail an
 * Accessibility Scanner sweep for the same reason. The decoration grows the hit area and leaves the drawn control at
 * its own size, so nothing about the layout gets visually bigger.
 */
internal fun Modifier.touchTarget(): Modifier = minimumInteractiveComponentSize()
