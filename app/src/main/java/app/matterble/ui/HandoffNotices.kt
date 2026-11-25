package app.matterble.ui

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.graphics.Color
import app.matterble.R
// Nothing outside this file looks a sentence up: the screens that show an answer go through [HandoffNoticeText],
// which is why the table below is private rather than part of the UI's surface.
/**
 * What a hand-off server, or the pairing behind it, answered — one table for both places it can appear: the settings
 * screen, beside the controls that asked, and a history row, where the same answer is now a fact about a run that
 * ended. Codes are the ones [app.matterble.handoff.ServerAnswer], [app.matterble.handoff.TakeAnswer],
 * [app.matterble.handoff.MintAnswer], [app.matterble.handoff.FireAnswer], [app.matterble.handoff.MatterAnswer] and
 * [app.matterble.handoff.SignInAnswer] name — the socket, the HTTP status question and the browser are three doors and
 * answer three different ways, so they are worded separately rather than collapsed into *the server said no* — plus
 * the refusals the form makes before it sends anything, and what a browse reports about a network. How many instances a
 * browse heard is a fact for the trail rather than for these two lines: the chips on the screen are the count, and a
 * sentence repeating it is one more thing to disagree with them.
 */
@Composable
internal fun handoffNoticeMessage(code: String): String? = when (code) {
    "HA_SAVED" -> stringResource(R.string.notice_ha_saved)
    "HA_FORGOT" -> stringResource(R.string.notice_ha_forgotten)
    "HA_FORGET_OWE" -> stringResource(R.string.notice_ha_forget_owe)
    // Two codes no live path produces: a hand-off used to be posted at an address as well as fired on the bus, and a
    // row a build before this one wrote still carries what that post answered. What each sentence below says is the
    // least that answer could claim, which is all an old row is owed.
    "HA_SENT" -> stringResource(R.string.notice_ha_sent)
    "HA_UNACKNOWLEDGED" -> stringResource(R.string.notice_ha_unacknowledged)
    "HA_REACHABLE" -> stringResource(R.string.notice_ha_reachable)

    "HA_NEEDS_CREDENTIAL" -> stringResource(R.string.notice_ha_needs_credential)
    "HA_NO_TOKEN" -> stringResource(R.string.notice_ha_no_token)
    "HA_FIRED" -> stringResource(R.string.notice_ha_fired)
    "HA_FIRED_NO_AUTOMATION" -> stringResource(R.string.notice_ha_fired_no_automation)
    "HA_DENIED" -> stringResource(R.string.notice_ha_denied)
    "HA_REFUSED" -> stringResource(R.string.notice_ha_refused)
    "HA_UNREACHABLE" -> stringResource(R.string.notice_ha_unreachable)
    "HA_URL_MISSING" -> stringResource(R.string.error_ha_url_missing)
    "HA_URL_SCHEME" -> stringResource(R.string.error_ha_url_scheme)
    "HA_URL_HOST" -> stringResource(R.string.error_ha_url_host)
    "HA_URL_SPACE" -> stringResource(R.string.error_ha_url_space)
    "HA_RECORD_UNKEPT" -> stringResource(R.string.notice_ha_record_unkept)
    "HA_NOT_CONFIGURED" -> stringResource(R.string.notice_ha_not_configured)
    "HA_CONNECTED" -> stringResource(R.string.notice_ha_connected)
    // *The integration is there* prints nothing: the instance card carries it as a reading already, and a screen that
    // narrates its own positive teaches a person to skim. Only the refusal has a sentence worth this slot.
    "HA_MATTER_ABSENT" -> stringResource(R.string.notice_ha_matter_absent)
    "HA_DISCOVERED" -> stringResource(R.string.notice_ha_discovered)
    "HA_DISCOVERY_EMPTY" -> stringResource(R.string.error_ha_discovery_empty)
    "HA_DISCOVERY_FAILED" -> stringResource(R.string.error_ha_discovery_failed)
    "HA_LANDING_PAGE" -> stringResource(R.string.notice_ha_landing_page)
    "HA_SIGNIN_CANCELLED" -> stringResource(R.string.notice_ha_signin_cancelled)
    "HA_SIGNIN_FAILED" -> stringResource(R.string.notice_ha_signin_failed)
    "HA_SIGNIN_UNREACHABLE" -> stringResource(R.string.notice_ha_signin_unreachable)
    "HA_SIGNIN_EXPIRED" -> stringResource(R.string.notice_ha_signin_expired)
    "HA_TAKE_SENT" -> stringResource(R.string.notice_ha_take_sent)
    "HA_TAKE_DENIED" -> stringResource(R.string.notice_ha_take_denied)
    "HA_TAKE_REFUSED" -> stringResource(R.string.notice_ha_take_refused)
    "HA_TAKE_UNREACHABLE" -> stringResource(R.string.notice_ha_take_unreachable)
    "HA_TAKE_NO_SERVER" -> stringResource(R.string.notice_ha_take_no_server)
    "HA_TAKE_BAD_URL" -> stringResource(R.string.notice_ha_take_bad_url)
    "HA_TAKE_NO_CODE" -> stringResource(R.string.notice_ha_take_no_code)
    "HA_TAKE_UNCLAIMED" -> stringResource(R.string.notice_ha_take_unclaimed)
    "HA_TAKE_RELEASED" -> stringResource(R.string.notice_ha_take_released)
    else -> null
}

/**
 * Which answers are refusals, which is the one colour decision this screen makes and makes once. The suffix rules carry
 * the wire's own vocabulary — refused, denied, unreachable — and the set below carries the pairing's, because
 * *nothing was found*, *found without Matter* and *the token died* refuse a state of affairs rather than a command and
 * so wear no suffix a rule could recognise.
 */
private fun isHandoffRefusal(code: String): Boolean = code.startsWith("HA_URL_") ||
    code == "HA_NOT_CONFIGURED" ||
    code.endsWith("_REFUSED") || code.endsWith("_DENIED") || code.endsWith("_UNREACHABLE") ||
    code.endsWith("_NO_SERVER") || code.endsWith("_BAD_URL") || code.endsWith("_NO_CODE") ||
    code.endsWith("_UNCLAIMED") ||
    code in CREDENTIAL_REFUSALS ||
    code in PAIRING_REFUSALS

/**
 * The two answers that say *a credential is missing* rather than *a credential was wrong*: a `401` to a request that
 * carried none, and a socket question the screen will not even ask without one. Both stop the act, so both wear the
 * refusal colour, and neither may be worded like a token that was tried and turned down — which is the distinction
 * that belongs on the screen and not on the server's log.
 */
private val CREDENTIAL_REFUSALS = setOf("HA_NEEDS_CREDENTIAL", "HA_NO_TOKEN")
/**
 * The pairing's refusals: an instance that turned out to be unable, a search that came back with nothing, a sign-in
 * that did not land, and a server whose token has died. Each is something to act on, and none is a success.
 *
 * `HA_FIRED_NO_AUTOMATION` is deliberately absent. The event reached the bus — that is the half that was asked — and on
 * the run's own path the take that follows goes over the socket regardless of whether anybody wrote an automation, so a
 * successful hand-off was being coloured as a refusal two seconds before it succeeded.
 */
private val PAIRING_REFUSALS = setOf(
    "HA_MATTER_ABSENT", "HA_DISCOVERY_EMPTY", "HA_DISCOVERY_FAILED", "HA_LANDING_PAGE",
    "HA_SIGNIN_CANCELLED", "HA_SIGNIN_FAILED", "HA_SIGNIN_EXPIRED", "HA_SIGNIN_UNREACHABLE",
)

/**
 * An answer as two lines: the sentence this app has for it, and the server's own words quoted beneath, in the shape the
 * Stage C notices already use — a refusal that paraphrases a server is a refusal you cannot act on. Absent is rendered
 * as nothing rather than as an empty line; a refusal is the error colour and anything else plain text, because the
 * sentence says what happened and `tertiary` at this size is not owed its contrast on a tinted card. Both lines are
 * announced, since an answer arrives after the press that asked for it and often after the reader has moved on. Codes
 * in [shownOnField] are the ones a field already carries its own refusal of — a form-level refusal belongs under the
 * field that caused it rather than at the foot of the section, minutes and a scroll away.
 */
@Composable
fun HandoffNoticeText(
    code: String?,
    detail: String?,
    shownOnField: Set<String> = emptySet(),
) {
    if (code == null || code in shownOnField) return
    val message = handoffNoticeMessage(code) ?: return
    val refused = isHandoffRefusal(code)
    Text(
        text = message,
        style = MaterialTheme.typography.bodySmall,
        color = if (refused) MaterialTheme.colorScheme.error else Color.Unspecified,
        modifier = Modifier.announcedChange(),
    )
    detail?.takeIf { it.isNotBlank() }?.let {
        Text(
            text = it,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.announcedChange(),
        )
    }
}
