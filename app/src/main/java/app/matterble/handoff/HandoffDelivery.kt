package app.matterble.handoff

import android.app.PendingIntent
import java.security.SecureRandom

/**
 * What an exchange with a hand-off server answered, in the three things any answer has to give up: the code the screen
 * looks a sentence up with, the server's own words when it had any, and whether to say them in the colour of a refusal.
 *
 * One shape for both asks — firing the record over the socket, and the status question a card's *Test* press
 * asks over HTTP — because a history row, a trail line and a notice slot all have to be written the same way about
 * either, and none of the three has any business knowing which was asked.
 */
data class HandoffDelivery(val code: String, val detail: String?, val refused: Boolean)

/**
 * What a question asked over HTTP answered. An `Accepted` is not a claim that the instance will take a device — the
 * status endpoint says whether the address is alive and nothing more — which is why the code, and not a colour, is what
 * carries the difference into a trail line and onto a finish screen. A `NeedsCredential` is a refusal in everything but
 * the cause: nothing went in, so the answer belongs in the error colour with the reason named as the missing credential
 * rather than a rejected one.
 */
fun ServerAnswer.asDelivery(): HandoffDelivery = when (this) {
    is ServerAnswer.Accepted -> HandoffDelivery(noticeCode, detail, refused = false)
    is ServerAnswer.Refused -> HandoffDelivery(noticeCode, detail, refused = true)
    is ServerAnswer.NeedsCredential -> HandoffDelivery(noticeCode, detail, refused = true)
    is ServerAnswer.Unreachable -> HandoffDelivery(noticeCode, detail, refused = true)
    is ServerAnswer.Misconfigured -> HandoffDelivery(noticeCode, null, refused = true)
}

/**
 * A fired hand-off, in the same shape. An event that fired without an automation seen behind it is not a refusal — the
 * fire is the fact this app controls, and whether an automation was listening is the sentence the notice carries, not a
 * colour — so it comes through as `refused = false` with its own code.
 */
fun FireAnswer.asDelivery(): HandoffDelivery = HandoffDelivery(
    noticeCode,
    detail,
    refused = this is FireAnswer.FireDenied || this is FireAnswer.FireRefused || this is FireAnswer.Unreachable,
)

/**
 * A sign-in this app started and has not seen the end of.
 *
 * Held in memory and deliberately never written to storage: the PKCE verifier is the half of the exchange that makes a
 * redirecting browser useless to an eavesdropper, and a verifier that survived on disk would be a credential with no
 * server-side record to check it against. Losing it to a process death costs the person one more press, which is the
 * cheaper of the two failures available here.
 */
data class PendingSignIn(
    val baseUrl: String,
    val verifier: String,
    val state: String,
    /** The announced instance the press came from, or null when the address was typed. */
    val instance: DiscoveredInstance?,
    /**
     * The port this sign-in answers on and the socket holding it. Both halves of the OAuth exchange name this address —
     * the authorize request declares it and the token request repeats it — so a code spent against a different port is
     * a code spent against a redirect the instance never agreed to. The listener is here for the same reason it is
     * alive: closing it on the way out is what stops a sign-in that ended keeping a port from the next one.
     */
    val callback: SignIn.Callback,
    val listener: SignInListener,
    /**
     * The launch this sign-in bought for its own ending, written while the app still held the window (see
     * [app.matterble.ui.bringForwardGrant]) and spent the moment the answer arrives. Null means no grant was bought
     * and the ending falls back to a direct launch; the grant is held in memory for the same reason as the verifier —
     * a stale one buys nothing, and process death costs one press rather than a credential.
     */
    val bringForward: PendingIntent? = null,
)

/**
 * The `state` of one sign-in: the CSRF guard OAuth asks for, and the only thing that ties a redirect back to the
 * verifier that has to spend its code. Random and hex rather than the instance URL, because two sign-ins can be in
 * flight across one day on one phone and the instance cannot tell them apart.
 */
fun newSignInState(): String = ByteArray(16).also { SecureRandom().nextBytes(it) }
    .joinToString("") { "%02x".format(it) }
