package app.matterble.handoff

import app.matterble.json.textMember
import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.MalformedURLException
import java.net.URI
import java.net.URL
import java.net.URLDecoder
import java.net.URLEncoder
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64

/**
 * What a sign-in amounted to, in the few shapes the screen can act on.
 *
 * The flow has two halves and they are answered apart. [SignInAnswer.Authorized] is the intake half — a code is not a
 * credential yet, only a thing that still has to be exchanged — and [SignInAnswer.TokenMinted] is what the exchange
 * ends in. Between them sit the three ways it does not: a person who did not approve it, a server that said no, and a
 * server that was not there. Telling the last two apart is the whole reason this is a family rather than a nullable:
 * *go publish a redirect* and *look at the network* are different jobs for the same person.
 */
sealed interface SignInAnswer {
    /** The code `strings.xml` renders this answer with. */
    val noticeCode: String

    /** The browser's, the server's or the socket's own words, or null where there are none to quote. */
    val detail: String?

    /**
     * Home Assistant approved the sign-in and handed back an authorization code, which the caller now POSTs to
     * [SignIn.exchangeCode]. Nothing has been granted yet: the code is short-lived and single-use, and worth nothing on
     * its own — which is the point of PKCE, since a code that crossed a browser it does not trust is a coupon with no
     * shop without the `code_verifier` this phone kept.
     */
    data class Authorized(val code: String) : SignInAnswer {
        override val noticeCode: String get() = "HA_SIGNIN_CODE"
        override val detail: String? get() = null
    }

    /**
     * The exchange succeeded and [accessToken] is a bearer token for that instance. This app keeps no words beside a
     * token: what happens next is minting a long-lived token over the socket from it, and the screen has the
     * connection's name to show rather than a string a person cannot check.
     *
     * The `refresh_token` that comes back with it is deliberately dropped. This app is a commissioning tool, which
     * means it is used three times a year, and Home Assistant expires a refresh token that has sat idle for 90 days —
     * a pair that quietly dies is worse than a token that says it does not expire.
     */
    data class TokenMinted(val accessToken: String, override val detail: String?) : SignInAnswer {
        override val noticeCode: String get() = "HA_CONNECTED"
    }

    /**
     * The person did not approve it, or the browser went away without approving anything. Not a fault: closing a tab is
     * a decision, and the screen says *sign-in cancelled* rather than *sign-in failed*.
     */
    data class Cancelled(override val detail: String?) : SignInAnswer {
        override val noticeCode: String get() = "HA_SIGNIN_CANCELLED"
    }

    /**
     * A server answered and the answer was no — a code that had already been redeemed, one that aged out, a
     * `redirect_uri` the instance's client-id page does not declare, a token endpoint behind a proxy that answered
     * HTML. [detail] is Home Assistant's own `error_description` wherever it wrote one, which is the difference between
     * *expired* and *your client id publishes no redirect* being legible to the person who has to fix it.
     */
    data class Failed(override val detail: String?) : SignInAnswer {
        override val noticeCode: String get() = "HA_SIGNIN_FAILED"
    }

    /** Nothing answered, or nothing that speaks HTTP. The socket's reason, not a bare *failed*. */
    data class Unreachable(override val detail: String?) : SignInAnswer {
        override val noticeCode: String get() = "HA_UNREACHABLE"
    }
}

/**
 * Signing a person in, as opposed to asking them to find a token on their own profile page and paste it here.
 *
 * Home Assistant is an OAuth2 authorization server per instance (its developer document, *Authentication API*), so the
 * person types the password they already have into the page that owns it, in a browser that can show whether the
 * address is really theirs. What comes back at the end of that is an access token good for an hour; the credential this
 * app keeps is minted from it over the socket this app already knows how to open
 * ([HomeAssistantSocket]'s `auth/long_lived_access_token`), which is the same kind of credential a hand-off set up by
 * pasting a token already is — so no hand-off code changes for any of this.
 *
 * PKCE is not optional here and not decoration. `code_challenge_method` has exactly one supported value, `S256`, and the
 * same document tells a native app to use PKCE always: there is no client secret that can be hidden inside an APK, so
 * the verifier is the thing standing between an intercepted code and an account. `S256` is also why this file carries a
 * SHA-256 and a base64url encoder — RFC 7636 §4 fixes both, and Home Assistant implements that section rather than a
 * dialect of it.
 *
 * The redirect is a loopback address on this phone, and that was measured rather than assumed. Home Assistant validates
 * a `client_id` that is a URL by reading what that page publishes — link tags, or a client-id metadata document, out of
 * its first 10 kB — so the obvious design, this app's own site as the client id with the redirect declared on it, costs
 * one static web page every instance has to be able to reach. Measured on the bench instance on 2026-11-11: a correct
 * password followed by a custom-scheme redirect against `https://matter-ble.app/` came back `403 Invalid redirect URI`,
 * the instance having had no route to read the declaration from; the same login against
 * `http://127.0.0.1:43123/callback` was accepted without being registered or fetched, because an address on this phone's
 * own loopback is its own authority. An instance behind no internet can therefore finish a sign-in — which is what the
 * fallback field beside the pairing control is for, and no longer the only door.
 */
object SignIn {

    /**
     * The two halves of one sign-in's identity: what this app tells the instance to call itself, and where the browser is
     * told to come back. Home Assistant accepts a loopback address on either side without registering it or fetching it
     * — a local address is a legal client id, and a redirect whose scheme and netloc match that client id needs no
     * declaration at all — so one bound port carries both, and nothing outside this phone has to be told anything.
     */
    data class Callback(val clientId: String, val redirectUri: String)

    /** The pair for a port this app is listening on. Both halves name the same port, which is what makes the pair valid. */
    fun callbackOn(port: Int): Callback = Callback(
        clientId = "$LOOPBACK_BASE$port/",
        redirectUri = "$LOOPBACK_BASE$port$CALLBACK_PATH",
    )

    /** A `code_verifier` and the challenge derived from it — one pair, made once per sign-in attempt. */
    data class Pkce(val verifier: String, val challenge: String)

    /**
     * One PKCE pair. The verifier is the base64url of [random] with the padding dropped, which is RFC 7636 §4.1's own
     * construction (§5 says so explicitly: random bytes, base64url, no padding) and keeps the value inside the
     * unreserved characters a query component may hold; 48 bytes is the 64 characters that sit in the upper half of the
     * section's 43-to-128 window, and fewer bytes simply yield a shorter verifier rather than an illegal one. The
     * challenge is `BASE64URL(SHA-256(verifier))` and is the only half that ever crosses the browser.
     */
    fun pkce(random: ByteArray = newVerifierBytes()): Pkce {
        // Cut, never padded to: `copyOf` grows with zero bytes, and grown randomness is not the randomness the
        // challenge was computed over.
        val verifier = base64Url(random.copyOf(minOf(random.size, VERIFIER_BYTES)))
        return Pkce(verifier, challengeOf(verifier))
    }

    /**
     * The address of Home Assistant's own consent page for one sign-in. `response_type=code` is the authorization code
     * grant [exchangeCode] implements; `state` is what lets the redirect be recognised as this phone's own pending
     * request rather than as something a tab drags in behind it. A path in front of the base is kept as the prefix it
     * is, so a proxied instance is addressed under its own prefix the way [HomeAssistantSocket.socketPathOf] leaves one.
     */
    fun authorizeUrl(baseUrl: String, challenge: String, state: String, callback: Callback): String =
        baseUrl.trim().trimEnd('/') + AUTHORIZE_PATH +
            "?" + formOf(
                listOf(
                    "response_type" to "code",
                    "client_id" to callback.clientId,
                    "redirect_uri" to callback.redirectUri,
                    "state" to state,
                    "code_challenge" to challenge,
                    "code_challenge_method" to CHALLENGE_METHOD,
                ),
            )

    /**
     * What the browser came back with, read against the state this phone asked for.
     *
     * Three of the things that can arrive here are worth telling apart: a code, a person who pressed back
     * (`error=access_denied` is how an OAuth2 server reports a declined consent, and it is a decision rather than a
     * fault, as is a bare callback with nothing on it at all), and a request that arrived on this port carrying
     * somebody else's state — which the state check is the only defence against, since anything this phone's browser
     * reloads, re-sends or restores lands on the same socket a live sign-in is waiting on.
     */
    fun parseRedirect(uri: String, expectedState: String): SignInAnswer {
        val params = queryParamsOf(uri)
        params["error"]?.takeIf { it.isNotBlank() }?.let { error ->
            val described = params["error_description"]?.takeIf { it.isNotBlank() }
            return if (error.equals(ACCESS_DENIED, ignoreCase = true)) {
                SignInAnswer.Cancelled(described ?: "the browser was closed before anything was approved")
            } else {
                SignInAnswer.Failed(described ?: error)
            }
        }
        val code = params["code"].orEmpty()
        if (code.isEmpty()) {
            return SignInAnswer.Cancelled("the browser came back without a code in it")
        }
        val state = params["state"]
        if (state != expectedState) {
            return SignInAnswer.Failed(
                "the redirect carried ${state?.let { "'$it'" } ?: "no state at all"} " +
                    "rather than the state this sign-in opened with",
            )
        }
        return SignInAnswer.Authorized(code)
    }

    /**
     * Trades a code for an access token, over the same `HttpURLConnection` the rest of this app's HTTP uses — there is
     * no HTTP client in the app, and one POST does not justify adding a dependency to get it.
     *
     * The body is form-urlencoded and not JSON: `POST /auth/token` is an OAuth2 form endpoint and Home Assistant reads
     * the grant's parameters out of the form, so a JSON body here is a token endpoint that sees an empty request.
     * [timeoutMs] is both the connect and the read budget on purpose: this is one round trip to a server on the same
     * network, and the patience it is worth is measured against the browser round trip the person just sat through.
     * Cleartext is allowed exactly as it is for a hand-off post — this is the LAN, and everything in flight is a code
     * that has already been redeemed and a token the person could read off their own screen.
     */
    fun exchangeCode(
        baseUrl: String,
        code: String,
        verifier: String,
        callback: Callback,
        timeoutMs: Int = EXCHANGE_TIMEOUT_MS,
    ): SignInAnswer {
        val target = try {
            URL(baseUrl.trim().trimEnd('/') + TOKEN_PATH)
        } catch (bad: MalformedURLException) {
            return SignInAnswer.Unreachable("$baseUrl is not something this phone can speak HTTP to")
        }
        val connection = try {
            (target.openConnection() as? HttpURLConnection)
                ?: return SignInAnswer.Unreachable("$target is not something this phone can speak HTTP to")
        } catch (e: IOException) {
            return SignInAnswer.Unreachable(e.message ?: e.javaClass.simpleName)
        }
        return try {
            connection.connectTimeout = timeoutMs
            connection.readTimeout = timeoutMs
            connection.requestMethod = "POST"
            val body = formOf(
                listOf(
                    "grant_type" to "authorization_code",
                    "code" to code,
                    "client_id" to callback.clientId,
                    "redirect_uri" to callback.redirectUri,
                    "code_verifier" to verifier,
                ),
            ).toByteArray(Charsets.UTF_8)
            connection.doOutput = true
            connection.setRequestProperty("Content-Type", "application/x-www-form-urlencoded")
            connection.setFixedLengthStreamingMode(body.size)
            connection.outputStream.use { it.write(body) }
            val status = connection.responseCode
            val text = readBody(if (status in 200..399) connection.inputStream else connection.errorStream)
            when {
                status in 200..399 -> text.textMember("access_token")?.takeIf { it.isNotBlank() }
                    ?.let { SignInAnswer.TokenMinted(it, null) }
                    ?: SignInAnswer.Failed("the answer came back with no access_token in it: ${text.quoted()}")
                // The OAuth2 error response is a status, an `error` member, and an optional human
                // `error_description`; both are worth quoting, because "invalid_grant" alone tells a person nothing
                // about whether to sign in again or to go and publish a redirect.
                status == 400 -> SignInAnswer.Failed(
                    text.textMember("error_description") ?: text.textMember("error")
                        ?: text.quoted() ?: "HTTP $status",
                )
                else -> SignInAnswer.Failed(text.quoted() ?: "HTTP $status")
            }
        } catch (e: IOException) {
            SignInAnswer.Unreachable(e.message ?: e.javaClass.simpleName)
        } finally {
            runCatching { connection.disconnect() }
        }
    }

    /** The challenge of a verifier: `BASE64URL(SHA-256(ASCII(verifier)))`, RFC 7636 §4.2 and Appendix A. */
    private fun challengeOf(verifier: String): String =
        base64Url(MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray(Charsets.US_ASCII)))

    /**
     * The query of a redirect URI as a map. Split on the *raw* query and decoded once per value: an authorization code
     * or a state that percent-encodes an `&` or a `=` survives that, where decoding first would chop the value at its
     * own contents and decode a second time. A URI whose scheme is the app's own still parses, so reading an answer
     * needs no HTTP and no browser; the fallback is for the redirect a proxy mangled into something no URI parser
     * accepts, which is text with a question mark in it and is still worth reading.
     */
    private fun queryParamsOf(uri: String): Map<String, String> {
        val query = runCatching { URI(uri.trim()).rawQuery }.getOrNull() ?: uri.substringAfter('?', "")
        if (query.isBlank()) return emptyMap()
        return query.split('&').mapNotNull { pair ->
            val name = pair.substringBefore('=').trim()
            if (name.isEmpty()) null
            else name to URLDecoder.decode(pair.substringAfter('=', "").trim(), "UTF-8")
        }.toMap()
    }

    /** A form body, or a query, with every value percent-encoded. */
    private fun formOf(fields: List<Pair<String, String>>): String =
        fields.joinToString("&") { (name, value) ->
            URLEncoder.encode(name, "UTF-8") + "=" + URLEncoder.encode(value, "UTF-8")
        }

    /**
     * base64url without padding. `android.util.Base64` is the Android encoder and is absent from the JVM this file's
     * decisions are tested on, and [Base64] here has no single call that is URL-safe and unpadded at once — the PKCE
     * encoding is neither of those things alone.
     */
    private fun base64Url(bytes: ByteArray): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    /** Fresh entropy for one verifier; [entropy] is held rather than made per call because `SecureRandom` seeds lazily. */
    private fun newVerifierBytes(): ByteArray = ByteArray(VERIFIER_BYTES).also { entropy.nextBytes(it) }

    private fun readBody(stream: InputStream?): String? = stream?.let { input ->
        runCatching { input.readBytes().toString(Charsets.UTF_8).trim() }.getOrNull()
            ?.takeIf { it.isNotEmpty() }
    }

    /** A server's answer quoted, not archived: past this it stops being a line on a screen. */
    private fun String?.quoted(): String? = this?.takeIf { it.isNotBlank() }
        ?.let { if (it.length > MAX_QUOTED_BODY) it.take(MAX_QUOTED_BODY) + "…" else it }

    /** 48 random bytes: the 64 characters of verifier this app always asks for. */
    private const val VERIFIER_BYTES = 48

    /** One instance's own entropy, held rather than made per call. */
    private val entropy = SecureRandom()

    /** Home Assistant's consent page, and its token endpoint; both under the instance's own base. */
    private const val AUTHORIZE_PATH = "/auth/authorize"
    private const val TOKEN_PATH = "/auth/token"

    /** The only `code_challenge_method` Home Assistant implements. */
    private const val CHALLENGE_METHOD = "S256"

    /** This phone's own loopback address, which is where a sign-in's answer is expected. */
    private const val LOOPBACK_BASE = "http://127.0.0.1:"
    private const val CALLBACK_PATH = "/callback"

    /** How an OAuth2 server reports a declined consent: the one error that is a decision rather than a fault. */
    private const val ACCESS_DENIED = "access_denied"

    /** A token endpoint is one POST to a server on this network: seconds, not retries. */
    private const val EXCHANGE_TIMEOUT_MS = 15_000

    /** How much of a server's answer is worth putting on a line. */
    private const val MAX_QUOTED_BODY = 300
}
