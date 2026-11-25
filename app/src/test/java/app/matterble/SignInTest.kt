package app.matterble

import app.matterble.handoff.SignIn
import app.matterble.handoff.SignInAnswer
import app.matterble.handoff.SignInListener
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assertions.assertInstanceOf
import org.junit.jupiter.api.Test
import java.net.ServerSocket
import java.net.Socket
import java.net.URI
import java.net.URLDecoder
import java.security.MessageDigest
import java.util.Base64
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

/**
 * The sign-in: a PKCE pair, an authorize URL, the redirect that comes back out of a browser, and the token endpoint
 * that decides whether any of it was worth anything.
 *
 * The first two are checked against published answers rather than against this file's own arithmetic — RFC 7636 prints
 * a worked verifier/challenge pair the way RFC 6455 prints a handshake accept value, and a PKCE implementation that
 * cannot reproduce it interoperates with nothing, however self-consistent it looks. The last is driven against
 * [serveOnce], because the answers a token endpoint gives — a token, a refusal with words, a refusal without, and
 * silence — are a status line and a body, and only a socket produces those honestly. The distinction worth the most here
 * is the one between *Home Assistant said no* and *nothing answered*: the first tells a person to go and publish a
 * redirect, the second tells them to look at the network.
 */
class SignInTest {

    /** The identity one sign-in answers on. A fixed port keeps these assertions legible; the code under test binds any. */
    private val callback = SignIn.callbackOn(43123)

    // --- PKCE, which is arithmetic with an interop test attached ---

    @Test
    fun `the verifier and challenge pair reproduces RFC 7636's published example`() {
        // RFC 7636 Appendix B: the one pair every conforming implementation is required to reproduce. The verifier is
        // itself base64url of the random bytes §4.1 asks for, so decoding it is how that example is fed in.
        val pair = SignIn.pkce(Base64.getUrlDecoder().decode(RFC_VERIFIER))
        assertEquals(RFC_VERIFIER, pair.verifier)
        assertEquals(RFC_CHALLENGE, pair.challenge)
    }

    @Test
    fun `a generated verifier is unreserved characters and its challenge is the S256 of it`() {
        val pair = SignIn.pkce()
        assertTrue(
            Regex("^[A-Za-z0-9_-]{64}$").matches(pair.verifier),
            "verifier ${pair.verifier} is not 64 unreserved characters",
        )
        // Recomputed here rather than taken from the same helper: what is being asserted is that the challenge is a
        // SHA-256 of the verifier's ASCII bytes, base64url and unpadded — RFC 7636 §4.2.
        assertEquals(s256(pair.verifier), pair.challenge)
        assertNotEquals(pair.verifier, pair.challenge)
        assertNotEquals(pair.verifier, SignIn.pkce().verifier, "two attempts must not share a verifier")
    }

    @Test
    fun `random bytes longer than a verifier's worth are cut rather than making an illegal one`() {
        // RFC 7636 §4.1 caps a verifier at 128 characters, and the challenge is of the verifier that was actually sent:
        // a longer array may not produce a longer verifier whose challenge quietly disagrees with it.
        val pair = SignIn.pkce(ByteArray(96) { (it % 251).toByte() })
        assertEquals(64, pair.verifier.length)
        assertEquals(s256(pair.verifier), pair.challenge)
    }

    // --- the authorize URL, which is the half the browser sees ---

    @Test
    fun `the authorize URL asks for the code grant with both PKCE parameters and this phone as the callback`() {
        val url = SignIn.authorizeUrl("http://homeassistant.local:8123", RFC_CHALLENGE, "state-1", callback)
        assertTrue(url.startsWith("http://homeassistant.local:8123/auth/authorize?"), url)
        assertTrue(url.contains("response_type=code"), url)
        assertTrue(url.contains("client_id=http%3A%2F%2F127.0.0.1%3A43123%2F"), url)
        assertTrue(url.contains("redirect_uri=http%3A%2F%2F127.0.0.1%3A43123%2Fcallback"), url)
        assertTrue(url.contains("state=state-1"), url)
        assertTrue(url.contains("code_challenge=$RFC_CHALLENGE"), url)
        assertTrue(url.contains("code_challenge_method=S256"), url)
    }

    /** A proxied instance lives behind a prefix; the OAuth endpoints belong behind it, not at the server's root. */
    @Test
    fun `a base with a path keeps that path and a trailing slash costs nothing`() {
        val url = SignIn.authorizeUrl("https://ha.home/local/ha/ ", RFC_CHALLENGE, "s", callback)
        assertTrue(url.startsWith("https://ha.home/local/ha/auth/authorize?"), url)
    }

    /** Everything that needed escaping did and nothing else did: the URI handed to a browser has to parse. */
    @Test
    fun `the authorize URL round-trips its own query`() {
        val values = queryOf(SignIn.authorizeUrl("http://ha.home:8123", RFC_CHALLENGE, "s/tate+2&x", callback))
        assertEquals("code", values["response_type"])
        assertEquals(callback.clientId, values["client_id"])
        assertEquals(callback.redirectUri, values["redirect_uri"])
        assertEquals("s/tate+2&x", values["state"])
        assertEquals(RFC_CHALLENGE, values["code_challenge"])
        assertEquals("S256", values["code_challenge_method"])
    }

    // --- the redirect, which arrives out of a browser and is therefore not trusted ---

    @Test
    fun `a code with the state this phone asked for is the code the exchange needs`() {
        val answer = SignIn.parseRedirect("http://127.0.0.1:43123/callback?code=Ab12-CD_34&state=xyz789", "xyz789")
        assertEquals(SignInAnswer.Authorized("Ab12-CD_34"), answer)
        assertEquals("HA_SIGNIN_CODE", answer.noticeCode)
    }

    /** The state check is the one thing standing between this app and a code some other window was waiting for. */
    @Test
    fun `a code carrying somebody else's state is a failure and not a credential`() {
        val answer = SignIn.parseRedirect("http://127.0.0.1:43123/callback?code=abc&state=other", "xyz789")
        val failed = assertInstanceOf(SignInAnswer.Failed::class.java, answer)
        assertEquals("HA_SIGNIN_FAILED", failed.noticeCode)
        assertTrue(failed.detail.orEmpty().contains("other"), failed.detail)
    }

    @Test
    fun `a redirect that carries no state at all did not come from this sign-in`() {
        assertInstanceOf(
            SignInAnswer.Failed::class.java,
            SignIn.parseRedirect("http://127.0.0.1:43123/callback?code=abc", "xyz789"),
        )
    }

    /** Pressing back is a decision, and an OAuth2 server reports it as `access_denied` — which is not a fault's notice. */
    @Test
    fun `a declined consent is a cancellation carrying the server's own words`() {
        val answer = SignIn.parseRedirect(
            "http://127.0.0.1:43123/callback?error=access_denied&error_description=The+user+denied+the+authorization+link",
            "xyz789",
        )
        val cancelled = assertInstanceOf(SignInAnswer.Cancelled::class.java, answer)
        assertEquals("HA_SIGNIN_CANCELLED", cancelled.noticeCode)
        assertEquals("The user denied the authorization link", cancelled.detail)
    }

    @Test
    fun `a browser closed without a word is still a cancellation`() {
        val answer = assertInstanceOf(
            SignInAnswer.Cancelled::class.java,
            SignIn.parseRedirect("http://127.0.0.1:43123/callback?error=access_denied", "xyz789"),
        )
        assertTrue(answer.detail.orEmpty().isNotBlank(), answer.detail)
    }

    @Test
    fun `a redirect with no code and no error is a cancellation the screen can quote`() {
        val answer = assertInstanceOf(
            SignInAnswer.Cancelled::class.java,
            SignIn.parseRedirect("http://127.0.0.1:43123/callback?state=xyz789", "xyz789"),
        )
        assertTrue(answer.detail.orEmpty().contains("code"), answer.detail)
    }

    @Test
    fun `an error that is not a refusal is a failure rather than a cancellation`() {
        val answer = assertInstanceOf(
            SignInAnswer.Failed::class.java,
            SignIn.parseRedirect("http://127.0.0.1:43123/callback?error=server_error", "xyz789"),
        )
        assertEquals("HA_SIGNIN_FAILED", answer.noticeCode)
        assertEquals("server_error", answer.detail)
    }

    // --- the exchange, driven against a server on the loopback interface ---

    @Test
    fun `a granted exchange returns the token and the request carries every grant parameter`() {
        val served = serveOnce(
            200,
            """{"access_token":"eyJhbGciOi.home","token_type":"Bearer","expires_in":1800,"refresh_token":"dropped"}""",
        )
        val answer = assertInstanceOf(
            SignInAnswer.TokenMinted::class.java,
            SignIn.exchangeCode("http://127.0.0.1:${served.port}", "Ab12-CD_34", RFC_VERIFIER, callback),
        )
        assertEquals("eyJhbGciOi.home", answer.accessToken)
        assertEquals("HA_CONNECTED", answer.noticeCode)
        assertNull(answer.detail)

        val request = served.awaitRequest()
        assertTrue(request.contains("grant_type=authorization_code"), request)
        assertTrue(request.contains("code=Ab12-CD_34"), request)
        assertTrue(request.contains("client_id=http%3A%2F%2F127.0.0.1%3A43123%2F"), request)
        assertTrue(request.contains("redirect_uri=http%3A%2F%2F127.0.0.1%3A43123%2Fcallback"), request)
        assertTrue(request.contains("code_verifier=$RFC_VERIFIER"), request)
        assertTrue(request.contains("application/x-www-form-urlencoded"), request)
    }

    /** A code is single-use and short-lived: double-tapping a sign-in, or a slow minute, lands here. */
    @Test
    fun `an exchange over a code that is no good is refused with the server's own words`() {
        val served = serveOnce(
            400,
            """{"error":"invalid_grant","error_description":"Invalid grant: authorization code has expired"}""",
        )
        val answer = assertInstanceOf(
            SignInAnswer.Failed::class.java,
            SignIn.exchangeCode("http://127.0.0.1:${served.port}", "stale", RFC_VERIFIER, callback),
        )
        assertEquals("HA_SIGNIN_FAILED", answer.noticeCode)
        assertEquals("Invalid grant: authorization code has expired", answer.detail)
    }

    @Test
    fun `a refusal that named no description still says what the server named`() {
        val served = serveOnce(400, """{"error":"invalid_client"}""")
        val answer = SignIn.exchangeCode("http://127.0.0.1:${served.port}", "abc", RFC_VERIFIER, callback)
        assertEquals("invalid_client", assertInstanceOf(SignInAnswer.Failed::class.java, answer).detail)
    }

    /** A proxy or a half-installed instance answers a POST it was not meant to receive with HTML. */
    @Test
    fun `a server error is a failure that quotes the answer rather than a bare status`() {
        val served = serveOnce(500, "<html><body>500 Server Error</body></html>")
        val answer = assertInstanceOf(
            SignInAnswer.Failed::class.java,
            SignIn.exchangeCode("http://127.0.0.1:${served.port}", "abc", RFC_VERIFIER, callback),
        )
        assertTrue(answer.detail.orEmpty().contains("500 Server Error"), answer.detail)
    }

    /** A 200 that is not a token answer is the interesting lie: an auth proxy, a captive portal, a redirect to a login page. */
    @Test
    fun `a yes with no access_token in it is a failure that quotes what came back`() {
        val served = serveOnce(200, """{"token_type":"Bearer","expires_in":1800}""")
        val answer = assertInstanceOf(
            SignInAnswer.Failed::class.java,
            SignIn.exchangeCode("http://127.0.0.1:${served.port}", "abc", RFC_VERIFIER, callback),
        )
        assertEquals("HA_SIGNIN_FAILED", answer.noticeCode)
        assertTrue(answer.detail.orEmpty().contains("token_type"), answer.detail)
    }

    /** Nothing answered: the instance went to sleep, the phone left the network, the address was never there. */
    @Test
    fun `a token endpoint that is not there is silence and not a refusal`() {
        val answer = assertInstanceOf(
            SignInAnswer.Unreachable::class.java,
            SignIn.exchangeCode("http://127.0.0.1:${closedLoopbackPort()}", "abc", RFC_VERIFIER, callback, 1_500),
        )
        assertEquals("HA_UNREACHABLE", answer.noticeCode)
        assertTrue(answer.detail.orEmpty().isNotBlank(), answer.detail)
    }

    /**
     * A server that takes the connection and hangs up without a status line — an instance halfway through a restart,
     * a proxy that gave up. There is no status to classify, so this is silence rather than a refusal, and the socket's
     * own words come back with it.
     */
    @Test
    fun `a server that hangs up mid-exchange is silence and not a refusal`() {
        val server = ServerSocket(0)
        val hungUp = thread(isDaemon = true) {
            runCatching { server.use { it.accept() }.close() }
        }
        val answer = SignIn.exchangeCode("http://127.0.0.1:${server.localPort}", "abc", RFC_VERIFIER, callback, 3_000)
        hungUp.join(5_000)
        assertInstanceOf(SignInAnswer.Unreachable::class.java, answer)
        assertTrue(answer.detail.orEmpty().isNotBlank(), answer.detail)
    }

    @Test
    fun `an address with no scheme on the front of it never opens a socket`() {
        val answer = SignIn.exchangeCode("127.0.0.1:8123", "abc", RFC_VERIFIER, callback)
        assertTrue(answer.detail.orEmpty().contains("8123"), answer.detail)
        assertInstanceOf(SignInAnswer.Unreachable::class.java, answer)
    }

    // --- the loopback listener, which is where a browser puts the answer in this app ---

    /**
     * The request a browser makes when Home Assistant redirects at this phone is answered as a web page, not as a
     * reset: a person is reading whatever this socket says, and the code it carries is what the waiting sign-in needs.
     */
    @Test
    fun `the callback request is answered with a page and its code is what the wait returns`() {
        val listener = SignInListener.open(0)
        val outcome = CompletableFuture<SignInAnswer>()
        val waiter = thread(isDaemon = true) { outcome.complete(listener.awaitAnswer("xyz789", 5_000)) }

        val page = fetchOnLoopback(listener.port, "/callback?code=Ab12-CD_34&state=xyz789")

        assertTrue(page.startsWith("HTTP/1.1 200"), page)
        assertTrue(page.contains("Signed in"), "a browser must be shown something: $page")
        assertEquals(SignInAnswer.Authorized("Ab12-CD_34"), outcome.get(5, TimeUnit.SECONDS))
        waiter.join(5_000)
        listener.close()
    }

    /**
     * A tab fetches a favicon before, after and instead of the thing it was told to load. Housekeeping is answered and
     * dropped: the wait is over when a code arrives, not when a browser asks for an icon.
     */
    @Test
    fun `a browser's housekeeping request does not end the wait`() {
        val listener = SignInListener.open(0)
        val outcome = CompletableFuture<SignInAnswer>()
        val waiter = thread(isDaemon = true) { outcome.complete(listener.awaitAnswer("xyz789", 5_000)) }

        val favicon = fetchOnLoopback(listener.port, "/favicon.ico")
        assertTrue(favicon.startsWith("HTTP/1.1 404"), favicon)
        val late = fetchOnLoopback(listener.port, "/callback?code=Ab12-CD_34&state=xyz789")

        assertTrue(late.startsWith("HTTP/1.1 200"), late)
        assertEquals(SignInAnswer.Authorized("Ab12-CD_34"), outcome.get(5, TimeUnit.SECONDS))
        waiter.join(5_000)
        listener.close()
    }

    /**
     * A browser that has just decided to redirect dials the target and hangs up without sending anything: the
     * speculative preconnect. That socket is housekeeping of the same kind as a favicon, not a sign-in somebody hung up
     * — measured ending every otherwise-successful sign-in against a live instance, one second ahead of a callback whose
     * code was still single-use and unspent. The wait ends at its deadline or on the callback, never on a socket that
     * opened and closed.
     */
    @Test
    fun `a socket that opens and closes without a request does not end the wait`() {
        val listener = SignInListener.open(0)
        val outcome = CompletableFuture<SignInAnswer>()
        val waiter = thread(isDaemon = true) { outcome.complete(listener.awaitAnswer("xyz789", 5_000)) }

        Socket("127.0.0.1", listener.port).close()
        val late = fetchOnLoopback(listener.port, "/callback?code=Ab12-CD_34&state=xyz789", soTimeoutMs = 3_000)

        // The answer first and the page second: a regression leaves this page unread, because the wait ended on the
        // empty socket and nobody is left to accept, and the failure worth reading is the sign-in that went missing.
        assertEquals(SignInAnswer.Authorized("Ab12-CD_34"), outcome.get(5, TimeUnit.SECONDS))
        assertTrue(late.startsWith("HTTP/1.1 200"), late)
        waiter.join(5_000)
        listener.close()
    }

    /** Closing one is how a newer sign-in takes over; the abandoned wait says so instead of timing out into a shrug. */
    @Test
    fun `a listener closed underneath a wait reports the sign-in as replaced`() {
        val listener = SignInListener.open(0)
        val outcome = CompletableFuture<SignInAnswer>()
        val waiter = thread(isDaemon = true) { outcome.complete(listener.awaitAnswer("xyz789", 20_000)) }
        Thread.sleep(200)

        listener.close()

        val answer = assertInstanceOf(SignInAnswer.Cancelled::class.java, outcome.get(5, TimeUnit.SECONDS))
        assertTrue(answer.detail.orEmpty().contains("sign-in"), answer.detail)
        waiter.join(5_000)
    }

    /**
     * The preferred port is an attempt, not a demand: something else on this phone may already own it, and a person
     * must not lose a sign-in over a number. A free port of the same kind is still taken when it is asked for, so the
     * name this app shows an instance stays steady across sign-ins.
     */
    @Test
    fun `a port already bound is worked around rather than costing the sign-in`() {
        val held = SignInListener.open(0)
        val fallback = SignInListener.open(held.port)
        assertNotEquals(held.port, fallback.port, "a port in use must not stop a sign-in from starting")

        fallback.close()
        assertEquals(fallback.port, SignInListener.open(fallback.port).port, "a free preferred port should be honoured")
        held.close()
    }

    /**
     * One browser's request in the raw, status line and body included: what a person is *shown* is part of the contract.
     * [soTimeoutMs] is zero by default — a test that expects an answer may wait for one — and a test that is checking
     * whether anybody is left to answer sets it, because the alternative to an answer there is a hung read.
     */
    private fun fetchOnLoopback(port: Int, path: String, soTimeoutMs: Int = 0): String =
        Socket("127.0.0.1", port).use { socket ->
            socket.soTimeout = soTimeoutMs
            socket.getOutputStream()
                .write("GET $path HTTP/1.1\r\nHost: 127.0.0.1\r\nUser-Agent: sign-in-test\r\n\r\n".toByteArray())
            runCatching { socket.getInputStream().readBytes().toString(Charsets.UTF_8) }
                .getOrElse { "no answer within $soTimeoutMs ms" }
        }

    /** `BASE64URL(SHA-256(ASCII(verifier)))`, computed here independently of the code under test. */
    private fun s256(verifier: String): String = Base64.getUrlEncoder().withoutPadding()
        .encodeToString(MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray(Charsets.US_ASCII)))

    /** The query of a URL as a map: split raw and decoded once, which is how a browser reads it back. */
    private fun queryOf(url: String): Map<String, String> = URI(url).rawQuery.orEmpty()
        .split('&')
        .filter { it.isNotBlank() }
        .associate { it.substringBefore('=') to URLDecoder.decode(it.substringAfter('=', ""), "UTF-8") }

    private companion object {
        const val RFC_VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        const val RFC_CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    }
}
