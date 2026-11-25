package app.matterble.handoff

import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException

/**
 * The one-request web server a sign-in waits on.
 *
 * Home Assistant hands a code back by redirecting a browser somewhere, and every place it can be told to redirect to is
 * somebody else's machinery: a scheme has to be shared with whatever else registers it, and a web link has to be
 * verified against a domain an APK built over USB does not own. Both failure modes are silent to the person — the tab
 * shows a page from the wrong app, or a page from a website that does not know them. So this app redirects at itself:
 * it binds a port on this phone's own loopback address, tells the instance that that address *is* the client, and
 * listens for the one request that carries the answer. Nothing is registered anywhere, no third party sees the code in
 * transit, and nothing on another machine has to be true for the sign-in to complete — the redirect is answered by the
 * phone that started it.
 *
 * A browser on the same phone is the only thing that ever dials this port, which is what makes a socket acceptable
 * where the OAuth2 idiom for phones is a registered scheme: the round trip never leaves the device, and a code that
 * never leaves the device does not need an address the world agrees on. RFC 8252 §7.3 calls this the loopback
 * interface redirect and treats it as the strongest of the native-app options precisely because the receiver is
 * bound, not claimed. The measured shape is in [SignIn]: Home Assistant validates a loopback client id without
 * fetching it or registering it, given a `127.0.0.1` host on both halves.
 *
 * The socket is bound for as long as a sign-in is outstanding, no longer: a port held open after an abandoned sign-in
 * is a port held from the next one, and the answer to an abandoned sign-in is another press.
 */
class SignInListener private constructor(
    private val socket: ServerSocket,
) {

    /** The port the instance was told to redirect at; both halves of the pair name it. */
    val port: Int = socket.localPort

    /** The client id and redirect URI this listener answers on. They must agree with each other and with the bound port. */
    fun callback(): SignIn.Callback = SignIn.callbackOn(port)

    /**
     * Waits for the browser to come back, and reads what it brought.
     *
     * A tab sends more than the one request this app is waiting for — a favicon, a socket that opens and closes without
     * a word, a second attempt because the person pressed reload — so anything that is not the callback path is
     * answered with a page of its own and the wait continues; the wait ends only on the callback path carrying this
     * sign-in's own state — the state check in [SignIn.parseRedirect] is what makes a redirect into an answer, and a
     * code is not a credential until the verifier spends it.
     *
     * Three endings are worth telling apart in the words they carry, because a person reads them and acts on them:
     * the browser never came back (the sign-in was abandoned, or a tab was closed), nothing came in time (the same,
     * minutes later), and this listener was closed underneath the wait (a newer sign-in replaced this one). All three
     * are a person's decision rather than a server's refusal, so all three arrive as
     * [SignInAnswer.Cancelled][app.matterble.handoff.SignInAnswer.Cancelled] with different words.
     */
    fun awaitAnswer(expectedState: String, timeoutMs: Int = LISTEN_TIMEOUT_MS): SignInAnswer {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (true) {
            val remaining = deadline - System.currentTimeMillis()
            if (remaining <= 0L) return SignInAnswer.Cancelled(NOBODY_CAME_BACK)
            socket.soTimeout = remaining.toInt()
            val connection = try {
                socket.accept()
            } catch (timedOut: SocketTimeoutException) {
                return SignInAnswer.Cancelled(NOBODY_CAME_BACK)
            } catch (closed: IOException) {
                val abandoned = abandonedReason
                return SignInAnswer.Cancelled(abandoned ?: if (givenUp) REPLACED_BY_ANOTHER_SIGN_IN else CLOSED_EARLY)
            }
            val answer = try {
                // A browser that hangs up mid-answer — the same preconnect that dials and says nothing, caught a
                // request-line later — is housekeeping too, not a verdict: nothing was decided, so nothing ends.
                connection.use { serve(it, expectedState) }
            } catch (hungUp: IOException) {
                null
            } finally {
                runCatching { connection.close() }
            }
            if (answer != null) return answer
        }
    }

    /**
     * Answers one request. Anything other than the callback path is a browser's housekeeping: answered politely where
     * there is a request to answer, and ignored where there is none — a browser that has just decided to redirect dials
     * the target and hangs up without a word, which is a preconnect and not a hung-up sign-in. Measured against a live
     * instance with the phone's own browser (Android 17): every sign-in whose login succeeded ended this wait on that
     * empty socket first, one second before the callback arrived with a code that was still single-use and unspent, and
     * the person was told the browser had hung up. Housekeeping is never terminal; the deadline in [awaitAnswer] is the
     * only thing that ends a wait the browser keeps interrupting.
     */
    private fun serve(connection: Socket, expectedState: String): SignInAnswer? {
        val target = readRequestTarget(connection) ?: return null
        if (!target.startsWith(CALLBACK_PATH)) {
            respond(connection, HTTP_NOT_FOUND, page(HOUSEKEEPING_HEAD, HOUSEKEEPING_BODY))
            return null
        }
        val answer = SignIn.parseRedirect("http://$LOOPBACK:$port$target", expectedState)
        respond(
            connection,
            HTTP_OK,
            if (answer is SignInAnswer.Authorized) {
                page(SIGNED_IN_HEAD, SIGNED_IN_BODY, SIGNED_IN_SCRIPT)
            } else {
                page(SIGN_IN_REFUSED_HEAD, pageBodyOf(answer))
            },
        )
        // A redirect that is not this sign-in's — a restored tab, a reloaded page, a ghost of a leg already
        // given up — is answered politely and survived. Measured on this bench the night of 2026-11-12: one such
        // stray redirect, carrying an old tab's state, ended a live sign-in that had already outlived the old
        // five-minute deadline; the person's next correct submission met a closed port. A wrong state proves the
        // port was woken by somebody else's history, which is evidence about that request and not a verdict on
        // the sign-in. The deadline, and a socket closed underneath the wait, are the only terminations.
        return if (answer is SignInAnswer.Authorized) answer else null
    }

    /**
     * The request line and the headers, enough to answer correctly and to stop pretending the browser owes this
     * socket anything. Only the target is kept: the headers of a redirect landing on a phone's own port carry nothing
     * this app can use, and reading them keeps a browser from logging a reset.
     */
    private fun readRequestTarget(connection: Socket): String? {
        val input = connection.getInputStream()
        val read = StringBuilder(MAX_REQUEST_BYTES)
        while (read.length < MAX_REQUEST_BYTES) {
            val byte = input.read()
            if (byte == -1) break
            read.append(byte.toInt().toChar())
            if (read.endsWith(CRLF + CRLF)) break
        }
        val line = read.toString().substringBefore(CRLF).trim()
        if (line.isEmpty()) return null
        return line.split(' ').getOrNull(1)
    }

    /** A page, because a browser is the thing reading this socket and a blank body reads as a broken app. */
    private fun respond(connection: Socket, status: Int, html: String) {
        val body = html.toByteArray(Charsets.UTF_8)
        val head = "HTTP/1.1 $status ${if (status == HTTP_OK) "OK" else "Not Found"}\r\n" +
            "Content-Type: text/html; charset=utf-8\r\n" +
            "Content-Length: ${body.size}\r\n" +
            "Cache-Control: no-store\r\n" +
            "Connection: close\r\n" +
            CRLF
        runCatching {
            connection.getOutputStream().use { output ->
                output.write(head.toByteArray(Charsets.US_ASCII))
                output.write(body)
                output.flush()
            }
        }
    }

    /** Lets go of the port. A wait in progress ends as *replaced*, since that is what closing one usually means. */
    fun close() {
        givenUp = true
        runCatching { socket.close() }
    }

    /**
     * Lets go of the port because the person said to stop. The distinction from [close] is the sentence the screen
     * gets: a wait that ended because another sign-in took this phone's port and a wait somebody ended by hand are
     * different answers to *what happened to my sign-in*, and one string covering both is how an abandoned sign-in
     * came to be reported as if something else had displaced it.
     */
    fun abandon(reason: String) {
        abandonedReason = reason
        runCatching { socket.close() }
    }

    @Volatile
    private var givenUp = false

    @Volatile
    private var abandonedReason: String? = null

    companion object {

        /**
         * Opens the listener. The fixed port is tried first and an ephemeral one taken if it is busy, because the port
         * is half of what this app tells an instance to call itself: holding one number steady keeps the connected
         * application this sign-in creates in Home Assistant recognisable across sign-ins, where an ephemeral port is
         * still a working sign-in with an odder name. A failure to bind either way is reported rather than swallowed:
         * it means this phone will not hand out a loopback socket, and no sign-in can land on that phone at all.
         */
        fun open(preferredPort: Int = PREFERRED_PORT): SignInListener {
            val loopback = InetAddress.getByName(LOOPBACK)
            val first = ServerSocket()
            first.reuseAddress = true
            try {
                first.bind(InetSocketAddress(loopback, preferredPort))
                return SignInListener(first)
            } catch (busy: IOException) {
                runCatching { first.close() }
            }
            val fallback = ServerSocket()
            try {
                fallback.bind(InetSocketAddress(loopback, 0))
            } catch (e: IOException) {
                runCatching { fallback.close() }
                throw e
            }
            return SignInListener(fallback)
        }

        /** Long enough to survive everything a login page can cost a person: a password manager's
         * autofill confirmation, a misread field corrected, a screen that locked mid-typing and had to be
         * unlocked, a second factor measured in minutes. Measured against this bench the night of
         * 2026-11-12: a sign-in whose login succeeded at six minutes reached a closed port and was refused,
         * and the person was told the browser had hung up — twice, then a third time after *Start over*
         * landed on the replaced listener. A wait this short throws away a completed sign-in; nothing
         * arriving after it is stale, because a code that arrives is spent and a code that does not is a
         * sign-in nobody finished. Read by [app.matterble.ui.SignInLegService] to size how long a sign-in is
         * worth holding a process up for. */
        internal const val LISTEN_TIMEOUT_MS = 30 * 60 * 1000

        /** Tried before an ephemeral port. Nothing else is known to want it; a collision costs a fallback, not a sign-in. */
        private const val PREFERRED_PORT = 43123

        private const val LOOPBACK = "127.0.0.1"
        private const val CALLBACK_PATH = "/callback"
        private const val CRLF = "\r\n"
        private const val MAX_REQUEST_BYTES = 8 * 1024
        private const val HTTP_OK = 200
        private const val HTTP_NOT_FOUND = 404

        private const val NOBODY_CAME_BACK =
            "the browser never brought the answer back to this phone"
        private const val REPLACED_BY_ANOTHER_SIGN_IN =
            "a newer sign-in took this phone's port"
        private const val CLOSED_EARLY =
            "the browser hung up on this phone before it said anything"

        private const val SIGNED_IN_HEAD = "Signed in"
        private const val SIGNED_IN_BODY =
            "Matter BLE Provisioner has the answer it was waiting for. This tab can be closed."
        /**
         * Asked to close itself once, quietly. A tab that arrived here by redirect is not a tab its own script may
         * close in every browser — Chrome refuses it and most refuse it too — but several do honor the attempt on a
         * page the person's sign-in just redirected, and a tab that closes is one less dead end standing between
         * the person and the answer. The text stays whatever the browser makes of the attempt.
         */
        private const val SIGNED_IN_SCRIPT = "<script>setTimeout(function(){window.close()},250);</script>"
        private const val SIGN_IN_REFUSED_HEAD = "Sign-in not accepted"
        private const val HOUSEKEEPING_HEAD = "Nothing to see here"
        private const val HOUSEKEEPING_BODY =
            "This port belongs to Matter BLE Provisioner, which was not expecting this particular request."
    }
}


/** What the browser is told when the sign-in came back wrong: the instance's own words, where it wrote any. */
private fun pageBodyOf(answer: SignInAnswer): String =
    escape(answer.detail ?: "the answer this phone asked for did not arrive in a shape it recognised")

private fun page(head: String, body: String, script: String = ""): String =
    "<!doctype html><html><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\">" +
        "<title>$head</title>$script</head><body style=\"font-family:sans-serif;margin:2em auto;max-width:32em\">" +
        "<h1>$head</h1><p>$body</p></body></html>"

private fun escape(text: String): String = text
    .replace("&", "&amp;")
    .replace("<", "&lt;")
    .replace(">", "&gt;")
