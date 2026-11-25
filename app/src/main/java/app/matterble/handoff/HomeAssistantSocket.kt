package app.matterble.handoff

import app.matterble.json.JsonValue
import app.matterble.json.asText
import app.matterble.json.jsonMember
import app.matterble.json.jsonNumber
import app.matterble.json.jsonObject
import app.matterble.json.jsonText
import app.matterble.json.messageMember
import app.matterble.json.parseJson
import app.matterble.json.render
import app.matterble.json.textMember
import java.io.Closeable
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URI
import java.security.MessageDigest
import java.util.Base64
import java.util.Random
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * The one thing this app does over a WebSocket: talk to a running Home Assistant about a device.
 *
 * HTTP cannot do it. Measured against the running server, the Matter integration's commissioning verbs live on
 * `GET /api/websocket` only — they are in the command list the socket's `ready` frame carries and absent from
 * `GET /api/services` — and no automation can reach them either, because there is no `matter` commissioning *service*
 * in the registry. A phone that wants a hand-off acted on therefore has to speak the socket itself.
 *
 * There is no WebSocket client to use. Android ships one through API 36 — `java/net/http` is not in `android.jar` at
 * all — so this is the trade the app already makes on the Bluetooth side: hand-roll the layer, keep it to the
 * conversations it is needed for. The framing is a text frame out and a text frame back, and the upgrade is a plain
 * HTTP request. What is not here is a connection pool or a keepalive of this client's making: one connect carries the
 * commands of one press, because the connection that mints a token is the same connection that asks whether Matter is
 * loaded and that fires a hand-off, and three connections for three things a person asked once would only cost more.
 *
 * What the take's verdict is *not* is "the device was taken". Measured against this server on 2026-11-10 (Home
 * Assistant 2026.11.1 with the Matter integration loaded): `auth_ok`, the command, and 192 seconds before the result
 * frame came back `success: false` — "Commission failed: node discovery failed: No commissionable device was
 * discovered". The frame that answers a commissioning command is the end of the pairing attempt rather than an
 * acknowledgement of the command, so it arrives in seconds when the device is advertising and at the end of the
 * server's discovery budget when it is not. Hence [HomeAssistantSocket.takeHandoff]'s `answerTimeoutMs` is a
 * commissioning budget rather than a round trip, and a read deadline stated in seconds mistakes a server that is
 * working for one that is dead. The device's own attribute is what proves a second fabric arrived, and that is the next
 * step of the run rather than this file's business.
 */
sealed interface TakeAnswer {
    /** The code `strings.xml` renders this answer with. */
    val noticeCode: String

    /** The server's or the socket's own words, or null where there are none to quote. */
    val detail: String?

    /** Home Assistant took the command. It has not paired with anything yet, and still might fail to. */
    data class Dispatched(override val detail: String? = null) : TakeAnswer {
        override val noticeCode: String get() = "HA_TAKE_SENT"
    }

    /** The token is not good enough for a Matter command — these verbs are admin-scoped. */
    data class Denied(override val detail: String?) : TakeAnswer {
        override val noticeCode: String get() = "HA_TAKE_DENIED"
    }

    /** The server heard the command and said no, in its own words. */
    data class Refused(override val detail: String?) : TakeAnswer {
        override val noticeCode: String get() = "HA_TAKE_REFUSED"
    }

    /** The settings cannot name a socket: no server, or a URL whose scheme is neither http nor https. */
    data class Misconfigured(override val noticeCode: String) : TakeAnswer {
        override val detail: String? get() = null
    }

    /** Nothing answered, or something that was not a WebSocket answered. */
    data class Unreachable(override val detail: String?) : TakeAnswer {
        override val noticeCode: String get() = "HA_TAKE_UNREACHABLE"
    }
}


/**
 * Asking a running instance for a long-lived access token, which is what a sign-in is turned into before it is kept.
 *
 * The pair a browser hands back is the wrong thing for this app to store: Home Assistant expires a refresh token that
 * has sat unused for ninety days, and a commissioning tool is used three times a year, so a phone that was right when
 * the device was bought is quietly logged out by the time the second switch arrives
 * (`HANDOFF-PAIRING-PLAN.md` §Tier 1, Home Assistant's *Authentication API*). A long-lived token is minted instead, is
 * listed under its client name on the owner's own Security page, and can be revoked there by name. What it costs is one
 * more command on a socket that is already open — and the version the server reported while opening it, which the
 * answer carries because a mint is the first moment this app learns what it is talking to, and a connection card that
 * quotes a version has a version rather than a guess on it.
 */
sealed interface MintAnswer {
    /** The code `strings.xml` renders this answer with. */
    val noticeCode: String

    /** The server's or the socket's own words, or null where there are none to quote. */
    val detail: String?

    /** A token for this app, under the name it will be found and revoked by. */
    data class Minted(val token: String, val haVersion: String?) : MintAnswer {
        override val noticeCode: String get() = "HA_CONNECTED"
        override val detail: String? get() = null
    }

    /** The credential the sign-in left behind did not reach the token commands. */
    data class MintDenied(override val detail: String?) : MintAnswer {
        override val noticeCode: String get() = "HA_SIGNIN_FAILED"
    }

    /** The server took the minting command and answered it with a no, in its own words. */
    data class MintRefused(override val detail: String?) : MintAnswer {
        override val noticeCode: String get() = "HA_SIGNIN_FAILED"
    }

    /** Nothing answered, or nothing that speaks this protocol. */
    data class Unreachable(override val detail: String?) : MintAnswer {
        override val noticeCode: String get() = "HA_UNREACHABLE"
    }
}


/**
 * The hand-off as an event on the instance's own bus, and what came back of watching for it.
 *
 * Firing an event is the door this app hands a record through: nothing to mint, copy or mistype, the payload keeps
 * the member names `HANDOFF-TO-MATTERJS-SERVER.md` §9 documents, and a person who wants the record types an event
 * name once, on the Home Assistant side, where that name is then quoted back on the phone's screen
 * (`HANDOFF-PAIRING-PLAN.md` §Tier 2). The catch is one every fire shares: `fire_event`'s own result frame proves the
 * bus took the event, not that anything was listening for it, so an address answering `200` would have proved no more.
 * So this answer is not read off that receipt but off a `subscribe_events` on `automation_triggered` issued *before*
 * the fire — the first honest word this app can get short of the device's own `CommissionedFabrics` count. Its absence
 * is a notice and not a failure, because an event nobody automated on is still an event that fired.
 */
sealed interface FireAnswer {
    /** The code `strings.xml` renders this answer with. */
    val noticeCode: String

    /** The server's or the socket's own words, or null where there are none to quote. */
    val detail: String?

    /** The bus took the event; [sawAutomationRun] says whether an automation was seen running behind it. */
    data class Fired(val sawAutomationRun: Boolean, val haVersion: String?) : FireAnswer {
        override val noticeCode: String get() = if (sawAutomationRun) "HA_FIRED" else "HA_FIRED_NO_AUTOMATION"
        override val detail: String? get() = null
    }

    /** The token does not reach the event bus. */
    data class FireDenied(override val detail: String?) : FireAnswer {
        override val noticeCode: String get() = "HA_DENIED"
    }

    /** The server took the command and said no, in its own words. */
    data class FireRefused(override val detail: String?) : FireAnswer {
        override val noticeCode: String get() = "HA_REFUSED"
    }

    /** Nothing answered, or nothing that speaks this protocol. */
    data class Unreachable(override val detail: String?) : FireAnswer {
        override val noticeCode: String get() = "HA_UNREACHABLE"
    }
}


/**
 * Whether this instance has the Matter integration at all.
 *
 * Worth asking before a run rather than after one: `matter/commission_on_network` is a command *of* that integration,
 * so an instance without it answers a take with a refusal minutes into a run whose commissioning window has by then
 * been opened, and by then expires. A refusal of the question itself is [MatterAnswer.Unreachable] and not [MatterAnswer.Absent] —
 * *could not ask* and *asked, and it is not there* are different words to say to a person, and this app keeps the
 * second state only when it earned it.
 */
sealed interface MatterAnswer {
    /** The code `strings.xml` renders this answer with. */
    val noticeCode: String

    /** The server's or the socket's own words, or null where there are none to quote. */
    val detail: String?

    /** A `matter` or `matter_server` domain is in the service registry. */
    data class Present(val haVersion: String?) : MatterAnswer {
        override val noticeCode: String get() = "HA_MATTER_PRESENT"
        override val detail: String? get() = null
    }

    /** The registry was read, and neither domain is in it. */
    data class Absent(val haVersion: String?) : MatterAnswer {
        override val noticeCode: String get() = "HA_MATTER_ABSENT"
        override val detail: String? get() = null
    }

    /** Nothing answered, or the answer was not a service registry. */
    data class Unreachable(override val detail: String?) : MatterAnswer {
        override val noticeCode: String get() = "HA_UNREACHABLE"
    }
}


/**
 * Asks Home Assistant to commission the device whose commissioning window the run just opened.
 *
 * Two fields go out: the pairing code and the device's address. Those are the two the running server accepts —
 * `setup_discriminator` is listed in the command schema and refused at runtime (`not a valid option at
 * 'setup_discriminator'`), and the setup payload carries no PBKDF parameters to send in any case. The code is the one
 * the run wrote into its hand-off record, which for a window this app opened is *not* the code on the device's label.
 *
 * The kept value is a base URL typed for the REST side of the integration, so the scheme is swapped here: `http` and
 * `https` become the socket schemes, an already-typed `ws`/`wss` is honoured, and anything else is the settings'
 * mistake rather than the server's. A path on the front of the base is kept as the prefix it is and the socket's own
 * path is derived behind it, which is what a proxied Home Assistant needs (see [socketPathOf]).
 */
object HomeAssistantSocket {

    /** Connect, upgrade and authenticate inside this budget; a long command's answer has its own, longer one. */
    private const val EXCHANGE_TIMEOUT_MS = 20_000

    /**
     * The answer budget of the take command alone: a commissioning attempt, not a round trip. The measured browse
     * failure quoted on this file's header took 192 s, which is a server's own discovery timeout ending in a refusal
     * rather than a network being slow; a deadline that lands inside the server's own races the answer this whole leg
     * exists to read, so the budget has to be visibly past it rather than near it.
     */
    private const val ANSWER_TIMEOUT_MS = 5 * 60 * 1000

    /** How long [fireEvent] waits after the fire for an automation to be seen running behind the event. */
    private const val WATCH_AUTOMATION_MS = 5_000

    fun takeHandoff(
        settings: HomeAssistantSettings,
        passcode: Int,
        deviceAddress: String?,
        timeoutMs: Int = EXCHANGE_TIMEOUT_MS,
        answerTimeoutMs: Int = ANSWER_TIMEOUT_MS,
    ): TakeAnswer = withConversation(
        baseUrl = settings.serverUrl,
        accessToken = settings.accessToken,
        timeoutMs = timeoutMs,
        // Two codes, because they are two things a person can act on differently: nothing typed yet, versus something
        // typed that cannot be an address. Home Assistant's own answer is never one of them.
        mistyped = {
            TakeAnswer.Misconfigured(if (it.problem == AddressProblem.BLANK) "HA_TAKE_NO_SERVER" else "HA_TAKE_BAD_URL")
        },
        denied = { TakeAnswer.Denied(it) },
        unreachable = { TakeAnswer.Unreachable(it) },
    ) { session, _ -> takeVerdict(session, passcode, deviceAddress, answerTimeoutMs) }

    /**
     * The take command, and the verdict read off the frame that answers it.
     *
     * The socket's read deadline is widened to [answerTimeoutMs] before the command goes out — see the measured 192 s
     * in this file's header — because the frame that answers a commissioning command is not a receipt: it is what this
     * server sends when the pairing attempt behind the command ends, and that attempt is a commissioning of a real
     * device. The address goes only when the record has one: a null in that member is arg-validation bait, and the
     * member's absence is what a browse-only commissioning looks like.
     */
    private fun takeVerdict(
        session: HomeAssistantSession,
        passcode: Int,
        deviceAddress: String?,
        answerTimeoutMs: Int,
    ): TakeAnswer = when (
        val answer = session.command(
            listOfNotNull(
                "type" to jsonText("matter/commission_on_network"),
                "pin" to jsonNumber(passcode),
                deviceAddress?.let { "ip_addr" to jsonText(it) },
            ),
            deadlineMs = answerTimeoutMs,
        )
    ) {
        // A plain null result is not wording worth quoting the user at.
        is CommandAnswer.Success -> TakeAnswer.Dispatched(answer.frame.textMember("result")?.takeIf { it != "null" })
        is CommandAnswer.Rejected ->
            TakeAnswer.Refused(answer.frame.messageMember("the server refused the command without saying why"))

        is CommandAnswer.Ended -> TakeAnswer.Unreachable(answer.detail)
    }

    /**
     * Mints a long-lived access token for this app with the command Home Assistant documents for exactly that,
     * `{"type":"auth/long_lived_access_token","client_name":…,"lifespan":…}`, whose result is the token itself.
     * [clientName] is the string the token is listed and revoked by on the owner's Security page, and [lifespanDays] is
     * in days — Home Assistant's own picker tops out at ten years, so a longer request is a request the person cannot
     * undo through the UI they actually have.
     *
     * The token that comes back belongs to whoever signed in, groups included: this mints a long-lived *credential*,
     * not an escalated one, which is why a mint paid for by a non-admin sign-in still cannot buy [listWebhooks].
     *
     * The ask is preceded by giving up any row this user already holds under [clientName], because the instance refuses
     * a second token of the same name and refuses it with an error that says nothing about why: see
     * [revokeTokenNamed].
     */
    fun mintLongLivedToken(
        baseUrl: String,
        accessToken: String,
        clientName: String,
        lifespanDays: Int,
        timeoutMs: Int = EXCHANGE_TIMEOUT_MS,
    ): MintAnswer = withConversation(
        baseUrl = baseUrl,
        accessToken = accessToken,
        timeoutMs = timeoutMs,
        mistyped = { MintAnswer.Unreachable(it.words) },
        denied = { MintAnswer.MintDenied(it) },
        unreachable = { MintAnswer.Unreachable(it) },
    ) { session, haVersion ->
        // The row first, the ask second: the instance's duplicate-name check raises a plain ValueError inside its own
        // handler, so what reaches this socket is `unknown_error` and the person reads *the server would not mint a
        // token* about this app's own leftovers. Measured against a live instance on 2026-11-11: this app's log said
        // `Unknown error` while the instance's log said `matter-ble-provisioner already exists`. Nothing about a
        // refusal this generic can be reacted to, so the state that causes it is cleared beforehand instead.
        revokeTokenNamed(session, clientName, timeoutMs)
        when (val answer = askForToken(session, clientName, lifespanDays, timeoutMs)) {
            is CommandAnswer.Success -> mintedToken(answer.frame)?.let { MintAnswer.Minted(it, haVersion) }
                ?: MintAnswer.MintRefused("the server minted a token this app could not read")

            else -> MintAnswer.MintRefused(answer.failureWords("the server would not mint a token"))
        }
    }

    /** The mint command, once, with the id this session chose for it. */
    private fun askForToken(
        session: HomeAssistantSession,
        clientName: String,
        lifespanDays: Int,
        timeoutMs: Int,
    ): CommandAnswer = session.command(
        listOf(
            "type" to jsonText("auth/long_lived_access_token"),
            "client_name" to jsonText(clientName),
            "lifespan" to jsonNumber(lifespanDays),
        ),
        deadlineMs = timeoutMs,
    )

    /**
     * Gives up the signed-in user's token rows listed under exactly [clientName]: `auth/refresh_tokens` to list them,
     * `auth/delete_refresh_token` for each that matches. Only this app's own name is touched, so what goes is a
     * credential the person can no longer use from this phone — the token in it left when the app was reinstalled, the
     * sign-in was redone, or a second phone signed in — and the Security page is left holding the one named row it is
     * meant to show rather than one row per sign-in. A row whose id the server no longer recognises is refused and
     * ignored: it was not this app's to keep.
     */
    private fun revokeTokenNamed(session: HomeAssistantSession, clientName: String, timeoutMs: Int) {
        val listed = session.command(
            listOf("type" to jsonText("auth/refresh_tokens")),
            deadlineMs = timeoutMs,
        )
        val rows = (jsonMember((listed as? CommandAnswer.Success)?.frame, "result") as? JsonValue.JsonArray)?.items
            .orEmpty()
        for (row in rows) {
            val entry = row as? JsonValue.JsonObject ?: continue
            if (entry.member("client_name").asText() != clientName) continue
            val id = entry.member("id").asText() ?: continue
            session.command(
                listOf(
                    "type" to jsonText("auth/delete_refresh_token"),
                    "refresh_token_id" to jsonText(id),
                ),
                deadlineMs = timeoutMs,
            )
        }
    }

    /**
     * Fires the hand-off at the instance's own event bus: `{"type":"fire_event","event_type":…,"event_data":…}`, one of
     * the documented websocket commands, so what the person's automation reads is `trigger.event.data` and the payload
     * keeps the member names the hand-off record uses.
     *
     * The subscription goes out before the fire, on [AUTOMATION_TRIGGERED], because an event frame arriving after the
     * fire is the only word available that an automation actually ran; the fire's own `success: true` proves only that
     * the bus took it. [watchAutomationMs] is the budget for that word and nothing else — a hand-off whose event fired
     * with no automation behind it is [FireAnswer.Fired] with `sawAutomationRun` false, which is a notice rather than a
     * failure.
     *
     * [dataJson] goes out as written when it parses as JSON, so the record's member names survive the trip; a body that
     * is not JSON goes out quoted rather than producing a frame the server cannot read at all.
     */
    fun fireEvent(
        baseUrl: String,
        accessToken: String,
        eventType: String,
        dataJson: String,
        watchAutomationMs: Int = WATCH_AUTOMATION_MS,
        timeoutMs: Int = EXCHANGE_TIMEOUT_MS,
    ): FireAnswer = withConversation(
        baseUrl = baseUrl,
        accessToken = accessToken,
        timeoutMs = timeoutMs,
        mistyped = { FireAnswer.Unreachable(it.words) },
        denied = { FireAnswer.FireDenied(it) },
        unreachable = { FireAnswer.Unreachable(it) },
    ) { session, haVersion ->
        // Subscribe first: an event that fires before the subscription exists is an event nobody can be shown to have
        // seen. Home Assistant answers a subscription with the id its event frames will carry, and that id is what a
        // receipt is matched on — this socket now carries more than one command at a time, so anything else is guessing.
        val asked = session.command(
            listOf(
                "type" to jsonText("subscribe_events"),
                "event_type" to jsonText(AUTOMATION_TRIGGERED),
            ),
            deadlineMs = timeoutMs,
        )
        val subscription = (asked as? CommandAnswer.Success)?.let { subscriptionIdOf(it.frame) }
        var sawAutomationRun = false
        val fired = session.command(
            listOf(
                "type" to jsonText("fire_event"),
                "event_type" to jsonText(eventType),
                "event_data" to (parseJson(dataJson)?.render() ?: jsonText(dataJson)),
            ),
            deadlineMs = timeoutMs,
            // A receipt can cross the socket before the answer frame of the command that caused it does; the order of
            // two frames the server is writing is not a thing a client gets to assume.
            onOther = { frame -> if (isAutomationReceipt(frame, subscription, eventType)) sawAutomationRun = true },
        )
        when {
            fired is CommandAnswer.Success && !sawAutomationRun -> {
                // The hand-off is over from here on, so anything that goes wrong from here costs a receipt and not the
                // hand-off: a connection that dies mid-watch still leaves an event that fired.
                FireAnswer.Fired(session.awaitReceipt(subscription, eventType, watchAutomationMs) != null, haVersion)
            }

            fired is CommandAnswer.Success -> FireAnswer.Fired(true, haVersion)
            else -> FireAnswer.FireRefused(fired.failureWords("the server would not take the event"))
        }
    }

    /**
     * Asks what this server can do — `{"type":"get_services"`, whose result is the service registry keyed by domain —
     * and reads one thing out of the answer: whether a `matter` or `matter_server` domain is in it. Both spellings are
     * checked because the integration shipped renamed, the registry's keys are the integration's own, and an instance
     * old enough to still call it `matter_server` is a working Matter integration rather than an absence.
     */
    fun matterIntegration(baseUrl: String, accessToken: String, timeoutMs: Int = EXCHANGE_TIMEOUT_MS): MatterAnswer =
        withConversation(
            baseUrl = baseUrl,
            accessToken = accessToken,
            timeoutMs = timeoutMs,
            mistyped = { MatterAnswer.Unreachable(it.words) },
            denied = { MatterAnswer.Unreachable(it) },
            unreachable = { MatterAnswer.Unreachable(it) },
        ) { session, haVersion ->
            when (val answer = session.command(listOf("type" to jsonText("get_services")), deadlineMs = timeoutMs)) {
                is CommandAnswer.Success -> {
                    val registry = jsonMember(answer.frame, "result") as? JsonValue.JsonObject
                    when {
                        registry == null -> MatterAnswer.Unreachable("get_services answered no service registry")
                        registry.members.any { it.first in MATTER_DOMAINS } -> MatterAnswer.Present(haVersion)
                        else -> MatterAnswer.Absent(haVersion)
                    }
                }

                else -> MatterAnswer.Unreachable(
                    answer.failureWords("the server would not say what services it has"),
                )
            }
        }

    /**
     * Where the socket is, given a base URL typed for the REST side of this integration. The kept value's path is a
     * prefix and not the answer: an address ending in `/api` is Home Assistant's REST root, a proxied instance lives
     * under a prefix of its own, and only the last spelling is the socket itself. Guessing wrong here costs no error —
     * a proxy answers an upgrade sent at the wrong path by quietly not upgrading, which is why this is derived and
     * tested rather than typed.
     */
    internal fun socketPathOf(endpoint: URI): String {
        val base = endpoint.path.trimEnd('/')
        return when {
            base.endsWith(SOCKET_PATH) -> base
            base.endsWith("/api") -> "$base/websocket"
            else -> "$base$SOCKET_PATH"
        }
    }

    /**
     * One conversation, started identically for every verb: the address read, the socket opened, the upgrade asked
     * for, the token spent — and then the caller's own verdict read off the frames, with the socket-shaped failures
     * translated into whatever the verb in question calls them.
     *
     * The mapping is three parameters rather than one shared failure type precisely because the verbs do not agree on
     * the words: an instance that refuses a Matter command is a refusal, one that refuses the hand-off is a denied
     * event, and one that will not mint a token is a failed sign-in. Everything that can go wrong before a command is
     * spoken they do agree on, and it is one of [mistyped], [denied] or [unreachable].
     */
    private fun <A> withConversation(
        baseUrl: String,
        accessToken: String,
        timeoutMs: Int,
        mistyped: (SocketTarget.Mistyped) -> A,
        denied: (String?) -> A,
        unreachable: (String?) -> A,
        verdict: (HomeAssistantSession, String?) -> A,
    ): A {
        // A `when` rather than an `if`, because the address has to arrive at the other end of this call already known
        // to be one that can be opened: a mistyped base is this app's mistake, and no socket has been asked for one.
        val target = when (val address = socketTargetOf(baseUrl)) {
            is SocketTarget.Socket -> address
            is SocketTarget.Mistyped -> return mistyped(address)
        }
        return try {
            openSocket(if (target.secure) "wss" else "ws", target.host, target.port, timeoutMs).use { socket ->
                handshake(socket.getInputStream(), socket.getOutputStream(), target.host, target.path, newHandshakeKey())
                HomeAssistantSession(socket, accessToken).use { session ->
                    when (val admission = session.authenticate()) {
                        is Admission.Admitted -> verdict(session, admission.haVersion)
                        is Admission.RefusedToken -> denied(admission.detail)
                        is Admission.NotThisProtocol -> unreachable(admission.detail)
                    }
                }
            }
        } catch (refusal: SocketHandshakeRefusal) {
            unreachable(refusal.message)
        } catch (lost: IOException) {
            unreachable(socketMessage(lost))
        }
    }

    /**
     * The socket. A `wss://` URL gets an [javax.net.ssl.SSLSocket] opened straight to the host, which is also the
     * form that verifies the certificate against that host — the wrapping-after-connecting form needs an extra
     * field set to keep the same check, and this exchange has no reason to carry one.
     */
    private fun openSocket(scheme: String, host: String, port: Int, timeoutMs: Int): Socket {
        if (scheme != "wss") {
            return Socket().apply {
                connect(InetSocketAddress(host, port), timeoutMs)
                soTimeout = timeoutMs
            }
        }
        val tls = (SSLSocketFactory.getDefault() as SSLSocketFactory).createSocket(host, port) as SSLSocket
        tls.soTimeout = timeoutMs
        tls.startHandshake()
        return tls
    }

    /** The upgrade request, and the check that what came back is an upgrade of *this* key. */
    private fun handshake(input: InputStream, output: OutputStream, host: String, path: String, key: String) {
        val request = buildString {
            append("GET ").append(path).append(" HTTP/1.1\r\n")
            append("Host: ").append(host).append("\r\n")
            append("Upgrade: websocket\r\n")
            append("Connection: Upgrade\r\n")
            append("Sec-WebSocket-Key: ").append(key).append("\r\n")
            append("Sec-WebSocket-Version: 13\r\n")
            append("\r\n")
        }
        output.write(request.toByteArray(Charsets.US_ASCII))
        output.flush()

        // Byte at a time, and no reader with a buffer: a buffered one takes the first frame of the conversation with
        // the headers whenever the two arrive in one segment, which on a LAN they sometimes do.
        val status = readLine(input)
            ?: throw SocketHandshakeRefusal("the server closed the upgrade request")
        val number = status.substringAfter(' ', "").substringBefore(' ').toIntOrNull() ?: 0
        val headers = mutableMapOf<String, String>()
        while (true) {
            val line = readLine(input) ?: break
            if (line.isEmpty()) break
            val separator = line.indexOf(':')
            if (separator > 0) headers[line.substring(0, separator).lowercase()] = line.substring(separator + 1).trim()
        }
        if (number != 101) {
            throw SocketHandshakeRefusal(
                when (number) {
                    401, 403 -> "HTTP $number on the upgrade; a Matter command needs an admin token"
                    404 -> "no websocket at that path (HTTP 404)"
                    0 -> "the server answered ${status.trim()} instead of switching protocols"
                    else -> "the upgrade was refused with HTTP $number"
                }
            )
        }
        val accepted = headers["sec-websocket-accept"]
        if (accepted != null && accepted != acceptValueFor(key)) {
            throw SocketHandshakeRefusal("the upgrade came back with an accept value for a different key")
        }
    }

    /** One CRLF-terminated line, read a byte at a time so nothing past the headers is consumed with them. */
    private fun readLine(input: InputStream): String? {
        val text = StringBuilder()
        while (true) {
            val byte = input.read()
            if (byte < 0) return if (text.isEmpty()) null else text.toString()
            if (byte == '\n'.code) return text.toString()
            if (byte != '\r'.code) text.append(byte.toChar())
        }
    }

    /** Sixteen random bytes in base64: the form RFC 6455 asks a client to send. */
    private fun newHandshakeKey(): String =
        Base64.getEncoder().encodeToString(ByteArray(16).also { Random().nextBytes(it) })

    /** The accept value a correct server derives from the key; a mismatch is a proxy, not a WebSocket server. */
    internal fun acceptValueFor(key: String): String {
        val digest = MessageDigest.getInstance("SHA-1")
            .digest((key + HANDSHAKE_GUID).toByteArray(Charsets.US_ASCII))
        return Base64.getEncoder().encodeToString(digest)
    }

    /** Why the socket gave up, in words a screen can quote: the OS's own message, not a stack trace. */
    internal fun socketMessage(failure: IOException): String = when (failure) {
        is java.net.SocketTimeoutException -> "no answer inside the timeout"
        is java.net.ConnectException -> failure.message ?: "nothing listening at that address"
        is java.net.UnknownHostException -> "no host by that name"
        is javax.net.ssl.SSLException -> "the TLS handshake failed: " + (failure.message ?: failure.javaClass.simpleName)
        else -> failure.message ?: failure.javaClass.simpleName
    }

    /** What a command that did not succeed says about itself, in the one line a verb's answer type can carry. */
    private fun CommandAnswer.failureWords(fallback: String): String = when (this) {
        is CommandAnswer.Success -> fallback
        is CommandAnswer.Rejected -> frame.messageMember(fallback)
        is CommandAnswer.Ended -> detail ?: fallback
    }

    private const val HANDSHAKE_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
    private const val SOCKET_PATH = "/api/websocket"
    internal const val DEFAULT_PORT = 80
    internal const val DEFAULT_TLS_PORT = 443

    /** The event Home Assistant fires when an automation runs, which is where a hand-off's receipt is looked for. */
    internal const val AUTOMATION_TRIGGERED = "automation_triggered"

    /** The two domain names the Matter integration has shipped under. */
    internal val MATTER_DOMAINS = listOf("matter", "matter_server")
}


/** A WebSocket handshake whose upgrade never completed; the message is what the screen quotes. */
internal class SocketHandshakeRefusal(message: String) : IOException(message)


/** How a socket got past its door: authenticated, or what stopped it there. */
internal sealed interface Admission {

    /** Authenticated. [haVersion] is the `ha_version` of the frame that welcomed us, when there was one to read. */
    data class Admitted(val haVersion: String?) : Admission

    /** The server asked for a token and this app either keeps none or keeps one it will not spend. */
    data class RefusedToken(val detail: String?) : Admission

    /** Something answered the greeting that was not this protocol, or nothing answered it at all. */
    data class NotThisProtocol(val detail: String?) : Admission
}


/** What one command came back with, before any verb has read a meaning into it. */
internal sealed interface CommandAnswer {

    /** `success: true`. [frame] is the whole answer frame, members as written: what a verb wanted is in it. */
    data class Success(val frame: String) : CommandAnswer

    /** `success: false`, or an `error` object where the boolean should have been. [frame] has the server's words. */
    data class Rejected(val frame: String) : CommandAnswer

    /** No frame answered this command: the socket was over before one arrived. */
    data class Ended(val detail: String?) : CommandAnswer
}


/**
 * One authenticated conversation with one Home Assistant, carrying as many commands as its caller has.
 *
 * This is the half of the websocket that the pairing flow needs and the take never asked for: connecting, minting and
 * probing is one press, and one press wants one connection — three connections for three commands costs three TLS
 * handshakes to a device that is trying to finish before a commissioning window closes, and it makes "the same server
 * answered all three" an assumption instead of a fact. The cost of sharing a connection is correlation: Home Assistant
 * answers commands in whatever order it likes and interleaves its own chatter, so every command is tagged with the id
 * this client chose and every answer is read back by that id. Nothing else can tell two answers apart — the server's
 * own `request_id` counts differently again, and event frames reuse the same number space as subscriptions.
 *
 * A read that runs out its deadline is not this class's problem: [java.net.SocketTimeoutException] propagates to the
 * verb, which is the only thing that knows whether the deadline was a round trip or a commissioning.
 */
internal class HomeAssistantSession(
    private val socket: Socket,
    private val accessToken: String,
) : Closeable {

    private val writer = FrameWriter(socket.getOutputStream())
    private val reader = FrameReader(socket.getInputStream()) { payload -> writer.pong(payload) }

    /** The id the next command goes out with. */
    private var nextCommandId = FIRST_COMMAND_ID

    /**
     * The greeting, the token, and whether this is a conversation at all.
     *
     * A server that asks for no authentication at all — a local instance with auth turned off, which is a real and
     * common configuration — goes straight through, which is the same path with the token step missing rather than a
     * second code path: `auth_ok` and `ready` both mean the socket is ours to send commands on.
     */
    fun authenticate(): Admission {
        val greeting = reader.nextText()
            ?: return Admission.NotThisProtocol("the socket closed before Home Assistant spoke")
        when (greeting.textMember("type") ?: "nothing") {
            "auth_required" -> {
                if (accessToken.isBlank()) return Admission.RefusedToken("the server asked for a token and none is kept")
                writer.text("""{"type":"auth","access_token":${jsonText(accessToken)}}""")
                val answer = reader.nextText()
                    ?: return Admission.NotThisProtocol("the socket closed before the token was answered")
                return when (answer.textMember("type") ?: "nothing") {
                    "auth_ok" -> Admission.Admitted(answer.textMember("ha_version"))
                    "auth_invalid" -> Admission.RefusedToken(answer.messageMember("the token was refused"))
                    else -> Admission.NotThisProtocol(
                        "answered ${answer.textMember("type") ?: "nothing"} where auth_ok was expected",
                    )
                }
            }

            "auth_ok", "ready" -> return Admission.Admitted(greeting.textMember("ha_version"))
            else -> return Admission.NotThisProtocol(
                "answered ${greeting.textMember("type") ?: "nothing"} before any command",
            )
        }
    }

    /**
     * Sends one command and hands back the frame that answers it.
     *
     * [members] is the command without its id — the id is this session's to choose, because a session that has sent
     * three commands is the only thing in the room that knows which answer belongs to which. [deadlineMs] is set as the
     * socket's read timeout before the command goes out, so a caller that wants a longer answer budget than the
     * conversation's asks for it here rather than by mutating the socket behind this class's back. Frames that answer
     * something else — a `pong`, Home Assistant's `_LOGGER` chatter, an `event` pushed on some subscription, another
     * command's result — are stepped over, and [onOther] is offered each one on the way past so a caller can notice the
     * one it is actually waiting for.
     */
    fun command(
        members: List<Pair<String, String?>>,
        deadlineMs: Int,
        onOther: (String) -> Unit = {},
    ): CommandAnswer {
        val id = nextCommandId++
        socket.soTimeout = deadlineMs
        writer.text(jsonObject(listOf("id" to jsonNumber(id)) + members))
        while (true) {
            val frame = reader.nextText()
                ?: return CommandAnswer.Ended("the socket closed before the command was answered")
            // An `event` frame can carry this id and still not be the answer: subscription ids are the server's to
            // hand out, and they live in the same number space as the ids this client picks.
            if (frame.textMember("id") == id.toString() && frame.textMember("type") != "event") {
                return if (frame.textMember("success") == "true") {
                    CommandAnswer.Success(frame)
                } else {
                    CommandAnswer.Rejected(frame)
                }
            }
            onOther(frame)
        }
    }

    /**
     * Keeps reading until a frame [isAutomationReceipt] accepts turns up, and hands that frame back.
     *
     * Nothing here is a failure. By the time this is called the hand-off has already been accepted by the bus, so a
     * connection that dies mid-wait or a deadline that expires costs the app its receipt and not its work — the honest
     * report of which is *the event fired and nothing said back*, not *the server went away*.
     */
    fun awaitReceipt(subscriptionId: String?, eventType: String, deadlineMs: Int): String? {
        socket.soTimeout = deadlineMs.coerceAtLeast(1)
        return try {
            receiptFrame(subscriptionId, eventType)
        } catch (quiet: IOException) {
            null
        }
    }

    /** The read itself, with no exception handling in the way: a frame that is not a receipt does not end the wait. */
    private fun receiptFrame(subscriptionId: String?, eventType: String): String? {
        while (true) {
            val frame = reader.nextText() ?: return null
            if (isAutomationReceipt(frame, subscriptionId, eventType)) return frame
        }
    }

    override fun close() {
        runCatching { socket.close() }
    }

    private companion object {
        /** Ids start at one and count up; the first command a session sends is the one its caller most cares about. */
        private const val FIRST_COMMAND_ID = 1
    }
}


/** Why a kept address cannot name a socket. */
internal enum class AddressProblem {

    /** Nothing was typed, which is a form field and not a mistake. */
    BLANK,

    /** Something was typed, and it is not a URL. */
    NOT_A_URL,

    /** A URL with a scheme this client has no transport for; only http, https and the two ws forms are spoken. */
    WRONG_SCHEME,

    /** A scheme with nothing behind it. */
    NO_HOST,
}


/** A typed address, read as far as it can be read: either where the websocket of this server is, or what is wrong with it. */
internal sealed interface SocketTarget {

    /** [words] is the problem said back in one line, with what was typed quoted, for a screen to quote in turn. */
    data class Mistyped(val problem: AddressProblem, val typed: String) : SocketTarget {
        val words: String
            get() = when (problem) {
                AddressProblem.BLANK -> "no server address was kept"
                AddressProblem.NOT_A_URL -> "\u201c$typed\u201d is not a URL"
                AddressProblem.WRONG_SCHEME -> "\u201c$typed\u201d does not carry a scheme this socket speaks"
                AddressProblem.NO_HOST -> "\u201c$typed\u201d has no host in it"
            }
    }

    /** Where the socket lives, and whether it wants TLS. */
    data class Socket(
        val secure: Boolean,
        val host: String,
        val port: Int,
        val path: String,
    ) : SocketTarget
}


/**
 * Reads a base URL typed for the REST side of this integration as an address to open a socket on. Every verb goes
 * through here, so the scheme rule a person learns once — http, https, ws and wss, with a path kept as a prefix — holds
 * for the connect exactly as it holds for the take, and a refusal is read off the same rules rather than off whichever
 * verb happened to be asked.
 */
internal fun socketTargetOf(baseUrl: String): SocketTarget {
    val typed = baseUrl.trim()
    if (typed.isBlank()) return SocketTarget.Mistyped(AddressProblem.BLANK, typed)
    val endpoint = runCatching { URI(typed) }.getOrNull() ?: return SocketTarget.Mistyped(AddressProblem.NOT_A_URL, typed)
    val secure = when (endpoint.scheme?.lowercase()) {
        "https", "wss" -> true
        "http", "ws" -> false
        else -> return SocketTarget.Mistyped(AddressProblem.WRONG_SCHEME, typed)
    }
    val host = endpoint.host?.takeIf { it.isNotBlank() }
        ?: return SocketTarget.Mistyped(AddressProblem.NO_HOST, typed)
    val port = endpoint.port.takeIf { it > 0 }
        ?: if (secure) HomeAssistantSocket.DEFAULT_TLS_PORT else HomeAssistantSocket.DEFAULT_PORT
    return SocketTarget.Socket(secure, host, port, HomeAssistantSocket.socketPathOf(endpoint))
}


/** The member names Home Assistant has answered `auth/long_lived_access_token` with besides a bare token string. */
private val MINTED_TOKEN_MEMBERS = listOf("long_lived_access_token", "access_token", "token")

/**
 * The token a successful `auth/long_lived_access_token` mint came back with. The documented answer is the token as a
 * bare string; the object forms are read too, because a rename of a member is exactly the kind of thing that would
 * otherwise turn a working sign-in into *the server minted a token this app could not read*.
 */
internal fun mintedToken(frame: String): String? {
    val token = when (val result = jsonMember(frame, "result")) {
        is JsonValue.JsonText -> result.value
        is JsonValue.JsonObject -> MINTED_TOKEN_MEMBERS.firstNotNullOfOrNull { result.member(it)?.asText() }
        else -> null
    }
    return token?.takeIf { it.isNotBlank() }
}

/**
 * The id a subscription's event frames will carry, read out of the frame that answered the `subscribe_events` command.
 * Home Assistant answers a subscription with `{"result":{"id":7}}` and then pushes `{"id":7,"type":"event",…}`; a bare
 * number is also honoured, because that is what a subscription answer looked like before the wrapper existed.
 */
internal fun subscriptionIdOf(frame: String): String? = when (val result = jsonMember(frame, "result")) {
    is JsonValue.JsonObject -> result.member("id")?.asText()
    is JsonValue.JsonNumber, is JsonValue.JsonText -> result.asText()
    else -> null
}

/** The code a refused command was answered with, or null when the server refused without naming one. */
internal fun refusalCode(frame: String): String? =
    (jsonMember(frame, "error") as? JsonValue.JsonObject)?.member("code")?.asText()

/**
 * Whether a frame arriving on the socket is the receipt [HomeAssistantSocket.fireEvent] watches for: an `event` frame of
 * this session's own subscription whose event is either `automation_triggered` — the event Home Assistant fires when an
 * automation runs — or the very event that was just fired.
 *
 * Deliberately loose, and for two reasons. The attribute shape of `automation_triggered` is unconfirmed against the
 * running instance (`HANDOFF-PAIRING-PLAN.md` §Tier 2), and a receipt that is matched too tightly is worse than no
 * receipt at all, because it quietly turns *an automation ran* into *nobody noticed*. So the frame's own subscription id
 * outranks the event's name, and a frame that cannot be placed is not counted rather than counted.
 */
internal fun isAutomationReceipt(frame: String, subscriptionId: String?, firedType: String): Boolean {
    if (frame.textMember("type") != "event") return false
    val carrier = frame.textMember("id")
    if (subscriptionId != null && carrier != null && carrier != subscriptionId) return false
    val fired = frame.textMember("event")?.textMember("event_type")
    return fired == null || fired == HomeAssistantSocket.AUTOMATION_TRIGGERED || fired == firedType
}


/**
 * Reads frames. Continuations are assembled, a `ping` is answered through [onPing] on the way past, `close` ends the
 * stream, and frames masked by the server — legal, if unusual — are unmasked rather than assumed away. One frame at a
 * time is the whole budget of this class, which is why it can be this size.
 */
internal class FrameReader(private val input: InputStream, private val onPing: (ByteArray) -> Unit = {}) {

    /** The next text frame's contents, or null once the peer has closed or the socket has run out. */
    fun nextText(): String? {
        val body = java.io.ByteArrayOutputStream()
        while (true) {
            val frame = nextFrame() ?: return null
            when (frame.opcode) {
                // Text and binary accumulate across frames because an answer over 125 bytes is split by the server,
                // and a Home Assistant answer with any state behind it is comfortably over one frame.
                OPCODE_CONTINUATION, OPCODE_TEXT, OPCODE_BINARY -> {
                    body.write(frame.payload)
                    if (frame.isFinal) return String(body.toByteArray(), Charsets.UTF_8)
                }
                OPCODE_PING -> onPing(frame.payload)
                OPCODE_CLOSE -> return null
                else -> Unit // a pong answering our own ping, or an opcode this conversation has no use for
            }
        }
    }

    /** One frame, header decoded and payload unmasked. Control frames come back as they are. */
    fun nextFrame(): WebSocketFrame? {
        val first = input.read()
        if (first < 0) return null
        val final = first and 0x80 != 0
        val opcode = first and 0x0F
        val second = input.read()
        if (second < 0) throw EOFException("a WebSocket frame header was cut short")
        val masked = second and 0x80 != 0
        val declared = second and 0x7F
        // The two extended forms replace the 7-bit field; reading the decoded value back and testing it again makes a
        // 127-byte message look like a 64-bit length and eats the first eight bytes of its body.
        val length = when (declared) {
            126 -> readCount(2).toInt()
            127 -> {
                val wide = readCount(8)
                if (wide > MAX_FRAME) throw IOException("a $wide-byte frame is more text than this app asked for")
                wide.toInt()
            }
            else -> declared
        }
        val mask = if (masked) ByteArray(4).also { readFully(it) } else null
        val payload = ByteArray(length).also { readFully(it) }
        if (mask != null) {
            for (index in payload.indices) {
                payload[index] = (payload[index].toInt() xor mask[index % 4].toInt()).toByte()
            }
        }
        return WebSocketFrame(opcode, payload, final)
    }

    private fun readCount(bytes: Int): Long {
        var value = 0L
        repeat(bytes) {
            val next = input.read()
            if (next < 0) throw EOFException("a WebSocket frame length was cut short")
            value = (value shl 8) or next.toLong()
        }
        return value
    }

    private fun readFully(target: ByteArray) {
        var offset = 0
        while (offset < target.size) {
            val read = input.read(target, offset, target.size - offset)
            if (read < 0) throw EOFException("a WebSocket frame body was cut short")
            offset += read
        }
    }

    companion object {
        const val OPCODE_CONTINUATION = 0x0
        const val OPCODE_TEXT = 0x1
        const val OPCODE_BINARY = 0x2
        const val OPCODE_CLOSE = 0x8
        const val OPCODE_PING = 0x9
        const val OPCODE_PONG = 0xA

        /** Home Assistant answers are small; a frame this wide means something is talking the wrong protocol. */
        const val MAX_FRAME = 8L * 1024 * 1024
    }
}

/** One decoded frame. [isFinal] is false only on the first part of a split message. */
internal class WebSocketFrame(val opcode: Int, val payload: ByteArray, val isFinal: Boolean)

/** Writes frames. RFC 6455 requires every frame a *client* sends to be masked, with a fresh key each time. */
internal class FrameWriter(private val output: OutputStream) {

    private val random = Random()

    fun text(payload: String) = frame(OPCODE_TEXT, payload.toByteArray(Charsets.UTF_8))

    fun pong(payload: ByteArray) = frame(OPCODE_PONG, payload)

    fun frame(opcode: Int, payload: ByteArray) {
        val mask = ByteArray(4).also { random.nextBytes(it) }
        val header = java.io.ByteArrayOutputStream(14)
        header.write(0x80 or opcode)
        when {
            payload.size < 126 -> header.write(0x80 or payload.size)
            payload.size <= 0xFFFF -> {
                header.write(0x80 or 126)
                header.write(payload.size ushr 8)
                header.write(payload.size and 0xFF)
            }
            else -> {
                header.write(0x80 or 127)
                for (shift in 7 downTo 0) header.write(((payload.size.toLong() ushr (8 * shift)) and 0xFF).toInt())
            }
        }
        header.write(mask)
        output.write(header.toByteArray())
        output.write(ByteArray(payload.size) { (payload[it].toInt() xor mask[it % 4].toInt()).toByte() })
        output.flush()
    }

    companion object {
        private const val OPCODE_TEXT = 0x1
        private const val OPCODE_PONG = 0xA
    }
}
