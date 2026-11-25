package app.matterble

import app.matterble.handoff.AddressProblem
import app.matterble.handoff.FireAnswer
import app.matterble.handoff.FrameReader
import app.matterble.handoff.FrameWriter
import app.matterble.handoff.HomeAssistantSettings
import app.matterble.handoff.HomeAssistantSocket
import app.matterble.handoff.MatterAnswer
import app.matterble.handoff.MintAnswer
import app.matterble.handoff.SocketTarget
import app.matterble.handoff.TakeAnswer
import app.matterble.handoff.asDelivery
import app.matterble.handoff.isAutomationReceipt
import app.matterble.handoff.socketTargetOf
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.net.URI

/**
 * The Home Assistant side of a pairing: the framing, the authentication exchange, the take, and the four verbs the
 * connect asks — a token, an event, whether Matter is here, what webhooks are registered — with what each kind of
 * server answer turns into for the run.
 *
 * A fake server on the loopback interface plays Home Assistant rather than a mock object standing in for it, because
 * the failure modes this client exists to survive are protocol failures — a truncated upgrade, a token rejected
 * mid-handshake, an error object instead of a boolean, a socket that says nothing at all — and a mock answers
 * questions the test already knows the answers to. Framing is checked both ways: the fake unmasks what the client
 * sends, so a client that wrote unmasked frames or mis-encoded a length would be caught here and not on a phone, and
 * the fake splits its own long answers across frames, because a server that fragments an answer is conforming and a
 * reader that hands back the first part is not.
 */
class HomeAssistantSocketTest {

    @Test
    fun handshakeAcceptValueIsTheOneTheStandardPublishes() {
        // RFC 6455 §1.3: the worked example every conforming implementation is required to reproduce.
        assertEquals("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", HomeAssistantSocket.acceptValueFor("dGhlIHNhbXBsZSBub25jZQ=="))
    }

    @Test
    fun framesRoundTripAtEveryLengthTheEncodingAdmits() {
        for (size in listOf(1, 125, 126, 70_000)) {
            val payload = ByteArray(size) { ('a'.code + it % 26).toByte() }
            val written = ByteArrayOutputStream()
            FrameWriter(written).frame(FrameReader.OPCODE_BINARY, payload)
            val frame = FrameReader(ByteArrayInputStream(written.toByteArray())).nextFrame()
            assertEquals("opcode of a $size-byte frame", FrameReader.OPCODE_BINARY, frame?.opcode)
            assertEquals("payload of a $size-byte frame", payload.toList(), frame?.payload?.toList())
        }
    }

    @Test
    fun aMessageSplitAcrossFramesIsReadAsOneMessage() {
        // A writer that splits a text message is conforming; a reader that hands back the first part is not.
        val split = unmasked(FrameReader.OPCODE_TEXT, false, """{"type":"auth_""") +
            unmasked(0x0, true, "required\"}")
        assertEquals("""{"type":"auth_required"}""", FrameReader(ByteArrayInputStream(split)).nextText())
    }

    @Test
    fun aPingIsAnsweredThroughTheCallbackAndACloseFrameEndsTheRead() {
        // Neither control belongs in the text stream: a reader that returns a ping as a message, or that waits past a
        // close for a text frame that will never arrive, turns a dead connection into a timeout.
        val written = ByteArrayOutputStream()
        FrameWriter(written).frame(FrameReader.OPCODE_PING, byteArrayOf(7))
        FrameWriter(written).frame(FrameReader.OPCODE_CLOSE, ByteArray(0))
        var ping: ByteArray? = null
        val reader = FrameReader(ByteArrayInputStream(written.toByteArray())) { ping = it }
        assertNull(reader.nextText())
        assertEquals(listOf<Byte>(7), ping?.toList())
    }

    @Test
    fun aSuccessfulCommandIsDispatchedAndCarriesTheWholeSetupRecord() {
        withServer(FakeServer.Behaviour.ACCEPTS) { server ->
            val answer = HomeAssistantSocket.takeHandoff(settings(server.url), 44366802, "192.168.1.130", 4_000)
            assertEquals(TakeAnswer.Dispatched(null), answer)
            val auth = server.fromClient.firstOrNull { it.second.contains("access_token") }
            assertNotNull("the client never authenticated", auth)
            assertTrue(auth!!.second.contains("\"access_token\":\"secret-token\""))
            val command = server.fromClient.firstOrNull { it.second.contains("commission_on_network") }
            assertNotNull("the client never sent the command", command)
            for (expected in listOf(
                "\"id\":1",
                "\"type\":\"matter/commission_on_network\"",
                "\"pin\":44366802",
                "\"ip_addr\":\"192.168.1.130\"",
            )) {
                assertTrue("$expected missing from ${command!!.second}", command.second.contains(expected))
            }
        }
    }

    @Test
    fun interleavedTrafficIsSteppedOverAndAPingIsAnswered() {
        withServer(FakeServer.Behaviour.CHATTERS) { server ->
            val answer = HomeAssistantSocket.takeHandoff(settings(server.url), 44366802, "192.168.1.130", 4_000)
            assertEquals(TakeAnswer.Dispatched(null), answer)
            val pong = server.fromClient.firstOrNull { it.first == FrameReader.OPCODE_PONG }
            assertNotNull("a ping came back unanswered, so the server may drop the connection", pong)
            assertEquals(listOf<Byte>(1, 2, 3), pong!!.third?.toList())
        }
    }

    @Test
    fun aRejectedTokenIsADenialAndNotATransientFailure() {
        withServer(FakeServer.Behaviour.DENIES_TOKEN) { server ->
            val answer = HomeAssistantSocket.takeHandoff(settings(server.url), 44366802, "192.168.1.130", 4_000)
            assertEquals(TakeAnswer.Denied("Invalid access token"), answer)
        }
    }

    @Test
    fun aRefusedCommandKeepsTheServersOwnWords() {
        withServer(FakeServer.Behaviour.REFUSES_COMMAND) { server ->
            val answer = HomeAssistantSocket.takeHandoff(settings(server.url), 44366802, "192.168.1.130", 4_000)
            assertEquals(TakeAnswer.Refused("matter_server is not installed"), answer)
        }
    }

    @Test
    fun aServerWithoutAuthenticationGoesStraightToTheCommand() {
        withServer(FakeServer.Behaviour.NO_AUTH_REQUIRED) { server ->
            val answer = HomeAssistantSocket.takeHandoff(settings(server.url), 44366802, "192.168.1.130", 4_000)
            assertEquals(TakeAnswer.Dispatched(null), answer)
        }
    }

    @Test
    fun anUpgradeThatNeverHappenedMeansTheAddressIsNotASocketServer() {
        withServer(FakeServer.Behaviour.NOT_A_WEBSOCKET) { server ->
            val answer = HomeAssistantSocket.takeHandoff(settings(server.url), 44366802, "192.168.1.130", 4_000)
            assertTrue("expected Unreachable, got $answer", answer is TakeAnswer.Unreachable)
            val detail = (answer as TakeAnswer.Unreachable).detail.orEmpty()
            assertTrue("the wording should name the status, got: $detail", detail.contains("404"))
        }
    }

    @Test
    fun aHandoverThatDiesMidTransactionIsUnreachableRatherThanADenial() {
        withServer(FakeServer.Behaviour.CLOSES_AFTER_UPGRADE) { server ->
            val answer = HomeAssistantSocket.takeHandoff(settings(server.url), 44366802, "192.168.1.130", 4_000)
            assertTrue("expected Unreachable, got $answer", answer is TakeAnswer.Unreachable)
        }
    }

    @Test
    fun silenceInsideTheTimeoutIsUnreachable() {
        withServer(FakeServer.Behaviour.GIVES_NO_REPLY) { server ->
            // Both budgets small here: the one behind the command is a commissioning attempt by default, and this
            // fake is only ever a fake.
            val answer = HomeAssistantSocket.takeHandoff(settings(server.url), 44366802, "192.168.1.130", 700, 700)
            assertEquals(TakeAnswer.Unreachable("no answer inside the timeout"), answer)
        }
    }

    @Test
    fun aServerThatWasNeverFilledInIsNotCalledUnreachable() {
        val answer = HomeAssistantSocket.takeHandoff(
            HomeAssistantSettings(serverUrl = "  ", accessToken = "t"),
            44366802,
            "192.168.1.130",
        )
        assertEquals(TakeAnswer.Misconfigured("HA_TAKE_NO_SERVER"), answer)
    }

    @Test
    fun anAddressThatIsNotAUrlIsRefusedBeforeAnySocketIsOpened() {
        val answer = HomeAssistantSocket.takeHandoff(
            HomeAssistantSettings(serverUrl = "ftp://host.example/", accessToken = "t"),
            44366802,
            "192.168.1.130",
        )
        assertEquals(TakeAnswer.Misconfigured("HA_TAKE_BAD_URL"), answer)
    }

    @Test
    fun aRecordWithoutAnAddressAsksTheServerToBrowseForTheDeviceItself() {
        // A record with no operational listener is not a command with a null in it: this server answers argument
        // validation before it does anything else, and the member's absence is the browse-only form it accepts.
        withServer(FakeServer.Behaviour.ACCEPTS) { server ->
            assertEquals(
                TakeAnswer.Dispatched(null),
                HomeAssistantSocket.takeHandoff(settings(server.url), 44366802, null, 4_000),
            )
            val command = server.fromClient.firstOrNull { it.second.contains("commission_on_network") }
            assertNotNull("the client never sent the command", command)
            assertFalse(
                "a browse-only command arrived carrying an address: ${command!!.second}",
                command.second.contains("ip_addr"),
            )
        }
    }

    @Test
    fun theSocketPathIsDerivedBehindWhateverPathTheBaseCarries() {
        // A typed REST address is a prefix, not the socket: guessing wrong here costs no error, because a proxy
        // answers an upgrade sent at the wrong path by quietly not upgrading at all.
        assertEquals("/api/websocket", HomeAssistantSocket.socketPathOf(URI("https://ha.home")))
        assertEquals("/api/websocket", HomeAssistantSocket.socketPathOf(URI("https://hass.example.com/api/")))
        assertEquals(
            "/local/ha/api/websocket",
            HomeAssistantSocket.socketPathOf(URI("https://ha.home/local/ha/api")),
        )
        assertEquals(
            "/api/websocket",
            HomeAssistantSocket.socketPathOf(URI("wss://ha.home/api/websocket")),
        )
    }

    // --- the four verbs, and the one session they share ---

    @Test
    fun aMintedTokenComesBackWithTheVersionTheServerReported() {
        // The mint is the first moment the app learns what it is talking to, so the version the `auth_ok` frame
        // carried is part of the answer and not something the connection card has to ask a second time for.
        withServer(FakeServer.Behaviour.MINTS_TOKEN) { server ->
            val answer = HomeAssistantSocket.mintLongLivedToken(server.url, "secret-token", "matter-ble", 365, 4_000)
            assertEquals(MintAnswer.Minted("long-lived-token-42", "2026.1.0"), answer)
            assertEquals("HA_CONNECTED", answer.noticeCode)
            val mint = server.fromClient.firstOrNull { it.second.contains("long_lived_access_token") }
            assertNotNull("the client never asked for a token", mint)
            // The listing every mint runs first took id 1, so the mint itself is the conversation's second command.
            for (expected in listOf("\"id\":2", "\"client_name\":\"matter-ble\"", "\"lifespan\":365")) {
                assertTrue("$expected missing from ${mint!!.second}", mint.second.contains(expected))
            }
            assertTrue(
                "a mint on a clean instance gave up a row anyway",
                server.fromClient.none { (opcode, text, _) ->
                    opcode == FrameReader.OPCODE_TEXT && text.contains("delete_refresh_token")
                },
            )
        }
    }

    @Test
    fun aRefusedMintIsAFailedSignInInTheServersOwnWords() {
        // `success: false` with an error object is what a websocket refusal looks like, and the difference between a
        // refusal and a dropped connection is the difference between *sign in again* and *try again later*.
        withServer(FakeServer.Behaviour.MINT_REFUSES) { server ->
            val answer = HomeAssistantSocket.mintLongLivedToken(server.url, "secret-token", "matter-ble", 365, 4_000)
            assertEquals(MintAnswer.MintRefused("this user cannot mint tokens"), answer)
            assertEquals("HA_SIGNIN_FAILED", answer.noticeCode)
        }
    }

    @Test
    fun aStaleRowUnderTheAppsOwnNameIsGivenUpBeforeAnotherIsMinted() {
        // Home Assistant refuses a second long-lived token under a name this user already holds, and the row it objects
        // to is this app's own from a sign-in whose token this phone no longer has — a reinstall, a second phone. The
        // instance says so with an `unknown_error` that names nothing, so the row is given up before the ask; giving up
        // the wrong row would take away somebody else's credential.
        withServer(FakeServer.Behaviour.LISTS_A_STALE_ROW) { server ->
            val answer = HomeAssistantSocket.mintLongLivedToken(server.url, "secret-token", "matter-ble", 365, 4_000)
            assertEquals(MintAnswer.Minted("long-lived-token-42", "2026.1.0"), answer)
            assertTrue(
                "no row was given up",
                server.awaitRecorded { (_, text, _) -> text.contains("delete_refresh_token") },
            )
            val revoked = server.fromClient.mapNotNull { (opcode, text, _) ->
                text.takeIf { opcode == FrameReader.OPCODE_TEXT && it.contains("delete_refresh_token") }
            }
            assertEquals("one row given up", 1, revoked.size)
            assertTrue("gave up the wrong row: ${revoked[0]}", revoked[0].contains("mine-from-an-earlier-sign-in"))
            assertFalse("touched another app's credential: ${revoked[0]}", revoked[0].contains("someone-elses-row"))
        }
    }

    @Test
    fun aTokenRefusedMidHandshakeIsAFailedSignInAndNotATransientOne() {
        withServer(FakeServer.Behaviour.DENIES_TOKEN) { server ->
            val answer = HomeAssistantSocket.mintLongLivedToken(server.url, "secret-token", "matter-ble", 365, 4_000)
            assertEquals(MintAnswer.MintDenied("Invalid access token"), answer)
            assertEquals("HA_SIGNIN_FAILED", answer.noticeCode)
        }
    }

    @Test
    fun aClosedSocketIsNobodyBeingReachableForEveryVerb() {
        // One behaviour, four verbs: a connection that dies before the greeting is the same event whoever was asked,
        // and each of these answer types has exactly one variant that means *nothing said anything*.
        withServer(FakeServer.Behaviour.CLOSES_AFTER_UPGRADE) { server ->
            assertTrue(
                HomeAssistantSocket.mintLongLivedToken(server.url, "t", "matter-ble", 30, 4_000)
                    is MintAnswer.Unreachable,
            )
            assertTrue(
                HomeAssistantSocket.fireEvent(server.url, "t", "matterble_handoff", "{}", 400, 4_000)
                    is FireAnswer.Unreachable,
            )
            assertTrue(HomeAssistantSocket.matterIntegration(server.url, "t", 4_000) is MatterAnswer.Unreachable)
        }
    }

    @Test
    fun anEventFiredWithAnAutomationSeenBehindItIsTheOnlyReceiptWorthHaving() {
        // Home Assistant hands out the subscription's id from its own counter, and here that id is 2 — the same number
        // the fire command carries. A client that matched answers on the number alone would read the event frame as
        // the command's answer, find no `success`, and report a refusal for a hand-off that worked.
        withServer(FakeServer.Behaviour.FIRES_WITH_RECEIPT) { server ->
            val answer = HomeAssistantSocket.fireEvent(
                server.url,
                "secret-token",
                "matterble_handoff",
                """{"pairing_code":"123-456-7"}""",
                watchAutomationMs = 3_000,
                timeoutMs = 4_000,
            )
            assertEquals(FireAnswer.Fired(true, "2026.1.0"), answer)
            assertEquals("HA_FIRED", answer.noticeCode)
            assertTrue(
                "the chatter's ping came back unanswered",
                server.awaitRecorded { (opcode, _, _) -> opcode == FrameReader.OPCODE_PONG },
            )
        }
    }

    @Test
    fun aReceiptThatArrivesBeforeTheCommandsOwnAnswerIsStillAReceipt() {
        // The order of two frames the server is writing is not a thing a client gets to assume.
        withServer(FakeServer.Behaviour.FIRES_RECEIPT_FIRST) { server ->
            val answer = HomeAssistantSocket.fireEvent(
                server.url,
                "secret-token",
                "matterble_handoff",
                """{"pairing_code":"123-456-7"}""",
                watchAutomationMs = 3_000,
                timeoutMs = 4_000,
            )
            assertEquals(FireAnswer.Fired(true, "2026.1.0"), answer)
        }
    }

    @Test
    fun anEventThatFiredWithNobodyListeningIsANoticeAndNotAFailure() {
        // The fire is the fact this app controls; whether an automation was written behind it is not. Saying so in a
        // notice code rather than a failure code is the difference between *set up the automation* and *try again*.
        withServer(FakeServer.Behaviour.FIRES_WITHOUT_RECEIPT) { server ->
            val answer = HomeAssistantSocket.fireEvent(
                server.url,
                "secret-token",
                "matterble_handoff",
                """{"pairing_code":"123-456-7"}""",
                watchAutomationMs = 400,
                timeoutMs = 4_000,
            )
            assertEquals(FireAnswer.Fired(false, "2026.1.0"), answer)
            assertEquals("HA_FIRED_NO_AUTOMATION", answer.noticeCode)
            assertFalse(
                "the take this run makes itself goes over this same socket whether or not anybody wrote an " +
                    "automation, so a hand-off that went on to succeed must not be coloured as a refusal two seconds " +
                    "before it succeeded",
                answer.asDelivery().refused,
            )
        }
    }

    @Test
    fun theSubscriptionGoesOutBeforeTheFireItIsWaitingFor() {
        // A subscription issued after the fire cannot see the fire: whatever the server's own answer said, the app
        // would be listening only from that moment on and would report an automation that ran as one that did not.
        withServer(FakeServer.Behaviour.FIRES_WITHOUT_RECEIPT) { server ->
            HomeAssistantSocket.fireEvent(
                server.url,
                "secret-token",
                "matterble_handoff",
                """{"pairing_code":"123-456-7"}""",
                watchAutomationMs = 400,
                timeoutMs = 4_000,
            )
            val sent = server.fromClient.map { it.second }
            val subscribed = sent.indexOfFirst { it.contains("subscribe_events") }
            val fired = sent.indexOfFirst { it.contains("fire_event") }
            assertTrue("no subscription went out: $sent", subscribed >= 0)
            assertTrue("no fire went out: $sent", fired >= 0)
            assertTrue("the fire went out first, so nothing could be seen running", subscribed < fired)
            assertEquals("the two commands on one socket must not share an id", true, sent[subscribed].contains("\"id\":1"))
            assertTrue(sent[fired].contains("\"id\":2"))
            // The record goes out as an object, so a receiving automation reads trigger.event.data.pairing_code.
            assertTrue(
                "the hand-off body arrived mangled: ${sent[fired]}",
                sent[fired].contains("\"event_data\":{\"pairing_code\":\"123-456-7\"}"),
            )
        }
    }

    @Test
    fun anEventTheServerRefusesKeepsItsOwnWords() {
        withServer(FakeServer.Behaviour.FIRES_REFUSED) { server ->
            val answer = HomeAssistantSocket.fireEvent(
                server.url,
                "secret-token",
                "matterble_handoff",
                """{"pairing_code":"123-456-7"}""",
                watchAutomationMs = 400,
                timeoutMs = 4_000,
            )
            assertEquals(FireAnswer.FireRefused("nothing listens for that event"), answer)
            assertEquals("HA_REFUSED", answer.noticeCode)
        }
    }

    @Test
    fun aServiceRegistryWithAMatterDomainIsAMatterIntegration() {
        withServer(FakeServer.Behaviour.SERVICES_WITH_MATTER) { server ->
            val answer = HomeAssistantSocket.matterIntegration(server.url, "secret-token", 4_000)
            assertEquals(MatterAnswer.Present("2026.1.0"), answer)
            assertEquals("HA_MATTER_PRESENT", answer.noticeCode)
            val command = server.fromClient.firstOrNull { it.second.contains("get_services") }
            assertNotNull("the client never asked what the server can do", command)
        }
    }

    @Test
    fun theIntegrationUnderItsOldNameIsStillTheIntegration() {
        withServer(FakeServer.Behaviour.SERVICES_WITH_LEGACY_MATTER) { server ->
            assertEquals(
                MatterAnswer.Present("2026.1.0"),
                HomeAssistantSocket.matterIntegration(server.url, "secret-token", 4_000),
            )
        }
    }

    @Test
    fun aRegistryReadWithoutAMatterDomainIsAnAbsenceAndNotAFailure() {
        withServer(FakeServer.Behaviour.SERVICES_WITHOUT_MATTER) { server ->
            val answer = HomeAssistantSocket.matterIntegration(server.url, "secret-token", 4_000)
            assertEquals(MatterAnswer.Absent("2026.1.0"), answer)
            assertEquals("HA_MATTER_ABSENT", answer.noticeCode)
        }
    }

    @Test
    fun aQuestionAboutServicesThatWasRefusedIsNotAnAbsence() {
        // *Could not ask* and *asked, and it is not there* are different sentences on a screen, and the second one is
        // only allowed when the server actually read its own registry.
        withServer(FakeServer.Behaviour.SERVICES_REFUSED) { server ->
            val answer = HomeAssistantSocket.matterIntegration(server.url, "secret-token", 4_000)
            assertEquals(MatterAnswer.Unreachable("Requires admin permissions"), answer)
        }
    }

    @Test
    fun theFourVerbsShareTheTakesRulesAboutWhichAddressIsASocket() {
        // A verb asked of an address that cannot name a socket is not that address's server being unreachable; the
        // scheme rule is the one the person learned from the take, and a refusal that quotes what was typed is the
        // only version of the message that tells them what to fix.
        assertEquals(AddressProblem.BLANK, (socketTargetOf("   ") as SocketTarget.Mistyped).problem)
        assertEquals(AddressProblem.WRONG_SCHEME, (socketTargetOf("ftp://host.example/") as SocketTarget.Mistyped).problem)
        assertEquals(AddressProblem.NOT_A_URL, (socketTargetOf("ha home") as SocketTarget.Mistyped).problem)
        assertEquals(AddressProblem.NO_HOST, (socketTargetOf("http:///api") as SocketTarget.Mistyped).problem)
        assertEquals(
            SocketTarget.Socket(true, "ha.home", 443, "/api/websocket"),
            socketTargetOf("https://ha.home"),
        )
        assertEquals(
            SocketTarget.Socket(false, "127.0.0.1", 8123, "/local/ha/api/websocket"),
            socketTargetOf("http://127.0.0.1:8123/local/ha/api"),
        )
        assertEquals(
            SocketTarget.Socket(true, "ha.home", 9443, "/api/websocket"),
            socketTargetOf("wss://ha.home:9443/api/websocket"),
        )
        withServer(FakeServer.Behaviour.NOT_A_WEBSOCKET) { server ->
            val answer = HomeAssistantSocket.matterIntegration(server.url, "t", 4_000)
            assertTrue("expected an unreachable, got $answer", answer is MatterAnswer.Unreachable)
            assertTrue(
                "the wording should name the status, got: ${answer.detail}",
                answer.detail.orEmpty().contains("404"),
            )
        }
    }

    @Test
    fun chatterAndAnotherSubscriptionsEventsAreNotTheReceipt() {
        // Loose matching is deliberate, but a frame that cannot be placed is not counted: a `_LOGGER` line and an event
        // pushed for somebody else's subscription both say nothing about whether this hand-off was automated on.
        val ours = """{"id":9,"type":"event","event":{"event_type":"automation_triggered","data":{"name":"Hand off"}}}"""
        assertTrue(isAutomationReceipt(ours, "9", "matterble_handoff"))
        assertTrue(
            "the fired event itself is proof enough, whatever the subscription was",
            isAutomationReceipt("""{"id":9,"type":"event","event":{"event_type":"matterble_handoff"}}""", "9", "matterble_handoff"),
        )
        assertFalse(isAutomationReceipt("""{"type":"_LOGGER","message":"slow"}""", "9", "matterble_handoff"))
        assertFalse(isAutomationReceipt(ours.replace("\"id\":9", "\"id\":4"), "9", "matterble_handoff"))
        assertFalse(isAutomationReceipt("""{"id":9,"type":"result","success":true}""", "9", "matterble_handoff"))
    }

    private fun settings(url: String) = HomeAssistantSettings(
        serverUrl = url,
        accessToken = "secret-token",
    )

}
