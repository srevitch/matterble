package app.matterble

import app.matterble.fabric.HandoffRecordView
import app.matterble.handoff.HomeAssistantClient
import app.matterble.handoff.HomeAssistantSettings
import app.matterble.handoff.ServerAnswer
import app.matterble.handoff.hostOf
import app.matterble.handoff.normalizedServerUrl
import app.matterble.handoff.serverUrlProblem
import java.net.ServerSocket
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * Where a hand-off goes, and what a server answers about itself. The address rules are checked as written because they
 * are the part a person types by hand; the exchange itself is driven against a one-request server on the loopback
 * interface, so the verdicts are read off a real status line and a real body rather than off a fake that agrees in
 * advance.
 *
 * The distinction worth the most here is the one between *the address is Home Assistant* and *this phone can hand a
 * device to it*: the second needs a token and the first only needs a port, so a `401` is a yes to the question that
 * was asked and a gap in what this phone holds — and the two must not arrive at the screen as the same sentence.
 */
class HomeAssistantClientTest {

    // --- the address, which is typed by hand ---

    @Test
    fun `a saved url keeps its scheme and loses its padding`() {
        assertEquals("http://homeassistant.home:8123", normalizedServerUrl("  http://homeassistant.home:8123/  "))
        // The scheme's own case is the one thing kept, because a person who typed upper case meant that scheme.
        assertEquals("HTTPS://host", normalizedServerUrl("HTTPS://host/"))
    }

    @Test
    fun `every way a base url can be wrong is named`() {
        assertEquals("HA_URL_MISSING", serverUrlProblem("   "))
        assertEquals("HA_URL_SCHEME", serverUrlProblem("homeassistant.home:8123"))
        assertEquals("HA_URL_SCHEME", serverUrlProblem("ftp://host"))
        assertEquals("HA_URL_HOST", serverUrlProblem("http://"))
        assertEquals("HA_URL_SPACE", serverUrlProblem("http://two hosts"))
        assertNull(serverUrlProblem("http://homeassistant.home:8123"))
    }

    @Test
    fun `asking a server that was never named fails before any request opens`() {
        assertEquals("HA_URL_MISSING", HomeAssistantClient.askStatus(HomeAssistantSettings()).noticeCode)
    }

    // --- the exchange, driven against a server on the loopback interface ---

    @Test
    fun `testing the connection asks for status and wears the token when one is kept`() {
        val served = serveOnce(200, """{"message":"API running."}""")

        val answer = HomeAssistantClient.askStatus(settingsTo(served.port, token = "eyJhbGci.abc"))

        assertTrue(answer is ServerAnswer.Accepted, "expected accepted, got $answer")
        val request = served.awaitRequest()
        assertTrue(request.startsWith("GET /api/ HTTP/1.1"), request)
        assertTrue(request.contains("Authorization: Bearer eyJhbGci.abc"), request)
    }

    @Test
    fun `a refusal is reported as a refusal with the server's own words`() {
        val served = serveOnce(404, """{"message":"Not found."}""")

        val refused = HomeAssistantClient.askStatus(settingsTo(served.port)) as ServerAnswer.Refused

        assertEquals("HA_REFUSED", refused.noticeCode)
        assertEquals(404, refused.status)
        assertTrue(refused.detail!!.contains("Not found."), refused.detail.orEmpty())
    }

    /** A wrong token and a token with no rights both look like this, and the screen says *refused by the server*. */
    @Test
    fun `an http refusal over an access token is named as a denial`() {
        val served = serveOnce(401, "")

        val answer = HomeAssistantClient.askStatus(settingsTo(served.port, token = "a-real-token"))

        assertEquals("HA_DENIED", answer.noticeCode)
    }

    /**
     * The other half of the same status. A `401` to a request that wore no credential is the server asking for one,
     * and reading it as a rejected token sends the person to re-mint a thing they never had; the answer here is
     * *pair with this server*.
     */
    @Test
    fun `a 401 to a request that carried no token is the server asking for one`() {
        val served = serveOnce(401, "")

        val answer = HomeAssistantClient.askStatus(settingsTo(served.port))

        assertEquals("HA_NEEDS_CREDENTIAL", answer.noticeCode)
    }

    /** Wrong host, server down, phone off that network — the socket's reason, not a bare *failed*. */
    @Test
    fun `a server that is not there is reported as silence`() {
        val answer = HomeAssistantClient.askStatus(settingsTo(closedLoopbackPort()))

        assertTrue(answer is ServerAnswer.Unreachable, "expected unreachable, got $answer")
        assertFalse(answer.detail.isNullOrBlank(), "the socket's reason has to come through: ${answer.detail}")
    }

    // --- the body, which is what an automation on the other end has to work from ---

    @Test
    fun `the record goes in whole and beside it only what the run knows`() {
        val record = HandoffRecordView.parse(
            """{"mode":"wifi","address":"172.16.4.81","port":5540,"passcode":277327766,""" +
                """"windowExpiresAtEpochSeconds":1800000000,"windowOpen":true,"commissionedFabrics":1}""",
        )

        val body = HomeAssistantClient.handoffEventData(
            record = record,
            ssid = "Guest \"Upstairs\" 5G",
            bleAddress = "EF:5F:C8:6A:1F:C3",
            fabricIdHex = "0x0000000000000002",
            appVersion = "1.0",
            postedAtEpochSeconds = 1_800_000_100L,
        )

        // Verbatim: the record is a format this app writes elsewhere, and a re-escaping of it here would be a second one.
        assertTrue(body.contains("\"handoff\":" + record.copyBlob), body)
        assertTrue(body.contains("\"source\":\"matter-ble-provisioner\""), body)
        assertTrue(body.contains("\"sourceVersion\":\"1.0\""), body)
        assertTrue(body.contains("\"commissionedSsid\":\"Guest \\\"Upstairs\\\" 5G\""), body)
        assertTrue(body.contains("\"bleAddress\":\"EF:5F:C8:6A:1F:C3\""), body)
        assertTrue(body.contains("\"fabricId\":\"0x0000000000000002\""), body)
        assertTrue(body.contains("\"postedAtEpochSeconds\":1800000100"), body)
    }

    /** A run that never learned a field says nothing about it, rather than saying something plausible. */
    @Test
    fun `a field the run did not learn is sent as nothing at all`() {
        val record = HandoffRecordView.parse("""{"mode":"wifi","windowOpen":false}""")

        val body = HomeAssistantClient.handoffEventData(
            record = record,
            ssid = "   ",
            bleAddress = null,
            fabricIdHex = null,
            appVersion = null,
            postedAtEpochSeconds = 1L,
        )

        assertTrue(body.contains("\"commissionedSsid\":null"), body)
        assertTrue(body.contains("\"bleAddress\":null"), body)
        assertFalse(body.contains("\"bleAddress\":\"null\""), "an absent field must not read as the word null: $body")
    }

    /**
     * The reachability question is deliberately dumber than an HTTP request: it asks whether a socket opens, because a
     * server that answers `401` or refuses a certificate is *there*, and only a machine the phone cannot route to is
     * not. So an open port with nobody serving a request to it is a yes.
     */
    @Test
    fun `a port that answers is reachable and a port that does not is silence`() {
        val open = ServerSocket(0)
        try {
            assertTrue(HomeAssistantClient.answersAt("http://127.0.0.1:${open.localPort}"))
            assertTrue(HomeAssistantClient.answersAt("http://127.0.0.1:${open.localPort}/api/"))
        } finally {
            open.close()
        }
        assertFalse(HomeAssistantClient.answersAt("http://127.0.0.1:${closedLoopbackPort()}"))
        assertFalse(HomeAssistantClient.answersAt("not a url"), "an address with no host to dial is not reachable")
    }

    /**
     * There is one door, so the sentence a screen shows names an event rather than choosing between doors — and with no
     * server named there is no route to describe at all, which is a different answer from the event's name.
     */
    @Test
    fun `a hand-off names the event it fires, and nothing is named before a server is`() {
        assertNull(HomeAssistantSettings().handoffTarget)
        assertEquals(
            HomeAssistantSettings.EVENT_TYPE,
            HomeAssistantSettings(serverUrl = "http://ha:8123").handoffTarget,
        )
        assertEquals(
            HomeAssistantSettings.EVENT_TYPE,
            HomeAssistantSettings(serverUrl = "http://ha:8123", accessToken = "t").handoffTarget,
        )
    }

    /** Every socket question needs both halves: an address to open and a token to spend. */
    @Test
    fun `the socket is only offered once the server is named and signed in to`() {
        assertFalse(HomeAssistantSettings(serverUrl = "http://ha:8123").canUseSocket)
        assertFalse(HomeAssistantSettings(accessToken = "t").canUseSocket)
        assertTrue(HomeAssistantSettings(serverUrl = "http://ha:8123", accessToken = "t").canUseSocket)
    }

    /** A name the server announced for itself beats a host, a host beats nothing, and an empty setting is empty. */
    @Test
    fun `the screen calls a server what it announced and a host when it announced nothing`() {
        assertEquals(
            "Kitchen",
            HomeAssistantSettings(serverUrl = "http://172.16.0.7:8123", instanceName = "Kitchen").displayName,
        )
        assertEquals("172.16.0.7:8123", HomeAssistantSettings(serverUrl = "http://172.16.0.7:8123").displayName)
        assertEquals("", HomeAssistantSettings().displayName)
    }

    /** The port is part of the label rather than something to re-parse: the scheme is a fact the person already chose. */
    @Test
    fun `a host is read out of an address with its port and nothing else`() {
        assertEquals("ha.home:8123", hostOf("https://ha.home:8123/api"))
        assertEquals("ha.home", hostOf("ws://ha.home"))
        assertEquals("", hostOf("http://"))
        assertEquals("", hostOf("not a url"))
    }

    private fun settingsTo(port: Int, token: String = "") = HomeAssistantSettings(
        serverUrl = "http://127.0.0.1:$port",
        accessToken = token,
    )
}
