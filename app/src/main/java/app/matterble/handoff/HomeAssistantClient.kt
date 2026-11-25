package app.matterble.handoff

import app.matterble.fabric.HandoffRecordView
import app.matterble.json.jsonNumber
import app.matterble.json.jsonObject
import app.matterble.json.jsonText
import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.MalformedURLException
import java.net.Socket
import java.net.URI
import java.net.URL

/**
 * What a question asked of a hand-off server over plain HTTP answered. Every variant carries what the screen quotes:
 * an answer needs no explanation, a refusal needs the server's own words, and a request that went nowhere needs the
 * operating system's reason rather than a bare "failed" — the same rule the Stage C notices follow.
 */
sealed interface ServerAnswer {
    /** The code `strings.xml` renders this answer with. */
    val noticeCode: String

    /** The server's or the socket's own words, or null where there are none to quote. */
    val detail: String?

    /**
     * The address answered with something. For Home Assistant's own status endpoint that is a yes with a body —
     * `{"message":"API running."}` — and it says the machine and the port are there, which is all this question can
     * ask. What the instance can be *asked to do* is the socket's answer, not this one.
     */
    data class Accepted(override val detail: String?) : ServerAnswer {
        override val noticeCode: String get() = "HA_REACHABLE"
    }

    /** The server is there and said no, in its own words. A token with no rights looks like this. */
    data class Refused(val status: Int, override val detail: String?) : ServerAnswer {
        override val noticeCode: String get() = if (status == 401 || status == 403) "HA_DENIED" else "HA_REFUSED"
    }

    /**
     * A `401`/`403` to a request that went out with no credential on it. `Refused` is the wrong word for this: nothing
     * was refused, because nothing was offered — the server is asking for a credential this phone does not hold, which
     * is a thing to add rather than a thing that is broken. It is a separate answer because the reading the person
     * needs from a tokenless `401` is *"pair with this server"*, not *"your token is bad"*.
     */
    data class NeedsCredential(val status: Int, override val detail: String?) : ServerAnswer {
        override val noticeCode: String get() = "HA_NEEDS_CREDENTIAL"
    }

    /** The settings cannot produce a request: no server named, or a URL with no scheme on the front of it. */
    data class Misconfigured(override val noticeCode: String) : ServerAnswer {
        override val detail: String? get() = null
    }

    /** Nothing answered — wrong host, server down, phone off that network. [detail] is the socket's own words. */
    data class Unreachable(override val detail: String?) : ServerAnswer {
        override val noticeCode: String get() = "HA_UNREACHABLE"
    }
}

/**
 * Asks a hand-off server whether it is there, and on what address. Over `HttpURLConnection`, because that is the whole
 * HTTP client an app that carries no networking dependency has: two verbs, one header, and a status code. A hand-off
 * itself no longer crosses here — it is fired as an event over the socket in [HomeAssistantSocket] — so what is left
 * on this side is the two questions that do not need a credential to be worth asking.
 *
 * Cleartext is allowed on purpose (the manifest says so): the server this is aimed at is on the same LAN as the phone,
 * and a Matter commissioning server on a home network is reached over `http://` more often than not. The token crosses
 * that in the clear, which is the trade the LAN makes; `https://` is what a server with a certificate gets, and nothing
 * here stops it.
 */
object HomeAssistantClient {

    /**
     * Whether the machine behind this address answers on its port at all. Asked as a bare TCP connect and not as an
     * HTTP request on purpose: an HTTP question brings Home Assistant's own answers along — a server with no token
     * answers `401`, which is a *yes*, and a server with a self-signed certificate answers `SSLHandshakeException`,
     * which is neither a yes nor an absence. The question worth asking before a browser is handed over is only whether
     * the phone can reach the port; what sits behind it is the browser's to judge, and a browser at least knows how to
     * ask about a certificate.
     *
     * Measured 2026-11-11 against the bench instance: Home Assistant containerised on a bridged Docker network puts its
     * bridge address in its own announcement, which is a real address on the announcing machine and unroutable from
     * the phone that heard it. A sentence naming the address is something a person can act on; a browser opened onto a
     * timeout is not.
     */
    fun answersAt(baseUrl: String, timeoutMs: Int = PROBE_TIMEOUT_MS): Boolean {
        val target = runCatching { URI(baseUrl.trim().trimEnd('/')) }.getOrNull() ?: return false
        val host = target.host?.takeIf { it.isNotBlank() } ?: return false
        val port = target.port.takeIf { it > 0 }
            ?: if (target.scheme?.equals("https", ignoreCase = true) == true) HTTPS_PORT else HTTP_PORT
        return try {
            Socket().use { it.connect(InetSocketAddress(host, port), timeoutMs) }
            true
        } catch (e: IOException) {
            false
        }
    }

    /**
     * GETs Home Assistant's status endpoint. Two answers are worth having apart from the rest: this app cannot tell a
     * wrong token from a server that is not there until it has been told which, and a *Test* press is exactly the
     * moment to be told.
     */
    fun askStatus(settings: HomeAssistantSettings): ServerAnswer {
        if (!settings.isConfigured) return ServerAnswer.Misconfigured("HA_URL_MISSING")
        return exchange(settings.statusUrl, "GET", settings, null)
    }

    private fun exchange(url: String, method: String, settings: HomeAssistantSettings, body: String?): ServerAnswer {
        val target = try {
            URL(url)
        } catch (e: MalformedURLException) {
            return ServerAnswer.Misconfigured("HA_URL_SCHEME")
        }
        val connection = try {
            (target.openConnection() as? HttpURLConnection)
                ?: return ServerAnswer.Unreachable("$url is not something this phone can speak HTTP to")
        } catch (e: IOException) {
            return ServerAnswer.Unreachable(e.message ?: e.javaClass.simpleName)
        }
        // Whether this request went out wearing a credential. A `401` answered to a request that carried none is the
        // server asking for one, not a refusal of one, and the two readings send the person to different places.
        val offeredCredential = settings.accessToken.isNotBlank()
        return try {
            connection.connectTimeout = CONNECT_TIMEOUT_MS
            connection.readTimeout = READ_TIMEOUT_MS
            connection.requestMethod = method
            connection.instanceFollowRedirects = true
            settings.accessToken.trim().takeIf { it.isNotEmpty() }?.let {
                connection.setRequestProperty("Authorization", "Bearer $it")
            }
            if (body != null) {
                val bytes = body.toByteArray()
                connection.doOutput = true
                connection.setRequestProperty("Content-Type", "application/json; charset=utf-8")
                connection.setFixedLengthStreamingMode(bytes.size)
                connection.outputStream.use { it.write(bytes) }
            }
            val status = connection.responseCode
            val text = readBody(if (status in 200..399) connection.inputStream else connection.errorStream)
            when {
                status in 200..399 -> ServerAnswer.Accepted(text)
                !offeredCredential && status in 401..403 -> ServerAnswer.NeedsCredential(status, text)
                else -> ServerAnswer.Refused(status, text?.takeIf { it.isNotBlank() } ?: "HTTP $status")
            }
        } catch (e: IOException) {
            ServerAnswer.Unreachable(e.message ?: e.javaClass.simpleName)
        } finally {
            runCatching { connection.disconnect() }
        }
    }

    private fun readBody(stream: InputStream?): String? = stream?.let { input ->
        runCatching { input.readBytes().toString(Charsets.UTF_8).trim() }.getOrNull()
            ?.takeIf { it.isNotEmpty() }
            ?.let { if (it.length > MAX_QUOTED_BODY) it.take(MAX_QUOTED_BODY) + "…" else it }
    }

    /**
     * The hand-off, as the `event_data` of the event this app fires. The record goes in whole, under `handoff`, because
     * it is the thing the receiver needs and because re-listing its fields here would be a second copy of a format this
     * app already writes once ([app.matterble.protocol.commission.HandoffRecord.toJson]); what is added beside it is
     * what a *run* knows and a record does not: which network the device joined, which fabric this phone still holds,
     * which Bluetooth address the run connected to, and which build of this app is reporting it. An automation reads
     * these members off `trigger.event.data`.
     */
    fun handoffEventData(
        record: HandoffRecordView,
        ssid: String?,
        bleAddress: String?,
        fabricIdHex: String?,
        appVersion: String?,
        postedAtEpochSeconds: Long,
    ): String = jsonObject(
        listOf(
            "source" to jsonText(SOURCE),
            "sourceVersion" to jsonText(appVersion),
            "postedAtEpochSeconds" to jsonNumber(postedAtEpochSeconds),
            "commissionedSsid" to jsonText(ssid?.takeIf { it.isNotBlank() }),
            "bleAddress" to jsonText(bleAddress),
            "fabricId" to jsonText(fabricIdHex),
            "handoff" to record.copyBlob,
        ),
    )

    /** What a receiver greps for. Not the app's display name, which has spaces in it. */
    const val SOURCE = "matter-ble-provisioner"

    /**
     * A hand-off is a courtesy call to a server on the same LAN: milliseconds, not retries. A phone that has lost the
     * route hangs until the connect timeout and reports silence as silence, which is the truth; a server that takes
     * five seconds to answer a status line is not this app's problem, and this app says so at 15 seconds rather than
     * holding a wake lock open for a workflow it cannot see.
     */
    private const val CONNECT_TIMEOUT_MS = 5_000
    private const val READ_TIMEOUT_MS = 15_000

    /** A server's answer is quoted, not archived: past this it stops being a line on a screen. */
    private const val MAX_QUOTED_BODY = 300

    /** A reachability question is asked in front of a person who just pressed something. */
    private const val PROBE_TIMEOUT_MS = 3_000
    private const val HTTP_PORT = 80
    private const val HTTPS_PORT = 443
}
