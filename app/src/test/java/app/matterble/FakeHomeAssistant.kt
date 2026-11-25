package app.matterble

import app.matterble.handoff.FrameReader
import app.matterble.handoff.FrameWriter
import app.matterble.handoff.HomeAssistantSocket
import app.matterble.handoff.WebSocketFrame
import app.matterble.json.textMember
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.TimeUnit

/** Runs the body against one scripted server and reports the server's own death, if it died while the client waited. */
fun withServer(behaviour: FakeServer.Behaviour, body: (FakeServer) -> Unit) {
    val server = FakeServer(behaviour)
    val thread = server.start()
    var thrown: Throwable? = null
    try {
        body(server)
    } catch (failure: Throwable) {
        thrown = failure
    } finally {
        server.close()
        thread.join(TimeUnit.SECONDS.toMillis(3))
    }
    server.failure?.let { died ->
        if (thrown == null) throw AssertionError("the scripted server died: $died", died)
        thrown.addSuppressed(died)
    }
    thrown?.let { throw it }
}

/** One unmasked frame, as a server would send it — the client's own writer always masks, as a client must. */
fun unmasked(opcode: Int, final: Boolean, payload: String): ByteArray {
    val body = payload.toByteArray(Charsets.UTF_8)
    val header = byteArrayOf(((if (final) 0x80 else 0) or opcode).toByte(), body.size.toByte())
    return header + body
}

/**
 * Waits for a frame the client has already sent. The fake reads the client on its own thread, so a frame on the
 * wire is not yet a frame in [FakeServer.fromClient], and a queue read issued the moment the client returned
 * samples the scheduler rather than the protocol: this is how a client that ponged every ping it was sent came to
 * fail this file in a loaded build and pass it alone.
 */
fun FakeServer.awaitRecorded(
    limitMs: Long = 2_000,
    predicate: (Triple<Int, String, ByteArray?>) -> Boolean,
): Boolean {
    val deadline = System.currentTimeMillis() + limitMs
    while (System.currentTimeMillis() < deadline) {
        if (fromClient.any(predicate)) return true
        Thread.sleep(20)
    }
    return fromClient.any(predicate)
}

/**
 * A Home Assistant that behaves in exactly one scripted way per test: real sockets, a real handshake, and frames
 * it unmasks itself, so the client's masking is the thing under test rather than something assumed.
 */
class FakeServer(private val behaviour: Behaviour) : AutoCloseable {

    enum class Behaviour {
        ACCEPTS, CHATTERS, DENIES_TOKEN, REFUSES_COMMAND, NO_AUTH_REQUIRED, NOT_A_WEBSOCKET, CLOSES_AFTER_UPGRADE,
        GIVES_NO_REPLY,

        /** The verbs: each of these answers one documented command, in the shape the documentation says it has. */
        MINTS_TOKEN, MINT_REFUSES, LISTS_A_STALE_ROW,
        FIRES_WITH_RECEIPT, FIRES_RECEIPT_FIRST, FIRES_WITHOUT_RECEIPT, FIRES_REFUSED,
        SERVICES_WITH_MATTER, SERVICES_WITH_LEGACY_MATTER, SERVICES_WITHOUT_MATTER, SERVICES_REFUSED,
    }

    private val server = ServerSocket(0, 4, InetAddress.getLoopbackAddress())
    val url = "ws://127.0.0.1:${server.localPort}/api/websocket"
    /** The same endpoint as [url], for a caller that has to name it as an address rather than as a socket. */
    val port: Int get() = server.localPort

    /** Everything the client sent: opcode, text where it was text, raw payload always. */
    val fromClient = ConcurrentLinkedQueue<Triple<Int, String, ByteArray?>>()
    @Volatile
    var failure: Throwable? = null

    fun start(): Thread = Thread {
        runCatching { serve() }.exceptionOrNull()?.let { failure = it }
    }.apply { isDaemon = true; start() }

    private fun serve() {
        val socket = server.accept()
        val input = socket.getInputStream()
        val output = socket.getOutputStream()
        val request = readHeaders(input)
        if (behaviour == Behaviour.NOT_A_WEBSOCKET) {
            writeAscii(output, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
            socket.close()
            return
        }
        val accept = HomeAssistantSocket.acceptValueFor(request["sec-websocket-key"].orEmpty())
        writeAscii(
            output,
            "HTTP/1.1 101 Switching Protocols\r\n" +
                "Upgrade: websocket\r\n" +
                "Connection: Upgrade\r\n" +
                "Sec-WebSocket-Accept: $accept\r\n\r\n",
        )
        val writer = FrameWriter(output)
        if (behaviour == Behaviour.CLOSES_AFTER_UPGRADE) {
            socket.close()
            return
        }
        if (behaviour == Behaviour.NO_AUTH_REQUIRED) {
            writer.text("""{"type":"ready","ha_version":"2026.1.0"}""")
        } else {
            writer.text("""{"type":"auth_required","ha_version":"2026.1.0"}""")
            record(readFrame(input))
            if (behaviour == Behaviour.DENIES_TOKEN) {
                writer.text("""{"type":"auth_invalid","message":"Invalid access token"}""")
                Thread.sleep(150)
                socket.close()
                return
            }
            writer.text("""{"type":"auth_ok","ha_version":"2026.1.0"}""")
        }
        if (behaviour in VERBS) {
            scriptVerbs(input, output, writer)
            Thread.sleep(150)
            socket.close()
            return
        }
        val command = readFrame(input) ?: return
        record(command)
        if (behaviour == Behaviour.CHATTERS) {
            writer.text("""{"type":"event","event":{"event_type":"call_service"},"origin":"LOCAL_API"}""")
            writer.frame(FrameReader.OPCODE_PING, byteArrayOf(1, 2, 3))
            record(readFrame(input))
        }
        if (behaviour == Behaviour.GIVES_NO_REPLY) {
            // Hold the connection open, silent, past the client's own deadline.
            Thread.sleep(1_500)
            socket.close()
            return
        }
        if (behaviour == Behaviour.REFUSES_COMMAND) {
            writer.text(
                """{"id":1,"type":"result","success":false,"request_id":7,""" +
                    """"error":{"code":"not_found","message":"matter_server is not installed"}}"""
            )
        } else {
            writer.text("""{"id":1,"type":"result","success":true,"request_id":7,"result":null}""")
        }
        Thread.sleep(150)
        socket.close()
    }

    /**
     * Answers the commands a pairing sends, one at a time, for as long as the client keeps the conversation open.
     *
     * Every command is read — including a ping the client's own pong answers and any frame the script has no answer
     * for — because the claims under test are about two commands sharing one connection: which went out first, which
     * id each carried, and which answer frame belongs to which. A command the script has no answer for comes back
     * refused with its own name in it, so a client that invented a fourth verb fails its test rather than passing
     * quietly.
     */
    private fun scriptVerbs(input: InputStream, output: OutputStream, writer: FrameWriter) {
        while (true) {
            val frame = readFrame(input) ?: return
            record(frame)
            if (frame.opcode != FrameReader.OPCODE_TEXT) continue
            val command = String(frame.payload, Charsets.UTF_8)
            val type = command.textMember("type") ?: "nothing"
            val id = command.textMember("id") ?: "1"
            when (type) {
                "auth/long_lived_access_token" -> when (behaviour) {
                    Behaviour.MINT_REFUSES -> writer.text(
                        """{"id":$id,"type":"result","success":false,""" +
                            """"error":{"code":"not_found","message":"this user cannot mint tokens"}}""",
                    )

                    // Split across two frames, because a long answer is a fragmented one and the client has to
                    // read the whole token before it can keep it.
                    else -> writeSplit(
                        output,
                        """{"id":$id,"type":"result","success":true,"result":"long-lived-token-42"}""",
                    )
                }

                "subscribe_events" -> writer.text(
                    // The subscription id is the server's to hand out and comes from its own counter, so it is
                    // allowed to collide with the id of the client's next command. Here it does: the fire that
                    // follows carries id 2 as well, and the event frames that follow carry this one.
                    """{"id":$id,"type":"result","success":true,"result":{"id":$SUBSCRIPTION_ID}}""",
                )

                "fire_event" -> {
                    if (behaviour == Behaviour.FIRES_RECEIPT_FIRST) {
                        chatter(writer)
                        writer.text(automationTriggered())
                    }
                    when (behaviour) {
                        Behaviour.FIRES_REFUSED -> writer.text(
                            """{"id":$id,"type":"result","success":false,""" +
                                """"error":{"code":"not_found","message":"nothing listens for that event"}}""",
                        )

                        else -> writer.text("""{"id":$id,"type":"result","success":true,"result":null}""")
                    }
                    when (behaviour) {
                        Behaviour.FIRES_WITH_RECEIPT -> {
                            chatter(writer)
                            writer.text(automationTriggered())
                        }

                        Behaviour.FIRES_WITHOUT_RECEIPT -> {
                            chatter(writer)
                            // Hold the connection open, silent, past the client's watch budget: the event fired and
                            // nothing said back, which is a notice rather than a failure.
                            Thread.sleep(900)
                        }

                        else -> Unit
                    }
                }

                "get_services" -> writer.text(
                    when (behaviour) {
                        Behaviour.SERVICES_WITH_MATTER ->
                            """{"id":$id,"type":"result","success":true,""" +
                                """"result":{"light":{"turn_on":{}},"matter":{"add_device":{}}}}"""

                        Behaviour.SERVICES_WITH_LEGACY_MATTER ->
                            """{"id":$id,"type":"result","success":true,""" +
                                """"result":{"light":{"turn_on":{}},"matter_server":{"add_device":{}}}}"""

                        Behaviour.SERVICES_REFUSED ->
                            """{"id":$id,"type":"result","success":false,""" +
                                """"error":{"code":"unauthorized","message":"Requires admin permissions"}}"""

                        else ->
                            """{"id":$id,"type":"result","success":true,""" +
                                """"result":{"light":{"turn_on":{}},"zha":{"permit_given":{}}}}"""
                    },
                )

                "auth/refresh_tokens" -> writer.text(
                    // The listing every mint now runs first. Under the behaviour that holds a stale row there are
                    // two entries, one under this app's name and one somebody else's, because which id comes back
                    // for deletion is the claim; everywhere else the answer is an instance with nothing to give up.
                    if (behaviour == Behaviour.LISTS_A_STALE_ROW) {
                        """{"id":$id,"type":"result","success":true,"result":[""" +
                            """{"id":"mine-from-an-earlier-sign-in","client_name":"matter-ble","created_at":"2026-11-11T20:00:00Z"},""" +
                            """{"id":"someone-elses-row","client_name":"companion","created_at":"2026-11-11T20:00:00Z"}]}"""
                    } else {
                        """{"id":$id,"type":"result","success":true,"result":[]}"""
                    },
                )

                "auth/delete_refresh_token" -> writer.text(
                    """{"id":$id,"type":"result","success":true,"result":null}""",
                )

                else -> writer.text(
                    """{"id":$id,"type":"result","success":false,""" +
                        """"error":{"code":"unknown_command","message":"the script has no answer for $type"}}""",
                )
            }
        }
    }

    /** The chatter a running server throws in on its own: a log line and a ping to be answered. */
    private fun chatter(writer: FrameWriter) {
        writer.text(
            """{"type":"_LOGGER","logger":"homeassistant.components.websocket_api","level":"WARNING",""" +
                """"message":"Serving a client that will not say who it is"}""",
        )
        writer.frame(FrameReader.OPCODE_PING, byteArrayOf(9, 8, 7))
    }

    /** An automation running, as the bus reports it — on the subscription's id, not the command's. */
    private fun automationTriggered(): String =
        """{"id":$SUBSCRIPTION_ID,"type":"event","event":{"event_type":"automation_triggered",""" +
            """"data":{"name":"Hand the device over"},"origin":"LOCAL_API"}}"""

    private fun record(frame: WebSocketFrame?) {
        if (frame == null) return
        val text = if (frame.opcode == FrameReader.OPCODE_TEXT) String(frame.payload, Charsets.UTF_8) else ""
        fromClient.add(Triple(frame.opcode, text, frame.payload))
    }

    /** One client frame. The client masks; the mask here belongs to the test, not to the client. */
    private fun readFrame(input: InputStream): WebSocketFrame? {
        val first = input.read().takeIf { it >= 0 } ?: return null
        val second = input.read()
        val opcode = first and 0x0F
        val masked = second and 0x80 != 0
        var length = second and 0x7F
        if (length == 126) length = (input.read() shl 8) or input.read()
        val mask = if (masked) ByteArray(4) { input.read().toByte() } else ByteArray(4)
        val payload = ByteArray(length) { input.read().toByte() }
        if (masked) {
            payload.forEachIndexed { index, byte ->
                payload[index] = (byte.toInt() xor mask[index % 4].toInt()).toByte()
            }
        }
        return WebSocketFrame(opcode, payload, true)
    }

    /** One text message written across two frames, which is what a server with a long answer does. */
    private fun writeSplit(output: OutputStream, payload: String) {
        val body = payload.toByteArray(Charsets.UTF_8)
        val cut = body.size / 2
        writeFrame(output, FrameReader.OPCODE_TEXT, false, body.copyOfRange(0, cut))
        writeFrame(output, FrameReader.OPCODE_CONTINUATION, true, body.copyOfRange(cut, body.size))
    }

    private fun writeFrame(output: OutputStream, opcode: Int, final: Boolean, payload: ByteArray) {
        val header = ByteArrayOutputStream()
        header.write((if (final) 0x80 else 0) or opcode)
        when {
            payload.size < 126 -> header.write(payload.size)
            payload.size <= 0xFFFF -> {
                header.write(126)
                header.write(payload.size ushr 8)
                header.write(payload.size and 0xFF)
            }

            else -> {
                header.write(127)
                for (shift in 7 downTo 0) header.write(((payload.size.toLong() ushr (8 * shift)) and 0xFF).toInt())
            }
        }
        output.write(header.toByteArray())
        output.write(payload)
        output.flush()
    }

    private fun readHeaders(input: InputStream): Map<String, String> {
        val reader = java.io.BufferedReader(java.io.InputStreamReader(input, Charsets.US_ASCII))
        reader.readLine()
        val headers = mutableMapOf<String, String>()
        while (true) {
            val line = reader.readLine() ?: break
            if (line.isEmpty()) break
            val at = line.indexOf(':')
            if (at > 0) headers[line.substring(0, at).lowercase()] = line.substring(at + 1).trim()
        }
        return headers
    }

    private fun writeAscii(output: java.io.OutputStream, text: String) {
        output.write(text.toByteArray(Charsets.US_ASCII))
        output.flush()
    }

    override fun close() {
        runCatching { server.close() }
    }

    private companion object {
        /** Commands the pairing sends, as opposed to the one the take sends. */
        val VERBS = setOf(
            Behaviour.MINTS_TOKEN, Behaviour.MINT_REFUSES, Behaviour.LISTS_A_STALE_ROW,
            Behaviour.FIRES_WITH_RECEIPT, Behaviour.FIRES_RECEIPT_FIRST, Behaviour.FIRES_WITHOUT_RECEIPT,
            Behaviour.FIRES_REFUSED,
            Behaviour.SERVICES_WITH_MATTER, Behaviour.SERVICES_WITH_LEGACY_MATTER,
            Behaviour.SERVICES_WITHOUT_MATTER, Behaviour.SERVICES_REFUSED,
        )

        /** The subscription's id, chosen to collide with the id of the client's second command on purpose. */
        const val SUBSCRIPTION_ID = 2
    }
}
