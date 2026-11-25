package app.matterble

import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.ServerSocket
import java.net.Socket
import kotlin.concurrent.thread

/**
 * The loopback HTTP server the hand-off tests share: [app.matterble.handoff.HomeAssistantClient]'s answers and the
 * screen that reports them are tested over a real socket because the answer shapes - a status line, a JSON body, a
 * connection that closes without either - are exactly what no fake can reproduce honestly.
 *
 * One request is answered and the socket closes. Nothing here sleeps and nothing here hangs: the serving thread is
 * daemon, its failure to write is swallowed the way a client hanging up is, and the only wait is the join the test
 * asks for when it wants the request bytes.
 */
fun serveOnce(status: Int, body: String): Served {
    val server = ServerSocket(0)
    val captured = ByteArrayOutputStream()
    val statusLine = when (status) {
        200 -> "HTTP/1.1 200 OK"
        401 -> "HTTP/1.1 401 Unauthorized"
        404 -> "HTTP/1.1 404 Not Found"
        else -> "HTTP/1.1 $status Other"
    }
    val served = thread(isDaemon = true) {
        try {
            server.use { it.accept() }.use { socket -> handle(socket, captured, statusLine, body) }
        } catch (ignored: Exception) {
            // The client is gone; what it left behind is not worth a test failure.
        }
    }
    return Served(server.localPort, captured, served)
}

/**
 * One answered request. The captured request is not waited for when this returns: a client that sends a body and
 * then waits for an answer it was never given would hang a test whose capture was read before the response was
 * written, so [awaitRequest] is the place that waits.
 */
class Served(val port: Int, private val captured: ByteArrayOutputStream, private val thread: Thread) {
    fun awaitRequest(): String {
        thread.join(5_000)
        return captured.toString(Charsets.UTF_8)
    }
}

/**
 * A loopback port that was bound and handed straight back: what "the server is not there" looks like to a socket,
 * without depending on a port number that somebody else may have taken in the meantime.
 */
fun closedLoopbackPort(): Int = ServerSocket(0).use { it.localPort }

private fun handle(socket: Socket, captured: ByteArrayOutputStream, statusLine: String, body: String) {
    val input = socket.getInputStream()
    val headers = StringBuilder()
    var line = readLine(input)
    while (line.isNotEmpty()) {
        headers.appendLine(line)
        line = readLine(input)
    }
    val declared = headers.lineSequence()
        .mapNotNull { Regex("(?i)^content-length: *(\\d+)\\s*$").find(it)?.groupValues?.get(1)?.toIntOrNull() }
        .firstOrNull() ?: 0
    val payload = ByteArray(declared)
    var read = 0
    while (read < declared) {
        val n = input.read(payload, read, declared - read)
        if (n < 0) break
        read += n
    }
    captured.write(headers.toString().toByteArray())
    captured.write(payload)
    val encoded = body.toByteArray()
    val response = buildString {
        append(statusLine).append("\r\n")
        append("Content-Type: application/json\r\n")
        append("Content-Length: ").append(encoded.size).append("\r\n")
        append("Connection: close\r\n")
        append("\r\n")
        append(body)
    }
    socket.getOutputStream().apply { write(response.toByteArray()); flush() }
}

/** One CRLF-terminated request line or header; an empty return is the blank line that ends the headers. */
private fun readLine(input: InputStream): String {
    val bytes = ByteArrayOutputStream()
    var previous = -1
    while (true) {
        val next = input.read()
        if (next < 0) break
        if (previous == '\r'.code && next == '\n'.code) break
        if (previous == '\r'.code) bytes.write(previous)
        bytes.write(next)
        previous = next
    }
    return bytes.toString(Charsets.UTF_8).trim()
}
