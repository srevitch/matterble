package app.matterble.protocol.net

import java.io.IOException
import java.net.ConnectException
import java.net.InetSocketAddress
import java.net.NoRouteToHostException
import java.net.Socket
import java.net.SocketTimeoutException

/**
 * The port every Matter node is expected to listen on for the secure channel (`CHIP_PORT`) — the tree's one home
 * for the number, so the probe, the UDP link, the fabric record and the finish screen all name the same one.
 */
const val MATTER_PORT = 5540

/** What asking a device's own address on the Matter port produced. */
enum class PortAnswer { OPEN, REFUSED, SILENT, UNREACHABLE, DENIED }

/**
 * The answer together with what the operating system said when the answer was not from the device.
 *
 * The detail exists because a question that never reached the wire looks identical to a device that said nothing
 * unless the errno is carried along with the verdict, and the two describe different things: one is a path that
 * failed, the other a device that is not there to be asked.
 */
data class PortVerdict(val answer: PortAnswer, val detail: String? = null)

/**
 * Ask whether the device answers the Matter port, keeping the ways a question can fail apart from each other.
 *
 * A refusal is an answer and not a failure: a stack that replies with RST is alive and holds nothing at this port,
 * which makes an announcement naming the port a description of a service the firmware never started. Silence is
 * weaker - the host may have left, or something between may be dropping traffic - and a local errno is weaker
 * still, because then no packet ever reached the device to be ignored. An early version folded the last two
 * together and reported a phone with no route as a device that had left, which sent a whole investigation after a
 * phone; the distinction is the whole value of the question.
 */
fun probeMatterPort(address: String, port: Int = MATTER_PORT, timeoutMs: Int = 1500): PortVerdict {
    Socket().use { socket ->
        try {
            socket.connect(InetSocketAddress(address, port), timeoutMs)
        } catch (timeout: SocketTimeoutException) {
            return PortVerdict(PortAnswer.SILENT)
        } catch (error: IOException) {
            return PortVerdict(classify(error), detail = error.message ?: error.javaClass.simpleName)
        }
        return PortVerdict(PortAnswer.OPEN)
    }
}

/**
 * Sort one connect failure into the device having answered, the device not answering, the path failing, or this
 * app not being allowed to use the network at all.
 *
 * Android reports a refused connection as [ConnectException] and a dead path as [NoRouteToHostException]; a reset
 * mid-handshake arrives as an [IOException] naming `ECONNRESET`, which is a device answer rather than silence.
 * `EPERM` is something else again: GrapheneOS keeps a per-app Network permission that no runtime prompt can ask
 * for, and every probe this project made before noticing it died inside the phone with that errno.
 */
internal fun classify(error: IOException): PortAnswer {
    val reason = error.message?.lowercase() ?: ""
    return when {
        "eperm" in reason -> PortAnswer.DENIED
        error is ConnectException -> PortAnswer.REFUSED
        error is NoRouteToHostException -> PortAnswer.UNREACHABLE
        "econnreset" in reason || "connection reset" in reason -> PortAnswer.REFUSED
        else -> PortAnswer.UNREACHABLE
    }
}
