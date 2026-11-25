package app.matterble.protocol.net

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import java.io.IOException
import java.net.ConnectException
import java.net.NoRouteToHostException
import java.net.ServerSocket
import java.net.SocketException

/**
 * The probe has to keep its failures apart, because they say opposite things about a device.
 *
 * The mapping tests exist because a real run reported "the device left the network" from an error the phone's own
 * socket raised a millisecond after the question was formed: no packet ever reached the device to be ignored, and
 * collapsing that into silence blamed the device for the phone's path.
 */
class PortProbeTest {
    @Test
    fun `a listening port is reported open`() {
        ServerSocket(0).use { server ->
            assertEquals(PortAnswer.OPEN, probeMatterPort("127.0.0.1", server.localPort, timeoutMs = 2000).answer)
        }
    }

    @Test
    fun `a port the stack closes in our face is reported refused`() {
        // Bound and released, so the address is certainly there and answers the SYN with a refusal.
        val port = ServerSocket(0).use { it.localPort }
        assertEquals(PortAnswer.REFUSED, probeMatterPort("127.0.0.1", port, timeoutMs = 2000).answer)
    }

    @Test
    fun `a path with no route is not blamed on the device`() {
        assertEquals(PortAnswer.UNREACHABLE, classify(NoRouteToHostException("No route to host")))
        assertEquals(PortAnswer.UNREACHABLE, classify(IOException("connect failed: ENETUNREACH (Network is unreachable)")))
    }


    @Test
    fun `a socket the operating system refused is not the device's silence`() {
        // GrapheneOS keeps a per-app Network permission that no prompt can request. Every probe this made before
        // the errno was reported died here, and the trail blamed a device that had never been asked anything.
        assertEquals(PortAnswer.DENIED, classify(IOException("socket failed: EPERM (Operation not permitted)")))
    }

    @Test
    fun `a reset mid-handshake is the device answering`() {
        assertEquals(PortAnswer.REFUSED, classify(ConnectException("Connection refused")))
        assertEquals(PortAnswer.REFUSED, classify(SocketException("failed socket connect: ECONNRESET")))
    }

    @Test
    fun `a failure nobody recognised says nothing about the port`() {
        assertEquals(PortAnswer.UNREACHABLE, classify(SocketException("connect failed: EACCES (Permission denied)")))
    }
}
