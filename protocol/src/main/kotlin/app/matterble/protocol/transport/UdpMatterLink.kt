package app.matterble.protocol.transport

import app.matterble.protocol.crypto.MatterCrypto
import app.matterble.protocol.net.MATTER_PORT
import app.matterble.protocol.toHex
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.net.SocketTimeoutException
import java.net.UnknownHostException

/**
 * The UDP link Stage A's steps 18-20 and Stages B and C run on: one datagram per Matter message, to a device
 * that has already joined a network and is reachable at a known address.
 *
 * This is the second [MatterLink] implementation, and the reason the interface exists: the stack below it is
 * transport-free, so committing over CASE is an implementation here rather than a refactor of the message
 * layer. It is also why the same code can be tested on a plain JVM — the tests hand it a loopback socket, and
 * the device on the other end is the simulated one.
 *
 * The local port is ephemeral rather than 5540. Matter answers a message at the source address and port of the
 * request (`PeerMessageDispatcher` replies to `GetPeerAddress()`), so a commissioner does not need the well-known
 * port for itself — and asking Android for it would mean either root or a bind the platform may refuse twice.
 */
class UdpMatterLink(
    private val peer: InetSocketAddress,
    private val socket: DatagramSocket = DatagramSocket().apply { broadcast = false },
    /**
     * What this link put on the wire and what came back off it. The trail is the only place an operator can
     * tell "the device never answered" apart from "the answer was discarded before anyone looked", and on a
     * network that carries other Matter speakers the second case is not hypothetical.
     */
    private val onLog: (String) -> Unit = {},
) : MatterLink {

    constructor(
        address: String,
        port: Int = MATTER_PORT,
        onLog: (String) -> Unit = {},
    ) : this(InetSocketAddress(parseAddress(address), port), onLog = onLog)

    override val fragmentPayload: Int = MAX_MESSAGE_BYTES

    /** Where this link sends, for the trail and for the hand-off record. */
    val peerAddress: String get() = peer.address.hostAddress

    private val receiveBuffer = ByteArray(MAX_MESSAGE_BYTES)
    private var closed = false

    /** Why the link went away, kept so a later send names the cause rather than just the fact. */
    private var closeReason: String? = null

    init {
        socket.soTimeout = 0
    }

    override suspend fun send(message: ByteArray) {
        if (message.size > MAX_MESSAGE_BYTES) {
            throw LinkFailure.Protocol("UDP message of ${message.size} B exceeds $MAX_MESSAGE_BYTES B")
        }
        if (closed) throw LinkFailure.Disconnected("UDP link closed: ${closeReason ?: "no reason recorded"}")
        onLog("→ sending ${message.size}B to $peerAddress:${peer.port}: ${message.toHex(" ").take(HEX_PREVIEW)}")
        try {
            socket.send(DatagramPacket(message, message.size, peer))
        } catch (e: IOException) {
            throw LinkFailure.Disconnected("UDP send failed: ${e.message}", e)
        }
    }

    /**
     * One datagram from the peer, or null on timeout. Datagrams from any other address are dropped rather than
     * returned: an ARP-adjacent network carries other Matter speakers, and on the bench segment the device's own
     * bridge answers some queries from its address (`TEST-DEVICE.md`).
     */
    override suspend fun receive(timeoutMillis: Long): ByteArray? {
        if (closed) return null
        socket.soTimeout = timeoutMillis.coerceAtLeast(1).toInt()
        return try {
            val packet = DatagramPacket(receiveBuffer, receiveBuffer.size)
            socket.receive(packet)
            if (!accepts(packet)) {
                onLog(
                    "← ${packet.length}B from ${packet.address?.hostAddress ?: "?"}:${packet.port} " +
                        "while addressing $peerAddress; dropped",
                )
                receive(timeoutMillis)
            } else {
                val frame = packet.data.copyOfRange(packet.offset, packet.offset + packet.length)
                onLog("← received ${frame.size}B: ${frame.toHex(" ").take(HEX_PREVIEW)}")
                frame
            }
        } catch (e: SocketTimeoutException) {
            null
        } catch (e: IOException) {
            if (closed) null else throw LinkFailure.Disconnected("UDP receive failed: ${e.message}", e)
        }
    }

    override suspend fun close(reason: String) {
        if (closed) return
        onLog("closing the UDP link to $peerAddress:${peer.port}: $reason")
        closed = true
        closeReason = reason
        socket.close()
    }

    /**
     * A peer's replies can leave its socket on a different port than the one it advertised — an SDK device
     * replies from the socket it listens on, but a device behind a port-mapping or restarted mid-run does not —
     * so the address is matched and the port is not.
     */
    private fun accepts(packet: DatagramPacket): Boolean {
        val from = packet.address ?: return false
        val expected = peer.address
        if (expected != null && from == expected) return true
        // A link-local reply can arrive scoped to a different interface name than the one we addressed it by;
        // compare the numeric form, which is what identifies the host either way.
        return expected != null && stripScope(from.hostAddress) == stripScope(expected.hostAddress)
    }

    companion object {
        /** Hex characters of a frame carried into the log - the same 256 bytes the Bluetooth path prints, because the
         * refusal this link has to explain next will be one of these. A 60-character preview cut a 26-byte answer to
         * the operational handshake at byte 20, which is before both its opcode and its status: the run recorded that
         * a device had refused it and could not say what the refusal said. */
        private const val HEX_PREVIEW = 256 * 3

        /**
         * Largest message this link carries. IPv6's 1280-byte minimum is Matter's own floor for a UDP message
         * (§4.12 MRP and §4.3 both assume it), so staying inside it removes IP-level fragmentation from the
         * failure modes rather than relying on it working across the device's bridge.
         */
        const val MAX_MESSAGE_BYTES = 1152

        /**
         * Parses the address a device reported through `GeneralDiagnostics.NetworkInterfaces`, accepting the
         * scoped form a link-local IPv6 needs (`fe80::1%wlan0`) and the dotted-quad form this bench device
         * reports. The device's own address is what the run connects to; nothing here resolves a name.
         */
        fun parseAddress(text: String): java.net.InetAddress {
            val trimmed = text.trim().trim('[', ']')
            if (trimmed.isEmpty()) throw LinkFailure.Protocol("empty device address")
            return try {
                java.net.InetAddress.getByName(trimmed)
            } catch (e: UnknownHostException) {
                throw LinkFailure.Protocol("device address \"$trimmed\" does not parse", e)
            }
        }

        private fun stripScope(host: String): String = host.substringBefore('%')
    }
}

/**
 * A link to a device at a URL-ish spec (`172.16.4.81`, `172.16.4.81:5541`, `fe80::3%wlan0:5540`), which is the
 * shape the hand-off record's `address` and `port` fields take and the shape `adb --es address …` carries.
 */
fun udpLinkFor(spec: String, defaultPort: Int = MATTER_PORT): UdpMatterLink {
    val host: String
    val port: Int
    val scopedIpv6 = spec.startsWith("fe80") || spec.contains('%')
    val split = spec.lastIndexOf(':')
    if (split < 0 || (scopedIpv6 && split < spec.indexOf('%'))) {
        host = spec
        port = defaultPort
    } else {
        host = spec.substring(0, split)
        port = spec.substring(split + 1).toIntOrNull()
            ?: throw LinkFailure.Protocol("port \"${spec.substring(split + 1)}\" in address \"$spec\" is not a number")
    }
    return UdpMatterLink(InetSocketAddress(UdpMatterLink.parseAddress(host), port))
}

/** Random message counters for unsecured handshake packets on this transport, per §4.3.1. */
internal fun randomMessageCounter(): Long =
    (MatterCrypto.random.nextInt() and 0x0FFFFFFF).toLong()
