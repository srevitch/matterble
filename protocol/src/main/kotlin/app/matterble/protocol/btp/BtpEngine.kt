package app.matterble.protocol.btp

import app.matterble.protocol.ByteSink
import app.matterble.protocol.leInt

/**
 * The BLE Transport Protocol: Matter's framing over a GATT characteristic (Matter §4.17).
 *
 * A Matter message is split into segments that fit the negotiated MTU; the flags byte marks the first,
 * middle and last segment of a message and may carry an acknowledgement number. Sequence numbers are
 * mandatory and wrap at 255; a gap is a protocol error that closes the session (§4.17.4.6), not something
 * a re-transmit request can repair. We may have [BtpFlags.WINDOW_SIZE] unacknowledged packets in flight
 * and the window only reopens on an acknowledgement, so a stalled window has to stay visible.
 *
 * This object owns only framing and flow-control state; reading and writing the characteristic stays with
 * the caller, so the same engine runs against a simulated link in tests.
 */
class BtpEngine {
    /** One received segment, after the header is parsed. */
    sealed class Segment {
        /** A piece of a Matter message; [declaredLength] is present only on the first segment. */
        data class Windowed(
            val sequence: Int,
            val startOfMessage: Boolean,
            val endOfMessage: Boolean,
            val acknowledged: Int?,
            val declaredLength: Int?,
            val payload: ByteArray,
        ) : Segment()

        /** Stand-alone WindowAck: acknowledges everything up to and including [acknowledged]. */
        data class Ack(val sequence: Int, val acknowledged: Int) : Segment()

        /**
         * A capability (handshake) frame arriving outside the handshake, typically because the TX
         * characteristic was read again after the response was already consumed. It carries no message data.
         */
        data class Capability(val frame: ByteArray) : Segment()
    }

    /** Framing or flow-control violation on the peer's side. */
    class ParseException(message: String) : RuntimeException(message)

    /** Negotiated payload size: how much application data one segment can carry. */
    var mtu: Int = BtpFlags.DEFAULT_MTU
        private set

    var peerWindowSize: Int = BtpFlags.WINDOW_SIZE
        private set

    /** Version the device claimed to select; `0` means it never negotiated one, which real firmware does. */
    var peerVersion: Int = BtpFlags.VERSION_NONE
        private set

    private var transmitSequence = 0
    // Central-role initialisation, following `BLEEndPoint::Init`/`BtpEngine::Init`: the GATT client sends
    // from sequence 0 and expects to receive from 1, because the peripheral role (a real device, started
    // with `expectFirstAck = true`) numbers its own segments from 1. The capability response is a control
    // frame with no sequence number at all - the device's own answer proves it, at six bytes - so it is not
    // acknowledged; see the switch capture in the tests.
    private var expectedReceiveSequence = 1
    private var windowRemaining = BtpFlags.WINDOW_SIZE
    private var reassembled = ByteSink(DEFAULT_MESSAGE_SIZE)
    private var reassembling = false
    private var expectedTotal: Int = -1

    /**
     * Encodes the capability request written to C1: the two magic bytes the SDK checks
     * (`CAPABILITIES_MSG_CHECK_BYTE_1/2`), then the supported-version list - two 4-bit versions per byte,
     * the first in the *low* nibble (`SetSupportedProtocolVersion`, and `TestBleEndPoint` reads it back with
     * `& 0x0F`) - then our receive MTU minus its 3-byte GATT header in little-endian, and our window.
     */
    fun encodeHandshakeRequest(attMtu: Int): ByteArray =
        ByteSink(HANDSHAKE_REQUEST_SIZE)
            .u8(BtpFlags.HANDSHAKE_FLAGS)
            .u8(BtpFlags.HANDSHAKE_OPCODE)
            .u8(BtpFlags.VERSION_V4)
            .u8(0)
            .u8(0)
            .u8(0)
            .u16((attMtu - BtpFlags.ATT_HEADER_SIZE).coerceAtLeast(0))
            .u8(BtpFlags.WINDOW_SIZE)
            .toByteArray()

    /**
     * Parses the 6-byte capability response the device sends back: the same two magic bytes, the negotiated
     * version in the low nibble, the segment size it chose in little-endian, and the window it granted.
     *
     * @return the segment payload size both sides must now honour.
     */
    fun acceptHandshakeResponse(frame: ByteArray): Int {
        if (frame.size < HANDSHAKE_RESPONSE_SIZE) {
            throw ParseException("BTP handshake response is ${frame.size} bytes, need $HANDSHAKE_RESPONSE_SIZE")
        }
        val flags = frame[0].toInt() and 0xFF
        val opcode = frame[1].toInt() and 0xFF
        if (flags != BtpFlags.HANDSHAKE_FLAGS || opcode != BtpFlags.HANDSHAKE_OPCODE) {
            throw ParseException(
                "BTP capability response has magic 0x${flags.toString(16)} 0x${opcode.toString(16)}, " +
                    "expected 0x${BtpFlags.HANDSHAKE_FLAGS.toString(16)} " +
                    "0x${BtpFlags.HANDSHAKE_OPCODE.toString(16)}",
            )
        }
        mtu = frame.leInt(3, 2).toInt()
        peerWindowSize = frame[5].toInt() and 0xFF
        if (peerWindowSize !in 1..255) throw ParseException("device offered a window size of $peerWindowSize")
        windowRemaining = peerWindowSize
        val version = frame[2].toInt() and 0x0F
        peerVersion = version
        // `BLEEndPoint.cpp` answers a request whose version list shares nothing with the device's own with
        // kBleTransportProtocolVersion_None, and rejects a selected version outside [MIN, MAX] with
        // BLE_ERROR_INCOMPATIBLE_PROTOCOL_VERSIONS. Accepting 0 as a quirk is what hid a run against a
        // switch that tore the link down (HCI 0x13) at the first data segment: the version had never been
        // agreed, and the device's framing check was still refusing our frames.
        if (version != BtpFlags.VERSION_V4) {
            throw ParseException(
                if (version == BtpFlags.VERSION_NONE) {
                    "device found no BTP version in common; we advertise ${BtpFlags.VERSION_V4}"
                } else {
                    "device negotiated BTP version $version, not the ${BtpFlags.VERSION_V4} we offered"
                },
            )
        }
        transmitSequence = 0
        expectedReceiveSequence = 1
        return mtu
    }

    /**
     * Encodes one segment of an application message.
     *
     * @param startOfMessage sets the Begin flag; the first segment also declares the total length.
     * @param endOfMessage sets the End flag and completes the message on the peer.
     * @param acknowledged piggybacks our acknowledgement onto this packet, which the spec prefers over a
     *   separate WindowAck because it costs nothing.
     */
    fun encodeSegment(
        data: ByteArray,
        startOfMessage: Boolean,
        endOfMessage: Boolean,
        declaredLength: Int? = null,
        acknowledged: Int? = null,
    ): ByteArray {
        require(data.size <= mtu) { "segment of ${data.size} bytes does not fit the $mtu-byte MTU" }
        var flags = 0
        if (startOfMessage) flags = flags or BtpFlags.BEGIN
        if (!startOfMessage) flags = flags or BtpFlags.CONTINUE
        if (endOfMessage) flags = flags or BtpFlags.END
        if (acknowledged != null) flags = flags or BtpFlags.ACK
        val out = ByteSink(BtpFlags.HEADER_SIZE + data.size).u8(flags)
        if (acknowledged != null) out.u8(acknowledged)
        out.u8(transmitSequence)
        if (startOfMessage) out.u16(declaredLength ?: data.size)
        out.raw(data)
        transmitSequence = (transmitSequence + 1) and 0xFF
        windowRemaining--
        return out.toByteArray()
    }

    /** Encodes a stand-alone WindowAck for [acknowledged], sent when no data is on hand to piggyback on. */
    fun encodeAck(acknowledged: Int): ByteArray =
        ByteSink(BtpFlags.HEADER_SIZE)
            .u8(BtpFlags.ACK)
            .u8(acknowledged)
            .u8(transmitSequence)
            .toByteArray()
            .also { transmitSequence = (transmitSequence + 1) and 0xFF }

    /**
     * Parses one received frame; the header length follows the flags. A frame with no segment flags is a
     * stand-alone acknowledgement, which devices send whenever they have no data to piggyback on.
     */
    fun decode(frame: ByteArray): Segment {
        if (frame.isEmpty()) throw ParseException("empty BTP frame")
        val flags = frame[0].toInt() and 0xFF
        if (flags and BtpFlags.HANDSHAKE != 0) return Segment.Capability(frame)
        if (flags and BtpFlags.MANAGEMENT != 0) {
            throw ParseException("device sent BTP management message with unknown opcode ${frame[1].toInt() and 0xFF}")
        }
        var offset = 1
        var acknowledged: Int? = null
        if (flags and BtpFlags.ACK != 0) {
            if (frame.size < 3) throw ParseException("BTP segment with an ack but no ack number")
            acknowledged = frame[offset].toInt() and 0xFF
            offset++
        }
        if (frame.size < offset + 1) throw ParseException("BTP segment without a sequence number")
        val sequence = frame[offset].toInt() and 0xFF
        offset++
        var declaredLength: Int? = null
        if (flags and BtpFlags.BEGIN != 0) {
            if (frame.size < offset + 2) throw ParseException("first BTP segment without a declared length")
            declaredLength = frame.leInt(offset, 2).toInt()
            offset += 2
        }
        if (flags and (BtpFlags.BEGIN or BtpFlags.CONTINUE or BtpFlags.END) == 0) {
            return Segment.Ack(
                sequence = sequence,
                acknowledged = acknowledged
                    ?: throw ParseException("BTP frame with no segment flags and no acknowledgement"),
            )
        }
        return Segment.Windowed(
            sequence = sequence,
            startOfMessage = flags and BtpFlags.BEGIN != 0,
            endOfMessage = flags and BtpFlags.END != 0,
            acknowledged = acknowledged,
            declaredLength = declaredLength,
            payload = frame.copyOfRange(offset, frame.size),
        )
    }

    /**
     * Reassembles received segments into one Matter message.
     *
     * @return the complete message once the ending segment has arrived, else null.
     * @throws ParseException on a sequence gap or on a peer that sends more than it declared.
     */
    fun accept(segment: Segment): ByteArray? {
        if (segment is Segment.Capability) return null // a replayed capability frame carries no message data
        if (segment is Segment.Ack) {
            // `HandleCharacteristicReceived` reads, validates and increments the sequence number *before* it
            // notices that the frame carries no data, so a standalone acknowledgement consumes one of the
            // peer's sequence numbers (`src/ble/BtpEngine.cpp`). Ignoring that leaves every later segment one
            // number ahead of us - which is how a switch's `08 05 04` cost us the read response after it.
            if (segment.sequence != expectedReceiveSequence) {
                throw ParseException(
                    "BTP acknowledgement ${segment.sequence} arrived out of order, " +
                        "expected $expectedReceiveSequence",
                )
            }
            expectedReceiveSequence = (expectedReceiveSequence + 1) and 0xFF
            acknowledge(segment.acknowledged)
            return null
        }
        val windowed = segment as Segment.Windowed
        if (windowed.sequence != expectedReceiveSequence) {
            throw ParseException("BTP segment $windowed.sequence arrived out of order, expected $expectedReceiveSequence")
        }
        expectedReceiveSequence = (expectedReceiveSequence + 1) and 0xFF
        if (windowed.acknowledged != null) acknowledge(windowed.acknowledged)
        if (windowed.startOfMessage) {
            reassembled = ByteSink(windowed.declaredLength ?: DEFAULT_MESSAGE_SIZE)
            reassembling = true
            expectedTotal = windowed.declaredLength ?: -1
        } else if (!reassembling) {
            throw ParseException("continuation segment with no message in progress")
        }
        reassembled.raw(windowed.payload)
        if (expectedTotal in 0 until reassembled.size) {
            throw ParseException("peer sent ${reassembled.size} bytes for a $expectedTotal-byte message")
        }
        if (!windowed.endOfMessage) return null
        reassembling = false
        expectedTotal = -1
        return reassembled.toByteArray()
    }

    /** True while a message is only partially received. */
    val awaitingMoreSegments: Boolean get() = reassembling

    /** True when the peer must acknowledge before we may send again. */
    val windowFull: Boolean get() = windowRemaining <= 0

    /**
     * Opens the transmit window again: everything through [acknowledged] has been delivered, so only the
     * packets sent after it still occupy slots.
     */
    fun acknowledge(acknowledged: Int) {
        val unacknowledged = (transmitSequence - 1 - acknowledged) and 0xFF
        windowRemaining = if (acknowledged == transmitSequence) {
            peerWindowSize
        } else {
            (peerWindowSize - unacknowledged).coerceIn(0, peerWindowSize)
        }
    }

    /** Call when the link is (re)established: BTP state is per-connection. */
    fun reset() {
        transmitSequence = 0
        expectedReceiveSequence = 1
        windowRemaining = peerWindowSize
        reassembled = ByteSink(DEFAULT_MESSAGE_SIZE)
        reassembling = false
        expectedTotal = -1
    }

    private companion object {
        const val DEFAULT_MESSAGE_SIZE = 1024
        const val HANDSHAKE_REQUEST_SIZE = 9
        const val HANDSHAKE_RESPONSE_SIZE = 6
    }
}

/** BTP constants, transcribed from the Matter specification and the SDK's `BLEEndPoint`/`BleLayer`. */
object BtpFlags {
    /** Table 27 segment and acknowledgement flags. */
    const val BEGIN = 0x01
    const val CONTINUE = 0x02
    const val END = 0x04
    const val ACK = 0x08

    /** Control-flag bits H and M: set together with B and C, they spell the capability frame's magic 0x65. */
    const val HANDSHAKE = 0x40
    const val MANAGEMENT = 0x20

    /** First two bytes of every capability frame (`CAPABILITIES_MSG_CHECK_BYTE_1/2` in `BleLayer.cpp`). */
    const val HANDSHAKE_FLAGS = 0x65
    const val HANDSHAKE_OPCODE = 0x6C

    /** BTP as defined by Matter 1.0; the only version ever assigned, and 0 means "none in common". */
    const val VERSION_V4 = 4
    const val VERSION_NONE = 0

    /** Window size we offer; the peer's own window arrives in its capability response instead. */
    const val WINDOW_SIZE = 8

    /** The requested MTU excludes the 3-byte GATT attribute header. */
    const val ATT_HEADER_SIZE = 3

    /** Flags byte, sequence byte and, when needed, an ack number: 3 bytes for every non-data header. */
    const val HEADER_SIZE = 3

    /** Fallback MTU when the peer never answers the capability request. */
    const val DEFAULT_MTU = 512
}
