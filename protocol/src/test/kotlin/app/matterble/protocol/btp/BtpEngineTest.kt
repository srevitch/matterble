package app.matterble.protocol.btp

import app.matterble.protocol.hexToBytes
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertInstanceOf
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * Framing and flow-control behaviour of [BtpEngine]: the capability exchange with the magic bytes the SDK
 * checks, windowed segments with their exact wire layout, piggy-backed and stand-alone acknowledgements,
 * sequence-gap detection and reassembly across engine instances. Constants follow the spec's flag table.
 *
 * The engine initialises for the GATT-client (central) role - transmit from 0, expect to receive
 * from 1, as in `BLEEndPoint::Init` where the peripheral sets `expectInitialAck = true`. To drive a
 * real device's side of an engine-to-engine round trip, the peer engine is re-initialised for the
 * peripheral role (transmit from 1, expect 0) the same way the SDK would.
 */
class BtpEngineTest {
    /** Two engines past the capability exchange: `first` is the central, `second` the peripheral. */
    private fun handshake(mtu: Int = 247, window: Int = BtpFlags.WINDOW_SIZE): Pair<BtpEngine, BtpEngine> {
        val client = BtpEngine()
        client.encodeHandshakeRequest(mtu + BtpFlags.ATT_HEADER_SIZE)
        // The device replies with the version it selected and its own segment size and window; the segment
        // size is little-endian, so the same field is read back at a different offset than it was written.
        val response = byteArrayOf(
            BtpFlags.HANDSHAKE_FLAGS.toByte(), BtpFlags.HANDSHAKE_OPCODE.toByte(), BtpFlags.VERSION_V4.toByte(),
            (mtu and 0xFF).toByte(), (mtu shr 8).toByte(), window.toByte(),
        )
        val server = BtpEngine()
        assertEquals(mtu, server.acceptHandshakeResponse(response))
        assertEquals(mtu, client.acceptHandshakeResponse(response))
        initAsPeripheral(server)
        return client to server
    }

    /** Applies the SDK's peripheral-role sequence init (`expectInitialAck = true`). */
    private fun initAsPeripheral(engine: BtpEngine) {
        fun set(name: String, value: Int) {
            BtpEngine::class.java.getDeclaredField(name).apply { isAccessible = true }.setInt(engine, value)
        }
        set("transmitSequence", 1)
        set("expectedReceiveSequence", 0)
    }

    /** Reads the engine's private transmit counter; encodeSegment has already advanced it. */
    private fun txSequenceAfter(engine: BtpEngine): Int =
        BtpEngine::class.java.getDeclaredField("transmitSequence").apply { isAccessible = true }.getInt(engine)

    @Test
    fun `capability request carries the ATT payload size in the SDK byte layout`() {
        val engine = BtpEngine()
        // Magic 0x65 0x6C, then the supported-version nibble list with 4 in the low nibble of the first byte,
        // little-endian 512 - 3 = 509 = 0x01FD, then the window we offer. Getting the nibble wrong is the
        // same as advertising version 0, which is what left an earlier run with a device that answered and
        // then hung up on the first data segment.
        assertArrayEquals("656c04000000fd0108".hexToBytes(), engine.encodeHandshakeRequest(512))
        // An attMtu at or below the header overhead clamps to zero rather than going negative.
        assertArrayEquals("656c04000000000008".hexToBytes(), engine.encodeHandshakeRequest(3))
    }

    @Test
    fun `capability response fixes the mtu and rejects malformed offers`() {
        val engine = BtpEngine()
        assertEquals(527, engine.acceptHandshakeResponse("656c040f0208".hexToBytes())) // 0x020F little-endian
        assertEquals(527, engine.mtu)
        assertEquals(8, engine.peerWindowSize)
        assertEquals(BtpFlags.VERSION_V4, engine.peerVersion)
        assertThrows(BtpEngine.ParseException::class.java) { engine.acceptHandshakeResponse("656c04".hexToBytes()) }
        assertThrows(BtpEngine.ParseException::class.java) { engine.acceptHandshakeResponse("206c040f0208".hexToBytes()) } // wrong flags
        assertThrows(BtpEngine.ParseException::class.java) { engine.acceptHandshakeResponse("6500040f0208".hexToBytes()) } // wrong opcode
        assertThrows(BtpEngine.ParseException::class.java) { engine.acceptHandshakeResponse("656c060f0208".hexToBytes()) } // unknown version
        assertThrows(BtpEngine.ParseException::class.java) { engine.acceptHandshakeResponse("656c040f0200".hexToBytes()) } // window 0
        // No version in common is fatal, exactly as it is for the SDK's own central role.
        assertThrows(BtpEngine.ParseException::class.java) { engine.acceptHandshakeResponse("656c000f0208".hexToBytes()) }
    }

    @Test
    fun `the capability response our own wrong version field drew out of a switch is fatal`() {
        // Captured from the switch under test while our request still advertised version 0: the device granted
        // a 17-byte fragment size (the mandatory ATT MTU minus its GATT header, twice over) and a five-packet
        // window, then terminated the link at the first data segment because no version had been agreed. The
        // grant is parsed and kept so the log shows it; the version verdict is still fatal.
        val engine = BtpEngine()
        val error = assertThrows(BtpEngine.ParseException::class.java) {
            engine.acceptHandshakeResponse("656C00110005".hexToBytes())
        }
        assertEquals("device found no BTP version in common; we advertise 4", error.message)
        assertEquals(17, engine.mtu)
        assertEquals(5, engine.peerWindowSize)
    }

    @Test
    fun `the first data segment carries sequence zero and the device's first segment is accepted at one`() {
        // The capability response is an unsequenced control frame, so nothing is owed for it: the switch under
        // test answered a standalone acknowledgement by terminating the link (HCI reason 0x13) the instant the
        // next write went out. Numbering then follows `BtpEngine::Init` for the central role - we send from 0
        // and expect the device's peripheral-role segments to start at 1.
        val engine = BtpEngine()
        engine.acceptHandshakeResponse("656C04F40005".hexToBytes())
        assertArrayEquals(
            "050002006869".hexToBytes(),
            engine.encodeSegment("hi".toByteArray(), startOfMessage = true, endOfMessage = true),
        )
        val segment = engine.decode("050102006162".hexToBytes())
        assertArrayEquals("ab".toByteArray(), (segment as BtpEngine.Segment.Windowed).payload)
    }

    @Test
    fun `segment header layout encodes flags sequence and declared length in the spec order`() {
        val (client, _) = handshake()
        val first = client.encodeSegment("hello".toByteArray(), startOfMessage = true, endOfMessage = false, declaredLength = 11)
        // Begin flag only, sequence 0, little-endian total length, then the data verbatim.
        assertArrayEquals("01000b0068656c6c6f".hexToBytes(), first)
        val last = client.encodeSegment("world".toByteArray(), startOfMessage = false, endOfMessage = true, acknowledged = 42)
        // CONTINUE|END|ACK = 0x0E, ack number, sequence 1, no length prefix on continuations.
        assertArrayEquals("0e2a01776f726c64".hexToBytes(), last)
    }

    @Test
    fun `messages larger than one window round trip between engines honouring flow control`() {
        val (client, server) = handshake(mtu = 100)
        val first = ByteArray(1000) { ((it * 31 + 7) % 256).toByte() }
        val second = ByteArray(250) { (255 - it).toByte() }
        assertArrayEquals(first, sendWithFlowControl(client, server, first))
        // After the flow-control stalls both engines must be in a clean state: a second, shorter
        // message reassembles intact in the reverse direction too (peripheral sequences start at 1).
        assertArrayEquals(second, sendWithFlowControl(server, client, second))
    }

    /**
     * Chunks [data] through the window; every time the sender stalls, the receiver acknowledges the
     * newest received sequence the way a real transport would.
     */
    private fun sendWithFlowControl(sender: BtpEngine, receiver: BtpEngine, data: ByteArray): ByteArray? {
        var offset = 0
        var newestReceived = -1
        var complete: ByteArray? = null
        while (offset < data.size) {
            while (sender.windowFull) {
                assertTrue(newestReceived >= 0, "window must not close before anything was sent")
                // A real transport applies the peer's ack frame; the engine's state entry point is
                // the acknowledged sequence number itself.
                sender.acknowledge(newestReceived)
                assertFalse(sender.windowFull, "acknowledging the newest sequence must reopen the window")
            }
            val chunk = data.copyOfRange(offset, minOf(offset + sender.mtu, data.size))
            val sent = sender.encodeSegment(
                chunk,
                startOfMessage = offset == 0,
                endOfMessage = offset + chunk.size == data.size,
                declaredLength = if (offset == 0) data.size else null,
            )
            val segment = receiver.decode(sent) as BtpEngine.Segment.Windowed
            assertEquals(txSequenceAfter(sender) - 1, segment.sequence, "segments must carry consecutive sequences")
            newestReceived = segment.sequence
            complete = receiver.accept(segment) ?: complete
            offset += chunk.size
        }
        return complete
    }

    @Test
    fun `out-of-order segments raise a parse exception and can be healed by redelivery`() {
        val (client, server) = handshake(mtu = 8)
        val data = ByteArray(24) { it.toByte() }
        val segments = listOf(
            client.encodeSegment(data.copyOfRange(0, 8), true, false, 24),
            client.encodeSegment(data.copyOfRange(8, 16), false, false),
            client.encodeSegment(data.copyOfRange(16, 24), false, true),
        )
        assertNull(server.accept(server.decode(segments[0])))
        // Feed the last segment while segment 1 is still missing.
        assertThrows(BtpEngine.ParseException::class.java) { server.accept(server.decode(segments[2])) }
        // The gap can be healed by delivering the missed segment, then the pending tail.
        assertNull(server.accept(server.decode(segments[1])))
        assertArrayEquals(data, server.accept(server.decode(segments[2])))
        assertFalse(server.awaitingMoreSegments)
    }

    @Test
    fun `continuation without a start and overruns past the declared length are rejected`() {
        val (client, server) = handshake(mtu = 16)
        val continuation = client.encodeSegment(ByteArray(4), startOfMessage = false, endOfMessage = false)
        assertThrows(BtpEngine.ParseException::class.java) { server.accept(server.decode(continuation)) }
        // A start declaring 4 bytes followed by 8 must trip the overrun check.
        val start = client.encodeSegment(ByteArray(4), true, false, 4)
        assertNull(server.accept(server.decode(start)))
        assertTrue(server.awaitingMoreSegments)
        val tooMuch = client.encodeSegment(ByteArray(8), false, false)
        assertThrows(BtpEngine.ParseException::class.java) { server.accept(server.decode(tooMuch)) }
    }

    @Test
    fun `standalone acknowledgements and replayed capability frames reopen the window`() {
        val (client, _) = handshake(mtu = 16)
        // Fill the window with data segments (sequences 0..7).
        repeat(BtpFlags.WINDOW_SIZE) {
            client.encodeSegment(ByteArray(4), it == 0, it == BtpFlags.WINDOW_SIZE - 1,
                declaredLength = if (it == 0) BtpFlags.WINDOW_SIZE * 4 else null)
        }
        assertTrue(client.windowFull)

        // A standalone ack frame ([0x08][ack][seq]) acknowledges everything through its number and
        // consumes a transmit sequence itself (now 8).
        val ackFrame = client.encodeAck(7)
        assertArrayEquals(byteArrayOf(BtpFlags.ACK.toByte(), 7, 8), ackFrame)
        // A frame with no segment flags acknowledges; it must not be read as a message continuation. Inbound
        // acks carry the sender's own sequence number, which for a peripheral starts at 1 (`BLEEndPoint::Init`)
        // and is what this engine waits for, so the frame is rebuilt by hand rather than echoed back.
        val decoded = client.decode(byteArrayOf(BtpFlags.ACK.toByte(), 7, 1))
        assertInstanceOf(BtpEngine.Segment.Ack::class.java, decoded)
        assertEquals(7, (decoded as BtpEngine.Segment.Ack).acknowledged)
        assertNull(client.accept(decoded))
        assertFalse(client.windowFull)

        // A capability frame that a later read of the characteristic replays is recognised, not decoded
        // as a segment, and leaves reassembly and the window untouched.
        val replay = byteArrayOf(0x65, 0x6C, 0x04, 0x0F, 0x02, 0x08)
        assertInstanceOf(BtpEngine.Segment.Capability::class.java, client.decode(replay))
        assertNull(client.accept(client.decode(replay)))
        assertFalse(client.windowFull)
    }

    /**
     * `HandleCharacteristicReceived` reads, validates and increments the receive sequence number *before* it
     * notices that a frame carries no payload, so a standalone WindowAck consumes one of the peer's sequence
     * numbers. The bench switch's `08 05 04` was the case in point: treating that frame as a pure control frame
     * left every segment after it one number ahead of us, which cost the read response the handshake needed.
     */
    @Test
    fun `a standalone acknowledgement consumes one of the peer's sequence numbers`() {
        val (client, peer) = handshake()
        // The peer transmits as a peripheral: its frames carry 1, then 2, then 3 - the same numbering the bench
        // device used, whose third data segment was followed by the standalone ack `08 05 04`.
        assertArrayEquals(
            "hi".toByteArray(),
            client.accept(client.decode(peer.encodeSegment("hi".toByteArray(), true, true))),
        )

        val ack = peer.encodeAck(acknowledged = 0)
        assertArrayEquals(byteArrayOf(BtpFlags.ACK.toByte(), 0, 2), ack)
        assertNull(client.accept(client.decode(ack)))

        // The peer's next segment arrives at sequence 3; an engine that skipped the ack would still be waiting
        // for 2, would call that out of order, and would drop the message.
        assertArrayEquals(
            "there".toByteArray(),
            client.accept(client.decode(peer.encodeSegment("there".toByteArray(), true, true))),
        )
    }

    @Test
    fun `acknowledge computes the still-unacked packet count modulo 256`() {
        val (client, _) = handshake(mtu = 16)
        repeat(3) { client.encodeSegment(ByteArray(1), it == 0, it == 2, declaredLength = if (it == 0) 3 else null) }
        // Three packets are in flight; an ack of sequence 0 leaves two unacked, so the window is
        // short by exactly those.
        client.acknowledge(0)
        assertFalse(client.windowFull)
        // A duplicate ack of the stale sequence cannot shrink the window further.
        client.acknowledge(0)
        assertFalse(client.windowFull)
        // Acknowledging the newest sent packet restores the full window...
        client.acknowledge(2)
        // ...which now again fills exactly with a burst of WINDOW_SIZE segments.
        repeat(BtpFlags.WINDOW_SIZE) {
            client.encodeSegment(ByteArray(1), it == 0, it == BtpFlags.WINDOW_SIZE - 1,
                declaredLength = if (it == 0) BtpFlags.WINDOW_SIZE else null)
        }
        assertTrue(client.windowFull)
    }

    @Test
    fun `decode rejects frames that are too short for the layout their flags promise`() {
        val engine = BtpEngine()
        assertThrows(BtpEngine.ParseException::class.java) { engine.decode(ByteArray(0)) }
        // ACK-carrying data segment without the ack byte.
        assertThrows(BtpEngine.ParseException::class.java) { engine.decode(byteArrayOf(BtpFlags.ACK.toByte(), 1)) }
        // Begin flag without the two-byte declared length.
        assertThrows(BtpEngine.ParseException::class.java) { engine.decode(byteArrayOf(BtpFlags.BEGIN.toByte(), 0)) }
        // Management frame (M without H): an opcode we do not speak is a parse error.
        assertThrows(BtpEngine.ParseException::class.java) { engine.decode(byteArrayOf(0x28, 0x01)) }
    }

    @Test
    fun `segments larger than the negotiated mtu are refused before hitting the link`() {
        val (client, _) = handshake(mtu = 16)
        assertThrows(IllegalArgumentException::class.java) {
            client.encodeSegment(ByteArray(17), true, true, 17)
        }
    }

    @Test
    fun `sequence numbers wrap at 256 without breaking reassembly`() {
        val (client, server) = handshake(mtu = 8)
        // Advance both engines' counters to 254 with zero-length messages that complete immediately.
        repeat(254) {
            val frame = client.encodeSegment(ByteArray(0), true, true, 0)
            check(server.accept(server.decode(frame)) != null)
        }
        // Reassemble a three-segment message spanning sequences 254, 255 and 0.
        val parts = listOf("ab", "cd", "ef")
        var complete: ByteArray? = null
        parts.forEachIndexed { i, part ->
            val frame = client.encodeSegment(
                part.toByteArray(),
                startOfMessage = i == 0,
                endOfMessage = i == parts.size - 1,
                declaredLength = if (i == 0) 6 else null,
            )
            complete = server.accept(server.decode(frame)) ?: complete
        }
        assertArrayEquals("abcdef".toByteArray(), complete)
    }

    @Test
    fun `reset restores the per-connection framing state`() {
        val (client, server) = handshake(mtu = 16)
        client.encodeSegment(ByteArray(2), true, false, 10).let { server.accept(server.decode(it)) }
        client.encodeSegment(ByteArray(2), false, false).let { server.accept(server.decode(it)) }
        assertTrue(server.awaitingMoreSegments)
        client.reset()
        server.reset()
        assertFalse(server.awaitingMoreSegments) // partial reassembly dropped
        val frame = client.encodeSegment(ByteArray(2), true, true, 2)
        assertArrayEquals("050002000000".hexToBytes(), frame) // central transmit sequence restarts at 0
        initAsPeripheral(server) // reset returns to the default central initialisation
        assertArrayEquals(ByteArray(2), server.accept(server.decode(frame)))
    }

    @Test
    fun `empty end segment completes a zero-length message`() {
        val (client, server) = handshake(mtu = 16)
        val frame = client.encodeSegment(ByteArray(0), true, true, 0)
        assertArrayEquals(ByteArray(0), server.accept(server.decode(frame)))
    }
}
