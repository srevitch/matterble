package app.matterble.protocol.msg

import app.matterble.protocol.MatterException
import app.matterble.protocol.hexToBytes
import app.matterble.protocol.leBytes
import app.matterble.protocol.leInt
import app.matterble.protocol.tlv.TlvTags
import app.matterble.protocol.tlv.buildTlv
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * Packet headers, exchange headers, StatusReports, the counter-sync window and the AES-CCM* record
 * layer of established sessions. Field order follows `src/transport/raw/MessageHeader.{h,cpp}`;
 * the key material here is fixed so the vectors stay deterministic.
 */
class MessageLayerTest {
    private val keyI2r = "00112233445566778899aabbccddeeff".hexToBytes()
    private val keyR2i = "ffeeddccbbaa99887766554433221100".hexToBytes()

    /** Commissioner view and device view of the same session, with mirrored keys. */
    private fun sessionPair(): Pair<SecureSession, SecureSession> = Pair(
        SecureSession(localSessionId = 0x0001, peerSessionId = 0x0002, sendKey = keyI2r, receiveKey = keyR2i, attestationChallenge = ByteArray(16)),
        SecureSession(localSessionId = 0x0002, peerSessionId = 0x0001, sendKey = keyR2i, receiveKey = keyI2r, attestationChallenge = ByteArray(16)),
    )

    @Test
    fun `packet header round trips every optional node id combination`() {
        val plain = encodePacketHeader(sessionId = 0x1234, securityFlags = 0x80, counter = 0x0BADC0DEL)
        assertArrayEquals(byteArrayOf(0x00, 0x34, 0x12, 0x80.toByte()) + 0x0BADC0DE.toInt().leBytes(4), plain)
        val decoded = decodePacketHeader(plain)
        assertEquals(0x1234, decoded.sessionId)
        assertEquals(0x80, decoded.securityFlags)
        assertEquals(0x0BADC0DEL, decoded.messageCounter)
        assertNull(decoded.sourceNodeId)

        val withNodes = encodePacketHeader(0x0001, 0x00, 1, sourceNodeId = 0x0DEADBEEFCAFEBABL, destinationNodeId = 11L)
        val d2 = decodePacketHeader(withNodes)
        assertEquals(0x0DEADBEEFCAFEBABL, d2.sourceNodeId)
        assertEquals(withNodes.size, d2.headerBytes.size)
        assertEquals(0, d2.rest.size)

        // A destination *group* id is two bytes and not surfaced: the header must still be skipped.
        val group = byteArrayOf(0x02, 0x01, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00, 0x42, 0x00, 'x'.code.toByte())
        val d3 = decodePacketHeader(group)
        assertEquals(7L, d3.messageCounter)
        assertArrayEquals(byteArrayOf('x'.code.toByte()), d3.rest)
    }

    @Test
    fun `packet header rejects future versions and group sessions`() {
        // Message version 1 in the flags nibble.
        assertThrows(MatterException::class.java) {
            decodePacketHeader(byteArrayOf(0x10, 1, 0, 0, 0, 0, 0, 0))
        }
        // Session type bits = 1 (group) in the security flags.
        assertThrows(MatterException::class.java) {
            decodePacketHeader(byteArrayOf(0x00, 1, 0, SecurityFlags.SESSION_TYPE_GROUP.toByte(), 0, 0, 0, 0))
        }
        assertThrows(MatterException::class.java) { decodePacketHeader(ByteArray(7)) }
    }

    @Test
    fun `protocol header encodes flags opcode id protocol and ack in reference order`() {
        // Field order of `PayloadHeader::{Encode,Decode}` in src/transport/raw/MessageHeader.cpp. The
        // acknowledged counter comes last, after the protocol id - not between opcode and id.
        val first = ExchangeHeader(
            flags = ExchangeFlags.INITIATOR or ExchangeFlags.NEEDS_ACK,
            opcode = SecureChannelOpcode.PBKDF_PARAM_REQUEST,
            exchangeId = 0x0011,
            protocolId = Protocol.SECURE_CHANNEL,
        )
        assertArrayEquals("052011000000".hexToBytes(), first.encode())
        assertEquals(first, ExchangeHeader.decode(first.encode()).first)
        assertEquals(6, ExchangeHeader.decode(first.encode()).second)

        val rich = ExchangeHeader(
            flags = ExchangeFlags.INITIATOR or ExchangeFlags.ACK or ExchangeFlags.VENDOR_ID,
            opcode = SecureChannelOpcode.PASE_PAKE1,
            exchangeId = 1,
            protocolId = Protocol.SECURE_CHANNEL,
            vendorId = 0x90A0,
            ackedMessageCounter = 0x11223344L,
        )
        assertArrayEquals("13220100a090000044332211".hexToBytes(), rich.encode())
        val (decoded, used) = ExchangeHeader.decode(rich.encode() + byteArrayOf(0x55))
        assertEquals(rich, decoded)
        assertEquals(rich.encode().size, used)

        // A secured extension rides after the acked counter; decode must consume its length and body,
        // leaving nothing to misread as payload (hand-built: the encoder emits none).
        val withExtension = "0b20010000004433221104000001020355".hexToBytes()
        val (decoded2, used2) = ExchangeHeader.decode(withExtension)
        assertEquals(0x11223344L, decoded2.ackedMessageCounter)
        assertEquals(Protocol.SECURE_CHANNEL, decoded2.protocolId)
        assertEquals(withExtension.size - 1, used2)

        // An acknowledged counter that is not there is a framing error, not a payload byte.
        assertThrows(MatterException::class.java) {
            ExchangeHeader.decode("0320010000004433".hexToBytes())
        }
    }

    /**
     * The Secure Channel message types are routing bytes, not names: a device hands a frame to its CASE code only
     * when the opcode reads 0x30-0x33, and 0x00-0x01 belong to counter synchronisation
     * (`secure_channel/Constants.h:54-71`). This codebase carried the two pairs in each other's slots, and the
     * shape of that is on the wire: `05 01 …` - a CASE Sigma1 with the counter-sync number in front of it, which
     * MRP acknowledged and CASE never looked at. The bench unit therefore acknowledged every handshake and sent no
     * Sigma2, and the test device rig, agreeing with the wrong numbers, reported nothing wrong. Pinned as bytes for
     * the same reason the invocation encoding is: a second guess cannot be rebuilt from a device that ignored the
     * first one silently.
     */
    @Test
    fun `the CASE handshake carries the message types a device dispatches on`() {
        assertArrayEquals(
            "0530a25c0000".hexToBytes(),
            ExchangeHeader(
                flags = ExchangeFlags.INITIATOR or ExchangeFlags.NEEDS_ACK,
                opcode = SecureChannelOpcode.CASE_SIGMA1,
                exchangeId = 0x5ca2,
                protocolId = Protocol.SECURE_CHANNEL,
            ).encode(),
            "the frame the bench device acknowledged and then dropped went out as 05 01, which is counter synchronisation's slot",
        )
    }

    @Test
    fun `status report bodies round trip and describe themselves`() {
        val debugTlv = buildTlv {
            anonymousStruct { putUtf8(TlvTags.context(1), "network not found") }
        }
        val report = StatusReport(generalCode = 1, protocolId = Protocol.INTERACTION_MODEL.toLong(), protocolCode = ImStatus.NOT_FOUND, data = debugTlv)
        val decoded = StatusReport.decode(report.encode())
        assertEquals(1, decoded.generalCode)
        assertEquals(Protocol.INTERACTION_MODEL.toLong(), decoded.protocolId)
        assertEquals(ImStatus.NOT_FOUND, decoded.protocolCode)
        assertEquals("network not found", decoded.debugText())
        assertEquals("NOT_FOUND (IM): network not found", decoded.describe())
        assertFalse(decoded.isSuccess)
        assertTrue(StatusReport.success(0x00010000L).encode().contentEquals(
            byteArrayOf(0, 0, 0, 0, 1, 0, 0, 0),
        ))
        assertTrue(StatusReport.decode(StatusReport.success(0).encode()).isSuccess)
        assertThrows(MatterException::class.java) { StatusReport.decode(ByteArray(7)) }
        // A secure-channel code describes itself as a PASE failure.
        val pase = StatusReport(1, 0, SecureChannelOpcode.CODE_BUSY)
        assertTrue(pase.describe().contains("busy", ignoreCase = true))
    }

    /**
     * Appendix D.3 makes the Status Report body fixed binary - `generalCode u16 | protocolId u32 |
     * protocolCode u16` - so length is part of the encoding: 8 bytes is the shortest report there is, and a body
     * under that is a framing error rather than a report with fields left out. The protocol-data tail behind the
     * three mandatory fields is the protocol's own business: `Busy` writes a little-endian uint16
     * `MinimumWaitTime` there, other firmware writes a TLV holding a debug string, and a firmware that writes that
     * string with no characters in it has said nothing, which is reported as absent rather than as an empty clause.
     */
    @Test
    fun `binary status report forms are read at their length and a short body is no report`() {
        fun reported(payload: ByteArray) = ReceivedMessage(
            sessionId = 1, securityFlags = 0, messageCounter = 1, exchangeFlags = 0,
            opcode = SecureChannelOpcode.STATUS_REPORT, exchangeId = 2, protocolId = Protocol.SECURE_CHANNEL,
            ackedMessageCounter = null, payload = payload,
        ).statusReportOrNull()

        // 4 bytes: a general code beside a protocol code, with no protocol to say what either means.
        val four = byteArrayOf(0x01, 0x00, 0x02, 0x00)
        assertThrows(MatterException::class.java) { StatusReport.decode(four) }
        assertNull(reported(four), "a report too short for its own fields is not a report with a missing field")
        // 6 bytes: general code and protocol id, the protocol code never written.
        assertNull(reported(byteArrayOf(0x01, 0x00, 0x00, 0x00, 0x01, 0x00)))

        // 8 bytes: the whole report, nothing after it.
        val eight = StatusReport(0, Protocol.SECURE_CHANNEL.toLong(), SecureChannelOpcode.CODE_SUCCESS).encode()
        assertEquals(8, eight.size)
        assertTrue(requireNotNull(reported(eight)).isSuccess)

        // 10 bytes: `Busy` with its uint16 wait time, which is a number and not text, so the report shows the
        // bytes it was given rather than inventing a sentence - and the number stays readable.
        val ten = byteArrayOf(0x08, 0, 0, 0, 0, 0, 0x04, 0, 0x2c, 0x01)
        val busy = requireNotNull(reported(ten))
        assertEquals(8, busy.generalCode)
        assertEquals(SecureChannelOpcode.CODE_BUSY, busy.protocolCode)
        assertEquals(300, busy.data.leInt(0, 2).toInt(), "MinimumWaitTime is little-endian")
        assertFalse(busy.isSuccess)
        assertTrue(busy.describe().contains("busy", ignoreCase = true), busy.describe())

        val mandatory = StatusReport(1, Protocol.SECURE_CHANNEL.toLong(), SecureChannelOpcode.CODE_NO_SHARED_ROOT)
            .encode()
        // 12 bytes: the optional debug slot written as an explicit null. The report's own words stand unchanged,
        // because a slot that carries nothing is not a sentence.
        val nullTail = mandatory + buildTlv { anonymousStruct { putNull(TlvTags.context(3)) } }
        assertEquals(12, nullTail.size)
        val unexplained = requireNotNull(reported(nullTail))
        assertEquals("", unexplained.debugText())
        // The code names its own condition and claims no handshake: the SecureChannel table is one list shared by
        // PASE and CASE, so which handshake refused is the caller's sentence, not the status report's.
        assertTrue(unexplained.describe().contains("no shared"), unexplained.describe())
        assertFalse(Regex("^(PASE|CASE) ").containsMatchIn(unexplained.describe()), unexplained.describe())
        // 13 bytes: the same slot holding a string with no characters in it - the same statement, one length byte
        // longer, and still nothing appended to the description.
        val emptyTail = mandatory + buildTlv { anonymousStruct { putUtf8(TlvTags.context(3), "") } }
        assertEquals(13, emptyTail.size)
        val emptyText = requireNotNull(reported(emptyTail))
        assertEquals("", emptyText.debugText(), "a zero-length string is the string being absent")
        assertEquals(unexplained.describe(), emptyText.describe(), "an empty slot is the slot being absent")

        // The same slot with a string in it: the firmware's own words reach the report's description.
        val withText = StatusReport(1, Protocol.SECURE_CHANNEL.toLong(), SecureChannelOpcode.CODE_INVALID_PARAMETER)
            .encode() + buildTlv { anonymousStruct { putUtf8(TlvTags.context(3), "first message has the wrong size") } }
        val explained = requireNotNull(reported(withText))
        assertEquals("first message has the wrong size", explained.debugText())
        assertTrue(explained.describe().endsWith(": first message has the wrong size"), explained.describe())
    }

    /**
     * Firmware that reports a status as TLV at all - `{0: protocolId, 1: generalCode, 2: protocolCode,
     * 3: debugText}`, the shape `StatusReport` carried before the encoding chapter fixed it as binary - is read as
     * far as the binary header and the debug slot reach: the words in tag 3 are the device's own and are kept, the
     * numbers in that tail are not consulted, because the binary header already named them.
     */
    @Test
    fun `a legacy tlv status report inside the protocol data still names its own words`() {
        val body = StatusReport(1, Protocol.SECURE_CHANNEL.toLong(), SecureChannelOpcode.CODE_INVALID_PARAMETER)
            .encode() + buildTlv {
            anonymousStruct {
                putUIntWidth(TlvTags.context(0), Protocol.INTERACTION_MODEL.toLong(), 2)
                putUIntWidth(TlvTags.context(1), 1, 1)
                putUIntWidth(TlvTags.context(2), ImStatus.FAILSAFE_REQUIRED.toLong(), 1)
                putUtf8(TlvTags.context(3), "no fail-safe is armed")
            }
        }
        val decoded = StatusReport.decode(body)
        assertEquals("no fail-safe is armed", decoded.debugText())
        assertEquals(
            Protocol.SECURE_CHANNEL.toLong(), decoded.protocolId,
            "the binary header, not the TLV tail, names the protocol",
        )
        assertEquals(SecureChannelOpcode.CODE_INVALID_PARAMETER, decoded.protocolCode)
        assertTrue(decoded.describe().endsWith(": no fail-safe is armed"), decoded.describe())
    }

    @Test
    fun `a counter behind the newest one is a duplicate in window and noise below it`() {
        val sync = MessageCounterSync(window = 4)
        sync.commit(10)
        assertEquals(
            CounterVerdict.DUPLICATE, sync.judge(10),
            "MRP resends a message under the counter it already used; the reference answers that with a duplicate " +
                "and acknowledges it (SessionManager.cpp:1030), where calling it a replay leaves the peer " +
                "retransmitting an answer nobody owes",
        )
        sync.commit(11)
        assertEquals(CounterVerdict.DUPLICATE, sync.judge(10), "behind the newest counter, inside the window, already seen")
        assertEquals(CounterVerdict.ACCEPT, sync.judge(12), "in-window reordering is genuine traffic, not a replay")
        sync.commit(12)
        assertEquals(
            CounterVerdict.OUT_OF_WINDOW, sync.judge(7),
            "below highest - window: too old to be a retransmission of anything the peer is still waiting on",
        )
        assertEquals(
            12L, sync.highestAccepted,
            "judging must not commit: a duplicate carries an old counter, and letting it move the window forward " +
                "is how a retransmitted frame makes a peer deaf",
        )
    }

    @Test
    fun `the receiving window is the 32 counters the specification holds`() {
        // The bench device retransmitted a frame 14 counters behind the newest one on 2026-11-06 and the run died
        // waiting for an answer it had already been given; a window smaller than §4.5.1's reads that as noise.
        assertEquals(32, MessageCounterSync.ACTIVE_MESSAGE_WINDOW)
    }

    @Test
    fun `seal then open through mirrored sessions recovers the exact message`() {
        val (commissioner, device) = sessionPair()
        // The exchange header the caller hands over already carries the flags the wire must show: the S bit for
        // MRP, and the A bit acknowledging the peer's last message.
        val exchange = ExchangeHeader(
            flags = ExchangeFlags.INITIATOR or ExchangeFlags.NEEDS_ACK or ExchangeFlags.ACK,
            opcode = InteractionOpcode.INVOKE_REQUEST,
            exchangeId = 0x7A7A,
            protocolId = Protocol.INTERACTION_MODEL,
            ackedMessageCounter = 0x00ABCDEL,
        )
        val payload = buildTlv { anonymousStruct { putUInt(TlvTags.context(1), 5L) } }
        val sealed = commissioner.seal(exchange, payload)

        // The record layer seals the packet header fields it authenticates as AAD: destination
        // session id, privacy bit and a counter below the 28-bit space.
        assertEquals(0x0002, decodePacketHeader(sealed).sessionId)
        // Unicast sessions carry no privacy bit (that belongs to group sessions).
        assertEquals(SecurityFlags.SESSION_TYPE_UNICAST, decodePacketHeader(sealed).securityFlags)
        val counter = decodePacketHeader(sealed).messageCounter
        assertTrue(counter in 0..0x0FFFFFFFL, "counter $counter must start in the 28-bit space")
        // A secured unicast frame carries its source node id - 0 for a PASE session, which has none - and never a
        // destination: the session id already names the peer.
        assertEquals(0L, decodePacketHeader(sealed).sourceNodeId)
        assertNull(decodePacketHeader(sealed).destinationNodeId)

        val message = decodeMessage(sealed, device)
        assertEquals(0x7A7A, message.exchangeId)
        assertEquals(InteractionOpcode.INVOKE_REQUEST, message.opcode)
        assertTrue(message.needsAck)
        assertArrayEquals(payload, message.payload)
        assertEquals(5L, message.tlv().intAt(1))
        assertTrue(counter < commissioner.newCounterProbe())
    }

    private fun SecureSession.newCounterProbe(): Long {
        // Peek the next counter through a throwaway seal of an empty exchange.
        val f = SecureSession::class.java.getDeclaredField("sendCounter").apply { isAccessible = true }
        return f.getLong(this)
    }

    /** Places the next frame at a chosen distance from the receiving window; the wire counter is random otherwise. */
    private fun SecureSession.setCounter(value: Long) {
        SecureSession::class.java.getDeclaredField("sendCounter").apply { isAccessible = true }.setLong(this, value)
    }

    @Test
    fun `tampered ciphertext and mismatched headers fail the MIC and a stale counter fails the window`() {
        val (commissioner, device) = sessionPair()
        val exchange = ExchangeHeader(ExchangeFlags.INITIATOR, SecureChannelOpcode.PASE_PAKE3, 9, Protocol.SECURE_CHANNEL)
        val sealed = commissioner.seal(exchange, "payload!".toByteArray())

        // Flip a ciphertext byte: the MIC no longer matches.
        val tampered = sealed.copyOf().also { it[it.size - 1] = (it[it.size - 1] + 1).toByte() }
        assertThrows(MatterException::class.java) { decodeMessage(tampered, device) }

        // Rewriting the session id breaks the AAD even though the frame still parses.
        val otherDestination = sealed.copyOf().also { it[1] = (it[1] + 5).toByte() }
        assertThrows(MatterException::class.java) { decodeMessage(otherDestination, device) }

        // The record layer splits a retransmission from a stale frame the way `PeerMessageCounter::VerifyEncryptedUnicast`
        // does: the first is a message owed an acknowledgement, the second is noise. The counters are placed by hand so
        // what is under test is the distance from the window's edge rather than the size of a random start.
        commissioner.setCounter(5_000)
        val first = commissioner.seal(exchange, "a".toByteArray())
        decodeMessage(first, device)
        assertTrue(
            decodeMessage(first, device).duplicate,
            "MRP repeats the counter of the message it is resending, and the copy must reach the caller as the same message",
        )
        commissioner.setCounter(5_020)
        val reordered = commissioner.seal(exchange, "b".toByteArray())
        assertFalse(decodeMessage(reordered, device).duplicate, "in-window and never seen: a genuine frame out of order")
        commissioner.setCounter(4_980)
        val stale = commissioner.seal(exchange, "c".toByteArray())
        val discard = assertThrows(RecordLayerDiscard::class.java) { decodeMessage(stale, device) }
        assertTrue(discard.message!!.contains("window"), discard.message ?: "no reason given for the drop")

        // Traffic for an established session must not be opened without a session.
        assertThrows(MatterException::class.java) { decodeMessage(sealed, null) }
    }

    @Test
    fun `a peer that acquires a node id mid-session is still answered`() {
        // Installing a fabric is the peer acquiring an operational node id, and the nonce carries the node id, so
        // the frames after that point are sealed under an identity the session was not opened with. The identity
        // has to come from the arriving header rather than from the handshake - the counter keeps running on the
        // same session, so this is one conversation continuing, not a new one. Measured on the bench on
        // 2026-11-06: every frame after `AddNOC` failed the MIC, six in a row, and the run was read as a device
        // that had stopped speaking the protocol.
        val (commissioner, device) = sessionPair()
        var announced: Long? = null
        commissioner.onPeerIdentityChanged = { node -> node.let { announced = it } }
        val exchange = ExchangeHeader(
            flags = ExchangeFlags.INITIATOR,
            opcode = InteractionOpcode.INVOKE_RESPONSE,
            exchangeId = 0x0001,
            protocolId = Protocol.INTERACTION_MODEL,
        )
        val before = decodeMessage(device.seal(exchange, "before".toByteArray()), commissioner)
        assertArrayEquals("before".toByteArray(), before.payload)
        assertEquals(0L, commissioner.peerNodeId, "a session opened on a passcode names no peer node")
        assertNull(announced, "a peer that has named no identity did not change it either")

        device.localNodeId = 0x1122334455667788L // the node id the installed NOC carries
        val after = decodeMessage(device.seal(exchange, "after".toByteArray()), commissioner)

        assertArrayEquals("after".toByteArray(), after.payload)
        assertEquals(0x1122334455667788L, commissioner.peerNodeId, "the new identity was used but not recorded")
        // The change is reported, not merely absorbed: the trail marks this point as where the device stopped
        // being commissionable, and a failure on either side of it means something different to the user.
        assertEquals(0x1122334455667788L, announced, "the run was never told the device had changed identity")
    }

    @Test
    fun `unsecured handshake frames decode without a session`() {
        val header = encodePacketHeader(sessionId = 0, securityFlags = SecurityFlags.SESSION_TYPE_UNICAST, counter = 3)
        val exchange = ExchangeHeader(ExchangeFlags.INITIATOR, SecureChannelOpcode.PBKDF_PARAM_REQUEST, 0x0011, Protocol.SECURE_CHANNEL)
        val payload = buildTlv { anonymousStruct { putByteString(TlvTags.context(1), ByteArray(32) { it.toByte() }) } }
        val message = decodeMessage(header + exchange.encode() + payload, null)
        assertEquals(0, message.sessionId)
        assertEquals(SecureChannelOpcode.PBKDF_PARAM_REQUEST, message.opcode)
        assertEquals(0x0011, message.exchangeId)
        assertEquals(32, message.tlv().byteStringAt(1)!!.size)
        assertNull(message.statusReportOrNull())
    }

    @Test
    fun `interaction model status reports decode from their flat TLV form`() {
        // StatusResponseMessage carries one field - `kStatus = 0` - whose value is an
        // InteractionModel::Status (`StatusCodeList.h`). The general code is implied: anything
        // but success is a failure, exactly as the binary form would have qualified it.
        fun payload(status: Int) = buildTlv {
            anonymousStruct { putUIntWidth(TlvTags.context(0), status.toLong(), 1) }
        }
        fun messageWith(bytes: ByteArray) = ReceivedMessage(
            sessionId = 1, securityFlags = 0, messageCounter = 1, exchangeFlags = 0,
            opcode = InteractionOpcode.STATUS_REPORT, exchangeId = 2, protocolId = Protocol.INTERACTION_MODEL,
            ackedMessageCounter = null, payload = bytes,
        )

        val report = messageWith(payload(ImStatus.CONSTRAINT_ERROR)).imStatusOrNull()
        assertNotNull(report)
        assertEquals(ImStatus.CONSTRAINT_ERROR, report!!.code)
        assertFalse(report.isSuccess, "an interaction-model status carries no general code; anything but success fails")
        assertEquals("CONSTRAINT_ERROR (IM)", report.describe())
        // Both accessors describe the same wire value and must compare equal, not identical.
        assertEquals(report, messageWith(payload(ImStatus.CONSTRAINT_ERROR)).statusOrNull())

        assertTrue(messageWith(payload(ImStatus.SUCCESS)).statusOrNull()!!.isSuccess)
        assertFalse(messageWith(payload(ImStatus.CONSTRAINT_ERROR)).statusOrNull()!!.isSuccess)
        // The switch reports an 8-byte status, exactly the length at which a binary decode succeeds and
        // turns `{0: INVALID_ACTION, 255: imRevision}` into plausible-looking nonsense.
        val eightByte = buildTlv {
            anonymousStruct {
                putUInt(TlvTags.context(0), ImStatus.INVALID_ACTION.toLong())
                putUInt(TlvTags.context(255), 11)
            }
        }
        assertEquals(8, eightByte.size)
        assertEquals(ImStatus.INVALID_ACTION, messageWith(eightByte).statusOrNull()!!.code)

        // Frames without any payload refuse TLV access with a clear error.
        assertThrows(MatterException::class.java) { messageWith(ByteArray(0)).tlv() }
    }

    @Test
    fun `status reports written as a nested StatusIB decode too`() {
        // StatusIB.cpp firmware builds `{ 0: revision, 1: { 0: Status, 1: ClusterStatus? } }`; a
        // cluster-specific status is the sharper diagnosis, so it is what the report carries.
        fun nested(status: Int, cluster: Int?) = buildTlv {
            anonymousStruct {
                putUIntWidth(TlvTags.context(0), 1L, 1)
                structure(1) {
                    putUIntWidth(TlvTags.context(0), status.toLong(), 2)
                    cluster?.let { putUIntWidth(TlvTags.context(1), it.toLong(), 2) }
                }
            }
        }
        fun messageWith(bytes: ByteArray) = ReceivedMessage(
            sessionId = 1, securityFlags = 0, messageCounter = 1, exchangeFlags = 0,
            opcode = InteractionOpcode.STATUS_REPORT, exchangeId = 2, protocolId = Protocol.INTERACTION_MODEL,
            ackedMessageCounter = null, payload = bytes,
        )

        // Read from the nested shape, the status is the container's own field 0. `code` is the cluster's number when
        // the device sent one, and this device sent none - reading a cluster code out of that shape means reading
        // the container itself as a number, which is why the status field is what a caller has to look at.
        val plain = messageWith(nested(ImStatus.CONSTRAINT_ERROR, null)).imStatusOrNull()!!
        assertEquals(ImStatus.CONSTRAINT_ERROR, plain.status)

        // A general `FAILURE` beside a cluster code is a different fact from the bare code: both are kept, and the
        // cluster's own number is what the reader is shown.
        val clustered = messageWith(nested(ImStatus.FAILURE, 0xF001)).imStatusOrNull()!!
        assertEquals(0xF001, clustered.code)
        assertEquals(ImStatus.FAILURE, clustered.status)
        assertTrue(clustered.describe().contains("0xF001"), clustered.describe())
        assertTrue(messageWith(nested(ImStatus.SUCCESS, null)).imStatusOrNull()!!.isSuccess)
    }

    /**
     * A refusal reaches this client on one of two transports, and the two do not mean the same thing: the fixed
     * binary Status Report (Appendix D.2, opcode `0x40`) carries a general code beside a protocol it names itself,
     * while the interaction model's Status Response (opcode `0x01`) carries a status out of `StatusCodeList.h` and
     * nothing else. Both are read, and neither's code space is allowed to bleed into the other - including
     * `FAILSAFE_REQUIRED`, which a conformant device answers an un-armed network command with and which is a
     * statement about state the flow can act on rather than a number to print.
     */
    @Test
    fun `a refusal is read from whichever status transport the device answers on`() {
        fun message(opcode: Int, protocol: Int, payload: ByteArray) = ReceivedMessage(
            sessionId = 1, securityFlags = 0, messageCounter = 1, exchangeFlags = 0,
            opcode = opcode, exchangeId = 2, protocolId = protocol,
            ackedMessageCounter = null, payload = payload,
        )

        // The binary transport, on a protocol this app has no name for: the protocol id is 32 bits and the low 16
        // of them are the protocol, so a device writing `0x0101` is naming a protocol, not reporting the general
        // code `FAILURE` that the same digits would spell one field over.
        val binaryReport = requireNotNull(
            message(
                SecureChannelOpcode.STATUS_REPORT,
                Protocol.SECURE_CHANNEL,
                StatusReport(generalCode = 5, protocolId = 0x0101L, protocolCode = 0x1234).encode(),
            ).statusOrNull(),
        )
        assertEquals(0x0101, binaryReport.protocol)
        assertEquals(0x1234, binaryReport.code)
        assertTrue(binaryReport.describe().contains("0x101"), binaryReport.describe())
        assertFalse(binaryReport.describe().contains("(IM)"), "a stranger's protocol is not the interaction model")

        val imStatus = message(
            InteractionOpcode.STATUS_REPORT,
            Protocol.INTERACTION_MODEL,
            buildTlv {
                anonymousStruct {
                    putUIntWidth(TlvTags.context(0), ImStatus.FAILSAFE_REQUIRED.toLong(), 1)
                    putUIntWidth(TlvTags.context(0xFF), 11, 1)
                }
            },
        )
        val refused = requireNotNull(imStatus.statusOrNull())
        assertEquals(ImStatus.FAILSAFE_REQUIRED, refused.code)
        assertEquals(Protocol.INTERACTION_MODEL, refused.protocol)
        assertEquals("FAILSAFE_REQUIRED (IM)", refused.describe())
        assertNull(imStatus.statusReportOrNull(), "an interaction-model status is never a binary report")

        // Firmware that still reports its status in the secure channel's old TLV shape on that opcode: the first
        // field of `{0: protocolId, 1: generalCode, 2: protocolCode, 3: debugText}` is a protocol id, and reading it
        // as a status has to report the number rather than truncate it into `FAILURE`. The debug string of that
        // shape is the one thing dropped: this generation's `StatusIB` has no debug slot to put it in.
        val legacy = requireNotNull(
            message(
                InteractionOpcode.STATUS_REPORT,
                Protocol.INTERACTION_MODEL,
                buildTlv {
                    anonymousStruct {
                        putUIntWidth(TlvTags.context(0), 0x0101L, 2)
                        putUIntWidth(TlvTags.context(1), 1, 1)
                        putUIntWidth(TlvTags.context(2), ImStatus.FAILSAFE_REQUIRED.toLong(), 1)
                        putUtf8(TlvTags.context(3), "no fail-safe is armed")
                    }
                },
            ).imStatusOrNull(),
        )
        assertEquals(0x0101, legacy.status, "the field this shape puts first is a protocol id, not a status")
        assertEquals(ImStatus.FAILURE, legacy.clusterStatus!!, "the general code of that shape lands beside it")
        assertFalse(legacy.isSuccess)
        assertTrue(ImStatus.name(legacy.status).startsWith("IM_STATUS_"), "an unnamed code admits to being unnamed")
    }

    @Test
    fun `encrypted frames smaller than the tag are rejected before decryption`() {
        val (commissioner, device) = sessionPair()
        val sealed = commissioner.seal(ExchangeHeader(ExchangeFlags.INITIATOR, 0x09, 1, 1), ByteArray(2))
        val truncated = sealed.copyOf(sealed.size - 8) // MIC partially gone
        assertThrows(MatterException::class.java) { decodeMessage(truncated, device) }
        assertTrue(sealed.size > 16 + 8)
    }

    /**
     * A status the user sees has to be named. `ImStatus.name` answers an unknown code with
     * `IM_STATUS_0x..`, and a constant declared without a branch in it does exactly that to a real device's
     * answer - which is how a `0xC9` refusal reached a trail as a bare number.
     */
    @Test
    fun `every interaction model status constant is named`() {
        val unnamed = ImStatus::class.java.fields
            .filter { it.type == Int::class.javaPrimitiveType }
            .filter { ImStatus.name(it.getInt(null)).startsWith("IM_STATUS_") }
            .map { "${it.name}=0x${it.getInt(null).toString(16)}" }
        assertTrue(unnamed.isEmpty(), "statuses a user would see as a bare number: $unnamed")
    }

    @Test
    fun `a message that asks to be acknowledged is acknowledged on its own exchange`() = runBlocking {
        // The bench device retransmitted its own responses until the run's next command went unanswered
        // (2026-11-06). Its retransmissions were correct MRP behaviour: this client acknowledged each answer by
        // piggybacking the number on the *next* request, which travels on a different exchange, where the number
        // acknowledges nothing. A peer that is owed an acknowledgement for every answer is the contract, so this
        // pins the acknowledgement itself - its protocol, opcode, exchange and the counter it clears.
        val (commissioner, device) = sessionPair()
        val outbound = mutableListOf<ByteArray>()
        val inbound = ArrayDeque<ByteArray>()
        val channel = ExchangeChannel(
            sendRaw = { outbound += it },
            receiveRaw = { _ -> inbound.removeFirstOrNull() },
        ).apply { session = commissioner }
        val answer = device.seal(
            ExchangeHeader(
                flags = ExchangeFlags.ACK or ExchangeFlags.NEEDS_ACK,
                opcode = InteractionOpcode.INVOKE_RESPONSE,
                exchangeId = 0x1234,
                protocolId = Protocol.INTERACTION_MODEL,
            ),
            buildTlv { anonymousStruct { putUInt(TlvTags.context(1), 7L) } },
        )
        inbound.addLast(answer)

        val response = channel.request(
            exchangeId = 0x1234,
            protocolId = Protocol.INTERACTION_MODEL,
            opcode = InteractionOpcode.INVOKE_REQUEST,
            payload = buildTlv { anonymousStruct { putUInt(TlvTags.context(0), 1L) } },
            responseOpcodes = setOf(InteractionOpcode.INVOKE_RESPONSE),
        )

        assertEquals(InteractionOpcode.INVOKE_RESPONSE, response.opcode)
        assertEquals(2, outbound.size, "an unacknowledged answer is retransmitted, so a third frame means the peer was deafened")
        val ack = decodeMessage(outbound[1], device)
        assertEquals(Protocol.SECURE_CHANNEL, ack.protocolId)
        assertEquals(SecureChannelOpcode.STANDALONE_ACK, ack.opcode)
        assertEquals(0x1234, ack.exchangeId, "the number only means something on the exchange the message arrived on")
        assertEquals(
            decodePacketHeader(answer).messageCounter, ack.ackedMessageCounter,
            "the acknowledgement must clear the answer's own counter",
        )
        assertFalse(ack.needsAck, "acknowledgements are not themselves retransmitted")

        // A copy of that answer is MRP resending it, and it owes the same answer: an acknowledgement, not a hearing.
        inbound.addLast(answer)
        val copy = channel.receive(1_000)
        assertNotNull(copy)
        assertTrue(copy!!.duplicate, "the second copy of a delivered message is a duplicate, not a new request")
        assertEquals(3, outbound.size, "the retransmission is acknowledged too")
        assertEquals(
            decodePacketHeader(answer).messageCounter,
            decodeMessage(outbound[2], device).ackedMessageCounter,
            "the copy is acknowledged against the counter the peer is still waiting on",
        )
    }
}
