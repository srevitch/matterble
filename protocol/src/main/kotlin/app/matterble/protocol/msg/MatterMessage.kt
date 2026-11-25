package app.matterble.protocol.msg

import app.matterble.protocol.ByteSink
import app.matterble.protocol.MatterException
import app.matterble.protocol.crypto.MatterCrypto
import app.matterble.protocol.leBytes
import app.matterble.protocol.toHex
import app.matterble.protocol.leInt
import app.matterble.protocol.tlv.TlvNode
import app.matterble.protocol.tlv.TlvType

/**
 * Matter message framing: packet header, exchange header, StatusReport and the AES-CCM* record
 * layer. Constants and field order follow `src/transport/raw/MessageHeader.{h,cpp}` and
 * `src/protocols/secure_channel/StatusReport.cpp`.
 */
object MessageFlags {
    const val VERSION_SHIFT = 4
    const val VERSION_MASK = 0xF0
    const val DST_NODE_ID_PRESENT = 0x01
    const val DST_GROUP_ID_PRESENT = 0x02
    const val SRC_NODE_ID_PRESENT = 0x04
    const val HEADER_VERSION = 0
}

object SecurityFlags {
    // Bit 7 (`PRIVACY`, §4.9) is never set here and no device this run meets sets it; a received header still
    // round-trips because [ReceivedMessage.securityFlags] carries the whole byte rather than decoded bits.
    const val MESSAGE_EXTENSION = 0x20
    const val SESSION_TYPE_MASK = 0x03
    const val SESSION_TYPE_UNICAST = 0x00
    const val SESSION_TYPE_GROUP = 0x01
}

object ExchangeFlags {
    const val INITIATOR = 0x01
    const val ACK = 0x02
    const val NEEDS_ACK = 0x04
    const val SECURED_EXTENSION = 0x08
    const val VENDOR_ID = 0x10
}

object Protocol {
    const val SECURE_CHANNEL = 0x0000
    const val INTERACTION_MODEL = 0x0001
}

/** Secure Channel opcodes (`src/protocols/secure_channel/Constants.h`). */
object SecureChannelOpcode {
    // CASE (`MsgType::CASE_Sigma1`..`CASE_Sigma2Resume`) and message-counter synchronisation
    // (`MsgCounterSyncReq`/`Rsp`, `secure_channel/Constants.h:54-71`). These two pairs were carried here in each
    // other's slots for the whole life of this code: the handshake was sent as 0x01-0x03, which is the counter
    // synchronisation range, and a device acknowledged such a frame at the message layer - MRP answers anything -
    // and then never handed it to CASE, so Sigma2 never arrived. The bench unit answered every CASE attempt with
    // a Standalone Ack and silence, which is exactly what that looks like from outside. The test device rig agreed
    // with the wrong numbers, so only a real device could have caught it.
    const val CASE_SIGMA1 = 0x30
    const val CASE_SIGMA2 = 0x31
    const val CASE_SIGMA3 = 0x32
    // The rest of this opcode range is recorded rather than declared because nothing here sends or accepts it:
    // session resumption (§4.13.7) is not implemented, so `Sigma2Resume` (0x33) neither arrives nor is answered
    // for, and message-counter synchronisation (§4.18) has no send path at all. Its request/response numbers,
    // 0x00 and 0x01, are the very range this file once mis-numbered the CASE handshake into - the story in the
    // comment above - which is why they are named here rather than forgotten.

    const val PBKDF_PARAM_REQUEST = 0x20
    const val PBKDF_PARAM_RESPONSE = 0x21
    const val PASE_PAKE1 = 0x22
    const val PASE_PAKE2 = 0x23
    const val PASE_PAKE3 = 0x24
    const val STATUS_REPORT = 0x40
    const val STANDALONE_ACK = 0x10

    // StatusReport protocol codes.
    const val CODE_SUCCESS = 0x0000
    const val CODE_NO_SHARED_ROOT = 0x0001
    const val CODE_INVALID_PARAMETER = 0x0002
    const val CODE_CLOSE_SESSION = 0x0003
    const val CODE_BUSY = 0x0004
    /**
     * Table 19 defines 0x0000-0x0004 and 0xFFFF; a wrong-size PASE message is reported by a conformant device as
     * [CODE_INVALID_PARAMETER]. Firmware predating that table answers 0x0005, which is why the name is kept: the
     * bench trail recorded it, and a device that sends it is telling us something we should not print as a hex code.
     */
    const val CODE_FIRST_MSG_WRONG_SIZE = 0x0005

    /** The placeholder a device sends when the general code carries the whole answer (`kProtocolCodeGeneralFailure`). */
    const val CODE_GENERAL_FAILURE = 0xFFFF
}

/** Interaction Model opcodes (`src/protocols/interaction_model/Constants.h`). */
object InteractionOpcode {
    const val STATUS_REPORT = 0x01
    const val READ_REQUEST = 0x02
    const val REPORT_DATA = 0x05
    const val WRITE_REQUEST = 0x06
    const val WRITE_RESPONSE = 0x07
    const val INVOKE_REQUEST = 0x08
    const val INVOKE_RESPONSE = 0x09
    const val TIMED_REQUEST = 0x0A
}

/** Interaction Model status codes (`src/protocols/interaction_model/StatusCodeList.h`). */
object ImStatus {
    const val SUCCESS = 0x00
    const val FAILURE = 0x01
    const val INVALID_SUBSCRIPTION = 0x7D
    const val UNSUPPORTED_ACCESS = 0x7E
    const val UNSUPPORTED_ENDPOINT = 0x7F
    const val INVALID_ACTION = 0x80
    const val UNSUPPORTED_COMMAND = 0x81
    const val INVALID_COMMAND = 0x85
    const val UNSUPPORTED_ATTRIBUTE = 0x86
    const val CONSTRAINT_ERROR = 0x87
    const val UNSUPPORTED_WRITE = 0x88
    const val RESOURCE_EXHAUSTED = 0x89
    const val NOT_FOUND = 0x8B
    const val UNREPORTABLE_ATTRIBUTE = 0x8C
    const val INVALID_DATA_TYPE = 0x8D
    const val UNSUPPORTED_READ = 0x8F
    const val DATA_VERSION_MISMATCH = 0x92
    const val TIMEOUT = 0x94
    const val BUSY = 0x9C
    const val ACCESS_RESTRICTED = 0x9D
    const val UNSUPPORTED_CLUSTER = 0xC3
    const val NO_UPSTREAM_SUBSCRIPTION = 0xC5
    const val NEEDS_TIMED_INTERACTION = 0xC6
    const val UNSUPPORTED_EVENT = 0xC7
    /**
     * 0xC8. The reference calls this `PATHS_EXHAUSTED` and raises it only from the read and subscribe paths
     * (`InteractionModelEngine.cpp:874`, `:1493`, `:1658`, `:1739`), so a *command* refusal carrying this byte is
     * firmware of an older interaction-model table naming the guard it had here: `BUSY_WITH_OTHER_ADMIN`. The
     * bench unit answers with it while a commissioning transaction is armed on the device, which is the condition
     * [app.matterble.protocol.cluster.CommandStatus.failsafeBusy] classifies. Read the meaning from the caller, not
     * from this table: two statuses share this byte and no status code says which one is meant.
     */
    const val PATHS_EXHAUSTED = 0xC8
    const val TIMED_REQUEST_MISMATCH = 0xC9
    const val FAILSAFE_REQUIRED = 0xCA
    const val INVALID_IN_STATE = 0xCB
    const val NO_COMMAND_RESPONSE = 0xCC
    const val DYNAMIC_CONSTRAINT_ERROR = 0xCF
    const val ALREADY_EXISTS = 0xD0
    const val PERSIST_FAIL_REJECT = 0xD2
    const val PERSIST_FAIL_ACCEPT = 0xD3
    const val WRITE_IGNORED = 0xF0

    /** Pre-1.0 secure-channel code, absent from the published table; old firmware answers with it. */
    const val MISSING_TIMED_REQUEST = 0x7E2

    // 0xC5-0xCF were numbered under different names before 1.0 - MissingCluster, MissingEndpoint, NoFailSafe,
    // OutOfData, ActionFailed - and firmware from that era still answers with those meanings, which is why every
    // report prints the code beside the name rather than the name alone.
    fun name(code: Int): String = when (code) {
        SUCCESS -> "SUCCESS"
        FAILURE -> "FAILURE"
        INVALID_SUBSCRIPTION -> "INVALID_SUBSCRIPTION"
        UNSUPPORTED_ACCESS -> "UNSUPPORTED_ACCESS"
        UNSUPPORTED_ENDPOINT -> "UNSUPPORTED_ENDPOINT"
        INVALID_ACTION -> "INVALID_ACTION"
        UNSUPPORTED_COMMAND -> "UNSUPPORTED_COMMAND"
        INVALID_COMMAND -> "INVALID_COMMAND"
        UNSUPPORTED_ATTRIBUTE -> "UNSUPPORTED_ATTRIBUTE"
        CONSTRAINT_ERROR -> "CONSTRAINT_ERROR"
        UNSUPPORTED_WRITE -> "UNSUPPORTED_WRITE"
        RESOURCE_EXHAUSTED -> "RESOURCE_EXHAUSTED"
        NOT_FOUND -> "NOT_FOUND"
        UNREPORTABLE_ATTRIBUTE -> "UNREPORTABLE_ATTRIBUTE"
        INVALID_DATA_TYPE -> "INVALID_DATA_TYPE"
        UNSUPPORTED_READ -> "UNSUPPORTED_READ"
        DATA_VERSION_MISMATCH -> "DATA_VERSION_MISMATCH"
        TIMEOUT -> "TIMEOUT"
        BUSY -> "BUSY"
        ACCESS_RESTRICTED -> "ACCESS_RESTRICTED"
        UNSUPPORTED_CLUSTER -> "UNSUPPORTED_CLUSTER"
        NO_UPSTREAM_SUBSCRIPTION -> "NO_UPSTREAM_SUBSCRIPTION"
        NEEDS_TIMED_INTERACTION -> "NEEDS_TIMED_INTERACTION"
        UNSUPPORTED_EVENT -> "UNSUPPORTED_EVENT"
        PATHS_EXHAUSTED -> "PATHS_EXHAUSTED/BUSY_WITH_OTHER_ADMIN"
        TIMED_REQUEST_MISMATCH -> "TIMED_REQUEST_MISMATCH"
        FAILSAFE_REQUIRED -> "FAILSAFE_REQUIRED"
        INVALID_IN_STATE -> "INVALID_IN_STATE"
        NO_COMMAND_RESPONSE -> "NO_COMMAND_RESPONSE"
        DYNAMIC_CONSTRAINT_ERROR -> "DYNAMIC_CONSTRAINT_ERROR"
        ALREADY_EXISTS -> "ALREADY_EXISTS"
        PERSIST_FAIL_REJECT -> "PERSIST_FAIL_REJECT"
        PERSIST_FAIL_ACCEPT -> "PERSIST_FAIL_ACCEPT"
        WRITE_IGNORED -> "WRITE_IGNORED"
        MISSING_TIMED_REQUEST -> "MISSING_TIMED_REQUEST"
        else -> "IM_STATUS_0x${code.toString(16).uppercase()}"
    }
}

/**
 * A device's refusal of a message, whichever status transport it arrived on: the fixed binary Status Report
 * (§4.11.4) or the interaction model's Status Response (§8.8). They are kept as different types because a code
 * from one does not mean the same thing as a code from the other; the trail and the retry rules only need to
 * ask both the same questions, which is what this interface is.
 */
sealed interface DeviceRejection {
    /** Which protocol the answer came on. */
    val protocol: Int
    /** The code that says why: the cluster's own code when it sent one, otherwise the protocol's. */
    val code: Int
    val isSuccess: Boolean
    fun describe(): String
}

/**
 * StatusReport body: `generalCode u16 | fullyQualifiedProtocolId u32 | protocolCode u16` followed
 * by optional protocol data (`StatusReport::WriteToBuffer`, all little-endian).
 */
class StatusReport(
    val generalCode: Int,
    val protocolId: Long,
    val protocolCode: Int,
    val data: ByteArray = ByteArray(0),
) : DeviceRejection {
    override val protocol: Int get() = (protocolId and 0xFFFF).toInt()
    override val code: Int get() = protocolCode
    override val isSuccess: Boolean get() = generalCode == 0 && protocolCode == 0

    /** Human-readable diagnosis, used in the UI. */
    override fun describe(): String {
        val protocol = (protocolId and 0xFFFF).toInt()
        val main = when {
            isSuccess -> "success"
            protocol == Protocol.SECURE_CHANNEL -> secureChannelCode(protocolCode)
            // A report on the interaction model protocol says only that it reported an error; the diagnosis is
            // the protocol code.
            protocol == Protocol.INTERACTION_MODEL -> "${ImStatus.name(protocolCode)} (IM)"
            else -> "${generalCode.name(16)}/${protocolCode.name(16)} (protocol 0x${protocol.toString(16)})"
        }
        val text = debugText()
        return if (text.isBlank()) main else "$main: $text"
    }

    fun debugText(): String {
        if (data.isEmpty()) return ""
        // A report the parser rejects still has to say something: the bytes are the evidence.
        val node = runCatching { TlvNode.parseSingle(data) }.getOrNull()
            ?: return "raw " + data.copyOfRange(0, minOf(32, data.size)).toHex(" ")
        // `text` rather than `string`: the debug slot may hold any element type in the wild.
        return node.child(3)?.text ?: node.child(1)?.text ?: node.child(0)?.text ?: ""
    }

    fun encode(): ByteArray = ByteSink()
        .u16(generalCode)
        .u32(protocolId)
        .u16(protocolCode)
        .raw(data)
        .toByteArray()

    companion object {
        private fun Int.name(radix: Int) = "0x" + toString(radix).uppercase()

        /**
         * The SecureChannel protocol codes, named without claiming a handshake. The table is one list (§4.8.3's codes
         * and §4.11.7's codes are the same numbers in one protocol: `kProtocolCodeNoSharedRoot` and friends,
         * `Constants.h:79-84`), and the SDK itself says the sharing is not symmetrical - `0x01` "only has a defined
         * meaning in CASE", where it reports that the responder holds no trusted root for the fabric that was named
         * (`PASESession.cpp:865-867`). Which handshake refused is therefore the caller's to say, and both callers do
         * say it: the PASE path names the PAKE step and the CASE path names Sigma1, Sigma2 or Sigma3.
         */
        private fun secureChannelCode(code: Int) = when (code) {
            SecureChannelOpcode.CODE_SUCCESS -> "success"
            SecureChannelOpcode.CODE_NO_SHARED_ROOT -> "no shared trust root (CASE's reading: the named fabric has no such root)"
            SecureChannelOpcode.CODE_INVALID_PARAMETER -> "invalid handshake parameter"
            SecureChannelOpcode.CODE_CLOSE_SESSION -> "session closed by the peer"
            SecureChannelOpcode.CODE_BUSY -> "busy: the device is handshaking with somebody else"
            SecureChannelOpcode.CODE_FIRST_MSG_WRONG_SIZE ->
                "handshake message had the wrong size (a pre-1.0 code; §4.8.3 answers this with invalid parameter)"
            SecureChannelOpcode.CODE_GENERAL_FAILURE -> "failure, no protocol-specific code offered"
            else -> "secure-channel error 0x${code.toString(16).uppercase()}"
        }

        fun success(qualifiedProtocolId: Long): StatusReport =
            StatusReport(0, qualifiedProtocolId, 0)

        /**
         * The Status Report PDU is fixed binary in every Matter version - `generalCode u16 |
         * fullyQualifiedProtocolId u32 | protocolCode u16 | data`, `StatusReport::WriteToBuffer`. A body too
         * short to hold those three fields is a framing error rather than a report, so it is thrown on rather
         * than turned into a plausible-looking status; callers read reports through [StatusReport.decode] only
         * via [ReceivedMessage.statusReportOrNull], which turns the throw back into "no report here".
         */
        fun decode(bytes: ByteArray): StatusReport {
            if (bytes.size < 8) throw MatterException("StatusReport too short (${bytes.size} bytes)")
            return StatusReport(
                generalCode = bytes.leInt(0, 2).toInt(),
                protocolId = bytes.leInt(2, 4),
                protocolCode = bytes.leInt(6, 2).toInt(),
                data = if (bytes.size > 8) bytes.copyOfRange(8, bytes.size) else ByteArray(0),
            )
        }
    }

    // Wire values define identity: two frames that report the same status on the same protocol are the same
    // report, however they reached this object.
    override fun equals(other: Any?): Boolean = other is StatusReport &&
        generalCode == other.generalCode && protocolId == other.protocolId &&
        protocolCode == other.protocolCode && data.contentEquals(other.data)

    override fun hashCode(): Int {
        var h = generalCode
        h = 31 * h + protocolId.hashCode()
        h = 31 * h + protocolCode
        return 31 * h + data.contentHashCode()
    }
}

/**
 * The interaction model's Status Response (opcode 0x01): `StatusIB.cpp` nests the status under tag 1
 * (`{ 1: { 0: status, 1: clusterStatus? } }`) while `StatusResponseMessage.cpp` writes it straight to tag 0, so
 * both forms are read; a commissioning client does not get to pick the firmware. The status is an
 * `InteractionModel::Status` (`StatusCodeList.h`), and [clusterStatus] - when present - is the cluster's own
 * answer beside it: a general `FAILURE` carrying `NETWORK_NOT_FOUND` is a different fact from a bare `FAILURE`,
 * and the app has to be able to tell them apart. The StatusIB of this IM generation carries no debug string
 * (`MessageDef/StatusIB.cpp` parses two fields), so none is pretended.
 */
data class ImStatusReport(val status: Int, val clusterStatus: Int? = null) : DeviceRejection {
    override val protocol: Int get() = Protocol.INTERACTION_MODEL
    override val code: Int get() = clusterStatus ?: status
    override val isSuccess: Boolean get() = status == ImStatus.SUCCESS

    override fun describe(): String = buildString {
        append(ImStatus.name(status)).append(" (IM)")
        clusterStatus?.let { append(" with cluster status 0x").append(it.toString(16).uppercase()) }
    }
}

/**
 * The interaction model's Status Response, read from this message's TLV payload; null when the payload is not
 * one. A cluster-specific status (0xF001 and up) is a sharper diagnosis than the generic IM status it
 * accompanies, so both are kept.
 */
fun ReceivedMessage.imStatusOrNull(): ImStatusReport? {
    if (opcode != InteractionOpcode.STATUS_REPORT) return null
    val node = runCatching { TlvNode.parseSingle(payload) }.getOrNull() ?: return null
    val statusIb = node.child(1)
    val status = statusIb?.intAt(0)?.toInt() ?: node.intAt(0)?.toInt() ?: return null
    // A cluster-specific status (0xF001 and up) is a sharper diagnosis than the generic code it accompanies. The
    // flat form's tag 1 is that number; the nested form's tag 1 is the StatusIB *container*, which must not be read
    // as one - a container coerced to an integer is zero, and zero is SUCCESS, so a refusal would report itself as
    // the absence of one.
    val cluster = statusIb?.intAt(1)?.toInt()
        ?: node.child(1)?.takeIf { !it.isContainer }?.int?.toInt()?.takeIf { it != status }
    return ImStatusReport(status = status, clusterStatus = cluster)
}

/** A decoded, authenticated message: the unit all higher protocol layers consume. */
class ReceivedMessage(
    val sessionId: Int,
    val securityFlags: Int,
    val messageCounter: Long,
    val exchangeFlags: Int,
    val opcode: Int,
    val exchangeId: Int,
    val protocolId: Int,
    val ackedMessageCounter: Long?,
    val payload: ByteArray,
    /**
     * The frame opened, its MIC verified, and its counter is one this session has already delivered: MRP's own
     * retransmission, the same message sent again because nothing acknowledged it. It is not noise and it is not a
     * new request - it owes an acknowledgement, and processing it twice is what the counter window exists to prevent.
     */
    val duplicate: Boolean = false,
) {
    val isInitiator: Boolean get() = exchangeFlags and ExchangeFlags.INITIATOR != 0
    val needsAck: Boolean get() = exchangeFlags and ExchangeFlags.NEEDS_ACK != 0
    val acks: Boolean get() = exchangeFlags and ExchangeFlags.ACK != 0

    fun tlv(): TlvNode {
        if (payload.isEmpty()) throw MatterException("message has no TLV payload (opcode 0x${opcode.toString(16)})")
        return TlvNode.parseSingle(payload)
    }

    fun statusReportOrNull(): StatusReport? {
        // The fixed binary layout belongs to the secure-channel Status Report only. An interaction-model
        // status is always TLV (`imStatusOrNull`); decoding it as binary yields plausible-looking junk.
        if (opcode != SecureChannelOpcode.STATUS_REPORT) return null
        return runCatching { StatusReport.decode(payload) }.getOrNull()
    }
}

/** How a received message counter is judged; see [MessageCounterSync.judge]. */
enum class CounterVerdict { ACCEPT, DUPLICATE, OUT_OF_WINDOW }

/**
 * Message-counter bookkeeping for received frames, following the reference implementation's split of the same
 * question: `PeerMessageCounter::VerifyEncryptedUnicast` answers a retransmission with
 * `CHIP_ERROR_DUPLICATE_MESSAGE_RECEIVED` and only a counter below the receiving window with
 * `CHIP_ERROR_PEER_MESSAGE_COUNTER_OUT_OF_WINDOW`, and the caller treats those differently - the first is a message
 * to acknowledge again, the second is noise (`SessionManager.cpp:1030-1058`). Calling a duplicate a replay is what
 * makes a peer deaf mid-command: every copy after the first is discarded without an acknowledgement, so the peer
 * keeps retransmitting the answer it already owes nothing on, and the exchange never clears.
 *
 * Verification and commitment are separate for the same reason the reference keeps them separate: nothing about an
 * out-of-window or duplicate frame may move the session's state forward, because a retransmission carries an old
 * counter by definition and a captured frame can be replayed by anyone.
 */
class MessageCounterSync(private val window: Int = ACTIVE_MESSAGE_WINDOW) {
    private var highest = -1L
    private val seen = sortedSetOf<Long>()

    /** Judges a counter without changing anything; the caller commits only what it goes on to process. */
    fun judge(counter: Long): CounterVerdict = when {
        highest < 0 || counter > highest -> CounterVerdict.ACCEPT
        counter == highest -> CounterVerdict.DUPLICATE
        counter < highest - window -> CounterVerdict.OUT_OF_WINDOW
        counter in seen -> CounterVerdict.DUPLICATE
        else -> CounterVerdict.ACCEPT
    }

    /** Records a counter this session has processed: the newest so far, and one copy held in the window. */
    fun commit(counter: Long) {
        if (counter > highest) highest = counter
        seen.add(counter)
        trim()
    }

    /** The newest counter this window has accepted; -1 before the first frame. */
    val highestAccepted: Long get() = highest

    private fun trim() {
        while (seen.size > window) seen.pollFirst()
    }

    companion object {
        /**
         * The receiving window of §4.5.1: a receiver holds this many counters and accepts any message whose counter
         * falls inside it, which is what lets a genuine out-of-order frame through while still refusing a
         * reprocessed one. The bench's device retransmitted a frame 14 counters behind the newest one on
         * 2026-11-06, so a smaller window reads real retransmission traffic as noise.
         */
        const val ACTIVE_MESSAGE_WINDOW = 32
    }
}

/** What the record layer made of one received frame; see [SecureSession.open]. */
sealed interface RecordLayerOutcome {
    /** The frame stood: exchange header || message. */
    data class Message(val plaintext: ByteArray) : RecordLayerOutcome

    /** The receive key and the identity the frame named produced no MIC that verifies. */
    data class Mic(val headerSourceNodeId: Long?) : RecordLayerOutcome

    /**
     * The MIC verified and the counter is one this session has already delivered, in-window: MRP retransmitting a
     * message because nothing acknowledged it. The payload travels here because the frame still has to be
     * acknowledged on the exchange it arrived on, which is named inside it.
     */
    data class Duplicate(val counter: Long, val plaintext: ByteArray) : RecordLayerOutcome

    /** The MIC verified, but the counter fell below the receiving window: too old to be anything but noise. */
    data class OutOfWindow(val counter: Long, val highestAccepted: Long) : RecordLayerOutcome
}

/**
 * Established session: directional keys, counters and the record layer.
 *
 * A PASE session carries no node ids, so its packet headers name no source node and its nonce's node field is
 * zero. A CASE session is the opposite case, and the difference is not cosmetic: the node id is *inside the
 * nonce*, so a session that uses the wrong one seals frames the peer cannot open and opens none of its own. The
 * peer's identity is not fixed for the life of a session either - commissioning is precisely the window in which
 * a device acquires one - so it is read from each arriving frame rather than assumed from the handshake, and
 * [open] records what it learns. The same applies to this endpoint's own announced id: acquiring a fabric moves
 * it, and a session that kept the pre-commit value would seal frames the peer can no longer open.
 */
class SecureSession(
    val localSessionId: Int,
    val peerSessionId: Int,
    /** Key for messages we send: I2R for the initiator, R2I for the sender. */
    val sendKey: ByteArray,
    /** Key for messages we receive: the opposite direction. */
    val receiveKey: ByteArray,
    val attestationChallenge: ByteArray,
    /**
     * Node id this endpoint announces in the packets it sends. A PASE session has none, and the SDK still
     * writes the field with the value 0 (`SessionManager::SendMessage` calls `SetSourceNodeId` with
     * `GetLocalScopedNodeId().GetNodeId()`); the receiver's nonce for a PASE session uses the same 0. A CASE
     * session puts this endpoint's fabric-scoped node id here instead.
     */
    var localNodeId: Long = 0L,
    /**
     * Node id the peer announces, which is what the nonce of an inbound frame was built with. Learned from
     * inbound frames once the peer has one, because installing a fabric is the peer acquiring one.
     */
    var peerNodeId: Long = 0L,
    /**
     * Fabric this session belongs to, 0 while it has none. The value is a claim about the *local* fabric table:
     * a session on a fabric that has since been removed is why `CommissioningComplete` answers `NoFailSafe` on
     * some firmware, and the run needs the number to say so.
     */
    val fabricIndex: Int = 0,
) {
    /** Counters start at a random 28-bit value so a re-paired session cannot replay an old one. */
    private var sendCounter = (MatterCrypto.random.nextInt() and 0x0FFFFFFF).toLong()
    private val receiveSync = MessageCounterSync()
    /**
     * Called when an inbound frame arrived under a node id this session had not seen: one session spans the
     * moment a device stops being commissionable and starts being commissioned, and this is the only place the
     * record layer can see it happen.
     */
    var onPeerIdentityChanged: ((Long) -> Unit)? = null


    /** Sealed frame = packet header || ciphertext || MIC; the exchange header is inside the ciphertext. */
    fun seal(exchange: ExchangeHeader, payload: ByteArray): ByteArray {
        val counter = sendCounter++
        // The caller's flags go on the wire unchanged. The initiator bit names whoever opened the exchange and
        // the acknowledgement number names the peer's counter; forcing the first is how a strict peer retransmits
        // forever, because a responder's frame - a standalone acknowledgement above all - leaves wearing the
        // requester's role bit. [ExchangeChannel.encodeOutbound] sets both bits from the request it was handed.
        val sealedExchange = exchange
        // A secured unicast frame names its source node id and no destination: the session id already identifies
        // the peer, and the source field is what the peer's session matches the message against.
        val header = encodePacketHeader(
            sessionId = peerSessionId,
            securityFlags = SecurityFlags.SESSION_TYPE_UNICAST,
            counter = counter,
            sourceNodeId = localNodeId,
        )
        val plaintext = sealedExchange.encode() + payload
        return header + MatterCrypto.ccmEncrypt(
            sendKey,
            nonce(SecurityFlags.SESSION_TYPE_UNICAST, counter, localNodeId),
            header,
            plaintext,
        )
    }

    /**
     * Opens one received frame into exchange header || message, or names which of the record layer's two checks
     * it failed.
     *
     * The nonce mixes in the *sender's* node id, and a sender takes that from its own identity
     * (`SessionManager::SendMessage` seals with `GetLocalScopedNodeId().GetNodeId()`, `SessionManager.cpp:352`),
     * so the receiver has to read the field out of the header the frame arrives with instead of assuming the peer
     * still holds the identity this session was opened under - which is how the reference implementation decodes
     * it too, out of `packetHeader.GetSourceNodeId()` (`SessionManager.cpp:1159-1160`). That is not academic in
     * the middle of commissioning: a device with no fabric names no node, and every frame after it installs a NOC
     * names the node id that certificate gave it. A session that keeps using the pre-`AddNOC` value fails the MIC
     * on each of them and reads as a device that stopped speaking the protocol; measured on the bench on
     * 2026-11-06, where that is exactly what happened at `AddNOC`, six frames in a row.
     */
    fun open(headerBytes: ByteArray, cryptText: ByteArray): RecordLayerOutcome {
        val securityFlags = headerBytes[3].toInt() and 0xFF
        val counter = headerBytes.leInt(4, 4)
        val namesNode = headerBytes[0].toInt() and MessageFlags.SRC_NODE_ID_PRESENT != 0
        // The field may be absent precisely because the session already names the peer - which is what the device
        // does on every CASE-session reply, mixing its own node id into the nonce from the session, not from the
        // packet. Zero is the right stand-in only where the session names no node at all, which is PASE.
        val nonceNodeId = if (namesNode) headerBytes.leInt(8, 8) else peerNodeId
        val plaintext = MatterCrypto.ccmDecrypt(
            receiveKey, nonce(securityFlags, counter, nonceNodeId), headerBytes, cryptText,
        ) ?: return RecordLayerOutcome.Mic(if (namesNode) nonceNodeId else null)
        return when (receiveSync.judge(counter)) {
            CounterVerdict.OUT_OF_WINDOW -> RecordLayerOutcome.OutOfWindow(counter, receiveSync.highestAccepted)
            // A retransmission names the identity the peer had when it first sent the frame, which mid-commissioning
            // may no longer be where it is, so only a counter this session has not seen teaches it anything.
            CounterVerdict.DUPLICATE -> RecordLayerOutcome.Duplicate(counter, plaintext)
            CounterVerdict.ACCEPT -> {
                receiveSync.commit(counter)
                // The frame opened under this identity, so from here that is the peer's. Recording it is what keeps
                // a later frame that names no source node openable, since the nonce of such a frame is built from
                // the identity the session already holds rather than from anything the packet says.
                if (nonceNodeId != 0L && nonceNodeId != peerNodeId) {
                    peerNodeId = nonceNodeId
                    onPeerIdentityChanged?.invoke(nonceNodeId)
                }
                RecordLayerOutcome.Message(plaintext)
            }
        }
    }

    /**
     * nonce = securityFlags(1) || messageCounter(4 LE) || node-id(8 LE) (`CryptoContext::BuildNonce`, which
     * writes all three fields through a little-endian `BufferWriter` — the node id is *not* the network-order
     * field it looks like, and a session that byte-swaps it seals frames the device cannot open).
     */
    private fun nonce(securityFlags: Int, counter: Long, nodeId: Long): ByteArray =
        byteArrayOf(securityFlags.toByte()) + counter.leBytes(4) + nodeId.leBytes(8)
}

/** Exchange header, which rides inside the (possibly encrypted) message payload. */
data class ExchangeHeader(
    val flags: Int,
    val opcode: Int,
    val exchangeId: Int,
    val protocolId: Int,
    val vendorId: Int? = null,
    val ackedMessageCounter: Long? = null,
) {
    fun encode(): ByteArray {
        // A field may only appear if its flag is set; the decoder trusts the flags, so an
        // uncoupled field would silently leak into the payload as garbage bytes.
        val actualFlags = flags
            .let { if (vendorId != null) it or ExchangeFlags.VENDOR_ID else it }
            .let { if (ackedMessageCounter != null) it or ExchangeFlags.ACK else it }
        // Field order of `PayloadHeader::Encode` in src/transport/raw/MessageHeader.cpp: flags, opcode,
        // exchange id, an optional vendor id prepending the protocol id, and the acknowledged counter last.
        val s = ByteSink()
        s.u8(actualFlags)
        s.u8(opcode)
        s.u16(exchangeId)
        if (vendorId != null) s.u16(vendorId)
        s.u16(protocolId)
        if (ackedMessageCounter != null) s.u32(ackedMessageCounter)
        return s.toByteArray()
    }

    companion object {
        /** @return the header and the number of bytes it occupied. */
        fun decode(data: ByteArray): Pair<ExchangeHeader, Int> {
            if (data.size < 6) throw MatterException("exchange header too short (${data.size} bytes)")
            val flags = data[0].toInt() and 0xFF
            val opcode = data[1].toInt() and 0xFF
            val exchangeId = data.leInt(2, 2).toInt()
            var off = 4
            var vendorId: Int? = null
            if (flags and ExchangeFlags.VENDOR_ID != 0) {
                vendorId = data.leInt(off, 2).toInt()
                off += 2
            }
            val protocolId = data.leInt(off, 2).toInt()
            off += 2
            var acked: Long? = null
            if (flags and ExchangeFlags.ACK != 0) {
                if (data.size < off + 4) throw MatterException("exchange header advertises an ack that is not present")
                acked = data.leInt(off, 4)
                off += 4
            }
            if (flags and ExchangeFlags.SECURED_EXTENSION != 0) {
                val len = data.leInt(off, 2).toInt()
                off += 2 + len
            }
            return ExchangeHeader(flags, opcode, exchangeId, protocolId, vendorId, acked) to off
        }
    }
}

fun encodePacketHeader(
    sessionId: Int,
    securityFlags: Int,
    counter: Long,
    sourceNodeId: Long? = null,
    destinationNodeId: Long? = null,
): ByteArray {
    var flags = MessageFlags.HEADER_VERSION shl MessageFlags.VERSION_SHIFT
    if (sourceNodeId != null) flags = flags or MessageFlags.SRC_NODE_ID_PRESENT
    if (destinationNodeId != null) flags = flags or MessageFlags.DST_NODE_ID_PRESENT
    val s = ByteSink()
    s.u8(flags)
    s.u16(sessionId)
    s.u8(securityFlags)
    s.u32(counter)
    if (sourceNodeId != null) s.u64(sourceNodeId)
    if (destinationNodeId != null) s.u64(destinationNodeId)
    return s.toByteArray()
}

class DecodedPacket(
    val sessionId: Int,
    val securityFlags: Int,
    val messageCounter: Long,
    val sourceNodeId: Long?,
    val destinationNodeId: Long?,
    val headerBytes: ByteArray,
    val rest: ByteArray,
)

fun decodePacketHeader(frame: ByteArray): DecodedPacket {
    if (frame.size < 8) throw RecordLayerDiscard(0, "frame too short for a packet header (${frame.size} bytes)")
    val messageFlags = frame[0].toInt() and 0xFF
    val version = (messageFlags and MessageFlags.VERSION_MASK) shr MessageFlags.VERSION_SHIFT
    if (version != MessageFlags.HEADER_VERSION) {
        throw RecordLayerDiscard(frame.leInt(4, 4), "unsupported message header version $version")
    }
    val sessionId = frame.leInt(1, 2).toInt()
    val securityFlags = frame[3].toInt() and 0xFF
    val sessionType = securityFlags and SecurityFlags.SESSION_TYPE_MASK
    if (sessionType != SecurityFlags.SESSION_TYPE_UNICAST) {
        throw RecordLayerDiscard(frame.leInt(4, 4), "session type $sessionType, not the unicast this app holds")
    }
    val counter = frame.leInt(4, 4)
    var off = 8
    var sourceNodeId: Long? = null
    if (messageFlags and MessageFlags.SRC_NODE_ID_PRESENT != 0) {
        sourceNodeId = frame.leInt(off, 8)
        off += 8
    }
    var destinationNodeId: Long? = null
    if (messageFlags and MessageFlags.DST_NODE_ID_PRESENT != 0) {
        destinationNodeId = frame.leInt(off, 8)
        off += 8
    } else if (messageFlags and MessageFlags.DST_GROUP_ID_PRESENT != 0) off += 2
    if (securityFlags and SecurityFlags.MESSAGE_EXTENSION != 0) {
        val len = frame.leInt(off, 2).toInt()
        off += 2 + len
    }
    return DecodedPacket(
        sessionId = sessionId,
        securityFlags = securityFlags,
        messageCounter = counter,
        sourceNodeId = sourceNodeId,
        destinationNodeId = destinationNodeId,
        headerBytes = frame.copyOfRange(0, off),
        rest = frame.copyOfRange(off, frame.size),
    )
}

/**
 * A frame the record layer could not hand upward: too short to hold a header, sealed under a session this
 * channel does not hold, too small to carry a MIC, or carrying a counter below the receiving window. The reference
 * implementation drops each of these and logs it. A *duplicate* is not in this list: a retransmission opens, and
 * what it needs is an acknowledgement rather than a hearing, so it travels upward flagged and is answered by
 * [ExchangeChannel] - see [RecordLayerOutcome.Duplicate].
 */
class RecordLayerDiscard(val counter: Long, reason: String) : MatterException(reason)


/**
 * Decodes one transport frame into a [ReceivedMessage], decrypting with [session] when the packet
 * belongs to an established session. Handshake frames (session id 0) stay in the clear.
 */
fun decodeMessage(frame: ByteArray, session: SecureSession?): ReceivedMessage {
    val packet = decodePacketHeader(frame)
    var duplicate = false
    val plaintext: ByteArray = if (packet.sessionId == 0) {
        packet.rest
    } else {
        if (session == null) {
            throw RecordLayerDiscard(
                packet.messageCounter,
                "sealed under a session this channel does not know (0x${packet.sessionId.toString(16)}, " +
                    "${frame.size} bytes)",
            )
        }
        if (packet.rest.size < MatterCrypto.CCM_TAG_LENGTH) {
            throw RecordLayerDiscard(
                packet.messageCounter,
                "encrypted frame with no MIC (${frame.size} bytes, session 0x${packet.sessionId.toString(16)})",
            )
        }
        when (val outcome = session.open(packet.headerBytes, packet.rest)) {
            is RecordLayerOutcome.Message -> outcome.plaintext
            is RecordLayerOutcome.Mic -> throw RecordLayerDiscard(
                packet.messageCounter,
                "MIC did not verify under this session (session 0x${packet.sessionId.toString(16)}, " +
                    "${frame.size} bytes, the frame " +
                    (outcome.headerSourceNodeId?.let { "names source node 0x${it.toString(16)}" }
                        ?: "names no source node") + ")",
            )

            is RecordLayerOutcome.OutOfWindow -> throw RecordLayerDiscard(
                packet.messageCounter,
                "counter ${outcome.counter} is below this session's receiving window, which stands at " +
                    "${outcome.highestAccepted} (session 0x${packet.sessionId.toString(16)}, ${frame.size} bytes)",
            )

            is RecordLayerOutcome.Duplicate -> {
                duplicate = true
                outcome.plaintext
            }
        }
    }
    val (exchange, consumed) = ExchangeHeader.decode(plaintext)
    return ReceivedMessage(
        sessionId = packet.sessionId,
        securityFlags = packet.securityFlags,
        messageCounter = packet.messageCounter,
        exchangeFlags = exchange.flags,
        opcode = exchange.opcode,
        exchangeId = exchange.exchangeId,
        protocolId = exchange.protocolId,
        ackedMessageCounter = exchange.ackedMessageCounter,
        payload = plaintext.copyOfRange(consumed, plaintext.size),
        duplicate = duplicate,
    )
}
