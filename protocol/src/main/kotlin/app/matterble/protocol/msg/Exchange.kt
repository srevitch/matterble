package app.matterble.protocol.msg

import app.matterble.protocol.MatterException
import app.matterble.protocol.crypto.MatterCrypto
import app.matterble.protocol.toHex
import app.matterble.protocol.tlv.TlvNode
import java.util.concurrent.atomic.AtomicLong
import kotlin.random.Random

/**
 * MRP (Message Retransmission Protocol) parameters and the send/ack logic that sits between the
 * record layer and the protocol layers.
 *
 * The intervals follow Core R1.4 §4.12.2.1: a request's retransmissions wait the mode's base interval
 * doubled for every copy already sent ([MrpConfig.backoffMillis]), and which base applies is decided by the
 * peer's mode, not by our own role — a peer quiet for longer than [MrpConfig.activeThresholdMs] is in Idle mode
 * and is paced by [MrpConfig.idleRetransmitMs]. The bases themselves are the SDK's
 * (`ReliableMessageProtocolConfig::GetDefaultForInitiator`): 300 ms idle, 500 ms active, four retransmissions.
 * A retransmitted frame is byte-identical - same message counter - so the peer can recognise and acknowledge it
 * rather than process it twice.
 * The schedule is deliberately coarser than §4.12.2.1's own example table: this law doubles from the first
 * retransmission, where the clause multiplies by its backoff base (1.6) and only past its threshold. The bases,
 * the margin and the jitter term are the clause's; Table 21's fifth wait is shorter than the one taken here.
 */
data class MrpConfig(
    val idleRetransmitMs: Long = 300,
    val activeRetransmitMs: Long = 500,
    /** How long a peer must have been quiet before it counts as Idle rather than Active mode. */
    val activeThresholdMs: Long = 4_000,
    /** Copies of a one-way message sent while the peer has not acknowledged it. */
    val maxRetransmissions: Int = 4,
    /** How long a response may take before the exchange is given up on; callers raise it from the device's own
     * advertised window. The SDK default is kept here because the clause that lengthens it is conditional: Core R1.4
     * §5.5.1 forbids declaring a cluster operation timed out inside 30 s only *while a fail-safe is armed*, and a
     * handshake message or a pre-arm read has no such protection to claim. */
    val responseTimeoutMs: Long = DEFAULT_RESPONSE_MS,
) {
    companion object {
        /** The SDK's initiator default, unmodified. */
        const val DEFAULT_RESPONSE_MS = 10_000L

        /** Core R1.4 §5.5.1: what every cluster read or write inside an armed fail-safe is allowed to take. */
        const val RESPONSE_FLOOR_MS = 30_000L

        /**
         * What a commissioning run spends on cluster reads and writes: the §5.5.1 floor, with every other parameter
         * at the SDK's default. A run arms a fail-safe before its first cluster command and keeps it armed through
         * the last, so every operation the flow makes on a session qualifies.
         */
        val PostArm = MrpConfig(responseTimeoutMs = RESPONSE_FLOOR_MS)

        /** §4.12.2.1's Table 21 constants: the margin the interval is scaled by and the jitter drawn on top. */
        private const val BACKOFF_MARGIN = 1.1
        private const val BACKOFF_JITTER = 0.25
        private const val BACKOFF_EXPONENT_CAP = 4

        /**
         * §4.12.2.1's backoff law: the mode's base interval, doubled once per copy already sent and scaled by the
         * clause's margin and a jitter term. [sendCount] counts the copy whose acknowledgement we are waiting for,
         * so the first wait is the base interval itself and every later wait is double the one before. Waiting on a
         * fixed interval instead reads a device that answers in four seconds as one that never answered.
         */
        fun backoffMillis(baseMs: Long, sendCount: Int): Long {
            val exponent = (sendCount - 1).coerceAtMost(BACKOFF_EXPONENT_CAP)
            val jitter = 1.0 + Random.Default.nextDouble(0.0, BACKOFF_JITTER)
            return ((baseMs shl exponent) * BACKOFF_MARGIN * jitter).toLong().coerceAtLeast(1L)
        }

        /**
         * PASE handshake messages are not MRP'd in the SDK, but a BLE ATT write can be silently
         * dropped by the link layer, so the handshake is retransmitted with these shorter timeouts.
         */
        val Handshake = MrpConfig(maxRetransmissions = 3, responseTimeoutMs = 8_000)

        /** Commands that make the device join a network can take a long time to answer. */
        val LongRunning = MrpConfig(responseTimeoutMs = 45_000)

        /**
         * A question asked to learn something rather than to make something happen: a verification read, a look at a
         * table the run has already decided about, an event this device may or may not remember. Half a second between
         * copies and a second and a half of patience - §4.12.2.1's quiet-retry shape, halved. A device that has the
         * answer has it already; a run that cannot get one should record that and go on rather than spend the §5.5.1
         * floor waiting on a diagnostic.
         */
        val Observation = MrpConfig(
            idleRetransmitMs = 500,
            activeRetransmitMs = 500,
            maxRetransmissions = 3,
            responseTimeoutMs = 1_500,
        )
    }
}

class RequestTimeoutException(detail: String) : MatterException("no response to $detail")
class DeviceReportedException(val rejection: DeviceRejection, payload: ByteArray) :
    MatterException("device reported ${rejection.describe()} [payload ${payload.toHex(" ")}]")
class ImRejectedException(val status: Int, val pathDescription: String) :
    MatterException("interaction model rejected $pathDescription: ${ImStatus.name(status)}")


/**
 * Encodes an outbound request: the caller supplies the exchange header without flags (this layer owns
 * the initiator/ack bits) and the protocol payload.
 */
class OutboundRequest(
    val exchangeId: Int,
    val protocolId: Int,
    val opcode: Int,
    val payload: ByteArray,
    val needsAck: Boolean,
    val acksCounter: Long?,
    val isInitiator: Boolean,
    /**
     * Send this frame outside every session even though one is installed. One message in the protocol needs it:
     * `Sigma3` is the final message of a CASE handshake and so is part of the transcript the session keys are
     * derived from - the sender knows those keys before it sends the frame that creates them, and the receiver
     * cannot have installed a session that the frame it is answering has not yet arrived. Its acknowledgement,
     * on the other hand, is sealed on the new session, which is why the install happens before this send and the
     * frame itself still travels in the clear (session id 0, `CASESession::OnSigma2Received`).
     */
    val unsecured: Boolean = false,
)

/** How long to wait between looks while a request the peer has already acknowledged is still outstanding. */
private const val QUIET_WAIT_MS = 2_000L

/**
 * Session-scoped message exchange: sends requests with MRP retransmission, receives replies, and
 * translates protocol-level status into exceptions so callers only see domain results.
 *
 * One instance tracks one secure session (or none, during the handshake). Exchange ids are chosen by
 * the caller; this layer never multiplexes concurrently on the same exchange.
 */
class ExchangeChannel(
    private val sendRaw: suspend (ByteArray) -> Unit,
    private val receiveRaw: suspend (Long) -> ByteArray?,
    val mrp: MrpConfig = MrpConfig(),
) {
    var session: SecureSession? = null

    /**
     * Message counter for unsecured handshake messages: one per process, as the SDK's is. The random start is the
     * conformance point (§4.5 asks that a counter not begin at zero) and the process scope is the correctness one -
     * a run that opens a second session, as the hand-off now does behind its own commit (F-36), mints a second
     * channel, and two channels each starting at their own random value can hand a peer the same counter twice on
     * session 0. A device that keeps the highest counter it accepted, which is the duplicate filtering every
     * implementation of this section does, then drops the second handshake as a repeat of the first.
     */
    private val unsecuredCounter: AtomicLong get() = UNSECURED_COUNTER

    companion object {
        /** Seeded once per process and shared by every channel; see [unsecuredCounter]. */
        private val UNSECURED_COUNTER =
            AtomicLong((MatterCrypto.random.nextInt() and 0x0FFFFFFF).toLong())
    }

    /**
     * Ephemeral initiator node id (§5.2.3): the PASE initiator picks a NodeId at random, sets it as the
     * Source Node ID of every unsecured message it sends, and the device echoes it back as the Destination
     * Node ID of its replies. This is not decoration - Matter 1.0 firmware drops an unsecured message that
     * carries neither node id (`SessionManager::UnauthenticatedMessageDispatch` logs "Received malformed
     * unsecure packet" and returns), so a commissioner that omits it never hears from the device. The SDK
     * picks this from the application NodeId range, which is where ours comes from too.
     */
    private val ephemeralNodeId: Long = 1L + (MatterCrypto.random.nextInt(Int.MAX_VALUE - 2)).toLong()

    /**
     * When the last frame arrived, in monotonic nanoseconds; 0 until one does. MRP picks its retransmission
     * interval by the peer's mode, and the mode is decided by that silence rather than by our role.
     */
    private var lastPeerActivityNanos = 0L

    /**
     * Counter of the last message handed to a caller. MRP retransmissions repeat the counter, which is how a frame
     * discarded by the record layer can be named as a copy of something this exchange already has.
     */
    private var lastDeliveredCounter: Long? = null

    /**
     * Counters this side still owes an acknowledgement for, by exchange. CRMP's acknowledgement is per exchange,
     * so a message received on one and answered on another is unacknowledged as far as the peer is concerned;
     * where the next frame leaves on the exchange the message arrived on, the acknowledgement rides its header
     * (§4.13.3, `ExchangeCtxt::PrepareReliableTransmission`) and no separate frame is needed. Where it does not,
     * the entry survives to the next message on that exchange or to the standalone acknowledgement in
     * [acknowledge], and the handshake - whose frames arrive on session 0, where a standalone acknowledgement
     * would name a session that does not exist yet - is the case that only the piggyback can serve.
     */
    private val owedAcknowledgements = mutableMapOf<Int, Long>()

    /**
     * The peer's MRP intervals, once it has published any: session parameters are §4.12.8's, carried in field 5 of
     * the PASE parameter exchange and tag 5 of the CASE Sigma messages, and adopted rather than negotiated down
     * because the responder's answer is the one the exchange uses. Null until a peer says anything, in which case
     * this channel's own [mrp] paces the retransmissions.
     */
    var negotiatedMrp: MrpConfig? = null

    /**
     * A received frame that ended - or interrupted - a retransmission wait, parked until the next receiver
     * takes it. Consuming a frame during the ack wait and then dropping it is how a response that arrives
     * without an A bit goes missing.
     */
    private var pushedBack: ReceivedMessage? = null

    /** Sends one message, with MRP retransmission when [needsAck] is set. */
    suspend fun send(request: OutboundRequest) {
        val frame = encodeOutbound(request)
        if (!request.needsAck) {
            sendRaw(frame)
            return
        }
        var sendCount = 0
        while (true) {
            sendRaw(frame)
            sendCount++
            // Wait for anything that acknowledges this send; retransmit if nothing arrives.
            val waited = drainFor(request.retransmitWaitMillis(sendCount), request.exchangeId)
            if (waited.acked) return
            if (sendCount > mrp.maxRetransmissions) {
                throw RequestTimeoutException(
                    "opcode 0x" + request.opcode.toString(16) + ": the device took " + sendCount +
                        " copies and never acknowledged any of them",
                )
            }
        }
    }

    /**
     * Matter's standalone acknowledgement: the empty Secure Channel message that clears a counter on the exchange
     * the message arrived on, sent when that message asked for an acknowledgement and is not going to be answered in
     * kind (§4.13.4; `ExchangeCtxt::PrepareStandaloneAck`). This is not a formality the peer can do without - the
     * acknowledgement number is per exchange, so a copy of an answer that rides on the *next* request, which carries
     * a different exchange id, acknowledges nothing the peer is waiting on. The bench device retransmitted its own
     * responses for exactly that reason until the run's next command went unanswered (2026-11-06).
     *
     * The acknowledgement is not itself retransmitted: if it is lost, the peer sends its message again and this
     * method answers that copy in turn, which converges without a second timer.
     */
    private suspend fun acknowledge(message: ReceivedMessage) {
        // Handshake frames are not MRP'd and the peer's identity is still moving underneath them, so an
        // acknowledgement of one would arrive on a session the exchange has no right to use yet. The debt is
        // recorded instead of dropped: the next frame on that exchange - the next handshake message, always -
        // carries the number in its own header, which is the form §4.13.3 offers when an answer is coming.
        if (message.sessionId == 0) {
            owedAcknowledgements[message.exchangeId] = message.messageCounter
            return
        }
        owedAcknowledgements.remove(message.exchangeId)
        onTraced?.invoke(
            Trace(
                sent = true,
                protocolId = Protocol.SECURE_CHANNEL,
                opcode = SecureChannelOpcode.STANDALONE_ACK,
                payload = ByteArray(0),
            ),
        )
        send(
            OutboundRequest(
                exchangeId = message.exchangeId,
                protocolId = Protocol.SECURE_CHANNEL,
                opcode = SecureChannelOpcode.STANDALONE_ACK,
                payload = ByteArray(0),
                needsAck = false,
                acksCounter = message.messageCounter,
                isInitiator = !message.isInitiator,
            ),
        )
    }

    /**
     * Runs a request/response exchange, retransmitting until the peer acknowledges the request and then waiting
     * quietly, and returning the peer's reply. The deadline in [MrpConfig.responseTimeoutMs] is the give-up rule:
     * a device that is working is silent on the wire, and a copy count that ends the wait first reports a device
     * that answers in four seconds as one that never answered.
     *
     * @param responseOpcodes opcodes that count as the answer; opcodes outside the set settle the wait as an
     *   acknowledgement or are passed over, and a chunked ReportData is drained by the caller through [receive]
     *   once the response it follows has arrived - this loop keeps no second delivery channel for it.
     * @param acknowledgementIsAnswer true when an acknowledgement may be the whole answer: the wait then ends on
     *   the acknowledgement after one quiet window instead of spending [MrpConfig.responseTimeoutMs] on a reply the
     *   device never promised. Only a caller that reads no response data should set it - firmware that answers with
     *   data often sends an acknowledgement first, and a caller that stops at the ack drops the answer behind it.
     */
    suspend fun request(
        exchangeId: Int,
        protocolId: Int,
        opcode: Int,
        payload: ByteArray,
        responseOpcodes: Set<Int>,
        acknowledgementIsAnswer: Boolean = false,
        deferAcknowledgement: Boolean = false,
        timeout: MrpConfig = mrp,
    ): ReceivedMessage {
        val request = OutboundRequest(
            exchangeId = exchangeId,
            protocolId = protocolId,
            opcode = opcode,
            payload = payload,
            needsAck = true,
            acksCounter = takePendingAck(exchangeId),
            isInitiator = true,
        )
        val frame = encodeOutbound(request)
        var acknowledged = false
        // The message that acknowledged this request, when one did. It is what the wait ends on for a caller that
        // takes an acknowledgement as the whole answer, so it has to be the message kept - not a later silence.
        var acknowledgedBy: ReceivedMessage? = null
        var sendCount = 0
        // Patience is spent, not measured, and it is spent across retransmissions too: a budget re-armed by every
        // copy is no give-up rule at all, which is the role the retransmission count used to play.
        var remaining = timeout.responseTimeoutMs
        while (true) {
            onTraced?.invoke(Trace(sent = true, protocolId = protocolId, opcode = opcode, payload = payload))
            sendRaw(frame)
            sendCount++
            while (true) {
                if (remaining <= 0) throw RequestTimeoutException(
                    "opcode 0x" + opcode.toString(16) + " (" + sendCount + " copies sent" +
                        (if (acknowledged) ", acknowledged; the device never sent the answer it owes"
                        else ", none acknowledged") + ")",
                )
                // Once the peer has acknowledged the request, silence means it is working, not that the frame was
                // lost: retransmitting then only makes a slow device answer its own command again.
                val waitMillis = minOf(
                    remaining,
                    if (acknowledged) QUIET_WAIT_MS
                    else request.retransmitWaitMillis(sendCount, timeout),
                )
                remaining -= waitMillis
                val message = receiveDecoded(waitMillis, deferAcknowledgement)
                if (message == null) {
                    if (acknowledged) {
                        // Silence after an acknowledgement is a device that is working, so the request is not
                        // resent. A caller that accepts the acknowledgement as the answer stops here rather than
                        // waiting out the response floor for a reply that was never coming; a caller that expects
                        // data keeps waiting, because for it an acknowledgement was only ever an acknowledgement.
                        if (acknowledgementIsAnswer) acknowledgedBy?.let { return it }
                        continue
                    }
                    break // retransmit the identical frame below
                }
                if (message.acks) {
                    acknowledged = true
                    acknowledgedBy = message
                }
                val status = message.statusOrNull()
                when {
                    // A copy of a message this session has already seen. Its acknowledgement went back where it was
                    // decoded, and a second copy of a report that was already delivered changes nothing.
                    message.duplicate -> Unit
                    message.opcode in responseOpcodes -> {
                        lastDeliveredCounter = message.messageCounter
                        return message
                    }

                    status != null -> {
                        if (status.isSuccess) {
                            // Matter's standalone acknowledgement (`Sta`): a Status Report whose status is zero
                            // and which carries no A bit in the exchange header. The response follows behind it,
                            // so a caller that expects one keeps waiting; a caller that accepts the ack as the
                            // answer takes this message as the end of the wait.
                            acknowledged = true
                            acknowledgedBy = message
                        } else {
                            throw DeviceReportedException(status, message.payload)
                        }
                    }

                    else -> {
                        // A Standalone Ack carries no status and no A bit, so it arrives here: it settles the wait
                        // for a caller that reads none, while a genuinely unsolicited message stays unsolicited.
                        acknowledged = true
                        if (message.acks || message.opcode == SecureChannelOpcode.STANDALONE_ACK) {
                            acknowledgedBy = message
                        }
                    }
                }
            }
        }
    }

    /** Receives the next message without sending one; used to observe the handshake's final StatusReport. */
    suspend fun receive(timeoutMillis: Long): ReceivedMessage? = receiveDecoded(timeoutMillis)?.also { message ->
        lastDeliveredCounter = message.messageCounter
    }

    /**
     * Diagnostics hook, called with every message as it crosses the link in either direction. Frames on the
     * wire are sealed, so without this an operator cannot tell a report from a status, nor see what the
     * client itself sent. Retransmissions repeat the entry, which is how MRP activity becomes visible.
     */
    var onTraced: (suspend (Trace) -> Unit)? = null

    /** One message as it crossed the link; [sent] gives the direction. */
    data class Trace(val sent: Boolean, val protocolId: Int, val opcode: Int, val payload: ByteArray)

    /**
     * Called with one line whenever a frame is discarded by the record layer - see [RecordLayerDiscard]. The
     * exchange itself keeps waiting, because a frame that could not be opened is a frame that did not arrive;
     * this hook exists so the drop is a fact the user can read rather than a silence indistinguishable from a
     * device that never answered.
     */
    var onRecordDiscard: ((String) -> Unit)? = null

    /** Receives one frame and decodes it, preferring whatever a retransmission wait parked. */
    private suspend fun receiveDecoded(timeoutMillis: Long, deferAck: Boolean = false): ReceivedMessage? {
        pushedBack?.let {
            pushedBack = null
            lastPeerActivityNanos = System.nanoTime()
            return it
        }
        val raw = receiveRaw(timeoutMillis) ?: return null
        val message = try {
            decodeMessage(raw, session)
        } catch (discard: RecordLayerDiscard) {
            // The peer did speak, so the exchange's patience is measured from now; whether what it said was a
            // copy of an answer already in hand is worth saying too, because that is the case in which dropping
            // it costs the run nothing and treating it as fatal costs the run everything.
            lastPeerActivityNanos = System.nanoTime()
            val copy = discard.counter != 0L && discard.counter == lastDeliveredCounter
            onRecordDiscard?.invoke(
                discard.message +
                    if (copy) " - a copy of the answer this exchange already delivered" else "",
            )
            return null
        }
        lastPeerActivityNanos = System.nanoTime()
        onTraced?.invoke(Trace(false, message.protocolId, message.opcode, message.payload))
        // A message that asked to be acknowledged, or a copy of one already answered, is settled here - on its own
        // exchange, where the number means something - before the caller is handed anything to act on: either a
        // standalone acknowledgement goes out now, or the debt is recorded for the next frame on this exchange.
        // [deferAck] chooses the second form for the message that ends this wait, which is the only case where a
        // caller is known to be about to send on the same exchange: a timed invoke has to arrive carrying the
        // acknowledgement of the status that opened its window, because two separate frames on the wire can be
        // written in either order and the device drops the invoke when the acknowledgement is the one that lost.
        if (message.duplicate || message.needsAck) {
            if (deferAck && !message.duplicate && message.sessionId != 0) {
                owedAcknowledgements[message.exchangeId] = message.messageCounter
            } else {
                acknowledge(message)
            }
        }
        return message
    }

    /**
     * The intervals this channel paces by: the peer's once it has published any (§4.12.8), this channel's own
     * until then. A device that asks for a longer idle interval is a device that does not want to be prodded as
     * often, and the only way to honour that is to wait longer before the next copy.
     */
    private val pacing: MrpConfig get() = negotiatedMrp ?: mrp

    /**
     * Claims an outstanding acknowledgement for a frame about to leave on [exchangeId], so the number goes in the
     * header of a message that was being sent anyway. The entry is taken, not peeked: one acknowledgement settles
     * everything up to and including the counter it names, so a newer message may not be acknowledged twice by two
     * copies of the same number.
     */
    private fun takePendingAck(exchangeId: Int): Long? = owedAcknowledgements.remove(exchangeId)

    /**
     * How long the wait after the [sendCount]-th copy of this message lasts: §4.12.2.1's backoff applied to the
     * interval of the mode the peer is actually in, which a peer quiet past the active threshold has left.
     */
    private fun OutboundRequest.retransmitWaitMillis(sendCount: Int, config: MrpConfig = pacing): Long {
        val quietMillis = if (lastPeerActivityNanos == 0L) Long.MAX_VALUE
        else (System.nanoTime() - lastPeerActivityNanos) / 1_000_000
        val active = quietMillis < config.activeThresholdMs
        val base = if (isInitiator && active) config.activeRetransmitMs else config.idleRetransmitMs
        return MrpConfig.backoffMillis(base, sendCount)
    }

    private fun encodeOutbound(request: OutboundRequest): ByteArray {
        var flags = 0
        if (request.isInitiator) flags = flags or ExchangeFlags.INITIATOR
        if (request.needsAck) flags = flags or ExchangeFlags.NEEDS_ACK
        // The caller's acknowledged counter wins; otherwise this frame pays any acknowledgement the exchange is
        // holding, which is what keeps a handshake's second message from arriving as an unacknowledged new
        // request and the first one from being retransmitted at us until the peer gives up.
        val ackedCounter = request.acksCounter ?: takePendingAck(request.exchangeId)
        if (ackedCounter != null) flags = flags or ExchangeFlags.ACK
        val exchange = ExchangeHeader(
            flags = flags,
            opcode = request.opcode,
            exchangeId = request.exchangeId,
            protocolId = request.protocolId,
            ackedMessageCounter = ackedCounter,
        )
        // [OutboundRequest.unsecured] is the one case where a frame leaves while a session stands: the frame
        // belongs to the handshake whose keys the session is built from, not to the session.
        val session = if (request.unsecured) null else session
        if (session == null) {
            val counter = unsecuredCounter.getAndIncrement()
            val header = encodePacketHeader(
                sessionId = 0,
                securityFlags = SecurityFlags.SESSION_TYPE_UNICAST,
                counter = counter,
                sourceNodeId = ephemeralNodeId,
            )
            return header + exchange.encode() + request.payload
        }
        return session.seal(exchange, request.payload)
    }

    private class DrainResult(var acked: Boolean)

    /**
     * Waits for a peer message that acknowledges what we just sent, so retransmission can be stopped.
     * Anything that is not an acknowledgement is parked in [pushedBack] for the next receiver.
     */
    private suspend fun drainFor(timeoutMillis: Long, exchangeId: Int): DrainResult {
        val message = receiveDecoded(timeoutMillis) ?: return DrainResult(false)
        val status = message.statusOrNull()
        if (status != null && message.exchangeId == exchangeId) {
            // A Status Report on the exchange *is* Matter's acknowledgement of receipt: with a zero status it is
            // the standalone `Sta`, and it carries no A bit at all, so keying only off [ReceivedMessage.acks]
            // retransmits a message the peer already accepted. A failing status ends the wait for the same
            // reason - resending cannot change the answer - but reporting it belongs to the caller, so it is
            // parked for [request] or [receive] rather than turned into an exception here.
            pushedBack = message
            return DrainResult(acked = true)
        }
        if (message.acks) {
            return DrainResult(acked = true)
        }
        pushedBack = message
        return DrainResult(acked = false)
    }
}

/**
 * Whatever status answer this message carries, in whichever of Matter's two status transports it was sent: the
 * secure-channel binary Status Report (opcode 0x40) or the interaction model's TLV Status Response (opcode 0x01).
 * Both are status answers to the message we sent, which is why one function returns either - but the codes they
 * carry mean different things, so the result keeps them apart.
 */
fun ReceivedMessage.statusOrNull(): DeviceRejection? = statusReportOrNull() ?: imStatusOrNull()
