package app.matterble.protocol.securechannel

import app.matterble.protocol.MatterException
import app.matterble.protocol.crypto.DerivedKeys
import app.matterble.protocol.crypto.MatterCrypto
import app.matterble.protocol.crypto.Spake2p
import app.matterble.protocol.crypto.Spake2pProver
import app.matterble.protocol.msg.ExchangeChannel
import app.matterble.protocol.msg.MrpConfig
import app.matterble.protocol.msg.OutboundRequest
import app.matterble.protocol.msg.Protocol
import app.matterble.protocol.msg.ReceivedMessage
import app.matterble.protocol.msg.RequestTimeoutException
import app.matterble.protocol.msg.SessionParameters
import app.matterble.protocol.msg.SecureChannelOpcode
import app.matterble.protocol.msg.SecureSession
import app.matterble.protocol.msg.DeviceRejection
import app.matterble.protocol.msg.statusOrNull
import app.matterble.protocol.tlv.TlvNode
import app.matterble.protocol.tlv.TlvTags
import app.matterble.protocol.tlv.TlvType
import app.matterble.protocol.tlv.buildTlv

/**
 * PASE (Passcode-Authenticated Session Establishment) from the commissioner side.
 *
 * Flow and TLV field tags come from `src/protocols/secure_channel/PASESession.cpp`:
 *
 * ```
 * PBKDFParamRequest  0x20 {1 initiatorRandom byte[32], 2 initiatorSessionId u16, 3 passcodeID u32,
 *                          4 hasPBKDFParameters bool, [5 sessionParams]}
 * PBKDFParamResponse 0x21 {1 initiatorRandom, 2 responderRandom byte[16], 3 responderSessionId u16,
 *                          4 pbkdfParameters {1 iterations u32, 2 salt}, [5 sessionParams]}
 * PASE_Pake1         0x22 {1 pA byte[65]}
 * PASE_Pake2         0x23 {1 pB byte[65], 2 cB byte[32]}
 * PASE_Pake3         0x24 {1 cA byte[32]}
 * ```
 *
 * The two PBKDF parameter messages are hashed into the SPAKE2+ context verbatim, so the encoded
 * payloads - not re-encoded copies - feed the transcript.
 */
class PaseCommissioner(
    private val passcode: Int,
    private val mrp: MrpConfig = MrpConfig.Handshake,
) {
    private val initiatorRandom: ByteArray = ByteArray(32).also { MatterCrypto.random.nextBytes(it) }

    /** Session and exchange ids both draw non-zero: 0 means "no session". */
    val initiatorSessionId: Int = MatterCrypto.nonZeroSessionId()
    private val exchangeId: Int = MatterCrypto.nonZeroSessionId()

    private var pbkdfRequestPayload = ByteArray(0)
    private var pbkdfResponsePayload = ByteArray(0)
    private var responderSessionId = 0
    /** The PBKDF parameters the device chose. They outlive the handshake: an enhanced commissioning window has
     * to be handed a verifier derived with exactly these, and no others. */
    var iterations = 0; private set
    var salt = ByteArray(0); private set
    /**
     * The MRP intervals the device published in its own parameter block, adopted as this session's pacing once the
     * handshake reads them; null when the device said nothing, which is the specification's own answer and leaves
     * the local intervals in force. §4.12.8's block is a request about pacing, not a proposal, and the responder's
     * numbers are the ones the exchange uses - which is also why this is the only place the intervals a
     * commissioning run must ask a device to survive are known.
     */
    var peerMrp: MrpConfig? = null
        private set
    private var prover: Spake2pProver? = null
    private var keys: DerivedKeys? = null

    /** Runs the four-message handshake and returns the established session, installed on [channel]. */
    suspend fun establish(channel: ExchangeChannel): SecureSession {
        val response = requestPbkdfParameters(channel)
        readPbkdfParameters(response)
        channel.negotiatedMrp = peerMrp
        val pB = sendPake1(channel)
        val cA = deriveAndVerify(pB)
        // Pake3 travels unsecured, on session 0. The SDK builds and sends it while the exchange is still bound to
        // the unauthenticated session - `HandleMsg2_and_SendMsg3` reaches for `AsUnauthenticatedSession()` when it
        // reads msg2's session parameters, then puts Pake3 on that same exchange - so the derived keys protect only
        // what follows. The message is authenticated by the SPAKE2+ verifier it carries, not by encryption, and
        // sealing it anyway gets it dropped without a word. Install the session after this message, not before.
        sendPake3(channel, cA)
        val session = SecureSession(
            localSessionId = initiatorSessionId,
            // The published form of the handshake: the session is keyed to the id the responder chose, as msg2
            // reported it. An early release keyed it to the initiator's own id instead; docs/TEST-DEVICE.md tracks
            // what that ambiguity still costs.
            peerSessionId = responderSessionId,
            // We are the initiator: we send with I2R and receive with R2I.
            sendKey = requireNotNull(keys).i2r,
            receiveKey = requireNotNull(keys).r2i,
            attestationChallenge = requireNotNull(keys).attestationChallenge,
        )
        // A device may confirm Pake3 with a Status Report, unsecured on session 0 because it has not installed the
        // keys yet either; success closes the handshake, any other code is a refusal the user can act on. Silence
        // is equally normal - the SDK does not wait for a reply to Pake3 - so it must not read as failure.
        val reply = channel.receive(mrp.responseTimeoutMs)
        acceptHandshakeReply(reply)
        channel.session = session
        return session
    }

    private suspend fun requestPbkdfParameters(channel: ExchangeChannel): ReceivedMessage {
        pbkdfRequestPayload = buildTlv {
            anonymousStruct {
                putByteString(TlvTags.context(1), initiatorRandom)
                putUIntWidth(TlvTags.context(2), initiatorSessionId.toLong(), 2)
                putUInt(TlvTags.context(3), 0L) // passcodeID 0: parameters come from the device
                putBool(TlvTags.context(4), false)
                // Field 5: this side's MRP intervals, published so the device can pace itself by them and so its
                // own answer in `PBKDFParamResponse` has something to answer. The block used to be left out on the
                // theory that a container the device cannot decode is fatal and that absent parameters mean the
                // specification defaults (§4.12.8) - which are the intervals this class uses anyway, so omission
                // bought nothing and cost the peer's half of the exchange, including the numbers the fail-safe
                // extension before a network enable is computed from.
                SessionParameters.writeTo(this, TlvTags.context(SessionParameters.MESSAGE_FIELD), mrp)
            }
        }
        try {
            return channel.request(
                exchangeId = exchangeId,
                protocolId = Protocol.SECURE_CHANNEL,
                opcode = SecureChannelOpcode.PBKDF_PARAM_REQUEST,
                payload = pbkdfRequestPayload,
                responseOpcodes = setOf(SecureChannelOpcode.PBKDF_PARAM_RESPONSE),
                timeout = mrp,
            )
        } catch (e: RequestTimeoutException) {
            // The message went out and, on the transports that acknowledge, it was acknowledged: the exchange
            // layer saw it and the hand that would have answered it was not there. That is what a device with
            // no commissioning window looks like from outside - no verifier is armed, so a PBKDFParamRequest
            // is acknowledged by the session machinery and dropped by the code above it. Firmware still
            // holding the remnants of an earlier attempt behaves the same way, and the user can fix either.
            throw MatterException(
                "the device acknowledged the handshake and did not answer it: no commissioning window is " +
                    "open, so put it back into pairing mode and retry",
                e,
            )
        }
    }

    private fun readPbkdfParameters(message: ReceivedMessage) {
        pbkdfResponsePayload = message.payload
        val root = TlvNode.parseSingle(message.payload)
        val echoed = root.byteStringAt(1)
            ?: throw MatterException("PBKDFParamResponse omitted the initiator random")
        if (!echoed.contentEquals(initiatorRandom)) {
            throw MatterException("PBKDFParamResponse echoed the wrong initiator random")
        }
        // Required of a responder (§4.11.4.2) and unused here: the transcript is the two message payloads, which
        // already carry this value, so its absence is a malformed responder and its value is not kept.
        root.byteStringAt(2) ?: throw MatterException("PBKDFParamResponse omitted the responder random")
        responderSessionId = root.intAt(3)?.toInt()
            ?: throw MatterException("PBKDFParamResponse omitted the responder session id")
        val params = root.child(4) ?: throw MatterException("PBKDFParamResponse omitted PBKDF parameters")
        iterations = params.intAt(1)?.toInt() ?: throw MatterException("PBKDF parameters omitted the iteration count")
        salt = params.byteStringAt(2) ?: throw MatterException("PBKDF parameters omitted the salt")
        if (iterations !in Spake2p.MIN_PBKDF_ITERATIONS..Spake2p.MAX_PBKDF_ITERATIONS) {
            throw MatterException("device chose an implausible PBKDF iteration count: $iterations")
        }
        if (salt.size !in Spake2p.MIN_PBKDF_SALT..Spake2p.MAX_PBKDF_SALT) {
            throw MatterException("device sent a ${salt.size}-byte salt, expected ${Spake2p.MIN_PBKDF_SALT}-${Spake2p.MAX_PBKDF_SALT}")
        }
        peerMrp = SessionParameters.peerOf(root.child(SessionParameters.MESSAGE_FIELD), mrp)
    }

    private suspend fun sendPake1(channel: ExchangeChannel): ByteArray {
        val context = Spake2p.context(pbkdfRequestPayload, pbkdfResponsePayload)
        val engine = Spake2pProver(context).apply { setPasscode(passcode, salt, iterations) }
        prover = engine
        val payload = buildTlv { anonymousStruct { putByteString(TlvTags.context(1), engine.publicValueBytes()) } }
        val reply = channel.request(
            exchangeId = exchangeId,
            protocolId = Protocol.SECURE_CHANNEL,
            opcode = SecureChannelOpcode.PASE_PAKE1,
            payload = payload,
            responseOpcodes = setOf(SecureChannelOpcode.PASE_PAKE2),
            timeout = mrp,
        )
        val node = TlvNode.parseSingle(reply.payload)
        val pB = node.byteStringAt(1) ?: throw MatterException("PASE msg2 omitted pB")
        val cB = node.byteStringAt(2) ?: throw MatterException("PASE msg2 omitted cB")
        pendingCB = cB
        return pB
    }

    private var pendingCB = ByteArray(0)

    private fun deriveAndVerify(pB: ByteArray): ByteArray {
        val engine = requireNotNull(prover) { "PASE state lost between msg1 and msg2" }
        val (derived, cA) = engine.processPeer(pB)
        if (!derived.verifyConfirmation(isProver = true, ownPoint = engine.publicValue(), peerConfirmation = pendingCB)) {
            throw MatterException("the device rejected passcode $passcode: key confirmation failed")
        }
        keys = derived
        return cA
    }

    private suspend fun sendPake3(channel: ExchangeChannel, cA: ByteArray) {
        val payload = buildTlv { anonymousStruct { putByteString(TlvTags.context(1), cA) } }
        channel.send(
            OutboundRequest(
                exchangeId = exchangeId,
                protocolId = Protocol.SECURE_CHANNEL,
                opcode = SecureChannelOpcode.PASE_PAKE3,
                payload = payload,
                needsAck = true,
                acksCounter = null,
                isInitiator = true,
            ),
        )
    }

    /**
     * The device closes the handshake with a StatusReport - on the new session, or in the clear on
     * session 0, which is the form pre-1.0 firmware uses for it. Only an explicit failure is fatal; a
     * missing reply is tolerated because the first commissioned command would surface the same problem.
     */
    private fun acceptHandshakeReply(reply: ReceivedMessage?) {
        if (reply == null) return
        val report = reply.statusOrNull() ?: return
        if (!report.isSuccess) {
            throw MatterException(handshakeFailureMessage(report))
        }
        if (reply.sessionId != 0 && reply.sessionId != initiatorSessionId) {
            throw MatterException("handshake reply arrived on unexpected session 0x${reply.sessionId.toString(16)}")
        }
    }
}

/**
 * Turns the status a device answered a handshake step with into something a user can act on. The secure-channel
 * codes are the expected ones (§4.11.4); a device that answers in another protocol's space is reported by that
 * space's own name rather than mislabelled as a PASE failure. CASE names the same codes its own way
 * (`secureChannelFailure` in `Case.kt`) because the codes mean different failures to the two handshakes, so the two
 * tables are not to be merged.
 */
private fun handshakeFailureMessage(rejection: DeviceRejection): String = when (rejection.code) {
    SecureChannelOpcode.CODE_NO_SHARED_ROOT -> "the device did not recognise the passcode"
    SecureChannelOpcode.CODE_INVALID_PARAMETER -> "the device rejected a handshake parameter"
    SecureChannelOpcode.CODE_BUSY -> "the device is busy with another commissioning session"
    SecureChannelOpcode.CODE_FIRST_MSG_WRONG_SIZE -> "a handshake message had the wrong size for this device"
    else -> rejection.describe()
}
