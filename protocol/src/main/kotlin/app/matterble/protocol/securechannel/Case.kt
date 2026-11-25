package app.matterble.protocol.securechannel

import app.matterble.protocol.MatterException
import app.matterble.protocol.credentials.FabricMaterial
import app.matterble.protocol.credentials.MatterCertificates
import app.matterble.protocol.crypto.MatterCrypto
import app.matterble.protocol.crypto.MatterEcdsa
import app.matterble.protocol.msg.DeviceReportedException
import app.matterble.protocol.msg.ExchangeChannel
import app.matterble.protocol.msg.MrpConfig
import app.matterble.protocol.msg.OutboundRequest
import app.matterble.protocol.msg.Protocol
import app.matterble.protocol.msg.ReceivedMessage
import app.matterble.protocol.msg.SecureChannelOpcode
import app.matterble.protocol.msg.SecureSession
import app.matterble.protocol.msg.statusOrNull
import app.matterble.protocol.tlv.TlvNode
import app.matterble.protocol.msg.SessionParameters
import app.matterble.protocol.tlv.buildTlv
import app.matterble.protocol.tlv.TlvTags
import app.matterble.protocol.toHex
import java.math.BigInteger

/**
 * CASE: Certificate Anchored Session Establishment — the handshake that turns a commissioned device into a
 * reachable endpoint on a fabric this app owns.
 *
 * PASE proves a passcode. CASE proves an identity, and it is the only session type in which both sides are
 * authenticated: each presents a node certificate and signs the ephemeral keys of *this* handshake with the key
 * that certificate names. That signature is what makes CASE replay-proof, and it is why the transcript hash
 * below is not bookkeeping but the salt of every key that follows — a session key that does not commit to the
 * whole transcript is a session key an on-path attacker can still choose.
 *
 * The three messages are `Sigma1`/`Sigma2`/`Sigma3` (§11.3.5.4-11.3.5.6, `CASESession.cpp`). Only Sigma1 travels
 * in the clear, and it carries the *destination identifier*: an HMAC over this fabric's identity protection key,
 * our random, our root public key, our fabric id, and the node id we are calling. The device cannot know which
 * fabric a call is for, so it recomputes that value for every fabric it holds and answers `NO_SHARED_ROOT` when
 * none matches. Two consequences worth stating plainly, because both are dead ends rather than errors:
 *
 * - a fabric whose IPK or root key this app has lost is unreachable forever, and the device says so only with
 *   "no shared root";
 * - a failed CASE is a `StatusReport` on protocol 0, not a cluster rejection, so the trail quotes the protocol
 *   code through [secureChannelFailure] rather than paraphrasing it.
 *
 * Key schedule, taken from this tree's `CASESession.cpp` rather than from the specification's prose, which still
 * describes an earlier revision using two ECDH results (`z`, `zz`) and a `Prk0` stage. What this SDK does — and
 * what a device built on it expects — is:
 * - one ECDH of our ephemeral key against the device's (`:1199`, `:1501`), which is the only key material;
 * - `K2 = HKDF-SHA256(ecdh, salt = IPK ‖ responderRandom ‖ responderPublicKey ‖ hash(Sigma1), "Sigma2", 16)`
 *   (`ConstructSaltSigma2`, `:2171-2190`), and likewise `K3` with `"Sigma3"` and
 *   `salt = IPK ‖ hash(Sigma1 ‖ Sigma2)` (`ConstructSaltSigma3`, `:2192-2208`);
 * - `K2`/`K3` as AES-128-CCM keys with the 13-byte ASCII nonces `"NCASE_Sigma2N"`/`"NCASE_Sigma3N"` and no AAD;
 * - session keys `HKDF-SHA256(ecdh, salt = IPK ‖ hash(Sigma1 ‖ Sigma2 ‖ Sigma3), "SessionKeys", 48)`, split into
 *   initiator-to-responder, responder-to-initiator, and the 16-byte attestation challenge
 *   (`DeriveSecureSession`, `:598-620`, via `CryptoContext::InitFromSecret`, `CryptoContext.cpp:44-73`).
 *
 * Session *resumption* is not implemented, and the README says so rather than leaving it as a surprise: resuming
 * needs the resumed shared secret kept between runs, costs one fewer round trip, and is only worth the storage
 * once a device has been observed refusing to re-handshake under load.
 */
/**
 * The device refused a CASE handshake on a status code (§4.11.7) - as opposed to this side giving up on a message it
 * could not read, which is a plain [MatterException]. The distinction is a type rather than a substring because a
 * caller that keys a diagnostic branch on the word "CASE" is one reworded sentence away from silently stopping to
 * ask the device anything: the run reads the device's own access-control and group tables when *this* is what
 * failed, and reads nothing when a certificate or a signature was the problem.
 */
class CaseRefusal(message: String, cause: Throwable? = null) : MatterException(message, cause)

class CaseCommissioner(
    private val fabric: FabricMaterial,
    private val mrp: MrpConfig = MrpConfig(),
    /**
     * How to derive the destination identifier this handshake offers, given the initiator random the message will
     * carry. The default is this fabric's own derivation; a caller that overrides it is asking the device which of
     * the digest's five inputs it disagrees with, since the device refuses a wrong one without naming any
     * (`CASESession.cpp:990-1000`), and the question is only answerable by varying the digest and reading the
     * answer. The random is handed to the derivation rather than read from the message because the digest is built
     * over the same 32 bytes the frame carries, and an attempt that mixed two randoms would test nothing.
     */
    destinationIdFor: (initiatorRandom: ByteArray) -> ByteArray = { fabric.destinationId(it) },
) {

    private val exchangeId: Int = MatterCrypto.nonZeroSessionId()
    private val localSessionId: Int = MatterCrypto.nonZeroSessionId()
    private val initiatorRandom: ByteArray = MatterCrypto.randomBytes(RANDOM_LENGTH)
    private val ephemeralPrivateKey: BigInteger = MatterEcdsa.generatePrivateKey()
    private val ephemeralPublicKey: ByteArray = MatterEcdsa.publicKeyOf(ephemeralPrivateKey)
    /**
     * The digest this attempt offers, computed once: the frame, the transcript and a refusal's trail line all have to
     * carry the same bytes, and a derivation that disagreed with itself would be a bug this layer could only discover
     * from the device's answer.
     */
    private val offeredDestinationId: ByteArray = destinationIdFor(initiatorRandom)
    /**
     * The MRP intervals the device answered with, from `Sigma2` tag 5, adopted for the session's pacing. Null when
     * the device published no block, which is legal and leaves this commissioner's own intervals in force. They are
     * also the input a commissioning run uses to size the fail-safe it asks for before a network enable, since that
     * window has to outlast a Sigma1 exchange and a Sigma1 exchange is paced by these numbers.
     */
    var peerMrp: MrpConfig? = null
        private set

    /**
     * The handshake messages in order. A digest is needed at three different points and `MessageDigest.digest()`
     * consumes itself, so the transcript is kept as parts and hashed fresh each time instead of incrementally.
     */
    private val transcriptParts = mutableListOf<ByteArray>()

    /**
     * Runs the handshake on [channel], which must be unsecured (no session installed): CASE begins outside every
     * session, on protocol 0, with the destination identifier standing in for a fabric.
     *
     * @throws MatterException when the device refuses, when its certificate does not chain to this fabric's root,
     *   or when its signature over the ephemeral keys does not verify.
     */
    suspend fun establish(channel: ExchangeChannel): SecureSession {
        val sigma1 = encodeSigma1()
        transcriptParts += sigma1
        val sigma2 = try {
            channel.request(
                exchangeId = exchangeId,
                protocolId = Protocol.SECURE_CHANNEL,
                opcode = SecureChannelOpcode.CASE_SIGMA1,
                payload = sigma1,
                responseOpcodes = setOf(SecureChannelOpcode.CASE_SIGMA2),
                timeout = mrp,
            )
        } catch (refusal: DeviceReportedException) {
            // A device that cannot match this handshake to a fabric answers the exchange with a status report, and
            // the exchange layer hands it over as a refusal. The values behind the destination identifier are what
            // the next controller's answer can be compared against, because the device never says which of them it
            // disagreed with: it only says it found no fabric sharing a root.
            throw CaseRefusal("Sigma1 was refused: ${refusal.rejection.describe()}$destinationSummary", refusal)
        }
        rejectHandshakeFailure(sigma2, "Sigma1")

        val peer = decodeSigma2(sigma2)
        channel.negotiatedMrp = peerMrp ?: channel.negotiatedMrp
        val sharedSecret = MatterEcdsa.sharedSecret(ephemeralPrivateKey, peer.publicKey)
        val k2 = sigmaKey(sharedSecret, peer.random, peer.publicKey)
        val tbe2 = decryptTbeData(k2, peer.encrypted, NONCE_TBE_DATA_2)
        val peerCertificate = acceptPeerCertificate(tbe2)
        verifyTranscriptSignature(
            nocBytes = tbe2.noc,
            issuerPublicKey = peerCertificate.publicKey,
            signature = tbe2.signature,
            senderPublicKey = peer.publicKey,
        )
        transcriptParts += sigma2.payload

        val sigma3 = encodeSigma3(sharedSecret, peer.publicKey)
        transcriptParts += sigma3
        // The keys exist the moment Sigma3 is built: Sigma1, Sigma2 and Sigma3 are the whole transcript, and Sigma3
        // is ours. They are installed before the frame goes out, not after it, because this tree's responder both
        // acknowledges Sigma3 and confirms the handshake with a StatusReport sealed on the session the handshake is
        // creating - a frame the channel can only open once it knows those keys. Sigma3 itself still travels in the
        // clear ([OutboundRequest.unsecured]), since a receiver cannot seal a reply to a session that frame has not
        // yet delivered. A device predating that answers in the clear on session 0, which decodes either way
        // (`decodeMessage` follows the packet header's security flags, not the installed session).
        val session = deriveSession(sharedSecret, peer.sessionId).also { channel.session = it }
        channel.send(
            OutboundRequest(
                exchangeId = exchangeId,
                protocolId = Protocol.SECURE_CHANNEL,
                opcode = SecureChannelOpcode.CASE_SIGMA3,
                payload = sigma3,
                needsAck = true,
                acksCounter = null,
                isInitiator = true,
                unsecured = true,
            ),
        )

        // Silence is tolerated for the reason PASE tolerates it: the first command over the new session surfaces
        // any real problem, and a device that completed the handshake is already reachable.
        val acknowledgement = try {
            channel.receive(mrp.responseTimeoutMs.toLong())
        } catch (unreadable: MatterException) {
            // A frame we could not open is not a refusal; the session stands or falls on its first command.
            throw MatterException("CASE completed but its acknowledgement was unreadable: ${unreadable.message}")
        }
        acceptHandshakeFailure(acknowledgement)

        return session
    }

    // ---- Sigma1 ------------------------------------------------------------------------------

    /**
     * `Sigma1` (`Sigma1Tags`, `CASESession.cpp:75-83`): random, our session id, the destination identifier, our
     * ephemeral public key, and - tag 5 - our MRP intervals. The parameter block used to be left out because the
     * device was free to ignore it; the same field in `Sigma2` is the device's answer, and it is read, which is
     * the only way this handshake leaves the exchange knowing what the peer wants its retransmissions paced by
     * (§4.12.8, `Sigma2Tags::kResponderSessionParams`).
     */
    private fun encodeSigma1(): ByteArray {
        return buildTlv {
            anonymousStruct {
                putByteString(TlvTags.context(TAG_INITIATOR_RANDOM), initiatorRandom)
                putUInt(TlvTags.context(TAG_INITIATOR_SESSION_ID), localSessionId.toLong())
                putByteString(TlvTags.context(TAG_DESTINATION_ID), offeredDestinationId)
                putByteString(TlvTags.context(TAG_INITIATOR_EPH_KEY), ephemeralPublicKey)
                SessionParameters.writeTo(this, TlvTags.context(TAG_SESSION_PARAMS), mrp)
            }
        }
    }

    // ---- Sigma2 ------------------------------------------------------------------------------

    private class Sigma2(
        val random: ByteArray,
        val sessionId: Int,
        val publicKey: ByteArray,
        val encrypted: ByteArray,
    )

    /**
     * Sigma2's cleartext header (`Sigma2Tags`, `:85-92`) — random, session id, ephemeral key, encrypted block —
     * each length checked here rather than downstream, because every one of these fields is an input to a key
     * derivation and a short read shows up much later as a MIC failure with nothing to point at.
     */
    private fun decodeSigma2(message: ReceivedMessage): Sigma2 {
        val node = TlvNode.parseSingle(message.payload)
        val random = node.byteStringAt(TAG_RESPONDER_RANDOM)
            ?: throw MatterException("CASE Sigma2 omitted responderRandom")
        if (random.size != RANDOM_LENGTH) {
            throw MatterException("CASE Sigma2 responderRandom is ${random.size} bytes, expected $RANDOM_LENGTH")
        }
        val sessionId = node.intAt(TAG_RESPONDER_SESSION_ID)?.toInt()
            ?: throw MatterException("CASE Sigma2 omitted responderSessionID")
        val publicKey = node.byteStringAt(TAG_RESPONDER_EPH_KEY)
            ?: throw MatterException("CASE Sigma2 omitted responder ephemeral public key")
        if (publicKey.size != EPHEMERAL_KEY_LENGTH) {
            throw MatterException(
                "CASE Sigma2 named a ${publicKey.size}-byte ephemeral key; P-256 needs " +
                    "$EPHEMERAL_KEY_LENGTH uncompressed",
            )
        }
        val encrypted = node.byteStringAt(TAG_ENCRYPTED_2)
            ?: throw MatterException("CASE Sigma2 omitted encrypted2")
        peerMrp = SessionParameters.peerOf(node.child(TAG_SESSION_PARAMS), mrp)
        return Sigma2(random, sessionId, publicKey, encrypted)
    }

    /**
     * `K2` (`ConstructSaltSigma2`, `:2171-2190`). The order matters and is not interchangeable: the responder
     * salts with *its own* random and public key — which the initiator only learns from Sigma2's header — and the
     * digest stops at Sigma1, so hashing Sigma2 in here would give the two sides different transcripts.
     */
    private fun sigmaKey(sharedSecret: ByteArray, responderRandom: ByteArray, responderPublicKey: ByteArray): ByteArray {
        val salt = fabric.operationalIdentityKey + responderRandom + responderPublicKey + transcriptHash()
        return MatterCrypto.hkdfSha256(sharedSecret, salt, KDF_INFO_SIGMA2, SYMMETRIC_KEY_LENGTH)
    }

    private fun decryptTbeData(key: ByteArray, ciphertext: ByteArray, nonce: ByteArray): TbeData {
        val plain = MatterCrypto.ccmDecrypt(key, nonce, ByteArray(0), ciphertext)
            ?: throw MatterException(
                "CASE: the device's encrypted payload failed its MIC — its key schedule did not match ours, " +
                    "which usually means firmware that hashes a different transcript",
            )
        return TbeData.parse(plain)
    }

    private fun acceptPeerCertificate(tbe2: TbeData): MatterCertificates.Parsed {
        val certificate = MatterCertificates.parseAuto(tbe2.noc)
        val root = MatterCertificates.parse(fabric.rootCertificate)
        if (certificate.fabricId != fabric.fabricId) {
            throw MatterException(
                "the device presented a NOC for fabric ${MatterCertificates.hex64(certificate.fabricId)}, " +
                    "this fabric is ${MatterCertificates.hex64(fabric.fabricId)}",
            )
        }
        if (!MatterCertificates.verifySignedByParentAuto(tbe2.noc, root)) {
            throw MatterException("the device's NOC does not verify against this fabric's root certificate")
        }
        return certificate
    }

    /**
     * The encrypted part of Sigma2 and Sigma3 (`TBEDataTags`, `CASESession.cpp:56-62`). Tag 2 and tag 4 are read by
     * nobody here: this app mints two-tier-less fabrics and keeps no resuming state, so a peer carrying either
     * presents a field this client has nothing to do with.
     */
    private class TbeData(
        val noc: ByteArray,
        val signature: ByteArray,
    ) {
        companion object {
            fun parse(payload: ByteArray): TbeData {
                val node = TlvNode.parseSingle(payload)
                return TbeData(
                    noc = node.byteStringAt(TAG_SENDER_NOC)
                        ?: throw MatterException("encrypted CASE payload carried no sender NOC"),
                    signature = node.byteStringAt(TAG_SIGNATURE)
                        ?: throw MatterException("encrypted CASE payload carried no signature"),
                )
            }
        }
    }

    // ---- Sigma3 ------------------------------------------------------------------------------

    /**
     * `Sigma3` (`Sigma3Tags`, `:102-105`): one encrypted field, holding our NOC and our signature over the two
     * ephemeral keys. No random and no session id - the device already has both, and re-sending them would only add
     * fields a device has to ignore.
     * The certificate rides in Matter-TLV form ([FabricMaterial.adminCertificateTlv]), the only form the device's
     * chain validator owns, and the signature below covers exactly those bytes: TBSData3 is the TLV, so signing a
     * DER rendering of the same certificate would verify the chain and miss the signature.
     * The signature travels raw, 64 bytes: the device receives it into a `P256ECDSASignature` whose capacity is
     * `kMax_ECDSA_Signature_Length` — the raw length — and its parser insists the received length equal that
     * capacity (`CASESession.cpp:2087`), so a DER encoding is refused as oversized before it is ever checked.
     */
    private fun encodeSigma3(sharedSecret: ByteArray, peerPublicKey: ByteArray): ByteArray {
        val signature = MatterEcdsa.sign(
            fabric.operationalPrivateKey,
            tbsData(fabric.adminCertificateTlv, ephemeralPublicKey, peerPublicKey),
        )
        val tbe3 = buildTlv {
            anonymousStruct {
                putByteString(TlvTags.context(TAG_SENDER_NOC), fabric.adminCertificateTlv)
                putByteString(TlvTags.context(TAG_SIGNATURE), signature)
            }
        }
        val k3 = MatterCrypto.hkdfSha256(
            sharedSecret,
            fabric.operationalIdentityKey + transcriptHash(),
            KDF_INFO_SIGMA3,
            SYMMETRIC_KEY_LENGTH,
        )
        val encrypted = MatterCrypto.ccmEncrypt(k3, NONCE_TBE_DATA_3, ByteArray(0), tbe3)
        return buildTlv {
            anonymousStruct {
                putByteString(TlvTags.context(TAG_ENCRYPTED_3), encrypted)
            }
        }
    }

    /**
     * The signed data (`TBSDataTags`, `ConstructTBSData` at `:2255-2275`): sender NOC, sender ephemeral key,
     * receiver ephemeral key — an anonymous TLV structure with context tags, in that order.
     * Nothing in it is random: the randomness *is* the ephemeral keys, which is exactly why signing them binds a
     * certificate to this session and to no other.
     */
    private fun tbsData(
        senderNoc: ByteArray,
        senderPublicKey: ByteArray,
        receiverPublicKey: ByteArray,
    ): ByteArray = buildTlv {
        anonymousStruct {
            putByteString(TlvTags.context(TAG_SENDER_NOC), senderNoc)
            putByteString(TlvTags.context(TAG_TBS_SENDER_EPH_KEY), senderPublicKey)
            putByteString(TlvTags.context(TAG_TBS_RECEIVER_EPH_KEY), receiverPublicKey)
        }
    }

    /**
     * The device's signature over the two ephemeral keys, checked against the public key its certificate carries
     * and over the bytes it actually sent. The signed data holds the certificates as they travelled in the encrypted
     * block, not as this class would re-encode them: a device holding a TLV-form NOC signs TLV bytes, and a verifier
     * that parses, re-serialises to DER, and then verifies against that has computed a different digest over the
     * same certificate - which reads, from the run's side, as a peer that signed with the wrong key.
     */
    private fun verifyTranscriptSignature(
        nocBytes: ByteArray,
        issuerPublicKey: ByteArray,
        signature: ByteArray,
        senderPublicKey: ByteArray,
    ) {
        val body = tbsData(nocBytes, senderPublicKey, ephemeralPublicKey)
        // The wire form is DER - this tree writes the signature object's bytes straight into the payload - but a
        // raw 64-byte signature is what earlier firmware and the spec's own examples show, so both are read.
        val raw = MatterEcdsa.derToRaw(signature) ?: signature
        if (!MatterEcdsa.verify(issuerPublicKey, body, raw)) {
            throw MatterException(
                "CASE: the device's signature over its Sigma2 ephemeral keys does not verify with its NOC — " +
                    "it signed with a key this fabric did not issue",
            )
        }
    }

    // ---- session --------------------------------------------------------------------------------

    private fun deriveSession(sharedSecret: ByteArray, peerSessionId: Int): SecureSession {
        val salt = fabric.operationalIdentityKey + transcriptHash()
        val material = MatterCrypto.hkdfSha256(sharedSecret, salt, KDF_INFO_SESSION_KEYS, 3 * SYMMETRIC_KEY_LENGTH)
        return SecureSession(
            localSessionId = localSessionId,
            peerSessionId = peerSessionId,
            sendKey = material.copyOfRange(0, SYMMETRIC_KEY_LENGTH),
            receiveKey = material.copyOfRange(SYMMETRIC_KEY_LENGTH, 2 * SYMMETRIC_KEY_LENGTH),
            attestationChallenge = material.copyOfRange(2 * SYMMETRIC_KEY_LENGTH, 3 * SYMMETRIC_KEY_LENGTH),
            // A CASE session names both endpoints with fabric-scoped node ids: ours is the administrator node id
            // this fabric minted, theirs is the node id this fabric gave the device. Both go into the nonce of
            // every frame, in each direction, which is why a session that leaves either out opens nothing.
            localNodeId = fabric.adminNodeId,
            peerNodeId = fabric.deviceNodeId,
            fabricIndex = fabric.deviceFabricIndex ?: 0,
        )
    }

    private fun transcriptHash(): ByteArray = MatterCrypto.sha256(*transcriptParts.toTypedArray())

    /**
     * The inputs behind the destination identifier this handshake offered. A refusal of Sigma1 is a verdict on that
     * identifier alone, and the device names none of them, so the run leaves them on the record - including the
     * initiator random, because the digest has to be built over the same 32 bytes the message carries, and a refusal
     * is the only moment this layer would ever find out that they are not the same bytes.
     */
    private val destinationSummary: String
        get() = " - the handshake named destination ${offeredDestinationId.toHex(" ")} " +
            "(fabric ${MatterCertificates.hex64(fabric.fabricId)}, " +
            "node ${MatterCertificates.hex64(fabric.deviceNodeId)}, " +
            "root key ${fabric.rootPublicKey.size} bytes, identity key ${fabric.identityProtectionKey.toHex(" ")}, " +
            "over initiator random ${initiatorRandom.toHex(" ")})"

    private fun rejectHandshakeFailure(message: ReceivedMessage, stage: String) {
        val report = message.statusOrNull() ?: return
        if (report.isSuccess) return
        throw CaseRefusal("$stage was refused: ${secureChannelFailure(report.code)}$destinationSummary")
    }

    private fun acceptHandshakeFailure(reply: ReceivedMessage?) {
        if (reply == null) return
        val report = reply.statusOrNull() ?: return
        if (!report.isSuccess) {
            throw CaseRefusal("CASE completed but the device reported ${secureChannelFailure(report.code)}")
        }
    }

    private companion object {
        const val RANDOM_LENGTH = 32
        const val EPHEMERAL_KEY_LENGTH = 65
        const val SYMMETRIC_KEY_LENGTH = 16

        const val TAG_INITIATOR_RANDOM = 1
        const val TAG_INITIATOR_SESSION_ID = 2
        const val TAG_DESTINATION_ID = 3
        const val TAG_INITIATOR_EPH_KEY = 4
        /** Tag 5 in `Sigma1` and in `Sigma2` alike (`Sigma1Tags`/`Sigma2Tags`, §4.12.8's session-parameter block). */
        const val TAG_SESSION_PARAMS = 5

        const val TAG_RESPONDER_RANDOM = 1
        const val TAG_RESPONDER_SESSION_ID = 2
        const val TAG_RESPONDER_EPH_KEY = 3
        const val TAG_ENCRYPTED_2 = 4
        const val TAG_ENCRYPTED_3 = 1

        const val TAG_SENDER_NOC = 1
        const val TAG_SIGNATURE = 3
        const val TAG_TBS_SENDER_EPH_KEY = 3
        const val TAG_TBS_RECEIVER_EPH_KEY = 4

        val KDF_INFO_SIGMA2 = "Sigma2".toByteArray(Charsets.US_ASCII)
        val KDF_INFO_SIGMA3 = "Sigma3".toByteArray(Charsets.US_ASCII)
        val KDF_INFO_SESSION_KEYS = "SessionKeys".toByteArray(Charsets.US_ASCII)
        val NONCE_TBE_DATA_2 = "NCASE_Sigma2N".toByteArray(Charsets.US_ASCII)
        val NONCE_TBE_DATA_3 = "NCASE_Sigma3N".toByteArray(Charsets.US_ASCII)
    }
}

/**
 * Protocol-code prose for a CASE refusal; §4.11.4's codes are the only ones a CASE step can carry. PASE names the
 * same codes its own way (`handshakeFailureMessage` in `Pase.kt`) on purpose - the codes mean different failures to
 * the two handshakes - so the two tables are not to be merged.
 */
fun secureChannelFailure(code: Int): String = when (code) {
    SecureChannelOpcode.CODE_NO_SHARED_ROOT -> "the device shares no root with this fabric (a lost IPK or root key)"
    SecureChannelOpcode.CODE_INVALID_PARAMETER -> "the device rejected a CASE parameter"
    SecureChannelOpcode.CODE_BUSY -> "the device is busy with another session"
    SecureChannelOpcode.CODE_CLOSE_SESSION -> "the device closed the session mid-handshake"
    else -> "secure-channel status 0x${code.toString(16).uppercase()}"
}
