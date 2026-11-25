package app.matterble.protocol.testdev

import app.matterble.protocol.MatterException
import app.matterble.protocol.crypto.MatterCrypto
import app.matterble.protocol.tlv.TlvNode
import app.matterble.protocol.tlv.TlvTags
import app.matterble.protocol.tlv.buildTlv
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * The responder's half of CASE: every constant, salt and ciphertext this device produces, taken from
 * `CASESession.cpp` directly rather than from the initiator's `CaseCommissioner`.
 *
 * The duplication is the point. Two halves of a key schedule written against each other prove nothing — a
 * transcription error copied once still completes — and CASE is the one handshake in Matter whose only evidence
 * of agreement is that both sides derive the same session keys in silence. So the simulated device re-derives
 * `K2`, `K3` and the session keys here, from the SDK source, and the loopback test that drives one handshake end
 * to end is what says the two implementations agree. What the two files share is primitives
 * (`MatterCrypto`'s HKDF/HMAC/AEAD, `MatterEcdsa`'s ECDH), never a schedule.
 *
 * The schedule itself, line by line in this tree's SDK:
 * - one ECDH result, the peer's ephemeral public point against this side's ephemeral private key
 *   (`PrepareSigma2`, `:1201`); it is the only key material either side uses;
 * - `K2 = HKDF-SHA256(z, salt = IPK || responderRandom || responderPubKey || hash(Sigma1), "Sigma2", 16)`
 *   (`ConstructSaltSigma2`, `:2171-2190`) — the responder salts with *its own* fresh random and public key, which
 *   is why both travel in Sigma2's clear header;
 * - `K3 = HKDF-SHA256(z, salt = IPK || hash(Sigma1 || Sigma2), "Sigma3", 16)` (`ConstructSaltSigma3`,
 *   `:2192-2208`);
 * - `K2`/`K3` seal the encrypted parts of Sigma2/Sigma3 under the fixed 13-byte ASCII nonces
 *   `"NCASE_Sigma2N"`/`"NCASE_Sigma3N"` with no additional authenticated data (`AES_CCM_encrypt` at `:1300`,
 *   `AES_CCM_decrypt` at `:1968`);
 * - the session keys are `HKDF-SHA256(z, salt = IPK || hash(Sigma1 || Sigma2 || Sigma3), "SessionKeys", 48)`, split
 *   initiator-to-responder, responder-to-initiator, attestation challenge (`DeriveSecureSession`, `:598-620`,
 *   through `CryptoContext::InitFromSecret`, `CryptoContext.cpp:44-73`);
 * - the destination identifier is `HMAC-SHA256` keyed on the fabric's identity protection key over the initiator's
 *   random, the responder's *root public key*, and the initiator's fabric and node ids little-endian
 *   (`CASEDestinationId.cpp:41-63`); the responder finds the fabric by recomputing it for every fabric it holds
 *   (`FindLocalNodeFromDestinationId`, `CASESession.cpp:947-1000`).
 */
object CaseResponder {

    /** `kSigmaParamRandomNumberSize`. */
    const val RANDOM_LENGTH = 32

    /** `GroupDataProvider::kIpkKeyLen`: the identity protection key is one 16-byte group-key epoch. */
    const val IPK_LENGTH = 16

    /** `SessionResumptionStorage::kResumptionIdSize`: sent, and ignored, because this device never resumes. */
    const val RESUMPTION_ID_LENGTH = 16

    /** The CASE session id this device answers with; the PASE responder uses 0x0002. */
    const val RESPONDER_SESSION_ID = 0x0003

    /** One parsed `Sigma1` (`Sigma1Tags`, `CASESession.cpp:75-83`). */
    data class Sigma1(
        val random: ByteArray,
        val initiatorSessionId: Int,
        val destinationId: ByteArray,
        val publicKey: ByteArray,
    ) {
        override fun equals(other: Any?): Boolean = other is Sigma1 && random.contentEquals(other.random) &&
            initiatorSessionId == other.initiatorSessionId && destinationId.contentEquals(other.destinationId) &&
            publicKey.contentEquals(other.publicKey)

        override fun hashCode(): Int = (random.contentHashCode() * 31 + initiatorSessionId) * 31 +
            destinationId.contentHashCode() * 31 + publicKey.contentHashCode()
    }

    /** The decrypted body of a Sigma message (`TBEDataTags`, `:56-62`). */
    data class EncryptedBody(
        val certificate: ByteArray,
        val intermediateCertificate: ByteArray?,
        val signature: ByteArray,
        val resumptionId: ByteArray?,
    )

    /** Directional session keys, plus the 16-byte challenge attestation signatures are checked against. */
    data class SessionKeys(
        val initiatorToResponder: ByteArray,
        val responderToInitiator: ByteArray,
        val attestationChallenge: ByteArray,
    )

    /** A fabric offered for destination-identifier matching: everything the HMAC consumes, plus its slot. */
    data class FabricCandidate(
        val fabricIndex: Int,
        val fabricId: Long,
        val nodeId: Long,
        val rootPublicKey: ByteArray,
        val identityProtectionKey: ByteArray,
    )

    /** Reads a `Sigma1`'s four fields, refusing the shapes that would poison a key derivation downstream. */
    fun parseSigma1(root: TlvNode): Sigma1 {
        val random = root.byteStringAt(1) ?: throw MatterException("CASE Sigma1 carried no initiatorRandom")
        if (random.size != RANDOM_LENGTH) {
            throw MatterException("CASE Sigma1 initiatorRandom is ${random.size} bytes, expected $RANDOM_LENGTH")
        }
        val sessionId = root.intAt(2)?.toInt()
            ?: throw MatterException("CASE Sigma1 carried no initiatorSessionID")
        val destination = root.byteStringAt(3)
            ?: throw MatterException("CASE Sigma1 carried no destinationID")
        val publicKey = root.byteStringAt(4)
            ?: throw MatterException("CASE Sigma1 carried no initiator ephemeral key")
        return Sigma1(random, sessionId, destination, publicKey)
    }

    /**
     * `GenerateCaseDestinationId` (`CASEDestinationId.cpp:41-63`), re-implemented on the responder side: HMAC-SHA256
     * keyed on the identity protection key over random || root public key || fabric id || node id, the last two
     * little-endian.
     */
    fun destinationId(
        identityProtectionKey: ByteArray,
        initiatorRandom: ByteArray,
        rootPublicKey: ByteArray,
        fabricId: Long,
        nodeId: Long,
    ): ByteArray {
        require(identityProtectionKey.size == IPK_LENGTH) {
            "the identity protection key is ${identityProtectionKey.size} bytes, expected $IPK_LENGTH"
        }
        return MatterCrypto.hmacSha256(
            identityProtectionKey,
            initiatorRandom,
            rootPublicKey,
            littleEndian(fabricId),
            littleEndian(nodeId),
        )
    }

    /** The whole `Sigma2` payload (`Sigma2Tags`, `:85-92`); session parameters are omitted, as the SDK allows. */
    fun encodeSigma2(
        responderRandom: ByteArray,
        responderSessionId: Int,
        ephemeralPublicKey: ByteArray,
        encrypted: ByteArray,
    ): ByteArray = buildTlv {
        anonymousStruct {
            putByteString(TlvTags.context(1), responderRandom)
            putUIntWidth(TlvTags.context(2), responderSessionId.toLong(), 2)
            putByteString(TlvTags.context(3), ephemeralPublicKey)
            putByteString(TlvTags.context(4), encrypted)
        }
    }

    /** `Sigma3` (`Sigma3Tags`, `:102-105`): one encrypted field, nothing in the clear. */
    fun parseSigma3(root: TlvNode): ByteArray =
        root.byteStringAt(1) ?: throw MatterException("CASE Sigma3 carried no encrypted3")

    /**
     * The encrypted part of a Sigma message before it is sealed (`TBEDataTags`): this device's node certificate, the
     * signature over the transcript, and a resumption id it will never honour. An intermediate certificate is
     * written only when the fabric has one, because the SDK's reader walks the fields positionally.
     */
    fun encodeEncryptedBody(
        certificate: ByteArray,
        intermediateCertificate: ByteArray?,
        signature: ByteArray,
        resumptionId: ByteArray,
    ): ByteArray = buildTlv {
        anonymousStruct {
            putByteString(TlvTags.context(1), certificate)
            intermediateCertificate?.let { putByteString(TlvTags.context(2), it) }
            putByteString(TlvTags.context(3), signature)
            putByteString(TlvTags.context(4), resumptionId)
        }
    }

    fun parseEncryptedBody(bytes: ByteArray): EncryptedBody {
        val node = TlvNode.parseSingle(bytes)
        return EncryptedBody(
            certificate = node.byteStringAt(1) ?: throw MatterException("encrypted CASE body carried no sender NOC"),
            intermediateCertificate = node.byteStringAt(2),
            signature = node.byteStringAt(3) ?: throw MatterException("encrypted CASE body carried no signature"),
            resumptionId = node.byteStringAt(4),
        )
    }

    /**
     * `K2` (`ConstructSaltSigma2` + `DeriveSigmaKey`, `:1226-1231`, `:2171-2190`). The salt carries this side's own
     * random and public key and the digest stops at Sigma1: hashing Sigma2 into it would give the two halves of the
     * handshake different transcripts, and the failure would surface as a MIC error with nothing to point at.
     */
    fun sigma2Key(
        sharedSecret: ByteArray,
        identityProtectionKey: ByteArray,
        responderRandom: ByteArray,
        responderPublicKey: ByteArray,
        transcriptUpToSigma1: ByteArray,
    ): ByteArray = MatterCrypto.hkdfSha256(
        sharedSecret,
        identityProtectionKey + responderRandom + responderPublicKey + MatterCrypto.sha256(transcriptUpToSigma1),
        KDF_INFO_SIGMA2,
        IPK_LENGTH,
    )

    /** `K3` (`ConstructSaltSigma3`, `:2192-2208`): the identity protection key and the digest of what came before. */
    fun sigma3Key(
        sharedSecret: ByteArray,
        identityProtectionKey: ByteArray,
        transcriptUpToSigma2: ByteArray,
    ): ByteArray = MatterCrypto.hkdfSha256(
        sharedSecret,
        identityProtectionKey + MatterCrypto.sha256(transcriptUpToSigma2),
        KDF_INFO_SIGMA3,
        IPK_LENGTH,
    )

    /**
     * The three session keys (`DeriveSecureSession`, `:598-620`): 48 bytes over the whole transcript, which is why
     * the responder computes them only after Sigma3 has been read.
     */
    fun sessionKeys(sharedSecret: ByteArray, identityProtectionKey: ByteArray, transcript: ByteArray): SessionKeys {
        val material = MatterCrypto.hkdfSha256(
            sharedSecret,
            identityProtectionKey + MatterCrypto.sha256(transcript),
            KDF_INFO_SESSION_KEYS,
            3 * IPK_LENGTH,
        )
        return SessionKeys(
            initiatorToResponder = material.copyOfRange(0, IPK_LENGTH),
            responderToInitiator = material.copyOfRange(IPK_LENGTH, 2 * IPK_LENGTH),
            attestationChallenge = material.copyOfRange(2 * IPK_LENGTH, 3 * IPK_LENGTH),
        )
    }

    /** `ConstructTBSData` (`:2255-2275`): what each side signs with the certificate it has just presented. */
    fun transcriptSignatureBody(
        certificate: ByteArray,
        intermediateCertificate: ByteArray?,
        senderPublicKey: ByteArray,
        receiverPublicKey: ByteArray,
    ): ByteArray = buildTlv {
        anonymousStruct {
            putByteString(TlvTags.context(1), certificate)
            intermediateCertificate?.let { putByteString(TlvTags.context(2), it) }
            putByteString(TlvTags.context(3), senderPublicKey)
            putByteString(TlvTags.context(4), receiverPublicKey)
        }
    }

    /** The fixed nonces the encrypted parts are sealed under (`kTBEData2_Nonce`, `kTBEData3_Nonce`). */
    val NONCE_SIGMA2: ByteArray = "NCASE_Sigma2N".toByteArray(Charsets.US_ASCII)
    val NONCE_SIGMA3: ByteArray = "NCASE_Sigma3N".toByteArray(Charsets.US_ASCII)

    /** Seals one Sigma payload the way `AES_CCM_encrypt` does: no additional authenticated data. */
    fun seal(key: ByteArray, nonce: ByteArray, plaintext: ByteArray): ByteArray =
        MatterCrypto.ccmEncrypt(key, nonce, ByteArray(0), plaintext)

    /** Null when the MIC fails, which is the responder's cue that the peer's schedule differs. */
    fun open(key: ByteArray, nonce: ByteArray, ciphertext: ByteArray): ByteArray? =
        MatterCrypto.ccmDecrypt(key, nonce, ByteArray(0), ciphertext)

    /**
     * `FabricInfo::GetCompressedFabricIdBytes` (`CHIPCryptoPAL.cpp:799-836`): HKDF over the root's public key with
     * the fabric id big-endian as salt — note the opposite byte order to the destination identifier. The responder
     * computes this to decide whether a `NOC` names a fabric it already carries, which is the state `AddNOC` answers
     * `FabricConflict` for.
     */
    fun compressedFabricId(rootPublicKey: ByteArray, fabricId: Long): Long {
        val bytes = MatterCrypto.hkdfSha256(rootPublicKey, bigEndian(fabricId), COMPRESSED_FABRIC_INFO, 8)
        var value = 0L
        for (b in bytes) value = (value shl 8) or (b.toLong() and 0xFF)
        return value
    }

    /**
     * `DeriveGroupOperationalKey` (`CHIPCryptoPAL.cpp:864-873`) as `RecoverOperationalKeyForFabric` applies it: the
     * key a fabric holds is never itself what hashes the handshake — HKDF over the stored identity protection key
     * with the raw compressed-fabric bytes as salt and `"GroupKey v1.0"` as info, sixteen bytes out, and those are
     * what destination identifiers are HMAC'd under and what the Sigma salts carry. The masked 64-bit form appears
     * in certificates and readbacks; the keystore and this derivation use the raw eight.
     */
    fun operationalKey(identityProtectionKey: ByteArray, rootPublicKey: ByteArray, fabricId: Long): ByteArray =
        MatterCrypto.hkdfSha256(
            identityProtectionKey,
            MatterCrypto.hkdfSha256(rootPublicKey, bigEndian(fabricId), COMPRESSED_FABRIC_INFO, 8),
            GROUP_OPERATIONAL_KEY_INFO,
            IPK_LENGTH,
        )

    /** Matter's TLV integers are little-endian, and the destination identifier follows that (`5.1.3`). */
    private fun littleEndian(value: Long): ByteArray =
        ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(value).array()

    /** The compressed-fabric salt is the fabric id big-endian, unlike the destination id's. */
    private fun bigEndian(value: Long): ByteArray = ByteBuffer.allocate(8).putLong(value).array()

    private val KDF_INFO_SIGMA2 = "Sigma2".toByteArray(Charsets.US_ASCII)
    private val KDF_INFO_SIGMA3 = "Sigma3".toByteArray(Charsets.US_ASCII)
    private val KDF_INFO_SESSION_KEYS = "SessionKeys".toByteArray(Charsets.US_ASCII)
    private val COMPRESSED_FABRIC_INFO = "CompressedFabric".toByteArray(Charsets.US_ASCII)
    private val GROUP_OPERATIONAL_KEY_INFO = "GroupKey v1.0".toByteArray(Charsets.US_ASCII)
}
