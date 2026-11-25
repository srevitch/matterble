package app.matterble.protocol.crypto

import org.bouncycastle.asn1.ASN1EncodableVector
import org.bouncycastle.asn1.ASN1Encoding
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.params.ECPrivateKeyParameters
import org.bouncycastle.crypto.params.ECPublicKeyParameters
import org.bouncycastle.crypto.signers.ECDSASigner
import org.bouncycastle.crypto.signers.HMacDSAKCalculator
import java.math.BigInteger

/**
 * ECDSA with SHA-256 over P-256, in the encoding Matter puts on the wire.
 *
 * Matter signs and verifies **raw** `r‖s` pairs — 64 bytes, each coordinate left-padded to 32 — wherever a
 * signature crosses the protocol: the attestation signature of an `AttestationResponse` or `CSRResponse`, the
 * identity proof inside a CASE Sigma message, and the `signature` field of a Matter-TLV certificate
 * (`CHIPCryptoPAL.h:71`, `kMax_ECDSA_Signature_Length = kP256_ECDSA_Signature_Length_Raw`). DER
 * `SEQUENCE {r, s}` survives only inside X.509 objects, where it is what a certificate verifier expects — and
 * the conversion exists in the SDK on both sides of that boundary (`CHIPCert.cpp:1174`,
 * `ConvertECDSASignatureRawToDER`). Both forms are produced here so the boundary is stated once.
 *
 * Signing is deterministic (RFC 6979, through the HMAC-DRBG nonce generator): the same key over the same bytes
 * gives the same signature, which is what lets a test pin one instead of merely checking validity.
 */
object MatterEcdsa {

    /** Size of a raw signature: `r` and `s`, 32 bytes big-endian each. */
    const val SIGNATURE_LENGTH = 64

    /** A fresh private scalar, uniform over the group order. */
    fun generatePrivateKey(): BigInteger = EcDomain.randomScalar()

    /** The uncompressed X9.62 point (`0x04 ‖ X ‖ Y`, 65 bytes) this scalar holds the key to. */
    fun publicKeyOf(privateKey: BigInteger): ByteArray = EcDomain.encodeUncompressed(EcDomain.baseMultiply(privateKey))

    /** @return `r ‖ s`, 64 bytes, with `s` normalised into the lower half of the range. */
    fun sign(privateKey: BigInteger, message: ByteArray): ByteArray {
        val signer = ECDSASigner(HMacDSAKCalculator(SHA256Digest()))
        signer.init(true, ECPrivateKeyParameters(privateKey, EcDomain.domain))
        val pair = signer.generateSignature(MatterCrypto.sha256(message))
        return EcDomain.bigEndian(pair[0].mod(EcDomain.n), EcDomain.CoordinateLength) +
            EcDomain.bigEndian(lowS(pair[1]), EcDomain.CoordinateLength)
    }

    /** True when [signature] authenticates [message]; false — never an exception — on a malformed or bad one. */
    fun verify(publicKey: ByteArray, message: ByteArray, signature: ByteArray): Boolean {
        if (signature.size != SIGNATURE_LENGTH) return false
        val r = BigInteger(1, signature.copyOfRange(0, EcDomain.CoordinateLength))
        val s = BigInteger(1, signature.copyOfRange(EcDomain.CoordinateLength, SIGNATURE_LENGTH))
        if (r.signum() <= 0 || s.signum() <= 0 || r >= EcDomain.n || s >= EcDomain.n) return false
        val point = runCatching { EcDomain.decodeUncompressed(publicKey) }.getOrNull() ?: return false
        val signer = ECDSASigner()
        signer.init(false, ECPublicKeyParameters(point, EcDomain.domain))
        return signer.verifySignature(MatterCrypto.sha256(message), r, s)
    }

    /**
     * ECDH shared secret: the affine X coordinate of `priv · peerPoint`, big-endian, left-padded to 32 bytes. The
     * SDK calls this value `P256ECDHDerivedSecret` and feeds it to HKDF as keying material — never as a key, and
     * that distinction is why every session key in Matter is one HKDF expansion away from it.
     */
    fun sharedSecret(privateKey: BigInteger, peerPublicKey: ByteArray): ByteArray = EcDomain.bigEndian(
        EcDomain.multiply(EcDomain.decodeUncompressed(peerPublicKey), privateKey).affineXCoord.toBigInteger(),
    )

    /** DER `SEQUENCE { INTEGER r, INTEGER s }` of a raw signature — the form an X.509 signature value carries. */
    fun rawToDer(raw: ByteArray): ByteArray {
        val r = BigInteger(1, raw.copyOfRange(0, EcDomain.CoordinateLength))
        val s = BigInteger(1, raw.copyOfRange(EcDomain.CoordinateLength, SIGNATURE_LENGTH))
        val body = ASN1EncodableVector()
        body.add(ASN1Integer(r))
        body.add(ASN1Integer(s))
        return DERSequence(body).getEncoded(ASN1Encoding.DER)
    }

    /** The inverse; null when the device signed in some other shape, which is a report and not a crash. */
    fun derToRaw(der: ByteArray): ByteArray? {
        val sequence = runCatching { ASN1Sequence.getInstance(der) }.getOrNull() ?: return null
        if (sequence.size() != 2) return null
        val r = runCatching { ASN1Integer.getInstance(sequence.getObjectAt(0)).value }.getOrNull() ?: return null
        val s = runCatching { ASN1Integer.getInstance(sequence.getObjectAt(1)).value }.getOrNull() ?: return null
        return EcDomain.bigEndian(r, EcDomain.CoordinateLength) + EcDomain.bigEndian(s, EcDomain.CoordinateLength)
    }

    /**
     * Canonicalises `s` into the lower half of the range. Verifiers differ on whether they require it, and a
     * device that does is not obliged to explain itself — so the cheaper side of the ambiguity is chosen here.
     */
    private fun lowS(s: BigInteger): BigInteger {
        val halfOrder = EcDomain.n.shiftRight(1)
        return if (s > halfOrder) EcDomain.n - s else s
    }
}
