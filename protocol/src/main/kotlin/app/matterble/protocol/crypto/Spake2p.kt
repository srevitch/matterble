package app.matterble.protocol.crypto

import org.bouncycastle.math.ec.ECPoint
import app.matterble.protocol.hexToBytes
import java.math.BigInteger

/**
 * SPAKE2+ as the Matter profile defines it: driver `Spake2p_P256_SHA256_HKDF_HMAC`
 * (`src/crypto/CHIPCryptoPAL.{h,cpp}`) and the message flow of
 * `src/protocols/secure_channel/PASESession.cpp`.
 *
 * The commissioner is the *prover* - it proves knowledge of the passcode; the device is the
 * *verifier*. Both roles exist so the handshake can be driven end to end in tests.
 *
 * Deviations from RFC 9382, all taken from the SDK:
 *  - PBKDF2 runs over the *little-endian* passcode, outputting 80 bytes; each 40-byte half is
 *    reduced mod the group order (`kSpake2p_WS_Length = kP256_FE_Length + 8`).
 *  - L is `w1*G`, so a verifier never transmits it.
 *  - The transcript is a *plain SHA-256* over concatenated values - no length prefixes - and it
 *    starts with a fixed context string plus the two PBKDF parameter messages, continues with M, N,
 *    the two public values, Z, V and w0. Participant identities are empty in PASE.
 *  - K_ae splits into K_a(16)||K_e(16); HKDF-SHA256("ConfirmationKeys") gives K_ca||K_cb, and the
 *    confirmation value is the full 32-byte HMAC keyed with the 16-byte K_ca (prover) / K_cb
 *    (verifier) over the *peer's* public point.
 *  - HKDF-SHA256("SessionKeys") over K_e gives I2R||R2I||attestation-challenge (16 bytes each).
 */
object Spake2p {

    /** kSpake2p_WS_Length and the PBKDF2 output size (w0s||w1s). */
    const val WS_LENGTH = 40
    const val WS_TOTAL_LENGTH = 80

    /** kSpake2p_Min/Max_PBKDF_Salt_Length and Min/Max_PBKDF_Iterations. */
    const val MIN_PBKDF_SALT = 16
    const val MAX_PBKDF_SALT = 32
    const val MIN_PBKDF_ITERATIONS = 1000
    const val MAX_PBKDF_ITERATIONS = 100_000

    /** kSpake2pContext: first bytes of the transcript hash. */
    const val CONTEXT = "CHIP PAKE V1 Commissioning"

    /** kSpake2p_M: the fixed generator-blinding point, as an uncompressed P-256 point. */
    val M: ByteArray =
        ("04886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f5ff355163e43ce224e0b0e65ff02ac8e5c" +
            "7be09419c785e0ca547d55a12e2d20").hexToBytes()

    /** kSpake2p_N: the fixed verifier-blinding point, as an uncompressed P-256 point. */
    val N: ByteArray =
        ("04d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b4907d60aa6bfade45008a636337f5168c64d" +
            "9bd36034808cd564490b1e656edbe7").hexToBytes()


    val pointM: ECPoint by lazy { EcDomain.decodeUncompressed(M) }
    val pointN: ECPoint by lazy { EcDomain.decodeUncompressed(N) }

    /** Passcode as 4 little-endian bytes: the SPAKE2+ password. */
    fun passcodeBytes(passcode: Int): ByteArray = ByteArray(4) { i -> ((passcode shr (8 * i)) and 0xFF).toByte() }

    fun computeWs(passcode: Int, salt: ByteArray, iterations: Int): ByteArray =
        MatterCrypto.pbkdf2HmacSha256(passcodeBytes(passcode), salt, iterations, WS_TOTAL_LENGTH)

    fun weightsFor(passcode: Int, salt: ByteArray, iterations: Int): Pair<BigInteger, BigInteger> =
        weightsFromWs(computeWs(passcode, salt, iterations))

    fun weightsFromWs(ws: ByteArray): Pair<BigInteger, BigInteger> {
        require(ws.size == WS_TOTAL_LENGTH) { "PBKDF2 output must be $WS_TOTAL_LENGTH bytes, got ${ws.size}" }
        return EcDomain.scalarFromBigEndian(ws.copyOfRange(0, WS_LENGTH)) to
            EcDomain.scalarFromBigEndian(ws.copyOfRange(WS_LENGTH, WS_TOTAL_LENGTH))
    }

    /**
     * Transcript context: SHA-256 over the fixed context string and the *verbatim* PBKDF parameter
     * message payloads. The SDK accumulates exactly those bytes in `mCommissioningHash` and
     * finalizes them before the SPAKE2+ transcript begins (`PASESession::SetupSpake2p`).
     */
    fun context(pbkdfRequestPayload: ByteArray, pbkdfResponsePayload: ByteArray): ByteArray =
        MatterCrypto.sha256(CONTEXT.toByteArray(Charsets.US_ASCII), pbkdfRequestPayload, pbkdfResponsePayload)

    /**
     * `Spake2p::InternalHash` hashes the 64-bit *little-endian* length of a field immediately before
     * the field itself, so a zero-length field still contributes eight zero bytes. Omitting the
     * prefix yields keys that match a self-generated round trip and fail on a real device.
     */
    private fun lengthPrefixed(field: ByteArray): ByteArray =
        ByteArray(8) { i -> ((field.size.toLong() ushr (8 * i)) and 0xFF).toByte() } + field

    /**
     * Transcript hash and key derivation, in the order context, prover identity, verifier identity,
     * M, N, X, Y, Z, V, w0 - with `L` conspicuously absent. The reference hashes each field through
     * [lengthPrefixed], so even the empty identities Matter uses still contribute eight zero bytes.
     * A wrong transcript stays invisible in a self-consistent round trip (both halves share the same
     * wrong hash) and only surfaces as a failed key confirmation against a real device, so it is
     * pinned by `Spake2pRfcVectorTest` against the SDK's own vectors
     * (`src/crypto/tests/SPAKE2P_RFC_test_vectors.h`).
     */
    fun deriveKeys(
        context: ByteArray,
        proverIdentity: ByteArray,
        verifierIdentity: ByteArray,
        x: ECPoint,
        y: ECPoint,
        z: ECPoint,
        v: ECPoint,
        w0: BigInteger,
    ): DerivedKeys {
        require(context.isNotEmpty()) { "SPAKE2+ context must not be empty" }
        val kae = MatterCrypto.sha256(
            *listOf(
                context,
                proverIdentity,
                verifierIdentity,
                M,
                N,
                EcDomain.encodeUncompressed(x),
                EcDomain.encodeUncompressed(y),
                EcDomain.encodeUncompressed(z),
                EcDomain.encodeUncompressed(v),
                EcDomain.bigEndian(w0, 32),
            ).map { lengthPrefixed(it) }.toTypedArray(),
        )
        val ka = kae.copyOfRange(0, 16)
        val ke = kae.copyOfRange(16, 32)
        val confirmation = MatterCrypto.hkdfSha256(ka, ByteArray(0), "ConfirmationKeys", 32)
        val transport = MatterCrypto.hkdfSha256(ke, ByteArray(0), "SessionKeys", 48)
        return DerivedKeys(
            sessionKeySeed = ke,
            kca = confirmation.copyOfRange(0, 16),
            kcb = confirmation.copyOfRange(16, 32),
            i2r = transport.copyOfRange(0, 16),
            r2i = transport.copyOfRange(16, 32),
            attestationChallenge = transport.copyOfRange(32, 48),
        )
    }
    /**
     * The `(w0s, L)` blob a commissioner hands a device as its verifier: the passcode's weight as a 32-byte
     * big-endian scalar followed by `L = w1*G` as a 65-byte uncompressed point, which is the 97-byte
     * `PAKEPasscodeVerifier` `OpenCommissioningWindow` asks for. Every commissioner knows the passcode - it is what
     * PASE proves - so a controller that wants a *new* window open for the next one can derive this itself instead
     * of hoping the device kept the Basic commissioning method.
     */
    fun verifier(passcode: Int, salt: ByteArray, iterations: Int): ByteArray {
        val (w0, w1) = weightsFor(passcode, salt, iterations)
        return EcDomain.bigEndian(w0, 32) + EcDomain.encodeUncompressed(EcDomain.baseMultiply(w1))
    }
}

/** Keys from a completed SPAKE2+ run. */
class DerivedKeys(
    /**
     * `Ke`: the seed the AES session keys and the attestation challenge are derived from. Kept because it is the
     * one value of this schedule the RFC vectors pin by name (`Spake2pRfcVectorTest`); the keys it expands into are
     * what production reads.
     */
    val sessionKeySeed: ByteArray,
    val kca: ByteArray,
    val kcb: ByteArray,
    /** Commissioner -> device encryption key. */
    val i2r: ByteArray,
    /** Device -> commissioner encryption key. */
    val r2i: ByteArray,
    val attestationChallenge: ByteArray,
) {
    /** Our confirmation value: the *peer's* public point, MACed with our own confirmation key. */
    fun confirmation(isProver: Boolean, peerPoint: ECPoint): ByteArray =
        MatterCrypto.hmacSha256(if (isProver) kca else kcb, EcDomain.encodeUncompressed(peerPoint))

    /** What the peer must send: *our* public point, MACed with *its* confirmation key. */
    fun expectedConfirmation(isProver: Boolean, ownPoint: ECPoint): ByteArray =
        MatterCrypto.hmacSha256(if (isProver) kcb else kca, EcDomain.encodeUncompressed(ownPoint))

    fun verifyConfirmation(isProver: Boolean, ownPoint: ECPoint, peerConfirmation: ByteArray): Boolean =
        expectedConfirmation(isProver, ownPoint).contentEquals(peerConfirmation)
}

/**
 * Commissioner side (prover): masks its ephemeral share with M and derives w0/w1 from the passcode,
 * which also lets it authenticate the device with no stored verifier.
 */
class Spake2pProver(
    private val context: ByteArray,
    private val proverIdentity: ByteArray = ByteArray(0),
    private val verifierIdentity: ByteArray = ByteArray(0),
    /** Ephemeral scalar; supplying one mirrors the reference's `TestSetFE` seam in vector tests. */
    xScalar: BigInteger? = null,
) {
    private val x: BigInteger = xScalar ?: EcDomain.randomScalar()
    private var w0: BigInteger? = null
    private var w1: BigInteger? = null

    fun setPasscode(passcode: Int, salt: ByteArray, iterations: Int) {
        val (w0v, w1v) = Spake2p.weightsFor(passcode, salt, iterations)
        w0 = w0v
        w1 = w1v
    }

    fun setWeights(w0: BigInteger, w1: BigInteger) {
        this.w0 = w0
        this.w1 = w1
    }

    /** pA = x*G + w0*M. */
    fun publicValue(): ECPoint {
        val w0v = checkNotNull(w0) { "passcode weights must be set before computing pA" }
        return EcDomain.add(EcDomain.baseMultiply(x), EcDomain.multiply(Spake2p.pointM, w0v))
    }

    fun publicValueBytes(): ByteArray = EcDomain.encodeUncompressed(publicValue())

    /**
     * Processes the device's pB: `Z = x*(pB - w0*N)`, `V = w1*(pB - w0*N)`.
     *
     * @return the session keys and our confirmation value cA = HMAC_Kca(pB).
     */
    fun processPeer(pB: ByteArray): Pair<DerivedKeys, ByteArray> {
        val w0v = checkNotNull(w0) { "passcode weights must be set" }
        val w1v = checkNotNull(w1) { "passcode weights must be set" }
        val peer = EcDomain.decodeUncompressed(pB)
        val unmasked = EcDomain.subtract(peer, EcDomain.multiply(Spake2p.pointN, w0v))
        // P-256 has cofactor 1, so the SDK's `PointCofactorMul` of each point is an identity and is not paid for.
        val z = EcDomain.multiply(unmasked, x)
        val v = EcDomain.multiply(unmasked, w1v)
        val keys = Spake2p.deriveKeys(context, proverIdentity, verifierIdentity, publicValue(), peer, z, v, w0v)
        return keys to keys.confirmation(isProver = true, peerPoint = peer)
    }
}
