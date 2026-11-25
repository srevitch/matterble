package app.matterble.protocol.crypto

import org.bouncycastle.math.ec.ECPoint
import java.math.BigInteger

/**
 * Device side (verifier): masks with N and knows w0/w1 - a real device stores `w1s`, never the
 * passcode itself.
 *
 * This half of the schedule lives in the test source set because production only ever plays the prover:
 * `PaseCommissioner` builds a [Spake2pProver], and the 97-byte verifier a commissioning window is handed is
 * [Spake2p.verifier], a different shape again. What remains for it here is to drive a device's side of a
 * handshake — `Spake2pTest`, the RFC vectors, and the simulated device.
 */
class Spake2pVerifier(
    private val context: ByteArray,
    private val w0: BigInteger,
    private val w1: BigInteger,
    private val proverIdentity: ByteArray = ByteArray(0),
    private val verifierIdentity: ByteArray = ByteArray(0),
    /** Ephemeral scalar; supplying one mirrors the reference's `TestSetFE` seam in vector tests. */
    yScalar: BigInteger? = null,
) {
    private val y: BigInteger = yScalar ?: EcDomain.randomScalar()

    /** L = w1*G, the value provisioned into the device's commissioning window. */
    val l: ECPoint get() = EcDomain.baseMultiply(w1)

    /** pB = y*G + w0*N. */
    fun publicValue(): ECPoint = EcDomain.add(EcDomain.baseMultiply(y), EcDomain.multiply(Spake2p.pointN, w0))

    fun publicValueBytes(): ByteArray = EcDomain.encodeUncompressed(publicValue())

    /**
     * Processes the commissioner's pA: `Z = y*(pA - w0*M)`, `V = y*L`.
     *
     * @return the session keys and the device's confirmation value cB = HMAC_Kcb(pA).
     */
    fun processPeer(pA: ByteArray): Pair<DerivedKeys, ByteArray> {
        val peer = EcDomain.decodeUncompressed(pA)
        val unmasked = EcDomain.subtract(peer, EcDomain.multiply(Spake2p.pointM, w0))
        // P-256 has cofactor 1, so the SDK's `PointCofactorMul` of each point is an identity and is not paid for.
        val z = EcDomain.multiply(unmasked, y)
        val v = EcDomain.multiply(l, y)
        val keys = Spake2p.deriveKeys(context, proverIdentity, verifierIdentity, peer, publicValue(), z, v, w0)
        return keys to keys.confirmation(isProver = false, peerPoint = peer)
    }
}
