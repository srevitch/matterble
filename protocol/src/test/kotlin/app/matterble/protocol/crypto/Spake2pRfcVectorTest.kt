package app.matterble.protocol.crypto

import app.matterble.protocol.hexToBytes
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.math.BigInteger

/**
 * The reference implementation's own end-to-end SPAKE2+ vector, transcribed from
 * `src/crypto/tests/SPAKE2P_RFC_test_vectors.h` (`chiptest_e4836c3b50dd_test_vector_32`) and driven
 * through [Spake2pProver]/[Spake2pVerifier] with the vector's ephemeral scalars. Those vectors were
 * produced by the SDK's SPAKE2+ code, so agreeing with them means agreeing with the firmware family
 * this app commissions - which a self-generated round trip never proves, because both halves would
 * share the same wrong transcript (the transcript hash is exactly what this test pins: identities,
 * then M, N, X, Y, Z, V, w0, all raw, and `L` conspicuously absent).
 */
class Spake2pRfcVectorTest {
    @Test
    fun `the reference vector yields its points, keys and confirmation values`() {
        val context = "SPAKE2+-P256-SHA256-HKDF draft-01".toByteArray(Charsets.US_ASCII)
        val proverIdentity = "client".toByteArray(Charsets.US_ASCII)
        val verifierIdentity = ByteArray(0)
        val w0 = BigInteger("e6887cf9bdfb7579c69bf47928a84514b5e355ac034863f7ffaf4390e67d798c", 16)
        val w1 = BigInteger("24b5ae4abda868ec9336ffc3b78ee31c5755bef1759227ef5372ca139b94e512", 16)
        val x = BigInteger("ec82d9258337f61239c9cd68e8e532a3a6b83d12d2b1ca5d543f44def17dfb8d", 16)
        val y = BigInteger("eac3f7de4b198d5fe25c443c0cd4963807add767815dd02a6f0133b4bc2c9eb0", 16)
        val expectedL =
            "0495645cfb74df6e58f9748bb83a86620bab7c82e107f57d6870da8cbcb2ff9f7063a14b6402c62f99afcb9706a4d1a143273259fe76f1c605a3639745a92154b9".hexToBytes()
        val expectedX =
            "04230779960824076d3666a7418e4d433e2fa15b06176eabdd572f43a32ecc79a192b243d2624310a7356273b86e5fd9bd627d3ade762baeff1a320d4ad7a4e47f".hexToBytes()
        val expectedY =
            "044558642e71b616b248c9583bd6d7aa1b3952c6df6a9f7492a06035ca5d92522d84443de7aa20a59380fa4de6b7438d925dbfb7f1cfe60d79acf961ee33988c7d".hexToBytes()
        val expectedKe = "6989d8f9177ef7df67da437987f07255".hexToBytes()
        val expectedKca = "2f9e0bb669d2c22645bce34da04ac16a".hexToBytes()
        val expectedKcb = "eb7a35168759dd8e9ce44e4dc51277ce".hexToBytes()
        val expectedCa = "e1b9258807ba4750dae1d7f3c3c294f13dc4fa60cde346d5de7d200e2f8fd3fc".hexToBytes()
        val expectedCb = "b9c39dfa49c47757de778d9bedeaca2448b905be19a43b94ee24b770208135e3".hexToBytes()

        val prover = Spake2pProver(context, proverIdentity, verifierIdentity, xScalar = x).apply { setWeights(w0, w1) }
        // pA = x*G + w0*M: the prover blinds with M using the password scalar w0.
        assertArrayEquals(expectedX, prover.publicValueBytes())

        val verifier = Spake2pVerifier(context, w0, w1, proverIdentity, verifierIdentity, yScalar = y)
        // L = w1*G, the value a device would have stored in its commissioning window.
        assertArrayEquals(expectedL, EcDomain.encodeUncompressed(verifier.l))
        // pB = y*G + w0*N: the verifier blinds with N, also using w0 - not w1.
        assertArrayEquals(expectedY, verifier.publicValueBytes())

        val (verifierKeys, cb) = verifier.processPeer(prover.publicValueBytes())
        assertArrayEquals(expectedCb, cb)

        val (keys, ca) = prover.processPeer(verifier.publicValueBytes())
        assertArrayEquals(expectedCa, ca)
        assertArrayEquals(expectedKe, keys.sessionKeySeed)
        assertArrayEquals(expectedKca, keys.kca)
        assertArrayEquals(expectedKcb, keys.kcb)
        assertArrayEquals(keys.sessionKeySeed, verifierKeys.sessionKeySeed)

        // Each side must accept the other's confirmation value.
        assertTrue(
            keys.verifyConfirmation(isProver = true, ownPoint = prover.publicValue(), peerConfirmation = cb),
            "the device's confirmation must verify against our transcript",
        )
        assertTrue(
            verifierKeys.verifyConfirmation(isProver = false, ownPoint = verifier.publicValue(), peerConfirmation = ca),
            "our confirmation must verify against the device's transcript",
        )
    }
}
