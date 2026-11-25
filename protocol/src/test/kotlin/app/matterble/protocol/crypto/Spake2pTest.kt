package app.matterble.protocol.crypto

import app.matterble.protocol.hexToBytes
import app.matterble.protocol.toHex
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.math.BigInteger

/**
 * SPAKE2+ per the Matter profile: the little-endian-passcode PBKDF2 weight derivation, the
 * transcript-keyed key schedule and mutual confirmation in both directions. The PBKDF2 vector is
 * cross-checked against an independent `hashlib.pbkdf2_hmac("sha256", ...)` computation.
 */
class Spake2pTest {
    @Test
    fun `passcode bytes are the little endian encoding of the pin`() {
        assertArrayEquals("87d61200".hexToBytes(), Spake2p.passcodeBytes(1234567)) // 0x12D687
        assertArrayEquals("00226400".hexToBytes(), Spake2p.passcodeBytes(0x00642200))
    }

    @Test
    fun `pbkdf2 weight derivation matches an independent vector`() {
        val salt = "9dcaa4bbd4b52f49bdf7b004665c8a89".hexToBytes()
        // hashlib.pbkdf2_hmac("sha256", (1234567).to_bytes(4, "little"), salt, 1000, 80)
        val expected = (
            "556f76e530dddac2e54f66f6c553ee286de36fabbe98cd5f16428b7d1865b1a5" +
                "828f8977bb8ec24cb6e0bfb6c508ba074b988cf50d2ee7273484f42f08d5af40" +
                "2e5c147813a9b5aacfe7e41cff5b9c6a"
            )
        assertArrayEquals(expected.hexToBytes(), Spake2p.computeWs(1234567, salt, 1000))
        // A second vector at a different iteration count and passcode.
        val expected2 = (
            "6deaa183c3f9f97f6b5fc060352676ce3970a5de3d20231e17f6b61df741bd7b" +
                "5b3e0e3e277afddb03470eea9d8d0c7dad8a8be750f5ba77835d835ea860ed04" +
                "4074fdc59f3497c9186697398eb9433f"
            )
        assertArrayEquals(expected2.hexToBytes(), Spake2p.computeWs(9023342, salt, 2000))
    }

    @Test
    fun `weights are each half of the pbkdf2 output reduced modulo the curve order`() {
        val salt = "9dcaa4bbd4b52f49bdf7b004665c8a89".hexToBytes()
        val ws = Spake2p.computeWs(1234567, salt, 1000)
        val (w0, w1) = Spake2p.weightsFromWs(ws)
        val order = EcDomain.n
        assertEquals(BigInteger(1, ws.copyOfRange(0, 40)).mod(order), w0)
        assertEquals(BigInteger(1, ws.copyOfRange(40, 80)).mod(order), w1)
        assertTrue(w0.signum() > 0 && w0 < order)
        assertTrue(w1.signum() >= 0 && w1 < order)
        // w0 genuinely exceeds the group order before reduction, so the mod is observable.
        assertTrue(BigInteger(1, ws.copyOfRange(0, 40)) > order)
        // The verifier value a device stores is the w1s half - the raw second 40 bytes of the PBKDF2 output, not
        // the reduced scalar - so it is pinned against the independent vector rather than through a helper that
        // only ever existed to hand it over.
        assertArrayEquals(
            ("b6e0bfb6c508ba074b988cf50d2ee7273484f42f08d5af402e5c147813a9b5aa" + "cfe7e41cff5b9c6a").hexToBytes(),
            ws.copyOfRange(40, 80),
        )
        assertEquals(Spake2p.weightsFor(1234567, salt, 1000), w0 to w1)
        assertThrows(IllegalArgumentException::class.java) { Spake2p.weightsFromWs(ByteArray(79)) }
    }

    /** Runs one handshake at prover and verifier, returning what each side derived. */
    private class Handshake(passcodeForProver: Int, salt: ByteArray, iterations: Int, context: ByteArray) {
        val prover = Spake2pProver(context).apply { setPasscode(passcodeForProver, salt, iterations) }
        val verifier: Spake2pVerifier
        val proverKeys: DerivedKeys
        val proverConfirmation: ByteArray
        val verifierKeys: DerivedKeys
        val verifierConfirmation: ByteArray

        init {
            // The device derives its weights from the *same* parameters - a real device stores w1s,
            // the test keeps the full pair to drive Spake2pVerifier.
            val (w0, w1) = Spake2p.weightsFromWs(Spake2p.computeWs(1234567, salt, iterations))
            verifier = Spake2pVerifier(context, w0, w1)
            val pB = verifier.publicValueBytes()
            val pA = prover.publicValueBytes()
            val (keysP, cA) = prover.processPeer(pB)
            proverKeys = keysP
            proverConfirmation = cA
            val (keysV, cB) = verifier.processPeer(pA)
            verifierKeys = keysV
            verifierConfirmation = cB
        }
    }

    @Test
    fun `prover and verifier derive identical keys and confirm each other`() {
        val salt = ByteArray(16) { (it + 1).toByte() }
        val context = Spake2p.context("PBKDFParamRequest".toByteArray(), "PBKDFParamResponse".toByteArray())
        val run = Handshake(1234567, salt, 1000, context)

        // Direction keys and the attestation challenge must match bit for bit.
        assertArrayEquals(run.proverKeys.i2r, run.verifierKeys.i2r)
        assertArrayEquals(run.proverKeys.r2i, run.verifierKeys.r2i)
        assertArrayEquals(run.proverKeys.attestationChallenge, run.verifierKeys.attestationChallenge)
        assertArrayEquals(run.proverKeys.kca, run.verifierKeys.kca)
        assertArrayEquals(run.proverKeys.kcb, run.verifierKeys.kcb)
        assertEquals(16, run.proverKeys.i2r.size)
        assertFalse(run.proverKeys.i2r.contentEquals(run.proverKeys.r2i), "direction keys must differ")

        // Each side must accept the other's confirmation value: cB keyed with K_cb over pA is
        // verified by the prover, and cA keyed with K_ca over pB by the verifier.
        assertTrue(
            run.proverKeys.verifyConfirmation(isProver = true, ownPoint = run.prover.publicValue(), peerConfirmation = run.verifierConfirmation),
        )
        assertTrue(
            run.verifierKeys.verifyConfirmation(isProver = false, ownPoint = run.verifier.publicValue(), peerConfirmation = run.proverConfirmation),
        )
        // And reject the *wrong* confirmation key direction.
        assertFalse(
            run.proverKeys.verifyConfirmation(isProver = true, ownPoint = run.prover.publicValue(), peerConfirmation = run.proverConfirmation),
        )
    }

    @Test
    fun `a wrong passcode breaks key agreement in both observable places`() {
        val salt = ByteArray(16) { (it + 1).toByte() }
        val context = Spake2p.context("req".toByteArray(), "resp".toByteArray())
        // Prover with the wrong pin, verifier with the right one.
        val prover = Spake2pProver(context).apply { setPasscode(9876543, salt, 1000) }
        val (w0, w1) = Spake2p.weightsFromWs(Spake2p.computeWs(1234567, salt, 1000))
        val verifier = Spake2pVerifier(context, w0, w1)

        val (keysP, cA) = prover.processPeer(verifier.publicValueBytes())
        val (keysV, cB) = verifier.processPeer(prover.publicValueBytes())
        // The prover's derived keys disagree with the device's, and its check of cB fails:
        assertFalse(keysP.i2r.contentEquals(keysV.i2r))
        assertFalse(
            keysP.verifyConfirmation(isProver = true, ownPoint = prover.publicValue(), peerConfirmation = cB),
            "prover must reject the device confirmation under a wrong passcode",
        )
        // Symmetrically the device rejects the prover's confirmation, which is how a real device
        // reports PASE failures with StatusReport 0x0001.
        assertFalse(
            keysV.verifyConfirmation(isProver = false, ownPoint = verifier.publicValue(), peerConfirmation = cA),
            "verifier must reject the prover confirmation under a wrong passcode",
        )
    }

    @Test
    fun `the transcript context binds the pbkdf parameter messages`() {
        val salt = ByteArray(16) { 7 }
        val request = "request-bytes".toByteArray()
        val context = Spake2p.context(request, "response-v1".toByteArray())
        val other = Spake2p.context(request, "response-v2".toByteArray())
        val run = Handshake(1234567, salt, 1000, context)
        // Re-running the prover under a context whose PBKDF response bytes differ yields different
        // keys even for the same ephemeral-free transcript shape.
        val prover2 = Spake2pProver(other).apply { setPasscode(1234567, salt, 1000) }
        val (keys2, _) = prover2.processPeer(run.verifier.publicValueBytes())
        assertNotEquals(run.proverKeys.i2r.toHex(), keys2.i2r.toHex())
        // The context itself is SHA-256 over the fixed SDK string and the two verbatim payloads.
        assertEquals(
            MatterCrypto.sha256(
                Spake2p.CONTEXT.toByteArray(Charsets.US_ASCII),
                request,
                "response-v1".toByteArray(),
            ).toHex(),
            context.toHex(),
        )
        assertEquals(32, context.size)
    }

    @Test
    fun `curve blinding points match the specification constants`() {
        // kSpake2p_M and kSpake2p_N from the Matter spec, as uncompressed P-256 points.
        assertEquals(65, Spake2p.M.size)
        assertEquals(65, Spake2p.N.size)
        assertEquals(0x04, Spake2p.M[0].toInt())
        assertEquals("886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f", Spake2p.M.copyOfRange(1, 33).toHex())
        assertEquals("d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49", Spake2p.N.copyOfRange(1, 33).toHex())
        assertTrue(Spake2p.pointM.isValid)
        assertTrue(Spake2p.pointN.isValid)
    }

    @Test
    fun `hkdf and ccm primitives match test vectors`() {
        // RFC 5869 test case 1 for HKDF-SHA256.
        val ikm = "0b".repeat(22).hexToBytes()
        val salt = "000102030405060708090a0b0c".hexToBytes()
        val info = "f0f1f2f3f4f5f6f7f8f9".hexToBytes()
        assertArrayEquals(
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865".hexToBytes(),
            MatterCrypto.hkdfSha256(ikm, salt, info, 42),
        )
        // AES-CCM* round trip with a 16-byte key and 13-byte nonce, and a tag that notices flips.
        val key = ByteArray(16) { it.toByte() }
        val nonce = ByteArray(13) { (it * 3).toByte() }
        val aad = byteArrayOf(1, 2, 3)
        val plain = "matter".toByteArray()
        val ct = MatterCrypto.ccmEncrypt(key, nonce, aad, plain)
        assertEquals(plain.size + MatterCrypto.CCM_TAG_LENGTH, ct.size)
        assertArrayEquals(plain, MatterCrypto.ccmDecrypt(key, nonce, aad, ct))
        assertEquals(null, MatterCrypto.ccmDecrypt(key, nonce, byteArrayOf(9, 2, 3), ct))
    }
}
