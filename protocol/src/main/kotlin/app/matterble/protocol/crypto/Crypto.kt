package app.matterble.protocol.crypto

import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.engines.AESEngine
import org.bouncycastle.crypto.macs.HMac
import org.bouncycastle.crypto.modes.CCMBlockCipher
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.asn1.x9.X9ECParameters
import org.bouncycastle.crypto.ec.CustomNamedCurves
import org.bouncycastle.crypto.params.ECDomainParameters
import org.bouncycastle.math.ec.ECPoint
import java.math.BigInteger

/**
 * Cryptographic primitives used by the Matter protocol: SHA-256, HKDF, HMAC, PBKDF2, AES-CCM* and
 * the P-256 point arithmetic SPAKE2+ needs.
 *
 * BouncyCastle is used through its lightweight API only - no JCE provider is registered - so the code
 * behaves identically on a JVM and on Android, and survives release-build minification.
 */
object MatterCrypto {

    /** Shared CSPRNG for session ids, exchange ids, nonces and scalars. */
    val random: java.security.SecureRandom = java.security.SecureRandom()
    /** [n] cryptographically random bytes, from the same CSPRNG that draws keys and nonces. */
    fun randomBytes(n: Int): ByteArray = ByteArray(n).also { random.nextBytes(it) }

    /**
     * A session or exchange id, which has to be non-zero because zero means "no session" to every receiver
     * (§4.11.2). Both secure-channel handshakes draw one this way, so the rejection loop lives once.
     */
    fun nonZeroSessionId(): Int {
        var value = 0
        while (value == 0) value = random.nextInt(0x8000)
        return value
    }

    fun sha256(vararg parts: ByteArray): ByteArray {
        val d = SHA256Digest()
        for (p in parts) d.update(p, 0, p.size)
        val out = ByteArray(d.digestSize)
        d.doFinal(out, 0)
        return out
    }

    fun hmacSha256(key: ByteArray, vararg parts: ByteArray): ByteArray {
        val mac = HMac(SHA256Digest())
        mac.init(KeyParameter(key))
        for (p in parts) mac.update(p, 0, p.size)
        val out = ByteArray(mac.macSize)
        mac.doFinal(out, 0)
        return out
    }

    fun pbkdf2HmacSha256(password: ByteArray, salt: ByteArray, iterations: Int, outputLength: Int): ByteArray {
        val derivator = org.bouncycastle.crypto.generators.PKCS5S2ParametersGenerator(SHA256Digest())
        derivator.init(password, salt, iterations)
        val params = derivator.generateDerivedParameters(outputLength * 8) as KeyParameter
        return params.key
    }

    /**
     * HKDF-SHA256 (RFC 5869). An empty or null salt is the RFC's zero-length salt, which derives an
     * all-zero hash-length key - Matter relies on this distinction, so it must not become "no salt".
     */
    fun hkdfSha256(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray {
        require(length <= 32 * 255) { "HKDF output too long: $length" }
        val prk = hmacSha256(salt, ikm)
        val out = ByteArray(length)
        var offset = 0
        var previous = ByteArray(0)
        var counter = 1
        while (offset < length) {
            val mac = HMac(SHA256Digest())
            mac.init(KeyParameter(prk))
            mac.update(previous, 0, previous.size)
            mac.update(info, 0, info.size)
            mac.update(counter.toByte())
            val block = ByteArray(mac.macSize)
            mac.doFinal(block, 0)
            val take = minOf(block.size, length - offset)
            System.arraycopy(block, 0, out, offset, take)
            previous = block
            offset += take
            counter++
        }
        return out
    }

    fun hkdfSha256(ikm: ByteArray, salt: ByteArray, info: String, length: Int): ByteArray =
        hkdfSha256(ikm, salt, info.toByteArray(Charsets.UTF_8), length)

    const val CCM_TAG_LENGTH = 16

    /**
     * AES-CCM* as Matter uses it: 13-byte nonce, 16-byte tag appended after the ciphertext,
     * additional authenticated data authenticated but not encrypted.
     *
     * BouncyCastle's `CCMBlockCipher` implements RFC 3610 CCM. The `CCM*` variant only differs for
     * payload lengths 0 and 1, and every Matter message carries at least a 2-byte TLV payload
     * except standalone acks, which have no payload to encrypt in either variant.
     */
    fun ccmEncrypt(key: ByteArray, nonce: ByteArray, aad: ByteArray, plaintext: ByteArray): ByteArray {
        val cipher = CCMBlockCipher.newInstance(AESEngine.newInstance())
        cipher.init(true, AEADParameters(KeyParameter(key), CCM_TAG_LENGTH * 8, nonce, aad))
        val out = ByteArray(cipher.getOutputSize(plaintext.size))
        val written = cipher.processBytes(plaintext, 0, plaintext.size, out, 0)
        cipher.doFinal(out, written)
        return out
    }

    /** @return the plaintext, or null when the MIC does not verify. */
    fun ccmDecrypt(key: ByteArray, nonce: ByteArray, aad: ByteArray, ciphertextWithTag: ByteArray): ByteArray? {
        val cipher = CCMBlockCipher.newInstance(AESEngine.newInstance())
        cipher.init(false, AEADParameters(KeyParameter(key), CCM_TAG_LENGTH * 8, nonce, aad))
        val out = ByteArray(cipher.getOutputSize(ciphertextWithTag.size))
        return try {
            val written = cipher.processBytes(ciphertextWithTag, 0, ciphertextWithTag.size, out, 0)
            // CCM verifies the MIC in doFinal and may emit the plaintext there: the true
            // length is what processBytes *plus* doFinal report.
            val total = written + cipher.doFinal(out, written)
            out.copyOf(total)
        } catch (_: org.bouncycastle.crypto.InvalidCipherTextException) {
            null
        }
    }
}

/**
 * secp256r1 (P-256) curve arithmetic for SPAKE2+. Matter uses the Bluetooth SIG assigned curve and
 * the fixed M/N blinding points from the Matter specification.
 */
object EcDomain {
    private val x9: X9ECParameters = CustomNamedCurves.getByName("secp256r1")

    /** The curve's own parameter set: what BouncyCastle's signer and verifier constructors ask for. */
    val parameters: X9ECParameters = x9
    val curve = x9.curve
    val g: ECPoint = x9.g.normalize()
    val n: BigInteger = x9.n

    /** The same parameters in the shape BouncyCastle's signers take; the curve never varies in Matter. */
    val domain: ECDomainParameters = ECDomainParameters(curve, g, n, x9.h)
    const val CoordinateLength = 32
    const val UncompressedLength = 65
    const val CompressedLength = 33


    /** Uniform scalar in `[1, n-1]`, drawn by rejection sampling over the group's own bit width. */
    fun randomScalar(): BigInteger {
        while (true) {
            val candidate = BigInteger(n.bitLength(), MatterCrypto.random)
            if (candidate.signum() > 0 && candidate < n) return candidate
        }
    }

    fun decodeUncompressed(bytes: ByteArray): ECPoint {
        require(bytes.size == UncompressedLength && bytes[0].toInt() == 0x04) {
            "expected a 65-byte uncompressed P-256 point, got ${bytes.size} bytes"
        }
        val point = curve.decodePoint(bytes)
            ?: throw IllegalArgumentException("P-256 point could not be decoded")
        require(!point.isInfinity) { "P-256 point is the point at infinity" }
        require(point.isValid) { "P-256 point is not on the curve" }
        return point.normalize()
    }

    fun encodeUncompressed(point: ECPoint): ByteArray =
        point.normalize().getEncoded(false)

    fun multiply(point: ECPoint, scalar: BigInteger): ECPoint = point.multiply(scalar).normalize()

    fun baseMultiply(scalar: BigInteger): ECPoint = g.multiply(scalar).normalize()

    fun add(a: ECPoint, b: ECPoint): ECPoint = a.add(b).normalize()

    fun subtract(a: ECPoint, b: ECPoint): ECPoint = a.add(b.negate()).normalize()

    fun scalarFromBigEndian(bytes: ByteArray): BigInteger = BigInteger(1, bytes).mod(n)

    fun bigEndian(scalar: BigInteger, length: Int = CoordinateLength): ByteArray {
        val raw = scalar.mod(n).toByteArray()
        val out = ByteArray(length)
        val src = if (raw.size > length) raw.copyOfRange(raw.size - length, raw.size) else raw
        System.arraycopy(src, 0, out, length - src.size, src.size)
        return out
    }
}
