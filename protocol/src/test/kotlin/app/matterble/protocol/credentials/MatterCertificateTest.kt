package app.matterble.protocol.credentials

import app.matterble.protocol.crypto.MatterEcdsa
import app.matterble.protocol.hexToBytes
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.ByteArrayInputStream
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

/**
 * Certificates this app did not mint.
 *
 * The two fixtures below are the device attestation chain a Leviton D315S switch handed out over Bluetooth while
 * this repository was being tested against a bench device; openssl parsed both, so both are valid DER. They are
 * here because our own simulated device is manufactured with [MatterCertificates], which means every credential
 * test in this tree reads back bytes its own writer produced - and the writer once ordered a `TBSCertificate` as
 * issuer, subject, validity, an order X.509 does not use. Nothing in the tree noticed until a real device's
 * certificate arrived: reading it that way hands the validity window to `X500Name`, which fails inside BouncyCastle
 * with `unknown object in getInstance: org.bouncycastle.asn1.ASN1UTCTime` and ends commissioning at attestation.
 *
 * They are also the only input here that exercises the reader against a stranger's encoding choices: a DAC whose
 * subject holds a padded common name, an authority key identifier carried as a key identifier rather than a name,
 * and a `notAfter` of 9999 written as a GeneralizedTime next to a `notBefore` written as a UTCTime.
 */
class MatterCertificateTest {

    @Test
    fun `a real device's DAC names vendor and product and no fabric`() {
        val dac = MatterCertificates.parse(LEVITON_DAC_DER)
        assertEquals(0x109B, dac.vendorId)
        assertEquals(0x1011, dac.productId)
        assertNull(dac.nodeId, "a DAC is manufactured before any fabric exists, so it names no node")
        assertNull(dac.fabricId)
        assertFalse(dac.isCertificateAuthority, "the DAC is the chain's leaf")
        assertTrue(dac.issuerName.toString().contains("Leviton D315S PAI"), dac.issuerName.toString())
        assertEquals(65, dac.publicKey.size, "a P-256 subject key is an uncompressed point")
        assertEquals(0x04, dac.publicKey[0].toInt() and 0xFF)
    }

    @Test
    fun `a real device's PAI chains by key identifier and stays valid until 9999`() {
        val pai = MatterCertificates.parse(LEVITON_PAI_DER)
        assertEquals("Leviton D315S PAI", pai.commonName)
        assertEquals(0x109B, pai.vendorId)
        assertEquals(0x1011, pai.productId)
        assertTrue(pai.isCertificateAuthority, "a PAI signs DACs, so Matter's data model makes it a CA")
        assertTrue(pai.issuerName.toString().contains("Leviton PAA"), pai.issuerName.toString())
        assertEquals(
            "0696441340d6ba8a7c9856221ea19088051abcdf",
            pai.subjectKeyId?.joinToString("") { "%02x".format(it) },
            "extensions are read from the tag-3 wrapper of a certificate this app did not write",
        )
        assertEquals(1624890223L, pai.notBeforeEpochSeconds, "notBefore is a UTCTime")
        assertEquals(
            MatterCertificates.VALID_UNTIL_EPOCH_SECONDS,
            pai.notAfterEpochSeconds,
            "notAfter is 9999-12-31 as a GeneralizedTime: the same no-expiry sentinel this app mints with",
        )
        val now = System.currentTimeMillis() / 1000
        assertTrue(
            pai.notBeforeEpochSeconds != null && pai.notAfterEpochSeconds != null &&
                now in pai.notBeforeEpochSeconds..pai.notAfterEpochSeconds,
            "and that window has to cover now",
        )
    }

    @Test
    fun `the PAI's key is what signs the DAC the device presented`() {
        val pai = MatterCertificates.parse(LEVITON_PAI_DER)
        assertTrue(
            MatterCertificates.verifySignedByParent(LEVITON_DAC_DER, pai),
            "the chain a commissioner is expected to walk, verified against a signature this app did not make",
        )
        assertFalse(
            MatterCertificates.verifySignedByParent(LEVITON_PAI_DER, pai),
            "the PAI is signed by the vendor's authority, not by itself",
        )
    }

    @Test
    fun `the certificates this app mints are readable by a reader that has never seen this app`() {
        val der = MatterCertificates.mintRoot(MatterEcdsa.generatePrivateKey(), rootKeyId = 0x22L, fabricId = 0x1L)
        val parsed = MatterCertificates.parse(der)
        val platform = CertificateFactory.getInstance("X.509")
            .generateCertificate(ByteArrayInputStream(der)) as X509Certificate
        assertEquals(parsed.serial, platform.serialNumber)
        val mintedFrom = parsed.notBeforeEpochSeconds ?: error("a minted certificate always carries a window")
        val mintedUntil = parsed.notAfterEpochSeconds ?: error("a minted certificate always carries a window")
        assertEquals(
            mintedFrom,
            platform.notBefore.toInstant().epochSecond,
            "an independent reader finds the validity window where X.509 puts it; a writer that names the two " +
                "parties before it leaves this certificate holding a subject where a date belongs",
        )
        assertEquals(mintedUntil, platform.notAfter.toInstant().epochSecond)
        assertEquals(
            Int.MAX_VALUE,
            platform.basicConstraints,
            "a root has to read as a CA to whoever parses it - absent would be -1, a leaf would be 0",
        )
    }

    @Test
    fun `the root this app mints names the fabric it is`() {
        val fabricId = 0x2906C908D115D362uL.toLong()
        val der = MatterCertificates.mintRoot(
            MatterEcdsa.generatePrivateKey(),
            rootKeyId = 0x22L,
            fabricId = fabricId,
        )
        val parsed = MatterCertificates.parse(der)
        assertEquals(
            0x22L,
            parsed.rootCertificateId,
            "a root is classified by the attributes its subject names, and the device reads that classification " +
                "before it reads anything else about the certificate",
        )
        assertEquals(
            fabricId,
            parsed.fabricId,
            "the reference implementation's own roots carry a fabric id in the subject; a root that omits it is a " +
                "shape that implementation does not produce, and the bench answered one with InvalidCommand",
        )
        assertEquals(
            parsed.subjectName,
            parsed.issuerName,
            "a self-signed root is its own issuer and ValidateChipRCAC compares the two names as written",
        )
    }

    private companion object {
        /** `chip-cert`-shaped DER as presented by the bench switch's `ReadCertTypeResponse`. */
        val LEVITON_DAC_DER: ByteArray = (
            "308201e330820188a0030201020208245a74d9c87a35b6300a06082a8648ce3d0403023048311a301806035504030c11"
            + "4c657669746f6e2044333135532050414931143012060a2b0601040182a27c02010c043130394231143012060a2b0601"
            + "040182a27c02020c04313031313020170d3231303632383134323334335a180f39393939313233313233353935395a30"
            + "423114301206035504030c0b4d6174746572204441432031143012060a2b0601040182a27c02010c0431303942311430"
            + "12060a2b0601040182a27c02020c04313031313059301306072a8648ce3d020106082a8648ce3d030107034200046e9a"
            + "c6179622b7e7857c29a8d86a26f0c888cb6ee533af6fa74d119e766c8f6eea4b0e2e8edc2c2ceaf867d248e56ed1cfb1"
            + "2645c07fad497df4383130d490fba360305e300c0603551d130101ff04023000300e0603551d0f0101ff040403020780"
            + "301d0603551d0e04160414186f2e78b026852da81d02aa0d31b703f9ae3a34301f0603551d2304183016801406964413"
            + "40d6ba8a7c9856221ea19088051abcdf300a06082a8648ce3d0403020349003046022100a1cdde0102ea4620ff4f8a93"
            + "8750a1a15f39d7bd4144b1f835b4c883ea8196da022100e190037184f8fff3ae875c0ac26a02052498751aba0d0f79bf"
            + "44eb392317e899"
        ).hexToBytes()

        /** The same device's `CertificateChainResponse`: the authority that signed that DAC. */
        val LEVITON_PAI_DER: ByteArray = (
            "308201d330820178a003020102020842b5454bb64441e9300a06082a8648ce3d040302302c3114301206035504030c0b"
            + "4c657669746f6e2050414131143012060a2b0601040182a27c02010c04313039423020170d3231303632383134323334"
            + "335a180f39393939313233313233353935395a3048311a301806035504030c114c657669746f6e204433313553205041"
            + "4931143012060a2b0601040182a27c02010c043130394231143012060a2b0601040182a27c02020c0431303131305930"
            + "1306072a8648ce3d020106082a8648ce3d0301070342000457bf396bdf663493e904e976c09e472ad437e74dde535821"
            + "15dd9757dd31d5d1393af5e00490370acffa69c67521eb0112be0e54cd8310b597c3299ef8996498a366306430120603"
            + "551d130101ff040830060101ff020100300e0603551d0f0101ff040403020106301d0603551d0e041604140696441340"
            + "d6ba8a7c9856221ea19088051abcdf301f0603551d230418301680148e95b1c0b6105193db41b66bef434e2c38a27a67"
            + "300a06082a8648ce3d0403020349003046022100ceb8eba5f2ac2981656599344220c54c1a7548df21a2bfcbe9065832"
            + "47713a25022100c5a5674605e8ecee2a0789575e1969fb3a123244958cb24041a267290c4b293d"
        ).hexToBytes()
    }
}
