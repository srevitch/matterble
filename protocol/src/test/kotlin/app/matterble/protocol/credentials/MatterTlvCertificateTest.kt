package app.matterble.protocol.credentials

import app.matterble.protocol.MatterException
import app.matterble.protocol.crypto.MatterCrypto
import app.matterble.protocol.crypto.MatterEcdsa
import app.matterble.protocol.hexToBytes
import org.bouncycastle.asn1.ASN1Encoding
import org.bouncycastle.asn1.ASN1Sequence
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.math.BigInteger

/**
 * Tests for [MatterTlvCertificate].
 *
 * The three `sTestCert_*` byte arrays are the SDK's own certificate vectors, transcribed from
 * `src/credentials/tests/CHIPCert_test_vectors.cpp` in the reference checkout: a root and a node certificate in
 * *both* encodings (the SDK ships each certificate's DER twin, which is the form it was generated in and signed
 * in), plus the intermediate CA whose key signs the node. They pin this codec against bytes it did not write:
 * the TLV arrays decode correctly, the DER re-encoding the device performs reproduces the DER twins byte for
 * byte, and the pinned signatures verify over that re-encoding - which is the device's own signature domain
 * (`CHIPCertToX509.cpp:674-688`).
 */
class MatterTlvCertificateTest {

    @Test
    fun `the reference SDK's own TLV root decodes to the fields its DER twin prints`() {
        val decoded = MatterTlvCertificate.decodeTlv(ROOT01_TLV)
        val der = MatterCertificates.parse(ROOT01_DER)
        assertEquals(BigInteger("534C458273623514", 16), decoded.serial)
        assertEquals(der.serial, decoded.serial)
        assertEquals(0xCACACACA00000001uL.toLong(), decoded.rootCertificateId)
        assertNull(decoded.fabricId, "this 2020-era vector root names no fabric - the SDK later re-vectored to roots that do")
        assertEquals(der.notBeforeEpochSeconds, decoded.notBeforeEpochSeconds, "the 32-bit Matter epoch must read back as the DER date it converts from")
        assertEquals(der.notAfterEpochSeconds, decoded.notAfterEpochSeconds)
        assertEquals(1602771823L, decoded.notBeforeEpochSeconds, "2020-10-15 14:23:43Z, epoch seconds")
        assertTrue(decoded.isCertificateAuthority)
        assertEquals(0x60, decoded.keyUsageBits, "keyCertSign|cRLSign, CHIPCert.h:153-154")
        assertArrayEquals(decoded.subjectKeyIdentifier, der.subjectKeyId)
        assertArrayEquals(decoded.authorityKeyIdentifier, der.subjectKeyId, "a self-signed vector root carries AKID = SKID")
        assertArrayEquals(decoded.publicKey, der.publicKey)
        assertEquals(64, decoded.signature?.size)
    }

    @Test
    fun `the reference form re-encodes to the exact DER it was converted from`() {
        // The device hashes this re-encoding to verify the signature (CHIPCertToX509.cpp:674-688), so a codec
        // whose re-encoding drifts by one byte from the DER the certificate was signed in is a codec whose
        // certificates the device rejects. Both vectors pin that: the root (BasicConstraints, KeyUsage, SKID,
        // AKID) and the node certificate (an IsCA-false BasicConstraints, KeyUsage, an ExtendedKeyUsage array,
        // SKID, AKID - and DN ids rendered padded, which EncodeToASN1 demands, CHIPCert.cpp:863-874).
        assertArrayEquals(tbsOfDer(ROOT01_DER), MatterTlvCertificate.toBeSignedDer(MatterTlvCertificate.decodeTlv(ROOT01_TLV)))
        assertArrayEquals(tbsOfDer(NODE01_DER), MatterTlvCertificate.toBeSignedDer(MatterTlvCertificate.decodeTlv(NODE01_TLV)))
    }

    @Test
    fun `the pinned signatures verify over the DER re-encoding`() {
        val root = MatterTlvCertificate.decodeTlv(ROOT01_TLV)
        assertTrue(
            MatterEcdsa.verify(root.publicKey, MatterTlvCertificate.toBeSignedDer(root), root.signature!!),
            "a self-signed SDK root must verify against its own key over the re-encoded TBS",
        )
        val node = MatterTlvCertificate.decodeTlv(NODE01_TLV)
        val ica = MatterTlvCertificate.decodeTlv(ICA01_TLV)
        assertTrue(
            MatterEcdsa.verify(ica.publicKey, MatterTlvCertificate.toBeSignedDer(node), node.signature!!),
            "the chain a commissioner is expected to walk, against a signature this app did not make",
        )
    }

    @Test
    fun `a minted root survives the encode-decode trip unchanged`() {
        val key = MatterEcdsa.generatePrivateKey()
        val publicKey = MatterEcdsa.publicKeyOf(key)
        val fields = MatterTlvCertificate.TlvCertFields(
            serial = BigInteger("C0FFEE42", 16),
            issuer = listOf(
                MatterTlvCertificate.TlvDnEntry.rcacId(0xCACACACA0000000AuL.toLong()),
                MatterTlvCertificate.TlvDnEntry.fabricId(0xFABFAB000000000AuL.toLong()),
            ),
            subject = listOf(
                MatterTlvCertificate.TlvDnEntry.rcacId(0xCACACACA0000000AuL.toLong()),
                MatterTlvCertificate.TlvDnEntry.fabricId(0xFABFAB000000000AuL.toLong()),
            ),
            notBeforeEpochSeconds = MatterCertificates.VALID_FROM_EPOCH_SECONDS,
            notAfterEpochSeconds = MatterCertificates.VALID_UNTIL_EPOCH_SECONDS,
            publicKey = publicKey,
            keyUsageBits = 0x60,
            basicConstraints = MatterTlvCertificate.TlvBasicConstraints(isCertificateAuthority = true),
        )
        val decoded = MatterTlvCertificate.decodeTlv(MatterTlvCertificate.encodeTlv(fields, key))
        assertEquals(fields.serial, decoded.serial)
        assertEquals(fields.issuer, decoded.issuer)
        assertEquals(fields.subject, decoded.subject)
        assertEquals(fields.notBeforeEpochSeconds, decoded.notBeforeEpochSeconds, "NotBefore at the Matter epoch reads back as 2000-01-01, whatever the X.509 rendering does with it (CHIPCert.cpp:1041-1056)")
        assertEquals(fields.notAfterEpochSeconds, decoded.notAfterEpochSeconds, "the no-expiry sentinel round-trips through the wire value 0")
        assertArrayEquals(fields.publicKey, decoded.publicKey)
        assertEquals(true, decoded.isCertificateAuthority)
        assertNull(decoded.pathLengthConstraint, "the SDK's own roots carry no pathLen")
        assertEquals(0x60, decoded.keyUsageBits)
        assertArrayEquals(
            MatterCrypto.sha256(publicKey).copyOfRange(0, 20), decoded.subjectKeyIdentifier,
            "an absent SKID is computed the way the SDK generator computes it (CHIPCert.cpp:1495-1502)",
        )
        assertArrayEquals(
            decoded.subjectKeyIdentifier, decoded.authorityKeyIdentifier,
            "a self-signed root must carry AKID = SKID (CHIPCert.cpp:1885-1976)",
        )
        assertTrue(
            MatterEcdsa.verify(publicKey, MatterTlvCertificate.toBeSignedDer(decoded), decoded.signature!!),
            "the produced root verifies against its own issuer key - it is its own issuer",
        )
    }

    @Test
    fun `a minted leaf with a common name and vendor ids survives the trip unchanged`() {
        val rootKey = MatterEcdsa.generatePrivateKey()
        val rootPublicKey = MatterEcdsa.publicKeyOf(rootKey)
        val leafKey = MatterEcdsa.generatePrivateKey()
        val fields = MatterTlvCertificate.TlvCertFields(
            serial = BigInteger("123456789ABCDEF01234", 16),
            issuer = listOf(
                MatterTlvCertificate.TlvDnEntry.commonName("matterble test PAI"),
                MatterTlvCertificate.TlvDnEntry.organization("matterble"),
            ),
            subject = listOf(
                MatterTlvCertificate.TlvDnEntry.commonName("matterble test DAC"),
                MatterTlvCertificate.TlvDnEntry.vendorId(0x109B),
                MatterTlvCertificate.TlvDnEntry.productId(0x1011),
            ),
            notBeforeEpochSeconds = 1602771823L,
            notAfterEpochSeconds = MatterCertificates.VALID_UNTIL_EPOCH_SECONDS,
            publicKey = MatterEcdsa.publicKeyOf(leafKey),
            // A digitalSignature-only leaf and a BC the DER minter would skip entirely.
            keyUsageBits = 0x01,
        )
        val issuerKeyId = MatterCrypto.sha256(rootPublicKey).copyOfRange(0, 20)
        val decoded = MatterTlvCertificate.decodeTlv(MatterTlvCertificate.encodeTlv(fields, rootKey, issuerKeyId))
        assertEquals(fields.issuer, decoded.issuer, "DN order and string values survive untouched")
        assertEquals(fields.subject, decoded.subject)
        assertEquals(0x109B, decoded.vendorId)
        assertEquals(0x1011, decoded.productId)
        assertEquals("matterble test DAC", decoded.commonName)
        assertArrayEquals(issuerKeyId, decoded.authorityKeyIdentifier, "the leaf chains by the root's key id")
        assertNull(decoded.basicConstraints, "a leaf without a BasicConstraints extension stays without one")
        assertEquals(0x01, decoded.keyUsageBits)
        assertTrue(
            MatterEcdsa.verify(rootPublicKey, MatterTlvCertificate.toBeSignedDer(decoded), decoded.signature!!),
            "the produced leaf verifies against its issuer's key over the canonical TBS",
        )
    }

    @Test
    fun `the TLV form is strictly smaller than the DER this app mints for identical fields`() {
        val mint = mintRootAndLeaf()
        assertTrue(
            mint.tlvRoot.size < mint.derRoot.size,
            "root: TLV ${mint.tlvRoot.size} vs DER ${mint.derRoot.size} - the DER is MatterCertificates.mintRoot output, the TLV its re-encoding under identical fields",
        )
        assertTrue(
            mint.tlvLeaf.size < mint.derLeaf.size,
            "leaf: TLV ${mint.tlvLeaf.size} vs DER ${mint.derLeaf.size} - same certificate, smaller envelope",
        )
    }

    @Test
    fun `parseAuto routes by form and rejects garbage`() {
        val fromDer = MatterCertificates.parseAuto(ROOT01_DER)
        val fromTlv = MatterCertificates.parseAuto(ROOT01_TLV)
        assertEquals(fromDer.serial, fromTlv.serial)
        assertEquals(fromDer.rootCertificateId, fromTlv.rootCertificateId)
        assertArrayEquals(fromDer.publicKey, fromTlv.publicKey)
        assertEquals(fromDer.notBeforeEpochSeconds, fromTlv.notBeforeEpochSeconds)
        assertArrayEquals(fromDer.subjectKeyId, fromTlv.subjectKeyId)
        assertEquals(
            MatterCertificates.parse(ROOT01_DER).serial,
            fromDer.serial,
            "a 0x30 prefix routes to the DER parser, unchanged",
        )
        assertThrows(MatterException::class.java, { MatterCertificates.parseAuto(byteArrayOf(0xDE.toByte(), 0xAD.toByte(), 0xBE.toByte(), 0xEF.toByte())) },
            "bytes that are neither structure nor TLV are a refusal, not a crash")
        assertThrows(
            MatterException::class.java,
            { MatterTlvCertificate.decodeTlv(ByteArray(MatterTlvCertificate.MAX_CERTIFICATE_TLV_BYTES + 1)) },
            "the 400 bound is enforced before parsing, as it is on the device",
        )
    }

    @Test
    fun `the DER form of a TLV-minted certificate reads back through the DER parser`() {
        val rootKey = MatterEcdsa.generatePrivateKey()
        val fields = MatterTlvCertificate.TlvCertFields(
            serial = BigInteger(1, MatterCrypto.randomBytes(8)),
            issuer = listOf(MatterTlvCertificate.TlvDnEntry.rcacId(0x1L), MatterTlvCertificate.TlvDnEntry.fabricId(0x2L)),
            subject = listOf(MatterTlvCertificate.TlvDnEntry.rcacId(0x1L), MatterTlvCertificate.TlvDnEntry.fabricId(0x2L)),
            notBeforeEpochSeconds = 1602771823L,
            notAfterEpochSeconds = MatterCertificates.VALID_UNTIL_EPOCH_SECONDS,
            publicKey = MatterEcdsa.publicKeyOf(rootKey),
            keyUsageBits = 0x60,
            basicConstraints = MatterTlvCertificate.TlvBasicConstraints(isCertificateAuthority = true),
        )
        val der = MatterTlvCertificate.encodeDer(fields, rootKey)
        val parsed = MatterCertificates.parse(der)
        assertEquals(fields.serial, parsed.serial)
        assertEquals(0x1L, parsed.rootCertificateId)
        assertTrue(parsed.isCertificateAuthority)
        assertTrue(MatterCertificates.verifySignedByParent(der, parsed), "a DER certificate signed over the canonical TBS verifies through the module's own chain check")
    }

    /** Mint one root and one NOC, each as DER through the existing [MatterCertificates] path and as TLV through the transcode. */
    private fun mintRootAndLeaf(): Minted {
        val rootKey = MatterEcdsa.generatePrivateKey()
        val leafKey = MatterEcdsa.generatePrivateKey()
        val rootDer = MatterCertificates.mintRoot(rootKey, rootKeyId = 0xCACACACA0000000AuL.toLong(), fabricId = 0xFABFAB000000000AuL.toLong())
        val leafDer = MatterCertificates.mintLeafCertificate(
            issuerCertificate = rootDer,
            issuerPrivateKey = rootKey,
            subjectPublicKey = MatterEcdsa.publicKeyOf(leafKey),
            subject = listOf(
                MatterCertificates.OID_MATTER_NODE_ID to 0xDEDEDEDE00010001uL.toLong(),
                MatterCertificates.OID_MATTER_FABRIC_ID to 0xFABFAB000000000AuL.toLong(),
            ),
        )
        return Minted(
            derRoot = rootDer,
            derLeaf = leafDer,
            tlvRoot = MatterTlvCertificate.encodeTlv(rootDer, rootKey),
            tlvLeaf = MatterTlvCertificate.encodeTlv(leafDer, rootKey),
        )
    }

    private class Minted(val derRoot: ByteArray, val derLeaf: ByteArray, val tlvRoot: ByteArray, val tlvLeaf: ByteArray)

    private companion object {
        fun tbsOfDer(der: ByteArray): ByteArray =
            ASN1Sequence.getInstance(ASN1Sequence.getInstance(der).getObjectAt(0)).getEncoded(ASN1Encoding.DER)

        val ROOT01_TLV = (
            "15300108534c4582736235142402013703271401000000cacacaca182604ef171b2726056eb5b94c3706271401000000cacacaca1824070124080130"
            + "0941043b88460ec9687a5d0f3b4b3b13fcd299c2f6d5051d003ee49c9924cf98f4f780eb20fd37c8d358347f5f87d08c3213e540af11bab9137e4935"
            + "4f0c5b6343de63370a3501290118240260300414cc1308af82cfee505eb23b57bfe86a311665535f300514cc1308af82cfee505eb23b57bfe86a3116"
            + "65535f18300b40f7f0092690494e46c8b1c5cbd1a5085e1e65d4360f98e96c4e8e495dc5e216d0bfa23d8f57470d89fddaf03f0464b0ae8e1f956d6f"
            + "67a31124385824689780a918"
        ).hexToBytes()

        val ROOT01_DER = (
            "3082019e30820143a0030201020208534c458273623514300a06082a8648ce3d04030230223120301e060a2b0601040182a27c01040c104341434143"
            + "4143413030303030303031301e170d3230313031353134323334335a170d3430313031353134323334325a30223120301e060a2b0601040182a27c01"
            + "040c10434143414341434130303030303030313059301306072a8648ce3d020106082a8648ce3d030107034200043b88460ec9687a5d0f3b4b3b13fc"
            + "d299c2f6d5051d003ee49c9924cf98f4f780eb20fd37c8d358347f5f87d08c3213e540af11bab9137e49354f0c5b6343de63a3633061300f0603551d"
            + "130101ff040530030101ff300e0603551d0f0101ff040403020106301d0603551d0e04160414cc1308af82cfee505eb23b57bfe86a311665535f301f"
            + "0603551d23041830168014cc1308af82cfee505eb23b57bfe86a311665535f300a06082a8648ce3d0403020349003046022100f7f0092690494e46c8"
            + "b1c5cbd1a5085e1e65d4360f98e96c4e8e495dc5e216d0022100bfa23d8f57470d89fddaf03f0464b0ae8e1f956d6f67a31124385824689780a9"
        ).hexToBytes()

        val ICA01_TLV = (
            "1530010869d86a8d80fc8f5d2402013703271401000000cacacaca182604ef171b2726056eb5b94c3706271303000000cacacaca1824070124080130"
            + "0941045f94f57e0b13c9cfcf96dfe1fce7888d564cc209c55c4508e44dcf16ba2e09662f9eecf19f40b0e88a0b2815da9ee10a3a177c251f434f5b0f"
            + "263ce7de6278c6370a3501290118240260300414440cc69231c4cb5b37942426f81bbe24b7ef345c300514cc1308af82cfee505eb23b57bfe86a3116"
            + "65535f18300b40adb85b5d68cbfd36140d8c9d129014c45fa7ca191f34d9af241db71736e60f44199bc07c7f795bed81a2e77dc5342576f6a0d14198"
            + "f46b910749427c2eed659c18"
        ).hexToBytes()

        val NODE01_TLV = (
            "1530010818e969ba0e089e232402013703271303000000cacacaca182604ef171b2726056eb5b94c3706271101000100dededede27151d0000000000"
            + "b0fa1824070124080130094104bcf6580d2d71e14416651f7c311b5efcf9aec0a8c10af80927844c240f51a8eb23fa0744138887ac1e73cb72a054b6"
            + "a0db0622aa807071016313b1596c8552cf370a3501280118240201360304020401183004146967c912f8a3e689556f899b65d76f53fa65c7b6300514"
            + "440cc69231c4cb5b37942426f81bbe24b7ef345c18300b40ce6ef393cbbc94f80ee290cb3c3d373335bab95907734d99d384a62a373b8484e1d41a04"
            + "c3140faa19e8a2b99b0c61e33c27ea913973e45b5bc6e39c270dac5318"
        ).hexToBytes()

        val NODE01_DER = (
            "308201e130820186a003020102020818e969ba0e089e23300a06082a8648ce3d04030230223120301e060a2b0601040182a27c01030c104341434143"
            + "4143413030303030303033301e170d3230313031353134323334335a170d3430313031353134323334325a30443120301e060a2b0601040182a27c01"
            + "010c10444544454445444530303031303030313120301e060a2b0601040182a27c01050c10464142303030303030303030303031443059301306072a"
            + "8648ce3d020106082a8648ce3d03010703420004bcf6580d2d71e14416651f7c311b5efcf9aec0a8c10af80927844c240f51a8eb23fa0744138887ac"
            + "1e73cb72a054b6a0db0622aa807071016313b1596c8552cfa38183308180300c0603551d130101ff04023000300e0603551d0f0101ff040403020780"
            + "30200603551d250101ff0416301406082b0601050507030206082b06010505070301301d0603551d0e041604146967c912f8a3e689556f899b65d76f"
            + "53fa65c7b6301f0603551d23041830168014440cc69231c4cb5b37942426f81bbe24b7ef345c300a06082a8648ce3d0403020349003046022100ce6e"
            + "f393cbbc94f80ee290cb3c3d373335bab95907734d99d384a62a373b8484022100e1d41a04c3140faa19e8a2b99b0c61e33c27ea913973e45b5bc6e3"
            + "9c270dac53"
        ).hexToBytes()


    }
}
