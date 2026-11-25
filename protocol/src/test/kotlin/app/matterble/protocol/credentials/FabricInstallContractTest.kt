package app.matterble.protocol.credentials

import app.matterble.protocol.crypto.MatterCrypto
import app.matterble.protocol.crypto.MatterEcdsa
import org.bouncycastle.asn1.x509.Certificate
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.math.BigInteger

/**
 * The contract the device enforces on the certificates this app installs, asserted against the mint the commissioning
 * flow actually sends. The rig is deliberately absent from these assertions: a rig that decodes a chain with the same
 * codec that minted it can only ever confirm that this build agrees with itself. The device that refused one of these
 * installs with `NOCResponse{StatusCode = 3}` and no debug text was refusing a leaf that claimed no extended key
 * usage: the install context asks for one, and the answer the NOC response table has for that is a bare 3.
 *
 * Every rule here is quoted from the reference implementation's receiving side, not from the commissioning guide:
 * `ValidateChipRCAC` (`CHIPCert.cpp:1116-1141`) for what a root must look like, `ChipDN::EncodeToASN1`
 * (`CHIPCert.cpp:852-881`) for what a device rebuilds before it believes a signature, and the widths
 * `kChip64bitAttrUTF8Length`/`kChip32bitAttrUTF8Length` (`CHIPCert.h:51-52`) for how wide each attribute is.
 */
class FabricInstallContractTest {

    @Test
    fun `the TLV form survives a device's re-encode of the bytes that were signed`() {
        // A device does not verify a signature over the TLV it received. It rebuilds the signed DER from those fields
        // (`ChipDN::EncodeToASN1` and its neighbours) and verifies over the rebuild, so the encoder's job is not to be
        // self-consistent but to be canonical: any certificate this app mints has to survive
        // encode -> decode -> re-encode byte for byte, or the signature the device computes covers different bytes
        // than the one that was made. That is what landed as kInvalidNOC on the bench: the rebuild measured four
        // bytes longer than the signed original, two of them in the subject and two in the issuer.
        val mint = mint()
        for ((label, der) in listOf("root" to mint.rootDer, "NOC" to mint.nocDer)) {
            val wire = MatterTlvCertificate.encodeTlv(der, mint.rootKey)
            val rebuilt = MatterTlvCertificate.toBeSignedDer(MatterTlvCertificate.decodeTlv(wire))
            assertArrayEquals(
                signedBytesOf(der),
                rebuilt,
                "the $label's signed bytes are not what a device rebuilds from the TLV this app sends",
            )
        }
    }

    @Test
    fun `a minted distinguished name carries each id at the width its attribute type has`() {
        // The width belongs to the attribute type, not to the number: EncodeToASN1 writes 64-bit Matter ids at
        // sixteen hex digits and the CASE tag at eight (CHIPCert.h:51-52), so an id with a leading zero digit cannot
        // be written in the digits it happens to need. The fabric id here starts with 0x0 and the node id is the one
        // the bench unit asked to be given (00000000001849E8, TEST-DEVICE.md), ten digits shorter than canonical: the
        // mint that refused to pad signed bytes no device rebuilt, and this install could never have succeeded.
        val mint = mint(fabricId = 0x0FABFAB00000001uL.toLong())
        val widths = mint.numericAttributeWidths(mint.rootDer) + mint.numericAttributeWidths(mint.nocDer)
        assertTrue(widths.isNotEmpty(), "the minted names carry no Matter attributes to measure")
        for ((tag, written) in widths) {
            assertEquals(
                MatterTlvCertificate.DnTag.hexWidth(tag),
                written,
                "DN attribute tag $tag was written at $written digits; a device re-renders it at " +
                    "${MatterTlvCertificate.DnTag.hexWidth(tag)} before verifying a signature over it",
            )
        }
    }

    @Test
    fun `a serial whose leading bit is set survives the form this app sends it in`() {
        // Half of all minted serials have the top bit of their first byte set, which is the one shape where DER and
        // "the bytes of a positive integer" part company: the encoding carries a leading zero byte. The pinned
        // reference vectors all have a clear top bit (0x53…), so nothing in this build's tests covered the other half.
        val issuerKey = MatterEcdsa.generatePrivateKey()
        val issuerKeyId = MatterCrypto.sha256(MatterEcdsa.publicKeyOf(issuerKey)).copyOfRange(0, 20)
        for (serial in SERIALS) {
            val fields = MatterTlvCertificate.TlvCertFields(
                serial = serial,
                issuer = listOf(MatterTlvCertificate.TlvDnEntry.commonName("matterble contract root")),
                subject = listOf(
                    MatterTlvCertificate.TlvDnEntry.nodeId(NODE_ID),
                    MatterTlvCertificate.TlvDnEntry.fabricId(FABRIC_ID),
                ),
                notBeforeEpochSeconds = MatterCertificates.VALID_FROM_EPOCH_SECONDS,
                notAfterEpochSeconds = MatterCertificates.VALID_UNTIL_EPOCH_SECONDS,
                publicKey = MatterEcdsa.publicKeyOf(MatterEcdsa.generatePrivateKey()),
                keyUsageBits = 0x01,
            )
            val decoded = MatterTlvCertificate.decodeTlv(MatterTlvCertificate.encodeTlv(fields, issuerKey, issuerKeyId))
            assertArrayEquals(
                MatterTlvCertificate.toBeSignedDer(decoded),
                MatterTlvCertificate.toBeSignedDer(
                    MatterTlvCertificate.decodeTlv(MatterTlvCertificate.encodeTlv(decoded, issuerKey, issuerKeyId)),
                ),
                "serial 0x${serial.toString(16)} (${serial.bitLength()} bits) does not survive a second trip through " +
                    "the form this app sends it in",
            )
            assertTrue(
                MatterEcdsa.verify(
                    MatterEcdsa.publicKeyOf(issuerKey),
                    MatterTlvCertificate.toBeSignedDer(decoded),
                    decoded.signature ?: ByteArray(0),
                ),
                "serial 0x${serial.toString(16)} was signed over bytes a device cannot rebuild from the TLV",
            )
        }
    }

    @Test
    fun `the root this app installs satisfies the device's own root validator`() {
        // ValidateChipRCAC is the receiving check on AddTrustedRootCertificate, and every condition below is one of
        // its VerifyOrReturnError lines: subject name equals issuer name, SKID equals AKID, CA flag set, path length
        // absent or at most 1, keyCertSign set, and the self-signature verifiable.
        val mint = mint()
        val root = MatterTlvCertificate.decodeTlv(MatterTlvCertificate.encodeTlv(mint.rootDer, mint.rootKey))
        assertEquals(root.subject, root.issuer, "a root must name itself as its issuer (CHIPCert.cpp:1131)")
        assertNotNull(root.subjectKeyIdentifier, "a root with no SKID cannot be chained to (CHIPCert.cpp:1133)")
        assertArrayEquals(
            root.subjectKeyIdentifier,
            root.authorityKeyIdentifier,
            "a self-signed root's AKID must equal its own SKID, or ValidateChipRCAC answers wrong-cert-type " +
                "(CHIPCert.cpp:1133)",
        )
        assertTrue(root.isCertificateAuthority, "a root that does not assert CA is refused (CHIPCert.cpp:1135)")
        assertTrue(
            root.pathLengthConstraint == null || root.pathLengthConstraint!! <= 1,
            "a path length above 1 is refused outright (CHIPCert.cpp:1137)",
        )
        assertEquals(
            KEY_USAGE_KEY_CERT_SIGN,
            (root.keyUsageBits ?: 0) and KEY_USAGE_KEY_CERT_SIGN,
            "a root without keyCertSign cannot issue the leaf it expects to be verified (CHIPCert.cpp:1140)",
        )
        assertTrue(
            MatterEcdsa.verify(
                MatterCertificates.parse(mint.rootDer).publicKey,
                MatterTlvCertificate.toBeSignedDer(root),
                root.signature!!,
            ),
            "the root's own signature must verify over the bytes a device rebuilds (CHIPCert.cpp:1142)",
        )
    }

    @Test
    fun `the leaf this app installs claims the uses its install context asks for`() {
        // Adding a fabric validates the chain against a context requiring digitalSignature and the server-authentication
        // purpose (`FabricTable.cpp:344-345`). Neither question has a row in the NOC response table, so
        // `CHIP_ERROR_CERT_USAGE_NOT_ALLOWED` (`CHIPCert.cpp:302-309`) answers `InvalidNOC` with nothing attached: a
        // chain that verifies, signs, and names the right ids is still refused. This is the refusal the bench reported
        // for every chain content variant it tried, and the leaf was the one variant that never changed.
        val leaf = MatterCertificates.parse(mint().nocDer)
        assertEquals(
            KEY_USAGE_DIGITAL_SIGNATURE,
            (leaf.keyUsageBits ?: 0) and KEY_USAGE_DIGITAL_SIGNATURE,
            "a NOC claiming no digitalSignature fails the usage the install context requires (FabricTable.cpp:344)",
        )
        assertEquals(
            listOf(EKU_CLIENT_AUTH, EKU_SERVER_AUTH),
            leaf.extendedKeyUsages,
            "the leaf's extended key usages are not the pair the SDK's own generator writes, in its order " +
                "(`GenerateChipX509Cert.cpp:213-218`) - and a leaf naming none is refused as InvalidNOC",
        )
    }

    private class Minted(val rootKey: BigInteger, val rootDer: ByteArray, val nocDer: ByteArray) {

        /**
         * The digit count this build wrote for each numeric Matter attribute in a minted certificate's subject, read
         * out of the DER envelope itself rather than out of the writer's own model.
         */
        fun numericAttributeWidths(der: ByteArray): Map<Int, Int> {
            val name = Certificate.getInstance(der).tbsCertificate.subject
            return MATTER_DN_OIDS.mapNotNull { oid ->
                val tag = MatterTlvCertificate.DnTag.forOid(oid) ?: return@mapNotNull null
                val written = name.getRDNs(oid).firstOrNull()?.typesAndValues?.firstOrNull()
                    ?.value?.toString()?.trim('"') ?: return@mapNotNull null
                tag to written.length
            }.toMap()
        }
    }

    private fun mint(fabricId: Long = FABRIC_ID, nodeId: Long = NODE_ID): Minted {
        val rootKey = MatterEcdsa.generatePrivateKey()
        val rootDer = MatterCertificates.mintRoot(rootPrivateKey = rootKey, rootKeyId = RCAC_ID, fabricId = fabricId)
        val nocDer = MatterCertificates.mintLeafCertificate(
            issuerCertificate = rootDer,
            issuerPrivateKey = rootKey,
            subjectPublicKey = MatterEcdsa.publicKeyOf(MatterEcdsa.generatePrivateKey()),
            subject = listOf(
                MatterCertificates.OID_MATTER_NODE_ID to nodeId,
                MatterCertificates.OID_MATTER_FABRIC_ID to fabricId,
            ),
        )
        return Minted(rootKey, rootDer, nocDer)
    }

    /**
     * The certificate's own signed bytes, taken from the DER envelope with the platform reader rather than this
     * package's writer, so the comparison is against what was signed and not against this build's opinion of it.
     */
    private fun signedBytesOf(certificate: ByteArray): ByteArray =
        Certificate.getInstance(certificate).tbsCertificate.encoded

    private companion object {
        val RCAC_ID = 0xCACACACA00000001uL.toLong()
        val FABRIC_ID = 0xFABFAB00000001uL.toLong()
        /** The node id the bench unit asked for: leading zeros included, ten digits shorter than the canonical width. */
        val NODE_ID = 0x1849E8L

        /** `KeyUsageFlags::kKeyCertSign` (`CHIPCert.h:148-156`) — the same value as RFC 5280's bit 5, which is how the TLV field and the DER bit map agree. */
        const val KEY_USAGE_KEY_CERT_SIGN = 32

        /** `KeyUsageFlags::kDigitalSignature`, which the install context requires (`CHIPCert.h:146-156`). */
        const val KEY_USAGE_DIGITAL_SIGNATURE = 1

        /** The extended key usages, as OIDs: what a peer reads back from the installed certificate. */
        const val EKU_SERVER_AUTH = "1.3.6.1.5.5.7.3.1"
        const val EKU_CLIENT_AUTH = "1.3.6.1.5.5.7.3.2"

        /** The Matter id attributes this app mints into an operational certificate's name. */
        val MATTER_DN_OIDS = listOf(
            MatterCertificates.OID_MATTER_NODE_ID,
            MatterCertificates.OID_MATTER_RCAC_ID,
            MatterCertificates.OID_MATTER_FABRIC_ID,
        )

        /** Serials spanning both sides of the top bit and both encodable widths. */
        val SERIALS = listOf(
            BigInteger("C65A11F0", 16),
            BigInteger("0C65", 16),
            BigInteger("FF00A1B2C3D4E5F6", 16),
            BigInteger("7F", 16),
            BigInteger("80808080808080808080808080808080", 16),
        )
    }
}
