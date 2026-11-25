package app.matterble.protocol.testdev

import app.matterble.protocol.ByteSink
import app.matterble.protocol.credentials.MatterCertificates
import app.matterble.protocol.crypto.MatterEcdsa
import org.bouncycastle.asn1.ASN1EncodableVector
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.DERBitString
import org.bouncycastle.asn1.DERNull
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.DERSet
import org.bouncycastle.asn1.DERTaggedObject
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x500.X500NameBuilder
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import java.math.BigInteger

/**
 * The device-attestation identity the simulated commissionee was manufactured with: a PAA-shaped root, the PAI that
 * vendor's authority issued from it, and the DAC whose private key signs this device's attestations.
 *
 * The certificates come from [MatterCertificates], so they carry the profile the protocol requires — X.509 v3,
 * P-256, `ecdsa-with-SHA256`, SKID/AKID chaining, DER inside the 400-byte `kMaxDERCertLength` these fields are
 * capped at — and the app's own reader is what proves it: the credential-profile test parses the chain back out of
 * the wire and chains it with `verifySignedByParent`. Two shapes are the minter's and are read by nothing on either
 * side of this fixture: a PAI is a CA in Matter's data model while this minter writes `IsCA=FALSE` for anything not
 * minted as a root, and an attestation certificate's DN carries the node and fabric attributes it does not use, set
 * to Matter's undefined value. The DNs that matter are right: a DAC's subject is `{VendorID, ProductID}` and a
 * PAI's carries the vendor, which is what the parsed fields report (`CHIPCert.cpp:1617-1618` maps those OIDs).
 */
class DeviceAttestationIdentity(
    val paiCertificate: ByteArray,
    val dacPrivateKey: BigInteger,
    val dacCertificate: ByteArray,
    /** What `AttestationResponse.AttestationElements` carries at tag 1 (§11.19.6). */
    val certificationDeclaration: ByteArray,
) {
    /** Which certificate `CertificateChainRequest` names; anything else has no attestation document. */
    fun certificateFor(type: Int): ByteArray = when (type) {
        CertificateChainTypes.DAC -> dacCertificate
        CertificateChainTypes.PAI -> paiCertificate
        else -> throw IllegalArgumentException("this device holds no attestation certificate of type $type")
    }

    /** `AttestationSignature`: ECDSA over the caller's bytes with the device's attestation key, in raw `r||s`. */
    fun sign(toBeSigned: ByteArray): ByteArray = MatterEcdsa.sign(dacPrivateKey, toBeSigned)

    companion object {
        /**
         * Mints a fresh identity. The keys are random and this fixture signs the certificates itself, which is the
         * position a development device is in: no authority above the PAA, and a commissioner with no PAA store —
         * like this app — has nothing to anchor the chain to in any case.
         */
        fun mint(
            vendorId: Int = DEFAULT_VENDOR_ID,
            productId: Int = DEFAULT_PRODUCT_ID,
            productName: String = "Simulated Lamp",
        ): DeviceAttestationIdentity {
            val paaKey = MatterEcdsa.generatePrivateKey()
            val paaCertificate = MatterCertificates.mintRoot(paaKey, rootKeyId = PAA_KEY_ID)
            val paiKey = MatterEcdsa.generatePrivateKey()
            val paiCertificate = MatterCertificates.mintLeafCertificate(
                issuerCertificate = paaCertificate,
                issuerPrivateKey = paaKey,
                subjectPublicKey = MatterEcdsa.publicKeyOf(paiKey),
                subject = listOf(MatterCertificates.OID_MATTER_VENDOR_ID to vendorId.toLong()),
            )
            val dacKey = MatterEcdsa.generatePrivateKey()
            val dacCertificate = MatterCertificates.mintLeafCertificate(
                issuerCertificate = paiCertificate,
                issuerPrivateKey = paiKey,
                subjectPublicKey = MatterEcdsa.publicKeyOf(dacKey),
                subject = listOf(
                    MatterCertificates.OID_MATTER_VENDOR_ID to vendorId.toLong(),
                    MatterCertificates.OID_MATTER_PRODUCT_ID to productId.toLong(),
                ),
                commonName = productName,
            )
            return DeviceAttestationIdentity(
                paiCertificate = paiCertificate,
                dacPrivateKey = dacKey,
                dacCertificate = dacCertificate,
                certificationDeclaration = certificationDeclaration(vendorId, productId),
            )
        }

        val DEFAULT_VENDOR_ID = 0x1234
        val DEFAULT_PRODUCT_ID = 0x8000

        /** The PAA's certificate id, a stable value so a fixture's chain looks the same in every test output. */
        private const val PAA_KEY_ID = 0x5041415F56310000L

        /**
     * The certification declaration, CBOR-encoded, written at the field numbers this tree's commissioner reads:
     * format version 1, vendor id 2, product ids 3, certification type 5 (`CertificationDeclaration.kt`'s
     * `CBOR_KEY_*`), which is DSP0020 Table 7.1's one-based numbering. The SDK's writer numbers the same fields one
     * lower (`CertificationDeclaration.cpp:52-60`: 0/1/2/8), so a declaration encoded to the C++ reads one field off
     * here; the device answers the reader it actually has, and the credential-profile test pins that agreement by
     * parsing this payload back with the app's own parser.
         *
         * What a shipping device sends is this payload base64url-encoded inside a PKCS#7 SignedData envelope with
         * detached content. This fixture stops at the CBOR, and the distinction is worth being precise about: the
         * signature that matters — the one the commissioner could check — covers these bytes as they travel inside
         * the attestation elements, and the envelope is the vendor's certification authority's contribution, which
         * this device's fixture has none of.
         */
        fun certificationDeclaration(vendorId: Int, productId: Int): ByteArray = ByteSink()
            .raw(cborMapHeader(5))
            .raw(cborUnsigned(1)).raw(cborUnsigned(FORMAT_VERSION))
            .raw(cborUnsigned(2)).raw(cborUnsigned(vendorId))
            .raw(cborUnsigned(3)).raw(cborArrayHeader(1) + cborUnsigned(productId))
            .raw(cborUnsigned(4)).raw(cborText(CERTIFICATE_ID))
            .raw(cborUnsigned(5)).raw(cborUnsigned(TEST_CERTIFICATION))
            .toByteArray()

        /** `FormatVersion` 0x30: the only revision this tree's encoder publishes. */
        private const val FORMAT_VERSION = 0x30

        /** The declaration's own identifier: required, and registered nowhere for a fixture. */
        private const val CERTIFICATE_ID = "FFF0.0000.0001"

        /** `CertificationType` 0: the VID/PID pair is certified for testing only — the honest claim for a fixture. */
        private const val TEST_CERTIFICATION = 0
    }
}

/** `CertificateChainTypeEnum`: which certificate `CertificateChainRequest` names. */
object CertificateChainTypes {
    const val DAC = 0x01
    const val PAI = 0x02
}

/**
 * A PKCS#10 request in DER — the way a Matter device asks for an operational certificate without revealing a key.
 *
 * Two details are Matter's rather than X.509's general practice. The subject names the new node with Matter's own
 * DN attributes: node id at `1.3.6.1.4.1.37244.1.1` and fabric id at `...1.5`, each sixteen uppercase hex digits,
 * the form `chip-cert gen-csr --subject-nid/--subject-fab-id` writes and `CHIPCert.cpp:1470-1512` reads back. And
 * the request is signed by the key being requested, over the DER of `certificationRequestInfo` alone — that is what
 * makes possession of the private half something the commissioner can be shown rather than told.
 */
object CertificationRequestBuilder {

    private val OID_EC_PUBLIC_KEY = ASN1ObjectIdentifier("1.2.840.10045.2.1")
    private val OID_SECP256R1 = ASN1ObjectIdentifier("1.2.840.10045.3.1.7")
    private val OID_ECDSA_WITH_SHA256 = ASN1ObjectIdentifier("1.2.840.10045.4.3.2")

    /** The request's DER, signed by [privateKey]; [subject] is the DN the device asks to be issued under. */
    fun build(subject: X500Name, privateKey: BigInteger): ByteArray {
        // Assembled as DER by hand because PKCS#10 declares `attributes [0] IMPLICIT Attributes`: BouncyCastle's
        // `CertificationRequestInfo` constructor writes a bare SET where the standard wants the tag, and its own
        // reader then wants the tag back - so the request has to be put together the way `chip-cert`'s does, with
        // an empty `[0]` present (`openssl req` emits `A0 00` for the same empty set).
        val requestInfo = DERSequence(
            ASN1EncodableVector().apply {
                add(ASN1Integer(0L))
                add(subject)
                add(
                    SubjectPublicKeyInfo(
                        AlgorithmIdentifier(OID_EC_PUBLIC_KEY, OID_SECP256R1),
                        DERBitString(MatterEcdsa.publicKeyOf(privateKey)),
                    ),
                )
                add(DERTaggedObject(false, 0, DERSet()))
            },
        )
        val signature = MatterEcdsa.rawToDer(MatterEcdsa.sign(privateKey, requestInfo.encoded))
        return DERSequence(
            ASN1EncodableVector().apply {
                add(requestInfo)
                add(AlgorithmIdentifier(OID_ECDSA_WITH_SHA256, DERNull.INSTANCE))
                add(DERBitString(signature))
            },
        ).encoded
    }

    /** The DN a device asks to be issued under: the node and fabric ids it expects to be given. */
    fun matterSubject(nodeId: Long, fabricId: Long): X500Name {
        val builder = X500NameBuilder()
        builder.addRDN(MatterCertificates.OID_MATTER_NODE_ID, MatterCertificates.hex64(nodeId))
        builder.addRDN(MatterCertificates.OID_MATTER_FABRIC_ID, MatterCertificates.hex64(fabricId))
        return builder.build()
    }
}

// ---- the CBOR subset a certification declaration needs ---------------------------------------------------------
//
// Canonical (shortest-form) encoding over major types 0 (unsigned) and 3 (text), which is all the declaration
// structure holds. Written here rather than taken from a library because the whole encoder is a dozen lines and the
// alternative is a dependency for one fixed structure.

private fun cborMapHeader(entries: Int): ByteArray = cborHead(0xA0, entries)

private fun cborArrayHeader(entries: Int): ByteArray = cborHead(0x80, entries)

private fun cborUnsigned(value: Int): ByteArray = cborHead(0x00, value)

private fun cborText(value: String): ByteArray =
    cborHead(0x60, value.toByteArray(Charsets.UTF_8).size) + value.toByteArray(Charsets.UTF_8)

private fun cborHead(major: Int, value: Int): ByteArray {
    val sink = ByteSink()
    when {
        value < 24 -> sink.u8(major or value)
        value <= 0xFF -> sink.u8(major or 24).u8(value)
        value <= 0xFFFF -> sink.u8(major or 25).be(value.toLong(), 2)
        else -> sink.u8(major or 26).be(value.toLong(), 4)
    }
    return sink.toByteArray()
}
