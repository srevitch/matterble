package app.matterble.protocol.credentials

import app.matterble.protocol.MatterException
import app.matterble.protocol.crypto.MatterCrypto
import app.matterble.protocol.crypto.MatterEcdsa
import app.matterble.protocol.tlv.TlvNode
import app.matterble.protocol.tlv.TlvTag
import app.matterble.protocol.tlv.TlvTags
import app.matterble.protocol.tlv.TlvType
import app.matterble.protocol.tlv.TlvWriter
import org.bouncycastle.asn1.ASN1BitString
import org.bouncycastle.asn1.ASN1Encoding
import org.bouncycastle.asn1.ASN1Encodable
import org.bouncycastle.asn1.ASN1EncodableVector
import org.bouncycastle.asn1.ASN1GeneralizedTime
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.ASN1String
import org.bouncycastle.asn1.ASN1TaggedObject
import org.bouncycastle.asn1.ASN1UTCTime
import org.bouncycastle.asn1.DERIA5String
import org.bouncycastle.asn1.DEROctetString
import org.bouncycastle.asn1.DERPrintableString
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.DERTaggedObject
import org.bouncycastle.asn1.DERBitString
import org.bouncycastle.asn1.DERUTF8String
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x500.X500NameBuilder
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.AuthorityKeyIdentifier
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.SubjectKeyIdentifier
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import java.math.BigInteger
import java.util.Date

/**
 * The Matter TLV certificate form: the same certificates [MatterCertificates] mints and reads as X.509 DER,
 * written in Matter's own TLV encoding.
 *
 * Why this exists at all: a device bounds the certificate it is handed. This tree's handlers compare the argument
 * of `AddNOC` and of `AddTrustedRootCertificate` against `kMaxCHIPCertLength` = 400 bytes
 * (`OperationalCredentialsCluster.cpp:466` and `:758`, both answered `InvalidCommand`; the bound is `CHIPCert.h:56`),
 * and a 440-byte root is refused on size alone even though the same content fits comfortably once the X.509
 * scaffolding is dropped: the TLV form replaces DER structure, textual DN values and algorithm identifiers with
 * context-tagged fields whose sizes the SDK itself pins. The two forms are encodings of one certificate -
 * `ConvertX509CertToChipCert`/`ConvertChipCertToX509Cert` round-trip them, and the device's import path converts
 * one to the other before validating either - so this file reuses the field model the DER parser produces rather
 * than inventing a second one.
 *
 * Where the bytes come from. The wire layout, tag for tag, is what this tree's converters write and read:
 *  - certificate = anonymous TLV *structure* holding context tags 1..11 in ascending order, signature last
 *    (`CHIPCertFromX509.cpp:427-552` writing, `CHIPCertToX509.cpp:485-638` reading);
 *  - serial number (tag 1) is a *byte string carrying the BER integer content octets verbatim* - the converter
 *    copies an INTEGER's value bytes without re-deriving them (`CHIPCertFromX509.cpp:457-459`), and the reader
 *    re-emits them as the DER INTEGER content as-is (`CHIPCertToX509.cpp:503-506`); the serial must still decode
 *    as a positive integer of at most 20 bytes (spec 6.4.5);
 *  - signature algorithm (2), public-key algorithm (7) and curve (8) are *written explicitly, never omitted as
 *    defaults* - the X.509 converter puts all three on the wire unconditionally (`CHIPCertFromX509.cpp:470,104,130`)
 *    and the reader requires them and rejects any other value (`CHIPCertToX509.cpp:513-516,90-100`). They carry the
 *    ASN.1 enum value, not an OID, and all three are `1` for the only trio the device accepts - ecdsa-with-SHA256,
 *    id-ecPublicKey, prime256v1. Enum values are assigned by the frozen OID table (`gen_asn1oid.py:83-181`);
 *  - validity (4,5) is *not* a date encoding: each end is an unsigned 32-bit count of seconds from the Matter
 *    epoch 2000-01-01T00:00:00Z (`CHIPCertFromX509.cpp:56-84`), and the X.509 sentinel 9999-12-31T23:59:59Z -
 *    [MatterCertificates.VALID_UNTIL_EPOCH_SECONDS], what this app mints - maps to value 0 and back
 *    (`CHIPCert.cpp:1035-1106`, `kNullCertTime = 0` at `CHIPCert.h:191`). The trap this asymmetry leaves
 *    (`CHIPCert.cpp:1050-1056`): NotBefore at Matter epoch *zero* is indistinguishable from the sentinel in the
 *    X.509 rendering, so a certificate minted with [MatterCertificates.VALID_FROM_EPOCH_SECONDS] re-renders as
 *    NotBefore 9999 and its TBS signature (below) no longer matches under this tree's scheme. A TLV-native reader
 *    that hashes the TLV numbers, in contrast, reads it as plain 2000-01-01. Both readings are documented here
 *    because the app's own default NotBefore sits exactly on the fault line; any NotBefore after the epoch avoids
 *    it, and the vectors the SDK ships use 2020-10-15.
 *  - distinguished names (3,6) are TLV *lists* of context-tagged attributes; the context tag number is the
 *    attribute type's ASN.1 enum value (`CHIPCert.cpp:744-772`), e.g. node id 17, RCAC id 20, fabric id 21,
 *    common name 1, organisation 7. Matter's numeric attributes travel as unsigned integers - the hex string is a
 *    DER-only rendering, so the TLV form neither pays for it nor can get its width wrong - and a PrintableString
 *    is signalled by the high bit of the tag number (`CHIPCert.cpp:756-758`);
 *  - the public key (9) is the raw X9.62 uncompressed point, 65 bytes - the DER BIT STRING payload minus its
 *    leading unused-bit byte (`CHIPCertFromX509.cpp:136-147`);
 *  - extensions (10) are a TLV *list* and the reader requires its presence (`CHIPCertToX509.cpp:416`); inside,
 *    BasicConstraints (1) is a structure whose IsCA boolean is *written even when false* and whose pathLen (2)
 *    appears only under a CA (`CHIPCertFromX509.cpp:296-311`), KeyUsage (2) is the unsigned bit value
 *    (`CHIPCert.h:148-156`: digitalSignature 0x01 … keyCertSign 0x20, cRLSign 0x40), ExtendedKeyUsage (3) an
 *    *array* of anonymous purpose ids, the key identifiers (4,5) 20-byte byte strings (`kKeyIdentifierLength`,
 *    `CHIPCert.h:50`, length enforced on conversion at `CHIPCertFromX509.cpp:213,232`), and any other extension
 *    rides as tag 6 holding its whole DER `Extension` (`CHIPCertFromX509.cpp:348-355`, decoded back verbatim at
 *    `CHIPCertToX509.cpp:296-340`);
 *  - the signature (11) is *raw* `r‖s`, 64 bytes ([MatterEcdsa]) - never DER-wrapped: the converters expand and
 *    collapse the DER form around it (`CHIPCertFromX509.cpp:396-425`, `CHIPCertToX509.cpp:442-468`).
 *
 * What the signature is made over. The device does not hash the TLV bytes. It decodes a TLV certificate,
 * *re-encodes the TBS portion to canonical DER* while reading, hashes that DER, and verifies the signature against
 * the hash (`CHIPCertToX509.cpp:674-688` feeding `VerifyCertSignature`, `CHIPCert.cpp:229-250`). The signature a
 * TLV certificate must therefore carry is the one over [toBeSignedDer] - the bytes a DER encoding of the same
 * fields signs - which is also why a DER certificate minted by [MatterCertificates] keeps verifying through this
 * file's transcode-and-resign path [encodeTlv] of raw DER. (Firmwares predating that change hashed the TLV
 * re-serialization instead; a signature made for those fails here and vice versa. [toBeSignedDer] is the single
 * function that defines the signing domain: hashing the tags-1-to-10 prefix [encodeTlv] writes is the other
 * scheme, and that is the whole lever if a bench unit ever answers `InvalidCommand` to a TLV certificate whose
 * fields are right. The SDK's own TLV test vectors - certificates it produced by converting DER and shipped in
 * `src/credentials/tests/CHIPCert_test_vectors.cpp` - carry DER-TBS signatures and are pinned by tests here.)
 * The canonical DER that implies is not freehand: DN numeric attributes re-encode as *padded* uppercase hex
 * UTF8Strings - sixteen digits for 64-bit ids, eight for the CASE tag (`CHIPCert.cpp:863-881`, widths
 * `CHIPCert.h:51-52`) - KeyUsage re-encodes as an RFC 5280 BIT STRING, BasicConstraints/KeyUsage/ExtendedKeyUsage
 * extensions are emitted critical while the key identifiers are not (`CHIPCertToX509.cpp:358-404`), times are
 * UTCTime below 2050 and GeneralizedTime at or above (`ASN1Time.cpp:120-131`, `ASN1Writer.cpp:267`), and extension
 * entries come out in the order the TLV carries them - which this file fixes at ascending tag number, the order
 * the SDK's own certificates use.
 *
 * TLV integer widths are the canonical minimal forms the SDK's writer emits, which is what
 * `app.matterble.protocol.tlv.TlvWriter` implements. The 400-byte ceiling is checked on the way out of
 * [encodeTlv] and on the way into [decodeTlv] - past the ceiling the device never reads the content at all.
 */
object MatterTlvCertificate {

    /** `kMaxCHIPCertLength` (`CHIPCert.h:56`): what `AddNOC`/`AddTrustedRootCertificate` bound their argument to. */
    const val MAX_CERTIFICATE_TLV_BYTES = 400

    /** Seconds from the Unix epoch to the Matter epoch 2000-01-01T00:00:00Z, the TLV form's own clock origin. */
    private const val CHIP_EPOCH_SECONDS = MatterCertificates.MATTER_EPOCH_SECONDS
    private const val UINT32_MAX = 0xFFFF_FFFFL

    // Certificate structure context tags (CHIPCert.h:75-85).
    private const val TAG_SERIAL = 1
    private const val TAG_SIG_ALGO = 2
    private const val TAG_ISSUER = 3
    private const val TAG_NOT_BEFORE = 4
    private const val TAG_NOT_AFTER = 5
    private const val TAG_SUBJECT = 6
    private const val TAG_PUB_KEY_ALGO = 7
    private const val TAG_CURVE = 8
    private const val TAG_PUBLIC_KEY = 9
    private const val TAG_EXTENSIONS = 10
    private const val TAG_SIGNATURE = 11

    // Extension context tags (CHIPCert.h:88-93) and BasicConstraints members (CHIPCert.h:96-98).
    private const val EXT_BASIC_CONSTRAINTS = 1
    private const val EXT_KEY_USAGE = 2
    private const val EXT_EXTENDED_KEY_USAGE = 3
    private const val EXT_SUBJECT_KEY_ID = 4
    private const val EXT_AUTHORITY_KEY_ID = 5
    private const val EXT_FUTURE = 6
    private const val BC_IS_CA = 1
    private const val BC_PATH_LEN = 2

    // Enum values carried by tags 2/7/8 and the key-purpose table (gen_asn1oid.py:94-153,170-181).
    private const val SIG_ALGO_ECDSA_SHA256 = 1L
    private const val PUB_KEY_ALGO_EC = 1L
    private const val CURVE_P256 = 1L
    private val KEY_PURPOSE_OIDS = mapOf(
        1 to "1.3.6.1.5.5.7.3.1", // serverAuth
        2 to "1.3.6.1.5.5.7.3.2", // clientAuth
        3 to "1.3.6.1.5.5.7.3.3", // codeSigning
        4 to "1.3.6.1.5.5.7.3.4", // emailProtection
        5 to "1.3.6.1.5.5.7.3.8", // timeStamping
        6 to "1.3.6.1.5.5.7.3.9", // ocspSigning
    )

    /**
     * DN attribute context tags - the ASN.1 attribute-type enum values the TLV tag derives from
     * (`gen_asn1oid.py:102-149`, applied at `CHIPCert.cpp:744-772`). Vendor id and product id (0x21, 0x22) are
     * the values the pre-1.2 SDK assigned and shipping attestation certificates carry - this tree's OID table no
     * longer lists them, and this codec keeps reading and writing them so device chains survive the transcode.
     */
    object DnTag {
        const val COMMON_NAME = 1
        const val SURNAME = 2
        const val SERIAL_NUMBER = 3
        const val COUNTRY_NAME = 4
        const val LOCALITY_NAME = 5
        const val STATE_OR_PROVINCE_NAME = 6
        const val ORGANIZATION_NAME = 7
        const val ORGANIZATIONAL_UNIT_NAME = 8
        const val TITLE = 9
        const val NAME = 10
        const val GIVEN_NAME = 11
        const val INITIALS = 12
        const val GENERATION_QUALIFIER = 13
        const val DN_QUALIFIER = 14
        const val PSEUDONYM = 15
        const val DOMAIN_COMPONENT = 16
        const val NODE_ID = 17
        const val FIRMWARE_SIGNING_ID = 18
        const val ICAC_ID = 19
        const val RCAC_ID = 20
        const val FABRIC_ID = 21
        const val CASE_AUTH_TAG = 22
        const val VID_VERIFICATION_SIGNER_ID = 23
        const val VENDOR_ID = 33
        const val PRODUCT_ID = 34

        /** The high bit of the tag number marks a PrintableString, not a UTF8String (`CHIPCert.cpp:756-758`). */
        const val PRINTABLE_FLAG = 0x80

        private val OIDS: Map<Int, String> = mapOf(
            COMMON_NAME to "2.5.4.3",
            SURNAME to "2.5.4.4",
            SERIAL_NUMBER to "2.5.4.5",
            COUNTRY_NAME to "2.5.4.6",
            LOCALITY_NAME to "2.5.4.7",
            STATE_OR_PROVINCE_NAME to "2.5.4.8",
            ORGANIZATION_NAME to "2.5.4.10",
            ORGANIZATIONAL_UNIT_NAME to "2.5.4.11",
            TITLE to "2.5.4.12",
            NAME to "2.5.4.41",
            GIVEN_NAME to "2.5.4.42",
            INITIALS to "2.5.4.43",
            GENERATION_QUALIFIER to "2.5.4.44",
            DN_QUALIFIER to "2.5.4.46",
            PSEUDONYM to "2.5.4.65",
            DOMAIN_COMPONENT to "0.9.2342.19200300.100.1.25",
            NODE_ID to "1.3.6.1.4.1.37244.1.1",
            FIRMWARE_SIGNING_ID to "1.3.6.1.4.1.37244.1.2",
            ICAC_ID to "1.3.6.1.4.1.37244.1.3",
            RCAC_ID to "1.3.6.1.4.1.37244.1.4",
            FABRIC_ID to "1.3.6.1.4.1.37244.1.5",
            CASE_AUTH_TAG to "1.3.6.1.4.1.37244.1.6",
            VID_VERIFICATION_SIGNER_ID to "1.3.6.1.4.1.37244.1.7",
            VENDOR_ID to "1.3.6.1.4.1.37244.2.1",
            PRODUCT_ID to "1.3.6.1.4.1.37244.2.2",
        )

        private val TAGS: Map<String, Int> = OIDS.entries.associate { (tag, oid) -> oid to tag }

        /** The OID the tag renders to in X.509 (`gen_asn1oid.py:102-149`). */
        fun oid(tag: Int): ASN1ObjectIdentifier =
            ASN1ObjectIdentifier(OIDS[tag] ?: throw MatterException("DN attribute tag $tag has no X.509 object identifier to render as"))

        /** Tag for an attribute-type OID, or null when the OID table never assigned it an enum value. */
        fun forOid(oid: ASN1ObjectIdentifier): Int? = TAGS[oid.id]

        /**
         * The hex width the SDK re-renders a numeric attribute to: 16 digits for the 64-bit ids, 8 for the 32-bit
         * CASE tag (`CHIPCert.cpp:863-881`, widths `CHIPCert.h:51-52`), and 4 for vendor/product ids, which the
         * pre-1.2 SDK defined as 16-bit attributes - the width the bench switch's own DAC carries (`109B`).
         */
        fun hexWidth(tag: Int): Int = when (tag) {
            CASE_AUTH_TAG -> 8
            VENDOR_ID, PRODUCT_ID -> 4
            else -> 16
        }

        /** Whether the attribute's DER rendering is a number (and its TLV rendering an unsigned integer). */
        fun isNumeric(tag: Int): Boolean = tag in NODE_ID..VID_VERIFICATION_SIGNER_ID || tag == VENDOR_ID || tag == PRODUCT_ID
    }

    /** A DN attribute value as the TLV form carries it (`CHIPCert.cpp:761-768`). */
    sealed class TlvDnValue {
        /**
         * A Matter numeric id - 64-bit ids, the 32-bit CASE tag, the legacy 16-bit vendor/product ids. The hex
         * width is fixed by the tag ([DnTag.hexWidth]); the TLV carries the number itself, so no digit count is paid.
         */
        data class Unsigned(val value: Long) : TlvDnValue()

        /** A name string; [printable] renders through the tag high bit, IA5 only for the domain component. */
        data class Text(val text: String, val printable: Boolean = false) : TlvDnValue()
    }

    /** One DN attribute. Order in a name list is preserved verbatim - the device re-encodes in list order. */
    data class TlvDnEntry(val tag: Int, val value: TlvDnValue) {
        companion object {
            fun nodeId(v: Long) = TlvDnEntry(DnTag.NODE_ID, TlvDnValue.Unsigned(v))
            fun fabricId(v: Long) = TlvDnEntry(DnTag.FABRIC_ID, TlvDnValue.Unsigned(v))
            fun rcacId(v: Long) = TlvDnEntry(DnTag.RCAC_ID, TlvDnValue.Unsigned(v))
            fun vendorId(v: Int) = TlvDnEntry(DnTag.VENDOR_ID, TlvDnValue.Unsigned(v.toLong() and 0xFFFF_FFFFL))
            fun productId(v: Int) = TlvDnEntry(DnTag.PRODUCT_ID, TlvDnValue.Unsigned(v.toLong() and 0xFFFF_FFFFL))
            fun commonName(v: String) = TlvDnEntry(DnTag.COMMON_NAME, TlvDnValue.Text(v))
            fun organization(v: String) = TlvDnEntry(DnTag.ORGANIZATION_NAME, TlvDnValue.Text(v))
        }
    }

    /** BasicConstraints as the TLV form carries it: IsCA always present inside the structure, pathLen only under a CA (spec 6.4.5). */
    data class TlvBasicConstraints(
        val isCertificateAuthority: Boolean,
        val pathLengthConstraint: Int? = null,
    )

    /**
     * A certificate's content, in the units [MatterCertificates.Parsed] reports, as this codec writes and reads
     * the TLV form. [signature] is filled on the way out of [decodeTlv] and ignored on the way into [encodeTlv],
     * which always signs afresh; it is raw `r‖s` exactly as tag 11 carries it.
     */
    data class TlvCertFields(
        /** Positive, at most 20 bytes of BER integer content (spec 6.4.5). */
        val serial: BigInteger,
        val issuer: List<TlvDnEntry>,
        val subject: List<TlvDnEntry>,
        /** Unix epoch seconds; [MatterCertificates.VALID_UNTIL_EPOCH_SECONDS] on either end means "no defined date" (the wire value 0). */
        val notBeforeEpochSeconds: Long,
        val notAfterEpochSeconds: Long,
        /** The 65-byte X9.62 uncompressed point. */
        val publicKey: ByteArray,
        /** RFC 5280 KeyUsage bits (`CHIPCert.h:148-156`), or null for no KeyUsage extension. */
        val keyUsageBits: Int? = null,
        /** Null for no BasicConstraints extension at all - the shape [MatterCertificates] uses for leaves. */
        val basicConstraints: TlvBasicConstraints? = null,
        /** Key-purpose enum values (`gen_asn1oid.py:170-181`), 1 = serverAuth and 2 = clientAuth; the leaves this app mints carry both, because installing a fabric requires the server-auth purpose. */
        val extendedKeyUsage: List<Int> = emptyList(),
        /** Computed as the first 20 bytes of SHA-256 over the subject key when absent, as the DER minter does. */
        val subjectKeyIdentifier: ByteArray? = null,
        /** Taken from `encodeTlv`'s `issuerKeyId` first, then this, then - for a CA naming none - the subject's own id. */
        val authorityKeyIdentifier: ByteArray? = null,
        /** Whole DER `Extension` SEQUENCEs of extensions Matter's TLV form has no tag for (tag 6, `CHIPCertFromX509.cpp:348-355`). */
        val futureExtensions: List<ByteArray> = emptyList(),
        val signature: ByteArray? = null,
    ) {

        val isCertificateAuthority: Boolean get() = basicConstraints?.isCertificateAuthority == true

        val pathLengthConstraint: Int? get() = basicConstraints?.pathLengthConstraint

        val nodeId: Long? get() = numericFrom(subject, DnTag.NODE_ID)
        val fabricId: Long? get() = numericFrom(subject, DnTag.FABRIC_ID)
        val rootCertificateId: Long? get() = numericFrom(subject, DnTag.RCAC_ID)
        val vendorId: Int? get() = numericFrom(subject, DnTag.VENDOR_ID)?.toInt()
        val productId: Int? get() = numericFrom(subject, DnTag.PRODUCT_ID)?.toInt()
        val commonName: String? get() = subject.firstOrNull { it.tag == DnTag.COMMON_NAME }?.let { (it.value as? TlvDnValue.Text)?.text }

        private fun numericFrom(name: List<TlvDnEntry>, tag: Int): Long? =
            name.firstOrNull { it.tag == tag }?.let { (it.value as? TlvDnValue.Unsigned)?.value }

        /**
         * The same content as the model [MatterCertificates.parse] produces, so every caller of the DER reader
         * sees one model for both forms. [raw] is the certificate this came from - [MatterCertificates.Parsed.der]
         * keeps the *source bytes* whatever form they were, because a CASE message must echo the form the device
         * installed. Numeric DN attributes render as the SDK renders them: padded uppercase hex UTF8Strings.
         */
        fun toParsed(raw: ByteArray): MatterCertificates.Parsed = MatterCertificates.Parsed(
            der = raw,
            serial = serial,
            subjectName = x500Name(subject),
            issuerName = x500Name(issuer),
            subjectKeyId = subjectKeyIdentifier,
            authorityKeyId = authorityKeyIdentifier,
            publicKey = publicKey,
            notBeforeEpochSeconds = notBeforeEpochSeconds,
            notAfterEpochSeconds = notAfterEpochSeconds,
            nodeId = nodeId,
            fabricId = fabricId,
            rootCertificateId = rootCertificateId,
            vendorId = vendorId,
            productId = productId,
            commonName = commonName,
            isCertificateAuthority = isCertificateAuthority,
            keyUsageBits = keyUsageBits,
            extendedKeyUsages = extendedKeyUsage.mapNotNull { KEY_PURPOSE_OIDS[it] },
        )
    }

    /**
     * The DER `TBSCertificate` a device reconstructs from the TLV form and hashes to verify the signature
     * (`CHIPCertToX509.cpp:590-638,674-688`). This is the signing domain of [encodeTlv]; a DER certificate
     * carrying the same fields is signed over the same bytes, which is the sense in which the two forms are one
     * certificate. Key identifiers absent from [fields] are completed by the same rules [encodeTlv] documents,
     * so the signing domain always covers the extensions that actually go out.
     */
    fun toBeSignedDer(fields: TlvCertFields): ByteArray {
        val f = normalize(fields)
        return DERSequence(
            vectorOf(
                // version [0] EXPLICIT v3 - the TLV form has no version field; the reader hardcodes v3
                // (CHIPCertToX509.cpp:493-499) as the converter demands of DER (CHIPCertFromX509.cpp:445-453).
                DERTaggedObject(true, 0, ASN1Integer(2)),
                ASN1Integer(f.serial),
                // AlgorithmIdentifier without parameters (CHIPCertToX509.cpp:510-519).
                AlgorithmIdentifier(ECDSA_SHA256_OID),
                x500Name(f.issuer),
                DERSequence(vectorOf(asn1Time(f.notBeforeEpochSeconds), asn1Time(f.notAfterEpochSeconds))),
                x500Name(f.subject),
                SubjectPublicKeyInfo(
                    AlgorithmIdentifier(EC_PUBLIC_KEY_OID, SECP256R1_OID),
                    DERBitString(f.publicKey),
                ),
                DERTaggedObject(true, 3, derExtensions(f)),
            ),
        ).getEncoded(ASN1Encoding.DER)
    }

    /**
     * Whether [child]'s own signature covers its own to-be-signed bytes as a device recomputes them, checked against
     * [parent]'s public key. A TLV certificate carries its signature as the raw 64-byte pair (tag 11), not as a DER
     * `SEQUENCE`, and what is signed is the DER `TBSCertificate` the reader rebuilds from the TLV fields - so this is
     * one hash and one ECDSA verify, and it is the check `FabricTable::VerifyCredentials` runs before a credential
     * is installed (`CHIPCert.cpp`'s `Verify1_0ChipCert`, on the domain `CHIPCertToX509.cpp:590-638` re-serialises).
     *
     * Nothing here needs the issuer's private key: installing a certificate asks whether the *named* issuer signed
     * it, which is a public-key question, and the answer this returns is what a device's fabric table would have
     * said about the same bytes.
     */
    fun verifySignedByParent(child: ByteArray, parent: MatterCertificates.Parsed): Boolean {
        val fields = decodeTlv(child)
        val signature = fields.signature ?: return false
        return MatterEcdsa.verify(parent.publicKey, toBeSignedDer(fields), signature)
    }

    /**
     * Encodes [fields] as a Matter TLV certificate signed by [signingKey] - self-signed for a root, the issuing
     * root's scalar for a NOC. The X.509 (DER) form of the very same certificate is [encodeDer]; both sign
     * [toBeSignedDer], so the signature is one value carried in two envelopes.
     *
     * Defaults, mirroring the DER minter and the device's own checks: an absent subject key identifier becomes
     * the first 20 bytes of SHA-256 over the subject key (what `CalculateKeyIdentifierSha256`,
     * `CHIPCert.cpp:1495-1502`, computes for the SDK's generator); the authority key identifier is [issuerKeyId]
     * when given, else the field's own value, else - for a CA naming none - the subject's own id, which is the
     * self-referential shape the device demands of an RCAC (`CHIPCert.cpp:1885-1976` as [MatterCertificates]
     * cites). An ECDSA signature is non-deterministic, so the output is not reproducible byte-for-byte; the
     * fields are, and [decodeTlv] reads every one of them back.
     */
    fun encodeTlv(fields: TlvCertFields, signingKey: BigInteger, issuerKeyId: ByteArray? = null): ByteArray {
        val f = normalize(fields, issuerKeyId)
        requirePoint(f.publicKey)
        val signature = MatterEcdsa.sign(signingKey, toBeSignedDer(f))
        val writer = TlvWriter()
        writer.openContainer(TlvTags.anonymous(), TlvType.STRUCTURE)
        writer.putByteString(TlvTags.context(TAG_SERIAL), berContent(f.serial))
        writer.putUInt(TlvTags.context(TAG_SIG_ALGO), SIG_ALGO_ECDSA_SHA256)
        writeDn(writer, TlvTags.context(TAG_ISSUER), f.issuer)
        writer.putUInt(TlvTags.context(TAG_NOT_BEFORE), chipEpoch(f.notBeforeEpochSeconds, sentinelToZero = null))
        writer.putUInt(TlvTags.context(TAG_NOT_AFTER), chipEpoch(f.notAfterEpochSeconds, sentinelToZero = MatterCertificates.VALID_UNTIL_EPOCH_SECONDS))
        writeDn(writer, TlvTags.context(TAG_SUBJECT), f.subject)
        writer.putUInt(TlvTags.context(TAG_PUB_KEY_ALGO), PUB_KEY_ALGO_EC)
        writer.putUInt(TlvTags.context(TAG_CURVE), CURVE_P256)
        writer.putByteString(TlvTags.context(TAG_PUBLIC_KEY), f.publicKey)
        writer.openContainer(TlvTags.context(TAG_EXTENSIONS), TlvType.LIST)
        writeExtensions(writer, f)
        writer.closeContainer()
        writer.putByteString(TlvTags.context(TAG_SIGNATURE), signature)
        writer.closeContainer()
        return checkFits(writer.bytes(), "encoded")
    }

    /**
     * [encodeTlv] straight from a DER certificate the app already mints - the call sites hold DER bytes and the
     * root scalar, and this re-signs the same fields into the smaller form. Not a byte-preserving transcode: the
     * DER signature is over the same fields' [toBeSignedDer] and survives untouched only in the sense that
     * re-signing deterministic fields over deterministic bytes is the same certificate minus the (non-deterministic)
     * signature; DN hex ids are re-rendered padded, which is what the device's reader does with them either way.
     */
    fun encodeTlv(der: ByteArray, signingKey: BigInteger): ByteArray = encodeTlv(fieldsOfDer(der), signingKey)

    /**
     * The DER rendering of the same fields, signed over the same [toBeSignedDer]; kept for the cross-form
     * equivalence test, because nothing on the wire asks for the DER rendering of a TLV field model.
     */
    internal fun encodeDer(fields: TlvCertFields, signingKey: BigInteger, issuerKeyId: ByteArray? = null): ByteArray {
        val f = normalize(fields, issuerKeyId)
        val signature = MatterEcdsa.rawToDer(MatterEcdsa.sign(signingKey, toBeSignedDer(f)))
        return DERSequence(
            vectorOf(
                ASN1Primitive.fromByteArray(toBeSignedDer(f)),
                AlgorithmIdentifier(ECDSA_SHA256_OID),
                DERBitString(signature),
            ),
        ).getEncoded(ASN1Encoding.DER)
    }

    /**
     * Reads a TLV certificate into the field model. [MAX_CERTIFICATE_TLV_BYTES] is enforced first, because that is
     * the bound this form exists to stay under and the one the device enforces before it reads anything
     * (`OperationalCredentialsCluster.cpp:466,758`). The reader this mirrors rejects a missing extensions list, an
     * unsupported algorithm enum, a non-64-byte signature and any extension tag it has no rule for, and this
     * mirrors those rejections as [MatterException].
     */
    fun decodeTlv(bytes: ByteArray): TlvCertFields {
        checkFits(bytes, "received")
        val elements = runCatching { TlvNode.parse(bytes) }.getOrElse {
            throw MatterException("not a Matter TLV certificate: ${it.message}", it)
        }
        if (elements.size != 1) {
            throw MatterException("a Matter TLV certificate is one anonymous structure; found ${elements.size} top-level elements")
        }
        val cert = elements.first()
        if (cert.elementType != TlvType.STRUCTURE && cert.elementType != TlvType.LIST) {
            throw MatterException("a Matter TLV certificate is an anonymous structure, not element type 0x${cert.elementType.toString(16)}")
        }
        val serial = BigInteger(cert.child(TAG_SERIAL)?.byteString ?: throw MatterException("TLV certificate has no serial number (tag 1)"))
        if (serial.signum() <= 0 || serial.toByteArray().size > 20) {
            throw MatterException("TLV certificate serial $serial is not a positive integer of at most 20 bytes (spec 6.4.5)")
        }
        requireAlgo(cert, TAG_SIG_ALGO, SIG_ALGO_ECDSA_SHA256, "signature algorithm")
        requireAlgo(cert, TAG_PUB_KEY_ALGO, PUB_KEY_ALGO_EC, "public-key algorithm")
        requireAlgo(cert, TAG_CURVE, CURVE_P256, "curve")
        val point = cert.child(TAG_PUBLIC_KEY)?.byteString ?: throw MatterException("TLV certificate has no public key (tag 9)")
        requirePoint(point)
        var keyUsage: Int? = null
        var basicConstraints: TlvBasicConstraints? = null
        var extendedKeyUsage: List<Int> = emptyList()
        var subjectKeyId: ByteArray? = null
        var authorityKeyId: ByteArray? = null
        val future = mutableListOf<ByteArray>()
        val extensions = cert.child(TAG_EXTENSIONS)?.children
            ?: throw MatterException("TLV certificate has no extensions list (tag 10; CHIPCertToX509.cpp:416 requires it)")
        for (extension in extensions) {
            when (val tag = extension.tag.number.toInt()) {
                EXT_BASIC_CONSTRAINTS -> basicConstraints = TlvBasicConstraints(
                    // The reader defaults a missing IsCA to absent-false (CHIPCertToX509.cpp:229 requires the
                    // element; being lenient here costs nothing and the DER re-encode cannot tell).
                    isCertificateAuthority = extension.child(BC_IS_CA)?.boolean ?: false,
                    pathLengthConstraint = extension.child(BC_PATH_LEN)?.int?.toInt(),
                )

                EXT_KEY_USAGE -> keyUsage = extension.int.toInt()
                EXT_EXTENDED_KEY_USAGE -> extendedKeyUsage = extension.children.orEmpty().map { it.int.toInt() }
                EXT_SUBJECT_KEY_ID -> subjectKeyId = extension.byteString
                EXT_AUTHORITY_KEY_ID -> authorityKeyId = extension.byteString
                EXT_FUTURE -> future.add(extension.byteString)
                // CHIP_ERROR_UNSUPPORTED_CERT_FORMAT, mirroring CHIPCertToX509.cpp:397-399.
                else -> throw MatterException("TLV certificate carries an extension tag this codec has no rule for: $tag")
            }
        }
        val signature = cert.child(TAG_SIGNATURE)?.byteString ?: throw MatterException("TLV certificate has no signature (tag 11)")
        if (signature.size != MatterEcdsa.SIGNATURE_LENGTH) {
            throw MatterException(
                "TLV certificate signature is ${signature.size} bytes; the TLV form carries raw r||s, never DER (CHIPCertToX509.cpp:442-447)",
            )
        }
        return TlvCertFields(
            serial = serial,
            issuer = dnEntries(cert.child(TAG_ISSUER)),
            subject = dnEntries(cert.child(TAG_SUBJECT)),
            notBeforeEpochSeconds = epochSeconds(cert, TAG_NOT_BEFORE, sentinelToEpoch = CHIP_EPOCH_SECONDS),
            notAfterEpochSeconds = epochSeconds(cert, TAG_NOT_AFTER, sentinelToEpoch = MatterCertificates.VALID_UNTIL_EPOCH_SECONDS),
            publicKey = point,
            keyUsageBits = keyUsage,
            basicConstraints = basicConstraints,
            extendedKeyUsage = extendedKeyUsage,
            subjectKeyIdentifier = subjectKeyId,
            authorityKeyIdentifier = authorityKeyId,
            futureExtensions = future,
            signature = signature,
        )
    }

    // ---- internals ------------------------------------------------------------------------------------

    private val ECDSA_SHA256_OID = ASN1ObjectIdentifier("1.2.840.10045.4.3.2")
    private val EC_PUBLIC_KEY_OID = ASN1ObjectIdentifier("1.2.840.10045.2.1")
    private val SECP256R1_OID = ASN1ObjectIdentifier("1.2.840.10045.3.1.7")
    private val OID_BASIC_CONSTRAINTS = Extension.basicConstraints
    private val OID_KEY_USAGE = Extension.keyUsage
    private val OID_EXTENDED_KEY_USAGE = ASN1ObjectIdentifier("2.5.29.37")
    private val OID_SUBJECT_KEY_ID = Extension.subjectKeyIdentifier
    private val OID_AUTHORITY_KEY_ID = Extension.authorityKeyIdentifier

    /**
     * Completes the key identifiers so the DER and TLV renderings cannot disagree: SKID is computed when absent
     * (the SDK generator's own derivation, `CHIPCert.cpp:1495-1502`), and AKID follows the caller, then the
     * field, then the CA's self-identity (`CHIPCert.cpp:1885-1976`: for an RCAC the device requires AKID = SKID).
     */
    private fun normalize(fields: TlvCertFields, issuerKeyId: ByteArray? = null): TlvCertFields {
        val subjectKeyId = fields.subjectKeyIdentifier ?: MatterCrypto.sha256(fields.publicKey).copyOfRange(0, 20)
        val authorityKeyId = issuerKeyId ?: fields.authorityKeyIdentifier ?: subjectKeyId.takeIf { fields.isCertificateAuthority }
        return fields.copy(subjectKeyIdentifier = subjectKeyId, authorityKeyIdentifier = authorityKeyId)
    }

    /** The BER INTEGER content octets of [serial] - minimal two's complement, the form tag 1 copies verbatim. */
    private fun berContent(serial: BigInteger): ByteArray {
        if (serial.signum() <= 0) throw MatterException("a certificate serial must be positive, not $serial")
        val content = serial.toByteArray()
        if (content.size > 20) throw MatterException("serial needs ${content.size} bytes of BER content; the device allows 20")
        return content
    }

    private fun checkFits(bytes: ByteArray, what: String): ByteArray {
        if (bytes.size > MAX_CERTIFICATE_TLV_BYTES) {
            throw MatterException(
                "$what Matter TLV certificate is ${bytes.size} bytes, past the $MAX_CERTIFICATE_TLV_BYTES the device bounds " +
                    "the AddNOC/AddTrustedRootCertificate argument to (kMaxCHIPCertLength, CHIPCert.h:56, enforced at " +
                    "OperationalCredentialsCluster.cpp:466 and :758 - both answered InvalidCommand)",
            )
        }
        return bytes
    }

    /**
     * Seconds since the Matter epoch. The sentinel that means "no defined date" on either end maps to the wire
     * value 0 *before* the 32-bit range check, because the sentinel (year 9999) is exactly the date that would
     * otherwise overflow it - which is why the SDK writes 0 for it at all (`CHIPCertFromX509.cpp:56-84`,
     * `CHIPCert.cpp:1035-1074`).
     */
    private fun chipEpoch(unixSeconds: Long, sentinelToZero: Long?): Long {
        if (unixSeconds == sentinelToZero) return 0L
        if (unixSeconds < CHIP_EPOCH_SECONDS) {
            throw MatterException("validity date $unixSeconds predates the Matter epoch $CHIP_EPOCH_SECONDS the TLV form cannot write")
        }
        if (unixSeconds > CHIP_EPOCH_SECONDS + UINT32_MAX) {
            throw MatterException("validity date $unixSeconds overflows the device's 32-bit epoch field (CHIPCert.cpp:1035)")
        }
        return unixSeconds - CHIP_EPOCH_SECONDS
    }

    /**
     * One validity field back to Unix seconds. 0 is `kNullCertTime` (`CHIPCert.h:191`), which for notAfter is the
     * no-expiry sentinel and for notBefore the Matter epoch itself - the documented asymmetry,
     * `CHIPCert.cpp:1041-1056`.
     */
    private fun epochSeconds(cert: TlvNode, tag: Int, sentinelToEpoch: Long): Long {
        val raw = cert.child(tag)?.int ?: throw MatterException("TLV certificate has no validity boundary (tag $tag)")
        if (raw < 0 || raw > UINT32_MAX) {
            throw MatterException("TLV certificate epoch field (tag $tag) value $raw does not fit the device's 32 bits")
        }
        return if (raw == 0L) sentinelToEpoch else raw + CHIP_EPOCH_SECONDS
    }

    private fun requireAlgo(cert: TlvNode, tag: Int, expected: Long, what: String) {
        // Absent means the reader's implicit default, which equals `expected` - older generators omit the tag,
        // this tree's converter writes it always (CHIPCertFromX509.cpp:470,104,130).
        val value = cert.child(tag)?.int ?: return
        if (value != expected) {
            throw MatterException(
                "TLV certificate $what enum $value; the device supports only $expected (CHIP_ERROR_UNSUPPORTED_SIGNATURE_TYPE / _CERT_FORMAT, CHIPCertToX509.cpp:94,100,516)",
            )
        }
    }

    private fun requirePoint(point: ByteArray) {
        if (point.size != 65 || point[0] != 0x04.toByte()) {
            throw MatterException(
                "a Matter certificate public key is the 65-byte X9.62 uncompressed point (CHIPCertFromX509.cpp:136-147), not ${point.size} bytes",
            )
        }
    }

    private fun writeDn(writer: TlvWriter, tag: TlvTag, name: List<TlvDnEntry>) {
        writer.openContainer(tag, TlvType.LIST)
        for (entry in name) {
            when (val value = entry.value) {
                is TlvDnValue.Unsigned -> writer.putUInt(TlvTags.context(entry.tag), value.value)
                is TlvDnValue.Text ->
                    writer.putUtf8(TlvTags.context(entry.tag or if (value.printable) DnTag.PRINTABLE_FLAG else 0), value.text)
            }
        }
        writer.closeContainer()
    }

    /** Extensions in ascending tag order - the order the SDK's certificates carry and the DER re-encoding reproduces. */
    private fun writeExtensions(writer: TlvWriter, fields: TlvCertFields) {
        fields.basicConstraints?.let { bc ->
            writer.openContainer(TlvTags.context(EXT_BASIC_CONSTRAINTS), TlvType.STRUCTURE)
            // The IsCA boolean is written even when false (CHIPCertFromX509.cpp:299-301); pathLen only under a CA.
            writer.putBool(TlvTags.context(BC_IS_CA), bc.isCertificateAuthority)
            bc.pathLengthConstraint?.takeIf { bc.isCertificateAuthority }?.let {
                writer.putUInt(TlvTags.context(BC_PATH_LEN), it.toLong())
            }
            writer.closeContainer()
        }
        fields.keyUsageBits?.let { writer.putUInt(TlvTags.context(EXT_KEY_USAGE), it.toLong()) }
        if (fields.extendedKeyUsage.isNotEmpty()) {
            writer.openContainer(TlvTags.context(EXT_EXTENDED_KEY_USAGE), TlvType.ARRAY)
            fields.extendedKeyUsage.forEach { writer.putUInt(TlvTags.anonymous(), it.toLong()) }
            writer.closeContainer()
        }
        fields.subjectKeyIdentifier?.let { writer.putByteString(TlvTags.context(EXT_SUBJECT_KEY_ID), it) }
        fields.authorityKeyIdentifier?.let { writer.putByteString(TlvTags.context(EXT_AUTHORITY_KEY_ID), it) }
        fields.futureExtensions.forEach { writer.putByteString(TlvTags.context(EXT_FUTURE), it) }
    }

    private fun dnEntries(container: TlvNode?): List<TlvDnEntry> {
        val children = container?.children ?: throw MatterException("TLV certificate has no distinguished name (tag 3 or 6)")
        return children.map { node ->
            if (!node.tag.isContext) throw MatterException("DN attribute is not context-tagged: ${node.describe()}")
            val rawTag = node.tag.number.toInt()
            val tag = rawTag and DnTag.PRINTABLE_FLAG.inv()
            when {
                node.elementType in TlvType.UINT8..TlvType.UINT64 -> TlvDnEntry(tag, TlvDnValue.Unsigned(node.int))
                node.elementType in TlvType.UTF8..(TlvType.UTF8 + 3) ->
                    TlvDnEntry(tag, TlvDnValue.Text(node.string, printable = rawTag and DnTag.PRINTABLE_FLAG != 0))

                else -> throw MatterException(
                    "DN attribute ${node.describe()} has element type 0x${node.elementType.toString(16)}; the TLV form allows unsigned integers and strings only",
                )
            }
        }
    }

    /** The X.509 rendering of a DN: one RDN per attribute, numeric ids as padded uppercase hex UTF8Strings (`CHIPCert.cpp:852-922`). */
    private fun x500Name(name: List<TlvDnEntry>): X500Name {
        val builder = X500NameBuilder()
        for (entry in name) {
            val value: ASN1Encodable = when (val v = entry.value) {
                is TlvDnValue.Unsigned -> DERUTF8String(
                    v.value.toULong().toString(16).uppercase().padStart(DnTag.hexWidth(entry.tag), '0'),
                )

                is TlvDnValue.Text -> when {
                    entry.tag == DnTag.DOMAIN_COMPONENT -> DERIA5String(v.text)
                    v.printable -> DERPrintableString(v.text)
                    else -> DERUTF8String(v.text)
                }
            }
            builder.addRDN(DnTag.oid(entry.tag), value)
        }
        return builder.build()
    }

    /** DER `Time`: UTCTime through 2049, GeneralizedTime after (`ASN1Time.cpp:120-131`); the same rule [MatterCertificates] mints with. */
    private fun asn1Time(epochSeconds: Long): ASN1Primitive =
        if (epochSeconds < 2524608000L) ASN1UTCTime(Date(epochSeconds * 1000L)) else ASN1GeneralizedTime(Date(epochSeconds * 1000L))

    /** DER `Extensions`, entries in TLV order, critical exactly where the device re-emits a critical flag (`CHIPCertToX509.cpp:358-404`). */
    private fun derExtensions(fields: TlvCertFields): DERSequence {
        val extensions = ASN1EncodableVector()
        fields.basicConstraints?.let {
            // A cA of false encodes as the empty SEQUENCE, which is what the device re-emits for an IsCA-false
            // TLV structure (CHIPCertToX509.cpp:226-240 writes nothing unless the flag is set).
            val constraint = it.pathLengthConstraint?.takeIf { p -> it.isCertificateAuthority }
            extensions.add(
                Extension(
                    OID_BASIC_CONSTRAINTS, true,
                    DEROctetString(if (constraint != null) BasicConstraints(constraint) else BasicConstraints(it.isCertificateAuthority)),
                ),
            )
        }
        fields.keyUsageBits?.let { extensions.add(Extension(OID_KEY_USAGE, true, DEROctetString(keyUsageDer(it).encoded))) }
        if (fields.extendedKeyUsage.isNotEmpty()) {
            val purposes = ASN1EncodableVector()
            fields.extendedKeyUsage.forEach { id ->
                purposes.add(ASN1ObjectIdentifier(KEY_PURPOSE_OIDS[id] ?: throw MatterException("extended key usage enum $id has no OID (gen_asn1oid.py:170-181)")))
            }
            extensions.add(Extension(OID_EXTENDED_KEY_USAGE, true, DEROctetString(DERSequence(purposes))))
        }
        fields.subjectKeyIdentifier?.let {
            extensions.add(Extension(OID_SUBJECT_KEY_ID, false, DEROctetString(SubjectKeyIdentifier(it))))
        }
        fields.authorityKeyIdentifier?.let {
            extensions.add(Extension(OID_AUTHORITY_KEY_ID, false, DEROctetString(AuthorityKeyIdentifier(it))))
        }
        fields.futureExtensions.forEach { extensions.add(ASN1Primitive.fromByteArray(it)) }
        return DERSequence(extensions)
    }

    private fun vectorOf(vararg elements: ASN1Encodable?): ASN1EncodableVector {
        val vector = ASN1EncodableVector()
        elements.filterNotNull().forEach { vector.add(it) }
        return vector
    }

    /**
     * The field model of an existing DER certificate - every value a transcode needs, including the parts
     * [MatterCertificates.Parsed] does not carry (KeyUsage bits, ExtendedKeyUsage, pathLen, unknown extensions).
     * String DN attributes keep their tag distinction (Printable/IA5); hex id attributes parse at any width and
     * are re-rendered padded, which is what the device's reader does with them in any case.
     */
    internal fun fieldsOfDer(der: ByteArray): TlvCertFields {
        val parsed = MatterCertificates.parse(der)
        val tbs = ASN1Sequence.getInstance(ASN1Sequence.getInstance(der).getObjectAt(0))
        val extensions = (tbs.getObjectAtOrNull(7) as? ASN1TaggedObject)
            ?.let { ASN1Sequence.getInstance(it.baseObject) }
        var keyUsage: Int? = null
        var basicConstraints: TlvBasicConstraints? = null
        val purposes = mutableListOf<Int>()
        val future = mutableListOf<ByteArray>()
        extensions?.let { seq ->
            for (element in seq) {
                val extension = Extension.getInstance(element) ?: continue
                when (extension.extnId.id) {
                    OID_BASIC_CONSTRAINTS.id -> {
                        val constraints = BasicConstraints.getInstance(ASN1Primitive.fromByteArray(extension.extnValue.octets))
                        basicConstraints = TlvBasicConstraints(
                            isCertificateAuthority = constraints.isCA,
                            pathLengthConstraint = constraints.pathLenConstraint?.toInt()?.takeIf { constraints.isCA },
                        )
                    }

                    OID_KEY_USAGE.id -> keyUsage = keyUsageBitsOf(
                        ASN1BitString.getInstance(ASN1Primitive.fromByteArray(extension.extnValue.octets)),
                    )
                    OID_EXTENDED_KEY_USAGE.id -> {
                        val purposesSeq = ASN1Sequence.getInstance(ASN1Primitive.fromByteArray(extension.extnValue.octets))
                        for (purpose in purposesSeq) {
                            val oid = ASN1ObjectIdentifier.getInstance(purpose)
                            purposes += KEY_PURPOSE_OIDS.entries.firstOrNull { (_, id) -> id == oid.id }?.key
                                ?: throw MatterException("extended key usage ${oid.id} has no Matter TLV enum (gen_asn1oid.py:170-181)")
                        }
                    }

                    OID_SUBJECT_KEY_ID.id, OID_AUTHORITY_KEY_ID.id -> Unit // read through the Parsed model below

                    else -> future.add(extension.encoded)
                }
            }
        }
        return TlvCertFields(
            serial = parsed.serial,
            issuer = dnEntriesOf(parsed.issuerName),
            subject = dnEntriesOf(parsed.subjectName),
            notBeforeEpochSeconds = parsed.notBeforeEpochSeconds
                ?: throw MatterException("DER certificate has no readable notBefore to transcode"),
            notAfterEpochSeconds = parsed.notAfterEpochSeconds
                ?: throw MatterException("DER certificate has no readable notAfter to transcode"),
            publicKey = parsed.publicKey,
            keyUsageBits = keyUsage,
            basicConstraints = basicConstraints,
            extendedKeyUsage = purposes,
            subjectKeyIdentifier = parsed.subjectKeyId,
            authorityKeyIdentifier = parsed.authorityKeyId,
            futureExtensions = future,
        )
    }

    /** The integer a DER KeyUsage BIT STRING encodes: bit *i* of the TLV value is RFC 5280 bit position *i*, counted from the bit string's left. */
    private fun keyUsageBitsOf(bits: ASN1BitString): Int {
        val content = bits.bytes.fold(0) { acc, byte -> (acc shl 8) or (byte.toInt() and 0xFF) }
        val totalBits = bits.bytes.size * 8 - bits.padBits
        var value = 0
        repeat(totalBits) { position ->
            if (content and (1 shl (bits.bytes.size * 8 - 1 - position)) != 0) value = value or (1 shl position)
        }
        return value
    }

    /**
     * DER `KeyUsage` BIT STRING from a TLV usage mask: TLV bit *i* is RFC 5280 bit position *i* counted from the
     * bit string's left, the string spans up to the highest set position, and the unused trailing bits are zero -
     * the exact DER the device re-emits. BC's own `KeyUsage` renderer is hand-rolled instead because its output
     * for one mask has varied across BC versions against the SDK's pinned vectors.
     */
    private fun keyUsageDer(mask: Int): DERBitString {
        if (mask == 0) return DERBitString(ByteArray(0), 0)
        val totalBits = 32 - mask.countLeadingZeroBits()
        val byteLength = (totalBits + 7) / 8
        val bytes = ByteArray(byteLength)
        for (position in 0 until totalBits) {
            if (mask and (1 shl position) != 0) {
                val bit = byteLength * 8 - 1 - position
                bytes[byteLength - 1 - bit / 8] = (bytes[byteLength - 1 - bit / 8].toInt() or (1 shl (bit % 8))).toByte()
            }
        }
        return DERBitString(bytes, byteLength * 8 - totalBits)
    }


    private fun ASN1Sequence.getObjectAtOrNull(index: Int): Any? = if (index < size()) getObjectAt(index) else null

    private fun dnEntriesOf(name: X500Name): List<TlvDnEntry> =
        name.getRDNs().flatMap { rdn ->
            rdn.typesAndValues.map { tv ->
                val tag = DnTag.forOid(ASN1ObjectIdentifier.getInstance(tv.type))
                    ?: throw MatterException("DN attribute ${tv.type} has no Matter TLV enum value (gen_asn1oid.py:102-149)")
                val primitive = tv.value.toASN1Primitive()
                val printable = primitive.encoded[0].toInt() and 0xFF == 0x13
                val text = (primitive as? ASN1String)?.string ?: primitive.toString()
                TlvDnEntry(
                    tag,
                    if (DnTag.isNumeric(tag)) {
                        TlvDnValue.Unsigned(
                            text.removePrefix("0x").toULongOrNull(16)?.toLong()
                                ?: throw MatterException("DN attribute $tag value '$text' is not the hex the device demands"),
                        )
                    } else {
                        TlvDnValue.Text(text, printable = printable || primitive.encoded[0].toInt() and 0xFF == 0x16)
                    },
                )
            }
        }
}
