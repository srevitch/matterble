package app.matterble.protocol.credentials

import app.matterble.protocol.MatterException
import app.matterble.protocol.crypto.EcDomain
import app.matterble.protocol.crypto.MatterCrypto
import app.matterble.protocol.crypto.MatterEcdsa
import org.bouncycastle.asn1.ASN1Encodable
import org.bouncycastle.asn1.DERBitString
import org.bouncycastle.asn1.DERTaggedObject
import org.bouncycastle.asn1.ASN1Boolean
import org.bouncycastle.asn1.ASN1EncodableVector
import org.bouncycastle.asn1.ASN1Encoding
import org.bouncycastle.asn1.ASN1GeneralizedTime
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.ASN1TaggedObject
import org.bouncycastle.asn1.ASN1UTCTime
import org.bouncycastle.asn1.DEROctetString
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.DERUTF8String
import org.bouncycastle.asn1.x500.AttributeTypeAndValue
import org.bouncycastle.asn1.x500.RDN
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x500.X500NameBuilder
import org.bouncycastle.asn1.x500.style.BCStyle
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.bouncycastle.asn1.x509.AuthorityKeyIdentifier
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.asn1.x509.SubjectKeyIdentifier
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.asn1.x509.Time
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import java.math.BigInteger
import java.util.Date

/**
 * The X.509 certificates a Matter fabric is made of, minted and read back.
 *
 * Matter certificates are X.509 v3 with three departures the device enforces, so this file exists to get those
 * exactly right rather than to wrap a general-purpose library:
 *
 * 1. Identity lives in **subject-DN attributes with private OIDs**, not in the common name. A root's subject is
 *    `{1.3.6.1.4.1.37244.1.4 = <root certificate id>, 1.3.6.1.4.1.37244.1.5 = <fabric id>}` and a NOC's is
 *    `{1.3.6.1.4.1.37244.1.1 = <node id>}`, each written as a UTF8String of 16 uppercase hex digits — the SDK
 *    refuses anything else (`ExtractSubjectDNKeyId` demands exactly 16 characters, `CHIPCert.cpp:1470-1512`, and
 *    `:1592-1625` maps the OIDs). The fabric id belongs to the *root*: `FabricTable.cpp:454` reads the fabric id a
 *    new fabric will be stored under out of the root certificate, not the leaf, so the leaf spends no bytes on it.
 * 2. **A leaf has to parse and validate through the device's own reader**, which is the union of three
 *    implementations. The SDK's `ValidateChipCert` (`:492-510`) checks: version v3; `NotBefore != 0`;
 *    `NotAfter != 0`; a serial that decodes as a positive integer of at most 20 bytes (`kMaxCertificateSerialSize`);
 *    signature algorithm exactly ecdsa-with-SHA256; and the curve **named prime256v1** — it compares the parsed
 *    curve to `ECP_NIST_P256r1`, which this tree's `CHIPCryptoPAL` reports as OID `secp384r1`
 *    (`ASN1ToH256PrivKey` → `ASN1ToHash256Key`, which *rejects* that OID, `:1122-1143`), so the curve check must be
 *    satisfied by the key itself being P-256 and the OID being the standard one, as chip-cert emits. For a leaf it
 *    additionally requires a subject key identifier and an authority key identifier (RCAC ⇒ AKID must equal its own
 *    SKID; a NOC ⇒ AKID must equal the issuing root's SKID, `:1885-1976`), and `ValidateNodeConfig`
 *    (`:2301-2371`) then requires a present `basicConstraints`, `IsCA=TRUE`, `pathLen` absent-or-≤1, and `KeyUsage`
 *    with `keyCertSign` — the last two only for a certificate being *imported* as a root, which is what
 *    `AddTrustedRootCertificate` does (`:1770-1801`).
 * 3. **Two size questions, and only one of them is about certificates.** The SDK's header carries
 *    `kMaxCHIPCertLength = 400` and `kMaxDERCertLength = 600` (`CHIPCert.h:56-57`), and this tree's handlers compare
 *    the bytes they are handed against the 400 one (`OperationalCredentialsCluster.cpp:466` for `AddNOC`'s
 *    `NOCValue`, `:758` for `AddTrustedRootCertificate`'s `RootCertificate`, both answered `InvalidCommand`); this
 *    file enforces the 600 bound and leaves the 400 case to the caller, whose bound is
 *    [MatterTlvCertificate.MAX_CERTIFICATE_TLV_BYTES]. The other question is the *message* the certificate travels
 *    in, and that one is a bench measurement rather than a rule - see [randomSerial].
 *    Where the bytes go is settled by the codec, not by taste: a DN identity attribute is a UTF8String of exactly 16
 *    uppercase hex characters (`CHIPCert.cpp:955-980` — `IsChipDNAttr` rejects a PrintableString, and
 *    `UppercaseHexToUint64(...) == sizeof(uint64_t)` fixes the width), so each one costs about 35 bytes and cannot be
 *    shortened by choosing a smaller id. A root needs exactly one of them: `GetCertType` (`:606-672`) classifies a
 *    certificate as a root *only* by the RCAC-id attribute, and `ValidateCertificateType` (`:1108-1114`) then demands
 *    that classification. A node certificate must carry the node id **and** the fabric id (`GetCertType` answers
 *    `WRONG_CERT_DN` for a node cert with no fabric id), and the fabric id lives *there*: `FabricTable` reads the new
 *    fabric's id out of the last certificate of the chain (`ExtractNodeIdFabricIdFromOpCert(GetLastCert()[0])`) and
 *    treats a missing fabric id in an RCAC as "not found", which it explicitly does not count as an error. So the
 *    root carries the RCAC id and nothing else — and since a self-signed root pays for its name as issuer, and the
 *    NOC pays for it again as *its* issuer, every byte of a root's name is paid three times over.
 *
 * Leaf key usage is not validated by that path (`keyUsage` is read for roots only), but `ValidateChildNodeCert`
 * (`:1984-2020`) *does* require a NOC's AKID to chain, and the NOC is signed by the root key the device was given,
 * so the chain is assembled here in that order and no other.
 */
object MatterCertificates {

    /** Matter's node id, as an X.500 attribute type (`CHIPCert.cpp:1592`). */
    val OID_MATTER_NODE_ID = ASN1ObjectIdentifier("1.3.6.1.4.1.37244.1.1")

    /** Root CA certificate id, the value a root certificate's subject carries. */
    val OID_MATTER_RCAC_ID = ASN1ObjectIdentifier("1.3.6.1.4.1.37244.1.4")

    /** Fabric id, carried by every Matter certificate's subject. */
    val OID_MATTER_FABRIC_ID = ASN1ObjectIdentifier("1.3.6.1.4.1.37244.1.5")

    /** Vendor id, as an attribute of a device attestation certificate's subject (`CHIPCert.cpp:1617`). */
    val OID_MATTER_VENDOR_ID = ASN1ObjectIdentifier("1.3.6.1.4.1.37244.2.1")

    /** Product id, same (`CHIPCert.cpp:1618`). */
    val OID_MATTER_PRODUCT_ID = ASN1ObjectIdentifier("1.3.6.1.4.1.37244.2.2")

    /** `ecdsa-with-SHA256` — the only signature algorithm the device's validator accepts for a Matter cert. */
    private val OID_ECDSA_WITH_SHA256 = ASN1ObjectIdentifier("1.2.840.10045.4.3.2")
    private val OID_EC_PUBLIC_KEY = ASN1ObjectIdentifier("1.2.840.10045.2.1")
    private val OID_SECP256R1 = ASN1ObjectIdentifier("1.2.840.10045.3.1.7")

    /** The DER bound a minted certificate has to meet: `kMaxDERCertLength` (`CHIPCert.h:57`). */
    const val MAX_CERTIFICATE_DER_BYTES = 600

    /**
     * The Matter certificate epoch: 2000-01-01T00:00:00Z, from which the TLV certificate form counts validity in
     * seconds and whose value 0 it reserves for "no well-defined date". Distinct from
     * [VALID_FROM_EPOCH_SECONDS] on purpose - this is where the format's clock starts, that is a date this app's
     * certificates happen to carry, and the two must never be the same instant (`CHIPCert.cpp:1041-1056`).
     */
    const val MATTER_EPOCH_SECONDS = 946_684_800L

    /**
     * `NotBefore` for everything this app mints: a real date years in the past, deliberately not the Matter epoch.
     *
     * A minted-at-the-moment window is the intuitive choice and the wrong one. The device does not check validity
     * when it installs a fabric — the validation context carries no effective time, and `FabricTable.cpp:325-341`
     * says installed certificates "should be valid at the time of installation by definition" — but it *does* seed
     * its Last Known Good Time from the newest `NotBefore` in the chain and then enforces that at every later CASE
     * handshake. A certificate that claims to have become valid on the phone's clock today is therefore not yet
     * valid on a device whose clock is behind the phone's, and this bench has already recorded devices whose clock
     * is nowhere near correct; back-dating costs nothing and removes the comparison entirely.
     *
     * One thing rules out the obvious value: it must not *be* the Matter epoch. The TLV certificate form writes
     * validity as seconds since 2000-01-01 and reserves 0 for "no well-defined date" (`kNullCertTime`,
     * `CHIPCert.h:191`), so a certificate dated at the epoch itself converts to that sentinel and the reference says
     * of it, in so many words, that it "will not appear valid" and that commissioning such a certificate will fail
     * (`CHIPCert.cpp:1041-1056`, `ASN1ToChipEpochTime`/`ChipEpochToASN1Time`), so what this app mints carries a
     * real date some years in the past rather than the epoch itself.
     */
    const val VALID_FROM_EPOCH_SECONDS = 1_262_304_000L // 2010-01-01T00:00:00Z, 315360000 s after the Matter epoch

    /**
     * `NotAfter` for everything this app mints: the year-9999 sentinel, which the SDK itself calls a certificate
     * with no well-defined expiration date (`kX509NoWellDefinedExpirationDateYear`, `CHIPCert.h:54`).
     *
     * The alternative is four bytes cheaper - 2049-12-31 is the last date `UTCTime` can write, and a
     * `GeneralizedTime` costs that much - and it is wrong, because a date that close to the ceiling is not read the
     * same way twice: RFC 5280 maps a two-digit `UTCTime` year of 49 to 2049, and the Java platform's own X.509
     * reader, which is a peer of this code and not a device, reports the same certificate as expiring in 1949. That
     * is a certificate the user's tooling shows as long dead. The field agrees on the other side: the attestation
     * certificates on the bench switch, and the production ones pinned in these tests, all carry the 9999 sentinel.
     * The fabric is deleted by hand rather than by date, and an expiry that arrives while the device is switched off
     * is an outage the user cannot fix without re-commissioning, so the four bytes are paid.
     */
    const val VALID_UNTIL_EPOCH_SECONDS = 253_402_300_799L

    private val OID_BASIC_CONSTRAINTS = Extension.basicConstraints
    private val OID_EXTENDED_KEY_USAGE = ASN1ObjectIdentifier("2.5.29.37")
    private val OID_KEY_USAGE = Extension.keyUsage
    private val OID_SUBJECT_KEY_ID = Extension.subjectKeyIdentifier
    private val OID_AUTHORITY_KEY_ID = Extension.authorityKeyIdentifier

    /**
     * A self-signed root (RCAC): the certificate that *is* the fabric, and the one the device stores forever.
     *
     * A fabric's root names the root certificate id *and* the fabric id, in that order. The second attribute is not
     * decoration and dropping it is not a saving: `GetCertType` classifies a certificate by the attributes its DN
     * carries, `ValidateChipRCAC` demands that classification, and the reference implementation's own fabric roots -
     * the ones its commissioning tests run with - carry both (`UnitTest_RootA.crt` names `CACACACA0000000A` as the
     * root id and `FABFAB000000000A` as the fabric). A root that omits the fabric id is a shape that implementation
     * does not produce, and this app used to mint one; the bench answered it with `InvalidCommand`. An *attestation*
     * root, the kind a simulated device is built from, belongs to no fabric and names none - hence the optional
     * argument rather than a second shape. Two attributes cost about 70 bytes of DER, once in the subject and again
     * as issuer, and the leaf chaining here repeats the issuer name; that is what the canonical shape costs, and it
     * is not an unusual price - the attestation authority on the bench switch's own chain is 469 bytes.
     */
    fun mintRoot(
        rootPrivateKey: BigInteger,
        rootKeyId: Long,
        fabricId: Long? = null,
        notBeforeEpochSeconds: Long = VALID_FROM_EPOCH_SECONDS,
        notAfterEpochSeconds: Long = VALID_UNTIL_EPOCH_SECONDS,
    ): ByteArray {
        val subject = matterName(
            listOfNotNull(
                OID_MATTER_RCAC_ID to rootKeyId,
                fabricId?.let { OID_MATTER_FABRIC_ID to it },
            ),
        )
        return fitToFieldLimit(
            build(
                subject = subject,
                issuer = subject,
                issuerPrivateKey = rootPrivateKey,
                subjectPublicKey = MatterEcdsa.publicKeyOf(rootPrivateKey),
                notBeforeEpochSeconds = notBeforeEpochSeconds,
                notAfterEpochSeconds = notAfterEpochSeconds,
                authorityKeyId = null,
                certificateAuthority = true,
                keyCertSign = true,
            ),
            "root certificate",
        )
    }

    /**
     * A leaf certificate: anything signed by another key rather than by its own. One function covers the NOC a
     * device joins a fabric with and the attestation certificates a simulated device is built from, because those
     * differ only in what their subject names — ids under Matter's own OIDs for an operational leaf, vendor and
     * product ids plus a serial-number common name for an attestation one.
     *
     * Neither kind claims extended key usage. The SDK's generator writes client and server authentication into a NOC
     * (`EncodeNOCSpecificExtensions`, `GenerateChipX509Cert.cpp:214-220`) but nothing in the import path reads it —
     * `ValidateChildNodeCert` (`:1984-2020`) checks the AKID chain and the key-usage flags — and those 25 bytes are
     * part of the message the device has to reassemble, which is the quantity a BLE transport actually enforces.
     *
     * A NOC's subject is the node id from the device's own NOCSR plus the fabric id, both mandatory (`GetCertType`
     * answers `WRONG_CERT_DN` for a node certificate whose subject has no fabric id), and that is all it carries: the
     * AKID of the root it chains to travels as an extension, which the device does check, and the vendor it belongs to
     * travels in `AddNOC`'s separate `adminVendorId` argument.
     */
    fun mintLeafCertificate(
        issuerCertificate: ByteArray,
        issuerPrivateKey: BigInteger,
        subjectPublicKey: ByteArray,
        subject: List<Pair<ASN1ObjectIdentifier, Long>>,
        commonName: String? = null,
        notBeforeEpochSeconds: Long = VALID_FROM_EPOCH_SECONDS,
        notAfterEpochSeconds: Long = VALID_UNTIL_EPOCH_SECONDS,
    ): ByteArray {
        val issuer = parse(issuerCertificate)
        val subjectName = withMatterAttributes(subject, commonName)
        return fitToFieldLimit(
            build(
                subject = subjectName,
                issuer = issuer.subjectName,
                issuerPrivateKey = issuerPrivateKey,
                subjectPublicKey = subjectPublicKey,
                notBeforeEpochSeconds = notBeforeEpochSeconds,
                notAfterEpochSeconds = notAfterEpochSeconds,
                authorityKeyId = issuer.subjectKeyId ?: issuer.publicKey,
                certificateAuthority = false,
                keyCertSign = false,
            ),
            "leaf certificate",
        )
    }

    /** A parsed certificate: the identity fields the protocol reads, and the bytes they came from. */
    data class Parsed(
        val der: ByteArray,
        val serial: BigInteger,
        val subjectName: X500Name,
        val issuerName: X500Name,
        val subjectKeyId: ByteArray?,
        val authorityKeyId: ByteArray?,
        /** The 65-byte uncompressed point in the certificate's public-key field. */
        val publicKey: ByteArray,
        /**
         * The certificate's validity window. Internal, with [keyUsageBits] and [extendedKeyUsages] below: these are
         * the fields a *receiving device* checks, and this app only ever reads the ids and keys of a certificate it
         * parsed, never its window of validity or its usages.
         */
        internal val notBeforeEpochSeconds: Long?,
        internal val notAfterEpochSeconds: Long?,
        val nodeId: Long?,
        val fabricId: Long?,
        val rootCertificateId: Long?,
        val vendorId: Int?,
        val productId: Int?,
        val commonName: String?,
        val isCertificateAuthority: Boolean,
        /**
         * RFC 5280 KeyUsage bits, numbered as the reference numbers them (`KeyUsageFlags`, `CHIPCert.h:146-156`):
         * digitalSignature is bit 0, keyCertSign bit 5, cRLSign bit 6. Null for no KeyUsage extension at all.
         * Kept because the bench device enforces usages on import (README.md:1321-1328); the app never reads them.
         */
        internal val keyUsageBits: Int? = null,
        /** Extended key usage OIDs, in the order the certificate carries them; empty for no extension (`KeyPurposeFlags`, `CHIPCert.h:134-141`). */
        internal val extendedKeyUsages: List<String> = emptyList(),
    ) {

        /**
         * The same key as a raw 64-byte X‖Y pair, tag byte gone — the input the compressed fabric id's KDF takes,
         * which reads `root_public_key.ConstBytes() + 1` and so drops the tag deliberately
         * (`GenerateCompressedFabricId`, `CHIPCryptoPAL.cpp:796-834`). Not a general rule about Matter's wire
         * forms: the CASE destination id HMACs the whole 65-byte point, tag included, and only reproduces the
         * specification's own vector that way (`TestCASESession.cpp:955-991`).
         */
        val rawPublicKey: ByteArray get() = publicKey.drop(1).toByteArray()
    }

    /** Parses a DER certificate into its Matter identity fields. [MatterException] when the bytes are not one. */
    fun parse(der: ByteArray): Parsed {
        val certificate = runCatching { ASN1Sequence.getInstance(der) }.getOrElse {
            throw MatterException("not a DER certificate: ${it.message}")
        }
        val body = runCatching { ASN1Sequence.getInstance(certificate.getObjectAt(0)) }.getOrElse {
            throw MatterException("DER is a sequence but not a certificate: no TBSCertificate inside")
        }
        var index = 0
        val versionTag = body.getObjectAt(index) as? ASN1TaggedObject
        val version = if (versionTag != null && versionTag.tagNo == 0) {
            index++
            ASN1Integer.getInstance(versionTag.baseObject).value.toInt()
        } else {
            0
        }
        if (version != 2) {
            throw MatterException("certificate is v${version + 1}; Matter accepts only v3 (CHIP_ERROR_WRONG_CERT_VERSION)")
        }
        val serial = ASN1Integer.getInstance(body.getObjectAt(index++)).value
        index++ // signature algorithm: echoed by the outer structure, where it is checked
        val issuer = X500Name.getInstance(body.getObjectAt(index++))
        // RFC 5280 puts the validity window *between* the issuer and the subject, not after both of them.
        val validity = ASN1Sequence.getInstance(body.getObjectAt(index++))
        val subject = X500Name.getInstance(body.getObjectAt(index++))
        val publicKeyInfo = SubjectPublicKeyInfo.getInstance(body.getObjectAt(index++))
        val extensions = (body.getObjectAtOrNull(index) as? ASN1TaggedObject)
            ?.let { ASN1Sequence.getInstance(it.baseObject) }
        return Parsed(
            der = der,
            serial = serial,
            subjectName = subject,
            issuerName = issuer,
            subjectKeyId = keyIdentifierOf(extensionValue(extensions, OID_SUBJECT_KEY_ID)),
            authorityKeyId = keyIdentifierOf(extensionValue(extensions, OID_AUTHORITY_KEY_ID)),
            publicKey = uncompressedPointOf(publicKeyInfo),
            notBeforeEpochSeconds = validityDate(validity, 0),
            notAfterEpochSeconds = validityDate(validity, 1),
            nodeId = hexAttribute(subject, OID_MATTER_NODE_ID),
            fabricId = hexAttribute(subject, OID_MATTER_FABRIC_ID),
            rootCertificateId = hexAttribute(subject, OID_MATTER_RCAC_ID),
            vendorId = shortAttribute(subject, OID_MATTER_VENDOR_ID),
            productId = shortAttribute(subject, OID_MATTER_PRODUCT_ID),
            commonName = stringAttribute(subject, BCStyle.CN),
            isCertificateAuthority = extensionValue(extensions, OID_BASIC_CONSTRAINTS)?.let {
                runCatching { BasicConstraints.getInstance(ASN1Primitive.fromByteArray(it)).isCA }.getOrNull()
            } ?: false,
            keyUsageBits = extensionValue(extensions, OID_KEY_USAGE)?.let { keyUsageBitsOf(it) },
            extendedKeyUsages = extensionValue(extensions, OID_EXTENDED_KEY_USAGE)?.let { raw ->
                runCatching { ExtendedKeyUsage.getInstance(ASN1Primitive.fromByteArray(raw)).usages.map { it.id } }
                    .getOrDefault(emptyList())
            } ?: emptyList(),
        )
    }

    /** X.509's `SEQUENCE` tag: what a DER certificate begins with, and the only thing form routing can rest on. */
    private const val DER_TAG_SEQUENCE: Byte = 0x30

    /**
     * Parses a certificate in whichever of the two forms the protocol accepts. A DER certificate begins with its
     * outer SEQUENCE tag [DER_TAG_SEQUENCE]; anything else can only be the Matter TLV form, which begins with the
     * anonymous structure tag 0x15 - and both are legal in the same command field, the device converting one into
     * the other before validation. Which form a peer chose is the peer's decision, so this - not a re-tested first
     * byte at each call site - is the router every caller of either decoder goes through. The result is one model:
     * [Parsed], with the source bytes kept in [Parsed.der] whatever form they arrived in.
     */
    fun parseAuto(bytes: ByteArray): Parsed =
        if (bytes.firstOrNull() == DER_TAG_SEQUENCE) parse(bytes)
        else MatterTlvCertificate.decodeTlv(bytes).toParsed(bytes)

    /**
     * Whether a certificate a peer presented was signed by [parent], over the signing domain that certificate's own
     * form uses: the SDK signs the DER form's signed fields against DER bytes and the TLV form's against TLV bytes
     * (`CHIPCert.cpp`), so the bytes - not the field's name - decide which verifier applies. An empty child routes
     * to the TLV verifier, which is the one that can say why it rejected them.
     */
    fun verifySignedByParentAuto(child: ByteArray, parent: Parsed): Boolean =
        if (child.firstOrNull() == DER_TAG_SEQUENCE) verifySignedByParent(child, parent)
        else MatterTlvCertificate.verifySignedByParent(child, parent)

    /**
     * True when [childDer] carries a signature made by [parent]'s key — the check the device runs on the chain this
     * app hands it, and the only chain validation this app can run without a PAA trust store.
     */
    fun verifySignedByParent(childDer: ByteArray, parent: Parsed): Boolean {
        val child = runCatching { ASN1Sequence.getInstance(childDer) }.getOrNull() ?: return false
        val toBeSigned = runCatching {
            ASN1Sequence.getInstance(child.getObjectAt(0)).getEncoded(ASN1Encoding.DER)
        }.getOrNull() ?: return false
        val signature = signatureOf(childDer) ?: return false
        return runCatching { MatterEcdsa.verify(parent.publicKey, toBeSigned, signature) }.getOrDefault(false)
    }

    /** The signature over the certificate body: the 64-byte `r||s` form this app's ECDSA layer works in. */
    private fun signatureOf(der: ByteArray): ByteArray? = runCatching {
        val bits = ASN1Sequence.getInstance(der).getObjectAtOrNull(2)
        val raw = (bits as? org.bouncycastle.asn1.DERBitString)?.bytes ?: return@runCatching null
        MatterEcdsa.derToRaw(raw) ?: raw
    }.getOrNull()

    private fun ASN1Sequence.getObjectAtOrNull(index: Int): Any? = if (index < size()) getObjectAt(index) else null

    /**
     * The KeyUsage extension as an RFC 5280 bit map: digitalSignature is bit 0, keyCertSign bit 5, cRLSign bit 6 —
     * the numbering the reference's `KeyUsageFlags` compares against (`CHIPCert.h:146-156`). Read off the DER bit
     * string itself, contents big-endian with the padding shifted out: BouncyCastle's own `hasUsages` answers from a
     * mask it keeps in the padding-included form, which quietly reports a certificate claiming nothing.
     */
    private fun keyUsageBitsOf(encodedExtensionValue: ByteArray): Int? = runCatching {
        val bits = ASN1Primitive.fromByteArray(encodedExtensionValue) as org.bouncycastle.asn1.DERBitString
        bits.bytes.fold(0) { value, byte -> (value shl 8) or (byte.toInt() and 0xFF) } ushr bits.padBits
    }.getOrNull()

    /**
     * A SKID or AKID extension's value is the DER of its own structure; the protocol only ever wants the key
     * identifier inside it, and an authority key identifier may name an issuer instead — not an error, just a
     * certificate this app cannot chain by identifier.
     */
    private fun keyIdentifierOf(encodedExtensionValue: ByteArray?): ByteArray? {
        if (encodedExtensionValue == null) return null
        val primitive = runCatching { ASN1Primitive.fromByteArray(encodedExtensionValue) }.getOrNull() ?: return null
        runCatching { return SubjectKeyIdentifier.getInstance(primitive).keyIdentifier }
        return runCatching { AuthorityKeyIdentifier.getInstance(primitive).keyIdentifier }.getOrNull()
    }

    private fun extensionValue(extensions: ASN1Sequence?, oid: ASN1ObjectIdentifier): ByteArray? {
        if (extensions == null) return null
        for (entry in extensions) {
            val sequence = entry as? ASN1Sequence ?: continue
            if (sequence.size() < 2) continue
            if (ASN1ObjectIdentifier.getInstance(sequence.getObjectAt(0)) != oid) continue
            val value = sequence.getObjectAt(sequence.size() - 1)
            return (value as? DEROctetString)?.octets ?: runCatching { value.toASN1Primitive().getEncoded(ASN1Encoding.DER) }.getOrNull()
        }
        return null
    }

    /** The BIT STRING contents of a subject public key: the 65-byte uncompressed point, for P-256. */
    private fun uncompressedPointOf(info: SubjectPublicKeyInfo): ByteArray = info.publicKeyData.bytes

    /** One end of a validity window, in epoch seconds; a certificate whose time is not a `Time` has no readable window. */
    private fun validityDate(validity: ASN1Sequence, index: Int): Long? =
        when (val element = validity.getObjectAtOrNull(index)) {
            is ASN1UTCTime -> element.date
            is ASN1GeneralizedTime -> element.date
            else -> null
        }?.let { it.time / 1000 }

    // ---- minting internals -------------------------------------------------------------------------

    private fun build(
        subject: X500Name,
        issuer: X500Name,
        issuerPrivateKey: BigInteger,
        subjectPublicKey: ByteArray,
        notBeforeEpochSeconds: Long,
        notAfterEpochSeconds: Long,
        authorityKeyId: ByteArray?,
        certificateAuthority: Boolean,
        keyCertSign: Boolean,
    ): ByteArray {
        val spki = SubjectPublicKeyInfo(
            AlgorithmIdentifier(OID_EC_PUBLIC_KEY, OID_SECP256R1),
            org.bouncycastle.asn1.DERBitString(subjectPublicKey),
        )
        val subjectKeyId = MatterCrypto.sha256(subjectPublicKey).copyOfRange(0, 20)
        val extensions = DERSequence(
            vectorOf(
                // A leaf carries no basicConstraints. RFC 5280 requires the extension of a CA and only forbids
                // `CA:TRUE` on a leaf that has it; the device reads it to decide whether a certificate may issue a
                // fabric (`ValidateChipRCAC` demands `IsCA`, `CHIPCert.cpp:1135`) and never asks a node certificate,
                // so on a NOC it is 20 bytes of question nobody asks — and a NOC is the one certificate whose size
                // the device's message reassembly, not its certificate parser, is the limit on.
                OID_BASIC_CONSTRAINTS.takeIf { certificateAuthority }?.let {
                    Extension(it, true, der(BasicConstraints(certificateAuthority)))
                },
                Extension(
                    OID_KEY_USAGE,
                    true,
                    der(
                        KeyUsage(
                            if (keyCertSign) KeyUsage.keyCertSign or KeyUsage.cRLSign
                            else KeyUsage.digitalSignature,
                        ),
                    ),
                ),
                // A leaf carries the extended key usages the SDK's own generator stamps, in its order: client auth
                // first, server auth second (`GenerateChipX509Cert.cpp:213-218`). Order is load-bearing because the
                // bytes minted here are the bytes the device verifies, and any peer that reads the installed chain
                // back sees this order. It is not decoration: installing a fabric validates the chain with serverAuth
                // among the required purposes (`FabricTable.cpp:345`, `CHIPCertificateSet.h:71`), and a certificate
                // missing the extension outright fails the check at `CHIPCert.cpp:302-309` with
                // `CHIP_ERROR_CERT_USAGE_NOT_ALLOWED` — an error the NOC response table has no row for, so it arrives
                // as bare `InvalidNOC` with no reason text, which is the refusal this bench returned for every chain
                // content variant tried. A CA carries no extended key usage: the SDK's CA path stamps key usage only
                // (`:210`), and the root's validation never asks the question — the asymmetry that let this app's
                // root install succeed while its NOC was refused.
                Extension(
                    OID_EXTENDED_KEY_USAGE,
                    true,
                    der(DERSequence(vectorOf(KeyPurposeId.id_kp_clientAuth, KeyPurposeId.id_kp_serverAuth))),
                ).takeIf { !certificateAuthority },
                Extension(OID_SUBJECT_KEY_ID, false, der(SubjectKeyIdentifier(subjectKeyId))),
                // A root is its own issuer, and the SDK's validator insists on exactly that: for an RCAC the AKID
                // must equal the SKID (`CHIPCert.cpp:1885-1976`), so this is not decoration but a required field
                // that happens to be self-referential.
                (authorityKeyId ?: subjectKeyId.takeIf { certificateAuthority })?.let {
                    Extension(OID_AUTHORITY_KEY_ID, false, der(AuthorityKeyIdentifier(it)))
                },
            ),
        )
        // One signature per mint. The serial is still a size lever - a positive DER integer whose leading bit is
        // set carries a sign byte, and so do an ECDSA signature's two halves - but the leg of the run that priced
        // that lever is gone; see the class header's third point and [randomSerial].
        val body = DERSequence(
            vectorOf(
                DERTaggedObject(true, 0, ASN1Integer(2L)),
                ASN1Integer(randomSerial()),
                AlgorithmIdentifier(OID_ECDSA_WITH_SHA256),
                issuer,
                DERSequence(vectorOf(time(notBeforeEpochSeconds), time(notAfterEpochSeconds))),
                subject,
                spki,
                DERTaggedObject(true, 3, extensions),
            ),
        )
        val signature = MatterEcdsa.rawToDer(MatterEcdsa.sign(issuerPrivateKey, body.encoded))
        return DERSequence(
            vectorOf(body, AlgorithmIdentifier(OID_ECDSA_WITH_SHA256), DERBitString(signature)),
        ).encoded
    }

    /** A DER `ASN1EncodableVector` from an optional-then-filtered list, so callers can express absent extensions. */
    private fun vectorOf(vararg elements: ASN1Encodable?): ASN1EncodableVector {
        val vector = ASN1EncodableVector()
        elements.filterNotNull().forEach { vector.add(it) }
        return vector
    }

    /**
     * An authority key identifier naming the issuing key by identifier — the form Matter uses, because the SDK
     * compares AKID bytes to the parent's SKID bytes and never resolves a `GeneralNames` issuer.
     */
    private fun authorityKeyIdentifier(keyIdentifier: ByteArray): AuthorityKeyIdentifier =
        AuthorityKeyIdentifier(keyIdentifier)

    /** A DN built from Matter's private OIDs; see [dnValue] for how each value is written. */
    private fun matterName(attributes: List<Pair<ASN1ObjectIdentifier, Long>>): X500Name =
        withMatterAttributes(attributes)

    /**
     * The subject a Matter certificate names. Ids are the private-OID attributes of [matterName]; a common name is
     * appended only for the certificates that carry one — a DAC's serial number string, and nothing in an
     * operational certificate, whose subject is ids and nothing else.
     */
    private fun withMatterAttributes(
        attributes: List<Pair<ASN1ObjectIdentifier, Long>>,
        commonName: String? = null,
    ): X500Name {
        val builder = X500NameBuilder()
        for ((oid, value) in attributes) {
            builder.addRDN(oid, DERUTF8String(dnValue(oid, value)))
        }
        commonName?.let { builder.addRDN(BCStyle.CN, DERUTF8String(it)) }
        return builder.build()
    }

    /** Time as X.509 `Time`: UTCTime through 2049 (the form chip-cert writes and the SDK parses), GeneralizedTime after. */
    private fun time(epochSeconds: Long): ASN1Primitive =
        if (epochSeconds < 2524608000L) {
            ASN1UTCTime(Date(epochSeconds * 1000))
        } else {
            ASN1GeneralizedTime(Date(epochSeconds * 1000))
        }

    private fun randomSerial(): BigInteger {
        // `kMaxCertificateSerialSize` is 20, and the SDK's own writer puts a plain integer on the wire without
        // padding it out (`GenerateChipX509Cert.cpp:357`), so real Matter certificates carry short serials. Two
        // random bytes with the top bit clear matches that: the clear top bit is what keeps the DER encoding at
        // four bytes instead of five, since a positive integer whose leading bit is set needs a sign byte, and
        // every byte not spent here is one the device does not have to reassemble. Two bytes of randomness is a
        // thin space to collide in, and this app mints one fabric per run and deletes it; that is a trade it can
        // afford to make, and says so rather than discovering it later.
        // The measurement behind the parsimony, kept from the size ceiling it once defined: the Leviton bench unit
        // closed its BLE link without answering a 559-byte `AddTrustedRootCertificate` invocation (2026-11-06 at
        // 17:38), and the largest message it sent itself in that session was 502 bytes - the DAC-and-PAI report. A
        // certificate inside its own field's bound can still be too fat for that reassembly, and that failure
        // answers nothing at all. The mint used to roll this serial up to eight times looking for a certificate
        // under 460 bytes; the install leg that would have paid for a fat one now carries the smaller TLV form, so
        // one signature per mint is enough and no minted size is gated here.
        var value: BigInteger
        do {
            value = BigInteger(1, MatterCrypto.randomBytes(2)).and(BigInteger.valueOf(0x7FFF))
        } while (value.signum() == 0)
        return value
    }

    private fun der(value: org.bouncycastle.asn1.ASN1Encodable): DEROctetString =
        DEROctetString(value.toASN1Primitive().getEncoded(ASN1Encoding.DER))

    private fun identifierBytes(candidate: ByteArray): ByteArray =
        runCatching { AuthorityKeyIdentifier.getInstance(candidate).keyIdentifier }.getOrDefault(candidate)

    private fun fitToFieldLimit(der: ByteArray, what: String): ByteArray {
        if (der.size > MAX_CERTIFICATE_DER_BYTES) {
            throw MatterException(
                "$what is ${der.size} bytes of DER, past the $MAX_CERTIFICATE_DER_BYTES any firmware allows for a" +
                    " certificate at all (kMaxDERCertLength, CHIPCert.h:57); the DN is the only place to shrink",
            )
        }
        return der
    }

    /**
     * A subject or issuer attribute in Matter's hex DN form, or null when it is absent or unreadable. Reading is
     * width-agnostic on purpose: [dnValue] writes the fixed width a device re-renders to, and the attestation
     * certificates on this bench were minted by vendors that did not bother padding theirs.
     */
    fun hexAttribute(name: X500Name, oid: ASN1ObjectIdentifier): Long? =
        attributeValues(name, oid).firstOrNull()?.uppercase()?.toULongOrNull(16)?.toLong()

    private fun shortAttribute(name: X500Name, oid: ASN1ObjectIdentifier): Int? =
        attributeValues(name, oid).firstOrNull()?.removePrefix("0x")?.toIntOrNull(16)

    private fun stringAttribute(name: X500Name, oid: ASN1ObjectIdentifier): String? =
        attributeValues(name, oid).firstOrNull()

    private fun attributeValues(name: X500Name, oid: ASN1ObjectIdentifier): List<String> =
        name.getRDNs(oid).flatMap { rdn ->
            rdn.typesAndValues.map { it.value.toString().trim('"') }
        }

    /**
     * A Matter DN attribute value: the id as uppercase hex at the width the attribute type has. Not the number's own
     * width: a device that receives this certificate in the Matter TLV form carries the id as a number, rebuilds the
     * DER it verifies a signature over, and writes the digits back out at a fixed width (`EncodeToASN1`,
     * `CHIPCert.cpp:852-881`, widths `kChip64bitAttrUTF8Length`/`kChip32bitAttrUTF8Length` at `CHIPCert.h:51-52`).
     * A mint that writes fewer digits than that is a certificate whose signature covers bytes nothing recomputes:
     * the id `0x0FABFAB00000001` rendered as `FABFAB00000001` is fourteen characters against the rebuild's sixteen,
     * which is two bytes of difference in the subject and two more in the issuer of every leaf — a signature
     * mismatch the device reports as `kInvalidNOC` with no hint of what it disagreed about. It bites only ids whose
     * leading digit is zero — a random fabric id about once in sixteen mints, and every time for a device that asks
     * to be a small node: the bench unit asked to be node `00000000001849E8`, so its install could never have
     * succeeded, and the run's only clue was a status code that covers every certificate failure there is.
     *
     * The width is per attribute type, not per value: vendor and product ids are four digits (`IsChip64bitDNAttr`/
     * `IsChip32bitDNAttr`, `CHIPCert.h:735-749`, and the bench switch's own DAC at `109B`/`1011`), the CASE
     * authentication tag eight, every other Matter id sixteen. The table lives with the codec that rebuilds DER
     * from TLV so both sides of the wire state the rule once.
     */
    private fun dnValue(oid: ASN1ObjectIdentifier, value: Long): String {
        val hex = value.toULong().toString(16).uppercase()
        val width = MatterTlvCertificate.DnTag.forOid(oid)?.let { MatterTlvCertificate.DnTag.hexWidth(it) }
        return width?.let { hex.padStart(it, '0') } ?: if (hex.length % 2 == 0) hex else "0$hex"
    }


    /**
     * An id as a trail names it — the same sixteen digits a DN carries a 64-bit attribute with, or the word a
     * caller prints where a certificate names no id at all.
     */
    fun hex64(value: Long?): String =
        value?.toULong()?.toString(16)?.uppercase()?.padStart(16, '0') ?: "none"
}
