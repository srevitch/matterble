package app.matterble.protocol.credentials

import app.matterble.protocol.MatterException
import app.matterble.protocol.crypto.EcDomain
import app.matterble.protocol.crypto.MatterCrypto
import app.matterble.protocol.crypto.MatterEcdsa
import app.matterble.protocol.net.MATTER_PORT
import app.matterble.protocol.tlv.TlvTags
import app.matterble.protocol.tlv.TlvType
import app.matterble.protocol.tlv.TlvWriter
import java.math.BigInteger
import java.util.Base64

/**
 * The fabric this app creates, owns, and intends to delete.
 *
 * A Matter fabric is not a session and not a certificate: it is a name, two key pairs, two certificates and a
 * group key. This class is the whole of it, and it is the reason the throwaway fabric can be removed cleanly at
 * the end of a run — everything a later `RemoveFabric` or a re-opened CASE session needs is here, and nothing that
 * is not here can be recovered once app storage is cleared.
 *
 * What the device holds and what this class holds must agree exactly. The NOC the device stores was minted from
 * the public key the device chose itself (its NOCSR), so the device owns the operational private key and this
 * class keeps only a copy of the certificate it signed; the *root* key pair is the opposite case — this app holds
 * the private key and the device holds only the certificate, which is why a fabric can be attested to later but
 * never forged by the device.
 *
 * Identity rules are the SDK's, each one a refusal waiting to happen:
 * - a fabric id is anything but zero (`IsValidFabricId`, `DataModelTypes.h:169-172`);
 * - a node id must be an operational one: neither zero nor the wildcard
 *   (`IsOperationalNodeId`, checked on the `AddNOC` subject at `OperationalCredentialsCluster.cpp:486`);
 * - the compressed fabric id is derived, not chosen: HKDF-SHA256 over the root's uncompressed public key with the
 *   fabric id as salt (`CHIPCryptoPAL.cpp:799-836`) — the value DNS-SD advertises and CASE matches on;
 * - the identity protection key is used verbatim as the group key epoch; this tree has no `iasl` label-KDF at all
 *   (`AddNOC`'s `IPKValue` is 16 bytes, stored as given);
 * - a NOC names both ids: the leaf's subject carries a node id *and* a fabric id, because that is where the SDK
 *   reads a peer's fabric from (`ExtractNodeIdFabricIdFromOpCert`, `CHIPCert.cpp:1259-1290`, which answers
 *   `CHIP_ERROR_NOT_FOUND` when either RDN is absent) - a leaf naming no fabric tells the next device it is
 *   introduced to that its caller belongs to no fabric at all.
 */
data class FabricMaterial(
    val fabricId: Long,
    val rootKeyId: Long,
    /** The node id this fabric's administrator signs as: the `CaseAdminSubject` of `AddNOC` and the ACL subject. */
    val adminNodeId: Long,
    /** The node id the device operates under on this fabric. */
    val deviceNodeId: Long,
    /** Vendor of the *fabric*, which is what the commissioning window announces — not the device's vendor. */
    val vendorId: Int,
    val productId: Int,
    /** Fabric label as the device will show it; `UpdateFabricLabel` caps it at 32 bytes. */
    val label: String,
    val rootPrivateKey: BigInteger,
    val rootCertificate: ByteArray,
    /**
     * The private half of this app's own operational key pair. CASE is mutual: the device verifies our NOC
     * against the root it stored and signs its own answer with its operational key, so a fabric carries two
     * leaves — ours and the device's — and only one of them is ours to keep secret.
     */
    val operationalPrivateKey: BigInteger,
    /** Our node certificate: the leaf [adminNodeId] presents, minted from [operationalPrivateKey]. */
    val adminCertificate: ByteArray,
    val identityProtectionKey: ByteArray,
    val createdAtEpochSeconds: Long,
    /** The leaf this app signed for the device, once `AddNOC` has been answered; null before the first commit. */
    val deviceCertificate: ByteArray? = null,
    /** Fabric index the device assigned in its `NOCResponse`, which is what `RemoveFabric` has to name. */
    val deviceFabricIndex: Int? = null,
    /** Where the device said it was reachable, from its own `GeneralDiagnostics.NetworkInterfaces`. */
    val deviceAddress: String? = null,
    val devicePort: Int = MATTER_PORT,
) {

    /**
     * The root's public key as the 65-byte uncompressed point, tag byte included — the form a certificate carries
     * and the form the wire uses. The two identifiers Matter derives from a root key do *not* agree on it: a CASE
     * destination id HMACs the point whole (`GenerateCaseDestinationId`, `CASEDestinationId.cpp:32-60`, and the
     * spec's own vector in `TestCASESession.cpp:955-991` only reproduces with the tag byte present), while the
     * compressed fabric id hashes the raw coordinates with the tag dropped
     * (`GenerateCompressedFabricId`, `CHIPCryptoPAL.cpp:796-834`, which passes `ConstBytes() + 1`). Neither is
     * checked at the boundary in a way that would tell you: the result is simply a fabric neither side recognises.
     */
    val rootPublicKey: ByteArray get() = MatterCertificates.parse(rootCertificate).publicKey

    /** The same key without its uncompressed-point tag byte: 64 raw coordinates, the compressed-fabric KDF's input. */
    private val rootPublicKeyRaw: ByteArray get() = rootPublicKey.copyOfRange(1, rootPublicKey.size)

    /**
     * The compressed fabric id: `HKDF-SHA256` over the root key's raw coordinates with the fabric id big-endian as
     * salt and `"CompressedFabric"` as info, eight bytes output read back big-endian
     * (`GenerateCompressedFabricId`, `CHIPCryptoPAL.cpp:796-834`, decoded as in `FabricTable.cpp:210-214`). The SDK
     * decodes those eight bytes into an integer and stores that, with no post-processing anywhere in this revision
     * (`ComputePeerId`, which some documents credit with the masking, names no function here); the masking the
     * specification asks for - §4.14.2.4.1, so that a derived value never collides with the reserved peer
     * identifiers - is therefore applied on this side. It rewrites one bit in $2^{64}$ fabrics, and it is cheap
     * enough that the value this app publishes and the value a peer computes agree either way. It is the name this
     * fabric appears under in operational DNS-SD.
     */
    val compressedFabricId: Long by lazy {
        var value = 0L
        rawCompressedFabricIdBytes.forEach { value = (value shl 8) or (it.toLong() and 0xFF) }
        maskReservedOperationalId(value)
    }

    /** The eight raw KDF bytes, before this side's masking: what the device salts and advertises with. */
    private val rawCompressedFabricIdBytes: ByteArray by lazy {
        MatterCrypto.hkdfSha256(
            ikm = rootPublicKeyRaw,
            salt = bigEndian(fabricId),
            info = COMPRESSED_FABRIC_INFO,
            length = 8,
        )
    }

    /**
     * The operational group key this fabric's identity protection key becomes once installed: HKDF-SHA256 over the
     * raw IPK with the compressed fabric id as salt and `"GroupKey v1.0"` as info, sixteen bytes out
     * (`DeriveGroupOperationalKey`, `CHIPCryptoPAL.cpp:864-873`). The device stores only this derived form, and a
     * CASE handshake hashes it on both sides: Sigma1's destination identifier (`RecoverInitiatorIpk`,
     * `CASESession.cpp:641-675` on the initiator, `FindLocalNodeFromDestinationId`, `:947-1000` on the responder),
     * the Sigma2 and Sigma3 salts, and the session-key salt. The raw key AddNOC carries is the input to this
     * derivation, never itself an input to the handshake.
     */
    val operationalIdentityKey: ByteArray by lazy {
        MatterCrypto.hkdfSha256(
            ikm = identityProtectionKey,
            salt = rawCompressedFabricIdBytes,
            info = GROUP_OPERATIONAL_KEY_INFO,
            length = 16,
        )
    }

    /**
     * [adminCertificate] in Matter-TLV form: the record's DER re-encoded field by field and re-signed. The device's
     * CASE path parses the Sigma3 sender certificate only through TLV — `ChipCertificateSet::LoadCert` admits no DER
     * branch (`CHIPCert.cpp:128-139` inside `FabricTable::VerifyCredentials`, `FabricTable.cpp:401-433`) — and it
     * bounds the octet string at `kMaxCHIPCertLength` = 400 before parsing (`CASESession.cpp:2051`, `:2075`), which
     * this mint's ~480-byte DER fails on both counts while its ~250-byte TLV form passes. ECDSA signing here is
     * deterministic, so a record re-encodes to the same bytes every time and no resumption identity shifts.
     */
    val adminCertificateTlv: ByteArray by lazy { MatterTlvCertificate.encodeTlv(adminCertificate, rootPrivateKey) }

    /**
     * The four inputs a CASE destination identifier is hashed over, as this fabric holds them. Named rather than
     * passed one at a time because [destinationId]'s only interesting caller varies exactly one of them and reports
     * which, and a signature of five optional parameters lets two of them drift together unnoticed.
     */
    data class HashedInputs(
        val identityProtectionKey: ByteArray,
        val responderPublicKey: ByteArray,
        val fabricId: Long,
        val nodeId: Long,
    )

    /** This fabric's own inputs: what a handshake offers unless a caller varies them. */
    val hashedInputs: HashedInputs
        get() = HashedInputs(operationalIdentityKey, rootPublicKey, fabricId, deviceNodeId)

    /**
     * Destination identifier for a CASE handshake: the only thing that tells a device *which* fabric is calling.
     * [vary] exists for a run that was refused one and wants to know which input the device hashes differently; it
     * defaults to this fabric's own reading, and see [DestinationIdVariants] for the variants worth asking about.
     */
    fun destinationId(initiatorRandom: ByteArray, vary: (HashedInputs) -> HashedInputs = { it }): ByteArray {
        val inputs = vary(hashedInputs)
        return caseDestinationId(
            inputs.identityProtectionKey,
            initiatorRandom,
            inputs.responderPublicKey,
            inputs.fabricId,
            inputs.nodeId,
        )
    }

    /**
     * Mints the device's NOC over the public key in its NOCSR. The device owns the matching private key — this
     * app keeps only what it signed — which is why `CommissioningComplete` and every later command this app
     * sends is signed by [adminCertificate]'s key and never by the device's own.
     */
    fun mintDeviceCertificate(subjectPublicKey: ByteArray): ByteArray = MatterCertificates.mintLeafCertificate(
        issuerCertificate = rootCertificate,
        issuerPrivateKey = rootPrivateKey,
        subjectPublicKey = subjectPublicKey,
        subject = listOf(
            MatterCertificates.OID_MATTER_NODE_ID to deviceNodeId,
            MatterCertificates.OID_MATTER_FABRIC_ID to fabricId,
        ),
    )


    /**
     * Serialises the whole fabric — private keys included — as one TLV blob in base64, for the encrypted store
     * and for the export a user can carry to another install. Deliberately self-describing: a record that cannot
     * be read without this build's layout is a record that dies with the build.
     */
    fun serialize(): String {
        val writer = TlvWriter()
        writer.openContainer(TlvTags.anonymous(), TlvType.LIST)
        writer.putUInt(TlvTags.context(TAG_FABRIC_ID), fabricId.toULong().toLong())
        writer.putUInt(TlvTags.context(TAG_ROOT_KEY_ID), rootKeyId.toULong().toLong())
        writer.putUInt(TlvTags.context(TAG_ADMIN_NODE_ID), adminNodeId.toULong().toLong())
        writer.putUInt(TlvTags.context(TAG_DEVICE_NODE_ID), deviceNodeId.toULong().toLong())
        writer.putUInt(TlvTags.context(TAG_VENDOR_ID), vendorId.toLong())
        writer.putUInt(TlvTags.context(TAG_PRODUCT_ID), productId.toLong())
        writer.putUtf8(TlvTags.context(TAG_LABEL), label)
        writer.putByteString(TlvTags.context(TAG_ROOT_PRIVATE_KEY), EcDomain.bigEndian(rootPrivateKey))
        writer.putByteString(TlvTags.context(TAG_ROOT_CERTIFICATE), rootCertificate)
        writer.putByteString(TlvTags.context(TAG_IPK), identityProtectionKey)
        writer.putUInt(TlvTags.context(TAG_CREATED_AT), createdAtEpochSeconds)
        writer.putByteString(TlvTags.context(TAG_ADMIN_CERTIFICATE), adminCertificate)
        writer.putByteString(TlvTags.context(TAG_OPERATIONAL_PRIVATE_KEY), EcDomain.bigEndian(operationalPrivateKey))
        deviceCertificate?.let { writer.putByteString(TlvTags.context(TAG_DEVICE_CERTIFICATE), it) }
        deviceFabricIndex?.let { writer.putUInt(TlvTags.context(TAG_DEVICE_FABRIC_INDEX), it.toLong()) }
        deviceAddress?.let { writer.putUtf8(TlvTags.context(TAG_DEVICE_ADDRESS), it) }
        writer.putUInt(TlvTags.context(TAG_DEVICE_PORT), devicePort.toLong())
        writer.closeContainer()
        return Base64.getEncoder().encodeToString(writer.bytes())
    }

    companion object {

        private const val COMPRESSED_FABRIC_INFO = "CompressedFabric"

        /** Info string of the group operational key KDF (`kGroupSecurityInfo`, `CHIPCryptoPAL.cpp:848`). */
        private const val GROUP_OPERATIONAL_KEY_INFO = "GroupKey v1.0"

        private const val TAG_FABRIC_ID = 1
        private const val TAG_ROOT_KEY_ID = 2
        private const val TAG_ADMIN_NODE_ID = 3
        private const val TAG_DEVICE_NODE_ID = 4
        private const val TAG_VENDOR_ID = 5
        private const val TAG_PRODUCT_ID = 6
        private const val TAG_LABEL = 7
        private const val TAG_ROOT_PRIVATE_KEY = 8
        private const val TAG_ROOT_CERTIFICATE = 9
        private const val TAG_IPK = 10
        private const val TAG_CREATED_AT = 11
        private const val TAG_ADMIN_CERTIFICATE = 12
        private const val TAG_DEVICE_CERTIFICATE = 13
        private const val TAG_DEVICE_FABRIC_INDEX = 14
        private const val TAG_DEVICE_ADDRESS = 15
        private const val TAG_DEVICE_PORT = 16
        private const val TAG_OPERATIONAL_PRIVATE_KEY = 17

        /** Id values the protocol reads as a flag rather than an identity; see [randomOperationalId]. */
        private val RESERVED_OPERATIONAL_IDS = setOf(0L, -1L, -2L, -3L)

        /**
         * Draws a fresh fabric: ids by rejection sampling over the legal ranges, two key pairs, one root
         * certificate. Nothing here touches the network, so a run that fails before `AddNOC` has cost a device
         * nothing — the material is discarded with the run.
         */
        fun generate(vendorId: Int, productId: Int, label: String): FabricMaterial {
            require(label.toByteArray(Charsets.UTF_8).size <= LABEL_MAX_BYTES) {
                "fabric label is ${label.toByteArray(Charsets.UTF_8).size} bytes; UpdateFabricLabel accepts $LABEL_MAX_BYTES"
            }
            val rootKey = MatterEcdsa.generatePrivateKey()
            val fabricId = randomOperationalId()
            val rootKeyId = randomOperationalId()
            val rootCertificate = MatterCertificates.mintRoot(rootKey, rootKeyId, fabricId)
            val adminNodeId = randomOperationalId()
            val deviceNodeId = randomOperationalId()
            val operationalKey = MatterEcdsa.generatePrivateKey()
            val adminCertificate = MatterCertificates.mintLeafCertificate(
                issuerCertificate = rootCertificate,
                issuerPrivateKey = rootKey,
                subjectPublicKey = MatterEcdsa.publicKeyOf(operationalKey),
                subject = listOf(
                    MatterCertificates.OID_MATTER_NODE_ID to adminNodeId,
                    MatterCertificates.OID_MATTER_FABRIC_ID to fabricId,
                ),
            )
            return FabricMaterial(
                fabricId = fabricId,
                rootKeyId = rootKeyId,
                adminNodeId = adminNodeId,
                deviceNodeId = deviceNodeId,
                vendorId = vendorId,
                productId = productId,
                label = label,
                rootPrivateKey = rootKey,
                rootCertificate = rootCertificate,
                operationalPrivateKey = operationalKey,
                adminCertificate = adminCertificate,
                identityProtectionKey = ByteArray(16).also { MatterCrypto.random.nextBytes(it) },
                createdAtEpochSeconds = System.currentTimeMillis() / 1000,
            )
        }

        /** Reads back [serialize]; [MatterException] naming the missing field when the blob is not ours. */
        fun deserialize(text: String): FabricMaterial {
            val bytes = runCatching { Base64.getDecoder().decode(text.trim()) }
                .getOrElse { throw MatterException("the stored fabric is not base64: ${it.message}") }
            val root = runCatching { app.matterble.protocol.tlv.TlvNode.parseSingle(bytes) }
                .getOrElse { throw MatterException("the stored fabric is not TLV: ${it.message}") }

            fun unsigned(tag: Int, what: String): Long =
                root.intAt(tag) ?: throw MatterException("the stored fabric carries no $what")

            fun address(tag: Int): String? = root.stringAt(tag)

            val addressValue = address(TAG_DEVICE_ADDRESS)
            return FabricMaterial(
                fabricId = unsigned(TAG_FABRIC_ID, "fabric id"),
                rootKeyId = unsigned(TAG_ROOT_KEY_ID, "root key id"),
                adminNodeId = unsigned(TAG_ADMIN_NODE_ID, "administrator node id"),
                deviceNodeId = unsigned(TAG_DEVICE_NODE_ID, "device node id"),
                vendorId = unsigned(TAG_VENDOR_ID, "vendor id").toInt(),
                productId = unsigned(TAG_PRODUCT_ID, "product id").toInt(),
                label = root.stringAt(TAG_LABEL) ?: "",
                rootPrivateKey = EcDomain.scalarFromBigEndian(root.byteStringAt(TAG_ROOT_PRIVATE_KEY) ?: ByteArray(0)),
                rootCertificate = root.byteStringAt(TAG_ROOT_CERTIFICATE) ?: ByteArray(0),
                identityProtectionKey = root.byteStringAt(TAG_IPK) ?: ByteArray(0),
                createdAtEpochSeconds = unsigned(TAG_CREATED_AT, "creation time"),
                deviceCertificate = root.byteStringAt(TAG_DEVICE_CERTIFICATE),
                adminCertificate = root.byteStringAt(TAG_ADMIN_CERTIFICATE) ?: ByteArray(0),
                operationalPrivateKey = EcDomain.scalarFromBigEndian(
                    root.byteStringAt(TAG_OPERATIONAL_PRIVATE_KEY) ?: ByteArray(0),
                ),
                deviceFabricIndex = root.intAt(TAG_DEVICE_FABRIC_INDEX)?.toInt(),
                deviceAddress = addressValue,
                devicePort = root.intAt(TAG_DEVICE_PORT)?.toInt() ?: MATTER_PORT,
            )
        }

        /**
         * Draws a fresh 64-bit Matter identity. What the protocol asks of one is only that it not be the value the
         * protocol itself reserves: zero ("no fabric"/"no node") and all-ones (wildcard) are out, as is the small
         * band a device may hold for its own use. Beyond that the range is this app's own choice, and it is narrow
         * on purpose: `MatterCertificates` writes a DN attribute at the number's own width, so sixteen hex digits
         * would widen the subject and the issuer of every leaf this fabric mints - bytes the compressed-beacon and
         * Bluetooth measurements in the README have an opinion about. The bench device's own attestation certificates
         * do the same thing, naming their vendor in four digits.
         */
        private fun randomOperationalId(): Long =
            generateSequence { 0x1000L + MatterCrypto.random.nextInt(0xFF_0000).toLong() }
                .first { it !in RESERVED_OPERATIONAL_IDS }

        /**
         * §4.14.2.4.1's rule for a derived identifier: all-zeros and all-ones are taken, so the low bit is set or
         * cleared to move a derived value off them. Applied here to the compressed fabric id, which is derived
         * rather than drawn and so can land on either only by chance.
         */
        fun maskReservedOperationalId(value: Long): Long = when (value) {
            0L -> 1L
            -1L -> -2L
            else -> value
        }

        /** The `fabric id → 8 bytes big-endian` form the compressed-fabric salt uses. */
        fun bigEndian(value: Long): ByteArray =
            java.nio.ByteBuffer.allocate(8).putLong(value).array()

        /** Matter's TLV-embedded integers are little-endian (`5.1.3`), which is also how the CASE destination id builds them. */
        fun littleEndian(value: Long): ByteArray =
            java.nio.ByteBuffer.allocate(8).order(java.nio.ByteOrder.LITTLE_ENDIAN).putLong(value).array()

        /**
         * `CASEDestinationId::GenerateDestinationId` (`CASEDestinationId.cpp:41-63`): HMAC-SHA256 keyed on the
         * fabric's identity protection key over the initiator's random, the responder's root public key, and the
         * initiator's fabric and node ids little-endian. It is a *destination* identifier in name only: the
         * responder brute-forces its fabrics against it, so a wrong key here does not fail loudly, it simply
         * answers "no shared root".
         */
        fun caseDestinationId(
            identityProtectionKey: ByteArray,
            initiatorRandom: ByteArray,
            rootPublicKey: ByteArray,
            fabricId: Long,
            nodeId: Long,
        ): ByteArray = MatterCrypto.hmacSha256(
            identityProtectionKey,
            initiatorRandom,
            rootPublicKey,
            littleEndian(fabricId),
            littleEndian(nodeId),
        )

        /** The 32-byte ceiling of `UpdateFabricLabel` (`FabricTable.h:48`). */
        const val LABEL_MAX_BYTES = 32
    }
}
