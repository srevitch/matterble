package app.matterble.protocol.cluster

import app.matterble.protocol.MatterException
import app.matterble.protocol.credentials.MatterTlvCertificate
import app.matterble.protocol.credentials.MatterCertificates
import app.matterble.protocol.im.AttributePath
import app.matterble.protocol.im.ImClient
import app.matterble.protocol.im.ImCodec
import app.matterble.protocol.tlv.TlvNode
import app.matterble.protocol.tlv.TlvTags
import java.io.ByteArrayOutputStream

/**
 * OperationalCredentials (0x003E): attestation, the NOCSR, adding a NOC, and removing a fabric again. The
 * command codes, field tags, sizes and enumerations come from the ZCL data model
 * (`operational-credentials-cluster.xml`); what each status means for the caller is written beside it.
 */
class OperationalCredentialsClient(
    private val im: ImClient,
    private val endpoint: Int = Clusters.ROOT_NODE_ENDPOINT,
) {
    /**
     * `AttestationResponse` raw fields. The caller verifies the signature, over the elements joined with
     * the attestation challenge (this run's nonce); nothing is checked, as the app keeps no PAA store and
     * the fabric is thrown away.
     */
    data class AttestationData(val elements: ByteArray, val signature: ByteArray)

    /**
     * `CSRResponse` raw fields. [csrDer] is the PKCS#10 request from the NOCSRElements TLV (tag 1 is the
     * DER, tag 2 the CSR nonce - `DeviceAttestationConstructor.cpp:38-45`); a device omitting the nonce is
     * tolerated, one omitting the CSR is not.
     */
    data class CertificationRequestData(
        val nocsrElements: ByteArray,
        val signature: ByteArray,
        val csrDer: ByteArray,
    )

    /**
     * A `NOCResponse`. [interactionModelStatus] is true when the code is an interaction-model rejection
     * rather than a [NodeOperationalCertStatus] value; the two spaces share no numbering. [answered] is false
     * when the command was settled by an acknowledgement or a bare status and no `NOCResponse` body arrived,
     * which leaves the status read as success while saying nothing about what the device did with it.
     */
    data class NocResult(
        val status: Int,
        val fabricIndex: Int?,
        val debugText: String,
        val interactionModelStatus: Boolean,
        val answered: Boolean = true,
    ) {
        val isSuccess: Boolean get() = !interactionModelStatus && status == NodeOperationalCertStatus.OK

        fun describe(): String {
            val label = if (interactionModelStatus) {
                "interaction-model"
            } else {
                NodeOperationalCertStatus.name(status)
            }
            return label + if (debugText.isNotBlank()) " (${debugText.take(120)})" else ""
        }
    }

    /** One entry of the `Fabrics` attribute; a fabric-scoped structure the device may report partially. */
    data class FabricDescriptor(
        val rootPublicKey: ByteArray?,
        val vendorId: Int?,
        val fabricId: Long?,
        val nodeId: Long?,
        val label: String?,
        val fabricIndex: Int,
    )

    /**
     * `AttestationRequest` (0x00). The nonce is exactly 32 bytes: a shorter one is refused `INVALID_COMMAND`
     * before the server reads the rest of the arguments; the length is checked here, not on the wire.
     */
    suspend fun attestationRequest(nonce: ByteArray): AttestationData {
        require(nonce.size == NONCE_LENGTH) {
            "the attestation nonce is ${nonce.size} bytes; AttestationNonce is fixed at $NONCE_LENGTH and" +
                " the device answers any other length INVALID_COMMAND"
        }
        val data = im.invoke(
            endpoint, CLUSTER, COMMAND_ATTESTATION_REQUEST,
            fields = { putByteString(TlvTags.context(0), nonce) },
        ).requireData("AttestationRequest")
            ?: throw MatterException("AttestationRequest was accepted but carried no data")
        return AttestationData(
            elements = data.byteStringAt(0)
                ?: throw MatterException("the AttestationResponse carried no AttestationElements"),
            signature = data.byteStringAt(1)
                ?: throw MatterException("the AttestationResponse carried no AttestationSignature"),
        )
    }

    /**
     * `CertificateChainRequest` (0x02) for one [type] ([CertificateChainType]), reassembling the whole
     * certificate. A device that segments its answer marks it with `TotalDocumentSize` and a `NextSegmentID`;
     * each further segment is asked for under that id with the largest segment the data model allows, and the
     * segments are concatenated until the length reaches the advertised total. The first request carries
     * neither the segment id nor the size, as an unsegmented device expects. Segmentation is capped
     * because a device that keeps advertising a larger total than it sends would otherwise spin forever.
     */
    suspend fun certificateChain(type: Int): ByteArray {
        val out = ByteArrayOutputStream()
        var collected = 0
        var segmentId: Int? = null
        for (segment in 0 until MAX_SEGMENT_COUNT) {
            val data = im.invoke(
                endpoint, CLUSTER, COMMAND_CERTIFICATE_CHAIN_REQUEST,
                fields = {
                    putUIntWidth(TlvTags.context(0), type.toLong(), 1)
                    segmentId?.let {
                        putUIntWidth(TlvTags.context(2), it.toLong(), 2)
                        putUIntWidth(TlvTags.context(3), MAX_SEGMENT_SIZE.toLong(), 2)
                    }
                },
            ).requireData("CertificateChainRequest")
                ?: throw MatterException("CertificateChainRequest carried no data")
            val cert = data.byteStringAt(0)
                ?: throw MatterException("the CertificateChainResponse carried no Certificate")
            out.write(cert)
            collected += cert.size
            val total = data.intAt(1)?.toInt()
            if (total == null || collected >= total) return out.toByteArray()
            segmentId = data.intAt(2)?.toInt() ?: (segmentId ?: 0) + 1
        }
        throw MatterException(
            "the certificate chain for ${CertificateChainType.name(type)} did not complete in" +
                " $MAX_SEGMENT_COUNT segments; the device sent $collected bytes before giving out"
        )
    }

    /**
     * `CSRRequest` (0x04). The nonce is 32 bytes and becomes the challenge the signature is checked against
     * later, so a wrong length would surface as a far-from-cause verification failure; it is refused here
     * on the same basis as the attestation nonce.
     */
    suspend fun csrRequest(nonce: ByteArray, forUpdateNoc: Boolean = false): CertificationRequestData {
        require(nonce.size == NONCE_LENGTH) {
            "the CSR nonce is ${nonce.size} bytes; CSRNonce is fixed at $NONCE_LENGTH; the device answers" +
                " any other length INVALID_COMMAND"
        }
        val data = im.invoke(
            endpoint, CLUSTER, COMMAND_CSR_REQUEST,
            fields = {
                putByteString(TlvTags.context(0), nonce)
                if (forUpdateNoc) putBool(TlvTags.context(1), true)
            },
        ).requireData("CSRRequest") ?: throw MatterException("CSRRequest was accepted but carried no data")
        val nocsr = data.byteStringAt(0) ?: throw MatterException("the CSRResponse carried no NOCSRElements")
        val signature = data.byteStringAt(1)
            ?: throw MatterException("the CSRResponse carried no AttestationSignature")
        val decoded = runCatching { TlvNode.parseSingle(nocsr) }
            .getOrElse { throw MatterException("the NOCSRElements were not readable as TLV: ${it.message}") }
        val csrDer = decoded.byteStringAt(NOCSR_CSR_TAG)
            ?: throw MatterException("the NOCSRElements carried no CSR at tag $NOCSR_CSR_TAG")
        return CertificationRequestData(nocsrElements = nocsr, signature = signature, csrDer = csrDer)
    }

    /**
     * `AddTrustedRootCertificate` (0x0B). The root must reach the device before `AddNOC`, which is answered
     * `InvalidNOC` where no root has been installed (`OperationalCredentialsCluster.cpp:482`).
     *
     * [rootCertificate] may arrive in either certificate form this field allows - X.509/DER or the Matter TLV form
     * - because the receiver sniffs the form before it decodes (`CHIPCert.cpp`'s DER sniff, which is also how the
     * device's own DAC and PAI reach a commissioner). What the handler then measures is the *byte count*, against
     * 400 (`OperationalCredentialsCluster.cpp:758`), whichever form those bytes are in: this run sends TLV, for
     * which 400 is a size the form was designed to fit rather than a wall in front of it. The local check below is
     * the format's own ceiling for the larger of the two forms, so an oversized certificate still reaches the device
     * and comes back as a readable refusal whose cause can be asked about -
     * [MatterTlvCertificate.MAX_CERTIFICATE_TLV_BYTES] is what that refusal is then read against - instead of a local
     * exception about a wire the device never saw.
     */
    suspend fun addTrustedRootCertificate(rootCertificate: ByteArray): CommandStatus {
        require(rootCertificate.size <= MatterCertificates.MAX_CERTIFICATE_DER_BYTES) {
            "the root is ${rootCertificate.size} bytes; no certificate in either form this field allows is legal " +
                "above ${MatterCertificates.MAX_CERTIFICATE_DER_BYTES}"
        }
        // The SDK's handler ends in `__SendCommandSuccessMsg` (`OperationalCredentialsServer.cpp`): installing a
        // root creates no fabric, so there is no `NOCResponse` to send and a success status is the whole answer.
        // A refusal does carry a `NOCResponse`, which is why the status transport is read as a refusal here rather
        // than as a transport failure.
        return im.invoke(
            endpoint, CLUSTER, COMMAND_ADD_TRUSTED_ROOT_CERTIFICATE,
            fields = { putByteString(TlvTags.context(0), rootCertificate) },
            expectsResponse = false,
        ).let { commandStatus(it) }
    }

    /**
     * `AddNOC` (0x06): installs the leaf and the IPK and grants the administrator. The IPK is fixed at 16 and the
     * administrator subject is checked as a valid operational node id (not zero, not all-ones). Both certificate
     * arguments take either form, as `addTrustedRootCertificate` does, and the handler bounds them the same way -
     * received bytes against 400 (`OperationalCredentialsCluster.cpp:466`) - which is why the leaf this app signs for
     * the device is converted to the TLV form before it is sent rather than trimmed inside DER. The optional
     * `ICACValue` is this client's to omit and it always omits it: the fabric this app mints has no intermediate
     * tier, and `FabricTable::VerifyCredentials` loads one only when present (`FabricTable.cpp:412-428`).
     */
    suspend fun addNoc(
        noc: ByteArray,
        ipk: ByteArray,
        caseAdminSubject: Long,
        adminVendorId: Int,
    ): NocResult {
        require(noc.size <= MatterCertificates.MAX_CERTIFICATE_DER_BYTES) {
            "the NOC is ${noc.size} bytes; no certificate in either form this field allows is legal above " +
                "${MatterCertificates.MAX_CERTIFICATE_DER_BYTES}"
        }
        require(ipk.size == IPK_LENGTH) { "the IPK is ${ipk.size} bytes; IPKValue is fixed at $IPK_LENGTH" }
        require(caseAdminSubject != 0L && caseAdminSubject != UNDEFINED_NODE_ID) {
            "the administrator subject $caseAdminSubject is not a valid operational node id" +
                " (zero, or the undefined all-ones id)"
        }
        return nocResult(
            im.invoke(
                endpoint, CLUSTER, COMMAND_ADD_NOC,
                fields = {
                    putByteString(TlvTags.context(0), noc)
                    putByteString(TlvTags.context(2), ipk)
                    putUIntWidth(TlvTags.context(3), caseAdminSubject, 8)
                    putUIntWidth(TlvTags.context(4), adminVendorId.toLong(), 2)
                },
            )
        )
    }

    /**
     * `UpdateFabricLabel` (0x09): names the fabric shown in another commissioner's UI. The 32-byte cap
     * is UTF-8 bytes, not characters, so a label that would be truncated is refused before the wire.
     * Sent as a command whose answer may be nothing but a status: the bench unit settled it with a Standalone
     * Ack and sent no `NOCResponse` (2026-11-07), and waiting for one that never arrives costs a cosmetic step
     * the whole response floor while the fail-safe it sits inside runs down. A `NOCResponse` is still read when
     * the device does send one, so a `LABEL_CONFLICT` or any other refusal keeps its reason.
     */
    suspend fun updateFabricLabel(label: String): NocResult {
        val bytes = label.toByteArray(Charsets.UTF_8)
        require(bytes.size <= MAX_LABEL_BYTES) {
            "the fabric label is ${bytes.size} UTF-8 bytes; Label is capped at $MAX_LABEL_BYTES"
        }
        return nocResult(
            im.invoke(
                endpoint, CLUSTER, COMMAND_UPDATE_FABRIC_LABEL,
                fields = { putByteString(TlvTags.context(0), bytes) },
                // The response is still the only opcode that counts as an answer - firmware sends a status-shaped
                // acknowledgement in front of it, and a client that settles on that leaves the response stranded.
                // What this step needs is leave-taking, not a looser definition of an answer: if the device settles
                // the command with an acknowledgement and nothing follows it, the wait ends on the acknowledgement.
                acknowledgementIsAnswer = true,
            )
        )
    }

    /** `RemoveFabric` (0x0A): drops the throwaway fabric; fabric indices run 1..254 (0 and 255 reserved). */
    suspend fun removeFabric(fabricIndex: Int): NocResult {
        require(fabricIndex in FABRIC_INDEX_MIN..FABRIC_INDEX_MAX) {
            "the fabric index $fabricIndex is outside $FABRIC_INDEX_MIN..$FABRIC_INDEX_MAX," +
                " the range a fabric_idx allows"
        }
        return nocResult(
            im.invoke(
                endpoint, CLUSTER, COMMAND_REMOVE_FABRIC,
                fields = { putUIntWidth(TlvTags.context(0), fabricIndex.toLong(), 1) },
            )
        )
    }

    /** `SupportedFabrics` (0x0002): the slot capacity, whose minimum the data model sets at 5. */
    suspend fun supportedFabrics(): Int? =
        im.readAttribute(endpoint, CLUSTER, ATTRIBUTE_SUPPORTED_FABRICS)?.int?.toInt()

    /** `CommissionedFabrics` (0x0003): how many slots are filled right now. */
    suspend fun commissionedFabrics(): Int? =
        im.readAttribute(endpoint, CLUSTER, ATTRIBUTE_COMMISSIONED_FABRICS)?.int?.toInt()

    /** `CurrentFabricIndex` (0x0005): the fabric this session resolves to, zero when the session has none. */
    suspend fun currentFabricIndex(): Int? =
        im.readAttribute(endpoint, CLUSTER, ATTRIBUTE_CURRENT_FABRIC_INDEX)?.int?.toInt()

    /** `TrustedRootCertificates` (0x0004): the installed root certificates, each an octet string. */
    suspend fun trustedRootCertificates(): List<ByteArray> {
        val value = im.readAttribute(endpoint, CLUSTER, ATTRIBUTE_TRUSTED_ROOT_CERTIFICATES)
            ?: return emptyList()
        return value.children.orEmpty().mapNotNull { it.runCatching { byteString }.getOrNull() }
    }

    /**
     * What a run needs once it has committed: the slot capacity, how full the device is, which fabric this
     * session is on, and every fabric it now carries. All four paths go in one read with
     * `fabricFiltered = false`: a filtered read hides every fabric but the invoking one, and the question a
     * second fabric raises is whether a *different* one is present, which filtering erases. A path that comes
     * back with a status - refused, or absent where unimplemented - becomes a null or empty field, not a
     * failure; this is a readout, not a transaction.
     */
    suspend fun readout(): FabricReadout {
        val ids = listOf(
            ATTRIBUTE_SUPPORTED_FABRICS, ATTRIBUTE_COMMISSIONED_FABRICS,
            ATTRIBUTE_CURRENT_FABRIC_INDEX, ATTRIBUTE_FABRICS,
        )
        val reports = im.read(
            ids.map { AttributePath(endpoint, CLUSTER, it) },
            fabricFiltered = false,
        )
        val values = reports.values.associateBy { it.attribute }
        return FabricReadout(
            supported = values[ATTRIBUTE_SUPPORTED_FABRICS]?.data?.int?.toInt(),
            commissioned = values[ATTRIBUTE_COMMISSIONED_FABRICS]?.data?.int?.toInt(),
            currentFabricIndex = values[ATTRIBUTE_CURRENT_FABRIC_INDEX]?.data?.int?.toInt(),
            fabrics = fabricDescriptors(values[ATTRIBUTE_FABRICS]?.data),
        )
    }

    private fun fabricDescriptors(value: TlvNode?): List<FabricDescriptor> =
        value?.children.orEmpty().mapNotNull { entry ->
            FabricDescriptor(
                rootPublicKey = entry.byteStringAt(1),
                vendorId = entry.intAt(2)?.toInt(),
                fabricId = entry.intAt(3),
                nodeId = entry.intAt(4),
                label = entry.stringAt(5),
                fabricIndex = entry.intAt(FABRIC_INDEX_FIELD)?.toInt() ?: 0,
            )
        }

    /** Maps a `NOCResponse` call to a [NocResult], reading a rejection's status as `commandStatus` does. */
    private fun nocResult(invocation: ImCodec.Invocation): NocResult = when (invocation) {
        is ImCodec.Invocation.Accepted -> NocResult(
            status = invocation.data?.intAt(0)?.toInt() ?: NodeOperationalCertStatus.OK,
            // `DebugText` is tag 1 and `FabricIndex` tag 2 (`SendNOCResponse`, `OperationalCredentialsCluster.cpp:179-197`);
            // read from the wrong pair, a refusal arrives with no reason attached, which is how a device that was
            // naming the failed check looked like one that refused to explain itself.
            fabricIndex = invocation.data?.intAt(2)?.toInt(),
            debugText = invocation.data?.textAt(1) ?: "",
            // An invocation settled by an ack or a bare status carries no body, and a caller that reports what
            // the device did with the command has to be able to tell that from a response that said.
            answered = invocation.data != null,
            interactionModelStatus = false,
        )
        // A cluster code describes this command and belongs to this table; a general code says nothing about
        // the cluster, so it is left for the caller to read against the interaction model.
        is ImCodec.Invocation.Rejected -> NocResult(
            status = invocation.clusterStatus ?: invocation.status,
            fabricIndex = null,
            debugText = invocation.debugText,
            interactionModelStatus = invocation.clusterStatus == null,
        )
    }

    companion object {
        /** One cluster per client, so the id is named once rather than spelled at every call. */
        private const val CLUSTER = Clusters.OPERATIONAL_CREDENTIALS

        const val COMMAND_ATTESTATION_REQUEST = 0x00
        const val COMMAND_CERTIFICATE_CHAIN_REQUEST = 0x02
        const val COMMAND_CSR_REQUEST = 0x04
        const val COMMAND_ADD_NOC = 0x06
        const val COMMAND_UPDATE_FABRIC_LABEL = 0x09
        const val COMMAND_REMOVE_FABRIC = 0x0A
        const val COMMAND_ADD_TRUSTED_ROOT_CERTIFICATE = 0x0B

        const val ATTRIBUTE_FABRICS = 0x0001
        const val ATTRIBUTE_SUPPORTED_FABRICS = 0x0002
        const val ATTRIBUTE_COMMISSIONED_FABRICS = 0x0003
        const val ATTRIBUTE_TRUSTED_ROOT_CERTIFICATES = 0x0004
        const val ATTRIBUTE_CURRENT_FABRIC_INDEX = 0x0005
        /** `AttestationNonce`, `CSRNonce` and `AttestationChallenge` are octet_string[32]. */
        const val NONCE_LENGTH = 32
        /** `IPKValue` is octet_string[16]. */
        const val IPK_LENGTH = 16
        /** `Label` is char_string[32]. */
        const val MAX_LABEL_BYTES = 32
        /** `FabricIndex` (`fabric_idx`) runs 1..254; 0 and 255 are reserved. */
        const val FABRIC_INDEX_MIN = 1
        const val FABRIC_INDEX_MAX = 254
        /** The undefined node id, `Node1` all-ones, which is not a valid operational node. */
        const val UNDEFINED_NODE_ID = -1L
        /** A fabric-scoped structure carries its index at tag 254 (`kFabricIndex`), not the ZCL fields. */
        const val FABRIC_INDEX_FIELD = 254
        /** `MaxSegmentSize` is int16u, min 600; 900 is the size requested for continuation segments. */
        const val MAX_SEGMENT_SIZE = 900
        /** A defensive bound on segmented `CertificateChainResponse` reassembly, not a data-model limit. */
        const val MAX_SEGMENT_COUNT = 8

        /** `OperationalCSRInfoId`: the CSR is tag 1 (`DeviceAttestationConstructor`). */
        const val NOCSR_CSR_TAG = 1
    }
}

/** What [readout] returns: the committed state of the device, or whatever of it could be read. */
data class FabricReadout(
    val supported: Int?,
    val commissioned: Int?,
    val currentFabricIndex: Int?,
    val fabrics: List<OperationalCredentialsClient.FabricDescriptor>,
)

/** `CertificateChainTypeEnum`: which attestation certificate `CertificateChainRequest` should return. */
object CertificateChainType {
    const val DAC = 0x01
    const val PAI = 0x02

    fun name(code: Int): String = when (code) {
        DAC -> "DAC"
        PAI -> "PAI"
        else -> "type 0x${code.toString(16)}"
    }
}

/**
 * `NodeOperationalCertStatusEnum`, the status space of `AddNOC`, `UpdateNOC`, `UpdateFabricLabel` and
 * `RemoveFabric`: a cluster status, not an interaction-model status. Each value names the next action.
 */
object NodeOperationalCertStatus {
    const val OK = 0x00
    const val INVALID_PUBLIC_KEY = 0x01
    const val INVALID_NODE_OP_ID = 0x02
    const val INVALID_NOC = 0x03
    const val MISSING_CSR = 0x04
    const val TABLE_FULL = 0x05
    const val INVALID_ADMIN_SUBJECT = 0x06
    const val FABRIC_CONFLICT = 0x09
    const val LABEL_CONFLICT = 0x0A
    const val INVALID_FABRIC_INDEX = 0x0B

    fun name(code: Int): String = when (code) {
        // The key in the NOC we sent does not match the key in the CSR the device produced.
        INVALID_PUBLIC_KEY -> "the NOC's public key does not match the device's CSR"
        // The node id in the NOC is not a valid operational node id.
        INVALID_NODE_OP_ID -> "the node id we minted is not a valid operational node id"
        // The whole chain we minted was rejected - its shape, its issuer, or its root.
        INVALID_NOC -> "the certificate chain we minted was rejected"
        // No pending key: the CSRRequest leg never landed, so there is nothing to bind a NOC to.
        MISSING_CSR -> "no pending CSR: the CSRRequest leg did not land"
        // No fabric slot free, in spite of any slot read done before the run started.
        TABLE_FULL -> "no fabric slot is free on the device"
        // The CaseAdminSubject is not a valid operational node id.
        INVALID_ADMIN_SUBJECT -> "the administrator subject is not a valid operational node id"
        // This fabric id already exists on the device; a fresh fabric needs a fresh id.
        FABRIC_CONFLICT -> "this fabric id already exists on the device"
        // The chosen label is already in use by another fabric.
        LABEL_CONFLICT -> "another fabric already uses that label"
        // The FabricIndex argument was outside 1..254 or names no fabric.
        INVALID_FABRIC_INDEX -> "the fabric index names no fabric on the device"
        else -> "status 0x${code.toString(16)}"
    }
}
