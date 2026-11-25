package app.matterble.protocol.commission

import app.matterble.protocol.MatterException
import app.matterble.protocol.cluster.AdministratorCommissioningClient
import app.matterble.protocol.cluster.CertificateChainType
import app.matterble.protocol.cluster.CommissioningError
import app.matterble.protocol.cluster.GeneralCommissioningClient
import app.matterble.protocol.cluster.GeneralDiagnosticsClient
import app.matterble.protocol.cluster.NodeOperationalCertStatus
import app.matterble.protocol.cluster.OperationalCredentialsClient
import app.matterble.protocol.credentials.FabricMaterial
import app.matterble.protocol.credentials.MatterCertificates
import app.matterble.protocol.credentials.MatterTlvCertificate
import app.matterble.protocol.crypto.MatterCrypto
import app.matterble.protocol.crypto.MatterEcdsa
import app.matterble.protocol.hexToBytes
import app.matterble.protocol.im.EventPath
import app.matterble.protocol.im.EventReport
import app.matterble.protocol.im.ImClient
import app.matterble.protocol.msg.ExchangeChannel
import app.matterble.protocol.msg.ImStatus
import app.matterble.protocol.msg.SecureChannelOpcode
import app.matterble.protocol.securechannel.CaseCommissioner
import app.matterble.protocol.securechannel.PaseCommissioner
import app.matterble.protocol.testdev.CaseResponder
import app.matterble.protocol.testdev.DeviceAttestationIdentity
import app.matterble.protocol.testdev.InMemoryLink
import app.matterble.protocol.testdev.SimulatedMatterDevice
import app.matterble.protocol.testdev.deviceRig
import app.matterble.protocol.tlv.TlvNode
import app.matterble.protocol.tlv.TlvTags
import app.matterble.protocol.tlv.TlvType
import app.matterble.protocol.tlv.buildTlv
import kotlinx.coroutines.runBlocking
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.DERBitString
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.pkcs.CertificationRequest
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.asn1.x509.Time
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.security.KeyPairGenerator
import java.security.Signature
import java.util.Date

/**
 * The whole commissioning stack, run against a simulated commissionee in this process: this app's PASE,
 * attestation, NOCSR, fabric, CASE and `CommissioningComplete` clients on one side, and a device that answers them
 * from its own reading of the SDK on the other.
 *
 * The arrangement is what makes the run worth executing. The device builds its NOCSR, its `Sigma2` and its session
 * keys out of the C++ (`CaseResponder`, `CertificationRequestBuilder`), not out of the Kotlin classes under test, so
 * a handshake that completes is evidence the two implementations agree on the wire — and the destination-identifier
 * vector below is what pins the value both halves are matching on.
 */
class CommissioneeTest {

    private val passcode = 20202021

    /** One device, one link, and the clients that speak to them; [fabric] is what the run installed. */
    private class Rig(val device: SimulatedMatterDevice, val link: InMemoryLink, val channel: ExchangeChannel) {
        val im = ImClient(channel)
        val credentials = OperationalCredentialsClient(im)
        val general = GeneralCommissioningClient(im)
        var fabric: FabricMaterial? = null
    }

    /**
     * One device, at the size bound named. This tree's handler compares the DER against 400 (`CHIPCert.h:166`, used
     * at `OperationalCredentialsCluster.cpp:466,758`) and therefore refuses the certificates this SDK's writer
     * emits, while the data model's own ceiling is 600 (`CHIPCert.h:182`); flows run at the latter so credentials
     * arrive, and the size test asks for the former to watch the device refuse them.
     */
    private fun rig(certificateSizeLimit: Int = MatterCertificates.MAX_CERTIFICATE_DER_BYTES): Rig {
        val wired = deviceRig(passcode = passcode, certificateSizeLimit = certificateSizeLimit)
        return Rig(wired.device, wired.link, wired.channel)
    }

    /** A channel with no session installed: where a CASE handshake begins, outside every session. */
    private fun rawChannel(rig: Rig) = ExchangeChannel(
        sendRaw = { rig.link.send(it) },
        receiveRaw = { rig.link.receive(it) },
    )

    /** PASE, then the fail-safe and regulatory steps every credential command sits behind. */
    private suspend fun commissioned(rig: Rig, expirySeconds: Int = 120) {
        PaseCommissioner(passcode).establish(rig.channel)
        assertEquals(0, rig.general.armFailSafe(expirySeconds, breadcrumb = 1).code, "the device refused the arm")
        rig.general.setRegulatoryConfig(location = 0x01, countryCode = "DE", breadcrumb = 2)
    }

    /**
     * Attestation, the NOCSR, the root and the NOC — the whole credential exchange — with the identity the device
     * asked for adopted as the fabric this run minted. Both attestation signatures are checked against the device's
     * DAC key before anything is signed, because after `AddNOC` the two halves have already traded trust.
     *
     * [deviceCertificate] mints the NOC that goes back to the device, which is where a test places a certificate the
     * device is expected to accept anyway — a not-yet-valid one, for the record, because installing a chain evaluates
     * no clock (`FabricTable.cpp:325-341`).
     */
    private suspend fun installFabric(
        rig: Rig,
        label: String = "Test fabric",
        deviceCertificate: (FabricMaterial, ByteArray) -> ByteArray = { material, key ->
            mintCertificate(material, key, MatterCertificates.VALID_FROM_EPOCH_SECONDS)
        },
    ): FabricMaterial {
        val (material, noc) = credentialExchange(rig, rig.channel, label = label, deviceCertificate = deviceCertificate)
        assertEquals(0, addTrustedRoot(rig, material.rootCertificate), "the device refused the root certificate")
        val installed = addNoc(rig, noc, material)
        assertTrue(installed.isSuccess, "AddNOC was refused: ${installed.describe()}")
        assertEquals(1, installed.fabricIndex, "the first fabric of an empty device belongs to slot 1")
        // A node certificate names the fabric as well as the node (`ExtractNodeIdFabricIdFromOpCert`,
        // `CHIPCert.cpp:1259-1290`), and `FabricMaterial` mints both of its leaves that way; what this run adds to the
        // material is the certificate the device just installed, and nothing else.
        rig.fabric = material.copy(
            deviceCertificate = noc,
            deviceFabricIndex = installed.fabricIndex,
        )
        return requireNotNull(rig.fabric)
    }

    /**
     * Attestation and the NOCSR on [channel], ending with the certificate a commissioner would hand back for it. The
     * channel is a parameter because the credential exchange is what a test has to repeat on a second session to ask
     * that session's transaction about a staged root.
     */
    private suspend fun credentialExchange(
        rig: Rig,
        channel: ExchangeChannel = rig.channel,
        label: String = "Test fabric",
        deviceCertificate: (FabricMaterial, ByteArray) -> ByteArray = { material, key ->
            mintCertificate(material, key, MatterCertificates.VALID_FROM_EPOCH_SECONDS)
        },
    ): Pair<FabricMaterial, ByteArray> {
        val credentials = OperationalCredentialsClient(ImClient(channel))
        val material = FabricMaterial.generate(vendorId = 0x1234, productId = 0x8001, label = label)
        rig.device.requestedIdentity = SimulatedMatterDevice.OperationalIdentity(
            fabricId = material.fabricId,
            nodeId = material.deviceNodeId,
        )
        val challenge = requireNotNull(channel.session).attestationChallenge
        val dac = MatterCertificates.parse(credentials.certificateChain(CertificateChainType.DAC))
        assertArrayEquals(
            MatterCertificates.parse(rig.device.attestation.dacCertificate).publicKey,
            dac.publicKey,
            "the DAC the commissioner read back is not the one the device was manufactured with",
        )
        val nonce = MatterCrypto.randomBytes(OperationalCredentialsClient.NONCE_LENGTH)
        val attestation = credentials.attestationRequest(nonce)
        verifySignedBy(
            OperationalCredentialsClient.AttestationData(attestation.elements, attestation.signature),
            dac.publicKey,
            challenge,
        )
        val csr = credentials.csrRequest(MatterCrypto.randomBytes(OperationalCredentialsClient.NONCE_LENGTH))
        verifySignedBy(
            OperationalCredentialsClient.AttestationData(csr.nocsrElements, csr.signature),
            dac.publicKey,
            challenge,
        )
        val subjectPublicKey = subjectPublicKeyOf(csr.csrDer)
        assertArrayEquals(
            rig.device.pendingCertificationRequest!!.operationalPublicKey,
            subjectPublicKey,
            "the NOCSR has to ask for the key the device generated, not one it was handed",
        )
        return material to deviceCertificate(material, subjectPublicKey)
    }

    /** `AddTrustedRootCertificate`: the device's answer, with no size policy applied by this test on the way out. */
    private suspend fun addTrustedRoot(rig: Rig, rootDer: ByteArray): Int =
        rig.credentials.addTrustedRootCertificate(rootDer).code

    /**
     * `AddNOC`, answered by the device. These tests hand over the DER form on purpose, at the size this app's minter
     * produces, because the answer the trail needs is the device's and the refusal under study is the one a
     * too-large DER certificate draws (`OperationalCredentialsCluster.cpp:466`); the run itself sends the Matter TLV
     * form, and `CommissionerEndToEndTest` is where that path is walked end to end.
     */
    private suspend fun addNoc(
        rig: Rig,
        certificate: ByteArray,
        material: FabricMaterial,
    ): OperationalCredentialsClient.NocResult = rig.credentials.addNoc(
        noc = certificate,
        ipk = material.identityProtectionKey,
        caseAdminSubject = material.adminNodeId,
        adminVendorId = material.vendorId,
    )

    /**
     * A staged trusted root is state of a commissioning transaction, not of the device: `AddNOC` asks the fail-safe
     * context whether a root has been installed and answers `InvalidNOC` with nothing but the code when that context
     * has none (`OperationalCredentialsCluster.cpp:483`), before any certificate is parsed. This is the sequence the
     * bench unit answered that way - the Bluetooth session that armed the transaction died at the join and the
     * certificates went in on a second session - and the install is accepted once the second session opens the
     * transaction it stages inside.
     */
    @Test
    fun `a trusted root staged on one session is not staged for another session's AddNOC`() = runBlocking {
        val rig = rig()
        commissioned(rig)
        val (material, noc) = credentialExchange(rig)
        assertEquals(
            0, addTrustedRoot(rig, material.rootCertificate),
            "the root goes in on the session that armed the transaction",
        )
        val other = rawChannel(rig)
        PaseCommissioner(passcode).establish(other)
        val credentials = OperationalCredentialsClient(ImClient(other))
        val refused = credentials.addNoc(
            noc = noc,
            ipk = material.identityProtectionKey,
            caseAdminSubject = material.adminNodeId,
            adminVendorId = material.vendorId,
        )
        assertEquals(
            NodeOperationalCertStatus.INVALID_NOC, refused.status,
            "the second session's transaction has staged no root, which is the check the reference runs first",
        )
        assertEquals("", refused.debugText, "that refusal carries nothing beyond the code")
        assertEquals(
            0, GeneralCommissioningClient(ImClient(other)).armFailSafe(120, breadcrumb = 3).code,
            "a PASE session may open its own transaction while another's is armed",
        )
        assertEquals(0, credentials.addTrustedRootCertificate(material.rootCertificate).code)
        val installed = credentials.addNoc(
            noc = noc,
            ipk = material.identityProtectionKey,
            caseAdminSubject = material.adminNodeId,
            adminVendorId = material.vendorId,
        )
        assertTrue(installed.isSuccess, "the same install inside its own transaction is accepted: ${installed.describe()}")
        assertEquals(1, installed.fabricIndex)
    }

    /**
     * What a leaf claims it is for is part of the credential check: installing a fabric validates the chain against a
     * context requiring the server-authentication purpose (`FabricTable.cpp:345`, `CHIPCertificateSet.h:71`), and the
     * error a leaf missing the extension raises — `CHIP_ERROR_CERT_USAGE_NOT_ALLOWED`, `CHIPCert.cpp:302-309` — has no
     * row in the NOC response table, so it surfaces as `InvalidNOC` with nothing attached. That is the refusal the bench
     * unit gave a chain that verified, signed, and named the right ids: every certificate variant tried had the same
     * missing extension, which is why the refusal never moved.
     */
    @Test
    fun `a leaf carrying no extended key usage is refused as an invalid NOC`() = runBlocking {
        val rig = rig()
        commissioned(rig)
        val (material, noc) = credentialExchange(rig, deviceCertificate = { issued, subjectPublicKey ->
            val minted = mintCertificate(issued, subjectPublicKey, MatterCertificates.VALID_FROM_EPOCH_SECONDS)
            val fields = MatterTlvCertificate.decodeTlv(MatterTlvCertificate.encodeTlv(minted, issued.rootPrivateKey))
            MatterTlvCertificate.encodeTlv(
                fields.copy(extendedKeyUsage = emptyList()),
                issued.rootPrivateKey,
                checkNotNull(MatterCertificates.parse(issued.rootCertificate).subjectKeyId),
            )
        })
        assertEquals(
            0, addTrustedRoot(rig, material.rootCertificate),
            "the root is exempt from the question, so it goes in either way",
        )
        val refused = addNoc(rig, noc, material)
        assertEquals(
            NodeOperationalCertStatus.INVALID_NOC, refused.status,
            "a chain whose leaf names no key purpose is refused as an invalid certificate: ${refused.describe()}",
        )
    }

    // ---- the wire format ---------------------------------------------------------------------------------------

    /**
     * The destination identifier is the only thing a `Sigma1` says about who is being called, and both sides of the
     * handshake compute it independently. The specification's own vector is pinned here against the *responder's*
     * implementation, so neither half can drift into agreeing with the other alone.
     */
    @Test
    fun `the CASE destination identifier reproduces the specification's vector`() {
        // TestCASESession.cpp:955-1000, "DestinationIdTest".
        val rootPublicKey = (
            "044a9f42b1ca4840d37292bbc7f6a7e11e22200c976fc900dbc98a7a383a641c" +
                "b8254a2e56d4e295a847943b4e3897c4a773e930277b4d9fbede8a052686bfacfa"
        ).hexToBytes()
        val ipk = "9bc61cd9c62a2df6d64dfcaa9dc472d4".hexToBytes()
        val initiatorRandom = "7e171231568dfa17206b3accf8faec2f4d21b580113196f47c7c4deb810a73dc".hexToBytes()
        val vector = "dc35dd5fc9134cc5544538c9c3fc4297c1ec3370c839136a80e10796451d4c53".hexToBytes()
        val fabricId = 0x2906C908D115D362L
        val nodeId = 0xCD5544AA7B13EF14uL.toLong() // the vector's node id has its high bit set
        assertEquals(65, rootPublicKey.size, "the vector names the uncompressed point, point-format byte included")
        assertArrayEquals(
            vector,
            CaseResponder.destinationId(
                identityProtectionKey = ipk,
                initiatorRandom = initiatorRandom,
                rootPublicKey = rootPublicKey,
                fabricId = fabricId,
                nodeId = nodeId,
            ),
            "the destination id is HMAC-SHA256 keyed on the identity protection key over the initiator's random, the " +
                "responder's root public key, and the initiator's fabric and node ids little-endian " +
                "(CASEDestinationId.cpp:41-63)",
        )
        assertFalse(
            vector.contentEquals(CaseResponder.destinationId(ipk, initiatorRandom, rootPublicKey, fabricId, nodeId + 1)),
            "a destination identifier that ignores the node id matches every device on the fabric",
        )
        val replayedRandom = initiatorRandom.copyOf().apply { this[0] = (this[0].toInt() xor 0x01).toByte() }
        assertFalse(
            vector.contentEquals(CaseResponder.destinationId(ipk, replayedRandom, rootPublicKey, fabricId, nodeId)),
            "the initiator's random is the freshness in this value; reusing it lets a captured Sigma1 be replayed",
        )
    }

    /** The minted chain has to be readable, sized, and chained the way a device reads it. */
    @Test
    fun `a minted certificate chain parses back with the identity it names`() {
        val material = FabricMaterial.generate(vendorId = 0x109B, productId = 0x1011, label = "profile")
        val root = MatterCertificates.parse(material.rootCertificate)
        val noc = mintCertificate(
            material,
            MatterEcdsa.publicKeyOf(MatterEcdsa.generatePrivateKey()),
            MatterCertificates.VALID_FROM_EPOCH_SECONDS,
        )
        val leaf = MatterCertificates.parse(noc)

        assertEquals(
            material.fabricId,
            root.fabricId,
            "a fabric's root names its own fabric: GetCertType classifies a certificate by the DN attributes it " +
                "carries, the reference implementation's own fabric roots carry both ids, and the bench answered a " +
                "root that omitted the fabric id with InvalidCommand",
        )
        assertEquals(material.rootKeyId, root.rootCertificateId)
        assertEquals(material.deviceNodeId, leaf.nodeId, "the NOC names the node the device asked to be")
        assertTrue(root.isCertificateAuthority, "only the root is an authority")
        assertFalse(leaf.isCertificateAuthority, "a NOC that claims IsCA claims the right to issue a fabric")
        assertNotNull(root.subjectKeyId, "a root without a SKID can never be the issuer a chain points at")
        assertArrayEquals(
            root.subjectKeyId,
            leaf.authorityKeyId,
            "the SDK compares AKID bytes against the parent's SKID and never resolves a name",
        )
        assertTrue(MatterCertificates.verifySignedByParent(noc, root))
        assertArrayEquals(
            root.publicKey.copyOfRange(1, root.publicKey.size),
            root.rawPublicKey,
            "the compressed-fabric KDF hashes the raw point; a parsed certificate has to report it without the tag",
        )

        // A version-1 certificate is refused rather than half-read: it carries no extensions for the reader to look
        // at, which is why the SDK's reader requires X.509 v3.
        assertMatterRejects(x509v1(), "a version-1 certificate")

        // A chain whose issuer is not the root the device stored fails the AKID comparison, whatever its name says.
        val otherRoot = MatterCertificates.parse(
            MatterCertificates.mintRoot(MatterEcdsa.generatePrivateKey(), rootKeyId = 0x11L),
        )
        assertFalse(MatterCertificates.verifySignedByParent(noc, otherRoot))
    }

    /**
     * Size is behaviour here and not cosmetics, and the mint rolls serials to stay small; rolling is
     * randomness-dependent, so one mint proving it is not evidence. What has to fit is the form this app installs
     * in - Matter TLV, measured by the device against `kMaxCHIPCertLength` - not the DER it keeps for itself, whose
     * ceiling is the looser `kMaxDERCertLength`. The narrower Bluetooth-era bound stopped applying to this leg when
     * the fabric install moved off the Bluetooth session onto the device's address; it still describes the framing
     * the mint aims at, and a certificate that has to go over the PASE session would still pay it.
     */
    @Test
    fun `every certificate the mint produces fits the field the device installs it from`() {
        repeat(20) { run ->
            val material = FabricMaterial.generate(vendorId = 0x109B, productId = 0x1011, label = "size $run")
            val rootWire = MatterTlvCertificate.encodeTlv(material.rootCertificate, material.rootPrivateKey)
            val noc = material.mintDeviceCertificate(MatterEcdsa.publicKeyOf(MatterEcdsa.generatePrivateKey()))
            val nocWire = MatterTlvCertificate.encodeTlv(noc, material.rootPrivateKey)
            assertTrue(
                rootWire.size <= MatterTlvCertificate.MAX_CERTIFICATE_TLV_BYTES,
                "run $run: the root is ${rootWire.size} bytes of TLV (DER ${material.rootCertificate.size})",
            )
            assertTrue(
                nocWire.size <= MatterTlvCertificate.MAX_CERTIFICATE_TLV_BYTES,
                "run $run: the NOC is ${nocWire.size} bytes of TLV (DER ${noc.size})",
            )
        }
    }

    /** The attestation identity a commissionee is manufactured with, read the way a commissioner reads it. */
    @Test
    fun `the device's attestation chain names its vendor and product`() {
        val attestation = DeviceAttestationIdentity.mint(vendorId = 0x109B, productId = 0x1011, productName = "Bench lamp")
        val dac = MatterCertificates.parse(attestation.dacCertificate)
        val pai = MatterCertificates.parse(attestation.paiCertificate)
        assertEquals(0x109B, dac.vendorId)
        assertEquals(0x1011, dac.productId)
        assertEquals(0x109B, pai.vendorId, "the PAI names the vendor whose product this is")
        assertTrue(MatterCertificates.verifySignedByParent(attestation.dacCertificate, pai))
        assertTrue(dac.der.size <= MatterCertificates.MAX_CERTIFICATE_DER_BYTES, "DAC is ${dac.der.size} bytes")
        assertTrue(pai.der.size <= MatterCertificates.MAX_CERTIFICATE_DER_BYTES, "PAI is ${pai.der.size} bytes")

        val elements = buildTlv {
            openContainer(TlvTags.anonymous(), TlvType.STRUCTURE)
            putByteString(TlvTags.context(1), attestation.certificationDeclaration)
            closeContainer()
        }
        val declaration = CertificationDeclaration.read(TlvNode.parseSingle(elements))
        assertEquals(0x109B, declaration.vendorId, "the declaration and the certificate have to agree about the vendor")
        assertEquals(listOf(0x1011), declaration.productIds)
        assertTrue(declaration.present)
    }

    // ---- the commissionee --------------------------------------------------------------------------------------
    /**
     * The size bound is the firmware's, not the caller's. A minted certificate sits between the 400 bytes this
     * tree's handlers compare the DER against (`OperationalCredentialsCluster.cpp:466,758`) and the 600 the data
     * model allows, so the answer worth having is the device's `InvalidCommand`: it says the fabric never started,
     * where a refusal raised before the wire would say only that this app declined to ask.
     */
    @Test
    fun `a device that enforces its own size bound refuses the minted certificates with invalid command`() = runBlocking {
        val rig = rig(certificateSizeLimit = MatterTlvCertificate.MAX_CERTIFICATE_TLV_BYTES)
        commissioned(rig)
        val material = FabricMaterial.generate(vendorId = 0x1234, productId = 0x8001, label = "between the bounds")
        assertTrue(
            material.rootCertificate.size > MatterTlvCertificate.MAX_CERTIFICATE_TLV_BYTES &&
                material.rootCertificate.size <= MatterCertificates.MAX_CERTIFICATE_DER_BYTES,
            "the refusal under test needs a root between the two bounds; the mint produced " +
                "${material.rootCertificate.size} bytes",
        )
        assertEquals(ImStatus.INVALID_COMMAND, addTrustedRoot(rig, material.rootCertificate))
        val refused = rig.credentials.addNoc(
            noc = mintCertificate(
                material, MatterEcdsa.publicKeyOf(MatterEcdsa.generatePrivateKey()),
                MatterCertificates.VALID_FROM_EPOCH_SECONDS,
            ),
            ipk = material.identityProtectionKey,
            caseAdminSubject = material.adminNodeId,
            adminVendorId = material.vendorId,
        )
        assertEquals(ImStatus.INVALID_COMMAND, refused.status, "AddNOC refused for a reason other than the certificate size")
        assertTrue(
            refused.interactionModelStatus,
            "the size bound is refused before a fabric exists, so it carries no cluster status to interpret",
        )
        assertTrue(rig.device.fabrics.isEmpty(), "a refused root leaves no fabric behind")
    }

    /** The credential exchange end to end, with the device's own requested identity honoured. */
    @Test
    fun `the noCSR the device hands back is signed by its attestation key and its noc is accepted`() = runBlocking {
        val rig = rig()
        commissioned(rig)
        val material = installFabric(rig)

        assertEquals(1, rig.device.fabrics.size, "the device installed exactly one fabric")
        val fabric = requireNotNull(rig.device.fabrics.firstOrNull())
        assertEquals(material.fabricId, fabric.fabricId)
        assertEquals(material.deviceNodeId, fabric.nodeId)
        assertFalse(fabric.committed, "until CommissioningComplete the fabric belongs to the open transaction")
        assertEquals(1, rig.device.trustedRootCertificates.size, "the root the device was given is the one it holds")
        assertArrayEquals(
            material.rootCertificate,
            rig.device.trustedRootCertificates.single(),
            "a device that staged the root separately from the fabric would report it twice here",
        )
        assertEquals(1, rig.device.fabrics.map { it.fabricIndex }.single(), "the NOCResponse index is the table's own")
        assertNull(rig.device.pendingCertificationRequest, "AddNOC consumes the pending request")
        assertTrue(
            MatterCertificates.verifySignedByParent(material.deviceCertificate!!, MatterCertificates.parse(material.rootCertificate)),
            "the chain the device accepted has to chain to the root it stored",
        )
    }

    /** PASE to CASE to `CommissioningComplete`, and a device left operational afterwards. */
    @Test
    fun `a commissioned device completes the handshake and commits over its operational session`() = runBlocking {
        val rig = rig()
        commissioned(rig)
        val material = installFabric(rig)

        val operational = rawChannel(rig)
        val session = CaseCommissioner(material).establish(operational)
        assertTrue(rig.device.caseEstablished, "the device never accepted Sigma3: ${rig.device.caseRejectionReason}")
        assertEquals(material.adminNodeId, rig.device.casePeerNodeId, "the device read the node id out of the NOC")
        val keys = requireNotNull(rig.device.caseSessionKeys)
        assertArrayEquals(session.sendKey, keys.initiatorToResponder, "the two sides derived different initiator keys")
        assertArrayEquals(session.receiveKey, keys.responderToInitiator, "the two sides derived different responder keys")
        assertArrayEquals(session.attestationChallenge, keys.attestationChallenge)

        assertEquals(0, GeneralCommissioningClient(ImClient(operational)).commissioningComplete().code)
        assertTrue(rig.device.commissioningComplete)
        assertTrue(rig.device.operational, "a committed fabric and a closed window are what 'operational' means here")
        assertFalse(rig.device.failSafeArmed, "committing disarms the fail-safe; nothing is left to revert the commit")
        assertEquals(0L, rig.device.breadcrumb, "completion returns the breadcrumb to zero")

        val readout = OperationalCredentialsClient(ImClient(operational)).readout()
        assertEquals(1, readout.commissioned)
        assertEquals(1, readout.currentFabricIndex)
        assertEquals(listOf(1), readout.fabrics.map { it.fabricIndex })
        assertEquals(material.fabricId, readout.fabrics.single().fabricId)
        assertEquals(
            material.rootPublicKey.toList(),
            readout.fabrics.single().rootPublicKey?.toList(),
            "the Fabrics attribute reports the uncompressed root key",
        )

        val removed = OperationalCredentialsClient(ImClient(operational)).removeFabric(1)
        assertTrue(removed.isSuccess, "RemoveFabric was refused: ${removed.describe()}")
        // The device expires the session that carried the removal together with the fabric it removed
        // (`SessionManager::ExpireAllSessionsForFabric`), so what the table holds afterwards is read from the device's
        // own state rather than over the session that just died.
        assertEquals(emptyList<Int>(), rig.device.fabrics.map { it.fabricIndex }, "the fabric leaves the device's table")
        assertEquals(0, rig.device.commissionedFabrics, "the slot the fabric held is free again")
    }

    /**
     * The three ways a device can answer a question about its own events - here is the event, this event does not
     * exist here, nothing happened on this path - have to stay distinct on the way through the parser, because the
     * whole reason to ask is to tell them apart. All three are asked in one read, as a real run would ask them.
     */
    @Test
    fun `an event read keeps the event, the refusal, and the silence apart`() = runBlocking {
        val rig = rig()
        commissioned(rig)
        val material = installFabric(rig)
        val operational = rawChannel(rig)
        CaseCommissioner(material).establish(operational)
        val logged = rig.device.logEvent(
            endpoint = 0,
            cluster = SimulatedMatterDevice.CLUSTER_BASIC_INFORMATION,
            event = 0,
            fabricIndex = 1,
        )

        val reports = ImClient(operational).readEvents(
            listOf(
                EventPath(0, SimulatedMatterDevice.CLUSTER_BASIC_INFORMATION, 0),
                EventPath(0, SimulatedMatterDevice.CLUSTER_BASIC_INFORMATION, 2),
                EventPath(0, SimulatedMatterDevice.CLUSTER_BASIC_INFORMATION, 0x10),
            ),
        )

        assertTrue(reports.eventsSent, "the device sent an event list and the parser did not see it")
        val decoded = reports.events.filterIsInstance<EventReport.Logged>().single()
        assertEquals(logged.number, decoded.eventNumber, "the event's own number is what a later read resumes from")
        assertEquals(logged.epochMillis, decoded.epochTimestamp, "the wall-clock stamp is the only timestamp a report may carry")
        assertEquals(
            listOf(0, SimulatedMatterDevice.CLUSTER_BASIC_INFORMATION),
            listOf(decoded.endpoint, decoded.cluster),
            "the report has to carry the path the event arrived on; a decoded event with no place to attribute it to " +
                "is the same answer the read would give for any endpoint",
        )
        assertEquals(
            ImStatus.UNSUPPORTED_EVENT,
            reports.events.filterIsInstance<EventReport.Refused>().single().status,
            "an event this firmware has never heard of is refused by name rather than left out",
        )
        // `Leave` is an event this device implements and has simply not logged yet. Reporting it as a refusal, or as a
        // logged event with nothing in it, would both be wrong in a way the caller could not undo afterwards.
        assertEquals(2, reports.events.size, "the path with nothing logged is answered by leaving it out")
    }

    /**
     * A device built without an event store does not report an empty list; it refuses the read. A caller that reads
     * that as "no events" tells the user the device remembers nothing, when the device said it cannot remember.
     */
    @Test
    fun `a device with no event store refuses the whole read`() = runBlocking {
        val rig = rig()
        commissioned(rig)
        val material = installFabric(rig)
        val operational = rawChannel(rig)
        CaseCommissioner(material).establish(operational)
        rig.device.hasEventStore = false

        val reports = ImClient(operational).readEvents(
            listOf(EventPath(0, SimulatedMatterDevice.CLUSTER_BASIC_INFORMATION, 2)),
        )

        val refused = reports.events.filterIsInstance<EventReport.Refused>().single()
        assertEquals(ImStatus.INVALID_ACTION, refused.status, "a read the handler cannot serve is answered InvalidAction")
        assertFalse(reports.eventsSent, "the device answered with a status for the exchange, not with an event list")
    }

    /**
     * A read of a list too large for one message is a conversation, not an answer: while the device flags that
     * another chunk follows, each chunk owes a Status Response on the read's own exchange before the next chunk
     * will arrive (§10.6.1.4, `ReadHandler.cpp:320-345`). Dropping that answer is what left the first emulator
     * run without the device's self-reported address (2026-11-08): the read hung on the held chunk, and the join
     * proof that rides on it was never read.
     */
    @Test
    fun `a chunked interface report is answered chunk by chunk and comes back whole`() = runBlocking {
        val rig = rig()
        commissioned(rig)
        rig.device.servesNetworkInterfacesChunked = true

        val interfaces = GeneralDiagnosticsClient(rig.im).networkInterfaces(0)

        assertEquals(
            listOf(rig.device.reportedIpv4, rig.device.nextReportedIpv4()),
            interfaces.map { it.ipv4.singleOrNull() },
            "the slices arrive as the one list the device was asked for",
        )
        assertEquals(1, rig.device.statusResponsesReceived, "one answer for the one chunk left hanging")
    }

    private companion object {
        /** A `notBefore` far enough ahead of every minted certificate to fall outside a committed time. */
        const val LATE_EPOCH_SECONDS = 4_102_444_800L
    }

    /** An expired fail-safe takes the staged fabric back with it, and the commit that follows is `NoFailSafe`. */
    @Test
    fun `a fail-safe that lapses reverts the staged fabric and refuses the commit as no fail safe`() = runBlocking {
        val rig = rig()
        commissioned(rig, expirySeconds = 30)
        val material = installFabric(rig)
        val operational = rawChannel(rig)
        CaseCommissioner(material).establish(operational)

        rig.device.advanceTime(31_000)
        assertTrue(rig.device.revertedPendingFabric, "the fabric AddNOC staged goes back with the timer")
        assertEquals(emptyList<Int>(), rig.device.fabrics, "a reverted fabric leaves no slot behind")
        assertEquals(CommissioningError.NO_FAIL_SAFE, GeneralCommissioningClient(ImClient(operational)).commissioningComplete().code)
        assertFalse(rig.device.commissioningComplete)
    }

    /** A passcode session may install a fabric but may not commit one (§11.10.7.6). */
    @Test
    fun `a commissioning complete over the passcode session is refused as invalid authentication`() = runBlocking {
        val rig = rig()
        commissioned(rig)
        installFabric(rig)
        assertEquals(CommissioningError.INVALID_AUTHENTICATION, rig.general.commissioningComplete().code)
        assertFalse(rig.device.commissioningComplete, "a refusal leaves the fabric pending rather than committed")
        assertTrue(rig.device.failSafeArmed, "a refused commit leaves the transaction open, as the SDK's does")
    }

    /** A caller holding no root this device shares is answered at the protocol level, not by a cluster code. */
    @Test
    fun `a case caller on an unknown fabric is refused with no shared root`() = runBlocking {
        val rig = rig()
        commissioned(rig)
        installFabric(rig)
        val stranger = FabricMaterial.generate(vendorId = 0x1234, productId = 0x8001, label = "not on this device")
        val failure = runCatching { CaseCommissioner(stranger).establish(rawChannel(rig)) }.exceptionOrNull()
        assertTrue(
            failure?.message?.contains("root") == true,
            "CASE refuses at the protocol level, and the trail quotes the code: was ${failure?.message}",
        )
        assertEquals(SecureChannelOpcode.CODE_NO_SHARED_ROOT, rig.device.lastCaseRefusal)
        assertFalse(rig.device.caseEstablished, "a refused handshake installs no session")
        assertEquals(
            1,
            rig.device.caseDestinationAttempts.size,
            "no-shared-root is an answer the device owes only after recomputing the identifier for every fabric it holds",
        )
        assertEquals(
            32,
            rig.device.caseDestinationAttempts.single().size,
            "this SDK's destination identifier is the whole HMAC-SHA256 output, not the 16 bytes an earlier revision used",
        )
    }

    /** Losing the session that armed the transaction ends it — which is why the flow commits early. */
    @Test
    fun `losing the session that armed the fail-safe reverts what the transaction staged`() = runBlocking {
        val rig = rig()
        commissioned(rig)
        installFabric(rig)
        val session = requireNotNull(rig.channel.session)
        // A session has two names: each end picks its own id, and the fail-safe context records the one the device
        // wrote into its packets - the commissioner's `peerSessionId`, not its own.
        assertTrue(rig.device.abandonSession(session.peerSessionId), "the armed context belonged to this session")
        assertTrue(rig.device.revertedPendingFabric)
        assertEquals(emptyList<Int>(), rig.device.fabrics.map { it.fabricIndex }, "the staged fabric is gone")
        assertTrue(rig.device.advertising, "with the transaction gone the device advertises again")
    }

    /**
     * Time is a question this SDK answers late on purpose. Installing a chain evaluates no clock at all
     * (`FabricTable.cpp:325-341`); the newest `notBefore` in what was accepted becomes the device's notion of the
     * present once `CommissioningComplete` commits it (`FabricTable.cpp:2037`); and a certificate that disagrees with
     * that instant fails the handshake that follows. An accepted `AddNOC` is therefore no promise that the
     * credentials are in date — only that they chain.
     */
    @Test
    fun `a certificate that is not yet valid installs cleanly and fails only the session that presents it`() = runBlocking {
        val rig = rig()
        commissioned(rig)
        val material = installFabric(rig) { fabric, key -> mintCertificate(fabric, key, notBefore = LATE_EPOCH_SECONDS) }
        assertEquals(1, rig.device.fabrics.size, "installing should have evaluated no clock at all")

        val operational = rawChannel(rig)
        CaseCommissioner(material).establish(operational)
        assertEquals(0, GeneralCommissioningClient(ImClient(operational)).commissioningComplete().code)
        assertEquals(
            LATE_EPOCH_SECONDS,
            rig.device.lastKnownGoodTimeSeconds,
            "what the device commits to is the certificate's own start, not a clock it does not have",
        )

        // A second administrator on the same fabric, whose certificate starts even later than the time just committed.
        val later = material.copy(
            adminCertificate = mintCertificate(
                material,
                MatterEcdsa.publicKeyOf(material.operationalPrivateKey),
                notBefore = LATE_EPOCH_SECONDS + 86_400,
                subject = listOf(
                    MatterCertificates.OID_MATTER_FABRIC_ID to material.fabricId,
                    MatterCertificates.OID_MATTER_NODE_ID to material.adminNodeId,
                ),
            ),
        )
        val failure = runCatching { CaseCommissioner(later).establish(rawChannel(rig)) }.exceptionOrNull()
        assertNotNull(failure, "a certificate outside the device's committed time still opened a session")
        assertEquals(SecureChannelOpcode.CODE_INVALID_PARAMETER, rig.device.lastCaseRefusal)
        assertTrue(
            rig.device.caseRejectionReason?.contains("last-known-good") == true,
            "the refusal should name the time it was measured against: ${rig.device.caseRejectionReason}",
        )
        assertEquals(1, rig.device.fabrics.size, "a refused handshake leaves the commissioned fabric alone")
    }

    /**
     * A commissioning transaction and a commissioning window each hold the device against the other's administrator.
     * Opening a window while a transaction is open answers the interaction model's `BUSY`, because somebody's fail-safe
     * is already running (`AdministratorCommissioningLogic.cpp:49-53,88-94`); the first arm from a CASE session while a
     * window stands open answers `BusyWithOtherAdmin`, because that window was opened for somebody who has not had
     * their turn (`GeneralCommissioningCluster.cpp:422-427`). The second refusal is about the session, not the device:
     * the same arm arriving on the passcode session this run already holds is accepted.
     */
    @Test
    fun `an open transaction and an open window each refuse the other's administrator`() = runBlocking {
        val rig = rig()
        commissioned(rig)
        assertEquals(
            ImStatus.BUSY,
            AdministratorCommissioningClient(rig.im).openBasicWindow(600).code,
            "a device with somebody's fail-safe running refuses to open a window for another administrator",
        )

        val material = installFabric(rig)
        val operational = rawChannel(rig)
        CaseCommissioner(material).establish(operational)
        val operationalGeneral = GeneralCommissioningClient(ImClient(operational))
        assertEquals(0, operationalGeneral.commissioningComplete().code, "the transaction this run opened is committed")
        assertEquals(
            0,
            AdministratorCommissioningClient(ImClient(operational)).openBasicWindow(600).code,
            "with nothing armed the same device opens its window on request",
        )
        assertEquals(
            CommissioningError.BUSY_WITH_OTHER_ADMIN,
            operationalGeneral.armFailSafe(120, breadcrumb = 5).code,
            "an operational session may not take the first arm out of the administrator the window was opened for",
        )
        assertEquals(
            0,
            rig.general.armFailSafe(120, breadcrumb = 5).code,
            "the refusal is about the session that asks, not about the device being busy",
        )
        assertEquals(2, rig.device.windowStatus, "the refused arm leaves the open window standing")
        assertTrue(rig.device.failSafeArmed, "the accepted arm took the context")
    }

    // ---- helpers ------------------------------------------------------------------------------------------------

    /** A leaf of [material]'s root with a caller-chosen start, so a test can put it outside a committed time. */
    private fun mintCertificate(
        material: FabricMaterial,
        subjectPublicKey: ByteArray,
        notBefore: Long,
        subject: List<Pair<org.bouncycastle.asn1.ASN1ObjectIdentifier, Long>>? = null,
    ): ByteArray = MatterCertificates.mintLeafCertificate(
        issuerCertificate = material.rootCertificate,
        issuerPrivateKey = material.rootPrivateKey,
        subjectPublicKey = subjectPublicKey,
        subject = subject ?: listOf(
            MatterCertificates.OID_MATTER_FABRIC_ID to material.fabricId,
            MatterCertificates.OID_MATTER_NODE_ID to material.deviceNodeId,
        ),
        notBeforeEpochSeconds = notBefore,
    )

    private fun verifySignedBy(
        response: OperationalCredentialsClient.AttestationData,
        issuerPublicKey: ByteArray,
        attestationChallenge: ByteArray,
    ) {
        val raw = MatterEcdsa.derToRaw(response.signature) ?: response.signature
        assertTrue(
            MatterEcdsa.verify(issuerPublicKey, response.elements + attestationChallenge, raw),
            "the attestation signature covers the elements with the session's challenge appended",
        )
    }

    /**
     * The public key a PKCS#10 request asks to be issued under, as the 65-byte uncompressed point: the request signs a
     * claim about a key rather than carrying one, so reading that field is the only way to learn what the device asked
     * to be issued for. Decoded through the ASN.1 layer, because a certification request is a bare DER structure and
     * not a certificate.
     */
    private fun subjectPublicKeyOf(csrDer: ByteArray): ByteArray =
        CertificationRequest.getInstance(ASN1Primitive.fromByteArray(csrDer)).certificationRequestInfo
            .subjectPublicKeyInfo.publicKeyData.bytes

    private fun assertMatterRejects(der: ByteArray, what: String) {
        val failure = runCatching { MatterCertificates.parse(der) }.exceptionOrNull()
        assertTrue(failure is MatterException, "$what should not parse as a Matter certificate")
    }

    /**
     * A version-1 certificate, assembled from DER by hand: no version tag means no extensions for a reader to look
     * at, which is the one shape this SDK's certificate reader refuses before it asks anything about the Matter
     * profile (`ParseChipCertTLV` requires v3, `CHIPCert.cpp:492-510`).
     */
    private fun x509v1(): ByteArray {
        val keyPair = KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair()
        val name = X500Name("CN=v1 fixture")
        val signatureAlgorithm = AlgorithmIdentifier(ASN1ObjectIdentifier("1.2.840.10045.4.3.2"))
        val toBeSigned = DERSequence(
            arrayOf(
                ASN1Integer.ONE,
                signatureAlgorithm,
                name,
                DERSequence(
                    arrayOf(
                        Time(Date(System.currentTimeMillis() - 3_600_000)),
                        Time(Date(System.currentTimeMillis() + 3_600_000)),
                    ),
                ),
                name,
                SubjectPublicKeyInfo.getInstance(keyPair.public.encoded),
            ),
        )
        val signer = Signature.getInstance("SHA256withECDSA").apply { initSign(keyPair.private) }
        signer.update(toBeSigned.encoded)
        return DERSequence(arrayOf(toBeSigned, signatureAlgorithm, DERBitString(signer.sign()))).encoded
    }

}
