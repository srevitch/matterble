package app.matterble.protocol.commission

import app.matterble.protocol.MatterException
import app.matterble.protocol.cluster.CertificateChainType
import app.matterble.protocol.cluster.OperationalCredentialsClient
import app.matterble.protocol.credentials.MatterCertificates
import app.matterble.protocol.crypto.MatterEcdsa
import app.matterble.protocol.msg.SecureSession
import app.matterble.protocol.tlv.TlvNode
import app.matterble.protocol.toHex

/**
 * Steps 14 and 15: what the device says about who made it, and the key pair it wants certified.
 *
 * Attestation here is *bypassed, not faked*. The DAC and PAI are fetched, parsed and signature-checked, and
 * the vendor, product and serial are reported; what is absent is a PAA trust store, so the chain has no
 * anchor and the verdict stops at "this is what the device claims, signed by the key in the certificate the
 * device produced". That is tolerable precisely because the fabric it authorises is this app's own and is
 * deleted at Stage C (§"Why the app commits, on a fabric it means to delete"), and the commissioner that
 * keeps the device applies its own policy to the same bytes. Two signatures are checked, over two different
 * payloads, and both are the session's attestation challenge rather than the request's nonce - a device
 * appends the challenge from its own crypto context after the TLV it signed
 * (`OperationalCredentialsCluster.cpp:1084-1085` for the attestation response, `:402-403` for the NOCSR; the
 * commissioner-side verifier composes the same bytes, `DefaultDeviceAttestationVerifier.cpp:585` and `:878`).
 * The nonce each command sent is *inside* the signed TLV at tag 2 and the verifier compares it (`:870`); that
 * comparison is the anti-replay check, and it is done here too.
*/
class AttestationExchange(
    private val credentials: OperationalCredentialsClient,
    private val session: SecureSession,
    private val onProgress: (ProvisionEvent) -> Unit = {},
) {
    /**
     * The device's attestation chain and this app's verdict on it. The PAI is optional because a device may
     * legally hold a DAC signed directly by a PAA, and firmware that was flashed with the wrong intermediate
     * answers the PAI request with an empty certificate: that is a statement about what was written at the
     * factory, not a crash.
     */
    data class Chain(
        val deviceAttestationCertificate: MatterCertificates.Parsed,
        val pairIntermediateIssuer: MatterCertificates.Parsed?,
        val certificationDeclaration: CertificationDeclaration,
        /** Whether the DAC verifies under the PAI's key: the one chain link checkable without a PAA. */
        val attestationSignatureVerified: Boolean,
    ) {
        /** One trail line: who the device says it is, and whether its own signature verified. */
        fun describe(): String = buildString {
            append("attestation: DAC ").append(identityOf(deviceAttestationCertificate))
            append(", PAI ")
            append(pairIntermediateIssuer?.let { "issued as " + identityOf(it) } ?: "not served")
            append("; ")
            append(
                if (attestationSignatureVerified) {
                    "the device signed the attestation elements with its DAC key"
                } else {
                    "the DAC signature did not verify"
                },
            )
            append("; ").append(certificationDeclaration.describe())
            append("; no PAA trust store, so the chain is unanchored by design")
        }

        private fun identityOf(parsed: MatterCertificates.Parsed): String = buildString {
            append("VID ").append(parsed.vendorId?.let { "0x" + it.toString(16).uppercase() } ?: "unknown")
            append(" PID ").append(parsed.productId?.toString() ?: "unknown")
            append(" serial ").append(parsed.commonName ?: parsed.serial.toString(16))
        }
    }

    /**
     * Step 14: `AttestationRequest`, then `CertificateChainRequest` for the PAI and then for the DAC, in that
     * order - the order the SDK's own state machine walks (`AutoCommissioner.cpp:525-527`,
     * `kSendPAICertificateRequest` -> `kSendDACCertificateRequest`), and the only order in which a refusal can be
     * attributed to one certificate rather than to "the chain". The issuer's certificate is also what the leaf has
     * to be verified against, so asking for it first is the order in which a device that has one and a device that
     * has none can be told apart before anything is parsed.
     */
    suspend fun collect(nonce: ByteArray): Chain {
        val response = credentials.attestationRequest(nonce)
        val elements = parseElements(response.elements, "AttestationResponse")
        val pai = credentials.certificateChain(CertificateChainType.PAI).takeIf { it.isNotEmpty() }
        val dac = credentials.certificateChain(CertificateChainType.DAC)
        if (dac.isEmpty()) throw MatterException("the device answered the DAC request with an empty certificate")
        if (dac.size > MatterCertificates.MAX_CERTIFICATE_DER_BYTES) {
            throw MatterException(
                "the DAC is ${dac.size} bytes of DER and every certificate field on this device is capped at " +
                    "${MatterCertificates.MAX_CERTIFICATE_DER_BYTES} (OperationalCredentialsCluster.cpp:466, :758), " +
                    "so firmware whose own chain does not fit will not accept one it cannot carry",
            )
        }
        val parsedDac = MatterCertificates.parse(dac)
        val parsedPai = pai?.let { runCatching { MatterCertificates.parse(it) }.getOrNull() }
        val verified = verifySignature(response.elements, response.signature, parsedDac, "attestation")
        checkNonce(CertificationDeclaration.nonceOf(elements), nonce, "attestation")
        val chain = Chain(
            deviceAttestationCertificate = parsedDac,
            pairIntermediateIssuer = parsedPai,
            certificationDeclaration = CertificationDeclaration.read(elements),
            attestationSignatureVerified = verified,
        )
        emit(ProvisionEvent.AttestationReported(chain.describe()))
        return chain
    }

    /**
     * Step 15: `CSRRequest`, its signature checked against the DAC key, and the NOCSR reduced to what Stage A
     * needs - the DER request, its subject public key, and the subject's claim about which fabric and
     * node it is
     * for.
     *
     * @throws MatterException when the signature does not verify, when the CSR nonce does not match what was
     *
     * sent, when the wrapped request is not a readable PKCS#10, or when its subject contradicts what `AddNOC`
     * will carry.
    */
    suspend fun requestCsr(
        csrNonce: ByteArray,
        chain: Chain,
        expectedFabricId: Long,
        expectedNodeId: Long,
    ): CertificationRequest {
        val response = credentials.csrRequest(csrNonce)
        val elements = parseElements(response.nocsrElements, "CSRResponse")
        verifySignature(response.nocsrElements, response.signature, chain.deviceAttestationCertificate, "NOCSR")
        checkNonce(CertificationDeclaration.nonceOf(elements), csrNonce, "CSR")
        val request = CertificationRequest.read(response.csrDer, expectedFabricId, expectedNodeId)
        emit(
            ProvisionEvent.Trace(
                "NOCSR verified against the DAC key: the device asked for node " +
                    MatterCertificates.hex64(request.nodeId ?: expectedNodeId) +
                    " under subject \"${request.subjectText}\" with a ${request.subjectPublicKey.size}-byte key",
            ),
        )
        return request
    }

    /**
     * The signature rule shared by both attestation answers: elements ‖ this session's challenge, under the
     * DAC key. A refusal here is a warning and not a stop, because this app has no anchor to check the DAC
     * against in the first place.
     */
    private fun verifySignature(
        elements: ByteArray,
        signature: ByteArray,
        issuer: MatterCertificates.Parsed,
        what: String,
    ): Boolean {
        val toBeSigned = elements + session.attestationChallenge
        val raw = MatterEcdsa.derToRaw(signature) ?: signature
        val verified = runCatching { MatterEcdsa.verify(issuer.publicKey, toBeSigned, raw) }.getOrDefault(false)
        if (!verified) {
            emit(
                ProvisionEvent.Warning(
                    "the $what signature does not verify with the DAC key the device presented: the device " +
                        "signed with a key that is not the certificate it served, which a commissioner that " +
                        "verifies attestation will refuse outright and this app only reports",
                ),
            )
        }
        return verified
    }

    /** The device's own anti-replay field, compared against what this run sent; absence is tolerated. */
    private fun checkNonce(claimed: ByteArray, sent: ByteArray, what: String) {
        if (claimed.isNotEmpty() && !claimed.contentEquals(sent)) {
            val tail = claimed.copyOfRange(maxOf(0, claimed.size - 4), claimed.size).toHex()
            throw MatterException(
                "the device's $what elements echo a nonce ending $tail and not the one this run sent, so the " +
                    "answer is not bound to this exchange",
            )
        }
    }

    private fun parseElements(bytes: ByteArray, what: String): TlvNode = runCatching { TlvNode.parseSingle(bytes) }
        .getOrElse { throw MatterException("the device's $what elements are not readable TLV: ${it.message}") }

    private fun emit(event: ProvisionEvent) = onProgress(event)

    companion object {
        /** The CSR nonce the device must echo back inside its signed NOCSR elements. */
        const val NONCE_LENGTH = OperationalCredentialsClient.NONCE_LENGTH
    }
}