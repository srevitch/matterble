package app.matterble.protocol.commission

import app.matterble.protocol.MatterException
import app.matterble.protocol.credentials.MatterCertificates
import app.matterble.protocol.crypto.MatterEcdsa
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.pkcs.CertificationRequest as Pkcs10
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x500.style.BCStyle

/**
 * The device's certificate signing request, as far as Stage A cares about it: a public key to certify, and a
 * claim about who it is for. The request is a PKCS#10, because Matter reuses the standard container rather
 * than inventing one - `GenerateNOCSR` writes it by hand, and the subject it writes there is a placeholder
 * organizational-unit name ("CSA") that the code's own comment describes as "going to usually be ignored"
 * (`CHIPCryptoPAL.cpp:1077-1095`). So the subject is *checked when it says something and accepted when it
 * says nothing*: Core Spec §11.22.5.2 lets a NOCSR subject carry Matter's own attribute types, and a device
 * that does use them is naming the fabric and node it expects to be issued for, which is a claim this run can
 * contradict before it sends `AddNOC` rather than after. The PKCS#10's own signature is the device proving it
 * holds the private key behind that public key. It is verified against the request's own subject key, which
 * is all a self-signed request's signature can prove and all the SDK makes of it either -
 * `ExtractPubKeyFromNOCSR` reads the key and never looks at the signature; the DAC signature over the whole
 * NOCSR, checked in [AttestationExchange], is what ties the request to this device.
*/
class CertificationRequest private constructor(
    /** The PKCS#10 the device produced, kept verbatim because it is what the trail describes. */
    val csrDer: ByteArray,
    /** The subject public key as the 65-byte uncompressed P-256 point `MatterCertificates.mintLeafCertificate` takes. */
    val subjectPublicKey: ByteArray,
    /** The fabric id the request's subject names, when it names one. */
    val fabricId: Long?,
    /** The node id the request's subject names, when it names one. */
    val nodeId: Long?,
) {
    /** The subject's textual RDNs, which for a compliant device is the placeholder ("CSA") and nothing else. */
    val subjectText: String = subjectTextOf(csrDer)

    companion object {
        /**
         * Parses a DER PKCS#10 and enforces subject agreement with what `AddNOC` will carry. An id of zero is the
         * undefined id - what `GenerateNOCSR` writes when the device's configuration names none, alongside the
         * placeholder subject - so a request that carries zero says as little as one that carries nothing, and the
         * comparison this method makes is only meaningful against a device that named a real id.
         *
         * @throws MatterException when the bytes are not a PKCS#10, when the subject key is not a P-256 point,
         *   when the request's own signature does not verify, or when the subject names a fabric or node id that
         *   is neither this run's nor undefined.
         */
        fun read(der: ByteArray, expectedFabricId: Long, expectedNodeId: Long): CertificationRequest {
            val request = runCatching { Pkcs10.getInstance(der) }.getOrElse {
                throw MatterException("the device's CSR is not a DER PKCS#10 request: ${it.message}")
            }
            val info = request.certificationRequestInfo
            val subject = X500Name.getInstance(info.subject)
            val publicKey = runCatching { info.subjectPublicKeyInfo.publicKeyData.bytes }.getOrElse {
                throw MatterException("the device's CSR carries no subject public key")
            }
            if (publicKey.size != 65 && publicKey.size != 64) {
                throw MatterException(
                    "the CSR's subject key is ${publicKey.size} bytes, not a P-256 point; the device asked for a " +
                        "certificate for a key that will not fit a Matter NOC",
                )
            }
            val fabricId = hexAttribute(subject, MatterCertificates.OID_MATTER_FABRIC_ID).orUndefined()
            val nodeId = hexAttribute(subject, MatterCertificates.OID_MATTER_NODE_ID).orUndefined()
            requireMatches("fabric id", fabricId, expectedFabricId)
            requireMatches("node id", nodeId, expectedNodeId)
            verifySelfSignature(request)
            return CertificationRequest(
                csrDer = der,
                subjectPublicKey = if (publicKey.size == 65) publicKey else byteArrayOf(0x04) + publicKey,
                fabricId = fabricId,
                nodeId = nodeId,
            )
        }

        /**
         * A CSR that names an identity has to name *this* one: the ids in the subject are what `AddNOC` will
         * certify, and a device whose request disagrees about them will refuse the certificate it is handed a
         * command later. Refusing here is what turns that into an error the trail can show.
         */
        private fun requireMatches(what: String, claimed: Long?, expected: Long) {
            if (claimed != null && claimed != expected) {
                throw MatterException(
                    "the device's CSR subject names $what ${MatterCertificates.hex64(claimed)} and not the " +
                        "${MatterCertificates.hex64(expected)} AddNOC will carry, so the device would refuse the " +
                        "NOC it is about to be handed",
                )
            }
        }

        /** Zero in any of the subject's Matter ids: the undefined value, read here as "the device named nothing". */
        private fun Long?.orUndefined(): Long? = this?.takeIf { it != UNDEFINED_ID }

        /** Matter's undefined identifier, the value a device that names no ids writes into the subject. */
        private const val UNDEFINED_ID = 0L

        /** The request's signature, checked against its own subject key: the device's proof of possession. */
        private fun verifySelfSignature(request: Pkcs10) {
            val toBeSigned = runCatching { request.certificationRequestInfo.encoded }.getOrNull() ?: return
            val key = runCatching {
                request.certificationRequestInfo.subjectPublicKeyInfo.publicKeyData.bytes
            }.getOrNull() ?: return
            val signature = runCatching {
                MatterEcdsa.derToRaw(request.signature.octets) ?: request.signature.octets
            }.getOrNull() ?: return
            val verified = runCatching { MatterEcdsa.verify(key, toBeSigned, signature) }.getOrDefault(false)
            if (!verified) {
                throw MatterException(
                    "the device's PKCS#10 signature does not verify with the request's own subject key: the NOCSR " +
                        "was not signed by the key it is asking to have certified",
                )
            }
        }

        /** A Matter 64-bit DN attribute, read from the hex form the SDK writes. */
        private fun hexAttribute(name: X500Name, oid: ASN1ObjectIdentifier): Long? =
            values(name, oid).firstOrNull()?.removePrefix("0x")?.uppercase()?.toULongOrNull(16)?.toLong()

        /**
         * Attribute values under one OID. RDNs may be multi-valued, and firmware may write a
         * printable string where
         * the SDK writes UTF8, so values are read as text and trimmed rather than by declared type.
        */
        private fun values(name: X500Name, oid: ASN1ObjectIdentifier): List<String> =
            name.getRDNs(oid).flatMap { rdn -> rdn.typesAndValues.map { it.value.toString().trim('"') } }

        /** The subject's readable names, joined for the trail; a subject this app cannot read is reported as one. */
        private fun subjectTextOf(der: ByteArray): String = runCatching {
            val subject = X500Name.getInstance(Pkcs10.getInstance(der).certificationRequestInfo.subject)
            listOf(BCStyle.CN, BCStyle.OU, BCStyle.O).flatMap { values(subject, it) }.joinToString("/")
        }.getOrDefault("unreadable subject")
    }
}