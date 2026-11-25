package app.matterble.protocol.credentials

import app.matterble.protocol.crypto.MatterCrypto

/**
 * Alternative derivations of the CASE destination identifier, for a run that has been refused one and wants to know
 * which input the device disagreed with.
 *
 * The device will not say. A responder that matches no fabric answers the handshake with a status report naming the
 * outcome and nothing else (`CASESession.cpp:990-1000`: the candidate loop fails as `CHIP_ERROR_KEY_NOT_FOUND`,
 * which is reported as `NoSharedRoots`), and the digest has five inputs - the initiator random, which the message
 * carries in the clear, plus the responder's root public key, the fabric id, the node id and the identity protection
 * key, the last four of which a run can read back off the device as attributes and still not learn what the device
 * hashed. So the question gets asked the only way it can be: offer a digest derived otherwise and read the answer. A
 * device that answers `Sigma2` to one of these is naming which of its readings of §4.12.8 differs from this one's; a
 * device that refuses every variant is refusing the fabric rather than the arithmetic, which is a different finding
 * and a shorter document.
 *
 * Every variant differs from the fabric's own derivation in exactly one thing, so an acceptance identifies that thing
 * rather than a combination. The order is the order to ask in: first the variants where a shipped firmware could hold
 * the other reading, then the ones that probe how a responder encodes a value both sides already agree on.
 *
 * What it has already settled is on the record: the seven-variant probe at README.md:953-956 refused every
 * derivation, which retired the "the device hashes an input differently" hypothesis for that unit. The instrument
 * stays for the next unit's refusal, not because that question is still open.
 */
class DestinationIdVariants private constructor(
    val name: String,
    /** What differs from this fabric's own derivation, for the trail line that reports the variant's answer. */
    val difference: String,
    val derive: (initiatorRandom: ByteArray) -> ByteArray,
) {

    companion object {

        /**
         * The candidates for [fabric]. [responderNocPublicKey] is the subject key of the NOCSR the device asked to be
         * signed - its NOC's public key, which the run holds because it signed that certificate. It is a parameter
         * rather than a field of the material because the variant that uses it is the whole reason to keep the CSR's
         * key around after the install: §4.12.8 has a second branch, for an initiator holding the responder's NOC,
         * and a firmware that implements only that one hashes the leaf key where this run hashes the root's.
         */
        fun forFabric(fabric: FabricMaterial, responderNocPublicKey: ByteArray?): List<DestinationIdVariants> =
            buildList {
                add(
                    DestinationIdVariants("control", "this fabric's own derivation, unchanged") { random ->
                        fabric.destinationId(random)
                    },
                )
                add(
                    DestinationIdVariants(
                        name = "node-id-is-administrator",
                        difference = "the administrator's node id where the device's belongs",
                    ) { random ->
                        fabric.destinationId(random) { it.copy(nodeId = fabric.adminNodeId) }
                    },
                )
                responderNocPublicKey?.let { subjectKey ->
                    add(
                        DestinationIdVariants(
                            name = "responder-key-is-device-noc",
                            difference = "the device's own NOC public key where its root's belongs",
                        ) { random ->
                            fabric.destinationId(random) { it.copy(responderPublicKey = subjectKey) }
                        },
                    )
                    compressed(subjectKey)?.let { key ->
                        add(
                            DestinationIdVariants(
                                name = "responder-key-compressed",
                                difference = "the responder's public key in its 33-byte compressed form",
                            ) { random ->
                                fabric.destinationId(random) { it.copy(responderPublicKey = key) }
                            },
                        )
                    }
                }
                add(
                    DestinationIdVariants(
                        name = "fabric-id-is-compressed",
                        difference = "the compressed fabric id where the raw one belongs",
                    ) { random ->
                        fabric.destinationId(random) { it.copy(fabricId = fabric.compressedFabricId) }
                    },
                )
                add(
                    DestinationIdVariants(
                        name = "identity-key-is-its-verifier",
                        difference = "the SHA-256 of the identity protection key, as the key",
                    ) { random ->
                        fabric.destinationId(random) {
                            it.copy(identityProtectionKey = MatterCrypto.sha256(fabric.identityProtectionKey))
                        }
                    },
                )
                add(
                    DestinationIdVariants(
                        name = "identity-key-underived",
                        difference = "the identity protection key itself, before this firmware's era of derivation",
                    ) { random ->
                        fabric.destinationId(random) { it.copy(identityProtectionKey = fabric.identityProtectionKey) }
                    },
                )
                add(
                    DestinationIdVariants(
                        name = "identifiers-big-endian",
                        difference = "the two identifiers big-endian, as the compressed-fabric salt takes them",
                    ) { random ->
                        MatterCrypto.hmacSha256(
                            fabric.operationalIdentityKey,
                            random,
                            fabric.rootPublicKey,
                            FabricMaterial.bigEndian(fabric.fabricId),
                            FabricMaterial.bigEndian(fabric.deviceNodeId),
                        )
                    },
                )
                add(
                    DestinationIdVariants(
                        name = "digest-truncated-to-16",
                        difference = "the first 16 bytes of the digest, the other length a firmware may parse",
                    ) { random -> fabric.destinationId(random).copyOf(16) },
                )
            }

        /** SEC1 compression of a 65-byte uncompressed point; null when the bytes are not a point to compress. */
        private fun compressed(publicKey: ByteArray): ByteArray? {
            if (publicKey.size != 65 || publicKey[0] != 0x04.toByte()) return null
            val parity = if (publicKey[64].toInt() and 1 == 0) 0x02 else 0x03
            return byteArrayOf(parity.toByte()) + publicKey.copyOfRange(1, 33)
        }
    }
}
