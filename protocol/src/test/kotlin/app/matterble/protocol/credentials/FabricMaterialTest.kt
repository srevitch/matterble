package app.matterble.protocol.credentials

import app.matterble.protocol.crypto.MatterCrypto
import app.matterble.protocol.hexToBytes
import app.matterble.protocol.toHex
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Test

/**
 * Derived fabric identities, checked against the values the specification publishes rather than against this
 * implementation. The two identifiers a device recognises a fabric by are key-derived and unforgiving: get the
 * input form wrong and the handshake does not fail, it simply finds no shared root.
 */
class FabricMaterialTest {
    @Test
    fun `CASE destination id reproduces the specification vector`() {
        // TestCASESession.cpp:955-991, "Validate example test vector from CASE section of spec".
        val rootPoint = "044a9f42b1ca4840d37292bbc7f6a7e11e22200c976fc900dbc98a7a383a641cb8254a2e56d4e295a847943b4e3897c4a773e930277b4d9fbede8a052686bfacfa".hexToBytes()
        val identityProtectionKey = "9bc61cd9c62a2df6d64dfcaa9dc472d4".hexToBytes()
        val initiatorRandom = "7e171231568dfa17206b3accf8faec2f4d21b580113196f47c7c4deb810a73dc".hexToBytes()
        val expected = "dc35dd5fc9134cc5544538c9c3fc4297c1ec3370c839136a80e10796451d4c53".hexToBytes()

        val destinationId = FabricMaterial.caseDestinationId(
            identityProtectionKey = identityProtectionKey,
            initiatorRandom = initiatorRandom,
            rootPublicKey = rootPoint,
            fabricId = 0x2906C908D115D362,
            nodeId = 0xCD5544AA7B13EF14uL.toLong(),
        )

        assertEquals(expected.toHex(), destinationId.toHex())
    }

    @Test
    fun `destination id takes the whole uncompressed point and the compressed fabric id does not`() {
        val fabric = FabricMaterial.generate(vendorId = 0xFFF4, productId = 0x8000, label = "test")
        val rootPoint = fabric.rootPublicKey

        // The vector above proves the destination id wants the point as a certificate carries it. The compressed
        // fabric id drops the tag byte first (`GenerateCompressedFabricId`, `CHIPCryptoPAL.cpp:796-834`); pinning
        // the difference here is what stops a later refactor from "harmonising" the two inputs and silently
        // renaming every fabric this app has ever minted.
        assertEquals(65, rootPoint.size, "a P-256 subject key is a 65-byte uncompressed point")
        val withTag = compressedFabricIdFrom(fabric, rootPoint)
        val withoutTag = compressedFabricIdFrom(fabric, rootPoint.copyOfRange(1, rootPoint.size))
        assertEquals(withoutTag, fabric.compressedFabricId)
        assertNotEquals(withTag, withoutTag, "the tag byte changes the derived name; the code must drop it")
    }

    @Test
    fun `a fabric id of every bit set still derives a compressed id and survives serialization`() {
        // Nothing masks special values in this tree, so an all-ones fabric id is a legal name - and Kotlin's
        // signed Long is exactly where an unsigned id tends to break.
        val fabric = FabricMaterial.generate(vendorId = 0xFFF4, productId = 0x8000, label = "test")
        val wideOpen = fabric.copy(fabricId = -1L)

        wideOpen.compressedFabricId
        val restored = FabricMaterial.deserialize(wideOpen.serialize())

        assertEquals(-1L, restored.fabricId)
        assertEquals(wideOpen.compressedFabricId, restored.compressedFabricId)
    }

    private fun compressedFabricIdFrom(fabric: FabricMaterial, rootKey: ByteArray): Long =
        MatterCrypto.hkdfSha256(
            ikm = rootKey,
            salt = bigEndian(fabric.fabricId),
            info = "CompressedFabric",
            length = 8,
        ).fold(0L) { accumulator, byte -> (accumulator shl 8) or (byte.toLong() and 0xFF) }

    private fun bigEndian(value: Long): ByteArray = ByteArray(8) { index -> (value ushr (56 - 8 * index)).toByte() }
}
