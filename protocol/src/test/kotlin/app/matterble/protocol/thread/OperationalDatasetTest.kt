package app.matterble.protocol.thread

import app.matterble.protocol.hexToBytes
import app.matterble.protocol.toHex
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * What the dataset codec has to get right before a run sends anything: the wire format the border
 * routers actually emit, the fields a run judges and displays, and the refusals that name what is
 * missing instead of handing bad bytes to a device and reading back its bare `OutOfRange`.
 *
 * The two valid datasets are not invented for this file. [OTBR_GUIDE_DATASET] is the Active
 * Operational Dataset the chip-tool guide prints from `ot-ctl dataset active -x` on a real OTBR -
 * the documented flow, and the one shape that carries a channel mask but no channel TLV at all.
 * [SDK_VALID_DATASET] is connectedhomeip's own `kValidExampleDataset`
 * (`src/lib/support/tests/TestThreadOperationalDataset.cpp`), the three-byte channel form its
 * `GetChannel` insists on. A codec that parses neither has not met a border router.
 */
class OperationalDatasetTest {

    /**
     * `ot-ctl dataset active -x` from the chip-tool guide: active timestamp, a six-byte channel mask
     * (page, mask length, mask), extended PAN ID, mesh-local prefix, network key, network name
     * "OpenThread-e49c", PAN ID, PSKc and security policy - and no channel TLV.
     */
    private val otbrGuideDataset =
        "0e08000000000001000035060004001fffe002084fe76e9a8b5edaf50708fde46f999f0698e2" +
            "0510d47f5027a414ffeebaefa92285cc84fa030f4f70656e5468726561642d65343963" +
            "0102e49c0410b92f8c7fbb4f9f3e08492ee3915fbd2f0c0402a0fff8"

    /** connectedhomeip's `kValidExampleDataset`: the three-byte channel form, channel 15, PAN ID 0x5938. */
    private val sdkValidDataset =
        "0e080000000000000001" + // active timestamp 1
            "000300000f" + // channel 15, three bytes: page 0 then the channel big-endian
            "350407fff800" + // channel mask 0x07fff800
            "020839758ec8144b07fb" + // extended PAN ID
            "0708fdf1f1add0797dc0" + // mesh-local prefix
            "0510f366cec7a446bab978d90d27abe38f23" + // network key
            "030f4f70656e5468726561642d35393338" + // "OpenThread-5938"
            "01025938" + // PAN ID
            "04103ca67c969efb0d0c74a4d8ee923b576c" + // PSKc
            "0c0402a0f7f8" // security policy

    @Test
    fun `the dataset the chip-tool guide prints from a real OTBR parses, channel and all`() {
        val dataset = ThreadOperationalDataset.parse(otbrGuideDataset.hexToBytes())

        assertEquals("OpenThread-e49c", dataset.networkName)
        assertEquals("4fe76e9a8b5edaf5", dataset.extendedPanIdHex)
        assertEquals(0xe49c, dataset.panId)
        assertArrayEquals("d47f5027a414ffeebaefa92285cc84fa".hexToBytes(), dataset.networkKey)
        assertEquals("d47f5027", dataset.networkKeyFingerprint, "the fingerprint is the key's first four bytes, not the whole key")
        // The guide's dataset carries a channel mask but no channel TLV: the documented flow, and
        // the reason a missing channel is a flag and not a refusal.
        assertNull(dataset.channel, "the guide's dataset names no channel; the run flags it and lets the device answer")
        assertArrayEquals("0004001fffe0".hexToBytes(), dataset.channelMask)
        assertArrayEquals("b92f8c7fbb4f9f3e08492ee3915fbd2f".hexToBytes(), dataset.pskc)
        assertFalse(dataset.looksPending)
    }

    @Test
    fun `the three-byte channel form reads as page and channel, and the bytes travel unchanged`() {
        val bytes = sdkValidDataset.hexToBytes()
        val dataset = ThreadOperationalDataset.parse(bytes)

        assertEquals(15, dataset.channel)
        assertEquals(0, dataset.channelPage)
        assertEquals("OpenThread-5938", dataset.networkName)
        assertEquals(0x5938, dataset.panId)
        assertArrayEquals("39758ec8144b07fb".hexToBytes(), dataset.extendedPanId)
        assertArrayEquals("f366cec7a446bab978d90d27abe38f23".hexToBytes(), dataset.networkKey)
        // The run sends what the border router produced, byte for byte - never a re-encoding of it.
        assertArrayEquals(bytes, dataset.tlv)
    }

    @Test
    fun `the legacy single-byte channel form reads as the channel, with no page`() {
        // The SDK dataset's channel TLV rewritten the legacy way: type 0, one value byte, channel 15.
        val legacy = ("0e080000000000000001" + "00010f" + sdkValidDataset.substring("0e080000000000000001000300000f".length))
        val dataset = ThreadOperationalDataset.parse(legacy.hexToBytes())

        assertEquals(15, dataset.channel)
        assertNull(dataset.channelPage, "a one-byte channel carries no page")
    }

    @Test
    fun `a dataset missing a required TLV is refused by name`() {
        // The SDK dataset without its network key TLV (type 5, length 0x10, 16 value bytes).
        val withoutKey = sdkValidDataset.replace("0510f366cec7a446bab978d90d27abe38f23", "")
        val keyError = assertThrows(ThreadDatasetException::class.java) {
            ThreadOperationalDataset.parse(withoutKey.hexToBytes())
        }
        assertTrue(keyError.message!!.contains("network key"), "the refusal has to name what is missing: ${keyError.message}")

        val withoutExtPan = sdkValidDataset.replace("020839758ec8144b07fb", "")
        val extPanError = assertThrows(ThreadDatasetException::class.java) {
            ThreadOperationalDataset.parse(withoutExtPan.hexToBytes())
        }
        assertTrue(extPanError.message!!.contains("extended PAN ID"), extPanError.message)

        val withoutName = sdkValidDataset.replace("030f4f70656e5468726561642d35393338", "")
        val nameError = assertThrows(ThreadDatasetException::class.java) {
            ThreadOperationalDataset.parse(withoutName.hexToBytes())
        }
        assertTrue(nameError.message!!.contains("network name"), nameError.message)

        val withoutPanId = sdkValidDataset.replace("01025938", "")
        val panIdError = assertThrows(ThreadDatasetException::class.java) {
            ThreadOperationalDataset.parse(withoutPanId.hexToBytes())
        }
        assertTrue(panIdError.message!!.contains("PAN ID"), panIdError.message)
    }

    @Test
    fun `a misshapen required TLV is refused with its size`() {
        // The network key TLV claiming 15 bytes instead of 16.
        val shortKey = sdkValidDataset.replace("0510f366cec7a446bab978d90d27abe38f23", "050ff366cec7a446bab978d90d27abe38f")
        val error = assertThrows(ThreadDatasetException::class.java) {
            ThreadOperationalDataset.parse(shortKey.hexToBytes())
        }
        assertTrue(error.message!!.contains("15 bytes"), "the refusal has to carry the size: ${error.message}")
    }

    @Test
    fun `a channel outside the Thread range is refused`() {
        // Channel 31: a valid TLV shape, but not a channel a Thread network runs on.
        val badChannel = ("0e080000000000000001" + "00011f" + sdkValidDataset.substring("0e080000000000000001000300000f".length))
        val error = assertThrows(ThreadDatasetException::class.java) {
            ThreadOperationalDataset.parse(badChannel.hexToBytes())
        }
        assertTrue(error.message!!.contains("11..26"), error.message)
    }

    @Test
    fun `a truncated dataset is refused at the offset it ends`() {
        val bytes = sdkValidDataset.hexToBytes()
        val truncated = bytes.copyOf(bytes.size - 5)
        val error = assertThrows(ThreadDatasetException::class.java) {
            ThreadOperationalDataset.parse(truncated)
        }
        assertTrue(error.message!!.contains("ends"), "the refusal has to say where: ${error.message}")

        val emptyError = assertThrows(ThreadDatasetException::class.java) {
            ThreadOperationalDataset.parse(ByteArray(0))
        }
        assertTrue(emptyError.message!!.contains("empty"), emptyError.message)
    }

    @Test
    fun `a dataset over the command's cap is refused before it is walked`() {
        val oversized = ByteArray(ThreadOperationalDataset.MAX_LENGTH + 1)
        val error = assertThrows(ThreadDatasetException::class.java) {
            ThreadOperationalDataset.parse(oversized)
        }
        assertTrue(error.message!!.contains("${ThreadOperationalDataset.MAX_LENGTH}"), error.message)
    }

    @Test
    fun `a pending timestamp without an active one is flagged, not refused`() {
        // The SDK dataset with its active timestamp swapped for a pending one: a dataset committed as
        // pending that has not taken effect. Joining with one is legal, so this is a flag.
        val pending = ("33080000000000000002" + sdkValidDataset.substring("0e080000000000000001".length))
        val dataset = ThreadOperationalDataset.parse(pending.hexToBytes())

        assertTrue(dataset.looksPending, "a pending timestamp and no active one is the shape of a dataset not yet in effect")
        assertEquals("OpenThread-5938", dataset.networkName, "the rest of the dataset still parses")
    }

    @Test
    fun `the extended PAN ID is the identifier a Thread run names its network by`() {
        val dataset = ThreadOperationalDataset.parse(sdkValidDataset.hexToBytes())
        // Eight bytes, raw: this is what ConnectNetwork, RemoveNetwork and the Networks attribute carry.
        assertEquals(8, dataset.extendedPanId.size)
        assertEquals("39758ec8144b07fb", dataset.extendedPanId.toHex())
    }
}