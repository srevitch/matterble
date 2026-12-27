package app.matterble.protocol.thread

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * The three shapes a border router's dataset arrives in, and the refusals the field shows when the paste
 * is none of them. The parser's job is to turn text into the bytes [ThreadOperationalDataset] validates -
 * hex the way `ot-ctl dataset active -x` prints it, base64 the way an export carries it, or a JSON object
 * with a `dataset` field - and to say *why* a paste is not one of those, so the field can show a reason
 * instead of a bare *invalid*.
 */
class ThreadDatasetInputTest {

    /** connectedhomeip's `kValidExampleDataset`, the same bytes [OperationalDatasetTest] parses. */
    private val sdkHex =
        "0e080000000000000001000300000f350407fff800020839758ec8144b07fb0708fdf1f1add0797dc0" +
            "0510f366cec7a446bab978d90d27abe38f23030f4f70656e5468726561642d35393338" +
            "0102593804103ca67c969efb0d0c74a4d8ee923b576c0c0402a0f7f8"

    /** The same bytes base64-encoded; verified not to look like hex, so the hex check falls through. */
    private val sdkBase64 =
        "DggAAAAAAAAAAQADAAAPNQQH//gAAgg5dY7IFEsH+wcI/fHxrdB5fcAFEPNmzsekRrq5eNkNJ6vjjyMDD09wZW5UaHJlYWQtNTkzOAECWTgEEDymfJae+w0MdKTY7pI7V2wMBAKg9/g="

    @Test
    fun `the hex ot-ctl prints is read as the dataset it describes`() {
        val dataset = ThreadDatasetInput.parse(sdkHex)
        assertEquals("OpenThread-5938", dataset.networkName)
        assertEquals(15, dataset.channel)
    }

    @Test
    fun `colons and spaces a terminal wraps the hex in are ignored`() {
        // The same dataset, broken into byte pairs with spaces - the shape a log or a hand-copy carries.
        val spaced = sdkHex.chunked(2).joinToString(" ")
        val coloned = sdkHex.chunked(2).joinToString(":")
        assertEquals("OpenThread-5938", ThreadDatasetInput.parse(spaced).networkName)
        assertEquals("OpenThread-5938", ThreadDatasetInput.parse(coloned).networkName)
    }

    @Test
    fun `base64 is read when the paste is not hex`() {
        val dataset = ThreadDatasetInput.parse(sdkBase64)
        assertEquals("OpenThread-5938", dataset.networkName)
        assertEquals(15, dataset.channel)
    }

    @Test
    fun `a JSON object with a dataset field is unwrapped to its hex`() {
        val wrapped = """{"dataset":"$sdkHex","timestamp":1234567}"""
        val dataset = ThreadDatasetInput.parse(wrapped)
        assertEquals("OpenThread-5938", dataset.networkName)
    }

    @Test
    fun `an empty field is the ask, not a wrong answer`() {
        val error = assertThrows(ThreadDatasetException::class.java) { ThreadDatasetInput.parse("   ") }
        assertTrue(error.message!!.contains("paste"), "an empty field asks for the dataset: ${error.message}")
    }

    @Test
    fun `a paste that is neither hex nor base64 is named as such`() {
        val error = assertThrows(ThreadDatasetException::class.java) { ThreadDatasetInput.parse("not-a-dataset!!!") }
        assertTrue(error.message!!.contains("neither"), "the refusal names the encodings read: ${error.message}")
    }

    @Test
    fun `a well-formed hex that is not a complete dataset is refused by the dataset's own reason`() {
        // The SDK dataset with its network key TLV removed: valid hex, but not a dataset a device can join.
        val incomplete = sdkHex.replace("0510f366cec7a446bab978d90d27abe38f23", "")
        val error = assertThrows(ThreadDatasetException::class.java) { ThreadDatasetInput.parse(incomplete) }
        assertTrue(error.message!!.contains("network key"), "the reason is the dataset's, not the parser's: ${error.message}")
    }
}