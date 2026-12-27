package app.matterble.protocol.thread

import app.matterble.protocol.hexToBytes
import java.util.Base64

/**
 * What a person pasted into the Thread dataset field, turned into the bytes [ThreadOperationalDataset]
 * validates.
 *
 * Three shapes reach this field from a border router, and all three are read:
 *  - the TLV hex `ot-ctl dataset active -x` prints - the chip-tool guide's own flow - and the OTBR
 *    REST API's text answer returns, with or without the colons and spaces a terminal wraps it in;
 *  - the same bytes base64-encoded, the shape an export or a QR carries;
 *  - a JSON object with a `dataset` field holding the hex, which is how some wrappers hand it over.
 *
 * Hex is tried first because it is what the documented OTBR flow prints; a string that is not hex is
 * tried as base64. Whatever bytes come out are then handed to [ThreadOperationalDataset.parse], which
 * is where a dataset that is malformed or incomplete is refused by name. A refusal here is a
 * [ThreadDatasetException], so the field can show the reason instead of a bare *invalid*.
 */
object ThreadDatasetInput {

    /**
     * The dataset the text describes, or a [ThreadDatasetException] naming why it does not. An empty
     * field is not an error to parse but a nothing to parse: it is refused with the ask, so the field
     * can say what belongs in it rather than that it is wrong.
     */
    fun parse(text: String): ThreadOperationalDataset {
        val trimmed = text.trim()
        if (trimmed.isEmpty()) {
            throw ThreadDatasetException("paste the dataset your border router exported")
        }
        val bytes = decode(trimmed)
            ?: throw ThreadDatasetException("this is neither the hex nor the base64 a border router exports")
        return ThreadOperationalDataset.parse(bytes)
    }

    /**
     * The bytes the text carries, or null when it is neither of the encodings read here. A JSON object
     * is unwrapped to its `dataset` field first; anything else is hex when every character is one and
     * the length is even, and base64 otherwise.
     */
    private fun decode(text: String): ByteArray? {
        val candidate = if (text.startsWith("{")) jsonDatasetField(text) ?: return null else text
        val stripped = candidate.filter { !it.isWhitespace() && it != ':' }
        if (stripped.isNotEmpty() && stripped.length % 2 == 0 && stripped.all { it.isDigit() || it.lowercaseChar() in 'a'..'f' }) {
            return runCatching { stripped.hexToBytes() }.getOrNull()
        }
        return runCatching { Base64.getDecoder().decode(stripped) }.getOrNull()
    }

    /** The value of a JSON object's `dataset` field, or null when there is none to read. */
    private fun jsonDatasetField(text: String): String? =
        Regex(""""dataset"\s*:\s*"([^"]+)""", RegexOption.IGNORE_CASE).find(text)?.groupValues?.get(1)
}