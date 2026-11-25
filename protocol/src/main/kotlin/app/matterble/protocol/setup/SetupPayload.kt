package app.matterble.protocol.setup

import app.matterble.protocol.MatterException

/**
 * Matter onboarding codes: the `MT:` QR payload and the decimal manual pairing code.
 *
 * Bit layout and lengths from `src/setup_payload/SetupPayload.h` and
 * `QRCodeSetupPayloadGenerator.cpp` / `ManualSetupPayloadGenerator.cpp`:
 * ```
 * QR (little-endian bits, LSB first):  version 3 | vendor 16 | product 16 | flow 2 | rendezvous 8 |
 *                                      discriminator 12 | passcode 27 | padding 4            (= 11 bytes)
 * Manual, short code (11 digits):      chunk1 1 | chunk2 5 | chunk3 4 | Verhoeff check 1
 * Manual, long code  (21 digits):      chunk1 | chunk2 | chunk3 | vendor 5 | product 5 | check 1
 * ```
 * The manual code carries only the 4-bit *short* discriminator; a device advertisement's 12-bit
 * discriminator matches a manual code when `long shr 8 == short`.
 */
data class SetupPayload(
    val version: Int,
    val vendorId: Int,
    val productId: Int,
    val commissioningFlow: CommissioningFlow,
    val rendezvous: Int,
    val longDiscriminator: Int,
    val passcode: Int,
    val manualCode: String?,
    val serialNumber: String?,
) {
    val shortDiscriminator: Int get() = longDiscriminator ushr 8

    companion object {
        const val RENDEZVOUS_SOFTAP = 0x01
        const val RENDEZVOUS_BLE = 0x02
        const val RENDEZVOUS_ON_NETWORK = 0x04
        const val RENDEZVOUS_WIFI = 0x08
        const val RENDEZVOUS_NFC = 0x10
        const val RENDEZVOUS_THREAD = 0x20
        const val RENDEZVOUS_UNSPECIFIED = 0x00
    }
}

enum class CommissioningFlow(val code: Int) {
    STANDARD(0),
    USER_ACTION_REQUIRED(1),
    CUSTOM(2),
    RESERVED(3),
    ;

    companion object {
        fun from(code: Int): CommissioningFlow = entries.firstOrNull { it.code == code } ?: RESERVED
    }
}

/** Parses any onboarding code the user can give us: `MT:...` QR text or a 11/21-digit manual code. */
fun parseSetupPayload(raw: String): SetupPayload {
    val trimmed = raw.trim().trimStart('"')
    return when {
        // A QR body is base-38; anything still containing non-digit base-38 characters can only be
        // one. All-digit strings are manual pairing codes (or bare passcodes) even when they
        // contain '0', which the earlier `contains('0')` heuristic misrouted.
        trimmed.startsWith(QR_PREFIX, ignoreCase = true) || trimmed.any { !it.isDigit() && BASE_38_ALPHABET.contains(it) } ->
            parseQrPayload(trimmed.removePrefix(QR_PREFIX).removePrefix(QR_PREFIX.lowercase()))
        trimmed.filter { it.isDigit() }.length >= 11 -> parseManualCode(trimmed.filter { it.isDigit() })
        trimmed.all { it.isDigit() } && trimmed.length >= 1 -> {
            // A bare numeric passcode: everything else is unknown, so discovery must come from BLE.
            SetupPayload(
                version = 0,
                vendorId = 0,
                productId = 0,
                commissioningFlow = CommissioningFlow.STANDARD,
                rendezvous = SetupPayload.RENDEZVOUS_BLE,
                longDiscriminator = 0,
                passcode = requireValidPasscode(trimmed.toLong()),
                manualCode = null,
                serialNumber = null,
            )
        }
        else -> throw MatterException("not a Matter QR payload or manual pairing code: \"$raw\"")
    }
}

/** Decodes the base-38 body of a `MT:` QR payload. */
fun parseQrPayload(base38: String): SetupPayload {
    val bytes = base38Decode(base38.trim())
    if (bytes.size < QR_FIXED_BYTES) {
        throw MatterException("QR payload decoded to ${bytes.size} bytes, expected at least $QR_FIXED_BYTES")
    }
    val bits = BitReader(bytes)
    val version = bits.read(VERSION_BITS)
    if (version != 0) throw MatterException("unsupported setup payload version $version")
    val vendorId = bits.read(VENDOR_BITS)
    val productId = bits.read(PRODUCT_BITS)
    val flow = CommissioningFlow.from(bits.read(FLOW_BITS))
    val rendezvous = bits.read(RENDZ_BITS)
    val discriminator = bits.read(DISCRIMINATOR_BITS)
    val passcode = bits.read(PASSCODE_BITS)
    val padding = bits.read(PADDING_BITS)
    if (padding != 0) throw MatterException("QR payload padding was not zero")
    val optional = if (bits.remaining >= 8) parseOptionalFields(bytes, QR_FIXED_BYTES) else emptyMap()
    return SetupPayload(
        version = version,
        vendorId = vendorId,
        productId = productId,
        commissioningFlow = flow,
        rendezvous = rendezvous,
        longDiscriminator = discriminator,
        passcode = requireValidPasscode(passcode.toLong()),
        manualCode = null,
        serialNumber = optional[OPTIONAL_TAG_SERIAL]?.toString()?.removeSurrounding("\""),
    )
}

/** Decodes an 11- or 21-digit manual pairing code; the 4-bit short discriminator cannot identify a device alone. */
fun parseManualCode(digits: String): SetupPayload {
    val all = digits.filter { it.isDigit() }
    if (all.length != 11 && all.length != 21) {
        throw MatterException("manual pairing code must have 11 or 21 digits, got ${all.length}")
    }
    val body = all.dropLast(1)
    val check = all.last().digitToInt()
    if (verhoeffCheck(body) != check) {
        throw MatterException(
            "manual pairing code failed its Verhoeff check digit — a digit was probably misread " +
                "(0 for 8 is the usual one); the QR code avoids manual entry entirely",
        )
    }
    val chunk1 = body.substring(0, 1).toInt()
    if (chunk1 > 7) throw MatterException("manual pairing code starts with $chunk1; only 0-7 are assigned")
    val chunk2 = body.substring(1, 6).toInt()
    val chunk3 = body.substring(6, 10).toInt()
    // chunk1 carries the discriminator's top two bits, and bit 2 says VID/PID follow; chunk2 holds the
    // passcode's low 14 bits plus its discriminator bits; chunk3 is the passcode's remaining 13 bits.
    val shortDiscriminator = ((chunk1 and 0b11) shl 2) or ((chunk2 shr 14) and 0b11)
    val passcode = (chunk2 and 0x3FFF) or ((chunk3 and 0x1FFF) shl 14)
    val vendorId = if (all.length == 21) body.substring(10, 15).toInt() else 0
    val productId = if (all.length == 21) body.substring(15, 20).toInt() else 0
    return SetupPayload(
        version = 0,
        vendorId = vendorId,
        productId = productId,
        commissioningFlow = if (all.length == 21) CommissioningFlow.USER_ACTION_REQUIRED else CommissioningFlow.STANDARD,
        rendezvous = SetupPayload.RENDEZVOUS_UNSPECIFIED,
        longDiscriminator = shortDiscriminator shl 8,
        passcode = requireValidPasscode(passcode.toLong()),
        manualCode = all,
        serialNumber = null,
    )
}

fun looksLikeSetupPayload(raw: String): Boolean {
    val trimmed = raw.trim()
    return trimmed.startsWith(QR_PREFIX, ignoreCase = true) || trimmed.filter { it.isDigit() }.length >= 11
}

private const val QR_PREFIX = "MT:"
private const val BASE_38_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ-."
private const val VERSION_BITS = 3
private const val VENDOR_BITS = 16
private const val PRODUCT_BITS = 16
private const val FLOW_BITS = 2
private const val RENDZ_BITS = 8
private const val DISCRIMINATOR_BITS = 12
private const val PASSCODE_BITS = 27
private const val PADDING_BITS = 4
private const val QR_FIXED_BYTES = 11
private const val OPTIONAL_TAG_SERIAL = 0x01

internal fun requireValidPasscode(value: Long): Int {
    if (value < 1 || value > 99999998L) throw MatterException("setup PIN $value is outside 1..99999998")
    val repeated = (1..8).map { it.toLong() * 11111111L }.toSet()
    if (value in repeated || value == 12345678L || value == 87654321L) {
        throw MatterException("setup PIN $value is one of the values the spec reserves")
    }
    return value.toInt()
}

/**
 * Verhoeff check digit over decimal digits (Matter manual pairing codes).
 *
 * Tables and the permutation-by-iteration rule are those of `lib/support/verhoeff/Verhoeff10.cpp`:
 * digits are processed right-to-left, `p` is the base row applied `position` times, and the result is
 * inverted in the dihedral group — which is not `10 - c`. `DihedralInvert` inverts inside the group:
 * 0 stays 0, 1↔4 and 2↔3 swap, and 5 through 9 stand where they are. Reading that step as arithmetic
 * negation is what rejected the emulator's own printed code — an SDK-generated `34970112332` came back
 * needing a 7 here, so the app told a person to retype digits that were never misread.
 */
fun verhoeffCheck(digits: String): Int {
    var c = 0
    for (i in 1..digits.length) {
        val value = digits[digits.length - i].digitToIntOrNull() ?: throw MatterException("non-digit in \"$digits\"")
        c = MULTIPLY_TABLE[c][permute(value, i)]
    }
    return INVERT_TABLE[c]
}

private fun permute(value: Int, times: Int): Int {
    var v = value
    repeat(times) { v = PERMUTE_ROW[v] }
    return v
}

/** BitReader over a byte array, reading LSB-first as the Matter payload packing requires. */
private class BitReader(private val bytes: ByteArray) {
    private var position = 0

    val remaining: Int get() = bytes.size * 8 - position

    fun read(bitCount: Int): Int {
        var value = 0
        repeat(bitCount) { bit ->
            val byte = bytes[position / 8]
            if (byte.toInt() and (1 shl (position % 8)) != 0) value = value or (1 shl bit)
            position++
        }
        return value
    }
}

/** Decodes the Matter base-38 encoding: 5 characters per 3 bytes, LSB byte of each chunk first. */
internal fun base38Decode(text: String): ByteArray {
    if (text.isEmpty()) return ByteArray(0)
    val out = ArrayList<Byte>()
    var index = 0
    while (index < text.length) {
        val remaining = text.length - index
        val chunkChars: Int
        val chunkBytes: Int
        when {
            remaining >= 5 -> { chunkChars = 5; chunkBytes = 3 }
            remaining == 4 -> { chunkChars = 4; chunkBytes = 2 }
            remaining == 2 -> { chunkChars = 2; chunkBytes = 1 }
            else -> throw MatterException("base-38 payload has a trailing $remaining-character chunk")
        }
        var value = 0L
        // The SDK reads the chunk backwards, so the *last* character is the most significant.
        for (i in chunkChars downTo 1) {
            value = value * 38 + digitOf(text[index + i - 1])
        }
        index += chunkChars
        repeat(chunkBytes) { shift -> out += ((value ushr (8 * shift)) and 0xFF).toByte() }
    }
    return out.toByteArray()
}

private fun digitOf(char: Char): Int = BASE_38_ALPHABET.indexOf(char).also {
    if (it < 0) throw MatterException("character '$char' is not in the Matter base-38 alphabet")
}

/** Optional fields use the CHIP-reserved TLV tags; only the serial number matters to this app. */
private fun parseOptionalFields(bytes: ByteArray, offset: Int): Map<Int, Any> {
    return runCatching {
        val elements = app.matterble.protocol.tlv.TlvNode.parse(bytes.copyOfRange(offset, bytes.size))
        elements.firstOrNull()?.children?.associate { it.tag.number.toInt() to (it.text ?: it.int) }
            ?: emptyMap()
    }.getOrDefault(emptyMap())
}

// Verhoeff dihedral-group tables, from Verhoeff10.cpp.
private val MULTIPLY_TABLE = arrayOf(
    intArrayOf(0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    intArrayOf(1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    intArrayOf(2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    intArrayOf(3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    intArrayOf(4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    intArrayOf(5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    intArrayOf(6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    intArrayOf(7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    intArrayOf(8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    intArrayOf(9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)

private val PERMUTE_ROW = intArrayOf(1, 5, 7, 6, 2, 8, 3, 0, 9, 4)

// DihedralInvert(c, 5): the group inverse of the accumulated value, not 10 - c.
private val INVERT_TABLE = intArrayOf(0, 4, 3, 2, 1, 5, 6, 7, 8, 9)
