package app.matterble.protocol.setup

import app.matterble.protocol.MatterException
import app.matterble.protocol.crypto.MatterCrypto
import app.matterble.protocol.tlv.TlvTags
import app.matterble.protocol.tlv.buildTlv

/**
 * The encoder half of the setup payload: this app used to only read pairing codes, and Stage B of the
 * design has to *issue* one — the hand-off record is a pairing code for a commissioning window this app
 * opened, and any commissioner must be able to consume it.
 *
 * The bit packing, the base-38 chunking and the Verhoeff rule are mirrors of the decoder in
 * [SetupPayload]: one field order, one alphabet, one check-digit table. That symmetry is the test —
 * whatever this file writes, [parseSetupPayload] has to read back unchanged.
 */

/**
 * Rendezvous information for a hand-off code (`RendezvousInformationBitmap`, §5.1.4): the device is reachable on
 * the operational network over Wi-Fi - not over BLE, whose advertising stopped when the window closed, and not by
 * SoftAP, which is a pre-commit transport. The value written here used to be `0x01`, the SoftAP bit, so the next
 * commissioner was told to look for a peripheral that no longer advertises: the failure this comment has always
 * described and the bit never carried.
 */
const val RENDEZVOUS_HANDOFF: Int = SetupPayload.RENDEZVOUS_ON_NETWORK or SetupPayload.RENDEZVOUS_WIFI

/** Writes [payload] as the `MT:`-prefixed QR text a commissioner's camera reads. */
fun encodeQrPayload(payload: SetupPayload): String {
    if (payload.version != 0) throw MatterException("only version-0 setup payloads can be written")
    requireValidPasscode(payload.passcode.toLong())
    if (payload.longDiscriminator !in 0..0xFFF) {
        throw MatterException("discriminator ${payload.longDiscriminator} does not fit 12 bits")
    }
    val bits = BitWriter(QR_FIXED_BITS)
    bits.write(payload.version, VERSION_BITS)
    bits.write(payload.vendorId, VENDOR_BITS)
    bits.write(payload.productId, PRODUCT_BITS)
    bits.write(payload.commissioningFlow.code, FLOW_BITS)
    bits.write(payload.rendezvous, RENDZ_BITS)
    bits.write(payload.longDiscriminator, DISCRIMINATOR_BITS)
    bits.write(payload.passcode, PASSCODE_BITS)
    bits.write(0, PADDING_BITS)
    return QR_PREFIX + base38Encode(bits.bytes() + encodeSerialField(payload.serialNumber))
}

/**
 * Writes the manual pairing code: 11 digits when the payload carries no vendor identity, 21 when it names a
 * vendor and product, each ending in its Verhoeff check digit. Only the *short* discriminator fits — a
 * commissioner given this code cannot pick the device out of a scan with it, which is why the hand-off record
 * also carries the full 12-bit value.
 */
fun encodeManualCode(payload: SetupPayload): String {
    val shortDiscriminator = payload.longDiscriminator ushr 8
    val carriesIdentity = payload.vendorId != 0 || payload.productId != 0
    if (carriesIdentity && (payload.vendorId > 99999 || payload.productId > 99999)) {
        throw MatterException("vendor ${payload.vendorId} / product ${payload.productId} do not fit 5 digits each")
    }
    val chunk1 = (if (carriesIdentity) 4 else 0) or (shortDiscriminator ushr 2)
    val chunk2 = ((shortDiscriminator and 0b11) shl 14) or (payload.passcode and 0x3FFF)
    val chunk3 = (payload.passcode ushr 14) and 0x1FFF
    val body = buildString {
        append(chunk1.toString().padStart(1, '0'))
        append(chunk2.toString().padStart(5, '0'))
        append(chunk3.toString().padStart(4, '0'))
        if (carriesIdentity) {
            append(payload.vendorId.toString().padStart(5, '0'))
            append(payload.productId.toString().padStart(5, '0'))
        }
    }
    return body + verhoeffCheck(body).toString()
}

/** Both forms of one pairing code, so the UI can show a picture and the digits side by side. */
data class PairingCodes(val qrCode: String, val manualCode: String)

/**
 * Encodes a hand-off pairing code. [vendorId] is the vendor the *commissioning window* announces — after
 * `AddNOC` on this app's own fabric that is the fabric's vendor id and not the device's, and a code naming the
 * wrong one is a code the next commissioner rejects while matching a device it can see.
 */
fun encodePairingCodes(
    vendorId: Int,
    productId: Int,
    passcode: Int,
    longDiscriminator: Int,
): PairingCodes {
    val payload = SetupPayload(
        version = 0,
        vendorId = vendorId,
        productId = productId,
        commissioningFlow = CommissioningFlow.STANDARD,
        rendezvous = RENDEZVOUS_HANDOFF,
        longDiscriminator = longDiscriminator,
        passcode = passcode,
        manualCode = null,
        // A window this app opens advertises no serial of its own; the field exists for codes read *from* a
        // device, whose serial [encodeQrPayload] still preserves.
        serialNumber = null,
    )
    return PairingCodes(qrCode = encodeQrPayload(payload), manualCode = encodeManualCode(payload))
}

/**
 * Draws a commissioning passcode for a window this app is about to open.
 *
 * §5.1.7.1's exclusions are a *generation* constraint here and not merely a validation: a passcode drawn at
 * random that lands on a reserved value is a hand-off the next commissioner refuses, and this app gets no
 * diagnostic back. Rejection sampling over the legal range is also what the SDK's own enhanced-window
 * controller does. [avoid] carries values already in play — the device's factory passcode, when the run knows it.
 */
fun generateWindowPasscode(avoid: Set<Int> = emptySet()): Int {
    while (true) {
        // Uniform over 1..99999998, then rejected: a narrower bit-level trick would bias the low values.
        val candidate = 1 + MatterCrypto.random.nextInt(PASSCODE_RANGE)
        if (candidate in avoid) continue
        runCatching { requireValidPasscode(candidate.toLong()) }.getOrNull()?.let { return it }
    }
}

/** Draws a window discriminator that does not collide with the device's own factory value. */
fun generateWindowDiscriminator(collidingWith: Int? = null): Int {
    var candidate: Int
    do {
        candidate = MatterCrypto.random.nextInt(0x1000)
    } while (candidate == collidingWith)
    return candidate
}

/**
 * Optional fields ride in a TLV list under an anonymous tag, as `SetupPayload::encode` writes them. Only the
 * serial number is worth emitting, and an absent one keeps the payload at its 11-byte fixed length.
 */
private fun encodeSerialField(serial: String?): ByteArray {
    if (serial.isNullOrEmpty()) return ByteArray(0)
    return buildTlv {
        anonymousList {
            putUtf8(TlvTags.context(OPTIONAL_TAG_SERIAL), serial)
        }
    }
}

private const val QR_PREFIX = "MT:"
private const val VERSION_BITS = 3
private const val VENDOR_BITS = 16
private const val PRODUCT_BITS = 16
private const val FLOW_BITS = 2
private const val RENDZ_BITS = 8
private const val DISCRIMINATOR_BITS = 12
private const val PASSCODE_BITS = 27
private const val PADDING_BITS = 4
private const val QR_FIXED_BITS = 88
private const val OPTIONAL_TAG_SERIAL = 0x01
private const val BASE_38_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ-."
private const val PASSCODE_RANGE = 99_999_998

/** LSB-first bit packer, the exact inverse of the decoder's bit reader. */
private class BitWriter(private val totalBits: Int) {
    private val out = ByteArray((totalBits + 7) / 8)
    private var position = 0

    fun write(value: Int, bitCount: Int) {
        require(value shr bitCount == 0) { "value $value does not fit $bitCount bits" }
        repeat(bitCount) { bit ->
            if (value and (1 shl bit) != 0) {
                out[position / 8] = (out[position / 8].toInt() or (1 shl (position % 8))).toByte()
            }
            position++
        }
    }

    fun bytes(): ByteArray {
        if (position != totalBits) throw MatterException("setup payload wrote $position of $totalBits bits")
        return out
    }
}

/**
 * Matter's base-38: five characters per three bytes, four per two, two per one, with the *last* character of
 * each chunk the most significant — so characters are emitted least-significant digit first.
 */
internal fun base38Encode(bytes: ByteArray): String {
    val out = StringBuilder()
    var index = 0
    while (index < bytes.size) {
        val chunkBytes = minOf(bytes.size - index, 3)
        var value = 0L
        repeat(chunkBytes) { shift -> value = value or ((bytes[index + shift].toLong() and 0xFF) shl (8 * shift)) }
        repeat(if (chunkBytes == 3) 5 else if (chunkBytes == 2) 4 else 2) { power ->
            var divisor = 1L
            repeat(power) { divisor *= 38 }
            out.append(BASE_38_ALPHABET[((value / divisor) % 38).toInt()])
        }
        index += chunkBytes
    }
    return out.toString()
}
