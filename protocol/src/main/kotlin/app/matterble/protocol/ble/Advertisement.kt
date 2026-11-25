package app.matterble.protocol.ble

import app.matterble.protocol.MatterException

/** Matter BLE service (`0xFFF6`, the CHIP-era value that most firmware still emits). */
val MATTER_BLE_SERVICE_UUID: java.util.UUID = bluetoothUuid16(0xFFF6)

/**
 * Service UUIDs that may carry the Matter device-info block, or name the Matter GATT service: `0xFFF6` from
 * CHIP and `0xFE77` after the Bluetooth SIG assigned one. The payload is identical under either.
 */
val MATTER_SERVICE_UUIDS: List<java.util.UUID> = listOf(bluetoothUuid16(0xFFF6), bluetoothUuid16(0xFE77))

/** GATT characteristics of the Matter service. */
object MatterGatt {
    /** Instance Information: read once after connection. */
    val INSTANCE_INFO: java.util.UUID = bluetoothUuid16(0xFFFE)

    /** BTP "RX": the commissioner writes framed messages here (write-without-response). */
    val RPC_TRANSFER: java.util.UUID = java.util.UUID.fromString("18EE2EF5-263D-4559-959F-4F9C429F9D11")

    /** BTP "TX": the device writes framed messages here (read + notify). */
    val RPC_RESPONSE: java.util.UUID = java.util.UUID.fromString("18EE2EF5-263D-4559-959F-4F9C429F9D12")
}

/**
 * A Matter commissioning-mode BLE advertisement carrying service-data type 0x01
 * (`ChipBLEDeviceIdentificationInfo` in the SDK).
 */
data class MatterAdvertisement(
    val address: String,
    val rssiDbm: Int,
    val longDiscriminator: Int,
    val vendorId: Int,
    val productId: Int,
    val name: String?,
) {
    /** The 4-bit short discriminator carried by manual pairing codes (top bits of the long one). */
    val shortDiscriminator: Int get() = longDiscriminator ushr 8

    val hasVendorProduct: Boolean get() = vendorId != 0 && productId != 0

    /**
     * What this advertisement is, as opposed to how loudly it was heard. The address, the discriminator and the
     * vendor/product pair are the facts a person compares against the pairing code in their hand, and none of them
     * moves; the signal is a property of this moment and of where the phone happens to be standing. The screen renders
     * the two apart for that reason, and the code-entry screen quotes only this one — the last time a scan row was
     * repeated under *Selected device* it came with the RSSI it was heard at two screens ago.
     */
    val identityDescription: String
        get() = buildString {
            append(name?.takeIf { it.isNotBlank() } ?: "Matter device")
            append(" · ").append(address)
            append(" · discriminator ").append(longDiscriminator)
            if (hasVendorProduct) {
                append(" · VID 0x").append(vendorId.toString(16).uppercase())
                append(" PID 0x").append(productId.toString(16).uppercase())
            }
        }

    /** The identity plus the signal this advertisement was heard at: one line, for the trail. */
    val describe: String
        get() = identityDescription.replace(" · discriminator ", " · ")
            .let { "$it · $rssiDbm dBm" }
}

/**
 * Parses the Matter service-data payload of a scan result.
 *
 * Layout (little-endian, `ChipBLEDeviceIdentificationInfo` in the SDK's `CHIPBleServiceData.h`):
 * ```
 * [0]   opcode: 0x00 per the Matter spec, 0x01 in CHIP-era firmware (0x02 means proximity, not commissionable)
 * [1..2] 12-bit long discriminator; bits 12..15 hold the advertisement version
 * [3..4] vendor id
 * [5..6] product id
 * [7]   flags: bit0 additional data, bit1 extended announcement
 * ```
 * Only the discriminator and the vendor/product pair are read out of this layout. The advertisement version and
 * the two flags are documented because the bytes carry them and dropped because no decision in a commissioning
 * run has ever turned on one.
 * Some stacks prefix the struct with the service-data type byte `0x01`, which is folded away. A real
 * commissioning-mode switch was captured as `00 4F 0E 9B 10 11 10 00` = discriminator 3663, VID 0x109B,
 * PID 0x1011 — opcode `0x00`, which is why accepting only `0x01` silently drops shipping devices.
 */
fun parseMatterServiceData(
    address: String,
    rssiDbm: Int,
    serviceData: ByteArray,
    name: String? = null,
): MatterAdvertisement? {
    var offset = 0
    if (serviceData.size >= 8 && serviceData[0].toInt() == SERVICE_DATA_TYPE_DEVICE_INFO && serviceData[1].toInt() in DEVICE_INFO_OPCODES) {
        offset = 1
    }
    if (serviceData.size - offset < MIN_PAYLOAD) return null
    if (serviceData[offset].toInt() !in DEVICE_INFO_OPCODES) return null
    val body = serviceData.copyOfRange(offset, serviceData.size)
    val discriminatorAndVersion = readUInt16LE(body, 1)
    return MatterAdvertisement(
        address = address,
        rssiDbm = rssiDbm,
        longDiscriminator = discriminatorAndVersion and LONG_DISCRIMINATOR_MASK,
        vendorId = readUInt16LE(body, 3),
        productId = readUInt16LE(body, 5),
        name = name,
    )
}

private fun readUInt16LE(bytes: ByteArray, at: Int): Int {
    if (bytes.size < at + 2) throw MatterException("service data too short at byte $at")
    return (bytes[at].toInt() and 0xFF) or ((bytes[at + 1].toInt() and 0xFF) shl 8)
}

/** Expands a Bluetooth-SIG short code into the base-UUID layout `0000xxxx-0000-1000-8000-00805F9B34FB`. */
fun bluetoothUuid16(short: Int): java.util.UUID {
    require(short in 0..0xFFFF)
    return java.util.UUID(((short.toLong() and 0xFFFF) shl 32) or 0x0000_1000L, BLUETOOTH_BASE_LSB)
}

private const val SERVICE_DATA_TYPE_DEVICE_INFO = 0x01

/** Matter spec says device info is opcode `0x00`; CHIP-era firmware emits `0x01`. Both are seen in the field. */
private val DEVICE_INFO_OPCODES: Set<Int> = setOf(0x00, 0x01)

private const val MIN_PAYLOAD = 7
private const val LONG_DISCRIMINATOR_MASK = 0xFFF

/** The base UUID's low field `0x800000805F9B34FB`, which exceeds `Long.MAX_VALUE`, hence the negative form. */
private const val BLUETOOTH_BASE_LSB = -0x7FFFFF7FA064CB05L
