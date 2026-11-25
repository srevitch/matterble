package app.matterble.protocol.commission

import app.matterble.protocol.MatterException
import app.matterble.protocol.tlv.TlvNode

/**
 * The attestation elements a device signs: the fields of the `AttestationResponse` TLV, and as much of the
 * certification declaration as can be read without a trust anchor. The elements themselves are Matter TLV -
 * certification declaration at tag 1, the attestation nonce the device is echoing back at tag 2, a timestamp
 * at tag 3 (`DeviceAttestationConstructor.cpp:167-172`). The declaration inside is a different encoding
 * again: CBOR, optionally inside a CMS `SignedData` envelope (`CertificationDeclaration.cpp:66-86` writes
 * that envelope), whose fields this app addresses by CBOR key in the DSP0020 one-based numbering the device
 * answers a read with - vendor id 2, product ids 3, certification type 5, the `CBOR_KEY_*` values below. The
 * SDK's own writer numbers the same fields one lower (`CertificationDeclaration.cpp:52-59`: version 0, vendor 1,
 * product 2, certification 8), so a declaration encoded to that writer reads back present-but-empty here.
 *
 * Reading the declaration without verifying it is the honest half of "bypassed, not faked": the certification
 * type is what tells the user whether the VID/PID pair the device asserts is a *test* pair, which is exactly
 * what the next commissioner's attestation policy will make of it, and it costs nothing to say here.
 */
data class CertificationDeclaration(
    /** Vendor id the declaration asserts; null when the device served a declaration without one. */
    val vendorId: Int?,
    /** Product ids the declaration asserts - an array, because one certificate may cover several products. */
    val productIds: List<Int>,
    /** The certification type the device asserts, as the spec numbers it. */
    val certificationType: Int?,
    /** True when a declaration was present; false means the device served the tag-empty form. */
    val present: Boolean,
    /** True when the declaration arrived inside a CMS envelope, which this app reads through but does not check. */
    val cmsWrapped: Boolean,
) {
    /** One clause of the step-14 trail line: what the declaration says about the identity, in plain words. */
    fun describe(): String = when {
        !present -> "no certification declaration"
        certificationType == TEST_CERTIFICATION -> "the certification declaration calls the VID/PID pair a test one"
        certificationType == PROVISIONAL_CERTIFICATION ->
            "the certification declaration is provisional, not a production certificate"
        certificationType == OFFICIAL_CERTIFICATION -> "the certification declaration is an official one"
        else -> "the certification declaration's type is ${certificationType ?: "unreadable"}"
    } + vendorClause() + if (cmsWrapped) " (inside a CMS envelope this app does not verify)" else ""

    /** Which vendor the declaration names, in the same clause style as [describe]. */
    private fun vendorClause(): String = when {
        vendorId == null -> ""
        productIds.isEmpty() -> " for vendor 0x" + vendorId.toString(16).uppercase()
        else -> productIds.joinToString(", ", prefix = " for VID 0x" + vendorId.toString(16).uppercase() + " PID ")
    }

    companion object {
        const val TEST_CERTIFICATION = 0
        const val PROVISIONAL_CERTIFICATION = 1
        const val OFFICIAL_CERTIFICATION = 2

        /** CBOR keys inside the declaration (`CertificationDeclaration.cpp:52-59`). */
        // 1 is the format version, which this app reads and does not report.
        private const val CBOR_KEY_VENDOR_ID = 2
        private const val CBOR_KEY_PRODUCT_IDS = 3
        private const val CBOR_KEY_CERTIFICATION_TYPE = 5

        private const val ASN1_SEQUENCE = 0x30

        /**
         * Reads an `AttestationResponse` element blob. A declaration that will not parse as a CBOR map yields a
         * declaration with nothing in it and [CertificationDeclaration.present] still true - the device did send
         * one, and that fact belongs in the trail even when its encoding is not one this reader knows.
         */
        fun read(elements: TlvNode): CertificationDeclaration {
            val declaration = elements.byteStringAt(1)?.takeIf { it.isNotEmpty() }
            val fields = declaration?.let { CborMap.read(unwrapCms(it)) }
            return CertificationDeclaration(
                vendorId = fields?.int(CBOR_KEY_VENDOR_ID),
                productIds = fields?.ints(CBOR_KEY_PRODUCT_IDS) ?: emptyList(),
                certificationType = fields?.int(CBOR_KEY_CERTIFICATION_TYPE),
                present = declaration != null,
                cmsWrapped = declaration != null && declaration[0].toInt() and 0xFF == ASN1_SEQUENCE,
            )
        }

        /** The nonce the device says it signed, which is not the same bytes as the declaration. */
        fun nonceOf(elements: TlvNode): ByteArray = elements.byteStringAt(2) ?: ByteArray(0)

        /**
         * The CBOR map inside a CMS `SignedData`, or the bytes themselves when the device sent the bare CBOR form
         * the specification also allows. This walks out to the encapsulated content by tag numbers rather than
         * parsing the envelope: `SignedData` puts its payload at `encapContentInfo.eContent`, and a full CMS
         * reader is a great deal of machinery to answer one question about a certificate this app does not trust
         * anyway.
         */
        private fun unwrapCms(bytes: ByteArray): ByteArray =
            if (bytes.isNotEmpty() && bytes[0].toInt() and 0xFF != ASN1_SEQUENCE) bytes
            else findCborMap(bytes) ?: bytes

        /**
         * The first CBOR map header in the envelope, taken as the start of the payload. A CMS
         * `eContent` may be
         * written as an OCTET STRING or as constructed fragmenting OCTET STRINGs
         * (`CertificationDeclaration.cpp:71-77` writes the definite form), so scanning for the map
         * header is more
         * robust here than trusting either shape.
        */
        private fun findCborMap(bytes: ByteArray): ByteArray? {
            for (start in 0 until bytes.size) {
                val first = bytes[start].toInt() and 0xFF
                if (first ushr 5 == CBOR_MAJOR_MAP) return bytes.copyOfRange(start, bytes.size)
            }
            return null
        }

        private const val CBOR_MAJOR_MAP = 5
    }
}

/**
 * The fields of a CBOR map, read by integer key.
 *
 * A deliberately narrow CBOR reader: unsigned and negative integers, byte and text strings, arrays of
 * integers, and maps. That is enough for a certification declaration, which is a flat map of small integers,
 * one array of integers and two strings. This is not a CBOR library and does not claim to be one; it is the
 * cheapest reader that can answer "which vendor id does this declaration name" without pulling a dependency
 * into a protocol module that carries none.
*/
internal class CborMap private constructor(private val fields: Map<Int, Any?>) {
    fun int(key: Int): Int? = (fields[key] as? Number)?.toInt()

    fun ints(key: Int): List<Int> =
        (fields[key] as? List<*>)?.mapNotNull { (it as? Number)?.toInt() } ?: emptyList()

    companion object {
        /** Parses the bytes as a CBOR map, or answers null when they are not one. */
        fun read(bytes: ByteArray): CborMap? {
            val cursor = CborCursor(bytes)
            return runCatching { cursor.map() }.getOrNull()?.let { CborMap(it) }
        }
    }
}

/** A byte cursor over a CBOR document, advancing one item at a time. */
private class CborCursor(private val bytes: ByteArray) {
    private var index = 0

    /**
     * The document's top-level map, keyed by integer. A key that is not a number is read and dropped: a
     * declaration is specified to key by unsigned integer, and a device that encoded a text key should have the
     * entry missing from this app's reading of it rather than the whole read refused.
     */
    fun map(): Map<Int, Any?> {
        val header = header()
        // `BREAK` as the additional information is an indefinite-length map: its entries run to the break byte,
        // two items each, which is the form a device writes when it does not know the count up front.
        val entries = if (header.info == BREAK) scanToBreak() / 2 else (header.count ?: 0L).toInt()
        val out = LinkedHashMap<Int, Any?>()
        repeat(entries) {
            val key = value()
            val decoded = value()
            if (key is Number) out[key.toInt()] = decoded
        }
        return out
    }

    /** One CBOR data item of any type, mapped onto the handful of Kotlin types a declaration can hold. */
    private fun value(): Any? {
        val header = header()
        return when (header.major) {
            MAJOR_UNSIGNED -> header.count
            MAJOR_NEGATIVE -> header.count?.let { -1L - it }
            MAJOR_BYTES -> take(header.count?.toInt() ?: 0)
            MAJOR_TEXT -> String(take(header.count?.toInt() ?: 0), Charsets.UTF_8)
            MAJOR_ARRAY -> {
                val items = ArrayList<Int>()
                repeat(header.count?.toInt() ?: scanToBreak()) {
                    (value() as? Number)?.toInt()?.let(items::add)
                }
                items
            }
            // A tag wraps another item; the declaration this app reads is untagged and the CMS form is unwrapped
            // before this point, so a tag here is only stepped over.
            MAJOR_TAG -> value()
            MAJOR_MAP -> map()
            else -> null
        }
    }

    /** Reads one CBOR item header: its major type, its additional-information byte, and its count when it has one. */
    private fun header(): CborHeader {
        if (index >= bytes.size) throw MatterException("the CBOR declaration ended before its next item")
        val first = bytes[index++].toInt() and 0xFF
        val info = first and 0x1F
        val count = when {
            info < 24 -> info.toLong()
            info == 24 -> take(1).fold(0L) { accumulator, byte -> (accumulator shl 8) or (byte.toLong() and 0xFF) }
            info == 25 -> take(2).fold(0L) { accumulator, byte -> (accumulator shl 8) or (byte.toLong() and 0xFF) }
            info == 26 -> take(4).fold(0L) { accumulator, byte -> (accumulator shl 8) or (byte.toLong() and 0xFF) }
            info == 27 -> take(8).fold(0L) { accumulator, byte -> (accumulator shl 8) or (byte.toLong() and 0xFF) }
            else -> null
        }
        return CborHeader(first ushr 5, info, count)
    }

    /** Walks an indefinite-length array to its `break`, counting the entries along the way. */
    private fun scanToBreak(): Int {
        var items = 0
        while (index < bytes.size) {
            if (bytes[index].toInt() and 0x1F == BREAK) {
                index++
                return items
            }
            value()
            items++
        }
        return items
    }

    private fun take(length: Int): ByteArray {
        if (index + length > bytes.size) throw MatterException("CBOR declaration truncated at a $length-byte field")
        val out = bytes.copyOfRange(index, index + length)
        index += length
        return out
    }

    private companion object {
        const val MAJOR_UNSIGNED = 0
        const val MAJOR_NEGATIVE = 1
        const val MAJOR_BYTES = 2
        const val MAJOR_TEXT = 3
        const val MAJOR_ARRAY = 4
        const val MAJOR_MAP = 5
        const val MAJOR_TAG = 6
        const val BREAK = 31
    }
}

/** The major type, additional-information byte and decoded count of one CBOR item. */
private class CborHeader(val major: Int, val info: Int, val count: Long?)