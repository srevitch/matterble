package app.matterble.protocol.tlv

import java.io.ByteArrayOutputStream

/**
 * Matter TLV codec.
 *
 * Element types, tag controls and length encodings follow `src/lib/core/TLVTags.h` /
 * `TLVTypes.h`: control byte = `tagControl | elementType`, tag control lives in bits 5-7.
 *
 * The writer emits the canonical (SDK-compatible) form: smallest integer width, smallest length
 * field. The reader is tolerant, so devices that pick a wider-than-needed encoding still parse.
 */
object TlvType {
    const val INT8 = 0x00
    const val INT16 = 0x01
    const val INT32 = 0x02
    const val INT64 = 0x03
    const val UINT8 = 0x04
    const val UINT16 = 0x05
    const val UINT32 = 0x06
    const val UINT64 = 0x07
    const val BOOL_FALSE = 0x08
    const val BOOL_TRUE = 0x09
    const val FLOAT32 = 0x0A
    const val FLOAT64 = 0x0B
    const val UTF8 = 0x0C // +0/+1/+2/+3 -> 1/2/4/8-byte length field
    const val BYTE_STRING = 0x10 // +0/+1/+2/+3
    const val NULL = 0x14
    const val STRUCTURE = 0x15
    const val ARRAY = 0x16
    const val LIST = 0x17
    const val END_OF_CONTAINER = 0x18

    const val TYPE_MASK = 0x1F
    const val TAG_CONTROL_MASK = 0xE0
}

object TlvTagControl {
    const val ANONYMOUS = 0x00
    const val CONTEXT = 0x20
    const val COMMON_2 = 0x40
    const val COMMON_4 = 0x60
    const val IMPLICIT_2 = 0x80
    const val IMPLICIT_4 = 0xA0
    const val PROFILE_6 = 0xC0
    const val PROFILE_8 = 0xE0
}

class TlvException(message: String) : RuntimeException(message)

/**
 * A tag. [control] is the raw tag-control value; [profile] carries a profile id for
 * profile-qualified tags ([TlvTagControl.PROFILE_6]/[PROFILE_8]).
 */
data class TlvTag(val control: Int, val number: Long, val profile: Long = 0) {
    val isContext: Boolean get() = control == TlvTagControl.CONTEXT
}

object TlvTags {
    fun anonymous() = TlvTag(TlvTagControl.ANONYMOUS, 0)
    fun context(n: Int) = TlvTag(TlvTagControl.CONTEXT, n.toLong())
    fun common(n: Long) = TlvTag(if (n <= 0xFFFF) TlvTagControl.COMMON_2 else TlvTagControl.COMMON_4, n)
    fun implicit(n: Long, profile: Long = 0) =
        TlvTag(if (n <= 0xFFFF) TlvTagControl.IMPLICIT_2 else TlvTagControl.IMPLICIT_4, n, profile)

    /** Profile-wide tag: [profile] is the 4-byte ProfileID (for vendor profiles: vendorId<<16 | 0x01). */
    fun profile(n: Long, profile: Long) =
        TlvTag(if (n <= 0xFFFF) TlvTagControl.PROFILE_6 else TlvTagControl.PROFILE_8, n, profile)
}

/** A parsed element. Containers expose [children]; scalars expose the matching accessor. */
class TlvNode(
    val tag: TlvTag,
    val elementType: Int,
    val long: Long,
    val doubleValue: Double,
    val text: String?,
    val bytes: ByteArray?,
    val children: List<TlvNode>?,
) {
    val isContainer: Boolean get() = children != null
    val isNull: Boolean get() = elementType == TlvType.NULL
    val int: Long get() = long

    val boolean: Boolean
        get() = when (elementType) {
            TlvType.BOOL_TRUE -> true
            TlvType.BOOL_FALSE -> false
            else -> throw TlvException("element ${describe()} is not a boolean")
        }

    val string: String get() = text ?: throw TlvException("element ${describe()} is not a string")
    val byteString: ByteArray get() = bytes ?: throw TlvException("element ${describe()} is not a byte string")

    fun describe(): String = when (tag.control) {
        TlvTagControl.ANONYMOUS -> "anonymous"
        TlvTagControl.CONTEXT -> "[${tag.number}]"
        else -> "0x${tag.number.toString(16)}"
    }

    /** Child with this context tag; data-model command/attribute fields are always context-tagged. */
    fun child(contextTag: Int): TlvNode? =
        children?.firstOrNull { it.tag.control == TlvTagControl.CONTEXT && it.tag.number == contextTag.toLong() }

    fun children(contextTag: Int): List<TlvNode> =
        children?.filter { it.tag.control == TlvTagControl.CONTEXT && it.tag.number == contextTag.toLong() }
            ?: emptyList()

    fun intAt(contextTag: Int): Long? = child(contextTag)?.int
    fun stringAt(contextTag: Int): String? = child(contextTag)?.string

    /** A field's text, or null when the device answered that field with something other than a string. Reporting a
     * device's refusal must never fail because the refusal itself was malformed, and this is the accessor for that. */
    fun textAt(contextTag: Int): String? = child(contextTag)?.text
    fun byteStringAt(contextTag: Int): ByteArray? = child(contextTag)?.byteString

    companion object {
        fun parse(bytes: ByteArray): List<TlvNode> = TlvReader(bytes).readAll()

        /** Parses the single top-level element that every protocol message payload has. */
        fun parseSingle(bytes: ByteArray): TlvNode {
            val nodes = parse(bytes)
            if (nodes.isEmpty()) throw TlvException("empty TLV payload")
            return nodes.first()
        }

        internal fun widthFor(width: Int): Int = when (width) {
            1 -> 0
            2 -> 1
            4 -> 2
            else -> 3
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Writer
// ---------------------------------------------------------------------------------------------

class TlvWriter {
    private val out = ByteArrayOutputStream(256)

    fun bytes(): ByteArray = out.toByteArray()

    private fun writeLe(v: Long, bytes: Int) {
        for (i in 0 until bytes) out.write(((v ushr (8 * i)) and 0xFF).toInt())
    }

    private fun writeTag(tag: TlvTag) {
        when (tag.control) {
            TlvTagControl.ANONYMOUS -> {}
            TlvTagControl.CONTEXT -> out.write(tag.number.toInt())
            TlvTagControl.COMMON_2 -> writeLe(tag.number, 2)
            TlvTagControl.COMMON_4 -> writeLe(tag.number, 4)
            TlvTagControl.IMPLICIT_2 -> writeLe(tag.number, 2)
            TlvTagControl.IMPLICIT_4 -> writeLe(tag.number, 4)
            // A profile-qualified tag writes the 4-byte ProfileID before the tag number.
            TlvTagControl.PROFILE_6 -> {
                writeLe(tag.profile, 4)
                writeLe(tag.number, 2)
            }

            TlvTagControl.PROFILE_8 -> {
                writeLe(tag.profile, 4)
                writeLe(tag.number, 4)
            }
        }
    }

    private fun header(tag: TlvTag, elementType: Int) {
        out.write(tag.control or elementType)
        writeTag(tag)
    }

    /** Signed value, smallest width (the SDK's canonical form). */
    fun putInt(tag: TlvTag, value: Long): TlvWriter {
        val width = when {
            value in -0x80..0x7F -> 1
            value in -0x8000..0x7FFF -> 2
            value in -0x80000000L..0x7FFFFFFFL -> 4
            else -> 8
        }
        header(tag, TlvType.INT8 + TlvNode.widthFor(width))
        writeLe(value, width)
        return this
    }

    /**
     * Unsigned value, smallest width. A Kotlin `Long` cannot hold every unsigned 64-bit value, and Matter's
     * identifiers — fabric id, node id, the compressed fabric id in a pairing code — are unsigned 64-bit, so a
     * negative argument is not a caller error but the upper half of the range, arriving as the negative `Long` with
     * those bits. It goes out at full width from its raw bits, which is the same eight bytes read little-endian.
     */
    fun putUInt(tag: TlvTag, value: Long): TlvWriter {
        val width = when {
            value in 0..0xFF -> 1
            value in 0..0xFFFF -> 2
            value in 0..0xFFFFFFFFL -> 4
            else -> 8
        }
        header(tag, TlvType.UINT8 + TlvNode.widthFor(width))
        writeLe(value, width)
        return this
    }

    /**
     * Fixed-width integer, for data-model fields whose declared type is concrete (`int16u`,
     * `int64u`, ...): the SDK writes the declared width, not the smallest one.
     */
    fun putUIntWidth(tag: TlvTag, value: Long, width: Int): TlvWriter {
        header(tag, TlvType.UINT8 + TlvNode.widthFor(width))
        writeLe(value, width)
        return this
    }

    fun putIntWidth(tag: TlvTag, value: Long, width: Int): TlvWriter {
        header(tag, TlvType.INT8 + TlvNode.widthFor(width))
        writeLe(value, width)
        return this
    }

    fun putBool(tag: TlvTag, value: Boolean): TlvWriter {
        header(tag, if (value) TlvType.BOOL_TRUE else TlvType.BOOL_FALSE)
        return this
    }

    fun putNull(tag: TlvTag): TlvWriter {
        header(tag, TlvType.NULL)
        return this
    }

    fun putUtf8(tag: TlvTag, value: String): TlvWriter =
        putLengthPrefixed(tag, value.toByteArray(Charsets.UTF_8), TlvType.UTF8)

    fun putByteString(tag: TlvTag, value: ByteArray): TlvWriter =
        putLengthPrefixed(tag, value, TlvType.BYTE_STRING)

    private fun putLengthPrefixed(tag: TlvTag, value: ByteArray, baseType: Int): TlvWriter {
        val width = when {
            value.size <= 0xFF -> 1
            value.size <= 0xFFFF -> 2
            else -> 4
        }
        header(tag, baseType + TlvNode.widthFor(width))
        writeLe(value.size.toLong(), width)
        out.write(value)
        return this
    }

    /** Opens a container; every open must be matched by [closeContainer]. */
    fun openContainer(tag: TlvTag, elementType: Int): TlvWriter {
        header(tag, elementType)
        return this
    }

    fun closeContainer(): TlvWriter {
        out.write(TlvTagControl.ANONYMOUS or TlvType.END_OF_CONTAINER)
        return this
    }

    fun structure(contextTag: Int, block: TlvWriter.() -> Unit): TlvWriter =
        container(TlvTags.context(contextTag), TlvType.STRUCTURE, block)

    fun anonymousStruct(block: TlvWriter.() -> Unit): TlvWriter =
        container(TlvTags.anonymous(), TlvType.STRUCTURE, block)

    /** Anonymous list: the shape of every interaction-model message body. */
    fun anonymousList(block: TlvWriter.() -> Unit): TlvWriter =
        container(TlvTags.anonymous(), TlvType.LIST, block)

    fun array(contextTag: Int, block: TlvWriter.() -> Unit): TlvWriter =
        container(TlvTags.context(contextTag), TlvType.ARRAY, block)

    fun list(contextTag: Int, block: TlvWriter.() -> Unit): TlvWriter =
        container(TlvTags.context(contextTag), TlvType.LIST, block)

    /** Profile-wide container (used by data values of vendor-defined clusters). */
    fun profileStructure(profileTag: Long, profile: Long, block: TlvWriter.() -> Unit): TlvWriter =
        container(TlvTags.profile(profileTag, profile), TlvType.STRUCTURE, block)

    private fun container(tag: TlvTag, elementType: Int, block: TlvWriter.() -> Unit): TlvWriter {
        openContainer(tag, elementType)
        block()
        closeContainer()
        return this
    }
}

fun buildTlv(block: TlvWriter.() -> Unit): ByteArray = TlvWriter().apply(block).bytes()

// ---------------------------------------------------------------------------------------------
// Reader
// ---------------------------------------------------------------------------------------------

private class TlvReader(private val d: ByteArray) {
    private var p = 0
    private var implicitProfile = 0L

    fun readAll(): List<TlvNode> {
        val list = ArrayList<TlvNode>()
        while (p < d.size) list.add(readElement())
        return list
    }

    private fun readLe(bytes: Int): Long {
        if (p + bytes > d.size) throw TlvException("TLV integer of $bytes bytes overruns at $p")
        var v = 0L
        for (i in 0 until bytes) v = v or ((d[p + i].toLong() and 0xFF) shl (8 * i))
        p += bytes
        return v
    }

    private fun readLengthPrefixed(widthBytes: Int): ByteArray {
        val len = readLe(widthBytes).toInt()
        if (p + len > d.size) throw TlvException("TLV string of $len bytes overruns at $p")
        val raw = d.copyOfRange(p, p + len)
        p += len
        return raw
    }

    private fun signExtend(v: Long, width: Int): Long = when (width) {
        1 -> v.toByte().toLong()
        2 -> v.toShort().toLong()
        4 -> v.toInt().toLong()
        else -> v
    }

    private fun intWidth(elementType: Int): Int = when (elementType) {
        TlvType.INT8, TlvType.UINT8 -> 1
        TlvType.INT16, TlvType.UINT16 -> 2
        TlvType.INT32, TlvType.UINT32 -> 4
        else -> 8
    }

    private fun scalar(tag: TlvTag, elementType: Int, long: Long = 0, double: Double = 0.0, text: String? = null, bytes: ByteArray? = null) =
        TlvNode(tag, elementType, long, double, text, bytes, null)

    private fun readElement(): TlvNode {
        if (p >= d.size) throw TlvException("TLV truncated at $p")
        val control = d[p].toInt() and 0xFF
        p++
        val tagControl = control and TlvType.TAG_CONTROL_MASK
        val elementType = control and TlvType.TYPE_MASK

        val tag = when (tagControl) {
            TlvTagControl.ANONYMOUS -> TlvTag(tagControl, 0)
            TlvTagControl.CONTEXT -> TlvTag(tagControl, readLe(1))
            TlvTagControl.COMMON_2 -> TlvTag(tagControl, readLe(2))
            TlvTagControl.COMMON_4 -> TlvTag(tagControl, readLe(4))
            TlvTagControl.IMPLICIT_2 -> TlvTag(tagControl, readLe(2), implicitProfile)
            TlvTagControl.IMPLICIT_4 -> TlvTag(tagControl, readLe(4), implicitProfile)
            TlvTagControl.PROFILE_6 -> profiled(tagControl, readLe(4), readLe(2))
            TlvTagControl.PROFILE_8 -> profiled(tagControl, readLe(4), readLe(4))
            else -> throw TlvException("bad tag control 0x${tagControl.toString(16)} at offset $p")
        }

        if (elementType == TlvType.END_OF_CONTAINER) return scalar(tag, elementType)

        return when (elementType) {
            TlvType.INT8, TlvType.INT16, TlvType.INT32, TlvType.INT64 -> {
                val w = intWidth(elementType)
                scalar(tag, elementType, signExtend(readLe(w), w))
            }

            TlvType.UINT8, TlvType.UINT16, TlvType.UINT32, TlvType.UINT64 ->
                scalar(tag, elementType, readLe(intWidth(elementType)))

            TlvType.BOOL_FALSE -> scalar(tag, elementType, 0)
            TlvType.BOOL_TRUE -> scalar(tag, elementType, 1)
            TlvType.FLOAT32 ->
                scalar(tag, elementType, double = java.lang.Float.intBitsToFloat(readLe(4).toInt()).toDouble())

            TlvType.FLOAT64 ->
                scalar(tag, elementType, double = java.lang.Double.longBitsToDouble(readLe(8)))

            TlvType.UTF8, TlvType.UTF8 + 1, TlvType.UTF8 + 2, TlvType.UTF8 + 3 -> {
                val raw = readLengthPrefixed(1 shl (elementType - TlvType.UTF8))
                scalar(tag, elementType, text = String(raw, Charsets.UTF_8), bytes = raw)
            }

            TlvType.BYTE_STRING, TlvType.BYTE_STRING + 1, TlvType.BYTE_STRING + 2, TlvType.BYTE_STRING + 3 ->
                scalar(tag, elementType, bytes = readLengthPrefixed(1 shl (elementType - TlvType.BYTE_STRING)))

            TlvType.NULL -> scalar(tag, elementType)

            TlvType.STRUCTURE, TlvType.ARRAY, TlvType.LIST -> {
                if (tagControl == TlvTagControl.IMPLICIT_2 || tagControl == TlvTagControl.IMPLICIT_4) {
                    implicitProfile = tag.profile
                }
                val children = ArrayList<TlvNode>()
                while (true) {
                    if (p >= d.size) throw TlvException("unterminated container tag=${tag.control} number=${tag.number}")
                    if ((d[p].toInt() and 0xFF) == (TlvTagControl.ANONYMOUS or TlvType.END_OF_CONTAINER)) {
                        p++
                        break
                    }
                    children.add(readElement())
                }
                TlvNode(tag, elementType, 0, 0.0, null, null, children)
            }

            else -> throw TlvException("unknown element type 0x${elementType.toString(16)} at offset $p")
        }
    }

    private fun profiled(control: Int, profileId: Long, num: Long): TlvTag {
        implicitProfile = profileId
        return TlvTag(control, num, profileId)
    }
}
