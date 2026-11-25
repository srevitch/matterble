package app.matterble.protocol

/** Little-/big-endian primitives used by every codec in this module. */

class ByteSink(initialSize: Int = 64) {
    private val buf = ArrayList<Byte>(initialSize)

    fun u8(v: Int) = apply { buf.add((v and 0xFF).toByte()) }
    fun le(v: Long, bytes: Int) = apply { repeat(bytes) { i -> u8((v ushr (8 * i)).toInt()) } }
    fun u16(v: Int) = le(v.toLong() and 0xFFFF, 2)
    fun u32(v: Long) = le(v and 0xFFFFFFFFL, 4)
    fun u64(v: Long) = le(v, 8)
    fun raw(bytes: ByteArray) = apply { for (b in bytes) buf.add(b) }

    /**
     * Big-endian. Every wire format in this module is little-endian, so this exists for the one big-endian
     * encoding in the tree: the CBOR header writer of the test device's certification declaration.
     */
    fun be(v: Long, bytes: Int) = apply { repeat(bytes) { i -> u8((v ushr (8 * (bytes - 1 - i))).toInt()) } }

    val size: Int get() = buf.size
    fun toByteArray(): ByteArray = ByteArray(buf.size) { buf[it] }
}

fun ByteArray.leInt(off: Int, bytes: Int): Long {
    var v = 0L
    for (i in 0 until bytes) v = v or ((this[off + i].toLong() and 0xFF) shl (8 * i))
    return v
}

fun Int.leBytes(bytes: Int): ByteArray = ByteArray(bytes) { i -> (this ushr (8 * i)).toByte() }
fun Long.leBytes(bytes: Int): ByteArray = ByteArray(bytes) { i -> (this ushr (8 * i)).toByte() }

fun ByteArray.toHex(separator: String = ""): String =
    joinToString(separator) { (it.toInt() and 0xFF).toString(16).padStart(2, '0') }

fun String.hexToBytes(): ByteArray {
    val s = filter { !it.isWhitespace() && it != ':' }
    require(s.length % 2 == 0) { "odd hex length: ${s.length}" }
    return ByteArray(s.length / 2) { i -> s.substring(2 * i, 2 * i + 2).toInt(16).toByte() }
}

open class MatterException(message: String, cause: Throwable? = null) : RuntimeException(message, cause)
