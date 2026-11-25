package app.matterble.protocol.tlv

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Writer/reader round-trips for every element type, tag control and width the codec supports,
 * plus the reader's tolerance for wider-than-canonical encodings and its rejection of malformed
 * input. Byte layouts are cross-checked against `src/lib/core/TLVTags.h` / `TLVTypes.h`.
 */
class TlvCodecTest {
    @Test
    fun `scalar round trip across all tag controls and scalar types`() {
        val payload = buildTlv {
            anonymousStruct {
                putInt(TlvTags.anonymous(), -70L)
                putUInt(TlvTags.context(1), 300L)
                putInt(TlvTags.common(0x1234), 40_000L)
                putUInt(TlvTags.common(0x1_0000L), 0xDEAD_BEEFL)
                putBool(TlvTags.context(2), true)
                putBool(TlvTags.context(3), false)
                putNull(TlvTags.context(4))
                putUtf8(TlvTags.context(5), "héllo — wörld ✨")
                putByteString(TlvTags.context(6), byteArrayOf(1, 2, 3, 0, -1))
            }
        }
        val root = TlvNode.parseSingle(payload)
        assertEquals(TlvType.STRUCTURE, root.elementType)
        val children = root.children!!
        // Anonymous children carry tag number 0; the first element is the anonymous signed int.
        assertEquals(-70L, children[0].long)
        assertEquals(TlvType.INT8, children[0].elementType) // -70 fits the one-byte signed width
        assertEquals(300L, children[1].long)
        assertEquals(TlvType.UINT16, children[1].elementType)
        assertTrue(children[1].tag.isContext)
        assertEquals(40_000L, children[2].long)
        assertEquals(TlvTagControl.COMMON_2, children[2].tag.control)
        assertEquals(0xDEAD_BEEFL, children[3].long)
        assertEquals(TlvTagControl.COMMON_4, children[3].tag.control)
        assertTrue(children[4].boolean)
        assertFalse(children[5].boolean)
        assertTrue(children[6].isNull)
        assertEquals("héllo — wörld ✨", children[7].string)
        assertArrayEquals(byteArrayOf(1, 2, 3, 0, -1), children[8].byteString)
    }

    @Test
    fun `integers keep their value at every canonical width`() {
        val signedValues = listOf(0L, 1L, -1L, 127L, -128L, 128L, -129L, 32767L, -32768L, 32768L, -32769L,
            Long.MAX_VALUE, Long.MIN_VALUE, Int.MAX_VALUE.toLong() + 1, Int.MIN_VALUE.toLong() - 1)
        val unsignedValues = listOf(0L, 1L, 0xFFL, 0x100L, 0xFFFFL, 0x1_0000L, 0xFFFF_FFFFL, 0x1_0000_0000L,
            Long.MAX_VALUE)
        val payload = buildTlv {
            anonymousStruct {
                signedValues.forEachIndexed { i, v -> putInt(TlvTags.context(i % 32), v) }
                unsignedValues.forEachIndexed { i, v -> putUInt(TlvTags.context(i % 32), v) }
            }
        }
        // Re-read the same elements positionally: both loops reuse context tags, so parse the
        // container and compare the ordered child values.
        val children = TlvNode.parseSingle(payload).children!!
        assertEquals(signedValues + unsignedValues, children.map { it.long })
    }

    @Test
    fun `writer emits the smallest width and reader prefers canonical types`() {
        // putInt picks INT8 for -128..127, INT16 up to the 16-bit range, and so on.
        val payload = buildTlv {
            putInt(TlvTags.anonymous(), 100L)
            putInt(TlvTags.anonymous(), 300L)
            putInt(TlvTags.anonymous(), 100_000L)
            putUInt(TlvTags.anonymous(), 255L)
            putUInt(TlvTags.anonymous(), 256L)
            putUInt(TlvTags.anonymous(), 70_000L)
        }
        val types = TlvNode.parse(payload).map { it.elementType }
        assertEquals(listOf(TlvType.INT8, TlvType.INT16, TlvType.INT32, TlvType.UINT8, TlvType.UINT16, TlvType.UINT32), types)
    }

    @Test
    fun `fixed-width writers keep the declared type for data-model fields`() {
        val payload = buildTlv {
            anonymousStruct {
                putUIntWidth(TlvTags.context(0), 1L, 8)      // int64u breadcrumb on the wire
                putUIntWidth(TlvTags.context(1), 60L, 2)     // int16u fail-safe expiry
                putIntWidth(TlvTags.context(2), -5L, 4)      // int32
                putUIntWidth(TlvTags.context(3), 0xFFFF_FFFFL, 4)
            }
        }
        val struct = TlvNode.parseSingle(payload)
        assertEquals(TlvType.UINT64, struct.child(0)!!.elementType)
        assertEquals(1L, struct.intAt(0))
        assertEquals(TlvType.UINT16, struct.child(1)!!.elementType)
        assertEquals(TlvType.INT32, struct.child(2)!!.elementType)
        assertEquals(-5L, struct.intAt(2))
        assertEquals(0xFFFF_FFFFL, struct.intAt(3))
    }

    @Test
    fun `strings and byte strings use the wider length field when needed`() {
        val medium = "x".repeat(300)   // > 0xFF: two-byte length
        val large = "y".repeat(70_000) // > 0xFFFF: four-byte length
        val payload = buildTlv {
            anonymousStruct {
                putUtf8(TlvTags.context(0), medium)
                putByteString(TlvTags.context(1), ByteArray(300) { (it % 251).toByte() })
                putUtf8(TlvTags.context(2), large)
            }
        }
        val struct = TlvNode.parseSingle(payload)
        assertEquals(medium, struct.stringAt(0))
        assertArrayEquals(ByteArray(300) { (it % 251).toByte() }, struct.byteStringAt(1))
        assertEquals(large, struct.stringAt(2))
    }

    @Test
    fun `reader tolerates wider-than-canonical tag and length encodings`() {
        // A hand-built stream: context-tagged uint16 holding a 1-byte value, a UTF8 string with a
        // four-byte length field, and FLOAT32/FLOAT64 values (the writer has no float emitter, the
        // SDK wire format does).
        val out = java.io.ByteArrayOutputStream()
        out.write(TlvTagControl.CONTEXT or TlvType.UINT16); out.write(1); out.write(byteArrayOf(0x2A, 0x00))
        out.write(TlvTagControl.CONTEXT or (TlvType.UTF8 + 2)); out.write(2)
        out.write(byteArrayOf(3, 0, 0, 0)); out.write("abc".toByteArray())
        out.write(TlvTagControl.CONTEXT or TlvType.FLOAT32); out.write(4)
        out.write(ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putFloat(3.14f).array())
        out.write(TlvTagControl.CONTEXT or TlvType.FLOAT64); out.write(9 - 5)
        out.write(ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putDouble(2.718281828).array())
        val nodes = TlvNode.parse(out.toByteArray())
        assertEquals(1L, nodes[0].tag.number)
        assertEquals(42L, nodes[0].long)
        assertEquals(TlvType.UINT16, nodes[0].elementType)
        assertEquals("abc", nodes[1].string)
        assertEquals(3.14f.toDouble(), nodes[2].doubleValue, 1e-6)
        assertEquals(2.718281828, nodes[3].doubleValue, 1e-9)
    }

    @Test
    fun `nested containers round trip with their structure array and list types`() {
        val payload = buildTlv {
            anonymousStruct {
                structure(1) {
                    putUInt(TlvTags.context(0), 7L)
                }
                array(2) {
                    anonymousListEntry(0)
                    anonymousListEntry(1)
                }
                list(3) {
                    putUtf8(TlvTags.anonymous(), "a")
                    putUtf8(TlvTags.anonymous(), "b")
                }
                array(4) {} // empty array must still parse
            }
        }
        val root = TlvNode.parseSingle(payload)
        assertEquals(TlvType.STRUCTURE, root.child(1)!!.elementType)
        assertEquals(7L, root.intAt(1, 0))
        assertEquals(TlvType.ARRAY, root.child(2)!!.elementType)
        assertEquals(2, root.child(2)!!.children!!.size)
        assertEquals(listOf(0L, 1L), root.child(2)!!.children!!.map { it.children!![0].long })
        assertEquals(TlvType.LIST, root.child(3)!!.elementType)
        assertEquals(listOf("a", "b"), root.child(3)!!.children!!.map { it.string })
        assertTrue(root.child(4)!!.isContainer && root.child(4)!!.children!!.isEmpty())
    }

    private fun TlvWriter.anonymousListEntry(value: Int) {
        openContainer(TlvTags.anonymous(), TlvType.LIST)
        putUInt(TlvTags.anonymous(), value.toLong())
        closeContainer()
    }

    private fun TlvNode.intAt(contextTag: Int, innerTag: Int): Long? = child(contextTag)?.intAt(innerTag)

    @Test
    fun `profile implicit and common tags keep their identity through the round trip`() {
        val vendorProfile = (0x1234L shl 16) or 0x01L
        val payload = buildTlv {
            anonymousStruct {
                putUInt(TlvTags.implicit(0x21), 5L)
                putUInt(TlvTags.implicit(0x1_2345L), 6L)
                putUInt(TlvTags.profile(0x02, vendorProfile), 7L)
                profileStructure(0x03, vendorProfile) {
                    // Inside a profile-qualified container the SDK omits the profile on child
                    // implicit tags; the reader must inherit it from the enclosing element.
                    putUInt(TlvTags.implicit(0x10), 8L)
                }
            }
        }
        val root = TlvNode.parseSingle(payload)
        val kids = root.children!!
        assertEquals(TlvTagControl.IMPLICIT_2, kids[0].tag.control)
        assertEquals(0x21L, kids[0].tag.number)
        assertEquals(TlvTagControl.IMPLICIT_4, kids[1].tag.control)
        assertEquals(0x1_2345L, kids[1].tag.number)
        assertEquals(TlvTagControl.PROFILE_6, kids[2].tag.control)
        assertEquals(vendorProfile, kids[2].tag.profile)
        assertEquals(TlvType.STRUCTURE, kids[3].elementType)
        assertEquals(vendorProfile, kids[3].tag.profile)
        // The implicit child inherits the profile id captured from the container tag.
        assertEquals(vendorProfile, kids[3].children!![0].tag.profile)
    }

    @Test
    fun `truncated and malformed streams are rejected with TlvException`() {
        // Integer runs past the end.
        assertThrows(TlvException::class.java) {
            TlvNode.parse(byteArrayOf((TlvTagControl.ANONYMOUS or TlvType.UINT8).toByte(), 1, 2))
        }
        // String length overruns the buffer.
        assertThrows(TlvException::class.java) {
            TlvNode.parse(byteArrayOf((TlvTagControl.ANONYMOUS or TlvType.UTF8).toByte(), 10, 'a'.code.toByte()))
        }
        // Container without an end marker.
        assertThrows(TlvException::class.java) {
            TlvNode.parse(byteArrayOf((TlvTagControl.CONTEXT or TlvType.ARRAY).toByte(), 1, (TlvTagControl.ANONYMOUS or TlvType.UINT8).toByte(), 5))
        }
        // Unknown element type (0x1D is not defined).
        assertThrows(TlvException::class.java) {
            TlvNode.parse(byteArrayOf(((TlvTagControl.ANONYMOUS or 0x1D).toByte())))
        }
        // Empty payload for the single-element entry point.
        assertThrows(TlvException::class.java) { TlvNode.parseSingle(ByteArray(0)) }
    }

    @Test
    fun `writer sends an unsigned value's high half while fixed widths only truncate`() {
        // A Kotlin Long cannot hold the upper half of uint64, so a fabric id, node id or compressed fabric id
        // above 2^63 arrives as the negative Long carrying those bits - and goes out as those eight bytes.
        val high = buildTlv { putUInt(TlvTags.anonymous(), -1L) }
        assertArrayEquals(byteArrayOf(TlvType.UINT64.toByte()) + ByteArray(8) { 0xFF.toByte() }, high)
        // Declared-width writers mirror the SDK's unvalidated fixed types: an oversized value
        // keeps its low bytes instead of throwing.
        val frame = buildTlv { putUIntWidth(TlvTags.anonymous(), 0x1_1170L, 1) }
        assertArrayEquals(byteArrayOf(TlvType.UINT8.toByte(), 0x70), frame)
    }

    @Test
    fun `node helpers resolve paths`() {
        val payload = buildTlv {
            anonymousStruct {
                structure(1) {
                    putUtf8(TlvTags.context(2), "deep")
                }
                putUInt(TlvTags.context(9), 9L)
            }
        }
        val root = TlvNode.parseSingle(payload)
        assertNull(root.child(8))
        assertEquals("[9]", root.child(9)!!.describe())
        assertEquals("anonymous", root.describe())
        assertFalse(root.child(9)!!.isContainer)
        // Scalar accessors throw on the wrong kind, matching the SDK's parse errors.
        assertThrows(TlvException::class.java) { root.child(9)!!.string }
        assertThrows(TlvException::class.java) { root.child(9)!!.boolean }
    }

    @Test
    fun `control byte layout matches the specification`() {
        // Tag control lives in bits 5-7 of the control byte, so a context-tagged true is
        // CONTEXT|BOOL_TRUE = 0x29 followed by the tag byte, and context-tagged false is 0x28.
        val encoded = buildTlv { putBool(TlvTags.context(1), true) }
        assertArrayEquals(byteArrayOf(0x29, 0x01), encoded)
        assertArrayEquals(byteArrayOf(0x28, 0x00), buildTlv { putBool(TlvTags.context(0), false) })
        // An anonymous null is exactly one control byte; containers close with an anonymous
        // END_OF_CONTAINER regardless of the element's tag.
        assertArrayEquals(byteArrayOf(TlvType.NULL.toByte()), buildTlv { putNull(TlvTags.anonymous()) })
        assertArrayEquals(
            byteArrayOf(TlvType.STRUCTURE.toByte(), TlvType.END_OF_CONTAINER.toByte()),
            buildTlv { anonymousStruct {} },
        )
        assertArrayEquals(
            byteArrayOf((TlvTagControl.CONTEXT or TlvType.ARRAY).toByte(), 0x02, TlvType.END_OF_CONTAINER.toByte()),
            buildTlv { array(2) {} },
        )
    }
}
