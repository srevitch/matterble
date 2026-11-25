package app.matterble.protocol.setup

import app.matterble.protocol.MatterException
import app.matterble.protocol.tlv.TlvTags
import app.matterble.protocol.tlv.buildTlv
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * Decoding of Matter onboarding codes against the SDK's own vectors
 * (`src/setup_payload/tests/TestHelpers.h`, `TestManualCode.cpp`) and the Verhoeff check-digit
 * tables from `lib/support/verhoeff/Verhoeff10.cpp`.
 */
class SetupPayloadTest {
    @Test
    fun `the SDK default QR vector decodes to its recorded field values`() {
        // kDefaultPayloadQRCode + GetDefaultPayload() in TestHelpers.h.
        val payload = parseSetupPayload("MT:M5L90MP500K64J00000")
        assertEquals(0, payload.version)
        assertEquals(12, payload.vendorId)
        assertEquals(1, payload.productId)
        assertEquals(CommissioningFlow.STANDARD, payload.commissioningFlow)
        assertEquals(SetupPayload.RENDEZVOUS_SOFTAP, payload.rendezvous)
        assertEquals(128, payload.longDiscriminator)
        assertEquals(0, payload.shortDiscriminator)
        assertEquals(2048, payload.passcode)
        assertNull(payload.manualCode)
        assertNull(payload.serialNumber)
        // Lower-case prefix and stray whitespace are tolerated by the entry point.
        assertEquals(payload, parseSetupPayload("  mt:M5L90MP500K64J00000\n"))
    }

    @Test
    fun `a hand-built optional-TLV region round trips through base38 and parses`() {
        val base = base38Decode("M5L90MP500K64J00000")
        assertEquals(11, base.size)
        // An independent base-38 encoder must reproduce the SDK vector exactly (the decoder reads
        // the last character of each chunk as most significant).
        assertEquals("M5L90MP500K64J00000", base38Encode(base))
        // The optional region is an anonymous container carrying the CHIP-reserved tags; the
        // parser surfaces tag 1 as the serial number.
        val optional = buildTlv {
            anonymousStruct {
                putUtf8(TlvTags.context(1), "SN-042")
                putUInt(TlvTags.context(2), 12L)
            }
        }
        val payload = parseQrPayload(base38Encode(base + optional))
        assertEquals(2048, payload.passcode)
        assertEquals(128, payload.longDiscriminator)
        assertEquals("SN-042", payload.serialNumber)
    }

    @Test
    fun `the serial-number vector parses like the SDK helper payload with serial 123456789`() {
        // GetDefaultPayloadWithSerialNumber(): the default fields plus the reserved serial tag.
        val base = base38Decode("M5L90MP500K64J00000")
        val optional = buildTlv {
            anonymousStruct {
                putUtf8(TlvTags.context(1), "123456789")
            }
        }
        val payload = parseQrPayload(base38Encode(base + optional))
        assertEquals(2048, payload.passcode)
        assertEquals(128, payload.longDiscriminator)
        assertEquals(12, payload.vendorId)
        assertEquals(1, payload.productId)
        assertEquals("123456789", payload.serialNumber)
    }

    @Test
    fun `the SDK concatenation vectors each decode with pin and discriminator incremented`() {
        // kConcatenatedQRCode: passcode and discriminator incremented by 1, 2, 3.
        val parts = "M5L90MP500K64J00000*M5L90U.D010K4J00000*M5L900CM02IX4J00000*M5L908OU03-85J00000".split("*")
        parts.forEachIndexed { i, body ->
            val payload = parseQrPayload(body)
            assertEquals(2048 + i, payload.passcode, "payload $i passcode")
            assertEquals(128 + i, payload.longDiscriminator, "payload $i discriminator")
        }
    }

    @Test
    fun `manual pairing codes decode with their Verhoeff-verified vectors`() {
        // TestManualCode-style short code for pin 12345679, long discriminator 2560: body
        // "2412950753" plus Verhoeff10::ComputeCheckChar's digit.
        assertEquals(3, verhoeffCheck("2412950753"))
        val payload = parseManualCode("24129507533")
        assertEquals(12345679, payload.passcode)
        assertEquals(2560, payload.longDiscriminator)
        assertEquals(10, payload.shortDiscriminator)
        assertEquals(0, payload.vendorId)
        assertEquals(0, payload.productId)
        assertEquals(CommissioningFlow.STANDARD, payload.commissioningFlow)
        assertEquals(SetupPayload.RENDEZVOUS_UNSPECIFIED, payload.rendezvous)
        assertEquals("24129507533", payload.manualCode)

        assertEquals(7, verhoeffCheck("64129507530000100001"))
        val full = parseManualCode("641295075300001000017")
        assertEquals(12345679, full.passcode)
        assertEquals(2560, full.longDiscriminator)
        assertEquals(1, full.vendorId)
        assertEquals(1, full.productId)
        assertEquals(CommissioningFlow.USER_ACTION_REQUIRED, full.commissioningFlow)

        // Vendor/product split from TestManualCode's full-payload vector digits 45367/14526.
        assertEquals(2, verhoeffCheck("64129507534536714526"))
        val vendor = parseManualCode("641295075345367145262")
        assertEquals(45367, vendor.vendorId)
        assertEquals(12345679, vendor.passcode)

        // The entry point routes manual codes too - including ones containing '0'.
        assertEquals(payload, parseSetupPayload("24129507533"))
    }

    /**
     * The code the emulator under test prints on every run — `Manual pairing code: [34970112332]`, the line
     * MATTER-DEVICE-EMULATOR.md §3 records from the device's own banner — which this decoder rejected with a
     * misread-digit complaint until the check-digit rule was read off the SDK again. The decoded fields are
     * the other half of the claim: the body is the device's real passcode and discriminator, so the digits
     * were never wrong and only the verification step was.
     */
    @Test
    fun `the code a running device prints is accepted as it is printed`() {
        val payload = parseManualCode("34970112332")
        assertEquals(20202021, payload.passcode)
        assertEquals(3840, payload.longDiscriminator)
        assertEquals(15, payload.shortDiscriminator)
    }

    @Test
    fun `a shipping device's payload agrees with what it advertised`() {
        // Captured from the switch under test: its BLE service data carried discriminator 3663,
        // VID 0x109B and PID 0x1011, and the QR payload must decode to exactly those numbers.
        val payload = parseSetupPayload("MT:WY1B40QV17NX1F0OI00")
        assertEquals(4251, payload.vendorId)
        assertEquals(4113, payload.productId)
        assertEquals(3663, payload.longDiscriminator)
        assertEquals(23201356, payload.passcode)
        assertEquals(CommissioningFlow.STANDARD, payload.commissioningFlow)
        assertEquals(14, payload.shortDiscriminator)
    }


    @Test
    fun `manual codes reject bad lengths check digits and unassigned first digits`() {
        assertThrows(MatterException::class.java) { parseManualCode("2412950753") } // 10 digits, no check
        assertThrows(MatterException::class.java) { parseManualCode("123456789012") } // 12 digits
        val bad = assertThrows(MatterException::class.java) { parseManualCode("24129507530") } // wrong check digit
        assertTrue(bad.message!!.contains("Verhoeff"), "unexpected message: ${bad.message}")
        // The chunk-1 rejection needs a Verhoeff-valid code; compute the digit with the function
        // under test so only the range check can trip.
        val body = "8412950753"
        assertThrows(MatterException::class.java) {
            parseManualCode(body + verhoeffCheck(body).toString())
        }.message!!.let { assertTrue(it.contains("0-7"), "unexpected message: $it") }
    }

    @Test
    fun `verhoeff check digit follows the dihedral tables of the SDK implementation`() {
        // Expected digits computed from the SDK's own generator
        // (src/lib/support/verhoeff/Verhoeff.py, which is what the emulator's printed codes come from)
        // — the inversion is the group's own, so a body whose accumulated value is 3 asks for a 2
        // rather than the 7 that arithmetic negation would produce.
        val vectors = mapOf(
            "2412950753" to 3,
            "64129507530000100001" to 7,
            "64129507534536714526" to 2,
            "63610875354536714526" to 0,
            "52927623630456200032" to 2,
            "1" to 5,
            "42" to 0,
            "9876543210" to 2,
            "8412950753" to 4,
        )
        for ((body, digit) in vectors) {
            assertEquals(digit, verhoeffCheck(body), "check digit for $body")
        }
        // A single transposition of adjacent distinct digits is detected: swapping the
        // '9' and '5' of the vector body changes the required check digit.
        assertEquals(4, verhoeffCheck("2412590753"))
    }

    @Test
    fun `bare passcodes parse as discovery-less payloads`() {
        val payload = parseSetupPayload("4545454")
        assertEquals(4545454, payload.passcode)
        assertEquals(SetupPayload.RENDEZVOUS_BLE, payload.rendezvous)
        assertEquals(0, payload.longDiscriminator)
        assertNull(payload.manualCode)
        // The spec's reserved PINs are rejected with an actionable message.
        val reserved = assertThrows(MatterException::class.java) { parseSetupPayload("11111111") }
        assertTrue(reserved.message!!.contains("reserv"), "unexpected message: ${reserved.message}")
        assertThrows(MatterException::class.java) { parseSetupPayload("87654321") }
        assertThrows(MatterException::class.java) { parseSetupPayload("99999999") } // outside the range
    }

    @Test
    fun `entry-point heuristics and malformed inputs behave`() {
        assertTrue(looksLikeSetupPayload("MT:M5L90MP500K64J00000"))
        assertTrue(looksLikeSetupPayload(" 24129507538 "))
        assertFalse(looksLikeSetupPayload("1234"))
        assertFalse(looksLikeSetupPayload("hello world"))
        assertThrows(MatterException::class.java) { parseSetupPayload("hello world") }
        assertThrows(MatterException::class.java) { parseQrPayload("M5L90MP500K64J00000_") }
        assertThrows(MatterException::class.java) { parseQrPayload("ABC") } // trailing 3-char chunk
        assertThrows(MatterException::class.java) { parseQrPayload("") } // too short
    }

    /** Base-38 encoder matching the module decoder: each chunk's *first* character is most significant. */
    private fun base38Encode(bytes: ByteArray): String {
        val alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ-."
        val out = StringBuilder()
        var i = 0
        while (i < bytes.size) {
            val remaining = bytes.size - i
            val chunkBytes = minOf(3, remaining)
            val chunkChars = when (chunkBytes) { 3 -> 5; 2 -> 4; else -> 2 }
            var value = 0L
            for (b in 0 until chunkBytes) value = value or ((bytes[i + b].toLong() and 0xFF) shl (8 * b))
            i += chunkBytes
            val chars = CharArray(chunkChars)
            for (p in 0 until chunkChars) {
                chars[p] = alphabet[(value % 38).toInt()]
                value /= 38
            }
            out.append(chars)
        }
        return out.toString()
    }
}
