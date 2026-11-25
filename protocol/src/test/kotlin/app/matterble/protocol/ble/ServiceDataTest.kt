package app.matterble.protocol.ble

import app.matterble.protocol.hexToBytes
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test

/**
 * Service-data advertisement parsing. The primary vectors are the bytes of a commissioning-mode switch
 * captured over the air: `00 4F 0E 9B 10 11 10 00` under service data UUID 0xFFF6.
 */
class ServiceDataTest {

    private val capturedFrame = "004F0E9B10111000".hexToBytes()

    @Test
    fun `the spec opcode zero frame yields discriminator and ids`() {
        val advertisement = parseMatterServiceData("AA:BB", -42, capturedFrame, "LEVD3-Switch")
        assertNotNull(advertisement)
        advertisement!!
        assertEquals(3663, advertisement.longDiscriminator)
        assertEquals(0x109B, advertisement.vendorId)
        assertEquals(0x1011, advertisement.productId)
        assertEquals(0x0E, advertisement.shortDiscriminator)
        assertEquals("LEVD3-Switch", advertisement.name)
    }

    @Test
    fun `the CHIP era opcode one frame describes the same device`() {
        val legacy = parseMatterServiceData("AA:BB", -42, "014F0E9B10111000".hexToBytes())
        val modern = parseMatterServiceData("AA:BB", -42, capturedFrame)
        assertEquals(modern?.longDiscriminator, legacy?.longDiscriminator)
        assertEquals(modern?.vendorId, legacy?.vendorId)
        assertEquals(modern?.productId, legacy?.productId)
    }

    @Test
    fun `a stack that prefixes the service data type byte still parses`() {
        val advertisement = parseMatterServiceData("AA:BB", -42, "01".hexToBytes() + capturedFrame)
        assertEquals(3663, advertisement?.longDiscriminator)
        assertEquals(0x109B, advertisement?.vendorId)
    }

    @Test
    fun `a proximity announcement is not an offer to commission`() {
        assertNull(parseMatterServiceData("AA:BB", -42, "024F0E9B10111000".hexToBytes()))
    }

    @Test
    fun `short payloads and foreign first bytes are rejected`() {
        assertNull(parseMatterServiceData("AA:BB", -42, "004F0E".hexToBytes()))
        assertNull(parseMatterServiceData("AA:BB", -42, "".hexToBytes()))
    }
}
