package app.matterble.protocol.ble

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import java.util.UUID

/**
 * 16-bit Bluetooth codes have to expand to the base-UUID layout byte for byte: a wrong low field is
 * invisible in a unit test that only compares the app against itself, yet makes every real GATT service,
 * characteristic and scan filter fail to match on a real device.
 */
class ShortUuidTest {

    @Test
    fun `short codes expand to the bluetooth base uuid layout`() {
        assertEquals("0000fff6-0000-1000-8000-00805f9b34fb", bluetoothUuid16(0xFFF6).toString())
        assertEquals("0000fe77-0000-1000-8000-00805f9b34fb", bluetoothUuid16(0xFE77).toString())
    }

    @Test
    fun `the expansion equals the canonical form parsed from text`() {
        assertEquals(UUID.fromString("0000180d-0000-1000-8000-00805f9b34fb"), bluetoothUuid16(0x180D))
    }
}
