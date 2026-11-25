package app.matterble

import android.app.Application
import androidx.test.core.app.ApplicationProvider
import app.matterble.setup.DeviceCodeEntry
import app.matterble.setup.DeviceCodeStore
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * The device-to-code table over the platform's own preference file, for the reason every other kept set here is tested
 * there: the file is the only thing that makes a kept code outlive a restart, and the one thing that can go wrong is
 * the mapping between a device and what the rows hold. The assertions are the ones a person at the pairing-code field
 * would notice - the code for the device in front of them coming back, a corrected code replacing the wrong one rather
 * than pairing with it, and an absent device answering with nothing rather than with somebody else's code.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class DeviceCodeStoreTest {

    private val app: Application
        get() = ApplicationProvider.getApplicationContext()

    @Before
    fun emptyTheFile() {
        DeviceCodeStore.from(app).clear()
    }

    @Test
    fun `a code kept for a device comes back whole`() {
        val store = DeviceCodeStore.from(app)
        store.keep(
            DeviceCodeEntry(
                deviceAddress = "EF:5F:C8:6A:1F:C3",
                longDiscriminator = 3663,
                deviceName = "LEVD3-Switch-C916",
                rawCode = "MT:WY1B40QV17NX1F0OI00",
            ),
        )

        val kept = store.list().single()
        assertEquals("EF:5F:C8:6A:1F:C3", kept.deviceAddress)
        assertEquals(3663, kept.longDiscriminator)
        assertEquals("LEVD3-Switch-C916", kept.deviceName)
        assertEquals("MT:WY1B40QV17NX1F0OI00", kept.rawCode)
        assertTrue("the row has to carry a moment: ${kept.atText}", kept.atEpochMillis > 0L)
    }

    /** A name is there to say which row is which, so its absence is an absent field and never an empty one. */
    @Test
    fun `a device that announced no name keeps no empty name`() {
        val store = DeviceCodeStore.from(app)
        store.keep(DeviceCodeEntry(deviceAddress = "AA:BB:CC:DD:EE:FF", rawCode = "34569012331"))

        assertNull(store.list().single().deviceName)
    }

    @Test
    fun `the code is found by the address it was heard on`() {
        val store = DeviceCodeStore.from(app)
        store.keep(
            DeviceCodeEntry(
                deviceAddress = "aa:bb:cc:dd:ee:ff",
                longDiscriminator = 3663,
                rawCode = "MT:WY1B40QV17NX1F0OI00",
            ),
        )

        // Case is the stack's, not the person's: the scan list and the row must be able to disagree about it.
        assertEquals("MT:WY1B40QV17NX1F0OI00", store.codeFor("AA:BB:CC:DD:EE:FF", 3663)?.rawCode)
    }

    /**
     * A device whose radio picked a new address is still the same device, and the discriminator outlives the address.
     * The address is still asked for first, so two rows that name one address are answered by that sighting rather
     * than by whichever row happens to share a number with a different device.
     */
    @Test
    fun `a device that changed its address is still found by its discriminator`() {
        val store = DeviceCodeStore.from(app)
        store.keep(
            DeviceCodeEntry(
                deviceAddress = "11:22:33:44:55:66",
                longDiscriminator = 384,
                rawCode = "MT:K01AAAAAAAAAAA000",
            ),
        )

        assertEquals("MT:K01AAAAAAAAAAA000", store.codeFor("99:88:77:66:55:44", 384)?.rawCode)
        assertNull("a device this phone never kept a code for has no code", store.codeFor("99:88:77:66:55:44", 385)?.rawCode)
    }

    @Test
    fun `nothing at all is asked of the file without a device`() {
        val store = DeviceCodeStore.from(app)
        store.keep(DeviceCodeEntry(deviceAddress = "11:22:33:44:55:66", longDiscriminator = 384, rawCode = "MT:K01"))

        assertNull(store.codeFor(null, null))
    }

    /**
     * A corrected code is one fact about one device, so it replaces the row instead of pairing the table with a wrong
     * answer a later run would be filled from. The replacement moves to the top, which is where a row just written
     * belongs in a list ordered by when it was written.
     */
    @Test
    fun `a second code for the same device replaces the first`() {
        val store = DeviceCodeStore.from(app)
        store.keep(DeviceCodeEntry(deviceAddress = "11:22:33:44:55:66", longDiscriminator = 384, rawCode = "MT:Wrong"))
        store.keep(DeviceCodeEntry(deviceAddress = "AA:AA:AA:AA:AA:AA", longDiscriminator = 200, rawCode = "MT:Other"))
        store.keep(DeviceCodeEntry(deviceAddress = "11:22:33:44:55:66", longDiscriminator = 384, rawCode = "MT:Right"))

        val rows = store.list()
        assertEquals(2, rows.size)
        assertEquals("the corrected code is the device's row now, not a second one beside the wrong one", "MT:Right", rows.first().rawCode)
        assertEquals("MT:Other", rows[1].rawCode)
        assertEquals("MT:Right", store.codeFor("11:22:33:44:55:66", 384)?.rawCode)
    }

    @Test
    fun `an overflowing table drops the oldest device`() {
        val store = DeviceCodeStore.from(app)
        repeat(OVERFLOW) { index ->
            store.keep(
                DeviceCodeEntry(
                    deviceAddress = "BB:CC:DD:EE:%02X:FF".format(index),
                    longDiscriminator = 1000 + index,
                    rawCode = "MT:Code$index",
                ),
            )
        }

        val rows = store.list()
        assertEquals(OVERFLOW - 1, rows.size)
        assertNull("the first device's code has to be the one that went", store.codeFor("BB:CC:DD:EE:00:FF", 1000))
        assertEquals("MT:Code${OVERFLOW - 1}", rows.first().rawCode)
    }

    /** The table is its own file: emptying it cannot reach the codes, the runs, or the fabrics beside it. */
    @Test
    fun `clearing says how many devices went`() {
        val store = DeviceCodeStore.from(app)
        repeat(2) { store.keep(DeviceCodeEntry(deviceAddress = "11:22:33:44:55:0$it", rawCode = "MT:Code$it")) }

        assertEquals(2, store.clear())
        assertTrue(store.list().isEmpty())
        assertEquals(0, store.clear())
    }
}

/** One past the bound the store states, so the test exercises the trim and not an off-by-one of its own. */
private val OVERFLOW: Int = DeviceCodeStore.MAX_ENTRIES + 1
