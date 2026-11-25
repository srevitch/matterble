package app.matterble

import android.app.Application
import androidx.test.core.app.ApplicationProvider
import app.matterble.history.CommissioningHistoryEntry
import app.matterble.history.CommissioningHistoryStore
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * The commissioning history over the platform's own preference file, not a stand-in: this store's whole job is to
 * remember runs across a restart, and the thing that could go wrong is the mapping between a row and what the file
 * holds. So the assertions are the ones a person on the History tab would notice — a field that was never learned
 * coming back as nothing rather than as zero, an old row that survived a newer one, a *Forget* that took a neighbour
 * with it.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class CommissioningHistoryStoreTest {

    private val app: Application
        get() = ApplicationProvider.getApplicationContext()

    @Before
    fun emptyTheFile() {
        CommissioningHistoryStore.from(app).let { store -> store.clear() }
    }

    @Test
    fun `a run that learned everything comes back whole`() {
        val store = CommissioningHistoryStore.from(app)
        store.append(
            CommissioningHistoryEntry(
                outcomeCode = "COMMITTED_WINDOW_OPEN",
                detail = "committed, window open until the device's own deadline",
                bleAddress = "EF:5F:C8:6A:1F:C3",
                deviceName = "LEVD3-Switch-C916",
                vendorId = 0x109B,
                productId = 0x1011,
                discriminator = 3663,
                ssid = "HomeNet",
                security = "wpa",
                hiddenNetwork = true,
                fabricIdHex = "0x0000000000000001",
                deviceFabricIndex = 2,
                deviceAddress = "172.16.4.81",
                devicePort = 5540,
                windowExpiresAtEpochSeconds = 1_800_000_000L,
                pairingCode = "MT:WY1B40QV17NX1F0OI00",
            ),
        )

        val kept = store.list().single()
        assertEquals("COMMITTED_WINDOW_OPEN", kept.outcomeCode)
        assertEquals("LEVD3-Switch-C916", kept.deviceName)
        assertEquals(0x109B, kept.vendorId)
        assertEquals(3663, kept.discriminator)
        assertEquals("HomeNet", kept.ssid)
        assertEquals(true, kept.hiddenNetwork)
        assertEquals("0x0000000000000001", kept.fabricIdHex)
        assertEquals(2, kept.deviceFabricIndex)
        assertEquals("172.16.4.81", kept.deviceAddress)
        assertEquals(5540, kept.devicePort)
        assertEquals("MT:WY1B40QV17NX1F0OI00", kept.pairingCode)
        // The row has to carry a device by more than a hardware address: a scan result with a name is shown by it.
        assertEquals("LEVD3-Switch-C916", kept.deviceLabel)
    }

    /**
     * A run that died at the join learned almost nothing. What it must not do is come back as a row full of zeroes —
     * the screen would be stating facts about a device that the run never asked about.
     */
    @Test
    fun `a field the run never learned is absent, not zero`() {
        val store = CommissioningHistoryStore.from(app)
        store.append(
            CommissioningHistoryEntry(
                outcomeCode = "FAILED",
                detail = "the device dropped Bluetooth mid-run",
                bleAddress = "CF:B8:90:F6:41:02",
                deviceName = null,
                vendorId = null,
                productId = null,
                discriminator = null,
                ssid = null,
                security = null,
                hiddenNetwork = false,
                fabricIdHex = null,
                deviceFabricIndex = null,
                deviceAddress = null,
                devicePort = null,
                windowExpiresAtEpochSeconds = null,
                pairingCode = null,
            ),
        )

        val kept = store.list().single()
        assertNull(kept.ssid)
        assertNull(kept.discriminator)
        assertNull(kept.devicePort)
        assertNull(kept.windowExpiresAtEpochSeconds)
        assertNull(kept.pairingCode)
        // No hand-off was ever asked about, which is a different thing from a hand-off that failed.
        assertNull(kept.handoffCode)
        // With no name, the address is the only name there is.
        assertEquals("CF:B8:90:F6:41:02", kept.deviceLabel)
    }

    @Test
    fun `the newest run is listed first`() {
        val store = CommissioningHistoryStore.from(app)
        repeat(3) { store.append(run(named = "Net$it")) }
        assertEquals(listOf("Net2", "Net1", "Net0"), store.list().mapNotNull { it.ssid })
    }

    /** The cap is a bound on the file, and the rows that go have to be the oldest ones. */
    @Test
    fun `an overflowing history drops the oldest rows and keeps the newest`() {
        val store = CommissioningHistoryStore.from(app)
        repeat(CommissioningHistoryStore.MAX_ENTRIES + 5) { store.append(run(named = "Net$it")) }

        val kept = store.list()
        assertEquals(CommissioningHistoryStore.MAX_ENTRIES, kept.size)
        assertEquals("Net64", kept.first().ssid)
        assertFalse("the oldest row has to be the one that went", kept.any { it.ssid == "Net0" })
    }

    @Test
    fun `forgetting one row leaves the others`() {
        val store = CommissioningHistoryStore.from(app)
        repeat(3) { store.append(run(named = "Net$it")) }
        val target = store.list()[1]

        assertTrue(store.forget(target.id))

        assertEquals(listOf("Net2", "Net0"), store.list().mapNotNull { it.ssid })
        assertFalse("a second press on a row already gone has to say so", store.forget(target.id))
    }

    @Test
    fun `clearing says how many rows went and leaves nothing`() {
        val store = CommissioningHistoryStore.from(app)
        repeat(2) { store.append(run(named = "Net$it")) }

        assertEquals(2, store.clear())
        assertTrue(store.list().isEmpty())
        assertEquals(0, store.clear())
    }

    /**
     * The answer from a hand-off server lands on the row of the run that caused it, after that run has already been
     * written: the POST settles later than the run does. A row that reports the run and silently omits the answer
     * would be a row that has to be read next to a trail log to be believed.
     */
    @Test
    fun `a hand-off answer is written onto the row it belongs to`() {
        val store = CommissioningHistoryStore.from(app)
        val entry = store.append(run(named = "HomeNet"))

        store.setHandoffOutcome(entry.id, "HA_DENIED", "{\"message\":\"Unauthorized\"}")

        val kept = store.list().single()
        assertEquals("HA_DENIED", kept.handoffCode)
        assertEquals("{\"message\":\"Unauthorized\"}", kept.handoffDetail)
    }

    /**
     * The copy control's text is what a person pastes into a ticket, so the field names are part of the contract:
     * readable, one field per line, and nothing about a field the run did not learn.
     */
    @Test
    fun `the copied summary carries the identifiers and no blanks`() {
        val store = CommissioningHistoryStore.from(app)
        val entry = store.append(
            run(named = "HomeNet").copy(
                bleAddress = "EF:5F:C8:6A:1F:C3",
                vendorId = 0x109B,
                productId = 0x1011,
                pairingCode = "MT:WY1B40QV17NX1F0OI00",
            ),
        )

        val copied = store.list().single { it.id == entry.id }.summaryForCopy

        assertTrue("the address the run connected to: $copied", copied.contains("ble-address: EF:5F:C8:6A:1F:C3"))
        assertTrue("the identity the device announced: $copied", copied.contains("VID 0x109B PID 0x1011"))
        assertTrue("the code a second commissioner needs: $copied", copied.contains("pairing-code: MT:WY1B40QV17NX1F0OI00"))
        assertTrue("a field nobody learned is left out, not printed empty: $copied", !copied.contains("fabric:"))
    }

    /**
     * The same block for a run that took its own fabric back off the device. The deadline and the code stay in the
     * record — they are a receipt of what the run did — but pasting them at a second commissioner as instructions is
     * how a spent record earns a press that cannot work, so the block states the spending and stops offering the two
     * fields. Everything else in it still stands, and is still printed.
     */
    @Test
    fun `a spent code is stated as spent in the copied block`() {
        val store = CommissioningHistoryStore.from(app)
        val entry = store.append(
            run(named = "HomeNet").copy(
                outcomeCode = "CLEANED_UP",
                pairingCode = "MT:WY1B40QV17NX1F0OI00",
                windowExpiresAtEpochSeconds = System.currentTimeMillis() / 1000 + 600,
            ),
        )

        val copied = store.list().single { it.id == entry.id }.summaryForCopy

        assertTrue("the block has to say why neither field is offered: $copied", copied.contains("code: spent"))
        assertFalse("a code nobody can redeem is not a field to act on: $copied", copied.contains("pairing-code:"))
        assertFalse(
            "a deadline nobody can meet is not a field to act on: $copied",
            copied.contains("window-until:"),
        )
        assertTrue("the ending is still the ending the run reported: $copied", copied.contains("result: CLEANED_UP"))
    }

    /** A row as the store would be asked to keep one: only the fields that vary are given. */
    private fun run(named: String) = CommissioningHistoryEntry(
        outcomeCode = "COMMITTED_NO_WINDOW",
        detail = null,
        bleAddress = null,
        deviceName = null,
        vendorId = null,
        productId = null,
        discriminator = null,
        ssid = named,
        security = "wpa",
        hiddenNetwork = false,
        fabricIdHex = null,
        deviceFabricIndex = null,
        deviceAddress = null,
        devicePort = null,
        windowExpiresAtEpochSeconds = null,
        pairingCode = null,
    )
}
