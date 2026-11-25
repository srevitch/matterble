package app.matterble

import android.app.Application
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.test.core.app.ApplicationProvider
import app.matterble.history.CommissioningHistoryEntry
import app.matterble.history.CommissioningHistoryStore
import app.matterble.history.OUTCOME_CODE_STOPPED
import app.matterble.ui.FinishState
import app.matterble.ui.MainTab
import app.matterble.ui.MatterViewModel
import app.matterble.ui.HistoryScreen
import app.matterble.ui.SetupCodeScreen
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * The History tab as it is drawn and pressed, over the app's own preference file.
 *
 * A row is a claim about a device that is somebody else's now, and the person reading it months later cannot replay
 * the run to check it. So what is checked is both halves of the row's contract: the row states the run's identity,
 * its moment and its ending and holds nothing else, and the record the press opens says everything the run learned
 * and stops there. The presses do what they are named for: the copy really does leave the phone holding that row, and
 * a forgotten row is gone from the file rather than only from the screen.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class HistoryScreenTest {

    @get:Rule
    val compose = createComposeRule()

    private val app: Application
        get() = ApplicationProvider.getApplicationContext()

    @Before
    fun emptyTheFile() {
        CommissioningHistoryStore.from(app).clear()
    }

    /** Renders the tab as the bar renders it, including the press that opens it — that press is what reads the file. */
    private fun showHistory(): MatterViewModel {
        val viewModel = MatterViewModel(app)
        compose.setContent {
            val state by viewModel.state.collectAsState()
            HistoryScreen(state = state, viewModel = viewModel)
        }
        viewModel.selectTab(MainTab.HISTORY)
        return viewModel
    }

    @Test
    fun `an empty history says so where the rows would be`() {
        showHistory()

        compose.onNodeWithText("Nothing has finished a run on this phone yet.").assertIsDisplayed()
    }

    /**
     * What one row carries, and what it refuses to: the device, the ending and one line of the run's own words beside
     * the identity it advertised are on the row, while a pairing code, a fabric, an address and a network are a press
     * away. A row that printed all of them is the reason this screen was a foot tall per run, so both sides are
     * asserted — the record having moved behind the press is the whole change.
     */
    @Test
    fun `a committed row carries its ending and keeps its record behind the press`() {
        CommissioningHistoryStore.from(app).append(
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
                fabricIdHex = "0x0000000000000001",
                deviceFabricIndex = 2,
                deviceAddress = "172.16.4.81",
                windowExpiresAtEpochSeconds = System.currentTimeMillis() / 1000 + 600,
                pairingCode = "MT:WY1B40QV17NX1F0OI00",
            ),
        )

        showHistory()

        compose.onNodeWithText("Committed, hand-off open").assertIsDisplayed()
        compose.onNodeWithText("LEVD3-Switch-C916").assertIsDisplayed()
        compose.onNodeWithText("VID 0x109B PID 0x1011", substring = true).assertIsDisplayed()
        compose.onNodeWithText("Pairing code", substring = true).assertDoesNotExist()
        compose.onNodeWithText("Network HomeNet").assertDoesNotExist()

        compose.onNodeWithText("LEVD3-Switch-C916").performClick()

        compose.onNodeWithText("VID 0x109B PID 0x1011").assertExists()
        compose.onNodeWithText("Discriminator 3663").assertExists()
        compose.onNodeWithText("Bluetooth EF:5F:C8:6A:1F:C3").assertExists()
        compose.onNodeWithText("Network HomeNet").assertExists()
        compose.onNodeWithText("Fabric this phone holds: 0x0000000000000001").assertExists()
        compose.onNodeWithText("Device 172.16.4.81").assertExists()
        compose.onNodeWithText("Hand-off window until", substring = true).assertExists()
        compose.onNodeWithText("Pairing code MT:WY1B40QV17NX1F0OI00").assertExists()
    }

    /**
     * A run that died before the commit learned a Bluetooth address and nothing else. The gap must stay a gap: a row
     * that printed a fabric, a network and a port for a device it never committed would be a row of invented facts
     * about a device that was never commissioned. The check runs on the opened record, where a field invented for the
     * gap would now be hiding.
     */
    @Test
    fun `a run that stopped early leaves a row with nothing invented in it`() {
        CommissioningHistoryStore.from(app).append(
            CommissioningHistoryEntry(
                outcomeCode = "FAILED",
                detail = "the device dropped Bluetooth mid-run",
                bleAddress = "CF:B8:90:F6:41:02",
            ),
        )

        showHistory()

        compose.onNodeWithText("Provisioning failed").assertIsDisplayed()
        compose.onNodeWithText("CF:B8:90:F6:41:02").assertIsDisplayed()
        compose.onNodeWithText("the device dropped Bluetooth mid-run").assertIsDisplayed()
        compose.onNodeWithText("CF:B8:90:F6:41:02").performClick()
        compose.onNodeWithText("Network ", substring = true).assertDoesNotExist()
        compose.onNodeWithText("Fabric this phone holds", substring = true).assertDoesNotExist()
        compose.onNodeWithText("Hand-off window", substring = true).assertDoesNotExist()
    }


    /**
     * A row whose run took its own fabric back off the device — Stage C done, which the README calls going *back to
     * uncommissioned* — has no hand-off left to advertise. The code and its deadline stay in the record as a receipt
     * of what the run did, and the dialog says so in one line rather than printing a pairing code whose press cannot
     * work and a deadline counting down to nothing. The code is the finish screen's own state name because that is
     * the string the ViewModel writes into the row: the row and the card have to spend the same code at the same time.
     */
    @Test
    fun `a row whose run cleaned up after itself spends the code it recorded`() {
        CommissioningHistoryStore.from(app).append(
            CommissioningHistoryEntry(
                outcomeCode = FinishState.CLEANED_UP.name,
                detail = "committed, then removed",
                deviceName = "LEVD3-Switch-C916",
                windowExpiresAtEpochSeconds = System.currentTimeMillis() / 1000 + 600,
                pairingCode = "MT:WY1B40QV17NX1F0OI00",
            ),
        )

        showHistory()
        compose.onNodeWithText("LEVD3-Switch-C916").performClick()

        compose.onNodeWithText("Code spent", substring = true).assertExists()
        compose.onNodeWithText("Hand-off window", substring = true).assertDoesNotExist()
        compose.onNodeWithText("Pairing code", substring = true).assertDoesNotExist()
    }

    /** An outcome code from a newer build says which it is rather than being rounded to the nearest title. */
    @Test
    fun `an outcome this build has no words for says so`() {
        CommissioningHistoryStore.from(app).append(CommissioningHistoryEntry(outcomeCode = "SOMETHING_NEW"))

        showHistory()

        compose.onNodeWithText("An outcome this screen has no words for").assertIsDisplayed()
    }

    @Test
    fun `copying a row leaves what the store formats on the clipboard and says so`() {
        CommissioningHistoryStore.from(app).append(
            CommissioningHistoryEntry(
                outcomeCode = "COMMITTED_WINDOW_OPEN",
                bleAddress = "EF:5F:C8:6A:1F:C3",
                ssid = "HomeNet",
                pairingCode = "MT:WY1B40QV17NX1F0OI00",
            ),
        )
        showHistory()

        compose.onNodeWithText("EF:5F:C8:6A:1F:C3").performClick()
        compose.onNodeWithText("Copy").performClick()

        assertTrue(
            "the press has to leave the row's summary on the clipboard",
            !app.copiedText().isNullOrBlank(),
        )
        compose.onNodeWithText("Copied that row", substring = true).assertExists()
    }

    @Test
    fun `forgetting a row takes it out of the file`() {
        val store = CommissioningHistoryStore.from(app)
        store.append(
            CommissioningHistoryEntry(
                outcomeCode = "COMMITTED_NO_WINDOW",
                deviceName = "Desk Lamp One",
                ssid = "First",
            ),
        )
        store.append(
            CommissioningHistoryEntry(
                outcomeCode = "COMMITTED_NO_WINDOW",
                deviceName = "Desk Lamp Two",
                ssid = "Second",
            ),
        )
        showHistory()

        // The newest row is the one on top, and the forget its record carries is the one that belongs to it. The
        // control is a word rather than a trash can, and what the press costs is what the ask under it says.
        compose.onNodeWithText("Desk Lamp Two").performClick()
        compose.onNodeWithText("Forget").performClick()
        // The first press asks, as every destructive press on this app now does, and the row is still in the file
        // until the second one lands.
        compose.onNodeWithText("will forget this run", substring = true).performScrollTo().assertExists()
        compose.onNodeWithText("Forget it").performClick()

        assertEquals(listOf("First"), store.list().mapNotNull { it.ssid })
        compose.onNodeWithText("That row is gone", substring = true).assertExists()
    }

    /**
     * The first press asks. This list is the only record these runs left on the phone — the devices keep their own
     * state and the fabrics keep theirs — so a control that emptied it in one press would be a control somebody
     * empties while looking for one row in it.
     */
    @Test
    fun `clearing the list asks first and clears on the second press`() {
        val store = CommissioningHistoryStore.from(app)
        store.append(CommissioningHistoryEntry(outcomeCode = "COMMITTED_NO_WINDOW", ssid = "First"))
        store.append(CommissioningHistoryEntry(outcomeCode = "COMMITTED_NO_WINDOW", ssid = "Second"))
        showHistory()

        compose.onNodeWithText("Clear the list").performClick()

        assertEquals(2, store.list().size)
        compose.onNodeWithText("Press again to clear it", substring = true).assertIsDisplayed()

        compose.onNodeWithText("Clear the list").performClick()

        assertTrue(store.list().isEmpty())
        compose.onNodeWithText("Cleared 2 rows", substring = true).assertExists()
    }

    /** A run the person stopped is named as a stop: it is neither a failure to diagnose nor an unknown code. */
    @Test
    fun `a run stopped on this phone is named as a stop`() {
        CommissioningHistoryStore.from(app).append(
            CommissioningHistoryEntry(outcomeCode = OUTCOME_CODE_STOPPED, deviceName = "Desk Lamp One"),
        )

        showHistory()

        compose.onNodeWithText("Stopped on this phone").assertIsDisplayed()
    }
}
