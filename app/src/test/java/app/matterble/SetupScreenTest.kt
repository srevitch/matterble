package app.matterble

import android.app.Application
import android.bluetooth.BluetoothManager
import android.provider.Settings
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.test.core.app.ApplicationProvider
import app.matterble.history.CommissioningHistoryEntry
import app.matterble.history.CommissioningHistoryStore
import app.matterble.scan.PERMISSION_BLUETOOTH_CONNECT
import app.matterble.scan.PERMISSION_BLUETOOTH_SCAN
import app.matterble.setup.OnboardingStore
import app.matterble.setup.SetupIntent
import app.matterble.setup.SetupPage
import app.matterble.setup.SetupRow
import app.matterble.setup.SetupRowState
import app.matterble.ui.Gate
import app.matterble.ui.MainTab
import app.matterble.ui.MatterViewModel
import app.matterble.ui.RootScreen
import app.matterble.wifi.WifiCredentialStore
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * The introduction as it is drawn and pressed.
 *
 * What is checked here is that the surface *moves the app*: a first-run screen that rendered its three rows beautifully
 * while the scanner stayed where it was, or whose form wrote to a different field than the Settings tab edits, would
 * pass every reading of its own layout and still fail at the task. The state-machine half of the same behaviour — which
 * word a row carries, when a timeout is worth mentioning — is in [SetupChecklistTest], where a table is a table.
 *
 * The screen scrolls, so anything inside it is scrolled to before it is asserted or pressed, as the other screen tests
 * of this app do: on a phone-sized viewport a sentence one flick below the fold is still the sentence it gave. Fields
 * are filled through the handlers the fields call, the convention every screen test here already keeps.
 *
 * The adapter in this environment is switched off, which the tests rely on for one thing only: `startScan`'s branch for
 * a switched-off radio is a request the ViewModel exposes as a flow, so *wanting a scan* is observable without a BLE
 * stack. Nothing here asserts what the scanner itself got up to.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class SetupScreenTest {

    @get:Rule
    val compose = createComposeRule()

    private val app: Application
        get() = ApplicationProvider.getApplicationContext()

    private val bleGranted = setOf(PERMISSION_BLUETOOTH_SCAN, PERMISSION_BLUETOOTH_CONNECT)

    @Before
    fun emptyTheFiles() {
        OnboardingStore.from(app).let { store -> store.reopenIntroduction() }
        WifiCredentialStore.from(app).clear()
        CommissioningHistoryStore.from(app).clear()
    }

    private fun showApp(): MatterViewModel {
        val viewModel = MatterViewModel(app)
        compose.setContent { RootScreen(viewModel) }
        return viewModel
    }

    private fun press(text: String) {
        compose.onNodeWithText(text).performScrollTo().performClick()
    }

    private fun shown(text: String, substring: Boolean = false) {
        compose.onNodeWithText(text, substring).performScrollTo().assertIsDisplayed()
    }

    /**
     * Leaving an editor through the arrow the screen draws, not through the ViewModel's function. The arrow is at the
     * head of a screen that was just scrolled to its foot, and a tap injected above the viewport hits nothing.
     */
    private fun leaveEditor() {
        compose.onNodeWithContentDescription("Back").performScrollTo().performClick()
    }

    @Test
    fun `a fresh install opens the introduction and not the scanner`() {
        showApp()

        shown("Initial Setup")
        compose.onNodeWithText("Nearby Matter devices").assertDoesNotExist()
        // The bar is absent rather than dimmed: everything behind it is a screen about runs.
        compose.onNodeWithText("Commission").assertDoesNotExist()
        assertFalse("a first run is not a finished one", OnboardingStore.from(app).introductionComplete())
    }

    @Test
    fun `finishing the introduction opens the app on the scanner`() {
        val viewModel = showApp()

        press("Done")

        compose.onNodeWithText("Nearby Matter devices").assertIsDisplayed()
        assertEquals(Gate.APP, viewModel.state.value.gate)
        assertTrue("the act is the record", OnboardingStore.from(app).introductionComplete())
    }

    @Test
    fun `no scan is asked for while the introduction is up`() {
        val viewModel = showApp()

        viewModel.onPermissionsResult(bleGranted)

        assertFalse(
            "radio running behind a first-run screen would be a scan of a list nobody can see",
            viewModel.bluetoothEnableRequested.value,
        )
        shown("Initial Setup")
    }

    @Test
    fun `a refused grant leaves the checklist open and asks again`() {
        val viewModel = showApp()

        viewModel.onPermissionsResult(emptySet(), dialogAnswered = true, rationaleShown = true)

        shown("Initial Setup")
        shown("Refused")
        press("Done")
        assertEquals("a refusal of a dialog is not a refusal of the app", Gate.APP, viewModel.state.value.gate)
    }

    @Test
    fun `a grant android will not ask about again sends the person to the app's own settings`() {
        val viewModel = showApp()

        viewModel.onPermissionsResult(emptySet(), dialogAnswered = true, rationaleShown = false)

        press("Open this app's settings")
        compose.onNodeWithText("Allow Bluetooth").assertDoesNotExist()
        assertEquals(SetupIntent.APP_PERMISSIONS, viewModel.setupIntent.value)
    }

    @Test
    fun `the network step saves the set the next run loads`() {
        val viewModel = showApp()

        press("Add a network")
        viewModel.onSettingsSsidChanged("HomeNet")
        press("Save")

        assertEquals("HomeNet", WifiCredentialStore.from(app).read()?.ssid)
        assertEquals("HomeNet", viewModel.state.value.storedCredential?.ssid)

        viewModel.backToChecklist()
        shown("Kept on this phone: HomeNet")
    }

    @Test
    fun `declining the network reads as declined rather than empty`() {
        showApp()

        press("Add a network")
        press("Don't keep a network on this phone")

        leaveEditor()
        shown("Declined")
        shown("Not kept, by your choice — every run will ask for it.")
        assertNull("an answer is not a write to the store", WifiCredentialStore.from(app).read())
    }

    /**
     * The typing a BACK press used to swallow. An editor refills from storage the next time it opens, so walking away
     * from a half-typed form really does cost what was typed; on a real phone this took one run's worth of SSID and
     * passphrase with nothing on either screen to say the typing had a use coming. The prompt is the fix, and *Keep
     * typing* has to leave the text exactly where it was for the prompt to be worth having.
     */
    @Test
    fun `leaving a half-typed network form asks first and keeps the text when told to stay`() {
        val viewModel = showApp()
        press("Add a network")
        viewModel.onSettingsSsidChanged("VISIONNET-INFRA")
        viewModel.onSettingsPassphraseChanged("hunter2hunter2")

        leaveEditor()

        compose.onNodeWithText("Leave this form without what you typed?").assertIsDisplayed()
        assertNull("an unanswered prompt is not a save", WifiCredentialStore.from(app).read())
        assertEquals("the prompt is not a navigation either", SetupPage.NETWORK, viewModel.state.value.setupPage)

        compose.onNodeWithText("Keep typing").performClick()

        assertEquals("VISIONNET-INFRA", viewModel.state.value.settingsSsid)
        assertEquals("hunter2hunter2", viewModel.state.value.settingsPassphrase)

        leaveEditor()
        compose.onNodeWithText("Leave it").performClick()

        assertEquals(SetupPage.CHECKLIST, viewModel.state.value.setupPage)
        assertNull(WifiCredentialStore.from(app).read())
    }

    /** A form nobody has typed into has nothing to lose, and a prompt about nothing is worse than no prompt. */
    @Test
    fun `leaving an untouched form steps out without asking`() {
        val viewModel = showApp()
        press("Add a network")

        leaveEditor()

        compose.onNodeWithText("Leave this form without what you typed?").assertDoesNotExist()
        assertEquals(SetupPage.CHECKLIST, viewModel.state.value.setupPage)
    }

    /** The server form keeps the same rule, and its own sentence: what it holds is an address, not a passphrase. */
    @Test
    fun `leaving the server form with a typed address asks too`() {
        val viewModel = showApp()
        press("Name an app")
        viewModel.onHandoffUrlChanged("https://hass.example")

        leaveEditor()

        compose.onNodeWithText("The address and the routing choice typed here", substring = true).assertIsDisplayed()
        assertEquals(SetupPage.SERVER, viewModel.state.value.setupPage)
    }

    @Test
    fun `the checklist's line and the editor under it are the same fact`() {
        val viewModel = showApp()

        press("Add a network")
        viewModel.onSettingsSsidChanged("HomeNet")
        press("Save")
        leaveEditor()
        viewModel.openSetupPage(SetupPage.NETWORK)

        assertEquals("HomeNet", viewModel.state.value.settingsSsid)
    }

    @Test
    fun `an install that already holds a finished run is not walked through the introduction`() {
        CommissioningHistoryStore.from(app).append(CommissioningHistoryEntry(outcomeCode = "COMMITTED_WINDOW_OPEN"))

        val viewModel = showApp()

        compose.onNodeWithText("Nearby Matter devices").assertIsDisplayed()
        assertEquals(Gate.APP, viewModel.state.value.gate)
        assertFalse(
            "evidence of a run is not evidence that the person read anything, so nothing is written",
            OnboardingStore.from(app).introductionComplete(),
        )
    }

    @Test
    fun `drive mode opens the gate without marking the introduction done`() {
        val viewModel = showApp()

        viewModel.openGateForSession()

        assertEquals(Gate.APP, viewModel.state.value.gate)
        assertFalse("a bench cycle does not consume somebody's first run", OnboardingStore.from(app).introductionComplete())
    }

    @Test
    fun `the introduction can be shown again from the settings tab`() {
        val viewModel = showApp()
        press("Done")

        viewModel.selectTab(MainTab.SETTINGS)
        press("Show the introduction again")

        shown("Initial Setup")
        assertFalse(OnboardingStore.from(app).introductionComplete())
    }

    /** The one exit leaves the wizard on the scanner rather than on whatever tab the introduction was reopened
    * from, where finishing and staying would make a lie of the label. */
    @Test
    fun `finishing the introduction from the settings tab lands on the scanner`() {
        val viewModel = showApp()
        press("Done")
        viewModel.selectTab(MainTab.SETTINGS)

        press("Show the introduction again")
        press("Done")

        assertEquals(MainTab.COMMISSIONING, viewModel.state.value.tab)
        compose.onNodeWithText("Nearby Matter devices").assertIsDisplayed()
    }

    @Test
    fun `a bluetooth timeout short enough to bite a run is stated before the run`() {
        Settings.Global.putString(app.contentResolver, "bluetooth_off_timeout", "300000")
        showApp()
        shown("after 5 minutes of idle", substring = true)
        press("Open Bluetooth settings")
    }

    /** A generous timeout is not news, and an advisory that fires when nothing is wrong is how a person learns to skim. */
    @Test
    fun `a generous bluetooth timeout is said nothing about`() {
        Settings.Global.putString(app.contentResolver, "bluetooth_off_timeout", "86400000")
        showApp()
        compose.onNodeWithText("minutes of idle", substring = true).assertDoesNotExist()
    }

    /**
     * The introduction's readings stay on this tab as long as one of them is a gap a run would trip over. The grant is
     * the one the phone cannot answer for itself here, so it is the state this pair of tests turns on.
     */
    @Test
    fun `an unanswered grant keeps the introduction's readings on the settings tab`() {
        val viewModel = showApp()
        press("Done")

        viewModel.selectTab(MainTab.SETTINGS)

        shown("Nearby-devices permission and Bluetooth", substring = true)
        shown("Device Wi-Fi Network", substring = true)
        shown("Show the introduction again")
    }

    /**
     * A granted pair and a live radio are not news, and the block that reads them is not this tab's header forever. The
     * radio is switched on before the ViewModel is built, because that is when the scanner reads the adapter and the
     * reading this row turns on is the one it keeps.
     */
    @Test
    fun `an answered grant takes the introduction's readings off the settings tab`() {
        val adapter = app.getSystemService(BluetoothManager::class.java)!!.adapter!!
        shadowOf(adapter).setEnabled(true)
        val viewModel = showApp()
        viewModel.onPermissionsResult(bleGranted)
        assertEquals(
            "the grant and the radio are both in hand, so the reading has nothing left to ask about",
            SetupRowState.ANSWERED,
            viewModel.state.value.setupRows.first { it.row == SetupRow.BLUETOOTH }.state,
        )
        press("Done")

        viewModel.selectTab(MainTab.SETTINGS)

        compose.onNodeWithText("Nearby-devices permission and Bluetooth", substring = true).assertDoesNotExist()
        compose.onNodeWithText("Setup").assertDoesNotExist()
        shown("Show the introduction again")
    }
}
