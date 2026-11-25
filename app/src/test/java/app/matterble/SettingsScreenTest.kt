package app.matterble

import android.app.Application
import android.content.Context
import android.net.wifi.ScanResult
import android.net.wifi.WifiManager
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.test.core.app.ApplicationProvider
import app.matterble.handoff.HomeAssistantSettings
import app.matterble.handoff.HomeAssistantStore
import app.matterble.handoff.MatterProbe
import app.matterble.scan.PERMISSION_FINE_LOCATION
import app.matterble.scan.PERMISSION_NEARBY_WIFI
import app.matterble.setup.SetupPage
import app.matterble.ui.MainTab
import app.matterble.ui.MatterViewModel
import app.matterble.ui.SettingsScreen
import app.matterble.ui.SetupScreen
import app.matterble.wifi.WifiCredential
import app.matterble.wifi.WifiCredentialStore
import app.matterble.wifi.WifiSecurityType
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
 * The Settings tab as it is drawn and pressed, over the app's own preference files.
 *
 * Three things are checked here that cannot be checked against the state alone. The first is that what this phone
 * keeps is *shown* — a stored network the screen does not display is a network the person at this phone believes is
 * absent, and a paired instance the screen does not name is the same lie about a server. The second is the separation
 * this screen is built on: the kept network is edited as its own draft, so opening Settings in mid-typing must not
 * rewrite the commissioning form, and a save here must not be mistaken for a form edit. The third is the pair of rules
 * the hand-off section still answers for after its four fields became a pairing — an address that lost its scheme is
 * refused at the press that would have saved it, and *Forget the server* leaves nothing in the file behind.
 *
 * What this file deliberately does not assert is the pairing's whole surface: which chip a browse produced is a fact
 * about NSD, and which token a browser handed back is a fact about Home Assistant, and a UI test that pins either is
 * a test of someone else's stack. The controls that ask for those things are pressed here, and the state they drive is
 * read out of the ViewModel, which is the half this screen owns.
 *
 * The screen scrolls, so controls below the fold are scrolled to before they are pressed and existence rather than
 * display is asserted for what they answer: this is a phone-sized viewport, and a sentence one flick below the fold is
 * still the sentence the control gave.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class SettingsScreenTest {

    @get:Rule
    val compose = createComposeRule()

    private val app: Application
        get() = ApplicationProvider.getApplicationContext()

    @Before
    fun emptyTheFiles() {
        WifiCredentialStore.from(app).clear()
        HomeAssistantStore.from(app).write(HomeAssistantSettings())
    }

    /** Renders the tab as the bar renders it, with the tab press that opens it — the press is what fills the fields. */
    private fun showSettings(): MatterViewModel {
        val viewModel = MatterViewModel(app)
        compose.setContent {
            val state by viewModel.state.collectAsState()
            SettingsScreen(state = state, viewModel = viewModel)
        }
        viewModel.selectTab(MainTab.SETTINGS)
        return viewModel
    }

    /** The routing fields live behind the disclosure, so the press that opens them is part of any test that reaches them. */
    private fun openMoreOptions() {
        compose.onNodeWithText("More commissioning options").performScrollTo().performClick()
    }

    @Test
    fun `the network this phone keeps is on the screen before anything is typed`() {
        WifiCredentialStore.from(app).write(
            WifiCredential("HomeNet", "hunter2hunter2", WifiSecurityType.WPA, hiddenNetwork = false),
        )

        showSettings()

        // The kept set is on the screen as the fields the next press edits. What it is not is also described above
        // them: that second copy of the answer was the line this screen stopped drawing, because a description over
        // fields already holding the answer is one more line able to fall behind the file.
        compose.onNodeWithText("HomeNet").performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("Kept on this phone: HomeNet — WPA2 / WPA3 · 14-character password").assertDoesNotExist()
    }

    /**
     * The one edit on this screen that nobody intends: opening it must not overwrite a passphrase a finger is
     * part-way through typing on the commissioning form. The kept network comes into this screen's own fields; the
     * form's keep what was typed into them.
     */
    @Test
    fun `opening these settings leaves the half-typed commissioning form alone`() {
        WifiCredentialStore.from(app).write(
            WifiCredential("HomeNet", "hunter2hunter2", WifiSecurityType.WPA, hiddenNetwork = false),
        )
        val viewModel = MatterViewModel(app)
        viewModel.onSsidChanged("Half-typed")

        compose.setContent {
            val state by viewModel.state.collectAsState()
            SettingsScreen(state = state, viewModel = viewModel)
        }
        viewModel.selectTab(MainTab.SETTINGS)

        assertEquals("Half-typed", viewModel.state.value.ssid)
        assertEquals("HomeNet", viewModel.state.value.settingsSsid)
        compose.onNodeWithText("HomeNet").performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("Half-typed").assertDoesNotExist()
    }

    /** Pressing the tab that is already open is how this screen discards what was typed into it. */
    @Test
    fun `pressing the settings tab again puts back what the file holds`() {
        WifiCredentialStore.from(app).write(
            WifiCredential("HomeNet", "hunter2hunter2", WifiSecurityType.WPA, hiddenNetwork = false),
        )
        val viewModel = showSettings()
        viewModel.onSettingsSsidChanged("Mistyped")

        viewModel.selectTab(MainTab.SETTINGS)

        assertEquals("HomeNet", viewModel.state.value.settingsSsid)
    }

    /**
     * A save here has to land in the file the commissioning form reads, or this screen is a form that forgets: the
     * check is the load on the other screen, not the write on this one.
     */
    @Test
    fun `saving a network here is what the commissioning form later loads`() {
        val viewModel = showSettings()
        viewModel.onSettingsSsidChanged("NewNet")
        viewModel.onSettingsPassphraseChanged("hunter2hunter2")

        compose.onNodeWithText("Save").performScrollTo().performClick()

        assertEquals(
            WifiCredential("NewNet", "hunter2hunter2", WifiSecurityType.WPA, hiddenNetwork = false),
            WifiCredentialStore.from(app).read(),
        )
        viewModel.loadStoredCredentials()
        assertEquals("NewNet", viewModel.state.value.ssid)
    }

    @Test
    fun `a save with no name in it is refused beside the button`() {
        showSettings()

        compose.onNodeWithText("Save").performScrollTo().performClick()

        compose.onNodeWithText("Enter the network name.", substring = true).performScrollTo().assertExists()
        assertNull(WifiCredentialStore.from(app).read())
    }

    @Test
    fun `forgetting the kept network empties the draft it was drawn from`() {
        WifiCredentialStore.from(app).write(
            WifiCredential("HomeNet", "hunter2hunter2", WifiSecurityType.OPEN, hiddenNetwork = true),
        )
        val viewModel = showSettings()
        viewModel.onSsidChanged("Typed on the form")

        compose.onNodeWithText("Forget").performScrollTo().performClick()

        // The first press asks. The file is the only copy of a password the person typed once, and the button sits
        // under a form it is easy to be standing in front of.
        compose.onNodeWithText("will forget this network", substring = true).performScrollTo().assertExists()
        assertEquals("HomeNet", WifiCredentialStore.from(app).read()?.ssid)

        compose.onNodeWithText("Forget").performScrollTo().performClick()

        assertNull(WifiCredentialStore.from(app).read())
        compose.onNodeWithText("Forgot it", substring = true).performScrollTo().assertExists()
        // The draft is the file's statement, so the act that removes the file empties the statement back to the state
        // a fresh draft opens in: a deleted network's name left in the field is a *Save* waiting to put it back.
        val draft = viewModel.state.value
        assertEquals("", draft.settingsSsid)
        assertEquals("", draft.settingsPassphrase)
        assertEquals(WifiSecurityType.WPA, draft.settingsSecurity)
        assertFalse(draft.settingsHiddenNetwork)
        // The run's worksheet holds another network's set, and this press has no claim on it.
        assertEquals("Typed on the form", draft.ssid)
    }

    // ------------------------------------------------------------------ the hand-off server, as a pairing

    /**
     * The address is refused at the press that would have filed it. A hand-off that fails minutes later, after a
     * pairing code has been spent, is a failure nobody can connect back to the missing `http://`, and the file must
     * not hold an address the next run blames for its own silence.
     */
    @Test
    fun `a server address without its scheme is refused at the save and nothing is written`() {
        val viewModel = showSettings()
        viewModel.onHandoffUrlChanged("homeassistant.home:8123")

        openMoreOptions()
        compose.onNodeWithText("Save server").performScrollTo().performClick()

        compose.onNodeWithText("That address needs its scheme", substring = true).performScrollTo().assertExists()
        assertEquals("", HomeAssistantStore.from(app).read().serverUrl)
    }

    /** A saved server still says what a hand-off would be, which is the one line nothing else on the screen implies. */
    @Test
    fun `a saved server says which event a hand-off fires`() {
        val viewModel = showSettings()
        viewModel.onHandoffUrlChanged("  http://ha.home:8123/  ")

        openMoreOptions()
        compose.onNodeWithText("Save server").performScrollTo().performClick()

        compose.onNodeWithText("Hand-offs fire the matterble_handoff event on this server")
            .performScrollTo().assertExists()
        compose.onNodeWithText("Saved. What you named here", substring = true).performScrollTo().assertExists()
        // What is kept is the trimmed address: a slash kept on the end of it would double up on every path built below.
        assertEquals("http://ha.home:8123", HomeAssistantStore.from(app).read().serverUrl)
    }

    @Test
    fun `forgetting the server empties the fields and stops any future hand-off`() {
        HomeAssistantStore.from(app).write(HomeAssistantSettings(serverUrl = "http://ha.home:8123"))
        showSettings()
        compose.onNodeWithText("Forget the server").performScrollTo().performClick()
        compose.onNodeWithText("will forget this server", substring = true).performScrollTo().assertExists()
        compose.onNodeWithText("Forget the server").performScrollTo().performClick()

        compose.onNodeWithText("Forgot the server", substring = true).performScrollTo().assertExists()
        val kept = HomeAssistantStore.from(app).read()
        assertEquals("", kept.serverUrl)
        assertFalse("a hand-off needs an address and a token, and this press leaves neither", kept.canUseSocket)
    }

    /**
     * The paired card is four readings and nothing of its own making: that this phone holds a credential, the host it
     * is spent against, the version that answered, and whether the Matter integration is loaded. The host rather than
     * the announced name, because the address is what a person checks a pairing against, and an instance that took a
     * new lease keeps both its uuid and its token while that changes. The test press sits on the card, beside the
     * readings it re-takes; the address field belongs to the unpaired half of the section and a signed-in phone has no
     * use for it.
     */
    @Test
    fun `the paired card states its readings and keeps the address out of the form`() {
        HomeAssistantStore.from(app).write(
            HomeAssistantSettings(
                serverUrl = "http://192.168.1.31:8123",
                instanceUuid = "b2a7f1c0d4e54f6baa0ff3135f9d8e77",
                instanceName = "Kitchen",
                instanceVersion = "2026.11.1",
                matter = MatterProbe.PRESENT,
                accessToken = "a-token-this-app-minted",
            ),
        )

        showSettings()

        compose.onNodeWithText("Connected to Home Assistant").performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("Host: 192.168.1.31:8123").performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("Version: 2026.11.1").performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("Matter integration: yes").performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("Test").performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("Ask again").assertDoesNotExist()
        compose.onNodeWithText("Find my Home Assistant").assertDoesNotExist()
        compose.onNodeWithText("Server address").assertDoesNotExist()
    }

    /** The paired card's *Disconnect* is the forget wearing the honest label; it empties the same file. */
    @Test
    fun `disconnecting a paired instance empties the file the same way`() {
        HomeAssistantStore.from(app).write(
            HomeAssistantSettings(
                serverUrl = "http://192.168.1.31:8123",
                instanceUuid = "b2a7f1c0d4e54f6baa0ff3135f9d8e77",
                instanceName = "Kitchen",
                accessToken = "a-token-this-app-minted",
            ),
        )

        showSettings()
        compose.onNodeWithText("Disconnect").performScrollTo().performClick()
        compose.onNodeWithText("will forget this server", substring = true).performScrollTo().assertExists()
        compose.onNodeWithText("Disconnect").performScrollTo().performClick()

        assertEquals("", HomeAssistantStore.from(app).read().serverUrl)
        assertEquals("", HomeAssistantStore.from(app).read().instanceName)
        // With nothing kept, the screen falls back to the half that asks — which is the point of pressing it.
        compose.onNodeWithText("Find my Home Assistant").performScrollTo().assertIsDisplayed()
    }

    /**
     * *Find my Home Assistant* is the ask, and the same control is the way out of it. The label is asserted from the
     * state rather than remembered, because the browse either started — and the screen says so — or this phone's
     * discovery stack refused, and in neither case is a fixed label the rule.
     */
    @Test
    fun `finding my home assistant drives the browse the same press can end`() {
        val viewModel = showSettings()

        compose.onNodeWithText("Find my Home Assistant").performScrollTo().performClick()

        assertTrue(
            "the press has to ask Android for the browse, and the answer the screen then reads is either " +
                "the browse or the refusal: " + viewModel.state.value.handoffNotice,
            viewModel.state.value.discovering || viewModel.state.value.handoffNotice == "HA_DISCOVERY_FAILED",
        )
        if (viewModel.state.value.discovering) {
            compose.onNodeWithText("Stop looking").performScrollTo().assertIsDisplayed()
            compose.onNodeWithText("Stop looking").performScrollTo().performClick()
        } else {
            compose.onNodeWithText("Find my Home Assistant").performScrollTo().assertIsDisplayed()
        }

        assertFalse("a stopped or refused browse must not leave the screen looking", viewModel.state.value.discovering)
    }

    /**
     * The introduction's server page is the same section this tab draws rather than a second copy of it: the browse,
     * the card, the typed address and the refusals are one widget, which is the only reason the two surfaces cannot be
     * caught disagreeing about what the phone holds — and the reason a person who opens the pairing from the checklist
     * is not handed a shorter version of the feature.
     */
    @Test
    fun `the introduction's server page opens the same pairing section`() {
        val viewModel = MatterViewModel(app)
        compose.setContent {
            val state by viewModel.state.collectAsState()
            SetupScreen(state = state, viewModel = viewModel)
        }
        viewModel.openSetupPage(SetupPage.SERVER)

        compose.onNodeWithText("Home Assistant").performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("Find my Home Assistant").performScrollTo().assertIsDisplayed()
    }

    /**
     * A probe answer is a fact this app measured, and keeping the form rewrote it to *not asked yet*: the card moved
     * from *Matter integration: yes* to *not asked yet* under a save that changed nothing, because *Save server* keeps
     * what the form shows — an address that moved is a different server — while the probe had only ever written the
     * kept settings and never the form.
     */
    @Test
    fun `saving the form as it stands keeps the matter answer this phone measured`() {
        HomeAssistantStore.from(app).write(
            HomeAssistantSettings(
                serverUrl = "https://hass.example",
                instanceName = "Home",
                accessToken = "a-token-this-app-minted",
            ),
        )
        val viewModel = showSettings()
        viewModel.recordMatterProbe(MatterProbe.PRESENT, "https://hass.example")

        openMoreOptions()
        compose.onNodeWithText("Save server").performScrollTo().performClick()

        assertEquals(MatterProbe.PRESENT, HomeAssistantStore.from(app).read().matter)
        assertEquals(
            "the form and the file cannot be allowed to disagree about a measured fact",
            MatterProbe.PRESENT,
            viewModel.state.value.handoffDraft.matter,
        )
        compose.onNodeWithText("Matter integration: yes", substring = true).performScrollTo().assertIsDisplayed()
    }

    /**
     * The row asks this phone's radio rather than reading whatever the last scan left behind. Two real-phone runs read
     * *no nearby networks* beside a live connection to the very SSID the form was being filled in for: the chip only
     * ever answered from a cache this app never asked to be refreshed, and the grant it held was not the one the scan
     * APIs check. Both halves of that gate have to be granted here, since from API 33 `getScanResults()` keeps asking
     * for location next to the nearby-devices permission.
     */
    @Test
    fun `the nearby row asks for a scan and shows what the radio answers`() {
        shadowOf(app.getSystemService(Context.WIFI_SERVICE) as WifiManager)
            .setScanResults(listOf(scanResult("VISIONNET-INFRA", "WPA2-PSK")))
        val viewModel = showSettings()
        viewModel.onPermissionsResult(setOf(PERMISSION_NEARBY_WIFI, PERMISSION_FINE_LOCATION))

        compose.onNodeWithText("Nearby networks").performScrollTo().performClick()

        // The press goes to the radio: either the row is saying it is asking, or the answer is already in hand —
        // a scan this phone answers can finish before the click returns a frame to draw the busy label in, and the
        // rendered text is then a race. What is not a race is that no permission ask is left sitting on the press.
        assertTrue(
            "the press either asked the radio or was answered, and never parked on a dialog nobody opened",
            viewModel.state.value.nearbyScanning || viewModel.state.value.nearbyNetworks.isNotEmpty(),
        )
        assertNull("the grant was held, so nothing was asked again", viewModel.permissionsToRequest.value)
        compose.waitUntil(20_000) {
            !viewModel.state.value.nearbyScanning && viewModel.state.value.nearbyNetworks.isNotEmpty()
        }
        compose.onNodeWithText("VISIONNET-INFRA").assertExists()
    }

    /**
     * One beacon's worth of what Android's own scan answers with. Android offers no non-deprecated way for a test to
     * name a scan result — the field is the API the platform itself reads back, and the one this app reads at
     * [app.matterble.wifi.WifiPrefill.scanNearbyNetworks] — so the deprecation is the platform's, taken on here.
     */
    @Suppress("DEPRECATION")
    private fun scanResult(ssid: String, capabilities: String): ScanResult = ScanResult().apply {
        SSID = ssid
        this.capabilities = capabilities
        level = -50
        frequency = 2437
    }
}