package app.matterble

import android.app.Application
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.test.core.app.ApplicationProvider
import app.matterble.protocol.ble.MatterAdvertisement
import app.matterble.ui.MatterViewModel
import app.matterble.ui.WifiScreen
import app.matterble.wifi.WifiCredential
import app.matterble.wifi.WifiCredentialStore
import app.matterble.wifi.WifiSecurityType
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * The kept network as the run's form draws it: the three answers about the file are pressed and the reply is read off
 * the screen rather than out of the state, because the ViewModel answers those presses with a code and the screen is
 * what turns a code into a sentence — a code the screen does not know has to fail here rather than show nothing on a
 * phone. Each answer is sought beside the control that got it, which is the placement this suite is as much about as
 * the sentences themselves; the save half of the form sits under the fold of a test display, hence the scrolling.
 *
 * The form also opens filled, which is the other half of what this screen is for: the set this phone keeps arrives in
 * the fields rather than behind a button, so the two cases checked here are that it does and that what somebody has
 * already typed is not overwritten by it.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class WifiScreenCredentialStoreTest {

    @get:Rule
    val compose = createComposeRule()

    /** Renders the live form, exactly as [app.matterble.ui.RootScreen] does, over a store that starts empty. */
    private fun showForm(): MatterViewModel {
        val viewModel = MatterViewModel(ApplicationProvider.getApplicationContext<Application>())
        compose.setContent {
            val state by viewModel.state.collectAsState()
            WifiScreen(state = state, viewModel = viewModel)
        }
        return viewModel
    }

    /** A device the code above agrees with: the same discriminator the parsed payload names. */
    private fun device(address: String, discriminator: Int) = MatterAdvertisement(
        address = address,
        rssiDbm = -55,
        longDiscriminator = discriminator,
        vendorId = 0x109B,
        productId = 0x1011,
        name = "LEVD3-Switch-C916",
    )

    private fun click(text: String) = compose.onNodeWithText(text).performScrollTo().performClick()

    private fun read(text: String) = compose.onNodeWithText(text).performScrollTo().assertIsDisplayed()

    /**
     * An empty store is not news the form keeps to itself: *Revert* is the press that would discover it, and its
     * answer reads there rather than at the foot of a scrolling screen.
     */
    @Test
    fun `an empty store is announced where the buttons are`() {
        showForm()

        click("Revert")

        read("Nothing is kept on this phone yet. Fill the form, then save it here.")
    }

    /**
     * *Forget* can only delete a file that exists, so it is dim while the store is empty and live the moment a save
     * writes one: a control whose dimness does not track the file it acts on is a control that lies about the store.
     * The save's own answer reads beside the button that earned it.
     */
    @Test
    fun `saving answers where it was pressed and turns the dim control live`() {
        val viewModel = showForm()
        viewModel.onSsidChanged("HomeNet")
        viewModel.onPassphraseChanged("hunter2hunter2")
        compose.onNodeWithText("Forget").performScrollTo().assertIsNotEnabled()

        click("Save")

        read("Saved. The password sits in this app's own storage on this phone until something overwrites it.")
        compose.onNodeWithText("Forget").performScrollTo().assertIsEnabled()
    }

    /** The refusal of a save has to sit beside the button that was pressed, not at the foot of a scrolling screen. */
    @Test
    fun `a save with no network name in it is refused beside the button`() {
        showForm()

        click("Save")

        read("Enter the network name.")
    }

    @Test
    fun `reverting an empty store refuses and leaves the typed values on the form`() {
        val viewModel = showForm()
        viewModel.onSsidChanged("Elsewhere")

        click("Revert")

        read("Nothing is kept on this phone yet. Fill the form, then save it here.")
        read("Elsewhere")
    }

    @Test
    fun `reverting puts the kept network back into the form`() {
        val viewModel = showForm()
        viewModel.onSsidChanged("HomeNet")
        viewModel.onPassphraseChanged("hunter2hunter2")
        click("Save")

        viewModel.onSsidChanged("Elsewhere")
        click("Revert")

        read("Loaded what this phone keeps. Country code and device location kept their own values.")
        read("HomeNet")
    }

    /** Saving over another network has to say it replaced something: *Saved* on its own reads like an addition. */
    @Test
    fun `saving over the kept network says it replaced it`() {
        val viewModel = showForm()
        viewModel.onSsidChanged("HomeNet")
        viewModel.onPassphraseChanged("hunter2hunter2")
        click("Save")

        viewModel.onSsidChanged("GuestNet")
        click("Save")

        read("Saved over the network this phone had kept.")
        read("GuestNet")
    }

    /**
     * The fast path as a default rather than a button: a press that opens the form fills it with what this phone
     * keeps, password included, which is the whole reason the form is not the first screen of a day's bench work.
     */
    @Test
    fun `the form opens filled with the network this phone keeps`() {
        val app = ApplicationProvider.getApplicationContext<Application>()
        WifiCredentialStore.from(app).write(
            WifiCredential(
                ssid = "KeptNet",
                passphrase = "keptpassphrase",
                security = WifiSecurityType.WPA,
                hiddenNetwork = true,
            ),
        )
        val viewModel = showForm()
        viewModel.selectDevice(device("EF:5F:C8:6A:1F:C3", 3663))
        viewModel.onSetupCodeChanged("MT:WY1B40QV17NX1F0OI00")
        viewModel.onCustomizeCommissioningToggled(true)

        viewModel.submitSetupCode()

        assertEquals("KeptNet", viewModel.state.value.ssid)
        assertEquals("keptpassphrase", viewModel.state.value.passphrase)
        assertEquals(true, viewModel.state.value.hiddenNetwork)
        read("KeptNet")
    }

    /**
     * A name already in the field was typed for a reason, and the press that opens the form is not the act that
     * discards it — the same guard *Use current network* stops to ask about.
     */
    @Test
    fun `a code press does not overwrite a name already typed`() {
        val app = ApplicationProvider.getApplicationContext<Application>()
        WifiCredentialStore.from(app).write(
            WifiCredential(
                ssid = "KeptNet",
                passphrase = "keptpassphrase",
                security = WifiSecurityType.WPA,
                hiddenNetwork = false,
            ),
        )
        val viewModel = showForm()
        viewModel.selectDevice(device("EF:5F:C8:6A:1F:C3", 3663))
        viewModel.onSsidChanged("TypedAcrossTheRoom")
        viewModel.onSetupCodeChanged("MT:WY1B40QV17NX1F0OI00")
        viewModel.onCustomizeCommissioningToggled(true)

        viewModel.submitSetupCode()

        assertEquals("TypedAcrossTheRoom", viewModel.state.value.ssid)
        assertEquals("", viewModel.state.value.passphrase)
    }
}
