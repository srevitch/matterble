package app.matterble

import android.app.Application
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.test.assertIsOn
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.assertIsOff
import androidx.compose.ui.test.performScrollTo
import androidx.test.core.app.ApplicationProvider
import app.matterble.protocol.ble.MatterAdvertisement
import app.matterble.scan.PERMISSION_CAMERA
import app.matterble.setup.DeviceCodeEntry
import app.matterble.setup.DeviceCodeStore
import app.matterble.ui.MatterViewModel
import app.matterble.ui.QrTarget
import app.matterble.ui.SetupCodeScreen
import app.matterble.wifi.WifiCredential
import app.matterble.wifi.WifiCredentialStore
import app.matterble.wifi.WifiSecurityType
import app.matterble.ui.UiStep
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * The pairing-code screen as drawn: the camera is pressed where it now sits, and the two answers the field gives about
 * its own text - that the phone filled it, that the device disagrees with it - are read off the screen rather than out
 * of the state. A check that fires and is never said is the failure this file exists for.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class SetupCodeScreenTest {

    @get:Rule
    val compose = createComposeRule()

    private val app: Application
        get() = ApplicationProvider.getApplicationContext()

    /** The screen as [app.matterble.ui.RootScreen] draws it, on a phone that has granted the camera — otherwise the
     * press raises the permission dialog instead of the reader. */
    private fun showCodeScreen(): MatterViewModel {
        DeviceCodeStore.from(app).clear()
        val viewModel = MatterViewModel(app).apply { onPermissionsResult(setOf(PERMISSION_CAMERA)) }
        compose.setContent {
            val state by viewModel.state.collectAsState()
            SetupCodeScreen(state = state, viewModel = viewModel)
        }
        return viewModel
    }

    private fun read(fragment: String) =
        compose.onNodeWithText(fragment, substring = true).performScrollTo().assertExists()

    private fun device(address: String, discriminator: Int) = MatterAdvertisement(
        address = address,
        rssiDbm = -55,
        longDiscriminator = discriminator,
        vendorId = 0x109B,
        productId = 0x1011,
        name = "LEVD3-Switch-C916",
    )

    /** A network this phone keeps that a run could be started on — the state that makes the box the person's. */
    private fun keptNetwork() = WifiCredential(
        ssid = "KeptNet",
        passphrase = "keptpassphrase",
        security = WifiSecurityType.WPA,
        hiddenNetwork = true,
    )

    /**
     * The camera is the field's own control now, in the slot the kept network's draft carries its code scan in: the
     * label survives as the accessibility name and the row of buttons under the box is gone.
     */
    @Test
    fun `the camera sits inside the field and opens the reader for a pairing code`() {
        val viewModel = showCodeScreen()

        compose.onNodeWithContentDescription("Scan QR code").performScrollTo().performClick()

        assertEquals(QrTarget.MATTER_CODE, viewModel.state.value.qrScanning)
        // The act is the icon's now, and it is *inside* the box rather than under it: the icon's bounds sit within the
        // field's, which is the one thing a screenshot and a semantics tree both agree on and a refactor breaks first.
        val icon = compose.onNodeWithContentDescription("Scan QR code")
        val field = compose.onNodeWithText("Code from the device or its card")
        val iconBounds = icon.fetchSemanticsNode().boundsInRoot
        val fieldBounds = field.fetchSemanticsNode().boundsInRoot
        assertTrue("the camera is inside the field: $iconBounds vs $fieldBounds", iconBounds.left >= fieldBounds.left &&
            iconBounds.right <= fieldBounds.right && iconBounds.top >= fieldBounds.top && iconBounds.bottom <= fieldBounds.bottom)
        // What is not on the screen is the other half: no row under the field carries that label any more.
        compose.onNodeWithText("Scan QR code").assertDoesNotExist()
    }

    /** The field filled itself, and says so with the one fact that says whether to trust it: when that code was verified. */
    @Test
    fun `a code the phone kept for this device reads as the screen fills itself`() {
        val viewModel = showCodeScreen()
        DeviceCodeStore.from(app).keep(
            DeviceCodeEntry(
                deviceAddress = "EF:5F:C8:6A:1F:C3",
                longDiscriminator = 3663,
                rawCode = CODE,
            ),
        )

        viewModel.selectDevice(device("EF:5F:C8:6A:1F:C3", 3663))

        compose.onNodeWithText(CODE).performScrollTo().assertExists()
        read("Filled from the code this phone kept for this device")
    }

    /**
     * A code for another unit is stated before it is spent. The press that will go through looks exactly like the press
     * that refused, which is why the sentence under the field names the number the person cannot see and says to press
     * again.
     */
    @Test
    fun `a code that disagrees with the selected device is said under the field`() {
        val viewModel = showCodeScreen()
        viewModel.selectDevice(device("AA:BB:CC:DD:EE:FF", 3840))
        viewModel.onSetupCodeChanged(CODE)

        compose.onNodeWithText("Continue").performScrollTo().performClick()

        read("advertises discriminator 3840 and that code names another one")
        assertEquals("the run is still where the field is", UiStep.SETUP_CODE, viewModel.state.value.step)

        compose.onNodeWithText("Continue").performScrollTo().performClick()
        assertEquals(UiStep.WIFI, viewModel.state.value.step)
    }

    /**
     * Where the choice is asked is the point: between the code and the control that spends it, because the answer
     * changes what that control does. Under the button it would read as an answer to a run already begun. With nothing
     * kept on this phone the row is drawn here already answered — ticked, greyed, and saying so under itself — and the
     * placement is checked on that row rather than on one the person has had to set first.
     */
    @Test
    fun `the choice between the form and a run is asked between the field and the button`() {
        val viewModel = showCodeScreen()

        val box = compose.onNodeWithText("Customize commissioning settings").performScrollTo()
        // The box has to say which way it is set *and* that the setting is not the reader's to change; a control that
        // refuses to move without saying it is disabled reads as one that failed to respond.
        box.assertIsOn().assertIsNotEnabled()
        read("No network is kept on this phone")
        val boxBounds = box.fetchSemanticsNode().boundsInRoot
        val fieldBounds = compose.onNodeWithText("Code from the device or its card").fetchSemanticsNode().boundsInRoot
        val buttonBounds = compose.onNodeWithText("Continue").fetchSemanticsNode().boundsInRoot

        assertTrue(
            "the box is between the field and the button: $fieldBounds / $boxBounds / $buttonBounds",
            boxBounds.top >= fieldBounds.top && boxBounds.bottom <= buttonBounds.bottom,
        )
    }

    /**
     * The one case the note exists for: the choice was the person's, they gave it, and the network it pointed at
     * stopped existing behind the app — storage cleared under the system's Settings, say. The screen still shows the
     * tick they gave, because that is what they answered, and the press says where it had to go instead.
     */
    @Test
    fun `a cleared network turns an untick back into the form and says so`() {
        WifiCredentialStore.from(app).write(keptNetwork())
        val viewModel = showCodeScreen()
        viewModel.selectDevice(device("EF:5F:C8:6A:1F:C3", 3663))
        viewModel.onSetupCodeChanged(CODE)
        assertEquals("a kept network arrives offering a run", false, viewModel.state.value.customizeCommissioning)

        WifiCredentialStore.from(app).clear()
        compose.onNodeWithText("Continue").performScrollTo().performClick()

        read("This phone keeps no network to commission with")
        assertEquals(UiStep.WIFI, viewModel.state.value.step)
    }

    /**
     * With a network kept the box is the person's: live, cleared to begin with because the run is what arrives, and
     * moving on a press. This is the branch the whole control exists for, so it is checked as drawn rather than as a
     * state the ViewModel holds.
     */
    @Test
    fun `a kept network hands the choice to the box`() {
        WifiCredentialStore.from(app).write(keptNetwork())
        val viewModel = showCodeScreen()
        viewModel.selectDevice(device("EF:5F:C8:6A:1F:C3", 3663))

        val box = compose.onNodeWithText("Customize commissioning settings").performScrollTo()
        box.assertIsEnabled().assertIsOff()
        box.performClick()

        box.assertIsOn()
        assertEquals(true, viewModel.state.value.customizeCommissioning)
    }

    /**
     * A stored record is not the same thing as a usable one: a name past what Matter carries is populated and
     * worthless in the same breath. The row locks on the rule the press applies, not on the file having bytes in it.
     */
    @Test
    fun `a kept record no device would admit leaves the row locked`() {
        WifiCredentialStore.from(app).write(keptNetwork().copy(ssid = "A-network-name-past-what-Matter-carries"))
        val viewModel = showCodeScreen()
        viewModel.selectDevice(device("EF:5F:C8:6A:1F:C3", 3663))

        val box = compose.onNodeWithText("Customize commissioning settings").performScrollTo()
        box.assertIsNotEnabled().assertIsOn()
        box.performClick()
        assertEquals("a locked row does not move on a press", true, viewModel.state.value.customizeCommissioning)
        read("Save one there — or on the Settings tab")
    }

    private companion object {
        const val CODE = "MT:WY1B40QV17NX1F0OI00"
    }
}
