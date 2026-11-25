package app.matterble

import android.app.Application
import androidx.test.core.app.ApplicationProvider
import app.matterble.protocol.ble.MatterAdvertisement
import app.matterble.ui.CommissioningStep
import app.matterble.scan.PERMISSION_CAMERA
import app.matterble.setup.DeviceCodeStore
import app.matterble.ui.MatterViewModel
import app.matterble.ui.UiStep
import app.matterble.wifi.WifiCredential
import app.matterble.wifi.WifiCredentialStore
import app.matterble.wifi.WifiSecurityType
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * What *Continue* walks to. Ticked, the answer is the Wi-Fi form and the screen below this one asks for a network;
 * unticked, the verified code goes straight to the device over the credential this phone keeps and the hand-off this
 * phone's token can pay for. The two paths are the same run with the same plan — the box chooses only whether a person
 * is asked to type first — so what is asserted here is which fields a press is allowed to set and which refusal an
 * empty store owes.
 *
 * The credential is read at the press rather than answered from the state's mirror, which is what lets a network kept
 * on the Settings tab make this box worth unticking without this screen watching the file, and what makes a store
 * cleared behind the app fall back rather than commission on a value that is gone.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class MatterViewModelRunShortcutTest {

    private val app: Application
        get() = ApplicationProvider.getApplicationContext()

    /** The device [CODE] names, so the beacon and the sticker agree and no press is stopped by the advertisement. */
    private fun device() = MatterAdvertisement(
        address = "EF:5F:C8:6A:1F:C3",
        rssiDbm = -60,
        longDiscriminator = 3663,
        vendorId = 0x109B,
        productId = 0x1011,
        name = "LEVD3-Switch-C916",
    )

    private fun keptNetwork() = WifiCredential(
        ssid = "KeptNet",
        passphrase = "keptpassphrase",
        security = WifiSecurityType.WPA,
        hiddenNetwork = true,
    )

    /** Names a server with a token, which is the pair that makes a run plan a hand-off without being asked. */
    private fun configureServerWithToken(viewModel: MatterViewModel) {
        viewModel.onHandoffUrlChanged("http://ha.home:8123")
        viewModel.onHandoffTokenChanged("eyJhbGci")
        viewModel.saveHandoffSettings()
    }

    /** The code in hand, the box answered, and *Continue* pressed: the one path a person can walk from this screen. */
    private fun pressContinue(viewModel: MatterViewModel, customize: Boolean) {
        viewModel.selectDevice(device())
        viewModel.onSetupCodeChanged(CODE)
        viewModel.onCustomizeCommissioningToggled(customize)
        viewModel.submitSetupCode()
    }

    @Before
    fun emptyTheStores() {
        DeviceCodeStore.from(app).clear()
        WifiCredentialStore.from(app).clear()
    }

    @Test
    fun `a ticked box walks to the network form with nothing said about it`() {
        val viewModel = MatterViewModel(app).apply { onPermissionsResult(setOf(PERMISSION_CAMERA)) }
        WifiCredentialStore.from(app).write(keptNetwork())

        pressContinue(viewModel, customize = true)

        val state = viewModel.state.value
        assertEquals(UiStep.WIFI, state.step)
        // The tick asks for the screens, not for an empty form: what this phone keeps arrives in the fields, so the
        // person who means to type has a named thing to press (*Forget*) instead of a blank they cannot explain.
        assertEquals("KeptNet", state.ssid)
        assertEquals("keptpassphrase", state.passphrase)
        assertEquals(true, state.hiddenNetwork)
        assertNull("a kept network that can start a run has nothing to mend", state.formError)
        assertNull(state.progress)
        assertEquals(false, state.commissioningSettingsMissing)
    }

    @Test
    fun `an unticked box commissions over the network this phone keeps`() {
        val viewModel = MatterViewModel(app).apply { onPermissionsResult(setOf(PERMISSION_CAMERA)) }
        WifiCredentialStore.from(app).write(keptNetwork())

        pressContinue(viewModel, customize = false)

        val state = viewModel.state.value
        assertNotNull("the press that starts a run plans it at that moment", state.progress)
        assertEquals(UiStep.PROGRESS, state.step)
        // What the form would have been made to hold, held from the file instead — hidden network and all, because
        // the kept record answers every question the form asks about the network.
        assertEquals("KeptNet", state.ssid)
        assertEquals("keptpassphrase", state.passphrase)
        assertEquals(true, state.hiddenNetwork)
        assertEquals(WifiSecurityType.WPA, state.security)
        assertNull(state.formError)
        assertEquals(false, state.commissioningSettingsMissing)
    }

    /**
     * The box was unticked in front of an empty store, which is a promise this press cannot keep. The form is where
     * such a press has to arrive anyway, and the line is what keeps a control that appears not to have worked off the
     * person's list of things to report.
     */
    @Test
    fun `nothing kept turns the shortcut back into the form and says so`() {
        val viewModel = MatterViewModel(app).apply { onPermissionsResult(setOf(PERMISSION_CAMERA)) }

        pressContinue(viewModel, customize = false)

        val state = viewModel.state.value
        assertEquals(UiStep.WIFI, state.step)
        assertNull(state.progress)
        assertEquals(true, state.commissioningSettingsMissing)
    }

    /**
     * A store emptied behind the app — storage cleared under Settings — has to fall back rather than start a run on
     * the copy this screen mirrored when it opened, which is why the press reads the file.
     */
    @Test
    fun `the network is read at the press and not from the mirrored copy`() {
        val viewModel = MatterViewModel(app).apply { onPermissionsResult(setOf(PERMISSION_CAMERA)) }
        WifiCredentialStore.from(app).write(keptNetwork())
        viewModel.loadStoredCredentials()
        WifiCredentialStore.from(app).clear()

        pressContinue(viewModel, customize = false)

        val state = viewModel.state.value
        assertEquals(UiStep.WIFI, state.step)
        assertEquals(true, state.commissioningSettingsMissing)
    }

    /**
     * The other half of what the box promises: a phone holding a token for a server does not stop to be asked about
     * it either. The plan is read here rather than a notice because the steps a run intends are what the progress
     * screen draws, and a run that skipped the form on the strength of kept settings still owes a hand-off to them.
     */
    @Test
    fun `a kept token is spent by the run the shortcut starts`() {
        val viewModel = MatterViewModel(app).apply { onPermissionsResult(setOf(PERMISSION_CAMERA)) }
        WifiCredentialStore.from(app).write(keptNetwork())
        configureServerWithToken(viewModel)

        pressContinue(viewModel, customize = false)

        val planned = viewModel.state.value.progress?.planned
        assertNotNull(planned)
        assertTrue("a hand-off is planned: $planned", CommissioningStep.HANDING_OFF in planned!!)
    }

    /**
     * The twice-pressed disagreement rule is unchanged by the box: the beacon's disagreement is stated on the field
     * first, and the shortcut is what the second press then takes — the override answers the code, not the route.
     */
    @Test
    fun `a code the beacon contradicts is refused before any shortcut is taken`() {
        val viewModel = MatterViewModel(app).apply { onPermissionsResult(setOf(PERMISSION_CAMERA)) }
        WifiCredentialStore.from(app).write(keptNetwork())
        viewModel.selectDevice(device().copy(longDiscriminator = 3840, name = "LEVD3-Switch-1234"))
        viewModel.onSetupCodeChanged(CODE)
        viewModel.onCustomizeCommissioningToggled(false)

        viewModel.submitSetupCode()
        assertEquals("the first press states the disagreement and starts nothing", UiStep.SETUP_CODE, viewModel.state.value.step)
        assertNull(viewModel.state.value.progress)

        viewModel.submitSetupCode()
        assertEquals(UiStep.PROGRESS, viewModel.state.value.step)
    }

    /**
     * Leaving a device retires the run's answers, and this is one: a shortcut taken for one switch is not a policy
     * for the next one picked off the scan list, any more than an unticked hand-off was.
     */
    @Test
    fun `leaving the device puts the box back`() {
        val viewModel = MatterViewModel(app).apply { onPermissionsResult(setOf(PERMISSION_CAMERA)) }
        WifiCredentialStore.from(app).write(keptNetwork())
        pressContinue(viewModel, customize = false)
        assertEquals(false, viewModel.state.value.customizeCommissioning)

        viewModel.backToScanFromCode()

        val state = viewModel.state.value
        assertEquals(true, state.customizeCommissioning)
        assertEquals(false, state.commissioningSettingsMissing)
    }

    /**
     * The screen answers its own question on the way in, and this is the case the box exists for: a phone with a
     * network kept and a device standing in front of it. A box that arrived ticked here would make the shortcut a
     * favour the person has to ask for on every repeat of a flow that never changed.
     */
    @Test
    fun `a kept network opens the code screen with the box already clear`() {
        val viewModel = MatterViewModel(app).apply { onPermissionsResult(setOf(PERMISSION_CAMERA)) }
        WifiCredentialStore.from(app).write(keptNetwork())

        viewModel.selectDevice(device())

        assertEquals(false, viewModel.state.value.customizeCommissioning)
    }

    /** Nothing kept, so the tick stays up: the form is the only place a network can come from on this phone. */
    @Test
    fun `nothing kept opens the code screen asking for the screens`() {
        val viewModel = MatterViewModel(app).apply { onPermissionsResult(setOf(PERMISSION_CAMERA)) }

        viewModel.selectDevice(device())

        assertEquals(true, viewModel.state.value.customizeCommissioning)
    }

    /**
     * A kept record no device would admit is not a shortcut, and the same rule decides the arrival and the press:
     * a name past what Matter carries cannot arrive offering a run the press then walks back to the form.
     */
    @Test
    fun `a kept credential no device would admit arrives ticked`() {
        val viewModel = MatterViewModel(app).apply { onPermissionsResult(setOf(PERMISSION_CAMERA)) }
        WifiCredentialStore.from(app).write(keptNetwork().copy(ssid = "A-network-name-past-what-Matter-carries"))

        viewModel.selectDevice(device())

        assertEquals(true, viewModel.state.value.customizeCommissioning)
    }

    private companion object {
        /** The QR text on that device's sticker, which its own beacon confirms. */
        const val CODE = "MT:WY1B40QV17NX1F0OI00"
    }
}
