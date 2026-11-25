package app.matterble

import android.app.Application
import androidx.test.core.app.ApplicationProvider
import app.matterble.scan.PERMISSION_CAMERA
import app.matterble.ui.MatterViewModel
import app.matterble.ui.PermissionPurpose
import app.matterble.ui.QrTarget
import app.matterble.ui.UiStep
import app.matterble.wifi.WifiSecurityType
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * A scanned network code as the app's act: which surface the fill writes, what it deliberately leaves alone, and
 * which answer it reports back. How those answers are read out loud is [WifiScreenQrTest]'s subject; what is pinned
 * here is that the payload went to the fields the person was looking at. The run's worksheet and the kept draft are
 * separate sets by design, so a fill that landed on the wrong one would look exactly like a fill on the right one in
 * every other test in this app.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class MatterViewModelWifiQrTest {

    private val app: Application
        get() = ApplicationProvider.getApplicationContext()

    /** A phone that has granted the camera, so a press opens the reader instead of raising a dialog. */
    private fun withCamera(): MatterViewModel =
        MatterViewModel(app).apply { onPermissionsResult(setOf(PERMISSION_CAMERA)) }

    @Test
    fun `without the grant the press asks for the camera under the purpose that names the surface`() {
        val viewModel = MatterViewModel(app)
        viewModel.openQrScanner(QrTarget.WIFI_DRAFT)
        // One CAMERA grant serves three readers, so the settle can only hand the camera back to the screen that
        // asked if the request itself said who that was.
        assertEquals(
            listOf(PERMISSION_CAMERA) to PermissionPurpose.CAMERA_WIFI_DRAFT,
            viewModel.permissionsToRequest.value,
        )
        assertNull(viewModel.state.value.qrScanning)
    }

    @Test
    fun `a scan on the form fills the form, reports the key it carried, and closes the camera`() {
        val viewModel = withCamera()
        viewModel.onCountryChanged("de")
        val countryBefore = viewModel.state.value.country
        val locationBefore = viewModel.state.value.location

        viewModel.openQrScanner(QrTarget.WIFI_FORM)
        assertEquals(QrTarget.WIFI_FORM, viewModel.state.value.qrScanning)
        viewModel.onQrDecoded("WIFI:T:WPA;S:VisionNet;P:hunter2hunter2;H:true;;")

        val state = viewModel.state.value
        assertNull("the reader comes down on the frame it accepted", state.qrScanning)
        assertEquals("VisionNet", state.ssid)
        assertEquals("hunter2hunter2", state.passphrase)
        assertEquals(WifiSecurityType.WPA, state.security)
        assertTrue(state.hiddenNetwork)
        assertEquals("QR_FILLED", state.qrNotice)
        // Country and location describe the device being provisioned, not the network the code names, and a scan
        // that quietly re-declared where the device sits would be the same mistake *Load saved* is tested against.
        assertEquals(countryBefore, state.country)
        assertEquals(locationBefore, state.location)
    }

    @Test
    fun `an open network clears a key that was already typed and says the code said so`() {
        val viewModel = withCamera()
        viewModel.onPassphraseChanged("half-typed")
        viewModel.openQrScanner(QrTarget.WIFI_FORM)
        viewModel.onQrDecoded("WIFI:T:nopass;S:OpenNet;;")

        val state = viewModel.state.value
        assertEquals("", state.passphrase)
        assertEquals(WifiSecurityType.OPEN, state.security)
        assertEquals("QR_FILLED_OPEN", state.qrNotice)
    }

    /** A code for a secured network with no key in it is worth filling — and worth saying out loud. */
    @Test
    fun `a secured code with no key fills the name and reports the key it did not carry`() {
        val viewModel = withCamera()
        viewModel.openQrScanner(QrTarget.WIFI_FORM)
        viewModel.onQrDecoded("WIFI:T:WPA;S:SecuredNoKey;;")

        val state = viewModel.state.value
        assertEquals("SecuredNoKey", state.ssid)
        assertEquals("", state.passphrase)
        assertEquals(WifiSecurityType.WPA, state.security)
        assertEquals("QR_FILLED_WITHOUT_PASSWORD", state.qrNotice)
    }

    /** The scan replaces the network rather than editing the one that was there, so a refusal costs nothing. */
    @Test
    fun `a code with no name in it leaves what was typed alone and refuses beside the scan`() {
        val viewModel = withCamera()
        viewModel.onSsidChanged("TypedNet")
        viewModel.onPassphraseChanged("typed-pass")
        viewModel.openQrScanner(QrTarget.WIFI_FORM)
        viewModel.onQrDecoded("WIFI:T:WPA;P:hunter2;;")

        val state = viewModel.state.value
        assertEquals("TypedNet", state.ssid)
        assertEquals("typed-pass", state.passphrase)
        assertEquals("QR_NO_NAME", state.qrNotice)
    }

    /** The enterprise fields a code can carry have nowhere to go in this form; the name warns instead. */
    @Test
    fun `a code for a 802 1X network raises the warning on the name it filled`() {
        val viewModel = withCamera()
        viewModel.openQrScanner(QrTarget.WIFI_FORM)
        viewModel.onQrDecoded("WIFI:T:EAP;S:CorpNet;I:alice@example.com;;")

        val state = viewModel.state.value
        assertEquals("CorpNet", state.ssid)
        assertTrue(state.ssidNeedsEnterpriseWarning)
    }

    @Test
    fun `a scan on the draft writes the kept set's fields and not the run's worksheet`() {
        val viewModel = withCamera()
        viewModel.onSsidChanged("WorksheetNet")
        viewModel.declineSetupNetwork()
        viewModel.openQrScanner(QrTarget.WIFI_DRAFT)
        viewModel.onQrDecoded("WIFI:T:WPA;S:KeptNet;P:kept-pass;H:true;;")

        val state = viewModel.state.value
        assertEquals("WorksheetNet", state.ssid)
        assertEquals("KeptNet", state.settingsSsid)
        assertEquals("kept-pass", state.settingsPassphrase)
        assertTrue(state.settingsHiddenNetwork)
        assertFalse(state.networkDeclined)
        assertEquals("QR_FILLED", state.qrNotice)
    }

    @Test
    fun `an edit of the fields a scan wrote retires the answer about the scan`() {
        val viewModel = withCamera()
        viewModel.openQrScanner(QrTarget.WIFI_FORM)
        viewModel.onQrDecoded("WIFI:T:WPA;S:VisionNet;P:hunter2hunter2;;")
        assertEquals("QR_FILLED", viewModel.state.value.qrNotice)

        viewModel.onSsidChanged("VisionNet-5G")
        assertNull(viewModel.state.value.qrNotice)

        viewModel.openQrScanner(QrTarget.WIFI_DRAFT)
        viewModel.onQrDecoded("WIFI:T:WPA;S:KeptNet;P:kept-pass;;")
        assertEquals("QR_FILLED", viewModel.state.value.qrNotice)
        viewModel.onSettingsSsidChanged("KeptNet-5G")
        assertNull(viewModel.state.value.qrNotice)
    }

    /** A decode that lands with no camera up is a frame that lost the race with the close: it changes nothing. */
    @Test
    fun `a decode with no reader up changes nothing`() {
        val viewModel = withCamera()
        viewModel.onSsidChanged("TypedNet")
        viewModel.onQrDecoded("WIFI:T:WPA;S:LateFrame;P:hunter2;;")
        assertEquals("TypedNet", viewModel.state.value.ssid)
        assertNull(viewModel.state.value.qrNotice)
    }

    /**
     * Re-opening the camera retires the answer the last scan gave, because a sentence about a scan that has been
     * replaced would be read as an answer about the one now in progress; what that scan wrote stays in the fields,
     * and closing without a scan answers nothing else.
     */
    @Test
    fun `a scan that is replaced or abandoned keeps its fill and loses its answer`() {
        val viewModel = withCamera()
        viewModel.openQrScanner(QrTarget.WIFI_FORM)
        viewModel.onQrDecoded("WIFI:T:WPA;S:VisionNet;P:hunter2hunter2;;")
        viewModel.openQrScanner(QrTarget.WIFI_FORM)
        viewModel.closeQrScanner()

        val state = viewModel.state.value
        assertNull(state.qrScanning)
        assertNull(state.qrNotice)
        assertEquals("VisionNet", state.ssid)
        assertEquals("hunter2hunter2", state.passphrase)
    }

    /** The pairing code's scanner still answers as it did: the camera is one screen with three purposes. */
    @Test
    fun `the pairing code reader still hands its payload to the code field`() {
        val viewModel = withCamera()
        viewModel.openQrScanner(QrTarget.MATTER_CODE)
        viewModel.onQrDecoded("MT:WY1B40QV17NX1F0OI00")

        val state = viewModel.state.value
        assertNull(state.qrScanning)
        assertEquals("MT:WY1B40QV17NX1F0OI00", state.setupCodeRaw)
        // A code that parses is a step forward, and the network form is untouched by a pairing code.
        assertNotNull(state.payload)
        assertEquals(UiStep.WIFI, state.step)
    }
}
