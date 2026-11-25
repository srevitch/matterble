package app.matterble

import android.app.Application
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.test.core.app.ApplicationProvider
import app.matterble.scan.PERMISSION_CAMERA
import app.matterble.ui.MatterViewModel
import app.matterble.ui.QrTarget
import app.matterble.ui.SettingsScreen
import app.matterble.ui.WifiScreen
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * The network scan as it is drawn on the two surfaces that hold a network: the control is pressed on screen, the
 * payload is handed over as the camera screen would hand it, and the answer is read off the screen rather than out of
 * the state. That is the point of this file — the ViewModel answers a scan with a code, and a code either surface has
 * no sentence for is a scan that appears to have done nothing.
 *
 * The run's form carries the scan as a labelled button under the name field. The kept network's draft carries the
 * same act as a QR-code icon inside the field's trailing slot, where the password below it carries its reveal control,
 * because there the field is the last thing in its group and a full-width button would push the security choice off
 * the screen. Both seek the answer beside the control that got it: the camera is a different act from asking this
 * phone what it is connected to, and a scrolling form's foot is not where a finger that just pressed something looks.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class WifiScreenQrTest {

    @get:Rule
    val compose = createComposeRule()

    private val app: Application
        get() = ApplicationProvider.getApplicationContext()

    /**
     * The form as [app.matterble.ui.RootScreen] draws it, on a phone that has already granted the camera — otherwise
     * the press raises a dialog instead of the reader, which is [MatterViewModelWifiQrTest]'s subject.
     */
    private fun showSurface(settings: Boolean): MatterViewModel {
        val viewModel = MatterViewModel(app).apply { onPermissionsResult(setOf(PERMISSION_CAMERA)) }
        compose.setContent {
            val state by viewModel.state.collectAsState()
            if (settings) SettingsScreen(state, viewModel) else WifiScreen(state, viewModel)
        }
        return viewModel
    }

    private fun click(text: String) = compose.onNodeWithText(text).performScrollTo().performClick()

    /** The same press where the act is drawn rather than spelled out: the label became the accessibility name. */
    private fun clickIcon(description: String) =
        compose.onNodeWithContentDescription(description).performScrollTo().performClick()

    private fun read(fragment: String) =
        compose.onNodeWithText(fragment, substring = true).performScrollTo().assertExists()

    @Test
    fun `the form's scan control opens the reader for the form and not for the pairing code`() {
        val viewModel = showSurface(settings = false)

        clickIcon("Scan network QR code")

        assertEquals(QrTarget.WIFI_FORM, viewModel.state.value.qrScanning)
    }

    @Test
    fun `a filled form reads beside the control that filled it`() {
        val viewModel = showSurface(settings = false)
        clickIcon("Scan network QR code")
        viewModel.onQrDecoded("WIFI:T:WPA;S:VisionNet;P:hunter2hunter2;;")

        read("Filled the network and its password from the code")
        // The name the code wrote is on screen, which is the whole answer to "which network did that code name?".
        read("VisionNet")
    }

    @Test
    fun `an open network and a code that carried no key each say what they carried`() {
        val viewModel = showSurface(settings = false)
        clickIcon("Scan network QR code")
        viewModel.onQrDecoded("WIFI:T:nopass;S:OpenNet;;")
        read("asks no password")

        viewModel.openQrScanner(QrTarget.WIFI_FORM)
        viewModel.onQrDecoded("WIFI:T:WPA;S:SecuredNoKey;;")
        read("carried a network name and no password")
    }

    @Test
    fun `a code that named no network is refused under the helpers rather than the submit button`() {
        val viewModel = showSurface(settings = false)
        clickIcon("Scan network QR code")
        viewModel.onQrDecoded("WIFI:T:WPA;P:hunter2;;")

        read("carried no network name")
    }

    /** The same act on the kept set's own draft, which the introduction's editor shares with this tab. */
    @Test
    fun `the kept network's own draft offers the same scan and answers in the same words`() {
        val viewModel = showSurface(settings = true)
        clickIcon("Scan network QR code")
        assertEquals(QrTarget.WIFI_DRAFT, viewModel.state.value.qrScanning)

        viewModel.onQrDecoded("WIFI:T:WPA;S:KeptNet;P:kept-pass;;")

        read("Filled the network and its password from the code")
        assertEquals("KeptNet", viewModel.state.value.settingsSsid)
        // The run's worksheet is a different set on purpose: the draft's scan cannot reach it.
        assertEquals("", viewModel.state.value.ssid)
    }
}
