package app.matterble

import android.app.Application
import android.content.Context
import android.net.wifi.WifiManager
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.test.core.app.ApplicationProvider
import app.matterble.scan.PERMISSION_FINE_LOCATION
import app.matterble.scan.PERMISSION_NEARBY_WIFI
import app.matterble.ui.PermissionPurpose
import app.matterble.ui.MatterViewModel
import app.matterble.ui.WifiScreen
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import org.robolectric.annotation.Implementation
import org.robolectric.annotation.Implements

/**
 * The *Nearby networks* picker's refusals, on the screen that offers the picker.
 *
 * The row is a convenience, so every failure it can meet has to say which failure it met: a grant this phone's Android
 * will not honour until location is allowed is a setting somebody can go and change, and a scan that was never answered
 * is a reason to press again, while a radio that finished and saw nothing is the only answer that says anything about
 * the room. One generic sentence covered all of them and blamed the room, which is the defect this file pins shut — the
 * sentences have to stay distinct, and each has to keep pointing at what the person can do next.
 *
 * The refusals are provoked through the Wi-Fi service rather than by pushing a reason into the state, so what is
 * asserted is the whole path: what the phone answered, which reason the press made of it, and the sentence the form
 * drew. The names half of the picker — a scan that answered — is pinned in [SettingsScreenTest].
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class WifiScreenNearbyTest {

    @get:Rule
    val compose = createComposeRule()

    private val app: Application
        get() = ApplicationProvider.getApplicationContext()

    /** The form as the bar draws it, on a phone that has granted both halves of the Wi-Fi scan gate. */
    private fun showForm(): MatterViewModel {
        val viewModel = MatterViewModel(app)
            .apply { onPermissionsResult(setOf(PERMISSION_NEARBY_WIFI, PERMISSION_FINE_LOCATION)) }
        compose.setContent {
            val state by viewModel.state.collectAsState()
            WifiScreen(state = state, viewModel = viewModel)
        }
        return viewModel
    }

    private fun pressNearbyNetworks(viewModel: MatterViewModel) {
        compose.onNodeWithText("Nearby networks").performScrollTo().performClick()
        compose.waitUntil(20_000) { !viewModel.state.value.nearbyScanning }
    }

    /**
     * The service took the ask and would not run it, and had kept no names either. The answer owed is that this press
     * was refused — not that the room is empty, which is what a press with nothing behind it used to claim.
     */
    @Test
    fun `a scan the service refused is named as a refusal of that press`() {
        shadowOf(app.getSystemService(Context.WIFI_SERVICE) as WifiManager).setStartScanSucceeds(false)
        val viewModel = showForm()

        pressNearbyNetworks(viewModel)

        compose.onNodeWithText("refused the scan", substring = true).performScrollTo().assertIsDisplayed()
    }

    /**
     * The refusal measured on the real phone: the nearby-devices grant held, the Wi-Fi service answered
     * `SecurityException: UID … has no location permission`, and the picker still answered *no nearby networks*. This
     * sentence has to name the permission and has to keep pointing at the field above, because typing the name works
     * while the grant is missing.
     */
    @Test
    @Config(sdk = [33], shadows = [LocationRefusingWifiManager::class])
    fun `a scan this phone will not share says so and points at the field`() {
        val viewModel = showForm()

        pressNearbyNetworks(viewModel)

        compose.onNodeWithText("will not share a Wi-Fi scan", substring = true).performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("Type the network name", substring = true).performScrollTo().assertIsDisplayed()
    }

    /**
     * A scan that started and was never answered is a different sentence from one that was refused, and the wait that
     * lapsed still hands the row back usable: the press is offered again rather than left reading as still asking.
     * Robolectric's shadow answers a scan of a phone with no results cached, so this is the path where no
     * `SCAN_RESULTS_AVAILABLE_ACTION` ever arrives.
     */
    @Test
    fun `a scan that never answered is worded as a wait and not as an empty room`() {
        val viewModel = showForm()

        pressNearbyNetworks(viewModel)

        compose.onNodeWithText("did not answer within", substring = true).performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("Nearby networks").assertIsEnabled()
    }

    /**
     * The refusal that cost the picker its press, measured on the bench phone: the ask was answered *no*, and every
     * press after it asked again. A phone that has refused answers a further request instantly and invisibly, so the
     * press vanished into a dialog nobody saw and the form kept saying nothing at all. After one answered ask the
     * press owes the person an answer in words, and this ViewModel holds no grants at all — so the words are the ones
     * that name the grant, whichever of the two Wi-Fi calls it was that declined the press.
     */
    @Test
    fun `a press after an answered ask is settled by the scan and not by another dialog`() {
        shadowOf(app.getSystemService(Context.WIFI_SERVICE) as WifiManager).setStartScanSucceeds(false)
        val viewModel = MatterViewModel(app)
        compose.setContent {
            val state by viewModel.state.collectAsState()
            WifiScreen(state = state, viewModel = viewModel)
        }

        pressNearbyNetworks(viewModel)
        assertNotNull("the first press on a phone that owes the grant asks for it", viewModel.permissionsToRequest.value)

        // The Activity hands the request to the system dialog and consumes the pending slot; the screen under test
        // has no effect of its own, so the test plays that half of the Activity by hand.
        viewModel.onPermissionRequestDispatched()
        // The dialog came back without the grant - permanently, which is how Android answers every ask after this one.
        viewModel.onPermissionRequestSettled(PermissionPurpose.WIFI_SCAN)
        compose.waitUntil(20_000) { !viewModel.state.value.nearbyScanning }

        assertNull("the answered ask is not left queued behind the press", viewModel.permissionsToRequest.value)
        compose.onNodeWithText("will not share a Wi-Fi scan", substring = true).performScrollTo().assertIsDisplayed()
    }

    /**
     * A Wi-Fi service that answers the ask for a scan the way the phone this defect was measured on answered it: a
     * `SecurityException` naming the location permission the app did not hold. Robolectric's own shadow returns a bare
     * `false`, which is a refusal with the reason left out, and the reason is what the sentence on screen is worded
     * from. Two things make this shadow stand on its own instead of extending `ShadowWifiManager`: it needs none of
     * that shadow's cached state, and the vintage engine resolves this method's `@Config` while discovering, in a
     * loader that has the platform's stub jar in front of it - a jar that stripped the `@hide` type Robolectric's own
     * shadow names in one of its `startScan` overloads. Subclassing it there is a `NoClassDefFoundError` for the whole
     * suite, before a single test runs.
     */
    @Implements(WifiManager::class)
    class LocationRefusingWifiManager {
        @Implementation
        protected fun startScan(): Boolean = throw SecurityException("UID 10308 has no location permission")
    }
}
