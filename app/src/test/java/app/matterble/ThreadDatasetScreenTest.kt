package app.matterble

import android.app.Application
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.performScrollTo
import androidx.test.core.app.ApplicationProvider
import app.matterble.ui.MatterViewModel
import app.matterble.ui.NetworkType
import app.matterble.ui.WifiScreen
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * The Thread half of the network step, drawn: the chip row chooses it, the dataset field takes the paste, and the
 * summary under the field is the dataset's own fields read back off the parse - so what the run would send is what
 * the screen shows before the press, and a paste that is not a dataset is refused beside the field rather than held
 * for the submit. The screen is the witness here for the same reason the Wi-Fi form's is: the ViewModel answers with
 * a dataset or a reason, and the screen is what turns those into something a person reads.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class ThreadDatasetScreenTest {

    @get:Rule
    val compose = createComposeRule()

    /** Renders the live form over the Thread choice, exactly as [app.matterble.ui.RootScreen] does. */
    private fun showThreadForm(): MatterViewModel {
        val viewModel = MatterViewModel(ApplicationProvider.getApplicationContext<Application>())
        viewModel.onNetworkTypeChanged(NetworkType.THREAD)
        compose.setContent {
            val state by viewModel.state.collectAsState()
            WifiScreen(state = state, viewModel = viewModel)
        }
        return viewModel
    }

    private fun read(text: String, substring: Boolean = false) =
        compose.onNode(hasText(text, substring = substring)).performScrollTo().assertIsDisplayed()

    /** connectedhomeip's `kValidExampleDataset`: a dataset that parses, with channel 15 and name OpenThread-5938. */
    private val sdkHex =
        "0e080000000000000001000300000f350407fff800020839758ec8144b07fb0708fdf1f1add0797dc0" +
            "0510f366cec7a446bab978d90d27abe38f23030f4f70656e5468726561642d35393338" +
            "0102593804103ca67c969efb0d0c74a4d8ee923b576c0c0402a0f7f8"

    @Test
    fun `choosing Thread draws the dataset field and its ask`() {
        showThreadForm()

        // The field's label is the proof the Thread section drew at all - it exists only on this side of the
        // chip row. (The placeholder is not asserted: Material3 draws it without giving it a semantics node
        // to match, so a test that read for it would be testing the toolkit, not this screen.)
        read("Thread operational dataset")
        // The chip row is the choice, and the Thread chip is the one standing up.
        read("Thread")
    }

    @Test
    fun `a dataset that parses is read back as the network it names`() {
        val viewModel = showThreadForm()

        viewModel.onThreadDatasetChanged(sdkHex)

        // The summary quotes the dataset's own fields; the network name is the part a person recognises.
        read("OpenThread-5938", substring = true)
        read("channel 15", substring = true)
    }

    @Test
    fun `a paste that is not a dataset is refused beside the field`() {
        val viewModel = showThreadForm()

        viewModel.onThreadDatasetChanged("not-a-dataset")

        read("this is neither the hex nor the base64 a border router exports")
    }

    @Test
    fun `the dataset the chip-tool guide prints from an OTBR is accepted, channel and all`() {
        val viewModel = showThreadForm()

        // The real OTBR export: a channel mask but no channel TLV, so the summary names no channel and the
        // field carries the note that says what that means.
        viewModel.onThreadDatasetChanged(OTBR_GUIDE_HEX)

        read("OpenThread-e49c", substring = true)
        read("This dataset names no channel", substring = true)
    }

    private companion object {
        /** `ot-ctl dataset active -x` from the chip-tool guide: channel mask, no channel TLV. */
        const val OTBR_GUIDE_HEX =
            "0e08000000000001000035060004001fffe002084fe76e9a8b5edaf50708fde46f999f0698e2" +
                "0510d47f5027a414ffeebaefa92285cc84fa030f4f70656e5468726561642d65343963" +
                "0102e49c0410b92f8c7fbb4f9f3e08492ee3915fbd2f0c0402a0fff8"
    }
}