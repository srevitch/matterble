package app.matterble

import android.app.Application
import android.content.Context
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsOff
import androidx.compose.ui.test.assertIsOn
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.test.core.app.ApplicationProvider
import app.matterble.handoff.HomeAssistantStore
import app.matterble.protocol.ble.MatterAdvertisement
import app.matterble.ui.CommissioningStep
import app.matterble.ui.MatterViewModel
import app.matterble.ui.WifiScreen
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * The hand-off checkbox as the run's own form draws it and answers it.
 *
 * The answer is one run's. It opens on the pairing this phone holds, because pairing with a server was already the
 * decision to hand devices to it; a press changes it for this session and for nothing else; and the steps the run
 * intends to walk are planned from the same reading the box is drawn against, so the screen and the run cannot give
 * two answers to one question. The failure this shape retires is a bench run that unticked the box once and then lost
 * every device it commissioned afterwards, because the untick was a written setting rather than an answer.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class WifiScreenHandoffTest {

    @get:Rule
    val compose = createComposeRule()

    private val app: Application
        get() = ApplicationProvider.getApplicationContext()

    private val checkboxLabel = "Hand off to Home Assistant"

    /** Renders the live form, exactly as [app.matterble.ui.RootScreen] does, over stores that start empty. */
    private fun showForm(): MatterViewModel {
        val viewModel = MatterViewModel(app)
        compose.setContent {
            val state by viewModel.state.collectAsState()
            WifiScreen(state = state, viewModel = viewModel)
        }
        return viewModel
    }

    /** Names a server through the form's own path; an empty [token] is an address with nothing behind it. */
    private fun configureServer(viewModel: MatterViewModel, token: String = "") {
        viewModel.onHandoffUrlChanged("http://ha.home:8123")
        viewModel.onHandoffTokenChanged(token)
        viewModel.saveHandoffSettings()
    }

    /** The row's checkbox: [label] is spoken by the control, so the box and the word are the one node. */
    private fun checkbox() = compose.onNodeWithText(checkboxLabel)

    /** The box as a press reaches it: below the fold on a phone-sized viewport, so it is scrolled to first. */
    private fun pressCheckbox() = checkbox().performScrollTo().performClick()

    /**
     * Fills the form as far as a run can start and starts it, leaving the screen's answer as it stands. The beacon and
     * the code name one device rather than two that happen to be on screen together: what this run is about is the
     * hand-off it plans, and a pairing code stopped by the advertisement beside it is a different test's subject.
     */
    private fun startRun(viewModel: MatterViewModel) {
        viewModel.selectDevice(
            MatterAdvertisement(
                address = "54:60:09:5A:B4:C0",
                rssiDbm = -58,
                longDiscriminator = 3663,
                vendorId = 0x109B,
                productId = 0x1011,
                name = null,
            ),
        )
        viewModel.onSetupCodeChanged("MT:WY1B40QV17NX1F0OI00")
        viewModel.submitSetupCode()
        viewModel.onSsidChanged("Lab")
        viewModel.onPassphraseChanged("hunter2hunter2")
        viewModel.onCountryChanged("de")
        viewModel.startProvisioning()
    }

    /** The steps the run that just started intends to walk, read from the state the screen is drawing. */
    private fun plannedStepsOf(viewModel: MatterViewModel): List<CommissioningStep> {
        val state = viewModel.state.value
        assertNotNull(
            "the press that starts a run plans it at that moment; it never started: selected=" +
                state.selected?.address + " code=" + state.setupCodeError + " form=" + state.formError,
            state.progress,
        )
        return state.progress!!.planned
    }

    @Test
    fun `with no server kept, the form asks nothing about hand-off`() {
        showForm()

        checkbox().assertDoesNotExist()
    }

    @Test
    fun `a configured server brings the checkbox with the event it would fire`() {
        val viewModel = showForm()
        configureServer(viewModel)

        checkbox().performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("Hand-offs fire the matterble_handoff event on this server")
            .performScrollTo().assertIsDisplayed()
    }

    /**
     * The tick is earned by the pairing rather than remembered from a setting: an address alone cannot pay for a
     * hand-off, so a phone holding no token opens with the box clear, and the token this same press adds ticks it
     * without anybody touching the checkbox.
     */
    @Test
    fun `the box opens where the pairing this phone holds puts it`() {
        val viewModel = showForm()
        configureServer(viewModel)

        checkbox().assertIsOff()

        configureServer(viewModel, token = "eyJhbGci")

        checkbox().performScrollTo().assertIsOn()
        assertTrue("the run reads the same reading the box is drawn from", viewModel.state.value.handsOffWhenFinished)
    }

    /**
     * The press is the answer and the answer is the run's, so it moves the box twice over and no file at all: unticked
     * it declines this run, ticked again it takes the run back, and the kept server is the same kept server it was
     * before either press. This is the press that used to write.
     */
    @Test
    fun `a press moves the box twice over and touches no file`() {
        val viewModel = showForm()
        configureServer(viewModel, token = "eyJhbGci")
        // The pairing is a fact about this phone and was written by the press above; everything from here on has to
        // leave that file exactly as it found it.
        val keptFile = kept().all

        pressCheckbox()
        checkbox().assertIsOff()
        assertFalse(
            "the press answers the run standing in front of the person",
            viewModel.state.value.handsOffWhenFinished,
        )

        pressCheckbox()
        checkbox().assertIsOn()
        assertTrue(viewModel.state.value.handsOffWhenFinished)

        assertEquals("a press that answers one run has no claim on what the phone keeps", keptFile, kept().all)
        assertFalse(
            "and it leaves no answer behind for a later build to read as a standing one",
            kept().all.containsKey("autoHandoff"),
        )
    }

    /**
     * What the box says is what the run walks: with the pairing's yes the two hand-off steps are the last two of the
     * plan, and the run started after a decline owes neither. The plan is taken at the start press and not at the
     * finish line, so a run cannot promise a hand-off on the screen and then quietly skip the steps it priced in.
     */
    @Test
    fun `the steps a run plans follow the answer that box was left on`() {
        val viewModel = showForm()
        configureServer(viewModel, token = "eyJhbGci")

        startRun(viewModel)
        assertEquals(
            "a run that hands the device over owes exactly the two hand-off steps, at the end of the run",
            listOf(CommissioningStep.HANDING_OFF, CommissioningStep.RELEASING_FABRIC),
            plannedStepsOf(viewModel).takeLast(2),
        )

        pressCheckbox()
        startRun(viewModel)
        val declined = plannedStepsOf(viewModel)
        assertFalse("the declined run plans no hand-off", declined.contains(CommissioningStep.HANDING_OFF))
        assertFalse(
            "and no fabric given back for a device it never handed over",
            declined.contains(CommissioningStep.RELEASING_FABRIC),
        )
    }

    /**
     * A decline is good for the session that gave it: the bench loop this press exists for runs the same device again,
     * so the answer has to outlive the run that answered, and a start press that re-asked it would tick the box back
     * over the person's own refusal. A restart of the app is a different session, and there the pairing answers again —
     * which is only true because the press never wrote anything.
     */
    @Test
    fun `a decline outlives its run and not the session that gave it`() {
        val viewModel = showForm()
        configureServer(viewModel, token = "eyJhbGci")

        pressCheckbox()
        startRun(viewModel)
        viewModel.provisionAnotherDevice()

        checkbox().performScrollTo().assertIsOff()
        assertFalse(
            "an exit that re-asked the question would tick the box back over a refusal",
            viewModel.state.value.handsOffWhenFinished,
        )

        assertTrue(
            "a new session holds the same pairing and therefore the same default: the press wrote nothing",
            MatterViewModel(app).state.value.handsOffWhenFinished,
        )
    }

    private fun kept() = app.getSharedPreferences(HomeAssistantStore.FILE_NAME, Context.MODE_PRIVATE)
}
