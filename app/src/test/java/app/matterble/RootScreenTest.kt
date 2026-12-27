package app.matterble

import android.app.Application
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.test.core.app.ApplicationProvider
import app.matterble.history.CommissioningHistoryEntry
import app.matterble.history.CommissioningHistoryStore
import app.matterble.setup.OnboardingStore
import app.matterble.ui.MainTab
import app.matterble.ui.MatterViewModel
import app.matterble.ui.RootScreen
import app.matterble.ui.SuccessInfo
import app.matterble.ui.UiState
import app.matterble.ui.UiStep
import app.matterble.ui.pressEndsSettledRun
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * The bottom bar as it is drawn and pressed. The bar is the only way into two of this app's three screens, so what is
 * checked here is that a press moves the app — a bar that redrew itself selected while the content stayed put would
 * pass every state assertion short of this one.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class RootScreenTest {

    @get:Rule
    val compose = createComposeRule()

    private val app: Application
        get() = ApplicationProvider.getApplicationContext()

    @Before
    fun emptyTheFiles() {
        CommissioningHistoryStore.from(app).clear()
    }

    /**
     * The bar belongs to a phone that has been through the introduction, so the fixture says so in the file the app
     * reads it from: on a first run the introduction stands in front of the bar, which is [SetupScreenTest]'s subject.
     */
    private fun showBar(): MatterViewModel {
        OnboardingStore.from(app).completeIntroduction()
        val viewModel = MatterViewModel(app)
        compose.setContent { RootScreen(viewModel) }
        return viewModel
    }

    @Test
    fun `the bar offers the three things it is for`() {
        showBar()

        compose.onNodeWithText("Commission").assertIsDisplayed()
        compose.onNodeWithText("Settings").assertIsDisplayed()
        compose.onNodeWithText("History").assertIsDisplayed()
        // The app opens on discovery, which is where a run starts.
        compose.onNodeWithText("Nearby Matter devices").assertIsDisplayed()
    }

    /** Pressing a tab has to change what is on screen, not merely mark the tab. */
    @Test
    fun `every press on the bar moves the app to what it is named for`() {
        val viewModel = showBar()

        compose.onNodeWithText("History").performClick()
        compose.onNodeWithText("Commissioning history").assertIsDisplayed()
        assertEquals(MainTab.HISTORY, viewModel.state.value.tab)

        compose.onNodeWithText("Settings").performClick()
        compose.onNodeWithText("Saved network").performScrollTo().assertIsDisplayed()
        assertEquals(MainTab.SETTINGS, viewModel.state.value.tab)

        compose.onNodeWithText("Commission").performClick()
        compose.onNodeWithText("Nearby Matter devices").assertIsDisplayed()
        assertEquals(MainTab.COMMISSIONING, viewModel.state.value.tab)
    }

    /**
     * A row is written when a run ends, so the list on the History tab is the file's contents and not a memory of this
     * session on the screen: the row has to be there after a tab press whether or not this process saw the run.
     */
    @Test
    fun `the history tab reads its rows out of storage`() {
        CommissioningHistoryStore.from(app).append(
            CommissioningHistoryEntry(
                outcomeCode = "COMMITTED_NO_WINDOW",
                detail = null,
                deviceName = "Pantry Sensor",
                ssid = "HomeNet",
            ),
        )
        showBar()

        compose.onNodeWithText("History").performClick()

        compose.onNodeWithText("Pantry Sensor").assertIsDisplayed()
    }

    /**
     * What a press on the Commissioning tab does to the flow. Reached through the rule rather than the screen because a
     * finished run needs a commissioned device to produce, and this is the one rule on the bar that a person would feel
     * as a loss if it went the wrong way: the tab is how you get to the next device, and it must not be how you lose
     * the run you are watching.
     */
    @Test
    fun `the commissioning tab ends a run that has ended and leaves a run on the wire alone`() {
        val scanning = UiState(step = UiStep.SCANNING, tab = MainTab.SETTINGS)
        val running = UiState(step = UiStep.PROGRESS, tab = MainTab.SETTINGS)
        // An ended run is a fact about the run and not a screen: the run and its ending are one screen now, so what
        // the tab walks away from has to be the outcome the run produced.
        val finished = UiState(
            success = SuccessInfo(networkName = "HomeNet", completedCommissioning = true, deviceSawNetworks = 2, storedNetworks = 1),
            tab = MainTab.SETTINGS,
        )
        assertFalse("a scan in mid-air is not an ended run", pressEndsSettledRun(scanning, MainTab.COMMISSIONING))
        assertFalse(
            "a run on the wire keeps its screen",
            pressEndsSettledRun(running, MainTab.COMMISSIONING),
        )
        assertTrue(
            "an ended run is left behind: the tab is how you reach the next device",
            pressEndsSettledRun(finished, MainTab.COMMISSIONING),
        )
        // The other tabs only move the bar: wherever a run has got to, a press on them keeps it.
        assertFalse(pressEndsSettledRun(finished, MainTab.HISTORY))
    }
}
