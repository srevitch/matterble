package app.matterble

import android.app.Application
import androidx.compose.ui.test.hasContentDescription
import androidx.compose.ui.test.hasText
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.test.core.app.ApplicationProvider
import app.matterble.fabric.HandoffRecordView
import app.matterble.fabric.StoredFabric
import app.matterble.ui.CommissioningScreen
import app.matterble.ui.CommissioningStep
import app.matterble.ui.EndingRing
import app.matterble.ui.FinishState
import app.matterble.ui.LogKind
import app.matterble.ui.MatterViewModel
import app.matterble.ui.RingTone
import app.matterble.ui.RunProgress
import app.matterble.ui.SuccessInfo
import app.matterble.ui.UiState
import app.matterble.ui.UiStep
import app.matterble.ui.endingOwesAction
import app.matterble.ui.endingRingOf
import app.matterble.ui.ringTone
import app.matterble.ui.plannedStepsOf
import java.util.EnumSet
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * The run's screen as it is drawn: the step it is on, the steps it has finished, the figure that is one number stated
 * two ways, and the ending the run arrives at — all of it in one composition, because it is one screen now.
 *
 * Drawn rather than asserted against the state for the reason the Wi-Fi form is: the state carries a step and the
 * screen is what turns one into a sentence. Two statements belong to this file above the others, because they are the
 * two the merge could silently break — that an ending is named and not scored, and that the ring gives its place to
 * the rows only where the ending still owes a press.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class CommissioningScreenTest {

    @get:Rule
    val compose = createComposeRule()

    /**
     * Renders the live screen over the real ViewModel: a run that has closed out [completed], is standing on
     * [current], and has ended only when [finished] — which is the state's own ending, [success], and not a figure
     * in the ring, since it is the run's outcome that turns the ring's last step behind it.
     */
    private fun showRun(
        commitPlanned: Boolean,
        current: CommissioningStep,
        completed: Set<CommissioningStep>,
        finished: Boolean = false,
        error: String? = null,
        provisioning: Boolean = true,
        success: SuccessInfo? = null,
        removedFabricHex: String? = null,
        fabrics: List<StoredFabric> = emptyList(),
        fabricsOnDevice: Int? = null,
        handoff: HandoffRecordView? = null,
    ): MatterViewModel {
        val viewModel = MatterViewModel(ApplicationProvider.getApplicationContext<Application>())
        compose.setContent {
            val state by viewModel.state.collectAsState()
            CommissioningScreen(
                state = state.copy(
                    provisioning = provisioning,
                    progress = RunProgress(
                        planned = plannedStepsOf(commitPlanned, handoffPlanned = false),
                        completed = completed,
                        current = current,
                        finished = finished,
                    ),
                    error = error,
                    success = success,
                    removedFabricHex = removedFabricHex,
                    fabrics = fabrics,
                    fabricsOnDevice = fabricsOnDevice,
                    handoff = handoff,
                ),
                viewModel = viewModel,
            )
        }
        return viewModel
    }

    /** Every step a committing run plans, up to and including [lastClosed]; the run stands on the one after it. */
    private val committedPlan = listOf(
        CommissioningStep.CONNECTING,
        CommissioningStep.SECURE_CHANNEL,
        CommissioningStep.READING_DEVICE,
        CommissioningStep.OPENING_TRANSACTION,
        CommissioningStep.SETTING_REGION,
        CommissioningStep.SCANNING_NETWORKS,
        CommissioningStep.SENDING_CREDENTIALS,
        CommissioningStep.JOINING_NETWORK,
        CommissioningStep.INSTALLING_FABRIC,
        CommissioningStep.COMMITTING,
        CommissioningStep.OPENING_WINDOW,
    )

    private fun closedUpTo(step: CommissioningStep): Set<CommissioningStep> =
        EnumSet.copyOf(committedPlan.subList(0, committedPlan.indexOf(step)))

    @Test
    fun `the run is stated as a step and a count of steps`() {
        showRun(
            commitPlanned = true,
            current = CommissioningStep.JOINING_NETWORK,
            completed = closedUpTo(CommissioningStep.JOINING_NETWORK),
        )

        compose.onNodeWithText("Joining your network — this can take a minute").assertIsDisplayed()
        compose.onNodeWithText("7 of 11 steps done").assertIsDisplayed()
    }

    /**
     * The figure is drawn, not only written. The ring is what a run is read off while it is on the wire, so it has to
     * carry the statement the line underneath makes and hold its own number in the middle: a bar with no figure in it
     * would leave every other test here green while the screen said nothing about how far the run had come.
     */
    @Test
    fun `how far the run has come is drawn as a ring that states its own value`() {
        showRun(
            commitPlanned = true,
            current = CommissioningStep.JOINING_NETWORK,
            completed = closedUpTo(CommissioningStep.JOINING_NETWORK),
        )

        compose.onNode(hasContentDescription("7 of 11 steps done")).assertIsDisplayed()
        compose.onNodeWithText("64%").assertIsDisplayed()
    }

    @Test
    fun `a run that never planned a commit is counted against its own shorter plan`() {
        showRun(
            commitPlanned = false,
            current = CommissioningStep.JOINING_NETWORK,
            completed = closedUpTo(CommissioningStep.JOINING_NETWORK),
        )

        compose.onNodeWithText("7 of 8 steps done").assertIsDisplayed()
    }

    @Test
    fun `what the run puts on the trail stays off the screen`() {
        val viewModel = showRun(
            commitPlanned = true,
            current = CommissioningStep.READING_DEVICE,
            completed = EnumSet.of(CommissioningStep.CONNECTING),
        )
        viewModel.trail("the device's PAKE parameters: 1000 iterations, salt 00 01", LogKind.INFO)

        compose.onNode(hasText("the device's PAKE parameters", substring = true)).assertDoesNotExist()
    }

    @Test
    fun `a failed run keeps the step it stopped on beside the failure`() {
        showRun(
            commitPlanned = true,
            current = CommissioningStep.SENDING_CREDENTIALS,
            completed = closedUpTo(CommissioningStep.SENDING_CREDENTIALS),
            provisioning = false,
            error = "The device refused the credentials it was given.",
        )

        // The ring is the largest thing on the screen, so on a short one the failure is reached by scrolling rather
        // than met at a glance — which is what the screen scrolls for. The claim here is that all three statements
        // are on it and reachable: the step the run stopped on, the count it stopped at, and the run's own sentence.
        compose.onNodeWithText("Sending the credentials for your network").performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("6 of 11 steps done").performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("The device refused the credentials it was given.").performScrollTo().assertIsDisplayed()
    }

    /**
     * The credential that just failed is one press away. A card that offers only *Retry* sends the same passphrase
     * down the same wire, which is what the audit watched happen twice in a row; a failure at the network steps has
     * to carry the form that holds it.
     */
    @Test
    fun `a failure at the network steps carries the network form`() {
        val viewModel = showRun(
            commitPlanned = true,
            current = CommissioningStep.JOINING_NETWORK,
            completed = closedUpTo(CommissioningStep.JOINING_NETWORK),
            provisioning = false,
            error = "The device joined a network that is not this one.",
        )

        compose.onNodeWithText("Change the network").performScrollTo().performClick()

        assertEquals(UiStep.WIFI, viewModel.state.value.step)
    }

    /** A failure about the wire or the secure channel says nothing about the credential, so it offers no form. */
    @Test
    fun `a failure before the network steps does not`() {
        showRun(
            commitPlanned = true,
            current = CommissioningStep.SECURE_CHANNEL,
            completed = EnumSet.of(CommissioningStep.CONNECTING),
            provisioning = false,
            error = "The secure channel closed before the handshake finished.",
        )

        compose.onNodeWithText("Change the network").assertDoesNotExist()
    }

    /**
     * The figure is the work behind the run. A run that has opened nothing but a link has finished nothing, and the
     * screen has to say so rather than start its ring one step in because a step was named.
     */
    @Test
    fun `the figure is nothing while the first step is under way`() {
        showRun(
            commitPlanned = true,
            current = CommissioningStep.CONNECTING,
            completed = emptySet(),
        )

        compose.onNodeWithText("Connecting to the device over Bluetooth").assertIsDisplayed()
        compose.onNodeWithText("0 of 11 steps done").assertIsDisplayed()
        compose.onNodeWithText("0%").assertIsDisplayed()
    }

    /** Standing on the last step of the plan is one step short of the whole bar… */
    @Test
    fun `the last step under way leaves the ring one step short`() {
        showRun(
            commitPlanned = true,
            current = CommissioningStep.OPENING_WINDOW,
            completed = closedUpTo(CommissioningStep.OPENING_WINDOW),
        )

        compose.onNodeWithText("10 of 11 steps done").assertIsDisplayed()
        compose.onNodeWithText("91%").assertIsDisplayed()
    }

    // -------------------------------------------------------------------- the ending, on the same screen

    /**
     * …and the run ending retires the ring's digits for the ending's name. A percentage says what a run will do
     * further, which after an ending is nothing; the state's own name is what the person has to act on, and it is the
     * one line of the ending that is read out loud.
     */
    @Test
    fun `an ended run is named rather than scored`() {
        showRun(
            commitPlanned = true,
            current = CommissioningStep.OPENING_WINDOW,
            completed = closedUpTo(CommissioningStep.OPENING_WINDOW),
            provisioning = false,
            finished = true,
            success = successInfo(),
            removedFabricHex = "0x0000000000001234",
            fabricsOnDevice = 1,
        )

        compose.onNodeWithText("Committed and cleaned up").performScrollTo().assertIsDisplayed()
        compose.onNode(hasContentDescription("11 of 11 steps done")).assertIsDisplayed()
        compose.onNodeWithText("100%").assertDoesNotExist()
    }

    /**
     * The ending that still owes something — here a fabric this phone holds and a device that can be handed on —
     * gives the ring's space to the rows, because a pairing code or a removal control behind a disclosure is a press
     * the person has to remember rather than see. The ring's own figure is gone from this screen on purpose: the
     * state's name says what happened and the rows say what is owed, and the fold belongs to both of those before it
     * belongs to a circle.
     */
    @Test
    fun `an ending that owes a press gives the ring's place to the rows`() {
        showRun(
            commitPlanned = true,
            current = CommissioningStep.OPENING_WINDOW,
            completed = closedUpTo(CommissioningStep.OPENING_WINDOW),
            provisioning = false,
            finished = true,
            success = successInfo(),
            fabricsOnDevice = 2,
            fabrics = listOf(keptFabric()),
        )

        compose.onNodeWithText("Committed, second fabric in — removal owed").performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("Remove the temporary fabric").performScrollTo().assertExists()
        compose.onNode(hasContentDescription("11 of 11 steps done")).assertDoesNotExist()
        compose.onNodeWithText("What this run left behind").assertDoesNotExist()
    }

    /**
     * The ending that owes nothing puts its details one press deep and keeps the completion where the ring was. This
     * is the trade this screen makes: the rows are the run's own record, and a run that took its fabric back has
     * nothing left for a person to do with them right now.
     */
    @Test
    fun `an ending that owes nothing keeps the record behind one press`() {
        showRun(
            commitPlanned = true,
            current = CommissioningStep.OPENING_WINDOW,
            completed = closedUpTo(CommissioningStep.OPENING_WINDOW),
            provisioning = false,
            finished = true,
            success = successInfo(),
            removedFabricHex = "0x0000000000001234",
            fabricsOnDevice = 1,
        )

        compose.onNodeWithText("What this run left behind").performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("Joined network", substring = true).assertDoesNotExist()

        compose.onNodeWithText("What this run left behind").performScrollTo().performClick()

        compose.onNodeWithText("Joined network", substring = true).performScrollTo().assertExists()
    }

    /**
     * The whole table, in one place. Which endings keep their details behind a press, which shape the ring takes, and
     * what colour it is painted for are three rules over the same nine states, and a rule stated nine times across a
     * layout drifts state by state as the wording of a screen changes; the rows that would go unnoticed are a
     * committed ending losing its sticker to a disclosure, and a staged ending being dressed as a success.
     */
    @Test
    fun `every ending is on one side of each of the three lines this screen draws`() {
        val table = mapOf(
            FinishState.COMMITTED_WINDOW_OPEN to Triple(true, EndingRing.DONE, RingTone.SUCCESS),
            FinishState.COMMITTED_WINDOW_LAPSED to Triple(true, EndingRing.DONE, RingTone.SUCCESS),
            FinishState.COMMITTED_NO_WINDOW to Triple(true, EndingRing.DONE, RingTone.SUCCESS),
            FinishState.REMOVAL_OWED to Triple(true, EndingRing.DONE, RingTone.SUCCESS),
            FinishState.COMMITTED_WITHOUT_KEYS to Triple(true, EndingRing.DONE, RingTone.SUCCESS),
            FinishState.CLEANED_UP to Triple(false, EndingRing.DONE, RingTone.SUCCESS),
            FinishState.STAGED_AND_HELD to Triple(false, EndingRing.DONE, RingTone.RESTING),
            FinishState.STAGED_AND_GIVEN_UP to Triple(false, EndingRing.DONE, RingTone.RESTING),
            // Ended, and the device kept the transaction armed: the dash, not the check, and no green either.
            FinishState.STAGED_CLOSE_REFUSED to Triple(false, EndingRing.BLOCKED, RingTone.RESTING),
        )

        table.forEach { (state, expected) ->
            val fixture = fixtureFor(state)
            assertEquals("$state owes a press on this screen", expected.first, endingOwesAction(fixture))
            assertEquals("$state is drawn as this", expected.second, endingRingOf(fixture))
            assertEquals("$state is painted for this", expected.third, ringTone(fixture))
        }
    }

    /**
     * The readings that are not endings. A run on the wire and a run that halted on a fault share the arc's shape and
     * not its colour, which is the whole reason the tone is a second axis over [EndingRing] rather than a tenth case
     * inside it. An ending outranks the failure sentence beside it — a run that committed the device and then failed
     * to give its own fabric back leaves a device that works behind it — and a record this phone never watched is
     * neither a success nor a fault, because no answer on it belongs to a run of this phone's.
     */
    @Test
    fun `a run moving, a run halted, and a record with no run behind it are three different tones`() {
        assertEquals(RingTone.RUNNING, ringTone(UiState(provisioning = true)))
        assertEquals(RingTone.FAULT, ringTone(UiState(provisioning = false, error = "the device refused the join")))
        assertEquals(RingTone.RESTING, ringTone(UiState(provisioning = false)))
        assertEquals(
            "an ending is the louder fact than the notice underneath it",
            RingTone.SUCCESS,
            ringTone(fixtureFor(FinishState.CLEANED_UP).copy(error = "Stage C: the device did not answer the removal")),
        )
    }

    /** One state, built so [UiState.finishState] falls to the row named — the derivation, not a stubbed answer. */
    private fun fixtureFor(state: FinishState): UiState = when (state) {
        FinishState.CLEANED_UP -> UiState(
            success = successInfo(), removedFabricHex = "0x1234", fabricsOnDevice = 1,
        )
        FinishState.REMOVAL_OWED -> UiState(
            success = successInfo(), fabrics = listOf(keptFabric()), fabricsOnDevice = 2,
        )
        FinishState.COMMITTED_WITHOUT_KEYS -> UiState(success = successInfo())
        FinishState.COMMITTED_WINDOW_OPEN -> UiState(
            success = successInfo(), fabrics = listOf(keptFabric()), fabricsOnDevice = 1,
            handoff = record(windowExpiresAt = EPOCH + 600), nowEpochSeconds = EPOCH,
        )
        FinishState.COMMITTED_WINDOW_LAPSED -> UiState(
            success = successInfo(), fabrics = listOf(keptFabric()), fabricsOnDevice = 1,
            handoff = record(windowExpiresAt = EPOCH - 600), nowEpochSeconds = EPOCH,
        )
        FinishState.COMMITTED_NO_WINDOW -> UiState(
            success = successInfo(), fabrics = listOf(keptFabric()), fabricsOnDevice = 1,
        )
        FinishState.STAGED_AND_HELD -> UiState(success = SuccessInfo(networkName = SSID, completedCommissioning = false, deviceSawNetworks = 1, storedNetworks = 0, failSafeSecondsHeld = 60))
        FinishState.STAGED_AND_GIVEN_UP -> UiState(success = SuccessInfo(networkName = SSID, completedCommissioning = false, deviceSawNetworks = 1, storedNetworks = 0))
        FinishState.STAGED_CLOSE_REFUSED -> UiState(success = SuccessInfo(networkName = SSID, completedCommissioning = false, deviceSawNetworks = 1, storedNetworks = 0, failSafeSecondsHeld = 60, failSafeCloseAccepted = false))
    }

    private fun successInfo() = SuccessInfo(
        networkName = SSID,
        completedCommissioning = true,
        deviceSawNetworks = 2,
        storedNetworks = 1,
        deviceAddresses = listOf("172.16.0.245"),
        reachableAddress = "172.16.0.245",
        deviceFabricCount = 1,
        installedFabricId = 0x1234L,
    )

    private fun keptFabric() = StoredFabric(
        fabricId = 0x1234L,
        deviceAddress = "172.16.0.245",
        devicePort = 5540,
        deviceFabricIndex = 2,
        createdAtEpochSeconds = EPOCH,
        blob = "blob",
    )

    private fun record(windowExpiresAt: Long): HandoffRecordView = HandoffRecordView.parse(
        """
        {
          "mode": "enhanced",
          "address": "172.16.0.245",
          "port": 5540,
          "passcode": 24389112,
          "discriminator": 2589,
          "vendorId": 65521,
          "productId": 32768,
          "windowExpiresAt": $windowExpiresAt,
          "iterations": 1000,
          "salt": "c2FsdA==",
          "qrCode": "MT:-24J0M.915RQOE2MJ00",
          "manualCode": "642488148865521327690",
          "fabricIndex": 2,
          "supportedFabrics": 5,
          "commissionedFabrics": 1,
          "clusterRevision": 1,
          "windowOpen": ${windowExpiresAt > EPOCH}
        }
        """.trimIndent(),
    )

    private companion object {
        const val SSID = "VISIONNET-INFRA"
        const val EPOCH = 1_800_000_000L
    }
}
