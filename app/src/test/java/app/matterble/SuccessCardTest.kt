package app.matterble

import android.app.Application
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.test.core.app.ApplicationProvider
import app.matterble.fabric.HandoffRecordView
import app.matterble.fabric.StoredFabric
import app.matterble.protocol.commission.FabricBatchRemoval
import app.matterble.protocol.credentials.FabricMaterial
import app.matterble.ui.MatterViewModel
import app.matterble.ui.NoticeSeverity
import app.matterble.protocol.net.PortAnswer
import app.matterble.ui.SuccessInfo
import app.matterble.ui.CommissioningScreen
import app.matterble.ui.UiState
import app.matterble.ui.WireNotice
import app.matterble.ui.removalNoticeOf
import app.matterble.ui.removalRows
import java.math.BigInteger
import org.junit.Rule
import org.junit.Test
import org.junit.Assert.assertEquals
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

/**
 * The finish card as it is drawn: what the state leaves behind, stated in the order it is acted on, with each
 * control's answer kept beside that control.
 *
 * Drawn rather than asserted against the state because this card's whole job is the reading. A deadline that never
 * turns into a lapse, a second control's verdict printed under the first one's, a pairing code that cannot be scanned
 * because no symbol was rendered — every one of those is a state that looks correct and a screen that says something
 * else.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class SuccessCardTest {

    @get:Rule
    val compose = createComposeRule()

    /** The card's presses go through the system clipboard, so the read is the app's clipboard, not this app's state. */
    private val app: Application
        get() = ApplicationProvider.getApplicationContext()

    @Test
    fun `a window near its deadline is stated as the time it has left and offers the press that reopens it`() {
        showCard(UiState(success = successInfo(), handoff = record(), nowEpochSeconds = EXPIRY - 60))

        compose.onNodeWithText("01:00").assertExists()
        compose.onNodeWithText("Open the window again", substring = true).assertExists()
        compose.onNodeWithText("Time left", substring = true).assertExists()
    }

    @Test
    fun `the clock stops at zero when the deadline passes and the press that reopens it stays on the row`() {
        val viewModel = showCard(UiState(success = successInfo(), handoff = record(), nowEpochSeconds = EXPIRY - 60))

        // The lapse is the device's act, so the screen has to be able to notice it without being asked: a row that
        // stayed *open* after the deadline is a claim about a minute that has already gone.
        viewModel.tickClock(EXPIRY + 5)
        compose.onNodeWithText("00:00").assertExists()

        // And it holds there rather than running up from the deadline, however long the record has stood closed. The
        // reopen press stays under it: reopening a window that lapsed unattended is what that press exists for.
        viewModel.tickClock(EXPIRY + 425)
        compose.onNodeWithText("00:00").assertExists()
        compose.onNodeWithText("Open the window again", substring = true).assertExists()
    }

    @Test
    fun `the pairing code is drawn as a symbol and the manual code is grouped for reading`() {
        showCard(UiState(success = successInfo(), handoff = record(), nowEpochSeconds = EXPIRY - 60))

        compose.onNodeWithContentDescription("Pairing code as a QR symbol").assertExists()
        compose.onNodeWithText("64248 81488 65521 32769 0").assertExists()
    }

    @Test
    fun `a code spent by Stage C takes the sticker and the window row away and leaves the record copyable`() {
        showCard(
            UiState(success = successInfo(), handoff = record(), nowEpochSeconds = EXPIRY - 60).copy(
                removedFabricHex = "0x0000000000001234",
                fabricsOnDevice = 0,
            ),
        )

        // Nothing left on the card may invite a press that cannot work: the code can create no fabric any more, so
        // the sticker goes, and the record it was drawn from stays reachable as the receipt it has become.
        compose.onNodeWithText("Pair this device", substring = true).assertDoesNotExist()
        // The window row is that code's clock, so the row goes with the sticker rather than outliving it: it would
        // otherwise stay on the screen describing a deadline nobody can hand a code to, with a press under it that
        // would open a fresh window whose code had no fabric left to mint.
        compose.onNodeWithText("Commissioning window", substring = true).assertDoesNotExist()
        compose.onNodeWithText("Time left", substring = true).assertDoesNotExist()
        compose.onNodeWithText("01:00").assertDoesNotExist()
        compose.onNodeWithText("Open the window again", substring = true).assertDoesNotExist()
        compose.onNodeWithText("Show the raw record").performScrollTo().performClick()
        compose.onNodeWithText("Copy the record").performScrollTo().assertExists()
    }

    @Test
    fun `two controls keep their own answers on the screen at once`() {
        // The one notice strip this card used to share is how a window refusal came to be printed as a removal's: two
        // actions on one device answered, and only one sentence survived.
        showCard(
            UiState(success = successInfo(), handoff = record(), nowEpochSeconds = EXPIRY - 60)
                .copy(
                    windowNotice = WireNotice("WINDOW_REFUSED", "BusyAfterOpen", NoticeSeverity.WARNING),
                    removalNotice = WireNotice("REMOVAL_REFUSED", "TABLE_FULL", NoticeSeverity.ERROR),
                ),
        )

        compose.onNodeWithText("The device refused to open a window again", substring = true).assertExists()
        compose.onNodeWithText("The device refused the removal", substring = true).assertExists()
        compose.onNodeWithText("BusyAfterOpen", substring = true).assertExists()
    }

    /**
     * The address the card headlines is the one the run reached, not the first the device enumerated. The bench unit
     * shares its host's bridges and reports them ahead of its real lease — measured naming `172.17.0.1` at the head of
     * the list with this run's fabric installed over `172.16.0.16` — and what a person reads off this screen and pastes
     * into another commissioner has to be the address that took the install.
     */
    @Test
    fun `the address the card names is the one the run reached and not the device's own first`() {
        showCard(
            UiState(
                success = successInfo().copy(
                    deviceAddresses = listOf("172.17.0.1", "172.16.0.16"),
                    reachableAddress = "172.16.0.16",
                ),
                handoff = record(),
                nowEpochSeconds = EXPIRY - 60,
            ),
        )

        compose.onNodeWithText("172.16.0.16").performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("172.17.0.1").assertDoesNotExist()
        compose.onNodeWithText("1 other address", substring = true).performScrollTo().assertExists()
    }

    /** With no address asked of the run — a device serving no GeneralDiagnostics cluster — the row says so flatly. */
    @Test
    fun `a run that learned no address says the device reported none`() {
        showCard(
            UiState(
                success = successInfo().copy(deviceAddresses = emptyList(), reachableAddress = null),
                handoff = record(),
                nowEpochSeconds = EXPIRY - 60,
            ),
        )

        compose.onNodeWithText("no address", substring = true).performScrollTo().assertExists()
        compose.onNodeWithText("172.16.0.245").assertDoesNotExist()
    }

    @Test
    fun `a removal that left the device with no fabric says it is back to uncommissioned`() {
        // The count the device gave afterwards is the only evidence of which of the two endings happened; a card that
        // always said *handed on* reports a device that is unclaimed again as one somebody kept. Each branch has to
        // say its own sentence and not the other branch's — which is why these are two tests and not two halves of
        // one: the rule under this file lets a test set the card's content exactly once.
        showCard(
            UiState(success = successInfo(), handoff = record(), nowEpochSeconds = EXPIRY - 60).copy(
                removedFabricHex = "0x0000000000001234",
                fabricsOnDevice = 0,
            ),
        )

        compose.onNodeWithText("is back to uncommissioned", substring = true).assertExists()
        compose.onNodeWithText("under the commissioner that kept it", substring = true).assertDoesNotExist()
        compose.onNodeWithText("Committed and cleaned up", substring = true).assertDoesNotExist()
    }

    @Test
    fun `a removal that left another fabric on the device says a commissioner kept it`() {
        showCard(
            UiState(success = successInfo(), handoff = record(), nowEpochSeconds = EXPIRY - 60).copy(
                removedFabricHex = "0x0000000000001234",
                fabricsOnDevice = 1,
            ),
        )

        compose.onNodeWithText("Committed and cleaned up").assertExists()
        compose.onNodeWithText("under the commissioner that kept it", substring = true).assertExists()
        compose.onNodeWithText("is back to uncommissioned", substring = true).assertDoesNotExist()
    }

    /**
     * A phone that commissioned several devices keeps records of the other fabrics after this run's own was given
     * back. Those records are not this card's fabric: a card that asks only whether the store is empty goes on
     * claiming the run still holds a fabric, prints its id as a dash, and offers a removal of a fabric it just
     * removed.
     */
    @Test
    fun `a released fabric stays released while other devices' records are kept`() {
        showCard(
            UiState(success = successInfo(), handoff = record(), nowEpochSeconds = EXPIRY - 60).copy(
                removedFabricHex = "0x0000000000001234",
                fabricsOnDevice = 1,
                fabrics = listOf(stored(0x9999L), stored(0xAAAAL)),
            ),
        )

        compose.onNodeWithText("Nothing on the device any more", substring = true).assertExists()
        compose.onNodeWithText("holds the keys", substring = true).assertDoesNotExist()
        // The press is still owed — the kept records are somebody's — but it is named for what it acts on.
        compose.onNodeWithText("Remove the kept fabrics", substring = true).performScrollTo().assertExists()
        compose.onNodeWithText("Remove the temporary fabric", substring = true).assertDoesNotExist()
    }

    @Test
    fun `a mixed receipt names every fabric it touched and says which part did not happen`() {
        val outcome = FabricBatchRemoval.Outcome(
            listOf(
                FabricBatchRemoval.GroupOutcome(
                    "fe80::2",
                    5540,
                    3,
                    2,
                    listOf(
                        recordOutcome(0x1234L, FabricBatchRemoval.Verdict.REMOVED),
                        recordOutcome(0x5678L, FabricBatchRemoval.Verdict.REFUSED),
                    ),
                ),
            ),
        )
        showCard(
            UiState(success = successInfo(), handoff = record(), nowEpochSeconds = EXPIRY - 60)
                .copy(
                    fabrics = listOf(stored(0x1234L), stored(0x5678L)),
                    removalNotice = removalNoticeOf(outcome),
                    removalRows = removalRows(outcome),
                ),
        )

        compose.onNodeWithText("0x0000000000001234 at fe80::2 — removed", substring = true).assertExists()
        compose.onNodeWithText("0x0000000000005678 at fe80::2 — refused", substring = true).assertExists()
        compose.onNodeWithText("Some fabrics came off the wire", substring = true).assertExists()
    }

    @Test
    fun `the code press needs no disclosure while the record hides behind one`() {
        showCard(UiState(success = successInfo(), handoff = record(), nowEpochSeconds = EXPIRY - 60))

        // Copy first: a press that takes something away has to be reachable with the disclosure shut, or the card
        // makes the user memorise what they meant to take. What this press hands over is the pairing code - the
        // record's own copy lives behind the disclosure, where its shape is a documented thing.
        // Stated, not necessarily visible: the card is longer than the test viewport and the scroll container owns
        // the position, so the claim tested here is that the card says it, which is what a user reads at some scroll.
        compose.onNodeWithText("Copy the pairing code").assertExists()
        compose.onNodeWithText("Where the second commissioner connects").assertDoesNotExist()

        // Below the fold on the test viewport, so the click has to be preceded by the scroll a finger would do.
        compose.onNodeWithText("Show the raw record").performScrollTo().performClick()
        compose.onNodeWithText("Hide the raw record").assertExists()
        compose.onNodeWithText("Where the second commissioner connects").assertExists()
    }

    @Test
    fun `the press under the sticker hands the scannable text to the clipboard, not this app's record`() {
        showCard(UiState(success = successInfo(), handoff = record(), nowEpochSeconds = EXPIRY - 60))

        // The point of the press is what lands on the clipboard: a commissioner's setup-code field takes the code,
        // and a pasted JSON object is a failure the receiving tool reports, not one this app can see.
        compose.onNodeWithText("Copy the pairing code").performScrollTo().performClick()

        assertEquals("MT:-24J0M.915RQOE2MJ00", app.copiedText())
        compose.onNodeWithText("Copied as the scannable text", substring = true).assertExists()
    }

    @Test
    fun `a record with nothing scannable hands the manual digits and says that is what it did`() {
        showCard(UiState(success = successInfo(), handoff = recordWithoutQr(), nowEpochSeconds = EXPIRY - 60))

        compose.onNodeWithText("Copy the pairing code").performScrollTo().performClick()

        assertEquals("642488148865521327690", app.copiedText())
        compose.onNodeWithText("Copied as the manual digits", substring = true).assertExists()
    }

    /** The card over the real ViewModel, so the clock and the controls are the live ones. */
    /**
     * The device that accepts the join command and publishes no join state leaves the run holding the command's word
     * and nothing from the device. The card used to read the typed SSID back as *Joined network* either way, which is
     * this app quoting itself as the device's answer.
     */
    @Test
    fun `a join the device never confirmed is stated as a request and not as a fact`() {
        showCard(UiState(success = successInfo().copy(joinConfirmed = false)))

        compose.onNodeWithText("never said which network it took", substring = true)
            .performScrollTo().assertExists()
        compose.onNodeWithText("Joined network", substring = true).assertDoesNotExist()
    }

    private fun showCard(initial: UiState): MatterViewModel {
        val viewModel = MatterViewModel(ApplicationProvider.getApplicationContext<Application>())
        compose.setContent {
            val state by viewModel.state.collectAsState()
            CommissioningScreen(
                state = state.copy(success = initial.success, handoff = initial.handoff, fabrics = initial.fabrics)
                    .let { it.copy(windowNotice = initial.windowNotice, removalNotice = initial.removalNotice) }
                    .let { it.copy(removalRows = initial.removalRows) }
                    .let { it.copy(removedFabricHex = initial.removedFabricHex, fabricsOnDevice = initial.fabricsOnDevice) },
                viewModel = viewModel,
            )
        }
        // The screen's own clock starts at the wall reading, so a fixture's time is stated after the composition that
        // owns the clock rather than before it.
        viewModel.tickClock(initial.nowEpochSeconds)
        // The card's own rows sit behind the ending's disclosure wherever the ending owes nothing here. This file is
        // about what the card says, so the disclosure is opened rather than every assertion rewritten around the fold;
        // the fold's own claim is asserted on the screen's side, in CommissioningScreenTest.
        if (compose.onAllNodesWithText("What this run left behind").fetchSemanticsNodes().isNotEmpty()) {
            compose.onNodeWithText("What this run left behind").performClick()
        }
        return viewModel
    }

    private fun record(): HandoffRecordView = HandoffRecordView.parse(
        """
        {
          "mode": "enhanced",
          "address": "172.16.0.245",
          "port": 5540,
          "passcode": 24389112,
          "discriminator": 2589,
          "vendorId": 65521,
          "productId": 32768,
          "windowExpiresAt": $EXPIRY,
          "iterations": 1000,
          "salt": "c2FsdA==",
          "qrCode": "MT:-24J0M.915RQOE2MJ00",
          "manualCode": "642488148865521327690",
          "fabricIndex": 2,
          "supportedFabrics": 5,
          "commissionedFabrics": 1,
          "clusterRevision": 1,
          "windowOpen": true
        }
        """.trimIndent(),
    )

    /** The same record with its scannable text taken away: the form where only the digits can leave the phone. */
    private fun recordWithoutQr(): HandoffRecordView =
        HandoffRecordView.parse(record().raw.replace(Regex("\"qrCode\"\\s*:\\s*\"[^\"]*\"\\s*,\\s*\\n"), ""))

    private fun successInfo() = SuccessInfo(
        networkName = "VISIONNET-INFRA",
        completedCommissioning = true,
        deviceSawNetworks = 2,
        storedNetworks = 1,
        deviceAddresses = listOf("172.16.0.245"),
        deviceFabricCount = 1,
        installedFabricId = 0x1234L,
        networkPort = PortAnswer.OPEN,
    )

    private fun recordOutcome(fabricId: Long, verdict: FabricBatchRemoval.Verdict) = FabricBatchRemoval.RecordOutcome(
        FabricBatchRemoval.Target(fabricId, material(fabricId)),
        verdict,
        null,
    )

    private fun stored(fabricId: Long) = StoredFabric.of(material(fabricId), "blob-$fabricId")

    private fun material(fabricId: Long) = FabricMaterial(
        fabricId = fabricId,
        rootKeyId = 0x99L,
        adminNodeId = 1L,
        deviceNodeId = 2L,
        vendorId = 65521,
        productId = 32768,
        label = "matterble-debug-0001",
        rootPrivateKey = BigInteger.ONE,
        rootCertificate = ByteArray(1),
        operationalPrivateKey = BigInteger.ONE,
        adminCertificate = ByteArray(1),
        identityProtectionKey = ByteArray(16),
        createdAtEpochSeconds = 0L,
        deviceFabricIndex = 2,
        deviceAddress = "fe80::2",
    )

    private companion object {
        const val EXPIRY = 1_800_000_000L
    }
}
