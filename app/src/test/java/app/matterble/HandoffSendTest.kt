package app.matterble

import android.app.Application
import androidx.test.core.app.ApplicationProvider
import app.matterble.handoff.HomeAssistantSettings
import app.matterble.handoff.HomeAssistantStore
import app.matterble.history.CommissioningHistoryEntry
import app.matterble.history.CommissioningHistoryStore
import app.matterble.ui.MatterViewModel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * The press that hands off: the history row's *Resend*, driven end to end — ViewModel, socket client, a
 * scripted Home Assistant on the loopback interface, and the file the history keeps.
 *
 * Each part has its own tests elsewhere; what could go wrong between them is that an answer reaches the screen but not
 * the row, or reaches the row and leaves the screen silent. The answer belongs to both places: it is the screen's answer
 * to the press, and afterwards it is a fact about a run that ended, which is where somebody looking back will read it.
 *
 * The exchange runs on a worker thread, as it does on a phone — a server that is not there costs a connect, not a
 * frame — so the answer is waited for rather than assumed.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class HandoffSendTest {

    private val app: Application
        get() = ApplicationProvider.getApplicationContext()

    @Before
    fun emptyTheFiles() {
        CommissioningHistoryStore.from(app).clear()
        HomeAssistantStore.from(app).write(HomeAssistantSettings())
    }

    @Test
    fun `a hand-off an automation picked up is said on the screen and written onto the row of the run it came from`() {
        withServer(FakeServer.Behaviour.FIRES_WITH_RECEIPT) { server ->
            keepServerAt(server.port)
            val viewModel = MatterViewModel(app)

            viewModel.resendHistoryHandoff(rowHoldingTheRecord())

            assertEquals("HA_FIRED", waitForHandoffAnswer(viewModel))
            assertEquals("HA_FIRED", waitForRowAnnotation().handoffCode)
        }
    }

    /**
     * Fired, unanswered: the bus took the event and nothing said back. It belongs on the row as much as a success does —
     * a history that records only the clean answers is the one that leaves a person guessing why a device was never
     * added.
     */
    @Test
    fun `a hand-off nobody answered is written onto the row as the notice it is`() {
        withServer(FakeServer.Behaviour.FIRES_WITHOUT_RECEIPT) { server ->
            keepServerAt(server.port)
            val viewModel = MatterViewModel(app)

            viewModel.resendHistoryHandoff(rowHoldingTheRecord())

            assertEquals("HA_FIRED_NO_AUTOMATION", waitForHandoffAnswer(viewModel))
            assertEquals("HA_FIRED_NO_AUTOMATION", waitForRowAnnotation().handoffCode)
        }
    }

    /** A refusal has to land on the row too: a history that remembers only the successes is a history nobody trusts. */
    @Test
    fun `a refusal is written onto the row with the server's own words`() {
        withServer(FakeServer.Behaviour.FIRES_REFUSED) { server ->
            keepServerAt(server.port)
            val viewModel = MatterViewModel(app)

            viewModel.resendHistoryHandoff(rowHoldingTheRecord())

            assertEquals("HA_REFUSED", waitForHandoffAnswer(viewModel))
            val annotated = waitForRowAnnotation()
            assertEquals("HA_REFUSED", annotated.handoffCode)
            assertTrue(
                "the server's words belong with the row: ${annotated.handoffDetail}",
                annotated.handoffDetail?.contains("nothing listens") == true,
            )
        }
    }

    /**
     * The event is fired over the socket and a socket costs a token; the press says so instead of opening a connection
     * it cannot authenticate. The address behind the notice is a port nothing listens on, so a press that stopped
     * honouring the gate would come back as *unreachable* rather than as the missing half this asserts.
     */
    @Test
    fun `a hand-off with no token says which half is missing`() {
        HomeAssistantStore.from(app).write(
            HomeAssistantSettings(serverUrl = "http://127.0.0.1:${closedLoopbackPort()}"),
        )
        val viewModel = MatterViewModel(app)

        viewModel.resendHistoryHandoff(rowHoldingTheRecord())

        assertEquals("HA_NO_TOKEN", waitForHandoffAnswer(viewModel))
    }

    /**
     * The row a build before the record was kept has a pairing code and nothing else, and a pairing code is not a
     * hand-off payload: the press says the row holds nothing to post rather than posting an empty body at a server.
     */
    @Test
    fun `a row that kept no record says so instead of posting nothing`() {
        keepServerAt(closedLoopbackPort())
        CommissioningHistoryStore.from(app).append(
            CommissioningHistoryEntry(outcomeCode = "COMMITTED_WINDOW_OPEN", ssid = "HomeNet", pairingCode = "277327766"),
        )
        val viewModel = MatterViewModel(app)

        viewModel.resendHistoryHandoff(CommissioningHistoryStore.from(app).list().single())

        assertEquals("HA_RECORD_UNKEPT", waitForHandoffAnswer(viewModel))
    }

    /** The record a finished run left, kept on the newest row — which is the row the press below it acts on. */
    private fun rowHoldingTheRecord(): CommissioningHistoryEntry {
        CommissioningHistoryStore.from(app).append(
            CommissioningHistoryEntry(
                outcomeCode = "COMMITTED_WINDOW_OPEN",
                ssid = "HomeNet",
                bleAddress = "DC:2F:2E:B1:AA:11",
                fabricIdHex = "000000000022CFD0",
                pairingCode = "277327766",
                handoffRecordText = recordText(),
            ),
        )
        return CommissioningHistoryStore.from(app).list().single()
    }

    /** A window open for another ten minutes: what a re-send is for is a record whose deadline has not passed. */
    private fun recordText(): String =
        """{"mode":"wifi","address":"172.16.4.81","port":5540,"windowExpiresAtEpochSeconds":""" +
            (System.currentTimeMillis() / 1000 + 600) + ""","windowOpen":true,"passcode":277327766}"""

    private fun keepServerAt(port: Int) {
        HomeAssistantStore.from(app).write(
            HomeAssistantSettings(serverUrl = "http://127.0.0.1:$port", accessToken = "secret-token"),
        )
    }

    /** The answer arrives on a worker thread; this is the wait, not a sleep chosen to look like one. */
    private fun waitForHandoffAnswer(viewModel: MatterViewModel): String? {
        var waited = 0L
        while (waited < WAIT_BUDGET_MS) {
            viewModel.state.value.handoffNotice?.let { return it }
            Thread.sleep(POLL_MS)
            waited += POLL_MS
        }
        return viewModel.state.value.handoffNotice
    }

    private fun waitForRowAnnotation(): CommissioningHistoryEntry {
        var waited = 0L
        while (waited < WAIT_BUDGET_MS) {
            CommissioningHistoryStore.from(app).list().single().handoffCode?.let { return storeRow() }
            Thread.sleep(POLL_MS)
            waited += POLL_MS
        }
        return storeRow()
    }

    private fun storeRow() = CommissioningHistoryStore.from(app).list().single()

    private companion object {
        const val WAIT_BUDGET_MS = 10_000L
        const val POLL_MS = 25L
    }
}
