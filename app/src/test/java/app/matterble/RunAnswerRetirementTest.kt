package app.matterble

import android.app.Application
import androidx.test.core.app.ApplicationProvider
import app.matterble.ui.MatterViewModel
import app.matterble.ui.SuccessInfo
import app.matterble.ui.UiState
import app.matterble.ui.UiStep
import app.matterble.ui.keepsScreenAwake
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * What leaving a run leaves behind, and what the phone stays awake for.
 *
 * Both halves are the two failures this app has actually been audited into: a card about a run somebody walked away
 * from reappearing beside the next run's progress ring, and a screen going dark mid-run because nothing in the app said
 * the wire was still live. The retirements are reached through the ViewModel because the ViewModel is what applies them
 * on every exit, and the two of them differ by exactly one question — whose answer is being thrown away.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class RunAnswerRetirementTest {

    private val app: Application
        get() = ApplicationProvider.getApplicationContext()

    /** A phone whose last run failed on the wire, left as the screens left it: a card, a filled form, and options. */
    private fun failedRun() = UiState(
        step = UiStep.PROGRESS,
        provisioning = false,
        error = "gatt write failed (status 0x133)",
        setupCodeRaw = "MT:WY1B40QV17NX1F0OI00",
        setupCodeError = null,
        ssid = "HomeNet",
        passphrase = "hunter2hunter2",
        hiddenNetwork = true,
        country = "DE",
        formError = "the passphrase is too short",
        storeNotice = "SAVED",
        fabricNotice = "FABRIC_KEPT",
        handoffError = "the server refused the device",
        removedFabricHex = "0x0000000000000001",
        fabricsOnDevice = 2,
        removalConfirmOwed = true,
    )

    /**
     * The reported bug, stated as the state: a person who left a failed run to scan again must not be shown that run's
     * card on the way back. Retiring the device flow takes the code, the network and the card together — all three
     * belong to a device that is somebody else's problem now.
     */
    @Test
    fun `leaving a failed run retires its card, its code and the network it was given`() {
        val retired = viewModel { failedRun().retiredDeviceFlow() }

        assertNull("the failure card is the reported bug", retired.error)
        assertEquals(UiStep.SCANNING, retired.step)
        assertEquals("", retired.setupCodeRaw)
        assertEquals("", retired.ssid)
        assertEquals("", retired.passphrase)
        assertFalse(retired.hiddenNetwork)
        assertNull(retired.formError)
        assertNull(retired.storeNotice)
        assertNull(retired.fabricNotice)
        assertNull(retired.handoffError)
        assertNull(retired.removedFabricHex)
        assertNull(retired.fabricsOnDevice)
        assertFalse("a confirmation owed by a dialog that has gone is owed by nothing", retired.removalConfirmOwed)
    }

    /**
     * The same card gone without the form going with it: a network-step failure sends the person to the network fields
     * to correct what they typed, and *Retry* has to be able to send a corrected credential, not an empty form.
     */
    @Test
    fun `retiring a run's answers keeps the form the person is being sent back to correct`() {
        val kept = viewModel { failedRun().droppedRunAnswers() }

        assertNull(kept.error)
        assertEquals(UiStep.PROGRESS, kept.step)
        assertEquals("HomeNet", kept.ssid)
        assertEquals("hunter2hunter2", kept.passphrase)
        assertTrue(kept.hiddenNetwork)
        assertEquals("MT:WY1B40QV17NX1F0OI00", kept.setupCodeRaw)
        assertEquals("DE", kept.country)
    }

    @Test
    fun `the screen stays awake on a wire and not on a finish screen`() {
        assertTrue("a run on the wire", keepsScreenAwake(UiState(provisioning = true)))
        assertTrue("a fabric removal on the wire", keepsScreenAwake(UiState(fabricBusy = true)))
        assertTrue("a hand-off post on the wire", keepsScreenAwake(UiState(handoffBusy = true)))
        assertTrue("a window re-open on the wire", keepsScreenAwake(UiState(windowBusy = true)))
        assertFalse(
            "a phone on the scan list with a device picked may sleep",
            keepsScreenAwake(UiState(step = UiStep.SETUP_CODE, setupCodeRaw = "3436121")),
        )
        assertFalse(
            "a finished run's screen has nothing left to answer",
            keepsScreenAwake(
                UiState(
                    step = UiStep.PROGRESS,
                    error = null,
                    success = SuccessInfo(
                        networkName = "HomeNet", completedCommissioning = true, deviceSawNetworks = 2, storedNetworks = 1,
                    ),
                ),
            ),
        )
        assertFalse("and a failure nobody is retrying is not a wire", keepsScreenAwake(UiState(error = "it failed")))
    }

    /** Runs the receiver inside a ViewModel, which is where the two retirements live. */
    private fun <T> viewModel(block: MatterViewModel.() -> T): T = MatterViewModel(app).run(block)
}
