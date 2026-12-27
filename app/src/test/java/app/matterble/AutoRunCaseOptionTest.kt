package app.matterble

import android.app.Application
import android.content.Intent
import androidx.test.core.app.ApplicationProvider
import app.matterble.protocol.cluster.NetworkTarget
import app.matterble.protocol.thread.ThreadDatasetInput
import app.matterble.ui.AutoRunRequest
import app.matterble.ui.MatterViewModel
import app.matterble.ui.NetworkType
import app.matterble.ui.UiState
import app.matterble.ui.autoRunRequestOf
import app.matterble.ui.ignoredCaseOptionNoticeOf
import app.matterble.ui.provisionRequestOf
import app.matterble.wifi.WifiSecurityType
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * The two CASE options drive mode can ask for. What a scripted run is for is a bench with no finger on it, so the
 * pair is tested the way the rest of drive mode is: the extra name is the contract and is written out here rather
 * than imported, the value has to arrive in the request the run builds rather than only in the log, and a run that
 * plans no commit has to say in its own trail that it dropped what it was handed.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class AutoRunCaseOptionTest {

    private val app: Application
        get() = ApplicationProvider.getApplicationContext()

    @Test
    fun `both CASE options default to the reference's own answer`() {
        val request = autoRunRequestOf(Intent().putExtra(EXTRA_QR_NAME, PAIRING_CODE))
        assertNotNull(request)
        assertFalse("a run nobody armed must not tolerate a missing CASE", request!!.tolerateNoCase)
        assertFalse("a run nobody armed must not re-ask the handshake", request.probeCaseVariants)
    }

    @Test
    fun `the launch reads both CASE options out of its extras`() {
        val request = autoRunRequestOf(
            Intent()
                .putExtra(EXTRA_QR_NAME, PAIRING_CODE)
                .putExtra("tolerate_no_case", true)
                .putExtra("probe_case_variants", true)
                .putExtra("hidden", true),
        )!!
        assertTrue(request.tolerateNoCase)
        assertTrue(request.probeCaseVariants)
        assertTrue("a declared-hidden SSID must reach the run, which is where the scan warning is gated", request.hiddenSsid)
    }

    /** The wiring's whole point: an extra that stops at the state is a line in a log and changes no wire. */
    @Test
    fun `what the launch asked for arrives in the request the run builds`() {
        val request = provisionRequestOf(
            UiState(ssid = "HomeNet", passphrase = "hunter2hunter2", tolerateNoCase = true, probeCaseVariants = true),
            passcode = PAIRING_CODE_PASSCODE,
        )
        assertTrue(request.tolerateNoCase)
        assertTrue(request.probeCaseVariants)
    }

    @Test
    fun `a Thread run's request carries the parsed dataset as its network`() {
        val dataset = ThreadDatasetInput.parse(THREAD_DATASET_HEX)
        val request = provisionRequestOf(
            UiState(networkType = NetworkType.THREAD, threadDataset = dataset),
            passcode = PAIRING_CODE_PASSCODE,
        )
        val network = request.network
        assertTrue("a Thread run must ask for the Thread network, got $network", network is NetworkTarget.Thread)
        val thread = network as NetworkTarget.Thread
        assertEquals(dataset.networkName, thread.dataset.networkName)
        assertTrue("the dataset must travel byte for byte", thread.dataset.tlv.contentEquals(dataset.tlv))
    }

    @Test
    fun `the switches survive the exit into the next device`() {
        val viewModel = MatterViewModel(app)
        viewModel.onSsidChanged("HomeNet")
        viewModel.onPassphraseChanged("hunter2hunter2")
        viewModel.toggleTolerateNoCase(true)
        viewModel.toggleProbeCaseVariants(true)

        // The diagnostic options survive the exit on purpose: the loop they exist for is running the same device
        // again with one switch changed, and an exit that resets them sends that loop back through drive mode.
        viewModel.provisionAnotherDevice()
        assertTrue(
            "an exit that dropped the switch would make the bench re-arm it through the harness every time",
            viewModel.state.value.tolerateNoCase,
        )
        assertTrue(viewModel.state.value.probeCaseVariants)
    }

    @Test
    fun `the give-up drops one CASE option and names the option and the reason`() {
        assertEquals(
            "drive mode: --ez tolerate_no_case true asks about a commit, and --ez expire true plans none, " +
                "so it was dropped",
            ignoredCaseOptionNoticeOf(autoRun(expireFailsafeNow = true, tolerateNoCase = true)),
        )
        assertEquals(
            "drive mode: --ez probe_case_variants true asks about a commit, and --ez expire true plans none, " +
                "so it was dropped",
            ignoredCaseOptionNoticeOf(autoRun(expireFailsafeNow = true, probeCaseVariants = true)),
        )
    }

    @Test
    fun `the give-up drops both CASE options in one line`() {
        assertEquals(
            "drive mode: --ez tolerate_no_case true and --ez probe_case_variants true ask about a commit, " +
                "and --ez expire true plans none, so both were dropped",
            ignoredCaseOptionNoticeOf(
                autoRun(expireFailsafeNow = true, tolerateNoCase = true, probeCaseVariants = true),
            ),
        )
    }

    /** Nothing was asked in vain in either of these, so the trail stays clean rather than explaining itself. */
    @Test
    fun `a run that plans a commit drops nothing, and a run that asked for nothing explains nothing`() {
        // A commit is planned, so the options stand.
        assertNull(ignoredCaseOptionNoticeOf(autoRun(tolerateNoCase = true, probeCaseVariants = true)))
        // The give-up asked for neither, so there is nothing to report.
        assertNull(ignoredCaseOptionNoticeOf(autoRun(expireFailsafeNow = true)))
        assertNull(ignoredCaseOptionNoticeOf(autoRun()))
    }

    /** A drive-mode request with the forms' answers filled in, so a test can name only the options it is about. */
    private fun autoRun(
        expireFailsafeNow: Boolean = false,
        tolerateNoCase: Boolean = false,
        probeCaseVariants: Boolean = false,
        hiddenSsid: Boolean = false,
    ) = AutoRunRequest(
        pairingCode = PAIRING_CODE,
        ssid = "HomeNet",
        passphrase = "hunter2hunter2",
        security = WifiSecurityType.WPA,
        sendCommissioningComplete = true,
        expireFailsafeNow = expireFailsafeNow,
        tolerateNoCase = tolerateNoCase,
        probeCaseVariants = probeCaseVariants,
        hiddenSsid = hiddenSsid,
        location = 0,
        discoverTimeoutMs = 30_000,
    )

    private companion object {
        /** The extra's wire name, spelled out here because the constant is private to the file under test. */
        const val EXTRA_QR_NAME = "qr"
        const val PAIRING_CODE = "MT:Y.kqYBEJ1zvO2W0oJk100"
        const val PAIRING_CODE_PASSCODE = 40264478

        /** connectedhomeip's `kValidExampleDataset`: the bytes a Thread run stages and joins by. */
        const val THREAD_DATASET_HEX =
            "0e080000000000000001000300000f350407fff800020839758ec8144b07fb0708fdf1f1add0797dc0" +
                "0510f366cec7a446bab978d90d27abe38f23030f4f70656e5468726561642d35393338" +
                "0102593804103ca67c969efb0d0c74a4d8ee923b576c0c0402a0f7f8"
    }
}
