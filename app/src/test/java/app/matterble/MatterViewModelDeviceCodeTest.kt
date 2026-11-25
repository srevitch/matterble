package app.matterble

import android.app.Application
import androidx.test.core.app.ApplicationProvider
import app.matterble.protocol.ble.MatterAdvertisement
import app.matterble.scan.CodeAgreement
import app.matterble.scan.PERMISSION_CAMERA
import app.matterble.setup.DeviceCodeEntry
import app.matterble.setup.DeviceCodeStore
import app.matterble.ui.MatterViewModel
import app.matterble.ui.QrTarget
import app.matterble.ui.UiStep
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * What the pairing-code field does with a code beyond parsing it: whether it is a code for the device that was
 * selected, whether the pair is worth keeping, and what the next visit to that device finds in the field.
 *
 * The extra check is drawn here rather than out of the parser because the parser cannot tell a code for another unit
 * from a code for this one and the beacon can, at no cost and before a PASE handshake is spent on a verifier the
 * selected device never issued. The assertions are the person's view of the same facts: a run goes ahead on a code
 * that agrees, one press refuses a code that disagrees and the next goes anyway, and the field is full when the phone
 * already knows the answer.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class MatterViewModelDeviceCodeTest {

    private val app: Application
        get() = ApplicationProvider.getApplicationContext()

    @Before
    fun emptyTheFile() {
        DeviceCodeStore.from(app).clear()
    }

    /** The device the QR payload in [CODE] names: the discriminator, vendor and product its sticker and its beacon share. */
    private fun thatDevice() = MatterAdvertisement(
        address = "EF:5F:C8:6A:1F:C3",
        rssiDbm = -60,
        longDiscriminator = 3663,
        vendorId = 0x109B,
        productId = 0x1011,
        name = "LEVD3-Switch-C916",
    )

    /** The same model with another unit's discriminator, which is what a second switch on a bench is. */
    private fun otherDevice() =
        thatDevice().copy(address = "AA:BB:CC:DD:EE:FF", longDiscriminator = 3840, name = "LEVD3-Switch-1234")

    private fun withCamera(): MatterViewModel =
        MatterViewModel(app).apply { onPermissionsResult(setOf(PERMISSION_CAMERA)) }

    @Test
    fun `a code that agrees with the selected device is kept against that device`() {
        val viewModel = MatterViewModel(app)
        viewModel.selectDevice(thatDevice())

        viewModel.onSetupCodeChanged(CODE)
        viewModel.submitSetupCode()

        assertEquals(UiStep.WIFI, viewModel.state.value.step)
        val kept = DeviceCodeStore.from(app).codeFor(thatDevice().address, thatDevice().longDiscriminator)
        assertNotNull("the pair was worth a row", kept)
        assertEquals(CODE, kept?.rawCode)
        assertEquals("which device the code was verified against is in the row too", "LEVD3-Switch-C916", kept?.deviceName)
    }

    /** The whole point of the row: the next visit to that device does not need the label. */
    @Test
    fun `selecting a device the phone knows fills the field`() {
        val first = MatterViewModel(app)
        first.selectDevice(thatDevice())
        first.onSetupCodeChanged(CODE)
        first.submitSetupCode()

        val next = MatterViewModel(app)
        next.selectDevice(thatDevice())

        val state = next.state.value
        assertEquals(UiStep.SETUP_CODE, state.step)
        assertEquals("the field is full before anybody asks", CODE, state.setupCodeRaw)
        assertNull("a field filled by the phone is not a refusal of anything", state.setupCodeError)
        assertNotNull("the screen is told where the text came from", state.keptDeviceCode)
    }

    /** A device this phone has never held a code for is answered with an empty field and no sentence about one. */
    @Test
    fun `selecting an unknown device leaves the field empty`() {
        val viewModel = MatterViewModel(app)
        viewModel.selectDevice(otherDevice())

        assertEquals("", viewModel.state.value.setupCodeRaw)
        assertNull(viewModel.state.value.keptDeviceCode)
    }

    /**
     * The camera's answer is a press on this field and goes through the same gate as a typed one, so a code read off
     * the wrong sticker meets the same check - and one read off the right one is kept by the same act as any other.
     */
    @Test
    fun `a code the camera read is kept once the device agrees with it`() {
        val viewModel = withCamera()
        viewModel.selectDevice(thatDevice())

        viewModel.openQrScanner(QrTarget.MATTER_CODE)
        viewModel.onQrDecoded(CODE)

        assertNotNull(viewModel.state.value.payload)
        assertEquals(CODE, DeviceCodeStore.from(app).codeFor(thatDevice().address, null)?.rawCode)
    }

    /**
     * A code that parsed and names another unit is not refused outright: the text may be right with the *selection*
     * wrong, and only the person standing there can say which half to fix. The first press states the disagreement and
     * the next one is the answer to it.
     */
    @Test
    fun `a code for another device is stated once and goes through on the second press`() {
        val viewModel = MatterViewModel(app)
        viewModel.selectDevice(otherDevice())

        viewModel.onSetupCodeChanged(CODE)
        viewModel.submitSetupCode()

        assertEquals("the field still holds the code", CODE, viewModel.state.value.setupCodeRaw)
        assertEquals(CodeAgreement.DISCRIMINATOR, viewModel.state.value.setupCodeDisagreement)
        assertEquals("the run has not started", UiStep.SETUP_CODE, viewModel.state.value.step)
        assertNull(DeviceCodeStore.from(app).codeFor(otherDevice().address, otherDevice().longDiscriminator))

        viewModel.submitSetupCode()
        assertEquals(UiStep.WIFI, viewModel.state.value.step)
        assertNull(viewModel.state.value.setupCodeDisagreement)
    }

    /**
     * Overriding the beacon is a person's right and is not evidence. The table answers a question about a device, so a
     * code the app was told to run over the device's own advertisement does not become that device's answer to the
     * next run - and the field does not claim it did.
     */
    @Test
    fun `a code that went through over the disagreement is not kept`() {
        val viewModel = MatterViewModel(app)
        viewModel.selectDevice(otherDevice())

        viewModel.onSetupCodeChanged(CODE)
        viewModel.submitSetupCode()
        viewModel.submitSetupCode()

        assertNull(DeviceCodeStore.from(app).codeFor(otherDevice().address, otherDevice().longDiscriminator))
        assertNull(viewModel.state.value.keptDeviceCode)
    }

    /** Retyping retires a disagreement heard about other digits. */
    @Test
    fun `editing the field retires the disagreement`() {
        val viewModel = MatterViewModel(app)
        viewModel.selectDevice(otherDevice())
        viewModel.onSetupCodeChanged(CODE)
        viewModel.submitSetupCode()
        assertEquals(CodeAgreement.DISCRIMINATOR, viewModel.state.value.setupCodeDisagreement)

        viewModel.onSetupCodeChanged(MANUAL_CODE)

        assertNull(viewModel.state.value.setupCodeDisagreement)
    }

    /**
     * A manual code names four discriminator bits rather than twelve, so the check that runs against it is the same
     * rule the scan list already filters by - and a code whose short form matches goes through unremarked.
     */
    @Test
    fun `a manual code whose short discriminator matches goes through`() {
        val viewModel = MatterViewModel(app)
        viewModel.selectDevice(thatDevice().copy(longDiscriminator = MANUAL_CODE_DISCRIMINATOR))

        viewModel.onSetupCodeChanged(MANUAL_CODE)
        viewModel.submitSetupCode()

        assertEquals(UiStep.WIFI, viewModel.state.value.step)
        assertNull(viewModel.state.value.setupCodeDisagreement)
        assertEquals(MANUAL_CODE, DeviceCodeStore.from(app).codeFor(thatDevice().address, null)?.rawCode)
    }

    /**
     * Drive mode hands the code over before it has settled on a device, so the fill must not answer a question the
     * script never asked - and the pair is still worth a row, kept in whatever order the two halves arrived in.
     */
    @Test
    fun `a code the script supplied is not overwritten, and is kept against the device found for it`() {
        DeviceCodeStore.from(app).keep(
            DeviceCodeEntry(
                deviceAddress = otherDevice().address,
                longDiscriminator = otherDevice().longDiscriminator,
                rawCode = "MT:ReadFromAnotherSticker",
            ),
        )
        val viewModel = MatterViewModel(app)
        viewModel.onSetupCodeChanged(MANUAL_CODE)
        viewModel.submitSetupCode()

        viewModel.selectDevice(otherDevice())

        assertEquals(
            "the field holds what the run was given, not what the phone remembered",
            MANUAL_CODE,
            viewModel.state.value.setupCodeRaw,
        )
        assertEquals("the code the script named replaces the one the file held", MANUAL_CODE, DeviceCodeStore.from(app).codeFor(otherDevice().address, null)?.rawCode)
    }

    private companion object {
        /** A real vendor's QR payload, the one every parse test in this project uses: discriminator 3663. */
        const val CODE = "MT:WY1B40QV17NX1F0OI00"

        /** A manual pairing code the SDK generated, checked digit and all: its short discriminator is 15. */
        const val MANUAL_CODE = "34970112332"

        /** A long discriminator whose top four bits are that code's short one. */
        val MANUAL_CODE_DISCRIMINATOR: Int = 15 shl 8
    }
}
