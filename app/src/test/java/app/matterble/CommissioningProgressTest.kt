package app.matterble

import app.matterble.protocol.commission.HandoffMode
import app.matterble.protocol.commission.ProvisionEvent
import app.matterble.ui.CommissioningStep
import app.matterble.ui.RunProgress
import app.matterble.ui.commissioningStepLabel
import app.matterble.ui.entering
import app.matterble.ui.finishing
import app.matterble.ui.plannedStepsOf
import app.matterble.ui.stepOf
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * What the progress screen states about a run: which events are steps, how far a run of a given shape is planned to
 * get, and how the figure moves while it does.
 *
 * The screen shows no raw messages, so this mapping is the only thing standing between a device's behaviour and the
 * sentence the user reads about it. The rows below are the ones that can be got wrong without anything failing: a
 * warning about a tolerated refusal dragging the step text backwards mid-run; the fabric install counted twice, once
 * on each of the two links it can ride; a give-up run blamed for never committing; a walk-back to the scan read as
 * the run undoing work it already did. The order replayed below is the order the protocol's own end-to-end test
 * pins, so a run that changes it fails there as well as here.
 */
class CommissioningProgressTest {

    @Test
    fun `the slowest step is named before the device answers it`() {
        assertEquals(
            "the association has to appear as a step under way, because a minute of silence on a device that is " +
                "working is otherwise indistinguishable from a run that stopped",
            CommissioningStep.JOINING_NETWORK,
            stepOf(ProvisionEvent.JoiningNetwork("Lab")),
        )
        assertEquals(
            "the answer to the association is the same step completing, not a new one",
            CommissioningStep.JOINING_NETWORK,
            stepOf(ProvisionEvent.ConnectedToNetwork("Lab")),
        )
        assertEquals(
            "a link that died mid-association is still the join step, and the run walks that back rather than " +
                "abandoning the screen",
            CommissioningStep.JOINING_NETWORK,
            stepOf(ProvisionEvent.LinkDroppedWhileJoining("HCI 0x13")),
        )
    }

    @Test
    fun `a detail about a step never moves the screen off it`() {
        assertNull(
            "which clusters a device serves is a sentence about the read the screen already named, not a step of " +
                "its own",
            stepOf(ProvisionEvent.Trace("endpoint 0 serves clusters 001D 001F")),
        )
        assertNull(
            "a tolerated refusal belongs to the step that took it; letting one move the text would have the run " +
                "lurching backwards on a device that merely answered slowly",
            stepOf(ProvisionEvent.Warning("the device refused ArmFailSafe (0x80)")),
        )
        assertNull(
            "the address the device reports is the join step's answer, and the run is still on that step",
            stepOf(ProvisionEvent.DeviceAtAddress(listOf("192.168.5.44"))),
        )
        assertNull(
            "the operational session is asked for twice by a committing run, so which step it belongs to is not a " +
                "question the event itself can answer",
            stepOf(ProvisionEvent.CaseEstablished("192.168.5.44", 5540, 0x1234)),
        )
        assertNull(
            "Stage C runs from the finish screen, so its events must not claim a step on this one",
            stepOf(ProvisionEvent.FabricRemoved(fabricIndex = 1, fabricsBefore = 2, fabricsAfter = 1, note = null)),
        )
    }

    @Test
    fun `the install is one step whichever link carries it`() {
        assertEquals(
            "attestation is read as part of installing the fabric, not as a step of its own",
            CommissioningStep.INSTALLING_FABRIC,
            stepOf(ProvisionEvent.AttestationReported("DAC verified")),
        )
        assertEquals(
            "the same step the attestation belongs to, so a run that installs over the commissioning link — the " +
                "reference's order — and one that installs after the join name the same work",
            CommissioningStep.INSTALLING_FABRIC,
            stepOf(ProvisionEvent.FabricInstalled(fabricIndex = 1, fabricId = 0x1234, vendorId = 0xFFF1, label = "x")),
        )
        val afterInstallOverBluetooth = RunProgress.starting(commitPlanned = true, handoffPlanned = false)
            .entering(CommissioningStep.INSTALLING_FABRIC)
            .entering(CommissioningStep.SCANNING_NETWORKS)
        assertFalse(
            "the install ahead of the network is a route, not a claim that the run has closed out the steps after " +
                "it: $afterInstallOverBluetooth",
            afterInstallOverBluetooth.completed.contains(CommissioningStep.JOINING_NETWORK),
        )
        assertEquals(
            "the figure counts closed steps out of the eleven this run planned, and the step the run is standing on " +
                "is not one of them: $afterInstallOverBluetooth",
            2.0 / 11.0,
            afterInstallOverBluetooth.fraction.toDouble(),
            0.001,
        )
    }

    @Test
    fun `a run that gives up is planned without a commit`() {
        val giveUp = plannedStepsOf(commitPlanned = false, handoffPlanned = false)
        assertEquals(
            "the run that ends by expiring the fail-safe stops at the join: §11.9.8.3 takes the staged network back " +
                "with that timer, so no fabric and no window are ever planned",
            CommissioningStep.JOINING_NETWORK,
            giveUp.last(),
        )
        assertEquals(
            "the committing run plans the install, the commit and the window behind it",
            listOf(
                CommissioningStep.INSTALLING_FABRIC,
                CommissioningStep.COMMITTING,
                CommissioningStep.OPENING_WINDOW,
            ),
            plannedStepsOf(commitPlanned = true, handoffPlanned = false).takeLast(3),
        )
        assertNull(
            "the stage-and-hold choice is the run saying it will not commit; there is no window step to move to",
            stepOf(ProvisionEvent.HandoffModeChosen(HandoffMode.STAGE_AND_HOLD, "no window command")),
        )
        assertEquals(
            "the enhanced choice is Stage B beginning, which is a step the screen names",
            CommissioningStep.OPENING_WINDOW,
            stepOf(ProvisionEvent.HandoffModeChosen(HandoffMode.ENHANCED, "verifier written")),
        )
    }

    @Test
    fun `the figure only grows and a finished run reaches the end of its plan`() {
        val trail = listOf(
            ProvisionEvent.SecuringChannel,
            ProvisionEvent.SecureChannelEstablished(0x1111),
            ProvisionEvent.Trace("the device's PAKE parameters"),
            ProvisionEvent.ReadingDeviceTable,
            ProvisionEvent.ArmingFailSafe(180),
            ProvisionEvent.SettingRegulatoryConfig("DE"),
            ProvisionEvent.Trace("endpoint 0 serves clusters 001D"),
            ProvisionEvent.AttestationReported("DAC verified"),
            ProvisionEvent.FabricInstalled(fabricIndex = 1, fabricId = 0x1, vendorId = 0xFFF1, label = "bench"),
            ProvisionEvent.ScanningNetworks,
            ProvisionEvent.Warning("the device does not list Lab among the networks it can see"),
            ProvisionEvent.StoringCredentials("Lab"),
            ProvisionEvent.FailSafeExtended(180, 219, "the device's own association allowance"),
            ProvisionEvent.JoiningNetwork("Lab"),
            ProvisionEvent.ConnectedToNetwork("Lab"),
            ProvisionEvent.DeviceAtAddress(listOf("192.168.5.44")),
            ProvisionEvent.CaseEstablished("192.168.5.44", 5540, 0x3333),
            ProvisionEvent.CompletingCommissioning,
            ProvisionEvent.Committed(fabricIndex = 1),
            ProvisionEvent.CaseEstablished("192.168.5.44", 5540, 0x4444),
            ProvisionEvent.HandoffModeChosen(HandoffMode.ENHANCED, "verifier written"),
            ProvisionEvent.WindowVerified(1, 1, 0xFFF1, 0xFFF1),
            ProvisionEvent.FailSafeHeld(seconds = 219, network = "Lab"),
        )

        var progress = RunProgress.starting(commitPlanned = true, handoffPlanned = false)
        assertEquals(
            "a run that has only opened its link has finished nothing, so the figure starts at nothing",
            0.0,
            progress.fraction.toDouble(),
            0.0001,
        )
        var previous = progress.fraction
        for (event in trail) {
            stepOf(event)?.let { progress = progress.entering(it) }
            assertTrue(
                "the bar rewound at $event: a run that retries a step has not undone the ones behind it",
                progress.fraction >= previous,
            )
            previous = progress.fraction
        }
        assertEquals(
            "a run standing on the last step of its plan has finished every other step and not that one, so the " +
                "figure stops one step short: $progress",
            10.0 / 11.0,
            progress.fraction.toDouble(),
            0.0001,
        )
        assertEquals(
            "and the run's own ending is what carries the figure to its end: nothing else can promise the last " +
                "step finished",
            1.0,
            progress.finishing().fraction.toDouble(),
            0.0001,
        )
        assertEquals(CommissioningStep.OPENING_WINDOW, progress.current)

        val walkedBack = RunProgress.starting(commitPlanned = true, handoffPlanned = false)
            .entering(CommissioningStep.SECURE_CHANNEL)
            .entering(CommissioningStep.READING_DEVICE)
            .entering(CommissioningStep.OPENING_TRANSACTION)
            .entering(CommissioningStep.SETTING_REGION)
            .entering(CommissioningStep.SCANNING_NETWORKS)
            .entering(CommissioningStep.SENDING_CREDENTIALS)
            .entering(CommissioningStep.JOINING_NETWORK)
            .entering(CommissioningStep.SCANNING_NETWORKS)
        assertEquals(
            "a walk-back to the scan says so in the step named under the bar",
            CommissioningStep.SCANNING_NETWORKS,
            walkedBack.current,
        )
        assertEquals(
            "and it takes nothing back: the arm, the configuration and the credential the run already sent are still " +
                "behind it, now with the association it just left",
            8f / 11f,
            walkedBack.fraction,
            0.0001f,
        )
    }

    /**
     * What reaches the plan is one yes or no: the answer this run gave, or — where it gave none — whether this phone
     * holds the token a hand-off is fired with. Which run that reading belongs to, and that the run form's checkbox
     * is drawn against the same one, is [WifiScreenHandoffTest]'s subject; what is pinned here is the shape it buys.
     */
    @Test
    fun `the hand-off steps join the plan only for a run that means to hand the device over`() {
        val without = plannedStepsOf(commitPlanned = true, handoffPlanned = false)
        val with = plannedStepsOf(commitPlanned = true, handoffPlanned = true)
        assertEquals(
            "a run that means to hand the device over adds exactly the two steps of the hand-off, at the end of the run",
            listOf(CommissioningStep.HANDING_OFF, CommissioningStep.RELEASING_FABRIC),
            with.takeLast(2),
        )
        assertTrue(
            "the run that means to keep its own device still plans every step it walks: the two are added to a plan " +
                "that stands on its own, not substituted into it",
            without.containsAll(with.dropLast(2)),
        )
        val walked = with.fold(
            RunProgress(planned = with, completed = emptySet(), current = null)
        ) { progress, step -> progress.entering(step) }.finishing()
        assertEquals(
            "a run that hands off and is done is the whole bar; the two steps must not make the total unreachable",
            1f,
            walked.fraction,
        )
    }

    @Test
    fun `every step has its own words`() {
        val labels = CommissioningStep.entries.map { commissioningStepLabel(it) }
        assertEquals(
            "two steps sharing one string would render the same sentence for different work",
            labels.size,
            labels.distinct().size,
        )
    }
}
