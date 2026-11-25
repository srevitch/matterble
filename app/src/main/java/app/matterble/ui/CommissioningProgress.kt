package app.matterble.ui

import app.matterble.R
import app.matterble.protocol.commission.HandoffMode
import app.matterble.protocol.commission.ProvisionEvent

/**
 * The steps a commissioning run can be on, in the words this screen uses.
 *
 * These are the run's own steps, not the specification's numbered ones: [stepOf] gets them out of
 * [ProvisionEvent], which the protocol emits one per step it takes, and the names here are what an operator who has
 * never read the specification would say about the same work. The order of the declaration is the order a run most
 * often reports them in, which is used only to plan the total — the figure counts the steps the run has closed out,
 * never the one it is standing on, and it closes them as the run moves rather than by this order, because the same
 * install goes out in two different places depending on what one message over this link can carry (see
 * [INSTALLING_FABRIC]) and a bar that followed the declared order would rewind on the device whose Bluetooth cannot
 * hold the certificate.
 */
enum class CommissioningStep {
    CONNECTING,
    SECURE_CHANNEL,
    READING_DEVICE,
    OPENING_TRANSACTION,
    SETTING_REGION,
    SCANNING_NETWORKS,
    SENDING_CREDENTIALS,
    JOINING_NETWORK,

    /**
     * The attestation read and the fabric install — `AddTrustedRootCertificate`, `AddNOC`, the label. The reference's
     * stage list puts these ahead of the network and this app follows it whenever the commissioning link can carry
     * the install in one message; where it cannot, the same steps happen after the join, on the session opened on
     * the device's own address. One step covers both routes precisely because the run does the same work either way.
     */
    INSTALLING_FABRIC,

    COMMITTING,
    OPENING_WINDOW,

    /**
     * The leg after the window: the record goes to the configured server and the server is asked, over its socket, to
     * come and take the device. Its outcome is not the server's answer - that arrives within a second and says only
     * that the job was accepted - so the run keeps the screen on this step until the pairing the answer promises has
     * either shown up on the device or failed to.
     */
    HANDING_OFF,

    /**
     * Giving up this phone's own fabric, and only once the device says it counts a second administrator. The same
     * gate the finish screen's *Forget this fabric* honours, applied without anyone being asked: a device still
     * counting one fabric has not been taken, and removing then would uncommission it rather than hand it over.
     */
    RELEASING_FABRIC,
}

/** The words this screen has for a step. */
internal fun commissioningStepLabel(step: CommissioningStep): Int = when (step) {
    CommissioningStep.CONNECTING -> R.string.run_step_connecting
    CommissioningStep.SECURE_CHANNEL -> R.string.run_step_secure_channel
    CommissioningStep.READING_DEVICE -> R.string.run_step_reading_device
    CommissioningStep.OPENING_TRANSACTION -> R.string.run_step_opening_transaction
    CommissioningStep.SETTING_REGION -> R.string.run_step_setting_region
    CommissioningStep.SCANNING_NETWORKS -> R.string.run_step_scanning_networks
    CommissioningStep.SENDING_CREDENTIALS -> R.string.run_step_sending_credentials
    CommissioningStep.JOINING_NETWORK -> R.string.run_step_joining_network
    CommissioningStep.INSTALLING_FABRIC -> R.string.run_step_installing_fabric
    CommissioningStep.COMMITTING -> R.string.run_step_committing
    CommissioningStep.OPENING_WINDOW -> R.string.run_step_opening_window
    CommissioningStep.HANDING_OFF -> R.string.run_step_handing_off
    CommissioningStep.RELEASING_FABRIC -> R.string.run_step_releasing_fabric
}

/**
 * Which step an event reports, or null when the line is a detail of a step already named.
 *
 * The details are deliberately silent here: [ProvisionEvent.Trace] and [ProvisionEvent.Warning] carry a sentence
 * about whatever step is under way — a refusal that was tolerated, a device's own scan budget, which clusters it
 * serves — and letting one of them move the screen would have the progress text lurching between steps that never
 * changed. A null is therefore not an unmapped event but a decision that the step on the screen is still the true
 * one. The steps after the join say so in the same way for a second reason: [ProvisionEvent.CaseEstablished] is
 * asked twice by a committing run, once for the install and once for the window, so which step it belongs to is a
 * question the surrounding events answer and the event itself does not.
 */
internal fun stepOf(event: ProvisionEvent): CommissioningStep? = when (event) {
    is ProvisionEvent.SecuringChannel, is ProvisionEvent.SecureChannelEstablished -> CommissioningStep.SECURE_CHANNEL
    is ProvisionEvent.ReadingDeviceTable -> CommissioningStep.READING_DEVICE
    is ProvisionEvent.ArmingFailSafe, is ProvisionEvent.EnablingInterface -> CommissioningStep.OPENING_TRANSACTION
    is ProvisionEvent.SettingRegulatoryConfig -> CommissioningStep.SETTING_REGION
    is ProvisionEvent.ScanningNetworks, is ProvisionEvent.NetworksDiscovered -> CommissioningStep.SCANNING_NETWORKS
    is ProvisionEvent.StoringCredentials -> CommissioningStep.SENDING_CREDENTIALS
    is ProvisionEvent.JoiningNetwork, is ProvisionEvent.ConnectedToNetwork,
    is ProvisionEvent.LinkDroppedWhileJoining,
    -> CommissioningStep.JOINING_NETWORK

    is ProvisionEvent.AttestationReported, is ProvisionEvent.FabricInstalled -> CommissioningStep.INSTALLING_FABRIC
    is ProvisionEvent.CompletingCommissioning, is ProvisionEvent.Committed, is ProvisionEvent.CommitRefused ->
        CommissioningStep.COMMITTING

    is ProvisionEvent.HandoffReady, is ProvisionEvent.HandoffRefused, is ProvisionEvent.WindowVerified ->
        CommissioningStep.OPENING_WINDOW

    // The mode is chosen before the window command; on the row where the device publishes no window at all there is
    // no window step to move to, and the run's next words are the stage-and-hold ones below.
    is ProvisionEvent.HandoffModeChosen ->
        if (event.mode == HandoffMode.STAGE_AND_HOLD) null else CommissioningStep.OPENING_WINDOW

    // What the run leaves armed, what it gave up, and what it extended the arm for are all statements about the
    // steps above; Stage C's three events belong to the finish screen, which is where that leg runs.
    is ProvisionEvent.DeviceAtAddress, is ProvisionEvent.FailSafeHeld, is ProvisionEvent.FailSafeExpired,
    is ProvisionEvent.FailSafeExtended, is ProvisionEvent.StageAndHold, is ProvisionEvent.CaseEstablished,
    is ProvisionEvent.TrustDiagnostics, is ProvisionEvent.FabricRemovalStarted, is ProvisionEvent.FabricRemoved,
    is ProvisionEvent.FabricRemovalRefused, is ProvisionEvent.Warning, is ProvisionEvent.Trace,
    -> null
}

/**
 * The steps a run of this shape intends to walk, which is the denominator the progress figure is stated against.
 *
 * A run that ends by expiring the fail-safe, or one the screen switched `Send CommissioningComplete` off for, has no
 * commit in it at all (§11.9.8.3 takes back the staged network and the pending fabric with it), so promising eleven
 * steps and delivering eight would hold the bar at three-quarters of the way for a run that finished everything it
 * planned. The three commit steps are what differs; everything before the join happens on every run.
 *
 * The two hand-off steps are planned when a server is configured and the settings ask for it to be sent to, which is
 * settled when the run starts rather than when it ends: a run that discovers at the finish line that the server was
 * never reachable has done the eight steps it planned, and the two it attempted anyway belong in the trail and the
 * history row, not in a total it was never going to reach.
 */
internal fun plannedStepsOf(commitPlanned: Boolean, handoffPlanned: Boolean): List<CommissioningStep> = buildList {
    add(CommissioningStep.CONNECTING)
    add(CommissioningStep.SECURE_CHANNEL)
    add(CommissioningStep.READING_DEVICE)
    add(CommissioningStep.OPENING_TRANSACTION)
    add(CommissioningStep.SETTING_REGION)
    add(CommissioningStep.SCANNING_NETWORKS)
    add(CommissioningStep.SENDING_CREDENTIALS)
    add(CommissioningStep.JOINING_NETWORK)
    if (commitPlanned) {
        add(CommissioningStep.INSTALLING_FABRIC)
        add(CommissioningStep.COMMITTING)
        add(CommissioningStep.OPENING_WINDOW)
    }
    if (handoffPlanned) {
        add(CommissioningStep.HANDING_OFF)
        add(CommissioningStep.RELEASING_FABRIC)
    }
}

/**
 * How far along the run is, as the progress screen states it: the steps this run planned, the ones it has closed
 * out, the one it is on right now, and whether it is over.
 *
 * The figure counts closed steps, so it starts at nothing while the first step is still under way and it reaches its
 * end only through [finishing] — a run standing on its last planned step has done everything except that step, and a
 * bar that counted the step under way would read as finished a step early, which is the one thing a person watching
 * a commissioning run would hold against it. It still only ever grows: a walk-back to the scan after a failed
 * association moves the current step backwards and leaves the closed work where it is, which is the difference
 * between a screen that says what is happening and one that pretends nothing was retried.
 */
data class RunProgress(
    val planned: List<CommissioningStep>,
    val completed: Set<CommissioningStep>,
    val current: CommissioningStep?,
    val finished: Boolean = false,
) {
    /**
     * Planned steps the run has finished — the figure behind both the ring and the count underneath it, so the screen
     * states one number two ways instead of two numbers that can disagree.
     */
    val completedCount: Int
        get() = if (finished) planned.size else completed.count { step -> step in planned }

    /** Between 0 and 1; only steps this run intended to walk count either way round. */
    val fraction: Float
        get() = planned.size.takeIf { it > 0 }?.let { completedCount.toFloat() / it } ?: 0f

    companion object {
        /**
         * A run that has just been asked for: it is standing on the link it is opening and has closed nothing. What
         * it plans to walk afterwards is fixed here, which is why a hand-off is priced from the answer the run was
         * left with at this moment and is never re-asked at the finish line.
         */
        fun starting(commitPlanned: Boolean, handoffPlanned: Boolean) = RunProgress(
            planned = plannedStepsOf(commitPlanned, handoffPlanned),
            completed = emptySet(),
            current = CommissioningStep.CONNECTING,
        )
    }
}

/**
 * The same progress with [step] named as the step under way, which closes out the one the run was standing on: the
 * run moving off a step is the only evidence this screen has that the step is finished, and the protocol emits one
 * event per step it takes. A step the run returns to is therefore closed work again the moment the run names the
 * next one, which is why a retry cannot take the figure down.
 */
internal fun RunProgress.entering(step: CommissioningStep): RunProgress =
    if (step == current) this
    else copy(completed = completed + current?.let { setOf(it) }.orEmpty(), current = step)

/**
 * The same progress with its last step finished, which is the only way the figure reaches 1: while a step is under
 * way the run is one step short of its plan however far along it looks.
 */
internal fun RunProgress.finishing(): RunProgress = if (finished) this else copy(finished = true)
