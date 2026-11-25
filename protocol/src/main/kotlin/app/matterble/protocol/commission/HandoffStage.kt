package app.matterble.protocol.commission

import app.matterble.protocol.MatterException
import app.matterble.protocol.cluster.AdministratorCommissioningClient
import app.matterble.protocol.cluster.AdministratorCommissioningError
import app.matterble.protocol.cluster.CommandStatus
import app.matterble.protocol.cluster.CommissioningError
import app.matterble.protocol.cluster.CommissioningWindowStatus
import app.matterble.protocol.cluster.GeneralCommissioningClient
import app.matterble.protocol.credentials.FabricMaterial
import app.matterble.protocol.crypto.MatterCrypto
import app.matterble.protocol.crypto.Spake2p
import app.matterble.protocol.im.ImClient
import app.matterble.protocol.msg.ImStatus
import app.matterble.protocol.net.MATTER_PORT
import app.matterble.protocol.setup.encodePairingCodes
import app.matterble.protocol.setup.generateWindowDiscriminator
import app.matterble.protocol.setup.generateWindowPasscode
import java.util.Base64
import kotlinx.coroutines.delay

/**
 * Stage B: opening a commissioning window for the next commissioner, and building the record that hands it
 * over.
 *
 * The window has to be opened by an administrator because a committed device announces `CM=0` and stops
 * answering a `PBKDFParamRequest` at all (§"Interoperability notes"), so the second commissioner cannot
 * simply arrive. Mode is [DeviceWindowCapability.mode]'s decision, made from what the device published, and
 * Stage B is what carries it out: [HandoffMode.ENHANCED] writes a verifier this app computed and hands out a
 * *fresh* passcode, [HandoffMode.BASIC] asks the device to reopen its own, and [HandoffMode.STAGE_AND_HOLD]
 * never reaches this class at all - the run that chose it never committed, and the trail says why.
 *
 * What leaves the phone is a passcode, never the verifier, and that is a property of the protocol rather than
 * a preference: a commissioner derives `w0/w1` from a passcode plus the PBKDF parameters the *device sends
 * once a window is open (`CommissioningWindowManager.cpp:307-341`), so an open window already advertises the
 * parameters the verifier was built from. The verifier is consumed by the device and travels nowhere, which
 * is why [HandoffRecord] has no field for it. Every command here goes through the client's timed-invoke path,
 * because all three of this cluster's commands are `mustUseTimedInvoke`; `NeedsTimedInteraction` (0xC6) and
 * `TimedRequestMismatch` (0xC9) stay two different complaints and [refusal] keeps them apart.
*/
class HandoffStage(
    private val im: ImClient,
    private val onProgress: (ProvisionEvent) -> Unit = {},
) {
    /** What Stage B is asked to do: which method, on which fabric, against which device. */
    data class Request(
        /** The method the capability read chose; Stage B never re-decides it on its own. */
        val mode: HandoffMode,
        /** The throwaway fabric the window is opened on, and whose key signs the invoke. */
        val fabric: FabricMaterial,
        /** Step 6's read, kept so the record can carry the device's own fabric counts. */
        val capability: DeviceWindowCapability,
        /** Where the device said it was: the record's primary field, because discovery is not promised to work. */
        val address: String,
        val port: Int = MATTER_PORT,
        /** The device's factory passcode, for the basic hand-off, whose record announces it unchanged. */
        val devicePasscode: Int? = null,
        /** The advertisement's discriminator, for the basic path's record and the enhanced path's collision check. */
        val deviceDiscriminator: Int? = null,
        /** The device's product id, for the record's QR code; the fabric's own when the device never advertised one. */
        val deviceProductId: Int? = null,
        /** The PBKDF parameters this device announced in its own `PBKDFParamResponse`, reused when usable. */
        val deviceIterations: Int? = null,
        /** The salt from the same place; only usable at a length the device will accept. */
        val deviceSalt: ByteArray? = null,
        /**
         * Whether this run's `CommissioningComplete` was accepted. It decides what an armed transaction on the
         * device *is*: residue this run committed past and may clear, or the live promise holding a staged network
         * this run never committed - and expiring that second one takes the network configuration with it
         * (§11.9.8.3), which is a worse place to land than a refused window.
         */
        val fabricCommitted: Boolean = true,
    )

    /** What Stage B produced: a record when a window is open, and the device's answer either way. */
    data class Outcome(
        /** The method actually used, which is the requested one - the mode is decided at step 6, not here. */
        val mode: HandoffMode,
        /** The hand-off: null when the device refused; stage-and-hold still fills it, announcing nothing. */
        val record: HandoffRecord?,
        /** The device's answer to the open, null when no command was sent. */
        val status: CommandStatus?,
    ) {
        /** True when the device accepted the open; a refused open leaves the fabric in place regardless. */
        val windowOpen: Boolean get() = record?.windowOpen == true
    }

    /**
     * Opens the window [Request.mode] calls for and returns the hand-off record. Both modes read the device back
     * before they claim anything, so the record's `windowOpen` is the device's statement rather than this app's
     * inference from a command status; where the enhanced path's first offer is declined on the device's own answer,
     * the retry with the floor parameters happens inside [enhanced] and this returns the outcome of that.
     *
     * @throws MatterException when the device refuses in a way that means the *fabric* is wrong rather than the
     *   request - `UNSUPPORTED_ACCESS` on a session that is not an administrator's, which no retry will fix.
     */
    suspend fun open(request: Request): Outcome {
        emit(ProvisionEvent.HandoffModeChosen(request.mode, request.capability.describe()))
        val admin = AdministratorCommissioningClient(im)
        return when (request.mode) {
            HandoffMode.ENHANCED -> enhanced(admin, request)
            HandoffMode.BASIC -> basic(admin, request)
            HandoffMode.STAGE_AND_HOLD -> stageAndHold(request)
        }
    }

    /**
     * Asks the device whether a window stands open, after it accepted the open, because the open's status only says
     * the command was understood. `WindowStatus` is the device's own statement that a window is standing open right
     * now, and `AdminFabricIndex` and `AdminVendorId` say who opened it and whom it announces - which is the part
     * the hand-off record can get wrong on its own: the QR code in [record] is built from *this app's* fabric vendor
     * id, while the device publishes whatever it wrote into the window, and a device that substitutes its own vendor
     * produces a passcode the receiving commissioner will reject over a signature mismatch rather than over the
     * window. Saying which vendor the device announced is what makes that failure diagnosable after the fact instead
     * of mysterious.
     *
     * Three answers here, and they do not mean the same thing. An answer of
     * [CommissioningWindowStatus.WINDOW_NOT_OPEN] is a contradiction, and a decisive one: it is the device saying so
     * rather than being quiet, and it is what the bench unit answered one line after accepting an open on 2026-11-09
     * at 22:33, with mDNS agreeing from the other side (`CM=0`). No `WindowStatus` value at all, beside an
     * `AdminFabricIndex` answered as zero, is that refusal in a quieter voice - measured on the same unit forty-one
     * minutes later, at 23:14, with the TXT again answering `CM=0` and one unsecured handshake acknowledged and
     * dropped while the record this run had announced still claimed fifteen minutes. Only a device that answers
     * neither attribute is silent, and silence is still believed: these attributes are optional in this cluster, and
     * a device that answers the open and publishes nothing has still opened a window. What separates the second
     * reading from the third is that `AdminFabricIndex` is defined as *which* fabric opened the window or none, so a
     * device that answers that question with "none" thirty milliseconds after this fabric asked it for a window has
     * answered rather than held its tongue.
     */
    private suspend fun readWindowBack(
        admin: AdministratorCommissioningClient,
        request: Request,
    ): WindowReadBack {
        val status = runCatching { admin.windowStatus() }.getOrNull()
        val fabricIndex = runCatching { admin.adminFabricIndex() }.getOrNull()
        val vendorId = runCatching { admin.adminVendorId() }.getOrNull()
        val announcedVendor = vendorId?.takeIf { it != request.fabric.vendorId }
        emit(
            ProvisionEvent.WindowVerified(
                windowStatus = status,
                adminFabricIndex = fabricIndex,
                adminVendorId = vendorId,
                recordVendorId = request.fabric.vendorId,
            ),
        )
        if (announcedVendor != null) {
            emit(
                ProvisionEvent.Warning(
                    "the window announces vendor 0x${announcedVendor.toString(16).uppercase()} while the hand-off " +
                        "record's pairing code was built on 0x${request.fabric.vendorId.toString(16).uppercase()}; " +
                        "the code the next commissioner scans is the record's, so the device and the record have to " +
                        "be corrected to agree before it will be accepted",
                ),
            )
        }
        return WindowReadBack(status, fabricIndex)
    }

    /**
     * The device's own answer about the window, and what it does to this run's claim of having opened one. The three
     * readings [readWindowBack] describes are not one thing, so they are kept apart here and only then interpreted:
     * a status of [CommissioningWindowStatus.WINDOW_NOT_OPEN] refuses, an absent status beside
     * [NO_OPENING_FABRIC] refuses for the reason given there, and no answer to either question is believed.
     * [describe] names which of the two refusals stopped a run, in the trail line and in the refusal alike, because
     * "the device refused" is a different instruction to the reader depending on whether the device said so or only
     * declined to say otherwise.
     */
    private class WindowReadBack(private val published: Int?, private val openingFabricIndex: Int?) {
        val contradictsOpen: Boolean
            get() = published == CommissioningWindowStatus.WINDOW_NOT_OPEN ||
                (published == null && openingFabricIndex == NO_OPENING_FABRIC)

        /** Only ever called on a refusal, so it never has to describe the believed case. */
        fun describe(): String =
            if (published == null) {
                "no window status at all, with a fabric index naming no fabric as the one that opened a window"
            } else {
                CommissioningWindowStatus.name(published)
            }
    }

    /**
     * The enhanced path: generate a passcode against §5.1.7.1's exclusions, build its 97-byte verifier, write all of
     * it into the device in one timed invoke - and then believe the device rather than the answer to the invoke.
     *
     * The verifier is built with the device's own announced PBKDF parameters where they are usable
     * ([pbkdfParameters]), which is what §"Stage B - opening the window" asks for, and this bench unit measurably
     * declines that: the invoke was answered as accepted and the read-back one line later said no window was
     * standing (2026-11-09 22:33, `WindowStatus` 0, `AdminFabricIndex` 0), while the same command at the floor work
     * factor left a window the device then reported open (22:34, `WindowStatus` 1, `AdminFabricIndex` 1,
     * `AdminVendorId` 0x109B). One retry is therefore on the table with a named cause rather than a shrug: a
     * verifier built on the parameters the device announced for *its own factory passcode*. On that contradiction
     * the run rebuilds at [DEFAULT_ITERATIONS] over a fresh salt of the minimum length - the same parameters the
     * finish screen's reopen has always used, which is why that button worked when the run's own attempt had not -
     * and it is the second answer, read back, that decides the record.
     */
    private suspend fun enhanced(admin: AdministratorCommissioningClient, request: Request): Outcome {
        val passcode = generateWindowPasscode(avoid = setOfNotNull(request.devicePasscode))
        val discriminator = generateWindowDiscriminator(collidingWith = request.deviceDiscriminator)
        var parameters = pbkdfParameters(request)
        var (status, read) = offerEnhancedWindow(admin, request, passcode, discriminator, parameters)
        if (read?.contradictsOpen == true && parameters.reusedDeviceParameters) {
            emit(
                ProvisionEvent.Trace(
                    "the device accepted that verifier and read its own window back as " + read.describe() +
                        "; the verifier it was offered was built on " +
                        "the PBKDF parameters this device announced for its factory passcode, which this unit was " +
                        "measured declining on 2026-11-09 while taking the same command at the floor work factor - " +
                        "rebuilding at $DEFAULT_ITERATIONS iterations over a " +
                        "${AdministratorCommissioningClient.MIN_SALT_LENGTH}-byte salt and asking again",
                ),
            )
            parameters = WindowParameters(
                DEFAULT_ITERATIONS,
                MatterCrypto.randomBytes(AdministratorCommissioningClient.MIN_SALT_LENGTH),
                reusedDeviceParameters = false,
            )
            val retry = offerEnhancedWindow(admin, request, passcode, discriminator, parameters)
            status = retry.first
            read = retry.second
        }
        return record(
            request = request,
            status = status,
            mode = HandoffMode.ENHANCED,
            passcode = passcode,
            discriminator = discriminator,
            iterations = parameters.iterations,
            salt = parameters.salt,
            open = status.isSuccess && read?.contradictsOpen != true,
            denial = if (read?.contradictsOpen == true) {
                "the device answered the open as accepted and then read its own window back as " + read.describe() +
                    ", at ${parameters.iterations} iterations over a " +
                    "${parameters.salt.size}-byte salt: the command was understood and no window stands, so the " +
                    "next commissioner has nothing to answer. Stage B is a command to re-run, and the finish " +
                    "screen's reopen is that command with different parameters"
            } else {
                null
            },
        )
    }

    /**
     * One offer of an enhanced window: the announcement the trail owes before the invoke, the invoke itself behind
     * whatever guard-clearing the device asks for at its timed floor, and the read-back that decides whether the
     * offer stands. Returns the answer to the command and the device's answer about the window - the second null
     * whenever the first was not a success.
     */
    private suspend fun offerEnhancedWindow(
        admin: AdministratorCommissioningClient,
        request: Request,
        passcode: Int,
        discriminator: Int,
        parameters: WindowParameters,
    ): Pair<CommandStatus, WindowReadBack?> {
        val verifier = verifierOf(passcode, parameters)
        emit(ProvisionEvent.Trace(windowAnnouncement(passcode, discriminator, parameters)))
        val status = openAfterClearingGuards(request) {
            admin.openEnhancedWindow(
                timeoutSeconds = WINDOW_SECONDS,
                verifier = verifier,
                discriminator = discriminator,
                iterations = parameters.iterations,
                salt = parameters.salt,
            )
        }
        return status to if (status.isSuccess) readWindowBack(admin, request) else null
    }

    /**
     * The serialized SPAKE2+ verifier the device deserializes, or the reason this run has no enhanced window to
     * offer at all - which is a property of what this app built, not of the device, so it is not retried.
     */
    private fun verifierOf(passcode: Int, parameters: WindowParameters): ByteArray {
        val verifier = Spake2p.verifier(passcode, parameters.salt, parameters.iterations)
        if (verifier.size != AdministratorCommissioningClient.VERIFIER_LENGTH) {
            throw MatterException(
                "the verifier this app built is ${verifier.size} bytes and the server deserializes exactly " +
                    "${AdministratorCommissioningClient.VERIFIER_LENGTH} " +
                    "(AdministratorCommissioningLogic.cpp:69-70), so the open was never going to land",
            )
        }
        return verifier
    }


    /**
     * The basic path: one argument, and the device restores its own discriminator and loads its own verifier,
     * iterations and salt out of its commissionable-data provider (`CommissioningWindowManager.cpp:349-376`,
     * `:307-341`). The hand-off is therefore the passcode the user already typed and the discriminator the
     * advertisement already carried - nothing new to copy, and nothing new to expire except the window.
     *
     * The same read-back decides this path's claim as decides the enhanced one, with no parameter to fall back on:
     * §5.6.3.1 leaves the basic window's lifetime and contents entirely to the device, so a device that reopens its
     * own window and then reports none has declined its own offer, and this app's request was never the problem.
     */
    private suspend fun basic(admin: AdministratorCommissioningClient, request: Request): Outcome {
        val status = openAfterClearingGuards(request) {
            admin.openBasicWindow(timeoutSeconds = WINDOW_SECONDS)
        }
        val read = if (status.isSuccess) readWindowBack(admin, request) else null
        return record(
            request = request,
            status = status,
            mode = HandoffMode.BASIC,
            passcode = request.devicePasscode ?: 0,
            discriminator = request.deviceDiscriminator ?: 0,
            iterations = request.deviceIterations,
            salt = request.deviceSalt,
            open = status.isSuccess && read?.contradictsOpen != true,
            denial = if (read?.contradictsOpen == true) {
                "the device reopened its own window and then read it back as " + read.describe() +
                    ", so this is its answer to its own offer and not " +
                    "a refusal of this request; §5.6.3.1 leaves that window's lifetime to the device"
            } else {
                null
            },
        )
    }

    /**
     * Runs the open, and once more after clearing whatever the device said was standing in the way.
     *
     * The window handler requires a fail-safe-idle device. `FailSafeContext.h:90` defines idle as *nothing armed
     * and nothing mid-expiry*, and this cluster's handlers refuse the open with a Busy status otherwise
     * (`AdministratorCommissioningLogic.cpp:53`, `:94`). The commit this run just sent is what can leave that
     * state behind: `HandleCommissioningCompleteCommand` checks the armed context before it disarms anything
     * (`GeneralCommissioningCluster.cpp:559`), and expiry clears its busy flag asynchronously
     * (`FailSafeContext.cpp:84` sets it, `FailSafeContext.cpp:192` clears it), so a run that has just committed a
     * fabric can reach the window command with the device still holding a transaction. Retrying into the same
     * state returns the same refusal, which is the shape this run's trail showed on the bench unit.
     *
     * Two refusals, two opposite remedies, and the run follows the answer rather than a guess about the device:
     *
     * - `FAILSAFE_REQUIRED` (0xCA) names a *missing* transaction. Firmware from before that guard requires one
     *   armed **by the invoking fabric**, so the run arms one over the operational session for the window's own
     *   lifetime and repeats the open; arming over the passcode session would arm a fabric that no longer exists.
     * - the Busy family, [CommandStatus.failsafeBusy], names a transaction the device wants *gone*. Arming with
     *   [MatterProvisioner.EXPIRE_NOW_SECONDS] over a live context overwrites its fabric index
     *   (`FailSafeContext.cpp:124`) and expires it at once - the idiom [MatterProvisioner]'s own give-up
     *   uses for the same end - and `RevokeCommissioning` then closes any window that transaction had opened. A
     *   Busy answer to that expiry is the same news twice rather than a second failure: it says the context is
     *   mid-expiry, the state being waited for. `WINDOW_NOT_OPEN` from the revoke is likewise not a refusal of
     *   this attempt, because the command revokes a window and this device has none to revoke
     *   (`AdministratorCommissioningLogic.cpp:113`).
     *
     * One remedy of each kind, in the order the refusals arrive: a device that answers the disarm with
     * `FAILSAFE_REQUIRED` still gets its transaction armed, and a run that has used both reports the last answer it
     * got. What the armed variant costs the hand-off is a deadline, and the warning says so: on that firmware the
     * fail-safe's expiry closes the window it just bought, and an expiry reverts a staged network (§11.9.8.3), so
     * the window and the transaction have to be one lifetime rather than two.
     */
    private suspend fun openAfterClearingGuards(
        request: Request,
        open: suspend () -> CommandStatus,
    ): CommandStatus {
        val first = open()
        if (first.isSuccess) return first
        val wantsTransactionArmed = first.failsafeRequired
        // The expiry that clears a Busy refusal is destructive when nothing was committed: the transaction the
        // device is holding is then this run's own, and §11.9.8.3 reverts the network staged inside it. A run that
        // committed has no such stake, and only that run treats the device's answer as an invitation to clear it.
        val wantsTransactionGone = first.failsafeBusy && request.fabricCommitted
        if (!wantsTransactionArmed && !wantsTransactionGone) {
            if (first.failsafeBusy && !request.fabricCommitted) {
                emit(
                    ProvisionEvent.Warning(
                        "the device refused the window because it is still holding a commissioning transaction, and " +
                            "this run never committed the network armed inside it - expiring that would take the " +
                            "network back with it (§11.9.8.3), so the run keeps its fabric pending and leaves the " +
                            "transaction the device's own rules are holding",
                    ),
                )
            }
            return first
        }
        emit(
            ProvisionEvent.Trace(
                if (wantsTransactionArmed) {
                    "the device wants a transaction armed by its own fabric before it will open a window (it " +
                        "answered " + first.describe(CommissioningError::name) + "); arming one for " +
                        "${WINDOW_SECONDS} s on the operational session and repeating the open"
                } else {
                    "the device is holding a commissioning transaction and its window handler wants an idle one " +
                        "(it answered " + first.describe(CommissioningError::name) + "); expiring it on the " +
                        "operational session before reopening"
                },
            ),
        )
        val cleared = if (wantsTransactionArmed) armTransaction(request, first) else expireTransaction(first)
        if (!cleared) return first
        var retried = open()
        if (!retried.isSuccess && !wantsTransactionArmed && retried.failsafeRequired) {
            // The disarm landed and this firmware wants a transaction anyway, so put one back rather than give up
            // on a device that has just stated both of its rules in one run.
            if (!armTransaction(request, retried)) return retried
            retried = open()
        }
        if (retried.isSuccess && wantsTransactionArmed) {
            emit(
                ProvisionEvent.Warning(
                    "this device opens a window only with a fail-safe armed, so the hand-off stands on a timer: " +
                        "the window lasts " + WINDOW_SECONDS + " s and that timer's expiry closes it and " +
                        "reverts what this run staged, so the next commissioner has to finish inside it",
                ),
            )
        }
        return retried
    }

    /**
     * Arms a transaction of this fabric's own on the operational session, for the window's lifetime. A refusal
     * here leaves the run handing over no window, and the trail says both refusals rather than only the second.
     */
    private suspend fun armTransaction(request: Request, refusal: CommandStatus): Boolean {
        val status = GeneralCommissioningClient(im).armFailSafe(
            WINDOW_SECONDS,
            breadcrumb = MatterProvisioner.FAIL_SAFE_BREADCRUMB,
        )
        if (status.isSuccess) return true
        emit(
            ProvisionEvent.Warning(
                "the device refused the window as " + refusal.describe(CommissioningError::name) + ", then refused " +
                    "the fail-safe that would have satisfied it (" + status.describe(CommissioningError::name) +
                    "), so this run hands over no window",
            ),
        )
        return false
    }

    /**
     * Expires the transaction the device is holding and closes any window it had open, so the next open reaches a
     * device the handler will accept. Returns whether the device took the expiry; the revoke's answer cannot fail
     * this, for the reason given in [openAfterClearingGuards].
     */
    private suspend fun expireTransaction(refusal: CommandStatus): Boolean {
        val expired = GeneralCommissioningClient(im).armFailSafe(
            MatterProvisioner.EXPIRE_NOW_SECONDS,
            breadcrumb = MatterProvisioner.FAIL_SAFE_BREADCRUMB,
        )
        if (!expired.isSuccess && !expired.failsafeBusy) {
            emit(
                ProvisionEvent.Warning(
                    "the device refused to expire the transaction it had refused the window for (" +
                        expired.describe(CommissioningError::name) + "), so the reopen will meet the same guard",
                ),
            )
            return false
        }
        // The expiry clears its busy flag from its own callback rather than before the answer, so the reopen waits
        // for the device to report itself idle. This is a budget for that callback, not a protocol deadline.
        delay(DISARM_SETTLE_MS)
        val revoked = AdministratorCommissioningClient(im).revoke()
        if (!revoked.isSuccess && revoked.code != AdministratorCommissioningError.WINDOW_NOT_OPEN) {
            emit(
                ProvisionEvent.Trace(
                    "the transaction is gone but the window revoke was refused as " +
                        revoked.describe(AdministratorCommissioningError::name) + "; reopening regardless",
                ),
            )
        }
        return true
    }

    /**
     * No window is possible, so nothing was committed and there is nothing to hand over as a pairing code. The
     * record still carries the run's facts - passcode, discriminator, address, fabric counts - because the
     * stage-and-hold hand-off is the fail-safe deadline and the original code, and the finish screen has to say
     * all of that.
     */
    private fun stageAndHold(request: Request): Outcome {
        return record(
            request = request,
            status = null,
            mode = HandoffMode.STAGE_AND_HOLD,
            passcode = request.devicePasscode ?: 0,
            discriminator = request.deviceDiscriminator ?: 0,
            iterations = request.deviceIterations,
            salt = request.deviceSalt,
            open = false,
        )
    }

    private fun record(
        request: Request,
        status: CommandStatus?,
        mode: HandoffMode,
        passcode: Int,
        discriminator: Int,
        iterations: Int?,
        salt: ByteArray?,
        open: Boolean = status?.isSuccess == true,
        /** Set when the command was accepted and the device's own read-back then said otherwise. */
        denial: String? = null,
    ): Outcome {
        if (!open) {
            emit(ProvisionEvent.HandoffRefused(denial ?: refusal(status), RunStop.COMMITTED_WITHOUT_WINDOW))
        }
        val codes = encodePairingCodes(
            vendorId = request.fabric.vendorId,
            productId = request.deviceProductId ?: request.fabric.productId,
            passcode = passcode,
            longDiscriminator = discriminator,
        )
        val record = HandoffRecord(
            mode = mode,
            address = request.address,
            port = request.port,
            passcode = passcode,
            discriminator = discriminator,
            vendorId = request.fabric.vendorId,
            productId = request.deviceProductId ?: request.fabric.productId,
            windowExpiresAtEpochSeconds = if (open) epochSeconds() + WINDOW_SECONDS else 0L,
            // Only the enhanced method hands over PBKDF material a second commissioner can derive a verifier
            // from: §5.6.3.1 keeps a basic window's inside the device, and a stage-and-hold run opened no window
            // at all, so the run's own parameters were never in any device's hands.
            iterations = iterations.takeIf { mode == HandoffMode.ENHANCED },
            saltBase64 = salt?.takeIf { mode == HandoffMode.ENHANCED }
                ?.let { Base64.getEncoder().encodeToString(it) },
            qrCode = codes.qrCode,
            manualCode = codes.manualCode,
            fabricIndex = request.fabric.deviceFabricIndex,
            supportedFabrics = request.capability.supportedFabrics,
            commissionedFabrics = request.capability.commissionedFabrics,
            clusterRevision = request.capability.credentialsClusterRevision,
            windowOpen = open,
        )
        if (open) emit(ProvisionEvent.HandoffReady(record))
        return Outcome(mode, record.takeIf { open || mode == HandoffMode.STAGE_AND_HOLD }, status)
    }

    /** The refusal, in the space it actually arrived in: this cluster's codes, or the interaction model's. */
    private fun refusal(status: CommandStatus?): String = when {
        status == null -> "no window command was sent, because the device publishes no way to open one"
        status.interactionModelStatus -> when (status.code) {
            ImStatus.NEEDS_TIMED_INTERACTION ->
                "NeedsTimedInteraction: the command arrived outside a timed window, so the invoke was never " +
                    "considered - this app opens the window on the same exchange, so look for a device that " +
                    "closes it early"
            ImStatus.TIMED_REQUEST_MISMATCH ->
                "TimedRequestMismatch: the timed window closed before the command reached it, which is a slow-link " +
                    "problem and is retried rather than reported"
            ImStatus.UNSUPPORTED_ACCESS ->
                "UnsupportedAccess: the session this command was sent on is not this fabric's administrator's, so " +
                    "no retry on this session will ever work"
            ImStatus.BUSY ->
                "Busy: a commissioning window is already open, or the fail-safe this command needs was not armed " +
                    "in the timed interaction ahead of it"
            ImStatus.INVALID_COMMAND ->
                "InvalidCommand: the timeout or the discriminator was outside the bounds the device announced " +
                    "(AdministratorCommissioningLogic.cpp:33-76)"
            else -> status.describe(ImStatus::name)
        }
        status.code == AdministratorCommissioningError.BUSY ->
            "the device answered Busy: a commissioning window is already open, or a fail-safe is still armed " +
                "(AdministratorCommissioningLogic.cpp:53,55 reads both conditions with this one code)"
        status.code == AdministratorCommissioningError.PAKE_PARAMETER_ERROR ->
            "the device answered PAKEParameterError: the verifier, the iterations or the salt was outside its " +
                "bounds, or the invoking session carries no fabric at all " +
                "(AdministratorCommissioningLogic.cpp:52-73)"
        else -> status.describe(AdministratorCommissioningError::name)
    }

    private fun windowAnnouncement(passcode: Int, discriminator: Int, parameters: WindowParameters): String =
        "window passcode $passcode, discriminator 0x" + discriminator.toString(16).uppercase() +
            ", ${parameters.iterations} iterations over a ${parameters.salt.size}-byte salt" +
            (if (parameters.reusedDeviceParameters) ", the device's own PBKDF parameters" else "") +
            "; the verifier goes to the device and the passcode goes to the user"

    private fun emit(event: ProvisionEvent) = onProgress(event)

    /**
     * The PBKDF parameters the window will use: the device's own where they are inside the range the device
     * enforces - §"Stage B - opening the window" asks for the work factor the firmware itself asked for - and
     * fresh ones otherwise. A salt is regenerated rather than reused at an illegal length, because the server
     * refuses 15 or 33 bytes with `PAKEParameterError` and gives no other reason.
     */
    private fun pbkdfParameters(request: Request): WindowParameters {
        val iterations = request.deviceIterations
            ?.takeIf { it in AdministratorCommissioningClient.MIN_ITERATIONS..AdministratorCommissioningClient.MAX_ITERATIONS }
        val salt = request.deviceSalt?.takeIf {
            it.size in AdministratorCommissioningClient.MIN_SALT_LENGTH..AdministratorCommissioningClient.MAX_SALT_LENGTH
        }
        return if (iterations != null && salt != null) {
            WindowParameters(iterations, salt, reusedDeviceParameters = true)
        } else {
            WindowParameters(
                iterations = DEFAULT_ITERATIONS,
                salt = MatterCrypto.randomBytes(AdministratorCommissioningClient.MIN_SALT_LENGTH),
                reusedDeviceParameters = false,
            )
        }
    }

    /** The PBKDF parameters actually sent, and whether they were the device's own. */
    private class WindowParameters(
        val iterations: Int,
        val salt: ByteArray,
        val reusedDeviceParameters: Boolean,
    )

    companion object {
        /**
         * The window's length. Committing the device is what caps it: 48 hours needs extended advertising and
         * zero fabrics, and a device that holds this run's fabric is past that case
         * (`CommissioningWindowManager.cpp:335-348`), so 900 s is both the practical ceiling and the ask that
         * leaves a user time to walk to another machine and type a code.
         */
        const val WINDOW_SECONDS = 900

        /**
         * How long the run waits after expiring a transaction before it asks the device for anything else. The
         * reference clears the flag that marks a context busy from the expiry's own callback
         * (`FailSafeContext.cpp:192`), after the answer to the expire command has already gone out, so a client that
         * fires the next command immediately meets the busy half of `IsFailSafeFullyDisarmed()` a second time. This
         * is a budget for that callback, not a protocol deadline: nothing in the specification promises a duration.
         */
        const val DISARM_SETTLE_MS = 700L

        /** The work factor: the device's own floor, which is the cheapest the device will accept. */
        const val DEFAULT_ITERATIONS = AdministratorCommissioningClient.MIN_ITERATIONS

        /** `AdminFabricIndex` answered as zero: the cluster's own value for "no fabric has a window open" - an
         * answer, and not the same answer as an attribute the device does not publish at all. */
        const val NO_OPENING_FABRIC = 0

        /** Wall-clock seconds, since the deadline in the record is the device's clock and not this app's timer. */
        fun epochSeconds(): Long = System.currentTimeMillis() / 1000

        /**
         * Re-runs Stage B against a persisted fabric: the README's "Stage B is a command to re-run rather than a
         * re-commissioning", reached from the finish screen's *Open the window again*. It re-opens CASE to the
         * address stored in the material, re-reads what the device publishes now, and opens a window on that - no
         * Bluetooth, no pairing-button press.
         */
        suspend fun reopen(
            fabric: FabricMaterial,
            devicePasscode: Int? = null,
            deviceDiscriminator: Int? = null,
            deviceProductId: Int? = null,
            onProgress: (ProvisionEvent) -> Unit = {},
        ): Outcome {
            val operational = OperationalAccess.open(fabric)
            return try {
                // A re-run has no cluster table to hand the reader: the published answers decide the mode.
                val capability = WindowCapabilityReader.read(operational.im, servedClusters = null)
                HandoffStage(operational.im, onProgress).open(
                    Request(
                        mode = capability.mode(),
                        fabric = fabric,
                        capability = capability,
                        address = operational.address,
                        port = fabric.devicePort,
                        devicePasscode = devicePasscode,
                        deviceDiscriminator = deviceDiscriminator,
                        deviceProductId = deviceProductId ?: fabric.productId,
                    ),
                )
            } finally {
                operational.close("the reopen attempt is over")
            }
        }
    }
}