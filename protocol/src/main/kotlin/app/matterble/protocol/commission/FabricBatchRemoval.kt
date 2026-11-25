package app.matterble.protocol.commission

import app.matterble.protocol.MatterException
import app.matterble.protocol.cluster.NodeOperationalCertStatus
import app.matterble.protocol.cluster.OperationalCredentialsClient
import app.matterble.protocol.credentials.FabricMaterial
import app.matterble.protocol.im.EventPath
import app.matterble.protocol.im.EventReport
import app.matterble.protocol.im.ImClient
import app.matterble.protocol.msg.ImStatus
import app.matterble.protocol.msg.MrpConfig
import app.matterble.protocol.msg.RequestTimeoutException
import app.matterble.protocol.transport.LinkFailure

/**
 * Stage C, run over everything this phone holds keys to at once.
 *
 * The question this stage answers is the bench's: *is this phone clean?* — after a week of commissioning the
 * store holds a dozen records, and pressing a control that clears one of them is not cleanup. The unit of the
 * batch is therefore the device, not the record: [Plan.of] groups the records by the address they name, and one
 * group is worked at a time.
 *
 * Grouping by address buys more than tidiness. `RemoveFabric` names its target as an argument and does not take
 * it from the session (`OperationalCredentialsCluster.cpp:842-891`), and the reference deletes whatever index it
 * is given — it only branches afterwards, aborting the invoking fabric's own sessions when the target *is* the
 * caller's fabric and merely expiring the target's sessions when it is not (`:883-891`). So one CASE session can
 * clear several of this phone's fabrics from one device, provided the fabric it was opened as is removed **last**:
 * a device whose firmware disagrees about cross-fabric removal is then still handled, because the refusal sends
 * that one record down the per-record path in [removePerRecord] with its own session. This is reference behaviour
 * rather than spec text, which is why the fallback is the default posture and not an experiment.
 *
 * What cannot be inferred from the phone is whether a fabric the phone has no keys to is also on the device.
 * `Fabrics` (0x3E/0x0001) is fabric-scoped and shows the reader only its own, so the count stays the only
 * observable (§"Stage C - removing the throwaway fabric"): the batch reads it before it starts, and afterwards only
 * of a session the removal left standing, since a read asked of a session its own removal just invalidated is
 * answered by a timeout. The difference between the two readings - the device's answer where it gave one, its own
 * arithmetic where the read was not worth asking - is the proof. Where the count says this phone's records covered
 * the device completely, removing them returns the device to uncommissioned — which is a different consequence from
 * cleanup, so it is asked about up front, as the one-fabric path used to ask it of its second press, and decided
 * once per device rather than once per record.
 */
class FabricBatchRemoval(
    private val onProgress: (ProvisionEvent) -> Unit = {},
) {

    /** One stored fabric the batch has been handed, with what the batch can do about it. */
    data class Target(
        val fabricId: Long,
        val material: FabricMaterial,
    ) {
        /** The index `RemoveFabric` has to name; a record without one cannot be targeted at all. */
        val fabricIndex: Int? get() = material.deviceFabricIndex

        /** Where this record would send the command, or null when the run that made it never read an address. */
        val address: String? get() = material.deviceAddress

        val port: Int get() = material.devicePort
    }

    /** A device's worth of targets: every record that names this address and port. */
    data class Group(
        val address: String,
        val port: Int,
        val targets: List<Target>,
    ) {
        /** The records this device can actually be told to forget: an index-less record names nothing to remove. */
        val targetable: List<Target> get() = targets.filter { it.fabricIndex != null }

        /**
         * Records whose run never read `GeneralDiagnostics`, so the device's index was never learnt. These are
         * forgotten, not removed, and said to be so: the fabric stays on the device until it is factory-reset.
         */
        val indexless: List<Target> get() = targets.filter { it.fabricIndex == null }
    }

    /**
     * What the control is going to do, worked out before anything goes on the wire. The button's label and the
     * confirm's wording are both stated from this, which is why the split between records that can be removed and
     * records that can only be forgotten is computed here rather than discovered halfway through a batch.
     */
    data class Plan(
        val groups: List<Group>,
        /** Records whose run never recorded an address, so there is nowhere to send anything. */
        val unaddressed: List<Target>,
    ) {
        val fabricCount: Int get() = groups.sumOf { it.targets.size } + unaddressed.size
        val deviceCount: Int get() = groups.count { it.targets.isNotEmpty() }
        val removableCount: Int get() = groups.sumOf { it.targetable.size }
        val forgetOnlyCount: Int get() = groups.sumOf { it.indexless.size } + unaddressed.size

        companion object {
            /** Groups [targets] by the device they name. */
            fun of(targets: List<Target>): Plan {
                val addressed = targets.filter { !it.address.isNullOrBlank() }
                return Plan(
                    groups = addressed
                        .groupBy { it.address!! to it.port }
                        .map { (where, records) ->
                            Group(where.first, where.second, records.sortedBy { it.fabricId })
                        }
                        .sortedBy { "${it.address}:${it.port}" },
                    unaddressed = targets.filter { it.address.isNullOrBlank() },
                )
            }
        }
    }

    /** What became of one record. Each verdict is a different fact about the device, so each gets its own. */
    enum class Verdict {
        /** The device took it, or the session died on the way back from a command that had already been accepted. */
        REMOVED,

        /** `InvalidFabricIndex`: the fabric is not on the device, so the record is cleared rather than retried. */
        ALREADY_GONE,

        /** The record named no index, so the keys were dropped here and the fabric stays where it is. */
        FORGOTTEN,

        /** The firmware refused the command — it predates `RemoveFabric`, or refused this target. */
        REFUSED,

        /** Nothing answered the port: a reachability complaint about a device that has moved or is off. */
        UNREACHABLE,

        /** The record carries no device certificate, so CASE has nothing to authenticate with (`NO_SHARED_ROOT`). */
        NO_CASE_IDENTITY,

        /** Deferred: this phone's records are the device's only fabrics, and that answer has to be agreed to. */
        CONFIRM_UNCOMMISSION,
    }

    /** One record's answer, kept even when it is the same as its neighbours': the table is the receipt. */
    data class RecordOutcome(val target: Target, val verdict: Verdict, val detail: String?)
    /** One device's answer: what it counted before, what it counts now, and what each record got. */
    data class GroupOutcome(
        val address: String,
        val port: Int,
        val fabricsBefore: Int?,
        val fabricsAfter: Int?,
        val outcomes: List<RecordOutcome>,
    ) {
        val removedCount: Int get() = outcomes.count { it.verdict in REMOVED_VERDICTS }

        /**
         * Whether a fabric this phone holds no keys to is still on the device. A null `fabricsAfter` is not a lost
         * count but a read this call chose not to ask - the removal took the session it would have travelled on -
         * so the answer falls back to arithmetic on the count read beforehand, which is what that count is for.
         * Only a device that answered neither read leaves this unknown.
         */
        val foreignFabricsRemain: Boolean?
            get() {
                val before = fabricsBefore ?: return null
                val after = fabricsAfter ?: return (before - removedCount).takeIf { it != 0 }?.let { it > 0 }
                return after > 0
            }
    }

    /** Everything the batch did. */
    data class Outcome(val groups: List<GroupOutcome>) {
        val outcomes: List<RecordOutcome> get() = groups.flatMap { it.outcomes }
        val removedCount: Int get() = groups.sumOf { it.removedCount }
        val needsConfirmation: Boolean get() = outcomes.any { it.verdict == Verdict.CONFIRM_UNCOMMISSION }
    }

    /**
     * Works through every group in [plan].
     *
     * @param acceptLastFabric the say-so that this phone's records are the device's only fabrics and returning it
     *   to uncommissioned is the point. Decided once per device, from the count read in this call, rather than
     *   once per record as the per-fabric flow had to do it.
     */
    suspend fun remove(
        plan: Plan,
        acceptLastFabric: Boolean = false,
    ): Outcome {
        val byDevice = plan.groups.map { runGroup(it, acceptLastFabric) }
        val unaddressed = plan.unaddressed.map {
            RecordOutcome(
                it,
                Verdict.UNREACHABLE,
                "the record names no address, so Stage C has nothing to connect to — the run that made this " +
                    "fabric never read GeneralDiagnostics",
            )
        }
        return Outcome(
            byDevice +
                if (unaddressed.isEmpty()) {
                    emptyList()
                } else {
                    listOf(GroupOutcome("", 0, null, null, unaddressed))
                },
        )
    }

    /**
     * One device: open CASE as one of this phone's fabrics, read the count, decide, then remove the other
     * indices before the one the session is standing on.
     */
    private suspend fun runGroup(group: Group, acceptLastFabric: Boolean): GroupOutcome {
        val indexless = group.indexless.map {
            RecordOutcome(
                it,
                Verdict.FORGOTTEN,
                "the record carries no fabric index, so the keys go here and the fabric stays on the device until " +
                    "it is factory-reset",
            )
        }
        val candidates = group.targetable.sortedBy { it.fabricIndex }
        if (candidates.isEmpty()) {
            return GroupOutcome(group.address, group.port, null, null, indexless)
        }
        // The session must outlive every command except its own fabric's, so the record whose fabric the handshake
        // authenticates as is the one held back to last. A record with no device certificate cannot open CASE -
        // `OperationalAccess.open` refuses it outright - so a group made entirely of those never reaches the wire.
        val invoker = candidates.firstOrNull { it.material.deviceCertificate != null }
            ?: return GroupOutcome(
                group.address,
                group.port,
                null,
                null,
                indexless + candidates.map {
                    RecordOutcome(
                        it,
                        Verdict.NO_CASE_IDENTITY,
                        "the record carries no device certificate, so CASE has nothing for the device to " +
                            "authenticate and this fabric was never committed",
                    )
                },
            )
        val others = candidates.filterNot { it.fabricId == invoker.fabricId }
        val opening = try {
            OperationalAccess.open(invoker.material)
        } catch (failure: Exception) {
            emit(
                ProvisionEvent.Trace(
                    "no operational session at ${group.address}:${group.port}: ${failure.message}; the " +
                        "${candidates.size} fabric(s) recorded there are untouched",
                ),
            )
            return GroupOutcome(
                group.address,
                group.port,
                null,
                null,
                indexless + candidates.map {
                    RecordOutcome(it, openFailureVerdict(failure), failure.message)
                },
            )
        }
        emit(
            ProvisionEvent.FabricRemovalStarted(
                invoker.fabricIndex ?: 0,
                opening.address,
            ),
        )
        try {
            val credentials = OperationalCredentialsClient(opening.im)
            val before = runCatching { credentials.commissionedFabrics() }.getOrNull()
            val foreign = before?.let { it - candidates.size }
            if (!acceptLastFabric && foreign != null && foreign <= 0) {
                emit(
                    ProvisionEvent.Warning(
                        "the device reports $before commissioned fabric and this phone holds keys to " +
                            "${candidates.size} of them, so removing this batch leaves the device uncommissioned " +
                            "rather than handing it on",
                    ),
                )
                return GroupOutcome(
                    group.address,
                    group.port,
                    before,
                    before,
                    indexless + candidates.map {
                        RecordOutcome(
                            it,
                            Verdict.CONFIRM_UNCOMMISSION,
                            "every fabric the device reports belongs to this phone, so this batch is the device " +
                                "going back to uncommissioned",
                        )
                    },
                )
            }
            val othersCleared = others.map { removeOther(opening, it, invoker) }
            val cleared = othersCleared +
                removeOwn(opening, invoker, before, othersCleared.count { it.verdict in REMOVED_VERDICTS })
            val removed = cleared.count { it.verdict in REMOVED_VERDICTS }
            // The read that used to stand here asked the count of the session the removal had just invalidated -
            // a question the answer cannot hear. On the bench it retransmitted to a full interactive timeout
            // (28 s of a progress screen that looked stuck) and came back absent, and the absence was then
            // reported as *nothing counted after*. Where this call took the fabric the session was standing on,
            // the arithmetic on the count read beforehand is the proof, which is what the comment here has
            // always claimed. Where that fabric survived the batch - a refusal - the session stands, and the
            // round trip is worth taking.
            val ownFabricCleared = cleared.any {
                it.target.fabricId == invoker.fabricId && it.verdict in REMOVED_VERDICTS
            }
            val after = if (ownFabricCleared) null
            else runCatching { credentials.commissionedFabrics() }.getOrNull()
            val tally = when {
                before == null -> "the device did not answer the count on this session"
                after != null -> "it counted $before beforehand and $after afterwards"
                else -> "it counted $before beforehand and the $removed removals this call confirmed leave " +
                    "${before - removed}"
            }
            emit(
                ProvisionEvent.Trace(
                    "batch removal at ${group.address}:${group.port} cleared $removed of ${candidates.size} " +
                        "fabric(s); $tally",
                ),
            )
            return GroupOutcome(group.address, group.port, before, after, indexless + cleared)
        } finally {
            opening.close("batch removal finished")
        }
    }

    /**
     * Removes a fabric that is not the one this session is standing on. A refusal here is firmware disagreeing
     * with the reference's reading of `RemoveFabric`, so the record is retried once on a session of its own — the
     * per-record path, whose answer goes through the same [classify] as this one's, so the two paths cannot
     * report different verdicts for the same device answer.
     */
    private suspend fun removeOther(
        opening: OperationalAccess,
        target: Target,
        invoker: Target,
    ): RecordOutcome {
        val index = checkNotNull(target.fabricIndex) { "a target that reached the wire has an index" }
        val response = runCatching { OperationalCredentialsClient(opening.im).removeFabric(index) }
            .onFailure { emit(ProvisionEvent.Trace("the socket died on the way back from RemoveFabric: $it")) }
            .getOrNull()
        if (response != null && !response.isSuccess) {
            emit(
                ProvisionEvent.Trace(
                    "the device refused a cross-fabric RemoveFabric for index $index (${response.describe()}) while " +
                        "asking as fabric ${invoker.fabricIndex}; retrying that record on a session of its own",
                ),
            )
            return removePerRecord(target)
        }
        return classify(target, response, index)
    }

    /**
     * Removes the fabric the session was opened as, and reports the socket's death as the expected answer.
     *
     * [clearedAlongside] is how many of the group's *other* records this same call already took, which is what
     * makes the note it reports true: a batch of one is not a batch, and the count the note accompanies has to
     * subtract both the fabric this record names and the ones that went in front of it.
     */
    private suspend fun removeOwn(
        opening: OperationalAccess,
        target: Target,
        before: Int?,
        clearedAlongside: Int,
    ): RecordOutcome {
        val index = checkNotNull(target.fabricIndex) { "a target that reached the wire has an index" }
        val response = runCatching { OperationalCredentialsClient(opening.im).removeFabric(index) }
            .onFailure {
                emit(
                    ProvisionEvent.Trace(
                        "the socket died on the way back from removing its own fabric: " +
                            "OperationalCredentialsCluster.cpp:885-897 says that is success",
                    ),
                )
            }
            .getOrNull()
        val outcome = classify(target, response, index)
        val answer = response
        if (answer == null || answer.isSuccess) reportFabricLeaveEvent(opening.im, ::emit, index)
        else if (answer.status == NodeOperationalCertStatus.INVALID_FABRIC_INDEX) {
            emit(
                ProvisionEvent.FabricRemovalRefused(
                    "the device answered InvalidFabricIndex for index $index: this record's fabric is not on the " +
                        "device — factory-reset, or removed by whoever commissioned it",
                    RunStop.STORAGE_LOST,
                ),
            )
        } else {
            emit(ProvisionEvent.FabricRemovalRefused(response.describe(), RunStop.SECOND_FABRIC_INSTALLED))
        }
        if (outcome.verdict == Verdict.REMOVED && before != null) {
            emit(
                ProvisionEvent.FabricRemoved(
                    fabricIndex = index,
                    fabricsBefore = before,
                    fabricsAfter = before - 1 - clearedAlongside,
                    note = if (clearedAlongside == 0) null else
                        "removed together with $clearedAlongside other fabric(s) at ${opening.address}",
                ),
            )
        }
        return outcome
    }

    /**
     * The retry a refused cross-fabric invoke earns: this record, on a session opened with its own keys. The same
     * [classify] reads that answer as reads every batched one, so the two paths cannot disagree about what a
     * refusal was. The count is read beforehand always and afterwards only where the session can still answer -
     * a session opened as the target's own dies with that fabric, and asking it anyway buys a full timeout that
     * ends in an absence the card then has to explain away. A socket that goes before answering is the
     * documented shape of a success, not a reason to re-ask.
     */
    private suspend fun removePerRecord(target: Target): RecordOutcome {
        val index = checkNotNull(target.fabricIndex) { "a target that reached the wire has an index" }
        val opening = try {
            OperationalAccess.open(target.material)
        } catch (failure: Exception) {
            return RecordOutcome(
                target,
                openFailureVerdict(failure),
                "a session of its own could not be opened either: ${failure.message}",
            )
        }
        try {
            emit(ProvisionEvent.FabricRemovalStarted(index, opening.address))
            val credentials = OperationalCredentialsClient(opening.im)
            val before = runCatching { credentials.commissionedFabrics() }.getOrNull()
            val response = runCatching { credentials.removeFabric(index) }
                .onFailure { emit(ProvisionEvent.Trace("the socket died on the way back from RemoveFabric: $it")) }
                .getOrNull()
            val outcome = classify(target, response, index)
            if (response?.isSuccess != false) reportFabricLeaveEvent(opening.im, ::emit, index)
            val went = outcome.verdict in REMOVED_VERDICTS
            val after = if (went) null
            else runCatching { credentials.commissionedFabrics() }.getOrNull()
            when (outcome.verdict) {
                Verdict.REMOVED -> emit(
                    ProvisionEvent.FabricRemoved(
                        fabricIndex = index,
                        fabricsBefore = before,
                        fabricsAfter = after ?: before?.let { if (went) it - 1 else it },
                        note = "removed on a session of its own at ${opening.address}",
                    ),
                )
                Verdict.ALREADY_GONE -> emit(
                    ProvisionEvent.FabricRemovalRefused(
                        "the device answered InvalidFabricIndex for index $index: this record's fabric is not on " +
                            "the device — factory-reset, or removed by whoever commissioned it",
                        RunStop.STORAGE_LOST,
                    ),
                )
                else -> emit(
                    ProvisionEvent.FabricRemovalRefused(
                        outcome.detail ?: response?.describe() ?: "the device refused the removal",
                        RunStop.SECOND_FABRIC_INSTALLED,
                    ),
                )
            }
            return outcome
        } finally {
            opening.close("per-record removal finished")
        }
    }

    /**
     * The device's answer, in its own status space: a socket that went before answering is success,
     * `InvalidFabricIndex` is a record to clear, and an interaction-model refusal of the command itself is
     * firmware that predates it. Both paths - batched and per-record - read the answer through this one table.
     */
    private fun classify(target: Target, response: OperationalCredentialsClient.NocResult?, index: Int) = when {
        response == null -> RecordOutcome(
            target,
            Verdict.REMOVED,
            "the session closed before answering, which removing a fabric is documented to do",
        )
        response.isSuccess -> RecordOutcome(target, Verdict.REMOVED, null)
        response.status == NodeOperationalCertStatus.INVALID_FABRIC_INDEX -> RecordOutcome(
            target,
            Verdict.ALREADY_GONE,
            "no fabric occupies index $index on the device",
        )
        response.interactionModelStatus &&
            response.status in setOf(ImStatus.INVALID_COMMAND, ImStatus.UNSUPPORTED_COMMAND) -> RecordOutcome(
            target,
            Verdict.REFUSED,
            "${ImStatus.name(response.status)}: this firmware predates RemoveFabric",
        )
        else -> RecordOutcome(target, Verdict.REFUSED, response.describe())
    }

    private fun emit(event: ProvisionEvent) = onProgress(event)

    companion object {
        private val REMOVED_VERDICTS = setOf(Verdict.REMOVED, Verdict.ALREADY_GONE)

        /** The records a batch can be handed: everything the store holds. */
        fun targetsOf(materials: List<FabricMaterial>): List<Target> = materials.map {
            Target(fabricId = it.fabricId, material = it)
        }
    }
}

/**
 * Whether an operational session that failed to open was answered at all. The two readings send a person in
 * opposite directions — *unreachable* says move the device closer and press again, a refusal says the record this
 * phone is holding is stale and pressing again cannot help — so they cannot share a verdict, and a refused handshake
 * has been read as a reachability complaint here before.
 *
 * A timeout and a link failure are an absence: nothing came back. A [MatterException] is the device's own answer
 * about a handshake it took the trouble to reject, which includes `NO_SHARED_TRUST_ROOT` — the reading of that answer
 * is not *the device is out of range* but *this device no longer knows these keys*, which is what a reset looks like
 * from here.
 */
internal fun openFailureVerdict(failure: Throwable): FabricBatchRemoval.Verdict = when (failure) {
    is RequestTimeoutException, is LinkFailure, is java.io.IOException -> FabricBatchRemoval.Verdict.UNREACHABLE
    is MatterException -> FabricBatchRemoval.Verdict.REFUSED
    else -> FabricBatchRemoval.Verdict.UNREACHABLE
}

/** `Basic Information`: the cluster that logs a fabric leaving, among other things (Core Spec 11.2.6.7). */
private const val CLUSTER_BASIC_INFORMATION = 0x0028

/**
 * Asks the device for its own record of a fabric leaving: the `Leave` event of the Basic Information cluster
 * (event 2, whose payload names the fabric that went), which a firmware with an event store logs at the moment
 * `RemoveFabric` takes effect. Asked by both removal paths, batched and per-record, because the question and its
 * four answers are the same whoever asked and whichever session it travels on.
 *
 * What comes back is worth reading whichever way it goes. The event is fabric-scoped, so the device that logged
 * it for the fabric now gone has nothing left to authorise *this* session to see it with - an empty answer is a
 * device behaving as specified, not one that forgot. A status is the device saying its event store is not there
 * or not reachable, which is a different fact and gets a different sentence. And no answer at all means the
 * socket went before the reply did, which is what removing one's own fabric usually does.
 */
internal suspend fun reportFabricLeaveEvent(
    im: ImClient,
    emit: (ProvisionEvent) -> Unit,
    fabricIndex: Int,
) {
    // The session this read travels on is the one the removal just invalidated, so the honest expectation is that
    // nothing answers. [MrpConfig.Observation] is the budget for a question asked only to find out what a device
    // remembers, and the fail-safe is gone by now anyway - paying a post-arm minute for a diagnostic would be the
    // run blaming the device for its own patience.
    val reply = runCatching {
        im.readEvents(
            listOf(EventPath(0, CLUSTER_BASIC_INFORMATION, EVENT_LEAVE)),
            fabricFiltered = false,
            timeout = MrpConfig.Observation,
        )
    }
    val reports = reply.getOrNull()?.events.orEmpty()
    val logged = reports.filterIsInstance<EventReport.Logged>().firstOrNull()
    val refused = reports.filterIsInstance<EventReport.Refused>().firstOrNull()
    emit(
        when {
            reply.isFailure -> ProvisionEvent.Trace(
                "asked the device for its Leave event and the socket did not answer: " +
                    reply.exceptionOrNull()?.message,
            )
            logged != null -> {
                // The payload of the `Leave` event is one field: the fabric that left. Reading it back is the
                // point of asking - it is the device's own statement of which fabric it dropped, not this run's
                // recollection of which index it used.
                val named = logged.data?.intAt(0)?.toInt()
                ProvisionEvent.Trace(
                    "the device logged Leave for fabric ${named ?: fabricIndex}" +
                        (logged.eventNumber?.let { ", event number $it" } ?: ""),
                )
            }
            refused != null -> ProvisionEvent.Trace(
                "the device refused the Leave read with ${ImStatus.name(refused.status)}: it keeps no event " +
                    "store this session may read, so the fabric's going away is unrecorded on the device",
            )
            else -> ProvisionEvent.Trace(
                "the device answered the Leave read with nothing: the event log belongs to the fabric that just " +
                    "went, and this run no longer holds a fabric to be shown it with",
            )
        },
    )
}

/** The `Leave` event: `StartUp` 0, `ShutDown` 1, `Leave` 2, `ReachableChanged` 3. */
private const val EVENT_LEAVE = 0x0002
