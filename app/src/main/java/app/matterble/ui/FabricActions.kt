package app.matterble.ui

import app.matterble.fabric.StoredFabric
import app.matterble.protocol.MatterException
import app.matterble.protocol.commission.FabricBatchRemoval
import app.matterble.protocol.msg.RequestTimeoutException
import app.matterble.protocol.transport.LinkFailure

/**
 * How a wire answer has to be read: not whether it succeeded, but what the user owes next. Refused and unreachable
 * both stop the action, and they differ only in whether trying again is worth the wait, so the three severities
 * carry that difference and the words carrying it are chosen per code rather than per colour — a colour alone says
 * nothing to a screen reader, and this screen is read out loud over a bench.
 */
enum class NoticeSeverity {
    /** Done, or success wearing the disguise of a dropped socket. */
    NEUTRAL,

    /** Stopped, retryable, and worth another press once something changes. */
    WARNING,

    /** Stopped because the target or the wire is wrong; pressing again changes nothing. */
    ERROR,
}

/**
 * How a notice code is to be read. Spelled out per code rather than derived from a suffix, because words the codes
 * share mean opposite things: a window refused by a device that is busy is worth another press in a minute, and a
 * removal refused because the firmware has no such command is not.
 */
internal fun severityOf(code: String): NoticeSeverity = when (code) {
    "WINDOW_REOPENED", "REMOVAL_DONE", "REMOVAL_ALL_CLEARED", "REMOVAL_NOTHING_KEPT",
    "FABRIC_KEPT", "HANDOFF_COPIED", "PAIRING_COPIED", "MANUAL_COPIED", "IMPORT_KEPT", "FORGET_CLEAN",
    "ADDRESSES_COPIED",
    -> NoticeSeverity.NEUTRAL

    "REMOVAL_UNREACHABLE", "REMOVAL_REFUSED", "IMPORT_REFUSED" -> NoticeSeverity.ERROR

    // Dropping a claim is not a failure and is not a success: the fabric may still be on the device with no handle
    // left on it, which is a fact the person has to be able to act on later.
    "FABRIC_CLAIM_DROPPED" -> NoticeSeverity.WARNING

    else -> NoticeSeverity.WARNING
}

/** A stage's answer, in the shape the card renders. */
internal fun FinishNotice.toWireNotice(): WireNotice = WireNotice(code, detail, severityOf(code))

/** Verdicts that leave this phone's claim on the fabric standing, so its record stays where it is. */
internal val RETAINED_VERDICTS = setOf(
    FabricBatchRemoval.Verdict.REFUSED,
    FabricBatchRemoval.Verdict.UNREACHABLE,
    FabricBatchRemoval.Verdict.NO_CASE_IDENTITY,
    FabricBatchRemoval.Verdict.CONFIRM_UNCOMMISSION,
)

/** Verdicts that mean this phone stopped claiming that fabric, whoever ends up holding it. */
private val CLEARED_VERDICTS = setOf(
    FabricBatchRemoval.Verdict.REMOVED,
    FabricBatchRemoval.Verdict.ALREADY_GONE,
    FabricBatchRemoval.Verdict.FORGOTTEN,
)

/**
 * One answer from the wire, attached to the control that asked.
 *
 * Two controls on this screen put a command on the wire, and each needs its own slot: a single notice field is
 * overwritten by whichever action finished last, which is how a batch removal's verdict came to be printed under
 * the window button. [code] is what `strings.xml` has words for; [detail] is the device's or the codec's own text,
 * quoted rather than paraphrased.
 */
data class WireNotice(
    val code: String,
    val detail: String?,
    val severity: NoticeSeverity,
)

/**
 * One fabric the batch touched, as the receipt table renders it: identity here rather than on the primary card,
 * because a fabric id is only interesting once something has been refused about it.
 */
data class RemovalRow(
    val fabricHex: String,
    val address: String,
    val fabricIndex: Int?,
    val verdict: FabricBatchRemoval.Verdict,
    val detail: String?,
) {
    val cleared: Boolean get() = verdict in CLEARED_VERDICTS
}

/**
 * A batch that never reached a verdict, which is a reachability story rather than a refusal: nothing was answered,
 * so nothing on the trail explains it and the reason has to go into the notice the screen shows. The exception that
 * is a [MatterException] naming a refused handshake or an unusable record is the protocol's own verdict on the CASE
 * open, and the screen quotes it as a refusal.
 */
internal fun removalFailureNotice(failure: Throwable): WireNotice = when (failure) {
    is RequestTimeoutException,
    is LinkFailure,
    -> WireNotice("REMOVAL_UNREACHABLE", failure.message, NoticeSeverity.ERROR)

    else -> WireNotice(
        "REMOVAL_REFUSED",
        failure.message ?: failure.javaClass.simpleName,
        NoticeSeverity.ERROR,
    )
}

/** The batch's answers as rows, in the order the device was worked: grouped by address, then by index. */
internal fun removalRows(outcome: FabricBatchRemoval.Outcome): List<RemovalRow> = outcome.groups.flatMap { group ->
    group.outcomes.map { record ->
        RemovalRow(
            fabricHex = unsignedHex(record.target.fabricId),
            address = group.address.ifBlank { "—" },
            fabricIndex = record.target.fabricIndex,
            verdict = record.verdict,
            detail = record.detail,
        )
    }
}

/**
 * What the batch's overall answer is, as one notice: every record cleared says done, a deferred device says what
 * agreeing costs, and a mixture says which part did not happen. The count of fabrics left on this phone is stated
 * by the screen from its own list rather than from here, because the store and not this answer is the authority on
 * what is kept.
 */
internal fun removalNoticeOf(outcome: FabricBatchRemoval.Outcome): WireNotice {
    val rows = removalRows(outcome)
    val verdicts = rows.map { it.verdict }
    // The device's own words about one fabric stay on the rows, where the fabric they describe is named. Lifted into
    // the summary they became a hex-bearing sentence about a handshake, printed above two rows that said the same
    // thing in the two lines the layout had left it — a protocol dump read as user copy. The count, which is an
    // arithmetic the reader can check, is the one detail the summary keeps.
    val detail = removalCountDetail(outcome)
    return when {
        outcome.needsConfirmation -> WireNotice("REMOVAL_CONFIRM_OWED", detail, NoticeSeverity.WARNING)
        rows.isEmpty() -> WireNotice("REMOVAL_NOTHING_KEPT", null, NoticeSeverity.NEUTRAL)
        rows.all { it.verdict == FabricBatchRemoval.Verdict.REMOVED } ->
            WireNotice("REMOVAL_DONE", detail, NoticeSeverity.NEUTRAL)
        verdicts.all { it in CLEARED_VERDICTS } -> WireNotice("REMOVAL_ALL_CLEARED", detail, NoticeSeverity.NEUTRAL)
        verdicts.all { it == FabricBatchRemoval.Verdict.UNREACHABLE } ->
            WireNotice("REMOVAL_UNREACHABLE", detail, NoticeSeverity.ERROR)
        verdicts.all { it == FabricBatchRemoval.Verdict.REFUSED } ->
            WireNotice("REMOVAL_REFUSED", detail, NoticeSeverity.ERROR)
        else -> WireNotice("REMOVAL_PART", detail, NoticeSeverity.WARNING)
    }
}

/**
 * The device's own arithmetic, which is the only proof a removal took effect: a socket that dies after answering is
 * success, so the count is the observation. Where the count fell to nothing the device is uncommissioned rather than
 * handed on, and that difference is what these sentences have to carry. The number stated as *after* is the device's
 * answer where the batch got one and this call's own subtraction where it did not - see [fabricsAfter] for why the
 * second is as good as the first, and why `null` here means the device was never asked rather than counted nothing.
 */
private fun removalCountDetail(outcome: FabricBatchRemoval.Outcome): String? =
    outcome.groups.filter { it.fabricsBefore != null }.joinToString("; ") { group ->
        val before = group.fabricsBefore ?: 0
        "${group.address}: $before commissioned ${if (before == 1) "fabric" else "fabrics"} before, " +
            (fabricsAfter(group) ?: before) + " after" +
            (if (group.foreignFabricsRemain == true) " (a fabric this phone holds no keys to is left)" else "")
    }.takeIf { it.isNotBlank() }

/**
 * How many fabrics the device counts now: its answer to the read when the batch got one, and where the read rode the
 * fabric that was just removed — the ordinary way a last removal answers, by dropping the session before the read
 * goes out — the count it gave beforehand minus the removals this call confirmed. Null only where no count was ever
 * read, because a batch that never saw a number has no arithmetic to fall back on either.
 *
 * The read is skipped, not failed, in exactly that situation: `FabricBatchRemoval` asks for the count afterwards
 * only where the session can still answer, because asking a session its own removal invalidated costs a full
 * timeout and returns nothing - which the card used to print as *nothing counted after*, about a device that was
 * quite plainly still holding the second commissioner's fabric.
 */
internal fun fabricsAfter(group: FabricBatchRemoval.GroupOutcome): Int? =
    group.fabricsAfter ?: group.fabricsBefore?.minus(group.removedCount)

/** The same answer for a whole batch: the last device worked is the device the screen's one line is about. */
internal fun fabricsAfter(outcome: FabricBatchRemoval.Outcome): Int? =
    outcome.groups.lastOrNull()?.let { fabricsAfter(it) }

/**
 * Which kept fabric *Open the window again* has to act on, when the screen no longer shows one control per record.
 * The fabric this run installed is the answer more often than not; after a reboot the record pointing at the
 * address the hand-off names is the next-best evidence of the same device, and a lone record needs no evidence
 * because there is nothing to choose against. Anything else is left unanswered rather than guessed: the caller
 * renders that as the ambiguity it is.
 */
internal fun reopenTargetFor(
    installedFabricId: Long?,
    handoffAddress: String?,
    records: List<StoredFabric>,
): StoredFabric? {
    records.firstOrNull { record -> installedFabricId != null && record.fabricId == installedFabricId }?.let {
        return it
    }
    val atHandoffAddress = records.filter { record ->
        handoffAddress != null && record.deviceAddress == handoffAddress
    }
    if (atHandoffAddress.size == 1) return atHandoffAddress.single()
    return records.singleOrNull()
}

/**
 * The manual pairing code as it is read off a label: digits in runs of five, so a person transcribing it can tell
 * how many they have typed. The boundaries here are the transcription convention, not the payload's — the fields
 * those digits encode are printed under their own names in the diagnostics, where a misread digit is checked
 * against them rather than against a guess.
 */
internal fun groupManualCode(digits: String): String {
    val plain = digits.filter { it.isDigit() }
    if (plain.length <= 5) return plain
    return plain.chunked(5).joinToString(" ")
}

/** Fabric ids are unsigned 64-bit values; the trail and the device's own reads print them this way. */
internal fun unsignedHex(value: Long): String =
    "0x" + java.lang.Long.toUnsignedString(value, 16).uppercase().padStart(16, '0')
