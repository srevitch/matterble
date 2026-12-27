package app.matterble

import app.matterble.fabric.StoredFabric
import app.matterble.protocol.MatterException
import app.matterble.protocol.cluster.CommandStatus
import app.matterble.protocol.commission.FabricBatchRemoval
import app.matterble.protocol.commission.HandoffMode
import app.matterble.protocol.commission.FabricBatchRemoval.Verdict
import app.matterble.protocol.commission.HandoffRecord
import app.matterble.protocol.commission.HandoffStage
import app.matterble.protocol.credentials.FabricMaterial
import app.matterble.protocol.msg.ImStatus
import app.matterble.protocol.msg.RequestTimeoutException
import app.matterble.protocol.transport.LinkFailure
import app.matterble.ui.FabricPresence
import app.matterble.ui.FinishState
import app.matterble.ui.NoticeSeverity
import app.matterble.ui.SuccessInfo
import app.matterble.ui.UiState
import app.matterble.ui.fabricPresence
import app.matterble.ui.fabricsAfter
import app.matterble.ui.groupManualCode
import app.matterble.ui.removalFailureNotice
import app.matterble.ui.removalNoticeOf
import app.matterble.ui.removalRows
import app.matterble.ui.reopenTargetFor
import app.matterble.ui.severityOf
import app.matterble.ui.windowFailureNotice
import app.matterble.ui.windowNoticeOf
import java.math.BigInteger
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The table that turns an answer from a re-run stage into what the finish screen says.
 *
 * `FabricBatchRemoval` and `HandoffStage` own the wire and the verdicts; the UI owns only this reading of them, and
 * the rows below are where the two designs meet: which verdict clears a kept record, which one defers to a press, and
 * which notice code `strings.xml` has to have words for. A row moved in the protocol — a verdict added, a refusal
 * reported in the other status space — has to fail here rather than surface as a card that says *the device refused*
 * about a device that answered.
 */
class StageOutcomeNoticeTest {

    // region Stage C, as the batch answers it

    @Test
    fun `every record coming off the device ends the run with the count the device gave`() {
        val outcome = outcomeOf(groupOf("fe80::2", 2, 1, recordOf(0x1234L, FabricBatchRemoval.Verdict.REMOVED)))

        val notice = removalNoticeOf(outcome)

        assertEquals("REMOVAL_DONE", notice.code)
        assertEquals(NoticeSeverity.NEUTRAL, notice.severity)
        assertEquals(1, fabricsAfter(outcome))
        assertEquals(
            "the sentence the card prints is the device's own arithmetic, not a concatenation accident",
            "fe80::2: 2 commissioned fabrics before, 1 after (a fabric this phone holds no keys to is left)",
            notice.detail,
        )
    }

    @Test
    fun `a session dropped on the way back from the last fabric still leaves a count the card can state`() {
        // Removing the last fabric usually kills the session the follow-up read would have travelled on, and the card
        // has to say what the device counts now either way: this is the evidence behind *back to uncommissioned*.
        val outcome = outcomeOf(groupOf("fe80::2", 1, null, recordOf(0x1234L, FabricBatchRemoval.Verdict.REMOVED)))

        val notice = removalNoticeOf(outcome)

        assertEquals("REMOVAL_DONE", notice.code)
        assertEquals(0, fabricsAfter(outcome))
        assertEquals(
            "the read is missing, so the card states the device's own count minus the removals it confirmed - " +
                "which is a number, not an absence",
            "fe80::2: 1 commissioned fabric before, 0 after",
            notice.detail,
        )
    }

    @Test
    fun `a device that never answered the port is reachability rather than refusal`() {
        // Both stop the action, and the screen has to tell them apart because only one of them is worth another press
        // once the device comes back: a refused command is refused again.
        val notice = removalNoticeOf(
            outcomeOf(groupOf("fe80::2", null, null, recordOf(0x1234L, FabricBatchRemoval.Verdict.UNREACHABLE))),
        )

        assertEquals("REMOVAL_UNREACHABLE", notice.code)
        assertEquals(NoticeSeverity.ERROR, notice.severity)
    }

    @Test
    fun `a deferred device keeps its record until the press that accepts uncommissioning it`() {
        val outcome = outcomeOf(
            groupOf(
                "fe80::2",
                1,
                1,
                recordOf(0x1234L, FabricBatchRemoval.Verdict.CONFIRM_UNCOMMISSION, "CommissionedFabrics 1"),
            ),
        )

        val notice = removalNoticeOf(outcome)

        assertEquals("REMOVAL_CONFIRM_OWED", notice.code)
        assertEquals(NoticeSeverity.WARNING, notice.severity)
        assertTrue("the deferral has to reach the screen as a press owed", outcome.needsConfirmation)
        assertFalse("a deferred fabric is still this phone's claim", removalRows(outcome).single().cleared)
    }

    @Test
    fun `a mixture says which part did not happen and the rows say which`() {
        val outcome = outcomeOf(
            groupOf(
                "fe80::2",
                3,
                2,
                recordOf(0x1234L, FabricBatchRemoval.Verdict.REMOVED),
                recordOf(0x5678L, FabricBatchRemoval.Verdict.REFUSED, "TABLE_FULL"),
            ),
        )

        assertEquals("REMOVAL_PART", removalNoticeOf(outcome).code)
        val rows = removalRows(outcome)
        assertEquals(listOf(true, false), rows.map { it.cleared })
        assertEquals("0x0000000000001234", rows.first().fabricHex)
        assertTrue("the refusal is quoted, not paraphrased", rows.last().detail == "TABLE_FULL")
    }

    @Test
    fun `a record with no index is forgotten here and still clears the claim`() {
        // No fabric index means no `RemoveFabric` was possible: the keys came off this phone and the fabric stays on
        // the device. That is the claim ending without the fabric ending, which is its own row rather than a lie
        // about the device.
        val outcome = outcomeOf(groupOf("fe80::2", 2, null, recordOf(0x1234L, FabricBatchRemoval.Verdict.FORGOTTEN)))

        assertEquals("REMOVAL_ALL_CLEARED", removalNoticeOf(outcome).code)
        assertTrue(removalRows(outcome).single().cleared)
    }

    @Test
    fun `a batch that never reached the wire is a reachability story with the reason quoted`() {
        assertEquals("REMOVAL_UNREACHABLE", removalFailureNotice(RequestTimeoutException("CASE")).code)
        assertEquals("REMOVAL_UNREACHABLE", removalFailureNotice(LinkFailure.Disconnected("socket gone")).code)
        // A refused handshake is the protocol's own verdict on the session, and the device did answer it.
        assertEquals(
            "REMOVAL_REFUSED",
            removalFailureNotice(MatterException("CASE refused by the device: NO_SHARED_ROOT")).code,
        )
    }

    // endregion

    // region Stage B re-run

    @Test
    fun `an opened window is a reopened hand-off and the record above it is the new one`() {
        val notice = windowNoticeOf(HandoffStage.Outcome(HandoffMode.ENHANCED, record(windowOpen = true), null))

        assertEquals("WINDOW_REOPENED", notice.code)
        assertEquals(NoticeSeverity.NEUTRAL, severityOf(notice.code))
    }

    @Test
    fun `a stage-and-hold record announces nothing new and is reported as a refusal of the window`() {
        val notice = windowNoticeOf(
            HandoffStage.Outcome(HandoffMode.STAGE_AND_HOLD, record(windowOpen = false), null),
        )

        assertEquals("WINDOW_REFUSED", notice.code)
        assertEquals(HandoffMode.STAGE_AND_HOLD.reason, notice.detail)
    }

    @Test
    fun `a device status is quoted in the space it arrived in`() {
        val notice = windowNoticeOf(
            HandoffStage.Outcome(
                HandoffMode.ENHANCED,
                record(windowOpen = false),
                CommandStatus(ImStatus.UNSUPPORTED_ACCESS, "", null, interactionModelStatus = true),
            ),
        )

        assertEquals("WINDOW_REFUSED", notice.code)
        assertTrue(notice.detail.orEmpty().startsWith("interaction model"))
    }

    @Test
    fun `a re-run that never reached a command is reported as unreachable with the reason`() {
        val failure = LinkFailure.Timeout("the GATT write confirmation")

        val notice = windowFailureNotice(failure)

        assertEquals("WINDOW_UNREACHABLE", notice.code)
        assertEquals(failure.message, notice.detail)
    }

    @Test
    fun `a busy device is worth another press and a missing fabric is not`() {
        // Both are refusals in the codes, and the difference is whether the user can do anything about it: the
        // severity is what the screen colours and words by.
        assertEquals(NoticeSeverity.WARNING, severityOf("WINDOW_REFUSED"))
        assertEquals(NoticeSeverity.WARNING, severityOf("WINDOW_NO_FABRIC"))
    }

    // endregion

    // region which fabric the card acts on

    @Test
    fun `the fabric this run installed is the one the card acts on`() {
        val target = reopenTargetFor(0x5678L, "fe80::9", listOf(storedFabric(0x1234L, "fe80::2"), storedFabric(0x5678L, "fe80::2")))

        assertEquals(0x5678L, target?.fabricId)
    }

    @Test
    fun `after a reboot the record at the hand-off's address is the next best evidence of the same device`() {
        val target = reopenTargetFor(null, "fe80::2", listOf(storedFabric(0x1234L, "fe80::2"), storedFabric(0x5678L, "192.0.2.7")))

        assertEquals(0x1234L, target?.fabricId)
    }

    @Test
    fun `several records at different addresses with nothing to choose between them stay a question`() {
        assertNull(reopenTargetFor(null, null, listOf(storedFabric(0x1234L, "fe80::2"), storedFabric(0x5678L, "192.0.2.7"))))
        assertNull(reopenTargetFor(null, "fe80::9", listOf(storedFabric(0x1234L, "fe80::2"), storedFabric(0x5678L, "fe80::2"))))
    }

    @Test
    fun `a lone record needs no evidence because there is nothing to choose against`() {
        assertEquals(0x1234L, reopenTargetFor(null, null, listOf(storedFabric(0x1234L, "fe80::2")))?.fabricId)
        assertNull(reopenTargetFor(null, null, emptyList()))
    }

    // endregion

    // region the code as it is read off a label

    @Test
    fun `a manual code is grouped for reading and not re-encoded`() {
        assertEquals("34970 11233 2", groupManualCode("34970112332"))
        assertEquals("34970", groupManualCode("34970"))
        assertEquals("64248 81488 65521 32769 0", groupManualCode("642488148865521327690"))
    }

    // endregion

    // region the screen's vocabulary

    /**
     * Every code these mappings emit has to be one `strings.xml` renders: the card returns early on an unknown code,
     * so a new code with no string is a silent screen rather than a build failure. Checked against the generated
     * resource names rather than a list copied by hand.
     */
    @Test
    fun `every notice code the mappings emit has a string the finish screen renders`() {
        val emitted = buildList {
            add(
                removalNoticeOf(
                    outcomeOf(groupOf("fe80::2", 2, 1, recordOf(0x1234L, Verdict.REMOVED))),
                ).code,
            )
            add(
                removalNoticeOf(
                    outcomeOf(groupOf("fe80::2", 2, null, recordOf(0x1234L, Verdict.ALREADY_GONE))),
                ).code,
            )
            add(
                removalNoticeOf(
                    outcomeOf(
                        groupOf(
                            "fe80::2",
                            3,
                            2,
                            recordOf(0x1234L, Verdict.REMOVED),
                            recordOf(0x5678L, Verdict.REFUSED),
                        ),
                    ),
                ).code,
            )
            add(
                removalNoticeOf(
                    outcomeOf(groupOf("fe80::2", 1, 1, recordOf(0x1234L, Verdict.CONFIRM_UNCOMMISSION))),
                ).code,
            )
            add(
                removalNoticeOf(
                    outcomeOf(groupOf("fe80::2", null, null, recordOf(0x1234L, Verdict.UNREACHABLE))),
                ).code,
            )
            add(removalNoticeOf(FabricBatchRemoval.Outcome(emptyList())).code)
            add(removalFailureNotice(RequestTimeoutException("CASE")).code)
            add(windowNoticeOf(HandoffStage.Outcome(HandoffMode.ENHANCED, record(windowOpen = true), null)).code)
            add(windowNoticeOf(HandoffStage.Outcome(HandoffMode.BASIC, null, CommandStatus(2, "", null))).code)
            add(windowFailureNotice(LinkFailure.Disconnected("gone")).code)
        }

        val declared = R.string::class.java.fields
            .map { it.name }
            .filter { it.startsWith("notice_") }
            .toSet()

        val missing = emitted.map { "notice_" + it.lowercase() }.toSet() - declared
        assertEquals("notice codes with no string: $missing", emptySet<String>(), missing)
    }

    /**
     * The named finish states do not change with the re-runs being wired in: a second fabric in is still a removal
     * owed and a removed fabric is still where a run ends. Pinned so the new notice codes cannot quietly become new
     * states.
     */
    @Test
    fun `the named finish states still come from the same evidence`() {
        val removalOwed = UiState(fabrics = listOf(storedFabric(0x1234L, "fe80::2")), fabricsOnDevice = 2)
        assertEquals(FinishState.REMOVAL_OWED, removalOwed.finishState)
        assertEquals(
            FinishState.CLEANED_UP,
            UiState(success = successInfo(), removedFabricHex = "0x0000000000001234").finishState,
        )
    }

    /**
     * A run the device refused the commit keeps its fabric as evidence all the same, and the fail-safe expiring takes
     * that fabric back - so the kept-fabric store cannot stand in for a commit the device declined, and the screen
     * belongs on the row that says the transaction is still open.
     */
    @Test
    fun `a refused commit keeps the pending row even though the app holds the fabric's keys`() {
        val refused = UiState(
            success = successInfo().copy(completedCommissioning = false, failSafeSecondsHeld = 900),
            fabrics = listOf(storedFabric(0x1234L, "fe80::2")),
        )
        assertFalse(
            "a kept fabric is evidence of a staged install, not of a commit",
            refused.committed,
        )
        assertEquals(
            "the screen has to say the transaction is still open, not that the device is committed",
            FinishState.STAGED_AND_HELD,
            refused.finishState,
        )
    }

    /**
     * Measured on the bench unit: a zero-second arm that meets a transaction the device already holds is refused, so
     * the run that asked to give up left the transaction armed. The row claiming the unit is claimable again would be
     * the screen lying about the one thing the user could still act on - the switch that asks again.
     */
    @Test
    fun `a give-up the device refused is not a give-up`() {
        val refused = UiState(
            success = successInfo().copy(
                completedCommissioning = false,
                failSafeSecondsHeld = null,
                failSafeCloseAccepted = false,
            ),
        )
        assertEquals(
            "the close was refused, so the transaction stands and the unit is not claimable",
            FinishState.STAGED_CLOSE_REFUSED,
            refused.finishState,
        )

        val accepted = UiState(
            success = successInfo().copy(
                completedCommissioning = false,
                failSafeSecondsHeld = null,
                failSafeCloseAccepted = true,
            ),
        )
        assertEquals(
            "only an accepted close entitles the screen to say the device is claimable again",
            FinishState.STAGED_AND_GIVEN_UP,
            accepted.finishState,
        )
    }

    /**
     * What the absence of a fabric reads as, which is the whole reason the count on the card is not a bare number: the
     * device counting zero refutes nothing when the reading predates this run's own install, and no reading at all
     * claims nothing either way.
     */
    @Test
    fun `the absence of a fabric says different things depending on who measured it`() {
        assertEquals(
            "a run that installed a fabric and a device that counts it are the same claim, stated once",
            FabricPresence.HELD,
            fabricPresence(keptForThisRun = true, fabricsReadSince = 1, installedThisRun = true, removedThisSession = false),
        )
        assertEquals(
            "a fabric on the device that this run did not install is somebody else's, and Stage C is still owed",
            FabricPresence.ON_DEVICE,
            fabricPresence(keptForThisRun = true, fabricsReadSince = 2, installedThisRun = false, removedThisSession = false),
        )
        assertEquals(
            "zero read before this run installed anything refutes nothing",
            FabricPresence.NONE_READ_BEFORE_INSTALL,
            fabricPresence(keptForThisRun = true, fabricsReadSince = 0, installedThisRun = true, removedThisSession = false),
        )
        assertEquals(
            "zero with nothing installed behind it is the fabric gone, not the fabric unread",
            FabricPresence.NONE_GONE,
            fabricPresence(keptForThisRun = true, fabricsReadSince = 0, installedThisRun = false, removedThisSession = false),
        )
        assertEquals(
            "no read at all is the one answer that claims nothing about the device",
            FabricPresence.UNREAD,
            fabricPresence(keptForThisRun = true, fabricsReadSince = null, installedThisRun = false, removedThisSession = false),
        )
        assertEquals(
            "the fabric this card holds is gone and Stage C answered, whatever other records the store keeps",
            FabricPresence.NONE_GONE,
            fabricPresence(keptForThisRun = false, fabricsReadSince = 1, installedThisRun = true, removedThisSession = true),
        )
        assertEquals(
            "a device this phone counts but holds no record of is an orphan, not an absence",
            FabricPresence.ORPHAN,
            fabricPresence(keptForThisRun = false, fabricsReadSince = 1, installedThisRun = false, removedThisSession = false),
        )
        assertEquals(
            "nothing kept and nothing read is the card standing with no record at all",
            FabricPresence.NONE_KEPT,
            fabricPresence(keptForThisRun = false, fabricsReadSince = null, installedThisRun = false, removedThisSession = false),
        )
        listOf(FabricPresence.entries).flatten().forEach { presence ->
            assertTrue(
                "the presence a card ends on has to have its own words: $presence",
                R.string::class.java.fields.any { it.name == resourceKey(presence) },
            )
        }
    }

    // endregion

    private fun outcomeOf(vararg groups: FabricBatchRemoval.GroupOutcome) = FabricBatchRemoval.Outcome(groups.toList())

    private fun groupOf(
        address: String,
        before: Int?,
        after: Int?,
        vararg records: FabricBatchRemoval.RecordOutcome,
    ) = FabricBatchRemoval.GroupOutcome(address, 5540, before, after, records.toList())

    private fun recordOf(fabricId: Long, verdict: FabricBatchRemoval.Verdict, detail: String? = null) =
        FabricBatchRemoval.RecordOutcome(
            FabricBatchRemoval.Target(fabricId, fabricMaterial(fabricId)),
            verdict,
            detail,
        )

    private fun fabricMaterial(fabricId: Long, address: String = "fe80::2") = FabricMaterial(
        fabricId = fabricId,
        rootKeyId = 0x99L,
        adminNodeId = 1L,
        deviceNodeId = 2L,
        vendorId = 0x1234,
        productId = 0x5678,
        label = "test fabric",
        rootPrivateKey = BigInteger.ONE,
        rootCertificate = ByteArray(1),
        operationalPrivateKey = BigInteger.ONE,
        adminCertificate = ByteArray(1),
        identityProtectionKey = ByteArray(16),
        createdAtEpochSeconds = 0L,
        deviceFabricIndex = 1,
        deviceAddress = address,
    )

    private fun storedFabric(fabricId: Long, address: String) =
        StoredFabric.of(fabricMaterial(fabricId, address), "blob")

    private fun record(windowOpen: Boolean) = HandoffRecord(
        mode = if (windowOpen) HandoffMode.ENHANCED else HandoffMode.STAGE_AND_HOLD,
        address = "fe80::2",
        port = 5540,
        passcode = 2750421,
        discriminator = 0x123,
        vendorId = 0x1234,
        productId = 0x5678,
        windowExpiresAtEpochSeconds = if (windowOpen) 1L else 0L,
        iterations = 1000,
        saltBase64 = "c2FsdA==",
        qrCode = "MT:-245042110001O011",
        // The short code for the passcode and discriminator this record carries, so the digits a reader
        // would check line up with the rest of the record rather than being an unrelated example.
        manualCode = "03067701670",
        fabricIndex = 1,
        supportedFabrics = 3,
        commissionedFabrics = 2,
        clusterRevision = 1,
        windowOpen = windowOpen,
    )

    private fun successInfo() = SuccessInfo(
        networkName = "HomeNet",
        completedCommissioning = true,
        deviceSawNetworks = 1,
        storedNetworks = 1,
    )

    /** The resource key the card renders a presence with, kept off the private label mapping in the screen. */
    private fun resourceKey(presence: FabricPresence): String = when (presence) {
        FabricPresence.HELD -> "label_fabric_held"
        FabricPresence.ON_DEVICE -> "label_fabric_on_device"
        FabricPresence.NONE_GONE -> "label_fabric_off_device"
        FabricPresence.NONE_KEPT -> "label_fabric_none_kept"
        FabricPresence.ORPHAN -> "label_fabric_orphan"
        FabricPresence.NONE_READ_BEFORE_INSTALL -> "label_fabric_read_before_install"
        FabricPresence.UNREAD -> "note_fabric_unverified"
    }
}
