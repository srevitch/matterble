package app.matterble.ui

import android.content.Intent
import android.util.Log
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import app.matterble.fabric.FabricStore
import app.matterble.fabric.epochSecondsNow
import app.matterble.protocol.ble.MatterAdvertisement
import app.matterble.protocol.cluster.RegulatoryLocationType
import app.matterble.protocol.commission.HandoffMode
import app.matterble.protocol.commission.HandoffRecord
import app.matterble.protocol.credentials.FabricMaterial
import app.matterble.wifi.WifiSecurityType
import app.matterble.wifi.securityFromName
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.withTimeoutOrNull
import java.util.concurrent.TimeUnit

/**
 * Scripted drive mode, so a commissioning attempt can be started from `adb` instead of by hand:
 *
 * ```
 * adb shell am start -n app.matterble.debug/app.matterble.ui.MainActivity \
 *   --es qr "MT:..." --es ssid MyWifi --es passphrase secret [--es security wpa] [--ez hidden true] \
 *   [--es location indoor] [--ez complete false] [--ez expire true] [--el timeout 300000] \
 *   [--ez tolerate_no_case true] [--ez probe_case_variants true]
 * ```
 *
 * A Thread run replaces the Wi-Fi trio with one extra: `--es thread_dataset <hex>` carries the border router's
 * operational dataset (the bytes `ot-ctl dataset active -x` prints), and its presence selects the Thread form, so
 * `ssid`/`passphrase`/`security`/`hidden` are then ignored.
 *
 * It fills exactly the state the forms fill, so nothing about the run diverges from a manual one, and the
 * run trail stays in logcat under [MatterViewModel.RUN_LOG_TAG] - the screen needs no observation at all.
 * Runtime permissions must already be granted (`pm grant` / `install -g`): a permission dialog would need
 * a finger. `timeout` widens the discovery wait, which is how a run is armed before the device has been
 * put into pairing mode.
 *
 * `tolerate_no_case` commits over the commissioning session when the operational handshake is refused, which is the
 * escape for a firmware lenient about the commit's session type or a responder too deaf to answer CASE;
 * `probe_case_variants` then re-asks the handshake with the CASE destination identifier derived a different way on
 * each attempt, so the trail records which of the digest's inputs this device hashes differently. Both sit behind a
 * commit, so either one on a `--ez expire true` run is said to be dropped rather than silently obeyed.
 */
data class AutoRunRequest(
    val pairingCode: String,
    /** The Thread operational dataset, when this drive run joins a Thread network; null is a Wi-Fi run. */
    val threadDataset: String? = null,
    val ssid: String,
    val passphrase: String,
    val security: WifiSecurityType,
    val sendCommissioningComplete: Boolean,
    val expireFailsafeNow: Boolean,
    /** Commit over the commissioning session when the operational CASE handshake is refused. */
    val tolerateNoCase: Boolean,
    /** Re-offer the CASE destination identifier derived a different way on each attempt after a refusal. */
    val probeCaseVariants: Boolean,
    val location: Int,
    /** The SSID is not broadcast; a scan that omits it is expected, not a warning. */
    val hiddenSsid: Boolean,
    val discoverTimeoutMs: Long,
)

/** Null unless the intent carries a pairing code, which is what distinguishes a drive-mode launch. */
fun autoRunRequestOf(intent: Intent?): AutoRunRequest? {
    val pairingCode = intent?.getStringExtra(EXTRA_QR)?.takeIf { it.isNotBlank() } ?: return null
    val security = securityFromName(intent.getStringExtra(EXTRA_SECURITY))
    return AutoRunRequest(
        pairingCode = pairingCode,
        threadDataset = intent.getStringExtra(EXTRA_THREAD_DATASET)?.takeIf { it.isNotBlank() },
        ssid = intent.getStringExtra(EXTRA_SSID).orEmpty(),
        passphrase = intent.getStringExtra(EXTRA_PASSPHRASE).orEmpty(),
        security = security,
        // The commit is the design's default path; `--ez complete false` is the Stage-A-only diagnostic.
        sendCommissioningComplete = intent.getBooleanExtra(EXTRA_COMPLETE, true),
        expireFailsafeNow = intent.getBooleanExtra(EXTRA_EXPIRE, false),
        // Both CASE options default to the protocol's own answer, which is the reference's behaviour: stop at a
        // refused handshake. They are named rather than assumed because a bench run is exactly the case the
        // reference's ordering was not written for.
        tolerateNoCase = intent.getBooleanExtra(EXTRA_TOLERATE_NO_CASE, false),
        probeCaseVariants = intent.getBooleanExtra(EXTRA_PROBE_CASE_VARIANTS, false),
        hiddenSsid = intent.getBooleanExtra(EXTRA_HIDDEN, false),
        location = intent.getStringExtra(EXTRA_LOCATION)?.let(RegulatoryLocationType::fromLabel)
            ?: RegulatoryLocationType.INDOOR_OR_OUTDOOR,
        discoverTimeoutMs = intent.getLongExtra(EXTRA_DISCOVER_TIMEOUT, DEFAULT_DISCOVER_TIMEOUT_MS),
    )
}

/**
 * Drives one attempt: pairing code, then the first advertisement the code's discriminator accepts, then
 * provisioning. A device that never announces ends the attempt; the UI stays where the manual flow would
 * leave it, so the log is the only difference from a run done by hand.
 */
@Composable
fun AutoRunEffect(viewModel: MatterViewModel, request: AutoRunRequest?, generation: Int) {
    LaunchedEffect(generation) {
        val run = request ?: return@LaunchedEffect
        Log.i(
            MatterViewModel.RUN_LOG_TAG,
            "drive mode: network=${if (run.threadDataset != null) "thread" else "wifi"} " +
                "ssid=${run.ssid} security=${run.security} hidden=${run.hiddenSsid} " +
                "complete=${run.sendCommissioningComplete} expire=${run.expireFailsafeNow} " +
                "tolerateNoCase=${run.tolerateNoCase} probeCaseVariants=${run.probeCaseVariants} " +
                "location=0x${run.location.toString(16)} discoverTimeoutMs=${run.discoverTimeoutMs}",
        )
        // A dataset extra selects the Thread form and fills it; the Wi-Fi trio is then not read, so the run
        // diverges from a manual Thread run in nothing but the door it came in.
        if (run.threadDataset != null) {
            viewModel.onNetworkTypeChanged(NetworkType.THREAD)
            viewModel.onThreadDatasetChanged(run.threadDataset)
        } else {
            viewModel.onSsidChanged(run.ssid)
            viewModel.onPassphraseChanged(run.passphrase)
            viewModel.onSecurityChanged(run.security)
            viewModel.onHiddenToggled(run.hiddenSsid)
        }
        viewModel.onSetupCodeChanged(run.pairingCode)
        viewModel.submitSetupCode()
        viewModel.toggleCompleteCommissioning(run.sendCommissioningComplete)
        if (run.expireFailsafeNow) viewModel.toggleExpireFailsafeNow(true)
        // The two CASE options are armed only when this run can act on them. Both sit behind the commit that
        // `--ez expire true` plans none of, and arming one the run is about to disown leaves the switch set for
        // whatever runs next — the run's own trail already says the option was dropped, so the state should agree.
        if (!run.expireFailsafeNow) {
            if (run.tolerateNoCase) viewModel.toggleTolerateNoCase(true)
            if (run.probeCaseVariants) viewModel.toggleProbeCaseVariants(true)
        }
        viewModel.onLocationChanged(run.location)

        val advertisement: MatterAdvertisement? = withTimeoutOrNull(run.discoverTimeoutMs) {
            viewModel.state
                .map { state -> state.visibleDevices.firstOrNull() }
                .filterNotNull()
                .first()
        }
        if (advertisement == null) {
            Log.w(MatterViewModel.RUN_LOG_TAG, "drive mode: no matching advertisement within ${run.discoverTimeoutMs} ms")
            return@LaunchedEffect
        }
        viewModel.selectDevice(advertisement)
        viewModel.startProvisioning()
        // Said after the run starts rather than before it: an option this run dropped belongs beside the run's own
        // answers, and the trail — logcat, since the screen states steps rather than lines — begins with the run.
        ignoredCaseOptionNoticeOf(run)?.let { viewModel.trail(it, LogKind.WARN) }
    }
}

/**
 * The trail line for a CASE option this run cannot act on, or null when nothing was asked in vain. Both options sit
 * behind the operational handshake of a commit — `tolerate_no_case` is the commit that follows a refusal and
 * `probe_case_variants` the retry in front of it — and `--ez expire true` is the give-up that plans no commit
 * at all, because the same expiry takes back a fabric that was never removed (§11.9.8.3, §11.10.7.2.2). So the pair
 * is dropped rather than obeyed, and the run says so instead of leaving the operator to read a silent agreement.
 */
internal fun ignoredCaseOptionNoticeOf(request: AutoRunRequest): String? {
    if (!request.expireFailsafeNow) return null
    val asked = listOfNotNull(
        "--ez tolerate_no_case true".takeIf { request.tolerateNoCase },
        "--ez probe_case_variants true".takeIf { request.probeCaseVariants },
    )
    if (asked.isEmpty()) return null
    val what = asked.joinToString(" and ")
    return if (asked.size == 1) {
        "drive mode: $what asks about a commit, and --ez expire true plans none, so it was dropped"
    } else {
        "drive mode: $what ask about a commit, and --ez expire true plans none, so both were dropped"
    }
}

/**
 * The fabric-side leg of drive mode: the store, the hand-off record and Stage C, all of which run with no
 * Bluetooth and no device in pairing mode, so they are drivable on a bench that is otherwise idle.
 *
 * ```
 * adb shell am start -n app.matterble.debug/app.matterble.ui.MainActivity \
 *   --ez cleanup_only true [--es address 172.16.4.81] [--es fabric_blob <base64>] \
 *   [--es handoff_record '<json>'] [--ez remove false]
 * ```
 *
 * With `fabric_blob` the leg acts on the record that was handed to it — imported through the store, then
 * read back by its own fabric id — and not on whichever fabric the store happens to list first.
 *
 * Without `fabric_blob` the harness mints one fabric itself, which is what makes this a round-trip and
 * not a read of whatever happens to be stored: the fabric is kept, read back out of the store's own list,
 * and imported again from its exported text to check the store refuses a duplicate rather than overwriting
 * it silently. Without `handoff_record` the harness renders a set of fixture records — written by the
 * protocol's producer, read by this app — covering an enhanced window, a basic one, a stage-and-hold, a
 * deadline that lapsed, a record from another tool that carries almost nothing, and a copy that lost its
 * tail: the cases where a field must read as absent rather than as a zero, and where the screen must keep
 * the run's outcome and quote the scanner instead. Every verdict goes to the trail a human reads.
 */
data class FabricBenchRequest(
    val fabricBlob: String?,
    val handoffRecord: String?,
    val address: String?,
    val removeFabric: Boolean,
)

/** Null unless the intent asks for this leg at all, so an ordinary drive-mode launch pays nothing for it. */
fun fabricBenchRequestOf(intent: Intent?): FabricBenchRequest? {
    val cleanup = intent?.getBooleanExtra(EXTRA_CLEANUP_ONLY, false) ?: false
    val blob = intent?.getStringExtra(EXTRA_FABRIC_BLOB)?.takeIf { it.isNotBlank() }
    val record = intent?.getStringExtra(EXTRA_HANDOFF_RECORD)?.takeIf { it.isNotBlank() }
    if (!cleanup && blob == null && record == null) return null
    return FabricBenchRequest(
        fabricBlob = blob,
        handoffRecord = record,
        address = intent.getStringExtra(EXTRA_ADDRESS)?.takeIf { it.isNotBlank() },
        removeFabric = intent.getBooleanExtra(EXTRA_REMOVE_FABRIC, true),
    )
}

/**
 * Runs the fabric bench leg: store round-trip, record rendering, then a Stage C removal request against
 * whichever record ends up kept. It reports through the ViewModel, so a harness failure prints the trail
 * lines the finish screen would be showing at the same moment.
 */
@Composable
fun FabricBenchEffect(viewModel: MatterViewModel, request: FabricBenchRequest?, generation: Int) {
    LaunchedEffect(generation) {
        val bench = request ?: return@LaunchedEffect
        viewModel.trail("fabric bench: store round-trip, hand-off rendering, Stage C removal", LogKind.INFO)

        val target = importOrMintFabric(viewModel, bench.address, bench.fabricBlob)
        if (target == null) {
            viewModel.trail("fabric bench: no fabric to work with, so the leg stops here", LogKind.ERROR)
            return@LaunchedEffect
        }

        val given = bench.handoffRecord
        if (given != null) {
            renderHandoff(viewModel, "the record drive mode was given", given)
            renderHandoff(viewModel, "that text with its closing brace lost", given.dropLast(1))
        } else {
            fixtureHandoffRecords(target).forEach { (what, json) ->
                renderHandoff(viewModel, "a fixture: $what", json)
            }
        }
        if (!bench.removeFabric) {
            viewModel.trail("fabric bench: --ez remove false, so Stage C was not asked", LogKind.INFO)
            return@LaunchedEffect
        }
        runStageC(viewModel, target)
    }
}

/**
 * The socket leg of drive mode, on its own: asks the configured server to commission a pairing code and reports what it
 * answered. Like the fabric leg it needs no device in pairing mode — the question is put to the server, and the server's
 * answer is the thing under test — so the framing, the token's rights and the command's shape can be checked on a bench
 * where nothing has been commissioned at all. A pin that matches no device is the normal case here: the server accepts
 * the job and fails to pair, which is a different fact from a refused token or a refused command, and the trail says
 * which.
 *
 * ```
 * adb shell am start -n app.matterble.debug/app.matterble.ui.MainActivity \
 *   --ez take true --el pin 44366802 [--es address 172.16.4.81]
 * ```
 */
data class TakeBenchRequest(
    val pin: Int,
    val address: String?,
)

/** Null unless the launch asks for this leg; a pin is required, because a take without one is a question with no subject. */
fun takeBenchRequestOf(intent: Intent?): TakeBenchRequest? {
    if (intent?.getBooleanExtra(EXTRA_TAKE, false) != true) return null
    val pin = intent.getLongExtra(EXTRA_PIN, -1L).takeIf { it in 0..Int.MAX_VALUE.toLong() }?.toInt() ?: return null
    return TakeBenchRequest(pin, intent.getStringExtra(EXTRA_ADDRESS)?.takeIf { it.isNotBlank() })
}

/** Puts the question to the server and leaves the answer where the screen and the trail will both carry it. */
@Composable
fun TakeBenchEffect(viewModel: MatterViewModel, request: TakeBenchRequest?, generation: Int) {
    LaunchedEffect(generation) {
        val take = request ?: return@LaunchedEffect
        viewModel.trail("take bench: asking the configured server about pin ${take.pin}", LogKind.INFO)
        viewModel.driveTake(take.pin, take.address)
    }
}

/**
 * Takes the fabric the bench will act on: an exported record when one was passed (through the import
 * path, so that path is exercised too), otherwise a freshly minted fabric with the address the operator
 * named. Then reads it back through the store's own list and says plainly whether the round-trip held.
 */
private suspend fun importOrMintFabric(
    viewModel: MatterViewModel,
    address: String?,
    blob: String?,
): FabricMaterial? {
    val material = if (blob != null) {
        viewModel.importFabricRecord(blob)
        val notice = viewModel.state.value.fabricNotice
        if (notice != "IMPORT_KEPT" && notice != "IMPORT_HELD") {
            val why = viewModel.state.value.fabricDetail
            viewModel.trail("fabric bench: the passed record was refused: $why", LogKind.ERROR)
            return null
        }
        // The leg acts on the record that was handed to it, read out of that text. Picking the store's
        // first entry instead would point Stage C at some older fabric whenever the store already holds
        // one, and the refusal it then reports would be that older fabric's, not this record's.
        runCatching { FabricMaterial.deserialize(blob) }.getOrNull() ?: return null
    } else {
        val minted = FabricMaterial.generate(
            vendorId = BENCH_VENDOR_ID, productId = BENCH_PRODUCT_ID, label = BENCH_LABEL,
        )
            .copy(deviceFabricIndex = 1, deviceAddress = address)
        viewModel.keepFabric(minted)
        minted
    }

    // The screen mirrors the store, and a harness leg can reach this point before anything has asked that mirror
    // to load — a fresh process that went straight from an intent to this line never opened the fabric screen. The
    // store is the thing that has to hold the record, so the store is what gets asked, and the question is whether
    // what came back out of storage is the record that went in.
    val readBack = fabricStoreOf(viewModel).material(material.fabricId)
    if (readBack == null) {
        viewModel.trail(
            "fabric bench: the store holds no fabric ${material.fabricId} after being given it", LogKind.ERROR,
        )
        return null
    }
    val identical = readBack.serialize() == material.serialize()
    viewModel.trail(
        if (identical) {
            "fabric bench: ${material.fabricId} survived save, list and re-import unchanged " +
                "(index ${readBack.deviceFabricIndex} at ${readBack.deviceAddress ?: "no address"})"
        } else {
            "fabric bench: ${material.fabricId} came back out of storage different from what went in"
        },
        if (identical) LogKind.INFO else LogKind.ERROR,
    )

    viewModel.importFabricRecord(readBack.serialize())
    viewModel.trail(
        if (viewModel.state.value.fabricNotice == "IMPORT_HELD") {
            "fabric bench: re-importing the same record was refused as already held, which is the point"
        } else {
            "fabric bench: re-importing the same record did not report it as held — " +
                viewModel.state.value.fabricNotice.orEmpty()
        },
        if (viewModel.state.value.fabricNotice == "IMPORT_HELD") LogKind.INFO else LogKind.WARN,
    )
    return material
}

/**
 * Renders one record through the code the finish screen uses and prints every line the screen would show,
 * so a harness run reports the wording a finger would have read. A record that will not parse is reported
 * by the ViewModel, in the scanner's own words, which is the same text the screen shows in that case.
 */
private fun renderHandoff(viewModel: MatterViewModel, what: String, json: String) {
    viewModel.trail("fabric bench: rendering $what", LogKind.INFO)
    viewModel.parseHandoffRecord(json)
    val record = viewModel.state.value.handoff
    if (record == null) {
        viewModel.trail(
            "fabric bench: the run's own outcome stands; the screen shows the scanner's words for this text",
            LogKind.INFO,
        )
        return
    }
    if (record.handsOffNothingNew) {
        viewModel.trail(
            "fabric bench: this record hands off no new pairing code, so the code on the device's label " +
                "is the hand-off",
            LogKind.WARN,
        )
    }
    record.sections().forEach { section ->
        viewModel.trail("  ${section.header}", LogKind.INFO)
        section.fields.forEach { field ->
            viewModel.trail("    ${field.label}: ${field.value}", LogKind.INFO)
        }
    }
    viewModel.trail(
        "fabric bench: the copy control offers ${record.copyBlob.length} characters as one blob",
        LogKind.INFO,
    )
}

/**
 * Stage C against the kept fabric, then the answer the finish screen would be showing. The removal is
 * a network conversation with a device that may not be there, so the wait is generous and silence is
 * reported as the device being unreachable rather than as a harness that gave up.
 */
private suspend fun runStageC(viewModel: MatterViewModel, material: FabricMaterial) {
    // The caller has just read this record back out of storage, and a harness leg never opened the screen whose
    // state would mirror it, so the record this leg was handed is the authority and the store is where "is it still
    // here?" gets asked. Reading the screen's list here once reported a fabric the store still held as dropped.
    val fabricIdHex = "0x" + material.fabricId.toString(16).uppercase().padStart(16, '0')
    viewModel.trail("fabric bench: Stage C against $fabricIdHex", LogKind.INFO)
    viewModel.removeFabric(material.fabricId, acceptLastFabric = true)
    withTimeoutOrNull(REMOVAL_WAIT_MS) {
        viewModel.state.map { state -> state.fabricBusy }.first { busy -> !busy }
    }
    val settled = viewModel.state.value
    val notice = settled.removalNotice?.code
    val answered = notice?.startsWith("REMOVAL_") == true && notice !in FAILED_REMOVALS
    val kind = if (answered) LogKind.INFO else LogKind.ERROR
    val kept = if (fabricStoreOf(viewModel).material(material.fabricId) != null) {
        " and this phone still keeps the record"
    } else {
        " and this phone keeps no record of it"
    }
    viewModel.trail(
        "fabric bench: Stage C answered $notice" + (settled.removalNotice?.detail?.let { ": $it" } ?: "") + kept,
        kind,
    )
}

/** The store, reached through the application context the ViewModel was built with. */
private fun fabricStoreOf(viewModel: MatterViewModel): FabricStore =
    FabricStore.from(viewModel.getApplication())

/** The fixture's pairing material: a passcode, a 12-bit discriminator, and the salt of an enhanced window. */
private const val FIXTURE_PASSCODE = 40264478
private const val FIXTURE_DISCRIMINATOR = 2748
private const val FIXTURE_SALT_BASE64 = "DB0uP0pbbH2OnwESExQVFg=="
private const val FIXTURE_QR = "MT:Y.kqYBEJ1zvO2W0oJk100"
// The bench's own pairing code: the short code this app's writer produces for the fixture passcode and
// discriminator above, so the bench renders a code its own reader accepts. A short code carries only the top
// four bits of a discriminator, so this one reads back as 2560 rather than the fixture's 2748.
private const val FIXTURE_MANUAL_CODE = "24175824571"
private const val FIXTURE_ADDRESS = "172.16.4.81"

/**
 * The records the bench renders when drive mode gave it none, each labelled with what it stands for. They
 * are built through [HandoffRecord.toJson] — the format the run actually hands over — so the bench fails
 * if this app's reader and the protocol's writer ever drift apart, which no literal would catch.
 */
private fun fixtureHandoffRecords(material: FabricMaterial): List<Pair<String, String>> {
    val enhanced = handoffFixture(material, HandoffMode.ENHANCED, windowOpen = true, expiresIn = 720)
    return listOf(
        "an enhanced window with every field present" to enhanced.toJson(),
        "a basic window, where the device kept its own code" to handoffFixture(
            material, HandoffMode.BASIC, windowOpen = true, expiresIn = 720,
            iterations = null, saltBase64 = null,
        ).toJson(),
        "a stage-and-hold: committed nothing, so nothing was opened" to handoffFixture(
            material, HandoffMode.STAGE_AND_HOLD, windowOpen = false, expiresIn = -90,
        ).toJson(),
        "a window nobody used before its deadline passed" to handoffFixture(
            material, HandoffMode.ENHANCED, windowOpen = true, expiresIn = -90,
        ).toJson(),
        "a record from another tool, carrying three fields" to
            """{"mode":"STAGE_AND_HOLD","address":"$FIXTURE_ADDRESS","windowOpen":false}""",
        "a copy that lost its tail" to enhanced.toJson().dropLast(14),
    )
}

/**
 * One fixture record, wearing the fabric the bench just kept so the rendered hand-off and the kept fabric
 * name the same device. [expiresIn] is seconds from now, negative for a deadline the device has already
 * passed; a basic window keeps the passcode and discriminator it was given, because that is what restoring
 * the factory verifier means.
 */
private fun handoffFixture(
    material: FabricMaterial,
    mode: HandoffMode,
    windowOpen: Boolean,
    expiresIn: Long = 720,
    iterations: Int? = 2_000,
    saltBase64: String? = FIXTURE_SALT_BASE64,
): HandoffRecord = HandoffRecord(
    mode = mode,
    address = material.deviceAddress ?: FIXTURE_ADDRESS,
    port = material.devicePort,
    passcode = FIXTURE_PASSCODE,
    discriminator = FIXTURE_DISCRIMINATOR,
    vendorId = material.vendorId,
    productId = material.productId,
    windowExpiresAtEpochSeconds = epochSecondsNow() + expiresIn,
    iterations = iterations,
    saltBase64 = saltBase64,
    qrCode = FIXTURE_QR,
    manualCode = FIXTURE_MANUAL_CODE,
    fabricIndex = material.deviceFabricIndex ?: 1,
    supportedFabrics = 5,
    commissionedFabrics = 1,
    clusterRevision = 1,
    windowOpen = windowOpen,
)

private const val EXTRA_QR = "qr"
private const val EXTRA_SSID = "ssid"
private const val EXTRA_THREAD_DATASET = "thread_dataset"
private const val EXTRA_PASSPHRASE = "passphrase"
private const val EXTRA_SECURITY = "security"
private const val EXTRA_HIDDEN = "hidden"
private const val EXTRA_COMPLETE = "complete"
private const val EXTRA_EXPIRE = "expire"
private const val EXTRA_TOLERATE_NO_CASE = "tolerate_no_case"
private const val EXTRA_PROBE_CASE_VARIANTS = "probe_case_variants"
private const val EXTRA_LOCATION = "location"
private const val EXTRA_DISCOVER_TIMEOUT = "timeout"
private const val EXTRA_CLEANUP_ONLY = "cleanup_only"
private const val EXTRA_ADDRESS = "address"
private const val EXTRA_FABRIC_BLOB = "fabric_blob"
private const val EXTRA_HANDOFF_RECORD = "handoff_record"
private const val EXTRA_REMOVE_FABRIC = "remove"
private const val EXTRA_TAKE = "take"
private const val EXTRA_PIN = "pin"
private val DEFAULT_DISCOVER_TIMEOUT_MS = TimeUnit.SECONDS.toMillis(30)
private val REMOVAL_WAIT_MS = TimeUnit.SECONDS.toMillis(120)

/** The bench fabric's identity: a vendor id that is valid operationally, and a label the device will show. */
private const val BENCH_VENDOR_ID = 0xFFF1
private const val BENCH_PRODUCT_ID = 0x8001
private const val BENCH_LABEL = "matterble bench"

/** Removal answers that mean the fabric is still where it was. */
private val FAILED_REMOVALS = setOf(
    "REMOVAL_REFUSED",
    "REMOVAL_UNREACHABLE",
    "REMOVAL_CONFIRM_OWED",
    "REMOVAL_PART",
)
