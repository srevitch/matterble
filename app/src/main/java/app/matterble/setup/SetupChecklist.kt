package app.matterble.setup

/**
 * What the introduction's rows say, and the one line the phone's own settings can add to them.
 *
 * Derived rather than stored, on the rule the rest of this app already runs on: a redraw must never be the
 * thing that discovers storage was cleared behind the app, and a screen that memorises an answer cannot tell
 * you the answer changed. The introduction's *completion* is the one fact in
 * [app.matterble.setup.OnboardingStore]; every row's state here is read off what the phone holds and what
 * Android reports, so the same three words can be shown on the checklist and on the Settings tab without one
 * of them being able to drift.
 *
 * Android-free so the whole table is a JVM test, in the manner of [app.matterble.scan.ScanPlan] and
 * [app.matterble.wifi.WifiForm]. The words these map onto live in `ui`, where strings are.
 */

/** The three things the introduction asks of a phone. Its order is the screen's order. */
enum class SetupRow { BLUETOOTH, NETWORK, SERVER }

/**
 * The four words a row's state carries. *Declined* is a word rather than an absence because this app asks for
 * two things it is entirely reasonable not to want: a Wi-Fi password you may not have to hand, and a server
 * you may not run. Both deserve an answer that stops the asking, which a missing value cannot express — and
 * the distinction is also what keeps the checklist from nagging somebody who answered.
 */
enum class SetupRowState { NEEDED, ANSWERED, DECLINED, REFUSED }

/** One row as the screen renders it: what it is about, and its state. */
data class SetupRowView(val row: SetupRow, val state: SetupRowState)

/** The pages the introduction can show: the checklist, or the form for one of its rows. */
enum class SetupPage { CHECKLIST, NETWORK, SERVER }

/**
 * What the introduction has just asked the Activity to open. An intent is an Activity's act, so the ViewModel says
 * which page and the Activity opens it — and the answer comes back over the resume lifecycle rather than as a result,
 * because Android's own pages report nothing.
 */
enum class SetupIntent { APP_PERMISSIONS, BLUETOOTH_SETTINGS }

/**
 * Where the nearby-devices dialog stands with the person. [NONE] is a pair never asked for; [ASKED] is a
 * dialog delivered and refused, which Android will offer again; [FINAL] is Android's own word for *asked twice
 * and it will not come back*, which is the only case that justifies sending a person to system settings
 * instead of showing them a dialog they would refuse a third time.
 */
enum class PermissionRefusal { NONE, ASKED, FINAL }

/**
 * The stage the missing pair is at, assembled from the three readings that decide it. Android's rationale answer
 * is only meaningful once something has been answered — before that it is the same false a fresh install gives —
 * so the app's own memory of a delivered dialog is what turns "missing" into a stage the screen can act on, and
 * [PermissionRefusal.NONE] is the honest reading of a pair that has simply not been asked for yet.
 */
fun permissionRefusalOf(permissionsMissing: Boolean, dialogAlreadyAnswered: Boolean, rationaleShown: Boolean): PermissionRefusal = when {
    !permissionsMissing -> PermissionRefusal.NONE
    !dialogAlreadyAnswered -> PermissionRefusal.NONE
    rationaleShown -> PermissionRefusal.ASKED
    else -> PermissionRefusal.FINAL
}

/** The facts the rows are read from. Every one is something the phone can be asked, not something remembered. */
data class SetupFacts(
    val blePermissionsGranted: Boolean,
    val bluetoothOn: Boolean,
    val permissionRefusal: PermissionRefusal,
    /** The name of the network this phone keeps, or null when it keeps none. */
    val keptNetworkSsid: String?,
    /** *Don't keep a network on this phone*, pressed. */
    val networkDeclined: Boolean,
    /** Where a hand-off would go — an address, or the event type the settings fire instead; null names no server. */
    val handoffServerUrl: String?,
    /** Whether the connected server has the Matter integration; null until something has asked it. */
    val matterReady: Boolean? = null,
    /** *No app to hand to*, pressed. */
    val serverDeclined: Boolean,
    val introductionComplete: Boolean,
)

/** The rows, in the order the screen lists them. */
fun setupRows(facts: SetupFacts): List<SetupRowView> = listOf(
    SetupRowView(SetupRow.BLUETOOTH, bluetoothStateOf(facts)),
    SetupRowView(SetupRow.NETWORK, networkStateOf(facts)),
    SetupRowView(SetupRow.SERVER, serverStateOf(facts)),
)

/**
 * The Bluetooth row is answered only when both halves are true, because both are needed to see a device and
 * the row that stops short of one of them would be a promise the scan cannot keep.
 */
fun bluetoothStateOf(facts: SetupFacts): SetupRowState = when {
    facts.blePermissionsGranted && facts.bluetoothOn -> SetupRowState.ANSWERED
    facts.permissionRefusal != PermissionRefusal.NONE -> SetupRowState.REFUSED
    else -> SetupRowState.NEEDED
}

/**
 * A kept set is the answered state; nothing kept is declined once the person has stood where that choice is
 * theirs to make — either by pressing the decline, or by finishing the introduction with an empty store, which
 * *is* that choice and is read as one.
 */
fun networkStateOf(facts: SetupFacts): SetupRowState = when {
    facts.keptNetworkSsid != null -> SetupRowState.ANSWERED
    facts.networkDeclined || facts.introductionComplete -> SetupRowState.DECLINED
    else -> SetupRowState.NEEDED
}

/**
 * The readings for the hand-off server, whose absence is a normal answer rather than a gap — and whose presence is not
 * automatically an answer either. A connected server with no Matter integration is REFUSED rather than ANSWERED because
 * that is what the word is for here: the row was acted on and the act has a cost, which in this case is a run that ends
 * with a commissioning request the server turns down minutes after the window was opened. The third reading of
 * [matterReady] — never asked — is deliberately not a refusal: a server nobody probed has not refused anything.
 */
fun serverStateOf(facts: SetupFacts): SetupRowState = when {
    facts.handoffServerUrl == null ->
        if (facts.serverDeclined || facts.introductionComplete) SetupRowState.DECLINED else SetupRowState.NEEDED
    facts.matterReady == false -> SetupRowState.REFUSED
    else -> SetupRowState.ANSWERED
}

/**
 * What the Bluetooth row's one control is, or null when the row is answered and needs none. The order is the
 * one [app.matterble.scan.scanLaunch] forces: an enable prompt needs `BLUETOOTH_CONNECT` behind it, so a
 * missing grant is always the thing asked first — and once Android has stopped asking, the only control left
 * worth its label is the settings page that can undo that.
 */
enum class BluetoothAction { GRANT, ENABLE, OPEN_SETTINGS }

fun bluetoothActionOf(facts: SetupFacts): BluetoothAction? = when {
    facts.permissionRefusal == PermissionRefusal.FINAL -> BluetoothAction.OPEN_SETTINGS
    !facts.blePermissionsGranted -> BluetoothAction.GRANT
    !facts.bluetoothOn -> BluetoothAction.ENABLE
    else -> null
}

/**
 * The phone's own Bluetooth auto-off timeout, in whole minutes, when it is short enough to bite a run — or
 * null when the screen should say nothing.
 *
 * This exists because the timeout is the failure this project's own bench trail records most patiently
 * (README §"Usage", §"Interoperability notes": five minutes of idle between attempts was enough to kill the
 * next one, and a run that loses the radio mid-flight reports the device as unreachable). Reading it costs one
 * preference lookup and no permission, so a phone about to sabotage a two-minute run can be told before the
 * run rather than in a trail afterwards. A phone with no timeout, a zero timeout, or a generous one is told
 * nothing: an advisory that fires when nothing is wrong is the fastest way to teach a person to skim.
 *
 * Takes the raw setting rather than a number because that is the shape `Settings.Global` hands over — a string
 * that may be absent, blank or not a number, and every one of those means *this phone has no advice*.
 */
fun autoOffAdvisoryMinutes(rawSetting: String?): Int? {
    val timeoutMs = rawSetting?.trim()?.toLongOrNull() ?: return null
    if (timeoutMs <= 0L || timeoutMs >= AUTO_OFF_ADVISORY_CEILING_MS) return null
    return maxOf(1L, timeoutMs / MILLIS_PER_MINUTE).toInt()
}

/** Below this, a run that pauses for the passphrase can lose the radio. Above it, the timeout is not news. */
private const val AUTO_OFF_ADVISORY_CEILING_MS = 15L * 60 * 1000
private const val MILLIS_PER_MINUTE = 60L * 1000
