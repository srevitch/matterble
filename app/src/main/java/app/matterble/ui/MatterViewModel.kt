package app.matterble.ui

import android.content.ContentValues
import android.provider.MediaStore
import android.provider.Settings
import android.annotation.SuppressLint
import android.graphics.Bitmap
import android.app.Application
import android.bluetooth.BluetoothManager
import android.content.Context
import android.os.Build
import android.os.PowerManager
import android.util.Log
import androidx.annotation.VisibleForTesting
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import app.matterble.BuildConfig
import app.matterble.ble.BluetoothKeepAlive
import app.matterble.ble.GattBtpLink
import app.matterble.ble.MatterScanner
import app.matterble.fabric.FabricDeletion
import app.matterble.fabric.FabricDeletionIntent
import app.matterble.fabric.FabricImport
import app.matterble.fabric.FabricStore
import app.matterble.fabric.HandoffRecordView
import app.matterble.fabric.StoredFabric
import app.matterble.fabric.UnreadableFabric
import app.matterble.fabric.epochSecondsNow
import app.matterble.fabric.WindowState
import app.matterble.handoff.DiscoveredInstance
import app.matterble.handoff.HandoffDelivery
import app.matterble.handoff.HomeAssistantClient
import app.matterble.handoff.HomeAssistantSettings
import app.matterble.handoff.HomeAssistantSocket
import app.matterble.handoff.HomeAssistantStore
import app.matterble.handoff.InstanceBrowser
import app.matterble.handoff.MatterAnswer
import app.matterble.handoff.MatterProbe
import app.matterble.handoff.MintAnswer
import app.matterble.handoff.PendingSignIn
import app.matterble.handoff.ServerAnswer
import app.matterble.handoff.SignIn
import app.matterble.handoff.SignInAnswer
import app.matterble.handoff.SignInListener
import app.matterble.handoff.TakeAnswer
import app.matterble.handoff.asDelivery
import app.matterble.handoff.distinctInstances
import app.matterble.handoff.isStillSettingUp
import app.matterble.handoff.newSignInState
import app.matterble.handoff.normalizedServerUrl
import app.matterble.handoff.preferredBaseUrl
import app.matterble.handoff.serverUrlProblem
import app.matterble.history.CommissioningHistoryEntry
import app.matterble.history.CommissioningHistoryStore
import app.matterble.history.OUTCOME_CODE_STOPPED
import app.matterble.json.JsonParseException
import app.matterble.protocol.ble.MatterAdvertisement
import app.matterble.protocol.cluster.AdministratorCommissioningError
import app.matterble.protocol.cluster.NetworkTarget
import app.matterble.protocol.cluster.RegulatoryLocationType
import app.matterble.protocol.commission.FabricBatchRemoval
import app.matterble.protocol.commission.FabricInventory
import app.matterble.protocol.commission.HandoffStage
import app.matterble.protocol.commission.MatterProvisioner
import app.matterble.protocol.commission.ProvisionEvent
import app.matterble.protocol.commission.RunStop
import app.matterble.protocol.credentials.FabricMaterial
import app.matterble.protocol.net.PortAnswer
import app.matterble.protocol.net.probeMatterPort
import app.matterble.protocol.setup.SetupPayload
import app.matterble.R
import app.matterble.protocol.setup.parseSetupPayload
import app.matterble.protocol.thread.ThreadDatasetException
import app.matterble.protocol.thread.ThreadDatasetInput
import app.matterble.protocol.thread.ThreadOperationalDataset
import app.matterble.protocol.transport.UdpMatterLink
import app.matterble.scan.CodeAgreement
import app.matterble.scan.CodeKind
import app.matterble.scan.NEARBY_NOTICE_TOKENS
import app.matterble.scan.PERMISSION_CAMERA
import app.matterble.scan.ScanLaunch
import app.matterble.scan.codeAgreementWithAdvertisement
import app.matterble.scan.codeKind
import app.matterble.scan.missingBlePermissions
import app.matterble.scan.noticeToken
import app.matterble.scan.scanLaunch
import app.matterble.scan.visibleDevices
import app.matterble.scan.wifiScanPermissions
import app.matterble.setup.DeviceCodeEntry
import app.matterble.setup.DeviceCodeStore
import app.matterble.setup.OnboardingStore
import app.matterble.setup.PermissionRefusal
import app.matterble.setup.SetupCodeShape
import app.matterble.setup.SetupFacts
import app.matterble.setup.SetupIntent
import app.matterble.setup.SetupPage
import app.matterble.setup.SetupRowView
import app.matterble.setup.autoOffAdvisoryMinutes
import app.matterble.setup.permissionRefusalOf
import app.matterble.setup.setupCodeShapeOf
import app.matterble.wifi.WifiCredential
import app.matterble.wifi.WifiCredentialStore
import app.matterble.wifi.WifiPrefill
import app.matterble.wifi.WifiQrReading
import app.matterble.wifi.WifiSecurityType
import app.matterble.wifi.credentialFromForm
import app.matterble.wifi.defaultCountry
import app.matterble.wifi.phoneWifiAddress
import app.matterble.wifi.isValidCountryCode
import app.matterble.wifi.isStartableCredential
import app.matterble.wifi.isValidSsid
import app.matterble.wifi.isUsableCredentialLength
import app.matterble.wifi.passphraseFor
import app.matterble.wifi.readWifiQr
import app.matterble.wifi.storedNameFor
import java.io.IOException
import java.util.Locale
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Screens the user can be on. The commissioning run and its ending share one of them: an ending is what a run
 * reports, written into the same update that fills in the ring, so it is content on the run's screen rather than a
 * step between screens — and [UiState.success] is therefore what says a run is over, not a step saying so.
 *
 * The camera is not one of them: reading a code is an act three screens open — the pairing code, the network form,
 * and the kept-network draft, which the Settings tab and the introduction share — so it is an overlay over whichever
 * of them asked, held in [UiState.qrScanning] rather than a step that would leave the camera behind whichever tab the
 * person happened to be standing on.
 */
enum class UiStep { SCANNING, SETUP_CODE, WIFI, PROGRESS }

/**
 * The network a run asks the device to join. The Wi-Fi form and the Thread dataset field are two answers to
 * the same question - which network, and with what credentials - and the run branches on this to send Wi-Fi
 * credentials through `AddOrUpdateWiFiNetwork` or a border router's operational dataset through
 * `AddOrUpdateThreadNetwork`.
 */
enum class NetworkType { WIFI, THREAD }

/**
 * What a camera session was opened to read, and so which screen its answer belongs to. The three are not decided off
 * the payload: a router's Wi-Fi code arriving while the pairing code is being asked for is the wrong code and not a
 * hint, and a scanner that routed by content would fill a form the person had already walked away from.
 */
enum class QrTarget { MATTER_CODE, WIFI_FORM, WIFI_DRAFT }

/** Which field a *Use current network* press was made on: the run's worksheet or the kept draft. */
enum class UseCurrentTarget { RUN_FORM, KEPT_SETTINGS }

/**
 * A *Use current network* press that found a different name already typed: the two names, held until the second press
 * says which one the person meant. Held in the state rather than as a dialog's local because the prompt has to survive
 * a rotation with the field it is about, and because a prompt that disappears on redraw is a prompt that says nothing.
 */
data class PendingUseCurrent(val target: UseCurrentTarget, val current: String, val typed: String)


/**
 * What the bottom bar is on. A second axis over the app rather than another step of the flow: [UiStep] says where a
 * commissioning run has got to, this says which of the three screens the person is looking at. They are separate
 * because a run on the progress screen survives a trip to Settings, and coming back has to show the run and not a
 * scan list — while a run that finished is a card of the past, and coming back shows the scan list.
 */
enum class MainTab { COMMISSIONING, SETTINGS, HISTORY }

/**
 * Which side of the introduction the person is on. A third axis and deliberately not a [UiStep]: a step answers
 * *how far has a run got*, a tab answers *which screen is up*, and this answers *has this phone ever been
 * introduced* — a question none of a run's screens is a peer of. It is state rather than a remembered local for
 * the same reason the two axes beside it are: rotation and process death have to put the person back in front of
 * what they left, and a scripted launch has to be able to move it.
 */
enum class Gate { INTRODUCTION, APP }

/** Which of the introduction's own surfaces is up. Meaningless once [Gate] is open. */
enum class SetupPage { CHECKLIST, NETWORK, SERVER }

/**
 * A system page the introduction wants opened and that no composable should own: the row whose permission dialog
 * Android will not show again sends the person to this app's own settings page, and the auto-off advisory sends
 * them to Bluetooth settings. One slot, delivered once, for both — the same shape
 * [MatterViewModel.bluetoothEnableRequested] is, because an intent is an Activity's act.
 */
enum class SetupIntent { APP_PERMISSIONS, BLUETOOTH_SETTINGS }

/**
 * What a trail line is: the severity logcat files it under. The trail is logcat only, so the level is the
 * whole distinction a run's answers get sorted by — a tolerated refusal and a failure are a `WARN` and an
 * `ERROR` apart, and every other line is `INFO`.
 */
enum class LogKind { INFO, WARN, ERROR }

/**
 * What a permission dialog was asked for. Bluetooth needs no purpose: the grant lands in the granted-set
 * snapshot that [MatterViewModel.onPermissionsResult] takes for every dialog, and that is what decides what
 * a scan is worth, so a purpose for it would only be a value the code below already ignores.
 *
 * The camera needs one purpose per reader, not one: it is a single grant serving three screens, the dialog outlives
 * the call that raised it, and when the answer comes back the purpose is the only thing left that says which screen
 * to hand the camera to. [WIFI_SCAN] and [SETTINGS_WIFI_SCAN] exist for exactly that reason already.
 */
enum class PermissionPurpose {
    CAMERA_SETUP_CODE,
    CAMERA_WIFI_FORM,
    CAMERA_WIFI_DRAFT,
    WIFI_SCAN,
    SETTINGS_WIFI_SCAN,

    /**
     * Asked the first time a sign-in is pressed, because that is the only moment its reason is true: the leg that
     * follows runs with a browser holding the window, and without the grant Android creates the leg's notification and
     * drops it — the state the audit found by looking in `dumpsys notification` rather than on the screen.
     */
    SIGN_IN_LEG,
}

data class SuccessInfo(
    /** The name of the network the device joined: the SSID, or the Thread network name. */
    val networkName: String,
    /** Whether the device's own attributes named this network; false quotes this app and not the device. */
    val joinConfirmed: Boolean = true,
    val completedCommissioning: Boolean,
    val deviceSawNetworks: Int,
    val storedNetworks: Int,
    /** The address the device reported for itself, empty when it serves no GeneralDiagnostics cluster. */
    val deviceAddresses: List<String> = emptyList(),
    /** Which of those the run reached the device on: the one address this screen may name as *where the device is*,
     *  and the one the history row and the copy control carry. Null when the device named no address; a multi-homed
     *  device was measured reporting its host's bridge first, and a run that installed a fabric over the second entry
     *  has no business headline-ing the first. */
    val reachableAddress: String? = null,
    /** How long this run left the device's own commissioning transaction armed, in seconds; the next
     *  commissioner has to arrive inside it, after which the staged network goes back (§11.9.8.3). Null when
     *  the run committed the network or the user asked for the transaction to end here. */
    val failSafeSecondsHeld: Int? = null,
    /** Whether the device accepted the run's zero-second arm. Null when the run never asked; false when the run
     *  gave up and the device kept the transaction armed anyway, which is what this unit does to an arm that meets
     *  an earlier transaction of its own. */
    val failSafeCloseAccepted: Boolean? = null,
    /** What `CommissionedFabrics` read at step 6 of this run. Null when the run never asked or the attribute was
     *  empty; 0 is the reading that turns a kept fabric record into a receipt rather than a key still worth using. */
    val deviceFabricCount: Int? = null,
    /** The fabric this run produced, when it produced one. A step-6 count read is taken before the run installs
     *  anything, so the record of what this run itself installed is not refuted by a reading of zero. */
    val installedFabricId: Long? = null,
    /** Whether the device answered the Matter port over the network. Null when there was no address to ask. */
    val networkPort: PortAnswer? = null,
)

/**
 * The finish screen's state, named rather than scored — README, "Usage": the finish screen is a state with a
 * name, and §"What a run that stops part-way leaves" is the table these variants come from. Each one says what
 * the device is now doing and what the next action is, in the order that question is asked.
 */
enum class FinishState {
    /** The device holds a hand-off window that has not lapsed: point the second commissioner at the record. */
    COMMITTED_WINDOW_OPEN,

    /** The window lapsed on the device's own clock; the network stays committed and opening one again costs no press. */
    COMMITTED_WINDOW_LAPSED,

    /** Committed with nothing open — the middle row of the part-way table: no press, no Bluetooth, re-open Stage B. */
    COMMITTED_NO_WINDOW,

    /** A second fabric is in, read from the device; the throwaway one is now owed a `RemoveFabric`. */
    REMOVAL_OWED,

    /** Stage C answered: this phone's fabric is gone and the run is over. */
    CLEANED_UP,

    /**
     * Committed, and this phone holds no keys to the fabric — either storage was cleared after the commit or the
     * run never handed its fabric over. The orphan README §"Known limits" documents, shown as a state.
     */
    COMMITTED_WITHOUT_KEYS,

    /** Not committed: the transaction is still armed, the staged network is tentative, and a press is owed to retry. */
    STAGED_AND_HELD,

    /** Not committed and the give-up switch was used: the device took the tentative network back and is claimable. */
    STAGED_AND_GIVEN_UP,

    /**
     * Not committed, and the give-up did not take: the device refused the zero-second arm, so the transaction this
     * run tried to close is still armed and the staged network stands until that timer expires. The unit is not
     * claimable by anyone until then, which is the difference this row exists to tell the user about.
     */
    STAGED_CLOSE_REFUSED,
}

data class UiState(
    val step: UiStep = UiStep.SCANNING,
    /**
     * Which tab the bottom bar is on. Held here rather than in the composable because a run's progress screen has to
     * be findable again after a rotation, and because a drive-mode launch has to be able to bring its own run on screen.
     */
    val tab: MainTab = MainTab.COMMISSIONING,
    /**
     * Which side of the introduction this phone is on — the gate's live half. The written half is
     * [introductionComplete], and the two differ on purpose: a scripted launch and an install that already holds
     * a run's evidence both stand on this side of the gate without claiming the person finished anything.
     */
    val gate: Gate = Gate.INTRODUCTION,
    val setupPage: SetupPage = SetupPage.CHECKLIST,
    /** Whether leaving an editor has been answered: the prompt that asks, and *keep typing* dismisses. */
    val setupLeaveConfirmOwed: Boolean = false,
    /**
     * The mirrored answer of [app.matterble.setup.OnboardingStore], mirrored for the reason every other store is
     * mirrored here: the screen has to say what is kept before anybody asks, and a redraw must not be the thing
     * that discovers storage was cleared.
     */
    val introductionComplete: Boolean = false,
    /** Where the nearby-devices dialog stands, as the Activity's dialog and Android's rationale answer say. */
    val permissionRefusal: PermissionRefusal = PermissionRefusal.NONE,
    /**
     * Whole minutes of this phone's own Bluetooth auto-off, present only when the timeout is short enough to
     * interrupt a run. Read once at construction: a setting nobody changed during a session is not worth
     * re-reading, and a line that appeared under a finger would be the worse for it.
     */
    val bluetoothAutoOffMinutes: Int? = null,
    /** *Don't keep a network on this phone*, pressed on this introduction. */
    val networkDeclined: Boolean = false,
    /** *No app to hand to*, pressed on this introduction. */
    val serverDeclined: Boolean = false,
    val blePermissionsMissing: Boolean = false,
    val bluetoothOff: Boolean = false,
    val scanning: Boolean = false,
    val visibleDevices: List<MatterAdvertisement> = emptyList(),
    val selected: MatterAdvertisement? = null,
    val setupCodeRaw: String = "",
    val setupCodeError: String? = null,
    /**
     * The disagreement this field's last *Continue* heard, and the mark that the next one goes through with it: null
     * while the screen has nothing to say about the code and the device it was asked for. The field is not red for
     * this — the text parsed and the person may well know better than a beacon heard at -80 dBm — so it reads as the
     * advisory it is, and the second press is the answer to it.
     */
    val setupCodeDisagreement: CodeAgreement? = null,
    /**
     * The row [app.matterble.setup.DeviceCodeStore] holds for the selected device, mirrored into the state the way
     * [storedCredential] mirrors its file: the screen has to say where the text in the field came from before anybody
     * asks, and what it says is when that code was verified, which the row and nothing else can answer.
     */
    val keptDeviceCode: DeviceCodeEntry? = null,
    val payload: SetupPayload? = null,
    /**
     * The camera when it is up, and what it was opened to read. Null is the whole of *no camera*: the overlay is the
     * only reader, and the screen underneath keeps its own state while the camera covers it.
     */
    val qrScanning: QrTarget? = null,
    /**
     * Whether the settings this run joins and finishes on are to be customised — the same question as what
     * *Continue* walks to. Ticked, the network form follows; unticked, the run starts over the network this phone
     * keeps and the server its token points at. The screen arrives answering itself: clear when the phone holds a
     * credential a run could actually be started on, because the two screens between a code and the wire are the
     * same two screens on every repeat of this flow and nobody should have to clear a control that defaults to *show
     * me the screens* to stop looking at them, and ticked when nothing is kept, because an answer with nothing behind
     * it sends a run at a blank form. The answer a person gives afterwards outranks that, and is not remembered past
     * the device: a run's answer rather than the phone's policy, on the same grounds as [runHandoffChoice] below.
     */
    val customizeCommissioning: Boolean = true,
    /**
     * The press this field's last *Continue* was, in the one case where the box was unticked and there was nothing
     * kept to honour it with: the form came up anyway, and the line under the box says so rather than leaving a
     * control that appears not to have worked. Recomputed by every press, because the fact behind it is about the
     * store and not about what was last written here.
     */
    val commissioningSettingsMissing: Boolean = false,
    /**
     * What the last scan answered — a fill named by its outcome, or a refusal — rendered beside the scan control
     * that asked, on whichever surface asked. Any act that writes the network fields retires it, the same way an
     * edit retires the answers about the kept credential: what it confirmed was that the fields still hold the code.
     */
    val qrNotice: String? = null,
    /** Which network this run asks the device to join: a Wi-Fi one, or a Thread one. */
    val networkType: NetworkType = NetworkType.WIFI,
    /** The Thread dataset text as pasted, before it is parsed; the run's worksheet, not a kept draft. */
    val threadDatasetInput: String = "",
    /** The dataset the pasted text describes, null while the field is empty or does not parse. */
    val threadDataset: ThreadOperationalDataset? = null,
    /** Why the pasted text does not parse, shown beside the field; null while it parses or the field is empty. */
    val threadDatasetError: String? = null,
    val ssid: String = "",
    val passphrase: String = "",
    val security: WifiSecurityType = WifiSecurityType.WPA,
    /**
     * What this phone keeps in [WifiCredentialStore], mirrored into the state so the form can offer it, and say
     * when it offers nothing, without touching the file on every redraw.
     */
    val storedCredential: WifiCredential? = null,
    /**
     * The answer to the last thing asked of the kept credential, a success or a refusal, rendered beside the
     * buttons that asked it. An edit of the form retires it.
     */
    val storeNotice: String? = null,
    val hiddenNetwork: Boolean = false,
    val country: String = defaultCountry(Locale.getDefault().country),
    val formError: String? = null,
    val nearbyNetworks: List<WifiPrefill.NetworkEntry> = emptyList(),
    /** Whether a scan this app asked for is in flight; the row that asked is disabled while it is. */
    val nearbyScanning: Boolean = false,
    /** An SSID that Android reported as 802.1X; only used to warn, never to change what is sent. */
    val enterpriseSsid: String? = null,
    /**
     * How far the run on the progress screen has come and which step it is on. Null until a run is asked for, and
     * left standing where it got to once one fails, because where a run stopped is the first thing the screen
     * underneath the failure has to say.
     */
    val progress: RunProgress? = null,
    val provisioning: Boolean = false,
    val error: String? = null,
    val success: SuccessInfo? = null,
    /**
     * Whether the next run commits. Under this design that is the default path rather than an advanced option
     * (README, "Usage": *Send `CommissioningComplete`* stops being an advanced option), and drive mode's
     * `--ez complete false` is what turns it off for a Stage-A-only diagnostic run.
     */
    val completeCommissioning: Boolean = true,
    /** Asks the next run to end the device's commissioning transaction when it finishes instead of leaving it
     *  armed; the staged network goes back with that timer (§11.9.8.3), so this is a give-up, not a handoff. */
    val expireFailsafeNow: Boolean = false,
    /** Commits over the commissioning session when the operational CASE handshake is refused, instead of stopping
     *  the run there as the reference does. A bench affordance: it exists for firmware lenient about the commit's
     *  session type, and drive mode's `--ez tolerate_no_case true` is what asks for it (§"Stage A - committing"). */
    val tolerateNoCase: Boolean = false,
    /** After a refused handshake, offer the CASE destination identifier derived a different way on each further
     *  attempt and report every answer, which is how a run tells a device that hashes one digest input differently
     *  from a device holding no key to hash at all. Drive mode's `--ez probe_case_variants true`. */
    val probeCaseVariants: Boolean = false,
    /** The regulatory location the next run declares. §11.10.7.4 makes this the commissioner's declaration; the
     *  device's own `LocationCapability` is read afterwards only to explain a refusal, so what is chosen here is what
     *  goes on the wire. "Indoor or outdoor" is the answer for a device whose placement nobody recorded. */
    val location: Int = RegulatoryLocationType.INDOOR_OR_OUTDOOR,

    /**
     * The fabrics this phone holds keys to, mirrored from [FabricStore] — the same reasoning as
     * [storedCredential]: the screen has to say what is kept before the user asks, and a redraw must not be the
     * thing that discovers storage was cleared behind the app.
     */
    val fabrics: List<StoredFabric> = emptyList(),
    /** Stored records this build cannot read; shown as broken rows rather than dropped, because they are evidence. */
    val unreadableFabrics: List<UnreadableFabric> = emptyList(),
    /**
     * The answer to the last thing asked of the *store* — a record kept, a record imported, a copy taken — as a
     * code `strings.xml` renders. The two wire actions on the finish screen have their own slots below, because
     * one field shared by three controls prints whichever answer arrived last.
     */
    val fabricNotice: String? = null,
    /** The device's or the codec's own words beside that code — a refusal is quoted, not paraphrased. */
    val fabricDetail: String? = null,
    /** The hand-off record the last run produced, parsed; see [handoffError] for the case where it did not parse. */
    val handoff: HandoffRecordView? = null,
    /** Why the text that arrived was not a hand-off record, in the scanner's own words. */
    val handoffError: String? = null,
    /** True while Stage C is on the wire. */
    val fabricBusy: Boolean = false,
    /**
     * True while *Open the window again* is on the wire. Both this and [fabricBusy] are CASE conversations with
     * one device, and one at a time is what a single notice and a single busy label can say honestly.
     */
    val windowBusy: Boolean = false,
    /**
     * What the *remove everything this phone holds* control got for its trouble, and the per-fabric receipt behind
     * it. A batch clears records on several devices and each answer is a different verdict, so a single notice
     * string could only ever quote one of them; the rows are the table the diagnostics shows and the notice is the
     * one line the card shows.
     */
    val removalNotice: WireNotice? = null,
    val removalRows: List<RemovalRow> = emptyList(),
    /**
     * True when a device refused to be cleared because doing so returns it to uncommissioned rather than handing it
     * on — the count said this phone's records are the only fabrics it has. Asked once per device, on the reading
     * taken inside the call, rather than once per record as the one-fabric flow had to.
     */
    val removalConfirmOwed: Boolean = false,
    /** What *Open the window again* answered, kept apart from [removalNotice] for the same reason. */
    val windowNotice: WireNotice? = null,
    /**
     * The fabric whose forgetting is waiting on the answer to *the device still holds this one*: an id rather than a
     * boolean, because the dialog has to name the fabric it is about to orphan and a bool has forgotten which.
     */
    val forgetConfirmOwed: Long? = null,
    /**
     * Whether the raw fields are on screen. The copy control's affordance has to survive this being off, which is why
     * it is an exposure and not a second screen: a debug view that hides the record behind a navigation is a debug
     * view that makes the user memorise what they meant to copy.
     */
    val showDiagnostics: Boolean = false,
    /**
     * This phone's reading of the wall clock, one second resolution, advanced only while an ending that owns a
     * deadline is on screen. A deadline read at composition time is a photograph: the window's own expiry is what turns
     * *open* into *lapsed*, and a screen that only recomputes it when something else changes shows a state the device
     * left behind minutes ago.
     */
    val nowEpochSeconds: Long = epochSecondsNow(),
    /** Hex id of a fabric this screen removed, which is the state a run ends on rather than a score it earned. */
    val removedFabricHex: String? = null,
    /** `CommissionedFabrics` as the device last answered it over this fabric; Stage C opens on this being > 1. */
    val fabricsOnDevice: Int? = null,

    // --- The Settings tab. The kept network is edited here as its own draft, and the draft is deliberately not the
    // commissioning form's [ssid]/[passphrase]: looking at what is stored must not rewrite a form somebody is typing
    // into, and a store is not a worksheet. [storedCredential] stays the mirror of the file, shown in both places.
    val settingsSsid: String = "",
    val settingsPassphrase: String = "",
    val settingsSecurity: WifiSecurityType = WifiSecurityType.WPA,
    val settingsHiddenNetwork: Boolean = false,
    /** The answer to the last thing asked here, in the same codes the network form's buttons answer with. */
    val settingsNotice: String? = null,
    /** Whether the fields above have ever been filled from storage; the tab fills them the first time it opens. */
    val settingsDraftLoaded: Boolean = false,
    /**
     * The hand-off server as [HomeAssistantStore] holds it, and as the form holds it: what is typed is not
     * what is kept until *Save server* says it is.
     */
    val handoffSettings: HomeAssistantSettings = HomeAssistantSettings(),
    val handoffDraft: HomeAssistantSettings = HomeAssistantSettings(),
    /** What the server, or the save of its address, answered — [HandoffNoticeText] renders these codes. */
    val handoffNotice: String? = null,
    /** The server's or the socket's own words, kept beside the code rather than inside it, and quoted when present. */
    val handoffDetail: String? = null,
    /**
     * The take asked over the socket, in a slot of its own. One notice field for two sequential asks is how a hand-off a
     * server took came to be shown as *the socket opened and the token was refused*: the second question overwrote the
     * answer to the first on a screen that had already quoted the first as the run's last word.
     */
    val takeNotice: WireNotice? = null,
    /** True while a hand-off or a status question is on the wire. */
    val handoffBusy: Boolean = false,
    /**
     * The last *Test* press reached the server. Its own slot, not the notice's, because the card beside the button
     * already carries what that ask read back — host, version, whether Matter is loaded — so the screen has one thing
     * left to say, which is *that press landed*. It fades after [HANDOFF_TEST_ACK_MS]: a positive that stays on the
     * screen is a positive a person learns to skim past, and a stale one is a claim about a server as it was minutes
     * ago.
     */
    val handoffTestOk: Boolean = false,
    /**
     * Whether *this* run hands the device over when it finishes. Null is not an unanswered question so much as an
     * unasked one: the pairing decides, and a phone holding a usable token is a phone that means to hand over. Held
     * apart from the server's settings because a run's ending is not a fact about the server, and kept for the session
     * rather than written, like the other run-form answers — the bench loop that re-commissions one device unticks
     * this for a run, and an answer that outlives the run it was given for is how a test rig loses its device.
     */
    val runHandoffChoice: Boolean? = null,
    /**
     * Home Assistant instances this phone heard announce themselves. Mirrored rather than asked for on every redraw
     * because a browse delivers results on Android's own schedule and a screen that polled would show fewer instances
     * than the LAN has announced: the list is what arrived, in the order the app lists it, not a query.
     */
    val discovered: List<DiscoveredInstance> = emptyList(),
    /** A browse is on the wire. The control that starts one has to say so, because a silent second is the same shape as none. */
    val discovering: Boolean = false,
    /**
     * One-shot: the address the Activity is asked to open in a browser for the sign-in. A one-shot and not a step
     * because the browser is Android's screen and this app keeps no state in it — the code comes back over an intent.
     */
    val authorizeUrl: String? = null,
    /** One-shot: Home Assistant's own device page, for the hand-off that is finished by a person rather than by a run. */
    val haPageUrl: String? = null,

    // --- The History tab: runs this phone finished, mirrored from [CommissioningHistoryStore] for the same reason
    // the fabric list is mirrored — a redraw must not be the thing that discovers storage was cleared behind the app.
    val history: List<CommissioningHistoryEntry> = emptyList(),
    val historyNotice: String? = null,
    /** Rows the last *Clear the list* removed, so the answer can quote a number instead of claiming silence. */
    val historyCleared: Int? = null,
    /** The row whose *Forget this row* has been pressed once: its id, until the second press or a dismissal. */
    val historyForgetConfirmOwed: String? = null,
    /** True when *Clear the list* has asked and is waiting to be pressed a second time. */
    val historyClearConfirmOwed: Boolean = false,
    /** True while the pairing-code sticker is being written to shared storage, so the press cannot be given twice. */
    val pairingSaving: Boolean = false,
    /** True when *Forget the saved network* has asked and waits to be pressed a second time. */
    val networkForgetConfirmOwed: Boolean = false,
    /** True when *Forget the server* has asked and waits to be pressed a second time. */
    val handoffForgetConfirmOwed: Boolean = false,
    /**
     * A *Use current network* press that found a different name already typed and is waiting to be answered. Null is
     * the ordinary case: either the field was empty, or it already held this network, or the person has answered.
     */
    val pendingUseCurrent: PendingUseCurrent? = null,
    /**
     * The sign-in leg: the address a browser was handed a sign-in page for, held while this phone waits on its own
     * port for that page to come back. Null is no leg. The audit found this wait existing only as a foreground-service
     * record in `dumpsys`: closing the tab left the app waiting with nothing on screen and no trail line, so the one
     * fact a person could act on — the browser is still open, or it is not — was the one fact the app kept to itself.
     */
    val signInLegUrl: String? = null,
) {
    /**
     * One name, one reading: whether an 802.1X network is standing under it. Both writable fields ask the same
     * question of the same evidence, because the warning is a fact about the name and not about which form the
     * name was typed into — and a rule held twice is a rule that drifts.
     */
    fun needsEnterpriseWarning(ssid: String): Boolean = ssid.isNotBlank() && (
        ssid.equals(enterpriseSsid, ignoreCase = true) ||
            nearbyNetworks.any { it.enterprise && it.ssid.equals(ssid, ignoreCase = true) }
        )

    /**
     * The form writes a passphrase, which cannot authenticate 802.1X; a device that already holds
     * credentials for that SSID joins anyway and answers successfully. Warn instead of guessing.
     */
    val ssidNeedsEnterpriseWarning: Boolean get() = needsEnterpriseWarning(ssid)

    /** The same warning, on the name the settings draft holds rather than the run's worksheet. */
    val settingsSsidNeedsEnterpriseWarning: Boolean get() = needsEnterpriseWarning(settingsSsid)

    /**
     * Whether the run about to start ends in a hand-off: the answer this run gave, or — where it gave none — whether
     * this phone holds what a hand-off needs. The run form's checkbox is drawn against this reading, so the box and
     * the run's own plan can never drift into two answers to one question.
     */
    val handsOffWhenFinished: Boolean get() = runHandoffChoice ?: handoffSettings.canUseSocket

    /**
     * The introduction's rows as this phone stands right now, derived rather than stored: one reading for the
     * checklist and for the Settings tab's summary of it, so the two can never disagree about an answer.
     */
    val setupRows: List<SetupRowView> get() = app.matterble.setup.setupRows(setupFacts())

    /**
     * Whether the device is operational on a fabric. A finished run answers that for itself; the kept-fabric store
     * stands in only when no run answered, because a run the device refused the commit keeps its fabric too - as
     * evidence of what was staged, and §11.10.7.2.2 takes that fabric back when the fail-safe it leans on expires.
     */
    val committed: Boolean
        get() = success?.completedCommissioning ?: (fabrics.isNotEmpty() || removedFabricHex != null)

    /**
     * Evidence that a second commissioner got in — which is what Stage C is gated on, README §"Stage C": the
     * count, not the `Fabrics` list, because that list is fabric-filtered and always shows only this fabric.
     */
    val secondFabricPresent: Boolean
        get() = ((fabricsOnDevice ?: handoff?.commissionedFabrics) ?: 0) > 1

    /**
     * Which row of README §"What a run that stops part-way leaves" this screen is standing on — the same table the
     * protocol names with [app.matterble.protocol.commission.RunStop], which is whose `describe()` a run prints in
     * its own words when it got far enough to report one. Ordered by what the user can still do: a run that left a
     * second fabric in is a removal, a run that left no keys is an orphan, and only after those does the question
     * become whether a window is open.
     */
    val finishState: FinishState
        get() = when {
            removedFabricHex != null && success?.completedCommissioning == true -> FinishState.CLEANED_UP
            fabrics.isNotEmpty() && secondFabricPresent -> FinishState.REMOVAL_OWED
            success?.completedCommissioning == true && fabrics.isEmpty() -> FinishState.COMMITTED_WITHOUT_KEYS
            handoff != null && !handoffIsClosed -> FinishState.COMMITTED_WINDOW_OPEN
            handoff != null -> FinishState.COMMITTED_WINDOW_LAPSED
            committed -> FinishState.COMMITTED_NO_WINDOW
            success?.failSafeCloseAccepted == false -> FinishState.STAGED_CLOSE_REFUSED
            success?.failSafeSecondsHeld != null -> FinishState.STAGED_AND_HELD
            else -> FinishState.STAGED_AND_GIVEN_UP
        }

    /**
     * Whether the record's own deadline has passed, on the device's clock read through [nowEpochSeconds] — so that
     * the title of this screen changes on its own, and only because the clock underneath it is being advanced.
     */
    val handoffIsClosed: Boolean
        get() = handoff?.windowStateAt(nowEpochSeconds) == WindowState.CLOSED

    /**
     * Whether this server has the Matter integration, as the three readings it can honestly have: never asked, asked
     * and there, asked and not. Null is a reading and not a failure — a screen that read *never asked* as *not there*
     * would tell a lie about a server nobody probed, which is every server on the day this app is first connected to.
     */
    val matterReady: Boolean?
        get() = when (handoffSettings.matter) {
            MatterProbe.PRESENT -> true
            MatterProbe.ABSENT -> false
            MatterProbe.UNKNOWN -> null
        }

}

/**
 * Owns every bit of mutable state and all work: scanning, the GATT/BTP link, provisioning through
 * [MatterProvisioner]. The Activity only renders it and forwards permission results, so rotation and
 * backgrounding lose nothing; provisioning runs in [viewModelScope] on a worker dispatcher.
 */
class MatterViewModel(app: Application) : AndroidViewModel(app) {

    private val scanner = MatterScanner(app)
    private val wifiPrefill = WifiPrefill(app)

    /** The kept network, read from and written to this app's private storage. */
    private val credentialStore = WifiCredentialStore.from(app)

    /**
     * The fabrics this phone holds keys to — the only way back to a device that has already been committed
     * ([FabricStore] says what that costs when it is lost).
     */
    private val fabricStore = FabricStore.from(app)

    /**
     * The runs this phone has finished, read back on the History tab. Written by the end of a run and by nothing else,
     * so a row is a run that ended rather than a run somebody navigated away from.
     */
    private val historyStore = CommissioningHistoryStore.from(app)

    /**
     * The pairing codes this phone holds, one per device: the code that goes with the device standing in front of the
     * person, offered back to the field that asks for it rather than kept as a reading to leaf through. A verified
     * code is written here the moment a device is known to go with it, which is what lets the second visit to a device
     * whose label has gone under a faceplate start with the field already full.
     */
    private val deviceCodeStore = DeviceCodeStore.from(app)

    /**
     * The hand-off server this phone is connected to, if any; see [HomeAssistantSettings] for what that costs and for
     * which of the three routes to it the kept fields describe.
     */
    private val handoffStore = HomeAssistantStore.from(app)

    /**
     * The LAN's Home Assistant announcements, browsed for on press. Android's own discovery service is the whole
     * implementation — [InstanceBrowser] says what the multicast lock it needs costs — and this ViewModel keeps only the
     * list it delivered, so a browse stopped mid-flight leaves the instances that really announced themselves rather
     * than a half-list nobody can be blamed for.
     */
    private val instanceBrowser = InstanceBrowser(app)

    /**
     * The sign-in in flight, verifier and all. Never written to storage and never mirrored into the state: the verifier
     * is what makes an intercepted code worthless, and a redirect that arrives with nothing behind it is answered as
     * expired on the screen instead of being spent against a challenge this phone no longer holds.
     */
    private var pendingSignIn: PendingSignIn? = null

    /**
     * Whether the person in front of this app has been through the introduction, and whether the nearby-devices
     * dialog has ever been answered here. See [app.matterble.setup.OnboardingStore] for why those two bits and
     * nothing else are the app's own history.
     */
    private val onboardingStore = OnboardingStore.from(app)

    private val _state = MutableStateFlow(UiState())
    val state: StateFlow<UiState> = _state.asStateFlow()

    /**
     * Set when the ViewModel needs the Activity to run a runtime permission request, with what the answer is a
     * purpose for; a null purpose is a request whose outcome this class does not act on directly — the grant
     * snapshot in [onPermissionsResult] is what decides those.
     */
    private val _permissionsToRequest = MutableStateFlow<Pair<List<String>, PermissionPurpose?>?>(null)
    val permissionsToRequest: StateFlow<Pair<List<String>, PermissionPurpose?>?> = _permissionsToRequest.asStateFlow()

    /** Set when the ViewModel wants the Activity to run the system "allow Bluetooth?" prompt. */
    private val _bluetoothEnableRequested = MutableStateFlow(false)
    val bluetoothEnableRequested: StateFlow<Boolean> = _bluetoothEnableRequested.asStateFlow()

    /**
     * Set when the introduction wants a system page opened: this app's permission screen, or Bluetooth settings.
     * A one-shot flow rather than a field of [UiState] for the reason [_bluetoothEnableRequested] is one — an intent
     * is an Activity's act, and a state the composition reads would hand the same intent over again on every
     * recomposition.
     */
    private val _setupIntent = MutableStateFlow<SetupIntent?>(null)
    val setupIntent: StateFlow<SetupIntent?> = _setupIntent.asStateFlow()

    private var grantedPermissions: Set<String> = emptySet()
    private var provisionJob: Job? = null
    private var link: GattBtpLink? = null

    /**
     * Set by the *Stop* press before its own run is cancelled, so the cancellation the run dies by is read as the act
     * that ended it rather than as a failure nobody caused. A run replaced by a newer run, or by the ViewModel going
     * away, leaves no mark here and no row in the history either: it never ended, it was superseded.
     */
    private var stoppedByOperator = false

    /**
     * The link held open on a selected device so the phone's own Bluetooth idle timeout sees the radio as busy; see
     * [BluetoothKeepAlive] for what the system feature is and why a held connection is the answer to it. Created in
     * [init] rather than at the field, because it needs the application context and this class's own scope.
     */
    private var keepAlive: BluetoothKeepAlive? = null

    /** True while the user wants the scan list live; survives stop/start, cleared on selection. */
    private var scanDesired = false
    private var autoStartPending = true

    init {
        keepAlive = BluetoothKeepAlive(app, viewModelScope) { text -> appendLog(text, LogKind.INFO) }
        scanner.onLog = { text -> appendLog(text, LogKind.INFO) }
        viewModelScope.launch {
            scanner.devices.collect { devices ->
                _state.update { it.copy(visibleDevices = filtered(devices, it)) }
            }
        }
        viewModelScope.launch {
            scanner.scanning.collect { scanning -> _state.update { it.copy(scanning = scanning) } }
        }
        viewModelScope.launch {
            // Edge-gated, because this flow replays its current value at collect and only an off-to-on
            // transition is Bluetooth coming on. The off banner, the cleared error and the resumed scan are
            // decided here and only here: our own prompt, system settings and Quick Settings all end up as a
            // transition of this one state.
            var lastEnabled: Boolean? = null
            scanner.adapterEnabled.collect { enabled ->
                val turnedOff = lastEnabled == true && !enabled
                val turnedOn = lastEnabled == false && enabled
                lastEnabled = enabled
                _state.update {
                    it.copy(
                        bluetoothOff = !enabled && !it.blePermissionsMissing,
                        error = if (enabled) null else it.error,
                    )
                }
                if (turnedOn && scanDesired && scanIsOnScreen(_state.value)) startScan()
                // A radio taken back while a run is armed is the phone's idle timeout, not a decision anybody made
                // on this screen — and the person standing here has already shown what they came to do, so the app
                // puts the radio back rather than making them start the walk again. Only mid-flow: an auto-off that
                // finds the app idle between two visits is the phone doing its job, and the prompt is the right
                // answer to it.
                if (turnedOff && radioHoldAddressOf(_state.value) != null) rearmTheRadio()
            }
        }
        // The radio hold is derived from the screens rather than requested by them: which step holds a device worth
        // a link is one question with five answers (selecting one, leaving it, a run on the wire, a run that ended),
        // and a rule asked from each press is a rule that drifts the first time a sixth press appears.
        viewModelScope.launch {
            _state.collect { syncRadioHold(it) }
        }
        // Read at construction rather than on the screen's first frame: the form has to say what is kept before
        // the user can ask for it, and the file is a few dozen bytes, so one synchronous read is cheaper than a
        // "nothing is saved" line that then changes under a finger already moving to Load. The gate is decided
        // by the same read: an install that already holds a finished run or a kept fabric is not somebody's
        // first run, and walking it through an introduction it demonstrably does not need is the one way to
        // make a person distrust a first-run screen forever. That opening is not written down — evidence of a
        // run is not evidence that the person read anything — so the checklist stays reachable from Settings.
        val introduced = onboardingStore.introductionComplete()
        val storedHistory = historyStore.list()
        val holdsRunEvidence = storedHistory.isNotEmpty() || fabricStore.list().isNotEmpty()
        _state.update {
            it.copy(
                storedCredential = credentialStore.read(),
                handoffSettings = handoffStore.read(),
                handoffDraft = handoffStore.read(),
                history = storedHistory,
                introductionComplete = introduced,
                gate = if (introduced || holdsRunEvidence) Gate.APP else Gate.INTRODUCTION,
                // Read once, from the phone rather than from a guess about it: see
                // [app.matterble.setup.autoOffAdvisoryMinutes] for why a short timeout is worth a line here and a
                // long one is not.
                bluetoothAutoOffMinutes = autoOffAdvisoryMinutes(
                    runCatching { Settings.Global.getString(app.contentResolver, BLUETOOTH_OFF_TIMEOUT_SETTING) }.getOrNull(),
                ),
            )
        }
    }

    // region permissions & lifecycle

    /**
     * The Activity reports the currently granted set on start and after every permission dialog, along with what
     * it knows about the dialog itself: whether one was actually answered, and whether Android says a further
     * request would be worth explaining first. Those two turn a missing pair into either a row that can be asked
     * again or a row that has to send the person to system settings, and only the Activity can tell them apart —
     * `shouldShowRequestPermissionRationale` is indistinguishable from a fresh install's silence until something
     * has been answered once, which is why the answered mark is this app's own persistent bit rather than a
     * remembered field of an Activity that is rebuilt on rotation.
     */
    fun onPermissionsResult(granted: Set<String>, dialogAnswered: Boolean = false, rationaleShown: Boolean = false) {
        grantedPermissions = granted
        val missing = missingBlePermissions(granted).isNotEmpty()
        if (dialogAnswered) onboardingStore.markBleDialogAsked()
        val refusal = permissionRefusalOf(
            permissionsMissing = missing,
            dialogAlreadyAnswered = onboardingStore.bleDialogAsked(),
            rationaleShown = rationaleShown,
        )
        _state.update {
            it.copy(
                blePermissionsMissing = missing,
                bluetoothOff = !missing && !scanner.adapterEnabled.value,
                permissionRefusal = refusal,
            )
        }
        if (!missing && scanIsOnScreen(_state.value) && (scanDesired || autoStartPending)) {
            autoStartPending = false
            startScan()
        }
    }

    fun requestBlePermissions() {
        // No purpose rides along: the answer's whole effect is the granted-set snapshot the Activity reports.
        _permissionsToRequest.value = missingBlePermissions(grantedPermissions) to null
    }

    /** Asks the user through the system dialog; used by the scan screen's own button as well as [startScan]. */
    fun requestBluetoothEnable() {
        _bluetoothEnableRequested.value = true
    }

    /**
     * The prompt has been shown; the adapter state, not the activity result code, says whether it worked. The
     * re-read may be the off-to-on edge the adapter was on, and the collector owns what that edge does.
     */
    fun onBluetoothEnablePromptDispatched() {
        _bluetoothEnableRequested.value = false
        scanner.refreshAdapterState()
    }

    /** Activity lifecycle: adapter monitoring is what the foreground costs. A scan the user had running
     *  resumes through the granted-set snapshot the Activity reports in the same breath, and through the
     *  adapter-edge collector above — not here, which would be the third copy of one rule. The radio hold is the
     *  one thing that is re-armed here rather than derived, because [onStopped] took it away and no state changed
     *  to trigger the collector that would put it back. */
    fun onForeground() {
        scanner.startAdapterMonitoring()
        syncRadioHold(_state.value)
    }

    fun onStopped() {
        scanner.stopLeScan()
        scanner.stopAdapterMonitoring()
        // The hold costs a connection, and a connection behind a covered window is a connection nobody is using —
        // the timeout it forestalls is the whole reason it exists, so it goes back when the app goes away and is
        // re-armed on the next [onForeground] if a device is still selected.
        keepAlive?.release()
    }

    // --- the radio hold, which is the app's answer to the phone's own Bluetooth idle timeout

    /**
     * The address to keep a link to, or null when nothing on screen needs the radio held. Derived rather than asked
     * for by the presses, because the five of them that move between these steps (select, go back, run, stop, leave)
     * are one rule and a rule stated at each press is four rules that drift.
     *
     * The window is the whole gap the timeout bites: a selected device and no run on the wire. Before selection there
     * is no connection to hold — the scan list is a scan, and this system feature does not count one — and while a run
     * is on the wire the run's own GATT link is the connection, so holding a second one would be holding the same
     * link twice. A run that failed is standing on the run's screen with `provisioning` already false, which is the
     * state a person is in while they read a failure card and decide to retry: the radio has to still be there.
     *
     * A run that *ended* is the one case that lets go, and it let go before the run and its ending became one screen
     * too: the step the flow used to take onto the ending named the release, and [UiState.success] is what that step
     * carried. A device that has been committed and handed on is on the network now, and a kept link to a peer this
     * phone is finished with is one more client on a device the next commissioner is about to connect to.
     */
    private fun radioHoldAddressOf(state: UiState): String? =
        state.selected?.address
            ?.takeIf { it.isNotBlank() }
            ?.takeIf { !state.provisioning && state.success == null && state.step in RADIO_HOLD_STEPS }

    /** Puts the state's answer into effect: hold what the screen is standing on, release anything else. */
    private fun syncRadioHold(state: UiState) {
        val hold = keepAlive ?: return
        radioHoldAddressOf(state)?.let { hold.hold(it) } ?: hold.release()
    }

    /**
     * Puts the radio back after the phone took it away mid-run, without the dialog. `enableSilently` answers whether
     * the request was accepted and not whether the radio came up, so the state flow is what decides whether to fall
     * back on [requestBluetoothEnable] — and the fall-back is bounded by one grace period rather than by a belief that
     * a deprecated call still works on this build.
     */
    private fun rearmTheRadio() {
        appendLog("the phone took the radio back mid-run; switching it on again without asking", LogKind.WARN)
        if (!scanner.enableSilently()) {
            requestBluetoothEnable()
            return
        }
        viewModelScope.launch {
            delay(RADIO_REARM_GRACE_MS)
            if (!scanner.adapterEnabled.value) {
                appendLog("the silent switch-back bought nothing; asking through the system prompt", LogKind.WARN)
                requestBluetoothEnable()
            }
        }
    }

    // endregion
    // region the introduction

    /**
     * Whether a scan belongs on screen right now. The gate belongs in this one predicate rather than in each of
     * the two paths that can start a scan, because they are one rule with two triggers — a permission report and
     * an adapter coming up — and a scan started behind the checklist is radio for a list nobody can see yet.
     */
    private fun scanIsOnScreen(state: UiState): Boolean = state.gate == Gate.APP && state.step == UiStep.SCANNING

    /**
     * *Done*: the introduction is over and the scanner is where the person is left. The scan is asked for
     * through [startScan] rather than assumed, which is what lets a person leave the checklist with the Bluetooth
     * row still unanswered: the existing ladder asks for the grant at that moment, on the screen that will show
     * the list, instead of the checklist refusing to open until it was granted first.
     */
    fun finishIntroductionAndScan() {
        completeIntroduction()
        // This press closes the wizard, so it lands somewhere with work in it rather than on the tab the
        // introduction was reopened from: *Done* pressed from Settings and answered by staying on Settings is
        // the control contradicting its own label.
        _state.update { it.copy(tab = MainTab.COMMISSIONING) }
        startScan()
    }

    /** The one write of the flag: an exit that finished half of it would leave the gate behind a control that is gone. */
    private fun completeIntroduction() {
        onboardingStore.completeIntroduction()
        appendLog("introduction finished; the scanner is the app now", LogKind.INFO)
        _state.update {
            it.copy(gate = Gate.APP, introductionComplete = true, setupPage = SetupPage.CHECKLIST)
        }
    }

    /**
     * A scripted launch opens the gate for its own session and claims nothing about the person, who may not exist:
     * README §"Usage" promises that a drive-mode run needs no watched screen and pre-grants its permissions, and a
     * welcome surface standing between `am start` and its scan would break that promise by doing exactly nothing —
     * the run would sit behind it and the trail would say nothing about why. The flag is deliberately untouched, so
     * the first launch somebody does by hand still gets the introduction a bench cycle never consumed.
     */
    fun openGateForSession() {
        if (_state.value.gate == Gate.APP) return
        _state.update { it.copy(gate = Gate.APP, setupPage = SetupPage.CHECKLIST) }
        appendLog("introduction opened for a scripted launch; nothing written to storage", LogKind.INFO)
    }

    /**
     * *Show the introduction again*. The declines go back to being questions rather than answers, because a person
     * who asks to see the introduction has asked to answer it; what the phone holds is untouched, so a kept network
     * arrives on the checklist as an answered row and not as a blank to be refilled. The scan in progress is
     * stopped for the same reason the checklist gates its own auto-start: no radio runs behind this surface.
     */
    fun reopenIntroduction() {
        onboardingStore.reopenIntroduction()
        scanner.stopLeScan()
        scanDesired = false
        autoStartPending = true
        appendLog("introduction reopened from the settings tab", LogKind.INFO)
        _state.update {
            it.copy(
                gate = Gate.INTRODUCTION,
                setupPage = SetupPage.CHECKLIST,
                introductionComplete = false,
                networkDeclined = false,
                serverDeclined = false,
                scanning = false,
            )
        }
    }

    /**
     * One of the introduction's editors, from its checklist. Entering it refills the draft from storage first:
     * the checklist has just told the person what the phone keeps, and an editor that opened showing something
     * else would be disagreeing with the line they tapped. The same refill a tab press performs, through the same
     * function, so the two cannot drift into different definitions of *what is kept*.
     */
    fun openSetupPage(page: SetupPage) {
        _state.update {
            val moved = it.copy(setupPage = page)
            if (page == SetupPage.CHECKLIST) moved else moved.withSettingsDraftFromStorage()
        }
    }

    /** Back out of an editor to the checklist. The draft survives, because the draft is not the screen's. */
    fun backToChecklist() {
        _state.update { it.copy(setupPage = SetupPage.CHECKLIST) }
    }

    /**
     * Back out of an editor — the system gesture and the arrow at its head are the same act.
     *
     * An editor whose text the file does not hold says so before stepping out of it. Leaving keeps the text in this
     * app's memory and throws it away on the next visit: opening the form again refills it from storage, which is what
     * the checklist's own line promises the person is about to be shown. Measured on a real phone as one run's worth of
     * SSID and passphrase gone under a BACK press, with nothing on either screen to say the typing had a use coming. An
     * untouched form leaves without being asked, because a prompt about nothing is worse than no prompt.
     */
    fun leaveSetupEditor() {
        if (setupEditorHoldsUnkeptAnswers(_state.value.setupPage)) {
            _state.update { it.copy(setupLeaveConfirmOwed = true) }
        } else {
            backToChecklist()
        }
    }

    fun confirmLeaveSetupEditor() {
        _state.update { it.copy(setupLeaveConfirmOwed = false) }
        backToChecklist()
    }

    /** *Keep typing*: the prompt was the answer, not the navigation, so the editor stays exactly as it was. */
    fun dismissLeaveSetupEditor() {
        _state.update { it.copy(setupLeaveConfirmOwed = false) }
    }

    /**
     * Whether the open editor holds an answer the file does not. Read from the two sides rather than flagged on edit:
     * a draft is dirty exactly when it differs from what storage would hand back, and a flag set by each of the eight
     * controls that can edit one is eight chances to forget one.
     */
    private fun setupEditorHoldsUnkeptAnswers(page: SetupPage): Boolean = when (page) {
        SetupPage.CHECKLIST -> false
        SetupPage.NETWORK -> {
            val shown = _state.value
            credentialFromForm(
                ssid = shown.settingsSsid,
                passphrase = shown.settingsPassphrase,
                security = shown.settingsSecurity,
                hiddenNetwork = shown.settingsHiddenNetwork,
            ) != (credentialStore.read() ?: WifiCredential("", "", WifiSecurityType.WPA, false))
        }
        // The server form is dirty against the kept pairing, and the automatic-hand-off switch is deliberately not a
        // reason to ask: that one writes the file on the press, so it is never an answer the file does not hold.
        SetupPage.SERVER -> _state.value.handoffDraft != _state.value.handoffSettings
    }

    /**
     * *Don't keep a network on this phone*. An answer, and therefore worth writing: it clears a draft that nobody
     * is going to save and stops the checklist from asking again, which is the whole difference between declining
     * and ignoring. The file is left alone rather than cleared — a kept set is still kept until somebody forgets
     * it on the screen that says so.
     */
    fun declineSetupNetwork() {
        appendLog("introduction: this phone will keep no network", LogKind.INFO)
        _state.update {
            it.copy(
                networkDeclined = true,
                settingsSsid = "",
                settingsPassphrase = "",
                settingsSecurity = WifiSecurityType.WPA,
                settingsHiddenNetwork = false,
                settingsDraftLoaded = true,
                settingsNotice = null,
                qrNotice = null,
            )
        }
    }

    /** *No app to hand to*: the same act on the server, whose draft it likewise clears and whose file it leaves. */
    fun declineSetupServer() {
        appendLog("introduction: no hand-off server named", LogKind.INFO)
        _state.update {
            it.copy(
                serverDeclined = true,
                handoffDraft = HomeAssistantSettings(),
                handoffNotice = null,
                handoffDetail = null,
            )
        }
    }

    /** The row whose dialog Android will not show again: the only control left is the page that can undo that. */
    fun requestAppPermissionSettings() {
        _setupIntent.value = SetupIntent.APP_PERMISSIONS
    }

    /** The auto-off advisory's own control, which is a system page and not a permission. */
    fun requestBluetoothSettings() {
        _setupIntent.value = SetupIntent.BLUETOOTH_SETTINGS
    }

    /** The Activity has handed the intent over; the slot is consumed so a recomposition does not launch twice. */
    fun onSetupIntentDelivered() {
        _setupIntent.value = null
    }

    // endregion


    // region step 1: scan & select

    /**
     * The single entry point for "go and look". Missing permissions and a switched-off adapter each get
     * their own prompt; only the third branch actually registers a scan, and the off banner is owned by the
     * live adapter state rather than by this method.
     */
    fun startScan() {
        when (scanLaunch(grantedPermissions, scanner.adapterEnabled.value)) {
            ScanLaunch.ASK_PERMISSIONS -> {
                scanDesired = true
                requestBlePermissions()
            }
            ScanLaunch.ASK_USER_TO_ENABLE_BLUETOOTH -> {
                scanDesired = true
                _state.update { it.copy(bluetoothOff = true, error = null) }
                requestBluetoothEnable()
            }
            ScanLaunch.SCAN -> {
                scanDesired = true
                _state.update { it.copy(bluetoothOff = false, error = null) }
                scanner.startLeScan(grantedPermissions)
            }
        }
    }

    /**
     * Back out of the pairing-code screen to the scan list. What was typed goes with the press: the code belongs to a
     * device this screen is leaving, and the same act of navigation that abandoned a half-typed code cannot also be
     * the act that silently keeps it for the next device.
     */
    fun backToScanFromCode() {
        _state.update { it.retiredDeviceFlow() }
        startScan()
    }

    /** From the Wi-Fi form: keep the parsed pairing code, just return to it. */
    fun backToCodeFromWifi() {
        _state.update { it.copy(step = UiStep.SETUP_CODE) }
    }

    /**
     * The device a run is to happen on, tapped out of the scan list.
     *
     * The pairing code this phone already holds for this device fills the field this screen is about to show. The case
     * the kept code exists for is a label that is no longer readable, and the second sighting of a device is exactly
     * the moment a person is standing in front of it without one; the field is the same field they would have typed
     * into, and what says where its text came from is the line under it.
     *
     * A field that already holds text is left holding it. Drive mode hands the code over before it has settled on a
     * device, and a fill that overwrote that would commission with digits nobody asked for.
     */
    fun selectDevice(advertisement: MatterAdvertisement) {
        scanner.stopLeScan()
        scanDesired = false
        appendLog("selected ${advertisement.describe}", LogKind.INFO)
        val kept = deviceCodeStore.codeFor(advertisement.address, advertisement.longDiscriminator)
        val filled = kept?.rawCode?.takeIf { _state.value.setupCodeRaw.isBlank() }
        // The screen answers its own commissioning-settings question on the way in, from the file rather than from a
        // guess: a phone with a network to commission over arrives offering to use it, and one without arrives asking
        // for the screens. The press reads the file again, so a store emptied behind the app falls back all the same.
        val offered = startableKeptCredential()
        _state.update {
            it.copy(
                selected = advertisement,
                step = UiStep.SETUP_CODE,
                scanning = false,
                setupCodeError = null,
                setupCodeDisagreement = null,
                setupCodeRaw = filled ?: it.setupCodeRaw,
                keptDeviceCode = kept,
                customizeCommissioning = offered == null,
            )
        }
        if (filled != null) appendLog("filled the pairing code from the one kept for this device", LogKind.INFO)
        if (offered != null) {
            appendLog("the code screen arrived offering the kept network ${offered.ssid}", LogKind.INFO)
        }
        // Drive mode reaches the device second, with a code already parsed; the pair is kept as soon as both halves
        // are in hand, whichever of them arrived first.
        keepCodeForDevice(_state.value.setupCodeRaw)
    }

    // endregion

    // region step 2: pairing code (+ QR camera)

    fun onSetupCodeChanged(raw: String) {
        _state.update { it.filledWith(raw) }
    }

    /**
     * The box's answer, and the retirement of the line that explained the last press. The kept network is not re-read
     * here: the box says what the next press will do with whatever is kept when it arrives, which is the only way a
     * network kept on the Settings tab can make the box worth unticking without this screen watching the file.
     */
    fun onCustomizeCommissioningToggled(customize: Boolean) {
        _state.update { it.copy(customizeCommissioning = customize, commissioningSettingsMissing = false) }
        appendLog(
            if (customize) "this run will stop for the commissioning settings"
            else "this run will start on the settings this phone keeps",
            LogKind.INFO,
        )
    }

    /**
     * What *Continue* asks of the field, in the order the checks get cheaper and get stronger: the shape the screen's
     * own instructions promise, then the parse, then — because a code that parses is not yet a code for *this* device —
     * what the beacon this phone heard from the selected device has to say about it.
     *
     * The shape gate runs before the parser because the parser is deliberately more generous than the sentence above
     * the box (B12): a bare passcode is legal in the protocol and useless typed into a form, and accepting one buys a
     * thirty-second wait for a PASE timeout that blames the device.
     *
     * The third check is the one that can be wrong about the world, so it does not refuse outright. A code that
     * disagrees with the advertisement parsed cleanly, and may well be the right one off the label with the *selection*
     * as the wrong half, so the first press states the disagreement on the field and the next press is the person's
     * answer to it — the twice-pressed shape every consequential control on this phone already has.
     */
    fun submitSetupCode() {
        val raw = _state.value.setupCodeRaw
        val problem = when (setupCodeShapeOf(raw)) {
            SetupCodeShape.WRONG_DIGIT_COUNT -> R.string.error_setup_code_digits
            SetupCodeShape.NOT_A_CODE -> R.string.error_setup_code_shape
            else -> null
        }
        if (problem != null) {
            _state.update {
                it.copy(setupCodeError = getApplication<Application>().getString(problem, raw.trim().length))
            }
            return
        }
        val payload = try {
            parseSetupPayload(raw)
        } catch (e: RuntimeException) {
            _state.update { it.copy(setupCodeError = e.message ?: raw, setupCodeDisagreement = null) }
            return
        }
        val disagreement = codeAgreementWithAdvertisement(codeKind(raw), payload, _state.value.selected)
            .takeIf { it == CodeAgreement.DISCRIMINATOR || it == CodeAgreement.VENDOR_PRODUCT }
        if (disagreement != null && disagreement != _state.value.setupCodeDisagreement) {
            _state.update { it.copy(setupCodeDisagreement = disagreement, setupCodeError = null) }
            appendLog(
                "pairing code names " +
                    if (disagreement == CodeAgreement.DISCRIMINATOR) "another device than the one selected"
                    else "another vendor and product than the selected device advertises",
                LogKind.WARN,
            )
            return
        }
        // Where a verified code goes next is the box's answer. The store is read here rather than answered from its
        // mirror, for the reason every other press has: a store emptied behind the app has to send this press to the
        // form rather than start a run on a value that is gone. A kept credential a device would refuse — a blank
        // name, a password of a length §11.9.7.3 does not admit — is carried to the form to be mended rather than
        // spent on a run that could only report the same refusal later and dearer.
        val unticked = !_state.value.customizeCommissioning
        val kept = credentialStore.read()
        val carried = if (unticked && isStartableCredential(kept)) kept else null
        // The form opens filled, in the one order that costs nobody any typing: the set this phone keeps, or with
        // nothing kept the network this phone is connected to — whose password is not readable from the connection
        // and still has to be typed. A worksheet already holding a name is left holding it: a typed value was typed
        // for a reason, and this press is not the act that discards it, which is the same guard *Use current network*
        // stops to ask about.
        val blankWorksheet = _state.value.ssid.isBlank()
        val keptSeed = if (blankWorksheet) kept else null
        val connected = if (keptSeed == null && blankWorksheet) wifiPrefill.connectedNetwork() else null
        val connectedEnterprise = connected?.let { network -> network.ssid.takeIf { network.enterprise } }
        val seed = keptSeed ?: connected?.let {
            WifiCredential(
                ssid = it.ssid,
                passphrase = "",
                security = WifiSecurityType.WPA,
                hiddenNetwork = false,
            )
        }
        _state.update {
            it.copy(
                payload = payload,
                setupCodeError = null,
                setupCodeDisagreement = null,
                commissioningSettingsMissing = unticked && carried == null,
                // A run started from this press takes the step with it; every other answer goes to the form.
                step = if (carried == null) UiStep.WIFI else it.step,
                ssid = seed?.ssid ?: it.ssid,
                passphrase = seed?.passphrase ?: it.passphrase,
                security = seed?.security ?: it.security,
                hiddenNetwork = seed?.hiddenNetwork ?: it.hiddenNetwork,
                // What the connection alone can say about the name it filled; a kept record carries no such flag,
                // and the 802.1X warning is read off the name itself.
                enterpriseSsid = connectedEnterprise ?: it.enterpriseSsid,
                // The kept record's own shortcoming, said where it can be edited rather than in the trail. A
                // passwordless fill from this phone's own connection is not a shortcoming: nothing was refused, and
                // the field it lands in is where that answer has to be typed.
                formError = when {
                    kept == null || isStartableCredential(kept) -> null
                    kept.ssid.isBlank() -> "SSID_MISSING"
                    else -> "PASSPHRASE_LENGTH"
                },
                visibleDevices = filtered(scanner.devices.value, it.copy(payload = payload)),
            )
        }
        appendLog("pairing code parsed: passcode ****${payload.passcode % 10000}", LogKind.INFO)
        keepCodeForDevice(raw)
        if (carried != null) {
            appendLog("commissioning over the network this phone keeps", LogKind.INFO)
            startProvisioning()
        } else if (unticked) {
            appendLog(
                if (kept == null) "this phone keeps no network to commission with, so the form is asking"
                else "the network this phone keeps cannot start a run, so the form is asking",
                LogKind.WARN,
            )
        }
        if (carried == null && seed != null && blankWorksheet) {
            appendLog(
                if (kept == null) "the form opened on the network this phone is on, whose password still has to be typed"
                else "the form opened filled with the network this phone keeps",
                LogKind.INFO,
            )
        }
    }

    /**
     * The network this phone keeps, as far as a run could be started on it. The file is read here rather than answered
     * from [UiState.storedCredential] for the reason every other press has: a credential forgotten behind the app has
     * to send this press to the form rather than start a run on a value that is gone. What *can* be started on is the
     * one rule in [isStartableCredential], shared with the screen that offers the choice so the two cannot disagree
     * about whether the box is the person's to tick.
     */
    private fun startableKeptCredential(): WifiCredential? =
        credentialStore.read()?.takeIf { isStartableCredential(it) }

    /**
     * A verified code and the device it was verified against, kept together.
     *
     * The two halves arrive in either order — the interactive flow has a device long before it has a code, and drive
     * mode parses a code and only then finds a device to aim it at — so both ends ask this and one place decides. The
     * parse is the whole of the verification: what a pairing code proves about itself is its digits and its base-38
     * body, and the device that would confirm the rest confirms it only by being spent.
     *
     * A device is required, because a code attached to no device is a fact about nobody. A disagreement is not kept,
     * because this table answers a question about a device and a contradicted row is the next run's wrong answer
     * arriving already filled in.
     */
    private fun keepCodeForDevice(raw: String) {
        val advertisement = _state.value.selected ?: return
        val payload = _state.value.payload ?: return
        if (raw.isBlank()) return
        when (codeAgreementWithAdvertisement(codeKind(raw), payload, advertisement)) {
            CodeAgreement.DISCRIMINATOR, CodeAgreement.VENDOR_PRODUCT -> {
                appendLog("the pairing code disagrees with this device's advertisement, so the pair was not kept", LogKind.WARN)
                return
            }
            else -> Unit
        }
        val kept = deviceCodeStore.keep(
            DeviceCodeEntry(
                deviceAddress = advertisement.address,
                longDiscriminator = advertisement.longDiscriminator,
                deviceName = advertisement.name?.takeIf { it.isNotBlank() },
                rawCode = raw.trim(),
            ),
        )
        _state.update { it.copy(keptDeviceCode = kept) }
        appendLog(
            "kept the pairing code for ${advertisement.name?.takeIf { it.isNotBlank() } ?: advertisement.address}",
            LogKind.INFO,
        )
    }

    /**
     * The state with [text] written into the pairing-code field, and every answer about the text that stood there
     * before it gone: the refusal, the sentence about a code this phone kept a minute ago, the disagreement heard about
     * a different code, and the row this field no longer holds. Three acts write that field — typing, the camera's
     * decode, and the code kept for the device arriving in it unasked — and none of them is an answer to what the last
     * one produced.
     */
    private fun UiState.filledWith(text: String): UiState = copy(
        setupCodeRaw = text,
        setupCodeError = null,
        setupCodeDisagreement = null,
        keptDeviceCode = null,
    )

    /**
     * Opens the camera as one of the three readers. The grant is re-read rather than remembered, and where it is
     * missing the purpose of the request is what says which screen to hand the camera to afterwards — one CAMERA
     * grant serves all three, so the destination cannot be derived from the grant.
     */
    fun openQrScanner(target: QrTarget) {
        if (PERMISSION_CAMERA in grantedPermissions) {
            _state.update { it.copy(qrScanning = target, qrNotice = null) }
        } else {
            _permissionsToRequest.value = listOf(PERMISSION_CAMERA) to purposeOf(target)
        }
    }

    /** The dialog a reader asks for; mirrored the other way by [onPermissionRequestSettled]. */
    private fun purposeOf(target: QrTarget): PermissionPurpose = when (target) {
        QrTarget.MATTER_CODE -> PermissionPurpose.CAMERA_SETUP_CODE
        QrTarget.WIFI_FORM -> PermissionPurpose.CAMERA_WIFI_FORM
        QrTarget.WIFI_DRAFT -> PermissionPurpose.CAMERA_WIFI_DRAFT
    }

    /** Called by the camera screen with the decoded text; the screen has already stopped on this frame. */
    fun onQrDecoded(text: String) {
        when (_state.value.qrScanning) {
            // A decode that lands with no camera up is a frame that lost the race with the close.
            null -> Unit
            QrTarget.MATTER_CODE -> {
                _state.update { it.copy(qrScanning = null).filledWith(text.trim()) }
                submitSetupCode()
            }
            QrTarget.WIFI_FORM -> applyScannedNetwork(text, intoSettings = false)
            QrTarget.WIFI_DRAFT -> applyScannedNetwork(text, intoSettings = true)
        }
    }

    /** Closing the camera answers nothing: the screen underneath, wherever it was, is where the person left it. */
    fun closeQrScanner() {
        _state.update { it.copy(qrScanning = null) }
    }

    /**
     * A scanned network onto one of the two surfaces that hold one. They are one function because the act is one with
     * two destinations, and the destination decides only which fields the fill writes and which of the two declines it
     * takes back — the split [loadNearbyNetworksInto] already makes between a worksheet and a draft. Both answers,
     * fill and refusal, read out of the one slot the scan control owns.
     *
     * A fill replaces what the surface held rather than merging with it: the code is a copy of what the router holds,
     * and a half-typed passphrase left standing beside a freshly scanned name is the exact failure this control
     * exists to remove. Country code and regulatory location keep their values, being about the device and not the
     * network (§11.10.7.4), and a code for a 802.1X network raises the same warning the scan-list helper raises for
     * the same name, on the field the warning is about.
     */
    private fun applyScannedNetwork(raw: String, intoSettings: Boolean) {
        when (val reading = readWifiQr(raw)) {
            is WifiQrReading.Refusal -> {
                appendLog("scanned code named no network: ${reading.reason}", LogKind.WARN)
                _state.update { it.copy(qrScanning = null, qrNotice = reading.reason) }
            }
            is WifiQrReading.Network -> {
                appendLog(
                    "scanned network ${reading.ssid} — ${reading.security.name.lowercase()}, " +
                        "${reading.passphrase.length}-character credential" +
                        (if (reading.hiddenNetwork) ", hidden" else ""),
                    LogKind.INFO,
                )
                _state.update {
                    val filled = it.copy(
                        qrScanning = null,
                        // A code for a 802.1X network warns exactly as the beacon list does for the same name: the
                        // warning is about the name, and where the name came from changes nothing about it.
                        enterpriseSsid = reading.ssid.takeIf { reading.enterprise },
                        qrNotice = when {
                            reading.security == WifiSecurityType.OPEN -> "QR_FILLED_OPEN"
                            reading.passphrase.isBlank() -> "QR_FILLED_WITHOUT_PASSWORD"
                            else -> "QR_FILLED"
                        },
                    )
                    if (intoSettings) {
                        filled.copy(
                            settingsSsid = reading.ssid,
                            settingsPassphrase = reading.passphrase,
                            settingsSecurity = reading.security,
                            settingsHiddenNetwork = reading.hiddenNetwork,
                            settingsNotice = null,
                            networkDeclined = false,
                        )
                    } else {
                        filled.copy(
                            ssid = reading.ssid,
                            passphrase = reading.passphrase,
                            security = reading.security,
                            hiddenNetwork = reading.hiddenNetwork,
                            formError = null,
                            storeNotice = null,
                        )
                    }
                }
            }
        }
    }

    /**
     * Permission results for the camera and the Wi-Fi scan come back through the same Activity launcher, with the
     * grants already reported. Re-running the request that asked is the whole settle for the camera: every handler
     * below re-reads the grant, so a refusal costs nothing and the `allGranted` flag this used to be handed was a
     * fact every one of them could look up. The Wi-Fi scan settles differently, and cannot settle the same way twice:
     * a phone that has refused answers the next request instantly and forever, so re-asking turns the press into a
     * dialog that never appears and a row that never answers - the silence this settle replaces. After one answer the
     * press is settled by the scan itself, whose refusal the classifier can name.
     */
    fun onPermissionRequestSettled(purpose: PermissionPurpose) {
        when (purpose) {
            PermissionPurpose.CAMERA_SETUP_CODE -> openQrScanner(QrTarget.MATTER_CODE)
            PermissionPurpose.CAMERA_WIFI_FORM -> openQrScanner(QrTarget.WIFI_FORM)
            PermissionPurpose.CAMERA_WIFI_DRAFT -> openQrScanner(QrTarget.WIFI_DRAFT)
            PermissionPurpose.WIFI_SCAN -> loadNearbyNetworks(afterAsk = true)
            PermissionPurpose.SETTINGS_WIFI_SCAN -> loadNearbyNetworksForSettings(afterAsk = true)
            // Either answer continues: the grant buys a notification the person may never need, and the state on the
            // screen is what the wait is told by either way.
            PermissionPurpose.SIGN_IN_LEG -> pendingSignInStart?.let { (baseUrl, instance) ->
                pendingSignInStart = null
                runSignIn(baseUrl, instance)
            }
        }
    }

    /** The Activity has handed the request to the system dialog; the pending slot is consumed. */
    fun onPermissionRequestDispatched() {
        _permissionsToRequest.value = null
    }

    // endregion

    // region step 3: wifi form

    // Each of these retires `storeNotice` and `qrNotice`: the first confirmed that the form held what the phone
    // keeps, the second that it still holds what a scanned code carried, and an edit is precisely either match
    // breaking.

    fun onSsidChanged(ssid: String) =
        _state.update { it.copy(ssid = ssid, formError = null, storeNotice = null, qrNotice = null) }

    /** Which network this run joins. The two forms keep their own answers, so switching back and forth loses nothing. */
    fun onNetworkTypeChanged(type: NetworkType) = _state.update {
        it.copy(networkType = type, formError = null, storeNotice = null, qrNotice = null)
    }

    /**
     * The Thread dataset field, as it is typed. The text is parsed on every change so the summary under the field
     * is the dataset the run would actually send, and a refusal is shown beside the field rather than held for the
     * submit press: a dataset that does not parse is one the person can fix now, from the border router's own
     * output, without spending a run to find out. An empty field is a nothing to parse, not a wrong one, so it
     * clears both the dataset and the reason.
     */
    fun onThreadDatasetChanged(text: String) = _state.update { state ->
        if (text.isBlank()) {
            state.copy(threadDatasetInput = text, threadDataset = null, threadDatasetError = null, formError = null)
        } else {
            try {
                val dataset = ThreadDatasetInput.parse(text)
                state.copy(threadDatasetInput = text, threadDataset = dataset, threadDatasetError = null, formError = null)
            } catch (e: ThreadDatasetException) {
                state.copy(threadDatasetInput = text, threadDataset = null, threadDatasetError = e.message, formError = null)
            }
        }
    }

    fun onPassphraseChanged(passphrase: String) = _state.update {
        it.copy(passphrase = passphrase, formError = null, storeNotice = null, qrNotice = null)
    }

    fun onSecurityChanged(security: WifiSecurityType) = _state.update {
        it.copy(
            security = security,
            passphrase = if (security == WifiSecurityType.OPEN) "" else it.passphrase,
            storeNotice = null,
            qrNotice = null,
        )
    }

    fun onHiddenToggled(hidden: Boolean) = _state.update {
        it.copy(hiddenNetwork = hidden, storeNotice = null, qrNotice = null)
    }

    fun onCountryChanged(country: String) = _state.update {
        it.copy(country = country.uppercase().take(2), formError = null, storeNotice = null)
    }

    /**
     * *Use current network*, onto the run's worksheet. What this phone is connected to is the likeliest answer to the
     * question, but it is not automatically the answer this person is typing: a typed name was entered for a reason —
     * a router across the room, an IoT SSID rather than the one the phone prefers — and the audit found this control
     * replacing it without a trace, which costs a minute of typing and, worse, aims a run at the wrong network with
     * the typed name gone as the only evidence that it was ever meant for another. So a field already holding a
     * different name answers with that name, and the second press is the one that discards it.
     */
    fun useCurrentNetwork() = useCurrentOnto(UseCurrentTarget.RUN_FORM)

    /** The same act onto the settings draft: a different field, the same risk of overwriting what was typed. */
    fun useCurrentNetworkInSettings() = useCurrentOnto(UseCurrentTarget.KEPT_SETTINGS)

    private fun useCurrentOnto(target: UseCurrentTarget) {
        val entry = wifiPrefill.connectedNetwork()
        if (entry == null) {
            // Android will not always give the name out, and that refusal belongs under this control's own field.
            _state.update {
                if (target == UseCurrentTarget.RUN_FORM) it.copy(formError = "SSID_UNDISCLOSED")
                else it.copy(settingsNotice = "SSID_UNDISCLOSED")
            }
            return
        }
        val typed = if (target == UseCurrentTarget.RUN_FORM) _state.value.ssid else _state.value.settingsSsid
        if (typed.isNotBlank() && typed != entry.ssid) {
            _state.update { it.copy(pendingUseCurrent = PendingUseCurrent(target, entry.ssid, typed)) }
            return
        }
        applyUseCurrent(target, entry)
    }

    /** The second press: the network this phone is on is the one the person meant, and the typed name goes. */
    fun confirmUseCurrentNetwork() {
        val pending = _state.value.pendingUseCurrent ?: return
        val entry = wifiPrefill.connectedNetwork() ?: return
        appendLog("network: typed '${pending.typed}' replaced by the network this phone is on, '${pending.current}'", LogKind.INFO)
        applyUseCurrent(pending.target, entry)
    }

    /** *Keep what I typed*: the prompt goes away and the field is left exactly as it stood. */
    fun dismissUseCurrentNetwork() {
        _state.update { it.copy(pendingUseCurrent = null) }
    }

    /**
     * One act, two fields: the run's worksheet and the kept draft are deliberately separate — looking at what is
     * stored must not rewrite a form somebody is typing into — so the press fills the surface that asked and nothing
     * else. A name Android will not disclose is the same refusal on either screen, read through the same helper.
     */
    private fun applyUseCurrent(target: UseCurrentTarget, entry: WifiPrefill.ConnectedNetwork) {
        _state.update {
            if (target == UseCurrentTarget.RUN_FORM) it.copy(
                ssid = entry.ssid,
                hiddenNetwork = false,
                enterpriseSsid = entry.ssid.takeIf { entry.enterprise },
                formError = null,
                storeNotice = null,
                qrNotice = null,
                pendingUseCurrent = null,
            ) else it.copy(
                settingsSsid = entry.ssid,
                settingsHiddenNetwork = false,
                enterpriseSsid = entry.ssid.takeIf { entry.enterprise },
                settingsNotice = null,
                qrNotice = null,
                networkDeclined = false,
                pendingUseCurrent = null,
            )
        }
    }

    fun loadNearbyNetworks(afterAsk: Boolean = false) = loadNearbyNetworksInto(intoSettings = false, afterAsk = afterAsk)

    /**
     * The same helper asked from the settings draft. It is a separate entry point rather than a flag on the other
     * one because the answer this one empties into is a different slot — an empty scan cache is a refusal of the
     * surface that asked, and the run's worksheet has no business carrying one.
     */
    fun loadNearbyNetworksForSettings(afterAsk: Boolean = false) =
        loadNearbyNetworksInto(intoSettings = true, afterAsk = afterAsk)

    /**
     * Whether the Wi-Fi scan's permission ask has already been answered this session. Kept in memory rather than in
     * the store on purpose: a new process may ask once, and a press after that answer is answered by the scan.
     */
    private var wifiScanAskAnswered = false

    /** Whether the notification ask has been made this process. A refused ask is not re-raised for the next press. */
    private var notificationAskMade = false

    /** The sign-in a notification ask interrupted, if any: the answer of that dialog continues exactly this. */
    private var pendingSignInStart: Pair<String, DiscoveredInstance?>? = null

    private fun loadNearbyNetworksInto(intoSettings: Boolean, afterAsk: Boolean) {
        if (afterAsk) wifiScanAskAnswered = true
        // What unlocks a scan read depends on the API level, and from 33 it is two permissions rather than the single
        // one this line used to name — see [app.matterble.scan.wifiScanPermissions]. Asking rather than assuming is the
        // point of the check: a press that walked past a missing grant answers with an empty list, and the row under it
        // then says the room is empty when the phone is holding the names back. Once the ask has been answered, though,
        // the answer is what the press is owed - and the scan itself, refusing, is the honest form of that answer.
        val gate = wifiScanPermissions(Build.VERSION.SDK_INT)
        val gateUnmet = gate.any { it !in grantedPermissions }
        if (!afterAsk && !wifiScanAskAnswered && gateUnmet) {
            // The purpose carries who asked, because the dialog outlives the call and the settle has to hand the
            // list to the surface that wanted it rather than to whichever form was composed first.
            val purpose = if (intoSettings) PermissionPurpose.SETTINGS_WIFI_SCAN else PermissionPurpose.WIFI_SCAN
            _permissionsToRequest.value = gate to purpose
            return
        }
        // The press asks the radio rather than reading the last answer out of it: the scan-result list is a cache, and
        // a phone that has been associated for an hour answers from that hour and not from the room it is standing in.
        // The wait belongs to a worker thread, so the row says it is asking while the radio is busy rather than
        // freezing on a press that has not been answered yet.
        _state.update {
            it.copy(
                nearbyScanning = true,
                // The empty answer this press is about is retired the moment the press asks again, on whichever slot of
                // the two owns it — all four refusals the picker can leave behind, not the one sentence it used to have;
                // everything else the two slots hold is another question's business.
                formError = it.formError?.takeUnless { error -> error in NEARBY_NOTICE_TOKENS },
                settingsNotice = it.settingsNotice?.takeUnless { notice -> notice in NEARBY_NOTICE_TOKENS },
            )
        }
        viewModelScope.launch(Dispatchers.IO) {
            reportNearbyNetworks(wifiPrefill.scanNearbyNetworks(gateUnmet = gateUnmet), intoSettings)
            _state.update { it.copy(nearbyScanning = false) }
        }
    }

    /**
     * Where a scan's answer goes: the slots of whichever surface asked, and the empty answer as a refusal of that
     * surface. Names need no sentence beside them, because the chips are the answer; an empty hand takes the same slot
     * the single refusal used to, with the token now naming which refusal this was instead of leaving the screen to
     * word one sentence that covered every kind of nothing.
     */
    private fun reportNearbyNetworks(listing: WifiPrefill.Listing, intoSettings: Boolean) {
        val notice = if (listing.networks.isEmpty()) listing.reason.noticeToken else null
        _state.update {
            it.copy(
                nearbyNetworks = listing.networks,
                formError = if (intoSettings) it.formError else notice,
                settingsNotice = if (intoSettings) notice else it.settingsNotice,
            )
        }
    }

    fun chooseNetwork(entry: WifiPrefill.NetworkEntry) {
        _state.update {
            it.copy(
                ssid = entry.ssid,
                security = entry.security,
                hiddenNetwork = false,
                // The name changes, not the credential: a password already typed here survives picking a
                // different network by name, because the scan result says nothing about what the user holds.
                passphrase = if (entry.security == WifiSecurityType.OPEN) "" else it.passphrase,
                enterpriseSsid = entry.ssid.takeIf { entry.enterprise },
                storeNotice = null,
                // The name and the security come off the beacon, so they replace a scanned pair wholesale; the
                // password is another matter, which is why it survives the pick below.
                qrNotice = null,
            )
        }
    }

    /** A name picked from the scan, onto the settings draft, with the same rule the form applies about the password. */
    fun chooseNetworkForSettings(entry: WifiPrefill.NetworkEntry) {
        _state.update {
            it.copy(
                settingsSsid = entry.ssid,
                settingsSecurity = entry.security,
                settingsHiddenNetwork = false,
                settingsPassphrase = if (entry.security == WifiSecurityType.OPEN) "" else it.settingsPassphrase,
                enterpriseSsid = entry.ssid.takeIf { entry.enterprise },
                settingsNotice = null,
                qrNotice = null,
                networkDeclined = false,
            )
        }
    }

    /**
     * Fills the network fields from the set this phone keeps. The file is read on the way in rather than answered
     * from the mirrored copy, so a store emptied behind the app — storage cleared under Settings — reports empty
     * instead of loading a value that is gone. Country code and device location keep what the form holds: they
     * describe the device, not the network, and are not part of what is kept.
     */
    fun loadStoredCredentials() {
        val stored = credentialStore.read()
        _state.update {
            if (stored == null) it.copy(storedCredential = null, storeNotice = "STORE_EMPTY")
            else it.copy(
                ssid = stored.ssid,
                passphrase = stored.passphrase,
                security = stored.security,
                hiddenNetwork = stored.hiddenNetwork,
                formError = null,
                storeNotice = "LOADED",
                qrNotice = null,
            )
        }
    }

    /**
     * Keeps the form's contents as this phone's default, overwriting whatever was kept. The name and the password
     * are held to the same rules a run applies (`isValidSsid`, and the lengths §11.9.7.3 admits), so the store
     * never holds a credential the device could not read — cheaper to refuse here than after the pairing code has
     * been spent. A merely blank password is accepted: a network whose key is not to hand is a real thing to keep,
     * and the run still refuses to send it until one is typed.
     */
    fun saveFormCredentials() {
        val snapshot = _state.value
        val credential = credentialFromForm(
            ssid = snapshot.ssid,
            passphrase = snapshot.passphrase,
            security = snapshot.security,
            hiddenNetwork = snapshot.hiddenNetwork,
        )
        if (!isValidSsid(credential.ssid)) {
            _state.update { it.copy(storeNotice = "STORE_NAME_MISSING") }
            return
        }
        if (!isUsableCredentialLength(credential.passphrase)) {
            _state.update { it.copy(storeNotice = "STORE_PASSPHRASE_LENGTH") }
            return
        }
        // The previous name changes only the wording. Overwriting the network this phone had kept is worth saying
        // out loud, because "Saved" on its own reads like an addition to a list.
        val replaced = credentialStore.read()?.ssid?.takeIf { it != credential.ssid }
        credentialStore.write(credential)
        _state.update {
            it.copy(
                storedCredential = credential,
                formError = null,
                storeNotice = if (replaced == null) "SAVED" else "REPLACED",
            )
        }
    }

    // endregion

    // region step 4: provisioning

    /**
     * Last line of defence: a link failure that escapes the run — GATT callbacks and the link's pumps can
     * each lose a race with teardown — has to land in the trail rather than in Android's default
     * handler, which kills the process mid-provisioning.
     */
    private val runFailureHandler = CoroutineExceptionHandler { _, error -> failRun(readable(error)) }

    /** One run's failure, in the two places it has to appear: the trail, and the card on the screen. */
    private fun failRun(reason: String) {
        appendLog(reason, LogKind.ERROR)
        _state.update { it.copy(provisioning = false, error = reason) }
    }

    fun startProvisioning() {
        val snapshot = _state.value
        val advertisement = snapshot.selected ?: return
        val payload = snapshot.payload ?: return
        if (snapshot.networkType == NetworkType.THREAD) {
            // The field parses on every change, so a null dataset here is empty or refused text; the reason,
            // when there is one, is already beside the field, and the submit press only has to say the run
            // cannot start without it.
            if (snapshot.threadDataset == null) {
                _state.update { it.copy(formError = "THREAD_DATASET_MISSING") }
                return
            }
        } else {
            val ssid = snapshot.ssid.trim()
            if (!isValidSsid(ssid)) {
                _state.update { it.copy(formError = "SSID_MISSING") }
                return
            }
            if (snapshot.security != WifiSecurityType.OPEN && snapshot.passphrase.isBlank()) {
                _state.update { it.copy(formError = "PASSPHRASE_MISSING") }
                return
            }
            // §11.9.7.3 admits only certain credential lengths; a 7-character or 65-character password is a
            // device-side refusal this app can predict before it sends anything.
            if (!isUsableCredentialLength(snapshot.passphrase)) {
                _state.update { it.copy(formError = "PASSPHRASE_LENGTH") }
                return
            }
        }
        if (!isValidCountryCode(snapshot.country)) {
            _state.update { it.copy(formError = "COUNTRY_INVALID") }
            return
        }
        provisionJob?.cancel()
        // What this run is about, taken here and handed to the row writer at its end, so the row can name the
        // device even if the run learns nothing else about it: the advertisement is every run's one identity.
        val context = RunContext.of(snapshot)
        _state.update {
            it.droppedRunAnswers().copy(
                step = UiStep.PROGRESS,
                // A run that starts while another tab is open has to become visible on the tab that shows it.
                tab = MainTab.COMMISSIONING,
                provisioning = true,
                // The steps this run intends to walk, planned from what the screen was set to: a give-up run has no
                // commit in it to count towards the total the progress figure is stated against, and the two hand-off
                // steps are only owed by a run that intends a hand-off: its own answer if it gave one, and otherwise
                // whether this phone holds what a hand-off needs — a hand-off is fired over the socket now, so an
                // address with no credential behind it has no door to walk through. Which is read here, at the moment
                // the run starts, and not at the finish line.
                progress = RunProgress.starting(
                    commitPlanned = snapshot.completeCommissioning && !snapshot.expireFailsafeNow,
                    handoffPlanned = snapshot.handsOffWhenFinished,
                ),
                error = null,
                success = null,
            )
        }
        appendLog("connecting to ${advertisement.address}", LogKind.INFO)
        val request = provisionRequestOf(snapshot, payload.passcode, phoneWifiAddress())
        // The kept-alive link is handed back before this run takes one of its own. Two GATT clients on one LE peer
        // share a single ACL connection, and a keep-alive still open when the run connects is a second client on the
        // link the run is about to discover services and handshake over — the state in which an ATT exchange gets an
        // 0x133 rather than an answer.
        keepAlive?.release()
        stoppedByOperator = false
        provisionJob = viewModelScope.launch(runFailureHandler) {
            // Not `runCatching`, which also catches the cancellation a replaced run dies by and reports it as a
            // failure: pressing *Retry* on a card, or launching a run over one still being cancelled, used to put
            // `CancellationException` on the new run's progress card and write a history row for a run that never
            // ended. A cancellation is therefore rethrown, and read for who caused it on the way out.
            val outcome: Result<MatterProvisioner.Result> = try {
                Result.success(withContext(Dispatchers.Default) { provisionOverBle(request, advertisement) })
            } catch (throwable: Throwable) {
                if (throwable !is CancellationException) Result.failure(throwable)
                else if (stoppedByOperator) {
                    // The *Stop* press is an ending, so it is a row — in the person's own words and not a class name.
                    recordRunInHistory(context, OUTCOME_CODE_STOPPED, "stopped on this phone", result = null)
                    throw throwable
                } else throw throwable
            }
            outcome.fold(
                onSuccess = { result ->
                    reportRunOutcome(result)
                    // The hand-off is part of the run whenever the settings planned it: the screen stays on progress
                    // while the record goes out, the server is asked to take the device, and the device is asked
                    // whether the second administrator that take promises has arrived.
                    val handoff = if (CommissioningStep.HANDING_OFF in _state.value.progress?.planned.orEmpty()) {
                        withRunWakeLock { runHandoffLeg(fabricKeptBy(result)) }
                    } else {
                        null
                    }
                    _state.update {
                        it.copy(
                            provisioning = false,
                            // The run does not move: an ending is what this screen reports, not somewhere else to go.
                            // The figure reaches its end here and nowhere else: the run finishing is the only moment
                            // its last planned step is behind it rather than under way.
                            progress = it.progress?.finishing(),
                            success = SuccessInfo(
                                networkName = result.networkName,
                                joinConfirmed = result.joinConfirmed,
                                completedCommissioning = result.completedCommissioning,
                                deviceSawNetworks = result.scannedNetworks.size,
                                storedNetworks = result.storedNetworks.size,
                                deviceAddresses = result.deviceAddresses,
                                reachableAddress = result.reachableAddress,
                                failSafeSecondsHeld = result.failSafeSecondsHeld,
                                failSafeCloseAccepted = result.failSafeCloseAccepted,
                                deviceFabricCount = result.deviceFabricCount,
                                // Only what the run itself installed, never the store's newest record: a run that
                                // installs nothing must not vouch for the most recent record of one that did.
                                installedFabricId = result.fabric?.fabricId,
                                networkPort = result.networkPort,
                            ),
                        )
                    }
                    // The leg's answer is the run's last word on the hand-off, and the finish screen quotes that: a
                    // post the server swallowed and a socket that then timed out is one outcome, not two.
                    handoff?.let { answer ->
                        _state.update { it.copy(handoffNotice = answer.first, handoffDetail = answer.second) }
                    }

                    // The run has ended, which is when it becomes a row: named by the state the finish screen went to,
                    // in the same words, so the two cannot tell different stories about one device. The fabric the row
                    // names is the one this run minted, which the hand-off giving it back does not take away.
                    recordRunInHistory(
                        context,
                        _state.value.finishState.name,
                        // The stage sentence is where a run stopped, so a run that went on to hand the device over and
                        // give its own fabric back would otherwise carry an instruction it already obeyed. What the
                        // server and the device said about that is the row's hand-off fields, printed beside it.
                        result.stoppedAt.describe().takeUnless { _state.value.finishState == FinishState.CLEANED_UP },
                        result,
                        handoff,
                    )
                },
                onFailure = { throwable ->
                    val reason = readable(throwable)
                    failRun(reason)
                    // A run that threw never reached a state to be named by, so it is recorded by its failure; the row
                    // and the screen agree on that too.
                    recordRunInHistory(context, "FAILED", reason, result = null)
                },
            )
        }
    }

    @SuppressLint("MissingPermission") // BLUETOOTH_CONNECT was granted before the device could be picked.
    private suspend fun provisionOverBle(
        request: MatterProvisioner.Request,
        advertised: MatterAdvertisement,
    ): MatterProvisioner.Result {
        val context: Context = getApplication()
        val device = context.getSystemService(BluetoothManager::class.java)
            ?.adapter
            ?.getRemoteDevice(advertised.address)
            ?: throw IllegalStateException("Bluetooth adapter gone")
        val provisionerLink = GattBtpLink(context, device, onLinkLog = { appendLog(it, LogKind.INFO) })
        link = provisionerLink
        // The run holds the CPU: a phone whose screen has timed out revokes a backgrounded app's network, and a
        // commit that never left the phone looks exactly like a device that refused it.
        val wakeLock = acquireRunWakeLock(context)
        return try {
            MatterProvisioner(
                link = provisionerLink,
                onProgress = { event -> onProvisionEvent(event) },
                // The operational leg goes out over the network rather than back over Bluetooth: the address the
                // device reported at step 13 is the one the next commissioner will use too, and a hand-off whose own
                // commit could not reach that address is a hand-off worth warning about. The port probe below is
                // what records whether this phone had the route this factory assumes.
                operationalLink = { address, port ->
                    UdpMatterLink(address, port, onLog = { appendLog(it, LogKind.INFO) })
                },
                // The phone can ask the one question that decides whether the next commissioner will reach the
                // device over the network or over Bluetooth, but only from its own vantage - so the trail carries
                // the address it asked from, because a phone on another subnet can be silenced by the router.
                portProbe = { address, port ->
                    onProvisionEvent(
                        ProvisionEvent.Trace(
                            "asking $address:$port from this phone at " +
                                "${phoneWifiAddress() ?: "an address it did not report"}, which says what this " +
                                "phone reaches and not what the next commissioner will",
                        ),
                    )
                    probeMatterPort(address, port)
                },
            )
                .provision(request, advertised)
        } finally {
            runCatching { provisionerLink.close("run finished") }
            runCatching { wakeLock.release() }
            link = null
        }
    }

    /**
     * Keeps the CPU running for the length of a commissioning attempt. The device keeps the network it was just
     * given only while the fail-safe is armed, and Android revokes a backgrounded app's network once the screen has
     * been off long enough: a run that paused on a cosmetic step with the screen dark came back to `sendto`
     * answering `EPERM`, which is the phone taking the socket away and not the device refusing the commit. The
     * timeout is a ceiling against a coroutine that dies before its release, well past any step the run can take.
     */
    private fun acquireRunWakeLock(context: Context): PowerManager.WakeLock =
        context.getSystemService(PowerManager::class.java)
            .newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "matterble:commissioning")
            .apply {
                setReferenceCounted(false)
                acquire(RUN_WAKE_LOCK_CEILING_MS)
            }

    /**
     * A step that has to outlive the screen: the same lock, tag and ceiling a commissioning run holds, for the same
     * reason stated above — the hand-off leg waits on a commissioning attempt another machine is running over this
     * phone's network, and a phone that suspends partway through reads back as a server that never answered.
     */
    private suspend fun <T> withRunWakeLock(block: suspend () -> T): T {
        val lock = acquireRunWakeLock(getApplication())
        try {
            return block()
        } finally {
            runCatching { lock.release() }
        }
    }

    private fun onProvisionEvent(event: ProvisionEvent) {
        val kind = when (event) {
            is ProvisionEvent.Warning, is ProvisionEvent.LinkDroppedWhileJoining -> LogKind.WARN
            is ProvisionEvent.FailSafeExpired -> if (event.accepted) LogKind.INFO else LogKind.WARN
            is ProvisionEvent.Trace -> LogKind.INFO
            else -> LogKind.INFO
        }
        appendLog(event.describe(), kind)
        // The same event names the step the progress screen states. Details are not steps and [stepOf] says which
        // are which; the run's own words stay in the trail either way.
        stepOf(event)?.let { step ->
            _state.update { state -> state.progress?.let { state.copy(progress = it.entering(step)) } ?: state }
        }
    }

    /**
     * *Stop*: this phone's work on the run is abandoned and the network form stays exactly as it was typed, because a
     * stop is usually the person deciding the credential was wrong rather than the radio or the device failing. The
     * run dies as cancelled and says so to the history as its own ending, which is what [stoppedByOperator] records
     * before the cancellation — a run nobody stopped is a run that was replaced, and that one writes no row at all.
     */
    fun cancelProvisioning() {
        stoppedByOperator = true
        provisionJob?.cancel()
        provisionJob = null
        viewModelScope.launch { link?.close("cancelled by user") }
        _state.update { it.droppedRunAnswers().copy(provisioning = false, step = UiStep.WIFI) }
        appendLog("provisioning cancelled", LogKind.INFO)
    }

    /**
     * The failure was about the network, so the next control is the network form: the SSID and the passphrase stay
     * exactly as they were typed, ready to be corrected. *Retry* would send the same credential again — the audit
     * watched a run fail on a wrong passphrase, be retried, and fail on it again with nothing in between pointing at
     * the field — so the card that carries a network-step failure has to carry the way back to that field too.
     */
    fun editNetworkFromProgress() {
        provisionJob?.cancel()
        _state.update {
            it.droppedRunAnswers().copy(
                step = UiStep.WIFI,
                provisioning = false,
            )
        }
    }

    /**
     * *Back to the scan list* from a failed run. This leaves the device flow rather than correcting it, so the code and
     * the network the run was given go with it: the next device gets an empty field rather than the previous device's
     * pairing code, and an empty network form rather than a credential somebody may have been about to correct on the
     * card they just left — where *Change the network* is the press that keeps it.
     */
    fun backToScanFromProgress() {
        provisionJob?.cancel()
        _state.update { it.retiredDeviceFlow().copy(tab = MainTab.COMMISSIONING) }
        startScan()
    }

    // endregion

    // region the ending's switches and re-runs

    /**
     * Whether the next run sends `CommissioningComplete`. This is the design's default path and the finish screen
     * no longer offers it; drive mode's `--ez complete false` still does, which is the Stage-A-only diagnostic
     * README §"Usage" keeps for a device whose commit path is the thing under test.
     */
    fun toggleCompleteCommissioning(send: Boolean) {
        _state.update { it.copy(completeCommissioning = send) }
    }

    /** The give-up for a failure inside Stage A: asks the next run to end the device's commissioning transaction at
     *  its own end instead of leaving it armed. Expiring it hands the device back to whoever presses a pairing
     *  button next, which is why leaving it armed is the hand-off and this switch is the give-up (§11.9.8.3). After
     *  a commit the transaction is already closed, so the finish screen shows this only where it still means
     *  something.
     */
    fun toggleExpireFailsafeNow(expire: Boolean) {
        _state.update { it.copy(expireFailsafeNow = expire) }
    }

    /** Whether the next run commits over the commissioning session when the operational handshake refuses it —
     *  the bench escape for a firmware that does not care which session the fabric-scoped command arrives on.
     *  Meaningful only on a run that plans a commit, so the give-up switch outranks it. */
    fun toggleTolerateNoCase(tolerate: Boolean) {
        _state.update { it.copy(tolerateNoCase = tolerate) }
    }

    /** Whether the next run re-offers the CASE destination identifier derived a different way on each attempt after
     *  a refusal, which is the question that tells a wrongly-hashed digest input from an unreadable key. Same answer
     *  as above about the give-up. */
    fun toggleProbeCaseVariants(probe: Boolean) {
        _state.update { it.copy(probeCaseVariants = probe) }
    }

    /** Which regulatory location the next run declares, from the form's indoor/outdoor choice. */
    fun onLocationChanged(location: Int) {
        _state.update { it.copy(location = location) }
    }

    /**
     * What one run's answers are, retired: its failure card, its hand-off, its store and wire notices, and the counts
     * those answers were taken from. Every exit from a run applies this — including leaving a failed run, which is what
     * the failure card is standing on — because those answers belong to a device that is somebody else's problem now,
     * and a card that survives the press that walked away from the run it reports reappears beside the next run's
     * progress ring. The diagnostic options, the kept fabrics and, on the paths that go back to the form to correct
     * something, the network form itself are deliberately not in it.
     */
    @VisibleForTesting(otherwise = VisibleForTesting.PRIVATE)
    internal fun UiState.droppedRunAnswers(): UiState = copy(
        error = null,
        progress = null,
        handoff = null,
        handoffError = null,
        takeNotice = null,
        fabricNotice = null,
        fabricDetail = null,
        removalNotice = null,
        removalRows = emptyList(),
        removalConfirmOwed = false,
        windowNotice = null,
        removedFabricHex = null,
        fabricsOnDevice = null,
    )

    /**
     * What a device flow's answers are, retired: everything [droppedRunAnswers] takes, plus the pairing code and what
     * it parsed to, the answer about whether that code walks to the network form or past it, the network the run was
     * given, and every notice either field produced.
     *
     * The two retirements are separate because they answer different questions. A run's outcome belongs to a device
     * somebody else owns now; a pairing code belongs to the device that was selected, and a selected device that is
     * gone leaves the code it was commissioned with holding a box it has no claim on. That is the failure this takes
     * away: a second device picked from the scan list and submitted with the first device's code still in the field
     * spends a PASE handshake on a verifier the new device never issued, which reads as a broken device and not as a
     * stale field. The network form goes with it for the same reason — it is the credential this run sent, and a run
     * that has finished took it away with it. What survives is the phone's answer rather than this run's: the kept
     * credential, the kept server, the fabrics, and the diagnostic switches, whose whole purpose is the bench loop
     * that re-runs one device with one option changed.
     */
    @VisibleForTesting(otherwise = VisibleForTesting.PRIVATE)
    internal fun UiState.retiredDeviceFlow(): UiState = droppedRunAnswers().copy(
        step = UiStep.SCANNING,
        provisioning = false,
        selected = null,
        success = null,
        setupCodeRaw = "",
        setupCodeError = null,
        setupCodeDisagreement = null,
        payload = null,
        customizeCommissioning = true,
        commissioningSettingsMissing = false,
        keptDeviceCode = null,
        qrScanning = null,
        qrNotice = null,
        ssid = "",
        passphrase = "",
        security = WifiSecurityType.WPA,
        hiddenNetwork = false,
        country = defaultCountry(Locale.getDefault().country),
        formError = null,
        storeNotice = null,
        nearbyNetworks = emptyList(),
        enterpriseSsid = null,
        pendingUseCurrent = null,
    )

    /**
     * *Leave the ending*: back to the scan list, scanning, with this run's answers and this device's flow both
     * retired and the kept fabrics left alone — a second device is a second fabric, and the records for the first are
     * what Stage C will need later. This is also what *Forget this device* does when there was nothing of ours to
     * forget, which is why the scan starts here rather than at a caller.
     *
     * The diagnostic options survive, on purpose: the bench loop they exist for is "run that again with
     * `tolerate_no_case`", and an exit that resets them sends the loop back through drive mode. The pairing code and
     * the network form do not survive, because a run-through that finished took its credential with it — and a person
     * commissioning a second device on the same SSID is one press from *Load saved*, *Use current network* or a scan of
     * the router's own code, all of which fill the field more reliably than whatever is in it now.
     */
    fun provisionAnotherDevice() {
        stopClock()
        _state.update { it.retiredDeviceFlow().copy(tab = MainTab.COMMISSIONING) }
        startScan()
    }

    // endregion

    // region step 5b: the fabric this run left behind — its record, and Stage C

    /**
     * The run trail, opened to drive mode: a scripted run has to leave the answers a human would have read off the
     * screen in logcat instead, and the finish screen renders the notices these same methods set.
     */
    fun trail(text: String, kind: LogKind = LogKind.INFO) = appendLog(text, kind)

    /**
     * Re-reads the kept fabrics into the state: once at construction, and after every change. Mirrored rather than
     * read on draw for the reason the Wi-Fi form mirrors its credential — a redraw should not be the thing that
     * discovers the store was cleared behind the app.
     */
    private fun refreshFabrics() {
        val inventory = fabricStore.inventory()
        _state.update { it.copy(fabrics = inventory.fabrics, unreadableFabrics = inventory.unreadable) }
    }

    /**
     * Names where the run stopped, in the trail the user reads, and takes in what it left behind. The row is
     * the protocol's own [app.matterble.protocol.commission.RunStop], quoted rather than paraphrased, since
     * that table is what the user has to act on. The fabric and the hand-off record are both optional: a
     * device that publishes no window command commits and hands off nothing, and a run that dies before the
     * commit keeps nothing.
     */
    private fun reportRunOutcome(result: MatterProvisioner.Result) {
        result.fabric?.let(::keepFabric)
        result.handoff?.toJson()?.let(::parseHandoffRecord)
        refreshFabrics()
        appendLog("this run stopped here: ${result.stoppedAt.describe()}", LogKind.INFO)
        result.handoff?.let { appendLog("hand-off it produced: ${it.describe()}", LogKind.INFO) }
        val kept = fabricKeptBy(result)
        if (result.completedCommissioning && kept == null) {
            appendLog(
                "committed: the device is operational, and this run handed this phone no fabric to keep, so " +
                    "Stage C has nothing to remove from here (README's row: after the commit, before the " +
                    "window opened). Clearing storage later costs nothing, because nothing was kept to lose.",
                LogKind.WARN,
            )
        }
        if (result.completedCommissioning && kept != null) {
            appendLog(
                "this run left ${kept.fabricIdHex} on this phone; Stage C removes it from the run's screen",
                LogKind.INFO,
            )
        }
    }

    /**
     * The stored record for the fabric this run minted, and nothing when the run minted none: the store's newest record
     * belongs to whatever run wrote it, and a hand-off leg that acted on it handed over somebody else's device.
     */
    private fun fabricKeptBy(result: MatterProvisioner.Result): StoredFabric? =
        result.fabric?.let { made -> fabricStore.list().firstOrNull { it.fabricId == made.fabricId } }

    /**
     * Keeps a fabric's record in [FabricStore]. Everything later — a re-opened window, a removal after a reboot, a
     * week of the device being off — depends on this having happened, and its not happening is what README
     * §"Known limits" calls an orphaned fabric.
     */
    fun keepFabric(material: FabricMaterial) {
        val entry = fabricStore.save(material)
        refreshFabrics()
        _state.update { it.copy(fabricNotice = "FABRIC_KEPT", fabricDetail = entry.fabricIdHex) }
        appendLog(
            "kept fabric ${entry.fabricIdHex}" +
                (entry.deviceFabricIndex?.let { ", named index $it on the device" } ?: ", with no index recorded") +
                ": clearing this app's storage orphans it until the device is factory-reset",
            LogKind.INFO,
        )
    }

    /**
     * Parses a hand-off record and puts it on the finish screen, printed in full. A record that will not parse is
     * reported as a text problem and not as a failed run: the run's own outcome stands, and the trail quotes the
     * scanner's words.
     */
    fun parseHandoffRecord(text: String) {
        val record = try {
            HandoffRecordView.parse(text)
        } catch (e: JsonParseException) {
            val reason = e.message ?: "the hand-off record did not parse"
            _state.update { it.copy(handoff = null, handoffError = reason) }
            appendLog(reason, LogKind.ERROR)
            return
        }
        _state.update { it.copy(handoff = record, handoffError = null, fabricNotice = null, fabricDetail = null) }
        appendLog("hand-off record read: " + record.windowLine(_state.value.nowEpochSeconds), LogKind.INFO)
        record.address?.let {
            appendLog(
                "the second commissioner has to be pointed at $it" + (record.port?.let { p -> ":$p" } ?: ""),
                LogKind.INFO,
            )
        } ?: appendLog(
            "the record carries no address, so the second commissioner has to discover the device and hope " +
                "multicast crosses your router",
            LogKind.WARN,
        )
    }

    /** The copy control's own report: what left the phone is the record, as one blob, verifier aside. */
    fun handoffCopied() {
        _state.update { it.copy(fabricNotice = "HANDOFF_COPIED", fabricDetail = null) }
        appendLog("hand-off record copied as one blob", LogKind.INFO)
    }

    /**
     * The copy press under the sticker answers with the form that reached the clipboard, because the two forms are
     * not interchangeable to whoever receives them: the scannable payload carries the vendor and product the manual
     * digits cannot express, and the digits are what a commissioner with no camera has to work from.
     */
    fun pairingCodeCopied(scannable: Boolean) {
        val code = if (scannable) "PAIRING_COPIED" else "MANUAL_COPIED"
        _state.update { it.copy(fabricNotice = code, fabricDetail = null) }
        appendLog(
            if (scannable) "pairing code copied as scannable text" else "pairing code copied as manual digits",
            LogKind.INFO,
        )
    }
    /**
     * What *Copy every address* handed over, answered in the one place a copy is answered. The system draws its own
     * clipboard chip, but a chip that fades over a screen the reader has already looked away from leaves the press
     * indistinguishable from a press that found nothing to copy — and this list can legitimately be empty.
     */
    fun addressesCopied(count: Int) {
        _state.update {
            it.copy(fabricNotice = if (count > 0) "ADDRESSES_COPIED" else "ADDRESSES_NONE", fabricDetail = null)
        }
        appendLog("copied $count reachable address(es) this run was told about", LogKind.INFO)
    }

    /**
     * *Stop claiming this one*, pressed on one row of a removal receipt. The wire has already answered about this
     * fabric and will answer the same way again, so what is left to fix is this phone's own list — and dropping the
     * claim here is the only press that keeps the rest of the run's record, the pairing code included, which
     * *Forget this device* cannot promise.
     */
    fun forgetClaimedFabric(fabricHex: String) {
        val record = _state.value.fabrics.firstOrNull { unsignedHex(it.fabricId) == fabricHex } ?: return
        forgetFabric(record.fabricId, acceptOrphan = true)
        // The receipt keeps the row it earned — the device's answer is history, not state — but a row this phone has
        // stopped claiming cannot go on being offered as a thing still to do, so it leaves the table with the claim.
        _state.update { state ->
            state.copy(
                removalRows = state.removalRows.filterNot { it.fabricHex == fabricHex },
                fabricNotice = "FABRIC_CLAIM_DROPPED",
                fabricDetail = fabricHex,
            )
        }
        appendLog("this phone stopped claiming $fabricHex; the device keeps whatever keys it still holds", LogKind.WARN)
    }

    /**
     * The save-image control's answer: a file landing in shared storage is a fact about the phone, not about the
     * device, so it is reported as its own outcome and quoted with the name the media store was given — the one thing
     * the user can go look for.
     */
    fun pairingCodeSaved(detail: String, ok: Boolean) {
        _state.update {
            it.copy(
                pairingSaving = false,
                fabricNotice = if (ok) "PAIRING_SAVED" else "PAIRING_SAVE_FAILED",
                fabricDetail = detail,
            )
        }
        appendLog("pairing code image written as $detail", if (ok) LogKind.INFO else LogKind.WARN)
    }

    /** The second press for a record naming a fabric id this phone already holds; the store will not overwrite silently. */
    fun replaceImportedFabric(text: String) {
        importFabricRecord(text, replace = true)
    }

    /**
     * *Forget this device*: drop this phone's claim, whatever the device says. The press that can cost the user
     * something is the one that abandons a fabric the device still holds keys to — this record was the only handle
     * that fabric had — so that case asks first, and asks with the index the device reports rather than the id this
     * phone invented, because the index is what a factory reset has to be aimed at.
     */
    fun forgetFabric(fabricId: Long, acceptOrphan: Boolean = false) {
        val intent = if (acceptOrphan) FabricDeletionIntent.ABANDONED else null
        when (val outcome = fabricStore.delete(fabricId, intent)) {
            is FabricDeletion.NeedsAbandonment -> {
                _state.update {
                    it.copy(
                        forgetConfirmOwed = fabricId,
                        fabricNotice = "FORGET_NEEDS_ABANDONMENT",
                        fabricDetail = outcome.entry.deviceFabricIndex?.toString(),
                    )
                }
                appendLog(
                    "fabric ${outcome.entry.fabricIdHex} is still on the device at index " +
                        "${outcome.entry.deviceFabricIndex}: forgetting it here leaves that fabric until the device " +
                        "is factory-reset",
                    LogKind.WARN,
                )
            }

            is FabricDeletion.Deleted -> {
                refreshFabrics()
                _state.update {
                    it.copy(
                        forgetConfirmOwed = null,
                        fabricNotice = if (outcome.leftOnDevice) "FORGET_ABANDONED" else "FORGET_CLEAN",
                        fabricDetail = unsignedHex(fabricId),
                    )
                }
                appendLog(
                    if (outcome.leftOnDevice) {
                        "forgot ${unsignedHex(fabricId)}: the fabric stays on the device until it is factory-reset"
                    } else {
                        "forgot ${unsignedHex(fabricId)}, which the device no longer had"
                    },
                    LogKind.INFO,
                )
            }

            is FabricDeletion.Absent -> {
                refreshFabrics()
                _state.update {
                    it.copy(forgetConfirmOwed = null, fabricNotice = "FABRIC_ABSENT", fabricDetail = null)
                }
            }
        }
    }

    /** The dialog's *Forget it anyway*: the user accepts a fabric the device still holds keys to. */
    fun confirmForgetAbandonment() {
        val fabricId = _state.value.forgetConfirmOwed ?: return
        _state.update { it.copy(forgetConfirmOwed = null) }
        forgetFabric(fabricId, acceptOrphan = true)
    }

    fun dismissForgetConfirmation() {
        _state.update { it.copy(forgetConfirmOwed = null, fabricNotice = null, fabricDetail = null) }
    }

    /**
     * Retires one answer by code. The code has to be the thing that is dismissed: the same string is what `strings.xml`
     * picks the sentence with, so a press that hid something else would leave the screen with a stale line whose code
     * nobody recognises. Codes land in one of three slots, and all three are asked.
     */
    fun dismiss(code: String) {
        _state.update {
            it.copy(
                removalNotice = it.removalNotice?.takeUnless { notice -> notice.code == code },
                windowNotice = it.windowNotice?.takeUnless { notice -> notice.code == code },
                fabricNotice = it.fabricNotice?.takeUnless { held -> held == code },
                takeNotice = it.takeNotice?.takeUnless { notice -> notice.code == code },
            )
        }
    }

    /** Opening the raw fields is always allowed; closing them is what a stuck text field has to be cleared around. */
    fun openDiagnostics() {
        _state.update { it.copy(showDiagnostics = true) }
    }

    fun closeDiagnostics() {
        _state.update { it.copy(showDiagnostics = false) }
    }

    /**
     * The pairing code as a PNG in the shared Downloads collection, which is where a bench image belongs: the point of
     * rendering a code on a phone screen is to hand it to somebody else, and a screenshot of a scrolling screen comes
     * with half of the next row in it. The filename carries the address the record points at rather than this phone's
     * clock, because two runs on one bench differ by device and the picture has to say which.
     *
     * [onSaved] carries the verdict as well as the words, so the answer the screen shows is decided here rather
     * than guessed at from the wording.
     */
    fun savePairingCode(record: HandoffRecordView, onSaved: (String, Boolean) -> Unit) {
        val qrText = record.qrCode
        if (qrText == null) {
            onSaved("the record carried no scannable code", false)
            return
        }
        // The press is spoken for from here to the answer: writing the file is a round trip through the media store
        // and a second press while it runs would write a second picture under a second name.
        _state.update { it.copy(pairingSaving = true, settingsNotice = null) }
        val name = "matter-pairing-${(record.address ?: "unknown").map { c ->
            if (c.isLetterOrDigit()) c else '-'
        }}.png"
        viewModelScope.launch(Dispatchers.IO) {
            val values = ContentValues().apply {
                put(MediaStore.Images.Media.DISPLAY_NAME, name)
                put(MediaStore.Images.Media.MIME_TYPE, "image/png")
                put(MediaStore.Images.Media.RELATIVE_PATH, "Download")
            }
            val resolver = getApplication<Application>().contentResolver
            val uri = resolver.insert(MediaStore.Images.Media.EXTERNAL_CONTENT_URI, values)
            if (uri == null) {
                withContext(Dispatchers.Main) { onSaved("no media store", false) }
                return@launch
            }
            val raster = renderQrPixelsForWidth(
                qrText,
                SAVE_WIDTH_PX,
                android.graphics.Color.BLACK,
                android.graphics.Color.WHITE,
            )
            val written = raster?.let { pixels ->
                resolver.openOutputStream(uri)?.use { stream ->
                    Bitmap.createBitmap(pixels.pixels, pixels.width, pixels.height, Bitmap.Config.ARGB_8888)
                        .compress(Bitmap.CompressFormat.PNG, 0, stream)
                } == true
            } == true
            withContext(Dispatchers.Main) {
                onSaved(if (written) name else "the image did not write", written)
            }
        }
    }

    /**
     * Takes in a fabric record produced elsewhere: the box on the finish screen and drive mode's `fabric_blob` both
     * come through here, and only the caller differs. Whether it duplicates what this phone holds is the store's own
     * check, asked over [FabricStore] rather than asserted. A record naming a fabric id this phone already holds is
     * not overwritten silently; `replace` is the say-so that does it, and drive mode is the caller that gives it.
     */
    fun importFabricRecord(text: String, replace: Boolean = false) {
        when (val outcome = fabricStore.importBlob(text, replace)) {
            is FabricImport.Imported -> {
                refreshFabrics()
                _state.update {
                    it.copy(fabricNotice = "IMPORT_KEPT", fabricDetail = outcome.entry.fabricIdHex)
                }
                appendLog("imported fabric ${outcome.entry.fabricIdHex} from a record", LogKind.INFO)
            }
            is FabricImport.AlreadyHeld -> {
                _state.update { it.copy(fabricNotice = "IMPORT_HELD", fabricDetail = outcome.existing.fabricIdHex) }
                appendLog(
                    "that record is fabric ${outcome.existing.fabricIdHex}, which this phone already holds — " +
                        "replace it only if the incoming record is the fresher one",
                    LogKind.WARN,
                )
            }
            is FabricImport.Refused -> {
                _state.update { it.copy(fabricNotice = "IMPORT_REFUSED", fabricDetail = outcome.reason) }
                appendLog("that is not a fabric record: ${outcome.reason}", LogKind.ERROR)
            }
        }
    }

    /**
     * What the cleanup control is going to do, worked out from the store without touching the wire: how many
     * fabrics, how many devices behind those records, and which of them cannot be removed at all because their run
     * never learnt an index. The button's own words are stated from this, so a press cannot discover a device the
     * label never mentioned.
     */
    private fun fabricBatchPlan(): FabricBatchRemoval.Plan = FabricBatchRemoval.Plan.of(
        FabricBatchRemoval.targetsOf(fabricStore.list().mapNotNull { fabricStore.material(it.fabricId) }),
    )

    /** One record's plan — the batch shape for a single fabric, which is what every removal on the wire is asked for. */
    private fun singleFabricPlan(fabricId: Long, material: FabricMaterial): FabricBatchRemoval.Plan =
        FabricBatchRemoval.Plan.of(listOf(FabricBatchRemoval.Target(fabricId, material)))

    /**
     * *Remove every fabric this phone holds keys to* — the honest meaning of "end this run" once a week of bench
     * work has left a dozen records behind. The unit is the device rather than the record: one operational session
     * per address, every index this phone holds cleared over it, and the fabric that session was opened as removed
     * last so the others can ride it ([FabricBatchRemoval] says why the reference allows that, and what to do with
     * firmware that does not). The count the device gave before and after is the proof, because a `RemoveFabric`
     * that answers by dropping the socket looks exactly like one that was refused.
     */
    fun removeKeptFabrics(acceptUncommission: Boolean = false) =
        runBatch(fabricBatchPlan(), acceptUncommission)

    /**
     * One record, on its own: drive mode's bench leg, which has to be able to remove the single fabric it just
     * minted without clearing records the phone holds for other devices. Implemented as a batch of one so that the
     * wire path, the verdicts and the receipt are the ones the control on the screen uses.
     */
    fun removeFabric(fabricId: Long, acceptLastFabric: Boolean = false) {
        val material = fabricStore.material(fabricId)
        if (material == null) {
            refreshFabrics()
            _state.update { it.copy(removalNotice = WireNotice("FABRIC_ABSENT", null, NoticeSeverity.WARNING)) }
            return
        }
        runBatch(singleFabricPlan(fabricId, material), acceptLastFabric)
    }

    /** Puts a plan on the wire, once, with the screen saying so while it is going. */
    private fun runBatch(plan: FabricBatchRemoval.Plan, acceptUncommission: Boolean) {
        if (_state.value.fabricBusy || _state.value.windowBusy) return
        if (plan.fabricCount == 0) {
            _state.update {
                it.copy(removalNotice = WireNotice("REMOVAL_NOTHING_KEPT", null, NoticeSeverity.NEUTRAL))
            }
            return
        }
        appendLog(
            "Stage C: clearing ${plan.fabricCount} fabric record(s) across ${plan.deviceCount} device(s), " +
                "${plan.removableCount} by index and ${plan.forgetOnlyCount} by forgetting alone",
            LogKind.INFO,
        )
        _state.update {
            it.copy(
                fabricBusy = true,
                removalNotice = null,
                removalRows = emptyList(),
                removalConfirmOwed = false,
            )
        }
        viewModelScope.launch(runFailureHandler) {
            finishBatch(removeBatchOnWire(plan, acceptUncommission))
        }
    }

    /**
     * A plan on the wire, with nothing said about who asked. The screen's control reaches this through [runBatch];
     * the run's own hand-off leg calls it directly, inside its own coroutine, because that leg has to settle the
     * fabric question before the finish screen is allowed to state an outcome.
     */
    private suspend fun removeBatchOnWire(
        plan: FabricBatchRemoval.Plan,
        acceptUncommission: Boolean,
    ): Result<FabricBatchRemoval.Outcome> = runCatching {
        withContext(Dispatchers.Default) {
            FabricBatchRemoval(onProgress = ::onProvisionEvent)
                .remove(plan, acceptLastFabric = acceptUncommission)
        }
    }

    /**
     * What the batch's answers do to this phone: which records go, what the device now counts, and the table the
     * diagnostics shows. A record goes with any verdict that ends this phone's claim on the fabric — removed,
     * already gone, or deliberately abandoned — and stays under a verdict that leaves the claim live, because a
     * device that was merely unreachable this minute is reachable next minute.
     */
    private fun finishBatch(result: Result<FabricBatchRemoval.Outcome>) {
        val outcome = result.getOrNull()
        var lastRemovedHex: String? = null
        outcome?.outcomes?.forEach { record ->
            val intent = when (record.verdict) {
                FabricBatchRemoval.Verdict.REMOVED,
                FabricBatchRemoval.Verdict.ALREADY_GONE,
                -> FabricDeletionIntent.REMOVED
                FabricBatchRemoval.Verdict.FORGOTTEN -> FabricDeletionIntent.ABANDONED
                else -> null
            }
            if (intent != null) {
                fabricStore.delete(record.target.fabricId, intent)
                if (intent == FabricDeletionIntent.REMOVED) lastRemovedHex = unsignedHex(record.target.fabricId)
            }
            appendLog(
                "fabric ${unsignedHex(record.target.fabricId)} at ${record.target.address ?: "no address"}: " +
                    record.verdict.name.lowercase() + (record.detail?.let { " — $it" } ?: ""),
                if (record.verdict in RETAINED_VERDICTS) LogKind.WARN else LogKind.INFO,
            )
        }
        val notice = outcome?.let { removalNoticeOf(it) } ?: removalFailureNotice(
            result.exceptionOrNull() ?: IllegalStateException("the batch stopped without a verdict"),
        )
        refreshFabrics()
        _state.update {
            it.copy(
                fabricBusy = false,
                removalNotice = notice,
                removalRows = outcome?.let { removalRows(it) }.orEmpty(),
                removalConfirmOwed = outcome?.needsConfirmation == true,
                fabricsOnDevice = outcome?.let { fabricsAfter(it) } ?: it.fabricsOnDevice,
                removedFabricHex = lastRemovedHex ?: it.removedFabricHex,
            )
        }
        appendLog(notice.detail?.let { "${notice.code}: $it" } ?: notice.code, LogKind.INFO)
    }

    /**
     * *Open the window again* — README, "Usage": the window lapses, the network stays committed, and Stage B is a
     * command to re-run rather than a re-commissioning. [HandoffStage.reopen] opens CASE from the kept fabric,
     * reads what the device publishes now, and opens a window on that, so this costs neither a Bluetooth
     * connection nor a press of the pairing button: the device has been a network peer since the commit. A window
     * that opens produces a record, and this screen then shows the new one in place of the lapsed one; a refusal
     * leaves the old record standing, because nothing about it changed.
     *
     * The device's own passcode and discriminator travel only when this screen still knows them: the basic row's
     * record has to announce them, and the enhanced row will not pick the factory passcode it is handed. A re-run
     * after a reboot knows neither, and the code that was typed for some other device on this phone would be worse
     * than nothing, so the known code has to name the same product as the fabric being reopened. The product id
     * needs no such check — [HandoffStage.reopen] takes it from the fabric, which is the one thing a kept record
     * cannot be wrong about.
     */
    private fun reopenCommissioningWindow(fabricId: Long) {
        if (_state.value.fabricBusy || _state.value.windowBusy) return
        val snapshot = _state.value
        val material = fabricStore.material(fabricId)
        if (material == null) {
            refreshFabrics()
            _state.update { it.copy(windowNotice = WireNotice("WINDOW_NO_FABRIC", null, NoticeSeverity.WARNING)) }
            return
        }
        val knownCode = snapshot.payload?.takeIf {
            it.vendorId == material.vendorId && it.productId == material.productId
        }
        val advertised = snapshot.selected?.takeIf { it.hasVendorProduct && it.vendorId == material.vendorId }
        _state.update { it.copy(windowBusy = true, windowNotice = null, handoffError = null) }
        appendLog(
            "Stage B again: opening a commissioning window over the kept fabric ${unsignedHex(fabricId)}, with " +
                "no Bluetooth and no pairing-button press",
            LogKind.INFO,
        )
        viewModelScope.launch(runFailureHandler) {
            val result = runCatching {
                withContext(Dispatchers.Default) {
                    HandoffStage.reopen(
                        fabric = material,
                        devicePasscode = knownCode?.passcode,
                        deviceDiscriminator = knownCode?.longDiscriminator ?: advertised?.longDiscriminator,
                        onProgress = ::onProvisionEvent,
                    )
                }
            }
            finishWindowReopen(result)
        }
    }

    /**
     * Puts what re-running Stage B produced where the design puts every other hand-off: the record it opened goes
     * through [parseHandoffRecord] and is printed in full, and the reason it did not go beside it as a notice. The
     * mode chosen, the record, or the device's refusal are already in the trail as the protocol's own events; the
     * lines here are what the screen now offers.
     */
    private fun finishWindowReopen(result: Result<HandoffStage.Outcome>) {
        val outcome = result.getOrNull()
        outcome?.record?.let { parseHandoffRecord(it.toJson()) }
        val notice = outcome?.let { windowNoticeOf(it) }
            ?: windowFailureNotice(result.exceptionOrNull() ?: IllegalStateException("Stage B stopped"))
        _state.update { it.copy(windowBusy = false, windowNotice = notice.toWireNotice()) }
        appendLog(notice.trail, notice.kind)
    }

    /**
     * Which fabric *Open the window again* acts on. The card no longer shows a row per fabric, so the target has to
     * be inferred, and the order says what is trusted most: the fabric this run installed, then a record whose
     * address is the one the hand-off points at (a reboot after the commit knows the address before it knows the
     * id), then a lone record because there is nothing else to choose between. Several records at different
     * addresses with nothing to choose between them is a genuine ambiguity, and it is reported as one rather than
     * resolved by whichever row the store happens to list first.
     */
    fun reopenKeptFabric() {
        val snapshot = _state.value
        val target = reopenTargetFor(
            installedFabricId = snapshot.success?.installedFabricId,
            handoffAddress = snapshot.handoff?.address,
            records = snapshot.fabrics,
        )
        if (target == null) {
            _state.update {
                it.copy(
                    windowNotice = WireNotice(
                        code = if (snapshot.fabrics.size > 1) "WINDOW_AMBIGUOUS_FABRIC" else "WINDOW_NO_FABRIC",
                        detail = snapshot.fabrics.take(3).joinToString(", ") { record -> record.fabricIdHex },
                        severity = NoticeSeverity.WARNING,
                    ),
                )
            }
            return
        }
        reopenCommissioningWindow(target.fabricId)
    }

    // endregion

    private fun filtered(devices: List<MatterAdvertisement>, snapshot: UiState): List<MatterAdvertisement> {
        val kind = if (snapshot.payload == null || snapshot.setupCodeRaw.isBlank()) {
            CodeKind.UNKNOWN
        } else {
            codeKind(snapshot.setupCodeRaw)
        }
        return if (kind == CodeKind.UNKNOWN) {
            devices.sortedByDescending { it.rssiDbm }
        } else {
            visibleDevices(devices, snapshot.payload, snapshot.setupCodeRaw)
        }
    }

    /**
     * One line of the run's trail. The trail is logcat only now that the progress screen states a run as the step it
     * is on instead of printing what every step says: a failed run still has to be diagnosable after the screen
     * moved on, and drive mode is driven over adb, which is where its answers are read.
     */
    private fun appendLog(text: String, kind: LogKind) {
        when (kind) {
            LogKind.ERROR -> Log.e(RUN_LOG_TAG, text)
            LogKind.WARN -> Log.w(RUN_LOG_TAG, text)
            else -> Log.d(RUN_LOG_TAG, text)
        }
    }

    /**
     * The phone may time the radio out by itself — AOSP's Bluetooth auto-off, which is the setting the introduction
     * advises about and the feature [app.matterble.ble.BluetoothKeepAlive] exists to forestall — and then a GATT write
     * fails with a bare status code. Name the cause the user can act on instead of leaving them with
     * "gatt write failed status=133".
     */
    private fun readable(throwable: Throwable): String {
        val detail = throwable.message ?: throwable.javaClass.simpleName
        return when {
            !scanner.adapterEnabled.value ->
                "Bluetooth was switched off by the phone before this finished — switch it on and start the run " +
                    "again, the form keeps its values. Cause: $detail"
            detail.contains("status 0x13") ->
                "The device ended the Bluetooth link itself (HCI 0x13) with a request outstanding. It refused what " +
                    "the trail's last line names — a device that has already answered a dozen commands is not short " +
                    "of pairing mode — so retry from pairing mode, and if it repeats at the same step, the message " +
                    "that step sends is more than this firmware's Bluetooth receive buffer."
            else -> detail
        }
    }

    // region the bottom bar: tabs, the settings behind one, and the history behind the other

    /**
     * Moves the bottom bar. Two cases are decided here rather than by the screens:
     *
     *  - The Commissioning tab on a run that has *finished* goes back to Bluetooth discovery instead of re-showing the
     *    finish card. That card is about a device somebody else owns now, and the tab is how a person gets to the next
     *    one. A run still on the wire keeps its progress screen: a tab press has no business throwing away a
     *    commissioning that is mid-flight.
     *  - Opening Settings fills its fields from storage, every time and not the first time only. The tab is the screen
     *    that says what this phone keeps, so it has to say that and not what was typed into it on some earlier visit —
     *    the press that opens a tab is the same press that used to mean *discard what I typed and show me what the
     *    phone keeps*, and a draft that survives one tab switch but not two is the unreliable clearing this rule
     *    removes. What a person wants kept they press *Save* for, and the field says so beside them.
     *
     * The camera needs no rule here. It used to close on a tab change because it was a step under the Commissioning
     * tab, so changing tabs composed it behind another screen and left the preview holding a camera for nobody;
     * drawn as an overlay over whatever tab is up, it is never the hidden kind.
     */
    fun selectTab(tab: MainTab) {
        val snapshot = _state.value
        if (pressEndsSettledRun(snapshot, tab)) {
            // provisionAnotherDevice states the tab as part of leaving the run, so one update says both.
            provisionAnotherDevice()
            return
        }
        _state.update {
            val switched = it.copy(
                tab = tab,
                settingsDraftLoaded = it.settingsDraftLoaded || tab == MainTab.SETTINGS,
                history = if (tab == MainTab.HISTORY) historyStore.list() else it.history,
            )
            if (tab == MainTab.SETTINGS) switched.withSettingsDraftFromStorage() else switched
        }
    }

    /**
     * The settings draft as the files hold it. One rule for the two ways in: the tab press — whose second press on
     * the tab already showing means *discard what I typed and show me what the phone keeps* — and the
     * introduction's editor, which has to open on the kept set rather than on an empty form. Refilling from an
     * empty store is not the same as not refilling: the fields go blank, which is what the phone keeps, rather
     * than keeping draft text a later save would be blamed for.
     *
     * Both declines are taken back here for the same reason: what the files hold is the answer now, and an answer
     * that was about a draft nobody kept cannot stand over the draft the files just wrote.
     */
    private fun UiState.withSettingsDraftFromStorage(): UiState {
        val credential = credentialStore.read() ?: WifiCredential("", "", WifiSecurityType.WPA, false)
        val handoff = handoffStore.read()
        return copy(
            settingsDraftLoaded = true,
            settingsSsid = credential.ssid,
            settingsPassphrase = credential.passphrase,
            settingsSecurity = credential.security,
            settingsHiddenNetwork = credential.hiddenNetwork,
            settingsNotice = null,
            qrNotice = null,
            networkDeclined = false,
            networkForgetConfirmOwed = false,
            handoffSettings = handoff,
            handoffDraft = handoff,
            serverDeclined = false,
            handoffForgetConfirmOwed = false,
            // The answers about a draft go with the draft: a saved notice and a refused question both describe an
            // address this refill has just replaced.
            handoffNotice = null,
            handoffDetail = null,
            takeNotice = null,
        )
    }

    /** Re-reads the kept runs into the state; mirrored for the reason the fabric list is — see [refreshFabrics]. */
    private fun refreshHistory() {
        _state.update { it.copy(history = historyStore.list()) }
    }

    // --- the settings screen's network draft, which is deliberately not the commissioning form's fields ---

    /**
     * Every edit retires the decline and the last scan answer: *Don't keep a network* was an answer about this draft,
     * and a scanned code was an answer about fields this keystroke has just moved.
     */
    fun onSettingsSsidChanged(ssid: String) = _state.update {
        it.copy(settingsSsid = ssid, settingsNotice = null, qrNotice = null, networkDeclined = false)
    }

    fun onSettingsPassphraseChanged(passphrase: String) = _state.update {
        it.copy(settingsPassphrase = passphrase, settingsNotice = null, qrNotice = null, networkDeclined = false)
    }

    fun onSettingsSecurityChanged(security: WifiSecurityType) = _state.update {
        it.copy(
            settingsSecurity = security,
            settingsPassphrase = if (security == WifiSecurityType.OPEN) "" else it.settingsPassphrase,
            settingsNotice = null,
            qrNotice = null,
            networkDeclined = false,
        )
    }

    fun onSettingsHiddenToggled(hidden: Boolean) = _state.update {
        it.copy(
            settingsHiddenNetwork = hidden,
            settingsNotice = null,
            qrNotice = null,
            networkDeclined = false,
        )
    }

    /**
     * Keeps what the settings screen holds, under the two rules a run applies anyway — a name the device will read,
     * and a passphrase length §11.9.7.3 admits — so the store cannot come to hold a credential that only fails once a
     * pairing code has been spent, and *Load saved* on the form cannot be handed something the form would refuse.
     */
    fun saveSettingsCredentials() {
        val snapshot = _state.value
        val credential = credentialFromForm(
            ssid = snapshot.settingsSsid,
            passphrase = snapshot.settingsPassphrase,
            security = snapshot.settingsSecurity,
            hiddenNetwork = snapshot.settingsHiddenNetwork,
        )
        if (!isValidSsid(credential.ssid)) {
            _state.update { it.copy(settingsNotice = "STORE_NAME_MISSING") }
            return
        }
        if (!isUsableCredentialLength(credential.passphrase)) {
            _state.update { it.copy(settingsNotice = "STORE_PASSPHRASE_LENGTH") }
            return
        }
        // Overwriting the network this phone had kept is worth saying out loud; "Saved" alone reads like an addition.
        val replaced = credentialStore.read()?.ssid?.takeIf { it != credential.ssid }
        credentialStore.write(credential)
        _state.update {
            it.copy(
                storedCredential = credential,
                settingsDraftLoaded = true,
                settingsNotice = if (replaced == null) "SAVED" else "REPLACED",
            )
        }
        appendLog("this phone now keeps the network ${credential.ssid}", LogKind.INFO)
    }

    /** Puts back what the file holds, discarding what is typed in this screen. */
    fun loadSettingsCredentials() {
        val stored = credentialStore.read()
        _state.update {
            if (stored == null) {
                it.copy(storedCredential = null, settingsDraftLoaded = true, settingsNotice = "STORE_EMPTY")
            } else {
                it.copy(
                    settingsSsid = stored.ssid,
                    settingsPassphrase = stored.passphrase,
                    settingsSecurity = stored.security,
                    settingsHiddenNetwork = stored.hiddenNetwork,
                    settingsDraftLoaded = true,
                    settingsNotice = "LOADED",
                    qrNotice = null,
                )
            }
        }
    }

    /**
     * Forgets the kept set. The commissioning form keeps whatever is typed into it: *forget what is stored* is about
     * the file, and a form that lost its text because a different button was pressed would be reporting the wrong
     * thing about the wrong thing.
     */
    fun forgetStoredCredential() {
        // Two presses, like *Clear the list*: this file is the only copy of a password the person typed once, and
        // the button sits under a form that is easy to be standing in. The confirmed press then empties the draft it
        // was drawn from, because that draft is the file's own statement — leaving a deleted network's name in the
        // field invites a *Save* that puts back what was just thrown away. The run's worksheet is a different
        // network's set and keeps its text.
        if (!_state.value.networkForgetConfirmOwed) {
            _state.update {
                it.copy(networkForgetConfirmOwed = true, settingsNotice = "STORE_FORGET_OWE", historyNotice = null)
            }
            return
        }
        val kept = credentialStore.read()?.ssid
        credentialStore.clear()
        _state.update {
            it.copy(
                storedCredential = null,
                settingsSsid = "",
                settingsPassphrase = "",
                settingsSecurity = WifiSecurityType.WPA,
                settingsHiddenNetwork = false,
                settingsNotice = "STORE_FORGOT",
                networkForgetConfirmOwed = false,
            )
        }
        appendLog("forgot the kept network" + (kept?.let { ": $it" } ?: ""), LogKind.INFO)
    }

    // --- the hand-off server: finding it, signing in to it, and every edit that retires the last answer ---

    fun onHandoffUrlChanged(url: String) = editHandoffDraft { it.copy(serverUrl = url) }
    fun onHandoffTokenChanged(token: String) = editHandoffDraft { it.copy(accessToken = token) }
    private fun editHandoffDraft(edit: (HomeAssistantSettings) -> HomeAssistantSettings) = _state.update {
        // An edit is the decline being taken back: *No app to hand to* is an answer about this draft.
        it.copy(handoffDraft = edit(it.handoffDraft), handoffNotice = null, handoffDetail = null, serverDeclined = false)
    }

    /**
     * Whether this run hands the device over when it finishes. Answered for the run and never written to storage: the
     * bench loop that re-commissions one device declines the hand-off for a run, not for the installation, and the
     * kept setting this used to be meant a decline on Monday silenced the hand-off on Tuesday too. The press is still
     * the answer, as it always was for a checkbox — what changed is how long an answer is good for.
     */
    fun onRunHandoffToggled(send: Boolean) {
        _state.update { it.copy(runHandoffChoice = send) }
        appendLog("this run will ${if (send) "" else "not "}hand the device off when it finishes", LogKind.INFO)
    }

    /**
     * Keeps what the form shows. The address is checked here, where the field is, and not by the run that would later
     * try to deliver to it: an `http://` missing from a host is worth knowing while looking at what you typed, not as a
     * line in a trail some minutes after a window was opened.
     *
     * An address that moved is a different server, which is why the Matter answer is dropped rather than carried
     * across: a probe asked of one instance says nothing about the next one, and keeping the answer would have the
     * screen reporting a fact it never re-asked for.
     */
    fun saveHandoffSettings() {
        val draft = _state.value.handoffDraft
        val url = normalizedServerUrl(draft.serverUrl)
        serverUrlProblem(url)?.let { problem ->
            _state.update { it.copy(handoffNotice = problem, handoffDetail = null) }
            return
        }
        val previous = _state.value.handoffSettings
        val settings = draft.copy(
            serverUrl = url,
            accessToken = draft.accessToken.trim(),
            matter = if (url == previous.serverUrl) draft.matter else MatterProbe.UNKNOWN,
        )
        handoffStore.write(settings)
        _state.update {
            it.copy(handoffSettings = settings, handoffDraft = settings, handoffNotice = "HA_SAVED", handoffDetail = null)
        }
        appendLog(
            "hand-off server is ${settings.handoffTarget ?: "unset"}" +
                (if (settings.isSignedIn) " (signed in)" else " (no token on this phone)"),
            LogKind.INFO,
        )
    }

    /**
     * Forgets the server: no address, no token, no announcement, and no answer one run gave to that pairing — a
     * decline about a server nobody kept cannot stand over the next one. Runs already delivered are unaffected. A
     * sign-in in flight goes with it too, because a code that comes back for a server nobody is standing in front of
     * is worth refusing.
     */
    fun forgetHandoffServer() {
        // The same two presses as the kept network: an announcement, a token and an address go in one press.
        if (!_state.value.handoffForgetConfirmOwed) {
            _state.update {
                it.copy(handoffForgetConfirmOwed = true, handoffNotice = "HA_FORGET_OWE", handoffDetail = null)
            }
            return
        }
        val previous = _state.value.handoffSettings.serverUrl
        pendingSignIn = null
        handoffStore.clear()
        _state.update {
            it.copy(
                handoffSettings = HomeAssistantSettings(),
                handoffDraft = HomeAssistantSettings(),
                authorizeUrl = null,
                handoffNotice = "HA_FORGOT",
                handoffDetail = null,
                handoffForgetConfirmOwed = false,
                runHandoffChoice = null,
            )
        }
        appendLog(
            "forgot the hand-off server" + (previous.takeIf { it.isNotEmpty() }?.let { ": $it" } ?: ""),
            LogKind.INFO,
        )
    }
    /**
     * What stops a question that needs a credential, in the one code for which half is missing. *No server is
     * configured* and *a server is configured and this phone holds no token* are different gaps to close — one is an
     * address to type and the other is a sign-in to press — and the single sentence this app used to give both sent
     * somebody with a token-shaped gap to go and type an address they had already typed.
     */
    private fun credentialGap(settings: HomeAssistantSettings): String =
        if (!settings.isConfigured) "HA_URL_MISSING" else "HA_NO_TOKEN"


    /** A pending fade of [UiState.handoffTestOk]. One at a time: a second *Test* press restarts the window. */
    private var handoffTestAckJob: Job? = null

    /**
     * *Test*: asks the server named *in the form* whether it is there, and — where this phone holds the credential to
     * ask with — whether it has the Matter integration. The instance card's lines are readings rather than beliefs, so
     * the press that re-reads one re-reads them all, which is what makes this the card's one control: *is that server
     * still there*, and *has it just been given the integration it lacked*.
     *
     * A refusal prints, as it always has. An accepted answer used to print nothing at all, on the ground that the card
     * beside the button already carries the reading — which left the press answered only by a button that dims and
     * then undims, a claim about the wire rather than an answer. The accepted case now answers with *Success*, in the
     * colour a worked thing wears, for as long as it takes to read and no longer; the Matter answer still prints only
     * its refusal — see [probeServer].
     */
    fun testHandoffServer() {
        val settings = _state.value.handoffDraft
        serverUrlProblem(settings.serverUrl)?.let { problem ->
            _state.update { it.copy(handoffNotice = problem, handoffDetail = null, handoffTestOk = false) }
            return
        }
        handoffTestAckJob?.cancel()
        _state.update { it.copy(handoffBusy = true, handoffNotice = null, handoffDetail = null, handoffTestOk = false) }
        viewModelScope.launch(Dispatchers.IO) {
            val delivery = HomeAssistantClient.askStatus(settings).asDelivery()
            reportHandoff(delivery, settings.statusUrl, null)
            if (!delivery.refused) {
                // The trail keeps the code; the screen does not need the sentence the card's readings already are.
                _state.update { it.copy(handoffNotice = null, handoffTestOk = true) }
                handoffTestAckJob = viewModelScope.launch {
                    delay(HANDOFF_TEST_ACK_MS)
                    _state.update { if (it.handoffTestOk) it.copy(handoffTestOk = false) else it }
                }
            }
            if (settings.canUseSocket) probeServer()
        }
    }

    // --- finding a server that announces itself, instead of asking a person for an address ---

    /**
     * Browses for the announcement Home Assistant makes about itself on the LAN. The answer is chips with names in
     * them rather than a field, on the rule the SSID form already follows: a person standing in their own house should
     * pick, not remember a port number.
     *
     * The browse runs for one budget and stops on its own, because an open-ended browse leaves a spinner the person has
     * to disbelieve; *nothing answered* is therefore reported as an answer at the end of the budget rather than as
     * silence, and the typed address is what a browse that cannot cross a router or a VLAN leaves behind.
     */
    fun discoverInstances() {
        if (_state.value.discovering) return
        _state.update {
            it.copy(discovering = true, discovered = emptyList(), handoffNotice = null, handoffDetail = null)
        }
        appendLog("browsing the network for a Home Assistant announcement", LogKind.INFO)
        instanceBrowser.start(
            onFound = { instance ->
                _state.update { it.copy(discovered = distinctInstances(it.discovered + instance)) }
            },
            onError = { reason ->
                _state.update {
                    it.copy(discovering = false, handoffNotice = "HA_DISCOVERY_FAILED", handoffDetail = reason)
                }
                appendLog("the browse failed: $reason", LogKind.WARN)
            },
        )
        viewModelScope.launch {
            delay(DISCOVERY_BUDGET_MS)
            instanceBrowser.stop()
            val found = _state.value.discovered
            val stillInstalling = found.firstOrNull { it.isStillSettingUp }
            _state.update {
                it.copy(
                    discovering = false,
                    handoffNotice = when {
                        found.isEmpty() -> "HA_DISCOVERY_EMPTY"
                        stillInstalling != null -> "HA_LANDING_PAGE"
                        else -> it.handoffNotice
                    },
                )
            }
            appendLog(
                when {
                    found.isEmpty() -> "nothing announced itself on this network"
                    stillInstalling != null -> "${stillInstalling.name} is still installing Home Assistant"
                    else -> "found ${found.size} Home Assistant instance(s) on this network"
                },
                if (found.isEmpty()) LogKind.WARN else LogKind.INFO,
            )
        }
    }

    /** Stops a browse the person has no further use for. What was found is kept: it is what the network announced. */
    fun stopDiscovery() {
        instanceBrowser.stop()
        _state.update { it.copy(discovering = false) }
    }

    // --- signing in, which is what replaces asking a person for a token ---

    /**
     * The chip pressed. The instance's announced address goes into the draft first, because a sign-in that is refused
     * or abandoned still leaves the person one step from pasting a token by hand — and because the address found here
     * is the one this app keeps, not a guess typed later.
     */
    fun beginSignIn(instance: DiscoveredInstance) {
        val base = instance.preferredBaseUrl()
        _state.update {
            it.copy(
                handoffDraft = it.handoffDraft.copy(
                    serverUrl = base,
                    instanceUuid = instance.uuid,
                    instanceName = instance.name,
                    instanceVersion = instance.version,
                ),
            )
        }
        // A landing page is Home Assistant OS installing itself: the announcement is real and there is nobody home to
        // authorise anything yet, so the press is answered with what is true rather than with a browser on a 404.
        if (instance.isStillSettingUp) {
            _state.update { it.copy(handoffNotice = "HA_LANDING_PAGE", handoffDetail = base) }
            appendLog("${instance.name} announced itself at $base and is still setting itself up", LogKind.INFO)
            return
        }
        startSignIn(base, instance)
    }

    /** The same sign-in against an address typed by hand, which is what a proxied or off-LAN instance still needs. */
    fun signInToTypedAddress() {
        val draft = _state.value.handoffDraft
        serverUrlProblem(draft.serverUrl)?.let { problem ->
            _state.update { it.copy(handoffNotice = problem, handoffDetail = null) }
            return
        }
        startSignIn(normalizedServerUrl(draft.serverUrl), null)
    }

    /**
     * Hands the browser to Home Assistant's own login page with a PKCE challenge whose verifier never leaves this
     * phone. The person types the password they already have into the page that issues it, which is the point: this app
     * never sees a credential to mistype, and the instance never sees a password it did not ask for.
     *
     * The address is asked whether it is there first, because an announcement is a claim about a machine rather than a
     * route to one: a containerised instance announces the address it holds at home, and a phone on the other side of a
     * bridge network cannot dial it. Handing over a browser onto that is a page that spins, which explains nothing; this
     * is one TCP connect on the LAN, answered as a sentence that names the address instead.
     */
    private fun startSignIn(baseUrl: String, instance: DiscoveredInstance?) {
        // The one moment its reason is true. The leg this permission serves runs while a browser holds the window, and
        // asking later — when the notification has already been created and dropped — is asking about a sign-in that
        // has finished or been given up on. One ask per process: a phone that has answered will not show a second
        // dialog, and the state on the screen is what carries the wait either way.
        if (Build.VERSION.SDK_INT >= API_LEVEL_NOTIFICATION_PERMISSION &&
            PERMISSION_POST_NOTIFICATIONS !in grantedPermissions && !notificationAskMade
        ) {
            notificationAskMade = true
            pendingSignInStart = baseUrl to instance
            _permissionsToRequest.value = listOf(PERMISSION_POST_NOTIFICATIONS) to PermissionPurpose.SIGN_IN_LEG
            return
        }
        runSignIn(baseUrl, instance)
    }

    private fun runSignIn(baseUrl: String, instance: DiscoveredInstance?) {
        pendingSignIn?.listener?.close()
        // The leg is published before anything is handed to the browser, so the wait has a state on the screen from
        // the moment it exists: closing a tab is a thing the person does to another app's window, and the only way
        // this phone can tell them what they just did is to have been saying it was waiting all along.
        _state.update {
            it.copy(handoffBusy = true, handoffNotice = null, handoffDetail = null, signInLegUrl = baseUrl)
        }
        viewModelScope.launch(Dispatchers.IO) {
            if (!HomeAssistantClient.answersAt(baseUrl)) {
                _state.update {
                    it.copy(
                        handoffBusy = false,
                        handoffNotice = "HA_SIGNIN_UNREACHABLE",
                        handoffDetail = baseUrl,
                    )
                }
                appendLog("nothing answered at $baseUrl, so the browser stayed shut", LogKind.WARN)
                return@launch
            }
            val listener = try {
                SignInListener.open()
            } catch (e: IOException) {
                _state.update {
                    it.copy(
                        handoffBusy = false,
                        handoffNotice = "HA_SIGNIN_FAILED",
                        handoffDetail = "this phone would not hand out a port to sign in on: ${e.message ?: e.javaClass.simpleName}",
                        signInLegUrl = null,
                    )
                }
                appendLog("no loopback port for a sign-in: ${e.message ?: e.javaClass.simpleName}", LogKind.WARN)
                return@launch
            }
            val callback = listener.callback()
            val pkce = SignIn.pkce()
            val state = newSignInState()
            val pending = PendingSignIn(
                baseUrl, pkce.verifier, state, instance, callback, listener,
                // Bought here, while this app's own window is still the one in front: this is the last moment the
                // platform hands out the launch the sign-in's ending will spend. The browser takes the window when
                // the authorize URL below is delivered, and after that the grant is the only ticket.
                bringForward = bringForwardGrant(getApplication()),
            )
            pendingSignIn = pending
            // The one exemption this platform was measured to honor for the return trip (see
            // [bringForwardGrant]) is a grant the person gives on the *Display over other apps* page; when it is
            // absent the sign-in still completes, but the window may have to be returned to by hand, and the trail
            // should be able to say so afterwards.
            if (!Settings.canDrawOverlays(getApplication())) {
                appendLog(
                    "no display-over-other-apps grant: the window may not come back on its own when the answer arrives",
                    LogKind.WARN,
                )
            }
            // Held up from here, before the window is given away: API 34+ only lets an app that is already foreground
            // start a foreground service, and the half this covers starts after the browser has taken the window.
            SignInLegService.begin(getApplication())
            _state.update {
                it.copy(
                    handoffBusy = false,
                    authorizeUrl = SignIn.authorizeUrl(baseUrl, pkce.challenge, state, callback),
                )
            }
            appendLog(
                // Which way the page went — a tab inside this app or the default browser — is what the effect that
                // opens it logs, because only it knows which of the two the phone supported.
                "asked the browser to open $baseUrl to sign in, waiting for the answer on port ${listener.port}",
                LogKind.INFO,
            )
            routeSignInAnswer(pending, listener.awaitAnswer(state))
        }
    }

    /**
     * The browser is open. The slot is consumed so a recomposition does not hand the same page over twice, and the
     * busy mark goes with it: from here the wait belongs to the person typing into another app's window, and a screen
     * that says *asking the server* while the phone is idle is the one state that makes every other control on it look
     * broken — the sign-in's own pending pair is what stops a second press from meaning anything different.
     */
    fun onAuthorizeUrlDelivered() = _state.update { it.copy(authorizeUrl = null, handoffBusy = false) }

    /**
     * Where the wait on this phone's port ended. The port is let go of first, whichever way the sign-in finished: an
     * answer that has been read is an answer the next sign-in does not need this socket for. A code still has to be
     * spent against the verifier in [pendingSignIn], which lives nowhere else, so an answer arriving after a process
     * death — which cannot happen while the socket is in that process, and does happen the moment it is not — has
     * already been answered by the browser with the page this listener writes, not by this screen.
     *
     * The foreground service that was holding the process up for the leg goes with the leg, on every way out of it:
     * a refused sign-in is not a reason to keep advertising one.
     *
     * An answer that came back through the browser brings this app's own window with it, because the tab is about to
     * become a dead end and the person is standing in front of it ([bringOwnWindowForward]); an ending the wait
     * inferred on its own — nobody came back, the socket hung up, a newer sign-in took the port — leaves the person
     * wherever abandoning a sign-in had taken them, since a window grabbed back after a walk-away is a surprise that
     * buys nothing.
     */
    @VisibleForTesting(otherwise = VisibleForTesting.PRIVATE)
    internal suspend fun routeSignInAnswer(pending: PendingSignIn, answer: SignInAnswer) {
        pending.listener.close()
        if (pendingSignIn == pending) pendingSignIn = null
        // However it ended, the leg is over: the wait the screen was describing is gone, and the notice below is what
        // replaces it. A slot left standing here is a screen that goes on saying *waiting for the browser* under a
        // sentence about what the browser did.
        _state.update { it.copy(signInLegUrl = null) }
        try {
            // A browser that came back is the moment to be in front: the tab it leaves behind is a dead end, and
            // the exchange that spends the code reaches a local address far better from a visible window. The
            // cancelled endings are a person's decision taken away from this phone, and leave the window alone.
            if (answer is SignInAnswer.Authorized || answer is SignInAnswer.Failed) {
                // Spend the grant bought while this app still held the window; a refused or absent grant falls
                // back to the direct launch, which the exemptions of the moment may still carry on some builds.
                // Which route was taken is logged because the platform refuses the forward launch in silence and
                // the difference between no grant and a refused send is otherwise invisible from the trail.
                val grant = pending.bringForward
                if (grant == null) {
                    appendLog("no grant to bring the window forward, launching directly", LogKind.WARN)
                    bringOwnWindowForward(getApplication())
                } else {
                    val options = bringForwardSendOptions()
                    runCatching { grant.spentBy(options) }.onFailure {
                        appendLog("window-forward grant refused (${it.javaClass.simpleName}), launching directly", LogKind.WARN)
                        bringOwnWindowForward(getApplication())
                    }
                }
            }
            if (answer !is SignInAnswer.Authorized) {
                _state.update {
                    it.copy(handoffBusy = false, handoffNotice = answer.noticeCode, handoffDetail = answer.detail)
                }
                appendLog("sign-in did not complete: ${answer.detail ?: answer.noticeCode}", LogKind.WARN)
                return
            }
            _state.update { it.copy(handoffBusy = true) }
            finishSignIn(pending, answer.code)
        } finally {
            SignInLegService.end(getApplication())
        }
    }
    /**
     * *Give up*: ends the wait on this phone's port by the person's decision. The socket is let go of with the reason
     * filled in, so the answer that arrives is *given up here* rather than the *replaced by another sign-in* that
     * closing a listener otherwise reads as, and the notice the screen shows is the one about a sign-in nobody
     * finished — the copy that tells them to press the instance again or type a token by hand.
     */
    fun giveUpSignIn() {
        val pending = pendingSignIn ?: run {
            _state.update { it.copy(signInLegUrl = null) }
            return
        }
        appendLog("sign-in to ${pending.baseUrl} given up on this phone", LogKind.INFO)
        pending.listener.abandon(GIVEN_UP_ON_THIS_PHONE)
    }


    /**
     * The second half of a sign-in, under the same wake lock a run holds and inside the foreground service
     * [SignInLegService.begin] started before the window was given away. This half runs behind somebody else's window
     * — the browser that carried the password — which makes this app the background app at exactly the moment a network
     * call it did not start has just unlocked, and this phone keeps a backgrounded app's connections to local
     * addresses in a drawer. Measured against a live instance on 2026-11-11 with the screen on and the device nowhere
     * near idle: three exchanges in a row died on `failed to connect to /172.16.0.16 (port 8123) … after 15000ms` while
     * `matterble:commissioning` was held — a lock buys the CPU and no network policy cares about that. Bringing the
     * window forward completed the same sign-in in 14 s, and so did exempting the app from doze: one policy,
     * approached from either side. [SignInLegService] is the fix this measurement names; the lock stays because the leg
     * is the app's own work, [bringOwnWindowForward] is what puts the finished screen where the person is looking —
     * which a background activity launch only gets past because the service is running — and [exchangeWithRetry]
     * absorbs what none of them cover on a build whose power policy is not this phone's.
     */
    private suspend fun finishSignIn(pending: PendingSignIn, code: String) =
        withRunWakeLock { finishSignInUnderLock(pending, code) }

    /**
     * The exchange, asked for again when the phone would not let it out. Bounded and quick, because an authorization
     * code is single-use and short-lived: three asks a few seconds apart is well inside its life, and the last answer is
     * what the screen reports, of the same kinds as ever. A code the instance had already spent before its answer was
     * lost comes back as Home Assistant's own `invalid_grant` words, which is a legible end rather than a loop.
     */
    private suspend fun exchangeWithRetry(pending: PendingSignIn, code: String): SignInAnswer {
        var answer = SignIn.exchangeCode(pending.baseUrl, code, pending.verifier, pending.callback)
        var attempt = 0
        while (answer is SignInAnswer.Unreachable && attempt + 1 < SIGNIN_EXCHANGE_ATTEMPTS) {
            attempt++
            appendLog(
                "the token endpoint did not answer (${answer.detail ?: "no reason given"}), spending the code again — " +
                    "attempt ${attempt + 1} of $SIGNIN_EXCHANGE_ATTEMPTS",
                LogKind.WARN,
            )
            delay(SIGNIN_RETRY_BACKOFF_MS * attempt)
            answer = SignIn.exchangeCode(pending.baseUrl, code, pending.verifier, pending.callback)
        }
        return answer
    }

    /**
     * Code in hand: spend it, then ask for a long-lived token and keep *that* rather than the pair the exchange answers
     * with. Home Assistant expires a refresh token that has sat unused for ninety days, and this is an app used when
     * somebody buys a switch — a refresh pair is a credential that quietly dies between two purchases. A long-lived
     * token is also a row the person can find and revoke by name on Home Assistant's own Security page, which an
     * authorisation pressed once and forgotten is not.
     */
    private suspend fun finishSignInUnderLock(pending: PendingSignIn, code: String) {
        val exchanged = exchangeWithRetry(pending, code)
        val accessToken = (exchanged as? SignInAnswer.TokenMinted)?.accessToken
        if (accessToken == null) {
            _state.update {
                it.copy(handoffBusy = false, handoffNotice = exchanged.noticeCode, handoffDetail = exchanged.detail)
            }
            appendLog("the authorization code was refused: ${exchanged.detail ?: exchanged.noticeCode}", LogKind.WARN)
            return
        }
        val minted = HomeAssistantSocket.mintLongLivedToken(
            pending.baseUrl,
            accessToken,
            HomeAssistantClient.SOURCE,
            TOKEN_LIFESPAN_DAYS,
        )
        val token = (minted as? MintAnswer.Minted)?.token
        if (token == null) {
            _state.update { it.copy(handoffBusy = false, handoffNotice = minted.noticeCode, handoffDetail = minted.detail) }
            appendLog("the server would not mint a token for the signed-in user: ${minted.detail}", LogKind.WARN)
            return
        }
        // The answers the screen is holding, not the file's last copy of them: a browser round trip is not a reason to
        // throw away what was typed or ticked beside the press that started it, and the sign-in's own answers — the
        // address, the announced identity, the token — are named below over this base. Rebuilding from the store
        // instead was measured on a real phone as a tick that never reached storage: the checkbox read as given, and
        // the file still said it had not been.
        val shown = _state.value.handoffDraft
        val settings = shown.copy(
            serverUrl = normalizedServerUrl(pending.baseUrl),
            instanceUuid = pending.instance?.uuid ?: shown.instanceUuid,
            instanceName = pending.instance?.name?.takeIf { it.isNotBlank() } ?: shown.instanceName,
            instanceVersion = minted.haVersion?.takeIf { it.isNotBlank() }
                ?: pending.instance?.version?.takeIf { it.isNotBlank() }
                ?: shown.instanceVersion,
            accessToken = token,
            // Asked next, not assumed: the version that answered and the Matter integration are two separate facts,
            // and only one of them came back with the token.
            matter = MatterProbe.UNKNOWN,
        )
        handoffStore.write(settings)
        _state.update {
            it.copy(
                handoffSettings = settings,
                handoffDraft = settings,
                handoffBusy = false,
                handoffNotice = "HA_CONNECTED",
                handoffDetail = null,
            )
        }
        appendLog("signed in to ${settings.displayName} at ${settings.serverUrl}", LogKind.INFO)
        probeServer()
    }

    // --- what the server this phone is connected to can actually be asked to do ---

    /**
     * Asks whether this instance has the Matter integration, and keeps the answer. Worth asking before a run rather
     * than after one: `matter/commission_on_network` is a command *of that integration*, so a server without it answers
     * the take with a refusal minutes after the window was opened, and a frame is a cheaper way to learn it than a
     * minute of silence.
     *
     * Only the bad answer says itself. *It is not there* is a thing to act on over there, so it prints its sentence;
     * *it is there* is a reading the instance card above the notice slot already carries as a line, and a screen that
     * narrates its own positive is one line longer than the reading. A socket that never answered leaves the previous
     * answer standing and prints nothing — that server's integration did not go away because the phone lost the route
     * to it, and the press that asked this question has its own answer to print.
     */
    private fun probeServer() {
        val settings = _state.value.handoffDraft
        if (!settings.canUseSocket) return
        _state.update { it.copy(handoffBusy = true) }
        viewModelScope.launch(Dispatchers.IO) {
            val answer = HomeAssistantSocket.matterIntegration(settings.serverUrl, settings.accessToken)
            when (answer) {
                is MatterAnswer.Present -> recordMatterProbe(MatterProbe.PRESENT, settings.serverUrl)
                is MatterAnswer.Absent -> {
                    recordMatterProbe(MatterProbe.ABSENT, settings.serverUrl)
                    _state.update { it.copy(handoffNotice = answer.noticeCode, handoffDetail = answer.detail) }
                }

                is MatterAnswer.Unreachable -> Unit
            }
            _state.update { it.copy(handoffBusy = false) }
            appendLog(
                "asked whether the Matter integration is loaded: ${answer.noticeCode}" +
                    (answer.detail?.let { " — $it" } ?: ""),
                if (answer is MatterAnswer.Unreachable) LogKind.WARN else LogKind.INFO,
            )
        }
    }

    /**
     * Keeps the answer to *is the Matter integration loaded*.
     *
     * It goes on the form the question was asked of first. Writing it only into the kept settings left the two
     * disagreeing about a fact this app had measured, and *Save server* — which keeps the form's answer, because an
     * address that moved is a different server — then filed `not asked yet` over a server it had been told was there.
     * Measured on a real phone, where the card went from *Matter integration: yes* to *not asked yet* under a save that
     * changed nothing. Storage is written too, but only when the address asked is the address storage names: an
     * unsaved edit is asked about rather than saved, and its answer must not be filed against the record of the
     * instance behind it.
     */
    internal fun recordMatterProbe(probe: MatterProbe, askedUrl: String) {
        _state.update { it.copy(handoffDraft = it.handoffDraft.copy(matter = probe)) }
        val current = handoffStore.read()
        if (current.serverUrl == askedUrl && current.matter != probe) {
            handoffStore.write(current.copy(matter = probe))
            _state.update { it.copy(handoffSettings = it.handoffSettings.copy(matter = probe)) }
        }
    }

    /**
     * *Finish in Home Assistant*: the hand-off a person completes themselves with nothing configured beyond an address.
     * The pairing code goes on the clipboard from the screen that owns the clipboard; what this app adds is walking
     * somebody to the page that asks for it, which is the difference between a JSON blob and a next step.
     */
    fun finishInHomeAssistant() {
        val settings = _state.value.handoffSettings
        serverUrlProblem(settings.serverUrl)?.let { problem ->
            _state.update { it.copy(handoffNotice = problem, handoffDetail = null) }
            return
        }
        _state.update { it.copy(haPageUrl = "${settings.serverUrl}$MATTER_PAGE_PATH") }
        appendLog(
            "handed the finished device to ${settings.displayName} to complete in Home Assistant at " +
                "${settings.serverUrl}$MATTER_PAGE_PATH",
            LogKind.INFO,
        )
    }

    /** The page is open; the slot is consumed so the browser is not reopened under a recomposition. */
    fun onHaPageUrlDelivered() = _state.update { it.copy(haPageUrl = null) }

    /**
     * Delivers where the settings point, on a worker thread: a LAN server that is not there costs a socket wait, not a
     * frame. What the answer came from is named on the trail and in the history row because a route that is never
     * named cannot be reconciled with the answer it got.
     */
    private fun deliverHandoffNow(
        settings: HomeAssistantSettings,
        record: HandoffRecordView,
        ssid: String?,
        bleAddress: String?,
        historyId: String?,
        fabricIdHex: String?,
    ) {
        _state.update { it.copy(handoffBusy = true, handoffNotice = null, handoffDetail = null) }
        viewModelScope.launch(Dispatchers.IO) {
            reportHandoff(
                deliverHandoff(settings, record, ssid, bleAddress, fabricIdHex),
                settings.handoffTarget,
                historyId,
            )
        }
    }

    /**
     * The record, in the shape a receiver reads, and the delivery itself: one `fire_event` over the socket the kept
     * token pays for, carrying the record whole beside what only a run knows. The person who wants the record writes
     * an automation with that event type as its trigger and reads the payload off `trigger.event.data`.
     */
    private suspend fun deliverHandoff(
        settings: HomeAssistantSettings,
        record: HandoffRecordView,
        ssid: String?,
        bleAddress: String?,
        fabricIdHex: String?,
    ): HandoffDelivery {
        val body = HomeAssistantClient.handoffEventData(
            record = record,
            ssid = ssid,
            bleAddress = bleAddress,
            fabricIdHex = fabricIdHex,
            appVersion = BuildConfig.VERSION_NAME,
            postedAtEpochSeconds = epochSecondsNow(),
        )
        return withContext(Dispatchers.IO) {
            HomeAssistantSocket
                .fireEvent(settings.serverUrl, settings.accessToken, HomeAssistantSettings.EVENT_TYPE, body)
                .asDelivery()
        }
    }

    /**
     * The socket question, its answer put where every hand-off answer goes — the notice slot the screens read
     * and the trail, whose severity is the verdict — and the answer returned for the caller to decide from. The
     * run's own hand-off leg and drive mode's take leg both ask it, in their own words about who was asked.
     */
    private suspend fun askForTake(
        settings: HomeAssistantSettings,
        pin: Int,
        address: String?,
        askedOf: String,
    ): TakeAnswer {
        val take = withContext(Dispatchers.IO) { HomeAssistantSocket.takeHandoff(settings, pin, address) }
        // The take is a second question asked after the delivery, so it lands in its own slot: quoting it beside the
        // delivery's answer is what made a webhook hand-off read as a socket that refused a token it never offered.
        _state.update { it.copy(takeNotice = WireNotice(take.noticeCode, take.detail, severityOf(take.noticeCode))) }
        appendLog(
            "$askedOf: " + take.noticeCode + (take.detail?.let { " — $it" } ?: ""),
            if (take is TakeAnswer.Dispatched) LogKind.INFO else LogKind.WARN,
        )
        return take
    }

    /**
     * The socket question on its own, for drive mode's take leg: the kept settings, a pin, an address the caller may
     * not have. The answer goes to the same two places every other hand-off answer goes — the state the screens read
     * and the trail — so a bench run reports what the finish screen would have shown.
     */
    fun driveTake(pin: Int, address: String?) {
        val settings = _state.value.handoffSettings
        viewModelScope.launch(runFailureHandler) {
            askForTake(settings, pin, address, "take asked of ${settings.statusUrl}")
        }
    }

    /**
     * One answer, in the three places an answer belongs: the notice slot a screen reads, the trail, and — when the
     * delivery belongs to a finished run — that run's history row. [target] is the address or event type the answer
     * came from, which the trail names because an answer that cannot be pointed at a route is a claim, not a record.
     */
    private fun reportHandoff(delivery: HandoffDelivery, target: String?, historyId: String?) {
        _state.update {
            it.copy(
                handoffBusy = false,
                handoffNotice = delivery.code,
                handoffDetail = delivery.detail,
            )
        }
        appendLog(
            "hand-off to ${target ?: "the configured server"}: ${delivery.code}" +
                (delivery.detail?.let { " — $it" } ?: ""),
            if (delivery.refused) LogKind.WARN else LogKind.INFO,
        )
        historyId?.let {
            historyStore.setHandoffOutcome(it, delivery.code, delivery.detail)
            refreshHistory()
        }
    }

    /**
     * The two steps a paired server turns the end of a run into, run as part of the run rather than after it: the
     * record is fired on the instance's own bus, the server is asked over that same socket to come and take the
     * device, and this phone's fabric is given up once the device says it counts a second administrator.
     *
     * It declines on a run that opened no window, and says why on the trail either way, because this is a run's own
     * answer and not a screen's. Whether it runs at all was priced when the run started, not here: a box unticked
     * five minutes later does not unhand a device this run already promised. What it
     * returns is the row's hand-off outcome: the last thing said about the hand-off, whether that was the fire, the
     * server's socket, or the device's fabric table.
     *
     * The removal keeps the two-fabric gate on. Nobody is there to be asked, which is what the gate is for: a device
     * that still counts one fabric has not been taken, and removing then would uncommission the device rather than
     * hand it over, so the leg stops and leaves the fabric where the finish screen can see it.
     */
    private suspend fun runHandoffLeg(kept: StoredFabric?): Pair<String, String?>? {
        val snapshot = _state.value
        val record = snapshot.handoff ?: return null
        val settings = snapshot.handoffSettings
        if (!settings.isConfigured) {
            _state.update { it.copy(handoffNotice = "HA_NOT_CONFIGURED", handoffDetail = null) }
            appendLog("this run was to hand the device off and no server is set, so nothing was sent", LogKind.WARN)
            return "HA_NOT_CONFIGURED" to null
        }
        if (!settings.isSignedIn) {
            _state.update { it.copy(handoffNotice = "HA_NO_TOKEN", handoffDetail = null) }
            appendLog(
                "this run was to hand the device off and this phone holds no token, so nothing was fired",
                LogKind.WARN,
            )
            return "HA_NO_TOKEN" to null
        }
        if (snapshot.handoffIsClosed) {
            appendLog(
                "this run's hand-off window had already lapsed by the time the run ended; nothing was delivered",
                LogKind.WARN,
            )
            return null
        }
        enterStep(CommissioningStep.HANDING_OFF)
        val answer = deliverHandoff(
            settings,
            record,
            snapshot.ssid.ifBlank { null },
            snapshot.selected?.address,
            kept?.fabricIdHex,
        )
        reportHandoff(answer, settings.handoffTarget, historyId = null)
        if (answer.refused) return answer.code to answer.detail

        val passcode = record.passcode
        if (passcode == null) {
            appendLog(
                "the record carried no pairing code, so there was nothing for the server to commission with",
                LogKind.WARN,
            )
            return "HA_TAKE_NO_CODE" to null
        }
        val take = askForTake(
            settings,
            passcode,
            record.address,
            "asked " + settings.statusUrl + " to commission pin $passcode at " +
                (record.address ?: "an address the server has to browse for"),
        )
        if (take !is TakeAnswer.Dispatched) return take.noticeCode to take.detail
        val fabricId = kept?.fabricId
        if (fabricId == null) {
            appendLog("the server has the device and this run left no fabric of its own to give back", LogKind.INFO)
            return take.noticeCode to take.detail
        }

        enterStep(CommissioningStep.RELEASING_FABRIC)
        val counted = awaitSecondAdministrator(fabricId)
        if (counted == null || counted < 2) {
            appendLog(
                "the server said the device was commissioned and the device still counts ${counted ?: "nothing"} " +
                    "administrator(s) after ${TAKE_WAIT_POLLS * TAKE_WAIT_INTERVAL_MS / 1000}s; " +
                    "fabric ${kept.fabricIdHex} stays, and Stage C is owed on the run's screen",
                LogKind.WARN,
            )
            return "HA_TAKE_UNCLAIMED" to "the device counted ${counted ?: 0} at the end of the wait"
        }
        val material = fabricStore.material(fabricId)
        if (material == null) {
            appendLog("fabric ${kept.fabricIdHex} was already out of this phone's store", LogKind.WARN)
            return "HA_TAKE_RELEASED" to "the record was already gone"
        }
        appendLog(
            "the device counts $counted administrators, so this phone gives up ${kept.fabricIdHex}",
            LogKind.INFO,
        )
        finishBatch(removeBatchOnWire(singleFabricPlan(fabricId, material), acceptUncommission = false))
        return "HA_TAKE_RELEASED" to kept.fabricIdHex
    }

    /** The step under way, on the progress screen only when that screen is the one the run is on. */
    private fun enterStep(step: CommissioningStep) {
        _state.update { state -> state.progress?.let { state.copy(progress = it.entering(step)) } ?: state }
    }

    /**
     * Asks the device, on a budget, whether it now counts a second administrator. This is asked of the device rather
     * than taken from the server's answer because the two are different claims: the server says what it believes it
     * did, and the attribute says what the device kept. Every reading goes on the trail, because the readings are the
     * evidence and the removal that follows is only the conclusion drawn from them. A device that will not answer one
     * read is read again on the next turn — unreachability is a fact about one moment, not about the whole wait.
     */
    private suspend fun awaitSecondAdministrator(fabricId: Long): Int? {
        val material = fabricStore.material(fabricId) ?: return null
        var seen: Int? = null
        repeat(TAKE_WAIT_POLLS) { attempt ->
            delay(if (attempt == 0) FIRST_TAKE_POLL_DELAY_MS else TAKE_WAIT_INTERVAL_MS)
            val reading = runCatching {
                withContext(Dispatchers.IO) { FabricInventory.commissionedFabricCount(material) }
            }.onFailure { appendLog("the device did not answer the fabric count: ${readable(it)}", LogKind.INFO) }
            if (reading.isSuccess) seen = reading.getOrNull()
            appendLog("the device counts ${seen ?: "nothing"} administrator(s)", LogKind.INFO)
            if ((seen ?: 0) >= 2) return seen
        }
        return seen
    }

    /**
     * Writes the row this run left. Everything but the clock and the outcome is optional, because the run decides how
     * much of it happened: the identity comes from the advertisement the run started from, which is the one thing every
     * run has. The fabric the row names is the one the run minted — the hand-off leg may already have given it back on
     * the way here, and the row still has to say which fabric this was, rather than fall back on whatever the store
     * lists, which is another run's device. Whether the device still holds it is the store's fact: Stage C clears the
     * index when it removes. [context] is what the run was aimed at, passed in by the caller that took it: a field for
     * it here would be a second copy of a fact the run already carries.
     */
    private fun recordRunInHistory(
        context: RunContext,
        outcomeCode: String,
        detail: String?,
        result: MatterProvisioner.Result?,
        handoff: Pair<String, String?>? = null,
    ) {
        val minted = result?.fabric
        val kept = minted?.let { made -> fabricStore.list().firstOrNull { it.fabricId == made.fabricId } }
        val entry = historyStore.append(
            CommissioningHistoryEntry(
                outcomeCode = outcomeCode,
                detail = detail,
                bleAddress = context.bleAddress,
                deviceName = context.deviceName,
                vendorId = context.vendorId,
                productId = context.productId,
                discriminator = context.discriminator,
                ssid = context.ssid,
                security = context.security,
                hiddenNetwork = context.hiddenNetwork,
                fabricIdHex = minted?.let { unsignedHex(it.fabricId) },
                deviceFabricIndex = kept?.deviceFabricIndex,
                // The address this run reached, not the first the device enumerated: this is the field History rows and
                // their *Copy* print, and on a device reporting container bridges it was a bridge interface.
                deviceAddress = result?.reachableAddress,
                devicePort = result?.handoff?.port,
                windowExpiresAtEpochSeconds = result?.handoff?.windowExpiresAtEpochSeconds,
                pairingCode = result?.handoff?.qrCode ?: result?.handoff?.manualCode,
                handoffCode = handoff?.first,
                handoffDetail = handoff?.second,
                // The record itself, kept so the row a refusal lands on stays the place to act on it: without this the
                // only copy of the payload was the finish screen's, and *Send the last record* meant *the record this
                // process happens to still be holding*.
                handoffRecordText = result?.handoff?.toJson(),
            ),
        )
        refreshHistory()
        appendLog("history: $outcomeCode at ${entry.atText}", LogKind.INFO)
    }

    // --- the history screen's controls ---

    /**
     * *Forget this row*, twice. This screen forgets *records*, which is not the act [forgetFabric] is — the fabric the
     * row names is untouched, and the notice the screen shows says so rather than letting two buttons mean one thing.
     *
     * A run's row is the only place its device address, window deadline, pairing code and record are written down once
     * the finish screen is gone, so the first press states what the second costs — the shape *Clear the list*,
     * *Disconnect* and *Forget the saved network* already use. The old single press shipped copy describing a second
     * press that did nothing, which was the finding rather than the wording.
     */
    fun forgetHistoryEntry(id: String, confirmed: Boolean = false) {
        if (!confirmed) {
            _state.update { it.copy(historyForgetConfirmOwed = id, historyNotice = null) }
            return
        }
        val removed = historyStore.forget(id)
        _state.update {
            it.copy(
                historyForgetConfirmOwed = null,
                history = historyStore.list(),
                historyNotice = if (removed) "HISTORY_FORGOT" else "HISTORY_ABSENT",
                historyCleared = null,
            )
        }
        appendLog(if (removed) "history: forgot one run" else "history: that row was already gone", LogKind.INFO)
    }

    /** The row's own *Send it again*: the record the row kept, posted over the socket of whichever server the kept
     * settings name now — so the two halves that press needs, an address and a token, are named before anything is
     * opened, rather than one of them arriving as a socket error.
     */
    fun resendHistoryHandoff(entry: CommissioningHistoryEntry) {
        val settings = _state.value.handoffSettings
        serverUrlProblem(settings.serverUrl)?.let { problem ->
            _state.update { it.copy(handoffNotice = problem, handoffDetail = null) }
            return
        }
        if (!settings.canUseSocket) {
            _state.update { it.copy(handoffNotice = credentialGap(settings), handoffDetail = null) }
            return
        }
        sendHandoffOf(entry, settings)
    }

    /**
     * Posts the record one row kept. Rows written before the record was kept have nothing to post — the pairing code
     * alone is the manual half of the payload, and a receiver reads the object — so the absence is said rather than
     * delivered as an empty body.
     */
    private fun sendHandoffOf(entry: CommissioningHistoryEntry, settings: HomeAssistantSettings) {
        val text = entry.handoffRecordText?.takeIf { it.isNotBlank() }
        val record = text?.let {
            runCatching { HandoffRecordView.parse(it) }
                .onFailure { failure -> appendLog("the record on that row no longer parses: ${failure.message}", LogKind.ERROR) }
                .getOrNull()
        }
        if (record == null) {
            _state.update { it.copy(handoffNotice = "HA_RECORD_UNKEPT", handoffDetail = null) }
            appendLog(
                if (text == null) "that row kept no hand-off record, only its pairing code"
                else "the record kept on that row no longer parses",
                LogKind.WARN,
            )
            return
        }
        deliverHandoffNow(settings, record, entry.ssid, entry.bleAddress, entry.id, entry.fabricIdHex)
    }

    /**
     * *Clear the list*, twice. The first press asks, because this list is the only record these runs left on the phone
     * — the devices keep their own state and the fabrics keep theirs — and a control that empties a log on one press is
     * a control somebody empties by accident while looking for one row in it.
     */
    fun clearHistory() {
        if (!_state.value.historyClearConfirmOwed) {
            _state.update { it.copy(historyClearConfirmOwed = true, historyNotice = null, historyCleared = null) }
            return
        }
        val removed = historyStore.clear()
        refreshHistory()
        _state.update { it.copy(historyClearConfirmOwed = false, historyCleared = removed, historyNotice = null) }
        appendLog("history: cleared $removed rows", LogKind.INFO)
    }

    /** The copy press's own answer: what left the phone was the row, pairing code included. */
    fun historyCopied() {
        _state.update { it.copy(historyNotice = "HISTORY_COPIED") }
    }
    // endregion


    // region the ending's clock

    private var clockJob: Job? = null

    /**
     * Starts the one-second clock an ending reads its deadlines off, on the screen that draws the ending. Owned by the
     * ViewModel's lifetime: a deadline nobody can see should not cost a wake-up, and a ticker outliving the
     * composable would keep advancing a state for a screen that has gone.
     */
    fun startClock() {
        if (clockJob?.isActive == true) return
        clockJob = viewModelScope.launch {
            while (true) {
                tickClock()
                delay(CLOCK_TICK_MILLIS)
            }
        }
    }

    fun stopClock() {
        clockJob?.cancel()
        clockJob = null
    }

    /**
     * Advances the reading every deadline on this screen is compared against. Split from the ticker so a test can
     * carry a window across its own expiry without waiting a second for it — and so the lapse is a state change
     * rather than a string that happens to be recomposed at the wrong moment.
     */
    fun tickClock(nowEpochSeconds: Long = epochSecondsNow()) {
        if (_state.value.nowEpochSeconds == nowEpochSeconds) return
        _state.update { it.copy(nowEpochSeconds = nowEpochSeconds) }
    }

    // endregion

    override fun onCleared() {
        scanner.stopLeScan()
        keepAlive?.release()
        provisionJob?.cancel()
        pendingSignIn?.listener?.close()
        pendingSignIn = null
        SignInLegService.end(getApplication())
        stopClock()
        super.onCleared()
    }

    companion object {
        /** The tag the run's trail is written under: logcat is where its lines land, since the screen states steps. */
        const val RUN_LOG_TAG = "matterble-run"

        /**
         * The system setting carrying this phone's own Bluetooth idle timeout, in milliseconds. Read rather than
         * written: an app that changed a system setting for one run would be a rude guest, and the advisory this
         * feeds only tells the person where to change it.
         */
        private const val BLUETOOTH_OFF_TIMEOUT_SETTING = "bluetooth_off_timeout"

        /** A ceiling on the wake lock, not a wait: no step of a run needs this long, and a coroutine that dies
         *  before its release must not leave the CPU awake indefinitely. */
        private const val RUN_WAKE_LOCK_CEILING_MS = 10L * 60 * 1000

        /**
         * How often a sign-in's exchange is asked of the instance. Three, because the failure being answered here is the
         * phone withholding a socket and not a server refusing a request: the same code and the same answer are worth
         * two further asks and nothing more.
         */
        private const val SIGNIN_EXCHANGE_ATTEMPTS = 3

        /** The pause between those asks, growing with the attempt and kept in seconds: a code is single-use. */
        private const val SIGNIN_RETRY_BACKOFF_MS = 1_500L

        /**
         * How often the finish screen's clock advances. One second: a window deadline is stated in seconds, and a
         * faster tick would be a recomposition for a digit that has not changed.
         */
        private const val CLOCK_TICK_MILLIS = 1_000L

        /**
         * How long the run keeps asking the device how many administrators it counts, once the server has said it
         * commissioned the device. This is a confirmation and not a race — the server's answer has already arrived — so
         * the budget exists for the cheaper reason that each reading costs a CASE session with a device that may be
         * slow to answer, and a fabric table that has not propagated yet is worth reading a second time rather than
         * reporting as a server that lied.
         */
        private const val TAKE_WAIT_POLLS = 24
        private const val TAKE_WAIT_INTERVAL_MS = 5_000L
        private const val FIRST_TAKE_POLL_DELAY_MS = 2_000L

        /**
         * How long a browse for Home Assistant's own announcement runs before the phone concludes nothing answered. It
         * is a budget and not a timeout: mDNS is best-effort on a busy or VLAN-split home network, so the number is
         * "long enough that a server which is there has answered twice" rather than "long enough to be sure" — and the
         * honest end of a browse with nothing in it is a sentence and an address field, not a spinner.
         */
        private const val DISCOVERY_BUDGET_MS = 6_000L

        /**
         * How long *Test*'s confirmation stays. Long enough to be read as the answer to the press — the press is what
         * it is about — and short enough that it never has to age into a claim about the present.
         */
        private const val HANDOFF_TEST_ACK_MS = 6_000L

        /**
         * The lifespan asked for when the sign-in mints the token this app keeps. Ten years is what Home Assistant's own
         * profile page offers, and the alternative — a refresh token — is the credential Home Assistant expires after
         * ninety days unused, which is the gap between two devices bought for the same house.
         */
        private const val TOKEN_LIFESPAN_DAYS = 3_650

        /**
         * The page *Finish in Home Assistant* opens: the Matter integration's device page rather than the front door,
         * because a person walking in with a pairing code belongs at the screen that asks for one. Bench item: Home
         * Assistant's frontend owns these routes and this one has moved before.
         */
        private const val MATTER_PAGE_PATH = "/config/matter"

        /**
         * The saved sticker's width in pixels. A file meant to be printed, or photographed off somebody else's
         * screen, is drawn by the same rule the screen draws by: whole modules, as many as the room asked for.
         */
        private const val SAVE_WIDTH_PX = 1024
    }
}

/** API 33, where a notification this app already builds has to be granted before the phone will show it. */
private const val API_LEVEL_NOTIFICATION_PERMISSION = 33

private const val PERMISSION_POST_NOTIFICATIONS = "android.permission.POST_NOTIFICATIONS"

/** What the screen's own *Give up* reports as the reason the wait ended. */
private const val GIVEN_UP_ON_THIS_PHONE = "given up on this phone"

/**
 * What a press on the Commissioning tab does to the flow: a run that has ended is left behind and discovery starts
 * again, a run still on the wire keeps its screen. Split out of [MatterViewModel.selectTab] because reaching an ended
 * run through the ViewModel means a commissioned device, while the rule itself is a pair of states — and it is the
 * rule that decides whether the tab means *show me the next device* or *throw my run away*.
 *
 * Stated over [UiState.success] rather than over a step because the run and its ending are one screen now: what a
 * press walks away from is a run that produced its outcome, and that is a fact about the run, not about which of two
 * screens is up.
 */
internal fun pressEndsSettledRun(state: UiState, tab: MainTab): Boolean =
    tab == MainTab.COMMISSIONING && state.success != null

/**
 * Whether this state is a screen the phone has to stay awake on. A commissioning run is a conversation with a device
 * and with a network, and the phone joining its own bed in the middle of one costs more than the run: screen-off
 * defers a BLE scan, and a phone that has been dozing long enough takes the network away from the app that is still
 * trying to commit over it — which is a run reporting an unreachable device for no fault of the device. So the window
 * flag is held for as long as any wire is live, and no longer: a phone left on the finish screen or the scan list is a
 * phone that may as well sleep.
 *
 * The four states below are every wire this app holds: the commissioning run, the fabric removal and window re-open
 * against a device already on the network, and the hand-off post to a server. All three of the latter are network
 * conversations the person watches a spinner on, and the run's wake lock (see [RUN_WAKE_LOCK_CEILING_MS]) keeps the
 * CPU for the first and the hand-off leg of a run; the screen flag is what keeps the screen, which is a different
 * request and the one the phone otherwise grants itself.
 */
internal fun keepsScreenAwake(state: UiState): Boolean =
    state.provisioning || state.fabricBusy || state.windowBusy || state.handoffBusy

/** The steps a selected device is worth holding the radio for: the code form, the network form, and a failed run. */
private val RADIO_HOLD_STEPS = setOf(UiStep.SETUP_CODE, UiStep.WIFI, UiStep.PROGRESS)

/** How long a silent switch-back is trusted before the system prompt is asked instead. */
private const val RADIO_REARM_GRACE_MS = 4_000L

/**
 * The introduction's facts, read off the state and from nowhere else: the state already mirrors the kept
 * credential, the hand-off settings, the grant snapshot and the adapter, so the checklist needs no store of its
 * own and cannot say something the Settings tab contradicts a second later.
 */
internal fun UiState.setupFacts(): SetupFacts = SetupFacts(
    blePermissionsGranted = !blePermissionsMissing,
    // `bluetoothOff` is only ever claimed once the grants are in place, so an unmeasured adapter reads as
    // "not switched off" here and the Bluetooth row is then decided by the grant, which is the half that gates.
    bluetoothOn = !bluetoothOff,
    permissionRefusal = permissionRefusal,
    keptNetworkSsid = storedCredential?.ssid,
    networkDeclined = networkDeclined,
    // The event a hand-off would fire, or nothing when no server is named: the checklist row is about whether there is
    // a server to hand to at all, and the event type behind that answer never changes.
    handoffServerUrl = handoffSettings.handoffTarget,
    serverDeclined = serverDeclined,
    matterReady = matterReady,
    introductionComplete = introductionComplete,
)

/**
 * The request a run is asked for, assembled from the screen's state: what the forms fill and what drive mode fills,
 * turned into what goes on the wire. Split out of [MatterViewModel.startProvisioning] because the state is the only
 * part of a run a JVM test can reach — the rest needs a link — and the one thing worth pinning there is that an
 * option the screen or an extra set is a field of the request and not a line in a log.
 * The phone's own address is the caller's to supply: reading a network interface is a question about the machine,
 * not about the screen, and this function stays the mapping a JVM test can reach.
 */
internal fun provisionRequestOf(
    snapshot: UiState,
    passcode: Int,
    ownAddress: String? = null,
): MatterProvisioner.Request {
    // The network the run asks for, in the form the device's driver expects it. A Thread run with no parsed
    // dataset cannot get here - `startProvisioning` refuses the press first - so the guard is a net, not a path.
    val network = when (snapshot.networkType) {
        NetworkType.WIFI -> NetworkTarget.Wifi(
            ssid = snapshot.ssid.trim(),
            passphrase = passphraseFor(snapshot.security, snapshot.passphrase),
            hidden = snapshot.hiddenNetwork,
        )
        NetworkType.THREAD -> NetworkTarget.Thread(
            dataset = snapshot.threadDataset
                ?: throw IllegalStateException("a Thread run was asked for with no dataset"),
        )
    }
    return MatterProvisioner.Request(
        passcode = passcode,
        network = network,
        country = snapshot.country,
        completeCommissioning = snapshot.completeCommissioning,
        expireFailsafeNow = snapshot.expireFailsafeNow,
        tolerateNoCase = snapshot.tolerateNoCase,
        probeCaseVariants = snapshot.probeCaseVariants,
        location = snapshot.location,
        // Debug builds only; the run trail mirrors to logcat, and the protocol module prints the two
        // credential-carrying commands with the key reduced to its length (§13.6).
        traceMessages = BuildConfig.DEBUG,
        ownAddress = ownAddress,
    )
}

/**
 * One answer the finish screen has strings for: the notice code `strings.xml` renders, the device's own words to
 * quote beside it, the line the trail gets, and what the answer costs this phone. [clearsRecord] is the kept
 * record going with it — a consequence of the answer, which is why it travels with the answer rather than being
 * re-derived from a notice code somewhere the state is written.
 */
internal data class FinishNotice(
    val code: String,
    val detail: String?,
    val trail: String,
    val kind: LogKind,
    val clearsRecord: Boolean = false,
)


/**
 * What re-running Stage B did. A record is a hand-off only when the device opened a window on it: the
 * stage-and-hold row produces one that announces nothing new and a refusal produces none at all, so both land on
 * the refusal notice. The device's status is quoted in the space it arrived in — this cluster's codes or the
 * interaction model's, which share no numbering.
 */
internal fun windowNoticeOf(outcome: HandoffStage.Outcome): FinishNotice = if (outcome.windowOpen) {
    FinishNotice(
        code = "WINDOW_REOPENED",
        detail = null,
        trail = "a window is open again on this fabric; the record above is the new one",
        kind = LogKind.INFO,
    )
} else {
    FinishNotice(
        code = "WINDOW_REFUSED",
        detail = outcome.status?.describe(AdministratorCommissioningError::name) ?: outcome.mode.reason,
        trail = "the device kept its window closed; the fabric, the address and the record above are unchanged",
        kind = LogKind.WARN,
    )
}

/**
 * A Stage B re-run that never reached a command. The device said nothing, so the notice carries the reason: an
 * address the device has moved away from is the usual one, and the stale-record advice belongs to the screen.
 */
internal fun windowFailureNotice(failure: Throwable): FinishNotice = FinishNotice(
    code = "WINDOW_UNREACHABLE",
    detail = failure.message ?: failure.javaClass.simpleName,
    trail = "the device could not be reached to open a window: ${failure.message ?: failure.javaClass.simpleName}",
    kind = LogKind.ERROR,
)

/**
 * What a run was aimed at, held from the moment it is asked for to the moment it ends, so the row it leaves can name
 * the device. Taken when the run starts rather than when it finishes: by then the screen has been through a progress
 * card, and a run that failed has left its device selected and its own outcome nowhere — the identity is the part of
 * the row that must not depend on how the run went.
 */
private data class RunContext(
    val bleAddress: String?,
    val deviceName: String?,
    val vendorId: Int?,
    val productId: Int?,
    val discriminator: Int?,
    val ssid: String?,
    val security: String,
    val hiddenNetwork: Boolean,
) {
    companion object {
        fun of(snapshot: UiState): RunContext {
            val advertisement = snapshot.selected
            return RunContext(
                bleAddress = advertisement?.address,
                deviceName = advertisement?.name,
                vendorId = advertisement?.vendorId?.takeIf { advertisement.hasVendorProduct },
                productId = advertisement?.productId?.takeIf { advertisement.hasVendorProduct },
                discriminator = advertisement?.longDiscriminator,
                // The network the run joins, named the way its screen names it: the SSID for a Wi-Fi run,
                // the Thread network name for a Thread one, so the history row identifies the network either way.
                ssid = when (snapshot.networkType) {
                    NetworkType.WIFI -> snapshot.ssid.trim().takeIf { it.isNotEmpty() }
                    NetworkType.THREAD -> snapshot.threadDataset?.networkName
                },
                security = storedNameFor(snapshot.security),
                hiddenNetwork = snapshot.hiddenNetwork,
            )
        }
    }
}
