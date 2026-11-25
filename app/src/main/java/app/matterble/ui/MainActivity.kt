package app.matterble.ui

import android.annotation.SuppressLint
import android.app.ActivityOptions
import android.app.PendingIntent
import android.bluetooth.BluetoothAdapter
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.util.Log
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.ActivityResultLauncher
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.browser.customtabs.CustomTabsClient
import androidx.browser.customtabs.CustomTabsIntent
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.matterble.scan.PERMISSION_BLUETOOTH_CONNECT
import app.matterble.scan.PERMISSION_BLUETOOTH_SCAN
import android.Manifest.permission.POST_NOTIFICATIONS as PERMISSION_POST_NOTIFICATIONS
import app.matterble.scan.PERMISSION_CAMERA
import app.matterble.scan.missingBlePermissions
import app.matterble.scan.wifiScanPermissions
import app.matterble.setup.SetupIntent

/**
 * Single Activity: renders the tabbed root ([RootScreen]) over the [MatterViewModel] state and owns what an Activity
 * must own — the runtime permission launcher, the system "allow Bluetooth?" prompt and the "no scanning while
 * stopped" rule. All provisioning state lives in the ViewModel, so rotation detaches and reattaches the UI without
 * interrupting a run.
 */
class MainActivity : ComponentActivity() {

    private val viewModel: MatterViewModel by viewModels()

    /** Set by a drive-mode launch; consumed by [AutoRunEffect]. */
    private var autoRun by mutableStateOf<AutoRunRequest?>(null)

    /** The fabric-side bench leg of the same launch ([FabricBenchEffect]); null unless asked for. */
    private var fabricBench by mutableStateOf<FabricBenchRequest?>(null)

    /** The socket leg of the same launch ([TakeBenchEffect]): the hand-off server asked on its own. */
    private var takeBench by mutableStateOf<TakeBenchRequest?>(null)

    /** Counts delivered intents, so `AutoRunEffect` restarts on a relaunch whose extras are unchanged. */
    private var autoRunGeneration by mutableStateOf(0)

    /** Set once a permission dialog has been answered, consumed by the next report. */
    private var bleDialogDelivered = false

    private var pendingPurpose: PermissionPurpose? = null

    /**
     * System dialog for the runtime permissions. Its answer is reported twice over: the grant snapshot, and the
     * fact that a dialog was put in front of somebody and they answered it, which is the only thing that can
     * distinguish *never asked* from *asked and refused for good* — Android's own rationale answer is the same false
     * for both.
     */
    private val permissionLauncher =
        registerForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) {
            val purpose = pendingPurpose
            pendingPurpose = null
            bleDialogDelivered = true
            reportPermissions()
            if (purpose != null) viewModel.onPermissionRequestSettled(purpose)
        }

    /**
     * System dialog that switches Bluetooth on. [BluetoothAdapter.ACTION_REQUEST_ENABLE] needs no system
     * privilege, only BLUETOOTH_CONNECT from API 31 on — which the permission flow has settled before
     * anything asks to enable. The result code is ignored: the adapter itself is asked what happened.
     */
    private val enableBluetoothLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
            viewModel.onBluetoothEnablePromptDispatched()
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Transparent system bars over the app's own background. From API 35 on insets are not opt-out, so asking here
        // keeps the bar-icon contrast rule explicit instead of inheriting whatever the platform happens to default to.
        enableEdgeToEdge()
        autoRun = autoRunRequestOf(intent)
        fabricBench = fabricBenchRequestOf(intent)
        takeBench = takeBenchRequestOf(intent)
        takeGiveUpFrom(intent)
        autoRunGeneration = 1
        // A scripted launch is a bench cycle and not a first journey, so the introduction steps aside for it without
        // being consumed by it: README §"Usage" promises that no screen has to be watched and that the permissions
        // are already granted, and a welcome surface in front of `am start` would break both by sitting there
        // silently while a run timed out behind it.
        if (autoRun != null || fabricBench != null || takeBench != null) viewModel.openGateForSession()
        setContent {
            MatterBleTheme {
                // Held for as long as a wire is live, and only then: see [keepsScreenAwake].
                KeepScreenOnEffect(viewModel)
                PermissionRequestEffect()
                BluetoothEnableEffect(viewModel, enableBluetoothLauncher)
                AutoRunEffect(viewModel, autoRun, autoRunGeneration)
                FabricBenchEffect(viewModel, fabricBench, autoRunGeneration)
                TakeBenchEffect(viewModel, takeBench, autoRunGeneration)
                SetupIntentEffect(viewModel)
                BrowserHandoffEffect(viewModel)
                RootScreen(viewModel)
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        // A relaunch has to start another run even when its extras are identical, so the effect is keyed on a
        // generation counter rather than on the request itself, which compares equal by design.
        setIntent(intent)
        autoRun = autoRunRequestOf(intent)
        fabricBench = fabricBenchRequestOf(intent)
        takeBench = takeBenchRequestOf(intent)
        autoRunGeneration++
        takeGiveUpFrom(intent)
    }

    /**
     * The notification's *Give up* lands here rather than on a receiver of its own: `singleTop` means the action finds
     * the window that is already up, and the wait it ends belongs to the ViewModel inside this Activity. Consumed on
     * the spot, because the window the person is looking at has to be re-rendered as *not waiting* and the next
     * relaunch of the app must not be told to give up a sign-in that ended hours ago.
     */
    private fun takeGiveUpFrom(intent: Intent) {
        if (!intent.getBooleanExtra(EXTRA_GIVE_UP_SIGN_IN, false)) return
        intent.removeExtra(EXTRA_GIVE_UP_SIGN_IN)
        viewModel.giveUpSignIn()
    }

    override fun onStart() {
        super.onStart()
        // Adapter monitoring starts first: the permission report derives the "Bluetooth is off" banner and
        // may auto-start a scan, and both would treat a never-read adapter state as switched off.
        viewModel.onForeground()
        reportPermissions()
    }

    override fun onStop() {
        viewModel.onStopped()
        super.onStop()
    }

    /**
     * Reports the granted snapshot with what this Activity is the only witness to: whether a dialog was answered,
     * and whether Android would explain a further request. The delivered mark is consumed here, so the report after
     * an unrelated `onStart` says *nothing new happened* rather than re-refusing the same dialog forever — the
     * ViewModel keeps the durable mark of having asked at all.
     */
    private fun reportPermissions() {
        val granted = currentlyGrantedPermissions().toSet()
        val rationaleShown = missingBlePermissions(granted).any { shouldShowRequestPermissionRationale(it) }
        viewModel.onPermissionsResult(granted, dialogAnswered = bleDialogDelivered, rationaleShown = rationaleShown)
        bleDialogDelivered = false
    }

    /** Full granted snapshot (not just the dialog's delta) keeps the ViewModel's view consistent. */
    private fun currentlyGrantedPermissions(): List<String> = ALL_ASKABLE_PERMISSIONS.filter { permission ->
        checkSelfPermission(permission) == PackageManager.PERMISSION_GRANTED
    }

    @Composable
    private fun PermissionRequestEffect() {
        val request by viewModel.permissionsToRequest.collectAsStateWithLifecycle()
        LaunchedEffect(request) {
            val pending = request ?: return@LaunchedEffect
            val (permissions, purpose) = pending
            if (permissions.isNotEmpty()) {
                pendingPurpose = purpose
                permissionLauncher.launch(permissions.toTypedArray())
            }
            viewModel.onPermissionRequestDispatched()
        }
    }

    companion object {
        /** The notification action's mark: the wait it ends belongs to this Activity's ViewModel, so the intent that
         *  carries it is handled here and the extra is removed as it is read. */
        const val EXTRA_GIVE_UP_SIGN_IN = "app.matterble.extra.GIVE_UP_SIGN_IN"

        /**
         * What this Activity is willing to ask for, which is also the set the ViewModel's granted snapshot is
         * drawn from — a permission the snapshot omits reads as never granted no matter how many dialogs clear
         * it, so every permission anything gates on has to be named here. The Wi-Fi half is one list for both
         * surfaces that ask: from API 33 it holds NEARBY_WIFI_DEVICES *and* fine location, because the scan APIs
         * the *Nearby networks* picker reads keep checking location after 33 (see
         * [app.matterble.scan.wifiScanPermissions]), and a snapshot that asked only for the nearby-devices
         * permission is how that picker came to report an empty room from a phone with every toggle it owns on.
         */
        val ALL_ASKABLE_PERMISSIONS: List<String> = buildList {
            add(PERMISSION_BLUETOOTH_SCAN)
            add(PERMISSION_BLUETOOTH_CONNECT)
            add(PERMISSION_CAMERA)
            // From 33 a notification this app builds is created and thrown away unless this is held; the sign-in leg
            // asks for it at the press whose wait it would describe, and the snapshot has to be able to say whether it
            // was ever granted, or every press would raise a dialog that no longer appears.
            if (Build.VERSION.SDK_INT >= 33) add(PERMISSION_POST_NOTIFICATIONS)
            addAll(wifiScanPermissions(Build.VERSION.SDK_INT))
        }
    }
}

/**
 * Material You colour scheme, dynamic on the device. The `Surface` is load-bearing: `MaterialTheme` alone
 * puts no content colour into the composition, so a bare `Text` falls back to black and disappears against
 * the dark background - only labels inside components that set their own colour survived.
 */
@Composable
private fun MatterBleTheme(content: @Composable () -> Unit) {
    val context = LocalContext.current
    val scheme = if (isSystemInDarkTheme()) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
    MaterialTheme(colorScheme = scheme) {
        Surface(modifier = Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background, content = content)
    }
}

/** Shows the enable dialog once per request; it is not re-shown while the same request is outstanding. */
@Composable
private fun BluetoothEnableEffect(viewModel: MatterViewModel, launcher: ActivityResultLauncher<Intent>) {
    val requested by viewModel.bluetoothEnableRequested.collectAsStateWithLifecycle()
    LaunchedEffect(requested) {
        if (requested) launcher.launch(Intent(BluetoothAdapter.ACTION_REQUEST_ENABLE))
    }
}

/**
 * Holds `FLAG_KEEP_SCREEN_ON` on this window while a run or a wire action is on the wire.
 *
 * The app already holds a partial wake lock for a commissioning run, and that lock is not this: a partial wake lock
 * keeps the CPU running while the screen is off, and it is the *screen* going dark that costs a run. Screen-off defers
 * a BLE scan the stack was asked to perform, and long enough asleep it takes the network away from a backgrounded app
 * — which is why a run that stopped with the screen dark reports the device as unreachable. A person standing at the
 * progress ring watching a two-minute join should not have to hold the phone awake with a thumb, and this is the flag
 * Android provides for exactly that request: no permission, no system setting changed behind the person's back, and
 * given back the moment the state that needed it is gone — including when the activity pauses, since the flag is the
 * window's and a covered window is not holding anything.
 *
 * Set on the view rather than on the window directly because that is the supported route from a composition: the view
 * applies its own keep-screen-on state to the window it is attached to, and this view is the composition's root.
 */
@Composable
private fun KeepScreenOnEffect(viewModel: MatterViewModel) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    val view = LocalView.current
    val awake = keepsScreenAwake(state)
    DisposableEffect(awake) {
        view.keepScreenOn = awake
        onDispose { view.keepScreenOn = false }
    }
}

/**
 * The two system pages the introduction can send somebody to, launched by the Activity that owns the window: the
 * permission page, for a nearby-devices refusal Android will not raise a dialog about again, and Bluetooth settings,
 * for a phone whose idle timeout is short enough to interrupt a run. Both are fire-and-forget — what came back from
 * either is re-read from the permission snapshot and the adapter state rather than from an activity result, which is
 * the same reason the enable prompt above ignores its result code.
 */
@Composable
private fun SetupIntentEffect(viewModel: MatterViewModel) {
    val requested by viewModel.setupIntent.collectAsStateWithLifecycle()
    val context = LocalContext.current
    LaunchedEffect(requested) {
        val intent = requested ?: return@LaunchedEffect
        runCatching { context.startActivity(setupSettingsIntent(intent, context.packageName)) }
        viewModel.onSetupIntentDelivered()
    }
}

/** The page a request stands for. Kept out of the composable above so the pair is readable as a table. */
private fun setupSettingsIntent(request: SetupIntent, packageName: String): Intent = when (request) {
    SetupIntent.APP_PERMISSIONS -> Intent(
        Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
        Uri.parse("package:$packageName"),
    )

    SetupIntent.BLUETOOTH_SETTINGS -> Intent(Settings.ACTION_BLUETOOTH_SETTINGS)
}

/**
 * The two pages this app opens a browser at and keeps nothing about: the sign-in page, which belongs to Home Assistant
 * and answers by redirecting at a port this app is listening on rather than at this activity, and the Matter device
 * page, which is where a hand-off that a person finishes themselves gets finished. Both are one-shot slots in the
 * ViewModel rather than navigation, because the page runs in the browser's process either way and this window cannot
 * see what happens inside it — the sign-in's answer arrives on that socket, or it does not arrive.
 *
 * The page is opened in a tab attached to this app's window — the Custom Tabs service, which is how the Nextcloud and
 * GitHub mobile apps present the same kind of sign-in — because a hand-off to the default browser loses the person's
 * place: the browser keeps the foreground after the redirect, its own tabs and history are in the way, and on a phone
 * with more than one browser the page can land in a different one from the one that holds the session. A captive tab
 * keeps the credential page in the browser's sandbox, where the password belongs, while the window in front of the
 * person stays this app's. The tab is still another app's rendering: nothing here reads anything out of it, and the
 * answer still comes in over the loopback socket in [app.matterble.handoff.SignInListener].
 *
 * The hand-off to the default browser stays as the fallback rather than as the rule, because a Custom Tabs service is
 * something a browser has to choose to ship — a vanilla GrapheneOS with a bare Chromium and no browser at all is a
 * configuration this app has to survive. `runCatching` because a phone with no browser installed is a real one, and
 * the notice the ViewModel already set stands as the answer either way.
 */
@Composable
private fun BrowserHandoffEffect(viewModel: MatterViewModel) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    val context = LocalContext.current
    LaunchedEffect(state.authorizeUrl, state.haPageUrl) {
        val url = state.authorizeUrl ?: state.haPageUrl ?: return@LaunchedEffect
        val captive = runCatching { openInCaptiveTabOrBrowser(context, url) }
        Log.i(
            MatterViewModel.RUN_LOG_TAG,
            if (captive.getOrNull() == true) "opened the page in a tab inside this app"
            else "handed the page to the browser",
        )
        if (state.authorizeUrl != null) viewModel.onAuthorizeUrlDelivered() else viewModel.onHaPageUrlDelivered()
    }
}

/**
 * Opens [url] in a tab owned by this app when some installed browser serves the Custom Tabs service, and otherwise
 * hands the URL to the default browser as before. Returns which of the two happened, so the run's trail can say so.
 *
 * The package lookup is the whole capability check: the Custom Tabs client resolves the service through the package
 * manager, which is what the `<queries>` entry in the manifest exists to make possible, and a null answer means no
 * browser on this phone offers the service. No task flag is set here: the launch carries its own, which is what lets
 * the same call stand whether the browser's tab activity joins this task or starts its own.
 */
internal fun openInCaptiveTabOrBrowser(context: Context, url: String): Boolean {
    val browserPackage = CustomTabsClient.getPackageName(context, null)
    if (browserPackage == null) {
        context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        return false
    }
    CustomTabsIntent.Builder()
        .setShowTitle(true)
        .build()
        .launchUrl(context, Uri.parse(url))
    return true
}

/**
 * The launch this app will try at the end of a sign-in: written while the answer is still in flight, spent the
 * moment it arrives, when the window is wanted back.
 *
 * Bringing a backgrounded app forward is refused by default on every recent platform version — measured against
 * this bench on 2026-11-13, a sign-in completed behind the browser's tab and every route this function and its
 * send-time companion were offered ended in `Background activity launch blocked`: the direct launch, the
 * creation-time flag, and the sender-named allowed mode alike, the last printed as `resultIfPiSenderAllowsBal:
 * BAL_BLOCK`. The one exemption the platform did honor — the launch finally landed, with the browser's tab
 * stranded behind the returned window — belongs to an app holding *Display over other apps*, which the sign-in's
 * trail calls out when it is missing. The grant routes stay because they are free and other builds honor them.
 */
internal fun bringForwardGrant(context: Context): PendingIntent? = runCatching {
    val intent = Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
        PendingIntent.getActivity(context, 0, intent, PendingIntent.FLAG_IMMUTABLE)
    } else {
        // 0x20 is PendingIntent.FLAG_ALLOW_BACKGROUND_ACTIVITY_STARTS on the API levels (26..33) that still
        // answer to it: there the grant is a creation-time flag, and the send below needs no options at all. The bit
        // was never published at those levels — the platform shares it with `Intent` under the same value — so lint is
        // right that it is not one of the named ones, and the code is right that this is the bit those levels read.
        @Suppress("WrongConstant")
        val grant = PendingIntent.getActivity(context, 0, intent, PendingIntent.FLAG_IMMUTABLE or 0x20)
        grant
    }
}.onFailure { Log.w(MatterViewModel.RUN_LOG_TAG, "window-forward grant not bought: ${it.javaClass.simpleName}: ${it.message}") }
    .getOrNull()

/**
 * The launch options that carry this app's own return, named at the moment of the send. API 34+ checks the mode
 * there: attached at creation it is rejected outright (`pendingIntentBackgroundActivityStartMode must not be set
 * when creating a PendingIntent`), and the older boolean grant registers as `balAllowedByPiCreator` only to be
 * measured to `BAL_BLOCK` for anything targeting 34+. Naming the allowed mode when the send is made is the
 * escape hatch left for exactly this — a completed job bringing its own screen back.
 */
internal fun bringForwardSendOptions(): Bundle? =
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
        ActivityOptions.makeBasic().apply {
            setPendingIntentBackgroundActivityStartMode(ActivityOptions.MODE_BACKGROUND_ACTIVITY_START_ALLOWED)
        }.toBundle()
    } else {
        null
    }

/**
 * Spends the grant, naming the launch mode at the moment of the send on the platform levels that check it there. API 34
 * added the overload that takes those options, and the guard on the argument is what makes calling it safe: [options] is
 * null below that level, where the no-argument overload — the one the platform has carried since the beginning — is what
 * runs. Lint will not follow the argument's provenance, so the suppression is this function's, and this function's only
 * job is to be the one place that argument is spent.
 */
@SuppressLint("NewApi")
internal fun PendingIntent.spentBy(options: Bundle?) {
    if (options == null) send() else send(options)
}

/**
 * Brings this app's own window back in front for the second half of a sign-in, which is the half the person never
 * sees and the half that has to reach the LAN. The browser that carried the password keeps the foreground when it
 * hands the code back over the redirect, and the tab it then holds — a page saying the answer arrived — is a wall
 * between the person and the screen that knows what happened; the same backgrounding also costs the exchange its
 * route to a local address, which is the timeout [app.matterble.handoff.SignIn] measures against the bench.
 *
 * The call belongs to the moment the answer arrives rather than to any screen watching for it: while the browser is
 * up this activity is stopped, and a screen that observes its own wake-up through lifecycle-collected state learns
 * of the answer only after the person has already come back by hand — which is precisely how the tab came to need
 * closing by hand. The ViewModel spends [bringForwardGrant] at that instant
 * ([MatterViewModel]'s `routeSignInAnswer`) and falls back to this direct launch when no grant was bought; the
 * direct call rides on the exemptions of the moment — a [SignInLegService] that newer platform versions have been
 * seen to ignore — so it costs nothing to try.
 * `singleTop` in the manifest means either route lands as `onNewIntent` on the window that is already up rather
 * than as a second copy of the screen, and the sign-in's own busy state is what the person sees when it arrives.
 */
internal fun bringOwnWindowForward(context: Context) {
    runCatching {
        context.startActivity(
            Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
        )
    }
}
