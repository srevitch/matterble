package app.matterble.ui

import app.matterble.R
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.union
import androidx.compose.foundation.layout.ime
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.AddHome
import androidx.compose.material.icons.filled.History
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextAlign
import androidx.lifecycle.compose.collectAsStateWithLifecycle

/**
 * The bottom bar and the three things behind it.
 *
 * The bar is a second axis over the app, not a replacement for the flow: [UiStep] still says where a commissioning run
 * has got to, and the Commissioning tab shows that step wherever it is. What the tab adds is the rule the flow cannot
 * state for itself — that a run which has *finished* is finished, and the next thing a person wants from the tab is the
 * scan list, so pressing it from a settled state goes back to Bluetooth discovery instead of re-showing a card for a
 * device somebody else now owns. A run still on the wire is never thrown away by a tab press; the progress screen stays
 * where it is, on the tab it belongs to.
 *
 * The bar is drawn under the content rather than behind it, and each screen still insets itself: from API 35 on
 * edge-to-edge is not opt-out, and the screens already owned that rule before this bar existed.
 */
@Composable
fun RootScreen(viewModel: MatterViewModel) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    // The camera is an overlay and not a step of the flow. Three screens open it — the pairing code, the network
    // form, and the kept-network draft, which the Settings tab and the introduction share — so it goes over whichever
    // one asked rather than behind whichever tab the person happened to be standing on, and the introduction's own
    // gate cannot hide it either. What is underneath is rebuilt from the ViewModel's state the moment the camera comes
    // down, so nothing is composed twice and nothing is lost by the cover.
    val scanning = state.qrScanning
    if (scanning != null) {
        QrScannerScreen(scanning, viewModel)
        return
    }
    // The introduction is neither a step of the flow nor a tab: it is what stands in front of both, on a phone this
    // app has never been shown on. The bar below is absent while it is up because everything behind that bar is a
    // screen about runs, fabrics and history — a vocabulary this surface exists not to require — and because a
    // first-run tour with a navigation bar is an invitation to leave it before finishing it.
    if (state.gate == Gate.INTRODUCTION) {
        SetupScreen(state, viewModel)
        return
    }
    Column(modifier = Modifier.fillMaxSize()) {
        // The bar pads itself for the gesture bar and — with the keyboard up — for the keyboard, and every screen
        // below pads itself for the safe-drawing insets too. The two rules overlap on the bottom edge and the
        // keyboard alone, so exactly those are consumed here rather than the whole inset set: consuming the top with
        // them leaves the screens below with nothing to clear, and their own title lands under the status bar's
        // icons. Measured on a phone, a screen that took the same bottom edge a second time had its scrollable region
        // left with no height at all once the keyboard came up, the field being typed in cut off by its own label.
        // The introduction and the camera are outside this Box and have no bar under them, so they keep the whole
        // inset.
        Box(modifier = Modifier.weight(1f).consumeWindowInsets(WindowInsets.ime.union(WindowInsets.navigationBars))) {
            when (state.tab) {
                // The flow's screens sit directly behind their tab: a second switch over the same
                // UiStep state added an indirection that only ever had this one caller, and the tab's
                // own rule — that a settled run is over — is stated here, where the tab is decided.
                MainTab.COMMISSIONING -> when (state.step) {
                    UiStep.SCANNING -> ScanScreen(state, viewModel)
                    UiStep.SETUP_CODE -> SetupCodeScreen(state, viewModel)
                    UiStep.WIFI -> WifiScreen(state, viewModel)
                    UiStep.PROGRESS -> CommissioningScreen(state, viewModel)
                }
                MainTab.SETTINGS -> SettingsScreen(state, viewModel)
                MainTab.HISTORY -> HistoryScreen(state, viewModel)
            }
        }
        // The bar is drawn at its content's height, not the component's fixed 80dp: at large system font settings a
        // tab's word wraps onto a second line, and a clipped tail — *Commissio* — leaves the tab's own name unreadable
        // in exactly the setting where reading it matters most. The labels are allowed the second line, and the bar is
        // allowed the height the second line needs.
        NavigationBar(modifier = Modifier.height(IntrinsicSize.Min)) {
            NavigationBarItem(
                selected = state.tab == MainTab.COMMISSIONING,
                onClick = { viewModel.selectTab(MainTab.COMMISSIONING) },
                icon = { Icon(imageVector = Icons.Filled.AddHome, contentDescription = null) },
                label = { TabLabel(stringResource(R.string.tab_commissioning)) },
            )
            NavigationBarItem(
                selected = state.tab == MainTab.SETTINGS,
                onClick = { viewModel.selectTab(MainTab.SETTINGS) },
                icon = { Icon(imageVector = Icons.Filled.Settings, contentDescription = null) },
                label = { TabLabel(stringResource(R.string.tab_settings)) },
            )
            NavigationBarItem(
                selected = state.tab == MainTab.HISTORY,
                onClick = { viewModel.selectTab(MainTab.HISTORY) },
                icon = { Icon(imageVector = Icons.Filled.History, contentDescription = null) },
                label = { TabLabel(stringResource(R.string.tab_history)) },
            )
        }
    }
}

/** A tab's word, wrapped rather than cut: the icon says which tab it is, and this says what it holds. */
@Composable
private fun TabLabel(text: String) {
    Text(
        text = text,
        maxLines = 2,
        textAlign = TextAlign.Center,
    )
}
