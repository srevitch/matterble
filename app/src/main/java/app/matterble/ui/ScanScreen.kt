package app.matterble.ui

import app.matterble.R
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Card
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import app.matterble.protocol.ble.MatterAdvertisement

/**
 * Step 1: permission rationale (BLE only, explained before the dialog), live device list with RSSI,
 * sorted by signal; tapping a device stops the scan and moves on to the pairing code.
 */
@Composable
fun ScanScreen(state: UiState, viewModel: MatterViewModel) {
    ScreenColumn {
        // The whole screen is one list, header and stoppages included: with the title, the hint and both cards fixed
        // above it, a large font scale would leave the device list no height at all and nothing to scroll to reach it.
        LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
            item { ScreenTitle(stringResource(R.string.title_scan)) }
            item { BodyText(stringResource(R.string.body_scan_hint)) }

            // Both stoppages are recoverable in one tap, so each one acts rather than merely reporting: the
            // button runs the system prompt, and the scan resumes on its own once the adapter is up or the
            // permission has been granted. They differ in their words and in nothing else, so the card that
            // holds them is Shared's RationaleCard rather than a second copy of this layout.
            if (state.blePermissionsMissing) {
                item {
                    RationaleCard(
                        titleRes = R.string.title_permission,
                        bodyRes = R.string.body_permission,
                        actionLabelRes = R.string.action_grant_bluetooth,
                        onAct = viewModel::requestBlePermissions,
                    )
                }
            }
            if (state.bluetoothOff) {
                item {
                    RationaleCard(
                        titleRes = R.string.title_bluetooth_off,
                        bodyRes = R.string.body_bluetooth_off,
                        actionLabelRes = R.string.action_enable_bluetooth,
                        onAct = viewModel::requestBluetoothEnable,
                    )
                }
            }

            item {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    if (state.scanning) {
                        CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp)
                    }
                    Text(
                        text = stringResource(if (state.scanning) R.string.state_scanning else R.string.state_scan_stopped),
                        style = MaterialTheme.typography.labelMedium,
                        modifier = Modifier.announcedChange(),
                    )
                    OutlinedButton(
                        onClick = viewModel::startScan,
                        enabled = !state.scanning,
                        modifier = Modifier
                            .padding(start = 8.dp)
                            .touchTarget(),
                    ) {
                        Text(stringResource(R.string.action_rescan))
                    }
                }
            }

            if (state.visibleDevices.isEmpty()) {
                item { BodyText(stringResource(R.string.empty_no_devices)) }
            }
            items(state.visibleDevices, key = { it.address }) { device ->
                DeviceRow(device) { viewModel.selectDevice(device) }
            }
        }
    }
}

/**
 * One advertisement. The identity and the signal are two lines rather than one sentence with a `·` in it: the first is
 * what a person compares against the pairing code in their hand, the second says roughly how far away the device is,
 * and a row that runs them together asks somebody to read a address, a discriminator, a vendor, a product and a signal
 * figure as one fact.
 */
@Composable
private fun DeviceRow(device: MatterAdvertisement, onSelect: () -> Unit) {
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(role = Role.Button, onClick = onSelect),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(2.dp),
        ) {
            Text(text = device.identityDescription, style = MaterialTheme.typography.bodyMedium)
            // The signal is the one part of a scan row that changes with the weather and with where the phone is
            // standing, so it is drawn small and beside nothing else — and it never travels to another screen.
            Text(
                text = stringResource(R.string.label_signal, device.rssiDbm),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}
