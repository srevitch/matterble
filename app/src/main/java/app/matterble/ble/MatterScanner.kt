package app.matterble.ble

import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothManager
import android.bluetooth.le.BluetoothLeScanner
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.BroadcastReceiver
import android.bluetooth.le.ScanRecord
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.ParcelUuid
import android.os.SystemClock
import android.util.Log
import androidx.core.content.ContextCompat

import app.matterble.protocol.ble.MATTER_SERVICE_UUIDS
import app.matterble.protocol.ble.MatterAdvertisement
import app.matterble.protocol.ble.parseMatterServiceData
import app.matterble.scan.PERMISSION_BLUETOOTH_SCAN
import app.matterble.scan.PERMISSION_BLUETOOTH_CONNECT
import app.matterble.scan.canScanBle
import java.util.concurrent.ConcurrentHashMap
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

/**
 * LE scan for Matter commissioning advertisements.
 *
 * Two registrations run side by side: one with a controller-side `ScanFilter` on the Matter service UUID
 * (cheap, batched by the stack) and a raw fallback, because stacks differ in whether the service UUID of a
 * Matter beacon is exposed to the filter at all. Results are parsed with the protocol module's
 * [parseMatterServiceData]; anything it rejects never reaches the UI.
 *
 * The suppression covers every permission-guarded call in this file, and the guard is a check rather than a
 * retry: [startLeScan] refuses to register anything until the caller's granted set carries
 * [PERMISSION_BLUETOOTH_SCAN], so by the time the framework's own check runs behind `startScan` and `stopScan`
 * it is a formality. The per-result path reaches for a device object only to read the address of a beacon this
 * scan was itself granted results for — [ScanResult.device] is the one call there that BLUETOOTH_CONNECT guards
 * — and the manifest declares the scan `neverForLocation`, so no position is derived from these results either.
 */
@SuppressLint("MissingPermission")
class MatterScanner(private val context: Context) {

    private val byAddress = ConcurrentHashMap<String, MatterAdvertisement>()

    /** Addresses whose rejected shape was already described recently. */
    private val lastRejectedLog = ConcurrentHashMap<String, Long>()

    private val _devices = MutableStateFlow<List<MatterAdvertisement>>(emptyList())
    val devices: StateFlow<List<MatterAdvertisement>> = _devices.asStateFlow()

    private val _scanning = MutableStateFlow(false)
    val scanning: StateFlow<Boolean> = _scanning.asStateFlow()

    var onLog: (String) -> Unit = {}

    /**
     * Live adapter state. A receiver is the only way to notice the user switching Bluetooth on from the
     * system UI, so this is a flow rather than a poll of [BluetoothAdapter.isEnabled]. It is seeded from
     * the adapter at construction: an unread value would make every cold start look like Bluetooth had
     * been switched off, and whether to ask the user to switch it on is the first decision the app makes.
     */
    private val _adapterEnabled = MutableStateFlow(bluetoothManager?.adapter?.isEnabled == true)
    val adapterEnabled: StateFlow<Boolean> = _adapterEnabled.asStateFlow()

    private var adapterRegistered = false

    private val adapterStateReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent?.action != BluetoothAdapter.ACTION_STATE_CHANGED) return
            val state = intent.getIntExtra(BluetoothAdapter.EXTRA_STATE, BluetoothAdapter.STATE_OFF)
            applyAdapterState(state == BluetoothAdapter.STATE_ON)
        }
    }

    /** Tracks adapter transitions while the UI is in the foreground; pair with [stopAdapterMonitoring]. */
    fun startAdapterMonitoring() {
        refreshAdapterState()
        if (adapterRegistered) return
        ContextCompat.registerReceiver(
            context,
            adapterStateReceiver,
            IntentFilter(BluetoothAdapter.ACTION_STATE_CHANGED),
            ContextCompat.RECEIVER_NOT_EXPORTED,
        )
        adapterRegistered = true
    }

    fun stopAdapterMonitoring() {
        if (!adapterRegistered) return
        runCatching { context.unregisterReceiver(adapterStateReceiver) }
        adapterRegistered = false
    }

    /** Re-reads the adapter outside the receiver, e.g. straight after the system enable prompt. */
    fun refreshAdapterState() {
        applyAdapterState(bluetoothManager?.adapter?.isEnabled == true)
    }

    /**
     * Switches the radio back on without putting a dialog in front of anybody, for the one case where the phone is
     * known to be mid-commissioning and the radio went away on its own — the auto-off timeout described at
     * [app.matterble.ble.BluetoothKeepAlive]. `BluetoothAdapter.enable` has been deprecated since API 33 in favour of
     * the system UI, which is exactly the prompt this path exists to skip; it still works for a third-party app
     * holding `BLUETOOTH_CONNECT`, and its `true` is only that the request was accepted, never that the radio came up.
     * So the caller must not read this answer as the state: it reads the state from [adapterEnabled], which the
     * receiver above fills, and falls back to [app.matterble.ui.MatterViewModel.requestBluetoothEnable] when the
     * silent ask bought nothing.
     */
    @Suppress("DEPRECATION")
    fun enableSilently(): Boolean = runCatching { bluetoothManager?.adapter?.enable() == true }.getOrDefault(false)

    /** Only a real transition counts, so a re-poll of an unchanged state never restarts anything. */
    private fun applyAdapterState(enabled: Boolean) {
        if (_adapterEnabled.value == enabled) return
        _adapterEnabled.value = enabled
        if (!enabled) {
            // The stack tears the scan down along with the radio; the UI must stop claiming otherwise.
            stopLeScan()
        }
    }

    private val bluetoothManager: BluetoothManager?
        get() = context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager

    private val scanner: BluetoothLeScanner? get() = bluetoothManager?.adapter?.bluetoothLeScanner

    private val filteredCallback = object : ScanCallback() {
        override fun onScanResult(callbackType: Int, result: ScanResult) = handle(result)
        override fun onBatchScanResults(results: MutableList<ScanResult>) = results.forEach(::handle)
        override fun onScanFailed(errorCode: Int) = failed("service-UUID filter", errorCode)
    }

    private val fallbackCallback = object : ScanCallback() {
        override fun onScanResult(callbackType: Int, result: ScanResult) = handle(result)
        override fun onBatchScanResults(results: MutableList<ScanResult>) = results.forEach(::handle)
        override fun onScanFailed(errorCode: Int) = failed("raw scan", errorCode)
    }

    private var filteredRegistered = false
    private var fallbackRegistered = false

    /**
     * Registers both scan strategies. Callers must hold [PERMISSION_BLUETOOTH_SCAN] (and
     * [PERMISSION_BLUETOOTH_CONNECT] is needed later to connect); returns false when the stack refuses.
     */
    fun startLeScan(grantedPermissions: Set<String>): Boolean {
        val leScanner = scanner
            ?: run {
                onLog("no BLE scanner: Bluetooth is off")
                return false
            }
        if (!canScanBle(grantedPermissions)) {
            onLog("$PERMISSION_BLUETOOTH_SCAN not granted")
            return false
        }
        stopLeScan()
        byAddress.clear()
        publish()
        // The announcement this scan races is finite (§5.4.2.3), so the discovery budget assumes the radio
        // listens as hard as the platform allows. CALLBACK_TYPE_ALL_MATCHES used to be passed into the
        // scan-mode slot, where it selected SCAN_MODE_BALANCED and spent that budget against a duty-cycled scan.
        val settings = ScanSettings.Builder()
            .setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY)
            .setCallbackType(ScanSettings.CALLBACK_TYPE_ALL_MATCHES)
            .build()
        // One filter per candidate UUID: the controller ORs them. A beacon whose service data the stack
        // hides from the filter still reaches the unfiltered registration below.
        val matterFilters = MATTER_SERVICE_UUIDS.map { uuid ->
            ScanFilter.Builder().setServiceUuid(ParcelUuid(uuid)).build()
        }
        return try {
            leScanner.startScan(matterFilters, settings, filteredCallback)
            filteredRegistered = true
            // Fallback: Matter beacons that hide the service UUID behind manufacturer data.
            leScanner.startScan(null, settings, fallbackCallback)
            fallbackRegistered = true
            _scanning.value = true
            true
        } catch (e: SecurityException) {
            onLog("scan refused: ${e.message}")
            stopLeScan()
            false
        } catch (e: IllegalArgumentException) {
            onLog("scan settings rejected: ${e.message}")
            stopLeScan()
            false
        }
    }

    /** Unregisters every scan client; safe to call when nothing is scanning. Called from onStop. */
    @SuppressLint("MissingPermission")
    fun stopLeScan() {
        val leScanner = scanner
        if (filteredRegistered) runCatching { leScanner?.stopScan(filteredCallback) }
        if (fallbackRegistered) runCatching { leScanner?.stopScan(fallbackCallback) }
        filteredRegistered = false
        fallbackRegistered = false
        _scanning.value = false
    }

    private fun failed(kind: String, errorCode: Int) {
        onLog("scan failed ($kind): code $errorCode")
    }

    private fun handle(result: ScanResult) {
        val record = result.scanRecord ?: return
        val address = runCatching { result.device.address }.getOrNull() ?: return
        val advertisement = matterAdvertisementOf(address, result.rssi, record, record.deviceName)
        if (advertisement == null) {
            logRejected(address, result, record)
            return
        }
        byAddress[address] = advertisement
        publish()
    }

    /**
     * Reads the device-info block out of the blocks this advertisement carries. Only blocks under a Matter
     * service UUID count: an Eddystone frame also starts with `0x00`, so keying on the first payload byte
     * alone would invent Matter devices out of unrelated beacons.
     */
    private fun matterAdvertisementOf(
        address: String,
        rssiDbm: Int,
        record: ScanRecord,
        name: String?,
    ): MatterAdvertisement? {
        for ((uuid, data) in record.serviceData) {
            if (MATTER_SERVICE_UUIDS.none { ParcelUuid(it) == uuid }) continue
            parseMatterServiceData(
                address = address,
                rssiDbm = rssiDbm,
                serviceData = data,
                name = name,
            )?.let { return it }
        }
        return null
    }

    /**
     * What an in-pairing-mode device that never reaches the list must not be a silent loss: the rejected
     * advertisement's real shape is logged once per address per burst, because the only way to tell
     * "not a Matter device" from "Matter device in a form we do not parse" is the raw AD structure.
     */
    private fun logRejected(address: String, result: ScanResult, record: ScanRecord) {
        val now = SystemClock.elapsedRealtime()
        val previous = lastRejectedLog[address] ?: 0L
        if (now - previous < REJECT_LOG_INTERVAL_MS) return
        lastRejectedLog[address] = now
        val uuids = record.serviceUuids?.joinToString { it.toString() }.orEmpty()
        val serviceData = record.serviceData.entries.joinToString { (uuid, bytes) ->
            "$uuid=${bytes.toHexString()}(${bytes.size})"
        }
        val mfgIds = record.manufacturerSpecificData
        val mfg = if (mfgIds == null || mfgIds.size() == 0) "" else (0 until mfgIds.size()).joinToString { mfgIds.keyAt(it).toString() }
        Log.d(
            TAG_REJECT,
            "$address rssi=${result.rssi} name=${record.deviceName} uuids=[$uuids] " +
                "serviceData={$serviceData} mfgIds=[$mfg] raw=${record.bytes?.toHexString()}",
        )
    }

    private fun publish() {
        _devices.update { byAddress.values.sortedByDescending { device -> device.rssiDbm } }
    }
}

/** Throttle for the rejected-advertisement log: the same address is described once per burst. */
private const val REJECT_LOG_INTERVAL_MS = 5_000L
private const val TAG_REJECT = "matterble-scan"

private fun ByteArray.toHexString(): String = joinToString("") { "%02X".format(it) }
