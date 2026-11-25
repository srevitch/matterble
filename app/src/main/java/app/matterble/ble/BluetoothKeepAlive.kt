package app.matterble.ble

import android.annotation.SuppressLint
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.content.Context
import app.matterble.scan.PERMISSION_BLUETOOTH_CONNECT
import android.content.pm.PackageManager
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * Keeps one Bluetooth link open to a selected device so the phone believes its radio is busy.
 *
 * The reason is a system feature, not a bug. AOSP carries a Bluetooth auto-off (`com.android.server.ext.BluetoothAutoOff`,
 * surfaced on this bench as GrapheneOS's *Exploit protection → Turn off Bluetooth automatically*, and the same thing
 * `Settings.Global.bluetooth_off_timeout` measures): when the adapter is on and **no device is connected**, an alarm is
 * scheduled and the radio is switched off when it fires. A scan is not what the condition asks about, which is why
 * scanning this app's own scan list for five minutes loses the radio just as dead as doing nothing, and why two
 * upstream reports of this feature describe it as failing to fire *while an app holds a connection*
 * (GrapheneOS #7107, #3001) — the connection is precisely what suppresses it.
 *
 * So this class supplies the connection. It carries no protocol: no service discovery, no BTP handshake, no reads. It
 * exists to be a connected device in the face of a system condition that asks for nothing else, and it is released
 * before a commissioning run connects for real, because the run's own link is the connection from then on.
 *
 * A peripheral may hand an idle link back — firmware decides, not this app — so a disconnect is retried while the hold
 * is armed, a bounded number of times with growing delays, and then given up on: the run has its own retry, the
 * [MatterScanner] still reports the adapter, and a keep-alive that reconnects forever is a keep-alive that never lets
 * the phone go to bed.
 *
 * Threading: every entry point is called from the main thread (the ViewModel's scope is `Dispatchers.Main.immediate`)
 * and every GATT callback arrives on the main thread, so the fields below need no lock.
 */
@SuppressLint("MissingPermission") // BLUETOOTH_CONNECT is held before a device can be picked at all; see [wanted].
class BluetoothKeepAlive(
    private val context: Context,
    private val scope: CoroutineScope,
    private val onLog: (String) -> Unit,
) {

    private val adapter: BluetoothManager?
        get() = context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager

    /** The address the hold is armed for; null once [release] has been called, which cancels any pending retry. */
    private var armedAddress: String? = null

    private var gatt: BluetoothGatt? = null

    /** True between a `STATE_CONNECTED` callback and the teardown of that same client. */
    @Volatile
    var held: Boolean = false
        private set

    /** Attempts spent on the current hold, counted so a dropped link cannot be chased forever. */
    private var attempts = 0

    /** Invalidates timers and callbacks from a superseded hold; bumped by every arm, release and give-up. */
    private var generation = 0

    private var pendingAttempt: Job? = null

    private val callback = object : BluetoothGattCallback() {
        override fun onConnectionStateChange(gatt: BluetoothGatt, status: Int, newState: Int) {
            when (newState) {
                BluetoothProfile.STATE_CONNECTED -> {
                    held = true
                    onLog("holding a Bluetooth link open to ${gatt.device.address} so the phone's own idle timeout leaves it alone")
                }
                BluetoothProfile.STATE_DISCONNECTED -> {
                    val connected = held
                    held = false
                    closeClient()
                    // A link that never came up reports a disconnect too; only a link that was held is worth saying
                    // something about, and only an armed hold is worth chasing.
                    if (connected) onLog("the device handed the held link back; the radio is idle again until the next attempt")
                    retryOrFail(generation)
                }
            }
        }
    }

    /** Whether this phone can be asked for a hold at all: a radio and the connect grant. */
    private fun wanted(): Boolean =
        adapter?.adapter?.isEnabled == true &&
            context.checkSelfPermission(PERMISSION_BLUETOOTH_CONNECT) == PackageManager.PERMISSION_GRANTED

    /**
     * Holds a link to [address], idly if one is already held to that same device. Calling it again for another device
     * re-arms from scratch, attempts included, because the previous device is a different device's problem.
     */
    fun hold(address: String) {
        if (armedAddress == address && (held || pendingAttempt != null)) return
        release()
        if (!wanted()) return
        armedAddress = address
        attempts = 0
        attempt(address)
    }

    /** Gives the link back and stops chasing it. Safe to call whenever nothing is held. */
    fun release() {
        generation++
        pendingAttempt?.cancel()
        pendingAttempt = null
        armedAddress = null
        held = false
        closeClient()
    }

    private fun attempt(address: String) {
        val device = runCatching { adapter?.adapter?.getRemoteDevice(address) }.getOrNull() ?: return
        val taken = generation
        attempts++
        // The client is kept so [release] can give the link back; a connect the stack refuses returns null and the
        // settle timer below still retries it, because a refusal now says nothing about the next attempt.
        gatt = runCatching { device.connectGatt(context, false, callback, BluetoothDevice.TRANSPORT_LE) }
            .onFailure { onLog("the Bluetooth hold could not be asked for: ${it.message ?: it.javaClass.simpleName}") }
            .getOrNull()
        // A connect that is never answered is a real outcome on a busy stack: the request is simply dropped, no
        // callback arrives, and a hold believed to be in force while none is would hide the timeout rather than
        // forestall it. Say so, and try again under the same bounded policy a disconnect gets.
        pendingAttempt = scope.launch {
            delay(CONNECT_SETTLE_MS)
            if (taken == generation && !held) {
                onLog("the Bluetooth hold was not answered within ${CONNECT_SETTLE_MS / 1000} s")
                closeClient()
                retryOrFail(taken)
            }
        }
    }

    /** Retries while the same hold is armed and the attempts last; otherwise says the hold is off and stops. */
    private fun retryOrFail(ofGeneration: Int) {
        if (ofGeneration != generation) return
        val address = armedAddress ?: return
        pendingAttempt?.cancel()
        pendingAttempt = scope.launch {
            delay(RETRY_BASE_MS * attempts)
            if (ofGeneration != generation) return@launch
            if (!wanted()) {
                // A radio that went away is not a hold this class can keep; the ViewModel re-arms on the edge back on.
                armedAddress = null
                pendingAttempt = null
                onLog("the Bluetooth hold is off: the radio is switched off")
                return@launch
            }
            if (attempts >= MAX_ATTEMPTS) {
                armedAddress = null
                pendingAttempt = null
                onLog("the Bluetooth hold gave up after $MAX_ATTEMPTS attempts; the run's own connect is the retry from here")
                return@launch
            }
            attempt(address)
        }
    }

    private fun closeClient() {
        gatt?.let { client -> runCatching { client.close() } }
        gatt = null
    }

    companion object {
        /** How long a connect is given to answer before the attempt is treated as lost. */
        private const val CONNECT_SETTLE_MS = 10_000L

        /** Grows with the attempt: a device that is not answering is not helped by being asked four times in a row. */
        private const val RETRY_BASE_MS = 2_000L

        /** Attempts per hold. Past this the app stops spending radio on a keep-alive and lets the run speak. */
        private const val MAX_ATTEMPTS = 4
    }
}
