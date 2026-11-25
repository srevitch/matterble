package app.matterble.wifi

import android.annotation.SuppressLint
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import androidx.core.content.ContextCompat
import app.matterble.scan.ScanReason
import app.matterble.scan.isScanPermissionDenial
import app.matterble.scan.scanReason
import app.matterble.scan.startScanOutcome
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Best-effort SSID helpers over [WifiManager]: the network the phone is connected to and the scan-result list. Wi-Fi is
 * a convenience and never a requirement — the user can always type the SSID — so nothing here throws. What it does
 * instead is say which failure it met: *no networks* and *this phone will not share its scan* are different things to
 * read beside a form and different things to go and fix, and a helper that swallows its own exception can only ever
 * report the first of them. The decision over which failure this was lives in [app.matterble.scan.ScanPlan] so that it
 * can be tested without a phone in the way.
 */
class WifiPrefill(context: Context) {

    private val appContext: Context = context.applicationContext

    private val wifi: WifiManager? =
        appContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager

    /** One press of the row at a time: Android charges for every scan it accepts and answers neither of two. */
    private val scanLock = Mutex()

    /** SSID of the current connection, or null when unavailable, hidden or not yet permitted. */
    @Suppress("DEPRECATION")
    fun connectedSsid(): String? = runCatching {
        val info = wifi?.connectionInfo ?: return null
        usableConnectedSsid(info.ssid)
    }.getOrNull()

    /**
     * The scan-result list as names the form can take, with the security inferred from what each beacon advertised — and
     * with the failure left in place for the caller to classify rather than absorbed here, which is what this function
     * used to do. `getScanResults()` is gated behind the location permission on every API level this app runs on — the
     * `maxSdkVersion="32"` cap the location declaration used to carry is what stopped the picker answering at all (see
     * [app.matterble.scan.wifiScanPermissions] and the note in the manifest) — so a refusal out of this call is a fact
     * about the phone and not a corner case to be quietly swallowed into an empty list.
     */
    @Suppress("DEPRECATION")
    @SuppressLint("MissingPermission")
    private fun readScanResults(): List<NetworkEntry> = wifi?.scanResults.orEmpty()
        .mapNotNull { result -> result.SSID?.takeIf { it.isNotBlank() }?.let { it to (result.capabilities ?: "") } }
        .groupBy({ it.first }, { it.second })
        .map { (ssid, capabilitySets) ->
            NetworkEntry(
                ssid = ssid,
                // Prefer a passphrase reading when any beacon of this name offers one: that is a credential the form can write.
                security = if (capabilitySets.any { securityFromCapabilities(it) == WifiSecurityType.WPA })
                    WifiSecurityType.WPA else WifiSecurityType.OPEN,
                enterprise = capabilitySets.any { isEnterpriseSecurity(it) },
            )
        }
        .sortedBy { it.ssid.lowercase() }

    /**
     * What one *Nearby networks* press answers with: the names, whether they came off a scan this phone asked for, and
     * why the answer is what it is. [askedForScan] being false is not a failure — the stack may refuse an active scan
     * (its rate limit, a radio another app is holding, an Android release that hands apps the cache and nothing else)
     * and the cache behind it is still the names a form can take, which is why names outrank the refusal that came in
     * place of a scan. [reason] carries the case where there were no names to outrank it, and the row's sentence under
     * the picker is worded off that value alone.
     */
    data class Listing(
        val networks: List<NetworkEntry>,
        val askedForScan: Boolean,
        val reason: ScanReason,
    )

    /**
     * Asks this phone's Wi-Fi stack for a scan of its own, then reads what it answers with.
     *
     * Reading the scan-result list on its own reads whatever the last scan left behind, which on a phone that has been
     * associated for an hour is a fact about that hour and not about the room: measured twice on a real phone, where
     * the picker answered *no nearby networks* beside a live connection to the very SSID the form was being filled in
     * for. So the press asks first and waits — on the broadcast Android answers a scan with, rather than on a guess
     * about how long a radio takes. A wait that lapses still hands the cache back, and the answer says so: what this
     * press could not get was its own scan, which is a different sentence from a phone that would not share its cache
     * at all and a third from a radio that finished and saw nothing. Those three are [ScanReason.SCAN_SILENT],
     * [ScanReason.PERMISSION_DENIED] and [ScanReason.NO_LISTING], and [scanReason] is what decides among them.
     */
    @Suppress("DEPRECATION")
    @SuppressLint("MissingPermission")
    suspend fun scanNearbyNetworks(
        waitMillis: Long = SCAN_WAIT_MILLIS,
        gateUnmet: Boolean = false,
    ): Listing = scanLock.withLock {
        // No Wi-Fi service on this phone at all: nothing refused the press, because there was nothing here to refuse it.
        val manager = wifi
            ?: return@withLock Listing(emptyList(), askedForScan = false, reason = ScanReason.NO_LISTING)
        val answered = CompletableDeferred<Unit>()
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context?, intent: Intent?) {
                answered.complete(Unit)
            }
        }
        val registered = runCatching {
            ContextCompat.registerReceiver(
                appContext,
                receiver,
                IntentFilter(WifiManager.SCAN_RESULTS_AVAILABLE_ACTION),
                ContextCompat.RECEIVER_NOT_EXPORTED,
            )
        }.isSuccess
        // A scan the stack refused to start has no answer to wait for; say so at once rather than after the budget.
        val ask = runCatching { manager.startScan() }
        val started = ask.getOrDefault(false)
        val heard = started && withTimeoutOrNull(waitMillis) { answered.await() } != null
        if (registered) runCatching { appContext.unregisterReceiver(receiver) }
        val read = runCatching { readScanResults() }
        val names = read.getOrDefault(emptyList())
        Listing(
            networks = names,
            askedForScan = heard,
            reason = scanReason(
                startScan = startScanOutcome(ask.exceptionOrNull(), started),
                readDenied = isScanPermissionDenial(read.exceptionOrNull()),
                broadcastHeard = heard,
                networkCount = names.size,
                gateUnmet = gateUnmet,
            ),
        )
    }

    /**
     * Whether the phone's own connection authenticates with an identity rather than a passphrase, read from
     * the connection's security type rather than its name: a pre-filled enterprise SSID is exactly the case
     * this form cannot satisfy. An absent or unreadable answer counts as "not enterprise" so the form stays usable.
     */
    private fun connectedIsEnterprise(): Boolean = runCatching {
        when (wifi?.connectionInfo?.currentSecurityType) {
            WifiInfo.SECURITY_TYPE_EAP,
            WifiInfo.SECURITY_TYPE_EAP_WPA3_ENTERPRISE,
            WifiInfo.SECURITY_TYPE_EAP_WPA3_ENTERPRISE_192_BIT,
            WifiInfo.SECURITY_TYPE_WAPI_CERT,
            -> true
            else -> false
        }
    }.getOrDefault(false)

    /** The phone's own network: its name and whether it authenticates by identity rather than a passphrase. */
    fun connectedNetwork(): ConnectedNetwork? =
        connectedSsid()?.let { ConnectedNetwork(it, connectedIsEnterprise()) }

    /** One scan result worth offering the form: a name, the security its beacons advertise, whether it is 802.1X. */
    data class NetworkEntry(val ssid: String, val security: WifiSecurityType, val enterprise: Boolean = false)

    /** The phone's own connection. `NetworkEntry.security` could only ever say WPA here, so it is not claimed. */
    data class ConnectedNetwork(val ssid: String, val enterprise: Boolean)

    companion object {
        /** How long a scan this phone asked for is worth waiting on; a radio's own scan takes a few seconds. */
        const val SCAN_WAIT_MILLIS = 6_000L
    }
}
