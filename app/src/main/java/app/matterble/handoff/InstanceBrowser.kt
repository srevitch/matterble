package app.matterble.handoff

import android.annotation.SuppressLint
import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.net.wifi.WifiManager

/**
 * Browses the LAN for Home Assistant's own announcement and hands each instance it resolves to a callback.
 *
 * The announcement is only worth having because *Instance discovery* documents it as published for this exact use —
 * "apps, like the companion apps, browse for that service to find instances without asking the user to type an
 * address" — and Android ships the browse as `NsdManager.discoverServices`: no runtime permission, one manifest
 * declaration, and a `MulticastLock` held for the length of the browse and not a second longer. The lock is what the
 * declaration exists for: Android drops multicast traffic — which is what mDNS answers are — to a phone by default to
 * spare battery, and a browse run without it doesn't fail, it quietly under-answers, which is the worst way for
 * discovery to go wrong.
 *
 * It holds no decisions. TXT attributes are raw bytes keyed by name coming out of `NsdServiceInfo`; they are decoded
 * here — UTF-8 is a transport fact, not a decision — and every rule about what a record means lives in
 * [discoveredFromTxt], including which uuids are repeats and what each NSD failure integer is worth saying
 * ([discoveryFailureWords]). The callbacks are invoked on the thread NSD delivers to, and one browse's callbacks are
 * serialised by that delivery, which is why the state below is plain mutable fields rather than anything guarded:
 * the same thing the Bluetooth scanner runs on.
 */
@SuppressLint("MissingPermission") // CHANGE_WIFI_MULTICAST_STATE is declared in the manifest, the same trade MatterScanner makes on its guarded calls
class InstanceBrowser(context: Context) {

    private val appContext = context.applicationContext
    private val nsdManager = appContext.getSystemService(Context.NSD_SERVICE) as NsdManager
    private val wifiManager = appContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager

    private var onInstanceFound: ((DiscoveredInstance) -> Unit)? = null
    private var onDiscoveryError: ((String) -> Unit)? = null
    private var multicastLock: WifiManager.MulticastLock? = null

    /** The uuids already handed to the callback this browse; NSD repeats records, a chip list must not. */
    private val announcedUuids = mutableSetOf<String>()
    private var browsing = false

    /** Whether a browse and its multicast lock are held right now. */
    val isBrowsing: Boolean
        get() = browsing

    /**
     * Starts listening for Home Assistant announcements until [stop].
     *
     * Safe to press twice: a second registration on the same stack would deliver every instance twice and leave a
     * person counting servers that are not doubled, so a start while one is in flight is the no-op a double-tap
     * deserves. The lock is taken un-counted, because one browse is exactly one acquire and a refcounted lock that
     * failed shut half-acquired would hold the radio on until some later release happened to balance it. If the
     * stack refuses to browse at all, the person hears words and the lock goes back down — a refused browse that
     * keeps holding multicast is a battery drain for a search nobody is running.
     */
    fun start(onFound: (DiscoveredInstance) -> Unit, onError: (String) -> Unit) {
        if (browsing) return
        onInstanceFound = onFound
        onDiscoveryError = onError
        announcedUuids.clear()
        val lock = wifiManager?.createMulticastLock(MULTICAST_TAG)?.apply {
            setReferenceCounted(false)
            acquire()
        }
        multicastLock = lock
        try {
            nsdManager.discoverServices(HA_SERVICE_TYPE, NsdManager.PROTOCOL_DNS_SD, discoveryListener)
            browsing = true
        } catch (refusal: RuntimeException) {
            releaseMulticastLock()
            onDiscoveryError?.invoke("Network discovery on this phone did not start: ${refusal.message ?: "no reason given"}.")
        }
    }

    /**
     * Ends the browse and puts the multicast lock down.
     *
     * Safe to call when one was never started, or twice: this is the kind of call that runs from screen teardown
     * whether or not a browse ever began, and NSD answers a stop for a tag it does not know with a runtime exception
     * rather than silence — the exception is caught and the wish is treated as granted.
     */
    fun stop() {
        browsing = false
        try {
            nsdManager.stopServiceDiscovery(discoveryListener)
        } catch (_: IllegalArgumentException) {
        }
        releaseMulticastLock()
    }

    private val discoveryListener = object : NsdManager.DiscoveryListener {

        override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) {
            browsing = false
            releaseMulticastLock()
            onDiscoveryError?.invoke(discoveryFailureWords(errorCode))
        }

        override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) {
            // A browse we are leaving anyway: the lock goes back down regardless, and there is nothing for the
            // person to do about a stop the stack mumbles at.
        }

        override fun onDiscoveryStarted(serviceType: String) {}

        override fun onDiscoveryStopped(serviceType: String) {
            browsing = false
            releaseMulticastLock()
        }

        override fun onServiceFound(serviceInfo: NsdServiceInfo) {
            nsdManager.resolveService(serviceInfo, resolveListener)
        }

        override fun onServiceLost(serviceInfo: NsdServiceInfo) {
            // An instance going quiet does not retract a chip: the person can still tap it, and a re-resolve at
            // the moment of use is the honest liveness check anyway.
        }
    }

    private val resolveListener = object : NsdManager.ResolveListener {

        override fun onResolveFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {
            onDiscoveryError?.invoke(discoveryFailureWords(errorCode, serviceInfo.serviceName))
        }

        override fun onServiceResolved(serviceInfo: NsdServiceInfo) {
            resolved(serviceInfo)
        }
    }

    /**
     * Decodes one resolved record and delivers it if the pure parser finds an instance in it and its uuid is new.
     * The host is the resolved address's literal text rather than the `<uuid>.local` service hostname, because the
     * address is the one fact this browse watched arrive and a fallback URL has to dial something nameable without
     * a second lookup.
     */
    private fun resolved(serviceInfo: NsdServiceInfo) {
        val attributes = serviceInfo.attributes
            ?.mapValues { (_, value) -> String(value, Charsets.UTF_8) }
            ?: emptyMap()
        @Suppress("DEPRECATION") // getHost is the whole history of this API; getHostAddresses only widens it
        val host = serviceInfo.host?.hostAddress ?: ""
        val instance = discoveredFromTxt(attributes, host, serviceInfo.port) ?: return
        if (!announcedUuids.add(instance.uuid)) return
        onInstanceFound?.invoke(instance)
    }

    private fun releaseMulticastLock() {
        multicastLock?.takeIf { it.isHeld }?.release()
    }
}

/**
 * The lock's tag, which the framework requires to be short and log-facing — the same string a dumpsys shows when
 * this app is called out for holding multicast.
 */
private const val MULTICAST_TAG = "matterble-ha-discovery"
