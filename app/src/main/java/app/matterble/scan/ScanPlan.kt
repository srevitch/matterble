package app.matterble.scan

import app.matterble.protocol.ble.MatterAdvertisement
import app.matterble.protocol.setup.SetupPayload

/**
 * Pure decision logic around scanning: which runtime permissions gate a scan of either radio, how scanned devices are
 * filtered against a pairing code, and what one Wi-Fi scan press is allowed to say it got. Android-free so it runs on
 * a JVM. The two BLE scan registrations are MatterScanner's own business and the Wi-Fi manager calls are
 * [app.matterble.wifi.WifiPrefill]'s; nothing here schedules them.
 */

const val PERMISSION_BLUETOOTH_SCAN = "android.permission.BLUETOOTH_SCAN"
const val PERMISSION_BLUETOOTH_CONNECT = "android.permission.BLUETOOTH_CONNECT"
const val PERMISSION_CAMERA = "android.permission.CAMERA"
const val PERMISSION_NEARBY_WIFI = "android.permission.NEARBY_WIFI_DEVICES"
/** The location half the Wi-Fi scan APIs check for; named as the requirement on every API level, including 33 and up. */
const val PERMISSION_FINE_LOCATION = "android.permission.ACCESS_FINE_LOCATION"
/** The approximate half, which is what a grant of "roughly where" hands over instead of the fine one. */
const val PERMISSION_COARSE_LOCATION = "android.permission.ACCESS_COARSE_LOCATION"

/** API 33, where a nearby-devices permission was added and took over the settings screen's toggle from location. */
const val API_LEVEL_NEARBY_WIFI_PERMISSION = 33

/** Bluetooth needs exactly these two on API 31+; location belongs to the Wi-Fi helper, never to BLE scanning. */
val REQUIRED_BLE_PERMISSIONS: List<String> = listOf(PERMISSION_BLUETOOTH_SCAN, PERMISSION_BLUETOOTH_CONNECT)

/**
 * The runtime permissions that must be held before a Wi-Fi scan press can answer anything on a phone at this API
 * level. From 33 the answer is two permissions and not one: `NEARBY_WIFI_DEVICES` is what this app is shown as having
 * in the settings screen, while `startScan()` and `getScanResults()` keep checking location anyway — Google's Wi-Fi
 * permission guide names both among the "several Wi-Fi APIs [that] require the ACCESS_FINE_LOCATION permission, even
 * when your app targets Android 13 or higher". A gate that stops at the nearby-devices permission is precisely how the
 * *Nearby networks* picker came to look fully granted and answer empty. Below 33 there is no nearby-devices permission
 * to hold, so location is the whole gate, in both halves, because a person who answers the dialog with "roughly" grants
 * the coarse one alone.
 */
fun wifiScanPermissions(sdkInt: Int): List<String> =
    if (sdkInt >= API_LEVEL_NEARBY_WIFI_PERMISSION) listOf(PERMISSION_NEARBY_WIFI, PERMISSION_FINE_LOCATION)
    else listOf(PERMISSION_FINE_LOCATION, PERMISSION_COARSE_LOCATION)

fun missingBlePermissions(granted: Set<String>): List<String> =
    REQUIRED_BLE_PERMISSIONS.filterNot { it in granted }

fun canScanBle(granted: Set<String>): Boolean = PERMISSION_BLUETOOTH_SCAN in granted

/** What asking to scan must do next: permissions gate the API, an adapter that is off needs a user prompt. */
enum class ScanLaunch { ASK_PERMISSIONS, ASK_USER_TO_ENABLE_BLUETOOTH, SCAN }

/**
 * Permissions first, because [android.bluetooth.BluetoothAdapter.ACTION_REQUEST_ENABLE] itself needs
 * BLUETOOTH_CONNECT from API 31 on and would otherwise fail with a bare `SecurityException`.
 */
fun scanLaunch(granted: Set<String>, adapterEnabled: Boolean): ScanLaunch = when {
    missingBlePermissions(granted).isNotEmpty() -> ScanLaunch.ASK_PERMISSIONS
    !adapterEnabled -> ScanLaunch.ASK_USER_TO_ENABLE_BLUETOOTH
    else -> ScanLaunch.SCAN
}

/**
 * What a single `startScan` registration does. A Matter device must appear under the service-UUID filter;
 * a raw scan follows because some stacks only put the discriminator into service data and Android's
 * controller-side filter can drop such advertisements entirely.
 */
enum class ScanStrategy { SERVICE_UUID_FILTER, NO_FILTER_FALLBACK }

fun scanStrategies(): List<ScanStrategy> =
    listOf(ScanStrategy.SERVICE_UUID_FILTER, ScanStrategy.NO_FILTER_FALLBACK)

/** Which kind of pairing text the user typed; decides how discriminators may be matched. */
enum class CodeKind { QR, MANUAL, PASSCODE_ONLY, UNKNOWN }

fun codeKind(raw: String): CodeKind {
    val trimmed = raw.trim()
    return when {
        trimmed.isBlank() -> CodeKind.UNKNOWN
        trimmed.startsWith("MT:", ignoreCase = true) -> CodeKind.QR
        trimmed.filter { it.isDigit() }.length >= 11 -> CodeKind.MANUAL
        trimmed.all { it.isDigit() } -> CodeKind.PASSCODE_ONLY
        else -> CodeKind.UNKNOWN
    }
}

/**
 * A QR payload carries the full 12-bit discriminator and must match exactly; a manual code carries only
 * the 4-bit short one (`long shr 8`), so it matches every advertisement sharing those top bits; a bare
 * passcode constrains discovery not at all.
 */
fun codeMatchesAdvertisement(kind: CodeKind, payloadLongDiscriminator: Int, advertisedLongDiscriminator: Int): Boolean =
    when (kind) {
        CodeKind.QR -> advertisedLongDiscriminator == payloadLongDiscriminator
        CodeKind.MANUAL -> (advertisedLongDiscriminator ushr 8) == (payloadLongDiscriminator ushr 8)
        CodeKind.PASSCODE_ONLY, CodeKind.UNKNOWN -> true
    }

/**
 * Scanned devices to present: narrowed by the pairing code once one exists — preferring the advertised
 * long discriminator when the code carries it, else the short one — and ordered by signal strength.
 * One decision point for both halves: a caller that classified the code itself and skipped this function on
 * `UNKNOWN` is sorting here twice, because an unknown code narrows nothing and only the order remains.
 */
fun visibleDevices(devices: List<MatterAdvertisement>, payload: SetupPayload?, rawCode: String): List<MatterAdvertisement> {
    val kind = if (payload == null || rawCode.isBlank()) CodeKind.UNKNOWN else codeKind(rawCode)
    return devices
        .filter { codeMatchesAdvertisement(kind, payload?.longDiscriminator ?: 0, it.longDiscriminator) }
        .sortedByDescending { it.rssiDbm }
}

/** What a parsed pairing code and the beacon of the device it was asked for have to say to each other. */
enum class CodeAgreement {
    /** The code names nothing the beacon also names, so the two cannot be compared and neither contradicts the other. */
    NOTHING_TO_SAY,

    /** Every claim the two make about the same thing is the same claim. */
    AGREES,

    /** The discriminator the code names is not the one this device advertises: the code is another unit's. */
    DISCRIMINATOR,

    /** The code and the device name different vendors or products: the code is another model's. */
    VENDOR_PRODUCT,
}

/**
 * Whether a code that parsed well is a code for *this* device — the one check available before a wire is opened, at
 * the cost of a comparison of two numbers this app already holds.
 *
 * A pairing code cannot be verified against the device without spending it: the passcode is verified by the device,
 * and the answer arrives as a refused PASE handshake thirty seconds into a run. What costs nothing is the beacon this
 * phone heard seconds ago and is about to show on the scan list: it names the same 12-bit discriminator and the same
 * vendor and product as the sticker does, because both are read out of the device. A code that disagrees with it is
 * not a malformed code — it parsed, its digits add up, and every rule the parser has is satisfied — it is a code for
 * somebody else's switch, which is the mistake a stack of devices on a bench actually produces.
 *
 * The discriminator is asked first because it names a unit rather than a model, and a code standing on the wrong unit
 * has no better claim on the vendor field than it has on the discriminator. The two sides are only compared where both
 * make the claim: a manual code names four discriminator bits and no vendor at all, and firmware that leaves the
 * vendor and product out of its beacon says nothing to be contradicted by.
 */
fun codeAgreementWithAdvertisement(kind: CodeKind, payload: SetupPayload, advertisement: MatterAdvertisement?): CodeAgreement {
    advertisement ?: return CodeAgreement.NOTHING_TO_SAY
    if (kind == CodeKind.PASSCODE_ONLY || kind == CodeKind.UNKNOWN) return CodeAgreement.NOTHING_TO_SAY
    if (!codeMatchesAdvertisement(kind, payload.longDiscriminator, advertisement.longDiscriminator)) return CodeAgreement.DISCRIMINATOR
    val codeNamesProduct = payload.vendorId != 0 && payload.productId != 0
    if (
        codeNamesProduct && advertisement.hasVendorProduct &&
        (payload.vendorId != advertisement.vendorId || payload.productId != advertisement.productId)
    ) {
        return CodeAgreement.VENDOR_PRODUCT
    }
    return CodeAgreement.AGREES
}

/**
 * What one press of *Nearby networks* got, as the single fact the press may state. The picker's empty answer is worded
 * from this value: a phone whose Android will not share a scan until location is allowed is a setting somebody can
 * change, a radio that saw nothing is not, and one sentence covering both blames the room for a refusal made in
 * software.
 */
enum class ScanReason { NETWORKS, PERMISSION_DENIED, SCAN_REFUSED, SCAN_SILENT, NO_LISTING }

/**
 * The sentence a refusal of the picker is rendered from, in the notice slot of whichever surface asked. Names carry no
 * token: they render as chips, and a chip list beside a sentence saying there were no names is a contradiction.
 */
val ScanReason.noticeToken: String?
    get() = if (this == ScanReason.NETWORKS) null else "NEARBY_${name}"

/** Every refusal token the picker can leave in a notice slot; the next press clears the slot of all of them. */
val NEARBY_NOTICE_TOKENS: Set<String> = ScanReason.values().mapNotNull { it.noticeToken }.toSet()

/** What this phone's Wi-Fi service answered to the ask for a scan of this press's own. */
enum class StartScanOutcome {
    /** `startScan()` returned true — whether the scan then ran to completion is the separate question the broadcast answers. */
    STARTED,

    /** `startScan()` returned false: the service took the ask and would not run it. */
    REFUSED,

    /** `startScan()` threw a permission refusal — the refusal [isScanPermissionDenial] reads a failed read as. */
    DENIED,

    /** `startScan()` threw something that was not a permission refusal: the radio's own trouble, not anybody's setting. */
    FAILED,
}

/**
 * What `startScan()` answered, read off both halves of a call that can fail two ways. A returned `false` and a thrown
 * exception are both refusals to scan, but only one of them names the location permission, and the sentence the person
 * is owed depends on which.
 */
fun startScanOutcome(failure: Throwable?, returnedTrue: Boolean): StartScanOutcome = when {
    failure is SecurityException -> StartScanOutcome.DENIED
    failure != null -> StartScanOutcome.FAILED
    returnedTrue -> StartScanOutcome.STARTED
    else -> StartScanOutcome.REFUSED
}

/**
 * Whether failing to read the scan-result list is the permission refusal rather than other trouble. The words Android
 * uses were measured on the phone this failed on — `SecurityException: UID … has no location permission`, raised against
 * this app's own uid — and a stack that reports the same gate in an exception that is not a [SecurityException] counts
 * as the same refusal, because it is describing the same missing grant.
 */
fun isScanPermissionDenial(failure: Throwable?): Boolean =
    failure is SecurityException || failure?.message?.contains("location", ignoreCase = true) == true

/**
 * Which reason this press got, from the five facts the press can observe: what `startScan()` answered, whether reading
 * the results was refused, whether the `SCAN_RESULTS_AVAILABLE_ACTION` broadcast came in within the wait, how many
 * names ended up in hand, and whether the permission gate this phone enforces was still unmet when the press went out.
 *
 * Names outrank everything, because a name somebody can tap is worth more than a sentence about how it arrived; a press
 * that was refused its own scan and still found a cache to read shows the cache and records the refusal separately
 * ([app.matterble.wifi.WifiPrefill.Listing.askedForScan]). A refusal is then decided ahead of a refusal: the grant
 * nobody gave outranks the rest — either call may be the one that says so, and on the phone this was measured on
 * `startScan()` answered a bare `false` while it was the missing location grant that refused it — because the grant is
 * the one thing on this list a person can go and change. Of what is left, a scan that never started is a different
 * sentence from one that started and was not heard back from, and only a scan that finished and reported nothing at all
 * lets the picker say that this phone saw no networks.
 */
fun scanReason(
    startScan: StartScanOutcome,
    readDenied: Boolean,
    broadcastHeard: Boolean,
    networkCount: Int,
    gateUnmet: Boolean = false,
): ScanReason = when {
    networkCount > 0 -> ScanReason.NETWORKS
    gateUnmet || readDenied || startScan == StartScanOutcome.DENIED -> ScanReason.PERMISSION_DENIED
    startScan != StartScanOutcome.STARTED -> ScanReason.SCAN_REFUSED
    !broadcastHeard -> ScanReason.SCAN_SILENT
    else -> ScanReason.NO_LISTING
}
