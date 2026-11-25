package app.matterble.protocol.commission

/**
 * What Stage B leaves behind: one pairing code, and the facts a later run needs to finish or undo this one.
 *
 * It is a pairing code first and a JSON object second. The code - [qrCode], [manualCode] - is an ordinary
 * version-0 Matter setup payload carrying the *window's* passcode and discriminator, so any commissioner
 * consumes it; the SPAKE2+ verifier Stage B wrote into the device is deliberately absent, because the far
 * side derives `w0/w1` from the passcode plus the PBKDF parameters the device itself announces once the
 * window is open (`CommissioningWindowManager.cpp:307-341`). Everything else in here is for this app's own
 * recovery or for reading a failure against the device's own numbers: [fabricIndex] is what Stage C removes,
 * [supportedFabrics] and [commissionedFabrics] are the slot table as the device published it,
 * [clusterRevision] is the same for `AdministratorCommissioning`.
 *
 * [address] is the primary field, not decoration. An announced window is not announced over Bluetooth once
 * the device is operational, and mDNS does not reliably cross the router in front of the network the device
 * joined (§"Stage B - opening the window"), so a hand-off that expects the second commissioner to *discover*
 * the device is a bet on multicast. The [windowExpiresAtEpochSeconds] deadline is the user's clock, not this
 * app's: the timer runs on the device, and the app may well be closed when it fires.
*/
data class HandoffRecord(
    /** Which hand-off this is: whose passcode, whose discriminator, and what the next commissioner must do. */
    val mode: HandoffMode,
    /** The address the device reported for itself, or the one a re-run was pointed at. */
    val address: String,
    /** The Matter port on that address. */
    val port: Int,
    /**
     * The passcode the window authenticates with. Enhanced ([HandoffMode.ENHANCED]): a fresh one this app chose
     * and whose verifier it wrote into the device. Basic: the device's own factory passcode, which is what a
     * basic window restores to (`CommissioningWindowManager.cpp:349-376`).
     */
    val passcode: Int,
    /** The 12-bit discriminator the window is advertised under - a new one on the enhanced path. */
    val discriminator: Int,
    /** The vendor the *window* announces - the throwaway fabric's, not the device's. */
    val vendorId: Int,
    /** And the product id it announces, the device's own. */
    val productId: Int,
    /** Wall-clock seconds at which the device closes the window; the device owns this clock, not this app. */
    val windowExpiresAtEpochSeconds: Long,
    /** PBKDF iterations as sent, so the next commissioner derives the same verifier; null on a basic hand-off. */
    val iterations: Int?,
    /** PBKDF salt as sent, base64; null on a basic hand-off, where the device keeps its own. */
    val saltBase64: String?,
    /** The pairing code a human scans: base38 QR text for this window's passcode and discriminator. */
    val qrCode: String,
    /** The 11- or 21-digit manual code, ending in its Verhoeff check digit. */
    val manualCode: String,
    /** The fabric index this app's throwaway fabric holds on the device - what Stage C has to name. */
    val fabricIndex: Int?,
    /** `SupportedFabrics` as the device reported it at step 6. */
    val supportedFabrics: Int?,
    /** `CommissionedFabrics` as the device reported it at step 6. */
    val commissionedFabrics: Int?,
    /** `ClusterRevision` of OperationalCredentials (0x3E/0xFFFD), as the device reported it at step 6. */
    val clusterRevision: Int?,
    /** Whether the device still reports the window open; false on a record kept after a revoke. */
    val windowOpen: Boolean,
) {
    /**
     * The record as one JSON object: fixed field order, no nulls dropped, and every number printed as the
     * number the far side's tooling expects. Hand-rolled because the protocol module carries no JSON dependency
     * and the record is eleven fields of flat scalars, which is less code than a serializer dependency costs.
     */
    fun toJson(): String = buildString {
        append('{')
        emitString("mode", mode.name)
        emitString("address", address)
        emitNumber("port", port)
        emitNumber("passcode", passcode)
        emitNumber("discriminator", discriminator)
        emitHex("vendorId", vendorId)
        emitHex("productId", productId)
        emitNumber("windowExpiresAtEpochSeconds", windowExpiresAtEpochSeconds)
        emitNumberOrNull("iterations", iterations)
        emitStringOrNull("salt", saltBase64)
        emitString("qrCode", qrCode)
        emitString("manualCode", manualCode)
        emitNumberOrNull("fabricIndex", fabricIndex)
        emitNumberOrNull("supportedFabrics", supportedFabrics)
        emitNumberOrNull("commissionedFabrics", commissionedFabrics)
        emitNumberOrNull("clusterRevision", clusterRevision)
        emitBoolean("windowOpen", windowOpen)
        append('}')
    }

    /** One line for the trail and the finish screen: the codes, the address, the deadline, and the debt. */
    fun describe(): String = buildString {
        append("hand-off ")
        append(mode.label)
        append(": ")
        append(qrCode)
        append(" (")
        append(manualCode)
        append(") at ")
        append(address)
        append(':')
        append(port)
        append("; expires at epoch ")
        append(windowExpiresAtEpochSeconds)
        fabricIndex?.let { append("; fabric $it to remove afterwards") }
    }

    private fun StringBuilder.emit(name: String, value: String) {
        if (length > 1) append(',')
        append('"').append(name).append("\":").append(value)
    }

    private fun StringBuilder.emitString(name: String, value: String) = emit(name, quote(value))

    private fun StringBuilder.emitStringOrNull(name: String, value: String?) =
        emit(name, value?.let(::quote) ?: "null")

    private fun StringBuilder.emitNumber(name: String, value: Int) = emit(name, value.toString())

    private fun StringBuilder.emitNumber(name: String, value: Long) = emit(name, value.toString())

    private fun StringBuilder.emitNumberOrNull(name: String, value: Int?) = emit(name, value?.toString() ?: "null")

    /** A vendor or product id reads as hex everywhere in this app, including on the far side of a bug report. */
    private fun StringBuilder.emitHex(name: String, value: Int) =
        emit(name, "\"0x" + value.toULong().toString(16).uppercase().padStart(4, '0') + "\"")

    private fun StringBuilder.emitBoolean(name: String, value: Boolean) = emit(name, value.toString())

    private fun quote(value: String): String = buildString {
        append('"')
        value.forEach { c ->
            when {
                c == '"' || c == '\\' -> append('\\').append(c)
                c < ' ' -> append("\\u").append(c.code.toString(16).padStart(4, '0'))
                else -> append(c)
            }
        }
        append('"')
    }
}