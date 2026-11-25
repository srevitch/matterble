package app.matterble.wifi

/**
 * Pure Wi-Fi form logic: the security choice the user sees versus the credential the Matter command
 * carries, plus capability and country-code handling. Android-free so it runs on a JVM.
 */

enum class WifiSecurityType {
    /** WPA2/WPA3-personal (and enterprise): the network needs a passphrase. */
    WPA,

    /** No authentication: Matter infers openness from an empty credential. */
    OPEN,
}

/**
 * `AddOrUpdateWiFiNetwork` has no security field: an empty credential is the only way to say "open", and
 * anything else goes as typed apart from surrounding blanks. A remembered 64-character hexadecimal key is
 * preserved whole by that rule, which is the point — it has no readable form to recover, so clearing it
 * because its shape looks unusual would leave the user with a network name and no way back to the key.
 */
fun passphraseFor(security: WifiSecurityType, typedPassphrase: String): String =
    if (security == WifiSecurityType.OPEN) "" else typedPassphrase.trim()

/**
 * Whether a typed credential has a length the cluster can read at all. §11.9.7.3 lists the admitted
 * readings — 0 bytes (open), 5 or 13 bytes (a WEP passphrase), 10 or 26 hexadecimal characters (a WEP raw
 * key), 8…63 bytes (a WPA/WPA2/WPA3 passphrase), 64 bytes (a raw PSK) — and answers anything else with a bare
 * status, so a 7-character password is a device-side failure this form can predict before it sends anything.
 * The 10 and 26 character raw keys already sit inside the 8…63 passphrase band, which leaves 64 as the only
 * length where the characters rather than the count decide legality: 64 non-hexadecimal bytes have no reading.
 */
fun isUsableCredentialLength(credential: String): Boolean {
    val value = credential.trim()
    val sizedLikeAPassphrase = value.isEmpty() || value.length == 5 || value.length == 13 || value.length in 8..63
    return sizedLikeAPassphrase || isRawHexKey(value)
}

/**
 * True for the one credential the device will not turn into a key: 64 hexadecimal characters are taken as the
 * raw pre-shared key itself (§11.9.7.3). The form has to say so, because a value of that shape is a key
 * exported from a router rather than a password somebody typed, and a remembered one must survive a re-entry
 * intact rather than being cleared as suspicious.
 */
fun isRawHexKey(credential: String): Boolean =
    credential.trim().let { value -> value.length == 64 && value.all { it in HEX_DIGITS } }

private val HEX_DIGITS: Set<Char> = ('0'..'9').toSet() + ('a'..'f') + ('A'..'F')

/**
 * Android's `ScanResult.capabilities` string, e.g. "[WPA2-PSK-CCMP][ESS]", mapped onto our two choices.
 * `AddOrUpdateWiFiNetwork` does carry enterprise fields, but this form has no place to collect a client
 * identity, so enterprise networks stay `WPA` here and are reported separately by [isEnterpriseSecurity].
 */
fun securityFromCapabilities(capabilities: String): WifiSecurityType {
    val secured = capabilities.contains("WPA") || capabilities.contains("WAPI") ||
        capabilities.contains("PSK") || capabilities.contains("SAE") ||
        capabilities.contains("EAP") || capabilities.contains("WEP")
    return if (secured) WifiSecurityType.WPA else WifiSecurityType.OPEN
}

/**
 * Whether an advertisement names 802.1X. A passphrase cannot authenticate that, and a device which already
 * holds credentials for the SSID will use them and answer the write successfully, so a silent mapping to
 * "passphrase" makes a wrong network look like a provisioned one. Android spells the key management `EAP`
 * or `IEEE8021X` depending on the release that produced the capabilities string, so both are matched.
 */
fun isEnterpriseSecurity(capabilities: String): Boolean =
    capabilities.contains("EAP", ignoreCase = true) ||
        capabilities.contains("8021X", ignoreCase = true) ||
        capabilities.contains("WAPI-CERT", ignoreCase = true)

fun isValidSsid(ssid: String): Boolean = ssid.isNotBlank() && ssid.length <= 32

/**
 * Whether a kept record is a network a run could actually be started on: named, and carrying a passphrase a
 * device will admit. This is the rule behind both halves of the commissioning-settings question — the pairing-code
 * screen offers its shortcut while this is true and declines to offer it while it is not, and a press that takes the
 * shortcut spends exactly such a record — so the screen cannot enable a choice the press then refuses to honour,
 * which is what *populated* alone would have allowed: a stored record with no name, or a password of a length
 * §11.9.7.3 will not take, is populated and worthless in the same breath.
 */
fun isStartableCredential(credential: WifiCredential?): Boolean =
    credential != null && isValidSsid(credential.ssid) && isUsableCredentialLength(credential.passphrase)

fun isValidCountryCode(country: String): Boolean = country.matches(Regex("^[A-Z]{2}$"))

/** Two-letter ISO region from the device locale; "XX" is the Matter unknown-location code. */
fun defaultCountry(region: String): String = region.trim().uppercase().ifBlank { "XX" }

/** A `WifiManager` SSID placeholder or a hidden/blank network is not a usable pre-fill. */
fun usableConnectedSsid(raw: String?): String? = raw
    ?.trim('"')
    ?.takeIf { it.isNotBlank() && !it.contains("unknown", ignoreCase = true) }
