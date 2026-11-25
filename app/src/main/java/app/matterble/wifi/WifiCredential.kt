package app.matterble.wifi

/**
 * A set of Wi-Fi credentials this phone keeps so the same password does not have to be typed again: the pair one
 * `AddOrUpdateWiFiNetwork` carries (`SSID | Credentials`, §11.9.7.3) plus the hidden-network flag, which is this
 * app's reading of the device's own scan rather than something the cluster is told. Country code and regulatory
 * location are deliberately absent — they say where the device will sit, not how it joins, so a saved home
 * network survives either being changed.
 */
data class WifiCredential(
    val ssid: String,
    val passphrase: String,
    val security: WifiSecurityType,
    val hiddenNetwork: Boolean,
)

/**
 * The form's contents as a credential, ready to keep. The name is trimmed because the run trims it, and the
 * passphrase goes through [passphraseFor] so what is stored is exactly what would have gone on the wire: an open
 * network keeps none, a secured one keeps its trimmed text. A blank name is allowed through here because the form
 * already has one message for it; [WifiCredentialStore.read] refuses a blank name as the way an empty store looks.
 */
fun credentialFromForm(
    ssid: String,
    passphrase: String,
    security: WifiSecurityType,
    hiddenNetwork: Boolean,
): WifiCredential =
    WifiCredential(
        ssid = ssid.trim(),
        passphrase = passphraseFor(security, passphrase),
        security = security,
        hiddenNetwork = hiddenNetwork,
    )

/**
 * A security name from anywhere in this app — the word in a stored record, or the drive-mode `security` extra —
 * mapped onto the two choices case-insensitively. Unrecognised or absent reads as WPA: a secured network is the
 * common case, and mistaking one for open drops the password on the way to the device, which fails there as a
 * bare authentication refusal.
 */
fun securityFromName(name: String?): WifiSecurityType =
    name?.let { given ->
        WifiSecurityType.entries.firstOrNull { entry -> entry.name.equals(given.trim(), ignoreCase = true) }
    } ?: WifiSecurityType.WPA

/** The word a credential's security is kept under; [securityFromName] reads it back. */
fun storedNameFor(security: WifiSecurityType): String = security.name.lowercase()
