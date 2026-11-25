package app.matterble.wifi

/**
 * The router-label QR payload — `WIFI:T:WPA;S:Cafe;P:swordfish;H:false;;`, the format the Wi-Fi Alliance published
 * and what router admin pages, phones and label printers export — read as the one network this app can be told
 * about. Android-free like the rest of the form's rules, so the escaping and the security mapping run on a JVM.
 *
 * Four decisions are made here rather than on whichever screen the fill lands on:
 *
 *  - **The code is the whole answer for the network it names.** A scanned `P:` replaces a typed passphrase rather
 *    than being merged with it, and an absent `P:` empties the field: a code is a copy of what the router holds,
 *    and keeping a stale password beside a freshly scanned name is the failure this control exists to remove. The
 *    country code and the regulatory location are untouched for the reason [WifiCredential] gives — they describe
 *    the device, not the network.
 *  - **Only "no password" is OPEN.** The mapping is [securityFromCapabilities]'s: the cluster infers the real
 *    security from the credential's length and the beacons the device hears (§11.9.7.3), so the choice the form
 *    holds is only whether a credential goes at all. `WEP`, `WPA`, `WPA2`, `WPA3`, `SAE` and `EAP` therefore all
 *    read as a network with a password, and 802.1X is reported beside it as a warning, for the reason
 *    [isEnterpriseSecurity] gives — this form has nowhere to collect a client identity.
 *  - **`OWE` reads as open.** Enhanced Open negotiates per-connection keys with no pre-shared secret to stage, so
 *    there is nothing for `AddOrUpdateWiFiNetwork`'s credential field to carry.
 *  - **Unknown fields are ignored.** The format has grown `E:`, `I:`, `R:`, certificate and anonymous-identity
 *    fields that this form cannot use; a code carrying them names the same network, and refusing one because it
 *    knows something extra is a refusal the user can do nothing about.
 *
 * Both `:` and `=` are accepted as the key/value separator, with the legacy `SSID`/`TYPE`/`PWD` names beside the
 * one-letter ones, because the generator tools in the field genuinely disagree — ZXing and Android's own reader
 * write and read both forms.
 */
sealed interface WifiQrReading {

    /**
     * The network a code names. The name is trimmed, because the run trims it anyway and the form has to show what
     * it will send; the passphrase is what the code carried, character for character, since a password is the one
     * field where a space can be part of the value.
     */
    data class Network(
        val ssid: String,
        val passphrase: String,
        val security: WifiSecurityType,
        val hiddenNetwork: Boolean,
        val enterprise: Boolean = false,
    ) : WifiQrReading

    /**
     * A payload that was worth handing over but named no network this form can hold. The reason is the code the
     * screen turns into a sentence: `QR_NOT_NETWORK` for a payload that is not a Wi-Fi code at all (the camera's
     * shape check is the same prefix test, so this is the belt to that brace — a frame whose prefix a `trim`
     * disagrees with), `QR_NO_NAME` for a Wi-Fi code carrying no name or a blank one, and `QR_NAME_TOO_LONG` for a
     * name past the 32 characters [isValidSsid] will take.
     */
    data class Refusal(val reason: String) : WifiQrReading
}

/**
 * Whether a decoded frame is a network code worth parsing. The scanner asks this before it latches, for the reason
 * the pairing-code scanner gives for its own shape check: a frame carrying a URL or a vCard is not the code this
 * screen was opened for, and latching on it leaves the camera refusing every frame after a payload it had already
 * thrown away.
 */
fun looksLikeWifiQr(raw: String): Boolean = payloadBody(raw) != null

/**
 * Reads a scanned payload as a network. Every answer is in [WifiQrReading]: this neither throws nor returns null,
 * because the caller has to be able to say *why* a scan did not fill the form.
 */
fun readWifiQr(raw: String): WifiQrReading {
    val body = payloadBody(raw) ?: return WifiQrReading.Refusal("QR_NOT_NETWORK")
    val fields = fieldsOf(body)
    val ssid = field(fields, KEY_SSID).orEmpty().trim()
    if (ssid.isEmpty()) return WifiQrReading.Refusal("QR_NO_NAME")
    if (!isValidSsid(ssid)) return WifiQrReading.Refusal("QR_NAME_TOO_LONG")
    val passphrase = field(fields, KEY_PASSWORD).orEmpty()
    val declared = field(fields, KEY_AUTH_TYPE).orEmpty().trim().lowercase()
    val security = securityFromAuthType(declared, passphrase)
    return WifiQrReading.Network(
        ssid = ssid,
        passphrase = if (security == WifiSecurityType.OPEN) "" else passphrase,
        security = security,
        hiddenNetwork = isTrueValue(field(fields, KEY_HIDDEN)),
        enterprise = declaresEnterprise(declared, field(fields, KEY_IDENTITY)),
    )
}

/** The payload minus its prefix, or null when the payload carries none: `ANDROIDWIFI:` is the older spelling of the same thing. */
private fun payloadBody(raw: String): String? {
    val trimmed = raw.trim()
    return PREFIXES.firstOrNull { trimmed.startsWith(it, ignoreCase = true) }
        ?.let { trimmed.substring(it.length) }
}

/**
 * One pass over the body: `;` ends a field, the first unescaped `:` or `=` ends its key, and a `\` makes the next
 * character literal — the code's own rule that `; : ,` and `\` are escaped rather than structural. The escape is
 * consumed here rather than in a second sweep, because a separator has to be found before the characters around it
 * are unescaped: `P:a\;b` is the password `a;b`, and a splitter that unescaped first would cut it in two.
 */
private fun fieldsOf(body: String): Map<String, String> {
    val fields = mutableMapOf<String, String>()
    val key = StringBuilder()
    val value = StringBuilder()
    var inValue = false
    var escaped = false
    fun record() {
        // A dangling escape at the end of a field is malformed input, and the character is not lost by dropping it.
        if (escaped) (if (inValue) value else key).append('\\')
        if (inValue && key.isNotBlank()) fields[key.toString().trim().uppercase()] = value.toString()
        key.clear()
        value.clear()
        inValue = false
        escaped = false
    }
    for (character in body) {
        when {
            escaped -> {
                (if (inValue) value else key).append(character)
                escaped = false
            }
            character == '\\' -> escaped = true
            character == ';' -> record()
            !inValue && (character == ':' || character == '=') -> inValue = true
            else -> (if (inValue) value else key).append(character)
        }
    }
    record()
    return fields
}

private fun field(fields: Map<String, String>, keys: Set<String>): String? =
    keys.firstNotNullOfOrNull { fields[it] }

/**
 * The two choices the form holds, from the code's authentication type. A type of `EAP` and a type of `WPA2` are the
 * same answer here — a password goes — which is why both are [WifiSecurityType.WPA] and the difference is reported
 * by [declaresEnterprise] instead of by this function.
 */
private fun securityFromAuthType(declaredType: String, passphrase: String): WifiSecurityType = when {
    declaredType.isEmpty() -> if (passphrase.isBlank()) WifiSecurityType.OPEN else WifiSecurityType.WPA
    declaredType in OPEN_TYPES -> WifiSecurityType.OPEN
    else -> WifiSecurityType.WPA
}

/**
 * Whether the code says 802.1X. An identity field is trusted even against a `T:` that does not name EAP: a code that
 * carries a client identity is a code for a network a password cannot open, and the warning is worth raising on the
 * contradiction rather than filing it under the ordinary case.
 */
private fun declaresEnterprise(declaredType: String, identity: String?): Boolean =
    declaredType.contains("eap") || declaredType.contains("8021x") || declaredType.contains("802.1x") ||
        declaredType.contains("wapi-cert") || !identity.isNullOrBlank()

private fun isTrueValue(value: String?): Boolean =
    value?.trim().let { it != null && (it.equals("true", ignoreCase = true) || it == "1") }

private val PREFIXES = listOf("WIFI:", "ANDROIDWIFI:")

/** Spellings of "no password" seen in the wild, including the empty type an omitted `T:` leaves. */
private val OPEN_TYPES = setOf("nopass", "nopassword", "none", "open", "owe")

private val KEY_SSID = setOf("S", "SSID")
private val KEY_AUTH_TYPE = setOf("T", "TYPE")
private val KEY_PASSWORD = setOf("P", "PWD", "PSK")
private val KEY_HIDDEN = setOf("H")
private val KEY_IDENTITY = setOf("I")
