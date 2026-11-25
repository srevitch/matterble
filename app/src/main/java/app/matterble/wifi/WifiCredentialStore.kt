package app.matterble.wifi

import android.content.Context
import android.content.SharedPreferences

/**
 * The one default network this phone keeps, written to this app's own private storage — `shared_prefs/<[FILE_NAME]>.xml`
 * under the app data directory, so it is readable only to this uid, encrypted at rest by the platform's
 * file-based encryption, and gone the moment storage is cleared. One set rather than a list because the form fills
 * one network at a time and `AddOrUpdateWiFiNetwork` carries one; saving over what is there is also how a rotated
 * password is corrected.
 *
 * What is kept is clear text inside that private file. The platform gives an app without a keystore-backed
 * preference library nothing better, and this app's threat model is a lost phone (where the encryption key is
 * itself locked behind the unlock credential), not a rooted one.
 */
class WifiCredentialStore(private val prefs: SharedPreferences) {

    /**
     * The kept set, or null when nothing usable is kept. A record with no name counts as absent rather than as a
     * half-written credential: that is what an empty store looks like, and a nameless network could never be
     * loaded into a form the run would accept.
     */
    fun read(): WifiCredential? {
        val ssid = prefs.getString(KEY_SSID, null)?.trim()?.takeIf { it.isNotEmpty() } ?: return null
        val security = securityFromName(prefs.getString(KEY_SECURITY, null))
        return WifiCredential(
            ssid = ssid,
            // Re-applied rather than trusted: a record written by an older build, or edited by hand, must not
            // hand the form a passphrase for a network it is about to declare open.
            passphrase = passphraseFor(security, prefs.getString(KEY_PASSPHRASE, "").orEmpty()),
            security = security,
            hiddenNetwork = prefs.getBoolean(KEY_HIDDEN, false),
        )
    }

    /**
     * Replaces what is kept. [SharedPreferences.Editor.apply] writes the in-memory map straight away and the file
     * on its own schedule, so a read-back in this process — which is the only reader this file has — sees the new
     * value even if the screen is redrawn before the disk has it.
     */
    fun write(credential: WifiCredential) {
        prefs.edit()
            .putString(KEY_SSID, credential.ssid)
            .putString(KEY_PASSPHRASE, credential.passphrase)
            .putString(KEY_SECURITY, storedNameFor(credential.security))
            .putBoolean(KEY_HIDDEN, credential.hiddenNetwork)
            .apply()
    }

    /**
     * Forgets the kept set. Distinct from [write] of an empty credential because the settings screen has to answer
     * *nothing is kept here any more* afterwards, and a record with an empty name already reads that way to
     * [read] — clearing the keys is what makes the file agree with the screen instead of merely looking like it.
     */
    fun clear() {
        prefs.edit().clear().apply()
    }

    companion object {
        /** Its own preference file, so clearing the kept network is not entangled with anything else the app might store. */
        const val FILE_NAME = "wifi-credentials"

        fun from(context: Context): WifiCredentialStore =
            WifiCredentialStore(
                context.applicationContext.getSharedPreferences(FILE_NAME, Context.MODE_PRIVATE),
            )
    }
}

private const val KEY_SSID = "ssid"
private const val KEY_PASSPHRASE = "passphrase"
private const val KEY_SECURITY = "security"
private const val KEY_HIDDEN = "hiddenNetwork"
