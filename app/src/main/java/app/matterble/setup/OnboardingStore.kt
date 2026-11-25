package app.matterble.setup

import android.content.Context
import android.content.SharedPreferences

/**
 * The one thing this app keeps about its own life rather than about a device: whether the person standing in
 * front of it has been through the introduction.
 *
 * It is a bit and not a derivation because the alternative reads the wrong person's mind. *No Wi-Fi set kept*
 * cannot be the signal, since a network whose key is not to hand is a real thing to keep and a person is
 * allowed to decline keeping one — which is an answer, and an answer has to be written by whoever gave it.
 * Nor can a first commissioning run be the signal: a drive-mode launch is a scripted bench cycle, not a first
 * journey, and the introduction must not be consumed by an `adb` command. So the flag is written by one press
 * of one of the two controls that end the introduction, and by nothing else.
 *
 * Its own preference file, on the same footing as the credential, fabric and history stores: app-private,
 * encrypted at rest by the platform's file-based encryption, gone with *Clear storage*, and — under
 * `android:allowBackup="false"` — not carried to a new device either. A phone this app has never been shown on
 * is a first run, which is exactly what the flag then says.
 */
class OnboardingStore(private val prefs: SharedPreferences) {

    fun introductionComplete(): Boolean = prefs.getBoolean(KEY_INTRODUCTION_COMPLETE, false)

    /** The press that ends the introduction, whichever of the two controls it was. */
    fun completeIntroduction() {
        prefs.edit().putBoolean(KEY_INTRODUCTION_COMPLETE, true).apply()
    }

    /**
     * *Show the introduction again*. Removes the one key rather than clearing the file, so a second answer
     * recorded here later cannot be taken away by a control that was written about this one.
     */
    fun reopenIntroduction() {
        prefs.edit().remove(KEY_INTRODUCTION_COMPLETE).apply()
    }

    /**
     * Whether the nearby-devices dialog has ever been answered on this phone. Android cannot tell an app the
     * difference between *never asked* and *asked and refused for good* — `shouldShowRequestPermissionRationale`
     * answers false to both — and that difference is the whole difference between offering a dialog again and
     * sending the person to the page that can undo a refusal. So the app keeps the one fact it is qualified to
     * keep: that a dialog was put in front of somebody and they answered it.
     */
    fun bleDialogAsked(): Boolean = prefs.getBoolean(KEY_BLE_DIALOG_ASKED, false)

    /** Written on the answer rather than the dispatch: a request the process died before answering was never asked. */
    fun markBleDialogAsked() {
        prefs.edit().putBoolean(KEY_BLE_DIALOG_ASKED, true).apply()
    }

    companion object {
        const val FILE_NAME = "onboarding"

        fun from(context: Context): OnboardingStore =
            OnboardingStore(
                context.applicationContext.getSharedPreferences(FILE_NAME, Context.MODE_PRIVATE),
            )
    }
}

private const val KEY_INTRODUCTION_COMPLETE = "introductionComplete"
private const val KEY_BLE_DIALOG_ASKED = "bleDialogAsked"
