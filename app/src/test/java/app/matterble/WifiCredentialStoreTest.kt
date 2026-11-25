package app.matterble

import android.content.SharedPreferences
import app.matterble.wifi.WifiCredential
import app.matterble.wifi.WifiCredentialStore
import app.matterble.wifi.WifiSecurityType
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test

/**
 * The kept credential as the form sees it: what comes back from a write, and what the reader refuses to believe.
 * The platform's preference file is stood in by a map here, so what is under test is this app's mapping onto that
 * file — which keys carry which field, blank name meaning no credential, and a record the app did not write being
 * read only as far as it can be trusted.
 */
class WifiCredentialStoreTest {

    @Test
    fun `an untouched store reads as no credential`() {
        assertNull(WifiCredentialStore(FakePreferences()).read())
    }

    /**
     * A second save has to replace every part of what was kept, not only the parts that moved: a stale hidden flag
     * or a passphrase left behind by the previous network would go out with the next run, which is the one failure
     * the user cannot see in the form because the fields they edited are the ones that did change.
     */
    @Test
    fun `saving over a credential replaces every part of it`() {
        val store = WifiCredentialStore(FakePreferences())
        store.write(WifiCredential("HomeNet", "hunter2hunter2", WifiSecurityType.WPA, hiddenNetwork = true))
        store.write(WifiCredential("GuestNet", "", WifiSecurityType.OPEN, hiddenNetwork = false))
        assertEquals(WifiCredential("GuestNet", "", WifiSecurityType.OPEN, hiddenNetwork = false), store.read())
    }

    /** Records from outside the app — hand-edited, or left by an older build — must not become a nonsense form. */
    @Test
    fun `a record the app did not write is read only as far as it can be trusted`() {
        val nameless = FakePreferences()
        nameless.put("ssid", "   ")
        nameless.put("passphrase", "hunter2hunter2")
        nameless.put("security", "wpa")
        assertNull(WifiCredentialStore(nameless).read())

        val unknownSecurity = FakePreferences()
        unknownSecurity.put("ssid", "HomeNet")
        unknownSecurity.put("passphrase", "hunter2hunter2")
        unknownSecurity.put("security", "wep-everything")
        assertEquals(
            WifiCredential("HomeNet", "hunter2hunter2", WifiSecurityType.WPA, hiddenNetwork = false),
            WifiCredentialStore(unknownSecurity).read(),
        )

        val openWithPassphrase = FakePreferences()
        openWithPassphrase.put("ssid", "HomeNet")
        openWithPassphrase.put("passphrase", "hunter2hunter2")
        openWithPassphrase.put("security", "open")
        assertEquals(
            WifiCredential("HomeNet", "", WifiSecurityType.OPEN, hiddenNetwork = false),
            WifiCredentialStore(openWithPassphrase).read(),
        )
    }
}

/**
 * The platform preference contract backed by a map. Storage itself is the platform's problem; what is checked
 * through this is the fields [WifiCredentialStore] chooses to write and the reading it makes of them.
 */
private class FakePreferences : SharedPreferences {

    private val values = mutableMapOf<String, Any?>()

    fun put(key: String, value: Any?) {
        values[key] = value
    }

    override fun getAll(): MutableMap<String, *> = values

    override fun getString(key: String?, defValue: String?): String? = values[key] as String? ?: defValue

    @Suppress("UNCHECKED_CAST")
    override fun getStringSet(key: String?, defValues: MutableSet<String>?): MutableSet<String>? =
        values[key] as MutableSet<String>? ?: defValues

    override fun getInt(key: String?, defValue: Int): Int = values[key] as? Int ?: defValue

    override fun getLong(key: String?, defValue: Long): Long = values[key] as? Long ?: defValue

    override fun getFloat(key: String?, defValue: Float): Float = values[key] as? Float ?: defValue

    override fun getBoolean(key: String?, defValue: Boolean): Boolean = values[key] as? Boolean ?: defValue

    override fun contains(key: String?): Boolean = values.containsKey(key)

    override fun edit(): SharedPreferences.Editor = FakeEditor(this)

    override fun registerOnSharedPreferenceChangeListener(
        listener: SharedPreferences.OnSharedPreferenceChangeListener?,
    ) = Unit

    override fun unregisterOnSharedPreferenceChangeListener(
        listener: SharedPreferences.OnSharedPreferenceChangeListener?,
    ) = Unit

    private class FakeEditor(private val prefs: FakePreferences) : SharedPreferences.Editor {

        private val staged = mutableMapOf<String, Any?>()
        private var cleared = false

        override fun putString(key: String?, value: String?): SharedPreferences.Editor = stage(key, value)

        override fun putStringSet(key: String?, values: MutableSet<String>?): SharedPreferences.Editor =
            stage(key, values)

        override fun putInt(key: String?, value: Int): SharedPreferences.Editor = stage(key, value)

        override fun putLong(key: String?, value: Long): SharedPreferences.Editor = stage(key, value)

        override fun putFloat(key: String?, value: Float): SharedPreferences.Editor = stage(key, value)

        override fun putBoolean(key: String?, value: Boolean): SharedPreferences.Editor = stage(key, value)

        override fun remove(key: String?): SharedPreferences.Editor = stage(key, null)

        override fun clear(): SharedPreferences.Editor {
            cleared = true
            return this
        }

        override fun commit(): Boolean {
            apply()
            return true
        }

        override fun apply() {
            if (cleared) prefs.values.clear()
            staged.forEach { (key, value) ->
                if (value == null) prefs.values.remove(key) else prefs.values[key] = value
            }
            cleared = false
            staged.clear()
        }

        private fun stage(key: String?, value: Any?): SharedPreferences.Editor {
            if (key != null) staged[key] = value
            return this
        }
    }
}
