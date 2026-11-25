package app.matterble

import android.app.Application
import androidx.test.core.app.ApplicationProvider
import app.matterble.ui.MatterViewModel
import app.matterble.wifi.WifiCredential
import app.matterble.wifi.WifiCredentialStore
import app.matterble.wifi.WifiSecurityType
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * The two actions the Wi-Fi form offers over the kept credential, driven through the ViewModel and read back out of
 * the app's own preference file, so the persistence path here is the platform's rather than a stand-in: what a save
 * has to leave in the file, what a load is allowed to overwrite and what it must leave alone, and which refusals
 * stop a save before anything is written.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class MatterViewModelCredentialStoreTest {

    private val app: Application
        get() = ApplicationProvider.getApplicationContext()

    @Test
    fun `saving the form leaves the trimmed credential in the app storage and says so`() {
        val viewModel = MatterViewModel(app)
        viewModel.onSsidChanged("  HomeNet  ")
        viewModel.onPassphraseChanged("hunter2hunter2")
        viewModel.onHiddenToggled(true)

        viewModel.saveFormCredentials()

        assertNull(viewModel.state.value.formError)
        assertEquals("SAVED", viewModel.state.value.storeNotice)
        // Read back through a second store over the same file: what the form believes has to be what the file holds.
        assertEquals(
            WifiCredential("HomeNet", "hunter2hunter2", WifiSecurityType.WPA, hiddenNetwork = true),
            WifiCredentialStore.from(app).read(),
        )
    }

    /** The whole point of keeping a set: a ViewModel built as if the app had been closed and opened again starts with it. */
    @Test
    fun `a saved credential is offered to the next screen rather than only to the one that saved it`() {
        MatterViewModel(app).run {
            onSsidChanged("HomeNet")
            onPassphraseChanged("hunter2hunter2")
            saveFormCredentials()
        }

        assertEquals(
            WifiCredential("HomeNet", "hunter2hunter2", WifiSecurityType.WPA, hiddenNetwork = false),
            MatterViewModel(app).state.value.storedCredential,
        )
    }

    /**
     * Loading fills the credential and nothing else: the country code and the regulatory location describe the
     * device being provisioned, so a saved home network must not quietly re-declare where the device sits.
     */
    @Test
    fun `loading fills the network fields and leaves the regulatory ones alone`() {
        val viewModel = MatterViewModel(app)
        viewModel.onSsidChanged("HomeNet")
        viewModel.onPassphraseChanged("hunter2hunter2")
        viewModel.onHiddenToggled(true)
        viewModel.saveFormCredentials()

        viewModel.onSsidChanged("Elsewhere")
        viewModel.onPassphraseChanged("temporary")
        viewModel.onCountryChanged("de")
        viewModel.loadStoredCredentials()

        val state = viewModel.state.value
        assertEquals("HomeNet", state.ssid)
        assertEquals("hunter2hunter2", state.passphrase)
        assertTrue(state.hiddenNetwork)
        assertEquals("DE", state.country)
        assertNull(state.formError)
        assertEquals("LOADED", state.storeNotice)
    }

    @Test
    fun `loading from an empty store refuses and keeps what was typed`() {
        val viewModel = MatterViewModel(app)
        viewModel.onSsidChanged("Elsewhere")
        viewModel.onPassphraseChanged("typed-in-here")

        viewModel.loadStoredCredentials()

        val state = viewModel.state.value
        assertEquals("STORE_EMPTY", state.storeNotice)
        assertEquals("Elsewhere", state.ssid)
        assertEquals("typed-in-here", state.passphrase)
    }

    /** Two saves of different networks replace one set, and have to say they did: "Saved" alone reads as an addition. */
    @Test
    fun `saving a second network replaces the first and names it as a replacement`() {
        val viewModel = MatterViewModel(app)
        viewModel.onSsidChanged("HomeNet")
        viewModel.onPassphraseChanged("hunter2hunter2")
        viewModel.saveFormCredentials()
        assertEquals("SAVED", viewModel.state.value.storeNotice)

        viewModel.onSsidChanged("GuestNet")
        viewModel.saveFormCredentials()

        assertEquals("REPLACED", viewModel.state.value.storeNotice)
        assertEquals(
            WifiCredential("GuestNet", "hunter2hunter2", WifiSecurityType.WPA, hiddenNetwork = false),
            WifiCredentialStore.from(app).read(),
        )
    }

    /**
     * A store is only worth writing if what it holds could ever be sent, so the two rules a run applies — a name it
     * will accept, and a passphrase length §11.9.7.3 admits — are applied here too, before anything is written.
     */
    @Test
    fun `a save refuses what a run could not have sent and writes nothing`() {
        val viewModel = MatterViewModel(app)

        viewModel.onSsidChanged("   ")
        viewModel.saveFormCredentials()
        assertEquals("STORE_NAME_MISSING", viewModel.state.value.storeNotice)

        viewModel.onSsidChanged("A".repeat(40))
        viewModel.saveFormCredentials()
        assertEquals("STORE_NAME_MISSING", viewModel.state.value.storeNotice)

        viewModel.onSsidChanged("HomeNet")
        viewModel.onPassphraseChanged("shorty")
        viewModel.saveFormCredentials()
        assertEquals("STORE_PASSPHRASE_LENGTH", viewModel.state.value.storeNotice)
        assertNull("nothing reached the file", WifiCredentialStore.from(app).read())
    }

    @Test
    fun `editing the form retires the last answer about the store`() {
        val viewModel = MatterViewModel(app)
        viewModel.onSsidChanged("HomeNet")
        viewModel.onPassphraseChanged("hunter2hunter2")
        viewModel.saveFormCredentials()
        assertEquals("SAVED", viewModel.state.value.storeNotice)

        viewModel.onPassphraseChanged("hunter2hunter23")

        assertNull(viewModel.state.value.storeNotice)
    }
}
