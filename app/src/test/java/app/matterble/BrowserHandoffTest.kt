package app.matterble

import android.app.Application
import android.content.Intent
import androidx.test.core.app.ApplicationProvider
import app.matterble.ui.openInCaptiveTabOrBrowser
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

/**
 * The route taken when no installed browser offers the Custom Tabs service.
 *
 * The captive tab needs the browser to ship a service, and a GrapheneOS phone with a bare Chromium — or with no
 * browser at all, which is the configuration this project keeps meeting — is a real one, so the fallback is the
 * branch that has to keep working. The other branch is a phone's capability rather than this app's logic, and is
 * checked against a real browser on a real device: the tab opens inside this app's window, and the run's trail says
 * which way it went.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class BrowserHandoffTest {

    private val context: Application get() = ApplicationProvider.getApplicationContext()

    @Test
    fun aPhoneWithoutACustomTabsBrowserHandsThePageToTheBrowser() {
        val captive = openInCaptiveTabOrBrowser(context, URL)

        assertFalse("took the captive route with no service installed", captive)
        val started = shadowOf(context).nextStartedActivity
        assertEquals(Intent.ACTION_VIEW, started.action)
        assertEquals(URL, started.dataString)
    }

    private companion object {
        const val URL = "https://hass.example/auth/authorize?response_type=code"
    }
}
