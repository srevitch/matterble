package app.matterble

import android.app.Application
import androidx.test.core.app.ApplicationProvider
import app.matterble.handoff.PendingSignIn
import app.matterble.handoff.SignInAnswer
import app.matterble.handoff.SignInListener
import app.matterble.ui.MainActivity
import app.matterble.ui.MatterViewModel
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

/**
 * The half of a sign-in the person never asked to leave.
 *
 * A code arriving on this phone's port is the moment this app's own window has to come back: the browser that
 * carried the password is left holding a spent tab, and the exchange that spends the code runs against the LAN
 * from behind that tab. Pinned here is the decision, which is a routing decision and not an intent recipe: an
 * answer that came back through the browser — a code, or the instance's own refusal — brings the window, while
 * an ending the wait inferred on its own leaves the person wherever abandoning a sign-in had taken them. The
 * launch itself is a plain `startActivity`, and the platform's background-launch exemption is the running
 * [app.matterble.ui.SignInLegService]'s to carry, not Robolectric's to enforce.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class SignInLegForegroundTest {

    private val app: Application
        get() = ApplicationProvider.getApplicationContext()

    /** A sign-in as the wait would have handed it over, on a port this test will not answer. */
    private fun pendingSignIn(): PendingSignIn {
        val listener = SignInListener.open()
        return PendingSignIn("http://ha.test", "verifier", "state", null, listener.callback(), listener)
    }

    /** Drains whatever the screens queued while building, so the only launch a test sees is the launch under test. */
    private fun drainStartedActivities() {
        while (shadowOf(app).peekNextStartedActivity() != null) {
            shadowOf(app).nextStartedActivity
        }
    }

    @Test
    fun theCodeTheBrowserCameBackWithBringsThisAppsOwnWindowForward() = runBlocking {
        val viewModel = MatterViewModel(app)
        drainStartedActivities()

        // The token endpoint behind the shadowed connection answers with an empty body, which spends the code's
        // routing without a LAN; what belongs to this test is the window, and it was brought before any of that.
        viewModel.routeSignInAnswer(pendingSignIn(), SignInAnswer.Authorized("single-use-code"))

        val started = shadowOf(app).nextStartedActivity
        assertEquals(MainActivity::class.java.name, started.component?.className)
    }

    @Test
    fun aSignInNobodyCameBackForLeavesTheWindowWhereThePersonWent() = runBlocking {
        val viewModel = MatterViewModel(app)
        drainStartedActivities()

        viewModel.routeSignInAnswer(
            pendingSignIn(),
            SignInAnswer.Cancelled("the browser never brought the answer back to this phone"),
        )

        assertNull(shadowOf(app).nextStartedActivity)
        assertEquals("HA_SIGNIN_CANCELLED", viewModel.state.value.handoffNotice)
    }
}
