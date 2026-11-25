package app.matterble

import android.app.Application
import android.app.Notification
import android.os.Looper
import androidx.test.core.app.ApplicationProvider
import app.matterble.handoff.SignInListener
import app.matterble.ui.SignInLegService
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import java.time.Duration

/**
 * The foreground service that covers a sign-in's second half, asked about the two things it exists to be: held up the
 * moment it is started, and gone when the sign-in it was waiting on evidently is not coming.
 *
 * The deadline is the claim worth a test. A leg that finishes is stopped by the flow that finished it —
 * [app.matterble.ui.MatterViewModel] ends the guard on every way out of the leg — but a person who closes the browser
 * tab rather than signing in leaves nothing to call that stop, and the only thing between one abandoned sign-in and a
 * notification that never goes away is this service deciding for itself that its wait is over.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class SignInLegServiceTest {

    @Test
    fun aLegHeldUpSaysWhatItIsWaitingFor() {
        // A notification a person cannot read is one they dismiss angry: the leg names the server it is waiting on,
        // because that is the thing they can go and finish.
        val service = leg()
        val shadow = shadowOf(service)
        assertTrue("started but not held up", shadow.isLastForegroundNotificationAttached)
        val title = shadow.lastForegroundNotification.extras.getString(Notification.EXTRA_TITLE).orEmpty()
        assertTrue("the notification names nothing the person can act on: $title", title.contains("Home Assistant"))
    }

    @Test
    fun endingTheLegTakesTheNotificationWithIt() {
        val controller = Robolectric.buildService(SignInLegService::class.java).create().startCommand(0, 1)
        controller.destroy()
        val shadow = shadowOf(controller.get())
        assertFalse("a finished sign-in left its notification behind", shadow.isLastForegroundNotificationAttached)
        assertTrue("the notification was left to be dismissed by hand", shadow.notificationShouldRemoved)
    }

    @Test
    fun theGuardGivesUpWhenTheSignInItWasCoveringNeverCameBack() {
        // The wait this service outlives is the listener's own: it has to last the minutes a person is allowed to spend
        // at the login page, and then it has to stop. The clock step is whatever the listener's patience is today plus
        // the exchange allowance, not a number this file remembers — the point of the test is that the guard stops,
        // not that the window has some particular length.
        val shadow = shadowOf(leg())
        assertFalse("gave up before its own deadline", shadow.isStoppedBySelf)
        shadowOf(Looper.getMainLooper()).idleFor(
            Duration.ofMillis(SignInListener.LISTEN_TIMEOUT_MS.toLong() + 4 * 60_000L),
        )
        assertTrue("still holding a notification for a sign-in nobody came back from", shadow.isStoppedBySelf)
    }

    @Test
    fun endingFromTheFlowSideStopsTheLegTheFlowStarted() {
        // [SignInLegService.end] is what every way out of the leg calls; an end that named the wrong component would
        // leave every successful sign-in holding a notification, which is the failure this whole test file is about.
        val context: Application = ApplicationProvider.getApplicationContext()
        leg()
        SignInLegService.end(context)
        val stopped = shadowOf(context).nextStoppedService
        assertEquals(SignInLegService::class.java.name, stopped?.component?.className)
    }

    /** One started leg, built the way the flow starts it. */
    private fun leg() = Robolectric.buildService(SignInLegService::class.java).create().startCommand(0, 1).get()
}
