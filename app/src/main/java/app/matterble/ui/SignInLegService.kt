package app.matterble.ui

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import androidx.core.content.getSystemService
import app.matterble.R
import app.matterble.handoff.SignInListener

/**
 * The second half of a sign-in, run as a foreground service so the work belongs to the app doing it rather than to the
 * app the person happens to be looking at.
 *
 * [SignIn] hands a browser the window and waits for an answer on a loopback port. When that answer arrives this app is
 * a background app spending a code against the same address the browser was just talking to, and this phone holds a
 * backgrounded app's connections to local addresses. Measured against a live instance on 2026-11-11, screen on and the
 * device nowhere near idle: three exchanges in a row died on `failed to connect to /172.16.0.16 (port 8123) … after
 * 15000ms` with `matterble:commissioning` held — a wake lock buys CPU and no network policy cares about that — while
 * the same sign-in completed in 14 s the one time this app was back in front, and completed first try with the app
 * exempted from doze. Those two successes are the same exemption seen from either side, and a foreground service is the
 * third one, the only one an app can take for itself without a dialog.
 *
 * It is therefore begun *before* the browser is handed the URL, because on API 34+ a foreground service may only be
 * started from an app that is already foreground or newly so, and it ends with the leg it was there for. A person who
 * closes the tab instead of signing in leaves the notification standing until [GUARD_CEILING_MS] has passed, after
 * which the service gives up by itself: an abandoned sign-in is not a reason to advertise oneself forever.
 *
 * The `specialUse` type is the honest label — this is neither data sync the person queued nor a media session — and it
 * is the type Android admits without a purpose-specific permission. The class is reached only by its own
 * `begin`/`end` pair: nothing else in the app has ever needed a service.
 */
class SignInLegService : Service() {

    private val handler = Handler(Looper.getMainLooper())

    /** Nothing binds this: it is started, it holds itself up, and it is stopped. */
    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        ServiceCompat.startForeground(this, NOTIFICATION_ID, notification(), ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        // Re-armed on every start so a second sign-in in one process restarts the clock on giving up.
        handler.removeCallbacksAndMessages(null)
        handler.postDelayed({ stopSelf(NOTIFICATION_ID) }, GUARD_CEILING_MS)
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        handler.removeCallbacksAndMessages(null)
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        super.onDestroy()
    }

    private fun notification(): Notification = NotificationCompat.Builder(this, CHANNEL_ID)
        .setSmallIcon(R.drawable.ic_launcher_foreground)
        .setContentTitle(getString(R.string.title_signin_leg))
        .setContentText(getString(R.string.body_signin_leg))
        .setOngoing(true)
        // The leg is seconds long on the phone that is waiting on a person who is standing at the screen; a
        // notification that arrived only after a ten-second delay would be a notification about a sign-in that had
        // already finished.
        .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
        .setContentIntent(
            // Tapping comes home rather than to the browser that was left holding the login page. A service cannot
            // bring its own app forward, but a tap is the person's own gesture and this is the one way back that a
            // phone never questions.
            homeIntent(0),
        )
        // The leg has to be endable from where it is visible. Without an action this notification is a status the
        // person can read and not answer — the audit's *uncancellable* — and a broadcast or a receiver would be a
        // component for one button: `singleTop` means this lands as `onNewIntent` on the window that is already up,
        // which is where the ViewModel that owns the wait lives.
        .addAction(0, getString(R.string.action_give_up_signin), giveUpIntent())
        .build()

    private fun homeIntent(code: Int): PendingIntent = PendingIntent.getActivity(
        this,
        code,
        Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
        PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
    )

    private fun giveUpIntent(): PendingIntent = PendingIntent.getActivity(
        this,
        CODE_GIVE_UP,
        Intent(this, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
            .putExtra(MainActivity.EXTRA_GIVE_UP_SIGN_IN, true),
        PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
    )

    companion object {
        /** Low importance: this is a status the person can already read on the screen behind it. */
        const val CHANNEL_ID = "matterble-signin"
        /** A separate request code: two PendingIntents differing only in their extras would otherwise overwrite one
         *  another, which is what the request code is for. */
        private const val CODE_GIVE_UP = 1


        private const val NOTIFICATION_ID = 0x516E

        /**
         * How long a leg this guard outlives: the whole of the wait for the browser to come back
         * ([SignInListener.LISTEN_TIMEOUT_MS]) plus the minutes the exchange and the mint can take on a phone that
         * makes them wait, because a guard that died mid-leg leaves the leg exactly where this class found it.
         */
        private val GUARD_CEILING_MS = SignInListener.LISTEN_TIMEOUT_MS.toLong() + 3 * 60_000L

        /**
         * Holds the process up for one sign-in's second half. Call this while this app still owns the window: API 34+
         * refuses a background start of a foreground service with a `ForegroundServiceStartNotAllowedException`, and a
         * sign-in's second half is by definition after the window has been given away.
         */
        fun begin(context: Context) {
            context.getSystemService<NotificationManager>()?.createNotificationChannel(
                NotificationChannel(
                    CHANNEL_ID,
                    context.getString(R.string.channel_signin),
                    NotificationManager.IMPORTANCE_LOW,
                ),
            )
            ContextCompat.startForegroundService(context, Intent(context, SignInLegService::class.java))
        }

        /** Lets go of the leg. Idempotent: an end with nothing running is a no-op, so every exit path can call it. */
        fun end(context: Context) {
            context.stopService(Intent(context, SignInLegService::class.java))
        }
    }
}
