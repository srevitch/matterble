package app.matterble

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import app.matterble.handoff.HomeAssistantSettings
import app.matterble.handoff.HomeAssistantStore
import app.matterble.handoff.MatterProbe
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * What the phone keeps about a hand-off server, read back out of a real preference file.
 *
 * A settings *model* is tested elsewhere against a fake; a settings *store* can only be tested against the thing it
 * exists to survive, which is a file written by an older build and read by this one. Three rules are worth the Robolectric
 * for that reason: a probe answer is one of three readings and an unreadable one is the reading that asks again;
 * forgetting a server takes its announced name and uuid with it, because those are as much that server as its address
 * is; and the keys a previous build wrote are the keys this build reads, so an upgrade neither loses the server nor
 * goes on reporting a server it no longer has or honouring a choice it no longer asks for.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class HomeAssistantStoreTest {

    private lateinit var prefs: android.content.SharedPreferences
    private lateinit var store: HomeAssistantStore

    @Before
    fun keptFileStartsEmpty() {
        prefs = ApplicationProvider.getApplicationContext<Context>()
            .getSharedPreferences("home-assistant-test", Context.MODE_PRIVATE)
        prefs.edit().clear().apply()
        store = HomeAssistantStore(prefs)
    }

    /**
     * The answer to *does this server have Matter* is stored as the three readings it can have and no more. A build
     * that wrote no such key, or wrote a value a later build will not recognise, reads back as *never asked* — the state
     * that asks again — rather than as *absent*, which is a claim about a server nobody probed.
     */
    @Test
    fun `a probe answer survives a write and an unreadable one becomes never asked`() {
        assertEquals(MatterProbe.UNKNOWN, store.read().matter)
        store.write(store.read().copy(matter = MatterProbe.ABSENT))
        assertEquals(MatterProbe.ABSENT, store.read().matter)
        prefs.edit().putString("matter", "nonsense").apply()
        assertEquals(MatterProbe.UNKNOWN, store.read().matter)
    }

    /**
     * Forgetting is not a partial act. An instance's announced uuid is the identity this app re-adopts a token against,
     * so a kept uuid behind a blank address would have the next discovery quietly reconnecting a server the person
     * disconnected, with a name on the card that no longer belongs to anything.
     */
    @Test
    fun `forgetting the server leaves no announcement behind either`() {
        store.write(
            HomeAssistantSettings(
                serverUrl = "http://172.16.0.7:8123",
                instanceUuid = "0123456789abcdef0123456789abcdef",
                instanceName = "Kitchen",
                instanceVersion = "2026.11.1",
                accessToken = "eyJhbGci",
            ),
        )

        store.clear()

        val kept = store.read()
        assertEquals("", kept.serverUrl)
        assertEquals("", kept.instanceUuid)
        assertEquals("", kept.instanceName)
        assertEquals("", kept.accessToken)
    }

    /**
     * A server written by a build that routed hand-offs through a webhook id, and that kept how a run ends as a fact
     * about that server, is still the server this build delivers to: the address and the token carry across the
     * upgrade, and both dead keys go at the first write rather than staying alive in a file nothing reads — the
     * route because a hand-off has one door now, the answer because whether this run hands the device over is this
     * run's to give. This is the upgrade path a person never opts into and never sees, and the failure modes are the
     * ones that hurt: a phone that loses its server on the next save, or one that goes on honouring an answer nobody
     * is asking for.
     */
    @Test
    fun `a server an older build wrote survives the upgrade and its dead keys do not`() {
        prefs.edit()
            .putString("serverUrl", "http://172.16.0.7:8123")
            .putString("webhookId", "matter_handoff")
            .putString("accessToken", "eyJhbGci")
            .putBoolean("autoHandoff", true)
            .apply()

        val kept = store.read()

        assertEquals("http://172.16.0.7:8123", kept.serverUrl)
        assertEquals(HomeAssistantSettings.EVENT_TYPE, kept.handoffTarget)
        assertTrue("the token an older build kept is what a hand-off rides now", kept.canUseSocket)

        store.write(kept)
        assertFalse("the retired route must not outlive the write", prefs.all.containsKey("webhookId"))
        assertFalse(
            "nor may the retired answer about how a run ends, which would keep this phone answering it",
            prefs.all.containsKey("autoHandoff"),
        )
    }

    /** The new keys start blank rather than guessed at: a server that was typed was not announced by anything. */
    @Test
    fun `a server typed by hand keeps no announcement`() {
        store.write(HomeAssistantSettings(serverUrl = "http://ha.home:8123", accessToken = "t"))

        val kept = store.read()
        assertEquals("", kept.instanceUuid)
        assertEquals("", kept.instanceName)
        assertEquals("", kept.instanceVersion)
        assertTrue(kept.canUseSocket)
    }
}
