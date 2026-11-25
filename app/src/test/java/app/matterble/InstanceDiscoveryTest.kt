package app.matterble

import app.matterble.handoff.DiscoveredInstance
import app.matterble.handoff.HA_LANDING_PAGE_VERSION
import app.matterble.handoff.discoveredFromTxt
import app.matterble.handoff.distinctInstances
import app.matterble.handoff.isStillSettingUp
import app.matterble.handoff.preferredBaseUrl
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * JVM-only tests for reading Home Assistant's LAN announcements: what a record must carry to be kept, and which
 * address a record falls back to when the announcement itself was blank, foreign or not yet a server.
 */
class InstanceDiscoveryTest {

    @Test
    fun `a complete record is kept and its own internal url is the address to use`() {
        // The internal URL is Home Assistant's statement about how it likes to be reached; when it names the very
        // machine that answered, there is nothing to second-guess. The trailing slash goes, because every path this
        // app builds hangs off the base.
        val instance = discoveredFromTxt(
            mapOf(
                "location_name" to "Kitchen Hub",
                "uuid" to UUID_A,
                "version" to "2026.11.1",
                "internal_url" to "http://192.168.6.21:8123/",
                "external_url" to "https://ha.example.duckdns.org:12345",
            ),
            host = "192.168.6.21",
            port = 8123,
        )
        assertNotNull(instance)
        assertEquals(UUID_A, instance!!.uuid)
        assertEquals("Kitchen Hub", instance.name)
        assertEquals("2026.11.1", instance.version)
        assertEquals("http://192.168.6.21:8123", instance.internalUrl)
        assertEquals("https://ha.example.duckdns.org:12345", instance.externalUrl)
        assertEquals("http://192.168.6.21:8123", instance.preferredBaseUrl())
        assertFalse(instance.isStillSettingUp)
    }

    @Test
    fun `a blanked internal url is normal and the resolved address is the answer`() {
        // A TXT value over 230 bytes is replaced by an empty string rather than truncated, and an unknown internal
        // URL is empty by design — the record is not broken, and the browse that just resolved an address is the
        // answer the fallback is allowed to reach for. (The blank name also falls back: a chip is called something.)
        val blanked = discoveredFromTxt(
            mapOf("uuid" to UUID_A, "version" to "2026.11.1", "internal_url" to ""),
            host = "192.168.6.21",
            port = 80,
        )
        assertNotNull(blanked)
        assertEquals("http://192.168.6.21:80", blanked!!.preferredBaseUrl())
        assertEquals("192.168.6.21", blanked.name)
        val absent = discoveredFromTxt(mapOf("uuid" to UUID_A), host = "192.168.6.21", port = 8123)
        assertEquals("http://192.168.6.21:8123", absent!!.preferredBaseUrl())
    }

    @Test
    fun `an internal url naming a different host loses to the address that answered`() {
        // A leftover from the previous network, or an external-url habit: the announcement says one host, the LAN
        // just answered from another, and browsing is for the LAN. The URL's https comes along nowhere — a resolved
        // address alone was never observed to speak TLS.
        val instance = discoveredFromTxt(
            mapOf(
                "location_name" to "Kitchen Hub",
                "uuid" to UUID_A,
                "version" to "2026.11.1",
                "internal_url" to "https://homeassistant.home:8443/",
            ),
            host = "192.168.6.21",
            port = 8123,
        )
        assertNotNull(instance)
        assertEquals("http://192.168.6.21:8123", instance!!.preferredBaseUrl())
        // Kept verbatim: the record quotes what was announced, and using it is a decision for the moment of dialling.
        assertEquals("https://homeassistant.home:8443", instance.internalUrl)
    }

    @Test
    fun `the same machine under its mDNS spelling is the same machine`() {
        // "homeassistant.local" answering and announcing on "homeassistant" is one box wearing two names; there the
        // announcement's own scheme and port are honoured rather than flattened to the resolved record.
        val instance = discoveredFromTxt(
            mapOf(
                "uuid" to UUID_A,
                "version" to "2026.11.1",
                "internal_url" to "https://homeassistant:8443",
            ),
            host = "HomeAssistant.local",
            port = 8123,
        )
        assertEquals("https://homeassistant:8443", instance!!.preferredBaseUrl())
    }

    @Test
    fun `an announced name is cleaned and cut without splitting a letter`() {
        // Dots are label separators to DNS-SD, which is why Home Assistant announces names with dots replaced by
        // spaces and cut to the label's 63 bytes; an escaped `\.` is what an uncleaned announcement reaches a browser
        // with, and a byte-exact cut of what arrives long would otherwise hand the screen half of a `ü`.
        val long = discoveredFromTxt(
            mapOf("uuid" to UUID_A, "location_name" to "Werkstatt\\.Küche." + "u".repeat(90)),
            host = "192.168.6.21",
            port = 8123,
        )
        assertEquals("Werkstatt Küche " + "u".repeat(46), long!!.name)
        assertFalse(long.name.contains('.'))
        assertFalse(long.name.contains('\\'))

        // Fifty `ü` are 100 bytes and 63 only fits thirty-one of them whole.
        val split = discoveredFromTxt(
            mapOf("uuid" to UUID_A, "location_name" to "ü".repeat(50)),
            host = "192.168.6.21",
            port = 8123,
        )
        assertEquals("ü".repeat(31), split!!.name)
        assertTrue(split.name.toByteArray(Charsets.UTF_8).size <= 63)
    }

    @Test
    fun `a landing page answers and is not a server yet`() {
        // The landing page advertises this very service type with a placeholder version while core installs; the
        // document says to treat a missing or placeholder version as unknown, and *unknown* is what lets the screen
        // say "still setting itself up" instead of refusing an unreachable server.
        val landing = discoveredFromTxt(
            mapOf(
                "location_name" to "Home Assistant 1234567890AB",
                "uuid" to UUID_A,
                "version" to HA_LANDING_PAGE_VERSION,
                "landingpage" to "True",
            ),
            host = "192.168.6.21",
            port = 80,
        )
        assertNotNull(landing)
        assertEquals("", landing!!.version)
        assertTrue(landing.isStillSettingUp)

        // No version at all is the same unknown, and a `landingpage` property standing wherever core never sets one
        // unmakes even a real-looking version: whatever is talking, it is not core.
        val voiceless = discoveredFromTxt(mapOf("uuid" to UUID_A, "location_name" to "Attic"), host = "10.0.0.2", port = 8123)
        assertTrue(voiceless!!.isStillSettingUp)
        val wearingAMask = discoveredFromTxt(
            mapOf("uuid" to UUID_A, "version" to "2026.11.1", "landingpage" to "true"),
            host = "10.0.0.2",
            port = 8123,
        )
        assertTrue(wearingAMask!!.isStillSettingUp)
    }

    @Test
    fun `a record with no uuid is nothing to hand over`() {
        // The uuid is the whole point of a discovery record — an identity is all a chip has to keep — and *Instance
        // discovery* promises every real instance carries 32 hex characters created on first run. None of that is a
        // record's own claim to make; one address with no identity behind it is a rumour.
        assertNull(discoveredFromTxt(mapOf("location_name" to "Kitchen", "version" to "2026.11.1"), host = "10.0.0.2", port = 8123))
        assertNull(discoveredFromTxt(mapOf("uuid" to "   ", "location_name" to "Kitchen"), host = "10.0.0.2", port = 8123))
        assertNull(discoveredFromTxt(mapOf("uuid" to UUID_A), host = "  ", port = 8123))
    }

    @Test
    fun `one uuid answers once and the list is read by name`() {
        // The same instance re-announces and re-resolves all browse long; the first record is the one the person
        // was shown, so its address is what the kept instance carries, and the list orders itself for reading —
        // case aside — not for the order answers happened to arrive in.
        val kitchen = instance(UUID_A, "Kitchen", "192.168.1.10", 8123)
        val garden = instance("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b", "Garden Home", "192.168.1.11", 80)
        val kitchenAgain = instance(UUID_A, "Kitchen", "192.168.1.99", 80)
        val distinct = distinctInstances(listOf(kitchen, garden, kitchenAgain))
        assertEquals(2, distinct.size)
        assertEquals(listOf("Garden Home", "Kitchen"), distinct.map { it.name })
        assertEquals("192.168.1.10", distinct[1].host)
        assertEquals(8123, distinct[1].port)

        val barn = instance("0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c", "Barn", "192.168.1.12", 8123)
        val cellar = instance("0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d", "attic", "192.168.1.13", 8123)
        assertEquals(
            listOf("attic", "Barn"),
            distinctInstances(listOf(barn, cellar)).map { it.name },
            "ordering reads names case-aside, not by codepoint",
        )
    }

    @Test
    fun `a v6 address that answered becomes a bracketed url`() {
        // A resolved v6 address is full of colons and a bare one in a URL is a port separator in the wrong place;
        // an interface suffix is an OS note a URL cannot carry.
        val v6 = discoveredFromTxt(mapOf("uuid" to UUID_A), host = "fd12:3456::89ab", port = 8123)
        assertEquals("http://[fd12:3456::89ab]:8123", v6!!.preferredBaseUrl())
        val linkLocal = discoveredFromTxt(mapOf("uuid" to UUID_A), host = "fe80::1%wlan0", port = 80)
        assertEquals("http://[fe80::1]:80", linkLocal!!.preferredBaseUrl())
    }

    private fun instance(uuid: String, name: String, host: String, port: Int): DiscoveredInstance =
        discoveredFromTxt(
            mapOf("uuid" to uuid, "location_name" to name, "version" to "2026.11.1"),
            host = host,
            port = port,
        )!!

    private companion object {
        private const val UUID_A = "0d1c9f8e7b6a5d4c3b2a1f0e9d8c7b6a"
    }
}
