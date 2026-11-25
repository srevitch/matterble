package app.matterble.handoff

import android.content.Context
import android.content.SharedPreferences

/**
 * Whether this server has the Matter integration, as last asked rather than as believed.
 *
 * It is asked because the answer is worth having before a run rather than after one: `matter/commission_on_network` is
 * a command of the Matter integration, so a server without it answers the take with a refusal minutes into a run whose
 * window has by then been opened. UNKNOWN is a real third state and not a false — nothing has been asked yet, and a
 * screen that read *never asked* as *not there* would tell a lie about a server nobody probed.
 */
enum class MatterProbe { UNKNOWN, PRESENT, ABSENT }

/**
 * The Home Assistant server this app hands devices on to.
 *
 * What is kept here is a route, not an intent: whether a given run ends in a hand-off is that run's own answer, asked
 * on the run form and defaulted by the token described below. The hand-off leaves the finish screen's print-and-copy
 * path where it is — the record is still what carries a pairing window to a second commissioner — and what these
 * settings add is a route: the run that opens a window can put that record in front of the server that is going to
 * act on it instead of waiting
 * for a finger to copy it. There is one door for that — the instance's own event bus, over the socket the token pays
 * for. The webhook post this app used to offer as a second door carried the same body, could not say whether anything
 * behind the address had read it, and left the take that follows a hand-off (`matter/commission_on_network`, a socket
 * command) needing a credential its own post never asked for.
 *
 * [instanceUuid], [instanceName] and [instanceVersion] are what Home Assistant announces for itself over mDNS, not what
 * somebody typed: the uuid is the identity ("use it to recognize an instance you have seen before, even when its
 * address changes", Home Assistant's *Instance discovery*), so an instance that gets a new lease keeps its token instead
 * of pointing a ten-year credential at whatever now answers that address. [accessToken] is a long-lived access token,
 * sent as `Authorization: Bearer`, minted either by the sign-in flow or by the person on Home Assistant's own profile
 * page. It is what every question this app now asks of a server costs: an address with no token behind it can be
 * probed, browsed to, and walked to a browser, but it cannot be handed a device through. That is why this whole set
 * sits in the same class of storage as the Wi-Fi passphrase.
 */
data class HomeAssistantSettings(
    /** Base of the server, scheme and host and port included, no trailing slash — e.g. `http://homeassistant.home:8123`. */
    val serverUrl: String = "",
    /** Home Assistant's own instance id, from its mDNS announcement; empty when the server was typed rather than found. */
    val instanceUuid: String = "",
    /** `location_name` as announced, which is the words the screen calls this server. */
    val instanceName: String = "",
    /** The announced Core version, as far as it was ever heard; empty means never heard, not old. */
    val instanceVersion: String = "",
    /** Long-lived access token; empty means this server can be probed and signed in to but not handed a device. */
    val accessToken: String = "",
    /** Whether the Matter integration is loaded, as last asked. */
    val matter: MatterProbe = MatterProbe.UNKNOWN,
) {
    /** Whether there is anywhere to put a hand-off at all. */
    val isConfigured: Boolean get() = serverUrl.isNotBlank()

    /** Whether this server is signed in to, which is what makes a hand-off possible at all. */
    val isSignedIn: Boolean get() = accessToken.isNotBlank()

    /**
     * Where a hand-off goes, which is one event type and not a choice: this app fires [EVENT_TYPE] on the instance's
     * own bus and there is no second door left to name. Null when no server is configured, because *nowhere is named*
     * is a different sentence from *it goes here*.
     */
    val handoffTarget: String? get() = EVENT_TYPE.takeIf { isConfigured }

    /** Where a "is this server there?" question goes: Home Assistant's own status endpoint. */
    val statusUrl: String get() = "$serverUrl/api/"

    /** The words the screens call this server — its own announced name, and failing that the host somebody typed. */
    val displayName: String get() = instanceName.ifBlank { hostOf(serverUrl) }

    /** What to write on a long-lived token, so the person can find this app again on Home Assistant's Security page. */
    val tokenClientName: String get() = HomeAssistantClient.SOURCE

    /**
     * Whether a screen may ask this server anything over its socket: the hand-off fire, the Matter question and the
     * take all ride a connection that needs an address to open and a token to spend. One address with no token behind
     * it answers the HTTP questions and refuses the socket ones, which is why this is one gate and not two.
     */
    val canUseSocket: Boolean get() = isConfigured && isSignedIn

    /** Nothing kept at all, which is what *Disconnect* and *Forget the server* both have to answer. */
    fun cleared(): HomeAssistantSettings = HomeAssistantSettings()

    companion object {
        /**
         * The event type a hand-off is fired as. Fixed and printed rather than generated and copied: a name somebody
         * types once into an automation trigger is a smaller ask than a 64-hex secret transcribed off a phone screen.
         */
        const val EVENT_TYPE = "matterble_handoff"
    }
}

/**
 * The URL as it will be kept: outer space gone, a trailing slash gone (every path below is built from the base, and a
 * slash kept there would double up), and the scheme left alone — a user who typed `HTTPS://` meant that, and the
 * difference between the two is the port they did not type.
 */
fun normalizedServerUrl(raw: String): String = raw.trim().trimEnd('/')

/**
 * The host of a kept base URL, for the one line a screen has left when a server has no announced name. Anything it
 * cannot read is reported as nothing rather than as a half-parsed host: this is a label, and a wrong label is worse
 * than an absent one.
 */
fun hostOf(url: String): String = url.trim()
    .removePrefix("http://").removePrefix("https://").removePrefix("ws://").removePrefix("wss://")
    .substringBefore('/').substringBefore('?')
    .takeIf { it.isNotBlank() && !it.any { c -> c.isWhitespace() } }
    .orEmpty()

/**
 * Why this base URL cannot be used, as a code `strings.xml` renders, or null when it can. Checked at the point of
 * saving rather than at the point of posting: a hand-off that fails because a URL lost its scheme is a hand-off whose
 * failure lands minutes after the keypress that caused it, and the form has the field in front of it right now.
 */
fun serverUrlProblem(url: String): String? {
    val trimmed = url.trim()
    if (trimmed.isEmpty()) return "HA_URL_MISSING"
    val schemeEnd = trimmed.indexOf("://")
    if (schemeEnd <= 0) return "HA_URL_SCHEME"
    val scheme = trimmed.substring(0, schemeEnd).lowercase()
    if (scheme != "http" && scheme != "https") return "HA_URL_SCHEME"
    val rest = trimmed.substring(schemeEnd + 3)
    if (rest.isBlank() || rest.first() == '/') return "HA_URL_HOST"
    if (rest.any { it.isWhitespace() }) return "HA_URL_SPACE"
    return null
}

/**
 * What this phone keeps about a hand-off server, in `shared_prefs/<[FILE_NAME]>.xml` — the same class of app-private,
 * encrypted-at-rest storage as the credential and fabric stores, and for the same reason: an access token is a
 * credential. *Clear storage* taking it costs a route, not a secret the device cares about.
 *
 * The keys a previous build wrote are the keys this one reads, so an upgraded phone keeps its server and its token.
 * The announced uuid, name and version start empty, which is the honest reading of a server that was typed rather than
 * found — and they stay empty for such a server, because there is nothing to announce about an address that was
 * transcribed from somewhere else. Two keys died along the way: the webhook id a build before this one routed
 * hand-offs through, and the automatic-hand-off flag, whose answer moved to the run that owes it. Both are dropped the
 * first time anything writes here, so the file cannot go on reporting a route or a policy the app no longer takes.
 */
class HomeAssistantStore(private val prefs: SharedPreferences) {

    /** Never null: an unset server is empty fields, which is what the form shows. */
    fun read(): HomeAssistantSettings = HomeAssistantSettings(
        serverUrl = prefs.getString(KEY_URL, "").orEmpty(),
        instanceUuid = prefs.getString(KEY_UUID, "").orEmpty(),
        instanceName = prefs.getString(KEY_NAME, "").orEmpty(),
        instanceVersion = prefs.getString(KEY_VERSION, "").orEmpty(),
        accessToken = prefs.getString(KEY_TOKEN, "").orEmpty(),
        matter = prefs.getString(KEY_MATTER, "").orEmpty().asMatterProbe(),
    )

    /** Replaces what is kept, empty fields included — saving an empty form is forgetting the server. */
    fun write(settings: HomeAssistantSettings) {
        prefs.edit()
            .putString(KEY_URL, settings.serverUrl)
            .putString(KEY_UUID, settings.instanceUuid)
            .putString(KEY_NAME, settings.instanceName)
            .putString(KEY_VERSION, settings.instanceVersion)
            .putString(KEY_TOKEN, settings.accessToken)
            .putString(KEY_MATTER, settings.matter.name)
            // Whether a run ends in a hand-off stopped being a fact about the server, so the key a build that thought
            // otherwise left behind is retired here rather than carried: a phone that pairs again gets the default its
            // pairing earns, not an answer it gave to a different question.
            .remove(KEY_AUTO)
            // The routing choice a previous build made, retired rather than carried: a hand-off has one door now.
            .remove(KEY_WEBHOOK)
            .apply()
    }

    /** The same fields emptied, the announcement included: a forgotten server leaves no name behind either. */
    fun clear() = write(HomeAssistantSettings())

    companion object {
        const val FILE_NAME = "home-assistant"

        fun from(context: Context): HomeAssistantStore =
            HomeAssistantStore(context.applicationContext.getSharedPreferences(FILE_NAME, Context.MODE_PRIVATE))

        private const val KEY_URL = "serverUrl"
        private const val KEY_UUID = "instanceUuid"
        private const val KEY_NAME = "instanceName"
        private const val KEY_VERSION = "instanceVersion"
        /** The key a previous build routed hand-offs by; read by nothing, and cleared by every write. */
        private const val KEY_WEBHOOK = "webhookId"
        private const val KEY_TOKEN = "accessToken"
        private const val KEY_MATTER = "matter"
        /** The key a previous build kept *hand off automatically* under; read by nothing, and cleared by every write. */
        private const val KEY_AUTO = "autoHandoff"
    }
}

/**
 * A stored probe answer. Anything unreadable — a missing key, an older build's half-written value — is UNKNOWN, which
 * is the state that asks again rather than the state that reports.
 */
private fun String.asMatterProbe(): MatterProbe = when (lowercase()) {
    "present" -> MatterProbe.PRESENT
    "absent" -> MatterProbe.ABSENT
    else -> MatterProbe.UNKNOWN
}
