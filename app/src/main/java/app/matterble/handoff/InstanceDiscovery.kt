package app.matterble.handoff

/**
 * Every decision this app makes about the Home Assistants it has heard on the local network, and none of the
 * Android that hears them.
 *
 * The address is the one field of a hand-off nobody can skip and the one field Home Assistant already publishes
 * (`HANDOFF-PAIRING-PLAN.md` §1): core announces itself as the mDNS service `_home-assistant._tcp.local.` with the
 * TXT properties `location_name`, `uuid`, `version`, `internal_url` and `external_url`, on a service host of
 * `<uuid>.local.`, and Home Assistant's developer document *Instance discovery* says the companion apps browse
 * exactly that "so apps can find it without asking the user to type an address". What a browse hands back is not a
 * server though. It is one machine's statement about itself, and that statement can be mid-installation, can have
 * blanked its own long values, and can name a host other than the one that answered. Those are the cases this file
 * decides, so that `InstanceBrowser` stays the one API call and one UTF-8 decode that it is, and so every rule here
 * is a JVM test rather than something only a phone can find out.
 */

/**
 * The browse type for Home Assistant's own announcement.
 *
 * The published record is `_home-assistant._tcp.local.` — `ZEROCONF_TYPE` in `components/zeroconf/const.py` — and
 * Android's `NsdManager` wants it without the trailing domain, the way it wants the Bluetooth scan filters without
 * the protocol bytes. One constant here rather than two strings that can drift apart.
 */
const val HA_SERVICE_TYPE = "_home-assistant._tcp"

/**
 * The `version` the Home Assistant OS landing page announces while core is still being installed.
 *
 * *Instance discovery* documents it plainly: the landing page advertises the same service type with a `version` of
 * `0000.0.0` and "a running core never sets `landingpage`". A running core also never sends this version, so seeing
 * it can only mean *not yet* — the machine is there, the person's work is not done, and saying so beats an
 * unreachable refusal by exactly one line of notice.
 */
const val HA_LANDING_PAGE_VERSION = "0000.0.0"

/**
 * One Home Assistant this phone heard on the LAN. `uuid` is the stable identity; the address is not.
 *
 * The uuid exists because addresses do not: *Instance discovery* calls it "a stable, opaque identifier of 32
 * hexadecimal characters, created on first run" and tells clients to "use it to recognize an instance you have seen
 * before, even when its address changes", which is why [HomeAssistantSettings.instanceUuid] keeps it — an instance
 * that takes a fresh DHCP lease keeps its token instead of pointing a ten-year credential at whatever now answers
 * that address. Everything else in here is what the announcement said, not what was measured today: [version] is
 * empty when the announced version was missing or a placeholder, and [host] and [port] sit beside [internalUrl]
 * rather than behind it, because which of them is the address is [preferredBaseUrl]'s decision at the moment of use.
 */
data class DiscoveredInstance(
    /** The announced instance id; the record's whole reason to be kept. */
    val uuid: String,
    /** A cleaned `location_name` for a chip to carry, falling back to the address when the announcement was blank. */
    val name: String,
    /** The announced Core version; empty means never heard, not old, and it is what [isStillSettingUp] reads. */
    val version: String,
    /** `internal_url` as announced, trailing slash gone; blank is normal, not corrupt. */
    val internalUrl: String,
    /** `external_url` as announced; kept because a person may recognise their own domain name and nothing else. */
    val externalUrl: String,
    /** The address the browse resolved, as it answered from the LAN. */
    val host: String,
    /** The port the browse resolved; Home Assistant serves 8123, or 80 behind the Supervisor. */
    val port: Int,
)

/**
 * The record worth telling a person about, or nothing when there is none.
 *
 * A record without a `uuid` is not an instance: *Instance discovery* gives every real one an id of 32 hex characters
 * created on first run, so a service answering to this type with no id is somebody else's device, a spoof, or half a
 * record — and an identity is the only thing worth putting a chip over.
 *
 * An *empty* value is different from a missing one and means nothing is wrong: a TXT value may hold at most 230
 * bytes and Home Assistant replaces a longer one with an empty string rather than truncate it, "so one long URL does
 * not break the whole announcement". A blank `internal_url` is therefore an ordinary Tuesday, and every blank field
 * has a fallback decided here rather than a half-truth kept: the host and port that answered stand in for the URLs,
 * and the resolved address stands in for a blank name, because a chip has to be called *something*.
 *
 * The name is cleaned here even though Home Assistant cleans it first — dots become spaces, because a DNS label's
 * dots are label separators, and the announcement is cut to the label's 63 bytes — because older and third-party
 * announcements do not promise that, an escaped `\.` is what some stacks hand a browser at all, and a chip's label is
 * a thin place to discover either. The re-cut lands on codepoint boundaries, since a byte-exact cut of an announced
 * name that arrived long can otherwise hand the screen half of an `ü`.
 *
 * And a `version` that is missing, equal to [HA_LANDING_PAGE_VERSION], or announced alongside the landing page's
 * `landingpage` property is *unknown*, not a version — documented as such ("Treat a missing or placeholder version as
 * unknown") and stored as the empty string this app already uses for *never heard* ([HomeAssistantSettings.instanceVersion]).
 */
fun discoveredFromTxt(attributes: Map<String, String>, host: String, port: Int): DiscoveredInstance? {
    val uuid = attributes.txtValue("uuid")
    if (uuid.isEmpty()) return null
    val resolvedHost = host.trim()
    val internalUrl = attributes.announcedBaseUrl("internal_url")
    if (resolvedHost.isEmpty() && internalUrl.isEmpty()) return null
    val name = cleanAnnouncedName(attributes.txtValue("location_name"))
        .ifEmpty { resolvedHost.ifEmpty { "Home Assistant" } }
    return DiscoveredInstance(
        uuid = uuid,
        name = name,
        version = announcedVersion(attributes),
        internalUrl = internalUrl,
        externalUrl = attributes.announcedBaseUrl("external_url"),
        host = resolvedHost,
        port = port,
    )
}

/**
 * The base to talk to this instance at, right now: the announced internal URL when it describes the machine that
 * answered, the resolved LAN address otherwise.
 *
 * The internal URL is Home Assistant's own statement about how it likes to be reached — it may carry a TLS front or
 * a port the resolved record does not show — and it is honoured when it describes *this* machine. But it is a
 * statement, and statements go stale in ways resolutions do not: an `external_url` habit, a leftover from a previous
 * network, a `homeassistant.local` kept after the box moved. Browsing is for the LAN, and the resolved address is
 * the one that answered from it just now, so when the two name different hosts the address wins and the URL's scheme
 * comes along nowhere: `http`, because a resolved address alone was never observed to speak TLS — https is always a
 * thing a URL said. The same host spelled differently (`homeassistant.local` announcing on `homeassistant`) is still
 * the same host, and there the announcement's own scheme is kept.
 */
fun DiscoveredInstance.preferredBaseUrl(): String {
    if (host.isEmpty()) return internalUrl
    if (internalUrl.isNotEmpty() && serverUrlProblem(internalUrl) == null &&
        sameMachine(host, urlHostOf(internalUrl))
    ) {
        return internalUrl
    }
    return lanUrl(host, port)
}

/**
 * Whether this announcement is a server still setting itself up — worth a line of notice rather than an unreachable
 * refusal, because the machine is answering and the person has only not finished installing yet.
 *
 * *Instance discovery* documents the Home Assistant OS landing page as advertising this very service type with a
 * placeholder version, and instructs clients to treat a missing or placeholder version as unknown. Unknown is what
 * [discoveredFromTxt] stores for both of those, so the empty [DiscoveredInstance.version] carries this decision; the
 * placeholder is compared too, because a hand-built record can carry what the wire said.
 */
val DiscoveredInstance.isStillSettingUp: Boolean
    get() = version.isBlank() || version == HA_LANDING_PAGE_VERSION

/**
 * The instances to show a person: one per uuid, ordered by the names they will be read by.
 *
 * A browse answers the same instance many times — every re-announce, every re-resolve — and a double-listed server
 * invites the person to wonder whether the LAN holds two of them while a name-keyed dedup hides two servers that
 * share a room name. So this dedups by the only stable identity there is, and where two records carry one uuid the
 * first seen wins: that is the record the person was shown, and rewriting its address under their finger is worth
 * less than keeping a port nobody has dialled yet. Names order case-insensitively because a list is read, not
 * searched; equal names keep their seen order, which sorting preserves by construction.
 */
fun distinctInstances(found: List<DiscoveredInstance>): List<DiscoveredInstance> =
    found.distinctBy { it.uuid }
        .sortedBy { it.name.lowercase() }

/**
 * Why a discovery callback failed, in words — never as a code, because the codes are an mDNS stack's diary and the
 * only fact a person can act on is that the phone's discovery said no.
 *
 * The integers are `NsdManager`'s `FAILURE_*` constants, mirrored here as literals because this file must run on a
 * JVM to be tested and cannot import a framework class to name them; a code this app has never met is the generic
 * failure it is, and none of the five is worth more than one sentence to the screen.
 */
fun discoveryFailureWords(failureCode: Int, serviceName: String? = null): String {
    val who = serviceName?.takeIf { it.isNotBlank() }?.let { "\"$it\"" } ?: "that Home Assistant"
    return when (failureCode) {
        NSD_FAILURE_NOT_FOUND -> "$who stopped answering before its address could be looked up."
        NSD_FAILURE_BAD_PROTOCOL_VERSION -> "This phone's network discovery is too old for what $who announced."
        NSD_FAILURE_NETWORK_FAILURE -> "The network went away while $who's address was being looked up."
        NSD_FAILURE_IN_PROGRESS -> "Network discovery on this phone is already looking."
        else -> "Network discovery on this phone failed while looking for $who."
    }
}

/** `NsdManager.FAILURE_NOT_FOUND` — found, then gone before resolution. */
private const val NSD_FAILURE_NOT_FOUND = 1

/** `NsdManager.FAILURE_BAD_PROTOCOL_VERSION`. */
private const val NSD_FAILURE_BAD_PROTOCOL_VERSION = 2

/** `NsdManager.FAILURE_NETWORK_FAILURE`. */
private const val NSD_FAILURE_NETWORK_FAILURE = 3

/** `NsdManager.FAILURE_IN_PROGRESS`. */
private const val NSD_FAILURE_IN_PROGRESS = 5

/** A TXT value as announced, outer space gone; a missing key and an emptied one are the same blank. */
private fun Map<String, String>.txtValue(key: String): String = this[key]?.trim().orEmpty()

/**
 * An announced URL in the shape every kept base URL in this app has: trimmed, trailing slash gone. Kept verbatim
 * beyond that — the announcement is quoted, and whether the quote is usable is [preferredBaseUrl]'s decision at the
 * moment someone dials, not the parser's at the moment it arrives.
 */
private fun Map<String, String>.announcedBaseUrl(key: String): String = txtValue(key).trimEnd('/')

/**
 * The announced version, or empty when the announcement does not carry one that means anything: absent, the landing
 * page's [HA_LANDING_PAGE_VERSION], or anything the landing page's own `landingpage` property accompanies — a running
 * core never sets it, so wherever it stands, whatever it says about versions is not core talking.
 */
private fun announcedVersion(attributes: Map<String, String>): String {
    val announced = attributes.txtValue("version")
    if (announced.isEmpty() || announced == HA_LANDING_PAGE_VERSION) return ""
    if (attributes.txtValue("landingpage").equals("True", ignoreCase = true)) return ""
    return announced
}

/** The 63 bytes one DNS label holds — the ceiling a DNS-SD instance name is cut to, by the announcer and again here. */
private const val MAX_LABEL_BYTES = 63

/**
 * The announced instance name as a label: `\.` unescaped and plain dots both become spaces (Home Assistant announces
 * `location_name` with "dots replaced with spaces, and cut to fit the 63 byte limit" for exactly this reason — a
 * DNS-SD instance name's dots separate labels, and an announcement that skipped the cleanup reaches a browser still
 * carrying the escape), runs of spaces collapsed, the whole trimmed, and the result cut to [MAX_LABEL_BYTES] UTF-8
 * bytes without splitting a codepoint.
 */
private fun cleanAnnouncedName(raw: String): String {
    val spaced = raw.replace("\\", "").replace('.', ' ')
        .fold(StringBuilder()) { kept, char ->
            if (char == ' ' && kept.isNotEmpty() && kept.last() == ' ') kept else kept.append(char)
        }
        .toString()
        .trim()
    var bytes = 0
    val kept = StringBuilder()
    var index = 0
    while (index < spaced.length) {
        val codePoint = Character.codePointAt(spaced, index)
        val width = utf8Width(codePoint)
        if (bytes + width > MAX_LABEL_BYTES) break
        bytes += width
        kept.appendCodePoint(codePoint)
        index += Character.charCount(codePoint)
    }
    return kept.toString()
}

/** How many UTF-8 bytes one codepoint costs, by the ranges that decide it — no encoder run for a number this small. */
private fun utf8Width(codePoint: Int): Int = when {
    codePoint < 0x80 -> 1
    codePoint < 0x800 -> 2
    codePoint < 0x10000 -> 3
    else -> 4
}

/**
 * The host a URL claims, or empty when the URL cannot be read: any scheme, any userinfo, both bracketed and plain
 * IPv6, and anything after the authority, all set aside; case set aside last. This is a comparison, not a dialling
 * address — [serverUrlProblem] has already refused the junk before this is trusted.
 */
private fun urlHostOf(url: String): String {
    val authority = url.substringAfter("://", url)
        .substringBefore('/')
        .substringBefore('?')
        .substringBefore('#')
        .substringAfterLast('@')
    val host = if (authority.startsWith("[")) authority.substringAfter('[').substringBefore(']')
    else authority.substringBefore(':')
    return if (host.isBlank() || host.any { it.isWhitespace() }) "" else host.lowercase().trimEnd('.')
}

/**
 * Whether the address the browse resolved and the host a URL name are one machine. Case, a trailing dot and the
 * `.local` suffix are spelling — `homeassistant` answering as `homeassistant.local` is the same box announcing on
 * both of its names — while `ha.example.com` and `192.168.6.21` are as different as a memory and a sighting, however
 * convenient it would be to call them one.
 */
private fun sameMachine(resolvedHost: String, announcedHost: String): Boolean {
    val here = canonicalHost(resolvedHost)
    return here.isNotEmpty() && here == canonicalHost(announcedHost)
}

/** A host reduced to what two spellings share: lowercase, no trailing dot, no mDNS suffix. */
private fun canonicalHost(host: String): String = host.lowercase().trimEnd('.').removeSuffix(".local")

/**
 * The resolved address as a base URL: over `http`, because TLS is only ever something a URL claimed and this URL is
 * the announcement's absence; an IPv6 address bracketed, because a resolved v6 address is full of colons and an
 * unbracketed one in a URL is a port separator that arrived in the wrong place; a zone id set aside, because
 * `fe80::1%wlan0` is an interface note a URL cannot carry. No port is a URL without one rather than one with `:0`.
 */
private fun lanUrl(host: String, port: Int): String {
    val address = host.substringBefore('%')
    val authority = if (address.contains(':')) "[$address]" else address
    return if (port > 0) "http://$authority:$port" else "http://$authority"
}
