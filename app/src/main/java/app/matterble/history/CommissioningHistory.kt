package app.matterble.history

import android.content.Context
import android.content.SharedPreferences
import app.matterble.fabric.epochSecondsNow
import app.matterble.wifi.securityFromName
import app.matterble.wifi.storedNameFor
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter

/**
 * One commissioning action this phone took, kept so the History tab can say what happened yesterday.
 *
 * An entry is a *summary of a finished run*, not a transcript: the identity of the device, the network it was given,
 * how the run ended, and what the run left behind that somebody else might have to act on (a fabric id, an address,
 * a pairing code, the answer from a hand-off server). Everything is nullable except the clock, because the run decides
 * how much it learned: a device that dies at the join leaves no address, and a run that never reached the commit leaves
 * no fabric. Nothing here is invented to fill a gap — the screen omits an absent field rather than showing a zero,
 * which is the rule [app.matterble.fabric.HandoffRecordView] already applies to a record.
 *
 * [outcomeCode] is this app's own vocabulary — the [app.matterble.ui.FinishState] the finish screen named, or
 * `"FAILED"` — kept as text so storing a run does not pin the enum's numbering, and rendered by `strings.xml` the same
 * way the finish screen renders its titles.
 */
data class CommissioningHistoryEntry(
    /** Identifies the entry in storage; the screen passes it back to forget one row. Minted by the store on append. */
    val id: String = "",
    /** Wall-clock milliseconds at the moment the run ended; the store stamps this on append and ignores a caller's. */
    val atEpochMillis: Long = 0L,
    val outcomeCode: String,
    /** The run's own words: the row of the part-way table it stopped on, or the failure it reported. */
    val detail: String? = null,
    val bleAddress: String? = null,
    val deviceName: String? = null,
    val vendorId: Int? = null,
    val productId: Int? = null,
    val discriminator: Int? = null,
    val ssid: String? = null,
    val security: String? = null,
    val hiddenNetwork: Boolean = false,
    val fabricIdHex: String? = null,
    val deviceFabricIndex: Int? = null,
    val deviceAddress: String? = null,
    val devicePort: Int? = null,
    /** Until when the hand-off window this run opened stands, in wall-clock seconds; null when it opened none. */
    val windowExpiresAtEpochSeconds: Long? = null,
    /** The pairing code the run handed over, when it handed one over. */
    val pairingCode: String? = null,
    /** What a hand-off server answered, as a code `strings.xml` renders; null when none was asked. */
    val handoffCode: String? = null,
    val handoffDetail: String? = null,
    /**
     * The hand-off record this run produced, as the text that was on the finish screen. It is kept for one reason: a
     * refused post is the one thing in this history that a person can still act on, and the row that shows a window
     * deadline while offering no way to post to it is a row that describes a recovery it cannot perform. The record is
     * the payload; the pairing code above is only its manual half, and an automation reads the object.
     */
    val handoffRecordText: String? = null,
) {
    /** When this happened, in the phone's zone, to the second — the same shape the fabric store dates its records with. */
    val atText: String
        get() = AT.format(Instant.ofEpochMilli(atEpochMillis).atZone(ZoneId.systemDefault()))

    /** What the device is called, falling back to the only name a BLE scan always has: its address. */
    val deviceLabel: String
        get() = deviceName?.takeIf { it.isNotBlank() } ?: bleAddress ?: "device"

    /** The vendor and product as the device announced them, or null when the advertisement carried neither. */
    val vendorProductHex: String?
        get() = if (vendorId == null || productId == null) null else
            "VID 0x" + vendorId.toString(16).uppercase().padStart(4, '0') +
                " PID 0x" + productId.toString(16).uppercase().padStart(4, '0')


    /** The window's deadline in this phone's zone, or null when this run opened none. */
    val windowExpiresAtText: String?
        get() = windowExpiresAtEpochSeconds?.let { AT.format(Instant.ofEpochSecond(it).atZone(ZoneId.systemDefault())) }

    /**
     * Whether that deadline has gone by. Read off the phone's clock when this is asked rather than stored, because the
     * answer changes by itself while the row does not — and a row that said *open* an hour after it lapsed is worse
     * than one that says nothing.
     */
    val windowLapsed: Boolean
        get() = windowExpiresAtEpochSeconds?.let { it <= epochSecondsNow() } ?: false

    /** Whether this record's code can still be redeemed - the inverse of [outcomeCodeSpendsPairingCode]. */
    val pairingCodeIsSpent: Boolean get() = outcomeCodeSpendsPairingCode(outcomeCode)

    /**
     * The row as text for the clipboard: field names this app wrote and will still write next release, one per line,
     * absent fields left out rather than written as empty. This is what a person pastes into a ticket or a second
     * commissioner's notes, so it is stable where the screen's wording is free to change.
     */
    val summaryForCopy: String
        get() = buildString {
            appendLine("at: $atText")
            appendLine("result: $outcomeCode")
            detail?.let { appendLine("detail: $it") }
            deviceName?.let { appendLine("name: $it") }
            bleAddress?.let { appendLine("ble-address: $it") }
            vendorProductHex?.let { appendLine(it) }
            discriminator?.let { appendLine("discriminator: $it") }
            ssid?.let { appendLine("ssid: $it") }
            security?.let { appendLine("security: $it") }
            if (hiddenNetwork) appendLine("ssid-broadcast: hidden")
            fabricIdHex?.let { appendLine("fabric: $it") }
            deviceFabricIndex?.let { appendLine("fabric-index-on-device: $it") }
            deviceAddress?.let { address ->
                append("device: ")
                append(address)
                devicePort?.let { append(":").append(it) }
                appendLine()
            }
            // The window and the code go together, and both go when the run took its fabric back: the fields stay in
            // the entry as a receipt of what happened, and one line says why neither is offered as something to act
            // on. A pasted block that named a deadline nobody can meet read as a broken record, not as a finished run.
            if (pairingCodeIsSpent) {
                if (windowExpiresAtText != null || pairingCode != null) appendLine("code: spent")
            } else {
                windowExpiresAtText?.let { appendLine("window-until: $it") }
                pairingCode?.let { appendLine("pairing-code: $it") }
            }
            handoffCode?.let { appendLine("hand-off: $it") }
            handoffDetail?.let { appendLine("hand-off detail: $it") }
            handoffRecordText?.let { appendLine("hand-off-record: $it") }
        }.trimEnd()

    companion object {
        private val AT: DateTimeFormatter = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")
    }
}

/** The stored outcome code of a run that took its own fabric back off the device. */
const val OUTCOME_CODE_CLEANED_UP: String = "CLEANED_UP"

/**
 * The stored outcome code of a run the person stopped on this phone before it reached an outcome of its own. Its own
 * code rather than `"FAILED"`, because a stop is not a device or a link refusing something: the row has to say the run
 * was given up on this side, which is the difference between retrying it and wondering what went wrong.
 */
const val OUTCOME_CODE_STOPPED: String = "STOPPED"

/**
 * Whether a run's ending spends the pairing code it minted, stated over the stored outcome code rather than over
 * [app.matterble.ui.FinishState] so the answer does not depend on which end of the app is asking. A code is a claim
 * about a fabric and a window: a run that ended *cleaned up* removed its own fabric again - README §"Stage C" calls
 * that going *back to uncommissioned* - so there is no fabric left for the code to create and no fabric left for a
 * window to stand on. Both the finish screen and a History row read this one rule, because a record that advertised
 * a code nobody can redeem is a row telling its reader to make a press that cannot work. The state name is the code
 * by construction, and a test on the enum keeps the two vocabularies from drifting apart silently.
 */
fun outcomeCodeSpendsPairingCode(outcomeCode: String): Boolean = outcomeCode == OUTCOME_CODE_CLEANED_UP

/**
 * Every commissioning run this app has finished, newest first.
 *
 * Kept in the same class of storage as the fabric and credential stores — `shared_prefs/<[FILE_NAME]>.xml`, app-private,
 * encrypted at rest by the platform, gone on *Clear storage* — because that is the only class an app without a
 * keystore-backed preference library has. The pairing code in an entry is the reason this file is not disposable
 * scratch: it is the same class of secret as the fabric blob beside it, and a run that handed off nothing is the only
 * kind that records nothing worth stealing.
 *
 * One preference key per *field*, under a per-entry prefix, rather than one serialised list: no codec is needed to
 * read a row back (the values are typed as written), an entry written by a newer build keeps its known fields instead
 * of failing to parse, and no record can corrupt its neighbours. The list is then a read of what is there, which is
 * also why no second copy of the ids exists — same reasoning as [app.matterble.fabric.FabricStore].
 *
 * [MAX_ENTRIES] bounds the file: this is a bench log, and a log nobody reads has no business growing without limit on
 * a phone. Oldest goes first when the cap is passed.
 */
class CommissioningHistoryStore(private val prefs: SharedPreferences) {

    /**
     * What is kept, newest first. The order is the store's own row counter rather than the clock: two runs can end
     * inside one millisecond — a bench retries are like that — and a list ordered by a clock that cannot tell them
     * apart has no defined answer for which came first. An entry whose timestamp is gone is skipped rather than being
     * dated at the epoch.
     */
    fun list(): List<CommissioningHistoryEntry> {
        val byId = LinkedHashMap<String, MutableMap<String, Any?>>()
        prefs.all.forEach { (key, value) ->
            if (!key.startsWith(KEY_PREFIX)) return@forEach
            val field = key.removePrefix(KEY_PREFIX)
            val separator = field.lastIndexOf('/')
            if (separator <= 0) return@forEach
            val id = field.substring(0, separator)
            byId.getOrPut(id) { mutableMapOf() }[field.substring(separator + 1)] = value
        }
        return byId.mapNotNull { (id, fields) -> entryOf(id, fields) }.sortedByDescending { it.id }
    }

    /** Keeps [entry] and returns it, dropping the oldest rows past [MAX_ENTRIES]; the id is the store's, not the caller's. */
    fun append(entry: CommissioningHistoryEntry): CommissioningHistoryEntry {
        val sequence = prefs.getLong(KEY_SEQUENCE, 0L) + 1L
        val stored = entry.copy(id = newId(sequence), atEpochMillis = System.currentTimeMillis())
        // Written key by key rather than through `putAll`: the Java signature of that method takes a map of boxed
        // objects, and Kotlin reads it back as something its own `apply` swallows. Each value keeps the type it was
        // stored under, which is also the type [entryOf] asks for.
        val editor = prefs.edit().putLong(KEY_SEQUENCE, sequence)
        fieldsOf(stored).forEach { (key, value) ->
            when (value) {
                is Long -> editor.putLong(key, value)
                is String -> editor.putString(key, value)
                is Boolean -> editor.putBoolean(key, value)
            }
        }
        editor.apply()
        trim()
        return stored
    }

    /** Writes a hand-off answer onto a row already kept: the POST settles after the run that caused it is on the trail. */
    fun setHandoffOutcome(id: String, code: String, detail: String?) {
        val editor = prefs.edit()
            .putString(field(id, FIELD_HANDOFF), code)
        detail?.let { editor.putString(field(id, FIELD_HANDOFF_DETAIL), it) }
        editor.apply()
    }

    /** Drops one row; false when it was not there — the screen says so rather than assuming. */
    fun forget(id: String): Boolean {
        val prefix = KEY_PREFIX + id + "/"
        val keys = prefs.all.keys.filter { it.startsWith(prefix) }
        if (keys.isEmpty()) return false
        prefs.edit().apply { keys.forEach { remove(it) } }.apply()
        return true
    }

    /**
     * Drops every row and says how many went. The count is of *rows the screen could read*, not of preference keys,
     * which is the number the confirmation quotes back.
     */
    fun clear(): Int {
        val removed = list().size
        val keys = prefs.all.keys.filter { it.startsWith(KEY_PREFIX) }
        if (keys.isEmpty()) return 0
        prefs.edit().apply { keys.forEach { remove(it) } }.apply()
        return removed
    }

    private fun trim() {
        val rows = list()
        if (rows.size <= MAX_ENTRIES) return
        rows.drop(MAX_ENTRIES).forEach { forget(it.id) }
    }

    companion object {
        /** Its own preference file, so a cleared commissioning log costs nothing else. */
        const val FILE_NAME = "commissioning-history"

        /** Rows kept; older runs fall off the end, oldest first. */
        const val MAX_ENTRIES = 60

        fun from(context: Context): CommissioningHistoryStore =
            CommissioningHistoryStore(
                context.applicationContext.getSharedPreferences(FILE_NAME, Context.MODE_PRIVATE),
            )

        private const val KEY_PREFIX = "entry/"

        private const val FIELD_AT = "at"
        private const val FIELD_OUTCOME = "outcome"
        private const val FIELD_DETAIL = "detail"
        private const val FIELD_BLE = "ble"
        private const val FIELD_NAME = "name"
        private const val FIELD_VID = "vid"
        private const val FIELD_PID = "pid"
        private const val FIELD_DISCRIMINATOR = "discriminator"
        private const val FIELD_SSID = "ssid"
        private const val FIELD_SECURITY = "security"
        private const val FIELD_HIDDEN = "hidden"
        private const val FIELD_FABRIC = "fabric"
        private const val FIELD_FABRIC_INDEX = "fabricIndex"
        private const val FIELD_ADDRESS = "address"
        private const val FIELD_PORT = "port"
        private const val FIELD_WINDOW_EXPIRES = "windowExpires"
        private const val FIELD_PAIRING_CODE = "pairingCode"
        private const val FIELD_HANDOFF = "handoff"
        private const val FIELD_HANDOFF_DETAIL = "handoffDetail"
        private const val FIELD_HANDOFF_RECORD = "handoffRecord"

        /**
         * The row id: the store's own counter, zero-padded so the ids sort in the order they were minted. A clock
         * would have been the natural thing, and is not enough — two runs can end in one millisecond, and then the
         * list has no order to give them.
         */
        private fun newId(sequence: Long): String = "r" + sequence.toString().padStart(12, '0')

        /** Kept beside the rows, under its own key, so clearing the history cannot take it. */
        private const val KEY_SEQUENCE = "sequence"

        private fun field(id: String, name: String) = KEY_PREFIX + id + "/" + name

        /** The row as storage holds it: absent fields simply have no key, so an absent value never reads as a zero. */
        private fun fieldsOf(entry: CommissioningHistoryEntry): List<Pair<String, Any>> = buildList {
            add(field(entry.id, FIELD_AT) to entry.atEpochMillis)
            entry.outcomeCode.takeIf { it.isNotEmpty() }?.let { add(field(entry.id, FIELD_OUTCOME) to it) }
            entry.detail?.let { add(field(entry.id, FIELD_DETAIL) to it) }
            entry.bleAddress?.let { add(field(entry.id, FIELD_BLE) to it) }
            entry.deviceName?.let { add(field(entry.id, FIELD_NAME) to it) }
            entry.vendorId?.let { add(field(entry.id, FIELD_VID) to it.toLong()) }
            entry.productId?.let { add(field(entry.id, FIELD_PID) to it.toLong()) }
            entry.discriminator?.let { add(field(entry.id, FIELD_DISCRIMINATOR) to it.toLong()) }
            entry.ssid?.let { add(field(entry.id, FIELD_SSID) to it) }
            entry.security?.let { add(field(entry.id, FIELD_SECURITY) to it) }
            if (entry.hiddenNetwork) add(field(entry.id, FIELD_HIDDEN) to true)
            entry.fabricIdHex?.let { add(field(entry.id, FIELD_FABRIC) to it) }
            entry.deviceFabricIndex?.let { add(field(entry.id, FIELD_FABRIC_INDEX) to it.toLong()) }
            entry.deviceAddress?.let { add(field(entry.id, FIELD_ADDRESS) to it) }
            entry.devicePort?.let { add(field(entry.id, FIELD_PORT) to it.toLong()) }
            entry.windowExpiresAtEpochSeconds?.let { add(field(entry.id, FIELD_WINDOW_EXPIRES) to it) }
            entry.pairingCode?.let { add(field(entry.id, FIELD_PAIRING_CODE) to it) }
            entry.handoffCode?.let { add(field(entry.id, FIELD_HANDOFF) to it) }
            entry.handoffDetail?.let { add(field(entry.id, FIELD_HANDOFF_DETAIL) to it) }
            entry.handoffRecordText?.let { add(field(entry.id, FIELD_HANDOFF_RECORD) to it) }
        }

        /** Reads a row back, or null when the only thing stored about it is that something was stored. */
        private fun entryOf(id: String, fields: Map<String, Any?>): CommissioningHistoryEntry? {
            val at = fields[FIELD_AT] as? Long ?: return null
            return CommissioningHistoryEntry(
                id = id,
                atEpochMillis = at,
                outcomeCode = fields[FIELD_OUTCOME] as? String ?: "",
                detail = fields[FIELD_DETAIL] as? String,
                bleAddress = fields[FIELD_BLE] as? String,
                deviceName = fields[FIELD_NAME] as? String,
                vendorId = (fields[FIELD_VID] as? Long)?.toInt(),
                productId = (fields[FIELD_PID] as? Long)?.toInt(),
                discriminator = (fields[FIELD_DISCRIMINATOR] as? Long)?.toInt(),
                ssid = fields[FIELD_SSID] as? String,
                security = (fields[FIELD_SECURITY] as? String)?.let { storedNameFor(securityFromName(it)) },
                hiddenNetwork = fields[FIELD_HIDDEN] as? Boolean ?: false,
                fabricIdHex = fields[FIELD_FABRIC] as? String,
                deviceFabricIndex = (fields[FIELD_FABRIC_INDEX] as? Long)?.toInt(),
                deviceAddress = fields[FIELD_ADDRESS] as? String,
                devicePort = (fields[FIELD_PORT] as? Long)?.toInt(),
                windowExpiresAtEpochSeconds = fields[FIELD_WINDOW_EXPIRES] as? Long,
                pairingCode = fields[FIELD_PAIRING_CODE] as? String,
                handoffCode = fields[FIELD_HANDOFF] as? String,
                handoffDetail = fields[FIELD_HANDOFF_DETAIL] as? String,
                handoffRecordText = fields[FIELD_HANDOFF_RECORD] as? String,
            )
        }
    }
}
