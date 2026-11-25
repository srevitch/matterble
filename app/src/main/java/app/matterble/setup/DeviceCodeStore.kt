package app.matterble.setup

import android.content.Context
import android.content.SharedPreferences
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter

/**
 * One pairing code this phone knows, and the device it knows it for.
 *
 * The row answers one question - *what code goes with this device?* - which is why it is keyed by the device rather
 * than by the text: a code read twice off the same label, or read off two switches of the same model, is one lookup
 * here and a list of readings somewhere else. What the code was read from is a fact about the moment it was read;
 * what it goes with is the fact the next visit needs.
 *
 * The identity is what the phone heard rather than what the code claimed, and only while a device was selected can a
 * code be attached to anything at all: a typed code with no device in front of it is a fact about nobody.
 * [deviceAddress] is the beacon this phone connected to, so it is the honest receipt of this act, and
 * [longDiscriminator] is the identity that outlives it - a Matter device keeps its discriminator across a factory
 * reset and across a radio that picks a new address, while its address is the field most likely to change between two
 * visits. A row therefore holds both and is read back by either.
 */
data class DeviceCodeEntry(
    /** Identifies the row in storage; minted by the store on write, and what a later act would pass back to drop it. */
    val id: String = "",
    /** Wall-clock milliseconds at the moment the code was verified against this device; the store stamps it. */
    val atEpochMillis: Long = 0L,
    /** The beacon this code was verified against, as it was heard. */
    val deviceAddress: String,
    /** The advertised 12-bit long discriminator, which is the device's own and not the code's. */
    val longDiscriminator: Int? = null,
    /** What the device called itself, only to say which row is which; not a key. */
    val deviceName: String? = null,
    /** The pairing code as it went into the field - QR text, or the digits as typed. */
    val rawCode: String,
) {
    /** When this was verified, in the phone's zone, to the second - the shape every other kept record dates itself with. */
    val atText: String
        get() = AT.format(Instant.ofEpochMilli(atEpochMillis).atZone(ZoneId.systemDefault()))

    companion object {
        private val AT: DateTimeFormatter = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")
    }
}

/**
 * The pairing codes this phone holds, one row per device.
 *
 * Its own preference file, one key per field under a per-row prefix, and a list that is a read of what is there — the
 * three choices every other kept set in this app makes, for the reasons [app.matterble.history.CommissioningHistoryStore]
 * states at length, and shared with them in nothing but shape. A code is a secret about a device sitting in somebody's
 * wall, so this file is app-private, encrypted at rest by the platform, and gone with *Clear storage* like the fabric
 * blob beside it.
 *
 * One row per device, not one row per reading: the table answers a question about a device, and two rows naming one
 * device with two codes is a question re-asked rather than answered. Writing a code for a device already named replaces
 * the row that was there, which is also the recovery for the case this table can get wrong - a code typed from a label
 * that turned out not to match, corrected a minute later, should leave one row and not a trap for the next run.
 *
 * [MAX_ENTRIES] bounds the file the way the two history files are bounded: this is a bench's table of devices, and a
 * device removed from the bench has no business keeping its secret here forever. Oldest goes first past the bound.
 */
class DeviceCodeStore(private val prefs: SharedPreferences) {

    /** What is held, newest first, ordered by the store's own counter for the reason the run history gives for it. */
    fun list(): List<DeviceCodeEntry> {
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

    /**
     * Holds [entry] as *the* code for its device - replacing any row that names the same address or the same
     * discriminator - and returns it with the id and the moment the store minted.
     */
    fun keep(entry: DeviceCodeEntry): DeviceCodeEntry {
        list().filter { namesSameDevice(it, entry) }.forEach { forget(it.id) }
        val sequence = prefs.getLong(KEY_SEQUENCE, 0L) + 1L
        val stored = entry.copy(id = newId(sequence), atEpochMillis = System.currentTimeMillis())
        // Written key by key rather than through `putAll`, and each value under the type it was stored as, exactly as
        // CommissioningHistoryStore does and for the reason it gives.
        val editor = prefs.edit().putLong(KEY_SEQUENCE, sequence)
        fieldsOf(stored).forEach { (key, value) ->
            when (value) {
                is Long -> editor.putLong(key, value)
                is String -> editor.putString(key, value)
                is Int -> editor.putInt(key, value)
            }
        }
        editor.apply()
        trim()
        return stored
    }

    /**
     * The code held for a device the scan list just offered, or null when this phone has never verified one for it.
     *
     * The address is asked for first and the discriminator second, in that order: the address is what this phone
     * connected to and so the stronger claim that two sightings are one device, while a discriminator match can join a
     * row written before a radio changed its address. Both are asked because each is the only half that survives some
     * change - a rebooted device with a new address, a device whose payload and therefore discriminator was rewritten.
     */
    fun codeFor(deviceAddress: String?, longDiscriminator: Int?): DeviceCodeEntry? {
        val rows = list()
        deviceAddress?.takeIf { it.isNotBlank() }?.let { wanted ->
            rows.firstOrNull { it.deviceAddress.equals(wanted, ignoreCase = true) }?.let { return it }
        }
        longDiscriminator?.let { wanted ->
            rows.firstOrNull { it.longDiscriminator == wanted }?.let { return it }
        }
        return null
    }

    /** Drops every row and says how many went, counted as rows rather than as keys. */
    fun clear(): Int {
        val removed = list().size
        val keys = prefs.all.keys.filter { it.startsWith(KEY_PREFIX) }
        if (keys.isEmpty()) return 0
        prefs.edit().apply { keys.forEach { remove(it) } }.apply()
        return removed
    }

    private fun forget(id: String): Boolean {
        val prefix = KEY_PREFIX + id + "/"
        val keys = prefs.all.keys.filter { it.startsWith(prefix) }
        if (keys.isEmpty()) return false
        prefs.edit().apply { keys.forEach { remove(it) } }.apply()
        return true
    }

    private fun trim() {
        val rows = list()
        if (rows.size <= MAX_ENTRIES) return
        rows.drop(MAX_ENTRIES).forEach { forget(it.id) }
    }

    companion object {
        /** Its own preference file, so clearing this table costs no run history, no scanned codes and no fabric. */
        const val FILE_NAME = "device-codes"

        /** Devices held; a bench's worth, and past it the oldest device's code goes first. */
        const val MAX_ENTRIES = 60

        fun from(context: Context): DeviceCodeStore =
            DeviceCodeStore(
                context.applicationContext.getSharedPreferences(FILE_NAME, Context.MODE_PRIVATE),
            )

        private const val KEY_PREFIX = "device/"
        private const val KEY_SEQUENCE = "sequence"

        private const val FIELD_AT = "at"
        private const val FIELD_ADDRESS = "address"
        private const val FIELD_DISCRIMINATOR = "discriminator"
        private const val FIELD_NAME = "name"
        private const val FIELD_CODE = "code"

        /** The row id: the store's counter, zero-padded so ids sort in the order they were minted. */
        private fun newId(sequence: Long): String = "d" + sequence.toString().padStart(12, '0')

        private fun field(id: String, name: String) = KEY_PREFIX + id + "/" + name

        /**
         * Whether two rows are about one device. An address match says they are; a discriminator match says they are
         * too, and a row that knows neither half of the second cannot claim it, so a null discriminator replaces only
         * by address rather than pairing the table with every addressless row it ever held.
         */
        private fun namesSameDevice(kept: DeviceCodeEntry, incoming: DeviceCodeEntry): Boolean {
            val address = incoming.deviceAddress.takeIf { it.isNotBlank() }
            if (address != null && kept.deviceAddress.equals(address, ignoreCase = true)) return true
            val discriminator = incoming.longDiscriminator ?: return false
            return kept.longDiscriminator == discriminator
        }

        /** The row as storage holds it: an absent field has no key, so it never reads back as a zero. */
        private fun fieldsOf(entry: DeviceCodeEntry): List<Pair<String, Any>> = buildList {
            add(field(entry.id, FIELD_AT) to entry.atEpochMillis)
            add(field(entry.id, FIELD_ADDRESS) to entry.deviceAddress)
            add(field(entry.id, FIELD_CODE) to entry.rawCode)
            entry.longDiscriminator?.let { add(field(entry.id, FIELD_DISCRIMINATOR) to it) }
            entry.deviceName?.let { add(field(entry.id, FIELD_NAME) to it) }
        }

        /** Reads a row back; a row with neither a moment nor a code in it is not a row, and is skipped. */
        private fun entryOf(id: String, fields: Map<String, Any?>): DeviceCodeEntry? {
            val at = fields[FIELD_AT] as? Long ?: return null
            val address = fields[FIELD_ADDRESS] as? String ?: return null
            val code = fields[FIELD_CODE] as? String ?: return null
            return DeviceCodeEntry(
                id = id,
                atEpochMillis = at,
                deviceAddress = address,
                longDiscriminator = fields[FIELD_DISCRIMINATOR] as? Int,
                deviceName = fields[FIELD_NAME] as? String,
                rawCode = code,
            )
        }
    }
}
