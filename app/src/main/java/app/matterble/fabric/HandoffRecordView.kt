package app.matterble.fabric

import app.matterble.json.JsonParseException
import app.matterble.json.JsonScanner
import app.matterble.json.JsonValue
import app.matterble.json.render
import app.matterble.protocol.commission.HandoffMode
import app.matterble.protocol.net.MATTER_PORT
import java.time.Instant
import java.time.ZoneId
import java.time.ZonedDateTime
import java.time.format.DateTimeFormatter

/** One line of the rendered record: what the field means, and what the record said. */
data class HandoffField(val label: String, val value: String)

/** One block of the rendered record, headed by the question it answers. */
data class HandoffSection(val header: String, val fields: List<HandoffField>)

/** Whether a hand-off window is open, as far as the record can say. */
enum class WindowState {
    /** The record carries no deadline and no open flag, which is not the same as a closed window. */
    UNKNOWN,
    OPEN,
    CLOSED,
}

/**
 * The hand-off record as the finish screen shows it: a pairing code first and a JSON object second (README,
 * "Stage B — opening the window, and what the hand-off record carries"). This parses that object and renders
 * it — grouped, in full, with anything the record does not carry shown as absent rather than as a plausible
 * zero, because every field a user is told to copy is a field they may paste somewhere, and a `0` on a screen
 * is read as a fact about the device.
 *
 * The names are the ones [app.matterble.protocol.commission.HandoffRecord] writes: `mode`, `address`, `port`,
 * `passcode`, `discriminator`, `vendorId`, `productId`, `windowExpiresAtEpochSeconds`, `iterations`, `salt`,
 * `qrCode`, `manualCode`, `fabricIndex`, `supportedFabrics`, `commissionedFabrics`, `clusterRevision`,
 * `windowOpen` — plus `windowExpiresAt`, the shorter spelling of the same deadline that records written before
 * the rename still carry. A member this build does not know is still printed, under "other fields", so a record
 * written by a newer build shows its extras instead of hiding them.
 */
class HandoffRecordView private constructor(
    /**
     * The record exactly as it arrived, so a broken paste is still shown as it was pasted; [copyBlob] is the
     * compacted form the copy control hands over.
     */
    val raw: String,
    private val json: JsonValue.JsonObject,
) {

    val address: String? get() = textOf(F_ADDRESS)
    val port: Int? get() = intOf(F_PORT)
    val passcode: Int? get() = intOf(F_PASSCODE)
    val discriminator: Int? get() = intOf(F_DISCRIMINATOR)
    val vendorId: Int? get() = intOf(F_VENDOR_ID)
    val productId: Int? get() = intOf(F_PRODUCT_ID)
    val iterations: Int? get() = intOf(F_ITERATIONS)
    val qrCode: String? get() = textOf(F_QR_CODE)
    val manualCode: String? get() = textOf(F_MANUAL_CODE)
    val fabricIndex: Int? get() = intOf(F_FABRIC_INDEX)
    val supportedFabrics: Int? get() = intOf(F_SUPPORTED_FABRICS)
    val commissionedFabrics: Int? get() = intOf(F_COMMISSIONED_FABRICS)
    val clusterRevision: Int? get() = intOf(F_CLUSTER_REVISION)

    /** The PBKDF salt as the record wrote it: base64 from this app, hex from a hand-written one. */
    val saltText: String? get() = textOf(F_SALT)

    /**
     * Wall-clock seconds at which the device closes the window; the device owns that clock, not this app.
     * `windowExpiresAtEpochSeconds` is the spelling this app's own record writes; the shorter member is read
     * only as the older or foreign spelling of the same deadline.
     */
    val windowExpiresAtEpochSeconds: Long?
        get() = longOf(F_WINDOW_EXPIRES) ?: longOf(F_WINDOW_EXPIRES_ALIAS)

    /** How the window was opened, or null when the record does not say. */
    val mode: HandoffMode?
        get() = textOf(F_MODE)?.let { name -> HandoffMode.entries.firstOrNull { it.name.equals(name, true) } }

    /** The mode's own words for itself, which is what a screen prints rather than an enum name. */
    val modeLabel: String? get() = mode?.label

    /** The record's own flag: a stage-and-hold hand-off opens nothing and says so, deadline or not. */
    val windowOpen: Boolean?
        get() = when (val v = json.member(F_WINDOW_OPEN)) {
            is JsonValue.JsonBoolean -> v.value
            is JsonValue.JsonText -> v.value.lowercase().toBooleanStrictOrNull()
            else -> null
        }

    /** Names in the record this build does not know; printed rather than dropped, and never read as zero. */
    val unrecognisedMembers: List<String>
        get() = json.members.map { it.first }.distinct().filterNot { it in KNOWN_MEMBERS }

    /** The record as one copyable line: what was written, compacted, with nothing added or reordered. */
    val copyBlob: String get() = json.render()

    /**
     * True when the hand-off offers no *new* pairing material, which is what a basic window is: the device
     * restored its factory discriminator and loaded its original verifier, so the far side is handed the code
     * on the device's own label and the address, and there is nothing here to copy (README, "Basic open"). A
     * stage-and-hold record says the same about its code, because that code never changed either.
     */
    val handsOffNothingNew: Boolean
        get() = when (mode) {
            HandoffMode.BASIC, HandoffMode.STAGE_AND_HOLD -> true
            HandoffMode.ENHANCED -> false
            // With no mode in the record, fall back to whether it carries anything fresh to hand over.
            null -> passcode == null && qrCode == null && manualCode == null && discriminator == null
        }

    /** Which of [WindowState] this record describes on [nowEpochSeconds]. */
    fun windowStateAt(nowEpochSeconds: Long): WindowState {
        val expires = windowExpiresAtEpochSeconds
        return when {
            windowOpen == false -> WindowState.CLOSED
            expires == null -> WindowState.UNKNOWN
            expires <= nowEpochSeconds -> WindowState.CLOSED
            else -> WindowState.OPEN
        }
    }

    /**
     * The window's deadline in one line. The deadline is the *device's* clock, so the phrase says
     * whose time it is rather than leaving this phone's to be assumed: the timer runs on the
     * device, and the deadline is the user's, not this app's. A lapsed window is not a failure
     * either — Stage B is a command to re-run, and the committed network is untouched by it.
     */
    fun windowLine(nowEpochSeconds: Long): String {
        val expires = windowExpiresAtEpochSeconds
        return when {
            windowOpen == false ->
                "Nothing is open: this hand-off names no window, so there is no deadline to beat. Opening " +
                    "one is a command to run, and it costs no button press."
            expires == null ->
                "No deadline in the record. The device closes its own window on its own clock " +
                    "anyway; nothing else here decays, and opening another costs no button press."
            expires > nowEpochSeconds ->
                "This phone's clock reads about " + formatSpan(expires - nowEpochSeconds) +
                    " left on the window, closing at " + CLOCK.format(instantOf(expires)) +
                    ". The device keeps that deadline, so treat this phone's time as an estimate of it."
            else ->
                "The window closed at " + CLOCK.format(instantOf(expires)) + " (about " +
                    formatSpan(nowEpochSeconds - expires) + " ago) by the device's clock. The network " +
                    "stays committed; opening a window again is a command to re-run, not a re-commissioning."
        }
    }

    /**
     * The record rendered for the finish screen: four blocks plus any extras, each field on its own line,
     * absent fields shown as absent. The wording of each note is the failure the README predicts for that
     * field, because a hand-off that dies in the other stack reads like ours.
     */
    fun sections(): List<HandoffSection> = listOf(
        HandoffSection(
            header = "The pairing code the next commissioner is given",
            fields = listOf(
                HandoffField("QR text", qrCode ?: absent()),
                HandoffField("Manual code", manualCode ?: absent()),
                HandoffField("Passcode", passcode?.let(::passcodeText) ?: absent()),
                HandoffField("Discriminator the window advertises", discriminatorLine()),
                HandoffField(
                    "Vendor id (this fabric's, not the device's)",
                    vendorId?.let(::hexId) ?: absent(),
                ),
                HandoffField("Product id", productId?.let(::hexId) ?: absent()),
            ),
        ),
        HandoffSection(
            header = "Where the second commissioner connects",
            fields = listOf(HandoffField("Device address", addressLine()), HandoffField("Port", portLine())),
        ),
        HandoffSection(
            header = "The window",
            fields = listOf(
                HandoffField("How it was opened", modeLabel ?: absent()),
                HandoffField("Closes", windowLine(epochSecondsNow())),
                HandoffField("PBKDF iterations", iterations?.toString() ?: absent()),
                HandoffField("PBKDF salt, as sent", saltText ?: absent()),
            ),
        ),
        HandoffSection(
            header = "The device's own table, to read a later refusal against",
            fields = listOf(
                HandoffField("Fabric index this run installed", fabricIndexLine()),
                HandoffField("SupportedFabrics (slots)", supportedFabrics?.toString() ?: absent()),
                HandoffField("CommissionedFabrics (slots in use)", commissionedText()),
                HandoffField("ClusterRevision of OperationalCredentials", clusterText()),
            ),
        ),
    ) + unrecognisedMembers.takeIf { it.isNotEmpty() }?.let { extras ->
        listOf(
            HandoffSection(
                header = "Other fields in the record",
                fields = extras.map { name -> HandoffField(name, json.member(name)?.render() ?: absent()) },
            ),
        )
    }.orEmpty()

    /** How a field reads when the record did not carry it. Never `0`, never blank. */
    private fun absent(note: String = ABSENT): String = note

    private fun discriminatorLine(): String = discriminator
        ?.let { "$it (0x${it.toString(16).uppercase().padStart(3, '0')})" }
        ?: absent()

    private fun fabricIndexLine(): String = fabricIndex
        ?.let { "$it — the fabric Stage C removes" }
        ?: absent()

    private fun commissionedText(): String = commissionedFabrics?.toString() ?: absent()

    private fun clusterText(): String = clusterRevision?.toString() ?: absent()

    private fun addressLine(): String {
        val given = address ?: return absent(
            "absent: the far side must discover the device, which needs multicast across your router",
        )
        return if (given.lowercase().startsWith("fe80")) {
            "$given — link-local, which matterjs-server discards: point the server at a routed address"
        } else {
            given
        }
    }

    private fun portLine(): String {
        val given = port ?: return absent("absent: the far side assumes $MATTER_PORT")
        if (given == MATTER_PORT) return "$MATTER_PORT (Matter's own port)"
        return "$given — matterjs-server's WebSocket API hardcodes $MATTER_PORT, so a record " +
            "naming another port fails there and not here"
    }

    private fun instantOf(epochSeconds: Long): ZonedDateTime =
        Instant.ofEpochSecond(epochSeconds).atZone(ZoneId.systemDefault())

    private fun textOf(name: String): String? = when (val v = json.member(name)) {
        is JsonValue.JsonText -> v.value.takeIf { it.isNotEmpty() }
        is JsonValue.JsonNumber -> v.text
        is JsonValue.JsonBoolean -> v.value.toString()
        else -> null
    }

    /**
     * Numbers are read from a number, from decimal text, and from the `0x…` form this app's own record writes
     * for a vendor and product id. A member that is present but is none of those reads as absent rather than
     * as `0`, so a wrong type never becomes a wrong fact about the device.
     */
    private fun longOf(name: String): Long? = when (val v = json.member(name)) {
        is JsonValue.JsonNumber -> v.text.toDoubleOrNull()?.toLong()
        is JsonValue.JsonText -> parseIntegerText(v.value)
        else -> null
    }

    private fun intOf(name: String): Int? =
        longOf(name)?.let { if (it in Int.MIN_VALUE..Int.MAX_VALUE) it.toInt() else null }

    private fun parseIntegerText(text: String): Long? {
        val trimmed = text.trim()
        return when {
            trimmed.startsWith("0x") || trimmed.startsWith("0X") -> trimmed.substring(2).toLongOrNull(16)
            else -> trimmed.toLongOrNull() ?: trimmed.toDoubleOrNull()?.toLong()
        }
    }

    private fun hexId(value: Int): String = "0x" + value.toString(16).uppercase().padStart(4, '0')

    /**
     * A passcode, with the form the specification reserves called out. Core R1.4 §5.1.7.1 excludes the
     * all-one-digit values, `12345678` and `87654321`; a window passcode that lands on one is a hand-off that
     * dies inside the other stack and reads like our bug, so the screen says which it is rather than leaving
     * the user to learn it from a `PAKEParameterError` two machines away.
     */
    private fun passcodeText(value: Int): String {
        val digits = value.toString().padStart(8, '0')
        val reserved = digits.all { it == digits[0] } || digits == "12345678" || digits == "87654321"
        return if (reserved) {
            "$digits — a form the specification reserves, so a strict commissioner may refuse it"
        } else {
            digits
        }
    }

    companion object {
        /** How an absent field reads. */
        const val ABSENT: String = "absent"

        private val CLOCK: DateTimeFormatter = DateTimeFormatter.ofPattern("HH:mm:ss")

        private const val F_ADDRESS = "address"
        private const val F_PORT = "port"
        private const val F_PASSCODE = "passcode"
        private const val F_DISCRIMINATOR = "discriminator"
        private const val F_VENDOR_ID = "vendorId"
        private const val F_PRODUCT_ID = "productId"
        private const val F_WINDOW_EXPIRES = "windowExpiresAtEpochSeconds"
        private const val F_WINDOW_EXPIRES_ALIAS = "windowExpiresAt"
        private const val F_ITERATIONS = "iterations"
        private const val F_SALT = "salt"
        private const val F_QR_CODE = "qrCode"
        private const val F_MANUAL_CODE = "manualCode"
        private const val F_FABRIC_INDEX = "fabricIndex"
        private const val F_SUPPORTED_FABRICS = "supportedFabrics"
        private const val F_COMMISSIONED_FABRICS = "commissionedFabrics"
        private const val F_CLUSTER_REVISION = "clusterRevision"
        private const val F_MODE = "mode"
        private const val F_WINDOW_OPEN = "windowOpen"

        private val KNOWN_MEMBERS = setOf(
            F_ADDRESS, F_PORT, F_PASSCODE, F_DISCRIMINATOR, F_VENDOR_ID, F_PRODUCT_ID,
            F_WINDOW_EXPIRES, F_WINDOW_EXPIRES_ALIAS, F_ITERATIONS, F_SALT, F_QR_CODE, F_MANUAL_CODE,
            F_FABRIC_INDEX, F_SUPPORTED_FABRICS, F_COMMISSIONED_FABRICS, F_CLUSTER_REVISION,
            F_MODE, F_WINDOW_OPEN,
        )

        /** Reads [text] as the record the run wrote; [JsonParseException] naming the shape when it is not one. */
        fun parse(text: String): HandoffRecordView {
            val value = JsonScanner(text).scanValue()
            val obj = value as? JsonValue.JsonObject
                ?: throw JsonParseException(
                    "the hand-off record is " + shapeOf(value) + ", not an object",
                )
            return HandoffRecordView(raw = text, json = obj)
        }

        private fun shapeOf(value: JsonValue): String = when (value) {
            is JsonValue.JsonArray -> "an array"
            is JsonValue.JsonText -> "a string"
            is JsonValue.JsonNumber -> "a number"
            is JsonValue.JsonBoolean -> "a truth value"
            JsonValue.JsonNull -> "null"
            is JsonValue.JsonObject -> "an object"
        }
    }
}

/** The clock the window line reads: wall-clock seconds, the space the record's deadline is written in. */
fun epochSecondsNow(): Long = System.currentTimeMillis() / 1000

/** A span in seconds in the shortest form that reads well, for the window line above. */
private fun formatSpan(seconds: Long): String = when {
    seconds < 60 -> "$seconds seconds"
    seconds < 3_600 -> "${seconds / 60} min" + if (seconds % 60 >= 30) " ${seconds % 60} s" else ""
    else -> "${seconds / 3_600} h ${(seconds % 3_600) / 60} min"
}
