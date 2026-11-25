package app.matterble.json

/**
 * The JSON this app *writes*. Reading is a separate affair and lives beside the one reader it serves,
 * [app.matterble.fabric.HandoffRecordView], whose error wording is about a record that stopped parsing; this file
 * has no parser to word errors for, because everything here is built from values this app already holds.
 *
 * Escaping lives here rather than next to either writer so that the record a user copies off the finish screen and
 * the hand-off this app posts to a server are the same shape of text: inside this module [quoteJson] writes every
 * string and [JsonScanner] is the single thing that reads one back. The one escaper this file cannot own is the
 * record's own writer, `HandoffRecord.toJson`, which lives in the `protocol` module and cannot import this package;
 * it carries its own `quote` for that reason alone, and the record tests are what keep the two in step.
 */

/**
 * Reads [text] as a value, or null when it is not JSON at all. A webhook receipt, an HTML error page and a bare
 * `ERROR` are answers too, so a caller that only wants one member asks here rather than growing a second reader.
 */
fun parseJson(text: String?): JsonValue? =
    text?.let { runCatching { JsonScanner(it).scanValue() }.getOrNull() }

/** One member of [text], read as an object, or null when the text is not an object or lacks the member. */
fun jsonMember(text: String?, name: String): JsonValue? = (parseJson(text) as? JsonValue.JsonObject)?.member(name)

/**
 * One member of [this], read as an object, as the text it was written in: a string unquoted, a number or a boolean
 * verbatim, an object or a list as its own JSON. A reply that is not JSON at all — an HTML error page, a webhook's
 * receipt — has no members and answers null, which is why this hangs off the text rather than off a parse result.
 */
fun String?.textMember(name: String): String? = when (val member = jsonMember(this, name)) {
    is JsonValue.JsonText -> member.value
    is JsonValue.JsonNumber -> member.text
    is JsonValue.JsonBoolean -> member.value.toString()
    is JsonValue.JsonObject, is JsonValue.JsonArray -> member.render()
    null, JsonValue.JsonNull -> null
}

/**
 * Why a command failed, in the server's own words: a top-level `message` first, then that same member's `message`
 * one level down inside [within], then [within] itself when it is only a string — Home Assistant answers a failed
 * service call with `{"error":{"message":…}}`, older builds with `{"error":"…"}`, and the websocket refuses an
 * auth frame with a bare `{"message":…}`. [fallback] is what a refusal that said nothing gets.
 */
fun String?.messageMember(fallback: String, within: String = "error"): String {
    val candidate = jsonMember(this, "message") ?: when (val member = jsonMember(this, within)) {
        is JsonValue.JsonObject -> member.member("message")
        else -> member
    }
    return (candidate as? JsonValue.JsonText)?.value ?: fallback
}

fun quoteJson(value: String): String = buildString {
    append('"')
    value.forEach { c ->
        when (c) {
            '"' -> append("\\\"")
            '\\' -> append("\\\\")
            '\n' -> append("\\n")
            '\r' -> append("\\r")
            '\t' -> append("\\t")
            else -> if (c < ' ') append("\\u").append(c.code.toString(16).padStart(4, '0')) else append(c)
        }
    }
    append('"')
}

/**
 * One flat JSON object on one line. Every member value is JSON text already — quoted with [jsonText], a number or
 * boolean verbatim, or null for a member the sender does not know, which is written `null` rather than dropped: a
 * receiver has to be able to tell "this run never read it" from "this run read nothing".
 */
fun jsonObject(members: List<Pair<String, String?>>): String =
    members.joinToString(prefix = "{", postfix = "}") { (name, value) ->
        quoteJson(name) + ":" + (value ?: "null")
    }

/** A text member, or null when there is nothing to say. */
fun jsonText(value: String?): String? = value?.let(::quoteJson)

/** A numeric member in the shortest form that round-trips, or null when the sender never learned one. */
fun jsonNumber(value: Number?): String? = value?.toString()
