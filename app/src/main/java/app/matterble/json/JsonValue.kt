package app.matterble.json

/**
 * The text that was handed over is not a hand-off record at all, or the answer that came off a socket is not an
 * answer at all. The message says where the read stopped, because the commonest cause is a truncated copy — a blob
 * is meant to be copied in one piece, and a paste that lost its closing brace would otherwise read as a wrong record
 * rather than a broken one.
 */
class JsonParseException(message: String) : RuntimeException(message)

/** One parsed JSON value, kept exactly as it was written: no coercion, no defaults. */
sealed interface JsonValue {
    object JsonNull : JsonValue

    data class JsonBoolean(val value: Boolean) : JsonValue

    /** The literal as written, so a record's `0` is never read as an absent field, nor the reverse. */
    data class JsonNumber(val text: String) : JsonValue

    data class JsonText(val value: String) : JsonValue

    data class JsonArray(val items: List<JsonValue>) : JsonValue

    /** Members in the order the record wrote them; a repeated name is kept, and the last one answers. */
    data class JsonObject(val members: List<Pair<String, JsonValue>>) : JsonValue {
        fun member(name: String): JsonValue? = members.lastOrNull { it.first == name }?.second
    }
}

/** The text a value carries, or null when it is some other kind. */
fun JsonValue?.asText(): String? = (this as? JsonValue.JsonText)?.value

/**
 * Reads a value as text. There is no JSON library on this app's classpath and both things this app reads are flat
 * objects of scalars, so a recursive reader of about a hundred lines is cheaper than a dependency — and cheaper than
 * the Android alternative, `org.json`, whose classes are stubbed in the framework jar and answer nothing when the
 * same code is driven on a plain JVM, which is how drive mode renders a record and a server answer with no phone
 * attached.
 */
class JsonScanner(private val text: String) {

    private var at = 0

    /** Reads the single object the text is, and refuses anything left over afterwards. */
    fun scanValue(): JsonValue {
        skipSpace()
        val value = readValue()
        skipSpace()
        if (at != text.length) fail("trailing text")
        return value
    }

    private fun readValue(): JsonValue {
        skipSpace()
        if (at >= text.length) fail("nothing to read")
        return when (val c = text[at]) {
            '{' -> readObject()
            '[' -> readArray()
            '"' -> JsonValue.JsonText(readString())
            't', 'f' -> readLiteral()
            'n' -> {
                expectWord("null")
                JsonValue.JsonNull
            }
            else -> readNumber(c)
        }
    }

    private fun readObject(): JsonValue.JsonObject {
        at++ // '{'
        val members = mutableListOf<Pair<String, JsonValue>>()
        skipSpace()
        if (at < text.length && text[at] == '}') {
            at++
            return JsonValue.JsonObject(members)
        }
        while (true) {
            skipSpace()
            if (at >= text.length || text[at] != '"') fail("expected a member name")
            val name = readString()
            skipSpace()
            if (at >= text.length || text[at] != ':') fail("expected ':' after \"$name\"")
            at++
            members += name to readValue()
            skipSpace()
            if (at < text.length && text[at] == ',') {
                at++
                continue
            }
            if (at < text.length && text[at] == '}') {
                at++
                return JsonValue.JsonObject(members)
            }
            fail("expected ',' or '}'")
        }
    }

    private fun readArray(): JsonValue.JsonArray {
        at++ // '['
        val items = mutableListOf<JsonValue>()
        skipSpace()
        if (at < text.length && text[at] == ']') {
            at++
            return JsonValue.JsonArray(items)
        }
        while (true) {
            items += readValue()
            skipSpace()
            if (at < text.length && text[at] == ',') {
                at++
                continue
            }
            if (at < text.length && text[at] == ']') {
                at++
                return JsonValue.JsonArray(items)
            }
            fail("expected ',' or ']'")
        }
    }

    private fun readString(): String {
        at++ // opening quote
        val out = StringBuilder()
        while (true) {
            if (at >= text.length) fail("unterminated string")
            when (val c = text[at++]) {
                '"' -> return out.toString()
                '\\' -> readEscape(out)
                else -> out.append(c)
            }
        }
    }

    private fun readEscape(out: StringBuilder) {
        if (at >= text.length) fail("unterminated escape")
        when (val e = text[at++]) {
            '"' -> out.append('"')
            '\\' -> out.append('\\')
            '/' -> out.append('/')
            'b' -> out.append('\b')
            'f' -> out.append('\u000C')
            'n' -> out.append('\n')
            'r' -> out.append('\r')
            't' -> out.append('\t')
            'u' -> {
                if (at + 4 > text.length) fail("truncated \\u escape")
                val hex = text.substring(at, at + 4)
                at += 4
                out.append(hex.toIntOrNull(16)?.toChar() ?: fail("bad \\u escape \"$hex\""))
            }
            else -> fail("unknown escape \\$e")
        }
    }

    private fun readNumber(c: Char): JsonValue.JsonNumber {
        val start = at
        if (c == '-' || c == '+') at++
        while (at < text.length && (text[at].isDigit() || text[at] in ".eE+-")) at++
        if (at == start) fail("expected a value")
        return JsonValue.JsonNumber(text.substring(start, at))
    }

    private fun readLiteral(): JsonValue {
        if (text.startsWith("true", at)) {
            at += 4
            return JsonValue.JsonBoolean(true)
        }
        if (text.startsWith("false", at)) {
            at += 5
            return JsonValue.JsonBoolean(false)
        }
        fail("expected true or false")
    }

    private fun expectWord(word: String) {
        if (!text.startsWith(word, at)) fail("expected $word")
        at += word.length
    }

    private fun skipSpace() {
        while (at < text.length && text[at].isWhitespace()) at++
    }

    private fun fail(reason: String): Nothing = throw JsonParseException(
        "the text is not JSON: $reason at offset $at of ${text.length}",
    )
}

/** Renders a parsed value again as JSON on one line, escapes included; the shape of a copyable blob. */
fun JsonValue.render(): String = when (this) {
    JsonValue.JsonNull -> "null"
    is JsonValue.JsonBoolean -> if (value) "true" else "false"
    is JsonValue.JsonNumber -> text
    is JsonValue.JsonText -> quoteJson(value)
    is JsonValue.JsonArray -> items.joinToString(prefix = "[", postfix = "]") { it.render() }
    is JsonValue.JsonObject -> members.joinToString(prefix = "{", postfix = "}") { (name, value) ->
        quoteJson(name) + ":" + value.render()
    }
}
