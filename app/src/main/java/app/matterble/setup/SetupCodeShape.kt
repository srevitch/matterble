package app.matterble.setup

/**
 * Whether what a person typed is a shape the field's own instructions promised.
 *
 * The instructions say *the QR text starting with `MT:` or the manual code from the device label (11 or 21 digits)*.
 * The parser underneath is deliberately more generous than that — Core Spec 5.1.4 lets a bare passcode stand on its
 * own, and the BLE advertisement beside it carries the discriminator such a code does not — and the audit found what
 * that generosity costs a person standing at the keyboard: `12345` was accepted, the screen said the passcode was
 * read, and thirty seconds later PASE timed out with a complaint about the *device*. A field that excludes a shape in
 * its instructions has to refuse that shape at the field, which is where the person can still act on it; the parser
 * keeps its tolerance for every path with no human typing into a labelled box.
 */
enum class SetupCodeShape {
    /** Nothing typed yet — the field's empty state, which is not a wrong answer. */
    EMPTY,

    /** QR text, or a base-38 body without its prefix: the parser's own reading decides this one. */
    READABLE,

    /** Digits, but not a count a manual pairing code is ever written in. */
    WRONG_DIGIT_COUNT,

    /** Neither digits nor a code's characters: `hello`, or a label read by the wrong scanner. */
    NOT_A_CODE,
}

/** The digit counts a manual pairing code is written in: 11, or 21 with a vendor, product and serial in front. */
private val MANUAL_CODE_LENGTHS = setOf(11, 21)

fun setupCodeShapeOf(raw: String): SetupCodeShape {
    val trimmed = raw.trim().removePrefix("\"")
    if (trimmed.isEmpty()) return SetupCodeShape.EMPTY
    val digits = trimmed.filter { it.isDigit() }
    return when {
        // Anything carrying a base-38 letter is read as a QR body by the parser, with or without the printed prefix;
        // guessing at that here would be a second, weaker copy of the parser's own rule.
        trimmed.startsWith("MT:", ignoreCase = true) || trimmed.any { !it.isDigit() && "0123456789BCDEFGHIJKLMNPQRSTUVWXYZ".contains(it) } ->
            SetupCodeShape.READABLE

        digits.isNotEmpty() && digits.length == trimmed.length ->
            if (digits.length in MANUAL_CODE_LENGTHS) SetupCodeShape.READABLE else SetupCodeShape.WRONG_DIGIT_COUNT

        else -> SetupCodeShape.NOT_A_CODE
    }
}
