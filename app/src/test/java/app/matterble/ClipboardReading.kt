package app.matterble

import android.content.ClipboardManager
import android.content.Context

/**
 * What the phone holds after a copy press. The History row and the finish card both copy through the system
 * clipboard, so the read belongs here rather than once per screen test: the tests differ only in what they assert
 * about the text, never in how they get it.
 */
internal fun Context.copiedText(): String? =
    (getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager)
        .primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.text?.toString()
