package app.matterble.protocol.commission

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test

/**
 * What one removal is allowed to say about itself. The counts are the proof of the act — a session that dies after
 * answering is documented success, so the sentence carries the device's arithmetic rather than the absence of an
 * answer — and the brackets around it have to close: this line once rendered a removal that came back with no count
 * as `fabric 12 removed (it reported 1 fabrics beforehand) now)`, which is the kind of text a user quotes back.
 */
class ProvisionEventSentenceTest {

    @Test
    fun `a removal with no count and nothing said carries no parenthesis at all`() {
        // A batch that never saw a number has no arithmetic to fall back on, so the sentence stops at the act.
        assertEquals(
            "fabric 12 removed",
            ProvisionEvent.FabricRemoved(fabricIndex = 12, fabricsBefore = null, fabricsAfter = null, note = null)
                .describe(),
        )
    }

    @Test
    fun `the counts the device gave sit inside one balanced pair of brackets`() {
        assertEquals(
            "fabric 12 removed (it reported 2 fabrics beforehand, 1 fabric now)",
            ProvisionEvent.FabricRemoved(fabricIndex = 12, fabricsBefore = 2, fabricsAfter = 1, note = null).describe(),
        )
        // The plural rides on each number separately: the two counts differ more often than not.
        assertEquals(
            "fabric 12 removed (it reported 1 fabric beforehand, 0 fabrics now)",
            ProvisionEvent.FabricRemoved(fabricIndex = 12, fabricsBefore = 1, fabricsAfter = 0, note = null).describe(),
        )
    }

    @Test
    fun `a read that never came back is stated as missing rather than as nothing`() {
        // The distinction the finish card now rests on: no answer is a timeout on a doomed session, zero is a count.
        assertEquals(
            "fabric 12 removed (it reported 2 fabrics beforehand, no answer came to the read afterwards)",
            ProvisionEvent.FabricRemoved(fabricIndex = 12, fabricsBefore = 2, fabricsAfter = null, note = null)
                .describe(),
        )
    }

    @Test
    fun `what the device said rides in the same brackets as the counts`() {
        // A batch of more than one names the company it kept; the sentence carries both without one trailing an
        // unclosed bracket into the other.
        assertEquals(
            "fabric 12 removed (it reported 2 fabrics beforehand, 1 fabric now; " +
                "the device said: removed together with 1 other fabric(s) at fe80::42:5540)",
            ProvisionEvent.FabricRemoved(
                fabricIndex = 12,
                fabricsBefore = 2,
                fabricsAfter = 1,
                note = "removed together with 1 other fabric(s) at fe80::42:5540",
            ).describe(),
        )
        assertEquals(
            "fabric 12 removed (the device said: the fabric was already gone)",
            ProvisionEvent.FabricRemoved(
                fabricIndex = 12,
                fabricsBefore = null,
                fabricsAfter = null,
                note = "the fabric was already gone",
            ).describe(),
        )
    }
}
