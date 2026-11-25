package app.matterble.protocol.im

import app.matterble.protocol.hexToBytes
import app.matterble.protocol.tlv.TlvNode
import app.matterble.protocol.tlv.TlvTags
import app.matterble.protocol.msg.ImStatus
import app.matterble.protocol.msg.InteractionOpcode
import app.matterble.protocol.msg.Protocol
import app.matterble.protocol.msg.ReceivedMessage
import app.matterble.protocol.tlv.TlvType
import app.matterble.protocol.toHex
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Test

/**
 * The `InvokeRequest` encoding the client puts on the wire, pinned byte for byte. Firmware that cannot parse a
 * message refuses it with a bare status that names neither field nor problem, so what is emitted here is what has to
 * stay emitted: anything that changes changes what a device sees.
 */
class InvokeEncodingTest {
    @Test
    fun `a command that takes no arguments carries no fields element`() {
        assertEquals(
            "1528002801360215370025000000250130002502000018181818",
            ImCodec.encodeInvoke(0, 0x0030, 0x0000).toHex(),
            "InvokeRequest for GeneralCommissioning.ArmFailSafe with no arguments: SuppressResponse and TimedRequest " +
                "are written, the command path is a list at context 0, and a command with no arguments carries no " +
                "fields element at all",
        )
    }

    /**
     * One encoding, the form the current SDK writes: the command path is a `CommandPathIB` list and the arguments are
     * a structure at context 1. A device that wants the older list-of-arguments form says so with `INVALID_ACTION`,
     * which is the discovery this keeps out of the code — the alternative encodings were a second guess at the same
     * clause, and a client that retries with another container is retrying a parse failure it caused.
     */
    @Test
    fun `arguments are a structure inside the command entry`() {
        val request = ImCodec.encodeInvoke(0, 0x003E, 0x02, fields = {
            putUIntWidth(TlvTags.context(0), 60, 2)
            putUIntWidth(TlvTags.context(1), 1, 8)
        })
        val entry = requireNotNull(TlvNode.parseSingle(request).child(2)?.children?.single())
        val fields = requireNotNull(entry.child(1)) { "a command with arguments must carry them at context 1" }

        assertEquals(TlvType.STRUCTURE, entry.elementType, "CommandDataIB is a StructureParser in the SDK's own headers")
        assertEquals(TlvType.STRUCTURE, fields.elementType, "the arguments are a structure too, at context 1")
        assertEquals(60L, fields.intAt(0), "the first argument stays at tag 0")
        assertEquals(1L, fields.intAt(1), "the second stays at tag 1")
    }

    /**
     * A command sent inside an opened timed window has to say so on the wire, or the device answers it with
     * `TIMED_REQUEST_MISMATCH` (§8.7.4). `SuppressResponse` is written rather than omitted, and the nesting is
     * untouched: the two encodings differ in one boolean and must otherwise be the same message.
     */
    @Test
    fun `a timed invoke declares the window and keeps the published nesting`() {
        val timed = ImCodec.encodeInvoke(0, 0x0030, 0x0000, timed = true)
        val root = TlvNode.parseSingle(timed)

        assertEquals(TlvType.BOOL_FALSE, root.child(0)?.elementType, "SuppressResponse must be written, not omitted")
        assertEquals(TlvType.BOOL_TRUE, root.child(1)?.elementType, "an invoke inside a timed window declares itself")

        val entry = requireNotNull(root.child(2)?.children?.single()) { "the invoke array belongs at context 2" }
        val path = requireNotNull(entry.child(0)) { "the command path is the command element's first field" }
        assertEquals(
            TlvType.LIST,
            path.elementType,
            "CommandPathIB is a ListParser in the SDK's own headers; a structure there is unreadable and comes " +
                "back as INVALID_ACTION, which names neither field nor problem",
        )
        assertEquals(0L, path.intAt(0), "the endpoint id is the path's first field")
        assertEquals(0x30L, path.intAt(1), "the cluster id is the path's second field")
        assertEquals(0L, path.intAt(2), "the command id is the path's third field")

        assertNotEquals(
            ImCodec.encodeInvoke(0, 0x0030, 0x0000).toHex(),
            timed.toHex(),
            "the timed and untimed encodings must be distinguishable to a device",
        )
    }

    /**
     * The bench switch's answer to `OpenCommissioningWindow`, taken off the wire on 2026-11-03 at 23:59:57.9: the
     * interaction model's `FAILURE`, this cluster's `PAKEParameterError` beside it, and a field of the response where
     * a debug string might go. A parser that insists that field holds a string turns the device's refusal into a
     * complaint about the parser, which is what this very frame once reached the user's trail as.
     */
    @Test
    fun `a device's refusal is read as its answer whatever it puts in the other fields`() {
        val payload = ("15 28 00 36 01 15 35 01 37 00 24 00 00 24 01 3c 24 02 00 18 35 01 24 00 01 24 01 03 18 " +
            "18 18 18 29 04 24 ff 0b 18").hexToBytes()
        val reply = ImCodec.parseInvokeResponse(
            ReceivedMessage(
                sessionId = 0x1234, securityFlags = 0, messageCounter = 1, exchangeFlags = 0,
                opcode = InteractionOpcode.INVOKE_RESPONSE, exchangeId = 3, protocolId = Protocol.INTERACTION_MODEL,
                ackedMessageCounter = null, payload = payload,
            ),
        )

        val rejection = reply as ImCodec.Invocation.Rejected
        assertEquals(ImStatus.FAILURE, rejection.status, "the general code is the interaction model's FAILURE")
        assertEquals(
            0x03,
            rejection.clusterStatus,
            "the cluster's own code is what says why the command was refused; without it the trail can only blame " +
                "the firmware",
        )
        assertEquals(0x3C, rejection.clusterId)
        assertEquals(0x00, rejection.commandId)
    }
}

