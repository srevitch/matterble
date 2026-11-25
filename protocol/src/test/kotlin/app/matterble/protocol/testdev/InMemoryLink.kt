package app.matterble.protocol.testdev

import app.matterble.protocol.transport.LinkFailure
import app.matterble.protocol.transport.MatterLink
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.withTimeoutOrNull

/**
 * A [MatterLink] whose peer is an in-process [SimulatedMatterDevice]: every `send` is handed to
 * the device synchronously and the device's answer is buffered for the next `receive`, mirroring
 * how GATT writes and notifications serialize on a real peripheral.
 */
class InMemoryLink(
    /**
     * What one fragment of this link can carry. On a BLE link the answer is the negotiated ATT MTU minus the BTP and
     * GATT wrappers, and the run reads it to decide whether a certificate install can ride the link at all - so a
     * test that wants the other route asks for a small one instead of needing a second link class.
     */
    override val fragmentPayload: Int = 512,
) : MatterLink {
    /** The device side of the link; set before any traffic flows. */
    var onMessage: (suspend (ByteArray) -> Unit)? = null

    private val inbox = Channel<ByteArray>(Channel.UNLIMITED)

    override suspend fun send(message: ByteArray) {
        val handler = onMessage ?: throw LinkFailure.Disconnected("no device attached")
        handler(message)
    }

    override suspend fun receive(timeoutMillis: Long): ByteArray? =
        withTimeoutOrNull(timeoutMillis) { inbox.receiveCatching().getOrNull() }

    override suspend fun close(reason: String) {
        inbox.close()
    }

    /** Queue one outbound frame for the commissioner's next [receive]. */
    fun deliver(frame: ByteArray) {
        check(inbox.trySend(frame).isSuccess) { "link closed while the device was answering" }
    }
}

/** Connects an [InMemoryLink] to a [SimulatedMatterDevice] in both directions. */
fun wire(device: SimulatedMatterDevice, link: InMemoryLink) {
    device.onSend = { link.deliver(it) }
    link.onMessage = { device.handle(it) }
}
