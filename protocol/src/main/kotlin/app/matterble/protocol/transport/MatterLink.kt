package app.matterble.protocol.transport

/**
 * Transport abstraction the protocol stack runs on: one reliable, message-oriented link to a single
 * Matter device.
 *
 * The BLE implementation (`GattBtpLink` in the app) wraps GATT writes, notifications and the BTP
 * framing engine; tests use an in-memory link. Keeping this interface free of Android types is what
 * lets the whole commissioning state machine run on a plain JVM.
 */
interface MatterLink {
    /** Maximum payload that fits in one BTP fragment, given the negotiated ATT MTU. */
    val fragmentPayload: Int

    /** Sends one complete Matter message; the implementation segments and acknowledges as needed. */
    suspend fun send(message: ByteArray)

    /**
     * Blocks until the next complete Matter message arrives, returning null on timeout. A null return
     * must not leave the link unusable: retransmission is driven by the caller.
     */
    suspend fun receive(timeoutMillis: Long): ByteArray?

    /**
     * Releases the link (GATT disconnect on the Bluetooth transport, socket close on the UDP one). Safe to call
     * twice, and the second call says nothing. [reason] is trail text naming what closed this link — the run's
     * own step ("Stage B done"), never an error — and both transports print it, because a link that vanishes
     * without a stated cause is indistinguishable on the trail from one the device dropped.
     */
    suspend fun close(reason: String)
}

/**
 * Reasons a commissioning attempt can stop, surfaced to the UI. Named causes are carried because the UDP link
 * fails with a `SocketException` whose text is the only clue to why, and the trail is where an operator reads it.
 */
sealed class LinkFailure(message: String, cause: Throwable? = null) : RuntimeException(message, cause) {
    class NotMatterDevice(reason: String) : LinkFailure("not a commissionable Matter device: $reason")
    class Disconnected(reason: String, cause: Throwable? = null) : LinkFailure("link dropped: $reason", cause)
    class Protocol(reason: String, cause: Throwable? = null) : LinkFailure("transport protocol error: $reason", cause)
    class Timeout(action: String) : LinkFailure("timed out waiting for $action")
}
