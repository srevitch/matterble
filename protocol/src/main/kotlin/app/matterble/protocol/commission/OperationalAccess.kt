package app.matterble.protocol.commission

import app.matterble.protocol.MatterException
import app.matterble.protocol.im.ImClient
import app.matterble.protocol.msg.ExchangeChannel
import app.matterble.protocol.msg.MrpConfig
import app.matterble.protocol.msg.SecureSession
import app.matterble.protocol.net.MATTER_PORT
import app.matterble.protocol.securechannel.CaseCommissioner
import app.matterble.protocol.securechannel.secureChannelFailure
import app.matterble.protocol.credentials.FabricMaterial
import app.matterble.protocol.transport.MatterLink
import app.matterble.protocol.transport.UdpMatterLink

/**
 * A CASE session to a device this app has already commissioned, and the interaction-model client on it.
 *
 * This is the transport the design adds: Stage A's step 18, and the only way Stage B and Stage C can be run
 * again after the Bluetooth connection is gone and the pairing button has been pressed by somebody else. CASE
 * is chosen for it for the reason the README gives - "CASE proves identity, and it is the only session type
 * in which both sides are authenticated" (§"What this costs the protocol stack") - and because the window's
 * commands are `administer`-guarded and the privilege is bound to a fabric, not to a session this app happens
 * to still hold. The fabric carried into a CASE open has to be the one the *device* knows: its
 * `deviceCertificate` and `deviceFabricIndex` are what the handshake's session is built on, and a material
 * with no device certificate is a fabric that was never committed, which refuses CASE with `NO_SHARED_ROOT`.
*/
class OperationalAccess private constructor(
    val link: MatterLink,
    val channel: ExchangeChannel,
    val im: ImClient,
    val session: SecureSession,
    val fabric: FabricMaterial,
) {
    /** The address this session is open to: the one the fabric record carries, which is what [open] was handed and
     * what a later removal has to name. A link knows its own peer, but the record is what the run read off the
     * device's `NetworkInterfaces`, and the two can disagree only if the device moved. */
    val address: String get() = requireNotNull(fabric.deviceAddress) { "an operational session that names no address" }

    /** Closes the UDP socket. No `CloseSession` is sent: the fabric outlives the session, and Stage C ends it. */
    suspend fun close(reason: String = "operational session closed") = runCatching { link.close(reason) }

    companion object {
        /**
         * Opens CASE to [address]:[port] using [fabric], and returns the session with its client.
         *
         * @throws MatterException when the handshake is refused - the codes are CASE's own, and
         *
         * [secureChannelFailure] translates them - or when the device's NOC does not chain to this
         * fabric's root.
         *
         * @throws app.matterble.protocol.msg.RequestTimeoutException when nothing answers the port at all,
         *
         * which is the same thing the port probe would have said.
         *
         * [linkFactory] exists because an address is a reachability claim rather than a transport choice: production
         * opens a UDP socket at it, while a caller already carrying the device on some other link - a test's
         * in-process link, or a run whose device is still attached over Bluetooth - supplies one. That is why
         * [MatterLink] is an interface and not a socket wrapper.
         *
         * [borrowsLink] says which of the two the factory hands back: a link the caller already holds - the Bluetooth
         * link this run commissioned over, an in-process pair in a test - must survive a refused handshake, because
         * the caller still has work to do on it; a link the factory minted for this one handshake is ours to close
         * when the handshake fails. Getting this wrong in the first direction kills a run that was still usable, and
         * in the second it leaks a socket nobody will touch again.
         *
         * [attempts] repeats the whole handshake, not the retransmissions inside one attempt: each attempt is a fresh
         * `Sigma1` with a fresh initiator random, a fresh ephemeral key and a fresh session id, which is what the
         * reference's `attemptCount = 3` buys (`CHIPDeviceController.cpp:4537`, behind
         * `CHIP_DEVICE_CONFIG_ENABLE_AUTOMATIC_CASE_RETRIES`) - a device that refused once is asked again rather than
         * declared deaf, and only the last answer is what the run reports. [onRefusal] sees every answer, so the trail
         * can show a device that answered `BUSY` twice and then `no shared trust root` rather than only the last one.
         *
         * [destinationIdFor] is how a caller asks the question a refusal cannot answer. A device that cannot match a
         * fabric names none of the digest's five inputs (`CASESession.cpp:990-1000`), so which one it disagrees with is
         * only discoverable by deriving the digest differently and asking again; a caller that does so passes the
         * variant here, and the refusal then reads as a verdict on that variant.
         */
        suspend fun open(
            fabric: FabricMaterial,
            address: String,
            port: Int = MATTER_PORT,
            mrp: MrpConfig = MrpConfig(),
            linkFactory: (String, Int) -> MatterLink = { host, service -> UdpMatterLink(host, service) },
            borrowsLink: Boolean = false,
            attempts: Int = CASE_ATTEMPTS,
            onRefusal: (attempt: Int, failure: Throwable) -> Unit = { _, _ -> },
            destinationIdFor: (initiatorRandom: ByteArray) -> ByteArray =
                { random -> fabric.destinationId(random) },
        ): OperationalAccess {
            if (fabric.deviceCertificate == null) {
                throw MatterException(
                    "this fabric has no device certificate, so the device was never given a NOC for it and CASE " +
                        "has nothing to authenticate in both directions",
                )
            }
            val material = fabric.copy(deviceAddress = address, devicePort = port)
            val link = linkFactory(address, port)
            var last: Throwable? = null
            for (attempt in 1..attempts.coerceAtLeast(1)) {
                // A new attempt is a new handshake, so it is a new exchange: the transcript, the exchange id and the
                // per-exchange counters all belong to the attempt that just failed.
                val channel = ExchangeChannel(
                    sendRaw = { link.send(it) },
                    receiveRaw = { link.receive(it) },
                    mrp = mrp,
                )
                try {
                    val session = CaseCommissioner(material, mrp, destinationIdFor).establish(channel)
                    return OperationalAccess(
                        link = link,
                        channel = channel,
                        im = ImClient(channel),
                        session = session,
                        fabric = material,
                    )
                } catch (failure: RuntimeException) {
                    // Only a link this call minted is this call's to close, and only when it is giving up: a run whose
                    // CASE attempts ride the transport it commissioned over would otherwise lose that transport to a
                    // refused handshake and have nothing left to report the refusal over.
                    last = failure
                    onRefusal(attempt, failure)
                    if (!borrowsLink && attempt >= attempts) runCatching { link.close("CASE failed") }
                }
            }
            throw last ?: MatterException("CASE was attempted $attempts times and none of them were refused")
        }

        /** The reference's count of operational handshake attempts before the run gives up on the operational network. */
        const val CASE_ATTEMPTS = 3

        /** Opens CASE to the address the fabric itself recorded; a fabric that never learned one is unusable. */
        suspend fun open(fabric: FabricMaterial, mrp: MrpConfig = MrpConfig()): OperationalAccess {
            val address = fabric.deviceAddress
                ?: throw MatterException(
                    "the stored fabric does not say where the device is, so there is nothing to open CASE to",
                )
            return open(fabric, address, fabric.devicePort, mrp)
        }
    }
}