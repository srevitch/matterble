package app.matterble.protocol.msg

import app.matterble.protocol.tlv.TlvNode
import app.matterble.protocol.tlv.TlvTag
import app.matterble.protocol.tlv.TlvTags
import app.matterble.protocol.tlv.TlvType
import app.matterble.protocol.tlv.TlvWriter

/**
 * The session-parameter block of §4.12.8: the MRP intervals each side wants the other to pace itself by,
 * carried in `PBKDFParamRequest`/`PBKDFParamResponse` field 5 and in `Sigma1`/`Sigma2` tag 5, written as a
 * structure whose elements are individually optional.
 *
 * The tag numbers are the SDK's own (`SessionParameters::Tag`, `src/messaging/SessionParameters.h:55-65`) and so
 * are the widths that writer emits: `uint32` for the two retransmission intervals (`Milliseconds32`) and
 * `uint16` for the activity threshold (`Milliseconds16`). Only the MRP trio is written here; the revision fields
 * the same writer also sends (tags 4-7) describe the interaction model, which this stack states per request
 * rather than per session, and the reference parser walks the structure by tag and tolerates any subset - a
 * missing element is the same answer as an absent block, and no refusal follows from leaving one out.
 *
 * A block the peer sends is an instruction about pacing, not a proposal to accept or decline: the responder's
 * answer is the one the exchange uses (§4.12.8), so [peerOf] adopts it wholesale rather than negotiating it down.
 */
object SessionParameters {
    /** §4.12.8 / `SessionParameters::Tag`. */
    const val TAG_IDLE_INTERVAL_MS = 1
    const val TAG_ACTIVE_INTERVAL_MS = 2
    const val TAG_ACTIVE_THRESHOLD_MS = 3

    /** Field 5 in both PASE messages; tag 5 in both Sigma messages. */
    const val MESSAGE_FIELD = 5

    /** Writes the block under [tag]; the caller owns the enclosing message. */
    fun writeTo(writer: TlvWriter, tag: TlvTag, config: MrpConfig) {
        writer.openContainer(tag, TlvType.STRUCTURE)
        writer.putUIntWidth(TlvTags.context(TAG_IDLE_INTERVAL_MS), config.idleRetransmitMs, 4)
        writer.putUIntWidth(TlvTags.context(TAG_ACTIVE_INTERVAL_MS), config.activeRetransmitMs, 4)
        writer.putUIntWidth(TlvTags.context(TAG_ACTIVE_THRESHOLD_MS), config.activeThresholdMs, 2)
        writer.closeContainer()
    }

    /**
     * Reads a peer's block into the intervals this side should now pace by. Every element is optional and a
     * partial block is legal, so what is absent keeps the local value rather than becoming zero: a peer that
     * published only its idle interval has said one thing, not three. Null when the peer said nothing at all.
     */
    fun peerOf(block: TlvNode?, local: MrpConfig): MrpConfig? {
        val node = block?.takeIf { it.isContainer } ?: return null
        val idle = node.intAt(TAG_IDLE_INTERVAL_MS)?.takeIf { it > 0 }
        val active = node.intAt(TAG_ACTIVE_INTERVAL_MS)?.takeIf { it > 0 }
        val threshold = node.intAt(TAG_ACTIVE_THRESHOLD_MS)?.takeIf { it > 0 }
        if (idle == null && active == null && threshold == null) return null
        return local.copy(
            idleRetransmitMs = idle ?: local.idleRetransmitMs,
            activeRetransmitMs = active ?: local.activeRetransmitMs,
            activeThresholdMs = threshold ?: local.activeThresholdMs,
        )
    }

    /**
     * The budget to ask a device to hold its commissioning transaction open for while a CASE handshake runs - the
     * term `DeviceCommissioner::ExtendFailsafeBeforeNetworkEnable` adds to the fail-safe before a network enable
     * (`src/controller/CHIPDeviceController.cpp:4647-4667`), so that operational discovery and a Sigma1 exchange
     * can finish inside the window instead of expiring it.
     *
     * It is `CASESession::ComputeSigma1ResponseTimeout` (`src/protocols/secure_channel/CASESession.cpp:2639`),
     * which is one round trip of MRP arithmetic rather than a guess: the wait for the peer's first answer (every
     * retransmission slot the peer's own intervals buy, in Idle mode, because a device that has just switched
     * radios is assumed quiet - the SDK passes its own `kZero` for the last-activity stamp for exactly this
     * reason), plus the device's processing time (`kExpectedSigma1ProcessingTime`, 2 s), plus the wait for the
     * acknowledgement of our own reply (active mode, since a device that is answering is active). The backoff law
     * is the clause's: a 1.1 margin, a 1.6 base raised past the first retransmission and capped at four, and the
     * jitter term at its ceiling because a budget that is optimistic is a budget that expires
     * (`ReliableMessageMgr::GetBackoff(…, computeMaxPossible = true)`, `src/messaging/ReliableMessageMgr.cpp:268`).
     */
    fun sigma1RoundTripMillis(remote: MrpConfig, local: MrpConfig): Long {
        val peerWait = (0..remote.maxRetransmissions).sumOf { backoffMaxMillis(remote.idleRetransmitMs, it) }
        val ownWait = (0..local.maxRetransmissions).sumOf { backoffMaxMillis(local.activeRetransmitMs, it) }
        return peerWait + SIGMA1_PROCESSING_MS + ownWait
    }

    /**
     * §4.12.2.1's backoff law evaluated at its longest for copy [sendCount]: the mode's base interval, scaled by
     * the clause's margin, raised by its backoff base past the threshold - where this clause multiplies by 1.6
     * and [MrpConfig.backoffMillis] doubles, the difference the file comment on that function already owns - and
     * topped by the maximum of the jitter term rather than a draw from it.
     */
    private fun backoffMaxMillis(baseMs: Long, sendCount: Int): Long {
        val exponent = (sendCount - 1).coerceIn(0, BACKOFF_EXPONENT_CAP)
        val marginScaled = baseMs * MARGIN_NUMERATOR / MARGIN_DENOMINATOR
        val backedOff = (0 until exponent).fold(marginScaled) { interval, _ ->
            interval * BACKOFF_BASE_NUMERATOR / BACKOFF_BASE_DENOMINATOR
        }
        val jittered = backedOff * (100 + JITTER_PERCENT) / 100
        return jittered.coerceAtLeast(1L)
    }

    private const val SIGMA1_PROCESSING_MS = 2_000L
    private const val MARGIN_NUMERATOR = 1127L
    private const val MARGIN_DENOMINATOR = 1024L
    private const val BACKOFF_BASE_NUMERATOR = 16L
    private const val BACKOFF_BASE_DENOMINATOR = 10L
    private const val BACKOFF_EXPONENT_CAP = 4
    private const val JITTER_PERCENT = 25
}
