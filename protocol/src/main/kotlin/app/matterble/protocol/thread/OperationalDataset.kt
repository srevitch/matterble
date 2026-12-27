package app.matterble.protocol.thread

import app.matterble.protocol.MatterException
import app.matterble.protocol.toHex

/**
 * A Thread operational dataset: the bytes a border router exports and the TLV stream the
 * NetworkCommissioning cluster's `AddOrUpdateThreadNetwork` command carries.
 *
 * The wire format is the Thread specification's base TLV (§8.10, and the layout
 * connectedhomeip's `ThreadOperationalDataset.cpp` documents beside its `ThreadTLV` class): a
 * sequence of `[type:1][length:1][value]` frames, where a length of 0xFF escapes to a two-byte
 * big-endian extended length after the type byte. The type byte is a MeshCoP TLV type
 * (`OT_MESHCOP_TLV_*` in OpenThread's `dataset.h`, and connectedhomeip's `ThreadTLV` enum agrees
 * with it number for number) — not an interaction-model context tag. This is a different TLV space
 * from the one [app.matterble.protocol.tlv] encodes, and the two never meet on the wire: a dataset
 * rides inside one octet-string field of a Matter command.
 *
 * A run sends [tlv] as parsed, byte for byte. The dataset is read here for validation and for the
 * trail, but never re-encoded: the device's own OpenThread stack parses the TLVs, and what it must
 * see is exactly what the user's border router produced — including TLVs this class does not model.
 * The one place a format varies in the wild is the channel's, and only reading absorbs it:
 * OpenThread writes the channel TLV as three bytes (channel page, then the channel big-endian —
 * the form connectedhomeip's `GetChannel` insists on), and a legacy single-byte form exists
 * (`matter.js`'s `decodeChannel` accepts both); [channel] is the number either way.
 */
class ThreadDatasetException(message: String) : MatterException(message)

/**
 * A parsed dataset. [tlv] is the byte stream as it arrived; the named fields are the ones a run
 * judges, displays, or takes the network identifier from.
 */
class ThreadOperationalDataset private constructor(
    /** The dataset as parsed: what `AddOrUpdateThreadNetwork` carries, byte for byte. */
    val tlv: ByteArray,
    /**
     * The 802.15.4 channel, or null when the dataset names none. The channel-less dataset the
     * chip-tool guide prints from `ot-ctl dataset active -x` is the documented OTBR flow, so this
     * is a flag and not a refusal: whether the device attaches by scanning or answers `OutOfRange`
     * is the device's answer to give, and the trail says which way this dataset leans.
     */
    val channel: Int?,
    /** The channel page of a three-byte channel TLV; null for the legacy single-byte form or no channel. */
    val channelPage: Int?,
    /** The 16-bit PAN ID. */
    val panId: Int,
    /** The 8-byte extended PAN ID — the identifier a Thread device's driver names its network by. */
    val extendedPanId: ByteArray,
    /** The network name, within the 16 octets the specification bounds it to. */
    val networkName: String,
    /** The 16-byte network (master) key. */
    val networkKey: ByteArray,
    /** The PSKc, when the dataset carries one. */
    val pskc: ByteArray?,
    /** The channel mask TLV's value as it arrived: OpenThread writes page, mask length, then the mask. */
    val channelMask: ByteArray?,
    val activeTimestamp: ByteArray?,
    val pendingTimestamp: ByteArray?,
) {
    /** The extended PAN ID in hex — the form the trail and a mismatch quote it in. */
    val extendedPanIdHex: String get() = extendedPanId.toHex()

    /** The network key's first four bytes in hex: enough to tell two datasets apart in a trail without printing the key. */
    val networkKeyFingerprint: String get() = networkKey.copyOfRange(0, 4).toHex()

    /**
     * True when the dataset carries a pending timestamp and no active timestamp: the shape of a
     * dataset committed as *pending* that has not taken effect. Joining with one is legal, so this
     * is a trail warning and not a refusal.
     */
    val looksPending: Boolean get() = pendingTimestamp != null && activeTimestamp == null

    override fun toString(): String = buildString {
        append("Thread network \"").append(networkName).append('"')
        if (channel != null) append(", channel ").append(channel) else append(", no channel")
        append(", PAN ID 0x").append(panId.toString(16).padStart(4, '0'))
        append(", ext PAN ID ").append(extendedPanIdHex)
    }

    companion object {
        // MeshCoP TLV types, as OpenThread's dataset.h numbers them (OT_MESHCOP_TLV_*) and as
        // connectedhomeip's file-local ThreadTLV enum agrees.
        const val TLV_CHANNEL = 0
        const val TLV_PAN_ID = 1
        const val TLV_EXT_PAN_ID = 2
        const val TLV_NETWORK_NAME = 3
        const val TLV_PSKC = 4
        const val TLV_NETWORK_KEY = 5
        const val TLV_SECURITY_POLICY = 12
        const val TLV_ACTIVE_TIMESTAMP = 14
        const val TLV_PENDING_TIMESTAMP = 51
        const val TLV_CHANNEL_MASK = 53

        /** `OT_OPERATIONAL_DATASET_MAX_LENGTH`, and the `AddOrUpdateThreadNetwork` field's own cap. */
        const val MAX_LENGTH = 254

        /** The network name's bound: `kSizeNetworkName` in connectedhomeip, 16 octets in the specification. */
        const val MAX_NETWORK_NAME_LENGTH = 16

        /**
         * Parses and validates a dataset. A refusal names what is missing or misshapen, because the
         * alternative — handing the bytes to the device and reading back a bare `OutOfRange` — makes
         * the user guess which of a dozen TLVs their export lost.
         *
         * The required set is the one that identifies and authenticates a network: PAN ID, extended
         * PAN ID, network name, network key. It is deliberately not the device driver's own gate —
         * `ThreadOperationalDataset.cpp`'s `IsCommissioned` also demands a channel TLV — because the
         * channel-less dataset the chip-tool guide prints from a real OTBR is the documented flow,
         * and a run that refused it would refuse the document. [channel] comes back null for such a
         * dataset and the run says so on the trail.
         */
        fun parse(bytes: ByteArray): ThreadOperationalDataset {
            if (bytes.isEmpty()) throw ThreadDatasetException("the dataset is empty")
            if (bytes.size > MAX_LENGTH) {
                throw ThreadDatasetException("the dataset is ${bytes.size} bytes; AddOrUpdateThreadNetwork carries at most $MAX_LENGTH")
            }
            val byType = walk(bytes)

            val panIdBytes = byType[TLV_PAN_ID] ?: throw ThreadDatasetException("the dataset carries no PAN ID TLV")
            if (panIdBytes.size != 2) throw ThreadDatasetException("the PAN ID TLV is ${panIdBytes.size} bytes; it is 2")

            val extPanId = byType[TLV_EXT_PAN_ID] ?: throw ThreadDatasetException("the dataset carries no extended PAN ID TLV")
            if (extPanId.size != 8) throw ThreadDatasetException("the extended PAN ID TLV is ${extPanId.size} bytes; it is 8")

            val name = byType[TLV_NETWORK_NAME] ?: throw ThreadDatasetException("the dataset carries no network name TLV")
            if (name.isEmpty() || name.size > MAX_NETWORK_NAME_LENGTH) {
                throw ThreadDatasetException("the network name TLV is ${name.size} bytes; the specification allows 1..$MAX_NETWORK_NAME_LENGTH")
            }

            val key = byType[TLV_NETWORK_KEY] ?: throw ThreadDatasetException("the dataset carries no network key TLV")
            if (key.size != 16) throw ThreadDatasetException("the network key TLV is ${key.size} bytes; it is 16")

            val channelValue = byType[TLV_CHANNEL]
            var channel: Int? = null
            var channelPage: Int? = null
            if (channelValue != null) {
                when (channelValue.size) {
                    1 -> channel = channelValue[0].toInt() and 0xFF
                    3 -> {
                        channelPage = channelValue[0].toInt() and 0xFF
                        channel = ((channelValue[1].toInt() and 0xFF) shl 8) or (channelValue[2].toInt() and 0xFF)
                    }
                    else -> throw ThreadDatasetException("the channel TLV is ${channelValue.size} bytes; it is 1 or 3")
                }
                val number = channel!!
                if (number !in 11..26) {
                    throw ThreadDatasetException("the dataset names channel $number; Thread networks run on 11..26")
                }
            }

            for ((tag, field) in listOf(
                TLV_ACTIVE_TIMESTAMP to "active timestamp",
                TLV_PENDING_TIMESTAMP to "pending timestamp",
            )) {
                byType[tag]?.let {
                    if (it.size != 8) throw ThreadDatasetException("the $field TLV is ${it.size} bytes; it is 8")
                }
            }

            return ThreadOperationalDataset(
                tlv = bytes,
                channel = channel,
                channelPage = channelPage,
                panId = ((panIdBytes[0].toInt() and 0xFF) shl 8) or (panIdBytes[1].toInt() and 0xFF),
                extendedPanId = extPanId,
                networkName = String(name, Charsets.UTF_8),
                networkKey = key,
                pskc = byType[TLV_PSKC],
                channelMask = byType[TLV_CHANNEL_MASK],
                activeTimestamp = byType[TLV_ACTIVE_TIMESTAMP],
                pendingTimestamp = byType[TLV_PENDING_TIMESTAMP],
            )
        }

        /**
         * Walks the TLV stream into type → value. A type that appears twice keeps its first value,
         * which is what the device's own lookup does (`OperationalDatasetView::Locate` walks to the
         * first match); datasets do not repeat types in practice, and the rule only has to agree
         * with the device when one does.
         */
        private fun walk(bytes: ByteArray): Map<Int, ByteArray> {
            val out = LinkedHashMap<Int, ByteArray>()
            var offset = 0
            while (offset < bytes.size) {
                if (offset + 2 > bytes.size) {
                    throw ThreadDatasetException("the dataset ends mid-header at offset $offset")
                }
                val type = bytes[offset].toInt() and 0xFF
                val lengthByte = bytes[offset + 1].toInt() and 0xFF
                val length: Int
                val valueStart: Int
                if (lengthByte == 0xFF) {
                    if (offset + 4 > bytes.size) {
                        throw ThreadDatasetException("the dataset ends mid-header at offset $offset (extended length)")
                    }
                    length = ((bytes[offset + 2].toInt() and 0xFF) shl 8) or (bytes[offset + 3].toInt() and 0xFF)
                    valueStart = offset + 4
                } else {
                    length = lengthByte
                    valueStart = offset + 2
                }
                if (valueStart + length > bytes.size) {
                    throw ThreadDatasetException("the TLV of type $type at offset $offset claims $length bytes but the dataset ends")
                }
                if (type !in out) out[type] = bytes.copyOfRange(valueStart, valueStart + length)
                offset = valueStart + length
            }
            return out
        }
    }
}