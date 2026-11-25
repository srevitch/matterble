package app.matterble.protocol.cluster

import app.matterble.protocol.im.ImCodec
import app.matterble.protocol.im.ImClient
import app.matterble.protocol.tlv.TlvTags
import app.matterble.protocol.tlv.TlvType

/**
 * Time Synchronization (0x0038, spec §11.17), read and written for one reason: a device whose clock sits at its
 * factory value rejects the certificate chain it is handed on validity grounds, and the next commissioner's
 * certificate - unlike this app's, which is minted valid from 2010 to 9999 - carries a real `NotBefore`. The
 * reference sets the clock mid-commissioning rather than hoping (`AutoCommissioner.cpp:502` stages
 * `kConfigureUTCTime` between the regulatory configuration and the attestation; `CHIPDeviceController.cpp:3823-3841`
 * sends `SetUTCTime`), and it gives up silently when the device has no time cluster to write to - which is the shape
 * this client keeps: the cluster is either served or it is not, and the run's only decision is whether to mention it.
 */
class TimeSynchronizationClient(private val im: ImClient, private val endpoint: Int = Clusters.ROOT_NODE_ENDPOINT) {

    /**
     * `FeatureMap`, read as the question "does this device serve the cluster at all" rather than for its bits - which
     * is how the reference uses the same read: a failure there sets every time-related flag false without inspecting
     * one (`CHIPDeviceController.cpp:3058-3069`).
     */
    suspend fun featureMap(): Long? =
        im.readAttribute(endpoint, Clusters.TIME_SYNCHRONIZATION, ATTRIBUTE_FEATURE_MAP)?.int

    /**
     * `SetUTCTime` (0x0000, §11.17.9.1). The command answers `DefaultSuccess`, so a refusal arrives as a status, and
     * the answer is reported rather than asserted: a device with a backed-up clock that disagrees with the phone is
     * right and this command wrong, and the trail has to say which clock the device kept.
     *
     * @param epochMicros microseconds since the Matter epoch, the unit the field carries; the caller decides whether
     *   its own clock is worth sending at all.
     */
    suspend fun setUtcTime(epochMicros: Long): CommandStatus =
        im.invoke(
            endpoint,
            Clusters.TIME_SYNCHRONIZATION,
            COMMAND_SET_UTC_TIME,
            fields = {
                putIntWidth(TlvTags.context(0), epochMicros, 8)
                // §11.17.8.6: 2 is `kSecondsGranularity`, the coarsest granularity a phone clock can honestly claim
                // and the one the reference claims too (`CHIPDeviceController.cpp:3836`).
                putUIntWidth(TlvTags.context(1), GRANULARITY_SECONDS.toLong(), 1)
            },
            expectsResponse = false,
        ).let { commandStatus(it, CommissioningError.OK) }

    /** `UTCTime` (0x0000) read back after the write: what the device says its clock is now. */
    suspend fun utcTime(): Long? =
        im.readAttribute(endpoint, Clusters.TIME_SYNCHRONIZATION, ATTRIBUTE_UTC_TIME)?.int

    companion object {
        const val COMMAND_SET_UTC_TIME = 0x00

        const val ATTRIBUTE_UTC_TIME = 0x0000
        const val ATTRIBUTE_FEATURE_MAP = 0xFFFC

        /** `GranularityEnum::kSecondsGranularity`; 3 and 4 claim a precision a commissioning run cannot honour. */
        const val GRANULARITY_SECONDS = 2

        /**
         * The Matter epoch in Unix milliseconds. `UTCTime` counts from 2000-01-01T00:00:00Z rather than from the Unix
         * epoch, and a run that forgets the difference hands the device a clock 31 years into the past - the same
         * certificate-validity failure this whole step exists to prevent.
         */
        const val MATTER_EPOCH_UNIX_MILLIS = 946_684_800_000L
    }
}

/**
 * The two read-only views of who a device will listen to: the Access Control list (0x001F) and the Group Key Map and
 * Group Table of Group Key Management (0x003F). Both are read after a failed operational handshake, and neither is
 * ever written: an ACL entry written by a fabric this run is about to delete can lock that fabric out mid-run, and
 * the group keys of a device this app hands over belong to whoever receives it. The value of reading them is that the
 * two failure shapes are distinguishable - a session that is refused at the access-control layer and a session that
 * is established and then answers every message with an undecryptable mic error because the group keys are missing
 * are different news, and only the device can say which one happened.
 */
class DeviceTrustReader(private val im: ImClient, private val endpoint: Int = Clusters.ROOT_NODE_ENDPOINT) {

    /**
     * `ACL` (0x0000) entry count. Null means the cluster is not served, which is different news from "served and
     * empty" and is told apart because the first is a device that has never had an access-control list and the second
     * is a device that has had one emptied.
     */
    suspend fun accessControlEntries(): Int? =
        im.readAttribute(endpoint, Clusters.ACCESS_CONTROL, ATTRIBUTE_ACL)?.children?.size

    /**
     * `GroupKeyMap` (0x0000) and `GroupTable` (0x0001) counts as a pair. Neither is key material: the map assigns
     * group ids to key-set ids and the table lists the groups a device has and which endpoints answer to them, so
     * both read empty on a device that has never been given a group, which is the state a freshly-reset bench unit
     * is in (`group-key-mgmt-cluster.xml`: those are the only two attributes this cluster has, and the key octets
     * sit behind the `KeySetRead`/`KeySetReadAllIndices` *commands* instead, which is why a device with the keys of
     * every fabric it has ever joined can answer empty lists here). What the pair still separates is a session
     * refused at the access-control layer from one that established and then answered with traffic nobody could
     * decrypt; the key sets a device holds are enumerable by [GroupKeyManagementClient.keySetIds]. Null = the
     * cluster is not served at all.
     */
    suspend fun groupKeyCounts(): Pair<Int, Int>? {
        val groups = im.readAttribute(endpoint, Clusters.GROUP_KEY_MANAGEMENT, ATTRIBUTE_GROUP_KEY_MAP)?.children?.size
            ?: return null
        val table = im.readAttribute(endpoint, Clusters.GROUP_KEY_MANAGEMENT, ATTRIBUTE_GROUP_TABLE)?.children?.size
            ?: 0
        return groups to table
    }

    companion object {
        const val ATTRIBUTE_ACL = 0x0000
        const val ATTRIBUTE_GROUP_KEY_MAP = 0x0000
        const val ATTRIBUTE_GROUP_TABLE = 0x0001
    }
}

/**
 * Group Key Management (0x003F, spec §12.5) on the write side. The cluster is the other half of the operational
 * trust material: §11.4.2.1 defines a fabric's identity protection key as "an operational group key under
 * GroupKeySetID 0", and `KeySetWrite` is the cluster's own command for installing a key set - the only route to that
 * slot that does not ride inside `AddNOC`. The reference never uses it during commissioning, which is why a device
 * that reads its IPK from the key-set table and not from the `AddNOC` field sees a fabric whose credentials arrived
 * complete and whose key slot is empty, and answers the next handshake's destination identifier as an unknown fabric
 * (`Commissioner`'s post-refusal read is where that shape shows up).
 *
 * The unit under test publishes this cluster at revision 2 with accepted commands `00 01 03 04` - `KeySetWrite`,
 * `KeySetRead`, `KeySetRemove`, `KeySetReadAllIndices` - measured 2026-11-07 at 13:44, which is the whole command set
 * the cluster has. The device's `GroupKeyMap` and `GroupTable` read empty at that moment and its access-control list
 * held one entry, so the fabric record was complete and the key slot was the one thing this run had handed over in
 * a field the firmware does not read.
 */
class GroupKeyManagementClient(private val im: ImClient, private val endpoint: Int = Clusters.ROOT_NODE_ENDPOINT) {

    /**
     * `KeySetWrite` (0x0000, §12.5.7.1): install [ipk] as key set 0, the slot the identity protection key lives in.
     * One epoch key and no rotation: the policy is `TrustFirst`, `EpochKey1` and `EpochStartTime1` are both absent,
     * and the start time is 1 microsecond past the Unix epoch rather than 0 because the command's own validator
     * reads a start time of 0 as "no start time given" and answers `INVALID_COMMAND`
     * (`GroupKeyManagementCluster.cpp:294-301`, implementing the clause verbatim). One microsecond is the earliest
     * moment that counts as a moment, and no device's clock - including one still at its factory value - has passed
     * it. The command is fabric-scoped and needs the `administer` privilege, so it belongs after the fabric is
     * installed, on the session that installed it: which is why this sits between `AddNOC` and the handshake rather
     * than in the handshake's error path.
     *
     * The cluster defines no response command for this invocation, so the answer is a status - and §8.8.3 lets a
     * no-response exchange close with a bare Standalone Ack instead, which is what the bench unit did on
     * 2026-11-07 at 14:07:32 (`MsgUnderstood`, then nothing for the rest of the exchange). The ack is taken as
     * acceptance for that reason, and the caller is left with a write the device received rather than a write the
     * device confirmed - which is why the step that issues this asks [keySetIds] afterwards instead of reporting the
     * send as the installation.
     */
    suspend fun writeIdentityProtectionKey(ipk: ByteArray): CommandStatus {
        require(ipk.size == IDENTITY_PROTECTION_KEY_LENGTH) {
            "the identity protection key is ${ipk.size} bytes, expected $IDENTITY_PROTECTION_KEY_LENGTH"
        }
        return im.invoke(
            endpoint, CLUSTER, COMMAND_KEY_SET_WRITE,
            fields = {
                openContainer(TlvTags.context(0), TlvType.STRUCTURE)
                putUIntWidth(TlvTags.context(0), KEY_SET_IDENTITY_PROTECTION, 2)
                putUIntWidth(TlvTags.context(1), SECURITY_POLICY_TRUST_FIRST.toLong(), 1)
                putByteString(TlvTags.context(2), ipk)
                putIntWidth(TlvTags.context(3), EPOCH_START_FIRST_MICROSECOND, 8)
                closeContainer()
            },
            expectsResponse = false,
            acknowledgementIsAnswer = true,
        ).let { commandStatus(it, CommissioningError.OK) }
    }

    /**
     * `KeySetReadAllIndices` (0x0004, §12.5.7.4): which key sets the device says it holds for the accessing fabric.
     * An empty list is the device saying it holds none, which after [writeIdentityProtectionKey] is the news that
     * matters: the write reached a table the read can see, or it did not. Null is the device refusing the read or
     * answering it with something that was not a list, reported as "would not say" rather than as "holds none".
     * The point of asking after a write is that the answer is the device's confirmation and not our own send buffer.
     */
    suspend fun keySetIds(): List<Long>? {
        val invocation = runCatching {
            im.invoke(endpoint, CLUSTER, COMMAND_KEY_SET_READ_ALL_INDICES, fields = null)
        }.getOrNull() ?: return null
        val data = (invocation as? ImCodec.Invocation.Accepted)?.data ?: return null
        return (data.child(0)?.children ?: data.children ?: emptyList()).mapNotNull { it.int }
    }

    companion object {
        const val CLUSTER = Clusters.GROUP_KEY_MANAGEMENT

        /** §12.5.3.1: key set 0 is reserved for the identity protection key. */
        const val KEY_SET_IDENTITY_PROTECTION = 0L

        /** §12.5.5.1: `TrustFirst`, the policy a single-key set is written under. */
        const val SECURITY_POLICY_TRUST_FIRST = 0

        /** Non-zero for the reason in [writeIdentityProtectionKey]; a validator reads 0 as an absent field. */
        const val EPOCH_START_FIRST_MICROSECOND = 1L
        const val IDENTITY_PROTECTION_KEY_LENGTH = 16
        const val COMMAND_KEY_SET_WRITE = 0x0000
        const val COMMAND_KEY_SET_READ_ALL_INDICES = 0x0004
    }
}
