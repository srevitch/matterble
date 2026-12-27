package app.matterble.protocol.cluster

import app.matterble.protocol.im.AttributePath
import app.matterble.protocol.im.ImClient
import app.matterble.protocol.im.ImCodec
import app.matterble.protocol.msg.ImRejectedException
import app.matterble.protocol.msg.ImStatus
import app.matterble.protocol.msg.MrpConfig
import app.matterble.protocol.thread.ThreadOperationalDataset
import app.matterble.protocol.tlv.TlvNode
import app.matterble.protocol.tlv.TlvTags
import app.matterble.protocol.tlv.TlvType
import app.matterble.protocol.tlv.TlvWriter
import app.matterble.protocol.toHex

/**
 * The clusters this app needs, with the command codes, field tags and enumerations of the ZCL data
 * model (`general-commissioning-cluster.xml`, `network-commissioning-cluster.xml`).
 */
object Clusters {
    const val GENERAL_COMMISSIONING = 0x0030
    const val NETWORK_COMMISSIONING = 0x0031
    /** AdministratorCommissioning (0x003C): opens the commissioning window the *next* commissioner needs.
     * 0x003E is OperationalCredentials; sending window commands there is answered by nothing at all. */
    const val ADMINISTRATOR_COMMISSIONING = 0x003C

    /** Descriptor: every endpoint publishes the clusters it serves, which commissioning reads before it
     * argues with a refused command. */
    const val DESCRIPTOR = 0x001D
    /** GeneralDiagnostics (0x0033): `NetworkInterfaces` is where a device says the address it holds - the one
     * fact a Bluetooth-only run cannot otherwise learn and the next commissioner has to have. */
    const val GENERAL_DIAGNOSTICS = 0x0033

    /**
     * Time Synchronization (0x0038): served by devices that will not validate a certificate chain until somebody
     * tells them what time it is. Read once per run, only to decide whether the clock is worth writing.
     */
    const val TIME_SYNCHRONIZATION = 0x0038

    /**
     * Access Control (0x001F) and Group Key Management (0x003F): the two tables that explain a failed operational
     * handshake when the handshake itself refuses to. Read-only here - see [DeviceTrustReader].
     */
    const val ACCESS_CONTROL = 0x001F
    const val GROUP_KEY_MANAGEMENT = 0x003F

    /** OperationalCredentials (0x003E): attestation, the NOCSR, `AddNOC`, and the removal of a fabric again. */
    const val OPERATIONAL_CREDENTIALS = 0x003E

    /** The root node device endpoint, which is where commissioning commands are addressed. */
    const val ROOT_NODE_ENDPOINT = 0x0000
}

/** `NetworkCommissioningStatus`, the status enum of the network-configuration command responses. */
object NetworkCommissioningStatus {
    const val SUCCESS = 0x00
    const val OUT_OF_RANGE = 0x01
    const val BOUNDS_EXCEEDED = 0x02
    const val NETWORK_ID_NOT_FOUND = 0x03
    const val DUPLICATE_NETWORK_ID = 0x04
    const val NETWORK_NOT_FOUND = 0x05
    const val REGULATORY_ERROR = 0x06
    const val AUTH_FAILURE = 0x07
    const val UNSUPPORTED_SECURITY = 0x08
    const val OTHER_CONNECTION_FAILURE = 0x09
    const val IPV6_FAILED = 0x0A
    const val IP_BIND_FAILED = 0x0B
    const val UNKNOWN_ERROR = 0x0C

    fun name(code: Int): String = when (code) {
        SUCCESS -> "success"
        OUT_OF_RANGE -> "out of range"
        BOUNDS_EXCEEDED -> "the device's network list is full"
        NETWORK_ID_NOT_FOUND -> "no stored network has that id"
        DUPLICATE_NETWORK_ID -> "that network is already stored"
        NETWORK_NOT_FOUND -> "the access point was not found"
        REGULATORY_ERROR -> "regulatory error; set the country code first"
        AUTH_FAILURE -> "authentication failed"
        UNSUPPORTED_SECURITY -> "the network's security type is unsupported"
        OTHER_CONNECTION_FAILURE -> "association failed"
        IPV6_FAILED -> "connected but IPv6 failed; the network must route it"
        IP_BIND_FAILED -> "connected but the IP bind failed"
        UNKNOWN_ERROR -> "unknown error"
        else -> "status 0x${code.toString(16)}"
    }
}

/**
 * The IEEE 802.11 status and reason codes a wpa_supplicant-class driver writes into `LastConnectErrorValue`. The
 * attribute itself has no numbering (§11.9.6.7 declares a `nullable int32s` passthrough), so a value outside this
 * table stays the driver's own number, and a value inside it is still labelled as a guess at what *that* driver
 * meant: 802.11 keeps status codes and reason codes in two spaces that share numbers. That doubling is not a
 * footnote here - 15 is `MIC failure` as a *status* and `4-way handshake timeout` as a *reason*, and the reason is
 * what these drivers write, which an access point refusing the station or shedding load also produces. So the
 * reading of 15 is offered as one of three causes and not as a verdict on the passphrase.
 */
object Ieee80211ConnectStatus {
    fun name(code: Int): String? = when (code) {
        0 -> "the driver reports success"
        1 -> "unspecified failure"
        11 -> "rejected temporarily; try again"
        12 -> "rejected, but the station may retry"
        13 -> "rejected, reason not yet supported"
        15 -> "the 4-way handshake timed out or failed its MIC check: a wrong passphrase, an access point refusing " +
            "the station, or the access point shedding load all look like this"
        17 -> "association denied because the BSS transition is rejected"
        31 -> "association denied, externally"
        255 -> "association timed out"
        else -> null
    }
}

/** `CommissioningError`, the status enum of GeneralCommissioning responses. */
object CommissioningError {
    const val OK = 0x00
    const val VALUE_OUTSIDE_RANGE = 0x01
    const val INVALID_AUTHENTICATION = 0x02
    const val NO_FAIL_SAFE = 0x03
    const val BUSY_WITH_OTHER_ADMIN = 0x04
    const val REQUIRED_TERMS_NOT_ACCEPTED = 0x05
    const val TERMS_NOT_RECEIVED = 0x06
    const val TERMS_MIN_VERSION_NOT_MET = 0x07

    /**
     * The numbers 5, 6 and 7 meant `unsupported hardware`, `invalid service locator` and `session interrupted` in the
     * drafts that preceded 1.0; the published table reused all three for terms and conditions ([REQUIRED_TERMS_NOT_ACCEPTED]
     * through [TERMS_MIN_VERSION_NOT_MET], which is what the cluster's IDL still declares: `CommissioningErrorEnum` at
     * `controller-clusters.matter:1694-1703`). Firmware from the older generation still answers with them, so
     * [name] gives both readings for those three and the trail says which of the two it might be. There is no `0x10`
     * in this enum in any published revision, whatever a device's debug text claims.
     */
    const val MISSING_KEY = 0x08
    const val VALIDATE_FAILURE = 0x09
    const val WRONG_EVENT_LIST = 0x0A
    const val TIMEOUT = 0x0B
    const val LIVE_TIMEOUT = 0x0C

    fun name(code: Int): String = when (code) {
        OK -> "success"
        VALUE_OUTSIDE_RANGE -> "value outside range"
        INVALID_AUTHENTICATION -> "invalid authentication"
        NO_FAIL_SAFE -> "the fail-safe timer is not armed"
        BUSY_WITH_OTHER_ADMIN -> "busy: another commissioner holds the fail-safe"
        REQUIRED_TERMS_NOT_ACCEPTED ->
            "required terms were not accepted (older firmware means \"unsupported hardware\" by this number)"
        TERMS_NOT_RECEIVED ->
            "terms acknowledgements were never sent (older firmware means \"invalid service locator\")"
        TERMS_MIN_VERSION_NOT_MET ->
            "the accepted terms are too old for the device (older firmware means \"session interrupted\")"
        MISSING_KEY -> "missing key"
        VALIDATE_FAILURE -> "validation failure"
        WRONG_EVENT_LIST -> "wrong event list"
        TIMEOUT -> "commissioning mode timeout"
        LIVE_TIMEOUT -> "live timeout"
        else -> "error 0x${code.toString(16)}"
    }
}

/**
 * `RegulatoryLocationType` (§11.10.5.2). The members and their numbers are the ZCL data model's, not a bitfield:
 * `Indoor` is 0, `Outdoor` is 1, `IndoorOutdoor` is 2, and `LocationCapability` and `RegulatoryConfig` both declare
 * `max="0x02"` (`general-commissioning-cluster.xml`), so a 3 is not a wider answer - it is outside the enum, and the
 * receiver's handler is written to answer that with `VALUE_OUTSIDE_RANGE` before it consults the device's capability
 * at all (`GeneralCommissioningCluster.cpp:584`). There is no `unspecified` member: 0 means indoor, and firmware that
 * leaves `LocationCapability` at its reset value is publishing `Indoor`.
 */
object RegulatoryLocationType {
    const val INDOOR = 0x00
    const val OUTDOOR = 0x01
    const val INDOOR_OR_OUTDOOR = 0x02

    fun fromLabel(label: String): Int = when (label.lowercase()) {
        "indoor" -> INDOOR
        "outdoor" -> OUTDOOR
        else -> INDOOR_OR_OUTDOOR
    }

    /** What a location code means, in the sentence a user reads. */
    fun label(code: Int): String = when (code) {
        INDOOR -> "indoor"
        OUTDOOR -> "outdoor"
        INDOOR_OR_OUTDOOR -> "indoor or outdoor"
        else -> "location $code"
    }
}

/** A `{0: status, 1: debug-text, …}` command response. */
data class CommandStatus(
    val code: Int,
    val debugText: String,
    val payload: TlvNode?,
    /** Set when the code came from an interaction-model rejection rather than a cluster response, because the
     * two status spaces share no numbering and a cluster table has nothing meaningful to say about `0x80`. */
    val interactionModelStatus: Boolean = false,
) {
    val isSuccess: Boolean get() = code == 0

    /**
     * The interaction model's `FAILSAFE_REQUIRED` (0xCA), which firmware answers with when the command needs a
     * commissioning transaction and the device is not willing to run it as things stand. The willingness is the
     * whole meaning: a network command wants a transaction *open* (§11.9.7) and a window command of the older
     * firmware wants one *closed*, so the code names a missing condition rather than a direction and only the
     * caller knows which way to fix it.
     */
    val failsafeRequired: Boolean get() = interactionModelStatus && code == ImStatus.FAILSAFE_REQUIRED

    /**
     * The device refused because a commissioning transaction is open on it and the handler it reached wants one
     * closed. Which byte says that depends on the firmware generation and on which layer answered, and the remedy
     * is the same for all of them, so they are one predicate rather than four comparisons at the call sites: the
     * interaction model's `BUSY` (0x9C), the code older firmware spells `BUSY_WITH_OTHER_ADMIN` (0xC8, see
     * [ImStatus.PATHS_EXHAUSTED] for why one byte carries two names), or the cluster's own status for the same
     * condition - `GeneralCommissioning`'s `kBusyWithOtherAdmin` (4, which the reference answers from
     * `GeneralCommissioningCluster.cpp:419-436`) and `AdministratorCommissioning`'s `kBusy` (2, which
     * `AdministratorCommissioningLogic.cpp:53` answers when its `IsFailSafeFullyDisarmed()` guard fails).
     *
     * A cluster status carries no cluster identity, so this is a claim about the two commissioning clusters'
     * command answers and not about a status table in general. Only their handlers ask this question, and both
     * handlers want the same thing of the caller.
     */
    val failsafeBusy: Boolean
        get() = if (interactionModelStatus) {
            code == ImStatus.BUSY || code == ImStatus.PATHS_EXHAUSTED
        } else {
            code == STATUS_CLUSTER_BUSY || code == STATUS_BUSY_WITH_OTHER_ADMIN
        }

    fun describe(names: (Int) -> String): String =
        (if (interactionModelStatus) "interaction model ${ImStatus.name(code)}" else names(code)) +
            if (debugText.isNotBlank()) " (${debugText.take(120)})" else ""

    companion object {
        /** `AdministratorCommissioning::StatusEnum::kBusy`, the window handler's answer to an armed device. */
        const val STATUS_CLUSTER_BUSY = 2

        /** `GeneralCommissioning::StatusEnum::kBusyWithOtherAdmin`, the network commands' answer to the same state. */
        const val STATUS_BUSY_WITH_OTHER_ADMIN = 4

        internal fun of(data: TlvNode?, default: Int = 0): CommandStatus = CommandStatus(
            code = data?.intAt(0)?.toInt() ?: default,
            debugText = data?.stringAt(1) ?: "",
            payload = data,
        )
    }
}

/**
 * A network identifier exactly as the device's own cluster carries it: the raw bytes of a `Networks`
 * entry and of the `ConnectNetwork`/`RemoveNetwork` commands. For a Wi-Fi network those are the
 * SSID's bytes; for Thread they are the 8-byte extended PAN ID - the reference driver matches a
 * network id by extended PAN ID and reports the same bytes back out of `GetNetworks`
 * (`GenericNetworkCommissioningThreadDriver.cpp`), so a verdict compares bytes and never a rendering.
 *
 * [display] is the form the trail quotes: the bytes as text when they are text (a Wi-Fi SSID), hex
 * otherwise (a Thread extended PAN). The two readings never meet in a verdict - that compares
 * [bytes] - and an extended PAN that happens to be valid UTF-8 would merely read as odd text.
 */
class NetworkId(val bytes: ByteArray) {
    override fun equals(other: Any?): Boolean = other is NetworkId && bytes.contentEquals(other.bytes)
    override fun hashCode(): Int = bytes.contentHashCode()
    override fun toString(): String = display

    /** The bytes as text when they are valid UTF-8 (a Wi-Fi SSID), hex otherwise (a Thread extended PAN). */
    val display: String
        get() = if (bytes.isTextual()) String(bytes, Charsets.UTF_8) else bytes.toHex()

    companion object {
        /** The identifier a Wi-Fi network is named by: the SSID's UTF-8 bytes. */
        fun ofSsid(ssid: String): NetworkId = NetworkId(ssid.toByteArray(Charsets.UTF_8))
    }
}

/** Whether these bytes are valid UTF-8 text: decode and re-encode, and compare. */
private fun ByteArray.isTextual(): Boolean =
    String(this, Charsets.UTF_8).toByteArray(Charsets.UTF_8).contentEquals(this)

/**
 * The network a run asks the device to join, in the form the device's own driver expects it. The
 * commissioner's staging loop branches on this: Wi-Fi credentials go through `AddOrUpdateWiFiNetwork`
 * and a Thread dataset through `AddOrUpdateThreadNetwork`, and the identifier each driver names its
 * network by ([networkId]) is what `ConnectNetwork`, `RemoveNetwork` and the `Networks` attribute
 * carry - the SSID's bytes for Wi-Fi, the extended PAN for Thread.
 */
sealed interface NetworkTarget {
    /** The network's name for the trail and the finish screen: the SSID, or the Thread network name. */
    val displayName: String

    /** The identifier the device names this network by, as its cluster carries it. */
    val networkId: NetworkId

    /** A Wi-Fi network: staged with `AddOrUpdateWiFiNetwork`, named by its SSID. */
    data class Wifi(
        val ssid: String,
        val passphrase: String,
        /** True when the SSID is not broadcast; the device is still told to join it by name. */
        val hidden: Boolean = false,
    ) : NetworkTarget {
        override val displayName: String get() = ssid
        override val networkId: NetworkId get() = NetworkId.ofSsid(ssid)
    }

    /**
     * A Thread network: staged with `AddOrUpdateThreadNetwork` carrying the border router's active
     * operational dataset, named by its 8-byte extended PAN ID.
     */
    data class Thread(val dataset: ThreadOperationalDataset) : NetworkTarget {
        override val displayName: String get() = dataset.networkName
        override val networkId: NetworkId get() = NetworkId(dataset.extendedPanId)
    }
}

/**
 * What the device reports about the association it was asked to make, read out of the attributes that carry state
 * rather than out of the answer to the command that asked for it: `Networks` (§11.9.6.1) for the network it is on,
 * and `LastNetworkingStatus`/`LastNetworkID`/`LastConnectErrorValue` (§11.9.6.7) for why the last attempt failed.
 * The struct's id field is the network's identity in the form its driver names it: the SSID itself for a Wi-Fi
 * device - the reference driver takes the SSID as the network identity when credentials are staged and reports the
 * same string back out of `GetNetworks` (`NetworkCommissioningWiFiDriver.cpp`) - and the 8-byte extended PAN ID for
 * a Thread device (`GenericNetworkCommissioningThreadDriver.cpp` matches and reports the extended PAN), so an entry
 * in [connectedNetworkIds] is the device naming the network it joined. That is the sentence a join has to be judged
 * against: a `ConnectNetwork` reply says what the device answered at one instant, and an association that answers
 * early and completes later changes only these attributes.
 *
 * The Wi-Fi diagnostics cluster (0x0036) is deliberately not read here: it publishes link statistics - BSSID, security
 * type, channel, RSSI, packet counters (`data_model/1.4/clusters/DiagnosticsWiFi.xml`) - and not a join verdict, and
 * its one connection-shaped type (`ConnectionStatusEnum`) belongs to the `Disconnection` *event*, not to an attribute.
 * The state this judgement needs is only in the cluster that was asked to join.
 */
data class DeviceJoinState(
    /** The networks the device reports itself connected to, in the order it reports them. */
    val connectedNetworkIds: List<NetworkId>,
    /** `LastNetworkingStatus`, as the number the device wrote; null when it publishes none. */
    val lastNetworkingStatus: Int?,
    /** `LastNetworkID`: the network that last status belongs to. */
    val lastNetworkId: NetworkId?,
    /** `LastConnectErrorValue`: a driver passthrough with no numbering (§11.9.6.7), so it stays raw. */
    val lastConnectErrorValue: Long?,
) {
    /**
     * Whether the device's own attributes say the *credential* was refused, which is the only reading of a failed
     * join allowed to name the password to a user. `AuthFailure` is the cluster's own statement that the network was
     * reached and the credentials did not go through; a bare driver number under no such status is the driver's
     * opinion of an association, and 802.11 reason 15 - which [Ieee80211ConnectStatus] can offer only as one of
     * three causes - says even less.
     */
    val credentialRefused: Boolean
        get() = lastNetworkingStatus == NetworkCommissioningStatus.AUTH_FAILURE ||
            (
                lastNetworkingStatus == NetworkCommissioningStatus.OTHER_CONNECTION_FAILURE &&
                    lastConnectErrorValue?.toInt() == IEEE_REASON_MIC_OR_HANDSHAKE_TIMEOUT
                )

    /**
     * The device's reading as one trail line, with its own status name and its numeric value each stated once. The
     * card gets a sentence about the join; this is the raw detail that reading is, kept where raw detail belongs.
     */
    val reading: String
        get() = buildString {
            append("the device's own reading: LastNetworkingStatus = ")
            append(
                lastNetworkingStatus?.let {
                    "${NetworkCommissioningStatus.name(it)} (0x${it.toString(16).uppercase()})"
                } ?: "nothing published",
            )
            if (lastNetworkId != null) append(", on \"").append(lastNetworkId).append('"')
            append("; LastConnectErrorValue = ")
            val error = lastConnectErrorValue
            when {
                error == null -> append("nothing published")
                error == 0L -> append("0")
                else -> {
                    append("0x").append(error.toString(16).uppercase())
                    Ieee80211ConnectStatus.name(error.toInt())
                        ?.let { append(", which this class of driver spells: ").append(it) }
                        ?: append(", a value this driver class has no published meaning for")
                }
            }
        }

    companion object {
        /**
         * 802.11 reason 15, the one value in [Ieee80211ConnectStatus] a credential failure is ever read out of -
         * and only when the cluster's own status offers no other explanation for it.
         */
        const val IEEE_REASON_MIC_OR_HANDSHAKE_TIMEOUT = 15

        /** The trail line for a device that answers none of these attributes: an absent answer, not a failed one. */
        const val NO_JOIN_STATE =
            "the device published no join state at all: no `Networks` entry, no `LastNetworkingStatus`, " +
                "no `LastConnectErrorValue`"
    }
}

/**
 * How far the device's answer bears on the association it was asked for. The judgement is deliberately narrow: it
 * compares the network named in the request with the network the device reports, and it says nothing at all where
 * the device published no state, because an optional attribute a device does not implement is a gap in the answer
 * rather than a dissent from it.
 */
sealed class JoinVerdict {
    /** The device reports itself connected to the network that was asked for. */
    data class Joined(val network: NetworkId) : JoinVerdict()

    /**
     * The device reports itself connected - to something else. This is the one case where the device contradicts a
     * join it has just accepted a command for, and it is a fact about the request (the name given is not the name
     * the device holds), not a fact about the radio.
     */
    data class JoinedElsewhere(val asked: NetworkId, val connected: NetworkId) : JoinVerdict()

    /** The device answered and says it is on no network at all: the association did not happen. */
    data object StillNotJoined : JoinVerdict()

    /** The device published none of these attributes, so it has said nothing about the join either way. */
    data object Unanswered : JoinVerdict()
}

/**
 * The verdict the device's report supports on the network it was told to join. Where the device reports itself on
 * more than one network, being among them is the join having happened; the first name is what a mismatch quotes,
 * because a device holding two associations has not contradicted the request in a way one name can settle.
 */
fun DeviceJoinState.verdictOn(requested: NetworkId): JoinVerdict = when {
    connectedNetworkIds.any { it == requested } -> JoinVerdict.Joined(requested)
    connectedNetworkIds.isNotEmpty() -> JoinVerdict.JoinedElsewhere(requested, connectedNetworkIds.first())
    else -> JoinVerdict.StillNotJoined
}

/**
 * NetworkCommissioning (0x0031). `AddOrUpdateWiFiNetwork` has no security field: the device infers the
 * security type from the credential, so an empty credential means an open network.
 */
class NetworkCommissioningClient(private val im: ImClient, private val endpoint: Int = Clusters.ROOT_NODE_ENDPOINT) {
    /**
     * One entry of a `ScanNetworksResponse`; [security] is a `WiFiSecurityBitmap`, kept raw because what the run
     * reports is how many networks the device saw and whether the network it was told to join was among them - the
     * one rendering helper this class carried (`securityNames`, with a bit-name table of its own) had no reader.
     */
    data class ScanResult(val security: Int, val ssid: String, val channel: Int, val band: Int, val rssi: Int)

    /** The `Networks` attribute: a stored network and whether the device is connected to it. */
    data class StoredNetwork(val networkId: NetworkId, val connected: Boolean)

    /**
     * Response budget for a long-running command, taken from the device's own `ScanMaxTimeSeconds` (0x0002) or
     * `ConnectMaxTimeSeconds` (0x0003) plus slack for the round trip. §11.9.6.3 and §11.9.6.4 tell the client it
     * SHALL NOT expect the server to be done before that many seconds have elapsed, and §11.9.7.1 adds that enough
     * transport time for retries SHOULD be expected: the advertised number is the budget, and there is no ceiling,
     * because a device that legally asks for ten minutes of association time is entitled to ten minutes of
     * patience. Both attributes are optional, so an unreadable one falls back to [MrpConfig.LongRunning]; the
     * §5.5.1 floor of [MrpConfig.RESPONSE_FLOOR_MS] is what a command inside an armed fail-safe is always allowed.
     */
    suspend fun timeBudget(joining: Boolean): MrpConfig {
        val seconds = advertisedSeconds(if (joining) ATTRIBUTE_CONNECT_MAX_TIME_SECONDS else ATTRIBUTE_SCAN_MAX_TIME_SECONDS)
        if (seconds == 0) return MrpConfig.LongRunning
        // Ten seconds on top of the advertised window is the exchange's own round trip and MRP's retries.
        return MrpConfig.LongRunning.copy(
            responseTimeoutMs = maxOf(MrpConfig.RESPONSE_FLOOR_MS, (seconds + 10) * 1_000L),
        )
    }

    /**
     * The device's own `ScanMaxTimeSeconds`, which is also how long it stays `Busy` after a scan: the cluster refuses
     * every command while an asynchronous command is in flight, so that window is the wait a retry needs. Zero when
     * the device does not advertise one, which leaves the caller a fixed pause.
     */
    suspend fun scanWindowSeconds(): Int = advertisedSeconds(ATTRIBUTE_SCAN_MAX_TIME_SECONDS)

    /** `ConnectMaxTimeSeconds`, the same kind of window for an association. */
    suspend fun connectWindowSeconds(): Int = advertisedSeconds(ATTRIBUTE_CONNECT_MAX_TIME_SECONDS)

    private suspend fun advertisedSeconds(attribute: Int): Int = runCatching {
        im.readAttribute(endpoint, Clusters.NETWORK_COMMISSIONING, attribute)?.int?.toInt()
    }.getOrNull() ?: 0

    /** `ScanNetworks` (0x00). Optional in the spec, so null means "this device does not implement it". */
    suspend fun scanNetworks(timeout: MrpConfig = MrpConfig.LongRunning): List<ScanResult>? {
        // A refused scan is "no results", not a failed run: the user already named the network. The refusal may
        // arrive as a thrown status or as a status carried back in band, so the interpretation belongs inside the
        // tolerance, not outside it.
        val data = runCatching {
            im.invoke(
                endpoint,
                Clusters.NETWORK_COMMISSIONING,
                COMMAND_SCAN_NETWORKS,
                timeout = timeout,
            ).requireData("ScanNetworks")
        }.getOrNull() ?: return null
        return data.child(2)?.children.orEmpty().mapNotNull { entry ->
            val ssid = entry.byteStringAt(1)?.toString(Charsets.UTF_8) ?: return@mapNotNull null
            ScanResult(
                security = entry.intAt(0)?.toInt() ?: 0,
                ssid = ssid,
                channel = entry.intAt(3)?.toInt() ?: 0,
                band = entry.intAt(4)?.toInt() ?: 0,
                rssi = entry.intAt(5)?.toInt() ?: 0,
            )
        }
    }

    /**
     * `AddOrUpdateWiFiNetwork` (0x02): stores credentials without connecting. SSID and credentials are
     * octet strings, so a non-ASCII SSID is rejected before it reaches the device.
     */
    suspend fun addOrUpdateWifiNetwork(ssid: String, passphrase: String, breadcrumb: Long = 3): CommandStatus {
        val ssidBytes = ssid.toByteArray(Charsets.UTF_8)
        require(ssidBytes.size in 1..MAX_SSID_LENGTH) { "SSID is ${ssidBytes.size} bytes; the spec allows 1..$MAX_SSID_LENGTH" }
        val credentialBytes = passphrase.toByteArray(Charsets.UTF_8)
        require(credentialBytes.size <= MAX_CREDENTIAL_LENGTH) {
            "the passphrase is ${credentialBytes.size} bytes; the spec allows up to $MAX_CREDENTIAL_LENGTH"
        }
        return im.invoke(
            endpoint,
            Clusters.NETWORK_COMMISSIONING,
            COMMAND_ADD_OR_UPDATE_WIFI_NETWORK,
            fields = {
                putByteString(TlvTags.context(0), ssidBytes)
                putByteString(TlvTags.context(1), credentialBytes)
                putUIntWidth(TlvTags.context(2), breadcrumb, 8)
            },
        ).let { commandStatus(it) }
    }

    /**
     * `AddOrUpdateThreadNetwork` (0x03): stores the border router's active operational dataset without
     * connecting. The dataset travels as it arrived - the device's own OpenThread stack parses the
     * TLVs, and this client's job is to carry the bytes the user's border router produced.
     */
    suspend fun addOrUpdateThreadNetwork(dataset: ByteArray, breadcrumb: Long = 3): CommandStatus {
        require(dataset.isNotEmpty() && dataset.size <= ThreadOperationalDataset.MAX_LENGTH) {
            "the dataset is ${dataset.size} bytes; the command carries 1..${ThreadOperationalDataset.MAX_LENGTH}"
        }
        return im.invoke(
            endpoint,
            Clusters.NETWORK_COMMISSIONING,
            COMMAND_ADD_OR_UPDATE_THREAD_NETWORK,
            fields = {
                putByteString(TlvTags.context(0), dataset)
                putUIntWidth(TlvTags.context(1), breadcrumb, 8)
            },
        ).let { commandStatus(it) }
    }

    /**
     * `ConnectNetwork` (0x06): joins the stored network. The reply can take tens of seconds. The
     * identifier is the raw bytes the device names the network by - the SSID for Wi-Fi, the extended
     * PAN for Thread - not a rendering of it.
     */
    suspend fun connectNetwork(networkId: NetworkId, breadcrumb: Long = 4, timeout: MrpConfig = MrpConfig.LongRunning): CommandStatus =
        im.invoke(
            endpoint,
            Clusters.NETWORK_COMMISSIONING,
            COMMAND_CONNECT_NETWORK,
            timeout = timeout,
            fields = {
                putByteString(TlvTags.context(0), networkId.bytes)
                putUIntWidth(TlvTags.context(1), breadcrumb, 8)
            },
        ).let { commandStatus(it) }

    /** `RemoveNetwork` (0x04): drops a stored network, used to undo a half-finished attempt. */
    suspend fun removeNetwork(networkId: NetworkId): CommandStatus =
        im.invoke(
            endpoint,
            Clusters.NETWORK_COMMISSIONING,
            COMMAND_REMOVE_NETWORK,
            fields = { putByteString(TlvTags.context(0), networkId.bytes) },
        ).let { commandStatus(it) }

    /** Enables the network interface; devices that gate connection on it refuse `ConnectNetwork` otherwise. */
    suspend fun setInterfaceEnabled(enabled: Boolean) {
        im.writeAttribute(endpoint, Clusters.NETWORK_COMMISSIONING, ATTRIBUTE_INTERFACE_ENABLED) { tag ->
            putBool(tag, enabled)
        }
    }

    suspend fun storedNetworks(): List<StoredNetwork> =
        networkInfoEntries(im.readAttribute(endpoint, Clusters.NETWORK_COMMISSIONING, ATTRIBUTE_NETWORKS))

    /** The entries of a `Networks` report, parsed out of a value that may not carry the attribute at all. */
    private fun networkInfoEntries(value: TlvNode?): List<StoredNetwork> =
        value?.children.orEmpty().mapNotNull { entry ->
            val id = entry.byteStringAt(0) ?: return@mapNotNull null
            StoredNetwork(networkId = NetworkId(id), connected = entry.child(1)?.boolean ?: false)
        }

    /**
     * The join state in one report: `Networks` (0x0001) beside the three `Last*` attributes (0x0005-0x0007). Null is
     * the device publishing none of them, which is an absent answer and not a negative one - every attribute here
     * is optional, and firmware that implements none of them still commissions. An empty `Networks` list with
     * nothing beside it counts as absent too, because a walk-back (§5.5.1) legally empties it and the run would
     * otherwise read its own rollback as the device denying the join.
     */
    suspend fun deviceJoinState(): DeviceJoinState? {
        val values = runCatching {
            im.read(
                listOf(
                    AttributePath(endpoint, Clusters.NETWORK_COMMISSIONING, ATTRIBUTE_NETWORKS),
                    AttributePath(endpoint, Clusters.NETWORK_COMMISSIONING, ATTRIBUTE_LAST_NETWORKING_STATUS),
                    AttributePath(endpoint, Clusters.NETWORK_COMMISSIONING, ATTRIBUTE_LAST_NETWORK_ID),
                    AttributePath(endpoint, Clusters.NETWORK_COMMISSIONING, ATTRIBUTE_LAST_CONNECT_ERROR_VALUE),
                ),
            ).values.associateBy { it.attribute }
        }.getOrNull() ?: return null
        val networks = networkInfoEntries(values[ATTRIBUTE_NETWORKS]?.data)
        val status = values[ATTRIBUTE_LAST_NETWORKING_STATUS]?.data?.int?.toInt()
        // LastNetworkID is an octet string, so its bytes are the identifier - reading it as text
        // would lose a Thread extended PAN to replacement characters.
        val networkId = values[ATTRIBUTE_LAST_NETWORK_ID]?.data?.bytes?.let { NetworkId(it) }
        val error = values[ATTRIBUTE_LAST_CONNECT_ERROR_VALUE]?.data?.int
        if (networks.isEmpty() && status == null && networkId == null && error == null) return null
        return DeviceJoinState(
            connectedNetworkIds = networks.filter { it.connected }.map { it.networkId },
            lastNetworkingStatus = status,
            lastNetworkId = networkId,
            lastConnectErrorValue = error,
        )
    }

    /** `InterfaceEnabled` (0x0004): the radio switch many devices park in the off state. */
    suspend fun interfaceEnabled(): Boolean? =
        im.readAttribute(endpoint, Clusters.NETWORK_COMMISSIONING, ATTRIBUTE_INTERFACE_ENABLED)?.boolean


    companion object {
        const val COMMAND_SCAN_NETWORKS = 0x00
        const val COMMAND_ADD_OR_UPDATE_WIFI_NETWORK = 0x02
        const val COMMAND_ADD_OR_UPDATE_THREAD_NETWORK = 0x03
        const val COMMAND_REMOVE_NETWORK = 0x04
        const val COMMAND_CONNECT_NETWORK = 0x06

        const val ATTRIBUTE_NETWORKS = 0x0001
        const val ATTRIBUTE_SCAN_MAX_TIME_SECONDS = 0x0002
        const val ATTRIBUTE_CONNECT_MAX_TIME_SECONDS = 0x0003
        const val ATTRIBUTE_INTERFACE_ENABLED = 0x0004
        const val ATTRIBUTE_LAST_NETWORKING_STATUS = 0x0005
        const val ATTRIBUTE_LAST_NETWORK_ID = 0x0006
        const val ATTRIBUTE_LAST_CONNECT_ERROR_VALUE = 0x0007
        /** `FeatureMap` is a global attribute, so it lives at 0xFFFC rather than in the cluster's own range. */
        const val ATTRIBUTE_FEATURE_MAP = 0xFFFC

        /** `WiFiNetworkStruct.ssid` is `octet_string[1:32]`, credentials `octet_string[0:64]`. */
        const val MAX_SSID_LENGTH = 32
        const val MAX_CREDENTIAL_LENGTH = 64

        /** FeatureMap bit 0 is the Wi-Fi feature of the NetworkCommissioning cluster. */
        const val WIFI_FEATURE_BIT = 0x1L

        /** FeatureMap bit 1 is the Thread feature of the NetworkCommissioning cluster. */
        const val THREAD_FEATURE_BIT = 0x2L
    }
}

/**
 * GeneralCommissioning (0x0030): the fail-safe timer, the regulatory configuration and — deliberately
 * optional here — CommissioningComplete, which lets another fabric (Home Assistant) add itself.
 */
class GeneralCommissioningClient(private val im: ImClient, private val endpoint: Int = Clusters.ROOT_NODE_ENDPOINT) {
    /** `BasicCommissioningInfo`: the device's own fail-safe limits. */
    data class FailSafeLimits(val expiryLengthSeconds: Int, val maxCumulativeFailsafeSeconds: Int)

    /** `ArmFailSafe` (0x00). 0 seconds forces the timer to expire, which reverts staged network changes. */
    suspend fun armFailSafe(seconds: Int, breadcrumb: Long = 1): CommandStatus =
        im.invoke(
            endpoint,
            Clusters.GENERAL_COMMISSIONING,
            COMMAND_ARM_FAIL_SAFE,
            fields = {
                putUIntWidth(TlvTags.context(0), seconds.toLong(), 2)
                putUIntWidth(TlvTags.context(1), breadcrumb, 8)
            },
        ).let { commandStatus(it, CommissioningError.OK) }

    /** `SetRegulatoryConfig` (0x02); devices reject network commands until the country is set. */
    suspend fun setRegulatoryConfig(location: Int, countryCode: String, breadcrumb: Long = 2): CommandStatus {
        require(COUNTRY_PATTERN.matches(countryCode)) {
            "the spec requires a 2-letter ISO country code, got \"$countryCode\""
        }
        return im.invoke(
            endpoint,
            Clusters.GENERAL_COMMISSIONING,
            COMMAND_SET_REGULATORY_CONFIG,
            fields = {
                putUInt(TlvTags.context(0), location.toLong())
                putUtf8(TlvTags.context(1), countryCode)
                putUIntWidth(TlvTags.context(2), breadcrumb, 8)
            },
        ).let { commandStatus(it, CommissioningError.OK) }
    }

    /**
     * `CommissioningComplete` (0x04): the command that commits the staged configuration and closes the run's own
     * commissioning transaction. It answers with a status and no data, and the cluster's own codes - `NoFailSafe`,
     * `InvalidAuthentication` - are the reasons a device refuses it (the first two for want of a fail-safe context
     * or the fabric that armed it, `GeneralCommissioningServer.cpp:731-790`).
     */
    suspend fun commissioningComplete(): CommandStatus =
        im.invoke(
            endpoint,
            Clusters.GENERAL_COMMISSIONING,
            COMMAND_COMMISSIONING_COMPLETE,
            expectsResponse = false,
        )
            .let { commandStatus(it, CommissioningError.OK) }

    /** `BasicCommissioningInfo` (0x0001). */
    suspend fun basicCommissioningInfo(): FailSafeLimits? {
        // The attribute value is the structure itself; an earlier version unwrapped a level that `ReportData` does
        // not have, which read both numbers as zero and silently shortened the armed window to the requested one.
        val data = im.readAttribute(endpoint, Clusters.GENERAL_COMMISSIONING, ATTRIBUTE_BASIC_COMMISSIONING_INFO)
            ?: return null
        return FailSafeLimits(
            expiryLengthSeconds = data.intAt(0)?.toInt() ?: 0,
            maxCumulativeFailsafeSeconds = data.intAt(1)?.toInt() ?: 0,
        )
    }

    /** `LocationCapability` (0x0003): where the device may be used, so we do not have to guess. */
    suspend fun locationCapability(): Int? =
        im.readAttribute(endpoint, Clusters.GENERAL_COMMISSIONING, ATTRIBUTE_LOCATION_CAPABILITY)?.int?.toInt()

    /** `Breadcrumb` (0x0000): what the device has accepted so far. */
    suspend fun breadcrumb(): Long? =
        im.readAttribute(endpoint, Clusters.GENERAL_COMMISSIONING, ATTRIBUTE_BREADCRUMB)?.int

    companion object {
        const val COMMAND_ARM_FAIL_SAFE = 0x00
        const val COMMAND_SET_REGULATORY_CONFIG = 0x02
        const val COMMAND_COMMISSIONING_COMPLETE = 0x04

        const val ATTRIBUTE_BREADCRUMB = 0x0000
        const val ATTRIBUTE_BASIC_COMMISSIONING_INFO = 0x0001
        const val ATTRIBUTE_LOCATION_CAPABILITY = 0x0003

        val COUNTRY_PATTERN = Regex("^[A-Z]{2}$")
    }
}

/** Turns an interaction-model rejection into a message that names the status. */
fun ImRejectedException.readable(): String = "${ImStatus.name(status)} (0x${status.toString(16)}) for $pathDescription"

/** Whether the device implements Wi-Fi provisioning, from the `FeatureMap`. */
fun supportsWifi(featureMap: Long?): Boolean = featureMap != null && featureMap and NetworkCommissioningClient.WIFI_FEATURE_BIT != 0L

/** Whether the device implements Thread provisioning, from the `FeatureMap`. */
fun supportsThread(featureMap: Long?): Boolean = featureMap != null && featureMap and NetworkCommissioningClient.THREAD_FEATURE_BIT != 0L

/**
 * Turns an interaction-model invocation into a cluster response. A command the device rejected at the
 * interaction-model level carries its status in the invoke response itself, so that becomes the status
 * we report; accepted commands answer with a `{0: error code, 1: debug text}` structure.
 */
internal fun commandStatus(invocation: ImCodec.Invocation, default: Int = 0): CommandStatus = when (invocation) {
    is ImCodec.Invocation.Accepted -> CommandStatus.of(invocation.data, default)
    // A cluster-specific code is a statement about the command and belongs in the cluster's own table; a general
    // code carries no cluster meaning, so only that one is labelled by the interaction model.
    is ImCodec.Invocation.Rejected -> CommandStatus(
        code = invocation.clusterStatus ?: invocation.status,
        debugText = invocation.debugText,
        payload = null,
        interactionModelStatus = invocation.clusterStatus == null,
    )
}
