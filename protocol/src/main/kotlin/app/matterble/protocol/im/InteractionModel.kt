package app.matterble.protocol.im

import app.matterble.protocol.MatterException
import app.matterble.protocol.crypto.MatterCrypto
import app.matterble.protocol.msg.DeviceReportedException
import app.matterble.protocol.msg.ExchangeChannel
import app.matterble.protocol.msg.InteractionOpcode
import app.matterble.protocol.msg.OutboundRequest
import app.matterble.protocol.msg.imStatusOrNull
import app.matterble.protocol.msg.ImStatus
import app.matterble.protocol.msg.ImRejectedException
import app.matterble.protocol.msg.MrpConfig
import app.matterble.protocol.msg.Protocol
import app.matterble.protocol.msg.ReceivedMessage
import app.matterble.protocol.msg.SecureChannelOpcode
import app.matterble.protocol.msg.statusOrNull
import app.matterble.protocol.tlv.TlvNode
import app.matterble.protocol.tlv.TlvTag
import app.matterble.protocol.tlv.TlvTags
import app.matterble.protocol.tlv.TlvType
import app.matterble.protocol.tlv.TlvWriter
import app.matterble.protocol.tlv.buildTlv

/**
>  * Field numbers are the SDK's own, taken from the tag enums in the headers under `src/app/MessageDef`
>  * (`ReadRequestMessage`, `ReportDataMessage`, `InvokeRequestMessage`, `InvokeResponseMessage`,
>  * `WriteRequestMessage`, `AttributePathIB`, `CommandPathIB`, `CommandDataIB`, `CommandStatusIB`,
 * `AttributeDataIB`, `StatusIB`); opcodes from `InteractionModel::` in `src/app/InteractionModel.h`.
 *
 * Path encoding is the part most easily got wrong: an `AttributePathIB` puts endpoint at context tag
 * 2, cluster at 3 and attribute at 4, while a `CommandPathIB` puts endpoint at 0, cluster at 1 and
 * command at 2. Both are TLV *lists*, so every path here goes through one of the two helpers below
 * instead of being written inline.
 */
object ImCodec {
    /**
     * `ReadRequest`. The SDK's own tag enum (`ReadRequestMessage.h:36-43`) puts the attribute list at 0, the event
     * list at 1, event filters at 2 and the fabric-filter flag at 3, and every read this app makes has to say which
     * of the first two it wants: a request carrying only events is legal, and it is the only way to ask a device what
     * it remembers.
     */
    fun encodeRead(
        paths: List<AttributePath> = emptyList(),
        events: List<EventPath> = emptyList(),
        fabricFiltered: Boolean = false,
    ): ByteArray = buildTlv {
        anonymousStruct {
            if (paths.isNotEmpty()) {
                array(0) {
                    for (path in paths) attributePath(path)
                }
            }
            if (events.isNotEmpty()) {
                // `EventPathIB` is a list too, and its fields sit one lower than an attribute path's: node 0,
                // endpoint 1, cluster 2, event 3 (`EventPathIB.h:37-44`). The node field is what a read across
                // several nodes looks like; on the node being talked to it is omitted.
                array(1) {
                    for (path in events) {
                        openContainer(TlvTags.anonymous(), TlvType.LIST)
                        path.node?.let { putUIntWidth(TlvTags.context(0), it, 8) }
                        putUIntWidth(TlvTags.context(1), path.endpoint.toLong(), 2)
                        putUIntWidth(TlvTags.context(2), path.cluster.toLong(), 4)
                        putUIntWidth(TlvTags.context(3), path.event.toLong(), 4)
                        closeContainer()
                    }
                }
            }
            putBool(TlvTags.context(3), fabricFiltered)
        }
    }

    /**
     * `InvokeRequest` for one command, in the one form the message definition allows (§10.6.12): both optional
     * booleans written, the invoke array at context 2, and inside it a `CommandDataIB` structure whose arguments
     * element is a structure too (§10.6.12.1). A command that takes no arguments sends no fields element at all -
     * that is what the SDK's `startDataStruct` flag does, and an empty container is what makes firmware refuse
     * `ScanNetworks`, which carries none.
     *
     * Earlier builds of this client walked a list of alternative containers when a device refused this one. The
     * alternatives (arguments as a TLV list, or as an array) were tolerances for the 2020-2021 SDK generation, not
     * dialects any published revision allows; they are recorded in the README as measured history rather than kept
     * as a search the device has to lose.
     *
     * @param fields writes the command's arguments; null for a command that takes none.
     * @param timed true when the command follows an opened timed-request window on the same exchange.
     */
    fun encodeInvoke(
        endpoint: Int,
        cluster: Int,
        command: Int,
        fields: (TlvWriter.() -> Unit)? = null,
        timed: Boolean = false,
    ): ByteArray = buildTlv {
        openContainer(TlvTags.anonymous(), TlvType.STRUCTURE)
        putBool(TlvTags.context(0), false) // SuppressResponse off: a command with a response has to be answered
        putBool(TlvTags.context(1), timed)
        array(2) { commandData(endpoint, cluster, command, fields) }
        closeContainer()
    }

    /**
     * `CommandDataIB`: a structure (§10.6.12.1) carrying the command path at 0 and the arguments - a structure as
     * well - at 1, the arguments element omitted when the command takes none.
     *
     * The path is a **list**, not a structure: `CommandPathIB` is a `ListBuilder`/`ListParser` in the SDK's own
     * headers, the same as `AttributePathIB`, and `ListParser::Init` rejects a structure outright. A firmware that
     * cannot read the path finds no command, which its dispatch reports as `INVALID_ACTION`.
     */
    private fun TlvWriter.commandData(
        endpoint: Int,
        cluster: Int,
        command: Int,
        fields: (TlvWriter.() -> Unit)?,
    ) {
        openContainer(TlvTags.anonymous(), TlvType.STRUCTURE)
        openContainer(TlvTags.context(0), TlvType.LIST)
        commandPathFields(endpoint, cluster, command)
        closeContainer()
        if (fields != null) {
            openContainer(TlvTags.context(1), TlvType.STRUCTURE)
            fields()
            closeContainer()
        }
        closeContainer() // CommandDataIB
    }

    /** `TimedRequest`: `{0: timeoutMs}` - a timed-invoke window has to cover the round trip. */
    fun encodeTimedRequest(timeoutMs: Int): ByteArray = buildTlv {
        anonymousStruct { putUIntWidth(TlvTags.context(0), timeoutMs.toLong(), 2) }
    }

    /**
     * `WriteRequest` for one attribute, in the order the schema declares: `SuppressResponse` at tag 0 and the
     * `AttributeDataIBs` array at tag 2 - the tags inside a structure have to ascend, and the SDK's schema check
     * answers an out-of-order body with `INVALID_TLV_TAG`. Each `AttributeDataIB` is a **structure** (§10.6.4:
     * `0 DataVersion, 1 Path, 2 Data`).
     *
     * `DataVersion` is left out of the write entirely. The field is a filter, and a filter that is present gets
     * checked: a zero there tells a device that tracks versions "refuse this unless the attribute is at version 0",
     * which is answered `DATA_VERSION_MISMATCH` (§8.7.2.3) for an attribute that is at any version at all. A write
     * with no filter says "whatever you have", which is what a commissioning client means.
     *
     * @param value writes the attribute's value under the data tag, and picks its own element type, because the
     *   value's type is not something we can know here.
     */
    fun encodeWrite(
        endpoint: Int,
        cluster: Int,
        attribute: Int,
        value: TlvWriter.(TlvTag) -> Unit,
    ): ByteArray = buildTlv {
        anonymousStruct {
            putBool(TlvTags.context(0), false) // suppress-response off, so we get a WriteResponse
            array(2) {
                openContainer(TlvTags.anonymous(), TlvType.STRUCTURE)
                attributePath(AttributePath(endpoint, cluster, attribute))
                value(TlvTags.context(2))
                closeContainer()
            }
        }
    }

    /**
     * `ReportData`: the values and events we asked for, plus the paths of any entry the device could not read.
     *
     * Events are decoded alongside attributes because they arrive in the same message and are answered the same two
     * ways: an entry is either data or a status (`EventReportIB.h:35-39`: `0 EventStatusIB, 1 EventDataIB`), and a
     * device with nothing to report says so with a status entry rather than by omitting the line. Dropping the status
     * half - as this parser did while it knew only attributes - turns "this event does not exist here" into "nothing
     * happened", which are different answers to a question asked precisely to tell them apart.
     */
    fun parseReportData(message: ReceivedMessage): AttributeReports {
        if (message.opcode != InteractionOpcode.REPORT_DATA) {
            throw MatterException("expected ReportData (0x05), got opcode 0x${message.opcode.toString(16)}")
        }
        val reports = message.tlv().child(1)?.children.orEmpty()
        val values = ArrayList<AttributeValue>()
        val failures = ArrayList<AttributeFailure>()
        for (report in reports) {
            // AttributeReportIB: {0: AttributeStatusIB, 1: AttributeDataIB}
            report.child(1)?.let { data ->
                val path = data.child(1) ?: return@let
                val value = data.child(2) ?: return@let
                values += AttributeValue(
                    endpoint = path.intAt(2)?.toInt() ?: 0,
                    cluster = path.intAt(3)?.toInt() ?: 0,
                    attribute = path.intAt(4)?.toInt() ?: 0,
                    dataVersion = data.intAt(0),
                    data = value,
                )
            }
            report.child(0)?.let { statusEntry ->
                val path = statusEntry.child(0) ?: return@let
                failures += AttributeFailure(
                    endpoint = path.intAt(2)?.toInt() ?: 0,
                    cluster = path.intAt(3)?.toInt() ?: 0,
                    attribute = path.intAt(4)?.toInt() ?: 0,
                    status = statusOf(statusEntry.child(1)) ?: ImStatus.FAILURE,
                )
            }
        }
        // EventReportIBs: {0: EventStatusIB, 1: EventDataIB}. An absent list is not an empty one: a device that was
        // never asked for events, and a device that has none, send different messages and get recorded differently.
        val eventReports = message.tlv().child(2)?.children
        val events = ArrayList<EventReport>()
        for (report in eventReports.orEmpty()) {
            report.child(1)?.let { data ->
                val path = data.child(0) ?: return@let
                events += EventReport.Logged(
                    endpoint = path.intAt(1)?.toInt() ?: 0,
                    cluster = path.intAt(2)?.toInt() ?: 0,
                    event = path.intAt(3)?.toInt() ?: 0,
                    eventNumber = data.intAt(1),
                    // The priority (2) and the system timestamp (4) are read past rather than kept: the only
                    // stamp a commissioner can compare against its own clock is the wall-clock one.
                    epochTimestamp = data.intAt(3),
                    // The fabric an event rode is not a field of the report: it comes from the session the report
                    // arrived on, which is the one thing the caller knows and this decoder does not.
                    data = data.child(7),
                )
            }
            report.child(0)?.let { statusEntry ->
                val path = statusEntry.child(0) ?: return@let
                events += EventReport.Refused(
                    endpoint = path.intAt(1)?.toInt() ?: 0,
                    cluster = path.intAt(2)?.toInt() ?: 0,
                    event = path.intAt(3)?.toInt() ?: 0,
                    status = statusOf(statusEntry.child(1)) ?: ImStatus.FAILURE,
                )
            }
        }
        return AttributeReports(values, failures, events, eventReports != null)
    }

    /** A command invocation is answered with either command data or a status. */
    sealed class Invocation {
        data class Accepted(val clusterId: Int, val commandId: Int, val data: TlvNode?) : Invocation()

        data class Rejected(
            val status: Int,
            /** Cluster-specific code sent beside a general `FAILURE`; null when the refusal says nothing about the
             * cluster. The two numbering spaces share no values, so only the cluster's table can name this one. */
            val clusterStatus: Int? = null,
            val clusterId: Int?,
            val commandId: Int?,
            val debugText: String,
        ) : Invocation()

        val isSuccess: Boolean get() = this is Accepted

        /** Command data when accepted; otherwise a message built from the device's status and debug text. */
        fun requireData(action: String): TlvNode? = when (this) {
            is Accepted -> data
            is Rejected -> throw ImRejectedException(
                status,
                "$action at cluster 0x${clusterId?.toString(16) ?: "?"}/command 0x${commandId?.toString(16) ?: "?"}" +
                    (clusterStatus?.let { "; cluster status 0x${it.toString(16)}" } ?: "") +
                    if (debugText.isNotBlank()) " (${debugText.take(120)})" else "",
            )
        }
    }

    /** Parses `InvokeResponse`, whose entries carry either a `CommandDataIB` or a `CommandStatusIB`. */
    fun parseInvokeResponse(message: ReceivedMessage): Invocation {
        // 1.0 firmware reports under tag 1; the pre-release definition numbered it 2.
        val responses = message.tlv().let { it.child(1) ?: it.child(2) }?.children
            ?: throw MatterException("InvokeResponse carried no response array")
        for (response in responses) {
            // InvokeResponseIB: {0: CommandDataIB{0: path, 1: fields}, 1: CommandStatusIB{0: path, 1: status}}
            response.child(0)?.let { data ->
                val path = data.child(0)
                return Invocation.Accepted(
                    clusterId = path?.intAt(1)?.toInt() ?: 0,
                    commandId = path?.intAt(2)?.toInt() ?: 0,
                    data = data.child(1),
                )
            }
            val statusEntry = response.child(1) ?: continue
            val path = statusEntry.child(0)
            val statusNode = statusEntry.child(1)
            return Invocation.Rejected(
                status = statusOf(statusNode) ?: ImStatus.FAILURE,
                clusterStatus = statusNode?.takeIf { it.isContainer }?.intAt(1)?.toInt()?.takeIf { it != 0 },
                clusterId = path?.intAt(1)?.toInt(),
                commandId = path?.intAt(2)?.toInt(),
                // Debug text sits beside the status rather than inside it: 1.x firmware answers it as a third field
                // of the entry, and the bench switch answers it at the top of the whole response. Either place is
                // read, and a device that puts a number in the field is still reported instead of throwing the
                // reply away, which is how a real refusal once reached the trail as a parsing complaint.
                debugText = statusEntry.textAt(2) ?: response.textAt(4) ?: "",
            )
        }
        throw MatterException("the InvokeResponse array held neither command data nor a status")
    }

    /**
     * Interprets the reply to an invocation. `InvokeResponse` answers in band; a command that returns no data is
     * acknowledged with a status instead, in whichever status transport the firmware offers. [statusOrNull] has
     * already unwrapped both forms, including the bench device's extra `{0xFF: clusterId}` tag. A bare Standalone
     * Ack is the third form a device may send, and [parseInvokeResponseOrAck] reads it as acceptance.
     */
    fun parseInvokeReply(message: ReceivedMessage, clusterId: Int, commandId: Int): Invocation {
        val report = message.statusOrNull() ?: return parseInvokeResponseOrAck(message, clusterId, commandId)
        // Two statuses mean "accepted, and there was nothing to send": the successful status, and the one a device
        // that has no response payload reserves for exactly that (§8.8.3, `NO_COMMAND_RESPONSE`). The second is not
        // a refusal with a code attached - it is the answer a response-less command gives when it worked - so a
        // caller that treats it as a failure reads `AddTrustedRootCertificate` succeeding as the device refusing a
        // certificate, which is how the trusted-root step came to be diagnosed by opcode tables rather than by the
        // device.
        if (report.isSuccess || report.code == ImStatus.NO_COMMAND_RESPONSE) {
            return Invocation.Accepted(clusterId, commandId, data = null)
        }
        return Invocation.Rejected(
            status = report.code, clusterId = clusterId, commandId = commandId, debugText = "",
        )
    }

    /**
     * The reply that carried no status: a command response, or a bare Standalone Ack. The ack acknowledges
     * receipt and promises no response, so it settles an invocation whose caller accepts a status in place of
     * data - acceptance with nothing to report, which is all a caller that reads no response data can act on.
     * [ExchangeChannel] only hands this back for commands that accept a status as their whole answer; the
     * bench unit answered `UpdateFabricLabel` with nothing but the ack on 2026-11-07.
     */
    private fun parseInvokeResponseOrAck(message: ReceivedMessage, clusterId: Int, commandId: Int): Invocation =
        if (message.opcode == SecureChannelOpcode.STANDALONE_ACK && message.payload.isEmpty()) {
            Invocation.Accepted(clusterId, commandId, data = null)
        } else {
            parseInvokeResponse(message)
        }

    /** `WriteResponse`: `{0: [AttributeStatusIB{0: path, 1: status}]}`; an entry with no status is success. */
    fun parseWriteResponse(message: ReceivedMessage): Int? {
        for (entry in message.tlv().child(0)?.children.orEmpty()) {
            statusOf(entry.child(1))?.let { return it }
        }
        return null
    }

    /**
     * A status field is an integer in Matter 1.0-1.1 and a `StatusIB` list (`{0: general, 1: cluster}`)
     * from 1.2 on, so both forms are accepted here.
     */
    private fun statusOf(node: TlvNode?): Int? = node?.let {
        if (it.isContainer) it.intAt(0)?.toInt() else it.int.toInt()
    }

    /** `AttributePathIB`: endpoint at 2, cluster at 3, attribute at 4, optional list index at 5. */
    private fun TlvWriter.attributePath(path: AttributePath) {
        openContainer(TlvTags.anonymous(), TlvType.LIST)
        putUIntWidth(TlvTags.context(2), path.endpoint.toLong(), 2)
        putUIntWidth(TlvTags.context(3), path.cluster.toLong(), 2)
        putUIntWidth(TlvTags.context(4), path.attribute.toLong(), 2)
        path.listIndex?.let { putUInt(TlvTags.context(5), it.toLong()) }
        closeContainer()
    }

    /**
     * The ids inside a `CommandPathIB`, written into the list [commandData] opens at context 0. Both ids and command
     * numbers keep the tag numbers the SDK's `CommandPathIB::Tag` enum uses in every release checked, 1.0 through
     * current; what changed is only the container around them.
     */
    private fun TlvWriter.commandPathFields(endpoint: Int, cluster: Int, command: Int) {
        putUIntWidth(TlvTags.context(0), endpoint.toLong(), 2)
        putUIntWidth(TlvTags.context(1), cluster.toLong(), 2)
        putUIntWidth(TlvTags.context(2), command.toLong(), 2)
    }

}

/** Address of an attribute to read or write. */
data class AttributePath(val endpoint: Int, val cluster: Int, val attribute: Int, val listIndex: Int? = null)

/** One attribute value from a ReportData message. */
data class AttributeValue(
    val endpoint: Int,
    val cluster: Int,
    val attribute: Int,
    val dataVersion: Long?,
    val data: TlvNode,
)

/** One attribute the device refused to report. */
data class AttributeFailure(val endpoint: Int, val cluster: Int, val attribute: Int, val status: Int)

/** An event a read asked for: `EventPathIB`, whose fields sit one below an attribute path's (`EventPathIB.h:37-44`). */
data class EventPath(val endpoint: Int, val cluster: Int, val event: Int, val node: Long? = null)

/**
 * One answer about one event path. The two alternatives are the point: a device that has no such event, or no event
 * store, or no rights to show this caller the one it has, each says so with a status, and a caller that treats a
 * status as an absence reports "nothing happened" where the device said "I will not show you".
 */
sealed class EventReport {
    abstract val endpoint: Int
    abstract val cluster: Int
    abstract val event: Int

    /** An event the device logged, with its counters and payload; the fabric it rode is the session's, not the report's. */
    data class Logged(
        override val endpoint: Int,
        override val cluster: Int,
        override val event: Int,
        val eventNumber: Long?,
        val epochTimestamp: Long?,
        val data: TlvNode?,
    ) : EventReport()

    /** The device's reason this path produced nothing. */
    data class Refused(
        override val endpoint: Int,
        override val cluster: Int,
        override val event: Int,
        val status: Int,
    ) : EventReport()
}

/**
 * What a read produced: values and events, and the paths that came back with a status instead of data.
 *
 * [eventsSent] records whether the device answered the event half of the request at all, which is how a caller tells
 * firmware that dropped the event list from its reply from firmware that replied with an empty one.
 */
data class AttributeReports(
    val values: List<AttributeValue>,
    val failures: List<AttributeFailure>,
    val events: List<EventReport> = emptyList(),
    val eventsSent: Boolean = false,
)

/** True when the device said more ReportData chunks follow. */
fun ReceivedMessage.hasMoreChunks(): Boolean = runCatching { tlv().child(3)?.boolean == true }.getOrDefault(false)

/**
 * The client side of the interaction model: command invocation, attribute reads and attribute writes,
 * each on a fresh exchange with its own id, plus the timed-request dance that access-restricted
 * commands need. Device statuses become exceptions so callers only see domain results.
 */
class ImClient(private val channel: ExchangeChannel) {
    private var nextExchangeId: Int = MatterCrypto.random.nextInt(1, 0x4000)

    /**
     * Global `AcceptedCommandList`: the command codes a device's dispatcher implements. Worth reading before
     * trusting an `INVALID_ACTION`: firmware that has moved a command elsewhere says so here, in a read that
     * works even when the invocation path does not.
     */
    suspend fun acceptedCommands(endpoint: Int, cluster: Int): Set<Int> =
        readAttribute(endpoint, cluster, GLOBAL_ACCEPTED_COMMAND_LIST)
            ?.children?.mapNotNull { it.int?.toInt() }?.toSet() ?: emptySet()

    /** Global `ClusterRevision`: which revision of the cluster's data model the firmware claims to follow. */
    suspend fun clusterRevision(endpoint: Int, cluster: Int): Int? =
        readAttribute(endpoint, cluster, GLOBAL_CLUSTER_REVISION)?.int?.toInt()
    /**
     * Compatibility switch, off by default and turned on by [invoke] alone: firmware that gates every command on a
     * timed interaction (the pre-1.0 reading of the access rules, which answers an untimed arrival with
     * `MISSING_TIMED_REQUEST`) is not obliged to say so anywhere but in the refusal, and the first refusal is the
     * learning. This is therefore a statement about the firmware this client has met, not a run option, and it
     * dies with the client; nothing outside this class reads it or sets it.
     */
    private var timedInvokesForEverything: Boolean = false

    companion object {
        /**
         * The timed-invoke window this client opens when a command asks for one - and the size asked for whenever a
         * device is driven into [timedInvokesForEverything] by its own refusals. The window has to be opened on the
         * same exchange as the command that follows it, and it has to outlast nothing but the round trip in front of
         * it: the command is sent while it is open. Three seconds is what the reference's own commissioning path
         * asks devices for.
         */
        const val TIMED_WINDOW_MS = 3_000

        /**
         * The two refusals that mean "this command wanted a window" rather than "this command was refused": the
         * current status code (§8.8.3, `NEEDS_TIMED_INTERACTION`) and the pre-1.0 byte the same refusal carries on
         * firmware whose status table predates it. Both are answered by opening a window and sending the command
         * again, and both are a fact about the device rather than about the command, which is why either one turns
         * the compatibility switch on for the rest of the session.
         */
        private val TIMED_REQUIRED_STATUSES = setOf(ImStatus.NEEDS_TIMED_INTERACTION, ImStatus.MISSING_TIMED_REQUEST)

        /** Global attribute ids, the same in every cluster. */
        const val GLOBAL_ACCEPTED_COMMAND_LIST = 0xFFF9
        const val GLOBAL_CLUSTER_REVISION = 0xFFFD
    }

    /**
     * Invokes one command, opening a timed window on the same exchange first when the command needs one - the single
     * encoding §10.6.12 defines, with the window and the command sharing an exchange id because the window is
     * matched to the exchange it was opened on.
     *
     * @param timedInvokeWindowMs the window to open ahead of the command; 0 leaves the command untimed, which is
     *   what §11.19.6.2 asks for: only `AdministratorCommissioning`'s commands and those whose access descriptor
     *   carries the timed qualifier (`CommissioningComplete` among them, named at their call sites below) arrive
     *   timed. A window in front of a command that does not need one is legal, and costs a round trip on every
     *   command of the run - which is why the choice is now made per command rather than for all of them.
     * @param expectsResponse false for a command whose answer carries no data - `CommissioningComplete`, the window
     *   commands - where a status is the whole reply rather than an acknowledgement in front of one.
     * @param timeout the response budget for the command. The window bounds the leg that opens it: §8.7.4 starts
     *   the device's countdown when the device *sends* its acknowledgement, so waiting longer on the timed request
     *   than the window lasts delivers the command into a window that has already closed, which the device answers
     *   `TIMED_REQUEST_MISMATCH`.
     */
    suspend fun invoke(
        endpoint: Int,
        cluster: Int,
        command: Int,
        fields: (TlvWriter.() -> Unit)? = null,
        timedInvokeWindowMs: Int = 0,
        expectsResponse: Boolean = true,
        acknowledgementIsAnswer: Boolean = false,
        timeout: MrpConfig = MrpConfig.LongRunning,
    ): ImCodec.Invocation {
        suspend fun attempt(windowMillis: Int): ImCodec.Invocation {
            val exchangeId = nextExchangeId()
            if (windowMillis > 0) {
                // The window has to be opened on the *same* exchange as the invoke, so reopening one starts a fresh
                // exchange rather than reusing the closed window's id.
                channel.request(
                    exchangeId = exchangeId,
                    protocolId = Protocol.INTERACTION_MODEL,
                    opcode = InteractionOpcode.TIMED_REQUEST,
                    payload = ImCodec.encodeTimedRequest(windowMillis),
                    // A timed request's whole reply is a status: some firmware sends the interaction model's TLV
                    // form (the bench device did, `{0: 0, 0xFF: 11}`), some the system's binary one, and either one
                    // ends the exchange - there is no message behind it to wait for. What is waited is bounded by
                    // the window this request asked for, not by the command's own patience.
                    responseOpcodes = setOf(InteractionOpcode.STATUS_REPORT, SecureChannelOpcode.STATUS_REPORT),
                    // The status that opens the window is acknowledged by the invoke that rides behind it, not by a
                    // separate frame: the device drops a command that arrives without that acknowledgement, and the
                    // two frames it would otherwise have to order can leave this side in either order.
                    deferAcknowledgement = true,
                    timeout = timeout.copy(
                        responseTimeoutMs = minOf(timeout.responseTimeoutMs, windowMillis.toLong()),
                    ),
                )
            }
            val reply = channel.request(
                exchangeId = exchangeId,
                protocolId = Protocol.INTERACTION_MODEL,
                opcode = InteractionOpcode.INVOKE_REQUEST,
                payload = ImCodec.encodeInvoke(
                    endpoint,
                    cluster,
                    command,
                    fields,
                    timed = windowMillis > 0,
                ),
                // Only a command with no response data accepts a status as its whole answer. For a command that
                // answers with data, a zero-status report is Matter's standalone acknowledgement - the form the bench
                // device used, which clears the A bit on it too - and the InvokeResponse follows behind it, which is
                // what [ExchangeChannel] waits for when the status is not among these opcodes. A non-zero status
                // still reaches this method as a refusal, through the catch below. [acknowledgementIsAnswer] goes to
                // [ExchangeChannel] unchanged: a caller that reads no response data may stop at the acknowledgement
                // instead of spending the response floor on a reply that is not coming, which is what the bench unit
                // forced on `UpdateFabricLabel` on 2026-11-07 - an ack, then silence, and a cosmetic step that ate
                // 45 seconds of the fail-safe the commit behind it needed.
                responseOpcodes = if (expectsResponse) setOf(InteractionOpcode.INVOKE_RESPONSE) else setOf(
                    InteractionOpcode.INVOKE_RESPONSE,
                    InteractionOpcode.STATUS_REPORT,
                    SecureChannelOpcode.STATUS_REPORT,
                ),
                acknowledgementIsAnswer = acknowledgementIsAnswer,
                timeout = timeout,
            )
            return ImCodec.parseInvokeReply(reply, cluster, command)
        }

        val window = effectiveTimedWindow(timedInvokeWindowMs)
        val answer = try {
            attempt(window)
        } catch (refusal: DeviceReportedException) {
            // The device answered the command with a status instead of an InvokeResponse. That is still an answer
            // about this command - including the window refusal, which the retry below knows what to do with.
            ImCodec.Invocation.Rejected(
                status = refusal.rejection.code,
                clusterId = cluster,
                commandId = command,
                debugText = "",
            )
        }
        if (answer is ImCodec.Invocation.Rejected) {
            // Two refusals say the same thing about the window rather than about the command, and each has exactly
            // one remedy. A command that arrived untimed where this firmware wants it timed is answered by opening
            // the window and sending it again - and by remembering that this device wants windows, so the rest of
            // the run does not ask twice. A command that arrived after the window it was sent with had closed is
            // answered by a fresh window on a fresh exchange; resending into the one that just expired is what the
            // bench recorded as the same refusal twice.
            if (window == 0 && answer.status in TIMED_REQUIRED_STATUSES) {
                timedInvokesForEverything = true
                return attempt(TIMED_WINDOW_MS)
            }
            if (window > 0 && answer.status == ImStatus.TIMED_REQUEST_MISMATCH) {
                return attempt(window)
            }
        }
        return answer
    }

    /** The window this command goes out with: its own request, else the compatibility switch, else untimed. */
    private fun effectiveTimedWindow(requested: Int): Int = when {
        requested > 0 -> requested
        timedInvokesForEverything -> TIMED_WINDOW_MS
        else -> 0
    }

    /**
     * Reads attributes and events in one request, following chunked reports; refusals come back in the result rather
     * than as exceptions. The default response budget is [MrpConfig.PostArm] because reads happen while the fail-safe
     * is armed and §5.5.1 forbids declaring an operation timed out inside 30 s of that; before arming, the extra
     * patience only delays a report.
     */
    suspend fun read(
        paths: List<AttributePath> = emptyList(),
        events: List<EventPath> = emptyList(),
        fabricFiltered: Boolean = false,
        timeout: MrpConfig = MrpConfig.PostArm,
    ): AttributeReports = readChunks(paths, events, fabricFiltered, timeout)

    /**
     * Reads events, and nothing else. A device whose event store is not compiled in does not answer with an empty
     * event list: firmware that has no event path handler registered rejects the whole read, and the rejection is a
     * `StatusReport` on the exchange rather than a report entry. That status is returned as a refusal on every path
     * asked for, because it is a verdict on the request and not on any one event - a caller that read an empty list
     * out of it would report "nothing happened" about a device that never looked.
     */
    suspend fun readEvents(
        events: List<EventPath>,
        fabricFiltered: Boolean = false,
        timeout: MrpConfig = MrpConfig.PostArm,
    ): AttributeReports = readChunks(emptyList(), events, fabricFiltered, timeout)

    /**
     * Reads one attribute, or null when the device does not implement it or rejects the read — a missing optional
     * attribute is a normal answer, so a refused read is not an error here.
     */
    suspend fun readAttribute(
        endpoint: Int,
        cluster: Int,
        attribute: Int,
        timeout: MrpConfig = MrpConfig.PostArm,
    ): TlvNode? = read(listOf(AttributePath(endpoint, cluster, attribute)), timeout = timeout)
        .values.firstOrNull()?.data

    /**
     * Writes one attribute, used for `InterfaceEnabled` on devices that gate `ConnectNetwork` on it. No data-version
     * filter is sent (see [ImCodec.encodeWrite]); the device's `WriteResponse` is read and a status in it is thrown.
     * The response budget is the post-arm floor, as for reads.
     */
    suspend fun writeAttribute(
        endpoint: Int,
        cluster: Int,
        attribute: Int,
        timeout: MrpConfig = MrpConfig.PostArm,
        value: TlvWriter.(TlvTag) -> Unit,
    ) {
        val reply = channel.request(
            exchangeId = nextExchangeId(),
            protocolId = Protocol.INTERACTION_MODEL,
            opcode = InteractionOpcode.WRITE_REQUEST,
            payload = ImCodec.encodeWrite(endpoint, cluster, attribute, value),
            responseOpcodes = setOf(InteractionOpcode.WRITE_RESPONSE),
            timeout = timeout,
        )
        ImCodec.parseWriteResponse(reply)?.let { status ->
            if (status != ImStatus.SUCCESS) {
                throw ImRejectedException(status, "write of attribute 0x${attribute.toString(16)}")
            }
        }
    }

    /**
     * Reads every chunk of a chunked report; the device sets `moreChunkedMessages` while more follow. Refusals and
     * events accumulate across chunks the same way values do - a device is allowed to split either across messages.
     *
     * The device holds each following chunk until the chunk before it is answered: the reference's `ReadHandler`
     * sends a chunked `ReportData` expecting a response, moves to `AwaitingReportResponse`, and emits the next
     * chunk only from `OnStatusResponse` (`src/app/ReadHandler.cpp:330-345`, `:242-248`). Its response timer is
     * `kExpectedIMProcessingTime` - two seconds (`src/app/InteractionModelTimeout.h:27`) - after which the read is
     * abandoned with `TIMEOUT_OP TimeoutReportResponse`. So every chunk received while `moreChunkedMessages` is
     * true owes a Status Response (success) on the read's own exchange before the next one will arrive; this was
     * the wall behind the first emulator run's unreassembled multi-segment reads (2026-11-08).
     */
    private suspend fun readChunks(
        paths: List<AttributePath>,
        events: List<EventPath>,
        fabricFiltered: Boolean,
        timeout: MrpConfig,
    ): AttributeReports {
        val reply = channel.request(
            exchangeId = nextExchangeId(),
            protocolId = Protocol.INTERACTION_MODEL,
            opcode = InteractionOpcode.READ_REQUEST,
            payload = ImCodec.encodeRead(paths, events, fabricFiltered),
            // A read the device cannot serve at all is answered with a status for the whole exchange; the status is
            // an answer, and dropping it at the exchange layer would lose the only thing the device said.
            responseOpcodes = setOf(InteractionOpcode.REPORT_DATA, InteractionOpcode.STATUS_REPORT),
            timeout = timeout,
        )
        val first = parseReadReply(reply, paths, events)
        val values = ArrayList(first.values)
        val failures = ArrayList(first.failures)
        val reported = ArrayList(first.events)
        var eventsSent = first.eventsSent
        var more = reply.hasMoreChunks()
        var answerTo = reply
        while (more) {
            answerWithStatus(answerTo)
            var next: ReceivedMessage?
            do {
                next = channel.receive(timeout.responseTimeoutMs)
            } while (next != null && next.opcode == SecureChannelOpcode.STANDALONE_ACK)
            if (next == null ||
                (next.opcode != InteractionOpcode.REPORT_DATA && next.opcode != InteractionOpcode.STATUS_REPORT)
            ) {
                break
            }
            val parsed = parseReadReply(next, paths, events)
            values += parsed.values
            failures += parsed.failures
            reported += parsed.events
            eventsSent = eventsSent || parsed.eventsSent
            more = next.hasMoreChunks()
            answerTo = next
        }
        return AttributeReports(values, failures, reported, eventsSent)
    }

    /**
     * Answers one message of an ongoing exchange with a Status Response, the IM's "received, continue" (`0x01`).
     * It carries the answered message's counter in the exchange header's acknowledgement field, which settles the
     * reliability layer at the same time - the form §4.13.3 prefers, because the acknowledgement then costs no
     * extra frame; a Standalone Ack would also settle reliability but would leave the device's protocol layer
     * waiting for a Status Response. No acknowledgement is asked for in return, and none is needed over Bluetooth,
     * where the transport retransmits and the reference does not run MRP at all
     * (`SecureSession::AllowsMRP` is UDP-only, `src/transport/SecureSession.h:161`).
     */
    private suspend fun answerWithStatus(message: ReceivedMessage, status: Int = ImStatus.SUCCESS) {
        val payload = buildTlv {
            // `StatusReportIB`: an anonymous list of one acknowledgement, whose entry carries the `StatusIB`.
            anonymousList {
                list(0) {
                    putUIntWidth(TlvTags.context(0), status.toLong(), 1)
                }
            }
        }
        channel.onTraced?.invoke(
            ExchangeChannel.Trace(
                sent = true,
                protocolId = Protocol.INTERACTION_MODEL,
                opcode = InteractionOpcode.STATUS_REPORT,
                payload = payload,
            ),
        )
        channel.send(
            OutboundRequest(
                exchangeId = message.exchangeId,
                protocolId = Protocol.INTERACTION_MODEL,
                opcode = InteractionOpcode.STATUS_REPORT,
                payload = payload,
                needsAck = false,
                acksCounter = message.messageCounter,
                // The read's own exchange, which this side opened: the flag states who initiated it, and a device
                // told otherwise reads this answer as a new request from a stranger.
                isInitiator = true,
            ),
        )
    }

    /**
     * One reply to a read: a report, or the status that stood in for one. A whole-read refusal is spread over the
     * paths that were asked for, because that is the shape a caller can act on - "the device has no event store" is
     * a statement about every path in the request, and a caller asking about one event should not have to know how
     * many were sent.
     */
    private fun parseReadReply(
        message: ReceivedMessage,
        paths: List<AttributePath>,
        events: List<EventPath>,
    ): AttributeReports {
        message.imStatusOrNull()?.let { report ->
            // A zero status on a read is the exchange being acknowledged with nothing to send - an empty report, not
            // a refusal, and collapsing the two would tell a caller the device refused when it answered.
            if (report.status == ImStatus.SUCCESS) return AttributeReports(emptyList(), emptyList())
            return AttributeReports(
                values = emptyList(),
                failures = paths.map { AttributeFailure(it.endpoint, it.cluster, it.attribute, report.status) },
                events = events.map { EventReport.Refused(it.endpoint, it.cluster, it.event, report.status) },
                eventsSent = false,
            )
        }
        return ImCodec.parseReportData(message)
    }

    /** Exchange ids must not repeat inside a session; stepping keeps them monotonic and distinct. */
    private fun nextExchangeId(): Int {
        val id = nextExchangeId
        nextExchangeId = (nextExchangeId + MatterCrypto.random.nextInt(1, 0x400)) and 0x7FFF
        if (nextExchangeId == 0) nextExchangeId = 1
        return id
    }
}
