package app.matterble.protocol.testdev

import app.matterble.protocol.MatterException
import app.matterble.protocol.cluster.NetworkCommissioningStatus
import app.matterble.protocol.credentials.FabricMaterial
import app.matterble.protocol.credentials.MatterCertificates
import app.matterble.protocol.crypto.DerivedKeys
import app.matterble.protocol.crypto.EcDomain
import app.matterble.protocol.crypto.MatterCrypto
import app.matterble.protocol.crypto.MatterEcdsa
import app.matterble.protocol.crypto.Spake2p
import app.matterble.protocol.crypto.Spake2pVerifier
import app.matterble.protocol.leBytes
import app.matterble.protocol.msg.ExchangeFlags
import app.matterble.protocol.msg.ExchangeHeader
import app.matterble.protocol.msg.ImStatus
import app.matterble.protocol.msg.InteractionOpcode
import app.matterble.protocol.msg.Protocol
import app.matterble.protocol.msg.ReceivedMessage
import app.matterble.protocol.msg.SecureChannelOpcode
import app.matterble.protocol.msg.SecureSession
import app.matterble.protocol.msg.SecurityFlags
import app.matterble.protocol.msg.StatusReport
import app.matterble.protocol.msg.decodeMessage
import app.matterble.protocol.msg.decodePacketHeader
import app.matterble.protocol.msg.encodePacketHeader
import app.matterble.protocol.thread.ThreadOperationalDataset
import app.matterble.protocol.tlv.TlvNode
import app.matterble.protocol.tlv.TlvTag
import app.matterble.protocol.tlv.TlvTags
import app.matterble.protocol.tlv.TlvType
import app.matterble.protocol.tlv.TlvWriter
import app.matterble.protocol.tlv.buildTlv
import java.math.BigInteger

/** The PBKDF salt the simulated device publishes (the spec allows 16..32 bytes). */
val DEVICE_SALT: ByteArray = "Spake2p-KDF-matter://demo".toByteArray()

/**
 * A responder-side Matter commissioning device for end-to-end tests: it speaks the same message
 * shapes as the real BLE device this app targets - PASE responder (verifier), fail-safe timer,
 * regulatory configuration and the Wi-Fi branch of NetworkCommissioning - and it is a *commissionee* as well: it
 * serves OperationalCredentials (attestation, the NOCSR, NOCs, fabric reads, `RemoveFabric`), keeps a fabric table
 * whose pending entry is bound to an armed fail-safe, and answers a CASE handshake as the responder. It lives
 * entirely in this process behind an [InMemoryLink].
 *
 * Deliberately independent of the client-side `ImCodec`/`Pase`/`CaseCommissioner` helpers: requests are parsed and
 * responses built from raw TLV per the cluster tables and the SDK's `MessageDef` IB tag enums, and the responder's
 * CASE key schedule is re-derived in [CaseResponder] from the SDK source, so the tests exercise the client codecs
 * against an opposite implementation rather than a mirror.
 *
 * The repo's record layer hands undecryptable frames to no one, so every message exchanged before a handshake
 * closes - the handshake's responses, and the commissioner's Pake3 as well, which is authenticated by the SPAKE2+
 * verifier it carries rather than by encryption - travels unencrypted. Only once a handshake is confirmed is
 * traffic sealed with the derived keys.
 */
class SimulatedMatterDevice(
    val passcode: Int,
    val salt: ByteArray = DEVICE_SALT,
    val iterations: Int = 1000,
    /** Answers `ArmFailSafe` with a plain failure while still listing it as implemented, as the switch under
     * test does. */
    var refusesArmFailSafe: Boolean = false,
    /** Answers an `ArmFailSafe` that asks for immediate expiry (`ExpiryLengthSeconds = 0`) with a plain failure and
     * accepts every other arm: the device keeps this run's commissioning transaction open. */
    var refusesArmFailSafeOnExpire: Boolean = false,
    /** The `LocationCapability` (attribute 0x0003) this unit publishes: where it may be installed, in the numbering
     *  of `RegulatoryLocationType` - 0 indoor, 1 outdoor, 2 indoor-or-outdoor. It is not an advertisement the device
     *  tolerates; it is the ceiling on what `SetRegulatoryConfig` may say. Only 2 accepts any in-enum value, and any
     *  other capability is a fixed location that answers everything else with `VALUE_OUTSIDE_RANGE`
     *  (`GeneralCommissioningCluster.cpp:599-606`). The default is the `1` this fixture has always answered with, so
     *  the runs in this suite that ask for outdoor are unaffected and every other request now meets the rule. */
    var locationCapability: Int = LOCATION_OUTDOOR,
    /** Answers `SetRegulatoryConfig` with a plain interaction-model failure whatever the request said - the refusal
     *  of firmware that rejects the command, ahead of the value rules the device otherwise applies. */
    var refusesSetRegulatoryConfig: Boolean = false,
    /** Answers `CommissioningComplete` with the interaction model's `UNSUPPORTED_ACCESS`, which is how firmware
     *  that resolves the invoking session to a fabric answers a PASE session that never created one. */
    var refusesCommissioningCompleteAccess: Boolean = false,
    /** Requires the session carrying `CommissioningComplete` to be a CASE session. This is what the reference does,
     *  not a strict reading of it: the handler tests the session's type beside the fail-safe's fabric-index match
     *  (`GeneralCommissioningCluster.cpp:529-540`), and `AddNOC`'s adoption of a commissioning session into the new
     *  fabric (`OperationalCredentialsCluster.cpp:543-547`) changes that session's index and never its type
     *  (`SecureSession.h:227-237`). Off, the device models firmware lenient about the type: the session that carried
     *  `AddNOC` may commit on the fabric it installed. A fabric mismatch is answered the same either way. */
    var requiresCaseCommit: Boolean = true,
    /** Honours `failSafeExpiryLengthSeconds` by refusing a longer request, unlike the firmware on the bench unit. */
    var enforcesPublishedWindow: Boolean = false,
    /** Refuses every invocation with a standalone `INVALID_ACTION` status report whatever the request encoding, as
     * the bench unit did, so the app's report about that device can be pinned. */
    var refusesEveryInvoke: Boolean = false,
    /** Refuses Pake3 with `NO_SHARED_ROOT` whatever the verifier says. The one answer at that point of the
     * handshake a client can act on, so the app must not read it as success or as silence. */
    var failPaseOnMsg3: Boolean = false,
    /** Acknowledge the fabric-label invocation and answer it with nothing, as the bench unit did to a timed
     * invocation on the session that had just installed the fabric: the run's naming step has to survive silence. */
    var dropsLabelResponse: Boolean = false,
    /** Settles the fabric-label invocation with a Standalone Ack and no response - the shape the bench unit used
     * on 2026-11-07, where the device confirms the command and never sends the `NoCertResponse` it owes. The
     * acknowledgement carries no A bit, so the peer's exchange stays unacknowledged until it settles some other way. */
    var settlesLabelWithStandaloneAck: Boolean = false,
    /**
     * The size bound this firmware compares a certificate's DER against before it looks at the bytes. The handler in
     * this tree uses the 400 that the header advertises (`kMaxCHIPCertLength`, `CHIPCert.h:166`, compared at
     * `OperationalCredentialsCluster.cpp:466,758`), which the certificates this SDK's own writer emits — RCAC 484,
     * NOC 481 — therefore refuse; the data model's own ceiling is 600 (`kMaxDERCertLength`, `CHIPCert.h:182`), which
     * spec-shaped firmware enforces instead. The answer is `InvalidCommand` with no detail either way; which wall the
     * app hits is a property of the device, so a test picks it here rather than in the client. The default is the
     * ceiling the data model states, because a device enforcing the tighter one cannot finish a commissioning with
     * anyone's certificate, and the flows in this suite are about what happens after the credentials arrive.
     */
    var certificateSizeLimit: Int = MatterCertificates.MAX_CERTIFICATE_DER_BYTES,
) {
    data class ArmCall(val seconds: Int, val breadcrumb: Long)

    /** One accepted `SetRegulatoryConfig`. */
    data class Regulatory(val location: Int, val countryCode: String, val breadcrumb: Long)

    /** Where to push every outbound frame; wired to the in-memory link by the test. */
    var onSend: suspend (ByteArray) -> Unit = {}

    // ---- observations the tests assert on --------------------------------------------------------------------
    var receivedInitiatorRandom: ByteArray = ByteArray(0); private set
    private var initiatorSessionId: Int = -1
    var responderSessionId: Int = -1; private set
    var derivedKeys: DerivedKeys? = null; private set
    var paseEstablished = false; private set
    /** Whether the Pake3 this device received was sealed. It must not be: the keys it proves knowledge of are
     * the ones that would seal it, so the message travels unsecured and a sealed one arrives undecipherable. */
    var msg3WasSealed: Boolean? = null; private set
    val armFailSafeCalls = mutableListOf<ArmCall>()
    var regulatory: Regulatory? = null; private set
    var scanNetworksSeen = false; private set
    var wifiSsid: String? = null; private set
    var wifiCredentials: ByteArray? = null; private set
    var wifiBreadcrumb: Long = -1; private set
    /** The Thread operational dataset `AddOrUpdateThreadNetwork` staged, and the extended PAN ID this
     * device's driver names that network by - the identifier `ConnectNetwork` and `RemoveNetwork` carry
     * for a Thread network (`GenericNetworkCommissioningThreadDriver.cpp` matches on the extended PAN). */
    var threadStagedDataset: ByteArray? = null; private set
    var threadStagedNetworkId: ByteArray? = null; private set
    var threadBreadcrumb: Long = -1; private set
    /** The extended PAN ID this device reports itself connected to on Thread, set by a `ConnectNetwork`
     * whose id matches the staged dataset. */
    var threadConnectedNetworkId: ByteArray? = null; private set
    /** The last `RemoveNetwork` this device accepted on a Thread network - the rollback's evidence, in
     * the raw extended PAN ID the command carried. */
    var removedThreadNetworkId: ByteArray? = null; private set
    var connectedNetworkId: String? = null; private set
    /** The network configurations this device has staged since its fail-safe was armed. `AddOrUpdateWiFiNetwork`
     * puts one here, `RemoveNetwork` (§5.5.1) takes one away, and an expiry takes the whole list back. */
    val stagedNetworkIds = mutableListOf<String>()
    /** The last `RemoveNetwork` this device accepted - the rollback §5.5.1 asks for after a failed attempt. */
    var removedNetworkId: String? = null; private set
    var commissioningComplete = false; private set
    /** Set by `OpenBasicCommissioningWindow`: the seconds the commissioner asked the device to stay commissionable. */
    var commissioningWindowSeconds: Int? = null; private set
    /** `WindowStatus` as reported: 0 closed, 1 enhanced, 2 basic. Set by the command that opens one, or by a
     * scenario that wants a device whose attribute disagrees with what it answered a command with. */
    var windowStatus = 0
    /** Set by the enhanced `OpenCommissioningWindow`: the verifier, discriminator and PBKDF parameters stored. */
    var windowVerifier: ByteArray? = null; private set
    var windowDiscriminator: Int? = null; private set
    var windowIterations: Int? = null; private set
    var windowSalt: ByteArray? = null; private set
    /**
     * Whether this device publishes `WindowStatus` at all. The bench unit answered a post-commit read of the window
     * cluster with *no value* for that attribute on 2026-11-09 at 23:14, while answering `AdminFabricIndex` and
     * `AdminVendorId` with zeroes (`REVIEW-FINDINGS.md` §16's restatement of F-36) - and the same unit had answered
     * the identical read with a decisive `WindowStatus = 0` 41 minutes earlier. Both answers refuse an open the
     * device has just accepted, and they are different readings of different attributes, which is the distinction
     * this knob exists to make testable: it publishes the two `who` attributes and withholds the `whether` one.
     * `AdminFabricIndex` and `AdminVendorId` are answered only while this is false, which keeps every scenario that
     * never sets it reading them as an unsupported attribute exactly as before.
     */
    var publishesWindowStatus: Boolean = true
    /** The fabric the open that stands came from, as `AdminFabricIndex` answers it; 0 with no window, per the
     * cluster's own value for "no fabric has a window open" - an answer, and not the same answer as silence. */
    private var windowOpeningFabricIndex = 0
    /** The vendor that open announced, as `AdminVendorId` answers it. 0 with no window, as the bench unit answered. */
    private var windowOpeningVendorId = 0

    /** Every command the commissioner invoked, as (cluster, command), in the order it arrived. */
    val invokedCommands = mutableListOf<Pair<Int, Int>>()
    /**
     * Firmware from before the release that inverted this guard. The released server wants the fail-safe *fully
     * disarmed* before either window command (`AdministratorCommissioningLogic.cpp:53`, `:94`); the bench unit
     * wants one armed **by the fabric that invokes** and answers the interaction model's `FAILSAFE_REQUIRED` when
     * none is, which is the rule its predecessor of that file enforced. The two cannot hold at once, so a scenario
     * picks which generation it is.
     */
    var windowOpenRequiresArmedFailSafe = false

    /**
     * Whether `CommissioningComplete` ends the commissioning transaction it just committed. The reference disarms
     * only on the success path, and only after every check ahead of it (`GeneralCommissioningCluster.cpp:555-566`),
     * so a device can be asked for the next thing while it still holds the committed run's context - which is the
     * state the bench unit was in when it refused the window as Busy. Off, this device answers the completion and
     * keeps the context armed, which is the same thing seen from the outside.
     */
    var disarmFailSafeOnCompletion = true
    /** Firmware with no GeneralDiagnostics cluster: the descriptor omits it and the address read is refused, so
     * the commissioner cannot ask the device where it is. */
    var servesNetworkInterfaces = true

    /**
     * Stops answering the `Descriptor.ServerList` read once this device has joined its network, while every other
     * exchange - the address read among them - still gets its answer. The rig the "install has no transport left"
     * failure is pinned with: the commissioning link goes silent for the one read the run puts to it to test whether
     * the link is still there, which is exactly what a device that tore its Bluetooth role down with the
     * association leaves behind.
     */
    var dropServerListReadsAfterJoin = false

    /**
     * Whether the interface list is delivered as a chunked report: the first `ReportData` carries one interface and
     * the `MoreChunkedMessages` flag, and the device holds the rest of the list until the read's own exchange brings
     * a Status Response - the state a firmware is in when the list does not fit one message (§10.6.1.4,
     * `ReadHandler.cpp:330-345`). A commissioner that never answers leaves the read hanging.
     */
    var servesNetworkInterfacesChunked = false

    /** Status Responses this device has received on the interaction model: one per chunk the peer acknowledged. */
    var statusResponsesReceived = 0

    /** The second half of a chunked interface report, held until the status arrives. */
    private var pendingChunkedReport: ByteArray? = null
    /** The address the device reports for itself. Firmware decides what goes here, so scenarios can. */
    var reportedIpv4 = "192.168.5.44"
    /**
     * Further addresses this device enumerates ahead of [reportedIpv4] — the shape a host sharing its container bridges
     * answers `NetworkInterfaces` with. The device is honest about all of them; which one a remote commissioner can
     * route to is a different question, and the order the answer came in is not the answer to it.
     */
    var enumeratedIpv4s: List<String> = emptyList()

    /** Length of the octet string this device puts in an address array. The ZCL data model still carries a legacy
     * eight-byte length for the address arrays, so firmware that honours it reports an element no family claims. */
    var ipv4ElementLength = 4
    /**
     * Which enhanced window opens this device accepts and then fails to open, answering no error. Models the bench
     * unit measured on 2026-11-09, where the verifier built on the device's own announced PBKDF parameters was the
     * offer that disappeared. Counts the declines in [declinedWindowOpens] so a test can tell a device that was
     * asked once from one that was asked twice and only opened for the second offer.
     */
    var declinesWindowOpen: WindowDecline = WindowDecline.NONE

    /** How many enhanced opens this device accepted and left unopened. See [declinesWindowOpen]. */
    var declinedWindowOpens: Int = 0; private set

    /** The shapes of "accepted, no window" this device can take. */
    enum class WindowDecline {
        /** Behaves as the reference implementation: an accepted open is an open window. */
        NONE,

        /** Declines an offer whose iterations and salt are the ones this device announced for its own passcode. */
        ANNOUNCED_PARAMETERS,

        /** Accepts every offer and opens nothing, whatever it was given. */
        EVERYTHING,
    }

    /**
     * Ignores the network scan this many times before answering it. A switch whose radio is still scanning stays
     * silent for seconds, and the commissioner has to still be waiting when the answer finally arrives.
     */
    var scanIgnoredCopies = 0
    /**
     * Answers this many timed invokes with `TIMED_REQUEST_MISMATCH` (0xC9) before accepting one - what a device says
     * when the command it is handed arrives after the window opened for it has closed (§8.8.3). A commissioner that
     * only resends the command collects the same refusal again, which is what the bench recorded over two attempts;
     * the window has to be reopened first, and the count of `Timed_Request` messages this device goes on to receive
     * is what separates the two behaviours.
     */
    var timedMismatchReplies = 0
    /** Set when a fail-safe expiry - forced or elapsed - threw away the network configuration this device had been
     * told to stage. §11.10.7.2.2 step 4 hands that configuration back either way. */
    var revertedStagedNetwork = false; private set
    /** Monotonic clock in milliseconds. Every timer this device owns reads it, so nothing here ever sleeps: a test
     * moves time with [advanceTime] and the device reacts at that instant. */
    var nowMillis: Long = 0L; private set
    /** The fail-safe context's deadline on [nowMillis], or null when no commissioning transaction is open. */
    private var failSafeDeadlineMillis: Long? = null
    /** Whether a fail-safe context is open right now. A deadline that has passed is an expired context rather than
     * an armed one, and the commands that need the context know which of the two they are looking at. */
    val failSafeArmed: Boolean get() = failSafeDeadlineMillis?.let { it > nowMillis } == true

    /** Which fabric owns the armed transaction, null when none is armed: what a re-arm has to move. */
    val failSafeOwningFabric: Int? get() = if (failSafeArmed) failSafeFabricIndex else null

    /** Whether the device is announcing itself as commissionable. Establishing a PASE session stops that
     * announcement (`CommissioningWindowManager::OnSessionEstablished`); a fail-safe expiry restarts it, because
     * `kFailSafeTimerExpired` runs `HandleFailedAttempt`, which calls `AdvertiseAndListenForPASE` while fewer than
     * 20 attempts have been burned. */
    var advertising = true; private set
    /** True while the device is both announcing and in commissioning mode: what a commissioner's browse sees. */
    val advertisingInCommissioningMode: Boolean get() = advertising && windowStatus != 0

    /**
     * Moves the device's clock on, which is how a test makes the device's own timers fire - MRP retransmission
     * budgets, the scan window, the fail-safe. Crossing an armed fail-safe's deadline is the expiry event itself.
     */
    fun advanceTime(millis: Long) {
        nowMillis += millis
        expireFailSafeIfDue()
    }

    /**
     * Runs the clock to the end of an armed fail-safe. Expiry is the device's own trigger for going back to
     * commissioning advertisement: the timer posts the expiry event, the open PASE session is evicted, and
     * `HandleFailedAttempt` starts listening for commissioning connections again. Nothing is armed, then nothing
     * fires - an un-armed device has no timer to lapse.
     */
    fun lapseFailSafe() {
        expireFailSafeIfDue()
        val deadline = failSafeDeadlineMillis ?: return
        advanceTime(deadline - nowMillis + 1)
    }

    private fun expireFailSafeIfDue() {
        if (failSafeDeadlineMillis?.let { it <= nowMillis } == true) expireFailSafe()
    }

    /**
     * §11.10.7.2.2, the steps this fixture can show: the context goes, and everything staged inside it goes with it
     * — the network configuration, whether or not the association inside it succeeded, and the fabric `AddNOC`
     * staged but nobody committed (`OperationalCredentialsCluster::FailSafeCleanup`,
     * `OperationalCredentialsCluster.cpp:1135-1180`) — and the commissioning advertisement comes back up.
     * A timer that ran out and a commissioner that asked for the transaction to end here run the same steps.
     */
    private fun expireFailSafe() {
        failSafeDeadlineMillis = null
        if (stagedNetworkIds.isNotEmpty()) {
            revertedStagedNetwork = true
            stagedNetworkIds.clear()
            wifiSsid = null
            wifiCredentials = null
        }
        if (threadStagedNetworkId != null) {
            revertedStagedNetwork = true
            threadStagedNetworkId = null
            threadStagedDataset = null
            threadConnectedNetworkId = null
        }
        revertPendingFabricData()
        breadcrumb = 0
        advertising = true
    }

    /** Ends an open commissioning transaction without reverting anything: what `CommissioningComplete` does. */
    private fun disarmFailSafe() {
        failSafeDeadlineMillis = null
        failSafeFabricIndex = NO_FABRIC
        failSafeOwningSessionId = null
        addTrustedRootInvoked = false
        addNocInvoked = false
    }
    var interfaceEnabledWrite: Boolean? = null; private set
    val receivedOpcodes = mutableListOf<Int>()

    /**
     * Session id and message counter of everything that arrived, as a pair per request. MRP retransmissions repeat
     * the counter of the original, so a repeated entry here is direct evidence that the commissioner resent a request
     * the device had already accepted - which no opcode-level assertion can show when two different commands share an
     * opcode. The session half is not decoration: counters belong to a session's key, not to the device, so a run
     * that opens a second session - a hand-off asking for its own session behind the commit, as F-36 requires - can
     * legally arrive at a counter value another session already used.
     */
    val receivedCounters = mutableListOf<Pair<Int, Long>>()

    /** Advertised by `ScanNetworks` as (SSID, security bitmap, RSSI dBm). */
    private val scanResults: List<Triple<String, Int, Int>> = listOf(Triple("NeighborAP", 4, -55))
    /**
     * Answers the next this-many network commands with `NetworkingStatus::Busy` before accepting them, the way real
     * firmware does while it still holds an asynchronous command: the cluster refuses everything until a scan or an
     * association it was told to run has finished.
     */
    var busyReplies: Int = 0

    /** Status the device reports for `ConnectNetwork`; tests flip this to simulate a failed join. */
    var connectStatus: Int = 0
    /**
     * Whether a refused `ConnectNetwork` still performs the association behind the refusal. This is the supplicant
     * that answers the command inside its window and joins after it: the unit under test refused the command at +5 s
     * and completed the association at +17 s, and a commissioner that reads the refusal as the verdict loses a join
     * that happened.
     */
    var joinRefusedButCompletes: Boolean = false
    /** `LastConnectErrorValue` (0x0007) written beside a refused join: a driver passthrough with no numbering
     * (§11.9.6.7), so a test names the number its own driver class would write. Null leaves the attribute absent,
     * which is the answer of firmware that carries no reason at all. */
    var lastConnectErrorValue: Long? = null
    /**
     * What the `Networks` attribute claims this device is connected to, whatever its driver did: the shape of a
     * device whose reported state disagrees with the join command it just accepted, which is what a mistyped SSID
     * against an already-associated device produces. Null derives the answer from this device's own state.
     */
    var reportsConnectedAs: String? = null
    /** `LastNetworkingStatus` once a join has been refused, and the network that refusal belongs to. Both stay
     * absent until an attempt has actually failed, as the cluster keeps them (`NetworkCommissioningCluster.cpp:284-302`
     * writes the status and the driver's reason into exactly these attributes). */
    var lastNetworkingStatus: Int? = null; private set
    /** `LastNetworkID` as the device writes it: the raw identifier bytes - the SSID for Wi-Fi, the
     * extended PAN ID for Thread - not a rendering of them. */
    var lastNetworkId: ByteArray? = null; private set
    /** Status the device reports for `RemoveNetwork`. A device that will not give the entry up answers the cluster's
     * own status and keeps what the last attempt staged. */
    var removeStatus: Int = 0
    /** `ScanMaxTimeSeconds` (§11.9.6.3): the seconds this device claims a scan needs. Zero publishes no attribute at
     * all, which is a legal answer and leaves the wait with whoever asked. */
    var advertisedScanSeconds: Int = 5
    /** `ConnectMaxTimeSeconds` (§11.9.6.4), the same claim for an association; this firmware does not make one. */
    var advertisedConnectSeconds: Int = 0
    /**
     * What `InterfaceEnabled` reads back. Firmware that ships with its radio off answers false, and the enabling write
     * is then the first state change a commissioning run makes - which is why [handleWrite] refuses that write the
     * same way this device refuses the network commands when no transaction is open (§11.9.7.1).
     */
    var interfaceEnabled: Boolean = true
    /** Publishes the two fail-safe numbers inside `BasicCommissioningInfo`. Firmware that implements the attribute
     * without knowing its own limits leaves them out, and a commissioner then falls back to §11.10.7.2's default. */
    var publishesFailSafeLimits: Boolean = true
    /**
     * The device's terms-and-conditions state, served as the five read-only attributes of GeneralCommissioning
     * (`TCAcceptedVersion` 5, `TCMinRequiredVersion` 6, `TCAcknowledgements` 7, `TCAcknowledgementsRequired` 8,
     * `TCUpdateDeadline` 9). Nulls are the attribute being absent, which is what a device carrying no terms answers,
     * and is the common case: the whole feature is optional. [termsUpdateDeadline] counts Matter-epoch seconds.
     */
    var termsAcceptedVersion: Int? = null
    var termsMinRequiredVersion: Int? = null
    var termsRequired: Boolean = false
    var termsUpdateDeadline: Long? = null

    /** What the last `SetTCAcknowledgements` carried: the version echoed and the user-response bitfield. */
    var termsAcknowledgement: Pair<Int, Int>? = null; private set

    /**
     * Whether the commit is gated on the terms having been acknowledged - the behaviour a device with
     * `CHIP_CONFIG_TERMS_AND_CONDITIONS_REQUIRED` compiled in has
     * (`GeneralCommissioningCluster.cpp:474-512`). Off, the commit ignores the terms state, which is the shape most
     * firmware ships and the reason a run that skips the step usually never notices.
     */
    var gatesCommitOnTerms: Boolean = true

    /**
     * Answers a `SetTCAcknowledgements` invoke as an unknown command while still serving the attributes: the shape of
     * firmware from the generation that made the acknowledgement a writable attribute, which has the state and not
     * the verb.
     */
    var termsRefuseAcknowledgement: Boolean = false

    /**
     * What this device's Time zone and Daylight Saving cluster holds. [utcTime] is the write the clock step made, in
     * Matter-epoch microseconds, and is what an end-to-end run is checked against: a device with no clock of its own
     * is the case the step exists for, and a run that wrote a Unix time would be 31 years adrift.
     */
    var utcTime: Long? = null


    /**
     * Whether this firmware carries an event store. Firmware built without one does not answer an event read with an
     * empty list: the read handler rejects the whole exchange, and a rejected read is answered `InvalidAction`
     * (`ReadHandler.cpp:203-212`). Off puts the device in that shape; on, it answers reads from its own event log.
     */
    var hasEventStore: Boolean = true

    /**
     * One event this device has logged. [fabricIndex] is the fabric the event was recorded *for*, which the device
     * uses to decide who may see it - and it is not a field of the report that goes out: the reference keeps it as an
     * internal marker on the stored event and says so in as many words (`EventManagement.cpp:323-326`, "would not go
     * on the wire"). A null is an event nobody's fabric: `StartUp`, say, which every session may read.
     */
    data class LoggedEvent(
        val endpoint: Int,
        val cluster: Int,
        val event: Int,
        val number: Long,
        val epochMillis: Long,
        val fabricIndex: Int?,
        val fields: (TlvWriter, TlvTag) -> Unit = { _, _ -> },
    )

    private val eventLog = mutableListOf<LoggedEvent>()
    private var nextEventNumber = 0L

    /** Records an event, the way a cluster's `LogEvent` would; returns what was recorded. */
    fun logEvent(
        endpoint: Int,
        cluster: Int,
        event: Int,
        fabricIndex: Int? = null,
        epochMillis: Long = System.currentTimeMillis(),
        fields: (TlvWriter, TlvTag) -> Unit = { _, _ -> },
    ): LoggedEvent = LoggedEvent(endpoint, cluster, event, ++nextEventNumber, epochMillis, fabricIndex, fields).also {
        eventLog += it
    }

    // ---- commissionee: attestation, the NOCSR, the fabric table, CASE ------------------------------------------

    /** The device-attestation identity this unit was manufactured with: the DAC key signs its `AttestationResponse`
     * and `CSRResponse`, and the certificates are what `CertificateChainRequest` returns. A fixture always mints its
     * own - no test has ever wanted a device built from somebody else's attestation. */
    val attestation: DeviceAttestationIdentity = DeviceAttestationIdentity.mint()

    /**
     * The identity this device asks for in its NOCSR. A device cannot know the ids a commissioner intends to hand
     * it, so firmware either asks for a placeholder — the `OU=` name `chip-cert gen-csr` writes when given no ids —
     * or for the ids it was configured to expect. This fixture asks for whatever it is told and refuses a NOC minted
     * over different ones, which is the check that stops one commissioner's certificate binding another's fabric.
     * Null leaves the request naming Matter's undefined ids.
     */
    var requestedIdentity: OperationalIdentity? = null

    /** The node and fabric ids a NOCSR asks to be issued under. */
    data class OperationalIdentity(val fabricId: Long, val nodeId: Long)

    /**
     * One fabric this device carries: the chain it was given, the identity that chain names, the group key CASE
     * handshakes are matched with, and the operational key pair whose public half is in the certificate.
     */
    class Fabric(
        val fabricIndex: Int,
        val rootCertificate: ByteArray,
        val operationalCertificate: ByteArray,
        val operationalPublicKey: ByteArray,
        internal val operationalPrivateKey: BigInteger,
        val vendorId: Int,
        val fabricId: Long,
        val nodeId: Long,
        val adminNodeId: Long,
        val identityProtectionKey: ByteArray,
        var label: String,
        /**
         * False while the entry is pending: it is counted, it answers `Fabrics` reads and it is matched against CASE
         * destination identifiers — `FabricTable`'s own iterator reports pending slots too, which is how a
         * commissioner can open a CASE session on a fabric it has not committed yet — but a fail-safe expiry takes it
         * back away (§11.10.7.2.2, `OperationalCredentialsCluster::FailSafeCleanup`).
         */
        var committed: Boolean,
    ) {
        /**
         * The root's public key in the 65-byte uncompressed form: what the CASE destination identifier is computed
         * over (`CASEDestinationId.cpp:34` asks for `kP256_PublicKey_Length`, which includes the point's tag byte),
         * and what the `Fabrics` attribute carries. The compressed fabric id below is the exception: that KDF wants
         * the raw point.
         */
        val rootPublicKey: ByteArray get() = MatterCertificates.parseAuto(rootCertificate).publicKey

        /** The fabric id this entry resolves to for a CASE caller, compressed over the root's *raw* public key. */
        val compressedFabricId: Long get() = CaseResponder.compressedFabricId(rootCertificateParsed.rawPublicKey, fabricId)

        private val rootCertificateParsed get() = MatterCertificates.parseAuto(rootCertificate)
    }

    /** Fabric slots in slot order, pending entries included, as the SDK's fabric-table iteration reports them. */
    val fabrics: List<Fabric> get() = fabricSlots.toList()

    /** `CommissionedFabrics` (0x0003): slots in use, which this SDK tree counts pending entries into. */
    val commissionedFabrics: Int get() = fabricSlots.size

    /** `TrustedRootCertificates` (0x0004): every root installed, including one staged by an open transaction. */
    val trustedRootCertificates: List<ByteArray>
        get() = fabricSlots.map { it.rootCertificate } + listOfNotNull(pendingRootCertificate)

    private val fabricSlots = mutableListOf<Fabric>()
    private var pendingRootCertificate: ByteArray? = null
    private var pendingRequest: PendingCertificationRequest? = null

    /**
     * One key set this device holds because a `KeySetWrite` installed it: the fabric the invocation arrived on, the
     * id it was stored under, the policy the struct carried, and the epoch keys it named. This is what stands in
     * for the reference's group data provider — the written struct lands in the table keyed by the accessing fabric
     * index and nothing else (`SetKeySet(fabric->GetFabricIndex(), ...)`, `GroupKeyManagementCluster.cpp:466`), and
     * `KeySetReadAllIndices` reports the ids out of that same table (`IterateKeySets(fabricIndex)`,
     * `GroupKeyManagementCluster.cpp:578-585`). §12.5.3.1 reserves key set id 0 for a fabric's identity protection
     * key; this device, like the reference, keeps that slot as an ordinary row.
     */
    data class KeySet(val fabricIndex: Int, val keySetId: Long, val securityPolicy: Int, val epochKeys: List<ByteArray>)

    /** The key-set table's contents, in the order writes landed them. */
    val keySets: List<KeySet> get() = keySetTable.toList()

    private val keySetTable = mutableListOf<KeySet>()

    /** What `CSRRequest` staged: a key pair the device generated and keeps, and the request signed with it. */
    data class PendingCertificationRequest(
        val nocsrElements: ByteArray,
        val csrDer: ByteArray,
        val operationalPrivateKey: BigInteger,
        val operationalPublicKey: ByteArray,
        val requestedIdentity: OperationalIdentity,
        /** Set by `CSRRequest` when the key is being staged for an `UpdateNOC`; `AddNOC` refuses such a key. */
        val forUpdateNoc: Boolean,
    )

    /** The certification request `CSRRequest` created and `AddNOC` has not consumed, if any. */
    val pendingCertificationRequest: PendingCertificationRequest? get() = pendingRequest

    // The fail-safe context is more than the deadline above: it records whose transaction it is, and which steps it
    // has already seen. Those are what the operational-credentials handlers consult (`IsFailSafeArmed(fabric)`,
    // `AddTrustedRootCertHasBeenInvoked`, `NocCommandHasBeenInvoked`), and the fabric index is the number
    // `CommissioningComplete` has to be able to match.
    /** Fabric the armed context belongs to: the invoker's, or 0 when a PASE session armed it. */
    private var failSafeFabricIndex: Int = NO_FABRIC
    /** The session that armed the context; the specification binds the context to it, so its loss ends the context. */
    private var failSafeOwningSessionId: Int? = null
    private var addTrustedRootInvoked = false
    private var addNocInvoked = false
    /** The session whose transaction staged the root. §11.10.7.6 keeps this state in the fail-safe context, which the reference ties to the session that armed it, so a root staged by another transaction is not staged for this one. */
    private var rootInstalledOnSessionId: Int? = null
    /** `Breadcrumb`, the value the commissioner last handed over and the reason a refused step is diagnosable. */
    var breadcrumb: Long = 0L; private set
    /** Set when a fail-safe expiry threw away a fabric that `AddNOC` had staged but nobody committed. */
    var revertedPendingFabric = false; private set

    // CASE responder state: one handshake at a time, as the SDK keeps one `CASESession` per exchange.
    private var caseHandshake: CaseHandshake? = null
    private var caseSessionCounter = CaseResponder.RESPONDER_SESSION_ID
    /** One number per pairing, as `Session::Alloc` hands out; keyed by the initiator's id so a retransmitted request keeps the session already opened for it rather than splitting into a second one. */
    private val paseResponderSessionIds = mutableMapOf<Int, Int>()
    /** Whether a CASE session stands right now; its keys are in the session table. */
    var caseEstablished = false; private set
    /** The node id the peer's NOC named, which is what the CASE session announces as its source node. */
    var casePeerNodeId: Long? = null; private set
    /** The keys this device derived; the loopback test compares them against the initiator's, byte for byte. */
    var caseSessionKeys: CaseResponder.SessionKeys? = null; private set
    /** Protocol code of the last CASE refusal this device sent, or null when the last handshake did not refuse. */
    var lastCaseRefusal: Int? = null; private set
    /** Destination identifiers this device tried to match, in the order it computed them. */
    val caseDestinationAttempts = mutableListOf<ByteArray>()
    /** How many `Sigma1` frames reached this device, including ones refused before any fabric was looked up. */
    var caseHandshakesReceived = 0
        private set
    /**
     * Refuses the operational handshake with `NoSharedRoots` while the fabric stays pending - the answer
     * `TEST-DEVICE.md` records the bench unit giving a CASE session opened against a fabric it had installed and not
     * yet committed. The session machinery answers and the session never forms, which is the shape a caller has to
     * diagnose from the device's own tables rather than from the refusal's protocol code. Once a fabric is committed
     * the offer stands and the handshake is answered normally, as README §"Stage A" records; this is what lets a run
     * that committed on the adopting session still build its hand-off CASE afterwards.
     */
    var refusesCaseHandshake: Boolean = false

    /**
     * Firmware whose operational handshake works only while the device holds nothing - the shape the vendor unit
     * showed on 2026-11-09, where the commit went out over the commissioning session and no session could be built
     * afterwards for the hand-off to travel on. Refusing after the commit as well as before it is what separates a
     * device that cannot be reached *yet* from one that cannot be reached *anymore*: the first has a stage left to
     * run, the second has only the reopen.
     */
    var refusesCaseHandshakeAfterCommit: Boolean = false


    /**
     * Models firmware that derives the CASE destination identifier over the same values in a different arrangement:
     * the function is asked what digest this device would match a `Sigma1` against, and the answer replaces the spec's
     * derivation (`CaseResponder.destinationId`). A commissioning run that probes alternative derivations is only testable against a
     * device that diverges in exactly one input, and this is the knob that says which one it reads differently - the
     * same divergence a real unit shows by answering one variant and refusing the rest.
     */
    var caseDestinationIdDerivation: ((CaseResponder.Sigma1, CaseResponder.FabricCandidate) -> ByteArray)? = null

    /**
     * The bench unit's deviation: it accepts `AddNOC` with its `IPKValue`, carries those bytes in the fabric record,
     * and answers every following CASE handshake as having no shared trust root (measured 2026-11-07 at 13:31,
     * 13:39 and 13:44, on three consecutively minted fabrics) — the destination identifier is looked up against a
     * group-key table the `AddNOC` never wrote to (`CASESession.cpp:934-1000`). With this on, that lookup consults
     * only key sets installed by `KeySetWrite`: until such a write lands, the fabric's slot holds no key this device
     * can compute with, and a fabric with no key is simply never consulted.
     */
    var ignoresAddNocIpk: Boolean = false

    /** One in-flight CASE handshake: enough to answer Sigma3 and to install nothing until it verifies. */
    private class CaseHandshake(
        val fabricIndex: Int,
        val fabricId: Long,
        val identityProtectionKey: ByteArray,
        val responderRandom: ByteArray,
        val responderSessionId: Int,
        val initiatorSessionId: Int,
        val ephemeralPrivateKey: BigInteger,
        val ephemeralPublicKey: ByteArray,
        val sharedSecret: ByteArray,
        val sigma1Payload: ByteArray,
        val sigma2Payload: ByteArray,
    )

    /**
     * Evicts one session, which is what a dropped transport does to a device. The specification binds a fail-safe
     * context to the session that armed it (§11.10.7.2.2), so losing that session is an expiry rather than silence:
     * the staged network configuration and the staged fabric both go back.
     *
     * @return whether the eviction also destroyed an armed fail-safe context.
     */
    fun abandonSession(localSessionId: Int): Boolean {
        val gone = sessions.removeAll { it.keys.localSessionId == localSessionId }
        if (gone && failSafeArmed && failSafeOwningSessionId == localSessionId) {
            expireFailSafe()
            return true
        }
        return false
    }

    /** The local session ids this device currently holds, in the order they were established. */
    val sessionIds: List<Int> get() = sessions.map { it.keys.localSessionId }

    /** The fabric a session resolves to: its own for CASE, the one `AddNOC` handed it for an adopted PASE, else 0. */
    fun fabricIndexOf(localSessionId: Int): Int = sessionFor(localSessionId)?.fabricIndex ?: NO_FABRIC

    /** One session this device holds, with the two answers the cluster layer needs beyond its keys. */
    private class SessionSlot(
        val keys: SecureSession,
        /** Only a session opened on a certificate may commit: `CommissioningComplete` asks for nothing else. */
        val case: Boolean,
        var fabricIndex: Int,
    )

    private val sessions = mutableListOf<SessionSlot>()

    /** Adds or replaces the slot for one local session id; a PASE session is reinstalled with its real keys. */
    private fun installSession(keys: SecureSession, case: Boolean, fabricIndex: Int) {
        sessions.removeAll { it.keys.localSessionId == keys.localSessionId }
        sessions += SessionSlot(keys, case, fabricIndex)
    }

    private fun sessionFor(sessionId: Int): SessionSlot? = sessions.firstOrNull { it.keys.localSessionId == sessionId }

    /** The fabric the request in flight arrived on: 0 for an unsecured frame, or for a session with no fabric. */
    private var invokingFabricIndex: Int = NO_FABRIC

    /** True when the session the request in flight arrived on is a CASE session. */
    private var invokingSessionIsCase = false

    /** The id of the session the request in flight arrived on, so a step can unbind a context it owns. */
    private var invokingSessionId: Int? = null

    /** The fabric in slot [fabricIndex], pending or committed. */
    fun fabricAt(fabricIndex: Int): Fabric? = fabricSlots.firstOrNull { it.fabricIndex == fabricIndex }

    /** True while this device has an operational identity to advertise: a committed fabric and a closed window. */
    val operational: Boolean get() = commissioningComplete && fabricSlots.any { it.committed }

    /** The next free slot; fabric indices are 1..[MAX_FABRICS], and 0 names "no fabric". No run in this suite fills
     * the table, so the device never has to answer `TableFull` and never does. */
    private fun allocateFabricIndex(): Int = (1..MAX_FABRICS).first { used ->
        fabricSlots.none { it.fabricIndex == used }
    }

    /** Any fabric with this compressed id — `AddNOC` refuses on the fabric, not on the slot. */
    private fun fabricWithCompressedId(compressedFabricId: Long): Fabric? =
        fabricSlots.firstOrNull { it.compressedFabricId == compressedFabricId }

    /** The newest `notBefore` this device has accepted but not committed; null until an `AddNOC` supplies one. */
    var pendingLastKnownGoodTimeSeconds: Long? = null; private set
    /** The time this device believes it is, as committed by the last `CommissioningComplete` — its own clock is not
     * consulted anywhere else, because a commissionee with no time source has no reason to trust one. */
    var lastKnownGoodTimeSeconds: Long? = null; private set

    /**
     * Throws away everything an open transaction staged: the root, the pending certification request, and any fabric
     * `AddNOC` created that nobody committed. §11.10.7.2.2 asks for that list, and the operational-credentials
     * cluster's expiry hook (`OperationalCredentialsCluster.cpp:1135-1180`) walks it in the same order.
     */
    private fun revertPendingFabricData() {
        val abandoned = fabricSlots.filterNot { it.committed }.map { it.fabricIndex }
        if (abandoned.isNotEmpty()) revertedPendingFabric = true
        fabricSlots.removeAll { !it.committed }
        // Key sets a reverted transaction installed on the abandoned fabric go back with it: state is not kept for
        // a fabric the fabric table has forgotten, and the reference's removal path discards the keys the same way
        // (`RemoveGroupKeys(fabric_index)`, `GroupKeyManagementCluster.cpp:190`).
        keySetTable.removeAll { it.fabricIndex in abandoned }
        pendingRootCertificate = null
        rootInstalledOnSessionId = null
        pendingRequest = null
        addTrustedRootInvoked = false
        addNocInvoked = false
        failSafeFabricIndex = NO_FABRIC
        failSafeOwningSessionId = null
        // A transaction that goes back takes its pending time with it (`RevertPendingLastKnownGoodChipEpochTime`,
        // `FabricTable.cpp:2101`): the device keeps the time it had before the commissioner started.
        pendingLastKnownGoodTimeSeconds = null
    }

    /** Commits a staged fabric and the root it chains to; false when the transaction never got that far. */
    private fun commitPendingFabric(): Boolean {
        val staged = fabricSlots.filterNot { it.committed }
        if (staged.isEmpty()) {
            pendingRootCertificate = null
            return false
        }
        staged.forEach { it.committed = true }
        pendingRequest = null
        // Committing the fabric commits the time its certificate claims to start (`CommitPendingLastKnownGoodChipEpochTime`,
        // `FabricTable.cpp:2037`). From here on that is the moment this device believes it is, and CASE validates the
        // certificates it is shown against it rather than against a clock it may not have.
        pendingLastKnownGoodTimeSeconds?.let { lastKnownGoodTimeSeconds = it }
        pendingLastKnownGoodTimeSeconds = null
        return true
    }

    /**
     * `NOCResponse`, the answer `AddNOC`, `UpdateFabricLabel` and `RemoveFabric` give. The fabric index appears only
     * on success: on a refusal there is no fabric to name, and the field is optional on the wire
     * (`SendNOCResponse`, `OperationalCredentialsCluster.cpp:179-197`).
     */
    private fun nocResponse(status: Int, fabricIndex: Int?, debugText: String? = ""): TlvWriter.() -> Unit = {
        putUIntWidth(TlvTags.context(0), status.toLong(), 1)
        if (status == NODE_CERT_OK && fabricIndex != null) {
            putUIntWidth(TlvTags.context(2), fabricIndex.toLong(), 1)
        }
        debugText?.let { putUtf8(TlvTags.context(1), it) }
    }

    /**
     * Validates a minted NOC against the root this device holds: the authority key identifier has to chain, the
     * signature has to verify, and the fabric id has to agree with the root's (`FabricTable::VerifyCredentials`,
     * `FabricTable.cpp:401-470`). A one-tier chain: `AddNOC`'s optional intermediate is still read and still
     * measured against the size bound, but this device issues its leaves from the root it was given, which is the
     * only shape any commissioner running against it has ever sent.
     *
     * What it pointedly does not do is ask whether the certificate is *currently* valid. The validation context the
     * SDK builds for an incoming chain carries no effective time, so validity comes back `kTimeUnknown` and the
     * install policy passes it — an installed certificate is valid at the moment it is installed by definition, and
     * a disagreement about the date between commissioner and commissionee is settled later, by CASE failing and the
     * fail-safe expiring (`FabricTable.cpp:325-341`). What the newest `notBefore` in the chain does instead is become
     * the device's pending last-known-good time, which [completeCommissioning] commits.
     */
    private fun validateChain(noc: ByteArray): Pair<MatterCertificates.Parsed, MatterCertificates.Parsed>? {
        val rootParsed = (pendingRootCertificate ?: fabricSlots.firstOrNull()?.rootCertificate)
            ?.let { readCertificate(it) } ?: return null
        val leaf = readCertificate(noc) ?: return null
        val issuerKeyId = rootParsed.subjectKeyId ?: return null
        if (!leaf.authorityKeyId.contentEquals(issuerKeyId)) return null
        if (!MatterCertificates.verifySignedByParentAuto(noc, rootParsed)) return null
        if (leaf.fabricId != null && rootParsed.fabricId != null && leaf.fabricId != rootParsed.fabricId) return null
        return leaf to rootParsed
    }

    /** True when an armed fail-safe context exists and belongs to the fabric the request arrived on. */
    private fun failSafeArmedForInvokingFabric(): Boolean = failSafeArmed && failSafeFabricIndex == invokingFabricIndex

    /**
     * A certificate a commissioner handed this device, in whichever of the two forms the credential fields allow:
     * X.509/DER or the Matter TLV form. The receiver decides by looking at the bytes, exactly as the reference does
     * (`CHIPCert.cpp`'s DER sniff before either decoder runs), because a device is not told which form a field
     * carries - [MatterCertificates.parseAuto] is that sniff, shared with the commissioner side of every run here.
     * A certificate the device cannot read is a refusal, not a crash, so the parse is swallowed here.
     */
    private fun readCertificate(bytes: ByteArray): MatterCertificates.Parsed? =
        runCatching { MatterCertificates.parseAuto(bytes) }.getOrNull()

    private fun readCertificateOrNull(bytes: ByteArray?): MatterCertificates.Parsed? =
        bytes?.let { readCertificate(it) }

    /** The attestation challenge of the session the request arrived on; an unsecured frame has none. */
    private fun attestationChallenge(): ByteArray =
        invokingSessionId?.let { session -> sessionFor(session)?.keys?.attestationChallenge } ?: ByteArray(16)

    /** A node id the SDK will accept: neither the undefined zero nor the all-ones wildcard. */
    private fun isOperationalNodeId(nodeId: Long): Boolean = nodeId != 0L && nodeId != UNDEFINED_NODE_ID

    /**
     * Handles one OperationalCredentials invocation. The answers follow the handler order of
     * `OperationalCredentialsCluster.cpp`, including which refusals come back as a cluster status inside a
     * `NOCResponse` and which come back as an interaction-model status with no response data at all.
     */
    private suspend fun handleOperationalCredentials(msg: ReceivedMessage, endpoint: Int, command: Int, fields: TlvNode?) {
        val cluster = CLUSTER_OPERATIONAL_CREDENTIALS
        when (command) {
            0x00 -> {
                val nonce = fields?.byteStringAt(0)
                if (nonce == null || nonce.size != 32) respondImStatus(msg, ImStatus.INVALID_COMMAND)
                else answerInvoke(msg, endpoint, cluster, command, attestationResponse(nonce))
            }
            0x02 -> {
                val certificate = fields?.intAt(0)?.toInt()?.let { runCatching { attestation.certificateFor(it) }.getOrNull() }
                if (certificate == null) respondImStatus(msg, ImStatus.INVALID_COMMAND)
                else answerInvoke(msg, endpoint, cluster, command, certificateChainResponse(certificate))
            }
            0x04 -> {
                val nonce = fields?.byteStringAt(0)
                if (nonce == null || nonce.size != 32) respondImStatus(msg, ImStatus.INVALID_COMMAND)
                else answerInvoke(msg, endpoint, cluster, command, csrResponse(nonce, fields))
            }
            0x0B -> addTrustedRootCertificate(msg, fields)
            0x06 -> addNoc(msg, endpoint, fields)
            0x09 -> updateFabricLabel(msg, endpoint, fields)
            0x0A -> removeFabric(msg, endpoint, fields)
            else -> respondRejected(msg, cluster, command, ImStatus.UNSUPPORTED_COMMAND)
        }
    }

    /**
     * `AttestationResponse` (`{0: AttestationElements, 1: AttestationSignature}`). The elements are a TLV structure —
     * certification declaration at 1, the caller's nonce at 2, a timestamp at 3, `DeviceAttestationConstructor
     * .cpp:153-189` — and the signature is made by the DAC key over those bytes with the session's attestation
     * challenge appended, which is why two sessions get different answers over an identical declaration.
     */
    private fun attestationResponse(nonce: ByteArray): TlvWriter.() -> Unit {
        val elements = buildTlv {
            openContainer(TlvTags.anonymous(), TlvType.STRUCTURE)
            putByteString(TlvTags.context(1), attestation.certificationDeclaration)
            putByteString(TlvTags.context(2), nonce)
            putUIntWidth(TlvTags.context(3), nowMillis / 1000, 4)
            closeContainer()
        }
        val signature = attestation.sign(elements + attestationChallenge())
        return {
            putByteString(TlvTags.context(0), elements)
            putByteString(TlvTags.context(1), signature)
        }
    }

    /**
     * `CertificateChainResponse`: one segment holding the whole document, with the total named. A client that reads
     * the total stops at the first segment; one that ignores it still received the whole certificate.
     */
    private fun certificateChainResponse(certificate: ByteArray): TlvWriter.() -> Unit = {
        putByteString(TlvTags.context(0), certificate)
        putUIntWidth(TlvTags.context(1), certificate.size.toLong(), 2)
        putUIntWidth(TlvTags.context(2), 0, 2)
    }

    /**
     * `CSRResponse` (`{0: NOCSRElements, 1: AttestationSignature}`). The device generates an operational key pair now
     * and keeps its private half — the NOC the commissioner mints has to be for *this* key, which is what `AddNOC`
     * checks by comparing public keys. The PKCS#10 request travels inside the elements TLV (request at 1, the
     * caller's nonce at 2) and is signed the way the attestation response is: over the elements with the session's
     * attestation challenge appended, under the DAC key.
     */
    private fun csrResponse(nonce: ByteArray, fields: TlvNode): TlvWriter.() -> Unit {
        val requested = requestedIdentity ?: OperationalIdentity(UNDEFINED_ID, UNDEFINED_ID)
        val privateKey = MatterEcdsa.generatePrivateKey()
        val publicKey = MatterEcdsa.publicKeyOf(privateKey)
        val csr = CertificationRequestBuilder.build(
            subject = CertificationRequestBuilder.matterSubject(requested.nodeId, requested.fabricId),
            privateKey = privateKey,
        )
        val elements = buildTlv {
            openContainer(TlvTags.anonymous(), TlvType.STRUCTURE)
            putByteString(TlvTags.context(1), csr)
            putByteString(TlvTags.context(2), nonce)
            closeContainer()
        }
        pendingRequest = PendingCertificationRequest(
            nocsrElements = elements,
            csrDer = csr,
            operationalPrivateKey = privateKey,
            operationalPublicKey = publicKey,
            requestedIdentity = requested,
            forUpdateNoc = fields.child(1)?.boolean == true,
        )
        val signature = attestation.sign(elements + attestationChallenge())
        return {
            putByteString(TlvTags.context(0), elements)
            putByteString(TlvTags.context(1), signature)
        }
    }

    /**
     * `AddTrustedRootCertificate`: one root per transaction, and it has to be a certificate this device can read as
     * an authority. Every refusal here is an interaction-model status because the command carries no response to put
     * a code in (`OperationalCredentialsCluster.cpp:744-793`).
     */
    private suspend fun addTrustedRootCertificate(msg: ReceivedMessage, fields: TlvNode?) {
        val root = fields?.byteStringAt(0)
        if (root == null || root.size > certificateSizeLimit) {
            respondImStatus(msg, ImStatus.INVALID_COMMAND)
            return
        }
        if (!failSafeArmedForInvokingFabric()) {
            respondImStatus(msg, ImStatus.FAILSAFE_REQUIRED)
            return
        }
        if (addTrustedRootInvoked || addNocInvoked) {
            respondImStatus(msg, ImStatus.CONSTRAINT_ERROR)
            return
        }
        val parsed = readCertificate(root)
        if (parsed == null || !parsed.isCertificateAuthority) {
            respondImStatus(msg, ImStatus.INVALID_COMMAND)
            return
        }
        pendingRootCertificate = root
        rootInstalledOnSessionId = invokingSessionId
        addTrustedRootInvoked = true
        respondImStatus(msg, ImStatus.SUCCESS)
    }

    /**
     * `AddNOC`: the chain, the group key, the administrator's subject. The order is the handler's
     * (`OperationalCredentialsCluster.cpp:432-611`): field shapes, then the fail-safe context, then the pending state
     * — a missing certification request is a cluster status (`MissingCsr`) while an unarmed context is the
     * interaction model's `FAILSAFE_REQUIRED` — and only then the chain, whose rejections are the cluster's own codes.
     */
    private suspend fun addNoc(msg: ReceivedMessage, endpoint: Int, fields: TlvNode?) {
        val command = 0x06
        val cluster = CLUSTER_OPERATIONAL_CREDENTIALS
        val noc = fields?.byteStringAt(0)
        val icac = fields?.byteStringAt(1)
        val ipk = fields?.byteStringAt(2)
        val adminSubject = fields?.intAt(3)
        val adminVendorId = fields?.intAt(4)?.toInt()
        if (noc == null || ipk == null || adminSubject == null || adminVendorId == null) {
            respondRejected(msg, cluster, command, ImStatus.INVALID_COMMAND)
            return
        }
        val oversized = noc.size > certificateSizeLimit || (icac?.size ?: 0) > certificateSizeLimit
        if (oversized || ipk.size != IPK_LENGTH || adminVendorId == 0 || adminVendorId == RESERVED_VENDOR_ID) {
            respondRejected(msg, cluster, command, ImStatus.INVALID_COMMAND)
            return
        }
        if (!failSafeArmedForInvokingFabric()) {
            respondRejected(msg, cluster, command, ImStatus.FAILSAFE_REQUIRED)
            return
        }
        if (addNocInvoked) {
            respondRejected(msg, cluster, command, ImStatus.CONSTRAINT_ERROR)
            return
        }
        val request = pendingRequest
        if (request == null) {
            answerInvoke(msg, endpoint, cluster, command, nocResponse(NODE_CERT_MISSING_CSR, null, "no certification request is pending"))
            return
        }
        if (request.forUpdateNoc) {
            respondRejected(msg, cluster, command, ImStatus.CONSTRAINT_ERROR)
            return
        }
        // The reference checks this before it parses a certificate, which is why a device answers the same code no
        // matter what the credential looks like: `AddTrustedRootCertHasBeenInvoked` is a property of the fail-safe
        // context, and the report carries nothing beyond the code (`OperationalCredentialsCluster.cpp:483`).
        val stagedRoot = pendingRootCertificate?.takeIf { rootInstalledOnSessionId == invokingSessionId }
        if (stagedRoot == null) {
            answerInvoke(msg, endpoint, cluster, command, nocResponse(NODE_CERT_INVALID_NOC, null, null))
            return
        }
        if (!isOperationalNodeId(adminSubject)) {
            answerInvoke(
                msg, endpoint, cluster, command,
                nocResponse(NODE_CERT_INVALID_ADMIN_SUBJECT, null, "the administrator subject is not an operational node id"),
            )
            return
        }
        val chain = validateChain(noc)
        if (chain == null) {
            answerInvoke(
                msg, endpoint, cluster, command,
                nocResponse(NODE_CERT_INVALID_NOC, null, "the chain does not verify against the stored root"),
            )
            return
        }
        val (nocParsed, rootParsed) = chain
        // The uses a certificate claims are part of the credential check, not a later opinion: the install context
        // asks for a certificate that signs (`FabricTable.cpp:344`) and for the server-authentication purpose
        // (`:345`, `CHIPCertificateSet.h:71`), and neither question has a row of its own in the NOC response table
        // (`ConvertToNOCResponseStatus`), so `CHIP_ERROR_CERT_USAGE_NOT_ALLOWED` (`CHIPCert.cpp:302-309`) arrives as a
        // bare `InvalidNOC` — a chain that verifies, signs, and names the right ids refused with no reason attached.
        // The staged root is exempt from both questions: the root's own validator asks neither (`ValidateChipRCAC`,
        // `CHIPCert.cpp:1135`), which is why a commissioning can install its root and still lose at the NOC.
        if (nocParsed.keyUsageBits?.and(KEY_USAGE_DIGITAL_SIGNATURE) != KEY_USAGE_DIGITAL_SIGNATURE) {
            answerInvoke(
                msg, endpoint, cluster, command,
                nocResponse(NODE_CERT_INVALID_NOC, null, "the NOC does not claim the digital-signature key usage"),
            )
            return
        }
        if (EKU_SERVER_AUTH !in nocParsed.extendedKeyUsages) {
            answerInvoke(
                msg, endpoint, cluster, command,
                nocResponse(
                    NODE_CERT_INVALID_NOC, null, "the NOC carries no server-authentication extended key usage",
                ),
            )
            return
        }
        if (!nocParsed.publicKey.contentEquals(request.operationalPublicKey)) {
            answerInvoke(
                msg, endpoint, cluster, command,
                nocResponse(NODE_CERT_INVALID_PUBLIC_KEY, null, "the NOC was minted for a key this device did not ask about"),
            )
            return
        }
        val nodeId = nocParsed.nodeId ?: UNDEFINED_ID
        // Both ids belong in the leaf's subject (`ExtractNodeIdFabricIdFromOpCert`, `CHIPCert.cpp:1259-1290`, refuses
        // a NOC missing either); the staged root is the fallback for a commissioner that named only the node.
        val fabricId = nocParsed.fabricId ?: rootParsed.fabricId ?: UNDEFINED_ID
        if (!isOperationalNodeId(nodeId) || fabricId == UNDEFINED_ID) {
            answerInvoke(
                msg, endpoint, cluster, command,
                nocResponse(NODE_CERT_INVALID_NODE_OP_ID, null, "the NOC names no operational node and the root no fabric"),
            )
            return
        }
        // A NOCSR may leave its subject empty - the undefined id is what a device with no stored fabric writes -
        // and then it is claiming nothing, so any issued identity is the one it asked for.
        val claimedNode = request.requestedIdentity.nodeId
        val claimedFabric = request.requestedIdentity.fabricId
        if ((claimedNode != UNDEFINED_ID && nodeId != claimedNode) ||
            (claimedFabric != UNDEFINED_ID && fabricId != claimedFabric)
        ) {
            answerInvoke(
                msg, endpoint, cluster, command,
                nocResponse(
                    NODE_CERT_INVALID_NODE_OP_ID, null,
                    "the NOC names ${MatterCertificates.hex64(nodeId)}/${MatterCertificates.hex64(fabricId)} while the " +
                        "request asked for ${MatterCertificates.hex64(claimedNode)}/${MatterCertificates.hex64(claimedFabric)}",
                ),
            )
            return
        }
        val colliding = fabricWithCompressedId(CaseResponder.compressedFabricId(rootParsed.rawPublicKey, fabricId))
        if (colliding != null) {
            answerInvoke(
                msg, endpoint, cluster, command,
                nocResponse(NODE_CERT_FABRIC_CONFLICT, null, "fabric ${MatterCertificates.hex64(fabricId)} is already commissioned"),
            )
            return
        }
        val index = allocateFabricIndex()
        // The newest `notBefore` in the accepted chain is held as the pending last-known-good time — not the device's
        // clock, which is exactly what a commissionee without one cannot know (`SetLastKnownGoodChipEpochTime` from
        // the collected `notBefore`, `FabricTable.cpp:939`); the commit happens at `CommissioningComplete`.
        if ((nocParsed.notBeforeEpochSeconds ?: 0L) > (pendingLastKnownGoodTimeSeconds ?: 0L)) {
            pendingLastKnownGoodTimeSeconds = nocParsed.notBeforeEpochSeconds
        }
        fabricSlots += Fabric(
            fabricIndex = index,
            rootCertificate = stagedRoot,
            operationalCertificate = noc,
            operationalPublicKey = request.operationalPublicKey,
            operationalPrivateKey = request.operationalPrivateKey,
            vendorId = adminVendorId,
            fabricId = fabricId,
            nodeId = nodeId,
            adminNodeId = adminSubject,
            identityProtectionKey = ipk,
            label = "",
            committed = false,
        )
        // The root now lives in the fabric slot, which is the only place the SDK keeps it: `AddTrustedRootCertificate`
        // writes into a fabric record rather than a staging area of its own, so a device that held the same root in
        // two places would report it twice (`FabricTable::AddNewFabric`).
        pendingRootCertificate = null
        pendingRequest = null
        addNocInvoked = true
        // The context's fabric moves from whoever armed it to the slot just allocated, so the `CommissioningComplete`
        // that ends this transaction can match it (`SetAddNocCommandInvoked`, `GeneralCommissioningCluster.cpp:558`).
        failSafeFabricIndex = index
        // A session opened with a passcode gains the fabric it just installed; that is the only reason the
        // commissioner holding it can act as an administrator of it afterwards (`AdoptFabricIndex`,
        // `OperationalCredentialsCluster.cpp:543-547`).
        invokingSessionId?.let { session -> sessionFor(session)?.let { slot -> slot.fabricIndex = index } }
        // The device's operational identity is the node id its certificate carries, and from this command the
        // packets it sends name that rather than nothing - the id is inside the CCM nonce, so a commissioner that
        // kept the pre-`AddNOC` value fails the MIC on everything that follows (`SessionManager.cpp:352` seals
        // with the sender's own id). The bench unit does exactly this, which is what makes it worth modelling.
        invokingSessionId?.let { session -> sessionFor(session)?.let { slot -> slot.keys.localNodeId = nodeId } }
        answerInvoke(msg, endpoint, cluster, command, nocResponse(NODE_CERT_OK, index))
    }

    /**
     * `UpdateFabricLabel`: the label belongs to the fabric the request arrived on, a name already in use is refused,
     * and the stored value is capped at 32 bytes because that is the width the fabric table keeps it in
     * (`OperationalCredentialsCluster.cpp:632-634`, `FabricTable.h:48`) — a longer label is refused outright rather
     * than truncated behind the commissioner's back.
     */
    private suspend fun updateFabricLabel(msg: ReceivedMessage, endpoint: Int, fields: TlvNode?) {
        if (dropsLabelResponse) return
        if (settlesLabelWithStandaloneAck) {
            // Flags zero and no acked counter: a Standalone Ack acknowledges without carrying the A bit.
            val exchange = ExchangeHeader(
                flags = 0, opcode = SecureChannelOpcode.STANDALONE_ACK,
                exchangeId = msg.exchangeId, protocolId = Protocol.SECURE_CHANNEL,
            )
            answeringSession(msg)?.let {
                onSend(sealed(it.sendKey, it.localSessionId, it.localNodeId, exchange, ByteArray(0)))
            }
            return
        }
        val command = 0x09
        val cluster = CLUSTER_OPERATIONAL_CREDENTIALS
        val label = fields?.byteStringAt(0)?.toString(Charsets.UTF_8)
        if (label == null || label.toByteArray(Charsets.UTF_8).size > LABEL_MAX_BYTES) {
            respondImStatus(msg, ImStatus.INVALID_COMMAND)
            return
        }
        val fabric = fabricAt(invokingFabricIndex)
        if (fabric == null) {
            respondRejected(msg, cluster, command, ImStatus.INVALID_COMMAND)
            return
        }
        if (fabricSlots.any { it.label == label && it.fabricIndex != fabric.fabricIndex }) {
            answerInvoke(
                msg, endpoint, cluster, command,
                nocResponse(NODE_CERT_LABEL_CONFLICT, fabric.fabricIndex, "another fabric already uses \"$label\""),
            )
            return
        }
        fabric.label = label
        answerInvoke(msg, endpoint, cluster, command, nocResponse(NODE_CERT_OK, fabric.fabricIndex))
    }

    /** `RemoveFabric`: the fabric and everything derived from it go, and so do the sessions that were on it. */
    private suspend fun removeFabric(msg: ReceivedMessage, endpoint: Int, fields: TlvNode?) {
        val command = 0x0A
        val cluster = CLUSTER_OPERATIONAL_CREDENTIALS
        val index = fields?.intAt(0)?.toInt()
        if (index == null || index !in 1..254) {
            respondImStatus(msg, ImStatus.INVALID_COMMAND)
            return
        }
        val fabric = fabricAt(index)
        if (fabric == null) {
            answerInvoke(
                msg, endpoint, cluster, command,
                nocResponse(NODE_CERT_INVALID_FABRIC_INDEX, index, "no fabric occupies slot $index"),
            )
            return
        }
        fabricSlots -= fabric
        // The keys go with the fabric, as the reference's removal path does for the group data provider
        // (`RemoveGroupKeys(fabric_index)`, `GroupKeyManagementCluster.cpp:190`).
        keySetTable.removeAll { it.fabricIndex == index }
        // The root goes with its fabric (`FabricTable::Delete`), and sessions that resolved to it are expired rather
        // than left pointing at a vanished fabric (`SessionManager::ExpireAllSessionsForFabric`) - but only after the
        // answer has gone out. The response travels on the session the command arrived on, which is one of the
        // sessions being expired: evict first and the reply is sealed on whichever session happens to be left.
        if (fabric.rootCertificate.contentEquals(pendingRootCertificate)) pendingRootCertificate = null
        answerInvoke(msg, endpoint, cluster, command, nocResponse(NODE_CERT_OK, index))
        sessions.filter { it.fabricIndex == index }.forEach { sessions.remove(it) }
        // §9.8: a fabric leaving is an event, and the fabric's marker on every stored event goes with it. The reference
        // clears that marker rather than dropping the events (`EventManagement.cpp:700-733`), so the `Leave` logged
        // here is readable afterwards - by another fabric's session. The fabric that left has no session left to read
        // it with, which is the asymmetry a commissioner reasoning from a bench note gets backwards.
        logEvent(0, CLUSTER_BASIC_INFORMATION, 2, fabricIndex = index) { w, _ ->
            w.putUIntWidth(TlvTags.context(0), index.toLong(), 1)
        }
        eventLog.replaceAll { if (it.fabricIndex == index) it.copy(fabricIndex = null) else it }
        if (sessions.none { it.case }) {
            caseEstablished = false
            casePeerNodeId = null
            caseSessionKeys = null
        }
    }

    /** `FabricDescriptorStruct`: the `Fabrics` attribute's entry, with its fabric index at tag 254. */
    private fun writeFabricDescriptor(w: TlvWriter, fabric: Fabric) {
        w.openContainer(TlvTags.anonymous(), TlvType.LIST)
        w.putByteString(TlvTags.context(1), fabric.rootPublicKey)
        w.putUIntWidth(TlvTags.context(2), fabric.vendorId.toLong(), 2)
        w.putUIntWidth(TlvTags.context(3), fabric.fabricId, 8)
        w.putUIntWidth(TlvTags.context(4), fabric.nodeId, 8)
        w.putUtf8(TlvTags.context(5), fabric.label)
        w.putUIntWidth(TlvTags.context(FABRIC_INDEX_FIELD), fabric.fabricIndex.toLong(), 1)
        w.closeContainer()
    }

    /**
     * The Group Key Management commands, served the way the reference server serves them: `KeySetWrite` stores the
     * received struct under the fabric index the invocation arrived on and answers with a status — the command has
     * no response command of its own, so that status is the whole answer (`SetKeySet(...)` then
     * `return StatusIB(err).mStatus`, `GroupKeyManagementCluster.cpp:466-484`) — and `KeySetReadAllIndices` takes no
     * field and reports the ids this device holds for the accessing fabric (`IterateKeySets(fabricIndex)` and
     * `AddResponse`, `GroupKeyManagementCluster.cpp:578-585`). A command outside those the cluster answers as
     * unknown, which is what a device whose accepted list holds only the measured `00 01 03 04` does with the rest.
     */
    private suspend fun handleGroupKeyManagement(msg: ReceivedMessage, endpoint: Int, command: Int, fields: TlvNode?) {
        when (command) {
            0x00 -> {
                // `GroupKeySetStruct` at context tag 0; the reference validates the epoch-key fields before storing
                // anything (`ValidateKeySetWriteArguments`, `GroupKeyManagementCluster.cpp:394-403`), and a struct
                // without its id or first epoch key is the one refusal this command can speak — as a status.
                val struct = fields?.child(0)
                val keySetId = struct?.intAt(0)
                val epochKey0 = struct?.byteStringAt(2)
                if (struct == null || keySetId == null || epochKey0 == null) {
                    respondRejected(msg, CLUSTER_GROUP_KEY_MANAGEMENT, command, ImStatus.INVALID_ACTION)
                    return
                }
                val epochKeys = mutableListOf(epochKey0)
                for (slot in 1..2) epochKeys += (struct.byteStringAt(2 + slot * 2) ?: break)
                keySetTable.removeAll { it.fabricIndex == invokingFabricIndex && it.keySetId == keySetId }
                keySetTable += KeySet(
                    fabricIndex = invokingFabricIndex,
                    keySetId = keySetId,
                    securityPolicy = (struct.intAt(1) ?: 0L).toInt(),
                    epochKeys = epochKeys,
                )
                respondStatus(msg, Protocol.INTERACTION_MODEL, StatusReport.success(Protocol.INTERACTION_MODEL.toLong()))
            }
            0x04 -> {
                val ids = keySetTable.filter { it.fabricIndex == invokingFabricIndex }.map { it.keySetId }
                answerInvoke(msg, endpoint, CLUSTER_GROUP_KEY_MANAGEMENT, command) {
                    array(0) { for (keySetId in ids) putUIntWidth(TlvTags.anonymous(), keySetId, 2) }
                }
            }
            else -> respondRejected(msg, CLUSTER_GROUP_KEY_MANAGEMENT, command, ImStatus.UNSUPPORTED_COMMAND)
        }
    }

    private val weights = Spake2p.weightsFromWs(Spake2p.computeWs(passcode, salt, iterations))
    private var pbkdfRequestPayload = ByteArray(0)
    private var pbkdfResponsePayload = ByteArray(0)
    private var peerPublicBytes = ByteArray(0)
    private var responderPublicBytes = ByteArray(0)
    private var unsecuredCounter = 0x00FF0000L

    /** Node id the commissioner announced as its ephemeral initiator id, echoed back in our replies. */
    var initiatorNodeId: Long? = null

    /**
     * Answer MRP the way the bench device does: a zero-status Status Report with no A bit - Matter's standalone
     * acknowledgement - rather than setting the A bit on the answer. Both are legal Matter; only the former is
     * what the firmware on the bench actually sent, and a commissioner that assumes the latter retransmits
     * every message until the retries run out.
     */
    var acknowledgesStandalone: Boolean = false

    private var securedCounter = 0x01100000L

    /** One inbound datagram from the commissioner; the answer goes out through [onSend] synchronously. */
    suspend fun handle(frame: ByteArray) {
        val header = decodePacketHeader(frame)
        // Matter 1.0's `SessionManager::UnauthenticatedMessageDispatch` discards an unsecured packet unless
        // exactly one of Source/Destination Node ID is set. A commissioner that never sends its ephemeral
        // initiator node id then waits for a reply that was never going to come, so the simulator must be as
        // strict as the firmware it stands in for.
        if (header.sessionId == 0 && header.sourceNodeId == null && header.destinationNodeId == null) {
            throw MatterException("unsecured request carried no ephemeral node id (MCSP violation)")
        }
        if (header.sessionId == 0) initiatorNodeId = header.sourceNodeId ?: initiatorNodeId
        // Every request is handled in the context of the session it arrived on: that session's keys open it, its
        // fabric is what a fabric-scoped command acts on, and a handshake frame has neither.
        val arriving = sessionFor(header.sessionId)
        invokingFabricIndex = arriving?.fabricIndex ?: NO_FABRIC
        invokingSessionIsCase = arriving?.case == true
        invokingSessionId = arriving?.keys?.localSessionId
        val msg = try {
            decodeMessage(frame, arriving?.keys)
        } catch (_: MatterException) {
            return // a frame sealed with keys we do not share (e.g. wrong-passcode diagnostics): drop
        }
        receivedOpcodes += msg.opcode
        receivedCounters += msg.sessionId to msg.messageCounter
        when (msg.opcode) {
            SecureChannelOpcode.PBKDF_PARAM_REQUEST -> respondPbkdf(msg, msg.tlv())
            SecureChannelOpcode.PASE_PAKE1 -> respondPake1(msg, msg.tlv())
            SecureChannelOpcode.PASE_PAKE3 -> confirmPake3(msg, msg.tlv())
            SecureChannelOpcode.CASE_SIGMA1 -> respondSigma1(msg)
            SecureChannelOpcode.CASE_SIGMA3 -> finishCase(msg, msg.tlv())
            InteractionOpcode.INVOKE_REQUEST -> handleInvoke(msg, msg.tlv())
            InteractionOpcode.READ_REQUEST -> handleRead(msg, msg.tlv())
            InteractionOpcode.WRITE_REQUEST -> handleWrite(msg, msg.tlv())
            InteractionOpcode.TIMED_REQUEST ->
                respondStatus(msg, Protocol.INTERACTION_MODEL, StatusReport.success(Protocol.INTERACTION_MODEL.toLong()))
            InteractionOpcode.STATUS_REPORT -> {
                // A Status Response on the interaction model acknowledges the chunk just sent, and the held half of
                // a chunked report goes out right behind it; on any other protocol it is a bare acknowledgement.
                if (msg.protocolId == Protocol.INTERACTION_MODEL) {
                    statusResponsesReceived++
                    pendingChunkedReport?.let { held ->
                        pendingChunkedReport = null
                        respond(msg, InteractionOpcode.REPORT_DATA, Protocol.INTERACTION_MODEL, held, secured = true)
                    }
                }
            }
            else -> Unit // nothing else this simulator answers
        }
    }

    // ---- secure channel (responder side) -----------------------------------------------------------------------

    private suspend fun respondPbkdf(msg: ReceivedMessage, root: TlvNode) {
        pbkdfRequestPayload = msg.payload
        receivedInitiatorRandom = root.byteStringAt(1) ?: throw MatterException("PBKDFParamRequest without random")
        initiatorSessionId = root.intAt(2)?.toInt() ?: throw MatterException("PBKDFParamRequest without session id")
        responderSessionId = paseResponderSessionIds.getOrPut(initiatorSessionId) {
            RESPONDER_SESSION_ID + paseResponderSessionIds.size
        }
        val random = ByteArray(32).also(MatterCrypto.random::nextBytes)
        pbkdfResponsePayload = buildTlv {
            anonymousStruct {
                putByteString(TlvTags.context(1), receivedInitiatorRandom)
                putByteString(TlvTags.context(2), random)
                putUIntWidth(TlvTags.context(3), responderSessionId.toLong(), 2)
                openContainer(TlvTags.context(4), TlvType.STRUCTURE)
                putUIntWidth(TlvTags.context(1), iterations.toLong(), 4)
                putByteString(TlvTags.context(2), salt)
                closeContainer()
            }
        }
        respond(msg, SecureChannelOpcode.PBKDF_PARAM_RESPONSE, Protocol.SECURE_CHANNEL, pbkdfResponsePayload, secured = false)
    }

    private suspend fun respondPake1(msg: ReceivedMessage, root: TlvNode) {
        val pA = root.byteStringAt(1) ?: throw MatterException("PASE msg1 without pA")
        val verifier = Spake2pVerifier(
            Spake2p.context(pbkdfRequestPayload, pbkdfResponsePayload),
            weights.first,
            weights.second,
        )
        responderPublicBytes = verifier.publicValueBytes()
        peerPublicBytes = pA
        val (keys, cB) = verifier.processPeer(pA)
        derivedKeys = keys
        installSession(
            SecureSession(
                localSessionId = responderSessionId,
                peerSessionId = initiatorSessionId,
                sendKey = ByteArray(16), // sealed responses only appear after msg3 sets the real key
                receiveKey = keys.i2r,
                attestationChallenge = keys.attestationChallenge,
            ),
            case = false,
            fabricIndex = NO_FABRIC,
        )
        val payload = buildTlv {
            anonymousStruct {
                putByteString(TlvTags.context(1), responderPublicBytes)
                putByteString(TlvTags.context(2), cB)
            }
        }
        respond(msg, SecureChannelOpcode.PASE_PAKE2, Protocol.SECURE_CHANNEL, payload, secured = false)
    }

    private suspend fun confirmPake3(msg: ReceivedMessage, root: TlvNode) {
        msg3WasSealed = msg.sessionId != 0
        val cA = root.byteStringAt(1) ?: throw MatterException("PASE msg3 without cA")
        val keys = requireNotNull(derivedKeys) { "msg3 before msg1" }
        // cA = HMAC_KCA(pB): the prover signs *our* point, so the verifier expects its own.
        val expected = keys.confirmation(isProver = true, peerPoint = EcDomain.decodeUncompressed(responderPublicBytes))
        val report = if (!failPaseOnMsg3 && expected.contentEquals(cA)) {
            paseEstablished = true
            // The SDK stops the commissionable announcement at this point. Whether the window itself survives is
            // firmware's own business: `OnSessionEstablished` only stops advertising, yet the bench unit answered
            // `WindowStatus` 0 seconds after a completed handshake. This device models the reference's reading: the
            // announcement stops and the window attribute keeps whatever it stood at.
            advertising = false
            installSession(
                SecureSession(
                    localSessionId = responderSessionId,
                    peerSessionId = initiatorSessionId,
                    sendKey = keys.r2i,
                    receiveKey = keys.i2r,
                    attestationChallenge = keys.attestationChallenge,
                ),
                case = false,
                fabricIndex = NO_FABRIC,
            )
            StatusReport.success(Protocol.SECURE_CHANNEL.toLong())
        } else {
            StatusReport(0, Protocol.SECURE_CHANNEL.toLong(), SecureChannelOpcode.CODE_NO_SHARED_ROOT)
        }
        // The answer travels in the clear for the same reason the request did: neither side has installed the
        // keys at the moment this message is dispatched.
        respondStatus(msg, Protocol.SECURE_CHANNEL, report, secured = false)
    }
    // ---- CASE responder (server side) ---------------------------------------------------------------------------

    /** Why the last CASE handshake was refused, in this device's words; null when it was not refused. */
    var caseRejectionReason: String? = null; private set

    /**
     * `Sigma1`: recompute the destination identifier for every fabric this device carries — over the key
     * [caseLookupKey] picks, which is [ignoresAddNocIpk]'s whole subject — and answer the way the SDK does:
     * `Sigma2` for the fabric that matched, `NO_SHARED_ROOT` for none of them
     * (`FindLocalNodeFromDestinationId`, `CASESession.cpp:947-1000`). A fabric that is staged but not yet committed
     * is a candidate like any other, which is how a commissioner can open its operational session on a fabric before
     * committing it.
     */
    private suspend fun respondSigma1(msg: ReceivedMessage) {
        val sigma1 = CaseResponder.parseSigma1(msg.tlv())
        lastCaseRefusal = null
        caseHandshakesReceived++
        // The unit's refusal is of the pending fabric, not of the fabric forever: once the entry is committed the
        // network offers it, so the flag stops applying the moment a committed fabric stands - unless this unit is
        // the other kind, the one that never offers anything over the operational port.
        if (refusesCaseHandshake && (fabricSlots.none { it.committed } || refusesCaseHandshakeAfterCommit)) {
            refuseCase(msg, SecureChannelOpcode.CODE_NO_SHARED_ROOT, "the pending fabric is not offered over the network")
            return
        }
        // The key each fabric is matched with is decided per fabric below, and a fabric with no key is no candidate
        // at all — the shape [ignoresAddNocIpk] gives: the reference computes the destination identifier over the
        // group keys the fabric's table holds (`FindLocalNodeFromDestinationId`, `CASESession.cpp:947-1000` walks
        // those key sets), and a fabric holding none simply does not get consulted.
        val candidates = fabricSlots.mapNotNull { fabric ->
            val lookupKey = caseLookupKey(fabric) ?: return@mapNotNull null
            CaseResponder.FabricCandidate(
                fabricIndex = fabric.fabricIndex,
                fabricId = fabric.fabricId,
                nodeId = fabric.nodeId,
                rootPublicKey = fabric.rootPublicKey,
                identityProtectionKey = lookupKey,
            )
        }
        val derivation = caseDestinationIdDerivation
        val matched = candidates.firstOrNull { candidate ->
            val offered = derivation?.invoke(sigma1, candidate)
                ?: CaseResponder.destinationId(
                    candidate.identityProtectionKey, sigma1.random, candidate.rootPublicKey,
                    candidate.fabricId, candidate.nodeId,
                )
            caseDestinationAttempts += offered
            offered.contentEquals(sigma1.destinationId)
        }
        if (matched == null) {
            refuseCase(msg, SecureChannelOpcode.CODE_NO_SHARED_ROOT, "no fabric matched the destination identifier")
            return
        }
        val fabric = requireNotNull(fabricAt(matched.fabricIndex)) { "the matched fabric vanished mid-handshake" }
        val responderRandom = MatterCrypto.randomBytes(CaseResponder.RANDOM_LENGTH)
        val ephemeralPrivateKey = MatterEcdsa.generatePrivateKey()
        val ephemeralPublicKey = MatterEcdsa.publicKeyOf(ephemeralPrivateKey)
        val sharedSecret = MatterEcdsa.sharedSecret(ephemeralPrivateKey, sigma1.publicKey)
        val key = CaseResponder.sigma2Key(
            sharedSecret, matched.identityProtectionKey, responderRandom, ephemeralPublicKey, msg.payload,
        )
        val signature = MatterEcdsa.rawToDer(
            MatterEcdsa.sign(
                fabric.operationalPrivateKey,
                CaseResponder.transcriptSignatureBody(
                    fabric.operationalCertificate, null, ephemeralPublicKey, sigma1.publicKey,
                ),
            ),
        )
        val encrypted = CaseResponder.seal(
            key,
            CaseResponder.NONCE_SIGMA2,
            CaseResponder.encodeEncryptedBody(
                certificate = fabric.operationalCertificate,
                intermediateCertificate = null,
                signature = signature,
                resumptionId = MatterCrypto.randomBytes(CaseResponder.RESUMPTION_ID_LENGTH),
            ),
        )
        val payload = CaseResponder.encodeSigma2(
            responderRandom = responderRandom,
            responderSessionId = caseSessionCounter,
            ephemeralPublicKey = ephemeralPublicKey,
            encrypted = encrypted,
        )
        caseHandshake = CaseHandshake(
            fabricIndex = fabric.fabricIndex,
            fabricId = fabric.fabricId,
            identityProtectionKey = matched.identityProtectionKey,
            responderRandom = responderRandom,
            responderSessionId = caseSessionCounter,
            initiatorSessionId = sigma1.initiatorSessionId,
            ephemeralPrivateKey = ephemeralPrivateKey,
            ephemeralPublicKey = ephemeralPublicKey,
            sharedSecret = sharedSecret,
            sigma1Payload = msg.payload,
            sigma2Payload = payload,
        )
        caseSessionCounter++
        respond(msg, SecureChannelOpcode.CASE_SIGMA2, Protocol.SECURE_CHANNEL, payload, secured = false)
    }

    /**
     * The key this fabric answers a CASE lookup with. Storage and use disagree on form: what `AddNOC` or
     * [ignoresAddNocIpk]'s `KeySetWrite` left behind is the raw identity protection key, and the reference derives
     * the group operational key from it every time a destination identifier is hashed or a Sigma salt is assembled
     * (`RecoverOperationalKeyForFabric`) — so that is the form this fabric is matched in and answered under. A
     * fabric holding no key set at all is no candidate.
     */
    private fun caseLookupKey(fabric: Fabric): ByteArray? {
        val held = if (!ignoresAddNocIpk) {
            fabric.identityProtectionKey
        } else {
            keySetTable.firstOrNull { it.fabricIndex == fabric.fabricIndex && it.keySetId == 0L }
                ?.epochKeys?.firstOrNull()
        }
        return held?.let {
            CaseResponder.operationalKey(it, MatterCertificates.parseAuto(fabric.rootCertificate).rawPublicKey, fabric.fabricId)
        }
    }

    /**
     * `Sigma3`: the initiator's identity, which the device validates the way the initiator validates this device's —
     * the certificate has to chain to the root this fabric was built on, name that fabric, and have signed the two
     * ephemeral keys of this handshake (`HandleSigma3a`-`HandleSigma3c`, `CASESession.cpp:1909-2156`). Only then does
     * a session exist, and the confirmation this device sends travels on it: an ack sealed under keys the peer has
     * already derived is the handshake's proof of agreement.
     */
    private suspend fun finishCase(msg: ReceivedMessage, root: TlvNode) {
        val handshake = caseHandshake
        if (handshake == null) {
            refuseCase(msg, SecureChannelOpcode.CODE_INVALID_PARAMETER, "Sigma3 arrived with no handshake open")
            return
        }
        val key = CaseResponder.sigma3Key(
            handshake.sharedSecret, handshake.identityProtectionKey, handshake.sigma1Payload + handshake.sigma2Payload,
        )
        val opened = CaseResponder.open(key, CaseResponder.NONCE_SIGMA3, CaseResponder.parseSigma3(root))
        if (opened == null) {
            refuseCase(msg, SecureChannelOpcode.CODE_INVALID_PARAMETER, "Sigma3 did not decrypt under K3")
            return
        }
        val body = CaseResponder.parseEncryptedBody(opened)
        val fabric = fabricAt(handshake.fabricIndex)
        val certificate = readCertificate(body.certificate)
        val rootCert = fabric?.let { runCatching { MatterCertificates.parseAuto(it.rootCertificate) }.getOrNull() }
        if (fabric == null || certificate == null || rootCert == null) {
            refuseCase(msg, SecureChannelOpcode.CODE_INVALID_PARAMETER, "Sigma3 carried no certificate this fabric could read")
            return
        }
        if (!MatterCertificates.verifySignedByParentAuto(body.certificate, rootCert)) {
            refuseCase(msg, SecureChannelOpcode.CODE_INVALID_PARAMETER, "the initiator's certificate does not chain")
            return
        }
        if (certificate.fabricId != fabric.fabricId) {
            refuseCase(
                msg, SecureChannelOpcode.CODE_INVALID_PARAMETER,
                "the initiator presented ${MatterCertificates.hex64(certificate.fabricId ?: 0L)} to a device on fabric " +
                    MatterCertificates.hex64(fabric.fabricId),
            )
            return
        }
        val raw = MatterEcdsa.derToRaw(body.signature) ?: body.signature
        val signed = CaseResponder.transcriptSignatureBody(
            body.certificate, body.intermediateCertificate, sigma1PublicKeyOf(handshake), handshake.ephemeralPublicKey,
        )
        if (!MatterEcdsa.verify(certificate.publicKey, signed, raw)) {
            refuseCase(
                msg, SecureChannelOpcode.CODE_INVALID_PARAMETER,
                "the initiator's signature over the transcript was not made by its own certificate",
            )
            return
        }
        // Time is evaluated here and nowhere earlier: the effective moment is the fabric's committed last-known-good
        // time (`ValidateFabricChipCert` with the fabric's `LastKnownGoodTimeSeconds`, `CASESession.cpp:1180-1204`),
        // so a certificate the two sides disagree about passes installation and fails the handshake — which is the
        // SDK's documented answer to a commissioner and commissionee with different clocks (`FabricTable.cpp:325-341`).
        val effectiveSeconds = lastKnownGoodTimeSeconds
        if (effectiveSeconds != null && certificate.notBeforeEpochSeconds != null &&
            effectiveSeconds < certificate.notBeforeEpochSeconds!!
        ) {
            refuseCase(
                msg, SecureChannelOpcode.CODE_INVALID_PARAMETER,
                "the initiator's certificate only starts at ${certificate.notBeforeEpochSeconds}, after this fabric's " +
                    "last-known-good time of $effectiveSeconds",
            )
            return
        }
        val keys = CaseResponder.sessionKeys(
            sharedSecret = handshake.sharedSecret,
            identityProtectionKey = handshake.identityProtectionKey,
            transcript = handshake.sigma1Payload + handshake.sigma2Payload + msg.payload,
        )
        // The handshake itself arrived on no session - Sigma3 travels unsecured, only its TBE data is sealed - so the
        // acknowledgement has to name the session the handshake just created rather than whatever session the request
        // appeared to arrive on, which is the difference between the peer opening the reply and discarding it.
        val installed = SecureSession(
            localSessionId = handshake.responderSessionId,
            peerSessionId = handshake.initiatorSessionId,
            sendKey = keys.responderToInitiator,
            receiveKey = keys.initiatorToResponder,
            attestationChallenge = keys.attestationChallenge,
            localNodeId = fabric.nodeId,
            peerNodeId = certificate.nodeId ?: 0L,
            fabricIndex = fabric.fabricIndex,
        )
        installSession(installed, case = true, fabricIndex = fabric.fabricIndex)
        caseHandshake = null
        caseEstablished = true
        casePeerNodeId = certificate.nodeId
        caseSessionKeys = keys
        lastCaseRefusal = null
        caseRejectionReason = null
        respondStatus(
            msg, Protocol.SECURE_CHANNEL, StatusReport.success(Protocol.SECURE_CHANNEL.toLong()),
            sealOn = installed,
        )
    }

    /** The initiator's ephemeral key, taken back out of the `Sigma1` this handshake is bound to. */
    private fun sigma1PublicKeyOf(handshake: CaseHandshake): ByteArray =
        CaseResponder.parseSigma1(TlvNode.parseSingle(handshake.sigma1Payload)).publicKey

    /** A CASE refusal, at the protocol level: the exchange dies with a Status Report and no session stands. */
    private suspend fun refuseCase(msg: ReceivedMessage, code: Int, reason: String) {
        lastCaseRefusal = code
        caseRejectionReason = reason
        caseHandshake = null
        respondStatus(msg, Protocol.SECURE_CHANNEL, StatusReport(0, Protocol.SECURE_CHANNEL.toLong(), code), secured = false)
    }

    // ---- interaction model ---------------------------------------------------------------------------------------

    /**
     * A refusal the device answers at the message level: the interaction model's Status Response in the TLV shape
     * this firmware writes (`{0: status, 0xFF: revision}`, `MessageDef/StatusResponseMessage.cpp`). It names neither
     * field nor problem, which is what the switch under test answers every request shape with.
     */
    private suspend fun respondImStatus(msg: ReceivedMessage, status: Int) {
        val payload = buildTlv {
            anonymousStruct {
                putUIntWidth(TlvTags.context(0), status.toLong(), 1)
                putUIntWidth(TlvTags.context(0xFF), IM_REVISION.toLong(), 1)
            }
        }
        respond(msg, InteractionOpcode.STATUS_REPORT, Protocol.INTERACTION_MODEL, payload, secured = true)
    }

    /** The enhanced command's field layout: a timeout, a 97-byte verifier, a discriminator, an iteration count and
     * a salt - the same shape a real device checks before it stores anything. */
    private fun looksLikeOpenWindow(fields: TlvNode?): Boolean = fields != null &&
        fields.child(0) != null &&
        fields.byteStringAt(1)?.size == 97 &&
        fields.child(2) != null && fields.child(3) != null && fields.child(4) != null

    /** Whether this firmware holds an open commissioning transaction for state changes at all. A device that refuses
     * `ArmFailSafe` outright never creates the context, so it has none to demand - which is the switch under test,
     * and the reason its own test still sees a provisioned device. */
    private fun enforcesArmedTransaction(): Boolean = !refusesArmFailSafe

    /** The NetworkCommissioning commands this device refuses without an armed fail-safe context. */
    private fun demandsArmedFailSafe(cluster: Int, command: Int): Boolean =
        enforcesArmedTransaction() && cluster == CLUSTER_NETWORK && command in FAIL_SAFE_GATED_COMMANDS

    private suspend fun handleInvoke(msg: ReceivedMessage, root: TlvNode) {
        if (refusesEveryInvoke) {
            respondImStatus(msg, ImStatus.INVALID_ACTION)
            return
        }
        val entries = root.child(2)?.children
            ?: run {
                // A request the device cannot parse at the message level is refused before any command is looked
                // up: an IM Status Report of INVALID_ACTION in TLV form, naming neither field nor problem - which is
                // what the switch under test answers every request shape with.
                respondImStatus(msg, ImStatus.INVALID_ACTION)
                return
            }
        val entry = entries.firstOrNull() ?: return
        val path = entry.child(0) ?: return
        val endpoint = path.intAt(0)?.toInt() ?: 0
        val cluster = path.intAt(1)?.toInt() ?: 0
        val command = path.intAt(2)?.toInt() ?: return
        val fields = entry.child(1)
        // §8.8.3: an invoke that arrives after its timed window closed is refused before the device acts on anything,
        // and what it says is about the window, not the command - so the command is not even recorded as received.
        if (timedMismatchReplies > 0 && root.child(1)?.elementType == TlvType.BOOL_TRUE) {
            timedMismatchReplies--
            respondImStatus(msg, ImStatus.TIMED_REQUEST_MISMATCH)
            return
        }
        invokedCommands += cluster to command
        // §11.9.7.1, §11.9.7.3, §11.9.7.4, §11.9.7.6 and §11.9.7.8: a network command that arrives with no armed
        // fail-safe context is answered `FAILSAFE_REQUIRED`, whatever else the device would have done with it.
        if (demandsArmedFailSafe(cluster, command) && !failSafeArmed) {
            respondImStatus(msg, ImStatus.FAILSAFE_REQUIRED)
            return
        }
        if (cluster == CLUSTER_OPERATIONAL_CREDENTIALS) {
            handleOperationalCredentials(msg, endpoint, command, fields)
            return
        }
        if (cluster == CLUSTER_GROUP_KEY_MANAGEMENT) {
            handleGroupKeyManagement(msg, endpoint, command, fields)
            return
        }
        val data: TlvWriter.() -> Unit = when {
            cluster == CLUSTER_GENERAL && command == 0x00 -> {
                val seconds = fields?.intAt(0)?.toInt() ?: -1
                armFailSafeCalls += ArmCall(seconds, fields?.intAt(1) ?: -1)
                when {
                    refusesArmFailSafe -> {
                        respondRejected(msg, cluster, command, ImStatus.INVALID_ACTION)
                        return
                    }
                    // A device that will not let this run end its transaction: the context stays armed and what was
                    // staged inside it stays where it is.
                    refusesArmFailSafeOnExpire && seconds == 0 -> {
                        respondRejected(msg, cluster, command, ImStatus.INVALID_ACTION)
                        return
                    }
                    // Not a refusal of the command: an answer inside the response, naming the window it will take.
                    enforcesPublishedWindow && seconds > FAIL_SAFE_WINDOW_SECONDS -> errorResponse(
                        OUTSIDE_RANGE, "this device caps the window at ${FAIL_SAFE_WINDOW_SECONDS}s",
                    )
                    seconds == 0 -> {
                        // §11.10.7.2: zero seconds against an open context is the expire verb, and the expiry event
                        // is what hands the staged network configuration back. Against no context it succeeds with no
                        // side effect at all: no revert of what was staged.
                        if (failSafeArmed) expireFailSafe()
                        noError()
                    }
                    else -> {
                        // §11.10.7.2 as `HandleArmFailSafe` enforces it (`GeneralCommissioningCluster.cpp:418-451`):
                        // arming is allowed while nothing is armed, or while the armed context belongs to the fabric
                        // this request arrived on — another fabric's context is `BusyWithOtherAdmin`. The deadline
                        // asked for replaces the one standing there, so a re-arm never shortens the first promise.
                        // The context also records the session that armed it, because losing that session ends it.
                        if (failSafeArmed && failSafeFabricIndex != invokingFabricIndex) {
                            errorResponse(
                                BUSY_WITH_OTHER_ADMIN,
                                "a commissioning transaction for fabric $failSafeFabricIndex is already open",
                            )
                        } else if (!failSafeArmed && windowStatus != 0 && invokingSessionIsCase) {
                            // The other half of the same protection (`GeneralCommissioningCluster.cpp:422-427`): while
                            // a commissioning window is open, the first arm of a transaction is left to whoever the
                            // window was opened for, so a CASE session — which already has a fabric and could otherwise
                            // take the device over — is refused until that window closes.
                            errorResponse(
                                BUSY_WITH_OTHER_ADMIN,
                                "commissioning window ${windowStatus} is open for the next administrator to arm first",
                            )
                        } else {
                            // A new transaction starts with nothing staged (`FailSafeContext::ArmFailSafe`); a re-arm
                            // on the session that owns the open context only moves the deadline.
                            if (!(failSafeArmed && failSafeOwningSessionId == invokingSessionId)) {
                                addTrustedRootInvoked = false
                                addNocInvoked = false
                                pendingRootCertificate = null
                                rootInstalledOnSessionId = null
                            }
                            failSafeDeadlineMillis = nowMillis + seconds * 1000L
                            failSafeFabricIndex = invokingFabricIndex
                            failSafeOwningSessionId = invokingSessionId
                            breadcrumb = fields?.intAt(1) ?: 0L
                            noError()
                        }
                    }
                }
            }
            cluster == CLUSTER_GENERAL && command == 0x02 -> {
                // `HandleSetRegulatoryConfig` as the reference writes it (`GeneralCommissioningCluster.cpp:578-612`).
                // Its three checks are not interchangeable: the country code is a malformed *field*, so it leaves as
                // an interaction-model status with no cluster code beside it, while the two value checks are answered
                // as accepted commands carrying the cluster's own `VALUE_OUTSIDE_RANGE`, and only the accepted path
                // takes the value in or moves the breadcrumb (`:609`).
                val location = fields?.intAt(0)?.toInt() ?: -1
                val countryCode = fields?.child(1)?.text ?: ""
                if (refusesSetRegulatoryConfig) {
                    // A knob for firmware that refuses the command itself, which is why it outranks the rules below:
                    // the answer is the same plain `INVALID_ACTION` whatever the request carried.
                    respondRejected(msg, cluster, command, ImStatus.INVALID_ACTION)
                    return
                }
                when {
                    // `kMaxLocationLength` is 2 (`ConfigurationManager.h:70`) and the comparison is equality, not an
                    // upper bound: a one-letter code is as wrong as a three-letter one (`:578-582`).
                    countryCode.toByteArray(Charsets.UTF_8).size != MAX_LOCATION_LENGTH -> {
                        respondRejected(msg, cluster, command, ImStatus.CONSTRAINT_ERROR)
                        return
                    }
                    // Above the range the data model declares (`general-commissioning-cluster.xml`: `max="0x02"`) the
                    // value is refused before this device's capability is read at all (`:584-589`).
                    location > LOCATION_INDOOR_OUTDOOR -> errorResponse(
                        OUTSIDE_RANGE, "$location is outside RegulatoryLocationType",
                    )
                    // A capability other than `IndoorOutdoor` is the one place this unit can be installed: every
                    // other in-range value is refused beside it (`:599-606`). A commissioner that reads the attribute
                    // first, as this app's does, never reaches this branch.
                    locationCapability != LOCATION_INDOOR_OUTDOOR && location != locationCapability -> errorResponse(
                        OUTSIDE_RANGE, "this device publishes $locationCapability as its only location",
                    )
                    else -> {
                        regulatory = Regulatory(location, countryCode, fields?.intAt(2) ?: -1)
                        noError()
                    }
                }
            }
            cluster == CLUSTER_GENERAL && command == 0x06 -> {
                // `SetTCAcknowledgements` (0x30/0x06), request `{0: TCVersion, 1: TCUserResponse}` and response
                // `{0: errorCode}` - one field, with no debug slot to hide an explanation in
                // (`controller-clusters.matter:1772-1778`, `:1788`). A device carrying no terms has no terms state to
                // write into and says so as an unknown command; accepting stops the asking, the way the reference's
                // provider clears `TCAcknowledgementsRequired` when it commits an acceptance.
                if (termsAcceptedVersion == null) {
                    respondRejected(msg, cluster, command, ImStatus.UNSUPPORTED_COMMAND)
                    return
                }
                if (termsRefuseAcknowledgement) {
                    respondRejected(msg, cluster, command, ImStatus.UNSUPPORTED_COMMAND)
                    return
                }
                termsAcknowledgement = (fields?.intAt(0)?.toInt() ?: 0) to (fields?.intAt(1)?.toInt() ?: 0)
                termsRequired = false
                tcResponse(COMMISSIONING_OK)
            }
            cluster == CLUSTER_GENERAL && command == 0x04 -> {
                // Fabric-scoped before anything else: this is the bench unit's answer, sent after it had parsed and
                // echoed the command path, and while it accepted every other command on the same session.
                if (refusesCommissioningCompleteAccess) {
                    respondRejected(msg, cluster, command, ImStatus.UNSUPPORTED_ACCESS)
                    return
                }
                // §11.10.7.6, as `HandleCommissioningComplete` reads it (`GeneralCommissioningCluster.cpp:467-473`,
                // `:531-540`): no context is `NoFailSafe`, and a session that was not opened on a certificate — or
                // that names a fabric other than the one the context belongs to — is `InvalidAuthentication`. Both
                // answers are cluster codes inside the response, beside the debug text.
                val termsRefusal = termsCommitRefusal()
                if (!failSafeArmed) errorResponse(NO_FAIL_SAFE, "no fail-safe context exists")
                else if (
                    invokingFabricIndex != failSafeFabricIndex ||
                    (requiresCaseCommit && !invokingSessionIsCase)
                ) {
                    errorResponse(
                        INVALID_AUTHENTICATION,
                        if (invokingFabricIndex != failSafeFabricIndex) {
                            "the session names fabric $invokingFabricIndex; the fail-safe belongs to $failSafeFabricIndex"
                        } else {
                            "the command arrived on a session opened with a passcode; this firmware commits only over " +
                                "CASE (GeneralCommissioningCluster.cpp:531-534)"
                        },
                    )
                } else if (termsRefusal != null) {
                    // The terms gate is checked *at the commit*, which is why a run that skipped the step sees a
                    // commit refusal rather than a missing step, and the three codes this cluster defines say three
                    // different things about who failed to do what (`GeneralCommissioningCluster.cpp:474-512`).
                    errorResponse(termsRefusal.first, termsRefusal.second)
                } else {
                    // Commit what the transaction staged, then close it: the fail-safe is disarmed, the breadcrumb
                    // returns to zero, and commissioning mode - with its advertisement - ends
                    // (`PostCommissioningCompleteEvent`, `GeneralCommissioningCluster.cpp:555-566`).
                    commitPendingFabric()
                    commissioningComplete = true
                    if (disarmFailSafeOnCompletion) disarmFailSafe()
                    breadcrumb = 0
                    advertising = false
                    windowStatus = 0
                    noError()
                }
            }
            cluster == CLUSTER_TIME && command in setOf(0x00, 0x01, 0x02, 0x03, 0x04) -> {
                // The Time Synchronization commands as the data model numbers them
                // (`controller-clusters.matter:2610-2622`): `SetUTCTime` 0 takes `{0: epoch_us, 1: granularity, 2?:
                // timeSource}`; `SetTrustedTimeSource` is 1, not a time zone; `SetTimeZone` is 2 and takes an *array*
                // of zone structs while answering whether a DST offset is then wanted; `SetDSTOffset` 3 and
                // `SetDefaultNTP` 4 take an array and a nullable string. A commissioning run sends the first and only
                // the first, so what this rig records is that it landed, in the units the field carries.
                when (command) {
                    0x00 -> utcTime = fields?.intAt(0)
                }
                noError()
            }
            cluster == CLUSTER_ADMIN && command == 0x01 -> {
                // `OpenBasicCommissioningWindow` (0x01) is the one field that says how long the device stays
                // reachable for the next commissioner. Firmware that implements the command knows one shape, so a
                // payload left in the pre-1.0 form - a structure at field 0, a duration at field 1 - is not a
                // command it recognises, and that refusal is the only one this command can make.
                val basicShape = fields?.child(0)?.children == null && fields?.child(1) == null
                if (!basicShape) {
                    respondRejected(msg, cluster, command, ImStatus.UNSUPPORTED_COMMAND)
                    return
                }
                // Two generations of firmware disagree about the fail-safe's relation to a window command, so the
                // rig serves either: the released server refuses unless the fail-safe is *fully disarmed*, with the
                // plain interaction-model `BUSY` for the caller to interpret (that file, 49-53), while the firmware
                // this bench unit runs refuses unless one is armed by the invoking fabric and says
                // `FAILSAFE_REQUIRED`.
                if (windowOpenRequiresArmedFailSafe) {
                    if (!failSafeArmedForInvokingFabric()) {
                        respondImStatus(msg, ImStatus.FAILSAFE_REQUIRED)
                        return
                    }
                } else if (failSafeArmed) {
                    respondImStatus(msg, ImStatus.BUSY)
                    return
                }
                commissioningWindowSeconds = fields?.intAt(0)?.toInt()
                // §11.19.2: an open commissioning window is commissioning mode, and commissioning mode is what the
                // device advertises - a device that opened a window nobody could find would be a window nobody opened.
                windowStatus = 2 // CommissioningWindowStatusEnum::BasicWindowOpen
                advertising = true
                noError()
            }
            cluster == CLUSTER_ADMIN && command == 0x00 -> {
                // `OpenCommissioningWindow` (0x00), the enhanced variant: the commissioner hands over the verifier
                // the device has to store, so firmware with no Basic commissioning method can still be asked to
                // open a window. A real device checks the field layout and the 97-byte verifier length, so this one
                // does too, and it records what it was given because the discriminator decides under what identity
                // the next commissioner will be able to find it.
                if (!looksLikeOpenWindow(fields)) {
                    respondRejected(msg, cluster, command, ImStatus.INVALID_ACTION)
                    return
                }
                // The same rule, on the enhanced variant too (`AdministratorCommissioningLogic.cpp:88-94`).
                if (windowOpenRequiresArmedFailSafe) {
                    if (!failSafeArmedForInvokingFabric()) {
                        respondImStatus(msg, ImStatus.FAILSAFE_REQUIRED)
                        return
                    }
                } else if (failSafeArmed) {
                    respondImStatus(msg, ImStatus.BUSY)
                    return
                }
                // The bench unit's measured shape (2026-11-09): `OpenCommissioningWindow` answered as accepted and
                // no window standing a moment later - `WindowStatus` 0, `AdminFabricIndex` 0, and no `_matterc._udp`
                // advertisement (`CM=0`) - while the same command one minute later at a different work factor left a
                // window the device then reported open. A decline is not a refusal here: nothing is answered with an
                // error code, which is exactly what makes it worth simulating, because a commissioner that reads only
                // the command's status believes it opened something.
                val offeredIterations = fields?.intAt(3)?.toInt()
                val offeredSalt = fields?.byteStringAt(4)
                val declines = when (declinesWindowOpen) {
                    WindowDecline.NONE -> false
                    WindowDecline.EVERYTHING -> true
                    WindowDecline.ANNOUNCED_PARAMETERS ->
                        offeredIterations == iterations && offeredSalt?.contentEquals(salt) == true
                }
                if (declines) {
                    // Accepted, and nothing remembered. The response is this branch's value exactly as the accept
                    // path answers with its own: a device that declines this command still answers it, which is the
                    // whole reason the decline is hard for a commissioner to notice.
                    declinedWindowOpens++
                    noError()
                } else {
                    commissioningWindowSeconds = fields?.intAt(0)?.toInt()
                    windowVerifier = fields?.byteStringAt(1)
                    windowDiscriminator = fields?.intAt(2)?.toInt()
                    windowIterations = fields?.intAt(3)?.toInt()
                    windowSalt = fields?.byteStringAt(4)
                    windowOpeningFabricIndex = invokingSessionId?.let { fabricIndexOf(it) } ?: NO_FABRIC
                    windowOpeningVendorId = fabricAt(windowOpeningFabricIndex)?.vendorId ?: NO_FABRIC
                    windowStatus = 1 // CommissioningWindowStatusEnum::EnhancedWindowOpen
                    advertising = true // §11.19.2, as for the basic variant: the window is what the advertisement means
                    noError()
                }
            }
            cluster == CLUSTER_ADMIN && command == 0x02 -> {
                // `RevokeCommissioning` ends a window and nothing else, and with no window open it is refused
                // rather than allowed to succeed quietly: `AdministratorCommissioningLogic.cpp:109-114` expires any
                // transaction a PASE session still holds and then answers `kWindowNotOpen` when no window was open
                // to close. That distinction is what a caller needs, because a run that revoked in order to reopen
                // has succeeded either way and only a different refusal means its own command went wrong. The
                // window's stored material goes with the window, as `CloseCommissioningWindow` discards it, and the
                // advertisement goes too (§11.19.2: the advertisement is the window).
                if (windowStatus == 0) {
                    errorResponse(ADMIN_WINDOW_NOT_OPEN, "no commissioning window was open to revoke")
                } else {
                    windowStatus = 0
                    windowVerifier = null
                    windowDiscriminator = null
                    windowIterations = null
                    windowSalt = null
                    commissioningWindowSeconds = null
                    advertising = false
                    noError()
                }
            }
            cluster == CLUSTER_NETWORK && command == 0x00 -> {
                scanNetworksSeen = true
                if (scanIgnoredCopies > 0) {
                    // Swallowed whole: no answer and no acknowledgement of the request, which is the silence a
                    // radio that is still scanning produces on the wire.
                    scanIgnoredCopies--
                    return
                }
                scanResponse()
            }
            cluster == CLUSTER_NETWORK && command == 0x02 -> {
                if (busyReplies > 0) {
                    busyReplies--
                    networkResponse(0x9C, "still working on the last command")
                } else {
                    wifiSsid = fields?.byteStringAt(0)?.toString(Charsets.UTF_8)
                    wifiCredentials = fields?.byteStringAt(1)
                    wifiBreadcrumb = fields?.intAt(2) ?: -1
                    wifiSsid?.let { if (it !in stagedNetworkIds) stagedNetworkIds += it }
                    networkResponse(0)
                }
            }
            cluster == CLUSTER_NETWORK && command == 0x03 -> {
                if (busyReplies > 0) {
                    busyReplies--
                    networkResponse(0x9C, "still working on the last command")
                } else {
                    // The reference driver answers a dataset it cannot parse, or one that is not
                    // commissioned, with `OutOfRange` (`GenericNetworkCommissioningThreadDriver.cpp`'s
                    // `AddOrUpdateNetwork`), so this fixture does the same rather than inventing a status.
                    val dataset = fields?.byteStringAt(0)
                    // The Thread command carries two fields - the dataset at 0 and the breadcrumb at 1 -
                    // where the Wi-Fi command carries three (ssid, credential, breadcrumb).
                    val breadcrumb = fields?.intAt(1) ?: -1
                    val parsed = dataset?.let { runCatching { ThreadOperationalDataset.parse(it) }.getOrNull() }
                    if (dataset == null || parsed == null) {
                        networkResponse(NetworkCommissioningStatus.OUT_OF_RANGE, "the dataset is not one this driver can stage")
                    } else {
                        threadStagedDataset = dataset
                        threadStagedNetworkId = parsed.extendedPanId
                        threadBreadcrumb = breadcrumb
                        networkResponse(0)
                    }
                }
            }
            cluster == CLUSTER_NETWORK && command == 0x04 -> {
                // §11.9.7.6: an id this device never staged is answered inside the response - `NetworkIdNotFound` -
                // rather than by a status, while refusing to give up an entry it does hold is the cluster's own
                // status, and a rollback that the device refused is exactly what the next attempt has to meet.
                val target = fields?.byteStringAt(0)
                val stagedThread = threadStagedNetworkId
                when {
                    target != null && stagedThread != null && target.contentEquals(stagedThread) -> {
                        if (removeStatus != 0) networkResponse(removeStatus, "still holding the staged entry")
                        else {
                            threadStagedNetworkId = null
                            threadStagedDataset = null
                            threadConnectedNetworkId = null
                            removedThreadNetworkId = target
                            networkResponse(0)
                        }
                    }
                    else -> {
                        val ssid = target?.toString(Charsets.UTF_8)
                        when {
                            ssid == null || ssid !in stagedNetworkIds ->
                                networkResponse(NETWORK_ID_NOT_FOUND, "no stored network \"$ssid\"")
                            removeStatus != 0 -> networkResponse(removeStatus, "still holding the staged entry")
                            else -> {
                                stagedNetworkIds.remove(ssid)
                                removedNetworkId = ssid
                                networkResponse(0)
                            }
                        }
                    }
                }
            }
            cluster == CLUSTER_NETWORK && command == 0x06 -> {
                if (busyReplies > 0) {
                    busyReplies--
                    networkResponse(0x9C, "still working on the last command")
                } else {
                    val target = fields?.byteStringAt(0)
                    // A refused association leaves the device where it was: the entry stays staged inside the armed
                    // transaction and the refusal is what the state attributes carry afterwards. The one exception is
                    // the supplicant that answers early and associates anyway.
                    val stagedThread = threadStagedNetworkId
                    if (target != null && stagedThread != null && target.contentEquals(stagedThread)) {
                        if (connectStatus == 0 || joinRefusedButCompletes) threadConnectedNetworkId = target
                    } else {
                        val ssid = target?.toString(Charsets.UTF_8)
                        if (connectStatus == 0 || joinRefusedButCompletes) connectedNetworkId = ssid
                    }
                    if (connectStatus != 0) {
                        lastNetworkingStatus = connectStatus
                        lastNetworkId = target
                    }
                    networkResponse(connectStatus)
                }
            }
            else -> {
                respondRejected(msg, cluster, command, ImStatus.UNSUPPORTED_COMMAND)
                return
            }
        }
        answerInvoke(msg, endpoint, cluster, command, data)
    }

    /** Wraps a command's fields in the InvokeResponse structure and sends them to [request]. */
    private suspend fun answerInvoke(request: ReceivedMessage, endpoint: Int, cluster: Int, command: Int, data: TlvWriter.() -> Unit) {
        val payload = buildTlv {
            anonymousStruct {
                array(1) {
                    // InvokeResponseElement = {0: CommandDataIB{0: path, 1: fields}} — the
                    // response entry wraps the IB one level deeper than a request does.
                    openContainer(TlvTags.anonymous(), TlvType.LIST)
                    openContainer(TlvTags.context(0), TlvType.LIST)
                    commandPath(0, endpoint, cluster, command)
                    openContainer(TlvTags.context(1), TlvType.LIST)
                    data()
                    closeContainer()
                    closeContainer()
                    closeContainer()
                }
            }
        }
        respond(request, InteractionOpcode.INVOKE_RESPONSE, Protocol.INTERACTION_MODEL, payload, secured = true)
    }

    private fun noError(): TlvWriter.() -> Unit = {
        putUIntWidth(TlvTags.context(0), 0, 1)
        putUtf8(TlvTags.context(1), "")
    }

    /** `GeneralCommissioningCommandStatus`: a cluster error code with the device's own explanation. */
    private fun errorResponse(code: Int, debugText: String): TlvWriter.() -> Unit = {
        putUIntWidth(TlvTags.context(0), code.toLong(), 1)
        putUtf8(TlvTags.context(1), debugText)
    }
    /** `SetTCAcknowledgementsResponse`: one field, no debug slot (`controller-clusters.matter:1776-1778`). */
    private fun tcResponse(errorCode: Int): TlvWriter.() -> Unit = {
        putUIntWidth(TlvTags.context(0), errorCode.toLong(), 1)
    }

    /**
     * Why the commit has to refuse, in this cluster's own numbering, or null when it can go through. Asking and
     * unheard is one code; a device that expected an acceptance and got none is another; an acceptance the device has
     * since outgrown is a third (`GeneralCommissioningCluster.cpp:474-512`).
     */
    private fun termsCommitRefusal(): Pair<Int, String>? {
        if (!gatesCommitOnTerms || termsAcceptedVersion == null) return null
        val acknowledged = termsAcknowledgement?.first
        return when {
            acknowledged == null && termsRequired ->
                TC_ACKNOWLEDGEMENTS_NOT_RECEIVED to "required terms were never acknowledged"
            acknowledged == null ->
                TC_REQUIRED_NOT_ACCEPTED to "the device was asking and this session brought nothing"
            acknowledged < (termsMinRequiredVersion ?: 0) ->
                TC_MIN_VERSION_NOT_MET to
                    "the accepted version $acknowledged is below the minimum ${termsMinRequiredVersion} now required"
            else -> null
        }
    }


    /** `NetworkCommissioningCommandStatus`: status octet, optional debug text, optional error value. */
    private fun networkResponse(status: Int, text: String? = null): TlvWriter.() -> Unit = {
        putUIntWidth(TlvTags.context(0), status.toLong(), 1)
        putUtf8(TlvTags.context(1), text ?: if (status == 0) "" else "join failed")
        putUIntWidth(TlvTags.context(2), 0, 2)
    }

    private fun scanResponse(): TlvWriter.() -> Unit = {
        putUIntWidth(TlvTags.context(0), 0, 1)
        putUtf8(TlvTags.context(1), "")
        array(2) {
            for ((ssid, security, rssi) in scanResults) {
                openContainer(TlvTags.anonymous(), TlvType.LIST)
                putUInt(TlvTags.context(0), security.toLong())
                putByteString(TlvTags.context(1), ssid.toByteArray(Charsets.UTF_8))
                putByteString(TlvTags.context(2), ByteArray(6) { (0x20 + (ssid.hashCode() shr (8 * it))).toByte() })
                putUInt(TlvTags.context(3), 6)
                putUInt(TlvTags.context(4), 1)
                putInt(TlvTags.context(5), rssi.toLong())
                closeContainer()
            }
        }
    }

    /**
     * Answers an invocation with a status. `clusterStatus` is the cluster-specific code a firmware sends beside a
     * general `FAILURE`; without it the answer is a general code alone, which is what a device rejecting the message
     * rather than the command does. `debugTextAtTop` reproduces firmware that answers the refusal reason as a field
     * of the response instead of a field of the entry.
     */
    private suspend fun respondRejected(
        msg: ReceivedMessage,
        cluster: Int,
        command: Int,
        status: Int,
        clusterStatus: Int? = null,
        debugTextAtTop: String? = null,
    ) {
        val payload = buildTlv {
            anonymousStruct {
                array(1) {
                    // InvokeResponseElement = {1: CommandStatusIB{0: path, 1: StatusIB{0: general, 1: cluster}}}.
                    openContainer(TlvTags.anonymous(), TlvType.LIST)
                    openContainer(TlvTags.context(1), TlvType.LIST)
                    commandPath(0, 0, cluster, command)
                    openContainer(TlvTags.context(1), TlvType.LIST)
                    putUIntWidth(TlvTags.context(0), status.toLong(), 1)
                    clusterStatus?.let { putUIntWidth(TlvTags.context(1), it.toLong(), 1) }
                    closeContainer()
                    closeContainer()
                    closeContainer()
                }
                debugTextAtTop?.let { putByteString(TlvTags.context(4), it.toByteArray()) }
            }
        }
        respond(msg, InteractionOpcode.INVOKE_RESPONSE, Protocol.INTERACTION_MODEL, payload, secured = true)
    }

    private suspend fun handleRead(msg: ReceivedMessage, root: TlvNode) {
        val paths = root.child(0)?.children ?: listOf()
        val eventPaths = root.child(1)?.children ?: listOf()
        // A read this firmware cannot serve at all - it asked for events, and there is nowhere to look them up - is
        // not answered with an empty list. The read handler fails, and a failed read is answered with a status for the
        // whole exchange (`ReadHandler.cpp:203-212`), which is the shape a caller has to be able to tell apart from
        // "looked, found nothing".
        if (eventPaths.isNotEmpty() && !hasEventStore && paths.isEmpty()) {
            respondImStatus(msg, ImStatus.INVALID_ACTION)
            return
        }
        // The rig for "the install has no transport left": once this device has joined, the ServerList read goes
        // unanswered - the commissioning link is silent for the one question the run asks to learn whether it still
        // exists - while every other exchange keeps its answer.
        if (dropServerListReadsAfterJoin && connectedNetworkId != null &&
            paths.any { (it.intAt(3)?.toInt() ?: -1) == 0x001D && (it.intAt(4)?.toInt() ?: -1) == 0x0001 }
        ) {
            return
        }
        // A read asking for the interface list is answered as a chunked report when the knob is on: one interface
        // per message, the first carrying the flag that owes an answer, the second held until that answer arrives
        // (see [servesNetworkInterfacesChunked]).
        if (servesNetworkInterfaces && servesNetworkInterfacesChunked && eventPaths.isEmpty() &&
            paths.any { (it.intAt(3)?.toInt() ?: -1) == 0x0033 && (it.intAt(4)?.toInt() ?: -1) == 0x0000 }
        ) {
            respond(
                msg, InteractionOpcode.REPORT_DATA, Protocol.INTERACTION_MODEL,
                interfaceReport("wlan0", reportedIpv4, moreFollows = true), secured = true,
            )
            pendingChunkedReport = interfaceReport("wlan1", nextReportedIpv4(), moreFollows = false)
            return
        }

        val payload = buildTlv {
            anonymousStruct {
                if (paths.isNotEmpty()) {
                    array(1) {
                        for (p in paths) {
                            val endpoint = p.intAt(2)?.toInt() ?: 0
                            val cluster = p.intAt(3)?.toInt() ?: continue
                            val attribute = p.intAt(4)?.toInt() ?: continue
                            openContainer(TlvTags.anonymous(), TlvType.LIST)
                            val value = handledValue(cluster, attribute)
                            if (value != null) {
                                list(1) { // AttributeDataIB: {0: dataVersion, 1: path, 2: data}
                                    putUIntWidth(TlvTags.context(0), 1, 4)
                                    attributePath(1, endpoint, cluster, attribute)
                                    value(this, TlvTags.context(2))
                                }
                            } else {
                                list(0) { // AttributeStatusIB: {0: path, 1: status}
                                    attributePath(0, endpoint, cluster, attribute)
                                    putUIntWidth(TlvTags.context(1), ImStatus.UNSUPPORTED_ATTRIBUTE.toLong(), 1)
                                }
                            }
                            closeContainer()
                        }
                    }
                }
                if (eventPaths.isNotEmpty()) {
                    eventReports(eventPaths, fabricIndexOf(msg.sessionId))
                }
            }
        }
        respond(msg, InteractionOpcode.REPORT_DATA, Protocol.INTERACTION_MODEL, payload, secured = true)
    }

    /**
     * One `ReportMessage` carrying exactly one `NetworkInterfaces` entry - an `AttributeDataIB` for path 0/0x33/0
     * whose data array holds a single interface. `MoreChunkedMessages` (context tag 3) is the promise that another
     * message follows, and the debt this device collects before it sends one.
     */
    private fun interfaceReport(name: String, ipv4: String?, moreFollows: Boolean): ByteArray = buildTlv {
        anonymousStruct {
            array(1) {
                openContainer(TlvTags.anonymous(), TlvType.LIST)
                list(1) { // AttributeDataIB: {0: dataVersion, 1: path, 2: data}
                    putUIntWidth(TlvTags.context(0), 1, 4)
                    attributePath(1, 0, 0x0033, 0x0000)
                    openContainer(TlvTags.context(2), TlvType.ARRAY)
                    openContainer(TlvTags.anonymous(), TlvType.LIST)
                    putUtf8(TlvTags.context(0), name)
                    putBool(TlvTags.context(1), true)
                    if (ipv4 != null) {
                        openContainer(TlvTags.context(5), TlvType.ARRAY)
                        putByteString(
                            TlvTags.anonymous(),
                            ByteArray(ipv4ElementLength) { i ->
                                val parts = ipv4.split('.')
                                if (i < parts.size) parts[i].toInt().toByte() else 0
                            },
                        )
                        closeContainer()
                    }
                    closeContainer()
                    closeContainer()
                }
                closeContainer()
            }
            if (moreFollows) putBool(TlvTags.context(3), true)
        }
    }

    /** The reported address with its last octet moved on, so a second chunk's interface has its own. */
    fun nextReportedIpv4(): String {
        val octets = reportedIpv4.split('.').mapTo(mutableListOf()) { it.toInt() }
        octets[3] += 1
        return octets.joinToString(".")
    }


    /**
     * The `EventReports` array (§10.6.14: an `EventReportIB` is `{0: EventStatusIB, 1: EventDataIB}`, and the two are
     * the only answers there are). A path this device logs nothing for is answered with a status entry rather than by
     * omitting the line: `UnsupportedEvent` for a cluster or event number this firmware has never heard of, and a
     * silently-dropped entry for a path it does implement and simply has nothing to say about - which is the
     * difference between "no such event" and "no such event *yet*", and the reason the report carries statuses at all.
     */
    private fun TlvWriter.eventReports(eventPaths: List<TlvNode>, readerFabric: Int) {
        val visible = eventLog.filter { it.fabricIndex == null || it.fabricIndex == readerFabric }
        array(2) {
            for (p in eventPaths) {
                val endpoint = p.intAt(1)?.toInt() ?: 0
                val cluster = p.intAt(2)?.toInt() ?: continue
                val event = p.intAt(3)?.toInt() ?: continue
                val match = visible.firstOrNull {
                    it.endpoint == endpoint && it.cluster == cluster && it.event == event
                }
                openContainer(TlvTags.anonymous(), TlvType.STRUCTURE)
                if (match == null) {
                    if (cluster != CLUSTER_BASIC_INFORMATION || event > BASIC_INFORMATION_LAST_EVENT) {
                        openContainer(TlvTags.context(0), TlvType.STRUCTURE) // EventStatusIB
                        eventPath(0, endpoint, cluster, event)
                        putUIntWidth(TlvTags.context(1), ImStatus.UNSUPPORTED_EVENT.toLong(), 1)
                        closeContainer()
                    }
                } else {
                    openContainer(TlvTags.context(1), TlvType.STRUCTURE) // EventDataIB
                    eventPath(0, endpoint, cluster, event)
                    putUIntWidth(TlvTags.context(1), match.number, 4)
                    putUIntWidth(TlvTags.context(2), 0, 1) // priority: critical
                    putUIntWidth(TlvTags.context(3), match.epochMillis, 8)
                    openContainer(TlvTags.context(7), TlvType.STRUCTURE)
                    match.fields(this, TlvTags.anonymous())
                    closeContainer()
                    closeContainer()
                }
                closeContainer()
            }
        }
    }

    /** `EventPathIB` as it appears inside a report: the same list the request carried, at the report's own tag. */
    private fun TlvWriter.eventPath(tag: Int, endpoint: Int, cluster: Int, event: Int) {
        openContainer(TlvTags.context(tag), TlvType.LIST)
        putUIntWidth(TlvTags.context(1), endpoint.toLong(), 2)
        putUIntWidth(TlvTags.context(2), cluster.toLong(), 4)
        putUIntWidth(TlvTags.context(3), event.toLong(), 4)
        closeContainer()
    }

    /**
     * What this device's `Networks` attribute says: what it is on first, then what it holds and is not on.
     * [reportsConnectedAs] replaces the first half wholesale, which is how a test makes the reported state disagree
     * with a join command this device accepted.
     */
    private fun reportedNetworks(): List<Pair<ByteArray, Boolean>> {
        val out = mutableListOf<Pair<ByteArray, Boolean>>()
        val held = LinkedHashSet<String>()
        reportsConnectedAs?.let { held += it }
        connectedNetworkId?.let { held += it }
        held += stagedNetworkIds
        val connected: Set<String> = (reportsConnectedAs ?: connectedNetworkId)?.let { setOf(it) } ?: emptySet()
        for (id in held) out += id.toByteArray(Charsets.UTF_8) to (id in connected)
        // The Thread entry rides as the raw extended PAN ID, which is what the device's driver reports
        // out of `GetNetworks` - not a rendering of it.
        threadStagedNetworkId?.let { id -> out += id to id.contentEquals(threadConnectedNetworkId) }
        return out
    }

    /** The attributes this device implements; everything else is answered as unsupported. */
    private fun handledValue(cluster: Int, attribute: Int): ((TlvWriter, TlvTag) -> Unit)? = when {
        // `BasicCommissioningInfo`, flat as the bench unit reports it: an extra wrapper structure here would hide a
        // client that unwraps one level too many, which is how the armed window came to be shortened on hardware.
        cluster == CLUSTER_GENERAL && attribute == 0x0001 && publishesFailSafeLimits -> { w, tag ->
            w.openContainer(tag, TlvType.STRUCTURE)
            w.putUIntWidth(TlvTags.context(0), FAIL_SAFE_WINDOW_SECONDS.toLong(), 2)
            w.putUIntWidth(TlvTags.context(1), 180, 2)
            w.closeContainer()
        }
        // The terms-and-conditions attributes, served only where this device has something to say. Each null is the
        // attribute being absent, which the client reads as a status and answers with "no terms" - the common shape,
        // and the reason a run must not simply assume a write is wanted.
        cluster == CLUSTER_GENERAL && attribute == 0x0005 && termsAcceptedVersion != null -> { w, tag ->
            w.putUIntWidth(tag, termsAcceptedVersion!!.toLong(), 2)
        }
        cluster == CLUSTER_GENERAL && attribute == 0x0006 && termsMinRequiredVersion != null -> { w, tag ->
            w.putUIntWidth(tag, termsMinRequiredVersion!!.toLong(), 2)
        }
        cluster == CLUSTER_GENERAL && attribute == 0x0007 && termsAcknowledgement != null -> { w, tag ->
            w.putUIntWidth(tag, termsAcknowledgement!!.second.toLong(), 2)
        }
        cluster == CLUSTER_GENERAL && attribute == 0x0008 && termsAcceptedVersion != null -> { w, tag ->
            w.putBool(tag, termsRequired)
        }
        cluster == CLUSTER_GENERAL && attribute == 0x0009 && termsUpdateDeadline != null -> { w, tag ->
            w.putIntWidth(tag, termsUpdateDeadline!!, 4)
        }
        // The Time Synchronization cluster (0x0038, `controller-clusters.matter:2476`): the FeatureMap is the gate a
        // commissioner checks before spending a write, `UTCTime` (0) is what the write is meant to land in, and
        // `granularity` (1) is the claim the write makes beside it. Everything else in this cluster's attribute table
        // (`:2565-2576`) is optional, and a device that keeps no time zone has nothing to serve from it.
        cluster == CLUSTER_TIME && attribute == 0xFFFC -> { w, tag -> w.putUInt(tag, 1) }              // FeatureMap
        cluster == CLUSTER_TIME && attribute == 0x0000 && utcTime != null -> { w, tag ->               // UTCTime
            w.putIntWidth(tag, utcTime!!, 8)
        }
        cluster == CLUSTER_TIME && attribute == 0x0001 -> { w, tag -> w.putUIntWidth(tag, 2, 1) }      // granularity: seconds
        // Where this unit may be installed (§11.10.5.2): served from the same value the write below validates
        // against, so a read and a refusal can never disagree. The reference reads the attribute out of its
        // configuration manager and answers a read failure with a bare `Failure` (`:591-595`); a device that always
        // answers, as this one does, is the shape every commissioning path expects.
        cluster == CLUSTER_GENERAL && attribute == 0x0003 -> { w, tag ->                          // LocationCapability
            w.putUIntWidth(tag, locationCapability.toLong(), 1)
        }
        cluster == CLUSTER_NETWORK && attribute == 0xFFFC -> { w, tag -> w.putUInt(tag, 0b11) }      // FeatureMap: Wi-Fi
        cluster == CLUSTER_NETWORK && attribute == 0x0001 -> { w, tag ->                             // Networks
            // The entries this device holds, with the `connected` flag from its own state. A fixed fiction here is a
            // fixture that hides a join the run never made, and the run now reads this attribute to decide whether
            // the device is on the network it was told to join.
            w.openContainer(tag, TlvType.ARRAY)
            for ((networkId, connected) in reportedNetworks()) {
                w.openContainer(TlvTags.anonymous(), TlvType.LIST)
                w.putByteString(TlvTags.context(0), networkId)
                w.putBool(TlvTags.context(1), connected)
                w.closeContainer()
            }
            w.closeContainer()
        }
        // Why the last attempt failed (§11.9.6.7). Absent until something has failed, so that a run reading these
        // before any refusal gets an absent answer and not a zero it has to interpret.
        cluster == CLUSTER_NETWORK && attribute == 0x0005 && lastNetworkingStatus != null -> { w, tag ->
            w.putUIntWidth(tag, lastNetworkingStatus!!.toLong(), 1)
        }
        cluster == CLUSTER_NETWORK && attribute == 0x0006 && lastNetworkId != null -> { w, tag ->
            w.putByteString(tag, lastNetworkId!!)
        }
        cluster == CLUSTER_NETWORK && attribute == 0x0007 && lastConnectErrorValue != null -> { w, tag ->
            w.putIntWidth(tag, lastConnectErrorValue!!, 4)
        }
        // The two patience windows this device claims for itself (§11.9.6.3, §11.9.6.4).
        cluster == CLUSTER_NETWORK && attribute == 0x0002 && advertisedScanSeconds > 0 -> { w, tag ->
            w.putUIntWidth(tag, advertisedScanSeconds.toLong(), 2)
        }
        cluster == CLUSTER_NETWORK && attribute == 0x0003 && advertisedConnectSeconds > 0 -> { w, tag ->
            w.putUIntWidth(tag, advertisedConnectSeconds.toLong(), 2)
        }
        cluster == CLUSTER_NETWORK && attribute == 0x0004 -> { w, tag -> w.putBool(tag, interfaceEnabled) } // InterfaceEnabled
        // The two tables a run may only read, never write: one access-control entry, and more group assignments than
        // the device holds key material for - the shape of a CASE session that establishes and then cannot decrypt a
        // thing it sent (§7.5, §7.6 of the message reference). A run that fails the handshake has these numbers to
        // report, and this device is the only witness to them.
        cluster == CLUSTER_ACCESS_CONTROL && attribute == 0x0000 -> { w, tag ->
            w.openContainer(tag, TlvType.ARRAY)
            w.openContainer(TlvTags.anonymous(), TlvType.LIST)
            w.putUInt(TlvTags.context(0), 1)
            w.closeContainer()
            w.closeContainer()
        }
        cluster == CLUSTER_GROUP_KEY_MANAGEMENT && attribute == 0x0000 -> { w, tag ->
            w.openContainer(tag, TlvType.ARRAY)
            repeat(2) {
                w.openContainer(TlvTags.anonymous(), TlvType.LIST)
                w.putUInt(TlvTags.context(0), (1 + it).toLong())
                w.closeContainer()
            }
            w.closeContainer()
        }
        cluster == CLUSTER_GROUP_KEY_MANAGEMENT && attribute == 0x0001 -> { w, tag ->
            w.openContainer(tag, TlvType.ARRAY)
            w.openContainer(TlvTags.anonymous(), TlvType.LIST)
            w.putUInt(TlvTags.context(0), 1)
            w.closeContainer()
            w.closeContainer()
        }
        cluster == CLUSTER_GENERAL && attribute == 0xFFF9 -> { w, tag ->                             // AcceptedCommandList
            w.openContainer(tag, TlvType.ARRAY)
            // `SetTCAcknowledgements` is only in the list of a device that carries terms at all.
            val commands = if (termsAcceptedVersion != null) intArrayOf(0x00, 0x02, 0x04, 0x06) else intArrayOf(0x00, 0x02, 0x04)
            for (command in commands) w.putUInt(TlvTags.anonymous(), command.toLong())
            w.closeContainer()
        }
        cluster == CLUSTER_NETWORK && attribute == 0xFFF9 -> { w, tag ->                             // AcceptedCommandList
            w.openContainer(tag, TlvType.ARRAY)
            // 0x03 is `AddOrUpdateThreadNetwork`: this device stages a Thread dataset beside its Wi-Fi
            // credentials, so the list carries it the way a dual-interface device's does.
            for (command in intArrayOf(0x00, 0x02, 0x03, 0x04, 0x06)) w.putUInt(TlvTags.anonymous(), command.toLong())
            w.closeContainer()
        }
        // ---- OperationalCredentials (0x003E), the read side of the commissionee role -----------------------------
        // Reads are answered unfiltered: `fabricFiltered` is not carried into this fixture, and an unfiltered read
        // asks for every slot by definition (§8.9.2), which is what this app's `readout` sends.
        cluster == CLUSTER_OPERATIONAL_CREDENTIALS && attribute == 0x0000 -> { w, tag ->                            // NOCs
            w.openContainer(tag, TlvType.ARRAY)
            for (fabric in fabricSlots) w.putByteString(TlvTags.anonymous(), fabric.operationalCertificate)
            w.closeContainer()
        }
        cluster == CLUSTER_OPERATIONAL_CREDENTIALS && attribute == 0x0001 -> { w, tag ->                            // Fabrics
            w.openContainer(tag, TlvType.ARRAY)
            for (fabric in fabricSlots) writeFabricDescriptor(w, fabric)
            w.closeContainer()
        }
        cluster == CLUSTER_OPERATIONAL_CREDENTIALS && attribute == 0x0002 -> { w, tag ->                             // SupportedFabrics
            w.putUIntWidth(tag, MAX_FABRICS.toLong(), 1)
        }
        cluster == CLUSTER_OPERATIONAL_CREDENTIALS && attribute == 0x0003 -> { w, tag ->                            // CommissionedFabrics
            w.putUIntWidth(tag, commissionedFabrics.toLong(), 1)
        }
        cluster == CLUSTER_OPERATIONAL_CREDENTIALS && attribute == 0x0004 -> { w, tag ->                      // TrustedRootCertificates
            w.openContainer(tag, TlvType.ARRAY)
            for (root in trustedRootCertificates) w.putByteString(TlvTags.anonymous(), root)
            w.closeContainer()
        }
        cluster == CLUSTER_OPERATIONAL_CREDENTIALS && attribute == 0x0005 -> { w, tag ->                            // CurrentFabricIndex
            w.putUIntWidth(tag, invokingFabricIndex.toLong(), 1)
        }
        cluster == CLUSTER_OPERATIONAL_CREDENTIALS && attribute == 0xFFFC -> { w, tag ->                             // FeatureMap
            w.putUInt(tag, 0b11)                                                                                     // 1: Client, 0: Root/PCAs
        }
        cluster == CLUSTER_OPERATIONAL_CREDENTIALS && attribute == 0xFFF9 -> { w, tag ->                        // AcceptedCommandList
            w.openContainer(tag, TlvType.ARRAY)
            for (command in intArrayOf(0x00, 0x02, 0x04, 0x06, 0x09, 0x0A, 0x0B)) w.putUInt(TlvTags.anonymous(), command.toLong())
            w.closeContainer()
        }
        cluster == 0x001D && attribute == 0x0001 -> { w, tag ->                                    // Descriptor.ServerList
            w.openContainer(tag, TlvType.ARRAY)
            val served = intArrayOf(
                0x001D, CLUSTER_ACCESS_CONTROL, CLUSTER_GROUP_KEY_MANAGEMENT, 0x0030, 0x0031,
                CLUSTER_OPERATIONAL_CREDENTIALS, CLUSTER_ADMIN,
            ) +
                (if (servesNetworkInterfaces) intArrayOf(0x0033) else intArrayOf())
            for (id in served) w.putUInt(TlvTags.anonymous(), id.toLong())
            w.closeContainer()
        }
        cluster == 0x0033 && attribute == 0x0000 && servesNetworkInterfaces -> { w, tag ->              // NetworkInterfaces
            w.openContainer(tag, TlvType.ARRAY)
            w.openContainer(TlvTags.anonymous(), TlvType.LIST)
            w.putByteString(TlvTags.context(0), "wlan0".toByteArray(Charsets.UTF_8))
            w.putBool(TlvTags.context(1), true)
            w.openContainer(TlvTags.context(5), TlvType.ARRAY)
            for (name in enumeratedIpv4s + reportedIpv4) {
                w.putByteString(
                    TlvTags.anonymous(),
                    ByteArray(ipv4ElementLength) { i ->
                        val parts = name.split('.')
                        if (i < parts.size) parts[i].toInt().toByte() else 0
                    },
                )
            }
            w.closeContainer()
            w.closeContainer()
            w.closeContainer()
        }
        cluster == CLUSTER_ADMIN && attribute == 0xFFF9 -> { w, tag ->
            w.openContainer(tag, TlvType.ARRAY)
            for (command in intArrayOf(0x00, 0x01, 0x02)) w.putUInt(TlvTags.anonymous(), command.toLong())
            w.closeContainer()
        }
        // The measured unit's answers when it withholds the status: no value for `WindowStatus` - which reads as an
        // unsupported attribute, the same as publishing nothing - and typed zeroes for the two attributes that name
        // who opened a window. The zeroes are the point: a commissioner has to be able to tell a device that says
        // "nobody opened a window" from one that says nothing at all, and this is what the former looks like.
        cluster == CLUSTER_ADMIN && attribute == 0x0000 && !publishesWindowStatus -> null
        cluster == CLUSTER_ADMIN && attribute == 0x0001 && !publishesWindowStatus -> { w, tag ->
            w.putUIntWidth(tag, (if (windowStatus == 0) NO_FABRIC else windowOpeningFabricIndex).toLong(), 1)
        }
        cluster == CLUSTER_ADMIN && attribute == 0x0002 && !publishesWindowStatus -> { w, tag ->
            w.putUIntWidth(tag, (if (windowStatus == 0) NO_FABRIC else windowOpeningVendorId).toLong(), 1)
        }
        cluster == CLUSTER_ADMIN && attribute == 0x0000 -> { w, tag -> w.putUIntWidth(tag, windowStatus.toLong(), 1) }
        attribute == 0xFFFD -> { w, tag -> w.putUIntWidth(tag, 1, 2) }                                // ClusterRevision
        else -> null
    }

    private suspend fun handleWrite(msg: ReceivedMessage, root: TlvNode) {
        val entries = root.child(2)?.children ?: listOf()
        for (entry in entries) {
            // `WriteRequestIB`: one `AttributeDataIB` per entry - path at field 0, the written value at field 2. The
            // path is reached by position rather than by context tag: a sender that numbers its elements implicitly,
            // which a Matter encoder does inside a structure and the SDK's reader restores, arrives here with the
            // path's wrapper tag left anonymous, and this parser reports the tag it was given.
            val path = entry.children?.firstOrNull()
            val cluster = path?.intAt(3)?.toInt()
            val attribute = path?.intAt(4)?.toInt()
            if (cluster == CLUSTER_NETWORK && attribute == 0x0004) {
                // The same gate as the network commands (`NetworkCommissioningCluster.cpp:159` applies it to the
                // commands this cluster has; §11.9.7.1 hands a device `FAILSAFE_REQUIRED` for a state change that
                // arrives with no commissioning context). Enabling the interface is a state change, so a run that
                // writes it ahead of `ArmFailSafe` is refused here rather than flattered.
                if (enforcesArmedTransaction() && !failSafeArmed) {
                    respondImStatus(msg, ImStatus.FAILSAFE_REQUIRED)
                    return
                }
                interfaceEnabledWrite = entry.child(2)?.boolean
                interfaceEnabledWrite?.let { interfaceEnabled = it }
            }
        }
        val payload = buildTlv {
            anonymousStruct {
                array(0) {
                    repeat(entries.size.coerceAtLeast(1)) {
                        openContainer(TlvTags.anonymous(), TlvType.LIST)
                        closeContainer() // empty entry: success
                    }
                }
            }
        }
        respond(msg, InteractionOpcode.WRITE_RESPONSE, Protocol.INTERACTION_MODEL, payload, secured = true)
    }

    // ---- framing ---------------------------------------------------------------------------------------------------

    private suspend fun respondStatus(
        msg: ReceivedMessage,
        protocolId: Int,
        report: StatusReport,
        secured: Boolean = true,
        sealOn: SecureSession? = null,
    ) = respond(msg, SecureChannelOpcode.STATUS_REPORT, protocolId, report.encode(), secured, sealOn)

    /**
     * Answers on the peer's exchange as responder, never with the initiator flag, sealed on the session the request
     * arrived on: a device that answers a CASE request with the keys of its PASE session is answered nothing back.
     * With [acknowledgesStandalone] the acknowledgement is its own zero-status Status Report carrying no A bit and
     * no acked counter, which is byte-for-byte what the bench device sent (`00 40 <exchange> <protocol> 00*8`); the
     * answer itself then leaves the A bit clear too.
     */
    private suspend fun respond(
        msg: ReceivedMessage,
        opcode: Int,
        protocolId: Int,
        payload: ByteArray,
        secured: Boolean,
        sealOn: SecureSession? = null,
    ) {
        if (acknowledgesStandalone && opcode != SecureChannelOpcode.STATUS_REPORT) {
            respond(
                msg, SecureChannelOpcode.STATUS_REPORT, protocolId,
                StatusReport.success(protocolId.toLong()).encode(), secured, sealOn,
            )
        }
        val exchange = ExchangeHeader(
            flags = if (acknowledgesStandalone) 0 else ExchangeFlags.ACK,
            opcode = opcode,
            exchangeId = msg.exchangeId,
            protocolId = protocolId,
            ackedMessageCounter = if (acknowledgesStandalone) null else msg.messageCounter,
        )
        val session = sealOn ?: if (secured) answeringSession(msg) else null
        val frame = if (session != null) {
            sealed(session.sendKey, session.localSessionId, session.localNodeId, exchange, payload)
        } else {
            val counter = unsecuredCounter++
            // Replies carry the initiator's ephemeral node id as their destination, as the SDK does.
            val packetHeader = encodePacketHeader(
                0,
                SecurityFlags.SESSION_TYPE_UNICAST,
                counter,
                destinationNodeId = initiatorNodeId,
            )
            packetHeader + exchange.encode() + payload
        }
        onSend(frame)
    }

    /**
     * The session a reply travels on: the one the request arrived on, else the first session this device holds, else
     * the keys the PASE handshake just derived. The last two cases are the state a commissioner leaves behind when
     * it seals its very first request with keys the device only finished computing a moment earlier.
     */
    private fun answeringSession(msg: ReceivedMessage): SecureSession? =
        sessionFor(msg.sessionId)?.keys
            ?: sessions.firstOrNull()?.keys
            ?: derivedKeys?.let {
                SecureSession(responderSessionId, initiatorSessionId, it.r2i, it.i2r, it.attestationChallenge)
            }

    /**
     * CCM* under a session key, with the nonce the record layer builds: flags, the counter, and the sender's node id
     * — all little-endian. A PASE session has no node id and so writes eight zero bytes there; a CASE session writes
     * its own, and a frame that omits it cannot be opened by the peer.
     */
    private fun sealed(
        sendKey: ByteArray,
        destinationSessionId: Int,
        sourceNodeId: Long,
        exchange: ExchangeHeader,
        payload: ByteArray,
    ): ByteArray {
        val counter = securedCounter++
        val packetHeader =
            encodePacketHeader(destinationSessionId, SecurityFlags.SESSION_TYPE_UNICAST, counter, sourceNodeId = sourceNodeId)
        val nonce = byteArrayOf(SecurityFlags.SESSION_TYPE_UNICAST.toByte()) + counter.leBytes(4) + sourceNodeId.leBytes(8)
        return packetHeader + MatterCrypto.ccmEncrypt(sendKey, nonce, packetHeader, exchange.encode() + payload)
    }

    private fun TlvWriter.commandPath(tagControl: Int, endpoint: Int, cluster: Int, command: Int) {
        openContainer(TlvTags.context(tagControl), TlvType.LIST)
        putUIntWidth(TlvTags.context(0), endpoint.toLong(), 2)
        putUIntWidth(TlvTags.context(1), cluster.toLong(), 2)
        putUIntWidth(TlvTags.context(2), command.toLong(), 2)
        closeContainer()
    }

    private fun TlvWriter.attributePath(tagControl: Int, endpoint: Int, cluster: Int, attribute: Int) {
        openContainer(TlvTags.context(tagControl), TlvType.LIST)
        putUIntWidth(TlvTags.context(2), endpoint.toLong(), 2)
        putUIntWidth(TlvTags.context(3), cluster.toLong(), 2)
        putUIntWidth(TlvTags.context(4), attribute.toLong(), 2)
        closeContainer()
    }

    companion object {

        /** The fail-safe window this device advertises and, when told to, enforces. */
        private const val FAIL_SAFE_WINDOW_SECONDS = 90

        /** `CommissioningErrorEnum`: the answer to a window longer than the device publishes, to a regulatory value
         *  outside the enum or outside this device's one published location (§11.10.7.4), and to a completion that
         *  arrives with no commissioning transaction open (§11.10.7.2, §11.10.7.6). */
        private const val OUTSIDE_RANGE = 0x01
        private const val NO_FAIL_SAFE = 0x03

        /** `RegulatoryLocationType` (`general-commissioning-cluster.xml`): a fixed placement, and the top of the
         *  range - `LocationCapability` and `RegulatoryConfig` both declare `max="0x02"`, so a 3 is outside the enum
         *  and not a wider answer. Indoor is the enum's zero and needs no name here: firmware that never sets the
         *  attribute is publishing it, which is why the reset value of a real device is a refusal for outdoor. */
        private const val LOCATION_OUTDOOR = 0x01
        private const val LOCATION_INDOOR_OUTDOOR = 0x02

        /** `ConfigurationManager::kMaxLocationLength` (`ConfigurationManager.h:70`): the exact length of the country
         *  code inside `SetRegulatoryConfig` (`GeneralCommissioningCluster.cpp:578-582`). */
        private const val MAX_LOCATION_LENGTH = 2

        /**
         * The terms answers of the same enum: 5, 6 and 7 are `kRequiredTCNotAccepted`,
         * `kTCAcknowledgementsNotReceived` and `kTCMinVersionNotMet` in the published table
         * (`controller-clusters.matter:1694-1703`), not the retired hardware/service-locator/session-interrupted
         * codes a pre-1.0 draft put there. `COMMISSIONING_OK` is the same enum's zero, which is what an accepted
         * acknowledgement answers with.
         */
        private const val TC_REQUIRED_NOT_ACCEPTED = 0x05
        private const val TC_ACKNOWLEDGEMENTS_NOT_RECEIVED = 0x06
        private const val TC_MIN_VERSION_NOT_MET = 0x07
        private const val COMMISSIONING_OK = 0x00

        /** `NetworkingStatus::NetworkIDNotFound` (§11.9.6.5): the id `RemoveNetwork` asked for was never staged. */
        private const val NETWORK_ID_NOT_FOUND = 0x03

        /** The interaction model revision this firmware stamps into the status reports it writes as TLV. */
        private const val IM_REVISION = 11

        /** `ScanNetworks`, `AddOrUpdateWiFiNetwork`, `AddOrUpdateThreadNetwork`, `RemoveNetwork`, `ConnectNetwork`:
         * the commands the specification hands a `FAILSAFE_REQUIRED` for (§11.9.7.1, §11.9.7.3, §11.9.7.4, §11.9.7.6,
         * §11.9.7.8). `SetRegulatoryConfig` and `ReorderNetwork` are not on that list, and a device that refuses
         * them as well is stricter than any clause entitles it to be.
         */
        private val FAIL_SAFE_GATED_COMMANDS = setOf(0x00, 0x02, 0x03, 0x04, 0x06)

        const val RESPONDER_SESSION_ID = 0x0002
        const val CLUSTER_GENERAL = 0x0030
        const val CLUSTER_NETWORK = 0x0031
        const val CLUSTER_ADMIN = 0x003C

        /** The Time zone and Daylight Saving cluster; its FeatureMap bit 0 is the clock step's gate. */
        const val CLUSTER_TIME = 0x0038

        /** `Basic Information`: the cluster that logs a fabric leaving (`Leave`, event 2). */
        const val CLUSTER_BASIC_INFORMATION = 0x0028

        /** `StartUp` 0, `ShutDown` 1, `Leave` 2, `ReachableChanged` 3: this device implements no other event. */
        const val BASIC_INFORMATION_LAST_EVENT = 3

        /** The cluster commissioning hands its credentials to, and the one every command below belongs to. */
        const val CLUSTER_OPERATIONAL_CREDENTIALS = 0x003E

        /** Fabric index 0 means "this request arrived on a session with no fabric" (`FabricTable::MatchSourceSessionId`). */
        private const val NO_FABRIC = 0

        /** Matter's undefined identifier, which a NOCSR asks for when the firmware names no ids of its own. */
        private const val UNDEFINED_ID = 0L
        private const val UNDEFINED_NODE_ID = -1L

        /** `IPKValue` is the group key epoch as given: this tree has no label-KDF in front of it. */
        private const val IPK_LENGTH = 16

        /** `SupportedFabrics`: the build-time fabric-table size this fixture was compiled with. */
        private const val MAX_FABRICS = 5

        /** `UpdateFabricLabel`'s ceiling (`FabricTable.h:48`). */
        private const val LABEL_MAX_BYTES = FabricMaterial.LABEL_MAX_BYTES

        /** `VendorId` values the spec keeps out of commissioning (`0` and the reserved test range's end). */
        private const val RESERVED_VENDOR_ID = 0x90FF

        /** `FabricDescriptorStruct.fabricIndex` (`ClusterIds`/`FabricDescriptor` tag 254). */
        private const val FABRIC_INDEX_FIELD = 0xFE

        /** Access Control: the read-only table a run asks about when it has a session it cannot use. */
        const val CLUSTER_ACCESS_CONTROL = 0x001F

        /** Group Key Management: the other read-only table, holding group assignments and the keys behind them. */
        const val CLUSTER_GROUP_KEY_MANAGEMENT = 0x003F

        /** `CommissioningErrorEnum`: codes this device answers inside a `GeneralCommissioning` response. */
        /// `GeneralCommissioning` ErrorCode::BusyWithOtherAdmin.
        private const val BUSY_WITH_OTHER_ADMIN = 0x04
        private const val INVALID_AUTHENTICATION = 0x02

        /** `AdministratorCommissioning::StatusEnum::kWindowNotOpen`, the answer to a revoke with no window open. */
        private const val ADMIN_WINDOW_NOT_OPEN = 0x04

        /** `NodeOperationalCertStatusEnum`, the status space of `AddNOC`/`UpdateNOC`/`UpdateFabricLabel`/`RemoveFabric`. */
        private const val NODE_CERT_OK = 0x00
        private const val NODE_CERT_INVALID_PUBLIC_KEY = 0x01
        private const val NODE_CERT_INVALID_NODE_OP_ID = 0x02
        private const val NODE_CERT_INVALID_NOC = 0x03
        private const val KEY_USAGE_DIGITAL_SIGNATURE = 0x01
        private const val EKU_SERVER_AUTH = "1.3.6.1.5.5.7.3.1"
        private const val NODE_CERT_MISSING_CSR = 0x04
        private const val NODE_CERT_INVALID_ADMIN_SUBJECT = 0x06
        private const val NODE_CERT_FABRIC_CONFLICT = 0x09
        private const val NODE_CERT_LABEL_CONFLICT = 0x0A
        private const val NODE_CERT_INVALID_FABRIC_INDEX = 0x0B
    }
}
