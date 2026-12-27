package app.matterble.protocol.commission

import app.matterble.protocol.MatterException
import app.matterble.protocol.ble.MatterAdvertisement
import app.matterble.protocol.cluster.Clusters
import app.matterble.protocol.cluster.CommandStatus
import app.matterble.protocol.cluster.CommissioningError
import app.matterble.protocol.cluster.DeviceJoinState
import app.matterble.protocol.cluster.GeneralDiagnosticsClient
import app.matterble.protocol.cluster.GeneralCommissioningClient
import app.matterble.protocol.cluster.NetworkCommissioningClient
import app.matterble.protocol.cluster.NetworkId
import app.matterble.protocol.cluster.NetworkTarget
import app.matterble.protocol.cluster.JoinVerdict
import app.matterble.protocol.cluster.NetworkCommissioningStatus
import app.matterble.protocol.cluster.OperationalCredentialsClient
import app.matterble.protocol.cluster.RegulatoryLocationType
import app.matterble.protocol.cluster.supportsThread
import app.matterble.protocol.cluster.supportsWifi
import app.matterble.protocol.cluster.verdictOn
import app.matterble.protocol.cluster.CommissioningWindowStatus
import app.matterble.protocol.cluster.DeviceTrustReader
import app.matterble.protocol.cluster.TermsClient
import app.matterble.protocol.cluster.TimeSynchronizationClient
import app.matterble.protocol.im.ImClient
import app.matterble.protocol.msg.DeviceReportedException
import app.matterble.protocol.msg.ExchangeChannel
import app.matterble.protocol.msg.ImRejectedException
import app.matterble.protocol.msg.SessionParameters
import app.matterble.protocol.msg.ImStatus
import app.matterble.protocol.msg.InteractionOpcode
import app.matterble.protocol.msg.MrpConfig
import app.matterble.protocol.msg.SecureSession
import app.matterble.protocol.credentials.FabricMaterial
import app.matterble.protocol.net.MATTER_PORT
import app.matterble.protocol.net.PortAnswer
import app.matterble.protocol.net.PortVerdict
import app.matterble.protocol.securechannel.CaseRefusal
import app.matterble.protocol.securechannel.PaseCommissioner
import app.matterble.protocol.tlv.TlvNode
import app.matterble.protocol.toHex
import app.matterble.protocol.transport.MatterLink
import kotlinx.coroutines.delay

/**
 * Runs commissioning end to end: PASE over the supplied link, the fail-safe and regulatory steps, the network
 * staging and join, then the device's attestation, its NOCSR, the throwaway fabric this app mints, and
 * `CommissioningComplete` over the CASE session that fabric opens.
 *
 * The fabric install does not ride the link the device was commissioned over when the device has an address to
 * go to: a root certificate and a NOC together exceed the segments this class of firmware negotiates for
 * Bluetooth, and the unit under test drops the link over the resulting message. `openCommitSession` carries the
 * rule, the measurement behind it, and the fallback.
 *
 * A fail-safe is armed on every path: the window is what rolls a half-finished run back, which is the behaviour the
 * user wants, and §11.9.8.3 makes everything staged inside it tentative. The commit is the default because a device
 * that never commits keeps its commissioning mode, its armed window and its tentative configuration - and §11.10.7.6
 * lets only the fabric that armed the fail-safe end the transaction, which is why the fabric is installed before the
 * attempt rather than after it. A run asked not to complete (`completeCommissioning = false`) stops where this app's
 * first design stopped on a device that publishes no commissioning-window command: credentials staged, window held,
 * the next commissioner to take it from there.
 *
 * Completion travels over CASE as an administrator of that fabric, never over the passcode session: the server
 * refuses the latter for want of the administrator privilege (`VerifyOrReturnError` over the accessing fabric
 * index, `GeneralCommissioningCluster.cpp:527-543`), which is the `UNSUPPORTED_ACCESS` this app used to record
 * against the bench unit.
 */
class MatterProvisioner(
    private val link: MatterLink,
    /**
     * Whether the device answers the Matter port over the network, probed by address: it decides whether the next
     * commissioner will reach it over the network at all. Callers with no route to the network - a test, or a
     * device on a network the phone cannot reach - leave it out, and the run reports nothing about the port.
     */
    private val portProbe: ((String, Int) -> PortVerdict)? = null,
    /**
     * How the run reaches the address the device reported for the operational leg. The default keeps using [link]:
     * a commissioned device is still reachable on the transport it was commissioned over, and a phone with no route
     * into the network the device just joined has nothing else to try. A caller that does have such a route - the
     * app, once the device has answered on its own address - passes the factory that opens it, and CASE, the window
     * command and the fabric's removal all ride whatever link that yields.
     */
    private val operationalLink: ((String, Int) -> MatterLink)? = null,
    private val onProgress: (ProvisionEvent) -> Unit = {},
) {
    /** What the user handed this app: a pairing code, and the network to put the device on. */
    data class Request(
        /** The commissioning passcode from the device's label or QR code, 1..99999998. */
        val passcode: Int,
        /**
         * The network the device is asked to join: Wi-Fi credentials, or a Thread border router's
         * operational dataset. The staging loop branches on the type - which command stores the
         * credentials, and which identifier the device names the network by.
         */
        val network: NetworkTarget,
        /** Two-letter country code for `SetRegulatoryConfig`, as configured on the device at the factory. */
        val country: String,
        /** Indoor or outdoor placement, declared rather than measured (§11.18.2). */
        val location: Int = RegulatoryLocationType.INDOOR_OR_OUTDOOR,
        /**
         * Ends the run by expiring the fail-safe deliberately, which reverts what this run staged: the join and the
         * staged network go back with that timer (§11.9.8.3), so this is a give-up, not a hand-off. It is a give-up
         * in the fabric too: the run installs no fabric and opens no window, because the same expiry takes a pending
         * fabric back (§11.10.7.2.2) and a committed one it cannot remove again.
         */
        val expireFailsafeNow: Boolean = false,
        /**
         * Commit on the commissioning session when the operational handshake is refused, instead of stopping the run at
         * that stage as the reference does. A bench affordance and nothing else: it exists because a firmware lenient
         * about the commit's session type accepts the command on the session that installed the fabric, so a run whose
         * job is to leave a device on a fabric - against a responder that will not answer CASE - can say so rather than
         * lose the ordering the protocol otherwise keeps.
         */
        val tolerateNoCase: Boolean = false,
        /**
         * After a refused handshake, offer the CASE destination identifier derived a different way on each further
         * attempt ([app.matterble.protocol.credentials.DestinationIdVariants]) and report each answer. A device that
         * cannot match a fabric names none of the digest's five inputs, so this is how a run finds out whether the
         * device hashes one of them differently or holds no key to hash with; it costs one datagram per variant.
         */
        val probeCaseVariants: Boolean = false,
        /**
         * The old commit: `CommissioningComplete` over the PASE session this run already holds, which §11.10.7.6
         * refuses because the command must arrive on the fabric that armed the fail-safe. It is asked for only on
         * the one device this run does not commit - the one that publishes no commissioning-window command at all -
         * and the refusal the bench recorded (interaction-model status `0x7E`, `TEST-DEVICE.md`) is what that trail
         * records. Off, the same run says stage-and-hold instead of asking to be refused.
         */
        val completeCommissioning: Boolean = false,
        /**
         * The address this run's own machine holds on the network the device joined, when it can say one. It decides
         * only the *order* the device's reported addresses are dialed in ([reachableFirst]): a device that shares its
         * host's container bridges reports dead ends beside its real lease, and the run that dials the first one it
         * hears loses the fail-safe window to a read timeout.
         */
        val ownAddress: String? = null,
        /** Puts every plaintext message the device answers with into the trail; the frames on the link are sealed. */
        val traceMessages: Boolean = false,
    )

    /** What the run produced: the network the device joined, and what the next commissioner has to have. */
    data class Result(
        val session: SecureSession,
        /** The name of the network the device was asked to join: the SSID, or the Thread network name. */
        val networkName: String,
        /**
         * Whether the device's own `Networks` attribute named this network at the end of the run. False for the
         * device that accepts the join command and publishes no join state at all: the run has the command's
         * acceptance and nothing from the device, and a finish screen that reads the network back as a fact would
         * be quoting this app.
         */
        val joinConfirmed: Boolean,
        val scannedNetworks: List<NetworkCommissioningClient.ScanResult>,
        val completedCommissioning: Boolean,
        val storedNetworks: List<NetworkCommissioningClient.StoredNetwork>,
        val deviceNetworkInterfaceEnabled: Boolean?,
        /**
         * The address the device reported for itself: where the next commissioner has to point. Empty when the
         * device serves no GeneralDiagnostics cluster or answers the read with nothing usable.
         */
        val deviceAddresses: List<String>,
        /**
         * Which of those addresses this run reached the device on, and therefore the one a person should be told and
         * the next commissioner pointed at. [deviceAddresses] is the device's own enumeration order, and a device
         * sharing its host's container bridges was measured naming `172.17.0.1` at its head with this run's fabric
         * installed over `172.16.0.16`: the head of that list is a report, this is evidence. Null when the device
         * named no address at all.
         */
        val reachableAddress: String?,
        /**
         * The fail-safe deadline the device is still holding, in seconds: how long the next commissioner has to
         * arrive, after which the staged network is reverted (§11.9.8.3). Null when the run committed the network
         * or the user asked for the transaction to expire here.
         */
        val failSafeSecondsHeld: Int?,
        /**
         * Whether the device accepted the zero-second arm that ends the transaction: null where the run never asked,
         * true where the give-up took the staged network back, and false where the run gave up and the device kept the
         * transaction open anyway. The finish screen's wording depends on the difference.
         */
        val failSafeCloseAccepted: Boolean? = null,
        /**
         * `CommissionedFabrics` as the step-6 read found it: how many fabrics the device held when this run looked.
         * Null when the attribute served nothing. This is the only evidence the kept-fabric list has for whether a
         * fabric it holds keys to is still on the device - an index the device once handed out proves the fabric was
         * installed, not that it survived the fail-safe that staged it, and on this bench unit none of them did.
         */
        val deviceFabricCount: Int? = null,
        /**
         * Whether the device answers the Matter port over the network, which is what decides whether the next
         * commissioner can reach it at all. Null when nothing was asked.
         */
        val networkPort: PortAnswer? = null,
        /**
         * The throwaway fabric this run installed, in the serialised form the caller stores: Stage B and Stage C
         * are commands that can be re-run later from this string and nothing else. Null when the run committed
         * nothing - a stage-and-hold run, or a refusal before the certificate install.
         */
        val fabric: FabricMaterial? = null,
        /** The window and pairing code this run opened, when it got that far. */
        val handoff: HandoffRecord? = null,
        /** Which row of §"What a run that stops part-way leaves" this run is standing in. */
        val stoppedAt: RunStop = RunStop.BEFORE_COMMIT,
    )

    /** Provisioning, step by step; every failure throws with a message the user can act on. */
    suspend fun provision(request: Request, advertised: MatterAdvertisement? = null): Result {
        val channel = ExchangeChannel(
            sendRaw = { link.send(it) },
            receiveRaw = { link.receive(it) },
            mrp = MrpConfig.Handshake,
        )

        attachTracing(channel, request.traceMessages)

        emit(ProvisionEvent.SecuringChannel)
        val pase = PaseCommissioner(request.passcode)
        val session = pase.establish(channel)
        emit(ProvisionEvent.SecureChannelEstablished(session.localSessionId))
        // A device acquires an operational node id when it installs a fabric, and its frames arrive under that
        // identity from then on. Marking the point in the trail is not decoration: it separates a failure to
        // commission from a failure after commissioning, which are different things to tell the user about.
        session.onPeerIdentityChanged = { node ->
            emit(
                ProvisionEvent.Trace(
                    "the device now names node id 0x" + node.toString(16) + "; its frames arrive under that " +
                        "identity from here, which is what an installed fabric means on the wire",
                ),
            )
        }
        // These identify the device's own PASE verifier, which is the only thing that can prove a later unsecured
        // answer on the network came from this device and not from another host holding its address.
        emit(
            ProvisionEvent.Trace(
                "the device's PAKE parameters: ${pase.iterations} iterations, salt ${pase.salt.toHex(" ")}",
            ),
        )

        val im = ImClient(channel)
        val general = GeneralCommissioningClient(im)
        val networks = NetworkCommissioningClient(im)
        val diagnostics = GeneralDiagnosticsClient(im)

        emit(ProvisionEvent.ReadingDeviceTable)
        val limits = general.basicCommissioningInfo()
        val target = request.network
        val featureMap = im.readAttribute(
            Clusters.ROOT_NODE_ENDPOINT,
            Clusters.NETWORK_COMMISSIONING,
            NetworkCommissioningClient.ATTRIBUTE_FEATURE_MAP,
        )?.int
        // The flag is said here rather than carried out in the Result for a caller that never reads it: a device
        // without the bit for the network type this run asks for is a device that may not take it, and the run
        // goes on asking anyway - the refusal, when it comes, is the device's answer to read - so the trail is
        // where that belongs.
        val hasNetworkFeature = featureMap?.let {
            when (target) {
                is NetworkTarget.Wifi -> supportsWifi(it)
                is NetworkTarget.Thread -> supportsThread(it)
            }
        } ?: true
        if (!hasNetworkFeature) {
            val featureName = when (target) {
                is NetworkTarget.Wifi -> "WiFi"
                is NetworkTarget.Thread -> "Thread"
            }
            emit(
                ProvisionEvent.Warning(
                    "NetworkCommissioning publishes no $featureName bit; the run asks this device to join a " +
                        "$featureName network anyway, and the device's answer is the trail's",
                ),
            )
        }
        val deviceLocation = general.locationCapability()
        // Which clusters the device serves at all, and on which endpoint: a device whose Wi-Fi commands are
        // answered with INVALID_ACTION may simply not have the cluster where the specification puts it. The read
        // costs one request, works on firmware whose command dispatch is broken, and frames every refusal below.
        val servedClusters = im.readAttribute(
            Clusters.ROOT_NODE_ENDPOINT,
            Clusters.DESCRIPTOR,
            ATTRIBUTE_SERVER_LIST,
        )?.children?.map { it.int.toInt() }
        if (!servedClusters.isNullOrEmpty()) {
            emit(
                ProvisionEvent.Trace(
                    "endpoint ${Clusters.ROOT_NODE_ENDPOINT} serves clusters " +
                        servedClusters.sorted().joinToString(" ") { "%04X".format(it) },
                ),
            )
        }
        val acceptedCommands = emitDeviceTable(im, "GeneralCommissioning", Clusters.GENERAL_COMMISSIONING)
        val networkCommands = emitDeviceTable(im, "NetworkCommissioning", Clusters.NETWORK_COMMISSIONING)
        val addCommand = when (target) {
            is NetworkTarget.Wifi ->
                NetworkCommissioningClient.COMMAND_ADD_OR_UPDATE_WIFI_NETWORK to "AddOrUpdateWiFiNetwork (0x02)"
            is NetworkTarget.Thread ->
                NetworkCommissioningClient.COMMAND_ADD_OR_UPDATE_THREAD_NETWORK to "AddOrUpdateThreadNetwork (0x03)"
        }
        if (networkCommands.isNotEmpty() && addCommand.first !in networkCommands) {
            emit(
                ProvisionEvent.Warning(
                    "NetworkCommissioning does not list ${addCommand.second}; the device implements " +
                        networkCommands.sorted().joinToString(" ") { "%02X".format(it) },
                ),
            )
        }
        // `InvalidCommand` on the trusted-root step has three readings - no handler, a certificate over the size the
        // handler compares against, a certificate whose shape the validator rejects - and only the first of them is
        // answered by this table. Reading it here, before anything is staged, is what makes a refusal on the other
        // side of the fail-safe readable instead of a guess the next run has to repeat.
        val operationalCommands = emitDeviceTable(im, "OperationalCredentials", Clusters.OPERATIONAL_CREDENTIALS)
        if (operationalCommands.isNotEmpty() &&
            OperationalCredentialsClient.COMMAND_ADD_TRUSTED_ROOT_CERTIFICATE !in operationalCommands
        ) {
            emit(
                ProvisionEvent.Warning(
                    "OperationalCredentials does not list AddTrustedRootCertificate (0x0B); the device implements " +
                        operationalCommands.sorted().joinToString(" ") { "%02X".format(it) },
                ),
            )
        }
        // Step 6 grows under this design: the window commands the device accepts, its `FeatureMap`, and its fabric
        // slot counts decide both the hand-off mode and whether committing is a viable plan at all, so they are
        // read before anything is staged rather than after (§"Stage B - opening the window").
        val windowCapability = WindowCapabilityReader.read(im, servedClusters?.toSet())
        emit(ProvisionEvent.Trace(windowCapability.describe()))
        if (windowCapability.hasFreeFabricSlot == false) {
            emit(
                ProvisionEvent.Warning(
                    "the device reports all ${windowCapability.supportedFabrics} of its fabric slots filled, so " +
                        "AddNOC will answer TableFull; a fabric has to come off the device before this run can put " +
                        "one on",
                ),
            )
        }
        val interfaceEnabled = networks.interfaceEnabled()
        // What the device has accepted so far. `Breadcrumb` is the device's own record of how far a commissioning
        // transaction got (§11.9.2.2), and a non-zero value against a live context means an earlier run left this
        // device part-way through one - the state the reference reads before it arms anything and answers by
        // resuming from the certificate step rather than starting over (`AutoCommissioner.cpp:486-492`). Reading it
        // is also the only way a run can tell "no commissioning window" from "a transaction is already open here",
        // which look identical from a refused ArmFailSafe.
        val breadcrumb = runCatching { general.breadcrumb() }.getOrNull()
        if (breadcrumb != null && breadcrumb != 0L) {
            emit(
                ProvisionEvent.Warning(
                    "the device reports breadcrumb $breadcrumb: an earlier commissioning transaction left this run's " +
                        "device part-way through a run, so this one resumes from a commissioning transaction it may " +
                        "already have open rather than starting a fresh one; the staged network of that run is what " +
                        "the fail-safe here will revert if this run does not commit",
                ),
            )
        }

        // The fail-safe is armed on every path, not only the one that completes commissioning. The spec opens the
        // commissioning transaction with `ArmFailSafe`, and firmware that enforces that - the bench switch answers
        // every state-changing command with a plain `0x80` while no fail-safe is armed, reads included passing -
        // refuses `SetRegulatoryConfig` and the network commands otherwise. A window left running behind a dead run
        // is what reverts the staged credentials, which is the outcome the user wants; a commissioner that follows
        // this one replaces the window when it arms its own.
        // A run the user asked to end here is a give-up. §11.9.8.3 reverts the staged network when the fail-safe
        // expires and §11.10.7.2.2 takes the pending fabric with it, so committing first would install a fabric the
        // give-up cannot undo. The give-up therefore skips both commit paths, and the run's last act is the
        // zero-second arm that ends the transaction now.
        val givesUp = request.expireFailsafeNow
        val completing = request.completeCommissioning && !givesUp
        // Whether this run means to leave a fabric of its own on the device at all: the question the pre-reads
        // answer and the decision the fabric material is minted for, asked once here because the answer now selects
        // a route as well as a final step. Committing on a fabric of this run's own is the design's path (§"Why the
        // app commits, on a fabric it means to delete"), so only two things take it away: a run the user ended here,
        // and a device that publishes no way to open a window afterwards.
        val commitPlanned = !givesUp && windowCapability.mode().canCommit
        val supportsFailSafe =
            acceptedCommands.isEmpty() || GeneralCommissioningClient.COMMAND_ARM_FAIL_SAFE in acceptedCommands
        var expiry = failSafeExpiry(limits)
        if (supportsFailSafe) {
            emit(ProvisionEvent.ArmingFailSafe(expiry))
            var armed = armWindow(general, expiry)
            val published = limits?.expiryLengthSeconds?.takeIf { it in 1 until expiry }
            if (armed.getOrNull()?.code == CommissioningError.VALUE_OUTSIDE_RANGE && published != null) {
                // The one status with an exact remedy written into the device's own report: it publishes the window
                // it will accept, so ask for that rather than continue with no transaction open.
                emit(ProvisionEvent.Trace("the device caps its fail-safe at ${published}s; arming that window instead"))
                expiry = published
                armed = armWindow(general, expiry)
            }
            if (armed.getOrNull()?.isSuccess != true) {
                emit(
                    ProvisionEvent.Warning(
                        "the device refused ArmFailSafe (${refusalOf(armed)}); " +
                            if (completing) {
                                "CommissioningComplete will report that no fail-safe is armed"
                            } else {
                                "commands that need an open commissioning transaction may be refused"
                            },
                    ),
                )
            }
        } else {
            emit(
                ProvisionEvent.Warning(
                    "the device does not offer ArmFailSafe, so commands that need an open commissioning " +
                        "transaction may be refused",
                ),
            )
        }

        // The write inside the transaction it belongs to. `InterfaceEnabled` is the one state change this run makes
        // before it stages anything, and the argument this file already makes for the scan behind the arm -
        // §11.9.7 hands the device a `FAILSAFE_REQUIRED` answer for a command that needs an open commissioning
        // context and finds none - applies verbatim to the write, which is the one command among them that changes
        // what the device holds afterwards. The read stays where it was: a question costs nothing, and the trail has
        // to say what the interface was set to before this run touched it.
        if (interfaceEnabled == false) {
            emit(ProvisionEvent.EnablingInterface)
            networks.setInterfaceEnabled(true)
        }

        // Regulatory configuration ahead of the scan - the reference's order (rows 15-18: arm, configure, scan,
        // stage). The scan is read-only and legal on either side of the configuration, so the order is not a
        // correctness rule; it is the order the emission surface has, and a run that configures after scanning has
        // guessed at which state changes precede configuration.
        //
        // What goes out is bounded by the device's own `LocationCapability`, because that is how the receiving
        // handler is written: it answers `VALUE_OUTSIDE_RANGE` unless the capability is `IndoorOutdoor` (which takes
        // anything) or the value sent *is* the capability (`GeneralCommissioningCluster.cpp:599-603`). A device
        // publishing `Indoor` therefore has one legal value and the user's preference for outdoor is not it. The
        // preference still goes out whenever the capability can hold it; where it cannot, the capability goes out and
        // the trail says so - a preference this run overrode silently is the failure the earlier version of this
        // comment was right to be afraid of, and it is fixed by saying it, not by sending a refusal.
        val location = if (deviceLocation == null || deviceLocation == RegulatoryLocationType.INDOOR_OR_OUTDOOR ||
            deviceLocation == request.location
        ) {
            request.location
        } else {
            deviceLocation
        }
        if (location != request.location) {
            emit(
                ProvisionEvent.Trace(
                    "the device publishes ${RegulatoryLocationType.label(location)} as its only location, so this " +
                        "run's request for ${RegulatoryLocationType.label(request.location)} goes out as what the " +
                        "device can hold",
                ),
            )
        }
        emit(ProvisionEvent.SettingRegulatoryConfig(request.country))
        val regulatory = runCatching {
            general.setRegulatoryConfig(
                location = location,
                countryCode = request.country,
                breadcrumb = 2,
            )
        }
        if (regulatory.getOrNull()?.isSuccess != true) {
            emit(
                ProvisionEvent.Warning(
                    "the device refused SetRegulatoryConfig (${refusalOf(regulatory)}) even at the location it " +
                        "publishes (${deviceLocation?.let(RegulatoryLocationType::label) ?: "unknown"}) and the one " +
                        "this run sent (${RegulatoryLocationType.label(location)}); it will fall back to its own " +
                        "regulatory setting",
                ),
            )
        }

        // Terms & Conditions, then the clock: the reference's own pair of steps between the regulatory configuration
        // and the attestation (`AutoCommissioner.cpp:500-506` stages `kConfigureTCAcknowledgments` and
        // `kConfigureUTCTime` there). Neither is a dependency of anything: each is gated on the device's own numbers,
        // each costs a round trip only where the device serves the attribute, and each reports itself in the trail.
        acknowledgeTermsIfDemanded(im)
        syncDeviceClock(im)

        // Whether the certificate install rides the link the device was commissioned over is a measured question,
        // not a preference. One invoke carries the root and the NOC this run minted; a device that ends the link at
        // the second segment of an inbound message - which is what the bench unit does, README §"Interoperability
        // notes" - can be commissioned around only by installing after it has joined, on the session opened there.
        // The size of the segment this device actually granted answers the question, so the SDK's own order is used
        // wherever the transport can carry it and the deviation is recorded wherever it cannot.
        val fabricMaterial = if (commitPlanned) {
            FabricMaterial.generate(
                vendorId = ThrowawayCommit.fabricVendorId(advertised?.vendorId),
                productId = ThrowawayCommit.fabricProductId(advertised?.productId),
                label = ThrowawayCommit.FABRIC_LABEL,
            )
        } else {
            null
        }
        val installBytes = fabricMaterial?.let(ThrowawayCommit::installWireBytes)
        val installOverBluetooth = installBytes != null && link.fragmentPayload >= installBytes
        if (fabricMaterial != null) {
            emit(
                ProvisionEvent.Trace(
                    "the fabric install needs $installBytes bytes in one message and this link carries " +
                        "${link.fragmentPayload} per segment, so it " +
                        if (installOverBluetooth) "rides the commissioning link, in the reference's order"
                        else "waits for the network: installed after the join, on the session opened there",
                ),
            )
        }
        // Steps 14-17 where the transport allows them: attestation, the signing request, the root, the NOC, the
        // label - all of it before the device is told about a network, as the reference's stage order has it. The
        // commit that follows is fabric-scoped and still needs the CASE session opened afterwards.
        // installOverBluetooth is measured from this material's own size, so it carries the material with it.
        val staged = fabricMaterial?.takeIf { installOverBluetooth }
            ?.let { ThrowawayCommit(im, session, ::emit).stage(it) }

        // The network staging, and the walk-back that a failed association takes. §5.5.1 requires that a failed
        // attempt leave nothing behind, and the reference answers one by removing what was staged and returning to
        // the scan (`AutoCommissioner.cpp:664-683`, `kPrimaryOperationalNetworkFailed` and its `kRemoveWiFiNetworkConfig`
        // leg) with the session and the commissioning context intact - not by ending the run. A wrong passphrase
        // therefore costs a retry, and only a second failure costs the transaction. Before this, one failure cost a
        // re-handshake and, before the commit, a press of the pairing button.
        // A Thread dataset's own caveats, said once before the first attempt: the channel-less dataset the
        // chip-tool guide prints from a real OTBR is the documented flow, so a missing channel is a flag and
        // not a refusal, and a pending timestamp is a dataset that has not taken effect yet.
        if (target is NetworkTarget.Thread) {
            if (target.dataset.channel == null) {
                emit(
                    ProvisionEvent.Trace(
                        "the dataset names no channel; the device will find the network by scanning, or answer " +
                            "`OutOfRange` if its stack insists on one",
                    ),
                )
            }
            if (target.dataset.looksPending) {
                emit(
                    ProvisionEvent.Warning(
                        "the dataset carries a pending timestamp and no active timestamp: it has not taken " +
                            "effect on the border router's network yet",
                    ),
                )
            }
        }
        var attempt = 0
        var scanned: List<NetworkCommissioningClient.ScanResult>? = null
        var connect: CommandStatus? = null
        // The join's outcome, as the device's own attributes report it. The answer to `ConnectNetwork` is kept
        // beside it and never instead of it: §11.9.6.4 lets the association take the whole window the device asks
        // for, so what the command says at one instant is not what the device ends up reporting.
        var joinReport: DeviceJoinState? = null
        var joinVerdict: JoinVerdict = JoinVerdict.Unanswered
        // Whether the device itself ever said it is on the asked-for network. A run that continues on the command's
        // word alone — the device publishes none of the join attributes — must not have the finish screen state the
        // network as a fact the device never reported.
        var joinConfirmed = true
        var joinBudgetSeconds = 0
        var joinAdvertised = false
        while (true) {
            attempt++
            // The scan is asked for after the arm, and only for a Wi-Fi run. §11.9.7.1 makes a `ScanNetworks`
            // that arrives with no fail-safe context the device's to refuse, and what the answer is worth is a
            // second opinion on whether the network the user named is visible from the device at all. A Thread
            // device's scan answers in a struct this run does not read, and the dataset already names the
            // network the border router runs - so a Thread run skips it.
            if (target is NetworkTarget.Wifi) {
                emit(ProvisionEvent.ScanningNetworks)
                val scanSeconds = networks.scanWindowSeconds()
                if (scanSeconds > 0) {
                    emit(
                        ProvisionEvent.Trace(
                            "the device advertises ${scanSeconds}s of scan time; §11.9.6.3 says not to expect it " +
                                "sooner, and the run waits that long plus the retries",
                        ),
                    )
                }
                // A scan that brought nothing back is asked for again. §11.9.7.1 asks the client to expect transport
                // time for retries, and the device's own answer can be missing because a frame went unreceived rather
                // than because the radio has nothing to report; the MRP layer has already sent its copies by this
                // point, so a second attempt is a fresh exchange with fresh counters, which is what a device that never
                // acknowledged anything needs. A refusal is an answer and is not re-asked.
                scanned = networks.scanNetworks(networks.timeBudget(joining = false))
                if (scanned == null) {
                    emit(ProvisionEvent.Trace("no scan results this time; asking again"))
                    scanned = networks.scanNetworks(networks.timeBudget(joining = false))
                }
                when {
                    scanned == null -> emit(ProvisionEvent.Trace("the device did not answer the network scan"))
                    scanned.isEmpty() -> emit(ProvisionEvent.Warning("the device scanned and saw no networks at all"))
                    else -> emit(ProvisionEvent.NetworksDiscovered(scanned))
                }
                // A hidden SSID never appears in the device's own scan results, so the missing entry is only worth
                // reporting when the user did not declare the network hidden. Typo'd names fail later, with a bare
                // authentication/network error, so saying it here is the useful diagnosis.
                val seen = scanned.orEmpty()
                if (attempt == 1 && seen.isNotEmpty() && !target.hidden && seen.none { it.ssid == target.ssid }) {
                    emit(ProvisionEvent.Warning("the device does not list ${target.ssid} among the networks it can see"))
                }
            } else {
                emit(
                    ProvisionEvent.Trace(
                        "a Thread run does not scan: the dataset names the network the border router already runs",
                    ),
                )
            }

            emit(ProvisionEvent.StoringCredentials(target.displayName))
            busyTolerant("storing the network credentials", expiry + 2) {
                when (target) {
                    is NetworkTarget.Wifi -> networks.addOrUpdateWifiNetwork(target.ssid, target.passphrase, breadcrumb = 3)
                    is NetworkTarget.Thread -> networks.addOrUpdateThreadNetwork(target.dataset.tlv, breadcrumb = 3)
                }
            }.orThrowNetwork()

            val connectSeconds = networks.connectWindowSeconds()
            if (connectSeconds > 0) {
                emit(
                    ProvisionEvent.Trace(
                        "the device advertises ${connectSeconds}s to associate; §11.9.6.4 says not to expect it sooner, " +
                            "and the run waits that long plus the retries",
                    ),
                )
            }
            // The window is extended in front of the enable, which is the reference's own stage
            // (`kFailsafeBeforeWiFiEnable`, `AutoCommissioner.cpp:617-625` issuing
            // `SetCASEFailsafeTimerIfNeeded` at `:713-731`): the association consumes the whole time the device
            // advertises for it, and what follows - operational discovery, a CASE handshake, the commit - is timed
            // by that handshake's own retries, not by anything already on the wire. An armed window that expires
            // mid-association reverts the network the device was in the middle of joining, which is the failure this
            // step exists to prevent rather than one to diagnose afterwards.
            expiry = extendFailSafe(general, expiry, connectSeconds, pase.peerMrp, supportsFailSafe)
            // The association is named on the trail before it is asked for. It is the one step the device takes a
            // minute to answer, and a run that only reports it afterwards leaves an operator with a silent gap where
            // the screen's progress has to say what is happening; the event has had its own words since it was
            // declared and was never emitted.
            emit(ProvisionEvent.JoiningNetwork(target.displayName))
            // Some devices drop BLE as they switch radios to associate; a lost link after the command was sent is
            // not a failure, so the result is read tolerantly.
            connect = runCatching {
                busyTolerant("joining the network", connectSeconds + 5) {
                    networks.connectNetwork(
                        target.networkId,
                        breadcrumb = 4,
                        timeout = networks.timeBudget(joining = true),
                    )
                }
            }
                .onFailure { emit(ProvisionEvent.LinkDroppedWhileJoining(it.message ?: "link lost")) }
                .getOrNull()
            // What the device ends up reporting is the join's verdict; the answer to the command is not. A refusal
            // inside the window the device asked for is a statement about the instant it was made and nothing after
            // it: the unit under test answered `ConnectNetwork` with `AuthFailure` five seconds in and its
            // supplicant logged the association complete fifteen seconds afterwards, on two runs two minutes apart,
            // and the run had already blamed the passphrase by then. So the run asks the device what it is connected
            // to - `Networks` for the network it is on and the three `Last*` attributes for why it is not - until
            // the patience the device asked for has gone, and reads the join out of that. A join the command
            // refused and the attributes then confirm is a join that happened; a join the command accepted for a
            // network the device is not on is a join that did not.
            // A join asked for over a link that died mid-switch cannot be polled over that link: the read has
            // nothing to travel on, and the run does not claim more than the link it has.
            joinAdvertised = connectSeconds > 0
            joinBudgetSeconds = if (joinAdvertised) connectSeconds else UNADVERTISED_JOIN_BUDGET_SECONDS
            joinReport = if (connect == null) {
                null
            } else {
                awaitJoinReport(
                    networks,
                    target.networkId,
                    joinBudgetSeconds,
                    joinAdvertised,
                    commandAccepted = connect.isSuccess,
                )
            }
            val verdict = joinReport?.verdictOn(target.networkId) ?: JoinVerdict.Unanswered
            if (verdict is JoinVerdict.Joined && connect != null && !connect.isSuccess) {
                emit(
                    ProvisionEvent.Trace(
                        "the command to join was refused (" + connect.describe(NetworkCommissioningStatus::name) +
                            ") but the device reports itself connected to \"${target.networkId.display}\"; the " +
                            "attribute is the later answer and the one that stands",
                    ),
                )
            }
            // A refused command is the one failure the reference answers with a retry, and a device that says nothing
            // about its state is not dissenting, so both keep the walk-back (§5.5.1, the `kPrimaryOperationalNetwork
            // Failed` leg of `AutoCommissioner.cpp:664-683`). A device that was given its whole window and reports no
            // network has answered the question, and asking it twice spends the user two windows on one answer.
            val walkedBack = verdict is JoinVerdict.StillNotJoined ||
                (verdict is JoinVerdict.Unanswered && connect != null && !connect.isSuccess)
            if (!walkedBack || attempt >= NETWORK_ATTEMPTS) {
                joinVerdict = verdict
                break
            }
            // Nothing this attempt staged may survive the walk-back, and the session and the fail-safe both stay
            // exactly where they are: the next commissioner's question is about the credentials, not about whether
            // a transaction exists.
            emit(
                ProvisionEvent.Trace(
                    "the join did not happen (" + joinAccount(verdict, connect) + "); removing what this " +
                        "attempt staged (§5.5.1) and walking the run back to the scan with this session and this " +
                        "commissioning transaction still open",
                ),
            )
            runCatching { networks.removeNetwork(target.networkId) }
                .onSuccess {
                    if (!it.isSuccess) {
                        emit(
                            ProvisionEvent.Warning(
                                "the device refused to remove the network this attempt staged: " +
                                    it.describe(NetworkCommissioningStatus::name),
                            ),
                        )
                    }
                }
        }
        val found = scanned.orEmpty()
        // The card gets ONE sentence about the join, and the device's own reading goes on the trail instead of into
        // the same string. The two used to be concatenated, which stated the same clause as a question, then as a
        // quotation of the device, then as a certainty, with the driver's raw hex parked in the middle of it.
        when (val verdict = joinVerdict) {
            is JoinVerdict.Joined -> emit(ProvisionEvent.ConnectedToNetwork(target.displayName))

            is JoinVerdict.JoinedElsewhere -> {
                // The join was asked for on one network and the device is on another. Its scan list said what it
                // could see and its `Networks` says what it joined; the two are compared here rather than left
                // unspoken while the finish screen repeats the typed name back as a fact.
                emit(
                    ProvisionEvent.Warning(
                        "the join was asked for on \"${verdict.asked.display}\" and the device reports itself " +
                            "connected to \"${verdict.connected.display}\" (§11.9.6.1 `Networks`); the two are not " +
                            "the same network",
                    ),
                )
                emitJoinReading(joinReport)
                throw MatterException(
                    "the device joined \"${verdict.connected.display}\", not the \"${verdict.asked.display}\" you asked for",
                )
            }

            JoinVerdict.StillNotJoined, JoinVerdict.Unanswered -> {
                val refused = connect != null && !connect.isSuccess
                if (joinReport == null && !refused) {
                    // The device accepted the command and publishes none of the state these attributes carry. It has
                    // not said the join failed - absence is not a verdict - so this run continues on the command's
                    // word, exactly as it did before these attributes were read at all. What it cannot do is report
                    // the join as the device's own answer, so the finish screen is told it was not confirmed.
                    joinConfirmed = false
                    emit(ProvisionEvent.ConnectedToNetwork(target.displayName))
                } else {
                    emitJoinReading(joinReport)
                    throw MatterException(
                        giveUpSentence(target, joinReport, connect, joinBudgetSeconds, joinAdvertised),
                    )
                }
            }
        }

        // The address the device holds now, asked of the one cluster that reports it. The next commissioner needs
        // exactly this to reach the device, and by the end of a run the advertisement that used to carry it is
        // gone and mDNS may never have crossed the router in front of the network the device joined. Asking once
        // is right only for a device that already has an address. Associating and leasing are two events, §11.9.6
        // lets the association take the whole time the device advertises for it, and the lease comes after that,
        // so an interface answering `0.0.0.0` is asked again instead of being read as a device with no address.
        // The address is what the rest of the run is planned around: with one, CASE, the window command and the
        // fabric's removal all go over the network; without one they all stay on Bluetooth.
        val readInterfaces: suspend () -> List<GeneralDiagnosticsClient.Interface> = {
            if (servedClusters != null && Clusters.GENERAL_DIAGNOSTICS !in servedClusters) {
                emptyList()
            } else {
                runCatching { diagnostics.networkInterfaces(Clusters.ROOT_NODE_ENDPOINT) }.getOrDefault(emptyList())
            }
        }
        var interfaces = readInterfaces()
        var addresses = interfaces.flatMap { it.reachableAddresses() }
        var waitedForAddressMillis = 0L
        while (addresses.isEmpty() && interfaces.isNotEmpty() && waitedForAddressMillis < MAX_ADDRESS_WAIT_MILLIS) {
            emit(
                ProvisionEvent.Trace(
                    "associated but no address to report yet; asking again in $ADDRESS_POLL_MILLIS ms " +
                        "($MAX_ADDRESS_WAIT_MILLIS ms of asking is the budget)",
                ),
            )
            delay(ADDRESS_POLL_MILLIS)
            waitedForAddressMillis += ADDRESS_POLL_MILLIS
            interfaces = readInterfaces()
            addresses = interfaces.flatMap { it.reachableAddresses() }
        }
        if (addresses.isEmpty()) {
            emit(
                ProvisionEvent.Trace(
                    if (interfaces.isEmpty()) {
                        "the device would not say its own address (no NetworkInterfaces to read)"
                    } else {
                        "the device is associated but still holds no address ${waitedForAddressMillis} ms later"
                    },
                ),
            )
        } else {
            if (waitedForAddressMillis > 0) {
                emit(ProvisionEvent.Trace("the device leased an address $waitedForAddressMillis ms after joining"))
            }
            emit(ProvisionEvent.DeviceAtAddress(addresses))
        }
        // The announcement naming this port is not evidence that anything bound it, and the three answers mean
        // three different things. A run that commits asks again afterwards, because a firmware that starts its
        // Matter server lazily would bind the port at exactly that moment and a single refusal would otherwise be
        // read as a verdict.
        // The device's list is ordered, not cut: which candidate this run dials first is decided by what this run can
        // already reach, and every other address the device named stays worth dialing behind it.
        val dialOrder = reachableFirst(request.ownAddress, addresses)
        var port = reportPort(dialOrder.firstOrNull(), after = null)
        // The address this run has evidence answers, as distinct from the list the device enumerated: the candidate
        // the operational leg rode where there was one, the first candidate this run dialed otherwise. It is what the
        // hand-off record names, what the reachability probe re-asks, and what the finish screen and the history row
        // put in front of a person — three places that used to name the device's own first entry and so describe a
        // bridge interface instead of the device the run had just installed a fabric on.
        var reached = dialOrder.firstOrNull()

        val stored = runCatching { networks.storedNetworks() }.getOrDefault(emptyList())
        var completed = false
        var committed: ThrowawayCommit.Commitment? = null
        var handoff: HandoffStage.Outcome? = null
        // The fabric count as the device answers it *after* this run's commit, which is the only reading of that
        // attribute that is a statement about the fabric this run installed. The step-12 read is a different fact -
        // the shape the run planned against, and on a factory-fresh device it says zero before anything was
        // installed - so it does not get to be the number the finish screen's rows are judged by.
        var postCommitFabricCount: Int? = null
        if (fabricMaterial != null) {
            // Steps 18 through 20. The commit is this run's own, on a fabric this run created and means to delete,
            // and the hand-off that follows it is a commissioning window rather than a hand-wave: see §"Stage A -
            // committing, on a session opened on the device's address" for why the ordering inside this block is
            // what it is. Steps 14-17 are already done when the measurement above said the commissioning link could
            // carry them; where it said it could not, they happen here, on a session this run opens on the address
            // the device just took.
            val address = dialOrder.firstOrNull()
            if (address == null) {
                emit(
                    ProvisionEvent.Warning(
                        "the device would not say its own address, and CASE has nowhere to connect, so this run " +
                            "holds the network the way a stage-and-hold run would: nothing was committed and the " +
                            "fail-safe still reverts it",
                    ),
                )
            } else {
                val install = ThrowawayCommit.Request(
                    deviceVendorId = advertised?.vendorId,
                    deviceProductId = advertised?.productId,
                    address = address,
                    port = MATTER_PORT,
                    linkFactory = operationalLink ?: { _, _ -> link },
                    // Where no operational link was supplied, the CASE attempt above would ride the very link this
                    // run commissioned over, so that transport is borrowed rather than minted for the attempt.
                    borrowsLink = operationalLink == null,
                    // The commit cannot be sent until the handshake in front of it succeeds, so the transaction is
                    // extended to cover the attempts before that is known either way.
                    caseFailsafeSeconds = caseHandshakeWindow(pase.peerMrp, limits),
                    armedFailSafeSeconds = expiry,
                    failSafeBreadcrumb = FAIL_SAFE_BREADCRUMB,
                    tolerateNoCase = request.tolerateNoCase,
                    probeCaseVariants = request.probeCaseVariants,
                )
                // A Matter session belongs to a device, not to a connection: §4.4 keeps one key set and one
                // message-counter pair per session across transports, and §11.9.6 continues the commissioning
                // transaction after the join from the address the device reported. So when the certificates have to
                // go in here, they go in on the session the fail-safe was armed with, moved - not re-handshaked:
                // this firmware closes Bluetooth as part of joining the network it was just told about, and the
                // device was never waiting for a second session, only for the first one to arrive on another
                // transport. Where the move fails there is no transaction left to carry a certificate, and only
                // then does this run ask for a session of its own on the network.
                val network = if (staged == null) {
                    movedOrReopenedSession(dialOrder, session, request.passcode, expiry, request.traceMessages)
                } else {
                    null
                }
                // The install rides this commissioning link only where that link still answers. Firmware that
                // tears its Bluetooth role down with the join does so with a disconnect of its own, and a run
                // that retransmits into a link the device already dropped spends the fail-safe's MRP budget on
                // a pipe that will never carry an answer. One read decides: a link that answers it is a link
                // the install can ride; one that does not has already said so, and the run says why instead of
                // knocking louder. The read is the same one the device table at the run's head was taken with,
                // so a device that served it once answers it again unless the link itself is gone.
                if (staged == null && network == null) {
                    val linkAnswers = runCatching {
                        im.readAttribute(
                            Clusters.ROOT_NODE_ENDPOINT,
                            Clusters.DESCRIPTOR,
                            ATTRIBUTE_SERVER_LIST,
                            timeout = MrpConfig.Observation,
                        )
                    }.fold(
                        onSuccess = { true },
                        // A device that answers - even with a rejection - has a link that carries the exchange.
                        // A timeout or a dropped link is the device not answering at all.
                        onFailure = { error -> error is DeviceReportedException || error is ImRejectedException },
                    )
                    if (!linkAnswers) {
                        emit(
                            ProvisionEvent.Warning(
                                "cannot reach the device over the network, and its Bluetooth link " +
                                    "closed when it joined",
                            ),
                        )
                        throw MatterException(
                            "cannot reach the device over the network: none of the addresses it named " +
                                "answered, and its Bluetooth link closed when it joined. Put the phone on " +
                                "the same Wi-Fi network as the Thread border router and try again",
                        )
                    }
                }
                val commitment = try {
                    val carrier = ThrowawayCommit(network?.im ?: im, network?.session ?: session, ::emit)
                    carrier.commit(
                        staged ?: carrier.stage(fabricMaterial),
                        install,
                    )
                } catch (refusal: MatterException) {
                    // A refusal at the root, the NOC, or the commit leaves the fabric pending, and the fail-safe this
                    // run armed reverts it - the device ends where the run found it and the user's network is
                    // untouched. Say that before the failure leaves the trail, because the exception alone reads
                    // like a lost run.
                    emit(
                        ProvisionEvent.Warning(
                            refusal.message + "; where this run stands: " + RunStop.FABRIC_PENDING.describe(),
                        ),
                    )
                    // A failed operational handshake gets one question asked of the device before the run gives up on
                    // it. The two tables that can turn an established session into one that cannot exchange a message
                    // are its own, so it is the only witness to which of the two shapes happened; this replaces the
                    // bench-note conclusion this app used to carry, which said "operational group key" because that is
                    // what one device on one bench had been missing. Asked over every session this run still holds: a
                    // firmware that drops Bluetooth at the join leaves the commissioning client unable to answer for
                    // itself, and a diagnostic that reports its own dead transport as the device's unreadableness is
                    // worse than not asking.
                    if (refusal.isOperationalHandshakeFailure()) {
                        emit(ProvisionEvent.TrustDiagnostics(trustTables(listOfNotNull(network?.im, im))))
                    }
                    throw refusal
                } finally {
                    // The install and everything after it are CASE on the fabric; this session has no further part
                    // to play, and a socket left bound to the device's address only confuses the next run.
                    network?.close("the fabric install is over this session")
                }
                committed = commitment
                completed = commitment.committed
                // Where the install actually rode: a candidate that refused the move or the handshake is not where the
                // fabric went in, and the address carried out of this run has to be the one that took it.
                reached = commitment.operational?.address ?: network?.address ?: reached
                val operational = commitment.operational
                if (operational == null) {
                    // Stage B does not run without a session to ask on, and until 2026-11-09 it stopped there in
                    // silence: a run whose commit went out over the commissioning session because the operational
                    // handshake in front of it failed then reported a committed device and no window, which reads on
                    // the screen as the stage never having been part of the plan. It was part of the plan; it had
                    // nothing to travel on, and that is what has to be said.
                    if (commitment.committed) {
                        emit(
                            ProvisionEvent.Warning(
                                "Stage B did not run: the commit went out over the commissioning session and no " +
                                    "operational session survived it, so there was nothing to open a window on. The " +
                                    "fabric stands and the device is committed; the finish screen's reopen is the " +
                                    "same stage over a session opened then, with no Bluetooth and no button press",
                            ),
                        )
                    }
                } else {
                    // What the device publishes about its window is read over the session the window will travel
                    // on, after the commit. The read before the association decided this run's shape and warned
                    // about a full fabric table; the counts that belong in the hand-off record are a later fact
                    // about a table this run itself changed, and a record quoting pre-commit numbers is one a later
                    // refusal cannot be read against (Stage B's own note on why the read-back is asked for at all).
                    val published = WindowCapabilityReader.read(operational.im, servedClusters?.toSet())
                    postCommitFabricCount = published.commissionedFabrics
                    emit(ProvisionEvent.Trace(published.describe()))
                    handoff = HandoffStage(operational.im, ::emit).open(
                        HandoffStage.Request(
                            mode = published.mode(),
                            fabric = commitment.fabric,
                            capability = published,
                            address = reached ?: address,
                            port = MATTER_PORT,
                            devicePasscode = request.passcode,
                            deviceDiscriminator = advertised?.longDiscriminator,
                            deviceProductId = advertised?.productId,
                            deviceIterations = pase.iterations,
                            deviceSalt = pase.salt,
                            fabricCommitted = commitment.committed,
                        ),
                    )
                    operational.close("Stage B done")
                }
                reportPort(
                    reached,
                    after = if (commitment.committed) {
                        "now that the transaction is committed"
                    } else {
                        "although the device refused the commit"
                    },
                )?.let { port = it }
            }
        } else if (completing) {
            emit(ProvisionEvent.CompletingCommissioning)
            // The legacy single-session commit, kept for the run that does not create a fabric of its own: over
            // PASE it is refused by the specification rather than by any particular firmware, §11.10.7.6 permitting
            // `CommissioningComplete` only over CASE. The refusal is not this run failing; what it settles is whose
            // job the commit is - the next commissioner's.
            val completion = general.commissioningComplete()
            if (completion.isSuccess) {
                reportPort(reached, after = "now that the transaction is committed")?.let { port = it }
                completed = true
            } else {
                emit(
                    ProvisionEvent.Warning(
                        "the device refused CommissioningComplete (" +
                            completion.describe(CommissioningError::name) +
                                ") as §11.10.7.6 says it must: the " +
                            "command belongs to a fabric and is permitted over CASE, and this session has neither. " +
                            "The network stays tentative - the fail-safe expiring reverts it (§11.9.8.3) - and " +
                            "committing it is the next commissioner's job",
                    ),
                )
            }
        } else if (windowCapability.mode() == HandoffMode.STAGE_AND_HOLD && !givesUp) {
            // The row README §"Hand-off modes" documents as a mode the run chooses rather than falls to: the device
            // published no way to open a window, so nothing was committed and the transaction is held. A give-up is
            // not this row - it closes the transaction it armed - and a run that asked for the old commit reports
            // the refusal the device gave it instead.
            emit(ProvisionEvent.HandoffModeChosen(HandoffMode.STAGE_AND_HOLD, windowCapability.describe()))
        }

        // What the run leaves running. §11.9.8.3 keeps the network list tentative until `CommissioningComplete`
        // commits it and reverts it when the fail-safe expires, and nothing in this flow sends `CloseSession`, so
        // the armed timer is the only thing that will ever close this transaction. Its expiry is thus the deadline
        // the next commissioner is working inside: holding it is the handoff, expiring it here is a give-up.
        var held: Int? = null
        // Whether the device took the transaction back when this run asked it to. Null where the run never asked,
        // which is every run that held the transaction or committed one; `false` is measured behaviour on the bench
        // unit - a zero-second arm refused while a transaction this device itself armed is still open - and it means
        // the staged network stands until its own timer expires, whatever this run decided to try.
        var closeAccepted: Boolean? = null
        if (!completed && !request.expireFailsafeNow) {
            held = expiry
            emit(ProvisionEvent.FailSafeHeld(seconds = expiry, network = request.network.displayName))
        } else if (!completed) {
            val givenUp = runCatching {
                busyTolerant("expiring the fail-safe", 30) {
                    general.armFailSafe(EXPIRE_NOW_SECONDS, breadcrumb = RELEASE_BREADCRUMB)
                }
            }.getOrNull()
            closeAccepted = givenUp?.isSuccess == true
            emit(ProvisionEvent.FailSafeExpired(accepted = closeAccepted, network = request.network.displayName))
        }
        // What the run left armed, said only by a run that left it armed. A run that committed closed the
        // transaction with `CommissioningComplete` (§11.10.7.3) and a give-up closed it with the zero-second arm
        // above; saying "transaction still open" on either of them was measured on the bench unit following
        // `CommissioningComplete accepted` in the same trail, and on a give-up it contradicted the line before it.
        held?.let { emit(ProvisionEvent.StageAndHold(failSafeSeconds = it)) }
        return Result(
            session = session,
            networkName = request.network.displayName,
            joinConfirmed = joinConfirmed,
            scannedNetworks = found,
            completedCommissioning = completed,
            storedNetworks = stored,
            deviceNetworkInterfaceEnabled = interfaceEnabled,
            deviceAddresses = addresses,
            reachableAddress = reached,
            failSafeSecondsHeld = held,
            failSafeCloseAccepted = closeAccepted,
            // Post-commit only: see [postCommitFabricCount]. A run that never reached Stage B reports no count at
            // all rather than the pre-commit one, because the finish screen reads a zero here as "the device let go
            // of it" and a factory-fresh device's zero predates the fabric the run then installed.
            deviceFabricCount = postCommitFabricCount,
            networkPort = port?.answer,
            fabric = committed?.fabric,
            handoff = handoff?.record,
            stoppedAt = when {
                handoff?.windowOpen == true -> RunStop.WINDOW_OPEN
                else -> committed?.stop ?: RunStop.BEFORE_COMMIT
            },
        )
    }

    /**
     * Asks one of the addresses the device named — the one this run is planning around, not merely the first it
     * heard — on the Matter port, and puts what came back in the trail. A refusal is the answer that changes the
     * user's next step, so it goes up as a warning rather than a trace: a network stack that is alive with nothing
     * bound at that port commissions over Bluetooth, and a commissioner following this run over the network will get
     * no further than this run did.
     */
    private fun reportPort(address: String?, after: String?): PortVerdict? {
        val verdict = address?.let { portProbe?.invoke(it, MATTER_PORT) } ?: return null
        // The re-ask happens whether or not the commit landed, so the line says which of the two it followed:
        // the reachability question is worth re-asking after either, and a run that was refused the commit has
        // not closed a transaction.
        after?.let { emit(ProvisionEvent.Trace("asked again $it")) }
        when (verdict.answer) {
            PortAnswer.OPEN -> emit(
                ProvisionEvent.Trace("the device answers port $MATTER_PORT over the network: the next commissioner can reach it there"),
            )
            PortAnswer.REFUSED -> emit(
                // What a TCP refusal actually proves. Matter runs over UDP, so the absence of a TCP listener
                // says nothing about the device's Matter server - only that the address answered at the IP
                // layer, which is more than silence proves and less than this line used to claim.
                ProvisionEvent.Warning(
                    "the device's address answered at the IP layer but holds no listener at TCP $MATTER_PORT " +
                        "(Matter runs over UDP, so this is evidence about the route, not about the device's " +
                        "Matter server)",
                ),
            )
            PortAnswer.SILENT -> emit(
                ProvisionEvent.Warning(
                    "nothing answered port $MATTER_PORT at the device's own address: either its firmware never " +
                        "bound the port or it has already left the network",
                ),
            )
            // A question that never left the phone says nothing about the device, so it must not be reported as a
            // device that stayed silent; the errno goes into the trail because it is the only evidence of why.
            PortAnswer.UNREACHABLE -> emit(
                ProvisionEvent.Warning(
                    "the way to port $MATTER_PORT at the device's address failed before the device could answer" +
                        (verdict.detail?.let { ": the phone said $it" } ?: ""),
                ),
            )
            // GrapheneOS keeps a per-app Network permission that no runtime prompt can ask for, and this app was
            // denied it in every run until the errno said so. What is lost is the diagnostic, not the
            // provisioning: the run itself talks over Bluetooth and its credentials are already on the device.
            PortAnswer.DENIED -> emit(
                ProvisionEvent.Warning(
                    "this app is not allowed to use the network, so the port was never asked" +
                        (verdict.detail?.let { " (the phone said $it)" } ?: "") +
                        " - Android gates sockets behind the INTERNET permission, which GrapheneOS surfaces as a " +
                        "per-app Network switch the app cannot prompt for: it appears under App info > Permissions " +
                        "only for an app that declares the permission in its manifest",
                ),
            )
        }
        return verdict
    }

    /**
     * The session the fabric install should ride: a second PASE session on the address the device reported for
     * the network it just joined, or null when the device will not be reached there and Bluetooth is all this
     * run has.
     *
     * The install is one commissioning transaction, and the device keeps its staging state per transaction rather
     * than per device: `AddTrustedRootCertHasBeenInvoked` is a fact about a fail-safe context, so a root installed
     * on a session whose transaction the device no longer associates with that context is accepted and then
     * invisible to the `AddNOC` that follows it - answered `InvalidNOC` with no debug text, at the check that runs
     * before any certificate is parsed (`OperationalCredentialsCluster.cpp:483`). The transaction this run armed on
     * Bluetooth died with that link, so this session closes it (§11.10.7.2: a zero-second arm against an open
     * context is the expire verb) and arms its own before staging anything. Where the device refuses that reopen it
     * still holds the old transaction, and the run continues over the live link anyway - a refusal reports a status
     * that can be diagnosed rather than abandoning a working network session for a Bluetooth one already gone.
     * The device has joined its network by this point, so the revert the expire verb normally triggers has nothing
     * of ours left to take; this unit was observed keeping its association across an abandoned transaction.
     *
     * The attempt is also the honest form of the question the TCP probe gets wrong: Matter runs over UDP, and an
     * unsecured PBKDF request is answered by a Matter server or it is not. TCP never asks that question.
     */
    private suspend fun openCommitSession(
        address: String,
        passcode: Int,
        failSafeSeconds: Int,
        traceMessages: Boolean,
    ): NetworkSession? {
        val factory = operationalLink ?: return null
        // A device whose IP stack came up seconds ago is not always ready to answer a handshake in that same
        // second: associating, leasing an address and publishing the commissionable record are the same
        // firmware's work, and this one had just done all three. One retry costs seconds of a 900 s window.
        var attempt = 0
        while (true) {
            attempt++
            var opened: MatterLink? = null
            try {
                val link = factory(address, MATTER_PORT)
                opened = link
                val channel = ExchangeChannel(
                    sendRaw = { message -> link.send(message) },
                    receiveRaw = { timeout -> link.receive(timeout) },
                    mrp = MrpConfig.Handshake,
                )
                attachTracing(channel, traceMessages)
                val session = PaseCommissioner(passcode).establish(channel)
                val im = ImClient(channel)
                // The run's second and last fail-safe transaction, and the documented exception to one lifecycle
                // per run: this path exists because the session the first was armed on is gone, and a staging
                // command on a session the device associates with no context at all is answered `FailsafeRequired`
                // before any certificate is looked at. Nothing to close is not an error: a zero-second arm against
                // no context succeeds with no side effect and counts no attempt (§11.10.7.2,
                // `GeneralCommissioningCluster.cpp:418-451`).
                runCatching {
                    GeneralCommissioningClient(im).armFailSafe(EXPIRE_NOW_SECONDS, breadcrumb = FAIL_SAFE_BREADCRUMB)
                }
                val armed: kotlin.Result<CommandStatus> = runCatching {
                    GeneralCommissioningClient(im).armFailSafe(failSafeSeconds, breadcrumb = FAIL_SAFE_BREADCRUMB)
                }
                if (armed.getOrNull()?.isSuccess == false) {
                    emit(
                        ProvisionEvent.Warning(
                            "the device refused a commissioning transaction on this session (" + refusalOf(armed) +
                                "); the certificates go in over this link anyway, because the Bluetooth session that " +
                                "armed the transaction it may still be holding is already gone",
                        ),
                    )
                }
                emit(
                    ProvisionEvent.Trace(
                        "the fabric install rides a second PASE session on " + address + " (session 0x" +
                            session.localSessionId.toString(16) + "), which only works where a device keeps its" +
                            " commissioning window open on the network" +
                            if (armed.getOrNull()?.isSuccess == true) {
                                ", where this run has opened its own commissioning transaction"
                            } else {
                                ""
                            },
                    ),
                )
                return NetworkSession(link, im, session, address)
            } catch (failure: Exception) {
                runCatching { opened?.close("the fabric install stayed on Bluetooth") }
                val reason = failure.message ?: failure.javaClass.simpleName
                if (attempt == 1) {
                    emit(ProvisionEvent.Trace("the network did not answer the handshake ($reason); asking once more"))
                    delay(6_000)
                    continue
                }
                emit(
                    ProvisionEvent.Warning(
                        "the device did not answer a second handshake on the network after two attempts " +
                            "($reason); the install goes back to Bluetooth, where the link that dies after the " +
                            "join is the reason a network session was worth asking for at all",
                    ),
                )
                return null
            }
        }
    }

    /**
     * Puts one exchange's frames in the trail, for whichever transport the run was asked to trace, and puts the
     * record layer's discards there always: a dropped frame is not something the user asked to hear about only
     * in debug mode, it is the difference between a device that is slow and a device that has gone quiet.
     */
    private fun attachTracing(channel: ExchangeChannel, traceMessages: Boolean) {
        channel.onRecordDiscard = { line ->
            emit(
                ProvisionEvent.Warning(
                    "the record layer dropped a frame it could not open: $line; the wait for the answer continues",
                ),
            )
        }
        if (!traceMessages) return
        channel.onTraced = { trace ->
            val verb = if (trace.sent) "sent" else "answered"
            emit(
                ProvisionEvent.Trace(
                    "$verb opcode 0x" + trace.opcode.toString(16) +
                        " (protocol 0x" + trace.protocolId.toString(16) + "): " + tracedPayload(trace),
                ),
            )
        }
    }

    /** A PASE session this run opened on the device's own address, with the client that speaks over it. */
    private class NetworkSession(
        val link: MatterLink,
        val im: ImClient,
        val session: SecureSession,
        /** Which candidate the device answered on: a session's transport is a fact worth carrying out of the dial loop. */
        val address: String,
    ) {
        suspend fun close(reason: String) = runCatching { link.close(reason) }
    }

    /**
     * A session this run can commit on, asked for of each address the device named, in the order this run dials them.
     *
     * One candidate refusing is not a verdict about the device. A device that shares its host's container bridges
     * names addresses no remote commissioner can route to beside the lease it really holds, and a run that dials the
     * first one it hears reports a dead device that was never asked. So the move is tried per candidate, and where
     * the move fails a session of this run's own is opened there before the next candidate is dialed - a device that
     * tore its Bluetooth role down with the join still takes a passcode handshake on the network (§11.9.6). What each
     * candidate answered is already in the trail; this adds one line only when the whole list is spent, because
     * "nothing answered anywhere" is the fact a person can act on and the eight refusals behind it are not.
     */
    private suspend fun movedOrReopenedSession(
        candidates: List<String>,
        session: SecureSession,
        passcode: Int,
        failSafeSeconds: Int,
        traceMessages: Boolean,
    ): NetworkSession? {
        val ordered = candidates.distinct()
        for (candidate in ordered) {
            migrateCommitSession(candidate, session, traceMessages)?.let { return it }
            openCommitSession(candidate, passcode, failSafeSeconds, traceMessages)?.let { return it }
        }
        if (ordered.size > 1) {
            emit(
                ProvisionEvent.Trace(
                    "nothing answered on any address the device named (" + ordered.joinToString(", ") +
                        "): the device holds the network and this run holds the certificates",
                ),
            )
        }
        return null
    }

    /**
     * The session this run established, moved onto the network the device just joined.
     *
     * A Matter session is not a connection: §4.4 defines one key set and one message-counter pair per session
     * and carries them across transports, and §11.9.6 continues the commissioning transaction after the join
     * from the address the device reported. Every commissioner that works does this, and the reason is on the
     * wire: firmware tears its Bluetooth role down once it has associated - the bench unit does so with a
     * disconnect of its own - so a run that keeps using the transport it started on is writing into a closed
     * pipe however healthy the transaction behind it still is.
     *
     * Nothing is re-handshaked: same session id, same keys, same counters. A secured message from the new
     * address belongs to the session the device armed the fail-safe with, which is more than a second PASE can
     * claim - the initial commissioning window is bound to Bluetooth, so that handshake gets acknowledged by
     * the session machinery and dropped by the code above it, exactly what the trail recorded before this path
     * existed.
     *
     * A small read decides whether the session really lives on the new transport before the install is trusted
     * to it, because a transactional command that dies mid-way costs the fail-safe context. If that read fails
     * the caller falls back to the transport the run started on, and the device's answer is in the trail.
     */
    private suspend fun migrateCommitSession(
        address: String,
        session: SecureSession,
        traceMessages: Boolean,
    ): NetworkSession? {
        val factory = operationalLink ?: return null
        var opened: MatterLink? = null
        return try {
            val link = factory(address, MATTER_PORT)
            opened = link
            val channel = ExchangeChannel(
                sendRaw = { message -> link.send(message) },
                receiveRaw = { timeout -> link.receive(timeout) },
            )
            channel.session = session
            attachTracing(channel, traceMessages)
            val im = ImClient(channel)
            val liveness = runCatching {
                im.readAttribute(Clusters.ROOT_NODE_ENDPOINT, Clusters.DESCRIPTOR, ATTRIBUTE_SERVER_LIST)
            }
            if (liveness.isFailure) {
                error("the session did not answer there: " + liveness.exceptionOrNull()?.message)
            }
            emit(
                ProvisionEvent.Trace(
                    "the fabric install rides the network on the session it was armed with, moved to " + address +
                        ": the same session id, keys and fail-safe context, so the transaction the device has been " +
                        "holding since the arm needs nothing further from this run but its commands",
                ),
            )
            NetworkSession(link, im, session, address)
        } catch (failure: Exception) {
            runCatching { opened?.close("the session did not survive the move to the network") }
            emit(
                ProvisionEvent.Trace(
                    "moving the passcode session to " + address + " failed: " +
                        (failure.message ?: failure.javaClass.simpleName),
                ),
            )
            null
        }
    }

    /**
     * Arms the fail-safe for the given window and returns a refusal instead of throwing: the client gives up with
     * an error once every request encoding has been refused, which is also how firmware that lists the command but
     * never dispatches it looks from here. The arm and the caps-retry that answers `VALUE_OUTSIDE_RANGE` both go
     * through it, so the two cannot drift apart.
     */
    private suspend fun armWindow(
        general: GeneralCommissioningClient,
        seconds: Int,
    ): kotlin.Result<CommandStatus> = runCatching {
        busyTolerant("ArmFailSafe", seconds) { general.armFailSafe(seconds, breadcrumb = FAIL_SAFE_BREADCRUMB) }
    }

    /**
     * The window to arm: the specification's own 900 s default for `ExpiryLengthSeconds` (§11.10.7.2), shrunk to
     * what the device publishes as its cumulative maximum. Firmware in this generation starts whatever it is asked
     * for while enforcing only that cumulative number - which is why asking for it works on the bench unit - but a
     * device that honours its published *length* answers `VALUE_OUTSIDE_RANGE`, and the caller retries with that
     * number. The default is not a courtesy: it is the handoff's whole budget, the time in which a person has to
     * reach another machine and enter a setup code before the staged network is reverted.
     */
    private fun failSafeExpiry(limits: GeneralCommissioningClient.FailSafeLimits?): Int = minOf(
        DEFAULT_HANDOFF_SECONDS,
        limits?.maxCumulativeFailsafeSeconds?.takeIf { it > 0 } ?: DEFAULT_HANDOFF_SECONDS,
    )

    /**
     * The window in front of the network enable: `ArmFailSafe` again with a longer number, which is the extend verb
     * rather than a second transaction - §11.9.8.1 extends an open context on a longer value and refuses only a
     * shorter one, so this is the same one lifecycle, extended once, at the point the reference extends it
     * (`kFailsafeBeforeWiFiEnable` calling `SetCASEFailsafeTimerIfNeeded`, `AutoCommissioner.cpp:617-625`,
     * `:713-731`).
     *
     * The size is the reference's own sum, not a guess: the seconds the device advertises for the association
     * (`ConnectMaxTimeSeconds`, §11.9.6.4), plus the budget a CASE handshake consumes against the intervals this
     * device published ([SessionParameters.sigma1RoundTripMillis], the term
     * `DeviceCommissioner::ExtendFailsafeBeforeNetworkEnable` computes at
     * `CHIPDeviceController.cpp:4647-4667`), plus the margin the next commissioner needs to reach the device and
     * commit what this one staged. A window that expires during the association reverts the network mid-flight,
     * which is a refusal the run can prevent rather than diagnose.
     *
     * @return the window the run now holds. A refused extension leaves the original window standing - the device
     * kept what it had already granted - so the value is returned unchanged and the refusal is what goes to the
     * trail.
     */
    private suspend fun extendFailSafe(
        general: GeneralCommissioningClient,
        armedSeconds: Int,
        connectSeconds: Int,
        peerMrp: MrpConfig?,
        supportsFailSafe: Boolean,
    ): Int {
        if (!supportsFailSafe) return armedSeconds
        val handshake = handshakeSeconds(peerMrp)
        val needed = connectSeconds + handshake + HANDOFF_MARGIN_SECONDS
        if (needed <= armedSeconds) {
            emit(
                ProvisionEvent.Trace(
                    "no fail-safe extension asked for: the armed ${armedSeconds}s already covers the " +
                        "${connectSeconds}s this device allows itself to associate and the ${handshake}s a " +
                        "handshake against its published intervals takes",
                ),
            )
            return armedSeconds
        }
        val extended = runCatching { general.armFailSafe(needed, breadcrumb = FAIL_SAFE_BREADCRUMB) }
        if (extended.getOrNull()?.isSuccess == true) {
            emit(
                ProvisionEvent.FailSafeExtended(
                    from = armedSeconds,
                    to = needed,
                    reason = "the association may take ${connectSeconds}s and the handshake on the other side of it " +
                        "${handshake}s, at the intervals this device published",
                ),
            )
            return needed
        }
        emit(
            ProvisionEvent.Warning(
                "the device refused the fail-safe extension to ${needed}s (" + refusalOf(extended) + "); the window " +
                    "armed at the start of this run stands at ${armedSeconds}s and the commit has to land inside it",
            ),
        )
        return armedSeconds
    }

    /**
     * The lease the commit is preceded by: the reference tries the operational handshake
     * [OperationalAccess.CASE_ATTEMPTS] times, each attempt paced by the intervals this device published, and the
     * command behind the last one is given the hand-off margin too. Bounded by the expiry this device publishes for a
     * single `ArmFailSafe` rather than by the cumulative figure, because an arm longer than one the run has already
     * had accepted is the number this device refused once - `VALUE_OUTSIDE_RANGE` is a refusal with the right answer
     * written into it, and spending it twice is the mistake the caps test exists to keep. Where that bound leaves the
     * extension at or below the lease already armed, [ThrowawayCommit] skips the command and says why.
     */
    private fun caseHandshakeWindow(peerMrp: MrpConfig?, limits: GeneralCommissioningClient.FailSafeLimits?): Int {
        val needed = OperationalAccess.CASE_ATTEMPTS * handshakeSeconds(peerMrp) + HANDOFF_MARGIN_SECONDS
        return minOf(needed, limits?.expiryLengthSeconds?.takeIf { it > 0 } ?: needed)
    }

    /**
     * The whole seconds one CASE handshake costs at the intervals this device published - the same intervals for
     * both sides, because the run retransmits on the peer's numbers. Rounded up: a part-second handshake still
     * holds a second of the armed window.
     */
    private fun handshakeSeconds(peerMrp: MrpConfig?): Int {
        val intervals = peerMrp ?: MrpConfig.Handshake
        return ceilDiv(SessionParameters.sigma1RoundTripMillis(intervals, intervals), 1_000L)
    }

    private fun ceilDiv(value: Long, divisor: Long): Int = ((value + divisor - 1) / divisor).toInt()

    /**
     * Whether this failure is the device refusing the operational handshake, as opposed to the run losing the message
     * stream or the fabric record underneath it. [CaseRefusal] is the whole test: the handshake throws it and nothing
     * else in the run does, so the question the tables answer gets asked when the device actually said no rather than
     * whenever a sentence happened to mention a sigma.
     */
    private fun Throwable.isOperationalHandshakeFailure(): Boolean =
        this is CaseRefusal || cause is CaseRefusal

    /**
     * The trust tables in one sentence. What matters is the pairing of the two numbers rather than either one: a
     * device holding groups without the key material behind them answers an established session with traffic nobody
     * can decrypt, while a device whose access-control list does not carry this fabric refuses the session outright.
     * Both arrive at the caller as "the device did not answer", and this app's README used to settle the difference
     * by remembering what one bench unit had been missing.
     *
     * [sessions] is every session this run still holds, best candidate first, because a run that loses an operational
     * handshake may be holding exactly one live transport and it is not necessarily the one the handshake was tried
     * on: the commissioning link may have been dropped by the device at the join, and the operational one is what
     * just failed. A table that answers on any of them is the device's answer; one that answers on none is reported
     * with the reason the last attempt failed, which is at least a fact about this run's transports rather than a
     * verdict on the device.
     */
    private suspend fun trustTables(sessions: List<ImClient>): String {
        var lastFailure: Throwable? = null
        for (candidate in sessions.distinct()) {
            val reader = DeviceTrustReader(candidate)
            val access = runCatching { reader.accessControlEntries() }
            val groups = runCatching { reader.groupKeyCounts() }
            val acl = access.getOrNull()
            val keys = groups.getOrNull()
            if (acl != null || keys != null) {
                // M16 (`TEST-DEVICE.md`): the device refuses every `CASE` handshake because it shows no group key
                // for the fabric it was just given, so the question the tables leave open is whether this firmware
                // takes an identity protection key through the group cluster's own commands at all. Its command
                // list is that answer, and only the device has it.
                runCatching { emitDeviceTable(candidate, "GroupKeyManagement", Clusters.GROUP_KEY_MANAGEMENT) }
                return describeTrustTables(access, groups)
            }
            lastFailure = access.exceptionOrNull() ?: groups.exceptionOrNull()
        }
        return "the device's own tables were not readable on any session this run held " +
            "(${lastFailure?.let { it.reasonSentence() } ?: "no session was left to ask"})"
    }

    /** The one-sentence reading of whatever the tables gave, including what a failure to read them says. */
    private fun describeTrustTables(accessResult: kotlin.Result<Int?>, groupsResult: kotlin.Result<Pair<Int, Int>?>): String {
        val access = accessResult.getOrNull()
        val groups = groupsResult.getOrNull()
        val acl = access?.let { counted(it, "access-control entry", "access-control entries") }
            ?: "access control unreadable (${accessResult.exceptionOrNull()?.let { it.reasonSentence() } ?: "the read answered nothing"})"
        val keys = groups?.let { "${counted(it.first, "group", "groups")} and ${counted(it.second, "key", "keys")}" }
            ?: "the group table unreadable (${groupsResult.exceptionOrNull()?.let { it.reasonSentence() } ?: "the read answered nothing"})"
        return "the device's own tables say it holds $acl and $keys" +
            when {
                access == null && groups == null -> ", neither readable over the link this run still holds"
                groups?.let { it.second < it.first } == true ->
                    ": fewer keys than groups, the shape of a session that establishes and then cannot decrypt"
                access == 0 -> ", an empty list, so nothing this fabric sends is authorised by anything"
                else -> ", neither of which explains the refusal: the handshake itself is what failed"
            }
    }

    /** One of these numbers with the noun that agrees with it: a table holding one entry is not a table holding many. */
    private fun counted(count: Int, singular: String, plural: String) = "$count ${if (count == 1) singular else plural}"

    /** The shortest thing this run can say about why a read did not answer, in the device's terms where it has any. */
    private fun Throwable.reasonSentence(): String = when (this) {
        is ImRejectedException -> "the device refused the read with ${ImStatus.name(status)}"
        is DeviceReportedException -> "the device reported ${rejection.describe()}"
        is MatterException -> message ?: "the message layer gave up"
        else -> "${javaClass.simpleName}: ${message ?: "no reason given"}"
    }

    /**
     * §5.7.4, asked as one question of the device rather than answered here: does its own terms state want an
     * acknowledgement? A device with no terms answers the read as an absent attribute, which costs one round trip and
     * says nothing - the common case, since the feature is optional. A device that carries terms and is not asking
     * hears nothing from this run either, because writing an acknowledgement nobody requested edits a fabric-scoped
     * attribute on somebody else's terms, and this run is a guest.
     *
     * When the device does ask, what this app writes back is the version the device itself named: a phone commissioning
     * four steps from a pairing code has no terms text of its own to present, so the honest claim is "I am speaking to
     * you at that version", and the trail records that claim rather than a checkbox the user never saw.
     */
    private suspend fun acknowledgeTermsIfDemanded(im: ImClient) {
        val terms = runCatching { TermsClient(im).read() }.getOrNull() ?: return
        val nowSeconds = (System.currentTimeMillis() - TimeSynchronizationClient.MATTER_EPOCH_UNIX_MILLIS) / 1000
        if (!terms.demandsAcknowledgement(nowSeconds)) {
            emit(
                ProvisionEvent.Trace(
                    "the device carries terms at version ${terms.acceptedVersion} and is not asking for a newer " +
                        "acknowledgement" + (terms.deadlineSeconds?.let { " yet; its deadline is ahead" } ?: ""),
                ),
            )
            return
        }
        val version = terms.minimumVersion ?: terms.acceptedVersion
        emit(
            ProvisionEvent.Trace(
                "the device wants its terms acknowledged (it has accepted ${terms.acceptedVersion}, requires " +
                    "${terms.minimumVersion ?: "nothing newer"}, deadline " +
                    "${terms.deadlineSeconds?.toString() ?: "none"}); echoing version $version back to it",
            ),
        )
        val written = runCatching { TermsClient(im).acknowledge(version) }
        val status = written.getOrNull()
        if (status?.isSuccess != true) {
            // Firmware of the generation that made the acknowledgement a writable attribute has no verb to answer
            // with and says unknown command; a device holding the terms state under another fabric says so in its own
            // status space. Neither ends the run: the commit is where an unaccepted version is actually paid for, and
            // if it is, the trail named this refusal two steps earlier.
            emit(
                ProvisionEvent.Warning(
                    "the device asked for a terms acknowledgement and then refused it (${refusalOf(written)}); " +
                    "§5.7.4 lets it drop a committed run back into commissioning mode over an unaccepted version, so " +
                    "check the hand-off on the device itself",
                ),
            )
        }
    }

    /**
     * Offers the device this phone's clock, gated on the device serving the cluster at all - the same gate the
     * reference applies, which treats a failed `FeatureMap` read as "no viable time cluster" and sends nothing
     * (`CHIPDeviceController.cpp:3058-3069`).
     *
     * This is the one enrichment the user will never notice, and the reason is worth stating: this app's certificates
     * are minted valid from 2010 to 9999, so a device whose clock sits at the factory epoch accepts *them* and the run
     * looks healthy. The next commissioner's certificate carries a real `NotBefore`, and that one is refused on
     * validity grounds with an error naming the certificate rather than the clock. Setting the time here is what keeps
     * the next run's failure message honest.
     */
    private suspend fun syncDeviceClock(im: ImClient) {
        val times = TimeSynchronizationClient(im)
        if (times.featureMap() == null) return
        val nowMillis = System.currentTimeMillis()
        if (nowMillis < TimeSynchronizationClient.MATTER_EPOCH_UNIX_MILLIS) {
            emit(
                ProvisionEvent.Trace(
                    "the device serves the time cluster, but this phone's clock predates the Matter epoch and has no " +
                        "time worth offering",
                ),
            )
            return
        }
        val epochMicros = (nowMillis - TimeSynchronizationClient.MATTER_EPOCH_UNIX_MILLIS) * 1000L
        val status = runCatching { times.setUtcTime(epochMicros) }.getOrNull()
        if (status?.isSuccess == true) {
            val readBack = runCatching { times.utcTime() }.getOrNull()
            emit(
                ProvisionEvent.Trace(
                    "handed the device the clock: $epochMicros microseconds past the Matter epoch" +
                        (readBack?.let { ", which it reports back as $it" } ?: ""),
                ),
            )
        } else {
            emit(
                ProvisionEvent.Warning(
                    "the device serves the time cluster and refused the clock this phone offered" +
                        (status?.let { " (${it.describe(CommissioningError::name)})" } ?: ": the command went " +
                            "unanswered"),
                ),
            )
        }
    }

    /**
     * Sends a commissioning command and waits out a `Busy`, which this spec answers while the device
     * still has
     * something of mine running: the `NetworkCommissioning` cluster refuses every command while an
     * asynchronous
     * one - a scan, an association - is in flight, and a fail-safe window left armed behind a dead run
     * refuses
     * the next commissioner's commands until it expires. Both are statements about timing and not about the
     * request, so the answer is to ask again later; refusing the run on the first one turns a pause into a
     * failure. The device advertises how long it may take (`ScanMaxTimeSeconds`, the fail-safe window), which
     * bounds the patience, and the waits grow from a short first one so a device that was busy with something
     * trivial is not held for its whole advertised window. `0x9C` is `Busy` in both status spaces the
     * answer can
     * arrive in.
    */
    private suspend fun busyTolerant(what: String, patienceSeconds: Int, send: suspend () -> CommandStatus): CommandStatus {
        var waited = 0
        var pause = BUSY_WAIT_STEP_SECONDS
        while (true) {
            val status = send()
            if (status.code != ImStatus.BUSY || waited + pause > patienceSeconds) return status
            emit(
                ProvisionEvent.Trace(
                    "$what found the device still working; waiting ${pause}s " +
                        "(waited ${waited + pause}s of the ${patienceSeconds}s the device allows)",
                ),
            )
            delay(pause * 1_000L)
            waited += pause
            pause = (pause * 2).coerceAtMost(MAX_BUSY_WAIT_SECONDS)
        }
    }

    /**
     * Asks the device what it is connected to until it reports the join or the patience below runs out. Every ask is
     * one read and every answer goes on the trail with it, because the difference between a device still associating
     * and one that has given up is only visible across the answers - and because a run that waits without saying so
     * is the silent gap the screen then has to fill in with a promise it cannot keep.
     *
     * @param budgetSeconds the seconds this run holds on for: the device's own `ConnectMaxTimeSeconds` where it
     *   publishes one (§11.9.6.4 says the client SHALL NOT expect it sooner, so the run does not decide the
     *   association has failed before the device's own number is spent), or the screen's minute where it does not.
     * @param advertised whether that number is the device's claim or this app's patience, which is the difference
     *   the give-up has to state honestly.
     * @param commandAccepted whether `ConnectNetwork` answered success, which is the device's word that the
     *   association is over and so the only reading under which a report of some other network is a contradiction
     *   rather than a device still on its way.
     */
    private suspend fun awaitJoinReport(
        networks: NetworkCommissioningClient,
        requested: NetworkId,
        budgetSeconds: Int,
        advertised: Boolean,
        commandAccepted: Boolean,
    ): DeviceJoinState? {
        var waitedMillis = 0L
        while (true) {
            val report = networks.deviceJoinState()
            // The report that ends the wait is the device naming the network it was asked for. A name that is not
            // that one ends it only where the command has already claimed the association is over: a device
            // mid-switch keeps reporting the network it is leaving until it is on the one it is joining, and the
            // audit's mistyping case is indistinguishable from that switch until the window has gone.
            val verdict = report?.verdictOn(requested)
            val final = verdict is JoinVerdict.Joined ||
                (verdict is JoinVerdict.JoinedElsewhere && commandAccepted)
            if (final || waitedMillis >= budgetSeconds * 1_000L) return report
            // The poll is logged, and logged without the device's raw reading in it: that reading belongs on the
            // trail once, in the give-up's own line, and repeating it every two seconds is the same clause said N
            // times that the card was trimmed of.
            val says = when {
                report == null -> "the device publishes no join state at all"
                report.lastNetworkingStatus != null -> "the device holds a failure from the last attempt"
                else -> "the device stores the network and is not on it"
            }
            emit(
                ProvisionEvent.Trace(
                    "no join reported yet ($says); ${waitedMillis / 1000} s of the $budgetSeconds s " +
                        (if (advertised) "the device asked for" else "allowed for a device that did not say") +
                        " used, asking again in ${JOIN_POLL_MILLIS / 1000} s",
                ),
            )
            delay(JOIN_POLL_MILLIS)
            waitedMillis += JOIN_POLL_MILLIS
        }
    }

    /** One clause for the trail: what the attempt that just ended amounts to. */
    private fun joinAccount(verdict: JoinVerdict, connect: CommandStatus?): String = when {
        verdict is JoinVerdict.StillNotJoined -> "the device reports itself on no network at all"
        connect != null && !connect.isSuccess -> connect.describe(NetworkCommissioningStatus::name)
        else -> "the device answered nothing about the join"
    }

    /** The device's own account of the failed join, on the trail once: its status name and its value, no requote. */
    private fun emitJoinReading(report: DeviceJoinState?) {
        emit(ProvisionEvent.Trace(report?.reading ?: DeviceJoinState.NO_JOIN_STATE))
    }

    /**
     * The one sentence the failure card gets for a join that did not happen. It states what the device failed to do
     * and it names a password only on the device's own word for it: the driver's reason 15, which is what the unit
     * under test writes, covers an access point refusing the station and an access point shedding load as evenly as
     * it covers a wrong key, and this app used to print the wrong key as the cause of both.
     */
    private fun giveUpSentence(
        target: NetworkTarget,
        report: DeviceJoinState?,
        connect: CommandStatus?,
        budgetSeconds: Int,
        advertised: Boolean,
    ): String {
        val network = target.displayName
        // "Password" is the Wi-Fi run's word; a Thread run's credential is the dataset, and the device's
        // refusal of it says nothing about a password.
        val credential = when (target) {
            is NetworkTarget.Wifi -> "the password for \"$network\""
            is NetworkTarget.Thread -> "the network credentials for \"$network\""
        }
        return when {
            report != null && report.credentialRefused -> "the device says $credential was refused"
            report != null ->
                "the device had not finished joining \"$network\" in the $budgetSeconds s " +
                    (if (advertised) "it asked for" else "this run allows a device that never said how long it needs")

            else ->
                "the device refused to join \"$network\": " +
                    (connect?.describe(NetworkCommissioningStatus::name) ?: "no answer came back at all")
        }
    }

    private fun CommandStatus.orThrowNetwork() {
        if (isSuccess) return
        val hint = if (code == NetworkCommissioningStatus.AUTH_FAILURE) " — check the passphrase" else ""
        throw MatterException(describe(NetworkCommissioningStatus::name) + hint)
    }

    /**
     * How a refused command reads to the user: the device's own status word, and its debug text when
     * it bothers
     * to send one. A general code from the interaction model says nothing about the command, and
     * `INVALID_ACTION`
     * on a command the device's `AcceptedCommandList` claims is not a wrong guess at a wire format — it is
     * firmware refusing invocations as a category, which is what the bench unit's answer to every
     * command was.
    */
    private fun refusalOf(outcome: kotlin.Result<CommandStatus>): String {
        val status = outcome.getOrNull() ?: return outcome.exceptionOrNull()?.message ?: "no answer"
        val what = status.describe(CommissioningError::name)
        val category = if (status.interactionModelStatus && status.code == ImStatus.INVALID_ACTION) {
            " — the device is refusing invocations as a category, not this command"
        } else {
            ""
        }
        return what + category
    }

    /**
     * Reads what a cluster's global attributes say the firmware implements, and records it. Firmware answers
     * these reads even when its command dispatch is broken, which makes the answer the one useful
     * thing to show a
     * user after a command has been refused with a bare status.
    */
    private suspend fun emitDeviceTable(im: ImClient, clusterName: String, cluster: Int): Set<Int> {
        val commands = im.acceptedCommands(Clusters.ROOT_NODE_ENDPOINT, cluster)
        val revision = im.clusterRevision(Clusters.ROOT_NODE_ENDPOINT, cluster)
        if (revision != null || commands.isNotEmpty()) {
            emit(
                ProvisionEvent.Trace(
                    "$clusterName revision ${revision ?: "?"} accepts commands " +
                        commands.sorted().joinToString(" ") { "%02X".format(it) }.ifBlank { "none" },
                ),
            )
        }
        return commands
    }

    private fun emit(event: ProvisionEvent) = onProgress(event)


    /**
     * The payload as it belongs in the trail. The trail is mirrored to logcat, and §13.6 asks a commissioning
     * tool to treat the credentials it hands over an insecure channel as worth protecting, so the two
     * commands
     * that carry a network name and its key are printed with those arguments reduced to a length and a mask.
     * Everything else is printed as the bytes it is: a refusal the user cannot see is a worse outcome than a
     * trace that says a lot.
    */
    private fun tracedPayload(trace: ExchangeChannel.Trace): String =
        if (trace.opcode == InteractionOpcode.INVOKE_REQUEST) {
            maskedNetworkCredentials(trace.payload) ?: trace.payload.toHex(" ")
        } else {
            trace.payload.toHex(" ")
        }

    /**
     * An `AddOrUpdateWiFiNetwork` or `AddOrUpdateThreadNetwork` invocation rendered without its secrets: the SSID
     * keeps its first character and its length, the credential keeps only its length. Null when this invocation is
     * neither of those commands or the payload does not read, in which case the caller prints the bytes.
     */
    private fun maskedNetworkCredentials(payload: ByteArray): String? = runCatching {
        val entry = TlvNode.parseSingle(payload).child(2)?.children?.firstOrNull() ?: return@runCatching null
        val path = entry.child(0) ?: return@runCatching null
        if (path.intAt(1)?.toInt() != Clusters.NETWORK_COMMISSIONING) return@runCatching null
        val name = when (path.intAt(2)?.toInt()) {
            NetworkCommissioningClient.COMMAND_ADD_OR_UPDATE_WIFI_NETWORK -> "AddOrUpdateWiFiNetwork"
            NetworkCommissioningClient.COMMAND_ADD_OR_UPDATE_THREAD_NETWORK -> "AddOrUpdateThreadNetwork"
            else -> return@runCatching null
        }
        val fields = entry.child(1) ?: return@runCatching null
        val ssid = fields.byteStringAt(0)?.toString(Charsets.UTF_8).orEmpty()
        val credential = fields.byteStringAt(1) ?: ByteArray(0)
        "$name (credentials redacted) {0: \"${ssid.take(1)}***\" (${ssid.length} chars), " +
            "1: **** (${credential.size} bytes)" +
            (fields.intAt(2)?.let { ", 2: $it" } ?: "") + "}"
    }.getOrNull()

    companion object {
        /**
         * §11.10.7.2's default for `ExpiryLengthSeconds`, and the budget this app works to: a
         * commissioning run
         * leaves the device's transaction armed for this long unless the device publishes a
         * smaller cumulative
         * maximum, and it is the time the next commissioner has before the staged network is reverted.
        */
        const val DEFAULT_HANDOFF_SECONDS = 900

        /** The breadcrumb this run's transaction is armed with. A device that compares breadcrumbs when the
         *  same fabric re-arms wants the same number both times, so [HandoffStage] reuses this one rather than
         *  inventing a second. */
        const val FAIL_SAFE_BREADCRUMB = 1L

        /** §11.10.7.2: arming zero seconds with a fail-safe context open expires that transaction now. */
        const val EXPIRE_NOW_SECONDS = 0

        /** The breadcrumb the give-up's zero-second arm carries. The reference numbers the step that ends the
         *  transaction rather than the transaction, so this is deliberately not [FAIL_SAFE_BREADCRUMB] - and the
         *  bench pins the pair of numbers the give-up sends. */
        private const val RELEASE_BREADCRUMB = 5L

        /** How long the run waits before re-asking a device that answered `BusyWithOtherAdmin`, in seconds. */
        private const val BUSY_WAIT_STEP_SECONDS = 2

        /** How far the run will wait out another commissioner's window before it reports the refusal. */
        private const val MAX_BUSY_WAIT_SECONDS = 45

        /** How long to wait for a device that has associated to lease an address, and how often to ask (§11.9.6). */
        private const val ADDRESS_POLL_MILLIS = 2_000L
        private const val MAX_ADDRESS_WAIT_MILLIS = 30_000L

        /** How often the run asks the device what it is connected to while an association is under way. */
        private const val JOIN_POLL_MILLIS = 2_000L

        /**
         * The patience a device that publishes no `ConnectMaxTimeSeconds` is given, in seconds. The screen's own
         * promise is the only budget on the table when the device declines to state one, and holding the wait to the
         * number the user has been shown is what keeps those two the same fact. It is not extended into the armed
         * fail-safe the way an advertised window is - the extension in front of the join is asked for with the
         * device's own number and a device that publishes none gets the window already standing, which is what §11.9.8
         * leaves a run that has not been refused anything.
         */
        private const val UNADVERTISED_JOIN_BUDGET_SECONDS = 60

        /** How many times the run stages credentials and asks the device to associate before it gives the
         *  transaction up. The reference walks back to the scan once for the same reason (§5.5.1 leaves nothing
         *  staged, and the session and the commissioning context survive the walk-back); a third attempt would be
         *  a third chance at a wrong passphrase. */
        private const val NETWORK_ATTEMPTS = 2

        /** What the extension in front of a network enable adds on top of the association window and the
         *  handshake budget: the margin the next commissioner needs to reach the device and commit what this run
         *  staged, which is the reason the transaction is left armed at all. */
        private const val HANDOFF_MARGIN_SECONDS = 30

        /** Descriptor.ClusterServerList: the clusters this endpoint implements. */
        private const val ATTRIBUTE_SERVER_LIST = 0x0001
    }
}

/**
 * What the run is doing, one event per step the user can name. The trail the UI and drive mode print is
 * [describe] of these, so the words here are what an operator reads when a run fails - which is why they carry
 * the cause rather than the step number, and why the events after the commit say what the run now owes the
 * device ([Committed], [HandoffReady], [FabricRemovalStarted]) instead of repeating that a step succeeded.
 *
 * The events are also the test surface: [app.matterble.protocol.commission.CommissionerEndToEndTest] asserts on
 * the sequence, because a run that reaches the right state by the wrong route is a run whose failure the trail
 * would have to explain.
 */
sealed class ProvisionEvent {
    data object SecuringChannel : ProvisionEvent()
    data class SecureChannelEstablished(val localSessionId: Int) : ProvisionEvent()
    data object ReadingDeviceTable : ProvisionEvent()
    data class ArmingFailSafe(val seconds: Int) : ProvisionEvent()
    data class SettingRegulatoryConfig(val country: String) : ProvisionEvent()
    data object ScanningNetworks : ProvisionEvent()
    data class NetworksDiscovered(val networks: List<NetworkCommissioningClient.ScanResult>) : ProvisionEvent()
    data object EnablingInterface : ProvisionEvent()
    data class StoringCredentials(val network: String) : ProvisionEvent()
    data class JoiningNetwork(val network: String) : ProvisionEvent()
    data class LinkDroppedWhileJoining(val detail: String) : ProvisionEvent()
    data class ConnectedToNetwork(val network: String) : ProvisionEvent()
    data class DeviceAtAddress(val addresses: List<String>) : ProvisionEvent()

    /** Who the device says it is, as its attestation credentials were read: one line, verdict included. */
    data class AttestationReported(val detail: String) : ProvisionEvent()

    data object CompletingCommissioning : ProvisionEvent()
    data class Warning(val detail: String) : ProvisionEvent()
    data class Trace(val detail: String) : ProvisionEvent()

    /**
     * The run left the device on the network with its commissioning transaction armed, so the device is still
     * commissionable - the old behaviour, kept as the stage-and-hold row. Only a run that left the timer running
     * says it, which is why the deadline is not nullable. [failSafeSeconds] is what the device has left before its
     * fail-safe expires; when that happens the network this run staged goes back with it (§11.9.8.3), so the
     * number is both the handoff's deadline and the length of the invitation.
     */
    data class StageAndHold(val failSafeSeconds: Int) : ProvisionEvent()

    /** The run's own commissioning transaction stays open, with the same deadline reading as above. */
    data class FailSafeHeld(val seconds: Int, val network: String) : ProvisionEvent()
    data class FailSafeExpired(val accepted: Boolean, val network: String) : ProvisionEvent()
    /**
     * The armed window was lengthened in front of the network enable. The two numbers are both in the trail because
     * the shorter one is the deadline the run was planned against, and a commit that arrives late has to be read
     * against the window that was actually holding the transaction open.
     */
    data class FailSafeExtended(val from: Int, val to: Int, val reason: String) : ProvisionEvent()

    /** Step 16 installed this app's throwaway fabric; [fabricIndex] is what Stage C will have to remove. */
    data class FabricInstalled(
        val fabricIndex: Int,
        val fabricId: Long,
        val vendorId: Int,
        val label: String,
    ) : ProvisionEvent()

    data class CaseEstablished(val address: String, val port: Int, val peerSessionId: Int) : ProvisionEvent()

    /** The device accepted `CommissioningComplete`: the network is committed, and the run now has a fabric to undo. */
    data class Committed(val fabricIndex: Int) : ProvisionEvent()

    /**
     * `CommissioningComplete` refused. [detail] names which refusal it was, because `NoFailSafe` and
     * `InvalidAuthentication` mean two different things happened to this run's transaction.
     */
    data class CommitRefused(val detail: String, val stop: RunStop) : ProvisionEvent()

    data class HandoffModeChosen(val mode: HandoffMode, val detail: String) : ProvisionEvent()

    /** A commissioning window is open, and [record] is what the next commissioner has to be given. */
    data class HandoffReady(val record: HandoffRecord) : ProvisionEvent()

    data class HandoffRefused(val detail: String, val stop: RunStop) : ProvisionEvent()

    /**
     * Stage B read the window's own attributes back after the open, so that "the device understood the command" is not
     * the same sentence as "a window is standing open". A null in any slot means the device does not publish that
     * attribute, not that the window is shut.
     */
    data class WindowVerified(
        val windowStatus: Int?,
        val adminFabricIndex: Int?,
        val adminVendorId: Int?,
        val recordVendorId: Int,
    ) : ProvisionEvent()

    /**
     * What the device's two trust tables hold, asked after an operational handshake failed. Read-only by design: an
     * ACL entry written by a fabric this run is about to delete can lock that fabric out of the device it just
     * commissioned, and the group keys of a device this app hands over belong to whoever receives it. The run takes
     * the measurement and leaves the tables alone.
     */
    data class TrustDiagnostics(val detail: String) : ProvisionEvent()

    /** Stage C asked the device to give up this app's fabric. */
    data class FabricRemovalStarted(val fabricIndex: Int, val address: String) : ProvisionEvent()

    data class FabricRemoved(
        val fabricIndex: Int,
        val fabricsBefore: Int?,
        val fabricsAfter: Int?,
        val note: String?,
    ) : ProvisionEvent()

    /** The fabric is still installed, and [detail] is why; [stop] is the row of the table this run stopped at. */
    data class FabricRemovalRefused(val detail: String, val stop: RunStop) : ProvisionEvent()

    /** The trail line for this event, in the voice an operator reads. */
    fun describe(): String = when (this) {
        SecuringChannel -> "opening a secure channel (SPAKE2+)"
        is SecureChannelEstablished -> "secure session 0x${localSessionId.toString(16)} established"
        ReadingDeviceTable -> "reading the device's commissioning table"
        is ArmingFailSafe -> "arming the fail-safe timer for $seconds s"
        is SettingRegulatoryConfig -> "setting the regulatory configuration for $country"
        ScanningNetworks -> "asking the device to scan for networks"
        is NetworksDiscovered -> "the device sees ${networks.size} networks"
        EnablingInterface -> "enabling the network interface"
        is StoringCredentials -> "storing credentials for \"$network\""
        is JoiningNetwork -> "joining \"$network\"; this can take a minute"
        is LinkDroppedWhileJoining -> "the device dropped BLE while joining ($detail)"
        is ConnectedToNetwork -> "connected to \"$network\""
        is DeviceAtAddress -> "the device reports its own address as ${addresses.joinToString(", ")}"
        CompletingCommissioning -> "sending CommissioningComplete"
        is Warning -> "warning: $detail"
        is Trace -> "trace: $detail"
        is StageAndHold -> "on the network, transaction still open: this run stopped before the commit, so " +
            "finish commissioning in the commissioner that keeps the device, inside the $failSafeSeconds s this " +
            "device leaves itself open to a new fabric"
        is FailSafeHeld -> "leaving the transaction armed for $seconds s: until then the device belongs to " +
            "whoever can reach it with the setup code, and after that \"$network\" is reverted"
        is FailSafeExpired -> if (accepted) {
            "expired the fail-safe: \"$network\" is reverted with the transaction it was staged in"
        } else {
            "the device refused the zero-second fail-safe, so \"$network\" stays staged until the armed timer expires"
        }
        is FailSafeExtended -> "extended the fail-safe from $from s to $to s before the network enable: $reason"
        is AttestationReported -> detail
        is FabricInstalled -> "installed fabric $fabricIndex (id 0x" +
            fabricId.toULong().toString(16).uppercase() + ") under vendor 0x" +
            vendorId.toString(16).uppercase() + ", labelled \"$label\"; the device now holds a fabric this run " +
            "means to delete"
        is CaseEstablished -> "CASE to $address:$port established as session 0x" + peerSessionId.toString(16)
        is Committed -> "CommissioningComplete accepted: the network is the device's own now, and fabric " +
            "$fabricIndex is what this run has to remove afterwards"
        is CommitRefused -> "CommissioningComplete refused: $detail; where this run stands: ${stop.describe()}"
        is HandoffModeChosen -> "hand-off ${mode.label}: $detail"
        is HandoffReady -> record.describe() + "; as JSON: " + record.toJson()
        is HandoffRefused -> "the commissioning window was refused: $detail; ${stop.describe()}"
        is WindowVerified ->
            "the device reports " +
                (windowStatus?.let { "window status ${CommissioningWindowStatus.name(it)}" } ?: "no window status at all") +
                (adminFabricIndex?.let { ", opened by fabric $it" } ?: "") +
                (adminVendorId?.let { ", announcing vendor 0x${it.toString(16).uppercase()}" } ?: "") +
                if (adminVendorId != null && adminVendorId != recordVendorId) {
                    " where the hand-off record's pairing code says 0x${recordVendorId.toString(16).uppercase()}"
                } else {
                    ""
                }
        is TrustDiagnostics -> detail
        is FabricRemovalStarted -> "asking the device over $address to give up fabric $fabricIndex"
        is FabricRemoved -> "fabric $fabricIndex removed" + removalEvidence(fabricsBefore, fabricsAfter, note)
        is FabricRemovalRefused -> "the device kept the fabric: $detail; ${stop.describe()}"
    }
}

/** A fabric count in prose, with the plural carried by the number rather than by the reader's arithmetic. */
private fun fabricCount(count: Int): String = "$count fabric" + (if (count == 1) "" else "s")

/**
 * The evidence a removal leaves behind, in one balanced parenthesis - or in none, which is what a removal that
 * never got a count and never said anything earns. The two counts are the proof of the act (a socket that dies
 * before answering is documented success, so the sentence carries the arithmetic even where no answer came back
 * to be read), and where the device added its own words those are quoted inside the same brackets instead of
 * trailing an unclosed one, which is the shape this line had until it was fixed.
 */
private fun removalEvidence(fabricsBefore: Int?, fabricsAfter: Int?, note: String?): String {
    val counted = fabricsBefore?.let { before ->
        "it reported ${fabricCount(before)} beforehand, " +
            (fabricsAfter?.let { "${fabricCount(it)} now" } ?: "no answer came to the read afterwards")
    }
    return listOfNotNull(counted, note?.let { "the device said: $it" })
        .joinToString("; ")
        .let { if (it.isEmpty()) "" else " ($it)" }
}