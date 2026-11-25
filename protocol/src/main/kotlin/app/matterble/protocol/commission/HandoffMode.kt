package app.matterble.protocol.commission

import app.matterble.protocol.cluster.AdministratorCommissioningClient
import app.matterble.protocol.cluster.Clusters
import app.matterble.protocol.im.ImClient

/**
 * How this device can be handed to a second commissioner, decided from what the device publishes rather than
 * from a setting.
 *
 * The three rows are §"Stage B - opening the window, and what the hand-off record carries" verbatim. They are
 * a property of the firmware, read at step 6 from `AdministratorCommissioning`'s own `AcceptedCommandList`
 * and `FeatureMap`, and they are read *before* anything is staged because [STAGE_AND_HOLD] means the run must
 * not commit at all: a device with no way to open a window cannot be handed off after a commit, and
 * committing it first would spend the user's pairing-button press to produce a device nobody else can
 * commission.
*/
enum class HandoffMode(val label: String, val reason: String) {
    /**
     * The device accepts `OpenCommissioningWindow` (0x00), so an administrator can write a verifier
     * into it and
     * hand out a *fresh* passcode. This is the enhanced commissioning method every shipping
     * commissioner speaks
     * (§"Stage B - opening the window"), and the bench unit is in this row: its accepted list is
     * `{0x00, 0x02}`
     * (`TEST-DEVICE.md:103`).
    */
    ENHANCED(
        label = "enhanced",
        reason = "the device accepts OpenCommissioningWindow, so this app can write a verifier and hand out a " +
            "passcode of its own choosing",
    ),

    /**
     * The device accepts `OpenBasicCommissioningWindow` (0x01) and publishes `FeatureMap` bit 0 (`BC`). The
     * window then runs on the device's factory passcode and discriminator, and the hand-off is the
     * code already
     * on the label.
    */
    BASIC(
        label = "basic",
        reason = "the device serves only OpenBasicCommissioningWindow, so the window reopens the device's own " +
            "factory passcode and the hand-off is the code on its label",
    ),

    /**
     * Neither, or no `AdministratorCommissioning` at all. The run behaves as it always did - stage the
     * network,
     * hold the fail-safe, let the next commissioner commit - and the trail says that this, rather than the
     * device, is why.
    */
    STAGE_AND_HOLD(
        label = "stage-and-hold",
        reason = "the device publishes no way for an administrator to open a commissioning window, so a commit " +
            "would lock the next commissioner out; the run stages the network and leaves the transaction armed",
    ),
    ;

    /** Whether a run may commit at all: with no way to open a window afterwards, a commit strands the device. */
    val canCommit: Boolean get() = this != STAGE_AND_HOLD
}

/**
 * What the device published about its commissioning window, and about its fabric slots, at step 6.
 *
 * Every field here is a read that can come back empty on firmware that serves the cluster but not the
 * attribute, and each absence has a consequence spelled out by [mode]: an unreadable `FeatureMap` is not
 * evidence that `BC` is absent, only that the basic path cannot be confirmed, and a missing
 * `SupportedFabrics` means the run cannot check for a free slot and has to let `AddNOC` answer `TableFull`
 * instead.
 */
data class DeviceWindowCapability(
    /** Whether 0x3C appears in the caller's cluster table; null when the caller brought none, which is not
     *  evidence the cluster is absent - the published command answers are trusted instead. */
    val adminClusterServed: Boolean?,
    /** `AcceptedCommandList` of 0x3C; empty when the read failed or the cluster is absent. */
    val acceptedCommands: Set<Int>,
    /** `FeatureMap` of 0x3C, raw: the only evidence of the basic window's `BC` bit. */
    val featureMap: Long?,
    /** `ClusterRevision` of 0x3C, as the device reports it. */
    val adminClusterRevision: Int?,
    /** `SupportedFabrics` (0x3E/0x0002): fabric slots this device has, nominal rather than measured. */
    val supportedFabrics: Int?,
    /** `CommissionedFabrics` (0x3E/0x0003): how many slots are filled now. */
    val commissionedFabrics: Int?,
    /** `ClusterRevision` of OperationalCredentials, kept so a refusal can be read against the table served. */
    val credentialsClusterRevision: Int?,
) {
    /**
     * The cluster's `BC` feature (`FeatureMap` bit 0), the basic window's gate; null when the read was empty.
     */
    val basicFeaturePublished: Boolean? = featureMap?.let { it and BASIC_FEATURE_BIT != 0L }

    /** Whether a slot is free, as far as the device's own two counts agree; null when it gave neither. */
    val hasFreeFabricSlot: Boolean? = supportedFabrics?.let { (commissionedFabrics ?: 0) < it }

    /** The mode this capability decides, with no assumptions the device did not publish. */
    fun mode(): HandoffMode = when {
        adminClusterServed == false -> HandoffMode.STAGE_AND_HOLD
        AdministratorCommissioningClient.COMMAND_OPEN_COMMISSIONING_WINDOW in acceptedCommands -> HandoffMode.ENHANCED
        AdministratorCommissioningClient.COMMAND_OPEN_BASIC_COMMISSIONING_WINDOW in acceptedCommands &&
            basicFeaturePublished == true -> HandoffMode.BASIC
        else -> HandoffMode.STAGE_AND_HOLD
    }

    /** What the device published, in the words the trail prints: the reads, and the mode they resolve to. */
    fun describe(): String {
        val commands = acceptedCommands.sorted().joinToString(" ") { "%02X".format(it) }.ifBlank { "nothing" }
        val bits = featureMap?.let { "0x" + it.toString(16) } ?: "unreadable"
        return "AdministratorCommissioning " +
            (if (adminClusterServed == false) "is not served at all" else "revision ${adminClusterRevision ?: "?"} " +
                "accepts $commands and publishes FeatureMap $bits") +
            "; OperationalCredentials reports ${commissionedFabrics ?: "?"} of ${supportedFabrics ?: "?"} fabric " +
            "slots at revision ${credentialsClusterRevision ?: "?"} -> ${mode().label} hand-off: ${mode().reason}"
    }

    companion object {
        /** `FeatureMap` bit 0 of AdministratorCommissioning: the `BC` (basic commissioning) feature. */
        const val BASIC_FEATURE_BIT = 0x1L
    }
}

/**
 * Reads step 6's hand-off inputs. Kept apart from the run itself so a re-run of Stage B against a persisted
 * fabric - which never walked the Bluetooth half of the flow - asks the device the same questions before it
 * opens a window.
 */
object WindowCapabilityReader {
    /**
     * Reads 0x3C's `AcceptedCommandList`, `FeatureMap` and `ClusterRevision`, and 0x3E's fabric counts and
     * `ClusterRevision`. The endpoint's cluster table is asked as [servedClusters] rather than read again:
     * [MatterProvisioner] read it before staging anything and hands it down, so one run does not ask one
     * question twice. Null is a caller that has no table - a Stage B re-run, which never walked the
     * Bluetooth half of the flow: [DeviceWindowCapability.adminClusterServed] then stays null and the
     * published command answers are trusted, the interop branch README §"Interoperability notes" records.
     * Nothing here is fatal: a device that refuses every one of these reads gets a
     * [DeviceWindowCapability] with nothing in it, which resolves to [HandoffMode.STAGE_AND_HOLD] - the
     * safe answer, because it is the mode that commits nothing.
    */
    suspend fun read(im: ImClient, servedClusters: Set<Int>?): DeviceWindowCapability {
        val commands = runCatching {
            im.acceptedCommands(Clusters.ROOT_NODE_ENDPOINT, Clusters.ADMINISTRATOR_COMMISSIONING)
        }.getOrDefault(emptySet())
        val featureMap = runCatching {
            im.readAttribute(
                Clusters.ROOT_NODE_ENDPOINT,
                Clusters.ADMINISTRATOR_COMMISSIONING,
                ATTRIBUTE_FEATURE_MAP,
            )?.int
        }.getOrNull()
        val adminRevision = runCatching {
            im.clusterRevision(Clusters.ROOT_NODE_ENDPOINT, Clusters.ADMINISTRATOR_COMMISSIONING)
        }.getOrNull()
        val supported = runCatching {
            im.readAttribute(
                Clusters.ROOT_NODE_ENDPOINT,
                Clusters.OPERATIONAL_CREDENTIALS,
                ATTRIBUTE_SUPPORTED_FABRICS,
            )?.int?.toInt()
        }.getOrNull()
        val commissioned = runCatching {
            im.readAttribute(
                Clusters.ROOT_NODE_ENDPOINT,
                Clusters.OPERATIONAL_CREDENTIALS,
                ATTRIBUTE_COMMISSIONED_FABRICS,
            )?.int?.toInt()
        }.getOrNull()
        val credentialsRevision = runCatching {
            im.clusterRevision(Clusters.ROOT_NODE_ENDPOINT, Clusters.OPERATIONAL_CREDENTIALS)
        }.getOrNull()
        return DeviceWindowCapability(
            adminClusterServed = servedClusters?.contains(Clusters.ADMINISTRATOR_COMMISSIONING),
            acceptedCommands = commands,
            featureMap = featureMap,
            adminClusterRevision = adminRevision,
            supportedFabrics = supported,
            commissionedFabrics = commissioned,
            credentialsClusterRevision = credentialsRevision,
        )
    }

    /** `FeatureMap` is a global attribute, so it sits at 0xFFFC rather than in the cluster's own range. */
    private const val ATTRIBUTE_FEATURE_MAP = 0xFFFC

    private const val ATTRIBUTE_SUPPORTED_FABRICS = 0x0002
    private const val ATTRIBUTE_COMMISSIONED_FABRICS = 0x0003
}
