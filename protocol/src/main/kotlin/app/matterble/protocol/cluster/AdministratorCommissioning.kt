package app.matterble.protocol.cluster

import app.matterble.protocol.im.ImClient
import app.matterble.protocol.tlv.TlvTags

/**
 * AdministratorCommissioning (0x003C): the only cluster that lets a *current* administrator hand the device
 * to a *next* one; command codes and field tags are per `administrator-commissioning-cluster.xml:53,64,73`.
 *
 * All three commands carry the `administer` privilege and are declared `mustUseTimedInvoke`, so each is sent
 * inside a timed window opened on the same exchange, always at [ImClient.TIMED_WINDOW_MS]: no caller has ever
 * wanted a window of a different length, and the round trip the window has to outlast does not vary by command.
 * The server-side checks this class pre-empts are in
 * `AdministratorCommissioningLogic.cpp:52-73`; the bounds on the timeout are in
 * `CommissioningWindowManager.cpp:335-346`: the ceiling is 48 hours *only* with extended advertising and zero
 * fabrics installed, otherwise 15 minutes, with a floor of 180 seconds (`MinCommissioningTimeout`,
 * `CommissioningWindowManager.h:82-85`). A device already holding this run's fabric is past the zero-fabric
 * case, so the realistic ceiling for this app is 15 minutes.
 *
 * An enhanced open turns BLE advertising off (`CommissioningWindowManager.cpp:396`): once operational, a
 * device is commissioned into fabrics over the network only - the window opens over CASE, and the next
 * commissioner is expected to arrive over the network. `RevokeCommissioning` first expires any fail-safe held
 * by an open PASE session before closing the window (`AdministratorCommissioningLogic.cpp:107-124`), so a
 * revoked window releases a half-started commissioning too.
 */
class AdministratorCommissioningClient(
    private val im: ImClient,
    private val endpoint: Int = Clusters.ROOT_NODE_ENDPOINT,
) {

    /**
     * `OpenCommissioningWindow` (0x00): opens an enhanced (verifier-based) window. The arguments are checked
     * against the server (`AdministratorCommissioningLogic.cpp:52-73`), because each is refused
     * `PAKEParameterError` or `InvalidCommand` on the device with no more detail than the status itself. The
     * verifier is the serialized SPAKE2+ state (32-byte scalar plus a 65-byte uncompressed point, hence 97);
     * iterations and salt are the PBKDF parameters the next commissioner spends against the passcode.
     */
    suspend fun openEnhancedWindow(
        timeoutSeconds: Int,
        verifier: ByteArray,
        discriminator: Int,
        iterations: Int,
        salt: ByteArray,
    ): CommandStatus {
        require(verifier.size == VERIFIER_LENGTH) {
            "the PAKE verifier is ${verifier.size} bytes; the server deserializes exactly $VERIFIER_LENGTH" +
                " (AdministratorCommissioningLogic.cpp:69-70 refuses any other length PAKEParameterError)"
        }
        require(iterations in MIN_ITERATIONS..MAX_ITERATIONS) {
            "iterations $iterations is outside $MIN_ITERATIONS..$MAX_ITERATIONS," +
                " the PBKDF range the server enforces (AdministratorCommissioningLogic.cpp:56-59)"
        }
        require(salt.size in MIN_SALT_LENGTH..MAX_SALT_LENGTH) {
            "the salt is ${salt.size} bytes; the server enforces $MIN_SALT_LENGTH..$MAX_SALT_LENGTH" +
                " (AdministratorCommissioningLogic.cpp:60-63)"
        }
        require(discriminator in 0..MAX_DISCRIMINATOR) {
            "the discriminator $discriminator exceeds $MAX_DISCRIMINATOR (0xFFF)," +
                " the 12-bit ceiling the server enforces (AdministratorCommissioningLogic.cpp:67)"
        }
        return im.invoke(
            endpoint, CLUSTER, COMMAND_OPEN_COMMISSIONING_WINDOW,
            fields = {
                putUIntWidth(TlvTags.context(0), timeoutSeconds.toLong(), 2)
                putByteString(TlvTags.context(1), verifier)
                putUIntWidth(TlvTags.context(2), discriminator.toLong(), 2)
                putUIntWidth(TlvTags.context(3), iterations.toLong(), 4)
                putByteString(TlvTags.context(4), salt)
            },
            timedInvokeWindowMs = ImClient.TIMED_WINDOW_MS,
            expectsResponse = false,
        ).let { commandStatus(it) }
    }

    /**
     * `OpenBasicCommissioningWindow` (0x01): opens a window that authenticates the next commissioner with the
     * device's setup passcode rather than a fresh verifier. Needs the `BC` feature bit, which this client does not
     * pre-probe: `HandoffMode` reads this cluster's `FeatureMap` before it chooses this command over the enhanced
     * one, and a device without the feature answers the invocation itself.
     */
    suspend fun openBasicWindow(timeoutSeconds: Int): CommandStatus =
        im.invoke(
            endpoint, CLUSTER, COMMAND_OPEN_BASIC_COMMISSIONING_WINDOW,
            fields = { putUIntWidth(TlvTags.context(0), timeoutSeconds.toLong(), 2) },
            timedInvokeWindowMs = ImClient.TIMED_WINDOW_MS,
            expectsResponse = false,
        ).let { commandStatus(it) }

    /**
     * `RevokeCommissioning` (0x02): closes an open window and first expires a fail-safe held by an open
     * PASE session (`AdministratorCommissioningLogic.cpp:107-124`); a closed window answers `WindowNotOpen`,
     * so a revoke after a window has already lapsed is a no-op the caller can read as such.
     */
    suspend fun revoke(): CommandStatus =
        im.invoke(
            endpoint, CLUSTER, COMMAND_REVOKE_COMMISSIONING,
            timedInvokeWindowMs = ImClient.TIMED_WINDOW_MS,
            expectsResponse = false,
        ).let { commandStatus(it) }

    /** `WindowStatus` (0x0000): a [CommissioningWindowStatus]. */
    suspend fun windowStatus(): Int? =
        im.readAttribute(endpoint, CLUSTER, ATTRIBUTE_WINDOW_STATUS)?.int?.toInt()

    /** `AdminFabricIndex` (0x0001): the fabric that opened the window, nullable when none is open. */
    suspend fun adminFabricIndex(): Int? =
        im.readAttribute(endpoint, CLUSTER, ATTRIBUTE_ADMIN_FABRIC_INDEX)?.int?.toInt()

    /** `AdminVendorId` (0x0002): the vendor announced by the open window, nullable when none is open. */
    suspend fun adminVendorId(): Int? =
        im.readAttribute(endpoint, CLUSTER, ATTRIBUTE_ADMIN_VENDOR_ID)?.int?.toInt()

    companion object {
        /** One cluster per client, so the id is named once rather than spelled at every call. */
        private const val CLUSTER = Clusters.ADMINISTRATOR_COMMISSIONING

        const val COMMAND_OPEN_COMMISSIONING_WINDOW = 0x00
        const val COMMAND_OPEN_BASIC_COMMISSIONING_WINDOW = 0x01
        const val COMMAND_REVOKE_COMMISSIONING = 0x02

        const val ATTRIBUTE_WINDOW_STATUS = 0x0000
        const val ATTRIBUTE_ADMIN_FABRIC_INDEX = 0x0001
        const val ATTRIBUTE_ADMIN_VENDOR_ID = 0x0002

        /** Serialized SPAKE2+ verifier: `kSpake2p_VerifierSerialized_Length` = 32 + 65. */
        const val VERIFIER_LENGTH = 97
        /** `kSpake2p_Min_PBKDF_Iterations` / `_Max_PBKDF_Iterations` (`CHIPCryptoPAL.h:88-89`). */
        const val MIN_ITERATIONS = 1_000
        const val MAX_ITERATIONS = 100_000
        /** `kSpake2p_Min_PBKDF_Salt_Length` / `_Max_PBKDF_Salt_Length` (`CHIPCryptoPAL.h:86-87`). */
        const val MIN_SALT_LENGTH = 16
        const val MAX_SALT_LENGTH = 32
        /** `kMaxDiscriminatorValue`: the 12-bit ceiling on a commissioning discriminator. */
        const val MAX_DISCRIMINATOR = 0xFFF
    }
}

/** `CommissioningWindowStatusEnum`: what `WindowStatus` reports. */
object CommissioningWindowStatus {
    const val WINDOW_NOT_OPEN = 0x00
    const val ENHANCED_WINDOW_OPEN = 0x01
    const val BASIC_WINDOW_OPEN = 0x02

    fun name(code: Int): String = when (code) {
        WINDOW_NOT_OPEN -> "no window is open"
        ENHANCED_WINDOW_OPEN -> "an enhanced (verifier) window is open"
        BASIC_WINDOW_OPEN -> "a basic (passcode) window is open"
        else -> "status 0x${code.toString(16)}"
    }
}

/** The `StatusCode` enum of AdministratorCommissioning, its cluster-specific failure space. */
object AdministratorCommissioningError {
    /**
     * Ambiguous on purpose: the same code answers a window already open *and* a fail-safe still armed or
     * busy (`AdministratorCommissioningLogic.cpp:53,55` for the enhanced window, `:92,93` for the basic
     * one). That is why this app opens a window only after a commit that has disarmed the fail-safe - a
     * `BUSY` from that position can only mean one thing.
     */
    const val BUSY = 0x02
    const val PAKE_PARAMETER_ERROR = 0x03
    const val WINDOW_NOT_OPEN = 0x04

    fun name(code: Int): String = when (code) {
        BUSY -> "busy: a window is open or the fail-safe is still armed"
        PAKE_PARAMETER_ERROR -> "the PAKE parameters, or the invoking fabric, were refused"
        WINDOW_NOT_OPEN -> "no commissioning window was open to revoke"
        else -> "error 0x${code.toString(16)}"
    }
}
