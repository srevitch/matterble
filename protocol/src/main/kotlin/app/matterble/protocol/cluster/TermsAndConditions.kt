package app.matterble.protocol.cluster

import app.matterble.protocol.im.ImClient
import app.matterble.protocol.tlv.TlvTags

/**
 * The terms-and-conditions state of General Commissioning (0x0030, §5.7.4's Enhanced Setup Flow). A device that
 * carries terms and was never acknowledged refuses the *commit* rather than the write: `CommissioningComplete` comes
 * back with one of the terms codes (`kTCAcknowledgementsNotReceived`, `kTCMinVersionNotMet`,
 * `kRequiredTCNotAccepted`, `GeneralCommissioningCluster.cpp:474-512`), so a run that skipped the step reports a
 * fabric that failed to install rather than a commissioner that never answered a question. That asymmetry is why this
 * run asks.
 *
 * The ask is one question of the device, answered by the device's own numbers: what it has accepted, the version below
 * which it treats that acceptance as stale, whether it is asking for a new acknowledgement right now, and the date
 * after which accepting stops being optional. What this app sends back is the version the device itself named - a
 * phone commissioning four steps from a pairing code has no terms text of its own to present, so the honest claim is
 * "I am speaking to you at that version" - and the trail records that claim instead of a checkbox the user never saw.
 */
class TermsClient(private val im: ImClient, private val endpoint: Int = Clusters.ROOT_NODE_ENDPOINT) {

    /**
     * The device's terms state.
     *
     * @param acceptedVersion `TCAcceptedVersion`: the newest version the device has been told was accepted.
     * @param minimumVersion `TCMinRequiredVersion`: at or below this the device treats its terms as unaccepted.
     * @param acknowledgementRequired `TCAcknowledgementsRequired`: the device saying in as many words that it wants an
     *   acknowledgement now - its own statement, not derived from the other numbers.
     * @param deadlineSeconds `TCUpdateDeadline`: Matter-epoch seconds after which acceptance stops being optional; the
     *   attribute is nullable and null means the device imposes no date.
     */
    data class Terms(
        val acceptedVersion: Int,
        val minimumVersion: Int?,
        val acknowledgementRequired: Boolean,
        val deadlineSeconds: Long?,
    ) {
        /**
         * Whether this device's own numbers call for an acknowledgement at [nowSeconds]. The flag is the device asking;
         * a minimum it has outgrown and a deadline that has passed are the same ask written two other ways, and
         * firmware sets any one of the three. None of the three is this run's opinion about the terms.
         */
        fun demandsAcknowledgement(nowSeconds: Long): Boolean =
            acknowledgementRequired ||
                (minimumVersion != null && acceptedVersion < minimumVersion) ||
                (deadlineSeconds != null && deadlineSeconds <= nowSeconds)
    }

    /**
     * What the device carries, or null when it carries no terms at all. The feature is optional and most firmware has
     * nothing to carry, so the absent answer is the common one: a read of an attribute the device does not serve comes
     * back as a status, which [ImClient.readAttribute] already reduces to null.
     */
    suspend fun read(): Terms? {
        val accepted = im.readAttribute(endpoint, Clusters.GENERAL_COMMISSIONING, ATTRIBUTE_TC_ACCEPTED_VERSION)?.int
            ?.toInt() ?: return null
        return Terms(
            acceptedVersion = accepted,
            minimumVersion = im.readAttribute(endpoint, Clusters.GENERAL_COMMISSIONING, ATTRIBUTE_TC_MIN_VERSION)?.int
                ?.toInt(),
            acknowledgementRequired = im.readAttribute(
                endpoint,
                Clusters.GENERAL_COMMISSIONING,
                ATTRIBUTE_TC_ACKNOWLEDGEMENTS_REQUIRED,
            )?.boolean == true,
            deadlineSeconds = im.readAttribute(
                endpoint,
                Clusters.GENERAL_COMMISSIONING,
                ATTRIBUTE_TC_UPDATE_DEADLINE,
            )?.int,
        )
    }

    /**
     * `SetTCAcknowledgements` (0x30/0x06): the one verb this cluster offers, because every terms attribute is read-only
     * in the data model (`controller-clusters.matter:1732-1736`) and the write path is this command
     * (`controller-clusters.matter:1788`, request `SetTCAcknowledgementsRequest` at `:1772`), which is also exactly
     * what the reference sends (`CHIPDeviceController.cpp:4003-4010`, handled device-side at
     * `GeneralCommissioningCluster.cpp:616-640`). A firmware generation that made the acknowledgement a writable
     * attribute answers this invoke as an unknown command; that is a fact for the trail, not a failed run, because the
     * state the commit checks is the same either way.
     *
     * @param userResponse the bitfield a device's terms may ask a commissioner to echo (accepted, declined, deferred).
     *   This app presents no terms text, so it echoes none and asserts only the version - the honest version of "I am
     *   speaking to you at that version".
     */
    suspend fun acknowledge(version: Int, userResponse: Int = 0): CommandStatus =
        // The device answers with `{0: errorCode}` and no debug slot, and refuses the invoke outright when it has no
        // terms state to write into. `commandStatus` is the same reading every other client in this codebase uses:
        // the cluster's own numbering when the refusal names a cluster, the interaction model's when it does not -
        // which matters here more than elsewhere, because this cluster's codes 5, 6 and 7 are other clusters'
        // errors under any other table. The command is admin-privileged and the session this run holds is exactly
        // that: the one its own fabric opened, which is the compatibility switch §8.10.5's exemption is about.
        commandStatus(
            im.invoke(
                endpoint = endpoint,
                cluster = Clusters.GENERAL_COMMISSIONING,
                command = COMMAND_SET_TC_ACKNOWLEDGEMENTS,
                fields = {
                    putUIntWidth(TlvTags.context(0), version.toLong(), 2)
                    putUIntWidth(TlvTags.context(1), userResponse.toLong(), 2)
                },
            ),
        )

    companion object {
        /** `TCAcceptedVersion` (`controller-clusters.matter:1732`). */
        const val ATTRIBUTE_TC_ACCEPTED_VERSION = 0x0005
        const val ATTRIBUTE_TC_MIN_VERSION = 0x0006

        /** `TCAcknowledgements`: readable here, written by [acknowledge] rather than by a write. */
        const val ATTRIBUTE_TC_ACKNOWLEDGEMENTS = 0x0007
        const val ATTRIBUTE_TC_ACKNOWLEDGEMENTS_REQUIRED = 0x0008
        const val ATTRIBUTE_TC_UPDATE_DEADLINE = 0x0009

        /** The command that carries an acknowledgement (0x30/0x06). */
        const val COMMAND_SET_TC_ACKNOWLEDGEMENTS = 0x06
    }
}
