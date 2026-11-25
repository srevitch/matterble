package app.matterble.protocol.commission

import app.matterble.protocol.cluster.OperationalCredentialsClient
import app.matterble.protocol.credentials.FabricMaterial

/**
 * The read-only question this app used to answer by deleting something: how many administrators does the device
 * count right now?
 *
 * [commissionedFabricCount] costs one CASE session and no state change. The count it returns is the unfiltered
 * `CommissionedFabrics`, which is the only observable that answers "did somebody else arrive?" — the `Fabrics` list
 * beside it is fabric-filtered, so it names *this* phone and never the other administrator. That is why the caller
 * reads the count rather than the list, and why Stage C's gate keys on the same number: the difference between
 * handing over and handing back nothing is the device counting one fabric before the removal and two when the
 * hand-off is asked to finish.
 *
 * The failure case is the interesting one: a device that cannot be reached at the stored address throws what the
 * session throws, which the caller reads as "we cannot ask it", not as "it refused".
 */
object FabricInventory {

    /**
     * Re-opens CASE to the address [fabric] was committed against and reads how many fabrics the device counts.
     * Null is an answer and not a failure: the attribute is optional, and a device that will not say reads to the
     * caller exactly as a device that cannot be reached does.
     *
     * @throws app.matterble.protocol.MatterException when the device is unreachable or the session cannot be opened;
     *   the caller treats that as a device-side unknown and falls back to removing without asking.
     */
    suspend fun commissionedFabricCount(fabric: FabricMaterial): Int? {
        val operational = OperationalAccess.open(fabric)
        try {
            return OperationalCredentialsClient(operational.im).commissionedFabrics()
        } finally {
            operational.close("fabric inventory read")
        }
    }
}
