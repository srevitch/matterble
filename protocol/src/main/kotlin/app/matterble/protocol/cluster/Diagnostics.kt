package app.matterble.protocol.cluster

import app.matterble.protocol.im.AttributePath
import app.matterble.protocol.im.ImClient
import app.matterble.protocol.tlv.TlvNode
import java.net.InetAddress

/**
 * General Diagnostics (0x33). Only `NetworkInterfaces` is read here, because it is the one place a device
 * says the address it holds. That is the fact the next commissioner needs to reach the device and nothing
 * else in a Bluetooth-only run can answer it: the address is in no commissioning cluster, the commission-mode
 * advertisement that carried it died with this session, and mDNS does not cross a router. A device that does
 * not serve the attribute is answering `UNSUPPORTED_CLUSTER` to the read, which is a normal outcome, not a
 * failure - the cluster is only required where a device claims it.
 */
class GeneralDiagnosticsClient(private val im: ImClient) {

    /**
     * One entry of the `NetworkInterface` struct: the addresses it holds. The struct also names the interface
     * (`NetworkInterfaceName`, 0) and says whether it is operational (`IsOperational`, 1), and both are skipped:
     * this read answers one question, where can the next commissioner reach the device, and neither field bears
     * on it - what is on an interface decides, not what it is called or which of its roles it is in.
     */
    data class Interface(
        val ipv4: List<String>,
        val ipv6: List<String>,
    ) {
        /**
         * What to tell a user: the addresses a commissioner could actually use, IPv4 first. An interface that holds
         * the unspecified address has associated without leasing, which is a statement about timing and not an
         * address: passed on as one, a run probes the Matter port at 0.0.0.0, gets nothing back, and reports a
         * device that bound nothing.
         */
        fun reachableAddresses(): List<String> = (ipv4 + ipv6).filterNot { it == UNSPECIFIED_V4 || it == UNSPECIFIED_V6 }

        private companion object {
            /** What an interface answers before it has leased, one spelling per address family. */
            const val UNSPECIFIED_V4 = "0.0.0.0"
            const val UNSPECIFIED_V6 = "::"
        }
    }

    /**
     * `NetworkInterfaces` (0x0000), an array of `NetworkInterface`. An interface with no address on it is
     * dropped rather than reported empty: it says nothing a run cannot already see from the join.
     *
     * A list this client requested in one read can be reported in several messages: the device repeats the path
     * in each and carries the next slice of the array, so the entries are gathered across every report before
     * anything is parsed - reading only the first message reports the interfaces that happened to fit and hides
     * the device's statement that it said more.
     */
    suspend fun networkInterfaces(endpoint: Int): List<Interface> {
        val path = AttributePath(endpoint, Clusters.GENERAL_DIAGNOSTICS, ATTRIBUTE_NETWORK_INTERFACES)
        val reports = im.read(paths = listOf(path))
        return reports.values
            .filter { it.endpoint == endpoint && it.cluster == path.cluster && it.attribute == path.attribute }
            .flatMap { it.data.children.orEmpty() }
            .mapNotNull { entry ->
                Interface(
                    ipv4 = addresses(entry, 5, 4),
                    ipv6 = addresses(entry, 6, 16).filterNot { it.startsWith("fe80") },
                ).takeIf { it.ipv4.isNotEmpty() || it.ipv6.isNotEmpty() }
            }
    }

    /**
     * The address arrays are arrays of octet strings, four bytes for IPv4 and sixteen for IPv6; the ZCL data model
     * still carries the legacy eight-byte length for the IPv6 one, so an entry of any other size is skipped instead
     * of trusted. A device whose element is not a byte string at all is skipped the same way: what a device answers
     * is data. The element under the tag is itself the array, so its children are the addresses.
     */
    private fun addresses(entry: TlvNode, tag: Int, length: Int): List<String> =
        entry.child(tag)?.children.orEmpty().mapNotNull { element ->
            val bytes = runCatching { element.byteString }.getOrNull() ?: return@mapNotNull null
            if (bytes.size != length) return@mapNotNull null
            runCatching { InetAddress.getByAddress(bytes).hostAddress }.getOrNull()
        }

    companion object {
        const val ATTRIBUTE_NETWORK_INTERFACES = 0x0000
    }
}
