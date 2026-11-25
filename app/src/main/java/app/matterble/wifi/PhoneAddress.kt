package app.matterble.wifi

import java.net.Inet4Address
import java.net.NetworkInterface

/**
 * The IPv4 the phone holds on the wireless network, or null when it holds none.
 *
 * A port probe only means something together with the address it was asked from. A phone on one subnet and a device
 * on another are separated by a router that may drop traffic, and silence from there describes that router rather
 * than the device; a run that reports an answer without saying where it came from leaves the next reader to guess
 * which of the two it measured.
 */
fun phoneWifiAddress(): String? {
    val interfaces = NetworkInterface.getNetworkInterfaces()?.toList() ?: return null
    val ordered = interfaces.sortedByDescending { interfaceAddress -> interfaceAddress.name.startsWith("wlan") }
    return ordered
        .asSequence()
        .filter { interfaceAddress -> interfaceAddress.isUp && !interfaceAddress.isLoopback }
        .flatMap { interfaceAddress -> interfaceAddress.inetAddresses.toList() }
        .filterIsInstance<Inet4Address>()
        .firstOrNull { address -> address.isSiteLocalAddress }
        ?.hostAddress
}
