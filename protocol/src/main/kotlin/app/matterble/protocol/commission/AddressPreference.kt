package app.matterble.protocol.commission

/**
 * Which of the addresses a device names for itself this run should dial first.
 *
 * A device answers `GeneralDiagnostics.NetworkInterfaces` with every address it holds, in whatever order its
 * stack enumerated them, and a multi-homed machine is honest about all of them: the bench unit is one process on
 * a desktop and reports its WLAN lease beside eight container bridges and two virtual-machine bridges it shares
 * with the host. The device is not lying - it does answer on those addresses, from the host's point of view -
 * but the commissioning phone is on one subnet and those bridges are on another machine's imagination, so the
 * first entry is a routable-looking dead end and the run that dials it loses the fail-safe window to a read
 * timeout. Measured on the bench: a device reporting `172.17.0.1, 172.20.0.1, 172.18.0.1, 172.19.0.1,
 * 192.168.122.1, 192.168.100.1, 172.16.4.144, 172.16.0.16` was dialed at the first, got no answer, and the run
 * ended with the certificates still on the phone.
 *
 * So the list is *ordered*, not filtered: every address the device named is still worth dialing, and only the
 * order in which this run tries them is a decision. The rank is how much of the route this run already shares
 * with the candidate - the commissioner's own address is the one thing known to be reachable from here, because
 * the phone is answering on it - which prefers the same subnet, then the same larger private network, and leaves
 * everything else in the device's own order behind. Nothing is invented: no prefix table, no guess about what a
 * `172.17` address means on someone's network. With no own address to compare against the answer is the device's
 * order untouched, which is what every run before this function did and still is when the phone cannot say its
 * address.
 */
fun reachableFirst(ownAddress: String?, addresses: List<String>): List<String> {
    val own = ownAddress?.trim()?.takeIf { it.isNotEmpty() } ?: return addresses
    return addresses.sortedBy { -reachabilityRank(own, it) }
}

/**
 * How many leading octets (IPv4) this run shares with a candidate, where 4 is *we are on the same host* and 0 is
 * *nothing in common, including the address family*. A loopback or IPv6 link-local candidate ranks at -1, below
 * even an unrated guess at someone's network: it names a machine rather than a route, and only a commissioner
 * standing on that machine can use it - unless this run is on one itself, which is the one case where a
 * link-local is exactly the interface network both ends share.
 */
private fun reachabilityRank(own: String, candidate: String): Int {
    val mine = octetsOf(own)
    val theirs = octetsOf(candidate)
    if (mine != null && theirs != null) {
        var shared = 0
        while (shared < 4 && mine[shared] == theirs[shared]) shared++
        return if (isLoopback(candidate) && !isLoopback(own)) -1 else shared
    }
    if (mine == null && theirs == null && isIpv6(own) && isIpv6(candidate)) {
        val left = own.substringBefore('%').lowercase()
        val right = candidate.substringBefore('%').lowercase()
        return when {
            left == right -> 4
            isLoopback(candidate) && !isLoopback(own) -> -1
            isLinkLocal(candidate) && !isLinkLocal(own) -> -1
            isLinkLocal(candidate) -> 3
            sharedHexPrefix(left, right) >= 4 -> 3
            else -> 1
        }
    }
    return if (isLoopback(candidate) || isLinkLocal(candidate)) -1 else 1
}

/** The four octets of a dotted-quad, or null when the text is not IPv4 at all. */
private fun octetsOf(address: String): IntArray? {
    val parts = address.substringBefore('%').split('.')
    if (parts.size != 4) return null
    val octets = IntArray(4)
    for (i in 0 until 4) {
        val part = parts[i].toIntOrNull() ?: return null
        if (part !in 0..255) return null
        octets[i] = part
    }
    return octets
}

/** Whether the text looks like an IPv6 literal: it holds a colon and is not IPv4. */
private fun isIpv6(address: String): Boolean = address.contains(':') && octetsOf(address) == null

/** How many leading hextets two IPv6 literals share, which is how much of the routing prefix they agree on. */
private fun sharedHexPrefix(left: String, right: String): Int {
    val a = left.split(":")
    val b = right.split(":")
    var shared = 0
    while (shared < minOf(a.size, b.size, 4) && a[shared] == b[shared]) shared++
    return shared
}

/** The one host every machine keeps for itself, in either family. */
private fun isLoopback(address: String): Boolean =
    address.startsWith("127.") || address == "::1" || address.startsWith("::1%")

/** An IPv6 link-local, which is scoped to one interface and so to one machine. */
private fun isLinkLocal(address: String): Boolean = address.lowercase().startsWith("fe80:")
