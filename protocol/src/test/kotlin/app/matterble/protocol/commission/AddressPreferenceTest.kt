package app.matterble.protocol.commission

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test

/**
 * What the ordering of a device's self-reported addresses has to guarantee: nothing is dropped, the candidate this
 * run can actually route to is dialed first, and where nothing distinguishes two addresses the device's own order
 * survives. The first case is the bench's measured failure - a device sharing its host's container bridges named
 * eight addresses and the run dialed the first, which was a Docker bridge no phone can reach.
 */
class AddressPreferenceTest {

    @Test
    fun `the address on the run's own subnet is dialed before a container bridge`() {
        val reported = listOf(
            "172.17.0.1", "172.20.0.1", "172.18.0.1", "172.19.0.1",
            "192.168.122.1", "192.168.100.1", "172.16.4.144", "172.16.0.16",
        )
        val dialed = reachableFirst("172.16.0.75", reported)

        assertEquals(reported.toSet(), dialed.toSet(), "every address the device named stays worth dialing")
        assertEquals("172.16.0.16", dialed.first(), "the only candidate sharing this run's /24")
        assertEquals("172.16.4.144", dialed[1], "then the candidate sharing the private network, before any bridge")
        assertEquals(0, dialed.subList(2, dialed.size).count { it.startsWith("172.16.") })
    }

    @Test
    fun `the device's own order is the answer when this run cannot say where it stands`() {
        val reported = listOf("10.0.0.5", "192.168.4.9", "10.0.0.6")

        assertEquals(reported, reachableFirst(null, reported))
        assertEquals(reported, reachableFirst("   ", reported))
    }

    @Test
    fun `addresses that cannot be distinguished keep the device's order`() {
        val reported = listOf("172.17.0.1", "172.18.0.1", "172.19.0.1")

        assertEquals(reported, reachableFirst("172.16.0.75", reported), "all three share one octet; the list stands")
    }

    @Test
    fun `an address that names a machine rather than a route is dialed last`() {
        // Loopback shares nothing with a phone on the LAN and is the least useful candidate it can be handed; the
        // unrated 10.0.0.4 still goes first, because a guess about someone's network beats a certainty about this host.
        val dialed = reachableFirst("192.168.1.5", listOf("127.0.0.1", "192.168.1.9", "10.0.0.4"))

        assertEquals("192.168.1.9", dialed.first())
        assertEquals("127.0.0.1", dialed.last())
    }

    @Test
    fun `a run standing on the device's own machine dials the loopback it shares`() {
        // A bench run and the device in one process: loopback is not a dead end here, it is the shared route, and
        // an address of another network is the one that cannot be answered from inside this machine's namespaces.
        val dialed = reachableFirst("127.0.0.5", listOf("127.0.0.1", "127.0.0.5", "10.4.0.9"))

        assertEquals(listOf("127.0.0.5", "127.0.0.1", "10.4.0.9"), dialed)
    }

    @Test
    fun `an ipv6 link-local is scoped to one interface and so comes after every routed candidate`() {
        val dialed = reachableFirst("fe80::1%wlan0", listOf("fe80::2%wlan0", "2001:db8::5", "::1"))

        assertEquals("fe80::2%wlan0", dialed.first(), "the same interface network this run is on")
        assertEquals("::1", dialed.last(), "loopback is a machine, not a route")
        assertEquals("2001:db8::5", dialed[1])
    }

    @Test
    fun `a family mismatch is not a refusal to dial`() {
        val reported = listOf("2001:db8::5", "192.168.9.9")

        assertEquals(reported, reachableFirst("not-an-address", reported), "junk about this phone costs no candidate")
    }
}
