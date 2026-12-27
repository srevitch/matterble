package app.matterble.protocol.commission

import app.matterble.protocol.MatterException
import app.matterble.protocol.cluster.DeviceJoinState
import app.matterble.protocol.cluster.JoinVerdict
import app.matterble.protocol.cluster.NetworkCommissioningStatus
import app.matterble.protocol.cluster.NetworkId
import app.matterble.protocol.cluster.NetworkTarget
import app.matterble.protocol.cluster.verdictOn
import app.matterble.protocol.testdev.SimulatedMatterDevice
import app.matterble.protocol.credentials.MatterTlvCertificate
import app.matterble.protocol.testdev.deviceRig
import app.matterble.protocol.transport.MatterLink
import kotlinx.coroutines.test.runTest
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * What a join counts as, once the device - rather than the answer to one command - is the witness.
 *
 * The audit this pins runs two ways. A run gave up on an association five seconds after asking for it, on a device
 * that had asked for a minute and whose supplicant completed the join fifteen seconds in; the same run called the
 * failure a wrong passphrase, which is one of three things a 4-way handshake timeout can mean. Another run committed
 * a network the mistyped name it was given had never been joined to, because the device reported itself connected to
 * the network before the typo and nothing compared the two names. Both are failures to read attributes the device
 * publishes, so the cases below read them: the verdict the report supports, the give-up's sentence, and where the
 * device's own reading is allowed to appear.
 */
class JoinReportTest {
    private val ssid = "VISIONNET-INFRA"
    private val typedSsid = "VVISIONNET-INFRA"
    private val passphrase = "correct-horse-battery-9"
    private val country = "DE"
    private val passcode = 2020221

    private fun rig(): Pair<MatterLink, SimulatedMatterDevice> {
        val wired = deviceRig(
            passcode = passcode,
            certificateSizeLimit = MatterTlvCertificate.MAX_CERTIFICATE_TLV_BYTES,
        )
        return wired.link to wired.device
    }

    private fun request(typed: String = ssid) = MatterProvisioner.Request(
        passcode = passcode,
        network = NetworkTarget.Wifi(typed, passphrase),
        country = country,
    )

    /**
     * The join was asked for on one name and the device reports itself on another. The command said yes - which is all
     * the run used to have - while the `Networks` attribute said the device was on the network an earlier attempt had
     * joined. The comparison is the fix, and it names both values because a user has to see which one to go and type.
     */
    @Test
    fun `a join the device did not perform fails the run naming both the network asked for and the one reported`() = runTest {
        val (link, device) = rig()
        device.reportsConnectedAs = ssid
        val events = mutableListOf<ProvisionEvent>()

        val failure = runCatching {
            MatterProvisioner(link) { events += it }.provision(request(typed = typedSsid))
        }.exceptionOrNull() as MatterException

        val message = requireNotNull(failure.message)
        assertTrue(
            message.contains("\"$ssid\"") && message.contains("\"$typedSsid\""),
            "the one sentence has to carry both names, got: $message",
        )
        assertFalse(message.contains("the device reports"), "the card is one sentence, not a quote of the device: $message")
        assertFalse(message.contains("0x"), "the driver's number belongs on the trail, not the card: $message")
        assertFalse(device.commissioningComplete, "a run that failed the join has to fail before it commits anything")
        assertTrue(
            events.filterIsInstance<ProvisionEvent.Warning>()
                .any { it.detail.contains(ssid) && it.detail.contains(typedSsid) },
            "the trail has to say which report the comparison came from: $events",
        )
    }

    /**
     * A device mid-switch reports the network it is leaving until it is on the one it is joining, so a different name
     * beside a refused command is not yet a contradiction. The run waits the window the device asked for and only
     * then says the join did not happen - and it still says it, because a device that spent its whole window on no
     * network has answered the question.
     */
    @Test
    fun `a device still on the network it is leaving is not failed until its window is spent`() = runTest {
        val (link, device) = rig()
        device.connectStatus = NetworkCommissioningStatus.AUTH_FAILURE
        device.reportsConnectedAs = "OldNet"
        device.advertisedConnectSeconds = 4
        val events = mutableListOf<ProvisionEvent>()

        val failure = runCatching {
            MatterProvisioner(link) { events += it }.provision(request(typed = typedSsid))
        }.exceptionOrNull() as MatterException

        val polls = events.filterIsInstance<ProvisionEvent.Trace>().count { it.detail.contains("no join reported yet") }
        assertTrue(polls >= 2, "the report of another network is waited out, not failed on: saw $polls of 4 s")
        assertTrue(
            requireNotNull(failure.message).contains("\"OldNet\"") && requireNotNull(failure.message).contains(typedSsid),
            "the mismatch is still the truth at the end of the window: ${failure.message}",
        )
    }

    /**
     * The device answered the command with a refusal inside the window it asked for and then took the whole window
     * anyway. The join happened; the run has to follow the attribute rather than the status byte, and say so.
     */
    @Test
    fun `a join the command refused and the device completed anyway is reported as the join it was`() = runTest {
        val (link, device) = rig()
        device.connectStatus = NetworkCommissioningStatus.AUTH_FAILURE
        device.joinRefusedButCompletes = true
        val events = mutableListOf<ProvisionEvent>()

        val result = MatterProvisioner(link) { events += it }.provision(request())

        assertEquals(ssid, device.connectedNetworkId, "the device did associate, so the run has to be on it")
        assertEquals(ssid, result.networkName)
        assertTrue(
            events.filterIsInstance<ProvisionEvent.Trace>()
                .any { it.detail.contains("reports itself connected") },
            "a run that changed its mind mid-step has to say which answer it took: $events",
        )
    }

    /**
     * A device that never joins within the time it asked for has said one thing: it had not finished. It has not said
     * anything about the password, and the run is not allowed to.
     */
    @Test
    fun `a device that never finishes the join is given the window it asked for and blames nothing else`() = runTest {
        val (link, device) = rig()
        device.connectStatus = NetworkCommissioningStatus.NETWORK_NOT_FOUND
        device.advertisedConnectSeconds = 8
        val events = mutableListOf<ProvisionEvent>()

        val failure = runCatching {
            MatterProvisioner(link) { events += it }.provision(request())
        }.exceptionOrNull() as MatterException

        val message = requireNotNull(failure.message)
        assertTrue(
            message.contains("had not finished joining \"$ssid\"") && message.contains("8 s it asked for"),
            "the give-up has to name the device's own window as the budget: $message",
        )
        assertFalse(message.contains("password") || message.contains("passphrase"), "no credential verdict: $message")
        val polls = events.filterIsInstance<ProvisionEvent.Trace>().count { it.detail.contains("no join reported yet") }
        assertTrue(polls >= 2, "every poll of the device's state belongs on the trail, saw $polls: $events")
    }

    /**
     * Where the device's own attributes do blame the credential, the card may say so - and the raw reading behind
     * that sentence goes on the trail exactly once, instead of being quoted again in the same breath as it is stated.
     */
    @Test
    fun `only the device's own status is allowed to name the password, and its reading is said once`() = runTest {
        val (link, device) = rig()
        device.connectStatus = NetworkCommissioningStatus.AUTH_FAILURE
        device.lastConnectErrorValue = 15L
        val events = mutableListOf<ProvisionEvent>()

        val failure = runCatching {
            MatterProvisioner(link) { events += it }.provision(request())
        }.exceptionOrNull() as MatterException

        val message = requireNotNull(failure.message)
        assertTrue(
            message.contains("password for \"$ssid\" was refused"),
            "the device said the credential did not go through, so the card may say it too: $message",
        )
        assertFalse(message.contains("0xF"), "the driver's number stays off the card: $message")
        val trail = events.filterIsInstance<ProvisionEvent.Trace>().joinToString("\n") { it.detail }
        assertEquals(1, Regex("0xF").findAll(trail).count(), "the driver's value is stated once, on the trail: $trail")
        assertEquals(
            1,
            Regex("authentication failed").findAll(trail).count(),
            "and the status it belongs to is not read back at the reader twice: $trail",
        )
    }

    /** The verdict the report supports, without a wire under it. */
    @Test
    fun `the report says either what was joined, that something else was, or nothing at all`() {
        val joined = DeviceJoinState(listOf(NetworkId.ofSsid(ssid)), null, null, null)
        assertEquals(JoinVerdict.Joined(NetworkId.ofSsid(ssid)), joined.verdictOn(NetworkId.ofSsid(ssid)))

        val elsewhere = DeviceJoinState(listOf(NetworkId.ofSsid(ssid)), NetworkCommissioningStatus.AUTH_FAILURE, NetworkId.ofSsid(ssid), null)
        assertEquals(
            JoinVerdict.JoinedElsewhere(NetworkId.ofSsid(typedSsid), NetworkId.ofSsid(ssid)),
            elsewhere.verdictOn(NetworkId.ofSsid(typedSsid)),
        )

        val waiting = DeviceJoinState(emptyList(), NetworkCommissioningStatus.OTHER_CONNECTION_FAILURE, NetworkId.ofSsid(ssid), 255L)
        assertEquals(JoinVerdict.StillNotJoined, waiting.verdictOn(NetworkId.ofSsid(ssid)))

        // The cluster's own status is the only thing that reads as a credential; a driver number under an
        // association-level status is the driver's opinion of a radio, not of a password.
        assertTrue(joined.copy(lastNetworkingStatus = NetworkCommissioningStatus.AUTH_FAILURE).credentialRefused)
        assertFalse(waiting.credentialRefused, "reason 255 is an association timeout, not a wrong key")
        assertTrue(
            waiting.copy(lastNetworkingStatus = NetworkCommissioningStatus.OTHER_CONNECTION_FAILURE, lastConnectErrorValue = 15L)
                .credentialRefused,
            "reason 15 under an association failure is the one driver value a credential failure may be read out of",
        )
    }

    /** The trail line states the device's status name and its number once each, and never in the same words twice. */
    @Test
    fun `the device's reading is one line with its status named once`() {
        val reading = DeviceJoinState(
            connectedNetworkIds = emptyList(),
            lastNetworkingStatus = NetworkCommissioningStatus.AUTH_FAILURE,
            lastNetworkId = NetworkId.ofSsid(ssid),
            lastConnectErrorValue = 15L,
        ).reading

        assertEquals(1, Regex("authentication failed").findAll(reading).count(), reading)
        assertEquals(1, Regex("0x7\\b").findAll(reading).count(), "the status number, once: $reading")
        assertEquals(1, Regex("0xF\\b").findAll(reading).count(), "the driver's number, once: $reading")
        assertNotNull(Regex("4-way handshake").find(reading), "the reason is offered as one of its causes: $reading")
        assertTrue(reading.contains("\"$ssid\""), "the failure names the network it belongs to: $reading")
    }
}
