package app.matterble.protocol.commission

import app.matterble.protocol.MatterException
import app.matterble.protocol.cluster.NetworkCommissioningClient
import app.matterble.protocol.cluster.NetworkId
import app.matterble.protocol.cluster.NetworkTarget
import app.matterble.protocol.cluster.RegulatoryLocationType
import app.matterble.protocol.credentials.FabricMaterial
import app.matterble.protocol.credentials.MatterTlvCertificate
import app.matterble.protocol.crypto.MatterCrypto
import app.matterble.protocol.hexToBytes
import app.matterble.protocol.msg.InteractionOpcode
import app.matterble.protocol.msg.SecureChannelOpcode
import app.matterble.protocol.net.PortAnswer
import app.matterble.protocol.net.PortVerdict
import app.matterble.protocol.testdev.attachedLink
import app.matterble.protocol.testdev.deviceRig
import app.matterble.protocol.testdev.InMemoryLink
import app.matterble.protocol.testdev.SimulatedMatterDevice
import app.matterble.protocol.thread.ThreadOperationalDataset
import app.matterble.protocol.transport.MatterLink
import kotlinx.coroutines.test.runTest
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * End-to-end run of the whole provisioning flow: the real [MatterProvisioner] drives a simulated device over an
 * in-memory link, through PASE, the device table, one fail-safe transaction, regulatory configuration, the fabric this
 * run installs, the network scan, credential storage, the join and the commit on the fabric. The device records what
 * it was told, and the test asserts both the observable behaviour (events, results, failures) and the device-side side
 * effects — including the ordering the specification asks for and this app used to get wrong, which is pinned here so
 * it cannot quietly drift back. Which session the fabric install rides is a measured decision, so both routes are run
 * here: the commissioning link, and the session the run carries or opens on the network after the join.
 */
class CommissionerEndToEndTest {
    private val ssid = "HomeLab-5G"
    private val passphrase = "correct-horse-battery-9"
    private val country = "DE"

    /**
     * One device and its link. The certificate bound is the one this bench unit was measured applying - 400 bytes on
     * the received bytes of either certificate form (`OperationalCredentialsCluster.cpp:466`, `:758`) - and not the
     * format's own 600, so a whole run that installs a fabric here is also the proof that the form it sends fits.
     */
    private fun rig(passcode: Int): Pair<InMemoryLink, SimulatedMatterDevice> {
        val wired = deviceRig(
            passcode = passcode,
            certificateSizeLimit = MatterTlvCertificate.MAX_CERTIFICATE_TLV_BYTES,
        )
        return wired.link to wired.device
    }

    /**
     * One device on two transports: Bluetooth, whose negotiated fragment payload is [bluetoothFragmentPayload], and
     * the network it joins afterwards. Each session on the network gets a link of its own, as on a real device where
     * every session holds its own socket, and the answer goes back over whichever transport most recently spoke to the
     * device. [answerFirstNetworkLink] is the device's willingness to hear a stranger on its new address: false is the
     * one that ignores it, which is the case the run's fall-back to a fresh handshake exists for.
     *
     * @return the Bluetooth link to commission over, the device, and the factory to hand the run as its operational
     *   link.
     */
    private fun twoTransportRig(
        passcode: Int,
        bluetoothFragmentPayload: Int,
        answerFirstNetworkLink: Boolean,
    ): Triple<InMemoryLink, SimulatedMatterDevice, (String, Int) -> MatterLink> {
        val device = SimulatedMatterDevice(
            passcode = passcode,
            certificateSizeLimit = MatterTlvCertificate.MAX_CERTIFICATE_TLV_BYTES,
        )
        val bluetooth = InMemoryLink(fragmentPayload = bluetoothFragmentPayload)
        var answering: InMemoryLink = bluetooth
        device.onSend = { frame -> answering.deliver(frame) }
        bluetooth.onMessage = { frame -> answering = bluetooth; device.handle(frame) }
        var handedOut = 0
        val networkLink: (String, Int) -> MatterLink = { _, _ ->
            InMemoryLink().also { link ->
                if (++handedOut > 1 || answerFirstNetworkLink) {
                    link.onMessage = { frame -> answering = link; device.handle(frame) }
                }
            }
        }
        return Triple(bluetooth, device, networkLink)
    }

    @Test
    fun `the run installs its own fabric, commits on it, and hands the device over with a window`() = runTest {
        val (link, device) = rig(PASSCODE)
        // A device that needs three minutes to associate is the case the fail-safe extension exists for: the ceiling
        // this run arms at is the device's own published maximum, so an association that consumes the whole of it
        // cannot also leave room for the handshake and the commit on the other side of it. With the fixture's default
        // of zero the run correctly declines to extend, and the happy path would never show the step at all.
        device.advertisedConnectSeconds = 180
        val events = mutableListOf<ProvisionEvent>()
        val result = MatterProvisioner(link) { events += it }.provision(request(passcode = PASSCODE))

        // The handshake really completed: both sides hold the same session keys.
        assertTrue(device.paseEstablished, "the device never confirmed the PASE session")
        val keys = requireNotNull(device.derivedKeys)
        assertArrayEquals(keys.i2r, result.session.sendKey)
        assertArrayEquals(keys.r2i, result.session.receiveKey)
        assertArrayEquals(keys.attestationChallenge, result.session.attestationChallenge)
        assertEquals(32, device.receivedInitiatorRandom.size)
        assertNotNull(device.initiatorNodeId, "the handshake announced no ephemeral initiator node id")
        assertEquals(SimulatedMatterDevice.RESPONDER_SESSION_ID, device.responderSessionId)
        // One arm and one extension, and nothing on the way out. The arm is at the ceiling the device publishes; the
        // extension is the same transaction lengthened in front of the association, which is the reference's own stage
        // (`kFailsafeBeforeWiFiEnable` issuing `SetCASEFailsafeTimerIfNeeded`, `AutoCommissioner.cpp:617-625`,
        // `:713-731`); and the commit this run makes disarms the fail-safe itself (§11.10.7.3), so a third arm would
        // have shortened a deadline the run was about to end - and a zero-second one would have reverted the network
        // it is about to commit.
        assertEquals(
            listOf(180 to 1L, 219 to 1L),
            device.armFailSafeCalls.map { it.seconds to it.breadcrumb },
            "the run arms the device's ceiling once, extends it once before the network enable, and never shortens " +
                "it: ${device.armFailSafeCalls}",
        )
        assertFalse(device.revertedStagedNetwork, "the commit must not revert the network staged inside its own transaction")
        assertEquals(SimulatedMatterDevice.Regulatory(1, country, 2), device.regulatory)
        assertTrue(device.scanNetworksSeen)
        assertEquals(ssid, device.wifiSsid)
        assertArrayEquals(passphrase.toByteArray(Charsets.UTF_8), requireNotNull(device.wifiCredentials))
        assertEquals(3L, device.wifiBreadcrumb)
        assertEquals(ssid, device.connectedNetworkId, "ConnectNetwork must name the SSID as network id")
        assertTrue(device.commissioningComplete, "the run's own CommissioningComplete is the point of the run")

        // Results surface what the device reported, including the fabric the run created and means to delete again.
        assertTrue(result.completedCommissioning)
        assertEquals(ssid, result.networkName)
        assertEquals(true, result.deviceNetworkInterfaceEnabled)
        assertEquals(listOf(NetworkCommissioningClient.ScanResult(4, "NeighborAP", 6, 1, -55)), result.scannedNetworks)
        assertEquals(listOf(NetworkCommissioningClient.StoredNetwork(NetworkId.ofSsid(ssid), true)), result.storedNetworks)
        assertNull(
            result.failSafeSecondsHeld,
            "the commit disarms the fail-safe; the deadline the next commissioner works inside is the window's",
        )
        val fabric = requireNotNull(result.fabric) { "the run was to install a fabric of its own" }
        assertEquals(1, fabric.deviceFabricIndex, "the first fabric on an empty device lands in slot 1")
        assertEquals(
            listOf(1 to ThrowawayCommit.FABRIC_LABEL),
            device.fabrics.map { it.fabricIndex to it.label },
            "the device holds exactly the throwaway fabric, under the label the run wrote",
        )
        // The bench refuses a commissioning command whose certificate field is over 400 bytes, and the DER this run
        // used to send measured 440. What the device installed is therefore part of the assertion, in both senses:
        // the form the field arrived in, and the size the bound is measured against.
        val installed = device.fabrics.single()
        for (field in listOf(installed.rootCertificate to "root certificate", installed.operationalCertificate to "NOC")) {
            val bytes = field.first
            assertEquals(
                0x15,
                bytes.first().toInt() and 0xFF,
                "the ${field.second} reached the device as a Matter TLV anonymous structure, not as the DER " +
                    "sequence tag 0x30 the device's own bound refuses at this size",
            )
            assertTrue(
                bytes.size < MatterTlvCertificate.MAX_CERTIFICATE_TLV_BYTES,
                "the ${field.second} is ${bytes.size} bytes on the wire, inside the " +
                    "${MatterTlvCertificate.MAX_CERTIFICATE_TLV_BYTES} the device compares received fields against",
            )
        }

        // Stage B: an enhanced window authenticating with a passcode this app chose and a verifier it wrote into the
        // device. Every number the next commissioner has to have matches what the device says it stored.
        val record = requireNotNull(result.handoff) { "the run committed, so it owes the next commissioner a window" }
        assertEquals(HandoffMode.ENHANCED, record.mode, "the device answers OpenCommissioningWindow, so a written verifier is available")
        assertEquals(device.windowDiscriminator, record.discriminator, "the window advertises the discriminator it was given")
        assertEquals(
            device.windowIterations,
            record.iterations,
            "the next commissioner derives the verifier with the iterations the device was told",
        )
        assertEquals(97, device.windowVerifier?.size, "the device stores the full 97-byte verifier the run wrote")
        assertNotEquals(PASSCODE, record.passcode, "an enhanced window answers to the passcode this app chose, not the label's")
        assertEquals(listOf("192.168.5.44"), result.deviceAddresses, "the hand-off points at the address the device reported")
        assertEquals(RunStop.WINDOW_OPEN, result.stoppedAt, "the run got as far as a device left open to a second fabric")

        // The trail: the steps as the realigned run orders them. The descriptor read before the arm, because a device
        // may cap the window it accepts; the regulatory configuration before the scan, which is the reference's order
        // (rows 15-18) rather than a correctness rule; the fabric before the network, because this link measured out
        // able to carry the install and the reference's stage list puts the credentials first
        // (`CommissioningDelegate.h:48-108`); the extension in front of the association, because a window that expires
        // mid-join reverts the network mid-flight (`AutoCommissioner.cpp:617-625`); the window only after the commit,
        // because opening one with a fail-safe still armed is refused as `Busy`; and the hand-off's operational
        // session asked for a second time behind that commit, because the first one is the session the commit closed
        // and a window belongs to a fabric that is no longer tentative (F-36). Pinned as kinds: the fabric and
        // hand-off steps carry numbers this app chose, so an exact replay of their text would pin a random serial.
        assertEquals(
            listOf(
                "SecuringChannel",
                "SecureChannelEstablished",
                "Trace",
                "ReadingDeviceTable",
                "Trace",
                "Trace",
                "Trace",
                "Trace",
                "Trace",
                "ArmingFailSafe",
                "SettingRegulatoryConfig",
                // Terms and the clock, the reference's own pair of steps between the regulatory configuration and the
                // commissioning proper (§5.7.4, `AutoCommissioner.cpp:604-616`). This rig carries no terms, so only
                // the clock speaks - and it speaks because it changed state on the device.
                "Trace",
                // The route, said out loud: the bytes the install needs against what one message on this link can
                // carry. A measurement rather than a preference, so it belongs on the trail.
                "Trace",
                "AttestationReported",
                "Trace",
                "Trace",
                // The device names the node id its new certificate carries, on the very answer that follows `AddNOC`;
                // the record layer reads it out of the header and the run says so before it reports the fabric,
                // because that answer is what the install bought.
                "Trace",
                // The identity protection key `AddNOC` carries, on the trail beside the chain it belongs to: the
                // device derives a group key from it, so the run records what it handed over.
                "Trace",
                "FabricInstalled",
                // The identity protection key handed to the device a second time, as key set 0: the write's status
                // and the read-back of the indices the device now reports, between the install and the labelling
                // (§12.5.7.1, §12.5.7.4).
                "Trace",
                "Trace",
                // What the device itself kept of the fabric just installed, read back over the session that installed
                // it: the CASE handshake below is refused on the fabric record, so the record goes on the trail before
                // the verdict does.
                "Trace",
                "ScanningNetworks",
                "Trace",
                "NetworksDiscovered",
                // The device's own scan lists only NeighborAP, so the undeclared target SSID is reported - and only
                // after the scan, which is what makes the answer admissible (§11.9.7.1).
                "Warning",
                "StoringCredentials",
                "Trace",
                // ArmFailSafe with a longer number, in front of `ConnectNetwork` and nowhere else in the run.
                "FailSafeExtended",
                // The association named before it is asked for: the run's slowest step, and the screen's progress
                // states the run in this step's words, so a device that takes a minute to answer is a step under way
                // and not a run that stopped.
                "JoiningNetwork",
                "ConnectedToNetwork",
                "DeviceAtAddress",
                "Trace",
                "CaseEstablished",
                "CompletingCommissioning",
                "Committed",
                "Trace",
                "CaseEstablished",
                "Trace",
                "HandoffModeChosen",
                "Trace",
                "WindowVerified",
                // The window is read out of the device after the open and before anything is claimed, so the record
                // that announces a pairing code is one the device's own attribute agreed to - the order is the point,
                // because a run that printed the code first is what the bench caught this week.
                "HandoffReady",
            ),
            events.map { it::class.simpleName },
        )
        assertTrue(
            events.filterIsInstance<ProvisionEvent.Trace>().any { it.detail.contains("rides the commissioning link") },
            "a link that can carry the install has to say so, because the run that cannot take this route is a " +
                "documented deviation and the trail is where the two are told apart: $events",
        )
        val extension = requireNotNull(events.filterIsInstance<ProvisionEvent.FailSafeExtended>().singleOrNull()) {
            "the run has to extend the transaction it armed before it enables the network: $events"
        }
        assertEquals(180, extension.from, "the shorter number is the deadline the run was planned against")
        assertEquals(
            219,
            extension.to,
            "the window is the device's own association allowance (180 s) plus the Sigma1 budget its published " +
                "intervals imply (9 s) plus the margin the next commissioner needs to reach the device and commit " +
                "what this run staged (30 s)",
        )
        val verified = requireNotNull(events.filterIsInstance<ProvisionEvent.WindowVerified>().singleOrNull()) {
            "the run opened a window and never asked the device whether it is standing open: $events"
        }
        assertEquals(
            1,
            verified.windowStatus,
            "the device's own `WindowStatus` is the only evidence that the open took; the command's own status only " +
                "says it was understood",
        )
        assertEquals(
            ThrowawayCommit.fabricVendorId(null),
            verified.recordVendorId,
            "the passcode this run hands out is built from its fabric's vendor id, and the trail has to carry which " +
                "one it was: the receiving commissioner checks that number against a signature",
        )
        assertTrue(
            events.contains(
                ProvisionEvent.Trace("endpoint 0 serves clusters 001D 001F 0030 0031 0033 003C 003E 003F"),
            ),
            "a run that installs a fabric reads the descriptor first, so a device that serves no OperationalCredentials " +
                "at all is named as the problem instead of surfacing as a command refusal: $events",
        )
        assertTrue(
            events.filterIsInstance<ProvisionEvent.Trace>().any { it.detail.startsWith("NOCSR verified against the DAC key") },
            "the device's signature over its own certificate request is the evidence the NOC is for this device: $events",
        )
        assertTrue(
            events.filterIsInstance<ProvisionEvent.Trace>().any {
                it.detail.contains("commissioned fabric") && it.detail.contains("root public key")
            },
            "the run reads the device's own fabric record back before asking it to commit, so a refusal of the " +
                "handshake that follows says which side holds which values: $events",
        )
        assertEquals(1, events.filterIsInstance<ProvisionEvent.Committed>().single().fabricIndex)
        assertTrue(
            events.none { it is ProvisionEvent.StageAndHold },
            "a run that committed did not stop before the commit, so it may not close its own trail with the " +
                "sentence that says it did: $events",
        )
    }

    /**
     * The bench unit's deviation: `AddNOC` is accepted with its `IPKValue`, the fabric record carries those bytes,
     * and the next handshake's destination identifier is still answered as an unknown fabric - measured on three
     * consecutively minted fabrics on 2026-11-07, against a device whose Group Key Management accepted-command list
     * names `KeySetWrite` (`CASESession.cpp:934-1000`). The rig models that firmware under
     * [SimulatedMatterDevice.ignoresAddNocIpk]; what this test pins is the run's rescue: the same run that would die
     * at `Sigma1` against that device reaches the commit, because the step between `AddNOC` and the handshake wrote
     * the key where that lookup reads.
     */
    @Test
    fun `a device that matches handshakes only on written key sets still commits once the run wrote one`() = runTest {
        val (link, device) = rig(PASSCODE)
        device.ignoresAddNocIpk = true
        val events = mutableListOf<ProvisionEvent>()
        val result = MatterProvisioner(link) { events += it }.provision(request(passcode = PASSCODE))
        assertTrue(
            events.any { it is ProvisionEvent.Committed },
            "without the key-set write the handshake would have died on the destination identifier: $events",
        )
        assertEquals(RunStop.WINDOW_OPEN, result.stoppedAt, "the deviation costs the run nothing it can see")
        assertTrue(device.caseEstablished, "the commit rode a CASE session the written key made possible")
        assertNull(device.lastCaseRefusal, "a refusal recorded here means the rescue arrived after the handshake")
        val fabric = requireNotNull(result.fabric) { "the run installed its fabric as ever" }
        val keySet = device.keySets.single()
        assertEquals(fabric.deviceFabricIndex, keySet.fabricIndex, "the write landed on the fabric it administered")
        assertEquals(0L, keySet.keySetId, "§12.5.3.1 puts a fabric's identity protection key in key set 0")
        assertArrayEquals(
            fabric.identityProtectionKey,
            keySet.epochKeys.single(),
            "the key that rescues the lookup is the run's own identity protection key, written where the device reads",
        )
        assertTrue(
            events.filterIsInstance<ProvisionEvent.Warning>().none { "key set" in it.detail },
            "the device took the write, so the trail says the key set was confirmed and not that it was refused: " +
                "$events",
        )
    }

    /**
     * Naming the fabric is the one step of Stage A whose failure changes nothing: the fabric is installed either way.
     * The bench unit answered the timed invocation with `MsgUnderstood`, then gave the run 44 seconds of silence, and
     * the run reported a certificate-stage failure with its commit one command away and its fabric already installed.
     * Silence is a refusal like any other here, and has to be reported as one.
     */
    @Test
    fun `a device that leaves the fabric unnamed still commits the fabric it accepted`() = runTest {
        val (link, device) = rig(PASSCODE)
        device.dropsLabelResponse = true
        val events = mutableListOf<ProvisionEvent>()
        MatterProvisioner(link) { events += it }.provision(request(passcode = PASSCODE))
        assertTrue(device.commissioningComplete, "silence at the naming step cost the run its commit: $events")
        assertEquals(
            emptyList<String>(),
            device.fabrics.map { it.label }.filter { it.isNotBlank() },
            "the device answered nothing, so nothing was named",
        )
        assertTrue(
            events.filterIsInstance<ProvisionEvent.Warning>().any { "unnamed" in it.detail },
            "the run has to say the fabric went unnamed rather than swallow the step: $events",
        )
    }

    /**
     * A Standalone Ack is the answer the bench unit gave the same command a month after it answered it with silence:
     * it confirms the invocation and never sends the response it owes. That has to read as acceptance, not as a
     * timeout - the device said it took the command - and it has to end the wait, because the 45 seconds spent
     * pretending otherwise came out of the fail-safe that `CommissioningComplete` still needed.
     */
    @Test
    fun `a device that settles the fabric label with an acknowledgement and nothing else still commits`() = runTest {
        val (link, device) = rig(PASSCODE)
        device.settlesLabelWithStandaloneAck = true
        val events = mutableListOf<ProvisionEvent>()
        MatterProvisioner(link) { events += it }.provision(request(passcode = PASSCODE))
        assertTrue(
            device.commissioningComplete,
            "an acknowledged-but-unanswered naming step cost the run its commit: $events",
        )
        assertEquals(
            emptyList<String>(),
            device.fabrics.map { it.label }.filter { it.isNotBlank() },
            "the device never answered the label, so nothing was named",
        )
        assertTrue(
            events.filterIsInstance<ProvisionEvent.Trace>().any { "acknowledged the fabric label" in it.detail },
            "the run has to say the device acknowledged the label without answering: $events",
        )
    }

    /**
     * The run's first choice is its own session, moved; its fall-back is a second PASE on the address the device
     * reported, which is the only handshake left to a run whose commissioning link could not carry the install and
     * whose session did not answer on the new transport. This rig is the device that ignores a stranger on its
     * network: the first link handed out - the one the run tries to move the existing session onto - goes nowhere, and
     * the second, carrying a fresh handshake, is answered. What the user has to be able to rely on is that an ignored
     * first attempt costs the run nothing: the fabric still goes in, the commit still lands, and the transaction
     * opened on the session that did answer is closed rather than orphaned, because an abandoned context is exactly
     * what the next commissioner then has to wait out.
     */
    @Test
    fun `when the moved session is not answered, the run opens one on the network and installs there`() = runTest {
        val (bluetooth, device, networkLink) = twoTransportRig(
            passcode = PASSCODE,
            bluetoothFragmentPayload = BENCH_FRAGMENT_PAYLOAD,
            answerFirstNetworkLink = false,
        )
        val events = mutableListOf<ProvisionEvent>()
        MatterProvisioner(link = bluetooth, operationalLink = networkLink, onProgress = { events += it })
            .provision(request(passcode = PASSCODE))

        assertTrue(
            events.any { it is ProvisionEvent.Trace && it.detail.startsWith("moving the passcode session") },
            "the run never said the move failed before falling back: $events",
        )
        assertTrue(
            events.any { it is ProvisionEvent.Trace && it.detail.contains("second PASE session") },
            "the trail has to say which session the certificates went into, because a run that only reports the " +
                "failed move leaves the user with two sessions on one device and no way to tell them apart: $events",
        )
        assertEquals(
            2,
            device.receivedOpcodes.count { it == SecureChannelOpcode.PASE_PAKE1 },
            "one session was moved and exactly one was opened; a third handshake would mean the transport that " +
                "answered nothing got counted as a session",
        )
        // The new session's first act is the expire verb against the context Bluetooth armed (§11.10.7.2: a
        // zero-second arm against an open context ends it), so the device is left holding one transaction and not two.
        assertEquals(
            listOf(180 to 1L, 0 to 1L, 180 to 1L),
            device.armFailSafeCalls.map { it.seconds to it.breadcrumb },
            "arm, close the context Bluetooth armed, re-arm on the session that answered: ${device.armFailSafeCalls}",
        )
        assertEquals(ssid, device.connectedNetworkId, "an ignored first attempt still leaves the device on the network")
        assertTrue(device.commissioningComplete, "the point of the fall-back is the commit: $events")
    }

    /**
     * A link too small for the install does not end the run; it moves the install. §4.4 defines a session as one key
     * set and one message-counter pair carried across transports rather than as a connection, so the session this run
     * armed its fail-safe with is still the same transaction when it arrives on the device's new address - and the
     * certificate commands are seen against the one context the run ever opened (`FailSafeContext::MatchesFabricIndex`,
     * `FailSafeContext.h:93-97`). That is the difference from opening a second session, which needs a second
     * transaction and a second handshake; which of the two a device gets is decided by measurement, and this rig grants
     * the 244 bytes the bench unit negotiated, under the bytes the install needs. A CASE session still follows, because
     * `GeneralCommissioningCluster.cpp:531-540` refuses `CommissioningComplete` on anything that is not CASE.
     */
    @Test
    fun `an install the commissioning link cannot carry rides the session the fail-safe was armed with`() = runTest {
        val (bluetooth, device, networkLink) = twoTransportRig(
            passcode = PASSCODE,
            bluetoothFragmentPayload = BENCH_FRAGMENT_PAYLOAD,
            answerFirstNetworkLink = true,
        )
        val events = mutableListOf<ProvisionEvent>()
        MatterProvisioner(link = bluetooth, operationalLink = networkLink, onProgress = { events += it })
            .provision(request(passcode = PASSCODE))

        // The route is the measurement's answer, and the trail has to carry it: the other route is a deviation this
        // app documents rather than a failure it hides.
        assertTrue(
            events.filterIsInstance<ProvisionEvent.Trace>().any { it.detail.contains("waits for the network") },
            "the run never said the link was too small for the install: $events",
        )
        assertTrue(
            events.any {
                it is ProvisionEvent.Trace &&
                    it.detail.startsWith("the fabric install rides the network on the session it was armed with")
            },
            "the trail never said the install rode the moved session: $events",
        )
        // The rig records sessions in the order they were opened, so the first is the one Bluetooth carried: a fabric
        // installed on it is the difference between a session that was moved and a second one that was opened.
        assertTrue(
            device.fabricIndexOf(device.sessionIds.first()) != 0,
            "the install landed on a session opened later, so the run moved nothing: " +
                events.filterIsInstance<ProvisionEvent.Trace>().map { it.detail },
        )
        assertEquals(
            1,
            device.receivedOpcodes.count { it == SecureChannelOpcode.PASE_PAKE1 },
            "the device was never asked for a second handshake, which is what moving a session means",
        )
        assertEquals(
            1,
            device.armFailSafeCalls.size,
            "the move carried the transaction the run armed with, so no second one was needed: ${device.armFailSafeCalls}",
        )
        assertEquals(ssid, device.connectedNetworkId, "the join still happened on the way to the moved install")
        assertTrue(device.commissioningComplete, "a run that installs on the network still commits there: $events")
    }

    /**
     * The bench unit tears its Bluetooth role down the moment it associates, and a phone with no route into the
     * network the device just joined has nowhere else to send the install. When a deferred install reaches the
     * point where the run tests its own commissioning link, that link is silent: the run must say the install has
     * no transport left instead of spending the fail-safe's retransmission budget on a pipe that will never carry
     * an answer. The device keeps answering everything else - the join and the address read both succeed - so what
     * the run reports is one link's silence, not the device's death.
     */
    @Test
    fun `a commissioning link that goes silent for its own test read fails the install with the reason`() = runTest {
        val device = SimulatedMatterDevice(
            passcode = PASSCODE,
            certificateSizeLimit = MatterTlvCertificate.MAX_CERTIFICATE_TLV_BYTES,
        )
        device.dropServerListReadsAfterJoin = true
        // A fragment payload too small for the install, so it is deferred; no operational link is supplied, so no
        // network session carries it either. The commissioning link is the only transport left, and this device has
        // gone silent for the read that tests it.
        val bluetooth = attachedLink(device, fragmentPayload = BENCH_FRAGMENT_PAYLOAD)
        val events = mutableListOf<ProvisionEvent>()
        val failure = runCatching {
            MatterProvisioner(link = bluetooth, onProgress = { events += it })
                .provision(request(passcode = PASSCODE))
        }.exceptionOrNull()
        assertTrue(
            failure is MatterException && failure.message!!.contains("cannot reach the device over the network"),
            "the run must fail by naming the unreachable device, got: $failure",
        )
        assertTrue(
            events.any { it is ProvisionEvent.Warning && it.detail.contains("cannot reach the device over the network") },
            "the trail must carry the reason the install cannot go in: $events",
        )
        // The join did happen - the device is on the network - so the failure is about the transport, not the join.
        assertEquals(ssid, device.connectedNetworkId)
    }

    @Test
    fun `a frame the record layer cannot open costs the run a retransmission, not the run`() = runTest {
        // Measured on the bench on 2026-11-06: the attestation answer arrived and was acknowledged, and a second
        // copy of it failed the record layer four milliseconds later. The run died of that copy, and the trail
        // blamed a pending fabric as though the device had refused something. A frame that will not open is a
        // frame that did not arrive, so this rig corrupts the device's first sealed answer on its way across -
        // flipping the trailing MIC of a frame whose header is perfectly good - and the run has to come back for
        // that answer, say out loud that something was dropped, and commit in the end.
        val (link, device) = rig(PASSCODE)
        var corrupted = false
        device.onSend = { frame ->
            // A session id of zero is a handshake frame, which is not sealed; anything else belongs to a session
            // and is encrypted, so that is the frame this test can damage without lying about the wire.
            val secured = (frame[1].toInt() and 0xFF) or ((frame[2].toInt() and 0xFF) shl 8) != 0
            if (secured && !corrupted) {
                corrupted = true
                val tampered = frame.copyOf()
                tampered[tampered.size - 1] = (tampered[tampered.size - 1].toInt() xor 0xFF).toByte()
                link.deliver(tampered)
            } else {
                link.deliver(frame)
            }
        }

        val events = mutableListOf<ProvisionEvent>()
        MatterProvisioner(link) { events += it }.provision(request(passcode = PASSCODE))

        assertTrue(corrupted, "the rig never sent a sealed frame, so nothing was tested: $events")
        assertTrue(
            events.any { it is ProvisionEvent.Committed },
            "a corrupt frame cost the run its commissioning: $events",
        )
        assertTrue(
            events.any { it is ProvisionEvent.Warning && it.detail.startsWith("the record layer dropped") },
            "a frame was dropped in silence, indistinguishable from a device that never answered: $events",
        )
    }

    /**
     * The scan runs after `ArmFailSafe`, and the regulatory configuration runs before the scan. §11.9.7.1 hands a
     * device `FAILSAFE_REQUIRED` for a `ScanNetworks` that arrives with no fail-safe context, so refusing an early scan
     * is the device's right and not a fault this app can assume away; the unit under test happens not to enforce it
     * (bench item M1 is exactly this check), which is why the order is pinned on the event stream rather than on a
     * device-side refusal. The configuration before the scan is the reference's own order (rows 15-18): the scan is
     * read-only and legal either way, so what the order buys is that the run stops guessing which state changes precede
     * configuration.
     */
    @Test
    fun `the network scan is asked for after the fail-safe is armed and the country hint is set`() = runTest {
        val (link, device) = rig(PASSCODE)
        val events = mutableListOf<ProvisionEvent>()
        MatterProvisioner(link) { events += it }.provision(request(passcode = PASSCODE))

        val armed = events.indexOfFirst { it is ProvisionEvent.ArmingFailSafe }
        val configured = events.indexOfFirst { it is ProvisionEvent.SettingRegulatoryConfig }
        val scanned = events.indexOfFirst { it is ProvisionEvent.ScanningNetworks }
        assertTrue(armed in 0 until configured, "the country hint was set before the transaction was open: $events")
        assertTrue(configured in 0 until scanned, "the scan preceded the configuration: $events")
        assertTrue(
            device.scanNetworksSeen,
            "the device must still be asked to scan; the answer is the only opinion on whether the network the " +
                "user named is visible from the device at all",
        )
        assertTrue(
            device.invokedCommands.indexOf(SimulatedMatterDevice.CLUSTER_GENERAL to 0x00) <
                device.invokedCommands.indexOf(SimulatedMatterDevice.CLUSTER_GENERAL to 0x02),
            "on the wire too, ArmFailSafe precedes SetRegulatoryConfig: ${device.invokedCommands}",
        )
        assertTrue(
            device.invokedCommands.indexOf(SimulatedMatterDevice.CLUSTER_GENERAL to 0x02) <
                device.invokedCommands.indexOf(SimulatedMatterDevice.CLUSTER_NETWORK to 0x00),
            "and SetRegulatoryConfig precedes ScanNetworks, so the run is not guessing which state changes come " +
                "before configuration: ${device.invokedCommands}",
        )
    }

    /**
     * `InterfaceEnabled` is the one state change this run makes before it stages a network, and the reference applies
     * the same open-transaction gate to this cluster's changes as to its commands
     * (`NetworkCommissioningCluster.cpp:159`). A read is a question and can sit wherever it likes - the trail has to
     * say what the interface was before the run touched it - but the write belongs inside the transaction that makes
     * it legal, which is why this is pinned against a device that refuses the write outside one.
     */
    @Test
    fun `the interface write lands inside the transaction that makes it legal`() = runTest {
        val (link, device) = rig(PASSCODE)
        device.interfaceEnabled = false
        val events = mutableListOf<ProvisionEvent>()
        val result = MatterProvisioner(link) { events += it }.provision(request(passcode = PASSCODE))

        assertEquals(
            false,
            result.deviceNetworkInterfaceEnabled,
            "the run reports the interface as it found it, not as it left it: $events",
        )
        assertTrue(
            events.any { it is ProvisionEvent.EnablingInterface },
            "an interface the run had to switch on is a step the user is owed a word about: $events",
        )
        assertEquals(true, device.interfaceEnabledWrite, "the run has to enable an interface it found disabled")
        assertTrue(device.interfaceEnabled, "the device took the write, which it only does for a request that arrives " +
            "with a commissioning transaction open")
        assertTrue(
            device.armFailSafeCalls.isNotEmpty(),
            "the device refuses this write with FAILSAFE_REQUIRED when no transaction is open, so a recorded write is " +
                "itself the proof the run armed one first: ${device.armFailSafeCalls}",
        )
    }

    /**
     * Firmware that acknowledges with a standalone zero-status Status Report instead of setting the A bit is legal
     * Matter, and it is what the bench device actually did: the commissioner kept retransmitting PASE msg3, the switch
     * answered each copy, and the whole handshake was written off as failed. The device-side records below are the
     * proof that no request was delivered twice.
     */
    @Test
    fun `a device that acknowledges with standalone status reports is not made to repeat itself`() = runTest {
        val (link, device) = rig(PASSCODE)
        device.acknowledgesStandalone = true
        MatterProvisioner(link).provision(request(passcode = PASSCODE))

        assertTrue(device.paseEstablished, "the session was established but never accepted as complete")
        // The bench story this test exists for is the commissioning handshake being written off as failed after the
        // device answered every copy, so the no-duplicate rule is pinned on the session that story happened on and on
        // the traffic that follows it. The rule cannot be global any more: F-36 gives a committing run a second
        // operational session, and a handshake opened over a borrowed link that still holds unread acknowledgements
        // for the first session's requests can have its opening frame repeated - the MRP timeout buying the copy,
        // which is what the retransmission law is for, and a byte-identical copy is one the peer is required to
        // recognise rather than execute twice. The session commissioning stands on is the one the frames *after* the
        // PAKE exchange arrive on: the handshake frames themselves carry session 0 (§4.14.1.2).
        val handshaked = device.receivedOpcodes.indexOfFirst { it == SecureChannelOpcode.PASE_PAKE3 }
        val commissioningSession =
            if (handshaked >= 0 && handshaked + 1 < device.receivedCounters.size)
                device.receivedCounters[handshaked + 1].first
            else null
        assertNotNull(commissioningSession, "a run that establishes PASE then asks it for something: $device")
        val commissioned = device.receivedCounters.filter { it.first == commissioningSession }
        assertEquals(
            commissioned.distinct().size,
            commissioned.size,
            "a request was retransmitted on session 0x" + commissioningSession?.toString(16) + ": " +
                commissioned.joinToString(", ") { "0x${it.second.toString(16)}" },
        )
        assertEquals(
            1,
            device.receivedOpcodes.count { it == SecureChannelOpcode.PASE_PAKE3 },
            "PASE msg3 was retransmitted: ${device.receivedOpcodes.joinToString(",") { it.toString(16) }}",
        )
        assertEquals(ssid, device.wifiSsid)
        assertEquals(ssid, device.connectedNetworkId)
        assertTrue(device.commissioningComplete, "a run that commits finishes the same way whatever the device's ack style")
    }

    @Test
    fun `a hidden SSID is joined by name without the missing-network warning`() = runTest {
        val (link, device) = rig(PASSCODE)
        val events = mutableListOf<ProvisionEvent>()
        MatterProvisioner(link) { events += it }.provision(request(passcode = PASSCODE, hidden = true))

        // Nothing in the protocol says "hidden": the SSID is sent as bytes and the device is told to
        // connect to it, exactly as for a broadcast network.
        assertEquals(ssid, device.wifiSsid)
        assertEquals(ssid, device.connectedNetworkId)
        assertTrue(
            events.none { it is ProvisionEvent.Warning && it.detail.contains("does not list") },
            "declaring the SSID hidden must suppress the missing-network warning: " +
                events.filterIsInstance<ProvisionEvent.Warning>(),
        )
    }

    @Test
    fun `the optional CommissioningComplete flag commits the network on the device`() = runTest {
        val (link, device) = rig(PASSCODE)
        val events = mutableListOf<ProvisionEvent>()
        val result = MatterProvisioner(link) { events += it }.provision(request(passcode = PASSCODE, complete = true))
        assertTrue(device.commissioningComplete)
        assertTrue(result.completedCommissioning)
        assertTrue(events.any { it is ProvisionEvent.CompletingCommissioning })
        assertEquals(listOf(180 to 1L), device.armFailSafeCalls.map { it.seconds to it.breadcrumb })
        assertNull(
            result.failSafeSecondsHeld,
            "a committed network is no longer waiting on this run's timer, so the run has no deadline to report",
        )
        assertTrue(
            events.none { it is ProvisionEvent.FailSafeHeld || it is ProvisionEvent.FailSafeExpired },
            "the transaction was committed; saying anything about its expiry would be a claim about a timer the " +
                "device just closed",
        )
    }

    @Test
    fun `a wrong passcode is rejected with a message the user can act on`() = runTest {
        val (link, device) = rig(passcode = 1102947) // the device holds a different passcode than we type
        val failure = captureFailure(link, passcodeTyped = PASSCODE)
        assertTrue(
            requireNotNull(failure.message).contains("rejected passcode $PASSCODE"),
            "unexpected failure text: ${failure.message}",
        )
        assertFalse(device.paseEstablished, "the device must not finalize a session the commissioner abandoned")
    }

    /**
     * §5.5.1: a failed interaction has to leave nothing that changes what the next attempt does. A refused join is
     * exactly that kind of failure — the entry this attempt staged is still in the device — so the run removes it with
     * `RemoveNetwork` while the transaction is open and walks the run back to the scan, session and commissioning
     * context intact (`AutoCommissioner.cpp:1015-1026`, the walk-back the reference does for the same reason). A wrong
     * passphrase therefore costs a retry instead of a re-handshake and, before the commit, a press of the pairing
     * button. What the run still reports is the join's own refusal rather than the cleanup, and what it leaves is one
     * staged entry held by the timer it armed: §11.9.8.3 reverts that when the transaction expires, so the attempt
     * leaves nothing that outlives it — the fabric the run had already installed goes back the same way
     * (§11.10.7.2.2), which is why the row this run stands in is the one before any commit.
     */
    @Test
    fun `a join the device blames on its credentials surfaces as advice and leaves nothing behind`() = runTest {
        val (link, device) = rig(PASSCODE)
        device.connectStatus = 0x07 // AUTH_FAILURE: credentials were stored but the AP rejected them
        val events = mutableListOf<ProvisionEvent>()
        val failure = runCatching {
            MatterProvisioner(link) { events += it }.provision(request(passcode = PASSCODE))
        }.exceptionOrNull() as MatterException

        assertTrue(
            requireNotNull(failure.message).contains("password"),
            "the device's own `LastNetworkingStatus` is `AuthFailure`, which is the one reading of a failed join that " +
                "may name the credential: ${failure.message}",
        )
        // One removal per failed attempt, and the retry is a fresh scan rather than a second join: the walk-back asks
        // the device what it can see again before staging anything a second time.
        assertEquals(
            1,
            device.invokedCommands.count { it == (SimulatedMatterDevice.CLUSTER_NETWORK to 0x04) },
            "the entry the failed attempt staged has to be given up once, and only once: ${device.invokedCommands}",
        )
        assertEquals(ssid, device.removedNetworkId, "the removal has to name the entry this attempt staged")
        assertEquals(
            2,
            events.count { it is ProvisionEvent.ScanningNetworks },
            "the run walked back to the scan instead of ending the run: $events",
        )
        assertTrue(
            events.any { it is ProvisionEvent.Trace && it.detail.contains("removing what this attempt staged") },
            "the trail has to say the attempt was rolled back and the run walked back, got $events",
        )

        // The residue, as the device holds it: the second attempt's entry, inside a transaction that is still armed,
        // and nothing else. The timer is the cleanup here - which is what makes the failure survivable: whether this
        // run retries or the user gives up, the device goes back on its own.
        assertEquals(
            listOf(ssid),
            device.stagedNetworkIds,
            "the last attempt's entry is staged and the run does not remove it behind a timer that already will",
        )
        assertTrue(device.failSafeArmed, "the run leaves a live transaction holding what it staged")
        device.lapseFailSafe()
        assertEquals(emptyList<String>(), device.stagedNetworkIds, "the expiry reverts the staged network (§11.9.8.3)")
        assertNull(device.wifiSsid, "and the device's own record of it goes with the transaction")
        assertTrue(device.revertedStagedNetwork, "the device reverted rather than kept what this run staged")
        assertTrue(
            device.revertedPendingFabric,
            "the fabric this run had already installed goes back with the same expiry (§11.10.7.2.2), so a failed " +
                "join leaves no half-installed fabric on the device either",
        )
    }

    /**
     * A device that refuses the removal is not a device that rolled back: the user has to know an entry is still in
     * the device, because the next attempt against a different SSID will meet it.
     */
    @Test
    fun `a device that refuses the rollback says so in the trail`() = runTest {
        val (link, device) = rig(PASSCODE)
        device.connectStatus = 0x07
        device.removeStatus = 0x02 // BUSY: the device will not give the entry up
        val events = mutableListOf<ProvisionEvent>()
        runCatching { MatterProvisioner(link) { events += it }.provision(request(passcode = PASSCODE)) }

        assertTrue(
            events.filterIsInstance<ProvisionEvent.Warning>()
                .any { it.detail.contains("refused to remove the network") },
            "a rollback that did not happen must not be reported as one: $events",
        )
    }

    /**
     * Pake3 is authenticated by the SPAKE2+ verifier it carries, not by encryption: the SDK puts it on the same
     * unauthenticated exchange that carried Pake1 and Pake2. Sealing it under the keys it merely *proves* gets it
     * dropped by firmware that follows that reading, which is what this device does.
     */
    @Test
    fun `the handshake closes with an unsecured third message`() = runTest {
        val (link, device) = rig(PASSCODE)
        val result = MatterProvisioner(link).provision(request(passcode = PASSCODE))

        assertEquals(1, device.receivedOpcodes.count { it == SecureChannelOpcode.PASE_PAKE3 })
        assertEquals(false, device.msg3WasSealed, "Pake3 must not be sealed under the keys it proves")
        assertTrue(device.paseEstablished, "the handshake must close")
        assertArrayEquals(
            requireNotNull(device.derivedKeys).i2r,
            result.session.sendKey,
            "both sides must hold the same key, which only a completed PASE gives",
        )
    }

    /** A device that checks the verifier and rejects it must be heard, not mistaken for normal silence. */
    @Test
    fun `a refusal of the third handshake message fails the handshake with a readable reason`() = runTest {
        val (link, device) = rig(PASSCODE)
        device.failPaseOnMsg3 = true

        val failure = captureFailure(link, passcodeTyped = PASSCODE)

        assertFalse(device.paseEstablished, "a refused Pake3 must leave no session behind")
        assertTrue(
            requireNotNull(failure.message).contains("passcode"),
            "a refusal at this point means a wrong passcode, and the user must be told that: ${failure.message}",
        )
    }

    /**
     * A device that refuses `ArmFailSafe` loses the run, and on this route it loses it before the user's network is
     * anywhere near involved. The fabric half runs first here (§11.9.7 answers the certificate commands with
     * `FAILSAFE_REQUIRED` while no transaction is open, `OperationalCredentialsCluster.cpp:472` and `:742`), which is
     * the same argument this app already makes about the give-up path: a run that cannot commit has no business
     * staging a network, because the staged entry is the thing it then cannot commit and cannot undo. What the run owes
     * the user instead is the gate it hit, named as the device named it, and an accurate account of the residue: the
     * regulatory configuration it wrote and nothing else.
     */
    @Test
    fun `a device that refuses the fail-safe dies at the credentials and never touches the network`() = runTest {
        val (link, device) = rig(PASSCODE)
        device.refusesArmFailSafe = true
        val events = mutableListOf<ProvisionEvent>()
        val outcome = runCatching {
            MatterProvisioner(link) { events += it }.provision(request(passcode = PASSCODE))
        }

        // The run asked for a transaction before it changed anything, and the device refused it.
        assertTrue(device.armFailSafeCalls.isNotEmpty(), "the run asked for a transaction before anything else")
        assertFalse(device.failSafeArmed, "the device refused the transaction, so this run owns nothing on the device")
        assertTrue(
            events.any { it is ProvisionEvent.Warning && it.detail.contains("ArmFailSafe") },
            "the trail has to say the fail-safe was refused, got $events",
        )

        // The user's network was never touched - not staged, not joined, not so much as a network command.
        assertNull(device.wifiSsid, "a run that cannot commit must not leave credentials behind")
        assertNull(device.connectedNetworkId, "a run that cannot commit must not join the user's network")
        assertEquals(emptyList<String>(), device.stagedNetworkIds, "nothing this run staged is left in the device")
        assertTrue(
            device.invokedCommands.none { it.first == SimulatedMatterDevice.CLUSTER_NETWORK },
            "the run reached the credential step and died there, so no NetworkCommissioning invocation may exist: " +
                device.invokedCommands,
        )
        assertFalse(device.commissioningComplete, "nothing was committed")
        assertEquals(emptyList<Int>(), device.fabrics.map { it.fabricIndex }, "the refusal left no fabric behind")

        // What the device does hold: the country hint, which is a device-side setting the run wrote and which a
        // following commissioner will find there. The trail never got as far as asking about a network at all.
        assertEquals(
            SimulatedMatterDevice.Regulatory(1, country, 2),
            device.regulatory,
            "the regulatory configuration happened before the credential step, so the failure has to leave the " +
                "device holding it and the test has to say so",
        )
        assertTrue(
            events.none { it is ProvisionEvent.ScanningNetworks || it is ProvisionEvent.StoringCredentials },
            "the trail has to show that the network half was never started, not merely a run that stopped early: $events",
        )

        // The run fails at the certificate step, naming the gate rather than the certificate it could not install -
        // and saying what the device is left holding, because a failure that reads as a lost run sends the user looking
        // for a half-provisioned device that does not exist.
        val failure = requireNotNull(outcome.exceptionOrNull()) { "a refused transaction must fail a run that commits: $outcome" }
        val message = requireNotNull(failure.message) { "the failure carries no words: $failure" }
        assertTrue(
            message.contains("FAILSAFE_REQUIRED"),
            "the failure names the gate it hit rather than the certificate this run could not install: $message",
        )
        assertTrue(
            message.contains("nothing is pending"),
            "the run has to say the device holds nothing, because the same status arrives after a fabric has gone in: " +
                message,
        )
        assertTrue(
            device.invokedCommands.contains(SimulatedMatterDevice.CLUSTER_OPERATIONAL_CREDENTIALS to 0x0B),
            "the run really did get as far as the trusted-root install, which is where a closed transaction is first " +
                "felt on this route: ${device.invokedCommands}",
        )
    }

    /**
     * The bench unit's answer to the closing command, pinned. `CommissioningComplete` is fabric-scoped and asks for
     * the administer privilege, and firmware that resolves the *invoking* session to a fabric can still refuse the
     * CASE session this run brings (`TEST-DEVICE.md` records the refusal). The run does not pretend the commit
     * happened and does not call the device unreachable: the fabric stays installed and pending, the fail-safe this
     * run armed is what takes it back (§11.10.7.2.2), and the user's network is left exactly as the run left it - so
     * the report names the status, the row of the design's table this run ended in, and the deadline the retry has.
     */
    @Test
    fun `a device that refuses the closing command keeps the fabric pending and says the retry is timed`() = runTest {
        val (link, device) = rig(PASSCODE)
        device.refusesCommissioningCompleteAccess = true
        val events = mutableListOf<ProvisionEvent>()
        val result = MatterProvisioner(link) { events += it }.provision(request(passcode = PASSCODE))

        assertEquals(ssid, device.connectedNetworkId, "the join is what the run was for, and it happened")
        assertFalse(device.commissioningComplete, "the device never accepted the command")
        assertFalse(result.completedCommissioning, "the run must not claim a commit the device refused")
        assertEquals(
            RunStop.FABRIC_PENDING,
            result.stoppedAt,
            "a fabric installed but not committed is the row the design says to land on",
        )
        val refusal = requireNotNull(events.filterIsInstance<ProvisionEvent.CommitRefused>().singleOrNull()) {
            "the closing refusal went unreported, got $events"
        }
        assertTrue(
            refusal.detail.contains("UNSUPPORTED_ACCESS"),
            "the refusal has to name the status the device answered with, got ${refusal.detail}",
        )
        assertEquals(RunStop.FABRIC_PENDING, refusal.stop, "the event and the result have to read the same row")
        assertNotNull(
            events.filterIsInstance<ProvisionEvent.FailSafeHeld>().singleOrNull(),
            "the pending fabric reverts when the transaction this run armed expires; the user has to be told that timer runs",
        )
        assertEquals(180, result.failSafeSecondsHeld, "the deadline is the window this run armed, not one it invented")
    }

    /**
     * The same run against firmware that models the adoption instead of declining it (`requiresCaseCommit = false`): the
     * session that carried `AddNOC` has gained the fabric's index (`OperationalCredentialsCluster.cpp:543-547`), so the
     * commit is accepted on it as well as over a CASE session. That shape is worth reaching, so the ordering keeps an
     * opt-out - and the first half of this test is the claim that the opt-out is not the default: the same lenient
     * device, run without the flag, is stopped by the missing session exactly as the strict one is.
     */
    @Test
    fun `a refused operational handshake stops the run, and committing without the session is an opt-out`() = runTest {
        // Its own transport for the route to the device's address, as hardware has it: the attempts die on that link,
        // and the commissioning link has to survive them to report what the device's own tables say.
        val (bluetooth, device, networkLink) = twoTransportRig(
            passcode = PASSCODE,
            bluetoothFragmentPayload = MatterTlvCertificate.MAX_CERTIFICATE_TLV_BYTES,
            answerFirstNetworkLink = true,
        )
        device.refusesCaseHandshake = true
        device.requiresCaseCommit = false
        val events = mutableListOf<ProvisionEvent>()
        val stopped = runCatching {
            MatterProvisioner(link = bluetooth, operationalLink = networkLink, onProgress = { events += it })
                .provision(request(passcode = PASSCODE))
        }.exceptionOrNull()

        assertNotNull(stopped, "a device that answers no CASE handshake ends the run at that stage: $events")
        assertEquals(
            SecureChannelOpcode.CODE_NO_SHARED_ROOT,
            device.lastCaseRefusal,
            "the device refused the handshake itself, not a command inside it",
        )
        assertEquals(
            3,
            device.caseHandshakesReceived,
            "the handshake is attempted as many times as the reference attempts it, not once",
        )
        assertTrue(
            events.filterIsInstance<ProvisionEvent.CommitRefused>().isEmpty(),
            "the run no longer sends a command the session it holds cannot carry: $events",
        )
        assertTrue(
            events.filterIsInstance<ProvisionEvent.Trace>().any { it.detail.contains("CASE attempt 3") },
            "every attempt is on the record, so a device that answered three times is distinguishable from one that " +
                "answered once: $events",
        )
        // The trust tables are read over the commissioning session, so the diagnosis is not lost with the session
        // that never formed: the device's own record of the fabric is still reported over a transport still open.
        val readout = requireNotNull(
            events.filterIsInstance<ProvisionEvent.Trace>()
                .singleOrNull { it.detail.contains("record a CASE lookup has to match") },
        ) { "the fabric record the CASE lookup runs against was never read: $events" }
        assertTrue(
            readout.detail.contains("stored root certificate"),
            "the read reports the device's own trust tables, not this run's guess at them: ${readout.detail}",
        )
        assertFalse(
            readout.detail.contains("link closed"),
            "the read went over the still-open commissioning session; reporting its own dead transport would blame " +
                "the link for a thing the device did: ${readout.detail}",
        )
        assertEquals(ssid, device.connectedNetworkId, "the failure is after the join, so the join stands")
        assertEquals(
            listOf(1),
            device.fabrics.map { it.fabricIndex },
            "the stopped run leaves the install it made; the fail-safe, not this run, removes it",
        )
        assertFalse(device.commissioningComplete, "the default ordering never offered the command")

        val (optInLink, lenient, optInNetwork) = twoTransportRig(
            passcode = PASSCODE,
            bluetoothFragmentPayload = MatterTlvCertificate.MAX_CERTIFICATE_TLV_BYTES,
            answerFirstNetworkLink = true,
        )
        lenient.refusesCaseHandshake = true
        lenient.requiresCaseCommit = false
        val result = MatterProvisioner(
            link = optInLink, operationalLink = optInNetwork, onProgress = { events += it },
        ).provision(request(passcode = PASSCODE, tolerateNoCase = true))

        assertTrue(
            events.filterIsInstance<ProvisionEvent.Trace>().any { it.detail.contains("Sigma1") },
            "the first handshake was still refused, and that refusal is still reported: $events",
        )
        assertTrue(
            lenient.commissioningComplete,
            "the adopting session carried the commit through; a lenient device committed: $events",
        )
        assertEquals(listOf(1), lenient.fabrics.map { it.fabricIndex }, "the installed fabric is committed")
        // A commit with no operational session asks for one: the post-commit handshake is answered now that the
        // fabric is committed, and Stage B opens its window over it.
        assertTrue(
            lenient.caseEstablished,
            "the hand-off needs an operational session; the post-commit handshake this run asks for is what forms it",
        )
        assertNotNull(result.handoff, "the run owes a commissioning window even though its first handshake failed")
        assertTrue(result.handoff!!.windowOpen, "the hand-off is an open window, and it happened")
        assertTrue(result.completedCommissioning, "the run ends committed, which is what the opt-out is for")
    }

    /**
     * The run a user described as "commissioned successfully, but did not automatically advance to Stage B". The
     * device committed and the screen moved on with nothing said, because Stage B needs an operational session to
     * ask on and the commit had gone out over the commissioning one. Missing that stage is now something a run says
     * out loud: it ends committed, hands over no window - there is no window to hand over - and the trail names both
     * the missing session and the one action that still works, which is the finish screen's reopen: Stage B again,
     * over a session opened then.
     */
    @Test
    fun `a commit that leaves no operational session says stage B did not run`() = runTest {
        val (link, device) = rig(PASSCODE)
        device.requiresCaseCommit = false
        device.refusesCaseHandshake = true
        device.refusesCaseHandshakeAfterCommit = true
        val events = mutableListOf<ProvisionEvent>()
        val result = MatterProvisioner(link) { events += it }
            .provision(request(passcode = PASSCODE, tolerateNoCase = true))

        assertTrue(device.commissioningComplete, "the commit itself landed on the session that carried it")
        assertNull(result.handoff, "with no session to ask on there is no window this run can announce")
        assertNull(result.deviceFabricCount, "the only count a run without Stage B has is no count at all")
        assertEquals(RunStop.COMMITTED_WITHOUT_WINDOW, result.stoppedAt)
        assertTrue(
            events.filterIsInstance<ProvisionEvent.Warning>().any { it.detail.contains("Stage B did not run") },
            "a stage that was planned and skipped cannot pass without saying why: $events",
        )
    }

    /**
     * A device that hashes the destination identifier's inputs in a different arrangement refuses every handshake this
     * run derives the standard way and says nothing about why - the candidate loop's failure is one status code
     * (`CASESession.cpp:990-1000`). The variant probe is how the run tells that device from one holding no key: it
     * offers the digest each alternative reading produces, once each, and a device that answers one of them has named
     * the input it reads differently. The rig's knob models exactly one divergence, so an acceptance identifies it.
     */
    @Test
    fun `a device hashing the identifiers the other way round is answered by the variant probe`() = runTest {
        fun rig(): Triple<InMemoryLink, SimulatedMatterDevice, (String, Int) -> MatterLink> {
            val rig = twoTransportRig(
                passcode = PASSCODE,
                bluetoothFragmentPayload = MatterTlvCertificate.MAX_CERTIFICATE_TLV_BYTES,
                answerFirstNetworkLink = true,
            )
            rig.second.caseDestinationIdDerivation = { sigma1, candidate ->
                MatterCrypto.hmacSha256(
                    candidate.identityProtectionKey,
                    sigma1.random,
                    candidate.rootPublicKey,
                    FabricMaterial.bigEndian(candidate.fabricId),
                    FabricMaterial.bigEndian(candidate.nodeId),
                )
            }
            return rig
        }

        val plain = rig()
        val refused = runCatching {
            MatterProvisioner(link = plain.first, operationalLink = plain.third, onProgress = {})
                .provision(request(passcode = PASSCODE))
        }.exceptionOrNull()
        assertNotNull(refused, "a device hashing its identifiers big-endian refuses the standard derivation outright")
        assertFalse(plain.second.commissioningComplete)

        val probed = rig()
        val events = mutableListOf<ProvisionEvent>()
        val result = MatterProvisioner(
            link = probed.first, operationalLink = probed.third, onProgress = { events += it },
        ).provision(request(passcode = PASSCODE, probeCaseVariants = true))

        assertTrue(result.completedCommissioning, "the probe found the derivation this device accepts: $events")
        assertTrue(
            events.filterIsInstance<ProvisionEvent.Trace>()
                .any { it.detail.contains("big-endian") && it.detail.contains("answered Sigma2") },
            "the run records which reading the device accepted, since that is the finding: $events",
        )
        assertTrue(
            probed.second.caseDestinationAttempts.size > 1,
            "the run offered more than one derivation before it found the one that matched",
        )
    }
    /**
     * A device that publishes one location has exactly one legal value, and the reference answers anything else with
     * `VALUE_OUTSIDE_RANGE` (`GeneralCommissioningCluster.cpp:599-606`) — so a run that sends the user's preference
     * to a fixed device is collecting a refusal for a preference nothing can enforce. The rig now reads and writes
     * the same number, which moves the substitution from the trail onto the device: what this run asked for is not
     * what the device ends up holding, and it says so out loud. That assertion is also the corrected numbering —
     * `Indoor` is 0 and `IndoorOutdoor` is 2 (`general-commissioning-cluster.xml`, `max="0x02"`), so a run asking for
     * "either" against a device fixed to indoor goes out as indoor, where the numbers this repo used to carry sent a
     * 3 that no device in the reference's range accepts.
     *
     * The second half is the refusal the substitution cannot prevent: firmware that rejects the command itself. That
     * report names the value this run put on the wire — the device's own — rather than the preference it gave up on.
     */
    @Test
    fun `a device fixed to one location is sent that location, and a refusal names it`() = runTest {
        val (link, device) = rig(PASSCODE)
        device.locationCapability = RegulatoryLocationType.INDOOR
        val events = mutableListOf<ProvisionEvent>()
        MatterProvisioner(link) { events += it }.provision(
            request(passcode = PASSCODE, location = RegulatoryLocationType.INDOOR_OR_OUTDOOR),
        )

        // The device ends up holding its capability, and the record itself is the evidence: the rig accepts this
        // command only because the value it received is the one it published.
        assertEquals(
            SimulatedMatterDevice.Regulatory(RegulatoryLocationType.INDOOR, country, 2),
            device.regulatory,
            "the run sent the user's request to a device that can hold one location: ${device.regulatory}",
        )
        val substitution = requireNotNull(
            events.filterIsInstance<ProvisionEvent.Trace>()
                .singleOrNull { it.detail.contains("as its only location") },
        ) { "a run that overrode the request said nothing about it, got $events" }
        assertTrue(
            substitution.detail.contains("publishes indoor as its only location") &&
                substitution.detail.contains("request for indoor or outdoor"),
            "the sentence has to name the device's fixed location and the request it replaces: $substitution",
        )
        assertFalse(
            events.filterIsInstance<ProvisionEvent.Warning>().any { it.detail.contains("SetRegulatoryConfig") },
            "a configuration that went out as this device requires must not be reported as a refusal: $events",
        )
        assertEquals(ssid, device.wifiSsid)
        assertEquals(ssid, device.connectedNetworkId, "the substitution keeps the run whole, so the join still happens")

        // What the run cannot substitute its way out of: firmware that refuses the command whatever it carries. The
        // warning names the device's own location and the value sent — both outdoor here — and never mentions the
        // request, because a number that never left the phone is not something to report about the device.
        val (refusingLink, refusing) = rig(PASSCODE)
        refusing.locationCapability = RegulatoryLocationType.OUTDOOR
        refusing.refusesSetRegulatoryConfig = true
        val refused = mutableListOf<ProvisionEvent>()
        MatterProvisioner(refusingLink) { refused += it }
            .provision(request(passcode = PASSCODE, location = RegulatoryLocationType.INDOOR))

        assertNull(refusing.regulatory, "a refused configuration leaves the device on its own regulatory setting")
        assertEquals(ssid, refusing.wifiSsid, "the refused country hint is a warning, not a failed run")
        val warning = requireNotNull(
            refused.filterIsInstance<ProvisionEvent.Warning>()
                .singleOrNull { it.detail.contains("SetRegulatoryConfig") },
        ) { "the refused country hint went unreported, got $refused" }
        assertTrue(
            warning.detail.contains("outdoor") && !warning.detail.contains("indoor"),
            "the refusal has to say what the device publishes and what this run sent, and stay out of the way of " +
                "what was merely asked for: ${warning.detail}",
        )
    }

    /**
     * The bench unit's real failure, pinned: every invocation answered with the same status. The run fails with the
     * device's status, and the trail has to say the refusal covers invocations as a category — the device's own
     * `AcceptedCommandList` says it implements the command — because a user shown only `INVALID_ACTION` otherwise
     * concludes the app failed to guess an encoding.
     */
    @Test
    fun `a device that refuses every invocation is reported as refusing invocations`() = runTest {
        val (link, device) = rig(PASSCODE)
        device.refusesEveryInvoke = true
        val events = mutableListOf<ProvisionEvent>()

        val failure = runCatching {
            MatterProvisioner(link) { events += it }.provision(request(passcode = PASSCODE))
        }.exceptionOrNull()

        assertNull(device.wifiSsid, "no credentials may be claimed as stored once every invocation is refused")
        assertTrue(
            events.any { it is ProvisionEvent.Warning && it.detail.contains("refusing invocations") },
            "the trail has to name the category of refusal, got $events",
        )
        assertTrue(
            (failure?.message ?: "").contains("INVALID_ACTION"),
            "the device's own status has to reach the user, got: ${failure?.message}",
        )
    }

    /**
     * `TIMED_REQUEST_MISMATCH` is a refusal about the window, so the window is what gets fixed: §8.7.4 starts the
     * device's countdown when it acknowledges the timed request, and §8.8.3 answers a command that arrives after that
     * countdown with 0xC9. The bench device refused twice, which is what a resend into the closed window produces; a
     * commissioner that means to send the command has to open a second window, and the number of timed requests this
     * device receives is the difference between those two behaviours.
     */
    @Test
    fun `a command that missed its window is sent again inside a reopened one`() = runTest {
        val (link, device) = rig(PASSCODE)
        device.timedMismatchReplies = 1
        MatterProvisioner(link) { }.provision(request(passcode = PASSCODE))

        assertEquals(
            1,
            device.armFailSafeCalls.size,
            "the refused attempt was refused before the device acted, so the command must reach it exactly once: " +
                device.armFailSafeCalls,
        )
        // What separates a reopened window from a resend into the closed one is what the device is asked for *after*
        // it refused: a second timed request, then the command.
        val askedAfterRefusal = device.receivedOpcodes
            .dropWhile { it != InteractionOpcode.INVOKE_REQUEST }
            .count { it == InteractionOpcode.TIMED_REQUEST }
        assertTrue(
            askedAfterRefusal > 0,
            "the run has to open a window before it sends the command again; the device saw " +
                device.receivedOpcodes.joinToString(" ") { "%02X".format(it) },
        )
        assertEquals(ssid, device.connectedNetworkId, "a refused window is a detour, not a failed run")
    }

    /**
     * The bench unit's second failure, pinned. It had just answered a network scan and was still running one, and the
     * cluster refuses every command while an asynchronous command is in flight; the refusal is about timing and not
     * about the request, so a commissioner that treats it as fatal reports failure about a device that would have
     * accepted the same command a second later — and stops before the network is even staged.
     */
    @Test
    fun `a device that is busy with its own work is asked again and provisions`() = runTest {
        val (link, device) = rig(PASSCODE)
        device.busyReplies = 2
        val events = mutableListOf<ProvisionEvent>()
        MatterProvisioner(link) { events += it }.provision(request(passcode = PASSCODE))

        assertEquals(ssid, device.wifiSsid, "the retry has to store the credentials")
        assertEquals(ssid, device.connectedNetworkId, "the retry has to join the network")
        assertTrue(
            events.any { it is ProvisionEvent.Trace && it.detail.contains("still working") },
            "waiting on a busy device belongs in the trail the user reads, got $events",
        )
    }

    /**
     * A device that honours the window it publishes must not be left without a commissioning transaction. The app asks
     * for the cumulative maximum because firmware in this generation starts whatever timer it is told to; a device
     * that checks the request against its advertised length answers `VALUE_OUTSIDE_RANGE`, which carries the remedy in
     * the device's own report, so the second arm has to use that number rather than give up on the window.
     */
    @Test
    fun `a device that caps its fail-safe window is armed with its own number`() = runTest {
        val (link, device) = rig(PASSCODE)
        device.enforcesPublishedWindow = true
        val events = mutableListOf<ProvisionEvent>()
        MatterProvisioner(link) { events += it }.provision(request(passcode = PASSCODE))
        assertEquals(
            listOf(180, 90),
            device.armFailSafeCalls.map { it.seconds },
            "the refused ceiling must be followed by the window the device advertises, and nothing else",
        )
        assertEquals(ssid, device.connectedNetworkId, "the run must continue after the fallback")
        assertTrue(
            events.any { it is ProvisionEvent.Trace && it.detail.contains("caps its fail-safe") },
            "the trail has to record that the device set the window, got $events",
        )
    }

    /**
     * A device that publishes no fail-safe limits at all is the case the fallback exists for, and the fallback is the
     * handoff's whole budget: the time in which somebody has to reach another machine and enter a setup code. The
     * specification's own default for `ExpiryLengthSeconds` (§11.10.7.2) is 900 s, which is what the app asks for;
     * 60 s — the value an earlier revision of this code used — silently cut that window to a tenth.
     */
    @Test
    fun `a device that publishes no limits is armed with the specification's default window`() = runTest {
        val (link, device) = rig(PASSCODE)
        device.publishesFailSafeLimits = false
        val result = MatterProvisioner(link).provision(request(passcode = PASSCODE))

        assertEquals(
            listOf(900),
            device.armFailSafeCalls.map { it.seconds },
            "with nothing published the run asks for §11.10.7.2's default, not a number it invented",
        )
        assertNull(
            result.failSafeSecondsHeld,
            "the run committed on the window it asked for, so the fail-safe it armed is gone with the commit",
        )
    }

    /**
     * The hand-off is a device action again. Once the run holds a CASE session on a fabric, the window command it
     * sends has the administrator privilege the command asks for, which is what the bench unit's
     * `PAKEParameterError` over PASE was telling us: the handler resolves the invoking session to a fabric, and a
     * PASE session has none. The enhanced form is used because the device answers it - the run writes a verifier and
     * hands out a passcode of its own choosing rather than restoring the label's.
     */
    @Test
    fun `the hand-off opens an enhanced window over the fabric and hands out the passcode it chose`() = runTest {
        val (link, device) = rig(PASSCODE)
        val events = mutableListOf<ProvisionEvent>()
        val result = MatterProvisioner(link) { events += it }.provision(request(passcode = PASSCODE))

        assertTrue(
            device.invokedCommands.contains(SimulatedMatterDevice.CLUSTER_ADMIN to 0x00),
            "the run asks for the window rather than describing one it wishes were open: ${device.invokedCommands}",
        )
        assertTrue(
            device.invokedCommands.none { it == SimulatedMatterDevice.CLUSTER_ADMIN to 0x01 },
            "a device that accepts the enhanced command is not handed the basic one, which cannot carry a verifier",
        )
        assertEquals(97, device.windowVerifier?.size, "the device stored the verifier the run wrote")
        assertTrue(
            events.filterIsInstance<ProvisionEvent.Trace>().any {
                it.detail.startsWith("window passcode") && it.detail.contains("the verifier goes to the device")
            },
            "the trail has to say which passcode the window answers to, because that is what the user is handed: $events",
        )
        val record = requireNotNull(result.handoff) { "a committed run with a device that answers the command owes a record" }
        assertEquals(device.windowDiscriminator, record.discriminator, "the record's discriminator is the one the device stored")
        assertNotEquals(PASSCODE, record.passcode, "an enhanced window answers to the passcode this app chose, not the label's")
    }

    @Test
    fun `a device silent through several copies of the scan is waited for`() = runTest {
        val (link, device) = rig(PASSCODE)
        device.scanIgnoredCopies = 6
        val events = mutableListOf<ProvisionEvent>()
        val result = MatterProvisioner(link) { events += it }.provision(request(passcode = PASSCODE))
        assertEquals(
            listOf(NetworkCommissioningClient.ScanResult(4, "NeighborAP", 6, 1, -55)),
            result.scannedNetworks,
            "a device that answers on the seventh copy is scanning, not broken; each copy stands for a second of " +
                "radio time, and giving up after five reports a working join as a device that never answered",
        )
        assertTrue(
            events.any { it is ProvisionEvent.NetworksDiscovered },
            "the networks the device can see have to reach the UI, got $events",
        )
    }

    /**
     * The device's advertised patience is its own, and the run waits for it. §11.9.6.3 and §11.9.6.4 say the client
     * SHALL NOT expect the device to be done before the seconds it publishes, and §11.9.7.1 asks for transport time
     * for retries — so the wait is the device's number plus the retries, with no ceiling this app invents to replace
     * it. What the device asked for is said out loud, because a long wait the user cannot account for looks like a hang.
     */
    @Test
    fun `the device's own scan and connect windows are what the run waits for`() = runTest {
        val (link, device) = rig(PASSCODE)
        device.advertisedScanSeconds = 600
        device.advertisedConnectSeconds = 420
        val events = mutableListOf<ProvisionEvent>()
        MatterProvisioner(link) { events += it }.provision(request(passcode = PASSCODE))

        assertEquals(ssid, device.connectedNetworkId, "a device that asks for minutes must still be allowed them")
        assertTrue(
            events.any { it is ProvisionEvent.Trace && it.detail.contains("600s of scan time") },
            "the trail has to say what the run is waiting for, got $events",
        )
        assertTrue(
            events.any { it is ProvisionEvent.Trace && it.detail.contains("420s to associate") },
            "and the same for the association, got $events",
        )
    }

    /**
     * The address is the one fact the next commissioner cannot do without and this run cannot otherwise answer: it is
     * in no commissioning cluster, the commission-mode advertisement that carried it died with this session, and mDNS
     * does not cross a router. A handoff that ends without it sends the user to a router's lease table, which is where
     * the real failure this covers left a commissioner pointing at an address the device had long since given up.
     */
    @Test
    fun `the address the device reports is carried out for whoever commissions next`() = runTest {
        val (link, device) = rig(PASSCODE)
        device.reportedIpv4 = "172.16.4.21"
        val events = mutableListOf<ProvisionEvent>()
        val result = MatterProvisioner(link) { events += it }.provision(request(passcode = PASSCODE))
        assertEquals(listOf("172.16.4.21"), result.deviceAddresses)
        assertTrue(
            events.any { it is ProvisionEvent.DeviceAtAddress && it.addresses == listOf("172.16.4.21") },
            "the trail has to carry the address a user would type into Home Assistant, got $events",
        )
    }

    @Test
    fun `a device that will not say its own address still hands off`() = runTest {
        val (link, device) = rig(PASSCODE)
        device.servesNetworkInterfaces = false
        val events = mutableListOf<ProvisionEvent>()
        val result = MatterProvisioner(link) { events += it }.provision(request(passcode = PASSCODE))
        assertEquals(ssid, device.connectedNetworkId, "an unreadable address must not fail the join")
        assertEquals(emptyList<String>(), result.deviceAddresses)
        assertTrue(
            events.none { it is ProvisionEvent.DeviceAtAddress },
            "no address must not be reported as one, got $events",
        )
    }

    /** The ZCL data model still carries the legacy eight-byte length for these arrays; an element that long claims
     * neither family, and reporting it would send a commissioner to an address that is not the device's. */
    @Test
    fun `an address element of the wrong length is not reported as an address`() = runTest {
        val (link, device) = rig(PASSCODE)
        device.ipv4ElementLength = 8
        val result = MatterProvisioner(link).provision(request(passcode = PASSCODE))
        assertEquals(ssid, device.connectedNetworkId, "a malformed address must not fail the join either")
        assertEquals(emptyList<String>(), result.deviceAddresses, "an eight-byte address is neither v4 nor v6")
    }

    /**
     * Two facts, and only one of them is what the next commissioner has to be pointed at: the addresses the device
     * enumerates, and the address this run dialled. Firmware sharing its host's container bridges puts one of those
     * ahead of the routable lease it really holds — the bench unit measured on 2026-11-11 enumerated `172.17.0.1` first
     * with nothing listening on it — and a run that carries the enumeration out verbatim sends the second commissioner
     * to an address that never answered the first. The dial order is the measurement that tells the two apart, which is
     * why the run reports both and hands over the dialled one.
     */
    @Test
    fun `the address carried out of a run is the one it dialled, not the first the device enumerated`() = runTest {
        val (link, device) = rig(PASSCODE)
        device.enumeratedIpv4s = listOf("172.17.0.1")
        device.reportedIpv4 = "172.16.0.16"
        val result = MatterProvisioner(link).provision(
            request(passcode = PASSCODE).copy(ownAddress = "172.16.0.75"),
        )

        assertEquals(
            listOf("172.17.0.1", "172.16.0.16"),
            result.deviceAddresses,
            "the device's own order is still reported as the device gave it",
        )
        assertEquals(
            "172.16.0.16",
            result.reachableAddress,
            "the commissioning host's own address picks which of the two is dialled, and the dial is the measurement",
        )
        assertEquals(
            "172.16.0.16",
            requireNotNull(result.handoff).address,
            "the record another commissioner reads has to name the address that answered",
        )
    }

    /**
     * What a committed run leaves running is a commissioning window, not a fail-safe: `CommissioningComplete`
     * disarms the transaction (§11.10.7.3), so a run that reported a held deadline after committing would send the
     * next commissioner racing a timer that has already stopped. The deadline that matters is the window's, on the
     * device's clock rather than this app's, and the device is advertising under it - §11.19.2 makes an open window
     * commissioning mode, which is exactly how the second commissioner finds the device.
     */
    @Test
    fun `a committed run leaves a window rather than a timer and says how long it stands`() = runTest {
        val (link, device) = rig(PASSCODE)
        val events = mutableListOf<ProvisionEvent>()
        val result = MatterProvisioner(link) { events += it }.provision(request(passcode = PASSCODE))

        assertEquals(
            listOf(180),
            device.armFailSafeCalls.map { it.seconds },
            "the commit ends the transaction, and a run that re-armed on the way out would only have shortened a " +
                "deadline it had already ended: ${device.armFailSafeCalls}",
        )
        assertNull(result.failSafeSecondsHeld, "a committed run holds nothing, so it must not report a deadline")
        assertTrue(
            events.none { it is ProvisionEvent.FailSafeHeld },
            "the trail may not tell the next commissioner to hurry against a timer that has stopped: $events",
        )
        assertTrue(
            events.none { it is ProvisionEvent.StageAndHold },
            "the committed run's own trail may not claim it stopped before the commit it made",
        )

        val record = requireNotNull(result.handoff) { "the run committed, so what it hands over is a window" }
        val asked = requireNotNull(device.commissioningWindowSeconds) { "the device never saw a window command" }
        val remaining = record.windowExpiresAtEpochSeconds - System.currentTimeMillis() / 1000
        assertTrue(
            remaining in (asked - 5).toLong()..(asked + 1).toLong(),
            "the record carries the device's own deadline, not a countdown this app started when the command left: " +
                "$remaining s left of the $asked s the device was given",
        )
        assertTrue(
            device.advertisingInCommissioningMode,
            "the window is commissioning mode, and a device that would not advertise it is a device nobody can hand off to",
        )
        assertNotNull(device.windowVerifier, "the enhanced window stores the verifier this app wrote")
    }

    /**
     * The bench unit's refusal, pinned. Firmware from before the released server inverted this guard wants a
     * commissioning transaction armed *by the invoking fabric* in front of a window command and answers the
     * interaction model's `FAILSAFE_REQUIRED` when none is (the released file wants the opposite and answers
     * `BUSY`), so a run that commits first - which is what the released rule and the design both require - has to
     * arm a transaction of its own fabric and repeat the open. The re-arm belongs on the operational session,
     * where it lands on the fabric that owns the device, and the hand-off it buys is a deadline: that firmware's
     * fail-safe expiry closes the window and reverts the staged network with it.
     */
    @Test
    fun `a device that wants a fail-safe armed before it opens a window is given one on its own fabric`() = runTest {
        val (link, device) = rig(PASSCODE)
        device.windowOpenRequiresArmedFailSafe = true
        val events = mutableListOf<ProvisionEvent>()
        val result = MatterProvisioner(link) { events += it }.provision(request(passcode = PASSCODE))

        assertTrue(
            result.handoff?.windowOpen == true,
            "the repeat of the open has to land, not merely be attempted: ${events.filterIsInstance<ProvisionEvent.Warning>()}",
        )
        assertNotNull(device.windowVerifier, "the device stored the verifier the repeated open carried")
        assertEquals(
            2,
            device.armFailSafeCalls.size,
            "the run arms once for the network and once more for the device that asked; a third would mean the " +
                "retry is arming every time: ${device.armFailSafeCalls}",
        )
        assertEquals(
            device.commissioningWindowSeconds,
            device.armFailSafeCalls[1].seconds,
            "the transaction the device insisted on has to stand for exactly as long as the window it opens, or " +
                "the hand-off runs out under a screen that still shows time",
        )
        assertTrue(
            (device.failSafeOwningFabric ?: 0) > 0,
            "a fail-safe armed over the passcode session satisfies nobody: the device asked for one owned by the " +
                "fabric that invoked, got ${device.failSafeOwningFabric}",
        )
        assertTrue(
            events.filterIsInstance<ProvisionEvent.Warning>()
                .any { it.detail.contains("fail-safe") && it.detail.contains("${device.commissioningWindowSeconds} s") },
            "the hand-off now stands on a timer, and the trail has to say so: $events",
        )
    }

    /**
     * The other choice the user can make: end this run's transaction here. §11.10.7.2 defines arming zero seconds
     * with a fail-safe context open as expiring that context now, which reverts the staged network — so this is the
     * give-up, and the trail has to say which of the two outcomes the device accepted.
     */
    @Test
    fun `asking for the transaction to end here expires it and reverts what this run staged`() = runTest {
        val (link, device) = rig(PASSCODE)
        val events = mutableListOf<ProvisionEvent>()
        val result = MatterProvisioner(link) { events += it }
            .provision(request(passcode = PASSCODE, expireNow = true))

        assertEquals(
            listOf(180 to 1L, 0 to 5L),
            device.armFailSafeCalls.map { it.seconds to it.breadcrumb },
            "the give-up is an arm of zero seconds with its own breadcrumb, not a shorter window",
        )
        assertTrue(
            device.revertedStagedNetwork,
            "the point of expiring the fail-safe is that the staged network goes with it",
        )
        assertNull(result.failSafeSecondsHeld, "nothing is held; the run must not report a deadline it cancelled")
        val expired = requireNotNull(events.filterIsInstance<ProvisionEvent.FailSafeExpired>().singleOrNull()) {
            "the trail has to say the transaction was expired: $events"
        }
        assertTrue(expired.accepted, "the simulated device accepts the zero-second arm")
    }

    /** A device that refuses the zero-second arm keeps its timer; the user has to be told the network stays staged. */
    @Test
    fun `a device that refuses the give-up keeps the staged network until its timer runs out`() = runTest {
        val (link, device) = rig(PASSCODE)
        device.refusesArmFailSafeOnExpire = true
        val events = mutableListOf<ProvisionEvent>()
        MatterProvisioner(link) { events += it }.provision(request(passcode = PASSCODE, expireNow = true))

        val expired = requireNotNull(events.filterIsInstance<ProvisionEvent.FailSafeExpired>().singleOrNull()) {
            "a refused give-up has to be reported as a refused give-up: $events"
        }
        assertFalse(expired.accepted, "the refusal must not be reported as success")
        assertFalse(device.revertedStagedNetwork, "the refusal is exactly what keeps the staged network in place")
        assertTrue(
            expired.describe().contains("stays staged"),
            "the reader has to learn the network is still there and until when: ${expired.describe()}",
        )
    }

    @Test
    fun `a Thread run stages the dataset, joins by extended PAN ID, and never scans`() = runTest {
        val (link, device) = rig(PASSCODE)
        // The dataset connectedhomeip's own tests use as valid: the three-byte channel form, channel 15.
        val dataset = ThreadOperationalDataset.parse(THREAD_DATASET.hexToBytes())
        val events = mutableListOf<ProvisionEvent>()
        val result = MatterProvisioner(link) { events += it }.provision(
            MatterProvisioner.Request(
                passcode = PASSCODE,
                network = NetworkTarget.Thread(dataset),
                country = country,
            ),
        )

        // The dataset travelled as it arrived, and the device named its network by the extended PAN ID -
        // the identifier a Thread driver matches on, not a rendering of it.
        assertArrayEquals(dataset.tlv, device.threadStagedDataset, "the dataset must reach the device byte for byte")
        assertArrayEquals(dataset.extendedPanId, device.threadStagedNetworkId)
        assertArrayEquals(
            dataset.extendedPanId,
            device.threadConnectedNetworkId,
            "ConnectNetwork must name the extended PAN as network id",
        )
        assertEquals(3L, device.threadBreadcrumb)
        // A Thread run does not scan: the scan is the Wi-Fi visibility check, and the dataset already
        // names the network the border router runs.
        assertFalse(device.scanNetworksSeen, "a Thread run must not ask the device to scan for Wi-Fi networks")
        // The result names the network the user knows it by, and the device's own report confirms the join.
        assertEquals(dataset.networkName, result.networkName)
        assertTrue(result.joinConfirmed, "the device reports the extended PAN in Networks, so the join is confirmed")
        assertTrue(result.completedCommissioning)
        assertEquals(
            listOf(NetworkCommissioningClient.StoredNetwork(NetworkId(dataset.extendedPanId), true)),
            result.storedNetworks,
        )
        // The trail says the scan was skipped and names the network the way the user knows it.
        assertTrue(
            events.any { it is ProvisionEvent.Trace && it.detail.contains("Thread run does not scan") },
            "the trail has to say why there was no scan: $events",
        )
        assertTrue(
            events.any { it is ProvisionEvent.ConnectedToNetwork && it.network == dataset.networkName },
            "the finish line names the Thread network, not its extended PAN: $events",
        )
    }

    private fun request(
        passcode: Int,
        complete: Boolean = false,
        hidden: Boolean = false,
        expireNow: Boolean = false,
        location: Int = 0x01,
        tolerateNoCase: Boolean = false,
        probeCaseVariants: Boolean = false,
    ) = MatterProvisioner.Request(
        passcode = passcode,
        network = NetworkTarget.Wifi(ssid, passphrase, hidden),
        country = country,
        completeCommissioning = complete,
        expireFailsafeNow = expireNow,
        location = location,
        tolerateNoCase = tolerateNoCase,
        probeCaseVariants = probeCaseVariants,
    )

    /** Runs provisioning inside the test dispatcher and hands back the exception it threw, if any. */
    private suspend fun captureFailure(link: InMemoryLink, passcodeTyped: Int): MatterException {
        var seen: MatterException? = null
        try {
            MatterProvisioner(link).provision(request(passcode = passcodeTyped))
        } catch (e: MatterException) {
            seen = e
        }
        return requireNotNull(seen) { "provisioning unexpectedly succeeded" }
    }

    @Test
    fun `a refused TCP port is reported as a route that works, not as an absent Matter server`() = runTest {
        val (link, _) = rig(PASSCODE)
        val events = mutableListOf<ProvisionEvent>()
        val result = MatterProvisioner(link, { _, _ -> PortVerdict(PortAnswer.REFUSED) }) { events += it }
            .provision(request(passcode = PASSCODE))

        assertEquals(PortAnswer.REFUSED, result.networkPort)
        // The refusal has to reach the user as something they can act on, not as a socket error.
        val warning = requireNotNull(events.filterIsInstance<ProvisionEvent.Warning>().lastOrNull()) {
            "a refused port went unreported to the user"
        }
        assertTrue(
            warning.detail.contains("5540") && warning.detail.contains("UDP"),
            "the warning must keep the refusal and the protocol apart, because Matter's server was never asked: " +
                warning.detail,
        )
    }

    @Test
    fun `a question that never left the phone does not blame the device`() = runTest {
        val (link, _) = rig(PASSCODE)
        val events = mutableListOf<ProvisionEvent>()
        val probe: (String, Int) -> PortVerdict = {
            _,
            _ ->
            PortVerdict(PortAnswer.UNREACHABLE, detail = "connect failed: EHOSTUNREACH (Host is unreachable)")
        }
        MatterProvisioner(link, probe) { events += it }.provision(request(passcode = PASSCODE))

        // A millisecond-local socket error used to arrive in the trail as a device that had left the network, which
        // sent a whole investigation after a phone that had no route. The errno is the evidence, so it has to be there.
        val warning = requireNotNull(
            events.filterIsInstance<ProvisionEvent.Warning>().lastOrNull { "port" in it.detail },
        ) { "a path that failed went unreported to the user" }
        assertTrue(
            "EHOSTUNREACH" in warning.detail && "left the network" !in warning.detail,
            "the trail blamed the device for a path that never carried the question: ${warning.detail}",
        )
    }

    @Test
    fun `a run that never asked says nothing about the network`() = runTest {
        val (link, _) = rig(PASSCODE)
        val events = mutableListOf<ProvisionEvent>()
        val result = MatterProvisioner(link) { events += it }.provision(request(passcode = PASSCODE))

        assertNull(result.networkPort, "the run claimed something about a port it never asked about")
        assertTrue(
            events.none { it is ProvisionEvent.Trace && it.detail.contains("5540") },
            "the run talked about a port it never probed",
        )
    }

    /**
     * The bench unit's Stage B refusal, with the device that produced it. A run committed its fabric and then asked
     * for a commissioning window on a device that still held the transaction that commit had just staged: the
     * released window handler wants a fail-safe-idle device (`FailSafeContext.h:90`, refused at
     * `AdministratorCommissioningLogic.cpp:53`) and answers Busy, and Busy is a refusal no retry changes. What is
     * pinned is the order of commands, because a run that retried into the same armed state would still have ended
     * with a window in this test's record only if the retry had happened to expire something first - and it is the
     * expiry that the device's own guard asks for.
     */
    @Test
    fun `a device holding a transaction when the window is asked for is expired and the window reopened`() = runTest {
        val (link, device) = rig(PASSCODE)
        device.disarmFailSafeOnCompletion = false
        val events = mutableListOf<ProvisionEvent>()
        val result = MatterProvisioner(link) { events += it }.provision(request(passcode = PASSCODE))

        assertNotNull(result.fabric, "the guard sits after the commit, so the run still installed its fabric")
        val record = requireNotNull(result.handoff) {
            "a device that refused the window once still owes the next commissioner one"
        }
        assertTrue(record.windowOpen, "the refusal was cleared, so the hand-off carries an open window")
        assertEquals(HandoffMode.ENHANCED, record.mode)
        assertEquals(record.discriminator, device.windowDiscriminator, "the reopened window is the one being handed over")
        assertEquals(97, device.windowVerifier?.size, "the retry wrote the verifier the refused attempt never stored")
        assertFalse(device.failSafeArmed, "the device ends the run idle, which is what its handler asked for")
        assertEquals(
            listOf(
                SimulatedMatterDevice.CLUSTER_ADMIN to 0x00,   // the open, refused Busy
                SimulatedMatterDevice.CLUSTER_GENERAL to 0x00, // the expiry of the transaction it was refused for
                SimulatedMatterDevice.CLUSTER_ADMIN to 0x02,   // the revoke (0x02), answered WindowNotOpen and tolerated
                SimulatedMatterDevice.CLUSTER_ADMIN to 0x00,   // the open the device then accepted
            ),
            device.invokedCommands.takeLast(4),
            "the run ended the transaction it had been refused for and asked again; a plain retry meets that guard " +
                "with the same answer",
        )
        assertTrue(
            events.filterIsInstance<ProvisionEvent.Trace>().any { it.detail.contains("expiring it") },
            "the run said which guard it was clearing, rather than retrying in silence",
        )
    }

    /**
     * The bench unit's Stage B shape as measured on 2026-11-09, with the device that produced it. The run opened its
     * window with the PBKDF parameters the device had announced for its own factory passcode - the preference
     * §"Stage B - opening the window" states - the command was answered as accepted, and the device then read its own
     * `WindowStatus` back as no window open and advertised nothing (`CM=0`). The same unit took the same command a
     * minute later at the floor work factor and reported the window open afterwards. What is pinned is that the run
     * believes the attribute rather than the command status, rebuilds the verifier at the floor parameters once, and
     * hands over the window that rebuild produced: a run that trusted its own command status printed a pairing code
     * for a window that did not exist, which is exactly what the finish screen did on the bench that evening and what
     * the user then fixed by pressing the reopen control - which had never had the parameters problem, because a
     * reopen has no PASE context to inherit and always asks at the floor.
     */
    @Test
    fun `a window the device accepts and does not open is rebuilt at the floor parameters`() = runTest {
        // Announced parameters above the floor, as the bench unit's were (10123 iterations over a 32-byte salt), so
        // that the first offer and the rebuild are distinguishable at the device.
        val device = SimulatedMatterDevice(
            passcode = PASSCODE,
            salt = ByteArray(32) { (it + 3).toByte() },
            iterations = 10_123,
            certificateSizeLimit = MatterTlvCertificate.MAX_CERTIFICATE_TLV_BYTES,
        )
        val link = attachedLink(device)
        device.declinesWindowOpen = SimulatedMatterDevice.WindowDecline.ANNOUNCED_PARAMETERS
        val events = mutableListOf<ProvisionEvent>()
        val result = MatterProvisioner(link) { events += it }.provision(request(passcode = PASSCODE))

        assertEquals(
            1,
            device.declinedWindowOpens,
            "the offer built on the device's own parameters was accepted and left unopened, once",
        )
        val record = requireNotNull(result.handoff) { "the rebuild opened a window, so the run hands one over" }
        assertTrue(record.windowOpen, "the read-back agreed the second offer, so the record may claim a window")
        assertEquals(
            HandoffMode.ENHANCED,
            record.mode,
            "the mode is the device's published capability's answer, unchanged by a rebuild",
        )
        assertEquals(
            1_000,
            device.windowIterations,
            "the window standing on the device is the floor-work-factor rebuild, not the declined offer",
        )
        assertEquals(16, device.windowSalt?.size, "over a salt regenerated at the shortest length it accepts")
        assertEquals(
            1_000,
            record.iterations,
            "the record quotes the parameters of the window that actually stands, so the next commissioner derives " +
                "the verifier this device stored",
        )
        assertEquals(RunStop.WINDOW_OPEN, result.stoppedAt)
        assertTrue(
            events.filterIsInstance<ProvisionEvent.Trace>().any { it.detail.contains("floor work factor") },
            "the run named the contradiction it retried on instead of retrying in silence",
        )
    }

    /**
     * The same device with no parameter that works: every enhanced open answered as accepted, every `WindowStatus`
     * read answering no window. The run's answer is to stop claiming one - no pairing code, the run stops at
     * `COMMITTED_WITHOUT_WINDOW` - and the refusal has to say which of the device's two answers contradicted the
     * other. Both of them are true of this firmware, and a message that quotes only the accepted command is the bug
     * this test exists for: it is what let the previous build report a hand-off that had nothing behind it.
     */
    @Test
    fun `a window that never stands is reported as no window rather than as an accepted command`() = runTest {
        val (link, device) = rig(PASSCODE)
        device.declinesWindowOpen = SimulatedMatterDevice.WindowDecline.EVERYTHING
        val events = mutableListOf<ProvisionEvent>()
        val result = MatterProvisioner(link) { events += it }.provision(request(passcode = PASSCODE))

        assertNotNull(result.fabric, "the fabric was installed; what failed is the window behind it")
        assertNull(result.handoff, "a record announcing a window this device never opened is the claim it refused")
        assertEquals(RunStop.COMMITTED_WITHOUT_WINDOW, result.stoppedAt)
        assertTrue(
            device.windowStatus == 0 && device.windowVerifier == null,
            "the device ends exactly as it began: accepted two commands, opened nothing",
        )
        val refusal = events.filterIsInstance<ProvisionEvent.HandoffRefused>().single()
        assertTrue(
            refusal.detail.contains("read its own window back"),
            "the reason names the contradiction between the accepted command and the empty attribute rather than " +
                "either answer alone: " + refusal.detail,
        )
    }

    /**
     * The bench unit's other answer of 2026-11-09, measured 41 minutes after the first one: the device publishes no
     * `WindowStatus` at all and answers `AdminFabricIndex` with zero, which is the same refusal told quietly, and a
     * different reading of a different attribute. What makes it a *refusal* rather than silence is that the fabric
     * index is an answer - and what makes the retried offer acceptable is that the same question is then answered
     * with the fabric that opened the window, so the run has to be able to tell those two zeroes apart. The retry is
     * the one the decisive zero already fires, at the floor parameters, which is where this unit's window has always
     * stood.
     */
    @Test
    fun `silence about the window beside a fabric index of none is retried at the floor parameters`() = runTest {
        val (link, device) = rig(PASSCODE)
        device.declinesWindowOpen = SimulatedMatterDevice.WindowDecline.ANNOUNCED_PARAMETERS
        device.publishesWindowStatus = false
        val reads = mutableListOf<ProvisionEvent.WindowVerified>()
        val result = MatterProvisioner(link) { e ->
            if (e is ProvisionEvent.WindowVerified) reads += e
        }.provision(request(passcode = PASSCODE))

        assertEquals(2, reads.size, "one read-back per offer, and the gate is read on both")
        assertNull(reads.first().windowStatus, "the first answer published no status, which is the silence")
        assertEquals(
            0,
            reads.first().adminFabricIndex ?: -1,
            "and answered the fabric index as none, which is the answer that turns the silence into a refusal",
        )
        assertEquals(1, device.declinedWindowOpens, "the offer at announced parameters was declined, as measured")
        assertEquals(1000, device.windowIterations, "the retried offer went out at the floor, as the reopen's does")
        assertNull(reads.last().windowStatus, "even a window it accepted is one this firmware publishes no status for")
        assertEquals(
            1,
            reads.last().adminFabricIndex ?: -1,
            "the window that stands names the fabric that opened it, and that is what the run believes",
        )
        assertEquals(RunStop.WINDOW_OPEN, result.stoppedAt, "the retried offer stood, so the run is not stopped")
        assertTrue(result.handoff!!.windowOpen, "and the record it announces has a window behind it")
    }

    /**
     * The same unit on the other evening, silence twice: the floor offer declined too, and the run stops with a
     * refusal that names which quiet answer stopped it. Quoting a `WindowStatus` the device never published would
     * send the reader looking for an attribute that is not there, which is the difference between this line and the
     * one the decisive zero produces.
     */
    @Test
    fun `silence twice ends the run with no record and names the silence it refused`() = runTest {
        val (link, device) = rig(PASSCODE)
        device.declinesWindowOpen = SimulatedMatterDevice.WindowDecline.EVERYTHING
        device.publishesWindowStatus = false
        val events = mutableListOf<ProvisionEvent>()
        val result = MatterProvisioner(link) { events += it }.provision(request(passcode = PASSCODE))

        assertNotNull(result.fabric, "the fabric landed; what the device refused is the window behind the record")
        assertNull(result.handoff, "a record built on two refusals is the claim this run must not make")
        assertEquals(RunStop.COMMITTED_WITHOUT_WINDOW, result.stoppedAt)
        assertEquals(
            2,
            device.invokedCommands.count { it == 0x003C to 0x00 },
            "silence fires the floor retry exactly as a zero does; 0x3C/0x00 is OpenCommissioningWindow",
        )
        assertTrue(
            events.filterIsInstance<ProvisionEvent.HandoffRefused>().single().detail
                .contains("naming no fabric as the one that opened a window"),
            "the refusal names the attribute that answered, since no status was ever published: $events",
        )
    }

    @Test
    fun `a device asking for terms is answered before the commit it would be refused for`() = runTest {
        val (link, device) = rig(PASSCODE)
        // A device that is asking, and that will not commit until it has heard: the gate lives at the commit
        // (`GeneralCommissioningCluster.cpp:474-512`), so an acknowledgement sent after the command - or a write to
        // an attribute the device never had - leaves the run's fabric unbuilt with a clean trail beside it.
        device.termsAcceptedVersion = 1
        device.termsMinRequiredVersion = 2
        device.termsRequired = true
        device.termsUpdateDeadline = 4_102_444_800 // Matter-epoch seconds: a date well past this run
        val events = mutableListOf<ProvisionEvent>()
        val result = MatterProvisioner(link) { events += it }.provision(request(passcode = PASSCODE))

        assertNotNull(result.fabric, "the commit went through, so the terms demand was met inside the transaction")
        // What a commissioner can honestly claim is the version the device asked to hear — its own minimum — not the
        // one the device happens to hold, which is the number the device would have refused.
        assertEquals(
            2 to 0, device.termsAcknowledgement,
            "the acknowledgement names the version the device asked for, with no terms text claimed beside it " +
                "(§5.7.4.3: the device compares what it is given against its own minimum)",
        )
        assertTrue(
            device.invokedCommands.contains(SimulatedMatterDevice.CLUSTER_GENERAL to 0x06),
            "the acknowledgement is an invoke, not a write: a firmware asked to write a read-only attribute answers " +
                "with a status that never reaches a decision point",
        )
        assertTrue(
            device.invokedCommands.indexOf(SimulatedMatterDevice.CLUSTER_GENERAL to 0x06) <
                device.invokedCommands.indexOf(SimulatedMatterDevice.CLUSTER_GENERAL to 0x04),
            "and it is on its own side of the commit, which is the only reason the device accepted that",
        )
        assertTrue(
            events.filterIsInstance<ProvisionEvent.Trace>().any {
                it.detail.contains("terms acknowledged") && it.detail.contains("echoing version 2")
            },
            "the trail names the version it echoed, so a run that echoed the wrong one can be read off the screen: " +
                events,
        )
    }

    @Test
    fun `a device that serves terms but has no verb for them is a trail line, not a failed run`() = runTest {
        val (link, device) = rig(PASSCODE)
        // Firmware of the generation that made the acknowledgement a writable attribute keeps the attributes and loses
        // the command, and it is not the build that gates its commit on the answer. The run has to notice the refusal
        // and keep going: a commissioner that failed here would refuse to commission firmware that works.
        device.termsAcceptedVersion = 3
        device.termsMinRequiredVersion = 4
        device.termsRequired = true
        device.termsRefuseAcknowledgement = true
        device.gatesCommitOnTerms = false
        val events = mutableListOf<ProvisionEvent>()
        val result = MatterProvisioner(link) { events += it }.provision(request(passcode = PASSCODE))

        assertNotNull(result.fabric, "the device refused the acknowledgement and the run carried on regardless")
        assertNull(device.termsAcknowledgement, "the refusal was real: nothing was recorded on the device")
        assertTrue(
            events.filterIsInstance<ProvisionEvent.Warning>().any {
                it.detail.contains("terms acknowledgement and then refused it")
            },
            "the trail says the device asked and then refused the answer, in that order: the device's own §5.7.4 " +
                "right to drop a committed run back into commissioning mode survives this refusal, and the user " +
                "should hear about it before the device exercises it: " +
                events.filterIsInstance<ProvisionEvent.Warning>(),
        )
    }

    @Test
    fun `a device with no clock of its own is left holding a phone clock, not an epoch`() = runTest {
        val (link, device) = rig(PASSCODE)
        val events = mutableListOf<ProvisionEvent>()
        MatterProvisioner(link) { events += it }.provision(request(passcode = PASSCODE))

        val matterNow = System.currentTimeMillis() - MATTER_EPOCH_UNIX_MILLIS
        assertNotNull(device.utcTime, "the device serves the Time zone and Daylight Saving cluster, so the run set it")
        assertTrue(
            kotlin.math.abs((device.utcTime ?: 0) - matterNow * 1_000) < 120_000_000,
            "the clock is the phone's, in the units and epoch the device keeps time in: a Unix-second write would " +
                "be 31 years and a thousand-fold adrift, which is the failure this step exists to stop " +
                "(Core Spec 1.6 §9.5, `TimeSynchronizationCluster.cpp:199`)",
        )
        assertTrue(
            events.filterIsInstance<ProvisionEvent.Trace>().any { it.detail.contains("handed the device the clock") },
            "the run says it moved the device's clock, since that is state it changed on the device: " +
                events.filterIsInstance<ProvisionEvent.Trace>(),
        )
    }


    companion object {
        /** The Matter SDK test passcode; seven digits so it fits the spec's passcode space. */
        const val PASSCODE = 20202021

        /**
         * connectedhomeip's own `kValidExampleDataset` (`src/lib/support/tests/TestThreadOperationalDataset.cpp`):
         * the three-byte channel form, channel 15, PAN ID 0x5938, network name "OpenThread-5938". The dataset the
         * Thread run stages, joins by extended PAN ID, and reports back.
         */
        private val THREAD_DATASET =
            "0e080000000000000001000300000f350407fff800020839758ec8144b07fb0708fdf1f1add0797dc0" +
                "0510f366cec7a446bab978d90d27abe38f23030f4f70656e5468726561642d3539333801025938" +
                "04103ca67c969efb0d0c74a4d8ee923b576c0c0402a0f7f8"

        /**
         * What one message of the bench unit's link can carry: the 244-byte ATT MTU it negotiated, less the BTP and
         * GATT wrappers. Under the size a root-and-NOC install needs - which is why the reference's order has to be
         * deviated from on that unit - and over the value at which the run takes the reference's order, so this number,
         * and not a preference in the code, is what selects the route the two tests above pin.
         */
        const val BENCH_FRAGMENT_PAYLOAD = 244

        /**
         * When Matter's clock starts, in the Unix epoch's milliseconds: 2000-01-01T00:00:00 UTC, the epoch every
         * `epoch_us` and `epoch_s` field in the data model counts from - stated in the reference's own words at
         * `TestSmokeCoAlarmCluster.cpp:47` ("Matter epoch seconds (seconds since 2000-01-01 00:00:00 UTC)"). Stated
         * here rather than borrowed from the code under test, so a run that wrote a Unix-epoch time into the device
         * fails this test instead of two wrong numbers agreeing.
         */
        const val MATTER_EPOCH_UNIX_MILLIS = 946_684_800_000L
    }
}
