package app.matterble.protocol.testdev

import app.matterble.protocol.msg.ExchangeChannel

/**
 * One device, one link, and the exchange channel that speaks over that link: the shape every commissioning test in
 * this tree starts from. The channel is returned beside the link because half the suite drives the cluster clients
 * at the exchange level and half at the frame level; a rig that handed back only the link left each file rebuilding
 * the same channel around it.
 */
class DeviceRig(
    val device: SimulatedMatterDevice,
    val link: InMemoryLink,
    val channel: ExchangeChannel,
)

/**
 * A [SimulatedMatterDevice] wired to one [InMemoryLink]. The certificate bound stays an explicit argument at every
 * call site rather than a default: this tree's handler compares the received bytes against 400 (`CHIPCert.h:166`,
 * compared at `OperationalCredentialsCluster.cpp:466,758`) while the data model's own ceiling is 600
 * (`CHIPCert.h:182`), and which wall a run is meant to meet is the difference between a flow that installs a fabric
 * and one that watches the device refuse the credentials.
 */
fun deviceRig(passcode: Int, certificateSizeLimit: Int): DeviceRig {
    val device = SimulatedMatterDevice(passcode = passcode, certificateSizeLimit = certificateSizeLimit)
    val link = attachedLink(device)
    return DeviceRig(
        device = device,
        link = link,
        channel = ExchangeChannel(sendRaw = { link.send(it) }, receiveRaw = { link.receive(it) }),
    )
}

/** One [InMemoryLink] attached to [device] in both directions, at the fragment size the run needs. */
fun attachedLink(device: SimulatedMatterDevice, fragmentPayload: Int = 512): InMemoryLink =
    InMemoryLink(fragmentPayload = fragmentPayload).also { wire(device, it) }
