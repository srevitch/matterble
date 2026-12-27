# Matter BLE Provisioner

Android app that commissions a Matter-over-Wi-Fi or Matter-over-Thread device **completely, from the phone**: it
finds the device over BLE, opens a PASE session (SPAKE2+), arms one fail-safe transaction, stages the network
credentials - Wi-Fi with `AddOrUpdateWiFiNetwork`, or a Thread operational dataset with `AddOrUpdateThreadNetwork` -
and joins the network with `ConnectNetwork`, then takes the device all the way to
operational — attestation, `CSRRequest`, `AddTrustedRootCertificate`, `AddNOC`, `CommissioningComplete` — onto a
**throwaway fabric the app owns and intends to delete**. Whether the credentials are installed before the join or on a
session opened once the device has joined is decided by a measurement of the link, not by a guess about the device
(§"Stage A — committing, on the session the run already holds"). Then it opens a commissioning window over that
fabric so the commissioner that is going to keep the device (`matterjs-server`: network access, no Bluetooth) can add
its own fabric, and removes its own fabric once that one is in.

No Google Play Services, no Play `Matter` API, no Android companion-device-manager pairing. The step the Google
flow performs first — get the device onto *a* fabric, then re-open a window for the next commissioner — happens
here, against the app's own key material and a fabric the user never keeps. Everything below the UI is our own
Kotlin implementation of the Matter specifications, so the APK runs on a vanilla GrapheneOS device with nothing
but the standard Android BLE stack.

```
scan ──► BTP ──► PASE (SPAKE2+) ──► device table, incl. the stored breadcrumb
   ──► ArmFailSafe                                     [one live fail-safe window at a time]
   ──► InterfaceEnabled (write only if it read false) ──► SetRegulatoryConfig
   ──► SetTCAcknowledgements, UTC time                 [only where the device's own state asks]
   ──► AttestationRequest ──► CertificateChainRequest ──► CSRRequest
   ──► AddTrustedRootCertificate ──► AddNOC ──► UpdateFabricLabel
                                          [this block waits below the join when the link
                                           cannot carry a certificate in one segment]
   ──► ScanNetworks ──► AddOrUpdateWiFiNetwork ──► ArmFailSafe(extended) ──► ConnectNetwork
                                                        [join refused on a network status: back to ScanNetworks]
   ──► GeneralDiagnostics (address)
   ──► CASE ──► CommissioningComplete                   [committed: the device is operational]
   ──► OpenCommissioningWindow, timed, over CASE        [window read back: hand-off open]
   ┄┄┄ matterjs-server: PASE ─ ArmFailSafe ─ CSR ─ AddNOC ─ CommissioningComplete ┄┄┄
   ──► CASE ──► RemoveFabric ──► read the device's `Leave` event      [throwaway fabric gone]
```

Stage A is the run on the phone, Stage B is the window and the hand-off record, Stage C is the removal. Each
stage ends in a state the UI names by name, and §"What a run that stops part-way leaves" says what interrupting
one of them costs — starting with the one the old design could not survive: a failure after the commit costs no
button press and no Bluetooth, because the device is already operational.

## Why the app commits, on a fabric it means to delete

Three properties of a commissionable device decide the shape of this flow. Each one retires one thing the
earlier design did, and each is a rule about the device rather than a preference of ours.

1. **A device takes one commissioning transaction at a time.** Core R1.4 §5.5: a commissionee with a PASE
   session established or in progress SHALL NOT accept a request for another until establishment fails or that
   session ends, and §5.5.1 tells a commissioner that has to restart to expire the fail-safe itself —
   "Otherwise, Commissioners will need to wait until the current fail-safe timer has expired for the
   Commissionee to begin accepting PASE again." A run that walks away holding its PASE session has therefore
   locked the next commissioner out for the length of its own fail-safe. The bench trail recorded a second
   `ArmFailSafe` being refused while an earlier window was still armed (`TEST-DEVICE.md`; the row quotes
   `errorCode=3` read through this app's own table, and R1.4 §11.10.5.1 numbers `3 = NoFailSafe`, `4 =
   BusyWithOtherAdmin` — re-read the raw TLV before quoting a name, `REVIEW-FINDINGS.md:494-497`).
2. **Everything a run stages is provisional until it commits.** §11.9.8.3 keeps the network list *tentative*
   until `CommissioningComplete` commits it, and §11.10.7.2.2 step 4 resets `Networks` to its pre-arm state at
   fail-safe expiry — on the SDK that is the expiry event fanning out to `driver->RevertConfiguration()`
   (`NetworkCommissioningCluster.cpp:970-1010`). The unit's own behaviour matches the rule: a released run's
   association did not outlive the release that was meant to make the device visible (`TEST-DEVICE.md`,
   "Release then departure", "The fifth-minute silence is a real departure").
3. **`CommissioningComplete` belongs to a fabric.** It is fabric-scoped with the `administer` privilege, and
   the server refuses anything that is not a CASE session whose accessing fabric index equals the index
   recorded in the fail-safe context (`GeneralCommissioningCluster.cpp:529-540`, answered
   `CommissioningError::InvalidAuthentication`). A PASE session cannot commit because it has no fabric index to
   be the one that armed the fail-safe; a fabric-scoped command that resolves to no fabric is refused
   `UNSUPPORTED_ACCESS` one step earlier, which is exactly what this bench unit answers (`{1: [{0: 0x7E}]}`,
   `TEST-DEVICE.md`; §8.8.3).

Read together, those rules make the previous design — stage the network, hold the fail-safe, walk to another
machine — a device in limbo. The transaction that protected the credentials is the same transaction that
locks the next commissioner out, and its expiry is the device's cue to throw the credentials away. Shortening
the window bought the announcement and lost the association (the bench capture behind the retired "shorten the
window" design, `TEST-DEVICE.md:97`, `:120`); holding it bought the association and lost the next commissioner
(`REVIEW-FINDINGS.md` F-31). There is no third timing choice, because the spec has one transaction, one
session and one clock, and it says the device is not available while that session lives.

The Google Home flow answers the same three rules with a different shape rather than a different timing: the
device is commissioned onto the Google fabric first, and only then is a commissioning window re-opened for a
second commissioner. This app plays that first role with a fabric that exists for no purpose except to be
deleted, and the rules above stop being obstacles, in order:

- the network the user typed is **committed**, so nothing that happens later — a lapsed window, an abandoned
  second attempt, a reboot — can revert it;
- the transaction ends with the verb the device accepts, from a session that has a fabric to name;
- the app becomes a *current administrator*, which is the only role `AdministratorCommissioning` recognises:
  the SDK resolves the invoking session to a fabric before it stores anything and answers
  `PAKEParameterError` when `FindFabricWithIndex` finds nothing (`AdministratorCommissioningLogic.cpp:52`).
  A commissioner that came in over Bluetooth never had a fabric to resolve, which is why the earlier design
  concluded that a Bluetooth commissioner cannot open a window; the conclusion was about the session, not the
  radio;
- the device is left operational, addressable and named on the LAN, so the second commissioner arrives for an
  ordinary second-fabric commissioning instead of a rescue, and its own transaction stages no network at all
  (matter.js skips the network steps when the commissioning channel is not BLE, `REVIEW-FINDINGS.md:466`).

What that costs, stated plainly:

- The device holds a fabric the user never asked for, from `AddNOC` until Stage C removes it. Some ecosystems
  show a foreign fabric as an unnamed administrator, so the fabric is labelled (§"The throwaway fabric"). If
  the app is uninstalled or its storage cleared in between, the fabric is an orphan and only a factory reset
  removes it — the same consequence this README already documents for a lost fabric, now owned by us.
- The throwaway fabric consumes one of the device's fabric slots for the length of a run. `SupportedFabrics`
  (0x3E/0x0002) is read before the run starts, and a device that is already at its capacity is refused before
  anything is staged rather than answered `TableFull` at `AddNOC`.
- The protocol stack grows a certificate factory, an X.509/ASN.1 reader, ECDSA, an operational handshake, and a
  second transport under the same session machinery (§"What the protocol stack grew").
- Attestation is still bypassed by this app — there is no PAA trust store — so the throwaway fabric may be
  issued to a device whose DAC chain would not survive verification. That is acceptable precisely because the
  fabric is thrown away, and the *second* commissioner applies its own policy to the same chain
  (§"Stage B — opening the window" gates).

## Stage A — committing, on the session the run already holds

One run holds **one fail-safe transaction at a time**: the run's own, extended rather than re-taken where the link can
carry the run, and moved onto a new one only where the run has to change sessions. Steps 1–13 are the run this app
already performs and are listed only where they change; §"Interoperability notes" still explains every wire-level
choice in them.

| # | Step | Change under this design |
| --- | --- | --- |
| 1–5 | discovery, GATT/BTP, PASE | unchanged. A failure here is still the only failure that costs a pairing-button press |
| 6 | device table (`BasicCommissioningInfo`, `FeatureMap`, `LocationCapability`, Descriptor `ServerList`, `AcceptedCommandList`, `ClusterRevision`) | **grows**: `AcceptedCommandList` + `FeatureMap` + `ClusterRevision` of `AdministratorCommissioning` (0x3C), and `SupportedFabrics` + `CommissionedFabrics` of `OperationalCredentials` (0x3E). These decide the hand-off mode and whether a slot is free *before* anything is staged (§"Stage B — opening the window"). One more read belongs here for a different reason: `Breadcrumb`, which says whether the device is already part-way through somebody's run (`CommissioningMode` would have said so too, and reports the *window* rather than the transaction). |
| 7 | `ArmFailSafe` | unchanged in position (first cluster command of the run) and now the whole stage's budget: the arm is what §11.10.7.2 permits every later command of this stage to lean on. **One live fail-safe window at any moment** — which is not the same claim as one arm per run. The re-arm that used to follow the join is gone; the extension before the association re-arms the *same* window rather than opening a second one, and where the run has to open a window on a second passcode session it expires the one the dead link left first, so the device is never holding two. The passcode session the old design kept between the two arms survives in exactly one place — as the session the too-large branch carries or opens on the device's address: see the first and second rules below. |
| 7.5 | `InterfaceEnabled` write, `SetRegulatoryConfig`, then — gated on what the device says it wants — `SetTCAcknowledgements` and the UTC-time write | **moves and grows.** The regulatory configuration used to be the run's second cluster command, ahead of the arm and ahead of the scan. It is a state change, and a state change made with no commissioning transaction open is what §11.9.7 answers `FAILSAFE_REQUIRED` — the fabric commands carry that check ahead of any work (`OperationalCredentialsCluster.cpp:341`, `:472`, `:640`, `:760`) and so do the network ones (`NetworkCommissioningCluster.cpp:157-159`). `InterfaceEnabled` is a write too, so the read stays where it was and the write follows the arm; the regulatory write follows it, and the scan follows that. The two enrichments are the reference's own pair of steps and they sit exactly here in its state machine: arm → configure regulatory → acknowledge terms → set UTC time → attestation (`AutoCommissioner.cpp:495-506`, stages `kConfigureTCAcknowledgments` and `kConfigureUTCTime` in `CommissioningDelegate.h:55`, `:106`). Terms are asked, not assumed: the run reads the cluster's terms state — `TCAcceptedVersion` (5), `TCMinRequiredVersion` (6), `TCAcknowledgementsRequired` (8), `TCUpdateDeadline` (9), all read-only (`controller-clusters.matter:1732-1736`) — and sends nothing unless the device is asking in one of the three ways it can: the required flag set, a minimum the accepted version has not reached, or a deadline that has passed (`cluster/TermsAndConditions.kt`). The acknowledgement is then the `SetTCAcknowledgements` **invoke** (0x30/0x06, `{0: TCVersion, 1: TCUserResponse}`) — there is no write path on this cluster, and the reference sends the same command (`controller-clusters.matter:1788`, `CHIPDeviceController.cpp:4003-4010`, handled at `GeneralCommissioningCluster.cpp:616-640`) — echoing the version the device asked for and no response bits, because a phone with no terms text of its own can assert only a version. A firmware generation that made the acceptance a writable attribute answers the invoke as an unknown command, which is a trail line and not a failed run. The clock segment goes out only where the time cluster is served at all (`FeatureMap` answers, which is also the reference's own gate for a viable time cluster) and only where this phone's clock is past the Matter epoch, because a phone behind the epoch has no time worth offering (`cluster/TimeAndTrust.kt`). Both steps are worth the round trip because the device enforces the first one at the commit: required-and-unaccepted terms refuse `CommissioningComplete` as `TCAcknowledgementsNotReceived` or `TCMinVersionNotMet`, and a fail-safe expiring first clears the acceptance with the rest of the transaction (`GeneralCommissioningCluster.cpp:478-512`, `:141-152`). |
| 8–13 | `ScanNetworks`, `AddOrUpdateWiFiNetwork`, `AddOrUpdateThreadNetwork`, `RemoveNetwork` on failure, `ConnectNetwork`, `GeneralDiagnostics.NetworkInterfaces`, port probe | unchanged in the commands, changed in what happens around them. The scan now sits *after* the regulatory configuration and *before* the credentials, which is the reference's own order (`AutoCommissioner.cpp:604-631`: scan, then network setup, then network enable); it is read-only, so the move costs nothing and a run no longer guesses which state changes precede configuration. Before `ConnectNetwork` the run asks the device to extend its own fail-safe (§11.9.8: re-arming before expiry is legal, and §11.9.8.3 keeps what a live transaction has already staged rather than reverting it). A refused extension is a warning and not a stop, and the reason is §11.9.6.8: the association itself revokes the staged network on failure, so a window that has run out costs the run a button press and not an unexplained network. A join refused with a *network* status walks back to `ScanNetworks` rather than replaying the staging steps, because the device revoked those credentials when the association failed (`AutoCommissioner.cpp:1015-1025` does exactly this and says why: "This will allow the app to try another network"); `RemoveNetwork` goes back to being the exception it is in the spec, not the cleanup after every failure. The address read is load-bearing twice over: it is the address the run installs over when the install cannot ride the link, and the address CASE connects to at step 18. The probe stays a TCP connect and is read as what a TCP connect proves — a route that works — rather than as a verdict on a UDP service it never asked about. |
| 14 | `AttestationRequest` (0x3E/0x00), `CertificateChainRequest` for the PAI then the DAC (0x3E/0x02) | new, and **reversed from what this run used to ask.** The reference dispatches the PAI first and the DAC second (`CommissioningDelegate.h:59-60`, `kSendPAICertificateRequest` then `kSendDACCertificateRequest`), which is also the only order in which the answer is usable: the DAC's signature is verified under the PAI's key, so a commissioner that asks for the leaf first is holding a certificate it cannot place until the second response arrives. The table keeps the reference's numbering; the *position* of 14–17 is the first rule below's measurement — here, before the scan, where one of this device's own segments can carry a certificate, and after the address read where it cannot. Attestation stays bypassed rather than faked — there is still no PAA trust store — so what the chain buys is the DAC-under-PAI link and the vendor/product/serial out of the declaration, not a verdict on the manufacturer (§"Why the app commits…"). |
| 15 | `CSRRequest` (0x3E/0x04), NOCSR parsed and its signature verified against the DAC public key | new, over the same session |
| 16 | `AddTrustedRootCertificate` (0x3E/0x0B) then `AddNOC` (0x3E/0x06) for the throwaway fabric | new, over the same session — the first rule below says which session that is, and why the answer is a measurement rather than a device class. `AddTrustedRootCertificate` is sent with the CRMP `R` bit clear: the cluster schema declares its response `optional`, so a firmware that closes the exchange with nothing is conforming rather than lost (`IM_STATUS_CODE_SUCCESS`-with-nothing is the same answer as an empty `StatusIB`). |
| 16a | `KeySetWrite` (0x3F/0x00) writing this fabric's identity protection key as group key set 0, then `KeySetReadAllIndices` (0x3F/0x04) asking which key sets the device says it holds | new, and the answer to a question this file used to leave implicit. §11.4.2.1 defines a fabric's identity protection key as an operational group key under key-set id 0, and `AddNOC` has already carried those sixteen bytes at step 16 — which the bench unit keeps, reports back field for field, and does not use (§"Interoperability notes"). Its `AcceptedCommandList` names `KeySetWrite`, so this is the remaining place to put the key where a firmware that reads its keys from the group table will look. A refusal is a warning and the run continues: whether the write is what the device wanted is answered by the handshake at step 18, not by this command's status. |
| 17 | `UpdateFabricLabel` (0x3E/0x09) naming the fabric as temporary | new |
| 18 | CASE over UDP to the address from step 13 | new session, no window required: CASE is authenticated by the fabric the device installed at step 16, not by a commissioning window the join has already closed. The bench unit refuses that handshake while the fabric is pending (§"Interoperability notes"), so step 19 depends on a step this device has never accepted. This is a new session whichever way the install travelled: where the certificates did not fit the commissioning link the run will already have put a passcode session on this address — the moved one or a fresh one, as the second rule below decides — and the commit still arrives on a CASE session of its own, because the command it carries is fabric-scoped. |
| 19 | `CommissioningComplete` (0x30/0x04) from that CASE session | the commit |
| 20 | Stage B in the same run, on a **fresh CASE session** established behind the commit — the commit closed the old one (§4.11.1, F-36) — with the window's own attributes read back after the open | §"Stage B — opening the window" |

Six rules the sequence has to respect, each one a refusal the trail must be able to name:

- **The install rides whichever session can carry it, and that is a measurement, not a device class.** Credentials go
  out as Matter TLV (§"The throwaway fabric"), which makes the root 263 bytes and the NOC 258, and the two travel in
  separate invokes — `AddTrustedRootCertificate` then `AddNOC` — so the message at issue is the larger of the two plus
  its invoke framing: about 320 bytes on the bench mint, two segments at the 244 this unit sizes its segments to
  whatever MTU was negotiated, where the same certificate as X.509 DER made it three. The rule does not rest on the
  count. That unit *sends* 535-byte messages itself in three segments and answers every one-segment exchange all day,
  and it ended the link (HCI `0x13`, no `InvokeResponse`, no status report) about 200 ms after the last segment of a
  wider one. The signature was first read on a message sent after `ConnectNetwork`, where a device that had already
  associated is a confound; it has since been measured on a live pre-join link instead - 91 bytes of read request
  answered, 231 bytes, two segments, link ended - so the limit is the inbound reassembly of the transport and not the
  device's mood after joining. It is also not a ceiling on *messages*: the same unit answers a 900-byte response it
  produced itself, so what fails is inbound reassembly of a message the *peer* has to stitch together from several
  received segments.

  So the run asks the question instead of classifying devices: it encodes the two certificates it is about to send,
  asks the live link how large a payload one of its own messages can carry, and compares the link's answer with the
  larger certificate. Fits — steps 14–17 go out over the session the run already holds, before the scan, in the
  reference's own order, and only the commit changes transport. Too large — steps 14–17 are the first thing the run
  does on a session it opens on the address step 13 reported, and the Bluetooth link's death after the join costs the
  run nothing it has not already spent. Either way the commit itself is a CASE session on that address: it is
  fabric-scoped, and a passcode session cannot carry it (§"Stage B — opening the window").

  The measurement is not free, and one clause has to be paid for it. The number the run compares against is the
  fragment payload the device *grants* in the BTP capability response (`BtpEngine.mtu`, published by the link as
  `fragmentPayload`), and a device sizes that answer by the ATT MTU in force when it reads the request — answering
  this switch after the MTU exchange is what once made it offer 17 bytes, the mandatory MTU minus a header twice. So
  the MTU exchange goes first, before the capability request, as §4.17.4.3 orders it: `requestMtu(512)` (`REQUESTED_MTU`)
  and the value Android actually grants, read back from `onMtuChanged`, fall back to the mandatory 23 when the request
  is refused or times out (`A/ble/GattBtpLink.kt`, `requestMtu`). §5.4.3 lets a peripheral change ATT_MTU later and
  asks only that the next outbound message be small enough, which is why a run that wants a ceiling has to provoke the
  exchange rather than assume one: the answer a link that never negotiated — a mock, a probe that failed — gives is
  the conservative one, not an optimistic one.

  Two things the measurement does *not* prove, both of them bench history rather than reasoning. That a 231-byte
  request split over two segments ended a live pre-join link is one sample, not a law about multi-segment arrivals:
  the same class of unit carries 535-byte messages of its own across three segments and served a 900-byte response it
  produced itself, and in the run whose 535-byte install was refused it was the *next* message that reported the dead
  link, not the arrival that killed it. And a link that dies mid-install is not evidence that the staged network was
  rolled back: in that run the device's fail-safe ran its published 120 s to the end, so what the link died holding
  stayed armed until a timer, not a teardown, decided its fate. What the measurement is allowed to conclude is one
  thing: a one-segment message does not trigger this, and a message the link cannot fit in one segment might.
- **A second passcode session is a new transaction, and the trail says so.** When the measurement says the
  certificates do not fit the link, the run first tries to carry the session it holds onto the address step 13
  reported — same session id, same keys, same counters, and the same armed fail-safe context, which is the whole
  point: §4.4 permits a session's keys and counters to move across a transport, and a session that answers on the
  new one is still inside the transaction armed at step 7. The run verifies that it answers before entrusting
  anything to it (a liveness read, because a peer that dropped the old link is under no obligation to remember the
  session). Where that read goes unanswered, the run opens a *second* passcode session on that address, and that one
  is a new transaction: §11.10.7.2's bounded, self-reverting context is what makes it safe, and the new session
  therefore expires the context the dead link left, takes an arm of its own, and has the root and the NOC staged on
  it as if nothing had gone before — the staging is not replayed from the old session, because the device's answer
  to a certificate staged in a transaction it no longer holds is `NOCResponse{InvalidNOC}` carrying nothing but the
  code. A device that refuses *that* arm keeps going over the live link and reports its status rather than being
  answered with a certificate it cannot see. The rig checks the routes in `CommissionerEndToEndTest`; the
  transaction rule itself is the two-session case in `CommissioneeTest`.
- **A refused association is answered by a fresh scan, not by replaying the staging.** §11.9.6's failure-recording
  attributes describe the attempt that failed, and the device's own driver reverts the configuration it staged for
  it: this tree's Wi-Fi drivers clear the station provision on `OnConnectWiFiNetworkFailed`
  (`platform/ESP32/NetworkCommissioningDriver.cpp:662-669`) and restore the saved network on
  (`RevertConfiguration`, `platform/Linux/NetworkCommissioningWiFiDriver.cpp:170-186`). Re-sending credentials into
  that state would stage them a second time against a device that had already forgotten the first, so the run that is
  told to try again goes back to `ScanNetworks` — which is what the reference does with the same answer: it walks the
  completed stage back to the scan "to allow the app to try another network" (`AutoCommissioner.cpp:1013-1025`) and
  reaches `RemoveNetwork` as a leg *inside* that walk-back (`:664-683`, `kPrimaryOperationalNetworkFailed` to
  `kRemoveWiFiNetworkConfig`) rather than as the response to a refusal in its own right. The removal is still sent here
  — §5.5.1 wants a failed attempt to leave nothing behind — but as the walk-back's leg and not as its alternative:
  remove, re-scan, re-stage, reconnect, on the same session and under the same arm, once more. What this replaces is
  the replay of the staging without the scan, which is the case the reference's own TODO at `:1008-1013` apologises
  for.
- **Order inside the transaction.** `CSRRequest`, `AddTrustedRootCertificate` and `AddNOC` each require an
  armed fail-safe whose recorded fabric index equals the accessing index (`Status::FailsafeRequired`,
  `OperationalCredentialsCluster.cpp:472`, `:742`, and `FailSafeContext::MatchesFabricIndex` is plain equality,
  `FailSafeContext.h:93-97`). Over PASE both sides are the undefined index, whichever transport that session
  stands on, which is what makes the whole chain legal on either one; `AddNOC` is what rewrites that index to
  the new fabric (`FailSafeContext::SetAddNocCommandInvoked`, `FailSafeContext.h:52-56`), and that rewritten
  index is the one step 19 must arrive on.
- **The root and the NOC have to be staged in the same transaction, and "same transaction" is not "same session".**
  `AddNOC` asks the fail-safe context whether `AddTrustedRootCertificate` was invoked and, when that context has none,
  answers `NOCResponse{InvalidNOC}` carrying nothing but the code (`OperationalCredentialsCluster.cpp:483`) — a check
  that runs before a byte of the certificate is parsed, so it refuses the same way whatever the credential looks like.
  That state belongs to the *transaction*, and a device not yet commissioned holds exactly one fail-safe context, so
  the run stages the root and installs the NOC on the session whose transaction it wants them recorded inside: the
  commissioning session where the link can carry them, the session on the device's address where it cannot. This unit
  answered every variant the earlier design tried with the same `{0: 3}`, and the reason turned out to be the re-arm:
  arming a fresh window on the second session replaced the context the root had been staged inside, so by the time the
  certificate arrived the device was right that nothing had staged a root. Steps 14–16 therefore ride the single arm
  taken at step 7 wherever the measurement allows it, and where the run has to take a second arm it takes it *before*
  staging anything; where the link between them died the run asks the device what it still holds instead of assuming,
  which is what the breadcrumb read at step 6 and the `BusyWithOtherAdmin` handling are for (§11.9.8.3, `:740-746`).
- **`CommissioningComplete` is refused twice over, for different reasons.** `NoFailSafe` (3) when the context
  is gone — which means the window this run armed lapsed and the pending fabric was reverted with it — and
  `InvalidAuthentication` (2) when the session is not CASE or names a different fabric than the armed fail-safe
  belongs to (`GeneralCommissioningCluster.cpp:529-540`, behind the armed check at `:467-473`). They are
  different diagnoses with different fixes and the trail says which one it got.

`AddNOC` answers a `NOCResponse` in its own status space, not an interaction-model status, and each value names
the next action: `OK` 0 (with the new `FabricIndex`), `InvalidPublicKey` 1, `InvalidNodeOpId` 2, `InvalidNOC` 3
(chain rejected by the device — the shape of what we minted), `MissingCsr` 4 (no pending key: step 15 did not
land), `TableFull` 5 (no slot, in spite of the pre-read), `InvalidAdminSubject` 6, `FabricConflict` 9 (this
fabric id already exists on the device), `LabelConflict` 0x0A, `InvalidFabricIndex` 0x0B
(`NodeOperationalCertStatusEnum`, `operational-credentials-cluster.xml`). A refusal here is not fatal to the
user's network: the fabric is *pending* until the commit, and fail-safe expiry reverts a pending fabric exactly
as it reverts a staged network (`OperationalCredentialsCluster.cpp:1139-1200`), so a failed step 16 leaves the
device where the run found it.

## The throwaway fabric

A fabric is a name, two keypairs, two certificates and an IPK. None of it is trusted beyond this run, and the
app keeps as little of it as the removal step needs.

- **Identity.** A fresh random `FabricId` that satisfies `IsValidFabricId`, a fresh `NodeId` for the device that
  satisfies `IsOperationalNodeId`, and a separate node id for the app's own administrator node, which is also
  the `CaseAdminSubject` handed to the device. The fabric's `VendorId` — `AddNOC`'s `AdminVendorId` — must be a
  vendor id that is valid operationally: `IsVendorIdValidOperationally` rejects `0x0000` and anything above
  `0xFFF4` (`CHIPVendorIdentifiers.hpp:60-68`). This value is not decorative: the commissioning window this
  fabric opens announces *it* as the vendor (`OpenEnhancedCommissioningWindow(…, fabricInfo->VendorId())`,
  `AdministratorCommissioningLogic.cpp:71-74`), so it belongs in the hand-off record.
- **No ICAC.** `ICACValue` is optional and `FabricTable::VerifyCredentials` loads it only when it is present
  (`FabricTable.cpp:412-428`), so the app mints a root and a leaf and sends no intermediate. Whether any
  firmware in the field demands the three-cert chain is a bench question (`M11`), and the fallback is one
  further certificate, not a redesign.
- **Certificate shape**, because the device checks it: every certificate ECDSA-P256-SHA256; the RCAC and any
  ICAC must be `isCA` with a `KeyUsage` containing `keyCertSign`; the NOC must carry a `KeyUsage` containing
  `digitalSignature` and an `ExtendedKeyUsage` containing `serverAuth`; unknown *critical* extensions are
  rejected. The mint copies the SDK's own extension sets rather than guessing at them
  (`GenerateChipX509Cert.cpp:206-220`: BasicConstraints, KeyUsage, and for a leaf only the two TLS key purposes;
  SKID and AKID on everything, the curve named explicitly inside the subject public key). That rule was written down
  before the mint followed it, and the gap is what the bench spent four runs against: a leaf naming no extended key
  usage fails the purpose the install context requires (`FabricTable.cpp:345`, `CHIPCertificateSet.h:71`), and the error
  that failure raises - `CHIP_ERROR_CERT_USAGE_NOT_ALLOWED`, `CHIPCert.cpp:302-309` - has no row in
  `ConvertToNOCResponseStatus`, so it answers the same bare 3 with no `DebugText` whatever else the certificate holds.
  That is why every content variant this bench tried failed identically, and why the refusal looked like a property of
  the command rather than of one field: the root is exempt from the question (`ValidateChipRCAC` asks nothing about
  purposes), so the root command went on succeeding two frames before the refusal each time. The mint now writes both
  purposes in the order the SDK's generator writes them - client authentication first (`:213-218`) - because the order
  is part of the bytes a peer reads back from the installed certificate; `FabricInstallContractTest` pins the pair and
  its order, and the rig asks the two questions the install context asks, so the class of bug cannot hide on either
  side again. Matter identity goes
  in the **subject DN as RDN attribute types**, not in certificate extensions:
  `1.3.6.1.4.1.37244.1.1` node id, `.1.3` ICAC id, `.1.4` RCAC id, `.1.5` fabric id, `.1.6` CASE auth tag,
  `.1.7` VID-verification signer (`gen_asn1oid.py:136-149`, enforced by `ChipDN::GetCertType` /
  `GetCertFabricId`, `CHIPCert.cpp:609-741`), exactly one cert-type RDN per DN. A DN arrives on the wire as a list of
  context-tagged attributes whose tag number *is* that attribute's ASN.1 OID enum value - 17 node id, 20 RCAC id, 21
  fabric id, with bit `0x80` reserved for a PrintableString the reader must not re-type (`ChipDN::DecodeFromTLV`,
  `CHIPCert.cpp:773-812`) - and a 64-bit id travels as the number, not as digits. Digits belong to the DER a device
  rebuilds from that number before it believes a signature, and there the width is fixed by the attribute type and
  not by the value: sixteen for the 64-bit ids, eight for the CASE auth tag, four for vendor and product ids
  (`ChipDN::EncodeToASN1`, `CHIPCert.cpp:852-881`; widths `kChip64bitAttrUTF8Length`/`kChip32bitAttrUTF8Length` at
  `CHIPCert.h:51-52`; classification `IsChip64bitDNAttr`/`IsChip32bitDNAttr` at `:735-749`; and
  `Encoding::Uint64ToHex` writing all eight bytes of the value every time, `BytesToHex.cpp:142-147`). Padding is
  therefore not a place a mint can buy bytes. It is a second encoding of the same identity, and getting it wrong is a
  certificate whose signature covers bytes nothing recomputes - which is what this app was sending up to the run of
  21:36 on 2026-11-06: that mint wrote `7161A4` where the rebuild writes `00000000007161A4`, and `AddNOC` answered
  `NOCResponse{StatusCode = 3}` with no `DebugText` (`SendNOCResponse` passes an empty one on that path, `:591`) -
  the widest-reaching refusal this command has, because `ConvertToNOCResponseStatus` routes every failure of chain
  validation through the same number (`:509`, `:529`, `:554`). An attribute is written twice in a self-signed root and
  again as the leaf's issuer, so the correction costs two bytes per short identifier per occurrence and buys back the
  disagreement; `FabricInstallContractTest` holds a minted chain to its own rebuild byte for byte, which is a check the
  rig structurally cannot make - it verifies a chain with the codec that minted it. Reading stays width-agnostic:
  shipping certificates do carry the short form, and a reader that refuses a peer's shorter encoding is this client's
  bug. The bench switch's own DAC naming its vendor `109B` and its product `1011` is that canonical width for a 16-bit
  attribute, not evidence against padding. **What that run left open has since been answered, and not in the direction
  this section guessed:** the following installs padded both names, and the unit went on installing the root and
  refusing the NOC with the same 3. It therefore neither rebuilds a root's DER the way `ValidateChipRCAC` ends
  (`CHIPCert.cpp:1142`) nor measures identifiers the way the reference does; the refusal was about the one field every
  attempt had in common - the leaf's absent extended key usage, above. Padding remains a requirement of the mint because
  the reference rebuilds it and `FabricInstallContractTest` holds the mint to that rebuild, not because this unit asked
  for it: a device that installs an unpadded root is evidence about that firmware, not about the format. The fabric id
  rides in the
  **root's** subject - `FabricTable.cpp:454` reads the id a new fabric will be stored under out of the root certificate
  - and in the NOC's as well, where `GetCertType` refuses a node certificate without it; a root that omits it is a
  certificate that reader does not classify as a fabric at all, which is the shape this app used to mint (see the size
  row below).
- **Certificate size: the received bytes are bounded at 400, and that is the gate.** The header carries two limits,
  both cited to the specification's certificate chapter: `kMaxCHIPCertLength = 400` and `kMaxDERCertLength = 600`
  (`CHIPCert.h:56-57`). The cluster handlers compare the bytes they were handed against the **400** one -
  `AddTrustedRootCertificate`'s `RootCertificate` (`OperationalCredentialsCluster.cpp:758`) and `AddNOC`'s
  `NOCValue` and optional `ICACValue` (`:466`, `:637`) - and refuse `InvalidCommand` with no size named in the
  answer. That is measured, not inferred: a 440-byte root was refused at 20:54 on 2026-11-06 (`TEST-DEVICE.md`) and
  the length check sits *before* the certificate validator (`:769`), so while the mint is over the bound nothing
  else about the certificate has been looked at. Two arguments that used to point the other way were both about the
  wrong direction: this unit's own chain carries a 469-byte authority certificate and a 486-byte device
  certificate, which is what it *sends*, and the SDK commissions with 416-to-561-byte certificate *files*, which
  are DER and are not what the constant bounds. What the constant bounds is the form the device *stores*, and the
  check is applied to whichever form the field arrives in — which is the way out, and the one this app takes: **the
  credentials it installs are written in the Matter TLV certificate form** (`credentials/MatterTlvCertificate.kt`),
  the other form these fields allow. It is the form the 400 was sized for, and the difference is structural rather
  than tuning: no `SEQUENCE` or `BIT STRING` wrappers, epoch-seconds validity instead of `UTCTime`, a raw 64-byte
  signature instead of a DER `SEQUENCE` of two integers, and the distinguished names as the Matter attribute tags the
  SDK's own converter writes (`src/credentials/CHIPCertFromX509.cpp`) rather than as OIDs. Same key, same
  identity, same issuer — and
  a certificate the device can verify from the bytes it was handed: the signature is not over the DER at all but over
  the `TBSCertificate` the device's converter rebuilds from the TLV
  (`src/credentials/CHIPCertToX509.cpp:590-638,674-688`), which
  `MatterTlvCertificate.toBeSignedDer` reproduces byte for byte — `CommissioneeTest` pins that against the reference
  SDK's own converter output, both for a root and for a leaf. The alternative was to shave the DER mint under the bound
  by dropping DN attributes and signature padding: that answers a *size* question with a shape deviation, and a root
  carrying the two DN attributes Matter wants still lands in the 405-to-420 range. What this app now hands the device
  is pinned by size in `CommissionerEndToEndTest`, which asserts the bound rather than a number; the 21:36 run put 247
  bytes of root and 242 of NOC on the wire, inside the 400 with a third of that budget spare - and unchanged by the
  width correction above, since a TLV carries an identifier and not its digits.
  The operational handshake keeps its own form: `securechannel/Case.kt` presents the administrator's leaf in DER in
  `Sigma3`'s NOC field, which is legal for the same reason — certificates are decoded in whichever form they arrive —
  and is what this unit has been measured taking, since the fabric-label write and the commit both rode a CASE session.
- **The other half of the smaller first exchange is the device's, not ours.** The bench also measures PASE latency with
  the certificates compressed (`cpa=sa`, `cpsa=s` in the commissionable beacon: 179 ms and 228 bytes for the exchange,
  against 238 ms and 355 bytes uncompressed, at a 230 ms budget). Compression there is chosen and performed by the
  *device*; the commissioner only has to read the beacon field and decompress what `Sigma2` hands back. Nothing on this
  bench advertises it today, and the October unit is 1.2-era firmware, so the app sends the TLV form — which is what
  *its* half of the handshake can do to shrink — and does not implement the device's half. A unit that advertises
  `cpsa=s` is the trigger to revisit this.
- **Validity, and the clock problem it removes.** The device does not evaluate validity at install time: the
  validation context the fabric table builds carries no effective time, so a device accepts whatever certificate it
  accepts — the comment in `FabricTable.cpp:325-341` says installed certificates "should be valid at the time
  of installation by definition", and a wrong one shows up later as a failed CASE session behind the fail-safe.
  The newest `NotBefore` in the chain becomes the device's pending *Last Known Good Time*, committed at
  `CommissioningComplete`. So this app issues `NotBefore` at 2010-01-01 and `NotAfter` at 9999-12-31 — a real date
  years in the past and a ceiling that never arrives. The X.509 form carries the window as written; the TLV form
  cannot carry the ceiling at all, because its validity fields are 32-bit seconds from the **Matter certificate
  epoch** (2000-01-01T00:00:00Z, `MatterCertificates.MATTER_EPOCH_SECONDS`, not the Unix one: `CHIPCert.cpp:1041-1056`)
  and a year 9999 overflows them — so the encoder maps 9999-12-31 to the form's own "no well-defined date" value (0,
  the `kNullCertTime` the SDK writes and reads: `CHIPCert.h:191`) and a reader maps that back to the ceiling. A device
  with no working clock cannot reject its own fabric, and a fabric deleted minutes later has no use for an expiry date.
  A minted-at-the-moment window instead re-mints on every retry and expires on a device switched off for years, and a
  TLV `NotBefore` of exactly 0 would be read as the epoch while the device's own clock treats 0 as *unset*
  (`MatterCertificates.VALID_FROM_EPOCH_SECONDS`). The two epochs never coincide for a certificate this app mints:
  every minted certificate carries the sentinel on the other side, as the production attestation certificates on this
  bench do. A device with no time source is already the normal condition of this bench
  (§"Interoperability notes", the NTP and clock rows).
- **IPK.** 16 random bytes, carried in `AddNOC` and installed on the device as group keyset 0 keyed under the
  compressed fabric id (`OperationalCredentialsCluster.cpp:517-529`). The compressed fabric id is derivable, not
  stored: `HKDF-SHA256(ikm = the root public key with its uncompressed-point prefix dropped, salt = FabricId
  big-endian, info = "CompressedFabric", 8 bytes out)` (`GenerateCompressedFabricId`,
  `CHIPCryptoPAL.cpp:796-834`) — which is also the name this fabric will appear under in operational DNS-SD.
- **What is kept, and what is thrown away.** The root's private key has no further use once `AddNOC` succeeded —
  nothing re-signs — so it is the one piece that can be dropped immediately. Stage C needs the rest: the RCAC
  and the app's own administrator NOC, that NOC's private key, `FabricId`, both node ids, `VendorId`, the IPK,
  the device's address, and the fabric index the device named in `NOCResponse`. That set is what makes
  "remove the temporary fabric" possible after a reboot or a week of the device being off, and it is what the
  app's absence turns into an orphaned fabric if it is lost. It is one serialized blob per fabric — the same
  bytes §"State of the design" describes — in app-private storage, in the same preference-file scheme as the
  stored Wi-Fi credentials and with the same lifetime: *Clear storage* takes it, and with it the only way to
  clean up politely. A keystore-wrapped key would only add at-rest encryption the app cannot refuse at read
  time without a prompt, so it is an upgrade, not a requirement; the list summary the screen shows is parsed
  out of the blob rather than stored beside it, so an unreadable record still arrives as a row instead of
  vanishing, and deleting one that still names a device-side index asks first, because that is the case where
  forgetting and abandoning are different things.
- **Labelling.** Immediately after the commit, `UpdateFabricLabel{Label}` gives the fabric a name under the
  32-byte cap — the cluster's own field for exactly this, and the difference between a foreign administrator and
  a labelled temporary one in whatever UI the user's real ecosystem shows.
- **The administrator's node id.** The device grants `administer` through the ACL entry created at `AddNOC` for
  the `CaseAdminSubject` (`OperationalCredentialsCluster.cpp:551-554`), so Stage B and Stage C only work if the
  app's CASE session identifies itself with the *same node id it passed as `CaseAdminSubject`*. Any other
  source node id and the window command is refused for privilege.

## Stage B — opening the window, and what the hand-off record carries

The second commissioner cannot simply arrive: once committed, the device announces `CM=0` and no longer answers
a `PBKDFParamRequest` (§"Interoperability notes"), so an administrator has to open a window for it. That is the
whole point of Stage A. Mode is chosen from what the device itself publishes — its `AcceptedCommandList` for
0x3C and the cluster's `FeatureMap` — and read *before* anything is staged, because the answer decides whether
committing first is even a viable plan:

| Device publishes | Hand-off mode | What the second commissioner is given |
| --- | --- | --- |
| command 0x00 `OpenCommissioningWindow` | **enhanced**: the app chooses a fresh passcode for the window, computes its verifier, and writes the window | a *new* pairing code (that passcode + the window's discriminator) and the device's address |
| command 0x01 `OpenBasicCommissioningWindow`, `FeatureMap` bit 0 (`BC`) | **basic**: the device opens the window itself, on its factory discriminator and its original passcode-derived verifier | the passcode from the label, and the device's address |
| neither, or no 0x3C at all | no window can be opened after a commit, so do not commit: run in the old **stage-and-hold** mode and say why | the passcode, the discriminator, and the printed fail-safe deadline |

The bench unit is in the first row: its `AcceptedCommandList` for 0x3C is `{0x00, 0x02}` — enhanced open and
revoke, no basic method (`TEST-DEVICE.md:103`). Both live rows end the same way, and that is the property that
makes this hand-off interoperable rather than proprietary: **what leaves the phone is a passcode**. The verifier
is consumed by the device and never travels.

The basic row can be unreachable on a device that implements it: this SDK's server encodes `FeatureMap` as
`Feature{ 0 }` unless the application registers the bit (`AdministratorCommissioningCluster.cpp:53-54`), so firmware
built to that default answers "no basic window" from its own attribute even while accepting command 0x01. Deriving the
mode from the command list alone would call that device basic-capable and then watch the invoke fail; requiring the
bit as well sends it to the third row instead, which costs a second commissioner's manual entry rather than a refusal.

**Enhanced open — the Enhanced Commissioning Method, in the shape every shipping commissioner already speaks.**
The app generates a random commissioning passcode, drawn against §5.1.7.1's exclusions rather than merely filtered
by them, and takes PBKDF parameters inside the device's bounds — preferably the `iterations` and `salt` this
very device announced in its own `PBKDFParamResponse` earlier in the run, so the window's work factor is the one
the firmware asked for — computes the 97-byte `w0 ‖ L` verifier the app already knows how to build
(`Spake2p.verifier`), and sends `OpenCommissioningWindow{0: CommissioningTimeout, 1: PAKEPasscodeVerifier,
2: Discriminator, 3: Iterations, 4: Salt}`. Each refusal is named, not lumped: `PAKEParameterError` (0x03) for a
session with no fabric behind it, a verifier that will not deserialise, or out-of-range parameters; `Busy` (0x02)
when a window is already open **or** a fail-safe is armed or busy; `InvalidCommand` for the timeout and
discriminator bounds (`AdministratorCommissioningLogic.cpp:33-76`, which enforces iterations 1000…100000, salt
16…32, verifier 97, discriminator ≤ 0xFFF, timeout inside the device's own announcement limits). **A `Success` is not a
window, so the run stops believing at the read-back rather than at the command status**: it reads `WindowStatus` back
from the device — with the fabric index and vendor that go with a window, which the record then quotes — and on a
refusal it rebuilds the verifier once at the floor of those bounds, 1000 iterations over a fresh 16-byte salt, and
invokes again. A refusal has two shapes, and the bench unit has used both inside forty-one minutes on 2026-11-09: at
22:33 a `WindowStatus` of `0`, with TXT `CM=0` agreeing from the other side, and at 23:14 no `WindowStatus` value at
all beside an `AdminFabricIndex` of `0` — the same decline one attribute lower, because that one is defined as *which*
fabric opened the window or none, and a device that answers it with "none" thirty milliseconds after this fabric asked
it for a window has refused rather than said nothing (§15's F-36 in `REVIEW-FINDINGS.md`, and §16's restatement of it).
A device that publishes *neither* attribute is still believed: both are optional, and firmware that keeps no window
state in them still opens windows. On the bench unit the announced-parameters offer came back declined in each of
those two shapes, and the floor offer the retry then sends stood in both: the read-back reported an enhanced window
open, opened by the fabric that asked for it and announcing the very vendor the record was built on, and the record it
produced was adopted by matter.js minutes later. The announced-parameters preference below is therefore tried first and
abandoned on the first decline, which on this firmware costs one command and not a lost run. A second refusal stops the
run at *Committed, nothing open* with the reopen control as the next action, which is the honest row: the fabric is
installed, the window is not, and a pairing code for a window that is not there costs the next commissioner its timeout
and buys it nothing. What the record quotes is always the parameters
of the window that stands, because that is what the next commissioner derives its verifier from.
The window's
discriminator is chosen by the app and must not collide with the device's factory value, because it is what the
second commissioner matches on. The timeout is bounded by the announcement rules: 3 minutes minimum and **15
minutes maximum once the device holds a fabric** — the 48-hour ceiling needs extended advertising *and* zero
fabrics (`CommissioningWindowManager.cpp:335-348`) — so committing the device is also what caps how long a
hand-off can stay open, and 900 s is both the ceiling and the sensible ask. All three commands are
`mustUseTimedInvoke`, so the timed window the client already opens is a precondition rather than an extra, and
`NeedsTimedInteraction` (0xC6) versus `TimedRequestMismatch` (0xC9) stay two different complaints with two
different fixes.

Why a passcode and not the verifier, when the command takes a verifier: because a commissioner derives `w0/w1`
from a passcode plus the PBKDF parameters the *device* sends in `PBKDFParamResponse`, and an open window makes the
device advertise exactly the parameters the verifier was built from (`CommissioningWindowManager.cpp:307-341`).
The PAKE therefore balances on a value nobody had to transmit. matter.js is the evidence for choosing this shape:
its `PaseClient` pairs on `setupPin` and nothing else, its public commissioning options take `passcode` or a
pairing code and never a verifier, its own `openEnhancedCommissioningWindow()` does precisely this generation —
random discriminator, random passcode, random salt, verifier computed locally — and returns a pairing code; and its
QR codec *rejects* any payload version other than 0, which retires the spec's verifier-carrying "enhanced setup
flow container" as a hand-off format for that stack (`PaseClient.ts`, `CommissioningClient.ts:415-503`,
`PairingCodeSchema.ts`, `docs/MIGRATION_CONTROLLER_018.md:282-292`, all matter.js `main` at the time of writing).
The same shape is what Google's own multi-admin flow does when it re-opens a window for a second commissioner, so
the record is a thing other commissioners already consume rather than a private format — and it retails as the
honest answer to "why is the verifier not the hand-off". (matter.js also has a *split* commissioning API,
`peers.pase()` + `peers.completeCommissioning()`, but it requires the same `FabricAuthority` on both halves, which
is another way of saying the same thing: what one commissioner can hand another is a window, never a session.)

**Basic open.** `OpenBasicCommissioningWindow{0: CommissioningTimeout}` only, with the same fabric, fail-safe and
window-open checks (`:78-101`); the device restores its factory discriminator (`RestoreDiscriminator`) and loads
the original verifier, iterations and salt from its own commissionable-data provider
(`CommissioningWindowManager.cpp:349-376`, `:307-341`). The hand-off is then the passcode the user already typed
into this app, and the discriminator the advertisement already carried — nothing new to copy, nothing new to
expire except the window itself.

**The fail-safe and the window, which two guards pull opposite ways.** Both window commands require a fail-safe-idle
device — nothing armed *and* nothing mid-expiry (`FailSafeContext.h:90`), refused `Busy` at
`AdministratorCommissioningLogic.cpp:53` and `:94` — while the credential commands that come first *require* a
transaction armed by the invoking fabric (`GeneralCommissioningCluster.cpp:419-436`, answered
`FAILSAFE_REQUIRED`/0xCA). One run meets both guards, in opposite directions, at different commands: it arms a
transaction to get its credentials in, and it has to be rid of that transaction to open the next commissioner's
window. This bench unit's trail is that shape — the credential steps went through with a transaction armed and the
enhanced open came back refused with the Busy family (`TEST-DEVICE.md`, the window-guard row), which is the released
rule, not the inverted one an earlier run on this unit was read as.

So the app follows the answer rather than a profile of the device. `FAILSAFE_REQUIRED` on an open — which firmware
from before that file does raise — gets a transaction armed on the **operational** session for the window's own
lifetime, because the same command over the passcode session would arm a fabric that no longer exists, and the open
is repeated once. The Busy family gets the opposite remedy: the transaction is expired (`ArmFailSafe` with zero
seconds, which overwrites the standing context's fabric index — `FailSafeContext.cpp:124` — and ends it at once, the
idiom the run already uses on its own way out), the run waits for the device's expiry callback to clear the *busy*
half of `IsFailSafeFullyDisarmed()`, `RevokeCommissioning` closes any window that transaction had opened, and the
open is repeated once. A `kWindowNotOpen` answer to that revoke is not a refusal of the attempt, because the command
revokes a window and a device in this state has none to revoke (`AdministratorCommissioningLogic.cpp:109-114`); a
Busy answer to the expiry is the same news twice, since mid-expiry is the state being waited for. The interaction
model's `BUSY` (0x9C), the cluster codes `kBusy` (2) and `kBusyWithOtherAdmin` (4), and 0xC8 are all one remedy's
trigger: that last byte is `PATHS_EXHAUSTED` in the reference, which raises it only from read and subscribe paths
(`InteractionModelEngine.cpp:874`, `:1493`, `:1658`, `:1739`) and `BUSY_WITH_OTHER_ADMIN` in the older status table
firmware of this generation answers a *command* with, and no status code says which of the two is meant.

Two bounds on the remedy. It runs only for a run that **committed**: where `CommissioningComplete` was refused, the
transaction the device is holding is the one that run armed to hold its staged network, and expiring it takes that
network back with it (§11.9.8.3) — so such a run keeps its fabric pending and says why rather than buying a window
at the price of the credentials it just stored. And the armed case costs a deadline, said in the trail rather than
hidden: on firmware where the window stands only while a transaction is armed, that timer's expiry closes the window
it bought and reverts what was staged inside it (§11.9.8.3), so the arm asks for the window's own 900 s instead of
the run's original 180 s, which keeps those deadlines one line rather than two.

**Both modes.** A successful open is announced, and it is not announced over Bluetooth: the enhanced path turns
BLE off — "Once a device is operational, it shall be commissioned into subsequent fabrics using the operational
network only" (`CommissioningWindowManager.cpp:390-399`) — and the basic path from this cluster publishes DNS-SD
only (`:378-388`). A hand-off that expects the second commissioner to *discover* the device is therefore betting
on multicast crossing the router in front of the network the device joined, which this bench has measured not
happening (§"Interoperability notes", the announcement and reflection rows). So the record carries an **address**
as its primary field and the server is pointed at that address instead of at a browse — which is also the
supported path on the far side: with a known address matter.js skips discovery and every mDNS step, and its
step-18 CASE reconnect keeps using that same address (`REVIEW-FINDINGS.md:451-456`, `:471-476`).

**The open is read back, because a status is not a window.** `OpenCommissioningWindow` answering `OK` says the command
was understood; the cluster publishes whether a window is standing, and the run reads those attributes before it goes
on to hand anybody a pairing code: `WindowStatus` (0x3C/0x0000), `AdminFabricIndex` (0x0002) and `AdminVendorId`
(0x0001), each read independently and each optional, printed as `ProvisionEvent.WindowVerified`. Three answers come
back from those three reads and they are not one thing: a `WindowStatus` of `0` refuses the accepted command; no
status at all beside an `AdminFabricIndex` of `0` refuses it the same way, because that attribute is *which* fabric
opened a window or none and answering "none" thirty milliseconds after this fabric asked for one is a refusal rather
than a silence; and no answer to either question is believed, because both are optional and firmware that keeps no
window state in them still opens windows. The vendor id is the other field worth asking for: the pairing code in the
record is built on *this app's* fabric `VendorId` while the device publishes whatever it wrote into the window, and
when the two disagree the trail says so in so many words, because the failure that follows is not a window failure —
a commissioner that scans the record's code against a window announcing another vendor fails the signature and reports
a passcode problem. The read-back gates the announcement rather than annotating it: the open's status entitles the run
to announce nothing on its own, and either refusal shape stops the code and rebuilds the offer at the floor instead
(`HandoffStage.readWindowBack`, `WindowReadBack`).

**What the record is, exactly.** It is a pairing code first and a JSON object second. The pairing code is the
standard version-0 setup payload — the base38 QR text and its 11/21-digit manual code — carrying the *window's*
passcode and discriminator with the throwaway fabric's `VendorId` and the device's `ProductId`, because that is
the form every commissioner accepts and the form this app already parses: `setup/SetupPayload.kt` reads it and
`setup/SetupPayloadWriter.kt` writes it, base38 and Verhoeff digit included, and the pair round-trips in test. The JSON,
printed in full on the finish screen, copied as one blob and optionally POSTed to the server, carries those facts
under names the far side can ignore: `address`,
`port`, `passcode`, `discriminator`, the `vendorId`/`productId` the window announced, and `windowExpiresAtEpochSeconds` as a
wall-clock deadline — the clock runs on the device, so the deadline belongs to the user and not to this app.
Alongside them, for diagnosis and for this app's own recovery rather than for anyone's commissioning call, sit the
PBKDF parameters as sent, the `qrCode` and `manualCode` strings, `fabricIndex` — what Stage C will remove — and the
`supportedFabrics`/`commissionedFabrics` read over the session the window travels on - after the commit, from the
device, about the table this run itself changed - together with the device's `ClusterRevision` for 0x3E, so a later
failure can be read against the table that device actually publishes. The step-6 read of the same attributes decided
this run's *shape*; quoting it in the record would date the record to before the fabric it is writing about. The
verifier is deliberately *not* in the
record: the device holds it, the far side never asks for it, and every field in a blob users are told to copy is a
field they may paste somewhere.

**On the server, that record is one call.** Over the WebSocket API the shape matterjs-server already has is
`commission_on_network {setup_pin_code, filter_type: 2, filter: <discriminator>, ip_addr}` — or
`commission_with_code {code, network_only: true}` with the QR text itself — and programmatically the same thing is
`peers.forDescriptor({addresses: [{type: "udp", ip, port}]}).commission({passcode, discriminator, …})`. The WS
server hardcodes port 5540 and discards an `fe80` address, so a record naming a non-default port or a link-local
address is a hand-off that fails on the server with everything on the phone correct
(`WebSocketControllerHandler`, `docs/websockets_api.md`).

**What the second commissioner's failure costs the user: nothing.** Its own fail-safe lapses over a transaction
that staged no network at all — matter.js skips the network steps when the channel is not BLE
(`REVIEW-FINDINGS.md:466` S-1) — and reverting nothing is a no-op, with the honest caveat that this unit has been
seen to leave the network at a transaction's expiry even when associated (`TEST-DEVICE.md:96`, `:113`, `M4`),
which is why the window is 15 minutes of *user time* rather than a standing state: the window lapses, the network
stays committed, and Stage B is a command to re-run rather than a re-commissioning. Three gates belong to the
server and not to this app, and the finish screen should name them in the server's own words when it reports them:

- attestation, where matter.js's `onAttestationFailure` option (which replaced `bypassAttestationVerifier`) is
  consulted only for *collectible* findings and a DAC that is not chained to a production PAA fails outright: the
  practical remedies are its documented `--enable-test-net-dcl`, `--dcl-offline` and `--certificates-dir` flags, and
  they are the server's configuration, not this app's (`REVIEW-FINDINGS.md:484` G5, restated for the current
  validator);
- any non-`OK` `ArmFailSafe` answer, which matter.js turns into a fatal `CommissioningError` with no
  `BusyWithOtherAdmin` case (`REVIEW-FINDINGS.md:467` S-2) — and a device that still holds this app's *old*
  transaction would answer exactly that, which is the reason Stage B runs only after a commit that disarms it;
- and reachability, which is Stage A's address read having worked.

**Revoking a hand-off.** `RevokeCommissioning` (0x3C/0x02) closes a window the user no longer wants open, and
after Stage A it does nothing else: on SDK firmware the command first expires a fail-safe held by an open PASE
session (`AdministratorCommissioningLogic.cpp:103-124`), and Stage A leaves no PASE session behind. A device
whose window was already closed answers `WindowNotOpen` (0x04), which is a report and not a failure.

## Stage C — removing the throwaway fabric

Removal is gated on the second fabric existing, not on the user having walked away from a screen:

1. The server reports `CommissioningComplete` success, and
2. the device agrees, read from its own attribute: `CommissionedFabrics` (0x3E/0x0003) over the throwaway
   fabric's CASE session, greater than 1. `Fabrics` (0x3E/0x0001) is fabric-scoped and will always show only
   this fabric, so the *count* is the observable; a unicast DNS-SD query for `_matter._tcp` at the device
   is the second opinion, and its answer should contain a compressed
   fabric id that is not ours.

Then `RemoveFabric{0: FabricIndex}` (0x3E/0x0A) — `administer` privilege on the invoking fabric, the target
named as an argument rather than taken from the session, no fail-safe precondition at all
(`OperationalCredentialsCluster.cpp:842-899`). Removing one's own fabric expires every session that resolves to it
(`SessionManager::ExpireAllSessionsForFabric`, `SessionManager.cpp:608`); when the fabric being removed is the one the
command arrived on, the reference deliberately spares that one session for long enough to answer
("Save our session so it does not actually go away", `ExchangeContext.cpp:654-672`), and whether it outlives the
answer is the firmware's business rather than the session machinery's. On this bench the socket dies immediately after
a successful `RemoveFabric`, which is the expected shape of success and not a dropped link. If the device answers
`InvalidCommand` because it predates the command, that is recorded and the fabric is left in place with an
instruction for removing it later.

**Then one question, asked after the fact.** A fabric leaving is an event, and the run asks the device for it: a
single read of `Leave` (0x28/0x0002) on the session the removal travelled on, with a budget sized for a question asked
only to find out what a device remembers (`MrpConfig.Observation`, since the fail-safe that would have paid for
patience is gone by then). Asking after the removal is the only ordering that means something: before it, the event
does not exist yet, and after it, whatever answers belongs to a session that outlived its own fabric rather than to a
fabric that still has one. Three things the read taught, none of them what the earlier note in this file assumed. A
report on the wire carries **no fabric index at all**: the field `EventManagement` writes into the stored buffer is an
internal marker used for filtering that buffer and, in the reference's own words, "would not go on the wire"
(`EventManagement.cpp:323-326`), so the fabric an event rode is a property of the reading session's scope and not of
the report — which is why the read is issued unfiltered and the payload, whose one field *is* the fabric that left, is
what the trail quotes. Second, a removed fabric's events are not deleted: removal rewrites their fabric marker to
undefined, which makes them fabric-agnostic and readable by whichever session still has a fabric to be shown them with
(`EventManagement.cpp:700-733`); the fabric that left is the one left with nothing to authorise a read *with*, which
is the asymmetry a bench note gets backwards. And third, the answer's shape is the finding, so each of the four gets
its own sentence: the socket died before the reply (the common case, and a success); the device logged `Leave` for
fabric *n*, event number *m*, which is the device's own statement of what it dropped rather than this run's
recollection of the index it used; the device refused the read with a status, so it keeps no event store this session
may read; or it answered with nothing, which is a device behaving as specified rather than one that forgot
(`FabricBatchRemoval.reportFabricLeaveEvent`).

**If the second commissioner never comes** the fabric stays, and that is a supported state rather than a leak:
the device is commissioned, on the user's network, controlled by whoever holds the throwaway fabric's keys —
this app. The UI keeps three actions on that state: *open the window again* (no Bluetooth, no button press),
*remove the temporary fabric* (the device goes back to uncommissioned, which is the honest meaning of "undo this
run"), and *forget this device* (drop the keys here and leave the fabric, which is what an orphan actually is).
Removal is a batch rather than a gesture at one row: it works over every fabric record this phone keeps, at every
address those records name, and a record goes on any answer that ended this phone's claim — removed, already gone,
or deliberately abandoned — while a device that was merely unreachable this minute keeps its record for the next
one. Where every fabric the device reports belongs to this phone the press is asked again first, because that
removal uncommissions the device rather than handing it on. A device answers `RemoveFabric` and then drops the
session it answered on, so the follow-up count read is asked only of a session that removal left standing: where the
batch took the fabric that session was opened as — the ordinary way a last removal answers — the screen states the
count the device gave beforehand minus the removals this call confirmed, and where the session survived (a refusal)
the read is worth its round trip and its answer is what is stated. Taking the read regardless was measured at 28 s
between the `RemoveFabric` answer and the trace line, one full interactive timeout ending in the absence the card then
had to explain away as *nothing counted after*. If the
device has factory-reset itself or been reset meanwhile, the keys no longer describe it and `RemoveFabric` will
answer `InvalidFabricIndex`; the run then says the fabric is gone and clears the record.

## What a run that stops part-way leaves

| Where it stopped | Device state | What the user does |
| --- | --- | --- |
| discovery, transport, PASE, or the device table | nothing was changed, unless a previous run left something behind — which is what the `Breadcrumb` read at step 6 says before this run writes anything of its own | fix the cause and retry; no press is consumed by a device that was never reached |
| the `ArmFailSafe` was refused | the run warns and continues — its own trail line says "commands that need an open commissioning transaction may be refused" — so the regulatory configuration and the staged credentials land with **no transaction open**: nothing will revert them, and the run then dies at the first fabric command, which §11.9.7 answers `FAILSAFE_REQUIRED` (`OperationalCredentialsCluster.cpp:341`, `:472`, `:640`, `:760`). Where the measurement put the install before the scan, that death comes before the scan; where the run went on to take a second passcode session after the join, that session armed afresh and the death is deferred to the commit, which answers `NoFailSafe` | press required, and a give-up that has nothing to expire — the staged credentials and the regulatory configuration stay until a later transaction reverts them or the device is reset |
| a network association refused (`NETWORK_NOT_FOUND`, `CONNECTION_FAILED`, `INVALID_CONSTANT`; `BUSY` after one retry) | the attempt's staged credentials were revoked by the device as it failed — and the run removes what it staged before walking back, as §5.5.1 asks — the regulatory configuration stays, and **the run's transaction is still armed** | nothing: the run goes back to `ScanNetworks` and tries another network on the same session and under the same arm, once more; the run reports a failure only when that attempt or the armed window runs out |
| the install (`AddNOC`, or the commit with the fabric installed: `TableFull`, `InvalidNOC`, `MissingCsr`; a `CommissioningComplete` refused for access) | fabric pending; the fail-safe's expiry reverts it and deletes the half-built fabric, and a device that answers the commit `NoFailSafe` has already done exactly that | fix the cause (free a slot, correct the minted chain) and retry from step 1 — press required, nothing persists |
| after the commit, before the window opened | committed, operational, throwaway fabric installed, nothing open | **no press, no Bluetooth**: re-open the window from the finish screen |
| after the window opened, before the second fabric | committed and reachable; a window that will lapse on its own clock | wait, or re-open it; nothing decays except the window |
| after the second fabric, before removal | two fabrics; the device works | remove the fabric from the finish screen |
| app storage cleared after the commit | orphaned fabric | factory-reset the device, or re-import the exported record if the user saved one |

The row that changes the product is the middle one. This README's requirements used to open with the cost of a
button press consumed by every failed run; after the commit, retries are a network conversation, which is also
why the run reads and persists the device's address before it commits anything.

## What the protocol stack grew

Named against the tree as it stands now, so the list is auditable rather than aspirational. Everything here is
in `protocol/src/main` and runs on a plain JVM: no Android types below the UI, and no new dependency.

- **Certificates, written as well as read.** `credentials/MatterCertificate.kt` mints and parses the X.509/DER
  forms this protocol needs — a self-signed root carrying a fabric id in its subject, and a leaf with the node id
  and `KeyUsage`/`ExtendedKeyUsage` the device checks — and verifies a certificate against a claimed issuer. It
  keeps both public-key forms distinct on purpose: the 65-byte uncompressed point a certificate carries, and the
  64 raw coordinates the compressed-fabric KDF takes (§"State of the design"). Signing and verification are BC's
  lightweight `ECDSASigner`/`ECDSAVerifier`, so the dependency stays `bcprov-jdk18on` with no bcpkix and no JCE
  provider, which is what `app/proguard-rules.pro` and the R8 configuration in this file already assume. Reading a
  device's own artefacts is its own code: PKCS#10 for `NOCSRElements` (`commission/CertificationRequest.kt`) and
  the certification declaration's CBOR, with its optional CMS envelope decoded but not verified
  (`commission/CertificationDeclaration.kt`). What leaves the phone is a second encoding of the same certificates:
  `credentials/MatterTlvCertificate.kt` writes the Matter TLV certificate form and reads it back, and the commands
  that carry credentials send that rather than the DER the fabric record stores, because 400 is what the receiving
  handlers measure *received bytes* against in whichever form they arrive and the TLV form is inside that bound by
  construction rather than by trimming (§"State of the design", the size row).
- **A second session and a second transport.** `securechannel/Case.kt` performs Sigma1/2/3 over the existing
  `EcDomain`, HKDF and AES-CCM*, with resumption, and `msg/MatterMessage.kt` carries the resulting `SecureSession`
  and a `MessageCounterSync` window rather than a counter that only rises. `transport/UdpMatterLink.kt` is the
  second `MatterLink`: one datagram per message, an ephemeral local port — a Matter device answers the source
  address of the request, so the well-known port is the peer's business and asking Android for it would mean a
  bind the platform may refuse twice — replies matched by address and not by port, and datagrams from any other
  address dropped rather than returned, because on the bench segment the device's own bridge answers some queries
  from its address (`TEST-DEVICE.md`). There is still one session slot per exchange, and that is now a decision
  rather than a limitation: this commissioning flow holds one operational session at a time and closes it before
  it opens another, so a session table with per-session MRP state would be state this app has to keep consistent
  for no benefit. It becomes necessary the first time the app listens for an *incoming* exchange on a fabric it
  holds, which is what a thread border router would have to do and this provisioner never does.
- **Payload sizes.** A certificate chain arrives in one response several times larger than anything the BLE path
  moved (`CertificateChainResponse`, `AttestationElements` and `NOCSRElements` in the 900-byte range),
  `InvokeResponse` is parsed entry by entry so a command's answer and its status arrive in one frame, and the UDP
  link refuses a message over its own ceiling with the size named instead of truncating it. Matter-level block
  messages remain absent: the Bluetooth leg is segmented by BTP and the UDP leg fits a datagram, which is the
  honest reason no reassembly layer exists.
- **A link that reports its own ceiling, because a route is chosen by size.** The install route needs one number from
  the transport — how large a payload one of this link's own messages can carry — and Bluetooth will not volunteer it.
  BTP states its segment payload in the capability response (`BtpEngine.mtu`, published as the link's
  `fragmentPayload`), and the device sizes that number by the ATT MTU in force when it reads the request, so the MTU
  exchange has to come first: §4.17.4.3 puts it ahead of the capability request rather than beside it, and
  `A/ble/GattBtpLink.kt` issues `requestMtu(512)` there, waits for `onMtuChanged`, and falls back to the mandatory
  23-octet ATT_MTU when the platform refuses or never answers. Android is free to ignore a request for 512; the
  fallback and the observed value are both conservative, which is the property the run needs, because the number is
  compared against the larger of the two certificates it would have to put on that link (§"Stage A — committing, on
  the session the run already holds"). It is a measurement of the link in front of the run, not a constant in the run.
- **A frame that will not open is a frame that did not arrive.** The record layer's rejections - header too
  short, sealed under an unknown session, no MIC, MIC that does not verify, counter already spent - are discards
  with a line in the trail, not failures of the run (`msg/MatterMessage.kt`, `RecordLayerDiscard`), because the
  peer retransmits whatever nothing acknowledged and a copy arriving after the first copy was delivered must not
  undo the answer it follows. Bluetooth never showed this: its link layer retransmits below the session, so the
  duplicate never reaches the record layer at all. UDP produced exactly one such frame, four milliseconds after
  the answer it duplicated had been consumed, and the run died of it while the trail blamed a pending fabric
  (`TEST-DEVICE.md`). Only a timeout ends a wait.
- **The peer's identity moves during the session, and the nonce carries it.** The CCM nonce is security flags,
  message counter and the *sender's* node id (`CryptoContext::BuildNonce`; a sender seals with its own,
  `GetLocalScopedNodeId()` at `SessionManager.cpp:352`), so the receiver reads that field from the header each
  frame arrives with - which is how the reference implementation decodes it, `packetHeader.GetSourceNodeId()` -
  rather than from the identity the handshake left behind. Commissioning is exactly when that bites: a device
  with no fabric names no node, and from the answer that accepts its first `AddNOC` every frame names the node id
  the certificate gave it. Measured on the bench on 2026-11-06, where the fabric installed over the moved session
  and the next six frames failed the MIC in a row, certificate-sized - a session that keeps the pre-`AddNOC`
  value is indistinguishable from a device that stopped speaking Matter. Pinned by `MessageLayerTest`, and the
  rig's device adopts the identity from the certificate it was given, so the end-to-end runs cross the same point
  on the way to the commit.
- **Fabric slots are read before anything is staged**, because this design spends one and the next commissioner
  needs the one after it: the bench unit answers `SupportedFabrics` 5 with `CommissionedFabrics` 0, so there is
  room for the throwaway fabric and for the real one (`TEST-DEVICE.md`, bench item M12 answered).
- **Reads the flow needs.** `Fabrics`, `SupportedFabrics`, `CommissionedFabrics`, `CurrentFabricIndex` and
  `TrustedRootCertificates` on 0x3E; `WindowStatus`, `AdminFabricIndex` and `AdminVendorId` on 0x3C; and both
  clusters' `FeatureMap` and `AcceptedCommandList`, which is how Stage B decides between the enhanced and basic
  window instead of guessing (`commission/HandoffMode.kt`). Reads over a CASE session carry the fabric filter in
  the session, not in the path, which is why the same attribute read answers differently on PASE.
- **An event report is one of two things, and the run reads which.** `im/InteractionModel.kt` decodes
  `EventReportIB` — `{0: EventStatusIB, 1: EventDataIB}` (`EventReportIB:35-40`) — as both alternatives rather than
  only the one a happy path produces, because a device with no such event, no event store, or no mind to show this
  caller the one it has, each of those says so with a *status* and a client that reads a status as an absence reports
  "nothing happened" where the device said "I will not show you". `EventReport.Logged` carries the payload and the
  event's counters; `EventReport.Refused` carries the status and the path it is about. An event report names its path
  at the report's own tags, not the request's, and carries no fabric index — the fabric an event rode is the reading
  session's scope, which is why the read sends no filter and the response's `fabricFiltered` flag is adopted (§Stage
  C). The rig's device models both sides of this: it logs the `Leave` a `RemoveFabric` earns it and then clears the
  fabric marker on the stored events rather than dropping them, the way `EventManagement` does.
- **The peer's retransmission parameters are now a conversation.** `msg/SessionParameters.kt` writes §4.12.8's four
  fields and reads them back, on PASE and on CASE both, and the block is adopted as the peer's stated intervals
  rather than being parsed and dropped. The PASE request used to leave the field out altogether on the theory that a
  device might not decode it and that omission means the specification defaults — which are the intervals this client
  would have used anyway, so the omission bought nothing and cost the peer half its answer, including the numbers the
  fail-safe extension in front of a network enable is computed from (`Commissioner.extendFailSafe`). CRMP's
  acknowledgement moved with it: a request used to carry nothing where the acknowledged counter goes, so an
  acknowledgement travelled on whichever request happened to be next and acknowledged nothing the peer was waiting
  on; the debt is now kept per exchange, it rides the next message on *that* exchange, and where a message asked for
  an acknowledgement and is not going to be answered in kind the client sends Matter's standalone acknowledgement
  instead (§4.13.4, `ExchangeCtxt::PrepareStandaloneAck`, `msg/Exchange.kt`).
- **A budget for a question.** `MrpConfig.Observation` is a response window for a read asked to learn something
  rather than to make something happen — a verification read, a look at a table, an event a device may or may not
  remember: half a second between copies, a second and a half of patience, §4.12.2.1's quiet-retry shape halved. A
  device that has the answer has it already, and a run that cannot get one should record that and go on rather than
  spend the §5.5.1 thirty-second floor waiting on a diagnostic it asked for itself.
- **A timed window, asked for one command at a time.** An invoke carries the timed-interaction flag when the
  command's own access rules need it (`NEEDS_TIMED_INTERACTION` per call site), the window is opened on the same
  exchange as the command that follows it, and the answer the window's own status is what the client waits on
  (§8.7.4 starts the device's countdown when it sends the status, so an invoke that arrives after the window closed
  is delivered into a closed window and answered `TIMED_REQUEST_MISMATCH`, and the remedy is a fresh window on a
  fresh exchange rather than a resend into the expired one). Firmware that gates *every* command on a window — the
  pre-1.0 reading of the access rules, which answers an untimed arrival `MISSING_TIMED_REQUEST` and says nothing
  about itself anywhere else — is served by a compatibility switch, `timedInvokesForEverything`, which the client
  sets for the rest of the run the first time a device refuses an untimed command for exactly that reason, so the
  device's habits are learned from its own refusal rather than configured.
- **A pairing code, written as well as read.** `setup/SetupPayloadWriter.kt` emits the base38 QR text and the
  11- and 21-digit manual codes, Verhoeff digit included, and round-trips through the reader that always existed;
  Stage B's passcode is *generated* against §5.1.7.1's exclusions rather than filtered, because a hand-off whose
  passcode lands on `12345678`, on the device's own factory value, or on an all-one-digit form dies inside the
  next commissioner and reads like this app's failure.
- **Secrets in the trail, unfinished.** Certificate DER and fabric key material reach the same traced log that
  §"Interoperability notes" already required the passphrase to be redacted in (F-23). What is reduced today is the
  SSID and the key lengths — one character and a length, as before. A trace that carries a whole
  `AttestationElements` blob, or a serialized fabric, is the same leak under a different name; what is owed is the
  existing reduction extended to certificates: subject, serial and fingerprint, and key material reduced to a
  length.
- **Fabric state at rest.** One serialized blob per fabric, in the same app-private preference-file scheme as the
  stored Wi-Fi credentials, with the same lifetime (§"State of the design"); the finish screen's list is parsed
  out of the blob rather than stored beside it, and deleting a record that still names a device-side fabric index
  asks first, because that is the case where forgetting and abandoning are different things.
- **The simulated device is the commissionee.** `testdev/SimulatedMatterDevice.kt` no longer accepts whatever it
  is handed: it serves the attestation and chain requests from a minted DAC/PAI pair, builds a real PKCS#10 for
  `CSRRequest`, validates a chain it is given (chain to the stored root, `isCA` and `keyCertSign` on the root,
  `digitalSignature` and `serverAuth` on the leaf, the DN attribute types, agreement with the ids `AddNOC` will
  carry), answers `MissingCsr`, `FabricConflict`, `InvalidNOC`, `TableFull` and `InvalidPublicKey` as distinct
  outcomes, adopts the fabric index it returned, models the fail-safe as an owning context — second fabric's arm
  refused `BusyWithOtherAdmin`, expiry or abandonment reverting the staged network *and* the pending fabric — and
  enforces `CommissioningComplete` the way `GeneralCommissioningCluster.cpp:467-473` and `:529-540` do, naming which
  condition failed. `testdev/CaseResponder.kt` derives the CASE responder's keys independently of `securechannel/Case.kt`,
  so the two halves of the handshake agreeing is evidence and not a tautology. `TEST-DEVICE.md`'s measured notes are
  what it is written against; where the bench and this SDK disagree, the disagreement is recorded as a question
  (`M11`-`M14`), not smoothed over.

## Requirements

- A Matter-over-BLE Wi-Fi device that is factory fresh or factory-reset. It has to be *in* commissioning mode,
  which normally means pressing a button — and on the device used for development one press opens the window
  for a couple of minutes and is consumed by a single commissioning attempt, so a run that dies before the
  commit costs a press. Many devices leave the mode after ~15 minutes regardless. After the commit that cost
  stops: every later step of this flow is a network conversation, and §"What a run that stops part-way leaves"
  says which failures still need the button.
- A device with **a free fabric slot**, and a commissioner after us that wants the next one. `SupportedFabrics`
  (0x3E/0x0002) and `CommissionedFabrics` (0x3E/0x0003) are both read before anything is staged — the SDK's own
  build default is 16 slots and several ports cut it to 5, so what matters is not the nominal capacity but a
  unit already holding fabrics from earlier experiments. A device at capacity is reported before the press is
  spent rather than answered `TableFull` at `AddNOC`.
- A device that can be handed on: an `AdministratorCommissioning` cluster serving `OpenCommissioningWindow`
  (0x00) or `OpenBasicCommissioningWindow` (0x01). A device that serves neither is commissioned and *kept* — the
  run falls back to the stage-and-hold behaviour this README used to document and says why, rather than
  committing a device into a state where no later commissioner can reach it.
- A 2.4 GHz or 5 GHz WPA2/WPA3 network. Matter devices do not do enterprise (802.1X) WiFi.
- **A route from the phone to the network the device joins.** Everything after the commit — `CommissioningComplete`,
  the window command, `RemoveFabric` — is a CASE session to the device's own address, so a phone on an isolated
  VLAN stages a network it cannot commit. This is not hypothetical on this bench: the device joins a different
  subnet from the wired controller, and the phone reaches it only because the router forwards
  (`TEST-DEVICE.md`, "Controller environment caveats").
- Android 12 or newer (the app uses the API 31 BLE permission model, which is how it avoids location
  being tied to Bluetooth: scanning is declared `neverForLocation`).
- For Stages B and C to be recoverable: the hand-off record and the persisted fabric, both on the phone. Clear
  that storage after a commit and the fabric is an orphan (§"The throwaway fabric").
- If the run is to hand the device on without a finger copying anything: a Home Assistant on the phone's own network.
  It is *paired* rather than configured — found by its own mDNS announcement, signed in to through its own
  authorization page — so nothing about it is typed (§`HANDOFF-PAIRING-PLAN.md`). The record then goes out as a
  `fire_event` on the authenticated websocket, and the commissioning command goes over that same socket, because its
  Matter verbs are in the socket's own command list and in no service registry — measured, and the reason an automatic
  hand-off is two requests and not one (§`HANDOFF-TO-MATTERJS-SERVER.md`). There is still no
  fabric *import* over that socket, so a hand-off acted on automatically costs the device a second administrator exactly
  as one acted on by hand does. Optional in the strict sense: the printed pairing code has always been the contract, and
  a fired record is the same record. What is not optional is that the server's own policy still decides the attestation,
  exactly as it does for a code copied by hand.

## Build

```sh
sdkmanager --licenses >/dev/null                  # once
./gradlew :app:assembleDebug                      # APK: app/build/outputs/apk/debug/app-debug.apk
./gradlew :protocol:test                          # protocol unit tests + end-to-end simulation
./gradlew :app:installDebug                       # to a connected device
```

Point `ANDROID_HOME` at your SDK if `local.properties` is absent. Only `android-36`/build-tools, the JDK
and Gradle's own dependencies are needed — there is no NDK and no native code, which is what makes a
plain Gradle build sufficient. Install the APK directly (`adb install -r`, or SideSync/`apks` on
GrapheneOS); it is signed with the debug key by both the `debug` and `release` build types, and there is
nothing to configure on first launch beyond the Bluetooth permission.

Commits land on this tree and are pushed from wherever the remote's credentials live. This bench holds none —
no credential helper, no key, and the shell pins `GIT_TERMINAL_PROMPT=0` — so a `git push` from here gets as far
as the username prompt for the remote and stops there; a rejected push is not
evidence that the work is wrong, and an `ahead N` line in `git status` is the expected state between the two.

## On a vanilla GrapheneOS device

- **No Google anything.** The release DEX contains no `com.google` reference at all (`strings` over every
  `classes.dex`); in the debug build the only Google package left is `com.google.zxing`, the QR decoder. No
  Play Services, no Play `Matter` API, not the Companion Device Manager. Dependencies are AndroidX, Kotlin
  coroutines, ZXing and BouncyCastle (`org.bouncycastle`) — nothing that phoned home.
- **`INTERNET` is declared, and since this design it is load-bearing rather than diagnostic.** The manifest carries
  the permission with a comment naming the reason: after the join the run asks the device's own address on port 5540,
  and a socket that an app has not declared the permission for is refused with `EPERM` — which on GrapheneOS surfaces
  as a per-app *Network* switch under App info > Permissions, one no runtime prompt can ask for. Losing that switch
  used to cost a diagnostic and nothing else; now the same refused socket carries the rest of the run, because
  `CommissioningComplete`, the window command and `RemoveFabric` all travel over UDP to port 5540 - and the fabric
  install too wherever the link cannot carry a certificate, which makes what answers at that port part of the
  commissioning itself rather than a report on it, on every route except the one where the run installed before it
  joined. The trail distinguishes
  the two failures the way it distinguishes every other answer at that port — an answer, a refusal, silence, a failed
  path, and a socket the phone's own operating system refused, errno included.
- **Nothing else about the fabric leaves the phone by accident.** The Wi-Fi passphrase goes into a BLE GATT write, the
  SSID list comes from the device's own scan over Bluetooth, the minted certificates go to the device that asked for
  them, and the hand-off record leaves only because the user copies it or because a paired server is asked to take the
  device. The one thing that must not reach `adb logcat` is the fabric's key material, which is why the trace redaction
  that already shortens a passphrase has to cover a certificate too (F-23).
- **Cleartext to the LAN is allowed on purpose** (`android:usesCleartextTraffic`): the server this app hands a record to
  is on the same network as the phone, and a Matter commissioning server on a home network answers over `http://` more
  often than not. An authorization code and then an access token cross that in the clear, which is the trade a home
  network makes; a server with a certificate is reached over `https://` and nothing here stands in that way. The
  exemption is the app-wide one — Android's per-domain form lives in a network security config, and a static config
  cannot name a host that somebody types into a field.
- **Permissions:** `BLUETOOTH_SCAN` (declared `neverForLocation`), `BLUETOOTH_CONNECT`, `CAMERA` for the optional camera
  screen — one grant and three readers (the pairing code, and the router's network code asked from the run's form and
  again from the kept-network draft), which is why a permission request carries the *purpose* it was raised for instead
  of a mark the ViewModel would have to remember across a dialog that outlives the call — and
  `CHANGE_WIFI_MULTICAST_STATE` for browsing the LAN for a Home Assistant — a normal permission, so a
  declaration and never a dialog, and one that costs no location because an announcement says where a server is and
  nothing about where the phone is. Location is requested only by the "Nearby networks" SSID helper, and on every
  Android level this app runs on rather than up to 12/12L alone: `startScan()` and `getScanResults()` are among the
  Wi-Fi APIs Google's guide lists as requiring `ACCESS_FINE_LOCATION` "even when your app targets Android 13 or
  higher", so from API 33 both `NEARBY_WIFI_DEVICES` and fine location are held and both are asked for. The
  `maxSdkVersion="32"` cap and the `neverForLocation` flag that used to sit on that declaration are exactly what
  withholds scan results from an app that reads them: the picker answered *no nearby networks* on a phone whose
  nearby-devices grant `dumpsys` reported as granted. Bluetooth still never needs location here, which is why the flag
  stays on `BLUETOOTH_SCAN`. The same helper asks the radio for a scan before it reads names back, and the Wi-Fi
  service counts that as a change of state, so `CHANGE_WIFI_STATE` stands beside them — normal, so a declaration and
  not a dialog — because without it `startScan` is answered `SecurityException`. Which refusal a press met — no grant,
  a refused scan, an unanswered scan, a scan that saw nothing — is the reason the sentence beside the picker is worded
  from, four ways rather than one.
- **Owns its system-bar insets.** From API 35 on, edge-to-edge is not opt-out, so a screen that does not inset itself
  paints under the status bar and the gesture bar. The shared screen column applies the safe-drawing insets (status bar,
  navigation bar, cutout, keyboard) outside its content padding, and the screens with text entry or a tall card — the
  pairing code, the network form, the finish card, the settings form — scroll so a submit control stays above the
  keyboard; the QR screen keeps its camera preview full-bleed and insets only its controls. The bottom bar is drawn
  under the content rather than behind it, so no screen's last line hides beneath a bar that insets itself. `singleTop`
  launch mode is what lets a drive-mode relaunch reach `onNewIntent` at all.
- Release builds shrink and obfuscate (R8). No keep rules are required — the crypto goes through
  BouncyCastle's lightweight API, never a JCE provider lookup (`app/proguard-rules.pro` says so too).

## Verification

`./gradlew build` is the gate: 529 tests (191 in `protocol`, 338 in `app`, the app's suite running on the debug
variant alone), Android Lint with no errors, and both
APKs. The app's own suite is drawn and pressed rather than asserted against state: the screens are rendered under
Robolectric and their controls clicked, so a button that marks itself selected while the content stays put, a notice the
state carries and the screen does not know, and a save that leaves nothing in the file all fail there. The stores that keep
something worth keeping — the credential set, the fabric material, the pairing code it holds per device, and the rows of
finished runs, each in a preference file of its own so that clearing one cannot
platform's real files rather than a stand-in, the hand-off client is
driven against a one-request server on the loopback interface — so the verdicts come off a real status line and a real
body, including the HTTP 200 that carries `{"success": false}` — and the press that posts is tested end to end, answer
landing on the screen and on the history row at once. The protocol tests drive the whole stack against a simulated
commissionable device (`testdev/`) that implements
the responder side of SPAKE2+, the secure channel and both commissioning clusters — BTP framing vectors, SPAKE2+
against the vectors published with the Matter specification, secure-channel seal/open, a deliberately wrong passcode,
the acknowledgement an answer is owed on its own exchange, the split between a duplicated counter and a stale one,
both StatusReport wire shapes, and the complete provisioning sequence with and without
`CommissioningComplete`. What they cannot prove is interoperability with real firmware; that needs a device on the
bench, and the run that settles it is written out as `E2E-DRILL.md`: one commissioning on a real device, from the
phone's own forms, witnessed by the trail, the device's own log and Home Assistant's answers. (The test count here has
been stale three times, at 106, at 188, and at 529 when a hand-off lost its second door; the figure above is what the
tree reports.)

**State of the design in this file.** All three stages are what the tree runs today: Stage A through `AddNOC` and
`CommissioningComplete` over CASE, Stage B's window command and hand-off record, Stage C's removal. `testdev/` grew
the commissionee side that path needs — it holds fabric slots, refuses credentials while no fail-safe is armed,
adopts the fabric index into the passcode session that installed it, moves the fail-safe's fabric on `AddNOC`,
advertises commissioning mode for as long as a window it opened stands (§11.19.2), expires the session that carried
a fabric's removal together with that fabric, reverts a staged fabric when its timer lapses, and serves `KeySetWrite`
and `KeySetReadAllIndices` — and it can be told through `ignoresAddNocIpk` to resolve a `CASE` handshake only on a key
set written through that command, which is the bench unit's deviation, so the step written for it is pinned by a test
rather than by a run nobody can schedule — because the whole
path is a conversation about device-side state and
a fixture that accepts anything proves nothing about a device that does not. What is still bench-only is listed
below: three of the measurements it asked for have since been answered by the unit itself, and the rest are this
unit's firmware, not this design. The one drive-mode extra marked *design* in §"Usage" is the only part of this file the
app does not implement.

Bench items this design needs measured, in the plan's numbering (`REVIEW-PLAN.md` §5, continued by
`TEST-DEVICE.md`): **M11 is answered** - the unit took `AddTrustedRootCertificate` and then `AddNOC` for a chain
with no ICAC at all, 247 bytes of root and 249 of NOC as Matter TLV, at 13:31 and again at 13:39 on 2026-11-07 with
the unit factory-reset between the two, and read the fabric back as commissioned: a root-and-leaf chain is accepted
by firmware, not merely by the reference. **M16 is answered as far as this app can answer it, and the answer is not
about the key** (`TEST-DEVICE.md`, the run started 14:09:21 on 2026-11-07). Step 16a wrote key set 0 with the command the unit
itself advertises (`GroupKeyManagement` `AcceptedCommandList` names `0x00`), and the read-back the same step asks came
back naming key set 0 - the write lands. 2.4 s later `Sigma1` was still refused `no shared trust root`, with
every input that lookup uses agreeing with the unit's own records: fabric id `0x6EB79C` the same on both sides, node id
`0xC5EB` the same, root public key the same 65 bytes, and the destination identifier the specification's own vector
pins (`FabricMaterialTest`). So the refusal is not the key, not the derivation, and not a disagreement about the fabric.
It is the pending state: the responder's candidate loop (`CASESession.cpp:947-1000`) works through the group provider's
*fabric record*, which the delegate creates when a fabric is committed, and the commit is the command that needs the
session. `CommissioningComplete` demands a CASE session (`GeneralCommissioningCluster.cpp:526-540`), CASE needs the
record the commit creates, and the one transport that exists before that bookkeeping is the session that installed the
fabric - which the reference adopts into the fabric for exactly this reason (`OperationalCredentialsCluster.cpp:545-548`,
commented "that subsequent interactions have the proper accessing fabric"). That adoption changes a commissioning
session's fabric index and leaves its type alone (`SecureSession.h:227-237`), and the commit handler tests the type, so
the reference would answer this unit's answer. The run therefore offers the commit over the CASE session and stops at
a refused handshake — the installing session is offered only under `--ez tolerate_no_case true`, which is how the run
measures whether a firmware reads its handler as strictly as the reference does (both readings of this unit so far
agree with the reference: refused `InvalidAuthentication` at 14:38, 15:03 and 19:29, `TEST-DEVICE.md`). The wall is not
the commit rule at all.
It is one step earlier: a device must answer a CASE handshake against a fabric that is installed and not yet committed -
that is how every controller completes commissioning - and this unit answers `no shared trust root` there.
The seven-variant probe of 21:41 took that reading's last alternative out: every derivation of the destination
identifier came back `no shared trust root`, and the one variant the unit answered differently — the 16-byte truncation
— answered `invalid handshake parameter`, which means the field is read and its length checked before any lookup fails.
The unit is not hashing an input differently; it has nothing to match, or will not offer what it has.
**M13 is answered in the same trail, and it retires a rule this file over-generalised**: the certificate install rode
the commissioning session moved to the device's address, with the fabric pending and that session not CASE, and the
unit took it - so the `0x37` / *no commissioning phase two* answer is what a *fresh* session gets while a fabric is
pending, not what every session gets, and the rig that insisted on CASE for `AddNOC` was pinning the over-fitted rule.
**M12 is answered**: `SupportedFabrics` 5 with `CommissionedFabrics` 0, read on the unit
on 2026-11-06 at 18:51 and again at 18:57 - there is room for the throwaway fabric and for the one that follows.
**M4 is answered in the design's favour**: a session on the network the device joined is answered at all — the moved
one or a fresh one, and the trail distinguishes them, because the two print different lines and only the fresh one
arms — and a secured exchange is answered at UDP 5540, which closes the port question in `TEST-DEVICE.md`, which has
changed answer twice already, by an attestation answer the device sent before it held any fabric. **M15 is answered**:
the refusal of a
multi-segment Bluetooth message is deterministic, measured on a live pre-join link at two segments (231 bytes of
read request, link ended) and on a post-join link at three (490 bytes, 208 ms after the last segment) with the
same HCI `0x13` and no answer either way; the four-size instrument that measured it has been retired and the
number lives here instead.

Artifacts: `app-release.apk` is 4.2 MB (R8, signed with the debug key), `app-debug.apk` 40 MB unshrunk.

## Interoperability notes

Behaviour a spec-reading implementer would get wrong, each one observed on real firmware rather than
inferred, and each one pinned by a test:

- **The RPC response characteristic may not be notifiable at all.** The switch declares read + *indicate*;
  it answered the subscription to notifications (`0x0001`) with ATT error `0x06` and accepted indications
  (`0x0002`). The app subscribes according to the advertised properties and, when the characteristic is
  readable, polls it as a fallback for the capability response.
- **The ATT MTU exchange must precede the BTP capability request, and the size it offers bounds what this app
  may send.** The device sizes its segments from the MTU in force when it answers: asked first, the switch
  offered 17-byte segments (the mandatory 23-byte MTU minus its header twice); after the exchange, 244. That
  offered size is the sender's ceiling, and at 244 a fabric-install message does not fit in the segments the
  device will accept inbound: measured 2026-11-06 at 17:58, a 490-byte `AddTrustedRootCertificate` left as
  249/246/4 and the link ended 208 ms after the last segment with HCI `0x13` and no answer, while the same unit
  sent 535-byte messages itself in the same run. Repeating the measurement before the join, on a link that
  certainly had not been closed by associating, put the boundary at two segments - a 91-byte read answered, a
  231-byte one ended the link the same way. On this unit the install does not fit a segment it will accept inbound,
  which is a measurement the run takes per link rather than a property recorded here; see §"Stage A — committing, on
  the session the run already holds".
- **A capability response may report version 0.** That formally means "no version in common", but only one
  BTP framing has ever existed, so the app accepts it and says `no version reported` in the log instead of
  refusing the device.
- **Do not acknowledge the capability response.** It is a six-byte control frame with no sequence number,
  so there is nothing to acknowledge; a standalone ack (`08 01 00`) left the switch terminating the link
  with HCI reason `0x13` the instant the next write went out. Data segments still follow `BtpEngine::Init`:
  we send from sequence 0 and expect the device's peripheral-role segments to start at 1.
- **PASE messages must carry an ephemeral Source Node ID, and must not name a destination.** Matter 1.0
  firmware discards an unsecured packet with neither Source nor Destination Node ID (`SessionManager::UnauthenticatedMessageDispatch`,
  "Received malformed unsecure packet"), so the PBKDF request never gets answered and the commissioner just
  waits. The app picks a node ID for the handshake and tolerates the destination echo on replies. Measured on
  the bench unit on 2026-11-04 at 20:57, from a routed host, with a direct probe: a header
  naming no node drew nothing, one naming a Source Node ID - any value, 0 included - was acknowledged and then
  dropped the way a closed window drops things, and one naming a Destination Node ID drew nothing, 0 or
  otherwise. The rule this firmware applies is therefore *a source is required and a destination is refused*,
  which both the app and matter.js satisfy: `UnsecuredSession.peerNodeId` is `undefined`,
  `MessageExchange.initiate` copies that into the exchange, and `MessageCodec.encodePacketHeader` sets the
  destination flag only for a defined value, so a controller's `PBKDFParamRequest` carries flags `0x04` and
  nothing this unit objects to (`TEST-DEVICE.md`).
- **The SPAKE2+ transcript prefixes every field with its 64-bit little-endian length.** `Spake2p::InternalHash`
  hashes `len ‖ value` for context, both identities, M, N, X, Y, Z, V and w0 - in that order, and `L` is not in
  the transcript at all. Hashing the bare values keeps both halves of a self-generated exchange consistent and
  reads as `key confirmation failed` on real firmware; the same trap opens up if the length is built with `Int`
  shifts, which are taken mod 32, so a 33-byte field is prefixed `21 00 00 00 21 00 00 00`.
- **`PASE Pake3` travels unencrypted.** The keys it proves knowledge of are the ones that would seal it, and the SDK puts
  it on the same unauthenticated exchange that carried `Pake1` and `Pake2` - `HandleMsg2_and_SendMsg3` is still working
  on that session when it reads msg2's parameters, and it sends msg3 over that exchange - so the message is authenticated
  by the SPAKE2+ verifier it carries, not by encryption. Sealing it, which is what a reading of the message tables
  invites, gets it dropped without a word: acknowledged at BTP level and otherwise ignored, which looks exactly like
  firmware that will not pair. The app sends it on session 0 and installs the session afterwards; the simulated device
  asserts the frame arrives unsecured and the handshake still closes.

- **An answer this client does not acknowledge, the device sends again - and the acknowledgement belongs to the exchange
  the answer arrived on.** The bench unit answered a `ReadRequest` with a 379-byte certificate request, then retransmitted
  that answer 280 ms later, and the run's next command went out into silence: the same shape had killed the 05:36 run a
  frame earlier and the 05:53 run mid-command, both read at the time as a device that stopped listening. The client had
  the answer - it was holding the counter and acknowledging it, but the acknowledgement rode on the *next* message, and
  that travels on a fresh exchange id, where the number acknowledges nothing the peer is waiting on (§4.13.2.1: an
  acknowledged counter is per exchange; `ExchangeCtxt::PrepareStandaloneAck`, sent from `SessionManager.cpp:1030-1058`).
  The client now sends the empty Secure Channel acknowledgement - protocol `0x0000`, opcode `0x10` - on the exchange of
  the message it consumed, before handing anything to the caller. It is not itself retransmitted: if it is lost the peer
  sends its message again and that copy is acknowledged in turn, which converges without a second timer.
- **A repeat of a counter inside the receiving window is a duplicate, not a replay, and the difference decides whether
  it gets an answer.** The reference implementation splits the question in two - `PeerMessageCounter::VerifyEncryptedUnicast`
  returns `CHIP_ERROR_DUPLICATE_MESSAGE_RECEIVED`, which the caller still acknowledges, and reserves
  `CHIP_ERROR_PEER_MESSAGE_COUNTER_OUT_OF_WINDOW` for the drop (`SessionManager.cpp:1030-1058`) - and a client that calls
  an in-window repeat a replay discards every copy after the first *without* acknowledging it, which is the other half of
  the stall above. The window is §4.5.1's 32 counters, not the 16 this client held: the bench measured a retransmitted
  frame arriving 14 counters behind the newest accepted one, inside the specified window and outside the one in force.
  Judging a counter must not commit it either - a retransmission carries an old counter by definition, and letting one
  move the window forward is how a peer is made deaf to its own answer. Both rules are pinned by `MessageLayerTest`,
  which seals frames at chosen distances from the window's edge.
- **Android's GATT client carries one operation at a time.** A write issued a couple of milliseconds after
  the previous callback returned is refused locally — `writeCharacteristic` returns false with no ATT
  exchange behind it — so the app pauses and retries once rather than reporting a dropped link.
  When a device rejects a message it usually disconnects rather than explain itself, so the log records every
  frame in both directions (up to 256 bytes of hex each) plus the disconnection status. That trail is what turns
  "it disconnected" into a specific field to argue about.
- **The command path is a list, whatever the generated headers imply.** The request carries endpoint, cluster and
  command as a list of integers in element 0 of the command element, with the arguments at field 1. That is the shape this
  device publishes in its own responses, and the one that went through once the client stopped misreading the answers.
  The generated headers describe `CommandPathIB` as a structure and the SDK's own parser accepts a structure, so a
  structure is readable but not publishable - an asymmetry that let this file record the opposite for two rounds, from a
  tag byte read as an element type (`0x24` is context 0 plus STRUCTURE; the path arrives as context 0 plus LIST) and from
  a second, unrelated defect in reply matching that made every encoding look refused at once. `InvokeEncodingTest` now
  pins that the path *must* be a list, so the wrong inference cannot be rebuilt from the tests. The same test pins the two
  optional booleans a command sent inside a timed window carries: omit `TimedRequest` there and the device answers the
  invoke with `TIMED_REQUEST_MISMATCH` even though it accepted the window. Scanning is no longer the run's first command:
  §11.9.7.1 lets a device answer `ScanNetworks` with `FAILSAFE_REQUIRED` when it arrives with no fail-safe context, so the
  scan follows `ArmFailSafe` and the answer about the user's SSID arrives one command later than it used to.
- **`Busy` is a wait, not a refusal.** While the device has an asynchronous command in flight - a scan it is running, an
  association it started - the `NetworkCommissioning` dispatch answers *every* command on the cluster with `Busy`, in the
  interaction-model status space and, on the network commands, in `NetworkingStatus` as well; both tables use `0x9C`. A
  fail-safe window left armed behind an abandoned run refuses the next `ArmFailSafe` the same way until it expires.
  Neither says anything about the request, so the app waits the window the device advertises (`ScanMaxTimeSeconds`,
  `ConnectMaxTimeSeconds`, the fail-safe expiry), starting at 2 s, doubling, capped at 45 s, and asks again; each wait
  goes into the trail. Scanning first makes this more likely, not less, because the scan is itself the asynchronous
  work the next command has to wait for.
- **A device that is associating does not acknowledge promptly.** The join command was retransmitted twice under MRP
  while the unit was still bringing the interface up, and a single answer arrived after the retries. Treating that late
  reply as a dead link reports a failed join that actually worked, which is why the run reads the device's `Networks`
  attribute afterwards and reports what the device believes rather than what its own socket saw.
- **Arm the window the device publishes, not a number this app prefers.** `BasicCommissioningInfo` carries a default and a
  cumulative maximum; the bench unit says 60 and 900. The client once asked for 60 anyway because it read those two numbers
  one TLV level too deep, got zeros from the failed parse, and fell back to its own default — which is how little time the
  user then had to reach the next commissioner. It now asks for the cumulative maximum with no ceiling of its own; a device that
  honours its published length instead answers `VALUE_OUTSIDE_RANGE`, which carries the exact remedy, and the retry uses that
  number. Where a device publishes nothing the fallback is §11.10.7.2's own default, 900 s, because that window is
  Stage A's whole budget — attestation, CSR, `AddNOC`, the CASE session and the commit all have to fit inside it — and
  a smaller one is invisible to the user until it expires and takes the staged network with it. What the *hand-off* is
  bounded by is a different clock, the commissioning window's own 15-minute ceiling, and §"Stage B" quotes where that
  comes from.
- **The fail-safe that has to cover the commit covers the handshake in front of it, and the commit waits for that
  handshake.** `CommissioningComplete` is refused from anything but a CASE session naming the armed fabric
  (`GeneralCommissioningCluster.cpp:526-540`), and the handshake that produces such a session is the stage a device
  has been measured refusing — so the transaction is re-armed, over the commissioning session and with the same
  breadcrumb, for [OperationalAccess.CASE_ATTEMPTS] handshakes at the peer's published MRP intervals plus the
  hand-off margin, *before* the first `Sigma1` leaves. The number is bounded by the expiry the device publishes for a
  single arm rather than by its cumulative maximum: an arm longer than one the run has already had accepted is the
  value this device refused once, and `VALUE_OUTSIDE_RANGE` is a refusal with the remedy written into it. Where that
  bound leaves the request at or below the armed lease the command is not sent and the trail says so, because a skip
  that looks like a stage is a lie the next run has to unlearn. A refused handshake then stops the run at that stage
  with the device's own tables read out — the commit is not quietly rerouted over PASE — unless `--ez
  tolerate_no_case true` says this firmware does not read its handler that strictly.
- **A commissioning window cannot be opened from the session that came out of a Bluetooth handshake — so it is opened
  from the fabric instead.** Establishing a PASE session makes the device stop announcing itself —
  `CommissioningWindowManager::OnSessionEstablished` calls `StopAdvertisement` — and the next commissioner's
  `PBKDFParamRequest` then reaches a device holding no verifier and is discarded without a reply, which looks on the
  wire exactly like a network that lost the packet. The two commands that open a window are how a *commissioned
  fabric* admits a second administrator: both resolve the invoking session to a fabric before they store anything, and
  `AdministratorCommissioningLogic` answers `PAKEParameterError` when `FindFabricWithIndex` finds nothing; §11.19.8.1
  answers `Busy` in the same breath if a window is already open **or** a fail-safe is armed. A run that came in over
  Bluetooth fails both tests by construction — no fabric to resolve, and its own fail-safe armed — so on 2026-11-03 at
  23:59 the bench unit refused the command with its own published PBKDF parameters and a verifier byte-identical to
  what `Spake2pVerifier::Generate` derives. Reading `WindowStatus` back was no better: §11.19.7.1 *requires*
  `WindowNotOpen` during initial commissioning, so a `0` from a device this run is commissioning is conformant and says
  nothing about what the next commissioner will find. The same read *is* decisive once the run holds a fabric and has
  committed, which is where Stage B asks: §11.19.7.1's exemption speaks of initial commissioning, and a device past
  `CommissioningComplete` that answers an enhanced open with `Success` and then reports no window is declining the
  offer, not excusing itself — the shape the announcement is now gated on, and retried once at the work factor the
  unit was measured taking. Both refusals were statements about the *session*, and this file
  recorded them as though Bluetooth had limited the hand-off. They stop applying once the run holds a fabric and has
  committed: `CommissioningComplete` disarms the fail-safe, and Stage B asks over a CASE session that resolves to the
  fabric the device was just given — though that disarm is not something the *next* command is promised to see, since
  it happens only on the commit's own success path (`GeneralCommissioningCluster.cpp:555-566`) and the flag marking a
  context busy clears from the expiry's callback rather than before the answer. That is the state this unit answered
  the window with on 2026-11-06, and it is what the guard-clearing retry in *"The fail-safe and the window"* above is
  for.
  What remains true, and what the flow still has to respect, is the reason the
  announcement cannot simply be resumed from here: the window the device opens for the next commissioner is announced
  over DNS-SD on the network it joined, not over Bluetooth (`CommissioningWindowManager.cpp:390-399`), which is why the
  hand-off record carries an address and why a direct `PBKDFParamRequest` probe — with a Source Node ID named, per the
  bullet above — is the six-second way to check from the network side whether anything is listening. Until the commit
  happens, all of the old consequences still hold: `kFailSafeTimerExpired` evicts the session and runs
  `HandleFailedAttempt`, which calls `AdvertiseAndListenForPASE` while fewer than 20 attempts have been burned, and a
  run ending without `CommissioningComplete` costs a button press rather than the device.
- **A closed window and a wrong address look identical from the commissioner's side, and only the advertisement says which.**
  For an hour the second half of the handoff looked like a stale address. A capture on the unit's own bridge said the address was
  right: the probes reached the unit's MAC and a request came back answered by *nothing* - a silence later explained by a TCP SYN to
  the same port being *refused*, which means the socket had never been bound at all, since a stack that answers a TCP SYN with a
  refusal on an unbound port is the same stack that stays quiet about that port in UDP. The inference that a missing ICMP
  port-unreachable proved a bound socket was never sound. The device's own DNS-SD TXT had been saying that
  openly the whole time: `CM=0`. Ask it directly rather than inferring from reachability, ask by unicast rather than browsing, and
  ask for the right name - a commissionable node advertises `_matterc._udp`, not `_matterc._tcp`, and the pre-1.0 `SA`/`SP`/`BT`
  keys no longer exist (`src/lib/dnssd/TxtFields.h`) - which is why the probe reported silence for an hour beside a
  device that announced every
  product and discriminator, so the host is that hardware and the app's `GeneralDiagnostics` read agrees with it. What a browser
  on the far side still cannot do is *see* the announcement: it is link-local multicast that the unit's router does not reflect, so
  the second commissioner has to be handed the address. A direct `PBKDFParamRequest` probe and a DNS-SD query are the six-second checks that say
  which case you are in before a commissioning attempt spends three minutes failing.
- **A service record naming a port is not a claim that anything listens on it, and a probe answer is worth only the
  instant and the vantage it came from.** After the device reports its own address the run asks port 5540 there and
  keeps the five ways that question can come back apart - an answer, a refusal, silence, a path that failed, and a
  socket the phone's own operating system refused - with the errno carried along, because that is the only evidence
  of why. A refusal is an answer and the interesting one, since the stack is alive and holds nothing at that port;
  it is also TCP-only evidence, as a Matter secure channel opens over UDP. Three readings of this one question have
  died, each differently: a local `EHOSTUNREACH` was once reported as the device having left the network; the
  refusal of the same question turned out to be `EPERM` at socket creation, because the manifest had never declared
  `INTERNET` and no Network switch existed to grant; and a timeout taken two minutes after the device had left was
  written up as the phone having no route to that subnet, until a later run was refused by the same device from the
  same phone in 57 ms. Silence means the port was not bound at one instant and says nothing about the route.
- **What a device enumerates is a report; what a run dialled is evidence, and only the second belongs in a person's
  hands.** Firmware sharing its host's container bridges answers `NetworkInterfaces` honestly about every interface and
  in the order its operating system holds them: the bench unit measured on 2026-11-11 enumerated eight addresses with
  its host's `docker0` (`172.17.0.1`) at the head and the lease the install actually went in over (`172.16.0.16`) behind
  it, and the finish card, the history row and the copy control repeated the head, which is an interface on a machine
  three hops away that answers at the IP layer and holds nothing on TCP 5540 — the shape the reachability probe above
  calls a device with no listener. So the run carries the two apart: `Result.deviceAddresses` is the device's answer
  unchanged, listed beside the headline rather than replacing it, and `Result.reachableAddress` is the candidate the
  operational session rode, which is what the hand-off record names, what the post-commit probe re-asks, and what a
  person is told and copies. Which candidate that is comes from `Request.ownAddress`, the one local fact that scores a
  candidate's family and prefix.
- **Every refusal this file attributed to the device was ours.** The trail once recorded `ArmFailSafe` and
  `SetRegulatoryConfig` as answered `INVALID_ACTION` while `ScanNetworks` went through, which reads as firmware that
  refuses preparation commands; the reference controller was answered `errorCode=0` for both on the same endpoint and
  cluster (`TEST-DEVICE.md`), and once the request shape and the reply matching were both fixed, this device answered
  every one of them with `{0: 0}`. The only refusal that was the device's own choice is `Busy`, above. The
  commissioning-window command below was laid at the same firmware's door for the same reason: this app had been
  sending it to cluster `0x3E`, which is OperationalCredentials, while `AdministratorCommissioning` is `0x3C`. A fifth
  refusal of that kind stood in `TEST-DEVICE.md` for days as a property of the bench — `SetRegulatoryConfig` answering
  `VALUE_OUTSIDE_RANGE`, read there as a device that accepts no location from a commissioner and keeps its own compiled
  setting, and here as a device that asked for a location it would not name. The device was conforming and our value was
  illegal: the app's `RegulatoryLocationType` invented an `UNKNOWN = 0` and numbered indoor-or-outdoor `3`, while the
  enum is `Indoor=0`, `Outdoor=1`, `IndoorOutdoor=2` and the data model caps both regulatory attributes at `max="0x02"`
  (`general-commissioning-cluster.xml`), so the neutral choice was outside the enum on every run and a request for
  indoor went out as outdoor. `0` is not "unspecified"; it is indoor, which is also why the sentence reading the
  device's `LocationCapability` back sounded like an evasion. Measured at 14:38 on 2026-11-07 the corrected request is
  accepted, the warning is gone, and the trail prints the substitution in its place: the device publishes indoor as its
  only location, so a run asking for indoor or outdoor sends indoor. What remains here is the method, not a
  property of this switch: when firmware that works and firmware that does not differ only in *our*
  request, the difference is in our
  request. It proved itself a third time that same night, one layer further in: the enhanced window command's refusal
  is a `StatusIB` whose second field is a cluster code, this app asked that field for a string, and the device's answer
  reached the trail as `element [1] is not a string`. What a device answers is data, and reading it has to survive
  being wrong about its shape.
- **The fourth refusal that was ours was a message type.** CASE had been written up as walled ever since the network
  leg was first reached: every handshake was acknowledged and no second message ever came. The handshake was going out
  with opcodes 0x01-0x03, which is Secure Channel *counter synchronisation*; CASE is 0x30-0x33
  (`secure_channel/Constants.h:68-71`). MRP acknowledges any frame, so the device answered at the message layer and its
  CASE code never saw a Sigma1 — the same silence a dropped frame leaves. The test device agreed with the wrong numbers
  because it was written from the same reading, so only a real device could catch it; the header bytes are pinned by
  `the CASE handshake carries the message types a device dispatches on` now. With the numbers right the unit answers in
  60 ms, and what it says is general error 1 with secure-channel protocol code 1 (`secure_channel/Constants.h:80`),
  which this SDK emits for one condition: `CHIP_ERROR_KEY_NOT_FOUND` out of the lookup that turns a handshake's
  destination identifier back into a fabric (`CASESession.cpp:934-938`, the loop at `:947-1000`). That refusal is
  narrower than "no fabric is committed": the iterator hands that loop the pending fabric too
  (`FabricTable.h:262-269`, `cbegin():584-587`) and the IPK it hashes with is written by `AddNOC` rather than by the
  commit (`OperationalCredentialsCluster.cpp:517-527`), so the answer does not say whether the fabric was invisible
  to the lookup, unreadable in it, or readable with different bytes in it. `CommissioningComplete` on the
  commissioning session instead — the reading of §11.10.7.6 under which the session that armed the fail-safe is the
  one that may commit — is answered `INVALID_AUTHENTICATION` by the check at
  `GeneralCommissioningCluster.cpp:529-540`, which accepts the commit only from a CASE session naming the fabric
  whose fail-safe is armed. Both answers are the device's own, both were recorded on 2026-11-07, and together they
  are the wall in its real shape: a pending fabric cannot be committed over the session the device will not open
  until the fabric is committed. What separates the three readings of the first refusal is the device's own fabric
  record, which the session that installed it can read: `Fabrics` and `TrustedRootCertificates` now go on the trail
  before the handshake, field for field against what this run sent (`ThrowawayCommit.stagedFabric`).
  The first run under that read answered with one fabric and one stored root, and its `Fabrics` entry carried the
  fabric id, the node id and the 65-byte root key this run had sent, byte for byte (measured 2026-11-07 at 01:06);
  the handshake refusal followed 0.1 s later. The frame that run sent settles the rest: the 32 bytes hashed into
  the identifier are the 32 bytes the message carried, and the identifier on the wire is the one the digest
  produced - so every input this side controls is verified to agree, and the disagreement sits with values the
  device keeps where no read of the fabric record reaches them. This file settled that twice by guessing, and both
  guesses are now measured against: first that the unit publishes no GroupKeyManagement at all, from a published-
  cluster list that named `001D 0030 0031 0033 003C 003E` - the reads below answer on the root endpoint, so that
  list under-reports the device; and second that its empty group tables proved it holds no key, when neither
  attribute it was reading is key material (`GroupKeyMap` assigns ids, `GroupTable` lists endpoints, and the octets
  live behind the `KeySetReadAllIndices` command, `Commissioner.trustTables` reads both counts on whatever session
  is left after a refused handshake). The read that does bear on the question is the cluster's command list, and
  the unit answered that on 2026-11-07 at 13:44: revision 2, commands `00 01 03 04`, which is the whole cluster -
  `KeySetWrite` included, `AddGroup` and `SetKey` absent because those are pre-Matter names. So the key this run
  hands over twice has one remaining way into a device that reads its keys from a table, and step 16a sends it
  that way, and the answer belongs here. Measured the same day at 14:10: the write went, the read-back named key set 0
  on this fabric, and `Sigma1` was refused 2.4 s later all the same. The identity key is therefore not the difference -
  the responder matches candidate fabrics through the group provider's *fabric record*, which the delegate creates when
  the fabric is committed, so a pending fabric has no key set to be found (`CASESession.cpp:947-1000`,
  `GroupDataProviderImpl.cpp:1920-1925`); §"Verification" carries the whole citation chain and what the run now does
  about it, which is to commit over the session that installed the fabric rather than ask a refused handshake to carry
  the commit.
- **Patience is a deadline, and a repeated counter is not a replay.** The trail read `ScanNetworks` as unanswered, and the
  device's advertised `ScanMaxTimeSeconds` was read, turned into a response window, and then never consulted: the exchange
  gave up once it had sent five copies (≈3.5 s), which is a second or two short of the four seconds this switch takes to
  answer a scan. Two faults sat behind that. The retransmission count was the give-up rule, so the configured window bounded
  nothing; it is now a time budget spent across copies, and retransmission stops as soon as the peer has acknowledged the
  request - after an acknowledgement, silence means the device is working, not that the frame was lost. And both record
  layers rejected a message whose counter repeated the newest one, so every copy after the first was discarded as a replay
  and the command the device was still working on stopped existing for it. MRP retransmits *the same* message counter; a
  receiver that treats that as an attack is deaf to its own in-flight command, which is how a device with an answer on its
  way looks like one that never answers. Same failure shape as the handshake-duplicate note above, one layer down. Two
  rules bound the other end of that wait now: once a fail-safe is armed the response floor is 30 s, because §5.5.1 forbids
  calling a cluster operation timed out sooner than that, and retransmission backs off on §4.10.3's own law
  (`i · 2^max(0, n−3)` with jitter) instead of a fixed interval, so five copies cover the seconds the firmware needs
  instead of the three a fixed 500 ms gap reaches.
- **A timed request's reply is a status, and the window it opens bounds the leg that waits for it.** Firmware answers one
  either with the interaction model's TLV status (the bench device sent `{0: 0, 0xFF: 11}`) or with the system's binary
  status report on opcode `0x40`; waiting behind either for a message that never comes turns an accepted window into a
  timeout, so both are accepted as the answer. That wait is bounded by the window the request asked for: §8.7.4 starts the
  device's countdown when it *sends* the status, so an invoke that arrives later than the window lasts is delivered into a
  closed window and answered `TIMED_REQUEST_MISMATCH`. That code is a statement about the window and not about the command,
  so the client reopens the window on a fresh exchange and sends the command once more rather than resending into the one
  that just closed — the bench had recorded the same refusal twice before that became the rule.
- **One invocation encoding, and a refusal of it is an answer.** The client used to carry a ladder of encodings for the same
  command — timed published form, then plain published form, and under those nine pre-release dialects: list-encoded paths,
  list-encoded arguments, payload wrappers, a carried `ClusterRevision`. Every one of them turned out to be this client's
  reply-matching bug wearing a device's clothes: the bench device answers the published form with `{0: 0}` and never wanted
  an alternative, so a ladder built from that evidence was a client retrying a parse failure it had caused itself. There is
  one encoding now, the published structure form with the path as a list, and `InvokeEncodingTest` pins it byte for byte so
  a second guess cannot be rebuilt from a firmware that could not parse the first. What survives the ladder is how to read
  what is left of it: a refusal delivered *inside* an `InvokeResponse` counts exactly like a standalone status report, and
  `INVALID_ACTION` against a command the device's own `AcceptedCommandList` lists is not a dialect problem at all — it is
  firmware refusing invocations as a category, and the trail says so in those words instead of implying a wrong guess.
- **Match the answer on the transport the firmware actually uses.** A command that returns no data is acknowledged with a
  status instead of an `InvokeResponse`, and this firmware puts that status on the interaction model's TLV Status Response
  (opcode `0x01`) rather than the system's binary Status Report: the bench device answers `{0: 0, 0xFF: 11}` - a status at
  tag 0 and a cluster id at tag 255, where the published `StatusIB` has no such field. Accepting only opcode `0x09`
  discarded those answers, so the request was retransmitted under MRP until it timed out and the device's
  `INVALID_ACTION` for the retransmission was recorded as a refusal of the command. That is how "the device refuses
  invocations as a category" came to be written here and had to be struck out: the device was answering the whole time.
  Status numbering is a second generation gap - the same run carried `0x80` and `0xC9`, and the pre-1.0 table that named
  `0xC9` `OutOfData` is why the earlier note misread it; the current table calls it `TIMED_REQUEST_MISMATCH` - so the app
  prints the code beside the name rather than trusting the name alone.
- **Read what the firmware claims to implement before arguing with a refusal.** `AcceptedCommandList` and
  `ClusterRevision` are read from both commissioning clusters at the start of every run and written to the trail.
  Those reads succeed on devices whose command dispatch does not, which makes them the only useful thing to show
  a user once a command has been refused with nothing but a status code.
- **A device can accept the Bluetooth link and then ignore the first secure-channel message.** Seen after a run
  was cancelled mid-handshake: BTP came up, the PBKDF request was retransmitted under MRP, nothing answered.
  The app says "put it back into pairing mode and retry" rather than reporting an opcode, because restarting
  pairing mode is the fix.
- **A `TBSCertificate` names its two parties around the validity window, not after it.** This app's reader and its
  writer both ordered that triple as issuer, subject, validity - self-consistent, and wrong: X.509 puts the window
  between the issuer and the subject (RFC 5280). Every credential test stayed green because the simulated device's
  attestation chain is minted by the same writer, so nothing in the tree read those three fields in an order anyone
  else uses. A real device's DAC ended a bench run at attestation with BouncyCastle's
  `unknown object in getInstance: org.bouncycastle.asn1.ASN1UTCTime`: the validity window handed to `X500Name`, which
  reached into a `UTCTime` looking for an `RDN`. The swap sat on the writing side too, where it would have cost the
  next run at `AddNOC` - the device parses that certificate with somebody else's parser. `MatterCertificateTest` now
  reads the DAC and PAI this unit presented (DER this repository never wrote, checked against openssl before being
  embedded), walks one signature with `verifySignedByParent`, and reads a minted root back through the JDK's own
  X.509 reader, so neither half can drift back on its own.

- **A `NOCResponse` says why at tag 1.** `DebugText` is field 1 and `FabricIndex` field 2 (`SendNOCResponse`,
  `OperationalCredentialsCluster.cpp:179-197`). Read from the opposite pair — which is what this app did — every refusal
  arrives with no reason attached, and a device naming the failed check reads like a device refusing to explain itself.
  The trail quoted `InvalidNOC` for a long run of presses while the answer to the question was in the message.
- **Closing a transaction reverts what it staged, including possibly the join.** A second session stages its
  certificates inside a fresh transaction because staging state is per-transaction; opening one means closing the
  previous, and §11.10.7.2.2 reverts staged configuration when a transaction is closed. The device has joined its
  network by then and this unit was observed keeping its association across an abandoned transaction, but that is a
  measurement (M13) and not a guarantee: if the association goes with the transaction, the network configuration has to
  be re-issued inside the second one. A zero-second arm against a device with nothing open is not an error and costs no
  attempt (`GeneralCommissioningCluster.cpp:418-451`), so the close is safe to ask for unconditionally.
  What this unit measured on 2026-11-08 is the other half of that sentence: the zero-second arm is refused while a
  transaction *of this device's own* is still armed - three give-ups in five minutes left three leases and three
  refusals, `the device refused the zero-second fail-safe, so "VISIONNET-INFRA" stays staged until the armed timer
  expires` - so a give-up is safe to ask for unconditionally but is not a revert one can count on. Where the close is
  refused the run's promise shrinks to what the trail actually says: the network is staged and tentative, and the timer,
  not the run, decides when it goes back.
- **A kept fabric is not a commit, and the screen has to tell them apart.** The finish screen read *Committed, nothing
  open* across two runs whose own trail said the opposite - `CommissioningComplete refused: the device answered
  InvalidAuthentication` - because the state derived commitment from the run *or* from the kept-fabric store, and a run
  the device refused keeps a fabric in that store as evidence of what was staged. The store answers only where no run
  answered; a finished run's own verdict decides, which is what puts the screen on the part-way row it was already
  printing in the trail (`STAGED_AND_HELD`). The distinction is not cosmetic on this bench: four such fabrics sit in the
  store, and §11.10.7.2.2 had taken three of them back off the device before the screen ever called them committed.
- **A fabric count is only evidence at the moment it was read.** `CommissionedFabrics` is read twice in a run: at
  step 6, where it decides the shape (is there a slot? is the table full?), and again over the operational session
  after the commit. The first read belongs to the result object, and on a factory-fresh device it says zero — true, and
  about a device that has not been given a fabric yet. The finish screen's rows were judging themselves by that number
  for one build, so every row of a successful commission read *Nothing on the device any more — this record is a
  receipt now* and hid both wire controls; the same build also read a record's missing `fabricIndex` as a removal,
  though a missing index means only that the index was never learned (an import, or a record written before this app
  stored it). What the screen now quotes is the post-commit read, and a record with no count to quote says
  unverified rather than gone: the row's claim, and the controls under it, may rest only on a reading taken after the
  thing they describe.

- **A refusal that never moves is about the field nobody varied.** The bench unit answered `InvalidNOC` (3) with no
  `DebugText` to ICAC present and absent, identifiers short and canonical, one certificate form and the other. The
  invariant was the leaf's `ExtendedKeyUsage`, which this app never wrote: installing a fabric requires the
  server-authentication purpose (`FabricTable.cpp:345`) and the error a missing extension raises
  (`CHIP_ERROR_CERT_USAGE_NOT_ALLOWED`, `CHIPCert.cpp:302-309`) has no row in the response table, so a purpose failure
  arrives as the same bare number as a shape failure and the device that passes a root - whose validator never asks the
  question - looks like a device that contradicts itself. Two things follow. Vary what the refusals have in common
  before adding variants of what they already distinguish, and read a textless refusal as the union of every check that
  produces that number, not as a verdict on the last byte edited.

## Usage

1. Open the app. A phone this app has never been shown on opens on the introduction, not on a scanner: what the run
   does, and three questions — the nearby-devices permission and Bluetooth, the Device
   Wi-Fi Network the device will join, and the Home Assistant instance the device gets handed to. Each of the three
   is a question a run would otherwise ask in the middle of itself. *Done* is on the first screen and ends the
   introduction there, so answering nothing costs nothing and leaves the person on a scanner rather than in place;
   while they are still gaps the permission and radio readings repeat on the Settings tab as sentences, and *Show
   the introduction again* hands the surface back. The flag that ends it is this app's own bit
   (`shared_prefs/onboarding.xml`), written by that press and by nothing else, which is why a scripted launch
   (`am start`, below) opens the gate for its session without consuming anybody's first run, and why an install
   holding a finished run is not walked through it
   again. The permission — `BLUETOOTH_SCAN`/`BLUETOOTH_CONNECT` on Android 12+, asked as one dialog — is asked from
   that screen or from the scan screen, and Bluetooth needs no location here, because scanning is declared
   `neverForLocation`. If Bluetooth is switched off the app asks the system to switch it on
   (`ACTION_REQUEST_ENABLE`, which needs no system privilege — only `BLUETOOTH_CONNECT`, already granted at that
   point) and starts the scan itself when the adapter comes up, whoever turned it on. Declining the dialog is not an
   error: the card with *Turn on Bluetooth* stays put and asks again.

   The phone may also time the radio out by itself: AOSP carries a Bluetooth auto-off (`com.android.server.ext.BluetoothAutoOff`,
   surfaced on this bench as GrapheneOS's *Exploit protection → Turn off Bluetooth automatically*, and measured by
   `settings get global bluetooth_off_timeout` — the phone this was developed against had `300000`, so five minutes of
   idle between attempts is enough to kill the next one). The condition it schedules on is *no device connected*, which is
   why five minutes spent on the scan list or over a passphrase loses the radio as dead as doing nothing, and why an idle
   scan has never forestalled it. So while a device is selected and no run is on the wire the app holds one open GATT link
   to it (`ble/BluetoothKeepAlive.kt`) and carries no protocol over it: no service discovery, no BTP handshake, no reads —
   the link exists to be a connected device in the face of a system condition that asks for nothing else, which is also
   why two upstream reports of this feature describe it as failing to fire while an app holds a connection (GrapheneOS
   #7107, #3001). Whether a peripheral hands an idle link back is its firmware's decision, so a dropped hold is retried a
   bounded number of times with growing delays and then given up on, and the run's own retry is what a lost keep-alive
   leaves behind. The hold is released before a run connects, because the run's link is the connection from then on; it is
   released when the app is covered and re-armed when it is not; and a run that *failed* keeps it, because the person
   reading a failure card is about to retry. If the radio is taken anyway the app puts it back without the dialog
   (`enableSilently`) and only falls back on the system prompt when the adapter's own state flow says it did not come up
   within a grace period. The introduction still reads that setting and says so before the first run when the timeout is
   short enough to bite a run that pauses for a passphrase; a phone carrying none, or a generous one, is told nothing.
   Raising the timeout by hand (`adb shell settings put global bluetooth_off_timeout 86400000`) remains what the bench
   does, so the hold is tested against a short timeout rather than in place of one. If the radio does go mid-run the log
   says so, the entered values survive, and the same button starts it over.

   A run also holds the screen awake, and this is a different request from the partial wake lock the app has always taken
   for a commissioning run: that lock keeps the CPU running while the screen sleeps, and it is the screen going dark that
   costs a run, because screen-off defers an unfiltered BLE scan and a phone dozing long enough takes the network away
   from the app still trying to commit over it. `FLAG_KEEP_SCREEN_ON` is therefore held while a commissioning run, a
   fabric removal, a window re-open or a hand-off post is on the wire and given back the moment the screen is standing on
   something that is not a wire — a phone left on the scan list or on a finish screen still goes to bed. It asks no
   permission and changes no system setting behind the person's back.

2. Scan results list devices advertising Matter's commissioning-mode service, with RSSI and — when the
   advertisement carries it — the full 12-bit discriminator. Tap the device. If several advertise, match
   the short discriminator from your setup code.
3. Enter or scan the setup code — the camera is the field's own trailing icon, the slot the kept-network draft
   carries its code scan in, because an act that writes a field belongs inside it. `MT:…` QR text and manual codes both
   work; the manual code only carries 4 discriminator bits, so the app falls back to matching on vendor/product id. What
   *Continue* asks is three things in order: the shape the sentence above the box promised, the parse — base-38 decode,
   payload version and padding, the passcode's reserved values, and the manual code's Verhoeff check digit — and then
   whether the code is a code for *this* device, which is the one verification available before a passcode is spent. The
   beacon heard from that device a moment ago carries the same discriminator and the same vendor and product as the
   sticker does, because both are read out of the device, so the check costs comparing two numbers the app already
   holds, and it catches the mistake a bench of identical switches actually produces rather than a mis-digit the check
   digit already caught. It refuses nothing outright — the code may be right and the selection wrong — so the first press
   states the disagreement under the field, naming the advertised number the person cannot see, and the next press goes
   A code that agrees is kept against that device, and the next visit to that device opens the pairing-code screen with
   the field already full (see below) — the reason a code has to be readable twice is physical: the label it is printed
   on goes under a faceplate a minute after the run it started.

   The tick under the field asks the next question the run needs: spend this phone's kept network and hand-off settings,
   or be walked through them first. It is only the person's to give while there is a kept network a device would admit —
   ticked, greyed, and saying under itself that this run stops for the network form and where a network can be kept
   instead — the form this press is about to open, or the **Settings** tab in the bar below. A locked control that says
   only that it is locked leaves the reader to find the way out, and there are two of them here.
   An unticked box on a phone with nothing usable behind it sends a run straight at a blank network form,
   which reads as a broken control rather than a phone with nothing to spend, and a box that refuses to move without
   saying it is disabled reads the same way; a hidden row, by contrast, would leave the screen silent about a decision
   it has just made. The same rule decides both halves — the screen draws the answer from what it already shows, and the
   press reads the kept file itself, so a network forgotten behind the app still sends that press to the form and the
   line under the box says so. The tick carries onto the form it opens, so the screen never shows one answer while
   intending another. A day of bench work is one device after another on the same Wi-Fi, and the two screens between the
   code and the wire are the same two screens every time; nobody should have to clear a control that defaults to *show
   me the screens* in order to stop looking at them.

4. The network form arrives filled: the set this phone keeps, or, with nothing kept, the network this phone is
   connected to — whose password is not readable from a connection and still has to be typed. A name already in the
   field is left there, because a typed name was typed for a reason; *Use current network* is the press that discards
   one, and it asks first. The block is the same editor the Settings tab and the introduction draw — one widget, one
   validation, one convention for what is typed and what is kept — so **Scan network QR code** is the name field's own
   trailing icon here too, and the cipher is a choice of **WPA2 / WPA3** or **Open** rather than a box about whether a
   password goes at all: the device works the real security out from the length of the key and the broadcasts it hears
   (§11.9.7.3), so what the choice states is only whether a key goes, and it is stated anyway because the form has to
   send something. A scanned code (`WIFI:T:WPA;S:…;P:…;H:false;;`, with the escaping and the older `SSID=`/`TYPE=`/
   `PWD=` spellings accepted) writes the name, the key, the security choice and the hidden flag in one read, on the
   run's form and on the kept-network draft alike. The code is the whole answer for the network it names: a scanned key
   replaces one half-typed rather than merging with it, while country code and device location keep their values,
   because they say where the device sits and not how it joins. A code that names a secured network and carries no
   key, a code with no name, and a name past 32 characters each answer with their own sentence under the field they
   were read into; typing, and the phone's own scan list, keep working. The passphrase stays masked, with a reveal
   control — a mistyped key fails silently as an authentication refusal otherwise.
   Say where the device will sit, indoor or outdoor. That selection is what goes out, unless the device publishes a
   fixed `LocationCapability` that disagrees with it: a device fixed to indoor has exactly one legal value, its handler
   refuses anything else, and the run then sends what the device can hold and says so on the trail instead of collecting
   a refusal. Matter has no broadcast flag — `AddOrUpdateWiFiNetwork` carries
   `SSID | Credentials | Breadcrumb` and nothing else (`network-commissioning-cluster.xml`) — so a hidden network is
   provisioned identically, only the name comes from your keyboard. Tick *Hidden network* so the app does not flag the SSID as
   missing from the scan the *device* performed.

   The three controls under the fields write the set this phone keeps, in this app's own private storage
   (`shared_prefs/wifi-credentials.xml` — readable only to this uid, encrypted at rest by the platform's file-based
   encryption, and gone with *Clear storage*): **Save** keeps what the form holds, **Revert** puts the kept set back
   into the fields, **Forget** deletes the file and is dim while there is none. Saving overwrites what was kept,
   because the form fills one network and `AddOrUpdateWiFiNetwork` carries one, and the answer says so when the name
   it replaced was a different one. Country code and device location are not part of the kept set: they say where the
   device will sit, not how it joins. A save is held to the rules the run applies anyway — a name the device will
   accept, and a passphrase length §11.9.7.3 admits — so the store cannot come to hold a credential that only fails
   once the pairing code has been spent; a merely blank password is accepted, since a network whose key is not to hand
   is a real thing to keep, and the run still refuses to send it until one is typed.
5. Watch the run. The screen states progress and not messages: a ring drawn as far round as the run has *finished*
   against the steps it intends to walk, that same figure as a percentage in the middle of it, and underneath it the
   step it is on — *Connecting to the device over Bluetooth*, *Reading what the device supports*, *Opening the
   commissioning transaction*, *Asking the device which networks it can see*, *Joining your network*, *Giving the
   device its new identity*, *Asking the device to keep the network for good*, *Opening a commissioning window for the
   next app*. A step is not counted until the run moves off it, so the figure is 0 while the first one is under way
   and reaches 100% only once the run has ended; it only ever grows, because a run that walks a refused association
   back to the scan has not undone the arm or the credentials it already sent; and the plan it is counted against is
   this run's own, so a run asked to end the device's wait is scored against the eight steps it planned and not the
   eleven a committing run plans. Joining
   is asynchronous — the device answers `ConnectNetwork`
   whenever the association finishes, up to the `ConnectMaxTimeSeconds` it advertises — so that step is the one that
   can sit unchanged for a minute, and its own words on the screen are what say that a silent minute is the device
   working rather than the run having stopped. Everything the run learns is still said, on the trail in
   `adb logcat` under `matterble-run` (§*"Usage"*, drive mode) instead of on the screen: the joined SSID, the full
   12-bit discriminator (when the advertisement or the setup code carried it), how many networks the device could
   see, how many credential sets it stores — and then the parts this design adds: the attestation summary (DAC and PAI
   subjects and serials, and whether the certification declaration calls the VID/PID pair a test one (that is what the
   next commissioner will make of it), the fabric this run minted (fabric id, both node ids, the fabric index the device
   named, the compressed fabric id, and the fact that the root's private key has already been discarded), and the
   commit: the device's own address as it reported it through `GeneralDiagnostics` (`0x33`) and, named beside it, the
   candidate this run dialled — the two are not the same fact (§*"Interoperability notes"*) — the CASE session opened to
   that candidate, and `CommissioningComplete` answered `OK`. From that line on the credentials are in the
   device's persistent storage and **a reboot is a non-event** — the reverse of the warning this point of the list
   used to carry. Four lines are said by name rather than folded into the prose, because each is an answer to a
   question that used to be assumed: how large a message this link can carry and what the install therefore needs
   (which route the run took, and why); the window read back after it was opened — the device's own `WindowStatus`,
   `AdminFabricIndex` and `AdminVendorId`, with a vendor id that disagrees with the hand-off record's called out as
   the reason the next commissioner will reject the code (§"Stage B — opening the window"); the device's access
   control and group-table counts, read over whatever session is still alive when an operational handshake fails, in
   place of this file's old habit of blaming the operational group key (§"Interoperability notes"); and, after a
   fabric removal, the device's answer to the one event read the run asks for — logged, refused, empty, or a socket
   that went before the reply, each with its own sentence (§"Stage C — removing the throwaway fabric").
6. Hand on the pairing code. The finish screen draws it as a sticker — a QR symbol sized to the paper it sits on,
   the manual digits grouped under it for reading aloud, and a copy control beside a save-as-image — because Stage B
   is worth nothing if the parameters cannot leave the phone, and because a code that has to be read off a screen by
   somebody else's camera belongs on white paper. The record behind the code is one control deep (*Show the raw
   record*), which carries the copy control too: the sticker is a pairing artefact and it goes away once the code can
   no longer be redeemed, while the record outlives the code as the receipt of a run that ended. The commissioning
   window row is that code's clock, so the row is drawn with the sticker and goes with it rather than outliving it,
   and the countdown stops at zero instead of running up from the deadline: the device closing the window is the
   event, and how long ago it did so is a fact the record carries rather than a number to watch. The code itself is an
   ordinary Matter pairing code — a *new* passcode and a *new* discriminator, under the throwaway fabric's vendor id —
   so any commissioner takes it, and the verifier the window command wrote into the device is deliberately not part of
   it (§"Stage B"). What only this app knows travels beside it: the device's address and port, the PBKDF parameters as
   sent, the wall-clock deadline the window lapses at, and the fabric index Stage C will remove. The whole record can
   also be POSTed to the server; that is a convenience, and the printed code is the contract.
7. Commission it on the server, pointed at the **address** rather than at a browse. A known address makes matter.js
   skip discovery and every mDNS step, and its step-18 CASE reconnect reuses that same address
   (`REVIEW-FINDINGS.md:451-456`, `:471-476`) — which is what gets a second commissioner across a router that does not
   reflect multicast. The call is the one that server already speaks:
   `commission_on_network {setup_pin_code, filter_type: 2, filter: <discriminator>, ip_addr}`, or
   `commission_with_code {code, network_only: true}` with the QR text itself. Two refusals that will read as the
   phone's fault belong to the server: an untrusted or test DAC chain, decided by its attestation policy and its DCL
   flags, and any non-`OK` `ArmFailSafe` answer, which it turns into a fatal error with no `BusyWithOtherAdmin` case
   (§"Stage B"; `REVIEW-FINDINGS.md:467`, `:484`).
8. Remove the temporary fabric, from the phone. The control is enabled by evidence and not by the user having
   finished talking: the server reports its commit *and* the device confirms it, read as `CommissionedFabrics`
   greater than 1 over this run's own fabric. `RemoveFabric` answers and then drops the session it arrived on, which
   is the expected shape of success rather than a dropped link. If the second commissioner never arrives, the same
   screen keeps *Open the window again*, *Remove the temporary fabric* and *Forget this device*, and the first two
   need neither Bluetooth nor another press of the pairing button — the device has been operational since the commit.

The finish screen is a state with a name rather than a score: *committed, hand-off open*; *committed, hand-off
lapsed*; *committed, second fabric in, removal owed*; *committed and cleaned up*; and — for a device that cannot be
handed on — *staged and held*, which is the whole of the previous design kept on as a fallback with a sentence
explaining why it was taken, split in two by what the device did to a run that asked to be let go: *staged, then given
up* is owed an accepted zero-second arm, and a refused one is *staged; the device kept the transaction*, because the
staged network and the armed timer both stand until they expire and the unit is claimable by nobody until then. The two
switches that used to be offered at the end of every run go with that change:
*Send `CommissioningComplete`* stops being an advanced option and becomes the default path, and *End the fail-safe
here* stays where it belongs — the give-up for a failure inside Stage A, before anything can be committed
(§"What a run that stops part-way leaves").

The run and its ending are one screen, and the ring belongs to the run rather than to the ending. While a run is on
the wire the arc is its plan — the steps it intended, the steps it closed out, the one it is standing on — and an
ending has no plan left to measure, so the ending is named where the ring was instead of scored by it. What that means
drawn: a run that ended owing this screen nothing keeps the ring, filled and under a check, with the state's name
under it; a run that ended still owing a press or a pairing code to hand over gives the ring's space to the rows,
because the sticker's own size cap and a 300 dp circle are asking for the same fold, and a code somebody has to
photograph off a screen cannot be below the fold. A failure keeps the ring frozen where the run stopped, because where
a run stopped is the first fact about it. The arc's colour says the same answer in the screen's other channel: the
scheme's own error where the run halted on a fault, the palette's fixed green where the device is left commissioned on
a fabric this run installed, and a resting tone where it left a wait or a receipt — the glyph and the named ending
underneath say it in shape and in words, so a colour nobody reads costs nobody a fact. Which endings owe something is
one table over the nine names above: the five
that leave a hand-off, a window or a fabric behind put their rows on the screen, and the four that leave a wait or a
receipt put them one press deep under *What this run left behind*. Older passages below and in the tabs' sections say
*the finish screen* for what this paragraph calls the ending; the state names are the same either way.

Two readings of one run cannot be allowed to disagree, so the card quotes the device wherever the device spoke. A join
is confirmed by reading `Networks` back and comparing it with the SSID that was sent: a device that reports itself on a
different network fails the run with both names in the sentence, and a device that accepts the join command and publishes
none of the join attributes leaves the card saying the network was *asked for* and that the device never said which one
it took, rather than reading the typed name back as the device's own answer. A run that stops part-way keeps the step it
stopped on and puts one sentence about the failure on the card — the device's raw status name and its numeric value are
trail lines, not a second and third copy of the same clause — and a failure at the network steps carries the network form
itself as *Change the network*, because *Retry* alone sends the same wrong passphrase down the same wire again.

The bar at the foot of the screen holds two other tabs, and the flow above is what the first of them shows. The bar is
drawn at its content's height rather than the component's fixed one: at a large system font setting a tab's word wraps,
and a clipped tail is an unreadable tab name in exactly the setting where reading it is owed most.

**Commissioning** is that flow: wherever a run has got to, that is the screen the tab shows. Pressing the tab while a
run is on the wire leaves it alone — a tab press has no business throwing away a commissioning mid-flight. Pressing it
when a run has *finished* goes back to Bluetooth discovery, because the finish card is about a device somebody else
owns now and the tab is how a person reaches the next one. Every way out of a run retires the run's own answers — its
failure card, its progress, its hand-off and its wire notices — because those answers belong to a device that is somebody
else's problem now, and a card that survives the press that walked away from the run it reports reappears beside the next
run's progress ring. The two retirements differ by one question, *whose answer is this*: leaving a *device* also retires
the pairing code it was typed with, the network the run was given and every notice either field produced (a second device
picked off the scan list and submitted with the first device's code in the field spends a PASE handshake on a verifier the
new device never issued, which reads as a broken device and not as a stale field), while a run's failure card sent back to
the network form to correct a passphrase keeps that form standing — *Retry* has to be able to send a corrected credential
and not an empty one. What neither takes is what the phone's own answer: the kept credential, the paired server, the kept
fabrics, the diagnostic switches, whose whole purpose is the bench loop that re-runs one device with one option changed,
and the code this phone holds against each device, kept precisely for the run after this one — a device retired from the
screen is not a device whose label has become readable again.

**Settings** holds the two things this phone keeps between runs. The kept network is edited there as its own draft, which
opens filled with what the file holds — the fields are the statement of what is kept, and no description above them can
fall behind it. Its helpers come first and the name they write comes last: this phone's own connection, the radio's
scan and a router's code all fill the SSID field, and that field — which carries the code scan in its own trailing
slot, as the password below it carries its reveal control — closes the group. Whether the network broadcasts and which
cipher it uses follow, unlabelled, then the key, then the file's three answers. The draft edits deliberately *not* the
commissioning form's fields: looking
at what is saved must not rewrite a passphrase a finger is part-way through typing on the form. *Revert* is the other
direction — it discards what was typed here and puts back what the file holds, which is the only answer to *what was
saved before I started changing things*. The second half of the screen pairs this phone with a Home Assistant, and it
is built so that neither of the two secrets is something a person transcribes: *Find my Home Assistant* browses the LAN
for the instance's own announcement
and lists what answers, and a listed card opens that instance's authorization page in a tab attached to this app's
window, which comes back with an access token minted for this app and revocable by name on the instance's own Security
page. The page stays in the browser's process — the password never passes through this app — while the window in front
of the person stays this app's, which is the arrangement the Nextcloud and GitHub mobile apps use for the same shape of
login. A captive tab is a thing a browser has to choose to ship, so the hand-off to the default browser remains as the
fallback and the run's trail records which of the two happened. The answer comes back to *this phone*: the app listens
on one of its own loopback ports and tells the instance that the port is the client, so no redirect has to be registered
anywhere and no domain has to be verified — an announcement is a claim about a machine rather than a route to one, so the
address is asked whether it answers before any window is opened, and a press that would have opened a spinning tab is
answered with the address quoted on this screen instead. The address field is the way in for an instance off this LAN,
behind a path a browse cannot see, or announced at an address only its own machine can reach; the token field is the way
in for a phone with no browser to borrow. Both remain, and an address is still checked when it is saved rather than when
it is used, because a hand-off that fails for want of a scheme fails minutes after the keypress that caused it and the
field is in front of you now. Opening the tab refills both editors from what the phone keeps and retires the answers about
the draft that was on screen: a saved notice and a refused delivery both describe an address this refill has just
replaced. The
editors are refilled rather than left as they were because they are views of stored state: a screen that kept showing last
run's half-typed address after a save elsewhere is a screen disagreeing with the file it is standing on.

Reclaiming the front at the moment the answer arrives is the part the platform fights: a background app may bring
itself forward only against a grant it already holds, and this bench (a Pixel 6a of November 2026) refused the direct
launch, the creation-time PendingIntent flag and the send-time allowed mode alike — `Background activity launch
blocked`, one of them printed as `resultIfPiSenderAllowsBal: BAL_BLOCK` — while honoring exactly one exemption, an app
holding *Display over other apps*. The grant routes are kept because they are free and other builds honor them; when
the overlay grant is missing the sign-in still completes and the trail says the window may not come back by itself.

There is one door: an address and a token, and the `matterble_handoff` event fired on that instance's own bus, where an
automation with an event trigger is already listening. Nothing else about the route is asked, because nothing else about
it is this app's to know. What is kept sits in `shared_prefs/home-assistant.xml`, the same class of app-private,
encrypted-at-rest storage as the Wi-Fi passphrase, because an instance's uuid, announced name and token are credentials;
*Disconnect* takes the route and the announcement that came with it, and costs a route rather than a secret the device
cares about. It asks first, the way *Clear the list* below does: an address and a token go in one press. The same two
presses guard *Forget* over the kept network, whose file is the only copy of a passphrase the person typed once and
whose button sits under a form it is easy to be standing in front of. The confirmed press empties that draft as well:
it is the file's own statement, and a deleted network's name still in the field is a *Save* waiting to put it back —
while the run's half-typed worksheet, being another network's set, keeps its text.
Every answer these controls produce prints at the foot of the section, in the colour a refusal deserves and with the
server's own words quoted under the sentence this app has for it: not in the trail below the fold, where a saved server
and a refused one both looked like a screen that had not been pressed. What an answer can mean is read from what is kept
as well: a `401` to a request that left with no credential is the server asking for one, which is a thing to add rather
than a thing that is broken, and a server that answers with no token behind it is one this phone can reach and ask
nothing of. An answer that comes back good says nothing the paired card does not already carry as a reading, except the
one thing a card cannot say about itself: *Test* answers with *Success* in a green of its own — a button that dims and
then undims is a claim about the wire, not an answer — and fades it a few seconds later, because a positive that stays
is one a person learns to skim. That green is a colour resource rather than a scheme slot because the palette here is
taken from the wallpaper, and `primary`, the slot this app otherwise reads as *worked*, is the colour the button above
the word is painted in. Only *no Matter integration* keeps a sentence of its own, because that is the one thing this
screen cannot fix and the server can.

**History** lists the runs this phone finished, newest first: when it happened, how it ended — the same words the finish
screen used, because a row and the screen it came from cannot be allowed to disagree — the identity the run saw, the
network the device was given, the fabric this phone still holds, the address and port, the pairing code, and, once it has
been asked, what a hand-off server answered. A row is written when a run *ends* and not when it starts, so nothing on
this screen is a promise about a device still being talked to; a field the run never learned is left off the row rather
than printed as a zero, which is the same reason the finish screen has nine titles. The list is bounded at the newest 60
runs, oldest falling off first. *Copy* puts a row on the clipboard with its field names attached, the shape a ticket
needs; *Forget* asks first, in the words of what the row holds, and drops the row on the second press; *Clear the list*
asks once and clears on the second press, because this list is the only record those runs left on the phone. A row that
posted a hand-off keeps the record it posted, and *Resend* sits in that row's own dialog rather than on the
Settings tab: the record, the deadline it is racing and the answer a re-send got are three facts about one run, and
*the last record* on a settings screen was the version of this that could not say which run it meant. Storage is
`shared_prefs/commissioning-history.xml`, and the row counter beside the rows survives a clear so that a row cannot be
reused an id a forgotten row had.

**The code this device goes with** is a second table, smaller than the runs and keyed the other way round: one pairing
code per device, and no list of its own — it exists to fill the field. A verified code is written against the device it
was verified for as soon as both halves are in hand, whichever of them arrived second (the interactive flow has a device
before it has a code, and drive mode parses a code and then finds a device to aim it at), and selecting that device
again opens the pairing-code screen with the field already full and the moment that code was verified on the line under
it, which is the one fact that says whether to trust a remembered code. The key is the address the device was heard on
and the discriminator that outlives an address, because a radio that picked a new one is still the same switch; one row
per device, so correcting a mistyped code replaces the wrong row rather than pairing the table with it, and a code
pressed *through* the beacon's disagreement is not written at all — a row written over the device's own advertisement
would be the next run's wrong answer arriving already filled in. `shared_prefs/device-codes.xml`, bounded at the newest
60 devices with the oldest falling off first, and a preference file of its own for the usual reason: emptying this table
must cost neither the runs nor the readings beside it.

Automatic hand-off is the one thing the pairing adds to the flow itself, and it is two steps with a question at the
end — the two appear in the run's plan only when the run intends a hand-off, which is the answer the run form's checkbox
gives for *that* run, defaulting to yes once this phone holds a token, and settled when the run starts. It is never
written to storage: a decline made to keep one bench run's device is not a policy for the installation, which is what
the kept setting this replaced meant on the next run. A run that ends with a window open, with that answer yes, sends
its record by the carrier the kept settings derive and then asks the server, over `GET /api/websocket`, to commission
the device; that path is derived from the paired base
rather than typed, because an address ending in `/api` is Home Assistant's REST root and a proxied instance lives under
a prefix of its own (`socketPathOf`). The Matter verbs live on that socket and in no service registry, and Android
ships no WebSocket client through API 36, so the upgrade, the frame mask and the
`auth_required`/`auth`/`auth_ok` exchange are hand-rolled here for the same reason the Bluetooth transport is
(`handoff/HomeAssistantSocket.kt`). Only the pin and, when the record has one, the address go: `setup_discriminator` is
listed in the command schema and refused at runtime.

The event carrier is verified differently, because it answers nothing back. `fire_event`'s own `success: true` says only
that the bus took the record, so the socket subscribes to `automation_triggered` *before* firing and treats the answer
that comes back inside the wait as the only word available on whether an automation was listening at all; an event that
fired with nothing behind it is reported as a missing listener rather than as a failed fire, because the fire is the part
this app controls. One more command on that socket serves the same screen: `get_services` is how the paired card's
*Test* press answers whether the Matter integration is loaded — with no way to ask a config flow politely, the service
registry is the question.

What the socket answers is the attempt itself and not an acknowledgement of it. Measured against the bench server on
2026-11-10 (Matter integration loaded): `auth_ok`, the command, and 192 s before the result frame came back
`success: false` carrying the server's own "node discovery failed" sentence — a device that is advertising answers in
seconds, a device that never shows up answers when the server's discovery budget runs out, so the read behind the
command waits minutes rather than seconds. The run then asks the device rather than trusting the server: once the
server has said it succeeded, it reads the unfiltered
`CommissionedFabrics` on a budget — 24 readings over two minutes, each one written to the trail
(`commission/FabricInventory.kt`) — and gives up this phone's fabric only once that count has grown past the one fabric
the run installed. The two-fabric gate stays on with nobody behind it to override, which is what a gate is for: a device
still counting one fabric has not been taken, and removing then uncommissions it instead of handing it over. A take that
ends without the device coming for it leaves the fabric where it is and the run's row saying `HA_TAKE_UNCLAIMED`, with
Stage C owed on the finish screen exactly as it was before any of this existed.

The printed code is unaffected — the finish screen still shows and copies the record, and the hand-off is a courtesy to
whatever is listening, not a replacement for the code. *Refused* is not *delivered*, and neither is a thing a status
line can say: the bus answers only for having taken the record, and whether anything was listening behind it is what the
subscription above is for. Every answer this app can get — accepted, refused, or silence, with the server's and the
device's
own words quoted — goes both onto the screen that asked and onto that run's row on the History tab, because an hour later
the row is where somebody looking back will read it. A run that opened no window sends nothing and says why on the trail
rather than on a screen the run is not on.

A row whose run went on to take its own fabric back has spent the code it recorded. The rule is one rule, stated once
over the stored outcome code and read by both ends of the app: the finish screen stops printing the pairing-code
sticker and the commissioning-window row with it as soon as the run's exit is `CLEANED_UP`, the History record
replaces its window and code lines with one spent line, and the copied block stops emitting `window-until:` and
`pairing-code:` for a hand-off
nobody can take. The fields stay in the entry — they are the receipt of a run that happened — and the block says
`code: spent` rather than dropping them silently, because a pasted record missing two fields reads as a broken record
and not as a finished run.

To drive the same flow from a shell instead of the screen — the natural shape for a device that has to be reset by
hand between attempts — launch the activity with extras:

```
adb shell am start -n app.matterble.debug/app.matterble.ui.MainActivity \
  --es qr 'MT:…' --es ssid MyWifi --es passphrase secret \
  [--es security wpa] [--es location indoor] [--ez expire true] [--el timeout 600000] \
  [--ez tolerate_no_case true] [--ez probe_case_variants true]

adb shell am start -n app.matterble.debug/app.matterble.ui.MainActivity \
  --ez cleanup_only true --es address 172.16.4.81 \
  --es fabric_blob '<exported record>'                 # Stage C; the blob names the fabric, and is optional

adb shell am start -n app.matterble.debug/app.matterble.ui.MainActivity \
  --ez take true --el pin 23201356 --es address 172.16.4.81    # the hand-off socket leg on its own
```

| Extra | Meaning | Status |
| --- | --- | --- |
| `qr`, `ssid`, `passphrase`, `security`, `location` | the forms' values; `qr` is present or no run starts | live |
| `timeout` | the discovery wait in milliseconds — how a run is armed *before* the device is put into pairing mode | live |
| `expire` | give up: install no fabric and open no window, then expire the transaction at the end of the run so the staged network goes back with it (§11.9.8.3, §11.10.7.2.2) | live |
| `complete` | whether a run that minted no fabric of its own still sends `CommissioningComplete` — the legacy single-session commit, over the commissioning session, where §11.10.7.6 refuses it by design. On by default; `--ez complete false` is the Stage-A-only diagnostic on the one device shape that mints no fabric: one publishing no commissioning-window command | live |
| `tolerate_no_case` | commit over the commissioning session when the operational CASE handshake is refused, instead of stopping the run there — the escape for firmware lenient about the commit's session type, or for a responder too deaf to answer CASE | live |
| `probe_case_variants` | after a refused handshake, offer the CASE destination identifier derived a different way on each further attempt and report every answer: the only question that tells a device hashing one digest input differently from a device holding no key to hash at all | live |
| `cleanup_only`, `address`, `fabric_blob`, `handoff_record`, `remove` | the removal bench: reach a fabric over the network and take it back (§"Stage C"). `fabric_blob` names the fabric and goes through the store's own import; without it the leg mints a throwaway one at `address`, which is what makes the leg a round-trip rather than a read of whatever is stored. `handoff_record` only feeds the finish screen's rendering of a record; it selects nothing. `remove false` stops after the round-trip and the rendering | live |
| `take`, `pin`, `address` | the socket leg on its own: ask the configured server, over its websocket, to commission `pin` at `address` — no run, no device in pairing mode, and the server's answer is the thing under test. A token with no Matter rights, a command the server does not know, and a server that takes the job are three different verdicts on the trail; the answer is the *end* of a pairing attempt rather than an acknowledgement of one, so this leg waits minutes before it records silence | live |
| `hold` | the retired behaviour, which runs when the device publishes no commissioning-window command at all and is selected by nothing otherwise: a device that publishes one is committed, because the commit is this design's path | live as `complete false`, on that device shape |
| `window` | force `basic` or `enhanced` instead of deriving the Stage B mode from the device's `AcceptedCommandList` | design |
| `handoff` | — | superseded: the server to post to is configured on the Settings tab and kept on the phone, so a drive-mode run posts to the same address a screen run would (`--es` for it is deliberately absent: a run that handed a record to an address nobody saved would be answering to a server nobody configured) |

Every field lands in the same state the forms fill, and the trail arrives on `adb logcat` under `matterble-run`, so
the screen never has to be watched. Traced payloads keep the credential out of that log — an
`AddOrUpdateWiFiNetwork` is printed as the SSID's first character and the length of its key, which is §13.6's point
about handing credentials over a channel that is not yet secure — and the same redaction has to cover a certificate,
a verifier and a fabric key, none of which belong in a log either. Runtime permissions must already be granted
(`install -g`), because a permission dialog needs a finger. Keep the screen on (`adb shell svc power stayon true`) —
Android defers an unfiltered scan while it is off, which only bites up to the commit; past that the run is a network
client, and so is the phone's Bluetooth auto-off timeout (`settings get global bluetooth_off_timeout`) no longer part
of it. A scripted run holds the screen itself while it is on the wire, so `stayon` is needed for the gaps a bench leaves
open rather than for the run. The activity re-reads the intent on delivery, so `am start -S` on its own starts another run; `am force-stop`
immediately before a start is worse than nothing, because its deferred task removal kills the process the start just
created.

## Layout

| Path | Contents |
| --- | --- |
| `protocol/` | Pure-Kotlin Matter stack, no Android types: TLV codec, message/exchange headers, BTP framing, SPAKE2+ PASE and CASE (`securechannel/`), interaction-model client, the cluster clients under `cluster/` — `NetworkCommissioning`, `GeneralCommissioning`, `GeneralDiagnostics`, `OperationalCredentials`, `AdministratorCommissioning` — the Matter certificate profile and fabric material under `credentials/`, the attestation/NOCSR/attestation-declaration readers, the staged commit and the hand-off and removal stages under `commission/`, setup-payload parsing and writing. What sits above a single exchange is a session table (`msg/Exchange.kt`), because one run now holds a PASE session, a CASE session, and the fail-safe context that ties them |
| `protocol/src/main/kotlin/app/matterble/protocol/transport/MatterLink.kt` | The one interface the stack needs from a transport — message-oriented and Android-free, which is why the UDP link Stage A's steps 18–20 need is an implementation rather than a refactor. The app implements it over GATT today; tests over an in-memory link |
| `protocol/src/test/kotlin/app/matterble/protocol/testdev/` | A simulated commissionable device (device-side SPAKE2+ verifier, secure-channel and CASE responder, fail-safe state machine, fabric slots, cluster behaviour) used by the end-to-end tests. It answers the credential commands the way the server side of this SDK tree does — a status where the server sends a status, `FAILSAFE_REQUIRED` where it requires one, the fabric index adopted into the session that installed it — and it serves either generation of the window commands' fail-safe guard, which the two firmware generations disagree about, so the commit path and the hand-off path are both tested rather than asserted |
| `app/src/main/java/app/matterble/ble/` | BLE scanning and the GATT + BTP link implementation |
| `app/src/main/java/app/matterble/wifi/` | Wi-Fi form rules (credential legality, security mapping), the router-label QR payload read as the one network it names, phone-side SSID pre-fill, and the credential set kept on the phone |
| `app/src/main/java/app/matterble/fabric/` | *(Stage A)* the fabric material a committed run leaves behind: app-private, encrypted at rest only by the platform's file-based encryption, and the only way back to a device that has already been commissioned — hand-off record, window re-open, `RemoveFabric` |
| `app/src/main/java/app/matterble/handoff/` | The hand-off server as one paired thing and as several requests: base URL rules and the app-private store that keeps them; the discovery model and the NSD browser that read an instance's own `_home-assistant._tcp` announcement (`InstanceDiscovery.kt` holds every decision with no Android in it, `InstanceBrowser.kt` is the thin `NsdManager` wrapper and the multicast lock it needs); the OAuth2 authorization-code-plus-PKCE exchange that turns an instance's login page into a token (`SignIn.kt`, and `SignInListener.kt` beside it: a public client with no registered secret and no domain to verify because the redirect target is a port this phone binds and answers itself, one request and one page, no manifest entry); the one status request over `HttpURLConnection` — `GET /api/`, one header, and a status code — and the bare TCP connect ahead of a browser being handed to an address; and the websocket client that asks the same server to come and take the device, hand-rolled because Android ships none through API 36 (`HomeAssistantSocket.kt`: the upgrade, the frame mask both directions, the `auth_required`/`auth`/`auth_ok` exchange, and the commands this app speaks on that socket). Each answer is classified into took-it / refused / denied / silence before any of it is said on a screen |
| `app/src/main/java/app/matterble/history/` | The commissioning history: one row per finished run, keyed by the store's own counter rather than by the clock (two runs can end in one millisecond), stored as one flat preference file beside the credential, device-code and fabric stores — one file per store, so *Clear the list* costs a phone its memory of runs and nothing else |
| `app/src/main/java/app/matterble/setup/` | The introduction: the two bits it keeps in its own preference file — that the person has been through it, and that the nearby-devices dialog was ever answered, which is the one fact Android cannot report back and the only thing that separates *never asked* from *refused for good* — beside the Android-free table that turns grants, adapter state, the phone's auto-off timeout, the kept credential, the hand-off settings and those bits into the rows a screen shows. Rows are derived and never stored, so the checklist cannot be caught disagreeing with the Settings tab beside it. `SetupCodeShape.kt` holds the shape the pairing-code field promises its reader, which is deliberately narrower than what the parser accepts, and `DeviceCodeStore.kt` the one pairing code this phone holds per device — a third preference file, keyed by the beacon's address and by the discriminator that outlives it, and the reason the pairing-code field can arrive full |
| `app/src/main/java/app/matterble/json/` | The JSON this app *writes* — escaping shared by the record a user copies and the hand-off this app posts, so a control character cannot reach a wire by way of a second escape function |
| `app/src/main/java/app/matterble/ui/` | Compose screens — including the introduction the app opens on while its gate is closed, and the two editors its rows open — the bottom bar over them, ViewModel, permission handling; the run and its ending are one screen, whose ending states are the ones listed in §"Usage", and the tabs' rules — what a press does to a run in mid-flight, and what it does to one that has finished — are the ones stated there |
| `.reference/chip/` | Scratch clone of the upstream SDK used to check constants, field tags and server-side preconditions (built as `out/linux-x64-chip-tool/chip-tool`, not shipped): a shallow single-commit clone of `project-chip/connectedhomeip` master, `84f451b5…` dated 2026-10-31, so its data model is **newer** than Core R1.4. Where a section number and that tree disagree, the spec clause is the authority and the tree is the second opinion; note also that the cluster files other documents here quote as `*-server.cpp` are now `*Cluster.cpp` / `*Logic.cpp` |

## Known limits

- Ethernet devices are not handled. Thread devices are provisioned over BLE like Wi-Fi ones: paste the border
  router's active operational dataset (`ot-ctl dataset active -x` prints it; hex, base64, or a JSON `dataset` field
  are all read), and the run stages it with `AddOrUpdateThreadNetwork` and joins by the extended PAN ID the device
  names the network by. A device whose `FeatureMap` says no Thread bit is warned about and asked anyway, the way the
  Wi-Fi run warns about a missing Wi-Fi bit.
- Device attestation is trusted, not verified: no Device Attestation Root Certificate is shipped, so the DAC the
  device presents is parsed, and used to check the attestation and NOCSR signatures, but never chained to a known
  root. Under this design that is a decision rather than a hole — the fabric it authorises is deleted at the end of
  the run, PASE was authenticated by the setup passcode, and the commissioner that keeps the device applies its own
  policy to the same chain. What it costs is that a device with a test or revoked DAC can be committed here and
  refused next door, which is exactly why the trail prints the certification declaration's verdict on the VID/PID
  pair at step 14.
- The form of the SPAKE2+ confirmation check is the point-based one, not the transcript form: `cB` is compared with
  `HMAC(Kcb, pA)` (`crypto/Spake2p.kt`, `expectedConfirmation`), which is what this app's own device simulator
  produces, and not with the Merkle-tree-of-session-parameters form the reference implementation has computed since
  Matter 1.1. A firmware that follows the reference therefore fails confirmation and the run reports a rejected
  passcode it did not get wrong — unmeasured on hardware, because the bench unit answers the point form. The check
  lands after the keys are derived and before the session is announced, so a refused device never becomes a session.
- The throwaway fabric is a real fabric while it exists. Another ecosystem may show it as an unfamiliar
  administrator until Stage C removes it; `SupportedFabrics` is 5 on several ports where the SDK default is 16; and a
  device built with a single fabric slot cannot take this flow at all. That last one is `M12`, and it is the
  assumption most likely to be wrong about a given product.
- The hand-off window is short by rule, not by choice: 3 minutes minimum and 15 minutes maximum once a device holds
  a fabric (`CommissioningWindowManager.cpp:335-348`), and the 48-hour ceiling needs extended advertising on a device
  holding *no* fabric — which a committed device is not. Re-running Stage B is cheap and is the intended remedy for
  a deadline the user misses.
- Nothing this app keeps is presented to Android's backup, cloud or device-to-device. `android:allowBackup="false"` in
  the manifest, with no extraction rules behind it, is a decision rather than a default left alone: the Wi-Fi
  credential, the paired server's address, uuid and token, the commissioning history and every fabric's material
  are ordinary `SharedPreferences` files in credential-encrypted storage, so a backup would carry the passphrase, the
  token, and both private keys of every fabric this phone still vouches for — base64 CBOR, protected at rest by the
  platform's file-based encryption and by nothing this app controls. The introduction's flag is in the same class of
  file, so a new device or a *Clear storage* shows the introduction again — correct, since the phone then knows
  nothing, and the reason the surface has to stay short enough to be worth reading twice.
- Stages B and C do not survive a lost phone, an uninstall, or *Clear storage*. The fabric material is app-private and
  the screen has no export control — the store's import remains as drive mode's door, not as the user's way back — so a
  fabric left behind by a wiped phone can be reclaimed only by a factory reset. This is the same failure this file
  already documented for a commissioner that loses its fabric; the design does not remove it, it moves it to a window of
  minutes and gives the user two controls inside that window.
- The camera is optional for both codes it reads: the pairing code can be pasted or typed, and a network whose QR code
  the phone cannot read — a crumpled label, a router page on a phone screen at an angle, a payload carrying no `S:`
  field at all — leaves the form exactly as it was and says what the payload was not. Some router codes carry no
  `P:` for a WPA network, and an enterprise (`EAP`) code names a network this form has nowhere to give a client
  identity for: the first fills the name and asks for the key, the second fills the name and raises the same 802.1X
  warning the beacon list raises for it.
- A device that drops its BLE link the moment it associates (`ConnectNetwork`) can look like a failure mid-command;
  the app reads the device's reported failure reason where it can and says so. Under this design there is a second
  reason to care: the read that follows the join is the one that names the address every later step connects to, and
  a run that cannot get it falls back to the device's operational DNS-SD record
  rather than guessing at a lease.
