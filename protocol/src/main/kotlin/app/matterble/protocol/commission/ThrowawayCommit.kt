package app.matterble.protocol.commission

import app.matterble.protocol.MatterException
import app.matterble.protocol.cluster.Clusters
import app.matterble.protocol.cluster.CommandStatus
import app.matterble.protocol.cluster.CommissioningError
import app.matterble.protocol.cluster.GeneralCommissioningClient
import app.matterble.protocol.cluster.GroupKeyManagementClient
import app.matterble.protocol.cluster.NodeOperationalCertStatus
import app.matterble.protocol.cluster.OperationalCredentialsClient
import app.matterble.protocol.credentials.DestinationIdVariants
import app.matterble.protocol.credentials.FabricMaterial
import app.matterble.protocol.credentials.MatterCertificates
import app.matterble.protocol.credentials.MatterTlvCertificate
import app.matterble.protocol.crypto.MatterCrypto
import app.matterble.protocol.im.ImClient
import app.matterble.protocol.msg.ImStatus
import app.matterble.protocol.msg.SecureSession
import app.matterble.protocol.net.MATTER_PORT
import app.matterble.protocol.toHex
import app.matterble.protocol.transport.MatterLink
import app.matterble.protocol.transport.UdpMatterLink

/**
 * Stage A's second half: the fabric, the commit, and nothing else. Steps 14-15 are [AttestationExchange] and
 * the window is [HandoffStage]; this class is the part that changes what the device holds. It runs over the
 * run's existing PASE session, in the order the spec forces, and every ordering rule here is a refusal the
 * trail has to be able to name: - **An armed fail-safe.** `CSRRequest`, `AddTrustedRootCertificate` and
 * `AddNOC` each require one whose recorded fabric index equals the accessing index
 * (`Status::FailsafeRequired`, `OperationalCredentialsCluster.cpp:472` and `:742`, with
 * `FailSafeContext::MatchesFabricIndex` plain equality, `FailSafeContext.h:93-97`). Over PASE both sides are
 * the undefined index, which is what makes the sequence legal on a Bluetooth session at all. `AddNOC` is what
 * rewrites that index to the new fabric (`FailSafeContext::SetAddNocCommandInvoked`,
 * `FailSafeContext.h:52-56`), and the rewritten index is the one step 19 has to arrive on - which is why the
 * commit is over CASE. - **The root before the NOC.** `AddNOC` in a context where `AddTrustedRootCertificate`
 * has not been invoked is answered `NOCResponse{InvalidNOC}` (`OperationalCredentialsCluster.cpp:482`), so
 * the two are never reordered. - **The commit is a fabric-scoped command, so it arrives on a CASE session.**
 * §"Stage A - committing, over the Bluetooth session" records the two refusals this rule replaced, for two different
 * reasons; [commit] now reaches the command only over the session whose type satisfies it.
*/
class ThrowawayCommit(
    private val im: ImClient,
    private val session: SecureSession,
    private val onProgress: (ProvisionEvent) -> Unit = {},
) {
    /** What the commit is being done for: the device's identity, and where to reach it. */
    data class Request(
        /** The device's vendor id, from its advertisement; null when nothing advertised one. */
        val deviceVendorId: Int?,
        /** And its product id, same. */
        val deviceProductId: Int?,
        /** The address read at step 13: where CASE connects. */
        val address: String,
        /** The Matter port; a device that answers elsewhere has already been refused by the port probe. */
        val port: Int = MATTER_PORT,
        /**
         * How to reach [address]: null opens a UDP socket, which is what a phone with a route to the joined network
         * does; a caller with the device on a link it already holds passes a factory for that link instead.
         */
        val linkFactory: ((String, Int) -> MatterLink)? = null,
        /**
         * True when [linkFactory] hands back a link the caller owns - the Bluetooth link the run is still standing
         * on, in the case where the install could not ride it. A refused handshake then leaves that transport alone
         * instead of closing the one link the run had left to report the refusal over.
         */
        val borrowsLink: Boolean = false,
        /**
         * The lease to ask the device for over the commissioning session before the operational handshake begins, as
         * the reference's `CASEFailsafeTimerSeconds`: the transaction has to outlast the handshake attempts and the
         * command behind them, and the extension goes out on the session this run holds rather than the one the
         * handshake may open, because the lease belongs to the transaction and a second service may be the one that
         * finishes the handshake (`AutoCommissioning.cpp:713-732`). Null asks for nothing - correct where
         * [armedFailSafeSeconds] already covers the window, since an extension can only lengthen a lease.
         */
        val caseFailsafeSeconds: Int? = null,
        /** The lease this run already armed, so an extension that would not lengthen it is skipped and said so. */
        val armedFailSafeSeconds: Int? = null,
        /** The `Breadcrumb` of the extension above: the value the transaction was armed with. */
        val failSafeBreadcrumb: Long = 1,
        /**
         * Commit over the commissioning session when the handshake is refused, which is what this run did before the
         * commit's session type was read as the refusal it is. Kept because it is a real device shape - a firmware
         * lenient about the type accepts the command on the session that installed the fabric - and because a bench run
         * that must place a fabric despite a deaf responder needs the escape named rather than the ordering silently
         * dropped.
         */
        val tolerateNoCase: Boolean = false,
        /**
         * After a refusal, ask again with the destination identifier derived a different way on each attempt
         * ([DestinationIdVariants]). A device that cannot match a fabric names none of the digest's inputs, so this is
         * the only question that can tell a firmware hashing one input differently from a firmware that has no readable
         * key at all - and it costs one datagram per variant.
         */
        val probeCaseVariants: Boolean = false,
    )

    /**
     * What a Stage A run left behind. [fabric] is non-null from the moment `AddNOC` succeeds, which is earlier than
     * the commit on purpose: the fabric exists the instant the device installs it, and a run that dies in between
     * has to be able to say what it would have to remove.
     */
    data class Commitment(
        val fabric: FabricMaterial,
        /**
         * The session Stage B travels on, established once the completion has made the fabric operative: either the
         * one that carried the commit when the device left it open and the commit was refused, or - for every run
         * that committed - a handshake asked for afterwards, on the reading that a window belongs to a fabric that
         * is no longer tentative (F-36). Null with [committed] true is a state with content: the device refused the
         * session the hand-off needs, the fabric stays, and the owed step is the finish screen's re-open.
         */
        val operational: OperationalAccess?,
        /** True when the device accepted `CommissioningComplete`: the network is committed, not tentative. */
        val committed: Boolean,
        /** The device's answer to `CommissioningComplete`, null when the run never got to ask. */
        val completion: CommandStatus?,
    ) {
        /**
         * Which row of §"What a run that stops part-way leaves" this outcome stands in, before any window is
         * asked for. `NoFailSafe` says the transaction is gone, and §11.10.7.2.2 takes the pending fabric back
         * with it: nothing this run staged persists, which is where a run that never installed a certificate
         * stands too. Every other refusal leaves the installed fabric on the device pending commit - retryable
         * over the network once the cause is gone, without putting the device back in pairing mode - and nothing
         * at all is committed, so the row is the pending one and not the row for a device that accepted the
         * command but refused the window. Both the refusal trail and the caller's `stoppedAt` read this outcome
         * through the one mapping.
         */
        val stop: RunStop get() = when {
            committed -> RunStop.COMMITTED_WITHOUT_WINDOW
            completion?.code == CommissioningError.NO_FAIL_SAFE -> RunStop.BEFORE_COMMIT
            else -> RunStop.FABRIC_PENDING
        }
    }

    /**
     * What [stage] leaves behind: the fabric as the device now records it, and the request the certificate was
     * minted from. Held as a value rather than in this object because the two halves of a run can be separated by a
     * network association, and a half-run's state belongs in its caller.
     */
    data class Staged(
        val fabric: FabricMaterial,
        val certificateRequest: CertificationRequest,
    )

    /**
     * Steps 14 through 17 - attestation, the signing request, the root and the NOC, then the label - on
     * [fabricMaterial], a fabric the caller made with [FabricMaterial.generate] because the caller is the one that
     * has to keep it afterwards.
     *
     * This is the half of Stage A a transport either carries or does not: one invoke holding two certificates, which
     * is the message the link measurement in [Commissioner] decides a route for. It is legal on any session with a
     * fail-safe armed, the commissioning session among them, because the accessing fabric index and the armed one
     * are then both the undefined index. The commit that follows is fabric-scoped, and [commit] decides which session
     * carries it: the device's adoption of the fabric index makes this one a candidate, and CASE the other.
     */
    suspend fun stage(fabricMaterial: FabricMaterial): Staged {
        val credentials = OperationalCredentialsClient(im)
        val exchange = AttestationExchange(credentials, session, onProgress)
        val attestation = exchange.collect(MatterCrypto.randomBytes(AttestationExchange.NONCE_LENGTH))
        val csr = exchange.requestCsr(
            csrNonce = MatterCrypto.randomBytes(AttestationExchange.NONCE_LENGTH),
            chain = attestation,
            expectedFabricId = fabricMaterial.fabricId,
            expectedNodeId = fabricMaterial.deviceNodeId,
        )
        val installed = install(fabricMaterial, csr, credentials)
        identityKey(installed)
        name(installed, credentials)
        // The device's own record of the fabric this run just staged, read back over the session that installed it.
        // `no shared trust roots` is a verdict on the fabric record and not on the handshake (`CASESession.cpp:934-938`),
        // and every input that lookup uses - the stored root, the fabric id, the node id - is an attribute this
        // session can read. Whether device and run disagree about any of them is answerable here, before the
        // handshake, instead of by comparing notes with a second controller after a failed one.
        stagedFabric(installed, credentials)
        return Staged(installed, csr)
    }

    /**
     * Steps 18b and 19: the operational session, the commit, and then the session the hand-off runs on.
     *
     * The order is the reference's and the device enforces it: the session is established before the commit
     * (`AutoCommissioner.cpp:644-685`, where the network steps hand over to `kEvictPreviousCaseSessions`, then
     * `kFindOperationalForCommissioningComplete`, then `kSendComplete`) because the commit handler tests the session's
     * *type* and answers anything that is not CASE with `InvalidAuthentication` (2), beside the fail-safe's fabric-index
     * match (`GeneralCommissioningCluster.cpp:529-540`). Committing on the session this run already holds does not test
     * that rule, it loses to it: `AddNOC` makes the device adopt the new fabric index into that session
     * (`OperationalCredentialsCluster.cpp:543-547`) and adoption changes the index and never the type
     * (`SecureSession.h:227-237`), so the index half is satisfied and the type half is not.
     *
     * Two things the reference does around that pair, which this class now does with it: the fail-safe is extended
     * over the session this run holds before the handshake begins - deliberately on that session, since the lease
     * belongs to the transaction rather than to whatever transport finishes it, and the reference allows the
     * extension to fail because shortening a lease is the one harm it can do (`AutoCommissioner.cpp:713-732`) - and
     * the session that carried the commit is not the one the next stage is asked on, because the commit closes it
     * and the fabric it proves was tentative when it was established. The second is the ordering F-36 measured; see
     * the block after [complete] for what the device said both ways.
     *
     * A refused handshake on the commit's own session costs the run rather than one attempt, which is the reference's
     * shape as well: it has no path that commits outside CASE, so where this app hedged it fails commissioning at
     * `kFindOperationalForCommissioningComplete`. The caller's mapping of that failure to [RunStop.FABRIC_PENDING] is
     * accurate - the fabric is pending, the armed fail-safe will delete it, and the device keeps its own network. A
     * refusal of the session asked for *after* the commit costs the window only, and [RunStop.COMMITTED_WITHOUT_WINDOW]
     * is the row for it: the device is committed and the command to re-open needs no radio.
     */
    suspend fun commit(staged: Staged, request: Request): Commitment {
        val installed = staged.fabric
        extendFailSafe(request)
        var operational: OperationalAccess? = try {
            openOperational(installed, request, staged.certificateRequest.subjectPublicKey)
        } catch (refusal: MatterException) {
            if (!request.tolerateNoCase) throw refusal
            emit(
                ProvisionEvent.Trace(
                    "no operational session (${refusal.message}); the commit goes out on the commissioning session, " +
                        "which a device reading its own handler strictly will refuse for the session's type",
                ),
            )
            null
        }
        val completion = complete(operational?.im ?: im, installed)
        if (completion?.isSuccess == true) {
            // A window does not go out on the session that carried its commit. §5.5 has the commit close that
            // session, and the fabric it authenticates was still tentative when the handshake proved it - the
            // `AddNOC` that adoption rests on is written back only by the completion (`FailSafeContext.cpp:192`,
            // `OperationalCredentialsCluster.cpp:1139-1200`). That ordering is what this run measured on a Leviton
            // switch on 2026-11-09 (`REVIEW-FINDINGS.md` F-36): the open was answered `Success` on the commit's own
            // session and the device still advertised `CM=0` minutes later, while the identical command over a
            // session established after the completion opened a window the cluster read-back and the DNS-SD
            // announcement both confirmed. Stage B is the same command from the same fabric either way, so the
            // session's history is the difference the device is answering, and this run stops offering it one.
            // The finish screen's re-open has always asked for a session on a committed fabric; now so does the run,
            // which retires the tolerated-commit branch that used to do this only as an escape.
            val carried = operational
            emit(
                ProvisionEvent.Trace(
                    if (carried == null) {
                        "committed on the commissioning session, which the commit then closed; the hand-off asks " +
                            "for an operational session now that the fabric is committed"
                    } else if (request.borrowsLink) {
                        "the commit is over the session that carried it; the hand-off asks for a fresh one, because " +
                            "the window has to be opened by a fabric that is no longer tentative, and the link under " +
                            "that session is borrowed, so it stays up for the handshake behind it"
                    } else {
                        "the commit is over the session that carried it and the session goes with it; the hand-off " +
                            "asks for a fresh one, because the window has to be opened by a fabric that is no " +
                            "longer tentative"
                    },
                ),
            )
            // A link this class borrowed is not its to close: the fresh handshake has to be minted on that
            // transport, and a run that kills the link it commissioned over cannot report the refusal that killing
            // it caused. The same ownership rule `OperationalAccess.open` applies when a handshake fails - a minted
            // link is ours to close, a borrowed one is only ours to stop using.
            if (carried != null && !request.borrowsLink) carried.close("the commit is over this session")
            // A refusal here costs the window and nothing else: the fabric is committed, the device is on the
            // user's network, and the next action is the finish screen's re-open, which asks for this session again
            // with no Bluetooth and no button press.
            operational = runCatching { openOperational(installed, request, subjectPublicKey = null) }
                .onFailure { refusal ->
                    emit(
                        ProvisionEvent.Warning(
                            "the device refused the operational session the hand-off needs (" +
                                (refusal.message ?: refusal.javaClass.simpleName) + "); the fabric stays committed " +
                                "and this run hands over no window, so the window is a re-open away",
                        ),
                    )
                }
                .getOrNull()
        }
        return Commitment(
            fabric = installed.copy(
                deviceAddress = operational?.address ?: request.address,
                devicePort = request.port,
            ),
            operational = operational,
            committed = completion?.isSuccess == true,
            completion = completion,
        )
    }

    /**
     * The CASE handshake on the fabric [material], which is the session the commit has to arrive on.
     *
     * Without [Request.probeCaseVariants] this is the reference's three attempts at the same derivation, each a fresh
     * handshake. With it the run offers one digest per variant instead, because a device that refused the first is not
     * telling the run to knock louder, it is telling it the digest did not match - and the variants are the only way to
     * hear which input the device hashes differently. [subjectPublicKey] is the key the device asked to be certified,
     * which the variant list needs and nothing here else does.
     *
     * @throws MatterException naming the last answer received, which is what the caller reports and maps to a stop.
     */
    private suspend fun openOperational(
        material: FabricMaterial,
        request: Request,
        subjectPublicKey: ByteArray?,
    ): OperationalAccess {
        val linkFactory = request.linkFactory ?: { host, service -> UdpMatterLink(host, service) }
        val report: (String) -> (Int, Throwable) -> Unit = { subject ->
            { attempt, failure ->
                emit(
                    ProvisionEvent.Trace(
                        "CASE attempt $attempt ${subject} refused: ${failure.message ?: failure.javaClass.simpleName}",
                    ),
                )
            }
        }
        if (!request.probeCaseVariants) {
            return established(
                OperationalAccess.open(
                    material, request.address, request.port,
                    linkFactory = linkFactory, borrowsLink = request.borrowsLink,
                    attempts = OperationalAccess.CASE_ATTEMPTS,
                    onRefusal = report("on this fabric's own derivation"),
                ),
                variant = null,
            )
        }
        var last: MatterException? = null
        for (variant in DestinationIdVariants.forFabric(material, subjectPublicKey)) {
            try {
                return established(
                    OperationalAccess.open(
                        material, request.address, request.port,
                        linkFactory = linkFactory, borrowsLink = request.borrowsLink,
                        attempts = 1,
                        onRefusal = report("offered with ${variant.difference}"),
                        destinationIdFor = variant.derive,
                    ),
                    variant = variant,
                )
            } catch (failure: MatterException) {
                last = failure
            }
        }
        throw last ?: MatterException("no destination identifier variant was offered, so CASE was never attempted")
    }

    /** Reports the session the trail owes, and says loudly when the device accepted a digest that was not this run's own. */
    private fun established(access: OperationalAccess, variant: DestinationIdVariants?): OperationalAccess {
        emit(
            ProvisionEvent.CaseEstablished(
                address = access.address,
                port = access.fabric.devicePort,
                peerSessionId = access.session.peerSessionId,
            ),
        )
        if (variant != null && variant.name != "control") {
            emit(
                ProvisionEvent.Trace(
                    "the device answered Sigma2 to a digest computed with ${variant.difference}: it hashes that input " +
                        "differently from this run, and the run now knows which reading to send from here on",
                ),
            )
        }
        return access
    }

    /**
     * The fail-safe extension in front of the handshake. Tolerant by contract: a device that refuses it, or answers a
     * command this run cannot read, leaves the lease this run already armed standing, which is the reference's own
     * reasoning at `AutoCommissioner.cpp:725-726`. An extension that would not lengthen the armed lease is skipped and
     * said so rather than sent, because a shorter lease is the only way this step can hurt.
     */
    private suspend fun extendFailSafe(request: Request) {
        val asked = request.caseFailsafeSeconds ?: return
        val armed = request.armedFailSafeSeconds
        if (armed != null && asked <= armed) {
            emit(
                ProvisionEvent.Trace(
                    "no fail-safe extension asked for: the armed ${armed}s already covers the handshake attempts and " +
                        "the command behind them, and an extension cannot lengthen a lease it is shorter than",
                ),
            )
            return
        }
        val status = runCatching {
            GeneralCommissioningClient(im).armFailSafe(asked, request.failSafeBreadcrumb)
        }.getOrNull()
        emit(
            ProvisionEvent.FailSafeExtended(
                from = armed ?: 0,
                to = asked,
                reason = if (status?.isSuccess == true) {
                    "extended for the operational handshake"
                } else {
                    "asked for the operational handshake and the device refused it; the armed lease stands"
                },
            ),
        )
    }

    /**
     * Step 16: the root first, then the NOC, with no intermediate - `ICACValue` is optional and
     * `FabricTable::VerifyCredentials` loads one only when it is present (`FabricTable.cpp:412-428`).
     *
     * @return the fabric material as the device now knows it: the NOC this app signed, plus the fabric index the
     *   device named, which is what Stage C has to remove.
     */
    private suspend fun install(
        material: FabricMaterial,
        csr: CertificationRequest,
        credentials: OperationalCredentialsClient,
    ): FabricMaterial {
        val noc = material.mintDeviceCertificate(csr.subjectPublicKey)
        // What the receiving handler measures is the byte count in the field, whichever certificate form the field
        // arrives in (`OperationalCredentialsCluster.cpp:466`, `:758`), and the Matter TLV form is the one that bound
        // was sized for; the same 400-byte bound gates the CASE handshake, whose chain validator reads nothing but
        // TLV. So every wire field carries TLV and the fabric record keeps DER for itself — converting is not
        // repackaging: the TLV form's signature covers the TLV encoding of the signed fields, so both certificates
        // are re-signed — and the issuer of both is this fabric's own root, whose private key the material already
        // carries because it minted the leaves.
        val rootWire = MatterTlvCertificate.encodeTlv(material.rootCertificate, material.rootPrivateKey)
        val nocWire = MatterTlvCertificate.encodeTlv(noc, material.rootPrivateKey)
        val oversized = listOf("root" to rootWire, "NOC" to nocWire)
            .firstOrNull { it.second.size > MatterTlvCertificate.MAX_CERTIFICATE_TLV_BYTES }
        if (oversized != null) {
            throw MatterException(
                "the ${oversized.first} this run would send is ${oversized.second.size} bytes of Matter TLV and the " +
                    "device compares received bytes against ${MatterTlvCertificate.MAX_CERTIFICATE_TLV_BYTES} " +
                    "(OperationalCredentialsCluster.cpp:466, :758): the minted chain does not fit the field it has to " +
                    "travel in, in the form with the fewest wrappers",
            )
        }
        // Both forms' sizes, before either is handed to the device: whether a firmware accepts a fabric install is a
        // question about the whole message, and this line is the only record of what this run put on the wire and of
        // what it kept for itself.
        emit(
            ProvisionEvent.Trace(
                "the chain to install: " +
                    "${rootWire.size} bytes of root and ${nocWire.size} of NOC as Matter TLV " +
                    "(DER forms of this mint are ${material.rootCertificate.size} and ${noc.size}, and the record " +
                    "keeps those)",
            ),
        )
        emit(
            ProvisionEvent.Trace(
                "the IPK this run hands to AddNOC: ${material.identityProtectionKey.toHex(" ")}",
            ),
        )
        val root = credentials.addTrustedRootCertificate(rootWire)
        if (!root.isSuccess) {
            throw MatterException(
                refusalSentence(
                    "the device refused AddTrustedRootCertificate (${root.describe(CommissioningError::name)})",
                    wireLimitClause(rootWire),
                    trustedRootCommandClause(),
                    "with no root installed it will not accept a NOC either, so nothing is pending yet",
                ),
            )
        }
        val installed = credentials.addNoc(
            noc = nocWire,
            ipk = material.identityProtectionKey,
            caseAdminSubject = material.adminNodeId,
            adminVendorId = material.vendorId,
        )
        if (!installed.isSuccess) {
            throw MatterException(
                refusalSentence(
                    installed.describe(),
                    wireLimitClause(nocWire),
                    describeFabricRefusal(installed),
                ),
            )
        }
        val fabricIndex = installed.fabricIndex ?: credentials.currentFabricIndex() ?: 0
        emit(
            ProvisionEvent.FabricInstalled(
                fabricIndex = fabricIndex,
                fabricId = material.fabricId,
                vendorId = material.vendorId,
                label = material.label,
            ),
        )
        return material.copy(deviceCertificate = noc, deviceFabricIndex = fabricIndex)
    }

    /**
     * Step 16a: `KeySetWrite` on Group Key Management, the identity protection key handed to the device a second
     * time through the door the cluster itself provides, and a read-back of the key sets the device then reports.
     *
     * §11.4.2.1 defines a fabric's identity protection key as an operational group key under key-set id 0; this run
     * has already handed those sixteen bytes over once, as `AddNOC`'s `IPKValue`. The bench unit keeps them
     * (`AddNOC` accepted, its `Fabrics` entry carries every other field byte for byte) and does not use them: a
     * destination identifier computed over them is refused as an unknown fabric on three consecutively minted
     * fabrics (2026-11-07, 13:31 / 13:39 / 13:44), which is not a mistake a device makes three times. Its
     * `AcceptedCommandList` names `KeySetWrite`, so the key has one remaining way into a device that reads its keys
     * from the group table: this command. Whether that is where this firmware looks is what the handshake that
     * follows answers, which is why a refusal here warns and does not fail the run - the device's next message is a
     * better witness than this one's status.
     *
     * The write is fabric-scoped and needs the fabric `install` just created, so it sits between that and the
     * cosmetic label; a device that does not serve the cluster pays one status for the attempt.
     *
     * What the first attempt on the unit produced, at 14:07:32 on 2026-11-07: the invocation was acknowledged at
     * the message layer and never answered, and the frame it acknowledged carried a start time of 0 - the value the
     * cluster's validator reads as an absent field, so the run had sent a command that firmware following the spec
     * is obliged to refuse and then read the silence as a refusal. Both halves are corrected in
     * [GroupKeyManagementClient.writeIdentityProtectionKey]; the acknowledgement is why the report below is built
     * from the read-back and not from the write's own status.
     */
    private suspend fun identityKey(material: FabricMaterial) {
        val groups = GroupKeyManagementClient(im)
        val written = runCatching { groups.writeIdentityProtectionKey(material.identityProtectionKey) }
        val status = written.getOrNull()
        val refusal = when {
            status == null -> written.exceptionOrNull()?.message ?: "the device stopped short of answering"
            // Group Key Management has no status enum of its own; a refusal this cluster answers is either an
            // interaction-model code or a number with no table to name it, and the trail says which of those it is.
            !status.isSuccess -> (
                if (status.interactionModelStatus) "interaction model ${ImStatus.name(status.code)}"
                else "group-cluster status 0x%02X".format(status.code)
                ) + status.debugText.takeIf { it.isNotBlank() }
                ?.let { ": ${it.take(120)}" }.orEmpty()
            else -> null
        }
        if (refusal != null) {
            emit(
                ProvisionEvent.Warning(
                    "the device refused the identity protection key as a group key set ($refusal); the fabric is " +
                        "installed with the key in the field AddNOC carries, and the handshake that follows will " +
                        "say whether that is where this firmware looks",
                ),
            )
            return
        }
        val held = runCatching { groups.keySetIds() }.getOrNull()
        emit(
            ProvisionEvent.Trace(
                when {
                    // The exchange settled with a status or a bare acknowledgement and no response body, so the
                    // read-back is the only account of the write that came out of the device rather than out of
                    // this run's own send buffer.
                    held == null ->
                        "the device settled the identity protection key write without answering, and would not say " +
                            "which key sets it holds; the handshake is the remaining witness"
                    held.isEmpty() ->
                        "the device settled the identity protection key write and still reports no key set of its " +
                            "own; the handshake will say whether it can use a key it will not list"
                    else ->
                        "the device settled the identity protection key write and reports key sets " +
                            held.joinToString(", ") + " for this fabric"
                },
            ),
        )
    }

    /**
     * Step 17: `UpdateFabricLabel`, the cluster's own field for saying which fabric a foreign one is (§"The throwaway
     * fabric", labelling), sent as a command a device may settle with nothing but a status or an acknowledgement. The
     * step is cosmetic however it goes wrong: a refusal - `LabelConflict` among them - is reported, an acknowledgement
     * that sent no response is reported as that and not as a name set, and so is silence. The bench unit gave this
     * silence on 2026-11-06 and a bare Standalone Ack on 2026-11-07; either way the response never arrived, and
     * waiting for one burned the whole response floor of a cosmetic step while the fail-safe around it ran down - a
     * run that had *already installed its fabric* arriving at the commit with seconds to spare because a name was
     * being awaited. Nothing about a name is worth abandoning a commit that is one command away.
     */
    private suspend fun name(material: FabricMaterial, credentials: OperationalCredentialsClient) {
        val labelled = runCatching { credentials.updateFabricLabel(material.label) }
        val result = labelled.getOrNull()
        if (result?.isSuccess == true) {
            val wording = if (result.answered) {
                "the fabric is labelled \"" + material.label + "\""
            } else {
                // An acknowledgement says the command was received, not that the name was kept; a trail that
                // claims the latter off the former has the device confirming something it never said.
                "the device acknowledged the fabric label without answering; whether it took the name is " +
                    "visible only in another commissioner's UI"
            }
            emit(ProvisionEvent.Trace(wording))
            return
        }
        val detail = labelled.getOrNull()?.describe()
            ?: "no answer - ${labelled.exceptionOrNull()?.message ?: "the device stopped short of responding"}"
        emit(
            ProvisionEvent.Warning(
                "the device left the fabric unnamed ($detail); the fabric is installed and will read as an unnamed " +
                    "foreign administrator in another commissioner's UI, which is a cosmetic problem and not a reason " +
                    "to abandon the run",
            ),
        )
    }

    /**
     * Step 18a: read the staged fabric back over the commissioning session and record what the device kept. An empty
     * list, a refused read and a mismatch are each reported as themselves: this is the device's view on the record,
     * not a gate, and a run that cannot read its own fabric still has its commit to attempt.
     */
    private suspend fun stagedFabric(material: FabricMaterial, credentials: OperationalCredentialsClient) {
        val readout = runCatching { credentials.readout() }
            .onFailure {
                emit(
                    ProvisionEvent.Warning(
                        "the device refused the fabric readback (${it.message}); whether the fabric it staged is " +
                            "usable is left to the handshake that follows",
                    ),
                )
            }
            .getOrNull() ?: return
        val roots = runCatching { credentials.trustedRootCertificates() }.getOrNull().orEmpty()
        val listed = readout.fabrics.firstOrNull { it.fabricIndex == (material.deviceFabricIndex ?: 0) }
        val clauses = buildList {
            add(
                "the device reports ${readout.commissioned ?: "no count of"} commissioned fabric" +
                    "(s) and ${roots.size} stored root certificate(s)",
            )
            if (listed == null) {
                add("the fabric this run installed is not in the list it read back")
            } else {
                add(compared("fabric id", idHex(material.fabricId), listed.fabricId?.let(::idHex)))
                add(compared("node id", idHex(material.deviceNodeId), listed.nodeId?.let(::idHex)))
                add(
                    compared(
                        "root public key",
                        "${material.rootPublicKey.size} bytes",
                        listed.rootPublicKey?.let {
                            if (it.contentEquals(material.rootPublicKey)) {
                                "${it.size} bytes, the same bytes"
                            } else {
                                "${it.size} bytes, other bytes"
                            }
                        },
                    ),
                )
            }
        }
        emit(ProvisionEvent.Trace(clauses.joinToString("; ") + "; this is the record a CASE lookup has to match"))
    }

    /** One input, this run's value and the device's - or the absence of one, which is a finding too. */
    private fun compared(name: String, mine: String, theirs: String?): String = when {
        theirs == null -> "$name: this run sent $mine, the device's entry carries none"
        theirs == mine -> "$name: $mine, the same on both sides"
        else -> "$name: this run sent $mine, the device reads back $theirs"
    }

    private fun idHex(value: Long?): String = value?.let { "0x%016X".format(it) } ?: "none"

    /**
     * Step 19: the commit - the one command of Stage A whose refusal changes what the user has to do next. It goes out
     * on the session it is handed, which [commit] decides; the two defined refusals are kept apart because they mean
     * opposite things. `NoFailSafe` (3) says the transaction this run armed is gone and a pending fabric went with it
     * (`GeneralCommissioningCluster.cpp:467-473`); `InvalidAuthentication` (2) says the device will not commit a
     * fabric on the session it was sent over (`:529-540`) - and after [commit] has tried the session that installed
     * the fabric as well as a CASE session, that refusal is the device declining the adoption of
     * `OperationalCredentialsCluster.cpp:545-548`, not this run arriving on the wrong transport.
     */
    private suspend fun complete(im: ImClient, material: FabricMaterial): CommandStatus? {
        emit(ProvisionEvent.CompletingCommissioning)
        val completion = runCatching {
            GeneralCommissioningClient(im).commissioningComplete()
        }.getOrNull()
        if (completion?.isSuccess == true) {
            emit(ProvisionEvent.Committed(fabricIndex = material.deviceFabricIndex ?: 0))
        } else {
            // Which row of §"What a run that stops part-way leaves" this refusal is - asked of the one
            // mapping, the one the caller's `stoppedAt` will report too.
            emit(
                ProvisionEvent.CommitRefused(
                    commitRefusal(completion),
                    Commitment(material, null, committed = false, completion = completion).stop,
                ),
            )
        }
        return completion
    }

    /** Which refusal `CommissioningComplete` was, in the words the user has to act on. */
    private fun commitRefusal(completion: CommandStatus?): String = when {
        completion == null ->
            "the device never answered CommissioningComplete; the network stays tentative and the fail-safe will " +
                "revert it, exactly as it would have before this app ever committed anything"
        completion.code == CommissioningError.NO_FAIL_SAFE ->
            "the device answered NoFailSafe: the fail-safe this run armed has expired, and the fabric that was " +
                "pending went back with it - the user's network is intact and the transaction has to be armed again"
        completion.code == CommissioningError.INVALID_AUTHENTICATION ->
            "the device answered InvalidAuthentication: the commit went out over CASE where a session could be built, " +
                "and over the session that installed the fabric where it could not, and the device will not commit a " +
                "fabric on a session it has not adopted the fabric into (§11.10.7.6; the PASE branch of " +
                "OperationalCredentialsCluster.cpp:545-548 is the adoption this run counted on)"
        completion.code == CommissioningError.BUSY_WITH_OTHER_ADMIN ->
            "the device answered BusyWithOtherAdmin: another commissioner holds the transaction"
        else -> completion.describe(CommissioningError::name)
    }

    /**
     * One readable sentence out of a refusal: the status as the device named it, then whatever this run can add about
     * it. Each clause arrives written to stand alone, with its own trailing separator, and concatenating them as they
     * came welded a status to a byte count - a 242-byte refusal reached the trail as "was rejectedthe field carried",
     * and an empty clause left a doubled separator behind.
     */
    private fun refusalSentence(status: String, vararg clauses: String): String =
        clauses.filter { it.isNotBlank() }.fold(status) { sentence, clause ->
            val piece = clause.trim().removePrefix(";").trim().trimEnd(';', ' ')
            "$sentence; ${piece.replaceFirstChar(Char::lowercaseChar)}"
        }

    /**
     * Whether the refused certificate was over the length this firmware measures. The same status arrives either way:
     * with two statements later when `ValidateChipRCAC` rejects the certificate's shape (`:769`, with the rules at
     * `:1116-1143`), and also the status a cluster answers a command it has no handler for. So the size belongs in
     * the trail and the verdict does not: the bound is applied to received bytes in whichever form they arrive
     * (`OperationalCredentialsCluster.cpp:466`, `:758`), the reference implementation commissions DER certificates of
     * 416 to 561 bytes against those same handlers every day, and a refusal that arrives with the sent bytes *inside*
     * the bound is evidence about the certificate or the command - which is what [trustedRootCommandClause] then asks
     * the device about. The bench recorded the same refusal twice before that distinction was written down here.
     */
    private fun wireLimitClause(wire: ByteArray): String =
        if (wire.size > MatterTlvCertificate.MAX_CERTIFICATE_TLV_BYTES) {
            "the field carried ${wire.size} bytes, past the ${MatterTlvCertificate.MAX_CERTIFICATE_TLV_BYTES} this " +
                "SDK family compares received bytes against (kMaxCHIPCertLength) though inside the " +
                "${MatterCertificates.MAX_CERTIFICATE_DER_BYTES} the larger form allows; "
        } else {
            "the field carried ${wire.size} bytes, inside that bound, so the refusal is about the certificate or the " +
                "command rather than its length; "
        }

    /**
     * Whether the device implements the trusted-root command at all, read from the device rather than guessed from
     * its version. `InvalidCommand` has three readings on this path - no handler, a certificate over the size the
     * handler compares against, a certificate whose shape `ValidateChipRCAC` rejects - and only the first of them is
     * answered by `AcceptedCommandList`, which is what separates "try a different certificate" from "this firmware
     * never had the command". Asking is how this app reads every other cluster's table, and a refusal is too
     * expensive to answer with a guess.
     */
    private suspend fun trustedRootCommandClause(): String {
        val commands = runCatching {
            im.acceptedCommands(Clusters.ROOT_NODE_ENDPOINT, Clusters.OPERATIONAL_CREDENTIALS)
        }.getOrDefault(emptySet())
        return when {
            commands.isEmpty() ->
                "this device publishes no AcceptedCommandList for OperationalCredentials, so the refusal's cause " +
                    "stays unreadable from the device and the size above is all the evidence there is; "
            OperationalCredentialsClient.COMMAND_ADD_TRUSTED_ROOT_CERTIFICATE in commands ->
                "the device's own AcceptedCommandList does name the trusted-root command, so it refused the " +
                    "certificate and not the command; "
            else ->
                "the device's AcceptedCommandList (" +
                commands.sorted().joinToString(" ") { "%02X".format(it) } +
                ") names no trusted-root command, so this firmware has no handler for it at any size; "
        }
    }

    /** What an `AddNOC` refusal means, one clause per status the device can answer with. */
    private fun describeFabricRefusal(result: OperationalCredentialsClient.NocResult): String =
        when (result.status) {
            NodeOperationalCertStatus.TABLE_FULL ->
                "; no fabric slot was free in spite of the pre-read, so a fabric has to be removed before this run " +
                    "can install one"
            NodeOperationalCertStatus.MISSING_CSR ->
                "; the device has no pending NOCSR key, so step 15 did not land and the run has to retry from there"
            NodeOperationalCertStatus.INVALID_NOC ->
                "; the device rejected the chain this app minted - a problem with what was minted, not with what was sent"
            NodeOperationalCertStatus.INVALID_PUBLIC_KEY ->
                "; the NOC's key does not match the device's own CSR, so the mint used the wrong subject key"
            NodeOperationalCertStatus.FABRIC_CONFLICT ->
                "; this fabric id already exists on the device, which means a run before this one committed and was " +
                    "never removed"
            NodeOperationalCertStatus.INVALID_ADMIN_SUBJECT ->
                "; the administrator subject is not a valid operational node id"
            NodeOperationalCertStatus.LABEL_CONFLICT ->
                "; another fabric already carries this label, which is a naming collision and not a refusal to install"
            else -> if (result.interactionModelStatus) "; the device refused the command itself, not the certificate" else ""
        }

    private fun emit(event: ProvisionEvent) = onProgress(event)
    companion object {
        /**
         * The fabric's label as the device will show it: 29 UTF-8 bytes, inside the 32-byte cap
         * `UpdateFabricLabel` enforces. It names the app and says the fabric is temporary, which is the content
         * the README asks for.
         */
        const val FABRIC_LABEL = "Matter BLE Provisioner (temp)"

        /** The highest vendor id a fabric may assert; above it the id is reserved to the CSA. */
        const val MAX_OPERATIONAL_VENDOR_ID = 0xFFF4

        /** Test vendor 1: what a throwaway fabric falls back to when the device's own vendor id is not usable. */
        const val FALLBACK_VENDOR_ID = 0xFFF1

        /**
         * The vendor id this app's fabric carries: the device's own when the device's own is legal
         * to assert, a test
         * vendor otherwise. Not decorative - `AddNOC`'s `AdminVendorId` is what the commissioning
         * window this fabric
         * opens announces (`AdministratorCommissioningLogic.cpp:71-74`), so the pairing code and
         * the advertisement
         * have to agree on it.
        */
        fun fabricVendorId(deviceVendorId: Int?): Int =
            deviceVendorId?.takeIf { it in 1..MAX_OPERATIONAL_VENDOR_ID } ?: FALLBACK_VENDOR_ID

        /** The product id this app's fabric carries: the device's own, or unassigned when it never advertised one. */
        fun fabricProductId(deviceProductId: Int?): Int = deviceProductId ?: 0

        /**
         * Bytes the fabric install has to put on the wire: the larger of the two certificates this fabric minted, in
         * the form the command's field carries it, plus the framing the message travels in. Measured off the mint
         * rather than assumed, because the answer decides which transport a device can be commissioned on and the
         * two certificates are not the same size. The leaf this app signs for itself is the template's other
         * instance - same fields, same widths - so its encoded size is the device NOC's, and the framing constant
         * is packet header, exchange header, MIC, BTP segment header and the command's own TLV wrappers, which
         * together are a rounding error against a certificate and a floor rather than a ceiling under it.
         */
        fun installWireBytes(material: FabricMaterial): Int {
            val root = MatterTlvCertificate.encodeTlv(material.rootCertificate, material.rootPrivateKey).size
            val leaf = MatterTlvCertificate.encodeTlv(material.adminCertificate, material.rootPrivateKey).size
            return maxOf(root, leaf) + INSTALL_MESSAGE_OVERHEAD_BYTES
        }

        private const val INSTALL_MESSAGE_OVERHEAD_BYTES = 64
    }
}