package app.matterble.ble

import android.annotation.SuppressLint
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothGattService
import android.bluetooth.BluetoothProfile
import android.content.Context
import android.os.Handler
import android.os.HandlerThread
import app.matterble.protocol.ble.MATTER_BLE_SERVICE_UUID
import app.matterble.protocol.ble.bluetoothUuid16
import app.matterble.protocol.ble.MatterGatt
import app.matterble.protocol.btp.BtpEngine
import app.matterble.protocol.transport.LinkFailure
import app.matterble.protocol.transport.MatterLink
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

/**
 * The `MatterLink` implementation over Android BLE GATT: connects to a commissionable device, performs the
 * BTP capability handshake and then frames every Matter message through [BtpEngine] — segmented with
 * Begin/Continue/End flags, sequence-managed and windowed exactly as the spec requires.
 *
 * All GATT calls and all callback dispatch share one [HandlerThread]; callbacks only hand data to
 * coroutine channels, never block. Every observable failure is surfaced as a [LinkFailure] so the
 * provisioner can map it to something the user can act on.
 */
@SuppressLint("MissingPermission") // BLUETOOTH_CONNECT is requested before any link is created.
class GattBtpLink(
    private val context: Context,
    private val device: BluetoothDevice,
    private val onLinkLog: (String) -> Unit,
) : MatterLink {

    private val engine = BtpEngine()
    // The handler keeps an escaping pump failure from reaching Android's default handler, which would kill
    // the process the moment a device drops the link.
    private val scope = CoroutineScope(
        SupervisorJob() + Dispatchers.Default + CoroutineExceptionHandler { _, error ->
            recordFailure(if (error is LinkFailure) error else LinkFailure.Protocol(error.message ?: "link pump failed"))
            runCatching { onLinkLog("link pump stopped: ${error.message}") }
        },
    )

    /** Raw frames as delivered by onCharacteristicChanged (BTP frames, handshake included). */
    private val frames = Channel<ByteArray>(Channel.UNLIMITED)

    /** Complete Matter messages reassembled by the engine. */
    private val messages = Channel<ByteArray>(Channel.UNLIMITED)

    /** One token per received frame so senders waiting on the flow window can wake up. */
    private val frameArrived = Channel<Unit>(Channel.UNLIMITED)

    private val initMutex = Mutex()
    private val sendMutex = Mutex()
    private val writeMutex = Mutex()
    private val closed = AtomicBoolean(false)

    /** Recorded once the peer or stack drops the link; pending operations fail with it. */
    private val failure = AtomicReference<LinkFailure?>()

    private var thread: HandlerThread? = null
    private var handler: Handler? = null
    private var gatt: BluetoothGatt? = null
    private var ready = false
    private var processor: Job? = null
    private var negotiatedMtu = DEFAULT_ATT_MTU

    /** True once the TX characteristic is known to deliver notifications, by CCC or by arriving data. */
    private var subscribed = false
    private var poller: Job? = null
    private var lastReadValue: ByteArray? = null
    private val readMutex = Mutex()

    private var connectDeferred: CompletableDeferred<Unit>? = null
    private var discoverDeferred: CompletableDeferred<Unit>? = null
    private var mtuDeferred: CompletableDeferred<Int>? = null
    private var cccdWriteDeferred: CompletableDeferred<Unit>? = null
    private var rpcWriteDeferred: CompletableDeferred<Unit>? = null
    private var rpcReadDeferred: CompletableDeferred<ByteArray>? = null
    private var instanceInfoReadDeferred: CompletableDeferred<ByteArray>? = null

    private var rpcTransfer: BluetoothGattCharacteristic? = null
    private var rpcResponse: BluetoothGattCharacteristic? = null

    /**
     * Sequence to acknowledge to the peer; set by the frame processor for every received windowed segment and
     * cleared by whichever path carries the acknowledgement — the next outgoing segment piggybacks it when one
     * is being sent ([send]), and otherwise [scheduleStandaloneAck] spends it on a WindowAck of its own.
     */
    @Volatile
    private var pendingAck: Int? = null

    /**
     * The running settle timer for [pendingAck]; one at a time, re-armed by each received segment and cancelled
     * by the piggyback that spends it. Guarded by the same [engine] monitor that guards the sequence numbers,
     * because both paths that touch it also take one.
     */
    private var ackTimer: Job? = null

    override val fragmentPayload: Int get() = engine.mtu

    // region GATT callback

    private val callback = object : BluetoothGattCallback() {
        override fun onConnectionStateChange(gatt: BluetoothGatt, status: Int, newState: Int) = inCallback {
            when (newState) {
                BluetoothProfile.STATE_CONNECTED -> connectDeferred?.complete(Unit)
                BluetoothProfile.STATE_DISCONNECTED -> {
                    val reason =
                        if (status == BluetoothGatt.GATT_SUCCESS) "closed by the device" else "status 0x${status.toString(16)}"
                    onLinkLog("link closed by the device ($reason)")
                    recordFailure(LinkFailure.Disconnected(reason))
                }
            }
        }

        override fun onServicesDiscovered(gatt: BluetoothGatt, status: Int) = inCallback {
            if (status == BluetoothGatt.GATT_SUCCESS) discoverDeferred?.complete(Unit)
            else discoverDeferred?.completeExceptionally(
                LinkFailure.Disconnected("service discovery failed (status 0x${status.toString(16)})"),
            )
        }

        override fun onMtuChanged(gatt: BluetoothGatt, mtu: Int, status: Int) = inCallback {
            mtuDeferred?.complete(if (status == BluetoothGatt.GATT_SUCCESS) mtu else DEFAULT_ATT_MTU)
        }

        override fun onDescriptorWrite(gatt: BluetoothGatt, descriptor: BluetoothGattDescriptor, status: Int) = inCallback {
            val deferred = cccdWriteDeferred ?: return@inCallback
            if (status == BluetoothGatt.GATT_SUCCESS) {
                deferred.complete(Unit)
            } else {
                val detail = LinkFailure.Disconnected("CCCD write rejected (status 0x${status.toString(16)})")
                onLinkLog("CCC descriptor write rejected: status 0x${status.toString(16)}")
                deferred.completeExceptionally(detail)
            }
        }

        override fun onCharacteristicWrite(gatt: BluetoothGatt, characteristic: BluetoothGattCharacteristic, status: Int) = inCallback {
            if (characteristicIsRpcTransfer(characteristic)) {
                if (status == BluetoothGatt.GATT_SUCCESS) rpcWriteDeferred?.complete(Unit)
                else rpcWriteDeferred?.completeExceptionally(
                    LinkFailure.Disconnected("GATT write failed (status 0x${status.toString(16)})"),
                )
            }
        }

        @Suppress("DEPRECATION")
        override fun onCharacteristicChanged(gatt: BluetoothGatt, characteristic: BluetoothGattCharacteristic) = inCallback {
            if (!characteristicIsRpcResponse(characteristic)) return@inCallback
            val value = characteristic.value ?: return@inCallback
            if (value.isNotEmpty()) {
                subscribed = true // a delivered notification outranks what the CCC handshake claimed
                frames.trySend(value)
            }
        }

        @Suppress("DEPRECATION")
        override fun onCharacteristicRead(gatt: BluetoothGatt, characteristic: BluetoothGattCharacteristic, status: Int) = inCallback {
            if (status != BluetoothGatt.GATT_SUCCESS) {
                val readFailure = LinkFailure.Disconnected("read failed (status 0x${status.toString(16)})")
                rpcReadDeferred?.completeExceptionally(readFailure)
                instanceInfoReadDeferred?.completeExceptionally(readFailure)
                return@inCallback
            }
            val value = characteristic.value ?: ByteArray(0)
            when {
                characteristicIsRpcResponse(characteristic) -> rpcReadDeferred?.complete(value)
                characteristicIs(characteristic, MatterGatt.INSTANCE_INFO) -> instanceInfoReadDeferred?.complete(value)
            }
        }
    }

    // endregion

    override suspend fun send(message: ByteArray) {
        ensureReady()
        sendMutex.withLock {
            var offset = 0
            var first = true
            while (offset < message.size) {
                val size = minOf(engine.mtu, message.size - offset)
                val last = offset + size >= message.size
                awaitWindowOpen()
                val (acknowledged, frame) = synchronized(engine) {
                    val owed = pendingAck
                    pendingAck = null
                    owed to engine.encodeSegment(
                        data = message.copyOfRange(offset, offset + size),
                        startOfMessage = first,
                        endOfMessage = last,
                        declaredLength = if (first) message.size else null,
                        acknowledged = owed,
                    )
                }
                if (acknowledged != null) cancelStandaloneAck()
                writeFrame(frame)
                first = false
                offset += size
            }
        }
    }

    override suspend fun receive(timeoutMillis: Long): ByteArray? {
        ensureReady()
        messages.tryReceive().getOrNull()?.let { return it }
        checkFailure()
        val message = withTimeoutOrNull(timeoutMillis) { messages.receiveCatching().getOrNull() }
        if (message == null) {
            // A dropped link while waiting is a failure; a clean timeout is not: the caller drives retries.
            checkFailure()
        }
        return message
    }

    override suspend fun close(reason: String) {
        if (!closed.compareAndSet(false, true)) return
        onLinkLog("link closing ($reason)")
        cancelStandaloneAck()
        processor?.cancel()
        poller?.cancel()
        val gattToClose = gatt
        gatt = null
        if (gattToClose != null) {
            runCatching {
                onGattThread {
                    runCatching { gattToClose.disconnect() }
                    runCatching { gattToClose.close() }
                    Unit
                }
            }
        }
        scope.cancel()
        thread?.quitSafely()
        thread = null
        handler = null
    }

    // region link establishment

    private suspend fun ensureReady() {
        if (ready) {
            checkFailure()
            return
        }
        if (closed.get()) throw LinkFailure.Disconnected("link already closed")
        initMutex.withLock {
            if (ready) return
            checkFailure()
            establishLink()
            ready = true
        }
    }

    private suspend fun establishLink() {
        startThread()
        val connect = CompletableDeferred<Unit>()
        connectDeferred = connect
        val g = onGattThread {
            device.connectGatt(context, false, callback, BluetoothDevice.TRANSPORT_LE)
                ?: throw LinkFailure.Disconnected("connectGatt() returned null")
        }
        gatt = g
        await(connect, CONNECT_TIMEOUT, "the BLE connection")
        onLinkLog("connected, discovering services")

        val discover = CompletableDeferred<Unit>()
        discoverDeferred = discover
        onGattThread { g.discoverServices() }
        await(discover, DISCOVER_TIMEOUT, "service discovery")

        locateCharacteristics()
        // Spec order (§4.17.4.3): ATT MTU exchange, then the capability request, then the subscription. The
        // device sizes its BTP segments from the MTU in force when it answers - answering after the exchange
        // made this switch offer a 17-byte fragment size, which is the mandatory MTU minus its header twice.
        requestMtu()
        performBtpHandshake()

        processor = scope.launch {
            for (frame in frames) {
                onLinkLog("← received ${frame.size}B: ${frame.hexPrefix()}")
                processFrame(frame)
                maybeReadInstanceInfo()
            }
        }
    }

    /** Accepts the 16-bit aliases (0xFFFB/0xFFFC) and falls back to the characteristic's properties. */
    private fun locateCharacteristics() {
        val service = resolveMatterService()
            ?: throw LinkFailure.NotMatterDevice("no Matter GATT service (0xFFF6 / 0xFE77 / 18EE2EF5-…)")
        val all = service.characteristics
        val transfer = all.firstOrNull { uuidIsOneOf(it.uuid, MatterGatt.RPC_TRANSFER, ALIAS_RPC_TRANSFER) }
            ?: all.firstOrNull { it.properties and WRITE_PROPERTIES != 0 && it.properties and READ_PROPERTY == 0 }
            ?: throw LinkFailure.NotMatterDevice("Matter service has no writable RPC characteristic")
        val response = all.firstOrNull { uuidIsOneOf(it.uuid, MatterGatt.RPC_RESPONSE, ALIAS_RPC_RESPONSE) }
            ?: all.firstOrNull { it.properties and (NOTIFY_PROPERTY or READ_PROPERTY) != 0 && it.properties and WRITE_PROPERTIES == 0 }
            ?: throw LinkFailure.NotMatterDevice("Matter service has no notifiable RPC characteristic")
        if (transfer.properties and WRITE_PROPERTIES == 0) {
            throw LinkFailure.NotMatterDevice("RPC characteristic ${transfer.uuid} is not writable")
        }
        rpcTransfer = transfer
        rpcResponse = response
        onLinkLog(
            "RPC characteristics: tx=${transfer.uuid} rx=${response.uuid} " +
                "(tx props 0x${transfer.properties.toString(16)}, rx props 0x${response.properties.toString(16)})",
        )
    }

    private fun resolveMatterService(): BluetoothGattService? {
        val services = gatt?.services.orEmpty()
        services.firstOrNull { uuidIsOneOf(it.uuid, MATTER_BLE_SERVICE_UUID, ALIAS_MATTER_SERVICE) }?.let { return it }
        // Some firmwares nest the RPC characteristics under a differently-labelled service.
        return services.firstOrNull { service ->
            service.characteristics.any { uuidIsOneOf(it.uuid, MatterGatt.RPC_TRANSFER, MatterGatt.RPC_RESPONSE) }
        }
    }

    private var instanceInfoRead = false

    /** At most this many bytes of a frame reach the trail; a frame shorter than the cap is quoted whole. */
    private fun ByteArray.hexPrefix(): String = take(256).joinToString(" ") { "%02X".format(it) }

    /**
     * Instance info is optional metadata, and the switch under test dropped the link when a read landed
     * immediately after the BTP handshake. It is read only once the peer has sent something: proof it is
     * engaged, and a moment when a stray GATT operation cannot spoil the exchange.
     */
    private fun maybeReadInstanceInfo() {
        if (instanceInfoRead) return
        instanceInfoRead = true
        scope.launch { readInstanceInfo() }
    }

    private suspend fun readInstanceInfo() {
        val info = gatt?.services.orEmpty()
            .flatMap { it.characteristics }
            .firstOrNull { uuidIsOneOf(it.uuid, MatterGatt.INSTANCE_INFO, ALIAS_INSTANCE_INFO) } ?: return
        val deferred = CompletableDeferred<ByteArray>()
        instanceInfoReadDeferred = deferred
        val started = onGattThread { gatt?.readCharacteristic(info) == true }
        if (!started) return
        val value = withTimeoutOrNull(READ_TIMEOUT) { runCatching { deferred.await() }.getOrNull() }
        instanceInfoReadDeferred = null
        if (value != null && value.isNotEmpty()) {
            onLinkLog("instance info: ${value.joinToString("") { (it.toInt() and 0xFF).toString(16).padStart(2, '0') }}")
        }
    }

    /** Records the ATT MTU this link is actually using in [negotiatedMtu], never below the mandatory 23. */
    private suspend fun requestMtu() {
        val deferred = CompletableDeferred<Int>()
        mtuDeferred = deferred
        val started = onGattThread { gatt?.requestMtu(REQUESTED_MTU) == true }
        val negotiated = if (!started) {
            DEFAULT_ATT_MTU
        } else {
            withTimeoutOrNull(MTU_TIMEOUT) { runCatching { deferred.await() }.getOrDefault(DEFAULT_ATT_MTU) }
                ?: DEFAULT_ATT_MTU
        }
        mtuDeferred = null
        negotiatedMtu = negotiated.coerceAtLeast(DEFAULT_ATT_MTU)
        onLinkLog("ATT MTU negotiated to $negotiatedMtu")
    }

    /**
     * BTP session establishment in the spec's order (§4.17.4.3): the capability request, then the
     * subscription, then the wait for the capability response. Polling reads start before the wait because a
     * device may answer on a readable characteristic without ever indicating.
     */
    private suspend fun performBtpHandshake() {
        val request = synchronized(engine) { engine.encodeHandshakeRequest(negotiatedMtu) }
        writeFrame(request)
        enableNotifications()
        startReadPolling()
        val response = withTimeoutOrNull(HANDSHAKE_TIMEOUT) { frames.receiveCatching().getOrNull() }
            ?: readRpcResponseOnce()
        if (response == null) checkFailure() // a disconnect during the handshake outranks a timeout
        val frame = response ?: throw LinkFailure.Timeout("the BTP handshake response")
        val offered = frame.joinToString(" ") { "%02X".format(it) }
        onLinkLog("BTP capability response: $offered")
        val mtu = synchronized(engine) { engine.acceptHandshakeResponse(frame) }
        onLinkLog(
            "BTP negotiated version ${engine.peerVersion}: segment payload $mtu bytes, " +
                "window ${engine.peerWindowSize}",
        )
    }

    /**
     * Subscribes to the TX characteristic. BTP answers are indications, but firmware disagrees about what
     * the subscription means: the switch under test refuses `0x0001` (notifications) with ATT status 0x06
     * while its characteristic carries indications. So all three CCC values are offered in turn, each with
     * a short [CCC_WRITE_TIMEOUT] because the device's patience for an unsubscribed client is shorter than
     * a GATT timeout. A refusal is not fatal - polled reads carry the exchange where the characteristic is
     * readable.
     */
    private suspend fun enableNotifications() {
        val response = rpcResponse ?: return
        onGattThread {
            gatt?.setCharacteristicNotification(response, true)
        }
        val descriptor = response.getDescriptor(CCCD_UUID)
        if (descriptor == null) {
            onLinkLog("RPC_RESPONSE has no CCC descriptor; relying on reads")
            return
        }
        val attempts = listOf(
            BluetoothGattDescriptor.ENABLE_INDICATION_VALUE,
            BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE,
            byteArrayOf(0x03, 0x00), // indications and notifications together
        )
        for (value in attempts) {
            @Suppress("DEPRECATION")
            descriptor.value = value
            val deferred = CompletableDeferred<Unit>()
            cccdWriteDeferred = deferred
            val started = onGattThread { gatt?.writeDescriptor(descriptor) == true }
            val written = started &&
                (withTimeoutOrNull(CCC_WRITE_TIMEOUT) { runCatching { deferred.await() }.isSuccess } ?: false)
            cccdWriteDeferred = null
            if (written) {
                subscribed = true
                onLinkLog("subscribed to ${response.uuid} with CCC 0x${value[0].toInt().toString(16)}")
                return
            }
            if (!started) break // the stack refused the operation itself; another value will not fare better
        }
        onLinkLog("RPC_RESPONSE refuses every CCC value; relying on reads")
    }

    /**
     * One GATT read of the TX characteristic. Reads are serialized against each other, and what they return
     * is remembered so a poll cannot hand the engine the same pending frame twice.
     */
    private suspend fun readRpcResponseOnce(): ByteArray? {
        val response = rpcResponse ?: return null
        if (response.properties and READ_PROPERTY == 0) return null
        return readMutex.withLock {
            val deferred = CompletableDeferred<ByteArray>()
            rpcReadDeferred = deferred
            val started = onGattThread { gatt?.readCharacteristic(response) == true }
            if (!started) return@withLock null
            val value = withTimeoutOrNull(READ_TIMEOUT) { runCatching { deferred.await() }.getOrNull() }
            rpcReadDeferred = null
            value?.takeIf { it.isNotEmpty() && lastReadValue?.contentEquals(it) != true }?.also { lastReadValue = it }
        }
    }

    /**
     * Firmware that refuses every CCC write still answers reads, so while the link is open the TX
     * characteristic is polled and anything it holds is fed to the engine as though it had been notified.
     * A real notification ends the polling: the subscription demonstrably works after all.
     */
    private fun startReadPolling() {
        val response = rpcResponse ?: return
        if (subscribed) return
        if (response.properties and READ_PROPERTY == 0) {
            onLinkLog("${response.uuid} is not readable: only a subscription can carry BTP responses")
            return
        }
        onLinkLog("polling ${response.uuid} every $POLL_INTERVAL_MS ms because the CCC write was refused")
        poller = scope.launch {
            while (isActive && !subscribed) {
                delay(POLL_INTERVAL_MS)
                readRpcResponseOnce()?.let { frame -> frames.trySend(frame) }
            }
        }
    }

    // endregion

    // region frame pump

    private suspend fun writeFrame(frame: ByteArray) {
        val transfer = rpcTransfer ?: throw LinkFailure.Disconnected("link dropped before a write")
        writeMutex.withLock {
            checkFailure()
            onLinkLog("→ sending ${frame.size}B: ${frame.hexPrefix()}")
            var attempts = 0
            var deferred: CompletableDeferred<Unit>? = null
            while (deferred == null && attempts < WRITE_ATTEMPTS) {
                if (attempts > 0) {
                    onLinkLog("the BLE stack refused the previous write; retrying in $WRITE_RETRY_DELAY ms")
                    delay(WRITE_RETRY_DELAY)
                }
                attempts++
                deferred = issueWrite(transfer, frame)
            }
            if (deferred == null) {
                throw LinkFailure.Disconnected("the BLE stack rejected the write $attempts times")
            }
            val confirmed = withTimeoutOrNull(WRITE_TIMEOUT) { runCatching { deferred.await() }.getOrNull() }
            rpcWriteDeferred = null
            if (confirmed == null) {
                checkFailure()
                throw LinkFailure.Timeout("the GATT write confirmation")
            }
        }
    }

    /**
     * Issues one write and returns the deferred its callback completes, or null when the stack rejected the
     * request outright. Android's GATT client carries a single operation at a time and refuses a request
     * issued a couple of milliseconds after the previous callback returned - `writeCharacteristic` then
     * returns false with no ATT exchange behind it - so a short pause and a retry is the usual remedy.
     */
    private suspend fun issueWrite(transfer: BluetoothGattCharacteristic, frame: ByteArray): CompletableDeferred<Unit>? {
        val deferred = CompletableDeferred<Unit>()
        rpcWriteDeferred = deferred
        val started = onGattThread {
            // Never assume the write mode: honour the characteristic's advertised properties.
            transfer.writeType = if (transfer.properties and BluetoothGattCharacteristic.PROPERTY_WRITE != 0) {
                BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT
            } else {
                BluetoothGattCharacteristic.WRITE_TYPE_NO_RESPONSE
            }
            @Suppress("DEPRECATION") transfer.setValue(frame)
            gatt?.writeCharacteristic(transfer) == true
        }
        if (!started) rpcWriteDeferred = null
        return if (started) deferred else null
    }

    /** Blocks while the peer's flow window is closed; only an acknowledgement from the peer reopens it. */
    private suspend fun awaitWindowOpen() {
        while (engine.windowFull) {
            checkFailure()
            val woken = withTimeoutOrNull(SEND_TIMEOUT) { frameArrived.receiveCatching().isSuccess } ?: false
            if (!woken) throw LinkFailure.Timeout("a BTP acknowledgement")
        }
    }

    private fun processFrame(frame: ByteArray) {
        var message: ByteArray? = null
        var owedAck = false
        synchronized(engine) {
            try {
                val segment = engine.decode(frame)
                // A stand-alone WindowAck consumes a sequence number too (`HandleCharacteristicReceived`
                // reads and increments before it notices the frame carries no data), and the sender's
                // `EncodeStandAloneAck` takes that sequence from `GetAndIncrementNextTxSeqNum`, which arms
                // the sender's 15-second ack-missing timer even for the acknowledgement itself
                // (`src/ble/BtpEngine.cpp:104-125`, `:189-212`). An acknowledgement owed nothing by §4.17.4
                // is therefore still owed one by the reference: the bench unit closed a live link 14.8 s
                // after its own standalone ack, waiting for the copy this peer never wrote.
                val sequence = when (segment) {
                    is BtpEngine.Segment.Windowed -> segment.sequence
                    is BtpEngine.Segment.Ack -> segment.sequence
                    else -> null // a capability exchange opens no window and so owes no acknowledgement
                }
                if (sequence != null) pendingAck = sequence
                message = engine.accept(segment)
            } catch (e: BtpEngine.ParseException) {
                // A framing error is fatal to a BTP session (§4.17.4.6): report it rather than stall on a
                // window that will never reopen.
                onLinkLog("btp: ${e.message}")
                recordFailure(LinkFailure.Protocol(e.message ?: "framing error"))
            }
        }
        // Receiving anything obliges us to acknowledge it: the peer's own transmit window stays shut until we do,
        // and what it cannot get acknowledged it sends again — a second copy of a response this run has already
        // read, arriving on a sequence the engine has no duplicate suppression for (§4.17.4.6 makes a gap
        // fatal). The acknowledgement normally rides on the next segment; when none follows, the timer below
        // spends the pending number on a WindowAck of its own.
        if (owedAck) scheduleStandaloneAck()
        if (message != null) messages.trySend(message)
        frameArrived.trySend(Unit)
    }

    /**
     * Starts the settle window during which a received segment may still be acknowledged by piggyback.
     *
     * §4.17.4 prefers the piggybacked acknowledgement because it costs nothing, and requires a stand-alone
     * WindowAck when there is no segment to carry one: the reference implements exactly that pair
     * (`BLEEndPoint::DoSendStandaloneAckMessage`, `src/ble/BLEEndPoint.cpp:874`). The delay is only the margin
     * given to the piggyback — the next command of a run usually leaves within a few milliseconds of the answer
     * it was waiting for, and a run that ends on a read has no next command at all. It has to stay well under
     * the peer's own patience: the bench unit answered a `ReadRequest` and retransmitted that answer 280 ms later
     * because nothing had acknowledged it (README, §"Interoperability notes"), which is the same shape that
     * killed two bench runs at the message layer before its standalone acknowledgement was fixed.
     * [ACK_SETTLE_MS] sits under that measurement and near the 200 ms the reference allows itself before it sends
     * a standalone acknowledgement.
     */
    private fun scheduleStandaloneAck() {
        synchronized(engine) {
            ackTimer?.cancel()
            ackTimer = scope.launch {
                delay(ACK_SETTLE_MS)
                sendStandaloneAck()
            }
        }
    }

    /** The piggyback happened: the frame that carries the number also ends the timer that was armed for it. */
    private fun cancelStandaloneAck() {
        synchronized(engine) {
            ackTimer?.cancel()
            ackTimer = null
        }
    }

    /**
     * Writes the WindowAck nothing piggybacked. The number is taken and spent under the [engine] monitor, so a
     * segment that started carrying it first wins and this becomes a no-op; the frame consumes one of our
     * transmit sequence numbers, which is what the peer's own parser does with a frame that carries an
     * acknowledgement and no data (`src/ble/BtpEngine.cpp`). Like the piggybacked case and the reference's
     * standalone ack, it is not itself retransmitted: if it is lost the peer sends its segment again, and that
     * copy is acknowledged in turn.
     */
    private suspend fun sendStandaloneAck() {
        sendMutex.withLock {
            val frame = synchronized(engine) {
                pendingAck?.also { pendingAck = null }?.let { engine.encodeAck(it) }
            } ?: return
            val written = runCatching { writeFrame(frame) }
            if (written.isFailure) {
                onLinkLog(
                    "btp: the standalone WindowAck did not reach the device: " +
                        (written.exceptionOrNull()?.message ?: "the write failed"),
                )
            }
        }
    }

    // endregion

    // region plumbing

    private fun startThread() {
        if (handler != null) return
        val t = HandlerThread("matter-gatt").also { it.start() }
        thread = t
        handler = Handler(t.looper)
    }

    private suspend fun <T> onGattThread(action: () -> T): T = suspendCancellableCoroutine { cont ->
        val h = handler ?: run {
            cont.resumeWithException(LinkFailure.Disconnected("the GATT thread is gone"))
            return@suspendCancellableCoroutine
        }
        val posted = h.post {
            try {
                cont.resume(action())
            } catch (e: Throwable) {
                cont.resumeWithException(e)
            }
        }
        if (!posted) cont.resumeWithException(LinkFailure.Disconnected("the GATT thread stopped"))
    }

    /**
     * Completing a deferred from a callback can resume its waiter inline, and the waiter's own code may
     * throw while its job is already cancelling. An exception that escapes a GATT callback lands on a
     * binder thread's default handler, and Android resolves that by killing the process - which is what
     * turned every device-side disconnect into an app crash.
     */
    private inline fun inCallback(action: () -> Unit) {
        try {
            action()
        } catch (error: Throwable) {
            failure.compareAndSet(null, error as? LinkFailure ?: LinkFailure.Disconnected("gatt callback: ${error.message}"))
            runCatching { onLinkLog("ignoring a late gatt callback: ${error.message}") }
        }
    }

    private fun recordFailure(linkFailure: LinkFailure) {
        failure.compareAndSet(null, linkFailure)
        listOfNotNull(
            connectDeferred,
            discoverDeferred,
            mtuDeferred,
            cccdWriteDeferred,
            rpcWriteDeferred,
            rpcReadDeferred,
            instanceInfoReadDeferred,
        ).filterNot(CompletableDeferred<*>::isCompleted).forEach { it.completeExceptionally(linkFailure) }
        // Drain paths stay readable; only new traffic stops. The close is deliberately cause-less: the
        // failure is recorded in `failure`, and a close cause is rethrown by `receive` — including while
        // the run is already tearing down, which is how a device disconnect was turning into a crash.
        frames.close()
        messages.close()
        frameArrived.close()
    }

    private fun checkFailure() {
        failure.get()?.let { throw it }
    }

    private suspend fun await(deferred: CompletableDeferred<Unit>, timeoutMillis: Long, action: String) {
        val result = withTimeoutOrNull(timeoutMillis) { runCatching { deferred.await() } }
            ?: throw LinkFailure.Timeout(action)
        if (result.isFailure) throw result.exceptionOrNull() ?: LinkFailure.Disconnected(action)
    }

    private fun characteristicIsRpcTransfer(characteristic: BluetoothGattCharacteristic): Boolean =
        rpcTransfer?.let { it === characteristic || uuidIsOneOf(characteristic.uuid, it.uuid) } == true

    private fun characteristicIsRpcResponse(characteristic: BluetoothGattCharacteristic): Boolean =
        rpcResponse?.let { it === characteristic || uuidIsOneOf(characteristic.uuid, it.uuid) } == true

    private fun characteristicIs(characteristic: BluetoothGattCharacteristic, uuid: UUID): Boolean =
        uuidIsOneOf(characteristic.uuid, uuid)

    private companion object {
        const val REQUESTED_MTU = 512
        const val DEFAULT_ATT_MTU = 23
        const val CONNECT_TIMEOUT = 30_000L
        const val DISCOVER_TIMEOUT = 10_000L
        const val MTU_TIMEOUT = 10_000L
        const val WRITE_TIMEOUT = 5_000L

        /** A request the stack refused outright is retried this many times in total, after [WRITE_RETRY_DELAY]. */
        const val WRITE_ATTEMPTS = 2
        const val WRITE_RETRY_DELAY = 30L
        const val READ_TIMEOUT = 5_000L

        /** Ceiling on waiting for a CCC write response; the device's own handshake patience is shorter. */
        const val CCC_WRITE_TIMEOUT = 1_200L
        const val HANDSHAKE_TIMEOUT = 5_000L
        const val SEND_TIMEOUT = 30_000L

        /**
         * How long a received segment may wait for a piggybacked acknowledgement before a WindowAck of its own
         * is written; the reasoning — the 280 ms retransmission this has to stay inside, and the reference's
         * own standalone-ack allowance — is written on [scheduleStandaloneAck].
         */
        const val ACK_SETTLE_MS = 150L

        const val WRITE_PROPERTIES =
            BluetoothGattCharacteristic.PROPERTY_WRITE or BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE
        const val READ_PROPERTY = BluetoothGattCharacteristic.PROPERTY_READ
        const val NOTIFY_PROPERTY = BluetoothGattCharacteristic.PROPERTY_NOTIFY

        val CCCD_UUID: UUID = UUID.fromString("00002902-0000-1000-8000-00805F9B34FB")

        /** Interval for reading a TX characteristic that will not notify; short enough to stay inside timeouts. */
        const val POLL_INTERVAL_MS = 200L
        /** The Bluetooth SIG assigned `0xFE77`; `0xFFF6` (CHIP-era) is the primary constant. */
        val ALIAS_MATTER_SERVICE: UUID = bluetoothUuid16(0xFE77)
        val ALIAS_INSTANCE_INFO: UUID = bluetoothUuid16(0xFFFE)
        val ALIAS_RPC_TRANSFER: UUID = bluetoothUuid16(0xFFFB)
        val ALIAS_RPC_RESPONSE: UUID = bluetoothUuid16(0xFFFC)

        /**
         * Compares GATT UUIDs across representations: devices may report the canonical 128-bit form of a
         * Bluetooth-SIG short code (`XXXX0000-aabb-ccdd-…` for the Matter ones, or the base-UUID layout
         * `0000xxxx-0000-1000-8000-00805F9B34FB` for the 16-bit aliases).
         */
        fun uuidIsOneOf(candidate: UUID, vararg expected: UUID): Boolean =
            expected.any { it == candidate || baseUuidOf(it) != null && baseUuidOf(it) == baseUuidOf(candidate) }

        /** The 16/32-bit SIG number behind a base-UUID-layout identifier, null for vendor UUIDs. */
        fun baseUuidOf(uuid: UUID): Long? {
            if (uuid.leastSignificantBits == BASE_UUID_LSB &&
                uuid.mostSignificantBits and 0x0000_FFFF_FFFF_0000L == 0x1000L
            ) {
                return uuid.mostSignificantBits ushr 32
            }
            return null
        }

        /** Short codes only match when the low field is the real base UUID, not an approximation of it. */
        private val BASE_UUID_LSB: Long = bluetoothUuid16(0).leastSignificantBits
    }
}
