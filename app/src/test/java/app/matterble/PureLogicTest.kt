package app.matterble

import app.matterble.scan.CodeKind
import app.matterble.protocol.ble.MatterAdvertisement
import app.matterble.protocol.setup.CommissioningFlow
import app.matterble.protocol.setup.SetupPayload
import app.matterble.scan.NEARBY_NOTICE_TOKENS
import app.matterble.scan.PERMISSION_BLUETOOTH_CONNECT
import app.matterble.scan.PERMISSION_BLUETOOTH_SCAN
import app.matterble.scan.PERMISSION_COARSE_LOCATION
import app.matterble.scan.PERMISSION_FINE_LOCATION
import app.matterble.scan.PERMISSION_NEARBY_WIFI
import app.matterble.scan.ScanLaunch
import app.matterble.scan.ScanReason
import app.matterble.scan.ScanStrategy
import app.matterble.scan.StartScanOutcome
import app.matterble.scan.codeKind
import app.matterble.scan.CodeAgreement
import app.matterble.scan.codeAgreementWithAdvertisement
import app.matterble.scan.codeMatchesAdvertisement
import app.matterble.scan.isScanPermissionDenial
import app.matterble.scan.missingBlePermissions
import app.matterble.scan.noticeToken
import app.matterble.scan.scanLaunch
import app.matterble.scan.scanReason
import app.matterble.scan.scanStrategies
import app.matterble.scan.startScanOutcome
import app.matterble.scan.wifiScanPermissions
import app.matterble.wifi.WifiSecurityType
import app.matterble.wifi.defaultCountry
import app.matterble.wifi.isValidCountryCode
import app.matterble.wifi.isValidSsid
import app.matterble.wifi.passphraseFor
import app.matterble.ui.UiState
import app.matterble.ui.countdownWords
import app.matterble.wifi.isRawHexKey
import app.matterble.wifi.isUsableCredentialLength
import app.matterble.wifi.WifiPrefill
import app.matterble.wifi.isEnterpriseSecurity
import app.matterble.wifi.securityFromCapabilities
import app.matterble.wifi.WifiCredential
import app.matterble.wifi.credentialFromForm
import app.matterble.wifi.securityFromName
import app.matterble.wifi.storedNameFor
import app.matterble.wifi.usableConnectedSsid
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/** JVM-only tests for the pure decision logic around permissions, scan filtering, the Wi-Fi form and the deadline clock. */
class PureLogicTest {

    @Test
    fun `a deadline is counted as a clock face and holds its width while it ticks`() {
        // Minutes hold two digits and seconds always hold two: a readout whose digits shift as it counts is harder
        // to read at a glance than one that only ever changes the number itself.
        assertEquals("00:05", countdownWords(5))
        assertEquals("01:00", countdownWords(60))
        assertEquals("08:59", countdownWords(539))
        assertEquals("59:59", countdownWords(3599))
        assertEquals("1:00:00", countdownWords(3600))
        assertEquals("2:03:07", countdownWords(7387))
        // The count stops at the deadline instead of running up from it: the device closing the window is the event,
        // and how long ago it closed is a fact about the record rather than a number to watch climb.
        assertEquals("00:00", countdownWords(0))
        assertEquals("00:00", countdownWords(-3_705), "a deadline already gone by reads as zero, not as a negative span")
    }

    @Test
    fun `ble permission gate requires exactly scan and connect`() {
        assertEquals(
            listOf(PERMISSION_BLUETOOTH_SCAN, PERMISSION_BLUETOOTH_CONNECT),
            missingBlePermissions(emptySet()),
        )
        assertEquals(
            listOf(PERMISSION_BLUETOOTH_CONNECT),
            missingBlePermissions(setOf(PERMISSION_BLUETOOTH_SCAN)),
        )
        assertTrue(missingBlePermissions(setOf(PERMISSION_BLUETOOTH_SCAN, PERMISSION_BLUETOOTH_CONNECT)).isEmpty())
    }

    @Test
    fun `permissions gate the enable prompt which gates the scan`() {
        val both = setOf(PERMISSION_BLUETOOTH_SCAN, PERMISSION_BLUETOOTH_CONNECT)
        // ACTION_REQUEST_ENABLE itself needs BLUETOOTH_CONNECT, so asking before permissions exist would
        // produce a SecurityException instead of a dialog.
        assertEquals(ScanLaunch.ASK_PERMISSIONS, scanLaunch(emptySet(), adapterEnabled = true))
        assertEquals(ScanLaunch.ASK_USER_TO_ENABLE_BLUETOOTH, scanLaunch(both, adapterEnabled = false))
        assertEquals(ScanLaunch.SCAN, scanLaunch(both, adapterEnabled = true))
        assertEquals(ScanLaunch.ASK_PERMISSIONS, scanLaunch(setOf(PERMISSION_BLUETOOTH_CONNECT), adapterEnabled = false))
    }

    @Test
    fun `scan runs a filtered pass before the raw fallback`() {
        assertEquals(
            listOf(ScanStrategy.SERVICE_UUID_FILTER, ScanStrategy.NO_FILTER_FALLBACK),
            scanStrategies(),
        )
    }

    @Test
    fun `code kinds are classified by their shape`() {
        assertEquals(CodeKind.QR, codeKind("MT:K01F00C00 0001008"))
        assertEquals(CodeKind.MANUAL, codeKind("34970112332"))
        assertEquals(CodeKind.PASSCODE_ONLY, codeKind("20202021"))
        assertEquals(CodeKind.UNKNOWN, codeKind("  "))
    }

    @Test
    fun `qr discriminators match exactly while manual codes match the short half`() {
        assertTrue(codeMatchesAdvertisement(CodeKind.QR, payloadLongDiscriminator = 0x123, advertisedLongDiscriminator = 0x123))
        assertFalse(codeMatchesAdvertisement(CodeKind.QR, payloadLongDiscriminator = 0x123, advertisedLongDiscriminator = 0x124))
        // Manual codes carry longDiscriminator = short shl 8; any low bits on the advertisement still match.
        assertTrue(codeMatchesAdvertisement(CodeKind.MANUAL, payloadLongDiscriminator = 3 shl 8, advertisedLongDiscriminator = 0x3AB))
        assertFalse(codeMatchesAdvertisement(CodeKind.MANUAL, payloadLongDiscriminator = 4 shl 8, advertisedLongDiscriminator = 0x3AB))
        assertTrue(codeMatchesAdvertisement(CodeKind.PASSCODE_ONLY, payloadLongDiscriminator = 0, advertisedLongDiscriminator = 999))
    }

    /**
     * The rule one step on: a code that matched a discriminator is not yet a code for this device, and a code that
     * parsed is not either. Both sides are only compared where both make the same claim — firmware that leaves the
     * vendor and product out of its beacon, and a manual code that carries neither, have nothing to disagree about.
     */
    @Test
    fun `a code is contradicted only where it and the beacon name the same thing`() {
        val device = advertisement()
        assertEquals(
            CodeAgreement.DISCRIMINATOR,
            codeAgreementWithAdvertisement(CodeKind.QR, payload(longDiscriminator = 3664), device),
        )
        assertEquals(
            CodeAgreement.VENDOR_PRODUCT,
            codeAgreementWithAdvertisement(CodeKind.QR, payload(vendorId = 0x1234, productId = 0x1011), device),
        )
        assertEquals(CodeAgreement.AGREES, codeAgreementWithAdvertisement(CodeKind.QR, payload(), device))
        // A bare passcode names no discriminator, no vendor and no product, so it cannot be contradicted at all.
        assertEquals(
            CodeAgreement.NOTHING_TO_SAY,
            codeAgreementWithAdvertisement(CodeKind.PASSCODE_ONLY, payload(vendorId = 0x1234, productId = 0x9999), device),
        )
        // An 11-digit manual code carries no vendor, and firmware that leaves the pair out carries none either.
        assertEquals(
            CodeAgreement.AGREES,
            codeAgreementWithAdvertisement(CodeKind.MANUAL, payload(vendorId = 0, productId = 0), device),
        )
        assertEquals(
            CodeAgreement.AGREES,
            codeAgreementWithAdvertisement(CodeKind.QR, payload(), device.copy(vendorId = 0, productId = 0)),
        )
        assertEquals(CodeAgreement.NOTHING_TO_SAY, codeAgreementWithAdvertisement(CodeKind.QR, payload(), null))
    }

    @Test
    fun `open networks empty the credential and secured ones trim it`() {
        assertEquals("", passphraseFor(WifiSecurityType.OPEN, "hunter2"))
        assertEquals("hunter2", passphraseFor(WifiSecurityType.WPA, " hunter2 "))
    }

    @Test
    fun `android capability strings map onto the two security choices`() {
        assertEquals(WifiSecurityType.WPA, securityFromCapabilities("[WPA2-PSK-CCMP][ESS]"))
        assertEquals(WifiSecurityType.WPA, securityFromCapabilities("[WPA3-SAE]"))
        assertEquals(WifiSecurityType.OPEN, securityFromCapabilities("[ESS]"))
        assertEquals(WifiSecurityType.OPEN, securityFromCapabilities(""))
    }

    @Test
    fun `802 1X networks are flagged because a passphrase cannot authenticate them`() {
        // The form still maps these to a passphrase: AddOrUpdateWiFiNetwork's enterprise fields have no UI here.
        assertEquals(WifiSecurityType.WPA, securityFromCapabilities("[WPA2-EAP][ESS]"))
        assertTrue(isEnterpriseSecurity("[WPA2-EAP][ESS]"))
        assertTrue(isEnterpriseSecurity("[IEEE8021X][ESS]"))
        assertFalse(isEnterpriseSecurity("[WPA2-PSK-CCMP][ESS]"))
        assertFalse(isEnterpriseSecurity("[ESS]"))
    }

    @Test
    fun `the warning follows the network the ssid came from, not the security choice`() {
        val entry = WifiPrefill.NetworkEntry("VisionNet", WifiSecurityType.WPA, enterprise = true)
        assertTrue(UiState(ssid = "VISIONNET", nearbyNetworks = listOf(entry)).ssidNeedsEnterpriseWarning)
        assertTrue(UiState(ssid = "x", enterpriseSsid = "x").ssidNeedsEnterpriseWarning)
        // A passphrase network the scan never flagged, and an empty form, must stay quiet.
        assertFalse(UiState(ssid = "OpenNet", nearbyNetworks = listOf(WifiPrefill.NetworkEntry("OpenNet", WifiSecurityType.OPEN))).ssidNeedsEnterpriseWarning)
        assertFalse(UiState(ssid = "", enterpriseSsid = "VisionNet").ssidNeedsEnterpriseWarning)
        // Editing away from the enterprise name clears it without any extra state.
        assertFalse(UiState(ssid = "VisionNet-Guest", enterpriseSsid = "VisionNet").ssidNeedsEnterpriseWarning)
    }

    @Test
    fun `country defaults and validation follow the two-letter rule`() {
        assertEquals("DE", defaultCountry("de"))
        assertEquals("XX", defaultCountry(""))
        assertTrue(isValidCountryCode("US"))
        assertFalse(isValidCountryCode("USA"))
        assertFalse(isValidCountryCode("u"))
    }

    @Test
    fun `placeholder ssids from the wifi stack are not usable pre-fills`() {
        assertNull(usableConnectedSsid("\"<unknown ssid>\""))
        assertNull(usableConnectedSsid(""))
        assertEquals("HomeNet", usableConnectedSsid("\"HomeNet\""))
    }

    @Test
    fun `ssid validation bounds length and rejects blank`() {
        assertFalse(isValidSsid("   "))
        assertTrue(isValidSsid("HomeNet"))
        assertFalse(isValidSsid("x".repeat(33)))
    }

    /**
     * `AddOrUpdateWiFiNetwork` has no security field, so the cluster reads a credential's meaning from its length and
     * answers anything outside the admitted set with a bare status (§11.9.7.3): 0 bytes is open, 5 or 13 is a WEP
     * passphrase, 8…63 is a WPA/WPA2/WPA3 passphrase, and 64 bytes is a raw pre-shared key - which only counts when
     * the characters are hexadecimal, because a 64-byte value that is not hex has no reading at all. A 7-character
     * password is therefore something this form can refuse before the device ever sees it.
     */
    @Test
    fun `a credential is legal by the lengths the cluster admits and 64 characters only as a hex key`() {
        listOf("", "ab12_", "correcthorse", "correct-horse-battery-9", "0".repeat(63)).forEach {
            assertTrue(isUsableCredentialLength(it), "legal credential rejected: ${it.escapeForMessage()}")
        }
        listOf("missing", "0".repeat(65), "0".repeat(300)).forEach {
            assertFalse(isUsableCredentialLength(it), "illegal credential accepted: ${it.escapeForMessage()}")
        }
        assertTrue(
            isUsableCredentialLength("0123456789abcdef".repeat(4)),
            "a raw PSK exported from a router is 64 hex characters and is the credential itself (§11.9.7.3)",
        )
        assertFalse(
            isUsableCredentialLength("x".repeat(64)),
            "64 characters that are not hexadecimal have no reading as a key or as a passphrase",
        )
        assertFalse(isRawHexKey("0".repeat(32)), "the shape is the length and the alphabet together")
    }

    /**
     * What the store keeps has to be what the run would have sent, so the two rules cannot drift: the SSID and the
     * passphrase are trimmed exactly as `AddOrUpdateWiFiNetwork` trims them, an open network keeps no credential
     * because the cluster reads an empty one as openness (§11.9.7.3), and a blank name is left blank rather than
     * refused here — the form has one message for it, and the store reads a blank name as nothing kept.
     */
    @Test
    fun `what the store keeps is what the run would have been given`() {
        assertEquals(
            WifiCredential("HomeNet", "hunter2hunter2", WifiSecurityType.WPA, hiddenNetwork = true),
            credentialFromForm("  HomeNet  ", "  hunter2hunter2  ", WifiSecurityType.WPA, hiddenNetwork = true),
        )
        assertEquals(
            WifiCredential("HomeNet", "", WifiSecurityType.OPEN, hiddenNetwork = false),
            credentialFromForm("HomeNet", "  hunter2hunter2  ", WifiSecurityType.OPEN, hiddenNetwork = false),
        )
        assertEquals("", credentialFromForm("   ", "hunter2hunter2", WifiSecurityType.WPA, hiddenNetwork = false).ssid)
    }

    /**
     * The security word is written by this app and read back wherever a name has to become a choice — including a
     * drive-mode `security` extra and a record whose word predates a rename. Anything unrecognised has to land on
     * the choice that keeps the password, because reading a secured network as open discards the credential on the
     * way to the device, where it fails as a bare authentication refusal.
     */
    @Test
    fun `a security word reads back whatever its case and an unknown one keeps the passphrase`() {
        assertEquals(WifiSecurityType.WPA, securityFromName("wpa"))
        assertEquals(WifiSecurityType.OPEN, securityFromName("OPEN"))
        assertEquals(WifiSecurityType.OPEN, securityFromName("  Open  "))
        assertEquals(WifiSecurityType.WPA, securityFromName("enterprise"))
        assertEquals(WifiSecurityType.WPA, securityFromName(null))
        for (security in WifiSecurityType.entries) {
            assertEquals(security, securityFromName(storedNameFor(security)))
        }
    }

    /**
     * The Wi-Fi scan gate is two permissions from API 33 up, and not the one permission `NEARBY_WIFI_DEVICES` that this
     * app used to ask for: `startScan()` and `getScanResults()` keep checking location from 33 onward, so a phone with
     * every nearby-devices toggle on kept refusing the picker while the app read itself as fully granted. Below 33 the
     * location pair is the whole gate, in both halves, because an answer of "roughly where" grants the coarse one alone.
     */
    @Test
    fun `the wifi scan gate keeps location beside the nearby permission from 33 on`() {
        assertEquals(
            listOf(PERMISSION_FINE_LOCATION, PERMISSION_COARSE_LOCATION),
            wifiScanPermissions(32),
        )
        assertEquals(
            listOf(PERMISSION_NEARBY_WIFI, PERMISSION_FINE_LOCATION),
            wifiScanPermissions(33),
        )
        assertEquals(
            listOf(PERMISSION_NEARBY_WIFI, PERMISSION_FINE_LOCATION),
            wifiScanPermissions(37),
        )
    }

    @Test
    fun `what startScan answered is read from the exception as well as from the returned false`() {
        assertEquals(
            StartScanOutcome.DENIED,
            startScanOutcome(SecurityException("UID 10308 has no location permission"), returnedTrue = false),
        )
        assertEquals(StartScanOutcome.FAILED, startScanOutcome(IllegalStateException("radio busy"), returnedTrue = true))
        assertEquals(StartScanOutcome.STARTED, startScanOutcome(null, returnedTrue = true))
        // A `false` out of startScan() is a refusal made with no exception behind it at all.
        assertEquals(StartScanOutcome.REFUSED, startScanOutcome(null, returnedTrue = false))
    }

    @Test
    fun `a read failure is the permission refusal by its exception or by the words about location`() {
        assertTrue(isScanPermissionDenial(SecurityException("UID 10308 has no location permission")))
        // A stack reporting the same missing grant in another exception type is describing the same refusal.
        assertTrue(isScanPermissionDenial(RuntimeException("Location permission is required for getScanResults")))
        assertFalse(isScanPermissionDenial(RuntimeException("radio is busy")))
        assertFalse(isScanPermissionDenial(null))
    }

    /**
     * Which reason a press got, over the four facts the press can observe. The sentences the picker is worded from are
     * far apart — a grant to go and change, a minute to wait, a name to type — so the rule belongs here rather than in
     * a call site that cannot be run without a phone.
     */
    @Test
    fun `a refused scan read is the permission refusal whatever the radio did`() {
        assertEquals(
            ScanReason.PERMISSION_DENIED,
            scanReason(startScan = StartScanOutcome.DENIED, readDenied = true, broadcastHeard = false, networkCount = 0),
        )
        // The read alone is enough: a scan this app never started still leaves the grant as the thing to go and change.
        assertEquals(
            ScanReason.PERMISSION_DENIED,
            scanReason(startScan = StartScanOutcome.REFUSED, readDenied = true, broadcastHeard = true, networkCount = 0),
        )
        // The grant outranks a service that merely would not run the scan; one is a setting, the other is luck.
        assertEquals(
            ScanReason.PERMISSION_DENIED,
            scanReason(startScan = StartScanOutcome.FAILED, readDenied = true, broadcastHeard = false, networkCount = 0),
        )
    }

    /**
     * The refusal this bench phone actually gave: `startScan()` returned a bare `false` and the read came back empty,
     * with nothing in either answer naming the location grant the press was missing. The caller knows the gate was
     * unmet when it pressed, and that fact is what the sentence has to be built on — a person can go and allow a
     * grant, and cannot go and re-reroll a service that declined the press.
     */
    @Test
    fun `an unmet grant outranks a scan the service declined without naming the grant`() {
        assertEquals(
            ScanReason.PERMISSION_DENIED,
            scanReason(
                startScan = StartScanOutcome.REFUSED,
                readDenied = false,
                broadcastHeard = false,
                networkCount = 0,
                gateUnmet = true,
            ),
        )
        // Names still outrank it: a phone that owes the grant and has a cache to read has an answer to show.
        assertEquals(
            ScanReason.NETWORKS,
            scanReason(
                startScan = StartScanOutcome.REFUSED,
                readDenied = false,
                broadcastHeard = false,
                networkCount = 1,
                gateUnmet = true,
            ),
        )
    }

    @Test
    fun `names outrank the refusal that came in place of the scan`() {
        // startScan() said no and the broadcast never arrived, yet a cache was there to read: the chips are the answer.
        assertEquals(
            ScanReason.NETWORKS,
            scanReason(startScan = StartScanOutcome.REFUSED, readDenied = false, broadcastHeard = false, networkCount = 2),
        )
        assertEquals(
            ScanReason.NETWORKS,
            scanReason(startScan = StartScanOutcome.STARTED, readDenied = false, broadcastHeard = true, networkCount = 1),
        )
    }

    @Test
    fun `a scan that was not heard back from is silence and not an empty room`() {
        assertEquals(
            ScanReason.SCAN_SILENT,
            scanReason(startScan = StartScanOutcome.STARTED, readDenied = false, broadcastHeard = false, networkCount = 0),
        )
        // Heard back from, readable, and nothing in it: the only answer allowed to say this phone saw no networks.
        assertEquals(
            ScanReason.NO_LISTING,
            scanReason(startScan = StartScanOutcome.STARTED, readDenied = false, broadcastHeard = true, networkCount = 0),
        )
        // A scan that never started is the service declining the press, whichever of the two ways it declined it.
        assertEquals(
            ScanReason.SCAN_REFUSED,
            scanReason(startScan = StartScanOutcome.REFUSED, readDenied = false, broadcastHeard = false, networkCount = 0),
        )
        assertEquals(
            ScanReason.SCAN_REFUSED,
            scanReason(startScan = StartScanOutcome.FAILED, readDenied = false, broadcastHeard = true, networkCount = 0),
        )
    }

    /**
     * The refusal tokens are what a notice slot carries and what the next press clears that slot of. Names carry no
     * token: the chip row is the answer, and a sentence about no names beside a row of names is a contradiction.
     */
    @Test
    fun `every refusal of the picker has a token and names have none`() {
        assertNull(ScanReason.NETWORKS.noticeToken)
        assertEquals("NEARBY_PERMISSION_DENIED", ScanReason.PERMISSION_DENIED.noticeToken)
        assertEquals(
            setOf("NEARBY_PERMISSION_DENIED", "NEARBY_SCAN_REFUSED", "NEARBY_SCAN_SILENT", "NEARBY_NO_LISTING"),
            NEARBY_NOTICE_TOKENS,
        )
    }

    private fun String.escapeForMessage(): String =
        if (length > 12) "${take(12)}…($length chars)" else "\"$this\""

    /** The device a code is asked for: the beacon and the sticker name the same discriminator, vendor and product. */
    private fun advertisement() = MatterAdvertisement(
        address = "EF:5F:C8:6A:1F:C3",
        rssiDbm = -60,
        longDiscriminator = 3663,
        vendorId = 0x109B,
        productId = 0x1011,
        name = null,
    )

    /** A parsed pairing code, with the identity one real vendor's payload carried and the discriminator left to ask about. */
    private fun payload(
        longDiscriminator: Int = 3663,
        vendorId: Int = 0x109B,
        productId: Int = 0x1011,
    ) = SetupPayload(
        version = 0,
        vendorId = vendorId,
        productId = productId,
        commissioningFlow = CommissioningFlow.STANDARD,
        rendezvous = SetupPayload.RENDEZVOUS_BLE,
        longDiscriminator = longDiscriminator,
        passcode = 23201356,
        manualCode = null,
        serialNumber = null,
    )
}
