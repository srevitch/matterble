package app.matterble

import app.matterble.wifi.WifiQrReading
import app.matterble.wifi.WifiSecurityType
import app.matterble.wifi.looksLikeWifiQr
import app.matterble.wifi.readWifiQr
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * The router-label payload as a parser: the escaping the format defines, the authentication words that map onto this
 * form's two choices, the older spellings the generator tools in the field really write, and the payloads that name
 * no network the form can hold.
 *
 * JVM-only on purpose — the camera and the screens that fill from it are tested beside the control that opens them;
 * what is pinned here is the reading of the bytes, which is the part with a spec and a fifth of the field's codes in
 * disagreement with it.
 */
class WifiQrCodeTest {

    @Test
    fun `a standard code gives the name, the key, the security choice and the broadcast flag`() {
        assertEquals(
            WifiQrReading.Network("CafeGuest", "swordfish123", WifiSecurityType.WPA, hiddenNetwork = false),
            readWifiQr("WIFI:T:WPA;S:CafeGuest;P:swordfish123;H:false;;"),
        )
        assertEquals(
            WifiQrReading.Network("CafeGuest", "swordfish123", WifiSecurityType.WPA, hiddenNetwork = true),
            readWifiQr("WIFI:T:WPA2;S:CafeGuest;P:swordfish123;H:true;;"),
        )
        // `1` is how some router pages write the flag rather than the word.
        assertEquals(
            WifiQrReading.Network("CafeGuest", "swordfish123", WifiSecurityType.WPA, hiddenNetwork = true),
            readWifiQr("WIFI:S:CafeGuest;T:WPA;P:swordfish123;H=1"),
        )
    }

    @Test
    fun `an escaped separator is a character in the value and not the end of the field`() {
        // The format escapes `; : ,` and the backslash itself; a splitter that unescaped after splitting would cut
        // the SSID in two, and one that ignored the escape would ship a backslash no router ever held.
        assertEquals(
            WifiQrReading.Network("Cafe;Room", "a:b", WifiSecurityType.WPA, hiddenNetwork = false),
            readWifiQr("WIFI:S:Cafe\\;Room;T:WPA;P:a\\:b;;"),
        )
        assertEquals(
            WifiQrReading.Network("Cafe,Room", "a\\b", WifiSecurityType.WPA, hiddenNetwork = false),
            readWifiQr("WIFI:S:Cafe\\,Room;T:WPA;P:a\\\\b;;"),
        )
        // A password whose last character is an escape has nothing left to escape, and is still that character.
        assertEquals(
            WifiQrReading.Network("Net", "ab\\", WifiSecurityType.WPA, hiddenNetwork = false),
            readWifiQr("WIFI:S:Net;T:WPA;P:ab\\"),
        )
    }

    @Test
    fun `a code with no type says what it is by whether it carries a key`() {
        assertEquals(
            WifiQrReading.Network("IosNet", "letmein", WifiSecurityType.WPA, hiddenNetwork = false),
            readWifiQr("WIFI:S:IosNet;P:letmein;;"),
        )
        assertEquals(
            WifiQrReading.Network("IosNet", "", WifiSecurityType.OPEN, hiddenNetwork = false),
            readWifiQr("WIFI:S:IosNet;;"),
        )
    }

    @Test
    fun `an open network keeps no credential even when the code carries one`() {
        // The form's choice is only ever whether a credential goes at all, and a code that says `nopass` while
        // holding a password is saying that what it holds is not a key this network needs.
        assertEquals(
            WifiQrReading.Network("OpenNet", "", WifiSecurityType.OPEN, hiddenNetwork = false),
            readWifiQr("WIFI:T:nopass;S:OpenNet;P:abandoned;;"),
        )
        assertEquals(
            WifiQrReading.Network("OpenNet", "", WifiSecurityType.OPEN, hiddenNetwork = false),
            readWifiQr("WIFI:T:OWE;S:OpenNet;;"),
        )
    }

    @Test
    fun `a 802 1X code is reported as a warning beside the name and not as a third choice`() {
        assertEquals(
            WifiQrReading.Network("CorpNet", "ignored", WifiSecurityType.WPA, hiddenNetwork = false, enterprise = true),
            readWifiQr("WIFI:T:EAP;S:CorpNet;P:ignored;I:alice@example.com;;"),
        )
        // An identity against a type that does not name EAP is a contradiction, and the contradiction is the warning.
        assertEquals(
            WifiQrReading.Network("CorpNet", "pw", WifiSecurityType.WPA, hiddenNetwork = false, enterprise = true),
            readWifiQr("WIFI:T:WPA;S:CorpNet;P:pw;I:alice;;"),
        )
    }

    @Test
    fun `the older field names and the older prefix read the same network`() {
        val expected = WifiQrReading.Network("OldRouter", "letmein", WifiSecurityType.WPA, hiddenNetwork = false)
        assertEquals(expected, readWifiQr("WIFI:TYPE=WPA;SSID=OldRouter;PWD=letmein;;"))
        assertEquals(expected, readWifiQr("androidwifi:T:WPA;S:OldRouter;P:letmein;;"))
        // Key case is not part of the format anyone checks: ZXing writes one letter, tools write another's case.
        assertEquals(expected, readWifiQr("wifi:s:OldRouter;t:WPA;p:letmein;;"))
    }

    @Test
    fun `fields this form cannot use are ignored rather than refused`() {
        // `E:`, `A:`, `M:` and `R:` describe an enterprise profile and a disabled-network flag the cluster has no
        // field for. A code that knows more than this form does names the same network.
        assertEquals(
            WifiQrReading.Network("Net", "pw", WifiSecurityType.WPA, hiddenNetwork = false),
            readWifiQr("WIFI:T:WPA;S:Net;P:pw;E:PEAP;A:anon;M:cert;R:true;C:foo;;"),
        )
    }

    @Test
    fun `a name is kept without the blanks around it`() {
        assertEquals(
            WifiQrReading.Network("PadNet", "pw", WifiSecurityType.WPA, hiddenNetwork = false),
            readWifiQr("WIFI:S:  PadNet  ;T:WPA;P:pw;;"),
        )
    }

    @Test
    fun `a payload that is not a network code is refused in its own words`() {
        // The Matter pairing code is the other thing this app's camera reads, and the two shapes are disjoint.
        assertEquals(WifiQrReading.Refusal("QR_NOT_NETWORK"), readWifiQr("MT:K01CVPA40000701800"))
        assertEquals(WifiQrReading.Refusal("QR_NOT_NETWORK"), readWifiQr("https://example.com/router"))
        assertFalse(looksLikeWifiQr("MT:K01CVPA40000701800"))
        assertTrue(looksLikeWifiQr("  WIFI:S:Net;T:nopass;;  "))
        assertTrue(looksLikeWifiQr("AndroidWiFi:S:Net;;"))
        assertFalse(looksLikeWifiQr("WIFI"))
    }

    @Test
    fun `a code that names no network says so, and a name too long for the form says that`() {
        assertEquals(WifiQrReading.Refusal("QR_NO_NAME"), readWifiQr("WIFI:T:WPA;P:hunter2;;"))
        assertEquals(WifiQrReading.Refusal("QR_NO_NAME"), readWifiQr("WIFI:S:   ;T:WPA;P:hunter2;;"))
        // 33 characters: past the 32 octets an SSID can be, so the fill would be refused at submit instead.
        assertEquals(
            WifiQrReading.Refusal("QR_NAME_TOO_LONG"),
            readWifiQr("WIFI:T:WPA;S:" + "A".repeat(33) + ";P:hunter2;;"),
        )
        // 32 is the whole of what is admitted, and a long name is not a refusal in itself.
        assertEquals(
            WifiQrReading.Network("A".repeat(32), "hunter2", WifiSecurityType.WPA, hiddenNetwork = false),
            readWifiQr("WIFI:T:WPA;S:" + "A".repeat(32) + ";P:hunter2;;"),
        )
    }

    @Test
    fun `a raw key survives the read whole`() {
        // 64 hexadecimal characters are the key itself rather than something to derive one from (§11.9.7.3), so the
        // one credential with no readable form to recover has to come out of the code exactly as it went in.
        val rawKey = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"
        val reading = readWifiQr("WIFI:T:WPA;S:RouterExport;P:$rawKey;;")
        assertTrue(reading is WifiQrReading.Network)
        assertEquals(rawKey, (reading as WifiQrReading.Network).passphrase)
    }
}
