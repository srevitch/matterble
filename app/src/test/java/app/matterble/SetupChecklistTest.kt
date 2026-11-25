package app.matterble

import app.matterble.setup.BluetoothAction
import app.matterble.setup.PermissionRefusal
import app.matterble.setup.SetupFacts
import app.matterble.setup.SetupRow
import app.matterble.setup.SetupRowState
import app.matterble.setup.bluetoothActionOf
import app.matterble.setup.bluetoothStateOf
import app.matterble.setup.networkStateOf
import app.matterble.setup.permissionRefusalOf
import app.matterble.setup.serverStateOf
import app.matterble.setup.setupRows
import app.matterble.setup.autoOffAdvisoryMinutes
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test

/**
 * The introduction's rows, the refusal stage beside them, and the one line the phone's own settings can add.
 *
 * These are JVM tests because the tables are the design: which of four words a row carries, what turns *needed* into
 * *refused*, and when a Bluetooth idle timeout is short enough to be worth saying. None of it needs a screen, and the
 * screen adds nothing to a check of a table — the strings those rows map onto are checked where they are drawn, in
 * [SetupScreenTest].
 */
class SetupChecklistTest {

    private fun facts(
        granted: Boolean = true,
        bluetoothOn: Boolean = true,
        refusal: PermissionRefusal = PermissionRefusal.NONE,
        keptSsid: String? = null,
        networkDeclined: Boolean = false,
        serverUrl: String? = null,
        serverDeclined: Boolean = false,
        complete: Boolean = false,
    ) = SetupFacts(
        blePermissionsGranted = granted,
        bluetoothOn = bluetoothOn,
        permissionRefusal = refusal,
        keptNetworkSsid = keptSsid,
        networkDeclined = networkDeclined,
        handoffServerUrl = serverUrl,
        serverDeclined = serverDeclined,
        introductionComplete = complete,
    )

    @Test
    fun `the bluetooth row is answered only when both halves are true`() {
        assertEquals(SetupRowState.ANSWERED, bluetoothStateOf(facts()))
        assertEquals(SetupRowState.NEEDED, bluetoothStateOf(facts(granted = false)))
        assertEquals(SetupRowState.NEEDED, bluetoothStateOf(facts(bluetoothOn = false)))
        assertEquals(
            SetupRowState.NEEDED,
            bluetoothStateOf(facts(granted = false, bluetoothOn = false)),
            "a grant and an adapter are one row, so half of either is still a question",
        )
    }

    @Test
    fun `a pair never asked for is a question and not a refusal`() {
        assertEquals(
            PermissionRefusal.NONE,
            permissionRefusalOf(permissionsMissing = true, dialogAlreadyAnswered = false, rationaleShown = false),
        )
        assertEquals(
            PermissionRefusal.NONE,
            permissionRefusalOf(permissionsMissing = false, dialogAlreadyAnswered = true, rationaleShown = true),
            "Android's rationale answer means nothing before a dialog has been answered",
        )
    }

    @Test
    fun `an answered dialog and no rationale left to show is the refusal that will not come back`() {
        assertEquals(
            PermissionRefusal.ASKED,
            permissionRefusalOf(permissionsMissing = true, dialogAlreadyAnswered = true, rationaleShown = true),
        )
        assertEquals(
            PermissionRefusal.FINAL,
            permissionRefusalOf(permissionsMissing = true, dialogAlreadyAnswered = true, rationaleShown = false),
        )
    }

    @Test
    fun `the bluetooth control asks for the grant before the adapter and for settings once asking is over`() {
        assertEquals(BluetoothAction.GRANT, bluetoothActionOf(facts(granted = false)))
        assertEquals(
            BluetoothAction.GRANT,
            bluetoothActionOf(facts(granted = false, refusal = PermissionRefusal.ASKED)),
            "a refusal Android will still hear again is asked again, not sent to settings",
        )
        assertEquals(
            BluetoothAction.GRANT,
            bluetoothActionOf(facts(granted = false, bluetoothOn = false)),
            "an enable prompt needs BLUETOOTH_CONNECT behind it, so the grant still leads when the radio is off too",
        )
        assertEquals(BluetoothAction.ENABLE, bluetoothActionOf(facts(bluetoothOn = false)))
        assertEquals(BluetoothAction.OPEN_SETTINGS, bluetoothActionOf(facts(granted = false, refusal = PermissionRefusal.FINAL)))
        assertNull(bluetoothActionOf(facts()))
    }

    @Test
    fun `rows are derived from what the phone holds and never from the flag alone`() {
        assertEquals(
            listOf(SetupRow.BLUETOOTH, SetupRow.NETWORK, SetupRow.SERVER),
            setupRows(facts()).map { it.row },
        )
        assertEquals(
            SetupRowState.ANSWERED,
            networkStateOf(facts(keptSsid = "HomeNet", complete = true)),
            "a kept set is answered even after the introduction is over, which is the row the flag cannot rewrite",
        )
        assertEquals(SetupRowState.ANSWERED, serverStateOf(facts(serverUrl = "http://homeassistant.home:8123")))
        assertEquals(
            SetupRowState.ANSWERED,
            serverStateOf(facts(serverUrl = "http://ha:8123", serverDeclined = true)),
            "a server named overrules a decline somebody pressed before it was named",
        )
    }

    @Test
    fun `finishing with nothing kept is the decline the flag cannot store twice`() {
        assertEquals(
            SetupRowState.NEEDED,
            networkStateOf(facts()),
            "an unanswered question before the introduction, the same person's answer after it",
        )
        assertEquals(SetupRowState.DECLINED, networkStateOf(facts(complete = true)))
        assertEquals(SetupRowState.DECLINED, networkStateOf(facts(networkDeclined = true)))
        assertEquals(SetupRowState.DECLINED, serverStateOf(facts(complete = true)))
        assertEquals(SetupRowState.DECLINED, serverStateOf(facts(serverDeclined = true)))
    }

    @Test
    fun `the auto off advisory is stated only below the timeout that can bite a run`() {
        assertNull(autoOffAdvisoryMinutes(null), "no setting is no advice")
        assertNull(autoOffAdvisoryMinutes(""))
        assertNull(autoOffAdvisoryMinutes("not-a-number"))
        assertNull(autoOffAdvisoryMinutes("0"), "zero is never, which is not a warning")
        assertNull(autoOffAdvisoryMinutes("86400000"), "a generous timeout is not news")
        assertEquals(5, autoOffAdvisoryMinutes("300000"))
        assertEquals(
            1,
            autoOffAdvisoryMinutes("30000"),
            "a timeout under a minute still costs a minute of the person's time, not a minute and a half of ours",
        )
    }
}
