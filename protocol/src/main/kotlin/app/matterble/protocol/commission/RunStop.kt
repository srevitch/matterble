package app.matterble.protocol.commission

/**
 * Where a run stopped, in the units the user has to act in: what the device now holds, and what removes it.
 *
 * The table this class mirrors is §"What a run that stops part-way leaves". Its whole point is that the rows
 * are not equally bad. Before the commit the run's failure is temporary - the device's own fail-safe expiry
 * rolls it back and the pairing button has to be pressed again - and after the commit every later step is a
 * network conversation that can simply be re-run. Two rows are not failures at all but the design's resting
 * states: [WINDOW_OPEN] is a hand-off waiting for a second commissioner, and [SECOND_FABRIC_INSTALLED] is a
 * device that works and is owed a cleanup. [STORAGE_LOST] is the row no run can detect from the wire: it is
 * only visible after the fact, from an app that no longer holds the keys, and it is the reason a run persists
 * [app.matterble.protocol.credentials.FabricMaterial] the moment `AddNOC` succeeds rather than at the end.
*/
enum class RunStop(val deviceState: String, val nextAction: String) {
    /**
     * Anything in steps 1-13: the transaction is armed, the network is staged, nothing is committed.
     * The device
     * reverts what it staged when its own fail-safe expires (§11.9.8.3), and the user's next attempt
     * starts with
     * the pairing button.
    */
    BEFORE_COMMIT(
        "the transaction is armed and the network is staged but tentative",
        "do nothing: the device reverts what this run staged when its fail-safe expires, then press the " +
            "pairing button and start again",
    ),

    /**
     * The fabric was installed and the run stopped before committing it: a refusal at `AddNOC` (`TableFull`,
     * `InvalidNOC`, `MissingCsr`), a commit refused for access, or - as the bench unit forced on 2026-11-06 - a step
     * this app had already moved past the certificate stage that the device acknowledged and never answered. The
     * fabric is pending, and the armed fail-safe's expiry deletes it exactly as it reverts a staged network
     * (`OperationalCredentialsCluster.cpp:1139-1200`), so the device ends where the run found it. What the user owes
     * is whatever the failure above named, which is not always a certificate: the enumeration below is a reminder of
     * the candidates, not a verdict.
     */
    FABRIC_PENDING(
        "a fabric is pending on the device and will be deleted when the fail-safe it leans on expires",
        "fix the cause the failure above names - a slot in the fabric table, a certificate the device refused, a step " +
            "it acknowledged and never answered - and start again from the pairing button; the device's own network is " +
            "untouched",
    ),

    /**
     * The commit succeeded and the window did not open. This is the row that changes the product: the device
     * is operational and this app is its administrator, so re-opening the window needs neither the radio nor
     * a press.
     */
    COMMITTED_WITHOUT_WINDOW(
        "committed and operational on this app's throwaway fabric, with no commissioning window open",
        "re-open the window from the finish screen; no Bluetooth and no pairing-button press, because the device " +
            "has been a network peer since the commit",
    ),

    /** Committed, and a commissioning window is open until the deadline the hand-off record carries. */
    WINDOW_OPEN(
        "committed, and a commissioning window is open until the deadline in the hand-off record",
        "hand the record to the second commissioner before that deadline; if it lapses, nothing decays but the " +
            "window, and opening another is the same command",
    ),

    /**
     * Two fabrics on the device: the user's, and this app's throwaway one. The device works; the cleanup is
     * owed.
     */
    SECOND_FABRIC_INSTALLED(
        "two fabrics, and the throwaway one is still installed",
        "remove the temporary fabric from the finish screen; until then the device is also controlled by the " +
            "keys this phone holds",
    ),

    STORAGE_LOST(
        "an orphaned fabric the app can no longer name",
        "re-import an exported hand-off record if one was saved, otherwise factory-reset the device",
    ),
    ;

    /** One line for the trail: the state, then the action, both in the table's own words. */
    fun describe(): String = "$deviceState - $nextAction"
}
