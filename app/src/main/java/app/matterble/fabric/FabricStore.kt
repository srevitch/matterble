package app.matterble.fabric

import android.content.Context
import android.content.SharedPreferences
import app.matterble.protocol.MatterException
import app.matterble.protocol.credentials.FabricMaterial

/**
 * One fabric this phone holds the keys to, read *out of* the stored blob rather than kept next to it.
 *
 * Every field here is derived — the id, the device's address and the creation time are fields of the
 * serialised [FabricMaterial] (README, "The throwaway fabric" — the address and the index the device named
 * are exactly what Stage C needs) — so the list can never disagree with the record it was parsed from, and a
 * blob imported from another install lands with the same summary as one minted here. [blob] is kept because
 * the entry's whole purpose is to be handed on: README, "What a run that stops part-way leaves" offers
 * re-importing an exported record as the remedy for storage that was cleared. What the blob already carries
 * (both node ids, the label) is read out of it by whoever needs it rather than copied out beside the summary,
 * so there is no second copy that can fall out of step with the record it came from.
 */
data class StoredFabric(
    val fabricId: Long,
    /** Where the device said it was reachable; null when the run never read `GeneralDiagnostics`. */
    val deviceAddress: String?,
    val devicePort: Int,
    /**
     * The index the device named in its `NOCResponse`; null once Stage C has removed the fabric. Non-null
     * while this entry still describes a fabric the device holds, which is the "forgot to remove the fabric"
     * case README §"Stage C — removing the throwaway fabric" warns about: the keys go, the fabric stays, and
     * only a factory reset follows it.
     */
    val deviceFabricIndex: Int?,
    val createdAtEpochSeconds: Long,
    val blob: String,
) {
    /** Fabric id in the unsigned 64-bit hexadecimal form the trail and the device's own reads use. */
    val fabricIdHex: String
        get() = "0x" + java.lang.Long.toUnsignedString(fabricId, 16).uppercase().padStart(16, '0')

    companion object {
        /** The summary of a material about to be stored; [blob] is what the serialiser wrote. */
        fun of(material: FabricMaterial, blob: String): StoredFabric = StoredFabric(
            fabricId = material.fabricId,
            deviceAddress = material.deviceAddress,
            devicePort = material.devicePort,
            deviceFabricIndex = material.deviceFabricIndex,
            createdAtEpochSeconds = material.createdAtEpochSeconds,
            blob = blob,
        )
    }
}

/** A stored entry whose blob this build cannot read: shown as a broken record rather than dropped quietly. */
data class UnreadableFabric(val keyHint: String, val reason: String)

/**
 * What the store holds right now. A record that will not deserialise stays visible in [unreadable] — the same
 * argument the delete path makes about a fabric still on the device: the entry is evidence that a run
 * happened, and losing evidence is worse than showing a broken row.
 */
data class FabricInventory(
    val fabrics: List<StoredFabric>,
    val unreadable: List<UnreadableFabric>,
)

/** Why a record is being dropped; the answer decides whether anything is still owed to the device. */
enum class FabricDeletionIntent {
    /** Stage C succeeded: the device answered `RemoveFabric`, so nothing is owed and no ask is needed. */
    REMOVED,

    /** The user drops the keys anyway, fabric and all — the README's orphan, by a named choice. */
    ABANDONED,
}

/** What [FabricStore.delete] did, as opposed to what it refused to do. */
sealed interface FabricDeletion {
    val fabricId: Long

    /** Dropped. [leftOnDevice] says which of the two cases this was, in the device's terms, not the app's. */
    data class Deleted(override val fabricId: Long, val leftOnDevice: Boolean) : FabricDeletion

    /**
     * Nothing was deleted: the entry names a fabric index, so dropping it abandons a live fabric. The caller
     * has to ask first and repeat the call with [FabricDeletionIntent.ABANDONED].
     */
    data class NeedsAbandonment(override val fabricId: Long, val entry: StoredFabric) : FabricDeletion

    /** The phone never held this fabric — a second press after a removal, or an id from a stale screen. */
    data class Absent(override val fabricId: Long) : FabricDeletion
}

/** What [FabricStore.importBlob] did with a blob the user pasted or carried over. */
sealed interface FabricImport {
    /** Taken in as a new entry. */
    data class Imported(val entry: StoredFabric) : FabricImport

    /**
     * This phone already holds that fabric id, so the import stopped rather than overwriting silently: the
     * two records can differ in the address or the index the device named, and which one is true is the
     * user's business, not a default. Repeat with `replace = true` to keep the incoming one.
     */
    data class AlreadyHeld(val existing: StoredFabric, val incoming: StoredFabric) : FabricImport

    /** Not ours. [reason] is the missing field or the failed decode, in the words the codec used. */
    data class Refused(val reason: String) : FabricImport
}

/**
 * Every fabric this app has created, kept as the one base64 blob [FabricMaterial.serialize]
 * produces — fabric ids, both key pairs, both certificates, the IPK, and the device's address
 * and fabric index.
 *
 * It sits in the same storage class as [app.matterble.wifi.WifiCredentialStore] and for the same
 * reason: the blob carries this app's operational private key, so it is a secret of exactly the
 * class of the Wi-Fi passphrase that file keeps — `shared_prefs/<[FILE_NAME]>.xml` under the app
 * data directory, readable only to this uid, encrypted at rest by the platform's file-based
 * encryption, and gone the moment storage is cleared. That is the whole offering to an app with
 * no keystore-backed preference library, and this app's threat model is a lost phone (where the
 * encryption key is itself behind the unlock credential), not a rooted one. The consequence is
 * documented rather than hidden: README, "Fabric state at rest" and §"Known limits" both say
 * *Clear storage* takes this file, and with it the only polite way to clean up a committed device.
 *
 * One preference key per fabric (`fabric-` plus the id) rather than one serialised list, so a
 * record torn by a crash cannot corrupt its neighbours; the list is then a parse of what is there,
 * which is also why no second copy of the ids exists.
 */
class FabricStore(private val prefs: SharedPreferences) {

    /** Every entry, readable ones first and oldest first; unusable ones come back in [unreadable]. */
    fun inventory(): FabricInventory {
        val fabrics = mutableListOf<StoredFabric>()
        val unreadable = mutableListOf<UnreadableFabric>()
        prefs.all.forEach { (key, value) ->
            if (!key.startsWith(KEY_PREFIX) || value !is String) return@forEach
            val text = value.trim()
            try {
                fabrics += StoredFabric.of(FabricMaterial.deserialize(text), text)
            } catch (e: RuntimeException) {
                // The key carries the id the writer knew, so an unreadable record is still attributable.
                val why = e.message ?: e.javaClass.simpleName
                unreadable += UnreadableFabric(key.removePrefix(KEY_PREFIX), why)
            }
        }
        fabrics.sortBy { it.createdAtEpochSeconds }
        return FabricInventory(fabrics = fabrics, unreadable = unreadable.sortedBy { it.keyHint })
    }

    /** The readable entries, oldest first — what a screen lists. */
    fun list(): List<StoredFabric> = inventory().fabrics

    /** The whole fabric behind [fabricId], or null when this phone never held it. */
    fun material(fabricId: Long): FabricMaterial? = blobAt(fabricId)?.let(::deserialize)

    /**
     * Every readable fabric, oldest record first — one pass over the kept blobs, for callers that act on the
     * material rather than on its summary and must not parse each blob twice (once for its summary, once for
     * itself).
     */
    fun materials(): List<FabricMaterial> {
        val materials = mutableListOf<FabricMaterial>()
        prefs.all.forEach { (key, value) ->
            if (!key.startsWith(KEY_PREFIX) || value !is String) return@forEach
            deserialize(value.trim())?.let { materials += it }
        }
        return materials.sortedBy { it.createdAtEpochSeconds }
    }

    /** The one key [fabricId] is kept under, trimmed; null when this phone never held it. */
    private fun blobAt(fabricId: Long): String? = prefs.getString(keyFor(fabricId), null)?.trim()

    /** The summary kept under [fabricId]'s own key — that key read, not the whole file parsed. */
    private fun entryAt(fabricId: Long): StoredFabric? {
        val text = blobAt(fabricId) ?: return null
        return deserialize(text)?.let { StoredFabric.of(it, text) }
    }

    /** A blob this build cannot read is no record here; inventory()/importBlob() are where the reason is said. */
    private fun deserialize(blob: String): FabricMaterial? =
        try {
            FabricMaterial.deserialize(blob)
        } catch (e: RuntimeException) {
            null
        }

    /**
     * Stores [material] under its own fabric id, replacing whatever was there. Overwriting is the normal case
     * rather than a collision: a re-opened window, a new address, or the device's own label after
     * `UpdateFabricLabel` all produce a fresher record of the same fabric, and the fresher record is the one
     * Stage C has to act on.
     */
    fun save(material: FabricMaterial): StoredFabric {
        val blob = material.serialize()
        prefs.edit().putString(keyFor(material.fabricId), blob).apply()
        return StoredFabric.of(material, blob)
    }

    /**
     * Drops the record for [fabricId]. The store can only delete its own row — the device's copy
     * goes only when a `RemoveFabric` says so (README, "Stage C") — so an entry that still names a
     * device-side fabric index is refused until the caller repeats the call accepting that it is
     * abandoning a live fabric. [intent] of [FabricDeletionIntent.REMOVED] is that accepted answer
     * having arrived; an entry with no index describes a device holding nothing and needs no intent.
     */
    fun delete(fabricId: Long, intent: FabricDeletionIntent? = null): FabricDeletion {
        val entry = entryAt(fabricId) ?: return FabricDeletion.Absent(fabricId)
        if (entry.deviceFabricIndex != null && intent == null) {
            return FabricDeletion.NeedsAbandonment(fabricId, entry)
        }
        prefs.edit().remove(keyFor(fabricId)).apply()
        return FabricDeletion.Deleted(fabricId, leftOnDevice = entry.deviceFabricIndex != null)
    }

    /**
     * Takes in a blob exported by [FabricMaterial.serialize] — the remedy README's part-way table offers for
     * storage that was cleared after a commit. A blob this build cannot read is refused with the codec's own
     * words, which name the missing field.
     */
    fun importBlob(text: String, replace: Boolean = false): FabricImport {
        val trimmed = text.trim()
        if (trimmed.isEmpty()) return FabricImport.Refused("nothing was pasted")
        val material = try {
            FabricMaterial.deserialize(trimmed)
        } catch (e: MatterException) {
            return FabricImport.Refused(e.message ?: "not a fabric record")
        } catch (e: RuntimeException) {
            return FabricImport.Refused(e.message ?: e.javaClass.simpleName)
        }
        val blob = material.serialize()
        val incoming = StoredFabric.of(material, blob)
        val existing = entryAt(material.fabricId)
        if (existing != null && !replace) return FabricImport.AlreadyHeld(existing, incoming)
        prefs.edit().putString(keyFor(material.fabricId), blob).apply()
        return FabricImport.Imported(incoming)
    }

    companion object {
        /** Its own preference file, so the kept fabrics are not entangled with the kept Wi-Fi credential. */
        const val FILE_NAME = "fabrics"

        fun from(context: Context): FabricStore =
            FabricStore(context.applicationContext.getSharedPreferences(FILE_NAME, Context.MODE_PRIVATE))

        private const val KEY_PREFIX = "fabric-"

        /** Ids are unsigned 64-bit values; the key prints them so the file can be read by eye. */
        private fun keyFor(fabricId: Long): String =
            KEY_PREFIX + java.lang.Long.toUnsignedString(fabricId, 16)
    }
}
