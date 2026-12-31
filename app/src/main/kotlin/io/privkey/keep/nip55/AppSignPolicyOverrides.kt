package io.privkey.keep.nip55

import android.content.SharedPreferences
import android.util.Log
import io.privkey.keep.BuildConfig
import io.privkey.keep.storage.SignPolicy
import io.privkey.keep.storage.SignPolicySelectionPrefs
import io.privkey.keep.storage.toSelection
import io.privkey.keep.storage.toSignPolicy
import io.privkey.keep.uniffi.SignPolicySelection
import io.privkey.keep.uniffi.SignPolicyStore
import kotlinx.coroutines.CancellationException

private const val TAG = "AppSignPolicyOverrides"

/**
 * The policy a request is decided under. [choice] is the state of the Manual choice that
 * [selection] was read with, and null when it had no part in it.
 */
class AppliedPolicy(val selection: SignPolicySelection, val choice: ManualPolicyChoice.State? = null)

/**
 * Per-app sign-policy overrides.
 *
 * A per-app override is normally STRICTER than the global policy (an app pinned to
 * Manual while the global is Auto), so serving the wrong value auto-approves signing
 * the app was pinned away from. That one risk shapes everything here.
 *
 * The core-owned store owns the tier: it is what a write has to land in, and what the
 * signing path reads. The Room `nip55_app_settings` row carries three things the core
 * cannot: the window the override expires at, since the core keeps no expiry, a record of
 * the pinning that the lifecycle sweeps can enumerate, since the core store cannot be
 * listed (it answers for one package, it just cannot produce the set of them), and the
 * last tier the user chose, which both seeds [migrateLegacyOverrides] and serves as the
 * strictness floor below.
 *
 * Resolution takes the stricter of the two, which makes the row a floor rather than a
 * second opinion to reconcile: a write that reached one store and not the other cannot
 * widen the app, and the floor never has to decide which side is newer. When only one
 * side knows of an override at all, the tier exists but is unknown, and that resolves to
 * Manual rather than to the global, which may be looser than the tier the user chose, and
 * rather than to whichever side answered, which may be the stale one. So a partial write,
 * an unmigrated row and a read fault all tighten rather than loosen.
 *
 * The core scopes each tier to an account, the active group key, and the row does not, so
 * every core call here reads the account per call through [activeAccount]. With no active
 * account the call throws, and every caller already treats a core fault as the strict
 * outcome: Manual on read, an unconfirmed write, a clear that is not confirmed.
 *
 * The content provider and the UI both go through here so the two cannot drift.
 */
object AppSignPolicyOverrides {

    /** The active account's group key. Set by the application at startup. */
    @Volatile
    internal var activeAccount: () -> String? = { null }

    private fun requireAccount(): String =
        checkNotNull(activeAccount()) { "No active account" }

    internal fun coreOverride(
        core: SignPolicyStore,
        callerPackage: String,
        account: String = requireAccount()
    ): SignPolicySelection? = core.appOverride(account, callerPackage)

    internal fun setCoreOverride(
        core: SignPolicyStore,
        callerPackage: String,
        selection: SignPolicySelection?,
        account: String = requireAccount()
    ): Boolean = core.setAppOverride(account, callerPackage, selection)

    /** The override in force, or null when the app has none. */
    suspend fun override(
        core: SignPolicyStore?,
        permissions: PermissionStore,
        callerPackage: String
    ): SignPolicySelection? = resolve(core, permissions, callerPackage).getOrNull()

    /** [appliedPolicy], after waiting briefly for the Manual choice when it is not known yet. */
    suspend fun effectivePolicy(
        core: SignPolicyStore?,
        permissions: PermissionStore,
        callerPackage: String,
        choice: ManualPolicyChoice? = null
    ): SignPolicySelection {
        val applied = appliedPolicy(core, permissions, callerPackage, choice)
        if (applied.choice != ManualPolicyChoice.State.NOT_EVALUATED || choice?.awaitEvaluation() != true) return applied.selection
        return appliedPolicy(core, permissions, callerPackage, choice).selection
    }

    /**
     * Override -> global -> Manual, the precedence the signing path has always used.
     *
     * Deliberately not the core's `effectivePolicy`, which cannot see the row and so
     * cannot tell an app that has no override from one whose tier has not been migrated
     * yet. Switch to it once every override is known to live in the core.
     */
    suspend fun appliedPolicy(
        core: SignPolicyStore?,
        permissions: PermissionStore,
        callerPackage: String,
        choice: ManualPolicyChoice?
    ): AppliedPolicy {
        val resolved = resolve(core, permissions, callerPackage)
        // The row read faulted, so whether this app is pinned at all is unknown. Falling
        // to the strictest tier costs a prompt; falling to the global would hand the app
        // whatever that happens to be.
        if (resolved.isFailure) return AppliedPolicy(SignPolicySelection.MANUAL)
        resolved.getOrNull()?.let { return AppliedPolicy(it) }
        val global = core?.let { runCatching { it.globalPolicy() }.getOrNull() } ?: SignPolicySelection.MANUAL
        return choice?.applied(global) ?: AppliedPolicy(global)
    }

    /**
     * Whether every request of [callerPackage] is asked about, so that its saved allows are
     * not used. Never so for a bunker client, which the sign policy does not reach.
     */
    suspend fun alwaysAsks(
        core: SignPolicyStore?,
        permissions: PermissionStore,
        callerPackage: String,
        choice: ManualPolicyChoice?
    ): Boolean = !callerPackage.startsWith("nip46:") &&
        effectivePolicy(core, permissions, callerPackage, choice) == SignPolicySelection.MANUAL

    /**
     * The apps with an override that only the row or only the core knows of. They resolve to
     * Manual whatever was chosen for them, until it is chosen again. Throws when one cannot be read.
     */
    suspend fun unconfirmed(core: SignPolicyStore, permissions: PermissionStore): List<String> =
        (permissions.getAllAppSettings().map { it.callerPackage } + permissions.getAllPermissions().map { it.callerPackage })
            .distinct()
            .filter { !it.startsWith("nip46:") }
            .filter { pkg ->
                val row = permissions.getAppSettings(pkg)
                row?.isExpired() != true && (row?.signPolicyOverride == null) != (coreOverride(core, pkg) == null)
            }
            .sorted()

    /** Whether the global policy decides for [callerPackage]. Throws when that cannot be read. */
    suspend fun followsGlobal(core: SignPolicyStore, permissions: PermissionStore, callerPackage: String): Boolean =
        resolve(core, permissions, callerPackage).getOrThrow() == null

    private suspend fun resolve(
        core: SignPolicyStore?,
        permissions: PermissionStore,
        callerPackage: String
    ): Result<SignPolicySelection?> = runCatching {
        val row = permissions.getAppSettings(callerPackage)
        // A lapsed window retires the override: the row is the only record of when it was
        // due to end, and the signing path applies the policy before it evaluates app
        // expiry, so an override left in force here would auto-approve on the way past.
        if (row != null && row.isExpired()) return@runCatching null
        // An out-of-range stored ordinal resolves to Manual, the strictest tier.
        val fromRow = row?.signPolicyOverride?.let { SignPolicy.fromOrdinal(it).toSelection() }
        val fromCore = core?.let { coreOverride(it, callerPackage) }
        // Neither side knows of one: the app is not pinned, so the global applies.
        if (fromRow == null && fromCore == null) return@runCatching null
        // Exactly one side knows of one, so a tier exists but which one is unknown: the
        // row has not been migrated, or a write reached one store and not the other. Resolve the
        // strictest tier rather than the global, which may be looser than what the user
        // chose, and rather than the one side that did answer, which may be the stale one.
        if (fromRow == null || fromCore == null) return@runCatching SignPolicySelection.MANUAL
        stricter(fromCore, fromRow)
    }

    /**
     * Never looser than either side.
     *
     * The core holds the tier that durably landed and the row holds the last choice that
     * was recorded, so a write that reached one and not the other must not widen the app.
     * `setAppOverride` returning `false` is exactly that case, and it does not say which
     * value is stored: the prefs layer applies to its in-memory map before the disk write,
     * so the core can serve the new tier for the rest of the session while its file still
     * holds the old one, and the next process start would otherwise read the old tier back
     * with nothing to correct it.
     *
     * This is a floor, not a reconciliation. It never has to decide which side is newer,
     * which is what made the previous resolve-the-disagreement scheme hard to reason
     * about: the strictest of what either store knows is always a safe answer.
     */
    private fun stricter(
        first: SignPolicySelection,
        second: SignPolicySelection
    ): SignPolicySelection =
        if (first.toSignPolicy().ordinal <= second.toSignPolicy().ordinal) first else second

    /**
     * Pins [callerPackage] to [selection], or clears its override when null.
     *
     * `setAppOverride` returns its backing store's `commit()` result, which is the only
     * signal that separates "on disk" from "in the in-memory map a failed commit left
     * behind"; a read-back cannot, because the encrypted prefs serve that cached value.
     * Which store is written first differs by direction, for the reasons at each branch.
     *
     * An unconfirmed write does not say which value is stored, so Manual is pinned as a
     * best-effort repair: the core may hold the old tier, or serve the new one from memory
     * while its disk still holds the old. The repair can fail too, which is why the floor
     * in [resolve] rather than the repair is what actually bounds this: the row holds the
     * tier that was asked for, so the app can never resolve looser than it.
     *
     * The row write is not guarded. It is the index, so a row that cannot be written
     * means the change did not take, and the screen reports that too.
     *
     * A lapsed app is retired first, as [PermissionStore.setAppExpiry] does: a choice
     * written over its row would end the expiry and hand its grants and opt-in back
     * without re-approval. If that cannot be confirmed the change is refused by throwing.
     * If the check itself fails, nothing is known about the row, so the row is left alone
     * and the core is pinned to Manual, which can only tighten.
     */
    suspend fun setOverride(
        core: SignPolicyStore?,
        permissions: PermissionStore,
        callerPackage: String,
        selection: SignPolicySelection?,
        autoSigning: AutoSigningSafeguards? = null
    ) {
        val lapsed = runCatching {
            permissions.retireExpiredApp(callerPackage, core, autoSigning)
            permissions.isAppExpired(callerPackage)
        }.getOrElse { failure ->
            if (failure is CancellationException) throw failure
            if (selection != null && core != null) wrote(core, callerPackage, SignPolicySelection.MANUAL)
            throw failure
        }
        check(!lapsed) { "Lapsed app could not be retired" }
        if (selection == null) {
            // Drop the row first. A core clear that does not land then leaves a tier
            // known to one side only, which resolves to Manual: the chosen tier is gone,
            // which is what the user asked for, and the leftover cannot widen anything.
            // Keeping the row instead would let [migrateLegacyOverrides] copy its tier
            // back into the empty slot at the next startup and silently revert the clear.
            permissions.setAppSignPolicyOverride(callerPackage, null)
            // Hygiene, not the clear itself: drop the now-unreachable tier so nothing
            // picks it up again. Nothing to drop when there is no store this session.
            // A leftover resolves to Manual, so record it as that. With no row and no
            // permissions the app would be asked about without being listed anywhere.
            if (core != null && !wrote(core, callerPackage, null)) {
                permissions.setAppSignPolicyOverride(callerPackage, SignPolicy.MANUAL.ordinal)
            }
            return
        }
        if (core == null) {
            // No core store this session, so there is nowhere to put the tier and nothing
            // would honor it. Record the app as pinned at Manual, which is what it
            // resolves to anyway while the store is missing, rather than recording a tier
            // that cannot take effect. A looser choice is simply refused until the store
            // is back.
            permissions.setAppSignPolicyOverride(callerPackage, SignPolicy.MANUAL.ordinal)
            return
        }
        // Index first, so a tier write that does not land leaves the app pinned-but-
        // unknown, which resolves to Manual rather than dropping it onto the global.
        //
        // A row write that THROWS must not skip the tier write, though. The floor means a
        // core holding the new tier against a row holding the old one resolves to the
        // stricter of the two, so attempting the tier write can only tighten: a
        // tightening still takes effect, and a loosening is refused because the old row
        // value wins. Returning early here instead would leave both stores on the old
        // tier and silently lose the tightening, which is what the previous ordering did.
        val rowFailure = runCatching {
            permissions.setAppSignPolicyOverride(callerPackage, selection.toSignPolicy().ordinal)
        }.exceptionOrNull()
        if (!wrote(core, callerPackage, selection)) {
            // Unconfirmed: `false` does not say which value is stored, so pin Manual. If
            // that does not land either, the floor still bounds the app by whichever tier
            // each store holds.
            wrote(core, callerPackage, SignPolicySelection.MANUAL)
        }
        // Reported after the tier write, so the screen still tells the user the change did
        // not fully take and re-reads what actually resolved.
        rowFailure?.let { throw it }
    }

    /**
     * Whether the core durably recorded [selection]. A throw counts as a failed write,
     * so a faulting store is repaired like any other unconfirmed write rather than
     * surfacing to the caller: the settings UI resolves this from a coroutine.
     */
    private fun wrote(
        core: SignPolicyStore,
        callerPackage: String,
        selection: SignPolicySelection?,
        account: String? = null
    ): Boolean = runCatching {
        setCoreOverride(core, callerPackage, selection, account ?: requireAccount())
    }.getOrDefault(false)

    /**
     * Copies the row values into the core at startup, which is what moves a pinned app
     * from resolving Manual to resolving its chosen tier.
     *
     * Gated on persisted markers in [markers] rather than only on the core looking empty
     * for a package. The core reports an unreadable tier as Manual rather than absent, so
     * the absence check holds against that fault. The markers are still what bounds this,
     * because a copy whose outcome is unknown must not be retried: `setOverride` pins
     * Manual in the core when its write is unconfirmed while the row keeps the tier the
     * user asked for, so core-stricter-than-row is a state this code produces
     * deliberately, and a second copy would undo it.
     *
     * Each package's marker is written before its copy is attempted, and a package whose
     * marker cannot be persisted is skipped rather than copied unrecorded: an attempt that
     * left no record is the only way a package gets copied twice. The run-wide marker is
     * then set only once every row was attempted, so a run that threw partway leaves the
     * packages it never reached to a later startup instead of abandoning them. The
     * per-package markers are what make that retry safe.
     *
     * Skipping is always the strict direction, and it costs a prompt rather than widening
     * anything. What it costs differs by case. A package no run has reached yet is copied by
     * a later startup. A package whose marker is already recorded gets no later copy at all:
     * it resolves Manual until the user picks its tier again. That is the accepted price of
     * closing the double-copy window, and it includes the plain case of the process being
     * killed between the marker commit and the write, with no fault involved at all. A
     * two-phase in-progress marker would not buy anything, because in-progress is precisely
     * the unknown outcome that must not be retried.
     */
    suspend fun migrateLegacyOverrides(
        core: SignPolicyStore,
        permissions: PermissionStore,
        markers: SharedPreferences
    ) {
        // Installs that completed this copy before the markers became per-package have
        // only this one, and none of the per-package ones. Honoring it first is what keeps
        // them from being migrated a second time.
        if (markers.getBoolean(SignPolicySelectionPrefs.APP_OVERRIDE_MIGRATION_MARKER, false)) return
        // Each package's marker is claimed before its core read, and that read throws with
        // no account, so running now would mark packages that were never copied. Taken once:
        // a switch during the run must not land the previous account's row tiers in the
        // next account's scope, so the run stops when the account changes.
        val account = activeAccount() ?: return

        val everyRowAttempted = runCatching {
            var complete = true
            for (settings in permissions.getAllAppSettings()) {
                // Cheap filter on the snapshot. What actually gets copied is the fresh read
                // below, which is the authority.
                if (settings.signPolicyOverride == null) continue
                // The snapshot can be well out of date by the time the Keystore writes in
                // this loop reach this package, so the row is read again here. A user who
                // tightened the app in the meantime must not have the stale, looser choice
                // written into the core behind them. The floor in [resolve] is what keeps
                // that from widening anything today, but only because nothing reads the
                // core's tier without the row beside it.
                val current = permissions.getAppSettings(settings.callerPackage)
                val ordinal = current?.signPolicyOverride
                // An expired row is on its way out via the expiry sweep, and the core
                // keeps no expiry, so copying it would turn a time-boxed override into a
                // permanent one. It already resolves to nothing.
                //
                // Not an attempt, so it must not count as one: the sweep keeps an expired
                // row whose core clear it could not confirm, and if that row's window is
                // ever refreshed with its tier intact, claiming the run-wide marker here
                // would leave the live row's tier uncopyable. A row that went away
                // entirely drops out of the next snapshot, so it cannot withhold the
                // marker for good.
                if (current == null || ordinal == null || current.isExpired()) {
                    complete = false
                    continue
                }
                val marker = SignPolicySelectionPrefs.appOverrideMarkerKey(settings.callerPackage)
                // Checked before the core read, which costs a Keystore round trip.
                if (markers.getBoolean(marker, false)) continue
                if (!markers.edit().putBoolean(marker, true).commit()) {
                    // `commit()` applies to the in-memory map before it reports the disk
                    // write, and a write serializes the whole map, so the marker has to be
                    // taken back out: left there, the next successful commit in this run
                    // persists a marker for a package nothing was copied for, and that
                    // package is then skipped forever. The removal only has to reach memory
                    // to do its job, which is why its own result is not checked.
                    markers.edit().remove(marker).commit()
                    if (BuildConfig.DEBUG) Log.w(TAG, "Could not record a migration attempt; deferring one package")
                    complete = false
                    continue
                }
                // A read that could not answer is not a licence to copy: the tier it failed
                // to produce may be stricter than this row's. Caught per package so one
                // package's fault does not abandon the rest of the run.
                if (activeAccount() != account) return
                val existing = runCatching { coreOverride(core, settings.callerPackage, account) }
                if (existing.isFailure || existing.getOrNull() != null) continue
                // A copy that did not confirm pins Manual instead of being retried. `false`
                // does not say which value is stored, and the platform prefs serve the new
                // one from memory for the rest of the process either way, so a retry on a
                // later start is a copy whose outcome is already unknown: if the core
                // durably holds the stricter Manual that an unconfirmed `setOverride` write
                // pinned, and the read of it faults, the retry widens the app. Tightening
                // instead costs the user a re-pick.
                val tier = SignPolicy.fromOrdinal(ordinal).toSelection()
                if (!wrote(core, settings.callerPackage, tier, account)) {
                    wrote(core, settings.callerPackage, SignPolicySelection.MANUAL, account)
                }
            }
            complete
        }.onFailure {
            if (BuildConfig.DEBUG) Log.w(TAG, "Sign-policy override migration failed", it)
        }.getOrDefault(false)

        if (everyRowAttempted) {
            // The per-package markers are dead once this lands, because the return above
            // happens before any of them is read. Dropped in the same editor so the file
            // stops carrying a standing list of which apps the user pinned, and so the
            // run-wide marker cannot be set without them going with it.
            val edit = markers.edit()
                .putBoolean(SignPolicySelectionPrefs.APP_OVERRIDE_MIGRATION_MARKER, true)
            SignPolicySelectionPrefs.removeAppOverrideMarkers(markers, edit)
            edit.commit()
        }
    }

    /**
     * Moves each pinned app's tier from the core's pre-account key into the active
     * account, once.
     *
     * Before account scoping the core kept one tier per package. It still reads that key,
     * but only as a floor under the global policy, so an app pinned looser than the global
     * would resolve to the global until its tier is adopted. Only the active account can
     * adopt: an account switch, which is also what deleting the active account runs,
     * wipes the rows and sets the marker, so no later account inherits the earlier one's
     * tiers. No active account is set only when no row carries a tier, since then there
     * is nothing to adopt. A row with a tier and no account is a read fault rather than
     * an empty device, so it waits for a later start instead of giving the tiers up.
     *
     * Only packages with a row are adopted. One without a row resolves to Manual whatever
     * the core holds, so adopting it would change nothing. The marker is set only once
     * every adoption returned true, so a read fault is retried at the next start, and a
     * retry is safe because the core never replaces a tier already scoped to the account.
     */
    suspend fun adoptLegacyOverrides(
        core: SignPolicyStore,
        permissions: PermissionStore,
        markers: SharedPreferences
    ) {
        if (markers.getBoolean(SignPolicySelectionPrefs.LEGACY_OVERRIDE_ADOPTION_MARKER, false)) return
        val account = activeAccount()
        val adopted = runCatching {
            val pinned = permissions.getAllAppSettings().filter { it.signPolicyOverride != null }
            if (account == null) {
                pinned.isEmpty()
            } else {
                pinned.map { runCatching { core.adoptLegacyOverride(account, it.callerPackage) }.getOrDefault(false) }
                    .all { it }
            }
        }.getOrDefault(false)
        if (adopted) {
            markers.edit().putBoolean(SignPolicySelectionPrefs.LEGACY_OVERRIDE_ADOPTION_MARKER, true).commit()
        } else if (BuildConfig.DEBUG) {
            Log.w(TAG, "Sign-policy override adoption incomplete; retrying at next start")
        }
    }
}
