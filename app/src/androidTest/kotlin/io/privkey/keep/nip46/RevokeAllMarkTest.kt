package io.privkey.keep.nip46

import android.content.Context
import android.content.SharedPreferences
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class RevokeAllMarkTest {
    private lateinit var prefs: SharedPreferences
    private val a = "aa".repeat(32)
    private val b = "bb".repeat(32)

    @Before
    fun setUp() {
        prefs = InstrumentationRegistry.getInstrumentation().targetContext
            .getSharedPreferences("revoke_all_mark_test", Context.MODE_PRIVATE)
        prefs.edit().clear().commit()
    }

    @After
    fun tearDown() {
        prefs.edit().clear().commit()
    }

    @Test
    fun aSavedMarkOutlivesTheProcess() {
        RevokeAllMark(prefs).set(a)
        assertTrue(RevokeAllMark(prefs).isSet(a))
    }

    @Test
    fun aMarkCoversOnlyItsAccount() {
        val mark = RevokeAllMark(prefs)
        mark.set(a)
        assertFalse(mark.isSet(b))
        var revoked = false
        mark.revokeIfSet(b) { revoked = true }
        assertFalse(revoked)
        assertTrue(RevokeAllMark(prefs).isSet(a))
    }

    @Test
    fun theAccountIsMatchedWhateverItsCase() {
        RevokeAllMark(prefs).set(a.uppercase())
        assertTrue(RevokeAllMark(prefs).isSet(a))
    }

    @Test
    fun aStartClearsOnlyItsAccountsMarkOnceItRevoked() {
        val mark = RevokeAllMark(prefs)
        mark.set(a)
        mark.set(b)
        var revoked = 0
        mark.revokeIfSet(a) { revoked++ }
        assertEquals(1, revoked)
        assertFalse(RevokeAllMark(prefs).isSet(a))
        assertTrue(RevokeAllMark(prefs).isSet(b))
    }

    @Test
    fun aRevokeThatThrowsKeepsTheMark() {
        val mark = RevokeAllMark(prefs)
        mark.set(a)
        assertThrows(IllegalStateException::class.java) { mark.revokeIfSet(a) { throw IllegalStateException("core") } }
        assertTrue(RevokeAllMark(prefs).isSet(a))
    }

    @Test
    fun aStartDoesNotClearAMarkSetWhileItRevoked() {
        val mark = RevokeAllMark(prefs)
        mark.set(a)
        mark.revokeIfSet(a) { mark.set(a) }
        assertTrue(mark.isSet(a))
        assertTrue(RevokeAllMark(prefs).isSet(a))
    }

    @Test
    fun aStartWithNoMarkRevokesNothing() {
        var revoked = false
        RevokeAllMark(prefs).revokeIfSet(a) { revoked = true }
        assertFalse(revoked)
    }

    // That one names no account, so it waits for the account the core moved the old bunker
    // settings to (BunkerService.applyLegacyMarks) rather than going to whichever starts.
    @Test
    fun aMarkFromBeforeAccountsIsLeftToTheLegacyOwner() {
        prefs.edit().putBoolean(BunkerService.KEY_REVOKE_ALL_ON_START, true).commit()
        val mark = RevokeAllMark(prefs)
        assertFalse(mark.isSet(a))
        mark.set(a)
        mark.revokeIfSet(a) {}
        assertTrue(prefs.getBoolean(BunkerService.KEY_REVOKE_ALL_ON_START, false))
    }

    @Test
    fun aMarkThatCouldNotBeSavedStillAppliesInThisProcess() {
        val mark = RevokeAllMark(failingCommits(prefs) { true })
        assertThrows(IllegalStateException::class.java) { mark.set(a) }
        assertTrue(mark.isSet(a))
        assertFalse(RevokeAllMark(prefs).isSet(a))
    }

    @Test
    fun aClearThatCouldNotBeSavedKeepsTheMark() {
        var failing = false
        val mark = RevokeAllMark(failingCommits(prefs) { failing })
        mark.set(a)
        failing = true
        assertThrows(IllegalStateException::class.java) { mark.revokeIfSet(a) {} }
        assertTrue(mark.isSet(a))
    }

    // A commit that fails as a disk write does: reported as not saved, and not applied here.
    private fun failingCommits(prefs: SharedPreferences, failing: () -> Boolean) = object : SharedPreferences by prefs {
        override fun edit(): SharedPreferences.Editor {
            val editor = prefs.edit()
            return object : SharedPreferences.Editor by editor {
                override fun putStringSet(key: String?, values: MutableSet<String>?): SharedPreferences.Editor = apply { editor.putStringSet(key, values) }
                override fun remove(key: String?): SharedPreferences.Editor = apply { editor.remove(key) }
                override fun commit(): Boolean = if (failing()) false else editor.commit()
            }
        }
    }
}
