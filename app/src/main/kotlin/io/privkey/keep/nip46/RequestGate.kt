package io.privkey.keep.nip46

import io.privkey.keep.uniffi.BunkerClientState
import io.privkey.keep.uniffi.BunkerStatus
import io.privkey.keep.uniffi.ConnectAuthorization

internal enum class RequestGate { REJECT_UNAUTHORIZED, RATE_LIMIT_THEN_PROCEED }

/**
 * Whether a completed NIP-46 connect is a new pairing, which passes the request gate.
 * Authorization is driven by the signer core's explicit assertion of why the
 * connect was accepted: only an explicit-consent reason (a matched connect secret
 * or a user-approved prompt) counts. `AUTO_APPROVED` means the core accepted the
 * connect with neither a secret nor a prompt, and `READMITTED` that a client came back
 * on a grant it still holds, so neither lets in a client that was not in already.
 *
 * Pure function: no Service state, no native calls, fully unit-testable.
 */
internal fun isNewPairing(authorization: ConnectAuthorization): Boolean =
    when (authorization) {
        ConnectAuthorization.SECRET_MATCHED, ConnectAuthorization.USER_APPROVED -> true
        ConnectAuthorization.AUTO_APPROVED, ConnectAuthorization.READMITTED -> false
    }

/**
 * Whether a listed client in [state] is refused until it pairs again, as one paired before
 * the core saved pairings is once the link it used is used up. Only a running bunker can
 * tell: with it stopped every client reads as not live. "May", since a client whose link is
 * still unused gets in with it.
 */
internal fun mayNeedToPairAgain(status: BunkerStatus, state: BunkerClientState): Boolean =
    status == BunkerStatus.RUNNING && state == BunkerClientState.LISTED_NOT_LIVE

/**
 * Lets a client that just paired into [cache], unless a revoke covers it. A revoke marks its
 * client before it empties the cache, so one that lands while this adds the client is seen
 * after. Returns whether the client is in.
 */
internal fun admitPaired(pk: String, cache: MutableSet<String>, revoked: () -> Boolean): Boolean {
    if (revoked()) return false
    cache.add(pk)
    if (!revoked()) return true
    cache.remove(pk)
    return false
}

/**
 * Orders the NIP-46 request gates (gh #316): the authorization gate runs
 * before the shared global rate limiter so unauthorized traffic cannot
 * burn the global budget. `connect` is the legitimate unauthenticated path, so it
 * passes the authorization gate but is still subject to rate limiting.
 *
 * - [RequestGate.REJECT_UNAUTHORIZED] — reject without consulting the rate limiter.
 * - [RequestGate.RATE_LIMIT_THEN_PROCEED] — apply the global rate limit, then proceed.
 *
 * Pure function: no Service state, no native calls, fully unit-testable.
 */
internal fun requestGateDecision(
    isAuthorized: Boolean,
    isConnectRequest: Boolean
): RequestGate =
    if (!isAuthorized && !isConnectRequest) {
        RequestGate.REJECT_UNAUTHORIZED
    } else {
        RequestGate.RATE_LIMIT_THEN_PROCEED
    }

/**
 * Whether a NIP-46 client is authorized to have its (non-connect) requests
 * served. The client must be held by an accept of its `nostrconnect://` link still in
 * flight ([inPendingAuth]) or be in the authorized-clients cache. This is the security-critical authorization
 * boolean feeding [requestGateDecision].
 *
 * Pure function: no Service state, no native calls, fully unit-testable.
 */
internal fun isClientAuthorized(
    inPendingAuth: Boolean,
    inCache: Boolean
): Boolean = inPendingAuth || inCache
