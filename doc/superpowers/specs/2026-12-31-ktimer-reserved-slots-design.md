# ktimer Reserved Slots — Design

**Status:** approved-in-chat, pending written-spec review
**Date:** 2026-12-31
**Author:** Douglas Mun (with Claude Opus 4.8)

## Problem

`ktimer` is a fixed pool of `KTIMER_MAX = 32` slots with a single free-list
(`free_head`). `ktimer_add` returns `0` when the pool is exhausted
(`ktimer.c:49`). A periodic timer implemented as a self-re-arming one-shot —
reclaim's 3 s pressure waker (`reclaim.c:426`), and the pattern ktimer's own
design doc endorses — frees its slot when it fires, then immediately calls
`ktimer_add` to re-arm. If the pool filled between the fire and the re-arm,
that `ktimer_add` returns `0`, the waker is never rescheduled, and reclaim
goes **permanently silent** — the one mechanism that would retry is the one
that failed.

This was accepted as a known limitation during reclaim phase-2 (PRs #200,
#201, merged). Pool exhaustion is most likely under exactly the memory
pressure reclaim exists to measure, so the limitation bites on the feature's
own workload. The robust fix needs a ktimer API change: a slot the periodic
timer owns for its whole lifetime, which general `ktimer_add` can never
consume.

## Goal

A periodic, long-lived kernel timer is guaranteed a slot for its entire
lifetime, independent of general timer-pool pressure. Its re-arm cannot fail.

**Success:** reclaim's waker re-arms into an owned slot that survives any
number of general-pool exhaustion events; a full general pool never silences
it.

## Non-goals

- Growing the pool beyond 32 slots.
- Changing one-shot `ktimer_add` / `ktimer_cancel` semantics for existing
  callers (they simply see 30 general slots instead of 32).
- Changing the reclaim *sweep* path — it is transient, lives on the general
  pool, and already disarms correctly on a failed add.
- Dynamic resizing of the reserved region (fixed at compile time).

## Design

### 1. Pool partition

`KTIMER_MAX = 32` splits into a general region and a reserved region, fixed
at compile time:

```c
#define KTIMER_RESERVED  2u                               /* dedicated slots */
#define KTIMER_MAX       32u
#define KTIMER_GENERAL   (KTIMER_MAX - KTIMER_RESERVED)   /* 30 */
```

- Slots `[0, KTIMER_GENERAL)` form the general free-list `free_head` that
  `ktimer_add` draws from — behavior unchanged, 30 slots instead of 32.
- Slots `[KTIMER_GENERAL, KTIMER_MAX)` are the reserved region, **never
  linked into `free_head`**. A separate `reserved_free` free-list (or a
  2-bit in-use mask) tracks them.

**Core invariant:** a reserved slot index is only ever handed out by
`ktimer_reserve()`. `ktimer_add` physically cannot allocate one, because it
only ever walks `free_head`, which no reserved slot is on. The guarantee is
structural, not a runtime check on the hot path.

Rationale for 2: covers the waker today with one spare for a future periodic
kernel timer, while keeping the general pool nearly full (30/32).

### 2. API surface (ktimer.h)

```c
typedef uint32_t ktimer_reservation_t;   /* 0 = invalid / none */

/* Reserve a dedicated slot for a long-lived periodic timer. Returns a
 * reservation handle (nonzero), or 0 if all reserved slots are taken.
 * The slot is not armed yet. Call once at boot per periodic timer. */
ktimer_reservation_t ktimer_reserve(void);

/* (Re)arm a reserved timer into its own dedicated slot. Always succeeds —
 * the slot is owned, never on the general free-list — so a periodic
 * callback can re-arm itself from inside its own fire without racing the
 * pool. Replaces any still-pending arm on the same reservation. */
void ktimer_rearm_reserved(ktimer_reservation_t r, uint32_t ms,
                           ktimer_fn_t fn, void *arg);

/* Release a reservation back to the reserved region. Cancels any pending
 * arm on it first. A stale or 0 handle is a safe no-op. */
void ktimer_release(ktimer_reservation_t r);
```

Semantics:

- `ktimer_reservation_t` is a stable handle (reserved-region index +
  generation) distinct from `ktimer_id_t`. It persists across fires; a
  `ktimer_id_t` does not (every fire invalidates it via the gen bump).
- `ktimer_rearm_reserved` arms the reserved slot into the delta-chain
  **without touching `free_head`**. No allocation means no failure — this
  is what closes the `reclaim.c:426` race. If the reservation is already
  armed (pending), it is re-armed in place (cancel-then-insert on the owned
  slot); the chain's relative-delta bookkeeping is maintained exactly as
  `ktimer_cancel` + `ktimer_add` would.
- The reservation handle's generation bumps only on `ktimer_release`, not on
  fire, so the handle survives arbitrarily many fires.

### 3. ktimer_service fire-path change

Today every fired slot returns to `free_head` (`ktimer.c:124-125`). A fired
**reserved** slot must instead become *owned-but-idle*: unlinked from the
delta-chain, re-armable by its owner, never visible to `ktimer_add`. The
service loop routes on the slot's region:

- general slot (`slot < KTIMER_GENERAL`) → return to `free_head` (as today).
- reserved slot (`slot >= KTIMER_GENERAL`) → mark `active = 0`, leave the
  reservation owning it; do **not** push to `free_head`.

The ABA/generation scheme still bumps the fired timer's `ktimer_id_t` gen so
any leftover one-shot id is invalidated; the *reservation* handle is separate
and unaffected.

### 4. reclaim consumer change

- `reclaim_timer_start()`: call `ktimer_reserve()` once, store the handle in
  a file-static, and `ktimer_rearm_reserved()` the waker into it.
- `reclaim_waker_cb` tail (`reclaim.c:426`): replace the unchecked
  `ktimer_add(RECLAIM_WAKER_MS, ...)` with
  `ktimer_rearm_reserved(waker_res, RECLAIM_WAKER_MS, reclaim_waker_cb, NULL)`
  — which cannot fail, so the waker is never lost.
- The sweep stays on the general pool via `ktimer_add`; its failure path
  already disarms and lets the (now bulletproof) waker re-wake it. One
  reserved slot used, one spare.
- If `ktimer_reserve()` ever returns 0 at boot (misconfiguration — more
  reserving callers than `KTIMER_RESERVED`), reclaim falls back to the old
  `ktimer_add` self-re-arm so boot still works; this path is asserted in the
  selftest rather than left silent.

### 5. Testing (FI selftest via verify-ktimer.sh)

All fail-first and mutation-checked. Added to `ktimer_selftest` in
`ktimer.c`, each emitting a `[KTIMER] <name>: PASS|FAIL` line folded into the
existing verdict.

1. **Reserved slot survives pool exhaustion:** reserve, fill all 30 general
   slots, then `ktimer_rearm_reserved` arms and the callback fires on its
   tick. *Mutant:* route reserved fires back to `free_head` → the reserved
   re-arm under a full general pool fails.
2. **ktimer_add never returns a reserved slot:** with a live reservation,
   exhaust the general pool; the 31st `ktimer_add` returns 0 while the
   reservation is still armable. *Mutant:* seed `free_head` with a reserved
   index → add hands out a reserved slot, assertion trips.
3. **Reserved fire keeps ownership:** arm a reserved timer, fire it N times
   under a full general pool; it re-arms and fires every time (owned slot
   never leaks to the general pool).
4. **Release returns the slot:** after `ktimer_release`, reserved-free count
   rises; a subsequent `ktimer_reserve` succeeds again; general pool still 30.
5. **Partition accounting invariant:** at every step,
   `general_chain + general_free == KTIMER_GENERAL` and
   `reserved_in_use + reserved_free == KTIMER_RESERVED`.
6. **reclaim boot fallback:** when reservations are exhausted,
   `reclaim_timer_start` still arms a working (general-pool) waker — proven
   by a reclaim-side assertion, so the fallback is not silently broken.

## Constraints

- LF line endings; `-Wall -Wextra -Werror` clean.
- FI selftest reachable via `verify-ktimer.sh` (and reclaim's via
  `verify-reclaim.sh`); harness requires `VERDICT: PASS` with zero FAILs.
- Fires run in ktimerd task context (not ISR), single-core i686 — no
  cross-core concurrency, but `ktimer_service` fires callbacks with IRQs
  enabled (`ktimer.c:129`), so a callback re-arming its own reserved slot
  must be safe against the critical-section discipline already in `ktimer.c`.
- Every change lands as a PR merged by Douglas.

## Files

- `src/ktimer.h` — new types/decls (Section 2).
- `src/ktimer.c` — partition, reserve/rearm/release, fire-path routing,
  selftest additions.
- `src/reclaim.c` — waker uses the reservation (Section 4).
- `doc/KTIMER_DESIGN.md` — document the reserved-slot concept.
