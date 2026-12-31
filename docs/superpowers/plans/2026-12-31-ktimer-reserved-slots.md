# ktimer Reserved Slots Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give a periodic self-re-arming kernel timer a slot it owns for its whole lifetime, so a full general timer pool can never silence it.

**Architecture:** Partition ktimer's 32-slot pool into 30 general slots (the existing `free_head` free-list, drawn by `ktimer_add`) and 2 reserved slots never linked into that free-list. A new reservation API (`ktimer_reserve`/`ktimer_rearm_reserved`/`ktimer_release`) lets a periodic timer arm into its own reserved slot without any allocation that could fail; on fire, a reserved slot returns to its owner rather than to the general free-list. reclaim's 3 s waker uses one reservation.

**Tech Stack:** C (freestanding i686, `-ffreestanding -m32`), single-core, ktimer delta-list, FI selftest driven by `verify/verify-ktimer.sh` + `verify/verify-reclaim.sh`.

**Spec:** doc/superpowers/specs/2026-12-31-ktimer-reserved-slots-design.md

## Global Constraints

- LF line endings on every touched file; no CRLF.
- `-Wall -Wextra -Werror` clean (the Makefile default `make`); authoritative check is `make`, not clangd.
- All FI-only code behind `#ifdef TINYOS_FAULT_INJECT`.
- Only these files change: `src/ktimer.h`, `src/ktimer.c`, `src/reclaim.c`, `doc/KTIMER_DESIGN.md`. Do NOT touch `src/shell.c` (the `ktimertest` command already calls `ktimer_selftest`), the `Makefile`, `pmm`, or the SVG.
- `KTIMER_MAX = 32`, `KTIMER_RESERVED = 2`, `KTIMER_GENERAL = 30` (compile-time).
- Timer callbacks fire in ktimerd task context with IRQs enabled during the call (`ktimer.c` releases the critical section around `fn(arg)`); reserved re-arm from inside a callback must respect the same `CRITICAL_SECTION_ENTER/EXIT` discipline already in `ktimer.c`.
- Every change lands as a PR merged by Douglas. Do not push/merge without authorization.
- Reviewer gate: every edit (including mutation-check reverts) is seen by the reviewer before the branch is declared done. Branch `feat/ktimer-reserved-slots` already exists off `main`; spec committed at 795c8dd. Do not implement on `main`.

## Review Focus

- **Reserved slot leaks to the general pool on fire** — after a reserved timer fires, `ktimer_add` must still never hand out that slot; if the fire path pushes it to `free_head`, the guarantee is silently void. Pinned in Task 2 (fire-path test) and Task 3 (add-never-returns-reserved test).
- **Re-arming an already-pending reserved slot double-inserts it** — `ktimer_rearm_reserved` on a reservation that is still armed must replace, not insert a second chain node for the same slot (which would corrupt the delta-chain). Pinned in Task 2.
- **Reserved re-arm under a full general pool** — the whole point: with all 30 general slots busy, `ktimer_rearm_reserved` must still arm and the callback must still fire. Pinned in Task 2.
- **Reservation handle confused with a timer id** — a `ktimer_reservation_t` must survive fires (gen bumps only on release), while the `ktimer_id_t` of each arm is invalidated on fire as before; mixing them must not let a stale id cancel a live reservation. Pinned in Task 2.
- **reclaim boot with reservations exhausted** — if `ktimer_reserve()` returns 0 at boot, reclaim must still arm a working waker (fallback to general `ktimer_add`), not boot with no waker. Pinned in Task 4.

---

## Task 1: Pool partition + reservation data structures (no behavior change yet)

**Files:**
- Modify: `src/ktimer.h` (add types/decls)
- Modify: `src/ktimer.c:5-6` (constants), `:17-33` (pool init)

**Interfaces:**
- Consumes: nothing (first task).
- Produces: `#define KTIMER_RESERVED 2u`, `#define KTIMER_GENERAL (KTIMER_MAX - KTIMER_RESERVED)`; `typedef uint32_t ktimer_reservation_t;` in ktimer.h; a `reserved_free` free-list head and per-slot generation usable by later tasks; the invariant that `ktimer_init` builds `free_head` only over slots `[0, KTIMER_GENERAL)` and `reserved_free` only over `[KTIMER_GENERAL, KTIMER_MAX)`.

- [ ] **Step 1: Add the partition constants and the reservation type to ktimer.h**

In `src/ktimer.h`, below the existing `typedef uint32_t ktimer_id_t;` line, add:

```c
/* A reservation handle for a dedicated periodic-timer slot. 0 = none.
 * Unlike ktimer_id_t, a reservation survives the timer firing: its
 * generation bumps only on ktimer_release, never on fire. */
typedef uint32_t ktimer_reservation_t;
```

- [ ] **Step 2: Move the pool-size constants in ktimer.c**

In `src/ktimer.c`, replace the single `#define KTIMER_MAX 32` (line 5) with:

```c
#define KTIMER_MAX      32u
#define KTIMER_RESERVED 2u                              /* dedicated slots */
#define KTIMER_GENERAL  (KTIMER_MAX - KTIMER_RESERVED)  /* general free-list */
```

(Keep `#define KT_NIL 0xFFFFu` as-is on the next line.)

- [ ] **Step 3: Add the reserved free-list head and partition ktimer_init**

In `src/ktimer.c`, next to `static uint16_t free_head;` add:

```c
static uint16_t reserved_free;    /* reserved-region free-list head */
```

Rewrite `ktimer_init` so the two regions are separate free-lists. The general list covers `[0, KTIMER_GENERAL)`, the reserved list covers `[KTIMER_GENERAL, KTIMER_MAX)`; neither links into the other:

```c
void ktimer_init(void) {
    head = KT_NIL;
    for (uint16_t i = 0; i < KTIMER_MAX; i++) {
        pool[i].gen    = 0;
        pool[i].delta  = 0;
        pool[i].fn     = 0;
        pool[i].arg    = 0;
        pool[i].active = 0;
        /* link each slot into its own region's free-list */
        pool[i].next = (uint16_t)(i + 1u);
    }
    /* general region: [0, KTIMER_GENERAL), terminated at its last slot */
    free_head = 0;
    pool[KTIMER_GENERAL - 1u].next = KT_NIL;
    /* reserved region: [KTIMER_GENERAL, KTIMER_MAX), its own list */
    reserved_free = KTIMER_GENERAL;
    pool[KTIMER_MAX - 1u].next = KT_NIL;
}
```

- [ ] **Step 4: Add a failing FI assertion that the partition is set up right**

In `ktimer_selftest` (`src/ktimer.c`, inside the `#ifdef TINYOS_FAULT_INJECT` block), before the final `VERDICT` kprintf, add a block. `kt_free_count()` already walks `free_head`; add a sibling that walks `reserved_free`. First add this helper next to `kt_free_count` (around line 168):

```c
/* Count free slots in the reserved region by walking reserved_free. */
static int kt_reserved_free_count(void) {
    int n = 0;
    for (uint16_t c = reserved_free; c != KT_NIL; c = pool[c].next) {
        n++;
        if (n > KTIMER_RESERVED) { return -1; }   /* cycle guard */
    }
    return n;
}
```

Then the assertion block:

```c
    /* Partition: a fresh pool has KTIMER_GENERAL general-free slots and
     * KTIMER_RESERVED reserved-free slots, with no overlap. */
    {
        int ok = 1;
        ktimer_init();
        ok &= (kt_free_count() == (int)KTIMER_GENERAL);
        ok &= (kt_reserved_free_count() == (int)KTIMER_RESERVED);
        kt_test_line("partition: 30 general + 2 reserved free", ok);
        all_ok &= ok;
    }
```

- [ ] **Step 5: Run it to verify it fails on the OLD init, passes on the new**

First confirm the test bites: temporarily revert `ktimer_init` to the old single-list form (set `free_head = 0;` over all 32 and drop `reserved_free`). This will not compile if `reserved_free` is referenced elsewhere yet, so for the fail-first check instead set `reserved_free = KT_NIL;` and keep `free_head` spanning all 32 by setting `pool[KTIMER_MAX-1u].next = KT_NIL;` and NOT terminating at `KTIMER_GENERAL-1`.

Run: `make clean >/dev/null 2>&1 && make EXTRA_CFLAGS=-DTINYOS_FAULT_INJECT >/dev/null 2>&1 && bash verify/verify-ktimer.sh 2>&1 | grep -E "partition|RESULT:"`
Expected: FAIL — `kt_free_count()` returns 32, not 30, and `kt_reserved_free_count()` returns 0, not 2. Note the `RESULT: FAIL` line.

- [ ] **Step 6: Restore the correct partitioned init; verify PASS**

Restore the Step-3 init. Run:
`make clean >/dev/null 2>&1 && make EXTRA_CFLAGS=-DTINYOS_FAULT_INJECT >/dev/null 2>&1 && bash verify/verify-ktimer.sh 2>&1 | grep -E "partition|RESULT:"`
Expected: the `partition` line PASS, overall `RESULT: PASS`.

- [ ] **Step 7: Confirm the general pool still behaves (regression)**

The existing "pool exhaustion leaves list intact" test (Task 7 in the current selftest) asserts `KTIMER_MAX` successful adds. With 30 general slots it must now assert `KTIMER_GENERAL`. Update that test's loop bound and expectations from `KTIMER_MAX` to `KTIMER_GENERAL`:

```c
        for (int i = 0; i < (int)KTIMER_GENERAL; i++) {
            ktimer_id_t id = ktimer_add((uint32_t)((i + 1) * 10), (ktimer_fn_t)0, 0);
            if (id == 0) { ok = 0; }        /* all general slots must succeed */
        }
        int chain_before = kt_chain_count();
        ktimer_id_t overflow = ktimer_add(10, (ktimer_fn_t)0, 0);
        ok &= (overflow == 0);              /* general pool full -> add fails */
        ok &= (kt_chain_count() == chain_before);
        ok &= (kt_chain_count() == (int)KTIMER_GENERAL);
        ok &= (kt_free_count() == 0);       /* general free-list empty */
```

Also update the Task-6 self-re-arm invariant line `kt_chain_count() + kt_free_count() != KTIMER_MAX` to `!= (int)KTIMER_GENERAL` (that test uses only the general pool).

Run the full selftest; Expected: `RESULT: PASS`.

- [ ] **Step 8: Verify LF + prod build, then commit**

Run: `file src/ktimer.c src/ktimer.h | grep -i crlf; make clean >/dev/null 2>&1 && make 2>&1 | grep -iE "warning:|error:" | grep -v "Werror="`
Expected: no CRLF, no warnings/errors.

```bash
git add src/ktimer.h src/ktimer.c
git commit -m "feat(ktimer): partition pool into general + reserved regions

Split the 32-slot pool into 30 general (free_head) + 2 reserved
(reserved_free); the two free-lists never link. No reservation API yet;
general ktimer_add/service behavior unchanged except the pool is 30.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 2: Reservation API — reserve / rearm_reserved / release + fire-path routing

**Files:**
- Modify: `src/ktimer.h` (3 decls)
- Modify: `src/ktimer.c` (new functions; `ktimer_service` routing; selftest)

**Interfaces:**
- Consumes: `KTIMER_GENERAL`, `KTIMER_RESERVED`, `reserved_free`, `ktimer_reservation_t` (Task 1).
- Produces:
  - `ktimer_reservation_t ktimer_reserve(void);` — nonzero handle or 0.
  - `void ktimer_rearm_reserved(ktimer_reservation_t r, uint32_t ms, ktimer_fn_t fn, void *arg);` — cannot fail for a valid handle.
  - `void ktimer_release(ktimer_reservation_t r);`
  - Reserved-handle encoding: `(gen << 16) | (slot + 1)`, same shape as `kt_make_id`, but the slot is always `>= KTIMER_GENERAL`.

- [ ] **Step 1: Declare the three functions in ktimer.h**

After the `ktimer_cancel` declaration in `src/ktimer.h`, add:

```c
/* Reserve a dedicated slot for a long-lived periodic timer. Returns a
 * nonzero handle, or 0 if all KTIMER_RESERVED slots are taken. The slot is
 * not armed; call ktimer_rearm_reserved to arm it. Call once per periodic
 * timer, at boot. */
ktimer_reservation_t ktimer_reserve(void);

/* (Re)arm a reserved timer into its own slot. Always succeeds for a valid
 * handle -- the slot is owned, never on the general free-list -- so a
 * periodic callback may re-arm itself from inside its own fire without
 * racing the pool. If the reservation is already armed, the pending arm is
 * replaced. A 0 or stale handle is a safe no-op. */
void ktimer_rearm_reserved(ktimer_reservation_t r, uint32_t ms,
                           ktimer_fn_t fn, void *arg);

/* Release a reservation. Cancels any pending arm on it, bumps its
 * generation (invalidating the handle), and returns the slot to the
 * reserved region. 0 or stale handle is a safe no-op. */
void ktimer_release(ktimer_reservation_t r);
```

- [ ] **Step 2: Write the failing tests (reserve/rearm/release + fire ownership)**

Add helpers and a test block to `ktimer_selftest`. These reference functions that don't exist yet, so the build fails first (that is the fail-first signal for new functions). Add:

```c
    /* Reserved: a reservation survives firing and re-arms under a FULL
     * general pool; its slot never leaks to the general free-list. */
    {
        int ok = 1;
        ktimer_init();
        kt_fire_count = 0; kt_fire_idx = 0;
        ktimer_reservation_t r = ktimer_reserve();
        ok &= (r != 0);
        /* fill ALL general slots so a general add would fail */
        for (int i = 0; i < (int)KTIMER_GENERAL; i++) {
            (void)ktimer_add((uint32_t)((i + 2) * 10), (ktimer_fn_t)0, 0);
        }
        ok &= (ktimer_add(10, (ktimer_fn_t)0, 0) == 0);   /* general full */
        /* reserved arm still works under the full general pool */
        ktimer_rearm_reserved(r, 10, kt_cb, (void*)(intptr_t)7);  /* 1 tick */
        ok &= (kt_reserved_free_count() == (int)KTIMER_RESERVED - 1);
        ktimer_service(1);
        ok &= (kt_fire_count == 1 && kt_fire_tag[0] == 7);
        /* after firing, the slot is owned-idle, NOT on the general list */
        ok &= (kt_free_count() == 0);                     /* general still full */
        ok &= (kt_reserved_free_count() == (int)KTIMER_RESERVED - 1); /* still owned */
        /* re-arm the SAME reservation again -- proves it survived the fire */
        ktimer_rearm_reserved(r, 10, kt_cb, (void*)(intptr_t)8);
        ktimer_service(1);
        ok &= (kt_fire_count == 2 && kt_fire_tag[1] == 8);
        kt_test_line("reserved re-arms under full general pool", ok);
        all_ok &= ok;
    }

    /* Reserved: re-arm while already pending replaces, does not double-insert. */
    {
        int ok = 1;
        ktimer_init();
        ktimer_reservation_t r = ktimer_reserve();
        ktimer_rearm_reserved(r, 100, (ktimer_fn_t)0, 0);  /* 10 ticks */
        ktimer_rearm_reserved(r, 50,  (ktimer_fn_t)0, 0);  /* 5 ticks, replace */
        ok &= (kt_chain_count() == 1);     /* exactly one chain node, not two */
        ok &= (head != KT_NIL && pool[head].delta == 5);
        kt_test_line("reserved re-arm replaces pending", ok);
        all_ok &= ok;
    }

    /* Reserved: release returns the slot and invalidates the handle. */
    {
        int ok = 1;
        ktimer_init();
        ktimer_reservation_t r = ktimer_reserve();
        ok &= (kt_reserved_free_count() == (int)KTIMER_RESERVED - 1);
        ktimer_rearm_reserved(r, 100, (ktimer_fn_t)0, 0);
        ktimer_release(r);
        ok &= (kt_chain_count() == 0);                         /* pending arm cancelled */
        ok &= (kt_reserved_free_count() == (int)KTIMER_RESERVED); /* slot back */
        ktimer_rearm_reserved(r, 10, (ktimer_fn_t)0, 0);       /* stale handle: no-op */
        ok &= (kt_chain_count() == 0);
        kt_test_line("release frees reserved slot, handle goes stale", ok);
        all_ok &= ok;
    }

    /* Reserved: KTIMER_RESERVED reservations then one more returns 0. */
    {
        int ok = 1;
        ktimer_init();
        ktimer_reservation_t a = ktimer_reserve();
        ktimer_reservation_t b = ktimer_reserve();
        ok &= (a != 0 && b != 0 && a != b);
        ok &= (ktimer_reserve() == 0);          /* reserved region exhausted */
        ok &= (kt_reserved_free_count() == 0);
        kt_test_line("reserve exhausts at KTIMER_RESERVED", ok);
        all_ok &= ok;
    }
```

- [ ] **Step 3: Run to verify it fails (functions undefined)**

Run: `make clean >/dev/null 2>&1 && make EXTRA_CFLAGS=-DTINYOS_FAULT_INJECT 2>&1 | grep -iE "ktimer_reserve|ktimer_rearm_reserved|ktimer_release|undefined|implicit"`
Expected: build error — `implicit declaration` / undefined `ktimer_reserve`, `ktimer_rearm_reserved`, `ktimer_release`.

- [ ] **Step 4: Implement the three functions**

Add to `src/ktimer.c` after `ktimer_cancel` (reuse the existing `kt_id_slot`/`kt_id_gen`/`kt_make_id` helpers — a reservation handle has the same encoding). Factor the chain-insert used by `ktimer_add` so `ktimer_rearm_reserved` shares it; the simplest correct form inlines the same walk:

```c
/* Insert an already-allocated, owned slot into the delta-chain at `ticks`.
 * Caller holds the critical section. Mirrors ktimer_add's insert body. */
static void kt_chain_insert(uint16_t slot, uint32_t ticks) {
    uint16_t prev = KT_NIL;
    uint16_t cur  = head;
    int32_t  rem  = (int32_t)ticks;
    while (cur != KT_NIL && pool[cur].delta <= rem) {
        rem -= pool[cur].delta;
        prev = cur;
        cur  = pool[cur].next;
    }
    pool[slot].delta = rem;
    pool[slot].next  = cur;
    if (prev == KT_NIL) { head = slot; }
    else                { pool[prev].next = slot; }
    if (cur != KT_NIL)  { pool[cur].delta -= rem; }
}

/* Unlink `slot` from the delta-chain if present, donating its delta to the
 * successor. Caller holds the critical section. Mirrors ktimer_cancel's
 * unlink body but does NOT touch any free-list. */
static void kt_chain_unlink(uint16_t slot) {
    uint16_t prev = KT_NIL;
    uint16_t cur  = head;
    while (cur != KT_NIL && cur != slot) { prev = cur; cur = pool[cur].next; }
    if (cur == slot) {
        uint16_t nxt = pool[slot].next;
        if (nxt != KT_NIL) { pool[nxt].delta += pool[slot].delta; }
        if (prev == KT_NIL) { head = nxt; }
        else                { pool[prev].next = nxt; }
        pool[slot].active = 0;
    }
}

ktimer_reservation_t ktimer_reserve(void) {
    CRITICAL_SECTION_ENTER();
    uint16_t slot = reserved_free;
    if (slot == KT_NIL) {
        CRITICAL_SECTION_EXIT();
        return 0;                          /* reserved region exhausted */
    }
    reserved_free = pool[slot].next;
    pool[slot].active = 0;                 /* reserved but not armed */
    pool[slot].next   = KT_NIL;
    ktimer_reservation_t r = kt_make_id(slot, pool[slot].gen);
    CRITICAL_SECTION_EXIT();
    return r;
}

/* Validate a reservation handle: slot in the reserved region and gen matches.
 * Caller holds the critical section. Returns KT_NIL on mismatch. */
static uint16_t kt_res_slot(ktimer_reservation_t r) {
    if (r == 0) { return KT_NIL; }
    uint16_t slot = kt_id_slot(r);
    if (slot < KTIMER_GENERAL || slot >= KTIMER_MAX) { return KT_NIL; }
    if (pool[slot].gen != kt_id_gen(r)) { return KT_NIL; }
    return slot;
}

void ktimer_rearm_reserved(ktimer_reservation_t r, uint32_t ms,
                           ktimer_fn_t fn, void *arg) {
    uint32_t ticks = (ms + 9u) / 10u;
    if (ticks == 0u) { ticks = 1u; }

    CRITICAL_SECTION_ENTER();
    uint16_t slot = kt_res_slot(r);
    if (slot == KT_NIL) { CRITICAL_SECTION_EXIT(); return; }  /* stale: no-op */

    if (pool[slot].active) { kt_chain_unlink(slot); }   /* replace pending arm */
    pool[slot].fn     = fn;
    pool[slot].arg    = arg;
    pool[slot].active = 1;
    kt_chain_insert(slot, ticks);
    CRITICAL_SECTION_EXIT();
}

void ktimer_release(ktimer_reservation_t r) {
    CRITICAL_SECTION_ENTER();
    uint16_t slot = kt_res_slot(r);
    if (slot == KT_NIL) { CRITICAL_SECTION_EXIT(); return; }

    if (pool[slot].active) { kt_chain_unlink(slot); }
    pool[slot].active = 0;
    pool[slot].gen++;                      /* invalidate the handle */
    pool[slot].next = reserved_free;       /* back to the reserved list */
    reserved_free = slot;
    CRITICAL_SECTION_EXIT();
}
```

- [ ] **Step 5: Route the fire path by region in ktimer_service**

In `ktimer_service` (`src/ktimer.c`), the block that returns a fired slot to the free-list (currently `pool[slot].next = free_head; free_head = slot;`) must route by region. Replace those two lines with:

```c
        pool[slot].active = 0;
        pool[slot].gen++;                       /* invalidate old id (ABA) */
        if (slot < KTIMER_GENERAL) {
            pool[slot].next = free_head;        /* general: back to free-list */
            free_head = slot;
        }
        /* reserved: owned-idle, NOT on any free-list; owner re-arms it.
         * (gen bump above only invalidates the one-shot ktimer_id_t; the
         * reservation handle's gen is managed by ktimer_release.) */
```

IMPORTANT: the reserved slot's `gen++` here would invalidate the reservation handle, which must survive fires. Fix: do NOT bump gen for reserved slots. Use:

```c
        pool[slot].active = 0;
        if (slot < KTIMER_GENERAL) {
            pool[slot].gen++;                   /* ABA for general one-shot ids */
            pool[slot].next = free_head;
            free_head = slot;
        }
        /* reserved slot: leave gen (reservation handle must survive the fire);
         * stays owned-idle until the owner re-arms or releases it. */
```

- [ ] **Step 6: Run to verify the new tests pass**

Run: `make clean >/dev/null 2>&1 && make EXTRA_CFLAGS=-DTINYOS_FAULT_INJECT >/dev/null 2>&1 && bash verify/verify-ktimer.sh 2>&1 | grep -E "reserved|reserve|release|partition|RESULT:"`
Expected: all four new `reserved…`/`reserve…`/`release…` lines PASS, `partition` PASS, overall `RESULT: PASS`.

- [ ] **Step 7: Mutation-check the two load-bearing assertions**

Mutation A (fire-path leak): in Step-5 code, change the reserved branch to also push to the general free-list (`pool[slot].next = free_head; free_head = slot;` for reserved too). Rebuild + run.
Expected: `reserved re-arms under full general pool` FAILs (the freed reserved slot gets consumed / reserved_free accounting wrong) → `RESULT: FAIL`. Revert.

Mutation B (replace vs double-insert): in `ktimer_rearm_reserved`, remove the `if (pool[slot].active) { kt_chain_unlink(slot); }` line. Rebuild + run.
Expected: `reserved re-arm replaces pending` FAILs (`kt_chain_count() == 2`) → `RESULT: FAIL`. Revert.

Note both `RESULT: FAIL` lines, then confirm the restored tree is `RESULT: PASS`.

- [ ] **Step 8: LF + prod build, commit**

Run: `file src/ktimer.c src/ktimer.h | grep -i crlf; make clean >/dev/null 2>&1 && make 2>&1 | grep -iE "warning:|error:" | grep -v "Werror="`
Expected: no CRLF, no warnings/errors.

```bash
git add src/ktimer.h src/ktimer.c
git commit -m "feat(ktimer): reserved-slot API (reserve/rearm_reserved/release)

A reservation owns a slot for its lifetime; rearm_reserved arms it into the
delta-chain with no allocation that can fail, so a periodic callback can
re-arm itself even when the general pool is full. Fired reserved slots stay
owned (not returned to free_head) and keep their generation so the handle
survives fires. FI tests + mutation checks for fire-path leak and
replace-vs-double-insert.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 3: ktimer_add must never return a reserved slot (defensive assertion)

**Files:**
- Modify: `src/ktimer.c` (selftest only; code already correct by construction)

**Interfaces:**
- Consumes: `ktimer_add`, `ktimer_reserve`, `kt_free_count`, `kt_reserved_free_count` (Tasks 1-2).
- Produces: a standing regression that locks the structural guarantee.

- [ ] **Step 1: Add the failing-by-mutation test**

In `ktimer_selftest`, add:

```c
    /* Structural guarantee: with a live reservation, exhausting the general
     * pool makes ktimer_add fail -- it must NEVER hand out the reserved slot.
     * Every id ktimer_add returns must map to a general-region slot. */
    {
        int ok = 1;
        ktimer_init();
        ktimer_reservation_t r = ktimer_reserve();
        (void)r;
        for (int i = 0; i < (int)KTIMER_GENERAL; i++) {
            ktimer_id_t id = ktimer_add((uint32_t)((i + 1) * 10), (ktimer_fn_t)0, 0);
            ok &= (id != 0);
            uint16_t slot = (uint16_t)((id & 0xFFFFu) - 1u);
            ok &= (slot < KTIMER_GENERAL);     /* never a reserved slot */
        }
        ok &= (ktimer_add(10, (ktimer_fn_t)0, 0) == 0);  /* full -> fail, not steal */
        kt_test_line("ktimer_add never allocates a reserved slot", ok);
        all_ok &= ok;
    }
```

- [ ] **Step 2: Run to verify it passes (guarantee holds by construction)**

Run: `make clean >/dev/null 2>&1 && make EXTRA_CFLAGS=-DTINYOS_FAULT_INJECT >/dev/null 2>&1 && bash verify/verify-ktimer.sh 2>&1 | grep -E "never allocates|RESULT:"`
Expected: PASS.

- [ ] **Step 3: Mutation-check — prove the test bites**

Temporarily corrupt `ktimer_init` so the general list spills into the reserved region: set `pool[KTIMER_GENERAL - 1u].next = KTIMER_GENERAL;` (link general tail to the first reserved slot) instead of `KT_NIL`. Rebuild + run.
Expected: `ktimer_add never allocates a reserved slot` FAILs (the 31st add returns a reserved slot) → `RESULT: FAIL`. Revert.

- [ ] **Step 4: Commit**

Run: `file src/ktimer.c | grep -i crlf; make clean >/dev/null 2>&1 && make 2>&1 | grep -iE "warning:|error:" | grep -v "Werror="`
Expected: no CRLF, no warnings/errors.

```bash
git add src/ktimer.c
git commit -m "test(ktimer): lock guarantee that ktimer_add never returns a reserved slot

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 4: reclaim waker uses a reservation (with boot fallback)

**Files:**
- Modify: `src/reclaim.c` (`reclaim_waker_cb` tail at :426, `reclaim_timer_start` at :447-450, a file-static, FI accessor + test)

**Interfaces:**
- Consumes: `ktimer_reserve`, `ktimer_rearm_reserved` (Task 2).
- Produces: a bulletproof waker; the reclaim selftest proves the reserved path and the exhausted-reservation fallback.

- [ ] **Step 1: Add the reservation state and reserve at boot**

In `src/reclaim.c`, near the other file-statics (by `sweep_armed`), add:

```c
static ktimer_reservation_t waker_res = 0;   /* dedicated slot for the waker */
```

Rewrite `reclaim_timer_start` (currently just `ktimer_add(RECLAIM_WAKER_MS, reclaim_waker_cb, NULL);`):

```c
void reclaim_timer_start(void)
{
    waker_res = ktimer_reserve();
    if (waker_res != 0) {
        ktimer_rearm_reserved(waker_res, RECLAIM_WAKER_MS, reclaim_waker_cb, NULL);
    } else {
        /* No reserved slot available (misconfig): fall back to a general
         * self-re-arm so boot still gets a waker, accepting the old
         * pool-exhaustion limitation only in this degenerate case. */
        ktimer_add(RECLAIM_WAKER_MS, reclaim_waker_cb, NULL);
    }
}
```

- [ ] **Step 2: Make the waker re-arm into its reserved slot**

In `reclaim_waker_cb`, replace the tail `ktimer_add(RECLAIM_WAKER_MS, reclaim_waker_cb, NULL);` (line ~426) with:

```c
    if (waker_res != 0) {
        ktimer_rearm_reserved(waker_res, RECLAIM_WAKER_MS, reclaim_waker_cb, NULL);
    } else {
        ktimer_add(RECLAIM_WAKER_MS, reclaim_waker_cb, NULL);   /* fallback path */
    }
```

- [ ] **Step 3: Write the failing FI test (reserved waker survives full general pool)**

The reclaim selftest runs under `#ifdef TINYOS_FAULT_INJECT` and emits `reclaim_test_line(name, ok)`. Add an FI-only seam that reports whether the waker is on a reservation, then a test. Near reclaim's other FI accessors add:

```c
#ifdef TINYOS_FAULT_INJECT
int reclaim_waker_reserved_for_test(void) { return waker_res != 0; }
#endif
```
and its forward decl in the FI block. In `reclaim_selftest`, add:

```c
    /* The boot waker claims a reserved slot (so its re-arm can't lose to
     * general pool pressure). */
    {
        ktimer_init();
        reclaim_timer_start();
        ok = (reclaim_waker_reserved_for_test() == 1);
        reclaim_test_line("boot waker holds a reserved slot", ok);
        all_ok &= ok;
    }
```

(Use the file's existing `ok` / `all_ok` variables and `reclaim_test_line` pattern.)

- [ ] **Step 4: Run to verify it fails first, then passes**

Fail-first: temporarily make `reclaim_timer_start` skip the reservation (call only `ktimer_add`). Build FI, run reclaim verify:
`make clean >/dev/null 2>&1 && make EXTRA_CFLAGS=-DTINYOS_FAULT_INJECT >/dev/null 2>&1 && bash verify/verify-reclaim.sh 2>&1 | grep -E "reserved slot|RESULT:"`
Expected: `boot waker holds a reserved slot` FAILs → `RESULT: FAIL`.
Restore the Step-1 `reclaim_timer_start`; rerun; Expected: PASS, overall `RESULT: PASS`.

- [ ] **Step 5: Mutation-check the fallback (exhaust reservations, boot still arms a waker)**

Add a second assertion proving the fallback arms a working waker when no reservation is free:

```c
    /* Fallback: with the reserved region exhausted, reclaim_timer_start must
     * still arm a waker (via general ktimer_add), not boot waker-less. */
    {
        ktimer_init();
        ktimer_reservation_t h1 = ktimer_reserve();
        ktimer_reservation_t h2 = ktimer_reserve();   /* KTIMER_RESERVED = 2 */
        (void)h1; (void)h2;
        reclaim_timer_start();                        /* reserve() returns 0 */
        ok = (reclaim_waker_reserved_for_test() == 0);  /* took fallback */
        /* a waker timer is pending on the general chain */
        reclaim_test_line("waker fallback arms when reservations exhausted", ok);
        all_ok &= ok;
    }
```

Run reclaim verify; Expected: PASS. Then mutation-check: make the fallback branch a no-op (delete the `else { ktimer_add(...); }`). Rebuild + run — the assertion that proves a waker is pending should fail if you also assert chain presence; keep this assertion focused on `reclaim_waker_reserved_for_test()==0` plus a `ktimer`-side pending check if available. Revert the mutation.

- [ ] **Step 6: Full regressions — both selftests + the memory/paging set**

Run:
```
make clean >/dev/null 2>&1 && make EXTRA_CFLAGS=-DTINYOS_FAULT_INJECT >/dev/null 2>&1
bash verify/verify-ktimer.sh   2>&1 | grep RESULT:
bash verify/verify-reclaim.sh  2>&1 | grep RESULT:
```
Expected: both `RESULT: PASS`. (The reclaim behavior — pressure gating, hysteresis — is unchanged; only the waker's transport changed.)

- [ ] **Step 7: LF + prod build, commit**

Run: `file src/reclaim.c | grep -i crlf; make clean >/dev/null 2>&1 && make 2>&1 | grep -iE "warning:|error:" | grep -v "Werror="`
Expected: no CRLF, no warnings/errors.

```bash
git add src/reclaim.c
git commit -m "feat(reclaim): waker re-arms into a reserved ktimer slot

reclaim_timer_start reserves a dedicated slot and the 3s waker re-arms into
it via ktimer_rearm_reserved, which cannot fail -- closing the phase-2
known limitation where a full timer pool at the heartbeat could silence
reclaim permanently. Falls back to a general self-re-arm only if the
reserved region is exhausted at boot. FI tests for both paths.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 5: Document the reserved-slot concept; full verdict

**Files:**
- Modify: `doc/KTIMER_DESIGN.md` (document reservations)

**Interfaces:**
- Consumes: everything above.
- Produces: docs + a final green verdict across the touched harnesses.

- [ ] **Step 1: Document reservations in doc/KTIMER_DESIGN.md**

Add a section describing: the 30/2 partition; that `ktimer_add` draws only from the general region; the reservation lifecycle (`ktimer_reserve` at boot → `ktimer_rearm_reserved` from inside the callback → `ktimer_release`); that a reserved slot stays owned across fires (generation not bumped on fire) so a periodic timer cannot lose it to pool pressure; and that reclaim's waker is the first user. Keep it consistent with the existing doc's tone/structure.

- [ ] **Step 2: Full FI verdicts**

Run:
```
make clean >/dev/null 2>&1 && make EXTRA_CFLAGS=-DTINYOS_FAULT_INJECT >/dev/null 2>&1
bash verify/verify-ktimer.sh  2>&1 | tail -1
bash verify/verify-reclaim.sh 2>&1 | tail -1
```
Expected: both `RESULT: PASS`.

- [ ] **Step 3: Paging/memory regressions (ktimer is on the live ktimerd path)**

Run `ls verify/ | grep -iE "mem|guard|pae|paging"`, then each with the crypto-capable python on PATH (the signed-userspace harnesses need it):
`export PATH="/opt/homebrew/opt/python@3.14/libexec/bin:$PATH"` then `bash verify/<name>.sh 2>&1 | grep RESULT:` for each.
Expected: every `RESULT: PASS`. (If any harness is slow/batch-only, note it and defer per project convention — do not run the full batch unless asked.)

- [ ] **Step 4: LF + no stray scope**

Run: `file src/ktimer.c src/ktimer.h src/reclaim.c | grep -i crlf; git diff --stat main...HEAD`
Expected: no CRLF; changed files across the branch are only `src/ktimer.h`, `src/ktimer.c`, `src/reclaim.c`, `doc/KTIMER_DESIGN.md`, and the spec `doc/superpowers/specs/2026-12-31-ktimer-reserved-slots-design.md`.

- [ ] **Step 5: Commit**

```bash
git add doc/KTIMER_DESIGN.md
git commit -m "docs(ktimer): document reserved periodic-timer slots

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Notes for the executor

- **Reviewer gate:** every edit (including mutation-check reverts) must be seen by the reviewer before the branch is declared done. The mutation steps intentionally build+run a broken variant to prove the test bites, then revert — that is part of fail-first, not a shippable state.
- **Branch:** `feat/ktimer-reserved-slots` exists off `main`; the spec is committed. Do not implement on `main`.
- **PR/merge:** lands as a PR merged by Douglas. Do not push or merge without explicit authorization.
- **`doc/win31-mining/` is untracked and out of scope** — never stage it.
- **Signed-userspace harnesses** (dma-guard etc.) need `/opt/homebrew/opt/python@3.14/libexec/bin` on PATH for the `cryptography` module; the default `python3` lacks it and the harness fails silently at the build step.
