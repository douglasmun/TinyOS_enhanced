# ktimer Delta-List Timer API Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a delta-list timer registration API (`ktimer_add` / `ktimer_cancel` / `ktimer_service`) so kernel subsystems can register one-shot callbacks that fire after N ms in task context, and register the reclaim phase-1 measurement sweep on it.

**Architecture:** A self-contained `ktimer` unit holds a static 32-node pool threaded into a sorted, index-linked delta-list (each node's `delta` is relative to its predecessor). `timer_softirq_run()` (ktimerd task context) computes elapsed ticks since last service and calls `ktimer_service(elapsed)`, which decrements the head delta and fires due callbacks. The ISR is untouched. One-shot only; periodic behavior is a callback re-arming itself.

**Tech Stack:** C (i686-elf freestanding, `-m32`), existing PIT 100 Hz tick, ktimerd bottom-half task, QEMU headless verify harness.

**Spec:** `doc/KTIMER_DESIGN.md`

## Dependency & base branch

**This plan depends on PR #198 (`fix/f001-pae-pte-torn-write`) being merged first.** It modifies `src/reclaim.c` and `src/reclaim.h`, which exist only in #198. Base the implementation branch on `main` **after** #198 merges:

```bash
git checkout main && git pull        # must include #198's merge commit
git checkout -b feat/ktimer-delta-list
```

Verify before starting: `ls src/reclaim.c src/reclaim.h` must both exist. If they do not, #198 has not merged — stop and wait.

The design doc `doc/KTIMER_DESIGN.md` currently lives on branch `design/ktimer-delta-list`; bring it along (cherry-pick that commit onto the feature branch, or merge the doc branch) so the spec travels with the code.

## Global Constraints

- **Line endings:** `src/pae.c` is CRLF; **all other `src/*` and `Makefile` are LF.** Every file this plan touches (`ktimer.c/.h`, `interrupts.c`, `reclaim.c/.h`, `kernel.c`, `shell.c`, `Makefile`, `verify/*.sh`) is **LF**. Do not introduce CRLF.
- **Compiler flags (Makefile):** `-Wall -Wextra -Werror` plus `-Wshadow -Wundef -Wstrict-prototypes -Wmissing-prototypes -Wmissing-declarations -Wredundant-decls -Wnested-externs -Wsign-compare -Werror=implicit-function-declaration -Werror=return-type -Werror=uninitialized`. Code must compile clean under all of these. In particular: no unused-but-set variables, no implicit declarations, every non-static function needs a prototype in a header, signed/unsigned comparisons must match.
- **No kernel heap.** All storage is static. No `malloc`/`kmalloc`.
- **Pool size:** `#define KTIMER_MAX 32`. **Sentinel:** `#define KT_NIL 0xFFFFu`.
- **Tick rate:** 100 Hz, 1 tick = 10 ms. `ms→ticks = max(1u, (ms + 9u) / 10u)`.
- **id encoding:** `id = ((uint32_t)gen << 16) | (uint32_t)(slot + 1)`. `id == 0` is never valid.
- **Reclaim cadence:** `#define RECLAIM_SWEEP_INTERVAL_MS 1000`.
- **Reviewer gate:** nothing is built, run, or declared done that the reviewer has not seen. Every edit — including small late fixes — goes back through review before running or exiting. Fail-first tests are mandatory and must be mutation-checked (revert the fix, confirm the test flips to FAIL).
- **Fault-inject tests** live under `#ifdef TINYOS_FAULT_INJECT` and are built with `make EXTRA_CFLAGS=-DTINYOS_FAULT_INJECT`.
- **Git:** every change lands as a PR merged by Douglas (never self-merge). Commit messages end with `Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>`; PR descriptions end with the Claude Code generation line.

## Review Focus

Inputs/conditions the spec implies but no single happy-path test exercises — most likely to bite, most likely first. Each has a pinned test in the task named.

1. **Overshoot across multiple timers in one service** — if `ktimer_service` is called with `elapsed` large enough to expire two or more head timers at once (ktimerd starved for several ticks), all due timers must fire in order and the carry must propagate through each. Pinned in Task 4 (service multi-expire test).
2. **Re-arm from inside the callback reorders the list** — a callback that adds a *shorter* timer than what remains must insert correctly while `ktimer_service` is mid-drain. Pinned in Task 6 (self-re-arm soak reinserts and validates chain).
3. **Cancel of the head vs. a middle vs. the tail node** — delta fix-up differs by position; cancelling the head must donate its delta to the new head. Pinned in Task 5 (cancel-by-position test).
4. **`ktimer_add` with `ms` that rounds to 0** — `ms` in 1..9 must clamp to 1 tick, not 0 (a 0-delta head would fire "now" every service and could livelock a re-arming callback). Pinned in Task 3 (ms-rounding test).
5. **Pool exhaustion mid-operation** — `ktimer_add` returning 0 must leave the existing chain completely intact (no half-spliced node, free-list uncorrupted). Pinned in Task 7 (exhaustion-integrity test).

---

## File Structure

| File | Responsibility |
|------|----------------|
| `src/ktimer.h` (create, LF) | Public types + API prototypes; fault-inject selftest prototype. |
| `src/ktimer.c` (create, LF) | Pool, free-list, delta-list, `ktimer_init/add/cancel/service`, `ktimer_selftest`. |
| `src/interrupts.c` (modify, LF) | `timer_softirq_run`: compute elapsed, call `ktimer_service`. |
| `src/kernel.c` (modify, LF) | `ktimer_init()` + `reclaim_timer_start()` at boot. |
| `src/reclaim.c` (modify, LF) | `reclaim_timer_cb`, `reclaim_timer_start`. |
| `src/reclaim.h` (modify, LF) | `reclaim_timer_start` prototype. |
| `src/shell.c` (modify, LF) | Hidden `ktimertest` command (fault-inject). |
| `Makefile` (modify, LF) | `src/ktimer.c` in SRC. |
| `verify/verify-ktimer.sh` (create, LF) | Headless QEMU harness, mirrors `verify-reclaim.sh`. |

The selftest lives in `ktimer.c` (not a separate file) so it can read the private pool/`head`/`free_head` statics directly — the same pattern `reclaim_selftest` uses for its sweep internals.

---

### Task 1: ktimer header + skeleton unit (compiles, no logic)

**Files:**
- Create: `src/ktimer.h`
- Create: `src/ktimer.c`
- Modify: `Makefile` (SRC list, add `  src/ktimer.c \` after `  src/reclaim.c \`)

**Interfaces:**
- Produces: `typedef void (*ktimer_fn_t)(void *arg);`, `typedef uint32_t ktimer_id_t;`, and prototypes `void ktimer_init(void);`, `ktimer_id_t ktimer_add(uint32_t ms, ktimer_fn_t fn, void *arg);`, `void ktimer_cancel(ktimer_id_t id);`, `void ktimer_service(uint32_t elapsed_ticks);`.

- [ ] **Step 1: Write `src/ktimer.h`** (LF line endings)

```c
#ifndef KTIMER_H
#define KTIMER_H

#include <stdint.h>

/* One-shot kernel timer. Callbacks fire in ktimerd task context (not IRQ).
 * Periodic behaviour = a callback re-arming itself. See doc/KTIMER_DESIGN.md. */

typedef void (*ktimer_fn_t)(void *arg);
typedef uint32_t ktimer_id_t;            /* 0 = invalid / none */

/* Clear the pool and list. Call once at boot, before any ktimer_add. */
void ktimer_init(void);

/* Register a one-shot timer. Returns a nonzero handle, or 0 if the pool is
 * full. ms < 10 is clamped to one 10ms tick. */
ktimer_id_t ktimer_add(uint32_t ms, ktimer_fn_t fn, void *arg);

/* Cancel a pending timer. id 0, a stale id (already fired), or an
 * out-of-range id is a safe no-op. */
void ktimer_cancel(ktimer_id_t id);

/* Advance all timers by elapsed_ticks and fire any that are due. Called from
 * timer_softirq_run() in task context. */
void ktimer_service(uint32_t elapsed_ticks);

#ifdef TINYOS_FAULT_INJECT
/* Runs the ktimer selftest, emitting [KTIMER] <name>: PASS|FAIL serial lines
 * and a final [KTIMER] VERDICT: PASS|FAIL. Driven by verify-ktimer.sh. */
void ktimer_selftest(void);
#endif

#endif /* KTIMER_H */
```

- [ ] **Step 2: Write `src/ktimer.c` skeleton** (LF) — definitions only, logic is stubbed so it compiles clean under `-Werror`

```c
#include "ktimer.h"
#include "critical.h"     /* CRITICAL_SECTION_ENTER / EXIT */
#include "kprintf.h"      /* kprintf for the selftest / warnings */

#define KTIMER_MAX 32
#define KT_NIL     0xFFFFu

typedef struct {
    uint16_t    next;     /* successor slot index, KT_NIL = end of chain */
    uint16_t    gen;      /* generation, bumped on free; part of the id  */
    int32_t     delta;    /* ticks relative to predecessor (signed)      */
    ktimer_fn_t fn;
    void       *arg;
    uint8_t     active;   /* in-use flag                                 */
} ktimer_node_t;

static ktimer_node_t pool[KTIMER_MAX];
static uint16_t      head;        /* earliest timer, KT_NIL if empty */
static uint16_t      free_head;   /* free-list head                  */

void ktimer_init(void) {
    head = KT_NIL;
    free_head = 0;
    for (uint16_t i = 0; i < KTIMER_MAX; i++) {
        pool[i].next   = (uint16_t)(i + 1u);
        pool[i].gen    = 0;
        pool[i].delta  = 0;
        pool[i].fn     = 0;
        pool[i].arg    = 0;
        pool[i].active = 0;
    }
    pool[KTIMER_MAX - 1].next = KT_NIL;   /* last free slot ends the list */
}

ktimer_id_t ktimer_add(uint32_t ms, ktimer_fn_t fn, void *arg) {
    (void)ms; (void)fn; (void)arg;
    return 0;                              /* implemented in Task 3 */
}

void ktimer_cancel(ktimer_id_t id) {
    (void)id;                              /* implemented in Task 5 */
}

void ktimer_service(uint32_t elapsed_ticks) {
    (void)elapsed_ticks;                   /* implemented in Task 4 */
}
```

- [ ] **Step 3: Add `src/ktimer.c` to the Makefile SRC list**

Modify `Makefile`: in the `SRC := \` block, add the line `  src/ktimer.c \` immediately after `  src/reclaim.c \`.

- [ ] **Step 4: Build to verify it compiles clean**

Run: `make clean && make EXTRA_CFLAGS=-DTINYOS_FAULT_INJECT 2>&1 | grep -iE 'error|warning:' ; echo "exit ${PIPESTATUS[0]}"`
Expected: no error/warning lines; build reaches link (ktimer_selftest is declared but unused — fine, it's extern). If the link complains about an undefined `ktimer_selftest`, that is expected until Task 2 defines it; proceed to Task 2 before linking the full image. To check just this TU: `i686-elf-gcc <flags from Makefile> -DTINYOS_FAULT_INJECT -Isrc -c src/ktimer.c -o /tmp/ktimer.o` must succeed.

- [ ] **Step 5: Commit**

```bash
git add src/ktimer.h src/ktimer.c Makefile
git commit -m "ktimer: header + skeleton unit (no logic yet)

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 2: Selftest harness scaffold (test-line helper + empty verdict)

Build the fault-inject test rig first so every later task adds its assertion to a working harness — mirrors how `reclaim_selftest` is structured.

**Files:**
- Modify: `src/ktimer.c` (add `ktimer_selftest` + a local `kt_test_line` helper)

**Interfaces:**
- Produces: `void ktimer_selftest(void);` (already prototyped in Task 1). Internal: `static int all_ok;` accumulation pattern.

- [ ] **Step 1: Write the harness scaffold in `src/ktimer.c`** (append, inside `#ifdef TINYOS_FAULT_INJECT`)

```c
#ifdef TINYOS_FAULT_INJECT
/* Emits one tagged serial line and folds the result into the verdict. */
static void kt_test_line(const char *name, int ok) {
    kprintf("[KTIMER] %s: %s\n", name, ok ? "PASS" : "FAIL");
}

/* Count free slots by walking the free-list (used by leak/exhaustion tests). */
static int kt_free_count(void) {
    int n = 0;
    for (uint16_t c = free_head; c != KT_NIL; c = pool[c].next) {
        n++;
        if (n > KTIMER_MAX) { return -1; }   /* cycle guard */
    }
    return n;
}

/* Count active timers by walking the delta-chain. */
static int kt_chain_count(void) {
    int n = 0;
    for (uint16_t c = head; c != KT_NIL; c = pool[c].next) {
        n++;
        if (n > KTIMER_MAX) { return -1; }   /* cycle guard */
    }
    return n;
}

void ktimer_selftest(void) {
    int all_ok = 1;
    ktimer_init();   /* known-clean start, independent of boot registrations */
    kprintf("[KTIMER] selftest start\n");

    /* Tasks 3-7 insert their assertions here, each:
     *   ok = <condition>; kt_test_line("<name>", ok); all_ok &= ok;
     * and reset state with ktimer_init() between independent tests. */

    kprintf("[KTIMER] VERDICT: %s\n", all_ok ? "PASS" : "FAIL");
}
#endif /* TINYOS_FAULT_INJECT */
```

- [ ] **Step 2: Build fault-inject to verify the harness compiles and links**

Run: `make clean && make EXTRA_CFLAGS=-DTINYOS_FAULT_INJECT 2>&1 | grep -iE 'error|warning:' ; echo "exit ${PIPESTATUS[0]}"`
Expected: no error/warning lines; link succeeds (`ktimer_selftest` now defined).

- [ ] **Step 3: Commit**

```bash
git add src/ktimer.c
git commit -m "ktimer: fault-inject selftest scaffold (test-line + verdict)

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 3: `ktimer_add` — insert into sorted delta-list

**Files:**
- Modify: `src/ktimer.c` (implement `ktimer_add`; add ordering + ms-rounding tests to selftest)

**Interfaces:**
- Consumes: `pool`, `head`, `free_head`, `KT_NIL`, `KTIMER_MAX` (Task 1).
- Produces: working `ktimer_add`; helper `static uint16_t kt_id_slot(ktimer_id_t)`, `static uint16_t kt_id_gen(ktimer_id_t)`, `static ktimer_id_t kt_make_id(uint16_t slot, uint16_t gen)` used by Task 5.

- [ ] **Step 1: Write the failing tests** (insert into `ktimer_selftest`, before the VERDICT line)

```c
    /* Task 3a: ms rounding. 1..9 ms clamps to 1 tick, 10 ms = 1 tick,
     * 11 ms = 2 ticks. Verified via the head node's delta on a fresh list. */
    {
        int ok;
        ktimer_init();
        ktimer_add(1, (ktimer_fn_t)0, 0);
        ok = (pool[head].delta == 1);
        ktimer_init();
        ktimer_add(11, (ktimer_fn_t)0, 0);
        ok &= (pool[head].delta == 2);
        kt_test_line("ms rounds up, min 1 tick", ok);
        all_ok &= ok;
    }

    /* Task 3b: out-of-order insert yields a chain whose cumulative deltas are
     * the sorted absolute deadlines. Add 50,10,30 ms (5,1,3 ticks) -> chain
     * absolute 1,3,5. */
    {
        int ok = 1;
        ktimer_init();
        ktimer_add(50, (ktimer_fn_t)0, 0);
        ktimer_add(10, (ktimer_fn_t)0, 0);
        ktimer_add(30, (ktimer_fn_t)0, 0);
        int32_t acc = 0; int i = 0; int32_t want[3] = {1, 3, 5};
        for (uint16_t c = head; c != KT_NIL && i < 3; c = pool[c].next, i++) {
            acc += pool[c].delta;
            if (acc != want[i]) { ok = 0; }
        }
        ok &= (i == 3) && (kt_chain_count() == 3);
        kt_test_line("insert keeps sorted delta-chain", ok);
        all_ok &= ok;
    }
```

- [ ] **Step 2: Run to verify they FAIL**

Run: `make clean && make EXTRA_CFLAGS=-DTINYOS_FAULT_INJECT >/dev/null 2>&1 && bash verify/verify-ktimer.sh 2>&1 | grep -a KTIMER`
(verify-ktimer.sh is created in Task 8; until then, run via an ad-hoc boot or defer this run-step to after Task 8. If deferring, mark this step done only once Task 8 exists.)
Expected: `insert keeps sorted delta-chain: FAIL` and `ms rounds up...: FAIL` (stub `ktimer_add` returns 0, never touches `head`, so `head == KT_NIL` and `pool[KT_NIL]` is never read because the chain walk sees an empty list → `acc` stays 0 ≠ want → FAIL).

- [ ] **Step 3: Implement `ktimer_add` + id helpers** (replace the Task 1 stub)

```c
static uint16_t  kt_id_slot(ktimer_id_t id) { return (uint16_t)((id & 0xFFFFu) - 1u); }
static uint16_t  kt_id_gen (ktimer_id_t id) { return (uint16_t)(id >> 16); }
static ktimer_id_t kt_make_id(uint16_t slot, uint16_t gen) {
    return ((ktimer_id_t)gen << 16) | (ktimer_id_t)(slot + 1u);
}

ktimer_id_t ktimer_add(uint32_t ms, ktimer_fn_t fn, void *arg) {
    uint32_t ticks = (ms + 9u) / 10u;
    if (ticks == 0u) { ticks = 1u; }

    CRITICAL_SECTION_ENTER();
    uint16_t slot = free_head;
    if (slot == KT_NIL) {
        CRITICAL_SECTION_EXIT();
        return 0;                          /* pool exhausted */
    }
    free_head = pool[slot].next;

    pool[slot].fn     = fn;
    pool[slot].arg    = arg;
    pool[slot].active = 1;

    /* Walk subtracting deltas; insert before the first node that would
     * overshoot. `<=` means equal-deadline timers insert AFTER existing ones
     * (FIFO on ties). */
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

    ktimer_id_t id = kt_make_id(slot, pool[slot].gen);
    CRITICAL_SECTION_EXIT();
    return id;
}
```

- [ ] **Step 4: Run to verify both tests PASS**

Run: (as Step 2) Expected: `ms rounds up, min 1 tick: PASS` and `insert keeps sorted delta-chain: PASS`.

- [ ] **Step 5: Mutation-check** (do NOT commit the mutation)

Temporarily change `if (cur != KT_NIL)  { pool[cur].delta -= rem; }` to `{ /* pool[cur].delta -= rem; */ }`. Rebuild + run: `insert keeps sorted delta-chain` must flip to **FAIL** (successor delta no longer corrected → cumulative deadlines wrong). Revert the mutation; confirm PASS again.

- [ ] **Step 6: Commit**

```bash
git add src/ktimer.c
git commit -m "ktimer: ktimer_add sorted delta-list insert + id encoding

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 4: `ktimer_service` — decrement head, fire due, carry overshoot

**Files:**
- Modify: `src/ktimer.c` (implement `ktimer_service`; add fire-timing, carry, multi-expire tests)

**Interfaces:**
- Consumes: `ktimer_add`, `pool`, `head`, `free_head` (Tasks 1, 3).
- Produces: working `ktimer_service`. Test-only file-static callback counters.

- [ ] **Step 1: Write the failing tests** (insert into `ktimer_selftest`)

```c
    /* Shared test callback: counts fires and records order. */
    /* (declare these file-static near the top of the #ifdef block:
     *    static volatile int kt_fire_count;
     *    static volatile int kt_fire_tag[8];
     *    static volatile int kt_fire_idx;
     *  and a callback:
     *    static void kt_cb(void *arg){ int t=(int)(intptr_t)arg;
     *        if(kt_fire_idx<8){kt_fire_tag[kt_fire_idx++]=t;} kt_fire_count++; } )
     */

    /* Task 4a: fire timing. 5-tick timer fires only on the 5th service tick. */
    {
        int ok = 1;
        ktimer_init(); kt_fire_count = 0; kt_fire_idx = 0;
        ktimer_add(50, kt_cb, (void*)(intptr_t)1);   /* 5 ticks */
        for (int i = 0; i < 4; i++) { ktimer_service(1); }
        ok &= (kt_fire_count == 0);                  /* not yet */
        ktimer_service(1);
        ok &= (kt_fire_count == 1);                  /* fires on 5th */
        kt_test_line("one-shot fires on exact tick", ok);
        all_ok &= ok;
    }

    /* Task 4b: carry/overshoot. Timers at 3 and 5 ticks; one service(4) fires
     * the first and leaves the second with remaining delta 1 (absorbed the
     * 1-tick overshoot), NOT 2. */
    {
        int ok = 1;
        ktimer_init(); kt_fire_count = 0; kt_fire_idx = 0;
        ktimer_add(30, kt_cb, (void*)(intptr_t)1);   /* 3 ticks */
        ktimer_add(50, kt_cb, (void*)(intptr_t)2);   /* 5 ticks */
        ktimer_service(4);
        ok &= (kt_fire_count == 1);                  /* only the 3-tick one */
        ok &= (head != KT_NIL && pool[head].delta == 1);
        kt_test_line("overshoot carries to next timer", ok);
        all_ok &= ok;
    }

    /* Task 4c: multi-expire in one service. Timers at 2 and 3 ticks; one
     * service(5) fires BOTH, in order 1 then 2. */
    {
        int ok = 1;
        ktimer_init(); kt_fire_count = 0; kt_fire_idx = 0;
        ktimer_add(20, kt_cb, (void*)(intptr_t)1);   /* 2 ticks */
        ktimer_add(30, kt_cb, (void*)(intptr_t)2);   /* 3 ticks */
        ktimer_service(5);
        ok &= (kt_fire_count == 2);
        ok &= (kt_fire_tag[0] == 1 && kt_fire_tag[1] == 2);
        ok &= (head == KT_NIL);                      /* list drained */
        kt_test_line("multiple due timers fire in order", ok);
        all_ok &= ok;
    }
```

Also add at the top of the `#ifdef TINYOS_FAULT_INJECT` block (needs `#include <stdint.h>` already present via ktimer.h; add `#include <stddef.h>` if `intptr_t` needs it — on this toolchain `intptr_t` is in `<stdint.h>`):

```c
static volatile int kt_fire_count;
static volatile int kt_fire_tag[8];
static volatile int kt_fire_idx;
static void kt_cb(void *arg) {
    int t = (int)(intptr_t)arg;
    if (kt_fire_idx < 8) { kt_fire_tag[kt_fire_idx++] = t; }
    kt_fire_count++;
}
```

- [ ] **Step 2: Run to verify FAIL**

Expected: all three lines FAIL (stub `ktimer_service` does nothing → `kt_fire_count` stays 0).

- [ ] **Step 3: Implement `ktimer_service`** (replace the Task 1 stub)

```c
void ktimer_service(uint32_t elapsed_ticks) {
    CRITICAL_SECTION_ENTER();
    if (head == KT_NIL) { CRITICAL_SECTION_EXIT(); return; }
    pool[head].delta -= (int32_t)elapsed_ticks;

    while (head != KT_NIL && pool[head].delta <= 0) {
        uint16_t slot  = head;
        head           = pool[slot].next;      /* unlink before firing */
        int32_t  carry = pool[slot].delta;     /* <= 0 overshoot */
        ktimer_fn_t fn = pool[slot].fn;
        void       *arg = pool[slot].arg;

        pool[slot].active = 0;
        pool[slot].gen++;                       /* invalidate old id (ABA) */
        pool[slot].next = free_head;            /* return slot to free-list */
        free_head = slot;

        if (head != KT_NIL) { pool[head].delta += carry; }  /* propagate */

        CRITICAL_SECTION_EXIT();                /* fire with IRQs enabled */
        if (fn) { fn(arg); }
        CRITICAL_SECTION_ENTER();               /* re-take for the next pop */
    }
    CRITICAL_SECTION_EXIT();
}
```

- [ ] **Step 4: Run to verify PASS** — all three Task-4 lines PASS.

- [ ] **Step 5: Mutation-checks** (one at a time, revert after each)
  - Change the pop test `pool[head].delta <= 0` to `< 0`: `one-shot fires on exact tick` flips to FAIL (fires a tick late). Revert.
  - Delete `if (head != KT_NIL) { pool[head].delta += carry; }`: `overshoot carries to next timer` flips to FAIL (second shows delta 2). Revert.

- [ ] **Step 6: Commit**

```bash
git add src/ktimer.c
git commit -m "ktimer: ktimer_service fires due timers, carries overshoot

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 5: `ktimer_cancel` — generation-checked unlink by position

**Files:**
- Modify: `src/ktimer.c` (implement `ktimer_cancel`; add cancel-by-position + ABA tests)

**Interfaces:**
- Consumes: `kt_id_slot`, `kt_id_gen`, `pool`, `head`, `free_head` (Tasks 1, 3).
- Produces: working `ktimer_cancel`.

- [ ] **Step 1: Write the failing tests** (insert into `ktimer_selftest`)

```c
    /* Task 5a: cancel the HEAD donates its delta to the new head. Timers at
     * 2 and 5 ticks (chain deltas 2, 3). Cancel the head (2-tick) -> new head
     * must have absolute deadline 5, i.e. delta 5. */
    {
        int ok = 1;
        ktimer_init();
        ktimer_id_t a = ktimer_add(20, (ktimer_fn_t)0, 0);  /* 2 ticks */
        ktimer_add(50, (ktimer_fn_t)0, 0);                  /* 5 ticks */
        ktimer_cancel(a);
        ok &= (kt_chain_count() == 1);
        ok &= (head != KT_NIL && pool[head].delta == 5);
        kt_test_line("cancel head donates delta", ok);
        all_ok &= ok;
    }

    /* Task 5b: cancel a MIDDLE node fixes the successor's delta. Timers at
     * 2,4,6 ticks (deltas 2,2,2). Cancel the 4-tick -> remaining absolute
     * deadlines 2 and 6. */
    {
        int ok = 1;
        ktimer_init();
        ktimer_add(20, (ktimer_fn_t)0, 0);                  /* 2 */
        ktimer_id_t m = ktimer_add(40, (ktimer_fn_t)0, 0);  /* 4 */
        ktimer_add(60, (ktimer_fn_t)0, 0);                  /* 6 */
        ktimer_cancel(m);
        int32_t acc = 0; int i = 0; int32_t want[2] = {2, 6}; int okacc = 1;
        for (uint16_t c = head; c != KT_NIL && i < 2; c = pool[c].next, i++) {
            acc += pool[c].delta; if (acc != want[i]) { okacc = 0; }
        }
        ok &= okacc && (kt_chain_count() == 2);
        kt_test_line("cancel middle fixes successor", ok);
        all_ok &= ok;
    }

    /* Task 5c: generation/ABA. Add a 1-tick timer, fire it (slot freed+reused),
     * add a new timer that reuses the slot, then cancel the OLD id -> the new
     * timer must survive. */
    {
        int ok = 1;
        ktimer_init(); kt_fire_count = 0; kt_fire_idx = 0;
        ktimer_id_t old = ktimer_add(10, kt_cb, 0);  /* 1 tick, slot 0 */
        ktimer_service(1);                            /* fires, frees slot 0 */
        ktimer_id_t neu = ktimer_add(50, kt_cb, 0);   /* reuses slot 0, gen++ */
        ktimer_cancel(old);                           /* stale -> must no-op */
        ok &= (neu != 0) && (kt_chain_count() == 1);  /* new timer intact */
        ok &= (old != neu);                           /* ids differ by gen */
        kt_test_line("stale id cancel is a no-op (ABA)", ok);
        all_ok &= ok;
    }
```

- [ ] **Step 2: Run to verify FAIL** — stub `ktimer_cancel` does nothing, so `cancel head donates delta` and `cancel middle fixes successor` FAIL (chain still has 2/3 nodes); `stale id cancel` may PASS by luck — that's fine, Step 4 re-confirms after implementation.

- [ ] **Step 3: Implement `ktimer_cancel`** (replace the Task 1 stub)

```c
void ktimer_cancel(ktimer_id_t id) {
    if (id == 0) { return; }
    uint16_t slot = kt_id_slot(id);
    if (slot >= KTIMER_MAX) { return; }

    CRITICAL_SECTION_ENTER();
    if (!pool[slot].active || pool[slot].gen != kt_id_gen(id)) {
        CRITICAL_SECTION_EXIT();
        return;                                /* stale / already fired */
    }

    /* Unlink from the chain, donating this node's delta to its successor so
     * absolute deadlines of later timers are preserved. */
    uint16_t prev = KT_NIL;
    uint16_t cur  = head;
    while (cur != KT_NIL && cur != slot) { prev = cur; cur = pool[cur].next; }
    if (cur == slot) {
        uint16_t nxt = pool[slot].next;
        if (nxt != KT_NIL) { pool[nxt].delta += pool[slot].delta; }
        if (prev == KT_NIL) { head = nxt; }
        else                { pool[prev].next = nxt; }
    }

    pool[slot].active = 0;
    pool[slot].gen++;                          /* invalidate this id too */
    pool[slot].next = free_head;
    free_head = slot;
    CRITICAL_SECTION_EXIT();
}
```

- [ ] **Step 4: Run to verify PASS** — all three Task-5 lines PASS.

- [ ] **Step 5: Mutation-checks** (revert after each)
  - Remove `if (nxt != KT_NIL) { pool[nxt].delta += pool[slot].delta; }`: `cancel head donates delta` and `cancel middle fixes successor` flip to FAIL. Revert.
  - Change the guard to ignore generation (`if (!pool[slot].active)` only): `stale id cancel is a no-op (ABA)` flips to FAIL (old id cancels the reused slot → new timer gone). Revert.

- [ ] **Step 6: Commit**

```bash
git add src/ktimer.c
git commit -m "ktimer: ktimer_cancel with generation check and delta donation

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 6: Self-re-arm soak (fire-after-free ordering)

**Files:**
- Modify: `src/ktimer.c` (add the self-re-arm soak test — guards §5.2 rule 1)

**Interfaces:**
- Consumes: `ktimer_add`, `ktimer_service`, `kt_free_count`, `kt_chain_count` (Tasks 1-4).

- [ ] **Step 1: Write the failing test** (insert into `ktimer_selftest`)

```c
    /* Task 6: a callback that re-adds itself (reclaim's pattern). Over many
     * service cycles the free-list must not leak and the chain stays valid
     * (exactly one active timer at all times). Also exercises re-arm with a
     * SHORTER interval mid-drain (Review Focus #2). */
    {
        int ok = 1;
        ktimer_init();
        kt_rearm_remaining = 20;        /* file-static, see callback below */
        ktimer_add(10, kt_rearm_cb, 0); /* 1 tick, re-arms itself */
        for (int i = 0; i < 25 && head != KT_NIL; i++) {
            ktimer_service(1);
            if (kt_chain_count() > 1) { ok = 0; }          /* never piles up */
            if (kt_free_count() < 0) { ok = 0; }           /* no cycle */
            if (kt_chain_count() + kt_free_count() != KTIMER_MAX) { ok = 0; }
        }
        ok &= (kt_rearm_remaining == 0);  /* fired exactly 20 times */
        ok &= (head == KT_NIL);           /* stopped re-arming */
        kt_test_line("self-re-arm: no leak, chain valid", ok);
        all_ok &= ok;
    }
```

Add near the other test callbacks (top of the `#ifdef` block):

```c
static volatile int kt_rearm_remaining;
static void kt_rearm_cb(void *arg) {
    (void)arg;
    if (kt_rearm_remaining > 0) {
        kt_rearm_remaining--;
        if (kt_rearm_remaining > 0) { ktimer_add(10, kt_rearm_cb, 0); }
    }
}
```

- [ ] **Step 2: Run to verify PASS on the correct Task-4 implementation**

Expected: `self-re-arm: no leak, chain valid: PASS`. (This test passes with the correct fire-after-free ordering already implemented in Task 4; it is the regression guard for that ordering.)

- [ ] **Step 3: Mutation-check — prove it guards the ordering**

In `ktimer_service`, move the fire **before** the free: place `if (fn) { fn(arg); }` (with its CRITICAL_SECTION_EXIT/ENTER around it) *before* the `pool[slot].active = 0; ... free_head = slot;` block. Rebuild + run: `self-re-arm: no leak, chain valid` must flip to **FAIL** (the re-add inside `fn` runs while the slot is still linked/active → chain corruption or `chain+free != KTIMER_MAX`). Revert to the correct ordering; confirm PASS.

- [ ] **Step 4: Commit**

```bash
git add src/ktimer.c
git commit -m "ktimer: self-re-arm soak test (fire-after-free ordering guard)

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 7: Pool exhaustion integrity

**Files:**
- Modify: `src/ktimer.c` (add exhaustion test)

**Interfaces:**
- Consumes: `ktimer_add`, `kt_chain_count`, `kt_free_count` (Tasks 1, 3).

- [ ] **Step 1: Write the failing test** (insert into `ktimer_selftest`)

```c
    /* Task 7: fill the pool; the next add returns 0 and leaves the chain and
     * free-list intact (Review Focus #5). */
    {
        int ok = 1;
        ktimer_init();
        for (int i = 0; i < KTIMER_MAX; i++) {
            ktimer_id_t id = ktimer_add((uint32_t)((i + 1) * 10), (ktimer_fn_t)0, 0);
            if (id == 0) { ok = 0; }        /* all KTIMER_MAX must succeed */
        }
        int chain_before = kt_chain_count();
        ktimer_id_t overflow = ktimer_add(10, (ktimer_fn_t)0, 0);
        ok &= (overflow == 0);              /* 33rd add fails */
        ok &= (kt_chain_count() == chain_before);   /* chain untouched */
        ok &= (kt_chain_count() == KTIMER_MAX);
        ok &= (kt_free_count() == 0);       /* free-list empty, not corrupt */
        kt_test_line("pool exhaustion leaves list intact", ok);
        all_ok &= ok;
    }
```

- [ ] **Step 2: Run to verify PASS** (the correct `ktimer_add` from Task 3 already handles exhaustion; this pins the integrity contract).

Expected: `pool exhaustion leaves list intact: PASS`.

- [ ] **Step 3: Mutation-check**

In `ktimer_add`, move `free_head = pool[slot].next;` to BEFORE the `if (slot == KT_NIL)` check (so the exhausted path corrupts `free_head` by dereferencing `pool[KT_NIL]`). This will fault or corrupt — simpler faithful mutation: change the exhaustion return to still splice a node by removing the early `return 0;`. Rebuild + run: the test flips to FAIL (overflow != 0 or chain count wrong). Revert.

- [ ] **Step 4: Commit**

```bash
git add src/ktimer.c
git commit -m "ktimer: pool-exhaustion integrity test

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 8: Verify harness + shell command

**Files:**
- Create: `verify/verify-ktimer.sh` (LF, mode 0755)
- Modify: `src/shell.c` (add hidden `ktimertest` command + `#include "ktimer.h"`)

**Interfaces:**
- Consumes: `ktimer_selftest` (Task 2).

- [ ] **Step 1: Add the shell command** — in `src/shell.c`, add `#include "ktimer.h"` with the other fault-inject selftest includes, and inside the existing `#ifdef TINYOS_FAULT_INJECT` dispatch block (the same chain that has `reclaimtest`), add before its `#endif`:

```c
    /* verify-ktimer.sh only. Not in the command table, so never in `help`. */
    else if (strcmp(argv[0], "ktimertest") == 0) {
        ktimer_selftest();
    }
```

- [ ] **Step 2: Create `verify/verify-ktimer.sh`** (copy `verify/verify-reclaim.sh` and adapt: tag `[KTIMER]`, command `ktimertest`, preconditions below). LF endings, `chmod +x`.

Preconditions block (replacing the reclaim ones):
```bash
if ! grep -q "ktimer_selftest" src/ktimer.c; then
    echo "RESULT: INCONCLUSIVE -- ktimer_selftest missing from src/ktimer.c"; exit 2
fi
if ! grep -q '"ktimertest"' src/shell.c; then
    echo "RESULT: INCONCLUSIVE -- ktimertest shell command not wired in src/shell.c"; exit 2
fi
if ! grep -q 'src/ktimer.c' Makefile; then
    echo "RESULT: INCONCLUSIVE -- src/ktimer.c not in Makefile SRC"; exit 2
fi
```
Verdict parsing: grep `\[KTIMER\] VERDICT:`, count `: PASS$` / `: FAIL$`, PASS iff VERDICT PASS and FAIL_COUNT==0. The typist drives `ktimertest` instead of `reclaimtest`.

- [ ] **Step 3: Run the full harness on the correct tree**

Run: `bash verify/verify-ktimer.sh`
Expected: `RESULT: PASS -- ktimer selftest (N assertions)` with every `[KTIMER] ...: PASS` line present (ms-rounding, insert, fire-timing, overshoot, multi-expire, cancel-head, cancel-middle, ABA, self-re-arm, exhaustion) and VERDICT PASS.

- [ ] **Step 4: Commit**

```bash
git add verify/verify-ktimer.sh src/shell.c
git commit -m "ktimer: verify harness + hidden ktimertest shell command

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 9: Wire ktimer into the timer softirq

**Files:**
- Modify: `src/interrupts.c` (`timer_softirq_run`; add `#include "ktimer.h"`)

**Interfaces:**
- Consumes: `ktimer_service` (Task 4).

- [ ] **Step 1: Add the include** — in `src/interrupts.c`, add `#include "ktimer.h"` with the other subsystem includes.

- [ ] **Step 2: Modify `timer_softirq_run`** — after the critical-section snapshot (`now_ticks`) and the `if (!pending) return;`, before `tcp_tick(...)`, insert:

```c
    /* Drive registered one-shot timers. elapsed computed here so ktimer stays
     * pure; last_serviced is task-context-only (no ISR access). Unsigned
     * subtraction wraps correctly across the tick-counter rollover. */
    static uint32_t last_serviced = 0;
    uint32_t elapsed = now_ticks - last_serviced;
    last_serviced = now_ticks;
    ktimer_service(elapsed);
```

Leave the four existing hooks (`tcp_tick`/`dhcp_tick`/`edr`/`csprng`) exactly as they are.

- [ ] **Step 3: Build both flavors clean**

Run: `make clean && make 2>&1 | grep -iE 'error|warning:'; echo "prod exit ${PIPESTATUS[0]}"` then `make clean && make EXTRA_CFLAGS=-DTINYOS_FAULT_INJECT 2>&1 | grep -iE 'error|warning:'; echo "fi exit ${PIPESTATUS[0]}"`
Expected: no error/warning lines in either. (`static uint32_t last_serviced` inside the function is fine under `-Wshadow` as long as no outer `last_serviced` exists — there is none.)

- [ ] **Step 4: Run the ktimer harness again** — `bash verify/verify-ktimer.sh` still PASS (selftest calls `ktimer_service` directly and is unaffected by the softirq wiring, but this confirms no regression). Also confirm `bash verify/verify-reclaim.sh` still PASS (the softirq change must not disturb reclaim).

- [ ] **Step 5: Commit**

```bash
git add src/interrupts.c
git commit -m "ktimer: drive registered timers from timer_softirq_run

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 10: Boot init + reclaim registration

**Files:**
- Modify: `src/kernel.c` (`ktimer_init()` + `reclaim_timer_start()`; `#include "ktimer.h"`)
- Modify: `src/reclaim.c` (`reclaim_timer_cb` + `reclaim_timer_start`; `#include "ktimer.h"`)
- Modify: `src/reclaim.h` (`reclaim_timer_start` prototype)

**Interfaces:**
- Consumes: `ktimer_init`, `ktimer_add` (Tasks 1, 3), `reclaim_sweep` (from PR #198's reclaim.c).
- Produces: `void reclaim_timer_start(void);`.

- [ ] **Step 1: Add the reclaim registration** — in `src/reclaim.c`, add `#include "ktimer.h"`, and (outside any `#ifdef TINYOS_FAULT_INJECT` — this runs in production):

```c
#define RECLAIM_SWEEP_INTERVAL_MS 1000   /* 1 s measurement cadence */

static void reclaim_timer_cb(void *arg) {
    (void)arg;
    reclaim_sweep();                     /* phase-1: measure only */
    /* Self re-arm. Pool-full returns 0 and simply skips a cycle; the next
     * successful add resumes cadence. Phase-2 will gate + decay this. */
    ktimer_add(RECLAIM_SWEEP_INTERVAL_MS, reclaim_timer_cb, NULL);
}

void reclaim_timer_start(void) {
    ktimer_add(RECLAIM_SWEEP_INTERVAL_MS, reclaim_timer_cb, NULL);
}
```

Confirm `reclaim_sweep` is declared in `reclaim.h` (it is, from #198); if it is `static` in reclaim.c, call it directly (same TU) — no header change needed for it.

- [ ] **Step 2: Add the prototype** — in `src/reclaim.h`, outside any fault-inject guard:

```c
/* Register the periodic phase-1 measurement sweep on ktimer. Call once at
 * boot, after ktimer_init(). The sweep re-arms itself. */
void reclaim_timer_start(void);
```

- [ ] **Step 3: Wire boot** — in `src/kernel.c`, add `#include "ktimer.h"` and `#include "reclaim.h"` if not present. Add `ktimer_init();` in the init sequence **after** `pit_init(100)` / `time_init()` (so the tick exists) and **before** the `task_create_kernel(task_ktimerd, ...)` call. Immediately after `ktimer_init();`, add `reclaim_timer_start();`.

```c
    ktimer_init();          /* timer registration API; before ktimerd */
    reclaim_timer_start();  /* 1 Hz phase-1 measurement sweep (self re-arms) */
```

- [ ] **Step 4: Build both flavors clean** (as Task 9 Step 3). Expected: no error/warning lines.

- [ ] **Step 5: Boot smoke test** — build production, boot headless, confirm the kernel reaches the shell and does not panic within ~10 s (the 1 Hz sweep is now running). Use the same QEMU invocation `verify-reclaim.sh` uses, but just boot and grep serial for the shell prompt / absence of `KERNEL PANIC|Triple fault`.

Run: build prod ISO as verify scripts do, boot with a ~10s timeout, then:
`grep -aE 'KERNEL PANIC|Triple fault|CONTROL-DEAD' <serial>` → expected: no matches; shell banner present.

- [ ] **Step 6: Mutation-check the registration path** — temporarily change `RECLAIM_SWEEP_INTERVAL_MS` to a value that rounds to 0 ticks is impossible (min clamp), so instead verify the re-arm by adding a temporary `kprintf` count in `reclaim_timer_cb` guarded by a static counter, boot for ~3 s, confirm it fired ~3 times (±1), then remove the kprintf. (This is a manual observation, not a committed test — the committed guarantee is the Task 6 soak test exercising the identical re-arm pattern.)

- [ ] **Step 7: Commit**

```bash
git add src/kernel.c src/reclaim.c src/reclaim.h
git commit -m "ktimer: init at boot + register reclaim 1Hz measurement sweep

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 11: Doc + PR

**Files:**
- Confirm `doc/KTIMER_DESIGN.md` is present on the branch (cherry-picked from `design/ktimer-delta-list`).

- [ ] **Step 1:** Ensure `doc/KTIMER_DESIGN.md` is committed on this branch.
- [ ] **Step 2: Full regression** — `bash verify/verify-ktimer.sh` and `bash verify/verify-reclaim.sh` both PASS; both build flavors clean.
- [ ] **Step 3: Push + open PR** (do NOT merge — Douglas merges):

```bash
git push -u origin feat/ktimer-delta-list
gh pr create --base main --title "ktimer: delta-list timer registration API + reclaim 1Hz sweep" --body "<summary; ends with the Claude Code generation line>"
```

If a permission/classifier blocks the push or PR, print the exact commands for Douglas to run instead of retrying.

---

## Self-Review

**1. Spec coverage:**
- §3 D1 softirq-only → Task 9. D2 one-shot/re-arm → Tasks 4,6,10. D3 static pool + return-0 → Tasks 1,7. D4 generation ids → Tasks 3,5. D5 sorted index-linked delta-list → Tasks 3,4,5. D6 add-API-+-reclaim-only → hooks untouched in Task 9; reclaim registered Task 10. D7 prod 1 Hz sweep → Task 10. ✓
- §4 API surface → Task 1. §5.1 insert → Task 3. §5.2 service (unlink/free/fire order, carry) → Tasks 4,6. §6.1 softirq → Task 9. §6.2 concurrency (critical section guards surgery, released before fire) → Task 4 impl. §6.3 boot → Task 10. §6.4 reclaim → Task 10. §7 error handling → Tasks 3,5,7. §8 all six tests → Tasks 3,4,5,6,7 (ordering, fire-timing, carry, fire-after-free, ABA, exhaustion). §9 files → File Structure table. ✓

**2. Placeholder scan:** No TBD/TODO/"add error handling"/"similar to Task N". Every code step has real code. The one manual observation (Task 10 Step 6) is explicitly labeled manual and backed by the committed Task 6 soak test. ✓

**3. Type consistency:** `ktimer_fn_t`, `ktimer_id_t`, `kt_id_slot/gen`, `kt_make_id`, `kt_test_line`, `kt_free_count`, `kt_chain_count`, `kt_cb`, `kt_fire_count/tag/idx`, `kt_rearm_cb`, `kt_rearm_remaining`, `KT_NIL`, `KTIMER_MAX`, `RECLAIM_SWEEP_INTERVAL_MS` — all defined before use; signatures match between definition (Tasks 1-2) and use (Tasks 3-10). `ktimer_service(uint32_t)`, `ktimer_add(uint32_t,ktimer_fn_t,void*)`, `ktimer_cancel(ktimer_id_t)` consistent header↔impl↔callers. ✓

**4. Review Focus:** all five pinned — multi-expire (Task 4c), re-arm reorder (Task 6), cancel-by-position (Tasks 5a/5b), ms-rounds-to-0 (Task 3a), exhaustion-integrity (Task 7). ✓
