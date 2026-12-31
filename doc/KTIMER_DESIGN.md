# Design Note: `ktimer` — Delta-List Timer Registration API

Status: **design only — no code landed.** Subject to review before implementation.
Origin: adapted from the Windows 386 Enhanced Mode VMM `TIMEOUT.ASM` delta-list
(Microsoft, 1989–1992), via overnight mining note
`doc/win31-mining/02-vmm-scheduler-timers-events.md` §1. Analysis-only source study;
nothing is copied.

Date: 2026-12-30.

---

## 1. Purpose & intent

Give kernel subsystems a way to register a callback to fire after N milliseconds,
replacing the hardcoded hook list in `timer_softirq_run()`
(`src/interrupts.c`, the `tcp_tick` / `dhcp_tick` / `edr_advanced_periodic_check` /
`csprng_periodic_reseed` block gated by `now_ticks % N`).

The driver for this work is reclaim: `RECLAIM_SWEEP_DESIGN.md` §10a deferred item 4
(the periodic sweep hook) was deferred **specifically because TinyOS has no
timer-registration API**. `ktimer` is that missing API. With it, the reclaim sweep
registers itself instead of needing a compiled-in hook.

**Success looks like:**
- `ktimer_add(ms, fn, arg) -> id` / `ktimer_cancel(id)` exist and work.
- A real consumer (the phase-1 reclaim measurement sweep) registers via `ktimer_add`
  and re-arms itself from inside its own callback.
- `timer_softirq_run()` drives registered timers via `ktimer_service()`, in task
  context.
- A fail-first, mutation-checked selftest proves ordering, fire-timing, overshoot
  carry, fire-after-free, generation/ABA safety, and pool exhaustion.

## 2. Context: why this is an *addition*, not a new core

Win386's VMM is single-threaded and non-reentrant; its timer list is serviced on the
return path to a VM. TinyOS is the opposite: already preemptive round-robin, PIT-tick
driven, with a working top-half/bottom-half (softirq) split. So we take Win386's
*API shape and delta-list algorithm*, not its execution model.

Grounding facts from the current tree:
- PIT runs at **100 Hz → 1 tick = 10 ms** (`src/pit.c`).
- IRQ0 handler (`src/interrupts.c`) increments `timer_ticks` and sets
  `timer_softirq_pending = 1` — top half, interrupt context. It does **no** heavy work
  (root-cause fix for prior interrupt-corruption of PBKDF2/ECDSA).
- `ktimerd` (`task_ktimerd`, `src/test_tasks.c`) is a `timer_softirq_run(); yield();`
  loop — the bottom half, **task context**.
- `timer_softirq_run()` already snapshots `timer_ticks` under a critical section.
- `task_sleep()` / `wake_tick` (`src/process.c`, `src/scheduler.c`) is a **separate**
  mechanism for sleeping whole tasks. `ktimer` is for *callbacks* and is deliberately
  **not** entangled with it.

## 3. Design decisions (settled during brainstorming)

| # | Decision | Rationale |
|---|----------|-----------|
| D1 | **Softirq-only context.** ISR unchanged. `timer_softirq_run()` computes elapsed ticks since last service, decrements the head delta, and fires due callbacks — all in ktimerd task context. | Preserves TinyOS's top/bottom-half rule (no heavy work in interrupt context). The list is never touched by the ISR, so it needs no ISR-vs-task locking. |
| D2 | **One-shot timers only.** Periodic behavior = the callback calls `ktimer_add` again itself. | Smallest correct core. Exactly matches note 02's "a one-shot that re-arms itself only while under pressure, decaying off" — reclaim's gated sweep. |
| D3 | **Static fixed-size pool** (`KTIMER_MAX = 32`) + free-list. `ktimer_add` returns `0` when exhausted. | TinyOS has no kernel heap (deliberate; see note 03). Deterministic footprint, matches the bitmap-PMM / static style. |
| D4 | **Generation-tagged ids** (`gen << 16 \| (slot+1)`). `ktimer_cancel` on a stale/fired/invalid id is a safe no-op. | Closes the timer-ID ABA hazard: a one-shot that fired and whose slot was reused cannot be cancelled by accident. Mirrors Win386's "cancel handle 0 is a legal no-op" ergonomics. |
| D5 | **Data structure: sorted delta-list**, index-linked through the static pool (Approach A). | The algorithm the task is about; O(1) head-check per service, O(n) insert for n ≤ 32. Index links keep it heap-free and relocation-safe. |
| D6 | **Scope: add API + migrate reclaim only.** The four existing hooks stay in `timer_softirq_run()` this PR; their removal is a clean follow-up. | Small blast radius; proves the API on one real consumer without touching four working subsystems' timing at once. |
| D7 | **Reclaim sweep runs in production** (all builds), 1 Hz. | Phase-1 is measurement-only; a continuous 1 Hz working-set measurement pass is what phase-1 is *for*, and gives `ktimer` a real production consumer from day one. Cost: one PTE accessed-bit pass per second. |

Explicitly **out of scope** (YAGNI; each a separate future change): per-task timer
queues, native periodic timers, timer-wheel, and note 02 §2/§3/§4 (transient priority
boosts, `kwork_schedule` registrable bottom-half, vruntime fair-share).

## 4. API surface

New files: `src/ktimer.c`, `src/ktimer.h`. One self-contained unit.

```c
/* ktimer.h */
typedef void (*ktimer_fn_t)(void *arg);
typedef uint32_t ktimer_id_t;                /* 0 = invalid / none */

void        ktimer_init(void);               /* clear pool; call once at boot */
ktimer_id_t ktimer_add(uint32_t ms, ktimer_fn_t fn, void *arg); /* 0 if pool full */
void        ktimer_cancel(ktimer_id_t id);   /* id 0 or stale = no-op */
void        ktimer_service(uint32_t elapsed_ticks); /* called by timer_softirq_run */
```

Private node (in `ktimer.c`):

```c
#define KTIMER_MAX 32
#define KT_NIL     0xFFFFu

typedef struct {
    uint16_t    next;     /* successor slot index, KT_NIL = end of chain */
    uint16_t    gen;      /* generation, bumped on free; part of the id  */
    int32_t     delta;    /* ticks relative to predecessor (signed; <=0 during service) */
    ktimer_fn_t fn;
    void       *arg;
    uint8_t     active;   /* in-use flag (free-list / audit)             */
} ktimer_node_t;

static ktimer_node_t pool[KTIMER_MAX];
static uint16_t      head;        /* earliest timer, KT_NIL if empty */
static uint16_t      free_head;   /* free-list head                  */
```

**id encoding:** `id = ((uint32_t)gen << 16) | (slot + 1)`. Slot is stored `+1` so
`id == 0` is never valid. `ktimer_cancel` unpacks slot/gen, bounds-checks, and no-ops
unless `pool[slot].active && pool[slot].gen == (id >> 16)`.

**ms→ticks:** `ticks = (ms + 9) / 10` (ceil at 100 Hz); clamped to a minimum of 1, so a
0 ms timer fires on the next service rather than ambiguously "in the past".

## 5. Algorithms

### 5.1 `ktimer_add` — O(n) insert into the sorted delta-chain

```
ticks = max(1, ceil(ms / 10))
slot  = pop(free_head); if none -> return 0            /* pool exhausted */
pool[slot].fn = fn; pool[slot].arg = arg; pool[slot].active = 1

/* walk subtracting deltas until the next node would overshoot `rem` */
prev = NIL; cur = head; rem = ticks
while cur != NIL and pool[cur].delta <= rem:
    rem  -= pool[cur].delta
    prev  = cur
    cur   = pool[cur].next

pool[slot].delta = rem                 /* relative to predecessor */
pool[slot].next  = cur
if prev == NIL: head = slot            /* new earliest */
else:           pool[prev].next = slot
if cur != NIL:  pool[cur].delta -= rem /* fix successor's relative delta */
return id(slot, pool[slot].gen)
```

**Invariant:** the sum of deltas from `head` to any node equals that node's absolute
remaining ticks. Insert fixes exactly one successor delta so the invariant holds for
every node after the newly inserted one.

### 5.2 `ktimer_service(elapsed_ticks)` — task context, from `timer_softirq_run`

```
if head == NIL: return
pool[head].delta -= elapsed            /* only the head absorbs elapsed time */
while head != NIL and pool[head].delta <= 0:
    slot  = head
    head  = pool[slot].next            /* UNLINK before firing            */
    carry = pool[slot].delta           /* <= 0: overshoot ticks           */
    fn    = pool[slot].fn
    arg   = pool[slot].arg
    pool[slot].active = 0
    pool[slot].gen++                   /* invalidate the old id (ABA)     */
    push(free_head, slot)              /* FREE before firing              */
    if head != NIL: pool[head].delta += carry  /* pass overshoot onward   */
    fn(arg)                            /* FIRE LAST — node already freed  */
```

Three load-bearing choices:

1. **Unlink + free the node *before* calling `fn`.** The callback (reclaim's self
   re-arm) calls `ktimer_add` from inside `fn`. If the node were still linked, that
   re-add could corrupt the chain being walked or reuse an un-freed slot. Freeing first
   means the callback sees a consistent list and its own slot is already back in the
   pool. **This is the single most important ordering rule.**
2. **`carry` (overshoot) propagation.** If ktimerd was delayed and `elapsed` overshoots
   the head (delta goes to e.g. −3), those ticks are added to the next node's delta so
   the second timer does not lose the time the first overran by. Keeps absolute
   deadlines honest under scheduling jitter.
3. **`elapsed_ticks` computed by the caller**, not read from a global inside ktimer.
   Keeps ktimer pure and trivially unit-testable; no ISR-written state reached from
   inside the module.

## 6. Integration

### 6.1 `timer_softirq_run()` (`src/interrupts.c`) — one added block, hooks untouched

```c
void timer_softirq_run(void) {
    static uint32_t last_serviced = 0;        /* task-ctx only; no ISR access */
    CRITICAL_SECTION_ENTER();
    uint32_t pending   = timer_softirq_pending;
    timer_softirq_pending = 0;
    uint32_t now_ticks = timer_ticks;
    CRITICAL_SECTION_EXIT();

    if (!pending) return;

    uint32_t elapsed = now_ticks - last_serviced;   /* unsigned wrap is correct */
    last_serviced = now_ticks;
    ktimer_service(elapsed);                          /* NEW */

    /* existing hardcoded hooks — unchanged this PR (D6) */
    tcp_tick(now_ticks * 10);
    dhcp_tick(now_ticks * 10);
    if (now_ticks % 100  == 0) edr_advanced_periodic_check();
    if (now_ticks % 6000 == 0) csprng_periodic_reseed();
}
```

- `last_serviced` is `static`, touched only in task context → no tearing, no ISR
  interaction. First call: `elapsed = now_ticks`, correctly ageing any boot-registered
  timer by ticks elapsed since boot.
- The `pending` gate means `elapsed >= 1` whenever `ktimer_service` is called.

### 6.2 Concurrency

All of `ktimer_add` / `ktimer_cancel` / `ktimer_service` run in **task context**; the
ISR never touches the pool. A callback (or another task) calling `ktimer_add` /
`ktimer_cancel` could still race `ktimer_service` if preempted mid-walk, so **list
mutations are wrapped in `CRITICAL_SECTION_ENTER/EXIT`** — but the critical section is
**released before `fn(arg)` is called**. Callbacks always run with interrupts enabled,
consistent with the bottom-half philosophy. The critical section guards pointer surgery
only, never callback execution.

### 6.3 Boot (`src/kernel.c`)

`ktimer_init()` is called once at boot, with the other subsystem inits, **before**
ktimerd is created and before anything registers a timer. It threads all `KTIMER_MAX`
slots onto the free-list, sets `head = KT_NIL`, zeroes generations. Immediately after,
`reclaim_timer_start()` registers the first sweep timer (D7).

### 6.4 Reclaim registration (`src/reclaim.c` / `.h`) — the real consumer

```c
#define RECLAIM_SWEEP_INTERVAL_MS 1000   /* 1 s measurement cadence (tunable) */

static void reclaim_timer_cb(void *arg) {
    (void)arg;
    reclaim_sweep();                               /* phase-1: measure only */
    /* Self re-arm. Phase-2 will gate this on a pmm low-watermark and let it
     * decay off; phase-1 re-arms unconditionally. If the pool is momentarily
     * full, ktimer_add returns 0 and this cycle is simply skipped — the next
     * successful add resumes cadence. */
    ktimer_add(RECLAIM_SWEEP_INTERVAL_MS, reclaim_timer_cb, NULL);
}

void reclaim_timer_start(void) {                   /* called once after ktimer_init */
    ktimer_add(RECLAIM_SWEEP_INTERVAL_MS, reclaim_timer_cb, NULL);
}
```

The self re-arm from inside the callback is exactly the path that the fire-after-free
ordering (§5.2 rule 1) protects, so it is also the best possible soak test for that
ordering.

**Behavior change (flagged):** `reclaim_sweep()` is today invoked only by the selftest.
Wiring `reclaim_timer_start()` into boot makes the sweep run continuously at 1 Hz in
**all** builds (measurement-only; no eviction). This is intended (D7).

### 6.5 Reserved slots (periodic timers that must not starve)

The reclaim waker (§6.4) re-arms itself every cycle through the general pool, so under
pool pressure its `ktimer_add` can return `0` and the periodic cadence is lost for good.
The pool is therefore partitioned: `KTIMER_MAX = 32`, `KTIMER_RESERVED = 2`,
`KTIMER_GENERAL = 30`. `ktimer_add` draws **only** from the general region `[0, 30)`;
the reserved slots `[30, 32)` are never on the general free-list, so no amount of
general-pool exhaustion can touch them.

```c
typedef uint32_t ktimer_reservation_t;       /* 0 = none */

ktimer_reservation_t ktimer_reserve(void);   /* 0 if no reserved slot is free */
void ktimer_rearm_reserved(ktimer_reservation_t r, uint32_t ms,
                           ktimer_fn_t fn, void *arg);  /* cannot fail for a valid r */
void ktimer_release(ktimer_reservation_t r); /* return the slot */
```

Lifecycle: `ktimer_reserve` once at boot, then `ktimer_rearm_reserved` (including from
inside the timer's own callback), then `ktimer_release` when the owner is done.
`ktimer_rearm_reserved` replaces any pending arm of that slot.

The handle uses the same encoding as `ktimer_id_t`: `(gen << 16) | (slot + 1)`. The key
difference from a general slot: a reserved slot's generation is **not** bumped when the
timer fires, only on `ktimer_release`. The handle therefore stays valid across fires,
which is what lets a periodic timer re-arm into the same slot indefinitely instead of
returning it to the free-list (general slots bump gen on fire and are freed) and
competing for it again. A stale or released handle is a safe no-op, as with cancel.

First and currently only user: reclaim's pressure waker (`src/reclaim.c`) reserves a
slot at boot and re-arms through `ktimer_rearm_reserved`. Only if the reserved region
is exhausted at boot does it fall back to general `ktimer_add`.

## 7. Error handling

All paths defined; no undefined behaviour.

- Pool exhausted → `ktimer_add` returns `0`; caller decides. Logged once at warn level.
- `ktimer_cancel(0)` / stale id / out-of-range slot → silent no-op (generation or
  bounds mismatch).
- `ms == 0` → clamped to 1 tick.
- Callback calling `ktimer_add` when the pool is full → gets `0` like any caller; the
  reclaim self re-arm skips a cycle and resumes on the next success.
- Re-entrancy: `ktimer_service` never calls itself; a callback is never invoked while
  the list critical section is held.

## 8. Testing (fail-first, mutation-checked)

Style mirrors `reclaim_selftest` / `verify-reclaim.sh`: a `ktimer_selftest()` in
`ktimer.c` under `#ifdef TINYOS_FAULT_INJECT`, driven by a hidden `ktimertest` shell
command, emitting serial `[KTIMER] <name>: PASS|FAIL` and a `[KTIMER] VERDICT:` line.
`verify/verify-ktimer.sh` checks preconditions (`ktimer_selftest` in `ktimer.c`,
`"ktimertest"` in `shell.c`, `src/ktimer.c` in the Makefile SRC), builds fault-inject,
boots headless QEMU, and greps the verdict.

Each test names the mutation that must make it FAIL (revert that specific fix → that
test flips to FAIL), per the project testing convention:

1. **Ordering** — add three timers out of order (50, 10, 30 ms); assert the chain from
   `head` reconstructs absolute deadlines 10/30/50.
   *Mutation:* drop the successor-delta fix in insert → order wrong → FAIL.
2. **Fire timing** — add a 5-tick timer; `ktimer_service(1)` four times (no fire), then
   once more → fires exactly once, on the 5th.
   *Mutation:* off-by-one in the `<= 0` pop test → fires at tick 4 or 6 → FAIL.
3. **Carry / overshoot** — timers at 3 and 5 ticks; single `ktimer_service(4)` → first
   fires, second's remaining delta is **1** (absorbed the 1-tick overshoot).
   *Mutation:* drop carry propagation → second shows delta 2 → FAIL.
4. **Fire-after-free / self-re-arm** — a callback that re-adds itself; run many service
   cycles; assert no slot leak (free-list count stable) and the chain stays valid.
   *Mutation:* fire *before* freeing the node → chain corruption / slot leak → FAIL.
   (Guards §5.2 rule 1.)
5. **Generation / ABA** — add→fire a one-shot (slot reused by a new add), then cancel
   the *old* id → assert the new timer survives.
   *Mutation:* drop the gen check in cancel → new timer wrongly cancelled → FAIL.
6. **Pool exhaustion** — fill all `KTIMER_MAX`; assert the next `ktimer_add` returns `0`
   and the existing list is intact.
7. **Reserved slots (§6.5)** — FI selftests cover reserve/rearm/release (handle survives
   a fire; stale handle is a no-op), "`ktimer_add` never returns a reserved slot" (even
   with the general pool exhausted), and the reclaim reserved-waker plus its
   general-`ktimer_add` fallback when the reserved region is exhausted at boot.

## 9. Files touched

| File | Change |
|------|--------|
| `src/ktimer.c`, `src/ktimer.h` | new — API + selftest |
| `src/interrupts.c` | +~4 lines in `timer_softirq_run` (ktimer_service + `last_serviced`) |
| `src/reclaim.c`, `src/reclaim.h` | `reclaim_timer_cb` + `reclaim_timer_start`; waker now consumes the reservation API (§6.5) |
| `src/kernel.c` | `ktimer_init()` + `reclaim_timer_start()` at boot |
| `src/shell.c` | hidden `ktimertest` command (fault-inject) |
| `Makefile` | `src/ktimer.c` in SRC |
| `verify/verify-ktimer.sh` | new harness |
| `doc/KTIMER_DESIGN.md` | this document |

## 10. Sequencing & relationship to other work

- Depends on nothing beyond the current tree; `ktimer` is standalone.
- Builds on reclaim phase-1 (PR #198, `fix/f001-pae-pte-torn-write`) only in that it
  wires `reclaim_sweep` to a cadence; it does not require phase-2.
- Follow-ups (each separately reviewed): migrate the four hardcoded hooks onto
  `ktimer` (completes D6); then note 02 §3 `kwork_schedule`; then phase-2 pressure-gated
  decaying sweep that replaces the unconditional 1 Hz re-arm.
