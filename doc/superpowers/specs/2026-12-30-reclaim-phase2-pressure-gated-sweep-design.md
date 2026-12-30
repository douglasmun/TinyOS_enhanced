# Reclaim Phase-2 — Pressure-Gated Sweep (Design)

**Date:** 2026-12-30
**Status:** design, awaiting review
**Builds on:** merged ktimer delta-list API (`ktimer_add`, one-shot self-rearm,
ktimerd task context) and reclaim phase-1 (`reclaim_sweep`, measurement-only
accessed-bit sweep).
**Target:** single-core i686, freestanding C, existing pmm free-page accounting.

## 1. Purpose

Phase-1 re-arms the reclaim sweep unconditionally at 1 Hz forever, even when
memory is plentiful. That is a perpetual PTE-scan tax for no benefit: phase-1
frees nothing, so a fresh working-set estimate is only valuable when memory is
actually under pressure (i.e. when a future evictor would consume it).

Phase-2 replaces the unconditional 1 Hz re-arm with a **pressure-gated,
decaying cadence**: sweep fast when free memory is low, scale the interval up
as free memory recovers, and stop sweeping entirely when memory is plentiful.
The sole goal is **cost control** — eliminate idle scan cost while keeping the
working-set estimate fresh exactly when it matters. Phase-2 remains
**measurement-only**; it evicts nothing. Eviction stays deferred
(RECLAIM_SWEEP_DESIGN §9).

Non-goals (explicitly out of scope):
- Any eviction, clock/second-chance replacement, swap, or page cache.
- Any change to `pmm.c` / the pmm allocator. pmm stays untouched.
- A general pressure-notification framework. Only what this needs.

## 2. Architecture — two ktimer consumers

The single self-re-arming phase-1 callback splits into two ktimer consumers:

| Timer | Interval | Job | Lifetime |
|---|---|---|---|
| **waker** | fixed `RECLAIM_WAKER_MS` (3000 ms) | read free-frame %; if the sweep is idle AND free ≤ LOW_WM, arm the sweep | always armed from boot; self-re-arms forever |
| **sweep** | `reclaim_next_interval()` (pressure-scaled) | run `reclaim_sweep()`, then re-arm at the scaled interval, or go idle if free ≥ HIGH_WM | armed only under pressure; self-re-arms while pressure persists |

A single file-static `sweep_armed` flag records whether the sweep is live, so
the waker never double-arms a running sweep.

`reclaim_timer_start()` (called once at boot from `kernel.c`) arms the **waker**
only — never the sweep directly. Consequences:
- On a plentiful boot, the sweep never runs until pressure appears; idle cost is
  one `pmm_free_frames()` read every `RECLAIM_WAKER_MS`.
- On a tight boot (already ≤ LOW_WM), the waker arms the sweep within one waker
  period (≤ 3 s).

### Data flow

```
boot: kernel.c → reclaim_init(); reclaim_timer_start()  // arms waker

waker_cb (every 3 s):
    if (!reclaim_enabled) { re-arm waker; return; }
    frac = free_frac()
    if (!sweep_armed && frac <= LOW_WM) { sweep_armed = 1; arm sweep(FAST); }
    re-arm waker                                   // waker ALWAYS re-arms

sweep_cb:
    reclaim_sweep()                                // phase-1 measurement
    frac = free_frac()
    next = reclaim_next_interval()                 // pure fn of frac
    if (next == 0) { sweep_armed = 0; }            // go idle; waker will rewake
    else           { arm sweep(next); }            // keep sweeping, scaled
```

Both callbacks run in ktimerd task context (the ktimer contract). No ISR, no
locking beyond what pmm already provides for `frames_free`.

## 3. Cadence policy

All arithmetic is integer (freestanding i686, no FP).

```
free_frac():                                      // integer percent 0..100
    total = pmm_total_frames()
    if (total == 0) return 100                     // defensive: treat as plentiful
    return (uint32_t)((uint64_t)pmm_free_frames() * 100u / total)
```

Constants (`#define` in reclaim.c, each commented with its role):

```
LOW_WM        = 10     // free% at/below: maximum pressure, fast sweep
HIGH_WM       = 25     // free% at/above: no pressure, sweep goes idle
SWEEP_FAST_MS = 1000   // cadence at/below LOW_WM (the old phase-1 1 Hz)
SWEEP_SLOW_MS = 8000   // cadence just under HIGH_WM
RECLAIM_WAKER_MS = 3000 // fixed waker heartbeat
```

Interval selection (linear interpolation across the band):

```
reclaim_next_interval_for(frac):                  // testable: frac passed in
    if (frac <= LOW_WM)  return SWEEP_FAST_MS      // 1000
    if (frac >= HIGH_WM) return 0                  // 0 == "go idle, don't re-arm"
    span = HIGH_WM - LOW_WM                         // 15
    pos  = frac - LOW_WM                            // 1..14
    return SWEEP_FAST_MS + (SWEEP_SLOW_MS - SWEEP_FAST_MS) * pos / span

reclaim_next_interval():                           // production: reads pmm
    return reclaim_next_interval_for(free_frac())
```

Worked values (asserted in tests):
- frac = 5  → 1000 (≤ LOW)
- frac = 10 → 1000 (== LOW)
- frac = 17 → 1000 + 7000·7/15 = 1000 + 3266 = **4266**
- frac = 25 → 0 (== HIGH, idle)
- frac = 30 → 0 (> HIGH, idle)

## 4. Hysteresis (anti-flap)

Hysteresis is **not** inside `reclaim_next_interval_for` — that function is a
pure map from free% to interval. The anti-flap property comes from the LOW/HIGH
gap plus the arm/disarm asymmetry:

- The **waker** arms the sweep only at `frac <= LOW_WM`.
- The **sweep** disarms itself only at `frac >= HIGH_WM`.
- In the band `LOW_WM < frac < HIGH_WM`: an already-idle sweep stays idle (the
  waker's condition is false); an already-running sweep stays running at the
  scaled interval (the sweep's disarm condition is false).

So free% wandering within 10–25% neither starts nor stops the sweep — it only
modulates the cadence of an already-running one. Crossing ≤10% starts it;
crossing ≥25% stops it. This is a textbook two-watermark hysteresis gap.

The arm/disarm decision is factored into a pure helper for testing:

```
reclaim_sweep_decision(armed, frac):               // returns enum
    if (!reclaim_enabled)                 return RECLAIM_DEC_IDLE
    if (!armed && frac <= LOW_WM)         return RECLAIM_DEC_ARM
    if ( armed && frac >= HIGH_WM)        return RECLAIM_DEC_DISARM
    return armed ? RECLAIM_DEC_STAY_ARMED : RECLAIM_DEC_IDLE
```

Decision enum: `RECLAIM_DEC_IDLE`, `RECLAIM_DEC_ARM`, `RECLAIM_DEC_STAY_ARMED`,
`RECLAIM_DEC_DISARM`. The waker acts on ARM; the sweep callback acts on
DISARM vs STAY_ARMED.

## 5. State and API changes

### New file-statics (reclaim.c)

```c
static volatile int sweep_armed  = 0;   /* 1 while the pressure sweep is live */
static int          reclaim_enabled = 1;/* master gate; see set_interval below */
```

### Repurposed API (reclaim.h — surface stays stable)

`reclaim_set_interval` / `reclaim_get_interval` are currently dead (no callers;
the final ktimer review flagged `reclaim_interval_ticks` as dead w.r.t. ktimer
cadence). Phase-2 makes cadence a pure function of pressure, so a manual
interval value has nothing to set. They are **repurposed as an enable/disable
gate**, preserving the existing "0 disables" contract:

```c
void     reclaim_set_interval(uint32_t ticks);  /* 0 => disable; nonzero => enable */
uint32_t reclaim_get_interval(void);            /* returns reclaim_enabled ? 1 : 0 */
```

- `reclaim_set_interval(0)` → `reclaim_enabled = 0`: the waker keeps running but
  never arms the sweep; a running sweep's next `reclaim_sweep_decision` returns
  IDLE and it disarms. Fully quiesces the sweep.
- `reclaim_set_interval(<nonzero>)` → `reclaim_enabled = 1`: pressure-gating on
  (the default).

`reclaim_interval_ticks` and `RECLAIM_DEFAULT_INTERVAL_TICKS` are removed. The
reclaim.h comment ("400 ticks ~= 4 s. Tunable at runtime…") is rewritten to
describe the enable/disable semantics.

### Unchanged

`reclaim_init`, `reclaim_sweep`, `reclaim_timer_start`,
`reclaim_working_set_pages`, `reclaim_pages_scanned`, `reclaim_sweeps_completed`
keep their signatures. `reclaim_timer_start` changes its *body* (arms the waker,
not an unconditional 1 Hz sweep) but not its signature or its single `kernel.c`
call site.

## 6. Files touched

- **src/reclaim.c** — split `reclaim_timer_cb` into `reclaim_waker_cb` +
  `reclaim_sweep_cb`; add `free_frac`, `reclaim_next_interval_for`,
  `reclaim_next_interval`, `reclaim_sweep_decision`; new statics; repurpose
  set/get_interval; rewrite `reclaim_timer_start` to arm the waker; extend
  `reclaim_selftest` (FI build) with the phase-2 assertions. Include `pmm.h`
  (for `pmm_free_frames`/`pmm_total_frames`) if not already included.
- **src/reclaim.h** — repurpose set/get_interval contract comment; remove
  `RECLAIM_DEFAULT_INTERVAL_TICKS`; add the decision enum + pure-helper
  declarations needed by the selftest (`reclaim_next_interval_for`,
  `reclaim_sweep_decision`) guarded so they are visible to the FI selftest.
- **No other production files.** `kernel.c` already calls `reclaim_init()` and
  `reclaim_timer_start()`; `pmm.c`/`pmm.h` untouched; `Makefile` SRC already
  lists reclaim.c; the architecture SVG module count is unchanged (no new
  `src/*.c`).

LF line endings for all touched files (pae.c is the only CRLF file; neither
touched file is pae.c).

## 7. Testing (TinyOS conventions: fail-first, mutation-checked)

Coverage weight is on the **pure helpers**, reachable from `reclaim_selftest`
(FI build) via the existing hidden `reclaimtest` shell command and
`verify/verify-reclaim.sh`. This avoids staging real memory pressure in QEMU.

### Unit assertions in `reclaim_selftest` (FI build only)

Interval map (`reclaim_next_interval_for`):
- `frac=5`  → 1000
- `frac=10` → 1000          (LOW boundary inclusive)
- `frac=17` → 4266          (exact midband integer value)
- `frac=25` → 0             (HIGH boundary inclusive)
- `frac=30` → 0

Hysteresis / decision (`reclaim_sweep_decision`):
- `(armed=0, frac=20)` → IDLE        (in band, don't start)
- `(armed=0, frac=8)`  → ARM
- `(armed=1, frac=20)` → STAY_ARMED  (in band, keep going)
- `(armed=1, frac=30)` → DISARM
- disabled: `reclaim_set_interval(0)` then `(armed=1, frac=5)` → IDLE;
  restore with `reclaim_set_interval(1)` afterward.

### Fail-first + mutation protocol (per project convention)

For each new helper: add the assertion first, show it failing (helper absent →
link error / VERDICT FAIL), then implement to green. Mutation checks, each
reverted after confirming the test catches it:
- `<= LOW_WM` → `< LOW_WM`: the `frac=10` case flips off 1000 → FAIL.
- `>= HIGH_WM` → `> HIGH_WM`: the `frac=25` case flips off 0 → FAIL.
- `reclaim_sweep_decision` ignores `reclaim_enabled`: the disabled case flips to
  ARM → FAIL.

### Live integration (thin)

One QEMU-level assertion in the selftest: after `reclaim_init()` +
`reclaim_timer_start()` on a plentiful boot, `sweep_armed == 0` (the waker is
armed, the sweep is not). Provable by reading `sweep_armed` via a selftest
accessor; no need to drive real pressure.

### Harness contract

`verify/verify-reclaim.sh` keeps its shape: precondition greps, build with
`EXTRA_CFLAGS=-DTINYOS_FAULT_INJECT`, headless QEMU, `tools/qemu_typist.py`
drives `reclaimtest`, grep `[RECLAIM] VERDICT:`, emit `RESULT:`, `make clean`
on exit.

### Regression

Run the memory/paging `verify/` harnesses after the change (the sweep runs on
the live ktimerd path). Full batch only if asked.

## 8. Invariants

- The waker is always armed after boot (never disarms itself).
- `sweep_armed` transitions only: 0→1 in the waker (ARM), 1→0 in the sweep cb
  (DISARM) or when disabled. The waker never sets it while already 1.
- `reclaim_next_interval_for` is a pure function of its argument (no global
  reads); the production `reclaim_next_interval` is its only pmm-reading caller.
- Measurement-only: no code path in phase-2 frees, evicts, or unmaps a page.
- `free_frac` never divides by zero (total==0 guard) and never overflows
  (64-bit intermediate).

## 9. Risks / open points

- **Waker fixed at 3 s** means up to a 3 s blind window before rising pressure
  is noticed. Acceptable: phase-1 frees nothing, so there is no urgency; the
  window only delays measurement freshness, and a future evictor can tighten
  `RECLAIM_WAKER_MS` or add the pmm hook (deferred option B) if needed.
- **Watermarks and intervals are compile-time constants.** No runtime tuning
  knob beyond enable/disable. Deliberate (YAGNI); revisit when an evictor needs
  it.
- **`reclaim_set_interval` semantics change** from "ticks" to "enable flag."
  Safe because it has no callers today; the rename of meaning is documented in
  reclaim.h.
