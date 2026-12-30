/*=============================================================================
 *  reclaim.h - TinyOS Page Accessed-Bit Reclamation Sweep (phase 2: pressure-gated measure)
 *=============================================================================
 *
 * PURPOSE:
 *   Periodic, measurement-only sweep of PAE PTE accessed bits to estimate the
 *   active working set. Phase 1 frees nothing, unmaps nothing, moves nothing;
 *   it only reads-and-clears PAE_ACCESSED and accumulates counters. It is the
 *   mechanism a later eviction / page-cache / swap phase would build on.
 *
 *   See doc/RECLAIM_SWEEP_DESIGN.md for rationale and the prior art it adapts
 *   (Windows 3.1 kernel core/kernel/3GLRU.ASM:lrusweep, D. N. Weise, 1987).
 *
 * SAFETY (phase 1):
 *   - reads + clears PTE accessed bit, increments counters only
 *   - runs in task context (ktimerd), never in ISR context
 *   - does not touch pmm_alloc/pmm_free or any mapping
 *   - a stale TLB entry can cause an UNDERCOUNT of accesses; it can never
 *     cause a live page to be freed, because nothing is freed here.
 *===========================================================================*/
#pragma once

#include <stdint.h>

/* Lowest virtual address the sweep will consider. The identity-mapped kernel
 * region below PMM_MAX_BYTES is never a reclamation candidate, so the sweep
 * starts above it. Pages marked PAE_GLOBAL or PAE_SEALED are skipped too. */
/* (concrete start/end are chosen in reclaim.c from PMM_MAX_BYTES; see there) */

/* Zero all counters and leave the pressure-gated sweep enabled by default.
 * Call once at boot, alongside the other subsystem *_init() calls in kernel.c. */
void reclaim_init(void);

/* Perform one measurement pass over the candidate VA range. Safe to call from
 * the timer bottom-half (timer_softirq_run), i.e. ktimerd task context. */
void reclaim_sweep(void);

/* Arm the phase-2 pressure waker on ktimer. Call once at boot, after
 * ktimer_init(). The fixed-interval waker re-arms itself and arms the
 * measurement sweep only under memory pressure; the sweep then re-arms at a
 * pressure-scaled interval and disarms when free memory recovers. */
void reclaim_timer_start(void);

/* Working-set estimate from the most recently completed sweep: number of
 * candidate pages whose accessed bit was set since the previous sweep. */
uint32_t reclaim_working_set_pages(void);

/* Number of present candidate pages scanned in the most recent sweep. */
uint32_t reclaim_pages_scanned(void);

/* Total number of sweeps completed since boot. */
uint32_t reclaim_sweeps_completed(void);

/* Phase-2 cadence decision outcomes. The waker arms only on ARM. The sweep
 * callback re-arms only on STAY_ARMED and stops (disarms) on anything else
 * (IDLE or DISARM). When disabled, reclaim_sweep_decision always returns IDLE
 * regardless of armed state, so the callback then stops the sweep. */
typedef enum {
    RECLAIM_DEC_IDLE,
    RECLAIM_DEC_ARM,
    RECLAIM_DEC_STAY_ARMED,
    RECLAIM_DEC_DISARM
} reclaim_decision_t;

/* Pure cadence map: free-frame percent (0..100) -> next sweep interval in ms.
 * Returns 0 to mean "memory is plentiful, do not re-arm the sweep". Linear
 * interpolation across the LOW_WM..HIGH_WM band; fast at/below LOW, idle
 * at/above HIGH. No global state is read. See doc/superpowers/specs/2026-12-30-reclaim-phase2-pressure-gated-sweep-design.md, section 3. */
uint32_t reclaim_next_interval_for(uint32_t free_frac);

/* Production cadence: reclaim_next_interval_for applied to the live free-frame
 * percentage (reads pmm). 0 means "go idle". */
uint32_t reclaim_next_interval(void);

/* Pure hysteresis decision: given whether the sweep is currently armed and the
 * current free-frame percent, decide whether to arm, keep running, disarm, or
 * stay idle. Honors the enable/disable gate (disabled => always IDLE). The
 * LOW/HIGH watermark gap provides anti-flap hysteresis. See doc/superpowers/specs/2026-12-30-reclaim-phase2-pressure-gated-sweep-design.md, section 4. */
reclaim_decision_t reclaim_sweep_decision(int armed, uint32_t free_frac);

/* Enable/disable gate for the pressure-gated sweep (repurposed from the old
 * tick-interval setter, which had no callers). A nonzero argument enables
 * pressure-gating (the default); 0 disables it: the waker keeps running but
 * never arms the sweep, and any running sweep disarms on its next decision. */
void reclaim_set_interval(uint32_t ticks);

/* 1 if the pressure-gated sweep is enabled, 0 if disabled. */
uint32_t reclaim_get_interval(void);

#ifdef TINYOS_FAULT_INJECT
/* Self-test. verify-reclaim.sh only. Not in the shell command table.
 * Prints "[RECLAIM] <assertion>: PASS|FAIL" lines and a final
 * "[RECLAIM] VERDICT: PASS|FAIL". Does not depend on the periodic hook. */
void reclaim_selftest(void);
#endif
