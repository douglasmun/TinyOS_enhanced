/*=============================================================================
 *  reclaim.h - TinyOS Page Accessed-Bit Reclamation Sweep (phase 1: measure)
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

/* Default sweep cadence, in 100 Hz PIT ticks. 0 disables the sweep.
 * 400 ticks ~= 4 s. Tunable at runtime via reclaim_set_interval(). */
#define RECLAIM_DEFAULT_INTERVAL_TICKS 400u

/* Lowest virtual address the sweep will consider. The identity-mapped kernel
 * region below PMM_MAX_BYTES is never a reclamation candidate, so the sweep
 * starts above it. Pages marked PAE_GLOBAL or PAE_SEALED are skipped too. */
/* (concrete start/end are chosen in reclaim.c from PMM_MAX_BYTES; see there) */

/* Zero all counters and set the interval to the default. Call once at boot,
 * alongside the other subsystem *_init() calls in kernel.c. */
void reclaim_init(void);

/* Perform one measurement pass over the candidate VA range. Safe to call from
 * the timer bottom-half (timer_softirq_run), i.e. ktimerd task context. */
void reclaim_sweep(void);

/* Register the periodic phase-1 measurement sweep on ktimer. Call once at
 * boot, after ktimer_init(). The sweep re-arms itself. */
void reclaim_timer_start(void);

/* Working-set estimate from the most recently completed sweep: number of
 * candidate pages whose accessed bit was set since the previous sweep. */
uint32_t reclaim_working_set_pages(void);

/* Number of present candidate pages scanned in the most recent sweep. */
uint32_t reclaim_pages_scanned(void);

/* Total number of sweeps completed since boot. */
uint32_t reclaim_sweeps_completed(void);

/* Set the sweep cadence in PIT ticks (0 disables). Honors the 1991 inline
 * review TODO in 3GLRU.ASM asking for a configurable sweep frequency. */
void reclaim_set_interval(uint32_t ticks);

/* Current sweep interval in ticks (0 if disabled). */
uint32_t reclaim_get_interval(void);

#ifdef TINYOS_FAULT_INJECT
/* Self-test. verify-reclaim.sh only. Not in the shell command table.
 * Prints "[RECLAIM] <assertion>: PASS|FAIL" lines and a final
 * "[RECLAIM] VERDICT: PASS|FAIL". Does not depend on the periodic hook. */
void reclaim_selftest(void);
#endif
