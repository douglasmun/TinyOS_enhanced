/*=============================================================================
 *  reclaim.c - TinyOS Page Accessed-Bit Reclamation Sweep (phase 2: pressure-gated measure)
 *=============================================================================
 *
 * PURPOSE:
 *   Measurement-only sweep of PAE PTE accessed bits to estimate the active
 *   working set. Reads-and-clears PAE_ACCESSED over candidate pages and keeps
 *   counters. Frees/unmaps/moves nothing. See doc/RECLAIM_SWEEP_DESIGN.md and
 *   the prior art it adapts (Win3.1 core/kernel/3GLRU.ASM:lrusweep, 1987).
 *
 *   Phase 2 gates the sweep cadence on pmm free-frame pressure: a fixed waker
 *   arms a decaying sweep only under pressure, and the sweep disarms itself
 *   when free memory recovers past the high watermark. Measurement-only still;
 *   frees nothing. See doc/superpowers/specs/2026-12-30-reclaim-phase2-pressure-gated-sweep-design.md.
 *===========================================================================*/

#include "reclaim.h"
#include "paging.h"
#include "pmm.h"
#include "ktimer.h"
#include "kprintf.h"   /* kprintf(), kdbg(), kdbg_enabled */

/*----------------------------------------------------------------------------
 * File-static state (counters-in-static-storage pattern, cf. supervisor.c).
 *--------------------------------------------------------------------------*/
static int      reclaim_enabled          = 1;  /* phase-2 master gate; 0 = sweep off */
static uint32_t reclaim_last_working_set = 0;  /* accessed pages, last sweep */
static uint32_t reclaim_last_scanned     = 0;  /* present pages, last sweep  */
static uint32_t reclaim_sweep_count      = 0;  /* sweeps completed           */

/* Candidate VA window. Start just above the identity-mapped kernel region
 * (nothing below PMM_MAX_BYTES is ever a reclamation candidate). The end is a
 * bounded phase-1 scan ceiling; a later phase replaces the range scan with an
 * explicit candidate-frame list (the modern analogue of the old LRU chain). */
#define RECLAIM_SCAN_START ((uint32_t)PMM_MAX_BYTES)
#define RECLAIM_SCAN_END   (0xC0000000u)            /* up to 3 GiB, exclusive */
#define RECLAIM_PAGE_STEP  ((uint32_t)PMM_PAGE_SIZE)

/* Bound the work per sweep so a bottom-half pass is never pathologically long.
 * At 4 KiB/page this caps one sweep at 64 MiB of VA examined; the window is
 * resumed on the next sweep via a saved cursor. */
#define RECLAIM_MAX_PAGES_PER_SWEEP 16384u
static uint32_t reclaim_cursor = RECLAIM_SCAN_START;

/*----------------------------------------------------------------------------
 * Phase-2 pressure-gated cadence.
 *   LOW_WM/HIGH_WM are free-frame percentages. At/below LOW the sweep runs at
 *   SWEEP_FAST_MS; between LOW and HIGH the interval scales linearly up to
 *   SWEEP_SLOW_MS; at/above HIGH the sweep goes idle (interval 0). The LOW/HIGH
 *   gap is the anti-flap hysteresis band. See doc/superpowers/specs.
 *--------------------------------------------------------------------------*/
#define RECLAIM_LOW_WM        10u     /* free% at/below: max pressure, fast  */
#define RECLAIM_HIGH_WM       25u     /* free% at/above: no pressure, idle   */
#define RECLAIM_SWEEP_FAST_MS 1000u   /* cadence at/below LOW_WM             */
#define RECLAIM_SWEEP_SLOW_MS 8000u   /* cadence just under HIGH_WM          */

/* Current free-frame percentage (0..100). Defensive: total==0 (pre-pmm-init)
 * reads as plentiful; 64-bit intermediate so free*100 cannot wrap a uint32. */
static uint32_t free_frac(void)
{
    uint32_t total = pmm_total_frames();
    if (total == 0u) {
        return 100u;
    }
    return (uint32_t)(((uint64_t)pmm_free_frames() * 100u) / total);
}

uint32_t reclaim_next_interval_for(uint32_t free_fraction)
{
    if (free_fraction <= RECLAIM_LOW_WM) {
        return RECLAIM_SWEEP_FAST_MS;
    }
    if (free_fraction >= RECLAIM_HIGH_WM) {
        return 0u;                                   /* idle: do not re-arm */
    }
    uint32_t span = RECLAIM_HIGH_WM - RECLAIM_LOW_WM;            /* 15 */
    uint32_t pos  = free_fraction - RECLAIM_LOW_WM;             /* 1..14 */
    return RECLAIM_SWEEP_FAST_MS
         + (RECLAIM_SWEEP_SLOW_MS - RECLAIM_SWEEP_FAST_MS) * pos / span;
}

/* Production cadence: the pure map applied to the live free-frame percentage. */
uint32_t reclaim_next_interval(void)
{
    return reclaim_next_interval_for(free_frac());
}

/*----------------------------------------------------------------------------
 * reclaim_page_is_candidate - phase-1 inclusion test for one PTE.
 *   Candidate = present, user page, not global, not sealed.
 *   Global/sealed/identity-map kernel pages are never reclaimable (design §6).
 *--------------------------------------------------------------------------*/
static int reclaim_page_is_candidate(pae_pte_t pte)
{
    if (!(pte & PAE_PRESENT)) {
        return 0;
    }
    if (!(pte & PAE_USER)) {
        return 0;   /* kernel page: out of scope for phase 1 */
    }
    if (pte & (PAE_GLOBAL | PAE_SEALED)) {
        return 0;   /* never a reclamation candidate */
    }
    return 1;
}

void reclaim_init(void)
{
    reclaim_enabled          = 1;
    reclaim_last_working_set = 0;
    reclaim_last_scanned     = 0;
    reclaim_sweep_count      = 0;
    reclaim_cursor           = RECLAIM_SCAN_START;
}

/*----------------------------------------------------------------------------
 * reclaim_sweep - one measurement pass.
 *   For each present candidate page in a bounded slice of the window, test and
 *   clear PAE_ACCESSED; count how many were set. Resume from a saved cursor so
 *   the whole window is covered across successive sweeps. No TLB flush (phase
 *   1 tolerates the resulting undercount; see design §5).
 *--------------------------------------------------------------------------*/
void reclaim_sweep(void)
{
    uint32_t scanned  = 0;
    uint32_t accessed = 0;
    uint32_t examined = 0;
    uint32_t virt     = reclaim_cursor;

    while (virt < RECLAIM_SCAN_END && examined < RECLAIM_MAX_PAGES_PER_SWEEP) {
        pae_pte_t *pte = pae_get_pte(virt);
        if (pte != 0) {
            pae_pte_t v = *pte;
            if (reclaim_page_is_candidate(v)) {
                scanned++;
                /* Test-and-clear the accessed bit atomically w.r.t. interrupts.
                 * pae_clear_accessed() re-reads under a critical section and
                 * returns whether the bit was set, so it is the authority on
                 * the count -- not the stale read above (which may race the
                 * CPU's microcode A-bit update between here and the store). */
                if (pae_clear_accessed(pte, virt)) {
                    accessed++;
                }
            }
        }
        virt += RECLAIM_PAGE_STEP;
        examined++;
    }

    /* Advance / wrap the cursor for the next slice. */
    reclaim_cursor = (virt >= RECLAIM_SCAN_END) ? RECLAIM_SCAN_START : virt;

    reclaim_last_scanned     = scanned;
    reclaim_last_working_set = accessed;
    reclaim_sweep_count++;

    /* Trace only; runtime-gated. Never a security verdict, so not kprintf. */
    if (kdbg_enabled) {
        kdbg("[reclaim] sweep %u: scanned=%u accessed=%u cursor=%x\n",
             reclaim_sweep_count, scanned, accessed, reclaim_cursor);
    }
}

uint32_t reclaim_working_set_pages(void) { return reclaim_last_working_set; }
uint32_t reclaim_pages_scanned(void)     { return reclaim_last_scanned; }
uint32_t reclaim_sweeps_completed(void)  { return reclaim_sweep_count; }

void reclaim_set_interval(uint32_t ticks) { reclaim_enabled = (ticks != 0u); }
uint32_t reclaim_get_interval(void)       { return reclaim_enabled ? 1u : 0u; }

reclaim_decision_t reclaim_sweep_decision(int armed, uint32_t free_fraction)
{
    if (!reclaim_enabled) {
        return RECLAIM_DEC_IDLE;                 /* disabled: never run */
    }
    if (!armed && free_fraction <= RECLAIM_LOW_WM) {
        return RECLAIM_DEC_ARM;                   /* idle, pressure appeared */
    }
    if (armed && free_fraction >= RECLAIM_HIGH_WM) {
        return RECLAIM_DEC_DISARM;                /* plentiful again, stop */
    }
    return armed ? RECLAIM_DEC_STAY_ARMED : RECLAIM_DEC_IDLE;
}

/*============================================================================
 * Self-test (verify-reclaim.sh only; not in the shell command table).
 *==========================================================================*/
/* Phase-2 arm state + callback fwd decls (hoisted: the FI selftest uses them). */
static volatile int sweep_armed = 0;      /* 1 while the pressure sweep is live */
static ktimer_reservation_t waker_res = 0;   /* dedicated slot for the waker */
static void reclaim_waker_cb(void *arg);
static void reclaim_sweep_cb(void *arg);

#ifdef TINYOS_FAULT_INJECT

#include "critical.h"  /* CRITICAL_SECTION_ENTER/EXIT (selftest bit-seed) */

/* A scratch VA inside the candidate window, chosen to not collide with the
 * identity map or any live user mapping. 2 GiB + 64 KiB. */
#define RECLAIM_TEST_VA 0x80010000u

/* Selftest view of the phase-2 arm flag (FI build only). */
int reclaim_sweep_armed_for_test(void);
int reclaim_try_arm_sweep_for_test(void);
int reclaim_waker_reserved_for_test(void);

static void reclaim_test_line(const char *name, int ok)
{
    kprintf("[RECLAIM] %s: %s\n", name, ok ? "PASS" : "FAIL");
}

/*
 * The self-test validates the sweep's bit mechanics directly, with no reliance
 * on the periodic timer hook (per design: the harness must not assume the hook
 * already ran). It maps one user scratch page, drives the accessed bit by hand
 * and by a real memory touch, and checks every transition the sweep depends on.
 */
void reclaim_selftest(void)
{
    int all_ok = 1;
    int ok;

    uint32_t frame = pmm_alloc();
    if (frame == 0) {
        kprintf("[RECLAIM] alloc scratch frame: FAIL\n");
        kprintf("[RECLAIM] VERDICT: FAIL\n");
        return;
    }

    /* Map as a user data page so it qualifies as a reclamation candidate. */
    pae_map_page(RECLAIM_TEST_VA, (uint64_t)frame,
                 PAE_PRESENT | PAE_READWRITE | PAE_USER);

    pae_pte_t *pte = pae_get_pte(RECLAIM_TEST_VA);
    ok = (pte != 0);
    reclaim_test_line("pte resolves", ok);
    all_ok &= ok;
    if (!pte) {
        pae_unmap_page(RECLAIM_TEST_VA);
        pmm_free(frame);
        kprintf("[RECLAIM] VERDICT: FAIL\n");
        return;
    }

    /* 1. Candidate classification: present + user + !global + !sealed. */
    ok = reclaim_page_is_candidate(*pte);
    reclaim_test_line("user page is candidate", ok);
    all_ok &= ok;

    /* 2. A sealed/global page must be excluded. */
    ok = !reclaim_page_is_candidate((*pte) | PAE_SEALED)
      && !reclaim_page_is_candidate((*pte) | PAE_GLOBAL);
    reclaim_test_line("sealed/global excluded", ok);
    all_ok &= ok;

    /* 3. Seed the accessed bit by hand, sweep, confirm it is counted+cleared.
     * Set it under a critical section so the 64-bit RMW can't tear against an
     * interrupt, mirroring the sweep's pae_clear_accessed() convention. */
    CRITICAL_SECTION_ENTER();
    *pte |= PAE_ACCESSED;
    CRITICAL_SECTION_EXIT();
    reclaim_cursor = RECLAIM_SCAN_START;   /* ensure the window covers our VA */
    uint32_t ws_before = 0;
    {
        /* Walk the whole window deterministically for the test, ignoring the
         * per-slice cap, so a single call observes our page regardless of size.
         * We call reclaim_sweep repeatedly until the cursor wraps. */
        uint32_t guard = 0;
        do {
            reclaim_sweep();
            ws_before += reclaim_working_set_pages();
            guard++;
        } while (reclaim_cursor != RECLAIM_SCAN_START && guard < 1024);
    }
    ok = (ws_before >= 1) && !((*pte) & PAE_ACCESSED);
    reclaim_test_line("hand-set accessed counted and cleared", ok);
    all_ok &= ok;

    /* 4. Idle decay: with the bit now clear and no touch, a full pass must not
     *    re-count this page as accessed. We drive a full window of sweeps, then
     *    check our page specifically. (A window-wide working-set total would be
     *    meaningless here -- other live pages legitimately set it nonzero -- so
     *    the assertion is on our PTE, not on a count.) */
    {
        uint32_t guard = 0;
        reclaim_cursor = RECLAIM_SCAN_START;
        do {
            reclaim_sweep();
            guard++;
        } while (reclaim_cursor != RECLAIM_SCAN_START && guard < 1024);
    }
    ok = !((*pte) & PAE_ACCESSED);
    reclaim_test_line("idle page stays not-accessed", ok);
    all_ok &= ok;

    /* 5. Real access sets the hardware bit again. Touch the page via its VA. */
    volatile uint8_t *p = (volatile uint8_t *)RECLAIM_TEST_VA;
    *p = 0xA5;
    (void)*p;
    ok = ((*pte) & PAE_ACCESSED) != 0;
    reclaim_test_line("hardware sets accessed on touch", ok);
    all_ok &= ok;

    /* 6. Invariant that the debug build asserts every sweep: ws <= scanned. */
    reclaim_cursor = RECLAIM_SCAN_START;
    reclaim_sweep();
    ok = reclaim_working_set_pages() <= reclaim_pages_scanned();
    reclaim_test_line("working_set <= scanned", ok);
    all_ok &= ok;

    /* 7. F-001 regression: the accessed-bit RMW must run with interrupts
     *    masked, so the two 32-bit halves of the 64-bit PTE store can never be
     *    split by an interrupt (torn write). We assert the invariant directly
     *    via the fault-inject probe rather than trying to race a real IRQ into
     *    the one-instruction tear window.
     *    FAIL-FIRST: on the pre-fix code (plain `*pte = v & ~PAE_ACCESSED`, no
     *    critical section) the probe records 0 (not masked) and this FAILs;
     *    with the fix it records 1 and PASSes. */
    pae_f001_probe_reset();
    CRITICAL_SECTION_ENTER();
    *pte |= PAE_ACCESSED;          /* seed so pae_clear_accessed takes the store path */
    CRITICAL_SECTION_EXIT();
    reclaim_cursor = RECLAIM_SCAN_START;
    {
        uint32_t guard = 0;
        do {
            reclaim_sweep();
            guard++;
        } while (reclaim_cursor != RECLAIM_SCAN_START && guard < 1024);
    }
    ok = (pae_f001_probe_masked_at_store() == 1);
    reclaim_test_line("F-001 accessed-bit RMW runs interrupts-masked", ok);
    all_ok &= ok;

    pae_unmap_page(RECLAIM_TEST_VA);
    pmm_free(frame);

    /* Phase-2: pure cadence map reclaim_next_interval_for(free%). */
    ok = (reclaim_next_interval_for(5)  == RECLAIM_SWEEP_FAST_MS);
    reclaim_test_line("interval: 5% -> fast", ok);  all_ok &= ok;

    ok = (reclaim_next_interval_for(10) == RECLAIM_SWEEP_FAST_MS);  /* LOW boundary inclusive */
    reclaim_test_line("interval: 10% -> fast", ok);  all_ok &= ok;

    ok = (reclaim_next_interval_for(17) == 4266u);                  /* midband exact */
    reclaim_test_line("interval: 17% -> 4266ms", ok);  all_ok &= ok;

    ok = (reclaim_next_interval_for(25) == 0u);                     /* HIGH boundary inclusive */
    reclaim_test_line("interval: 25% -> idle", ok);  all_ok &= ok;

    ok = (reclaim_next_interval_for(30) == 0u);                     /* above HIGH */
    reclaim_test_line("interval: 30% -> idle", ok);  all_ok &= ok;

    /* Phase-2: hysteresis decision reclaim_sweep_decision(armed, free%). */
    ok = (reclaim_sweep_decision(0, 20) == RECLAIM_DEC_IDLE);        /* in band, idle stays idle */
    reclaim_test_line("decision: idle+20% -> idle", ok);  all_ok &= ok;

    ok = (reclaim_sweep_decision(0, 8)  == RECLAIM_DEC_ARM);         /* below LOW -> arm */
    reclaim_test_line("decision: idle+8% -> arm", ok);  all_ok &= ok;

    ok = (reclaim_sweep_decision(1, 20) == RECLAIM_DEC_STAY_ARMED);  /* in band, keep going */
    reclaim_test_line("decision: armed+20% -> stay", ok);  all_ok &= ok;

    ok = (reclaim_sweep_decision(1, 30) == RECLAIM_DEC_DISARM);      /* above HIGH -> disarm */
    reclaim_test_line("decision: armed+30% -> disarm", ok);  all_ok &= ok;

    /* Disable gate: a running sweep must quiesce on its next decision. */
    reclaim_set_interval(0);
    ok = (reclaim_get_interval() == 0u)
      && (reclaim_sweep_decision(1, 5) == RECLAIM_DEC_IDLE);
    reclaim_test_line("decision: disabled+armed+5% -> idle", ok);  all_ok &= ok;
    reclaim_set_interval(1);   /* restore the default for any later assertion */
    ok = (reclaim_get_interval() == 1u);
    reclaim_test_line("set_interval re-enables", ok);  all_ok &= ok;

    /* Phase-2 boot state: timer_start arms the waker, not the sweep. On this
     * (plentiful) FI boot the sweep must be idle immediately after start. */
    reclaim_timer_start();
    ok = (reclaim_sweep_armed_for_test() == 0);
    reclaim_test_line("boot: sweep idle after timer_start (waker armed)", ok);
    all_ok &= ok;

    /* Phase-2: a full timer pool must NOT leave the sweep armed-with-nothing-
     * pending. Exhaust the pool, then the arm step must report disarmed. */
    {
        ktimer_id_t held[64];
        int nheld = 0;
        ktimer_id_t id;
        while (nheld < 64 &&
               (id = ktimer_add(60000u, reclaim_sweep_cb, NULL)) != 0) {
            held[nheld++] = id;
        }
        ok = (reclaim_try_arm_sweep_for_test() == 0);   /* pool full => no arm */
        reclaim_test_line("pool-full: arm step leaves sweep disarmed", ok);
        all_ok &= ok;
        for (int i = 0; i < nheld; i++) {
            ktimer_cancel(held[i]);
        }
        sweep_armed = 0;   /* leave clean for any later assertion / boot */
    }

    /* The boot waker claims a reserved slot (so its re-arm can't lose to
     * general pool pressure). */
    {
        ktimer_init();
        reclaim_timer_start();
        ok = (reclaim_waker_reserved_for_test() == 1);
        reclaim_test_line("boot waker holds a reserved slot", ok);
        all_ok &= ok;
    }

    /* Fallback: with the reserved region exhausted, reclaim_timer_start must
     * still arm a waker (via general ktimer_add), not boot waker-less. */
    {
        ktimer_init();
        ktimer_reservation_t h1 = ktimer_reserve();
        ktimer_reservation_t h2 = ktimer_reserve();   /* KTIMER_RESERVED = 2 */
        (void)h1; (void)h2;
        reclaim_timer_start();                        /* reserve() returns 0 */
        ok = (reclaim_waker_reserved_for_test() == 0);  /* took fallback */
        reclaim_test_line("waker fallback arms when reservations exhausted", ok);
        all_ok &= ok;
        /* restore a normal reserved-slot waker for any later boot use */
        ktimer_init();
        reclaim_timer_start();
    }

    kprintf("[RECLAIM] VERDICT: %s\n", all_ok ? "PASS" : "FAIL");
}

#endif /* TINYOS_FAULT_INJECT */

/*============================================================================
 * Phase-2 two-timer cadence: a fixed-interval waker that arms the sweep only
 * under pressure, and a self-re-arming sweep whose interval decays with
 * recovering free memory and which disarms itself when memory is plentiful.
 *==========================================================================*/
#define RECLAIM_WAKER_MS 3000u            /* fixed waker heartbeat */

/* Waker: always re-arms itself. Arms the sweep only on the idle->armed edge
 * (sweep not already running AND pressure at/below LOW). Never touches a
 * running sweep. */
static void reclaim_waker_cb(void *arg)
{
    (void)arg;
    if (reclaim_sweep_decision(sweep_armed, free_frac()) == RECLAIM_DEC_ARM) {
        /* Arm only if a sweep is actually scheduled; a full timer pool must
         * not leave sweep_armed set with nothing pending (that would wedge
         * the sweep permanently, since ARM only fires when !armed). */
        if (ktimer_add(RECLAIM_SWEEP_FAST_MS, reclaim_sweep_cb, NULL) != 0) {
            sweep_armed = 1;
        }
    }
    if (waker_res != 0) {
        ktimer_rearm_reserved(waker_res, RECLAIM_WAKER_MS, reclaim_waker_cb, NULL);
    } else {
        ktimer_add(RECLAIM_WAKER_MS, reclaim_waker_cb, NULL);   /* fallback path */
    }
}

/* Sweep: measure, then decide. STAY_ARMED re-arms at the pressure-scaled
 * interval; anything else disarms and lets the waker re-wake under pressure. */
static void reclaim_sweep_cb(void *arg)
{
    (void)arg;
    reclaim_sweep();                               /* phase-1 measurement */

    if (reclaim_sweep_decision(sweep_armed, free_frac()) == RECLAIM_DEC_STAY_ARMED) {
        uint32_t next = reclaim_next_interval();   /* scaled; nonzero in-band */
        /* Re-arm only if the add succeeds; a failed add disarms so the waker
         * can retry, rather than leaving us armed with nothing pending. */
        if (next != 0u && ktimer_add(next, reclaim_sweep_cb, NULL) != 0) {
            return;
        }
    }
    sweep_armed = 0;                               /* disarm; waker rewakes */
}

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

#ifdef TINYOS_FAULT_INJECT
int reclaim_sweep_armed_for_test(void) { return sweep_armed; }
int reclaim_waker_reserved_for_test(void) { return waker_res != 0; }

/* Selftest seam: run the waker's "arm the sweep" step once, unconditionally
 * (bypassing the pressure decision and pmm), and report the resulting armed
 * flag. Lets the pool-full path be tested without controlling free memory. */
int reclaim_try_arm_sweep_for_test(void)
{
    sweep_armed = 0;
    if (ktimer_add(RECLAIM_SWEEP_FAST_MS, reclaim_sweep_cb, NULL) != 0) {
        sweep_armed = 1;
    }
    return sweep_armed;
}
#endif
