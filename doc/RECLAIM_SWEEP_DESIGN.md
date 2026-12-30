# Design Note: Accessed-Bit Reclamation Sweep

Status: **proposal / design only — no code landed.** Subject to review before any implementation.
Origin: adapted from the Windows 3.1 (IBM OS/2 2.x) kernel `lrusweep` routine
(`core/kernel/3GLRU.ASM`, D. N. Weise, 1987), which performs hardware-assisted
approximate-LRU over x86 descriptors. This note translates that technique to
TinyOS's flat PAE paging model.

## 1. Motivation

TinyOS has no page reclamation of any kind: no swap, no page cache, no
working-set tracking (confirmed: nothing reclaims memory in `src/`). The PAE PTE
*accessed* and *dirty* bits are defined but never read:

- `PAE_ACCESSED (1ULL << 5)`  — `src/paging.h:122`
- `PAE_DIRTY    (1ULL << 6)`  — `src/paging.h:123`

The CPU sets `PAE_ACCESSED` automatically on any read/write through a PTE and
`PAE_DIRTY` on any write. Sweeping and clearing these bits periodically yields a
cheap approximate working set — the foundation for future reclamation, a page
cache, or swap, and immediately useful as an observability/diagnostic signal.

This is deliberately **mechanism, not policy**: phase 1 only measures. It must
not free, unmap, or move any page. Those are separate, later proposals.

## 2. Prior art being adapted

`3GLRU.ASM:lrusweep` (lines 77–181) runs every 4 timer ticks from the int-8
handler. For each discardable object it does `btr ... dsc_access, 0`
(`3GLRU.ASM:133`) — atomically test-and-reset the descriptor's accessed bit —
and, if it was set, promotes the object to the head of an LRU list. The accessed
bit is the hardware's "was this touched since I last looked?" flag.

TinyOS has the exact analogue (PTE A-bit) but at page rather than segment
granularity, and a flat address space instead of selectors — so the port is
*simpler* than the original: no LDT, no DPMI, no handle table.

Weise's inline code-review TODO (`3GLRU.ASM:90–95`) even asks for a configurable
sweep frequency ("have LRUSweepFreq= setting"). We honor that below with a
runtime-tunable interval.

## 3. Where it hooks in

The timer bottom-half is already the home for periodic kernel work, and it is
**hardcoded** (no registration API): `timer_softirq_run()` at
`src/interrupts.c:99–125`, driven from the `ktimerd` task, already calls
`tcp_tick()`, `dhcp_tick()`, a 1 Hz `edr_advanced_periodic_check()` (every 100
ticks), and a `csprng_periodic_reseed()` (every 6000 ticks).

The sweep is added as one more modulo-gated call there. It runs in **task
context, not ISR context** — correct, because walking page tables is not
ISR-safe work and `timer_softirq_run` is exactly the deferred path the project
already uses for heavy periodic jobs.

Tick source: `pit_get_ticks()` (`src/pit.h:22`), 100 Hz.

Proposed cadence: every `reclaim_sweep_interval` ticks (default 400 ≈ 4 s — i.e.
roughly matching Weise's "every 4 ticks" in spirit, scaled to our 100 Hz clock
and a measurement-only role; tune later). Runtime-tunable, per the 1991 review
note.

## 4. What the sweep does (phase 1 — measurement only)

For a given virtual-address range (the kernel's managed region; see §6 on scope),
for each mapped 4 KiB page:

1. Get the PTE: `pae_pte_t *pte = pae_get_pte(virt);` (`src/paging.h:324`).
   Skip if `NULL` (unmapped) or if `!(*pte & PAE_PRESENT)`.
2. Read-and-clear the accessed bit:
   ```
   int was_accessed = (*pte & PAE_ACCESSED) != 0;
   if (was_accessed) {
       *pte &= ~PAE_ACCESSED;          /* clear for next interval */
       /* TLB for this page is now stale for the A-bit; see §5 */
   }
   ```
3. Accumulate counters only:
   - `pages_scanned++`
   - `pages_accessed += was_accessed`   (the live working-set estimate)
   - optionally record a per-page "age" (consecutive intervals not accessed) in
     a side array for a future clock/second-chance eviction policy.

No frame is freed, unmapped, or moved. Output goes to counters readable from the
shell and to `kdbg()` traces.

## 5. The one correctness subtlety: TLB and the A-bit

Clearing `PAE_ACCESSED` in the in-memory PTE does **not** retroactively change a
TLB entry that already cached the page as accessed. The hardware re-sets the
A-bit from the page-walk on the *next* access after a TLB fill, so a stale TLB
entry can cause us to miss an access in the following interval (undercount) — it
cannot cause a false "freed a live page," because phase 1 frees nothing.

Options, cheapest first:
- **Phase 1 (measurement): accept the slight undercount, no TLB flush.** An
  approximate working set tolerates it; this keeps the sweep near-free.
- When reclamation is actually added (later phase), the page being *considered
  for eviction* must get an `invlpg` (single-page TLB invalidation) at the point
  of decision, not for every page every sweep. A full CR3 reload per sweep is
  too expensive and is rejected.

This mirrors the original: `lrusweep` just test-resets the bit and moves on; it
does not flush anything per entry.

## 6. Scope of the walk

Walking the entire 4 GiB VA space per sweep is wasteful. Constrain to pages that
can actually be reclaimed later:

- **Exclude** the identity-mapped kernel region below `PMM_MAX_BYTES` (256 MiB,
  `src/pmm.h:13`) and anything marked `PAE_GLOBAL` or `PAE_SEALED`
  (`src/paging.h:126,156`). Sealed pages are immutable by contract; global and
  identity-map kernel pages are never reclamation candidates.
- **Include** user process mappings (ring-3, `PAE_USER`) — the natural first
  candidates for a working-set estimate.

A later phase can maintain an explicit list of candidate frames (the modern
equivalent of Weise's LRU chain) so the sweep touches only tracked pages instead
of range-scanning. Phase 1 can start with a bounded range scan to prove the
mechanism.

## 7. Proposed surface (names follow existing conventions)

New module `src/reclaim.c` / `src/reclaim.h` (snake_case, module prefix
`reclaim_`, 4-space indent, K&R braces — matching the tree):

```
/* reclaim.h */
void     reclaim_sweep(void);              /* one measurement pass */
uint32_t reclaim_working_set_pages(void);  /* last interval's accessed count */
uint32_t reclaim_pages_scanned(void);
void     reclaim_set_interval(uint32_t ticks);  /* honors the 1991 TODO */
```

Hook (in `timer_softirq_run`, `src/interrupts.c`):
```
if (reclaim_sweep_interval && (now_ticks % reclaim_sweep_interval == 0))
    reclaim_sweep();
```

Diagnostics via `kdbg()` (runtime-gated by `kdbg_enabled`, `src/kprintf.h:188`),
never `kprintf` — this is trace-level, not a security verdict. A shell command
(e.g. `ws` / `reclaim`) can print `reclaim_working_set_pages()` on demand.

## 8. Why this is safe to land incrementally

- Phase 1 only reads+clears a bit and increments counters. Worst case bug is a
  wrong statistic or a missed access (undercount), never a freed live page or a
  fault.
- No new ISR-context work (runs in `ktimerd`).
- No change to `pmm_alloc`/`pmm_free`/`pae_map_page`; purely additive.
- Fits an existing periodic-hook site and an existing debug-logging idiom.

## 9. Deferred to later proposals (explicitly NOT in phase 1)

- Actual eviction / clock (second-chance) replacement using the per-page age.
- A swap backend (would need a block device target; `src/ide.c` + `disk.img`).
- A reclaimable kernel page cache for FAT32/IDE data (the true analogue of
  Win3.1 *discardable* segments: drop clean cached pages under pressure, reload
  from disk). This is the highest-value follow-on and the closest match to what
  the 1992 allocator actually did.
- `PAE_DIRTY` sweeping for write-back decisions (needed only once swap/cache
  exists).

## 10. Test / verification plan (per project testing conventions)

- Fail-first: a `verify/` harness that spawns a user task touching a known set of
  pages in a loop, then asserts `reclaim_working_set_pages()` is within an
  expected band after N sweeps; and that an idle task's pages decay to zero
  accessed after one interval. Show it failing before the sweep exists.
- Mutation check: stub `reclaim_sweep()` to a no-op and confirm the harness fails.
- Invariant (debug-only, `kdbg`/runtime-gated, mirroring `check_lru_list` in
  `3GLRU.ASM:539`): `pages_accessed <= pages_scanned` every interval.
- Regression: run the memory/paging `verify/` harnesses after the hook is added,
  since `timer_softirq_run` is on the live preemption path.

## 10a. Phase-1 draft — files written, wiring NOT applied

Drafted (files only; nothing compiled or run; reviewer gate honored):

- `src/reclaim.h` — public surface (`reclaim_init/sweep/working_set_pages/
  pages_scanned/sweeps_completed/set_interval/get_interval`), plus
  `reclaim_selftest()` under `#ifdef TINYOS_FAULT_INJECT`.
- `src/reclaim.c` — measurement sweep + candidate test + the selftest. Uses
  real symbols: `pae_get_pte`, `PAE_ACCESSED/PAE_USER/PAE_GLOBAL/PAE_SEALED`,
  `PMM_MAX_BYTES`, `PMM_PAGE_SIZE`, `pae_map_page/unmap_page`, `pmm_alloc/free`,
  `kprintf`/`kdbg`/`kdbg_enabled`. Bounded per-sweep work with a resumable
  cursor so a bottom-half pass is never pathologically long.
- `verify/verify-reclaim.sh` — modeled on `verify-guard-sync.sh`:
  precondition greps, `make EXTRA_CFLAGS=-DTINYOS_FAULT_INJECT`, headless QEMU,
  `tools/qemu_typist.py` driving `reclaimtest`, greps `[RECLAIM] VERDICT:`,
  emits `RESULT:`, `make clean` on exit.

The following three wiring edits are left for the reviewer to approve BEFORE
any build. They are NOT applied:

1. `Makefile` SRC list — add after `  src/paging.c \` (~line 64):
   ```
     src/reclaim.c \
   ```
   (`reclaim.o` is produced automatically by `$(SRC:.c=.o)`; do not edit OBJ.)

2. `src/kernel.c` boot init — alongside the other `*_init()` calls (near the
   `supervisor_init()` site, ~line 1240), add:
   ```c
   reclaim_init();
   ```
   and `#include "reclaim.h"` with the other subsystem includes. (The periodic
   hook in `timer_softirq_run` is deliberately deferred — see item 4.)

3. `src/shell.c` — inside the existing `#ifdef TINYOS_FAULT_INJECT` block
   (shell.c:950-1084), add a hidden command mirroring `guardsync`:
   ```c
   else if (strcmp(argv[0], "reclaimtest") == 0) { reclaim_selftest(); }  /* verify-reclaim.sh only. Not in the command table. */
   ```
   and `#include "reclaim.h"` within that file's fault-inject include group
   (shell.c:15-18).

4. **Periodic hook — intentionally NOT wired in phase 1.** The call into
   `timer_softirq_run` (`src/interrupts.c:111-123`), guarded by
   `reclaim_get_interval()`, is withheld until the selftest passes review and
   the measurement mechanism is trusted. Proposed form, for a later change:
   ```c
   { uint32_t iv = reclaim_get_interval();
     if (iv && (now_ticks % iv == 0)) reclaim_sweep(); }
   ```

## 10b. Verification mechanism (matches project convention)

Per `verify/CLAUDE.md`: a harness never run end-to-end proves nothing, and new
harnesses must be run against the UNFIXED tree first. Concretely:

- Fail-first is structural here: before the `reclaimtest` shell case and the
  Makefile line exist, `verify-reclaim.sh` exits INCONCLUSIVE at its
  precondition greps — it cannot false-PASS.
- Mutation check: stub `reclaim_sweep()` to a no-op (never clearing
  `PAE_ACCESSED`); assertion "hand-set accessed counted and cleared" must flip
  to FAIL, and the harness to `RESULT: FAIL`.
- Debug-only invariant mirrors `check_lru_list` (3GLRU.ASM:539): the selftest's
  final arm asserts `working_set <= scanned`.
- Regression: because wiring touches `timer_softirq_run` (live preemption
  bottom-half) only in the deferred item 4, phase-1 landing of items 1-3 cannot
  perturb scheduling; run the memory/paging `verify/` harnesses after item 4.

## 11. Open questions for review

1. Interval default and whether to gate it off entirely by default (interval 0)
   until the eviction phase exists.
2. Range-scan vs. maintain a candidate-frame list from the start.
3. Whether a per-page age side-array is worth its memory in phase 1 or should
   wait for the eviction phase.
4. Confirm sealed/global exclusion is sufficient, or whether per-process opt-in
   is wanted.
