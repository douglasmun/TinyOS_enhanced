#ifndef KTIMER_H
#define KTIMER_H

#include <stdint.h>

/* One-shot kernel timer. Callbacks fire in ktimerd task context (not IRQ).
 * Periodic behaviour = a callback re-arming itself. See doc/KTIMER_DESIGN.md. */

typedef void (*ktimer_fn_t)(void *arg);
typedef uint32_t ktimer_id_t;            /* 0 = invalid / none */

/* A reservation handle for a dedicated periodic-timer slot. 0 = none.
 * Unlike ktimer_id_t, a reservation survives the timer firing: its
 * generation bumps only on ktimer_release, never on fire. */
typedef uint32_t ktimer_reservation_t;

/* Clear the pool and list. Call once at boot, before any ktimer_add. */
void ktimer_init(void);

/* Register a one-shot timer. Returns a nonzero handle, or 0 if the pool is
 * full. ms < 10 is clamped to one 10ms tick. */
ktimer_id_t ktimer_add(uint32_t ms, ktimer_fn_t fn, void *arg);

/* Cancel a pending timer. id 0, a stale id (already fired), or an
 * out-of-range id is a safe no-op. */
void ktimer_cancel(ktimer_id_t id);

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

/* Advance all timers by elapsed_ticks and fire any that are due. Called from
 * timer_softirq_run() in task context. */
void ktimer_service(uint32_t elapsed_ticks);

#ifdef TINYOS_FAULT_INJECT
/* Runs the ktimer selftest, emitting [KTIMER] <name>: PASS|FAIL serial lines
 * and a final [KTIMER] VERDICT: PASS|FAIL. Driven by verify-ktimer.sh. */
void ktimer_selftest(void);
#endif

#endif /* KTIMER_H */
