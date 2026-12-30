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

static __attribute__((unused)) uint16_t kt_id_slot(ktimer_id_t id) { return (uint16_t)((id & 0xFFFFu) - 1u); }
static __attribute__((unused)) uint16_t kt_id_gen (ktimer_id_t id) { return (uint16_t)(id >> 16); }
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

void ktimer_cancel(ktimer_id_t id) {
    (void)id;                              /* implemented in Task 5 */
}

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

#ifdef TINYOS_FAULT_INJECT
static volatile int kt_fire_count;
static volatile int kt_fire_tag[8];
static volatile int kt_fire_idx;
static void kt_cb(void *arg) {
    int t = (int)(intptr_t)arg;
    if (kt_fire_idx < 8) { kt_fire_tag[kt_fire_idx++] = t; }
    kt_fire_count++;
}

/* Emits one tagged serial line and folds the result into the verdict. */
static void kt_test_line(const char *name, int ok) {
    kprintf("[KTIMER] %s: %s\n", name, ok ? "PASS" : "FAIL");
}

/* Count free slots by walking the free-list (used by leak/exhaustion tests). */
static __attribute__((unused)) int kt_free_count(void) {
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

    kprintf("[KTIMER] VERDICT: %s\n", all_ok ? "PASS" : "FAIL");
}
#endif /* TINYOS_FAULT_INJECT */
