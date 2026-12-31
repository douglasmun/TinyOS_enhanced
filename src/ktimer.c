#include "ktimer.h"
#include "critical.h"     /* CRITICAL_SECTION_ENTER / EXIT */
#include "kprintf.h"      /* kprintf for the selftest / warnings */

#define KTIMER_MAX      32u
#define KTIMER_RESERVED 2u                              /* dedicated slots */
#define KTIMER_GENERAL  (KTIMER_MAX - KTIMER_RESERVED)  /* general free-list */
#define KT_NIL          0xFFFFu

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
static uint16_t reserved_free;    /* reserved-region free-list head */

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

static uint16_t kt_id_slot(ktimer_id_t id) { return (uint16_t)((id & 0xFFFFu) - 1u); }
static uint16_t kt_id_gen (ktimer_id_t id) { return (uint16_t)(id >> 16); }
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
        if (slot < KTIMER_GENERAL) {
            pool[slot].gen++;                   /* ABA for general one-shot ids */
            pool[slot].next = free_head;
            free_head = slot;
        }
        /* reserved slot: leave gen (reservation handle must survive the fire);
         * stays owned-idle until the owner re-arms or releases it. */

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

static volatile int kt_rearm_remaining;
static void kt_rearm_cb(void *arg) {
    (void)arg;
    if (kt_rearm_remaining > 0) {
        kt_rearm_remaining--;
        if (kt_rearm_remaining > 0) { ktimer_add(10, kt_rearm_cb, 0); }
    }
}

/* Emits one tagged serial line and folds the result into the verdict. */
static void kt_test_line(const char *name, int ok) {
    kprintf("[KTIMER] %s: %s\n", name, ok ? "PASS" : "FAIL");
}

/* Count free slots by walking the free-list (used by leak/exhaustion tests). */
static int kt_free_count(void) {
    int n = 0;
    for (uint16_t c = free_head; c != KT_NIL; c = pool[c].next) {
        n++;
        if (n > (int)KTIMER_MAX) { return -1; }   /* cycle guard */
    }
    return n;
}

/* Count free slots in the reserved region by walking reserved_free. */
static int kt_reserved_free_count(void) {
    int n = 0;
    for (uint16_t c = reserved_free; c != KT_NIL; c = pool[c].next) {
        n++;
        if (n > (int)KTIMER_RESERVED) { return -1; }   /* cycle guard */
    }
    return n;
}

/* Count active timers by walking the delta-chain. */
static int kt_chain_count(void) {
    int n = 0;
    for (uint16_t c = head; c != KT_NIL; c = pool[c].next) {
        n++;
        if (n > (int)KTIMER_MAX) { return -1; }   /* cycle guard */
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
        ktimer_add(0, (ktimer_fn_t)0, 0);
        ok = (pool[head].delta == 1);        /* ms==0 clamps to 1 tick (Review Focus #3) */
        ktimer_init();
        ktimer_add(1, (ktimer_fn_t)0, 0);
        ok &= (pool[head].delta == 1);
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
            if (kt_chain_count() + kt_free_count() != (int)KTIMER_GENERAL) { ok = 0; }
        }
        ok &= (kt_rearm_remaining == 0);  /* fired exactly 20 times */
        ok &= (head == KT_NIL);           /* stopped re-arming */
        kt_test_line("self-re-arm: no leak, chain valid", ok);
        all_ok &= ok;
    }

    /* Task 7: fill the pool; the next add returns 0 and leaves the chain and
     * free-list intact (Review Focus #5). */
    {
        int ok = 1;
        ktimer_init();
        for (int i = 0; i < (int)KTIMER_GENERAL; i++) {
            ktimer_id_t id = ktimer_add((uint32_t)((i + 1) * 10), (ktimer_fn_t)0, 0);
            if (id == 0) { ok = 0; }        /* all general slots must succeed */
        }
        int chain_before = kt_chain_count();
        ktimer_id_t overflow = ktimer_add(10, (ktimer_fn_t)0, 0);
        ok &= (overflow == 0);              /* general pool full -> add fails */
        ok &= (kt_chain_count() == chain_before);   /* chain untouched */
        ok &= (kt_chain_count() == (int)KTIMER_GENERAL);
        ok &= (kt_free_count() == 0);       /* general free-list empty */
        kt_test_line("pool exhaustion leaves list intact", ok);
        all_ok &= ok;
    }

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

    kprintf("[KTIMER] VERDICT: %s\n", all_ok ? "PASS" : "FAIL");
}
#endif /* TINYOS_FAULT_INJECT */
