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

#ifdef TINYOS_FAULT_INJECT
/* Emits one tagged serial line and folds the result into the verdict. */
static __attribute__((unused)) void kt_test_line(const char *name, int ok) {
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
static __attribute__((unused)) int kt_chain_count(void) {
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
