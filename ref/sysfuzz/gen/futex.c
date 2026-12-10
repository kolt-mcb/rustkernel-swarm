/* Futexes and thread-local storage (task 624). The VM is single-threaded and
 * runs as init with no fork, so no call can ever block on a futex: every
 * WAIT-style call uses a deliberately mismatched expected value (or an
 * already-expired timeout) so the kernel answers immediately. Only return
 * values, errno names and small fixed counts are printed — never addresses,
 * times or anything that differs between runs. */

#define FUTEX_WAIT 0
#define FUTEX_WAKE 1
#define FUTEX_FD 2
#define FUTEX_REQUEUE 3
#define FUTEX_CMP_REQUEUE 4
#define FUTEX_LOCK_PI 6
#define FUTEX_UNLOCK_PI 7
#define FUTEX_TRYLOCK_PI 8
#define FUTEX_WAIT_BITSET 9
#define FUTEX_WAKE_BITSET 10
#define FUTEX_PRIVATE_FLAG 128
#define FUTEX_CLOCK_REALTIME 256
#define FUTEX2_SIZE_U32 2
#define FUTEX_WAITV_FD 1
#define FUTEX_BITSET_MATCH_ANY 0xffffffffu

struct futex_waitv_ { u64 val; u64 uaddr; u32 flags; u32 res; };
struct kts_ { i64 s; i64 ns; };
/* Year 2100, always in the future on any run. */
static const struct kts_ FUT_TO = {4102444800, 0};

GEN(futex) {
    u32 w = 0x1234, w2 = 0, w3 = 0;
    show("futex(WAIT, mismatch)", sc6(NR_futex, (i64)&w, FUTEX_WAIT, (i64)(w + 1), 0, 0, 0));
    show("futex(WAIT, badptr)", sc6(NR_futex, (i64)BADPTR, FUTEX_WAIT, 0, 0, 0, 0));
    show("futex(WAIT_BITSET, mismatch)", sc6(NR_futex, (i64)&w, FUTEX_WAIT_BITSET, (i64)(w + 1), 0, FUTEX_BITSET_MATCH_ANY, 0));
    show("futex(WAIT_BITSET, mismatch, narrow)", sc6(NR_futex, (i64)&w, FUTEX_WAIT_BITSET, (i64)(w + 1), 0, 2, 0));
    show("futex(WAIT|REALTIME, mismatch)", sc6(NR_futex, (i64)&w, FUTEX_WAIT | FUTEX_CLOCK_REALTIME | FUTEX_PRIVATE_FLAG, (i64)(w + 1), 0, 0, 0));
    show("futex(WAKE, 0)", sc6(NR_futex, (i64)&w, FUTEX_WAKE, 0, 0, 0, 0));
    show("futex(WAKE, 1)", sc6(NR_futex, (i64)&w, FUTEX_WAKE, 1, 0, 0, 0));
    show("futex(WAKE, badptr)", sc6(NR_futex, (i64)BADPTR, FUTEX_WAKE, 1, 0, 0, 0));
    show("futex(WAKE_BITSET, 0)", sc6(NR_futex, (i64)&w, FUTEX_WAKE_BITSET, 0, 0, FUTEX_BITSET_MATCH_ANY, 0));
    /* w3 is 0 with no waiters: requeue of nobody */
    show("futex(REQUEUE 0->&w3)", sc6(NR_futex, (i64)&w3, FUTEX_REQUEUE, 0, 0, (i64)&w, 0));
    show("futex(CMP_REQUEUE match, 1)", sc6(NR_futex, (i64)&w3, FUTEX_CMP_REQUEUE, 0, 0, (i64)&w, 1));
    show("futex(CMP_REQUEUE mismatch)", sc6(NR_futex, (i64)&w3, FUTEX_CMP_REQUEUE, w, 0, (i64)&w, 1));
    /* PI futexes: w2 == 0 is an unlocked PI futex */
    show("futex(LOCK_PI, &w2=0)", sc6(NR_futex, (i64)&w2, FUTEX_LOCK_PI, 0, 0, 0, 0));
    show("futex(TRYLOCK_PI, locked)", sc6(NR_futex, (i64)&w2, FUTEX_TRYLOCK_PI, 0, 0, 0, 0));
    show("futex(UNLOCK_PI, &w2)", sc6(NR_futex, (i64)&w2, FUTEX_UNLOCK_PI, 0, 0, 0, 0));
    show("futex(LOCK_PI, &w=0x1234)", sc6(NR_futex, (i64)&w, FUTEX_LOCK_PI, 0, 0, 0, 0));
    show("futex(UNLOCK_PI, &w)", sc6(NR_futex, (i64)&w, FUTEX_UNLOCK_PI, 0, 0, 0, 0));
    show("futex(FD)", sc6(NR_futex, (i64)&w, FUTEX_FD, 0, 0, 0, 0));
    show("futex(op 99)", sc6(NR_futex, (i64)&w, 99, 0, 0, 0, 0));
    show("futex(op 16)", sc6(NR_futex, (i64)&w, 16, w, (i64)(w + 1), (i64)&w, 0));
}

GEN(futex_waitv) {
    u32 w = 0x1234;
    struct futex_waitv_ a = {w + 1, (u64)&w, FUTEX2_SIZE_U32, 0};
    show("waitv(mismatch, no timeout)", sc5(NR_futex_waitv, (i64)&a, 1, 0, 0, 0));
    struct kts_ expired = {0, 0};
    show("waitv(mismatch, expired)", sc5(NR_futex_waitv, (i64)&a, 1, 0, (i64)&expired, 0));
    show("waitv(mismatch, future)", sc5(NR_futex_waitv, (i64)&a, 1, 0, (i64)&FUT_TO, 0));
    struct futex_waitv_ b[2] = {{w + 1, (u64)&w, FUTEX2_SIZE_U32, 0}, {w + 2, (u64)&w, FUTEX2_SIZE_U32, 0}};
    show("waitv(2 mismatch, expired)", sc5(NR_futex_waitv, (i64)b, 2, 0, (i64)&expired, 0));
    show("waitv(badptr)", sc5(NR_futex_waitv, (i64)BADPTR, 1, 0, (i64)&expired, 0));
    show("waitv(cnt 0)", sc5(NR_futex_waitv, (i64)&a, 0, 0, (i64)&expired, 0));
    show("waitv(cnt 129)", sc5(NR_futex_waitv, (i64)&a, 129, 0, (i64)&expired, 0));
    show("waitv(bad syscall flags)", sc5(NR_futex_waitv, (i64)&a, 1, 0xff, (i64)&expired, 0));
    struct futex_waitv_ c = {w + 1, (u64)&w, FUTEX_WAITV_FD, 0};
    show("waitv(WAITV_FD, no fd)", sc5(NR_futex_waitv, (i64)&c, 1, 0, (i64)&expired, 0));
    struct futex_waitv_ d = {w + 1, (u64)&w, 0, 0};
    show("waitv(waiter size U8)", sc5(NR_futex_waitv, (i64)&d, 1, 0, (i64)&expired, 0));
    struct futex_waitv_ e = {w + 1, (u64)&w, FUTEX2_SIZE_U32, 1};
    show("waitv(reserved != 0)", sc5(NR_futex_waitv, (i64)&e, 1, 0, (i64)&expired, 0));
    show("waitv(future, 1 waiter)", sc5(NR_futex_waitv, (i64)&a, 1, 0, (i64)&FUT_TO, 0));
}

/* The three new futex syscalls (futex_wait/wake/requeue) take FUTEX2-style
 * arguments. In this single-threaded VM no waiter can ever exist, so only the
 * deterministic argument-validation paths are reachable; each shape below is
 * printed as the kernel answers it. */

GEN(futex_wake) {
    u32 w = 0x1234;
    show("futex_wake(&w, 0, 0)", sc4(NR_futex_wake, (i64)&w, 0, 0, 0));
    show("futex_wake(&w, 1, 0)", sc4(NR_futex_wake, (i64)&w, 1, 0, 0));
    show("futex_wake(&w, SIZE_U32, 0)", sc4(NR_futex_wake, (i64)&w, FUTEX2_SIZE_U32, 0, 0));
    show("futex_wake(&w, PRIVATE|SIZE_U32, 0)", sc4(NR_futex_wake, (i64)&w, FUTEX_PRIVATE_FLAG | FUTEX2_SIZE_U32, 0, 0));
    show("futex_wake(&w, 0, 1)", sc4(NR_futex_wake, (i64)&w, 0, 1, 0));
    show("futex_wake(&w, SIZE_U32, 1)", sc4(NR_futex_wake, (i64)&w, FUTEX2_SIZE_U32, 1, 0));
    show("futex_wake(badptr, 0, 0)", sc4(NR_futex_wake, (i64)BADPTR, 0, 0, 0));
    show("futex_wake(&w, SIZE_U64, 0)", sc4(NR_futex_wake, (i64)&w, 3, 0, 0));
}

GEN(futex_wait) {
    u32 w = 0x1234;
    show("futex_wait(mismatch, fut, 0)", sc5(NR_futex_wait, (i64)&w, (i64)(w + 1), 0, (i64)&FUT_TO, 0));
    show("futex_wait(mismatch, fut, SIZE_U32)", sc5(NR_futex_wait, (i64)&w, (i64)(w + 1), FUTEX2_SIZE_U32, (i64)&FUT_TO, 0));
    show("futex_wait(mismatch, fut, PRIVATE|SIZE_U32)", sc5(NR_futex_wait, (i64)&w, (i64)(w + 1), FUTEX_PRIVATE_FLAG | FUTEX2_SIZE_U32, (i64)&FUT_TO, 0));
    show("futex_wait(mismatch, no timeout, SIZE_U32)", sc5(NR_futex_wait, (i64)&w, (i64)(w + 1), FUTEX2_SIZE_U32, 0, 0));
    show("futex_wait(mismatch, badptr)", sc5(NR_futex_wait, (i64)BADPTR, (i64)(w + 1), FUTEX2_SIZE_U32, (i64)&FUT_TO, 0));
    show("futex_wait(mismatch, bad timeout ptr)", sc5(NR_futex_wait, (i64)&w, (i64)(w + 1), FUTEX2_SIZE_U32, (i64)BADPTR, 0));
    show("futex_wait(mismatch, bad flags)", sc5(NR_futex_wait, (i64)&w, (i64)(w + 1), 0xff, (i64)&FUT_TO, 0));
}

GEN(futex_requeue) {
    u32 w = 0x1234, w2 = 0;
    show("futex_requeue(&w2, 0, &w, 0, 0, 0)", sc6(NR_futex_requeue, (i64)&w2, 0, (i64)&w, 0, 0, 0));
    show("futex_requeue(&w2, 0, &w, 0, 0, SIZE_U32)", sc6(NR_futex_requeue, (i64)&w2, 0, (i64)&w, 0, 0, FUTEX2_SIZE_U32));
    show("futex_requeue(&w2, 0, &w, 0, 0, PRIVATE|SIZE_U32)", sc6(NR_futex_requeue, (i64)&w2, 0, (i64)&w, 0, 0, FUTEX_PRIVATE_FLAG | FUTEX2_SIZE_U32));
    show("futex_requeue(&w, mismatch, &w, 0, 0, SIZE_U32)", sc6(NR_futex_requeue, (i64)&w, (i64)(w + 1), (i64)&w, 0, 0, FUTEX2_SIZE_U32));
    show("futex_requeue(badptr, 0, &w, 0, 0, 0)", sc6(NR_futex_requeue, (i64)BADPTR, 0, (i64)&w, 0, 0, 0));
    show("futex_requeue(&w2, 0, badptr, 0, 0, 0)", sc6(NR_futex_requeue, (i64)&w2, 0, (i64)BADPTR, 0, 0, 0));
}

GEN(set_thread_area) {
    struct { u32 entry_number; u64 base_addr; u32 limit; u32 pad[8]; } ta;
    memset_(&ta, 0, sizeof ta);
    show("set_thread_area(zeroed)", sc1(NR_set_thread_area, (i64)&ta));
    ta.entry_number = 0xffffffffu;
    show("set_thread_area(entry -1)", sc1(NR_set_thread_area, (i64)&ta));
    show("set_thread_area(badptr)", sc1(NR_set_thread_area, (i64)BADPTR));
}

GEN(get_thread_area) {
    struct { u32 entry_number; u64 base_addr; u32 limit; u32 pad[8]; } ta;
    memset_(&ta, 0, sizeof ta);
    i64 ret = sc1(NR_get_thread_area, (i64)&ta);
    puts_("get_thread_area = "); putret(ret);
    if (ret == 0) { puts_(" entry="); putu(ta.entry_number); }
    putc_('\n');
    show("get_thread_area(badptr)", sc1(NR_get_thread_area, (i64)BADPTR));
    show("set_thread_area(zeroed) then get", sc1(NR_set_thread_area, (i64)&ta));
    ret = sc1(NR_get_thread_area, (i64)&ta);
    puts_("get_thread_area again = "); putret(ret);
    if (ret == 0) { puts_(" entry="); putu(ta.entry_number); }
    putc_('\n');
}

GEN(modify_ldt) {
    unsigned char buf[64];
    memset_(buf, 0, sizeof buf);
    show("modify_ldt(read, badptr, 16)", sc3(NR_modify_ldt, 0, (i64)BADPTR, 16));
    show("modify_ldt(read, buf, 0)", sc3(NR_modify_ldt, 0, (i64)buf, 0));
    show("modify_ldt(read entry, buf, 64)", sc3(NR_modify_ldt, 2, (i64)buf, 64));
    show("modify_ldt(read entry, buf, 17)", sc3(NR_modify_ldt, 2, (i64)buf, 17));
    show("modify_ldt(write zeroed, 16)", sc3(NR_modify_ldt, 1, (i64)buf, 16));
    show("modify_ldt(write zeroed, 0)", sc3(NR_modify_ldt, 1, (i64)buf, 0));
    show("modify_ldt(op 99)", sc3(NR_modify_ldt, 99, (i64)buf, 16));
    show("modify_ldt(read, badptr, 0)", sc3(NR_modify_ldt, 0, (i64)BADPTR, 0));
}

struct rseq_arg_ { u64 rseq; u32 len; i32 flags; u32 sig; };

GEN(rseq) {
    static char area[256];
    memset_(area, 0, sizeof area);
    struct rseq_arg_ reg = {(u64)area, 128, 0, 0};
    show("rseq(register, len 128)", sc3(NR_rseq, (i64)&reg, 128, 0));
    show("rseq(register again)", sc3(NR_rseq, (i64)&reg, 128, 0));
    struct rseq_arg_ un = {(u64)area, 128, 1, 0};
    show("rseq(unregister)", sc3(NR_rseq, (i64)&un, 128, 0));
    show("rseq(unregister again)", sc3(NR_rseq, (i64)&un, 128, 0));
    struct rseq_arg_ s64 = {(u64)area, 64, 0, 0};
    show("rseq(register, len 64)", sc3(NR_rseq, (i64)&s64, 64, 0));
    struct rseq_arg_ s32 = {(u64)area, 32, 0, 0};
    show("rseq(register, len 32)", sc3(NR_rseq, (i64)&s32, 32, 0));
    struct rseq_arg_ s0 = {(u64)area, 0, 0, 0};
    show("rseq(register, len 0)", sc3(NR_rseq, (i64)&s0, 0, 0));
    show("rseq(badptr)", sc3(NR_rseq, (i64)BADPTR, 64, 0));
    show("rseq(bad flags)", sc3(NR_rseq, (i64)&reg, 64, 0xff));
    /* leave whatever got registered unregistered again if possible */
    show("rseq(unregister, len 64)", sc3(NR_rseq, (i64)&s64, 64, 0));
}

GEN(membarrier) {
    i64 ret = sc2(NR_membarrier, 0, 0);
    puts_("membarrier(QUERY) = "); putret(ret); putc_('\n');
    show("membarrier(QUERY, bad flags)", sc2(NR_membarrier, 0, 0xff));
    show("membarrier(GLOBAL)", sc2(NR_membarrier, 1, 0));
    show("membarrier(GLOBAL, bad flags)", sc2(NR_membarrier, 1, 0xff));
    show("membarrier(PRIVATE_EXPEDITED)", sc2(NR_membarrier, 2, 0));
    show("membarrier(GLOBAL_EXPEDITED)", sc2(NR_membarrier, 5, 0));
    show("membarrier(REGISTER)", sc2(NR_membarrier, 4, 0));
    show("membarrier(cmd 99)", sc2(NR_membarrier, 99, 0));
}

GEN(restart_syscall) {
    show("restart_syscall", sc0(NR_restart_syscall));
    show("restart_syscall again", sc0(NR_restart_syscall));
}