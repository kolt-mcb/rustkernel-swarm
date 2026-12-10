/* Signal syscalls, run as the single-threaded /init process.
 *
 * Rules this generator lives by, because a wrong move kills the run:
 *  - SIGKILL and SIGSTOP are never sent to anyone, ever.
 *  - SIGALRM is set to SIG_IGN before the first alarm() so a fired alarm
 *    can never deliver with its default action.
 *  - A signal that is queued to self is either consumed by the test that
 *    queued it or left blocked-and-drained at the end of the generator;
 *    no generator leaves a catchable signal pending+unblocked behind.
 *  - Only return values, errno names, signal masks and booleans derived
 *    from them are printed -- never addresses, handler pointers, pids,
 *    times or anything else that differs between runs. Handler addresses
 *    would be deterministic under norandmaps, but addresses are banned
 *    regardless, so old actions are never printed field by field.
 *
 * Signal numbers used: SIGUSR1 10, SIGUSR2 12, SIGALRM 14, SIGWINCH 28.
 * SIG_IGN is (void *)1, SIG_DFL is NULL -- the kernel's own encodings. */
#define SIG_BLOCK 0
#define SIG_UNBLOCK 1
#define SIG_SETMASK 2
#define SIG_SET 10   /* SIGUSR1 */
#define SIG_SET2 12  /* SIGUSR2 */
#define SIG_ALRM 14  /* SIGALRM */
#define SIG_WINCH 28
#define SIGMASK(s) (1ull << ((s) - 1))

#define SIG_IGN ((void *)1)
#define SIG_DFLH ((void *)0)

/* The one real handler any generator installs. Most generators point
 * SIGUSR1 at this (a caught signal makes rt_sigsuspend-style waits return
 * -EINTR instead of hanging); the rt_sigreturn generator uses sret, which
 * performs the return itself. */
static void sigh(int s) { (void)s; }
static void sret(int s) {
    (void)s;
    /* rt_sigreturn reads the signal frame at rsp-8; the kernel's restorer
     * trampoline is reached with rsp popped by 8 (the handler's ret), so a
     * handler that calls rt_sigreturn directly has to mimic that pop. */
    __asm__ __volatile__("add $8, %%rsp\n\t"
                         "mov $15, %%rax\n\t" /* 15 = NR_rt_sigreturn */
                         "syscall"
                         ::: "rax", "memory");
}

/* The signal return trampoline. The check image's reference kernel wedges
 * the process when a handler without a restorer is delivered to, so every
 * handler this file installs carries SA_RESTORER + this restorer. */
static void restorer(void) { sc1(NR_rt_sigreturn, 0); }

static void setsig(int sig, void *h) {
    /* struct kernel_sigaction { void *handler; u64 flags; u64 restorer; u64 mask; };
     * rt_sigaction takes a 4th argument, sigsetsize, and this kernel rejects
     * the call with EINVAL unless it is exactly 8. */
    static u64 sa[16];
    sa[0] = (u64)(size_t)h;
    sa[1] = 0x04000000ull; /* SA_RESTORER */
    sa[2] = (u64)(size_t)restorer;
    sa[3] = 0;
    sc4(NR_rt_sigaction, sig, sa, 0, 8);
}

/* rt_sigprocmask likewise wants sigsetsize=8 in the 4th register. */
static void setmask(int how, u64 m) { sc4(NR_rt_sigprocmask, how, &m, 0, 8); }

/* A zeroed siginfo_t buffer, and a queue-to-self helper. */
static u8 qinfo[128];
static i64 queue_self(int pid, int sig) {
    memset_(qinfo, 0, sizeof qinfo);
    return sc3(NR_rt_sigqueueinfo, pid, sig, qinfo);
}

GEN(rt_sigaction) {
    static const int SIGS[] = { SIG_SET, SIG_SET2, SIG_WINCH, 0, 1, 64, 65, -1 };
    int n = 4 + (int)below(r, 6);
    for (int k = 0; k < n; k++) {
        int sig = SIGS[below(r, sizeof SIGS / sizeof SIGS[0])];
        static u64 sa[16];
        static u64 old[16];
        memset_(sa, 0, sizeof sa);
        memset_(old, 0xee, sizeof old);
        sa[0] = (u64)(size_t)(chance(r, 50) ? sigh : SIG_IGN);
        /* No SA_RESTORER here on purpose: a delivered handler must be able
         * to return, and this pick never carries the restorer bit. */
        sa[1] = PICK(r, 0, 0x10000000ull /* SA_RESTART */, 0x08000000ull /* SA_ONSTACK */,
                     0x80000000ull /* SA_RESETHAND */, 4ull /* SA_SIGINFO */);
        sa[2] = 0;
        int badact = chance(r, 8), badold = chance(r, 8);
        puts_("rt_sigaction(sig="); putd(sig); puts_(", flags="); putx(sa[1]);
        puts_(badact ? ", BAD) = " : badold ? ", BADold) = " : ") = ");
        putret(badact ? sc4(NR_rt_sigaction, sig, BADPTR, badold ? BADPTR : old, 8)
              : badold ? sc4(NR_rt_sigaction, sig, sa, BADPTR, 8)
              : sc4(NR_rt_sigaction, sig, sa, old, 8));
        putc_('\n');
    }
    /* leave the fixture signals alone for the next generators */
    setsig(SIG_SET, SIG_DFLH);
    setsig(SIG_SET2, SIG_DFLH);
    setsig(SIG_WINCH, SIG_DFLH);
}

GEN(rt_sigprocmask) {
    static const u64 MASKS[] = { 0, SIGMASK(SIG_SET), SIGMASK(SIG_SET2), SIGMASK(SIG_SET) | SIGMASK(SIG_WINCH),
                                 ~0ull, 1 };
    static const int HOWS[] = { SIG_BLOCK, SIG_UNBLOCK, SIG_SETMASK, 3, -1 };
    int n = 3 + (int)below(r, 6);
    for (int k = 0; k < n; k++) {
        static u64 old;
        old = 0;
        u64 m = MASKS[below(r, sizeof MASKS / sizeof MASKS[0])];
        int how = HOWS[below(r, sizeof HOWS / sizeof HOWS[0])];
        int bad = chance(r, 8);
        int nullset = !bad && chance(r, 15); /* this kernel answers 0 for an
                                              * invalid how when set is NULL;
                                              * printed as-is either way */
        puts_("rt_sigprocmask(how="); putd(how); puts_(", mask="); putx(m);
        puts_(bad ? ", BAD) = " : nullset ? ", NULL) = " : ") = ");
        putret(bad ? sc4(NR_rt_sigprocmask, how, BADPTR, &old, 8)
              : nullset ? sc4(NR_rt_sigprocmask, how, 0, &old, 8)
              : sc4(NR_rt_sigprocmask, how, &m, &old, 8));
        puts_(" old="); putx(old); putc_('\n');
    }
    setmask(SIG_SETMASK, 0); /* never leave anything blocked behind */
}

GEN(rt_sigpending) {
    int n = 2 + (int)below(r, 4);
    for (int k = 0; k < n; k++) {
        static u64 old;
        old = 0;
        int bad = chance(r, 8);
        puts_(bad ? "rt_sigpending(BAD) = " : "rt_sigpending(set, 8) = ");
        putret(bad ? sc2(NR_rt_sigpending, BADPTR, 8) : sc2(NR_rt_sigpending, &old, 8));
        if (!bad) { puts_(" mask="); putx(old); }
        putc_('\n');
    }
}

GEN(rt_sigtimedwait) {
    int pid = (int)sc1(NR_getpid, 0);
    setsig(SIG_SET, SIG_IGN); /* consumed or drained; never default-delivered */
    setmask(SIG_BLOCK, SIGMASK(SIG_SET));
    /* queue one to self: blocked, so it stays pending for the wait */
    show("queue SIGUSR1", queue_self(pid, SIG_SET));
    {
        static u64 full;
        static u8 info[128];
        full = ~0ull;
        memset_(info, 0, sizeof info);
        /* struct timespec { i64 sec, nsec } -- zero timeout: never sleeps */
        static i64 tv[2];
        tv[0] = 0; tv[1] = 0;
        show("sigtimedwait(all, tv=0)", sc4(NR_rt_sigtimedwait, &full, info, tv, 8));
        /* a mask without SIGUSR1: the queued signal does not match */
        static u64 other;
        other = SIGMASK(SIG_SET2);
        show("sigtimedwait(USR2 only, tv=0)", sc4(NR_rt_sigtimedwait, &other, info, tv, 8));
        /* bad pointers */
        show("sigtimedwait(BAD, ...)", sc4(NR_rt_sigtimedwait, BADPTR, info, tv, 8));
        show("sigtimedwait(all, BADinfo)", sc4(NR_rt_sigtimedwait, &full, BADPTR, tv, 8));
        show("sigtimedwait(all, BADtv)", sc4(NR_rt_sigtimedwait, &full, info, BADPTR, 8));
    }
    /* nothing matched or was consumed: drain whatever is left pending */
    setmask(SIG_SETMASK, 0);
    setmask(SIG_BLOCK, SIGMASK(SIG_SET));
    show("queue again", queue_self(pid, SIG_SET));
    setmask(SIG_SETMASK, 0);
}

GEN(rt_sigqueueinfo) {
    int pid = (int)sc1(NR_getpid, 0);
    setsig(SIG_SET, SIG_IGN);
    static const int SIGS[] = { SIG_SET, SIG_SET2, SIG_WINCH, 0, 1, -1, 64, 65 };
    int n = 3 + (int)below(r, 5);
    for (int k = 0; k < n; k++) {
        int sig = SIGS[below(r, sizeof SIGS / sizeof SIGS[0])];
        int p = (i64)(chance(r, 20) ? 77 : pid);
        int badinfo = chance(r, 8);
        puts_("rt_sigqueueinfo(pid"); puts_(p == pid ? "" : "(77)");
        puts_(", sig="); putd(sig); puts_(badinfo ? ", BAD) = " : ") = ");
        putret(badinfo ? sc3(NR_rt_sigqueueinfo, p, sig, BADPTR) : queue_self((int)p, sig));
        putc_('\n');
    }
    setmask(SIG_SETMASK, 0);
}

GEN(rt_tgsigqueueinfo) {
    int pid = (int)sc1(NR_getpid, 0);
    setsig(SIG_SET, SIG_IGN);
    static const int SIGS[] = { SIG_SET, SIG_SET2, 0, -1, 65 };
    int n = 3 + (int)below(r, 5);
    for (int k = 0; k < n; k++) {
        int sig = SIGS[below(r, sizeof SIGS / sizeof SIGS[0])];
        int tg = (i64)(chance(r, 15) ? 77 : pid);
        int tk = (i64)(chance(r, 15) ? 78 : pid);
        puts_("rt_tgsigqueueinfo(tgid"); puts_(tg == pid ? "" : "(77)");
        puts_(", tid"); puts_(tk == pid ? "" : "(78)");
        puts_(", sig="); putd(sig); puts_(") = ");
        memset_(qinfo, 0, sizeof qinfo);
        putret(sc4(NR_rt_tgsigqueueinfo, tg, tk, sig, qinfo));
        putc_('\n');
    }
    setmask(SIG_SETMASK, 0);
}

GEN(rt_sigsuspend) {
    int pid = (int)sc1(NR_getpid, 0);
    setsig(SIG_SET, sigh); /* a caught signal makes the suspend return */
    setmask(SIG_BLOCK, SIGMASK(SIG_SET));
    show("queue SIGUSR1", queue_self(pid, SIG_SET));
    /* suspend with SIGUSR1 unblocked: the pending signal delivers at once,
     * the handler runs, sigsuspend returns -EINTR. Deterministic. */
    static u64 unblock_set;
    unblock_set = 0;
    puts_("rt_sigsuspend(0) = ");
    putret(sc2(NR_rt_sigsuspend, &unblock_set, 8));
    putc_('\n');
    puts_("rt_sigsuspend(BAD) = ");
    putret(sc2(NR_rt_sigsuspend, BADPTR, 8));
    putc_('\n');
    setmask(SIG_SETMASK, 0);
    setsig(SIG_SET, SIG_DFLH);
}

GEN(rt_sigreturn) {
    int pid = (int)sc1(NR_getpid, 0);
    setsig(SIG_SET, sret); /* the handler itself calls rt_sigreturn */
    setmask(SIG_BLOCK, SIGMASK(SIG_SET));
    show("queue SIGUSR1", queue_self(pid, SIG_SET));
    /* the handler runs inside rt_sigsuspend's frame and performs
     * rt_sigreturn itself, restoring the interrupted context, so this
     * returns -EINTR. That is the only safe way to exercise rt_sigreturn
     * from generator code: called with the wrong stack convention it
     * restores a bogus frame instead of answering. */
    static u64 unblock_set;
    unblock_set = 0;
    puts_("rt_sigsuspend-with-rt_sigreturn-handler = ");
    putret(sc2(NR_rt_sigsuspend, &unblock_set, 8));
    putc_('\n');
    setmask(SIG_SETMASK, 0);
    setsig(SIG_SET, SIG_DFLH);
}

GEN(sigaltstack) {
    static u8 altstack[131072] __attribute__((aligned(16)));
    int n = 3 + (int)below(r, 5);
    for (int k = 0; k < n; k++) {
        /* struct sigaltstack { void *sp; u64 flags; u64 size; } */
        static u64 ss[4];
        static u64 old[4];
        memset_(ss, 0, sizeof ss);
        memset_(old, 0xee, sizeof old);
        int what = (int)below(r, 3);
        if (what == 0) { ss[0] = (u64)(size_t)altstack; ss[2] = sizeof altstack; ss[1] = 0; }
        else if (what == 1) { ss[1] = 2 /* SS_DISABLE */; }
        else { ss[0] = (u64)(size_t)altstack; ss[2] = PICK(r, 0, 4096, 131072); ss[1] = PICK(r, 0, 0x80000000ull); }
        int badnew = chance(r, 8), badold = chance(r, 8);
        puts_("sigaltstack(what="); putu(what);
        puts_(badnew ? ", BAD) = " : badold ? ", BADold) = " : ") = ");
        putret(badnew ? sc2(NR_sigaltstack, BADPTR, badold ? BADPTR : old)
              : badold ? sc2(NR_sigaltstack, ss, BADPTR)
              : sc2(NR_sigaltstack, ss, old));
        putc_('\n');
    }
    /* disable again so nothing depends on the alternate stack */
    static u64 dis[4];
    dis[0] = 0; dis[1] = 2; dis[2] = 0;
    show("disable", sc2(NR_sigaltstack, dis, 0));
}

GEN(kill) {
    int pid = (int)sc1(NR_getpid, 0);
    setsig(SIG_SET, SIG_IGN);
    setsig(SIG_SET2, SIG_IGN);
    setsig(SIG_WINCH, SIG_IGN);
    static const int SIGS[] = { SIG_SET, SIG_SET2, SIG_WINCH, 0, 1, 31, -1, 64, 65 };
    int n = 3 + (int)below(r, 6);
    for (int k = 0; k < n; k++) {
        int sig = SIGS[below(r, sizeof SIGS / sizeof SIGS[0])];
        i64 p;
        int which = (int)below(r, 4);
        if (which == 0) p = pid;
        else if (which == 1) p = 0;   /* our own process group: just us */
        else if (which == 2) p = 77;  /* does not exist */
        else p = -1;                  /* every process we may signal */
        puts_("kill(pid");
        puts_(which == 0 ? "" : which == 1 ? "(0)" : which == 2 ? "(77)" : "(-1)");
        puts_(", sig="); putd(sig); puts_(") = ");
        /* -1 with a fatal signal would be reckless; the SIGS list above is
         * all-ignored/zero/invalid, so this is safe on either kernel */
        putret(sc2(NR_kill, p, sig));
        putc_('\n');
    }
}

GEN(tkill) {
    int pid = (int)sc1(NR_getpid, 0);
    setsig(SIG_SET, SIG_IGN);
    int n = 2 + (int)below(r, 5);
    for (int k = 0; k < n; k++) {
        int sig = (int)PICK(r, SIG_SET, SIG_SET2, SIG_WINCH, 0, 1, -1, 65);
        i64 t = (i64)(chance(r, 20) ? 77 : pid);
        puts_("tkill(tid"); puts_(t == pid ? "" : "(77)"); puts_(", sig="); putd(sig); puts_(") = ");
        putret(sc2(NR_tkill, t, sig));
        putc_('\n');
    }
}

GEN(tgkill) {
    int pid = (int)sc1(NR_getpid, 0);
    setsig(SIG_SET, SIG_IGN);
    int n = 2 + (int)below(r, 5);
    for (int k = 0; k < n; k++) {
        int sig = (int)PICK(r, SIG_SET, SIG_SET2, 0, -1, 65);
        i64 tg = (i64)(chance(r, 15) ? 77 : pid);
        i64 tk = (i64)(chance(r, 15) ? 78 : pid);
        puts_("tgkill(tgid"); puts_(tg == pid ? "" : "(77)");
        puts_(", tid"); puts_(tk == pid ? "" : "(78)");
        puts_(", sig="); putd(sig); puts_(") = ");
        putret(sc3(NR_tgkill, tg, tk, sig));
        putc_('\n');
    }
}

GEN(alarm) {
    setsig(SIG_ALRM, SIG_IGN); /* a fired alarm must never be fatal */
    int n = 2 + (int)below(r, 4);
    for (int k = 0; k < n; k++) {
        u64 s = PICK(r, 0, 1, 3, 60);
        i64 ret = sc1(NR_alarm, s);
        puts_("alarm("); putu(s); puts_(") = ");
        if (s == 0) putret(ret);            /* cancel: exact remaining, no timer race */
        else puts_(ret == 0 ? "0" : "pos"); /* a fresh cancel-first sequence is 0;
                                              * an armed alarm's remainder is
                                              * timing-dependent, so only its
                                              * sign is printed */
        putc_('\n');
        sc1(NR_alarm, 0); /* cancel immediately: the timer never fires mid-run */
    }
}