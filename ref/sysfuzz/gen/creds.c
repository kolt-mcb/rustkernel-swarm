/* Credentials, sessions and limits (task 626). The VM runs as a single root
 * process (init) with no fork. Generators never change the process's real
 * credentials: every "valid" call uses the process's own current id (a no-op
 * for root) or invalid arguments, and anything that does mutate state
 * (supplementary groups, process group, session) is either harmless or
 * restored. Process ids and session ids are printed as booleans against
 * getpid(), never as numbers. rusage contents contain times and counters that
 * differ between runs, so only the return value is printed there. */

#define RUSAGE_SELF 0
#define RUSAGE_CHILDREN 1
#define RUSAGE_THREAD 2

#define RLIMIT_CPU 0
#define RLIMIT_FSIZE 1
#define RLIMIT_DATA 2
#define RLIMIT_STACK 3
#define RLIMIT_CORE 4
#define RLIMIT_NOFILE 7

struct rlimit_ { u64 cur; u64 max; };

static i64 me_(void) { return sc1(NR_getpid, 0); }

GEN(setuid) {
    show("setuid(0)", sc1(NR_setuid, 0));
    show("  getuid", sc1(NR_getuid, 0));
    show("setuid(-1)", sc1(NR_setuid, (i64)(u64)-1));
    show("  getuid", sc1(NR_getuid, 0));
}

GEN(setgid) {
    show("setgid(0)", sc1(NR_setgid, 0));
    show("  getgid", sc1(NR_getgid, 0));
    show("setgid(-1)", sc1(NR_setgid, (i64)(u64)-1));
    show("  getgid", sc1(NR_getgid, 0));
}

GEN(setreuid) {
    show("setreuid(-1,-1)", sc2(NR_setreuid, (i64)(u64)-1, (i64)(u64)-1));
    show("setreuid(0,-1)", sc2(NR_setreuid, 0, (i64)(u64)-1));
    show("setreuid(-1,0)", sc2(NR_setreuid, (i64)(u64)-1, 0));
    show("setreuid(0,0)", sc2(NR_setreuid, 0, 0));
    show("  getuid", sc1(NR_getuid, 0));
    show("  geteuid", sc1(NR_geteuid, 0));
}

GEN(setregid) {
    show("setregid(-1,-1)", sc2(NR_setregid, (i64)(u64)-1, (i64)(u64)-1));
    show("setregid(0,-1)", sc2(NR_setregid, 0, (i64)(u64)-1));
    show("setregid(-1,0)", sc2(NR_setregid, (i64)(u64)-1, 0));
    show("setregid(0,0)", sc2(NR_setregid, 0, 0));
    show("  getgid", sc1(NR_getgid, 0));
    show("  getegid", sc1(NR_getegid, 0));
}

GEN(setresuid) {
    show("setresuid(-1,-1,-1)", sc3(NR_setresuid, (i64)(u64)-1, (i64)(u64)-1, (i64)(u64)-1));
    show("setresuid(0,0,0)", sc3(NR_setresuid, 0, 0, 0));
    show("  getuid", sc1(NR_getuid, 0));
    show("  geteuid", sc1(NR_geteuid, 0));
}

GEN(getresuid) {
    u32 rv = 0xee, eu = 0xee, su = 0xee;
    i64 ret = sc3(NR_getresuid, (i64)&rv, (i64)&eu, (i64)&su);
    puts_("getresuid = "); putret(ret);
    if (ret == 0) { puts_(" r="); putu(rv); puts_(" e="); putu(eu); puts_(" s="); putu(su); }
    putc_('\n');
    show("getresuid(badptr)", sc3(NR_getresuid, (i64)BADPTR, (i64)&eu, (i64)&su));
    show("getresuid(badptr x3)", sc3(NR_getresuid, (i64)BADPTR, (i64)BADPTR, (i64)BADPTR));
}

GEN(setresgid) {
    show("setresgid(-1,-1,-1)", sc3(NR_setresgid, (i64)(u64)-1, (i64)(u64)-1, (i64)(u64)-1));
    show("setresgid(0,0,0)", sc3(NR_setresgid, 0, 0, 0));
    show("  getgid", sc1(NR_getgid, 0));
    show("  getegid", sc1(NR_getegid, 0));
}

GEN(getresgid) {
    u32 rv = 0xee, eu = 0xee, su = 0xee;
    i64 ret = sc3(NR_getresgid, (i64)&rv, (i64)&eu, (i64)&su);
    puts_("getresgid = "); putret(ret);
    if (ret == 0) { puts_(" r="); putu(rv); puts_(" e="); putu(eu); puts_(" s="); putu(su); }
    putc_('\n');
    show("getresgid(badptr)", sc3(NR_getresgid, (i64)&rv, (i64)BADPTR, (i64)&su));
}

GEN(getgroups) {
    u32 g[8];
    memset_(g, 0xee, sizeof g);
    i64 ret = sc2(NR_getgroups, 0, 0);
    puts_("getgroups(0, NULL) = "); putret(ret); putc_('\n');
    ret = sc2(NR_getgroups, 8, (i64)g);
    puts_("getgroups(8, buf) = "); putret(ret);
    if (ret >= 0) { puts_(" g0="); putu(g[0]); }
    putc_('\n');
    show("getgroups(-1, buf)", sc2(NR_getgroups, -1, (i64)g));
    show("getgroups(8, badptr)", sc2(NR_getgroups, 8, (i64)BADPTR));
}

GEN(setgroups) {
    u32 gids[2] = {1000, 0};
    u32 bad[1] = {(u32)-1};
    show("setgroups(0, NULL)", sc2(NR_setgroups, 0, 0));
    show("setgroups(1, {1000})", sc2(NR_setgroups, 1, (i64)gids));
    u32 g[4];
    i64 ret = sc2(NR_getgroups, 4, (i64)g);
    puts_("  getgroups(4) = "); putret(ret);
    if (ret >= 0) { for (i64 k = 0; k < ret; k++) { puts_(" g"); putu((u64)k); putc_('='); putu(g[k]); } }
    putc_('\n');
    show("restore setgroups(0, NULL)", sc2(NR_setgroups, 0, 0));
    show("setgroups(-1, NULL)", sc2(NR_setgroups, -1, 0));
    show("setgroups(1, badptr)", sc2(NR_setgroups, 1, (i64)BADPTR));
    show("setgroups(1, {-1})", sc2(NR_setgroups, 1, (i64)bad));
    show("  getgroups(4) after", sc2(NR_getgroups, 4, 0));
}

GEN(setfsuid) {
    show("setfsuid(0)", sc1(NR_setfsuid, 0));
    show("setfsuid(-1)", sc1(NR_setfsuid, (i64)(u64)-1));
    show("setfsuid(0) again", sc1(NR_setfsuid, 0));
}

GEN(setfsgid) {
    show("setfsgid(0)", sc1(NR_setfsgid, 0));
    show("setfsgid(-1)", sc1(NR_setfsgid, (i64)(u64)-1));
    show("setfsgid(0) again", sc1(NR_setfsgid, 0));
}

GEN(setpgid) {
    i64 pid = me_();
    show("setpgid(0, 0)", sc2(NR_setpgid, 0, 0));
    show("  getpgid(0)==pid", sc1(NR_getpgid, 0) == pid);
    show("setpgid(0, 0) again", sc2(NR_setpgid, 0, 0));
    show("setpgid(0, huge)", sc2(NR_setpgid, 0, 0x7ffffff0));
    show("setpgid(bogus, 0)", sc2(NR_setpgid, 0x7ffffff0, 0));
    show("setpgid(-1, 0)", sc2(NR_setpgid, -1, 0));
    show("  getpgid(0)==pid", sc1(NR_getpgid, 0) == pid);
}

GEN(getpgrp) {
    puts_("getpgrp()==pid: "); putu(sc1(NR_getpgrp, 0) == (u64)me_()); putc_('\n');
}

GEN(getpgid) {
    i64 pid = me_();
    puts_("getpgid(0)==pid: "); putu(sc1(NR_getpgid, 0) == pid); putc_('\n');
    puts_("getpgid(1)==pid: "); putu(sc1(NR_getpgid, 1) == pid); putc_('\n');
    show("getpgid(bogus)", sc1(NR_getpgid, 0x7ffffff0));
    show("getpgid(-1)", sc1(NR_getpgid, -1));
}

GEN(setsid) {
    i64 pid = me_();
    i64 ret = sc0(NR_setsid);
    puts_("setsid = "); putret(ret);
    if (ret > 0) { puts_(" sid==pid: "); putu((u64)sc1(NR_getsid, 0) == (u64)pid); }
    putc_('\n');
    show("setsid again", sc0(NR_setsid));
}

GEN(getsid) {
    i64 pid = me_();
    i64 ret = sc1(NR_getsid, 0);
    puts_("getsid(0) = "); putret(ret);
    if (ret >= 0) { puts_(" sid==pid: "); putu((u64)ret == (u64)pid); }
    putc_('\n');
    ret = sc1(NR_getsid, 1);
    puts_("getsid(1) = "); putret(ret);
    if (ret >= 0) { puts_(" sid==pid: "); putu((u64)ret == (u64)pid); }
    putc_('\n');
    show("getsid(bogus)", sc1(NR_getsid, 0x7ffffff0));
    show("getsid(-1)", sc1(NR_getsid, -1));
}

GEN(getrlimit) {
    struct rlimit_ rl;
    static const int res[] = {RLIMIT_CPU, RLIMIT_FSIZE, RLIMIT_DATA, RLIMIT_STACK, RLIMIT_CORE, RLIMIT_NOFILE};
    for (int i = 0; i < 6; i++) {
        memset_(&rl, 0xee, sizeof rl);
        i64 ret = sc2(NR_getrlimit, res[i], (i64)&rl);
        puts_("getrlimit("); putd(res[i]); puts_(") = "); putret(ret);
        if (ret == 0) { puts_(" cur="); putu(rl.cur); puts_(" max="); putu(rl.max); }
        putc_('\n');
    }
    show("getrlimit(99)", sc2(NR_getrlimit, 99, (i64)&rl));
    show("getrlimit(badptr)", sc2(NR_getrlimit, RLIMIT_NOFILE, (i64)BADPTR));
}

GEN(setrlimit) {
    struct rlimit_ rl;
    /* set NOFILE to its current value: a no-op that must succeed */
    i64 got = sc2(NR_getrlimit, RLIMIT_NOFILE, (i64)&rl);
    puts_("getrlimit(NOFILE) = "); putret(got); putc_('\n');
    if (got != 0) return;
    show("setrlimit(NOFILE, current)", sc2(NR_setrlimit, RLIMIT_NOFILE, (i64)&rl));
    struct rlimit_ over = {rl.cur + 1, rl.cur};
    show("setrlimit(NOFILE, cur>max)", sc2(NR_setrlimit, RLIMIT_NOFILE, (i64)&over));
    show("setrlimit(99)", sc2(NR_setrlimit, 99, (i64)&rl));
    show("setrlimit(badptr)", sc2(NR_setrlimit, RLIMIT_NOFILE, (i64)BADPTR));
    show("setrlimit(NOFILE, current) again", sc2(NR_setrlimit, RLIMIT_NOFILE, (i64)&rl));
}

GEN(prlimit64) {
    struct rlimit_ rl;
    i64 pid = me_();
    i64 ret = sc4(NR_prlimit64, pid, RLIMIT_NOFILE, 0, (i64)&rl);
    puts_("prlimit64(self, NOFILE, get) = "); putret(ret);
    if (ret == 0) { puts_(" cur="); putu(rl.cur); puts_(" max="); putu(rl.max); }
    putc_('\n');
    show("prlimit64(self, NOFILE, set same)", sc4(NR_prlimit64, pid, RLIMIT_NOFILE, (i64)&rl, 0));
    show("prlimit64(self, 99)", sc4(NR_prlimit64, pid, 99, 0, (i64)&rl));
    show("prlimit64(bogus, NOFILE)", sc4(NR_prlimit64, 0x7ffffff0, RLIMIT_NOFILE, 0, (i64)&rl));
    show("prlimit64(self, NOFILE, badptr old)", sc4(NR_prlimit64, pid, RLIMIT_NOFILE, 0, (i64)BADPTR));
}

GEN(getrusage) {
    /* The struct holds times and event counters that differ between runs;
     * only the return value is printed. */
    char ru[320];
    memset_(ru, 0, sizeof ru);
    show("getrusage(SELF)", sc2(NR_getrusage, RUSAGE_SELF, (i64)ru));
    show("getrusage(CHILDREN)", sc2(NR_getrusage, RUSAGE_CHILDREN, (i64)ru));
    show("getrusage(THREAD)", sc2(NR_getrusage, RUSAGE_THREAD, (i64)ru));
    show("getrusage(99)", sc2(NR_getrusage, 99, (i64)ru));
    show("getrusage(SELF, badptr)", sc2(NR_getrusage, RUSAGE_SELF, (i64)BADPTR));
}