/* NUMA, protection keys and cross-process memory (task 621). The VM has one
 * CPU and one memory node (node 0), runs as a single process (init) with no
 * fork, so cross-process syscalls are exercised against our own pid and with
 * error arguments. Only return values, errno names, small counts and fd
 * numbers are printed — never addresses, times or anything run-dependent. */

#define PROT_READ 1
#define PROT_WRITE 2
#define MAP_PRIVATE 2
#define MAP_ANON 0x20

/* A private anonymous RW page, or 0. */
static u64 mm_map(void) {
    i64 p = sc6(NR_mmap, 0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    return p < 0 ? 0 : (u64)p;
}

struct iov_ { u64 base; u64 len; };

GEN(mbind) {
    u64 p = mm_map();
    if (!p) { puts_("mbind: no mapping\n"); return; }
    u64 mask = 1; /* node 0 */
    int n = 3 + (int)below(r, 5);
    for (int i = 0; i < n; i++) {
        u64 mode = PICK(r, 0, 1, 2, 3, 99);
        u64 mfl = PICK(r, 0, 1, 2, 3, 0xff);
        u64 mx = PICK(r, 0, 1, 64, 4096);
        int badm = chance(r, 10);
        puts_("mbind(mode="); putu(mode); puts_(" mask=");
        if (badm) puts_("BAD"); else putu(mask);
        puts_(" maxnode="); putu(mx); puts_(" flags="); putu(mfl); puts_(") = ");
        putret(sc6(NR_mbind, (i64)p, 4096, (i64)mode, badm ? (i64)BADPTR : (i64)&mask, (i64)mx, (i64)mfl));
        putc_('\n');
    }
    show("  mbind(len=0)", sc6(NR_mbind, (i64)p, 0, 0, 0, 0, 0));
    show("  munmap", sc2(NR_munmap, (i64)p, 4096));
}

GEN(set_mempolicy) {
    u64 mask = 1;
    int n = 2 + (int)below(r, 4);
    for (int i = 0; i < n; i++) {
        u64 mode = PICK(r, 0, 1, 2, 3, 99);
        u64 mx = PICK(r, 0, 1, 64);
        int which = (int)below(r, 3); /* 0: node0 mask, 1: NULL, 2: BADPTR */
        puts_("set_mempolicy(mode="); putu(mode); puts_(" mask=");
        if (which == 1) puts_("NULL"); else if (which == 2) puts_("BAD"); else putu(mask);
        puts_(" maxnode="); putu(mx); puts_(") = ");
        putret(sc3(NR_set_mempolicy, (i64)mode, which == 0 ? (i64)&mask : which == 1 ? 0 : (i64)BADPTR, (i64)mx));
        putc_('\n');
    }
    show("reset", sc3(NR_set_mempolicy, 0, 0, 0));
}

GEN(get_mempolicy) {
    u64 p = mm_map();
    u64 mask = 1;
    show("set_mempolicy(PREFERRED, node0)", sc3(NR_set_mempolicy, 1, &mask, 64));
    int n = 2 + (int)below(r, 4);
    for (int i = 0; i < n; i++) {
        u64 mode = 0xee, nmask = 0xee;
        u64 mx = PICK(r, 0, 1, 64);
        int which = (int)below(r, 3); /* addr: page, 0, BADPTR */
        u64 addr = which == 0 ? p : which == 1 ? 0 : (u64)BADPTR;
        u64 fl = chance(r, 15) ? 0xff : 0;
        puts_("get_mempolicy(maxnode="); putu(mx); puts_(" addr=");
        if (which == 1) puts_("0"); else if (which == 2) puts_("BAD"); else puts_("page");
        puts_(" flags="); putu(fl); puts_(") = ");
        i64 ret = sc5(NR_get_mempolicy, (i64)&mode, (i64)&nmask, (i64)mx, (i64)addr, (i64)fl);
        putret(ret);
        if (ret == 0) { puts_(" mode="); putu(mode); puts_(" nmask="); putu(nmask); }
        putc_('\n');
    }
    show("reset", sc3(NR_set_mempolicy, 0, 0, 0));
    show("munmap", sc2(NR_munmap, (i64)p, 4096));
}

GEN(set_mempolicy_home_node) {
    u64 p = mm_map();
    if (!p) { puts_("set_mempolicy_home_node: no mapping\n"); return; }
    u64 mask = 1;
    int n = 2 + (int)below(r, 4);
    for (int i = 0; i < n; i++) {
        u64 len = PICK(r, 4096, 4096, 0, 1);
        u64 fl = chance(r, 15) ? 0xff : 0;
        int which = (int)below(r, 3); /* mask: node0, NULL, BADPTR */
        puts_("set_mempolicy_home_node(len="); putu(len); puts_(" mask=");
        if (which == 1) puts_("NULL"); else if (which == 2) puts_("BAD"); else putu(mask);
        puts_(" flags="); putu(fl); puts_(") = ");
        putret(sc4(NR_set_mempolicy_home_node, (i64)p, (i64)len,
                   which == 0 ? (i64)&mask : which == 1 ? 0 : (i64)BADPTR, (i64)fl));
        putc_('\n');
    }
    show("  munmap", sc2(NR_munmap, (i64)p, 4096));
}

GEN(migrate_pages) {
    i64 me = sc1(NR_getpid, 0);
    u64 old0 = 1, new0 = 1, new1 = 2; /* node 0 exists; node 1 does not */
    int n = 3 + (int)below(r, 4);
    for (int i = 0; i < n; i++) {
        int which = (int)below(r, 5);
        i64 pid = which == 3 ? 0 : which == 4 ? 0x7ffffff0 : me; /* self / bogus tid */
        u64 mx = chance(r, 10) ? 0 : 64;
        puts_("migrate_pages(pid="); putd(pid); puts_(" maxnode="); putu(mx); puts_(") = ");
        i64 ret;
        switch (which) {
        case 0: ret = sc4(NR_migrate_pages, pid, (i64)mx, (i64)&old0, (i64)&new0); break;
        case 1: ret = sc4(NR_migrate_pages, pid, (i64)mx, (i64)&old0, (i64)&new1); break;
        case 2: ret = sc4(NR_migrate_pages, pid, (i64)mx, (i64)BADPTR, (i64)&new0); break;
        default: ret = sc4(NR_migrate_pages, pid, (i64)mx, (i64)&old0, (i64)&new0); break;
        }
        putret(ret); putc_('\n');
    }
}

GEN(move_pages) {
    u64 p1 = mm_map(), p2 = mm_map();
    if (!p1 || !p2) { puts_("move_pages: no mapping\n"); return; }
    u64 pages[3] = {p1, p2, p1};
    i32 status[3];
    memset_(status, 0xee, sizeof status);
    u64 nodes[2] = {0, 0};
    int n = 3 + (int)below(r, 5);
    for (int i = 0; i < n; i++) {
        u64 count = PICK(r, 0, 1, 2);
        u64 fl = PICK(r, 0, 1, 2, 3, 4, 0xff);
        int which = (int)below(r, 6);
        i64 pid = which == 5 ? 0x7ffffff0 : sc1(NR_getpid, 0);
        puts_("move_pages(count="); putu(count); puts_(" flags="); putu(fl);
        switch (which) {
        case 1: puts_(" pages=BAD"); break;
        case 2: puts_(" nodes=BAD"); break;
        case 3: puts_(" status=BAD"); break;
        case 4: puts_(" unaligned"); break;
        case 5: puts_(" bogus pid"); break;
        default: puts_(" ok"); break;
        }
        puts_(") = ");
        i64 ret = sc6(NR_move_pages, pid, (i64)count,
                      which == 1 ? (i64)BADPTR : (i64)pages,
                      which == 2 ? (i64)BADPTR : (i64)nodes,
                      which == 3 ? (i64)BADPTR : (i64)status, (i64)fl);
        putret(ret);
        if (ret == 0) {
            for (u64 k = 0; k < count; k++) { puts_(" st["); putu(k); puts_("]="); putd(status[k]); }
        }
        putc_('\n');
        (void)which;
    }
    /* unaligned page pointer */
    show("move_pages(unaligned)", sc6(NR_move_pages, sc1(NR_getpid, 0), 1, (i64)(pages[0] + 1), (i64)nodes, (i64)status, 0));
    show("  munmap", sc2(NR_munmap, (i64)p1, 4096));
    show("  munmap", sc2(NR_munmap, (i64)p2, 4096));
}

GEN(remap_file_pages) {
    u64 p = mm_map();
    if (!p) { puts_("remap_file_pages: no mapping\n"); return; }
    int n = 2 + (int)below(r, 4);
    for (int i = 0; i < n; i++) {
        u64 prot = PICK(r, 0, PROT_READ, PROT_READ | PROT_WRITE, 0x80);
        u64 off = PICK(r, 0, 1, 0x100000);
        u64 fl = chance(r, 15) ? 0xff : 0;
        int bad = chance(r, 10);
        puts_("remap_file_pages("); if (bad) puts_("BAD"); else puts_("page");
        puts_(", 4096, "); putu(prot); puts_(", "); putu(off); puts_(", "); putu(fl); puts_(") = ");
        putret(sc5(NR_remap_file_pages, bad ? (i64)BADPTR : (i64)p, 4096, (i64)prot, (i64)off, (i64)fl));
        putc_('\n');
    }
    show("  munmap", sc2(NR_munmap, (i64)p, 4096));
}

GEN(process_madvise) {
    u64 p = mm_map();
    if (!p) { puts_("process_madvise: no mapping\n"); return; }
    u8 *q = (u8 *)p;
    for (u64 a = 0; a < 4096; a += 512) q[a] = 1;
    struct iov_ io = {p, 4096};
    i64 me = sc1(NR_getpid, 0);
    int n = 3 + (int)below(r, 5);
    for (int i = 0; i < n; i++) {
        u64 adv = PICK(r, 0, 3, 4, 8, 23, 24, 99);
        u64 fl = chance(r, 15) ? 0xff : 0;
        int which = (int)below(r, 5); /* pid / iov / count variants */
        i64 pid = which == 4 ? 0x7ffffff0 : me;
        puts_("process_madvise(advice="); putu(adv); puts_(" flags="); putu(fl);
        switch (which) {
        case 1: puts_(" iov=BAD"); break;
        case 2: puts_(" cnt=0"); break;
        case 3: puts_(" len=0"); break;
        case 4: puts_(" bogus pid"); break;
        default: puts_(" self"); break;
        }
        puts_(") = ");
        struct iov_ iov = which == 1 ? (struct iov_){(u64)BADPTR, 4096}
                        : which == 3 ? (struct iov_){p, 0} : io;
        i64 ret = sc5(NR_process_madvise, pid, (i64)&iov,
                      which == 2 ? 0 : 1, (i64)adv, (i64)fl);
        putret(ret); putc_('\n');
    }
    show("  munmap", sc2(NR_munmap, (i64)p, 4096));
}

GEN(process_mrelease) {
    /* The target must be a dead, unreaped process; with no fork available we
     * can only drive the deterministic error paths. */
    i64 me = sc1(NR_getpid, 0);
    show("process_mrelease(self, 0)", sc2(NR_process_mrelease, me, 0));
    show("process_mrelease(0, 0)", sc2(NR_process_mrelease, 0, 0));
    show("process_mrelease(bogus, 0)", sc2(NR_process_mrelease, 0x7ffffff0, 0));
    show("process_mrelease(self, BAD flags)", sc2(NR_process_mrelease, me, 0xff));
    show("process_mrelease(BADPTR, 0)", sc2(NR_process_mrelease, (i64)BADPTR, 0));
}