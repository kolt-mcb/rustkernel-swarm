/* The memory-management syscalls: mprotect, mremap, msync, mincore, madvise,
 * mlock, munlock, mlock2, mlockall, munlockall, memfd_create.
 *
 * Mappings are anonymous or backed by a file under /scratch, small (a few pages)
 * and recreated by every case, so nothing one case does can be seen by the next.
 * Addresses are never printed: results come out as return values, errno names
 * and normalised effects (zero/sum flags of pages the case itself filled, mincore
 * residency bits of pages the case touched, the size and mode from fstat).
 * Everything printed depends only on what the kernel answers and on bytes the
 * generator wrote itself, so the same seed gives the same lines on any kernel. */
#ifndef AT_FDCWD
#define AT_FDCWD -100
#endif
#ifndef AT_EMPTY_PATH
#define AT_EMPTY_PATH 0x1000
#endif
#ifndef O_CREAT
#define O_CREAT 0100
#define O_RDWR 2
#define O_TRUNC 01000
#endif

#define MM_PROT_READ 1
#define MM_PROT_WRITE 2
#define MM_PROT_EXEC 4
#define MM_MAP_SHARED 1
#define MM_MAP_PRIVATE 2
#define MM_MAP_FIXED_NOREPLACE 0x100000

#define MM_NR_mremap 25
#define MM_NR_msync 26
#define MM_NR_mincore 27
#define MM_NR_madvise 28
#define MM_NR_mlock 149
#define MM_NR_munlock 150
#define MM_NR_mlockall 151
#define MM_NR_munlockall 152
#define MM_NR_memfd_create 319
#define MM_NR_mlock2 325

#define MM_MREMAP_MAYMOVE 1
#define MM_MREMAP_FIXED 2
#define MM_MREMAP_DONTUNMAP 4

#define MM_MS_ASYNC 1
#define MM_MS_INVALIDATE 2
#define MM_MS_SYNC 4

#define MM_MADV_NORMAL 0
#define MM_MADV_RANDOM 1
#define MM_MADV_SEQUENTIAL 2
#define MM_MADV_WILLNEED 3
#define MM_MADV_DONTNEED 4
#define MM_MADV_FREE 8
#define MM_MADV_REMOVE 9

#define MM_MCL_CURRENT 1
#define MM_MCL_FUTURE 2

#define MM_MLOCK_ONFAULT 1

#define MM_MFD_CLOEXEC 1
#define MM_MFD_ALLOW_SEALING 2
#define MM_MFD_HUGETLB 4

#define MM_PAGE 4096

#define MM_MAP_ANON 0x20

/* A mapping of npages anonymous pages, or 0 when the kernel said no. */
static u64 mm_anon(rng_t *r, u64 npages, u64 prot, u64 flags) {
    i64 p = sc6(NR_mmap, 0, (i64)(npages * MM_PAGE), (i64)prot,
                (i64)(MM_MAP_PRIVATE | MM_MAP_ANON | flags), -1, 0);
    if (p < 0 && p > -4096) return 0;
    return (u64)p;
}

/* Fill npages pages with a per-page pattern (never zero on any page). */
static void mm_fill(u64 p, u64 npages) {
    for (u64 i = 0; i < npages; i++) {
        u8 *q = (u8 *)(p + i * MM_PAGE);
        for (u64 a = 0; a < MM_PAGE; a += 64) q[a] = (u8)(i + 1);
    }
}

GEN(mprotect) {
    u64 p = mm_anon(r, 3, MM_PROT_READ | MM_PROT_WRITE, 0);
    if (!p) { puts_("mmap failed\n"); return; }
    mm_fill(p, 3);
    int n = 3 + (int)below(r, 8);
    for (int i = 0; i < n; i++) {
        /* Ranges stay inside the 3-page mapping: a range reaching past it could
           succeed by merging with whatever neighbour the kernel placed there,
           which would change memory this case does not own. */
        u64 off = chance(r, 20) ? MM_PAGE : 0;   /* start at page 0 or page 1 */
        u64 addr = p + off;
        u64 maxlen = 3 * MM_PAGE - off;
        u64 len = PICK(r, MM_PAGE, MM_PAGE, 2 * MM_PAGE, 3 * MM_PAGE, 1, 0);
        if (len > maxlen) len = maxlen;
        u64 prot = PICK(r, MM_PROT_READ | MM_PROT_WRITE, MM_PROT_READ, 0, MM_PROT_READ | MM_PROT_WRITE | MM_PROT_EXEC,
                        8, (u64)-1, 1ull << 40);
        int bad = chance(r, 6);
        if (bad) addr = (u64)BADPTR;
        else if (chance(r, 15)) addr = p + 1;              /* unaligned: EINVAL */
        puts_("mprotect(");
        if (bad) puts_("BAD"); else putd((i64)(addr - p));
        puts_(", "); putu(len); puts_(", "); putx(prot); puts_(") = ");
        i64 got = sc3(NR_mprotect, (i64)addr, (i64)len, (i64)prot);
        putret(got);
        if (got == 0 && !bad && (prot & MM_PROT_READ) && len && addr != p + 1) {
            /* Reading a page the case made readable is always safe. */
            u64 sum = 0;
            for (u64 a = 0; a < len - (len % MM_PAGE); a += MM_PAGE)
                for (u64 b = 0; b < MM_PAGE; b += 512) sum += ((u8 *)addr)[a + b];
            puts_("  rsum="); putu(sum);
        }
        putc_('\n');
    }
    show("munmap", sc2(NR_munmap, (i64)p, 3 * MM_PAGE));
}

GEN(mremap) {
    u64 p = mm_anon(r, 2, MM_PROT_READ | MM_PROT_WRITE, 0);
    if (!p) { puts_("mmap failed\n"); return; }
    mm_fill(p, 2);
    int n = 3 + (int)below(r, 7);
    for (int i = 0; i < n; i++) {
        u64 old = p, len = PICK(r, MM_PAGE, 2 * MM_PAGE, 2 * MM_PAGE, 1, 0, 3 * MM_PAGE);
        u64 new_size = PICK(r, MM_PAGE, 2 * MM_PAGE, 4 * MM_PAGE, 16 * MM_PAGE, 0, (u64)-4096);
        u64 fl = PICK(r, MM_MREMAP_MAYMOVE, 0, MM_MREMAP_MAYMOVE, MM_MREMAP_DONTUNMAP | MM_MREMAP_MAYMOVE,
                      8, (u64)-1);
        int bad = chance(r, 6);
        if (bad) old = (u64)BADPTR;
        else if (chance(r, 12)) old = p + 1;
        puts_("mremap(");
        if (bad) puts_("BAD"); else putd((i64)(old - p));
        puts_(", "); putu(len); puts_(", "); putu(new_size); puts_(", "); putx(fl); puts_(") = ");
        i64 got = sc4(MM_NR_mremap, (i64)old, (i64)len, (i64)new_size, (i64)fl);
        if (bad) old = p;
        if (got < 0 && got > -4096) { putret(got); putc_('\n'); continue; }
        if (got == 0) { puts_("0"); putc_('\n'); continue; }
        puts_("ok moved="); putu((u64)got != old);
        /* The mapping kept its bytes: the first filled page still reads back. */
        u8 *q = (u8 *)got;
        u64 ok = 1;
        for (u64 a = 0; a < MM_PAGE; a += 64) if (q[a] != 1) { ok = 0; break; }
        puts_(" keep="); putu(ok);
        putc_('\n');
        if ((u64)got != old) {
            show("  munmap(moved)", sc2(NR_munmap, got, new_size));
            p = (u64)got;
        }
    }
    show("munmap", sc2(NR_munmap, (i64)p, 16 * MM_PAGE));
}

GEN(msync) {
    /* A file under /scratch, mapped shared, written, then synced in every way. */
    i64 fd = sc4(NR_openat, AT_FDCWD, "/scratch/msf", O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (fd < 0) { show("openat", fd); return; }
    /* Grow the file to the mapping size first: a write past EOF in a shared
       mapping is a SIGBUS on Linux, so the bytes must exist before we touch them. */
    show("ftruncate", sc2(77, fd, MM_PAGE));
    i64 mp = sc6(NR_mmap, 0, MM_PAGE, MM_PROT_READ | MM_PROT_WRITE, MM_MAP_SHARED, fd, 0);
    if (mp < 0 && mp > -4096) { show("mmap", mp); sc1(NR_close, fd); return; }
    u64 p = (u64)mp;
    mm_fill(p, 1);
    int n = 3 + (int)below(r, 6);
    for (int i = 0; i < n; i++) {
        u64 addr = p;
        u64 len = PICK(r, MM_PAGE, MM_PAGE, 1, 0, 2 * MM_PAGE);
        u64 fl = PICK(r, MM_MS_SYNC, MM_MS_ASYNC, MM_MS_INVALIDATE, MM_MS_ASYNC | MM_MS_INVALIDATE, 0, 8, (u64)-1);
        int bad = chance(r, 6);
        if (bad) addr = (u64)BADPTR;
        puts_("msync(");
        if (bad) puts_("BAD"); else putd((i64)(addr - p));
        puts_(", "); putu(len); puts_(", "); putx(fl); puts_(") = ");
        putret(sc3(MM_NR_msync, (i64)addr, (i64)len, (i64)fl));
        putc_('\n');
    }
    show("munmap", sc2(NR_munmap, (i64)p, MM_PAGE));
    show("close", sc1(NR_close, fd));
    show("unlink", sc3(263, AT_FDCWD, "/scratch/msf", 0));
}

GEN(mincore) {
    u64 np = 4 + below(r, 5); /* 4..8 pages */
    u64 p = mm_anon(r, np, MM_PROT_READ | MM_PROT_WRITE, 0);
    if (!p) { puts_("mmap failed\n"); return; }
    /* Touch even pages only: their residency bit is 1, the others 0. */
    for (u64 i = 0; i < np; i += 2) ((u8 *)(p + i * MM_PAGE))[0] = 1;
    u8 vec[16];
    memset_(vec, 0xAA, sizeof vec);
    puts_("mincore(len="); putu(np * MM_PAGE); puts_(") = ");
    i64 got = sc3(MM_NR_mincore, (i64)p, (i64)(np * MM_PAGE), (i64)vec);
    putret(got);
    if (got == 0) {
        puts_("  vec=");
        for (u64 i = 0; i < np; i++) putx(vec[i] & 1);
        putc_('\n');
    }
    int n = 1 + (int)below(r, 4);
    for (int i = 0; i < n; i++) {
        u64 addr = p;
        u64 len = PICK(r, MM_PAGE, 2 * MM_PAGE, 1, 0, 3 * MM_PAGE, (u64)-4096);
        int bad = chance(r, 8);
        if (bad) addr = (u64)BADPTR;
        else if (chance(r, 12)) addr = p + 1;
        puts_("mincore(");
        if (bad) puts_("BAD"); else putd((i64)(addr - p));
        puts_(", "); putu(len); puts_(", vec) = ");
        putret(sc3(MM_NR_mincore, (i64)addr, (i64)len, (i64)vec));
        putc_('\n');
    }
    show("munmap", sc2(NR_munmap, (i64)p, np * MM_PAGE));
}

GEN(madvise) {
    u64 p = mm_anon(r, 3, MM_PROT_READ | MM_PROT_WRITE, 0);
    if (!p) { puts_("mmap failed\n"); return; }
    mm_fill(p, 3);
    int n = 3 + (int)below(r, 8);
    for (int i = 0; i < n; i++) {
        u64 addr = p;
        u64 len = PICK(r, MM_PAGE, MM_PAGE, 2 * MM_PAGE, 3 * MM_PAGE, 0, 1, 4 * MM_PAGE, (u64)-4096);
        u64 adv = PICK(r, MM_MADV_NORMAL, MM_MADV_RANDOM, MM_MADV_SEQUENTIAL, MM_MADV_WILLNEED,
                       MM_MADV_DONTNEED, MM_MADV_FREE, MM_MADV_REMOVE, 99, (u64)-1);
        int bad = chance(r, 6);
        if (bad) addr = (u64)BADPTR;
        else if (chance(r, 12)) addr = p + 1;
        puts_("madvise(");
        if (bad) puts_("BAD"); else putd((i64)(addr - p));
        puts_(", "); putu(len); puts_(", "); putu(adv); puts_(") = ");
        i64 got = sc3(MM_NR_madvise, (i64)addr, (i64)len, (i64)adv);
        putret(got);
        /* On a private anonymous mapping DONTNEED zeroes whole pages: a
           deterministic effect worth printing. Only when the whole range is
           inside the mapping we made, so nothing past it is ever read. */
        if (got == 0 && !bad && adv == MM_MADV_DONTNEED && addr == p && len && len <= 3 * MM_PAGE
            && (addr & (MM_PAGE - 1)) == 0) {
            u64 zero = 1;
            for (u64 a = 0; a < len - (len % MM_PAGE); a += MM_PAGE)
                for (u64 b = 0; b < MM_PAGE; b += 512)
                    if (((u8 *)addr)[a + b]) { zero = 0; break; }
            puts_("  zero="); putu(zero);
        }
        putc_('\n');
    }
    show("munmap", sc2(NR_munmap, (i64)p, 3 * MM_PAGE));
}

static void mm_lock(rng_t *r, int two) {
    u64 np = 1 + below(r, 3);
    u64 p = mm_anon(r, np, MM_PROT_READ | MM_PROT_WRITE, 0);
    if (!p) { puts_("mmap failed\n"); return; }
    mm_fill(p, np);
    int n = 3 + (int)below(r, 6);
    for (int i = 0; i < n; i++) {
        u64 addr = p;
        u64 opts[6] = { MM_PAGE, np * MM_PAGE, 1, 0, 2 * MM_PAGE, (u64)-4096 };
        u64 len = pick(r, opts, 6);
        int bad = chance(r, 6);
        if (bad) addr = (u64)BADPTR;
        else if (chance(r, 12)) addr = p + 1;
        puts_(two ? "mlock2(" : "mlock(");
        if (bad) puts_("BAD"); else putd((i64)(addr - p));
        puts_(", "); putu(len);
        if (two) {
            u64 fl = PICK(r, 0, MM_MLOCK_ONFAULT, 2, (u64)-1);
            puts_(", "); putx(fl);
            puts_(") = ");
            putret(sc3(MM_NR_mlock2, (i64)addr, (i64)len, (i64)fl));
        } else {
            puts_(") = ");
            putret(sc2(MM_NR_mlock, (i64)addr, (i64)len));
        }
        putc_('\n');
    }
    show("munlock", sc1(MM_NR_munlock, (i64)p));
    show("munmap", sc2(NR_munmap, (i64)p, np * MM_PAGE));
}

GEN(mlock) { mm_lock(r, 0); }
GEN(mlock2) { mm_lock(r, 1); }

GEN(munlock) {
    /* Unlocking something never locked: ENOENT, or 0 — whatever the kernel says. */
    u64 p = mm_anon(r, 2, MM_PROT_READ | MM_PROT_WRITE, 0);
    if (!p) { puts_("mmap failed\n"); return; }
    int n = 2 + (int)below(r, 5);
    for (int i = 0; i < n; i++) {
        u64 addr = p;
        u64 len = PICK(r, MM_PAGE, 2 * MM_PAGE, 0, 1, (u64)-4096);
        int bad = chance(r, 6);
        if (bad) addr = (u64)BADPTR;
        else if (chance(r, 12)) addr = p + 1;
        puts_("munlock(");
        if (bad) puts_("BAD"); else putd((i64)(addr - p));
        puts_(", "); putu(len); puts_(") = ");
        putret(sc2(MM_NR_munlock, (i64)addr, (i64)len));
        putc_('\n');
    }
    show("munmap", sc2(NR_munmap, (i64)p, 2 * MM_PAGE));
}

GEN(mlockall) {
    int n = 2 + (int)below(r, 5);
    for (int i = 0; i < n; i++) {
        u64 fl = PICK(r, MM_MCL_CURRENT, MM_MCL_FUTURE, MM_MCL_CURRENT | MM_MCL_FUTURE, 0, 4, (u64)-1);
        puts_("mlockall("); putx(fl); puts_(") = ");
        i64 got = sc1(MM_NR_mlockall, (i64)fl);
        putret(got);
        putc_('\n');
        show("  munlockall", sc0(MM_NR_munlockall));
    }
    /* Leave the process unlocked so the next case starts clean. */
    show("munlockall(again)", sc0(MM_NR_munlockall));
}

GEN(memfd_create) {
    int n = 3 + (int)below(r, 7);
    for (int i = 0; i < n; i++) {
        const char *name = PICK(r, 0, 1, 2) == 0 ? "" :
                           PICK(r, 0, 1, 2) == 0 ? "f" :
                           PICK(r, 0, 1, 2) == 0 ? "a-memfd-name" : BADPTR;
        u64 fl = PICK(r, 0, MM_MFD_CLOEXEC, MM_MFD_ALLOW_SEALING, MM_MFD_CLOEXEC | MM_MFD_ALLOW_SEALING,
                      MM_MFD_HUGETLB, 8, (u64)-1);
        puts_("memfd_create(\"");
        if (name == BADPTR) puts_("BAD"); else puts_(name);
        puts_("\", "); putx(fl); puts_(") = ");
        i64 fd = sc2(MM_NR_memfd_create, (i64)name, (i64)fl);
        putret(fd);
        putc_('\n');
        if (fd < 0) continue;
        /* The new file is a regular, empty, writable file: write it, stat it. */
        i64 w = sc3(NR_write, fd, "memfd\n", 6);
        show("  write", w);
        u8 st[144];
        memset_(st, 0, sizeof st);
        i64 sr = sc4(NR_newfstatat, fd, "", st, AT_EMPTY_PATH);
        show("  fstat", sr);
        if (sr == 0) {
            u32 mode = *(u32 *)(st + 24);
            puts_("  type="); putu((mode & 0170000) == 0100000);
            puts_(" size="); putd(*(i64 *)(st + 48));
            putc_('\n');
        }
        show("  close", sc1(NR_close, fd));
    }
}