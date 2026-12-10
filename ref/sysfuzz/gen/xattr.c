/* Extended-attribute syscalls against the fixture tree the harness puts in the
 * initramfs (rootfs) plus files created under /scratch:
 *   /fixture/a.txt  /fixture/dir  /fixture/link -> a.txt  /scratch/ (writable)
 *
 * Only return values, errno names, attribute names and the attribute values
 * this generator itself set are printed -- never addresses, times, inode
 * numbers or anything else that differs between runs. Attribute lists are
 * sorted by name before printing, because the order a filesystem stores them
 * in is not part of the contract.
 *
 * The namespaces vary on purpose: user.*, trusted.* and security.* are
 * handled differently by the kernel (and by rustkernel later), and every
 * answer -- 0, EPERM, EOPNOTSUPP, ENODATA, EINVAL ... -- is printed as-is.
 * What matters for the parity list is that the answer is the same every run. */
#define XATTR_CREATE 0x1
#define XATTR_REPLACE 0x2

static const char *const XNAMES[] = {
    "user.a", "user.b", "trusted.a", "trusted.b", "security.a",
    "",          /* empty name: EINVAL */
    "nodothere", /* no namespace prefix */
};
#define NXNAMES (sizeof XNAMES / sizeof XNAMES[0])
static const char *anyname(rng_t *r) { return XNAMES[below(r, NXNAMES)]; }

static const char *const XVALS[] = { "V1", "VAL2", "", "LONGVALUE12345678" };
#define NXVALS (sizeof XVALS / sizeof XVALS[0])
static const char *anyval(rng_t *r) { return XVALS[below(r, NXVALS)]; }

static const char *const XPATHS[] = {
    "/fixture/a.txt", "/fixture/dir", "/fixture/link", "/fixture/empty", "/missing", "", "/scratch", "/",
};
#define NXPATHS (sizeof XPATHS / sizeof XPATHS[0])
static const char *xpath(rng_t *r) { return XPATHS[below(r, NXPATHS)]; }

/* A fresh writable file under /scratch (rootfs), unique per call so cases do
 * not trip over each other's XATTR_CREATE/REPLACE results. */
static unsigned scratch_n;
static const char *fresh(rng_t *r, char *nm, size_t n) {
    const char *b = "/scratch/xa";
    size_t k = 0;
    while (b[k] && k + 1 < n) { nm[k] = b[k]; k++; }
    nm[k++] = (char)('0' + (scratch_n % 10));
    scratch_n++;
    if (chance(r, 30)) nm[k++] = (char)('a' + below(r, 3));
    nm[k] = 0;
    i64 fd = sc4(NR_openat, AT_FDCWD, nm, O_WRONLY | O_CREAT, 0644);
    if (fd >= 0) sc1(NR_close, fd);
    return nm;
}

/* setxattr-ish call with the common printing; path is a string or BADPTR. */
static void do_set(i64 nr, const char *what, const char *path, int badpath, const char *name, int badname,
                   const char *val, u64 flags) {
    puts_(what); puts_("(");
    if (badpath) puts_("BAD"); else { putc_('"'); puts_(path); putc_('"'); }
    puts_(", ");
    if (badname) puts_("BAD"); else { putc_('"'); puts_(name); putc_('"'); }
    puts_(", v=\""); puts_(val); puts_("\", flags="); putx(flags); puts_(") = ");
    putret(badname ? sc4(nr, badpath ? BADPTR : path, BADPTR, val, flags)
                   : badpath ? sc4(nr, BADPTR, name, val, flags)
                   : sc4(nr, path, name, val, flags));
    putc_('\n');
}

/* getxattr-ish call: size 0 asks the kernel how big the attribute is; a
 * buffer that fits prints its bytes. */
static void do_get(i64 nr, const char *what, const char *path, int byfd, i64 fd, const char *name) {
    static u8 buf[256];
    for (int k = 0; k < 3; k++) {
        size_t sz = k == 0 ? 0 : k == 1 ? 8 : sizeof buf;
        memset_(buf, 0xee, sizeof buf);
        i64 got;
        if (byfd) got = sc3(nr, fd, name, sz);
        else got = sc3(nr, path, name, sz);
        puts_(what); puts_("(size="); putu(sz); puts_(") = "); putret(got);
        if (got > 0) {
            size_t g = (size_t)got > sizeof buf ? sizeof buf : (size_t)got;
            puts_(" ["); puthex_bytes(buf, g); puts_("]");
        }
        putc_('\n');
    }
}

GEN(setxattr) {
    char nm[32];
    int n = 2 + (int)below(r, 5);
    for (int i = 0; i < n; i++) {
        int onscratch = chance(r, 60);
        const char *p = onscratch ? fresh(r, nm, sizeof nm) : xpath(r);
        int bad = chance(r, 8);
        do_set(NR_setxattr, "setxattr", p, bad && !onscratch, anyname(r), bad && onscratch, anyval(r),
               PICK(r, 0, XATTR_CREATE, XATTR_REPLACE));
    }
    do_set(NR_setxattr, "setxattr", "/fixture/a.txt", 0, "user.a", 0, "V1", XATTR_CREATE);
    do_set(NR_setxattr, "setxattr", "/fixture/a.txt", 0, "user.a", 0, "V1", XATTR_CREATE); /* again: same answer */
    do_set(NR_setxattr, "setxattr", "/fixture/a.txt", 0, "user.a", 0, "V2", XATTR_REPLACE);
    do_set(NR_setxattr, "setxattr", "/missing", 0, "user.a", 0, "V1", 0);
}

GEN(lsetxattr) {
    char nm[32];
    int n = 2 + (int)below(r, 4);
    for (int i = 0; i < n; i++) {
        int onscratch = chance(r, 50);
        const char *p = onscratch ? fresh(r, nm, sizeof nm) : PICK(r, 0, 1) ? "/fixture/link" : xpath(r);
        int bad = chance(r, 8);
        do_set(NR_lsetxattr, "lsetxattr", p, bad, anyname(r), chance(r, 8), anyval(r), PICK(r, 0, XATTR_CREATE, XATTR_REPLACE));
    }
    do_set(NR_lsetxattr, "lsetxattr", "/fixture/link", 0, "user.a", 0, "V1", 0);
    do_set(NR_lsetxattr, "lsetxattr", "/missing", 0, "user.a", 0, "V1", 0);
}

GEN(fsetxattr) {
    i64 fd = sc4(NR_openat, AT_FDCWD, "/fixture/a.txt", O_RDONLY, 0);
    puts_("open /fixture/a.txt "); show("", fd);
    int n = 2 + (int)below(r, 4);
    for (int i = 0; i < n; i++) {
        i64 f = fd >= 0 ? fd : 77;
        const char *name = anyname(r);
        const char *val = anyval(r);
        u64 flags = PICK(r, 0, XATTR_CREATE, XATTR_REPLACE);
        int bad = chance(r, 8);
        puts_("fsetxattr("); puts_(f == fd ? "fd" : "77"); puts_(", ");
        if (bad) puts_("BAD"); else { putc_('"'); puts_(name); putc_('"'); }
        puts_(", v=\""); puts_(val); puts_("\", flags="); putx(flags); puts_(") = ");
        putret(bad ? sc4(NR_fsetxattr, f, BADPTR, val, flags) : sc4(NR_fsetxattr, f, name, val, flags));
        putc_('\n');
    }
    if (fd >= 0) show("close", sc1(NR_close, fd));
    show("fsetxattr(77, \"user.a\", \"V1\", 0)", sc4(NR_fsetxattr, 77, "user.a", "V1", 0));
}

GEN(getxattr) {
    char nm[32];
    /* set known attributes first so getxattr has something to find */
    do_set(NR_setxattr, "setxattr", "/fixture/a.txt", 0, "user.a", 0, "V1", 0);
    do_set(NR_setxattr, "setxattr", "/fixture/a.txt", 0, "trusted.b", 0, "VAL2", 0);
    int n = 2 + (int)below(r, 4);
    for (int i = 0; i < n; i++) {
        const char *p = chance(r, 60) ? "/fixture/a.txt" : xpath(r);
        const char *name = chance(r, 70) ? PICK(r, 0, 1) ? "user.a" : "trusted.b" : anyname(r);
        do_get(NR_getxattr, "getxattr", p, 0, 0, name);
    }
    do_get(NR_getxattr, "getxattr", "/missing", 0, 0, "user.a");
    do_get(NR_getxattr, "getxattr", "/fixture/a.txt", 0, 0, "nosuch.attr");
}

GEN(lgetxattr) {
    do_set(NR_lsetxattr, "lsetxattr", "/fixture/link", 0, "user.a", 0, "V1", 0);
    int n = 2 + (int)below(r, 3);
    for (int i = 0; i < n; i++) {
        const char *p = chance(r, 60) ? "/fixture/link" : xpath(r);
        do_get(NR_lgetxattr, "lgetxattr", p, 0, 0, chance(r, 70) ? "user.a" : anyname(r));
    }
    do_get(NR_lgetxattr, "lgetxattr", "/missing", 0, 0, "user.a");
}

GEN(fgetxattr) {
    i64 fd = sc4(NR_openat, AT_FDCWD, "/fixture/a.txt", O_RDONLY, 0);
    puts_("open /fixture/a.txt "); show("", fd);
    if (fd >= 0) {
        do_set(NR_setxattr, "setxattr", "/fixture/a.txt", 0, "user.a", 0, "V1", 0);
        do_get(NR_fgetxattr, "fgetxattr", 0, 1, fd, "user.a");
        do_get(NR_fgetxattr, "fgetxattr", 0, 1, fd, "nosuch.attr");
        show("close", sc1(NR_close, fd));
    }
    do_get(NR_fgetxattr, "fgetxattr", 0, 1, 77, "user.a");
}

/* listxattr-ish: ask the size, then read the names and print them sorted. */
static void do_list(i64 nr, const char *what, const char *path, int byfd, i64 fd) {
    static u8 buf[512];
    i64 need = byfd ? sc3(nr, fd, 0, 0) : sc3(nr, path, 0, 0);
    puts_(what); puts_("(size=0) = "); putret(need); putc_('\n');
    static char names[32][40];
    int cnt = 0;
    if (need > 0) {
        memset_(buf, 0, sizeof buf);
        size_t sz = sizeof buf;
        i64 got = byfd ? sc3(nr, fd, buf, sz) : sc3(nr, path, buf, sz);
        puts_(what); puts_("(buf) = "); putret(got);
        if (got > 0) {
            for (i64 off = 0; off < got && cnt < 32;) {
                const char *nm = (const char *)buf + off;
                size_t L = strlen_(nm);
                if (L > 39) L = 39;
                for (size_t k = 0; k < L; k++) names[cnt][k] = nm[k];
                names[cnt][L] = 0;
                cnt++;
                off += (i64)L + 1;
            }
            /* insertion sort by name: storage order is not the contract */
            for (int a = 1; a < cnt; a++)
                for (int b = a; b > 0; b++) {
                    int c = 0; const char *x = names[b - 1], *y = names[b];
                    while (*x && *x == *y) { x++; y++; }
                    c = (u8)*x - (u8)*y;
                    if (c <= 0) break;
                    char t[40];
                    for (int k = 0; k < 40; k++) { t[k] = names[b - 1][k]; names[b - 1][k] = names[b][k]; names[b][k] = t[k]; }
                }
            for (int a = 0; a < cnt; a++) { if (a) putc_(' '); puts_(names[a]); }
        }
        putc_('\n');
    }
}

GEN(listxattr) {
    char nm[32];
    do_set(NR_setxattr, "setxattr", "/fixture/a.txt", 0, "user.a", 0, "V1", 0);
    do_set(NR_setxattr, "setxattr", "/fixture/a.txt", 0, "trusted.b", 0, "VAL2", 0);
    do_set(NR_setxattr, "setxattr", "/fixture/dir", 0, "user.a", 0, "V1", 0);
    int n = 2 + (int)below(r, 4);
    for (int i = 0; i < n; i++) {
        const char *p = chance(r, 60) ? (chance(r, 50) ? "/fixture/a.txt" : "/fixture/dir") : xpath(r);
        do_list(NR_listxattr, "listxattr", p, 0, 0);
    }
    (void)fresh(r, nm, sizeof nm);
    do_list(NR_listxattr, "listxattr", "/missing", 0, 0);
    do_list(NR_listxattr, "listxattr", "/fixture/empty", 0, 0);
}

GEN(llistxattr) {
    do_set(NR_lsetxattr, "lsetxattr", "/fixture/link", 0, "user.a", 0, "V1", 0);
    int n = 2 + (int)below(r, 3);
    for (int i = 0; i < n; i++) {
        const char *p = chance(r, 60) ? "/fixture/link" : xpath(r);
        do_list(NR_llistxattr, "llistxattr", p, 0, 0);
    }
    do_list(NR_llistxattr, "llistxattr", "/missing", 0, 0);
}

GEN(flistxattr) {
    i64 fd = sc4(NR_openat, AT_FDCWD, "/fixture/a.txt", O_RDONLY, 0);
    puts_("open /fixture/a.txt "); show("", fd);
    if (fd >= 0) {
        do_set(NR_setxattr, "setxattr", "/fixture/a.txt", 0, "user.a", 0, "V1", 0);
        do_list(NR_flistxattr, "flistxattr", 0, 1, fd);
        show("close", sc1(NR_close, fd));
    }
    do_list(NR_flistxattr, "flistxattr", 0, 1, 77);
}

GEN(removexattr) {
    char nm[32];
    const char *p = fresh(r, nm, sizeof nm);
    do_set(NR_setxattr, "setxattr", p, 0, "user.a", 0, "V1", 0);
    show("removexattr(set, \"user.a\")", sc2(NR_removexattr, p, "user.a"));
    show("removexattr(again, \"user.a\")", sc2(NR_removexattr, p, "user.a"));
    int n = 1 + (int)below(r, 4);
    for (int i = 0; i < n; i++) {
        const char *q = chance(r, 50) ? p : xpath(r);
        puts_("removexattr(\""); puts_(q); puts_("\", \"");
        const char *name = chance(r, 60) ? "user.a" : anyname(r);
        puts_(name); puts_("\") = ");
        putret(chance(r, 8) ? sc2(NR_removexattr, BADPTR, name) : sc2(NR_removexattr, q, name));
        putc_('\n');
    }
    show("removexattr(\"/missing\", \"user.a\")", sc2(NR_removexattr, "/missing", "user.a"));
}

GEN(lremovexattr) {
    do_set(NR_lsetxattr, "lsetxattr", "/fixture/link", 0, "user.a", 0, "V1", 0);
    show("lremovexattr(link, \"user.a\")", sc2(NR_lremovexattr, "/fixture/link", "user.a"));
    show("lremovexattr(again)", sc2(NR_lremovexattr, "/fixture/link", "user.a"));
    int n = 1 + (int)below(r, 3);
    for (int i = 0; i < n; i++) {
        const char *q = chance(r, 50) ? "/fixture/link" : xpath(r);
        puts_("lremovexattr(\""); puts_(q); puts_("\", \"");
        const char *name = chance(r, 60) ? "user.a" : anyname(r);
        puts_(name); puts_("\") = ");
        putret(chance(r, 8) ? sc2(NR_lremovexattr, BADPTR, name) : sc2(NR_lremovexattr, q, name));
        putc_('\n');
    }
}

GEN(fremovexattr) {
    i64 fd = sc4(NR_openat, AT_FDCWD, "/fixture/a.txt", O_RDWR, 0);
    puts_("open /fixture/a.txt "); show("", fd);
    if (fd >= 0) {
        do_set(NR_setxattr, "setxattr", "/fixture/a.txt", 0, "user.a", 0, "V1", 0);
        puts_("fremovexattr(fd, \"user.a\") = "); putret(sc2(NR_fremovexattr, fd, "user.a")); putc_('\n');
        puts_("fremovexattr(fd, \"user.a\") again = "); putret(sc2(NR_fremovexattr, fd, "user.a")); putc_('\n');
        show("close", sc1(NR_close, fd));
    }
    show("fremovexattr(77, \"user.a\")", sc2(NR_fremovexattr, 77, "user.a"));
}