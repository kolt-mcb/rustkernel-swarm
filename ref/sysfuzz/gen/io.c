/* I/O-control, page-cache and splice-pipe syscalls, run against the fixture
 * tree the harness puts in the initramfs (rootfs) plus fresh files under
 * /scratch (also rootfs):
 *   /fixture/a.txt  /fixture/b.bin  /fixture/empty  /fixture/link -> a.txt
 *   /fixture/dir/   /scratch/ (writable)
 *
 * Only return values, errno names, file-status flags and lengths are
 * printed -- never addresses, inode numbers, mount ids beyond the kernel's
 * own return value, file-handle bytes, times or anything else that could
 * differ between runs. File-handle bytes are opaque, filesystem-specific
 * encodings that may embed inode generation numbers, so generators print
 * only the handle LENGTH the kernel reports, never the bytes.
 *
 * Every answer -- 0, ENOTTY, EINVAL, EBADF, EOPNOTSUPP, ENOKEY ... -- is
 * printed as-is; the parity list only asks that the answer is the same on
 * every run of the same kernel. */
#define O_RDONLY 0
#define O_WRONLY 1
#define O_RDWR 2
#define O_CREAT 0100
#define O_TRUNC 01000

/* ioctl request numbers (Linux, _IO/_IOW families) */
#define I_O_GETFD 0
#define I_O_GETFL 1
#define I_O_GETSIG 7
#define I_O_GETOWN 5
#define I_O_SETFL 4
#define I_O_SETSIG 8
#define I_FIONREAD 0x541B
#define I_FIONBIO 0x5421
#define I_FIOCLEX 0x5451
#define I_FIONCLEX 0x5450
#define I_FICLONE 0x40049409
#define I_FICLONE_EXCLA 0xC004940B

/* readahead / fadvise64 advice codes */
#define R_WILLNEED 3
#define R_DONTNEED 4
#define R_RANDOM 5
#define R_NORMAL 6
#define R_SEQUENTIAL 7
#define R_NEEDDATAL 0x7001

/* fallocate modes and flags */
#define F_ALLOCATE_CONT 0
#define F_ALLOCATE_ALL 1
#define F_ALLOCATE_NONBLOCK 2
#define F_PUNCH_HOLE 3
#define F_COLLAPSE_RANGE 4
#define F_INSERT_RANGE 5
#define F_ZERO_RANGE 6

/* splice flags */
#define S_NONBLOCK 0x4000
#define S_SPLICE_F_MORE 0x04

/* vmsplice flags */
#define V_SPLICE_F_MORE 0x04
#define V_SPLICE_F_GIFT 0x08

/* name_to_handle_at flags */
#define N_HANDLE_CONNECT 1

static const char *const IPATHS[] = {
    "/fixture/a.txt", "/fixture/b.bin", "/fixture/empty", "/fixture/link", "/fixture/dir",
    "/scratch", "/", "/missing", "", "/fixture/a.txt/x",
};
#define NIPATHS (sizeof IPATHS / sizeof IPATHS[0])
static const char *ipath(rng_t *r) { return IPATHS[below(r, NIPATHS)]; }

static unsigned io_scratch_n;
/* A fresh writable file under /scratch, unique per call so cases do not
 * trip over each other's results. */
static const char *ifresh(rng_t *r, char *nm, size_t n) {
    const char *b = "/scratch/io";
    size_t k = 0;
    while (b[k] && k + 1 < n) { nm[k] = b[k]; k++; }
    nm[k++] = (char)('0' + (io_scratch_n % 10));
    io_scratch_n++;
    if (chance(r, 30)) nm[k++] = (char)('a' + below(r, 3));
    nm[k] = 0;
    i64 fd = sc4(NR_openat, -100, nm, O_WRONLY | O_CREAT, 0644);
    if (fd >= 0) sc1(NR_close, fd);
    return nm;
}

GEN(ioctl) {
    static const u64 REQ[] = { I_O_GETFD, I_O_GETFL, I_O_GETSIG, I_O_GETOWN, I_O_SETFL, I_O_SETSIG,
                               I_FIONREAD, I_FIONBIO, I_FIOCLEX, I_FIONCLEX, I_FICLONE, I_FICLONE_EXCLA };
    int n = 3 + (int)below(r, 6);
    for (int i = 0; i < n; i++) {
        const char *p = ipath(r);
        i64 fd = sc4(NR_openat, -100, p, O_RDONLY, 0);
        puts_("open(\""); puts_(p); puts_("\") = "); putret(fd); putc_('\n');
        if (fd < 0) continue;
        int m = 1 + (int)below(r, 4);
        for (int k = 0; k < m; k++) {
            u64 rq = REQ[below(r, sizeof REQ / sizeof REQ[0])];
            int which = (int)below(r, 3);
            i64 ret;
            if (which == 0) ret = sc3(NR_ioctl, fd, rq, BADPTR);            /* NULL arg */
            else if (which == 1) ret = sc3(NR_ioctl, fd, rq, 0);            /* 0 as arg */
            else { static u64 v; v = 1; ret = sc3(NR_ioctl, fd, rq, &v); }  /* points at 1 */
            puts_("ioctl(fd, "); putx(rq);
            puts_(which == 0 ? ", BAD) = " : which == 1 ? ", 0) = " : ", &1) = ");
            putret(ret); putc_('\n');
        }
        show("close", sc1(NR_close, fd));
    }
    show("ioctl(77, FIONREAD, BAD)", sc3(NR_ioctl, 77, I_FIONREAD, BADPTR));
    show("ioctl(-1, FIONREAD, BAD)", sc3(NR_ioctl, -1, I_FIONREAD, BADPTR));
    show("ioctl(fd, 99999, BAD)", sc3(NR_ioctl, sc4(NR_openat, -100, "/fixture/a.txt", O_RDONLY, 0), 99999, BADPTR));
}

GEN(readahead) {
    i64 fds[3];
    fds[0] = sc4(NR_openat, -100, "/fixture/a.txt", O_RDONLY, 0);
    fds[1] = sc4(NR_openat, -100, "/fixture/b.bin", O_RDONLY, 0);
    fds[2] = sc4(NR_openat, -100, "/fixture/dir", O_RDONLY | 0200000, 0); /* O_DIRECTORY */
    for (int i = 0; i < 3; i++) { puts_("open fd"); putu(i); show("", fds[i]); }
    int n = 3 + (int)below(r, 6);
    for (int k = 0; k < n; k++) {
        i64 fd = PICK(r, fds[0], fds[1], fds[2], 77);
        i64 off = (i64)PICK(r, 0, 1, 16, 4095, 4096, 65536, (u64)-1, 0x7fffffffffffffffull);
        u64 cnt = PICK(r, 0, 1, 17, 4096, 65536, 0xffffffffffffffffull);
        puts_("readahead(fd"); putu(fd >= 0 && fd < 3 ? (u64)(fd == fds[0] ? 0 : fd == fds[1] ? 1 : 2) : 9);
        puts_(", off="); putd(off); puts_(", count="); putu(cnt); puts_(") = ");
        putret(sc3(NR_readahead, fd, off, cnt)); putc_('\n');
    }
    for (int i = 0; i < 3; i++) if (fds[i] >= 0) show("close", sc1(NR_close, fds[i]));
}

GEN(fadvise64) {
    static const u64 ADV[] = { R_WILLNEED, R_DONTNEED, R_RANDOM, R_NORMAL, R_SEQUENTIAL, R_NEEDDATAL, 99 };
    i64 fd = sc4(NR_openat, -100, "/fixture/a.txt", O_RDONLY, 0);
    show("open", fd);
    int n = 3 + (int)below(r, 6);
    for (int k = 0; k < n; k++) {
        i64 f = chance(r, 15) ? 77 : fd;
        i64 off = (i64)PICK(r, 0, 1, 16, 4096, 65536, (u64)-1);
        i64 len = (i64)PICK(r, 0, 1, 16, 4096, 65536, (u64)-2, 0x7fffffffffffffffull);
        u64 ad = ADV[below(r, sizeof ADV / sizeof ADV[0])];
        puts_("fadvise64(fd"); puts_(f == fd ? "" : "(77)");
        puts_(", off="); putd(off); puts_(", len="); putd(len); puts_(", advice="); putu(ad);
        puts_(") = "); putret(sc4(NR_fadvise64, f, off, len, ad)); putc_('\n');
    }
    if (fd >= 0) show("close", sc1(NR_close, fd));
}

GEN(fallocate) {
    int n = 3 + (int)below(r, 5);
    for (int k = 0; k < n; k++) {
        char nm[32];
        const char *p = chance(r, 60) ? ifresh(r, nm, sizeof nm) : ipath(r);
        i64 fd = sc4(NR_openat, -100, p, O_RDWR, 0);
        puts_("open(\""); puts_(p); puts_("\") = "); putret(fd); putc_('\n');
        if (fd < 0) continue;
        int m = 1 + (int)below(r, 3);
        for (int j = 0; j < m; j++) {
            u64 mode = PICK(r, F_ALLOCATE_CONT, F_ALLOCATE_ALL, F_ALLOCATE_NONBLOCK, F_PUNCH_HOLE,
                            F_COLLAPSE_RANGE, F_INSERT_RANGE, F_ZERO_RANGE, 42);
            i64 off = (i64)PICK(r, 0, 1, 4096, 65536, (u64)-1);
            i64 len = (i64)PICK(r, 0, 1, 4096, 65536, 0x100000, (u64)-3, 0x7fffffffffffffffull);
            int bad = chance(r, 8);
            puts_("fallocate(fd, "); putu(mode); puts_(", off="); putd(off); puts_(", len="); putd(len);
            puts_(bad ? ", BAD) = " : ") = ");
            putret(bad ? sc4(NR_fallocate, fd, mode, off, BADPTR) : sc4(NR_fallocate, fd, mode, off, len));
            putc_('\n');
        }
        show("close", sc1(NR_close, fd));
    }
    show("fallocate(77, 0, 0, 4096)", sc4(NR_fallocate, 77, F_ALLOCATE_CONT, 0, 4096));
    show("fallocate(dirfd, 0, 0, 4096)", sc4(NR_fallocate, sc4(NR_openat, -100, "/fixture/dir", O_RDONLY | 0200000, 0),
                                            F_ALLOCATE_CONT, 0, 4096));
}

GEN(sync_file_range) {
    static const u64 FL[] = { 0, 1, 2, 4, 3, 0xff };
    i64 fd = sc4(NR_openat, -100, "/fixture/a.txt", O_RDWR | O_CREAT, 0644);
    if (fd >= 0) { sc3(NR_write, fd, "xyz", 3); show("close", sc1(NR_close, fd)); }
    show("open /scratch/sfr", fd);
    int n = 3 + (int)below(r, 5);
    for (int k = 0; k < n; k++) {
        i64 f = chance(r, 15) ? 77 : fd;
        i64 off = (i64)PICK(r, 0, 1, 16, 4096, (u64)-1);
        i64 nbytes = (i64)PICK(r, 0, 1, 16, 4096, 0x100000, (u64)-2);
        u64 fl = FL[below(r, sizeof FL / sizeof FL[0])];
        puts_("sync_file_range(fd"); puts_(f == fd ? "" : "(77)");
        puts_(", off="); putd(off); puts_(", nbytes="); putd(nbytes); puts_(", flags="); putx(fl);
        puts_(") = "); putret(sc4(NR_sync_file_range, f, off, nbytes, fl)); putc_('\n');
    }
}

GEN(splice) {
    int n = 3 + (int)below(r, 5);
    for (int k = 0; k < n; k++) {
        int what = (int)below(r, 4);
        i64 p[2];
        show("pipe2", sc2(NR_pipe2, p, 0));
        if (p[0] < 0) continue;
        i64 fd = sc4(NR_openat, -100, what == 3 ? "/fixture/dir" : "/fixture/a.txt", O_RDONLY, 0);
        puts_("open fd = "); putret(fd); putc_('\n');
        size_t len = (size_t)PICK(r, 0, 1, 8, 64, 4096);
        u64 fl = PICK(r, 0, S_NONBLOCK, S_SPLICE_F_MORE, S_NONBLOCK | S_SPLICE_F_MORE);
        i64 ret;
        if (what == 0) {            /* file -> pipe */
            if (fd >= 0) sc3(NR_write, p[1], "0123456789abcdef", 16);
            ret = sc6(NR_splice, fd, (i64)(i64)-1, p[0], (i64)(i64)-1, (i64)len, (i64)fl);
            puts_("splice(file->pipe) = "); putret(ret); putc_('\n');
            static u8 rb[64]; memset_(rb, 0, sizeof rb);
            i64 got = sc3(NR_read, p[0], rb, sizeof rb);
            puts_("read(pipe) = "); putret(got);
            if (got > 0) { puts_(" "); puthex_bytes(rb, (size_t)got); }
            putc_('\n');
        } else if (what == 1) {     /* pipe -> pipe */
            sc3(NR_write, p[1], "abcdefgh", 8);
            ret = sc6(NR_splice, p[0], (i64)(i64)-1, p[1], (i64)(i64)-1, (i64)len, (i64)fl);
            puts_("splice(pipe->pipe) = "); putret(ret); putc_('\n');
        } else if (what == 2) {     /* pipe -> file */
            char nm[32];
            const char *fp = ifresh(r, nm, sizeof nm);
            i64 ff = sc4(NR_openat, -100, fp, O_RDWR | O_CREAT, 0644);
            puts_("open(\""); puts_(fp); puts_("\") = "); putret(ff); putc_('\n');
            sc3(NR_write, p[1], "wxyz", 4);
            ret = sc6(NR_splice, p[0], (i64)(i64)-1, ff, (i64)(i64)-1, (i64)len, (i64)fl);
            puts_("splice(pipe->file) = "); putret(ret); putc_('\n');
            if (ff >= 0) show("close", sc1(NR_close, ff));
        } else {                    /* bad fd / bad args */
            ret = sc6(NR_splice, 77, (i64)(i64)-1, p[0], (i64)(i64)-1, (i64)len, (i64)fl);
            puts_("splice(77->pipe) = "); putret(ret); putc_('\n');
            ret = sc6(NR_splice, p[0], (i64)(i64)-1, p[1], (i64)(i64)-1, 0, (i64)fl);
            puts_("splice(pipe->pipe, len=0) = "); putret(ret); putc_('\n');
            ret = sc6(NR_splice, BADPTR, (i64)(i64)-1, p[1], (i64)(i64)-1, (i64)len, (i64)fl);
            puts_("splice(BAD->pipe) = "); putret(ret); putc_('\n');
        }
        if (fd >= 0) show("close", sc1(NR_close, fd));
        show("close p0", sc1(NR_close, p[0]));
        show("close p1", sc1(NR_close, p[1]));
    }
}

GEN(tee) {
    int n = 3 + (int)below(r, 5);
    for (int k = 0; k < n; k++) {
        i64 a[2], b[2];
        show("pipe2 A", sc2(NR_pipe2, a, 0));
        show("pipe2 B", sc2(NR_pipe2, b, 0));
        if (a[0] < 0 || b[0] < 0) continue;
        sc3(NR_write, a[1], "tee-me", 6);
        size_t len = (size_t)PICK(r, 0, 1, 4, 6, 64);
        u64 fl = PICK(r, 0, S_NONBLOCK, S_SPLICE_F_MORE);
        puts_("tee(A->B, len="); putu(len); puts_(", flags="); putx(fl); puts_(") = ");
        putret(sc6(NR_tee, a[0], (i64)(i64)-1, b[1], (i64)(i64)-1, (i64)len, (i64)fl)); putc_('\n');
        static u8 rb[64]; memset_(rb, 0xee, sizeof rb);
        i64 got = sc3(NR_read, b[0], rb, sizeof rb);
        puts_("read(B) = "); putret(got);
        if (got > 0) { puts_(" "); puthex_bytes(rb, (size_t)got); }
        putc_('\n');
        got = sc3(NR_read, a[0], rb, sizeof rb);
        puts_("read(A) = "); putret(got);
        if (got > 0) { puts_(" "); puthex_bytes(rb, (size_t)got); }
        putc_('\n');
        if (chance(r, 30)) {
            puts_("tee(B->77) = ");
            putret(sc6(NR_tee, b[0], (i64)(i64)-1, 77, (i64)(i64)-1, (i64)len, (i64)fl)); putc_('\n');
        }
        show("close a0", sc1(NR_close, a[0]));
        show("close a1", sc1(NR_close, a[1]));
        show("close b0", sc1(NR_close, b[0]));
        show("close b1", sc1(NR_close, b[1]));
    }
}

GEN(vmsplice) {
    static u8 vbuf[128];
    int n = 3 + (int)below(r, 5);
    for (int k = 0; k < n; k++) {
        i64 p[2];
        show("pipe2", sc2(NR_pipe2, p, 0));
        if (p[0] < 0) continue;
        int segs = 1 + (int)below(r, 3);
        for (int s = 0; s < segs; s++) {
            size_t l = (size_t)PICK(r, 0, 1, 8, 32, 128);
            for (size_t z = 0; z < l; z++) vbuf[z] = (u8)('a' + (u32)(z % 26));
            i64 off = (i64)PICK(r, 0, 4, 16);
            u64 fl = PICK(r, 0, V_SPLICE_F_MORE, V_SPLICE_F_GIFT, V_SPLICE_F_MORE | V_SPLICE_F_GIFT);
            /* iovec {base, len} laid out by hand: no libc struct help here */
            static u64 iov_base, iov_len;
            iov_base = (u64)(vbuf + off); iov_len = l;
            int bad = chance(r, 10);
            if (bad) iov_base = 0x10;
            puts_("vmsplice(fd, segs="); putu(segs); puts_(", off="); putu((u64)off);
            puts_(", len="); putu(l); puts_(bad ? ", BAD) = " : ", flags="); putx(fl); puts_(bad ? "" : ") = ");
            putret(bad ? sc4(NR_vmsplice, p[1], BADPTR, 1, fl)
                       : sc4(NR_vmsplice, p[1], &iov_base, 1, fl));
            putc_('\n');
        }
        static u8 rb[256]; memset_(rb, 0, sizeof rb);
        i64 got = sc3(NR_read, p[0], rb, sizeof rb);
        puts_("read(pipe) = "); putret(got);
        if (got > 0) { puts_(" "); puthex_bytes(rb, (size_t)got); }
        putc_('\n');
        show("close p0", sc1(NR_close, p[0]));
        show("close p1", sc1(NR_close, p[1]));
    }
    show("vmsplice(77, BAD, 1, 0)", sc4(NR_vmsplice, 77, BADPTR, 1, 0));
}

GEN(name_to_handle_at) {
    int n = 3 + (int)below(r, 5);
    for (int k = 0; k < n; k++) {
        static u8 hbuf[256];
        static u32 hlen32;
        static u64 pad64;
        static i32 mntid;
        memset_(hbuf, 0, sizeof hbuf);
        memset_(&pad64, 0, sizeof pad64);
        hlen32 = (u32)PICK(r, 0, 8, 16, 32, 128, 256);
        /* struct file_handle { u32 handle_bytes; int handle_type; unsigned char f_handle[]; } */
        u32 *hb = (u32 *)hbuf;
        i32 *ht = (i32 *)(hbuf + 4);
        *hb = hlen32; *ht = 0;
        const char *p = ipath(r);
        u64 fl = PICK(r, 0, N_HANDLE_CONNECT);
        i64 dfd = chance(r, 15) ? 77 : -100;
        puts_("name_to_handle_at(dfd"); puts_(dfd == -100 ? "" : "(77)");
        puts_(", \""); puts_(p); puts_("\", size="); putu(hlen32);
        puts_(", flags="); putx(fl); puts_(") = ");
        i64 ret = sc5(NR_name_to_handle_at, dfd, p, hbuf, &mntid, fl);
        putret(ret); putc_('\n');
        if (ret == 0) {
            puts_("  handle_bytes="); putu(hlen32);
            puts_(" handle_type="); putd(*ht);
            puts_(" mount_id_ok="); putu(mntid >= 0 ? 1 : 0);
            putc_('\n');
        }
    }
    {   /* the empty-path / CONNECT case on a fresh scratch file */
        static u8 hbuf[256];
        static i32 mntid;
        char nm[32];
        const char *p = ifresh(r, nm, sizeof nm);
        i64 fd = sc4(NR_openat, -100, p, O_RDONLY, 0);
        puts_("open(\""); puts_(p); puts_("\") = "); putret(fd); putc_('\n');
        if (fd >= 0) {
            u32 *hb = (u32 *)hbuf;
            hb[0] = 128; ((i32 *)(hbuf + 4))[0] = 0;
            puts_("name_to_handle_at(fd, \"\", 128, CONNECT) = ");
            putret(sc5(NR_name_to_handle_at, fd, "", hbuf, &mntid, N_HANDLE_CONNECT));
            putc_('\n');
            show("close", sc1(NR_close, fd));
        }
    }
}

GEN(open_by_handle_at) {
    int n = 2 + (int)below(r, 4);
    for (int k = 0; k < n; k++) {
        static u8 hbuf[256];
        static i32 mntid;
        i64 mfd = sc4(NR_openat, -100, "/fixture/dir", O_RDONLY | 0200000, 0);
        puts_("open mount fd = "); putret(mfd); putc_('\n');
        if (mfd < 0) continue;
        u32 *hb = (u32 *)hbuf;
        i32 *ht = (i32 *)(hbuf + 4);
        hb[0] = (u32)PICK(r, 0, 8, 16, 128);
        ht[0] = (i32)PICK(r, 0, 1);
        memset_(hbuf + 8, 0x5a, 64); /* opaque filler: never real handle bytes */
        u64 fl = PICK(r, 0, N_HANDLE_CONNECT);
        puts_("open_by_handle_at(mntid_ok="); putu(mfd >= 0 ? 1 : 0);
        puts_(", hbytes="); putu(hb[0]); puts_(", type="); putd(ht[0]);
        puts_(", flags="); putx(fl); puts_(") = ");
        putret(sc3(NR_open_by_handle_at, mfd, hbuf, fl)); putc_('\n');
        /* one real round trip: get a handle, then open it again */
        if (chance(r, 50)) {
            hb[0] = 128; ht[0] = 0;
            memset_(hbuf + 8, 0, 248);
            i64 g = sc5(NR_name_to_handle_at, -100, "/fixture/a.txt", hbuf, &mntid, 0);
            puts_("name_to_handle_at(a.txt) = "); putret(g); putc_('\n');
            if (g == 0) {
                puts_("open_by_handle_at(real handle) = ");
                putret(sc3(NR_open_by_handle_at, mfd, hbuf, 0)); putc_('\n');
            }
        }
        show("close", sc1(NR_close, mfd));
    }
    show("open_by_handle_at(77, BAD, 0)", sc3(NR_open_by_handle_at, 77, BADPTR, 0));
}