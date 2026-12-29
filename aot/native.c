/* Native code linked into the AOT product. No ELF loader or separate runtime. */
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <limits.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/time.h>
#include <sys/utsname.h>
#include <time.h>
#include <pthread.h>
#include <stdlib.h>
#include <crt_externs.h>
#ifdef __APPLE__
#include <dlfcn.h>
#endif

struct tlv { void *(*address)(struct tlv *); uintptr_t key, offset; };
extern struct tlv aot_tls_descriptor;
#ifndef AOT_STANDALONE_RUNTIME
extern void g___ctype_init(void);
#ifdef __x86_64__
extern void g___libc_early_init(int);
#endif
extern unsigned char g___libc_single_threaded;
extern unsigned char g___environ[];
#endif
/* AOT_CORE_INIT_DECLS */
static _Thread_local int aot_thread_initialized;
static _Thread_local uint32_t aot_thread_tid;

uintptr_t aot_import___stack_chk_guard = 0x51a7603952b34800;
uintptr_t aot_import___pointer_chk_guard = 0x91c57380ea2764bc;
unsigned char aot_import__rtld_global_ro[0x10000];
unsigned char aot_import__rtld_global[0x10000];
char **aot_import__dl_argv;
int aot_import___libc_enable_secure;
void *aot_import___libc_stack_end;
#ifndef AOT_RSEQ_OFFSET
#define AOT_RSEQ_OFFSET 0xf00
#endif
#ifdef __x86_64__
ptrdiff_t aot_import___rseq_offset = AOT_RSEQ_OFFSET;
/* AOT_XSAVE_CODE */
#else
ptrdiff_t aot_import___rseq_offset = -0xf00;
#endif
unsigned int aot_import___rseq_size;
unsigned int aot_import___rseq_flags;
#ifdef __x86_64__
static uintptr_t auxiliary[] = {6, 4096, 16, 0, 26, 0, 0, 0};
#else
static uintptr_t auxiliary[] = {6, 16384, 16, 0, 26, 0, 0, 0};
#endif

#ifndef AOT_TID_OFFSET
#define AOT_TID_OFFSET 0x670
#endif
#ifndef AOT_TLS_TP_OFFSET
#define AOT_TLS_TP_OFFSET 0x1000
#endif

void *aot_thread_pointer(void) {
    unsigned char *tp = (unsigned char *)aot_tls_descriptor.address(&aot_tls_descriptor) + AOT_TLS_TP_OFFSET;
    if (!aot_thread_initialized) {
        aot_thread_initialized = 1;
        uint64_t tid;
        if (pthread_main_np()) tid = (uint64_t)getpid();
        else {
            pthread_threadid_np(NULL, &tid);
#ifndef AOT_STANDALONE_RUNTIME
            __atomic_store_n(&g___libc_single_threaded, 0, __ATOMIC_RELAXED);
#endif
        }
        aot_thread_tid = (uint32_t)(tid & 0x3fffffff);
#ifdef __x86_64__
        /* Variant II x86-64 TCB: %fs:0 is TP, %fs:0x10 is pthread_self(),
         * %fs:0x28 is the stack canary, %fs:0x30 is the pointer guard,
         * %fs:AOT_TID_OFFSET is tid, and %fs:0xf00+4 is rseq cpu_id (-1). */
        *(void **)tp = tp;
        *(void **)(tp + 0x10) = tp;
        *(uintptr_t *)(tp + 0x28) = aot_import___stack_chk_guard;
        *(uintptr_t *)(tp + 0x30) = aot_import___pointer_chk_guard;
#ifndef AOT_STANDALONE_RUNTIME
        *(uint32_t *)(tp + AOT_TID_OFFSET) = aot_thread_tid;
#endif
        *(int32_t *)(tp + AOT_RSEQ_OFFSET + 4) = -1;
#else
        /* The pthread descriptor precedes TP; tid sits at TP - AOT_TID_OFFSET.
         * Recursive mutexes require a nonzero thread ID. Mark rseq cpu_id as
         * uninitialized (-1) in unused pre-TCB space (clear of x18 at -0x1000
         * and struct pthread above -0x800) so glibc takes its fallback path. */
        *(uint32_t *)(tp - AOT_TID_OFFSET) = aot_thread_tid;
        *(int32_t *)(tp - 0xf00 + 4) = -1;
#endif
#ifndef AOT_STANDALONE_RUNTIME
        /* The original glibc initializer fills its own ctype TLS slots. */
        g___ctype_init();
#endif
    }
    return tp;
}
static uint32_t aot_current_tid(void) {
    aot_thread_pointer();
    return aot_thread_tid;
}
void *aot_import___tls_get_addr(const uintptr_t *index) {
    if (index[0] != 1) __builtin_trap();
    return (unsigned char *)aot_thread_pointer()+16+index[1];
}
/* AOT_TUNABLE_CODE */
int aot_import___tunable_is_initialized(void) { return 0; }
void aot_import__dl_audit_preinit(void) {}
void *aot_import__dl_find_dso_for_object(void *address) { (void)address; return NULL; }
int aot_import__dl_catch_exception(void *exception, void (*operation)(void *), void *argument) {
    (void)exception; operation(argument); return 0;
}
void aot_import__dl_signal_error(void) { __builtin_trap(); }
void aot_import__dl_signal_exception(void) { __builtin_trap(); }
void aot_import__dl_audit_symbind_alt(void) { __builtin_trap(); }
void aot_import__dl_deallocate_tls(void) { __builtin_trap(); }
void aot_import__dl_allocate_tls(void) { __builtin_trap(); }
void aot_import__dl_allocate_tls_init(void) { __builtin_trap(); }
void aot_import__dl_rtld_di_serinfo(void) { __builtin_trap(); }
void aot_import___nptl_change_stack_perm(void) { __builtin_trap(); }
__attribute__((noreturn)) void aot_import__dl_fatal_printf(const char *fmt, ...) { (void)fmt; __builtin_trap(); }

__attribute__((constructor)) static void aot_initialize(void) {
#ifdef __x86_64__
    aot_init_xsave();
    *(uintptr_t *)(aot_import__rtld_global_ro+24) = 4096;
    *(uint64_t *)(aot_import__rtld_global_ro+0x1e0) = 0x8000;
    *(uint64_t *)(aot_import__rtld_global_ro+0x1e8) = 0x100000;
    *(uint64_t *)(aot_import__rtld_global_ro+0x1f0) = 0x100000;
    *(uint64_t *)(aot_import__rtld_global_ro+0x1f8) = 0x100000;
    *(uint64_t *)(aot_import__rtld_global_ro+0x200) = 0x100000;
    *(uint64_t *)(aot_import__rtld_global_ro+0x208) = 0x100000;
    *(uint64_t *)(aot_import__rtld_global_ro+0x210) = 0x100000;
#ifdef AOT_TLS_STATIC_SIZE_OFFSET
    *(uint64_t *)(aot_import__rtld_global_ro+AOT_TLS_STATIC_SIZE_OFFSET) = 0x1000;
    *(uint64_t *)(aot_import__rtld_global_ro+AOT_TLS_STATIC_ALIGN_OFFSET) = 64;
#endif
#else
    *(uintptr_t *)(aot_import__rtld_global_ro+24) = 16384;
#endif
    *(uintptr_t *)(aot_import__rtld_global_ro+104) = (uintptr_t)auxiliary;
    *(uint32_t *)(aot_import__rtld_global_ro+120) = 64;
    aot_import__dl_argv = *_NSGetArgv();
#ifndef AOT_STANDALONE_RUNTIME
    *(char ***)g___environ = *_NSGetEnviron();
    g___libc_single_threaded = 1;
#endif
    aot_thread_pointer();
#if defined(__x86_64__) && !defined(AOT_STANDALONE_RUNTIME) && defined(AOT_TLS_STATIC_SIZE_OFFSET)
    g___libc_early_init(1);
#endif
    int argc = *_NSGetArgc();
    char **argv = *_NSGetArgv(), **env = *_NSGetEnviron();
    (void)argc; (void)argv; (void)env;
/* AOT_CORE_INIT_CALLS */
/* BUNDLE_INIT */
}

static int aot_linux_errno(int error) {
    switch (error) {
#define E(host, linux) case host: return linux;
        E(EPERM,1) E(ENOENT,2) E(ESRCH,3) E(EINTR,4) E(EIO,5) E(ENXIO,6)
        E(E2BIG,7) E(ENOEXEC,8) E(EBADF,9) E(ECHILD,10) E(EAGAIN,11)
        E(ENOMEM,12) E(EACCES,13) E(EFAULT,14) E(EBUSY,16) E(EEXIST,17)
        E(EXDEV,18) E(ENODEV,19) E(ENOTDIR,20) E(EISDIR,21) E(EINVAL,22)
        E(ENFILE,23) E(EMFILE,24) E(ENOTTY,25) E(ETXTBSY,26) E(EFBIG,27) E(ENOSPC,28)
        E(ESPIPE,29) E(EROFS,30) E(EMLINK,31) E(EPIPE,32) E(EDOM,33)
        E(ERANGE,34) E(EDEADLK,35) E(ENAMETOOLONG,36) E(ENOLCK,37)
        E(ENOSYS,38) E(ENOTEMPTY,39) E(ELOOP,40) E(EOVERFLOW,75)
        E(ENOTSOCK,88) E(EDESTADDRREQ,89) E(EMSGSIZE,90) E(EPROTOTYPE,91)
        E(ENOPROTOOPT,92) E(EPROTONOSUPPORT,93) E(EOPNOTSUPP,95)
#if defined(ENOTSUP) && ENOTSUP != EOPNOTSUPP
        E(ENOTSUP,95)
#endif
        E(EAFNOSUPPORT,97) E(EADDRINUSE,98) E(EADDRNOTAVAIL,99)
        E(ENETDOWN,100) E(ENETUNREACH,101) E(ECONNABORTED,103)
        E(ECONNRESET,104) E(ENOBUFS,105) E(EISCONN,106) E(ENOTCONN,107)
        E(ETIMEDOUT,110) E(ECONNREFUSED,111) E(EHOSTUNREACH,113)
        E(EALREADY,114) E(EINPROGRESS,115) E(EDQUOT,122) E(ECANCELED,125)
#undef E
        default: return 38;
    }
}
static long aot_result(long result) { return result == -1 ? -aot_linux_errno(errno) : result; }
static int aot_dirfd(long dir) {
    /* Linux passes dirfd as a 32-bit int; raw wrappers may zero-extend -100 to 0xffffff9c. */
    return (int)dir == -100 ? AT_FDCWD : (int)dir;
}
static int aot_open_flags(int flags) {
#ifdef __x86_64__
    /* Linux x86-64 fcntl bit values (O_DIRECTORY=0200000, O_NOFOLLOW=0400000, O_LARGEFILE=0100000). */
    const int supported = 3|0100|0200|0400|01000|02000|04000|0100000|0200000|0400000|02000000;
#else
    /* Linux AArch64 fcntl bit values (asm-generic/fcntl.h + arch/arm64). */
    const int supported = 3|0100|0200|0400|01000|02000|04000|040000|0100000|0400000|02000000;
#endif
    if ((flags & ~supported) || (flags & 3) == 3) return -1;
    int native = flags & 3;
    if (flags & 0100) native |= O_CREAT;
    if (flags & 0200) native |= O_EXCL;
    if (flags & 0400) native |= O_NOCTTY;
    if (flags & 01000) native |= O_TRUNC;
    if (flags & 02000) native |= O_APPEND;
    if (flags & 04000) native |= O_NONBLOCK;
#ifdef __x86_64__
    if (flags & 0200000) native |= O_DIRECTORY;
    if (flags & 0400000) native |= O_NOFOLLOW;
#else
    if (flags & 040000) native |= O_DIRECTORY;
    if (flags & 0100000) native |= O_NOFOLLOW;
    /* 0400000 is Linux arm64 O_LARGEFILE, a no-op on 64-bit platforms. */
#endif
    if (flags & 02000000) native |= O_CLOEXEC;
    return native;
}
static long aot_openat(long dir, long path, long flags, long mode) {
    int native = aot_open_flags((int)flags);
    if (native < 0) return -22;
    return aot_result(openat(aot_dirfd(dir), (const char *)path, native, (unsigned)mode));
}
static long aot_getcwd(long buffer, long size) {
    if (!buffer) return -14;
    if (size == 0) return -34;
    if (size < 0) return -22;
    if (!getcwd((char *)buffer, (size_t)size)) return -aot_linux_errno(errno);
    return (long)(strlen((const char *)buffer) + 1);
}
static long aot_readlinkat(long dir, long path, long buffer, long size) {
    if (!path || !buffer) return -14;
    if ((int)size <= 0) return -22;
    return aot_result(readlinkat(aot_dirfd(dir), (const char *)path, (char *)buffer, (size_t)(int)size));
}
static long aot_dup3(long oldfd, long newfd, long flags) {
    if (oldfd == newfd || (flags & ~02000000L)) return -22;
    int fd = dup2((int)oldfd, (int)newfd);
    if (fd == -1) return -aot_linux_errno(errno);
    if (flags & 02000000L) {
        if (fcntl(fd, F_SETFD, FD_CLOEXEC) == -1) return -aot_linux_errno(errno);
    }
    return fd;
}
static long aot_fcntl(long fd, long cmd, long arg) {
    switch (cmd) {
        case 0: return aot_result(fcntl((int)fd, F_DUPFD, (int)arg));
        case 1: return aot_result(fcntl((int)fd, F_GETFD));
        case 2: return aot_result(fcntl((int)fd, F_SETFD, (int)arg));
        case 3: {
            int native = fcntl((int)fd, F_GETFL);
            if (native == -1) return -aot_linux_errno(errno);
            int linux_flags = native & O_ACCMODE;
            if (native & O_APPEND) linux_flags |= 02000;
            if (native & O_NONBLOCK) linux_flags |= 04000;
            return linux_flags;
        }
        case 4: {
            int cur = fcntl((int)fd, F_GETFL);
            if (cur == -1) return -aot_linux_errno(errno);
            int next = cur & ~(O_APPEND | O_NONBLOCK);
            if (arg & 02000) next |= O_APPEND;
            if (arg & 04000) next |= O_NONBLOCK;
            return aot_result(fcntl((int)fd, F_SETFL, next));
        }
        case 1030: return aot_result(fcntl((int)fd, F_DUPFD_CLOEXEC, (int)arg));
        default: return -22;
    }
}
static long aot_pipe2(long fds_ptr, long flags) {
    if (!fds_ptr) return -14;
    if (flags & ~(02000000L | 04000L)) return -22;
    int fds[2];
    if (pipe(fds) == -1) return -aot_linux_errno(errno);
    for (int i = 0; i < 2; i++) {
        if ((flags & 02000000L) && fcntl(fds[i], F_SETFD, FD_CLOEXEC) == -1) {
            int err = errno;
            close(fds[0]); close(fds[1]);
            return -aot_linux_errno(err);
        }
        if (flags & 04000L) {
            int fl = fcntl(fds[i], F_GETFL);
            if (fl == -1 || fcntl(fds[i], F_SETFL, fl | O_NONBLOCK) == -1) {
                int err = errno;
                close(fds[0]); close(fds[1]);
                return -aot_linux_errno(err);
            }
        }
    }
    ((int *)fds_ptr)[0] = fds[0];
    ((int *)fds_ptr)[1] = fds[1];
    return 0;
}
#ifdef __x86_64__
struct linux_stat {
    uint64_t st_dev;
    uint64_t st_ino;
    uint64_t st_nlink;
    uint32_t st_mode;
    uint32_t st_uid;
    uint32_t st_gid;
    uint32_t pad0;
    uint64_t st_rdev;
    int64_t  st_size;
    int64_t  st_blksize;
    int64_t  st_blocks;
    int64_t  st_atime_s;
    int64_t  st_atime_ns;
    int64_t  st_mtime_s;
    int64_t  st_mtime_ns;
    int64_t  st_ctime_s;
    int64_t  st_ctime_ns;
    int64_t  pad1[3];
};
_Static_assert(sizeof(struct linux_stat) == 144, "x86-64 struct stat must be 144 bytes");
#else
struct linux_stat {
    uint64_t st_dev;
    uint64_t st_ino;
    uint32_t st_mode;
    uint32_t st_nlink;
    uint32_t st_uid;
    uint32_t st_gid;
    uint64_t st_rdev;
    uint64_t pad1;
    int64_t  st_size;
    int32_t  st_blksize;
    int32_t  pad2;
    int64_t  st_blocks;
    int64_t  st_atime_s;
    int64_t  st_atime_ns;
    int64_t  st_mtime_s;
    int64_t  st_mtime_ns;
    int64_t  st_ctime_s;
    int64_t  st_ctime_ns;
    uint32_t pad3[2];
};
_Static_assert(sizeof(struct linux_stat) == 128, "AArch64 struct stat must be 128 bytes");
#endif
static void aot_fill_linux_stat(struct linux_stat *dst, const struct stat *src) {
    memset(dst, 0, sizeof(*dst));
    dst->st_dev = (uint64_t)src->st_dev;
    dst->st_ino = (uint64_t)src->st_ino;
    dst->st_mode = (uint32_t)src->st_mode;
    dst->st_nlink = (uint32_t)src->st_nlink;
    dst->st_uid = (uint32_t)src->st_uid;
    dst->st_gid = (uint32_t)src->st_gid;
    dst->st_rdev = (uint64_t)src->st_rdev;
    dst->st_size = (int64_t)src->st_size;
    dst->st_blksize = (int32_t)src->st_blksize;
    dst->st_blocks = (int64_t)src->st_blocks;
#ifdef __APPLE__
    dst->st_atime_s = src->st_atimespec.tv_sec;
    dst->st_atime_ns = src->st_atimespec.tv_nsec;
    dst->st_mtime_s = src->st_mtimespec.tv_sec;
    dst->st_mtime_ns = src->st_mtimespec.tv_nsec;
    dst->st_ctime_s = src->st_ctimespec.tv_sec;
    dst->st_ctime_ns = src->st_ctimespec.tv_nsec;
#else
    dst->st_atime_s = src->st_atim.tv_sec;
    dst->st_atime_ns = src->st_atim.tv_nsec;
    dst->st_mtime_s = src->st_mtim.tv_sec;
    dst->st_mtime_ns = src->st_mtim.tv_nsec;
    dst->st_ctime_s = src->st_ctim.tv_sec;
    dst->st_ctime_ns = src->st_ctim.tv_nsec;
#endif
}
static long aot_fstat(long fd, long out) {
    if (!out) return -14;
    struct stat st;
    if (fstat((int)fd, &st) == -1) return -aot_linux_errno(errno);
    aot_fill_linux_stat((struct linux_stat *)out, &st);
    return 0;
}
static long aot_newfstatat(long dir, long path, long out, long flags) {
    if (!path || !out) return -14;
    /* Accept AT_SYMLINK_NOFOLLOW (0x100), AT_NO_AUTOMOUNT (0x800, no-op), AT_EMPTY_PATH (0x1000). */
    if (flags & ~(0x100L | 0x800L | 0x1000L)) return -22;
    struct stat st;
    int rc;
    int native_dir = aot_dirfd(dir);
    if ((flags & 0x1000L) && *(const char *)path == '\0') {
        if ((int)dir == -100) rc = fstatat(AT_FDCWD, ".", &st, 0);
        else rc = fstat(native_dir, &st);
    } else {
        int native_flags = (flags & 0x100L) ? AT_SYMLINK_NOFOLLOW : 0;
        rc = fstatat(native_dir, (const char *)path, &st, native_flags);
    }
    if (rc == -1) return -aot_linux_errno(errno);
    aot_fill_linux_stat((struct linux_stat *)out, &st);
    return 0;
}
static long aot_faccessat(long dir, long path, long mode, long flags) {
    if (!path) return -14;
    if (flags & ~(0x100L | 0x200L)) return -22;
    int native_flags = 0;
    if (flags & 0x100L) native_flags |= AT_SYMLINK_NOFOLLOW;
    if (flags & 0x200L) native_flags |= AT_EACCESS;
    return aot_result(faccessat(aot_dirfd(dir), (const char *)path, (int)mode, native_flags));
}
static long aot_unlinkat(long dir, long path, long flags) {
    if (!path) return -14;
    if (flags & ~0x200L) return -22;
    int native_dir = aot_dirfd(dir);
    int rc = unlinkat(native_dir, (const char *)path, (flags & 0x200L) ? AT_REMOVEDIR : 0);
    if (rc == -1) {
        int err = errno;
        /* Darwin returns EPERM when unlinking a directory without AT_REMOVEDIR;
         * Linux returns EISDIR, which glibc's remove() relies on to fall back to rmdir. */
        if (err == EPERM && !(flags & 0x200L)) {
            struct stat st;
            if (fstatat(native_dir, (const char *)path, &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISDIR(st.st_mode))
                return -21;
        }
        return -aot_linux_errno(err);
    }
    return 0;
}
static long aot_renameat2(long olddir, long oldpath, long newdir, long newpath, long flags) {
    if (!oldpath || !newpath) return -14;
    if (flags) return -38;
    return aot_result(renameat(aot_dirfd(olddir), (const char *)oldpath,
                               aot_dirfd(newdir), (const char *)newpath));
}
static void aot_copy_cstr(char *dst, size_t capacity, const char *src) {
    size_t len = strnlen(src, capacity - 1);
    memcpy(dst, src, len);
    dst[len] = '\0';
}
static long aot_uname(long out) {
    if (!out) return -14;
    struct utsname host;
    if (uname(&host) == -1) return -aot_linux_errno(errno);
    struct linux_utsname {
        char sysname[65], nodename[65], release[65], version[65], machine[65], domainname[65];
    } *dst = (void *)out;
    memset(dst, 0, sizeof(*dst));
    /* Report Linux-compatible kernel/machine strings so Linux version checks work. */
    aot_copy_cstr(dst->sysname, sizeof(dst->sysname), "Linux");
    aot_copy_cstr(dst->nodename, sizeof(dst->nodename), host.nodename);
    aot_copy_cstr(dst->release, sizeof(dst->release), "6.1.0");
    aot_copy_cstr(dst->version, sizeof(dst->version), "#1 SMP");
#ifdef __x86_64__
    aot_copy_cstr(dst->machine, sizeof(dst->machine), "x86_64");
#else
    aot_copy_cstr(dst->machine, sizeof(dst->machine), "aarch64");
#endif
    return 0;
}
static long aot_mmap(long address, long size, long protection, long flags, long fd, long offset) {
    const long supported = 3|0x10|0x20|0x800|0x1000|0x4000|0x8000|0x10000|0x20000;
    if ((flags & ~supported) || (protection & ~7L) || ((flags & 3) != 1 && (flags & 3) != 2)) return -22;
    int native = (flags & 1) ? MAP_SHARED : MAP_PRIVATE;
    if (flags & 0x10) native |= MAP_FIXED;
    if (flags & 0x20) native |= MAP_ANON;
    return aot_result((long)mmap((void *)address, (size_t)size, (int)protection, native, (int)fd, offset));
}
static pthread_mutex_t brk_lock = PTHREAD_MUTEX_INITIALIZER;
static unsigned char *brk_base, *brk_top;
static long aot_brk(long requested) {
    pthread_mutex_lock(&brk_lock);
    if (!brk_base) {
        void *region = mmap(NULL, 128*1024*1024, PROT_NONE, MAP_PRIVATE|MAP_ANON, -1, 0);
        if (region == MAP_FAILED) { pthread_mutex_unlock(&brk_lock); return 0; }
        brk_base = brk_top = region;
    }
    if (requested && (uintptr_t)requested >= (uintptr_t)brk_base && (uintptr_t)requested <= (uintptr_t)brk_base+128*1024*1024) {
        if ((uintptr_t)requested < (uintptr_t)brk_top)
            memset((void *)requested, 0, (uintptr_t)brk_top - (uintptr_t)requested);
        size_t length = ((uintptr_t)requested-(uintptr_t)brk_base+16383)&~(size_t)16383;
        if (!length || !mprotect(brk_base, length, PROT_READ|PROT_WRITE)) brk_top = (void *)requested;
    }
    long result = (long)brk_top;
    pthread_mutex_unlock(&brk_lock);
    return result;
}
static long aot_gettimeofday(long tv_ptr, long tz_ptr) {
    struct timeval tv;
    if (gettimeofday(&tv, (void *)tz_ptr) == -1) return -aot_linux_errno(errno);
    if (tv_ptr) {
        int64_t *out = (void *)tv_ptr;
        out[0] = (int64_t)tv.tv_sec;
        out[1] = (int64_t)tv.tv_usec;
    }
    return 0;
}
struct linux_timespec { int64_t seconds, nanoseconds; };
static int aot_clock_id(long id, clockid_t *out) {
    switch (id) {
        case 0: case 5: *out = CLOCK_REALTIME; return 0;
        case 1: case 6: *out = CLOCK_MONOTONIC; return 0;
        case 2: *out = CLOCK_PROCESS_CPUTIME_ID; return 0;
        case 3: *out = CLOCK_THREAD_CPUTIME_ID; return 0;
        case 4: *out = CLOCK_MONOTONIC_RAW; return 0;
        default: return -22;
    }
}
static long aot_clock_gettime(long id, long out) {
    if (!out) return -14;
    clockid_t native;
    if (aot_clock_id(id, &native)) return -22;
    struct timespec ts;
    if (clock_gettime(native, &ts)) return -aot_linux_errno(errno);
    struct linux_timespec *result = (void *)out;
    result->seconds = ts.tv_sec;
    result->nanoseconds = ts.tv_nsec;
    return 0;
}
static long aot_clock_getres(long id, long out) {
    clockid_t native;
    if (aot_clock_id(id, &native)) return -22;
    struct timespec ts;
    if (clock_getres(native, &ts)) return -aot_linux_errno(errno);
    if (out) {
        struct linux_timespec *result = (void *)out;
        result->seconds = ts.tv_sec;
        result->nanoseconds = ts.tv_nsec;
    }
    return 0;
}
static long aot_nanosleep(long req_ptr, long rem_ptr) {
    if (!req_ptr) return -14;
    const struct linux_timespec *req_in = (const void *)req_ptr;
    if (req_in->seconds < 0 || req_in->nanoseconds < 0 || req_in->nanoseconds >= 1000000000) return -22;
    struct timespec req = {(time_t)req_in->seconds, (long)req_in->nanoseconds};
    struct timespec rem = {0, 0};
    if (nanosleep(&req, rem_ptr ? &rem : NULL) == -1) {
        int err = errno;
        if (err == EINTR && rem_ptr) {
            struct linux_timespec *rem_out = (void *)rem_ptr;
            rem_out->seconds = rem.tv_sec;
            rem_out->nanoseconds = rem.tv_nsec;
        }
        return -aot_linux_errno(err);
    }
    return 0;
}
static long aot_clock_nanosleep(long id, long flags, long req_ptr, long rem_ptr) {
    if (flags & ~1L) return -22;
    clockid_t native;
    if (id != 0 && id != 1) return -22;
    if (aot_clock_id(id, &native)) return -22;
    if (!req_ptr) return -14;
    const struct linux_timespec *req_in = (const void *)req_ptr;
    if (req_in->seconds < 0 || req_in->nanoseconds < 0 || req_in->nanoseconds >= 1000000000) return -22;
    if (!(flags & 1L)) return aot_nanosleep(req_ptr, rem_ptr);
    struct timespec now;
    if (clock_gettime(native, &now) == -1) return -aot_linux_errno(errno);
    if (req_in->seconds < now.tv_sec ||
        (req_in->seconds == now.tv_sec && req_in->nanoseconds <= now.tv_nsec)) return 0;
    struct timespec rem;
    rem.tv_sec = (time_t)req_in->seconds - now.tv_sec;
    rem.tv_nsec = (long)req_in->nanoseconds - now.tv_nsec;
    if (rem.tv_nsec < 0) { --rem.tv_sec; rem.tv_nsec += 1000000000; }
    if (nanosleep(&rem, NULL) == -1) return -aot_linux_errno(errno);
    return 0;
}
static long aot_prlimit(long pid, long resource, long newer, long older) {
    if (pid && pid != getpid()) return -38;
    int native;
    switch (resource) {
        case 0: native=RLIMIT_CPU; break; case 1: native=RLIMIT_FSIZE; break;
        case 2: native=RLIMIT_DATA; break; case 3: native=RLIMIT_STACK; break;
        case 4: native=RLIMIT_CORE; break; case 5: native=RLIMIT_RSS; break;
        case 6: native=RLIMIT_NPROC; break; case 7: native=RLIMIT_NOFILE; break;
        case 8: native=RLIMIT_MEMLOCK; break; case 9: native=RLIMIT_AS; break;
        default: return -22;
    }
    struct rlimit limits;
    if (older) {
        if (getrlimit(native,&limits)) return -aot_linux_errno(errno);
        uint64_t *values=(void *)older;
        values[0]=limits.rlim_cur==RLIM_INFINITY ? UINT64_MAX : limits.rlim_cur;
        values[1]=limits.rlim_max==RLIM_INFINITY ? UINT64_MAX : limits.rlim_max;
    }
    if (newer) {
        const uint64_t *values=(void *)newer;
        limits.rlim_cur=values[0]==UINT64_MAX ? RLIM_INFINITY : values[0];
        limits.rlim_max=values[1]==UINT64_MAX ? RLIM_INFINITY : values[1];
        if (setrlimit(native,&limits)) return -aot_linux_errno(errno);
    }
    return 0;
}
long aot_unresolved_syscall(void) { return -38; }

/* AOT_FUTEX_CODE */

static pthread_key_t aot_clear_tid_key;
static pthread_once_t aot_clear_tid_once = PTHREAD_ONCE_INIT;
static int aot_clear_tid_ready;
static void aot_clear_tid_dtor(void *value) {
    if (!value) return;
    uint32_t *tidptr = value;
    __atomic_store_n(tidptr, 0, __ATOMIC_RELEASE);
    aot_futex((long)tidptr, 1 | 0x80, 1, 0, 0, 0);
}
static void aot_clear_tid_init(void) {
#ifdef __APPLE__
    Dl_info self;
    if (!dladdr((void *)&aot_clear_tid_init, &self) ||
        !dlopen(self.dli_fname, RTLD_LAZY | RTLD_LOCAL | RTLD_NODELETE)) {
        aot_clear_tid_ready = 0;
        return;
    }
#endif
    aot_clear_tid_ready = pthread_key_create(&aot_clear_tid_key, aot_clear_tid_dtor) == 0;
}
static long aot_set_tid_address(long tidptr) {
    pthread_once(&aot_clear_tid_once, aot_clear_tid_init);
    if (aot_clear_tid_ready) pthread_setspecific(aot_clear_tid_key, (void *)tidptr);
    return aot_current_tid();
}

#ifndef AOT_STANDALONE_RUNTIME
#include <stdarg.h>
#define PUBLIC __attribute__((visibility("default")))
#ifdef __x86_64__
/* On x86-64, Linux and Darwin both use the System V AMD64 va_list ABI. */
extern int aot_linux_vsnprintf(char *,size_t,const char *,va_list);
extern int aot_linux_vfprintf(void *,const char *,va_list);
extern void *g_stdout;
PUBLIC int g_vsnprintf(char *buffer,size_t size,const char *format,va_list args) {
    return aot_linux_vsnprintf(buffer,size,format,args);
}
PUBLIC int g_vfprintf(void *file,const char *format,va_list args) {
    return aot_linux_vfprintf(file,format,args);
}
#else
/* Native callers put arm64 varargs on the stack. The original glibc va_arg
 * implementation can consume those scalar slots through its overflow area. */
struct linux_va_list { void *stack, *gr_top, *vr_top; int gr_offs, vr_offs; };
extern int aot_linux_vsnprintf(char *,size_t,const char *,struct linux_va_list *);
extern int aot_linux_vfprintf(void *,const char *,struct linux_va_list *);
extern void *g_stdout;
PUBLIC int g_vsnprintf(char *buffer,size_t size,const char *format,va_list args) {
    struct linux_va_list ap = {(void *)args,NULL,NULL,0,0};
    return aot_linux_vsnprintf(buffer,size,format,&ap);
}
PUBLIC int g_vfprintf(void *file,const char *format,va_list args) {
    struct linux_va_list ap = {(void *)args,NULL,NULL,0,0};
    return aot_linux_vfprintf(file,format,&ap);
}
#endif
PUBLIC int g_snprintf(char *buffer,size_t size,const char *format,...) {
    va_list args; va_start(args,format);
    int result=g_vsnprintf(buffer,size,format,args); va_end(args); return result;
}
PUBLIC int g_fprintf(void *file,const char *format,...) {
    va_list args; va_start(args,format);
    int result=g_vfprintf(file,format,args); va_end(args); return result;
}
PUBLIC int g_vprintf(const char *format,va_list args) { return g_vfprintf(g_stdout,format,args); }
PUBLIC int g_printf(const char *format,...) {
    va_list args; va_start(args,format);
    int result=g_vprintf(format,args); va_end(args); return result;
}
PUBLIC int g___snprintf_chk(char *buffer,size_t size,int flag,size_t maximum,const char *format,...) {
    (void)flag; if (size>maximum) __builtin_trap();
    va_list args; va_start(args,format);
    int result=g_vsnprintf(buffer,size,format,args); va_end(args); return result;
}
PUBLIC int g___printf_chk(int flag,const char *format,...) {
    (void)flag; va_list args; va_start(args,format);
    int result=g_vprintf(format,args); va_end(args); return result;
}
PUBLIC int g___fprintf_chk(void *file,int flag,const char *format,...) {
    (void)flag; va_list args; va_start(args,format);
    int result=g_vfprintf(file,format,args); va_end(args); return result;
}
#endif
