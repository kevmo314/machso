"""Tests for scan pre-filtering, Ubuntu index caching, sharded futexes, and expanded syscalls."""
import gzip
import lzma
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from aot.emit import Cs, scan
from aot.lower import ARITIES, OPERATIONS
from aot.ubuntu import UbuntuDependencies
from machso import ELF

ROOT = Path(__file__).resolve().parents[1]


class PerfAndSyscallsTests(unittest.TestCase):
    def test_operations_and_arities_keys_match(self):
        self.assertEqual(set(OPERATIONS), set(ARITIES))
        for number in (17, 24, 25, 34, 35, 38, 46, 48, 59, 78, 79, 80, 96, 101, 114, 115, 124, 160, 166, 276, 439):
            self.assertIn(number, OPERATIONS)
        self.assertEqual(ARITIES[48], 3)
        self.assertEqual(OPERATIONS[48], 'aot_faccessat(a,b,c,0)')
        self.assertEqual(ARITIES[439], 4)
        self.assertEqual(OPERATIONS[439], 'aot_faccessat(a,b,c,d)')

    def test_peek_machine_matches_full_parse(self):
        self.assertEqual(ELF.peek_machine(ROOT / 'tests/libtest.aarch64.so'), 183)
        self.assertEqual(ELF.peek_machine(ROOT / 'tests/libtest.x86_64.so'), 62)

    def test_bc_cond_invalidates_target_and_consecutive_svcs_scan_linearly(self):
        # bc.eq #8 (0x54000050); mov x8, #172; svc #0 -> target at +8 must clear x8
        code = struct.pack('<III', 0x54000050, 0xd2801588, 0xd4000001)
        with patch('aot.emit.executable_sections', return_value=[(0, code)]):
            sites, _ = scan(None)
        self.assertEqual([s['number'] for s in sites if s['kind'] == 'syscall'], [None])

        # 256 consecutive SVCs after mov x8, #172 must decode O(N) bytes, not O(N^2).
        many = struct.pack('<I', 0xd2801588) + struct.pack('<I', 0xd4000001) * 256
        decoded_bytes = []

        def tracking_cs(*args):
            inst = Cs(*args)
            orig_lite = inst.disasm_lite
            def wrapped(buf, addr):
                decoded_bytes.append(len(buf))
                return orig_lite(buf, addr)
            inst.disasm_lite = wrapped
            return inst

        with patch('aot.emit.executable_sections', return_value=[(0, many)]), \
                patch('aot.emit.Cs', side_effect=tracking_cs):
            sites, _ = scan(None)
        self.assertEqual([s['number'] for s in sites], [172] * 256)
        self.assertLessEqual(sum(decoded_bytes), 64)

    def test_ubuntu_indexes_are_decompressed_once_per_provider(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            contents_path = root / 'Contents-arm64.gz'
            contents_path.write_bytes(gzip.compress(
                b'usr/lib/aarch64-linux-gnu/liba.so.1 libs/pkg-a\n'
                b'usr/lib/aarch64-linux-gnu/libb.so.1 libs/pkg-b\n'
                b'usr/lib/aarch64-linux-gnu/nested/liba.so.1 libs/pkg-nested\n'
            ))
            packages_path = root / 'Packages.xz'
            packages_path.write_bytes(lzma.compress(
                b'Package: pkg-a\nVersion: 1.0\nArchitecture: arm64\nFilename: a.deb\nSHA256: 00\nDescription: long text\n\n'
                b'Package: pkg-b\nVersion: 2.0\nArchitecture: arm64\nFilename: b.deb\nSHA256: 11\n'
            ))
            provider = UbuntuDependencies(root)
            calls = []

            def fake_index(relative):
                calls.append(relative)
                return contents_path if relative == 'Contents-arm64.gz' else packages_path

            provider.index = fake_index
            self.assertEqual(provider.package_for('liba.so.1'), 'pkg-a')
            self.assertEqual(provider.package_for('libb.so.1'), 'pkg-b')
            rec_a = provider.package_record('pkg-a')
            self.assertEqual(rec_a['Version'], '1.0')
            self.assertNotIn('Description', rec_a)
            self.assertEqual(provider.package_record('pkg-b')['Version'], '2.0')
            self.assertEqual(calls.count('Contents-arm64.gz'), 1)
            self.assertEqual(calls.count('main/binary-arm64/Packages.xz'), 1)

    @unittest.skipUnless(shutil.which('cc'), 'requires a C compiler')
    def test_expanded_syscalls_and_sharded_futex_compile_and_run(self):
        native_src = (ROOT / 'aot/native.c').read_text()
        futex_src = (ROOT / 'aot/native_futex.c').read_text()
        errno_start = native_src.index('static int aot_linux_errno')
        helpers_end = native_src.index('\nlong aot_unresolved_syscall', errno_start)
        helpers = native_src[errno_start:helpers_end]
        tid_start = native_src.index('static pthread_key_t aot_clear_tid_key')
        tid_end = native_src.index('\n#ifndef AOT_STANDALONE_RUNTIME', tid_start)
        clear_tid_code = native_src[tid_start:tid_end]
        futex_portable = futex_src
        if sys.platform != 'darwin':
            futex_portable = futex_src.replace(
                'pthread_cond_timedwait_relative_np(&waiter.condition, &bucket->lock, &remaining)',
                'pthread_cond_timedwait(&waiter.condition, &bucket->lock, &deadline)',
            )
        with tempfile.TemporaryDirectory() as temporary:
            src = Path(temporary) / 'test_syscalls.c'
            src.write_text(f'''
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <dirent.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/utsname.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#ifdef __APPLE__
#include <dlfcn.h>
#include <sys/mount.h>
#include <sys/sysctl.h>
extern ssize_t __getdirentries64(int fd, void *buf, size_t bufsize, off_t *position);
#else
#include <sys/statfs.h>
#include <sys/sysmacros.h>
#endif
#define AOT_TID_OFFSET 0x670
static unsigned char fake_tp[0x1000];
static void *aot_thread_pointer(void) {{ return fake_tp + 0x800; }}
static uint32_t aot_current_tid(void) {{ return *(uint32_t *)(fake_tp + 0x800 - AOT_TID_OFFSET); }}
{helpers}
{futex_portable}
{clear_tid_code}

static uint32_t futex_word = 0;
static void *waker(void *unused) {{
    (void)unused;
    struct timespec ts = {{0, 10000000}};
    nanosleep(&ts, NULL);
    __atomic_store_n(&futex_word, 1, __ATOMIC_SEQ_CST);
    assert(aot_futex((long)&futex_word, 1 | 0x80, 1, 0, 0, 0) >= 0);
    return NULL;
}}

static uint32_t child_tid = 777;
static void *tid_worker(void *unused) {{
    (void)unused;
    assert(aot_set_tid_address((long)&child_tid) == 42);
    struct timespec ts = {{0, 10000000}};
    nanosleep(&ts, NULL);
    return NULL;
}}

int main(void) {{
    *(uint32_t *)(fake_tp + 0x800 - AOT_TID_OFFSET) = 42;
    /* 32-bit zero-extended AT_FDCWD (0xffffff9c) must map to host AT_FDCWD */
    assert(aot_dirfd(0xffffff9cL) == AT_FDCWD);
    assert(aot_dirfd(-100L) == AT_FDCWD);

    char cwd[512];
    long n = aot_getcwd((long)cwd, sizeof(cwd));
    assert(n > 1 && (size_t)n == strlen(cwd) + 1);
    assert(aot_getcwd((long)cwd, 0) == -34); /* ERANGE */

    int fds[2] = {{-1, -1}};
    assert(aot_pipe2((long)fds, 02000000 | 04000) == 0);
    assert(aot_fcntl(fds[0], 1, 0) == FD_CLOEXEC);
    assert((aot_fcntl(fds[0], 3, 0) & 04000) == 04000);
    assert(aot_fcntl(fds[0], 9999, 0) == -22); /* EINVAL */
    int dupfd = (int)aot_fcntl(fds[0], 1030, 0);
    assert(dupfd >= 0 && aot_fcntl(dupfd, 1, 0) == FD_CLOEXEC);
    int dup3fd = (int)aot_dup3(fds[0], dupfd, 02000000);
    assert(dup3fd == dupfd && aot_fcntl(dup3fd, 1, 0) == FD_CLOEXEC);
    assert(aot_dup3(dupfd, dupfd, 0) == -22);
    close(dupfd); close(fds[0]); close(fds[1]);

    struct linux_stat st;
    assert(aot_newfstatat(0xffffff9cL, (long)"/", (long)&st, 0x800) == 0); /* AT_NO_AUTOMOUNT */
    assert(S_ISDIR(st.st_mode));
    assert(aot_newfstatat(0xffffff9cL, (long)"", (long)&st, 0x1000) == 0); /* AT_EMPTY_PATH + AT_FDCWD */
    assert(S_ISDIR(st.st_mode));
    assert(aot_faccessat(0xffffff9cL, (long)"/", R_OK, 0) == 0);
    assert(aot_readlinkat(0xffffff9cL, (long)"/", (long)cwd, 0) == -22);
    assert(aot_readlinkat(0xffffff9cL, (long)"/", (long)cwd, -5) == -22);

    /* Unlinking a directory without AT_REMOVEDIR must return -EISDIR (-21) */
    char dirpath[] = "/tmp/machso_unlink_dir_XXXXXX";
    assert(mkdtemp(dirpath) != NULL);
    assert(aot_unlinkat(0xffffff9cL, (long)dirpath, 0) == -21);
    assert(aot_unlinkat(0xffffff9cL, (long)dirpath, 0x200) == 0);

    struct {{ char a[65], b[65], c[65], d[65], e[65], f[65]; }} uts;
    assert(aot_uname((long)&uts) == 0);
    assert(strcmp(uts.a, "Linux") == 0);
    assert(strcmp(uts.c, "6.1.0") == 0);

    struct linux_timespec res;
    assert(aot_clock_getres(1, (long)&res) == 0);
    struct linux_timespec tiny = {{0, 1000}};
    assert(aot_nanosleep((long)&tiny, 0) == 0);
    assert(aot_clock_nanosleep(1, 0, (long)&tiny, 0) == 0);

    /* Sharded futex wake + timeout overflow guard */
    struct linux_timespec huge = {{INT64_MAX, 0}};
    pthread_t th;
    assert(pthread_create(&th, NULL, waker, NULL) == 0);
    long rc = aot_futex((long)&futex_word, 0 | 0x80, 0, (long)&huge, 0, 0);
    assert(rc == 0 || rc == -11);
    assert(pthread_join(th, NULL) == 0);

    /* set_tid_address clears *tidptr and wakes futex waiter on thread exit */
    pthread_t th2;
    assert(pthread_create(&th2, NULL, tid_worker, NULL) == 0);
    while (__atomic_load_n(&child_tid, __ATOMIC_ACQUIRE) == 777) {{
        aot_futex((long)&child_tid, 0 | 0x80, 777, 0, 0, 0);
    }}
    assert(child_tid == 0);
    assert(pthread_join(th2, NULL) == 0);

    /* statx, statfs, fstatfs, flock, utimensat, fchmodat, linkat */
    struct linux_statx stx;
    assert(aot_statx(0xffffff9cL, (long)"/", 0x800, 0x7ff, (long)&stx) == 0);
    assert(S_ISDIR(stx.stx_mode) && (stx.stx_mask & 0x7ffU) == 0x7ffU);
    assert(aot_statx(0xffffff9cL, (long)"", 0x1000, 0x7ff, (long)&stx) == 0);
    assert(S_ISDIR(stx.stx_mode));
    struct linux_statfs sfs;
    assert(aot_statfs((long)"/", (long)&sfs) == 0 && sfs.f_bsize > 0);

    char fpath[] = "/tmp/machso_abi_file_XXXXXX";
    int tfd = mkstemp(fpath);
    assert(tfd >= 0);
    assert(aot_fstatfs(tfd, (long)&sfs) == 0 && sfs.f_bsize > 0);
    assert(aot_flock(tfd, LOCK_EX | LOCK_NB) == 0);
    assert(aot_flock(tfd, LOCK_UN) == 0);
    assert(aot_flock(tfd, 0x1000) == -22);
    assert(aot_fchmodat(0xffffff9cL, (long)fpath, 0600, 0) == 0);
    struct linux_timespec ut[2] = {{{{1700000000, 0}}, {{0, 0x3ffffffeL}}}};
    assert(aot_utimensat(tfd, 0, (long)ut, 0) == 0);
    assert(aot_ioctl(tfd, 0x5451, 0) == 0); /* FIOCLEX */
    assert(aot_fcntl(tfd, 1, 0) == FD_CLOEXEC);
    assert(aot_ioctl(tfd, 0x5450, 0) == 0); /* FIONCLEX */
    assert(aot_fcntl(tfd, 1, 0) == 0);
    assert(aot_ioctl(tfd, 0x5401, (long)&sfs) == -25); /* TCGETS on regular file -> ENOTTY */
    close(tfd);
    unlink(fpath);

    /* poll, ppoll, ioctl FIONREAD on a pipe */
    int pfds[2] = {{-1, -1}};
    assert(aot_pipe2((long)pfds, 02000000) == 0);
    assert(write(pfds[1], "hi", 2) == 2);
    int avail = 0;
    assert(aot_ioctl(pfds[0], 0x541b, (long)&avail) == 0 && avail == 2);
    struct linux_pollfd pfd = {{pfds[0], 0x001, 0}};
    assert(aot_poll((long)&pfd, 1, 100) == 1 && (pfd.revents & 0x001));
    struct linux_timespec pto = {{0, 1000000}};
    pfd.revents = 0;
    assert(aot_ppoll((long)&pfd, 1, (long)&pto, 0, 8) == 1 && (pfd.revents & 0x001));
    close(pfds[0]); close(pfds[1]);

    /* getrusage, sysinfo, sched_getaffinity, getpriority, prctl, rt_sigprocmask, kill(0) */
    struct linux_rusage ru;
    assert(aot_getrusage(0, (long)&ru) == 0);
    assert(aot_getrusage(99, (long)&ru) == -22);
    struct linux_sysinfo si;
    assert(aot_sysinfo((long)&si) == 0 && si.mem_unit == 1);
    unsigned long mask[2] = {{0, 0}};
    long aff = aot_sched_getaffinity(0, sizeof(mask), (long)mask);
    assert(aff >= (long)sizeof(unsigned long) && (mask[0] & 1UL) == 1UL);
    long prio = aot_getpriority(0, 0);
    assert(prio >= 1 && prio <= 40);
    assert(aot_prctl(3, 0, 0, 0, 0) == 1);
    uint64_t oldmask = 0, newmask = (UINT64_C(1) << (10 - 1)); /* Linux SIGUSR1 */
    assert(aot_rt_sigprocmask(0, (long)&newmask, (long)&oldmask, 8) == 0);
    uint64_t curmask = 0;
    assert(aot_rt_sigprocmask(0, 0, (long)&curmask, 8) == 0 && (curmask & newmask) == newmask);
    assert(aot_rt_sigprocmask(2, (long)&oldmask, 0, 8) == 0);
    assert(aot_kill(getpid(), 0) == 0);
    assert(aot_tgkill(getpid(), 42, 0) == 0);
    return 0;
}}
''')
            exe = Path(temporary) / 'test_syscalls'
            subprocess.run(['cc', '-pthread', '-Wall', '-Wextra', '-Wno-unused-function', '-Werror', str(src), '-o', str(exe)], check=True)
            subprocess.run([str(exe)], check=True)


if __name__ == '__main__':
    unittest.main()
