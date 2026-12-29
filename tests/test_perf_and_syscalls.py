"""Tests for scan pre-filtering, Ubuntu index caching, sharded futexes, and expanded syscalls."""
import gzip
import lzma
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from aot.lower import ARITIES, OPERATIONS
from aot.ubuntu import UbuntuDependencies
from machso import ELF

ROOT = Path(__file__).resolve().parents[1]


class PerfAndSyscallsTests(unittest.TestCase):
    def test_operations_and_arities_keys_match(self):
        self.assertEqual(set(OPERATIONS), set(ARITIES))
        for number in (17, 24, 25, 34, 35, 38, 46, 48, 59, 78, 79, 80, 96, 101, 114, 115, 124, 160, 166, 276):
            self.assertIn(number, OPERATIONS)

    def test_peek_machine_matches_full_parse(self):
        self.assertEqual(ELF.peek_machine(ROOT / 'tests/libtest.aarch64.so'), 183)
        self.assertEqual(ELF.peek_machine(ROOT / 'tests/libtest.x86_64.so'), 62)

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
                b'Package: pkg-a\nVersion: 1.0\nArchitecture: arm64\nFilename: a.deb\nSHA256: 00\n\n'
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
            self.assertEqual(provider.package_record('pkg-a')['Version'], '1.0')
            self.assertEqual(provider.package_record('pkg-b')['Version'], '2.0')
            self.assertEqual(calls.count('Contents-arm64.gz'), 1)
            self.assertEqual(calls.count('main/binary-arm64/Packages.xz'), 1)

    @unittest.skipUnless(shutil.which('cc'), 'requires a C compiler')
    def test_expanded_syscalls_and_sharded_futex_compile_and_run(self):
        native_src = (ROOT / 'aot/native.c').read_text()
        futex_src = (ROOT / 'aot/native_futex.c').read_text()
        # Extract from aot_linux_errno through aot_prlimit (portable POSIX subset)
        errno_start = native_src.index('static int aot_linux_errno')
        helpers_end = native_src.index('\nlong aot_unresolved_syscall', errno_start)
        helpers = native_src[errno_start:helpers_end]
        futex_portable = futex_src
        if sys.platform != 'darwin':
            # Adapt macOS pthread_cond_timedwait_relative_np for Linux host test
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
#include <limits.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>
{helpers}
{futex_portable}

static uint32_t futex_word = 0;
static void *waker(void *unused) {{
    (void)unused;
    struct timespec ts = {{0, 10000000}};
    nanosleep(&ts, NULL);
    __atomic_store_n(&futex_word, 1, __ATOMIC_SEQ_CST);
    assert(aot_futex((long)&futex_word, 1 | 0x80, 1, 0, 0, 0) >= 0);
    return NULL;
}}

int main(void) {{
    char cwd[512];
    long n = aot_getcwd((long)cwd, sizeof(cwd));
    assert(n > 1 && (size_t)n == strlen(cwd) + 1);

    int fds[2] = {{-1, -1}};
    assert(aot_pipe2((long)fds, 02000000 | 04000) == 0);
    assert(aot_fcntl(fds[0], 1, 0) == FD_CLOEXEC);
    assert((aot_fcntl(fds[0], 3, 0) & 04000) == 04000);
    int dupfd = (int)aot_fcntl(fds[0], 1030, 0);
    assert(dupfd >= 0 && aot_fcntl(dupfd, 1, 0) == FD_CLOEXEC);
    int dup3fd = (int)aot_dup3(fds[0], dupfd, 02000000);
    assert(dup3fd == dupfd && aot_fcntl(dup3fd, 1, 0) == FD_CLOEXEC);
    assert(aot_dup3(dupfd, dupfd, 0) == -22);
    close(dupfd); close(fds[0]); close(fds[1]);

    struct linux_stat st;
    assert(aot_newfstatat(-100, (long)"/", (long)&st, 0) == 0);
    assert(S_ISDIR(st.st_mode));
    assert(aot_faccessat(-100, (long)"/", R_OK, 0) == 0);

    struct {{ char a[65], b[65], c[65], d[65], e[65], f[65]; }} uts;
    assert(aot_uname((long)&uts) == 0);
    assert(uts.a[0] != '\\0' && uts.e[0] != '\\0');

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
    return 0;
}}
''')
            exe = Path(temporary) / 'test_syscalls'
            subprocess.run(['cc', '-pthread', '-Wall', '-Wextra', '-Wno-unused-function', '-Werror', str(src), '-o', str(exe)], check=True)
            subprocess.run([str(exe)], check=True)


if __name__ == '__main__':
    unittest.main()
