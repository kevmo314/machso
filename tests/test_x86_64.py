"""Tests for Intel Mac (x86-64) ELF-to-Mach-O AOT bundle compilation."""
import gzip
import importlib.util
import json
import lzma
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest

from aot.bundle import Bundle
from aot.emit_x86_64 import scan_x86_64
from aot.headers import read_signatures
from aot.lower import ARITIES_X86_64, OPERATIONS_X86_64
from aot.macho import make_trie, native_interface
from aot.native_abi import emit_bridge
from aot.ubuntu import UbuntuDependencies
from compile_bundle import prepare_bundle
from machso import ELF, align, uleb

ROOT = Path(__file__).resolve().parents[1]


def has_x86_64_gcc():
    return bool(shutil.which('x86_64-linux-gnu-gcc') or (shutil.which('gcc') and __import__('platform').machine() == 'x86_64'))


def x86_64_gcc():
    return shutil.which('x86_64-linux-gnu-gcc') or 'gcc'


class X86_64MetadataTests(unittest.TestCase):
    def test_x86_64_syscall_tables_match(self):
        self.assertEqual(set(OPERATIONS_X86_64), set(ARITIES_X86_64))
        for nr in (0, 1, 2, 3, 5, 9, 12, 39, 63, 79, 186, 202, 218, 228, 257, 262, 269, 318, 439):
            self.assertIn(nr, OPERATIONS_X86_64)

    def test_native_interface_accepts_x86_64_macho_dylib(self):
        install_name = b'@rpath/libintel.dylib\0'
        size = align(24 + len(install_name), 8)
        identity = struct.pack('<6I', 13, size, 24, 0, 0, 0) + install_name
        identity += bytes(size - len(identity))
        trie = make_trie({'_intel_fn': uleb(0) + uleb(0x1000), '_intel_tls': uleb(1) + uleb(0x2000)})
        header = struct.pack('<8I', 0xfeedfacf, 0x1000007, 3, 6, 2, size + 16, 0, 0)
        command = struct.pack('<4I', 0x80000033, 16, 32 + size + 16, len(trie))
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'libintel.dylib'
            path.write_bytes(header + identity + command + trie)
            iface = native_interface(path, 'libintel.so.1')
            self.assertEqual(iface['architecture'], 'x86_64')
            self.assertEqual(iface['exports'], ['intel_fn', 'intel_tls'])
            self.assertEqual(iface['tls_exports'], ['intel_tls'])

    def test_x86_64_ubuntu_provider_uses_amd64_paths_and_mirror(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            provider = UbuntuDependencies(root, architecture='x86_64')
            self.assertEqual(provider.architecture, 'amd64')
            self.assertIn('archive.ubuntu.com', provider.mirror)
            contents = root / 'Contents-amd64.gz'
            contents.write_bytes(gzip.compress(b'usr/lib/x86_64-linux-gnu/libfoo.so.1 libs/libfoo1\n'))
            packages = root / 'Packages.xz'
            packages.write_bytes(lzma.compress(
                b'Package: libfoo1\nVersion: 1.0\nArchitecture: amd64\nFilename: f.deb\nSHA256: 00\n\n'
            ))
            provider.index = lambda rel: contents if rel == 'Contents-amd64.gz' else packages
            self.assertEqual(provider.package_for('libfoo.so.1'), 'libfoo1')
            self.assertEqual(provider.package_record('libfoo1')['Architecture'], 'amd64')

    def test_x86_64_bridge_emits_direct_jmp_and_pointer_wrapper(self):
        direct = emit_bridge('_wrap', '_target', {'arguments': ['i32', 'f64'], 'result': 'i64'},
                             architecture='x86_64')
        self.assertIn('jmp _target', direct)
        wrapped = emit_bridge('_wrap_q', '_query', {
            'arguments': ['i32', 'ptr'], 'result': 'i32',
            'function_pointer_output': {'argument': 1, 'unavailable_result': 500},
        }, pointer_resolver='_resolve_ptr', architecture='x86_64')
        self.assertIn('call _query', wrapped)
        self.assertIn('call _resolve_ptr', wrapped)
        self.assertIn('mov r12d, 500', wrapped)

    @unittest.skipUnless(importlib.util.find_spec('clang') and shutil.which('clang'),
                         'needs headers extra and clang')
    def test_headers_target_x86_64_linux(self):
        with tempfile.TemporaryDirectory() as temporary:
            header = Path(temporary) / 'api.h'
            header.write_text('long compute(void *p, int n);\n')
            report = read_signatures([header], ['compute'], architecture='x86_64')
            self.assertEqual(report['target'], 'x86_64-unknown-linux-gnu')
            self.assertEqual(report['signatures']['compute'], {'arguments': ['ptr', 'i32'], 'result': 'i64'})


@unittest.skipUnless(has_x86_64_gcc(), 'needs x86-64 Linux gcc')
class X86_64BundleTests(unittest.TestCase):
    def compile(self, directory, name, source, extra=()):
        path = directory / (name + '.c')
        path.write_text(source)
        out = directory / (name + '.so')
        subprocess.run([x86_64_gcc(), '-shared', '-fPIC', '-nostdlib', '-O2',
                        str(path), '-o', str(out), *extra], check=True)
        return out

    def test_multimodule_tls_stack_canary_ifunc_and_syscalls(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.compile(root, 'leaf', '''
__attribute__((aligned(32))) __thread int leaf_tls = 17;
static int impl_fast(int x) { return x + 100; }
static void *resolve_fn(void) { return impl_fast; }
int dispatched(int x) __attribute__((ifunc("resolve_fn")));
int leaf_value(void) { return leaf_tls; }
void __stack_chk_fail(void) { __builtin_trap(); }
''', ['-Wl,-soname,leaf.so', '-ftls-model=initial-exec'])

            root_so = self.compile(root, 'root', '''
extern int leaf_value(void);
extern int dispatched(int);
__thread int root_tls = 5;
static int init_flag = 0;
__attribute__((constructor)) static void on_init(void) { init_flag = 7; }
long raw_getpid(void) {
    long ret;
    __asm__ volatile("mov $39, %%eax; syscall" : "=a"(ret) :: "rcx", "r11", "memory");
    return ret;
}
int protected_sum(int n) {
    volatile char buf[32];
    buf[0] = (char)n;
    return buf[0] + leaf_value() + root_tls + dispatched(n) + init_flag;
}
''', ['-L' + str(root), '-l:leaf.so', '-fstack-protector-strong', '-ftls-model=initial-exec'])

            report = prepare_bundle(root_so, root / 'prepared', [root])
            self.assertEqual(report['architecture'], 'x86_64')
            self.assertEqual(report['native_build']['architecture'], 'x86_64')
            self.assertFalse(report['missing_required'])
            self.assertIn(39, report['numbers'])
            self.assertEqual(report['unsupported_syscalls'], [])
            self.assertIn('protected_sum', report['public_names'])
            self.assertIn('raw_getpid', report['public_names'])
            # Variant II TLS offsets must be strictly negative.
            for entry in report['tls_layout']:
                self.assertLess(entry['offset'], 0)
            # IFUNC in leaf.so must be resolved at compile time.
            self.assertTrue(report['components']['leaf.so']['ifuncs'])
            # Verify generated assembly uses Intel syntax and 4 KiB page alignment.
            asm = (root / 'prepared/n0/image.S').read_text()
            self.assertIn('.intel_syntax noprefix', asm)
            self.assertIn('.p2align 12', asm)
            self.assertIn('call _aot_nr_39', asm)
            self.assertIn('call _aot_thread_pointer', asm)

    def test_x86_64_native_provider_links_directly(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.compile(root, 'prov', 'int ext_add(int a, int b) { return a + b; }',
                         ['-Wl,-soname,prov.so'])
            app = self.compile(root, 'app', 'extern int ext_add(int, int); int run(void) { return ext_add(20, 22); }',
                               ['-L' + str(root), '-l:prov.so'])
            iface = root / 'prov.json'
            iface.write_text(json.dumps({
                'schema': 1, 'architecture': 'x86_64', 'soname': 'prov.so',
                'native_install_name': '@rpath/libprov.dylib',
                'exports': ['ext_add'],
                'signatures': {'ext_add': {'arguments': ['i32', 'i32'], 'result': 'i32'}},
            }))
            report = prepare_bundle(app, root / 'prepared', native_providers=[iface])
            self.assertFalse(report['missing_required'])
            # System V AMD64 matches Darwin x86-64, so no scalar ABI bridge is needed.
            self.assertEqual(report['native_abi_bridges'], [])
            self.assertIn('_ext_add', (root / 'prepared/n0/image.S').read_text())

    def test_prebuilt_libtest_x86_64_scans_fs_stack_canary(self):
        elf = ELF.from_file(ROOT / 'tests/libtest.x86_64.so', allow_tls=True, machines=(62,))
        windows, syscalls, fs_sites = scan_x86_64(elf)
        self.assertEqual(len(syscalls), 0)
        self.assertEqual(len(fs_sites), 2)
        self.assertEqual(len(windows), 2)

    def test_x86_64_scanner_rejects_gs_and_short_unpatchable_block(self):
        from unittest.mock import patch
        # mov rax, gs:[0] -> 65 48 8b 04 25 00 00 00 00
        gs_code = bytes.fromhex('65488b042500000000c3')
        with patch('aot.emit_x86_64.executable_sections', return_value=[(0x1000, gs_code)]):
            with self.assertRaisesRegex(ValueError, '%gs:'):
                scan_x86_64(None)
        # Standalone 2-byte syscall + 1-byte ret cannot form a 5-byte window.
        short_code = bytes.fromhex('0f05c3')
        with patch('aot.emit_x86_64.executable_sections', return_value=[(0x1000, short_code)]):
            with self.assertRaisesRegex(ValueError, '5-byte patch window'):
                scan_x86_64(None)

    def test_x86_64_ifunc_resolver_evaluates_rip_relative_selection(self):
        from types import SimpleNamespace
        from aot.ifunc import Resolver
        # endbr64; xor eax, eax; test eax, eax; jnz +7; lea rax, [rip+0x10]; ret; ...
        code = bytes.fromhex(
            'f30f1efa'              # 0x1000: endbr64
            '31c0'                  # 0x1004: xor eax, eax
            '85c0'                  # 0x1006: test eax, eax
            '7508'                  # 0x1008: jnz 0x1012
            '488d0510000000'        # 0x100a: lea rax, [rip + 0x10] -> 0x1011 + 0x10 = 0x1021
            'c3'                    # 0x1011: ret
            '488d0520000000'        # 0x1012: lea rax, [rip + 0x20]
            'c3'                    # 0x1019: ret
        ) + b'\x90' * 0x40
        elf = SimpleNamespace(
            machine=62, relocs=[], symbols=[],
            loads=[(1, 5, 0, 0x1000, 0, len(code), len(code), 0x1000)],
            read=lambda addr, size: code[addr - 0x1000:addr - 0x1000 + size],
        )
        self.assertEqual(Resolver(elf).resolve(0x1000), 0x1021)

    @unittest.skipUnless(shutil.which('cc') and __import__('platform').machine() == 'x86_64',
                         'requires x86-64 host C compiler')
    def test_x86_64_open_flags_and_stat_layout_compile_and_run(self):
        native_src = (ROOT / 'aot/native.c').read_text()
        start = native_src.index('static int aot_open_flags')
        end = native_src.index('\nstatic long aot_openat', start)
        open_fn = native_src[start:end]
        stat_start = native_src.index('#ifdef __x86_64__\nstruct linux_stat')
        stat_end = native_src.index('\nstatic void aot_fill_linux_stat', stat_start)
        stat_def = native_src[stat_start:stat_end]
        with tempfile.TemporaryDirectory() as temporary:
            src = Path(temporary) / 'x86_abi.c'
            src.write_text(f'''
#include <assert.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/stat.h>
{open_fn}
{stat_def}
int main(void) {{
    assert((aot_open_flags(0200000) & O_DIRECTORY) == O_DIRECTORY);
    assert((aot_open_flags(0400000) & O_NOFOLLOW) == O_NOFOLLOW);
    assert(aot_open_flags(0100000) == 0); /* O_LARGEFILE no-op on x86-64 */
    assert(sizeof(struct linux_stat) == 144);
    assert(offsetof(struct linux_stat, st_nlink) == 16);
    assert(offsetof(struct linux_stat, st_mode) == 24);
    assert(offsetof(struct linux_stat, st_size) == 48);
    assert(offsetof(struct linux_stat, st_atime_s) == 72);
    return 0;
}}
''')
            exe = Path(temporary) / 'x86_abi'
            subprocess.run(['cc', '-Wall', '-Wextra', '-Werror', str(src), '-o', str(exe)], check=True)
            subprocess.run([str(exe)], check=True)


if __name__ == '__main__':
    unittest.main()
