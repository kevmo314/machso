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
        # Control-flow %fs: jump (jmp qword ptr fs:[0]) must be rejected.
        fs_jmp = bytes.fromhex('64ff242500000000')
        with patch('aot.emit_x86_64.executable_sections', return_value=[(0x1000, fs_jmp)]):
            with self.assertRaisesRegex(ValueError, 'control-flow %fs:'):
                scan_x86_64(None)
        # Skip-data undecodable byte alongside valid code must not raise CS_ERR_SKIPDATA.
        bad_tail = bytes.fromhex('909090909006')
        with patch('aot.emit_x86_64.executable_sections', return_value=[(0x1000, bad_tail)]):
            windows, _, _ = scan_x86_64(None)
            self.assertEqual(windows, [])
        # Prefixed control-flow (notrack jmp rax) must NOT be absorbed into a window with following %fs:.
        notrack_then_fs = bytes.fromhex('3effe0' + '648b07' + 'c3')  # notrack jmp rax; mov eax, fs:[rdi]; ret
        with patch('aot.emit_x86_64.executable_sections', return_value=[(0x1000, notrack_then_fs)]):
            with self.assertRaisesRegex(ValueError, '5-byte patch window'):
                scan_x86_64(None)
        # Back-to-back syscalls: second syscall must NOT reuse first syscall's rax constant.
        two_svcs = bytes.fromhex('b827000000' + '0f05' + '0f05' + 'c3')  # mov eax,39; syscall; syscall; ret
        with patch('aot.emit_x86_64.executable_sections', return_value=[(0x1000, two_svcs)]):
            _, syscalls, _ = scan_x86_64(None)
            self.assertEqual([s['number'] for s in syscalls], [39, None])

    def test_x86_64_fs_high_byte_and_movabs_lowering(self):
        from unittest.mock import patch
        from aot.emit_x86_64 import lower_window_x86_64, LEGACY_SCRATCH_ORDER
        # mov ah, byte ptr fs:[0] (64 8a 24 25 00 00 00 00) and movabs rax, fs:[0x28] (64 48 a1 28 00 00 00 00 00 00 00)
        code = bytes.fromhex('648a242500000000' + '6448a1280000000000000000' + 'c3')
        with patch('aot.emit_x86_64.executable_sections', return_value=[(0x1000, code)]):
            windows, _, _ = scan_x86_64(None)
        self.assertEqual(len(windows), 1)
        lines, _, _ = lower_window_x86_64(windows[0])
        ah_inst = next(l for l in lines if l.startswith('mov ah,'))
        self.assertTrue(any(f'[{r}]' in ah_inst for r in LEGACY_SCRATCH_ORDER), ah_inst)
        self.assertTrue(any(l.startswith('mov rax,') and '[' in l for l in lines), lines)
        self.assertFalse(any(l.startswith('movabs rax,') for l in lines))

    def test_x86_64_known_entry_after_padding_is_not_absorbed(self):
        from types import SimpleNamespace
        from unittest.mock import patch
        # 0x1000: nop; nop; nop; 0x1003 (symbol entry): mov eax, fs:[rdi] (3 bytes); ret
        code = bytes.fromhex('909090' + '648b07' + 'c3')
        elf = SimpleNamespace(
            symbols=[{'shndx': 1, 'value': 0x1003}], relocs=[], tag=lambda t: 0,
        )
        with patch('aot.emit_x86_64.executable_sections', return_value=[(0x1000, code)]):
            with self.assertRaisesRegex(ValueError, '5-byte patch window'):
                scan_x86_64(elf)

    def test_x86_64_lea_xbegin_padding_mid_instruction_and_addr32_edge_cases(self):
        from unittest.mock import patch
        from aot.emit_x86_64 import lower_window_x86_64
        # 1. RIP-relative lea target (0x100b) + padding after ret must not be absorbed into a window.
        lea_code = bytes.fromhex('488d0504000000c3909090648b07c3')
        with patch('aot.emit_x86_64.executable_sections', return_value=[(0x1000, lea_code)]):
            with self.assertRaisesRegex(ValueError, '5-byte patch window'):
                scan_x86_64(None)
        # 2. Mid-instruction branch target (je 0x1006 -> inside lock cmpxchg at 0x1005..0x100a) must be rejected.
        # 0x1000: nop; nop; nop; 0x1003: je 0x1006 (74 01); 0x1005: lock xadd fs:[rdi], eax (64 f0 0f c1 07); ret
        mid_code = bytes.fromhex('909090' + '7401' + '64f00fc107' + 'c3')
        with patch('aot.emit_x86_64.executable_sections', return_value=[(0x1000, mid_code)]):
            with self.assertRaisesRegex(ValueError, 'falls inside x86-64 patch window'):
                scan_x86_64(None)
        # 3. Displacement-only 32-bit address-size override (67 64 8b 04 25 ff ff ff ff) must wrap offset to 32 bits.
        addr32_code = bytes.fromhex('67648b0425ffffffffc3')
        with patch('aot.emit_x86_64.executable_sections', return_value=[(0x1000, addr32_code)]):
            windows, _, _ = scan_x86_64(None)
        self.assertEqual(len(windows), 1)
        lines, _, _ = lower_window_x86_64(windows[0])
        self.assertIn('mov edx, edx', lines)
        # 4. EIP-relative %fs: (64 67 8b 05 ff ff ff ff) must be rejected explicitly.
        eip_code = bytes.fromhex('64678b05ffffffffc3')
        with patch('aot.emit_x86_64.executable_sections', return_value=[(0x1000, eip_code)]):
            with self.assertRaisesRegex(ValueError, 'unsupported %fs:'):
                scan_x86_64(None)
        # 5. Switch jump-table target (gcc -O2 -fcf-protection=none) with fallthrough into 2-byte syscall.
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            so = self.compile(root, 'sw', '''
long sw_fn(int x, long b) {
    long r = 0;
    switch (x) {
        case 0: r = b + 1; break;
        case 1: r = b + 2; break;
        case 2: r = b + 3; break;
        case 3: r = b + 4; break;
        case 4: r = b + 5; break;
        case 5: r += b; /* fallthrough */
        case 6: {
            long ret;
            __asm__ volatile("syscall" : "=a"(ret) : "a"(39) : "rcx", "r11", "memory");
            return ret + r;
        }
        default: return -1;
    }
    return r;
}
''', ['-fcf-protection=none'])
            elf = ELF.from_file(so, allow_tls=True, machines=(62,))
            # Either cleanly forms a window not crossing case 6's target or rejects with 5-byte window error;
            # must NEVER silently swallow case 6's jump-table entry.
            try:
                windows, _, _ = scan_x86_64(elf)
            except ValueError as err:
                self.assertRegex(str(err), '5-byte patch window|falls inside')
            else:
                from aot.emit_x86_64 import _recover_jump_table_targets, executable_sections
                from capstone import Cs, CS_ARCH_X86, CS_MODE_64
                cs = Cs(CS_ARCH_X86, CS_MODE_64); cs.detail = True; cs.skipdata = True
                secs = executable_sections(elf)
                exec_ranges = [(a, a + len(d)) for a, d in secs]
                jtargets = set()
                for a, d in secs:
                    insns = list(cs.disasm(d, a))
                    jtargets.update(_recover_jump_table_targets(elf, insns, exec_ranges, {i.address for i in insns}))
                for w in windows:
                    for t in jtargets:
                        self.assertFalse(w['address'] < t < w['end'])

    def test_x86_64_adjacent_jump_tables_and_large_table_scan_cleanly(self):
        # Two adjacent PIC jump tables plus a %fs: stack-protected function must scan without bogus mid-instruction errors.
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            so = self.compile(root, 'adj_tables', '''
int sw1(int x) {
    volatile char buf[16];
    buf[0] = (char)x;
    switch (x) {
        case 0: return buf[0] + 1; case 1: return buf[0] + 3; case 2: return buf[0] + 5;
        case 3: return buf[0] + 7; case 4: return buf[0] + 11; case 5: return buf[0] + 13;
        default: return -1;
    }
}
int sw2(int x) {
    volatile char buf[16];
    buf[0] = (char)x;
    switch (x) {
        case 0: return buf[0] + 2; case 1: return buf[0] + 4; case 2: return buf[0] + 6;
        case 3: return buf[0] + 8; case 4: return buf[0] + 10; case 5: return buf[0] + 12;
        default: return -2;
    }
}
void __stack_chk_fail(void) { __builtin_trap(); }
''', ['-fstack-protector-strong'])
            elf = ELF.from_file(so, allow_tls=True, machines=(62,))
            windows, _, fs_sites = scan_x86_64(elf)
            self.assertGreaterEqual(len(fs_sites), 2)
            self.assertGreaterEqual(len(windows), 2)

        # Synthetic 1,025-entry jump table with an unrelated cmp/ja before lea:
        # all 1,025 entries must be recovered (no 1024 cap and no false cmp/ja truncation).
        from types import SimpleNamespace
        from unittest.mock import patch
        # 0x1000: cmp esi, 1 (83 fe 01); ja 0x101c (77 17); lea rdx, [rip + 0xff1] -> 0x2000 (48 8d 15 f1 0f 00 00);
        #         jmp rax (ff e0);
        # 0x100e: mov eax, 39 (b8 27 00 00 00);
        # 0x1013: syscall (0f 05); ret (c3);
        # 0x101c: ret (c3)
        code = bytes.fromhex(
            '83fe01'                # 0x1000: cmp esi, 1
            '7717'                  # 0x1003: ja 0x101c
            '488d15f10f0000'        # 0x1005: lea rdx, [rip + 0xff1] -> 0x100c + 0xff4? wait: 0x100c + 0xff4 = 0x2000
            'ffe0'                  # 0x100c: jmp rax
            'b827000000'            # 0x100e: mov eax, 39
            '0f05'                  # 0x1013: syscall (entry 1024!)
            'c3'                    # 0x1015: ret
            '909090909090'          # 0x1016..0x101b: nop pad
            'c3'                    # 0x101c: ret
        )
        # Fix lea disp: next_pc = 0x100c, target = 0x2000 -> disp = 0xff4
        code = code[:8] + struct.pack('<i', 0xff4) + code[12:]
        rodata = struct.pack('<' + 'i' * 1025, *([-0xfe4] * 1024 + [-0xfed]))  # 1024 -> 0x101c, entry 1024 -> 0x1013
        mem = {0x1000: code, 0x2000: rodata}
        def fake_read(addr, size):
            for base, blob in mem.items():
                if base <= addr and addr + size <= base + len(blob):
                    return blob[addr - base:addr - base + size]
            raise ValueError(hex(addr))
        elf = SimpleNamespace(
            symbols=[], relocs=[], tag=lambda t: 0,
            loads=[(1, 5, 0, 0x1000, 0, len(code), len(code), 0x1000),
                   (1, 4, 0, 0x2000, 0, len(rodata), len(rodata), 0x1000)],
            read=fake_read,
        )
        # Entry 1024 points to 0x1013 (2-byte syscall + ret), so it MUST split the block and reject
        # with 5-byte window error rather than silently swallowing 0x1013 into [0x100e..0x1015).
        with patch('aot.emit_x86_64.executable_sections', return_value=[(0x1000, code)]):
            with self.assertRaisesRegex(ValueError, '5-byte patch window'):
                scan_x86_64(elf)

    def test_x86_64_syscall_free_tls_get_addr_and_mixed_provider_have_no_dangling_symbols(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            # Syscall-free library with default GD TLS (__tls_get_addr)
            self.compile(root, 'gd', '''
__thread int counter = 9;
int bump(void) { return ++counter; }
void *__tls_get_addr(void *p) { return p; }
''', ['-Wl,-soname,gd.so'])
            # Prepare with a mixed native provider (one query + one ordinary scalar)
            self.compile(root, 'mixed_prov', '''
int scalar_fn(int x) { return x + 1; }
int query_fn(int id, void **out) { *out = (void *)scalar_fn; return id; }
''', ['-Wl,-soname,mixed_prov.so'])
            app = self.compile(root, 'mixed_app', '''
extern int scalar_fn(int);
extern int query_fn(int, void **);
__thread int tls_v = 3;
int use_all(void) { void *p = 0; query_fn(0, &p); return scalar_fn(tls_v); }
''', ['-L' + str(root), '-l:mixed_prov.so', '-ftls-model=initial-exec'])
            iface = root / 'mixed_prov.json'
            iface.write_text(json.dumps({
                'schema': 1, 'architecture': 'x86_64', 'soname': 'mixed_prov.so',
                'native_install_name': '@rpath/libmixed.dylib',
                'exports': ['scalar_fn', 'query_fn'],
                'signatures': {
                    'scalar_fn': {'arguments': ['i32'], 'result': 'i32'},
                    'query_fn': {
                        'arguments': ['i32', 'ptr'], 'result': 'i32',
                        'function_pointer_output': {'argument': 1, 'unavailable_result': 500},
                    },
                },
            }))
            report = prepare_bundle(app, root / 'prepared', native_providers=[iface])
            native_c = (root / 'prepared/native.c').read_text()
            abi_s = (root / 'prepared/native_abi.S').read_text()
            self.assertIn('aot_import___tls_get_addr', native_c)
            # Resolver must NOT reference a nonexistent bridge for ordinary scalar_fn.
            self.assertIn('query_fn', report['native_abi_bridges'])
            self.assertNotIn('scalar_fn', report['native_abi_bridges'])
            self.assertNotIn('_aot_native_n1_s0', native_c)
            self.assertIn('_aot_native_n1_s1', abi_s)

    @unittest.skipUnless(shutil.which('cc') and __import__('platform').machine() == 'x86_64',
                         'requires x86-64 host C compiler')
    def test_x86_64_bridge_preserves_16_byte_stack_alignment_at_runtime(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            asm_parts = []
            for name, args, out_idx in (
                ('bridge2', ['i32', 'ptr'], 1),
                ('bridge7', ['i64'] * 6 + ['ptr'], 6),
                ('bridge8', ['i64'] * 6 + ['i32', 'ptr'], 7),
            ):
                asm = emit_bridge(
                    name, 'target_' + name,
                    {'arguments': args, 'result': 'i32',
                     'function_pointer_output': {'argument': out_idx, 'unavailable_result': 500}},
                    pointer_resolver='resolve_ptr', private=False, architecture='x86_64',
                )
                asm_parts.append(asm.replace('.private_extern', '#'))
            (root / 'bridges.S').write_text('\n'.join(asm_parts))
            (root / 'main.c').write_text('''
#include <assert.h>
#include <stdint.h>
static int dummy(void) { return 7; }
static void check_aligned(void) {
    /* Verify aligned SSE store does not fault and rsp is 16-byte aligned in callee. */
    volatile __attribute__((aligned(16))) char buf[16];
    __asm__ volatile("movaps %%xmm0, %0" : "=m"(buf) :: "memory");
}
void *resolve_ptr(void *p) { check_aligned(); return p; }
int target_bridge2(int a, void **out) { check_aligned(); *out = (void *)dummy; return a; }
int target_bridge7(long a, long b, long c, long d, long e, long f, void **out) {
    check_aligned(); assert(a+b+c+d+e+f == 21); *out = (void *)dummy; return 0;
}
int target_bridge8(long a, long b, long c, long d, long e, long f, int g, void **out) {
    check_aligned(); assert(a+b+c+d+e+f+g == 28); *out = (void *)dummy; return 0;
}
extern int bridge2(int, void **);
extern int bridge7(long, long, long, long, long, long, void **);
extern int bridge8(long, long, long, long, long, long, int, void **);
int main(void) {
    void *p = 0;
    assert(bridge2(0, &p) == 0 && p == (void *)dummy);
    p = 0;
    assert(bridge7(1,2,3,4,5,6,&p) == 0 && p == (void *)dummy);
    p = 0;
    assert(bridge8(1,2,3,4,5,6,7,&p) == 0 && p == (void *)dummy);
    return 0;
}
''')
            exe = root / 'check_bridge'
            subprocess.run(['cc', '-no-pie', str(root / 'main.c'), str(root / 'bridges.S'), '-o', str(exe)], check=True)
            subprocess.run([str(exe)], check=True)

    def test_x86_64_ifunc_resolver_evaluates_rip_relative_selection(self):
        from types import SimpleNamespace
        from aot.ifunc import Resolver
        # endbr64; xor eax, eax; add eax, -1 (CF must be 0); jc fail;
        # mov eax, 1; shr eax, 1 (CF must be 1); jnc fail; lea rax, [rip+0x10]; ret
        code = bytes.fromhex(
            'f30f1efa'              # 0x1000: endbr64
            '31c0'                  # 0x1004: xor eax, eax
            '83c0ff'                # 0x1006: add eax, -1  (0 + 0xffffffff -> no carry!)
            '7213'                  # 0x1009: jc 0x101e (fail)
            'b801000000'            # 0x100b: mov eax, 1
            'd1e8'                  # 0x1010: shr eax, 1  (CF = 1)
            '730a'                  # 0x1012: jnc 0x101e (fail)
            '488d0510000000'        # 0x1014: lea rax, [rip + 0x10] -> 0x101b + 0x10 = 0x102b
            'c3'                    # 0x101b: ret
            '9090'                  # 0x101c: pad
            '31c0c3'                # 0x101e: fail: xor eax, eax; ret
        ) + b'\x90' * 0x40
        elf = SimpleNamespace(
            machine=62, relocs=[], symbols=[],
            loads=[(1, 5, 0, 0x1000, 0, len(code), len(code), 0x1000)],
            read=lambda addr, size: code[addr - 0x1000:addr - 0x1000 + size],
        )
        self.assertEqual(Resolver(elf).resolve(0x1000), 0x102b)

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

    def test_x86_64_short_blocks_rsp_trailing_cf_and_direct_branch_redirection(self):
        from types import SimpleNamespace
        from unittest.mock import patch
        from aot.emit_x86_64 import lower_window_x86_64

        # 1. rsp-using instruction (add rsp, 8 = 48 83 c4 08) + 4B fs load executes outside spill frame.
        rsp_code = bytes.fromhex('64418b06' + '4883c408' + 'c3')  # mov eax, fs:[r14]; add rsp, 8; ret
        with patch('aot.emit_x86_64.executable_sections', return_value=[(0x1000, rsp_code)]):
            windows, _, _ = scan_x86_64(None)
        self.assertEqual(len(windows), 1)
        lines, _, _ = lower_window_x86_64(windows[0])
        self.assertIn('.byte 72,131,196,8', lines)
        self.assertLess(lines.index('popfq'), lines.index('.byte 72,131,196,8'))

        # 2. Trailing 2B jmp absorbed with 3B fs load -> 5B window.
        tail_jmp = bytes.fromhex('648b00' + 'eb00' + 'c3')  # mov eax, fs:[rax]; jmp 0x1005; ret
        with patch('aot.emit_x86_64.executable_sections', return_value=[(0x1000, tail_jmp)]):
            windows, _, _ = scan_x86_64(None)
        self.assertEqual(len(windows), 1)
        lines, _, _ = lower_window_x86_64(windows[0])
        self.assertEqual(lines[-1], 'jmp Lelf_1005')

        # 3. Direct branch redirection: 4B fs site followed by cmp eax, 4 targeted ONLY by direct jmp,
        # including a 2B short jmp after a 6B je fallthrough!
        # 0x1000: mov eax, fs:[r14] (4B: 64 41 8b 06)
        # 0x1004: cmp eax, 4        (3B: 83 f8 04)   <- direct target of 0x100d & 0x1018
        # 0x1007: je 0x101a         (6B: 0f 84 0d 00 00 00)
        # 0x100d: jmp 0x1004        (2B: eb f5)      <- 2B short branch right after 6B je!
        # 0x100f: nop; nop; nop; nop (4B)
        # 0x1013: jmp 0x1004        (5B: e9 ec ff ff ff)
        # 0x1018: nop; nop; ret     (3B: 90 90 c3)
        redir_code = bytes.fromhex(
            '64418b06'
            '83f804'
            '0f840d000000'
            'ebf5'
            '90909090'
            'e9ecffffff'
            '9090c3'
        )
        with patch('aot.emit_x86_64.executable_sections', return_value=[(0x1000, redir_code)]):
            windows, _, _ = scan_x86_64(None)
        redirs = {a for w in windows for a in w['interior_entries']}
        self.assertIn(0x1004, redirs)
        w0 = next(w for w in windows if w['address'] == 0x1000)
        w0_lines, _, _ = lower_window_x86_64(w0, redirs)
        self.assertIn('Lredir_1004:', w0_lines)
        # Both branches targeting 0x1004 must emit jumps to Lredir_1004.
        all_lines = []
        for w in windows:
            lns, _, _ = lower_window_x86_64(w, redirs)
            all_lines.extend(lns)
        self.assertEqual(sum(1 for ln in all_lines if ln == 'jmp Lredir_1004'), 2, all_lines)

        # 4. If 0x1004 is a symbol (known_entries), redirection MUST NOT absorb it.
        elf_fixed = SimpleNamespace(
            symbols=[{'shndx': 1, 'value': 0x1004}], relocs=[], tag=lambda t: 0,
        )
        with patch('aot.emit_x86_64.executable_sections', return_value=[(0x1000, redir_code)]):
            with self.assertRaisesRegex(ValueError, '5-byte patch window'):
                scan_x86_64(elf_fixed)

    def test_x86_64_ifunc_not_sar_high_byte_and_null_init_hook(self):
        from types import SimpleNamespace
        from aot.ifunc import Resolver
        # endbr64; mov ecx, 0x1000; test ch, 0x10; je fail;
        # mov esi, 0; not esi; and esi, 0x120; je fail;
        # mov eax, -4; sar eax, 1; cmp eax, -2; jne fail;
        # mov qword ptr [rip + 0x40], rax; lea rax, [rip + 0x20]; ret
        code = bytes.fromhex(
            'f30f1efa'                  # 0x1000: endbr64
            'b900100000'                # 0x1004: mov ecx, 0x1000
            'f6c510'                    # 0x1009: test ch, 0x10 (NZ -> je not taken)
            '7424'                      # 0x100c: je 0x1032 (fail)
            'be00000000'                # 0x100e: mov esi, 0
            'f7d6'                      # 0x1013: not esi (0xffffffff)
            '81e620010000'              # 0x1015: and esi, 0x120 (NZ)
            '7415'                      # 0x101b: je 0x1032 (fail)
            'b8fcffffff'                # 0x101d: mov eax, -4
            'd1f8'                      # 0x1022: sar eax, 1 (-2)
            '83f8fe'                    # 0x1024: cmp eax, -2 (Z)
            '7509'                      # 0x1027: jne 0x1032 (fail)
            '488d0507000000'            # 0x1029: lea rax, [rip + 7] -> 0x1037
            'c3'                        # 0x1030: ret
            '90'                        # 0x1031: nop
            '31c0c3'                    # 0x1032: fail: xor eax, eax; ret
            '9090'                      # 0x1035..0x1036
            'c3'                        # 0x1037: target: ret
        )
        elf = SimpleNamespace(
            machine=62, relocs=[], symbols=[],
            loads=[(1, 5, 0, 0x1000, 0, len(code), len(code), 0x1000)],
            read=lambda addr, size: code[addr - 0x1000:addr - 0x1000 + size],
        )
        self.assertEqual(Resolver(elf).resolve(0x1000), 0x1037)
        # Null return (glibc init_cacheinfo style) allowed only when allow_null=True.
        self.assertEqual(Resolver(elf).resolve(0x1032, allow_null=True), 0)
        with self.assertRaisesRegex(ValueError, 'executable address'):
            Resolver(elf).resolve(0x1032, allow_null=False)

    @unittest.skipUnless(shutil.which('cc') and __import__('platform').machine() == 'x86_64'
                         and __import__('sys').platform.startswith('linux'),
                         'requires Linux x86-64 C compiler')
    def test_x86_64_xsave_preserves_avx_ymm_registers_across_vzeroupper(self):
        from aot.emit_x86_64 import save_frame_x86_64, restore_frame_x86_64, vec_helpers_x86_64
        from aot.lower import X86_64_XSAVE_INIT_C
        xsave_c = X86_64_XSAVE_INIT_C

        asm = ['.intel_syntax noprefix', '.text', '.globl test_trampoline', 'test_trampoline:']
        asm += save_frame_x86_64()
        asm += ['call clobber_vectors']
        asm += restore_frame_x86_64()
        asm += ['ret', '.p2align 4']
        asm += vec_helpers_x86_64()
        # Linux ELF symbols do not have a leading underscore.
        asm_text = '\n'.join(asm).replace('_aot_xsave_mask_lo', 'aot_xsave_mask_lo') + '\n'

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / 'tramp.S').write_text(asm_text)
            (root / 'main.c').write_text(f'''
#include <assert.h>
#include <stdint.h>
#include <string.h>
{xsave_c}
extern void test_trampoline(void);
void clobber_vectors(void) {{
    /* Verify DF=0 inside native C helper even when guest had STD set. */
    uint64_t rflags;
    __asm__ volatile("pushfq; pop %0" : "=r"(rflags));
    assert((rflags & (1ULL << 10)) == 0);
    /* Clobber all XMMs and, if AVX is enabled, execute vzeroupper to wipe upper YMM halves. */
    __asm__ volatile("pxor %%xmm0, %%xmm0; pxor %%xmm7, %%xmm7" ::: "xmm0", "xmm7");
    if (aot_xsave_mask_lo & 4u) {{
        __asm__ volatile(".byte 0xc5, 0xf8, 0x77"); /* vzeroupper */
    }}
}}
static void run_sse_check(void) {{
    uint64_t in0[2] = {{0x1122334455667788ULL, 0x99aabbccddeeff00ULL}};
    uint64_t out0[2] = {{0, 0}};
    uint64_t *out_ptr = out0;
    uint64_t flags_after = 0;
    __asm__ volatile(
        "movdqu (%2), %%xmm0\\n"
        "std\\n"
        "call test_trampoline\\n"
        "pushfq\\n"
        "pop %0\\n"
        "cld\\n"
        "movdqu %%xmm0, (%1)\\n"
        : "=&r"(flags_after) : "r"(out_ptr), "r"(in0) : "xmm0", "memory"
    );
    assert((flags_after & (1ULL << 10)) != 0); /* guest DF restored */
    assert(memcmp(in0, out0, 16) == 0);
}}
static void run_avx_check(void) {{
    uint64_t in0[4] = {{0x1111111111111111ULL, 0x2222222222222222ULL,
                       0x3333333333333333ULL, 0x4444444444444444ULL}};
    uint64_t in7[4] = {{0x5555555555555555ULL, 0x6666666666666666ULL,
                       0x7777777777777777ULL, 0x8888888888888888ULL}};
    uint64_t out0[4] = {{0}}, out7[4] = {{0}};
    /* vmovdqu ymm0, [in0]; vmovdqu ymm7, [in7]; call test_trampoline; vmovdqu [out0], ymm0; vmovdqu [out7], ymm7 */
    __asm__ volatile(
        "vmovdqu (%2), %%ymm0\\n"
        "vmovdqu (%3), %%ymm7\\n"
        "call test_trampoline\\n"
        "vmovdqu %%ymm0, (%0)\\n"
        "vmovdqu %%ymm7, (%1)\\n"
        :: "r"(out0), "r"(out7), "r"(in0), "r"(in7) : "xmm0", "xmm7", "memory"
    );
    assert(memcmp(in0, out0, 32) == 0);
    assert(memcmp(in7, out7, 32) == 0);
}}
int main(void) {{
    /* First test the SSE fallback path (aot_xsave_mask_lo == 0). */
    aot_xsave_mask_lo = 0;
    run_sse_check();
    /* Now enable OSXSAVE detection and verify upper YMM halves survive vzeroupper. */
    aot_init_xsave();
    run_sse_check();
    if (aot_xsave_mask_lo & 4u) {{
        run_avx_check();
    }}
    return 0;
}}
''')
            exe = root / 'xsave_test'
            subprocess.run(['cc', '-mavx', '-no-pie', str(root / 'main.c'), str(root / 'tramp.S'), '-o', str(exe)], check=True)
            subprocess.run([str(exe)], check=True)

    @unittest.skipUnless(
        __import__('sys').platform.startswith('linux')
        and __import__('platform').machine() == 'x86_64'
        and Path('/lib/x86_64-linux-gnu/libc.so.6').is_file()
        and Path('/lib64/ld-linux-x86-64.so.2').is_file(),
        'requires host x86-64 glibc and loader',
    )
    def test_x86_64_host_glibc_bootstrap_prepares_cleanly(self):
        from aot.lower import extract_tid_offset
        from aot.tunables import extract as extract_tunables
        libc_path = Path('/lib/x86_64-linux-gnu/libc.so.6')
        ld_path = Path('/lib64/ld-linux-x86-64.so.2')
        libc_elf = ELF.from_file(libc_path, allow_tls=True, machines=(62,))
        ld_elf = ELF.from_file(ld_path, allow_tls=True, machines=(62,))
        tid_offset = extract_tid_offset(libc_elf)
        self.assertGreater(tid_offset, 0)
        self.assertLessEqual(tid_offset, 0x1000)
        tunables = extract_tunables(ld_elf)
        self.assertGreater(len(tunables), 10)
        with tempfile.TemporaryDirectory() as temporary:
            report = prepare_bundle(
                libc_path,
                Path(temporary) / 'glibc-x86-prepared',
                [Path('/lib/x86_64-linux-gnu'), Path('/lib64')],
                experimental=True,
            )
            self.assertEqual(report['architecture'], 'x86_64')
            self.assertEqual(report['tid_offset'], tid_offset)
            self.assertGreater(len(report['loader_tunables']), 10)
            self.assertEqual(report['missing_required'], [])
            # Verify init_cacheinfo's non-zero 1 MiB threshold (.quad 0x100000)
            # was persisted into the emitted image.S rather than left as zero in .bss,
            # and no JUMP_SLOT import carries a spurious non-zero addend.
            mod_dir = report['native_build']['modules'][0]
            image_s = (Path(temporary) / 'glibc-x86-prepared' / mod_dir / 'image.S').read_text()
            self.assertIn('.quad 0x100000', image_s)
            import re
            self.assertIsNone(re.search(r'\.quad _aot_import_[A-Za-z0-9_]+[+-]\d+', image_s))
            native_c = (Path(temporary) / 'glibc-x86-prepared' / 'native.c').read_text()
            self.assertIn('g___libc_early_init(1);', native_c)
            self.assertIn('#define AOT_TLS_STATIC_SIZE_OFFSET', native_c)

    @unittest.skipUnless(shutil.which('cc') and __import__('sys').platform.startswith('linux'),
                         'requires Linux C compiler')
    def test_aot_brk_zeroes_shrunk_heap_before_regrow(self):
        native_src = (ROOT / 'aot/native.c').read_text()
        start = native_src.index('static pthread_mutex_t brk_lock')
        end = native_src.index('\nstatic long aot_gettimeofday', start)
        brk_src = native_src[start:end]
        with tempfile.TemporaryDirectory() as temporary:
            src = Path(temporary) / 'brk_test.c'
            src.write_text(f'''
#include <assert.h>
#include <pthread.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
{brk_src}
int main(void) {{
    long base = aot_brk(0);
    assert(base != 0);
    long hi = aot_brk(base + 65536);
    assert(hi == base + 65536);
    memset((void *)base, 0xaa, 65536);
    assert(aot_brk(base + 4096) == base + 4096);
    assert(aot_brk(base + 65536) == base + 65536);
    unsigned char *p = (unsigned char *)base;
    for (int i = 0; i < 4096; i++) assert(p[i] == 0xaa);
    for (int i = 4096; i < 65536; i++) assert(p[i] == 0);
    return 0;
}}
''')
            exe = Path(temporary) / 'brk_test'
            subprocess.run(['cc', '-Wall', '-Wextra', '-Werror', str(src), '-lpthread', '-o', str(exe)], check=True)
            subprocess.run([str(exe)], check=True)

    def test_x86_64_call_absorption_tunable_shift_add_and_tid_rseq_bounds(self):
        import struct
        from types import SimpleNamespace
        from unittest.mock import patch
        from aot.emit_x86_64 import lower_window_x86_64
        from aot.lower import extract_tid_offset, extract_rseq_offset
        from aot.tunables import extract as extract_tunables

        # 1. 4-byte %fs: sandwiched between two 5-byte direct calls (glibc 2.39 pattern).
        # 0x1000: call 0x1020 (e8 1b 00 00 00)
        # 0x1005: mov rdi, qword ptr fs:[rbx] (64 48 8b 3b)
        # 0x1009: call 0x1020 (e8 12 00 00 00)
        # 0x100e: jmp 0x1020  (eb 10)
        call_code = bytes.fromhex('e81b000000' + '64488b3b' + 'e812000000' + 'eb10') + b'\x90' * 0x20 + b'\xc3'
        with patch('aot.emit_x86_64.executable_sections', return_value=[(0x1000, call_code)]):
            windows, _, _ = scan_x86_64(None)
        self.assertEqual(len(windows), 1)
        lines, _, _ = lower_window_x86_64(windows[0])
        self.assertIn('call Lelf_1020', lines)
        self.assertIn('cld', lines)

        # 2. glibc 2.39 x86-64 tunable stride via shl 4; add; shl 3 (= 136 bytes).
        # 0x1000: lea r9, [rip + 0xf9] (table at 0x1100)
        # mov rax, rdi; shl rax, 4; add rax, rdi; shl rax, 3; lea rsi, [r9+rax]
        # mov r8d, [rsi+0x30]; mov rax, [rsi+0x58]; cmp byte ptr [rsi+0x68], 0; ret
        tun_code = bytes.fromhex(
            '4c8d0df9000000'        # 0x1000 (7B): lea r9, [rip + 0xf9] -> 0x1100
            '4889f8'                # mov rax, rdi
            '48c1e004'              # shl rax, 4
            '4801f8'                # add rax, rdi
            '48c1e003'              # shl rax, 3
            '498d3401'              # lea rsi, [r9 + rax]
            '448b4630'              # mov r8d, dword ptr [rsi + 0x30]
            '488b4658'              # mov rax, qword ptr [rsi + 0x58]
            '807e6800'              # cmp byte ptr [rsi + 0x68], 0
            'c3'
        )
        entry = bytearray(136)
        entry[:18] = b'glibc.cpu.hwcaps\x00\x00'
        struct.pack_into('<I', entry, 48, 3)
        table_bytes = bytes(entry) + bytes(136)
        mem = tun_code.ljust(0x100, b'\x90') + table_bytes
        ld_elf = SimpleNamespace(
            machine=62,
            symbols=[{'name': '__tunable_get_val', 'shndx': 1, 'value': 0x1000, 'size': len(tun_code)}],
            read=lambda addr, size: mem[addr - 0x1000:addr - 0x1000 + size],
        )
        entries = extract_tunables(ld_elf)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]['name'], 'glibc.cpu.hwcaps')

        # 3. x86-64 TID offset out-of-bounds (0x1000 or 0xf00) must be rejected; rseq from sched_getcpu (0x924 -> 0x920).
        self_bytes = bytes.fromhex('64488b042510000000c3')  # mov rax, fs:[0x10]; ret
        bad_lock = bytes.fromhex('648b0c2500100000c3')      # mov ecx, fs:[0x1000]; ret
        rseq_fn = bytes.fromhex('648b042524090000c3')       # mov eax, fs:[0x924]; ret
        blob = self_bytes.ljust(0x20, b'\x90') + bad_lock.ljust(0x20, b'\x90') + rseq_fn
        fake_libc = SimpleNamespace(
            machine=62,
            symbols=[
                {'name': 'pthread_self', 'shndx': 1, 'value': 0x1000, 'size': len(self_bytes), 'version_hidden': False},
                {'name': 'pthread_mutex_lock', 'shndx': 1, 'value': 0x1020, 'size': len(bad_lock), 'version_hidden': False},
                {'name': 'sched_getcpu', 'shndx': 1, 'value': 0x1040, 'size': len(rseq_fn), 'version_hidden': False},
            ],
            read=lambda addr, size: blob[addr - 0x1000:addr - 0x1000 + size],
        )
        with self.assertRaisesRegex(ValueError, 'pthread descriptor layout'):
            extract_tid_offset(fake_libc)
        self.assertEqual(extract_rseq_offset(fake_libc), 0x920)


if __name__ == '__main__':
    unittest.main()
