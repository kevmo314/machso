"""Regression tests for ELF RELR, TLS layout, x18 lowering, ABI bridges, and Mach-O tries."""
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from aot.bundle import Bundle
from aot.emit import lower_x18, scan
from aot.macho import exports, finish, make_trie
from aot.native_abi import emit_bridge
from compile_bundle import prepare_bundle
from machso import ELF


class CoreFixesTests(unittest.TestCase):
    def test_x18_vector_register_write_is_saved_before_restore(self):
        # fmov d31, x18 -> writes d31; lower_x18 must save q31 before restore_frame.
        site = {'address': 0x1000, 'kind': 'x18', 'instruction': 'fmov d31, x18', 'writes': ['d31']}
        lines, _ = lower_x18(site)
        self.assertIn('str q31, [sp, #752]', lines)
        inst_index = lines.index('fmov d31, x16')
        save_index = lines.index('str q31, [sp, #752]')
        restore_index = len(lines) - 1 - lines[::-1].index('ldp q30, q31, [sp, #736]')
        self.assertLess(inst_index, save_index)
        self.assertLess(save_index, restore_index)

    def test_x18_adr_uses_adrp_add_for_long_range(self):
        site = {'address': 0x1000, 'kind': 'x18', 'instruction': 'adr x18, #0x2040', 'writes': ['x18']}
        lines, targets = lower_x18(site)
        self.assertEqual(targets, {0x2040})
        self.assertTrue(any('adrp x16, Lelf_2040@PAGE' in line for line in lines))
        self.assertTrue(any('add x16, x16, Lelf_2040@PAGEOFF' in line for line in lines))
        self.assertFalse(any(line.startswith('adr ') for line in lines))

    def test_x18_sp_writeback_is_rejected(self):
        site = {'address': 0x1000, 'kind': 'x18', 'instruction': 'stp x18, x19, [sp, #-16]!', 'writes': ['sp']}
        with self.assertRaisesRegex(ValueError, 'modifying sp'):
            lower_x18(site)

    def test_bic_does_not_reset_syscall_number(self):
        # mov x8, #172; bic x0, x0, #1; svc #0
        code = struct.pack('<III', 0xd2801588, 0x927ff800, 0xd4000001)
        with patch('aot.emit.executable_sections', return_value=[(0, code)]):
            sites, _ = scan(None)
        syscalls = [s for s in sites if s['kind'] == 'syscall']
        self.assertEqual(len(syscalls), 1)
        self.assertEqual(syscalls[0]['number'], 172)

    def test_make_trie_and_exports_handle_deep_symbols_iteratively(self):
        # Deeper than Python's default recursion limit (1000).
        entries = {'_' + 'a' * i + 'Z': bytes([0, 1]) for i in range(1, 1400, 2)}
        trie = make_trie(entries)
        header = struct.pack('<8I', 0xfeedfacf, 0x100000c, 0, 6, 1, 16, 0, 0)
        cmd = struct.pack('<4I', 0x80000033, 16, 48, len(trie))
        _, _, _, parsed = exports(header + cmd + trie)
        self.assertEqual(parsed, entries)

    def test_exports_supports_dyld_info_fallback(self):
        trie = make_trie({'_alpha': b'\x00\x10', '_beta': b'\x00\x20'})
        header = struct.pack('<8I', 0xfeedfacf, 0x100000c, 0, 6, 1, 48, 0, 0)
        dyld_info = struct.pack('<12I', 0x80000022, 48, 0, 0, 0, 0, 0, 0, 0, 0, 80, len(trie))
        _, start, size, parsed = exports(header + dyld_info + trie)
        self.assertEqual((start, size), (80, len(trie)))
        self.assertEqual(set(parsed), {'_alpha', '_beta'})

    def test_darwin_export_bridge_extends_narrow_returns(self):
        for result, expected in (('i8', 'sxtb w0, w0'), ('u8', 'uxtb w0, w0'),
                                 ('i16', 'sxth w0, w0'), ('u16', 'uxth w0, w0')):
            asm = emit_bridge('_g_fn', '_aot_n0_s1', {'arguments': [], 'result': result},
                              caller_abi='darwin', indirect=True, private=False)
            self.assertIn(f'    {expected}', asm)

    def test_aarch64_open_flags_match_linux_arm64_abi(self):
        native = (Path(__file__).resolve().parents[1] / 'aot/native.c').read_text()
        self.assertIn('if (flags & 040000) native |= O_DIRECTORY;', native)
        self.assertIn('if (flags & 0100000) native |= O_NOFOLLOW;', native)

    @unittest.skipUnless(shutil.which('aarch64-linux-gnu-gcc'), 'needs ARM64 cross compiler')
    def test_relr_packed_relative_relocations_are_decoded(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / 'relr.c').write_text(
                'static int a(void){return 1;} static int b(void){return 2;}\n'
                'int (*ptrs[])(void)={a,b,a,b,a,b,a,b};\n'
                'int sum(void){int s=0;for(int i=0;i<8;i++)s+=ptrs[i]();return s;}\n'
            )
            out = root / 'relr.so'
            subprocess.run(['aarch64-linux-gnu-gcc', '-shared', '-fPIC', '-nostdlib',
                            '-Wl,-z,pack-relative-relocs', str(root / 'relr.c'), '-o', str(out)],
                           check=True)
            with ELF.from_file(out) as elf:
                self.assertTrue(elf.tag(36))
                relatives = [r for r in elf.relocs if r[1] == 1027]
                self.assertGreaterEqual(len(relatives), 8)
            report = prepare_bundle(out, root / 'prepared')
            self.assertIn('sum', report['public_names'])

    @unittest.skipUnless(shutil.which('aarch64-linux-gnu-gcc'), 'needs ARM64 cross compiler')
    def test_imported_gd_tls_uses_defining_module_dtprel_and_first_tls_padding(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / 'provider.c').write_text(
                '__attribute__((aligned(64))) __thread int first = 11;\n'
                '__thread int second = 22;\n'
                'void *__tls_get_addr(void *p) { return p; }\n'
            )
            (root / 'consumer.c').write_text(
                'extern __thread int second;\n'
                'int read_second(void) { return second; }\n'
            )
            subprocess.run(['aarch64-linux-gnu-gcc', '-shared', '-fPIC', '-nostdlib',
                            '-mtls-dialect=trad', str(root / 'provider.c'),
                            '-Wl,-soname,provider.so', '-o', str(root / 'provider.so')], check=True)
            subprocess.run(['aarch64-linux-gnu-gcc', '-shared', '-fPIC', '-nostdlib',
                            '-mtls-dialect=trad', str(root / 'consumer.c'),
                            '-L' + str(root), '-l:provider.so', '-o', str(root / 'consumer.so')], check=True)
            bundle = Bundle(root / 'consumer.so', [root])
            provider_node = next(n for n in bundle.nodes if n.name == 'provider.so')
            consumer_node = next(n for n in bundle.nodes if n.name == 'consumer.so')
            second_def = next(s for s in provider_node.elf.symbols if s['name'] == 'second')
            self.assertGreater(second_def['value'], 0)
            imp_idx = next(i for i, s in enumerate(consumer_node.elf.symbols) if s['name'] == 'second')
            self.assertEqual(bundle.plans[consumer_node.index].tls_dtprel[imp_idx], second_def['value'])
            # Also verify first_tls padding is honored when the first module has alignment > 16.
            bundle2 = Bundle(root / 'provider.so')
            bundle2.emit(root / 'prepared_provider')
            p_plan = bundle2.plans[bundle2.nodes[0].index]
            self.assertGreater(p_plan.tls_padding, 0)
            asm = (root / 'prepared_provider/n0/image.S').read_text()
            self.assertIn(f'.space {0x1000 + 16 + p_plan.tls_padding}', asm)


if __name__ == '__main__':
    unittest.main()
