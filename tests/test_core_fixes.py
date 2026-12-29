"""Regression tests for ELF RELR, TLS layout, x18 lowering, IFUNC, ABI bridges, and Mach-O tries."""
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from aot.bundle import Bundle
from aot.emit import lower_x18, scan
from aot.ifunc import Resolver
from aot.lower import extract_tid_offset
from aot.macho import exports, make_trie
from aot.native_abi import emit_bridge
from compile_bundle import prepare_bundle
from machso import ELF

ROOT = Path(__file__).resolve().parents[1]


def synthetic_relr_elf(relr_entries, slot_values, machine=183):
    """Build a minimal ET_DYN ELF64 with DT_RELR/DT_RELRSZ/DT_RELRENT."""
    page = 0x1000
    data = bytearray(0x4000)
    # Program headers: PT_LOAD RX (0x0..0x1000), PT_LOAD RW (0x1000..0x4000), PT_DYNAMIC
    phoff = 64
    dyn_vaddr = 0x1000
    str_vaddr = 0x1200
    sym_vaddr = 0x1300
    hash_vaddr = 0x1400
    relr_vaddr = 0x1500
    relr_bytes = b''.join(struct.pack('<Q', e) for e in relr_entries)
    data[relr_vaddr:relr_vaddr + len(relr_bytes)] = relr_bytes
    for addr, val in slot_values.items():
        struct.pack_into('<Q', data, addr, val)
    # DT_HASH: nbucket=1, nchain=1 (only STN_UNDEF)
    struct.pack_into('<IIII', data, hash_vaddr, 1, 1, 0, 0)
    data[str_vaddr:str_vaddr + 1] = b'\0'
    dyn_entries = [
        (4, hash_vaddr),      # DT_HASH
        (5, str_vaddr),       # DT_STRTAB
        (6, sym_vaddr),       # DT_SYMTAB
        (10, 1),              # DT_STRSZ
        (36, relr_vaddr),     # DT_RELR
        (35, len(relr_bytes)),# DT_RELRSZ
        (37, 8),              # DT_RELRENT
        (0, 0),               # DT_NULL
    ]
    for i, (tag, val) in enumerate(dyn_entries):
        struct.pack_into('<qQ', data, dyn_vaddr + i * 16, tag, val)
    # ELF64 header
    data[:16] = b'\x7fELF\x02\x01\x01' + b'\0' * 9
    struct.pack_into('<HHIQQQIHHHHHH', data, 16,
                     3, machine, 1, 0, phoff, 0, 0, 64, 56, 3, 0, 0, 0)
    # Phdr 0: PT_LOAD RX
    struct.pack_into('<IIQQQQQQ', data, phoff, 1, 5, 0, 0, 0, page, page, page)
    # Phdr 1: PT_LOAD RW
    struct.pack_into('<IIQQQQQQ', data, phoff + 56, 1, 6, page, page, page, 0x3000, 0x3000, page)
    # Phdr 2: PT_DYNAMIC
    struct.pack_into('<IIQQQQQQ', data, phoff + 112, 2, 6, dyn_vaddr, dyn_vaddr, dyn_vaddr,
                     len(dyn_entries) * 16, len(dyn_entries) * 16, 8)
    return bytes(data)


class CoreFixesTests(unittest.TestCase):
    def test_synthetic_relr_decodes_base_and_bitmap_continuation(self):
        # Base at 0x2000 -> emits 0x2000, advances where to 0x2008.
        # Bitmap 1: bits 0 and 62 -> emits 0x2008 and 0x2008 + 62*8 = 0x21f8, advances where to 0x2200.
        # Bitmap 2: bit 1 -> emits 0x2208.
        slots = {0x2000: 0x100, 0x2008: 0x200, 0x21f8: 0x300, 0x2208: 0x400}
        entries = [0x2000, 1 | (1 << 1) | (1 << 63), 1 | (1 << 2)]
        elf = ELF(synthetic_relr_elf(entries, slots, machine=183), machines=(183,))
        self.assertEqual(elf.relocs, [
            (0x2000, 1027, 0, 0x100),
            (0x2008, 1027, 0, 0x200),
            (0x21f8, 1027, 0, 0x300),
            (0x2208, 1027, 0, 0x400),
        ])
        # Reject bitmap without preceding base address.
        with self.assertRaisesRegex(ValueError, 'RELR bitmap before base'):
            ELF(synthetic_relr_elf([3], {}, machine=183), machines=(183,))

    def test_x18_vector_register_write_is_saved_before_restore(self):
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

    def test_x18_unsupported_instructions_are_rejected(self):
        cases = [
            {'address': 0x1000, 'kind': 'x18', 'instruction': 'stp x18, x19, [sp, #-16]!', 'writes': ['sp']},
            {'address': 0x1000, 'kind': 'x18', 'instruction': 'mov wsp, w18', 'writes': ['wsp']},
            {'address': 0x1000, 'kind': 'x18', 'instruction': 'add w18, wsp, #4', 'writes': ['w18']},
            {'address': 0x1000, 'kind': 'x18', 'instruction': 'ldr x18, #0x1040', 'writes': ['x18']},
            {'address': 0x1000, 'kind': 'x18', 'instruction': 'swp x0, xzr, [x18]', 'writes': []},
            {'address': 0x1000, 'kind': 'x18', 'instruction': 'stadd x18, [x1]', 'writes': []},
            {'address': 0x1000, 'kind': 'x18', 'instruction': 'blraaz x18', 'writes': []},
        ]
        for site in cases:
            with self.subTest(instruction=site['instruction']):
                with self.assertRaisesRegex(ValueError, 'unsupported x18'):
                    lower_x18(site)
        # Verify real encoded LSE atomic bytes are caught by scan() even when
        # Capstone's regs_access() omits the data register operand.
        with patch('aot.emit.executable_sections', return_value=[(0, struct.pack('<I', 0xf8328020))]):
            with self.assertRaisesRegex(ValueError, 'unsupported x18'):
                scan(None)
        # Base-register LSE atomic is scanned as an x18 site and rejected by lower_x18.
        with patch('aot.emit.executable_sections', return_value=[(0, struct.pack('<I', 0xf820825f))]):
            sites, _ = scan(None)
        self.assertEqual(len(sites), 1)
        with self.assertRaisesRegex(ValueError, 'unsupported x18'):
            lower_x18(sites[0])

    def test_bic_preserves_syscall_number_while_bti_invalidates_it(self):
        # mov x8, #172; bic x0, x0, x1; svc #0
        code_bic = struct.pack('<III', 0xd2801588, 0x8a210000, 0xd4000001)
        with patch('aot.emit.executable_sections', return_value=[(0, code_bic)]):
            sites, _ = scan(None)
        self.assertEqual([s['number'] for s in sites if s['kind'] == 'syscall'], [172])
        # mov x8, #172; bti j; svc #0 -> indirect landing pad must invalidate x8
        code_bti = struct.pack('<III', 0xd2801588, 0xd503249f, 0xd4000001)
        with patch('aot.emit.executable_sections', return_value=[(0, code_bti)]):
            sites, _ = scan(None)
        self.assertEqual([s['number'] for s in sites if s['kind'] == 'syscall'], [None])
        # mov x8, #172; swp x0, x8, [x8]; svc #0 -> overlapping base+dest atomic invalidates x8
        code_swp_x8 = struct.pack('<III', 0xd2801588, 0xf8208108, 0xd4000001)
        with patch('aot.emit.executable_sections', return_value=[(0, code_swp_x8)]):
            sites, _ = scan(None)
        self.assertEqual([s['number'] for s in sites if s['kind'] == 'syscall'], [None])

    def test_make_trie_and_exports_handle_deep_branching_and_multibyte_utf8(self):
        # 1200 branching levels exceed Python's default recursion limit (1000).
        entries = {}
        for i in range(1, 1200):
            entries['_' + 'a' * i + 'b'] = bytes([0, 1])
            entries['_' + 'a' * i + 'c'] = bytes([0, 2])
        # Shared first UTF-8 byte 0xc3 for 'é' (c3 a9) and 'è' (c3 a8).
        entries['_é'] = bytes([0, 3])
        entries['_è'] = bytes([0, 4])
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

    def test_ifunc_new_instructions_and_conservative_rejections(self):
        def make_elf(words):
            code = struct.pack('<' + 'I' * len(words), *words)
            pad = code + b'\0' * (0x100 - len(code))
            elf = SimpleNamespace(
                relocs=[],
                symbols=[],
                loads=[(1, 5, 0, 0, 0, len(pad), len(pad), 0x1000)],
                read=lambda addr, size: pad[addr:addr + size],
            )
            return Resolver(elf)

        # bti c; paciasp; mov x0, #0x40; mov x1, #0x40; movk x0, #0, lsl #16; cmp x0, #0x20;
        # ccmp x0, x1, #0, hi (fallback Z=0, comparison Z=1); cset x2, eq; cmp x2, #1;
        # b.eq +8; mov x0, #0; autiasp; ret
        resolver = make_elf([
            0xd503245f,  # bti c
            0xd503233f,  # paciasp
            0xd2800800,  # mov x0, #0x40
            0xd2800801,  # mov x1, #0x40
            0xf2a00000,  # movk x0, #0, lsl #16
            0xf100801f,  # cmp x0, #0x20  (hi is true)
            0xfa418000,  # ccmp x0, x1, #0, hi -> compares x0==x1 (Z=1), fallback would set Z=0
            0x9a9f17e2,  # cset x2, eq -> x2 = 1
            0xf100045f,  # cmp x2, #1
            0x54000040,  # b.eq +8 (skip mov x0, #0)
            0xd2800000,  # mov x0, #0
            0xd50323bf,  # autiasp
            0xd65f03c0,  # ret
        ])
        self.assertEqual(resolver.resolve(0), 0x40)

        # Reject operand register extension (add x0, x0, w1, uxtb).
        ext_resolver = make_elf([0x8b210000, 0xd65f03c0])
        with self.assertRaisesRegex(ValueError, 'operand extension'):
            ext_resolver.resolve(0)

        # Reject post-indexed writeback load (ldr x0, [x1], #8).
        wb_resolver = make_elf([0xf8408420, 0xd65f03c0])
        with self.assertRaisesRegex(ValueError, 'writeback load'):
            wb_resolver.resolve(0)

    @unittest.skipUnless(shutil.which('cc'), 'requires a C compiler')
    def test_aarch64_open_flags_compiled_behavior(self):
        native_src = (ROOT / 'aot/native.c').read_text()
        compat_src = (ROOT / 'runtime/compat.c').read_text()
        start = native_src.index('static int aot_open_flags')
        end = native_src.index('\nstatic long aot_openat', start)
        native_fn = native_src[start:end]
        c_start = compat_src.index('static int translate_open_flags')
        c_end = compat_src.index('\nstatic long libc_result', c_start)
        compat_fn = compat_src[c_start:c_end]
        with tempfile.TemporaryDirectory() as temporary:
            src = Path(temporary) / 'check_flags.c'
            src.write_text(f'''
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#undef __x86_64__
{native_fn}
{compat_fn}
int main(void) {{
    /* AArch64 Linux values: O_DIRECTORY=040000, O_NOFOLLOW=0100000, O_NOCTTY=0400, O_LARGEFILE=0400000 */
    assert((aot_open_flags(040000) & O_DIRECTORY) == O_DIRECTORY);
    assert((aot_open_flags(0100000) & O_NOFOLLOW) == O_NOFOLLOW);
    assert((aot_open_flags(0400) & O_NOCTTY) == O_NOCTTY);
    assert(aot_open_flags(0400000) == 0);
    assert(aot_open_flags(0200000) == -1); /* O_DIRECT unsupported */
    assert((translate_open_flags(040000) & O_DIRECTORY) == O_DIRECTORY);
    assert((translate_open_flags(0100000) & O_NOFOLLOW) == O_NOFOLLOW);
    assert((translate_open_flags(0400) & O_NOCTTY) == O_NOCTTY);
    assert(translate_open_flags(0400000) == 0);
    assert(translate_open_flags(0200000) == -1);
    return 0;
}}
''')
            exe = Path(temporary) / 'check_flags'
            subprocess.run(['cc', '-Wall', '-Wextra', '-Werror', str(src), '-o', str(exe)], check=True)
            subprocess.run([str(exe)], check=True)

    @unittest.skipUnless(shutil.which('aarch64-linux-gnu-gcc'), 'needs ARM64 cross compiler')
    def test_relr_packed_relative_relocations_from_cross_linker(self):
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
                if not elf.tag(36):
                    self.skipTest('installed aarch64 linker does not emit DT_RELR')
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
            # Verify first_tls padding is honored when the first module has alignment > 16.
            bundle2 = Bundle(root / 'provider.so')
            bundle2.emit(root / 'prepared_provider')
            p_plan = bundle2.plans[bundle2.nodes[0].index]
            self.assertGreater(p_plan.tls_padding, 0)
            asm = (root / 'prepared_provider/n0/image.S').read_text()
            self.assertIn(f'.space {0x1000 + 16 + p_plan.tls_padding}', asm)

    @unittest.skipUnless(Path('/usr/aarch64-linux-gnu/lib/libc.so.6').is_file(), 'needs ARM64 glibc')
    def test_extract_tid_offset_matches_host_glibc(self):
        import re
        raw = Path('/usr/aarch64-linux-gnu/lib/libc.so.6').read_bytes()
        match = re.search(rb'GNU C Library .*?release version (2\.\d+)', raw)
        with ELF.from_file('/usr/aarch64-linux-gnu/lib/libc.so.6', allow_tls=True) as elf:
            offset = extract_tid_offset(elf)
            if match and match.group(1) == b'2.39':
                self.assertEqual(offset, 0x670)
            elif match and match.group(1) in (b'2.41', b'2.42', b'2.43'):
                self.assertEqual(offset, 0x650)
            else:
                self.assertTrue(0 < offset < 0x1000)


if __name__ == '__main__':
    unittest.main()
