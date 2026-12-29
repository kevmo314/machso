"""Emit a native object retaining original ELF code, with AOT platform lowering."""
import array
import json
import struct
import sys
import re
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
from capstone.arm64 import ARM64_OP_IMM
from machso import ELF
from aot.ifunc import Resolver

ELF_BASE = 0x400000
PRE_TCB = 0x1000
PUBLIC_WRAPPERS = {'snprintf', 'vsnprintf', 'printf', 'vprintf', 'fprintf', 'vfprintf',
                   '__snprintf_chk', '__printf_chk', '__fprintf_chk', 'syscall'}


def executable_sections(elf):
    header = struct.unpack_from('<HHIQQQIHHHHHH', elf.data, 16)
    if not header[5] or not header[11]:
        raise ValueError('AOT currently requires ELF section headers for code/data boundaries')
    sections = [struct.unpack_from('<IIQQQQIIQQ', elf.data, header[5]+i*header[10]) for i in range(header[11])]
    return [(s[3], elf.data[s[4]:s[4]+s[5]]) for s in sections if s[2] & 4 and s[1] == 1]


def scan(elf):
    cs = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    cs.detail = True
    cs.skipdata = True
    lite = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    lite.skipdata = True
    sections = executable_sections(elf)
    x8_register = re.compile(r"\b[wx]8\b")
    x18_register = re.compile(r"\b[wx]18\b")
    targets = set()
    tls_addrs = []
    svc_addrs = []
    x18_cands = []
    sec_words = []
    # Pre-filter fixed 32-bit AArch64 words in one pass so Capstone only decodes
    # basic blocks preceding SVC instructions and instructions whose 5-bit
    # register fields can reference x18/w18.
    for sidx, (address, data) in enumerate(sections):
        count = len(data) // 4
        words = array.array('I')
        words.frombytes(data[:count * 4])
        if sys.byteorder != 'little':
            words.byteswap()
        sec_words.append((address, data, words))
        for idx, word in enumerate(words):
            pc = address + idx * 4
            if (word & 0x7c000000) == 0x14000000:  # B / BL
                imm = word & 0x3ffffff
                targets.add(pc + ((imm ^ 0x2000000) - 0x2000000) * 4)
                continue
            if (word & 0xff000000) == 0x54000000:  # B.cond / BC.cond
                imm = (word >> 5) & 0x7ffff
                targets.add(pc + ((imm ^ 0x40000) - 0x40000) * 4)
                continue
            if (word & 0x7e000000) == 0x34000000:  # CBZ / CBNZ
                imm = (word >> 5) & 0x7ffff
                targets.add(pc + ((imm ^ 0x40000) - 0x40000) * 4)
                if (word & 31) == 18:
                    x18_cands.append((sidx, idx, pc))
                continue
            if (word & 0x7e000000) == 0x36000000:  # TBZ / TBNZ
                imm = (word >> 5) & 0x3fff
                targets.add(pc + ((imm ^ 0x2000) - 0x2000) * 4)
                if (word & 31) == 18:
                    x18_cands.append((sidx, idx, pc))
                continue
            if (word & 0xffffffe0) == 0xd53bd040 and (word & 31) != 31:  # MRS Xt, tpidr_el0
                reg = word & 31
                tls_addrs.append((pc, reg))
                if reg == 18:
                    x18_cands.append((sidx, idx, pc))
                continue
            if (word & 0xffe0001f) == 0xd4000001:  # SVC #imm
                svc_addrs.append((sidx, idx, pc))
                continue
            if ((word & 31) == 18 or ((word >> 5) & 31) == 18 or
                    ((word >> 10) & 31) == 18 or ((word >> 16) & 31) == 18):
                x18_cands.append((sidx, idx, pc))

    def is_control_flow(word):
        return ((word & 0x7c000000) == 0x14000000 or
                (word & 0xff000000) == 0x54000000 or
                (word & 0x7e000000) in (0x34000000, 0x36000000) or
                (word & 0xfe000000) == 0xd6000000 or
                (word & 0xffffff3f) == 0xd503241f)

    site_map = {}
    for pc, reg in tls_addrs:
        site_map[pc] = {'address': pc, 'kind': 'tls', 'register': reg}

    prev_sidx, prev_idx, prev_number = -1, -1, None
    for sidx, idx, pc in svc_addrs:
        address, data, words = sec_words[sidx]
        if pc in targets:
            site_map[pc] = {'address': pc, 'kind': 'syscall', 'number': None}
            prev_sidx, prev_idx, prev_number = sidx, idx, None
            continue
        start = idx
        reused_prev = False
        while start > 0:
            prev = start - 1
            if sidx == prev_sidx and prev == prev_idx:
                reused_prev = True
                break
            if is_control_flow(words[prev]):
                break
            start = prev
            if (address + start * 4) in targets:
                break
        number = prev_number if reused_prev else None
        for offset in range(start * 4, idx * 4, 0x4000):
            chunk = data[offset:min(offset + 0x4000, idx * 4)]
            for ip, size, mnemonic, operands in lite.disasm_lite(chunk, address + offset):
                if (mnemonic == 'b' or mnemonic.startswith(('b.', 'bc.', 'bl', 'br')) or
                        mnemonic in ('bti', 'ret', 'retaa', 'retab', 'eret', 'cbz', 'cbnz', 'tbz', 'tbnz')):
                    number = None
                elif '8' in operands and x8_register.search(operands):
                    ins = next(cs.disasm(data[ip - address:ip - address + size], ip), None)
                    if ins is not None and ins.id:
                        reads, writes = ins.regs_access()
                        read_names = [ins.reg_name(r) for r in reads]
                        write_names = [ins.reg_name(r) for r in writes]
                        if any(name in ('x8', 'w8') for name in write_names):
                            number = ins.operands[1].imm if mnemonic == 'mov' and ins.operands[1].type == ARM64_OP_IMM else None
                        elif not write_names or not any(name in ('x8', 'w8') for name in read_names):
                            number = None
        site_map[pc] = {'address': pc, 'kind': 'syscall', 'number': number}
        prev_sidx, prev_idx, prev_number = sidx, idx, number

    x18 = []
    for base_i in range(0, len(x18_cands), 4096):
        batch = x18_cands[base_i:base_i + 4096]
        buf = bytearray(len(batch) * 4)
        for j, (sidx, idx, _) in enumerate(batch):
            struct.pack_into('<I', buf, j * 4, sec_words[sidx][2][idx])
        for pc_off, _, mnemonic, operands in lite.disasm_lite(bytes(buf), 0):
            if '18' not in operands or not x18_register.search(operands):
                continue
            sidx, idx, pc = batch[pc_off // 4]
            is_tls = mnemonic == 'mrs' and 'tpidr_el0' in operands
            ins = next(cs.disasm(sec_words[sidx][1][idx * 4:idx * 4 + 4], pc), None)
            if ins is not None and ins.id:
                reads, writes = ins.regs_access()
                read_names = [ins.reg_name(r) for r in reads]
                write_names = [ins.reg_name(r) for r in writes]
                if ins.mnemonic == 'adds':  # Capstone reports only the flags.
                    write_names.append(ins.reg_name(ins.operands[0].reg))
                if any(name in ('x18', 'w18') for name in read_names + write_names):
                    record = {'address': pc, 'kind': 'x18', 'instruction': ins.mnemonic + ' ' + ins.op_str,
                              'writes': write_names}
                    x18.append(record)
                    if not is_tls:
                        site_map[pc] = record
                elif not is_tls:
                    raise ValueError(f'unsupported x18 instruction without register metadata at {pc:#x}: {mnemonic} {operands}')
            elif not is_tls:
                raise ValueError(f'unsupported x18 instruction without register metadata at {pc:#x}: {mnemonic} {operands}')

    sites = [site_map[pc] for pc in sorted(site_map)]
    return sites, x18


def save_frame():
    lines = ['sub sp, sp, #800']
    for i in range(0, 30, 2): lines.append(f'stp x{i}, x{i+1}, [sp, #{i*8}]')
    lines += ['str x30, [sp, #240]', 'mrs x16, nzcv', 'str x16, [sp, #248]',
              'mrs x16, fpcr', 'str x16, [sp, #768]', 'mrs x16, fpsr', 'str x16, [sp, #776]']
    for i in range(0, 32, 2): lines.append(f'stp q{i}, q{i+1}, [sp, #{256+i*16}]')
    return lines


def restore_frame():
    lines = []
    for i in range(0, 32, 2): lines.append(f'ldp q{i}, q{i+1}, [sp, #{256+i*16}]')
    lines += ['ldr x16, [sp, #768]', 'msr fpcr, x16', 'ldr x16, [sp, #776]',
              'msr fpsr, x16', 'ldr x16, [sp, #248]', 'msr nzcv, x16']
    for i in range(0, 30, 2): lines.append(f'ldp x{i}, x{i+1}, [sp, #{i*8}]')
    lines += ['ldr x30, [sp, #240]', 'add sp, sp, #800']
    return lines


def lower_tls(register):
    lines = ['bl _aot_thread_pointer']
    if register == 18:
        # Host x18 is reserved on macOS. Store the Linux TLS pointer in the
        # guest x18 slot instead of replacing the saved host register.
        lines += ['sub x16, x0, #0x1000', 'str x0, [x16]']
    else:
        lines.append(f'str x0, [sp, #{register*8}]')
    return lines


def lower_x18(site):
    """Replace Linux's x18 with a TLS slot; never execute guest code using host x18."""
    address = site['address']
    instruction = site['instruction']
    used = {int(n) for n in re.findall(r'\b[wx](\d+)\b', instruction)}
    scratch = [n for n in [16, 17, 15, 14, 13, 12, 11, 10, 9] if n not in used][:3]
    value_reg, pointer_reg, stack_reg = scratch
    lines = ['bl _aot_thread_pointer', 'str x0, [sp, #792]']
    # Recover the guest operands and condition flags after the native TLS call.
    for i in range(31):
        if i not in scratch and i != 18: lines.append(f'ldr x{i}, [sp, #{i*8}]')
    for i in range(0, 32, 2): lines.append(f'ldp q{i}, q{i+1}, [sp, #{256+i*16}]')
    lines += [f'ldr x{pointer_reg}, [sp, #248]', f'msr nzcv, x{pointer_reg}',
              f'ldr x{pointer_reg}, [sp, #792]', f'sub x{pointer_reg}, x{pointer_reg}, #0x1000',
              f'ldr x{value_reg}, [x{pointer_reg}]', f'add x{stack_reg}, sp, #800']
    rewritten = re.sub(r'\b([wx])18\b', lambda m: m[1]+str(value_reg), instruction)
    rewritten = re.sub(r'\bsp\b', f'x{stack_reg}', rewritten)
    mnemonic = instruction.split()[0]
    if mnemonic in ('blr', 'br', 'ret'):
        # Restore the caller's actual stack before entering the target. Keeping
        # the spill frame below SP would corrupt stack arguments and lose return
        # values. x16 is the AAPCS64 intra-procedure scratch register.
        lines += [f'str x{value_reg}, [sp, #128]']
        if mnemonic == 'blr':
            lines += [f'adrp x{pointer_reg}, Lelf_{address+4:x}@PAGE',
                      f'add x{pointer_reg}, x{pointer_reg}, Lelf_{address+4:x}@PAGEOFF',
                      f'str x{pointer_reg}, [sp, #240]']
        lines += [*restore_frame(), 'br x16']
        return lines, set()
    if mnemonic in ('cbz', 'cbnz', 'tbz', 'tbnz'):
        destination = int(rewritten.rsplit('#', 1)[1], 16)
        prefix = rewritten.rsplit('#', 1)[0]
        lines += [prefix+f'Laot_take_{address:x}', *restore_frame(), f'b Lelf_{address+4:x}',
                  f'Laot_take_{address:x}:', *restore_frame(), f'b Lelf_{destination:x}']
        return lines, {destination}
    if instruction == 'add sp, sp, x18':
        # Compilers free large frames this way. The last register waits just
        # below the new stack pointer, which is above the spill frame.
        lines += [f'add x{stack_reg}, x{stack_reg}, x{value_reg}', f'str x{stack_reg}, [sp, #792]',
                  *restore_frame()[:-1], 'ldr x17, [sp, #792]', 'ldr x16, [sp, #136]',
                  'str x16, [x17, #-8]', 'ldr x16, [sp, #128]', 'mov sp, x17',
                  'ldr x17, [sp, #-8]', f'b Lelf_{address+4:x}']
        return lines, set()
    if any(r in ('sp', 'wsp') for r in site['writes']) or re.search(r'\bwsp\b', instruction):
        raise ValueError(f'unsupported x18 instruction using/modifying sp/wsp at {address:#x}: {instruction}')
    if (mnemonic in ('ldr', 'ldrsw', 'prfm', 'retaa', 'retab') and '[' not in instruction) or mnemonic.startswith((
            'swp', 'cas', 'ldadd', 'ldclr', 'ldeor', 'ldset', 'ldsmax', 'ldsmin', 'ldumax', 'ldumin',
            'stadd', 'stclr', 'steor', 'stset', 'stsmax', 'stsmin', 'stumax', 'stumin',
            'braa', 'brab', 'blraa', 'blrab')):
        raise ValueError(f'unsupported x18 instruction at {address:#x}: {instruction}')
    targets = set()
    if mnemonic == 'adr':
        destination = int(rewritten.rsplit('#', 1)[1], 16)
        dest_reg = rewritten.split()[1].rstrip(',')
        lines += [f'adrp {dest_reg}, Lelf_{destination:x}@PAGE',
                  f'add {dest_reg}, {dest_reg}, Lelf_{destination:x}@PAGEOFF']
        targets.add(destination)
    elif mnemonic == 'adrp':
        destination = int(rewritten.rsplit('#', 1)[1], 16)
        rewritten = rewritten.rsplit('#', 1)[0]+f'Lelf_{destination:x}@PAGE'
        targets.add(destination)
        lines.append(rewritten)
    else:
        lines.append(rewritten)
    for name in site['writes']:
        normalized = {'fp': 'x29', 'lr': 'x30'}.get(name, name)
        if normalized.startswith(('x', 'w')) and normalized[1:].isdigit():
            index = int(normalized[1:])
            if index != 18: lines.append(f'str x{index}, [sp, #{index*8}]')
        elif normalized[0:1] in ('q', 'v', 'd', 's', 'h', 'b') and normalized[1:].isdigit():
            index = int(normalized[1:])
            lines.append(f'str q{index}, [sp, #{256+index*16}]')
    if any(name in ('w18', 'x18') for name in site['writes']):
        lines.append(f'str x{value_reg}, [x{pointer_reg}]')
    lines += [f'mrs x{pointer_reg}, nzcv', f'str x{pointer_reg}, [sp, #248]',
              *restore_frame(), f'b Lelf_{address+4:x}']
    return lines, targets


def literal_bytes(data):
    """Encode unchanged little-endian bytes without allocating include buffers."""
    count = len(data)//8*8
    words = struct.unpack('<'+'Q'*(count//8), data[:count])
    lines = ['.quad '+','.join(hex(word) for word in words[i:i+8])
             for i in range(0, len(words), 8)]
    if count < len(data):
        lines.append('.byte '+','.join(str(byte) for byte in data[count:]))
    return lines


def load_bytes(elf, load, address, size):
    """Read a LOAD span, including its leading page padding and zero-filled BSS."""
    data = bytearray(size)
    begin, end = max(address, load[3]), min(address+size, load[3]+load[5])
    if begin < end:
        offset = load[2]+begin-load[3]
        data[begin-address:end-address] = elf.data[offset:offset+end-begin]
    return data


def emit(source, directory, plan=None):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    elf = ELF.from_file(source, allow_tls=True)
    if not elf.loads or (plan is None and elf.loads[0][3] != 0):
        raise ValueError('standalone AOT requires the first LOAD at virtual address zero')
    if plan is None and (len(elf.loads) != 2 or [p[1] for p in elf.loads] != [5, 6]):
        raise ValueError('standalone glibc profile requires RX at zero followed by RW')
    base = plan.base if plan else ELF_BASE
    segment_names = plan.segments if plan else ['__ELFTEXT', '__ELFDATA']
    core = plan.core if plan else True
    tls_offset = plan.tls_offset if plan else 16
    sites, x18 = (plan.sites, plan.x18_sites) if plan else scan(elf)
    resolver = Resolver(elf)
    ifuncs = {s['value']: resolver.resolve(s['value']) for s in elf.symbols if s['info'] & 15 == 10}
    for _, kind, _, addend in elf.relocs:
        if kind == 1032: ifuncs.setdefault(addend, resolver.resolve(addend))
    exports = {}
    versions = struct.unpack('<'+'H'*len(elf.symbols), elf.read(elf.tag(0x6ffffff0), 2*len(elf.symbols))) if elf.tag(0x6ffffff0) else [0]*len(elf.symbols)
    for s, version in zip(elf.symbols, versions):
        if s['shndx'] and s['info'] >> 4 in (1, 2, 10) and s['other'] & 3 in (0, 3):
            if s['name'] not in exports or not version & 0x8000:
                exports[s['name']] = s
    labels = {p[3] for p in elf.loads}
    replacements = {}
    for site in sites:
        address = site['address']
        replacements[address] = (4, f'b Laot_{address:x}')
        labels.add(address+4)
        if site['kind'] == 'x18':
            _, targets = lower_x18(site)
            labels.update(targets)
    if plan:
        for address, target in plan.overrides.items():
            replacements[address] = (4, f'b {target}')
    imports = {}
    for target, kind, index, addend in elf.relocs:
        symbol = elf.symbols[index]
        if kind == 1027:
            value = addend
            labels.add(value)
            replacement = f'.quad Lelf_{value:x}'
        elif kind in (257, 1025, 1026):
            if symbol['shndx']:
                value = ifuncs.get(symbol['value'], symbol['value'])+addend
                labels.add(value)
                replacement = f'.quad Lelf_{value:x}'
            else:
                imports[symbol['name']] = symbol['info'] & 15
                binding = plan.imports.get(index) if plan else '_aot_import_'+symbol['name']
                if binding is None and symbol['info'] >> 4 != 2:
                    raise ValueError(f'unresolved required import {symbol["name"]}')
                # RELA addends also apply to external symbols. In particular,
                # C++ RTTI stores vtable address points after the two header
                # entries; dropping +16 makes virtual calls use the wrong slot.
                replacement = f'.quad {binding or 0}{addend:+d}' if addend else f'.quad {binding or 0}'
        elif kind == 1028:
            replacement = f'.quad {plan.tls_modules.get(index, plan.module_id) if plan else 1}'
        elif kind == 1029:
            dtprel = plan.tls_dtprel.get(index, symbol['value']) if plan else symbol['value']
            replacement = f'.quad {dtprel+addend}'
        elif kind == 1030:
            offset = plan.tls_symbols.get(index, tls_offset+symbol['value']) if plan else tls_offset+symbol['value']
            replacement = f'.quad {offset+addend}'
        elif kind == 1031:
            offset = plan.tls_symbols.get(index, tls_offset+symbol['value']) if plan else tls_offset+symbol['value']
            replacement = f'.quad Laot_tlsdesc\n.quad {offset+addend}'
        elif kind == 1032:
            value = ifuncs[addend]
            labels.add(value)
            replacement = f'.quad Lelf_{value:x}'
        else:
            raise ValueError(f'unsupported AOT relocation {kind}')
        replacements[target] = (16 if kind == 1031 else 8, replacement)
    if plan:
        for index in plan.definitions:
            symbol = elf.symbols[index]
            if symbol['info'] & 15 != 6:
                labels.add(ifuncs.get(symbol['value'], symbol['value']))
    for s in exports.values():
        if s['info'] & 15 != 6:
            labels.add(ifuncs.get(s['value'], s['value']))
    tls = elf.tls
    template = bytearray(tls[6] if tls else 0)
    if tls: template[:tls[5]] = elf.data[tls[2]:tls[2]+tls[5]]
    tls_pointers = []
    # Read RELATIVE relocations within the TLS template (there is also a mapped copy).
    if tls:
        for target, kind, _, addend in elf.relocs:
            if tls[3] <= target < tls[3]+tls[5] and kind == 1027:
                tls_pointers.append((target-tls[3], addend))
                labels.add(addend)
    def array_values(address, size):
        relocated = {}
        for target, kind, index, addend in elf.relocs:
            if not address <= target < address+size:
                continue
            if kind == 1027:
                relocated[target] = addend
            elif kind == 257:
                symbol = elf.symbols[index]
                if not symbol['shndx']:
                    raise ValueError(f'initializer/finalizer imports are unsupported: {symbol["name"]}')
                relocated[target] = symbol['value']+addend
        return [relocated.get(address+i, struct.unpack('<Q', elf.read(address+i, 8))[0]) for i in range(0, size, 8)]
    initializers = ([elf.tag(12)] if elf.tag(12) else [])+array_values(elf.tag(25), elf.tag(27))
    finalizers = list(reversed(array_values(elf.tag(26), elf.tag(28))))+([elf.tag(13)] if elf.tag(13) else [])
    labels.update(initializers+finalizers)
    # Segment order must follow the planned VM order. Declare the prefix
    # trampoline section before the original LOAD sections, even though its
    # instructions are emitted later.
    output = [f'.section {plan.thunk_segment},__text,regular,pure_instructions',
              '.p2align 2', '.long 0xd503201f'] if plan else []
    filenames = []
    for load_index, (p, segment_name) in enumerate(zip(elf.loads, segment_names)):
        filename = ['rx.bin', 'rw.bin'][load_index] if plan is None else f'load{load_index}.bin'
        filenames.append(filename)
        floor = p[3] & -0x4000
        with (directory/filename).open('wb') as binary:
            binary.write(b'\0'*(p[3]-floor))
            for offset in range(0, p[5], 0x100000):
                binary.write(elf.data[p[2]+offset:p[2]+min(offset+0x100000,p[5])])
            # BSS remains zero-filled while its portable input is sparse.
            binary.truncate(p[3]-floor+p[6])
        output += [f'.section {segment_name},__image'+(',regular,pure_instructions' if p[1] & 1 else ''), '.p2align 14']
        start, end = floor, p[3]+p[6]
        events = sorted({start, end} | {v for v in labels if start <= v <= end} | {v for v in replacements if start <= v < end})
        cursor = start
        for event in events:
            if event < cursor: continue
            if event > cursor:
                size = event-cursor
                # LLVM 21 retains a whole input buffer for every .incbin.
                # Tiny spans in dense relocation tables otherwise keep hundreds
                # of thousands of mappings of the same large GPU blob alive.
                if size <= 256:
                    output.extend(literal_bytes(load_bytes(elf, p, cursor, size)))
                else:
                    output.append(f'.incbin "{filename}", {cursor-floor}, {size}')
            # Relocation destinations are boundaries, not necessarily symbol
            # targets. Emitting a private symbol at every boundary makes the
            # native linker create hundreds of thousands of unused atoms.
            # Referenced targets still need explicit symbols for Mach-O's
            # signed 24-bit section-relative relocation addends.
            if event in labels:
                output += [f'.globl Lelf_{event:x}', f'.private_extern Lelf_{event:x}', f'Lelf_{event:x}:']
            cursor = event
            if event in replacements:
                size, replacement = replacements[event]
                output.append(replacement)
                cursor += size
    if plan:
        for index, symbol_name in plan.definitions.items():
            symbol = elf.symbols[index]
            if symbol['info'] & 15 == 6:
                continue
            address = ifuncs.get(symbol['value'], symbol['value'])
            output += [f'.globl {symbol_name}', f'.private_extern {symbol_name}', f'.set {symbol_name}, Lelf_{address:x}']
    public_exports = [(s['name'], s) for index, s in enumerate(elf.symbols) if index in plan.public] if plan else list(exports.items())
    for name, s in public_exports:
        if s['info'] & 15 == 6: continue
        address = ifuncs.get(s['value'], s['value'])
        if core and name in PUBLIC_WRAPPERS:
            continue
        output += [f'.globl _g_{name}', f'.set _g_{name}, Lelf_{address:x}']
    for name in ['vsnprintf', 'vfprintf'] if core else []:
        address = exports[name]['value']
        output += [f'.globl _aot_linux_{name}', f'.private_extern _aot_linux_{name}',
                   f'.set _aot_linux_{name}, Lelf_{address:x}']
    output += ([f'.section {plan.thunk_segment},__text,regular,pure_instructions'] if plan else ['.text'])+['.p2align 2']
    if any(kind == 1031 for _, kind, _, _ in elf.relocs):
        output += ['Laot_tlsdesc:', 'ldr x0, [x0, #8]', 'ret']
    numbers = set()
    for site in sites:
        address = site['address']
        if plan and plan.site_thunks:
            output += [f'.section {plan.site_thunks[address]},__text,regular,pure_instructions', '.p2align 2']
        output += [f'.globl Laot_{address:x}', f'.private_extern Laot_{address:x}',
                   f'Laot_{address:x}:', *save_frame()]
        if site['kind'] == 'tls':
            output += lower_tls(site['register'])
        elif site['kind'] == 'syscall':
            number = site['number']
            if number is None:
                output += ['mov x6, x8', 'bl _aot_dynamic_syscall']
            else:
                numbers.add(number)
                output += [f'bl _aot_nr_{number}']
            output += ['str x0, [sp]']
        else:
            lowered, _ = lower_x18(site)
            output += lowered
            continue
        output += [*restore_frame(), f'b Lelf_{address+4:x}']
    if plan is None or plan.first_tls:
        alignment = plan.tls_alignment if plan else 16
        padding = plan.tls_padding if (plan and tls) else 0
        output += ['.section __DATA,__thread_data,thread_local_regular', f'.p2align {alignment.bit_length()-1}',
                   '.globl _aot_tls_image', '.private_extern _aot_tls_image', '_aot_tls_image:', f'.space {PRE_TCB+16+padding}']
    elif tls:
        output += ['.section __DATA,__thread_data,thread_local_regular', f'.space {plan.tls_padding}']
    tls_labels = {s['value']: [] for s in exports.values() if s['info'] & 15 == 6}
    for name, s in exports.items():
        if s['info'] & 15 == 6: tls_labels[s['value']].append(name)
    tls_replacements = dict(tls_pointers)
    cursor = 0
    for event in sorted(set(tls_labels) | set(tls_replacements) | {len(template)}):
        if event > cursor:
            span = template[cursor:event]
            if not any(span):
                output.append(f'.space {len(span)}')
            else:
                output.extend(literal_bytes(span))
        for name in tls_labels.get(event, []): output.append(f'Laot_tls_{name}:')
        cursor = event
        if event in tls_replacements:
            output.append(f'.quad Lelf_{tls_replacements[event]:x}')
            cursor += 8
    if plan is None or plan.first_tls:
        output += ['.section __DATA,__thread_vars,thread_local_variables', '.p2align 3',
                   '.globl _aot_tls_descriptor', '.private_extern _aot_tls_descriptor', '_aot_tls_descriptor:',
                   '.quad __tlv_bootstrap', '.quad 0', '.quad _aot_tls_image']
    if any(s['info'] & 15 == 6 for _, s in public_exports):
        output += ['.section __DATA,__thread_vars,thread_local_variables', '.p2align 3']
    for name, s in public_exports:
        if s['info'] & 15 == 6:
            output += [f'.globl _g_{name}', f'_g_{name}:', '.quad __tlv_bootstrap', '.quad 0', f'.quad Laot_tls_{name}']
    output += ['.text']
    init_prefix = '_aot_original_init_' if core else f'_aot_{plan.identifier}_init_' if plan else '_aot_original_init_'
    for i, address in enumerate(initializers):
        output += [f'.globl {init_prefix}{i}', f'.private_extern {init_prefix}{i}',
                   f'.set {init_prefix}{i}, Lelf_{address:x}']
        # These values usually are also local RELATIVE targets, hence already labeled.
    if plan:
        for i, address in enumerate(finalizers):
            name = f'_aot_{plan.identifier}_fini_{i}'
            output += [f'.globl {name}', f'.private_extern {name}', f'.set {name}, Lelf_{address:x}']
    image = '\n'.join(output)+'\n'
    prefix = f'_aot_{plan.identifier}_elf_' if plan else '_aot_elf_'
    image = image.replace('Lelf_', prefix)
    if plan:
        image = image.replace('Laot_', f'_aot_{plan.identifier}_tramp_')
        # Native helper calls can be arbitrarily far from these per-image
        # trampolines. x16 is safe here because save_frame preserves it.
        image = re.sub(r'^bl (_aot_[A-Za-z0-9_]+)$',
                       r'adrp x16, \1@PAGE\nadd x16, x16, \1@PAGEOFF\nblr x16', image, flags=re.M)
    (directory/'image.S').write_text(image)
    manifest = {'input': str(Path(source).resolve()), 'exports': len(exports), 'ifuncs': {hex(k): hex(v) for k, v in ifuncs.items()},
                'syscall_sites': [s for s in sites if s['kind'] == 'syscall'], 'tls_sites': sum(s['kind'] == 'tls' for s in sites),
                'x18_sites': x18, 'x18_lowered': True, 'imports': imports, 'numbers': sorted(numbers), 'initializers': initializers,
                'segments': {name: base+(p[3] & -0x4000) for name, p in zip(segment_names, elf.loads)},
                'binary_files': filenames, 'finalizers': finalizers,
                'complete': False}
    if plan:
        manifest['segments'].update({thunk['segment']: thunk['address'] for thunk in plan.thunks}
                                    if plan.thunks else {plan.thunk_segment: plan.thunk_address})
    (directory/'manifest.json').write_text(json.dumps(manifest, indent=2)+'\n')
    return manifest
