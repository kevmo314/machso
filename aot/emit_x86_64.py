"""Emit a native x86-64 Mach-O object retaining original ELF code, with AOT platform lowering."""
import bisect
import json
import re
import struct
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import (
    X86_GRP_CALL,
    X86_GRP_INT,
    X86_GRP_IRET,
    X86_GRP_JUMP,
    X86_GRP_RET,
    X86_OP_IMM,
    X86_OP_MEM,
    X86_OP_REG,
    X86_REG_FS,
    X86_REG_GS,
    X86_REG_RIP,
)
from machso import ELF
from aot.emit import literal_bytes, load_bytes, executable_sections, PUBLIC_WRAPPERS
from aot.ifunc import Resolver

X86_64_BASE = 0x400000
X86_64_TCB_SIZE = 0x100

GPR_OFFSETS = {
    'rax': 0, 'rbx': 8, 'rcx': 16, 'rdx': 24,
    'rsi': 32, 'rdi': 40, 'rbp': 48, 'rsp': 56,
    'r8': 64, 'r9': 72, 'r10': 80, 'r11': 88,
    'r12': 96, 'r13': 104, 'r14': 112, 'r15': 120,
}

REG_CANONICAL = {
    'al': 'rax', 'ah': 'rax', 'ax': 'rax', 'eax': 'rax', 'rax': 'rax',
    'bl': 'rbx', 'bh': 'rbx', 'bx': 'rbx', 'ebx': 'rbx', 'rbx': 'rbx',
    'cl': 'rcx', 'ch': 'rcx', 'cx': 'rcx', 'ecx': 'rcx', 'rcx': 'rcx',
    'dl': 'rdx', 'dh': 'rdx', 'dx': 'rdx', 'edx': 'rdx', 'rdx': 'rdx',
    'sil': 'rsi', 'si': 'rsi', 'esi': 'rsi', 'rsi': 'rsi',
    'dil': 'rdi', 'di': 'rdi', 'edi': 'rdi', 'rdi': 'rdi',
    'bpl': 'rbp', 'bp': 'rbp', 'ebp': 'rbp', 'rbp': 'rbp',
    'spl': 'rsp', 'sp': 'rsp', 'esp': 'rsp', 'rsp': 'rsp',
    'r8b': 'r8', 'r8w': 'r8', 'r8d': 'r8', 'r8': 'r8',
    'r9b': 'r9', 'r9w': 'r9', 'r9d': 'r9', 'r9': 'r9',
    'r10b': 'r10', 'r10w': 'r10', 'r10d': 'r10', 'r10': 'r10',
    'r11b': 'r11', 'r11w': 'r11', 'r11d': 'r11', 'r11': 'r11',
    'r12b': 'r12', 'r12w': 'r12', 'r12d': 'r12', 'r12': 'r12',
    'r13b': 'r13', 'r13w': 'r13', 'r13d': 'r13', 'r13': 'r13',
    'r14b': 'r14', 'r14w': 'r14', 'r14d': 'r14', 'r14': 'r14',
    'r15b': 'r15', 'r15w': 'r15', 'r15d': 'r15', 'r15': 'r15',
}

REG32_NAMES = {
    'eax', 'ebx', 'ecx', 'edx', 'esi', 'edi', 'ebp', 'esp',
    'r8d', 'r9d', 'r10d', 'r11d', 'r12d', 'r13d', 'r14d', 'r15d',
}

SCRATCH_ORDER = ['rbp', 'r11', 'r10', 'r9', 'r8', 'rcx', 'rdx', 'rsi', 'rdi', 'rax', 'rbx', 'r12', 'r13', 'r14', 'r15']
LEGACY_SCRATCH_ORDER = ['rbp', 'rcx', 'rdx', 'rsi', 'rdi', 'rax', 'rbx']
HIGH_BYTE_REGS = {'ah', 'bh', 'ch', 'dh'}
INSTRUCTION_PREFIXES = {'notrack', 'bnd', 'rep', 'repz', 'repe', 'repnz', 'repne', 'lock', 'data16', 'addr32'}

CONTROL_FLOW_PREFIXES = ('j', 'loop', 'ret', 'call', 'iret', 'sysret', 'ud', 'int', 'hlt', 'xbegin')
CONTROL_FLOW_GROUPS = {X86_GRP_JUMP, X86_GRP_CALL, X86_GRP_RET, X86_GRP_INT, X86_GRP_IRET}


def _base_mnemonic(mnemonic):
    parts = mnemonic.split()
    while len(parts) > 1 and parts[0] in INSTRUCTION_PREFIXES:
        parts.pop(0)
    return parts[0]


def _is_control_flow(ins_or_mnemonic):
    if isinstance(ins_or_mnemonic, str):
        base = _base_mnemonic(ins_or_mnemonic)
        return base != 'syscall' and (base in ('endbr64', 'endbr32') or base.startswith(CONTROL_FLOW_PREFIXES))
    ins = ins_or_mnemonic
    base = _base_mnemonic(ins.mnemonic)
    if base == 'syscall':
        return False
    if base in ('endbr64', 'endbr32') or base.startswith(CONTROL_FLOW_PREFIXES):
        return True
    return bool(ins.id and any(g in CONTROL_FLOW_GROUPS for g in ins.groups))


def _canonical_gprs(cs, ins):
    """Return canonical 64-bit GPR names touched (explicitly or implicitly) by ins."""
    if not ins.id:
        return set()
    regs = set()
    reads, writes = ins.regs_access()
    for r in list(reads) + list(writes):
        name = cs.reg_name(r)
        if name in REG_CANONICAL:
            regs.add(REG_CANONICAL[name])
    for op in ins.operands:
        if op.type == X86_OP_REG:
            name = cs.reg_name(op.reg)
            if name in REG_CANONICAL:
                regs.add(REG_CANONICAL[name])
        elif op.type == X86_OP_MEM:
            for r in (op.mem.base, op.mem.index):
                if r:
                    name = cs.reg_name(r)
                    if name in REG_CANONICAL:
                        regs.add(REG_CANONICAL[name])
    return regs


def _fs_operand(cs, ins):
    """Return details of an %fs: memory operand, or None."""
    for op in ins.operands:
        if op.type == X86_OP_MEM and op.mem.segment == X86_REG_FS:
            base = cs.reg_name(op.mem.base) if op.mem.base else None
            index = cs.reg_name(op.mem.index) if op.mem.index else None
            return {
                'base': base,
                'index': index,
                'scale': op.mem.scale,
                'disp': op.mem.disp,
            }
    return None


def _rip_target(ins):
    """If ins has a RIP-relative memory operand, return its target address; else None."""
    for op in ins.operands:
        if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
            return ins.address + ins.size + op.mem.disp
    return None


def _non_mem_gprs(cs, ins):
    """Canonical GPRs used by ins outside the %fs: memory addressing expression."""
    regs = set()
    # Start with implicit reads/writes from regs_access, minus memory-only base/index regs.
    # To stay strictly safe, include ALL regs_access GPRs except regs that ONLY appear
    # inside the %fs: address expression and nowhere else.
    mem_regs = set()
    other_op_regs = set()
    for op in ins.operands:
        if op.type == X86_OP_MEM and op.mem.segment == X86_REG_FS:
            for r in (op.mem.base, op.mem.index):
                if r:
                    name = cs.reg_name(r)
                    if name in REG_CANONICAL:
                        mem_regs.add(REG_CANONICAL[name])
        elif op.type == X86_OP_REG:
            name = cs.reg_name(op.reg)
            if name in REG_CANONICAL:
                other_op_regs.add(REG_CANONICAL[name])
        elif op.type == X86_OP_MEM:
            for r in (op.mem.base, op.mem.index):
                if r:
                    name = cs.reg_name(r)
                    if name in REG_CANONICAL:
                        other_op_regs.add(REG_CANONICAL[name])
    if ins.id:
        reads, writes = ins.regs_access()
        for r in writes:
            name = cs.reg_name(r)
            if name in REG_CANONICAL:
                regs.add(REG_CANONICAL[name])
        for r in reads:
            name = cs.reg_name(r)
            if name in REG_CANONICAL and (name not in mem_regs or name in other_op_regs):
                regs.add(REG_CANONICAL[name])
    regs.update(other_op_regs)
    return regs


def _known_entries(elf):
    """Collect known code entry addresses from ELF symbols, relocations, and init/fini metadata."""
    entries = set()
    if elf is None:
        return entries
    for sym in getattr(elf, 'symbols', ()):
        if sym['shndx'] and sym['value']:
            entries.add(sym['value'])
    for _, kind, index, addend in getattr(elf, 'relocs', ()):
        if kind in (8, 37) and addend:
            entries.add(addend)
        elif kind in (1, 6, 7):
            sym = elf.symbols[index]
            if sym['shndx']:
                entries.add(sym['value'] + addend)
    for tag in (12, 13):
        if elf.tag(tag):
            entries.add(elf.tag(tag))
    for addr_tag, size_tag in ((25, 27), (26, 28)):
        addr, size = elf.tag(addr_tag), elf.tag(size_tag)
        if addr and size:
            for i in range(0, size, 8):
                val = struct.unpack('<Q', elf.read(addr + i, 8))[0]
                if val:
                    entries.add(val)
    return entries


def _recover_jump_table_targets(elf, insns, exec_ranges, insn_starts):
    """Recover PIC jump-table destinations (lea base,[rip+table]; ...; jmp reg) in executable sections."""
    if elf is None:
        return set()
    ro_ranges = [(p[3], p[3] + p[5]) for p in getattr(elf, 'loads', ()) if (p[1] & 4) and not (p[1] & 2)]
    tables = []  # (table_addr, bound_or_None)
    for idx, ins in enumerate(insns):
        if _base_mnemonic(ins.mnemonic) != 'jmp' or not ins.id:
            continue
        if ins.operands and ins.operands[0].type == X86_OP_IMM:
            continue
        # Look back within the dispatch sequence for a RIP-relative lea into rodata
        # and an optional bounds check (cmp reg, imm; ja/jae).
        bound = None
        for back in range(max(0, idx - 16), idx):
            prev = insns[back]
            if (prev.mnemonic == 'cmp' and prev.id and len(prev.operands) == 2 and
                    prev.operands[1].type == X86_OP_IMM and prev.operands[1].imm >= 0):
                if back + 1 < idx:
                    nxt = _base_mnemonic(insns[back + 1].mnemonic)
                    if nxt in ('ja', 'jnbe'):
                        bound = prev.operands[1].imm + 1
                    elif nxt in ('jae', 'jnb', 'jnc'):
                        bound = prev.operands[1].imm
            if prev.mnemonic == 'lea':
                table = _rip_target(prev)
                if table is not None and any(lo <= table < hi for lo, hi in ro_ranges):
                    tables.append((table, bound))
    if not tables:
        return set()
    table_starts = sorted({t for t, _ in tables})
    recovered = set()
    for table, bound in tables:
        next_pos = bisect.bisect_right(table_starts, table)
        stop_addr = table_starts[next_pos] if next_pos < len(table_starts) else None
        lo_hi = next(((lo, hi) for lo, hi in ro_ranges if lo <= table < hi), None)
        if lo_hi is None:
            continue
        _, ro_hi = lo_hi
        limit = min(ro_hi, stop_addr) if stop_addr is not None else ro_hi
        entry_idx = 0
        addr = table
        while addr + 4 <= limit:
            if bound is not None and entry_idx >= bound:
                break
            rel = struct.unpack('<i', elf.read(addr, 4))[0]
            dest = (table + rel) & 0xffffffffffffffff
            if dest in insn_starts and any(lo <= dest < hi for lo, hi in exec_ranges):
                recovered.add(dest)
            else:
                break
            addr += 4
            entry_idx += 1
    return recovered


def scan_x86_64(elf):
    """Scan x86-64 executable sections for syscall and %fs: TLS sites and build >=5-byte patch windows."""
    cs = Cs(CS_ARCH_X86, CS_MODE_64)
    cs.detail = True
    cs.skipdata = True
    sections = executable_sections(elf)
    exec_ranges = [(addr, addr + len(data)) for addr, data in sections]

    decoded_sections = []
    exact_targets = _known_entries(elf)
    insn_starts = set()
    for address, data in sections:
        insns = list(cs.disasm(data, address))
        decoded_sections.append((address, data, insns))
        for ins in insns:
            insn_starts.add(ins.address)
            base = _base_mnemonic(ins.mnemonic)
            if base.startswith(('j', 'call', 'loop', 'xbegin')) and ins.id and ins.operands and ins.operands[0].type == X86_OP_IMM:
                exact_targets.add(ins.operands[0].imm)
            elif ins.mnemonic == 'lea' and ins.id:
                lea_target = _rip_target(ins)
                if lea_target is not None and any(lo <= lea_target < hi for lo, hi in exec_ranges):
                    exact_targets.add(lea_target)
    jump_table_targets = set()
    for _, _, insns in decoded_sections:
        jump_table_targets.update(_recover_jump_table_targets(elf, insns, exec_ranges, insn_starts))

    targets = exact_targets | jump_table_targets
    sorted_exact_targets = sorted(exact_targets)
    windows = []
    syscalls = []
    fs_sites = []

    for _, _, insns in decoded_sections:
        # Track rax/eax constant values for static syscall numbers across each basic block.
        number = None
        annotated = []
        for ins in insns:
            if ins.address in targets or _base_mnemonic(ins.mnemonic) in ('endbr64', 'endbr32'):
                number = None
            fs_mem = _fs_operand(cs, ins) if ins.id else None
            has_gs = ins.id and any(op.type == X86_OP_MEM and op.mem.segment == X86_REG_GS for op in ins.operands)
            if has_gs:
                raise ValueError(f'unsupported %gs: segment access at {ins.address:#x}: {ins.mnemonic} {ins.op_str}')
            kind = None
            info = None
            if ins.mnemonic == 'syscall':
                kind = 'syscall'
                info = {'address': ins.address, 'size': ins.size, 'kind': 'syscall', 'number': number}
                syscalls.append(info)
            elif fs_mem is not None:
                if _is_control_flow(ins):
                    raise ValueError(f'unsupported control-flow %fs: instruction at {ins.address:#x}: {ins.mnemonic} {ins.op_str}')
                if 'fs:[' not in ins.op_str or fs_mem['base'] in ('rip', 'eip'):
                    raise ValueError(f'unsupported %fs: instruction at {ins.address:#x}: {ins.mnemonic} {ins.op_str}')
                non_mem = _non_mem_gprs(cs, ins)
                if 'rsp' in non_mem or fs_mem['base'] in ('rsp', 'esp') or fs_mem['index'] in ('rsp', 'esp'):
                    raise ValueError(f'unsupported %fs: instruction using rsp at {ins.address:#x}: {ins.mnemonic} {ins.op_str}')
                has_high_byte = any(
                    op.type == X86_OP_REG and cs.reg_name(op.reg) in HIGH_BYTE_REGS
                    for op in ins.operands
                )
                kind = 'fs'
                info = {
                    'address': ins.address, 'size': ins.size, 'kind': 'fs',
                    'mnemonic': ins.mnemonic, 'op_str': ins.op_str,
                    'mem': fs_mem, 'used_gprs': sorted(non_mem),
                    'has_high_byte': has_high_byte,
                    'addr_size': ins.addr_size,
                }
                fs_sites.append(info)
            else:
                rip_target = _rip_target(ins) if ins.id else None
                used = _canonical_gprs(cs, ins)
                info = {
                    'address': ins.address, 'size': ins.size, 'kind': 'normal',
                    'mnemonic': ins.mnemonic, 'op_str': ins.op_str,
                    'bytes': bytes(ins.bytes), 'rip_target': rip_target,
                    'used_gprs': sorted(used),
                    'replayable': bool(ins.id) and not _is_control_flow(ins) and 'rsp' not in used,
                }
            annotated.append((ins, kind, info))
            # Update tracked syscall number in eax/rax.
            if ins.mnemonic == 'syscall' or _is_control_flow(ins):
                number = None
            elif ins.id:
                _, writes = ins.regs_access()
                written = {REG_CANONICAL[cs.reg_name(r)] for r in writes if cs.reg_name(r) in REG_CANONICAL}
                if 'rax' in written:
                    if (ins.mnemonic == 'mov' and len(ins.operands) == 2 and
                            ins.operands[0].type == X86_OP_REG and
                            cs.reg_name(ins.operands[0].reg) in ('eax', 'rax') and
                            ins.operands[1].type == X86_OP_IMM):
                        number = ins.operands[1].imm
                    elif (ins.mnemonic in ('xor', 'sub') and len(ins.operands) == 2 and
                          ins.operands[0].type == X86_OP_REG and ins.operands[1].type == X86_OP_REG and
                          ins.operands[0].reg == ins.operands[1].reg and
                          cs.reg_name(ins.operands[0].reg) in ('eax', 'rax')):
                        number = 0
                    else:
                        number = None

        # Partition into basic blocks: split at targets, endbr64, after control-flow,
        # and after inter-function alignment padding (nop/int3) following a terminator.
        blocks = []
        block_start = 0
        after_terminator = False
        for idx, (ins, _, _) in enumerate(annotated):
            base = _base_mnemonic(ins.mnemonic)
            if after_terminator and base in ('nop', 'int3'):
                block_start = idx + 1
                continue
            after_terminator = False
            if idx > block_start and (ins.address in targets or base in ('endbr64', 'endbr32')):
                blocks.append((block_start, idx))
                block_start = idx
            if _is_control_flow(ins):
                blocks.append((block_start, idx + 1))
                block_start = idx + 1
                if base in ('ret', 'jmp', 'ud2', 'hlt', 'iret', 'iretq', 'int3'):
                    after_terminator = True
        if block_start < len(annotated):
            blocks.append((block_start, len(annotated)))

        # Within each basic block, build >=5-byte non-overlapping patch windows covering all sites.
        for b_start, b_end in blocks:
            site_indices = [i for i in range(b_start, b_end) if annotated[i][1] in ('syscall', 'fs')]
            if not site_indices:
                continue
            spans = []
            for idx in site_indices:
                lo = hi = idx
                total = annotated[idx][0].size
                while total < 5:
                    expanded = False
                    if lo > b_start:
                        prev_kind = annotated[lo - 1][1]
                        prev_info = annotated[lo - 1][2]
                        if prev_kind in ('syscall', 'fs') or prev_info['replayable']:
                            lo -= 1
                            total += annotated[lo][0].size
                            expanded = True
                    if total >= 5:
                        break
                    if hi + 1 < b_end:
                        next_kind = annotated[hi + 1][1]
                        next_info = annotated[hi + 1][2]
                        if next_kind in ('syscall', 'fs') or next_info['replayable']:
                            hi += 1
                            total += annotated[hi][0].size
                            expanded = True
                    if not expanded:
                        break
                if total < 5:
                    ins = annotated[idx][0]
                    raise ValueError(
                        f'cannot form a 5-byte patch window for x86-64 {annotated[idx][1]} at '
                        f'{ins.address:#x} ({ins.mnemonic} {ins.op_str})'
                    )
                if spans and lo <= spans[-1][1] + 1:
                    spans[-1] = (min(spans[-1][0], lo), max(spans[-1][1], hi))
                else:
                    spans.append((lo, hi))
            for lo, hi in spans:
                start_addr = annotated[lo][0].address
                end_addr = annotated[hi][0].address + annotated[hi][0].size
                # Reject if any exact branch/code target lands strictly inside the patched bytes
                # (including mid-instruction targets like `je +1; lock; xadd`).
                t_idx = bisect.bisect_right(sorted_exact_targets, start_addr)
                if t_idx < len(sorted_exact_targets) and sorted_exact_targets[t_idx] < end_addr:
                    raise ValueError(
                        f'branch target {sorted_exact_targets[t_idx]:#x} falls inside x86-64 patch window '
                        f'{start_addr:#x}..{end_addr:#x}'
                    )
                items = [annotated[i][2] for i in range(lo, hi + 1)]
                windows.append({
                    'address': start_addr,
                    'size': end_addr - start_addr,
                    'end': end_addr,
                    'items': items,
                    'kind': 'window',
                })

    return windows, syscalls, fs_sites


def save_frame_x86_64():
    lines = [
        'lea rsp, [rsp - 128]',
        'pushfq',
        'lea rsp, [rsp - 152]',
    ]
    for reg, off in GPR_OFFSETS.items():
        if reg != 'rsp':
            lines.append(f'mov [rsp + {off}], {reg}')
    lines += [
        'lea rax, [rsp + 288]',
        'mov [rsp + 56], rax',
        'mov rax, [rsp + 152]',
        'mov [rsp + 136], rax',
        'mov rbp, rsp',
        'and rsp, -16',
        'sub rsp, 256',
        'mov [rbp + 144], rsp',
    ]
    for i in range(16):
        lines.append(f'movdqa [rsp + {i * 16}], xmm{i}')
    return lines


def restore_frame_x86_64():
    lines = ['mov rax, [rbp + 144]']
    for i in range(16):
        lines.append(f'movdqa xmm{i}, [rax + {i * 16}]')
    lines += [
        'mov rsp, rbp',
        'mov rax, [rsp + 136]',
        'mov [rsp + 152], rax',
    ]
    for reg, off in reversed(list(GPR_OFFSETS.items())):
        if reg not in ('rsp', 'rbp'):
            lines.append(f'mov {reg}, [rsp + {off}]')
    lines += [
        'mov rbp, [rsp + 48]',
        'lea rsp, [rsp + 152]',
        'popfq',
        'lea rsp, [rsp + 128]',
    ]
    return lines


def _pick_scratch(used, count, legacy_only=False):
    pool = LEGACY_SCRATCH_ORDER if legacy_only else SCRATCH_ORDER
    chosen = [reg for reg in pool if reg not in used][:count]
    if len(chosen) < count:
        raise ValueError(f'not enough scratch registers for x86-64 lowering (used={sorted(used)})')
    return chosen


def _load_guest_reg_into(reg_name, target_reg):
    canon = REG_CANONICAL[reg_name]
    off = GPR_OFFSETS[canon]
    if reg_name in REG32_NAMES:
        # 32-bit address register zero-extends to 64 bits.
        r32 = {'rax': 'eax', 'rcx': 'ecx', 'rdx': 'edx', 'rbx': 'ebx',
               'rsi': 'esi', 'rdi': 'edi', 'rbp': 'ebp', 'rsp': 'esp',
               'r8': 'r8d', 'r9': 'r9d', 'r10': 'r10d', 'r11': 'r11d',
               'r12': 'r12d', 'r13': 'r13d', 'r14': 'r14d', 'r15': 'r15d'}[target_reg]
        return f'mov {r32}, dword ptr [rbp + {off}]'
    return f'mov {target_reg}, qword ptr [rbp + {off}]'


def lower_window_x86_64(window):
    """Emit trampoline instructions for one >=5-byte x86-64 window; return (lines, labels, numbers)."""
    lines = list(save_frame_x86_64())
    labels = {window['end']}
    numbers = set()

    for item in window['items']:
        kind = item['kind']
        if kind == 'syscall':
            number = item['number']
            lines += [
                'mov rdi, [rbp + 40]',
                'mov rsi, [rbp + 32]',
                'mov rdx, [rbp + 24]',
                'mov rcx, [rbp + 80]',
                'mov r8, [rbp + 64]',
                'mov r9, [rbp + 72]',
            ]
            if number is None:
                lines += [
                    'sub rsp, 16',
                    'mov rax, [rbp + 0]',
                    'mov [rsp], rax',
                    'call _aot_dynamic_syscall',
                    'add rsp, 16',
                ]
            else:
                numbers.add(number)
                lines.append(f'call _aot_nr_{number}')
            lines.append('mov [rbp + 0], rax')
        elif kind == 'fs':
            mem = item['mem']
            lines.append('call _aot_thread_pointer')
            # rax holds Linux x86-64 TP (%fs:0). Compute offset = base + index*scale + disp.
            # With 32-bit address-size override (addr_size == 4), wrap the offset to 32 bits before adding TP.
            addr32 = (item.get('addr_size') == 4) or (mem['base'] in REG32_NAMES) or (mem['index'] in REG32_NAMES)
            lines.append('xor rdx, rdx')
            if mem['base']:
                lines += [_load_guest_reg_into(mem['base'], 'rcx'), 'add rdx, rcx']
            if mem['index']:
                lines.append(_load_guest_reg_into(mem['index'], 'rcx'))
                if mem['scale'] == 2:
                    lines.append('shl rcx, 1')
                elif mem['scale'] == 4:
                    lines.append('shl rcx, 2')
                elif mem['scale'] == 8:
                    lines.append('shl rcx, 3')
                lines.append('add rdx, rcx')
            if mem['disp']:
                lines += [f'movabs rcx, {mem["disp"]}', 'add rdx, rcx']
            if addr32:
                lines.append('mov edx, edx')
            lines += ['add rax, rdx', 'mov [rbp + 128], rax']

            used = set(item['used_gprs']) | {'rsp'}
            if item.get('has_high_byte'):
                # Instructions touching ah/bh/ch/dh cannot encode REX prefixes (r8-r15).
                (ea_reg,) = _pick_scratch(used, 1, legacy_only=True)
                (frame_reg,) = _pick_scratch(used | {ea_reg}, 1)
            else:
                frame_reg, ea_reg = _pick_scratch(used, 2)
            # Restore XMMs and all non-scratch guest GPRs, then execute rewritten instruction.
            lines.append('mov rax, [rbp + 144]')
            for i in range(16):
                lines.append(f'movdqa xmm{i}, [rax + {i * 16}]')
            if frame_reg != 'rbp':
                lines.append(f'mov {frame_reg}, rbp')
            for reg, off in GPR_OFFSETS.items():
                if reg not in ('rsp', frame_reg, ea_reg):
                    lines.append(f'mov {reg}, [{frame_reg} + {off}]')
            lines += [
                f'push qword ptr [{frame_reg} + 136]',
                'popfq',
                f'mov {ea_reg}, [{frame_reg} + 128]',
            ]
            rewritten_ops = re.sub(r'\bfs:\[[^\]]+\]', f'[{ea_reg}]', item['op_str'], count=1)
            mnemonic = 'mov' if item['mnemonic'] == 'movabs' else item['mnemonic']
            lines.append(f'{mnemonic} {rewritten_ops}')
            lines += [
                'pushfq',
                f'pop qword ptr [{frame_reg} + 136]',
            ]
            for reg, off in GPR_OFFSETS.items():
                if reg not in ('rsp', frame_reg, ea_reg):
                    lines.append(f'mov [{frame_reg} + {off}], {reg}')
            if frame_reg != 'rbp':
                lines.append(f'mov rbp, {frame_reg}')
            lines.append('mov rax, [rbp + 144]')
            for i in range(16):
                lines.append(f'movdqa [rax + {i * 16}], xmm{i}')
        else:
            # Replay a normal non-control-flow instruction from the window.
            used = set(item['used_gprs']) | {'rsp'}
            (frame_reg,) = _pick_scratch(used, 1)
            lines.append('mov rax, [rbp + 144]')
            for i in range(16):
                lines.append(f'movdqa xmm{i}, [rax + {i * 16}]')
            if frame_reg != 'rbp':
                lines.append(f'mov {frame_reg}, rbp')
            for reg, off in GPR_OFFSETS.items():
                if reg not in ('rsp', frame_reg):
                    lines.append(f'mov {reg}, [{frame_reg} + {off}]')
            lines += [
                f'push qword ptr [{frame_reg} + 136]',
                'popfq',
            ]
            if item['rip_target'] is not None:
                target = item['rip_target']
                labels.add(target)
                rewritten_ops = re.sub(r'\[rip(?:\s*[+-]\s*0x[0-9a-fA-F]+|\s*[+-]\s*\d+)?\]',
                                       f'[rip + Lelf_{target:x}]', item['op_str'], count=1)
                lines.append(f'{item["mnemonic"]} {rewritten_ops}')
            else:
                lines.append('.byte ' + ','.join(str(b) for b in item['bytes']))
            lines += [
                'pushfq',
                f'pop qword ptr [{frame_reg} + 136]',
            ]
            for reg, off in GPR_OFFSETS.items():
                if reg not in ('rsp', frame_reg):
                    lines.append(f'mov [{frame_reg} + {off}], {reg}')
            if frame_reg != 'rbp':
                lines.append(f'mov rbp, {frame_reg}')
            lines.append('mov rax, [rbp + 144]')
            for i in range(16):
                lines.append(f'movdqa [rax + {i * 16}], xmm{i}')

    lines += [*restore_frame_x86_64(), f'jmp Lelf_{window["end"]:x}']
    return lines, labels, numbers


def emit_x86_64(source, directory, plan=None):
    """Emit x86-64 Mach-O assembly and sparse binary spans for one ELF module."""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    elf = ELF.from_file(source, allow_tls=True, machines=(62,))
    base = plan.base if plan else X86_64_BASE
    segment_names = plan.segments if plan else [f'__ELFL{i}' for i in range(len(elf.loads))]
    core = plan.core if plan else False
    if plan is not None and plan.sites is not None:
        windows = plan.sites
        syscall_sites = [item for w in windows for item in w['items'] if item['kind'] == 'syscall']
        fs_sites = [item for w in windows for item in w['items'] if item['kind'] == 'fs']
    else:
        windows, syscall_sites, fs_sites = scan_x86_64(elf)

    resolver = Resolver(elf)
    ifuncs = {s['value']: resolver.resolve(s['value']) for s in elf.symbols if s['info'] & 15 == 10}
    for _, kind, _, addend in elf.relocs:
        if kind == 37:  # R_X86_64_IRELATIVE
            ifuncs.setdefault(addend, resolver.resolve(addend))

    exports = {}
    versions = (struct.unpack('<' + 'H' * len(elf.symbols), elf.read(elf.tag(0x6ffffff0), 2 * len(elf.symbols)))
                if elf.tag(0x6ffffff0) else [0] * len(elf.symbols))
    for s, version in zip(elf.symbols, versions):
        if s['shndx'] and s['info'] >> 4 in (1, 2, 10) and s['other'] & 3 in (0, 3):
            if s['name'] not in exports or not version & 0x8000:
                exports[s['name']] = s

    labels = {p[3] for p in elf.loads}
    replacements = {}
    trampolines = []
    numbers = set()
    for window in windows:
        address = window['address']
        pad = window['size'] - 5
        patch = f'jmp Laot_{address:x}' + (f'\n.space {pad}, 0x90' if pad else '')
        replacements[address] = (window['size'], patch)
        t_lines, t_labels, t_nums = lower_window_x86_64(window)
        labels.update(t_labels)
        numbers.update(t_nums)
        trampolines.append((address, t_lines))

    if plan:
        for address, target in plan.overrides.items():
            replacements[address] = (5, f'jmp {target}')

    imports = {}
    for target, kind, index, addend in elf.relocs:
        symbol = elf.symbols[index]
        if kind == 8:  # R_X86_64_RELATIVE
            value = addend
            labels.add(value)
            replacement = f'.quad Lelf_{value:x}'
        elif kind in (1, 6, 7):  # R_X86_64_64, R_X86_64_GLOB_DAT, R_X86_64_JUMP_SLOT
            if symbol['shndx']:
                value = ifuncs.get(symbol['value'], symbol['value']) + addend
                labels.add(value)
                replacement = f'.quad Lelf_{value:x}'
            else:
                imports[symbol['name']] = symbol['info'] & 15
                binding = plan.imports.get(index) if plan else '_aot_import_' + symbol['name']
                if binding is None and symbol['info'] >> 4 != 2:
                    raise ValueError(f'unresolved required import {symbol["name"]}')
                replacement = f'.quad {binding or 0}{addend:+d}' if addend else f'.quad {binding or 0}'
        elif kind == 16:  # R_X86_64_DTPMOD64
            replacement = f'.quad {plan.tls_modules.get(index, plan.module_id) if plan else 1}'
        elif kind == 17:  # R_X86_64_DTPOFF64
            dtprel = plan.tls_dtprel.get(index, symbol['value']) if plan else symbol['value']
            replacement = f'.quad {dtprel + addend}'
        elif kind == 18:  # R_X86_64_TPOFF64 (Variant II: negative offset from TP)
            tpoff = plan.tls_symbols.get(index, (plan.tls_offset if plan else 0) + symbol['value']) if plan else symbol['value']
            replacement = f'.quad {tpoff + addend}'
        elif kind == 36:  # R_X86_64_TLSDESC
            tpoff = plan.tls_symbols.get(index, (plan.tls_offset if plan else 0) + symbol['value']) if plan else symbol['value']
            replacement = f'.quad Laot_tlsdesc\n.quad {tpoff + addend}'
        elif kind == 37:  # R_X86_64_IRELATIVE
            value = ifuncs[addend]
            labels.add(value)
            replacement = f'.quad Lelf_{value:x}'
        else:
            raise ValueError(f'unsupported x86-64 AOT relocation {kind}')
        replacements[target] = (16 if kind == 36 else 8, replacement)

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
    if tls:
        template[:tls[5]] = elf.data[tls[2]:tls[2] + tls[5]]
    tls_pointers = []
    if tls:
        for target, kind, index, addend in elf.relocs:
            if not (tls[3] <= target < tls[3] + tls[5]):
                continue
            if kind == 8:
                tls_pointers.append((target - tls[3], f'.quad Lelf_{addend:x}'))
                labels.add(addend)
            elif kind == 1:
                symbol = elf.symbols[index]
                if symbol['shndx']:
                    value = ifuncs.get(symbol['value'], symbol['value']) + addend
                    tls_pointers.append((target - tls[3], f'.quad Lelf_{value:x}'))
                    labels.add(value)
                else:
                    binding = plan.imports.get(index) if plan else '_aot_import_' + symbol['name']
                    if binding is None and symbol['info'] >> 4 != 2:
                        raise ValueError(f'unresolved required TLS template import {symbol["name"]}')
                    expr = f'.quad {binding or 0}{addend:+d}' if addend else f'.quad {binding or 0}'
                    tls_pointers.append((target - tls[3], expr))

    def array_values(address, size):
        relocated = {}
        for target, kind, index, addend in elf.relocs:
            if not address <= target < address + size:
                continue
            if kind == 8:
                relocated[target] = addend
            elif kind == 1:
                symbol = elf.symbols[index]
                if not symbol['shndx']:
                    raise ValueError(f'initializer/finalizer imports are unsupported: {symbol["name"]}')
                relocated[target] = symbol['value'] + addend
        return [relocated.get(address + i, struct.unpack('<Q', elf.read(address + i, 8))[0]) for i in range(0, size, 8)]

    initializers = ([elf.tag(12)] if elf.tag(12) else []) + array_values(elf.tag(25), elf.tag(27))
    finalizers = list(reversed(array_values(elf.tag(26), elf.tag(28)))) + ([elf.tag(13)] if elf.tag(13) else [])
    labels.update(initializers + finalizers)

    output = ['.intel_syntax noprefix']
    if plan:
        output += [f'.section {plan.thunk_segment},__text,regular,pure_instructions',
                   '.p2align 4', '.byte 0x90']

    filenames = []
    emitted_labels = set()
    for load_index, (p, segment_name) in enumerate(zip(elf.loads, segment_names)):
        filename = f'load{load_index}.bin'
        filenames.append(filename)
        floor = p[3] & -0x1000
        with (directory / filename).open('wb') as binary:
            binary.write(b'\0' * (p[3] - floor))
            for offset in range(0, p[5], 0x100000):
                binary.write(elf.data[p[2] + offset:p[2] + min(offset + 0x100000, p[5])])
            binary.truncate(p[3] - floor + p[6])
        output += [f'.section {segment_name},__image' + (',regular,pure_instructions' if p[1] & 1 else ''), '.p2align 12']
        start, end = floor, p[3] + p[6]
        events = sorted({start, end} | {v for v in labels if start <= v <= end} | {v for v in replacements if start <= v < end})
        cursor = start
        for event in events:
            if event < cursor:
                if event in labels and event not in emitted_labels:
                    raise ValueError(f'label {event:#x} falls inside a patched x86-64 span ending at {cursor:#x}')
                continue
            if event > cursor:
                size = event - cursor
                if size <= 256:
                    output.extend(literal_bytes(load_bytes(elf, p, cursor, size)))
                else:
                    output.append(f'.incbin "{filename}", {cursor - floor}, {size}')
            if event in labels and event not in emitted_labels:
                emitted_labels.add(event)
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
        if s['info'] & 15 == 6:
            continue
        address = ifuncs.get(s['value'], s['value'])
        if core and name in PUBLIC_WRAPPERS:
            continue
        output += [f'.globl _g_{name}', f'.set _g_{name}, Lelf_{address:x}']

    for name in ['vsnprintf', 'vfprintf'] if core else []:
        address = exports[name]['value']
        output += [f'.globl _aot_linux_{name}', f'.private_extern _aot_linux_{name}',
                   f'.set _aot_linux_{name}, Lelf_{address:x}']

    output += ([f'.section {plan.thunk_segment},__text,regular,pure_instructions'] if plan else ['.text']) + ['.p2align 4']
    if any(kind == 36 for _, kind, _, _ in elf.relocs):
        output += ['Laot_tlsdesc:', 'mov rax, [rax + 8]', 'ret']

    for address, t_lines in trampolines:
        if plan and plan.site_thunks:
            output += [f'.section {plan.site_thunks[address]},__text,regular,pure_instructions', '.p2align 4']
        output += [f'.globl Laot_{address:x}', f'.private_extern Laot_{address:x}', f'Laot_{address:x}:', *t_lines]

    # Variant II TLS layout: [module_0 ... module_N | TCB (X86_64_TCB_SIZE)].
    # TP sits at _aot_tls_image + tls_tp_offset; module TLS data precedes TP at negative offsets.
    if plan is None or plan.first_tls:
        alignment = plan.tls_alignment if plan else 16
        output += ['.section __DATA,__thread_data,thread_local_regular', f'.p2align {alignment.bit_length() - 1}',
                   '.globl _aot_tls_image', '.private_extern _aot_tls_image', '_aot_tls_image:']
        if plan and plan.tls_padding:
            output.append(f'.space {plan.tls_padding}')
    elif tls:
        output += ['.section __DATA,__thread_data,thread_local_regular']
        if plan.tls_padding:
            output.append(f'.space {plan.tls_padding}')

    tls_labels = {s['value']: [] for s in exports.values() if s['info'] & 15 == 6}
    for name, s in exports.items():
        if s['info'] & 15 == 6:
            tls_labels[s['value']].append(name)
    tls_replacements = dict(tls_pointers)
    cursor = 0
    for event in sorted(set(tls_labels) | set(tls_replacements) | {len(template)}):
        if event > cursor:
            span = template[cursor:event]
            if not any(span):
                output.append(f'.space {len(span)}')
            else:
                output.extend(literal_bytes(span))
        for name in tls_labels.get(event, []):
            output.append(f'Laot_tls_{name}:')
        cursor = event
        if event in tls_replacements:
            output.append(tls_replacements[event])
            cursor += 8

    # The last module in link order appends the TCB right after all static TLS blocks.
    if plan is None or getattr(plan, 'last_tls', False):
        tail_pad = getattr(plan, 'tls_tail_padding', 0) if plan else 0
        output += ['.section __DATA,__thread_data,thread_local_regular',
                   f'.space {tail_pad + X86_64_TCB_SIZE}']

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
    if plan:
        for i, address in enumerate(finalizers):
            name = f'_aot_{plan.identifier}_fini_{i}'
            output += [f'.globl {name}', f'.private_extern {name}', f'.set {name}, Lelf_{address:x}']

    image = '\n'.join(output) + '\n'
    prefix = f'_aot_{plan.identifier}_elf_' if plan else '_aot_elf_'
    image = image.replace('Lelf_', prefix)
    if plan:
        image = image.replace('Laot_', f'_aot_{plan.identifier}_tramp_')
    (directory / 'image.S').write_text(image)

    manifest = {
        'input': str(Path(source).resolve()),
        'architecture': 'x86_64',
        'exports': len(exports),
        'ifuncs': {hex(k): hex(v) for k, v in ifuncs.items()},
        'syscall_sites': syscall_sites,
        'tls_sites': len(fs_sites),
        'fs_sites': fs_sites,
        'x18_sites': [],
        'x18_lowered': True,
        'imports': imports,
        'numbers': sorted(numbers),
        'initializers': initializers,
        'segments': {name: base + (p[3] & -0x1000) for name, p in zip(segment_names, elf.loads)},
        'binary_files': filenames,
        'finalizers': finalizers,
        'complete': False,
    }
    if plan:
        manifest['segments'].update({thunk['segment']: thunk['address'] for thunk in plan.thunks}
                                    if plan.thunks else {plan.thunk_segment: plan.thunk_address})
    (directory / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
    return manifest
