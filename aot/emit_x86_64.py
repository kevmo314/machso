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
X86_64_TCB_SIZE = 0x1000
X86_64_XSAVE_SIZE = 2688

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
SHORT_ONLY_JUMPS = {'jcxz', 'jecxz', 'jrcxz'}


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


def _is_direct_jump(ins):
    if not ins.id:
        return False
    base = _base_mnemonic(ins.mnemonic)
    return (base.startswith('j') and base not in SHORT_ONLY_JUMPS and
            len(ins.operands) == 1 and ins.operands[0].type == X86_OP_IMM)


def _is_direct_call(ins):
    if not ins.id:
        return False
    return (_base_mnemonic(ins.mnemonic) == 'call' and
            len(ins.operands) == 1 and ins.operands[0].type == X86_OP_IMM)


def _is_ret(ins):
    if not ins.id:
        return False
    return _base_mnemonic(ins.mnemonic) in ('ret', 'retq')


def _canonical_gprs(cs, ins):
    """Return canonical 64-bit GPR names touched (explicitly or implicitly) by ins."""
    if not ins.id:
        return set()
    used = set()
    for op in ins.operands:
        if op.type == X86_OP_REG:
            name = cs.reg_name(op.reg)
            if name in REG_CANONICAL:
                used.add(REG_CANONICAL[name])
        elif op.type == X86_OP_MEM:
            if op.mem.base:
                name = cs.reg_name(op.mem.base)
                if name in REG_CANONICAL:
                    used.add(REG_CANONICAL[name])
            if op.mem.index:
                name = cs.reg_name(op.mem.index)
                if name in REG_CANONICAL:
                    used.add(REG_CANONICAL[name])
    reads, writes = ins.regs_access()
    for r in (*reads, *writes):
        name = cs.reg_name(r)
        if name in REG_CANONICAL:
            used.add(REG_CANONICAL[name])
    return used


def _non_mem_gprs(cs, ins):
    """Return canonical GPRs referenced outside the %fs: memory operand."""
    used = set()
    for op in ins.operands:
        if op.type == X86_OP_REG:
            name = cs.reg_name(op.reg)
            if name in REG_CANONICAL:
                used.add(REG_CANONICAL[name])
        elif op.type == X86_OP_MEM and op.mem.segment != X86_REG_FS:
            if op.mem.base:
                name = cs.reg_name(op.mem.base)
                if name in REG_CANONICAL:
                    used.add(REG_CANONICAL[name])
            if op.mem.index:
                name = cs.reg_name(op.mem.index)
                if name in REG_CANONICAL:
                    used.add(REG_CANONICAL[name])
    # Also include implicit register operands (e.g. cmpxchg uses rax).
    mem_regs = set()
    for op in ins.operands:
        if op.type == X86_OP_MEM and op.mem.segment == X86_REG_FS:
            if op.mem.base:
                name = cs.reg_name(op.mem.base)
                if name in REG_CANONICAL:
                    mem_regs.add(REG_CANONICAL[name])
            if op.mem.index:
                name = cs.reg_name(op.mem.index)
                if name in REG_CANONICAL:
                    mem_regs.add(REG_CANONICAL[name])
    reads, writes = ins.regs_access()
    for r in (*reads, *writes):
        name = cs.reg_name(r)
        if name in REG_CANONICAL and REG_CANONICAL[name] not in mem_regs:
            used.add(REG_CANONICAL[name])
    return used


def _fs_operand(cs, ins):
    for op in ins.operands:
        if op.type == X86_OP_MEM and op.mem.segment == X86_REG_FS:
            return {
                'base': cs.reg_name(op.mem.base) if op.mem.base else None,
                'index': cs.reg_name(op.mem.index) if op.mem.index else None,
                'scale': op.mem.scale,
                'disp': op.mem.disp,
                'size': op.size,
            }
    return None


def _rip_target(ins):
    for op in ins.operands:
        if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
            return ins.address + ins.size + op.mem.disp
    return None


def _known_entries(elf):
    """Collect all statically visible code entry points (symbols, relocations, init/fini)."""
    entries = set()
    if elf is None:
        return entries
    for sym in elf.symbols:
        if sym['shndx'] and sym['value']:
            entries.add(sym['value'])
    for _, kind, index, addend in elf.relocs:
        if kind in (8, 37) and addend:  # R_X86_64_RELATIVE, R_X86_64_IRELATIVE
            entries.add(addend)
        elif kind in (1, 6, 7):  # R_X86_64_64, GLOB_DAT, JUMP_SLOT
            sym = elf.symbols[index]
            if sym['shndx']:
                entries.add(sym['value'] + (addend if kind == 1 else 0))
    for tag in (12, 13):  # DT_INIT, DT_FINI
        val = elf.tag(tag)
        if val:
            entries.add(val)
    for arr_tag, sz_tag in ((25, 27), (26, 28)):  # DT_INIT_ARRAY, DT_FINI_ARRAY
        addr, size = elf.tag(arr_tag), elf.tag(sz_tag)
        if addr and size:
            for off in range(0, size, 8):
                val = struct.unpack('<Q', elf.read(addr + off, 8))[0]
                if val:
                    entries.add(val)
    return entries


def _recover_jump_table_targets(elf, insns, exec_ranges, insn_starts):
    """Recover PIC jump-table destinations (lea base,[rip+table]; ...; jmp reg).

    Bound each table only by adjacent known table starts in the same read-only
    LOAD segment and by valid executable instruction boundaries.
    """
    if elf is None or not hasattr(elf, 'loads'):
        return set()
    ro_ranges = [(p[3], p[3] + p[5]) for p in elf.loads if (p[1] & 4) and not (p[1] & 2)]
    tables = set()
    recent_ro_leas = []
    for i, ins in enumerate(insns):
        if not ins.id:
            continue
        if ins.mnemonic == 'lea':
            t = _rip_target(ins)
            if t is not None and any(lo <= t < hi for lo, hi in ro_ranges):
                recent_ro_leas.append((i, t))
        base = _base_mnemonic(ins.mnemonic)
        if base == 'jmp' and ins.operands and ins.operands[0].type != X86_OP_IMM:
            # Look back up to 16 instructions for a read-only table base lea.
            for lea_i, table in reversed(recent_ro_leas):
                if i - lea_i > 16:
                    break
                tables.add(table)
    if not tables:
        return set()
    table_starts = sorted(tables)
    recovered = set()
    for table in table_starts:
        next_pos = bisect.bisect_right(table_starts, table)
        stop_addr = table_starts[next_pos] if next_pos < len(table_starts) else None
        lo_hi = next(((lo, hi) for lo, hi in ro_ranges if lo <= table < hi), None)
        if lo_hi is None:
            continue
        _, ro_hi = lo_hi
        limit = min(ro_hi, stop_addr) if stop_addr is not None else ro_hi
        addr = table
        while addr + 4 <= limit:
            rel = struct.unpack('<i', elf.read(addr, 4))[0]
            dest = (table + rel) & 0xffffffffffffffff
            if dest in insn_starts and any(lo <= dest < hi for lo, hi in exec_ranges):
                recovered.add(dest)
            else:
                break
            addr += 4
    return recovered


def scan_x86_64(elf):
    """Scan x86-64 executable sections for syscall and %fs: TLS sites and build >=5-byte patch windows."""
    cs = Cs(CS_ARCH_X86, CS_MODE_64)
    cs.detail = True
    cs.skipdata = True
    sections = executable_sections(elf)
    exec_ranges = [(addr, addr + len(data)) for addr, data in sections]

    decoded_sections = []
    known_entries = _known_entries(elf)
    lea_targets = set()
    direct_branches = {}  # target_addr -> list of (sec_idx, ins_idx)
    other_direct_targets = set()
    insn_starts = set()

    for sec_idx, (address, data) in enumerate(sections):
        insns = list(cs.disasm(data, address))
        decoded_sections.append((address, data, insns))
        for ins_idx, ins in enumerate(insns):
            insn_starts.add(ins.address)
            if not ins.id:
                continue
            base = _base_mnemonic(ins.mnemonic)
            if _is_direct_jump(ins):
                direct_branches.setdefault(ins.operands[0].imm, []).append((sec_idx, ins_idx))
            elif base.startswith(('j', 'call', 'loop', 'xbegin')) and ins.operands and ins.operands[0].type == X86_OP_IMM:
                other_direct_targets.add(ins.operands[0].imm)
            elif ins.mnemonic == 'lea':
                lea_target = _rip_target(ins)
                if lea_target is not None and any(lo <= lea_target < hi for lo, hi in exec_ranges):
                    lea_targets.add(lea_target)

    jump_table_targets = set()
    for _, _, insns in decoded_sections:
        jump_table_targets.update(_recover_jump_table_targets(elf, insns, exec_ranges, insn_starts))

    fixed_targets = known_entries | lea_targets | other_direct_targets | jump_table_targets
    exact_targets = known_entries | lea_targets | other_direct_targets | set(direct_branches)
    targets = exact_targets | jump_table_targets
    sorted_exact_targets = sorted(exact_targets)

    syscalls = []
    fs_sites = []
    section_annotated = []
    section_blocks = []
    section_addr_to_idx = []

    for _, _, insns in decoded_sections:
        number = None
        annotated = []
        addr_to_idx = {}
        for idx, ins in enumerate(insns):
            addr_to_idx[ins.address] = idx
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
            elif _is_direct_jump(ins):
                info = {
                    'address': ins.address, 'size': ins.size, 'kind': 'branch',
                    'base': _base_mnemonic(ins.mnemonic), 'target': ins.operands[0].imm,
                    'replayable': False, 'trailing_cf': True,
                }
            elif _is_direct_call(ins):
                info = {
                    'address': ins.address, 'size': ins.size, 'kind': 'call',
                    'target': ins.operands[0].imm,
                    'replayable': False, 'trailing_cf': True,
                }
            elif _is_ret(ins):
                info = {
                    'address': ins.address, 'size': ins.size, 'kind': 'ret',
                    'bytes': bytes(ins.bytes),
                    'replayable': False, 'trailing_cf': True,
                }
            else:
                rip_target = _rip_target(ins) if ins.id else None
                info = {
                    'address': ins.address, 'size': ins.size, 'kind': 'normal',
                    'mnemonic': ins.mnemonic, 'op_str': ins.op_str,
                    'bytes': bytes(ins.bytes), 'rip_target': rip_target,
                    # Normal instructions execute outside the spill frame with real guest %rsp.
                    'replayable': bool(ins.id) and not _is_control_flow(ins),
                    'trailing_cf': False,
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
        # and skip inter-function alignment padding (nop/int3) following a terminator.
        blocks = []
        block_of = {}
        block_start = 0
        after_terminator = False
        for idx, (ins, _, _) in enumerate(annotated):
            base = _base_mnemonic(ins.mnemonic)
            if after_terminator and base in ('nop', 'int3'):
                block_start = idx + 1
                continue
            after_terminator = False
            if idx > block_start and (ins.address in targets or base in ('endbr64', 'endbr32')):
                b_id = len(blocks)
                blocks.append((block_start, idx))
                for k in range(block_start, idx):
                    block_of[k] = b_id
                block_start = idx
            if _is_control_flow(ins):
                b_id = len(blocks)
                blocks.append((block_start, idx + 1))
                for k in range(block_start, idx + 1):
                    block_of[k] = b_id
                block_start = idx + 1
                if base in ('ret', 'retq', 'jmp', 'ud2', 'hlt', 'iret', 'iretq', 'int3'):
                    after_terminator = True
        if block_start < len(annotated):
            b_id = len(blocks)
            blocks.append((block_start, len(annotated)))
            for k in range(block_start, len(annotated)):
                block_of[k] = b_id
        section_annotated.append(annotated)
        section_blocks.append((blocks, block_of))
        section_addr_to_idx.append(addr_to_idx)

    def is_redirectable(sec_idx, idx):
        annotated = section_annotated[sec_idx]
        if idx < 0 or idx >= len(annotated):
            return False
        ins, kind, info = annotated[idx]
        addr = ins.address
        if addr not in direct_branches or addr in fixed_targets:
            return False
        if _base_mnemonic(ins.mnemonic) in ('endbr64', 'endbr32'):
            return False
        return kind in ('syscall', 'fs') or info['replayable'] or info['trailing_cf']

    def build_span(sec_idx, idx, label_kind):
        annotated = section_annotated[sec_idx]
        blocks, block_of = section_blocks[sec_idx]
        b_start, b_end = blocks[block_of[idx]]
        lo = hi = idx
        total = annotated[idx][0].size
        absorbed_entries = set()
        # Expand within the current basic block first.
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
                if (next_kind in ('syscall', 'fs') or next_info['replayable'] or
                        (hi + 1 == b_end - 1 and next_info['trailing_cf'])):
                    hi += 1
                    total += annotated[hi][0].size
                    expanded = True
            if not expanded:
                break
        # If still < 5 bytes and the previous instruction falls through into lo
        # (a conditional direct jcc or a direct call returning to lo), try backward
        # expansion BEFORE redirecting a following branch target.
        while total < 5 and lo > 0:
            cur_ins = annotated[lo][0]
            if _base_mnemonic(cur_ins.mnemonic) in ('endbr64', 'endbr32'):
                break
            if cur_ins.address in targets and not is_redirectable(sec_idx, lo):
                break
            prev_idx = lo - 1
            prev_ins, prev_kind, prev_info = annotated[prev_idx]
            if (prev_kind in ('syscall', 'fs') or prev_info['replayable'] or
                    prev_info['kind'] == 'call' or
                    (prev_info['kind'] == 'branch' and prev_info['base'] != 'jmp')):
                if cur_ins.address in targets:
                    absorbed_entries.add(cur_ins.address)
                lo = prev_idx
                total += prev_ins.size
                continue
            break
        # If still < 5 bytes and execution falls straight through into a successor whose
        # only incoming edges are direct jmp/jcc instructions, absorb it and redirect those branches.
        while total < 5 and hi + 1 < len(annotated):
            cur_ins = annotated[hi][0]
            if _is_control_flow(cur_ins) and annotated[hi][2]['kind'] != 'call':
                break
            nxt_idx = hi + 1
            nxt_ins, nxt_kind, nxt_info = annotated[nxt_idx]
            if nxt_ins.address in targets:
                if not is_redirectable(sec_idx, nxt_idx):
                    break
                absorbed_entries.add(nxt_ins.address)
            elif _base_mnemonic(nxt_ins.mnemonic) in ('endbr64', 'endbr32'):
                break
            if not (nxt_kind in ('syscall', 'fs') or nxt_info['replayable'] or nxt_info['trailing_cf']):
                break
            hi = nxt_idx
            total += nxt_ins.size
            if nxt_info['trailing_cf'] and nxt_info['kind'] != 'call':
                break
        if total < 5:
            ins = annotated[idx][0]
            raise ValueError(
                f'cannot form a 5-byte patch window for x86-64 {label_kind} at '
                f'{ins.address:#x} ({ins.mnemonic} {ins.op_str})'
            )
        return lo, hi, absorbed_entries

    section_spans = [[] for _ in decoded_sections]
    redirected_targets = set()
    queued_branches = set()
    pending_branches = []

    def add_span(sec_idx, lo, hi, absorbed):
        section_spans[sec_idx].append((lo, hi))
        for t in absorbed:
            if t not in redirected_targets:
                redirected_targets.add(t)
                for br in direct_branches[t]:
                    if br not in queued_branches:
                        queued_branches.add(br)
                        pending_branches.append(br)

    # Phase 1: build windows for every syscall and %fs: site.
    for sec_idx, annotated in enumerate(section_annotated):
        for idx, (_, kind, _) in enumerate(annotated):
            if kind in ('syscall', 'fs'):
                lo, hi, absorbed = build_span(sec_idx, idx, kind)
                add_span(sec_idx, lo, hi, absorbed)

    # Phase 2: redirect every direct jmp/jcc targeting an absorbed interior entry.
    while pending_branches:
        sec_idx, br_idx = pending_branches.pop()
        if any(lo <= br_idx <= hi for lo, hi in section_spans[sec_idx]):
            continue
        lo, hi, absorbed = build_span(sec_idx, br_idx, 'redirected branch')
        add_span(sec_idx, lo, hi, absorbed)

    # Merge overlapping spans per section and validate all interior targets.
    windows = []
    for sec_idx, annotated in enumerate(section_annotated):
        raw_spans = sorted(section_spans[sec_idx])
        merged = []
        for lo, hi in raw_spans:
            if merged and (
                lo <= merged[-1][1] or (
                    lo == merged[-1][1] + 1 and
                    not _is_control_flow(annotated[merged[-1][1]][0]) and
                    annotated[lo][0].address not in targets and
                    _base_mnemonic(annotated[lo][0].mnemonic) not in ('endbr64', 'endbr32')
                )
            ):
                merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
            else:
                merged.append((lo, hi))
        for lo, hi in merged:
            start_addr = annotated[lo][0].address
            end_addr = annotated[hi][0].address + annotated[hi][0].size
            item_addrs = {annotated[i][0].address for i in range(lo, hi + 1)}
            interior_entries = []
            # Reject any exact target strictly inside the patched bytes unless it is an
            # absorbed, redirected instruction boundary inside this window.
            t_idx = bisect.bisect_right(sorted_exact_targets, start_addr)
            while t_idx < len(sorted_exact_targets) and sorted_exact_targets[t_idx] < end_addr:
                t = sorted_exact_targets[t_idx]
                if t in redirected_targets and t in item_addrs:
                    interior_entries.append(t)
                else:
                    raise ValueError(
                        f'branch target {t:#x} falls inside x86-64 patch window '
                        f'{start_addr:#x}..{end_addr:#x}'
                    )
                t_idx += 1
            items = [annotated[i][2] for i in range(lo, hi + 1)]
            windows.append({
                'address': start_addr,
                'size': end_addr - start_addr,
                'end': end_addr,
                'items': items,
                'interior_entries': interior_entries,
                'kind': 'window',
            })

    # Ensure every redirected target is emitted inside some window.
    emitted_redirs = {addr for w in windows for addr in w['interior_entries']}
    # A redirected target that ended up as the first instruction of a merged window
    # (due to overlap) can still be reached via its interior_entries label.
    for w in windows:
        if w['address'] in redirected_targets and w['address'] not in emitted_redirs:
            w['interior_entries'].insert(0, w['address'])
            emitted_redirs.add(w['address'])
    missing_redirs = redirected_targets - emitted_redirs
    if missing_redirs:
        raise ValueError(f'internal error: missing redirected entry labels {[hex(x) for x in sorted(missing_redirs)]}')

    return windows, syscalls, fs_sites


def vec_helpers_x86_64():
    """Emit shared XMM/YMM/ZMM save & restore helpers using xsave64/xrstor64 when OSXSAVE is active."""
    lines = [
        'Laot_save_vec:',
        'mov eax, dword ptr [rip + _aot_xsave_mask_lo]',
        'test eax, eax',
        'jz Laot_save_vec_sse',
        'xor edx, edx',
        *[f'mov qword ptr [rdi + {512 + i * 8}], rdx' for i in range(8)],
        'xsave64 [rdi]',
        'ret',
        'Laot_save_vec_sse:',
        *[f'movdqa [rdi + {i * 16}], xmm{i}' for i in range(16)],
        'ret',
        '.p2align 4',
        'Laot_restore_vec:',
        'mov eax, dword ptr [rip + _aot_xsave_mask_lo]',
        'test eax, eax',
        'jz Laot_restore_vec_sse',
        'xor edx, edx',
        'xrstor64 [rdi]',
        'ret',
        'Laot_restore_vec_sse:',
        *[f'movdqa xmm{i}, [rdi + {i * 16}]' for i in range(16)],
        'ret',
    ]
    return lines


def save_frame_x86_64():
    lines = [
        'lea rsp, [rsp - 128]',
        'pushfq',
        'cld',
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
        'and rsp, -64',
        f'sub rsp, {X86_64_XSAVE_SIZE}',
        'mov [rbp + 144], rsp',
        'mov rdi, rsp',
        'call Laot_save_vec',
    ]
    return lines


def restore_frame_x86_64():
    lines = [
        'mov rdi, [rbp + 144]',
        'call Laot_restore_vec',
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


def lower_window_x86_64(window, redirected_targets=()):
    """Emit trampoline instructions for one >=5-byte x86-64 window; return (lines, labels, numbers)."""
    redirected = set(redirected_targets)
    interior = set(window.get('interior_entries', ()))
    lines = []
    labels = set()
    numbers = set()
    in_frame = False
    terminated = False

    def target_label(addr):
        if addr in redirected:
            return f'Lredir_{addr:x}'
        labels.add(addr)
        return f'Lelf_{addr:x}'

    for item in window['items']:
        if item['address'] in interior:
            if in_frame:
                lines += restore_frame_x86_64()
                in_frame = False
            terminated = False
            lines.append(f'Lredir_{item["address"]:x}:')
        kind = item['kind']
        if kind == 'syscall':
            if not in_frame:
                lines += save_frame_x86_64()
                in_frame = True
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
            if not in_frame:
                lines += save_frame_x86_64()
                in_frame = True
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
            # Restore vector state and all non-scratch guest GPRs, then execute rewritten instruction.
            lines += ['mov rdi, [rbp + 144]', 'call Laot_restore_vec']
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
                'cld',
            ]
            for reg, off in GPR_OFFSETS.items():
                if reg not in ('rsp', frame_reg, ea_reg):
                    lines.append(f'mov [{frame_reg} + {off}], {reg}')
            if frame_reg != 'rbp':
                lines.append(f'mov rbp, {frame_reg}')
            lines += ['mov rdi, [rbp + 144]', 'call Laot_save_vec']
        elif kind == 'normal':
            # Execute normal instructions outside the spill frame with real guest %rsp/GPRs/flags/vectors.
            if in_frame:
                lines += restore_frame_x86_64()
                in_frame = False
            if item['rip_target'] is not None:
                target = item['rip_target']
                labels.add(target)
                rewritten_ops = re.sub(r'\[rip(?:\s*[+-]\s*0x[0-9a-fA-F]+|\s*[+-]\s*\d+)?\]',
                                       f'[rip + Lelf_{target:x}]', item['op_str'], count=1)
                lines.append(f'{item["mnemonic"]} {rewritten_ops}')
            else:
                lines.append('.byte ' + ','.join(str(b) for b in item['bytes']))
        elif kind == 'ret':
            if in_frame:
                lines += restore_frame_x86_64()
                in_frame = False
            lines.append('.byte ' + ','.join(str(b) for b in item['bytes']))
            terminated = True
        elif kind == 'call':
            if in_frame:
                lines += restore_frame_x86_64()
                in_frame = False
            lines.append(f'call {target_label(item["target"])}')
        elif kind == 'branch':
            if in_frame:
                lines += restore_frame_x86_64()
                in_frame = False
            lines.append(f'{item["base"]} {target_label(item["target"])}')
            if item['base'] == 'jmp':
                terminated = True

    if in_frame:
        lines += restore_frame_x86_64()
    if not terminated:
        lines.append(f'jmp {target_label(window["end"])}')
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
    ifuncs = {}
    ifunc_mem_writes = {}
    for s in elf.symbols:
        if s['info'] & 15 == 10 and s['value'] not in ifuncs:
            value, writes = resolver.resolve_with_writes(s['value'])
            ifuncs[s['value']] = value
            ifunc_mem_writes.update(writes)
    for _, kind, _, addend in elf.relocs:
        if kind == 37:  # R_X86_64_IRELATIVE
            if addend not in ifuncs:
                value, writes = resolver.resolve_with_writes(addend, allow_null=True)
                ifuncs[addend] = value
                ifunc_mem_writes.update(writes)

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
    redirected_targets = {addr for w in windows for addr in w.get('interior_entries', ())}
    overrides = plan.overrides if plan else {}
    for window in windows:
        address = window['address']
        # An overridden entry point (e.g. dlopen -> _aot_linux_dlopen) replaces the
        # function body with an immediate jump; skip overlapping windows at that entry.
        if any(ov <= address < ov + 5 or address <= ov < window['end'] for ov in overrides):
            if window.get('interior_entries'):
                raise ValueError(f'override at {address:#x} overlaps redirected entries {window["interior_entries"]}')
            continue
        pad = window['size'] - 5
        patch = f'jmp Laot_{address:x}' + (f'\n.space {pad}, 0x90' if pad else '')
        replacements[address] = (window['size'], patch)
        t_lines, t_labels, t_nums = lower_window_x86_64(window, redirected_targets)
        labels.update(t_labels)
        numbers.update(t_nums)
        trampolines.append((address, t_lines))

    for address, target in overrides.items():
        replacements[address] = (5, f'jmp {target}')

    imports = {}
    for target, kind, index, addend in elf.relocs:
        symbol = elf.symbols[index]
        if kind == 8:  # R_X86_64_RELATIVE
            value = addend
            labels.add(value)
            replacement = f'.quad Lelf_{value:x}'
        elif kind in (1, 6, 7):  # R_X86_64_64 (S+A), R_X86_64_GLOB_DAT (S), R_X86_64_JUMP_SLOT (S)
            eff_addend = addend if kind == 1 else 0
            if symbol['shndx']:
                value = ifuncs.get(symbol['value'], symbol['value']) + eff_addend
                labels.add(value)
                replacement = f'.quad Lelf_{value:x}'
            else:
                imports[symbol['name']] = symbol['info'] & 15
                binding = plan.imports.get(index) if plan else '_aot_import_' + symbol['name']
                if binding is None and symbol['info'] >> 4 != 2:
                    raise ValueError(f'unresolved required import {symbol["name"]}')
                replacement = f'.quad {binding or 0}{eff_addend:+d}' if eff_addend else f'.quad {binding or 0}'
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
            if value == 0:
                replacement = '.quad 0'
            else:
                labels.add(value)
                replacement = f'.quad Lelf_{value:x}'
        else:
            raise ValueError(f'unsupported x86-64 AOT relocation {kind}')
        replacements[target] = (16 if kind == 36 else 8, replacement)

    # Persist data/bss writes made by relocation-time IFUNC initializers (e.g. glibc init_cacheinfo).
    if ifunc_mem_writes:
        sorted_addrs = sorted(ifunc_mem_writes)
        i = 0
        while i < len(sorted_addrs):
            start = sorted_addrs[i]
            buf = bytearray([ifunc_mem_writes[start]])
            j = i + 1
            while j < len(sorted_addrs) and sorted_addrs[j] == start + len(buf):
                buf.append(ifunc_mem_writes[sorted_addrs[j]])
                j += 1
            end = start + len(buf)
            if any(not (r_addr + r_sz <= start or end <= r_addr) for r_addr, (r_sz, _) in replacements.items()):
                raise ValueError(f'IFUNC initializer write {start:#x}..{end:#x} overlaps another replacement')
            replacements[start] = (len(buf), '\n'.join(literal_bytes(bytes(buf))))
            i = j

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
        output += ['Laot_tlsdesc:', 'mov rax, [rax + 8]', 'ret', '.p2align 4']
    if trampolines:
        output += vec_helpers_x86_64()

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
        image = image.replace('Lredir_', f'_aot_{plan.identifier}_redir_')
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
