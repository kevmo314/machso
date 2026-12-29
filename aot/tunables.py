"""Extract glibc tunable defaults from the matching ARM64 or x86-64 loader binary."""
import struct

from capstone import Cs, CS_ARCH_ARM64, CS_ARCH_X86, CS_MODE_LITTLE_ENDIAN, CS_MODE_64
from capstone.arm64 import ARM64_OP_IMM, ARM64_OP_MEM
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RIP


def _extract_layout_arm64(elf, symbol):
    decoder = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    decoder.detail = True
    instructions = list(decoder.disasm(elf.read(symbol['value'], symbol['size']), symbol['value']))
    stride = None
    table = None
    pages = {}
    immediates = {}
    offsets = {}
    for instruction in instructions:
        operands = instruction.operands
        if instruction.mnemonic == 'ubfiz' and operands[2].type == ARM64_OP_IMM and operands[2].imm >= 6:
            stride = 1 << operands[2].imm
        if instruction.mnemonic == 'mov' and len(operands) == 2 and operands[1].type == ARM64_OP_IMM:
            immediates[instruction.reg_name(operands[0].reg)] = operands[1].imm
        if instruction.mnemonic == 'umaddl' and len(operands) == 4:
            reg = instruction.reg_name(operands[2].reg)
            if reg in immediates:
                stride = immediates[reg]
        if instruction.mnemonic == 'adrp':
            pages[operands[0].reg] = operands[1].imm
        if instruction.mnemonic == 'add' and len(operands) == 3 and operands[2].type == ARM64_OP_IMM:
            if operands[1].reg in pages and table is None:
                table = pages[operands[1].reg]+operands[2].imm
        if instruction.mnemonic in ('ldr', 'ldrb') and operands[1].type == ARM64_OP_MEM:
            register = instruction.reg_name(operands[0].reg)
            if instruction.mnemonic == 'ldrb':
                offsets['initialized'] = operands[1].mem.disp
            elif register.startswith('w'):
                offsets.setdefault('type', operands[1].mem.disp)
            elif register.startswith('x'):
                offsets.setdefault('value', operands[1].mem.disp)
    supported_layouts = (
        (128, {'type': 48, 'value': 88, 'initialized': 104}),  # glibc 2.39
        (120, {'type': 40, 'value': 80, 'initialized': 96}),   # glibc 2.40+
    )
    return table, stride, offsets, supported_layouts


def _extract_layout_x86_64(elf, symbol):
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    instructions = list(decoder.disasm(elf.read(symbol['value'], symbol['size']), symbol['value']))
    reg_canon = {
        'eax': 'rax', 'rax': 'rax', 'ebx': 'rbx', 'rbx': 'rbx',
        'ecx': 'rcx', 'rcx': 'rcx', 'edx': 'rdx', 'rdx': 'rdx',
        'esi': 'rsi', 'rsi': 'rsi', 'edi': 'rdi', 'rdi': 'rdi',
        'r8d': 'r8', 'r8': 'r8', 'r9d': 'r9', 'r9': 'r9',
        'r10d': 'r10', 'r10': 'r10', 'r11d': 'r11', 'r11': 'r11',
    }
    # Track linear multiples of argument 0 (rdi = tunable id) to recover any
    # compiler strength-reduction of `id * sizeof(tunable_t)` (e.g. imul or shl/add/shl).
    scale = {'rdi': 1}
    stride = None
    table = None
    table_regs = set()
    offsets = {}
    for ins in instructions:
        ops = ins.operands
        if ins.mnemonic == 'lea' and len(ops) == 2 and ops[1].type == X86_OP_MEM:
            dst = reg_canon.get(ins.reg_name(ops[0].reg)) if ops[0].type == X86_OP_REG else None
            mem = ops[1].mem
            if mem.base == X86_REG_RIP:
                if table is None:
                    table = ins.address + ins.size + mem.disp
                    if dst:
                        table_regs.add(dst)
                if dst:
                    scale.pop(dst, None)
            else:
                base = reg_canon.get(ins.reg_name(mem.base)) if mem.base else None
                idx = reg_canon.get(ins.reg_name(mem.index)) if mem.index else None
                if base in table_regs and idx in scale and mem.disp == 0:
                    val = scale[idx] * mem.scale
                    if val >= 64 and stride is None:
                        stride = val
                elif idx in table_regs and base in scale and mem.scale == 1 and mem.disp == 0:
                    val = scale[base]
                    if val >= 64 and stride is None:
                        stride = val
                elif dst and mem.disp == 0:
                    total = (scale[base] if base in scale else 0) + (scale[idx] * mem.scale if idx in scale else 0)
                    if (base is None or base in scale) and (idx is None or idx in scale) and total:
                        scale[dst] = total
                    else:
                        scale.pop(dst, None)
        elif ins.mnemonic == 'mov' and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_REG:
            dst = reg_canon.get(ins.reg_name(ops[0].reg))
            src = reg_canon.get(ins.reg_name(ops[1].reg))
            if dst:
                if src in scale:
                    scale[dst] = scale[src]
                else:
                    scale.pop(dst, None)
        elif ins.mnemonic == 'imul' and len(ops) == 3 and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_REG and ops[2].type == X86_OP_IMM:
            dst = reg_canon.get(ins.reg_name(ops[0].reg))
            src = reg_canon.get(ins.reg_name(ops[1].reg))
            if dst and src in scale:
                scale[dst] = scale[src] * ops[2].imm
                if scale[dst] >= 64 and stride is None:
                    stride = scale[dst]
        elif ins.mnemonic in ('shl', 'sal') and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_IMM:
            dst = reg_canon.get(ins.reg_name(ops[0].reg))
            if dst in scale:
                scale[dst] <<= ops[1].imm
                if scale[dst] >= 64 and stride is None:
                    stride = scale[dst]
        elif ins.mnemonic == 'add' and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_REG:
            dst = reg_canon.get(ins.reg_name(ops[0].reg))
            src = reg_canon.get(ins.reg_name(ops[1].reg))
            if dst in scale and src in scale:
                scale[dst] += scale[src]
        elif ins.mnemonic == 'sub' and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_REG:
            dst = reg_canon.get(ins.reg_name(ops[0].reg))
            src = reg_canon.get(ins.reg_name(ops[1].reg))
            if dst in scale and src in scale:
                scale[dst] -= scale[src]
        elif ins.mnemonic == 'mov' and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_MEM:
            if ops[1].mem.base != X86_REG_RIP and ops[1].mem.disp > 0:
                if ops[0].size == 4:
                    offsets.setdefault('type', ops[1].mem.disp)
                elif ops[0].size == 8:
                    offsets.setdefault('value', ops[1].mem.disp)
        elif ins.mnemonic == 'cmp' and len(ops) == 2 and ops[0].type == X86_OP_MEM and ops[0].size == 1 and ops[0].mem.disp > 0:
            offsets.setdefault('initialized', ops[0].mem.disp)
        elif ins.mnemonic == 'movzx' and len(ops) == 2 and ops[1].type == X86_OP_MEM and ops[1].size == 1 and ops[1].mem.disp > 0:
            offsets.setdefault('initialized', ops[1].mem.disp)
    supported_layouts = (
        (136, {'type': 48, 'value': 88, 'initialized': 104}),  # glibc 2.39 & 2.43 x86-64
        (128, {'type': 48, 'value': 88, 'initialized': 104}),
        (120, {'type': 40, 'value': 80, 'initialized': 96}),   # glibc 2.40-2.42 x86-64
    )
    return table, stride, offsets, supported_layouts


def extract(elf):
    symbol = next((s for s in elf.symbols if s['name'] == '__tunable_get_val' and s['shndx']), None)
    if symbol is None:
        raise ValueError('loader does not export __tunable_get_val')
    if getattr(elf, 'machine', 183) == 62:
        table, stride, offsets, supported_layouts = _extract_layout_x86_64(elf, symbol)
    else:
        table, stride, offsets, supported_layouts = _extract_layout_arm64(elf, symbol)
    if table is None or (stride, offsets) not in supported_layouts:
        raise ValueError('unsupported glibc tunable table layout')
    entries = []
    for index in range(256):
        record = elf.read(table+index*stride, stride)
        name = record[:offsets['type']].split(b'\0', 1)[0]
        if not name.startswith(b'glibc.'):
            break
        kind = struct.unpack_from('<I', record, offsets['type'])[0]
        value, length = struct.unpack_from('<QQ', record, offsets['value'])
        if kind not in (0, 1, 2, 3) or record[offsets['initialized']]:
            raise ValueError('unsupported initialized glibc tunable')
        if kind == 3 and (value or length):
            raise ValueError('nonempty string tunable defaults need pointer relocation')
        entries.append({'name': name.decode('ascii'), 'type': kind, 'value': value})
    if not entries:
        raise ValueError('loader has no tunable defaults')
    return entries


def native_code(entries):
    rows = ',\n'.join(f'    {{{item["type"]}, UINT64_C({item["value"]})}}' for item in entries)
    return '''static const struct {unsigned type; uint64_t value;} aot_tunables[] = {
'''+rows+'''
};
void aot_import___tunable_get_val(int id, void *value, void *callback) {
    (void)callback; /* Defaults are not initialized by an environment override. */
    if (id<0 || (size_t)id>=sizeof(aot_tunables)/sizeof(aot_tunables[0]) || !value)
        __builtin_trap();
    if (aot_tunables[id].type==0) *(uint32_t *)value=(uint32_t)aot_tunables[id].value;
    else if (aot_tunables[id].type==3) {
        ((uintptr_t *)value)[0]=0; ((uintptr_t *)value)[1]=0;
    } else *(uint64_t *)value=aot_tunables[id].value;
}
'''
