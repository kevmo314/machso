"""Conservatively evaluate supported glibc IFUNC resolvers at compilation time."""
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
from capstone.arm64 import (ARM64_OP_REG, ARM64_OP_IMM, ARM64_OP_MEM,
                            ARM64_SFT_LSL, ARM64_SFT_LSR, ARM64_SFT_ASR, ARM64_SFT_ROR)


class Resolver:
    RTLD_RO = 0x10000000

    def __init__(self, elf):
        self.elf = elf
        self.cs = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
        self.cs.detail = True
        self.relocations = {r[0]: r for r in elf.relocs}

    def memory(self, address, size):
        if self.RTLD_RO <= address < self.RTLD_RO+0x10000:
            # Baseline arm64: no Linux CPU extension dispatch, 64-byte cache lines.
            return {24: 16384, 120: 64}.get(address-self.RTLD_RO, 0)
        relocation = self.relocations.get(address)
        if relocation:
            _, kind, index, addend = relocation
            if kind == 1027:
                return addend
            symbol = self.elf.symbols[index]
            if symbol['name'] == '_rtld_global_ro':
                return self.RTLD_RO
            if symbol['shndx']:
                return symbol['value']+addend
            raise ValueError(f'IFUNC reads unsupported import {symbol["name"]}')
        return int.from_bytes(self.elf.read(address, size), 'little')

    def resolve(self, address):
        registers = {f'x{i}': 0 for i in range(31)}
        registers['sp'] = 0x20000000
        negative, zero, carry, overflow = False, False, False, False

        def is_32bit(op):
            return op.type == ARM64_OP_REG and self.cs.reg_name(op.reg).startswith('w')

        def get(reg):
            name = self.cs.reg_name(reg)
            name = {'fp': 'x29', 'lr': 'x30'}.get(name, name)
            if name in ('xzr', 'wzr'):
                return 0
            if name.startswith('w'):
                return registers['x'+name[1:]] & 0xffffffff
            return registers[name]

        def put(reg, value):
            name = self.cs.reg_name(reg)
            name = {'fp': 'x29', 'lr': 'x30'}.get(name, name)
            if name in ('xzr', 'wzr'):
                return
            mask = 0xffffffff if name.startswith('w') else 0xffffffffffffffff
            registers['x'+name[1:] if name.startswith('w') else name] = value & mask

        def value(op, width=64):
            mask = (1 << width) - 1
            if op.type == ARM64_OP_REG:
                result = get(op.reg)
            elif op.type == ARM64_OP_IMM:
                result = op.imm & mask
            else:
                raise ValueError('unsupported resolver operand')
            if op.ext:
                raise ValueError(f'unsupported IFUNC operand extension {op.ext}')
            shift = op.shift.value
            if shift:
                stype = op.shift.type
                if stype == ARM64_SFT_LSL:
                    result = (result << shift) & mask
                elif stype == ARM64_SFT_LSR:
                    result = (result & mask) >> shift
                elif stype == ARM64_SFT_ASR:
                    sign = 1 << (width - 1)
                    signed = (result & mask) - (1 << width if result & sign else 0)
                    result = (signed >> shift) & mask
                elif stype == ARM64_SFT_ROR:
                    s = shift % width
                    result = ((result >> s) | (result << (width - s))) & mask
                else:
                    raise ValueError(f'unsupported IFUNC shift type {stype}')
            return result

        def set_sub_flags(a, b, width):
            nonlocal negative, zero, carry, overflow
            mask = (1 << width) - 1
            sign = 1 << (width - 1)
            a &= mask
            b &= mask
            res = (a - b) & mask
            negative = bool(res & sign)
            zero = res == 0
            carry = a >= b
            overflow = bool(((a ^ b) & (a ^ res)) & sign)

        def set_add_flags(a, b, width):
            nonlocal negative, zero, carry, overflow
            mask = (1 << width) - 1
            sign = 1 << (width - 1)
            a &= mask
            b &= mask
            total = a + b
            res = total & mask
            negative = bool(res & sign)
            zero = res == 0
            carry = total > mask
            overflow = bool((~(a ^ b) & (a ^ res)) & sign)

        def set_logic_flags(res, width):
            nonlocal negative, zero, carry, overflow
            mask = (1 << width) - 1
            sign = 1 << (width - 1)
            res &= mask
            negative = bool(res & sign)
            zero = res == 0
            carry = False
            overflow = False

        def condition(name):
            table = {
                'eq': zero, 'ne': not zero,
                'cs': carry, 'hs': carry, 'cc': not carry, 'lo': not carry,
                'mi': negative, 'pl': not negative,
                'vs': overflow, 'vc': not overflow,
                'hi': carry and not zero, 'ls': (not carry) or zero,
                'ge': negative == overflow, 'lt': negative != overflow,
                'gt': (not zero) and (negative == overflow),
                'le': zero or (negative != overflow),
                'al': True, 'nv': True,
            }
            if name not in table:
                raise ValueError(f'unsupported IFUNC condition {name}')
            return table[name]

        pc = address
        for _ in range(500):
            ins = next(self.cs.disasm(self.elf.read(pc, 4), pc))
            ops, mnemonic = ins.operands, ins.mnemonic
            next_pc = pc+4
            if mnemonic in ('adrp', 'adr'):
                put(ops[0].reg, ops[1].imm)
            elif mnemonic in ('ldr', 'ldrb', 'ldrh', 'ldrsw'):
                if ins.writeback:
                    raise ValueError(f'unsupported IFUNC writeback load at {pc:#x}: {mnemonic} {ins.op_str}')
                mem = ops[1].mem
                if ops[1].type != ARM64_OP_MEM or mem.index:
                    raise ValueError('unsupported IFUNC indexed load')
                size = {'ldrb': 1, 'ldrh': 2, 'ldrsw': 4}.get(mnemonic, 4 if is_32bit(ops[0]) else 8)
                loaded = self.memory(get(mem.base)+mem.disp, size)
                if mnemonic == 'ldrsw' and loaded & 0x80000000:
                    loaded |= 0xffffffff00000000
                put(ops[0].reg, loaded)
            elif mnemonic in ('mov', 'movz'):
                width = 32 if is_32bit(ops[0]) else 64
                put(ops[0].reg, value(ops[1], width))
            elif mnemonic == 'movk':
                width = 32 if is_32bit(ops[0]) else 64
                shift = ops[1].shift.value if ops[1].shift.value else 0
                cur = get(ops[0].reg)
                cur = (cur & ~(0xffff << shift)) | ((ops[1].imm & 0xffff) << shift)
                put(ops[0].reg, cur)
            elif mnemonic in ('movn', 'mvn'):
                width = 32 if is_32bit(ops[0]) else 64
                put(ops[0].reg, ~value(ops[1], width))
            elif mnemonic in ('add', 'adds', 'sub', 'subs', 'and', 'ands', 'orr', 'eor', 'bic', 'lsr', 'lsl', 'asr'):
                width = 32 if is_32bit(ops[0]) else 64
                mask = (1 << width) - 1
                a, b = value(ops[1], width), value(ops[2], width)
                if mnemonic in ('add', 'adds'):
                    result = a + b
                    if mnemonic == 'adds':
                        set_add_flags(a, b, width)
                elif mnemonic in ('sub', 'subs'):
                    result = a - b
                    if mnemonic == 'subs':
                        set_sub_flags(a, b, width)
                elif mnemonic in ('and', 'ands'):
                    result = a & b
                    if mnemonic == 'ands':
                        set_logic_flags(result, width)
                elif mnemonic == 'orr':
                    result = a | b
                elif mnemonic == 'eor':
                    result = a ^ b
                elif mnemonic == 'bic':
                    result = a & (~b & mask)
                elif mnemonic == 'lsr':
                    result = (a & mask) >> (b & (width - 1))
                elif mnemonic == 'lsl':
                    result = (a << (b & (width - 1))) & mask
                else:
                    sign = 1 << (width - 1)
                    signed = (a & mask) - (1 << width if a & sign else 0)
                    result = (signed >> (b & (width - 1))) & mask
                put(ops[0].reg, result)
            elif mnemonic in ('ubfx', 'sbfx'):
                width = 32 if is_32bit(ops[0]) else 64
                src = value(ops[1], width)
                lsb, bits = ops[2].imm, ops[3].imm
                extracted = (src >> lsb) & ((1 << bits) - 1)
                if mnemonic == 'sbfx' and (extracted & (1 << (bits - 1))):
                    extracted |= ~((1 << bits) - 1)
                put(ops[0].reg, extracted)
            elif mnemonic in ('cmp', 'tst'):
                width = 32 if is_32bit(ops[0]) else 64
                a, b = value(ops[0], width), value(ops[1], width)
                if mnemonic == 'cmp':
                    set_sub_flags(a, b, width)
                else:
                    set_logic_flags(a & b, width)
            elif mnemonic == 'ccmp':
                width = 32 if is_32bit(ops[0]) else 64
                cond_name = ins.op_str.rsplit(', ', 1)[1]
                if condition(cond_name):
                    set_sub_flags(value(ops[0], width), value(ops[1], width), width)
                else:
                    nzcv = ops[2].imm
                    negative = bool(nzcv & 8)
                    zero = bool(nzcv & 4)
                    carry = bool(nzcv & 2)
                    overflow = bool(nzcv & 1)
            elif mnemonic == 'cset':
                cond_name = ins.op_str.rsplit(', ', 1)[1]
                put(ops[0].reg, 1 if condition(cond_name) else 0)
            elif mnemonic in ('csel', 'csinc', 'csinv', 'csneg'):
                width = 32 if is_32bit(ops[0]) else 64
                name = ins.op_str.rsplit(', ', 1)[1]
                if condition(name):
                    put(ops[0].reg, value(ops[1], width))
                else:
                    alt = value(ops[2], width)
                    if mnemonic == 'csinc':
                        alt += 1
                    elif mnemonic == 'csinv':
                        alt = ~alt
                    elif mnemonic == 'csneg':
                        alt = -alt
                    put(ops[0].reg, alt)
            elif mnemonic in ('tbz', 'tbnz'):
                test = bool(value(ops[0]) & (1 << ops[1].imm))
                if test == (mnemonic == 'tbnz'):
                    next_pc = ops[2].imm
            elif mnemonic in ('cbz', 'cbnz'):
                width = 32 if is_32bit(ops[0]) else 64
                if (value(ops[0], width) == 0) == (mnemonic == 'cbz'):
                    next_pc = ops[1].imm
            elif mnemonic.startswith('b.'):
                if condition(mnemonic[2:]): next_pc = ops[0].imm
            elif mnemonic == 'b':
                next_pc = ops[0].imm
            elif mnemonic == 'ret':
                result = registers['x0']
                if not any(p[1] & 1 and p[3] <= result < p[3]+p[5] for p in self.elf.loads):
                    raise ValueError('IFUNC did not return an executable address')
                return result
            elif mnemonic in ('stp', 'ldp', 'nop', 'bti', 'paciasp', 'autiasp', 'hint'):
                # The supported resolver prologues only save/restore x29 and x30.
                if mnemonic in ('stp', 'ldp') and not all(ins.reg_name(o.reg) in ('x29', 'x30', 'fp', 'lr') for o in ops[:2]):
                    raise ValueError('unsupported IFUNC stack operation')
            else:
                raise ValueError(f'unsupported IFUNC instruction at {pc:#x}: {mnemonic} {ins.op_str}')
            pc = next_pc
        raise ValueError('IFUNC instruction budget exceeded')
