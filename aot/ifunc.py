"""Conservatively evaluate supported glibc IFUNC resolvers at compilation time."""
from capstone import Cs, CS_ARCH_ARM64, CS_ARCH_X86, CS_MODE_LITTLE_ENDIAN, CS_MODE_64
from capstone.arm64 import (ARM64_OP_REG, ARM64_OP_IMM, ARM64_OP_MEM,
                            ARM64_SFT_LSL, ARM64_SFT_LSR, ARM64_SFT_ASR, ARM64_SFT_ROR)
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM, X86_REG_RIP


class Resolver:
    RTLD_RO = 0x10000000

    def __init__(self, elf):
        self.elf = elf
        self.machine = getattr(elf, 'machine', 183)
        if self.machine == 62:
            self.cs = Cs(CS_ARCH_X86, CS_MODE_64)
        else:
            self.cs = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
        self.cs.detail = True
        self.relocations = {r[0]: r for r in elf.relocs}

    def memory(self, address, size):
        if self.RTLD_RO <= address < self.RTLD_RO+0x10000:
            # Baseline CPU features: no optional ISA dispatch, 64-byte cache lines.
            return {24: 16384 if self.machine == 183 else 4096, 120: 64}.get(address-self.RTLD_RO, 0)
        relocation = self.relocations.get(address)
        if relocation:
            _, kind, index, addend = relocation
            if kind in (1027, 8):
                return addend
            symbol = self.elf.symbols[index]
            if symbol['name'] == '_rtld_global_ro':
                return self.RTLD_RO
            if symbol['shndx']:
                return symbol['value']+addend
            raise ValueError(f'IFUNC reads unsupported import {symbol["name"]}')
        for p in self.elf.loads:
            if p[3] <= address and address + size <= p[3] + p[5]:
                return int.from_bytes(self.elf.read(address, size), 'little')
            if p[3] + p[5] <= address and address + size <= p[3] + p[6]:
                return 0
        return int.from_bytes(self.elf.read(address, size), 'little')

    def resolve(self, address):
        if self.machine == 62:
            return self._resolve_x86_64(address)
        return self._resolve_arm64(address)

    def _resolve_x86_64(self, address):
        canon = {
            'al': ('rax', 8), 'ax': ('rax', 16), 'eax': ('rax', 32), 'rax': ('rax', 64),
            'bl': ('rbx', 8), 'bx': ('rbx', 16), 'ebx': ('rbx', 32), 'rbx': ('rbx', 64),
            'cl': ('rcx', 8), 'cx': ('rcx', 16), 'ecx': ('rcx', 32), 'rcx': ('rcx', 64),
            'dl': ('rdx', 8), 'dx': ('rdx', 16), 'edx': ('rdx', 32), 'rdx': ('rdx', 64),
            'sil': ('rsi', 8), 'si': ('rsi', 16), 'esi': ('rsi', 32), 'rsi': ('rsi', 64),
            'dil': ('rdi', 8), 'di': ('rdi', 16), 'edi': ('rdi', 32), 'rdi': ('rdi', 64),
            'bpl': ('rbp', 8), 'bp': ('rbp', 16), 'ebp': ('rbp', 32), 'rbp': ('rbp', 64),
            'spl': ('rsp', 8), 'sp': ('rsp', 16), 'esp': ('rsp', 32), 'rsp': ('rsp', 64),
            'r8b': ('r8', 8), 'r8w': ('r8', 16), 'r8d': ('r8', 32), 'r8': ('r8', 64),
            'r9b': ('r9', 8), 'r9w': ('r9', 16), 'r9d': ('r9', 32), 'r9': ('r9', 64),
            'r10b': ('r10', 8), 'r10w': ('r10', 16), 'r10d': ('r10', 32), 'r10': ('r10', 64),
            'r11b': ('r11', 8), 'r11w': ('r11', 16), 'r11d': ('r11', 32), 'r11': ('r11', 64),
            'r12b': ('r12', 8), 'r12w': ('r12', 16), 'r12d': ('r12', 32), 'r12': ('r12', 64),
            'r13b': ('r13', 8), 'r13w': ('r13', 16), 'r13d': ('r13', 32), 'r13': ('r13', 64),
            'r14b': ('r14', 8), 'r14w': ('r14', 16), 'r14d': ('r14', 32), 'r14': ('r14', 64),
            'r15b': ('r15', 8), 'r15w': ('r15', 16), 'r15d': ('r15', 32), 'r15': ('r15', 64),
        }
        regs = {name: 0 for name in ('rax', 'rbx', 'rcx', 'rdx', 'rsi', 'rdi', 'rbp', 'rsp',
                                     'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15')}
        regs['rsp'] = 0x20000000
        stack = {}
        zf = cf = sf = of = False

        def reg_info(reg_id):
            name = self.cs.reg_name(reg_id)
            if name not in canon:
                raise ValueError(f'unsupported x86-64 IFUNC register {name}')
            return canon[name]

        def get_reg(reg_id):
            base, bits = reg_info(reg_id)
            return regs[base] & ((1 << bits) - 1)

        def put_reg(reg_id, val):
            base, bits = reg_info(reg_id)
            mask = (1 << bits) - 1
            if bits == 64 or bits == 32:
                regs[base] = val & mask
            else:
                regs[base] = (regs[base] & ~mask) | (val & mask)

        def mem_addr(op, next_pc):
            m = op.mem
            addr = 0
            if m.base == X86_REG_RIP:
                addr += next_pc
            elif m.base:
                addr += get_reg(m.base)
            if m.index:
                addr += get_reg(m.index) * m.scale
            return (addr + m.disp) & 0xffffffffffffffff

        def read_op(op, next_pc):
            if op.type == X86_OP_REG:
                return get_reg(op.reg), reg_info(op.reg)[1]
            if op.type == X86_OP_IMM:
                return op.imm & 0xffffffffffffffff, op.size * 8
            if op.type == X86_OP_MEM:
                addr = mem_addr(op, next_pc)
                return self.memory(addr, op.size), op.size * 8
            raise ValueError('unsupported x86-64 IFUNC operand')

        def set_logic(res, bits):
            nonlocal zf, cf, sf, of
            mask = (1 << bits) - 1
            res &= mask
            zf = res == 0
            sf = bool(res & (1 << (bits - 1)))
            cf = False
            of = False

        def set_sub(a, b, bits):
            nonlocal zf, cf, sf, of
            mask = (1 << bits) - 1
            sign = 1 << (bits - 1)
            a &= mask
            b &= mask
            res = (a - b) & mask
            zf = res == 0
            sf = bool(res & sign)
            cf = a < b
            of = bool(((a ^ b) & (a ^ res)) & sign)

        def cond(cc):
            table = {
                'e': zf, 'z': zf, 'ne': not zf, 'nz': not zf,
                'b': cf, 'c': cf, 'nae': cf, 'ae': not cf, 'nb': not cf, 'nc': not cf,
                'be': cf or zf, 'na': cf or zf, 'a': not cf and not zf, 'nbe': not cf and not zf,
                's': sf, 'ns': not sf, 'o': of, 'no': not of,
                'l': sf != of, 'nge': sf != of, 'ge': sf == of, 'nl': sf == of,
                'le': zf or (sf != of), 'ng': zf or (sf != of), 'g': not zf and (sf == of), 'nle': not zf and (sf == of),
            }
            if cc not in table:
                raise ValueError(f'unsupported x86-64 IFUNC condition {cc}')
            return table[cc]

        pc = address
        for _ in range(500):
            # Read up to 15 bytes (max x86-64 instruction length), clamped to load end.
            chunk = b''
            for p in self.elf.loads:
                if p[3] <= pc < p[3] + p[5]:
                    avail = min(15, p[3] + p[5] - pc)
                    chunk = self.elf.read(pc, avail)
                    break
            ins = next(self.cs.disasm(chunk, pc), None)
            if ins is None:
                raise ValueError(f'failed to decode x86-64 IFUNC instruction at {pc:#x}')
            next_pc = pc + ins.size
            m, ops = ins.mnemonic, ins.operands
            if m in ('endbr64', 'nop'):
                pass
            elif m == 'lea':
                put_reg(ops[0].reg, mem_addr(ops[1], next_pc))
            elif m in ('mov', 'movabs'):
                val, _ = read_op(ops[1], next_pc)
                put_reg(ops[0].reg, val)
            elif m == 'movzx':
                val, _ = read_op(ops[1], next_pc)
                put_reg(ops[0].reg, val)
            elif m in ('movsx', 'movsxd'):
                val, src_bits = read_op(ops[1], next_pc)
                if val & (1 << (src_bits - 1)):
                    val |= ~((1 << src_bits) - 1)
                put_reg(ops[0].reg, val)
            elif m in ('xor', 'and', 'or'):
                a, bits = read_op(ops[0], next_pc)
                b, _ = read_op(ops[1], next_pc)
                res = {'xor': a ^ b, 'and': a & b, 'or': a | b}[m]
                put_reg(ops[0].reg, res)
                set_logic(res, bits)
            elif m in ('add', 'sub'):
                a, bits = read_op(ops[0], next_pc)
                b, _ = read_op(ops[1], next_pc)
                mask = (1 << bits) - 1
                a &= mask
                b &= mask
                if m == 'add':
                    res = a + b
                    put_reg(ops[0].reg, res)
                    sign = 1 << (bits - 1)
                    zf = (res & mask) == 0
                    sf = bool(res & sign)
                    cf = res > mask
                    of = bool((~(a ^ b) & (a ^ res)) & sign)
                else:
                    set_sub(a, b, bits)
                    put_reg(ops[0].reg, a - b)
            elif m in ('shr', 'shl'):
                a, bits = read_op(ops[0], next_pc)
                cnt, _ = read_op(ops[1], next_pc)
                mask = (1 << bits) - 1
                sign = 1 << (bits - 1)
                a &= mask
                cnt &= 63 if bits == 64 else 31
                if cnt:
                    if m == 'shr':
                        cf = bool((a >> (cnt - 1)) & 1)
                        res = a >> cnt
                        if cnt == 1:
                            of = bool(a & sign)
                    else:
                        cf = bool((a >> (bits - cnt)) & 1)
                        res = (a << cnt) & mask
                        if cnt == 1:
                            of = bool(res & sign) != cf
                    zf = (res & mask) == 0
                    sf = bool(res & sign)
                    put_reg(ops[0].reg, res)
            elif m == 'test':
                a, bits = read_op(ops[0], next_pc)
                b, _ = read_op(ops[1], next_pc)
                set_logic(a & b, bits)
            elif m == 'cmp':
                a, bits = read_op(ops[0], next_pc)
                b, _ = read_op(ops[1], next_pc)
                set_sub(a, b, bits)
            elif m == 'bt':
                a, bits = read_op(ops[0], next_pc)
                b, _ = read_op(ops[1], next_pc)
                cf = bool((a >> (b % bits)) & 1)
            elif m.startswith('cmov'):
                if cond(m[4:]):
                    val, _ = read_op(ops[1], next_pc)
                    put_reg(ops[0].reg, val)
            elif m.startswith('set'):
                put_reg(ops[0].reg, 1 if cond(m[3:]) else 0)
            elif m == 'push':
                val, _ = read_op(ops[0], next_pc)
                regs['rsp'] -= 8
                stack[regs['rsp']] = val
            elif m == 'pop':
                put_reg(ops[0].reg, stack.get(regs['rsp'], 0))
                regs['rsp'] += 8
            elif m == 'jmp':
                if ops[0].type != X86_OP_IMM:
                    raise ValueError(f'unsupported indirect x86-64 IFUNC jump at {pc:#x}')
                next_pc = ops[0].imm
            elif m.startswith('j'):
                if cond(m[1:]):
                    next_pc = ops[0].imm
            elif m == 'ret':
                result = regs['rax']
                if not any(p[1] & 1 and p[3] <= result < p[3] + p[5] for p in self.elf.loads):
                    raise ValueError('IFUNC did not return an executable address')
                return result
            else:
                raise ValueError(f'unsupported x86-64 IFUNC instruction at {pc:#x}: {m} {ins.op_str}')
            pc = next_pc
        raise ValueError('IFUNC instruction budget exceeded')

    def _resolve_arm64(self, address):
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
