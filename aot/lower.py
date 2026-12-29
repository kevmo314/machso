"""Generate a separate native function for each statically identified syscall."""
from pathlib import Path

# These expressions are compiled into each call site target, not a runtime dispatcher.
OPERATIONS = {
    17: 'aot_getcwd(a,b)',
    23: 'aot_result(dup((int)a))',
    24: 'aot_dup3(a,b,c)',
    25: 'aot_fcntl(a,b,c)',
    29: 'aot_ioctl(a,b,c)',
    32: 'aot_flock(a,b)',
    34: 'aot_result(mkdirat(aot_dirfd(a),(const char *)b,(mode_t)c))',
    35: 'aot_unlinkat(a,b,c)',
    36: 'aot_result(symlinkat((const char *)a,aot_dirfd(b),(const char *)c))',
    37: 'aot_linkat(a,b,c,d,e)',
    38: 'aot_renameat2(a,b,c,d,0)',
    43: 'aot_statfs(a,b)',
    44: 'aot_fstatfs(a,b)',
    45: 'aot_result(truncate((const char *)a,b))',
    46: 'aot_result(ftruncate((int)a,b))',
    48: 'aot_faccessat(a,b,c,0)',
    49: 'aot_result(chdir((const char *)a))',
    50: 'aot_result(fchdir((int)a))',
    52: 'aot_result(fchmod((int)a,(mode_t)b))',
    53: 'aot_fchmodat(a,b,c,0)',
    54: 'aot_fchownat(a,b,c,d,e)',
    55: 'aot_result(fchown((int)a,(uid_t)b,(gid_t)c))',
    56: 'aot_openat(a,b,c,d)',
    57: 'aot_result(close((int)a))',
    59: 'aot_pipe2(a,b)',
    61: 'aot_getdents64(a,b,c)',
    62: 'aot_result(lseek((int)a,b,(int)c))',
    63: 'aot_result(read((int)a,(void *)b,(size_t)c))',
    64: 'aot_result(write((int)a,(const void *)b,(size_t)c))',
    65: 'aot_result(readv((int)a,(const struct iovec *)b,(int)c))',
    66: 'aot_result(writev((int)a,(const struct iovec *)b,(int)c))',
    67: 'aot_result(pread((int)a,(void *)b,(size_t)c,d))',
    68: 'aot_result(pwrite((int)a,(const void *)b,(size_t)c,d))',
    69: 'aot_result(preadv((int)a,(const struct iovec *)b,(int)c,d))',
    70: 'aot_result(pwritev((int)a,(const struct iovec *)b,(int)c,d))',
    73: 'aot_ppoll(a,b,c,d,e)',
    78: 'aot_readlinkat(a,b,c,d)',
    79: 'aot_newfstatat(a,b,c,d)',
    80: 'aot_fstat(a,b)',
    81: '(sync(),0)',
    82: 'aot_result(fsync((int)a))',
    83: 'aot_result(fsync((int)a))',
    88: 'aot_utimensat(a,b,c,d)',
    93: '(_exit((int)a),0)',
    94: '(_exit((int)a),0)',
    96: 'aot_set_tid_address(a)',
    98: 'aot_futex(a,b,c,d,e,f)',
    101: 'aot_nanosleep(a,b)',
    113: 'aot_clock_gettime(a,b)',
    114: 'aot_clock_getres(a,b)',
    115: 'aot_clock_nanosleep(a,b,c,d)',
    123: 'aot_sched_getaffinity(a,b,c)',
    124: 'aot_result(sched_yield())',
    129: 'aot_kill(a,b)',
    130: 'aot_tkill(a,b)',
    131: 'aot_tgkill(a,b,c)',
    135: 'aot_rt_sigprocmask(a,b,c,d)',
    140: 'aot_result(setpriority((int)a,(id_t)b,(int)c))',
    141: 'aot_getpriority(a,b)',
    154: 'aot_result(setpgid((pid_t)a,(pid_t)b))',
    155: 'aot_result(getpgid((pid_t)a))',
    156: 'aot_result(getsid((pid_t)a))',
    157: 'aot_result(setsid())',
    160: 'aot_uname(a)',
    165: 'aot_getrusage(a,b)',
    166: '(long)umask((mode_t)a)',
    167: 'aot_prctl(a,b,c,d,e)',
    169: 'aot_gettimeofday(a,b)',
    172: 'getpid()', 173: 'getppid()', 174: 'getuid()', 175: 'geteuid()',
    176: 'getgid()', 177: 'getegid()',
    178: '*(uint32_t *)((unsigned char *)aot_thread_pointer()-AOT_TID_OFFSET)',
    179: 'aot_sysinfo(a)',
    214: 'aot_brk(a)',
    215: 'aot_result(munmap((void *)a,(size_t)b))',
    222: 'aot_mmap(a,b,c,d,e,f)',
    226: '(c & ~7L) ? -22 : aot_result(mprotect((void *)a,(size_t)b,(int)c))',
    233: 'aot_madvise(a,b,c)',
    261: 'aot_prlimit(a,b,c,d)',
    276: 'aot_renameat2(a,b,c,d,e)',
    278: '(c & ~3L) ? -22 : (arc4random_buf((void *)a,(size_t)b),b)',
    291: 'aot_statx(a,b,c,d,e)',
    439: 'aot_faccessat(a,b,c,d)',
    452: 'aot_fchmodat(a,b,c,d)',
}

ARITIES = {
    17:2,23:1,24:3,25:3,29:3,32:2,34:3,35:3,36:3,37:5,38:4,43:2,44:2,45:2,46:2,
    48:3,49:1,50:1,52:2,53:3,54:5,55:3,56:4,57:1,59:2,61:3,62:3,63:3,64:3,65:3,
    66:3,67:4,68:4,69:5,70:5,73:5,78:4,79:4,80:2,81:0,82:1,83:1,88:4,93:1,94:1,
    96:1,98:6,101:2,113:2,114:2,115:4,123:3,124:0,129:2,130:2,131:3,135:4,140:3,
    141:2,154:2,155:1,156:1,157:0,160:1,165:2,166:1,167:5,169:2,172:0,173:0,
    174:0,175:0,176:0,177:0,178:0,179:1,214:1,215:2,222:6,226:3,233:3,261:4,
    276:5,278:3,291:5,439:4,452:4,
}

OPERATIONS_X86_64 = {
    0: 'aot_result(read((int)a,(void *)b,(size_t)c))',
    1: 'aot_result(write((int)a,(const void *)b,(size_t)c))',
    2: 'aot_openat(-100,a,b,c)',
    3: 'aot_result(close((int)a))',
    4: 'aot_newfstatat(-100,a,b,0)',
    5: 'aot_fstat(a,b)',
    6: 'aot_newfstatat(-100,a,b,0x100)',
    7: 'aot_poll(a,b,c)',
    8: 'aot_result(lseek((int)a,b,(int)c))',
    9: 'aot_mmap(a,b,c,d,e,f)',
    10: '(c & ~7L) ? -22 : aot_result(mprotect((void *)a,(size_t)b,(int)c))',
    11: 'aot_result(munmap((void *)a,(size_t)b))',
    12: 'aot_brk(a)',
    14: 'aot_rt_sigprocmask(a,b,c,d)',
    16: 'aot_ioctl(a,b,c)',
    17: 'aot_result(pread((int)a,(void *)b,(size_t)c,d))',
    18: 'aot_result(pwrite((int)a,(const void *)b,(size_t)c,d))',
    19: 'aot_result(readv((int)a,(const struct iovec *)b,(int)c))',
    20: 'aot_result(writev((int)a,(const struct iovec *)b,(int)c))',
    21: 'aot_faccessat(-100,a,b,0)',
    22: 'aot_pipe2(a,0)',
    24: 'aot_result(sched_yield())',
    28: 'aot_madvise(a,b,c)',
    32: 'aot_result(dup((int)a))',
    33: 'aot_result(dup2((int)a,(int)b))',
    35: 'aot_nanosleep(a,b)',
    39: 'getpid()',
    60: '(_exit((int)a),0)',
    62: 'aot_kill(a,b)',
    63: 'aot_uname(a)',
    72: 'aot_fcntl(a,b,c)',
    73: 'aot_flock(a,b)',
    74: 'aot_result(fsync((int)a))',
    75: 'aot_result(fsync((int)a))',
    76: 'aot_result(truncate((const char *)a,b))',
    77: 'aot_result(ftruncate((int)a,b))',
    79: 'aot_getcwd(a,b)',
    80: 'aot_result(chdir((const char *)a))',
    81: 'aot_result(fchdir((int)a))',
    82: 'aot_renameat2(-100,a,-100,b,0)',
    83: 'aot_result(mkdirat(AT_FDCWD,(const char *)a,(mode_t)b))',
    84: 'aot_unlinkat(-100,a,0x200)',
    86: 'aot_linkat(-100,a,-100,b,0)',
    87: 'aot_unlinkat(-100,a,0)',
    88: 'aot_result(symlinkat((const char *)a,AT_FDCWD,(const char *)b))',
    89: 'aot_readlinkat(-100,a,b,c)',
    90: 'aot_fchmodat(-100,a,b,0)',
    91: 'aot_result(fchmod((int)a,(mode_t)b))',
    92: 'aot_fchownat(-100,a,b,c,0)',
    93: 'aot_result(fchown((int)a,(uid_t)b,(gid_t)c))',
    94: 'aot_fchownat(-100,a,b,c,0x100)',
    95: '(long)umask((mode_t)a)',
    96: 'aot_gettimeofday(a,b)',
    97: 'aot_prlimit(0,a,0,b)',
    98: 'aot_getrusage(a,b)',
    99: 'aot_sysinfo(a)',
    102: 'getuid()', 104: 'getgid()', 107: 'geteuid()', 108: 'getegid()',
    109: 'aot_result(setpgid((pid_t)a,(pid_t)b))',
    110: 'getppid()',
    111: '(long)getpgrp()',
    112: 'aot_result(setsid())',
    121: 'aot_result(getpgid((pid_t)a))',
    124: 'aot_result(getsid((pid_t)a))',
    137: 'aot_statfs(a,b)',
    138: 'aot_fstatfs(a,b)',
    140: 'aot_getpriority(a,b)',
    141: 'aot_result(setpriority((int)a,(id_t)b,(int)c))',
    157: 'aot_prctl(a,b,c,d,e)',
    160: 'aot_prlimit(0,a,b,0)',
    162: '(sync(),0)',
    186: 'aot_current_tid()',
    200: 'aot_tkill(a,b)',
    202: 'aot_futex(a,b,c,d,e,f)',
    204: 'aot_sched_getaffinity(a,b,c)',
    217: 'aot_getdents64(a,b,c)',
    218: 'aot_set_tid_address(a)',
    228: 'aot_clock_gettime(a,b)',
    229: 'aot_clock_getres(a,b)',
    230: 'aot_clock_nanosleep(a,b,c,d)',
    231: '(_exit((int)a),0)',
    234: 'aot_tgkill(a,b,c)',
    257: 'aot_openat(a,b,c,d)',
    258: 'aot_result(mkdirat(aot_dirfd(a),(const char *)b,(mode_t)c))',
    260: 'aot_fchownat(a,b,c,d,e)',
    262: 'aot_newfstatat(a,b,c,d)',
    263: 'aot_unlinkat(a,b,c)',
    264: 'aot_renameat2(a,b,c,d,0)',
    265: 'aot_linkat(a,b,c,d,e)',
    266: 'aot_result(symlinkat((const char *)a,aot_dirfd(b),(const char *)c))',
    267: 'aot_readlinkat(a,b,c,d)',
    268: 'aot_fchmodat(a,b,c,0)',
    269: 'aot_faccessat(a,b,c,0)',
    271: 'aot_ppoll(a,b,c,d,e)',
    280: 'aot_utimensat(a,b,c,d)',
    292: 'aot_dup3(a,b,c)',
    293: 'aot_pipe2(a,b)',
    295: 'aot_result(preadv((int)a,(const struct iovec *)b,(int)c,d))',
    296: 'aot_result(pwritev((int)a,(const struct iovec *)b,(int)c,d))',
    302: 'aot_prlimit(a,b,c,d)',
    316: 'aot_renameat2(a,b,c,d,e)',
    318: '(c & ~3L) ? -22 : (arc4random_buf((void *)a,(size_t)b),b)',
    332: 'aot_statx(a,b,c,d,e)',
    439: 'aot_faccessat(a,b,c,d)',
    452: 'aot_fchmodat(a,b,c,d)',
}

ARITIES_X86_64 = {
    0:3,1:3,2:3,3:1,4:2,5:2,6:2,7:3,8:3,9:6,10:3,11:2,12:1,14:4,16:3,17:4,18:4,
    19:3,20:3,21:2,22:1,24:0,28:3,32:1,33:2,35:2,39:0,60:1,62:2,63:1,72:3,73:2,
    74:1,75:1,76:2,77:2,79:2,80:1,81:1,82:2,83:2,84:1,86:2,87:1,88:2,89:3,90:2,
    91:2,92:3,93:3,94:3,95:1,96:2,97:2,98:2,99:1,102:0,104:0,107:0,108:0,109:2,
    110:0,111:0,112:0,121:1,124:1,137:2,138:2,140:2,141:3,157:5,160:2,162:0,
    186:0,200:2,202:6,204:3,217:3,218:1,228:2,229:2,230:4,231:1,234:3,257:4,
    258:3,260:5,262:4,263:3,264:4,265:5,266:3,267:4,268:3,269:3,271:5,280:4,
    292:3,293:2,295:5,296:5,302:4,316:5,318:3,332:5,439:4,452:4,
}


PROVIDED_LOADER_IMPORTS = {
    '__stack_chk_guard', '__pointer_chk_guard', '_rtld_global_ro', '_rtld_global',
    '_dl_argv', '__libc_enable_secure', '__libc_stack_end',
    '__rseq_offset', '__rseq_size', '__rseq_flags',
    '__tls_get_addr', '__tunable_get_val', '__tunable_is_initialized',
    '_dl_audit_preinit', '_dl_find_dso_for_object', '_dl_catch_exception',
    '_dl_signal_error', '_dl_signal_exception', '_dl_audit_symbind_alt',
    '_dl_deallocate_tls', '_dl_allocate_tls', '_dl_allocate_tls_init',
    '_dl_rtld_di_serinfo', '__nptl_change_stack_perm', '_dl_fatal_printf',
}


X86_64_XSAVE_INIT_C = '''uint32_t aot_xsave_mask_lo;
static void aot_init_xsave(void) {
    uint32_t eax, ebx, ecx, edx;
    __asm__ volatile("cpuid" : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx) : "a"(1), "c"(0));
    if (!(ecx & (1u << 27))) return; /* OSXSAVE not enabled */
    uint32_t xcr0_lo, xcr0_hi;
    __asm__ volatile("xgetbv" : "=a"(xcr0_lo), "=d"(xcr0_hi) : "c"(0));
    (void)xcr0_hi;
    if ((xcr0_lo & 0x06u) == 0) return; /* OS has not enabled SSE/AVX XSAVE state */
    /* Query CPU-supported XCR0 bits via leaf 0xD subleaf 0 so lazily-enabled macOS
     * AVX-512 state is also saved when active; xsave64/xrstor64 mask with XCR0. */
    __asm__ volatile("cpuid" : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx) : "a"(0x0du), "c"(0));
    uint32_t want = eax & 0xe6u;
    if (!want) return;
    uint32_t max_bytes = 576;
    for (uint32_t bit = 2; bit <= 7; bit++) {
        if (!(want & (1u << bit))) continue;
        __asm__ volatile("cpuid" : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx) : "a"(0x0du), "c"(bit));
        if (eax == 0 || ebx == 0 || eax > 2688 || ebx > 2688 - eax) {
            if (bit >= 5) want &= ~0xe0u;
            else want &= ~(1u << bit);
            continue;
        }
        if (ebx + eax > max_bytes) max_bytes = ebx + eax;
    }
    if (want && max_bytes <= 2688) aot_xsave_mask_lo = want;
}
'''


def extract_tls_static_offsets(elf):
    """Derive (_dl_tls_static_size, _dl_tls_static_align) offsets in _rtld_global_ro from __libc_early_init."""
    if getattr(elf, 'machine', 183) != 62:
        return None
    sym = next((s for s in elf.symbols if s['name'] == '__libc_early_init' and s['shndx'] and not s['version_hidden']), None)
    if sym is None:
        return None
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    from capstone.x86 import X86_OP_MEM, X86_OP_REG, X86_REG_RIP
    cs = Cs(CS_ARCH_X86, CS_MODE_64)
    cs.detail = True
    insns = list(cs.disasm(elf.read(sym['value'], min(sym['size'] or 256, 256)), sym['value']))
    loads = {}
    for ins in insns:
        ops = ins.operands
        if (ins.mnemonic == 'mov' and len(ops) == 2 and ops[0].type == X86_OP_REG and ops[0].size == 8 and
                ops[1].type == X86_OP_MEM and ops[1].mem.base != 0 and ops[1].mem.base != X86_REG_RIP and
                ops[1].mem.index == 0 and 0x100 <= ops[1].mem.disp <= 0x1000):
            loads[ops[0].reg] = (ops[1].mem.base, ops[1].mem.disp)
        elif ins.mnemonic == 'div' and len(ops) == 1 and ops[0].type == X86_OP_REG and ops[0].reg in loads:
            base, align_off = loads[ops[0].reg]
            size_off = next((d for r, (b, d) in loads.items() if b == base and d == align_off - 8), None)
            if size_off is not None:
                return (size_off, align_off)
    raise ValueError('unsupported x86-64 glibc __libc_early_init TLS static layout')


def extract_rseq_offset(elf):
    """Return TP-relative rseq area offset on x86-64 (0xf00 for __rseq_offset imports, else from sched_getcpu)."""
    if getattr(elf, 'machine', 183) != 62:
        return 0xf00
    if any(s['name'] == '__rseq_offset' and not s['shndx'] for s in elf.symbols):
        return 0xf00
    sym = next((s for s in elf.symbols if s['name'] == 'sched_getcpu' and s['shndx'] and not s['version_hidden']), None)
    if sym:
        from capstone import Cs, CS_ARCH_X86, CS_MODE_64
        from capstone.x86 import X86_OP_MEM, X86_OP_REG, X86_REG_FS
        cs = Cs(CS_ARCH_X86, CS_MODE_64)
        cs.detail = True
        for ins in cs.disasm(elf.read(sym['value'], min(sym['size'] or 64, 64)), sym['value']):
            if (ins.mnemonic == 'mov' and len(ins.operands) == 2 and
                    ins.operands[0].type == X86_OP_REG and ins.operands[0].size == 4 and
                    ins.operands[1].type == X86_OP_MEM and ins.operands[1].mem.segment == X86_REG_FS and
                    ins.operands[1].mem.base == 0 and ins.operands[1].mem.index == 0 and
                    0x40 <= ins.operands[1].mem.disp <= 0xffc):
                return ins.operands[1].mem.disp - 4
    return 0xf00


def extract_tid_offset(elf):
    """Derive TP-relative &pthread.tid offset directly from glibc's pthread_self and pthread_mutex_lock."""
    def find_sym(name):
        return next((s for s in elf.symbols if s['name'] == name and s['shndx'] and not s['version_hidden']), None)

    self_sym = find_sym('pthread_self')
    lock_sym = find_sym('pthread_mutex_lock')
    if not self_sym or not lock_sym:
        raise ValueError('glibc bootstrap requires pthread_self and pthread_mutex_lock to derive tid offset')

    if getattr(elf, 'machine', 183) == 62:
        from capstone import Cs, CS_ARCH_X86, CS_MODE_64
        from capstone.x86 import X86_OP_MEM, X86_OP_REG, X86_REG_FS
        cs = Cs(CS_ARCH_X86, CS_MODE_64)
        cs.detail = True
        self_ok = any(
            ins.mnemonic == 'mov' and len(ins.operands) == 2 and
            ins.operands[1].type == X86_OP_MEM and ins.operands[1].mem.segment == X86_REG_FS and
            ins.operands[1].mem.base == 0 and ins.operands[1].mem.index == 0 and ins.operands[1].mem.disp == 0x10
            for ins in cs.disasm(elf.read(self_sym['value'], min(self_sym['size'] or 32, 32)), self_sym['value'])
        )
        tid_offset = None
        for ins in cs.disasm(elf.read(lock_sym['value'], min(lock_sym['size'] or 128, 128)), lock_sym['value']):
            if (ins.mnemonic == 'mov' and len(ins.operands) == 2 and
                    ins.operands[0].type == X86_OP_REG and ins.operands[0].size == 4 and
                    ins.operands[1].type == X86_OP_MEM and ins.operands[1].mem.segment == X86_REG_FS and
                    ins.operands[1].mem.base == 0 and ins.operands[1].mem.index == 0 and
                    0x38 <= ins.operands[1].mem.disp and ins.operands[1].mem.disp + 4 <= 0xf00):
                tid_offset = ins.operands[1].mem.disp
                break
        if not self_ok or tid_offset is None:
            raise ValueError(f'unsupported x86-64 glibc pthread descriptor layout (self_ok={self_ok}, tid_offset={tid_offset})')
        return tid_offset

    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
    from capstone.arm64 import ARM64_OP_IMM, ARM64_OP_MEM
    cs = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    cs.detail = True
    desc_size = None
    tp_reg = None
    for ins in cs.disasm(elf.read(self_sym['value'], min(self_sym['size'] or 64, 64)), self_sym['value']):
        if ins.mnemonic == 'mrs' and 'tpidr_el0' in ins.op_str:
            tp_reg = ins.operands[0].reg
        elif tp_reg is not None and ins.mnemonic == 'sub' and len(ins.operands) == 3 and ins.operands[1].reg == tp_reg and ins.operands[2].type == ARM64_OP_IMM:
            desc_size = ins.operands[2].imm
            break
    tid_member = None
    lock_tp_reg = None
    desc_reg = None
    for ins in cs.disasm(elf.read(lock_sym['value'], min(lock_sym['size'] or 128, 128)), lock_sym['value']):
        if ins.mnemonic == 'mrs' and 'tpidr_el0' in ins.op_str:
            lock_tp_reg = ins.operands[0].reg
        elif lock_tp_reg is not None and ins.mnemonic == 'sub' and len(ins.operands) == 3 and ins.operands[1].reg == lock_tp_reg and ins.operands[2].type == ARM64_OP_IMM and ins.operands[2].imm == desc_size:
            desc_reg = ins.operands[0].reg
        elif desc_reg is not None and ins.mnemonic == 'ldr' and ins.operands[1].type == ARM64_OP_MEM and ins.operands[1].mem.base == desc_reg and cs.reg_name(ins.operands[0].reg).startswith('w'):
            tid_member = ins.operands[1].mem.disp
            break
    if desc_size is None or tid_member is None or not (0 < tid_member < desc_size <= 0x1000):
        raise ValueError(f'unsupported glibc pthread descriptor layout (desc_size={desc_size}, tid_member={tid_member})')
    return desc_size - tid_member


def emit_native(directory, manifest, tunables=None, core_initializers=None, tid_offset=0x670,
                architecture='arm64', tls_tp_offset=0x1000, include_glibc=True, rseq_offset=0xf00,
                tls_static_offsets=None):
    ops = OPERATIONS_X86_64 if architecture == 'x86_64' else OPERATIONS
    arities = ARITIES_X86_64 if architecture == 'x86_64' else ARITIES
    template = Path(__file__).with_name('native.c').read_text()
    defines = [
        f'#define AOT_TID_OFFSET {hex(tid_offset)}',
        f'#define AOT_TLS_TP_OFFSET {hex(tls_tp_offset)}',
        f'#define AOT_RSEQ_OFFSET {hex(rseq_offset)}',
    ]
    if tls_static_offsets is not None:
        defines.append(f'#define AOT_TLS_STATIC_SIZE_OFFSET {hex(tls_static_offsets[0])}')
        defines.append(f'#define AOT_TLS_STATIC_ALIGN_OFFSET {hex(tls_static_offsets[1])}')
    if not include_glibc:
        defines.append('#define AOT_STANDALONE_RUNTIME 1')
    template = '\n'.join(defines) + '\n' + template
    template = template.replace('/* AOT_XSAVE_CODE */', X86_64_XSAVE_INIT_C)
    template = template.replace('/* AOT_FUTEX_CODE */', Path(__file__).with_name('native_futex.c').read_text())
    init_count = len(manifest.get('initializers', ())) if core_initializers is None else core_initializers
    init_decls = '\n'.join(f'extern void aot_original_init_{i}(int, char **, char **);' for i in range(init_count))
    init_calls = '\n'.join(f'    aot_original_init_{i}(argc, argv, env);' for i in range(init_count))
    template = template.replace('/* AOT_CORE_INIT_DECLS */', init_decls)
    template = template.replace('/* AOT_CORE_INIT_CALLS */', init_calls)
    if tunables is None:
        tunable_code = 'void aot_import___tunable_get_val(int id,void *value,void *callback) {(void)id;(void)value;(void)callback;__builtin_trap();}'
    else:
        from aot.tunables import native_code
        tunable_code = native_code(tunables)
        manifest['loader_tunables'] = tunables
    template = template.replace('/* AOT_TUNABLE_CODE */', tunable_code)
    pieces = [template]
    for number in sorted(set(manifest['numbers']) | ops.keys()):
        expression = ops.get(number, '-38')
        pieces.append(f'long aot_nr_{number}(long a,long b,long c,long d,long e,long f) {{\n'
                      '    (void)a;(void)b;(void)c;(void)d;(void)e;(void)f;\n'
                      f'    return {expression};\n}}\n')
    pieces.append('long aot_dynamic_syscall(long a,long b,long c,long d,long e,long f,long number) {\n'
                  '    switch (number) {\n'+''.join(
                      f'        case {number}: return aot_nr_{number}(a,b,c,d,e,f);\n'
                      for number in sorted(ops))+'        default: return -38;\n    }\n}\n')
    if include_glibc:
        pieces.append('extern int *g___errno_location(void);\n'
                      'PUBLIC long g_syscall(long number,...) {\n    int count;\n    switch (number) {\n'+''.join(
                          f'        case {number}: count={arities[number]}; break;\n'
                          for number in sorted(ops))+
                      '        default: *g___errno_location()=38; return -1;\n    }\n'
                      '    long values[6]={0}; va_list args; va_start(args,number);\n'
                      '    for (int i=0;i<count;i++) values[i]=va_arg(args,long);\n    va_end(args);\n'
                      '    long result=aot_dynamic_syscall(values[0],values[1],values[2],values[3],values[4],values[5],number);\n'
                      '    if (result<0 && result>=-4095) {*g___errno_location()=(int)-result;return -1;}\n'
                      '    return result;\n}\n')
    Path(directory, 'native.c').write_text('\n'.join(pieces))
    manifest['lowered_syscalls'] = sorted(set(manifest['numbers']) & ops.keys())
    manifest['unsupported_syscalls'] = sorted(set(manifest['numbers']) - ops.keys())
    manifest['dynamic_syscall_lowering'] = 'native compiled dispatch; unsupported numbers return ENOSYS'
    manifest['unsupported_loader_imports'] = ['_dl_signal_error','_dl_signal_exception','_dl_audit_symbind_alt',
                                             '_dl_deallocate_tls','_dl_allocate_tls','_dl_allocate_tls_init',
                                             '_dl_rtld_di_serinfo','__nptl_change_stack_perm','_dl_fatal_printf']
    return manifest
