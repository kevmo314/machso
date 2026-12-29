"""Generate a separate native function for each statically identified syscall."""
from pathlib import Path

# These expressions are compiled into each call site target, not a runtime dispatcher.
OPERATIONS = {
    17: 'aot_getcwd(a,b)',
    23: 'aot_result(dup((int)a))',
    24: 'aot_dup3(a,b,c)',
    25: 'aot_fcntl(a,b,c)',
    34: 'aot_result(mkdirat(a==-100 ? AT_FDCWD : (int)a,(const char *)b,(mode_t)c))',
    35: 'aot_unlinkat(a,b,c)',
    38: 'aot_renameat2(a,b,c,d,0)',
    46: 'aot_result(ftruncate((int)a,b))',
    48: 'aot_faccessat(a,b,c,d)',
    49: 'aot_result(chdir((const char *)a))',
    50: 'aot_result(fchdir((int)a))',
    56: 'aot_openat(a,b,c,d)',
    57: 'aot_result(close((int)a))',
    59: 'aot_pipe2(a,b)',
    62: 'aot_result(lseek((int)a,b,(int)c))',
    63: 'aot_result(read((int)a,(void *)b,(size_t)c))',
    64: 'aot_result(write((int)a,(const void *)b,(size_t)c))',
    65: 'aot_result(readv((int)a,(const struct iovec *)b,(int)c))',
    66: 'aot_result(writev((int)a,(const struct iovec *)b,(int)c))',
    67: 'aot_result(pread((int)a,(void *)b,(size_t)c,d))',
    68: 'aot_result(pwrite((int)a,(const void *)b,(size_t)c,d))',
    78: 'aot_result(readlinkat(a==-100 ? AT_FDCWD : (int)a,(const char *)b,(char *)c,(size_t)d))',
    79: 'aot_newfstatat(a,b,c,d)',
    80: 'aot_fstat(a,b)',
    81: '(sync(),0)',
    82: 'aot_result(fsync((int)a))',
    83: 'aot_result(fsync((int)a))',
    93: '(_exit((int)a),0)',
    94: '(_exit((int)a),0)',
    96: '*(uint32_t *)((unsigned char *)aot_thread_pointer()-AOT_TID_OFFSET)',
    98: 'aot_futex(a,b,c,d,e,f)',
    101: 'aot_nanosleep(a,b)',
    113: 'aot_clock_gettime(a,b)',
    114: 'aot_clock_getres(a,b)',
    115: 'aot_clock_nanosleep(a,b,c,d)',
    124: 'aot_result(sched_yield())',
    160: 'aot_uname(a)',
    166: '(long)umask((mode_t)a)',
    169: 'aot_result(gettimeofday((struct timeval *)a,(void *)b))',
    172: 'getpid()', 173: 'getppid()', 174: 'getuid()', 175: 'geteuid()',
    176: 'getgid()', 177: 'getegid()',
    178: '*(uint32_t *)((unsigned char *)aot_thread_pointer()-AOT_TID_OFFSET)',
    214: 'aot_brk(a)',
    215: 'aot_result(munmap((void *)a,(size_t)b))',
    222: 'aot_mmap(a,b,c,d,e,f)',
    226: '(c & ~7L) ? -22 : aot_result(mprotect((void *)a,(size_t)b,(int)c))',
    261: 'aot_prlimit(a,b,c,d)',
    276: 'aot_renameat2(a,b,c,d,e)',
    278: '(c & ~3L) ? -22 : (arc4random_buf((void *)a,(size_t)b),b)',
}

ARITIES = {17:2,23:1,24:3,25:3,34:3,35:3,38:4,46:2,48:4,49:1,50:1,56:4,57:1,59:2,
           62:3,63:3,64:3,65:3,66:3,67:4,68:4,78:4,79:4,80:2,81:0,82:1,83:1,93:1,
           94:1,96:1,98:6,101:2,113:2,114:2,115:4,124:0,160:1,166:1,169:2,172:0,
           173:0,174:0,175:0,176:0,177:0,178:0,214:1,215:2,222:6,226:3,261:4,
           276:5,278:3}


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


def extract_tid_offset(elf):
    """Derive TP - &pthread.tid directly from glibc's pthread_self and pthread_mutex_lock."""
    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
    from capstone.arm64 import ARM64_OP_IMM, ARM64_OP_MEM
    cs = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    cs.detail = True

    def find_sym(name):
        return next((s for s in elf.symbols if s['name'] == name and s['shndx'] and not s['version_hidden']), None)

    self_sym = find_sym('pthread_self')
    lock_sym = find_sym('pthread_mutex_lock')
    if not self_sym or not lock_sym:
        raise ValueError('glibc bootstrap requires pthread_self and pthread_mutex_lock to derive tid offset')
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


def emit_native(directory, manifest, tunables=None, core_initializers=None, tid_offset=0x670):
    template = Path(__file__).with_name('native.c').read_text()
    template = f'#define AOT_TID_OFFSET {hex(tid_offset)}\n' + template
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
    for number in sorted(set(manifest['numbers']) | OPERATIONS.keys()):
        expression = OPERATIONS.get(number, '-38')
        pieces.append(f'long aot_nr_{number}(long a,long b,long c,long d,long e,long f) {{\n'
                      '    (void)a;(void)b;(void)c;(void)d;(void)e;(void)f;\n'
                      f'    return {expression};\n}}\n')
    pieces.append('long aot_dynamic_syscall(long a,long b,long c,long d,long e,long f,long number) {\n'
                  '    switch (number) {\n'+''.join(
                      f'        case {number}: return aot_nr_{number}(a,b,c,d,e,f);\n'
                      for number in sorted(OPERATIONS))+'        default: return -38;\n    }\n}\n')
    pieces.append('extern int *g___errno_location(void);\n'
                  'PUBLIC long g_syscall(long number,...) {\n    int count;\n    switch (number) {\n'+''.join(
                      f'        case {number}: count={ARITIES[number]}; break;\n'
                      for number in sorted(OPERATIONS))+
                  '        default: *g___errno_location()=38; return -1;\n    }\n'
                  '    long values[6]={0}; va_list args; va_start(args,number);\n'
                  '    for (int i=0;i<count;i++) values[i]=va_arg(args,long);\n    va_end(args);\n'
                  '    long result=aot_dynamic_syscall(values[0],values[1],values[2],values[3],values[4],values[5],number);\n'
                  '    if (result<0 && result>=-4095) {*g___errno_location()=(int)-result;return -1;}\n'
                  '    return result;\n}\n')
    Path(directory, 'native.c').write_text('\n'.join(pieces))
    manifest['lowered_syscalls'] = sorted(set(manifest['numbers']) & OPERATIONS.keys())
    manifest['unsupported_syscalls'] = sorted(set(manifest['numbers']) - OPERATIONS.keys())
    manifest['dynamic_syscall_lowering'] = 'native compiled dispatch; unsupported numbers return ENOSYS'
    manifest['unsupported_loader_imports'] = ['_dl_signal_error','_dl_signal_exception','_dl_audit_symbind_alt',
                                             '_dl_deallocate_tls','_dl_allocate_tls','_dl_allocate_tls_init',
                                             '_dl_rtld_di_serinfo','__nptl_change_stack_perm','_dl_fatal_printf']
    return manifest
