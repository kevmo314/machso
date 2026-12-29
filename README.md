# machso

Ahead-of-time conversion of ARM64 (Apple Silicon) and x86-64 (Intel Mac) Linux
shared libraries into native macOS dylibs without their source code.

The compiler discovers ELF dependencies, preserves their machine code, resolves
IFUNCs and `DT_RELR` packed relocations, and generates native replacements for
supported Linux syscalls, TLS operations (Variant I on ARM64, Variant II `%fs:`
and `__tls_get_addr` on x86-64), and uses of Apple's reserved `x18` register on
ARM64. It links the dependency graph into one Mach-O dylib and signs it on macOS.

## Requirements

- Python 3.10+ (and [uv](https://docs.astral.sh/uv/) for development)
- Linux dependency binaries (ARM64 or x86-64 ELF shared objects)
- macOS with Xcode command-line tools (`clang`, `otool`, `codesign`) for linking
  and signing (`-arch arm64` and `-arch x86_64`)

## Installation

Install from a GitHub Release wheel or directly from source:

```sh
# From a release wheel:
uv tool install machso-1.0.0-py3-none-any.whl
# Or with pip:
pip install machso-1.0.0-py3-none-any.whl

# From a local checkout:
uv sync
uv run machso --version
```

Optional header-based ABI signature extraction requires the `headers` extra:

```sh
# From a wheel:
pip install 'machso-1.0.0-py3-none-any.whl[headers]'
# Or from a local checkout:
uv sync --extra headers
```

## Quick Start

Compilation, native linking, and signing are separate file-based stages.
Transfer the prepared directory using your own CI or file transport; machso does
not manage SSH connections. Each stage saves a JSON report.

```sh
# Prepare a portable build directory (works on Linux or macOS; auto-detects ARM64 or x86-64):
machso compile library.so build/prepared -L /path/to/linux/libraries --experimental

# On macOS, after transferring the prepared directory:
machso link build/prepared build/library.dylib
machso sign build/library.dylib
```

Standalone scripts (`compile_bundle.py`, `link_bundle.py`, `sign_bundle.py`,
`inspect_native.py`, `inspect_headers.py`) remain available alongside the
unified `machso` CLI (`machso compile`, `machso link`, `machso sign`,
`machso inspect-native`, `machso inspect-headers`, `machso convert`). Note that
legacy `machso convert` outputs reference `@loader_path/libelfcompat.dylib`,
which must be built from `runtime/compat.c` in a source checkout or sdist.

Use `--plan-only` to inspect the dependency graph without generating code. Add
`--include helper.so` for libraries loaded dynamically; all roots share one
dependency closure and Linux runtime. On Linux, add `--ubuntu-cache /path/to/cache`
to acquire missing ARM64 or x86-64 libraries from Ubuntu Noble's signed package
indexes, without a filename-to-package table. This optional provider requires
`gpgv`, `dpkg-deb`, and Ubuntu's archive keyring (`--ubuntu-keyring` overrides
its path); reports record package versions and hashes.

## Native Providers and ABI Bridges

To satisfy an ELF dependency with an existing native dylib, generate its interface
on macOS and pass that file to the portable compiler:

```sh
machso inspect-native libprovider.dylib provider.json --soname libprovider.so.1
machso compile library.so build/prepared -L /path/to/linux/libraries \
  --native-provider provider.json --experimental
machso link build/prepared build/library.dylib --native-library libprovider.dylib
```

The linker checks the native install name and required exports before building.
Late symbol lookup includes native dependencies and uses their declared ABI bridges.
Native providers must implement the caller's ABI. Supply `machso inspect-native
--signatures signatures.json` to generate Linux-to-Darwin argument bridges for
fixed scalar functions. The file maps exported names to `arguments` and `result`,
for example `{"foo":{"arguments":["ptr","i32"],"result":"i32"}}`.
Supported types are `i8/u8/i16/u16/i32/u32/i64/u64/ptr/f32/f64`, plus `void` results.
Variadic and aggregate signatures are unsupported; functions without signatures
link directly.

With API headers available, generate signatures automatically from the inspected
exports using the optional `headers` extra (requires Clang):

```sh
uv run --extra headers machso inspect-headers provider.json typed-provider.json \
  --header /path/to/provider.h -I /path/to/includes
```

Pass `typed-provider.json` to `--native-provider`. It records undeclared exports
and unsupported signatures; using a known unsupported signature fails preparation.
On macOS, use `--sysroot` with Linux headers when an API includes Linux system
headers. Parsing always targets the Linux caller's type layout. Use
`--signature-typedef NAME:TYPEDEF` for an older exported API whose signature is
available as a historical function-pointer typedef.

For status-returning APIs that write a function pointer, add
`--function-pointer-output NAME:ARGUMENT:UNAVAILABLE` to header inspection.
`ARGUMENT` is the zero-based pointer-output argument; status zero means success.
Returned declared functions use their ABI bridges. Known unsupported functions
return a null pointer and the supplied unavailable status; native errors retain
their original status and output. Undeclared function pointers pass through.

To make exported scalar functions callable with the native Darwin ABI, inspect
the portable plan against their API headers and supply `--export-interface`:

```sh
machso compile library.so build/api.json -L /path/to/linux/libraries --plan-only
uv run --extra headers machso inspect-headers build/api.json build/typed-api.json --header api.h
machso compile library.so build/prepared -L /path/to/linux/libraries \
  --export-interface build/typed-api.json --experimental
```

Internal ELF calls retain the Linux ABI. Declared function-pointer outputs also
translate back to native entries. Unannotated exports retain their original ABI.

## Platform Support and Limitations

- **ARM64 (Apple Silicon):** Supports standalone/multi-module libraries and the
  glibc platform profile targeting Ubuntu ARM64 glibc `2.39` and `2.41`–`2.43`
  (including `DT_RELR`, 120-byte tunables, and dynamic `tid_offset` extraction).
- **x86-64 (Intel Mac):** Supports standalone, multi-module, and full glibc
  (`2.39` and `2.41`–`2.43`) x86-64 ELF libraries with Variant II TLS (`%fs:`
  rewriting and `__tls_get_addr`), short-block direct-branch redirection,
  dynamic `xsave64`/`xrstor64` preservation of XMM/YMM/ZMM vector state when
  `OSXSAVE` is active (falling back to SSE `movdqa` otherwise), Linux x86-64
  syscall lowering, x86-64 IFUNC resolution, and native ABI bridges. Sites in
  unredirectable `<5-byte` basic blocks fail explicitly.
- **Linux ABI coverage:** Lowers ~90+ common Linux syscalls across ARM64 and
  x86-64 (files, directories/`getdents64`, `stat`/`statx`/`statfs`, `poll`/`ppoll`,
  `ioctl` TTY/socket helpers, `utimensat`, `flock`, `madvise`, `futex`, clocks,
  signals/`rt_sigprocmask`, `rlimit`/`rusage`/`sysinfo`/`sched_getaffinity`,
  `prctl`, and memory management). Unsupported syscalls and Darwin-incompatible
  operations (`madvise(MADV_DONTNEED)`, `ppoll` with a non-NULL signal mask,
  `prctl(PR_SET_DUMPABLE)`) return `ENOSYS`; `rt_sigprocmask` translates standard
  signals 1–31 (not real-time signals 32–64), `tkill`/`tgkill` target only the
  calling thread, and some dynamic-loader hooks remain trap stubs. Successful
  conversion does not guarantee that every exported function works.

## Testing and Releases

```sh
uv run --extra headers python -m unittest discover -s tests -p 'test_*.py' -v
```

Some tests require `aarch64-linux-gnu-gcc` or an ARM64 glibc binary.

Tagged releases (`v*`) are built, tested across Linux and macOS (including wheel
installation, ARM64 glibc linking/signing, and x86-64 linking/signing plus
Rosetta execution when available on the runner), and published automatically
with `.whl`, `.tar.gz`, and `SHA256SUMS.txt` assets via
[`.github/workflows/release.yml`](.github/workflows/release.yml).

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
