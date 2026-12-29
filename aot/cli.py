#!/usr/bin/env python3
"""Unified command-line interface for machso."""
import sys

from aot import __version__


COMMANDS = {
    'compile': ('compile_bundle', 'Compile ARM64 or x86-64 ELF dependencies into a prepared bundle directory'),
    'link': ('link_bundle', 'Assemble and link a prepared bundle directory on macOS'),
    'sign': ('sign_bundle', 'Code-sign and verify a linked macOS dylib'),
    'inspect-native': ('inspect_native', 'Export a native macOS dylib interface manifest'),
    'inspect-headers': ('inspect_headers', 'Attach header-derived scalar signatures to a manifest'),
    'convert': ('machso', 'Legacy single-file or recursive ARM64 ELF converter'),
}


def _usage(prog):
    lines = [
        f'usage: {prog} [-h] [-V] <command> [args ...]',
        '',
        'Compile existing Linux ELF libraries into native macOS dylibs.',
        '',
        'commands:',
    ]
    width = max(len(name) for name in COMMANDS) + 2
    for name, (_, summary) in COMMANDS.items():
        lines.append(f'  {name:<{width}}{summary}')
    lines += [
        '',
        'options:',
        '  -h, --help     show this help message and exit',
        '  -V, --version  show program version and exit',
        '',
        f"Run '{prog} <command> --help' for command-specific options.",
    ]
    return '\n'.join(lines) + '\n'


def main(argv=None, prog='machso'):
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in ('-h', '--help'):
        sys.stdout.write(_usage(prog))
        return 0
    if args[0] in ('-V', '--version'):
        sys.stdout.write(f'machso {__version__}\n')
        return 0
    command = args[0]
    entry = COMMANDS.get(command)
    if entry is None:
        sys.stderr.write(f'{prog}: unknown command {command!r}\n')
        sys.stderr.write(_usage(prog))
        raise SystemExit(2)
    module_name, _ = entry
    module = __import__(module_name)
    return module.main(args[1:], prog=f'{prog} {command}')


if __name__ == '__main__':
    raise SystemExit(main())
