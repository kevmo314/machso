"""Run a converted runtime.cpp's checks, each in its own process, on macOS."""
import ctypes
import os
import subprocess
import sys

CHECKS = ('throw', 'library_throw', 'backtrace', 'images', 'environment', 'x18')


def check(library, name):
    library = ctypes.CDLL(library)
    if name != 'environment':
        return getattr(library, 'check_'+name)()
    # Growing the environment makes the host move its array.
    for i in range(200):
        os.environ[f'AOT_GROW_{i}'] = 'x'
    freed = [ctypes.create_string_buffer(b'\xff'*size) for size in range(64, 8192, 8)]
    getenv = ctypes.CDLL(None).getenv
    getenv.restype = ctypes.c_char_p
    return freed and library.check_environment(b'AOT_GROW_199', b'x') and getenv(b'AOT_SET') == b'1'


if len(sys.argv) == 3:
    os._exit(0 if check(*sys.argv[1:]) else 1)
for name in CHECKS:
    subprocess.run([sys.executable, __file__, sys.argv[1], name], check=True, timeout=60)
    print(f'{name}: ok')
