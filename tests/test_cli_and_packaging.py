import contextlib
import io
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10 fallback
    tomllib = None

from aot import __version__
from aot.cli import COMMANDS, main as cli_main
from aot.ubuntu import UbuntuDependencies


ROOT = Path(__file__).resolve().parent.parent


class TestCliAndPackaging(unittest.TestCase):
    def test_version_matches_pyproject_and_user_agent(self):
        pyproject_text = (ROOT / 'pyproject.toml').read_text()
        if tomllib is not None:
            data = tomllib.loads(pyproject_text)
            self.assertEqual(data['project']['version'], __version__)
            self.assertEqual(data['project']['scripts']['machso'], 'aot.cli:main')
            wheel_packages = data['tool']['hatch']['build']['targets']['wheel']['packages']
            self.assertIn('aot', wheel_packages)
            for mod in ('machso.py', 'compile_bundle.py', 'link_bundle.py',
                        'sign_bundle.py', 'inspect_native.py', 'inspect_headers.py'):
                self.assertIn(mod, wheel_packages)
        else:
            self.assertIn(f'version = "{__version__}"', pyproject_text)
        self.assertIn(f'machso/{__version__}', UbuntuDependencies.USER_AGENT)

    def test_runtime_c_templates_exist_in_package(self):
        for name in ('native.c', 'native_dl.c', 'native_futex.c', 'native_tls_dtors.c'):
            self.assertTrue((ROOT / 'aot' / name).is_file(), f'missing aot/{name}')

    def test_apache_license_file_and_metadata(self):
        license_path = ROOT / 'LICENSE'
        self.assertTrue(license_path.is_file(), 'missing LICENSE file')
        license_text = license_path.read_text()
        self.assertIn('Apache License', license_text)
        self.assertIn('Version 2.0, January 2004', license_text)
        pyproject_text = (ROOT / 'pyproject.toml').read_text()
        if tomllib is not None:
            data = tomllib.loads(pyproject_text)
            self.assertEqual(data['project']['license'], 'Apache-2.0')
            self.assertEqual(data['project']['license-files'], ['LICENSE'])
            self.assertIn('/LICENSE', data['tool']['hatch']['build']['targets']['sdist']['include'])
        else:
            self.assertIn('license = "Apache-2.0"', pyproject_text)

    def test_cli_version_and_help(self):
        for flag in ('--version', '-V'):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = cli_main([flag])
            self.assertEqual(rc, 0)
            self.assertEqual(out.getvalue().strip(), f'machso {__version__}')

        for args in ([], ['-h'], ['--help']):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = cli_main(args)
            self.assertEqual(rc, 0)
            text = out.getvalue()
            for cmd in COMMANDS:
                self.assertIn(cmd, text)

    def test_cli_unknown_command_exits_2(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit) as ctx:
                cli_main(['not-a-command'])
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn('unknown command', err.getvalue())

    def test_cli_subcommand_help_uses_machso_prog(self):
        for cmd in COMMANDS:
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                with self.assertRaises(SystemExit) as ctx:
                    cli_main([cmd, '--help'])
            self.assertEqual(ctx.exception.code, 0, cmd)
            self.assertIn(f'usage: machso {cmd}', out.getvalue())

    def test_cli_error_reporting_for_missing_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                with self.assertRaises(SystemExit) as ctx:
                    cli_main(['compile', str(ROOT / 'tests/libtest.x86_64.so'), str(Path(tmp) / 'plan.json'), '--plan-only'])
            self.assertEqual(ctx.exception.code, 1)
            self.assertIn('machso compile:', err.getvalue())
            self.assertIn('libc.so.6', err.getvalue())

            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                with self.assertRaises(SystemExit) as ctx:
                    cli_main(['inspect-native', str(Path(tmp) / 'missing.dylib'), str(Path(tmp) / 'out.json'), '--soname', 'libfoo.so'])
            self.assertEqual(ctx.exception.code, 1)
            self.assertIn('machso inspect-native:', err.getvalue())

    @unittest.skipUnless(sys.platform.startswith('linux') and shutil.which('gcc'), 'Linux gcc is required')
    def test_cli_compile_plan_only_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / 'sample.c'
            so = root / 'libsample.so'
            plan = root / 'plan.json'
            src.write_text('int add_one(int x) { return x + 1; }\n')
            subprocess.run(
                ['gcc', '-shared', '-fPIC', '-nostdlib', '-O2', str(src), '-o', str(so)],
                check=True,
            )
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                cli_main(['compile', str(so), str(plan), '--plan-only'])
            report = json.loads(plan.read_text())
            self.assertEqual(report['schema'], 1)
            self.assertIn('add_one', report['exports'])
            self.assertEqual(report['missing_required'], [])

    def test_release_workflow_prerelease_pattern(self):
        workflow_path = ROOT / '.github/workflows/release.yml'
        if not workflow_path.is_file() and not (ROOT / '.git').exists():
            self.skipTest('release workflow not present in unpacked sdist')
        workflow = workflow_path.read_text()
        match = re.search(r"stable_re = r'([^']+)'", workflow)
        self.assertIsNotNone(match, 'expected stable_re in release.yml')
        pattern = re.compile(match.group(1))
        for stable in ('v1.0.0', 'v1.2.3', 'v2.0', 'v1.0.0.post1'):
            self.assertIsNotNone(pattern.fullmatch(stable), stable)
        for prerelease in ('v1.0.0-rc1', 'v1.0.0-alpha.1', 'v1.1.0rc1', 'v1.1.0a1', 'v1.1.0b2', 'v1.1.0.dev0'):
            self.assertIsNone(pattern.fullmatch(prerelease), prerelease)


if __name__ == '__main__':
    unittest.main()
