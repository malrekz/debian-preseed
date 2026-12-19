#!/usr/bin/python3
"""Run repository checks as PID 1 of an already prepared disposable image.

This entrypoint cannot launch a container, build an image, mount host content,
install dependencies, fetch packages, or run from an ordinary host checkout.
"""
from __future__ import annotations

import os
import sys

if os.getpid() != 1:
    raise SystemExit('TEST EXECUTION REFUSED: test-init.py must be the private image PID 1')

import argparse
import ctypes
from pathlib import Path
import shutil
import stat

SOURCE = Path('/opt/preseed-test-source')
if Path(__file__).resolve() != SOURCE / 'tools/test-init.py':
    raise SystemExit('TEST EXECUTION REFUSED: the source must be packaged in the disposable image')
sys.path.insert(0, str(SOURCE / 'tools'))
from isolation import fixture_environment, verify_disposable_image
from stage_process import CleanupUnknown, run_stage


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('stage', choices=('test', 'tools-test', 'check', 'build', 'audit', 'validate', 'help-native', 'native-compile'))
    parser.add_argument('--pattern', default='test_*.py')
    parser.add_argument('--help-role', choices=('root', 'ordinary'))
    parser.add_argument('--native-suite', choices=('forky', 'trixie'))
    args = parser.parse_args()
    if (args.stage == 'native-compile') != (args.native_suite is not None):
        parser.error('native-compile requires exactly one --native-suite')
    if (args.stage == 'help-native') != (args.help_role is not None):
        parser.error('help-native requires exactly one --help-role')
    if args.help_role is not None:
        if os.getuid() != os.geteuid() or (os.geteuid() == 0) != (args.help_role == 'root'):
            parser.error('the fixture owner must start PID 1 under the selected account')
    if '/' in args.pattern or not args.pattern.startswith('test_') or not args.pattern.endswith('.py'):
        parser.error('--pattern must be a test_*.py basename pattern')
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(15, ctypes.c_char_p(b'preseed-tests'), 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), 'cannot name the private test init')
    home = verify_disposable_image()
    os.environ.clear()
    os.environ.update(fixture_environment(home))
    destination = Path('/workspace/repository')
    # The root image is immutable and the destination is a private tmpfs. No
    # host source mount or host output mount is accepted by the boundary check.
    # Preserve links for explicit source classification; never copy their
    # destinations from elsewhere in the image into the fixture checkout.
    ordinary_help = args.stage == 'help-native' and args.help_role == 'ordinary'
    if ordinary_help:
        # The outer disposable-image owner must prepare this empty private
        # directory and the ordinary account's HOME before dropping all
        # capabilities. Never setuid, setgid, chown, or relax /workspace.
        info = destination.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o700 or any(destination.iterdir())):
            raise SystemExit('TEST EXECUTION REFUSED: ordinary Help requires an empty owned checkout')
    shutil.copytree(SOURCE, destination, symlinks=True, dirs_exist_ok=ordinary_help,
                    ignore=shutil.ignore_patterns('.git', '.build', '__pycache__',
                                                  '.pytest_cache', 'preseed.env',
                                                  'git_ed25519', 'git_ed25519.pub', 'id_git_ed25519'))
    if ordinary_help:
        destination.chmod(0o700)
    python = '/usr/bin/python3'
    stages = {
        'test': [[python, '-B', '-m', 'unittest', 'discover', '-v', '-s', 'd-i/debian/tests', '-p', args.pattern]],
        'tools-test': [[python, '-B', '-m', 'unittest', 'discover', '-v', '-s', 'tools/tests', '-p', args.pattern]],
        'check': [[python, '-I', '-B', 'd-i/debian/tests/audit_codebase.py',
                   '--perl-only', '--prepare-suite', 'forky', '--prepare-family', 'desktop',
                   '--output', '.build/validation/perl-syntax.json'],
                  [python, '-I', '-B', 'tools/check_build.py'],
                  [python, '-I', '-B', 'tools/check_shells.py']],
        'build': [[python, '-I', '-B', 'tools/build.py']],
        'audit': [[python, '-I', '-B', 'd-i/debian/tests/audit_codebase.py',
                   '--source-only', '--output', '.build/validation/audit.json']],
        'validate': [[python, '-I', '-B', 'tools/validate.py']],
        'native-compile': [[python, '-I', '-B', 'tools/native_compile_matrix.py',
                            '--suite', args.native_suite]],
        'help-native': [[python, '-I', '-B', 'tools/validate.py',
                         '--help-native-role', args.help_role, '--test-timeout', '1800']],
    }
    environment = fixture_environment(home)
    for command in stages[args.stage]:
        try:
            result = run_stage(command, cwd=destination, env=environment,
                               timeout=7200 if args.stage == 'native-compile' else 3600)
        except CleanupUnknown as error:
            print('TEST OUTCOME UNKNOWN: ' + str(error), file=sys.stderr)
            return 75
        status = result.returncode
        if status:
            return status if status > 0 else 128 - status
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
