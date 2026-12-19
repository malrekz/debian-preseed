"""Isolated production-compiler regression admission for logged Nim warnings.

Do not alter the installer recipe or its authenticated cache identity merely
to enable stricter diagnostics in development fixtures.
"""
import subprocess
from unittest.mock import patch

from isolation import require_test_isolation


def strict_native_build(compiler, work, kind):
    """Run the exact production build with the three reviewed warnings fatal."""
    require_test_isolation()
    categories = ('CStringConv', 'Spacing', 'UnusedImport')
    flags = [option for category in categories for option in
             ('--warning:' + category + ':on', '--warningAsError:' + category + ':on')]

    class CompilerProcess:
        # Replace only the compiler module's subprocess reference. Other
        # fixture processes and package/CPU probes retain their normal API.
        compilations = 0

        def __getattr__(self, name):
            return getattr(subprocess, name)

        def run(self, args, *positional, **kwargs):
            if isinstance(args, (list, tuple)) and list(args[:2]) == ['/usr/bin/nim', 'c']:
                self.compilations += 1
                args = [*args[:2], *flags, *args[2:]]
            return subprocess.run(args, *positional, **kwargs)

    checked = CompilerProcess()
    with patch.object(compiler, 'subprocess', checked):
        binary = compiler.build(work, kind)
    if checked.compilations != 1:
        raise AssertionError('expected one real native compiler invocation: ' + kind)
    return binary
