#!/usr/bin/env python3
"""Parse every shell source/template and the generated preseed command values.

The generated values are checked at BOTH shell boundaries: the command passed
by d-i and the body passed to its nested /bin/sh -c. No script is executed by
this checker. Runtime bootstrap tests live in test_bootstrap_portability.py.
"""
from __future__ import annotations

# Refuse host execution before importing runtime helpers or creating fixtures.
from pathlib import Path as _IsolationPath
import sys as _isolation_sys
_isolation_sys.path.insert(0, str(_IsolationPath(__file__).resolve().parents[1] / 'tools'))
# Copied checker/GUI fixtures still use the verified private checkout gate.
_isolation_sys.path.insert(0, '/workspace/repository/tools')
from isolation import require_test_isolation as _require_test_isolation
_isolation_sys.path.pop(0)
_require_test_isolation()

import argparse
import ast
import json
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
EXCLUDED = {'.git', '__pycache__', '.pytest_cache', 'validation', 'releases', 'publications'}
COMMAND_KEYS = {'preseed/include_command', 'preseed/early_command',
                'partman/early_command', 'preseed/late_command'}


def preseed_commands(path: Path) -> dict[str, str]:
    commands: dict[str, str] = {}
    logical_lines = []
    pending = ''
    pending_number = 0
    for number, raw in enumerate(path.read_text(encoding='utf-8').splitlines(), 1):
        if not pending:
            pending_number = number
            pending = raw
        else:
            pending += ' ' + raw.lstrip()
        if re.search(r'[ \t]\\$', pending):
            pending = re.sub(r'[ \t]\\$', '', pending)
            continue
        logical_lines.append((pending_number, pending))
        pending = ''
    if pending:
        raise ValueError(f'{path}:{pending_number}: unterminated preseed continuation')
    for number, raw in logical_lines:
        fields = raw.split(None, 3)
        if len(fields) < 2 or fields[1] not in COMMAND_KEYS:
            continue
        if len(fields) != 4 or fields[0] != 'd-i' or fields[2] != 'string':
            raise ValueError(f'{path}:{number}: malformed command field')
        if fields[1] in commands:
            raise ValueError(f'{path}:{number}: duplicate command field')
        commands[fields[1]] = fields[3]
    if commands.keys() != COMMAND_KEYS:
        raise ValueError('generated preseed does not contain every mandatory command')
    return commands


def shell_sources(root: Path):
    for path in sorted(root.rglob('*')):
        if not path.is_file() or any(part in EXCLUDED for part in path.relative_to(root).parts):
            continue
        data = path.read_bytes()
        first = data.split(b'\n', 1)[0].decode('utf-8', errors='replace')
        name = path.name.removesuffix('.tmpl')
        relative = path.relative_to(root).as_posix()
        # AppArmor attachment filenames may end in .sh; they are policy, not
        # shell source. An actual shell shebang still takes precedence.
        if '/etc/apparmor.d/' in '/' + relative and not (
                first.startswith('#!') and re.search(r'\b(sh|dash|ash|bash)\b', first)):
            continue
        if name.startswith('.bash') or (first.startswith('#!') and re.search(r'\bbash\b', first)):
            yield path, 'bash'
        elif (name.endswith(('.sh', '.env')) or name == '.profile'
              or '/etc/default/grub.d/' in relative
              or (first.startswith('#!') and re.search(r'\b(sh|dash|ash)\b', first))):
            yield path, 'posix'


def embedded_devops_shells(root: Path) -> dict[str, str]:
    """Check the literal programs actually passed to the target's sh -c.

    The outer parser treats these programs and the common acquisition
    here-document as data. Extract only the explicit authored boundaries,
    fail on a changed contract, and never source or execute the helper.
    """
    base = root / 'd-i/debian/scripts/late/devops'
    owner = base / 'bazelisk-node.sh'
    text = owner.read_text(encoding='utf-8')
    common = re.findall(
        r"^[ \t]*cat <<'DEVOPS_PINNED_ACQUISITION'\n(.*?)^DEVOPS_PINNED_ACQUISITION$",
        text, re.M | re.S)
    if len(common) != 1:
        raise ValueError(f'{owner}: expected one literal acquisition program')
    programs = {}
    for filename, names in (
        ('bazelisk-node.sh', ('bazelisk', 'node-runtimes')),
        ('upstream-rust.sh', ('rustup',)),
    ):
        path = base / filename
        source = text if path == owner else path.read_text(encoding='utf-8')
        calls = re.findall(r'^[ \t]*devops_run_pinned_shell[ \t]+', source, re.M)
        bodies = re.findall(
            r"^[ \t]*devops_run_pinned_shell[ \t]+(?:[^\n]*\\\n)*[^\n]* '\n([^']*?)^' \\\n",
            source, re.M)
        if len(calls) != len(names) or len(bodies) != len(names):
            raise ValueError(f'{path}: embedded target shell program inventory changed')
        for label, body in zip(names, bodies, strict=True):
            programs[f'{path.relative_to(root)}:{label}'] = common[0].rstrip('\n') + '\n' + body
    return programs


def external_metadata_dependencies(root: Path) -> list[str]:
    """Reject the external metadata executable, not native language APIs.

    Kernel proc filenames and Python/Perl metadata operations are not programs.
    Test poisons and historical reports are deliberately outside this scan.
    """
    failures = []
    invocation = re.compile(r"(?<![\w/.-])(?:(?:/(?:usr/)?bin/|__INSTALLER_PATH_DIR_USR__/bin/|__INSTALLER_PATH_DIR_(?:USR_BIN|BIN)__/))?stat\s+(?:\\\s*)?-")
    dependency = re.compile(r"^\s*(?:/usr/bin/)?stat(?:\s*\\)?\s*$")
    shell_position = re.compile(
        r"(?:^|[;|&(`])\s*(?:(?:command|exec|busybox)\s+)?"
        r"(?:(?:/(?:usr/)?bin/|__INSTALLER_PATH_DIR_USR__/bin/|__INSTALLER_PATH_DIR_(?:USR_BIN|BIN)__/))?stat(?:\s|[;|&)]|$)")
    def inspect_shell(source: str, label: str) -> None:
        pending = ''
        start = 1
        for number, physical in enumerate(source.splitlines(), 1):
            if not pending:
                start = number
            pending += physical
            if physical.endswith('\\'):
                pending = pending[:-1]
                continue
            line, pending = pending, ''
            if line.lstrip().startswith('#'):
                continue
            if (invocation.search(line) or shell_position.search(line) or dependency.search(line)
                    or (re.search(r"\b(?:for|command|required_command|require_command)\b", line)
                        and re.search(r"(?<![\w./-])stat(?:[;\s]|$)", line))
                    or re.search(r"\b\w+_require_command\s+stat\b", line)):
                failures.append(f'{label}:{start}')

    for path, _ in shell_sources(root):
        if 'tests' in path.relative_to(root).parts:
            continue
        inspect_shell(path.read_text(), str(path.relative_to(root)))

    # The generated debconf commands are not shell files. Inspect the decoded
    # shell body as well, so direct calls in a preseed command cannot bypass
    # the same restriction by being inlined by the generator.
    for suite in ('forky', 'trixie'):
        path = root / 'd-i' / suite / 'preseed.cfg'
        if not path.is_file():
            continue
        try:
            for question, value in preseed_commands(path).items():
                words = shlex.split(value)
                if len(words) != 3 or words[:2] != ['/bin/sh', '-c']:
                    raise ValueError(f'{question}: expected a single /bin/sh -c command')
                inspect_shell(words[2], f'{path.relative_to(root)}:{question}')
        except ValueError as error:
            failures.append(f'{path.relative_to(root)}: {error}')
    # Also cover argv-style calls made by Python wrappers. Native os/Path calls
    # remain unchanged; their ownership/type/descriptor checks need no applet.
    for directory in ('d-i/debian/hooks/target', 'd-i/debian/scripts', 'tools'):
        base = root / directory
        if not base.exists():
            continue
        for path in sorted(base.rglob('*')):
            if (not path.is_file() or 'tests' in path.relative_to(root).parts
                    or any(part in EXCLUDED for part in path.relative_to(root).parts)):
                continue
            data = path.read_bytes()
            first = data.split(b'\n', 1)[0]
            if path.suffix != '.py' and not (first.startswith(b'#!') and b'python' in first):
                continue
            tree = ast.parse(data, filename=str(path))
            for node in ast.walk(tree):
                if not isinstance(node, (ast.List, ast.Tuple)) or not node.elts:
                    continue
                first_arg = node.elts[0]
                if (isinstance(first_arg, ast.Constant) and isinstance(first_arg.value, str)
                        and first_arg.value.rsplit('/', 1)[-1] == 'stat'):
                    failures.append(f'{path.relative_to(root)}:{node.lineno}')
    return failures


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    busybox = shutil.which('busybox')
    dash = shutil.which('dash')
    bash = shutil.which('bash')
    if not busybox or not dash or not bash:
        print('shell validation requires busybox, dash and bash; no silent skips', file=sys.stderr)
        return 1
    shells = {'dash': [dash], 'busybox-ash': [busybox, 'sh']}
    results = []

    def check(label: str, command: list[str]) -> None:
        try:
            result = subprocess.run(command, capture_output=True, text=True, timeout=15)
            results.append({'source': label, 'returncode': result.returncode,
                            'detail': result.stderr.strip()})
        except subprocess.TimeoutExpired:
            results.append({'source': label, 'returncode': 124, 'detail': 'parser timed out'})

    sources = list(shell_sources(ROOT))
    for path, kind in sources:
        interpreters = {'bash': [bash]} if kind == 'bash' else shells
        for name, executable in interpreters.items():
            check(f'{path.relative_to(ROOT)} [{name}]', [*executable, '-n', str(path)])
    try:
        for label, body in embedded_devops_shells(ROOT).items():
            for name, executable in shells.items():
                check(f'{label}:inner [{name}]', [*executable, '-n', '-c', body])
    except ValueError as error:
        results.append({'source': 'embedded DevOps shell', 'returncode': 1, 'detail': str(error)})
    try:
        for suite in ('forky', 'trixie'):
            commands = preseed_commands(ROOT / 'd-i' / suite / 'preseed.cfg')
            for question, value in commands.items():
                words = shlex.split(value)
                if len(words) != 3 or words[:2] != ['/bin/sh', '-c']:
                    raise ValueError(f'{suite}:{question}: expected a single /bin/sh -c command')
                for name, executable in shells.items():
                    check(f'{suite}:{question}:outer [{name}]', [*executable, '-n', '-c', value])
                    check(f'{suite}:{question}:inner [{name}]', [*executable, '-n', '-c', words[2]])
    except ValueError as error:
        results.append({'source': 'generated preseed', 'returncode': 1, 'detail': str(error)})
    for source in external_metadata_dependencies(ROOT):
        results.append({'source': source, 'returncode': 1,
                        'detail': 'forbidden external metadata executable dependency'})
    failures = [item for item in results if item['returncode']]
    report = {'success': not failures, 'shell_files': len(sources),
              'parser_checks': len(results), 'failures': failures,
              'scope': 'syntax and external metadata dependency checks; runtime execution is a separate test stage'}
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    for failure in failures:
        print(f"FAIL {failure['source']}: {failure['detail']}", file=sys.stderr)
    print(f"{len(sources)} shell files; {len(results)} parser checks; "
          + ('PASS' if not failures else 'FAIL'))
    return bool(failures)


if __name__ == '__main__':
    raise SystemExit(main())
