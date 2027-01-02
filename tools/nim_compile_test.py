#!/usr/bin/python3
"""Manually compile every installer-owned Nim target on a trusted Linux amd64 checkout.

The user explicitly invokes this developer convenience command. It may install
build prerequisites using interactive sudo/APT, but compiles as the invoking
unprivileged user. It never runs the generated programs or installation hooks.
This is not a replacement for the disposable native matrix or installer tests.
"""
from __future__ import annotations

import argparse
import ast
import codecs
import hashlib
import itertools
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from build import SourceCapture, payload_source_inputs, require_lifecycle_embedding, sha
from class_compiler import assignment_data, compile_classes
from native_build_plan import (PUBLISHER, LIFECYCLE, RECIPE, VARS,
                               WEBAPP_FEATURE_OWNERS, publisher_projection)
from stage_process import CleanupUnknown, run_stage

ROOT = Path(__file__).resolve().parents[1]
RUN_ROOT = ROOT / '.build' / 'validation' / 'nim-run'
DISK_FILESYSTEMS = frozenset(('ext2', 'ext3', 'ext4', 'btrfs', 'f2fs', 'xfs', 'zfs'))
FORBIDDEN_SCRATCH = tuple(Path(name) for name in ('/tmp', '/var/tmp', '/dev/shm'))
SUITES = ('forky', 'trixie')
RENDERER = 'scripts/common/render.pl'
INVENTORIES = tuple('scripts/native/' + name + '/build-inputs.tsv'
                    for name in ('labwc-help', 'labwc-appearance', 'calendar', 'web-apps'))
CORE_PACKAGES = {
    'build-essential', 'gcc', 'libc6-dev', 'binutils', 'make', 'pkg-config',
    'python3', 'perl', 'luajit', 'libglib2.0-dev-bin', 'libssl3t64',
    'libwayland-client0',
}
COMPILER_DRIVER = r'''
from pathlib import Path
import runpy
import sys
work = Path(sys.argv[1])
compiler = runpy.run_path(str(work / 'build.py'))
compiler['manual_compile'](work, sys.argv[2], sys.argv[3],
                           contract_variants=sys.argv[4] == 'contracts')
'''


class ManualCancelled(RuntimeError):
    pass


class StageFailure(ValueError):
    def __init__(self, result, log: Path):
        self.returncode = result.returncode
        self.timed_out = result.timed_out
        self.log = log
        super().__init__(f'command failed: status={result.returncode} '
                         f'timed_out={result.timed_out}; log={log}')


class RenderFailure(ValueError):
    """Cache only diagnostic metadata, never exception frames or file handles."""
    def __init__(self, member: str, fields: dict):
        self.member = member
        self.fields = fields
        super().__init__(f'{member}: {fields["reason"]}')


def private_environment(work: Path) -> dict[str, str]:
    return {'PATH': '/usr/bin:/bin', 'HOME': str(work), 'TMPDIR': str(work),
            'TMP': str(work), 'TEMP': str(work), 'LC_ALL': 'C',
            'SOURCE_DATE_EPOCH': '0', 'PYTHONDONTWRITEBYTECODE': '1'}


def mount_id_from_fdinfo(fdinfo: str) -> int:
    ids = [line.partition(':')[2].strip() for line in fdinfo.splitlines()
           if line.startswith('mnt_id:')]
    if len(ids) != 1 or not re.fullmatch(r'[1-9][0-9]*', ids[0]):
        raise ValueError('missing or invalid directory mount ID')
    return int(ids[0])


def workspace_mount_id(path: Path, expected: os.stat_result) -> int:
    # An unmounted Btrfs subvolume has its own synthetic st_dev. The
    # descriptor's mnt_id, not st_dev, identifies its actual VFS mount.
    fd = os.open(path, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if ((info.st_dev, info.st_ino, info.st_uid, info.st_mode) !=
                (expected.st_dev, expected.st_ino, expected.st_uid, expected.st_mode)):
            raise ValueError('checkout directory changed during mount verification: ' + str(path))
        return mount_id_from_fdinfo(
            Path(f'/proc/self/fdinfo/{fd}').read_text(encoding='ascii'))
    finally:
        os.close(fd)


def workspace_filesystem(path: Path, mount_id: int, mountinfo: str) -> str:
    """Identify the exact opened mount, including Btrfs subvolumes and bind mounts."""
    matches = []
    for line in mountinfo.splitlines():
        fields = line.split()
        if not fields or fields[0] != str(mount_id):
            continue
        try:
            separator = fields.index('-', 6)
            target = Path(re.sub(r'\\(040|011|012|134)',
                                 lambda match: chr(int(match[1], 8)), fields[4]))
            filesystem = fields[separator + 1]
        except (ValueError, IndexError):
            raise ValueError('invalid mount inventory for ' + str(path)) from None
        matches.append((target, filesystem))
    if len(matches) != 1:
        raise ValueError(f'cannot identify checkout filesystem: {path} (mount ID {mount_id})')
    target, filesystem = matches[0]
    if not target.is_absolute() or not path.is_relative_to(target):
        raise ValueError(f'checkout mount does not contain {path} (mount ID {mount_id})')
    if filesystem not in DISK_FILESYSTEMS:
        raise ValueError(f'checkout scratch must be on a verified disk-backed filesystem: '
                         f'{path} ({filesystem})')
    return filesystem


def create_run() -> Path:
    uid = os.getuid()
    if uid == 0 or uid != os.geteuid():
        raise ValueError('run as your normal user; only APT is elevated with sudo')
    if any(ROOT.is_relative_to(path) for path in FORBIDDEN_SCRATCH):
        raise ValueError('checkout is located in prohibited temporary storage')
    for parent in (ROOT, *ROOT.parents):
        info = parent.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0, uid)
                or info.st_mode & 0o022):
            raise ValueError('unsafe checkout ancestry: ' + str(parent))
    checkout = ROOT.lstat()
    if checkout.st_uid != uid:
        raise ValueError('manual compile checkout must belong to the invoking user')
    checkout_mount = workspace_mount_id(ROOT, checkout)
    mounts = Path('/proc/self/mountinfo').read_text(encoding='utf-8', errors='surrogateescape')
    workspace_filesystem(ROOT, checkout_mount, mounts)
    # Check every existing component before descending. Never follow a
    # symlink or use another filesystem as a fallback for compilation.
    for directory in (ROOT / '.build', ROOT / '.build' / 'validation', RUN_ROOT):
        directory.mkdir(mode=0o700, exist_ok=True)
        info = directory.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != uid
                or info.st_mode & 0o022 or info.st_dev != checkout.st_dev
                or (directory == RUN_ROOT and stat.S_IMODE(info.st_mode) != 0o700)):
            raise ValueError('unsafe private native compile directory: ' + str(directory))
        # Even a same-device bind mount can redirect writes outside the
        # checkout. Require the exact verified mount as well as st_dev.
        if workspace_mount_id(directory, info) != checkout_mount:
            raise ValueError('native compile scratch crosses the checkout mount: ' + str(directory))
    return Path(tempfile.mkdtemp(prefix='run-', dir=RUN_ROOT))


def member_name(value: str) -> str:
    path = PurePosixPath(value)
    if (not value or not path.parts or path.is_absolute() or path.as_posix() != value
            or any(part in ('', '.', '..') for part in path.parts)
            or not re.fullmatch(r'[A-Za-z0-9_./@+ -]+', value)):
        raise ValueError('invalid native staging path: ' + value)
    return value


def write(path: Path, data: bytes) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with path.open('xb') as stream:
        stream.write(data)


def report(path: Path, data: dict, *, durable: bool = False) -> None:
    # Single-shot C-accelerated JSON encoding before creating the temp file
    # avoids millions of per-token TextIOWrapper writes and leaks no FD on error.
    payload = json.dumps(data, indent=2, sort_keys=True) + '\n'
    fd, name = tempfile.mkstemp(prefix='.report-', dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            stream.write(payload)
            if durable:
                stream.flush()
                os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)



# Extract actual diagnostic headers. The complete raw compiler logs remain
# authoritative, including output not recognized by these formats.
NIM_DIAGNOSTIC = re.compile(
    r'^(?P<path>.+?)\((?P<line>\d+),\s*(?P<column>\d+)\)\s+'
    r'(?P<severity>Error|Warning|Hint):\s*(?P<message>.*)$')
C_DIAGNOSTIC = re.compile(
    r'^(?P<path>.+?):(?P<line>\d+)(?::(?P<column>\d+))?:\s*'
    r'(?P<severity>fatal error|error|warning|note):\s*(?P<message>.*)$')
LUA_DIAGNOSTIC = re.compile(
    r'^(?:\S*/)?luajit:\s*(?P<path>.+?):(?P<line>\d+):\s*(?P<message>.*)$')
GENERAL_DIAGNOSTIC = re.compile(
    r'^(?:(?:\S*/)?(?:gcc|g\+\+|cc1|cc1plus|collect2|ld|luajit|pkg-config|pkgconf|nim):\s*)?'
    r'(?P<severity>fatal error|error|warning|hint|note|ValueError|'
    r'OSError|FileNotFoundError|TimeoutExpired|subprocess\.CalledProcessError):\s*'
    r'(?P<message>.*)$', re.IGNORECASE)
C_DIAGNOSTIC_CONTEXT = re.compile(
    r'^(?P<path>.+?): (?P<context>In function .+|At top level):$')
C_DIAGNOSTIC_SNIPPET = re.compile(r'^\s*\d+\s*\|')
DIAGNOSTIC_CATEGORY = re.compile(r'(?:^|\s+)\[([A-Za-z][A-Za-z0-9_]*|-W[^\]]+)\]$')
# These are Nim build progress categories, not source diagnostics. Preserve
# the original lines in compile.log and do not count them in strict mode.
NIM_PROGRESS_CATEGORIES = frozenset(('Conf', 'SuccessX', 'Processing', 'Exec', 'Link', 'CC'))
NIM_BUILD_SUMMARY = re.compile(
    r'^(?:codegen )?mm: [a-zA-Z0-9_]+;(?: threads: (?:on|off);)? '
    r'opt: (?:none|speed|size); options: [^\r\n]*$')
DIAGNOSTIC_LEVELS = ('error', 'warning', 'hint', 'note')
AUDIT_WARNING_CATEGORIES = ('-Wmaybe-uninitialized', '-Wdiscarded-qualifiers',
                            '-Wbool-compare', '-Wunused-but-set-variable',
                            '-Wunused-label', '_GNU_SOURCE redefined')
DIAGNOSTIC_ORIGINS = ('source', 'nim-library', 'nim-generated-c', 'other')
NIM_CACHE_NAMES = frozenset(('cache-release', 'cache-audit', 'cache-test'))
NIM_LIBRARY = Path('/usr/lib/nim/lib')
NIM_STDLIB_BARE_BASENAMES = frozenset(('iterators.nim', 'iterators_1.nim'))
ACTIONABLE_NIM_C_WARNINGS = frozenset(('-Wbool-compare', '-Wmaybe-uninitialized',
                                       '-Wunused-but-set-variable'))
UPSTREAM_NIM_C_WARNINGS = frozenset(('-Wdiscarded-qualifiers', '-Wunused-label',
                                     '_GNU_SOURCE redefined'))


def diagnostic_source(path: str, work: Path, inputs: dict[str, str]) -> str | None:
    candidate = Path(path)
    if candidate.is_absolute():
        try:
            candidate = candidate.relative_to(work)
        except ValueError:
            return None
    # Only exact staged leaves have an authored source identity. Never
    # attribute generated C line numbers to the original Nim source.
    return inputs.get(candidate.as_posix())


def diagnostic_origin(path: str | None, source: str | None, work: Path,
                      phase: str | None = None) -> str:
    if source is not None:
        return 'source'
    if path:
        candidate = Path(path)
        # Match lexical paths from compiler diagnostics only; never open files
        # named by untrusted diagnostic output. A staged source wins above.
        if candidate.is_absolute() and '..' not in candidate.parts and candidate.is_relative_to(NIM_LIBRARY):
            return 'nim-library'
        if (phase in (None, 'c-compiler') and not candidate.is_absolute()
                and len(candidate.parts) == 1
                and candidate.name in NIM_STDLIB_BARE_BASENAMES):
            return 'nim-library'
        if candidate.is_absolute():
            try:
                candidate = candidate.relative_to(work)
            except ValueError:
                return 'other'
        if (len(candidate.parts) == 2 and candidate.parts[0] in NIM_CACHE_NAMES
                and candidate.name.endswith('.nim.c')):
            return 'nim-generated-c'
    return 'other'


def diagnostics_by_origin(diagnostics) -> dict:
    counts = {origin: dict.fromkeys(DIAGNOSTIC_LEVELS, 0)
              for origin in DIAGNOSTIC_ORIGINS}
    for item in diagnostics:
        counts[item.get('origin', 'other')][item['severity']] += 1
    return counts


def parse_diagnostics(lines, *, work: Path, inputs: dict[str, str], log: str,
                      isolated_compiler: bool = False):
    """Extract uncapped primary diagnostics with locations and continuations."""
    diagnostics = []
    current = None
    c_context = None
    for number, raw in enumerate(lines, 1):
        line = raw.rstrip('\r\n')
        context = C_DIAGNOSTIC_CONTEXT.match(line)
        if context is not None:
            current = None
            c_context = context.groupdict()
            continue
        match = NIM_DIAGNOSTIC.match(line) or C_DIAGNOSTIC.match(line)
        if match is None:
            match = LUA_DIAGNOSTIC.match(line) or GENERAL_DIAGNOSTIC.match(line)
        if match is not None:
            fields = match.groupdict()
            severity = (fields.get('severity') or 'error').lower()
            if severity not in DIAGNOSTIC_LEVELS:
                severity = 'error'
            message = fields['message']
            category = DIAGNOSTIC_CATEGORY.search(message)
            if severity == 'hint' and not fields.get('path') and (
                    (category and category[1] in NIM_PROGRESS_CATEGORIES)
                    or NIM_BUILD_SUMMARY.fullmatch(message)):
                current = None
                c_context = None
                continue
            phase = ('nim' if match.re is NIM_DIAGNOSTIC else
                     'c-compiler' if match.re is C_DIAGNOSTIC else
                     'luajit' if match.re is LUA_DIAGNOSTIC else
                     'c-compiler' if isolated_compiler else 'build-tool')
            current = {'severity': severity, 'message': message, 'phase': phase,
                       'log': log, 'log_line': number, 'details': []}
            if category:
                current['category_raw'] = category[1]
                current['category'] = ('-Wunused-but-set-variable'
                                       if category[1] == '-Wunused-but-set-variable='
                                       else category[1])
            elif severity == 'warning' and re.match(r'^["\u2018\u2019\']?_GNU_SOURCE["\u2018\u2019\']? redefined\b', message):
                current['category'] = '_GNU_SOURCE redefined'
            path = fields.get('path')
            source = diagnostic_source(path, work, inputs) if path else None
            current['origin'] = diagnostic_origin(path, source, work, phase=phase)
            current['location_origin'] = current['origin']
            if phase == 'c-compiler':
                current['root_cause_status'] = 'unverified'
            if phase != 'c-compiler':
                c_context = None
            if path:
                current['path'] = path
                if phase == 'c-compiler':
                    # A .nim location emitted by GCC is a logical #line
                    # mapping, not proof that the warning originates in
                    # handwritten Nim or that its reported line is exact.
                    current['location_kind'] = (
                        'nim-line-map' if path.endswith('.nim') else
                        'generated-c' if current['origin'] == 'nim-generated-c' else
                        'c-location')
                    # Preserve explicit GCC context, never infer a function
                    # for a different file from potentially interleaved logs.
                    if c_context is not None and (isolated_compiler or c_context['path'] == path):
                        current['c_context'] = c_context['context']
                        current['context_confidence'] = ('single-compiler-invocation'
                                                         if isolated_compiler else 'unverified-mixed-log')
                if source is not None:
                    current['source'] = source
                current['line'] = int(fields['line'])
                if fields.get('column'):
                    current['column'] = int(fields['column'])
            diagnostics.append(current)
            continue
        if (line.startswith(('Package ', 'No package ', 'Native dependency error:',
                             'target payload rendering failed:'))
                or 'undefined reference to ' in line or 'cannot find -l' in line):
            current = {'severity': 'error', 'message': line, 'origin': 'other',
                       'phase': 'build-tool', 'log': log, 'log_line': number, 'details': []}
            diagnostics.append(current)
            c_context = None
        elif current is not None and (line.startswith((' ', '\t', 'Expected ', 'Expression:',
                                                        'candidates ', 'ambiguous identifier:'))
                                      or C_DIAGNOSTIC_SNIPPET.match(line)
                                      or not line):
            current['details'].append(line)
        else:
            current = None
            c_context = None
    return diagnostics


def console_diagnostic_visible(diagnostic: dict, hide_gcc_warnings: bool,
                               verbose: bool = False) -> bool:
    """Filter presentation only, never evidence or acceptance.

    Verbose Nim output was already streamed; the post-owner summary in this
    mode supplies compiler errors from the separately captured GCC logs.
    """
    gcc = (diagnostic.get('phase') == 'c-compiler' or
           'compiler_invocation' in diagnostic)
    if hide_gcc_warnings and gcc and diagnostic['severity'] == 'warning':
        return False
    return not (verbose and hide_gcc_warnings and not gcc and
                diagnostic['severity'] != 'error')


def console_diagnostic_summary(diagnostic: dict) -> str | None:
    """Format a live console line for errors, source/other, or attributed warnings."""
    severity = diagnostic['severity']
    note_attr = diagnostic.get('authored_note_attribution')
    if not (severity == 'error' or
            ((diagnostic.get('origin') in ('source', 'other') or note_attr) and
             severity in ('warning', 'hint'))):
        return None
    location = diagnostic.get('source') or diagnostic.get('path', '')
    if diagnostic.get('line') is not None:
        location += ':' + str(diagnostic['line'])
    if note_attr:
        note_loc = note_attr['source']
        if note_attr.get('line') is not None:
            note_loc += ':' + str(note_attr['line'])
        location = f'{note_loc} (via {location})' if location else note_loc
    return f"  {severity.upper()} {location}: {diagnostic['message']}"


def snapshot_lines(log: Path):
    # Read a finite byte extent even if process-group cleanup is uncertain.
    # No normal compiler output is capped; an active writer may append after
    # this snapshot, and its complete log remains in the retained workspace.
    with log.open('rb') as stream:
        remaining = os.fstat(stream.fileno()).st_size
        while remaining:
            raw = stream.readline(remaining)
            if not raw:
                break
            remaining -= len(raw)
            yield raw.decode('utf-8', errors='replace')


def snapshot_text(log: Path) -> str:
    with log.open('rb') as stream:
        return stream.read(os.fstat(stream.fileno()).st_size).decode('utf-8', errors='replace')


def compiler_record_dirs(work: Path):
    root = work / 'gcc-invocations'
    if not root.is_dir() or root.is_symlink():
        return []
    return sorted(path for path in root.iterdir()
                  if re.fullmatch(r'invocation\.[A-Za-z0-9]{8}', path.name)
                  and path.is_dir() and not path.is_symlink())


def direct_record_file(path: Path) -> bool:
    return path.is_file() and not path.is_symlink()


def compiler_unit(argv: list[str], work: Path, inputs: dict[str, str],
                  generated: dict | None = None) -> dict:
    if '-c' not in argv:
        return {'kind': 'link-or-probe'} if argv else {'kind': 'unknown'}
    units = []
    for arg in argv[1:]:
        if arg.startswith('-') or not arg.endswith(('.c', '.cc', '.cpp', '.cxx')):
            continue
        path = Path(arg)
        if path.is_absolute():
            try:
                path = path.relative_to(work)
            except ValueError:
                continue
        if '..' in path.parts:
            continue
        leaf = path.as_posix()
        if leaf in inputs:
            units.append({'kind': 'authored-c' if path.suffix == '.c' else 'authored-cxx',
                          'path': leaf, 'source': inputs[leaf]})
        elif leaf in (generated or {}) and generated[leaf].get('kind') == 'c':
            units.append({'kind': 'generated-resource-c', 'path': leaf,
                          'generated_input': generated[leaf]})
        elif (len(path.parts) == 2 and path.parts[0] in NIM_CACHE_NAMES
              and path.name.endswith('.nim.c')):
            units.append({'kind': 'nim-generated-c', 'path': leaf,
                          'variant': path.parts[0]})
        else:
            units.append({'kind': 'unclassified-c', 'path': leaf})
    return units[0] if len(units) == 1 else {'kind': 'unknown'}


ARTIFACT_VARIANTS = {'release': ('release', 'cache-release'),
                     'audit': ('library-audit', 'cache-audit'),
                     'contract': ('contract-test', 'cache-test')}


def expected_variants(recipe: bytes, owners: list[str], contracts: bool) -> dict:
    # Read the authoritative recipe as data, not a second owner inventory.
    definitions = [node.value for node in ast.parse(recipe).body
                   if isinstance(node, ast.Assign) and len(node.targets) == 1
                   and isinstance(node.targets[0], ast.Name)
                   and node.targets[0].id == 'CONTRACT_TEST_DEFINES']
    if len(definitions) != 1:
        raise ValueError('native contract variant inventory changed')
    variants = ast.literal_eval(definitions[0])
    if not isinstance(variants, dict) or not all(isinstance(k, str) and isinstance(v, str)
                                                for k, v in variants.items()):
        raise ValueError('invalid native contract variant inventory')
    return {owner: ['release'] + (['audit'] if owner == 'help-gtk' else [])
            + (['contract'] if contracts and owner in variants else []) for owner in owners}


def variant_evidence(row: dict, work: Path) -> bool:
    expected = set(row['expected_variants'])
    commands = row.get('nim_commands', {})
    artifacts = row.get('manual_artifacts', {})
    records = row.get('compiler_invocations', [])
    if (set(commands) != expected or set(artifacts) != expected or
            any(not record['complete'] or record['exit_code'] != 0 or
                record.get('variant') not in expected for record in records)):
        return False
    for variant in expected:
        artifact, cache = ARTIFACT_VARIANTS[variant]
        if ('--out:' + str(work / artifact) not in commands[variant] or
                '--nimcache:' + str(work / cache) not in commands[variant]):
            return False
        invocations = [record for record in records if record['variant'] == variant]
        units = [record['unit'] for record in invocations
                 if record['unit']['kind'] == 'nim-generated-c']
        if not units or any(unit['variant'] != cache for unit in units):
            return False
        links = [record for record in invocations if record['unit']['kind'] == 'link-or-probe'
                 and record['argv'].count('-o') == 1
                 and record['argv'].index('-o') + 1 < len(record['argv'])
                 and record['argv'][record['argv'].index('-o') + 1] in (artifact, str(work / artifact))]
        if len(links) != 1:
            return False
    return True


def collect_artifact_receipts(row: dict, work: Path, settled: bool) -> None:
    row['manual_artifacts'] = {}
    if not settled:
        return
    for variant, (leaf, _) in ARTIFACT_VARIANTS.items():
        receipt = work / ('manual-artifact-' + variant + '.json')
        artifact = work / leaf
        if not direct_record_file(receipt):
            continue
        try:
            data = json.loads(snapshot_text(receipt))
            if (not isinstance(data, dict) or data.get('variant') != variant or
                    data.get('artifact') != leaf or not direct_record_file(artifact)):
                raise ValueError('invalid artifact receipt')
            info = artifact.stat()
            if (stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1 or
                    not 64 <= info.st_size <= 16 * 1024 * 1024 or
                    data.get('size') != info.st_size):
                raise ValueError('invalid artifact metadata')
            with artifact.open('rb') as stream:
                digest = hashlib.file_digest(stream, 'sha256').hexdigest()
            if data.get('sha256') != digest:
                raise ValueError('artifact digest mismatch')
            row['manual_artifacts'][variant] = data
        except (OSError, ValueError) as error:
            row.setdefault('manual_artifact_errors', {})[variant] = str(error)


def compiler_evidence(work: Path, inputs: dict[str, str], generated: dict | None = None,
                      *, settled: bool = True):
    for record in compiler_record_dirs(work):
        argv_file = record / 'argv.nul'
        stderr = record / 'stderr.log'
        exit_file = record / 'exit.status'
        argv = []
        if direct_record_file(argv_file):
            raw = argv_file.read_bytes()
            if raw.endswith(b'\0'):
                argv = [os.fsdecode(arg) for arg in raw[:-1].split(b'\0')]
        exit_code = None
        if direct_record_file(exit_file):
            with exit_file.open('rb') as stream:
                status = stream.read(5)
            if re.fullmatch(rb'(?:0|[1-9][0-9]{0,2})\n', status) and int(status) <= 255:
                exit_code = int(status)
        suppression = [arg for arg in argv[1:] if arg == '-w' or arg.startswith('-Wno-')
                       or arg == '-Wfatal-errors'
                       or (arg.startswith('-fmax-errors=') and arg != '-fmax-errors=0')]
        unit = compiler_unit(argv, work, inputs, generated)
        complete = bool(argv and argv[0] == '/usr/bin/gcc' and direct_record_file(stderr)
                        and exit_code is not None and not suppression
                        and unit['kind'] not in ('unknown', 'unclassified-c')
                        and '-Wall' in argv and '-fmax-errors=0' in argv)
        evidence = {'id': record.name, 'argv': argv, 'unit': unit,
                    'stderr_log': str(stderr), 'exit_code': exit_code,
                    'suppression_flags': suppression, 'complete': complete}
        if unit['kind'] == 'nim-generated-c':
            # Only exact compiler argv cache members, never arbitrary #line
            # paths or inferred basenames. Do not read from a live writer.
            path = work / unit['path']
            retained = settled and not path.parent.is_symlink() and direct_record_file(path)
            evidence['generated_source_retained'] = retained
            if retained:
                with path.open('rb') as stream:
                    evidence['generated_source_sha256'] = hashlib.file_digest(stream, 'sha256').hexdigest()
        variant_file = record / 'variant'
        if direct_record_file(variant_file):
            with variant_file.open('rb') as stream:
                raw_variant = stream.read(10)
            if raw_variant in (b'release\n', b'audit\n', b'contract\n'):
                evidence['variant'] = raw_variant.decode('ascii').strip()
        yield evidence, stderr


def annotate_eqcopy_colontmp_signature(diagnostics: list[dict], record: dict) -> None:
    """Classify exact Nim-generated eqcopy temporary diagnostics.

    The signature records provenance for audit reporting and never removes the
    warning from raw diagnostics or strict-diagnostics accounting.
    """
    unit = record.get('unit', {})
    if unit.get('kind') != 'nim-generated-c':
        return
    context_pattern = re.compile(r"In function 'eqcopy__u\d+__[A-Za-z0-9_]+'")
    message_pattern = re.compile(
        r"variable 'colontmp_(?:_\d+)?' set but not used "
        r"\[-Wunused-but-set-variable=?\]")
    for diagnostic in diagnostics:
        if (diagnostic.get('severity') == 'warning'
                and diagnostic.get('phase') == 'c-compiler'
                and diagnostic.get('category') == '-Wunused-but-set-variable'
                and context_pattern.fullmatch(diagnostic.get('c_context', ''))
                and message_pattern.fullmatch(diagnostic.get('message', ''))):
            diagnostic['root_cause_signature'] = {
                'id': 'nim-eqcopy-variant-colontmp-unused',
                'status': 'upstream-nim-codegen-signature',
            }


def annotate_authored_source_note_attribution(diagnostics: list[dict], record: dict) -> None:
    """Attribute authored-module C warnings whose GCC note points to authored Nim source.

    GCC can report the use/return site of an authored Nim function through an
    inlined stdlib #line (such as system.nim or iterators.nim) while emitting
    the paired declaration note on the authored .nim source. Record that
    attribution without mutating raw compiler locations or waiving diagnostics.
    """
    unit = record.get('unit', {})
    unit_name = Path(unit.get('path', '')).name
    if unit.get('kind') != 'nim-generated-c' or not unit_name.startswith('@m'):
        return
    for index, diagnostic in enumerate(diagnostics):
        if (diagnostic.get('severity') != 'warning'
                or diagnostic.get('phase') != 'c-compiler'
                or diagnostic.get('origin') == 'source'
                or diagnostic.get('category') not in ACTIONABLE_NIM_C_WARNINGS
                or diagnostic.get('root_cause_signature', {}).get('id')
                == 'nim-eqcopy-variant-colontmp-unused'):
            continue
        context = diagnostic.get('c_context')
        if not context:
            continue
        for note in diagnostics[index + 1:]:
            if note.get('severity') != 'note' or note.get('c_context') != context:
                break
            if (note.get('phase') == 'c-compiler'
                    and note.get('origin') == 'source'
                    and note.get('location_kind') == 'nim-line-map'
                    and note.get('source')):
                diagnostic['authored_note_attribution'] = {
                    'source': note['source'],
                    'line': note.get('line'),
                    'log_line': note.get('log_line'),
                    'message': note.get('message'),
                }
                break


def annotate_thread_macro_signature(diagnostics: list[dict], record: dict, work: Path) -> None:
    """Recognize the recorded Nim pthread header conflict without waiving it.

    A generated filename or macro name alone is not root-cause evidence.
    Require an exact --threads:on release translation unit (help-gtk or
    webapp-manager), the emitted empty definition and GCC's adjacent
    previous-definition note from nimbase.h. Treat this as a signature for
    investigation, not an upstream exemption.
    """
    unit = record['unit']
    if (record.get('variant') != 'release' or unit.get('kind') != 'nim-generated-c'
            or unit.get('path') not in ('cache-release/@pstd@stypedthreads.nim.c',
                                        'cache-release/@mapplication.nim.c',
                                        'cache-release/@mmanager_main.nim.c')):
        return
    paths = (unit['path'], str(work / unit['path']))
    for warning, previous in zip(diagnostics, diagnostics[1:]):
        if (warning.get('severity') != 'warning'
                or warning.get('category') != '_GNU_SOURCE redefined'
                or warning.get('phase') != 'c-compiler'
                or warning.get('path') not in paths
                or previous.get('severity') != 'note'
                or previous.get('phase') != 'c-compiler'
                or previous.get('path') != str(NIM_LIBRARY / 'nimbase.h')
                or previous.get('message') != 'this is the location of the previous definition'):
            continue
        def definition(item, value):
            # Match the diagnostic's own numbered source excerpt, not a file
            # named by compiler output. Never follow a diagnostic path.
            pattern = (r'\s*' + str(item.get('line')) + r'\s*\|\s*#\s*define\s+_GNU_SOURCE'
                       + value + r'\s*')
            return any(re.fullmatch(pattern, line) for line in item['details'])
        if definition(warning, '') and definition(previous, r'\s+1'):
            warning['root_cause_signature'] = {
                'id': 'nim-thread-gnu-source-redefinition',
                'previous_definition': {
                    'path': previous['path'], 'line': previous['line'],
                    'log_line': previous['log_line']},
                'status': 'upstream-header-conflict-signature',
            }


def host_suite_codename(os_release: Path = Path('/etc/os-release')) -> str | None:
    try:
        content = os_release.read_text(encoding='utf-8')
    except OSError:
        return None
    for line in content.splitlines():
        if line.startswith('VERSION_CODENAME='):
            value = line.split('=', 1)[1].strip().strip('"').strip("'").lower()
            return value if re.fullmatch(r'[a-z0-9][a-z0-9._-]*', value) else None
    return None


def annotate_abi_floor_mismatch(row: dict, target_suite: str,
                                host_codename: str | None) -> bool:
    """Annotate host-suite pkg-config ABI floor failures without waiving them."""
    if (row.get('status') != 'failed' or not host_codename or not target_suite
            or host_codename == target_suite):
        return False
    pattern = re.compile(
        r'Native dependency error:\s+(\S+)\s+requires\s+>=\s+([^;\s]+);\s+'
        r'pkg-config detected\s+([^\s;]+)')
    matches = []
    for diagnostic in row.get('diagnostics', []):
        text = diagnostic.get('message', '')
        match = pattern.search(text)
        if match and match.group(3) != 'unavailable':
            entry = {'package': match.group(1),
                     'required': match.group(2),
                     'detected': match.group(3)}
            if entry not in matches:
                matches.append(entry)
    if not matches:
        return False
    row['host_suite_codename'] = host_codename
    row['abi_floor_mismatch'] = True
    row['abi_floor_details'] = matches
    return True


def collect_diagnostics(row: dict, logs: Path, work: Path,
                        inputs: dict[str, str], *, expect_retained_c: bool = False) -> None:
    diagnostics = []
    for name in ('plan.stderr', 'compile.log'):
        log = logs / name
        if log.is_file():
            diagnostics.extend(parse_diagnostics(snapshot_lines(log), work=work,
                                                 inputs=inputs, log=str(log)))
    provenance = work / 'manual-provenance.json'
    generated = {}
    if 'owner' in row and direct_record_file(provenance):
        try:
            data = json.loads(snapshot_text(provenance))
            if not isinstance(data, dict):
                raise ValueError('invalid provenance document')
            row['build_provenance'] = data
        except (OSError, ValueError) as error:
            row['build_provenance_error'] = str(error)
            row.pop('build_provenance', None)
        generated = row.get('build_provenance', {}).get('generated_inputs', {})
        if not generated:
            # Backward-compatible reading of the previous report schema.
            generated = {name: {'kind': 'nim', 'sha256': digest,
                                 'generator': 'scripts/native/build-waybar-run.py:prepare_native_inputs'}
                         for name, digest in row.get('build_provenance', {}).get('generated_nim_inputs', {}).items()}
    compiler_records = []
    settled = row['status'] != 'outcome-unknown'
    for record, stderr in compiler_evidence(work, inputs, generated, settled=settled):
        compiler_records.append(record)
        if direct_record_file(stderr):
            captured = parse_diagnostics(snapshot_lines(stderr), work=work,
                                         inputs=inputs, log=str(stderr),
                                         isolated_compiler=True)
            annotate_eqcopy_colontmp_signature(captured, record)
            annotate_authored_source_note_attribution(captured, record)
            if settled and row.get('owner') in ('help-gtk', 'webapp-manager'):
                annotate_thread_macro_signature(captured, record, work)
            for diagnostic in captured:
                diagnostic['compiler_invocation'] = record['id']
                diagnostic['compiler_unit'] = record['unit']
            diagnostics.extend(captured)
    if 'owner' in row:
        row['compiler_invocations'] = compiler_records
        row['compiler_provenance_complete'] = settled and bool(compiler_records) and all(
            record['complete'] for record in compiler_records)
        generated_c = [record for record in compiler_records if record['unit']['kind'] == 'nim-generated-c']
        row['generated_c_retention_required'] = expect_retained_c
        row['generated_c_retention_complete'] = bool(generated_c) and all(
            record.get('generated_source_retained') for record in generated_c)
        for diagnostic in diagnostics:
            if diagnostic['origin'] != 'other' or not diagnostic.get('path'):
                continue
            leaf = Path(diagnostic['path'])
            if leaf.is_absolute():
                try:
                    leaf = leaf.relative_to(work)
                except ValueError:
                    continue
            name = leaf.as_posix()
            if '..' not in leaf.parts and name in generated:
                # Preserve the v1 origin for report consumers, expose the exact
                # generated location separately from the root-cause judgment.
                diagnostic['location_origin'] = 'generated-input'
                diagnostic['generated_input'] = {
                    'owner': row['owner'], 'path': name, **generated[name]}
        row['nim_commands'] = {}
        for variant in ('release', 'audit', 'contract'):
            command = work / ('nim-command-' + variant + '.json')
            if direct_record_file(command):
                try:
                    argv = json.loads(snapshot_text(command))
                    if not isinstance(argv, list) or not all(isinstance(arg, str) for arg in argv):
                        raise ValueError('invalid Nim command document')
                    row['nim_commands'][variant] = argv
                except (OSError, ValueError) as error:
                    row.setdefault('nim_command_errors', {})[variant] = str(error)
    if 'expected_variants' in row:
        collect_artifact_receipts(row, work, settled)
        row['variant_evidence_complete'] = settled and variant_evidence(row, work)
    row['diagnostics'] = diagnostics
    row['diagnostics_by_origin'] = diagnostics_by_origin(diagnostics)
    if row['status'] == 'outcome-unknown':
        row['diagnostics_provisional'] = True
    row['diagnostic_counts'] = {level: sum(d['severity'] == level for d in diagnostics)
                                for level in DIAGNOSTIC_LEVELS}
    if row['status'] != 'passed' and not row['diagnostic_counts']['error']:
        # A nonzero exit is still a failure when the format is unknown.
        row['failure_output'] = {
            str(logs / name): snapshot_text(logs / name)
            for name in ('plan.stderr', 'compile.log') if (logs / name).is_file()
        }
        for record in compiler_records:
            stderr = Path(record['stderr_log'])
            if direct_record_file(stderr):
                row['failure_output'][str(stderr)] = snapshot_text(stderr)
        failed_log = row.get('failure_log')
        if failed_log and failed_log not in row['failure_output']:
            # StageFailure paths come only from the private staging invocation,
            # never from parsing arbitrary compiler or subprocess output.
            path = Path(failed_log)
            if path.is_file():
                row['failure_output'][failed_log] = snapshot_text(path)


def failure_fields(error) -> dict:
    fields = {'reason': str(error)}
    if isinstance(error, StageFailure):
        fields.update(returncode=error.returncode, timed_out=error.timed_out,
                      failure_log=str(error.log))
    elif isinstance(error, RenderFailure):
        fields.update(error.fields, reason=str(error), source=error.member)
        # Native rows already have an owner identity; do not overwrite a Lua
        # row's source identity with a shared renderer input identity.
        fields['failure_source'] = fields.pop('source')
    elif isinstance(error, subprocess.CalledProcessError):
        fields['returncode'] = error.returncode
    elif isinstance(error, subprocess.TimeoutExpired):
        fields['timed_out'] = True
    return fields


def setup_diagnostics(root: Path) -> list[dict]:
    diagnostics = []
    for log in sorted((*root.glob('*.version.log'), *root.glob('renderer-logs/*.log'))):
        diagnostics.extend(parse_diagnostics(snapshot_lines(log), work=root / 'render-input',
                                             inputs={}, log=str(log)))
    return diagnostics


def publish_matrix_report(root: Path, data: dict, *, final=False) -> None:
    rows = data.get('results', []) + data.get('lua_results', [])
    if final and 'setup_diagnostics' not in data:
        data['setup_diagnostics'] = setup_diagnostics(root)
    setup = data.get('setup_diagnostics', [])
    counts = dict.fromkeys(DIAGNOSTIC_LEVELS, 0)
    for row in rows:
        row_counts = row.get('diagnostic_counts')
        if row_counts:
            for level in DIAGNOSTIC_LEVELS:
                counts[level] += row_counts.get(level, 0)
    for item in setup:
        counts[item['severity']] += 1
    # Keep every diagnostic and its original severity. The origin breakdown
    # distinguishes source fixes from compiler/library issues, without waiving
    # warnings or weakening the existing strict-diagnostics contract.
    origins = diagnostics_by_origin(setup)
    for row in rows:
        row_origins = row.get('diagnostics_by_origin')
        if row_origins is None:
            row_origins = diagnostics_by_origin(row.get('diagnostics', []))
        for origin, levels in row_origins.items():
            for level, count in levels.items():
                origins[origin][level] += count
    expected = len(data.get('expected_owners', [])) + len(data.get('expected_lua_sources', []))
    warning_categories = dict.fromkeys(AUDIT_WARNING_CATEGORIES, 0)
    warning_categories['other'] = 0
    actionable_summary = {
        'nim_errors': 0,
        'nim_warnings': 0,
        'nim_hints': 0,
        'authored_c_errors': 0,
        'authored_c_warnings': 0,
        'actionable_nim_source_c_warnings': 0,
        'upstream_nim_codegen_warnings': 0,
    }
    for diagnostic in itertools.chain(setup, *(row.get('diagnostics', ()) for row in rows)):
        severity = diagnostic.get('severity')
        phase = diagnostic.get('phase')
        origin = diagnostic.get('origin', 'other')
        location_kind = diagnostic.get('location_kind')
        category = diagnostic.get('category')
        if '_GNU_SOURCE' in diagnostic.get('message', '') and 'redefined' in diagnostic.get('message', ''):
            category = '_GNU_SOURCE redefined'
        if phase == 'nim':
            if severity == 'error':
                actionable_summary['nim_errors'] += 1
            elif severity == 'warning':
                actionable_summary['nim_warnings'] += 1
            elif severity == 'hint':
                actionable_summary['nim_hints'] += 1
        elif origin == 'source' and location_kind == 'c-location':
            if severity == 'error':
                actionable_summary['authored_c_errors'] += 1
            elif severity == 'warning':
                actionable_summary['authored_c_warnings'] += 1
        if severity != 'warning':
            continue
        warning_categories[category if category in warning_categories else 'other'] += 1
        if (diagnostic.get('root_cause_signature', {}).get('id')
                == 'nim-eqcopy-variant-colontmp-unused'):
            actionable_summary['upstream_nim_codegen_warnings'] += 1
        elif ((origin == 'source' and location_kind == 'nim-line-map'
               and category not in UPSTREAM_NIM_C_WARNINGS)
              or (diagnostic.get('authored_note_attribution')
                  and category in ACTIONABLE_NIM_C_WARNINGS)):
            actionable_summary['actionable_nim_source_c_warnings'] += 1
        elif (not (origin == 'source' and location_kind == 'c-location')
              and (origin in ('nim-library', 'nim-generated-c')
                   or category in UPSTREAM_NIM_C_WARNINGS)):
            actionable_summary['upstream_nim_codegen_warnings'] += 1
    expected_lua = len(data.get('expected_lua_sources', []))
    lua_rows = data.get('lua_results', [])
    lua_passed = sum(row.get('status') == 'passed' for row in lua_rows)
    if data.get('lua_requested') is False or (expected_lua == 0 and not lua_rows):
        lua_validation = 'skipped (--lua not passed)'
    else:
        lua_validation = f'{lua_passed}/{expected_lua} passed'
    data['lua_validation'] = lua_validation
    data['summary'] = dict(expected=expected, attempted=len(rows),
                           passed=sum(row['status'] == 'passed' for row in rows),
                           failed=sum(row['status'] == 'failed' for row in rows),
                           outcome_unknown=sum(row['status'] == 'outcome-unknown' for row in rows),
                           unattempted=max(0, expected-len(rows)), diagnostics=counts,
                           diagnostics_by_origin=origins, warning_categories=warning_categories,
                           actionable_summary=actionable_summary,
                           lua_validation=lua_validation)
    # Binary admission and diagnostic policy are independent outcomes.
    # A successful ELF is not a compilation failure when strict mode rejects
    # a warning. A nonzero compiler exit remains a failure in every mode.
    summary = data['summary']
    if data.get('status') == 'outcome-unknown' or summary['outcome_unknown']:
        data['compilation_status'] = 'outcome-unknown'
    elif summary['failed']:
        data['compilation_status'] = 'failed'
    elif expected and summary['passed'] == expected:
        data['compilation_status'] = 'passed'
    elif summary['attempted']:
        data['compilation_status'] = 'incomplete'
    else:
        data['compilation_status'] = 'not-started'
    if data['compilation_status'] != 'passed':
        data['diagnostic_status'] = 'incomplete'
    elif any(counts[level] for level in ('error', 'warning', 'hint')):
        data['diagnostic_status'] = 'issues'
    elif data.get('compiler_evidence_format') in ('per-gcc-invocation-v2', 'per-gcc-invocation-v3') and any(
            not row.get('compiler_provenance_complete') or
            not row.get('build_provenance') or row.get('build_provenance_error') or
            not row.get('nim_commands') or row.get('nim_command_errors') or
            not row['build_provenance'].get('dependency_probes_complete') or
            (row.get('generated_c_retention_required') and not row.get('generated_c_retention_complete')) or
            (data.get('compiler_evidence_format') == 'per-gcc-invocation-v3' and
             not row.get('variant_evidence_complete'))
            for row in data.get('results', [])):
        data['diagnostic_status'] = 'incomplete'
    else:
        data['diagnostic_status'] = 'clean'
    report(root / 'report.json', data, durable=final)
    if not final:
        return
    fd, name = tempfile.mkstemp(prefix='.report-text-', dir=root)
    temporary = Path(name)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            def emit(line=''):
                stream.write(str(line) + '\n')

            def show_diagnostics(diagnostics):
                for diagnostic in diagnostics:
                    source = diagnostic.get('source') or diagnostic.get('path', '')
                    if diagnostic.get('line') is not None:
                        source += ':' + str(diagnostic['line'])
                    if diagnostic.get('column') is not None:
                        source += ':' + str(diagnostic['column'])
                    emit(f"  {diagnostic['severity'].upper()} {source}: {diagnostic['message']}")
                    emit(f"    Phase: {diagnostic.get('phase', 'build-tool')}; "
                         f"Origin: {diagnostic.get('origin', 'other')}; "
                         f"Log: {diagnostic['log']}:{diagnostic['log_line']}")
                    if diagnostic.get('location_kind'):
                        emit(f"    Location: {diagnostic['location_kind']}")
                    if diagnostic.get('c_context'):
                        emit(f"    GCC context: {diagnostic['c_context']}")
                    if diagnostic.get('root_cause_signature'):
                        emit(f"    Root-cause signature: {diagnostic['root_cause_signature']}")
                    if diagnostic.get('authored_note_attribution'):
                        emit(f"    Authored note attribution: {diagnostic['authored_note_attribution']}")
                    if diagnostic.get('generated_input'):
                        emit(f"    Generated input: {diagnostic['generated_input']}")
                    for detail in diagnostic['details']:
                        emit(detail)

            emit('Native Nim / LuaJIT compilation report')
            for key in ('status', 'compilation_status', 'diagnostic_status', 'lua_validation',
                        'scope', 'suite', 'host_suite_codename', 'profile', 'architecture',
                        'source_fingerprint', 'setup_stage', 'hide_gcc_warnings',
                        'reason', 'failure_source'):
                if key in data:
                    emit(f'{key}: {data[key]}')
            emit('Summary: ' + json.dumps(data['summary'], sort_keys=True))
            emit('Actionable summary: ' + json.dumps(data['summary']['actionable_summary'], sort_keys=True))
            for tool, version in data.get('toolchain_versions', {}).items():
                emit(f'Toolchain {tool}: {version}')
            for tool, failure in data.get('toolchain_probe_failures', {}).items():
                emit(f'Toolchain {tool} failed: {json.dumps(failure, sort_keys=True)}')
            if data.get('failure_log'):
                emit('Setup failure log: ' + data['failure_log'])
            for log, output in data.get('failure_output', {}).items():
                emit(f'Setup failure output ({log}):')
                emit(output)
            if setup:
                emit('\nShared setup diagnostics')
                show_diagnostics(setup)
            for row in rows:
                emit()
                emit(f"[{row['status'].upper()}] {row.get('owner', row.get('source'))}")
                for key in ('target_identity', 'stage', 'elapsed_seconds', 'returncode',
                            'timed_out', 'reason', 'failure_source', 'failure_log', 'logs',
                            'host_suite_codename', 'abi_floor_mismatch', 'abi_floor_details',
                            'diagnostic_counts', 'diagnostics_by_origin', 'diagnostics_provisional',
                            'compiler_provenance_complete', 'generated_c_retention_complete',
                            'generated_c_retention_required', 'expected_variants',
                            'variant_evidence_complete', 'manual_artifacts', 'manual_artifact_errors'):
                    if key in row:
                        emit(f'  {key}: {row[key]}')
                if row.get('abi_floor_mismatch'):
                    details = ', '.join(
                        f"{d['package']} >= {d['required']} (detected {d['detected']})"
                        for d in row.get('abi_floor_details', []))
                    emit(f"  ABI floor note: host suite '{row.get('host_suite_codename')}' is below "
                         f"target '{data.get('suite')}' ({details}); build in a Debian "
                         f"{data.get('suite')} environment.")
                diagnostics = row.get('diagnostics', [])
                for origin in ('source', 'other', 'nim-generated-c', 'nim-library'):
                    group = [d for d in diagnostics if d.get('origin', 'other') == origin]
                    if group:
                        emit(f'  {origin} diagnostics ({len(group)}):')
                        show_diagnostics(group)
                for log, output in row.get('failure_output', {}).items():
                    emit(f'  Unclassified failure output ({log}):')
                    emit(output)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, root / 'report.txt')
    finally:
        temporary.unlink(missing_ok=True)


def finish_problem(root: Path | None, status: str, reason: str, *, error=None) -> None:
    if root is None:
        return
    path = root / 'report.json'
    try:
        data = json.loads(path.read_text(encoding='utf-8')) if path.exists() else {}
        if error is not None:
            data.update(failure_fields(error))
        data.update(status=status, reason=reason)
        if data.get('failure_log'):
            log = Path(data['failure_log'])
            if log.is_file():
                data['failure_output'] = {str(log): snapshot_text(log)}
        publish_matrix_report(root, data, final=True)
    except (OSError, ValueError) as error:
        print(f'Could not finalize report: {error}', file=sys.stderr)


def load_source(suite: str, profile: str):
    # Reuse the pure source capture and class compiler. Work against current
    # authored bytes, not possibly stale generated payload.tar.gz files.
    with SourceCapture(ROOT) as capture:
        source, compiler_inputs = capture.read()
        require_lifecycle_embedding(source)
        source = payload_source_inputs(source)
        digests = {name: sha(data) for name, data in source.items()}
        compiled, _, _ = compile_classes(source, digests)
        capture.verify()
    member = f'catalog/compiled/{suite}/profiles/desktop/{profile}.env'
    if member not in compiled:
        choices = sorted(path.rsplit('/', 1)[-1].removesuffix('.env')
                         for path in compiled if path.startswith(f'catalog/compiled/{suite}/profiles/desktop/')
                         and path.endswith('.env'))
        raise ValueError('unknown desktop profile; available: ' + ', '.join(choices))
    profile_values: dict[str, str] = {}
    assignment_data(compiled[member].decode(), profile_values, {}, member, literals=True)
    fingerprint = hashlib.sha256()
    for name, digest in sorted(digests.items()):
        fingerprint.update(f'{digest}  {name}\n'.encode())
    for name, data in sorted(compiler_inputs.items()):
        fingerprint.update(f'{sha(data)}  {name}\n'.encode())
    return source, profile_values, fingerprint.hexdigest()


def dependencies(recipe: bytes, suite: str) -> list[str]:
    tree = ast.parse(recipe)
    assignments = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            name = node.targets[0].id
            if name in ('NATIVE_PKGCONFIG', 'APPEARANCE_PKGCONFIG', 'CALENDAR_CANDIDATES',
                        'WEBAPP_CANDIDATES', 'PKGCONFIG_PACKAGES'):
                if name in assignments:
                    raise ValueError('duplicate native pkg-config inventory')
                assignments[name] = ast.literal_eval(node.value)
    if len(assignments) != 5:
        raise ValueError('native pkg-config inventory changed')
    names = {package for key in ('NATIVE_PKGCONFIG', 'APPEARANCE_PKGCONFIG')
             for packages in assignments[key].values() for package in packages}
    names.update(package for entry in assignments['CALENDAR_CANDIDATES'].values() for package in entry[2])
    if suite == 'forky':
        names.update(package for entry in assignments['WEBAPP_CANDIDATES'].values() for package in entry[2])
    help_functions = [node for node in tree.body if isinstance(node, ast.FunctionDef)
                      and node.name == 'help_pkgconfig']
    if len(help_functions) != 1 or len(help_functions[0].body) != 1 or not isinstance(help_functions[0].body[0], ast.For):
        raise ValueError('Help pkg-config inventory changed')
    names.update(package for package, _ in ast.literal_eval(help_functions[0].body[0].iter))
    package_map = assignments['PKGCONFIG_PACKAGES']
    missing = names - package_map.keys()
    if missing:
        raise ValueError('unmapped Debian build dependencies: ' + ', '.join(sorted(missing)))
    packages = CORE_PACKAGES | {package_map[name] for name in names}
    if 'libbpf' in names:
        packages.update((
            'clang-21/trixie-backports' if suite == 'trixie' else 'clang-21',
            'llvm-21/trixie-backports' if suite == 'trixie' else 'llvm-21',
            'libelf-dev',
        ))
    # Match the installer's package-specific backports policy for Nim only.
    packages.add('nim/trixie-backports' if suite == 'trixie' else 'nim')
    return sorted(packages)


# APT's --no-remove also rejects ordinary versioned library replacement. Admit
# only a narrowly verified Perl ABI transition, not arbitrary package removal.
APT_PACKAGE = r'[a-z0-9][a-z0-9+.-]*(?::[a-z0-9][a-z0-9-]*)?'
APT_INSTALL = re.compile(r'^Inst\s+(' + APT_PACKAGE + r')(?:\s+\[([^\]\n]+)\])?\s+\(([^\s)]+)(?=\s|\))')
APT_REMOVE = re.compile(r'^Remv\s+(' + APT_PACKAGE + r')\s+\[([^\]\n]+)\](?:\s|$)')
PERL_VERSIONED = re.compile(r'(libperl|perl-modules-)([0-9]+)\.([0-9]+)')


def perl_abi(version: str) -> tuple[int, int]:
    # Debian versions may include an epoch, revision and pre-release suffix.
    match = re.match(r'^(?:[0-9]+:)?([0-9]+)\.([0-9]+)(?=$|[.~+\-])', version)
    if match is None:
        raise ValueError('cannot identify Perl ABI from Debian version: ' + version)
    return int(match.group(1)), int(match.group(2))


def apt_package_identity(package: str, architecture: str) -> tuple[str, str]:
    name, separator, qualifier = package.partition(':')
    # apt-get omits the native architecture and usually omits :all. Treat
    # versioned Perl modules as architecture-independent when unqualified.
    if not separator:
        qualifier = 'all' if name.startswith('perl-modules-') else architecture
    return name, qualifier


def validate_apt_plan(plan: str, architecture: str) -> list[str]:
    """Return the permitted old Perl packages, or reject an unsafe plan.

    This is a conservative check of apt-get's simulation, not an atomic
    authorization of the later APT transaction. The real transaction remains
    interactive. Unknown removals, purges and unproven transitions fail closed.
    """
    installs: dict[tuple[str, str], tuple[str | None, str]] = {}
    removals: dict[tuple[str, str], tuple[str, str]] = {}
    counts = []
    for raw in plan.splitlines():
        line = raw.strip()
        if line.startswith('Inst '):
            match = APT_INSTALL.match(line)
            if match is None:
                raise ValueError('unrecognized APT install record: ' + line)
            package, previous, version = match.groups()
            identity = apt_package_identity(package, architecture)
            if identity in installs:
                raise ValueError('duplicate APT install record: ' + package)
            installs[identity] = previous, version
        elif line.startswith('Remv '):
            match = APT_REMOVE.match(line)
            if match is None:
                raise ValueError('unrecognized APT removal record: ' + line)
            package, previous = match.groups()
            identity = apt_package_identity(package, architecture)
            if identity in removals:
                raise ValueError('duplicate APT removal record: ' + package)
            removals[identity] = package, previous
        elif line.startswith('Purg '):
            raise ValueError('APT proposes a package purge; refusing the transaction: ' + line)
        # Support traditional apt-get output and the newer summary format.
        summary = re.match(r'^[0-9]+ upgraded, .*?\b([0-9]+) to remove(?:\b|\.)', line)
        if summary is None:
            summary = re.search(r'\bRemoving:\s*([0-9]+)\b', line)
        if summary is not None:
            counts.append(int(summary.group(1)))
    if counts and any(count != len(removals) for count in counts):
        raise ValueError('APT removal summary does not match the simulated package records')
    if not removals:
        return []
    if not counts:
        raise ValueError('cannot verify the number of proposed APT removals')
    if set(installs) & set(removals):
        raise ValueError('APT proposes both installation and removal of the same package identity')

    # Both the Perl interpreter and its essential base package must remain
    # installed and move forward to the same ABI in the simulated transaction.
    core = [installs.get((name, architecture)) for name in ('perl', 'perl-base')]
    if any(entry is None or entry[0] is None for entry in core):
        raise ValueError('package removals require a verified Perl and perl-base ABI upgrade')
    old_abi = perl_abi(core[0][0])
    new_abi = perl_abi(core[0][1])
    if (new_abi <= old_abi or perl_abi(core[1][0]) != old_abi
            or perl_abi(core[1][1]) != new_abi):
        raise ValueError('Perl and perl-base do not have a matching forward ABI transition')
    abi_name = f'{new_abi[0]}.{new_abi[1]}'
    new_library = 'libperl' + abi_name
    new_modules = 'perl-modules-' + abi_name

    def require_replacement(name: str, arch: str) -> None:
        entry = installs.get((name, arch))
        if entry is None or perl_abi(entry[1]) != new_abi:
            raise ValueError('missing matching Perl ABI replacement: ' + name + ':' + arch)

    # The complete native replacement must be present in the plan even if
    # apt-get happens to remove only one of the two old versioned packages.
    require_replacement(new_library, architecture)
    require_replacement(new_modules, 'all')
    for (name, arch), (package, previous) in removals.items():
        match = PERL_VERSIONED.fullmatch(name)
        if match is None:
            raise ValueError('APT proposes an unrelated package removal: ' + package)
        family, major, minor = match.groups()
        if (int(major), int(minor)) != old_abi or perl_abi(previous) != old_abi:
            raise ValueError('removal does not belong to the old Perl ABI: ' + package)
        if family == 'libperl':
            if arch != architecture:
                # Multiarch transitions require a matching library for that
                # architecture as well; do not silently remove foreign ABIs.
                require_replacement(new_library, arch)
        elif arch != 'all':
            raise ValueError('unexpected architecture for Perl modules: ' + package)
    return sorted(package for package, _ in removals.values())


def apt_plan_is_noop(plan: str) -> bool:
    """Recognize an explicit zero-change simulation, never infer from silence.

    APT prints the same package inventory during a real no-op transaction.
    Avoid running that transaction again only when the simulation proves that
    there is nothing to install, upgrade, configure, purge or remove.
    """
    lines = plan.splitlines()
    if any(re.match(r'^\s*(?:Inst|Conf|Remv|Purg)\s', line) for line in lines):
        return False
    if any(re.search(r'\b[1-9][0-9]* not fully installed or removed\b', line)
           for line in lines):
        return False
    classic = [re.fullmatch(r'\s*(\d+) upgraded, (\d+) newly installed, '
                            r'(\d+) to remove and \d+ not upgraded\.?\s*', line)
               for line in lines]
    classic = [match for match in classic if match is not None]
    modern = [re.fullmatch(r'\s*Upgrading:\s*(\d+),\s*Installing:\s*(\d+),'
                           r'\s*Removing:\s*(\d+),\s*Not Upgrading:\s*\d+\s*', line)
              for line in lines]
    summaries = classic + [match for match in modern if match is not None]
    return bool(summaries) and all(match.groups() == ('0', '0', '0') for match in summaries)


def install_dependencies(packages: list[str], refresh: bool) -> None:
    if not Path('/usr/bin/sudo').is_file():
        raise ValueError('sudo is required for dependency installation; install prerequisites manually and use --no-install-deps')
    if not Path('/usr/bin/apt-get').is_file() or not Path('/usr/bin/dpkg').is_file():
        raise ValueError('APT/dpkg is required for dependency installation; install prerequisites manually and use --no-install-deps')
    apt = ['/usr/bin/apt-get', '-o', 'Acquire::Retries=2', '-o', 'Acquire::http::Timeout=30',
           '-o', 'Acquire::https::Timeout=30', '-o', 'DPkg::Lock::Timeout=60',
           '-o', 'Acquire::AllowInsecureRepositories=false',
           '-o', 'APT::Get::AllowUnauthenticated=false',
           '-o', 'APT::Get::Assume-Yes=false', '-o', 'APT::Get::Assume-No=false',
           '-o', 'APT::Get::allow-remove-essential=false',
           '-o', 'APT::Get::allow-downgrades=false',
           '-o', 'APT::Get::allow-change-held-packages=false',
           '-o', 'APT::Get::AutomaticRemove=false', '-o', 'APT::Get::Purge=false']
    # Make the simulation and actual transaction use the same privileged APT
    # configuration. Only APT itself is elevated, never the source renderer
    # or compiler. Explicitly select a stable locale for plan parsing.
    env = os.environ.copy()
    env.update(LC_ALL='C', LANG='C', LANGUAGE='C')
    sudo = ['/usr/bin/sudo']
    if refresh:
        print('Refreshing configured APT indexes (no source or pin edits).', flush=True)
        subprocess.run([*sudo, *apt, 'update'], check=True, env=env)
    transaction = ['--no-install-recommends', '--no-install-suggests', 'install', *packages]
    architecture = subprocess.check_output(['/usr/bin/dpkg', '--print-architecture'],
                                           env=env, text=True, timeout=15).strip()
    if not re.fullmatch(r'[a-z0-9][a-z0-9-]*', architecture):
        raise ValueError('cannot identify native Debian architecture')
    print('APT build-prerequisite plan (no full upgrade or automatic removals):', flush=True)
    # Do NOT use --no-remove for simulation. It prevents examining an otherwise
    # legitimate versioned replacement. --simulate never changes packages.
    subprocess.run([*sudo, '-v'], check=True, env=env)
    simulated = subprocess.run([*sudo, *apt, '-o', 'APT::Get::Remove=true',
                                '--simulate', *transaction], env=env,
                               stdout=subprocess.PIPE, text=True, encoding='utf-8',
                               errors='replace', timeout=120, check=False)
    print(simulated.stdout, end='' if simulated.stdout.endswith('\n') else '\n', flush=True)
    simulated.check_returncode()
    permitted = validate_apt_plan(simulated.stdout, architecture)
    if not permitted and apt_plan_is_noop(simulated.stdout):
        print('APT prerequisites already satisfied; no package transaction needed.', flush=True)
        return
    if permitted:
        print('Verified old Perl ABI replacements: ' + ', '.join(permitted), flush=True)
        print('Perl and perl-base remain installed and are upgraded with matching new libraries and modules.', flush=True)
        print('Review the real APT plan below. If its removals differ from the verified list, answer N.', flush=True)
        removal_policy = ['-o', 'APT::Get::Remove=true']
        # No unattended approval of any transaction that removes a package.
        if not sys.stdin.isatty():
            raise ValueError('verified Perl ABI transition requires an interactive terminal')
    else:
        # Keep the original hard removal guard whenever no replacement is needed.
        removal_policy = ['--no-remove']
    # Let APT calculate and display the actual transaction, and prompt for
    # approval normally. The plan can change between simulation and execution,
    # so the user must review any removal-enabled transaction. Do not force
    # yes, add repositories, change pins, or kill an active dpkg transaction.
    subprocess.run([*sudo, *apt, *removal_policy, *transaction], check=True, env=env)


def invoke(command: list[str], work: Path, log: Path, timeout: int,
           *, output: Path | None = None, extra_env: dict | None = None,
           stream_output: bool = True, follow_gcc: bool = False):
    env = private_environment(work)
    if extra_env:
        if set(env) & set(extra_env):
            raise ValueError('native plan attempted to replace private environment')
        env.update(extra_env)
    # The owned regular file is authoritative. Follow it without pipes or
    # another process. Limit work per poll, never total diagnostics.
    with log.open('xb') as err, log.open('rb', buffering=0) as reader:
        decoder = codecs.getincrementaldecoder('utf-8')(errors='replace')
        gcc_offsets = {}
        gcc_decoders = {}

        def show_gcc(*, final=False):
            # Each file is written by one compiler. Poll bounded chunks;
            # only drain completely after process-group cleanup is proven.
            budget = 16
            for record in compiler_record_dirs(work):
                stderr = record / 'stderr.log'
                if not direct_record_file(stderr):
                    continue
                offset = gcc_offsets.get(stderr, 0)
                if stderr.stat().st_size <= offset:
                    if final and stderr in gcc_decoders:
                        sys.stdout.write(gcc_decoders.pop(stderr).decode(b'', final=True))
                    continue
                if not final and budget <= 0:
                    break
                unit_decoder = gcc_decoders.setdefault(
                    stderr, codecs.getincrementaldecoder('utf-8')(errors='replace'))
                with stderr.open('rb', buffering=0) as compiler_log:
                    compiler_log.seek(offset)
                    while final or budget > 0:
                        data = compiler_log.read(65536)
                        if not data:
                            break
                        offset += len(data)
                        budget -= 1
                        sys.stdout.write(unit_decoder.decode(data))
                gcc_offsets[stderr] = offset
                if final:
                    sys.stdout.write(gcc_decoders.pop(stderr).decode(b'', final=True))

        def show(*, final=False):
            if not stream_output:
                return
            chunks = 0
            while final or chunks < 16:
                data = reader.read(65536)
                if not data:
                    break
                chunks += 1
                sys.stdout.write(decoder.decode(data))
            if final:
                sys.stdout.write(decoder.decode(b'', final=True))
            if follow_gcc:
                show_gcc(final=final)
            sys.stdout.flush()

        settled = False
        try:
            if output is None:
                result = run_stage(command, cwd=work, env=env, stdout=err, stderr=err,
                                   timeout=timeout, on_poll=show)
            else:
                with output.open('xb') as out:
                    result = run_stage(command, cwd=work, env=env, stdout=out, stderr=err,
                                       timeout=timeout, on_poll=show)
            settled = True
        finally:
            # A cleanup-unknown process may still write; never drain its
            # growing file indefinitely. Keep the existing bounded poll.
            show(final=settled)
    if result.cancelled is not None:
        raise ManualCancelled('manual compilation cancelled')
    if result.returncode:
        raise StageFailure(result, log)
    return result


def parse_plan(data: bytes, source: dict[str, bytes]):
    if len(data) > 256 * 1024:
        raise ValueError('native staging plan exceeds limit')
    output, inputs = None, {}
    for line in data.decode().splitlines():
        member, leaf = line.split('\t')
        if member == 'OUTPUT':
            if output is not None or not leaf.startswith('/') or '..' in PurePosixPath(leaf).parts:
                raise ValueError('invalid native output identity')
            output = leaf
            continue
        member_name(member)
        member_name(leaf)
        if member not in source or leaf in inputs or len(inputs) >= 512:
            raise ValueError('missing, duplicate or excessive native staging input: ' + member)
        inputs[leaf] = member
    if output is None or inputs.get('build.py') != RECIPE:
        raise ValueError('incomplete native staging plan')
    return output, inputs


class Renderer:
    def __init__(self, source: dict[str, bytes], values: dict[str, str], root: Path):
        self.source = source
        self.values = values
        self.work = root / 'render-input'
        self.work.mkdir(mode=0o700)
        self.cache: dict[str, bytes] = {}
        self.failures: dict[str, dict] = {}
        self.log_dir = root / 'renderer-logs'
        self.log_dir.mkdir(mode=0o700)
        self.renderer = self.work / 'render.pl'
        write(self.renderer, source[RENDERER])
        paths = {}
        for line in source['catalog/runtime-paths.tsv'].decode().splitlines():
            if not line or line.startswith('#'):
                continue
            key, owner = line.split('\t')
            expected = 'PATH_' + owner if owner.startswith(('DIR_', 'FILE_')) else owner
            if key != expected or not re.fullmatch(r'[A-Z][A-Z0-9_]*', owner) or key in paths:
                raise ValueError('invalid runtime path schema')
            if values.get(owner):
                paths[key] = values[owner]
        self.paths = paths
        write(self.work / 'paths.map', ''.join(f'{key}={value}\n' for key, value in paths.items()).encode())
        for name, validator, members in (
                ('logging', 'scripts/common/logging-validate.awk',
                 ('hosts/logging/observability-schema.tsv', 'hosts/logging/observability.env')),
                ('themes', 'scripts/late/theme-validate.awk',
                 ('hosts/themes/theme-schema.tsv', 'hosts/themes/base.env',
                  'hosts/themes/apps.env', 'hosts/themes/office.env'))):
            # Keep source-relative identities in the private snapshot.
            # The theme validator uses the literal basename (base.env,
            # apps.env, office.env) to enforce schema ownership. Numbered
            # scratch filenames also obscure the source of diagnostics.
            validator_path = self.work / validator
            write(validator_path, source[validator])
            staged = []
            for member in members:
                path = self.work / member
                write(path, source[member])
                staged.append(str(path))
            invoke(['/usr/bin/awk', '-f', str(validator_path), *staged], self.work,
                   self.log_dir / (name + '.log'), 30, output=self.work / (name + '.map'))

    def render(self, member: str) -> bytes:
        if member in self.failures:
            raise RenderFailure(member, self.failures[member])
        if member in self.cache:
            return self.cache[member]
        try:
            data = self.render_once(member)
        except (CleanupUnknown, ManualCancelled):
            raise
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            fields = failure_fields(error)
            self.failures[member] = fields
            raise RenderFailure(member, fields) from error
        self.cache[member] = data
        return data

    def render_managed_network(self, member: str) -> bytes:
        # Fresh schema-2 managed-network templates are initialized together by
        # scripts/late/stubby-config.py:render_initial_network, never render.pl.
        if MANAGED_NETWORK_INITIALIZER not in self.source:
            raise ValueError('missing managed-network initializer: ' + MANAGED_NETWORK_INITIALIZER)
        missing = [MANAGED_NETWORK_LUA + leaf for leaf in MANAGED_NETWORK_SOURCES
                   if MANAGED_NETWORK_LUA + leaf not in self.source]
        if missing:
            raise ValueError('incomplete managed-network templates: ' + ', '.join(sorted(missing)))
        stage = self.work / 'managed-network'
        shutil.rmtree(stage, ignore_errors=True)
        stage.mkdir(mode=0o700)
        helper_text = self.source[MANAGED_NETWORK_INITIALIZER].decode('utf-8')
        for key, value in sorted(self.paths.items(), key=lambda item: len(item[0]), reverse=True):
            helper_text = helper_text.replace('__INSTALLER_' + key + '__', value)
        write(stage / 'stubby_config.py', helper_text.encode('utf-8'))
        sources_dir = stage / 'sources'
        sources_dir.mkdir(mode=0o700)
        for leaf in MANAGED_NETWORK_SOURCES:
            write(sources_dir / leaf, self.source[MANAGED_NETWORK_LUA + leaf])
        write(stage / 'policy.map', managed_network_policy_map(self.values))
        write(stage / 'driver.py', MANAGED_NETWORK_DRIVER.encode('utf-8'))
        identity = hashlib.sha256(member.encode()).hexdigest()[:16]
        invoke(['/usr/bin/python3', '-I', '-B', 'driver.py'], stage,
               self.log_dir / (f'managed-network-{identity}.log'), 30)
        rendered_dir = stage / 'rendered'
        for leaf in MANAGED_NETWORK_SOURCES:
            output_leaf = leaf.removesuffix('.tmpl')
            rendered = (rendered_dir / output_leaf).read_bytes()
            if re.search(rb'__(?:INSTALLER|THEME)_[A-Za-z0-9_]', rendered):
                raise ValueError('unresolved compiler input: ' + MANAGED_NETWORK_LUA + leaf)
            self.cache[MANAGED_NETWORK_LUA + leaf] = rendered
        return self.cache[member]

    def render_once(self, member: str) -> bytes:
        data = self.source[member]
        # Managed-network schema-2 templates use the production network
        # initializer; render.pl owns path, logging and theme semantics.
        if member.startswith(MANAGED_NETWORK_LUA) and member.endswith('.lua.tmpl'):
            return self.render_managed_network(member)
        if b'__INSTALLER_' in data or b'__THEME_' in data:
            input_path = self.work / 'input'
            output_path = self.work / 'output'
            input_path.unlink(missing_ok=True)
            output_path.unlink(missing_ok=True)
            write(input_path, data)
            identity = hashlib.sha256(member.encode()).hexdigest()[:16]
            invoke(['/usr/bin/perl', '-f', str(self.renderer), '--native-compile-input',
                    str(self.work), member], self.work, self.log_dir / (identity + '.log'),
                   30, output=output_path)
            data = output_path.read_bytes()
            if re.search(rb'__(?:INSTALLER|THEME)_[A-Za-z0-9_]', data):
                raise ValueError('unresolved compiler input: ' + member)
        return data


APPLICATION_PROFILES = 'scripts/native/application/profiles.lua'
APPLICATION_POLICY = 'scripts/native/application/policy.json'
APPLICATION_GENERATOR = 'scripts/native/application/policy_compiler.py'
MANAGED_LUA = 'hooks/target/etc/labwc/managed-apps/'
TOMAT_LUA = 'hooks/target/etc/labwc/managed-tomat/'
WEBAPPS_LUA = 'hooks/target/etc/labwc/web-apps/'
MANAGED_NETWORK_LUA = 'hooks/target/etc/labwc/managed-network/'
MANAGED_NETWORK_INITIALIZER = 'scripts/late/stubby-config.py'
MANAGED_NETWORK_SOURCES = (
    'defaults.lua', 'profiles.lua', 'backends.lua', 'proxies.lua.tmpl',
    'firewall.lua.tmpl', 'dns.lua.tmpl', 'veth.lua.tmpl', 'limits.lua',
)
MANAGED_NETWORK_DRIVER = r'''
from pathlib import Path
import runpy
helper = runpy.run_path('stubby_config.py', run_name='manual_managed_network')
sources = {leaf: Path('sources', leaf).read_text(encoding='utf-8')
           for leaf in helper['NETWORK_SOURCES']}
rendered = helper['render_initial_network'](sources, Path('policy.map').read_bytes())
out = Path('rendered')
out.mkdir(mode=0o700)
for leaf, content in rendered.items():
    (out / leaf).write_bytes(content)
'''


def managed_network_policy_map(values: dict[str, str]) -> bytes:
    """Derive the exact 19-key managed-network initializer map from profile data."""
    proxy_drivers = {'hev': 'hev-socks5-server', '3proxy': '3proxy'}
    proxy_driver = proxy_drivers.get(values.get('RUNTIME_PROXY_SERVER', ''))
    if proxy_driver is None:
        raise ValueError('invalid RUNTIME_PROXY_SERVER for managed-network initialization')
    custom_ca = values.get('SYSTEM_DNS_UPSTREAM_TLS_CA_CUSTOM_ENABLE', '')
    if custom_ca not in ('true', 'false'):
        raise ValueError('invalid SYSTEM_DNS_UPSTREAM_TLS_CA_CUSTOM_ENABLE')
    dir_etc = values.get('DIR_ETC', '')
    dir_etc_stubby = values.get('DIR_ETC_STUBBY', '')
    if not dir_etc.startswith('/') or '${' in dir_etc or not dir_etc_stubby.startswith('/') or '${' in dir_etc_stubby:
        raise ValueError('unresolved target ETC paths for managed-network initialization')
    ca_file = (f'{dir_etc_stubby}/ca/upstream-custom.pem' if custom_ca == 'true'
               else f'{dir_etc}/ssl/certs/ca-certificates.crt')
    port_raw = values.get('SYSTEM_NAMESERVERS_PORT', '')
    if not re.fullmatch(r'[1-9][0-9]{0,4}', port_raw) or not 1 <= int(port_raw) <= 65535:
        raise ValueError('invalid SYSTEM_NAMESERVERS_PORT')
    port = int(port_raw)
    custom_san = values.get('SYSTEM_NAMESERVERS_TLS_SAN_CUSTOM', '')
    upstreams = []
    for index in (1, 2, 3):
        addr4 = values.get(f'SYSTEM_NAMESERVERS_IPV4_DNS{index}', '')
        addr6 = values.get(f'SYSTEM_NAMESERVERS_IPV6_DNS{index}', '')
        name = values.get(f'SYSTEM_NAMESERVERS_HOSTNAME_DNS{index}', '')
        if index > 1 and not addr4 and not addr6 and not name:
            continue
        if custom_ca == 'true' and custom_san:
            name = custom_san
        if not name or (not addr4 and not addr6):
            raise ValueError(f'incomplete SYSTEM_NAMESERVERS DNS{index} entry')
        for addr in (addr4, addr6):
            if addr:
                upstreams.append({'dns_index': index, 'address_data': addr,
                                  'tls_auth_name': name, 'tls_port': port})
    if not upstreams:
        raise ValueError('no SYSTEM_NAMESERVERS upstreams configured')
    qbit_raw = values.get('LABWC_QBITTORRENT_PORT', '')
    qbit_parts = qbit_raw.split(',')
    if (not qbit_raw or len(qbit_raw) > 11 or len(qbit_parts) not in (1, 2)
            or any(not re.fullmatch(r'[1-9][0-9]{0,4}', p) or not 1024 <= int(p) <= 65535
                   for p in qbit_parts)
            or (len(qbit_parts) == 2 and qbit_parts[0] == qbit_parts[1])):
        raise ValueError('invalid LABWC_QBITTORRENT_PORT')
    policy = {
        'MANAGED_NETWORK_PROXY_DRIVER': proxy_driver,
        'SYSTEM_DNS_UPSTREAM_TLS_CA_CUSTOM_ENABLE': custom_ca,
        'SYSTEM_DNS_UPSTREAM_TLS_CA_FILE': ca_file,
        'SYSTEM_NAMESERVERS_UPSTREAMS_JSON': json.dumps(upstreams, separators=(',', ':')),
        'LABWC_QBITTORRENT_ETHERNET_PORT': qbit_parts[0],
        'LABWC_QBITTORRENT_WIFI_PORT': qbit_parts[1] if len(qbit_parts) == 2 else qbit_parts[0],
    }
    for key in ('APP_VETH_IPV4_CIDR', 'APP_VETH_MAX_LEASES',
                'APP_VETH_HOST_INTERFACE_PREFIX', 'APP_VETH_HOST_INTERFACE_SUFFIX',
                'APP_VETH_PEER_INTERFACE_SUFFIX', 'APP_VETH_NAMESPACE_INTERFACE',
                'APP_VETH_DNS_ADDRESS', 'APP_VETH_TLS_HOST_ADDRESS',
                'APP_VETH_TLS_HOST_PORT', 'APP_VETH_DNS_HOST_ADDRESS',
                'APP_VETH_DNS_HOST_PORT', 'SYSTEM_DNS_CACHE_SIZE',
                'SYSTEM_DNS_CACHE_MIN_TTL'):
        value = values.get(key, '')
        if not value or '\n' in value or '\r' in value:
            raise ValueError('missing or invalid managed-network profile value: ' + key)
        policy[key] = value
    return ''.join(f'{key}={value}\n' for key, value in sorted(policy.items())).encode('ascii')
POLICY_DRIVER = r'''
import hashlib
import json
from pathlib import Path
import runpy
compiler = runpy.run_path('policy_compiler.py')
products = compiler['compile_policy'](Path('source.lua').read_bytes(),
                                      Path('policy.json').read_bytes(),
                                      families=True, session_environment=True)
expected = {'native_app_registry.nim', 'native_family_contract.nim',
            'native_session_environment_contract.nim'}
if set(products) != expected or any(type(value) is not bytes or not value
        or b'\0' in value or b'__INSTALLER_' in value for value in products.values()):
    raise ValueError('invalid native application policy products')
Path('policy-validation.json').write_text(json.dumps({
    'products': {name: hashlib.sha256(value).hexdigest()
                 for name, value in products.items()}}, sort_keys=True) + '\n')
'''


def lua_members(source: dict[str, bytes]) -> list[str]:
    # Scoped to installer/native LuaJIT consumers (50 files); Neovim init.lua.tmpl
    # and WirePlumber's Lua 5.4 p15s-speaker-profile.lua are intentionally excluded.
    webapps_lua = 'hooks/target/etc/labwc/web-apps/'
    managed_net_lua = 'hooks/target/etc/labwc/managed-network/'
    required = {APPLICATION_PROFILES, APPLICATION_POLICY, APPLICATION_GENERATOR,
                MANAGED_LUA + 'defaults.lua', MANAGED_LUA + 'applications.lua',
                TOMAT_LUA + 'tomat.lua', TOMAT_LUA + 'overlay.lua',
                webapps_lua + 'defaults.lua', webapps_lua + 'policy.lua',
                managed_net_lua + 'defaults.lua', managed_net_lua + 'profiles.lua',
                managed_net_lua + 'backends.lua', managed_net_lua + 'proxies.lua.tmpl',
                managed_net_lua + 'limits.lua', managed_net_lua + 'firewall.lua.tmpl',
                managed_net_lua + 'dns.lua.tmpl', managed_net_lua + 'veth.lua.tmpl'}
    if not required.issubset(source):
        raise ValueError('incomplete native Lua/policy inputs: ' + ', '.join(sorted(required - source.keys())))
    return sorted(name for name in source if
                  (name.endswith('.lua') and (name.startswith('scripts/native/') or
                                             name.startswith((MANAGED_LUA, TOMAT_LUA, webapps_lua, managed_net_lua)))) or
                  (name.startswith(MANAGED_LUA) and name.endswith('.lua.template')) or
                  (name.startswith(managed_net_lua) and name.endswith('.lua.tmpl')))


def compile_lua(root: Path, source: dict[str, bytes], renderer: Renderer, timeout: int):
    work = root / 'lua'
    work.mkdir(mode=0o700)
    for index, member in enumerate(lua_members(source), 1):
        directory = work / str(index)
        directory.mkdir(mode=0o700)
        started = time.monotonic()
        policy_data = member == APPLICATION_PROFILES
        input_kind = 'literal-policy' if policy_data else 'lua-source'
        row = {'source': member, 'input_kind': input_kind, 'status': 'failed',
               'logs': str(directory), 'stage': 'render'}
        print(f'[Lua validation {index}: {input_kind}] {member}', flush=True)
        inputs = {'source.lua': member}
        try:
            data = renderer.render(member)
            if data.startswith(b'\x1b') or b'\0' in data:
                raise ValueError('Lua validation requires text input')
            if re.search(rb'__(?:INSTALLER|THEME)_[A-Za-z0-9_]', data):
                raise ValueError('unresolved Lua compiler input')
            write(directory / 'source.lua', data)
            row['input_sha256'] = sha(data)
            if policy_data:
                # The production literal parser, not the Lua VM, owns this catalog.
                inputs.update({'policy.json': APPLICATION_POLICY,
                               'policy_compiler.py': APPLICATION_GENERATOR})
                for leaf in ('policy.json', 'policy_compiler.py'):
                    write(directory / leaf, renderer.render(inputs[leaf]))
                write(directory / 'policy-driver.py', POLICY_DRIVER.encode())
                command = ['/usr/bin/python3', '-I', '-B', 'policy-driver.py']
                artifact = directory / 'policy-validation.json'
            else:
                command = ['/usr/bin/luajit', '-b', 'source.lua', 'output.ljbc']
                artifact = directory / 'output.ljbc'
            row['stage'] = 'validate-policy' if policy_data else 'compile'
            stage = invoke(command, directory, directory / 'compile.log', timeout)
            row.update(returncode=stage.returncode, timed_out=stage.timed_out)
            row['stage'] = 'artifact'
            if not artifact.is_file() or artifact.is_symlink() or artifact.stat().st_size == 0:
                raise ValueError('Lua validation did not produce evidence')
            artifact.chmod(0o600)
            row.update(status='passed', artifact_sha256=sha(artifact.read_bytes()))
        except (CleanupUnknown, ManualCancelled) as error:
            row.update(status='outcome-unknown', **failure_fields(error))
            row['elapsed_seconds'] = round(time.monotonic() - started, 3)
            collect_diagnostics(row, directory, directory, inputs)
            report(directory / 'result.json', row)
            yield row
            raise
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            row.update(status='failed', **failure_fields(error))
            print(f'FAILED {member}: {error}', file=sys.stderr, flush=True)
        row['elapsed_seconds'] = round(time.monotonic() - started, 3)
        collect_diagnostics(row, directory, directory, inputs)
        report(directory / 'result.json', row)
        yield row


def run_matrix(root: Path, source: dict, values: dict, fingerprint: str,
               suite: str, profile: str, arch: str, owners: list[str], projection: str,
               packages: list[str], args) -> int:
    host_codename = host_suite_codename()
    result = {'scope': 'manual host compile-only; no runtime or installer acceptance',
              'suite': suite, 'profile': profile, 'architecture': arch,
              'profile_selection': 'explicit' if args.profile_explicit else 'default-rendering-profile',
              'profile_is_host_detection': False,
              'source_fingerprint': fingerprint, 'expected_owners': owners,
              'build_packages': packages, 'results': [], 'lua_results': [],
              'lua_requested': bool(args.lua),
              'expected_lua_sources': lua_members(source) if args.lua else [],
              'contract_variants': args.contract_variants, 'strict_diagnostics': args.strict_diagnostics,
              'verbose': args.verbose, 'hide_gcc_warnings': args.hide_gcc_warnings,
              'compiler_evidence_format': 'per-gcc-invocation-v3',
              'status': 'incomplete', 'setup_stage': 'prerequisites'}
    if host_codename:
        result['host_suite_codename'] = host_codename
    publish_matrix_report(root, result)
    if not args.no_install_deps:
        install_dependencies(packages, args.refresh_apt)
    else:
        print('Dependency installation skipped (--no-install-deps); using existing development headers and pkg-config metadata.', flush=True)
    print('Checking compiler toolchain on this Linux host:', flush=True)
    result['setup_stage'] = 'toolchain'
    result['toolchain_versions'] = {}
    result['toolchain_probe_failures'] = {}
    toolchain_tools = ['nim', 'gcc', 'pkg-config', 'ld', 'luajit']
    if 'managed-veth-broker' in owners:
        toolchain_tools.append('clang-21')
        if Path('/usr/bin/llvm-strip-21').is_file():
            toolchain_tools.append('llvm-strip-21')
    for tool in toolchain_tools:
        log = root / (tool + '.version.log')
        try:
            invoke(['/usr/bin/' + tool, '--version' if tool != 'luajit' else '-v'], root, log, 20)
        except (OSError, StageFailure) as error:
            # Report every failed probe, but never claim a compiler run or
            # bypass cleanup/cancellation failure. Retain the complete log.
            result['toolchain_probe_failures'][tool] = dict(failure_fields(error), failure_log=str(log))
            print(f'Toolchain probe failed for {tool}: {error}', file=sys.stderr, flush=True)
        else:
            result['toolchain_versions'][tool] = snapshot_text(log).strip()
        publish_matrix_report(root, result)
    if result['toolchain_probe_failures']:
        raise ValueError('host toolchain probes failed: ' + ', '.join(result['toolchain_probe_failures']) +
                         '; see version logs; no native owners attempted')
    print('Host toolchain probes passed; preparing authenticated installer owner plans.', flush=True)
    result['setup_stage'] = 'render'
    publish_matrix_report(root, result)
    renderer = Renderer(source, values, root)
    # Every publisher plan requires this exact recipe as build.py.
    # Render it once in shared setup, before claiming any owner was
    # attempted. Preserve the actual error and all owners as unattempted
    # if renderer admission or a shared render-map contract fails.
    publish_matrix_report(root, result)
    renderer.render(RECIPE)
    variants = expected_variants(source[RECIPE], owners, args.contract_variants)
    result['expected_variants'] = variants
    plan_source = root / 'plan-source'
    plan_source.mkdir(mode=0o700)
    for member in INVENTORIES:
        write(plan_source / member, source[member])
    write(root / 'publisher-projection.sh', projection.encode())
    write(root / 'compile-driver.py', COMPILER_DRIVER.encode())
    work_root = root / 'owners'
    work_root.mkdir(mode=0o700)
    log_root = root / 'logs'
    log_root.mkdir(mode=0o700)
    plan_env = {key: values[key] for key in VARS}
    for key, value in plan_env.items():
        if not value.startswith('/') or '..' in PurePosixPath(value).parts:
            raise ValueError('invalid native profile path: ' + key)
    result['setup_stage'] = 'complete'
    publish_matrix_report(root, result)
    print(f'Compiling {len(owners)} owners; artifacts and logs: {root}', flush=True)
    for index, kind in enumerate(owners, 1):
        started = time.monotonic()
        work = work_root / kind
        logs = log_root / kind
        work.mkdir(mode=0o700)
        logs.mkdir(mode=0o700)
        row = {'owner': kind, 'status': 'failed', 'logs': str(logs), 'stage': 'plan',
               'expected_variants': variants[kind]}
        inputs = {}
        print(f'[{index}/{len(owners)}] {kind}', flush=True)
        try:
            invoke(['/bin/dash', '-eu', str(root / 'publisher-projection.sh'), kind, str(plan_source)],
                   root, logs / 'plan.stderr', 30, output=logs / 'plan.tsv', extra_env=plan_env)
            output, inputs = parse_plan((logs / 'plan.tsv').read_bytes(), source)
            row['target_identity'] = output
            print(f'  Native target: {output}', flush=True)
            row['stage'] = 'render'
            for leaf, member in inputs.items():
                write(work / leaf, renderer.render(member))
            if suite == 'forky' and kind in WEBAPP_FEATURE_OWNERS:
                write(work / 'webapp-enabled', b'1\n')
            row['stage'] = 'compile'
            stage = invoke(['/usr/bin/python3', '-I', '-B', str(root / 'compile-driver.py'),
                    str(work), kind, arch, 'contracts' if args.contract_variants else 'release'],
                   work, logs / 'compile.log', args.timeout, stream_output=args.verbose,
                   follow_gcc=not args.hide_gcc_warnings)
            row.update(returncode=stage.returncode, timed_out=stage.timed_out)
            row['stage'] = 'artifact'
            release = work / 'release'
            row.update(status='passed', artifact=str(release),
                       artifact_sha256=sha(release.read_bytes()))
            if kind == 'help-gtk':
                row['help_auditor'] = str(work / 'library-audit')
            if not args.keep_cache:
                for name in ('cache-release', 'cache-audit', 'cache-test'):
                    cache = work / name
                    if cache.is_dir() and not cache.is_symlink():
                        shutil.rmtree(cache)
        except (CleanupUnknown, ManualCancelled) as error:
            row.update(status='outcome-unknown', **failure_fields(error))
            row['elapsed_seconds'] = round(time.monotonic() - started, 3)
            collect_diagnostics(row, logs, work, inputs, expect_retained_c=args.keep_cache)
            report(logs / 'result.json', row)
            result['results'].append(row)
            result['status'] = 'outcome-unknown'
            publish_matrix_report(root, result, final=True)
            raise
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            row.update(status='failed', **failure_fields(error))
            print(f'FAILED {kind}: {error}', file=sys.stderr, flush=True)
        row['elapsed_seconds'] = round(time.monotonic() - started, 3)
        collect_diagnostics(row, logs, work, inputs, expect_retained_c=args.keep_cache)
        annotate_abi_floor_mismatch(row, suite, host_codename)
        report(logs / 'result.json', row)
        result['results'].append(row)
        publish_matrix_report(root, result)
        counts = row['diagnostic_counts']
        if args.hide_gcc_warnings and row['status'] != 'passed':
            print(f'  Complete compiler output: {logs / "compile.log"}; {work / "gcc-invocations"}', flush=True)
        if not args.verbose or args.hide_gcc_warnings:
            # Print every actual error and every source/unknown warning or hint;
            # generated-C and packaged Nim warnings remain individually visible
            # in both reports and the complete log, with aggregate counts here.
            for diagnostic in row['diagnostics']:
                if not console_diagnostic_visible(diagnostic, args.hide_gcc_warnings, args.verbose):
                    continue
                summary_line = console_diagnostic_summary(diagnostic)
                if summary_line is not None:
                    print(summary_line, flush=True)
                    if args.verbose:
                        for detail in diagnostic['details']:
                            print(detail, flush=True)
            for origin in ('nim-generated-c', 'nim-library'):
                levels = row['diagnostics_by_origin'][origin]
                if levels['warning'] or levels['hint']:
                    print(f"  {origin}: {levels['warning']} warnings, {levels['hint']} hints "
                          f"(retained in {logs / 'compile.log'} and {work / 'gcc-invocations'})", flush=True)
        print(f'{row["status"].upper()} {kind} '
              f"({counts['error']} errors, {counts['warning']} warnings, {counts['hint']} hints)", flush=True)
    if args.lua:
        for row in compile_lua(root, source, renderer, min(args.timeout, 60)):
            result['lua_results'].append(row)
            publish_matrix_report(root, result)
    passed = sum(row['status'] == 'passed' for row in result['results'])
    lua_passed = sum(row['status'] == 'passed' for row in result['lua_results'])
    success = (passed == len(owners) and
               lua_passed == len(result['expected_lua_sources']))
    if success and any(not row.get('compiler_provenance_complete') or
                       not row.get('build_provenance') or row.get('build_provenance_error') or
                       not row.get('nim_commands') or row.get('nim_command_errors') or
                       not row.get('variant_evidence_complete') or
                       not row['build_provenance'].get('dependency_probes_complete') or
                       (args.keep_cache and not row.get('generated_c_retention_complete'))
                       for row in result['results']):
        success = False
        result['reason'] = 'compiler evidence incomplete; retain all invocation logs for review'
    result['setup_diagnostics'] = setup_diagnostics(root)
    if args.strict_diagnostics and success:
        diagnostics = result['setup_diagnostics']
        if (any(d['severity'] in ('error', 'warning', 'hint') for d in diagnostics)
                or any(row['diagnostic_counts'][level]
                       for row in result['results'] + result['lua_results']
                       for level in ('error', 'warning', 'hint'))):
            success = False
            result['reason'] = 'strict diagnostics: compiler errors, warnings or actionable hints reported'
    result['status'] = 'passed' if success else 'failed'
    if not success and 'reason' not in result:
        result['reason'] = 'one or more compilation targets failed; see per-target diagnostics'
    publish_matrix_report(root, result, final=True)
    print(f'{passed}/{len(owners)} native owners compiled successfully', flush=True)
    print(f"Compilation: {result['compilation_status']}; "
          f"diagnostics: {result['diagnostic_status']}", flush=True)
    if result['compilation_status'] == 'passed' and result['status'] == 'failed':
        print('All selected targets compiled; diagnostic or evidence acceptance failed.', flush=True)
    if args.lua:
        print(f'{lua_passed}/{len(result["expected_lua_sources"])} Lua/policy inputs validated successfully', flush=True)
    else:
        print(f"Lua validation: {result['lua_validation']}", flush=True)
    counts = result['summary']['diagnostics']
    print('Diagnostics: ' + ', '.join(f'{count} {level}s' for level, count in counts.items()), flush=True)
    for origin, levels in result['summary']['diagnostics_by_origin'].items():
        if any(levels.values()):
            print(f'  {origin}: ' + ', '.join(f'{count} {level}s' for level, count in levels.items()), flush=True)
    actionable = result['summary']['actionable_summary']
    print('Actionable: '
          f"{actionable['nim_errors']} nim errors, {actionable['nim_warnings']} nim warnings, "
          f"{actionable['nim_hints']} nim hints, {actionable['authored_c_errors']} authored-C errors, "
          f"{actionable['authored_c_warnings']} authored-C warnings, "
          f"{actionable['actionable_nim_source_c_warnings']} actionable Nim->C warnings "
          f"({actionable['upstream_nim_codegen_warnings']} upstream Nim codegen warnings)",
          flush=True)
    print(f'Reports: {root / "report.txt"} and {root / "report.json"}', flush=True)
    return 0 if success else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--suite', choices=SUITES, help='target suite (defaults to the running codename if forky/trixie, else forky)')
    parser.add_argument('--profile', help='desktop rendering profile, not detected hardware (default: btrfs-de-p15s)')
    parser.add_argument('--owner', action='append', help='compile only this owner; repeat for multiple owners')
    parser.add_argument('--list', action='store_true', help='list discovered owners and dependencies; no APT or compilation')
    parser.add_argument('--no-install-deps', action='store_true', help='use existing host toolchain and libraries only')
    parser.add_argument('--refresh-apt', action='store_true', help='refresh configured APT indexes before installing prerequisites')
    parser.add_argument('--timeout', type=int, default=600, help='outer compile deadline per owner in seconds')
    parser.add_argument('--keep-cache', action='store_true', help='retain successful owner Nim C/object caches')
    parser.add_argument('--verbose', action='store_true',
                        help='stream complete raw compiler output instead of per-owner diagnostic summaries')
    parser.add_argument('--hide-gcc-warnings', action='store_true',
                        help='hide individual GCC warnings from the terminal; retain full logs, reports, counts and strict-diagnostics behavior')
    parser.add_argument('--strict-diagnostics', action='store_true', help='return failure if compiler errors, warnings or actionable hints were reported')
    parser.add_argument('--lua', action='store_true', help='also syntax-compile runtime Lua and validate literal application policy with its production parser')
    parser.add_argument('--contract-variants', action='store_true', help='also compile supported native contract-test variants without running them')
    args = parser.parse_args()
    args.profile_explicit = args.profile is not None
    if not args.profile_explicit:
        args.profile = 'btrfs-de-p15s'
    if args.timeout <= 0 or args.timeout > 3600:
        parser.error('--timeout must be between 1 and 3600 seconds')
    if args.refresh_apt and args.no_install_deps:
        parser.error('--refresh-apt requires dependency installation')
    if not re.fullmatch(r'(?:btrfs|f2fs)-de(?:-[a-z0-9]+)+', args.profile):
        parser.error('invalid desktop profile identifier')
    root = None
    try:
        if os.getuid() == 0 or os.getuid() != os.geteuid():
            raise ValueError('run as your normal user, not sudo or root')
        if platform.system() != 'Linux' or platform.machine() != 'x86_64':
            raise ValueError('requires a Linux amd64 host')
        try:
            release = platform.freedesktop_os_release()
        except OSError:
            release = {}
        host_id = release.get('ID') or 'unknown'
        host_codename = release.get('VERSION_CODENAME') or 'unknown'
        suite = args.suite or (host_codename if host_codename in SUITES else 'forky')
        if not args.no_install_deps and (host_id != 'debian' or host_codename != suite):
            print(f'Note: host is {host_id} ({host_codename}); target suite is {suite}. '
                  'Pass --no-install-deps if APT cannot satisfy suite-specific prerequisites.',
                  flush=True)
        arch = 'amd64'
        os.umask(0o077)
        source, values, fingerprint = load_source(suite, args.profile)
        owners, projection = publisher_projection(source[PUBLISHER].decode(),
                                                  lifecycle=source[LIFECYCLE].decode(),
                                                  manual_identity=(os.getuid(), os.getgid()), suite=suite)
        if args.owner:
            unknown = set(args.owner) - set(owners)
            if unknown:
                raise ValueError('unknown native owner: ' + ', '.join(sorted(unknown)))
            owners = [kind for kind in owners if kind in set(args.owner)]
        packages = dependencies(source[RECIPE], suite)
        if args.list:
            print(f'{len(owners)} native owners:')
            print('\n'.join(owners))
            if args.lua:
                print(f'{len(lua_members(source))} Lua/policy inputs:')
                print('\n'.join(lua_members(source)))
            print('Build prerequisites: ' + ' '.join(packages))
            return 0
        root = create_run()
        os.environ.update(TMPDIR=str(root), TMP=str(root), TEMP=str(root))
        print('Manual compile workspace: ' + str(root), flush=True)
        print(f'Compilation rendering profile: {args.profile} '
              f'({"explicit" if args.profile_explicit else "default; not detected host hardware"})',
              flush=True)
        return run_matrix(root, source, values, fingerprint, suite, args.profile,
                          arch, owners, projection, packages, args)
    except (CleanupUnknown, ManualCancelled) as error:
        finish_problem(root, 'outcome-unknown', str(error), error=error)
        print(f'OUTCOME UNKNOWN: {error}; retained workspace: {root}', file=sys.stderr)
        return 75
    except KeyboardInterrupt:
        finish_problem(root, 'cancelled', 'interrupted by user')
        print(f'Cancelled; retained workspace: {root}', file=sys.stderr)
        return 130
    except (OSError, ValueError, RuntimeError, KeyError, subprocess.SubprocessError) as error:
        finish_problem(root, 'failed', str(error), error=error)
        print(f'Manual compile failed: {error}; workspace: {root}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
