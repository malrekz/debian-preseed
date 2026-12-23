#!/usr/bin/python3
"""Exhaustive fresh native compilation in an admitted disposable test image.

Use the actual installer staging selection and prepared payload renderer.
Never run installation hooks, install an artifact, use an artifact cache,
start a service or touch a storage device. The compile-only matrix is a
separate gate from full installer and installed-runtime acceptance.
"""
from __future__ import annotations

from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
from isolation import require_test_isolation
require_test_isolation()

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import tempfile
import time

from prepare_syntax_fixture import (REPOSITORY, WORKSPACE, direct_file,
                                    environment, member_name, records,
                                    prepare_syntax_fixture, write)
from stage_process import CleanupUnknown, run_stage

from native_build_plan import (PUBLISHER, LIFECYCLE, RECIPE, VARS, ZRAM,
                               WEBAPP_FEATURE_OWNERS,
                               publisher_projection as project_native_owners)

# In a fresh process, use the same release compiler and ELF checks as the
# installer, without cache admission or publication. Help also has a separately
# linked corpus auditor. Every executable must pass the same invalid-argument
# admission as production; also run the existing pure/synthetic contracts
# selected by the production recipe, including managed apps and firewall.
# The Timeshift retention shared library is not an executable.
COMPILE = r'''
from pathlib import Path
import runpy
import sys

work, kind, arch = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
compiler = runpy.run_path(str(work / 'build.py'))
if kind == 'help-gtk':
    compiler['prepare_help_resources'](work)
release = compiler['build'](work, kind)
compiler['verify_elf'](release, arch, kind)
if kind == 'help-gtk':
    compiler['verify_help_dependencies'](release, work)
    audit = compiler['build'](work, kind, help_audit=True)
    compiler['verify_elf'](audit, arch, kind)
    compiler['verify_help_dependencies'](audit, work, audit=True)
if kind != 'timeshift-retention':
    compiler['executable_admission_smoke'](release, work, kind)
if kind in ('zram-config', 'zram-storage', 'zram-device-setup',
            'zram-controller', 'zram-writeback'):
    compiler['zram_executable_smoke'](release, work, kind)
if kind in compiler['PURE_POLICY_SELF_TEST_OWNERS']:
    compiler['appearance_smoke'](release, work, kind)
print('fresh compile and ELF/policy admission passed: ' + kind, flush=True)
'''


def publisher_projection(source: Path, suite: str) -> tuple[list[str], str]:
    return project_native_owners(direct_file(source / PUBLISHER).decode('utf-8'), suite=suite)


def manifest_records(path: Path) -> dict[str, tuple[int, str]]:
    lines = direct_file(path, 4 * 1024 * 1024).decode('ascii').splitlines()
    if not lines or lines.pop(0) != 'format=3':
        raise ValueError('unsupported native payload manifest')
    result = {}
    for line in lines:
        size, digest, member = line.split('\t')
        member_name(member)
        if member in result or not re.fullmatch(r'[0-9]+', size) or not re.fullmatch(r'[a-f0-9]{64}', digest):
            raise ValueError('invalid native payload manifest record')
        result[member] = int(size), digest
    return result


def require_current(member: str, manifest: dict) -> None:
    member_name(member)
    # Native compiler staging sources are physical shared source members.
    # An unexpected overlay or stale generated payload is not admissible.
    authored = direct_file(REPOSITORY / 'd-i/debian' / member)
    if manifest.get(member) != (len(authored), hashlib.sha256(authored).hexdigest()):
        raise ValueError('stale or absent native payload member: ' + member)


def parse_plan(path: Path) -> tuple[str, dict[str, str]]:
    inputs = {}
    output = None
    for line in direct_file(path, 256 * 1024).decode('utf-8').splitlines():
        member, leaf = line.split('\t')
        if member == 'OUTPUT':
            if output is not None or not leaf.startswith('/') or '..' in Path(leaf).parts:
                raise ValueError('invalid native output identity')
            output = leaf
            continue
        member_name(member)
        member_name(leaf)
        if leaf in inputs or len(inputs) >= 512:
            raise ValueError('duplicate or excessive native staging member')
        inputs[leaf] = member
    if output is None or inputs.get('build.py') != RECIPE:
        raise ValueError('incomplete native staging plan')
    return output, inputs


class MatrixCancelled(RuntimeError):
    pass


def invoke(command: list[str], cwd: Path, env: dict, log: Path,
           timeout: int, stderr: Path | None = None) -> None:
    write(log, b'')
    if stderr is not None:
        write(stderr, b'')
    # The projected script and compile driver are saved once in the evidence
    # directory; avoid repeating their full contents for every owner.
    display = list(command)
    if '-c' in display:
        index = display.index('-c') + 1
        display[index] = 'sha256:' + hashlib.sha256(display[index].encode()).hexdigest()
    print('native matrix stage: ' + json.dumps(display) + f' deadline={timeout}s', flush=True)
    with log.open('wb') as out:
        if stderr is None:
            result = run_stage(command, cwd=cwd, env=env, stdout=out, stderr=out, timeout=timeout)
        else:
            with stderr.open('wb') as err:
                result = run_stage(command, cwd=cwd, env=env, stdout=out, stderr=err, timeout=timeout)
    if result.cancelled is not None:
        raise MatrixCancelled('native compilation cancelled')
    if result.returncode:
        diagnostic = stderr or log
        with diagnostic.open('rb') as stream:
            stream.seek(max(0, diagnostic.stat().st_size - 8192))
            print(stream.read(8192).decode('utf-8', 'replace'), file=sys.stderr, flush=True)
        raise ValueError(f'native stage failed: status={result.returncode} '
                         f'timed_out={result.timed_out} log={diagnostic}')


def run_matrix(suite: str, root: Path) -> int:
    if os.getuid() != 0 or os.geteuid() != 0 or os.getgid() != 0:
        raise ValueError('native matrix requires root identity inside the admitted disposable image')
    if platform.system() != 'Linux' or platform.machine() != 'x86_64':
        raise ValueError('native matrix currently requires the amd64 rendering fixture')
    release = platform.freedesktop_os_release()
    if release.get('ID') != 'debian' or release.get('VERSION_CODENAME') != suite:
        raise ValueError('native matrix requires the matching Debian suite image')
    prepared = prepare_syntax_fixture(root / 'payload', suite, 'desktop')
    source = Path(prepared['rendered_root'])
    manifest_path = Path(prepared['source_manifest'])
    manifest = manifest_records(manifest_path)
    for member in (PUBLISHER, LIFECYCLE, RECIPE):
        require_current(member, manifest)
    owners, shell = publisher_projection(source, suite)
    write(root / 'publisher-projection.sh', shell.encode())
    write(root / 'compile-driver.py', COMPILE.encode())
    profile = records(manifest_path.parent / 'host.records')
    env = environment(root)
    env.update({key: profile[key] for key in VARS})
    for key in VARS:
        if not env[key].startswith('/') or '..' in Path(env[key]).parts:
            raise ValueError('invalid native profile path: ' + key)
    # Capture the toolchain before owner compilation. An absent tool is a
    # failed gate, not a skipped result or an alternate compiler.
    for tool in ('nim', 'gcc', 'pkg-config', 'ld'):
        invoke(['/usr/bin/' + tool, '--version'], root, environment(root),
               root / (tool + '.version'), 15)
    print(f'native compile matrix: {suite}/amd64, {len(owners)} owners, fresh builds only', flush=True)
    results = []
    for kind in owners:
        started = time.monotonic()
        logs = root / kind
        logs.mkdir(mode=0o700)
        work = Path(tempfile.mkdtemp(prefix='installer-native-helper.', dir='/tmp'))
        status = 'failed'
        reason = None
        cleanup_known = True
        try:
            invoke(['/bin/dash', '-eu', '-c', shell, 'native-plan', kind, str(source)],
                   root, env, logs / 'plan.tsv', 30, logs / 'plan.stderr')
            output, inputs = parse_plan(logs / 'plan.tsv')
            for leaf, member in inputs.items():
                require_current(member, manifest)
                write(work / leaf, direct_file(source / member))
            # Match the production compiler's private workspace, CPU and memory inputs.
            with Path('/proc/cpuinfo').open('rb') as stream:
                cpuinfo = stream.read(2097153)
            write(work / 'cpuinfo', cpuinfo)
            with Path('/proc/meminfo').open('rb') as stream:
                meminfo = stream.read(65537)
            write(work / 'meminfo', meminfo)
            if suite == 'forky' and kind in WEBAPP_FEATURE_OWNERS:
                write(work / 'webapp-enabled', b'1\n')
            build_env = environment(work)
            invoke(['/usr/bin/python3', '-I', '-B', str(work / 'build.py'), kind, output, 'prepare'],
                   work, build_env, logs / 'prepare.log', 60)
            invoke(['/usr/bin/python3', '-I', '-B', '-c', COMPILE, str(work), kind, 'amd64'],
                   work, build_env, logs / 'compile.log', 300)
            status = 'passed'
        except (CleanupUnknown, MatrixCancelled):
            cleanup_known = False
            raise
        except (OSError, ValueError, RuntimeError) as error:
            reason = str(error)
            print(f'FAILED {kind}: {reason}', file=sys.stderr, flush=True)
        finally:
            # Unknown cleanup or cancellation preserves the staging directory;
            # never start another owner after a lost process identity.
            if cleanup_known:
                shutil.rmtree(work)
        row = {'owner': kind, 'status': status, 'reason': reason,
               'elapsed_seconds': round(time.monotonic() - started, 3), 'logs': str(logs)}
        results.append(row)
        write(logs / 'result.json', (json.dumps(row, sort_keys=True) + '\n').encode())
        print(f'{status.upper()} {kind}', flush=True)
    passed = all(row['status'] == 'passed' for row in results) and len(results) == len(owners)
    report = {'format': 1, 'suite': suite, 'architecture': 'amd64', 'os_release': release,
              'archive_sha256': prepared['archive_sha256'],
              'manifest_sha256': prepared['manifest_sha256'],
              'expected_owners': owners, 'results': results, 'cache_used': False,
              'result': 'passed' if passed else 'failed',
              'deferred': ['installation, package dependency solver and installed-runtime acceptance',
                           'non-amd64 builds and other rendered profiles']}
    write(root / 'native-compile-report.json', (json.dumps(report, indent=2, sort_keys=True) + '\n').encode())
    print(f'native compile matrix result: {report["result"]}; '
          f'{sum(row["status"] == "passed" for row in results)}/{len(owners)} passed; report={root}', flush=True)
    return 0 if passed else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--suite', required=True, choices=('forky', 'trixie'))
    args = parser.parse_args()
    root = Path(tempfile.mkdtemp(prefix='native-matrix-', dir=WORKSPACE))
    print('native compile matrix evidence: ' + str(root), flush=True)
    try:
        return run_matrix(args.suite, root)
    except (CleanupUnknown, MatrixCancelled) as error:
        print('TEST OUTCOME UNKNOWN: ' + str(error), file=sys.stderr, flush=True)
        return 75
    except (OSError, ValueError, RuntimeError, KeyError) as error:
        print('native compile matrix rejected: ' + str(error), file=sys.stderr, flush=True)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
