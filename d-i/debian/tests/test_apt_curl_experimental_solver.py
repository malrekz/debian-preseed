"""Real APT solver coverage of the curl/OpenSSL archive boundary.

Run only inside the reviewed private test image. All package indexes are
synthetic local fixtures; no download, package installation, host APT state
or network access is required.
"""
from __future__ import annotations

from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from isolation import require_test_isolation
require_test_isolation()

import hashlib
import pwd
import os
import re
import shutil
import subprocess
import tempfile
import unittest

DI = Path(__file__).resolve().parents[2]
CLOSURE = DI / 'debian/apt/llvm-closure.tsv'
EXPERIMENTAL_CURL = '8.24.0~rc2-1+exp1'
EXPERIMENTAL_SSL = '4.0.3+really4.1.0-1'
LLVM_VERSION = '1:24~fixture-1~exp1'


def records_for(suite, curl_version, ssl_version, experimental=False):
    """Inert metadata models the reported SONAME change and exact companions."""
    ssl_lib = 'libssl4' if experimental else 'libssl3t64'
    return (
        ('curl', curl_version, 'curl', f'libcurl4t64 (= {curl_version})'),
        ('libcurl4t64', curl_version, 'curl', f'{ssl_lib} (>= {ssl_version})'),
        ('libcurl4-openssl-dev', curl_version, 'curl',
         f'libcurl4t64 (= {curl_version}), libssl-dev'),
        ('openssl', ssl_version, 'openssl', f'{ssl_lib} (= {ssl_version})'),
        ('libssl-dev', ssl_version, 'openssl', f'{ssl_lib} (= {ssl_version})'),
        (ssl_lib, ssl_version, 'openssl', f'openssl-provider-legacy (= {ssl_version})'),
        ('openssl-provider-legacy', ssl_version, 'openssl', ''),
    )


def write_archive(repo, codename, archive, records, *, not_automatic=False, component='main', origin='Debian'):
    """Create only Release/Packages metadata, never executable package content."""
    directory = repo / 'dists' / codename
    binary = directory / component / 'binary-amd64'
    binary.mkdir(parents=True)
    lines = []
    for name, version, source, depends in records:
        record = [
            f'Package: {name}', f'Version: {version}', 'Architecture: amd64',
            f'Source: {source}', 'Maintainer: Test <nobody@example.invalid>',
        ]
        if depends:
            record.append(f'Depends: {depends}')
        record.extend((
            f'Filename: pool/{name}.deb', 'Size: 1', 'SHA256: ' + 'a' * 64,
            'Description: Inert local APT solver fixture',
        ))
        lines.append('\n'.join(record) + '\n\n')
    data = ''.join(lines).encode()
    (binary / 'Packages').write_bytes(data)
    metadata = (
        f'Origin: {origin}\nLabel: {origin}\n' +
        f'Suite: {archive}\nCodename: {codename}\n'
        f'Architectures: amd64\nComponents: {component}\n'
    )
    if not_automatic:
        metadata += 'NotAutomatic: yes\n'
    metadata += (
        'MD5Sum:\n ' + hashlib.md5(data, usedforsecurity=False).hexdigest() +
        f' {len(data)} {component}/binary-amd64/Packages\n'
        'SHA256:\n ' + hashlib.sha256(data).hexdigest() +
        f' {len(data)} {component}/binary-amd64/Packages\n'
    )
    (directory / 'Release').write_text(metadata, encoding='ascii')


class CurlExperimentalSolver(unittest.TestCase):
    def invoke(self, root, tool, *args):
        settings = {
            'Dir::Etc::main': '-', 'Dir::Etc::parts': '-',
            'Dir::Etc::sourcelist': str(root / 'sources.list'),
            'Dir::Etc::sourceparts': str(root / 'empty'),
            'Dir::Etc::preferences': str(root / 'absent.pref'),
            'Dir::Etc::preferencesparts': str(root / 'preferences.d'),
            'Dir::Etc::trusted': str(root / 'absent.gpg'),
            'Dir::Etc::trustedparts': str(root / 'empty'),
            'Dir::State::status': str(root / 'status'),
            'Dir::State::lists': str(root / 'lists'),
            'Dir::State::extended_states': str(root / 'extended_states'),
            'Dir::Cache::archives': str(root / 'archives'),
            'Dir::Cache::pkgcache': '', 'Dir::Cache::srcpkgcache': '',
            'Dir::Log': str(root / 'log'), 'APT::Architecture': 'amd64',
            'APT::Sandbox::User': pwd.getpwuid(os.getuid()).pw_name,
            'APT::Default-Release': '', 'Acquire::Languages': 'none',
            'Acquire::Retries': '0', 'Acquire::Check-Date': 'false',
            'APT::Update::Error-Mode': 'any', 'Debug::NoLocking': 'true',
        }
        options = [item for key, value in settings.items() for item in ('-o', f'{key}={value}')]
        env = {
            'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'HOME': str(root),
            'APT_CONFIG': str(root / 'apt.conf'),
            'TMPDIR': str(root), 'TMP': str(root), 'TEMP': str(root),
        }
        return subprocess.run(
            [tool, *options, *args], cwd=root, env=env, text=True,
            capture_output=True, timeout=30, check=False)

    def test_native_curl_and_llvm24_coexist_in_actual_apt_solver(self):
        for suite, native_curl, native_ssl in (
            ('forky', '8.23.0-2', '3.6.5-1'),
            ('trixie', '8.14.1-2+deb13u7', '3.5.9-1~deb13u1'),
        ):
            for family in ('desktop', 'server'):
                with self.subTest(suite=suite, family=family), tempfile.TemporaryDirectory(
                        prefix='curl-apt-solver-') as temporary:
                    root = Path(temporary)
                    for name in ('lists/partial', 'archives/partial', 'log', 'empty', 'preferences.d'):
                        (root / name).mkdir(parents=True)
                    (root / 'status').touch()
                    (root / 'apt.conf').touch()
                    prefs = DI / suite / 'hooks/target/etc/apt' / family / 'preferences.d'
                    for pref in sorted(prefs.glob('*.pref')):
                        shutil.copyfile(pref, root / 'preferences.d' / pref.name)
                    # Reproduce the selected legacy NVIDIA/CUDA policy as installed
                    # by the real apt-setup generator, not just 00-suite.pref.
                    for name, target in (('nvidia-legacy', '30-nvidia.pref'),
                                         ('cuda-legacy', '31-cuda.pref')):
                        shutil.copyfile(prefs / 'optional' / (name + '.pref'),
                                        root / 'preferences.d' / target)
                    row = next(line.split('\t') for line in CLOSURE.read_text().splitlines()
                               if line.startswith(f'{suite}\t{family}\t24\t'))
                    closure = row[5].split()
                    experimental = list(records_for(
                        'rc-buggy', EXPERIMENTAL_CURL, EXPERIMENTAL_SSL, True))
                    for package in closure:
                        depends = '' if package == 'libllvm24' else f'libllvm24 (= {LLVM_VERSION})'
                        if package in ('llvm-24', 'liblldb-24'):
                            depends += ', libcurl4t64 (>= 7.16.2)'
                        if package == 'llvm-24-dev':
                            depends += ', libcurl4-openssl-dev'
                        experimental.append((package, LLVM_VERSION, 'llvm-toolchain-snapshot', depends))
                    experimental.append(('fixture-experimental-only', '1', 'fixture', ''))
                    native = list(records_for(suite, native_curl, native_ssl))
                    native.append(('fixture-incompatible', '1', 'fixture',
                                   'libcurl4t64 (>= 8.24.0~rc2)'))
                    # Give every LLVM 24 binary an attractive but forbidden native
                    # version to verify that package-specific archive ownership wins.
                    native.extend((name, '99:24-1', 'llvm-toolchain-snapshot', '')
                                  for name in closure)
                    repo = root / 'repo'
                    write_archive(repo, suite, 'testing' if suite == 'forky' else 'stable', native)
                    write_archive(repo, 'sid', 'unstable',
                                  records_for('sid', '8.24.0~rc2-1', '3.6.5-1'))
                    write_archive(repo, 'rc-buggy', 'experimental', experimental, not_automatic=True)
                    # Local synthetic metadata is trusted only within this fixture;
                    # production source authentication and trust are unchanged.
                    (root / 'sources.list').write_text(''.join(
                        f'deb [trusted=yes arch=amd64] file:{repo} {name} main\n'
                        for name in (suite, 'sid', 'rc-buggy')))
                    updated = self.invoke(root, '/usr/bin/apt-get', 'update')
                    self.assertEqual(updated.returncode, 0, updated.stdout + updated.stderr)
                    for package, version in (
                        ('curl', native_curl), ('libcurl4t64', native_curl),
                        ('libcurl4-openssl-dev', native_curl),
                        ('openssl', native_ssl), ('libssl-dev', native_ssl),
                        ('libssl3t64', native_ssl), ('openssl-provider-legacy', native_ssl),
                        ('libssl4', '(none)'), ('fixture-experimental-only', '(none)'),
                        *((name, LLVM_VERSION) for name in closure),
                    ):
                        policy = self.invoke(root, '/usr/bin/apt-cache', 'policy', package)
                        self.assertEqual(policy.returncode, 0, policy.stderr)
                        self.assertIn(f'Candidate: {version}\n', policy.stdout)
                    # Use the authored pkgsel tokens, not reconstructed selectors.
                    role = 'desktop/full.cfg' if family == 'desktop' else 'server/devops.cfg'
                    selected = (DI / suite / 'classes/class-select/role' / role).read_text()
                    role_packages = [token for line in selected.splitlines()
                                     if line.startswith('d-i pkgsel/include string ')
                                     for token in line.split()[3:]]
                    llvm_requests = [token for token in role_packages if token.partition('/')[0] in closure]
                    self.assertEqual(set(llvm_requests), set(closure))
                    apt_fragment = (DI / suite / 'fragments/apt.cfg').read_text()
                    baseline = [token for line in apt_fragment.splitlines()
                                if line.startswith('d-i pkgsel/include string ')
                                for token in line.split()[3:]
                                if token.partition('/')[0] in ('curl', 'libcurl4t64', 'openssl', 'libssl3t64')]
                    self.assertEqual(set(baseline),
                                     {f'{name}/{suite}' for name in ('curl', 'libcurl4t64', 'openssl', 'libssl3t64')})
                    solved = self.invoke(root, '/usr/bin/apt-get', '--simulate', '--no-install-recommends',
                                         'install', *baseline, *llvm_requests, 'libcurl4-openssl-dev')
                    self.assertEqual(solved.returncode, 0, solved.stdout + solved.stderr)
                    installed = dict(re.findall(r'^Inst (\S+) \((\S+)', solved.stdout, re.M))
                    for name in closure:
                        self.assertEqual(installed.get(name), LLVM_VERSION, solved.stdout)
                    for name in ('curl', 'libcurl4t64', 'libcurl4-openssl-dev'):
                        self.assertEqual(installed.get(name), native_curl, solved.stdout)
                    for name in ('openssl', 'libssl3t64', 'libssl-dev', 'openssl-provider-legacy'):
                        self.assertEqual(installed.get(name), native_ssl, solved.stdout)
                    self.assertNotIn('libssl4', installed)
                    self.assertNotIn(EXPERIMENTAL_CURL, installed.values())
                    # An unsatisfied dependency must not silently escape into
                    # Experimental when the native candidate is insufficient.
                    rejected = self.invoke(root, '/usr/bin/apt-get', '--simulate',
                                           '--no-install-recommends', 'install', 'fixture-incompatible')
                    self.assertNotEqual(rejected.returncode, 0, rejected.stdout + rejected.stderr)

    def test_foreign_kernel_candidates_are_excluded_but_driver_packages_remain(self):
        blocked = ('kernel-pika', 'kernel-pika-runtime', 'kernel-pika-legacy',
                   'kernel-pika-legacy-runtime', 'kernel-pika-config',
                   'linux-image-6.18.55-pikaos', 'linux-headers-6.18.55-pikaos',
                   'linux-image-7.2.3-pikaos-legacy', 'linux-headers-7.2.3-pikaos-legacy',
                   'linux-modules-6.18.55-pikaos', 'linux-kbuild-6.18.55-pikaos',
                   'linux-image-vendor-fixture', 'linux-headers-vendor-fixture')
        allowed = {'nvidia-kernel-dkms-580': '580.196.07-101pika2',
                   'libgbm1': '26.3.1-101pika1'}
        records = [(name, '99-101pika1', name, '') for name in blocked]
        records.extend((name, version, name, '') for name, version in allowed.items())
        for suite in ('forky', 'trixie'):
            for family in ('desktop', 'server'):
                with self.subTest(suite=suite, family=family), tempfile.TemporaryDirectory(
                        prefix='foreign-kernel-exclusion-') as temporary:
                    root = Path(temporary)
                    for name in ('lists/partial', 'archives/partial', 'log', 'empty', 'preferences.d'):
                        (root / name).mkdir(parents=True)
                    (root / 'status').touch()
                    (root / 'apt.conf').touch()
                    prefs = DI / suite / 'hooks/target/etc/apt' / family / 'preferences.d'
                    for pref in sorted(prefs.glob('*.pref')):
                        shutil.copyfile(pref, root / 'preferences.d' / pref.name)
                    shutil.copyfile(prefs / 'optional/nvidia-legacy.pref',
                                    root / 'preferences.d/30-nvidia.pref')
                    write_archive(root / 'foreign', 'pika', 'pika', records)
                    (root / 'sources.list').write_text(
                        f'deb [trusted=yes arch=amd64] file:{root / "foreign"} pika main\n')
                    updated = self.invoke(root, '/usr/bin/apt-get', 'update')
                    self.assertEqual(updated.returncode, 0, updated.stdout + updated.stderr)
                    for package in blocked:
                        policy = self.invoke(root, '/usr/bin/apt-cache', 'policy', package)
                        self.assertEqual(policy.returncode, 0, policy.stderr)
                        self.assertIn('Candidate: (none)\n', policy.stdout, policy.stdout)
                    for package, version in allowed.items():
                        policy = self.invoke(root, '/usr/bin/apt-cache', 'policy', package)
                        self.assertEqual(policy.returncode, 0, policy.stderr)
                        expected = '(none)' if package == 'libgbm1' else version
                        self.assertIn(f'Candidate: {expected}\n', policy.stdout, policy.stdout)


    def test_pika_isolation_before_pkgsel(self):
        for suite in ('forky', 'trixie'):
            for family in ('desktop', 'server'):
                with self.subTest(suite=suite, family=family), tempfile.TemporaryDirectory(
                        prefix='pika-apt-solver-') as temporary:
                    root = Path(temporary)
                    for name in ('lists/partial', 'archives/partial', 'log', 'empty', 'preferences.d'):
                        (root / name).mkdir(parents=True)
                    (root / 'status').touch()
                    (root / 'apt.conf').touch()
                    prefs = DI / suite / 'hooks/target/etc/apt' / family / 'preferences.d'
                    self.assertFalse((prefs / 'custom/pikaos.pref').exists())
                    self.assertTrue((prefs / 'pikaos.pref').is_file())
                    for pref in sorted(prefs.glob('*.pref')):
                        shutil.copyfile(pref, root / 'preferences.d' / pref.name)
                    shutil.copyfile(prefs / 'optional/nvidia-opt-in.pref',
                                    root / 'preferences.d/30-nvidia.pref')
                    native = [('python3', '3.13-1', 'python3-defaults', ''),
                              ('python3-gi', '3.50-1', 'pygobject', 'python3'),
                              ('libgstreamer1.0-0', '1.26-1', 'gstreamer1.0', '')]
                    pika = [('python3', '99-1pika1', 'python3-defaults', ''),
                            ('python3-gi', '99-1pika1', 'pygobject', 'python3'),
                            ('python3-pika-only-fixture', '1', 'fixture', ''),
                            ('libgstreamer1.0-0', '1.28-1pika1', 'gstreamer1.0', 'python3-gi'),
                            ('libgstreamer1.0-dev', '1.28-1pika1', 'gstreamer1.0',
                             'libgstreamer1.0-0 (= 1.28-1pika1)'),
                            ('libgbm-dev', '26.3-1pika1', 'mesa', 'python3-pika-only-fixture')]
                    write_archive(root / 'native', suite, 'testing', native)
                    write_archive(root / 'pika', 'pika', 'pika', pika,
                                  component='nest', origin='PikaOS')
                    (root / 'sources.list').write_text(
                        f'deb [trusted=yes arch=amd64] file:{root / "native"} {suite} main\n'
                        f'deb [trusted=yes arch=amd64] file:{root / "pika"} pika nest\n')
                    updated = self.invoke(root, '/usr/bin/apt-get', 'update')
                    self.assertEqual(updated.returncode, 0, updated.stdout + updated.stderr)
                    expected_gst = '1.26-1' if suite == 'forky' else '1.28-1pika1'
                    for package, version in (
                        ('python3', '3.13-1'), ('python3-gi', '3.50-1'),
                        ('python3-pika-only-fixture', '(none)'),
                        ('libgstreamer1.0-0', expected_gst),
                    ):
                        policy = self.invoke(root, '/usr/bin/apt-cache', 'policy', package)
                        self.assertEqual(policy.returncode, 0, policy.stderr)
                        self.assertIn(f'Candidate: {version}\n', policy.stdout)
                    if suite == 'forky':
                        rejected_gst = self.invoke(root, '/usr/bin/apt-get', '--simulate',
                                                   '--no-install-recommends', 'install',
                                                   'libgstreamer1.0-dev')
                        self.assertNotEqual(rejected_gst.returncode, 0, rejected_gst.stdout + rejected_gst.stderr)
                    else:
                        solved = self.invoke(root, '/usr/bin/apt-get', '--simulate',
                                             '--no-install-recommends', 'install',
                                             'libgstreamer1.0-dev', 'python3')
                        self.assertEqual(solved.returncode, 0, solved.stdout + solved.stderr)
                        installed = dict(re.findall(r'^Inst (\S+) \((\S+)', solved.stdout, re.M))
                        self.assertEqual(installed.get('python3'), '3.13-1', solved.stdout)
                        self.assertEqual(installed.get('python3-gi'), '3.50-1', solved.stdout)
                        self.assertEqual(installed.get('libgstreamer1.0-dev'), '1.28-1pika1', solved.stdout)
                    rejected = self.invoke(root, '/usr/bin/apt-get', '--simulate',
                                           '--no-install-recommends', 'install', 'libgbm-dev')
                    self.assertNotEqual(rejected.returncode, 0, rejected.stdout + rejected.stderr)


    def test_desktop_mesa_egl_repair_selects_corrected_debian_closure(self):
        closure = ('libgbm-dev', 'libgbm1', 'libgl1-mesa-dri',
                   'libegl-mesa0', 'libglx-mesa0', 'mesa-libgallium',
                   'mesa-va-drivers', 'mesa-vdpau-drivers', 'mesa-drm-shim')
        fixed = '26.3.2-2'
        broken = '26.2.8-1'
        pika_old = '26.3.1-101pika1'
        pika_new = '26.3.3-101pika1'

        def mesa_records(version, *, pika_shim=False):
            records = []
            for name in closure:
                if name == 'mesa-libgallium':
                    deps = f'libmesa-stable (= {version})' if pika_shim else ''
                elif pika_shim and name == 'libglx-mesa0':
                    deps = f'mesa-libgallium (= {version}), libmesa-stable (= {version})'
                else:
                    deps = f'mesa-libgallium (= {version})'
                records.append((name, version, 'mesa', deps))
            if pika_shim:
                records.append(('libmesa-stable', version, 'mesa', ''))
            return records

        for suite in ('forky', 'trixie'):
            for family, legacy in (('desktop', False), ('desktop', True), ('server', True)):
                with self.subTest(suite=suite, family=family, legacy=legacy), tempfile.TemporaryDirectory(
                        prefix='mesa-egl-selection-') as temporary:
                    root = Path(temporary)
                    for name in ('lists/partial', 'archives/partial', 'log', 'empty', 'preferences.d'):
                        (root / name).mkdir(parents=True)
                    (root / 'status').touch()
                    (root / 'apt.conf').touch()
                    prefs = DI / suite / 'hooks/target/etc/apt' / family / 'preferences.d'
                    for pref in sorted(prefs.glob('*.pref')):
                        shutil.copyfile(pref, root / 'preferences.d' / pref.name)
                    if legacy:
                        shutil.copyfile(prefs / 'optional/nvidia-legacy.pref',
                                        root / 'preferences.d/30-nvidia.pref')
                    write_archive(root / 'forky', 'forky', 'testing',
                                  mesa_records(fixed) + mesa_records(broken)
                                  + [('mesa-vulkan-drivers', fixed, 'mesa', '')])
                    write_archive(root / 'pika', 'pika', 'pika',
                                  mesa_records(pika_old, pika_shim=True)
                                  + mesa_records(pika_new, pika_shim=True),
                                  component='cockatiel', origin='. pika')
                    write_archive(root / 'experimental', 'rc-buggy', 'experimental',
                                  mesa_records('26.3.1-1'))
                    (root / 'sources.list').write_text(
                        f'deb [trusted=yes arch=amd64] file:{root / "forky"} forky main\n'
                        f'deb [trusted=yes arch=amd64] file:{root / "pika"} pika cockatiel\n'
                        f'deb [trusted=yes arch=amd64] file:{root / "experimental"} rc-buggy main\n')
                    updated = self.invoke(root, '/usr/bin/apt-get', 'update')
                    self.assertEqual(updated.returncode, 0, updated.stdout + updated.stderr)
                    for name in closure:
                        policy = self.invoke(root, '/usr/bin/apt-cache', 'policy', name)
                        self.assertEqual(policy.returncode, 0, policy.stderr)
                        self.assertIn(f'Candidate: {fixed}\n', policy.stdout, policy.stdout)
                        self.assertRegex(policy.stdout, r'26\.2\.8-1\s+-1')
                        self.assertRegex(policy.stdout, r'26\.3\.1-101pika1\s+-1')
                        self.assertRegex(policy.stdout, r'26\.3\.3-101pika1\s+-1')
                    for name, expected_cand in (
                        ('mesa-vulkan-drivers', fixed if (suite == 'forky' and family == 'desktop') else '(none)'),
                        ('libmesa-stable', '(none)'),
                    ):
                        policy = self.invoke(root, '/usr/bin/apt-cache', 'policy', name)
                        self.assertIn(f'Candidate: {expected_cand}\n', policy.stdout)
                    solved = self.invoke(root, '/usr/bin/apt-get', '--simulate',
                                         '--no-install-recommends', 'install', *closure)
                    self.assertEqual(solved.returncode, 0, solved.stdout + solved.stderr)
                    installed = dict(re.findall(r'^Inst (\S+) \((\S+)', solved.stdout, re.M))
                    self.assertEqual({name: installed.get(name) for name in closure},
                                     dict.fromkeys(closure, fixed), solved.stdout)
                    self.assertNotIn('libmesa-stable', installed)


if __name__ == '__main__':
    unittest.main()
