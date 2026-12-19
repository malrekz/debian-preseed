"""Secure Boot package selection regression; run only in isolated test image."""
from __future__ import annotations

from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from isolation import require_test_isolation
require_test_isolation()

import re
import subprocess
import unittest

SOURCE = Path(__file__).resolve().parents[1]
ANSWERS = SOURCE / 'scripts/preseed/answers.sh'
SUITES = SOURCE.parent


def function_source(text: str, name: str) -> str:
    start = re.search(r'^' + re.escape(name) + r'\(\) [({]\n', text, re.M)
    if start is None:
        raise ValueError('missing fixture function: ' + name)
    following = re.search(r'^\w+\(\) [({]', text[start.end():], re.M)
    end = start.end() + following.start() if following else len(text)
    return text[start.start():end]


class SecureBootPackagePolicyTests(unittest.TestCase):
    def run_policy(self, required, selected, shell):
        source = function_source(ANSWERS.read_text(), 'resolve_policy_subset')
        return subprocess.run(
            [*shell, '-eu', '-c', source + '''
installer_fatal() { printf '%s\n' "$*" >&2; exit 51; }
INSTALLER_ARCH_CLASS=amd64
resolve_policy_subset fixture "$1" "$2"
''', 'fixture', required, selected],
            cwd=SOURCE, env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'},
            capture_output=True, text=True, timeout=5)

    def test_selected_package_identity_and_exact_apt_request(self):
        for shell in (('/bin/dash',), ('/bin/busybox', 'sh')):
            for required, selected, expected in (
                ('openssl mokutil', 'mokutil openssl/forky', 'openssl/forky mokutil'),
                ('openssl', 'openssl/trixie', 'openssl/trixie'),
                ('openssl', 'openssl:amd64/forky', 'openssl:amd64/forky'),
                ('openssl', 'openssl:native/trixie', 'openssl:native/trixie'),
                ('openssl', 'openssl', 'openssl'),
            ):
                with self.subTest(shell=shell, selected=selected):
                    result = self.run_policy(required, selected, shell)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stdout.strip(), expected)

    def test_missing_and_conflicting_selection_remain_fatal(self):
        for shell in (('/bin/dash',), ('/bin/busybox', 'sh')):
            for selected in ('libssl3t64 openssl-provider-legacy', 'openssl:i386/forky',
                             'openssl/', 'openssl/forky/extra', 'openssl openssl/forky',
                             'openssl/forky openssl/trixie'):
                with self.subTest(shell=shell, selected=selected):
                    result = self.run_policy('openssl', selected, shell)
                    self.assertEqual(result.returncode, 51, result.stderr)
                    self.assertIn('openssl', result.stderr)
                    self.assertFalse(result.stdout)

    def test_both_suite_baselines_satisfy_real_secure_boot_requirements(self):
        text = ANSWERS.read_text()
        required = re.search(r'^SECURE_BOOT_SUPPORT_PACKAGES="([^"]+)"$', text, re.M)
        self.assertIsNotNone(required)
        for suite in ('forky', 'trixie'):
            fragment = (SUITES / suite / 'fragments/apt.cfg').read_text()
            arch = (SUITES / suite / 'classes/class-auto/arch/amd64.cfg').read_text()
            selected = ' '.join(line.split(None, 3)[3]
                                for line in (fragment + '\n' + arch).splitlines()
                                if line.startswith('d-i pkgsel/include string '))
            for shell in (('/bin/dash',), ('/bin/busybox', 'sh')):
                with self.subTest(suite=suite, shell=shell):
                    result = self.run_policy(required[1], selected, shell)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn('openssl/' + suite, result.stdout.split())
                    self.assertNotIn('openssl', result.stdout.split())

    def test_installed_support_inventory_is_single_exact_dpkg_query(self):
        grub = (SOURCE / 'scripts/late/grub.sh').read_text()
        body = function_source(grub, 'secure_boot_selected_packages_installed')
        # Execute only a data-only shell probe with injected dpkg output;
        # never inspect an actual package database or chroot in this case.
        body = body.replace('__INSTALLER_PATH_DIR_BIN__', '/bin')
        body = body.replace('dpkg-query -W', 'fixture_dpkg_query -W')
        stubs = r'''
test_in_target() {
    [ "$1" = /bin/sh ] && [ "$2" = -c ] || return 90
    shift 2
    body=$1
    shift
    /bin/dash -eu -c '
fixture_dpkg_query() {
    [ "$#" = 6 ] && [ "$1" = -W ] &&
      [ "$2" = "-f=\${db:Status-Status} \${db:Status-Eflag}\n" ] &&
      [ "$3" = -- ] && [ "$4" = openssl ] &&
      [ "$5" = cryptsetup:amd64 ] && [ "$6" = mokutil ] || return 91
    [ "$QUERY" = ok ] || return 1
    printf "%s\n" "$ROWS"
}
'"$body" "$@"
}
'''
        for rows, query, expected in (
            ('installed ok\ninstalled ok\ninstalled ok', 'ok', 0),
            ('installed ok\nunpacked ok\ninstalled ok', 'ok', 1),
            ('installed ok\ninstalled reinstreq\ninstalled ok', 'ok', 1),
            ('installed ok\ninstalled ok', 'ok', 1),
            ('installed ok\ninstalled ok\ninstalled ok\ninstalled ok', 'ok', 1),
            ('installed ok\ninstalled ok\ninstalled ok', 'error', 1),
        ):
            result = subprocess.run(
                ['/bin/dash', '-eu', '-c', stubs + body +
                 '\nsecure_boot_selected_packages_installed openssl:native/forky cryptsetup:amd64 mokutil\n'],
                env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'ROWS': rows, 'QUERY': query},
                capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, expected, result.stderr)

    def test_early_dkms_stages_no_kernel_signing_hooks(self):
        grub = (SOURCE / 'scripts/late/grub.sh').read_text()
        hook = (SOURCE / 'hooks/installer/pre-pkgsel.d/90secure-boot-dkms.sh').read_text()
        tool = (SOURCE / 'hooks/target/usr/libexec/install-tools/secure-boot-tool.tmpl').read_text()
        stage = function_source(grub, 'stage_target_secure_boot_runtime_assets')
        prepare = function_source(tool, 'cmd_prepare_dkms')
        stubs = r'''
ensure_target_secure_boot_state_mount() { printf '%s\n' mount-state; }
write_target_secure_boot_payloads() { printf '%s\n' publish-assets; }
remove_target_secure_boot_crypttab_entry() { printf '%s\n' crypttab; }
install_target_secure_boot_kernel_hooks() { printf '%s\n' kernel-hooks; }
installer_fatal() { exit 51; }
'''
        expected = ['mount-state', 'publish-assets', 'crypttab']
        for shell in (('/bin/dash',), ('/bin/busybox', 'sh')):
            for mode in ('dkms-only', ''):
                with self.subTest(shell=shell, mode=mode):
                    result = subprocess.run(
                        [*shell, '-eu', '-c', stubs + stage +
                         '\nstage_target_secure_boot_runtime_assets "$1"\n',
                         'fixture', mode],
                        cwd=SOURCE, env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'},
                        capture_output=True, text=True, timeout=5)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stdout.splitlines(),
                                     expected + ([] if mode else ['kernel-hooks']))
        self.assertIn('\nstage_target_secure_boot_runtime_assets dkms-only\n', hook)
        self.assertIn('\nrun_installer_secure_boot_install_tool prepare-dkms\n', hook)
        self.assertNotIn('require_secure_boot_signing_commands', prepare)
        self.assertNotIn('sbsign', prepare)


if __name__ == '__main__':
    unittest.main()
