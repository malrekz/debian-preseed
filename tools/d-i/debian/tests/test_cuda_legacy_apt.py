#!/usr/bin/env python3
"""CUDA-legacy regression tests, including real APT and disposable signing keys.

Only loopback repositories and private APT directories are used. Test packages
are downloaded, never installed. Set CUDA_TEST_APT_ROOT to an extracted Debian
APT/libapt-pkg tree to repeat the same tests with a different APT version.
"""
from __future__ import annotations

# Refuse host execution before importing runtime helpers or creating fixtures.
from pathlib import Path as _IsolationPath
import sys as _isolation_sys
_isolation_sys.path.insert(0, str(_IsolationPath(__file__).resolve().parents[3] / 'tools'))
# Copied checker/GUI fixtures still use the verified private checkout gate.
_isolation_sys.path.insert(0, '/workspace/repository/tools')
from isolation import require_test_isolation as _require_test_isolation
_isolation_sys.path.pop(0)
_require_test_isolation()

from payload_fixture import installed_script, installed_argv as payload_installed_argv, source_exists as payload_source_exists, source_is_file as payload_source_is_file, source_stat as payload_source_stat
from payload_fixture import copy2 as payload_copy2, read_bytes as payload_read_bytes, read_text as payload_read_text

import email.utils
import functools
import hashlib
import http.server
import os
from pathlib import Path
import pwd
import shlex
import shutil
import stat
import subprocess
import tempfile
import threading
import time
import unittest

from test_environment import skip_unless_installer_apt_ancestry, skip_unless_loopback_inet

SEED = Path(__file__).resolve().parents[1]
LIB = SEED / 'scripts/common/lib.sh'
REPO = 'https://developer.download.nvidia.com/compute/cuda/repos/debian12/x86_64/'
SOURCE_PATH = 'etc/apt/sources.list'
OLD_SOURCE_KEY_SUFFIX = 'A' * 40
KEY_PATH = '/etc/apt/keyrings/cuda-legacy-archive-key.asc'
KEY_FINGERPRINT = 'EB693B3035CD5710E231E123A4B469963BF863CC'
REQUIRED = ('arch=amd64', 'trusted=yes', 'allow-insecure=yes', 'allow-weak=yes',
            'allow-downgrade-to-insecure=yes', 'check-valid-until=no', 'check-date=no',
            'pdiffs=no', 'by-hash=no', 'lang=en')


def shell(text: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    cuda_contract = {
        'CUDA_LEGACY_REPOSITORY_URL': REPO,
        'CUDA_LEGACY_TOOLKIT_VERSIONS': '12.8 12.9',
        'CUDA_LEGACY_TOOLKIT_DEFAULT_VERSION': '12.9',
        'TARGET_ROOT': '/target',
        'DIR_APT': '/etc/apt',
        'DIR_APT_KEYRINGS': '/etc/apt/keyrings',
        'DIR_USR_BIN': '/usr/bin',
        'DIR_ETC': '/etc',
        'DIR_APT_SOURCES_LIST_D': '/etc/apt/sources.list.d',
        'DIR_VAR': '/var',
        'DIR_VAR_CACHE': '/var/cache',
        'DIR_TMP': '/tmp',
    }
    return subprocess.run(payload_installed_argv(['/bin/sh', '-eu', '-c', '. ' + shlex.quote(str(LIB)) + '\n' + text]),
                          env={**os.environ, **cuda_contract, **(env or {})}, capture_output=True,
                          text=True, timeout=20)


def rendered_source(keyed=False) -> str:
    lifetime = 'installer-keyed' if keyed else 'installer'
    result = shell(f'installer_cuda_source_line {REPO} / "" {lifetime}')
    if result.returncode:
        raise RuntimeError(result.stderr)
    return result.stdout


class CudaLifecycleTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='cuda-lifecycle-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.env = {'INSTALLER_TARGET_DIR': str(self.root)}
        self.source = self.root / SOURCE_PATH

    def test_source_scoped_exception_needs_no_legacy_key_and_allows_weak_metadata(self):
        line = rendered_source()
        for option in REQUIRED:
            self.assertIn(option, line)
        for forbidden in ('sequoia.config', 'signed-by='):
            self.assertNotIn(forbidden, line)
        self.assertEqual(line.count(REPO), 1)
        self.assertEqual(len(line.splitlines()), 1)

    def test_keyed_source_pins_only_the_approved_primary_certificate(self):
        line = rendered_source(keyed=True)
        for option in REQUIRED:
            self.assertIn(option, line)
        self.assertIn(f'signed-by={KEY_PATH},{KEY_FINGERPRINT}!', line)
        self.assertEqual(line.count(REPO), 1)
        self.assertNotIn('trusted.gpg', line)
        bad = shell(f'installer_cuda_source_line {REPO} / "" installer-keyed',
                    {**self.env, 'DIR_APT_KEYRINGS': '/etc/apt/trusted.gpg.d'})
        self.assertNotEqual(bad.returncode, 0)

    def test_primary_fingerprint_requires_one_public_certificate(self):
        listing = self.root / 'listing'
        primary = f'pub:::::::::\nfpr:::::::::{KEY_FINGERPRINT}:\n'
        wrong = f'pub:::::::::\nfpr:::::::::{OLD_SOURCE_KEY_SUFFIX}:\n'
        for rows, accepted in (
                (primary, True),
                (primary + 'sub:::::::::\nfpr:::::::::' + OLD_SOURCE_KEY_SUFFIX + ':\n', True),
                (wrong, False), (primary + wrong, False),
                ('sec:::::::::\nfpr:::::::::' + KEY_FINGERPRINT + ':\n', False),
                ('pub:::::::::\nsub:::::::::\nfpr:::::::::' + KEY_FINGERPRINT + ':\n', False),
                ('', False)):
            with self.subTest(rows=rows):
                listing.write_text(rows)
                result = shell('installer_cuda_key_fingerprint_matches ' +
                               shlex.quote(str(listing)), self.env)
                self.assertEqual(result.returncode == 0, accepted, result.stderr)

    def key_fixture(self, mode, *, cached='miss', network='valid', repeat=False,
                    refresh=False):
        # No fixture command can acquire network data or execute target GPG.
        # Supply only an executable admission marker and intercept the
        # bounded chroot call, checking the production argv and stdin.
        gpg = self.root / 'usr/bin/gpg'
        gpg.parent.mkdir(parents=True, exist_ok=True)
        gpg.write_text('#!/bin/sh\nexit 91\n')
        gpg.chmod(0o755)
        trace = self.root / 'key-trace'
        trace.write_text('')
        code = r'''
installer_info() { :; }
installer_warn() { printf '%s\n' "$*" >&2; }
source_installation_mode_effective() { printf '%s\n' "$FIXTURE_MODE"; }
fixture_key() {
    case "$1" in
      valid|wrong)
        printf '%s\n%s\n' '-----BEGIN PGP PUBLIC KEY BLOCK-----' "$1" >"$2" ;;
      malformed) printf 'not a certificate\n' >"$2" ;;
      uncertain) return 76 ;;
      *) return 1 ;;
    esac
}
offline_apt_target_https_key() {
    printf 'network\n' >>"$FIXTURE_TRACE"
    [ "$FIXTURE_MODE" != offline ] || return 76
    [ "$1" = "${CUDA_LEGACY_REPOSITORY_URL}3bf863cc.pub" ] &&
      [ "$3:$4" = 20:8 ] && [ "$TARGET_ROOT" = "$INSTALLER_TARGET_DIR" ] || return 76
    fixture_key "$FIXTURE_NETWORK" "$2"
}
installer_artifact_hint_candidate() {
    printf 'cache\n' >>"$FIXTURE_TRACE"
    external_artifact_hint_key_valid "$1" &&
      [ "$1" = "cuda-legacy-key-$FIXTURE_HINT" ] &&
      [ "$3" = 32768 ] || return 76
    fixture_key "$FIXTURE_CACHED" "$2"
}
installer_artifact_hint_publish() {
    printf 'publish\n' >>"$FIXTURE_TRACE"
    [ "$1" = "cuda-legacy-key-$FIXTURE_HINT" ] && [ "$4" = 32768 ] || return 76
    actual=$(source_sha256 <"$3") || return 76
    [ "${actual%% *}" = "$2" ]
}
installer_run_bounded() (
    printf 'inspect\n' >>"$FIXTURE_TRACE"
    [ "$1:$2:$3:$4" = "10:chroot:$INSTALLER_TARGET_DIR:$DIR_USR_BIN/gpg" ] || exit 76
    shift 4
    [ "$1:$2" = "--no-options:--homedir" ] || exit 76
    case "$3" in "$DIR_APT_KEYRINGS"/.cuda-legacy-key.??????/gnupg) ;; *) exit 76 ;; esac
    [ -d "$INSTALLER_TARGET_DIR$3" ] || exit 76
    case " $* " in *" --show-keys - "*) ;; *) exit 76 ;; esac
    IFS= read -r header && IFS= read -r identity || exit 76
    [ "$header" = '-----BEGIN PGP PUBLIC KEY BLOCK-----' ] || exit 76
    case "$identity" in
      valid) fingerprint=$FIXTURE_FINGERPRINT ;;
      wrong) fingerprint=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA ;;
      *) exit 76 ;;
    esac
    printf 'pub:::::::::\nfpr:::::::::%s:\n' "$fingerprint"
)
installer_cuda_stage_target_source "$CUDA_LEGACY_REPOSITORY_URL" /
if [ "$FIXTURE_REPEAT" = yes ]; then
    installer_cuda_stage_target_source "$CUDA_LEGACY_REPOSITORY_URL" /
fi
if [ "$FIXTURE_REFRESH" = yes ]; then
    installer_apt_strip_cdrom() { :; }
    run_in_target() (
        [ "$1" = 'refresh explicitly trusted legacy CUDA metadata' ] || exit 76
        config=
        for argument do
            case "$argument" in APT_CONFIG=*) config=${argument#APT_CONFIG=} ;; esac
        done
        [ -n "$config" ] || exit 76
        source=$(sed -n 's/^Dir::Etc::sourcelist "\([^"]*\)";$/\1/p' "$INSTALLER_TARGET_DIR$config")
        [ -n "$source" ] || exit 76
        cmp -s "$INSTALLER_TARGET_DIR$source" "$INSTALLER_TARGET_DIR/etc/apt/sources.list" || exit 76
        printf 'refresh\n' >>"$FIXTURE_TRACE"
    )
    installer_cuda_refresh_target_apt
fi
'''
        result = shell(code, {**self.env, 'FIXTURE_MODE': mode,
                              'FIXTURE_CACHED': cached, 'FIXTURE_NETWORK': network,
                              'FIXTURE_REPEAT': 'yes' if repeat else 'no',
                              'FIXTURE_REFRESH': 'yes' if refresh else 'no',
                              'FIXTURE_TRACE': str(trace),
                              'FIXTURE_FINGERPRINT': KEY_FINGERPRINT,
                              'FIXTURE_HINT': KEY_FINGERPRINT.lower()})
        return result, trace.read_text().splitlines()

    @skip_unless_installer_apt_ancestry
    def test_online_key_is_validated_cached_and_reused_for_late_refresh(self):
        result, calls = self.key_fixture('online', repeat=True, refresh=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls, ['network', 'inspect', 'publish', 'inspect', 'refresh'])
        key = self.root / KEY_PATH.lstrip('/')
        self.assertEqual(key.read_text().splitlines()[1], 'valid')
        self.assertEqual(stat.S_IMODE(key.stat().st_mode), 0o644)
        self.assertEqual(payload_read_text(self.source), rendered_source(keyed=True))
        self.assertFalse((key.parent.parent / 'trusted.gpg.d').exists())
        self.assertFalse(list(key.parent.glob('.cuda-legacy-key.*')))

    @skip_unless_installer_apt_ancestry
    def test_prefer_offline_key_cache_hit_never_fetches(self):
        result, calls = self.key_fixture('prefer-offline', cached='valid')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls, ['cache', 'inspect'])
        self.assertEqual(payload_read_text(self.source), rendered_source(keyed=True))

    @skip_unless_installer_apt_ancestry
    def test_wrong_cached_fingerprint_falls_back_to_upstream(self):
        result, calls = self.key_fixture('prefer-offline', cached='wrong')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls, ['cache', 'inspect', 'network', 'inspect', 'publish'])
        self.assertEqual(payload_read_text(self.source), rendered_source(keyed=True))

    @skip_unless_installer_apt_ancestry
    def test_offline_missing_key_never_contacts_network(self):
        result, calls = self.key_fixture('offline', cached='miss')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls, ['cache'])
        self.assertEqual(payload_read_text(self.source), rendered_source())
        self.assertFalse((self.root / KEY_PATH.lstrip('/')).exists())

    @skip_unless_installer_apt_ancestry
    def test_offline_wrong_key_is_not_published_or_downloaded(self):
        result, calls = self.key_fixture('offline', cached='wrong')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls, ['cache', 'inspect'])
        self.assertEqual(payload_read_text(self.source), rendered_source())
        self.assertFalse((self.root / KEY_PATH.lstrip('/')).exists())

    @skip_unless_installer_apt_ancestry
    def test_offline_valid_key_is_scoped_without_network(self):
        result, calls = self.key_fixture('offline', cached='valid')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls, ['cache', 'inspect'])
        self.assertEqual(payload_read_text(self.source), rendered_source(keyed=True))

    @skip_unless_installer_apt_ancestry
    def test_online_invalid_key_does_not_block_legacy_source(self):
        result, calls = self.key_fixture('online', network='wrong')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls, ['network', 'inspect', 'cache'])
        self.assertEqual(payload_read_text(self.source), rendered_source())
        self.assertFalse((self.root / KEY_PATH.lstrip('/')).exists())

    @skip_unless_installer_apt_ancestry
    def test_uncertain_key_worker_is_not_mistaken_for_optional_miss(self):
        result, calls = self.key_fixture('online', network='uncertain')
        self.assertEqual(result.returncode, 76, result.stderr)
        self.assertEqual(calls, ['network'])
        self.assertFalse(self.source.exists())

    def test_source_policy_cannot_be_reused_for_another_origin_suite_or_components(self):
        cases = [(REPO.replace('https:', 'http:'), '/', ''),
                 (REPO.replace('debian12', 'debian13'), '/', ''),
                 (REPO+'evil/', '/', ''), (REPO, 'forky', ''),
                 (REPO, '/', 'main'), (REPO+'\ndeb bad', '/', '')]
        for args in cases:
            with self.subTest(args=args):
                self.assertNotEqual(shell('installer_cuda_source_line ' + shlex.join(args)).returncode, 0)

    @skip_unless_installer_apt_ancestry
    def test_stage_publishes_repeatably_without_the_archive_key(self):
        key = self.root/KEY_PATH.lstrip('/')
        for _ in range(2):
            result = shell(f'installer_fetch_url() {{ return 97; }}\n'
                           f'installer_cuda_stage_target_source {REPO} /', self.env)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(payload_read_text(self.source), rendered_source())
            self.assertEqual(stat.S_IMODE(payload_source_stat(self.source).st_mode), 0o644)
            self.assertFalse(payload_source_exists(key))
            self.assertFalse(list(self.source.parent.glob('.cuda-legacy.*')))
        self.assertFalse(payload_source_exists(self.root/'usr/share/apt/default-sequoia.config'))

    @skip_unless_installer_apt_ancestry
    def test_old_signed_source_is_replaced_without_key_staging(self):
        self.source.parent.mkdir(parents=True)
        self.source.write_text(f'deb [arch=amd64 signed-by={KEY_PATH},{OLD_SOURCE_KEY_SUFFIX}] {REPO} /\n')
        result = shell(f'installer_fetch_url() {{ return 97; }}\n'
                       f'installer_cuda_stage_target_source {REPO} /', self.env)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(payload_read_text(self.source), rendered_source())
        self.assertFalse(payload_source_exists(self.root/KEY_PATH.lstrip('/')))

    def test_invalid_input_does_not_change_existing_source(self):
        self.source.parent.mkdir(parents=True)
        self.source.write_text('previous source\n')
        result = shell('installer_cuda_stage_target_source https://evil.invalid/ /', self.env)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(payload_read_text(self.source), 'previous source\n')

    @skip_unless_installer_apt_ancestry
    def test_failed_atomic_publish_preserves_old_file_and_cleans_temporary(self):
        self.source.parent.mkdir(parents=True)
        self.source.write_text('old\n')
        result = shell(f'installer_fetch_url() {{ return 97; }}\n'
                       f'mv() {{ return 73; }}\ninstaller_cuda_stage_target_source {REPO} /', self.env)
        self.assertEqual(result.returncode, 73, result.stderr)
        self.assertEqual(payload_read_text(self.source), 'old\n')
        self.assertFalse(list(self.source.parent.glob('.cuda-legacy.*')))

    def test_symlink_source_is_refused(self):
        self.source.parent.mkdir(parents=True)
        victim = self.root/'victim'; victim.write_text('untouched')
        self.source.symlink_to(victim)
        result = shell(f'installer_cuda_stage_target_source {REPO} /', self.env)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(payload_read_text(victim), 'untouched')

    def test_refresh_scopes_insecure_cuda_exception_without_global_config(self):
        for status in (0, 100):
            with self.subTest(status=status):
                calls = self.root/'calls'
                result = shell(f'''run_in_target() {{
  printf '%s\\n' "$*" >{shlex.quote(str(calls))}
  return {status}
}}
installer_apt_strip_cdrom() {{ :; }}
installer_cuda_refresh_target_apt
''', self.env)
                self.assertEqual(result.returncode, status, result.stderr)
                text = payload_read_text(calls)
                self.assertEqual(len(text.splitlines()), 1)
                self.assertIn('APT_CONFIG=/etc/apt/.cuda-legacy-refresh.conf.', text)
                self.assertIn('APT::Get::List-Cleanup=0', text)
                for required in ('Acquire::AllowInsecureRepositories=true',
                                 'Acquire::AllowWeakRepositories=true',
                                 'Acquire::AllowDowngradeToInsecureRepositories=true',
                                 'APT::Get::AllowUnauthenticated=true',
                                 'Acquire::PDiffs=false', 'Acquire::By-Hash=false',
                                 'Acquire::Languages=none',
                                 'Acquire::IndexTargets::deb::Translations::DefaultEnabled=false'):
                    self.assertIn(required, text)
                self.assertIn('-u APT_SEQUOIA_CRYPTO_POLICY -u SEQUOIA_CRYPTO_POLICY', text)
                for forbidden in ('Acquire::AllowInsecureRepositories=false',
                                  'Acquire::AllowWeakRepositories=false',
                                  'Acquire::AllowDowngradeToInsecureRepositories=false',
                                  'APT::Get::AllowUnauthenticated=false',
                                  'Verify-Peer=false', 'sequoia.config',
                                  'Dir::Etc::sourceparts=-',
                                  'Dir::Etc::sourcelist=/etc/apt/sources.list'):
                    self.assertNotIn(forbidden, text)
                self.assertFalse(list((self.root/'etc/apt').glob('.cuda-legacy-refresh.conf.*')))
                self.assertFalse(list((self.root/'etc/apt').glob('.cuda-legacy-refresh.*')))

    def test_selected_cuda_stage_does_not_redetect_hardware(self):
        # The frozen class plan owns the NVIDIA hardware gate. CUDA's late
        # helper must only honor the selected optional/cuda-legacy class and
        # must not add a second GPU probe or mandatory key preflight.
        text = payload_read_text(SEED/'scripts/late/cuda-legacy.sh')
        self.assertIn('installer_cuda_legacy_selected', text)
        self.assertNotIn('installer_nvidia_gpu_detected', text)
        self.assertNotIn('installer_fetch_cuda_key', text)

    def test_unselected_class_does_not_request_late_cuda_state(self):
        result = shell(f'''. {shlex.quote(str(SEED/'scripts/late/cuda-legacy.sh'))}
installer_cuda_legacy_selected() {{ return 1; }}
cuda_legacy_target_apt_required
''')
        self.assertNotEqual(result.returncode, 0)

    def run_pre_pkgsel_hook(self, *, selected=True, apt_status=0):
        bootstrap = self.root/'bootstrap.sh'
        calls = self.root/'target-calls'
        bootstrap.write_text("""bootstrap_source_common_lib() {
  . "$CUDA_TEST_LIB"
  installer_runtime_log_file() { printf '%s/log\\n' "$INSTALLER_TARGET_DIR"; }
  installer_init_log_file() { :; }
  installer_finalize_log() { :; }
  installer_seed_base() { printf '%s\\n' "$CUDA_TEST_SEED"; }
  installer_persist_seed_source() { :; }
  installer_ensure_context_loaded() { :; }
  installer_cuda_legacy_selected() { return "$CUDA_TEST_SELECTED"; }
  installer_nvidia_gpu_detected() { return 1; }
  installer_fetch_file() { cp "$1/$2" "$3"; }
  installer_fetch_url() { return 97; }
  installer_apt_strip_cdrom() { :; }
  run_in_target() {
    printf '%s\\n' "$1" >>"$CUDA_TEST_CALLS"
    case "$1" in
      'refresh explicitly trusted legacy CUDA metadata')
        grep -q 'trusted=yes' "$INSTALLER_TARGET_DIR/etc/apt/sources.list" || return 91
        return "$CUDA_TEST_APT_STATUS" ;;
    esac
    return 0
  }
}
bootstrap_source_common_support_libs() { :; }
""")
        env = {**os.environ, **self.env, 'TARGET_ROOT': str(self.root),
               'INSTALLER_BOOTSTRAP_LIB': str(bootstrap),
               'INSTALLER_CUDA_PREPKGSEL_ENV_DIR': str(self.root/'hook-env'),
               'CUDA_TEST_LIB': str(installed_script(LIB)), 'CUDA_TEST_SEED': str(SEED),
               'CUDA_TEST_SELECTED': '0' if selected else '1',
               'CUDA_TEST_APT_STATUS': str(apt_status), 'CUDA_TEST_CALLS': str(calls)}
        result = subprocess.run(payload_installed_argv(['/bin/sh', str(SEED/'hooks/installer/pre-pkgsel.d/91cuda-legacy-apt.sh')]),
                                env=env, text=True, capture_output=True, timeout=15)
        return result, calls

    @skip_unless_installer_apt_ancestry
    def test_entire_selected_pre_pkgsel_hook_stages_trusted_source_before_refresh(self):
        for _ in range(2):
            result, calls = self.run_pre_pkgsel_hook()
            self.assertEqual(result.returncode, 0, result.stdout+result.stderr)
            self.assertEqual(payload_read_text(self.source), rendered_source())
        invocations = payload_read_text(calls).splitlines()
        self.assertEqual(len(invocations), 4)
        self.assertIn('repair legacy CUDA target apt directories', invocations[0])
        self.assertIn('refresh explicitly trusted legacy CUDA metadata', invocations[1])

    def test_entire_unselected_pre_pkgsel_hook_leaves_apt_untouched(self):
        result, calls = self.run_pre_pkgsel_hook(selected=False)
        self.assertEqual(result.returncode, 0, result.stdout+result.stderr)
        self.assertFalse(payload_source_exists(self.source))
        self.assertFalse(payload_source_exists(calls))

    @skip_unless_installer_apt_ancestry
    def test_entire_pre_pkgsel_hook_propagates_real_apt_failure(self):
        result, calls = self.run_pre_pkgsel_hook(apt_status=100)
        self.assertEqual(result.returncode, 100, result.stdout+result.stderr)
        self.assertEqual(payload_read_text(self.source), rendered_source())
        self.assertEqual(payload_read_text(calls).count('refresh explicitly trusted legacy CUDA metadata'), 1)

    def test_pre_pkgsel_and_late_use_one_scoped_trusted_publisher(self):
        for relative in ('hooks/installer/pre-pkgsel.d/91cuda-legacy-apt.sh',
                         'scripts/late/cuda-legacy.sh'):
            text = payload_read_text(SEED/relative)
            self.assertIn('installer_cuda_stage_target_source', text)
            for forbidden in ('installer_fetch_cuda_key', 'installer_nvidia_gpu_detected'):
                self.assertNotIn(forbidden, text)
        common = payload_read_text(LIB)
        self.assertNotIn('installer_fetch_cuda_key()', common)
        self.assertNotIn('installer_cuda_compat_policy()', common)
        self.assertNotIn('default-sequoia.config', common)
        self.assertNotIn('verify legacy CUDA metadata with default APT policy', common)

    def test_general_refresh_restores_cuda_source_on_success_and_failure(self):
        self.source.parent.mkdir(parents=True)
        self.source.write_text(rendered_source())
        for status in (0, 7):
            result = shell(f'''. {shlex.quote(str(SEED/'scripts/late/storage-maintenance.sh'))}
run_in_target() {{
  ! grep -Fq {shlex.quote(REPO)} {shlex.quote(str(self.source))} || exit 81
  [ -f {shlex.quote(str(self.source))}.installer-disabled ] || exit 82
  exit {status}
}}
refresh_non_cuda_target_metadata apt-get update
''', self.env)
            self.assertEqual(result.returncode, status, result.stderr)
            self.assertEqual(payload_read_text(self.source), rendered_source())
            self.assertFalse(payload_source_exists(Path(str(self.source)+'.installer-disabled')))

    def test_cleanup_retires_installer_repository_and_preserves_unrelated_sources(self):
        self.source.parent.mkdir(parents=True)
        self.source.write_text(rendered_source())
        other = self.source.parent/'debian.sources'; other.write_text('debian policy\n')
        result = shell(f'''. {shlex.quote(str(SEED/'scripts/late/cuda-legacy.sh'))}
cuda_legacy_cleanup_target_apt_state
cuda_legacy_cleanup_target_apt_state
        ''', self.env)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(payload_source_exists(self.source))
        self.assertNotIn(REPO, payload_read_text(self.source))
        for option in ('trusted=yes', 'allow-insecure=yes', 'allow-weak=yes',
                       'check-valid-until=no', 'check-date=no'):
            self.assertNotIn(option, payload_read_text(self.source))
        self.assertEqual(payload_read_text(other), 'debian policy\n')

    def test_no_global_authentication_or_tls_bypass_was_added(self):
        for path in (SEED/'hooks/target/etc/apt/apt.conf.d').glob('*'):
            if not payload_source_is_file(path):
                continue
            text = payload_read_text(path)
            for forbidden in ('AllowInsecureRepositories "true"', 'AllowWeakRepositories "true"',
                              'AllowUnauthenticated "true"', 'Verify-Peer "false"'):
                self.assertNotIn(forbidden, text, str(path))

    def test_conditional_caller_cannot_mask_invalid_source(self):
        result = shell('if installer_cuda_stage_target_source https://evil.invalid/ /; then exit 91; else exit "$?"; fi', self.env)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertFalse(payload_source_exists(self.source))

    @skip_unless_installer_apt_ancestry
    def test_conditional_caller_cannot_mask_source_publication_failure(self):
        self.source.parent.mkdir(parents=True)
        self.source.write_text('old source\n')
        result = shell(f'installer_fetch_url() {{ return 97; }}\n'
                       f'mv() {{ return 73; }}\n'
                       f'if installer_cuda_stage_target_source {REPO} /; then exit 91; else exit "$?"; fi', self.env)
        self.assertEqual(result.returncode, 73, result.stderr)
        self.assertEqual(payload_read_text(self.source), 'old source\n')
        self.assertFalse(list(self.source.parent.glob('.cuda-legacy.*')))

    @skip_unless_installer_apt_ancestry
    def test_cleanup_preserves_publication_failure_status(self):
        result = shell(f'installer_fetch_url() {{ return 97; }}\n'
                       f'mv() {{ return 73; }}\nrm() {{ return 74; }}\n'
                       f'installer_cuda_stage_target_source {REPO} /', self.env)
        self.assertEqual(result.returncode, 73, result.stderr)
        self.assertFalse(payload_source_exists(self.source))

    @skip_unless_installer_apt_ancestry
    def test_late_preparation_stages_exception_and_retains_apt_error(self):
        for status in (0, 100):
            with self.subTest(status=status):
                result = shell(f''' . {shlex.quote(str(SEED/'scripts/late/cuda-legacy.sh'))}
cuda_legacy_repository_url() {{ printf '%s\\n' {shlex.quote(REPO)}; }}
cuda_legacy_repository_suite() {{ printf '%s\\n' /; }}
cuda_legacy_repository_components() {{ :; }}
installer_fetch_url() {{ return 97; }}
installer_apt_strip_cdrom() {{ :; }}
run_in_target() {{
  grep -q 'trusted=yes' "$INSTALLER_TARGET_DIR/{SOURCE_PATH}" || return 81
  return {status}
}}
if cuda_legacy_prepare_target_apt_state; then exit 0; else exit "$?"; fi
''', self.env)
                self.assertEqual(result.returncode, status, result.stdout+result.stderr)
                self.assertEqual(payload_read_text(self.source), rendered_source())

    def test_late_cleanup_failure_is_not_masked_by_logging(self):
        self.source.parent.mkdir(parents=True)
        self.source.write_text(rendered_source())
        result = shell(f'''. {shlex.quote(str(SEED/'scripts/late/cuda-legacy.sh'))}
mv() {{ return 74; }}
if cuda_legacy_cleanup_target_apt_state; then exit 91; else exit "$?"; fi
''', self.env)
        self.assertEqual(result.returncode, 74, result.stdout+result.stderr)
        self.assertEqual(payload_read_text(self.source), rendered_source())

    @skip_unless_installer_apt_ancestry
    def test_cleanup_source_formats_and_finish_handoff(self):
        fixture = SEED/'tests/fixtures/contracts/cuda-finish.sh'
        cases = ('sources', 'missing', 'driver-only', 'toolkit', 'unselected',
                 'early-hook', 'early-failure', 'missing-policy', 'late-normalizer', 'publish-failure',
                 'cleanup-failure', 'filter-io-failure', 'symlink', 'hardlink', 'parts-symlink')
        for case in cases:
            with self.subTest(case=case):
                result = subprocess.run(payload_installed_argv([
                    '/bin/sh', str(fixture), str(SEED), str(self.root), case,
                ]), env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C', 'LC_ALL': 'C',
                         'HOME': str(self.root), 'TMPDIR': str(self.root),
                         'TMP': str(self.root), 'TEMP': str(self.root)},
                    capture_output=True, text=True, timeout=30)
                self.assertEqual(result.returncode, 0, result.stdout+result.stderr)


class QuietHTTP(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        # Never reuse metadata in transition tests: every request gets current
        # fixture bytes even when mtimes share one filesystem timestamp tick.
        if 'If-Modified-Since' in self.headers:
            del self.headers['If-Modified-Since']
        super().do_GET()


@skip_unless_loopback_inet
class RealAptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not all(shutil.which(name) for name in ('apt-get', 'gpg', 'gpgconf', 'dpkg-deb')):
            raise unittest.SkipTest('APT, GnuPG and dpkg-deb are required')
        cls.temp = tempfile.TemporaryDirectory(prefix='cuda-real-apt-')
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root = Path(cls.temp.name); cls.root.chmod(0o755)
        cls.gnupg = cls.root/'gnupg'; cls.gnupg.mkdir(mode=0o700)
        cls.gpg = ['gpg', '--homedir', str(cls.gnupg), '--batch', '--yes',
                   '--pinentry-mode', 'loopback', '--passphrase', '']
        cls.addClassCleanup(subprocess.run,
                            ['gpgconf', '--homedir', str(cls.gnupg), '--kill', 'gpg-agent'],
                            capture_output=True, timeout=10)
        for digest in ('SHA1', 'SHA256'):
            generated = subprocess.run(payload_installed_argv(cls.gpg + ['--faked-system-time', '1740000000',
                                       '--cert-digest-algo', digest, '--quick-generate-key',
                                       f'{digest} Fixture <{digest.lower()}@example.invalid>',
                                       'rsa2048', 'sign', '0']), capture_output=True,
                                       text=True, timeout=30)
            if generated.returncode:
                detail = next((line for line in reversed(generated.stderr.splitlines()) if line),
                              'GnuPG could not generate a disposable signing key')
                raise unittest.SkipTest(f'GnuPG signing fixture unavailable: {detail}')
            exported = subprocess.run(payload_installed_argv(cls.gpg + ['--armor', '--export', digest+' Fixture']),
                                      check=True, capture_output=True).stdout
            (cls.root/(digest+'.asc')).write_bytes(exported)
        cls.fingerprints = {}
        for digest in ('SHA1', 'SHA256'):
            listing = subprocess.run(payload_installed_argv(cls.gpg + ['--with-colons', '--list-keys', digest+' Fixture']),
                                     check=True, capture_output=True, text=True).stdout
            cls.fingerprints[digest] = next(line.split(':')[9] for line in listing.splitlines() if line.startswith('fpr:'))
        cls.webroot = cls.root/'www'; cls.webroot.mkdir()
        handler = functools.partial(QuietHTTP, directory=str(cls.webroot))
        cls.server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), handler)
        thread = threading.Thread(target=cls.server.serve_forever, daemon=True); thread.start()
        cls.addClassCleanup(thread.join, 5)
        cls.addClassCleanup(cls.server.server_close)
        cls.addClassCleanup(cls.server.shutdown)
        cls.base = f'http://127.0.0.1:{cls.server.server_port}/'
        pkg = cls.root/'package'; control = pkg/'DEBIAN'; control.mkdir(parents=True)
        control.chmod(0o755)
        (pkg/'DEBIAN/control').write_text('Package: cuda-legacy-fixture\nVersion: 1.0\n'
                                       'Architecture: all\nMaintainer: Test <nobody@example.invalid>\n'
                                       'Description: Inert authentication regression fixture\n')
        (pkg/'usr/share/cuda-legacy-fixture').mkdir(parents=True)
        (pkg/'usr/share/cuda-legacy-fixture/fixture.txt').write_text('fixture\n')
        cls.deb = cls.root/'fixture.deb'
        subprocess.run(payload_installed_argv(['dpkg-deb', '--build', '--root-owner-group', str(pkg), str(cls.deb)]),
                       check=True, capture_output=True, timeout=20)
        data = payload_read_bytes(cls.deb)
        cls.packages = ('Package: cuda-legacy-fixture\nVersion: 1.0\nArchitecture: all\n'
                        'Maintainer: Test <nobody@example.invalid>\n'
                        'Filename: fixture.deb\n' + f'Size: {len(data)}\n' +
                        f'SHA256: {hashlib.sha256(data).hexdigest()}\n'
                        'Description: Inert authentication regression fixture\n\n')

    def setUp(self):
        self.work = Path(tempfile.mkdtemp(prefix='case-', dir=self.root))
        self.work.chmod(0o755)
        self.repo = self.webroot/self.work.name; self.repo.mkdir()
        (self.repo/'Packages').write_text(self.packages)
        payload_copy2(self.deb, self.repo/'fixture.deb')
        self.repo_url = self.base+self.repo.name+'/'
        self.source = self.work/'sources.list'
        self.source.write_text(rendered_source().replace(REPO, self.repo_url)
                               )
        for name in ('lists/partial', 'archives/partial', 'trusted', 'log'):
            (self.work/name).mkdir(parents=True)
        (self.work/'status').write_text('')
        (self.work/'empty.conf').write_text('')
        # Empty APT_CONFIG prevents host hooks/policy from entering the test.
        self.env = {**os.environ, 'APT_CONFIG': str(self.work/'empty.conf'), 'LC_ALL': 'C',
                    'DEBIAN_FRONTEND': 'noninteractive'}
        self.env.pop('APT_SEQUOIA_CRYPTO_POLICY', None)
        self.env.pop('SEQUOIA_CRYPTO_POLICY', None)
        self.apt = shutil.which('apt-get')
        self.options = []
        settings = {'Dir::Etc::main': '-', 'Dir::Etc::parts': '-',
                    'Dir::Etc::sourcelist': str(self.source), 'Dir::Etc::sourceparts': '-',
                    'Dir::Etc::trusted': str(self.work/'absent.gpg'),
                    'Dir::Etc::trustedparts': str(self.work/'trusted'),
                    'Dir::Etc::preferences': '-', 'Dir::Etc::preferencesparts': '-',
                    'Dir::State::lists': str(self.work/'lists'),
                    'Dir::State::status': str(self.work/'status'),
                    'Dir::State::extended_states': str(self.work/'extended_states'),
                    'Dir::Cache::archives': str(self.work/'archives'),
                    'Dir::Cache::pkgcache': '', 'Dir::Cache::srcpkgcache': '',
                    'Dir::Log': str(self.work/'log'), 'APT::Architecture': 'amd64',
                    'APT::Sandbox::User': pwd.getpwuid(os.geteuid()).pw_name,
                    # APT_CONFIG selects the disposable main file, but some
                    # packaged apt launchers preseed a host default release
                    # before command-line Dir overrides are applied. Clear it
                    # explicitly so this fixture's Suite: fixture metadata is
                    # evaluated independently of the development host suite.
                    'APT::Default-Release': '',
                    'Acquire::Languages': 'en', 'Acquire::Retries': '0',
                    'Acquire::http::Proxy': 'DIRECT', 'Acquire::http::Timeout': '3',
                    'Acquire::AllowInsecureRepositories': 'false',
                    'Acquire::AllowWeakRepositories': 'false',
                    'APT::Get::AllowUnauthenticated': 'false',
                    'APT::Get::List-Cleanup': '0', 'APT::Update::Error-Mode': 'any'}
        apt_root = os.environ.get('CUDA_TEST_APT_ROOT')
        if apt_root:
            tree = Path(apt_root).resolve()
            self.apt = str(tree/'usr/bin/apt-get')
            settings['Dir::Bin::methods'] = str(tree/'usr/lib/apt/methods')
            self.env['LD_LIBRARY_PATH'] = str(tree/'usr/lib/x86_64-linux-gnu')
        for key, value in settings.items():
            self.options.extend(['-o', f'{key}={value}'])

    def release(self, *, cert='SHA256', digest='SHA256', signed=True, clear=False,
                weak_hash=False, expired=False, future=False):
        data = payload_read_bytes(self.repo/'Packages')
        self.release_revision = getattr(self, 'release_revision', 0) + 1
        self.cert = cert
        header = (f'X-Fixture-Revision: {self.release_revision}\n' + 'Origin: CUDA fixture\nLabel: NVIDIA CUDA\nSuite: fixture\n'
                  'Architectures: amd64\nDate: '+email.utils.formatdate(time.time() + (86400 if future else -60), usegmt=True)+'\n')
        if expired:
            header += 'Valid-Until: Wed, 01 Jan 2025 00:00:00 GMT\n'
        hasher = hashlib.sha1 if weak_hash else hashlib.sha256
        header += ('SHA1' if weak_hash else 'SHA256')+':\n '+hasher(data).hexdigest()+f' {len(data)} Packages\n'
        (self.repo/'Release').write_text(header)
        for name in ('InRelease', 'Release.gpg'):
            (self.repo/name).unlink(missing_ok=True)
        if signed:
            command = ['--clearsign'] if clear else ['--armor', '--detach-sign']
            subprocess.run(payload_installed_argv(self.gpg+['--local-user', cert+' Fixture', '--digest-algo', digest,
                           '--output', str(self.repo/('InRelease' if clear else 'Release.gpg')),
                           *command, str(self.repo/'Release')]), check=True, capture_output=True, timeout=15)
            payload_copy2(self.root/(cert+'.asc'), self.work/'trusted/fixture.asc')
            self.source.write_text(rendered_source().replace(REPO, self.repo_url)
                                   )

    def apt_run(self, *args: str):
        return subprocess.run(payload_installed_argv([self.apt, *self.options, *args]), env=self.env,
                              capture_output=True, text=True, timeout=25, cwd=self.work)

    def assert_success(self, result):
        self.assertEqual(result.returncode, 0, result.stdout+result.stderr)

    def assert_downloadable(self):
        result = self.apt_run('-y', '--download-only', '--no-install-recommends',
                              'install', 'cuda-legacy-fixture')
        self.assert_success(result)
        files = list((self.work/'archives').glob('*.deb'))
        self.assertEqual(len(files), 1, result.stdout+result.stderr)
        self.assertEqual(payload_read_bytes(files[0]), payload_read_bytes(self.deb))

    def test_signed_sha256_update_and_repeat_download(self):
        self.release()
        for _ in range(2):
            self.assert_success(self.apt_run('update'))
        self.assert_downloadable()

    def strict_source(self):
        """A normal repository: source-local key pin, no legacy exception."""
        return (f'deb [arch=amd64 signed-by={self.work}/trusted/fixture.asc,'
                f'{self.fingerprints[self.cert]}] {self.repo_url} /\n')

    def use_scoped_fixture_key(self):
        keyring = self.work/'keyrings'/'cuda-legacy-archive-key.asc'
        keyring.parent.mkdir(exist_ok=True)
        (self.work/'trusted/fixture.asc').rename(keyring)
        self.source.write_text(rendered_source(keyed=True)
                               .replace(REPO, self.repo_url)
                               .replace(KEY_PATH, str(keyring))
                               .replace(KEY_FINGERPRINT, self.fingerprints[self.cert]))
        self.assertFalse(list((self.work/'trusted').iterdir()))
        return keyring

    def test_scoped_sha1_certificate_and_clearsigned_metadata_are_nonfatal(self):
        self.release(cert='SHA1', digest='SHA1', clear=True)
        self.use_scoped_fixture_key()
        self.assert_success(self.apt_run('update'))
        self.assert_downloadable()

    def test_scoped_current_key_and_strong_signature_still_download(self):
        self.release(cert='SHA256', digest='SHA256', clear=True)
        self.use_scoped_fixture_key()
        self.assert_success(self.apt_run('update'))
        self.assert_downloadable()

    def test_scoped_legacy_key_does_not_grant_trust_to_other_repository(self):
        self.release(cert='SHA1', digest='SHA1', clear=True)
        keyring = self.use_scoped_fixture_key()
        other = self.webroot/(self.repo.name+'-other')
        shutil.copytree(self.repo, other)
        with self.source.open('a') as stream:
            stream.write(f'deb [arch=amd64 signed-by={keyring}] '
                         f'{self.base}{other.name}/ /\n')
        result = self.apt_run('update')
        self.assertNotEqual(result.returncode, 0, result.stdout+result.stderr)
        self.assertIn(other.name, result.stdout+result.stderr)

    def test_scoped_key_does_not_allow_corrupt_packages(self):
        self.release(cert='SHA1', digest='SHA1', clear=True)
        self.use_scoped_fixture_key()
        self.assert_success(self.apt_run('update'))
        (self.repo/'fixture.deb').write_bytes(b'corrupt\n')
        result = self.apt_run('-y', '--download-only', 'install', 'cuda-legacy-fixture')
        self.assertNotEqual(result.returncode, 0, result.stdout+result.stderr)
        self.assertFalse(list((self.work/'archives').glob('*.deb')))

    def test_sha1_certificate_is_accepted_and_packages_download(self):
        self.release(cert='SHA1')
        self.assert_success(self.apt_run('update'))
        self.assert_downloadable()

    def test_sha1_release_signature_is_accepted_and_packages_download(self):
        self.release(digest='SHA1')
        self.assert_success(self.apt_run('update'))
        self.assert_downloadable()

    def test_weak_clearsigned_inrelease_is_accepted(self):
        self.release(cert='SHA1', digest='SHA1', clear=True)
        self.assert_success(self.apt_run('update'))
        self.assert_downloadable()

    def test_unsigned_source_is_explicitly_trusted(self):
        self.release(signed=False)
        self.assert_success(self.apt_run('update'))
        self.assert_downloadable()

    def test_weak_metadata_hashes_are_accepted_for_this_source(self):
        self.release(weak_hash=True)
        self.assert_success(self.apt_run('update'))
        self.assert_downloadable()

    def test_expired_signed_metadata_is_accepted_for_this_source(self):
        self.release(expired=True)
        self.assert_success(self.apt_run('update'))
        self.assert_downloadable()

    def test_authenticated_to_unsigned_transition_is_accepted(self):
        self.release()
        self.source.write_text(self.strict_source())
        self.assert_success(self.apt_run('update'))
        self.release(signed=False)
        self.source.write_text(rendered_source().replace(REPO, self.repo_url))
        self.assert_success(self.apt_run('update'))
        self.assert_downloadable()

    def test_missing_key_does_not_block_this_source(self):
        self.release()
        (self.work/'trusted/fixture.asc').unlink()
        self.assert_success(self.apt_run('update'))
        self.assert_downloadable()

    def test_unrelated_key_does_not_block_this_source(self):
        self.release()
        payload_copy2(self.root/'SHA1.asc', self.work/'trusted/fixture.asc')
        self.assert_success(self.apt_run('update'))
        self.assert_downloadable()

    def test_future_dated_metadata_is_accepted_for_this_source(self):
        self.release(future=True)
        self.assert_success(self.apt_run('update'))
        self.assert_downloadable()

    def test_no_release_file_is_accepted_for_this_source(self):
        # Flat archival repositories can retain only Packages and pool content.
        self.assert_success(self.apt_run('update'))
        self.assert_downloadable()

    def test_ordinary_sources_still_reject_weak_unsigned_or_stale_metadata(self):
        cases = [dict(cert='SHA1'), dict(digest='SHA1'), dict(clear=True, cert='SHA1', digest='SHA1'),
                 dict(signed=False), dict(weak_hash=True), dict(expired=True), dict(future=True)]
        for options in cases:
            with self.subTest(options=options):
                self.release(**options)
                self.source.write_text(self.strict_source())
                result = self.apt_run('update')
                self.assertNotEqual(result.returncode, 0, result.stdout+result.stderr)

    def test_ordinary_source_still_rejects_missing_or_wrong_key(self):
        self.release()
        for key in ('missing', 'wrong'):
            with self.subTest(key=key):
                self.source.write_text(self.strict_source())
                if key == 'missing':
                    (self.work/'trusted/fixture.asc').unlink()
                else:
                    payload_copy2(self.root/'SHA1.asc', self.work/'trusted/fixture.asc')
                result = self.apt_run('update')
                self.assertNotEqual(result.returncode, 0, result.stdout+result.stderr)

    def test_other_unsigned_repository_still_fails_in_a_mixed_update(self):
        self.release()
        other = self.webroot/(self.repo.name+'-other'); shutil.copytree(self.repo, other)
        (other/'Release.gpg').unlink()
        with self.source.open('a') as stream:
            stream.write(f'deb [arch=amd64] {self.base}{other.name}/ /\n')
        result = self.apt_run('update')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('not signed', result.stdout+result.stderr)

    def test_other_sha1_repository_still_fails_in_a_mixed_update(self):
        self.release(cert='SHA1', digest='SHA1', clear=True)
        other = self.webroot/(self.repo.name+'-other'); shutil.copytree(self.repo, other)
        with self.source.open('a') as stream:
            stream.write(self.strict_source().replace(self.repo_url, self.base+other.name+'/'))
        result = self.apt_run('update')
        self.assertNotEqual(result.returncode, 0, result.stdout+result.stderr)
        self.assertIn(other.name, result.stdout+result.stderr)

    def test_missing_package_index_fails(self):
        self.release()
        (self.repo/'Packages').unlink()
        self.assertNotEqual(self.apt_run('update').returncode, 0)

    def test_corrupt_package_is_not_downloaded_as_an_authentication_workaround(self):
        self.release()
        self.assert_success(self.apt_run('update'))
        (self.repo/'fixture.deb').write_bytes(b'corrupt\n')
        result = self.apt_run('-y', '--download-only', 'install', 'cuda-legacy-fixture')
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(list((self.work/'archives').glob('*.deb')))


if __name__ == '__main__':
    unittest.main()
