"""Frozen-plan selection and suite dependency regressions; isolated execution only."""
from __future__ import annotations

from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from isolation import require_test_isolation
require_test_isolation()

import itertools
import re
import subprocess
import tarfile
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[3]
SEED = ROOT / 'd-i/debian'


TOR_TARGET_BOUNDARY_DRIVER = r'''#!/bin/sh
set -eu
module=$1
work=$2
mode=$3
target_shell=$4
case "$work" in /*) ;; *) exit 125 ;; esac
[ -d "$work" ] && [ ! -L "$work" ] || exit 125
printf '%s\n' "$mode" >"$work/mode"
mkdir -p "$work/bin" "$work/libexec"
ln -s /usr/bin/awk "$work/bin/awk"
cat >"$work/bin/gpg" <<'MOCK'
#!/bin/sh
while [ "$#" -gt 0 ]; do
  if [ "$1" = --output ]; then : >"$2"; exit 0; fi
  shift
done
exit 125
MOCK
cat >"$work/bin/gpgv" <<'MOCK'
#!/bin/sh
root=${0%/bin/*}
mode=$(cat "$root/mode")
case "$mode" in
  signature) exit 71 ;;
  cancel) kill -TERM "$PPID"; exit 0 ;;
  fingerprint) fingerprint=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB ;;
  *) fingerprint=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA ;;
esac
printf '[GNUPG:] VALIDSIG %s\n' "$fingerprint"
MOCK
cat >"$work/bin/python3" <<'MOCK'
#!/bin/sh
root=${0%/bin/*}
printf '%s\n' "$@" >"$root/helper.argv"
if [ "$(cat "$root/mode")" = helper ]; then exit 73; fi
MOCK
chmod 0755 "$work/bin/gpg" "$work/bin/gpgv" "$work/bin/python3"
software_fatal() { printf '%s\n' "$*" >&2; exit 81; }
software_info() { :; }
software_validate_release_version() { :; }
software_validate_sha256() { :; }
installer_repo_file_value() { printf '%s\n' "$1"; }
software_stage_seed_asset() {
  case "$2" in "$work"/*) ;; *) exit 125 ;; esac
  mkdir -p "$(dirname "$2")"
  if [ "$1" = hooks/target/usr/local/share/desktop/software/tor-browser/developers.asc ]; then
    if [ "$mode" = key ]; then printf bad-key >"$2"; else printf fixture-key >"$2"; fi
  else
    : >"$2"
  fi
}
software_download() {
  case "$3" in "$work"/*) ;; *) exit 125 ;; esac
  if [ "$mode" = archive ]; then printf bad-archive >"$3"; else printf fixture-archive >"$3"; fi
}
run_in_target() {
  if [ "$1" != 'authenticate and install Tor Browser' ]; then return 0; fi
  shift
  [ "$1" = /bin/sh ] && [ "$2" = -eu ] && [ "$3" = -c ] || exit 125
  shift 3
  # Match the target executor's clean boundary: no DIR_*, host HOME or session.
  /usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C HOME="$work" \
    "$target_shell" -eu -c "$@" >"$work/auth.stdout" 2>"$work/auth.stderr"
}
chroot() { :; }
. "$module"
software_install_tor_media_runtime() { :; }
DIR_USR_LOCAL_LIBEXEC=$work/libexec
SOFTWARE_TOR_BROWSER_VERSION=1.2.3
SOFTWARE_TOR_BROWSER_URL=https://fixture.invalid/browser.tar.xz
SOFTWARE_TOR_BROWSER_ARCHIVE_FALLBACK_URL=https://fixture.invalid/archive.tar.xz
SOFTWARE_TOR_BROWSER_SHA256=$(printf fixture-archive | sha256sum)
SOFTWARE_TOR_BROWSER_SHA256=${SOFTWARE_TOR_BROWSER_SHA256%% *}
SOFTWARE_TOR_BROWSER_KEY_SHA256=$(printf fixture-key | sha256sum)
SOFTWARE_TOR_BROWSER_KEY_SHA256=${SOFTWARE_TOR_BROWSER_KEY_SHA256%% *}
SOFTWARE_TOR_BROWSER_SIGNING_FINGERPRINT=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
ACCOUNT_USERNAME=fixture
work_dir=$work
target_root=$work
(
  set -eu
  software_install_tor_browser
) &
worker=$!
if wait "$worker"; then actual_status=0; else actual_status=$?; fi
case "$mode" in
  success) expected_status=0 ;;
  baseline) expected_status=2 ;;
  archive|key|fingerprint) expected_status=1 ;;
  signature) expected_status=71 ;;
  helper) expected_status=73 ;;
  cancel) expected_status=143 ;;
  *) exit 125 ;;
esac
[ "$actual_status" -eq "$expected_status" ] || {
  cat "$work/auth.stderr" >&2
  printf 'unexpected status: mode=%s actual=%s expected=%s\n' "$mode" "$actual_status" "$expected_status" >&2
  exit 1
}
case "$mode" in
  success|helper)
    printf '%s\n' -I -B "$work/libexec/tor-browser-install" \
      "$work/tor-browser.tar.xz" "$SOFTWARE_TOR_BROWSER_SHA256" >"$work/expected.argv"
    cmp "$work/expected.argv" "$work/helper.argv"
    ;;
  *) [ ! -e "$work/helper.argv" ] ;;
esac
if [ "$mode" = baseline ]; then
  grep -q 'DIR_USR_LOCAL_LIBEXEC.*not set' "$work/auth.stderr"
fi
for retained in "$work"/tor-verify.*; do
  [ ! -e "$retained" ] || { printf 'verification directory retained: %s\n' "$retained" >&2; exit 1; }
done
printf 'PASS tor-target-boundary shell=%s mode=%s status=%s\n' "$target_shell" "$mode" "$actual_status"
'''


BOOTSTRAP_PATH_BOUNDARY_DRIVER = r'''#!/bin/sh
set -eu
umask 077
module=$1
runtime_contract=$2
asset=$3
expected=$4
work=$5
mode=$6
transport=$7
source_path=$8
case "$work" in /*) ;; *) exit 125 ;; esac
[ -d "$work" ] && [ ! -L "$work" ] || exit 125
# The target contract derives three paths from the selected profile policy.
# Supply fixture identifiers before loading it, as the real context loader does.
BOOTPROFILE_DEFAULT=balanced
BOOTPROFILE_HARDENED=hardened
BOOTPROFILE_PERFORMANCE=performance
. "$runtime_contract"
DIR_REPO_SCRIPTS=scripts
DIR_SCRIPTS_LATE=scripts/late
DIR_SCRIPTS_DESKTOP=scripts/desktop
DIR_SCRIPTS_FIRSTBOOT=scripts/firstboot
DIR_HOOKS_TARGET=hooks/target
DIR_SCRIPTS_DESKTOP_COMPONENTS=$DIR_SCRIPTS_DESKTOP/components
DIR_SCRIPTS_LATE_DEVOPS=$DIR_SCRIPTS_LATE/devops
bootstrap_fatal() { printf '%s\n' "$*" >&2; exit 91; }
installer_fatal() { bootstrap_fatal "$@"; }
bootstrap_load_source_library() { :; }
installer_load_source_library() { :; }
installer_operation_context_repo() { :; }
installer_error() { printf '%s\n' "$*" >&2; }
source_cache_root() { printf '%s\n' "$work/immutable"; }
source_fetch() {
  case "$3" in "$work"/*) ;; *) exit 125 ;; esac
  if [ "$mode" = fetch-failure ]; then printf partial >"$3"; return 71; fi
  cp "$asset" "$3"
  chmod "$4" "$3"
}
installer_render_logging_asset() { :; }
. "$module"
case "$transport" in
  common) : ;;
  fallback) unset -f installer_fetch_seed_path installer_load_source_library ;;
  partial) unset -f installer_load_source_library ;;
  *) exit 125 ;;
esac
case "$mode" in
  render-failure) installer_apply_scalar_placeholders() { printf partial >"$2"; return 72; } ;;
  missing-renderer|entrypoint) unset -f installer_apply_scalar_placeholders ;;
  missing-profile) unset DIR_DEV DIR_ETC DIR_USR_LOCAL DIR_USR_SHARE DIR_USR_LOCAL_LIBEXEC ;;
esac
destination=$work/result
printf previous >"$destination"
printf previous >"$work/previous"
if [ "$mode" = stale ]; then
  printf '%s\n' '__INSTALLER_PATH_DIR_DEV__' >"$destination"
fi
cp "$destination" "$work/previous"
chmod 0640 "$destination"
cp "$asset" "$work/source.before"
(
  set -eu
  bootstrap_fetch_seed_file /fixture/source "$source_path" "$destination" 0700
) >"$work/stdout" 2>"$work/stderr" &
worker=$!
if wait "$worker"; then status=0; else status=$?; fi
case "$mode" in
  baseline|success|passthrough|concrete|entrypoint|catalog|dbus|stale) expected_status=0 ;;
  unknown|missing-renderer|missing-profile) expected_status=91 ;;
  render-failure) expected_status=72 ;;
  fetch-failure) expected_status=71 ;;
  *) exit 125 ;;
esac
[ "$status" -eq "$expected_status" ] || {
  cat "$work/stderr" >&2
  printf 'unexpected bootstrap status: mode=%s actual=%s expected=%s\n' "$mode" "$status" "$expected_status" >&2
  exit 1
}
case "$mode" in
  success|concrete|entrypoint|dbus|stale) cmp "$expected" "$destination"; [ -x "$destination" ] ;;
  baseline|passthrough|catalog) cmp "$asset" "$destination" ;;
  *) cmp "$work/previous" "$destination" ;;
esac
cmp "$asset" "$work/source.before"
for retained in "$work"/.bootstrap-asset.* "$work"/*.path-rendered "$work"/*.fetch-render.*; do
  [ ! -e "$retained" ] || { printf 'bootstrap staging retained: %s\n' "$retained" >&2; exit 1; }
done
printf 'PASS bootstrap-path-boundary mode=%s transport=%s source=%s status=%s\n' "$mode" "$transport" "$source_path" "$status"
'''


GRUB_TARGET_BOUNDARY_DRIVER = r'''#!/bin/sh
set -eu
module=$1
work=$2
mode=$3
target_shell=$4
case "$work" in /*) ;; *) exit 125 ;; esac
[ -d "$work" ] && [ ! -L "$work" ] || exit 125
mkdir "$work/bin"
cat >"$work/bin/efibootmgr" <<'MOCK'
#!/bin/sh
root=${0%/bin/*}
printf '%s\n' "$*" >>"$root/mutations"
exit 125
MOCK
cat >"$work/bin/grep" <<'MOCK'
#!/bin/sh
root=${0%/bin/*}
printf '%s\n' "$2" >>"$root/mount-queries"
case "$(cat "$root/mode"):$2" in
  target-path:' /sys/firmware/efi/efivars ') exit 0 ;;
  installer-path:' /fixture/install-root/sys/firmware/efi/efivars ') exit 0 ;;
  *) exit 1 ;;
esac
MOCK
chmod 0755 "$work/bin/efibootmgr" "$work/bin/grep"
printf '%s\n' "$mode" >"$work/mode"
attempt_in_target() {
  shift
  # The timeout belongs to the real caller. Its child gets a clean environment.
  [ "$1" = /usr/bin/timeout ] && [ "$2" = --kill-after=2 ] && [ "$3" = 45 ] || exit 125
  shift 3
  [ "$1" = /bin/sh ] && [ "$2" = -c ] || exit 125
  shift 2
  /usr/bin/env -i PATH="$work/bin:/usr/bin:/bin" LC_ALL=C HOME="$work" \
    "$target_shell" -c "$@" >"$work/child.stdout" 2>"$work/child.stderr"
}
. "$module"
DEV_INSTALL_DISK=$work/missing-disk
DEV_PART_EFI=$work/missing-esp
INSTALLER_GRUB_SHIM_EFI_PATH=/EFI/debian/shimx64.efi
TARGET_ROOT=/fixture/install-root
DIR_SYS=/sys
(
  set -eu
  repair_target_secure_boot_nvram_entry
) &
worker=$!
if wait "$worker"; then status=0; else status=$?; fi
case "$mode" in baseline) expected_status=2 ;; *) expected_status=1 ;; esac
[ "$status" -eq "$expected_status" ] || { cat "$work/child.stderr" >&2; exit 1; }
case "$mode" in
  baseline) /bin/busybox grep -q 'TARGET_ROOT.*not set' "$work/child.stderr" ;;
  installer-path|target-path) /bin/busybox grep -q 'install disk is missing inside target' "$work/child.stderr" ;;
  absent) /bin/busybox grep -q 'target efivars are not mounted' "$work/child.stderr" ;;
  *) exit 125 ;;
esac
[ ! -e "$work/mutations" ]
printf 'PASS grub-target-boundary mode=%s status=%s\n' "$mode" "$status"
'''


CODEX_ARCHIVE_BOUNDARY_DRIVER = r'''#!/usr/bin/python3
from pathlib import Path
import importlib.util
import io
import json
import sys
import tarfile

source, work = Path(sys.argv[1]), Path(sys.argv[2])
baseline = len(sys.argv) > 3 and sys.argv[3] == 'baseline'
if not work.is_absolute() or not work.is_dir() or work.is_symlink():
    raise SystemExit('invalid private archive fixture directory')
spec = importlib.util.spec_from_file_location('private_codex_archive', source)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
for mode in ('success', 'metadata', 'aggregate', 'members', 'duplicate', 'traversal', 'symlink', 'schema'):
    case = work / mode
    case.mkdir(mode=0o700)
    archive = case / 'archive.tar.gz'
    output = case / 'output'
    output.mkdir(mode=0o700)
    with tarfile.open(archive, 'w:gz', format=tarfile.USTAR_FORMAT) as stream:
        def put(name, data=b'', kind=tarfile.REGTYPE):
            member = tarfile.TarInfo(name)
            member.type = kind
            member.mode = 0o755 if name == 'bin/codex' else 0o644
            member.size = len(data)
            if kind == tarfile.SYMTYPE:
                member.linkname = '../escape'
            stream.addfile(member, io.BytesIO(data))
        if mode == 'metadata':
            put('NOTICE', b'x' * 128)
        elif mode == 'aggregate':
            put('NOTICE1', b'x' * 20)
            put('NOTICE2', b'x' * 20)
        elif mode == 'members':
            # A valid release may exceed the former 16,384-member cap.
            for index in range(16385):
                put('metadata/entry-' + str(index))
        elif mode == 'traversal':
            put('../escape', b'unsafe')
        elif mode == 'symlink':
            put('bin/link', kind=tarfile.SYMTYPE)
        put('bin/codex', b'#!/bin/sh\nexit 0\n')
        if mode == 'duplicate':
            put('bin/codex', b'duplicate')
        put('config.schema.json', b'invalid' if mode == 'schema' else b'{}')
    expected_failure = mode not in {'success', 'members'}
    if baseline and mode in {'metadata', 'aggregate', 'members'}:
        expected_failure = False
    try:
        module.require_private_empty_directory(output)
        module.require_direct_archive(archive)
        module.extract_archive(archive, output, binary_directory='bin',
                               schema_member='config.schema.json',
                               maximum_extracted_bytes=32 if mode in {'metadata', 'aggregate'} else 1024)
    except module.ArchiveValidationError as error:
        if not expected_failure:
            raise
        if mode in {'metadata', 'aggregate'}:
            if (output / 'bin/codex').exists() or (output / 'config.schema.json').exists():
                raise AssertionError('archive exceeded its limit after payload publication')
            if 'byte limit' not in str(error):
                raise
    else:
        if expected_failure:
            raise AssertionError('unsafe archive was accepted: ' + mode)
        if (output / 'bin/codex').read_bytes() != b'#!/bin/sh\nexit 0\n':
            raise AssertionError('valid binary changed')
        if json.loads((output / 'config.schema.json').read_text()) != {}:
            raise AssertionError('valid schema changed')
    if (work / 'escape').exists():
        raise AssertionError('archive escaped its private output')
    print('PASS codex-archive-boundary mode=' + mode + ' baseline=' + str(baseline), flush=True)
print('CODEX_ARCHIVE_RESULT PASS cases=8', flush=True)
'''


class InstallerContracts(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='installer-contract-')
        self.addCleanup(self.temporary.cleanup)
        self.work = Path(self.temporary.name)
        # No inherited HOME, session bus, runtime directories or credentials.
        self.environment = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'HOME': str(self.work)}

    def run_private(self, arguments):
        return subprocess.run(arguments, cwd=self.work, env=self.environment,
                              text=True, capture_output=True, timeout=10)

    def test_software_acquisition_log_matches_the_actual_transport(self):
        source = (SEED / 'scripts/late/software.sh.tmpl').read_text()
        start = source.index('software_download() {')
        stop = source.index('\nsoftware_parse_ledger_metadata()', start)
        function = source[start:stop]
        fixture = r'''
target_root=$1
software_fatal() { printf '%s\n' "$*" >&2; exit 81; }
software_info() { printf '%s\n' "$*"; }
software_warn() { printf '%s\n' "$*" >&2; }
software_require_https_url() { case "$2" in https://fixture.invalid/*) return 0 ;; *) exit 99 ;; esac; }
software_validate_abs_path() { case "$2" in /fixture.bin|/fixture.bin.part) return 0 ;; *) exit 99 ;; esac; }
software_validate_sha256() { [ "$2" = "$pin" ]; }
software_download_curl() {
    [ "$1" = /fixture.bin.part ] && [ "$2" = https://fixture.invalid/archive ] || exit 99
    printf 'network\n' >>"$target_root/transport"
    printf fixture >"$target_root$1"
    printf '200\nhttps://fixture.invalid/archive\napplication/octet-stream\n'
}
pin=$(printf fixture | sha256sum | awk '{print $1}')
software_download Fixture https://fixture.invalid/archive /fixture.bin artifact fatal "$pin"
'''
        case = self.work / 'online'
        case.mkdir(mode=0o700)
        result = self.run_private(['/bin/sh', '-eu', '-c', function + '\n' + fixture,
                                   'fixture', str(case)])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('mode=online source=network', result.stdout)
        self.assertEqual((case / 'transport').read_text(), 'network\n')

    def test_codex_archive_limits_include_ignored_metadata_and_headers(self):
        driver = self.work / 'codex-archive-driver.py'
        driver.write_text(CODEX_ARCHIVE_BOUNDARY_DRIVER)
        work = self.work / 'codex-archive-cases'
        work.mkdir(mode=0o700)
        result = self.run_private([sys.executable, '-I', '-B', str(driver),
                                   str(SEED / 'scripts/late/codex-archive.py'), str(work)])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('CODEX_ARCHIVE_RESULT PASS cases=8', result.stdout)

    def test_bootstrap_helper_paths_are_rendered_before_publication(self):
        bootstrap = (SEED / 'scripts/common/bootstrap.sh').read_text()
        repository = (SEED / 'scripts/common/modules/repository-apt.sh').read_text()
        logging = (SEED / 'scripts/common/modules/files-logging.sh').read_text()
        bodies = []
        for source, name, closing in [
                (bootstrap, 'bootstrap_fetch_seed_file', ')'),
                (repository, 'installer_fetch_seed_path', ')'),
                *[(logging, name, '}') for name in (
                    'installer_contains_unresolved_path_placeholders',
                    'installer_assert_no_unresolved_path_placeholders',
                    'installer_runtime_path_placeholder_map', 'installer_apply_scalar_placeholders')]]:
            found = re.search(r'^' + name + r'\(\) [({]\n.*?^' + re.escape(closing), source, re.M | re.S)
            self.assertIsNotNone(found, name)
            bodies.append(found[0])
        module = self.work / 'bootstrap-module.sh'
        module.write_text('\n\n'.join(bodies) + '\n')
        driver = self.work / 'bootstrap-driver.sh'
        driver.write_text(BOOTSTRAP_PATH_BOUNDARY_DRIVER)
        for mode, transport, family in itertools.product(
                ('success', 'unknown', 'render-failure', 'fetch-failure', 'missing-renderer',
                 'missing-profile', 'passthrough', 'concrete', 'entrypoint', 'catalog', 'dbus', 'stale'),
                ('common', 'fallback', 'partial'),
                ('common', 'runtime', 'server', 'desktop', 'firstboot', 'late', 'target')):
            with self.subTest(mode=mode, transport=transport, family=family):
                work = self.work / (mode + '-' + transport + '-' + family)
                work.mkdir(mode=0o700)
                asset, expected = work / 'asset', work / 'expected'
                token = ('__INSTALLER_PATH_UNKNOWN__' if mode == 'unknown'
                         else '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__')
                source = 'helper=' + token + '/fixture\n'
                if mode == 'concrete':
                    source = 'already concrete\n'
                elif mode in ('dbus', 'missing-profile'):
                    source = ('null=__INSTALLER_PATH_DIR_DEV__/null\n'
                              'etc=__INSTALLER_PATH_DIR_ETC__\n'
                              'local=__INSTALLER_PATH_DIR_USR_LOCAL__\n'
                              'share=__INSTALLER_PATH_DIR_USR_SHARE__\n')
                elif mode == 'passthrough':
                    source = '# parser grammar: __INSTALLER_PATH_[A-Z0-9_]+__\n'
                elif mode == 'entrypoint':
                    # The pre-common dispatcher contains a literal marker
                    # prefix in its guard; it needs no path renderer yet.
                    source = '# guard prefix: __INSTALLER_PATH_\n'
                asset.write_text(source)
                rendered = source.replace(token, '/usr/local/libexec')
                for name, value in (('DIR_DEV', '/dev'), ('DIR_ETC', '/etc'),
                                    ('DIR_USR_LOCAL', '/usr/local'), ('DIR_USR_SHARE', '/usr/share')):
                    rendered = rendered.replace('__INSTALLER_PATH_' + name + '__', value)
                expected.write_text(rendered)
                source_path = ('hooks/target/fixture.sh' if family == 'target'
                               else 'scripts/' + family + '/fixture.sh')
                if mode == 'passthrough':
                    source_path = 'scripts/common/credential-data.awk'
                if mode == 'entrypoint':
                    source_path = 'scripts/late/dispatch.sh'
                elif mode == 'catalog':
                    source_path = 'repo.env'
                result = self.run_private(['/bin/sh', '-eu', str(driver), str(module),
                                           str(SEED / 'hosts/installer/runtime.env'), str(asset),
                                           str(expected), str(work), mode, transport, source_path])
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                expected_mode = 0o700 if mode in {'success', 'concrete', 'entrypoint', 'dbus', 'stale'} else 0o640
                # Data passthrough is still published with the requested mode.
                if mode in {'passthrough', 'catalog'}:
                    expected_mode = 0o700
                self.assertEqual((work / 'result').stat().st_mode & 0o777, expected_mode)

    def test_grub_target_mount_lookup_receives_installer_spelling(self):
        source = (SEED / 'scripts/late/grub.sh').read_text()
        # This function contains another literal shell function. Its inner
        # closing brace must not truncate the real -c command in the fixture.
        found = re.search(r'^repair_target_secure_boot_nvram_entry\(\) \{\n.*?^\}\n'
                          r'(?=\nqueue_target_grub_mok_enrollment_boot_for_reset\(\))',
                          source, re.M | re.S)
        self.assertIsNotNone(found)
        for mode in ('installer-path', 'target-path', 'absent'):
            with self.subTest(mode=mode):
                work = self.work / mode
                work.mkdir(mode=0o700)
                # Isolated fixture directory only: no EFI devices or firmware
                # are needed to reach and verify the mount-preflight decision.
                (work / 'efivars').mkdir()
                module_source = found[0].replace('__INSTALLER_PATH_DIR_SYS__/firmware/efi/efivars', str(work / 'efivars'))
                module_source = module_source.replace('__INSTALLER_PATH_DIR_SYS__', '/sys')
                for name, value in {'DIR_BIN': '/bin', 'DIR_USR_BIN': '/usr/bin',
                                    'DIR_PROC': '/proc', 'DIR_DEV': '/dev'}.items():
                    module_source = module_source.replace('__INSTALLER_PATH_' + name + '__', value)
                # Keep grep's target mount-table spelling independent from the
                # private directory used by the -d preflight above.
                module_source = module_source.replace('grep -Fqs " ' + str(work / 'efivars') + ' "',
                                                       'grep -Fqs " /sys/firmware/efi/efivars "')
                module = work / 'grub-module.sh'
                module.write_text(module_source)
                driver = work / 'grub-driver.sh'
                driver.write_text(GRUB_TARGET_BOUNDARY_DRIVER)
                result = self.run_private(['/bin/sh', '-eu', str(driver), str(module), str(work), mode, '/bin/sh'])
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_tor_target_shell_passes_paths_and_preserves_verification_failures(self):
        driver = self.work / 'tor-boundary.sh'
        driver.write_text(TOR_TARGET_BOUNDARY_DRIVER)
        source = (SEED / 'scripts/late/tor-browser.sh').read_text()
        for mode in ('success', 'archive', 'key', 'signature', 'fingerprint', 'helper', 'cancel'):
            with self.subTest(mode=mode):
                work = self.work / mode
                work.mkdir(mode=0o700)
                # Relocate only mocked fixture endpoints. The child shell is
                # still the real image's interpreter, with an empty environment.
                module_source = source
                for name, value in {
                        'DIR_BIN': '/bin', 'DIR_USR_BIN': str(work / 'bin'),
                        'DIR_USR_LOCAL_LIBEXEC': str(work / 'libexec'),
                        'DIR_USR_LOCAL_SHARE_SOFTWARE': str(work / 'share'),
                        'DIR_USR_LOCAL_SHARE_APPLICATIONS': str(work / 'applications'),
                        'DIR_OPT_TOR_BROWSER': str(work / 'browser')}.items():
                    module_source = module_source.replace('__INSTALLER_PATH_' + name + '__', value)
                module = work / 'tor-browser.sh'
                module.write_text(module_source)
                result = self.run_private(['/bin/sh', '-eu', str(driver), str(module), str(work), mode, '/bin/sh'])
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn('PASS tor-target-boundary ', result.stdout)

    def test_all_driver_toolkit_combinations_use_explicit_matching_classes(self):
        with tarfile.open(ROOT / 'd-i/forky/payload.tar.gz', 'r:gz') as archive:
            for name in ('scripts/common/resolve-plan.awk', 'catalog/compiled/class-plan.tsv'):
                member = archive.getmember(name)
                self.assertTrue(member.isfile())
                self.assertLess(member.size, 8 * 1024 * 1024)
                (self.work / Path(name).name).write_bytes(archive.extractfile(member).read())
        options = ('nvidia', 'nvidia-legacy', 'cuda', 'cuda-legacy')
        for suite, family, bits in itertools.product(('forky', 'trixie'),
                                                      ('desktop', 'server'),
                                                      itertools.product((False, True), repeat=4)):
            chosen = {name for name, enabled in zip(options, bits) if enabled}
            valid = (not {'nvidia', 'nvidia-legacy'} <= chosen
                     and ('cuda' not in chosen or 'nvidia' in chosen)
                     and ('cuda-legacy' not in chosen or 'nvidia-legacy' in chosen))
            role = 'desktop/base' if family == 'desktop' else 'server/devops'
            profile = 'btrfs-de-p15s' if family == 'desktop' else 'btrfs-srv-flex'
            refs = ['site/lab', 'role/' + role, 'arch/amd64', 'cpu/intel', 'kernel/x64v2',
                    'gpu/generic', 'network/dhcp', 'disk/nvme', 'profile/' + family + '/' + profile]
            refs += ['optional/' + name for name in sorted(chosen)]
            arguments = ['awk', '-v', 'suite=' + suite, '-v', 'family=' + family,
                         '-v', 'architecture=amd64', '-v', 'roles=' + role,
                         '-v', 'refs=' + ' '.join(refs), '-v', 'snapshots=none',
                         '-v', 'profile_codex_only=false', '-v', 'profile_whisper_enable=false',
                         '-v', 'profile_llama_enable=false', '-v', 'profile_ssh=false',
                         '-f', str(self.work / 'resolve-plan.awk'), str(self.work / 'class-plan.tsv')]
            with self.subTest(suite=suite, family=family, classes=sorted(chosen)):
                result = self.run_private(arguments)
                self.assertEqual(result.returncode == 0, valid, result.stderr)
                if valid:
                    actual = {line.split('\t')[1].removeprefix('optional/')
                              for line in result.stdout.splitlines() if line.startswith('class\toptional/')}
                    self.assertEqual(actual, chosen)
                    if not chosen & {'cuda', 'cuda-legacy'}:
                        packages = [line.split('\t')[1] for line in result.stdout.splitlines()
                                    if line.startswith('package\t')]
                        self.assertFalse(any(name.startswith('cuda-') for name in packages))
                else:
                    self.assertNotIn('package\t', result.stdout)

    def test_trixie_does_not_purge_required_public_packages(self):
        source = (SEED / 'scripts/desktop/xwayland.sh').read_text()
        functions = []
        for name in ('desktop_xwayland_suite_requires_public_runtime',
                     'desktop_xwayland_remove_public_runtime'):
            found = re.search(r'^' + name + r'\(\) \{\n.*?^\}', source, re.M | re.S)
            self.assertIsNotNone(found)
            functions.append(found[0])
        script = self.work / 'suite-policy.sh'
        script.write_text('\n'.join(functions) + '''
desktop_xwayland_fail() { exit 99; }
desktop_xwayland_assert_public_runtime_absent() { printf 'checked\n'; }
capture_in_target() { printf '%s\n' "$XWAYLAND_STATUS"; }
run_in_target_quiet() { printf 'purged\n'; }
TARGET_SUITE=$1
XWAYLAND_STATUS=$2
desktop_xwayland_remove_public_runtime
''')
        cases = (
            ('trixie', 'install ok installed', 'checked\n'),
            ('forky', '', 'checked\n'),
            ('forky', 'unknown ok not-installed', 'checked\n'),
            ('forky', 'deinstall ok not-installed', 'checked\n'),
            ('forky', 'install ok installed', 'purged\nchecked\n'),
            ('forky', 'deinstall ok config-files', 'purged\nchecked\n'),
        )
        for suite, status, expected in cases:
            with self.subTest(suite=suite, status=status):
                result = self.run_private(['/bin/sh', '-eu', str(script), suite, status])
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, expected)

    def test_late_unshare_reuses_the_dispatcher_publication_path(self):
        plan = (SEED / 'scripts/common/modules/installation-plan.sh').read_text()
        function = re.search(r'^installer_pre_pkgsel_stage_path\(\) \{\n.*?^\}', plan, re.M | re.S)
        self.assertIsNotNone(function)
        script = self.work / 'stage-path.sh'
        script.write_text(function[0] + '\nDIR_INSTALLER_RUNTIME=$1\ninstaller_pre_pkgsel_stage_path "$2"\n')
        runtime = self.work / 'runtime'
        result = self.run_private(['/bin/sh', '-eu', str(script), str(runtime), 'installer.namespace'])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), str(runtime / 'bootstrap/installer.namespace.sh'))
        for invalid in ('', '../escape', '/absolute', 'stage/escape'):
            result = self.run_private(['/bin/sh', '-eu', str(script), str(runtime), invalid])
            self.assertNotEqual(result.returncode, 0)
        dispatcher = (SEED / 'hooks/installer/pre-pkgsel.d/50-class-plan.sh').read_text()
        consumer = (SEED / 'scripts/late/software.sh.tmpl').read_text()
        self.assertIn('installer_pre_pkgsel_stage_path "$stage_id"', dispatcher)
        self.assertIn('installer_pre_pkgsel_stage_path installer.namespace', consumer)
        self.assertNotIn('/pre-pkgsel.d/89temporary-unshare', consumer)


class TargetDebIdentityTests(unittest.TestCase):
    def invoke(self, contents, status=0):
        # Source-only fixture: no chroot, dpkg or target mutation.
        with tempfile.TemporaryDirectory(prefix='deb-identity-') as temporary:
            root = Path(temporary)
            trace = root / 'calls'
            source = (SEED / 'scripts/common/target.sh').read_text()
            body = re.search(r'^capture_target_deb_identity\(\) \(\n.*?^\)', source,
                             re.M | re.S).group()
            script = body + r'''
DIR_USR_BIN=/fixture/bin
capture_in_target() {
    shift
    [ "$#" -eq 6 ] &&
      [ "$1:$2:$3:$4:$5:$6" = /fixture/bin/dpkg-deb:-f:/fixture/package.deb:Package:Version:Architecture ] ||
      return 99
    printf 'called\n' >>"$TRACE"
    printf '%s\n' "$FIELDS"
    return "$STATUS"
}
capture_target_deb_identity /fixture/package.deb
'''
            result = subprocess.run(
                ['/bin/sh', '-eu', '-c', script],
                env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'HOME': str(root),
                     'TMPDIR': str(root), 'TRACE': str(trace), 'FIELDS': contents,
                     'STATUS': str(status)},
                capture_output=True, text=True, timeout=5,
            )
            self.assertEqual(trace.read_text(), 'called\n')
            return result

    def test_native_multi_field_identity_is_order_independent(self):
        result = self.invoke('Version: 1:2.0+deb13u1~rc1-1\n'
                             'Architecture: amd64\nPackage: libfixture-1')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, 'libfixture-1|1:2.0+deb13u1~rc1-1|amd64\n')

    def test_missing_duplicate_and_malformed_fields_are_rejected(self):
        for fields in ('Package: demo\nVersion: 1',
                       'Package: demo\nPackage: other\nVersion: 1\nArchitecture: all',
                       'Package: demo\nVersion: 1|2\nArchitecture: all',
                       'Package: demo\nVersion: 1\nArchitecture: all\n stray'):
            with self.subTest(fields=fields):
                result = self.invoke(fields)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(result.stdout)

    def test_native_failure_is_not_masked_by_parser(self):
        result = self.invoke('Package: demo\nVersion: 1\nArchitecture: all', 42)
        self.assertEqual(result.returncode, 42)
        self.assertFalse(result.stdout)


class PrivateXwaylandBatchTests(unittest.TestCase):
    def invoke(self, script, root, **extra):
        source = (SEED / 'scripts/desktop/xwayland.sh').read_text()
        names = ('desktop_xwayland_download_repository_debs',
                 'desktop_xwayland_assert_repository_batch',
                 'desktop_xwayland_repository_deb_for')
        functions = '\n'.join(re.search(r'^' + name + r'\(\) \(\n.*?^\)',
                                        source, re.M | re.S).group()
                              for name in names)
        driver = r'''
desktop_xwayland_fail() { printf '%s\n' "$*" >&2; exit 81; }
XWAYLAND_PRIVATE_DEPENDENCY_RELEASE=forky
XWAYLAND_PRIVATE_DEPENDENCY_SPECS='libone:libone.so.1 libtwo:libtwo.so.2'
xwayland_work_dir=/fixture
'''
        return subprocess.run(
            ['/bin/sh', '-eu', '-c', functions + '\n' + driver + '\n' + script],
            env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'HOME': str(root),
                 'TMPDIR': str(root), 'FIXTURE_ROOT': str(root), **extra},
            capture_output=True, text=True, timeout=5,
        )

    def test_batch_is_one_native_authenticated_download_with_distinct_arguments(self):
        with tempfile.TemporaryDirectory(prefix='private-xwayland-batch-') as temporary:
            root = Path(temporary)
            result = self.invoke(r'''
attempt_in_target() {
    printf 'call\n' >>"$FIXTURE_ROOT/calls"
    printf '%s\n' "$@" >"$FIXTURE_ROOT/argv"
}
desktop_xwayland_download_repository_debs amd64 /fixture/packages
''', root)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((root / 'calls').read_text(), 'call\n')
            args = (root / 'argv').read_text()
            for policy in ('Acquire::AllowInsecureRepositories=false',
                           'Acquire::AllowDowngradeToInsecureRepositories=false',
                           'APT::Get::AllowUnauthenticated=false',
                           'download "$@"'):
                self.assertIn(policy, args)
            self.assertEqual(args.splitlines()[-4:],
                             ['/fixture/packages', 'forky', 'libone:amd64', 'libtwo:amd64'])

    def test_elf_verification_rejects_missing_or_failed_dependency_resolution(self):
        source = (SEED / 'scripts/desktop/xwayland.sh').read_text()
        verify = re.search(
            r'^desktop_xwayland_verify_elf_dependencies\(\) \{\n.*?^\}',
            source, re.M | re.S).group()
        driver = r'''
desktop_xwayland_fail() { printf '%s\n' "$*" >&2; exit 81; }
xwayland_extract_dir=/fixture/extract
capture_in_target() {
    [ "$2" = __INSTALLER_PATH_DIR_USR_BIN__/env ] || return 90
    [ "$3" = -i ] && [ "$4" = LC_ALL=C ] || return 91
    [ "$6" = --library-path ] && [ "$8" = --list ] || return 92
    printf '%s\n' "$9" >>"$FIXTURE_ROOT/calls"
    case "$MODE:$9" in
      error:*xkbcomp) return 42 ;;
      missing:*Xwayland) printf 'libfixture.so => not found\n' ;;
      *) printf 'libfixture.so => /fixture/libfixture.so\n' ;;
    esac
}
desktop_xwayland_verify_elf_dependencies
'''
        with tempfile.TemporaryDirectory(prefix='private-xwayland-elf-') as name:
            root = Path(name)
            for mode in ('ok', 'missing', 'error'):
                with self.subTest(mode=mode):
                    (root / 'calls').unlink(missing_ok=True)
                    result = subprocess.run(
                        ['/bin/sh', '-eu', '-c', verify + '\n' + driver],
                        env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C',
                             'FIXTURE_ROOT': str(root), 'MODE': mode},
                        capture_output=True, text=True, timeout=5)
                    self.assertEqual(result.returncode, 0 if mode == 'ok' else 81,
                                     result.stderr)
                    calls = (root / 'calls').read_text().splitlines()
                    self.assertEqual([Path(call).name for call in calls],
                                     ['Xwayland'] if mode == 'missing' else
                                     ['Xwayland', 'xkbcomp'])

    def test_batch_lookup_requires_exact_private_members(self):
        with tempfile.TemporaryDirectory(prefix='private-xwayland-members-') as temporary:
            root = Path(temporary)
            first = root / 'libone_1%3a2.0_amd64.deb'
            second = root / 'libtwo_3_amd64.deb'
            first.touch()
            second.touch()
            script = r'''
desktop_xwayland_assert_repository_batch "$FIXTURE_ROOT"
desktop_xwayland_repository_deb_for "$FIXTURE_ROOT" libone
desktop_xwayland_repository_deb_for "$FIXTURE_ROOT" libtwo
'''
            result = self.invoke(script, root)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.splitlines(), [str(first), str(second)])
            extra = root / '.unexpected'
            extra.touch()
            self.assertNotEqual(self.invoke(script, root).returncode, 0)
            extra.unlink()
            second.unlink()
            duplicate = root / 'libone_3_amd64.deb'
            duplicate.touch()
            self.assertNotEqual(self.invoke(script, root).returncode, 0)
            duplicate.unlink()
            second.symlink_to(first)
            self.assertNotEqual(self.invoke(script, root).returncode, 0)

    def test_batched_target_package_check_validates_all_packages_in_one_call(self):
        source = (SEED / 'scripts/desktop/xwayland.sh').read_text()
        function = re.search(
            r'^desktop_xwayland_require_target_packages\(\) \{\n.*?^\}',
            source, re.M | re.S).group()
        driver = r'''
desktop_xwayland_fail() { printf '%s\n' "$*" >&2; exit 81; }
XWAYLAND_TARGET_ARCHITECTURE=amd64
capture_in_target() {
    printf 'call\n' >>"$FIXTURE_ROOT/calls"
    printf '%s\n' "$PAYLOAD"
}
desktop_xwayland_require_target_packages libc6 xkb-data
'''
        cases = (
            ('ok', 'libc6|amd64|install ok installed\nxkb-data|all|install ok installed', 0),
            ('multiarch_ok', 'libc6|i386|install ok installed\nlibc6|amd64|install ok installed\nxkb-data|all|install ok installed', 0),
            ('wrong_arch', 'libc6|i386|install ok installed\nxkb-data|all|install ok installed', 81),
            ('config_files', 'libc6|amd64|deinstall ok config-files\nxkb-data|all|install ok installed', 81),
            ('missing', 'libc6|amd64|install ok installed', 81),
        )
        with tempfile.TemporaryDirectory(prefix='private-xwayland-pkgs-') as temporary:
            root = Path(temporary)
            for label, payload, expected_rc in cases:
                with self.subTest(case=label):
                    (root / 'calls').unlink(missing_ok=True)
                    result = subprocess.run(
                        ['/bin/sh', '-eu', '-c', function + '\n' + driver],
                        env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C',
                             'FIXTURE_ROOT': str(root), 'PAYLOAD': payload},
                        capture_output=True, text=True, timeout=5)
                    self.assertEqual(result.returncode, expected_rc, result.stderr)
                    self.assertEqual((root / 'calls').read_text(), 'call\n')

    def test_batched_repository_inspection_and_extraction_use_one_call_each(self):
        source = (SEED / 'scripts/desktop/xwayland.sh').read_text()
        extracted = []
        for name, opener, closer in (
            ('desktop_xwayland_validate_sha256', r'\{', r'\}'),
            ('desktop_xwayland_validate_token', r'\{', r'\}'),
            ('desktop_xwayland_append_package_receipt', r'\{', r'\}'),
            ('desktop_xwayland_inspect_repository_debs', r'\(', r'\)'),
            ('desktop_xwayland_validate_repository_records', r'\{', r'\}'),
            ('desktop_xwayland_extract_private_debs', r'\{', r'\}'),
        ):
            match = re.search(
                r'^' + name + r'\(\) ' + opener + r'\n.*?^' + closer,
                source, re.M | re.S)
            self.assertIsNotNone(match, name)
            extracted.append(match.group())
        sha1 = 'a' * 64
        sha2 = 'b' * 64
        raw_ok = (
            'DEB /fixture/packages/libone_1.0_amd64.deb\n'
            'Version: 1.0\nArchitecture: amd64\nPackage: libone\n'
            f'SHA256 {sha1}\n'
            'DEB /fixture/packages/libtwo_2.0-1_amd64.deb\n'
            'Package: libtwo\nArchitecture: amd64\nVersion: 2.0-1\n'
            f'SHA256 {sha2}'
        )
        driver = r'''
installer_fatal() { printf '%s\n' "$*" >&2; exit 81; }
desktop_xwayland_fail() { printf '%s\n' "$*" >&2; exit 81; }
XWAYLAND_PRIVATE_DEPENDENCY_SPECS='libone:libone.so.1 libtwo:libtwo.so.2'
xwayland_receipt_work_host="$FIXTURE_ROOT/receipt.tsv"
: >"$xwayland_receipt_work_host"
capture_in_target() {
    printf 'inspect\n' >>"$FIXTURE_ROOT/calls"
    printf '%s\n' "$RAW_OUTPUT"
}
attempt_in_target() {
    printf 'extract\n' >>"$FIXTURE_ROOT/calls"
}
records=$(desktop_xwayland_inspect_repository_debs \
    /fixture/packages/libone_1.0_amd64.deb \
    /fixture/packages/libtwo_2.0-1_amd64.deb)
desktop_xwayland_validate_repository_records amd64 "$records" \
    /fixture/packages/libone_1.0_amd64.deb \
    /fixture/packages/libtwo_2.0-1_amd64.deb
desktop_xwayland_extract_private_debs "Xwayland repository library" /fixture/extract \
    /fixture/packages/libone_1.0_amd64.deb \
    /fixture/packages/libtwo_2.0-1_amd64.deb
'''
        with tempfile.TemporaryDirectory(prefix='private-xwayland-inspect-') as temporary:
            root = Path(temporary)
            result = subprocess.run(
                ['/bin/sh', '-eu', '-c', '\n'.join(extracted) + '\n' + driver],
                env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C',
                     'FIXTURE_ROOT': str(root), 'RAW_OUTPUT': raw_ok},
                capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((root / 'calls').read_text().splitlines(), ['inspect', 'extract'])
            self.assertEqual((root / 'receipt.tsv').read_text().splitlines(), [
                f'libone\t1.0\tamd64\t{sha1}\tapt-metadata',
                f'libtwo\t2.0-1\tamd64\t{sha2}\tapt-metadata',
            ])
            for bad_label, bad_raw in (
                ('wrong_pkg', raw_ok.replace('Package: libtwo', 'Package: evil')),
                ('wrong_arch', raw_ok.replace('Architecture: amd64', 'Architecture: arm64', 1)),
                ('truncated', raw_ok.split('DEB /fixture/packages/libtwo', 1)[0].strip()),
                ('bad_sha', raw_ok.replace(sha1, 'not-a-sha')),
            ):
                with self.subTest(bad=bad_label):
                    (root / 'calls').unlink(missing_ok=True)
                    bad = subprocess.run(
                        ['/bin/sh', '-eu', '-c', '\n'.join(extracted) + '\n' + driver],
                        env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C',
                             'FIXTURE_ROOT': str(root), 'RAW_OUTPUT': bad_raw},
                        capture_output=True, text=True, timeout=5)
                    self.assertNotEqual(bad.returncode, 0)
                    self.assertNotIn('extract', (root / 'calls').read_text().splitlines())


class PrivateDebAcquisitionTests(unittest.TestCase):
    def invoke(self, prefix, mode, identity='fixture|1.0|amd64'):
        with tempfile.TemporaryDirectory(prefix='private-deb-acquire-') as temporary:
            root = Path(temporary)
            (root / 'target/private').mkdir(parents=True)
            source = (SEED / f'scripts/desktop/{prefix}.sh').read_text()
            names = (f'desktop_{prefix}_download_private_deb',
                     f'desktop_{prefix}_prepare_private_deb')
            functions = '\n'.join(re.search(r'^' + name + r'\(\) \{\n.*?^\}',
                                            source, re.M | re.S).group()
                                  for name in names)
            driver = r'''
TARGET_ROOT="$FIXTURE_ROOT/target"
desktop_satty_fail() { printf '%s\n' "$*" >&2; exit 81; }
desktop_xwayland_fail() { desktop_satty_fail "$@"; }
attempt_in_target() {
    while [ "$#" -gt 0 ]; do
        if [ "$1" = --output ]; then
            [ "$2" = /private/package.deb ] || return 92
            printf 'network\n' >>"$FIXTURE_ROOT/calls"
            if [ "$MODE" = corrupt ]; then
                printf 'corrupt archive' >"$TARGET_ROOT$2"
            else
                printf 'fixture archive' >"$TARGET_ROOT$2"
            fi
            return 0
        fi
        shift
    done
    return 93
}
capture_in_target() {
    [ "$3" = /private/package.deb ] || return 94
    printf 'hash\n' >>"$FIXTURE_ROOT/calls"
    sha256sum "$TARGET_ROOT$3"
}
capture_target_deb_identity() {
    [ "$1" = /private/package.deb ] || return 95
    printf 'identity\n' >>"$FIXTURE_ROOT/calls"
    printf '%s\n' "$IDENTITY"
}
pin=$(printf 'fixture archive' | sha256sum)
pin=${pin%% *}
'''
            driver += (f'desktop_{prefix}_prepare_private_deb /private/package.deb '
                       '"$TARGET_ROOT/private/package.deb" fixture 1.0 amd64 '
                       '"$pin" https://fixture.invalid/package.deb\n')
            result = subprocess.run(
                ['/bin/sh', '-eu', '-c', functions + '\n' + driver],
                env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'HOME': str(root),
                     'TMPDIR': str(root), 'FIXTURE_ROOT': str(root), 'MODE': mode,
                     'IDENTITY': identity},
                capture_output=True, text=True, timeout=5,
            )
            return result, (root / 'calls').read_text().splitlines()

    def test_online_archive_requires_pin_and_identity(self):
        for prefix in ('satty', 'xwayland'):
            with self.subTest(prefix=prefix):
                result, calls = self.invoke(prefix, 'cold')
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(calls, ['network', 'hash', 'identity'])
                result, calls = self.invoke(prefix, 'corrupt')
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(calls, ['network', 'hash'])
                result, calls = self.invoke(prefix, 'cold', 'other|1.0|amd64')
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(calls, ['network', 'hash', 'identity'])



class DesktopMetadataConsolidationTests(unittest.TestCase):
    def invoke(self, enabled, *, icon_tool=True, local_apps_dir=True, fail=False):
        source = (SEED / 'scripts/late/software.sh.tmpl').read_text()
        function = source.split('software_finalize_desktop_metadata() (', 1)[1]
        function = function.split('\n)\n', 1)[0]
        paths = {
            '__INSTALLER_PATH_DIR_USR_BIN__': '/usr/bin',
            '__INSTALLER_PATH_DIR_USR_SHARE_APPLICATIONS__': '/usr/share/applications',
            '__INSTALLER_PATH_DIR_USR_LOCAL_SHARE_APPLICATIONS__': '/usr/local/share/applications',
            '__INSTALLER_PATH_DIR_USR_SHARE_ICONS_HICOLOR__': '/usr/share/icons/hicolor',
        }
        for token, value in paths.items():
            function = function.replace(token, value)
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            if local_apps_dir:
                (root / 'usr/local/share/applications').mkdir(parents=True)
            if icon_tool:
                tool = root / 'usr/bin/gtk-update-icon-cache'
                tool.parent.mkdir(parents=True)
                tool.touch()
                tool.chmod(0o700)
            flags = '\n'.join(
                f'software_{name}_installed={"true" if name in enabled else "false"}'
                for name in ('qoredb', 'obsidian', 'sleek', 'tuta', 'postman', 'ledger')
            )
            script = (
                'set -eu\n'
                'target_root=$1\n'
                'run_in_target() { shift; printf "%s\\n" "$*"; '
                + ('return 27; ' if fail else '')
                + '}\n'
                + flags + '\nsoftware_finalize_desktop_metadata() (' + function
                + '\n)\nsoftware_finalize_desktop_metadata\n'
            )
            return subprocess.run(
                ['/bin/dash', '-c', script, 'test', str(root)],
                capture_output=True, text=True, timeout=5,
            )

    def test_selected_apps_share_one_database_and_icon_refresh(self):
        result = self.invoke({'qoredb', 'obsidian', 'sleek', 'tuta', 'postman', 'ledger'})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), [
            '/usr/bin/update-desktop-database /usr/share/applications /usr/local/share/applications',
            '/usr/bin/gtk-update-icon-cache -f -q /usr/share/icons/hicolor',
        ])

    def test_only_requested_scopes_and_available_optional_tool(self):
        for enabled, expected in [
            (set(), []),
            ({'obsidian'}, ['/usr/bin/update-desktop-database /usr/share/applications']),
            ({'postman'}, ['/usr/bin/update-desktop-database /usr/local/share/applications']),
            ({'ledger'}, ['/usr/bin/update-desktop-database /usr/local/share/applications']),
        ]:
            with self.subTest(enabled=enabled):
                result = self.invoke(enabled, icon_tool=False)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.splitlines(), expected)
        for enabled, expected in [
            ({'postman'}, []),
            ({'ledger'}, []),
            ({'obsidian', 'postman'}, ['/usr/bin/update-desktop-database /usr/share/applications']),
        ]:
            with self.subTest(enabled=enabled, local_apps_dir=False):
                result = self.invoke(enabled, icon_tool=False, local_apps_dir=False)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.splitlines(), expected)

    def test_failure_is_not_swallowed_and_boundary_follows_package_adoption(self):
        result = self.invoke({'ledger'}, fail=True)
        self.assertEqual(result.returncode, 27, result.stderr)
        self.assertEqual(len(result.stdout.splitlines()), 1)
        source = (SEED / 'scripts/late/software.sh.tmpl').read_text()
        self.assertEqual(source.count('__INSTALLER_PATH_DIR_USR_BIN__/update-desktop-database '), 1)
        self.assertEqual(source.count('__INSTALLER_PATH_DIR_USR_BIN__/gtk-update-icon-cache -f'), 1)
        self.assertLess(source.index(' install "$@" || software_fatal "adopted binary package installation failed"'),
                        source.index('\nsoftware_finalize_desktop_metadata\n'))


class ForkyInstallHardeningRegressionTests(unittest.TestCase):
    def test_apparmor_dbus_peer_conditions_have_no_unquoted_brace_commas(self):
        roots = (
            SEED / 'hooks/target/etc/apparmor.d',
            SEED / 'scripts/firstboot/assets/etc/apparmor.d',
        )
        invalid = []
        for root in roots:
            for path in sorted(root.rglob('*')):
                if not path.is_file():
                    continue
                in_dbus = False
                buf = ''
                start_line = 0
                for lineno, raw in enumerate(path.read_text(encoding='utf-8', errors='ignore').splitlines(), 1):
                    stripped = raw.strip()
                    if not stripped or stripped.startswith('#'):
                        continue
                    if stripped.startswith(('dbus ', 'audit dbus ', 'deny dbus ')):
                        in_dbus = True
                        buf = stripped
                        start_line = lineno
                    elif in_dbus:
                        buf += ' ' + stripped
                    if in_dbus and stripped.endswith(','):
                        for match in re.finditer(r'peer=\(([^)]*)\)', buf):
                            inner = match.group(1)
                            if '{' in inner and ',' in inner:
                                invalid.append(f'{path.relative_to(ROOT)}:{start_line}: {buf}')
                        in_dbus = False
                        buf = ''
        self.assertEqual(invalid, [])

    def test_desktop_target_assets_batch_flush_p15s_and_audio_menu_capture(self):
        source = (SEED / 'scripts/desktop/components/target-assets.sh').read_text(encoding='utf-8')
        self.assertIn(
            'btop-memory.conf 0644\n  installer_asset_batch_flush || return $?\n  desktop_stage_btop_profiles',
            source,
        )
        self.assertIn('p15s_profile=${p15s_profile#desktop-}', source)
        self.assertIn('btrfs-de-p15s|btrfs-de-p15s-duo|btrfs-de-p15s-trio)', source)
        self.assertIn(
            'installer_capture_primary_default \\\n'
            '    "${TARGET_ROOT}__INSTALLER_PATH_DIR_ETC__/skel-desktop/.config/waybar/gtk/audio-menu.xml"',
            source,
        )

    def test_calendar_receipt_and_devops_url_transport_hardening(self):
        calendar = (SEED / 'scripts/desktop/calendar-install.py').read_text(encoding='utf-8')
        self.assertIn(r"(json.dumps(receipt, sort_keys=True) + '\n').encode()", calendar)
        self.assertNotIn(r"(json.dumps(receipt, sort_keys=True) + '\\n').encode()", calendar)

        devops = (SEED / 'scripts/late/devops-tools.py').read_text(encoding='utf-8')
        self.assertIn('if parsed.hostname != hostname:', devops)
        self.assertIn('"--disable",', devops)
        self.assertIn('urllib.request.ProxyHandler({})', devops)

    def test_firstboot_validation_suite_and_role_gating_alignment(self):
        validation = (SEED / 'scripts/firstboot/04-validation.sh.tmpl').read_text(encoding='utf-8')
        self.assertIn('\' sh "$desktop_selected_suite"', validation)
        self.assertNotIn('${FIRSTBOOT_SUITE', validation)
        self.assertIn('check_command desktop-tools-native-artifacts desktop_native_artifacts_matches', validation)
        xwayland_section = validation.split('check_command desktop-private-xwayland-package-receipt', 1)[0]
        self.assertTrue(xwayland_section.rstrip().endswith('desktop/medium|desktop/full)'))

    def test_shared_devops_yt_dlp_desktop_assets_and_late_script_bounds(self):
        orch = (SEED / 'scripts/late/devops/main-orchestration.sh').read_text(encoding='utf-8')
        self.assertIn('if [ "$INSTALLER_HOST_VARIANT" = desktop ]; then', orch)
        cfg = (SEED / 'scripts/late/devops/tool-configs.sh').read_text(encoding='utf-8')
        self.assertIn('CONFIGURATION.md ] && [ "${INSTALLER_HOST_VARIANT:-}" != desktop ]', cfg)
        whisper = (SEED / 'scripts/late/whisper.sh').read_text(encoding='utf-8')
        self.assertIn("grep -Eq '^[a-z_][a-z0-9_-]{0,31}$'", whisper)
        self.assertNotIn(
            '"$WHISPER_RELEASE_MAXIMUM_EXTRACTED_BYTES" \\\n    1 \\\n    "$WHISPER_RELEASE_MAXIMUM_EXTRACTED_BYTES"',
            whisper,
        )
        llama = (SEED / 'scripts/late/llama.sh').read_text(encoding='utf-8')
        self.assertNotIn(
            '"$LLAMA_RELEASE_MAXIMUM_EXTRACTED_BYTES" \\\n    1 \\\n    "$LLAMA_RELEASE_MAXIMUM_EXTRACTED_BYTES"',
            llama,
        )


    def test_managed_network_bpf_uses_freestanding_unsigned_long_optlen_casts(self):
        bpf = (SEED / 'scripts/native/networking/managed_network_cgroup.bpf.c').read_text(encoding='utf-8')
        self.assertNotIn('size_t', bpf)
        self.assertIn('(unsigned long)ctx->optlen==sizeof(*value)', bpf)
        self.assertIn('(unsigned long)ctx->optlen!=sizeof(*value)', bpf)

    def test_pass2_rust_host_pin_codex_variant_proxy_and_lock_parent_guards(self):
        rust_tools = (SEED / 'scripts/late/devops-rust-tools.py').read_text(encoding='utf-8')
        self.assertIn('or parsed.hostname != "github.com"', rust_tools)

        codex_app = (SEED / 'scripts/late/devops/codex-appserver.sh').read_text(encoding='utf-8')
        self.assertIn(
            '  if [ "$INSTALLER_HOST_VARIANT" = server ]; then\n'
            '    service_source_repo=$(installer_repo_file_value hooks/target/etc/systemd/server/user/codex-app-server.service)\n'
            '    codex_service_prefix=\n'
            '  else\n'
            '    service_source_repo=$(installer_repo_file_value hooks/target/etc/systemd/desktop/user/codex-app-server.service)',
            codex_app,
        )

        online_artifacts = (SEED / 'scripts/common/modules/online-artifacts.sh').read_text(encoding='utf-8')
        self.assertIn('urllib.request.ProxyHandler({})', online_artifacts)

        wrap = (SEED / 'hooks/target/usr/local/libexec/desktop/labwc-wrap-desktop-files').read_text(encoding='utf-8')
        self.assertIn('lock_parent = LOCK.parent', wrap)
        self.assertIn('lock_parent.mkdir(mode=0o755)', wrap)

        podman_host = (SEED / 'hooks/target/usr/local/libexec/desktop/podman-devops-host').read_text(encoding='utf-8')
        self.assertIn("lock_parent = Path('__INSTALLER_PATH_DIR_RUN__/lock')", podman_host)
        self.assertIn('os.mkdir(lock_parent, 0o755)', podman_host)

        fw_files = (SEED / 'hooks/target/usr/local/lib/desktop/python3/dist-packages/labwc_firewall/files.py').read_text(encoding='utf-8')
        self.assertIn('lock_parent = lock_file.parent', fw_files)
        self.assertIn('os.mkdir(lock_parent, 0o755)', fw_files)

        tuta = (SEED / 'hooks/target/usr/local/libexec/desktop/tuta-extract').read_text(encoding='utf-8')
        self.assertIn('lock_parent.mkdir(mode=0o755)\n        os.chmod(lock_parent, 0o755)', tuta)

        incus = (SEED / 'hooks/target/usr/local/libexec/common/incus-host').read_text(encoding='utf-8')
        self.assertIn('parent.mkdir(mode=0o755)\n        os.chmod(parent, 0o755)', incus)
        self.assertIn("unsafe Incus bootstrap lock ancestry", incus)


if __name__ == '__main__':
    unittest.main()
