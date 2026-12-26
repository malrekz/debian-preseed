"""Exercise CrowdSec firstboot retry decisions without a daemon or remote API."""

# Refuse host execution before importing runtime helpers or creating fixtures.
from pathlib import Path as _IsolationPath
import sys as _isolation_sys
_isolation_sys.path.insert(0, str(_IsolationPath(__file__).resolve().parents[3] / 'tools'))
# Copied checker/GUI fixtures still use the verified private checkout gate.
_isolation_sys.path.insert(0, '/workspace/repository/tools')
from isolation import require_test_isolation as _require_test_isolation
_isolation_sys.path.pop(0)
_require_test_isolation()

from pathlib import Path
import json
import os
import shlex
import shutil
import subprocess
import tempfile
import unittest
from fixture_render import render_scalar_fixture


FORKY = Path(__file__).resolve().parents[1]
SOURCE = (FORKY / "scripts/firstboot/assets/var/lib/firstboot/bin/crowdsec-firstboot.tmpl").read_text(encoding="utf-8").replace("__INSTALLER_SSH_SERVER_ENABLE__", "true")
UNIT = (FORKY / "scripts/firstboot/assets/etc/systemd/system/crowdsec-firstboot.service.tmpl").read_text(encoding="utf-8")
SECONDBOOT_UNIT = (FORKY / "scripts/firstboot/assets/etc/systemd/system/secondboot.service").read_text(encoding="utf-8")
LATE = (FORKY / "scripts/late/crowdsec.sh").read_text(encoding="utf-8")
OVERLAY = (FORKY / "hooks/target/etc/crowdsec/common/config.yaml.local.tmpl").read_text(encoding="utf-8")
SHELLS = (("dash", ["/bin/dash"]),)
FIXTURE_RELEASE = 'a' * 64
FIXTURE_BOOT_ID = '11111111-1111-1111-1111-111111111111'
BUSYBOX = shutil.which("busybox")
if BUSYBOX:
    SHELLS += (("busybox", [BUSYBOX, "sh"]),)


def cleanup_fixture(directory, target):
    helper = Path(directory) / 'secondboot-cleanup'
    helper.write_bytes(render_scalar_fixture(
        FORKY / 'scripts/firstboot/assets/var/lib/firstboot/bin/secondboot-cleanup',
        Path(directory), {'FIRSTBOOT_RELEASE_ID': FIXTURE_RELEASE}))
    boot = target / 'proc/sys/kernel/random/boot_id'
    boot.parent.mkdir(parents=True, exist_ok=True)
    boot.write_text(FIXTURE_BOOT_ID + '\n')
    return helper


def completed_boot():
    return 'status=0\nboot_id=' + FIXTURE_BOOT_ID + '\nrelease=' + FIXTURE_RELEASE + '\n'


def source_function(name: str, source: str = SOURCE) -> str:
    start = source.index(name + "() {")
    return source[start:source.index("\n}\n", start) + 2]


class CrowdSecFirstbootRetryTests(unittest.TestCase):
    def test_crowdsec_firstboot_waits_for_managed_network_and_resolved(self):
        self.assertIn(
            'After=network-online.target nss-lookup.target time-sync.target auditd.service '
            'nftables.service systemd-resolved.service app-veth.service',
            UNIT,
        )

    def test_rendered_detection_policy_options_propagate_each_failure(self):
        code = source_function('install_detection_policy') + r'''
run_required_crowdsec_command() {
  printf '%s\n' "$*" >>"$CASE_CALLS"
  [ "$1" != "$CASE_FAIL" ]
}
install_detection_policy
'''
        steps = ['collections-align', 'parsers-install', 'scenarios-install',
                 'collections-install', 'ssh-collection-install']
        for enabled, desktop in (('true', 'true'), ('true', 'false'), ('false', 'true'), ('false', 'false')):
            expected = steps[:4] + (['qbittorrent-collection-install'] if desktop == 'true' else []) + (steps[4:] if enabled == 'true' else [])
            for failure in ('none', *expected):
                with self.subTest(enabled=enabled, failure=failure), tempfile.TemporaryDirectory() as directory:
                    calls = Path(directory) / 'calls'
                    result = subprocess.run(['/bin/sh', '-eu', '-c', code],
                        env={'PATH': '/usr/bin:/bin', 'HOME': directory, 'LC_ALL': 'C',
                             'CROWDSEC_SSH_SERVER_ENABLE': enabled, 'CROWDSEC_DESKTOP_TOOLS': desktop, 'CASE_FAIL': failure,
                             'CASE_CALLS': str(calls)}, capture_output=True, text=True, timeout=5)
                    commands = calls.read_text().splitlines()
                    count = len(expected) if failure == 'none' else expected.index(failure) + 1
                    self.assertEqual([line.split()[0] for line in commands], expected[:count])
                    self.assertEqual(result.returncode, 0 if failure == 'none' else 1, result.stderr)
                    installed = '\n'.join(line for line in commands if ' install ' in line)
                    self.assertNotIn('crowdsecurity/linux ', installed)
                    self.assertNotIn('crowdsecurity/linux-lpe', installed)
                    if enabled == 'false':
                        self.assertNotIn('crowdsecurity/sshd', installed)
                    self.assertEqual('gilbsgilbs/qbittorrent' in installed,
                                     desktop == 'true' and 'qbittorrent-collection-install' in expected[:count])

    def test_busy_cleanup_schedules_retry_and_never_reaches_removal(self):
        cleanup = (FORKY / 'scripts/firstboot/assets/var/lib/firstboot/bin/secondboot-cleanup').read_text()
        start = cleanup.index('if [ "$SECONDBOOT_ROOT" = / ]; then\n  if bootstrap_processes_exited; then')
        gate = cleanup[start:cleanup.index('\nremove_transient_secret() {', start)]
        code = '''SECONDBOOT_ROOT=/
bootstrap_processes_exited() { return "$FIXTURE_STATUS"; }
''' + gate + "\nprintf '%s\\n' removal-reached\n"
        self.assertIn('Restart=no\n', SECONDBOOT_UNIT)
        self.assertIn('RestartForceExitStatus=75\n', SECONDBOOT_UNIT)
        self.assertIn('RestartMode=direct\n', SECONDBOOT_UNIT)
        self.assertIn('RestartSec=5s\n', SECONDBOOT_UNIT)
        # Busy deferral remains retryable without reporting a cleanup failure.
        # Type=exec is required: oneshot suppresses successful-status restarts.
        self.assertIn('Type=exec\n', SECONDBOOT_UNIT)
        self.assertIn('SuccessExitStatus=75\n', SECONDBOOT_UNIT)
        self.assertIn('RuntimeMaxSec=5min\n', SECONDBOOT_UNIT)
        for label, shell in SHELLS:
            for status, expected in ((0, 0), (1, 75), (2, 1)):
                with self.subTest(shell=label, status=status):
                    result = subprocess.run([*shell, '-eu', '-c', code],
                        env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'FIXTURE_STATUS': str(status)},
                        capture_output=True, text=True, timeout=5)
                    self.assertEqual(result.returncode, expected, result.stderr)
                    self.assertEqual(result.stdout, 'removal-reached\n' if status == 0 else '')

    def test_cleanup_waits_for_main_and_stop_processes_and_rejects_incomplete_manager_data(self):
        cleanup = (FORKY / 'scripts/firstboot/assets/var/lib/firstboot/bin/secondboot-cleanup').read_text()
        code = source_function('bootstrap_processes_exited', cleanup) + '''
log() { :; }
systemctl() { printf '%s\\n' "$FIXTURE_FIELDS"; return "$FIXTURE_STATUS"; }
bootstrap_processes_exited
'''
        idle = 'MainPID=0\nControlPID=0\nSubState=dead\n'
        ready = idle * 3
        for label, shell in SHELLS:
            for fields, command_status, expected in (
                    (ready, 0, 0), (ready.replace('dead', 'auto-restart'), 0, 0),
                    (ready.replace('MainPID=0', 'MainPID=123', 1), 0, 1),
                    (ready.replace('ControlPID=0', 'ControlPID=123', 1), 0, 1),
                    (ready.replace('dead', 'stop-post', 1), 0, 1),
                    (idle, 0, 2), ('', 0, 2), ('MainPID=invalid', 0, 2),
                    (ready, 1, 2)):
                with self.subTest(shell=label, fields=fields, status=command_status):
                    result = subprocess.run([*shell, '-eu', '-c', code],
                        env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'FIXTURE_FIELDS': fields,
                             'FIXTURE_STATUS': str(command_status)},
                        capture_output=True, text=True, timeout=5)
                    self.assertEqual(result.returncode, expected, result.stderr)

    def test_cleanup_request_is_private_atomic_and_consumed_without_retiring_pending_work(self):
        for label, shell in SHELLS:
            with self.subTest(shell=label), tempfile.TemporaryDirectory() as directory:
                root = Path(directory) / 'target'
                helper = cleanup_fixture(Path(directory), root)
                state = root / 'var/lib/firstboot/state'
                state.mkdir(parents=True, mode=0o700)
                for relative in ('var/lib/firstboot/bin/firstboot.sh',
                                 'var/lib/firstboot/bin/tailscale-up',
                                 'var/lib/firstboot/bin/secondboot-cleanup',
                                 'etc/systemd/system/firstboot.service',
                                 'etc/systemd/system/tailscale-bootstrap.service',
                                 'etc/systemd/system/secondboot.service',
                                 'etc/systemd/system/secondboot.path'):
                    path = root / relative
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text('inert fixture\n')
                environment = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'SECONDBOOT_ROOT': str(root)}
                request = state / 'cleanup-request'
                victim = Path(directory) / 'unrelated-fixture'
                victim.write_text('preserve\n')
                request.symlink_to(victim)
                for _ in range(2):
                    queued = subprocess.run([*shell, str(helper), '--queue'], env=environment,
                                            capture_output=True, text=True, timeout=5)
                    self.assertEqual(queued.returncode, 0, queued.stderr)
                    self.assertFalse(request.is_symlink())
                    self.assertEqual(request.stat().st_mode & 0o777, 0o600)
                    self.assertEqual(victim.read_text(), 'preserve\n')
                partial = subprocess.run([*shell, str(helper)], env=environment,
                                         capture_output=True, text=True, timeout=5)
                self.assertEqual(partial.returncode, 0, partial.stderr)
                self.assertFalse(request.exists())
                self.assertTrue((root / 'etc/systemd/system/secondboot.path').is_file())
                self.assertTrue((root / 'var/lib/firstboot/bin/tailscale-up').is_file())
                (state / 'complete').write_text(completed_boot())
                tailscale = root / 'var/lib/firstboot/tailscale'
                tailscale.mkdir()
                (tailscale / 'complete').write_text('complete\n')
                queued = subprocess.run([*shell, str(helper), '--queue'], env=environment,
                                        capture_output=True, text=True, timeout=5)
                self.assertEqual(queued.returncode, 0, queued.stderr)
                completed = subprocess.run([*shell, str(helper)], env=environment,
                                          capture_output=True, text=True, timeout=5)
                self.assertEqual(completed.returncode, 0, completed.stderr)
                self.assertFalse((root / 'var/lib/firstboot').exists())
                self.assertFalse((root / 'etc/systemd/system/secondboot.path').exists())
                self.assertEqual(victim.read_text(), 'preserve\n')

    def test_full_late_helper_loads_resolved_identity_before_desktop_staging(self):
        # Run only in the required disposable environment. Execute the real
        # helper and scalar renderer; transport and every in-target command
        # are fixtures, so no package manager, daemon or service is contacted.
        logging = (FORKY / 'scripts/common/modules/files-logging.sh').read_text()
        bootstrap = '\n'.join(source_function(name, logging) for name in
                              ('installer_apply_scalar_placeholders',))
        bootstrap += r'''
installer_fatal() { printf 'fixture-fatal: %s\n' "$*" >&2; exit 90; }
bootstrap_source_common_lib() { :; }
bootstrap_source_common_support_libs() { :; }
installer_current_seed_base() { printf '%s\n' "$CASE_SEED"; }
installer_seed_base() { printf '%s\n' "$CASE_SEED"; }
installer_ensure_context_loaded() { :; }
installer_selected_class_reference_is_selected() { [ "$1" = addon/crowdsec ]; }
installer_class_selected_any() { [ "$1" = role/desktop/medium ]; }
installer_fetch_host_env() { installer_fatal 'must use the staged host env'; }
installer_fetch_account_env() { installer_fatal 'must use the resolved account env'; }
installer_apt_safe_path() {
  case "$1" in "$CASE_TARGET"/*) return 0 ;; *) return 1 ;; esac
}
target_normalize_systemd_config_parent_modes() { :; }
installer_repo_join_var() {
  case "$1" in
    DIR_HOOKS_TARGET) printf 'hooks/target/%s\n' "$2" ;;
    DIR_SCRIPTS_FIRSTBOOT) printf 'scripts/firstboot/%s\n' "$2" ;;
    *) installer_fatal 'unexpected fixture repository directory' ;;
  esac
}
bootstrap_fetch_seed_file() {
  case "$2" in
    hooks/target/etc/crowdsec/acquis.d/23-system-syslog.yaml)
      installer_apply_scalar_placeholders "$CASE_SEED/$2.tmpl" "$3" LOG_KERNEL_FILE "$LOG_KERNEL_FILE" ;;
    hooks/target/etc/crowdsec/acquis.d/24-qbittorrent.yaml)
      cp "$CASE_SEED/$2.tmpl" "$3" ;;
    hooks/target/etc/crowdsec/common/parsers/s01-parse/00-nftables-nondrop.yaml|hooks/target/etc/crowdsec/common/parsers/s02-enrich/00-audit-security.yaml|hooks/target/etc/crowdsec/scenarios/*.yaml)
      cp "$CASE_SEED/$2" "$3" ;;
    *) printf 'inert fixture\n' >"$3" ;;
  esac
}
installer_apply_systemd_environment_placeholders() {
  installer_apply_scalar_placeholders "$@"
}
installer_cmdline_value() { return 1; }
run_in_target() { printf '%s\n' "$1" >>"$CASE_CALLS"; }
'''
        cases = ('desktop', 'missing', 'empty-file', 'missing-name',
                 'empty-name', 'invalid-name', 'symlink')
        for label, shell in SHELLS:
            for case in cases:
                with self.subTest(shell=label, case=case), tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    target = root / 'target'
                    target.mkdir()
                    host = root / 'host.env'
                    host.write_text('''FILE_CROWDSEC_ENROLL_TOKEN=/var/lib/firstboot/crowdsec/enroll.token
FILE_CROWDSEC_COMPLETE=/var/lib/firstboot/crowdsec/complete
FILE_CROWDSEC_STATUS=/var/lib/firstboot/crowdsec/status.env
LOG_SYSTEM_SERVICES_FILE=/var/log/system/services.log
LOG_KERNEL_FILE=/var/log/system/kernel.log
SSH_SERVER_ENABLE=true
''')
                    account = root / 'resolved-account.env'
                    username = 'fixture-alt_7'
                    if case in ('desktop', 'symlink'):
                        account.write_text('ACCOUNT_USERNAME=' + shlex.quote(username) + '\n'
                                           "FRUUX_CALENDAR_PASSWORD='do-not-print-fixture'\n")
                    elif case == 'empty-file':
                        account.write_text('')
                    elif case == 'missing-name':
                        account.write_text('ACCOUNT_DEFAULT_GROUPS="audio video"\n')
                    elif case == 'empty-name':
                        account.write_text('ACCOUNT_USERNAME=""\n')
                    elif case == 'invalid-name':
                        account.write_text('ACCOUNT_USERNAME="../invalid"\n')
                    if account.exists():
                        account.chmod(0o600)
                    if case == 'symlink':
                        real_account = root / 'account-real.env'
                        account.rename(real_account)
                        account.symlink_to(real_account)
                    library = root / 'bootstrap.sh'
                    library.write_text(bootstrap)
                    calls = root / 'calls'
                    home = root / 'home'
                    home.mkdir(mode=0o700)
                    environment = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin',
                                   'HOME': str(home), 'LC_ALL': 'C',
                                   'CASE_SEED': str(FORKY), 'CASE_TARGET': str(target),
                                   'CASE_CALLS': str(calls),
                                   'INSTALLER_BOOTSTRAP_LIB': str(library),
                                   'INSTALLER_RUNTIME_DIR': str(root / 'runtime'),
                                   'INSTALLER_LATE_TMP_ENV_DIR': str(root / 'temporary'),
                                   'INSTALLER_LATE_HOST_ENV': str(host),
                                   'INSTALLER_LATE_ACCOUNT_ENV': str(account),
                                   'INSTALLER_HOST_PROFILE': 'fixture',
                                   'INSTALLER_HOST_VARIANT': 'desktop',
                                   'INSTALLER_RELEASE_ID': FIXTURE_RELEASE,
                                   'ACCOUNT_USERNAME': 'inherited-must-not-mask-missing-name'}
                    result = subprocess.run([*shell, str(FORKY / 'scripts/late/crowdsec.sh'), str(target)],
                                            env=environment, text=True, capture_output=True, timeout=10)
                    acquisition = target / 'etc/crowdsec/acquis.d/23-system-syslog.yaml'
                    self.assertNotIn('do-not-print-fixture', result.stdout + result.stderr)
                    if case == 'desktop':
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertTrue(calls.is_file())
                        self.assertTrue(acquisition.exists())
                        self.assertEqual(acquisition.read_text(),
                                         (FORKY / 'hooks/target/etc/crowdsec/common/acquis.d/23-system-syslog.yaml.tmpl').read_text().replace(
                                             '__INSTALLER_LOG_KERNEL_FILE__', '/var/log/system/kernel.log'))
                        self.assertEqual(acquisition.stat().st_mode & 0o777, 0o644)
                        qbittorrent = target / 'etc/crowdsec/acquis.d/24-qbittorrent.yaml'
                        self.assertTrue(qbittorrent.exists())
                        if qbittorrent.exists():
                            expected = (FORKY / 'hooks/target/etc/crowdsec/desktop/acquis.d/24-qbittorrent.yaml.tmpl').read_text()
                            self.assertEqual(qbittorrent.read_text(), expected.replace('__INSTALLER_ACCOUNT_USERNAME__', username))
                        for inactive in ('acquis.d/25-appsec.yaml',
                                         'acquis-available/25-appsec.yaml', 'parsers/s00-raw/podman-logs.yaml'):
                            self.assertFalse((target / 'etc/crowdsec' / inactive).exists())
                        for relative in ('parsers/s01-parse/00-nftables-nondrop.yaml',
                                         'parsers/s02-enrich/00-audit-security.yaml',
                                         'scenarios/nftables-tcp-scan.yaml',
                                         'scenarios/nftables-udp-scan.yaml',
                                         'scenarios/apparmor-denial-burst.yaml'):
                            installed = target / 'etc/crowdsec' / relative
                            self.assertEqual(installed.read_bytes(),
                                             (FORKY / 'hooks/target/etc/crowdsec' / relative).read_bytes())
                            self.assertEqual(installed.stat().st_mode & 0o777, 0o644)
                    else:
                        self.assertNotEqual(result.returncode, 0)
                        self.assertIn('fatal:', result.stderr)
                        self.assertNotIn('parameter not set', result.stderr)
                        self.assertFalse(calls.exists(), 'target commands ran before identity validation')
                        self.assertEqual(list(target.iterdir()), [])

    def test_core_collection_config_failure_stops_bootstrap_without_appsec_writes(self):
        start = SOURCE.index('log_line bootstrap info crowdsec "hub_update=true"')
        end = SOURCE.index('\nensure_bouncer_api_key ||', start)
        for label, shell in SHELLS:
            for existing in (False, True):
                for validation_status in (0, 1):
                    with self.subTest(shell=label, existing=existing, validation_status=validation_status), \
                            tempfile.TemporaryDirectory() as directory:
                        base = Path(directory) / 'crowdsec'
                        active = base / 'acquis.d'; active.mkdir(parents=True)
                        target = active / '25-appsec.yaml'
                        content = b'administrator-managed appsec fixture\n'
                        if existing:
                            target.write_bytes(content)
                            target.chmod(0o644)
                        calls = Path(directory) / 'calls'
                        code = '''
log_line() { :; }
run_optional_crowdsec_command() { return 0; }
run_required_crowdsec_command() {
  printf '%s\\n' "$*" >>"$CASE_CALLS"
  if [ "$1" = engine-config-test ]; then
    return "$CASE_VALIDATE_STATUS"
  fi
  return 0
}
stop_bootstrap_services() { printf 'stopped\\n' >>"$CASE_CALLS"; }
write_status() { :; }
''' + source_function('install_detection_policy') + '\nCROWDSEC_SSH_SERVER_ENABLE=true\n' + SOURCE[start:end]
                        code = code.replace('/etc/crowdsec', str(base))
                        result = subprocess.run([*shell, '-eu', '-c', code],
                            env={'PATH': '/usr/bin:/bin', 'HOME': directory, 'LC_ALL': 'C',
                                 'CASE_VALIDATE_STATUS': str(validation_status),
                                 'CASE_CALLS': str(calls)},
                            text=True, encoding='utf-8', capture_output=True, timeout=5)
                        self.assertEqual(result.returncode, validation_status, result.stderr)
                        self.assertEqual(target.exists(), existing)
                        if existing:
                            self.assertEqual(target.read_bytes(), content)
                        commands = calls.read_text().splitlines()
                        self.assertEqual(commands[0].split()[:4],
                                         ['collections-align', 'cscli', 'collections', 'remove'])
                        self.assertEqual(commands[1].split()[:4],
                                         ['parsers-install', 'cscli', 'parsers', 'install'])
                        self.assertEqual(commands[2].split()[:4],
                                         ['scenarios-install', 'cscli', 'scenarios', 'install'])
                        self.assertEqual(commands[3].split(), ['collections-install', 'cscli', 'collections', 'install',
                            'crowdsecurity/auditd', 'crowdsecurity/iptables',
                            'crowdsecurity/whitelist-good-actors', 'gilbsgilbs/qbittorrent'])
                        self.assertEqual(commands[4].split(), ['ssh-collection-install', 'cscli', 'collections', 'install',
                                                               'crowdsecurity/sshd'])
                        self.assertEqual(len(commands), 6 + validation_status)
                        self.assertEqual(commands[-1] == 'stopped', validation_status == 1)

    @unittest.skipUnless(shutil.which('systemd-analyze'), 'native systemd unit checker unavailable')
    def test_retry_unit_and_engine_dropin_parse_with_native_systemd(self):
        with tempfile.TemporaryDirectory(prefix='crowdsec-units-') as directory:
            units = Path(directory)
            firstboot = UNIT
            for name, value in (('HOST_VARIANT', 'desktop'), ('ENROLL_TOKEN_FILE', '/private/enroll.token'),
                                ('COMPLETE_FILE', '/private/complete'), ('STATUS_FILE', '/private/status.env')):
                firstboot = firstboot.replace('__INSTALLER_CROWDSEC_' + name + '__', value)
            # Parsing only: substitute the absent installed bootstrap helper
            # with an inert executable. No service or remote API is started.
            firstboot = firstboot.replace('ExecStart=/var/lib/firstboot/bin/crowdsec-firstboot',
                                           'ExecStart=/usr/bin/true')
            (units / 'crowdsec-firstboot.service').write_text(firstboot, encoding='utf-8')
            for name in ('secondboot', 'auditd'):
                (units / (name + '.service')).write_text(
                    '[Unit]\nDescription=Inert dependency fixture\n[Service]\nExecStart=/usr/bin/true\n', encoding='ascii')
            engine = units / 'crowdsec.service'
            engine.write_text('[Unit]\nDescription=Engine parser fixture\n'
                              '[Service]\nType=notify\nExecStart=/usr/bin/true\nRestart=always\nRestartSec=60\n', encoding='ascii')
            dropin = units / 'crowdsec.service.d/20-capi-retry.conf'
            dropin.parent.mkdir()
            shutil.copyfile(FORKY / 'hooks/target/etc/systemd/common/system/crowdsec.service.d/20-capi-retry.conf', dropin)
            result = subprocess.run(['systemd-analyze', '--man=no', '--generators=no', 'verify',
                                      str(units / 'crowdsec-firstboot.service'), str(engine)],
                env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'SYSTEMD_UNIT_PATH': str(units) + ':',
                     'SYSTEMD_LOG_LEVEL': 'warning'}, text=True, encoding='utf-8', capture_output=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotRegex(result.stderr, r'Unknown (key|section)|Failed to parse|Invalid argument')

    def test_preseed_env_token_is_staged_privately_and_consumed_as_console_argument(self):
        credentials = (FORKY / 'scripts/common/credentials.sh').read_text(encoding='utf-8')
        # Only the ancestry limit and firstboot root UID are modeled for this
        # non-root fixture. File checks, reader, staging and enroll code are real.
        credentials = credentials.replace('[ "$preseed_check_parent" != / ] || break',
            '[ "$preseed_check_parent" != "${INSTALLER_PRESEED_ENV_FILE%/*}" ] || break')
        probes = (FORKY / 'scripts/common/modules/credentials-probes.sh').read_text(encoding='utf-8')
        probes = probes[:probes.index('installer_cmdline_seed_reference_pair() {')]
        start = LATE.index('if crowdsec_token=$(crowdsec_cmdline_token 2>/dev/null); then')
        end = LATE.index('\n\n\nrun_in_target', start)
        reader = source_function('read_token').replace('= 0:600:1', '= "$CASE_UID":600:1')
        code = credentials + '\n' + probes + '\n' + '\n'.join((
            source_function('crowdsec_normalize_token', LATE),
            source_function('crowdsec_cmdline_token', LATE),
            source_function('normalize_crowdsec_token'), reader,
            source_function('enroll_console'), source_function('remove_enrollment_token'),
        )) + """
umask 077
INSTALLER_PRESEED_ENV_FILE=$1/preseed.env
INSTALLER_CMDLINE=quiet
target_root=$1/target
token_file=/var/lib/firstboot/crowdsec/enroll.token
CROWDSEC_ENROLL_TOKEN_FILE=${target_root}${token_file}
CROWDSEC_ENROLL_ATTEMPTS=1
work_dir=$1
crowdsec_info() { printf 'staged\\n'; }
crowdsec_fatal() { printf 'invalid-token\\n' >&2; exit 91; }
log_line() { :; }
timeout() { printf '%s\\n' "$@" >"$CASE_ARGUMENTS"; }
""" + LATE[start:end] + """
[ "$(find -P "$CROWDSEC_ENROLL_TOKEN_FILE" -maxdepth 0 -printf %m:%n)" = 600:1 ]
consumed=$(read_token)
enroll_console "$consumed" fixture-host
unset consumed
remove_enrollment_token
"""
        for label, shell in SHELLS:
            for token in ('fixture-token', '--fixture-$(id)'):
                with self.subTest(shell=label, token_kind=token.startswith('--')), tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    token_path = root / 'target/var/lib/firstboot/crowdsec/enroll.token'
                    token_path.parent.mkdir(parents=True, mode=0o700)
                    environment_file = root / 'preseed.env'
                    content = 'PRESEED_CROWDSEC_TOKEN=' + shlex.quote(token) + '\n'
                    environment_file.write_text(content, encoding='ascii')
                    environment_file.chmod(0o600)
                    arguments = root / 'arguments'
                    result = subprocess.run([*shell, '-eu', '-c', code, 'crowdsec-fixture', directory],
                        env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'CASE_UID': str(os.geteuid()),
                             'CASE_ARGUMENTS': str(arguments)}, text=True, encoding='utf-8',
                        capture_output=True, timeout=10)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(arguments.read_text(encoding='ascii').splitlines()[-2:], ['--', token])
                    self.assertEqual(environment_file.read_text(encoding='ascii'), content)
                    self.assertFalse(token_path.exists())
                    self.assertNotIn(token, result.stdout + result.stderr)

    def test_capi_overlay_guard_preserves_unknown_administrator_config(self):
        code = source_function('crowdsec_stage_logging_overlay', LATE) + """
target_root=$1
crowdsec_validate_abs_target_path() { :; }
crowdsec_stage_target_asset() { printf 'staged\\n'; }
crowdsec_fatal() { printf 'preserved\\n' >&2; exit 91; }
crowdsec_stage_logging_overlay fixture /config.yaml.local engine
"""
        cases = ((OVERLAY, True), (OVERLAY.split('api:\n', 1)[0], True),
                 (OVERLAY.replace('sharing: true', 'sharing: false'), False),
                 (OVERLAY.replace('/etc/crowdsec/online_api_credentials.yaml', '/etc/custom.yaml'), False),
                 (OVERLAY.replace('        blocklists: true\n', ''), False),
                 (OVERLAY + '  client:\n    insecure_skip_verify: true\n', False))
        for label, shell in SHELLS:
            for source, accepted in cases:
                with self.subTest(shell=label, accepted=accepted), tempfile.TemporaryDirectory() as root:
                    path = Path(root) / 'config.yaml.local'
                    path.write_text(source, encoding='utf-8')
                    result = subprocess.run([*shell, '-eu', '-c', code, 'crowdsec-fixture', root],
                        env={'PATH': '/usr/bin:/bin'}, text=True, encoding='utf-8',
                        capture_output=True, timeout=5)
                    self.assertEqual(result.returncode, 0 if accepted else 91, result.stderr)
                    self.assertEqual(path.read_text(encoding='utf-8'), source)
                    self.assertEqual('staged' in result.stdout, accepted)

    @unittest.skipUnless(shutil.which('cscli'), 'packaged cscli unavailable for offline config parsing')
    def test_packaged_cscli_loads_enabled_capi_overlay_and_rejects_disabled_state(self):
        # Real cscli parsing; private fake credentials and paths, no API call.
        binary = shutil.which('cscli')
        with tempfile.TemporaryDirectory(prefix='crowdsec-config-fixture-') as directory:
            root = Path(directory)
            (root / 'hub').mkdir()
            shim = root / 'cscli'
            shim.write_text('#!/bin/sh\nexec "$CASE_BINARY" -c "$CASE_CONFIG" "$@"\n', encoding='ascii')
            shim.chmod(0o700)
            credentials = root / 'credentials.yaml'
            credentials.write_text('url: https://api.crowdsec.net/\nlogin: fixture-login\n'
                                   'password: fixture-password\n', encoding='ascii')
            credentials.chmod(0o600)
            config = root / 'config.yaml'
            config.write_text(f'''common:
  daemonize: false
  log_media: stdout
  log_level: error
  log_dir: {root}
config_paths:
  config_dir: {root}
  data_dir: {root}
  hub_dir: {root}/hub
  simulation_path: {root}/simulation.yaml
crowdsec_service:
  enable: false
db_config:
  type: sqlite
  db_path: {root}/database.sqlite
api:
  client:
    credentials_path: {credentials}
  server:
    listen_uri: 127.0.0.1:8080
    profiles_path: {root}/profiles.yaml
    online_client:
      credentials_path: {credentials}
''', encoding='utf-8')
            overlay = OVERLAY.replace('__INSTALLER_LOG_CROWDSEC_DIR__', str(root))
            overlay = overlay.replace('__INSTALLER_LOG_CROWDSEC_LEVEL__', 'error')
            for suffix in ('MAXSIZE_MIB', 'MAXAGE_DAYS', 'COUNT'):
                overlay = overlay.replace('__INSTALLER_LOG_ROTATE_' + suffix + '__', '2')
            overlay = overlay.replace('/etc/crowdsec/online_api_credentials.yaml', str(credentials))
            overlay = overlay.replace('log_media: file', 'log_media: stdout')
            code = source_function('verify_capi_enabled') + """
log_line() { printf '%s\\n' "$*"; }
verify_capi_enabled
"""
            for setting in (None, 'sharing', 'community', 'blocklists'):
                value = overlay if setting is None else overlay.replace(setting + ': true', setting + ': false')
                config.with_name('config.yaml.local').write_text(value, encoding='utf-8')
                result = subprocess.run(['/bin/dash', '-eu', '-c', code, 'crowdsec-fixture'],
                    env={'PATH': str(root) + ':/usr/bin:/bin', 'LC_ALL': 'C', 'CASE_CONFIG': str(config),
                         'CASE_BINARY': binary}, text=True, encoding='utf-8',
                    capture_output=True, timeout=10)
                with self.subTest(disabled_setting=setting):
                    self.assertEqual(result.returncode, 0 if setting is None else 1, result.stderr)
                    self.assertIn('capi_communication=' + ('enabled' if setting is None else 'disabled'), result.stdout)
                    self.assertNotIn('fixture-password', result.stdout + result.stderr)

    def test_private_capi_credentials_require_complete_safe_yaml(self):
        # The runtime remaps / and /tmp to an overflow UID. Restrict this fixture
        # to its owned parent; real file metadata, no-follow opens, bounds and
        # YAML parsing remain in use. Production checks every ancestor.
        parser = source_function('capi_credentials_configured').replace(
            'for parent in path.parents:', 'for parent in (path.parent,):')
        code = parser + '\nonline_credentials_file=$1\ncapi_credentials_configured\n'
        complete = 'url: https://api.crowdsec.net/\nlogin: fixture-login\npassword: fixture-password\n'
        cases = (('complete', complete, 0), ('url-only', 'url: https://api.crowdsec.net/\n', 1),
                 ('login-only', 'url: https://api.crowdsec.net/\nlogin: fixture-login\n', 1),
                 ('empty', '', 1), ('missing', '', 1), ('malformed', 'login: [\n', 2),
                 ('sequence', '- fixture-password\n', 2), ('oversized', 'x' * 16385, 2),
                 ('public-mode', complete, 2), ('hardlink', complete, 2),
                 ('symlink', complete, 2), ('writable-parent', complete, 2))
        for label, shell in SHELLS:
            for case, content, expected in cases:
                with self.subTest(shell=label, case=case), tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    credentials = root / 'credentials.yaml'
                    if case != 'missing':
                        credentials.write_text(content, encoding='ascii')
                        credentials.chmod(0o644 if case == 'public-mode' else 0o600)
                    if case == 'hardlink':
                        os.link(credentials, root / 'other.yaml')
                    elif case == 'symlink':
                        credentials.rename(root / 'other.yaml')
                        credentials.symlink_to(root / 'other.yaml')
                    elif case == 'writable-parent':
                        root.chmod(0o770)
                    result = subprocess.run([*shell, '-eu', '-c', code,
                        'crowdsec-fixture', str(credentials)], env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'},
                        text=True, encoding='utf-8', capture_output=True, timeout=10)
                    self.assertEqual(result.returncode, expected, result.stderr)
                    self.assertEqual(result.stdout, '')
                    self.assertNotIn('fixture-password', result.stderr)

    def test_new_capi_credentials_reload_engine_and_failed_reload_invalidates_core_marker(self):
        code = source_function('ensure_capi_registration') + '\n' + source_function('write_core_ready_marker') + """
CROWDSEC_CORE_READY_FILE=$1/core-ready
CROWDSEC_SSH_SERVER_ENABLE=true
CROWDSEC_CAPI_ACTIVATED_FILE=$1/capi-activated
CASE_CREDENTIALS=$1/credentials.yaml
crowdsec_config_path() { printf '%s\\n' "$CASE_CREDENTIALS"; }
run_required_crowdsec_command() { printf 'registered\\n'; printf 'fixture-credentials\\n' >"$CASE_CREDENTIALS"; }
capi_credentials_configured() { [ -s "$CASE_CREDENTIALS" ]; }
verify_capi_enabled() { return 0; }
wait_for_lapi() { return 0; }
systemctl() { printf '%s\\n' "$*"; [ "$CASE_RELOAD" = success ]; }
log_line() { printf '%s\\n' "$*"; }
ensure_capi_registration
"""
        for label, shell in SHELLS:
            for reload, existing in (('success', False), ('failure', False),
                                     ('success', True), ('failure', True)):
                with self.subTest(shell=label, reload=reload, existing=existing), tempfile.TemporaryDirectory() as root:
                    marker = Path(root) / 'core-ready'
                    marker.write_text('ready ssh=true\n', encoding='ascii')
                    marker.chmod(0o600)
                    if existing:
                        (Path(root) / 'credentials.yaml').write_text('existing-credentials\n', encoding='ascii')
                    result = subprocess.run([*shell, '-eu', '-c', code, 'crowdsec-fixture', root],
                        env={'PATH': '/usr/bin:/bin', 'CASE_RELOAD': reload}, text=True,
                        encoding='utf-8', capture_output=True, timeout=5)
                    self.assertEqual(result.returncode, 0 if reload == 'success' else 1, result.stderr)
                    self.assertIn('reload crowdsec.service', result.stdout)
                    self.assertEqual('registered\n' in result.stdout, not existing)
                    self.assertEqual(marker.exists(), reload == 'success')
                    self.assertTrue((Path(root) / 'credentials.yaml').exists())

    def test_capi_failure_keeps_local_protection_and_token_until_successful_retry(self):
        start = SOURCE.index('if [ -f "$CROWDSEC_CORE_READY_FILE" ] &&')
        body = SOURCE[start:].replace(
            "/usr/local/libexec/crowdsec-bouncer-verify >/dev/null 2>&1",
            "bouncer_verify >/dev/null 2>&1",
        )
        code = """
umask 077
work_dir=$1
CROWDSEC_EXPECTED_RELEASE=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
CROWDSEC_DESKTOP_TOOLS=true
CROWDSEC_CORE_READY_FILE=$1/core-ready
CROWDSEC_SSH_SERVER_ENABLE=true
CROWDSEC_COMPLETE_FILE=$1/complete
CROWDSEC_STATUS_FILE=$1/status.env
CROWDSEC_ENROLL_TOKEN_FILE=$1/enroll.token
CROWDSEC_HOST_VARIANT=desktop
CROWDSEC_LOG_FILE=fixture.log
timestamp() { printf 'fixture-time'; }
log_line() { printf 'event=%s\\n' "$*"; }
systemctl() { printf '%s\\n' "$*" >>"$FIXTURE_CALLS"; }
timeout() { return 0; }
bouncer_verify() { return 0; }
wait_for_unit() { return 0; }
wait_for_lapi() { return 0; }
run_optional_crowdsec_command() { return 0; }
run_required_crowdsec_command() { return 0; }
ensure_bouncer_api_key() { return 0; }
ensure_capi_registration() {
  printf 'capi-register\\n' >>"$FIXTURE_CALLS"
  [ "$CASE_CAPI" = success ]
}
read_token() { cat "$CROWDSEC_ENROLL_TOKEN_FILE"; }
enroll_console() { printf 'console-enroll\\n' >>"$FIXTURE_CALLS"; return 0; }
stop_bootstrap_services() { systemctl stop crowdsec-firewall-bouncer.service crowdsec.service; }
""" + "\n".join(source_function(name) for name in (
            "write_status", "write_complete_marker", "write_core_ready_marker", "remove_enrollment_token", "install_detection_policy",
        )) + "\n" + body
        for label, shell in SHELLS:
            with self.subTest(shell=label), tempfile.TemporaryDirectory() as root:
                directory = Path(root)
                token = directory / "enroll.token"
                token.write_text("fixture-token\n", encoding="ascii")
                token.chmod(0o600)
                calls = directory / "calls"
                environment = {"PATH": "/usr/bin:/bin", "FIXTURE_CALLS": str(calls),
                               "CASE_CAPI": "failure"}
                failed = subprocess.run([*shell, "-eu", "-c", code, "crowdsec-fixture", root],
                    env=environment, text=True, encoding="utf-8", capture_output=True, timeout=5)
                self.assertEqual(failed.returncode, 1, failed.stderr)
                actions = calls.read_text(encoding="ascii")
                self.assertIn("enable crowdsec.service crowdsec-firewall-bouncer.service", actions)
                self.assertNotIn("stop ", actions)
                self.assertNotIn("console-enroll", actions)
                self.assertTrue((directory / "core-ready").exists())
                self.assertFalse((directory / "complete").exists())
                self.assertEqual(token.read_text(encoding="ascii"), "fixture-token\n")
                self.assertIn("enrollment=retry-pending", (directory / "status.env").read_text())
                self.assertNotIn("fixture-token", failed.stdout + failed.stderr)

                calls.write_text("", encoding="ascii")
                environment["CASE_CAPI"] = "success"
                recovered = subprocess.run([*shell, "-eu", "-c", code, "crowdsec-fixture", root],
                    env=environment, text=True, encoding="utf-8", capture_output=True, timeout=5)
                self.assertEqual(recovered.returncode, 0, recovered.stderr)
                actions = calls.read_text(encoding="ascii")
                self.assertIn("capi-register\nconsole-enroll\n", actions)
                self.assertNotIn("restart ", actions)
                self.assertNotIn("stop ", actions)
                self.assertIn("core_bootstrap=already-verified", recovered.stdout)
                self.assertIn("enrollment=pending-approval", (directory / "complete").read_text())
                self.assertFalse(token.exists())
                self.assertNotIn("fixture-token", recovered.stdout + recovered.stderr)

                # Run the actual cleanup against an inert installed tree.
                # Pending console approval has the same successful bootstrap
                # marker contract as accepted Tailscale provisioning.
                target = directory / "target"
                crowd = target / "var/lib/firstboot/crowdsec"
                crowd.mkdir(parents=True)
                shutil.copyfile(directory / "complete", crowd / "complete")
                for path, content in {
                    "var/lib/firstboot/state/complete": completed_boot(),
                    "var/lib/firstboot/tailscale/complete": "status=0\n",
                    "var/lib/firstboot/bin/firstboot.sh": "inert\n",
                    "var/lib/firstboot/bin/crowdsec-firstboot": "inert\n",
                    "var/lib/firstboot/bin/tailscale-up": "inert\n",
                    "var/lib/firstboot/bin/secondboot-cleanup": "inert\n",
                    "var/lib/firstboot/lib/stage.sh": "inert\n",
                    "etc/systemd/system/firstboot.service": "inert\n",
                    "etc/systemd/system/crowdsec-firstboot.service": "inert\n",
                    "etc/systemd/system/tailscale-bootstrap.service": "inert\n",
                    "etc/systemd/system/secondboot.service": "inert\n",
                    "etc/apparmor.d/firstboot": "inert\n",
                }.items():
                    artifact = target / path
                    artifact.parent.mkdir(parents=True, exist_ok=True)
                    artifact.write_text(content, encoding="ascii")
                helper = cleanup_fixture(directory, target)
                cleanup = subprocess.run([*shell, str(helper)],
                    env={"PATH": "/usr/bin:/bin", "SECONDBOOT_ROOT": str(target)},
                    text=True, encoding="utf-8", capture_output=True, timeout=5)
                self.assertEqual(cleanup.returncode, 0, cleanup.stderr)
                self.assertIn("removed completed CrowdSec bootstrap artifacts", cleanup.stdout)
                self.assertIn("removed completed Tailscale bootstrap artifacts", cleanup.stdout)
                self.assertFalse((target / "var/lib/firstboot").exists())
                self.assertFalse((target / "etc/systemd/system/secondboot.service").exists())
                unit = (FORKY / "scripts/firstboot/assets/etc/systemd/system/firstboot.service").read_text(encoding="utf-8")
                self.assertIn("ExecStopPost=/var/lib/firstboot/bin/secondboot-cleanup --queue", unit)
                self.assertNotIn("OnSuccess=", unit)

    def test_hub_failures_distinguish_remote_forbidden_from_local_permissions(self):
        code = source_function("run_crowdsec_command") + """
work_dir=$1
log_line() { printf 'event=%s\\n' "$*"; }
timeout() { printf '%s\\n' "$CASE_MESSAGE"; return 1; }
run_crowdsec_command optional hub-update cscli hub update || :
"""
        for message, expected in (("HTTP 403 Forbidden", "remote-forbidden"),
                                  ("open /etc/crowdsec: permission denied", "local-permission-denied"),
                                  ("network timeout", "command-failed")):
            with self.subTest(message=message), tempfile.TemporaryDirectory() as root:
                result = subprocess.run(["/bin/dash", "-eu", "-c", code,
                    "crowdsec-fixture", root], env={"PATH": "/usr/bin:/bin",
                    "CASE_MESSAGE": message}, text=True, encoding="utf-8",
                    capture_output=True, timeout=5)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("hub-update=failed reason=" + expected, result.stdout)
                self.assertNotIn(message, result.stdout + result.stderr)

    def test_console_distinguishes_invalid_key_from_forbidden_and_keeps_output_private(self):
        code = source_function("enroll_console") + """
work_dir=$1
CROWDSEC_ENROLL_ATTEMPTS=1
CROWDSEC_ENROLL_RETRY_DELAY_SECONDS=10
log_line() { printf 'event=%s\\n' "$*"; }
timeout() {
  printf 'attempt\\n' >>"$work_dir/calls"
  printf '%s\\n' "$@" >"$work_dir/arguments"
  printf '%s\\n' "$CASE_MESSAGE"
  return 1
}
if enroll_console fixture-token fixture-host; then
  printf 'result=0\\n'
else
  printf 'result=%s\\n' "$?"
fi
"""
        cases = (
            ("the attachment key provided is not valid", 2),
            ('API error: Forbidden; fixture-token', 3),
            ("bad HTTP code 403", 3),
            ("connection reset by peer", 1),
        )
        for label, shell in SHELLS:
            for message, expected in cases:
                with self.subTest(shell=label, response=message), tempfile.TemporaryDirectory() as root:
                    result = subprocess.run(
                        [*shell, "-eu", "-c", code, "crowdsec-fixture", root],
                        env={"PATH": "/usr/bin:/bin", "CASE_MESSAGE": message},
                        text=True, encoding="utf-8", capture_output=True, timeout=5,
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn(f"result={expected}\n", result.stdout)
                    self.assertEqual((Path(root) / "calls").read_text(encoding="ascii"), "attempt\n")
                    self.assertEqual((Path(root) / "arguments").read_text(encoding="ascii").splitlines()[-2:],
                                     ['--', 'fixture-token'])
                    self.assertNotIn("fixture-token", result.stdout + result.stderr)

    def test_verified_core_retry_does_not_update_hub_or_restart_services(self):
        start = SOURCE.index('if [ -f "$CROWDSEC_CORE_READY_FILE" ] &&')
        end = SOURCE.index("\n# Remote availability", start)
        # Only the absolute verifier is replaced; all other shell control flow
        # runs from the production source against inert command fixtures.
        body = SOURCE[start:end].replace(
            "/usr/local/libexec/crowdsec-bouncer-verify >/dev/null 2>&1",
            "bouncer_verify >/dev/null 2>&1",
        )
        code = """
CROWDSEC_CORE_READY_FILE=$1
CROWDSEC_SSH_SERVER_ENABLE=true
CROWDSEC_HOST_VARIANT=desktop
systemctl() {
  case "$1" in
    is-enabled|is-active)
      printf 'checked=%s:%s\\n' "$1" "$3"
      return 0
      ;;
  esac
  printf 'unexpected-systemctl=%s\\n' "$*"
  return 1
}
timeout() { return 0; }
bouncer_verify() { return 0; }
log_line() { printf 'event=%s\\n' "$*"; }
""" + source_function("install_detection_policy") + "\n" + body
        for label, shell in SHELLS:
            with self.subTest(shell=label), tempfile.TemporaryDirectory() as root:
                marker = Path(root) / "core-ready"
                marker.write_text("ready ssh=true\n", encoding="ascii")
                result = subprocess.run(
                    [*shell, "-eu", "-c", code, "crowdsec-fixture", str(marker)],
                    env={"PATH": "/usr/bin:/bin"}, text=True, encoding="utf-8",
                    capture_output=True, timeout=5,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("core_bootstrap=already-verified", result.stdout)
                for action in ("is-enabled", "is-active"):
                    for unit in ("crowdsec.service", "crowdsec-firewall-bouncer.service"):
                        self.assertIn(f"checked={action}:{unit}", result.stdout)
                self.assertNotIn("hub_update=true", result.stdout)
                self.assertNotIn("restarting_services=true", result.stdout)

    def test_missing_bouncer_state_rechecks_core_before_retrying_console(self):
        start = SOURCE.index('if [ -f "$CROWDSEC_CORE_READY_FILE" ] &&')
        end = SOURCE.index("\n# Remote availability", start)
        body = SOURCE[start:end].replace(
            "/usr/local/libexec/crowdsec-bouncer-verify >/dev/null 2>&1",
            "bouncer_verify >/dev/null 2>&1",
        )
        code = """
CROWDSEC_CORE_READY_FILE=$1
CROWDSEC_SSH_SERVER_ENABLE=true
systemctl() {
  case "$1" in
    is-enabled|is-active)
      [ "$1:$3" != "$FAIL_CHECK" ]
      return $?
      ;;
    *) return 0 ;;
  esac
}
timeout() { return 0; }
bouncer_verify() { return 0; }
wait_for_unit() { return 0; }
wait_for_lapi() { return 0; }
run_optional_crowdsec_command() { return 0; }
run_required_crowdsec_command() { return 0; }
ensure_capi_registration() { return 0; }
ensure_bouncer_api_key() { return 0; }
write_core_ready_marker() { return 0; }
log_line() { printf 'event=%s\\n' "$*"; }
""" + source_function("install_detection_policy") + "\n" + body
        with tempfile.TemporaryDirectory() as root:
            marker = Path(root) / "core-ready"
            marker.write_text("ready ssh=true\n", encoding="ascii")
            for failure in ("is-enabled:crowdsec-firewall-bouncer.service",
                            "is-active:crowdsec-firewall-bouncer.service"):
                with self.subTest(failure=failure):
                    result = subprocess.run(
                        ["/bin/dash", "-eu", "-c", code, "crowdsec-fixture", str(marker)],
                        env={"PATH": "/usr/bin:/bin", "FAIL_CHECK": failure},
                        text=True, encoding="utf-8", capture_output=True, timeout=5,
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn("hub_update=true", result.stdout)
                    self.assertIn("core_bootstrap=complete", result.stdout)
                    self.assertNotIn("core_bootstrap=already-verified", result.stdout)

    def test_core_ready_marker_is_atomic_and_private(self):
        code = source_function("write_core_ready_marker") + "\nCROWDSEC_SSH_SERVER_ENABLE=true\nCROWDSEC_CORE_READY_FILE=$1\nwrite_core_ready_marker\n"
        for label, shell in SHELLS:
            with self.subTest(shell=label), tempfile.TemporaryDirectory() as root:
                marker = Path(root) / "core-ready"
                result = subprocess.run(
                    [*shell, "-eu", "-c", code, "crowdsec-fixture", str(marker)],
                    env={"PATH": "/usr/bin:/bin"}, text=True, encoding="utf-8",
                    capture_output=True, timeout=5,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(marker.read_text(encoding="ascii"), "ready ssh=true\n")
                self.assertEqual(os.stat(marker).st_mode & 0o777, 0o600)
                self.assertEqual(list(Path(root).iterdir()), [marker])

    def test_retry_unit_and_cleanup_preserve_core_and_token_contract(self):
        self.assertIn("Environment=CROWDSEC_ENROLL_ATTEMPTS=1", UNIT)
        self.assertIn("RestartSec=65min", UNIT)
        self.assertNotIn("RestartSteps=", UNIT)
        self.assertNotIn("RestartMaxDelaySec=", UNIT)
        self.assertIn("RestartPreventExitStatus=2", UNIT)
        self.assertNotIn("StartLimitIntervalSec=infinity", UNIT)
        self.assertLess(SOURCE.index("systemctl enable crowdsec.service"),
                        SOURCE.index("write_core_ready_marker || {"))
        self.assertLess(SOURCE.index("write_core_ready_marker || {"),
                        SOURCE.index("enrollment_status=skipped"))
        cleanup = (FORKY / "scripts/firstboot/assets/var/lib/firstboot/bin/secondboot-cleanup").read_text(encoding="utf-8")
        self.assertIn('"${crowdsec_state_dir}/core-ready"', cleanup)
        self.assertIn('"${crowdsec_state_dir}/capi-activated"', cleanup)
        engine_retry = (FORKY / 'hooks/target/etc/systemd/common/system/crowdsec.service.d/20-capi-retry.conf').read_text(encoding='utf-8')
        self.assertIn('RestartSec=65min', engine_retry)
        self.assertIn('/etc/systemd/system/crowdsec.service.d/20-capi-retry.conf 0644', LATE)

    def test_firstboot_installs_ssh_audit_and_whitelist_protection(self):
        self.assertIn('cscli collections install crowdsecurity/auditd crowdsecurity/iptables', SOURCE)
        self.assertIn('if [ "$CROWDSEC_SSH_SERVER_ENABLE" = true ]; then', SOURCE)
        self.assertIn('cscli collections install crowdsecurity/sshd || return 1', SOURCE)
        self.assertNotIn('cscli collections install crowdsecurity/linux ', SOURCE)
        self.assertIn('crowdsecurity/pkexec-logs crowdsecurity/segfault-logs', SOURCE)
        self.assertIn('crowdsecurity/CVE-2021-4034 crowdsecurity/CVE-2023-4911', SOURCE)
        self.assertIn('      pull:\n        community: true\n        blocklists: true', OVERLAY)
        self.assertIn('cscli console enable --all', SOURCE)
        self.assertIn('community_blocklist_slots=3', SOURCE)
        self.assertIn('crowdsecurity/linux-lpe', SOURCE)
        self.assertIn('cscli collections install gilbsgilbs/qbittorrent || return 1', SOURCE)
        self.assertIn('if [ "$CROWDSEC_DESKTOP_TOOLS" = true ]; then', SOURCE)
        self.assertIn('CROWDSEC_HOST_VARIANT=__INSTALLER_CROWDSEC_HOST_VARIANT__', SOURCE)
        self.assertNotIn('if [ "$CROWDSEC_HOST_VARIANT" = desktop ]; then', SOURCE)
        self.assertNotIn('if [ "$host_variant" = desktop ]; then', LATE)
        self.assertIn('hooks/target/etc/audit/crowdsec/common.rules', LATE)
        for unused in ('crowdsecurity/base-http-scenarios', 'crowdsecurity/appsec-virtual-patching',
                       'crowdsecurity/nginx-logs', 'crowdsecurity/docker-logs',
                       'activate_appsec_acquisition'):
            self.assertNotIn(unused, SOURCE)
        self.assertLess(SOURCE.index('cscli collections install'), SOURCE.index('engine-config-test crowdsec -t'))
        self.assertLess(SOURCE.index('engine-config-test crowdsec -t'), SOURCE.index('systemctl restart crowdsec.service'))
        acquis = (FORKY / 'hooks/target/etc/crowdsec/common/acquis.d/22-nftables.yaml.tmpl').read_text(encoding='utf-8')
        self.assertIn('__INSTALLER_LOG_NFTABLES_FILE__', acquis)
        self.assertIn('type: syslog', acquis)
        self.assertIn('/etc/crowdsec/acquis.d/22-nftables.yaml', LATE)
        system_acquis = (FORKY / 'hooks/target/etc/crowdsec/common/acquis.d/23-system-syslog.yaml.tmpl').read_text(encoding='utf-8')
        for unrelated in ('__INSTALLER_LOG_SYSTEM_SERVICES_FILE__', '__INSTALLER_LOG_VETH_FILE__'):
            self.assertNotIn(unrelated, system_acquis)
        self.assertIn('__INSTALLER_LOG_KERNEL_FILE__', system_acquis)
        self.assertIn('poll_without_inotify: false', system_acquis)
        self.assertNotIn('_TRANSPORT=kernel', system_acquis)
        self.assertIn('ReadKMsg=no', (FORKY / 'hooks/target/etc/systemd/common/journald.conf.d/10-storage.conf.tmpl').read_text())
        self.assertNotIn('source: journalctl', system_acquis)
        self.assertEqual(system_acquis.count('source: file'), 1)
        auth_acquis = (FORKY / 'hooks/target/etc/crowdsec/common/acquis.d/20-sshd.yaml.tmpl').read_text(encoding='utf-8')
        self.assertIn('__INSTALLER_LOG_AUTH_FILE__', auth_acquis)
        self.assertIn('source: file', auth_acquis)
        self.assertIn('poll_without_inotify: false', auth_acquis)
        self.assertNotIn('source: journalctl', auth_acquis)
        self.assertNotIn('__INSTALLER_LOG_AUTH_FILE__', system_acquis)
        qbit_acquis = (FORKY / 'hooks/target/etc/crowdsec/desktop/acquis.d/24-qbittorrent.yaml.tmpl').read_text(encoding='utf-8')
        self.assertIn('discovery_poll_enable: true', qbit_acquis)
        self.assertIn('discovery_poll_interval: 30s', qbit_acquis)
        self.assertIn('poll_without_inotify: false', qbit_acquis)
        self.assertNotIn('_COMM=pkexec', qbit_acquis)
        for filename in ('21-auditd.yaml.tmpl', '22-nftables.yaml.tmpl'):
            file_acquis = (FORKY / 'hooks/target/etc/crowdsec/acquis.d' / filename).read_text(encoding='utf-8')
            self.assertNotIn('discovery_poll_enable: true', file_acquis)
            self.assertIn('poll_without_inotify: false', file_acquis)
        self.assertIn('/etc/crowdsec/acquis.d/23-system-syslog.yaml', LATE)

    def test_managed_detection_sources_are_separated_and_remediation_is_scoped(self):
        root = FORKY / 'hooks/target/etc/crowdsec'
        guard = json.loads((root / 'parsers/s01-parse/00-nftables-nondrop.yaml').read_text())
        self.assertIn("evt.Line.Labels.firewall == 'nftables'", guard['filter'])
        self.assertIn('nftables accept ', guard['filter'])
        self.assertIn('nftables audit ', guard['filter'])
        self.assertIn('nftables drop app-veth ', guard['filter'])
        self.assertEqual(guard['onsuccess'], 'next_stage')
        route = (FORKY / 'hooks/target/etc/rsyslog.d/40-nftables.conf.tmpl').read_text()
        self.assertIn('$inputname == "imklog" and', route)
        for protocol in ('tcp', 'udp'):
            scenario = json.loads((root / f'scenarios/nftables-{protocol}-scan.yaml').read_text())
            self.assertIn('nftables drop input ', scenario['filter'])
            self.assertIn(f"evt.Meta.service == '{protocol}'", scenario['filter'])
            self.assertEqual(scenario['distinct'], 'evt.Parsed.dst_port')
            self.assertLess(scenario['capacity'], 10)  # Managed logging permits a burst of ten.
            self.assertEqual(scenario['leakspeed'], '60s')
            self.assertEqual(scenario['labels']['remediation'], protocol == 'tcp')
        apparmor = json.loads((root / 'scenarios/apparmor-denial-burst.yaml').read_text())
        self.assertFalse(apparmor['labels']['remediation'])
        self.assertEqual(apparmor['scope']['type'], 'pid')
        bridge = json.loads((root / 'parsers/s02-enrich/00-audit-security.yaml').read_text())
        self.assertEqual(bridge['onsuccess'], 'continue')
        self.assertIn("evt.Line.Labels.type == 'auditd'", bridge['filter'])
        execution, denials = bridge['nodes']
        for architecture in ('c000003e', '40000003', 'c00000b7', '40000028'):
            self.assertIn(architecture, execution['filter'])
        self.assertIn("evt.Unmarshaled.auditd.syscall in ['59', '322']", execution['filter'])
        self.assertEqual(execution['stash'][0]['name'], 'audit_security_pid_progname')
        self.assertIn("GetFromStash('audit_security_pid_progname'", execution['statics'][0]['expression'])
        self.assertIn("evt.Unmarshaled.auditd.apparmor == 'DENIED'", denials['filter'])
        self.assertNotIn('USER_CMD', denials['filter'])

    def test_secondboot_cleans_completed_helpers_before_firstboot_marker(self):
        self.assertNotIn("ConditionPathExists=/var/lib/firstboot/state/complete", SECONDBOOT_UNIT)
        for label, shell in SHELLS:
            with self.subTest(shell=label), tempfile.TemporaryDirectory() as root:
                target = Path(root) / "target"
                for path, content in {
                    "var/lib/firstboot/crowdsec/complete": "status=pass\n",
                    "var/lib/firstboot/tailscale/complete": "status=0\n",
                    "var/lib/firstboot/bin/crowdsec-firstboot": "inert\n",
                    "var/lib/firstboot/bin/tailscale-up": "inert\n",
                    "var/lib/firstboot/bin/firstboot.sh": "inert\n",
                    "etc/systemd/system/crowdsec-firstboot.service": "inert\n",
                    "etc/systemd/system/tailscale-bootstrap.service": "inert\n",
                    "etc/systemd/system/firstboot.service": "inert\n",
                    "etc/systemd/system/secondboot.service": "inert\n",
                    "var/lib/firstboot/bin/secondboot-cleanup": "inert\n",
                }.items():
                    artifact = target / path
                    artifact.parent.mkdir(parents=True, exist_ok=True)
                    artifact.write_text(content, encoding="ascii")

                helper = cleanup_fixture(Path(root), target)
                cleanup = subprocess.run(
                    [*shell, str(helper)],
                    env={"PATH": "/usr/bin:/bin", "SECONDBOOT_ROOT": str(target)},
                    text=True, encoding="utf-8", capture_output=True, timeout=5,
                )
                self.assertEqual(cleanup.returncode, 0, cleanup.stderr)
                self.assertIn("retained first-boot artifacts until firstboot publishes completion", cleanup.stdout)
                self.assertFalse((target / "var/lib/firstboot/crowdsec").exists())
                self.assertFalse((target / "var/lib/firstboot/tailscale").exists())
                self.assertTrue((target / "var/lib/firstboot/bin/firstboot.sh").exists())
                self.assertTrue((target / "etc/systemd/system/firstboot.service").exists())
                self.assertTrue((target / "etc/systemd/system/secondboot.service").exists())

    def test_shared_audit_rules_cover_root_and_user_execve_abis(self):
        rules = (FORKY / 'hooks/target/etc/audit/crowdsec/common.rules').read_text(encoding='utf-8')
        for arch in ('b64', 'b32'):
            self.assertIn(
                f'-a always,exit -F arch={arch} -S execve -S execveat '
                '-F auid>=0 -F auid!=4294967295 -F key=crowdsec-exec',
                rules,
            )
        self.assertNotIn(' -F path=', rules)

    def test_console_retries_do_not_reload_unchanged_capi_credentials(self):
        code = source_function('ensure_capi_registration') + '\n' + source_function('write_core_ready_marker') + """
umask 077
CROWDSEC_CORE_READY_FILE=$1/core-ready
CROWDSEC_SSH_SERVER_ENABLE=true
CROWDSEC_CAPI_ACTIVATED_FILE=$1/capi-activated
CASE_CREDENTIALS=$1/credentials.yaml
crowdsec_config_path() { printf '%s\\n' "$CASE_CREDENTIALS"; }
capi_credentials_configured() { return 0; }
verify_capi_enabled() { return 0; }
run_required_crowdsec_command() { printf 'unexpected-register\\n'; return 1; }
wait_for_lapi() { return 0; }
log_line() { printf '%s\\n' "$*"; }
systemctl() { [ "$1" != reload ] || printf 'reload\\n' >>"$CASE_CALLS"; }
printf 'fixture-private-credentials\\n' >"$CASE_CREDENTIALS"
ensure_capi_registration
ensure_capi_registration
[ "$(wc -l <"$CASE_CALLS")" -eq 1 ]
printf 'changed-private-credentials\\n' >"$CASE_CREDENTIALS"
ensure_capi_registration
[ "$(wc -l <"$CASE_CALLS")" -eq 2 ]
"""
        for label, shell in SHELLS:
            with self.subTest(shell=label), tempfile.TemporaryDirectory() as directory:
                result = subprocess.run([*shell, '-eu', '-c', code, 'crowdsec-fixture', directory],
                    env={'PATH': '/usr/bin:/bin', 'CASE_CALLS': str(Path(directory) / 'calls')},
                    text=True, encoding='utf-8', capture_output=True, timeout=5)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn('capi_registration=already-activated', result.stdout)
                self.assertNotIn('private-credentials', result.stdout + result.stderr)
                marker = Path(directory) / 'capi-activated'
                self.assertEqual(marker.stat().st_mode & 0o777, 0o600)
                self.assertEqual(marker.stat().st_size, 65)
                self.assertNotIn('cscli capi status', SOURCE)


if __name__ == "__main__":
    unittest.main()
