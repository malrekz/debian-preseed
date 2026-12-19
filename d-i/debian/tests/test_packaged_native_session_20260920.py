"""Regression coverage for packaged labwc/KWallet and native thumbnails.

The installer-flow fixture replaces target mutations with explicit stubs. It
executes the real shell orchestrator; it does not boot d-i or start Wayland.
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

from payload_fixture import installed_argv as payload_installed_argv, source_is_file as payload_source_is_file
from payload_fixture import read_bytes as payload_read_bytes, read_text as payload_read_text

from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
FORKY = ROOT / 'd-i/forky'
TARGET = FORKY / 'hooks/target'

# Only these existing installer steps may run in the flow fixture. An unexpected
# new helper or target command must fail rather than being automatically stubbed.
STEPS = (
    'desktop_validate_obsidian_git_policy',
    'desktop_resolve_acceleration_availability',
    'desktop_resolve_managed_app_default_exec',
    'desktop_resolve_generic_app_defaults',
    'desktop_validate_managed_app_default_exec',
    'desktop_preflight_required_cmdline_tokens',
    'desktop_xwayland_preflight_target_architecture',
    'desktop_satty_preflight_target_architecture',
    'desktop_android_platform_tools_preflight_target_architecture',
    'desktop_scrcpy_preflight_target_architecture',
    'desktop_samloader_preflight_target_architecture',
    'desktop_digital_assets_preflight_target_architecture',
    'desktop_detect_connected_drm_outputs',
    'desktop_resolve_greeter_user',
    'desktop_configure_greeter_access',
    'desktop_configure_usb_media_access',
    'desktop_configure_android_debug_bridge_access',
    'desktop_configure_fido2_security_key_access',
    'desktop_configure_packet_capture_access',
    'desktop_install_xwayland',
    'desktop_install_satty',
    'desktop_install_android_platform_tools',
    'desktop_install_scrcpy',
    'desktop_install_samloader',
    'desktop_install_digital_assets',
    'desktop_install_kanshi_policy',
    'desktop_stage_target_assets',
    'desktop_stage_apparmor_recovery_order',
    'desktop_install_appearance_themes',
    'desktop_render_greetd_config',
    'desktop_render_labwc_default_config',
    'install_profile_hardware_tuning',
    'profile_install_scx_scheduler',
    'desktop_write_labwc_plans_config',
    'desktop_install_user_resource_policy',
    'desktop_install_user_config',
    'desktop_capture_appearance_defaults',
    'desktop_install_fonts',
    'desktop_install_waypaper',
    'desktop_install_codex_standalone',
    'desktop_enable_target_services',
)

TOOLS_STEPS = frozenset({
    'desktop_xwayland_preflight_target_architecture',
    'desktop_android_platform_tools_preflight_target_architecture',
    'desktop_scrcpy_preflight_target_architecture',
    'desktop_samloader_preflight_target_architecture',
    'desktop_digital_assets_preflight_target_architecture',
    'desktop_configure_android_debug_bridge_access',
    'desktop_configure_packet_capture_access',
    'desktop_install_xwayland',
    'desktop_install_android_platform_tools',
    'desktop_install_scrcpy',
    'desktop_install_samloader',
    'desktop_install_digital_assets',
    'desktop_install_codex_standalone',
})


class PackagedNativeSessionTests(unittest.TestCase):
    def test_binary_packages_remain_selected_once(self):
        role = payload_read_text(FORKY / 'classes/class-select/role/desktop.cfg')
        packages = re.search(r'^d-i pkgsel/include string (.*)$', role, re.M)[1].split()
        self.assertEqual(packages.count('labwc'), 1)
        self.assertEqual(packages.count('kwallet6'), 1)
        self.assertIn('qt6-wayland', packages)
        self.assertIn('wtype', packages)

    def test_no_source_builder_patcher_or_staging_path_in_active_payload(self):
        retired = ('build_native.py', 'patch_sources.py', 'native-repairs',
                   '.installer-native-session-repairs', 'x-native-repairs',
                   'desktop_install_native_session_repairs')
        for directory in (FORKY / 'scripts', TARGET):
            for path in directory.rglob('*'):
                if not payload_source_is_file(path):
                    continue
                data = payload_read_bytes(path)
                for token in retired:
                    self.assertNotIn(token, str(path.relative_to(FORKY)))
                    self.assertNotIn(token.encode(), data, str(path.relative_to(FORKY)))

    def test_published_archive_and_manifest_do_not_restore_deleted_helpers(self):
        manifest = payload_read_text(FORKY / 'payload.manifest')
        self.assertNotIn('native-repairs', manifest)
        with tarfile.open(FORKY / 'payload.tar.gz', 'r:gz') as archive:
            self.assertFalse(any('native-repairs' in name for name in archive.getnames()))
            member = archive.extractfile('scripts/desktop/labwc.sh')
            self.assertIsNotNone(member)
            self.assertNotIn(b'desktop_install_native_session_repairs', member.read())

    def test_stock_binary_paths_and_existing_isolation_remain(self):
        units = TARGET / 'etc/skel-desktop/.config/systemd/user'
        compositor = payload_read_text(units / 'labwc-compositor.service')
        wallet = payload_read_text(units / 'labwc-kwallet-portal.service')
        self.assertIn('ExecStart=/usr/local/libexec/labwc-session-check compositor-launch', compositor)
        self.assertIn('InaccessiblePaths=-/opt/xwayland', compositor)
        self.assertIn('UnsetEnvironment=DISPLAY XAUTHORITY WLR_XWAYLAND', compositor)
        self.assertIn('ExecStart=/usr/bin/ksecretd\n', wallet)
        self.assertIn('Environment=QT_QPA_PLATFORM=wayland', wallet)
        for unit in (compositor, wallet):
            self.assertIn('KillMode=control-group', unit)
            self.assertIn('PartOf=labwc-session.target', unit)
        policy = payload_read_text(TARGET / 'etc/apparmor.d/labwc-session')
        self.assertIn('profile ksecretd /usr/bin/ksecretd', policy)

    def flow(self, shell, failure='', tools=True):
        definitions = ''.join(
            f'{name}() {{ printf "%s\\n" "{name}"; '
            f'if [ "${{FAIL_STEP:-}}" = "{name}" ]; then return 71; fi; }}\n'
            for name in STEPS)
        script = '''set -eu
. "$1"
desktop_log() { :; }
desktop_log_policy_context() { :; }
installer_info() { :; }
desktop_policy_enabled() { return 0; }
installer_tools_class_selected() { [ "$TOOLS_SELECTED" = yes ]; }
run_in_target() {
  case "$1" in
    'wrap installed desktop package launchers')
      [ "$2" = /usr/local/libexec/labwc-wrap-desktop-files ] && [ "$#" -eq 2 ] || return 90 ;;
    *) printf 'unexpected target operation: %s\\n' "$1" >&2; return 91 ;;
  esac
}
''' + definitions + '\nrun_desktop_late_command fixture fixture\n'
        environment = {
            'PATH': '/usr/bin:/bin', 'LC_ALL': 'C',
            'INSTALLER_HOST_VARIANT': 'desktop', 'HOST_PROFILE': 'fixture',
            'LABWC_MANAGED_APP_DEFAULT_EXEC': 'foot', 'ACCOUNT_USERNAME': 'test',
            'LABWC_GREETER_USER': 'greeter', 'FAIL_STEP': failure,
            'TOOLS_SELECTED': 'yes' if tools else 'no',
            **{name + '_TARGET_ARCHITECTURE': 'amd64' for name in
               ('XWAYLAND', 'SATTY', 'ANDROID_PLATFORM_TOOLS', 'SCRCPY',
                'SAMLOADER', 'DIGITAL_ASSETS')},
        }
        return subprocess.run(payload_installed_argv([*shell, '-c', script, 'test', str(FORKY / 'scripts/desktop/labwc.sh')]),
                              env=environment, text=True, capture_output=True, timeout=10)

    def test_desktop_flow_reaches_completion_without_source_build(self):
        shells = [('/bin/sh',)]
        if shutil.which('busybox'):
            shells.append((shutil.which('busybox'), 'sh'))
        for shell in shells:
            for tools in (True, False):
                with self.subTest(shell=shell, tools=tools):
                    result = self.flow(shell, tools=tools)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stdout.splitlines(),
                                     [step for step in STEPS if tools or step not in TOOLS_STEPS])

    def test_every_downstream_installer_step_propagates_failure(self):
        start = STEPS.index('desktop_install_android_platform_tools')
        for index in range(start, len(STEPS)):
            step = STEPS[index]
            with self.subTest(step=step):
                result = self.flow(('/bin/sh',), failure=step)
                self.assertEqual(result.returncode, 71, result.stderr)
                self.assertEqual(result.stdout.splitlines(), list(STEPS[:index+1]))

    def test_unrelated_install_failures_are_not_swallowed(self):
        result = self.flow(('/bin/sh',), 'desktop_install_xwayland')
        self.assertEqual(result.returncode, 71, result.stderr)
        self.assertEqual(result.stdout.splitlines()[-1], 'desktop_install_xwayland')
        self.assertNotIn('desktop_install_satty', result.stdout)

    def test_retired_native_menu_verifier_is_not_an_installer_gate(self):
        result = self.flow(('/bin/sh',), 'desktop_verify_native_menus')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn('desktop_verify_native_menus', result.stdout)
        self.assertIn('desktop_install_codex_standalone', result.stdout)

    def test_list_mode_and_injection_fail_before_replacing_rendered_config(self):
        fixture = FORKY / 'tests/fixtures/workspaces/render.sh'
        for style in ('classic', 'broken', 'thumbnail" /><action name="Exit', 'thumbnail; id'):
            with self.subTest(style=style), tempfile.TemporaryDirectory() as tmp:
                destination = Path(tmp)
                config = destination / 'etc/skel-desktop/.config/labwc/rc.xml'
                config.parent.mkdir(parents=True)
                config.write_text('existing configuration\n')
                result = subprocess.run(payload_installed_argv(['/bin/sh', str(fixture), str(ROOT), tmp, '4', style]),
                                        text=True, capture_output=True, timeout=10)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('must be thumbnail', result.stderr)
                self.assertEqual(payload_read_text(config), 'existing configuration\n')

    def test_no_classic_theme_or_fields_in_managed_switcher(self):
        directory = TARGET / 'etc/skel-desktop/.config/labwc'
        self.assertNotIn('<fields>', payload_read_text(directory / 'rc.xml.tmpl'))
        self.assertNotIn('style-classic', payload_read_text(directory / 'themerc-override'))
        launcher = payload_read_text(TARGET / 'usr/local/libexec/labwc-window-switcher')
        self.assertIn('local args = {TIMEOUT, "--signal=TERM", "--kill-after=1s", "2s", WTYPE, "-P", "F13", "-p", "F13"}', launcher)
        self.assertIn('C.execv(TIMEOUT, argv)', launcher)
        self.assertIn('/bin/luajit -E', launcher)
        for token in ('fuzzel', 'ShowMenu', '-M alt', 'sleep '):
            self.assertNotIn(token, launcher)


if __name__ == '__main__':
    unittest.main()
