"""Isolated native menu admission; never opens a desktop or changes a device."""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from isolation import require_test_isolation
require_test_isolation()

import importlib.util
import json
import re
import shutil
import subprocess
import tempfile
import unittest

from fixture_render import rendered_path_text

SEED = Path(__file__).resolve().parents[1]
NATIVE = SEED / 'scripts/native'
TARGET = SEED / 'hooks/target'


@unittest.skipUnless(shutil.which('nim') == '/usr/bin/nim' and shutil.which('gcc'),
                     'packaged native compiler required in the isolated guest')
class NativeMenuAcceptance(unittest.TestCase):
    def check_menu(self, source, kind):
        spec = importlib.util.spec_from_file_location('native_menu_compiler', NATIVE / 'build-waybar-run.py')
        compiler = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(compiler)
        with tempfile.TemporaryDirectory(prefix='native-menu-') as name:
            work = Path(name)
            content = rendered_path_text((NATIVE / (source + '.nim')).read_text(encoding='utf-8'))
            if kind == 'adb-menu':
                content = content.replace('__INSTALLER_LOG_APPS_SOCKET__', str(work / 'unused.sock'))
            self.assertNotRegex(content, r'__(?:INSTALLER|THEME)_[A-Z0-9_]+__')
            (work / 'source.nim').write_text(content, encoding='utf-8')
            shared = rendered_path_text((NATIVE / 'desktop-picker-runtime.nim').read_text(encoding='utf-8'))
            self.assertNotRegex(shared, r'__(?:INSTALLER|THEME)_[A-Z0-9_]+__')
            (work / 'desktop_picker_runtime.nim').write_text(shared, encoding='utf-8')
            if kind == 'firewall-menu':
                (work / 'native_firewall_policy.nim').write_text(rendered_path_text((NATIVE / 'networking/firewall_policy.nim').read_text(encoding='utf-8')), encoding='utf-8')
            references = {
                'ai-menu': ('usr/local/bin/desktop/labwc-ai-copilots',
                            'ai_menu_contract.nim', compiler.emit_ai_menu_contract),
                'bluetooth-menu': ('usr/local/bin/desktop/labwc-bluetooth.tmpl',
                                   'bluetooth_contract.nim', compiler.emit_bluetooth_contract),
                'network-scan-menu': ('usr/local/libexec/desktop/labwc-network-scan-menu',
                                      'network_scan_contract.nim', compiler.emit_network_scan_contract),
            }
            if kind in references:
                path, destination, generate = references[kind]
                reference = rendered_path_text((TARGET / path).read_text(encoding='utf-8'))
                if kind == 'bluetooth-menu':
                    # The policy compiler accepts only nonempty, safe theme literals.
                    # Use inert synthetic theme data rather than importing a theme.
                    reference = re.sub(r'__THEME_[A-Z0-9_]+__', 'fixture-icon', reference)
                self.assertNotRegex(reference, r'__(?:INSTALLER|THEME)_[A-Z0-9_]+__')
                (work / 'reference.py').write_text(reference, encoding='utf-8')
                (work / destination).write_text(generate(reference), encoding='utf-8')
            release = compiler.build(work, kind)
            arch = {'x86_64': 'amd64', 'aarch64': 'arm64'}[compiler.platform.machine()]
            compiler.verify_elf(release, arch, kind)
            compiler.executable_admission_smoke(release, work, kind)
            compiler.appearance_smoke(release, work, kind)
            if kind == 'ai-menu':
                expected = compiler.literal_desktop_assignments(reference, {'MENUS'})['MENUS']
                result = subprocess.run([str(release), '--installer-catalog'],
                                        cwd=work, env=compiler.environment(work),
                                        capture_output=True, check=True, timeout=5)
                self.assertEqual(result.stdout, (json.dumps(expected, ensure_ascii=False) + '\n').encode('utf-8'))
                self.assertFalse(result.stderr)

    def test_native_adb_menu_admission(self):
        self.check_menu('labwc-adb-menu', 'adb-menu')

    def test_native_ai_menu_admission(self):
        self.check_menu('labwc-ai-copilots', 'ai-menu')

    def test_native_bluetooth_menu_admission(self):
        self.check_menu('labwc-bluetooth', 'bluetooth-menu')

    def test_native_digital_assets_menu_admission(self):
        self.check_menu('labwc-digital-assets', 'digital-assets-menu')

    def test_native_firewall_menu_admission(self):
        self.check_menu('labwc-firewall-menu', 'firewall-menu')

    def test_native_firewall_root_admission(self):
        spec = importlib.util.spec_from_file_location('native_firewall_compiler', NATIVE / 'build-waybar-run.py')
        compiler = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(compiler)
        inputs = {'source.nim': 'labwc-firewall-action-root.nim',
                  'native_firewall_policy.nim': 'networking/firewall_policy.nim',
                  'native_serialization.nim': 'core/serialization.nim',
                  'child_runner.nim': 'hardware/child_runner.nim',
                  'native_child_process.nim': 'core/child_process.nim',
                  'native_deadlines.nim': 'core/deadlines.nim'}
        with tempfile.TemporaryDirectory(prefix='native-firewall-') as name:
            work = Path(name)
            for leaf, path in inputs.items():
                (work / leaf).write_text(rendered_path_text((NATIVE / path).read_text(encoding='utf-8')), encoding='utf-8')
            release = compiler.build(work, 'firewall-root')
            arch = {'x86_64': 'amd64', 'aarch64': 'arm64'}[compiler.platform.machine()]
            compiler.verify_elf(release, arch, 'firewall-root')
            compiler.executable_admission_smoke(release, work, 'firewall-root')
            compiler.appearance_smoke(release, work, 'firewall-root')
            result = subprocess.run([str(release), '--installer-self-test'],
                                    cwd=work, env=compiler.environment(work),
                                    capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, b'')
            self.assertEqual(result.stderr, b'')

    def test_native_network_sharing_admission(self):
        spec = importlib.util.spec_from_file_location('native_sharing_compiler', NATIVE / 'build-waybar-run.py')
        compiler = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(compiler)
        for kind, extra in (
            ('network-sharing-identity', {'child_runner.nim': 'hardware/child_runner.nim'}),
            ('network-sharing-report', {'native_trusted_paths.nim': 'security/trusted_paths.nim'}),
            ('network-sharing-control', {'native_trusted_paths.nim': 'security/trusted_paths.nim',
                                         'native_process.nim': 'core/process.nim'}),
        ):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory(prefix='native-sharing-') as name:
                work = Path(name)
                inputs = {'source.nim': kind + '.nim',
                          'native_serialization.nim': 'core/serialization.nim', **extra}
                for leaf, path in inputs.items():
                    (work / leaf).write_text(rendered_path_text((NATIVE / path).read_text(encoding='utf-8')), encoding='utf-8')
                release = compiler.build(work, kind)
                arch = {'x86_64': 'amd64', 'aarch64': 'arm64'}[compiler.platform.machine()]
                compiler.verify_elf(release, arch, kind)
                compiler.executable_admission_smoke(release, work, kind)
                compiler.appearance_smoke(release, work, kind)

    def test_native_network_scan_menu_admission(self):
        self.check_menu('labwc-network-scan-menu', 'network-scan-menu')

    def test_native_podman_menu_admission(self):
        self.check_menu('labwc-podman-menu', 'podman-menu')

    def test_native_remote_desktop_menu_admission(self):
        self.check_menu('labwc-remote-desktop', 'remote-desktop-menu')

    def test_native_waybar_popup_menu_admission(self):
        self.check_menu('labwc-waybar-menu', 'waybar-popup')
        # The production ELF's pure acceptance exercises its actual XML and
        # action parser, not the historical GTK/Python reference.
        publication = (SEED / 'scripts/desktop/components/target-assets.sh').read_text()
        self.assertNotIn('labwc-waybar-menu-prepare', publication)
        self.assertIn('installer_compile_native_helper waybar-popup', publication)
        self.assertFalse((TARGET / 'usr/local/libexec/desktop/labwc-waybar-menu').exists())
        policy = (TARGET / 'etc/apparmor.d/desktop/labwc-session').read_text()
        profile = policy.split('profile labwc-waybar-menu ', 1)[1].split('\n}', 1)[0]
        self.assertIn('/labwc-waybar-menu mrix,', profile)
        self.assertNotIn('labwc-waybar-menu-prepare', profile)
        self.assertNotIn('wrapper-python', profile)

