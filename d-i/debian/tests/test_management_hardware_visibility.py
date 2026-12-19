"""Hardware menu discoverability, bounded broker waits and unchanged gates."""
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

import importlib.machinery
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest import mock
from fuzzel_fixture import mock_menu_logging

TARGET = Path(__file__).resolve().parents[1]/'hooks/target'


def load(name, path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    loader.exec_module(module)
    return module


with mock_menu_logging():
    management = load('management_hardware_visibility', TARGET/'usr/local/bin/desktop/labwc-computer-management')
class HardwareVisibilityTests(unittest.TestCase):
    def test_native_catalog_and_navigation_use_authored_routes(self):
        import shutil
        import os
        import pwd
        import tempfile
        from fixture_render import rendered_path_text
        if shutil.which('nim') != '/usr/bin/nim' or not shutil.which('gcc'):
            self.skipTest('native compiler required in the isolated guest')
        seed = TARGET.parents[1]
        spec = importlib.util.spec_from_file_location('management_native_fixture', seed / 'scripts/native/build-waybar-run.py')
        compiler = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(compiler)
        reference = rendered_path_text((TARGET / 'usr/local/bin/desktop/labwc-computer-management').read_text())
        # Exact production catalog generation and installer smoke. No target
        # program is executed; the only interactive commands are inert fixtures.
        values = compiler.literal_desktop_assignments(reference.encode(), {'MENUS', 'PICKER'})
        with tempfile.TemporaryDirectory(prefix='management-native-') as name:
            work = Path(name)
            (work / 'reference.py').write_text(reference)
            source = (seed / 'scripts/native/labwc-computer-management.nim').read_text()
            source = source.replace('__INSTALLER_LOG_APPS_SOCKET__', str(work / 'absent.sock'))
            (work / 'source.nim').write_text(rendered_path_text(source))
            shared = seed / 'scripts/native/desktop-picker-runtime.nim'
            (work / 'desktop_picker_runtime.nim').write_text(rendered_path_text(shared.read_text()))
            contract = compiler.emit_management_contract(reference.encode())
            (work / 'management_menu_contract.nim').write_text(contract)
            release = compiler.build(work, 'management-menu')
            compiler.executable_admission_smoke(release, work, 'management-menu')
            compiler.management_smoke(release, work)
            catalog = subprocess.run([str(release),'--catalog'],env=compiler.environment(work),
                cwd=work,capture_output=True,timeout=5,check=True)
            self.assertEqual(json.loads(catalog.stdout),json.loads(json.dumps(values['MENUS'])))
            picker, action, state, log = (work / key for key in ('picker','action','state','actions'))
            picker.write_text('#!/usr/bin/python3 -I\nimport json,sys\nfrom pathlib import Path\n'
                              'rows=sys.stdin.read().splitlines()\n'
                              f'p=Path({str(state)!r}); steps=json.loads(p.read_text()); answer=steps.pop(0); p.write_text(json.dumps(steps))\n'
                              'if answer == "CLOSE": sys.exit(3)\n'
                              'print(answer)\n')
            action.write_text('#!/usr/bin/python3 -I\nimport json,os,sys\nfrom pathlib import Path\n'
                              f'Path({str(log)!r}).write_text(json.dumps([sys.argv[1:],os.getenv("LABWC_MENU_ACTION_WAIT")]))\n')
            picker.chmod(0o755)
            action.chmod(0o755)
            # Replace every generated fixed route with an inert executable,
            # preserving labels and argument tails. No real action can escape.
            import re
            contract = contract.replace(compiler.desktop_literal(values['PICKER']),compiler.desktop_literal(str(picker)),1)
            contract = re.sub(r'\(@\["/[^"]+"', lambda _: '(@[' + compiler.desktop_literal(str(action)), contract)
            (work / 'management_menu_contract.nim').write_text(contract)
            release = compiler.build(work, 'management-menu')
            identity = {}
            if os.getuid() == 0:
                account = pwd.getpwnam('nobody')
                identity = dict(user=account.pw_uid,group=account.pw_gid,extra_groups=[])
                os.chown(work,account.pw_uid,account.pw_gid)
            env = {'PATH':'/usr/bin:/bin','LC_ALL':'C.UTF-8'}
            def run(steps):
                state.write_text(json.dumps(steps))
                if identity: os.chown(state,identity['user'],identity['group'])
                return subprocess.run([str(release)],env=env,cwd=work,capture_output=True,timeout=10,**identity)
            # Free-form text is never an action, close propagates, and a
            # fixed selection preserves the exact argument tail and wait flag.
            result = run(['System & Recovery','Maintenance & Health','Back','Exit'])
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual(json.loads(log.read_text()),[['system'],'1'])
            log.unlink()
            self.assertEqual(run(['literal; id']).returncode,0)
            self.assertFalse(log.exists())
            self.assertEqual(run(['System & Recovery','CLOSE']).returncode,3)
            self.assertFalse(log.exists())

    def test_top_level_and_nested_entries_are_always_visible(self):
        with mock.patch.object(management, 'choose', side_effect=['Hardware Tuning', 'Exit']) as choose, mock.patch.object(management, 'open_hardware_tuning') as tuning:
            self.assertEqual(management.run_menu(), 0)
        self.assertIn('Hardware Tuning', choose.call_args_list[0].args[0])
        tuning.assert_called_once_with()
        with mock.patch.object(management, 'choose', side_effect=['Devices & Desktop', 'Hardware Tuning', 'Back', 'Exit']) as choose, mock.patch.object(management, 'open_hardware_tuning') as tuning:
            self.assertEqual(management.run_menu(), 0)
        self.assertIn('Hardware Tuning', choose.call_args_list[1].args[0])
        tuning.assert_called_once_with()

    def test_uninstalled_gated_client_explains_without_enabling_hardware(self):
        with mock.patch.object(management.Path, 'is_file', return_value=False), mock.patch.object(management, 'choose', return_value='Back') as choose, mock.patch.object(management, 'run_action') as action:
            self.assertEqual(management.open_hardware_tuning(), 0)
        action.assert_not_called()
        self.assertEqual(choose.call_args.args[0], ['Back'])
        self.assertIn('host enable flags / hardware / addon gates', choose.call_args.args[1])

    def test_installed_client_uses_only_existing_allowlisted_dispatch(self):
        with mock.patch.object(management.Path, 'is_file', return_value=True), mock.patch.object(management.os, 'access', return_value=True), mock.patch.object(management, 'run_action', return_value=0) as action, mock.patch.object(management, 'choose') as choose:
            self.assertEqual(management.open_hardware_tuning(), 0)
        action.assert_called_once_with(('labwc-hardware-tuning', 'menu'))
        choose.assert_not_called()

    def test_failed_client_is_visible_and_recoverable(self):
        with mock.patch.object(management.Path, 'is_file', return_value=True), mock.patch.object(management.os, 'access', return_value=True), mock.patch.object(management, 'run_action', return_value=1), mock.patch.object(management, 'choose', return_value='Back') as choose:
            self.assertEqual(management.open_hardware_tuning(), 1)
        self.assertIn('hardware-tuning.service', choose.call_args.args[1])

    def test_picker_rejects_freeform_command_output(self):
        reply = subprocess.CompletedProcess([], 0, 'Hardware Tuning; id\n')
        with mock.patch.object(management.subprocess, 'run', return_value=reply):
            self.assertIsNone(management.choose(['Hardware Tuning', 'Exit'], 'Computer Management'))

if __name__ == '__main__':
    unittest.main()
