"""Offline regression checks for optional diagnostic and archive confinement."""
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

import contextlib
import io
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from fixture_render import render_apparmor_modes

FORKY = Path(__file__).resolve().parents[1]
TARGET = FORKY / 'hooks/target'
sys.path.insert(0, str(TARGET / 'usr/local/lib/python3/dist-packages'))

from gitbuild import worker as build_worker


class BuildLogTests(unittest.TestCase):
    def test_worker_bounds_terminal_and_private_log_together(self):
        child = mock.MagicMock()
        child.__enter__.return_value = child
        child.stdout.read1.side_effect = [b'first\n', b'second\n', b'third\n', b'']
        child.wait.return_value = 0
        log = io.BytesIO()
        terminal = io.StringIO()
        with mock.patch.object(build_worker, 'MAX_LOG_BYTES', 13), \
             mock.patch.object(build_worker.subprocess, 'Popen', return_value=child), \
             contextlib.redirect_stdout(terminal):
            build_worker.execute(['/usr/bin/true'], Path('/'), log, cwd=Path('/'), env={})
        self.assertIn('first\nsecond\n', terminal.getvalue())
        self.assertNotIn('third', terminal.getvalue())
        self.assertIn('truncated', terminal.getvalue())
        self.assertIn(b'log truncated', log.getvalue())


class BootCollectorPolicyTests(unittest.TestCase):
    def test_boot_service_uses_staged_master_mode_profile(self):
        policy = (TARGET / 'etc/apparmor.d/debugsys').read_text()
        unit = (TARGET / 'etc/systemd/system/debugsys-boot-report.service.tmpl').read_text()
        security = (FORKY / 'scripts/late/security.sh').read_text()
        modes = (TARGET / 'etc/apparmor/modes.conf.tmpl').read_text()
        self.assertIn('profile debugsys-boot-report ', policy)
        self.assertIn('AppArmorProfile=debugsys-boot-report', unit)
        self.assertIn('After=local-fs.target systemd-journald.service apparmor.service', unit)
        self.assertIn('\ndebugsys\n', security)
        self.assertIn('__DESKTOP_APPARMOR_STATE__ required debugsys -', modes)
        self.assertIn('#include <abstractions/nameservice-strict>', policy)
        self.assertNotIn('#include <abstractions/nameservice>', policy)
        self.assertIn('deny /proc/[0-9]*/{environ,mem,fd/**} r,', policy)
        self.assertIn('NetworkManager/system-connections/**', policy)
        self.assertNotIn('/etc/initramfs-tools/** rw', policy)
        self.assertNotIn('network inet', policy)


class MasterModeInventoryTests(unittest.TestCase):
    def test_every_repository_profile_source_has_one_master_mode_row(self):
        template = (TARGET / 'etc/apparmor/modes.conf.tmpl').read_text()
        rows = [line.split() for line in template.splitlines()
                if line.strip() and not line.lstrip().startswith('#')]
        self.assertTrue(rows)
        fixed_rows = {
            'hardware-tuning': ['enforce', 'optional', 'hardware-tuning', '-'],
            'incus-host': ['enforce', 'optional', 'incus-host', '-'],
            'incus-desktop-ui': ['enforce', 'optional', 'incus-desktop-ui', '-'],
            'app-veth': ['enforce', 'required', 'app-veth', '-'],
            'web-apps': ['enforce', 'if-executable', 'web-apps', '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-webapp-runtime'],
        }
        self.assertTrue(all(len(row) == 4 and
                            (row == fixed_rows[row[2]]
                             if row[2] in fixed_rows
                             else row[0] == '__DESKTOP_APPARMOR_STATE__')
                            for row in rows))
        names = [row[2] for row in rows]
        self.assertEqual(len(names), len(set(names)))
        sources = {path.name.removesuffix('.tmpl')
                   for path in (TARGET / 'etc/apparmor.d').iterdir() if path.is_file()}
        sources.add('firstboot')
        self.assertFalse(sources - set(names), sorted(sources - set(names)))
        self.assertIn('mullvad', names)  # Package-installed profile, if selected.
        children = (TARGET / 'usr/local/lib/perl5/site_perl/apparmor-modes/AppArmor/ManagedModes/LocalChildren.pm').read_text()
        for name in ('microsoft-edge-stable', 'mullvad-browser', 'vivaldi-bin'):
            self.assertIn(name, names)
            self.assertIn("'" + name + "'", children)
        for name in ('firstboot', 'hardware-tuning', 'gitbuild-worker'):
            self.assertIn(name, names)
        self.assertIn('apparmor-modes-run --no-reload',
                      (FORKY / 'scripts/late/devops/gitbuild.sh').read_text())
        self.assertIn('apparmor-modes-run --no-reload',
                      (FORKY / 'scripts/common/hardware-tuning.sh').read_text())
        self.assertIn('apparmor-modes-run --no-reload',
                      (FORKY / 'scripts/late/core.sh').read_text())

    def test_installer_renders_both_states_for_every_declared_profile(self):
        template = TARGET / 'etc/apparmor/modes.conf.tmpl'
        for state in ('complain', 'enforce'):
            with self.subTest(state=state), tempfile.TemporaryDirectory() as directory:
                config = Path(directory) / 'modes.conf'
                shutil.copyfile(template, config)
                result = render_apparmor_modes(config, state)
                self.assertEqual(result.returncode, 0, result.stderr)
                rows = [line.split() for line in config.read_text().splitlines()
                        if line.strip() and not line.lstrip().startswith('#')]
                self.assertTrue(rows)
                fixed = {'hardware-tuning', 'incus-host', 'incus-desktop-ui', 'app-veth', 'web-apps'}
                self.assertEqual({row[0] for row in rows if row[2] not in fixed}, {state})
                self.assertEqual({row[0] for row in rows if row[2] in fixed}, {'enforce'})
                self.assertEqual([row for row in rows if row[2] == 'hardware-tuning'],
                                 [['enforce', 'optional', 'hardware-tuning', '-']])

    def test_installer_rejects_a_complain_hardware_policy(self):
        template = TARGET / 'etc/apparmor/modes.conf.tmpl'
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / 'modes.conf'
            unsafe = template.read_text().replace('enforce optional hardware-tuning -',
                                                  '__DESKTOP_APPARMOR_STATE__ optional hardware-tuning -')
            config.write_text(unsafe)
            result = render_apparmor_modes(config, 'complain')
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(config.read_text(), unsafe)


if __name__ == '__main__':
    unittest.main()
