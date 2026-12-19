"""Launcher regressions. No real bootloader, service, GUI or policy is modified."""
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

import ast
from payload_fixture import installed_script, source_exists as payload_source_exists, source_stat as payload_source_stat
from payload_fixture import read_bytes as payload_read_bytes, read_text as payload_read_text
import base64
import contextlib
import io
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

FORKY = Path(__file__).resolve().parents[1]
TARGET = FORKY / 'hooks/target'

def load(relative):
    path = TARGET / relative
    module = types.ModuleType('test_' + path.name.replace('-', '_'))
    module.__file__ = str(path)
    exec(compile(payload_read_bytes(path), str(path), 'exec'), module.__dict__)
    return module

BOOT = load('usr/local/libexec/labwc-apparmor-boot-state')
REMOTE = load('usr/local/bin/labwc-remote-desktop')
PODMAN = load('usr/local/bin/labwc-podman-menu')
FRAGMENT = b'# managed\nGRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX:+$GRUB_CMDLINE_LINUX }apparmor=1 lsm=landlock,lockdown,yama,integrity,apparmor,bpf audit=1"\n'
GRUB_ON = b'menuentry Debian {\n linux /vmlinuz root=UUID=test apparmor=1 quiet\n initrd /initrd\n}\n'
GRUB_OFF = GRUB_ON.replace(b'apparmor=1', b'apparmor=0')

class BootSyntaxTests(unittest.TestCase):
    def test_change_only_one_managed_flag_and_preserve_lsm_order(self):
        off = BOOT.requested_fragment(FRAGMENT, False)
        self.assertEqual(off, FRAGMENT.replace(b'apparmor=1', b'apparmor=0'))
        self.assertEqual(BOOT.requested_fragment(off, True), FRAGMENT)

    def test_refuse_shell_code_duplicate_missing_or_ambiguous_flags(self):
        for content in [FRAGMENT + b'touch /tmp/evil\n',
                        FRAGMENT.replace(b' audit=1', b' apparmor=1'),
                        FRAGMENT.replace(b'apparmor=1 ', b''),
                        FRAGMENT.replace(b',apparmor,', b','),
                        FRAGMENT.replace(b'audit=1', b'$(touch /tmp/evil)'), b'', b'\xff']:
            with self.subTest(content=content), self.assertRaises(BOOT.PolicyError):
                BOOT.requested_fragment(content, False)

    def test_all_kernel_entries_must_agree(self):
        BOOT.validate_grub(GRUB_ON + GRUB_ON.replace(b'linux ', b'linuxefi '), True)
        for content in [GRUB_ON + GRUB_OFF, GRUB_ON.replace(b'apparmor=1', b''),
                        GRUB_ON.replace(b'apparmor=1', b'apparmor=1 apparmor=0'), b'# no kernels\n']:
            with self.subTest(content=content), self.assertRaises(BOOT.PolicyError):
                BOOT.validate_grub(content, True)

    def test_strict_root_and_action_gate(self):
        with mock.patch.object(BOOT.os, 'getuid', return_value=1000):
            with self.assertRaises(BOOT.PolicyError): BOOT.main(['disable'])
        with mock.patch.object(BOOT.os, 'getuid', return_value=0), mock.patch.object(BOOT.os, 'geteuid', return_value=0):
            for args in [[], ['disable', '/tmp/x'], ['disable;reboot'], ['reload']]:
                with self.subTest(args=args), self.assertRaises(BOOT.PolicyError): BOOT.main(args)

@unittest.skipUnless(os.geteuid() == 0, 'real root-owned filesystem fixtures required')
class BootTransactionTests(unittest.TestCase):
    def setUp(self):
        # /tmp and /mnt/data are intentionally not trusted root-only ancestors.
        self.tmp = tempfile.TemporaryDirectory(prefix='labwc-boot-test-', dir='/root')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.fragment = self.root / 'security.cfg'
        self.grub = self.root / 'grub.cfg'
        self.fragment.write_bytes(FRAGMENT); self.grub.write_bytes(GRUB_ON)
        self.state = BOOT.BootState(self.fragment, self.grub, self.root)
        self.command = mock.patch.object(BOOT, 'run_bounded', side_effect=self.run_tool).start()
        self.addCleanup(mock.patch.stopall)
        self.output = contextlib.redirect_stdout(io.StringIO()); self.output.__enter__()
        self.addCleanup(self.output.__exit__, None, None, None)

    def run_tool(self, argv, **kwargs):
        if argv == ['/usr/sbin/grub-mkconfig']:
            return GRUB_OFF if b'apparmor=0' in payload_read_bytes(self.fragment) else GRUB_ON
        self.assertEqual(argv[0], '/usr/bin/grub-script-check')
        self.assertTrue(Path(argv[1]).is_relative_to(self.root))
        return b''

    def old_pair(self):
        self.assertEqual(payload_read_bytes(self.fragment), FRAGMENT)
        self.assertEqual(payload_read_bytes(self.grub), GRUB_ON)

    def test_disable_enable_and_idempotence(self):
        self.state.stage(False)
        self.assertEqual(payload_read_bytes(self.grub), GRUB_OFF)
        self.assertFalse(payload_source_exists(self.state.journal))
        count = self.command.call_count
        self.state.stage(False); self.assertEqual(self.command.call_count, count)
        self.state.stage(True); self.old_pair()

    def test_no_op_does_not_run_grub_tools(self):
        self.state.stage(True); self.command.assert_not_called(); self.old_pair()

    def test_generator_and_checker_failure_restore_both_files(self):
        for failure in ('generate', 'check'):
            def tool(argv, **kwargs):
                if failure == 'generate' or argv[0].endswith('grub-script-check'):
                    raise BOOT.PolicyError('injected tool failure')
                return GRUB_OFF
            with self.subTest(failure=failure):
                self.command.side_effect = tool
                with self.assertRaises(BOOT.PolicyError): self.state.stage(False)
                self.old_pair(); self.assertFalse(payload_source_exists(self.state.journal))

    def test_invalid_generated_kernel_flags_never_publish(self):
        self.command.side_effect = lambda *a, **kw: GRUB_ON
        with self.assertRaises(BOOT.PolicyError): self.state.stage(False)
        self.old_pair()

    def test_publication_failure_rolls_back(self):
        original = BOOT.write_atomic
        once = [False]
        def failing(path, content, mode):
            if path == self.grub and content == GRUB_OFF and not once[0]:
                once[0] = True; raise OSError('injected disk failure')
            return original(path, content, mode)
        with mock.patch.object(BOOT, 'write_atomic', side_effect=failing):
            with self.assertRaises(OSError): self.state.stage(False)
        self.old_pair()

    def test_commit_journal_failure_rolls_back_published_pair(self):
        record = self.state.record
        def failing(transaction):
            if transaction['committed']: raise OSError('injected fsync failure')
            record(transaction)
        with mock.patch.object(self.state, 'record', side_effect=failing):
            with self.assertRaises(OSError): self.state.stage(False)
        self.old_pair()

    def test_external_root_changes_are_not_overwritten(self):
        def changing(argv, **kwargs):
            self.grub.write_bytes(b'changed externally\n')
            return GRUB_OFF
        self.command.side_effect = changing
        with self.assertRaisesRegex(BOOT.PolicyError, 'recovery also failed'):
            self.state.stage(False)
        self.assertEqual(payload_read_bytes(self.grub), b'changed externally\n')
        self.assertTrue(payload_source_exists(self.state.journal))

    def test_interrupted_transaction_is_recovered_on_next_invocation(self):
        transaction = dict(version=1, committed=False, fragment_mode=0o644, grub_mode=0o644,
                           old_fragment=base64.b64encode(FRAGMENT).decode(),
                           new_fragment=base64.b64encode(FRAGMENT.replace(b'apparmor=1', b'apparmor=0')).decode(),
                           old_grub=base64.b64encode(GRUB_ON).decode(), new_grub=base64.b64encode(GRUB_OFF).decode())
        self.state.record(transaction)
        self.fragment.write_bytes(FRAGMENT.replace(b'apparmor=1', b'apparmor=0'))
        self.grub.write_bytes(GRUB_OFF)
        self.state.recover(); self.old_pair(); self.assertFalse(payload_source_exists(self.state.journal))

    def test_hardlinks_symlinks_and_writable_files_are_rejected(self):
        link = self.root / 'link'; os.link(self.fragment, link)
        with self.assertRaises(BOOT.PolicyError): BOOT.read_file(self.fragment, 65536)
        link.unlink(); link.symlink_to(self.fragment)
        with self.assertRaises(OSError): BOOT.read_file(link, 65536)
        self.fragment.chmod(0o666)
        with self.assertRaises(BOOT.PolicyError): BOOT.read_file(self.fragment, 65536)

    def test_symlink_ancestor_and_non_root_parent_are_rejected(self):
        link = self.root / 'directory'; link.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(BOOT.PolicyError): BOOT.read_file(link / 'security.cfg', 65536)
        with self.assertRaises(BOOT.PolicyError): BOOT.trusted_directory(Path('/tmp'))

    def test_corrupt_journal_is_preserved_for_manual_review(self):
        self.state.journal.write_text('{bad')
        with self.assertRaises(BOOT.PolicyError): self.state.recover()
        self.assertTrue(payload_source_exists(self.state.journal)); self.old_pair()

    def test_file_modes_are_preserved(self):
        self.fragment.chmod(0o640); self.grub.chmod(0o600)
        self.state.stage(False)
        self.assertEqual(payload_source_stat(self.fragment).st_mode & 0o777, 0o640)
        self.assertEqual(payload_source_stat(self.grub).st_mode & 0o777, 0o600)

class PodmanQueryTests(unittest.TestCase):
    def test_success_and_nonzero_status(self):
        self.assertEqual(PODMAN.execute([sys.executable, '-c', 'print("ok")']), 'ok\n')
        with self.assertRaisesRegex(RuntimeError, 'exited 3'):
            PODMAN.execute([sys.executable, '-c', 'raise SystemExit(3)'])

    def test_capture_is_bounded(self):
        with self.assertRaisesRegex(RuntimeError, '16 MiB'):
            PODMAN.execute([sys.executable, '-c', 'import os; os.write(1,b"x"*17000000)'])

    def test_timeout_includes_inherited_pipes_after_leader_exit(self):
        code = 'import os,time\nif os.fork() == 0: time.sleep(30)\nelse: os._exit(0)'
        started = time.monotonic()
        with self.assertRaises(subprocess.TimeoutExpired):
            PODMAN.execute([sys.executable, '-c', code], timeout=0.3)
        self.assertLess(time.monotonic() - started, 4)

    def test_success_never_signals_a_reaped_group(self):
        with mock.patch.object(PODMAN.os, 'killpg') as kill:
            PODMAN.execute([sys.executable, '-c', 'pass'])
            kill.assert_not_called()

class RemoteLogTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name); self.log = self.root / 'session.log'
        mock.patch.object(REMOTE, 'freerdp_connection_environment',
                          return_value={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'HOME': str(self.root)}).start()
        mock.patch.object(REMOTE, 'ensure_profile_directory').start()
        mock.patch.object(REMOTE, 'notify').start()
        transport = mock.patch.object(REMOTE.socket, 'socket').start().return_value.__enter__.return_value
        self.forwarded = transport.sendto
        self.forwarded.side_effect = lambda packet, destination: len(packet)
        self.addCleanup(mock.patch.stopall)

    def test_hardlink_rejection_does_not_truncate_original(self):
        original = self.root / 'important'; original.write_text('unchanged key fixture')
        os.link(original, self.log)
        with self.assertRaises(SystemExit): REMOTE.run_freerdp_command([sys.executable, '-c', 'pass'], self.log)
        self.assertEqual(payload_read_text(original), 'unchanged key fixture')

    def test_symlink_rejection_does_not_truncate_original(self):
        original = self.root / 'important'; original.write_text('unchanged')
        self.log.symlink_to(original)
        with self.assertRaises(OSError): REMOTE.run_freerdp_command([sys.executable, '-c', 'pass'], self.log)
        self.assertEqual(payload_read_text(original), 'unchanged')

    def test_fifo_rejection_does_not_block(self):
        os.mkfifo(self.log)
        with self.assertRaises(OSError): REMOTE.run_freerdp_command([sys.executable, '-c', 'pass'], self.log)

    def test_log_growth_is_bounded_and_status_preserved(self):
        code = 'import os; os.write(1,b"x"*2200000); print("FINAL"); raise SystemExit(7)'
        self.assertEqual(REMOTE.run_freerdp_command([sys.executable, '-c', code], self.log), 7)
        self.assertLessEqual(payload_source_stat(self.log).st_size, REMOTE.MAX_CONNECTION_LOG_BYTES)
        self.assertTrue(payload_read_bytes(self.log).endswith(b'FINAL\n'))
        self.assertEqual(payload_source_stat(self.log).st_mode & 0o777, 0o600)
        self.assertTrue(self.forwarded.called)
        self.assertTrue(all(len(call.args[0]) <= REMOTE.MAX_SYSLOG_MESSAGE_BYTES
                            for call in self.forwarded.call_args_list))

    def test_forwarded_diagnostics_escape_controls_and_preserve_percent_literals(self):
        REMOTE.forward_connection_output(b'100% complete\n\x00\x1b' + b'x' * 8000)
        messages = [call.args[0] for call in self.forwarded.call_args_list]
        self.assertIn(b'100% complete\\x0a\\x00\\x1b', messages[0])
        self.assertGreater(len(messages), 1)
        self.assertTrue(all(len(message) <= REMOTE.MAX_SYSLOG_MESSAGE_BYTES for message in messages))
        self.assertTrue(all(call.args[1] == REMOTE.APPLICATION_LOG_SOCKET
                            for call in self.forwarded.call_args_list))

    def test_collector_failure_keeps_the_client_status_and_private_preview(self):
        self.forwarded.side_effect = BlockingIOError('fixture collector is full')
        result = REMOTE.run_freerdp_command(
            [sys.executable, '-I', '-c', 'print("FINAL"); raise SystemExit(7)'], self.log)
        self.assertEqual(result, 7)
        self.assertEqual(self.log.read_bytes(), b'FINAL\n')

    def test_saved_connection_runs_the_client_through_the_app_veth_launcher(self):
        command = ['/usr/bin/sdl-freerdp', '/v:192.168.10.25:3389', '/u:fixture', '/from-stdin:force']
        with mock.patch.object(REMOTE, 'resolve_freerdp_executable', return_value=command[0]), \
                mock.patch.object(REMOTE, 'decode_profile', return_value={}), \
                mock.patch.object(REMOTE, 'build_freerdp_command', return_value=command), \
                mock.patch.object(REMOTE, 'connection_log_path', return_value=self.log), \
                mock.patch.object(REMOTE, 'run_freerdp_command', return_value=0) as run:
            REMOTE.run_encoded_connection('fixture')
        run.assert_called_once_with(['/usr/local/bin/labwc-app', 'launch', 'freerdp', *command[1:]], self.log)

class RemoteCollectorOutageTests(unittest.TestCase):
    def test_fixture_delivery_and_outages_never_block_the_output_drain(self):
        helper = installed_script(TARGET / 'usr/local/bin/labwc-remote-desktop')
        driver = '''import runpy,sys
scope = runpy.run_path(sys.argv[1], run_name='isolated_remote_fixture')
run = scope['run_freerdp_command']
run.__globals__.update(
    APPLICATION_LOG_SOCKET=sys.argv[2],
    freerdp_connection_environment=lambda: {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'},
    ensure_profile_directory=lambda path: None,
)
command = [sys.executable, '-I', '-c',
           'import os; os.write(1,b"x"*200000); print("FINAL"); raise SystemExit(7)']
raise SystemExit(run(command, scope['pathlib'].Path(sys.argv[3])))
'''
        for state in ('available', 'absent', 'full'):
            with self.subTest(state=state), tempfile.TemporaryDirectory(prefix='rdp-log-outage-') as tmp:
                root = Path(tmp)
                destination, preview = root / 'collector.sock', root / 'preview.log'
                with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as collector:
                    if state != 'absent':
                        collector.bind(str(destination))
                        collector.settimeout(0.2)
                    if state == 'full':
                        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as filler:
                            filler.setblocking(False)
                            for _ in range(256):
                                try:
                                    filler.sendto(b'fixture filler', str(destination))
                                except BlockingIOError:
                                    break
                            else:
                                self.fail('fixture queue did not fill within the bound')
                    result = subprocess.run(
                        [sys.executable, '-I', '-B', '-c', driver,
                         str(helper), str(destination), str(preview)],
                        cwd=root, env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'},
                        stdin=subprocess.DEVNULL, capture_output=True, timeout=5,
                    )
                    self.assertEqual(result.returncode, 7, result.stderr)
                    self.assertTrue(preview.read_bytes().endswith(b'FINAL\n'))
                    if state == 'available':
                        packet = collector.recv(8192)
                        self.assertTrue(packet.startswith(b'<14>labwc-freerdp['), packet)
                        self.assertIn(b'stream=freerdp message=', packet)
                        self.assertLessEqual(len(packet), REMOTE.MAX_SYSLOG_MESSAGE_BYTES)


class IntegrationContractTests(unittest.TestCase):
    def test_synchronous_menu_children_have_reciprocal_exit_mediation(self):
        root = TARGET / 'etc/apparmor.d'
        policies = {}
        for file in ('desktop-wrappers', 'labwc-session', 'desktop-utilities', 'labwc-network-sharing'):
            source = payload_read_text(root / file)
            for match in re.finditer(r'(?m)^profile (\S+) [^\n]*\{\n', source):
                end = source.find('\nprofile ', match.end())
                policies[match[1]] = source[match.end():end if end != -1 else len(source)]

        def chld_peers(label, direction):
            result = set()
            for match in re.finditer(
                    rf'(?m)^\s*signal \({direction}\) set=\(chld\) peer=(\{{[^}}]+\}}|[^,]+),',
                    policies[label]):
                result.update(match[1].strip('{}').split(','))
            return result

        tree = ast.parse(payload_read_text(TARGET / 'usr/local/bin/labwc-computer-management'))
        menus = next(ast.literal_eval(node.value) for node in tree.body
                     if isinstance(node, ast.Assign)
                     and any(isinstance(target, ast.Name) and target.id == 'MENUS'
                             for target in node.targets))
        children = {Path(action[0]).name for group in menus.values() for action in group.values()}
        children -= {'systemctl', 'labwc-hardware-tuning', 'labwc-desktop-appearance',
                     'labwc-wayland-app'}
        # The hardware-tuning edge is conditional and separately staged.
        # Display and terminal wrappers exec to their final confined domains.
        children.update({'labwc-generic-app', 'session-controls', 'labwc-terminal',
                         'labwc-fuzzel'})
        edges = [('labwc-computer-management', child) for child in children]
        edges += [('labwc-adb-menu', 'labwc-fuzzel'),
                  ('labwc-adb-menu', 'labwc-adb-action'),
                  ('labwc-fuzzel', 'desktop-launcher'),
                  ('labwc-remote-desktop', 'labwc-fuzzel'),
                  ('labwc-remote-desktop', 'labwc-terminal'),
                  ('labwc-remote-desktop', 'labwc-generic-app')]
        for parent, child in edges:
            with self.subTest(parent=parent, child=child):
                self.assertIn(child, chld_peers(parent, 'receive'))
                # Podman's existing unrestricted signal rule covers CHLD.
                if child == 'labwc-podman-menu':
                    self.assertIn('signal (send, receive),', policies[child])
                else:
                    self.assertIn(parent, chld_peers(child, 'send'))
        self.assertIn('__INSTALLER_PATH_DIR_USR__/bin/wdisplays rpx -> session-controls,',
                      policies['labwc-display-configuration'])
        self.assertNotIn('__INSTALLER_PATH_DIR_USR__/bin/wdisplays pux,', policies['labwc-display-configuration'])

    def test_new_workers_and_units_are_staged(self):
        components = payload_read_text(FORKY / 'scripts/desktop/components.sh')
        security = payload_read_text(FORKY / 'scripts/late/security.sh')
        for name in ('labwc-apparmor-policy-worker', 'labwc-apparmor-boot-state'):
            self.assertIn(f'usr/local/libexec/{name} /usr/local/libexec/{name} 0755', components)
        for name in ('labwc-apparmor-policy@.service', 'labwc-apparmor-boot-recover.service'):
            self.assertIn(f'"/etc/systemd/system/{name}" 0644', security)

    def test_live_profile_menu_selects_one_application_and_protects_session(self):
        menu = payload_read_text(TARGET / 'usr/local/bin/labwc-maintenance-menu')
        self.assertNotIn("'Disable All'", menu)
        self.assertIn("'Unload AppArmor Profile'", menu)
        self.assertIn("'Load AppArmor Profile'", menu)
        self.assertIn('--list-apparmor-profile-candidates', menu)
        self.assertNotIn('AppArmor After Reboot', menu)
        self.assertIn('confirmed-apparmor-profile-state-change', menu)
        self.assertNotIn('Disable) mode=disable', menu)
        for forbidden in ('aa-disable', 'aa-teardown', 'systemctl stop', 'reboot('):
            self.assertNotIn(forbidden, payload_read_text(TARGET / 'usr/local/libexec/labwc-apparmor-boot-state'))

    def test_critical_profile_sources_cannot_be_disabled_by_legacy_config(self):
        config = payload_read_text(TARGET / 'usr/local/lib/perl5/site_perl/apparmor-modes/AppArmor/ManagedModes/Config.pm')
        for name in ('desktop-wrappers', 'system-wrappers', 'labwc-session', 'document-applications', 'desktop-utilities', 'usr.sbin.aa-status'):
            self.assertIn(name, config)
        self.assertIn("$mode eq 'disable' && $launch_sources{$profile_name}", config)

    def test_boot_disabled_kernel_skips_mode_reconciliation_at_boot(self):
        unit = payload_read_text(TARGET / 'etc/systemd/system/apparmor-modes.service')
        self.assertIn('ConditionSecurity=apparmor', unit)
        self.assertIn('Wants=labwc-apparmor-boot-recover.service', unit)

    def test_system_workers_do_not_share_desktop_lifetime(self):
        unit = payload_read_text(TARGET / 'etc/systemd/system/labwc-apparmor-policy@.service')
        for value in ('Type=oneshot', 'KillMode=control-group', 'ProtectHome=yes', 'ProtectSystem=strict', 'PrivatePIDs=no', 'PrivateUsers=no'):
            self.assertIn(value, unit)
        self.assertIn('StateDirectory=labwc-apparmor-policy apparmor/backup', unit)
        self.assertNotIn('PartOf=labwc-session', unit)
        self.assertNotIn('/home', '\n'.join(x for x in unit.splitlines() if x.startswith('ReadWritePaths=')))

    def test_all_digital_catalog_actions_have_dispatch_branches(self):
        base = TARGET / 'usr/local/lib/perl5/site_perl/digital-assets/DigitalAssets'
        catalog = set(re.findall(r"action\s*=>\s*'([^']+)'", payload_read_text(base / 'Catalog.pm')))
        branches = set(re.findall(r"\$action eq '([^']+)'", payload_read_text(base / 'Actions.pm')))
        self.assertGreater(len(catalog), 40)
        self.assertEqual(catalog, branches)

    def test_phone_menu_action_tokens_have_runtime_branches(self):
        menu = ast.parse(payload_read_text(TARGET / 'usr/local/bin/labwc-adb-menu'))
        tokens = set()
        for node in ast.walk(menu):
            if not isinstance(node, ast.Constant) or not isinstance(node.value, str):
                continue
            if re.fullmatch(r'[a-z][a-z0-9-]+', node.value):
                tokens.add(node.value)
        runtime = payload_read_text(TARGET / 'usr/local/lib/perl5/site_perl/labwc-adb/AndroidADB/Runtime.pm')
        runtime_tokens = set(re.findall(r"\$action eq '([a-z][a-z0-9-]+)'", runtime))
        tokens &= runtime_tokens
        self.assertGreater(len(tokens), 40)
        self.assertTrue(tokens <= runtime_tokens)

    def test_scrcpy_screen_mirroring_uses_collected_wayland_transient(self):
        runtime = payload_read_text(TARGET / 'usr/local/lib/perl5/site_perl/labwc-adb/AndroidADB/Runtime.pm')
        generic = payload_read_text(
            TARGET / 'usr/local/lib/python3/dist-packages/labwc_managed_app/generic.py')
        self.assertIn("$self->config->require_tool('wayland_app')", runtime)
        self.assertIn("'SDL_VIDEODRIVER=wayland'", runtime)
        self.assertIn("'--hwdec=auto'", runtime)
        self.assertNotIn("SDL_VIDEO_DRIVER", runtime)
        self.assertIn('"/usr/bin/systemd-run", "--user", "--quiet", "--collect"', generic)
        self.assertIn('"--slice=app.slice"', generic)
        self.assertIn('"--property=PartOf=labwc-session.target"', generic)

    def test_codex_prompt_cannot_become_an_option(self):
        runtime = (FORKY / 'scripts/native/labwc-ai-copilots-action.nim').read_text()
        self.assertIn('command.add(@["--",safeText(args[0],16384)])', runtime)
        self.assertIn('execExplicit(argv,ctx.environment & extra)', runtime)
        self.assertIn('environment=ctx.environment', runtime)

    def test_storage_inventory_failure_is_not_treated_as_unmounted(self):
        source = payload_read_text(TARGET / 'usr/local/bin/labwc-external-drives')
        self.assertIn('disk_snapshot=$(collect_snapshot "$disk_device") || return 1', source)
        self.assertIn('remaining_records=$(mounted_records_for_disk "$poweroff_device") || return 1', source)

if __name__ == '__main__':
    unittest.main()
