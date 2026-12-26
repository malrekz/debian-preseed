"""Fail-closed primary identity and managed route contracts, disposable image only."""
from pathlib import Path as _IsolationPath
import sys as _isolation_sys
_isolation_sys.path.insert(0, str(_IsolationPath(__file__).resolve().parents[3] / 'tools'))
from isolation import require_test_isolation as _require_test_isolation
_require_test_isolation()

import ast
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import secrets
import select
import signal
import time
import shutil
import subprocess
import tempfile
import stat
import unittest
from types import SimpleNamespace

SEED = Path(__file__).resolve().parents[1]
HOOKS = SEED / 'hooks/target'
PACKAGE = HOOKS / 'usr/local/lib/python3/dist-packages/labwc_managed_app'


class PrimaryGPGProofTests(unittest.TestCase):
    def setUp(self):
        tree = ast.parse((HOOKS / 'usr/local/libexec/labwc-primary-gpg').read_text())
        functions = [node for node in tree.body if isinstance(node, ast.FunctionDef)]
        self.scope = dict(os=os, Path=Path, stat=stat, json=json, base64=base64,
                          hashlib=hashlib, secrets=secrets, MAX_BYTES=16384)
        exec(compile(ast.Module(body=functions, type_ignores=[]), '<proof predicates>', 'exec'), self.scope)
        self.plaintext = b'x' * 32
        self.fingerprint = 'A' * 40
        self.policy = dict(schema=1, username='fixture', home='/fixture', fingerprint=self.fingerprint,
                           challenge=base64.b64encode(b'ciphertext' * 10).decode(),
                           sha256=hashlib.sha256(self.plaintext).hexdigest())
        self.scope['read_policy'] = lambda: self.policy
        self.scope['account_context'] = lambda *_: SimpleNamespace(pw_uid=os.getuid())
        self.scope['gpg'] = lambda *_args, **_kwargs: (self.plaintext,
            ('[GNUPG:] DECRYPTION_KEY ' + 'B' * 40 + ' ' + self.fingerprint +
             ' u\n[GNUPG:] DECRYPTION_OKAY\n').encode())

    def test_exact_primary_key_and_challenge_are_required(self):
        self.scope['check']()
        for field, value in (('fingerprint', 'C' * 40), ('sha256', '0' * 64),
                             ('challenge', '!invalid-base64!')):
            original = self.policy[field]
            self.policy[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.scope['check']()
            self.policy[field] = original

    def test_readiness_without_real_decrypt_proof_is_denied(self):
        for status in (b'', b'[GNUPG:] DECRYPTION_OKAY\n',
                       ('[GNUPG:] DECRYPTION_KEY ' + 'B' * 40 + ' ' + self.fingerprint + ' u\n').encode()):
            self.scope['gpg'] = lambda *_args, **_kwargs: (self.plaintext, status)
            with self.subTest(status=status), self.assertRaises(ValueError):
                self.scope['check']()
        def cancelled(*_args, **_kwargs):
            raise ValueError('fixture cancellation')
        self.scope['gpg'] = cancelled
        with self.assertRaises(ValueError):
            self.scope['check']()

    def test_gate_is_after_host_handoff_and_before_payloads(self):
        cli = (PACKAGE / 'cli.py').read_text()
        start = cli.index('def main(')
        source = cli[start:]
        self.assertLess(source.index('redirect_native_from_private_users('), source.index('require_primary_gpg()'))
        for consumer in ('run_temporary_profile(', 'run_persistent_sandbox(', 'run_pure_privacy('):
            self.assertLess(source.index('require_primary_gpg()'), source.index(consumer))
        generic = (PACKAGE / 'generic.py').read_text()
        self.assertLess(generic.index('        require_primary_gpg()'), generic.index('os.execve(systemd_run'))
        torrent = (HOOKS / 'usr/local/bin/labwc-qbittorrent').read_text()
        main = torrent[torrent.index('def main()'):]
        self.assertLess(main.index('require_primary_gpg()'), main.index('prepare_storage('))

    def test_managed_vendor_actions_and_code_aliases(self):
        source = (HOOKS / 'usr/local/libexec/desktop/labwc-sync-application-launchers.tmpl').read_text()
        tree = ast.parse(source)
        config = next(ast.literal_eval(node.value) for node in tree.body
                      if isinstance(node, ast.Assign) and any(
                          isinstance(target, ast.Name) and target.id == 'APP_CONFIG' for target in node.targets))
        code = [item for item in config if item['action_app'] == 'code']
        self.assertEqual(code[0]['desktop_names'], ('code.desktop', 'com.microsoft.VSCode.desktop'))
        self.assertEqual(code[1]['desktop_names'],
                         ('code-url-handler.desktop', 'com.microsoft.VSCode.UrlHandler.desktop'))
        self.assertTrue(code[1]['no_display'])
        self.assertIn('entry["NoDisplay"] = "true"', source)
        self.assertIn('"/usr/local/bin/labwc-wayland-app auto -- " + command', source)

    def test_narrow_primary_gpg_launch_and_no_login_prompt(self):
        services = (SEED / 'scripts/desktop/components/services.sh').read_text(encoding='utf-8')
        self.assertNotIn('labwc-calendar-credentials.service', services)
        generic_nim = (SEED / 'scripts/native/application/generic_prepare.nim').read_text(encoding='utf-8')
        self.assertNotIn('credentialTransaction(', generic_nim)
        named_nim = (SEED / 'scripts/native/application/named_prepare.nim').read_text(encoding='utf-8')
        self.assertIn('if needPrimaryGpg in profile.needs and', named_nim)
        torrent_nim = (SEED / 'scripts/native/application/torrent_session.nim').read_text(encoding='utf-8')
        self.assertNotIn('labwc-credential-gate', torrent_nim)
        profiles_lua = (SEED / 'scripts/native/application/profiles.lua').read_text(encoding='utf-8')
        gpg_enabled = set()
        current_id = None
        for line in profiles_lua.splitlines():
            s = line.strip()
            if s.startswith('id = "'):
                current_id = s.split('"', 2)[1]
            elif s == 'gpg = true,' and current_id:
                gpg_enabled.add(current_id)
        self.assertEqual(gpg_enabled, {'bitwarden', 'keepassxc', 'ledger-live'})


@unittest.skipUnless(shutil.which('/usr/bin/nim') and shutil.which('/usr/bin/gcc'),
                     'native toolchain required in the isolated guest')
class NativeCredentialGateTests(unittest.TestCase):
    def test_native_credential_transaction_and_exact_unit_cleanup(self):
        from fixture_render import rendered_path_text
        native = SEED / 'scripts/native'
        spec = importlib.util.spec_from_file_location('credential_compiler', native / 'build-waybar-run.py')
        compiler = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(compiler)
        with tempfile.TemporaryDirectory(prefix='native-credential-') as name:
            root = Path(name)
            modules = [('core/child_process.nim', 'native_child_process.nim'),
                       ('core/deadlines.nim', 'native_deadlines.nim'),
                       ('security/trusted_paths.nim', 'native_trusted_paths.nim'),
                       ('session/credential_gate.nim', 'native_credential_gate.nim')]
            for source, target in modules:
                (root / target).write_text(rendered_path_text((native / source).read_text()))
            (root / 'source.nim').write_text(rendered_path_text(
                (native / 'entrypoints/credential_gate.nim').read_text()))
            production = compiler.build(root, 'credential-gate')
            compiler.executable_admission_smoke(production, root, 'credential-gate')
            compiler.appearance_smoke(production, root, 'credential-gate')
            # Only the fixture driver accepts paths. The actual native
            # transaction, signal/child owner and recipe remain unchanged.
            fixture = root / 'fixture'
            fixture.mkdir()
            for _, target in modules:
                shutil.copyfile(root / target, fixture / target)
            (fixture / 'source.nim').write_text(
                'import std/[os, posix]\nimport native_child_process, native_credential_gate\n'
                'let args = commandLineParams()\n'
                'if args.len != 5: quit(1)\n'
                'let paths = CredentialPaths(manager: args[0], control: args[1], proof: args[2], '
                'ownerAnchor: args[3], runtimeRoot: args[4], path: "/usr/bin:/bin")\n'
                'let cancel = cancellationFd()\n'
                'if cancel < 0: quit(1)\n'
                'let status = credentialTransaction(paths, uint32(getuid()), cancel, 1000, 1000)\n'
                'closeChildFd(cancel)\nquit(status)\n')
            binary = compiler.build(fixture, 'credential-gate')
            manager, control, proof = (root / leaf for leaf in ('manager', 'control', 'proof'))
            anchor, runtime = (root / leaf for leaf in ('usr', 'run'))
            anchor.mkdir(mode=0o755)
            runtime.mkdir(mode=0o700)
            proof.write_text('fixture proof is never executed')
            proof.chmod(0o755)
            trace, stopped, settings = (root / leaf for leaf in ('argv.json', 'stop.json', 'mode'))
            manager.write_text(
                '#!/usr/bin/python3 -IB\nimport json, os, sys, time\nfrom pathlib import Path\n'
                f'Path({str(trace)!r}).write_text(json.dumps({{"argv":sys.argv[1:], "env":dict(os.environ), "pid":os.getpid()}}))\n'
                f'mode=Path({str(settings)!r}).read_text()\n'
                'if mode in ("timeout", "cancel"): time.sleep(20)\n'
                'sys.exit(int(mode))\n')
            control.write_text(
                '#!/usr/bin/python3 -IB\nimport json, sys\nfrom pathlib import Path\n'
                f'Path({str(stopped)!r}).write_text(json.dumps(sys.argv[1:]))\n')
            manager.chmod(0o755)
            control.chmod(0o755)
            command = [str(binary), *map(str, (manager, control, proof, anchor, runtime))]
            for mode, expected in (('0', 0), ('3', 3), ('4', 4), ('5', 5), ('timeout', 5)):
                with self.subTest(mode=mode):
                    trace.unlink(missing_ok=True)
                    stopped.unlink(missing_ok=True)
                    settings.write_text(mode)
                    result = subprocess.run(command, cwd=fixture, env=compiler.environment(fixture),
                                            capture_output=True, timeout=8)
                    self.assertEqual(result.returncode, expected, result.stderr)
                    record = json.loads(trace.read_text())
                    argv = record['argv']
                    unit = next(arg.removeprefix('--unit=') for arg in argv if arg.startswith('--unit='))
                    self.assertRegex(unit, r'^labwc-primary-gpg-[0-9a-f]{32}\.service$')
                    self.assertEqual(argv, ['--user', '--quiet', '--wait', '--collect', '--pipe',
                        '--service-type=exec', '--expand-environment=no', '--slice=app.slice',
                        '--unit=' + unit, '--property=Requisite=labwc-session.target',
                        '--property=Requires=gpg-agent.socket',
                        '--property=After=labwc-session.target gpg-agent.socket',
                        '--property=PartOf=labwc-session.target', '--property=PrivateUsers=no',
                        '--property=KillMode=control-group', '--property=RuntimeMaxSec=125s',
                        '--property=TimeoutStopSec=3s', '--property=LimitCORE=0', '--property=UMask=0077',
                        '--', str(proof)])
                    self.assertEqual(record['env'], {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C',
                        'XDG_RUNTIME_DIR': f'{runtime}/{os.getuid()}',
                        'DBUS_SESSION_BUS_ADDRESS': f'unix:path={runtime}/{os.getuid()}/bus'})
                    if mode == 'timeout':
                        self.assertEqual(json.loads(stopped.read_text()), ['--user', '--no-block', 'stop', unit])
                    else:
                        self.assertFalse(stopped.exists())
            # Cancel the exact native owner while its inert manager is live.
            trace.unlink(missing_ok=True)
            stopped.unlink(missing_ok=True)
            settings.write_text('cancel')
            process = subprocess.Popen(command, cwd=fixture, env=compiler.environment(fixture),
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            descriptor = None
            try:
                deadline = time.monotonic() + 0.8
                record = None
                while time.monotonic() < deadline:
                    try:
                        record = json.loads(trace.read_text())
                    except (FileNotFoundError, json.JSONDecodeError):
                        time.sleep(0.01)
                        continue
                    break
                self.assertIsNotNone(record)
                descriptor = os.pidfd_open(record['pid'])
                process.send_signal(signal.SIGTERM)
                process.communicate(timeout=8)
                self.assertEqual(process.returncode, 3)
                unit = next(arg.removeprefix('--unit=') for arg in record['argv'] if arg.startswith('--unit='))
                self.assertEqual(json.loads(stopped.read_text()), ['--user', '--no-block', 'stop', unit])
                self.assertEqual(select.select([descriptor], [], [], 0)[0], [descriptor])
            finally:
                if process.poll() is None:
                    # Allow the native owner to perform its bounded cancellation
                    # before falling back to killing this fixture's direct child.
                    process.terminate()
                    try:
                        process.communicate(timeout=8)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.communicate(timeout=3)
                if descriptor is not None:
                    os.close(descriptor)

            # No real manager or alternate executable is ever consulted on
            # admission failure. The fixture executable is now untrusted.
            trace.unlink(missing_ok=True)
            manager.chmod(0o775)
            result = subprocess.run(command, cwd=fixture, env=compiler.environment(fixture),
                                    capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 2)
            self.assertFalse(trace.exists())
