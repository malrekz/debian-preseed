"""Isolated, data-only checks for the private Perl worker launch boundaries."""
from pathlib import Path
import sys
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from isolation import require_test_isolation
require_test_isolation()

TARGET = ROOT / "d-i/debian/hooks/target/usr/local"


class PerlPolicyDependencyTests(unittest.TestCase):
    def setUp(self):
        self.aa = TARGET.parents[1] / 'etc/apparmor.d'
        self.wrappers = (self.aa / 'desktop/desktop-wrappers.tmpl').read_text()

    def profile(self, source, name):
        return source.split(f'profile {name} ', 1)[1].split('\n}', 1)[0]

    def test_native_ai_owners_do_not_load_perl_runtime(self):
        native = ROOT / 'd-i/debian/scripts/native'
        for name in ('labwc-ai-llama-server', 'labwc-ai-copilots-action', 'labwc-ai-model-install-root'):
            with self.subTest(owner=name):
                self.assertTrue((native / (name + '.nim')).is_file())
                policy = self.profile(self.wrappers, name)
                self.assertNotIn('wrapper-perl', policy)
                self.assertNotIn('Managed/Process.pm', policy)
                self.assertNotIn('Managed/PolicyLock.pm', policy)

    def test_model_downloader_has_reciprocal_capture_permissions(self):
        parent = self.profile(self.wrappers, 'labwc-ai-model-install-root')
        child = self.profile(self.wrappers, 'ai-copilots-model-download')
        self.assertIn('signal (receive) set=(chld) peer=ai-copilots-model-download,', parent)
        self.assertIn('signal (send) set=(chld) peer=labwc-ai-model-install-root,', child)
        self.assertIn('__INSTALLER_PATH_DIR_VAR_LIB__/ r,', parent)
        self.assertNotIn('wrapper-perl', parent)
        self.assertNotIn('ModelInstallRoot.pm', parent)
        self.assertNotIn('/bin/{df,env,perl}', parent)

    def test_policy_lock_consumers_can_validate_ancestors(self):
        cases = {
            'common/apparmor-modes': ('apparmor-modes',),
            'desktop/desktop-system-wrappers.tmpl': ('labwc-apparmor-policy-worker',),
            'desktop/desktop-wrappers.tmpl': (
                'labwc-security-action-root', 'apparmor-rule-generator',
                'apt-repo-local-software-update', 'apt-repo-local-vendor'),
        }
        for file, names in cases.items():
            source = (self.aa / file).read_text()
            for name in names:
                with self.subTest(profile=name):
                    policy = self.profile(source, name)
                    self.assertIn('\n  / r,', policy)
                    self.assertIn('__INSTALLER_PATH_DIR_VAR__/{,lib/} r,', policy)
                    self.assertIn('__INSTALLER_PATH_DIR_VAR_LIB__/labwc-apparmor-policy/policy.lock rwk,', policy)

    def test_repository_only_bridge_does_not_own_policy_writer_lock(self):
        source = (self.aa / 'desktop/desktop-wrappers.tmpl').read_text()
        policy = self.profile(source, 'apt-repo-local')
        self.assertIn('Managed/PolicyLock.pm', policy)
        self.assertIn('__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/apt-repo-local-vendor rix,', policy)
        self.assertNotIn('__INSTALLER_PATH_DIR_VAR_LIB__/labwc-apparmor-policy/', policy)

    def test_supervised_command_edges_have_reciprocal_signals(self):
        sources = (
            self.wrappers,
            (self.aa / 'desktop/desktop-system-wrappers.tmpl').read_text(),
            (self.aa / 'common/apparmor-modes').read_text(),
        )
        edges = (
            (0, 'labwc-adb-action', 0, 'android-platform-tools', 'hup int term kill cont', True),
            (0, 'labwc-adb-action', 0, 'samloader', 'hup int term kill cont', True),
            (0, 'labwc-adb-action', 0, 'labwc-samsung-firmware-extract', 'hup int term kill cont', True),
            (0, 'labwc-ai-copilots-action', 0, 'whisper-cli-default-model', 'term kill', True),
            (0, 'labwc-ai-copilots-action', 0, 'whisper-record-toggle', '', True),
            (0, 'labwc-ai-copilots-action', 0, 'labwc-ai-model-info', '', True),
            (0, 'labwc-security-action-root', 0, 'apparmor-rule-generator', '', True),
            (0, 'labwc-security-action-root', 2, 'apparmor-modes', 'term kill', True),
            (1, 'labwc-apparmor-policy-worker', 2, 'apparmor-modes', 'term kill', True),
            (1, 'labwc-apparmor-policy-worker', 1, 'labwc-apparmor-boot-state', '', True),
            (0, 'apt-repo-local-software-update', 2, 'apparmor-modes', 'term kill', False),
            (0, 'apt-repo-local-vendor', 2, 'apparmor-modes', 'term kill', False),
            (0, 'apt-repo-local-software-update', 0, 'discord-distro', 'term kill', False),
            (0, 'apt-repo-local-vendor', 0, 'discord-distro', 'term kill', False),
        )
        for i, caller, j, worker, signals, existing_sender in edges:
            with self.subTest(caller=caller, worker=worker):
                parent = self.profile(sources[i], caller)
                child = self.profile(sources[j], worker)
                self.assertIn(f'signal (receive) set=(chld) peer={worker},', parent)
                self.assertIn(f'signal (send) set=(chld) peer={caller},', child)
                if signals:
                    self.assertIn(f'signal (receive) set=({signals}) peer={caller},', child)
                    if existing_sender:
                        self.assertIn('signal (send) set=(hup, int, term, kill, cont),', parent)
                    else:
                        self.assertIn(f'signal (send) set=({signals}) peer={worker},', parent)

    def test_apparmor_modes_uses_bounded_capture_runtime(self):
        tool = TARGET / 'lib/common/perl5/site_perl/apparmor-modes/AppArmor/ManagedModes/Tool.pm'
        self.assertIn('use Managed::Process qw(capture_command);', tool.read_text())
        modes = self.profile((self.aa / 'common/apparmor-modes').read_text(), 'apparmor-modes')
        self.assertIn('__INSTALLER_PATH_DIR_PERL5_SITE_PERL__/runtime/{,Managed/,Managed/PolicyLock.pm,Managed/Process.pm} r,', modes)
        self.assertIn('signal (send) set=(term kill) peer=unconfined,', modes)

    def test_perl_module_search_metadata_is_not_recursive(self):
        source = (self.aa / 'common/abstractions/wrapper-perl').read_text()
        self.assertIn('__INSTALLER_PATH_DIR_PERL5_SITE_PERL__/ r,', source)
        self.assertNotIn('__INSTALLER_PATH_DIR_PERL5_SITE_PERL__/**', source)
        self.assertIn('deny owner @{HOME}/perl5/** mrwkl,', source)


class WorkerEnvironmentTests(unittest.TestCase):
    def load(self, name):
        path = TARGET / "libexec/desktop" / name
        module = types.ModuleType("worker_fixture")
        exec(compile(path.read_text(encoding="utf-8"), str(path), "exec"), module.__dict__)
        self.assertFalse((TARGET / "bin/desktop" / name).exists())
        return module

    def test_isolated_environment_and_identity(self):
        for name in ("labwc-digital-assets-action",):
            with self.subTest(worker=name):
                worker = self.load(name)
                with mock.patch("pwd.getpwuid", return_value=types.SimpleNamespace(pw_name="desktop")):
                    env = worker.clean_environment({
                        "HOME": "/fixture/home", "TERM": "bad value",
                        "PERL5OPT": "-MInjected", "PERL5LIB": "/untrusted",
                        "PYTHONPATH": "/untrusted", "PATH": "/untrusted",
                        "SSH_AUTH_SOCK": "/outside/socket",
                    }, 1000, 1000)
                    self.assertEqual(env["TERM"], "dumb")
                    self.assertEqual(env["HOME"], "/fixture/home")
                    self.assertNotIn("PERL5OPT", env)
                    self.assertNotIn("PERL5LIB", env)
                    self.assertNotIn("PYTHONPATH", env)
                    self.assertNotEqual(env["PATH"], "/untrusted")
                    self.assertEqual(env.get("SSH_AUTH_SOCK", ""), "")
                    with self.assertRaises(ValueError):
                        worker.clean_environment({"HOME": "/fixture"}, 0, 0)
                    with self.assertRaises(ValueError):
                        worker.clean_environment({"HOME": "/fixture"}, 1000, 0)
                    with self.assertRaises(ValueError):
                        worker.clean_environment({}, 1000, 1000)


    def test_native_ai_environment_is_explicit(self):
        source = (ROOT / 'd-i/debian/scripts/native/labwc-ai-copilots-action.nim').read_text()
        self.assertIn('discoverDesktopAccount()', source)
        self.assertIn('account.assertSessionOpen()', source)
        self.assertIn('environment=ctx.environment', source)
        self.assertIn('execExplicit(argv,ctx.environment & extra)', source)
        self.assertIn('canonical(agent)', source)
        for inherited in ('PERL5OPT', 'PERL5LIB', 'PYTHONPATH', 'LD_PRELOAD'):
            self.assertNotIn(inherited, source)
        self.assertFalse((TARGET / 'libexec/desktop/labwc-ai-copilots-action').exists())


if __name__ == "__main__":
    unittest.main()
