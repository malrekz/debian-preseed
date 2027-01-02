"""Native hardware transaction core: isolated, in-memory fixture only."""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from isolation import require_test_isolation
require_test_isolation()
import shutil
import subprocess
import tempfile
import unittest

NATIVE = Path(__file__).resolve().parents[1] / 'scripts/native/hardware'


class NativeHardwareCore(unittest.TestCase):
    def test_native_install_manifest_admission(self):
        install = (NATIVE.parents[1] / 'common/hardware-tuning.sh').read_text()
        # Exercise the actual pure manifest validator without invoking d-i.
        program = install.split("LC_ALL=C awk -F '|' '", 1)[1].split("' \"$hardware_stage_host/manifest\"", 1)[0]
        manifest = ("asset|0600|/etc/hardware-tuning/broker.json|asset-0\n"
                    "asset|0644|/etc/systemd/system/hardware-tuning.socket|asset-1\n"
                    "enable|hardware-tuning.socket||\n"
                    "enable|hardware-tuning-sleep.service||\n")
        for value, accepted in (
                (manifest, True),
                (manifest.replace('asset-0', 'asset-1'), False),
                (manifest.replace('/etc/systemd/system/hardware-tuning.socket',
                                  '/etc/hardware-tuning/broker.json'), False),
                (manifest.replace('/etc/hardware-tuning/broker.json',
                                  '/etc/../broker.json'), False),
                (manifest.replace('enable|hardware-tuning-sleep.service||\n', ''), False)):
            result = subprocess.run(['/usr/bin/awk', '-F', '|', program], input=value,
                                    text=True, capture_output=True, timeout=5,
                                    env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'})
            self.assertEqual(result.returncode == 0, accepted, result.stderr)
        self.assertNotIn('hardware-tuning-config.py', install)
        self.assertNotIn('hardware_tuning/', install)
        self.assertNotIn('python3', install)
        self.assertLess(install.index('installer_compile_native_helper "$hardware_owner"'),
                        install.index('installer_stage_offline_unit_link "$DIR_SYSTEMD_SYSTEM/$hardware_unit"'))

    @unittest.skipUnless(shutil.which('nim') == '/usr/bin/nim' and shutil.which('gcc'),
                         'native compiler required in the isolated guest')
    def test_pure_transactions_and_arbitration(self):
        with tempfile.TemporaryDirectory(prefix='hardware-core-native-') as name:
            work = Path(name)
            for leaf in ('selection.nim', 'transaction.nim', 'capability.nim', 'state_store.nim', 'intel_backend.nim', 'nvidia_backend.nim', 'nvidia_smi.nim', 'system_state.nim', 'policy_owner.nim', 'nvidia_policy.nim', 'profile_policy.nim', 'broker_protocol.nim', 'worker.nim', 'child_runner.nim', 'root_guard.nim', 'broker_owner.nim', 'local_socket.nim', 'broker_loop.nim', 'client_report.nim', 'client_menu.nim', 'installer_policy.nim', 'installer_plan.nim', 'core_fixture.nim'):
                (work / leaf).write_bytes((NATIVE / leaf).read_bytes())
            (work / 'sha256_identity.nim').write_bytes((NATIVE.parent / 'labwc-appearance/sha256_identity.nim').read_bytes())
            env = {'PATH': '/usr/bin:/bin', 'HOME': name, 'LANG': 'C',
                   'TMPDIR': name, 'TMP': name, 'TEMP': name}
            subprocess.run(['/usr/bin/nim', 'c', '--skipUserCfg:on',
                            '--skipParentCfg:on', '--skipProjCfg:on', '--noNimblePath',
                            '--mm:arc', '--threads:off', '-d:release', '-d:useMalloc',
                            '--checks:on', '--passC:-D_GNU_SOURCE', '--passC:-D_FORTIFY_SOURCE=3',
                            '--assertions:on', '--nimcache:' + str(work / 'cache'),
                            '--out:' + str(work / 'fixture'), str(work / 'core_fixture.nim')],
                           cwd=work, env=env, timeout=120, check=True)
            subprocess.run([str(work / 'fixture')], cwd=work, env=env,
                           timeout=5, check=True)

    @unittest.skipUnless(shutil.which('nim') == '/usr/bin/nim' and shutil.which('gcc'),
                         'native compiler required in the isolated guest')
    def test_child_runner_requires_wait_ownership(self):
        # The child is only this private fixture executable. No installed
        # management helpers, hardware, sockets or services are contacted.
        fixture = r'''
import std/os
import child_runner

{.emit: """
#include <signal.h>
static void fixture_handler(int number) { (void)number; }
static int fixture_wait_mode(int mode) {
    struct sigaction action = {0};
    action.sa_handler = mode == 1 ? SIG_IGN :
                        mode == 3 ? fixture_handler : SIG_DFL;
    if (mode == 2) action.sa_flags = SA_NOCLDWAIT;
    if (sigemptyset(&action.sa_mask)) return -1;
    return sigaction(SIGCHLD, &action, NULL);
}
""".}
proc waitMode(mode: cint): cint {.importc: "fixture_wait_mode", nodecl.}

proc exercise() =
  let argv = @[getAppFilename(), "--child-probe"]
  let env = @["LANG=C"]
  doAssert waitMode(0) == 0
  let normal = runChild(argv, env, 2000, maximum=64)
  doAssert normal.outcome == childExited and normal.status == 0
  doAssert normal.output == "fixture-ready\n"
  try:
    for mode in 1.cint .. 3.cint:
      doAssert waitMode(mode) == 0
      let rejected = runChild(argv, env, 2000, maximum=64)
      doAssert rejected.outcome == childNotStarted
      doAssert rejected.output.len == 0 and rejected.errors.len == 0
  finally:
    doAssert waitMode(0) == 0
  let recovered = runChild(argv, env, 2000, maximum=64)
  doAssert recovered.outcome == childExited and recovered.status == 0

when isMainModule:
  if paramCount() == 1 and paramStr(1) == "--child-probe":
    echo "fixture-ready"
  else:
    exercise()
'''
        with tempfile.TemporaryDirectory(prefix='native-child-runner-') as name:
            work = Path(name)
            (work / 'child_runner.nim').write_bytes((NATIVE / 'child_runner.nim').read_bytes())
            source = work / 'fixture.nim'
            source.write_text(fixture, encoding='utf-8')
            env = {'PATH': '/usr/bin:/bin', 'HOME': name, 'LANG': 'C',
                   'TMPDIR': name, 'TMP': name, 'TEMP': name}
            executable = work / 'fixture'
            subprocess.run(['/usr/bin/nim', 'c', '--skipUserCfg:on',
                            '--skipParentCfg:on', '--skipProjCfg:on', '--noNimblePath',
                            '--mm:arc', '--threads:off', '-d:release', '-d:useMalloc',
                            '--checks:on', '--assertions:on', '--passC:-D_GNU_SOURCE',
                            '--passC:-D_FORTIFY_SOURCE=3',
                            '--nimcache:' + str(work / 'cache'),
                            '--out:' + str(executable), str(source)],
                           cwd=work, env=env, timeout=60, check=True)
            subprocess.run([str(executable)], cwd=work, env=env, timeout=15, check=True)

    @unittest.skipUnless(shutil.which('nim') == '/usr/bin/nim' and shutil.which('gcc')
                         and shutil.which('pkg-config'),
                         'native compiler and desktop development tools required in the isolated guest')
    def test_entrypoint_builds_and_invalid_arguments(self):
        # Compile the exact owner-specific staging closure, not every module
        # in one shared directory. Missing imports and recipe drift must fail
        # in the regression before the unattended installation encounters them.
        import importlib.util
        import platform
        import re
        from fixture_render import rendered_path_text

        arch = {'x86_64': 'amd64', 'aarch64': 'arm64'}.get(platform.machine())
        if arch is None:
            self.skipTest('unsupported native installer architecture')
        recipe = NATIVE.parent / 'build-waybar-run.py'
        spec = importlib.util.spec_from_file_location('hardware_native_build', recipe)
        compiler = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(compiler)
        publisher = (NATIVE.parents[1] / 'common/modules/target-publication.sh').read_text()
        entries = {
            'hardware-config': 'installer_main.nim',
            'hardware-broker': 'broker_main.nim',
            'hardware-worker': 'privileged_main.nim',
            'hardware-policy': 'privileged_main.nim',
            'hardware-nvidia': 'privileged_main.nim',
            'hardware-client': 'client_main.nim',
        }
        staged = dict(re.findall(r"^    (hardware-[a-z]+)\) native_hardware_modules='([^']+)' ;;$",
                                 publisher, re.M))
        self.assertEqual(set(entries), set(staged))
        self.assertEqual(set(entries), set(compiler.HARDWARE_OWNERS))
        for kind, entry in entries.items():
            with self.subTest(kind=kind), tempfile.TemporaryDirectory(prefix=kind + '-') as name:
                work = Path(name)
                modules = [module + '.nim' for module in staged[kind].split()]
                self.assertEqual(set(modules), set(compiler.NATIVE_OWNER_INPUTS[kind]))
                self.assertEqual(len(modules), len(set(modules)))
                sources = {'source.nim': NATIVE / entry, 'build.py': recipe}
                for leaf in modules:
                    sources[leaf] = {
                        'sha256_identity.nim': NATIVE.parent / 'labwc-appearance/sha256_identity.nim',
                        'desktop_picker_runtime.nim': NATIVE.parent / 'desktop-picker-runtime.nim',
                    }.get(leaf, NATIVE / leaf)
                for leaf, source in sources.items():
                    (work / leaf).write_text(rendered_path_text(source.read_text(encoding='utf-8')),
                                            encoding='utf-8')
                self.assertEqual(set(compiler.native_input_names(work, kind)), set(sources))
                release = compiler.build(work, kind)
                compiler.verify_elf(release, arch, kind)
                # Rejected argv must not open sockets, sysfs, D-Bus or
                # hardware state. Use the same admission as publication.
                compiler.executable_admission_smoke(release, work, kind)

    def test_hardware_broker_watchdog_raii_and_zero_alloc_loop_contracts(self):
        unit = (NATIVE.parents[2] / 'hooks/target/etc/systemd/common/system/hardware-tuning.service.tmpl').read_text(encoding='utf-8')
        self.assertIn('WatchdogSec=120s', unit.splitlines())
        broker_main = (NATIVE / 'broker_main.nim').read_text(encoding='utf-8')
        self.assertIn('WATCHDOG_USEC', broker_main)
        self.assertIn('WATCHDOG_PID', broker_main)
        self.assertIn('WATCHDOG=1', broker_main)
        broker_loop = (NATIVE / 'broker_loop.nim').read_text(encoding='utf-8')
        self.assertIn('Reactor* {.acyclic.} = ref object', broker_loop)
        self.assertIn('frameBytes,replyBytes:seq[byte]', broker_loop)
        self.assertIn('pollRows:seq[PollRow]', broker_loop)
        self.assertIn('releaseScratch:seq[LeaseToken]', broker_loop)
        self.assertIn('maybeNotifyWatchdog(', broker_loop)
        self.assertIn('if ready>0:', broker_loop)
        nvml = (NATIVE / 'nvidia_backend.nim').read_text(encoding='utf-8')
        self.assertIn('NvmlObj* = object', nvml)
        self.assertIn('proc `=destroy`*(api: NvmlObj) {.raises: [].}', nvml)
        sys_state = (NATIVE / 'system_state.nim').read_text(encoding='utf-8')
        self.assertIn('ManagerObj* = object', sys_state)
        self.assertIn('proc `=destroy`*(m: ManagerObj) {.raises: [].}', sys_state)
        self.assertIn('var backoff=10\'i64', sys_state)
