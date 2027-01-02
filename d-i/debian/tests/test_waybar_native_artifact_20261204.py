"""Static contract and isolated argv-parity test for the native compiler."""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from isolation import require_test_isolation
require_test_isolation()
import importlib.util
import io
import json
import struct
import os
import platform
import subprocess
import shutil
import socket
import select
import stat
import tempfile
import types
import unittest
from unittest import mock
from fixture_render import rendered_path_text

SEED = Path(__file__).resolve().parents[1]


class MonitorProfileContract(unittest.TestCase):
    def test_btop_profiles_keep_processes_visible_and_avoid_disk_polling(self):
        directory = SEED / 'hooks/target/etc/skel-desktop/.config/btop'

        def settings(profile):
            records = {}
            for line in (directory / f'btop-{profile}.conf.tmpl').read_text().splitlines():
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                key, value = (part.strip() for part in line.split('=', 1))
                self.assertNotIn(key, records)
                records[key] = value
            return records

        cpu, memory = settings('cpu'), settings('memory')
        self.assertEqual(cpu['shown_boxes'], '"cpu proc"')
        self.assertEqual(cpu['proc_sorting'], '"cpu lazy"')
        self.assertEqual(cpu['show_gpu_info'], '"Off"')
        self.assertEqual(memory['shown_boxes'], '"mem proc"')
        self.assertEqual(memory['proc_sorting'], '"memory"')
        self.assertEqual(memory['show_swap'], 'True')
        for key in ('swap_disk', 'show_disks', 'use_fstab', 'show_io_stat'):
            self.assertEqual(memory[key], 'False')
        for profile in (cpu, memory):
            self.assertEqual(profile['background_update'], 'False')
            self.assertEqual(profile['update_ms'], '2000')


class NativeCompilation(unittest.TestCase):
    def test_manual_artifact_receipt_accepts_binary_nuls(self):
        import hashlib
        spec = importlib.util.spec_from_file_location(
            'manual_artifact_fixture', SEED / 'scripts/native/build-waybar-run.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory(prefix='manual-artifact-') as name:
            work = Path(name)
            artifact = work / 'release'
            # The receipt is written after ELF admission; here test binary
            # hashing independently, without pretending this is a valid ELF.
            payload = b'\x7fELF' + bytes(128)
            artifact.write_bytes(payload)
            artifact.chmod(0o700)
            module.record_manual_artifact(work, 'release', artifact)
            data = json.loads((work / 'manual-artifact-release.json').read_text())
            self.assertEqual(data, {'variant': 'release', 'artifact': 'release',
                                    'size': len(payload),
                                    'sha256': hashlib.sha256(payload).hexdigest()})
            self.assertEqual(artifact.stat().st_mode & 0o777, 0o600)

    @unittest.skipUnless(shutil.which('nim') == '/usr/bin/nim' and shutil.which('gcc')
                         and shutil.which('pkg-config'), 'native GIO toolchain required in the isolated guest')
    def test_native_terminal_policy_and_literal_dispatch(self):
        compiler = SEED / 'scripts/native/build-waybar-run.py'
        spec = importlib.util.spec_from_file_location('terminal_native_fixture', compiler)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        native = SEED / 'scripts/native'
        with tempfile.TemporaryDirectory(prefix='native-terminal-') as name:
            work = Path(name)
            bindir = work / 'bin'
            bindir.mkdir()
            for app in ('foot', 'kitty'):
                helper = bindir / app
                helper.write_text('#!/bin/sh\nexit 99\n')
                helper.chmod(0o700)
            delegate = bindir / 'labwc-wayland-app'
            delegate.write_text('#!/usr/bin/python3 -IB\nimport json,os,sys\n'
                                'print(json.dumps([sys.argv[1:], os.getcwd(), os.environ.get("LC_ALL")]))\n')
            delegate.chmod(0o700)
            policy = work / 'desktop.conf'
            source = (native / 'labwc-terminal.nim').read_text()
            source = source.replace('__INSTALLER_PATH_DIR_ETC__/labwc/desktop.conf', str(policy))
            source = source.replace('__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-wayland-app', str(delegate))
            source = source.replace('__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/nmtui', str(bindir / 'nmtui'))
            source = source.replace('__INSTALLER_PATH_DIR_USR_BIN__/env', '/usr/bin/env')
            source = source.replace('__INSTALLER_PATH_DIR_USR__/bin/micro', '/usr/bin/micro')
            source = source.replace('__INSTALLER_PATH_DIR_USR__', str(work))
            self.assertNotIn('__INSTALLER_', source)
            (work / 'source.nim').write_text(source)
            (work / 'desktop_picker_runtime.nim').write_text((native / 'desktop-picker-runtime.nim').read_text())
            self.assertNotIn('terminal', module.NATIVE_REFERENCES)
            self.assertNotIn('terminal_contract.nim', module.NATIVE_OWNER_INPUTS.get('terminal', ()))
            executable = module.build(work, 'terminal')
            module.verify_elf(executable, {'x86_64': 'amd64', 'aarch64': 'arm64'}[os.uname().machine], 'terminal')
            module.executable_admission_smoke(executable, work, 'terminal')
            home = work / "home with spaces ;$(literal) ' []"
            home.mkdir()
            environment = dict(module.environment(work), HOME=str(home), PATH=str(bindir),
                               LC_ALL='C', LABWC_TERMINAL_TITLE='Labwc-CPU-01234567')
            def invoke(*args, expected=0, **extra):
                result = subprocess.run([str(executable), *args], env=dict(environment, **extra),
                                        cwd=work, capture_output=True, text=True, timeout=5)
                self.assertEqual(result.returncode, expected, result.stderr)
                if expected:
                    self.assertEqual(result.stdout, '')
                    return None
                return json.loads(result.stdout)
            self.assertEqual(invoke('-e', 'btop', '--config', '~/.config/btop/btop-cpu.conf'),
                [['auto', '--', 'foot', '--title', 'Labwc-CPU-01234567', '-e', '/usr/bin/env',
                  'XDG_CONFIG_HOME=' + str(home) + '/.config/btop/profiles/cpu', 'btop'],
                 str(work), 'C.UTF-8'])
            self.assertEqual(invoke('-e', 'btop', '--config', '~/.config/btop/btop-memory.conf')[0],
                ['auto', '--', 'foot', '--title', 'Labwc-CPU-01234567', '-e', '/usr/bin/env',
                 'XDG_CONFIG_HOME=' + str(home) + '/.config/btop/profiles/memory', 'btop'])
            invoke('-e', 'btop', '--config', '~/.config/btop/btop-memory.conf', 'extra', expected=1)
            invoke('--execute', expected=1)
            invoke('-e', 'nmtui', LABWC_TERMINAL_TITLE='invalid title', expected=1)
            self.assertEqual(invoke('--micro')[1], str(home / 'Syncthing/micro'))
            self.assertEqual(invoke('-e', 'nmtui')[0][-1], str(bindir / 'nmtui'))
            policy.write_text("LABWC_TERMINAL_PRIMARY='kitty'\n")
            self.assertEqual(invoke('-e', 'printf', 'a;$(literal)')[0],
                ['auto', '--', 'kitty', '--title', 'Labwc-CPU-01234567', 'printf', 'a;$(literal)'])
            policy.write_text("LABWC_TERMINAL_PRIMARY='footclient'\n"
                              "LABWC_TERMINAL_FALLBACK='kitty'\n"
                              "UNRELATED='$(touch not-run)'\n")
            self.assertEqual(invoke()[0][2], 'foot')
            self.assertFalse((work / 'not-run').exists())
            self.assertEqual(invoke('-e', '/bin/echo', 'a b', '$HOME')[0][-3:],
                             ['/bin/echo', 'a b', '$HOME'])
            # Explicit paths and fallback selection retain literal argv.
            policy.unlink()
            self.assertEqual(invoke('-e', 'printf', 'a b', LABWC_TERMINAL_PRIMARY=str(bindir / 'kitty'))[0],
                             ['auto', '--', str(bindir / 'kitty'), '--title', 'Labwc-CPU-01234567', 'printf', 'a b'])
            self.assertEqual(invoke('-e', 'printf', 'a b', LABWC_TERMINAL_PRIMARY='not-installed',
                                    LABWC_TERMINAL_FALLBACK='kitty')[0][2], 'kitty')
            policy.write_text("LABWC_TERMINAL_PRIMARY=foot\nLABWC_TERMINAL_PRIMARY=kitty\n")
            invoke(expected=1)
            policy.write_text("LABWC_TERMINAL_PRIMARY=foot\n")
            policy.chmod(0o666)
            invoke(expected=1)
            policy.unlink()
            policy.symlink_to(work / 'missing')
            invoke(expected=1)
            policy.unlink()
            (home / 'Syncthing/micro').rmdir()
            (home / 'Syncthing').rmdir()
            (home / 'Syncthing').symlink_to(work, target_is_directory=True)
            invoke('--micro', expected=1)
            self.assertFalse((work / 'micro').exists())

    @unittest.skipUnless(shutil.which('nim') == '/usr/bin/nim' and shutil.which('gcc'),
                         'native compiler required in the isolated guest')
    def test_native_brightness_dispatches_exact_fixed_device_actions(self):
        compiler = SEED / 'scripts/native/build-waybar-run.py'
        spec = importlib.util.spec_from_file_location('brightness_native_fixture', compiler)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        native_source = (SEED / 'scripts/native/labwc-brightness-control.nim').read_text()
        with tempfile.TemporaryDirectory(prefix='native-brightness-') as name:
            work = Path(name)
            device = work / 'brightnessctl'
            picker = work / 'labwc-fuzzel'
            # Both helpers are inert fixtures; no device or desktop operation
            # is dispatched. Their outputs exercise the actual native parser.
            device.write_text('#!/bin/sh\nif [ "$2" = -m ]; then '
                              'printf "%s" "$FIXTURE_BRIGHTNESS"; exit "$FIXTURE_STATUS"; fi\n'
                              'printf "%s\\n" "$@"\nexit 17\n')
            picker.write_text('#!/bin/sh\n'
                              '[ "$#" = 4 ] && [ "$1" = menu ] && [ "$2" = --dmenu ] && '
                              '[ "$3" = --prompt ] && [ "$4" = "Brightness (current 55%)" ] || exit 99\n'
                              '[ "$(cat)" = "$(printf "%s\\n" "Increase +10%" "Decrease -10%" '
                              '"Night 15%" "Dim 30%" "Balanced 55%" "Bright 80%" "Maximum 100%")" ] || exit 99\n'
                              '[ "$LABWC_MENU_ACTION_WAIT" = 1 ] || exit 99\n'
                              'printf "%s" "$FIXTURE_CHOICE"\nexit "$FIXTURE_PICKER_STATUS"\n')
            for helper in (device, picker):
                helper.chmod(0o700)
            config = work / '.config/waybar'
            config.mkdir(parents=True)
            (config / 'brightness-status.json').write_text(json.dumps({
                'available': 'brightness {percent}%', 'unavailable': 'N/A'}))
            source = native_source.replace('__INSTALLER_PATH_DIR_USR__/bin/brightnessctl', str(device))
            source = source.replace('__INSTALLER_PATH_DIR_RUN_USER__/', '/fixture/run/user/')
            source = source.replace('__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-fuzzel', str(picker))
            self.assertNotIn('__INSTALLER_', source)
            (work / 'source.nim').write_text(source)
            (work / 'desktop_picker_runtime.nim').write_bytes(
                (SEED / 'scripts/native/desktop-picker-runtime.nim').read_bytes())
            self.assertFalse({'brightness-data.py', 'brightness_contract.nim'} &
                             set(module.NATIVE_OWNER_INPUTS.get('brightness', ())))
            executable = module.build(work, 'brightness')
            module.verify_elf(executable, {'x86_64': 'amd64', 'aarch64': 'arm64'}[os.uname().machine], 'brightness')
            module.executable_admission_smoke(executable, work, 'brightness')
            env = dict(module.environment(work), LABWC_SESSION_OWNER='desktop',
                       XDG_RUNTIME_DIR='/fixture/run/user/1000',
                       FIXTURE_BRIGHTNESS='fixture,backlight,55,55%,100\n', FIXTURE_STATUS='0',
                       FIXTURE_CHOICE='Dim 30%\n', FIXTURE_PICKER_STATUS='0')
            for args, tail in ((['up'], '+10%'), (['down'], '10%-'),
                               (['set', '001%'], '1%'), (['set', '100'], '100%')):
                result = subprocess.run([str(executable), *args], env=env,
                                        cwd=work, capture_output=True, text=True, timeout=5)
                self.assertEqual(result.returncode, 17, result.stderr)
                self.assertEqual(result.stdout.splitlines(),
                                 ['--class=backlight', '--min-value=1', '-q', 'set', tail])
            for args in ([], ['menu']):
                result = subprocess.run([str(executable), *args], env=env,
                                        cwd=work, capture_output=True, text=True, timeout=5)
                self.assertEqual(result.returncode, 17, result.stderr)
                self.assertEqual(result.stdout.splitlines(),
                                 ['--class=backlight', '--min-value=1', '-q', 'set', '30%'])
            result = subprocess.run([str(executable), 'status'], env=env, cwd=work,
                                    capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)['percentage'], 55)
            self.assertEqual(json.loads(result.stdout)['text'], 'brightness 55%')
            for raw, status, expected in (
                ('device,backlight,1,25%,4\n', '0', 25),
                ('device,backlight,0,0%,4\n', '0', 0),
                ('device,backlight,4,100%,4\n', '0', 100),
                ('device,backlight,5,101%,4\n', '0', None),
                ('device,backlight,1,25%;extra,4\n', '0', None),
                ('', '0', None),
                ('device,backlight,1,25%,4\n', '1', None),
            ):
                with self.subTest(raw=raw, status=status):
                    observed = subprocess.run([str(executable), 'status'],
                        env=dict(env, FIXTURE_BRIGHTNESS=raw, FIXTURE_STATUS=status),
                        cwd=work, capture_output=True, text=True, timeout=5)
                    self.assertEqual(observed.returncode, 0, observed.stderr)
                    payload = json.loads(observed.stdout)
                    self.assertEqual(payload.get('percentage'), expected)
                    self.assertEqual(payload['class'], 'available' if expected is not None else 'unavailable')
                    self.assertEqual(payload['text'], 'N/A' if expected is None else f'brightness {expected}%')
            for choice, status, expected in (('Night 15%\n', '0', 17),
                                              ('Night 15%; extra\n', '0', 0),
                                              ('', '1', 0)):
                with self.subTest(choice=choice, status=status):
                    selected = subprocess.run([str(executable), 'menu'],
                        env=dict(env, FIXTURE_CHOICE=choice, FIXTURE_PICKER_STATUS=status),
                        cwd=work, capture_output=True, text=True, timeout=5)
                    self.assertEqual(selected.returncode, expected, selected.stderr)
                    if expected:
                        self.assertEqual(selected.stdout.splitlines(),
                                         ['--class=backlight', '--min-value=1', '-q', 'set', '15%'])
                    else:
                        self.assertEqual(selected.stdout, '')
            for args in (['set'], ['set', '0'], ['set', '101'], ['set', '+1'],
                         ['set', '1234'], ['set', '1%%'], ['set', '1;2'], ['up', 'extra'],
                         ['status', 'extra'], ['--installer-invalid-argument']):
                result = subprocess.run([str(executable), *args], env=env,
                                        cwd=work, capture_output=True, text=True, timeout=5)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual(result.stdout, '')
            for runtime in ('', '/fixture/run/user/', '/fixture/run/user/0',
                            '/fixture/run/user/01', '/fixture/run/user/1/extra'):
                result = subprocess.run([str(executable), 'up'],
                                        env=dict(env, XDG_RUNTIME_DIR=runtime), cwd=work,
                                        capture_output=True, text=True, timeout=5)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual(result.stdout, '')

    @unittest.skipUnless(shutil.which('nim') == '/usr/bin/nim' and shutil.which('gcc')
                         and shutil.which('pkg-config'), 'native GIO toolchain required in the isolated guest')
    def test_native_power_profile_picker_dispatches_only_observed_closed_choices(self):
        compiler = SEED / 'scripts/native/build-waybar-run.py'
        spec = importlib.util.spec_from_file_location('power_profile_native_fixture', compiler)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        native = SEED / 'scripts/native'
        with tempfile.TemporaryDirectory(prefix='native-power-profile-') as name:
            work = Path(name)
            provider = work / 'powerprofilesctl'
            picker = work / 'labwc-fuzzel'
            provider.write_text("""#!/bin/sh
printf '%s\\n' "$*" >>"$TRACE"
case "$1" in
  list) cat "$LISTING" ;;
  get) printf 'balanced\\n' ;;
  set) exit 17 ;;
  *) exit 99 ;;
esac
""")
            picker.write_text("""#!/bin/sh
[ "$LABWC_MENU_ACTION_WAIT" = 1 ] || exit 99
[ "$1:$2:$3" = menu:--dmenu:--prompt ] || exit 99
printf '%s\\n' "$4" >"$PROMPT"
cat >"$ROWS"
printf '%s\\n' "$SELECTION"
exit "$PICKER_STATUS"
""")
            for helper in (provider, picker):
                helper.chmod(0o700)
            source = (SEED / 'hooks/target/usr/local/libexec/desktop/labwc-power-profile-menu').read_text()
            source = source.replace('__INSTALLER_PATH_DIR_USR__/bin/powerprofilesctl', str(provider))
            source = source.replace('__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-fuzzel', str(picker))
            (work / 'power_profile_contract.nim').write_text(module.emit_power_profile_contract(source))
            (work / 'source.nim').write_text((native / 'labwc-power-profile-menu.nim').read_text())
            (work / 'desktop_picker_runtime.nim').write_text(
                rendered_path_text((native / 'desktop-picker-runtime.nim').read_text()))
            executable = module.build(work, 'power-profile-menu')
            trace, listing = work / 'trace', work / 'listing'
            rows, prompt = work / 'rows', work / 'prompt'
            env = dict(module.environment(work), TRACE=str(trace), LISTING=str(listing),
                       ROWS=str(rows), PROMPT=str(prompt))
            for active, selection, picker_status, expected, calls in (
                    (True, 'balanced (current)', 0, 0, ['list']),
                    (True, 'performance', 0, 17, ['list', 'set performance']),
                    (True, 'performance extra', 0, 0, ['list']),
                    (True, 'balanced', 0, 0, ['list']),
                    (True, 'performance', 1, 0, ['list']),
                    (True, 'performance', 3, 3, ['list']),
                    (True, 'performance', 9, 9, ['list']),
                    (False, 'performance', 0, 17, ['list', 'get', 'set performance'])):
                with self.subTest(active=active, selection=selection, picker_status=picker_status):
                    trace.write_text('')
                    listing.write_text('  performance:\n' +
                                       ('* balanced:\n' if active else '  balanced:\n') +
                                       '  power-saver:\n')
                    result = subprocess.run([str(executable)], cwd=work, capture_output=True,
                                            text=True, timeout=7, env=dict(env, SELECTION=selection,
                                            PICKER_STATUS=str(picker_status)))
                    self.assertEqual(result.returncode, expected, result.stderr)
                    self.assertEqual(trace.read_text().splitlines(), calls)
                    self.assertEqual(rows.read_text().splitlines(),
                                     ['performance', 'balanced (current)', 'power-saver'])
                    self.assertEqual(prompt.read_text(), 'CPU power profile (balanced)\n')
            for invalid in ('* balanced:\n* performance:\n', 'balanced:\nbalanced:\n', ''):
                trace.write_text('')
                rows.unlink(missing_ok=True)
                listing.write_text(invalid)
                result = subprocess.run([str(executable)], cwd=work, env=env,
                                        capture_output=True, text=True, timeout=7)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual(trace.read_text().splitlines(), ['list'])
                self.assertFalse(rows.exists())

    def test_tomat_overlay_native_artifact(self):
        from native_compile_fixture import strict_native_build
        if os.uname().machine != 'x86_64' or any(
                shutil.which(tool) != '/usr/bin/' + tool for tool in ('nim', 'gcc')):
            self.skipTest('requires packaged amd64 native toolchain in isolated guest')
        native = SEED / 'scripts/native'
        spec = importlib.util.spec_from_file_location('tomat_overlay_build', native / 'build-waybar-run.py')
        compiler = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(compiler)
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            raw = (native / 'labwc-tomat-overlay.nim').read_text(encoding='utf-8')
            (work / 'source.nim').write_text(rendered_path_text(raw))
            for source, leaf in (
                ('hardware/child_runner.nim', 'child_runner.nim'),
                ('core/serialization.nim', 'native_serialization.nim'),
            ):
                shutil.copyfile(native / source, work / leaf)
            release = strict_native_build(compiler, work, 'tomat-overlay')
            compiler.verify_elf(release, 'amd64', 'tomat-overlay')
            compiler.executable_admission_smoke(release, work, 'tomat-overlay')
            self.assertNotEqual(subprocess.run([str(release), '--recover'],
                                env=compiler.environment(work), cwd=work,
                                capture_output=True, timeout=5).returncode, 0)
            # Exercise the actual owner primitives only in a private fixture.
            fixture = raw.split('\nwhen isMainModule:', 1)[0] + r'''
proc fixtureTest() =
  selfTest()
  var dir=openHome(paramStr(1).cstring)
  require(dir>=0,"fixture directory")
  defer: dir.closeFd()
  publish(dir,appsLeaf,".break-apps.","first")
  var saved=readOwned(dir,appsLeaf,maxState,true)
  require(saved.data=="first","readback")
  var rejected=false
  try: publish(dir,appsLeaf,".break-apps.","second")
  except ValueError: rejected=true
  require(rejected,"no-replace")
  publish(dir,appsLeaf,".break-apps.","second",addr saved.id)
  rejected=false
  try: remove(dir,appsLeaf,saved)
  except ValueError: rejected=true
  require(rejected,"stale identity")
  saved=readOwned(dir,appsLeaf,maxState,true)
  remove(dir,appsLeaf,saved)
  require(not present(dir,appsLeaf),"retirement")
  let env = @["PATH=/usr/bin:/bin","LC_ALL=C"]
  var descriptors:array[2,cint]
  require(pipe(descriptors)==0,"cancel pipe")
  defer:
    discard posix.close(descriptors[0])
    discard posix.close(descriptors[1])
  var called=false
  let callback:ReadyCallback = proc(alive:Cancelled) =
    require(alive(),"renderer was not alive at readiness")
    called=true
  let code="import sys,time; assert sys.stdin.buffer.read()==b'fixture'; sys.stdout.write('R'); sys.stdout.flush(); time.sleep(.3)"
  let good=runReadyChild(@["/usr/bin/python3","-I","-B","-c",code],env,"fixture",nowMs()+3000,descriptors[0],callback)
  require(good.status==0 and good.acknowledged and good.cleanupProven and called,"renderer readiness")
  called=false
  let bad=runReadyChild(@["/usr/bin/python3","-I","-B","-c","import sys; sys.stdin.buffer.read(); print('invalid')"],env,"fixture",nowMs()+3000,descriptors[0],callback)
  require(bad.status!=0 and not called and bad.cleanupProven,"invalid renderer readiness")
  let cancel:ReadyCallback = proc(alive:Cancelled) =
    require(alive(),"renderer exited before cancellation")
    var byteValue='x'
    require(posix.write(descriptors[1],addr byteValue,1)==1,"cancel event")
  let stopped=runReadyChild(@["/usr/bin/python3","-I","-B","-c",code],env,"fixture",nowMs()+3000,descriptors[0],cancel)
  require(stopped.cancelled and stopped.cleanupProven and stopped.status==0,"renderer cancellation")
  # A cancellation already queued must not dispatch another child.
  called=false
  let pending=runReadyChild(@["/usr/bin/python3","-I","-B","-c",code],env,"fixture",nowMs()+3000,descriptors[0],callback)
  require(pending.cancelled and pending.cleanupProven and not called,"pre-dispatch cancellation")
fixtureTest()
'''
            (work / 'source.nim').write_text(rendered_path_text(fixture))
            child_fixture = strict_native_build(compiler, work, 'tomat-overlay')
            state = work / 'state'
            state.mkdir(mode=0o700)
            outcome = subprocess.run([str(child_fixture), str(state)], env=compiler.environment(work),
                                     cwd=work, capture_output=True, timeout=12)
            self.assertEqual(outcome.returncode, 0, outcome.stderr)
            self.assertEqual(list(state.iterdir()), [])

    def test_tomat_hook_native_artifact(self):
        from native_compile_fixture import strict_native_build
        if os.uname().machine != 'x86_64' or any(
                shutil.which(tool) != '/usr/bin/' + tool for tool in ('nim', 'gcc', 'pkg-config')):
            self.skipTest('requires packaged amd64 native toolchain in isolated guest')
        native = SEED / 'scripts/native'
        spec = importlib.util.spec_from_file_location('tomat_hook_build', native / 'build-waybar-run.py')
        compiler = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(compiler)
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            (work / 'source.nim').write_text(rendered_path_text(
                (native / 'labwc-tomat-hook.nim').read_text(encoding='utf-8')))
            for source, leaf in (
                ('tomat_hook_toml.cpp', 'tomat_hook_toml.cpp'),
                ('hardware/child_runner.nim', 'child_runner.nim'),
                ('core/serialization.nim', 'native_serialization.nim'),
            ):
                shutil.copyfile(native / source, work / leaf)
            release = strict_native_build(compiler, work, 'tomat-hook')
            compiler.verify_elf(release, 'amd64', 'tomat-hook')
            compiler.executable_admission_smoke(release, work, 'tomat-hook')
            result = subprocess.run([str(release), '--installer-self-test'],
                                    env=compiler.environment(work), capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, b'')
            # Exercise the actual bounded child transport with a full-sized
            # binary input frame, short reads/writes and an early child exit.
            (work / 'source.nim').write_text(r'''
import child_runner
let env = @["PATH=/usr/bin:/bin", "LC_ALL=C"]
var frame = newString(65544)
for i in 0..<frame.len: frame[i] = char(i mod 251)
let result = runChild(@["/usr/bin/cat"], env, 1000, maximum=frame.len, input=frame)
if result.outcome != childExited or result.status != 0 or result.output != frame: quit(1)
let rejected = runChild(@["/usr/bin/cat"], env, 1000, maximum=1, input=frame, cleanupMs=400)
if rejected.outcome == childExited and rejected.status == 0: quit(2)
let closed = runChild(@["/usr/bin/false"], env, 1000, input=frame, cleanupMs=400)
if closed.outcome == childExited and closed.status == 0: quit(3)
''', encoding='utf-8')
            child_fixture = strict_native_build(compiler, work, 'tomat-hook')
            outcome = subprocess.run([str(child_fixture)], env=compiler.environment(work),
                                     capture_output=True, timeout=5)
            self.assertEqual(outcome.returncode, 0, outcome.stderr)

    def test_all_desktop_native_outputs_have_firstboot_admission(self):
        import ast
        import re
        from fixture_render import compiled_runtime_paths
        desktop = (SEED / 'scripts/desktop/components/target-assets.sh').read_text()
        publication = (SEED / 'scripts/common/modules/target-publication.sh').read_text()
        validation = (SEED / 'scripts/firstboot/04-validation.sh.tmpl').read_text()
        compiler = ast.parse((SEED / 'scripts/native/build-waybar-run.py').read_text())
        main = next(node for node in compiler.body if isinstance(node, ast.FunctionDef) and node.name == 'main')
        # Exercise only the assignment-only dispatcher with nounset and a
        # fresh environment, never staging or invoking the installer/compiler.
        expression = next(node.value for node in main.body if isinstance(node, ast.Assign)
                          and any(isinstance(target, ast.Name) and target.id == 'expected' for target in node.targets))
        self.assertIsInstance(expression, ast.Subscript)
        expected = ast.literal_eval(expression.value)
        contracts = {target.id: ast.literal_eval(node.value)
                     for node in compiler.body if isinstance(node, ast.Assign)
                     for target in node.targets if isinstance(target, ast.Name)
                     and target.id in ('APPEARANCE_CANDIDATES', 'CALENDAR_CANDIDATES', 'WEBAPP_CANDIDATES', 'HARDWARE_OWNERS')}
        appearance = contracts['APPEARANCE_CANDIDATES']
        calendar = contracts['CALENDAR_CANDIDATES']
        webapp = contracts['WEBAPP_CANDIDATES']
        hardware = contracts['HARDWARE_OWNERS']
        owner_groups = (set(expected), set(appearance), set(calendar), set(webapp), set(hardware), {'help-gtk'})
        self.assertEqual(sum(map(len, owner_groups)), len(set.union(*owner_groups)))
        expected.update({owner: '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-appearance-candidates/' + leaf
                         for owner, leaf in appearance.items()})
        expected.update({owner: '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-calendar-candidates/' + entry[1]
                         for owner, entry in calendar.items()})
        expected.update({owner: ('__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/' if owner == 'webapp-runtime'
                                 else '__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/') + entry[1]
                         for owner, entry in webapp.items()})
        expected.update(hardware)
        expected['help-gtk'] = '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-help-gtk'
        # Every declared publisher owner must have a compiler destination
        # and (except the retention library) a loader probe.
        first_case = publication.split('installer_compile_native_helper() (', 1)[1]
        first_case = first_case.split("    *) installer_fatal 'unknown native helper build owner'", 1)[0]
        arms = re.findall(r'^    ([a-z0-9-]+(?:\|[a-z0-9-]+)*)\)$', first_case, re.M)
        owners = [owner for arm in arms for owner in arm.split('|')]
        self.assertEqual(len(owners), len(set(owners)))
        self.assertEqual(set(owners), set(expected))
        smoke = next(node for node in compiler.body if isinstance(node, ast.FunctionDef)
                     and node.name == 'executable_admission_smoke')
        smoke_expected = next(node.value for node in smoke.body if isinstance(node, ast.Assign)
                              and any(isinstance(target, ast.Name) and target.id == 'expected'
                                      for target in node.targets))
        self.assertIsInstance(smoke_expected, ast.Subscript)
        self.assertEqual(set(ast.literal_eval(smoke_expected.value)),
                         set(expected) - {'timeshift-retention'})
        dispatch = publication.split('installer_compile_native_helper() (', 1)[1].split('  native_reference=', 1)[0]
        self.assertNotIn('mktemp', dispatch)
        self.assertNotIn('chroot', dispatch)
        dispatch = (
            'installer_target_context_init() { :; }\n'
            'installer_webapp_target_enabled() { return 0; }\n'
            + dispatch
            + '\nprintf "%s\\t%s\\t%s\\n" "$native_source" "$native_output" "$native_mode"\n'
        )
        env = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C',
               **{name.removeprefix('PATH_'): value for name, value in compiled_runtime_paths().items()}}
        kinds = re.findall(r'^[ \t]+installer_compile_native_helper ([a-z-]+) \|\| return', desktop, re.M)
        self.assertIn('tomat-surface', kinds)
        self.assertIn('tomat-overlay', kinds)
        self.assertNotIn('for menu_helper in labwc-tomat labwc-tomat-overlay', desktop)
        self.assertFalse((SEED / 'hooks/target/usr/local/libexec/desktop/labwc-tomat-overlay.tmpl').exists())
        check = validation.split('check_command desktop-native-artifacts ', 1)[1].split('\n\n', 1)[0]
        self.assertEqual(len(kinds), len(set(kinds)))
        for kind, destination in expected.items():
            with self.subTest(kind=kind):
                result = subprocess.run(['/bin/dash', '-eu', '-c', dispatch, 'dispatch', kind],
                                        env=env, capture_output=True, text=True, timeout=3)
                self.assertEqual(result.returncode, 0, result.stderr)
                source, output, mode = result.stdout.rstrip('\n').split('\t')
                self.assertTrue((SEED / source).is_file(), source)
                self.assertEqual(output, rendered_path_text(destination))
                expected_mode = ('0700' if kind == 'hardware-config' else
                                 '0644' if kind in appearance or kind in calendar or destination.endswith('.so')
                                 else '0755')
                self.assertEqual(mode, expected_mode)
                if kind in calendar:
                    self.assertEqual(source, 'scripts/native/' + calendar[kind][0])
                elif kind in webapp:
                    self.assertEqual(source, 'scripts/native/' + webapp[kind][0])
                if kind == 'help-gtk':
                    self.assertIn('check_command desktop-help-release desktop_help_release_matches', validation)
                    help_check = validation.split('desktop_help_release_matches() (', 1)[1].split('\n)', 1)[0]
                    self.assertIn('desktop_native_artifacts_matches ' + destination, help_check)
                elif kind == 'private-xwayland':
                    self.assertIn('check_command desktop-private-display-native desktop_native_artifacts_matches',
                                  validation)
                    private_check = validation.split('check_command desktop-private-display-native ', 1)[1].split(
                        '  check_command', 1)[0]
                    self.assertIn(destination, private_check)
                elif kind in ('ai-action', 'ai-model-info', 'ai-model-install-root',
                              'ai-coordinate', 'ai-llama-server'):
                    ai_check = validation.split('check_command desktop-ai-native-artifacts ', 1)[1].split(';;', 1)[0]
                    self.assertIn(destination, ai_check)
                elif kind in webapp:
                    webapp_check = validation.split('check_command desktop-webapps-native-runtime ', 1)[1].split('\n    for ', 1)[0]
                    self.assertIn(destination, webapp_check)
                elif kind in ('podman-crun', 'podman-serve', 'podman-network', 'podman-acquire'):
                    podman_check = validation.split('check_command podman-devops-native-adapters ', 1)[1].split('\nfi', 1)[0]
                    self.assertIn(destination, podman_check)
                elif kind.startswith('zram-'):
                    zram_check = validation.split('check_command zram-native-artifacts ', 1)[1].split('\n\n', 1)[0]
                    self.assertIn(destination, zram_check)
                elif kind == 'timeshift-retention':
                    retention_check = validation.split('check_command timeshift-native-retention ', 1)[1].split('\nfi', 1)[0]
                    self.assertIn(destination, retention_check)
                elif kind in kinds:
                    self.assertIn(destination, check)
        self.assertIn('check_absent_path desktop-retired-compat-owner ', validation)
        self.assertTrue(set(kinds) <= expected.keys())
        for leaf in ('tomat/overlay.css', 'waybar/brightness-status.json'):
            self.assertIn('__INSTALLER_PATH_DIR_ETC_SKEL_DESKTOP_CONFIG__/' + leaf, validation)
        for leaf in ('labwc-fuzzel-reference', 'labwc-main-menu-reference', 'labwc-brightness-control-reference'):
            self.assertIn('__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/' + leaf,
                          validation.split('for retired_desktop_path in', 1)[1].split('  do', 1)[0])

    def test_tomat_surface_gtk4_dependency_admission(self):
        compiler = SEED / 'scripts/native/build-waybar-run.py'
        spec = importlib.util.spec_from_file_location('tomat_abi_fixture', compiler)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        layer, gtk, wayland = 'libgtk4-layer-shell.so.0', 'libgtk-4.so.1', 'libwayland-client.so.0'

        def dynamic(*names):
            return '\n'.join(f' 0x0000000000000001 (NEEDED) Shared library: [{name}]' for name in names)

        self.assertEqual(module.tomat_surface_dynamic_dependencies(dynamic(layer, gtk, wayland)),
                         (layer, gtk, wayland))
        for names in ((gtk,), (gtk, layer), (wayland, layer, gtk),
                      (layer, gtk, 'libgtk-3.so.0'), (layer, gtk, 'libgdk-3.so.0'),
                      (layer, gtk, 'libgtk-layer-shell.so.0'), (layer, gtk, 'libluajit-5.1.so.2'),
                      (layer, gtk, gtk)):
            with self.subTest(names=names), self.assertRaises(ValueError):
                module.tomat_surface_dynamic_dependencies(dynamic(*names))
        with self.assertRaises(ValueError):
            module.tomat_surface_dynamic_dependencies(dynamic(layer, gtk) + '\n (RUNPATH) /tmp')


    def test_tomat_surface_production_compiler_and_elf(self):
        import platform
        from native_compile_fixture import strict_native_build

        if any(shutil.which(tool) != '/usr/bin/' + tool for tool in ('nim', 'gcc', 'pkg-config')):
            self.skipTest('requires packaged native build tools in isolated guest')
        arch = {'x86_64': 'amd64', 'aarch64': 'arm64'}.get(platform.machine())
        if arch is None:
            self.skipTest('unsupported native installer architecture')
        native = SEED / 'scripts/native'
        spec = importlib.util.spec_from_file_location('tomat_surface_build',
                                                      native / 'build-waybar-run.py')
        compiler = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(compiler)
        with tempfile.TemporaryDirectory(prefix='tomat-surface-native-') as name:
            work = Path(name)
            source = (native / 'labwc-tomat-surface.nim').read_text(encoding='utf-8')
            (work / 'source.nim').write_text(rendered_path_text(source), encoding='utf-8')
            for leaf in ('tomat_surface_gtk4.c', 'tomat_surface_gtk4.h'):
                shutil.copyfile(native / leaf, work / leaf)
            release = strict_native_build(compiler, work, 'tomat-surface')
            compiler.verify_elf(release, arch, 'tomat-surface')

    def test_tomat_restricted_policy_production_evaluator(self):
        import platform
        import pwd
        from native_compile_fixture import strict_native_build

        if platform.machine() != 'x86_64' or any(
                shutil.which(tool) != '/usr/bin/' + tool for tool in ('nim', 'gcc', 'pkg-config')):
            self.skipTest('requires packaged amd64 native toolchain in isolated guest')
        native = SEED / 'scripts/native'
        spec = importlib.util.spec_from_file_location('tomat_policy_build', native / 'build-waybar-run.py')
        compiler = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(compiler)
        policy = SEED / 'hooks/target/etc/labwc/managed-tomat'
        first = (policy / 'tomat.lua').read_bytes()
        second = (policy / 'overlay.lua').read_bytes()
        with tempfile.TemporaryDirectory(prefix='tomat-policy-native-') as name:
            work = Path(name)
            work.chmod(0o755)
            shutil.copyfile(native / 'labwc-tomat-config.nim', work / 'source.nim')
            for leaf in ('tomat_config_eval.c', 'tomat_config_eval.h'):
                shutil.copyfile(native / leaf, work / leaf)
            binary = strict_native_build(compiler, work, 'tomat-config')
            compiler.verify_elf(binary, 'amd64', 'tomat-config')
            identity = {}
            if os.getuid() == 0:
                account = pwd.getpwnam('nobody')
                identity = dict(user=account.pw_uid, group=account.pw_gid, extra_groups=[])
            binary.chmod(0o755)

            def invoke(a=first, b=second, phase='break', payload=None):
                if payload is None:
                    payload = struct.pack('<II', len(a), len(b)) + a + b
                return subprocess.run([str(binary), phase], input=payload, cwd=work,
                                      env=compiler.environment(work), capture_output=True,
                                      timeout=5, **identity)

            def accepted(result, apps, title):
                self.assertEqual(result.returncode, 0, result.stderr)
                expected = bytes((1, 1, 1, 1, 1, len(apps)))
                expected += b''.join(app.encode().ljust(65, b'\0') for app in apps)
                expected += b'\0' * (65 * (2 - len(apps)))
                expected += title.encode().ljust(129, b'\0')
                self.assertEqual(result.stdout, expected)

            accepted(invoke(), ['calix', 'agenda'], 'Break')
            accepted(invoke(phase='long-break'), ['calix', 'agenda'], 'Long break')
            for selection, apps in ((b'{}', []), (b'{"future-app"}', ['future-app'])):
                changed = first.replace(b'{ "calix", "agenda" }', selection)
                accepted(invoke(changed), apps, 'Break')
            for invalid in (b'{[2]="calix"}', b'{"calix","calix"}', b'{"a","b","c"}',
                            b'{"../calix"}', b'{false}', b'{[1.5]="calix"}'):
                with self.subTest(selection=invalid):
                    result = invoke(first.replace(b'{ "calix", "agenda" }', invalid))
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertEqual(result.stdout, b'')
            for malformed in (b'\x1bLJ\x02', b'return os.execute("false")',
                              b'while true do end', b'return {}, {}',
                              first.replace(b'overlay = true', b'overlay = 1'),
                              first.replace(b'overlay = true', b'overlay = true, unknown = true')):
                with self.subTest(policy=malformed[:80]):
                    result = invoke(malformed)
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertEqual(result.stdout, b'')
            for malformed in (second.replace(b'show_countdown = true', b'show_countdown = false'),
                              second.replace(b'"Break"', b'"\xff"'),
                              second.replace(b'"Break"', b'"' + b'x' * 129 + b'"')):
                result = invoke(b=malformed)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual(result.stdout, b'')
            # Even valid Lua comments must contain independently valid UTF-8.
            # The concatenated pair must not hide a split multibyte scalar.
            for a, b in ((first + b'\n--\xff', second),
                         (first + b'\n--\xc3', b'\xa9\n' + second),
                         (first, second + b'\n--\xed\xa0\x80')):
                result = invoke(a, b)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual(result.stdout, b'')
            result = invoke(payload=struct.pack('<II', 32769, 1))
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout, b'')

    def test_desktop_session_supervisor_production_compiler(self):
        import platform
        from fixture_render import rendered_path_text

        if any(shutil.which(tool) != '/usr/bin/' + tool for tool in ('nim', 'gcc', 'pkg-config')):
            self.skipTest('requires packaged native build tools in isolated guest')
        arch = {'x86_64': 'amd64', 'aarch64': 'arm64'}.get(platform.machine())
        if arch is None:
            self.skipTest('unsupported native installer architecture')
        native = SEED / 'scripts/native'
        spec = importlib.util.spec_from_file_location('desktop_session_build',
                                                      native / 'build-waybar-run.py')
        compiler = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(compiler)
        with tempfile.TemporaryDirectory(prefix='desktop-session-native-') as name:
            work = Path(name)
            for leaf, source in (
                    ('source.nim', 'labwc-session-supervisor.nim'),
                    ('desktop_picker_runtime.nim', 'desktop-picker-runtime.nim')):
                (work / leaf).write_text(rendered_path_text((native / source).read_text(encoding='utf-8')),
                                        encoding='utf-8')
            release = compiler.build(work, 'desktop-session')
            compiler.verify_elf(release, arch, 'desktop-session')
            compiler.executable_admission_smoke(release, work, 'desktop-session')

    def test_native_dispatcher_compiled_after_reference_validation(self):
        desktop = (SEED / 'scripts/desktop/components/target-assets.sh').read_text()
        self.assertNotIn('installer_run_target_setup scripts/desktop/waybar-menus.py', desktop)
        self.assertIn('installer_compile_native_helper waybar', desktop)
        for leaf in ('labwc-waybar-run', 'labwc-waybar-exec', 'labwc-waybar-events.tmpl',
                     'labwc-waybar-state', 'labwc-waybar-battery', 'labwc-panel-run',
                     'labwc-terminal', 'labwc-power-profile-menu'):
            self.assertFalse(any(line.startswith('  desktop_stage_role_asset ')
                                 and line.split()[1].endswith('/' + leaf)
                                 for line in desktop.splitlines()), leaf)
        self.assertNotIn('desktop_promote_waybar_native', desktop)
        common = (SEED / 'scripts/common/modules/target-publication.sh').read_text()
        self.assertIn('native_build_budget=300', common)
        self.assertIn('[ "$native_kind" != help-gtk ] || native_build_budget=420', common)
        self.assertIn('installer_run_bounded "$native_build_budget" installer_exec_logged "$native_log_dir/build.log"', common)
        self.assertIn('mktemp -d "$native_parent/installer-native-log.XXXXXX"', common)
        self.assertIn('rm -rf -- "$native_log_dir"', common)
        self.assertNotIn('"$native_host/build.log"', common)
        self.assertIn('installer_asset_batch_add stdin "$native_source" "$native_output" "$native_mode"', common)
        compiler = (SEED / 'scripts/native/build-waybar-run.py').read_text()
        self.assertIn("'--skipUserCfg:on'", compiler)
        self.assertIn('verify_elf(release, arch, kind)', compiler)
        self.assertIn('"$native_stage/reference.py" 0600', common)
        self.assertIn('"$native_stage/status-contract.json" 0600', common)
        self.assertIn('"$native_stage/menu-validation.py" 0600', common)
        self.assertNotIn('checked_file(output)', compiler)
        self.assertLess(compiler.index('count = validator.validate('),
                        compiler.index('restored = restore_release('))

    def test_waybar_events_uses_header_owned_callbacks(self):
        source = (SEED / 'scripts/native/labwc-waybar-events.nim').read_text()
        self.assertIn('G_CALLBACK(callback)', source)
        self.assertIn('watchClosed(connection, connectionClosed)', source)
        self.assertNotIn('cast[GCallback]', source)
        self.assertIn('variantSignature(value)', source)
        self.assertIn('variantString(item, addr size)', source)
        compiler = (SEED / 'scripts/native/build-waybar-run.py').read_text()
        self.assertIn("add('config:' + name, checked_file(path", compiler)

    def test_release_smoke_uses_only_rejected_invocations(self):
        compiler = SEED / 'scripts/native/build-waybar-run.py'
        spec = importlib.util.spec_from_file_location('release_smoke_fixture', compiler)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        work = Path('/fixture')
        executable = work / 'release'
        cases = {'waybar': 1, 'waybar-status': 1, 'waybar-state': 1,
                 'terminal': 1, 'brightness': 1, 'tomat-config': 2, 'waybar-state-writer': 1, 'power-profile-menu': 64,
                 'waybar-battery': 2, 'waybar-events': 2, 'output-monitor': 2,
                 'panel-supervisor': 2, 'greeter-client': 1, 'hardware-lease': 2}
        for kind, expected in cases.items():
            with self.subTest(kind=kind), mock.patch.object(module.subprocess, 'run') as run:
                run.return_value = subprocess.CompletedProcess([], expected, b'', b'')
                module.executable_admission_smoke(executable, work, kind)
                self.assertEqual(run.call_args_list[0].args[0],
                                 [str(executable), '--execute' if kind == 'terminal' else '--installer-invalid-argument'])
                self.assertEqual(run.call_args_list[0].kwargs['timeout'], 5)
                self.assertEqual(run.call_count, 2 if kind == 'greeter-client' else 1)
                run.return_value = subprocess.CompletedProcess([], 0, b'', b'')
                with self.assertRaises(ValueError):
                    module.executable_admission_smoke(executable, work, kind)
                run.return_value = subprocess.CompletedProcess([], expected, b'unexpected', b'')
                with self.assertRaises(ValueError):
                    module.executable_admission_smoke(executable, work, kind)
        common = (SEED / 'scripts/common/modules/target-publication.sh').read_text()
        self.assertIn('required native helper build failed', common)
        self.assertIn('no runtime fallback', common)
        self.assertIn('native_build_status=$?', common)
        self.assertNotIn('retaining installed fallback', common)
        self.assertNotIn('caller fallback remains available', common)
        source = compiler.read_text()
        self.assertLess(source.index('executable_admission_smoke(release, work, kind)'),
                        source.index('retain_release(work, key, release)\n    release.chmod'))

    def test_main_fresh_compile_retains_release_with_three_arg_signature(self):
        compiler = SEED / 'scripts/native/build-waybar-run.py'
        spec = importlib.util.spec_from_file_location('main_retain_release_fixture', compiler)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        expected_dest = '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/zram-config'
        with tempfile.TemporaryDirectory(prefix='native-main-test.') as tmp:
            fake_tmp = Path(tmp).resolve()
            work = fake_tmp / 'installer-native-helper.fixture'
            work.mkdir(mode=0o700)
            release = work / 'release'
            release.write_bytes(b'\x7fELF')
            release.chmod(0o700)
            fake_stat = types.SimpleNamespace(
                st_mode=stat.S_IFDIR | 0o700,
                st_uid=0,
                st_gid=0,
            )
            orig_lstat = Path.lstat

            def fake_lstat(path_self):
                if path_self == work:
                    return fake_stat
                return orig_lstat(path_self)

            for second_fp, should_retain in (('a' * 64, True), ('b' * 64, False)):
                release.chmod(0o700)
                with self.subTest(second_fp=second_fp), \
                        mock.patch.object(module, '__file__', str(work / 'build-waybar-run.py')), \
                        mock.patch.object(module.sys, 'argv', ['build-waybar-run.py', 'zram-config', expected_dest]), \
                        mock.patch.object(module.os, 'getuid', return_value=0), \
                        mock.patch.object(module.os, 'geteuid', return_value=0), \
                        mock.patch.object(module, 'Path', side_effect=lambda *a: fake_tmp if a == ('/tmp',) else Path(*a)), \
                        mock.patch.object(Path, 'lstat', autospec=True, side_effect=fake_lstat), \
                        mock.patch.object(module, 'native_architecture', return_value='amd64'), \
                        mock.patch.object(module, 'prepare_native_inputs', return_value=None), \
                        mock.patch.object(module, 'input_fingerprint', return_value=('i' * 64, 'i' * 64)), \
                        mock.patch.object(module, 'native_pkgconfig', return_value=[]), \
                        mock.patch.object(module, 'TRANSFER_ABI_PACKAGES', {'zram-config': ()}), \
                        mock.patch.object(module, 'fingerprint', side_effect=['a' * 64, second_fp]), \
                        mock.patch.object(module, 'restore_release', return_value=None), \
                        mock.patch.object(module, 'build', return_value=release), \
                        mock.patch.object(module, 'verify_elf'), \
                        mock.patch.object(module, 'executable_admission_smoke'), \
                        mock.patch.object(module, 'zram_executable_smoke'), \
                        mock.patch.object(module, 'retain_release') as retain:
                    module.main()
                    if should_retain:
                        retain.assert_called_once_with(work, 'a' * 64, release)
                    else:
                        retain.assert_not_called()
                    self.assertEqual(stat.S_IMODE(release.stat().st_mode), 0o644)

    def test_tomat_hook_loader_admission_includes_pure_self_test(self):
        compiler = SEED / 'scripts/native/build-waybar-run.py'
        spec = importlib.util.spec_from_file_location('tomat_hook_admission_fixture', compiler)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        work = Path('/fixture')
        executable = work / 'release'
        invalid = subprocess.CompletedProcess([], 2, b'', b'')
        for kind in ('tomat-hook', 'tomat-surface', 'tomat-watch', 'tomat-overlay'):
            for status, stdout, stderr in ((0, b'', b''), (1, b'', b''), (0, b'bad', b''),
                                           (0, b'', b'bad')):
                with self.subTest(kind=kind, status=status, stdout=stdout, stderr=stderr), \
                        mock.patch.object(module.subprocess, 'run') as run:
                    run.side_effect = [invalid, subprocess.CompletedProcess([], status, stdout, stderr)]
                    if status or stdout or stderr:
                        with self.assertRaises(ValueError):
                            module.executable_admission_smoke(executable, work, kind)
                    else:
                        module.executable_admission_smoke(executable, work, kind)
                    self.assertEqual([call.args[0] for call in run.call_args_list], [
                        [str(executable), '--installer-invalid-argument'],
                        [str(executable), '--installer-self-test']])
                    self.assertTrue(all(call.kwargs['timeout'] == 5 for call in run.call_args_list))

    def test_hardware_lease_waiter_is_profile_gated_and_confined(self):
        installer = (SEED / 'scripts/common/hardware-tuning.sh').read_text()
        self.assertLess(installer.index('if [ -z "$hardware_vendors" ]'),
                        installer.index('installer_compile_native_helper hardware-lease'))
        policy = (SEED / 'hooks/target/etc/apparmor.d/common/hardware-tuning').read_text()
        client = policy.split('profile hardware-tuning-client ', 1)[1].split('\n}', 1)[0]
        self.assertIn('hardware-tuning-lease-wait rix,', client)
        self.assertNotIn('hardware-tuning-lease-wait ux,', policy)

    @unittest.skipUnless(shutil.which('nim') == '/usr/bin/nim' and shutil.which('gcc'),
                         'native compiler required in the isolated guest')
    def test_native_hardware_lease_waiter_holds_connection_and_closes_extra_fds(self):
        compiler = SEED / 'scripts/native/build-waybar-run.py'
        spec = importlib.util.spec_from_file_location('hardware_lease_fixture', compiler)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        source = SEED / 'scripts/native/hardware-tuning-lease-wait.nim'
        with tempfile.TemporaryDirectory(prefix='hardware-lease-native-') as name:
            work = Path(name)
            (work / 'source.nim').write_text(source.read_text())
            executable = module.build(work, 'hardware-lease')
            arch = {'x86_64': 'amd64', 'aarch64': 'arm64'}[module.platform.machine()]
            module.verify_elf(executable, arch, 'hardware-lease')
            module.lease_wait_smoke(executable, work)
            for args in ([], ['-1'], ['1'], ['3x'], ['2147483648']):
                result = subprocess.run([str(executable), *args], env=module.environment(work), timeout=5)
                self.assertEqual(result.returncode, 2)
            for stop in ('eof', 'data', 'signal'):
                with self.subTest(stop=stop):
                    left, right = socket.socketpair()
                    reader, writer = os.pipe()
                    process = None
                    try:
                        process = subprocess.Popen([str(executable), str(left.fileno())],
                            pass_fds=(left.fileno(), writer), env=module.environment(work))
                        left.close()
                        os.close(writer)
                        writer = None
                        poller = select.poll()
                        poller.register(reader, select.POLLIN | select.POLLHUP)
                        self.assertTrue(poller.poll(2000), 'extra descriptor was retained')
                        self.assertEqual(os.read(reader, 1), b'')
                        with self.assertRaises(subprocess.TimeoutExpired):
                            process.wait(timeout=.05)
                        if stop == 'eof':
                            right.shutdown(socket.SHUT_WR)
                        elif stop == 'data':
                            right.sendall(b'x')
                        else:
                            process.terminate()
                        status = process.wait(timeout=5)
                        self.assertEqual(status, -15 if stop == 'signal' else 1)
                        right.settimeout(2)
                        # Read EOF after the waiter exits (unexpected data may
                        # yield ECONNRESET on a stream with unread input).
                        try:
                            self.assertEqual(right.recv(1), b'')
                        except ConnectionResetError:
                            self.assertEqual(stop, 'data')
                    finally:
                        left.close()
                        right.close()
                        os.close(reader)
                        if writer is not None:
                            os.close(writer)
                        if process is not None and process.poll() is None:
                            process.kill()
                            process.wait(timeout=5)

            # Exercise a still-running real pidfd as well as an exited one.
            # The native helper never receives a numeric PID or opens a device.
            parent = subprocess.Popen([sys.executable, '-I', '-c', 'import sys; sys.stdin.buffer.read(1)'],
                                      stdin=subprocess.PIPE, env=module.environment(work))
            pidfd = waiter = None
            try:
                pidfd = os.pidfd_open(parent.pid)
                waiter = subprocess.Popen([str(executable), '--parent', str(pidfd)],
                                          pass_fds=(pidfd,), env=module.environment(work))
                with self.assertRaises(subprocess.TimeoutExpired):
                    waiter.wait(timeout=.1)
                parent.stdin.close()
                parent.wait(timeout=5)
                self.assertEqual(waiter.wait(timeout=5), 0)
            finally:
                if pidfd is not None:
                    os.close(pidfd)
                if waiter is not None and waiter.poll() is None:
                    waiter.kill()
                    waiter.wait(timeout=5)
                if parent.poll() is None:
                    parent.kill()
                    parent.wait(timeout=5)
                parent.stdin.close()

    @unittest.skipUnless(shutil.which('nim') == '/usr/bin/nim' and shutil.which('gcc'),
                         'native compiler required in the isolated guest')
    def test_native_greeter_supervisor_advisory_helpers_and_exact_handoff(self):
        compiler = SEED / 'scripts/native/build-waybar-run.py'
        spec = importlib.util.spec_from_file_location('greeter_native_fixture', compiler)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        source = rendered_path_text((SEED / 'scripts/native/labwc-greeter-client.nim').read_text())
        # The reader is retained until the common finally block, not closed
        # on successful or deferred readiness.
        self.assertEqual(source.count('posix.close(reader)'), 1)
        with tempfile.TemporaryDirectory(prefix='native-greeter-fixture-') as name:
            work = Path(name)
            watcher, power, greeter = (work / leaf for leaf in ('watcher', 'power', 'greeter'))
            owner = work / 'owner'
            record = work / 'argv'
            pids = work / 'pids'
            # No real greeter or Wayland service, only private inert children.
            watcher.write_text('#!/bin/sh\n[ "$LABWC_GREETER_OWNER_PID" = "$PPID" ] || exit 9\n'
                               'printf "%s\\n" "$$" >> "$FIXTURE_PIDS"\n'
                               'printf "%s\\n" "$LABWC_GREETER_OWNER_PID" > "$FIXTURE_OWNER"\n'
                               'printf ready; printf "\\n"\n'
                               'exec /bin/sleep 30\n')
            power.write_text('#!/bin/sh\nprintf "%s\\n" "$$" >> "$FIXTURE_PIDS"\nexec /bin/sleep 30\n')
            greeter.write_text('#!/bin/sh\n[ -z "${DISPLAY+x}" ] && [ -z "${XAUTHORITY+x}" ] && '
                               '[ -z "${LABWC_GREETER_OWNER_PID+x}" ] || exit 99\n'
                               'printf "%s\\0" "$@" > "$FIXTURE_RECORD"\n'
                               'if [ "$FIXTURE_HOLD" = yes ]; then exec /bin/sleep 30; fi\nexit 23\n'.replace('\\$', '$'))
            for old, path in (('/usr/local/libexec/labwc-greeter-output', watcher),
                              ('/usr/local/libexec/labwc-greeter-power', power),
                              ('/usr/bin/gtkgreet', greeter)):
                source = source.replace(json.dumps(old), json.dumps(str(path)))
                path.chmod(0o700)
            (work / 'source.nim').write_text(source)
            executable = module.build(work, 'greeter-client')
            arch = {'x86_64': 'amd64', 'aarch64': 'arm64'}[module.platform.machine()]
            module.verify_elf(executable, arch, 'greeter-client')
            env = dict(module.environment(work), LABWC_GREETER_SESSION_COMMAND='session "literal"; not a shell',
                       FIXTURE_RECORD=str(record), FIXTURE_OWNER=str(owner), FIXTURE_PIDS=str(pids),
                       FIXTURE_HOLD='no', DISPLAY='invalid', XAUTHORITY='invalid')
            def launch(**updates):
                return subprocess.Popen([str(executable)], env=dict(env, **updates), cwd=work,
                                        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            def complete(process, expected):
                try:
                    _, diagnostics = process.communicate(timeout=10)
                    self.assertEqual(process.returncode, expected, diagnostics)
                finally:
                    if process.poll() is None:
                        process.kill()
                        process.wait(timeout=5)
            first = launch()
            complete(first, 23)
            self.assertEqual(owner.read_text().strip(), str(first.pid))
            self.assertEqual(record.read_bytes().split(b'\0')[:-1],
                             [b'-s', b'/etc/greetd/gtkgreet.css', b'-c', b'session "literal"; not a shell'])
            for pid in pids.read_text().splitlines():
                with self.assertRaises(ProcessLookupError):
                    os.kill(int(pid), 0)
            watcher.unlink()
            power.unlink()
            record.unlink()
            complete(launch(), 23)
            self.assertTrue(record.exists())
            record.unlink()
            held = launch(FIXTURE_HOLD='yes')
            try:
                import time
                deadline = time.monotonic() + 5
                while not record.exists() and time.monotonic() < deadline:
                    time.sleep(.01)
                self.assertTrue(record.exists())
                held.terminate()
                complete(held, 143)
            finally:
                if held.poll() is None:
                    held.kill()
                    held.wait(timeout=5)

    @unittest.skipUnless(shutil.which('nim') == '/usr/bin/nim' and shutil.which('gcc'),
                         'native compiler required in the isolated guest')
    def test_native_greeter_session_owns_compositor_and_private_tree(self):
        import pwd
        import time
        compiler = SEED / 'scripts/native/build-waybar-run.py'
        spec = importlib.util.spec_from_file_location('greeter_session_fixture', compiler)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        source = rendered_path_text((SEED / 'scripts/native/labwc-greeter-client.nim').read_text())
        with tempfile.TemporaryDirectory(prefix='greeter-session-native-') as name:
            work = Path(name)
            work.chmod(0o755)
            identity = {}
            uid, gid = os.getuid(), os.getgid()
            if uid == 0:
                account = pwd.getpwnam('nobody')
                uid, gid = account.pw_uid, account.pw_gid
                identity = dict(user=uid, group=gid, extra_groups=[])
            runtime_base = work / 'runtime'
            runtime_base.mkdir(mode=0o755)
            runtime = runtime_base / str(uid)
            runtime.mkdir(mode=0o700)
            if identity: os.chown(runtime, uid, gid)
            compositor = work / 'compositor'
            compositor.write_text('#!/bin/sh\nprintf "%s\\0" "$@" > "$FIXTURE_RECORD"\n'
                                  'printf "%s\\n" "$" > "$FIXTURE_PID"\n'
                                  'if [ "$FIXTURE_HOLD" = yes ]; then exec /bin/sleep 30; fi\nexit 23\n')
            compositor.chmod(0o755)
            source = source.replace(json.dumps('/run/user'), json.dumps(str(runtime_base)))
            source = source.replace(json.dumps('/usr/bin/labwc'), json.dumps(str(compositor)))
            (work / 'source.nim').write_text(source)
            executable = module.build(work, 'greeter-session')
            arch = {'x86_64': 'amd64', 'aarch64': 'arm64'}[module.platform.machine()]
            module.verify_elf(executable, arch, 'greeter-session')
            module.executable_admission_smoke(executable, work, 'greeter-session')
            sentinel = work / 'sentinel'
            sentinel.write_text('must survive cleanup')
            def prepare():
                private = runtime / f'labwc-greeter.{uid}.abcdefgh'
                private.mkdir(mode=0o700)
                (private / 'config').mkdir(mode=0o700)
                (private / 'config/labwc').mkdir(mode=0o700)
                (private / 'config/link').symlink_to(sentinel)
                if identity:
                    for path in (private, private / 'config', private / 'config/labwc'):
                        os.chown(path, uid, gid)
                meta = private.stat()
                env = dict(module.environment(work), XDG_RUNTIME_DIR=str(runtime),
                           XDG_CONFIG_HOME=str(private / 'config'), HOME=str(private / 'home'),
                           DBUS_SESSION_BUS_ADDRESS='unix:path=' + str(private / 'no-session-bus'),
                           LABWC_SESSION_OWNER='greeter', LABWC_UPDATE_ACTIVATION_ENV='0',
                           GTK_USE_PORTAL='0', GIO_USE_PORTALS='0',
                           FIXTURE_RECORD=str(runtime / 'argv'), FIXTURE_PID=str(runtime / 'pid'))
                return private, [str(executable), private.name, str(meta.st_dev), str(meta.st_ino)], env
            private, argv, env = prepare()
            wrong = list(argv)
            wrong[-1] = str(int(argv[-1]) + 1)
            rejected = subprocess.run(wrong, env=env, cwd=work, capture_output=True,
                                      timeout=5, **identity)
            self.assertEqual(rejected.returncode, 1)
            self.assertTrue(private.exists())
            self.assertFalse((runtime / 'argv').exists())
            complete = subprocess.run(argv, env=dict(env, FIXTURE_HOLD='no'), cwd=work,
                                      capture_output=True, timeout=10, **identity)
            self.assertEqual(complete.returncode, 23, complete.stderr)
            self.assertFalse(private.exists())
            self.assertEqual(sentinel.read_text(), 'must survive cleanup')
            self.assertEqual((runtime / 'argv').read_bytes().split(b'\0')[:-1],
                             [b'-C', os.fsencode(private / 'config/labwc'), b'-S',
                              b'/usr/local/libexec/labwc-greeter-client'])
            (runtime / 'pid').unlink()
            private, argv, env = prepare()
            process = subprocess.Popen(argv, env=dict(env, FIXTURE_HOLD='yes'), cwd=work,
                                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, **identity)
            try:
                deadline = time.monotonic() + 5
                while not (runtime / 'pid').exists() and time.monotonic() < deadline:
                    time.sleep(.01)
                child = int((runtime / 'pid').read_text().strip())
                process.terminate()
                _, diagnostics = process.communicate(timeout=10)
                self.assertEqual(process.returncode, 143, diagnostics)
                self.assertFalse(private.exists())
                with self.assertRaises(ProcessLookupError):
                    os.kill(child, 0)
                self.assertEqual(sentinel.read_text(), 'must survive cleanup')
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=5)

    def test_native_dynamic_table_requires_eager_binding_without_search_override(self):
        compiler = SEED / 'scripts/native/build-waybar-run.py'
        spec = importlib.util.spec_from_file_location('native_dynamic_fixture', compiler)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)

        def verify(entries):
            data = b''.join(struct.pack('<qQ', tag, value) for tag, value in entries)
            module.verify_dynamic(io.BytesIO(data), 0, len(data))

        for binding in ((24, 0), (30, 8), (0x6ffffffb, 1)):
            with self.subTest(binding=binding):
                verify([binding, (0, 0)])
        for entries in ([(0, 0)], [(24, 0)], [(24, 0), (15, 1), (0, 0)],
                        [(24, 0), (29, 1), (0, 0)], [(30, 12), (0, 0)],
                        [(24, 0), (22, 0), (0, 0)]):
            with self.subTest(entries=entries), self.assertRaises(ValueError):
                verify(entries)
        for tag in (0x6ffffefa, 0x6ffffefb, 0x6ffffefc, 0x7ffffffd, 0x7fffffff):
            with self.subTest(tag=hex(tag)), self.assertRaises(ValueError):
                verify([(24, 0), (tag, 1), (0, 0)])
        with self.assertRaises(ValueError):
            module.verify_dynamic(io.BytesIO(b''), 0, 32)

    def test_package_plan_and_exact_archive(self):
        for suite, origin in (('forky', 'o=Debian,n=forky'),
                              ('trixie', 'o=Debian Backports,n=trixie-backports')):
            root = SEED.parent / suite
            common = next(line for line in (root / 'fragments/apt.cfg').read_text().splitlines()
                          if line.startswith('d-i pkgsel/include string ')).split()[3:]
            core = {'nim', 'build-essential', 'gcc', 'libc6-dev', 'binutils', 'make',
                    'pkg-config', 'libffi-platypus-perl/' + suite}
            self.assertTrue(core <= set(common))
            for family in ('desktop', 'server'):
                policy = (root / 'hooks/target/etc/apt' / family / 'preferences.d/00-suite.pref').read_text()
                self.assertIn('Package: nim:any\nPin: release ' + origin, policy)
            for role in ('base', 'medium', 'full'):
                role_file = root / 'classes/class-select/role/desktop' / (role + '.cfg')
                packages = next(line for line in role_file.read_text().splitlines()
                                if line.startswith('d-i pkgsel/include string ')).split()[3:]
                self.assertIn('luajit', packages)
                self.assertIn('libglib2.0-dev', packages)
                self.assertIn('libudev-dev', packages)
                self.assertTrue(core <= set(common) | set(packages))
                self.assertFalse(core & set(packages), 'shared compiler duplicated in a role')

    def test_small_medium_full_share_install_and_native_session_stages(self):
        dispatch = (SEED / 'hooks/installer/class-dispatch.tsv').read_text()
        stages = {row[2]: row for line in dispatch.splitlines()
                  if (row := line.split('\t'))[0] == 'stage'}
        roles = {'role/desktop/' + tier for tier in ('base', 'medium', 'full')}
        for stage in ('desktop.storage', 'desktop.software', 'desktop.session'):
            self.assertEqual(set(stages[stage][1].split(',')), roles)
            self.assertEqual(stages[stage][3], 'late')
        self.assertEqual(stages['os.shared'][1], 'fragments/apt.cfg')
        self.assertIn('os.shared', stages['desktop.storage'][5].split(','))
        session = (SEED / 'scripts/desktop/labwc.sh').read_text()
        self.assertIn('  desktop_stage_target_assets\n', session)
        assets = (SEED / 'scripts/desktop/components/target-assets.sh').read_text()
        self.assertIn('  installer_compile_native_helper waybar || return $?\n', assets)
        self.assertIn('  installer_compile_native_helper waybar-status || return $?\n', assets)
        self.assertNotIn('desktop_stage_role_asset hooks/target/usr/local/libexec/desktop/labwc-waybar-exec ', assets)
        publication = (SEED / 'scripts/common/modules/target-publication.sh').read_text()
        self.assertIn('scripts/native/waybar-status-contract.json "$native_stage/status-contract.json" 0600', publication)
        self.assertFalse((SEED / 'hooks/target/usr/local/libexec/desktop/labwc-waybar-exec').exists())
        policy = (SEED / 'hooks/target/etc/apparmor.d/desktop/labwc-session').read_text()
        self.assertIn('local/libexec/labwc-waybar-exec} flags=(attach_disconnected)', policy)
        self.assertIn('__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-waybar-exec rix,', policy)
        # Regression: the installer parser reported conflicting x modifiers
        # in Waybar when its fixed inherited routes met the shared wildcard.
        profile = policy.split('profile waybar ', 1)[1].split('\n}', 1)[0]
        shared = (SEED / 'hooks/target/etc/apparmor.d/desktop/abstractions/session-client').read_text()
        broad_routes = (
            '__INSTALLER_PATH_DIR_USR_LOCAL__/{bin,sbin,libexec}/** rPx,',
            '__INSTALLER_PATH_DIR_USR__/bin/** rPix,',
        )
        for route in broad_routes:
            self.assertNotIn(route, profile)
            self.assertNotIn(route, shared)
            for consumer in ('crystal-dock', 'session-controls'):
                section = policy.split('profile ' + consumer + ' ', 1)[1].split('\n}', 1)[0]
                self.assertIn(route, section)
        self.assertIn('/bin/python3{,.[0-9]*} rix,', profile)
        self.assertIn('/bin/{env,test} rix,', profile)
        self.assertIn('/labwc-waybar-launcher-state rix,', profile)
        for helper in ('labwc-waybar-battery', 'labwc-waybar-events',
                       'labwc-waybar-menu', 'labwc-waybar-state', 'labwc-waybar-run'):
            self.assertIn('/' + helper + ' rPx -> ' + helper + ',', profile)


    def test_generated_fixed_argv_comparisons_are_exact_and_allocation_free(self):
        compiler = SEED / 'scripts/native/build-waybar-run.py'
        spec = importlib.util.spec_from_file_location('fixed_argv_fixture', compiler)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        self.assertEqual(module.fixed_argv_expression(()), '(args.len == 0)')
        self.assertEqual(module.fixed_argv_expression(('status', 'two words'), offset=1),
                         '(args.len == 3 and args[1] == "status" and args[2] == "two words")')
        self.assertEqual(module.fixed_argv_expression((), offset=1), '(args.len == 1)')
        with self.assertRaises(ValueError):
            module.fixed_argv_expression(('invalid' + chr(10) + 'word',))
        reference = module.load_status_contract(rendered_path_text(
            (SEED / 'scripts/native/waybar-status-contract.json').read_text()))
        generated = module.emit_status_contract(reference)
        self.assertEqual(generated.count('case args[0]'), 2)
        self.assertNotIn('args == @', generated)
        self.assertIn('if args.len == 0: return false', generated)

    @unittest.skipUnless(shutil.which('nim') == '/usr/bin/nim' and shutil.which('gcc'),
                         'packaged native compiler required in the isolated guest')
    def test_compiled_dispatcher_argument_parity(self):
        compiler = SEED / 'scripts/native/build-waybar-run.py'
        spec = importlib.util.spec_from_file_location('waybar_native_build_fixture', compiler)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        reference_path = (SEED / 'hooks/target/usr/local/libexec/desktop/labwc-waybar-run')
        source_path = SEED / 'scripts/native/labwc-waybar-run.nim'
        with tempfile.TemporaryDirectory(prefix='waybar-native-fixture-') as directory:
            work = Path(directory)
            reference = module.load_reference(rendered_path_text(reference_path.read_text()))
            (work / 'waybar_contract.nim').write_text(module.emit_contract(reference))
            (work / 'source.nim').write_text(rendered_path_text(source_path.read_text()))
            executable = module.build(work, 'waybar', test=True)
            arch = {'x86_64': 'amd64', 'aarch64': 'arm64'}[module.platform.machine()]
            module.verify_elf(executable, arch, 'waybar')
            self.assertGreater(module.parity(reference, executable, work), 0)


    @unittest.skipUnless(shutil.which('nim') == '/usr/bin/nim' and shutil.which('gcc'),
                         'packaged native compiler required in the isolated guest')
    def test_compiled_status_trampoline_argument_parity(self):
        compiler = SEED / 'scripts/native/build-waybar-run.py'
        spec = importlib.util.spec_from_file_location('waybar_status_build_fixture', compiler)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        reference_path = SEED / 'scripts/native/waybar-status-contract.json'
        source_path = SEED / 'scripts/native/labwc-waybar-exec.nim'
        with tempfile.TemporaryDirectory(prefix='waybar-status-native-fixture-') as directory:
            work = Path(directory)
            reference = module.load_status_contract(rendered_path_text(reference_path.read_text()))
            legacy = module.load_reference(rendered_path_text(
                (SEED / 'tests/fixtures/waybar-status-legacy-oracle.py').read_text()))
            self.assertEqual(reference.COMMANDS, legacy.COMMANDS)
            self.assertEqual(reference.DIRECT_COMMANDS, legacy.DIRECT_COMMANDS)
            self.assertEqual(reference.BLOCKED_ENVIRONMENT, legacy.BLOCKED_ENVIRONMENT)
            (work / 'status_contract.nim').write_text(module.emit_status_contract(reference))
            (work / 'source.nim').write_text(rendered_path_text(source_path.read_text()))
            executable = module.build(work, 'waybar-status', test=True)
            self.assertGreater(module.status_parity(reference, executable, work), 0)

    @unittest.skipUnless(shutil.which('nim') == '/usr/bin/nim' and shutil.which('gcc'),
                         'packaged native compiler required in the isolated guest')
    def test_native_marker_reader_rejects_unsafe_identity_and_metadata(self):
        compiler = SEED / 'scripts/native/build-waybar-run.py'
        spec = importlib.util.spec_from_file_location('waybar_state_build_fixture', compiler)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        source = SEED / 'scripts/native/labwc-waybar-state-read.nim'
        with tempfile.TemporaryDirectory(prefix='waybar-state-native-fixture-') as directory:
            work = Path(directory)
            (work / 'source.nim').write_text(rendered_path_text(source.read_text()))
            executable = module.build(work, 'waybar-state', test=True)
            runtime = work / 'runtime'
            runtime.mkdir(mode=0o700)
            markers = runtime / 'labwc-waybar-state'
            markers.mkdir(mode=0o700)
            invocation = 'a' * 32
            marker = markers / ('cpu-' + invocation + '.json')
            def status():
                result = subprocess.run([str(executable), str(runtime), 'cpu'],
                                        env=module.environment(work), capture_output=True,
                                        text=True, timeout=5, check=True)
                return json.loads(result.stdout)['class']
            self.assertEqual(status(), 'idle')
            marker.write_text(json.dumps({'version': 1, 'button': 'cpu',
                                          'id': invocation, 'uid': os.getuid()}))
            marker.chmod(0o600)
            self.assertEqual(status(), 'active')
            original = marker.read_text()
            valid = json.loads(original)
            for bad in ({**valid, 'id': 'b' * 32}, {**valid, 'version': True},
                        {**valid, 'uid': str(os.getuid())}):
                marker.write_text(json.dumps(bad))
                self.assertEqual(status(), 'idle')
            marker.write_text(original)
            alias = runtime / 'outside.json'
            marker.rename(alias)
            os.link(alias, marker)
            self.assertEqual(status(), 'idle')
            marker.unlink()
            alias.rename(marker)
            marker.write_text('{"extra":' + '[' * 33 + '0' + ']' * 33 + ',' + original[1:])
            self.assertEqual(status(), 'idle')
            marker.write_text(original)
            marker.chmod(0o644)
            self.assertEqual(status(), 'idle')
            marker.chmod(0o600)
            other = markers / 'other.json'
            marker.rename(other)
            marker.symlink_to(other.name)
            self.assertEqual(status(), 'idle')
            marker.unlink()
            other.rename(marker)
            marker.write_text('x' * 4097)
            self.assertEqual(status(), 'idle')
            markers.chmod(0o755)
            self.assertEqual(status(), 'idle')

    @unittest.skipUnless(shutil.which('nim') == '/usr/bin/nim' and shutil.which('gcc')
                         and shutil.which('pkg-config'), 'native GIO toolchain required in the isolated guest')
    def test_native_marker_writer_owns_distinct_invocations_and_rejects_aliases(self):
        compiler = SEED / 'scripts/native/build-waybar-run.py'
        spec = importlib.util.spec_from_file_location('waybar_state_writer_fixture', compiler)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        native = SEED / 'scripts/native'
        with tempfile.TemporaryDirectory(prefix='native-marker-writer-') as name:
            work = Path(name)
            runtime = work / 'runtime'
            runtime.mkdir(mode=0o700)
            notify = work / 'systemctl'
            notify.write_text('#!/bin/sh\nprintf "%s\\n" "$@" >>"$TRACE"\n')
            notify.chmod(0o700)
            source = (native / 'labwc-waybar-state-read.nim').read_text()
            source = source.replace('__INSTALLER_PATH_DIR_USR__/bin/systemctl', str(notify))
            (work / 'source.nim').write_text(rendered_path_text(source))
            (work / 'desktop_picker_runtime.nim').write_text(rendered_path_text(
                (native / 'desktop-picker-runtime.nim').read_text()))
            executable = module.build(work, 'waybar-state-writer', test=True)
            env = dict(module.environment(work), TRACE=str(work / 'notifications'))
            first, second = 'a' * 32, 'b' * 32
            directory = runtime / 'labwc-waybar-state'
            one = directory / ('power-' + first + '.json')
            two = directory / ('power-' + second + '.json')
            def call(*args, expected=0):
                result = subprocess.run([str(executable), str(runtime), *args],
                                        env=env, cwd=work, capture_output=True,
                                        text=True, timeout=7)
                self.assertEqual(result.returncode, expected, result.stderr)
                return result.stdout
            self.assertEqual(json.loads(call('status', 'power'))['class'], 'idle')
            call('cleanup', 'power', first)
            self.assertFalse(directory.exists())
            call('start', 'power', first)
            info = one.stat()
            self.assertEqual(info.st_mode & 0o7777, 0o600)
            self.assertEqual(json.loads(one.read_text())['id'], first)
            call('start', 'power', first)
            self.assertEqual(one.stat().st_ino, info.st_ino)
            call('start', 'power', second)
            self.assertEqual(json.loads(call('status', 'power'))['class'], 'active')
            call('cleanup', 'power', first)
            self.assertFalse(one.exists())
            self.assertTrue(two.exists())
            self.assertEqual(json.loads(call('status', 'power'))['class'], 'active')
            one.symlink_to(two.name)
            call('start', 'power', first, expected=1)
            call('cleanup', 'power', first, expected=1)
            self.assertTrue(one.is_symlink())
            one.unlink()
            os.link(two, one)
            self.assertEqual(json.loads(call('status', 'power'))['class'], 'idle')
            call('cleanup', 'power', second, expected=1)
            one.unlink()
            call('cleanup', 'power', second)
            call('cleanup', 'power', second)
            self.assertEqual(json.loads(call('status', 'power'))['class'], 'idle')
            call('start', 'power', 'not-an-id', expected=1)
            self.assertEqual(list(directory.iterdir()), [])
            self.assertEqual((work / 'notifications').read_text().splitlines(),
                             ['--user', '--quiet', 'kill', '--kill-whom=main',
                              '--signal=RTMIN+8', 'waybar.service'] * 5)

    def test_native_marker_reader_has_only_read_only_policy(self):
        assets = (SEED / 'scripts/desktop/components/target-assets.sh').read_text()
        self.assertIn('  installer_compile_native_helper waybar-state || return $?\n', assets)
        self.assertIn('  installer_compile_native_helper waybar-state-writer || return $?\n', assets)
        self.assertNotIn('labwc_waybar_state.py', assets)
        target = SEED / 'hooks/target/usr/local'
        self.assertFalse((target / 'lib/desktop/python3/dist-packages/labwc_waybar_state.py').exists())
        self.assertFalse((target / 'libexec/desktop/labwc-waybar-state').exists())
        publication = (SEED / 'scripts/common/modules/target-publication.sh').read_text()
        self.assertNotIn('waybar-state-writer) native_reference=', publication)
        policy = (SEED / 'hooks/target/etc/apparmor.d/desktop/desktop-wrappers.tmpl').read_text()
        profile = policy.split('profile labwc-waybar-state-read ', 1)[1].split('\n}', 1)[0]
        self.assertIn('labwc-waybar-state/*.json r,', profile)
        self.assertNotIn(' rw', profile)
        self.assertNotIn('systemctl', profile)
        self.assertNotIn('wrapper-python', profile)

    def test_native_logging_workspace_does_not_pollute_closed_input_inventory(self):
        compiler = SEED / 'scripts/native/build-waybar-run.py'
        spec = importlib.util.spec_from_file_location('native_log_inventory_fixture', compiler)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory(prefix='native-log-inventory-') as name:
            root = Path(name)
            work = root / 'installer-native-helper.fixture'
            work.mkdir(mode=0o700)
            log = root / 'installer-native-log.fixture'
            log.mkdir(mode=0o700)
            names = module.native_input_names(work, 'zram-config')
            for leaf in names:
                (work / leaf).write_bytes(b'fixture')
            (log / 'build.log').write_bytes(b'diagnostic')
            (log / 'build.log.stream.fixture').mkdir(mode=0o700)
            self.assertEqual(module.native_input_names(work, 'zram-config'), names)
            # Negative control: exactly the layout that aborted the real install.
            leaked = work / 'build.log.stream.fixture'
            leaked.mkdir(mode=0o700)
            with self.assertRaisesRegex(ValueError, 'indirect or nonregular native build input'):
                module.native_input_names(work, 'zram-config')
            leaked.rmdir()
            (work / 'undeclared.c').write_bytes(b'fixture')
            with self.assertRaisesRegex(ValueError, 'undeclared native build input'):
                module.native_input_names(work, 'zram-config')

    def test_native_cache_recipe_does_not_reject_its_own_validation_literals(self):
        compiler = (SEED / 'scripts/native/build-waybar-run.py').read_text()
        self.assertNotIn('__THEME_', compiler)
        self.assertIn("(b'__' + b'THEME_')", compiler)

    def test_native_cpu_signature_requires_homogeneous_complete_features(self):
        compiler = SEED / 'scripts/native/build-waybar-run.py'
        spec = importlib.util.spec_from_file_location('native_cpu_fixture', compiler)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        def x86(number, features='sse2 avx2', model='142'):
            return ('processor: ' + str(number) + '\n'
                    'vendor_id: GenuineIntel\ncpu family: 6\nmodel: ' + model +
                    '\nstepping: 12\nflags: ' + features)
        first = x86(0)
        second = x86(1, 'avx2 sse2')
        expected = module.cpu_capability_signature(first, 'x86_64')
        self.assertIsNotNone(expected)
        self.assertEqual(module.cpu_capability_signature(first + '\n\n' + second, 'x86_64'), expected)
        self.assertIsNone(module.cpu_capability_signature(first + '\n\n' + x86(1, 'sse2'), 'x86_64'))
        self.assertIsNone(module.cpu_capability_signature(first + '\n\n' + x86(1, model='151'), 'x86_64'))
        self.assertIsNone(module.cpu_capability_signature('processor: 0', 'x86_64'))
        arm = ('processor: 0\nFeatures: fp asimd aes\nCPU implementer: 0x41\n'
               'CPU architecture: 8\nCPU variant: 0x0\nCPU part: 0xd03\nCPU revision: 4')
        self.assertIsNone(module.cpu_capability_signature(arm, 'aarch64'))
        with mock.patch.object(module.platform, 'system', return_value='Linux'), \
                mock.patch.object(module.platform, 'machine', return_value='aarch64'):
            with self.assertRaisesRegex(ValueError, 'amd64 required'):
                module.native_architecture()
            with self.assertRaisesRegex(ValueError, 'amd64 required'):
                module.compile_command(Path('/fixture'), 'waybar', 1)
        # Reject the architecture before reading even a nonexistent artifact.
        with self.assertRaisesRegex(ValueError, 'amd64 required'):
            module.verify_elf(Path('/fixture/not-read'), 'arm64', 'waybar')
        with mock.patch.object(module.platform, 'system', return_value='Linux'), \
                mock.patch.object(module.platform, 'machine', return_value='x86_64'):
            self.assertEqual(module.native_architecture(), 'amd64')

    def test_native_pkgconfig_inventory_and_invocation_cache(self):
        compiler = SEED / 'scripts/native/build-waybar-run.py'
        spec = importlib.util.spec_from_file_location('native_pkgconfig_fixture', compiler)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        work = Path('/fixture')
        self.assertEqual(module.NATIVE_PKGCONFIG['sandbox-supervisor'], ('glib-2.0', 'luajit'))
        self.assertEqual(module.NATIVE_PKGCONFIG['configured-supervisor'], ('glib-2.0', 'luajit'))
        self.assertNotIn('compat-cage-owner', module.NATIVE_PKGCONFIG)
        self.assertEqual(module.NATIVE_PKGCONFIG['hardware-client'], ('gio-unix-2.0',))
        self.assertEqual(module.NATIVE_PKGCONFIG['output-engine'], ('gio-unix-2.0', 'libudev'))
        # One version admission and one query per package/flag/workspace,
        # regardless of repeated preflight, cache-key and compilation reads.
        def probe(argv, **kwargs):
            if argv[1] == '--print-errors':
                return module.subprocess.CompletedProcess(argv, 0, stdout=b'', stderr=b'')
            return module.subprocess.CompletedProcess(argv, 0, stdout=argv[1].encode(), stderr=b'')

        with mock.patch.object(module.subprocess, 'run', side_effect=probe) as invoke:
            def query_count():
                return sum(call.args[0][1] != '--print-errors' for call in invoke.call_args_list)

            def version_count():
                return invoke.call_count - query_count()
            for _ in range(2):
                for flag in ('--modversion', '--cflags', '--libs'):
                    result = list(module.calendar_pkgconfig(work, 'calendar-popup', flag))
                    self.assertEqual(result, [('gtk4-layer-shell-0', flag.encode()),
                                              ('gtk4', flag.encode())])
            self.assertEqual(version_count(), 2)
            self.assertEqual(query_count(), 6)
            self.assertEqual(list(module.native_pkgconfig(work, 'sandbox-supervisor', '--libs')),
                             [('glib-2.0', b'--libs'), ('luajit', b'--libs')])
            self.assertEqual(list(module.native_pkgconfig(work, 'configured-supervisor', '--libs')),
                             [('glib-2.0', b'--libs'), ('luajit', b'--libs')])
            self.assertEqual(query_count(), 8)
            list(module.native_pkgconfig(Path('/another-fixture'), 'sandbox-supervisor', '--libs'))
            self.assertEqual(query_count(), 10)
            with self.assertRaises(ValueError):
                module.pkgconfig_output(work, 'glib-2.0', '--variable=prefix')

    def test_pkgconfig_reports_development_package_and_detected_version(self):
        compiler = SEED / 'scripts/native/build-waybar-run.py'
        spec = importlib.util.spec_from_file_location('native_pkgconfig_failure_fixture', compiler)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        work = Path('/fixture')
        failed = module.subprocess.CompletedProcess([], 1, stderr=b'Package sqlite3 not found')
        for detected, expected in (
                (failed, 'unavailable'),
                (module.subprocess.CompletedProcess([], 0, stdout=b'3.30.0\n', stderr=b''), '3.30.0')):
            with mock.patch.object(module.subprocess, 'run', side_effect=[failed, detected]):
                with self.assertRaisesRegex(ValueError, 'pkg-config detected ' + expected) as caught:
                    module.require_pkgconfig_version(work, 'sqlite3', '3.31')
                self.assertIn('Debian development package: libsqlite3-dev', str(caught.exception))
                self.assertIn('Package sqlite3 not found', str(caught.exception))
        error = module.subprocess.CompletedProcess([], 1, stderr=b'Package libudev not found')
        with mock.patch.object(module.subprocess, 'run', return_value=error):
            with self.assertRaisesRegex(ValueError, 'Debian development package: libudev-dev'):
                module.pkgconfig_output(work, 'libudev', '--libs')
        success = module.subprocess.CompletedProcess([], 0, stdout=b'-ludev\n',
                                                     stderr=b'warning: fixture notice\n')
        with mock.patch.object(module.subprocess, 'run', return_value=success), \
                mock.patch.object(module.sys.stderr, 'write') as warning, \
                mock.patch.object(module.sys.stderr, 'flush'):
            self.assertEqual(module.pkgconfig_output(work, 'libudev', '--libs'), b'-ludev\n')
            warning.assert_called_once_with('warning: fixture notice\n')

    def test_native_cache_authentication_rejects_tampering_and_wrong_identity(self):
        compiler = SEED / 'scripts/native/build-waybar-run.py'
        spec = importlib.util.spec_from_file_location('native_cache_fixture', compiler)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        key = 'a' * 64
        artifact = bytes(range(128))
        record = module.encode_cache(key, artifact)
        self.assertEqual(module.decode_cache(record, key), artifact)
        for candidate, identity in (
                (record[:-1] + b'x', key),
                (record, 'b' * 64),
                (record[:80], key)):
            with self.assertRaises(ValueError):
                module.decode_cache(candidate, identity)

    def test_local_cache_hit_fast_path_skips_redundant_writes(self):
        compiler = SEED / 'scripts/native/build-waybar-run.py'
        spec = importlib.util.spec_from_file_location('native_cache_fast_path_fixture', compiler)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        key = 'a' * 64
        work = Path('/fixture')
        release = mock.Mock()
        with mock.patch.object(module, 'private_cache_root') as root:
            module.retain_release(work, key, release, restored_from='local')
            root.assert_not_called()
            release.read_bytes.assert_not_called()

    def test_local_cache_hit_and_loader_fallback(self):
        compiler = SEED / 'scripts/native/build-waybar-run.py'
        spec = importlib.util.spec_from_file_location('native_cache_narrow_fixture', compiler)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        work = Path('/fixture')
        key = 'a' * 64
        artifact = bytes(range(128))
        record = module.encode_cache(key, artifact)
        with mock.patch.object(module, 'private_cache_root', return_value=work / 'local'), \
                mock.patch.object(module, 'read_private', return_value=record) as read, \
                mock.patch.object(module, 'atomic_bytes'), \
                mock.patch.object(module, 'verify_elf'):
            self.assertEqual(module.restore_release(work, 'zram-config', 'amd64', key),
                             (work / 'release', 'local'))
            read.assert_called_once_with(work / 'local' / key, module.MAX_CACHE_RECORD)
        release = mock.Mock()
        restored = (release, 'local')
        with mock.patch.object(module, 'executable_admission_smoke') as loader:
            self.assertEqual(module.admit_restored_release(restored, work, 'zram-config'), restored)
            loader.assert_called_once_with(release, work, 'zram-config')
            loader.side_effect = ValueError('incompatible loader')
            self.assertIsNone(module.admit_restored_release(restored, work, 'zram-config'))
            release.unlink.assert_called_once_with(missing_ok=True)
            loader.reset_mock()
            self.assertEqual(module.admit_restored_release(restored, work, 'timeshift-retention'), restored)
            loader.assert_not_called()

    def test_native_suite_identity_ignores_point_release_branding(self):
        compiler = SEED / 'scripts/native/build-waybar-run.py'
        spec = importlib.util.spec_from_file_location('native_cache_suite_fixture', compiler)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        first = b'ID=debian\nVERSION_CODENAME=trixie\nVERSION_ID=13\nPRETTY_NAME="Debian 13"\n'
        second = b'ID=debian\nVERSION_CODENAME=trixie\nVERSION_ID=13.2\nPRETTY_NAME="Debian 13.2"\n'
        self.assertEqual(module.suite_identity(first), module.suite_identity(second))
        self.assertNotEqual(module.suite_identity(first),
                            module.suite_identity(first.replace(b'trixie', b'forky')))
        for invalid in (b'ID=debian\n', first + b'ID=debian\n',
                        first.replace(b'trixie', b'bad/suite')):
            with self.assertRaises(ValueError):
                module.suite_identity(invalid)

    def test_manual_gcc_driver_preserves_arguments_and_removes_warning_suppression(self):
        compiler = SEED / 'scripts/native/build-waybar-run.py'
        spec = importlib.util.spec_from_file_location('manual_gcc_driver_fixture', compiler)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        # Substitute a harmless argument recorder; no GCC or target code runs.
        driver = module.MANUAL_GCC_DRIVER.decode('ascii').replace(
            'if /usr/bin/gcc ', "if /usr/bin/printf '%s\\n' ")
        preserved = ['-c', '-fno-strict-aliasing', '-fstack-protector-strong',
                     '-D_FORTIFY_SOURCE=3', '-O3', '-I/path with spaces',
                     '-DVALUE="a b"', '-o', '/fixture/object file.o', '/fixture/source file.c']
        supplied = ['-w', *preserved[:3], '-fmax-errors=3', *preserved[3:],
                    '-Wfatal-errors', '-fmax-errors=5']
        with tempfile.TemporaryDirectory(prefix='manual-gcc-driver-') as name:
            work = Path(name)
            (work / 'gcc-invocations').mkdir()
            script = work / 'gcc-diagnostics'
            script.write_text(driver, encoding='ascii')
            result = module.subprocess.run(
                ['/bin/dash', str(script), *supplied], cwd=work,
                env={**module.environment(work), 'NATIVE_MANUAL_VARIANT': 'release'},
                text=True, capture_output=True, timeout=10, check=True)
            self.assertEqual(result.stdout.splitlines(),
                             preserved + ['-Wall', '-fmax-errors=0', '-fdiagnostics-color=never'])
            records = list((work / 'gcc-invocations').iterdir())
            self.assertEqual(len(records), 1)
            self.assertEqual((records[0] / 'exit.status').read_text(), '0\n')
            self.assertEqual((records[0] / 'variant').read_text(), 'release\n')
        with mock.patch.object(module, 'native_tuning', return_value=((), b'cpu')), \
                mock.patch.object(module, 'native_gcc_hardening',
                                  return_value=('-fzero-init-padding-bits=unions',)), \
                mock.patch.object(module, 'native_pkgconfig', return_value=()):
            work = Path('/fixture')
            production = module.compile_command(work, 'zram-config', 1)
            token = module._MANUAL_WORKSPACE.set(work)
            try:
                manual = module.compile_command(work, 'zram-config', 1)
            finally:
                module._MANUAL_WORKSPACE.reset(token)
            self.assertIn('--gcc.exe:/fixture/gcc-diagnostics', manual)
            self.assertIn('--gcc.linkerexe:/fixture/gcc-diagnostics', manual)
            self.assertIn('--errorMax:0', manual)
            self.assertIn('--lineDir:on', manual)
            self.assertNotIn('--lineDir:on', production)
            self.assertNotIn('--gcc.exe:/fixture/gcc-diagnostics', production)
            self.assertTrue(set(production).issubset(manual))
            self.assertEqual(set(manual) - set(production), {
                '--errorMax:0', '--warnings:on', '--hints:on', '--colors:off',
                '--lineDir:on', '--gcc.exe:/fixture/gcc-diagnostics',
                '--gcc.linkerexe:/fixture/gcc-diagnostics',
            })

    def test_native_recipe_identity_tracks_actual_argv_not_staging_path(self):
        compiler = SEED / 'scripts/native/build-waybar-run.py'
        spec = importlib.util.spec_from_file_location('native_recipe_identity_fixture', compiler)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        first = Path('/tmp/installer-native-helper.first')
        second = Path('/tmp/installer-native-helper.second')
        self.assertEqual(module.CACHE_ADMISSION_REVISION, b'native-owner-admission-v3')
        self.assertNotIn('child_runner.nim', module.NATIVE_OWNER_INPUTS['whisper-record-server'])
        self.assertEqual(
            module.managed_network_bpf_strip_command(first),
            ['/usr/bin/llvm-strip-21', '--strip-debug', str(first / 'managed_network_cgroup.bpf.o')],
        )
        with mock.patch.object(module, 'native_tuning', return_value=((), b'cpu')), \
                mock.patch.object(module, 'native_gcc_hardening',
                                  return_value=('-fzero-init-padding-bits=unions',)), \
                mock.patch.object(module, 'native_pkgconfig', return_value=()):
            baseline = module.compilation_recipe_identity(first, 'zram-config')
            self.assertEqual(baseline, module.compilation_recipe_identity(second, 'zram-config'))
            self.assertNotEqual(baseline, module.compilation_recipe_identity(first, 'zram-writeback'))
            command = module.compile_command(first, 'zram-config', 8)
            self.assertIn('--parallelBuild:8', command)
            self.assertIn('--parallelBuild:1', json.loads(baseline)['commands'][0])
            self.assertNotIn('--panics:on', command)
            self.assertIn('-d:noSignalHandler', command)
            self.assertIn('-d:useMalloc', command)
            self.assertIn('--passC:-D_FORTIFY_SOURCE=3', command)
            self.assertIn('--passC:-fstack-clash-protection', command)
            self.assertIn('--passC:-fno-omit-frame-pointer', command)
            self.assertIn('--passC:-fzero-init-padding-bits=unions', command)
            self.assertIn('--passC:-ffunction-sections', command)
            self.assertIn('--passC:-fdata-sections', command)
            self.assertIn('--passL:-Wl,-z,relro,-z,now,-z,noexecstack', command)
            self.assertIn('--passL:-Wl,--gc-sections', command)
            self.assertIn('--passL:-Wl,--as-needed', command)
            self.assertIn('--passL:-Wl,-s', command)
            self.assertNotIn('-d:lto', command)
            if platform.machine() in ('x86_64', 'amd64'):
                self.assertIn('--passC:-fcf-protection=full', command)
                self.assertIn('--passC:-fno-plt', command)
            contract_command = module.compile_command(first, 'waybar-status', 1, test=True)
            self.assertNotIn('--passL:-Wl,-s', contract_command)
            lib_command = module.compile_command(first, 'timeshift-retention', 1)
            self.assertNotIn('--panics:on', lib_command)
            self.assertIn('-d:noSignalHandler', lib_command)
            self.assertIn('-d:useMalloc', lib_command)
            self.assertIn('--passC:-D_FORTIFY_SOURCE=3', lib_command)
            self.assertIn('--passC:-fstack-clash-protection', lib_command)
            self.assertIn('--passC:-fno-omit-frame-pointer', lib_command)
            self.assertIn('--passL:-Wl,--as-needed', lib_command)
            self.assertIn('--passL:-Wl,--strip-debug', lib_command)
            self.assertNotIn('--passL:-Wl,-s', lib_command)
            self.assertNotIn('--passC:-fno-plt', lib_command)
            self.assertNotIn('--passC:-fPIC', lib_command)
            if platform.machine() in ('x86_64', 'amd64'):
                self.assertIn('--passC:-fcf-protection=full', lib_command)
            with mock.patch.dict(os.environ, {'NATIVE_LTO': '1'}):
                lto_command = module.compile_command(first, 'zram-config', 1)
                self.assertIn('-d:lto', lto_command)
                self.assertNotEqual(baseline, module.compilation_recipe_identity(first, 'zram-config'))
            with mock.patch.object(module, 'compile_command', return_value=['/usr/bin/nim', '-d:changed']):
                self.assertNotEqual(baseline, module.compilation_recipe_identity(first, 'zram-config'))
        # Verify dual-suite GCC 15+ hardening probe (Forky GCC 16 vs Trixie GCC 14) on fixture paths.
        with mock.patch.object(module.subprocess, 'run',
                               return_value=module.subprocess.CompletedProcess([], 0)) as probe_ok:
            module._native_gcc_hardening_cached.cache_clear()
            self.assertEqual(module.native_gcc_hardening(Path('/fixture')),
                             ('-fzero-init-padding-bits=unions',))
            self.assertEqual(probe_ok.call_args.kwargs['cwd'], '/')
        with mock.patch.object(module.subprocess, 'run',
                               side_effect=module.subprocess.CalledProcessError(1, ['gcc'])):
            module._native_gcc_hardening_cached.cache_clear()
            self.assertEqual(module.native_gcc_hardening(Path('/fixture')), ())
        module._native_gcc_hardening_cached.cache_clear()
        with mock.patch.dict(os.environ, {'NATIVE_PORTABLE_ISA': '1'}), \
                mock.patch.object(module, 'native_architecture'), \
                mock.patch.object(module.subprocess, 'run',
                                  return_value=types.SimpleNamespace(stdout=b'target-desc')):
            module._native_tuning_cached.cache_clear()
            flags, target_sig = module.native_tuning(first)
            self.assertEqual(flags, ('-march=x86-64-v2', '-mtune=generic'))
            self.assertIn(b'portable:x86-64-v2', target_sig)

    def test_native_parallel_build_uses_staged_memavailable_over_page_cache_depleted_sysconf(self):
        compiler = SEED / 'scripts/native/build-waybar-run.py'
        spec = importlib.util.spec_from_file_location('native_mem_budget_fixture', compiler)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        self.assertEqual(
            module.parse_meminfo_available(
                'MemTotal:       49152000 kB\n'
                'MemFree:          120000 kB\n'
                'MemAvailable:   42000000 kB\n'
                'Buffers:          500000 kB\n'
                'Cached:         40000000 kB\n'
            ),
            42000000 * 1024,
        )
        self.assertEqual(
            module.parse_meminfo_available(
                'MemFree: 100000 kB\nBuffers: 200000 kB\nCached: 3000000 kB\nSReclaimable: 400000 kB\n'
            ),
            3700000 * 1024,
        )
        for bad in ('', 'MemAvailable: notanumber kB\n', 'MemAvailable: 100 MB\n',
                    'MemAvailable: 100 kB\nMemAvailable: 200 kB\n'):
            self.assertIsNone(module.parse_meminfo_available(bad))
        with tempfile.TemporaryDirectory(prefix='native-mem-budget-') as name:
            work = Path(name)
            staged = work / 'meminfo'
            staged.write_text('MemFree: 65536 kB\nMemAvailable: 8388608 kB\n', encoding='ascii')
            staged.chmod(0o600)
            with mock.patch.object(module, 'read_private', return_value=staged.read_bytes()), \
                    mock.patch.object(module.os, 'sysconf', side_effect=AssertionError('must prefer staged meminfo')):
                self.assertEqual(module.available_memory_bytes(work), 8388608 * 1024)
            # Low-memory host (768 MiB available) stays clamped to jobs=1; 8 GiB scales to affinity.
            recorded = []
            with mock.patch.object(module, 'available_memory_bytes', return_value=768 * 1024 * 1024), \
                    mock.patch.object(module.os, 'sched_getaffinity', return_value=set(range(8))), \
                    mock.patch.object(module, 'compile_command',
                                      side_effect=lambda w, k, jobs, **kw: recorded.append(jobs) or ['/usr/bin/true']), \
                    mock.patch.object(module.subprocess, 'run'):
                module.build(work, 'podman-serve')
            with mock.patch.object(module, 'available_memory_bytes', return_value=8 * 1024 * 1024 * 1024), \
                    mock.patch.object(module.os, 'sched_getaffinity', return_value=set(range(8))), \
                    mock.patch.object(module, 'compile_command',
                                      side_effect=lambda w, k, jobs, **kw: recorded.append(jobs) or ['/usr/bin/true']), \
                    mock.patch.object(module.subprocess, 'run'):
                module.build(work, 'podman-serve')
            self.assertEqual(recorded, [1, 8])

    def test_structured_owner_cache_key_ignores_only_valid_sibling_inventory_edits(self):
        compiler = SEED / 'scripts/native/build-waybar-run.py'
        spec = importlib.util.spec_from_file_location('native_owner_cache_scope_fixture', compiler)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        cases = (
            ('appearance-cli', 'appearance-build-inputs.tsv',
             'scripts/native/labwc-appearance/safe_fs.nim', 'safe_fs.nim',
             'appearance-greeter', 'scripts/native/labwc-appearance/model.nim', 'model.nim',
             module.appearance_input_fingerprint),
            ('calendar-popup-control', 'calendar-build-inputs.tsv',
             'scripts/native/calendar/popup_control.nim', 'calendar/popup_control.nim',
             'calendar-ui', 'scripts/native/calendar/identity.nim', 'calendar/identity.nim',
             module.calendar_input_fingerprint),
        )
        for owner, catalog, source, leaf, sibling, sibling_source, sibling_leaf, fingerprint in cases:
            with self.subTest(owner=owner), tempfile.TemporaryDirectory() as name:
                work = Path(name)
                (work / 'build.py').write_bytes(b'fixture recipe')
                if owner.startswith('appearance-'):
                    (work / 'source.nim').write_bytes(b'fixture entry')
                member = work / leaf
                member.parent.mkdir(parents=True, exist_ok=True)
                member.write_bytes(b'fixture source')
                inventory = work / catalog
                own = '\t'.join((owner, source, leaf)) + '\n'
                other = '\t'.join((sibling, sibling_source, sibling_leaf)) + '\n'
                inventory.write_text(own, encoding='ascii')
                with mock.patch.object(module, 'checked_file',
                                       side_effect=lambda path, maximum: path.read_bytes()), \
                        mock.patch.object(module, 'native_tuning', return_value=((), b'cpu-a')) as cpu:
                    initial = fingerprint(work, owner, 'amd64')
                    receipt, artifact = fingerprint(work, owner, 'amd64', with_artifact=True)
                    self.assertEqual(initial, receipt)
                    (work / 'build.py').write_bytes(b'unrelated adapter update')
                    new_receipt, new_artifact = fingerprint(work, owner, 'amd64', with_artifact=True)
                    self.assertNotEqual(receipt, new_receipt)
                    self.assertEqual(artifact, new_artifact)
                    (work / 'build.py').write_bytes(b'fixture recipe')
                    inventory.write_text(other + own, encoding='ascii')
                    self.assertEqual(fingerprint(work, owner, 'amd64'), initial)
                    inventory.write_text(own + other + other, encoding='ascii')
                    with self.assertRaises(ValueError):
                        fingerprint(work, owner, 'amd64')
                    inventory.write_text(own + other, encoding='ascii')
                    member.write_bytes(b'changed source')
                    self.assertNotEqual(fingerprint(work, owner, 'amd64'), initial)
                    member.write_bytes(b'fixture source')
                    self.assertNotEqual(fingerprint(work, owner, 'arm64'), initial)
                    cpu.return_value = ((), b'cpu-b')
                    self.assertNotEqual(fingerprint(work, owner, 'amd64'), initial)

    def test_help_auditor_cache_is_separate_and_retains_local_records(self):
        compiler = SEED / 'scripts/native/build-waybar-run.py'
        spec = importlib.util.spec_from_file_location('native_help_audit_cache_fixture', compiler)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        key = 'a' * 64
        audit_key = module.help_audit_key(key)
        self.assertNotEqual(audit_key, key)
        self.assertNotEqual(audit_key, module.help_audit_key('b' * 64))
        artifact = bytes(range(128))
        record = module.encode_cache(audit_key, artifact)
        with self.assertRaises(ValueError):
            module.decode_cache(record, key)
        work = Path('/fixture')
        with mock.patch.object(module, 'private_cache_root', return_value=work / 'local'), \
                mock.patch.object(module, 'read_private', return_value=record) as read, \
                mock.patch.object(module, 'atomic_bytes') as write, \
                mock.patch.object(module, 'verify_elf') as elf, \
                mock.patch.object(module, 'verify_help_dependencies') as deps:
            release, label = module.restore_release(work, 'help-gtk', 'amd64',
                                                    audit_key, audit=True)
            self.assertEqual((release, label), (work / 'library-audit', 'local'))
            read.assert_called_once_with(work / 'local' / audit_key, module.MAX_CACHE_RECORD)
            write.assert_called_once_with(release, artifact, durable=False)
            elf.assert_called_once_with(release, 'amd64', 'help-gtk')
            deps.assert_called_once_with(release, work, audit=True)
        release = mock.Mock()
        release.read_bytes.return_value = artifact
        with mock.patch.object(module, 'private_cache_root') as root, \
                mock.patch.object(module, 'atomic_bytes') as write:
            module.retain_release(work, audit_key, release,
                                  restored_from='local', audit=True)
            root.assert_not_called()
            write.assert_not_called()

    def test_warm_help_build_reuses_both_executables_but_runs_current_audit(self):
        from contextlib import ExitStack

        compiler = SEED / 'scripts/native/build-waybar-run.py'
        spec = importlib.util.spec_from_file_location('native_help_warm_build_fixture', compiler)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        work = Path('/tmp/installer-native-helper.fixture')
        key = 'a' * 64
        audit_key = module.help_audit_key(key)
        manifest = b'{"version":1,"files":[]}\n'
        target = '__' + 'INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-help-gtk'
        for warm_audit in (True, False):
            with self.subTest(warm_audit=warm_audit), ExitStack() as stack:
                def patch(obj, name, **kwargs):
                    return stack.enter_context(mock.patch.object(obj, name, **kwargs))

                release, audit = mock.Mock(), mock.Mock()
                patch(module, '__file__', new=str(work / 'build.py'))
                patch(module.sys, 'argv', new=['build.py', 'help-gtk', target])
                patch(module.os, 'getuid', return_value=0)
                patch(module.os, 'geteuid', return_value=0)
                patch(module.platform, 'machine', return_value='x86_64')
                patch(module.platform, 'system', return_value='Linux')
                patch(module.Path, 'is_symlink', return_value=False)
                patch(module.Path, 'lstat', return_value=mock.Mock(
                    st_mode=0o40700, st_uid=0, st_gid=0))
                patch(module, 'input_fingerprint', return_value=('b' * 64, 'c' * 64))
                patch(module, 'help_pkgconfig', return_value=())
                patch(module, 'fingerprint', return_value=key)
                restore = patch(module, 'restore_release', side_effect=[
                    (release, 'local'), (audit, 'local') if warm_audit else None])
                build = patch(module, 'build', return_value=audit)
                resources = patch(module, 'prepare_help_resources')
                elf = patch(module, 'verify_elf')
                deps = patch(module, 'verify_help_dependencies')
                cli = patch(module, 'verify_help_local_cli')
                loader = patch(module, 'executable_admission_smoke')
                run = patch(module.subprocess, 'check_output', return_value=manifest)
                write = patch(module, 'atomic_bytes')
                retain = patch(module, 'retain_release')
                module.help_main()
                self.assertEqual(restore.call_args_list, [
                    mock.call(work, 'help-gtk', 'amd64', key),
                    mock.call(work, 'help-gtk', 'amd64', audit_key, audit=True)])
                resources.assert_not_called()
                cli.assert_not_called()
                loader.assert_called_once_with(release, work, 'help-gtk')
                if warm_audit:
                    build.assert_not_called()
                    elf.assert_not_called()
                    deps.assert_not_called()
                    audit.chmod.assert_called_once_with(0o700)
                else:
                    build.assert_called_once_with(work, 'help-gtk', help_audit=True)
                    elf.assert_called_once_with(audit, 'amd64', 'help-gtk')
                    deps.assert_called_once_with(audit, work, audit=True)
                run.assert_called_once_with([str(audit)], cwd=work,
                                            env=module.environment(work), timeout=15)
                write.assert_called_once_with(work / 'help-manifest.json', manifest, durable=False)
                self.assertEqual(retain.call_args_list, [
                    mock.call(work, key, release, restored_from='local'),
                    mock.call(work, audit_key, audit,
                              restored_from='local' if warm_audit else None, audit=True)])

    def test_cached_help_auditor_failure_rebuilds_once_and_rejects_bad_corpus(self):
        compiler = SEED / 'scripts/native/build-waybar-run.py'
        spec = importlib.util.spec_from_file_location('native_help_auditor_retry_fixture', compiler)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        work = Path('/fixture')
        for failure in (OSError('loader'), ValueError('manifest'),
                        subprocess.CalledProcessError(1, ['auditor']),
                        subprocess.TimeoutExpired(['auditor'], 15)):
            with self.subTest(failure=type(failure).__name__):
                cached, fresh = mock.Mock(), mock.Mock()
                with mock.patch.object(module, 'build', return_value=fresh) as build, \
                        mock.patch.object(module, 'verify_elf') as elf, \
                        mock.patch.object(module, 'verify_help_dependencies') as deps, \
                        mock.patch.object(module, 'help_audit_manifest',
                                          side_effect=[failure, b'valid']) as audit:
                    self.assertEqual(module.admit_help_auditor(work, 'amd64', (cached, 'local')),
                                     (fresh, None, b'valid'))
                    cached.unlink.assert_called_once_with(missing_ok=True)
                    build.assert_called_once_with(work, 'help-gtk', help_audit=True)
                    elf.assert_called_once_with(fresh, 'amd64', 'help-gtk')
                    deps.assert_called_once_with(fresh, work, audit=True)
                    self.assertEqual(audit.call_args_list, [mock.call(cached, work),
                                                          mock.call(fresh, work)])
        with mock.patch.object(module, 'build', return_value=mock.Mock()) as build, \
                mock.patch.object(module, 'verify_elf'), \
                mock.patch.object(module, 'verify_help_dependencies'), \
                mock.patch.object(module, 'help_audit_manifest',
                                  side_effect=ValueError('bad corpus')) as audit:
            with self.assertRaises(ValueError):
                module.admit_help_auditor(work, 'amd64', (mock.Mock(), 'local'))
            self.assertEqual(audit.call_count, 2)
            build.assert_called_once_with(work, 'help-gtk', help_audit=True)

    def test_native_helper_compilation_retains_uncertain_workspace_without_bind_mounts(self):
        source = (SEED / 'scripts/common/modules/target-publication.sh').read_text()
        body = source.split('installer_compile_native_helper() (', 1)[1].split(
            '\ninstaller_primary_default_path()', 1)[0]
        self.assertIn('installer_run_bounded "$native_build_budget"', body)
        self.assertLess(body.index('if [ "$native_worker_uncertain" = true ]; then'),
                        body.index('rm -rf -- "$native_host"'))
        self.assertNotIn('external_cache_auth_key', body)
        self.assertNotIn('source_network_acquisition_allowed', body)
        self.assertNotIn('mount --bind', body)

    @unittest.skipUnless(shutil.which('nim') == '/usr/bin/nim' and shutil.which('gcc'),
                         'packaged native compiler required in the isolated guest')
    def test_native_battery_matches_reference_on_synthetic_supply(self):
        compiler = SEED / 'scripts/native/build-waybar-run.py'
        spec = importlib.util.spec_from_file_location('battery_native_fixture', compiler)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        source = SEED / 'scripts/native/labwc-waybar-battery.nim'
        ref = SEED / 'hooks/target/usr/local/libexec/desktop/labwc-waybar-battery'
        reference = module.load_reference(rendered_path_text(ref.read_text()))
        with tempfile.TemporaryDirectory(prefix='waybar-battery-native-') as name:
            work = Path(name)
            (work / 'source.nim').write_text(rendered_path_text(source.read_text()))
            executable = module.build(work, 'waybar-battery', test=True)
            supply = work / 'power'
            supply.mkdir()
            def check():
                result = subprocess.run([str(executable), str(supply)],
                                        env=module.environment(work), capture_output=True,
                                        text=True, timeout=5, check=True)
                self.assertEqual(json.loads(result.stdout), reference.output(supply))
            check()
            for device, fields in {
                'BAT0': {'type': 'Battery', 'capacity': '20', 'status': 'Discharging',
                         'energy_now': '20', 'energy_full': '100',
                         'energy_full_design': '125', 'cycle_count': '10'},
                'BAT1': {'type': 'Battery', 'capacity': '40', 'status': 'Not charging',
                         'energy_now': '80', 'energy_full': '200'},
                'AC': {'type': 'Mains', 'online': '1'},
            }.items():
                directory = supply / device
                directory.mkdir()
                for key, value in fields.items():
                    (directory / key).write_text(value + '\n')
            check()
            (supply / 'BAT1/energy_full').unlink()
            check()
            (supply / 'BAT0/capacity').write_text('9999999999999\n')
            check()
            # No real sysfs or netlink: close the unchanged-status consumer
            # after its first frame and require immediate listener shutdown.
            reference_source = work / 'battery_reference.py'
            reference_source.write_text(
                rendered_path_text(ref.read_text()).split('if __name__ == "__main__":', 1)[0]
                + '\nraise SystemExit(watch(Path(sys.argv[1]), monitor_enabled=False))\n')
            for command in ([str(executable), '--watch-fixture', str(supply)],
                            [sys.executable, '-I', '-B', str(reference_source), str(supply)]):
                with subprocess.Popen(command, env=module.environment(work),
                                      stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE) as child:
                    try:
                        self.assertTrue(select.select([child.stdout], [], [], 5)[0])
                        self.assertEqual(json.loads(child.stdout.readline()), reference.output(supply))
                        child.stdout.close()
                        self.assertEqual(child.wait(timeout=3), 0)
                    finally:
                        if child.poll() is None:
                            child.kill()
                            child.wait(timeout=3)

    @unittest.skipUnless(shutil.which('nim') == '/usr/bin/nim' and shutil.which('gcc')
                         and shutil.which('pkg-config'), 'native GIO toolchain required in the isolated guest')
    def test_native_dbus_rendered_state_contract(self):
        compiler = SEED / 'scripts/native/build-waybar-run.py'
        spec = importlib.util.spec_from_file_location('events_native_fixture', compiler)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        source = SEED / 'scripts/native/labwc-waybar-events.nim'
        ref = SEED / 'hooks/target/usr/local/libexec/desktop/labwc-waybar-events.tmpl'
        from theme_fixture import render_theme_defaults
        reference = module.load_reference(render_theme_defaults(rendered_path_text(ref.read_text())))
        with tempfile.TemporaryDirectory(prefix='waybar-events-native-') as name:
            work = Path(name)
            (work / 'source.nim').write_text(rendered_path_text(source.read_text()))
            (work / 'events_contract.nim').write_text(module.emit_events_contract(reference))
            # The installer compiles the release branch, not the test define.
            # Exercise the exact production compiler/ELF/admission path first.
            release = module.build(work, 'waybar-events')
            arch = {'x86_64': 'amd64', 'aarch64': 'arm64'}[module.platform.machine()]
            module.verify_elf(release, arch, 'waybar-events')
            module.executable_admission_smoke(release, work, 'waybar-events')
            executable = module.build(work, 'waybar-events', test=True)
            states = ('active', 'activating', 'reloading', 'deactivating', 'inactive',
                      'failed', 'maintenance', 'refreshing')
            for mode in ('notifications', 'capture', 'wayscriber'):
                cases = {'normal': [], 'dnd': ['do-not-disturb']} if mode == 'notifications' else {s: s for s in states}
                for state, value in {'unavailable': None, **cases}.items():
                    result = subprocess.run([str(executable), mode, state],
                                            env=module.environment(work), capture_output=True,
                                            text=True, timeout=5, check=True)
                    self.assertEqual(json.loads(result.stdout), reference.status(mode, value))
                # Exercise the actual GLib FD source against an inert pipe;
                # no D-Bus connection or provider exists in this test mode.
                with subprocess.Popen([str(executable), '--watch-fixture', mode],
                                      env=module.environment(work), stdin=subprocess.DEVNULL,
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
                    try:
                        self.assertTrue(select.select([child.stdout], [], [], 5)[0])
                        self.assertEqual(json.loads(child.stdout.readline()), reference.status(mode, None))
                        child.stdout.close()
                        self.assertEqual(child.wait(timeout=3), 0)
                    finally:
                        if child.poll() is None:
                            child.kill()
                            child.wait(timeout=3)

    @unittest.skipUnless(shutil.which('nim') == '/usr/bin/nim' and shutil.which('gcc')
                         and shutil.which('pkg-config'), 'native udev toolchain required in the isolated guest')
    def test_native_drm_monitor_classifies_only_relevant_events(self):
        compiler = SEED / 'scripts/native/build-waybar-run.py'
        spec = importlib.util.spec_from_file_location('output_monitor_fixture', compiler)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        source = SEED / 'scripts/native/labwc-output-monitor.nim'
        with tempfile.TemporaryDirectory(prefix='output-monitor-native-') as name:
            work = Path(name)
            (work / 'source.nim').write_text(rendered_path_text(source.read_text()))
            executable = module.build(work, 'output-monitor', test=True)
            for args, expected in (
                (('drm', 'drm_connector', 'add', ''), '1'),
                (('drm', 'drm_connector', 'remove', ''), '1'),
                (('drm', 'drm_minor', 'change', '1'), '1'),
                (('drm', 'drm_connector', 'change', '0'), '0'),
                (('usb', 'drm_connector', 'add', '1'), '0'),
                (('drm', '', 'remove', ''), '0'),
                (('drm', '', 'change', '', 'greeter'), '1'),
                (('drm', 'drm_minor', 'add', '', 'greeter'), '1'),
                (('drm', '', 'remove', '', 'greeter'), '1'),
                (('usb', '', 'change', '1', 'greeter'), '0'),
                (('drm', '', 'bind', '', 'greeter'), '0'),
            ):
                result = subprocess.run([str(executable), *args],
                                        env=module.environment(work), capture_output=True,
                                        text=True, timeout=5, check=True)
                self.assertEqual(result.stdout.strip(), expected)
            reader, writer = os.pipe()
            child = None
            try:
                child = subprocess.Popen([str(executable), '--watch-fixture'],
                    env=module.environment(work), stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, pass_fds=(writer,))
                os.close(writer)
                writer = -1
                self.assertTrue(select.select([child.stdout], [], [], 5)[0])
                self.assertEqual(child.stdout.readline(), b'READY\n')
                self.assertTrue(select.select([reader], [], [], 2)[0])
                self.assertEqual(os.read(reader, 1), b'')
                child.stdout.close()
                self.assertEqual(child.wait(timeout=3), 0)
            finally:
                if writer >= 0:
                    os.close(writer)
                os.close(reader)
                if child is not None:
                    if child.poll() is None:
                        child.kill()
                        child.wait(timeout=3)
                    child.stdout.close()
                    child.stderr.close()

    def test_native_output_monitor_is_a_separate_read_only_domain(self):
        source = (SEED / 'hooks/target/usr/local/libexec/desktop/labwc-output-watch').read_text()
        self.assertIn('return $reader if $ready eq "READY\\n";', source)
        self.assertIn('$self->_start_monitor($signal_reader)', source)
        self.assertNotIn("'monitor', '--udev', '--property'", source)
        policy = (SEED / 'hooks/target/etc/apparmor.d/desktop/desktop-wrappers.tmpl').read_text()
        profile = policy.split('profile labwc-output-monitor ', 1)[1].split('\n}', 1)[0]
        self.assertIn('network netlink raw,', profile)
        self.assertNotIn(' rw', profile)
        self.assertNotIn('dbus (', profile)
        self.assertNotIn('wlr-randr', profile)
        greeter = (SEED / 'hooks/target/usr/local/libexec/desktop/labwc-greeter-output').read_text()
        self.assertIn("start_output_monitor($path, '--greeter')", greeter)
        self.assertIn('if $ready eq "READY\\n"', greeter)
        self.assertIn('terminate_monitor_process($pid, $stopping)', greeter)
        self.assertIn('terminate_monitor_process($monitor_pid, $stopping)', greeter)
        self.assertIn('Managed::Process::stop_direct_child($monitor_pid)', greeter)
        self.assertIn('Managed::Process::stop_direct_child($pid)', source)
        self.assertIn('$self->monitor_cleanup_failed()', source)
        self.assertIn('HOTPLUG=1\\n', greeter)
        greeter_profile = policy.split('profile labwc-greeter-output ', 1)[1].split('\n}', 1)[0]
        self.assertIn('labwc-output-monitor rPx -> labwc-output-monitor,', greeter_profile)
        self.assertIn('signal (send) set=(term kill) peer=labwc-output-monitor,', greeter_profile)
        self.assertIn('signal (receive) set=(chld) peer=labwc-output-monitor,', greeter_profile)
        self.assertIn('peer={labwc-output-watch,labwc-greeter-output}', profile)

    @unittest.skipUnless(shutil.which('nim') == '/usr/bin/nim' and shutil.which('gcc'),
                         'native compiler required in the isolated guest')
    def test_native_panel_supervisor_preserves_diagnostics_and_child_status(self):
        compiler = SEED / 'scripts/native/build-waybar-run.py'
        spec = importlib.util.spec_from_file_location('panel_supervisor_fixture', compiler)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        source = SEED / 'scripts/native/labwc-panel-run.nim'
        with tempfile.TemporaryDirectory(prefix='panel-supervisor-native-') as name:
            work = Path(name)
            (work / 'source.nim').write_text(rendered_path_text(source.read_text()))
            executable = module.build(work, 'panel-supervisor', test=True)
            fixture = work / 'child.py'
            diagnostic = 'LayerShellQt.Window.screenConfiguration is deprecated use screen and wantsToBeOnActiveScreen instead'
            fixture.write_text('import sys\n'
                               f'for _ in range(10): print({diagnostic!r}, file=sys.stderr)\n'
                               'print("ordinary diagnostic", file=sys.stderr)\n'
                               'print("partial", end="")\n'
                               'raise SystemExit(7)\n')
            result = subprocess.run([str(executable), str(fixture)],
                                    env=module.environment(work), capture_output=True,
                                    text=True, timeout=10)
            self.assertEqual(result.returncode, 7)
            self.assertEqual(result.stdout, 'partial')
            self.assertEqual(result.stderr.count('\n' + diagnostic), 0)
            self.assertTrue(result.stderr.startswith(diagnostic + '\n'))
            self.assertIn('ordinary diagnostic\n', result.stderr)
            self.assertIn('[labwc-panel-run] repeated 9 times: ' + diagnostic, result.stderr)
            fixture.write_text('import os, signal\nos.kill(os.getpid(), signal.SIGTERM)\n')
            result = subprocess.run([str(executable), str(fixture)],
                                    env=module.environment(work), capture_output=True, timeout=10)
            import signal
            self.assertEqual(result.returncode, -signal.SIGTERM)
            # Quiet TERM-resistant child and unrelated inherited pipe.
            fixture.write_text(
                'import os, signal, time\n'
                'signal.signal(signal.SIGTERM, signal.SIG_IGN)\n'
                'print("ready", flush=True)\n'
                'os.close(1); os.close(2)\n'
                'time.sleep(12)\n')
            reader, writer = os.pipe()
            child = None
            try:
                child = subprocess.Popen([str(executable), str(fixture)],
                    env=module.environment(work), stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    pass_fds=(writer,), start_new_session=True)
                os.close(writer)
                writer = -1
                self.assertTrue(select.select([child.stdout], [], [], 5)[0])
                self.assertEqual(child.stdout.readline(), b'ready\n')
                self.assertTrue(select.select([reader], [], [], 2)[0])
                self.assertEqual(os.read(reader, 1), b'')
                child.send_signal(signal.SIGTERM)
                self.assertEqual(child.wait(timeout=9), -signal.SIGKILL)
            finally:
                if writer >= 0:
                    os.close(writer)
                os.close(reader)
                if child is not None:
                    if child.poll() is None:
                        os.killpg(child.pid, signal.SIGKILL)
                        child.wait(timeout=3)
                    child.stdout.close()
                    child.stderr.close()


    @unittest.skipUnless(os.getuid() == 0 and shutil.which('nim') == '/usr/bin/nim'
                         and shutil.which('gcc'), 'root-owned isolated native fixture required')
    def test_native_wallpaper_supervisor_lifecycle(self):
        import pwd
        import signal
        import time
        compiler = SEED / 'scripts/native/build-waybar-run.py'
        spec = importlib.util.spec_from_file_location('wallpaper_native_fixture', compiler)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        source = SEED / 'scripts/native/labwc-wallpaper-supervisor.nim'
        with tempfile.TemporaryDirectory(prefix='.native-wallpaper-',
                dir=Path(pwd.getpwuid(os.getuid()).pw_dir)) as name:
            work = Path(name)
            gallery = work / 'gallery'
            gallery.mkdir()
            for item in ('default', 'one', 'two', 'broken'):
                (gallery / (item + '.png')).write_bytes(b'\x89PNG\r\n\x1a\nfixture')
            log = work / 'events'
            stub = work / 'swaybg-fixture'
            stub.write_text("""#!/usr/bin/python3 -I
import json, os, signal, sys, time
from pathlib import Path
assert sys.argv[1:3] == ['-m', 'fill'] and sys.argv[3] == '-i'
def record(kind):
    with Path(os.environ['FIXTURE_EVENTS']).open('a') as stream:
        stream.write(json.dumps([kind, os.getpid(), sys.argv[-1]]) + '\\n')
def stop(*_):
    record('stop')
    raise SystemExit(0)
signal.signal(signal.SIGTERM, stop)
record('start')
if sys.argv[-1].endswith('/broken.png'):
    raise SystemExit(3)
while True:
    signal.pause()
""")
            stub.chmod(0o700)
            raw = source.read_text().replace('__INSTALLER_PATH_DIR_USR_SHARE_BACKGROUNDS__/desktop', str(gallery))
            raw = raw.replace('__INSTALLER_PATH_DIR_USR__/bin/swaybg', str(stub))
            (work / 'source.nim').write_text(rendered_path_text(raw))
            executable = module.build(work, 'wallpaper-supervisor')
            env = dict(module.environment(work), HOME=str(work), FIXTURE_EVENTS=str(log))
            args = [str(executable), str(gallery / 'default.png')]
            module.executable_admission_smoke(executable, work, 'wallpaper-supervisor')
            child = subprocess.Popen(args, env=env, cwd=work, stdin=subprocess.DEVNULL,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     start_new_session=True)
            def rows():
                return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
            def wait_for(predicate, timeout=6):
                until = time.monotonic() + timeout
                while time.monotonic() < until:
                    data = rows()
                    if predicate(data):
                        return data
                    self.assertIsNone(child.poll())
                    time.sleep(.025)
                self.fail('wallpaper fixture did not reach expected state: ' + repr(rows()))
            def save(item):
                state = work / '.local/state/labwc'
                path = state / '.fixture-request'
                path.write_text(str(gallery / (item + '.png')) + '\n')
                path.chmod(0o600)
                path.replace(state / 'wallpaper')
            try:
                wait_for(lambda data: any(row[0] == 'start' for row in data))
                time.sleep(.65)
                second = subprocess.run(args, env=env, cwd=work, capture_output=True, timeout=3)
                self.assertNotEqual(second.returncode, 0)
                save('broken')
                wait_for(lambda data: any(row[0] == 'start' and row[2].endswith('/broken.png') for row in data))
                time.sleep(.65)
                self.assertFalse(any(row[0] == 'stop' and row[2].endswith('/default.png') for row in rows()))
                for i in range(20):
                    save('one' if i < 19 else 'two')
                wait_for(lambda data: any(row[0] == 'stop' and row[2].endswith('/default.png') for row in data))
                self.assertFalse(any(row[0] == 'start' and row[2].endswith('/one.png') for row in rows()))
                child.terminate()
                _, error = child.communicate(timeout=6)
                self.assertEqual(child.returncode, 0, error)
                self.assertIn(b'retaining previous background', error)
                for kind, pid, path in rows():
                    if kind == 'start':
                        with self.assertRaises(ProcessLookupError):
                            os.kill(pid, 0)
            finally:
                if child.poll() is None:
                    os.killpg(child.pid, signal.SIGKILL)
                    child.communicate(timeout=3)
                child.stdout.close()
                child.stderr.close()


    @unittest.skipUnless(shutil.which('nim') and shutil.which('gcc'), 'native fixture compiler required')
    def test_native_tomat_status_format(self):
        compiler = SEED / 'scripts/native/build-waybar-run.py'
        spec = importlib.util.spec_from_file_location('tomat_native_fixture', compiler)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        source = SEED / 'scripts/native/labwc-tomat-watch.nim'
        with tempfile.TemporaryDirectory(prefix='.native-tomat-',
                dir=Path.home()) as name:
            work = Path(name)
            raw = source.read_text()
            # Exercise the actual formatter without a desktop, service or
            # identity bypass in the production executable.
            self.assertTrue(raw.endswith('quit(main())\n'))
            fixture = raw[:-len('quit(main())\n')] + (
                'try:\n'
                '  echo strutils.strip(formatStatus(paramStr(2), palette(paramStr(1))), leading=false)\n'
                'except CatchableError:\n'
                '  quit(1)\n')
            (work / 'source.nim').write_text(rendered_path_text(fixture))
            executable = module.build(work, 'tomat-watch')
            colors = {
                'phase': {key: ['P', '#112233'] for key in
                          ('idle','work','work-paused','break','break-paused','long-break','long-break-paused')},
                'state': {key: ['S', '#445566'] for key in ('play','pause','stop')},
                'error': ['E', '#abcdef'],
            }
            def format_record(record):
                return subprocess.run([str(executable), json.dumps(colors),
                                       record if isinstance(record, str) else json.dumps(record)],
                                      env=module.environment(work), cwd=work,
                                      capture_output=True, timeout=5)
            good = format_record({'class':'work', 'text':'P S <&"\'', 'tooltip':'<tag>', 'percentage':42})
            self.assertEqual(good.returncode, 0, good.stderr)
            frame = json.loads(good.stdout)
            self.assertEqual(frame['text'], "<span foreground='#112233'>P</span> <span foreground='#445566'>S</span> &lt;&amp;&quot;&#x27;")
            self.assertEqual(frame['class'], 'work')
            self.assertEqual(frame['tooltip'], '&lt;tag&gt;')
            self.assertEqual(frame['percentage'], 42)
            colors['phase']['work'] = ['amp', '#112233']
            colors['state']['play'] = ['<x>', '#445566']
            literal = format_record({'class':'work', 'text':'& amp <x>', 'percentage':12.5})
            self.assertEqual(literal.returncode, 0, literal.stderr)
            frame = json.loads(literal.stdout)
            self.assertEqual(frame['text'], "&amp; <span foreground='#112233'>amp</span> <span foreground='#445566'>&lt;x&gt;</span>")
            self.assertEqual(frame['percentage'], 12.5)
            for record in ({'class':'unknown','text':'x'},
                           {'class':'work','text':'x','percentage':101},
                           {'class':'work','text':'x','percentage':True},
                           '[' * 40 + '0' + ']' * 40):
                self.assertNotEqual(format_record(record).returncode, 0)
