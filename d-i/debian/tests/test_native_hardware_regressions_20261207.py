"""Native device, state, installer-plan and transport regressions."""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from isolation import require_test_isolation
require_test_isolation()
import json
import os
import re
import stat
import tempfile
import unittest
from hardware_native_fixture import SEED, private_root, run_driver


class NativeHardwareRegressions(unittest.TestCase):
    def test_private_state_and_lock_admission(self):
        with private_root('native-state-') as name:
            root = Path(name)
            (root / 'state').mkdir(mode=0o700)
            (root / 'outside').write_text('{}')
            (root / 'outside').chmod(0o600)
            (root / 'untrusted').mkdir(mode=0o777)
            (root / 'untrusted').chmod(0o777)
            run_driver('state', root)

    def test_intel_read_only_inventory_and_replaced_attribute(self):
        with private_root('native-intel-') as name:
            root = Path(name)
            def file(relative, data):
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(data + '\n')
                path.chmod(0o644)
            file('proc/cpuinfo', 'vendor_id : GenuineIntel\nphysical id : 0\nmodel name : Fixture')
            prefix = 'sys/devices/system/cpu/cpufreq/policy0/'
            for leaf, value in {
                'scaling_driver': 'intel_pstate', 'scaling_available_governors': 'performance powersave',
                'scaling_governor': 'powersave', 'cpuinfo_min_freq': '400000',
                'cpuinfo_max_freq': '4000000', 'scaling_min_freq': '400000',
                'scaling_max_freq': '4000000',
            }.items():
                file(prefix + leaf, value)
            file('sys/class/hwmon/hwmon0/name', 'coretemp')
            file('sys/class/hwmon/hwmon0/temp1_input', '50000')
            run_driver('intel', root)

    def test_nvidia_identity_atomic_recovery_and_lock(self):
        with private_root('native-nvidia-') as name:
            root = Path(name)
            for leaf in ('dev', 'dev/nvidia-caps', 'state', 'policy'):
                (root / leaf).mkdir(mode=0o700)
            for leaf, major, minor in (
                    ('nvidia0', 195, 0), ('nvidiactl', 195, 255),
                    ('nvidia-caps/nvidia-cap1', 237, 1),
                    ('nvidia-caps/nvidia-cap2', 237, 2)):
                os.mknod(root / 'dev' / leaf, stat.S_IFCHR | 0o600, os.makedev(major, minor))
            reply = run_driver('device-policy', root)
            self.assertEqual(len(reply.stdout.splitlines()), 4)
            self.assertNotIn('234:', reply.stdout)
            self.assertFalse((root / 'policy/nvidia-recovery.json').exists())

    def test_native_nvml_abi_adaptive_selection_readback_and_recovery(self):
        import subprocess
        from hardware_native_fixture import build_driver
        binary, base_env = build_driver()
        with tempfile.TemporaryDirectory(prefix='native-nvml-abi-') as name:
            root = Path(name)
            library = root / 'libnvidia-ml.so.1'
            subprocess.run(['/usr/bin/gcc', '-shared', '-fPIC', '-Wall', '-Wextra',
                            '-Werror', '-Wl,-soname,libnvidia-ml.so.1',
                            str(SEED / 'tests/fixtures/hardware-native-nvml.c'),
                            '-o', str(library)], capture_output=True, check=True, timeout=30)
            trace = root / 'trace'
            for mode in ('power', 'partial-temperature', 'adaptive', 'deny',
                         'changed-rejection', 'false-success'):
                with self.subTest(mode=mode):
                    trace.write_text('')
                    env = dict(base_env, LD_LIBRARY_PATH=name, HT_NVML_FIXTURE_MODE=mode,
                               HT_NVML_FIXTURE_TRACE=str(trace))
                    subprocess.run([str(binary), 'nvml', str(library), mode], cwd=binary.parent,
                                   env=env, capture_output=True, check=True, timeout=15)
                    events = trace.read_text().splitlines()
                    self.assertEqual(events.count('init'), 1)
                    self.assertEqual(events.count('shutdown'), 1)
                    if mode in ('power', 'partial-temperature'):
                        self.assertEqual(events.count('set-power'), 2)
                        self.assertNotIn('set-max', events)
                    elif mode == 'adaptive':
                        self.assertEqual(events.count('set-max'), 1)
                        self.assertEqual(events.count('set-lower'), 1)
                        self.assertIn('reset', events)
                    else:
                        self.assertEqual(events.count('set-max'), 1)
                        self.assertNotIn('set-lower', events)

    def test_native_policy_owner_real_private_dbus_signatures(self):
        import select
        import shutil
        import subprocess
        from hardware_native_fixture import build_driver
        build_driver()  # Compiler admission is separate from bus creation.
        if not shutil.which('dbus-daemon'):
            self.skipTest('private D-Bus fixture requires dbus-daemon')
        with private_root('hardware-bus-build-') as name:
            binary = Path(name) / 'peer'
            subprocess.run(['/usr/bin/gcc', '-Wall', '-Wextra', '-Werror',
                            str(SEED / 'tests/fixtures/hardware-handover-bus.c'),
                            '-Wl,-l:libsystemd.so.0', '-o', str(binary)],
                           capture_output=True, check=True, timeout=30)
            for mode in ('ok', 'other-owner', 'deny-stop', 'stop-lies',
                         'start-fails', 'pending-job', 'stopping'):
                with self.subTest(mode=mode), private_root('hardware-bus-') as work:
                    root = Path(work)
                    (root / 'state').mkdir(mode=0o700)
                    address = 'unix:path=' + str(root / 'bus')
                    env = {'PATH': '/usr/bin:/bin', 'HOME': work, 'LC_ALL': 'C',
                           'DBUS_SYSTEM_BUS_ADDRESS': address}
                    daemon = subprocess.Popen(['/usr/bin/dbus-daemon', '--session', '--nofork',
                                               '--print-address=1', '--address=' + address],
                                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                              env=env, text=True)
                    peer = None
                    try:
                        self.assertTrue(select.select([daemon.stdout], [], [], 5)[0])
                        self.assertIn(address, daemon.stdout.readline())
                        peer = subprocess.Popen([str(binary), mode, str(root / 'trace')],
                                                env=env, stdout=subprocess.PIPE,
                                                stderr=subprocess.PIPE, text=True)
                        self.assertTrue(select.select([peer.stdout], [], [], 5)[0])
                        self.assertEqual(peer.stdout.readline().strip(), 'ready')
                        run_driver('policy', root, mode, timeout=50)
                        trace = (root / 'trace').read_text()
                        self.assertNotIn('power-profiles-daemon.service', trace)
                        self.assertNotIn('MaskUnitFiles', trace)
                        if mode == 'ok':
                            self.assertIn('EnableUnitFiles hardware-tuning-autostart.service runtime=0 force=0', trace)
                            self.assertIn('DisableUnitFiles hardware-tuning-autostart.service runtime=0', trace)
                            self.assertIn('Reload', trace)
                        if mode == 'other-owner':
                            self.assertEqual(trace, '')
                        if mode == 'pending-job':
                            self.assertIn('Cancel', trace)
                    finally:
                        for process in (peer, daemon):
                            if process is not None:
                                if process.poll() is None:
                                    process.terminate()
                                try:
                                    process.communicate(timeout=5)
                                except subprocess.TimeoutExpired:
                                    process.kill()
                                    process.communicate(timeout=5)

    def test_absolute_socket_deadline(self):
        run_driver('socket')

    def test_owned_child_transport_with_closed_standard_descriptors(self):
        run_driver('child-transport')

    def test_installer_plan_all_vendor_and_role_combinations(self):
        from fixture_render import rendered_path_text, compiled_profile_values
        target = SEED / 'hooks/target'
        values = {key: key + '=' + repr(value)
                  for key, value in compiled_profile_values().items()
                  if re.fullmatch(r'HARDWARE_(INTEL_CPU_TUNING|NVIDIA_GPU_TUNING|TUNING)_[A-Z0-9_]+', key)}
        values['HARDWARE_TUNING_AUTOSTART_ENABLE'] = "HARDWARE_TUNING_AUTOSTART_ENABLE='false'"
        for prefix in ('HARDWARE_INTEL_CPU_TUNING_', 'HARDWARE_NVIDIA_GPU_TUNING_'):
            values[prefix + 'ENABLE'] = prefix + "ENABLE='true'"
        with tempfile.TemporaryDirectory(prefix='native-plan-') as name:
            templates = Path(name)
            for relative in (SEED / 'scripts/common/hardware-tuning-assets.list').read_text().splitlines():
                if not relative or relative.startswith('#'):
                    continue
                candidates = [target / relative]
                if relative.startswith('etc/systemd/'):
                    candidates += [target / 'etc/systemd' / family / relative.removeprefix('etc/systemd/')
                                   for family in ('common', 'desktop', 'server')]
                source = next(path for path in candidates if path.is_file())
                out = templates / relative.removesuffix('.tmpl')
                out.parent.mkdir(parents=True, exist_ok=True)
                out.write_text(rendered_path_text(source.read_text()))
            for family in ('desktop', 'server'):
                for vendors in ('intel', 'nvidia', 'intel,nvidia'):
                    with self.subTest(family=family, vendors=vendors):
                        result = json.loads(run_driver('plan', family, vendors, templates,
                                            input='\n'.join(values.values())).stdout)
                        assets = result['assets']
                        broker = assets['/etc/hardware-tuning/broker.json']
                        self.assertEqual(broker['mode'], 0o600)
                        config = json.loads(broker['content'])
                        self.assertEqual(config['vendors'], vendors.split(','))
                        self.assertEqual(config['power_profiles_api'], 'intel' in vendors)
                        for vendor in ('intel', 'nvidia'):
                            self.assertEqual('/etc/hardware-tuning/' + vendor + '.json' in assets,
                                             vendor in vendors)
                        self.assertEqual('/etc/systemd/system/nvidia-tuning-policy.service' in assets,
                                         'nvidia' in vendors)
                        self.assertEqual(len(result['links']), 2)
                        self.assertIn('WatchdogSec=120s',
                                      assets['/etc/systemd/system/hardware-tuning.service']['content'].splitlines())
                        batteries = [json.loads(a['content'])['custom/battery']
                                     for path, a in assets.items() if path.endswith('/waybar/modules/battery')]
                        self.assertEqual(len(batteries), 2 if family == 'desktop' else 0)
                        if batteries:
                            self.assertEqual({b['tooltip'] for b in batteries}, {True, False})
                            self.assertTrue(all('on-click-right-release' in b for b in batteries))
                        self.assertFalse(any('__INSTALLER_' in a['content'] for a in assets.values()))


if __name__ == '__main__':
    unittest.main()
