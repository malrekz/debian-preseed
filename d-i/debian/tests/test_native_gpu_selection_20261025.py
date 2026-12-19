"""Unexecuted native GPU identity and wrong-renderer regression fixtures."""
from __future__ import annotations

from pathlib import Path as _IsolationPath
import sys as _isolation_sys
_isolation_sys.path.insert(0, str(_IsolationPath(__file__).resolve().parents[3] / "tools"))
from isolation import require_test_isolation as _require_test_isolation
_require_test_isolation()

import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

from payload_fixture import python_library
TARGET = Path(__file__).resolve().parents[1] / "hooks/target"
sys.path.insert(0, str(python_library(TARGET / "usr/local/lib/python3/dist-packages", historical_managed_apps=True)))
from labwc_managed_app import gpu, mounts


@unittest.skipUnless(shutil.which('/usr/bin/nim') and shutil.which('/usr/bin/gcc'),
                     'native toolchain required in the isolated guest')
class NativeGPUSelection(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temporary = tempfile.TemporaryDirectory(prefix='gpu-native-contract-')
        cls.addClassCleanup(temporary.cleanup)
        cls.work = Path(temporary.name)
        native = TARGET.parents[1] / 'scripts/native'
        spec = importlib.util.spec_from_file_location('gpu_native_compiler', native / 'build-waybar-run.py')
        compiler = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(compiler)
        from fixture_render import rendered_path_text
        for source, target in (('hardware/gpu_selection.nim', 'native_gpu_selection.nim'),
                               ('core/serialization.nim', 'native_serialization.nim'),
                               ('security/trusted_paths.nim', 'native_trusted_paths.nim'),
                               ('adapters/generic.nim', 'native_generic_arguments.nim'),
                               ('entrypoints/gpu_select.nim', 'source.nim')):
            (cls.work / target).write_text(rendered_path_text((native / source).read_text()))
        cls.production = compiler.build(cls.work, 'gpu-select')
        compiler.executable_admission_smoke(cls.production, cls.work, 'gpu-select')
        compiler.appearance_smoke(cls.production, cls.work, 'gpu-select')
        # A separate fixture executable imports the exact selection algorithm.
        # Only the char-device metadata leaf is substituted: regular private
        # files encode the synthetic major/minor, never mknod or device opens.
        cls.fixture = cls.work / 'fixture'
        cls.fixture.mkdir()
        for leaf in ('native_serialization.nim', 'native_trusted_paths.nim'):
            shutil.copyfile(cls.work / leaf, cls.fixture / leaf)
        core = (cls.work / 'native_gpu_selection.nim').read_text()
        original = '''    if (lstat(path,&s) || !S_ISCHR(s.st_mode) || s.st_uid != owner ||
        (s.st_mode & 07111) || !realpath(path,resolved) || strcmp(path,resolved) ||
        major(s.st_rdev) != maj || minor(s.st_rdev) != min) return -1;'''
        inert = '''    if (lstat(path,&s) || !S_ISREG(s.st_mode) || s.st_uid != owner ||
        (s.st_mode & 07111) || !realpath(path,resolved) || strcmp(path,resolved)) return -1;
    char value[64], expected[64];
    int n = gpu_read_attribute(path,owner,value,sizeof value);
    int size = snprintf(expected,sizeof expected,"%u:%u\\n",maj,min);
    if (n != size || n < 0 || memcmp(value,expected,(size_t)n)) return -1;
    s.st_rdev = makedev(maj,min);'''
        if core.count(original) != 1:
            raise AssertionError('GPU fixture metadata anchor drift')
        core = core.replace(original, inert).replace('#include <stdlib.h>', '#include <stdlib.h>\n#include <stdio.h>')
        (cls.fixture / 'native_gpu_selection.nim').write_text(core)
        (cls.fixture / 'source.nim').write_text(
            'import std/os\nimport native_gpu_selection, native_trusted_paths\n'
            'try:\n'
            '  let args = commandLineParams()\n'
            '  if args.len != 6 or not validMode(args[0]): quit(1)\n'
            '  let roots = GpuRoots(dev: args[1], sys: args[2], procfs: args[3], egl: args[4])\n'
            '  echo selectionPacket(discoverGpu(args[0], roots, systemOwnerUid(args[5])), roots.dev, "/usr/share/glvnd/egl_vendor.d")\n'
            'except CatchableError:\n  quit(1)\n')
        cls.binary = compiler.build(cls.fixture, 'gpu-select')
        cls.env = compiler.environment(cls.fixture)

    def test_native_gpu_executable_admission(self):
        for args in ([], ['--installer-invalid-argument'], ['intel', '/fixture/override']):
            result = subprocess.run([str(self.production), *args], cwd=self.work, env=self.env,
                                    capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 1)
            self.assertFalse(result.stdout)
        result = subprocess.run([str(self.production), '--installer-self-test'], cwd=self.work, env=self.env,
                                capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(result.stdout)

    def test_native_generic_protocol_rejects_malformed_input_before_gpu_probe(self):
        for kind, mode, packet in (
                ('wayland', 'auto', b'/usr/bin/true\0'),
                ('unknown', 'launch', b'/usr/bin/true\0'),
                ('wayland', 'launch', b''),
                ('wayland', 'launch', b'relative\0'),
                ('wayland', 'launch', b'/usr/bin/true'),
                ('electron', 'launch', b'/bin/sh\0-c\0fixture\0')):
            result = subprocess.run([str(self.production), '--prepare-generic', kind, mode],
                                    cwd=self.work, env=self.env, input=packet,
                                    capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertFalse(result.stdout)

    def test_native_gpu_discovery_contract(self):
        with tempfile.TemporaryDirectory(prefix='gpu-native-inventory-') as name:
            root = Path(name)
            dev, sysfs, proc, egl, anchor = [root / leaf for leaf in ('dev', 'sys', 'proc', 'egl', 'usr')]
            (dev / 'dri').mkdir(parents=True)
            (sysfs / 'class/drm').mkdir(parents=True)
            for path in (proc, egl, anchor):
                path.mkdir()
            for filename, library in (('10_nvidia.json', 'libEGL_nvidia.so.0'),
                                      ('50_mesa.json', 'libEGL_mesa.so.0')):
                (egl / filename).write_text(json.dumps({'file_format_version': '1.0.0',
                    'ICD': {'library_path': library}}))
            def node(name, major, minor):
                path = dev / name
                path.write_text(f'{major}:{minor}\n')
                path.chmod(0o400)
                return path
            def renderer(minor, pci, vendor, driver):
                name = f'renderD{minor}'
                path = node(f'dri/{name}', 226, minor)
                device = sysfs / 'devices' / pci
                entry = device / 'drm' / name
                entry.mkdir(parents=True)
                (entry / 'dev').write_text(f'226:{minor}\n')
                (device / 'vendor').write_text(vendor + '\n')
                driver_path = sysfs / 'bus/pci/drivers' / driver
                driver_path.mkdir(parents=True, exist_ok=True)
                (device / 'driver').symlink_to(driver_path, target_is_directory=True)
                (entry / 'device').symlink_to(device, target_is_directory=True)
                (sysfs / 'class/drm' / name).symlink_to(entry, target_is_directory=True)
                return path, device
            def select(mode, expected=0):
                result = subprocess.run([str(self.binary), mode, *map(str, (dev, sysfs, proc, egl, anchor))],
                                        cwd=self.fixture, env=self.env, capture_output=True, timeout=5)
                self.assertEqual(result.returncode, expected, result.stderr)
                if expected:
                    self.assertFalse(result.stdout)
                    return None
                return json.loads(result.stdout)
            self.assertIsNone(select('launch'))
            select('intel', 1)
            intel, intel_device = renderer(131, '0000:00:02.0', '0x8086', 'i915')
            nvidia, nvidia_device = renderer(128, '0000:2d:00.0', '0x10de', 'nvidia')
            info = proc / 'driver/nvidia/gpus/0000:2d:00.0/information'
            info.parent.mkdir(parents=True)
            info.write_text('Device Minor: 2\n')
            node('nvidiactl', 195, 255)
            control = node('nvidia2', 195, 2)
            card = node('dri/card0', 226, 0)
            primary = nvidia_device / 'drm/card0'
            primary.mkdir()
            (primary / 'dev').write_text('226:0\n')
            (sysfs / 'class/drm/card0').symlink_to(primary, target_is_directory=True)
            for mode, vendor, selected, bindings in (
                    ('launch', 'intel', intel, ['dri/renderD131']),
                    ('intel', 'intel', intel, ['dri/renderD131']),
                    ('nvidia', 'nvidia', nvidia, ['dri/renderD128', 'nvidiactl', 'nvidia2'])):
                packet = select(mode)
                self.assertEqual(packet['version'], 2)
                self.assertEqual(packet['vendor'], vendor)
                self.assertEqual(packet['node'], str(selected.relative_to(dev)))
                from labwc_managed_app import runtime
                expected_environment = {"MOZ_DRM_DEVICE": str(selected),
                    "__EGL_VENDOR_LIBRARY_FILENAMES": str(gpu.EGL_ROOT /
                        ("10_nvidia.json" if vendor == "nvidia" else "50_mesa.json"))}
                if vendor == "nvidia":
                    expected_environment.update(runtime.NVIDIA_ACCELERATION_ENV)
                else:
                    expected_environment.update(runtime.INTEL_ACCELERATION_ENV)
                    expected_environment["DRI_PRIME"] = "pci-0000_00_02_0"
                self.assertEqual(packet["environment"], expected_environment)
                self.assertEqual(dict(gpu._decode_selection(json.dumps(packet).encode(), mode,
                    dev_root=dev).selectors), expected_environment)
                self.assertEqual([item['name'] for item in packet['bindings']], bindings)
                self.assertEqual([item['name'] for item in packet['discovery']],
                                 sorted({str(intel.relative_to(dev)), str(nvidia.relative_to(dev)),
                                         str(card.relative_to(dev))} - {packet['node']}))
                for item in (*packet['bindings'], *packet['discovery']):
                    metadata = (dev / item['name']).lstat()
                    self.assertEqual(item['identity'][:2], [str(metadata.st_dev), str(metadata.st_ino)])
                    self.assertEqual(stat.S_IMODE(metadata.st_mode), 0o400)
            (nvidia_device / 'driver').unlink()
            self.assertEqual(select('intel')['node'], 'dri/renderD131')
            select('nvidia', 1)
            (nvidia_device / 'driver').symlink_to(sysfs / 'bus/pci/drivers/nvidia')
            control.unlink()
            select('nvidia', 1)
            (egl / '50_mesa.json').write_text('{"file_format_version":"1.0.0","ICD":{"library_path":"other.so"}}')
            select('intel', 1)
            (primary / 'dev').write_text('226:1\n')
            select('launch', 1)

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="native-gpu-fixture-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.dev, self.sys, self.proc, self.egl = [self.root / name for name in ("dev", "sys", "proc", "egl")]
        self.anchor = self.root / "usr"
        self.anchor.mkdir()
        (self.dev / "dri").mkdir(parents=True)
        (self.sys / "class/drm").mkdir(parents=True)
        self.egl.mkdir()
        for filename, vendor in (("10_nvidia.json", "nvidia"), ("50_mesa.json", "mesa")):
            (self.egl / filename).write_text(json.dumps({
                "file_format_version": "1.0.0", "ICD": {"library_path": f"libEGL_{vendor}.so.0"}}))
        self.nodes = {}
        self.original_lstat = Path.lstat
        # Failure fixtures do not contact the system syslog transport.
        failure = mock.patch.object(gpu, "fail", side_effect=lambda message: (_ for _ in ()).throw(SystemExit(message)))
        failure.start()
        self.addCleanup(failure.stop)

    def node(self, name, major, minor):
        path = self.dev / name
        path.write_text(f"{major}:{minor}\n")
        path.chmod(0o400)
        self.nodes[path] = (major, minor)
        return path

    def render(self, minor, pci, vendor, driver):
        node = self.node(f"dri/renderD{minor}", 226, minor)
        device = self.sys / "devices" / pci
        entry = device / "drm" / node.name
        entry.mkdir(parents=True)
        (entry / "dev").write_text(f"226:{minor}\n")
        (device / "vendor").write_text(vendor + "\n")
        driver_path = self.sys / "bus/pci/drivers" / driver
        driver_path.mkdir(parents=True, exist_ok=True)
        (device / "driver").symlink_to(driver_path, target_is_directory=True)
        (entry / "device").symlink_to(device, target_is_directory=True)
        (self.sys / "class/drm" / node.name).symlink_to(entry, target_is_directory=True)
        if driver == "nvidia":
            info = self.proc / "driver/nvidia/gpus" / pci / "information"
            info.parent.mkdir(parents=True)
            info.write_text("Device Minor: 2\n")
            self.node("nvidiactl", 195, 255)
            self.node("nvidia2", 195, 2)
        return node, device

    def metadata(self, path, **kwargs):
        raw = self.original_lstat(path, **kwargs)
        if path not in self.nodes or stat.S_ISLNK(raw.st_mode):
            return raw
        fields = {name: getattr(raw, name) for name in dir(raw) if name.startswith("st_")}
        fields.update(st_mode=stat.S_IFCHR | stat.S_IMODE(raw.st_mode),
                      st_rdev=os.makedev(*self.nodes[path]))
        return types.SimpleNamespace(**fields)

    def primary(self, minor, device):
        node = self.node(f"dri/card{minor}", 226, minor)
        entry = device / "drm" / node.name
        entry.mkdir(parents=True)
        (entry / "dev").write_text(f"226:{minor}\n", encoding="ascii")
        (self.sys / "class/drm" / node.name).symlink_to(entry, target_is_directory=True)
        return node

    def select(self, mode):
        result = subprocess.run([str(self.binary), mode,
            *map(str, (self.dev, self.sys, self.proc, self.egl, self.anchor))],
            cwd=self.fixture, env=self.env, capture_output=True, timeout=5)
        if result.returncode:
            self.assertFalse(result.stdout)
            gpu.fail("native GPU fixture rejected selection")
        return gpu._decode_selection(result.stdout, mode, dev_root=self.dev)

    def test_native_parent_admission_rejects_bad_packets_and_never_falls_back(self):
        node = self.render(128, "0000:00:02.0", "0x8086", "i915")[0]
        result = subprocess.run([str(self.binary), 'intel',
            *map(str, (self.dev, self.sys, self.proc, self.egl, self.anchor))],
            cwd=self.fixture, env=self.env, capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 0)
        packet = json.loads(result.stdout)
        self.assertEqual(gpu._decode_selection(result.stdout, 'intel', dev_root=self.dev).node, node)
        for changes in (
                {'version': True}, {'version': 1}, {'vendor': 'nvidia'}, {'node': '../../other'},
                {'environment': {}},
                {'environment': dict(packet['environment'], LD_PRELOAD='/fixture/untrusted')},
                {'environment': dict(packet['environment'], MOZ_DRM_DEVICE='/dev/dri/renderD999')},
                {'environment': dict(packet['environment'], DRI_PRIME='pci-0000_2d_00_0')},
                {'environment': dict(packet['environment'], __EGL_VENDOR_LIBRARY_FILENAMES='/fixture/wrong')},
                {'discovery': packet['bindings']}, {'bindings': []},
                {'bindings': [{'name': 'dri/renderD128', 'identity': ['1', '2', '0']}]},
                {'discovery': [{'name': 'nvidiactl', 'identity': ['1', '2', str(os.makedev(195,255))]}]}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                gpu._decode_selection(json.dumps(dict(packet, **changes)).encode(), 'intel')
        for raw in (b'null', b'{"version":1,"version":2}', b'x' * (gpu.MAX_GPU_PACKET + 1)):
            with self.assertRaises(ValueError):
                gpu._decode_selection(raw, 'intel')
        metadata = types.SimpleNamespace(st_mode=stat.S_IFREG | 0o755,
            st_uid=123, st_gid=123, st_nlink=1)
        with mock.patch.object(gpu.os, 'lstat', return_value=metadata), \
                mock.patch.object(gpu, 'system_owner', return_value=(123,123)), \
                mock.patch.object(gpu.subprocess, 'run', return_value=types.SimpleNamespace(
                    returncode=1, stdout=b'')) as native:
            with self.assertRaises(SystemExit):
                gpu.select('intel')
            native.assert_called_once()
            self.assertEqual(native.call_args.args[0], [gpu.NATIVE_GPU_HELPER, 'intel'])
            self.assertEqual(native.call_args.kwargs['env'], gpu.managed_subprocess_environment())
            self.assertEqual(native.call_args.kwargs['timeout'], 5)

    def test_reported_mapping_and_reversed_enumeration(self):
        for intel, nvidia in ((128, 129), (131, 128)):
            with self.subTest(intel=intel, nvidia=nvidia):
                # Each mapping uses its own private, bounded fixture tree.
                self.setUp()
                intel_node, _ = self.render(intel, "0000:00:02.0", "0x8086", "i915")
                nvidia_node, _ = self.render(nvidia, "0000:2d:00.0", "0x10de", "nvidia")
                for mode, node, pci in (("intel", intel_node, "0000:00:02.0"),
                                        ("nvidia", nvidia_node, "0000:2d:00.0")):
                    selected = self.select(mode)
                    self.assertEqual((selected.vendor, selected.node, selected.pci), (mode, node, pci))
                    command = []
                    with mock.patch.object(Path, "lstat", lambda path, **kw: self.metadata(path, **kw)):
                        selected.add_binds(command, dev_root=self.dev)
                    self.assertIn("/dev/dri/" + node.name, command)
                    other_node = intel_node if mode == "nvidia" else nvidia_node
                    other_index = command.index(str(other_node))
                    self.assertEqual(command[other_index - 1], "--ro-bind")
                    if mode == "nvidia":
                        self.assertEqual(command, [
                            "--dir", "/dev/dri",
                            "--ro-bind", str(intel_node), "/dev/dri/" + intel_node.name,
                            "--dev-bind", str(nvidia_node), "/dev/dri/" + nvidia_node.name,
                            "--dev-bind", str(self.dev / "nvidiactl"), "/dev/nvidiactl",
                            "--dev-bind", str(self.dev / "nvidia2"), "/dev/nvidia2",
                        ])
                    self.assertFalse(any("card0" in arg or "uvm" in arg or "kfd" in arg for arg in command))

    def test_environment_cannot_fall_back_to_other_egl_vendor(self):
        self.render(128, "0000:00:02.0", "0x8086", "i915")
        self.render(129, "0000:2d:00.0", "0x10de", "nvidia")
        environment = {name: "hostile-selection" for name in gpu.SELECTOR_NAMES}
        selected = self.select("nvidia")
        selected.apply_environment(environment)
        self.assertNotIn("DRI_PRIME", environment)
        self.assertNotIn("__EGL_VENDOR_LIBRARY_DIRS", environment)
        self.assertEqual(environment["__EGL_VENDOR_LIBRARY_FILENAMES"], "/usr/share/glvnd/egl_vendor.d/10_nvidia.json")
        self.assertEqual(environment["MOZ_DRM_DEVICE"], str(selected.node))
        self.select("intel").apply_environment(environment)
        self.assertEqual(environment["DRI_PRIME"], "pci-0000_00_02_0")
        self.assertNotIn("__NV_PRIME_RENDER_OFFLOAD", environment)
        self.assertNotIn("GBM_BACKEND", environment)

    def test_identity_selection_neither_probes_nor_grants_renderer_access(self):
        intel, _ = self.render(128, "0000:00:02.0", "0x8086", "i915")
        nvidia, _ = self.render(129, "0000:2d:00.0", "0x10de", "nvidia")
        # The selector is not the eventual renderer. Even a failed advisory
        # permission probe must not change identity selection or file modes.
        for path in self.nodes:
            path.chmod(0o400)
        for mode, node in (("intel", intel), ("nvidia", nvidia)):
            with self.subTest(mode=mode), mock.patch.object(
                    os, "access", side_effect=AssertionError("device access probe")):
                selected = self.select(mode)
            self.assertEqual(selected.node, node)
        for path in self.nodes:
            self.assertEqual(stat.S_IMODE(self.original_lstat(path).st_mode), 0o400)

    def test_missing_selected_nvidia_control_node_cannot_use_another_gpu(self):
        self.render(129, "0000:2d:00.0", "0x10de", "nvidia")
        self.node("nvidia0", 195, 0)
        (self.dev / "nvidia2").unlink()
        with self.assertRaises(SystemExit): self.select("nvidia")

    def test_identity_selection_still_rejects_symlinks_and_nondevices(self):
        node, _ = self.render(128, "0000:00:02.0", "0x8086", "i915")
        del self.nodes[node]
        node.chmod(0o600)
        node.write_text("not a device\n")
        with self.assertRaises(SystemExit): self.select("intel")
        other = node.with_name("replacement")
        node.rename(other)
        node.symlink_to(other)
        with self.assertRaises(SystemExit): self.select("intel")

    def test_missing_ambiguous_driver_mismatch_and_missing_vendor_reject(self):
        node, device = self.render(128, "0000:00:02.0", "0x8086", "i915")
        with self.assertRaises(SystemExit): self.select("nvidia")
        self.render(129, "0000:00:03.0", "0x8086", "xe")
        with self.assertRaises(SystemExit): self.select("intel")
        (device / "vendor").write_text("0x10de\n")
        with self.assertRaises(SystemExit): self.select("nvidia")
        (device / "vendor").write_text("0x8086\n")
        (self.egl / "50_mesa.json").unlink()
        # The other GPU is still ambiguous: do not bypass that gate to guess.
        with self.assertRaises(SystemExit): self.select("launch")

    def test_missing_or_inconsistent_egl_manifest_rejects(self):
        self.render(128, "0000:00:02.0", "0x8086", "i915")
        (self.egl / "50_mesa.json").write_text('{"file_format_version":"1.0.0","ICD":{"library_path":"other.so"}}')
        with self.assertRaises(SystemExit): self.select("intel")
        (self.egl / "50_mesa.json").unlink()
        with self.assertRaises(SystemExit): self.select("intel")

    def test_other_unavailable_adapter_does_not_block_explicit_intel(self):
        node, _ = self.render(128, "0000:00:02.0", "0x8086", "i915")
        _, other = self.render(129, "0000:2d:00.0", "0x10de", "nvidia")
        (other / "driver").unlink()
        self.assertEqual(self.select("intel").node, node)
        with self.assertRaises(SystemExit): self.select("nvidia")

    def test_automatic_nonpci_renderer_retains_software_launch_but_cannot_satisfy_explicit_vendor(self):
        _, device = self.render(128, "0000:00:03.0", "0x1af4", "virtio_gpu")
        self.assertIsNone(self.select("launch"))
        (device / "vendor").unlink()
        self.assertIsNone(self.select("launch"))
        with self.assertRaises(SystemExit): self.select("intel")
        with self.assertRaises(SystemExit): self.select("nvidia")

    def test_replaced_device_rejects_without_publishing_partial_binds(self):
        node, _ = self.render(128, "0000:00:02.0", "0x8086", "i915")
        selected = self.select("intel")
        self.nodes[node] = (226, 129)
        command = ["existing"]
        with mock.patch.object(Path, "lstat", lambda path, **kw: self.metadata(path, **kw)):
            with self.assertRaises(SystemExit): selected.add_binds(command, dev_root=self.dev)
        self.assertEqual(command, ["existing"])

    def test_chromium_exact_node_replaces_conflicts_preserving_operands(self):
        self.render(129, "0000:2d:00.0", "0x10de", "nvidia")
        selected = self.select("nvidia")
        result = selected.chromium_arguments(["browser", "--render-node-override=/dev/dri/renderD128",
                                               "--", "--render-node-override=operand"])
        self.assertEqual(result, ["browser", "--render-node-override=" + str(selected.node),
                                  "--hardware-video-device-path=" + str(selected.node),
                                  "--", "--render-node-override=operand"])

    def test_hybrid_main_device_metadata_does_not_grant_other_renderer(self):
        intel, intel_device = self.render(131, "0000:00:02.0", "0x8086", "i915")
        nvidia, nvidia_device = self.render(128, "0000:2d:00.0", "0x10de", "nvidia")
        primary = [self.primary(1, intel_device), self.primary(0, nvidia_device)]
        selected = self.select("nvidia")
        command = []
        with mock.patch.object(Path, "lstat", lambda path, **kw: self.metadata(path, **kw)):
            selected.add_binds(command, dev_root=self.dev)
        for node in primary:
            index = command.index(str(node))
            self.assertEqual(command[index - 1], "--ro-bind")
        self.assertEqual(command[command.index(str(intel)) - 1], "--ro-bind")
        self.assertIn(str(nvidia), command)
        mounts.validate_no_host_display_device_binds("vivaldi", command)
        with mock.patch.object(mounts, "fail", side_effect=SystemExit), self.assertRaises(SystemExit):
            mounts.validate_no_host_display_device_binds("vivaldi", ["--dev-bind", "/dev/dri/card0", "/dev/dri/card0"])
        self.nodes[primary[0]] = (226, 7)
        command = ["existing"]
        with mock.patch.object(Path, "lstat", lambda path, **kw: self.metadata(path, **kw)):
            with self.assertRaises(SystemExit): selected.add_binds(command, dev_root=self.dev)
        self.assertEqual(command, ["existing"])

    def test_reported_main_render_device_remains_discoverable_without_open_authority(self):
        intel, intel_device = self.render(128, "0000:00:02.0", "0x8086", "i915")
        nvidia, nvidia_device = self.render(129, "0000:2d:00.0", "0x10de", "nvidia")
        self.primary(1, intel_device)
        self.primary(0, nvidia_device)
        selected = self.select("nvidia")
        # wayland-info in the supplied debugsys capture reports main_device
        # 0xE280 == makedev(226, 128), not either primary node's dev_t.
        self.assertEqual(os.makedev(226, 128), 0xE280)
        discovery = dict(selected.discovery)
        self.assertEqual(discovery[intel][2], os.makedev(226, 128))
        self.assertNotIn(nvidia, discovery)
        self.assertEqual([p for p, _identity in selected.bindings],
                         [nvidia, self.dev / "nvidiactl", self.dev / "nvidia2"])

    def test_primary_metadata_requires_matching_kernel_identity(self):
        _, device = self.render(128, "0000:00:02.0", "0x8086", "i915")
        self.primary(0, device)
        (device / "drm/card0/dev").write_text("226:1\n", encoding="ascii")
        with self.assertRaises(SystemExit): self.select("intel")

    def test_render_metadata_does_not_consume_the_primary_inventory_bound(self):
        _, intel_device = self.render(128, "0000:00:02.0", "0x8086", "i915")
        self.render(129, "0000:2d:00.0", "0x10de", "nvidia")
        for minor in range(16):
            self.primary(minor, intel_device)
        selected = self.select("nvidia")
        self.assertEqual(sum(path.name.startswith("card") for path, _identity in selected.discovery), 16)


if __name__ == "__main__":
    unittest.main()
