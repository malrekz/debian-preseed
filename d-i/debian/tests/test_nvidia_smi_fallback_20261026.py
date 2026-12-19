"""Static contract checks for the NVIDIA nvidia-smi clock fallback.

The fixture intentionally does not import the target hardware module, invoke
NVML, execute nvidia-smi, read host devices, or load AppArmor policy.
"""
from __future__ import annotations

from pathlib import Path as _IsolationPath
import sys as _isolation_sys
_isolation_sys.path.insert(0, str(_IsolationPath(__file__).resolve().parents[3] / 'tools'))
from isolation import require_test_isolation as _require_test_isolation
_isolation_sys.path.pop(0)
_require_test_isolation()

from pathlib import Path
import unittest


class NvidiaSmiFallbackStaticTests(unittest.TestCase):
    root = Path(__file__).resolve().parents[1]

    def test_fallback_uses_fixed_bounded_commands_and_modern_legacy_modes(self):
        native = self.root / 'scripts/native/hardware'
        source = (native / 'nvidia_smi.nim').read_text()
        backend = (native / 'nvidia_backend.nim').read_text()
        policy = (self.root / 'hooks/target/etc/apparmor.d/common/abstractions/hardware-tuning-nvidia').read_text()
        for token in ('__INSTALLER_PATH_DIR_USR__/bin/nvidia-smi',
                      'validPhysicalUuid(uuid)', 'ht_smi_trusted', 'commandPath(',
                      'runChild(args,environment,5000,maximum=65536)',
                      'verify()', 'childUnknown', 'UnknownMutation',
                      '"--applications-clocks="', '"--reset-applications-clocks"',
                      '"--lock-gpu-clocks="', '"--lock-memory-clocks="'):
            self.assertIn(token, source)
        self.assertIn('except UnsupportedControl:', backend)
        self.assertIn('smiSetApplication(device.uuid,verify', backend)
        self.assertIn('smiSetLock(device.uuid,verify', backend)
        self.assertIn('/bin/nvidia-smi mrix,', policy)
        self.assertNotIn('shell=True', source)
        self.assertNotIn('python', policy.lower())


if __name__ == '__main__':
    raise SystemExit(unittest.main())
