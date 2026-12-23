"""Native Power Profiles executable admission in the isolated guest."""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from isolation import require_test_isolation
require_test_isolation()
import tempfile
import unittest

class NativePowerProfiles(unittest.TestCase):
    def test_native_broker_contract_and_admission(self):
        import importlib.util
        import shutil
        from fixture_render import rendered_path_text
        if shutil.which('nim') != '/usr/bin/nim' or not shutil.which('gcc'):
            self.skipTest('native compiler required in the isolated guest')
        seed=Path(__file__).resolve().parents[1]
        native=seed/'scripts/native'
        spec=importlib.util.spec_from_file_location('power_profiles_native_fixture',native/'build-waybar-run.py')
        compiler=importlib.util.module_from_spec(spec)
        spec.loader.exec_module(compiler)
        with tempfile.TemporaryDirectory(prefix='native-power-profiles-') as name:
            work=Path(name)
            (work/'source.nim').write_text(rendered_path_text((native/'hardware-tuning-power-profiles.nim').read_text()))
            binary=compiler.build(work,'power-profiles-adapter')
            compiler.executable_admission_smoke(binary,work,'power-profiles-adapter')
            compiler.appearance_smoke(binary,work,'power-profiles-adapter')
        stage=(seed/'scripts/common/hardware-tuning.sh').read_text()
        self.assertIn('installer_compile_native_helper power-profiles-adapter || exit',stage)
        unit=(seed/'hooks/target/etc/systemd/common/system/power-profiles-daemon.service.d/50-hardware-tuning.conf.tmpl').read_text()
        self.assertIn('MemoryDenyWriteExecute=yes',unit)

