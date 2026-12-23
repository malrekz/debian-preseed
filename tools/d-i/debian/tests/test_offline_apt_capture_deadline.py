"""Isolated fixture coverage for the native APT metadata capture boundary."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from isolation import require_test_isolation
require_test_isolation()

MODULE = Path(__file__).resolve().parents[1] / 'scripts/common/modules/offline-apt.sh'

SCRIPT = r"""
. "$1"
fixture=$2
scenario=$3
TARGET_ROOT=$fixture/target
DIR_APT=/etc/apt
DIR_APT_LISTS=/var/lib/apt/lists
EXTERNAL_CACHE_APT=true
source_network_acquisition_allowed() { [ "$scenario" != offline ]; }
installer_info() { printf '%s\n' "$*" >&2; }
installer_fatal_status() { status=$1; shift; printf '%s\n' "$*" >&2; exit "$status"; }
external_cache_mount_root() { printf '%s\n' "$fixture/cache"; }
installer_apt_safe_path() { [ -d "$1" ] && [ ! -L "$1" ]; }
external_private_directory() { printf '%s\n' entered >>"$fixture/probes"; return 1; }
installer_run_bounded() (
  [ "$1:$2" = 900:offline_apt_capture_metadata_worker ] || exit 99
  printf '%s\n' "$1" >>"$fixture/deadlines"
  shift
  case "$scenario" in timeout) exit 124 ;; miss) exit 1 ;; esac
  # Mirror the real supervisor's disabled globbing.
  set -f
  "$@"
)
installer_offline_capture_apt_metadata "$TARGET_ROOT" pre-pkgsel || printf '%s\n' ordinary-miss
printf '%s\n' continued
"""

class AptMetadataDeadline(unittest.TestCase):
    def invoke(self, scenario, *, private_auth=False):
        with tempfile.TemporaryDirectory(prefix='apt-metadata-deadline-') as name:
            root = Path(name)
            auth = root / 'target/etc/apt/auth.conf.d'
            auth.mkdir(parents=True)
            (root / 'target/var/lib/apt/lists').mkdir(parents=True)
            (root / 'deadlines').touch()
            (root / 'probes').touch()
            if private_auth:
                (auth / 'private.conf').write_text('fixture-private\n')
            result = subprocess.run(
                ['/bin/sh', '-eu', '-c', SCRIPT, 'fixture', str(MODULE), name, scenario],
                capture_output=True, text=True, timeout=10,
                env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'HOME': name,
                     'TMPDIR': name, 'TMP': name, 'TEMP': name})
            return result, (root / 'deadlines').read_text(), (root / 'probes').read_text()

    def test_optional_miss_continues_but_timeout_does_not(self):
        result, deadlines, _ = self.invoke('miss')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(deadlines, '900\n')
        self.assertEqual(result.stdout, 'ordinary-miss\ncontinued\n')
        result, deadlines, _ = self.invoke('timeout')
        self.assertEqual(result.returncode, 124, result.stderr)
        self.assertEqual(deadlines, '900\n')
        self.assertNotIn('continued', result.stdout)
        self.assertIn('completion uncertain (phase=pre-pkgsel)', result.stderr)

    def test_private_auth_is_checked_even_in_bounded_child(self):
        result, deadlines, probes = self.invoke('normal', private_auth=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(deadlines, '900\n')
        self.assertEqual(probes, '')
        self.assertNotIn('fixture-private', result.stdout + result.stderr)
        self.assertEqual(result.stdout, 'continued\n')

    def test_offline_does_not_start_capture(self):
        result, deadlines, probes = self.invoke('offline')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(deadlines + probes, '')
        self.assertEqual(result.stdout, 'continued\n')


if __name__ == '__main__':
    unittest.main()
