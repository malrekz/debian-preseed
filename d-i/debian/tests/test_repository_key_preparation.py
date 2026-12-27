"""Fixture-only regressions for online repository key and artifact helpers.

No native downloader, chroot, debconf, removable mount, or APT operation runs
in these tests. The production online-artifacts shell module is sourced with
local fixture files and stubbed target transport boundaries.
"""
from __future__ import annotations

from pathlib import Path as _IsolationPath
import sys as _isolation_sys
_isolation_sys.path.insert(0, str(_IsolationPath(__file__).resolve().parents[3] / 'tools'))
_isolation_sys.path.insert(0, '/workspace/repository/tools')
from isolation import require_test_isolation as _require_test_isolation
_isolation_sys.path.pop(0)
_require_test_isolation()

import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest

SOURCE = Path(__file__).resolve().parents[1] / "scripts"
MODULE = SOURCE / "common/modules/online-artifacts.sh"


class OnlineArtifactAndKeyHelperTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def invoke(self, script, *args):
        return subprocess.run(
            ["/bin/sh", "-eu", "-c", script, "fixture", str(MODULE),
             str(self.root), *args],
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C",
                 "HOME": str(self.root), "TMPDIR": str(self.root)},
            text=True, capture_output=True, timeout=15, check=False,
        )

    def test_target_https_key_uses_bounded_multi_address_retry(self):
        source = MODULE.read_text(encoding="utf-8")
        self.assertIn("installer_target_https_key()", source)
        self.assertIn("class BoundedHTTPSConnection", source)
        self.assertIn("socket.getaddrinfo(self.host, self.port", source)
        self.assertIn("for attempt in range(2):", source)
        self.assertIn("installer_key_size_valid", source)

    def test_key_size_and_digest_validation_boundaries(self):
        valid_key = self.root / "valid.asc"
        valid_key.write_bytes(b"fixture-key\n")
        empty_key = self.root / "empty.asc"
        empty_key.write_bytes(b"")
        oversized_key = self.root / "oversized.asc"
        oversized_key.write_bytes(b"x" * 32769)
        symlink_key = self.root / "link.asc"
        symlink_key.symlink_to(valid_key)

        digest = hashlib.sha256(b"fixture-key\n").hexdigest()
        script = r'''
. "$1"
root=$2
digest=$3
installer_digest_valid "$digest"
! installer_digest_valid "not-a-digest"
installer_key_size_valid "$root/valid.asc"
! installer_key_size_valid "$root/empty.asc"
! installer_key_size_valid "$root/oversized.asc"
! installer_key_size_valid "$root/link.asc"
installer_artifact_stage_candidate "$root/valid.asc" "$digest" 1024
! installer_artifact_stage_candidate "$root/valid.asc" "0000000000000000000000000000000000000000000000000000000000000000" 1024
! installer_artifact_stage_candidate "$root/valid.asc" "$digest" 4
'''
        result = self.invoke(script, digest)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_hev_source_selector_validates_binary_and_source_pins(self):
        digest = "a" * 64
        script = r'''
. "$1"
HEV_TPROXY_SOURCE_BUILD=0
HEV_TPROXY_VERSION=2.15.0
HEV_TPROXY_URL=https://github.com/heiher/hev-socks5-tproxy/releases/download/2.15.0/hev-socks5-tproxy-linux-x86_64
HEV_TPROXY_SHA256=$3
installer_hev_source_select tproxy
[ "$hev_name" = hev-socks5-tproxy ]
[ "$hev_url" = "$HEV_TPROXY_URL" ]
[ "$hev_digest" = "$3" ]
HEV_TPROXY_URL=https://evil.invalid/hev-socks5-tproxy-linux-x86_64
! installer_hev_source_select tproxy
'''
        result = self.invoke(script, digest)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
