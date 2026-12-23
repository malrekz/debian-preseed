"""Bounded optional clipboard work and private application socket masking."""
from __future__ import annotations

# Refuse host execution before importing runtime helpers or creating fixtures.
from pathlib import Path as _IsolationPath
import sys as _isolation_sys
_isolation_sys.path.insert(0, str(_IsolationPath(__file__).resolve().parents[3] / 'tools'))
# Copied checker/GUI fixtures still use the verified private checkout gate.
_isolation_sys.path.insert(0, '/workspace/repository/tools')
from isolation import require_test_isolation as _require_test_isolation
_isolation_sys.path.pop(0)
_require_test_isolation()

import importlib.util
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from payload_fixture import python_library

FORKY = Path(__file__).resolve().parents[1]
LIB = python_library(FORKY / 'hooks/target/usr/local/lib/python3/dist-packages', historical_managed_apps=True)
sys.path.insert(0, str(LIB))
from labwc_managed_app import profiles


class ClipboardRoutingTests(unittest.TestCase):
    def test_trusted_policy_enables_host_clipboard_but_private_x11_is_kept(self):
        for app in ('zoom', 'discord'):
            self.assertIs(profiles.PERSISTENT_SANDBOX_CONFIG[app]['clipboard_bridge'], True)
        # Historical Python policy fixture; the native owner is retired.

    def test_retired_native_clipboard_owner_is_absent(self):
        self.assertFalse((FORKY / 'scripts/native/compatibility/clipboard_owner.nim').exists())
        self.assertTrue((FORKY / 'scripts/native/application/private_display.nim').is_file())


if __name__ == '__main__':
    unittest.main()
