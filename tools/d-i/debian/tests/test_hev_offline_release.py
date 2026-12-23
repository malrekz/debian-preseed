"""Pinned HEV offline inventory contract; no real target or vendor execution."""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from isolation import require_test_isolation
require_test_isolation()

import re
import subprocess
import tempfile
import unittest

SEED = Path(__file__).resolve().parents[1]
PROFILES = SEED / 'hosts/profiles'


def release_data(path):
    return dict(re.findall(r'^(HEV_[A-Z0-9_]+)="([^"]*)"$',
                           path.read_text(encoding='utf-8'), re.M))


def definition(relative, name):
    text = (SEED / relative).read_text(encoding='utf-8')
    match = re.search(r'^' + re.escape(name) + r'\(\) [({]\n.*?^[)}]\n',
                      text, re.M | re.S)
    if match is None:
        raise AssertionError('missing shell definition: ' + name)
    return match[0]


class HevOfflineRelease(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='hev-release-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.defaults = release_data(PROFILES / 'shared.env')
        self.policy = {**self.defaults, **release_data(PROFILES / 'desktop/shared-de.env')}
        module = 'scripts/common/modules/external-storage.sh'
        self.definitions = definition(module, 'external_digest_valid')
        self.definitions += definition(module, 'installer_hev_source_select')
        self.definitions += definition('scripts/common/modules/offline-snapshot.sh',
                                       'offline_selection_direct_artifacts')
        self.stubs = r'''
installer_desktop_class_selected() { [ "$ROLE" = desktop ]; }
installer_tools_class_selected() { return 1; }
installer_plan_value() {
  case "$1" in codex_enable|whisper_enable|llama_enable) printf 'false\n' ;; *) return 99 ;; esac
}
'''

    def invoke(self, body, policy=None, role='desktop'):
        environment = {**(self.policy if policy is None else policy),
                       'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'HOME': str(self.root),
                       'TMPDIR': str(self.root), 'TMP': str(self.root), 'TEMP': str(self.root),
                       'ROLE': role}
        return subprocess.run(['/bin/sh', '-eu', '-c', self.definitions + self.stubs + body],
                              env=environment, cwd=self.root, capture_output=True, timeout=5)

    def test_offline_inventory_uses_same_selected_pin(self):
        for path in sorted((PROFILES / 'desktop').glob('*.env')):
            self.assertNotIn('TUN2SOCKS_', path.read_text())
            policy = {**self.policy, **release_data(path)}
            result = self.invoke('offline_selection_direct_artifacts\n', policy)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.decode().splitlines(), [
                policy['HEV_TPROXY_SHA256'] + '|16777216',
                policy['HEV_TUNNEL_SHA256'] + '|16777216',
            ])
        server = self.invoke('offline_selection_direct_artifacts\n', role='server')
        self.assertEqual(server.returncode, 0, server.stderr)
        self.assertEqual(server.stdout, b'')
        for change in (
                {'HEV_TPROXY_SHA256': 'wrong'},
                {'HEV_TUNNEL_VERSION': 'latest'},
                {'HEV_TPROXY_VERSION': 'latest'},
                {'HEV_TUNNEL_SHA256': 'wrong'}):
            result = self.invoke('offline_selection_direct_artifacts\n',
                                 {**self.policy, **change})
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, b'')
