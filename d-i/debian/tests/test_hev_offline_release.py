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
            self.assertEqual(policy['HEV_TPROXY_SOURCE_BUILD'], '0')
            self.assertEqual(policy['HEV_TUNNEL_SOURCE_BUILD'], '0')
            self.assertEqual(policy['HEV_SERVER_SOURCE_BUILD'], '0')
            result = self.invoke('offline_selection_direct_artifacts\n', policy)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.decode().splitlines(), [
                policy['HEV_TPROXY_SHA256'] + '|16777216',
                policy['HEV_TUNNEL_SHA256'] + '|16777216',
                policy['HEV_SERVER_SHA256'] + '|16777216',
            ])
        source_both = self.invoke(
            'offline_selection_direct_artifacts\n',
            {**self.policy, 'HEV_TPROXY_SOURCE_BUILD': '1',
             'HEV_TUNNEL_SOURCE_BUILD': '1', 'HEV_SERVER_SOURCE_BUILD': '1'},
        )
        self.assertEqual(source_both.returncode, 0, source_both.stderr)
        self.assertEqual(source_both.stdout.decode().splitlines(), [
            self.policy['HEV_TPROXY_SOURCE_SHA256'] + '|16777216',
            self.policy['HEV_TUNNEL_SOURCE_SHA256'] + '|16777216',
            self.policy['HEV_SERVER_SOURCE_SHA256'] + '|16777216',
        ])
        mixed = self.invoke(
            'offline_selection_direct_artifacts\n',
            {**self.policy, 'HEV_TPROXY_SOURCE_BUILD': '1',
             'HEV_TUNNEL_SOURCE_BUILD': '0', 'HEV_SERVER_SOURCE_BUILD': '0'},
        )
        self.assertEqual(mixed.returncode, 0, mixed.stderr)
        self.assertEqual(mixed.stdout.decode().splitlines(), [
            self.policy['HEV_TPROXY_SOURCE_SHA256'] + '|16777216',
            self.policy['HEV_TUNNEL_SHA256'] + '|16777216',
            self.policy['HEV_SERVER_SHA256'] + '|16777216',
        ])
        server = self.invoke('offline_selection_direct_artifacts\n', role='server')
        self.assertEqual(server.returncode, 0, server.stderr)
        self.assertEqual(server.stdout, b'')
        for change in (
                {'HEV_TPROXY_SOURCE_BUILD': ''},
                {'HEV_TPROXY_SOURCE_BUILD': '2'},
                {'HEV_TUNNEL_SOURCE_BUILD': 'true'},
                {'HEV_SERVER_SOURCE_BUILD': ''},
                {'HEV_SERVER_SOURCE_BUILD': 'true'},
                {'HEV_TPROXY_SHA256': 'wrong'},
                {'HEV_TUNNEL_SHA256': 'wrong'},
                {'HEV_SERVER_SHA256': 'wrong'},
                {'HEV_TPROXY_URL': 'https://example.invalid/hev-socks5-tproxy-linux-x86_64'},
                {'HEV_TUNNEL_URL': 'https://example.invalid/hev-socks5-tunnel-linux-x86_64'},
                {'HEV_SERVER_URL': 'https://example.invalid/hev-socks5-server-linux-x86_64'},
                {'HEV_TPROXY_SOURCE_BUILD': '1', 'HEV_TPROXY_SOURCE_SHA256': 'wrong'},
                {'HEV_TUNNEL_SOURCE_BUILD': '1', 'HEV_TUNNEL_SOURCE_SHA256': 'wrong'},
                {'HEV_SERVER_SOURCE_BUILD': '1', 'HEV_SERVER_SOURCE_SHA256': 'wrong'},
                {'HEV_TPROXY_SOURCE_BUILD': '1', 'HEV_TPROXY_SOURCE_URL': 'https://example.invalid/hev-socks5-tproxy-2.15.0.tar.xz'},
                {'HEV_SERVER_SOURCE_BUILD': '1', 'HEV_SERVER_SOURCE_URL': 'https://example.invalid/hev-socks5-server-2.15.0.tar.xz'},
                {'HEV_TUNNEL_VERSION': 'latest'},
                {'HEV_TPROXY_VERSION': 'latest'},
                {'HEV_SERVER_VERSION': 'latest'}):
            result = self.invoke('offline_selection_direct_artifacts\n',
                                 {**self.policy, **change})
            self.assertNotEqual(result.returncode, 0, change)
            self.assertEqual(result.stdout, b'')

    def test_runtime_proxy_server_selector_fails_closed(self):
        selector = definition('scripts/common/modules/app-veth-identity.sh',
                              'installer_runtime_proxy_server_driver')
        for value, expected in (('hev', 'hev-socks5-server'), ('3proxy', '3proxy')):
            result = subprocess.run(
                ['/bin/sh', '-eu', '-c', selector + 'installer_runtime_proxy_server_driver\n'],
                env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'RUNTIME_PROXY_SERVER': value},
                capture_output=True, text=True, timeout=5,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), expected)
        for bad in ('', 'HEV', '3PROXY', 'hev ', 'squid'):
            result = subprocess.run(
                ['/bin/sh', '-eu', '-c', selector + 'installer_runtime_proxy_server_driver\n'],
                env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'RUNTIME_PROXY_SERVER': bad},
                capture_output=True, text=True, timeout=5,
            )
            self.assertNotEqual(result.returncode, 0, bad)
            self.assertEqual(result.stdout, '')
