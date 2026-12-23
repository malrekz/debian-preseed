"""Authored role package selection; signed candidate/link checks are operator-only."""
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
from isolation import require_test_isolation
require_test_isolation()

WPE = {'libwpewebkit-2.0-dev', 'libwpewebkit-2.0-1',
       'libpng-dev', 'libjpeg62-turbo-dev', 'libwebp-dev',
       'gstreamer1.0-pipewire'}
LUAJIT = {'luajit', 'libluajit-5.1-dev'}
VULKAN = {'mesa-vulkan-drivers'}


class WebAppRolePackages(unittest.TestCase):
    def test_exact_forky_desktop_roles(self):
        for suite in ('forky', 'trixie'):
            roles = ROOT / 'd-i' / suite / 'classes/class-select/role'
            for path in roles.rglob('*.cfg'):
                role = path.relative_to(roles).as_posix()
                enabled = suite == 'forky' and role in {
                    'desktop/base.cfg', 'desktop/medium.cfg', 'desktop/full.cfg'}
                with self.subTest(suite=suite, role=role):
                    packages = set()
                    for line in path.read_text(encoding='utf-8').splitlines():
                        if line.startswith('d-i pkgsel/include string '):
                            packages.update(word.split('/', 1)[0]
                                            for word in line.split()[3:])
                    if enabled:
                        self.assertTrue(WPE | LUAJIT | VULKAN <= packages)
                    else:
                        self.assertFalse(WPE & packages)


if __name__ == '__main__':
    unittest.main()
