"""Isolated declarative appearance data and native recovery inventory contracts."""
from __future__ import annotations

from pathlib import Path as _IsolationPath
import sys as _isolation_sys
_isolation_sys.path.insert(0, str(_IsolationPath(__file__).resolve().parents[3] / 'tools'))
from isolation import require_test_isolation as _require_test_isolation
_isolation_sys.path.pop(0)
_require_test_isolation()

from dataclasses import asdict
import json
import re
from pathlib import Path
import sys
import unittest

SEED = Path(__file__).resolve().parents[1]
NATIVE = SEED / 'scripts/native/labwc-appearance'
DATA = SEED / 'hooks/target/usr/local/share/desktop/labwc-appearance'
sys.path.insert(0, str(SEED / 'scripts/desktop'))
from appearance_setup.theme_catalog import decode_variants


class AppearanceNativeCatalogFixtures(unittest.TestCase):
    def test_complete_ordered_palette_roles_and_assets(self):
        value = json.loads((DATA / 'catalog.json').read_bytes())
        self.assertEqual(value['schema'], 1)
        self.assertEqual(len(value['profiles']), 42)
        self.assertEqual(value['profiles'][0]['id'], 'midnight-slate')
        self.assertEqual(value['profiles'][0]['background'], '#111827')
        self.assertEqual([x['id'] for x in value['components']],
                         ['fuzzel', 'waybar', 'taskview', 'calendar-popup', 'dock',
                          'greeter', 'terminal', 'swaylock', 'mako', 'tomat'])
        roles = {'surface', 'surface_alt', 'hover', 'pressed', 'muted', 'disabled',
                 'selection_text', 'accent_hover', 'accent_pressed', 'border', 'glow',
                 'shadow', 'success', 'warning', 'error', 'ansi'}
        self.assertEqual(len({x['id'] for x in value['profiles']}), 42)
        anim_modes = set()
        for profile in value['profiles']:
            self.assertIn(profile.get('waybar_hover_animation'), {'none', 'status', 'all'})
            anim_modes.add(profile['waybar_hover_animation'])
            self.assertEqual(set(profile['roles']), roles)
            self.assertEqual(len(profile['roles']['ansi']), 16)
            colors = [profile[x] for x in ('background', 'foreground', 'accent')]
            colors += [profile['roles'][x] for x in roles - {'ansi'}]
            colors += profile['roles']['ansi']
            for color in colors:
                self.assertRegex(color, r'^#[0-9a-f]{6}$')
        self.assertEqual(anim_modes, {'none', 'status', 'all'})
        for key, count in (('icons', 42), ('pointers', 48)):
            groups = value[key]
            self.assertEqual(len(groups), 20)
            self.assertEqual(len({group['id'] for group in groups}), 20)
            names = [name for group in groups for name in group['variants']]
            self.assertEqual(len(names), count)
            for name in names:
                self.assertRegex(name, r'^[A-Za-z0-9][A-Za-z0-9_.+-]{0,127}$')

    def test_installation_provider_adapter_matches_authoritative_catalog(self):
        raw = (DATA / 'catalog.json').read_bytes()
        document = json.loads(raw)
        self.assertLessEqual(len(raw), 256 * 1024)
        self.assertEqual(len(document['families']), 20)
        expected = []
        for family in document['families']:
            for row in family['variants']:
                expected.append({'identity': row['id'], 'family': family['id'],
                                 **{k: v for k, v in row.items() if k != 'id'}})
        actual = decode_variants(raw)
        self.assertEqual(len(actual), 50)
        self.assertEqual([asdict(item) for item in actual], expected)
        for mutate in ('gtk', 'qt_source', 'id'):
            changed = json.loads(raw)
            changed['families'][0]['variants'][0][mutate] = '../invalid'
            with self.assertRaises(ValueError):
                decode_variants(json.dumps(changed).encode())
        with self.assertRaises(ValueError):
            decode_variants(raw.replace(b'"schema": 1', b'"schema": 1, "schema": 1', 1))

    def test_native_journal_inventory_covers_every_account_mapping(self):
        source = (NATIVE / 'journal.nim').read_text(encoding='utf-8')
        base = re.search(r'LegacyNativeFiles\* = (\[.*?\])', source, re.S)
        optional = re.search(r'OptionalFiles = (\[.*?\])', source, re.S)
        self.assertIsNotNone(base)
        self.assertIsNotNone(optional)
        paths = json.loads(base.group(1))
        optional_paths = json.loads(optional.group(1))
        self.assertEqual(len(paths), len(set(paths)))
        self.assertEqual(len(optional_paths), len(set(optional_paths)))
        self.assertLessEqual(set(optional_paths), set(paths))
        registry = json.loads((DATA / 'fields.json.tmpl').read_bytes())
        mapped = {mapping['path'] for field in registry['fields'] for mapping in field['mappings']
                  if not mapping['path'].startswith('__INSTALLER_PATH_DIR_ETC__/')}
        self.assertLessEqual(mapped, set(paths))
        self.assertIn('labwc/themerc-override', paths)
        self.assertIn('tomat/overlay.css', paths)
        for path in paths:
            self.assertFalse(path.startswith('/'))
            self.assertTrue(all(part not in ('', '.', '..') for part in path.split('/')))

    def test_anchor_inventory_matches_all_authored_mappings(self):
        registry = json.loads((SEED / 'hooks/target/usr/local/share/desktop/labwc-appearance/fields.json.tmpl').read_text())
        expected = {}
        for field in registry['fields']:
            for mapping in field['mappings']:
                target = mapping['path'].replace('__INSTALLER_PATH_DIR_ETC__/', 'etc/')
                source = mapping['source'].removeprefix('d-i/debian/')
                self.assertEqual(expected.setdefault(target, source), source)
        rows = [line.split('\t') for line in (NATIVE / 'anchor-sources.tsv').read_text().splitlines()]
        self.assertEqual(len(rows), 42)
        self.assertEqual(dict(rows), expected)
        sources = {path: (SEED / source).read_bytes() for path, source in rows}
        for field in registry['fields']:
            for mapping in field['mappings']:
                target = mapping['path'].replace('__INSTALLER_PATH_DIR_ETC__/', 'etc/')
                self.assertEqual(sources[target].decode().splitlines()[mapping['line'] - 1],
                                 mapping['template'])


if __name__ == '__main__':
    raise SystemExit(unittest.main())
