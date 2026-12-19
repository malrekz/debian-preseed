"""Unexecuted static fixtures for icon and pointer theme integration.

No appearance module, gsettings backend, polkit helper, icon cache utility,
desktop session, or host file is executed in this repository checkout.
"""
from __future__ import annotations

from pathlib import Path as _IsolationPath
import sys as _isolation_sys
_isolation_sys.path.insert(0, str(_IsolationPath(__file__).resolve().parents[3] / 'tools'))
from isolation import require_test_isolation as _require_test_isolation
_isolation_sys.path.pop(0)
_require_test_isolation()

from collections import Counter
import json
import re
from pathlib import Path
import unittest


class AppearanceAssetFixtures(unittest.TestCase):
    root = Path(__file__).resolve().parents[1]

    def test_menu_has_themes_icon_themes_and_pointer_themes(self):
        native = self.root / 'scripts/native/labwc-appearance'
        menu = (native / 'menu_model.nim').read_text(encoding='utf-8')
        catalog = json.loads((self.root / 'hooks/target/usr/local/share/desktop/labwc-appearance/catalog.json').read_bytes())
        for label in ('Icon Themes', 'Pointer Themes', 'Reset Mouse Theme'):
            self.assertIn('"' + label + '"', menu)
        self.assertNotIn('"Reset Pointer Theme"', menu)
        self.assertIn('GtkGreet Themes', [row['label'] for row in catalog['components']])
        self.assertTrue(all(' Profiles' not in row['label'] for row in catalog['components']))

    def test_catalogs_have_twenty_collections_and_transactional_cache_path(self):
        native = self.root / 'scripts/native/labwc-appearance'
        catalog = json.loads((self.root / 'hooks/target/usr/local/share/desktop/labwc-appearance/catalog.json').read_bytes())
        self.assertEqual(len(catalog['icons']), 20)
        self.assertEqual(len(catalog['pointers']), 20)
        self.assertIn('cacheIconsAction', (native / 'session_ops.nim').read_text())
        self.assertIn('"cache-icons"', (native / 'root_dispatch.nim').read_text())
        self.assertIn('gtk-update-icon-cache', (native / 'bounded_transport.nim').read_text())
        selection = (native / 'selection.nim').read_text()
        self.assertIn('"icon_theme"', selection)
        self.assertIn('"pointer_theme"', selection)

    def test_captured_defaults_schema_matches_native_consumers(self):
        native = self.root / 'scripts/native/labwc-appearance'
        capture = (native / 'capture_data.nim').read_text()
        selection = (native / 'selection.nim').read_text()
        self.assertIn('"schema": 3', capture)
        self.assertIn('requireInt(node["schema"], 3, 3)', selection)
        self.assertIn('loadDefaults(', capture)
        stage = (self.root / 'scripts/desktop/components/appearance.sh').read_text()
        self.assertIn('desktop_run_native_appearance_capture --capture', stage)

    def test_native_appearance_registry_matches_authored_source_lines(self):
        registry = json.loads((self.root / 'hooks/target/usr/local/share/desktop/labwc-appearance/fields.json.tmpl').read_text(encoding='utf-8'))
        sources = {}
        for field in registry['fields']:
            for mapping in field['mappings']:
                source = mapping['source']
                with self.subTest(field=field['key'], source=source, line=mapping['line']):
                    if source not in sources:
                        sources[source] = (self.root.parents[1] / source).read_text(encoding='utf-8').splitlines()
                    lines = sources[source]
                    self.assertTrue(1 <= mapping['line'] <= len(lines))
                    self.assertEqual(lines[mapping['line'] - 1], mapping['template'])

    def test_registry_identity_and_mapping_tokens(self):
        registry = json.loads((self.root / 'hooks/target/usr/local/share/desktop/labwc-appearance/fields.json.tmpl').read_text(encoding='utf-8'))
        fields = registry['fields']
        self.assertEqual(len(fields), 589)
        self.assertEqual(len({field['key'] for field in fields}), len(fields))
        self.assertEqual(len(registry['components']), 10)
        self.assertEqual(Counter(field['component'] for field in fields),
                         {component['id']: component['field_count']
                          for component in registry['components']})
        owners = {}
        sources = set()
        targets = set()
        grammars = set()
        authored = duplicates = 0
        for field in fields:
            seen = set()
            for mapping in field['mappings']:
                with self.subTest(field=field['key'], source=mapping['source'], line=mapping['line']):
                    authored += 1
                    sources.add(mapping['source'])
                    targets.add(mapping['path'])
                    grammars.add(mapping['grammar'])
                    tokens = re.findall(r'__(?:THEME|INSTALLER)_[A-Z0-9_]+?__', mapping['template'])
                    self.assertEqual(tokens, mapping['tokens'])
                    index = mapping['target_index']
                    self.assertTrue(0 <= index < len(tokens))
                    self.assertEqual(tokens[index], field['default'])
                    coordinate = (mapping['source'], mapping['line'], index)
                    self.assertEqual(owners.setdefault(coordinate, field['key']), field['key'])
                    identity = json.dumps(mapping, sort_keys=True)
                    if identity in seen:
                        duplicates += 1
                    seen.add(identity)
        # Keep exact duplicate records until native output parity has been tested.
        # Distinct repeated declarations and token positions are not duplicates.
        self.assertEqual((authored, duplicates, len(sources), len(targets), len(grammars)),
                         (701, 33, 42, 42, 14))

    def test_calendar_and_gtk_menu_repeated_declarations_are_distinct(self):
        registry = json.loads((self.root / 'hooks/target/usr/local/share/desktop/labwc-appearance/fields.json.tmpl').read_text(encoding='utf-8'))
        checked = set()
        for field in registry['fields']:
            groups = {}
            for mapping in field['mappings']:
                source = mapping['source']
                if not source.endswith(('/labwc-calendar-popup/style.css.tmpl', '/labwc-webapp-manager/style.css.tmpl', '/waybar/style/gtk.css.tmpl')):
                    continue
                groups.setdefault((source, mapping['template'], mapping['target_index']), []).append(mapping['line'])
            for (source, template, index), actual in groups.items():
                with self.subTest(field=field['key'], source=source, target_index=index):
                    lines = (self.root.parents[1] / source).read_text(encoding='utf-8').splitlines()
                    expected = [number for number, line in enumerate(lines, 1) if line == template]
                    self.assertEqual(sorted(actual), expected)
                    checked.add(source)
        self.assertEqual(len(checked), 3)


    def test_calendar_popup_owns_each_authored_theme_marker_once(self):
        registry = json.loads((self.root / 'hooks/target/usr/local/share/desktop/labwc-appearance/fields.json.tmpl').read_text(encoding='utf-8'))
        source = 'd-i/debian/hooks/target/etc/skel-desktop/.config/labwc-calendar-popup/style.css.tmpl'
        lines = (self.root.parents[1] / source).read_text(encoding='utf-8').splitlines()
        expected = Counter(
            (number, index, token)
            for number, line in enumerate(lines, 1)
            for index, token in enumerate(re.findall(r'__(?:THEME|INSTALLER)_[A-Z0-9_]+?__', line))
            if token.startswith('__THEME_CALENDAR_POPUP_')
        )
        actual = Counter(
            (mapping['line'], mapping['target_index'], field['default'])
            for field in registry['fields'] for mapping in field['mappings']
            if mapping['source'] == source
        )
        self.assertTrue(expected)
        self.assertEqual(actual, expected)

    def test_webapp_manager_owns_each_authored_theme_marker_once(self):
        registry = json.loads((self.root / 'hooks/target/usr/local/share/desktop/labwc-appearance/fields.json.tmpl').read_text(encoding='utf-8'))
        source = 'd-i/debian/hooks/target/etc/skel-desktop/.config/labwc-webapp-manager/style.css.tmpl'
        text = (self.root.parents[1] / source).read_text(encoding='utf-8')
        self.assertNotIn('__THEME_CALENDAR_POPUP_', text)
        lines = text.splitlines()
        expected = Counter(
            (number, index, token)
            for number, line in enumerate(lines, 1)
            for index, token in enumerate(re.findall(r'__(?:THEME|INSTALLER)_[A-Z0-9_]+?__', line))
            if token.startswith('__THEME_WEBAPP_MANAGER_')
        )
        actual = Counter(
            (mapping['line'], mapping['target_index'], field['default'])
            for field in registry['fields'] for mapping in field['mappings']
            if mapping['source'] == source
        )
        self.assertTrue(expected)
        self.assertEqual(actual, expected)
        webapp_fields = [f for f in registry['fields'] if f['key'].startswith('WEBAPP_MANAGER_')]
        self.assertEqual(len(webapp_fields), 9)
        self.assertTrue(all(f['component'] == 'CALENDAR_POPUP' and f['component_label'] == 'Overlays' and f['category'] == 'Web Apps Manager' for f in webapp_fields))
        overlay_fields = [f for f in registry['fields'] if f['component'] == 'CALENDAR_POPUP']
        overlay_categories = []
        for f in overlay_fields:
            if f['category'] not in overlay_categories:
                overlay_categories.append(f['category'])
        self.assertEqual(overlay_categories, ['Calendar Popup', 'Tomat Screen', 'Web Apps Manager'])
        self.assertEqual(len(overlay_fields), 23)


if __name__ == '__main__':
    raise SystemExit(unittest.main())
