"""Unexecuted static fixtures for the Desktop Appearance picker contract.

The repository forbids running these fixtures on the host. They inspect source
and define bounded logic cases with fake widgets; they never import GTK, start
Fuzzel, Mako, a service manager, or a desktop bus.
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


class AppearancePickerContractFixtures(unittest.TestCase):
    root = Path(__file__).resolve().parents[1]

    def _source(self, relative: str) -> str:
        return (self.root / relative).read_text(encoding='utf-8')

    def test_picker_uses_native_icon_metadata_with_newline_records(self):
        native = 'scripts/native/labwc-appearance/'
        model = self._source(native + 'menu_model.nim')
        driver = self._source(native + 'menu_driver.nim')
        registry = self._source('hooks/target/usr/local/share/desktop/labwc-appearance/menu-icons.json.tmpl')
        self.assertIn('__THEME_LABWC_APPEARANCE_MENU_MAKO_THEMES_ICON_NAME__', registry)
        self.assertIn('__THEME_FUZZEL_MENU_ACTION_HELP_ICON_NAME__', registry)
        self.assertIn('LABWC_FUZZEL_MANAGED_ICONS=0', driver)
        self.assertIn('"--dmenu"', driver)
        self.assertNotIn('"--dmenu0"', driver)
        self.assertIn(r'\0icon\x1f', model)
        self.assertIn('selectedLabel(labels, response.output, response.status)', driver)

    def test_mako_is_a_captured_rendered_and_refreshable_component(self):
        native = 'scripts/native/labwc-appearance/'
        self.assertIn('"mako/config"', self._source(native + 'journal.nim'))
        render = self._source(native + 'preset_render.nim')
        self.assertIn('base == "mako/config"', render)
        self.assertIn('some(baseline.get(raw))', render)
        self.assertIn('scopeMako', self._source(native + 'coordinator.nim'))
        self.assertIn('of waybarUnit, makoUnit: reloadUnit', self._source(native + 'session_ops.nim'))
        self.assertIn('"mako.service"', self._source(native + 'bounded_transport.nim'))
        apparmor = self._source('hooks/target/etc/apparmor.d/desktop/labwc-appearance')
        self.assertIn('.config/mako/config', apparmor)
        self.assertIn('kitty,mako', apparmor)

    def test_editor_reads_installed_values_before_rendering_color_updates(self):
        native = 'scripts/native/labwc-appearance/'
        worker = self._source(native + 'editor_worker.nim')
        editor = self._source(native + 'gtk_editor.nim')
        self.assertIn('buildSnapshot(reg, anchors, readSnapshotInputs', worker)
        self.assertIn('applyFieldsVerified(', worker)
        self.assertIn('startRequest(reply(nextGeneration(), "snapshot"))', editor)
        self.assertIn('gtk_color_dialog_button_new', editor)
        self.assertIn('gtk_editable_get_text', editor)

    def test_proxy_accepts_only_terminal_dot_prefix_wildcards(self):
        source = self._source(
            'hooks/target/usr/local/lib/desktop/python3/dist-packages/'
            'labwc_managed_app/dbus_proxy.py'
        )
        self.assertIn(r'(?:\.\*)?\Z', source)
        self.assertIn('socket_stat.st_nlink != 1', source)
        self.assertIn('temp_root_stat.st_uid != os.getuid()', source)
        self.assertIn('org.freedesktop.portal.*', self._source(
            'hooks/target/usr/local/lib/desktop/python3/dist-packages/'
            'labwc_managed_app/profiles.py.tmpl'
        ))
        self.assertIn('org.mpris.MediaPlayer2.vivaldi.*', self._source(
            'hooks/target/usr/local/lib/desktop/python3/dist-packages/'
            'labwc_managed_app/profiles.py.tmpl'
        ))


if __name__ == '__main__':
    unittest.main()
