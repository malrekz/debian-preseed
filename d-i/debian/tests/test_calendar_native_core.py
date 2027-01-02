"""Compile and exercise the real headless calendar sources in isolation."""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from isolation import require_test_isolation
require_test_isolation()

import os
import shutil
import subprocess
import tempfile
import unittest

SEED = Path(__file__).resolve().parents[1]
CLOSURE = (
    'scripts/native/core/serialization.nim',
    'scripts/native/calendar/identity.nim',
    'scripts/native/calendar/effects.nim',
    'scripts/native/calendar/activation.nim',
    'scripts/native/calendar/scheduler.nim',
    'scripts/native/calendar/presentation.nim',
    'tests/fixtures/calendar-native-core.nim',
)
POPUP_MODEL_CLOSURE = (
    'scripts/native/calendar/popup_model.nim',
    'tests/fixtures/calendar-native-popup-model.nim',
)


class NativeCalendarCore(unittest.TestCase):
    def test_project_calendar_runtime_is_native_and_vendor_launchers_are_preserved(self):
        desktop = SEED / 'scripts/desktop/components'
        stage = (desktop / 'target-assets.sh').read_text()
        release = (desktop / 'calendar.sh').read_text()
        service = SEED / 'hooks/target/etc/skel-desktop/.config/systemd/user'
        self.assertIn('installer_compile_native_helper "calendar-$role"', release)
        self.assertIn('initialize fresh native calendar journal', release)
        self.assertIn('for calendar_alias in labwc-agenda labwc-calendar; do', stage)
        self.assertIn('ln -sfnT labwc-app "$calendar_alias_host"', stage)
        self.assertNotIn('${DIR_USR_LOCAL_BIN}/labwc-calendar', release)
        self.assertNotIn('${DIR_USR_LOCAL_BIN}/labwc-agenda', release)
        self.assertIn('labwc-calendar-popup-control', release)
        self.assertIn('labwc-calendar-popup', release)
        self.assertTrue((SEED / 'hooks/target/usr/local/libexec/desktop/calix-fruux-bootstrap').is_file())
        skel = SEED / 'hooks/target/etc/skel-desktop/.config'
        clock = (skel / 'waybar/modules/clock.tmpl').read_text()
        self.assertIn('labwc-calendar-popup-control open', clock)
        self.assertNotIn('waycal', clock.lower())
        menu = (skel / 'waybar/gtk/calendar-menu.xml.tmpl').read_text()
        self.assertIn('id="calendar_agenda"', menu)
        self.assertIn('Open agenda', menu)
        self.assertIn('labwc-calendar-native-coordinator --service',
                      (service / 'labwc-calendar-native.service').read_text())
        self.assertIn('FileDescriptorName=calendar-ui',
                      (service / 'labwc-calendar-native.socket').read_text())
        for name in ('labwc-calendar-worker', 'labwc-local-reminder-worker',
                     'labwc-calendar-reminders-gtk', 'labwc-plans.pl'):
            self.assertNotIn(name, stage)
            self.assertFalse((SEED / 'hooks/target/usr/local/libexec/desktop' / name).exists())
        for name in ('labwc-plans.service', 'labwc-local-reminders.service'):
            self.assertFalse((service / name).exists())

    def test_installer_inventory_accepts_every_calendar_owner(self):
        import re
        native = SEED / 'scripts/native/calendar'
        inventory = (native / 'build-inputs.tsv').read_text(encoding='ascii')
        owners = {row.split('\t', 1)[0] for row in inventory.splitlines()}
        publisher = (SEED / 'scripts/common/modules/target-publication.sh').read_text()
        validator = re.search(r'\$1 !~ /\^calendar-\(([^)]+)\)\$/', publisher)
        self.assertIsNotNone(validator)
        self.assertEqual(owners, {'calendar-' + leaf for leaf in validator[1].split('|')})
        release = (SEED / 'scripts/desktop/components/calendar.sh').read_text()
        role_loop = re.search(r'for role in ([^;]+); do', release)
        self.assertIsNotNone(role_loop)
        self.assertEqual(owners, {'calendar-' + role for role in role_loop[1].split()})
        self.assertIn('calendar-calix', owners)
        for row in inventory.splitlines():
            _, source, _ = row.split('\t')
            self.assertTrue((SEED / source).is_file(), source)

    def test_calendar_popup_uses_center_clock_and_scoped_theme(self):
        native = SEED / 'scripts/native/calendar'
        c = (native / 'popup_gtk.c').read_text()
        self.assertIn('GTK_LAYER_SHELL_EDGE_TOP, TRUE', c)
        for edge in ('LEFT', 'RIGHT', 'BOTTOM'):
            self.assertIn(f'GTK_LAYER_SHELL_EDGE_{edge}, TRUE', c)
        self.assertIn('gtk_widget_set_halign(root, GTK_ALIGN_CENTER)', c)
        self.assertIn('gtk_layer_set_exclusive_zone(GTK_WINDOW(view->window), 0)', c)
        self.assertIn('window.calendar-popup-window', c)
        self.assertIn('GTK_STYLE_PROVIDER_PRIORITY_APPLICATION+1', c)
        self.assertIn('putEnv("GSK_RENDERER","cairo")', (native / 'popup_main.nim').read_text())
        config = SEED / 'hooks/target/etc/skel-desktop/.config/waybar/config.tmpl'
        self.assertEqual(config.read_text().count('"modules-center": ["clock"]'), 2)

    def test_popup_outside_dismissal_is_scoped_and_event_driven(self):
        native = SEED / 'scripts/native/calendar'
        c = (native / 'popup_gtk.c').read_text()
        dismiss = c.split('static void create_dismiss_window(', 1)[1].split('static void load_css(', 1)[0]
        for edge in ('TOP', 'BOTTOM', 'LEFT', 'RIGHT'):
            self.assertIn(f'GTK_LAYER_SHELL_EDGE_{edge}, TRUE', dismiss)
        self.assertIn('GTK_LAYER_SHELL_LAYER_TOP', dismiss)
        self.assertNotIn('GTK_LAYER_SHELL_LAYER_OVERLAY', dismiss)
        self.assertIn('gtk_layer_set_monitor(GTK_WINDOW(window), monitor)', dismiss)
        self.assertIn('gtk_layer_set_exclusive_zone(GTK_WINDOW(window), -1)', dismiss)
        self.assertIn('GTK_LAYER_SHELL_KEYBOARD_MODE_NONE', dismiss)
        self.assertIn('calendar-dismiss-window', dismiss)
        handler = c.split('static gboolean outside_pressed(', 1)[1].split('static void install_outside_controller(', 1)[0]
        self.assertIn('type != GDK_BUTTON_PRESS && type != GDK_TOUCH_BEGIN', handler)
        self.assertIn('gtk_widget_compute_bounds(view->panel, widget, &bounds)', handler)
        self.assertIn('emit(view, LC_POPUP_CLOSE, "outside")', handler)
        self.assertIn('GTK_PHASE_CAPTURE', c)
        create = c.split('static void create_view(', 1)[1].split('int lc_popup_run(', 1)[0]
        self.assertIn('gtk_overlay_add_overlay(GTK_OVERLAY(backdrop), root)', create)
        self.assertIn('gtk_window_set_child(GTK_WINDOW(view->window), backdrop)', create)
        self.assertIn('gdk_surface_set_input_region(surface, NULL)', c)
        self.assertIn('G_CALLBACK(full_input_on_map)', c)
        self.assertIn('gtk_layer_set_layer(GTK_WINDOW(view->window), GTK_LAYER_SHELL_LAYER_OVERLAY)', create)
        self.assertIn('G_CALLBACK(monitors_changed)', create)
        close = c.split('void lc_popup_close(', 1)[1].split('void lc_popup_set_detail(', 1)[0]
        self.assertIn('g_signal_handler_disconnect', close)
        self.assertLess(close.index('gtk_window_destroy(GTK_WINDOW(g_ptr_array_index'),
                        close.index('g_application_quit'))
        self.assertIn('g_clear_pointer(&view->dismiss_windows, g_ptr_array_unref)', close)
        self.assertIn('lc_popup_close(&view)', c)
        nim = (native / 'popup_main.nim').read_text()
        self.assertIn('state.view=nil', nim)
        self.assertIn('if state.view==nil:return', nim)

    def test_calendar_creation_schema_focus_and_layout(self):
        native = SEED / 'scripts/native/calendar'
        gtk_c = (native / 'gtk_view.c').read_text()
        gtk_h = (native / 'gtk_view.h').read_text()
        client = (native / 'gtk_client.nim').read_text()
        self.assertIn('void lc_gtk_focus_title(void *view);', gtk_h)
        self.assertIn('void lc_gtk_focus_title(void *view)', gtk_c)
        self.assertIn('lc_gtk_focus_title(state.window)', client)
        self.assertNotIn('gtk_label_set_max_width_chars(GTK_LABEL(v->source_description)', gtk_c)
        for source in (SEED / 'hooks/target/usr/local/libexec/desktop/calix-fruux-bootstrap',
                       SEED / 'scripts/desktop/calendar-native-provision.py'):
            text = source.read_text(encoding='utf-8')
            self.assertIn('PRAGMA journal_mode=WAL', text)
            self.assertIn('PRAGMA user_version=1', text)
            self.assertIn('CREATE TABLE IF NOT EXISTS calendars', text)
            self.assertIn('CREATE TABLE IF NOT EXISTS events', text)
            self.assertIn('CREATE TABLE IF NOT EXISTS app_settings', text)
            self.assertIn("INSERT INTO calendars (name, color, account_id, visible) VALUES ('Personal', '#3584e4', NULL, 1)", text)

    def test_popup_render_guards_and_callback_boundary(self):
        popup = (SEED / 'scripts/native/calendar/popup_main.nim').read_text()
        render = popup.split('proc render() =', 1)[1].split('proc closePopup(', 1)[0]
        self.assertLess(render.index('if not state.agendaDirty and agendaKey==state.renderedAgendaKey:return'),
                        render.index('rowLabels[index]=rowText(row)'))
        self.assertLess(render.index('lc_popup_set_agenda('),
                        render.index('state.renderedAgendaKey=agendaKey'))
        self.assertIn('if state.gridDirty:', render)
        self.assertIn('if not state.statusRendered or status!=state.renderedStatus', render)
        self.assertIn('state.dayReply=reply\n          state.dayReady=true\n          state.agendaDirty=true', popup)
        self.assertIn('state.monthReply=reply\n          state.monthReady=true\n          state.gridDirty=true', popup)
        self.assertIn('proc failPopup() {.raises: [].}', popup)
        for callback, body in (('transportDone', 'completeTransport('), ('event', 'handleEvent(')):
            definition = popup.split('proc ' + callback + '(', 1)[1].split('\nproc ', 1)[0]
            self.assertIn('{.cdecl, raises: [].}', definition)
            self.assertIn(body, definition)
            self.assertIn('except:\n    failPopup()', definition)

    def test_calendar_windows_use_plain_gtk4_content_and_compositor_frame(self):
        native = SEED / 'scripts/native/calendar'
        view = (native / 'gtk_view.c').read_text()
        client = (native / 'gtk_client.nim').read_text()
        self.assertIn('gtk_application_window_new', view)
        self.assertIn('gtk_box_append(GTK_BOX(root),navigation)', view)
        for forbidden in ('gtk_header_bar_new', 'gtk_window_set_titlebar',
                          'adw_application', 'adw_header_bar', '#include <adwaita.h>'):
            self.assertNotIn(forbidden, view)
        self.assertIn('putEnv("GTK_CSD","0")', client)
        self.assertLess(client.index('putEnv("GTK_CSD","0")'), client.index('int(lc_gtk_run'))

    def test_linked_reminder_channels_are_independent_and_gate_options(self):
        view = (SEED / 'scripts/native/calendar/gtk_view.c').read_text()
        self.assertIn('gtk_check_button_new_with_mnemonic("_Local")', view)
        self.assertIn('gtk_check_button_new_with_mnemonic("_Phone")', view)
        self.assertNotIn('gtk_check_button_set_group', view)
        sensitivity = view.split('static void link_channel_sensitivity(', 1)[1].split('static void link_channel_changed(', 1)[0]
        self.assertIn('gtk_widget_set_sensitive(v->link_desktop,local)', sensitivity)
        self.assertIn('gtk_widget_set_sensitive(v->link_phone,phone)', sensitivity)
        self.assertNotIn('gtk_widget_set_sensitive(v->link_zone,local || phone)', sensitivity)
        self.assertIn('gtk_widget_set_sensitive(v->link_zone,TRUE)', sensitivity)
        self.assertIn('v->remote_zone=gtk_entry_new()', view)
        self.assertIn('lc_gtk_civil_to_utc(', view)
        self.assertIn('lc_gtk_utc_to_civil(', view)
        load = view.split('void lc_gtk_link_load(', 1)[1].split('int lc_gtk_link_read(', 1)[0]
        self.assertIn('link_channel_sensitivity(v)', load)

    def test_calendar_first_frame_uses_initialized_route(self):
        native = SEED / 'scripts/native/calendar'
        view = (native / 'gtk_view.c').read_text()
        client = (native / 'gtk_client.nim').read_text()
        launch = client.split('proc launch(app:pointer;', 1)[1].split('proc main*()', 1)[0]
        first_window = launch.split('if state.window==nil:', 1)[1].split('    else:\n      lc_gtk_present', 1)[0]
        self.assertIn('GTK_STACK_TRANSITION_TYPE_NONE', view)
        self.assertIn('gtk_stack_set_visible_child(GTK_STACK(v->startup_stack),v->startup_page)', view)
        self.assertIn('gtk_spinner_stop(GTK_SPINNER(v->startup_spinner))', view)
        self.assertLess(first_window.index('lc_gtk_scope(state.window,scopeIndex())'),
                        first_window.index('lc_gtk_present(state.window)'))
        self.assertLess(first_window.index('startCreation()'),
                        first_window.index('lc_gtk_present(state.window)'))
        self.assertLess(first_window.index('lc_gtk_startup(state.window,message.cstring)'),
                        first_window.index('try:refresh()'))
        self.assertLess(first_window.index('controls()'),
                        first_window.index('lc_gtk_present(state.window)'))
        self.assertIn('if not active():lc_gtk_ready(state.window)', first_window)
        self.assertIn('if request.verb==listView and state.window!=nil:lc_gtk_ready(state.window)', client)
        self.assertIn('else:lc_gtk_destroy(state.window)', launch)

    def test_calendar_refresh_failure_preserves_create_intent_and_fences_stale_rows(self):
        client = (SEED / 'scripts/native/calendar/gtk_client.nim').read_text()
        failure = client.split('proc readFailure(', 1)[1].split('proc writeFailure(', 1)[0]
        self.assertIn('state.detail=none(DetailProjection)', failure)
        self.assertNotIn('state.createRemoteOnRefresh=false', failure)
        self.assertIn('proc freshProjection():bool = state.model.lastReadStatus()==success', client)
        self.assertIn('if not freshProjection():return false', client)
        self.assertIn('let canSave=canChange and (fresh or (state.manager and state.creating))', client)
        self.assertIn('not freshProjection() and not (state.manager and state.creating)', client)
        self.assertIn('else:switchScope(routed.scope,routed.filter,manual=false)', client)
        navigation = client.split('proc switchScope(', 1)[1].split('proc resetSource(', 1)[0]
        self.assertIn('if manual:', navigation)
        self.assertIn('state.createRemoteOnRefresh=false', navigation)

    def test_calendar_row_activation_uses_existing_detail_authority(self):
        view = (SEED / 'scripts/native/calendar/gtk_view.c').read_text()
        activation = view.split('static void row_activated(', 1)[1].split('static void scope_changed(', 1)[0]
        self.assertIn('gtk_widget_is_sensitive(GTK_WIDGET(list))', activation)
        self.assertLess(activation.index('gtk_single_selection_set_selected'), activation.index('emit(v,LC_DETAILS'))
        self.assertIn('g_signal_connect(v->list,"activate",G_CALLBACK(row_activated),v)', view)
        self.assertIn('No matches. Clear the search', view)
        self.assertIn('Search events', view)
        self.assertIn('Search tasks', view)

    def test_calendar_single_instance_activation_is_confined(self):
        policy = (SEED / 'hooks/target/etc/apparmor.d/desktop/calendars').read_text()
        body = policy.split('profile labwc-calendar-native-ui ', 1)[1].split('\n}', 1)[0]
        self.assertIn('dbus (receive) bus=session path=/org/labwc/{CalendarActions,LocalReminders}\n'
                      '    interface=org.gtk.Application member=CommandLine\n'
                      '    peer=(label=labwc-calendar-native-ui),', body)
        self.assertNotIn('G_APPLICATION_NON_UNIQUE', (SEED / 'scripts/native/calendar/gtk_view.c').read_text())
        view = (SEED / 'scripts/native/calendar/gtk_view.c').read_text()
        self.assertLess(view.index('g_application_register(G_APPLICATION(app)'),
                        view.index('g_application_run(G_APPLICATION(app)'))
        self.assertIn('!g_application_get_dbus_connection(G_APPLICATION(app))', view)
        clock = (SEED / 'hooks/target/etc/skel-desktop/.config/waybar/modules/clock.tmpl').read_text()
        for action in ('event-create', 'event-manage', 'tasks-pending', 'tasks-all',
                       'task-create', 'task-edit', 'task-details', 'task-complete', 'task-delete'):
            self.assertIn('/labwc-calendar-actions ' + action + '"', clock)

    def test_calendar_worker_transition_hardening_order(self):
        unit = (SEED / 'hooks/target/etc/skel-desktop/.config/systemd/user/labwc-calendar-native.service').read_text()
        active = {line.split('=', 1)[0]: line.split('=', 1)[1]
                  for line in unit.splitlines() if '=' in line and not line.startswith('#')}
        self.assertEqual(active['NoNewPrivileges'], 'no')
        for directive in ('LockPersonality', 'MemoryDenyWriteExecute',
                          'RestrictAddressFamilies', 'RestrictNamespaces',
                          'RestrictRealtime', 'RestrictSUIDSGID',
                          'SystemCallArchitectures', 'SystemCallFilter'):
            self.assertNotIn(directive, active)
        native = SEED / 'scripts/native/calendar'
        gate = (native / 'service_gate.nim').read_text()
        self.assertIn('PR_GET_NO_NEW_PRIVS', gate)
        self.assertIn('PR_SET_MDWE', gate)
        leaf = (native / 'private_worker.c').read_text().split('int lc_worker_adopt(void)', 1)[1]
        self.assertIn('PR_SET_NO_NEW_PRIVS,1UL', leaf)
        policy = (SEED / 'hooks/target/etc/apparmor.d/desktop/calendars').read_text()
        for role in ('coordinator', 'network', 'calix', 'phone', 'notifier', 'sound'):
            body = policy.split('profile labwc-calendar-native-' + role + ' ', 1)[1].split('\n}', 1)[0]
            self.assertIn('deny capability,', body)

    def test_calendar_pathname_sockets_use_file_mediation(self):
        import re

        policy = (SEED / 'hooks/target/etc/apparmor.d/desktop/calendars').read_text()
        runtime = '__INSTALLER_PATH_DIR_RUN_USER__/[0-9]*/'
        # Filesystem sockets are not legal addr= values, including peer addr.
        for line in policy.splitlines():
            if line.lstrip().startswith('unix '):
                self.assertIsNone(re.search(r'\baddr\s*=\s*["\']?(?:/|__INSTALLER_PATH_|@\{)', line), line)
        for owner, endpoint in (
                ('labwc-calendar-native-coordinator', 'labwc-calendar-native.sock'),
                ('labwc-calendar-native-network', '{,bus,labwc-session-closing}'),
                ('labwc-calendar-native-notifier', '{,bus,labwc-session-closing}'),
                ('labwc-calendar-native-sound', '{,labwc-session-closing,pulse/,pulse/native}')):
            body = policy.split('profile ' + owner + ' ', 1)[1].split('\n}', 1)[0]
            self.assertIn('owner ' + runtime + endpoint + ' rw,', body)
            self.assertNotIn('\n  unix,', body)
        self.assertIn('addr=none peer=(label=labwc-calendar-native-coordinator, addr=none)', policy)
        self.assertIn('SocketMode=0600', (SEED / 'hooks/target/etc/skel-desktop/.config/systemd/user/'
                                         'labwc-calendar-native.socket').read_text())

    def test_calendar_policy_parses_offline(self):
        # The module-level isolation gate admits only the disposable guest.
        # Use the guest's packaged public include/ABI data, never its active
        # policy, live kernel feature state, service or parser cache.
        from fixture_render import rendered_path_text

        parser = shutil.which('apparmor_parser', path='/usr/sbin:/usr/bin')
        package_features = Path('/usr/share/apparmor-features/features')
        if parser is None or not package_features.is_file():
            self.skipTest('requires packaged AppArmor parser and ABI data in isolated guest')
        source = SEED / 'hooks/target/etc/apparmor.d'
        with tempfile.TemporaryDirectory(prefix='calendar-offline-policy-') as name:
            root = Path(name)
            base = root / 'include'
            base.mkdir(mode=0o700)
            for leaf in ('abstractions', 'tunables', 'abi'):
                packaged = Path('/etc/apparmor.d') / leaf
                if packaged.is_dir():
                    shutil.copytree(packaged, base / leaf)
            (base / 'local').mkdir(exist_ok=True)
            features = root / 'features'
            features.write_bytes(package_features.read_bytes())
            config = root / 'parser.conf'
            config.write_text('# private offline parser\n', encoding='ascii')
            (root / 'apparmorfs').mkdir(mode=0o700)
            # Stage the actual common/desktop include owners, not the
            # family-prefixed repository directory layout.
            for relative in (
                    'common/abstractions/base.d/process-monitor',
                    'common/abstractions/bwrap-common',
                    'common/abstractions/wrapper-base',
                    'common/abstractions/wrapper-python',
                    'desktop/abstractions/app-config',
                    'desktop/abstractions/desktop-runtime',
                    'desktop/abstractions/desktop-graphics',
                    'desktop/abstractions/fonts.d/labwc-terminal-fonts',
                    'desktop/local/desktop-graphics',
                    'desktop/calendars'):
                installed = base / relative.split('/', 1)[1]
                installed.parent.mkdir(parents=True, exist_ok=True)
                text = rendered_path_text((source / relative).read_text(encoding='utf-8'))
                # Both kernel and policy features refer to the packaged
                # private copy; relocate the authored absolute ABI path.
                text = text.replace('abi "/usr/share/apparmor-features/features",',
                                    'abi "' + str(features) + '",')
                self.assertNotIn('__INSTALLER_PATH_', text)
                installed.write_text(text, encoding='utf-8')
            env = {'PATH': '/usr/sbin:/usr/bin:/bin', 'HOME': name, 'LC_ALL': 'C',
                   'TMPDIR': name, 'TMP': name, 'TEMP': name}
            argv = [parser, '--config-file', str(config), '--skip-kernel-load',
                    '--skip-cache', '-j', '1', '--base', str(base), '--Include', str(base),
                    '-f', str(root / 'apparmorfs'), '--kernel-features', str(features),
                    '--policy-features', str(features)]
            candidate = base / 'calendars'
            result = subprocess.run([*argv, '--ofile', str(root / 'calendars.compiled'),
                                     str(candidate)], cwd=root, env=env, stdin=subprocess.DEVNULL,
                                    capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stderr[-4000:])
            self.assertGreater((root / 'calendars.compiled').stat().st_size, 0)

    def test_calendar_application_id_and_icon_assets(self):
        assets = SEED / 'hooks/target/usr/local/share/desktop'
        stage = (SEED / 'scripts/desktop/components/target-assets.sh').read_text()
        view = (SEED / 'scripts/native/calendar/gtk_view.c').read_text()
        import xml.etree.ElementTree as ET
        for app_id, desktop in (
            ('org.labwc.CalendarActions', 'labwc-calendar-actions.desktop.tmpl'),
            ('org.labwc.LocalReminders', 'org.labwc.LocalReminders.desktop.tmpl'),
        ):
            with self.subTest(app_id=app_id):
                entry = (assets / 'applications' / desktop).read_text()
                self.assertIn('Icon=' + app_id + '\n', entry)
                self.assertIn('StartupWMClass=' + app_id + '\n', entry)
                self.assertIn('/share/applications/' + app_id + '.desktop 0644', stage)
                icon = assets / 'icons/hicolor/scalable/apps' / (app_id + '.svg')
                self.assertTrue(ET.parse(icon).getroot().tag.endswith('svg'))
                self.assertIn('/icons/hicolor/scalable/apps/' + app_id + '.svg 0644', stage)
                self.assertIn('"' + app_id + '"', view)

    def test_calendar_private_worker_peers_are_exact_and_reciprocal(self):
        import re
        policy = (SEED / 'hooks/target/etc/apparmor.d/desktop/calendars').read_text()

        def body(name):
            return policy.split('profile ' + name + ' ', 1)[1].split('\n}', 1)[0]

        coordinator = body('labwc-calendar-native-coordinator')
        prefix = 'labwc-calendar-native-'
        roles = {prefix + role for role in ('network', 'calix', 'phone', 'notifier', 'sound')}
        self.assertEqual(set(re.findall(
            r'^  unix \(send, receive\) type=stream addr=none peer=\(label=([^,]+), addr=none\),$',
            coordinator, re.M)), roles)
        self.assertEqual(set(re.findall(
            r'^  signal \(send\) set=\(term kill\) peer=(.+),$', coordinator, re.M)), roles)
        self.assertEqual(set(re.findall(
            r'^  signal \(receive\) set=\(chld\) peer=(.+),$', coordinator, re.M)), roles)
        self.assertNotIn('labwc-calendar-native-{', coordinator)
        for role in roles:
            with self.subTest(role=role):
                worker = body(role)
                self.assertIn('rPx -> ' + role + ',', coordinator)
                self.assertIn('unix (send, receive) type=stream addr=none '
                              'peer=(label=labwc-calendar-native-coordinator, addr=none),', worker)
                self.assertIn('signal (receive) set=(kill term) peer=labwc-calendar-native-coordinator,', worker)
                self.assertIn('signal (send) set=(chld) peer=labwc-calendar-native-coordinator,', worker)
        ui = body('labwc-calendar-native-ui')
        names = {'org.labwc.CalendarActions', 'org.labwc.LocalReminders'}
        self.assertEqual(set(re.findall(r'^  dbus \(bind\) bus=session name=(.+),$', ui, re.M)), names)
        self.assertEqual(set(re.findall(
            r'^  dbus \(send, receive\) bus=session peer=\(name=([^,]+)\),$', ui, re.M)), names)

    def test_all_published_calendar_runtime_owners_have_elf_admission(self):
        roles = (SEED / 'scripts/native/calendar/deployment/roles.tsv').read_text(encoding='ascii')
        destinations = {line.split('\t')[1] for line in roles.splitlines()
                        if line and not line.startswith('#')}
        # The provisioner is a non-executable installer candidate, not an
        # installed runtime owner or an entrypoint to execute at first boot.
        destinations.remove('labwc-calendar-candidates/provision')
        validation = (SEED / 'scripts/firstboot/04-validation.sh.tmpl').read_text()
        block = validation.split('check_command desktop-calendar-native-runtime desktop_native_artifacts_matches ', 1)[1]
        block = block.split('\n\n', 1)[0]
        self.assertEqual(set(block.replace('\\', '').split()),
                         {'__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/' + leaf for leaf in destinations})

    def test_popup_compiler_dependencies_in_every_desktop_role(self):
        import ast

        native = SEED / 'scripts/native'
        tree = ast.parse((native / 'build-waybar-run.py').read_text(encoding='utf-8'))
        contracts = {target.id: ast.literal_eval(node.value)
                     for node in tree.body if isinstance(node, ast.Assign)
                     for target in node.targets if isinstance(target, ast.Name)
                     and target.id in ('CALENDAR_CANDIDATES', 'CALENDAR_MIN_ABI')}
        self.assertEqual(contracts['CALENDAR_CANDIDATES']['calendar-popup'][2],
                         ('gtk4-layer-shell-0', 'gtk4'))
        roles = (native / 'calendar/deployment/roles.tsv').read_text(encoding='ascii')
        self.assertIn('popup_main.nim\tlabwc-calendar-popup\tgtk4-layer-shell-0 gtk4', roles)
        # Trixie ships the 1.0.4 API; never confuse it with GTK3 layer shell
        # or require a version absent from both supported Debian suites.
        self.assertEqual(contracts['CALENDAR_MIN_ABI']['gtk4-layer-shell-0'], '1.0.4')
        gtk_view = (native / 'calendar/gtk_view.c').read_text(encoding='utf-8')
        self.assertIn('gtk_calendar_set_date(', gtk_view)
        self.assertNotIn('gtk_calendar_select_day(', gtk_view)
        # Verify the actual owner-specific version admission without running
        # a compiler or reading installed package state.
        from unittest.mock import patch
        import importlib.util
        spec = importlib.util.spec_from_file_location('calendar_gtk_version', native / 'build-waybar-run.py')
        compiler = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(compiler)
        with patch.object(compiler, 'pkgconfig_output', return_value=b'') as probe:
            list(compiler.calendar_pkgconfig(None, 'calendar-ui', '--modversion'))
            probe.assert_called_once_with(None, 'gtk4', '--modversion', '4.20')
            probe.reset_mock()
            list(compiler.calendar_pkgconfig(None, 'calendar-popup', '--modversion'))
            probe.assert_any_call(None, 'gtk4', '--modversion', '4.10')
        for suite in ('forky', 'trixie'):
            for role in ('base', 'medium', 'full'):
                with self.subTest(suite=suite, role=role):
                    path = SEED.parent / suite / 'classes/class-select/role/desktop' / (role + '.cfg')
                    packages = {package for line in path.read_text().splitlines()
                                if line.startswith('d-i pkgsel/include string ')
                                for package in line.split()[3:]}
                    self.assertIn('libgtk4-layer-shell0', packages)
                    self.assertIn('libgtk4-layer-shell-dev', packages)
                    self.assertIn('libgtk-4-dev', packages)

    def test_popup_elf_dependency_order_contract(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location('calendar_popup_link',
                                                      SEED / 'scripts/native/build-waybar-run.py')
        compiler = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(compiler)

        def table(names):
            return '\n'.join(' 0x0000000000000001 (NEEDED) Shared library: [' + name + ']'
                             for name in names)

        layer, gtk, wayland = ('libgtk4-layer-shell.so.0', 'libgtk-4.so.1', 'libwayland-client.so.0')
        expected = (layer, gtk, 'libc.so.6')
        self.assertEqual(compiler.calendar_popup_dynamic_dependencies(table(expected)), expected)
        self.assertEqual(compiler.calendar_ui_dynamic_dependencies(table((gtk, 'libc.so.6'))),
                         (gtk, 'libc.so.6'))
        with self.assertRaises(ValueError):
            compiler.calendar_ui_dynamic_dependencies(table((gtk, 'libadwaita-1.so.0')))
        with self.assertRaises(ValueError):
            compiler.calendar_popup_dynamic_dependencies(table((*expected, 'libadwaita-1.so.0')))
        self.assertEqual(compiler.calendar_popup_dynamic_dependencies(table((layer, gtk, wayland))),
                         (layer, gtk, wayland))
        for names in ((gtk, layer), (wayland, layer, gtk), (gtk,), (layer,),
                      (layer, gtk, layer), (layer, gtk, '/private/fixture.so')):
            with self.subTest(names=names), self.assertRaises(ValueError):
                compiler.calendar_popup_dynamic_dependencies(table(names))
        with self.assertRaises(ValueError):
            compiler.calendar_popup_dynamic_dependencies(
                table(expected) + '\n (RUNPATH) Library runpath: [/private]')

    def test_all_calendar_owners_production_compiler_and_admission(self):
        # Compile exactly the publisher's owner-specific input closure, using
        # the production recipe. Invalid arguments must return before session,
        # device, account, credential, service or GUI operations.
        if any(shutil.which(tool) != '/usr/bin/' + tool
               for tool in ('nim', 'gcc', 'pkg-config', 'readelf')):
            self.skipTest('requires packaged native build tools in isolated guest')
        import importlib.util
        import platform
        from fixture_render import rendered_path_text

        arch = {'x86_64': 'amd64', 'aarch64': 'arm64'}.get(platform.machine())
        if arch is None:
            self.skipTest('unsupported native installer architecture')
        native = SEED / 'scripts/native'
        recipe = native / 'build-waybar-run.py'
        spec = importlib.util.spec_from_file_location('calendar_native_build', recipe)
        compiler = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(compiler)
        inventory = native / 'calendar/build-inputs.tsv'
        rows = [row.split('\t') for row in inventory.read_text(encoding='ascii').splitlines()]
        self.assertEqual({row[0] for row in rows}, set(compiler.CALENDAR_CANDIDATES))
        self.assertEqual(len(rows), len({(owner, relative) for owner, _, relative in rows}))
        self.assertEqual({relative for _, _, relative in rows if relative.startswith('calendar/')
                          and relative.endswith('.nim')},
                         {'calendar/' + path.name for path in (native / 'calendar').glob('*.nim')})
        roles = (native / 'calendar/deployment/roles.tsv').read_text(encoding='ascii')
        deployment = [row.split('\t') for row in roles.splitlines() if row and not row.startswith('#')]
        self.assertEqual({row[0] for row in deployment},
                         {entry[0].removeprefix('calendar/') for entry in compiler.CALENDAR_CANDIDATES.values()})
        for kind, (entry, _, packages) in compiler.CALENDAR_CANDIDATES.items():
            with self.subTest(kind=kind), tempfile.TemporaryDirectory(prefix=kind + '-') as name:
                work = Path(name)
                role = next(row for row in deployment if row[0] == entry.removeprefix('calendar/'))
                self.assertEqual(tuple(role[2].split()) if role[2] != '-' else (), packages)
                (work / 'build.py').write_text(rendered_path_text(recipe.read_text(encoding='utf-8')),
                                               encoding='utf-8')
                (work / 'calendar-build-inputs.tsv').write_bytes(inventory.read_bytes())
                selected = {'build.py', 'calendar-build-inputs.tsv'}
                for owner, source, relative in rows:
                    if owner != kind:
                        continue
                    self.assertEqual(source, 'scripts/native/' + relative)
                    target = work / relative
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text(rendered_path_text((SEED / source).read_text(encoding='utf-8')),
                                      encoding='utf-8')
                    selected.add(relative)
                # The trust predicate is root-only in production. A normal
                # isolated guest account can compile its private fixture too.
                # Exercise the actual inventory parser with only the trusted
                # read substituted; no production admission is relaxed.
                from unittest.mock import patch
                with patch.object(compiler, 'checked_file',
                                  side_effect=lambda path, maximum: path.read_bytes()):
                    self.assertEqual(set(compiler.calendar_build_inputs(work, kind)), selected)
                    foreign = work / 'calendar/foreign.nim'
                    foreign.write_text('# undeclared fixture')
                    with self.assertRaises(ValueError):
                        compiler.calendar_build_inputs(work, kind)
                    foreign.unlink()
                release = compiler.build(work, kind)
                compiler.verify_elf(release, arch, kind)
                compiler.executable_admission_smoke(release, work, kind)

    def test_popup_controller_bounded_child_retirement(self):
        source = SEED / 'scripts/native/calendar'
        popup_c = (source / 'popup_control.c').read_text(encoding='utf-8')
        self.assertIn('getrandom(', popup_c)
        self.assertIn('O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC', popup_c)
        if shutil.which('gcc') != '/usr/bin/gcc':
            self.skipTest('requires packaged GCC inside isolated guest')
        with tempfile.TemporaryDirectory(prefix='calendar-controller-lifecycle-') as name:
            root = Path(name)
            for leaf in ('popup_control.c', 'popup_control.h'):
                shutil.copyfile(source / leaf, root / leaf)
            fixture = root / 'fixture.c'
            # The fixed manager is never invoked. Exercise the exact static
            # lifecycle primitives using private inert fixture children.
            fixture.write_text(r'''
#include "popup_control.c"
#include <assert.h>

static pid_t sleeping_child(void) {
    pid_t child = fork();
    assert(child >= 0);
    if (!child) {
        for (;;) pause();
    }
    return child;
}

int main(void) {
    int status;
    pid_t child = fork();
    assert(child >= 0);
    if (!child) _exit(17);
    int pidfd = (int)syscall(SYS_pidfd_open, child, 0);
    assert(pidfd >= 0);
    assert(await_child(child, pidfd, -1, 1000, &status) == 1 && status == 17);
    close(pidfd);

    child = sleeping_child();
    pidfd = (int)syscall(SYS_pidfd_open, child, 0);
    assert(pidfd >= 0);
    assert(await_child(child, pidfd, -1, 20, &status) == 0);
    assert(retire_child(child, pidfd) == 0);
    assert(waitpid(child, &status, WNOHANG) == -1 && errno == ECHILD);
    close(pidfd);

    int pipefd[2];
    assert(pipe2(pipefd, O_CLOEXEC | O_NONBLOCK) == 0);
    child = sleeping_child();
    pidfd = (int)syscall(SYS_pidfd_open, child, 0);
    assert(pidfd >= 0);
    assert(write(pipefd[1], "x", 1) == 1);
    assert(await_child(child, pidfd, pipefd[0], 1000, &status) == -2);
    assert(retire_child(child, pidfd) == 0);
    assert(waitpid(child, &status, WNOHANG) == -1 && errno == ECHILD);
    close(pidfd);
    close(pipefd[0]); close(pipefd[1]);
    return 0;
}
''', encoding='ascii')
            env = {'PATH': '/usr/bin:/bin', 'HOME': name, 'LC_ALL': 'C',
                   'TMPDIR': name, 'TMP': name, 'TEMP': name}
            binary = root / 'fixture'
            subprocess.run(['/usr/bin/gcc', '-O2', '-Wall', '-Wextra', '-Werror',
                            str(fixture), '-o', str(binary)], cwd=root, env=env,
                           capture_output=True, check=True, timeout=30)
            subprocess.run([str(binary)], cwd=root, env=env, capture_output=True,
                           check=True, timeout=8)

    def test_pure_native_contract(self):
        self._run_pure_contract(CLOSURE)

    def test_pure_popup_model(self):
        self._run_pure_contract(POPUP_MODEL_CLOSURE)

    def _run_pure_contract(self, closure):
        if any(shutil.which(tool) != '/usr/bin/' + tool for tool in ('nim', 'gcc')):
            self.skipTest('requires packaged Nim and GCC in isolated guest')
        with tempfile.TemporaryDirectory(prefix='calendar-native-core-') as name:
            root = Path(name)
            root.chmod(0o755)
            for relative in closure:
                target = root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                for parent in target.parents:
                    if parent == root:
                        break
                    parent.chmod(0o755)
                shutil.copyfile(SEED / relative, target)
                target.chmod(0o644)
            binary = root / 'calendar-fixture'
            env = {'PATH': '/usr/bin:/bin', 'HOME': str(root),
                   'TMPDIR': str(root), 'TMP': str(root), 'TEMP': str(root),
                   'LC_ALL': 'C', 'SOURCE_DATE_EPOCH': '0'}
            subprocess.run([
                '/usr/bin/nim', 'c', '--cc:gcc', '--skipUserCfg:on',
                '--skipParentCfg:on', '--skipProjCfg:on', '--noNimblePath',
                '--mm:arc', '--threads:off', '-d:release', '-d:useMalloc', '--opt:speed',
                '--checks:on', '--overflowChecks:on', '--boundChecks:on',
                '--assertions:on', '--parallelBuild:1',
                '--passC:-fstack-protector-strong', '--passC:-D_FORTIFY_SOURCE=3', '--passC:-fPIE',
                '--passL:-pie', '--passL:-Wl,-z,relro,-z,now,-z,noexecstack',
                '--nimcache:' + str(root / 'nimcache'), '--out:' + str(binary),
                str(root / closure[-1]),
            ], cwd=root, env=env, timeout=180, check=True)
            binary.chmod(0o755)
            identity = {'user': 65534, 'group': 65534, 'extra_groups': ()} if os.geteuid() == 0 else {}
            result = subprocess.run([str(binary)], cwd=root, env=env,
                                    stdin=subprocess.DEVNULL, capture_output=True,
                                    timeout=15, **identity)
            self.assertEqual(result.returncode, 0, result.stderr)


    def test_native_libical_adapter(self):
        if any(shutil.which(tool) != '/usr/bin/' + tool for tool in ('nim', 'gcc', 'pkg-config')):
            self.skipTest('requires packaged compiler and pkg-config inside isolated guest')
        with tempfile.TemporaryDirectory(prefix='calendar-native-ical-') as name:
            root = Path(name)
            root.chmod(0o755)
            closure = (
                'scripts/native/calendar/identity.nim',
                'scripts/native/calendar/borrowed_text.nim',
                'scripts/native/calendar/icalendar.nim',
                'scripts/native/calendar/ical_adapter.c',
                'scripts/native/calendar/ical_adapter.h',
                'tests/fixtures/calendar-native-ical.nim',
            )
            for relative in closure:
                target = root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                for parent in target.parents:
                    if parent == root:
                        break
                    parent.chmod(0o755)
                shutil.copyfile(SEED / relative, target)
                target.chmod(0o644)
            env = {'PATH': '/usr/bin:/bin', 'HOME': str(root),
                   'TMPDIR': str(root), 'TMP': str(root), 'TEMP': str(root),
                   'LC_ALL': 'C', 'SOURCE_DATE_EPOCH': '0'}
            if subprocess.run(['/usr/bin/pkg-config', '--atleast-version=3.0.20', 'libical'],
                              cwd=root, env=env, timeout=10).returncode:
                self.skipTest('requires packaged libical development ABI in isolated guest')
            import shlex
            command = [
                '/usr/bin/nim', 'c', '--cc:gcc', '--skipUserCfg:on',
                '--skipParentCfg:on', '--skipProjCfg:on', '--noNimblePath',
                '--mm:arc', '--threads:off', '-d:release', '-d:useMalloc', '--opt:speed',
                '--checks:on', '--overflowChecks:on', '--boundChecks:on',
                '--assertions:on', '--parallelBuild:1',
                '--passC:-I' + str(root / 'scripts/native/calendar'),
                '--passC:-fstack-protector-strong', '--passC:-D_FORTIFY_SOURCE=3', '--passC:-fPIE',
                '--passL:-pie', '--passL:-Wl,-z,relro,-z,now,-z,noexecstack',
                '--nimcache:' + str(root / 'nimcache'), '--out:' + str(root / 'calendar-ical-fixture'),
            ]
            for query, prefix in (('--cflags', '--passC:'), ('--libs', '--passL:')):
                flags = subprocess.check_output(['/usr/bin/pkg-config', query, 'libical'],
                                                cwd=root, env=env, timeout=10, text=True)
                command.extend(prefix + flag for flag in shlex.split(flags))
            subprocess.run([*command, str(root / closure[-1])], cwd=root,
                           env=env, timeout=180, check=True)
            binary = root / 'calendar-ical-fixture'
            binary.chmod(0o755)
            identity = {'user': 65534, 'group': 65534, 'extra_groups': ()} if os.geteuid() == 0 else {}
            result = subprocess.run([str(binary)], cwd=root, env=env, stdin=subprocess.DEVNULL,
                                    capture_output=True, timeout=15, **identity)
            self.assertEqual(result.returncode, 0, result.stderr)


    def test_native_journal_and_descriptor_owner(self):
        if any(shutil.which(tool) != '/usr/bin/' + tool for tool in ('nim', 'gcc', 'pkg-config')):
            self.skipTest('requires packaged Nim and GCC in isolated guest')
        with tempfile.TemporaryDirectory(prefix='calendar-journal-') as name:
            root = Path(name)
            root.chmod(0o755)
            closure = (
                'scripts/native/calendar/identity.nim',
                'scripts/native/calendar/effects.nim',
                'scripts/native/core/deadlines.nim',
                'scripts/native/calendar/private_worker.nim',
                'scripts/native/calendar/private_worker.c',
                'scripts/native/calendar/private_worker.h',
                'tests/fixtures/calendar-native-private-worker.nim',
                'scripts/native/calendar/linked_state.nim',
                'scripts/native/calendar/linked_schedule.nim',
                'scripts/native/calendar/local_link_schedule.nim',
                'scripts/native/calendar/linked_delivery.nim',
                'scripts/native/calendar/linked_runtime.nim',
                'scripts/native/calendar/phone_wire.nim',
                'scripts/native/calendar/local_state.nim',
                'scripts/native/calendar/local_runtime.nim',
                'scripts/native/calendar/local_ui.nim',
                'scripts/native/calendar/notification_wire.nim',
                'scripts/native/core/serialization.nim',
                'scripts/native/calendar/activation.nim',
                'scripts/native/calendar/presentation.nim',
                'scripts/native/calendar/local_form.nim',
                'scripts/native/calendar/ui_contract.nim',
                'scripts/native/calendar/ui_async.nim',
                'scripts/native/calendar/ui_async.c',
                'scripts/native/calendar/ui_async.h',
                'scripts/native/calendar/ui_endpoint.nim',
                'scripts/native/calendar/ui_endpoint.c',
                'scripts/native/calendar/ui_endpoint.h',
                'scripts/native/calendar/ui_dispatch.nim',
                'tests/fixtures/calendar-native-ui-endpoint.nim',
                'tests/fixtures/calendar-native-ui-endpoint.c',
                'tests/fixtures/calendar-native-ui-contract.nim',
                'tests/fixtures/calendar-native-ui-async.nim',
                'scripts/native/calendar/notification_worker.nim',
                'scripts/native/calendar/notification_exchange.nim',
                'scripts/native/calendar/desktop_notify.nim',
                'scripts/native/calendar/desktop_notify.c',
                'scripts/native/calendar/desktop_notify.h',
                'tests/fixtures/calendar-native-notification.nim',
                'tests/fixtures/calendar-native-notification-abi.nim',
                'scripts/native/calendar/schedule_wake.nim',
                'scripts/native/calendar/coordinator_loop.nim',
                'scripts/native/calendar/coordinator_main.nim',
                'scripts/native/calendar/provision_main.nim',
                'scripts/native/calendar/service_gate.nim',
                'scripts/native/calendar/remote_ui.nim',
                'scripts/native/calendar/popup_local.nim',
                'scripts/native/calendar/network_wire.nim',
                'scripts/native/calendar/popup_model.nim',
                'scripts/native/calendar/popup_projection.nim',
                'scripts/native/calendar/popup_owner.nim',
                'scripts/native/calendar/network_read_owner.nim',
                'scripts/native/calendar/remote_form.nim',
                'scripts/native/calendar/mutation_exchange.nim',
                'scripts/native/calendar/readiness_owner.nim',
                'scripts/native/calendar/sound_owner.nim',
                'scripts/native/calendar/sound_main.nim',
                'scripts/native/calendar/sound_exec.c',
                'scripts/native/calendar/sound_exec.h',
                'tests/fixtures/calendar-native-sound.nim',
                'scripts/native/calendar/notification_main.nim',
                'scripts/native/session/account.nim',
                'tests/fixtures/calendar-native-coordinator-loop.nim',
                'tests/fixtures/calendar-native-schedule-wake.nim',
                'scripts/native/calendar/local_time.nim',
                'scripts/native/calendar/local_time.c',
                'scripts/native/calendar/local_time.h',
                'scripts/native/calendar/scheduler.nim',
                'scripts/native/calendar/mutation_contract.nim',
                'scripts/native/calendar/mutation_wire.nim',
                'scripts/native/calendar/coordinator_effects.nim',
                'scripts/native/calendar/journal.nim',
                'scripts/native/calendar/journal_store.nim',
                'scripts/native/labwc-appearance/bounded_json.nim',
                'scripts/native/labwc-appearance/sha256_identity.nim',
                'scripts/native/labwc-appearance/safe_fs.nim',
                'scripts/native/labwc-appearance/safe_fs.c',
                'scripts/native/labwc-appearance/safe_fs.h',
                'scripts/native/calendar/dav_origin.nim',
                'scripts/native/calendar/dav_protocol.nim',
                'tests/fixtures/calendar-native-dav.nim',
                'tests/fixtures/calendar-native-journal.nim',
                'tests/fixtures/calendar-native-journal-store.nim',
            )
            for relative in closure:
                target = root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                for parent in target.parents:
                    if parent == root:
                        break
                    parent.chmod(0o755)
                shutil.copyfile(SEED / relative, target)
                target.chmod(0o644)
            env = {'PATH': '/usr/bin:/bin', 'HOME': str(root),
                   'TMPDIR': str(root), 'TMP': str(root), 'TEMP': str(root),
                   'LC_ALL': 'C', 'SOURCE_DATE_EPOCH': '0'}
            if subprocess.run(['/usr/bin/pkg-config', '--atleast-version=2.68.0', 'glib-2.0'],
                              cwd=root, env=env, timeout=10).returncode:
                self.skipTest('requires packaged GLib development ABI in isolated guest')
            import shlex
            glib_flags = []
            for query, prefix in (('--cflags', '--passC:'), ('--libs', '--passL:')):
                flags = subprocess.check_output(['/usr/bin/pkg-config', query, 'glib-2.0'],
                                                cwd=root, env=env, timeout=10, text=True)
                glib_flags.extend(prefix + flag for flag in shlex.split(flags))
            if subprocess.run(['/usr/bin/pkg-config', '--atleast-version=2.68.0', 'gio-2.0'],
                              cwd=root, env=env, timeout=10).returncode:
                self.skipTest('requires packaged GIO development ABI in isolated guest')
            gio_flags = []
            for query, prefix in (('--cflags', '--passC:'), ('--libs', '--passL:')):
                flags = subprocess.check_output(['/usr/bin/pkg-config', query, 'gio-2.0'],
                                                cwd=root, env=env, timeout=10, text=True)
                gio_flags.extend(prefix + flag for flag in shlex.split(flags))
            identity = {'user': 65534, 'group': 65534, 'extra_groups': ()} if os.geteuid() == 0 else {}
            sound_root = root / 'fixture-sound'
            sound_root.mkdir(mode=0o700)
            if identity:
                os.chown(sound_root, identity['user'], identity['group'])
            notification_state = root / 'fixture-notification'
            notification_state.mkdir(mode=0o700)
            if identity:
                os.chown(notification_state, identity['user'], identity['group'])
            ui_runtime = root / 'fixture-runtime'
            ui_state = root / 'fixture-ui-state'
            for directory in (ui_runtime, ui_state):
                directory.mkdir(mode=0o700)
                if identity:
                    os.chown(directory, identity['user'], identity['group'])
            state = root / 'fixture-state'
            state.mkdir(mode=0o700)
            if identity:
                os.chown(state, identity['user'], identity['group'])
            fixtures = (
                ('tests/fixtures/calendar-native-dav.nim', []),
                ('tests/fixtures/calendar-native-journal.nim', []),
                ('tests/fixtures/calendar-native-journal-store.nim', [str(state)]),
                ('tests/fixtures/calendar-native-schedule-wake.nim', []),
                ('tests/fixtures/calendar-native-coordinator-loop.nim', []),
                ('tests/fixtures/calendar-native-sound.nim',
                 [str(root / 'calendar-native-sound'), str(sound_root)]),
                ('tests/fixtures/calendar-native-notification-abi.nim', []),
                ('tests/fixtures/calendar-native-ui-contract.nim', []),
                ('tests/fixtures/calendar-native-ui-async.nim', []),
                ('tests/fixtures/calendar-native-ui-endpoint.nim',
                 [str(ui_runtime), str(ui_state)]),
                ('tests/fixtures/calendar-native-notification.nim',
                 [str(root / 'calendar-native-notification'), str(notification_state)]),
                ('tests/fixtures/calendar-native-private-worker.nim',
                 [str(root / 'calendar-native-private-worker'), str(state)]),
            )
            for relative, arguments in fixtures:
                binary = root / Path(relative).stem
                subprocess.run([
                    '/usr/bin/nim', 'c', '--cc:gcc', '--skipUserCfg:on',
                    '--skipParentCfg:on', '--skipProjCfg:on', '--noNimblePath',
                    '--mm:arc', '--threads:off', '-d:release', '-d:useMalloc', '--opt:speed',
                    '--checks:on', '--overflowChecks:on', '--boundChecks:on',
                    '--assertions:on', '--parallelBuild:1',
                    '--passC:-I' + str(root / 'scripts/native/labwc-appearance'),
                    '--passC:-I' + str(root / 'scripts/native/calendar'),
                    '--passC:-fstack-protector-strong', '--passC:-D_FORTIFY_SOURCE=3', '--passC:-fPIE',
                    '--passL:-pie', '--passL:-Wl,-z,relro,-z,now,-z,noexecstack',
                    '--nimcache:' + str(root / ('nimcache-' + binary.name)),
                    '--out:' + str(binary),
                    *(glib_flags if relative.endswith(('calendar-native-journal.nim',
                                                       'calendar-native-journal-store.nim',
                                                       'calendar-native-notification.nim',
                                                       'calendar-native-ui-endpoint.nim',
                                                       'calendar-native-coordinator-loop.nim')) else []),
                    *(gio_flags if relative.endswith(('calendar-native-notification-abi.nim',
                                                      'calendar-native-ui-async.nim',
                                                      'calendar-native-ui-endpoint.nim',
                                                      'calendar-native-coordinator-loop.nim')) else []),
                    str(root / relative),
                ], cwd=root, env=env, timeout=180, check=True)
                binary.chmod(0o755)
                result = subprocess.run([str(binary), *arguments], cwd=root, env=env,
                                        stdin=subprocess.DEVNULL, capture_output=True,
                                        timeout=30 if relative.endswith('calendar-native-ui-endpoint.nim') else 15,
                                        **identity)
                self.assertEqual(result.returncode, 0, result.stderr)


    def test_native_dav_transport_callbacks(self):
        if any(shutil.which(tool) != '/usr/bin/' + tool for tool in ('nim', 'gcc', 'pkg-config')):
            self.skipTest('requires packaged compiler and pkg-config inside isolated guest')
        with tempfile.TemporaryDirectory(prefix='calendar-native-dav-http-') as name:
            root = Path(name)
            root.chmod(0o755)
            closure = (
                'scripts/native/core/deadlines.nim',
                'scripts/native/calendar/identity.nim',
                'scripts/native/calendar/dav_origin.nim',
                'scripts/native/calendar/dav_protocol.nim',
                'scripts/native/calendar/borrowed_text.nim',
                'scripts/native/calendar/dav_transport.nim',
                'scripts/native/calendar/dav_http.c',
                'scripts/native/calendar/dav_http.h',
                'tests/fixtures/calendar-native-dav-http.nim',
            )
            for relative in closure:
                target = root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                for parent in target.parents:
                    if parent == root:
                        break
                    parent.chmod(0o755)
                shutil.copyfile(SEED / relative, target)
                target.chmod(0o644)
            env = {'PATH': '/usr/bin:/bin', 'HOME': str(root),
                   'TMPDIR': str(root), 'TMP': str(root), 'TEMP': str(root),
                   'LC_ALL': 'C', 'SOURCE_DATE_EPOCH': '0'}
            if subprocess.run(['/usr/bin/pkg-config', '--atleast-version=7.85.0', 'libcurl'],
                              cwd=root, env=env, timeout=10).returncode:
                self.skipTest('requires packaged libcurl development ABI in isolated guest')
            import shlex
            binary = root / 'calendar-dav-http-fixture'
            command = [
                '/usr/bin/nim', 'c', '--cc:gcc', '--skipUserCfg:on',
                '--skipParentCfg:on', '--skipProjCfg:on', '--noNimblePath',
                '--mm:arc', '--threads:off', '-d:release', '-d:useMalloc', '--opt:speed',
                '--checks:on', '--overflowChecks:on', '--boundChecks:on',
                '--assertions:on', '--parallelBuild:1',
                '--passC:-I' + str(root / 'scripts/native/calendar'),
                '--passC:-fstack-protector-strong', '--passC:-D_FORTIFY_SOURCE=3', '--passC:-fPIE',
                '--passL:-pie', '--passL:-Wl,-z,relro,-z,now,-z,noexecstack',
                '--nimcache:' + str(root / 'nimcache'), '--out:' + str(binary),
            ]
            for query, prefix in (('--cflags', '--passC:'), ('--libs', '--passL:')):
                flags = subprocess.check_output(['/usr/bin/pkg-config', query, 'libcurl'],
                                                cwd=root, env=env, timeout=10, text=True)
                command.extend(prefix + flag for flag in shlex.split(flags))
            subprocess.run([*command, str(root / closure[-1])], cwd=root,
                           env=env, timeout=180, check=True)
            binary.chmod(0o755)
            identity = {'user': 65534, 'group': 65534, 'extra_groups': ()} if os.geteuid() == 0 else {}
            result = subprocess.run([str(binary)], cwd=root, env=env, stdin=subprocess.DEVNULL,
                                    capture_output=True, timeout=15, **identity)
            self.assertEqual(result.returncode, 0, result.stderr)


    def test_native_phone_delivery(self):
        if any(shutil.which(tool) != '/usr/bin/' + tool for tool in ('nim', 'gcc', 'pkg-config')):
            self.skipTest('requires packaged compiler and pkg-config inside isolated guest')
        with tempfile.TemporaryDirectory(prefix='calendar-native-phone-') as name:
            root = Path(name)
            root.chmod(0o755)
            closure = (
                'scripts/native/core/deadlines.nim',
                'scripts/native/calendar/identity.nim',
                'scripts/native/calendar/dav_origin.nim',
                'scripts/native/calendar/private_worker.nim',
                'scripts/native/calendar/private_worker.c',
                'scripts/native/calendar/private_worker.h',
                'scripts/native/session/account.nim',
                'scripts/native/labwc-appearance/bounded_json.nim',
                'scripts/native/labwc-appearance/sha256_identity.nim',
                'scripts/native/calendar/phone_wire.nim',
                'scripts/native/calendar/phone_http.h',
                'scripts/native/calendar/phone_http.c',
                'scripts/native/calendar/phone_policy.nim',
                'scripts/native/calendar/phone_main.nim',
                'tests/fixtures/calendar-native-phone.nim',
            )
            for relative in closure:
                target = root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                for parent in target.parents:
                    if parent == root:
                        break
                    parent.chmod(0o755)
                shutil.copyfile(SEED / relative, target)
                target.chmod(0o644)
            env = {'PATH': '/usr/bin:/bin', 'HOME': str(root),
                   'TMPDIR': str(root), 'TMP': str(root), 'TEMP': str(root),
                   'LC_ALL': 'C', 'SOURCE_DATE_EPOCH': '0'}
            if subprocess.run(['/usr/bin/pkg-config', '--atleast-version=7.85.0', 'libcurl'],
                              cwd=root, env=env, timeout=10).returncode:
                self.skipTest('requires packaged libcurl development ABI in isolated guest')
            import shlex
            binary = root / 'calendar-phone-fixture'
            command = [
                '/usr/bin/nim', 'c', '--cc:gcc', '--skipUserCfg:on',
                '--skipParentCfg:on', '--skipProjCfg:on', '--noNimblePath',
                '--mm:arc', '--threads:off', '-d:release', '-d:useMalloc', '--opt:speed',
                '--checks:on', '--overflowChecks:on', '--boundChecks:on',
                '--assertions:on', '--parallelBuild:1',
                '--passC:-I' + str(root / 'scripts/native/calendar'),
                '--passC:-fstack-protector-strong', '--passC:-D_FORTIFY_SOURCE=3', '--passC:-fPIE',
                '--passL:-pie', '--passL:-Wl,-z,relro,-z,now,-z,noexecstack',
                '--nimcache:' + str(root / 'nimcache'), '--out:' + str(binary),
            ]
            for query, prefix in (('--cflags', '--passC:'), ('--libs', '--passL:')):
                flags = subprocess.check_output(['/usr/bin/pkg-config', query, 'libcurl'],
                                                cwd=root, env=env, timeout=10, text=True)
                command.extend(prefix + flag for flag in shlex.split(flags))
            subprocess.run([*command, str(root / closure[-1])], cwd=root,
                           env=env, timeout=180, check=True)
            binary.chmod(0o755)
            identity = {'user': 65534, 'group': 65534, 'extra_groups': ()} if os.geteuid() == 0 else {}
            result = subprocess.run([str(binary)], cwd=root, env=env, stdin=subprocess.DEVNULL,
                                    capture_output=True, timeout=15, **identity)
            self.assertEqual(result.returncode, 0, result.stderr)


    def test_native_verified_credentials(self):
        if any(shutil.which(tool) != '/usr/bin/' + tool for tool in ('nim', 'gcc', 'pkg-config')):
            self.skipTest('requires packaged compiler and pkg-config inside isolated guest')
        with tempfile.TemporaryDirectory(prefix='calendar-native-credentials-') as name:
            root = Path(name)
            root.chmod(0o755)
            closure = (
                'scripts/native/core/deadlines.nim',
                'scripts/native/calendar/identity.nim',
                'scripts/native/calendar/dav_origin.nim',
                'scripts/native/calendar/dav_protocol.nim',
                'scripts/native/calendar/borrowed_text.nim',
                'scripts/native/calendar/dav_transport.nim',
                'scripts/native/calendar/dav_http.c',
                'scripts/native/calendar/dav_http.h',
                'scripts/native/session/account.nim',
                'scripts/native/labwc-appearance/bounded_json.nim',
                'scripts/native/labwc-appearance/sha256_identity.nim',
                'scripts/native/labwc-appearance/safe_fs.nim',
                'scripts/native/labwc-appearance/safe_fs.c',
                'scripts/native/labwc-appearance/safe_fs.h',
                'scripts/native/calendar/credentials.nim',
                'scripts/native/calendar/managed_wallet.c',
                'scripts/native/calendar/managed_wallet.h',
                'tests/fixtures/calendar-native-credentials.nim',
            )
            for relative in closure:
                target = root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                for parent in target.parents:
                    if parent == root:
                        break
                    parent.chmod(0o755)
                shutil.copyfile(SEED / relative, target)
                target.chmod(0o644)
            env = {'PATH': '/usr/bin:/bin', 'HOME': str(root),
                   'TMPDIR': str(root), 'TMP': str(root), 'TEMP': str(root),
                   'LC_ALL': 'C', 'SOURCE_DATE_EPOCH': '0'}
            if subprocess.run(['/usr/bin/pkg-config', '--atleast-version=7.85.0', 'libcurl'],
                              cwd=root, env=env, timeout=10).returncode:
                self.skipTest('requires packaged libcurl development ABI in isolated guest')
            if subprocess.run(['/usr/bin/pkg-config', '--exists', 'gio-2.0', 'libsecret-1'],
                              cwd=root, env=env, timeout=10).returncode:
                self.skipTest('requires packaged GIO and libsecret development ABIs in isolated guest')
            import shlex
            binary = root / 'calendar-credentials-fixture'
            command = [
                '/usr/bin/nim', 'c', '--cc:gcc', '--skipUserCfg:on',
                '--skipParentCfg:on', '--skipProjCfg:on', '--noNimblePath',
                '--mm:arc', '--threads:off', '-d:release', '-d:useMalloc', '--opt:speed',
                '--checks:on', '--overflowChecks:on', '--boundChecks:on',
                '--assertions:on', '--parallelBuild:1',
                '--passC:-I' + str(root / 'scripts/native/calendar'),
                '--passC:-I' + str(root / 'scripts/native/labwc-appearance'),
                '--passC:-fstack-protector-strong', '--passC:-D_FORTIFY_SOURCE=3', '--passC:-fPIE',
                '--passL:-pie', '--passL:-Wl,-z,relro,-z,now,-z,noexecstack',
                '--nimcache:' + str(root / 'nimcache'), '--out:' + str(binary),
            ]
            for query, prefix in (('--cflags', '--passC:'), ('--libs', '--passL:')):
                flags = subprocess.check_output(['/usr/bin/pkg-config', query, 'libcurl', 'gio-2.0', 'libsecret-1'],
                                                cwd=root, env=env, timeout=10, text=True)
                command.extend(prefix + flag for flag in shlex.split(flags))
            subprocess.run([*command, str(root / closure[-1])], cwd=root,
                           env=env, timeout=180, check=True)
            binary.chmod(0o755)
            identity = {'user': 65534, 'group': 65534, 'extra_groups': ()} if os.geteuid() == 0 else {}
            result = subprocess.run([str(binary)], cwd=root, env=env, stdin=subprocess.DEVNULL,
                                    capture_output=True, timeout=15, **identity)
            self.assertEqual(result.returncode, 0, result.stderr)


    def test_native_calix_local_database_contract(self):
        # Only synthetic schema and rows inside the disposable isolated guest.
        import sqlite3
        import shlex
        if any(shutil.which(tool) != '/usr/bin/' + tool for tool in ('nim', 'gcc', 'pkg-config')):
            self.skipTest('requires packaged compiler and pkg-config inside isolated guest')
        with tempfile.TemporaryDirectory(prefix='calendar-calix-fixture-') as name:
            root = Path(name)
            root.chmod(0o755)
            rows = (SEED / 'scripts/native/calendar/build-inputs.tsv').read_text(encoding='ascii').splitlines()
            sources = [line.split('\t')[1] for line in rows if line.startswith('calendar-calix\t')]
            fixture = 'tests/fixtures/calendar-native-calix.nim'
            for relative in sources + [fixture]:
                target = root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                for parent in target.parents:
                    if parent == root:
                        break
                    parent.chmod(0o755)
                shutil.copyfile(SEED / relative, target)
                target.chmod(0o644)
            home = root / 'fixture-home'
            folder = home / '.local/share/calix'
            folder.mkdir(parents=True)
            (home / '.local/state').mkdir()
            database = folder / 'calix.sqlite3'
            with sqlite3.connect(database) as db:
                db.executescript((SEED / 'tests/fixtures/calix-v1.sql').read_text())
            db.close()
            identity = {'user': 65534, 'group': 65534, 'extra_groups': ()} if os.geteuid() == 0 else {}
            for entry in [home, *home.rglob('*')]:
                if identity:
                    os.chown(entry, 65534, 65534)
                entry.chmod(0o700 if entry.is_dir() else 0o600)
            env = {'PATH': '/usr/bin:/bin', 'HOME': str(home), 'TZ': 'Europe/Stockholm',
                   'TMPDIR': str(root), 'TMP': str(root), 'TEMP': str(root),
                   'LC_ALL': 'C', 'SOURCE_DATE_EPOCH': '0'}
            if subprocess.run(['/usr/bin/pkg-config', '--exists', 'glib-2.0', 'sqlite3'],
                              cwd=root, env=env, timeout=10).returncode:
                self.skipTest('requires packaged SQLite and GLib development ABIs')
            binary = root / 'calendar-calix-fixture'
            command = ['/usr/bin/nim', 'c', '--cc:gcc', '--skipUserCfg:on',
                       '--skipParentCfg:on', '--skipProjCfg:on', '--noNimblePath',
                       '--mm:arc', '--threads:off', '-d:release', '-d:useMalloc', '--opt:speed',
                       '--checks:on', '--overflowChecks:on', '--boundChecks:on',
                       '--assertions:on', '--parallelBuild:1',
                       '--passC:-I' + str(root / 'scripts/native/calendar'),
                       '--passC:-I' + str(root / 'scripts/native/labwc-appearance'),
                       '--passC:-fstack-protector-strong', '--passC:-D_FORTIFY_SOURCE=3',
                       '--nimcache:' + str(root / 'nimcache'), '--out:' + str(binary)]
            for query, prefix in (('--cflags', '--passC:'), ('--libs', '--passL:')):
                flags = subprocess.check_output(['/usr/bin/pkg-config', query, 'glib-2.0', 'sqlite3'],
                                                cwd=root, env=env, timeout=10, text=True)
                command.extend(prefix + flag for flag in shlex.split(flags))
            subprocess.run([*command, str(root / fixture)], cwd=root, env=env, timeout=180, check=True)
            binary.chmod(0o755)
            def run(mode):
                result = subprocess.run([str(binary), str(home), mode], cwd=root, env=env,
                                        stdin=subprocess.DEVNULL, capture_output=True, timeout=20, **identity)
                self.assertEqual(result.returncode, 0, result.stderr)
            run('create')
            db = sqlite3.connect(database)
            try:
                local = db.execute('SELECT title,start_at,end_at,all_day,reminder_minutes,recurrence,local_edit '
                                   'FROM events WHERE calendar_id=7 ORDER BY id').fetchall()
                self.assertEqual(local, [
                    ("Timed 'quoted' fixture", '2026-12-09T12:00:00Z', '2026-12-09T13:00:00Z', 0, None, 'FREQ=WEEKLY', 0),
                    ('All-day fixture', '2026-12-14T23:00:00Z', '2026-12-15T23:00:00Z', 1, None, 'FREQ=WEEKLY', 0),
                    ('Daily fixture', '2026-12-07T19:00:00Z', '2026-12-07T21:00:00Z', 0, None, 'FREQ=DAILY', 0)])
                self.assertEqual(db.execute('SELECT title FROM events WHERE calendar_id=9').fetchall(), [('Remote sentinel',)])
                # A changed trigger/schema must not be admitted.
                db.execute('CREATE TRIGGER unexpected AFTER INSERT ON events BEGIN SELECT 1; END')
                db.commit()
            finally:
                db.close()
            for entry in folder.iterdir():
                if identity:
                    os.chown(entry, 65534, 65534)
                entry.chmod(0o600)
            run('reject-schema')
            with sqlite3.connect(database) as db:
                self.assertEqual(db.execute('SELECT count(*) FROM events').fetchone()[0], 4)
            db.close()

    def test_native_network_role(self):
        if any(shutil.which(tool) != '/usr/bin/' + tool for tool in ('nim', 'gcc', 'pkg-config')):
            self.skipTest('requires packaged compiler and pkg-config inside isolated guest')
        with tempfile.TemporaryDirectory(prefix='calendar-native-network-') as name:
            root = Path(name)
            root.chmod(0o755)
            # Keep the complete real network-role closure synchronized with
            # installer/manual compilation. Add only the coordinator-side
            # read transport and projection helpers needed by this fixture.
            inventory = SEED / 'scripts/native/calendar/build-inputs.tsv'
            rows = [line.split('\t') for line in inventory.read_text(encoding='ascii').splitlines()]
            network_sources = tuple(source for owner, source, relative in rows
                                    if owner == 'calendar-network')
            self.assertTrue(network_sources)
            self.assertEqual(len(network_sources), len(set(network_sources)))
            closure = network_sources + (
                'scripts/native/calendar/network_read_owner.nim',
                'scripts/native/calendar/popup_owner.nim',
                'scripts/native/calendar/schedule_wake.nim',
                'tests/fixtures/calendar-native-network.nim',
            )
            for relative in closure:
                target = root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                for parent in target.parents:
                    if parent == root:
                        break
                    parent.chmod(0o755)
                shutil.copyfile(SEED / relative, target)
                target.chmod(0o644)
            env = {'PATH': '/usr/bin:/bin', 'HOME': str(root),
                   'TMPDIR': str(root), 'TMP': str(root), 'TEMP': str(root),
                   'LC_ALL': 'C', 'SOURCE_DATE_EPOCH': '0'}
            if subprocess.run(['/usr/bin/pkg-config', '--atleast-version=7.85.0', 'libcurl'],
                              cwd=root, env=env, timeout=10).returncode:
                self.skipTest('requires packaged libcurl development ABI in isolated guest')
            if subprocess.run(['/usr/bin/pkg-config', '--exists', 'gio-2.0', 'libsecret-1', 'libical', 'libxml-2.0'],
                              cwd=root, env=env, timeout=10).returncode:
                self.skipTest('requires packaged GIO and libsecret development ABIs in isolated guest')
            import shlex
            binary = root / 'calendar-network-fixture'
            command = [
                '/usr/bin/nim', 'c', '--cc:gcc', '--skipUserCfg:on',
                '--skipParentCfg:on', '--skipProjCfg:on', '--noNimblePath',
                '--mm:arc', '--threads:off', '-d:release', '-d:useMalloc', '--opt:speed',
                '--checks:on', '--overflowChecks:on', '--boundChecks:on',
                '--assertions:on', '--parallelBuild:1',
                '--passC:-I' + str(root / 'scripts/native/calendar'),
                '--passC:-I' + str(root / 'scripts/native/labwc-appearance'),
                '--passC:-fstack-protector-strong', '--passC:-D_FORTIFY_SOURCE=3', '--passC:-fPIE',
                '--passL:-pie', '--passL:-Wl,-z,relro,-z,now,-z,noexecstack',
                '--nimcache:' + str(root / 'nimcache'), '--out:' + str(binary),
            ]
            for query, prefix in (('--cflags', '--passC:'), ('--libs', '--passL:')):
                flags = subprocess.check_output(['/usr/bin/pkg-config', query, 'libcurl', 'gio-2.0', 'libsecret-1', 'libical', 'libxml-2.0'],
                                                cwd=root, env=env, timeout=10, text=True)
                command.extend(prefix + flag for flag in shlex.split(flags))
            subprocess.run([*command, str(root / closure[-1])], cwd=root,
                           env=env, timeout=180, check=True)
            binary.chmod(0o755)
            identity = {'user': 65534, 'group': 65534, 'extra_groups': ()} if os.geteuid() == 0 else {}
            result = subprocess.run([str(binary)], cwd=root, env=env, stdin=subprocess.DEVNULL,
                                    capture_output=True, timeout=15, **identity)
            self.assertEqual(result.returncode, 0, result.stderr)


    def test_native_dav_xml(self):
        if any(shutil.which(tool) != '/usr/bin/' + tool for tool in ('nim', 'gcc', 'pkg-config')):
            self.skipTest('requires packaged compiler and pkg-config inside isolated guest')
        with tempfile.TemporaryDirectory(prefix='calendar-native-dav-xml-') as name:
            root = Path(name)
            root.chmod(0o755)
            closure = (
                'scripts/native/calendar/identity.nim',
                'scripts/native/calendar/dav_origin.nim',
                'scripts/native/calendar/dav_protocol.nim',
                'scripts/native/calendar/borrowed_text.nim',
                'scripts/native/calendar/dav_xml.nim',
                'scripts/native/calendar/dav_xml.c',
                'scripts/native/calendar/dav_xml.h',
                'tests/fixtures/calendar-native-dav-xml.nim',
            )
            for relative in closure:
                target = root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                for parent in target.parents:
                    if parent == root:
                        break
                    parent.chmod(0o755)
                shutil.copyfile(SEED / relative, target)
                target.chmod(0o644)
            env = {'PATH': '/usr/bin:/bin', 'HOME': str(root),
                   'TMPDIR': str(root), 'TMP': str(root), 'TEMP': str(root),
                   'LC_ALL': 'C', 'SOURCE_DATE_EPOCH': '0'}
            if subprocess.run(['/usr/bin/pkg-config', '--atleast-version=2.9.14', 'libxml-2.0'],
                              cwd=root, env=env, timeout=10).returncode:
                self.skipTest('requires packaged libxml2 development ABI in isolated guest')
            import shlex
            binary = root / 'calendar-dav-xml-fixture'
            command = [
                '/usr/bin/nim', 'c', '--cc:gcc', '--skipUserCfg:on',
                '--skipParentCfg:on', '--skipProjCfg:on', '--noNimblePath',
                '--mm:arc', '--threads:off', '-d:release', '-d:useMalloc', '--opt:speed',
                '--checks:on', '--overflowChecks:on', '--boundChecks:on',
                '--assertions:on', '--parallelBuild:1',
                '--passC:-I' + str(root / 'scripts/native/calendar'),
                '--passC:-fstack-protector-strong', '--passC:-D_FORTIFY_SOURCE=3', '--passC:-fPIE',
                '--passL:-pie', '--passL:-Wl,-z,relro,-z,now,-z,noexecstack',
                '--nimcache:' + str(root / 'nimcache'), '--out:' + str(binary),
            ]
            for query, prefix in (('--cflags', '--passC:'), ('--libs', '--passL:')):
                flags = subprocess.check_output(['/usr/bin/pkg-config', query, 'libxml-2.0'],
                                                cwd=root, env=env, timeout=10, text=True)
                command.extend(prefix + flag for flag in shlex.split(flags))
            subprocess.run([*command, str(root / closure[-1])], cwd=root,
                           env=env, timeout=180, check=True)
            binary.chmod(0o755)
            identity = {'user': 65534, 'group': 65534, 'extra_groups': ()} if os.geteuid() == 0 else {}
            result = subprocess.run([str(binary)], cwd=root, env=env, stdin=subprocess.DEVNULL,
                                    capture_output=True, timeout=15, **identity)
            self.assertEqual(result.returncode, 0, result.stderr)



    def test_native_dav_client_composition(self):
        if any(shutil.which(tool) != '/usr/bin/' + tool for tool in ('nim', 'gcc', 'pkg-config')):
            self.skipTest('requires packaged compiler and pkg-config inside isolated guest')
        with tempfile.TemporaryDirectory(prefix='calendar-dav-client-') as name:
            root = Path(name)
            root.chmod(0o755)
            native = 'scripts/native/calendar/'
            closure = ('scripts/native/core/deadlines.nim',
                       'scripts/native/labwc-appearance/sha256_identity.nim') + tuple(native + leaf for leaf in (
                'identity.nim', 'dav_origin.nim', 'dav_protocol.nim', 'dav_transport.nim',
                'dav_http.c', 'dav_http.h', 'dav_xml.nim', 'dav_xml.c', 'dav_xml.h',
                'icalendar.nim', 'ical_adapter.c', 'ical_adapter.h', 'dav_client.nim',
                'mutation_contract.nim', 'dav_mutations.nim', 'popup_model.nim',
            )) + ('tests/fixtures/calendar-native-dav-client.nim',)
            for relative in closure:
                target = root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                for parent in target.parents:
                    if parent == root:
                        break
                    parent.chmod(0o755)
                shutil.copyfile(SEED / relative, target)
                target.chmod(0o644)
            env = {'PATH': '/usr/bin:/bin', 'HOME': str(root),
                   'TMPDIR': str(root), 'TMP': str(root), 'TEMP': str(root),
                   'LC_ALL': 'C', 'SOURCE_DATE_EPOCH': '0'}
            packages = ('libcurl', 'libxml-2.0', 'libical')
            for package, version in zip(packages, ('7.85.0', '2.9.14', '3.0.20')):
                if subprocess.run(['/usr/bin/pkg-config', '--atleast-version=' + version, package],
                                  cwd=root, env=env, timeout=10).returncode:
                    self.skipTest('requires packaged development ABI: ' + package)
            import shlex
            binary = root / 'calendar-dav-client-fixture'
            command = [
                '/usr/bin/nim', 'c', '--cc:gcc', '--skipUserCfg:on',
                '--skipParentCfg:on', '--skipProjCfg:on', '--noNimblePath',
                '--mm:arc', '--threads:off', '-d:release', '-d:useMalloc', '--opt:speed',
                '--checks:on', '--overflowChecks:on', '--boundChecks:on',
                '--assertions:on', '--parallelBuild:1',
                '--passC:-I' + str(root / native),
                '--passC:-fstack-protector-strong', '--passC:-D_FORTIFY_SOURCE=3', '--passC:-fPIE',
                '--passL:-pie', '--passL:-Wl,-z,relro,-z,now,-z,noexecstack',
                '--nimcache:' + str(root / 'nimcache'), '--out:' + str(binary),
            ]
            for query, prefix in (('--cflags', '--passC:'), ('--libs', '--passL:')):
                flags = subprocess.check_output(['/usr/bin/pkg-config', query, *packages],
                                                cwd=root, env=env, timeout=10, text=True)
                command.extend(prefix + flag for flag in shlex.split(flags))
            subprocess.run([*command, str(root / closure[-1])], cwd=root,
                           env=env, timeout=180, check=True)
            binary.chmod(0o755)
            identity = {'user': 65534, 'group': 65534, 'extra_groups': ()} if os.geteuid() == 0 else {}
            result = subprocess.run([str(binary)], cwd=root, env=env, stdin=subprocess.DEVNULL,
                                    capture_output=True, timeout=15, **identity)
            self.assertEqual(result.returncode, 0, result.stderr)


    def test_native_local_civil_time(self):
        if any(shutil.which(tool) != '/usr/bin/' + tool for tool in ('nim', 'gcc', 'pkg-config')):
            self.skipTest('requires packaged compiler and pkg-config inside isolated guest')
        with tempfile.TemporaryDirectory(prefix='calendar-native-local-time-') as name:
            root = Path(name)
            root.chmod(0o755)
            closure = (
                'scripts/native/calendar/local_form.nim',
                'scripts/native/labwc-appearance/bounded_json.nim',
                'scripts/native/calendar/local_time.nim',
                'scripts/native/calendar/local_time.c',
                'scripts/native/calendar/local_time.h',
                'tests/fixtures/calendar-native-local-time.nim',
            )
            for relative in closure:
                target = root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                for parent in target.parents:
                    if parent == root:
                        break
                    parent.chmod(0o755)
                shutil.copyfile(SEED / relative, target)
                target.chmod(0o644)
            env = {'PATH': '/usr/bin:/bin', 'HOME': str(root),
                   'TMPDIR': str(root), 'TMP': str(root), 'TEMP': str(root),
                   'LC_ALL': 'C', 'SOURCE_DATE_EPOCH': '0'}
            if subprocess.run(['/usr/bin/pkg-config', '--atleast-version=2.68.0', 'glib-2.0'],
                              cwd=root, env=env, timeout=10).returncode:
                self.skipTest('requires packaged GLib development ABI in isolated guest')
            import shlex
            binary = root / 'calendar-local-time-fixture'
            command = [
                '/usr/bin/nim', 'c', '--cc:gcc', '--skipUserCfg:on',
                '--skipParentCfg:on', '--skipProjCfg:on', '--noNimblePath',
                '--mm:arc', '--threads:off', '-d:release', '-d:useMalloc', '--opt:speed',
                '--checks:on', '--overflowChecks:on', '--boundChecks:on',
                '--assertions:on', '--parallelBuild:1',
                '--passC:-I' + str(root / 'scripts/native/calendar'),
                '--passC:-fstack-protector-strong', '--passC:-D_FORTIFY_SOURCE=3', '--passC:-fPIE',
                '--passL:-pie', '--passL:-Wl,-z,relro,-z,now,-z,noexecstack',
                '--nimcache:' + str(root / 'nimcache'), '--out:' + str(binary),
            ]
            for query, prefix in (('--cflags', '--passC:'), ('--libs', '--passL:')):
                flags = subprocess.check_output(['/usr/bin/pkg-config', query, 'glib-2.0'],
                                                cwd=root, env=env, timeout=10, text=True)
                command.extend(prefix + flag for flag in shlex.split(flags))
            subprocess.run([*command, str(root / closure[-1])], cwd=root,
                           env=env, timeout=180, check=True)
            binary.chmod(0o755)
            identity = {'user': 65534, 'group': 65534, 'extra_groups': ()} if os.geteuid() == 0 else {}
            result = subprocess.run([str(binary)], cwd=root, env=env, stdin=subprocess.DEVNULL,
                                    capture_output=True, timeout=15, **identity)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_native_private_mutation_exchange(self):
        if any(shutil.which(tool) != '/usr/bin/' + tool for tool in ('nim', 'gcc', 'pkg-config')):
            self.skipTest('requires packaged compiler and pkg-config inside isolated guest')
        with tempfile.TemporaryDirectory(prefix='calendar-mutation-exchange-') as name:
            root = Path(name)
            root.chmod(0o755)
            native = 'scripts/native/calendar/'
            closure = ('scripts/native/core/deadlines.nim',
                       'scripts/native/labwc-appearance/sha256_identity.nim',
                       'scripts/native/labwc-appearance/bounded_json.nim',
                       'scripts/native/labwc-appearance/safe_fs.nim',
                       'scripts/native/labwc-appearance/safe_fs.c',
                       'scripts/native/labwc-appearance/safe_fs.h') + tuple(native + leaf for leaf in (
                'identity.nim', 'dav_origin.nim', 'dav_protocol.nim', 'dav_transport.nim',
                'dav_http.c', 'dav_http.h', 'dav_xml.nim', 'dav_xml.c', 'dav_xml.h',
                'icalendar.nim', 'ical_adapter.c', 'ical_adapter.h', 'dav_client.nim',
                'mutation_contract.nim', 'dav_mutations.nim', 'mutation_wire.nim',
                'linked_state.nim', 'local_link_schedule.nim', 'local_state.nim', 'local_time.nim', 'local_time.c',
                'local_time.h', 'scheduler.nim', 'effects.nim', 'journal.nim', 'journal_store.nim',
                'coordinator_effects.nim', 'private_worker.nim', 'private_worker.c',
                'private_worker.h', 'mutation_exchange.nim', 'mutation_worker.nim',
                'schedule_wake.nim', 'network_wire.nim', 'remote_form.nim',
                'popup_model.nim', 'popup_projection.nim', 'local_form.nim',
            )) + ('tests/fixtures/calendar-native-mutation-exchange.nim',)
            for relative in closure:
                target = root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                for parent in target.parents:
                    if parent == root:
                        break
                    parent.chmod(0o755)
                shutil.copyfile(SEED / relative, target)
                target.chmod(0o644)
            env = {'PATH': '/usr/bin:/bin', 'HOME': str(root),
                   'TMPDIR': str(root), 'TMP': str(root), 'TEMP': str(root),
                   'LC_ALL': 'C', 'SOURCE_DATE_EPOCH': '0'}
            packages = ('libcurl', 'libxml-2.0', 'libical', 'glib-2.0')
            for package, version in zip(packages, ('7.85.0', '2.9.14', '3.0.20', '2.68.0')):
                if subprocess.run(['/usr/bin/pkg-config', '--atleast-version=' + version, package],
                                  cwd=root, env=env, timeout=10).returncode:
                    self.skipTest('requires packaged development ABI: ' + package)
            import shlex
            binary = root / 'calendar-mutation-exchange-fixture'
            command = [
                '/usr/bin/nim', 'c', '--cc:gcc', '--skipUserCfg:on',
                '--skipParentCfg:on', '--skipProjCfg:on', '--noNimblePath',
                '--mm:arc', '--threads:off', '-d:release', '-d:useMalloc', '--opt:speed',
                '--checks:on', '--overflowChecks:on', '--boundChecks:on',
                '--assertions:on', '--parallelBuild:1',
                '--passC:-I' + str(root / native),
                '--passC:-I' + str(root / 'scripts/native/labwc-appearance'),
                '--passC:-fstack-protector-strong', '--passC:-D_FORTIFY_SOURCE=3', '--passC:-fPIE',
                '--passL:-pie', '--passL:-Wl,-z,relro,-z,now,-z,noexecstack',
                '--nimcache:' + str(root / 'nimcache'), '--out:' + str(binary),
            ]
            for query, prefix in (('--cflags', '--passC:'), ('--libs', '--passL:')):
                flags = subprocess.check_output(['/usr/bin/pkg-config', query, *packages],
                                                cwd=root, env=env, timeout=10, text=True)
                command.extend(prefix + flag for flag in shlex.split(flags))
            subprocess.run([*command, str(root / closure[-1])], cwd=root,
                           env=env, timeout=180, check=True)
            binary.chmod(0o755)
            identity = {'user': 65534, 'group': 65534, 'extra_groups': ()} if os.geteuid() == 0 else {}
            state = root / 'fixture-mutation'
            state.mkdir(mode=0o700)
            if identity:
                os.chown(state, identity['user'], identity['group'])
            result = subprocess.run([str(binary), str(binary), str(state)], cwd=root, env=env,
                                    stdin=subprocess.DEVNULL, capture_output=True,
                                    timeout=45, **identity)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_native_calendar_extension_worker(self):
        if any(shutil.which(tool) != '/usr/bin/' + tool for tool in ('nim', 'gcc', 'pkg-config')):
            self.skipTest('requires packaged compiler and pkg-config inside isolated guest')
        with tempfile.TemporaryDirectory(prefix='calendar-extension-') as name:
            root = Path(name)
            root.chmod(0o755)
            closure = (
                'scripts/native/labwc-appearance/bounded_transport.c',
                'scripts/native/labwc-appearance/bounded_transport.h',
                'scripts/native/labwc-appearance/extension_sandbox.c',
                'scripts/native/labwc-appearance/extension_sandbox.h',
                'scripts/native/calendar/extension_main.nim',
            )
            for relative in closure:
                target = root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(SEED / relative, target)
                target.chmod(0o644)
            env = {'PATH': '/usr/bin:/bin', 'HOME': str(root),
                   'TMPDIR': str(root), 'LC_ALL': 'C', 'SOURCE_DATE_EPOCH': '0'}
            if subprocess.run(['/usr/bin/pkg-config', '--exists', 'luajit'],
                              cwd=root, env=env, timeout=10).returncode:
                self.skipTest('requires packaged LuaJIT development ABI in isolated guest')
            import shlex
            binary = root / 'calendar-extension-worker'
            command = ['/usr/bin/nim', 'c', '--cc:gcc', '--skipUserCfg:on',
                       '--skipParentCfg:on', '--skipProjCfg:on', '--noNimblePath',
                       '--mm:arc', '--threads:off', '-d:release', '-d:useMalloc', '--opt:speed',
                       '--passC:-I' + str(root / 'scripts/native/calendar'),
                       '--passC:-fstack-protector-strong', '--passC:-D_FORTIFY_SOURCE=3', '--passC:-fPIE',
                       '--passL:-pie', '--passL:-Wl,-z,relro,-z,now,-z,noexecstack',
                       '--nimcache:' + str(root / 'nimcache'), '--out:' + str(binary)]
            for query, prefix in (('--cflags', '--passC:'), ('--libs', '--passL:')):
                flags = subprocess.check_output(['/usr/bin/pkg-config', query, 'luajit'],
                                                cwd=root, env=env, timeout=10, text=True)
                command.extend(prefix + flag for flag in shlex.split(flags))
            subprocess.run([*command, str(root / closure[-1])], cwd=root,
                           env=env, timeout=180, check=True)
            binary.chmod(0o755)
            identity = {'user': 65534, 'group': 65534, 'extra_groups': ()} if os.geteuid() == 0 else {}
            def evaluate(source):
                return subprocess.run([str(binary)], cwd=root, env=env,
                                      input=source, capture_output=True, timeout=12, **identity)
            good = evaluate(b'return {SORT="title"}')
            self.assertEqual(good.returncode, 0, good.stderr)
            self.assertEqual(good.stdout, b'appearance-extension-v1\nSORT\ttitle\n')
            for invalid in (b'return os.execute("true")', b'while true do end',
                            b'return require("ffi")', b'\x1bLJ', b'return 42'):
                self.assertNotEqual(evaluate(invalid).returncode, 0)

    def test_native_gtk4_client_closure(self):
        if any(shutil.which(tool) != '/usr/bin/' + tool for tool in ('nim', 'gcc', 'pkg-config')):
            self.skipTest('requires packaged compiler and pkg-config inside isolated guest')
        with tempfile.TemporaryDirectory(prefix='calendar-native-gtk4-client-') as name:
            root = Path(name)
            root.chmod(0o755)
            closure = (
                'scripts/native/session/account.nim',
                'scripts/native/core/serialization.nim',
                'scripts/native/labwc-appearance/bounded_json.nim',
                'scripts/native/calendar/identity.nim',
                'scripts/native/calendar/activation.nim',
                'scripts/native/calendar/presentation.nim',
                'scripts/native/calendar/local_form.nim',
                'scripts/native/calendar/ui_contract.nim',
                'scripts/native/calendar/linked_state.nim',
                'scripts/native/calendar/remote_form.nim',
                'scripts/native/calendar/ui_async.nim',
                'scripts/native/calendar/ui_async.c',
                'scripts/native/calendar/ui_async.h',
                'scripts/native/calendar/private_worker.nim',
                'scripts/native/calendar/private_worker.c',
                'scripts/native/calendar/private_worker.h',
                'scripts/native/calendar/window_route.nim',
                'scripts/native/calendar/gtk_view.c',
                'scripts/native/calendar/gtk_view.h',
                'scripts/native/calendar/extension_preferences.nim',
                'scripts/native/calendar/extension_async.nim',
                'scripts/native/calendar/extension_async.c',
                'scripts/native/calendar/extension_async.h',
                'scripts/native/labwc-appearance/safe_fs.c',
                'scripts/native/labwc-appearance/safe_fs.h',
                'scripts/native/labwc-appearance/bounded_transport.c',
                'scripts/native/labwc-appearance/bounded_transport.h',
                'scripts/native/calendar/borrowed_text.nim',
                'scripts/native/calendar/gtk_client.nim',
                'tests/fixtures/calendar-native-gtk4-client.nim',
            )
            for relative in closure:
                target = root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                for parent in target.parents:
                    if parent == root:
                        break
                    parent.chmod(0o755)
                shutil.copyfile(SEED / relative, target)
                target.chmod(0o644)
            env = {'PATH': '/usr/bin:/bin', 'HOME': str(root),
                   'TMPDIR': str(root), 'TMP': str(root), 'TEMP': str(root),
                   'LC_ALL': 'C', 'SOURCE_DATE_EPOCH': '0'}
            if subprocess.run(['/usr/bin/pkg-config', '--atleast-version=4.20.0', 'gtk4'],
                              cwd=root, env=env, timeout=10).returncode:
                self.skipTest('requires packaged GTK4 >= 4.20 development ABI in isolated guest')
            import shlex
            binary = root / 'calendar-gtk4-client-fixture'
            command = [
                '/usr/bin/nim', 'c', '--cc:gcc', '--skipUserCfg:on',
                '--skipParentCfg:on', '--skipProjCfg:on', '--noNimblePath',
                '--mm:arc', '--threads:off', '-d:release', '-d:useMalloc', '--opt:speed',
                '--checks:on', '--overflowChecks:on', '--boundChecks:on',
                '--assertions:on', '--parallelBuild:1',
                '--passC:-I' + str(root / 'scripts/native/calendar'),
                '--passC:-fstack-protector-strong', '--passC:-D_FORTIFY_SOURCE=3', '--passC:-fPIE',
                '--passL:-pie', '--passL:-Wl,-z,relro,-z,now,-z,noexecstack',
                '--nimcache:' + str(root / 'nimcache'), '--out:' + str(binary),
            ]
            for query, prefix in (('--cflags', '--passC:'), ('--libs', '--passL:')):
                flags = subprocess.check_output(['/usr/bin/pkg-config', query, 'gtk4'],
                                                cwd=root, env=env, timeout=10, text=True)
                command.extend(prefix + flag for flag in shlex.split(flags))
            subprocess.run([*command, str(root / closure[-1])], cwd=root,
                           env=env, timeout=180, check=True)
            binary.chmod(0o755)
            identity = {'user': 65534, 'group': 65534, 'extra_groups': ()} if os.geteuid() == 0 else {}
            result = subprocess.run([str(binary)], cwd=root, env=env, stdin=subprocess.DEVNULL,
                                    capture_output=True, timeout=15, **identity)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_calendar_c_bridge_and_value_destroy_hardening_contracts(self):
        cal_dir = SEED / 'scripts/native/calendar'
        for leaf in ('calix_store.nim', 'credentials.nim', 'dav_transport.nim',
                     'desktop_notify.nim', 'journal_store.nim', 'local_time.nim',
                     'private_worker.nim', 'schedule_wake.nim', 'ui_endpoint.nim'):
            text = (cal_dir / leaf).read_text(encoding='utf-8')
            self.assertIn('proc `=destroy`*(', text, leaf)
            self.assertNotRegex(text, r'proc\s+`=destroy`\*?\([^)\n]*:\s*var\b', leaf)
        ical = (cal_dir / 'ical_adapter.c').read_text(encoding='utf-8')
        self.assertNotIn('strcpy(', ical)
        self.assertIn('bounded_copy(', ical)
        dav_http = (cal_dir / 'dav_http.c').read_text(encoding='utf-8')
        self.assertIn('dav_curl_global_acquire()', dav_http)
        self.assertIn('dav_curl_global_release()', dav_http)
        phone_http = (cal_dir / 'phone_http.c').read_text(encoding='utf-8')
        for token in ('phone_curl_global_acquire()', 'CURL_SSLVERSION_TLSv1_2',
                      'CURLOPT_REDIR_PROTOCOLS_STR', 'CURLOPT_UNRESTRICTED_AUTH',
                      'CURLOPT_PATH_AS_IS', 'CURLOPT_HTTP_CONTENT_DECODING',
                      'CURLOPT_MAXFILESIZE_LARGE', 'explicit_bzero(reply->body'):
            self.assertIn(token, phone_http)
        worker_c = (cal_dir / 'private_worker.c').read_text(encoding='utf-8')
        read_step = worker_c.split('int lc_worker_read_step(', 1)[1].split('\n}\n', 1)[0]
        self.assertIn('errno == EINTR) continue;', read_step)

if __name__ == '__main__':
    unittest.main()
