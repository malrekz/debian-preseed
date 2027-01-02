"""Static contract regressions for the December 8 desktop launch failures."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from isolation import require_test_isolation
require_test_isolation()

SEED = Path(__file__).resolve().parents[1]
POLICY = SEED / 'hooks/target/etc/apparmor.d/desktop'


def profile(source, name):
    for fragment in ('managed-app-payload', 'private-display-runtime'):
        marker = '#include <abstractions/' + fragment + '>'
        if marker in source:
            source = source.replace(marker, (POLICY / 'abstractions' / fragment).read_text())
    return source.split('profile ' + name + ' ', 1)[1].split('\n}', 1)[0]


class DesktopLaunchPolicyTests(unittest.TestCase):
    def test_appearance_owns_only_its_application_id(self):
        source = (POLICY / 'labwc-appearance').read_text()
        editor = profile(source, 'labwc-appearance-native-editor')
        self.assertEqual(
            [line.strip() for line in editor.splitlines() if 'dbus (bind)' in line],
            ['dbus (bind) bus=session name=org.labwc.DesktopAppearance,'])
        self.assertIn('dbus (send) bus=session peer=(name=org.labwc.DesktopAppearance),', editor)
        self.assertIn('dbus (receive) bus=session path=/org/labwc/DesktopAppearance{,/**}\n    peer=(label=labwc-appearance-native-editor),', editor)
        self.assertIn('deny network inet,', editor)
        self.assertIn('deny network inet6,', editor)
        self.assertIn('__INSTALLER_PATH_DIR_USR_LOCAL_SHARE__/applications/org.labwc.DesktopAppearance.desktop r,', editor)
        native = (SEED / 'scripts/native/labwc-appearance/gtk_editor.nim').read_text()
        self.assertIn('windowIcon(window, "org.labwc.DesktopAppearance")', native)
        self.assertIn('controls = panedNew(0)', native)
        self.assertIn('scrollChild(navigationScroll, navigation)', native)
        self.assertIn('scrollChild(scroll, editor)', native)
        self.assertIn('panedStart(controls, navigationScroll)', native)
        self.assertIn('panedEnd(controls, scroll)', native)
        self.assertIn('panedShrinkStart(controls, 1)', native)
        self.assertIn('panedShrinkEnd(controls, 1)', native)
        self.assertIn('gtk_drop_down_set_factory', native)
        self.assertIn('gtk_drop_down_set_list_factory', native)
        self.assertIn('PANGO_ELLIPSIZE_END', native)
        self.assertIn('PANGO_WRAP_WORD_CHAR', native)
        self.assertIn('gtk_switch_new', native)
        self.assertIn('"Same as hover", "Custom active colors"', native)
        self.assertIn('proc onAnimMode(', native)
        self.assertIn('setVisible(fieldNavigation, cbool(not desktop))', native)
        self.assertIn('proc sanitizeDiagnostic(', native)
        self.assertIn('desktopDirtyHint', native)
        menu = (SEED / 'hooks/target/etc/skel-desktop/.config/labwc/menu.xml.tmpl').read_text()
        self.assertIn('labwc-desktop-appearance --gtk"', menu)
        vm = (SEED / 'scripts/native/labwc-appearance/editor_view_model.nim').read_text()
        self.assertIn('searchIndex*: string', vm)
        assets = (SEED / 'scripts/desktop/components/target-assets.sh').read_text()
        self.assertIn('icons/hicolor/scalable/apps/org.labwc.DesktopAppearance.svg 0644', assets)
        self.assertTrue((SEED / 'hooks/target/usr/local/share/desktop/icons/hicolor/scalable/apps/org.labwc.DesktopAppearance.svg').is_file())
        self.assertNotIn('dbus (bind)', profile(source, 'labwc-appearance-extension'))

    def test_temporary_payload_allows_only_native_broker_identity_inspection(self):
        wrappers = (POLICY / 'desktop-wrappers.tmpl').read_text()
        temporary = profile(wrappers, 'temporary-bwrap').split('\n  }', 1)[0]
        self.assertIn('ptrace (readby) peer=app-veth-native,', temporary)
        self.assertIn('signal (receive) set=(exists,term,kill) peer=app-veth-native,', temporary)
        self.assertIn('deny __INSTALLER_PATH_DIR_RUN__/app-veth/{,**} rw,', temporary)
        broker = profile((POLICY / 'app-veth.tmpl').read_text(), 'app-veth-native')
        for prefix in ('ptrace (read) peer={', 'signal (send) set=(exists,term,kill) peer={'):
            rule, = [line.strip() for line in broker.splitlines() if line.strip().startswith(prefix)]
            self.assertIn('labwc-app//temporary-bwrap', rule[len(prefix):].split('}', 1)[0].split(','))

    def test_native_clients_share_bounded_initial_handoff(self):
        native = SEED / 'scripts/native'
        ipc = (native / 'networking/managed_network_workload_ipc.nim').read_text()
        self.assertIn('workloadClientHandoffTimeoutMs* = 15000', ipc)
        for file in ('supervisor.nim', 'torrent_session.nim'):
            client = (native / 'application' / file).read_text()
            self.assertIn('deadlineAfter(workloadClientHandoffTimeoutMs)', client)

    def test_native_gui_avoids_redundant_projection_rebuilds(self):
        appearance = (SEED / 'scripts/native/labwc-appearance/gtk_editor.nim').read_text()
        callback = appearance.split('proc onValue(', 1)[1].split('proc ', 1)[0]
        self.assertEqual(callback.count('draftCounts(state)'), 1)
        self.assertIn('updateControls(counts)', callback)
        calendar = (SEED / 'scripts/native/calendar/gtk_view.c').read_text()
        rows = calendar.split('void lc_gtk_rows(', 1)[1].split('void lc_gtk_scope(', 1)[0]
        self.assertIn('if (removed || added)', rows)
        self.assertIn('g_list_store_splice(v->store,prefix,removed,items,added)', rows)
        self.assertIn('gtk_single_selection_set_selected(v->selection,index)', rows)
        self.assertIn('gtk_flow_box_set_max_children_per_line(GTK_FLOW_BOX(presets),6)', calendar)

    def test_native_gui_registration_uses_only_bus_driver_methods(self):
        for file, name in (
            ('labwc-appearance', 'labwc-appearance-native-editor'),
            ('calendars', 'labwc-calendar-native-ui'),
            ('waybar-menus', 'labwc-notifications'),
        ):
            body = profile((POLICY / file).read_text(), name)
            self.assertIn('dbus (send) bus=session path=/org/freedesktop/DBus\n'
                          '    interface=org.freedesktop.DBus member={RequestName,ReleaseName,ListActivatableNames}\n'
                          '    peer=(name=org.freedesktop.DBus),', body)
            self.assertNotIn('dbus (bind) bus=session name=*,', body)
            self.assertIn('deny network inet,', body)

    def test_native_gtk_portal_settings_are_read_only(self):
        for file, name in (
            ('labwc-appearance', 'labwc-appearance-native-editor'),
            ('calendars', 'labwc-calendar-native-ui'),
            ('waybar-menus', 'labwc-notifications'),
        ):
            body = profile((POLICY / file).read_text(), name)
            for operation in (
                'interface=org.freedesktop.DBus.Properties member={Get,GetAll}',
                'interface=org.freedesktop.host.portal.Registry member=Register',
                'interface=org.freedesktop.portal.Settings member={Read,ReadAll,ReadOne}',
                'interface=org.freedesktop.portal.Inhibit member={CreateMonitor,QueryEndResponse}',
                'interface=org.freedesktop.portal.Session member=Close',
            ):
                self.assertIn(operation + '\n    peer=(name=org.freedesktop.portal.Desktop),', body)
            for signal_operation in (
                'interface=org.freedesktop.portal.Settings member=SettingChanged',
                'interface=org.freedesktop.portal.Inhibit member=StateChanged',
                'interface=org.freedesktop.portal.Request member=Response',
                'interface=org.freedesktop.portal.Session member=Closed',
            ):
                self.assertIn(signal_operation + '\n    peer=(label=unconfined),', body)
            for forbidden in (
                'interface=org.freedesktop.portal.Realtime',
                'interface=org.freedesktop.portal.FileChooser',
                'interface=org.freedesktop.portal.OpenURI',
                'interface=org.freedesktop.portal.Camera',
            ):
                self.assertNotIn(forbidden, body)

    def test_openssl_provider_reads_stay_in_relevant_domains(self):
        public_rules = (
            '__INSTALLER_PATH_DIR_ETC__/ssl/openssl.cnf.d/ r,',
            '__INSTALLER_PATH_DIR_ETC__/ssl/openssl.cnf.d/*.cnf r,',
        )
        calendars = (POLICY / 'calendars').read_text()
        wrappers = (POLICY / 'desktop-wrappers.tmpl').read_text()
        for rule in public_rules:
            for role in ('network', 'phone'):
                self.assertIn(rule, profile(calendars, 'labwc-calendar-native-' + role))
            for role in ('ui', 'extension'):
                self.assertNotIn(rule, profile(calendars, 'labwc-calendar-native-' + role))
            self.assertIn(rule, profile(wrappers, 'labwc-primary-gpg'))
            self.assertIn(rule, profile(calendars, 'calix-fruux-bootstrap'))

    def test_openssl_public_config_and_chromium_find_payload(self):
        wrappers = (POLICY / 'desktop-wrappers.tmpl').read_text()
        runtime = (POLICY / 'abstractions/desktop-runtime').read_text()
        child = profile(wrappers, 'app-bwrap').split('\n  }', 1)[0]
        self.assertIn('#include <abstractions/bwrap-desktop-runtime>', child)
        self.assertIn('/{,usr/}bin/find rix,', child)
        self.assertIn('#include <abstractions/electron-runtime>', (POLICY / 'abstractions/bwrap-desktop-runtime').read_text())
        self.assertIn('#include <abstractions/desktop-runtime>', (POLICY / 'abstractions/electron-runtime').read_text())
        notifications = profile((POLICY / 'waybar-menus').read_text(), 'labwc-notifications')
        self.assertIn('#include <abstractions/desktop-runtime>', notifications)
        self.assertIn('deny network inet,', notifications)
        for rule in (
            '__INSTALLER_PATH_DIR_ETC__/ssl/openssl.cnf.d/ r,',
            '__INSTALLER_PATH_DIR_ETC__/ssl/openssl.cnf.d/*.cnf r,',
        ):
            self.assertIn(rule, runtime)
            for name in ('labwc-capture', 'labwc-ssh-key-load', 'git-ssh'):
                self.assertIn(rule, profile(wrappers, name))
            self.assertIn(rule, (POLICY / 'usr.bin.pwsh').read_text())
            self.assertIn(rule, (POLICY.parent / 'common/usr.sbin.apt-cacher-ng').read_text())
            self.assertIn(rule, profile((POLICY.parent / 'server/gitbuild').read_text(), 'devops-publishing'))

    def test_native_application_icon_names_and_cache_publication(self):
        satty = (SEED / 'scripts/desktop/satty.sh').read_text()
        settings = (SEED / 'hooks/target/etc/skel-desktop/.config/satty/config.toml.tmpl').read_text()
        self.assertIn('app-id = "org.satty.satty"', settings)
        for name in ('satty', 'org.satty.satty'):
            self.assertIn('install -m 0644 "$satty_extract_host/assets/satty.svg" '
                          '${TARGET_ROOT}${DIR_USR_SHARE}/icons/hicolor/scalable/apps/' + name + '.svg', satty)
        stage = (SEED / 'scripts/desktop/components/target-assets.sh').read_text()
        publish = stage.index('refresh staged desktop icon metadata')
        for name in ('org.labwc.CalendarActions', 'org.labwc.LocalReminders',
                     'org.labwc.DesktopAppearance', 'xdg-desktop-portal-lxqt'):
            self.assertLess(stage.index('/icons/hicolor/scalable/apps/' + name + '.svg 0644'), publish)
        self.assertLess(stage.rindex('installer_asset_batch_finish || return $?'), publish)
        import xml.etree.ElementTree as ET
        portal_icon = SEED / 'hooks/target/usr/local/share/desktop/icons/hicolor/scalable/apps/xdg-desktop-portal-lxqt.svg'
        root = ET.parse(portal_icon).getroot()
        self.assertEqual(root.tag, '{http://www.w3.org/2000/svg}svg')
        self.assertEqual(root.get('viewBox'), '0 0 64 64')

    def test_calendar_source_lifetimes_remain_separate(self):
        popup = (SEED / 'scripts/native/calendar/popup_main.nim').read_text()
        self.assertIn('flights: array[PopupSource, PopupFlight]', popup)
        self.assertIn('if flight.request.source!=state.source:return', popup)
        self.assertIn('if flight.epoch==state.epoch:', popup)
        client = (SEED / 'scripts/native/calendar/gtk_client.nim').read_text()
        self.assertNotIn('if routed.createRemote:resetSource(fruuxCalendar)', client)
        self.assertNotIn('if routed.createRemote:state.source=fruuxCalendar', client)
        self.assertIn('if not state.manager:state.source=if routed.scope==eventsView:calixCalendar else:localCalendar', client)
        switch = client.split('proc switchSource(', 1)[1].split('proc extensionDone(', 1)[0]
        self.assertIn('sourceSwitchAllowed(', switch)
        self.assertIn('let create=state.creating or state.createRemoteOnRefresh', switch)
        self.assertLess(switch.index('resetSource(source)'), switch.index('state.createRemoteOnRefresh=create'))
        self.assertLess(switch.index('state.createRemoteOnRefresh=create'), switch.index('refresh()'))

    def test_package_fusermount3_mode_and_capabilities_are_managed(self):
        modes = (SEED / 'hooks/target/etc/apparmor/desktop/modes.conf.tmpl').read_text()
        self.assertIn('__DESKTOP_APPARMOR_STATE__ optional fusermount3 -', modes.splitlines())
        stage = (SEED / 'scripts/late/security.sh').read_text()
        support = stage.split('apparmor_support_local_include_files() {', 1)[1].split('\n}', 1)[0]
        self.assertIn('fusermount3', support.splitlines())
        local = (POLICY / 'local/fusermount3').read_text()
        rules = [line.strip() for line in local.splitlines()
                 if line.strip() and not line.lstrip().startswith('#')]
        self.assertEqual(rules, ['capability dac_override,', 'capability setuid,'])
        defaults = (SEED / 'hosts/profiles/desktop/shared-de.env').read_text()
        self.assertIn('DESKTOP_APPARMOR_STATE="enforce"', defaults)

    def test_mpv_graphics_policy_and_config_avoid_forced_wayland_gl_failure(self):
        mpv_conf = (SEED / 'hooks/target/etc/skel-desktop/.config/mpv/mpv.conf.tmpl').read_text()
        self.assertIn('force-window=yes', mpv_conf)
        self.assertIn('gpu-context=auto', mpv_conf)
        self.assertIn('hwdec=auto-safe', mpv_conf)
        self.assertIn('vo=gpu-next,gpu,wlshm', mpv_conf)
        self.assertNotIn('force-window=immediate', mpv_conf)
        self.assertNotIn('gpu-context=wayland', mpv_conf)
        mpv_lua = (SEED / 'hooks/target/etc/labwc/managed-apps/applications.d/mpv.lua').read_text()
        self.assertIn('renderer = "auto"', mpv_lua)
        self.assertIn('["Pictures"] = "rw"', mpv_lua)
        family_args = (SEED / 'scripts/native/adapters/family_arguments.nim').read_text()
        self.assertIn('elif gfx.requestedRenderer == "opengl":', family_args)
        capabilities = (SEED / 'scripts/native/application/capabilities.nim').read_text()
        self.assertIn('let req = if g.requestedRenderer.len > 0: g.requestedRenderer else: g.renderer', capabilities)
        self.assertIn('let req = if parts.len == 10: parts[9] else: parts[1]', capabilities)
        gpu_sel = (SEED / 'scripts/native/hardware/gpu_selection.nim').read_text()
        self.assertIn('if vulkan and vulkanIcd.len == 0:', gpu_sel)
        self.assertIn('if vulkanIcd.len > 0:\n    result["VK_DRIVER_FILES"] = %vulkanIcd', gpu_sel)
        for rel in (
            'scripts/native/application/supervisor.nim',
            'scripts/native/application/named_prepare.nim',
            'scripts/native/application/torrent_session.nim',
            'scripts/native/session/dispatch.nim',
        ):
            src = (SEED / rel).read_text()
            self.assertNotIn('gfx.acceleration and gfx.vulkan:\n', src, rel)
            self.assertNotIn('effGfx.acceleration and selection.available and effGfx.vulkan:', src, rel)
            self.assertIn('resolveVulkanIcd(', src, rel)

    def test_timeshift_gtk_uses_bounded_wayland_pkexec_helper_without_xwayland(self):
        launcher = (SEED / 'hooks/target/usr/local/libexec/desktop/labwc-timeshift-gtk').read_text()
        root_helper = (SEED / 'hooks/target/usr/local/libexec/desktop/labwc-timeshift-gtk-root').read_text()
        policy = (SEED / 'hooks/target/usr/share/polkit-1/actions/org.labwc.timeshift-gtk.policy').read_text()
        rules = (SEED / 'hooks/target/etc/polkit-1/rules.d/03-labwc-power.rules').read_text()
        aa_ts = (SEED / 'hooks/target/etc/apparmor.d/common/timeshift').read_text()
        generic_prep = (SEED / 'scripts/native/application/generic_prepare.nim').read_text()
        dispatch = (SEED / 'scripts/native/session/dispatch.nim').read_text()
        assets = (SEED / 'scripts/desktop/components/target-assets.sh').read_text()
        self.assertIn('exec __INSTALLER_PATH_DIR_USR__/bin/pkexec', launcher)
        self.assertIn('labwc-timeshift-gtk-root "$display"', launcher)
        self.assertIn('"WAYLAND_DISPLAY": display', root_helper)
        self.assertIn('"GDK_BACKEND": "wayland"', root_helper)
        self.assertIn('os.execve(TIMESHIFT_GTK, [TIMESHIFT_GTK], env)', root_helper)
        self.assertNotIn('/bin/stat', root_helper)
        self.assertIn('<action id="org.labwc.timeshift-gtk">', policy)
        self.assertIn('labwc-timeshift-gtk-root', policy)
        self.assertIn('action.id === "org.labwc.timeshift-gtk"', rules)
        self.assertIn('usr/local/libexec/labwc-timeshift-gtk', aa_ts)
        self.assertIn('usr/local/libexec/labwc-timeshift-gtk-root', aa_ts)
        self.assertIn('request.desktopId=="timeshift-gtk.desktop"', generic_prep)
        self.assertIn('__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-timeshift-gtk', dispatch)
        self.assertIn('hooks/target/usr/local/libexec/desktop/labwc-timeshift-gtk ', assets)
        self.assertIn('hooks/target/usr/local/libexec/desktop/labwc-timeshift-gtk-root ', assets)
        self.assertIn('hooks/target/usr/share/polkit-1/actions/org.labwc.timeshift-gtk.policy ', assets)
        validation = (SEED / 'scripts/firstboot/04-validation.sh.tmpl').read_text()
        self.assertIn('__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-timeshift-gtk \\', validation)
        self.assertIn('__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-timeshift-gtk-root \\', validation)
        self.assertIn('__INSTALLER_PATH_DIR_USR_SHARE__/polkit-1/actions/org.labwc.timeshift-gtk.policy \\', validation)
        self.assertIn('__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/timeshift:', root_helper)

    def test_resolver_symlink_mounts_forky_vulkan_icds_and_code_apparmor(self):
        resolver = (SEED / 'scripts/native/networking/resolver.nim').read_text()
        self.assertIn('proc resolveHostResolverMountTarget*', resolver)
        self.assertIn('proc classifyResolverLinkTarget*', resolver)
        self.assertIn('if(n<=0||(size_t)n>=cap-1)return -1;', resolver)
        sup = (SEED / 'scripts/native/application/supervisor.nim').read_text()
        self.assertIn('proc directSandboxArguments*', sup)
        self.assertIn('resolveHostResolverMountTarget()', sup)
        self.assertIn('"--tmpfs", resolverDirectory', sup)
        cfg = (SEED / 'scripts/native/application/configured_scope.nim').read_text()
        self.assertIn('resolverTarget = resolverDestination', cfg)
        self.assertIn('ownerAnchor & "/share/vulkan/icd.d/intel_icd.json"', cfg)
        self.assertIn('ownerAnchor & "/share/vulkan/icd.d/radeon_icd.json"', cfg)
        self.assertLess(cfg.index('result.add(temporaryBusMounts('), cfg.index('if resolverTarget != resolverDestination:'))
        gpu = (SEED / 'scripts/native/hardware/gpu_selection.nim').read_text()
        for manifest in ('"intel_icd.json"', '"intel_hasvk_icd.json"', '"radeon_icd.json"'):
            self.assertIn(manifest, gpu)
        payload_aa = (POLICY / 'abstractions/managed-app-payload').read_text()
        self.assertIn('__INSTALLER_PATH_DIR_RUN__/systemd/resolve/{stub-resolv.conf,resolv.conf} r,', payload_aa)
        wrappers = (POLICY / 'desktop-wrappers.tmpl').read_text()
        cfg_sup = wrappers.split('profile labwc-configured-supervisor ', 1)[1].split('profile configured-dbus-proxy ', 1)[0]
        self.assertIn('__INSTALLER_PATH_DIR_ETC__/resolv.conf r,', cfg_sup)
        cfg_bwrap = wrappers.split('profile configured-bwrap ', 1)[1].split('\n  }', 1)[0]
        self.assertIn('__INSTALLER_PATH_DIR_RUN__/systemd/resolve/{stub-resolv.conf,resolv.conf} r,', cfg_bwrap)
        elec_aa = (POLICY / 'abstractions/electron-runtime').read_text()
        self.assertIn('@{sys}/fs/cgroup/{,**/}cgroup.controllers r,', elec_aa)
        code_aa = (POLICY / 'local/code').read_text()
        self.assertIn('owner @{HOME}/.copilot/ rw,', code_aa)
        self.assertIn('owner @{HOME}/.config/l3afpad/style.css r,', code_aa)
        code_lua = (SEED / 'hooks/target/etc/labwc/managed-apps/applications.d/code.lua').read_text()
        self.assertIn('[".config/l3afpad"] = "ro",', code_lua)
        import json
        policy_doc = json.loads((SEED / 'scripts/native/application/policy.json').read_text())
        self.assertIn(['.config/l3afpad', 'homeOptionalRoDirectory'],
                      policy_doc['applications']['code']['resources']['home_mounts'])


if __name__ == '__main__':
    unittest.main()
