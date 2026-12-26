"""Static regression contracts for the offline Labwc Help application.

The repository's static-only policy keeps this module unexecuted by coding
agents. It is intentionally data-oriented so a later isolated test runner can
exercise catalog, navigation, search, persistence, and deep-link fixtures
without contacting a host service or importing installed code here.
"""
from __future__ import annotations

import json
from pathlib import Path
import sys
import unittest
import xml.etree.ElementTree as ElementTree

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tools"))
from isolation import require_test_isolation
require_test_isolation()

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / "hooks/target"
HELP_ROOT = TARGET / "usr/local/share/desktop/labwc-help"
NATIVE_HELP = ROOT / "scripts/native/labwc-help"
CATALOG_TEMPLATE = HELP_ROOT / "catalog.json.tmpl"


class HelpStaticContracts(unittest.TestCase):
    def test_catalog_categories_topics_and_assets_are_closed(self):
        catalog = json.loads(CATALOG_TEMPLATE.read_text(encoding="utf-8"))
        categories = {item["id"] for item in catalog["categories"]}
        topics = {item["id"] for item in catalog["articles"]}
        self.assertEqual([item['title'] for item in catalog['categories']], [
            'Getting Started', 'Desktop Environment', 'Displays & Hardware',
            'Networking & Sharing', 'Security & Privacy', 'Storage & Recovery',
            'Applications & Development', 'System Maintenance',
        ])
        self.assertEqual(len(categories), 8)
        self.assertGreaterEqual(len(topics), 42)
        self.assertEqual({item["category"] for item in catalog["articles"]}, categories)
        self.assertTrue(set(catalog["featured"]) <= topics)
        for article in catalog["articles"]:
            self.assertEqual(len(article['keywords']), len(set(article['keywords'])))
            self.assertTrue(set(article["related"]) <= topics)
            self.assertTrue((HELP_ROOT / article["file"]).is_file())
            self.assertEqual(json.loads((HELP_ROOT / article["file"]).read_text(encoding="utf-8"))["version"], 1)
        self.assertIn('start.help', topics)

    def test_malicious_content_contracts_are_source_enforced(self):
        assets = (NATIVE_HELP / "assets.nim").read_text(encoding="utf-8")
        content = (NATIVE_HELP / "content.nim").read_text(encoding="utf-8")
        markup = (NATIVE_HELP / "markup.nim").read_text(encoding="utf-8")
        shell = (NATIVE_HELP / "gtk_shell.c").read_text(encoding="utf-8")
        controller = (NATIVE_HELP / "application.nim").read_text(encoding="utf-8")
        safe = (ROOT / "scripts/native/labwc-appearance/safe_fs.c").read_text(encoding="utf-8")
        self.assertIn("O_NOFOLLOW", safe)
        self.assertIn("MaxArticleBytes", content)
        self.assertIn("manifest.verify(topic.file", assets)
        self.assertIn("unresolved documentation link", markup)
        self.assertIn("validAddress", markup)
        self.assertIn("escapeMarkup(run.text)", controller)
        self.assertIn("Never invoke GTK's default external URI handler", shell)
        self.assertNotIn("os.system(", controller + shell)
        self.assertNotIn("g_app_info_launch_default_for_uri", shell)
        self.assertNotIn("symbolic", CATALOG_TEMPLATE.read_text(encoding="utf-8"))

    def test_help_icons_are_installation_rendered_theme_values(self):
        theme = (NATIVE_HELP / "theme.nim").read_text(encoding="utf-8")
        shell = (NATIVE_HELP / "gtk_shell.c").read_text(encoding="utf-8")
        theme_template = (HELP_ROOT / "theme.json.tmpl").read_text(encoding="utf-8")
        catalog_template = CATALOG_TEMPLATE.read_text(encoding="utf-8")
        desktop_template = (TARGET / "usr/local/share/desktop/applications/labwc-help.desktop.tmpl").read_text(encoding="utf-8")
        self.assertIn("gtk_icon_theme_has_icon", shell)
        self.assertIn("decorative_icon(s, image)", shell)
        self.assertIn("g_ptr_array_set_size(s->reader_icons, 0)", shell)
        self.assertIn("g_ptr_array_set_size(s->sidebar_icons, 0)", shell)
        self.assertIn("GTK_ACCESSIBLE_STATE_HIDDEN", shell)
        self.assertIn("iconValue", theme)
        self.assertIn("fallbackTheme", theme)
        self.assertIn("__THEME_FUZZEL_MENU_ACTION_HELP_ICON_NAME__", theme_template)
        self.assertIn("__THEME_FUZZEL_MENU_ACTION_HELP_ICON_NAME__", desktop_template)
        self.assertIn("__THEME_LABWC_HELP_LIST_MARKER__", theme_template)
        self.assertRegex(catalog_template, r'__THEME_LABWC_HELP_CATEGORY_[A-Z_]+_ICON_NAME__')
        staging = (ROOT / "scripts/desktop/components/target-assets.sh").read_text(encoding="utf-8")
        self.assertIn("catalog.json.tmpl", staging)
        self.assertIn("theme.json.tmpl", staging)
        self.assertIn("theme.json", (TARGET / "etc/apparmor.d/desktop/desktop-wrappers.tmpl").read_text(encoding="utf-8"))

    def test_help_window_and_dialog_frames_are_compositor_owned(self):
        shell = (NATIVE_HELP / "gtk_shell.c").read_text(encoding="utf-8")
        main = (NATIVE_HELP / "main.nim").read_text(encoding="utf-8")
        self.assertIn('gtk_application_window_new', shell)
        self.assertIn('gtk_window_set_transient_for', shell)
        self.assertIn('adw_breakpoint_bin_add_breakpoint', shell)
        for forbidden in ('adw_application_window_new', 'adw_header_bar_new',
                          'gtk_window_set_titlebar', 'adw_alert_dialog_new',
                          'adw_preferences_dialog_new'):
            self.assertNotIn(forbidden, shell)
        self.assertLess(main.index('putEnv("GTK_CSD", "0")'), main.index('quit(runHelp(args))'))
        self.assertLess(main.index('putEnv("GSK_RENDERER", "cairo")'), main.index('quit(runHelp(args))'))
        self.assertLess(main.index('putEnv("GDK_DISABLE", "gl,vulkan,dmabuf")'), main.index('quit(runHelp(args))'))
        self.assertLess(main.index('putEnv("GDK_DEBUG", "no-portals")'), main.index('quit(runHelp(args))'))
        self.assertIn('PR_SET_DUMPABLE, 0', main)
        dispatch = (ROOT / 'scripts/native/session/dispatch.nim').read_text(encoding='utf-8')
        reentry = dispatch.split('proc helpBaseEnvironment(', 1)[1].split('proc runHelpReentry*(', 1)[0]
        self.assertIn('("GSK_RENDERER","cairo")', reentry)
        self.assertIn('("GDK_DISABLE","gl,vulkan,dmabuf")', reentry)
        self.assertIn('("GTK_A11Y","atspi")', reentry)

    def test_help_uses_theme_aware_cards_and_lazy_category_navigation(self):
        controller = (NATIVE_HELP / "application.nim").read_text(encoding="utf-8")
        shell = (NATIVE_HELP / "gtk_shell.c").read_text(encoding="utf-8")
        css = (NATIVE_HELP / "resources/help.css").read_text(encoding="utf-8")
        self.assertIn("help_shell_card", shell)
        self.assertIn("AdwNavigationSplitView", shell)
        self.assertIn("PANGO_WRAP_WORD_CHAR", shell)
        self.assertIn("u.nav.current.kind == categoryPage", controller)
        self.assertIn("u.resultGeneration == u.queryGeneration", controller)
        self.assertIn("renderTick", controller)
        self.assertIn("category.icon.cstring", controller)
        self.assertIn("item.icon.cstring", controller)
        self.assertIn("help_shell_sidebar_select", controller)
        self.assertIn("max-width: 500sp", shell)
        self.assertIn("help-hero", css)
        self.assertIn("help-warning", css)
        self.assertIn("help-icon-badge", css)
        self.assertIn("help-topbar", css)

    def test_admission_deadlines_and_failed_worker_ownership(self):
        controller = (NATIVE_HELP / "application.nim").read_text(encoding="utf-8")
        self.assertIn("MetadataDeadlineMs = 10_000", controller)
        self.assertIn("StateAdmissionDeadlineMs = 5_000", controller)
        self.assertIn("help_timeout(MetadataDeadlineMs, metadataAdmissionTick", controller)
        self.assertIn("help_timeout(StateAdmissionDeadlineMs, stateAdmissionTick", controller)
        self.assertIn("cancel(u.metadataDeadline)", controller)
        self.assertIn("cancel(u.stateDeadline)", controller)
        self.assertIn("if u.termSource == 0 or u.intSource == 0:", controller)
        self.assertIn("if u.closing or not u.contentAlive: return", controller)
        self.assertIn("u.writer.failTransport()", controller)
        self.assertIn("SaveAcknowledgementDeadlineMs = 5_000", controller)
        start = controller.split("proc startSave(u: var Ui) =", 1)[1].split("proc closeTick(", 1)[0]
        self.assertLess(start.index("help_timeout(SaveAcknowledgementDeadlineMs"),
                        start.index("u.stateLane.submit("))
        self.assertIn("if u.saveDeadline != 0:", start)
        self.assertLess(start.index("cancel(u.saveDeadline)"),
                        start.index("saveRejected"))
        expired = controller.split("proc saveAcknowledgementTick(", 1)[1].split("proc startSave(", 1)[0]
        self.assertLess(expired.index("u[].stateLane.receive(msg)"),
                        expired.index("u[].stateFailure()"))
        self.assertIn("u[].saveDeadline == 0 and u[].writer.writing", expired)
        failed = controller.split("proc stateFailure(u: var Ui) =", 1)[1].split("proc acknowledge(", 1)[0]
        self.assertLess(failed.index("u.stateTransportFailed = true"),
                        failed.index("u.writer.failTransport()"))
        state = controller.split("proc handleState(u: var Ui; msg: Message) =", 1)[1].split("proc stateTick(", 1)[0]
        self.assertLess(state.index("if u.stateTransportFailed: return"),
                        state.index("u.writer.complete("))
        self.assertLess(state.index("u.writer.complete("), state.index("cancel(u.saveDeadline)"))
        close = controller.split("proc finishClose(u: var Ui; failed: bool) =", 1)[1].split("proc beginClose(", 1)[0]
        self.assertIn("cancel(u.saveDeadline)", close)
        self.assertIn("u.metadataDeadline, u.stateDeadline, u.saveDeadline", controller)
        expired_content = controller.split("proc contentExpired(", 1)[1].split("proc indexDeadlineTick(", 1)[0]
        self.assertLess(expired_content.index("u.contentLane.receive(msg)"),
                        expired_content.index("if expired: u.contentFailed()"))
        for name, kind in (("index", "Index"), ("article", "Article"),
                           ("query", "Query"), ("find", "Find")):
            self.assertIn(f"help_timeout({kind}DeadlineMs, {name}DeadlineTick", controller)
            self.assertIn(f"cancel(u.{name}Deadline)", close)
            self.assertIn(f"cancel(u.{name}Deadline)", controller.split("proc contentFailed(u: var Ui) =", 1)[1])
            self.assertIn(f"u.{name}Deadline == 0", expired_content)
        submit_query = controller.split("proc submitQuery(", 1)[1].split("proc queryTick(", 1)[0]
        self.assertLess(submit_query.index("if u.queryPending"), submit_query.index("help_timeout("))
        self.assertLess(submit_query.index("help_timeout("), submit_query.index("u.contentLane.submit("))
        submit_find = controller.split("proc submitFind(", 1)[1].split("proc findTick(", 1)[0]
        self.assertLess(submit_find.index("help_timeout("), submit_find.index("u.contentLane.submit("))
        self.assertIn("if not u.queryPending or msg.generation != u.queryGeneration", controller)

    def test_find_focus_and_compact_actions_have_explicit_owners(self):
        controller = (NATIVE_HELP / "application.nim").read_text(encoding="utf-8")
        shell = (NATIVE_HELP / "gtk_shell.c").read_text(encoding="utf-8")
        self.assertIn('g_signal_connect(s->search, "stop-search", G_CALLBACK(query_stop)', shell)
        self.assertIn('g_weak_ref_init(&s->find_focus, NULL)', shell)
        self.assertIn('g_weak_ref_clear(&s->find_focus)', shell)
        self.assertIn('gtk_widget_grab_focus(previous)', shell)
        selection = shell.split('static int copy_reader_widget', 1)[1].split('double help_shell_scroll', 1)[0]
        self.assertIn('gtk_label_get_selection_bounds', selection)
        self.assertIn('gtk_text_buffer_get_selection_bounds', selection)
        self.assertIn('g_ptr_array_find(s->lines, focus, NULL)', selection)
        self.assertIn('first < 0 || last <= first || last > g_utf8_strlen(text, -1)', selection)
        self.assertIn('of "find-close": u.clearFind(true)', controller)
        self.assertIn('help_shell_show_find(u.shell, 0, cint(restoreFocus))', controller)
        for widget, action in (("home", "home"), ("back", "back"),
                               ("forward", "forward"), ("bookmark", "bookmark")):
            self.assertIn(f'adw_breakpoint_add_setter(compact, G_OBJECT(s->{widget}), "visible"', shell)
            self.assertIn(f'"app.{action}"', shell.split('const char *items[][2]', 1)[1])

    def test_navigation_search_and_atomic_state_modules_parse(self):
        writer = (NATIVE_HELP / "writer.nim").read_text(encoding="utf-8")
        state = (NATIVE_HELP / "private_state.c").read_text(encoding="utf-8")
        shared = (ROOT / "scripts/native/labwc-appearance/safe_fs.c").read_text(encoding="utf-8")
        self.assertIn("renameat2", shared)
        self.assertIn("fsync(parent)", shared)
        self.assertIn("ap_replace_observed", state)
        self.assertIn("AP_TEMP_STATE, check_state_guard", state)
        self.assertIn("ap_read_observed", state)
        self.assertNotIn("renameat(", state)
        self.assertIn("ap_tree_lock", state)
        self.assertIn("w.acknowledged", writer)
        self.assertIn("saveUnknown", writer)
        self.assertIn('".local/state/labwc-help"', state)
        preferences = (NATIVE_HELP / "preferences.nim").read_text(encoding="utf-8")
        self.assertIn('PreferenceSchema* = "org.labwc.Help.preferences"', preferences)
        self.assertIn("exactKeys(data, StateKeys)", preferences)
        self.assertFalse((TARGET / "usr/local/lib/desktop/python3/dist-packages/labwc_help").exists())
        self.assertFalse((ROOT / "tests/fixtures/help-v1").exists())

    def test_firstboot_has_no_help_python_verifier(self):
        firstboot = (ROOT / "scripts/firstboot/04-validation.sh.tmpl").read_text(encoding="utf-8")
        body = firstboot.split("desktop_help_release_matches() (", 1)[1].split("\n)\n", 1)[0]
        self.assertIn("labwc-help-gtk --verify-installed-library", body)
        self.assertNotIn("python3 -", body)
        self.assertNotIn("labwc_help", body)
        main = (NATIVE_HELP / "main.nim").read_text(encoding="utf-8")
        self.assertIn('args == @["--verify-installed-library"] and getuid() == 0 and geteuid() == 0', main)
        public = (TARGET / "usr/local/bin/desktop/labwc-help").read_text(encoding="utf-8")
        self.assertNotIn("--verify-installed-library", public)
        self.assertNotIn("DIR_PYTHON3_SITE_LABWC_HELP", (ROOT / "hosts/installer/runtime.env").read_text())
        self.assertNotIn("DIR_PYTHON3_SITE_LABWC_HELP", (ROOT / "catalog/runtime-paths.tsv").read_text())

    def test_deep_link_and_transient_launcher_contract(self):
        shell = (NATIVE_HELP / "gtk_shell.c").read_text(encoding="utf-8")
        main = (NATIVE_HELP / "main.nim").read_text(encoding="utf-8")
        public = (TARGET / "usr/local/bin/desktop/labwc-help").read_text(encoding="utf-8")
        profile = (TARGET / "usr/local/lib/desktop/python3/dist-packages/labwc_managed_app/profiles.py.tmpl").read_text(encoding="utf-8")
        self.assertIn("G_APPLICATION_HANDLES_COMMAND_LINE", shell)
        self.assertIn("requireManagedSession", main)
        self.assertIn("requireHelpConfinement(helpUiDomain)", main)
        self.assertNotIn('getEnv("LABWC_SESSION_OWNER")', main)
        self.assertIn("PR_SET_NO_NEW_PRIVS", main)
        self.assertIn("PR_SET_DUMPABLE", main)
        self.assertIn("alarm(10)", shell)
        constructor = shell.split("HelpApplication *help_application_new(", 1)[1].split("int help_application_register(", 1)[0]
        self.assertLess(constructor.index("alarm(10)"), constructor.index("adw_application_new("))
        registration = shell.split("int help_application_register(", 1)[1].split("int help_application_remote(", 1)[0]
        self.assertNotIn("alarm(10)", registration)
        self.assertIn("if (!admitted) {", registration)
        self.assertNotIn("|| !g_application_get_is_remote", registration)
        ready = shell.split("int help_application_ready(", 1)[1].split("int help_application_run(", 1)[0]
        self.assertLess(ready.index("g_application_get_is_remote"), ready.index("alarm(0)"))
        controller = (NATIVE_HELP / "application.nim").read_text(encoding="utf-8")
        ensure_shell = controller.split("proc ensureShell(u: var Ui) =", 1)[1].split("proc zoom(", 1)[0]
        self.assertLess(ensure_shell.index("if help_application_remote"), ensure_shell.index("help_shell_new"))
        activation = controller.split('  if event == "activate":', 1)[1].split("  if u.shell == nil:", 1)[0]
        self.assertLess(activation.index("u.ensureShell()"), activation.index("help_shell_present"))
        self.assertLess(activation.index("help_shell_present"), activation.index("help_application_ready"))
        environment = (TARGET / "usr/local/lib/desktop/python3/dist-packages/labwc_managed_app/environment.py").read_text(encoding="utf-8")
        self.assertNotIn("app_name == 'help'", environment)
        self.assertIn("parseRequest", main)
        self.assertIn('C.execve("__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-session-dispatch", argv, envp)', public)
        self.assertNotIn('/labwc-app"', public)
        self.assertIn('labwc-session-dispatch rPx -> labwc-help-submit', policy := (TARGET / "etc/apparmor.d/desktop/desktop-wrappers.tmpl").read_text())
        submit = policy.split("profile labwc-help-submit ", 1)[1].split("\n}", 1)[0]
        self.assertNotIn("labwc-payload-gate", submit)
        self.assertNotIn("wrapper-python", submit)
        account = (ROOT / "scripts/native/session/account.nim").read_text(encoding="utf-8")
        dispatch = (ROOT / "scripts/native/session/dispatch.nim").read_text(encoding="utf-8")
        self.assertIn("requireHelpConfinement(helpSubmitDomain)", dispatch)
        self.assertIn("requireHelpConfinement(helpReentryDomain)", dispatch)
        self.assertIn("admittedHelpDisplay(getEnv(\"WAYLAND_DISPLAY\"), active)", dispatch)
        self.assertIn("admittedHelpDisplay(requestedDisplay, recoverActivationDisplay(address))", dispatch)
        reentry = policy.split("profile labwc-session-dispatch ", 1)[1].split("\n}", 1)[0]
        self.assertIn("interface=org.freedesktop.systemd1.Manager member=GetUnit", reentry)
        self.assertIn("interface=org.freedesktop.DBus.Properties member=Get", reentry)
        for method in ("StartUnit", "StopUnit", "RestartUnit", "SetEnvironment", "StartTransientUnit"):
            self.assertNotIn(method, reentry)
        self.assertIn("deny __INSTALLER_PATH_DIR_USR__/bin/systemd-run rxm,", reentry)
        self.assertIn("__INSTALLER_PATH_DIR_PROC__/self/attr/apparmor/current", account)
        for domain in ("labwc-help-submit", "labwc-session-dispatch", "labwc-help-ui"):
            block = policy.split("profile " + domain + " ", 1)[1].split("\n}", 1)[0]
            self.assertIn("owner @{PROC}/@{pid}/attr/apparmor/current r,", block)
        self.assertIn('__INSTALLER_PATH_DIR_USR__/bin/luajit -E', public)
        self.assertNotRegex(profile, r'"help"\s*:\s*\{')
        self.assertNotIn("labwc-help-gtk", profile)
        native_profiles = (ROOT / "scripts/native/application/profiles.lua").read_text(encoding="utf-8")
        self.assertIn('id = "help"', native_profiles)
        self.assertIn('executable = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-help-gtk"', native_profiles)
        self.assertIn('if (app == "help") != helpSubmission: reject()', dispatch)
        self.assertIn("helpSubmission = true", dispatch)
        self.assertNotIn("labwc-help-gtk", policy.split("profile labwc-app ", 1)[1].split("\n}", 1)[0])
        self.assertIn('manifest.json', reentry)

    def test_waybar_files_help_entry_uses_themed_icon_and_action(self):
        xml = ElementTree.parse(TARGET / "etc/skel-desktop/.config/waybar/gtk/system-menu.xml.tmpl")
        help_item = next(item for item in xml.iter("object") if item.get("id") == "help_help")
        labels = [node.text for node in help_item.iter("property") if node.get("name") == "label"]
        icons = [node.text for node in help_item.iter("property") if node.get("name") == "icon-name"]
        self.assertIn("Help", labels)
        self.assertEqual(icons, ["__THEME_FUZZEL_MENU_ACTION_HELP_ICON_NAME__"])
        module = (TARGET / "etc/skel-desktop/.config/waybar/modules/system.tmpl").read_text(encoding="utf-8")
        self.assertIn('"help_help": "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-waybar-run -- __INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-system-menu-action help_help"', module)
        dispatcher = (TARGET / "usr/local/libexec/desktop/labwc-system-menu-action").read_text(encoding="utf-8")
        self.assertIn("'help_help': (HELP, '--topic', 'desktop.labwc')", dispatcher)
        waybar_run = (TARGET / "usr/local/libexec/desktop/labwc-waybar-run").read_text(encoding="utf-8")
        self.assertIn('if executable == "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-system-menu-action"', waybar_run)
        self.assertIn('"--collect"', waybar_run)
        self.assertIn('"--slice=app.slice"', waybar_run)
        self.assertIn('"--property=KillMode=control-group"', waybar_run)
        for menu in (TARGET / "etc/skel-desktop/.config/waybar/gtk").glob("*.xml.tmpl"):
            self.assertNotIn("symbolic", menu.read_text(encoding="utf-8"), menu)
            for node in ElementTree.parse(menu).iter("property"):
                if node.get("name") == "icon-name" and node.text:
                    self.assertTrue(node.text.startswith("__THEME_"), (menu, node.text))
        help_window = (NATIVE_HELP / "application.nim").read_text(encoding="utf-8")
        help_render = (NATIVE_HELP / "gtk_shell.c").read_text(encoding="utf-8")
        appearance_menu = (ROOT / "scripts/native/labwc-appearance/menu_model.nim").read_text(encoding="utf-8")
        self.assertNotIn("symbolic", help_window + appearance_menu)
        self.assertIn("resolve_icon_name", help_render)
        self.assertIn('"-symbolic"', help_render)
        for source_path in (
            TARGET / "usr/local/bin/desktop/labwc-capture.tmpl",
            TARGET / "usr/local/bin/desktop/labwc-external-drives.tmpl",
            TARGET / "usr/local/bin/desktop/labwc-bluetooth.tmpl",
        ):
            source = source_path.read_text(encoding="utf-8")
            self.assertNotRegex(source, r'notify\([^\n]*,\s*["\'][a-z][a-z0-9.-]*["\']')

    def test_only_system_settings_popup_has_managed_help_entry(self):
        gtk_root = TARGET / "etc/skel-desktop/.config/waybar/gtk"
        modules_root = TARGET / "etc/skel-desktop/.config/waybar/modules"
        expected_action = "help_help"
        removed_actions = {
            "help_audio", "help_bluetooth", "help_calendar", "help_launcher",
            "help_notifications", "help_power", "help_screenshot", "help_tomat",
            "help_wayscriber",
        }
        menu_count = 0
        module_count = 0
        for menu in sorted(gtk_root.glob("*.xml.tmpl")):
            module_name = menu.name.removesuffix(".tmpl")
            tree = ElementTree.parse(menu)
            help_items = [item for item in tree.iter("object")
                          if item.get("class") == "GtkMenuItem"
                          and any(node.text == "Help" for node in item.iter("property")
                                  if node.get("name") == "label")]
            if module_name == "system-menu.xml":
                self.assertEqual([item.get("id") for item in help_items], [expected_action], menu)
                system_ids = {item.get("id") for item in tree.iter("object")
                              if item.get("class") == "GtkMenuItem"}
                self.assertNotIn("help_diagnostics", system_ids)
                self.assertNotIn("help_computer_management", system_ids)
                self.assertIn("system_diagnostics", system_ids)
                self.assertIn("system_computer_management", system_ids)
                icons = [node.text for node in help_items[0].iter("property")
                         if node.get("name") == "icon-name"]
                self.assertEqual(icons, ["__THEME_FUZZEL_MENU_ACTION_HELP_ICON_NAME__"], menu)
            else:
                self.assertEqual(help_items, [], menu)
            self.assertNotIn("symbolic", menu.read_text(encoding="utf-8"), menu)
            owners = [module for module in modules_root.glob("*.tmpl")
                      if f"gtk/{module_name}" in module.read_text(encoding="utf-8")]
            self.assertTrue(owners, menu)
            for module in owners:
                module_text = module.read_text(encoding="utf-8")
                if module_name == "system-menu.xml":
                    self.assertIn(
                        f'"{expected_action}": "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-waybar-run -- '
                        f'__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-system-menu-action {expected_action}"',
                        module_text,
                    )
                    module_count += 1
                else:
                    for action in removed_actions:
                        self.assertNotIn(f'"{action}":', module_text)
            menu_count += 1
        self.assertEqual(menu_count, 11)
        self.assertEqual(module_count, 1)

    def test_fuzzel_places_help_below_desktop_settings(self):
        menu = (ROOT / "scripts/native/main_menu_contract.nim").read_text(encoding="utf-8")
        top_line = next(line for line in menu.splitlines()
                        if '"Files", "Computer Management", "Desktop Settings", "Help"' in line)
        self.assertLess(top_line.index('"Desktop Settings"'), top_line.index('"Help"'))
        self.assertIn('of "Help": @["__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-help", "--topic", "desktop.fuzzel"]', menu)
        self.assertIn('of "Help": "__THEME_FUZZEL_MENU_ACTION_HELP_ICON_NAME__"', menu)
        labwc = (TARGET / "etc/skel-desktop/.config/labwc/menu.xml.tmpl").read_text(encoding="utf-8")
        self.assertIn('label="Help" icon="__THEME_LABWC_MENU_HELP_ICON_NAME__"', labwc)
        themes = (ROOT / "hosts/themes/base.env").read_text(encoding="utf-8")
        schema = (ROOT / "hosts/themes/theme-schema.tsv").read_text(encoding="utf-8")
        self.assertIn('FUZZEL_MENU_ACTION_HELP_ICON_NAME="help-browser"', themes)
        self.assertIn('LABWC_MENU_HELP_ICON_NAME="help-browser"', themes)
        self.assertIn("base\tFUZZEL_MENU_ACTION_HELP_ICON_NAME\ticon", schema)
        self.assertIn("base\tLABWC_MENU_HELP_ICON_NAME\ticon", schema)

    def test_app_armor_and_installer_assets_cover_help(self):
        policy = (TARGET / "etc/apparmor.d/desktop/desktop-wrappers.tmpl").read_text(encoding="utf-8")
        staging = (ROOT / "scripts/desktop/components/target-assets.sh").read_text(encoding="utf-8")
        self.assertIn("profile labwc-help-ui", policy)
        self.assertIn("deny network inet", policy)
        self.assertIn("desktop_stage_help", staging)
        def selected_packages(path):
            prefix = "d-i pkgsel/include string "
            return {name for line in path.read_text(encoding="utf-8").splitlines()
                    if line.startswith(prefix) for name in line[len(prefix):].split()}

        for suite in ("trixie", "forky"):
            shared = selected_packages(ROOT.parent / suite / "fragments/apt.cfg")
            self.assertTrue({"nim", "gcc", "libc6-dev", "binutils", "pkg-config"} <= shared)
            for tier in ("base", "medium", "full"):
                dependencies = selected_packages(ROOT.parent / suite / "classes/class-select/role/desktop" / (tier + ".cfg"))
                self.assertTrue({"luajit", "libgtk-4-1", "libgtk-4-dev", "libadwaita-1-0",
                                 "libadwaita-1-dev", "libpango1.0-dev",
                                 "libglib2.0-dev", "libglib2.0-dev-bin"} <= dependencies,
                                (suite, tier))
        help_profile = policy.split('profile labwc-help-ui', 1)[1].split('profile labwc-zoom-command', 1)[0]
        for forbidden in ('dpkg-query', 'findmnt', 'systemctl', 'subprocess', 'installed.json'):
            self.assertNotIn(forbidden, help_profile)
        staging = (ROOT / "scripts/desktop/components/target-assets.sh").read_text(encoding="utf-8")
        self.assertNotIn('installed.json.tmpl', staging)
        help_stage = staging.split("desktop_stage_help() (", 1)[1].split("\n)\n", 1)[0]
        self.assertNotIn('labwc_help', help_stage)
        self.assertNotIn('DIR_PYTHON3_SITE_PACKAGES', help_stage)
        self.assertIn('installer_compile_native_helper help-gtk', staging)
        self.assertNotIn('for module in __init__ catalog navigation', staging)
        self.assertNotIn('hooks/target/usr/local/libexec/desktop/labwc-help-gtk', staging)
        self.assertNotIn('wrapper-python', help_profile)
        self.assertIn('manifest.json', help_profile)
        self.assertIn('owner @{HOME}/.local/state/labwc-help/{state.json,state.lock,.state-*} rwk,', help_profile)
        self.assertIn('deny /{,usr/}bin/{bash,dash,sh,env} x,', help_profile)

    def test_contextual_utilities_open_validated_topics(self):
        computer = (TARGET / "usr/local/bin/desktop/labwc-computer-management").read_text(encoding="utf-8")
        appearance = (ROOT / "scripts/native/labwc-appearance/menu_driver.nim").read_text(encoding="utf-8")
        display = (TARGET / "usr/local/bin/desktop/labwc-display-configuration").read_text(encoding="utf-8")
        maintenance = (TARGET / "usr/local/bin/desktop/labwc-maintenance-menu.tmpl").read_text(encoding="utf-8")
        network = (TARGET / "usr/local/bin/desktop/labwc-network-control-menu").read_text(encoding="utf-8")
        sharing = (TARGET / "usr/local/bin/desktop/labwc-network-sharing").read_text(encoding="utf-8")
        self.assertIn('roots.localBin & "/labwc-help"', appearance)
        self.assertIn('"desktop.appearance"', appearance)
        self.assertIn('appearance Help launch failed', appearance)
        self.assertIn('timeout = 120000', appearance)
        self.assertIn("__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-help", display)
        self.assertIn("hardware.monitors", display)
        for source in (computer, maintenance, network, sharing):
            self.assertNotIn("__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-help", source)
        self.assertNotIn("'Display Help'", computer)
        fuzzel = (TARGET / "usr/local/bin/desktop/labwc-fuzzel.tmpl").read_text(encoding="utf-8")
        self.assertIn('"Help": "__THEME_FUZZEL_MENU_ACTION_HELP_ICON_NAME__"', fuzzel)
        self.assertNotIn("LABWC_FUZZEL_SUPPRESS_HELP", fuzzel)
        apparmor = (TARGET / "etc/apparmor.d/desktop/desktop-wrappers.tmpl").read_text(encoding="utf-8")
        self.assertIn("__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-help rPx -> labwc-help", apparmor)
        self.assertIn("__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-help rPx -> labwc-help", (TARGET / "etc/apparmor.d/desktop/labwc-appearance").read_text(encoding="utf-8"))
        self.assertNotIn("__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-help rPx -> labwc-help", (TARGET / "etc/apparmor.d/common/network-sharing").read_text(encoding="utf-8"))

    def test_waybar_popup_help_actions_deep_link_to_their_topics(self):
        dispatcher = (TARGET / "usr/local/libexec/desktop/labwc-system-menu-action").read_text(encoding="utf-8")
        expected = {"help_help": "desktop.labwc"}
        for action, topic in expected.items():
            self.assertIn(f"'{action}': (HELP, '--topic', '{topic}')", dispatcher)
        for action in (
                "help_audio", "help_bluetooth", "help_calendar", "help_launcher",
                "help_notifications", "help_power", "help_screenshot", "help_tomat",
                "help_wayscriber"):
            self.assertNotIn(f"'{action}':", dispatcher)
        staging = (ROOT / "scripts/desktop/components/target-assets.sh").read_text(encoding="utf-8")
        self.assertIn("catalog/compiled/help-articles.tsv", staging)
        self.assertNotIn("start.help start.first-login", staging)
        from class_compiler import compile_help_articles
        assets = {path.relative_to(ROOT).as_posix(): path.read_bytes()
                  for path in HELP_ROOT.rglob("*") if path.is_file()}
        inventory = compile_help_articles(assets).decode("ascii").splitlines()
        catalog = json.loads(CATALOG_TEMPLATE.read_text(encoding="utf-8"))
        self.assertEqual(inventory, ["format\t1", *sorted(item["id"] for item in catalog["articles"])])
        self.assertEqual(len(inventory), 53)
        for topic in ("desktop.tomat", "desktop.wayscriber", "desktop.capture",
                      "network.managed", "applications.managed", "applications.webapps",
                      "applications.whisper"):
            self.assertIn(topic, inventory)

    def test_help_is_explicit_in_the_three_requested_entry_points(self):
        fuzzel = (TARGET / "usr/local/bin/desktop/labwc-fuzzel.tmpl").read_text(encoding="utf-8")
        self.assertNotIn("HELP_LAUNCHER", fuzzel)
        self.assertNotIn("def help_topic", fuzzel)
        self.assertNotIn("help_offered", fuzzel)
        self.assertNotIn("LABWC_FUZZEL_SUPPRESS_HELP", fuzzel)
        self.assertIn('C.unsetenv("LABWC_MENU_ACTION_WAIT")', (TARGET / "usr/local/bin/desktop/labwc-help").read_text(encoding="utf-8"))
        main_menu = (ROOT / "scripts/native/main_menu_contract.nim").read_text(encoding="utf-8")
        self.assertIn('of "Help": @["__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-help", "--topic", "desktop.fuzzel"]', main_menu)
        self.assertNotIn("LABWC_FUZZEL_SUPPRESS_HELP", main_menu)
        desktop_menu = (TARGET / "etc/skel-desktop/.config/labwc/menu.xml.tmpl").read_text(encoding="utf-8")
        self.assertIn('label="Help" icon="__THEME_LABWC_MENU_HELP_ICON_NAME__"', desktop_menu)
        self.assertIn('command="__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-help"', desktop_menu)
        self.assertNotIn("labwc-app auto help", desktop_menu)
        compositor = (TARGET / "etc/apparmor.d/desktop/labwc-session").read_text(encoding="utf-8")
        self.assertIn("labwc-help rPx -> labwc-help", compositor)
        self.assertIn("labwc-help,labwc-help-submit", compositor)
        waybar_menu = (TARGET / "etc/skel-desktop/.config/waybar/gtk/system-menu.xml.tmpl").read_text(encoding="utf-8")
        self.assertIn('id="help_help"', waybar_menu)
        self.assertIn('<property name="label">Help</property>', waybar_menu)
        desktop_entry = (TARGET / "usr/local/share/desktop/applications/labwc-help.desktop.tmpl").read_text(encoding="utf-8")
        self.assertIn("NoDisplay=true", desktop_entry)
        policy = (TARGET / "etc/apparmor.d/desktop/desktop-wrappers.tmpl").read_text(encoding="utf-8")
        self.assertIn("__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-help rPx -> labwc-help", policy)


if __name__ == "__main__":
    unittest.main()
