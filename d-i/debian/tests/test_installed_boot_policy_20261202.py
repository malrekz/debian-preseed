"""Source-only regressions for the installed-system boot audit."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
AA = ROOT / "hooks/target/etc/apparmor.d"


def profile(source, label):
    return source.split("profile " + label + " ", 1)[1].split("\nprofile ", 1)[0]


class InstalledBootPolicyTests(unittest.TestCase):
    def test_greeter_decoder_has_reciprocal_anonymous_ipc(self):
        source = (AA / "desktop/desktop-wrappers.tmpl").read_text()
        for label, peer in (("gtkgreet", "gtkgreet-glycin-bwrap"),
                            ("gtkgreet-glycin-bwrap", "gtkgreet")):
            body = profile(source, label)
            self.assertIn(
                "unix (send, receive) type=stream addr=none "
                f"peer=(label={peer}, addr=none),", body)
            self.assertIn("deny network inet,", body)
            self.assertIn("deny network inet6,", body)

    def test_desktop_decoder_ipc_is_reciprocal_for_every_caller(self):
        desktop = AA / "desktop"
        decoder = profile((desktop / "labwc-session").read_text(), "session-glycin-bwrap")
        for name, file in (
            ("waybar", "labwc-session"),
            ("labwc-waybar-menu", "labwc-session"),
            ("session-controls", "labwc-session"),
            ("waypaper-swaybg", "desktop-wrappers.tmpl"),
            ("labwc-calendar-native-ui", "calendars"),
            ("labwc-webapp-manager", "web-apps.tmpl"),
        ):
            parent = profile((desktop / file).read_text(), name)
            self.assertIn("rPx -> session-glycin-bwrap,", parent)
            for body, peer in ((parent, "session-glycin-bwrap"), (decoder, name)):
                self.assertIn(
                    "unix (send, receive) type=stream addr=none "
                    f"peer=(label={peer}, addr=none),", body)
                self.assertIn(f"set=(chld) peer={peer},", body)
        self.assertNotIn("\n  unix,", decoder)

    def test_waybar_readiness_covers_all_packaged_gtk_menus(self):
        config = ROOT / "hooks/target/etc/skel-desktop/.config"
        unit = (config / "systemd/user/waybar.service").read_text()
        for menu in (config / "waybar/gtk").glob("*-menu.xml.tmpl"):
            self.assertIn(f"ConditionPathExists=%h/.config/waybar/gtk/{menu.name.removesuffix('.tmpl')}", unit)
        self.assertIn("/bin/waybar -c %h/.config/waybar/config", unit)

    def test_firstboot_can_query_the_exact_manager_sockets(self):
        source = (ROOT / "scripts/firstboot/assets/etc/apparmor.d/firstboot.tmpl").read_text()
        body = profile(source, "firstboot")
        for rule in (
            "__INSTALLER_PATH_DIR_RUN_SYSTEMD__/private rw,",
            "__INSTALLER_PATH_DIR_RUN_DBUS__/system_bus_socket rw,",
            "__INSTALLER_PATH_DIR_RUN_SYSTEMD__/resolve/io.systemd.Resolve rw,",
        ):
            self.assertIn(rule, body)
        self.assertNotIn("__INSTALLER_PATH_DIR_RUN__/** rw", body)

    def test_desktop_sd_bus_clients_can_bind_their_own_abstract_endpoint(self):
        for label, file, suffixes in (
            ("labwc-session-check", "labwc-session", ("systemctl/", "busctl/busctl")),
            ("labwc-wlsunset", "labwc-session", ("systemctl/", "systemd-run/")),
            ("labwc-main-menu", "desktop-wrappers.tmpl", ("systemctl/",)),
            ("labwc-health-notify", "desktop-wrappers.tmpl",
             ("systemctl/", "systemctl/system", "busctl/busctl")),
        ):
            with self.subTest(profile=label):
                body = profile((AA / "desktop" / file).read_text(), label)
                for suffix in suffixes:
                    self.assertIn(f'unix (bind) type=stream addr="@*/bus/{suffix}",', body)
                self.assertNotIn('unix (bind) type=stream,', body)
        check = profile((AA / "desktop/labwc-session").read_text(), "labwc-session-check")
        self.assertIn("owner __INSTALLER_PATH_DIR_RUN_USER__/[0-9]*/systemd/notify w,", check)

    def test_caddy_reads_public_certificates_and_parent_cgroup_limit_only(self):
        body = profile((AA / "desktop/caddy-home-arpa").read_text(), "caddy-home-arpa")
        for root in ("USR_SHARE", "USR_LOCAL_SHARE"):
            self.assertIn(f"__INSTALLER_PATH_DIR_{root}__/ca-certificates/**.crt r,", body)
        self.assertIn("@{sys}/fs/cgroup/system.slice/memory.max r,", body)
        self.assertNotIn("@{sys}/fs/cgroup/** rw", body)
        self.assertNotIn("/ca-certificates/** rw", body)

    def test_fuzzel_page_bindings_use_canonical_xkb_names(self):
        base = ROOT / "hooks/target/etc/skel-desktop/.config/fuzzel/base.ini.tmpl"
        text = base.read_text()
        self.assertIn("prev-page=Prior KP_Prior\n", text)
        self.assertIn("next-page=Next KP_Next\n", text)
        self.assertNotIn("PageUp", text)

    def test_secondboot_excludes_compatibility_loaders_without_weakening_native_seccomp(self):
        unit = (ROOT / "scripts/firstboot/assets/etc/systemd/system/secondboot.service").read_text()
        self.assertIn("SystemCallArchitectures=native\n", unit)
        self.assertNotIn("SystemCallArchitectures=native x86", unit)
        paths = {path for line in unit.splitlines() if line.startswith("InaccessiblePaths=")
                 for path in line.partition("=")[2].split()}
        self.assertEqual(paths, {
            "-__INSTALLER_PATH_DIR_USR__/lib32",
            "-__INSTALLER_PATH_DIR_USR__/libx32",
            "-__INSTALLER_PATH_DIR_USR_LIB__/i386-linux-gnu",
            "-__INSTALLER_PATH_DIR_USR_LIB__/x86_64-linux-gnux32",
        })
        self.assertIn("ProtectKernelTunables=true\n", unit)
        self.assertIn("ProtectControlGroups=true\n", unit)
        self.assertIn("LockPersonality=true\n", unit)
        self.assertIn("RuntimeMaxSec=5min\n", unit)

    def test_tailscale_daemon_can_notify_its_manager(self):
        source = (AA / "common/usr.sbin.tailscaled").read_text()
        body = profile(source, "usr.sbin.tailscaled")
        self.assertIn("__INSTALLER_PATH_DIR_RUN__/systemd/notify w,", body)
        self.assertIn("network unix dgram,", body)
        self.assertIn("deny capability sys_admin,", body)

    def test_greeter_watcher_dereferences_owner_state_and_rechecks_startup(self):
        source = (ROOT / "hooks/target/usr/local/libexec/desktop/labwc-greeter-output").read_text()
        body = source.split("sub watch_output_monitor {", 1)[1].split("sub terminate_monitor_process {", 1)[0]
        self.assertIn("if $$stopping ||", body)
        self.assertIn("while (!$$stopping &&", body)
        self.assertIn("if (!$$ready_reported)", body)
        self.assertIn("$$ready_reported = 1;", body)
        self.assertIn("my $startup_rechecks = 3;", body)
        self.assertIn("--$startup_rechecks if $startup_rechecks > 0;", body)
        retry = source.split("sub watch_outputs {", 1)[1].split("sub start_output_monitor {", 1)[0]
        self.assertLess(retry.index("termination outcome unknown|child identity is unavailable"),
                        retry.index("return if $ok || $stopping"))
        self.assertIn("terminate_monitor_process($monitor_pid, $stopping)", body)

    def test_tailscale_tun_queue_access_matches_configured_interface(self):
        source = (AA / "common/usr.sbin.tailscaled").read_text()
        body = profile(source, "usr.sbin.tailscaled")
        self.assertIn("@{sys}/devices/virtual/net/__INSTALLER_TAILSCALE_INTERFACE__/queues/ r,", body)
        self.assertNotIn("capability sys_module,", body)
        self.assertNotIn("/bin/kmod rix,", body)
        self.assertNotIn("/bin/dpkg rix,", body)
        stage = (ROOT / "scripts/late/security.sh").read_text()
        self.assertIn("0644 apparmor_tailscale_placeholder_map", stage)
        self.assertIn("tailscale_aa_iface=$(nftables_tailscale_interface)", stage)

    def test_status_reader_only_reads_disconnected_directory(self):
        source = (AA / "common/usr.sbin.aa-status").read_text()
        self.assertIn("/profiles/ r,", source)
        self.assertNotIn("/profiles/**", source)


if __name__ == "__main__":
    unittest.main()
