#!/usr/bin/env python3
"""Read-only, bounded repository source inspection. Never run production code."""

import argparse
import importlib.util
from pathlib import Path
import re
import sys
BASE = "d-i/debian/"
NATIVE = BASE + "scripts/native/"
TARGET = BASE + "hooks/target/"
CONFIG = TARGET + "etc/labwc/"
INSTRUCTION = {"AGENTS.md", "AGENTS.override.md"}
OWNERS = {
    "network": (
        ("config", r"^" + CONFIG + r"managed-network/"),
        ("native", r"^" + NATIVE + r"networking/"),
        ("publication", r"^" + BASE + r"scripts/(?:common/modules/target-publication\.sh|desktop/components/target-assets\.sh|late/security\.sh)$"),
        ("workloads", r"^" + NATIVE + r"(?:app-veth-podman.*\.nim|entrypoints/(?:payload_gate|sandbox_supervisor|managed_lease|torrent_launcher)\.nim|application/supervisor\.nim)$"),
        ("consumers", r"^" + NATIVE + r"(?:entrypoints|session|application|adapters)/.*(?:network|veth|lease|proxy|sandbox|torrent|podman|tor)"),
        ("deployment", r"^" + BASE + r"scripts/(?:late|firstboot|desktop)/.*(?:network|firewall|proxy|stubby|dnsmasq|hev|veth|resolver)"),
        ("target", r"^" + TARGET + r".*(?:network|firewall|proxy|stubby|dnsmasq|resolved|hev|veth)"),
    ),
    "apps": (
        ("config", r"^" + CONFIG + r"managed-apps/"),
        ("publication", r"^" + BASE + r"scripts/(?:common/modules/target-publication\.sh|desktop/components/target-assets\.sh)$"),
        ("overrides", r"^" + TARGET + r".*(?:desktop-overrides|desktop-wrappers|managed-app-payload|labwc_managed_app)"),
        ("native", r"^" + NATIVE + r"(?:(?:application|session|entrypoints|adapters)/|application-log-supervisor\.nim$)"),
        ("deployment", r"^" + BASE + r"scripts/(?:late|firstboot|desktop)/.*(?:application|managed[-_]app|launcher|sandbox|browser|codex|podman|torrent|vendor|bitwarden)"),
        ("target", r"^" + TARGET + r".*(?:managed[-_]app|application|launcher|sandbox|browser|codex|podman|torrent|bitwarden)"),
    ),
    "native": (
        ("native", r"^" + NATIVE),
        ("build-source", r"^(?:tools/native_.*\.py|" + NATIVE + r".*(?:build-inputs\.tsv|native[_-]build|native[_-]compile)|" + BASE + r"scripts/common/modules/target-publication\.sh$)"),
    ),
    "desktop": (
        ("owners", r"^" + BASE + r"scripts/(?:desktop/|native/(?:(?:calendar|labwc-appearance|labwc-help|session|web-apps)/|(?:labwc-(?:output|panel|session|fuzzel|main|waybar|tomat)-|output-|fuzzel-)))"),
        ("theme", r"^" + BASE + r"hosts/themes/"),
        ("target", r"^" + TARGET + r".*(?:labwc|waybar|crystal-dock|calendar|skel-desktop|gtk4|appearance|web-apps)"),
    ),
    "installer": (
        ("config", r"^" + BASE + r"(?:repo\.env$|hosts/installer/|hooks/installer/)"),
        ("phases", r"^" + BASE + r"scripts/(?:preseed|common|early|late|firstboot)/"),
        ("suite-input", r"^d-i/(?:forky|trixie)/(?:common\.cfg$|classes/|fragments/|hooks/)"),
        ("publication", r"^(?:tools/(?:build|source_layout|validate_placeholder_registry)\.py$|d-i/debian/hooks/target/)"),
    ),
    "storage": (
        ("partman", r"^" + BASE + r"scripts/partman/"),
        ("recovery", r"^" + BASE + r"scripts/(?:preseed|common)/.*(?:personal-recovery|offline|snapshot|storage)"),
        ("native", r"^" + NATIVE + r".*(?:zram|storage|btrfs|snapshot)"),
        ("config-target", r"^" + BASE + r"(?:hosts/|hooks/target/|scripts/late/).*(?:zram|storage|btrfs|snapshot|swap|mount|grub)"),
    ),
    "apt": (
        ("policy", r"^" + BASE + r"(?:apt/|suites/)"),
        ("class", r"^d-i/(?:forky|trixie)/(?:classes/|fragments/|common\.cfg$)"),
        ("publication", r"^" + BASE + r"(?:hooks/installer/apt-setup/|scripts/(?:preseed|late|common)/.*(?:apt|pkgsel|grub|answers))"),
    ),
    "security": (
        ("policy", r"^" + TARGET + r"etc/(?:apparmor\.d/|audit/|systemd/)"),
        ("native", r"^" + NATIVE + r"(?:security|ipc)/"),
        ("deployment", r"^" + BASE + r"scripts/(?:firstboot|late|common)/.*(?:apparmor|credential|security|auth|sandbox)"),
    ),
}


# Exact source anchors for leaf domains. A trailing slash selects a known subtree.
SKEL = TARGET + "etc/skel-desktop/.config/"
DESKTOP = BASE + "scripts/desktop/"
TESTS = BASE + "tests/"
LEAF_PATHS = {
    "labwc": {
        "owner": [
            NATIVE + "labwc-output-engine.nim",
            NATIVE + "labwc-output-monitor.nim",
            NATIVE + "labwc-session-supervisor.nim",
            NATIVE + "output-state.nim",
            NATIVE + "output-topology.nim",
            NATIVE + "output-transaction.nim",
            NATIVE + "output-wayland.nim",
            NATIVE + "output-workspace.nim",
        ],
        "target": [
            SKEL + "labwc/",
            SKEL + "systemd/user/labwc-output-watch.service",
            SKEL + "systemd/user/labwc-output-watch.service.d/60-resource-class.conf",
            SKEL + "systemd/user/labwc-compositor.service",
            SKEL + "systemd/user/labwc-compositor.service.d/60-resource-class.conf",
            SKEL + "systemd/user/labwc-compositor.service.d/60-resources.conf.tmpl",
            SKEL + "systemd/user/labwc-session.target",
            TARGET + "usr/local/libexec/desktop/labwc-output-watch",
            TARGET + "etc/apparmor.d/desktop/labwc-session",
        ],
        "publication": [
            BASE + "scripts/common/modules/target-publication.sh",
            DESKTOP + "components/target-assets.sh",
            DESKTOP + "components/core-renderers.sh.tmpl",
            DESKTOP + "components/user-session.sh",
            DESKTOP + "components/desktop-config.sh",
            BASE + "hosts/profiles/",
        ],
        "fixtures": [
            TESTS + "output_native_fixture.py",
            TESTS + "test_atomic_output_r3_20260921.py",
            TESTS + "test_native_multimonitor_20260924.py",
            TESTS + "test_native_output_transport_20261205.py",
            TESTS + "test_native_session_followup_20260919.py",
            TESTS + "test_packaged_native_session_20260920.py",
            TESTS + "test_session_reliability_20260921.py",
        ],
    },
    "waybar": {
        "owner": [
            NATIVE + "labwc-waybar-battery.nim",
            NATIVE + "labwc-waybar-events.nim",
            NATIVE + "labwc-waybar-exec.nim",
            NATIVE + "labwc-waybar-menu.nim",
            NATIVE + "labwc-waybar-run.nim",
            NATIVE + "labwc-waybar-state-read.nim",
            NATIVE + "waybar-status-contract.json",
            DESKTOP + "waybar-menus.py",
            DESKTOP + "waybar-geometry.tsv",
            DESKTOP + "waybar_geometry.py",
            NATIVE + "build-waybar-run.py",
        ],
        "target": [
            SKEL + "waybar/",
            SKEL + "systemd/user/waybar.service",
            SKEL + "systemd/user/waybar.service.d/20-tray-compat.conf",
            SKEL + "systemd/user/waybar.service.d/60-resource-class.conf",
            TARGET + "usr/local/libexec/desktop/labwc-waybar-launcher-state",
            TARGET + "etc/apparmor.d/desktop/waybar-menus",
            TARGET + "etc/apparmor.d/desktop/desktop-utilities",
            TARGET + "etc/apparmor.d/desktop/labwc-session",
            TARGET + "usr/local/libexec/desktop/labwc-waybar-run",
            TARGET + "usr/local/libexec/desktop/labwc-waybar-battery",
            TARGET + "usr/local/libexec/desktop/labwc-waybar-events.tmpl",
        ],
        "publication": [
            BASE + "scripts/common/modules/target-publication.sh",
            DESKTOP + "components/target-assets.sh",
            DESKTOP + "components/core-renderers.sh.tmpl",
            DESKTOP + "components/user-session.sh",
            BASE + "hosts/themes/",
            BASE + "hosts/profiles/",
        ],
        "fixtures": [
            TESTS + "fixtures/contracts/waybar-geometry-failures.json",
            TESTS + "fixtures/waybar-icon-colors-gtk.py",
            TESTS + "fixtures/waybar-native-icons-gtk.py",
            TESTS + "fixtures/waybar-popup-legacy-oracle.py",
            TESTS + "fixtures/waybar-session-buttons-gtk.py",
            TESTS + "fixtures/waybar-status-legacy-oracle.py",
            TESTS + "test_drawer_native_icons_20260920.py",
            TESTS + "test_native_menu_acceptance.py",
            TESTS + "test_native_menu_contract_20260920.py",
            TESTS + "test_native_menu_frontends_20261205.py",
            TESTS + "test_native_menu_hover_20260920.py",
            TESTS + "test_native_tuning_menu_20260919.py",
            TESTS + "test_session_battery_audit_20260925.py",
            TESTS + "test_waybar_button_runtime_20261027.py",
            TESTS + "test_waybar_events_20261025.py",
            TESTS + "test_waybar_native_artifact_20261204.py",
            TESTS + "waybar_fixture.py",
        ],
    },
    "crystal-dock": {
        "owner": [
            NATIVE + "labwc-panel-run.nim",
            NATIVE + "labwc-output-engine.nim",
            NATIVE + "output-topology.nim",
            TARGET + "usr/local/libexec/desktop/labwc-wrap-desktop-files",
        ],
        "target": [
            SKEL + "crystal-dock/",
            SKEL + "systemd/user/crystal-dock.service",
            SKEL + "systemd/user/crystal-dock.service.d/60-resource-class.conf",
            TARGET + "etc/apparmor.d/desktop/labwc-session",
            TARGET + "usr/local/libexec/desktop/labwc-panel-run",
            TARGET + "etc/systemd/desktop/system/labwc-system-desktop-overrides.path",
        ],
        "publication": [
            BASE + "scripts/common/modules/target-publication.sh",
            DESKTOP + "components/target-assets.sh",
            DESKTOP + "components/core-renderers.sh.tmpl",
            DESKTOP + "components/desktop-config.sh",
            BASE + "hosts/profiles/",
            BASE + "hosts/themes/",
        ],
        "fixtures": [
            TESTS + "output_native_fixture.py",
            TESTS + "test_appearance_assets_20261026.py",
            TESTS + "test_native_multimonitor_20260924.py",
            TESTS + "test_native_output_transport_20261205.py",
            TESTS + "test_session_reliability_20260921.py",
        ],
    },
    "fuzzel": {
        "owner": [
            NATIVE + "fuzzel-frontend.nim",
            NATIVE + "labwc-fuzzel-supervisor.nim",
            NATIVE + "labwc-main-catalog.nim",
            NATIVE + "labwc-main-ui.nim",
        ],
        "target": [
            SKEL + "fuzzel/",
            TARGET + "usr/local/bin/desktop/labwc-fuzzel.tmpl",
            TARGET + "etc/apparmor.d/desktop/desktop-utilities",
            TARGET + "etc/apparmor.d/desktop/labwc-session",
        ],
        "publication": [
            BASE + "scripts/common/modules/target-publication.sh",
            DESKTOP + "components/target-assets.sh",
            DESKTOP + "components/core-renderers.sh.tmpl",
            BASE + "hosts/profiles/",
            BASE + "hosts/themes/",
        ],
        "fixtures": [
            TESTS + "fuzzel_fixture.py",
            TESTS + "test_fuzzel_native_20261205.py",
            TESTS + "test_fuzzel_navigation_20261025.py",
            TESTS + "test_fuzzel_python_protocol_20261027.py",
            TESTS + "test_kanshi_fuzzel_followup_20260919.py",
            TESTS + "test_native_menu_frontends_20261205.py",
        ],
    },
    "gtk4": {
        "owner": [
            NATIVE + "calendar/gtk_client.nim",
            NATIVE + "calendar/gtk_view.c",
            NATIVE + "calendar/gtk_view.h",
            NATIVE + "labwc-appearance/editor_async.c",
            NATIVE + "labwc-appearance/editor_async.h",
            NATIVE + "labwc-appearance/gtk_editor.nim",
            NATIVE + "labwc-help/gtk_api.nim",
            NATIVE + "labwc-help/gtk_shell.c",
            NATIVE + "labwc-help/gtk_shell.h",
            NATIVE + "labwc-help/lane.c",
            NATIVE + "labwc-help/lane.h",
            NATIVE + "labwc-help/mailbox.nim",
            NATIVE + "labwc-help/mailbox_fixtures.nim",
        ],
        "target": [
            SKEL + "labwc/",
            TARGET + "etc/apparmor.d/desktop/calendars",
            TARGET + "etc/apparmor.d/desktop/labwc-appearance",
            TARGET + "etc/apparmor.d/desktop/desktop-utilities",
        ],
        "publication": [
            BASE + "scripts/common/modules/target-publication.sh",
            NATIVE + "calendar/build-inputs.tsv",
            NATIVE + "labwc-appearance/build-inputs.tsv",
            NATIVE + "labwc-help/build-inputs.tsv",
        ],
        "fixtures": [
            TESTS + "fixtures/calendar-native-gtk4-client.nim",
            TESTS + "fixtures/calendar-native-ui-async.nim",
            TESTS + "fixtures/calendar-native-ui-contract.nim",
            TESTS + "fixtures/calendar-native-ui-endpoint.c",
            TESTS + "fixtures/calendar-native-ui-endpoint.nim",
            TESTS + "test_appearance_native_candidates_20261206.py",
            TESTS + "test_calendar_native_core.py",
            TESTS + "test_help_native_candidates_20261206.py",
            TESTS + "test_native_appearance_migration_20261206.py",
        ],
    },
    "gtk4-layer-shell": {
        "owner": [
            NATIVE + "calendar/popup_cache.nim",
            NATIVE + "calendar/popup_calendar_rows.nim",
            NATIVE + "calendar/popup_control.c",
            NATIVE + "calendar/popup_control.h",
            NATIVE + "calendar/popup_control.nim",
            NATIVE + "calendar/popup_gtk.c",
            NATIVE + "calendar/popup_gtk.h",
            NATIVE + "calendar/popup_local.nim",
            NATIVE + "calendar/popup_main.nim",
            NATIVE + "calendar/popup_model.nim",
            NATIVE + "calendar/popup_owner.nim",
            NATIVE + "calendar/popup_projection.nim",
            NATIVE + "calendar/popup_read_projection.nim",
            NATIVE + "labwc-tomat-surface.nim",
            NATIVE + "tomat_surface_gtk4.c",
            NATIVE + "tomat_surface_gtk4.h",
        ],
        "target": [
            SKEL + "labwc-calendar-popup/",
            SKEL + "systemd/user/labwc-calendar-popup.service",
            TARGET + "etc/apparmor.d/desktop/calendars",
            TARGET + "etc/apparmor.d/desktop/tomat",
        ],
        "publication": [
            BASE + "scripts/common/modules/target-publication.sh",
            NATIVE + "calendar/build-inputs.tsv",
            DESKTOP + "components/calendar.sh",
        ],
        "fixtures": [
            TESTS + "fixtures/calendar-native-popup-model.nim",
            TESTS + "test_calendar_native_core.py",
            TESTS + "test_native_tomat_20260920.py",
        ],
    },
    "nim": {
        "owner": [
            NATIVE,
        ],
        "publication": [
            BASE + "scripts/common/modules/target-publication.sh",
            "tools/native_build_plan.py",
            NATIVE + "calendar/build-inputs.tsv",
            NATIVE + "labwc-appearance/build-inputs.tsv",
            NATIVE + "labwc-help/build-inputs.tsv",
            NATIVE + "web-apps/build-inputs.tsv",
        ],
        "fixtures": [
            TESTS + "native_compile_fixture.py",
            TESTS + "native_environment_fixture.py",
            TESTS + "test_native_contracts_20260923.py",
        ],
    },
    "calendar": {
        "owner": [
            NATIVE + "calendar/",
            DESKTOP + "calendar-native-provision.py",
            DESKTOP + "calendar-install.py",
            DESKTOP + "components/calendar.sh",
        ],
        "target": [
            SKEL + "labwc-calendar-popup/",
            SKEL + "systemd/user/labwc-calendar-credentials.service",
            SKEL + "systemd/user/labwc-calendar-native.service",
            SKEL + "systemd/user/labwc-calendar-native.socket",
            SKEL + "systemd/user/labwc-calendar-popup.service",
            SKEL + "waybar/modules/clock.tmpl",
            TARGET + "etc/apparmor.d/desktop/calendars",
        ],
        "publication": [
            BASE + "scripts/common/modules/target-publication.sh",
            DESKTOP + "components/target-assets.sh",
        ],
        "fixtures": [
            TESTS + "fixtures/calendar-native-calix.nim",
            TESTS + "fixtures/calendar-native-coordinator-loop.nim",
            TESTS + "fixtures/calendar-native-core.nim",
            TESTS + "fixtures/calendar-native-credentials.nim",
            TESTS + "fixtures/calendar-native-dav-client.nim",
            TESTS + "fixtures/calendar-native-dav-http.nim",
            TESTS + "fixtures/calendar-native-dav-xml.nim",
            TESTS + "fixtures/calendar-native-dav.nim",
            TESTS + "fixtures/calendar-native-gtk4-client.nim",
            TESTS + "fixtures/calendar-native-ical.nim",
            TESTS + "fixtures/calendar-native-journal-store.nim",
            TESTS + "fixtures/calendar-native-journal.nim",
            TESTS + "fixtures/calendar-native-local-time.nim",
            TESTS + "fixtures/calendar-native-mutation-exchange.nim",
            TESTS + "fixtures/calendar-native-network.nim",
            TESTS + "fixtures/calendar-native-notification-abi.nim",
            TESTS + "fixtures/calendar-native-notification.nim",
            TESTS + "fixtures/calendar-native-phone.nim",
            TESTS + "fixtures/calendar-native-popup-model.nim",
            TESTS + "fixtures/calendar-native-private-worker.nim",
            TESTS + "fixtures/calendar-native-schedule-wake.nim",
            TESTS + "fixtures/calendar-native-sound.nim",
            TESTS + "fixtures/calendar-native-ui-async.nim",
            TESTS + "fixtures/calendar-native-ui-contract.nim",
            TESTS + "fixtures/calendar-native-ui-endpoint.c",
            TESTS + "fixtures/calendar-native-ui-endpoint.nim",
            TESTS + "test_calendar_native_core.py",
        ],
    },
    "appearance": {
        "owner": [
            NATIVE + "labwc-appearance/",
            BASE + "hosts/themes/",
            TARGET + "usr/local/share/desktop/labwc-appearance/fields.json.tmpl",
            DESKTOP + "appearance-setup.py",
            DESKTOP + "components/appearance.sh",
        ],
        "target": [
            SKEL + "waybar/style/",
            SKEL + "fuzzel/",
            SKEL + "crystal-dock/labwc/appearance.conf.tmpl",
            SKEL + "labwc/themerc-override.tmpl",
            TARGET + "etc/apparmor.d/desktop/labwc-appearance",
        ],
        "publication": [
            BASE + "scripts/common/modules/target-publication.sh",
            DESKTOP + "components/target-assets.sh",
            DESKTOP + "components/core-renderers.sh.tmpl",
        ],
        "fixtures": [
            TESTS + "fixtures/desktop-appearance-contract.json",
            TESTS + "test_appearance_assets_20261026.py",
            TESTS + "test_appearance_native_candidates_20261206.py",
            TESTS + "test_appearance_picker_contract_20261027.py",
            TESTS + "test_gitbuild_appearance_20260928.py",
            TESTS + "test_native_appearance_migration_20261206.py",
        ],
    },
    "hardware": {
        "owner": [
            NATIVE + "hardware/",
            NATIVE + "hardware-tuning-lease-wait.nim",
            NATIVE + "hardware-tuning-power-profiles.nim",
            BASE + "hosts/profiles/",
        ],
        "target": [
            TARGET + "etc/systemd/common/system/hardware-tuning.service.tmpl",
            TARGET + "etc/systemd/common/system/hardware-tuning.socket.tmpl",
            TARGET + "etc/apparmor.d/common/hardware-tuning",
            TARGET + "etc/systemd/common/system/hardware-tuning.service.d/",
            TARGET + "etc/systemd/common/system/hardware-tuning-autostart.service",
            TARGET + "etc/systemd/common/system/hardware-tuning-sleep.service",
            TARGET + "etc/dbus-1/system.d/90-hardware-tuning-power-profiles.conf.tmpl",
        ],
        "publication": [
            BASE + "scripts/common/modules/target-publication.sh",
            DESKTOP + "components/devices-network.sh",
            DESKTOP + "components/user-session.sh",
        ],
        "fixtures": [
            TESTS + "fixtures/hardware-handover-bus.c",
            TESTS + "fixtures/hardware-native-nvml.c",
            TESTS + "fixtures/hardware-policy-bus.c",
            TESTS + "fixtures/installed-apparmor-20261025-hardware.json",
            TESTS + "hardware_native_fixture.py",
            TESTS + "test_hardware_policy_handoff.py",
            TESTS + "test_hardware_restore.py",
            TESTS + "test_hardware_tuning_profiles_20261024.py",
            TESTS + "test_management_hardware_visibility.py",
            TESTS + "test_native_gpu_selection_20261025.py",
            TESTS + "test_native_hardware_core_20261206.py",
            TESTS + "test_native_hardware_regressions_20261207.py",
            TESTS + "test_native_tuning_menu_20260919.py",
            TESTS + "test_scx_scheduler_contract_20261104.py",
        ],
    },
    "web-apps": {
        "owner": [
            NATIVE + "web-apps/cli_main.nim",
            NATIVE + "web-apps/contract_fixture.nim",
            NATIVE + "web-apps/control_ipc.nim",
            NATIVE + "web-apps/icon_store.c",
            NATIVE + "web-apps/icon_store.nim",
            NATIVE + "web-apps/identity.nim",
            NATIVE + "web-apps/identity_glib.c",
            NATIVE + "web-apps/literal.nim",
            NATIVE + "web-apps/preferences.nim",
            NATIVE + "web-apps/registry.nim",
            NATIVE + "web-apps/registry_fs.c",
        ],
        "target": [
            CONFIG + "web-apps/",
            CONFIG + "managed-apps/applications.d/webapp.lua",
        ],
        "publication": [
            BASE + "scripts/common/modules/target-publication.sh",
            DESKTOP + "components/target-assets.sh",
            DESKTOP + "components/core-renderers.sh.tmpl",
            DESKTOP + "components/user-config.sh",
            NATIVE + "web-apps/build-inputs.tsv",
            NATIVE + "build-waybar-run.py",
        ],
        "fixtures": [
            TESTS + "test_webapp_contracts.py",
            TESTS + "test_webapp_role_packages.py",
        ],
    },
    "web-apps-runtime": {
        "owner": [
            NATIVE + "web-apps/runtime_main.nim",
            NATIVE + "web-apps/runtime_policy.nim",
            NATIVE + "web-apps/engine_wpe.c",
            NATIVE + "web-apps/control_ipc.nim",
            NATIVE + "application/webapp_prepare.nim",
            NATIVE + "application/webapp_supervisor.nim",
            NATIVE + "ipc/dbus_proxy.nim",
            NATIVE + "entrypoints/payload_gate.nim",
        ],
        "target": [
            TARGET + "etc/apparmor.d/desktop/web-apps.tmpl",
            TARGET + "etc/apparmor.d/desktop/app-veth.tmpl",
            TARGET + "etc/apparmor.d/desktop/desktop-wrappers.tmpl",
            TARGET + "etc/apparmor.d/desktop/labwc-session",
        ],
        "publication": [
            BASE + "scripts/common/modules/target-publication.sh",
            DESKTOP + "components/target-assets.sh",
            NATIVE + "web-apps/build-inputs.tsv",
            NATIVE + "build-waybar-run.py",
        ],
        "fixtures": [
            TESTS + "test_webapp_contracts.py",
            TESTS + "fixtures/web-apps/",
        ],
    },
    "web-apps-manager": {
        "owner": [
            NATIVE + "web-apps/manager_main.nim",
            NATIVE + "web-apps/manager_model.nim",
            NATIVE + "web-apps/manager_gtk.c",
            NATIVE + "web-apps/manager_control.nim",
            NATIVE + "web-apps/manager_control.c",
            NATIVE + "web-apps/control_ipc.nim",
            NATIVE + "labwc-waybar-exec.nim",
        ],
        "target": [
            SKEL + "systemd/user/labwc-webapp-manager.service",
            SKEL + "labwc-webapp-manager/",
            TARGET + "etc/apparmor.d/desktop/web-apps.tmpl",
        ],
        "publication": [
            BASE + "scripts/common/modules/target-publication.sh",
            DESKTOP + "components/target-assets.sh",
            DESKTOP + "components/core-renderers.sh.tmpl",
            NATIVE + "web-apps/build-inputs.tsv",
            NATIVE + "build-waybar-run.py",
        ],
        "fixtures": [
            TESTS + "test_webapp_contracts.py",
        ],
    },
}

OWNERS.update({domain: tuple((group, r"^(?:" + "|".join(
    re.escape(path) + ("" if path.endswith("/") else "$") for path in paths) + ")")
    for group, paths in groups.items()) for domain, groups in LEAF_PATHS.items()})
# Nim language owner encompasses all actual Nim modules, not unrelated C/data.
OWNERS["nim"] = tuple((name, r"^" + NATIVE + r".*\.nim$" if name == "owner" else rule)
                      for name, rule in OWNERS["nim"])

# Parent groups retain their public names. Enumerate only candidate subtrees
# for requested groups; regex rules then select actual members.
PUBLICATION = BASE + "scripts/common/modules/target-publication.sh"
ASSETS = DESKTOP + "components/target-assets.sh"
LATE = BASE + "scripts/late/"
FIRSTBOOT = BASE + "scripts/firstboot/"
COMMON = BASE + "scripts/common/"
PRESEED = BASE + "scripts/preseed/"
SUITES = ["d-i/forky/classes/", "d-i/forky/fragments/", "d-i/forky/common.cfg",
          "d-i/trixie/classes/", "d-i/trixie/fragments/", "d-i/trixie/common.cfg"]
APP_NATIVE = [NATIVE + name + "/" for name in ("application", "session", "entrypoints", "adapters")]
PARENT_PATHS = {
    "network": {
        "config": [CONFIG + "managed-network/"],
        "native": [NATIVE + "networking/"],
        "publication": [PUBLICATION, ASSETS, LATE + "security.sh"],
        "workloads": [NATIVE + "app-veth-podman.nim", NATIVE + "app-veth-podman-acquire.nim",
                      NATIVE + "entrypoints/", NATIVE + "application/supervisor.nim"],
        "consumers": APP_NATIVE,
        "deployment": [LATE, FIRSTBOOT, DESKTOP],
        "target": [TARGET],
    },
    "apps": {
        "config": [CONFIG + "managed-apps/"],
        "publication": [PUBLICATION, ASSETS],
        "overrides": [TARGET],
        "native": APP_NATIVE + [NATIVE + "application-log-supervisor.nim"],
        "deployment": [LATE, FIRSTBOOT, DESKTOP],
        "target": [TARGET],
    },
    "native": {
        "native": [NATIVE],
        "build-source": [NATIVE, "tools/", PUBLICATION],
    },
    "desktop": {
        "owners": [DESKTOP, NATIVE],
        "theme": [BASE + "hosts/themes/"],
        "target": [TARGET],
    },
    "installer": {
        "config": [BASE + "repo.env", BASE + "hosts/installer/", BASE + "hooks/installer/"],
        "phases": [PRESEED, COMMON, BASE + "scripts/early/", LATE, FIRSTBOOT],
        "suite-input": SUITES + ["d-i/forky/hooks/", "d-i/trixie/hooks/"],
        "publication": ["tools/build.py", "tools/source_layout.py",
                        "tools/validate_placeholder_registry.py", TARGET],
    },
    "storage": {
        "partman": [BASE + "scripts/partman/"],
        "recovery": [PRESEED, COMMON],
        "native": [NATIVE],
        "config-target": [BASE + "hosts/", TARGET, LATE],
    },
    "apt": {
        "policy": [BASE + "apt/", BASE + "suites/"],
        "class": SUITES,
        "publication": [BASE + "hooks/installer/apt-setup/", PRESEED, LATE, COMMON],
    },
    "security": {
        "policy": [TARGET + "etc/apparmor.d/", TARGET + "etc/audit/", TARGET + "etc/systemd/"],
        "native": [NATIVE + "security/", NATIVE + "ipc/"],
        "deployment": [FIRSTBOOT, LATE, COMMON],
    },
}


def owner_paths(domain, groups=None):
    mapping = LEAF_PATHS.get(domain) or PARENT_PATHS[domain]
    paths = sorted({path for group in (groups or mapping) for path in mapping[group]})
    # Eliminate a redundant exact file/subtree when a selected ancestor
    # already covers it. Never treat a file anchor as a directory.
    return [path for path in paths if not any(other != path and other.endswith("/")
                                              and path.startswith(other) for other in paths)]


def narrow_anchors(anchors, scope):
    if not scope or scope == ".":
        return anchors
    target = G.literal_paths([scope])[0]
    result = set()
    for anchor in anchors:
        root = anchor.rstrip("/")
        if root == target or root.startswith(target + "/"):
            result.add(anchor)
        elif anchor.endswith("/") and target.startswith(anchor):
            result.add(target + ("/" if scope.endswith("/") else ""))
    return sorted(result)


def within_anchors(path, anchors):
    return any(path == anchor.rstrip("/") or (anchor.endswith("/") and path.startswith(anchor))
               for anchor in anchors)


class _StandaloneGit:
    """Offline fallback when preseed-tools is uploaded without git-work-task."""

    class Error(Exception):
        pass

    MAX_POLICY = 64 * 1024
    GENERIC_PRIVATE = frozenset({"git_ed25519", "git_ed25519.pub",
                                 "id_git_ed25519", "id_ed25519", "id_rsa"})
    GENERIC_PREFIXES = (".git", ".build")

    def __init__(self, policy_path):
        import json, os, stat
        if not policy_path.is_file() or policy_path.resolve() != policy_path.absolute():
            raise self.Error("missing bundled workflow policy: " + str(policy_path))
        fd = os.open(policy_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise self.Error("workflow policy is not a regular file")
            data = stream.read(self.MAX_POLICY + 1)
        if len(data) > self.MAX_POLICY:
            raise self.Error("workflow policy exceeds size limit")
        self.POLICY = json.loads(data)

    @staticmethod
    def positive(value):
        num = int(value)
        if num < 1:
            raise ValueError("expected positive integer")
        return num

    @staticmethod
    def nonnegative(value):
        num = int(value)
        if num < 0:
            raise ValueError("expected nonnegative integer")
        return num

    @staticmethod
    def char_budget(value):
        num = int(value)
        if num < 1:
            raise ValueError("expected positive character budget")
        return num

    @staticmethod
    def literal_paths(values):
        return [str(v).strip() for v in values]

    @staticmethod
    def diagnostic(message, fallback, code):
        return message or fallback

    def configure(self, repo, explicit=None, required=False):
        return self.POLICY

    def protected_path(self, path):
        data = self.POLICY["protected"]
        if path.split("/")[-1] in self.GENERIC_PRIVATE or path.split("/")[-1] in data["basenames"]:
            return True
        return path in data["paths"] or any(
            path == prefix or path.startswith(prefix + "/")
            for prefix in (*self.GENERIC_PREFIXES, *data["prefixes"]))

    def root(self, cwd):
        raise self.Error("git-work-task skill script is required for Git-backed commands")

    def visible_paths(self, *args, **kwargs):
        raise self.Error("git-work-task skill script is required for Git-backed commands")

    def changed_paths(self, *args, **kwargs):
        raise self.Error("git-work-task skill script is required for Git-backed commands")

    def search(self, *args, **kwargs):
        raise self.Error("git-work-task skill script is required for Git-backed commands")

    def output(self, lines, args):
        for line in list(lines)[args.offset:args.offset + args.limit]:
            print(line)


def git_helper():
    skill_dir = Path(__file__).resolve().parents[1]
    path = skill_dir.parent / "git-work-task/scripts/git_work.py"
    if not path.is_file():
        return _StandaloneGit(skill_dir / "git-work-task.json")
    spec = importlib.util.spec_from_file_location("preseed_git_work", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("Git Work Task helper unavailable")
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    return helper


G = git_helper()


def selected(paths, scope):
    if not scope or scope == ".":
        return paths
    target = G.literal_paths([scope])[0].rstrip("/")
    return [p for p in paths if p == target or p.startswith(target + "/")]


def inventory(paths, domain):
    groups = {name: [] for name, _ in OWNERS[domain]}
    rules = [(name, re.compile(pattern, re.I)) for name, pattern in OWNERS[domain]]
    for path in paths:
        if Path(path).name in INSTRUCTION or G.protected_path(path):
            continue
        for name, pattern in rules:
            if pattern.search(path):
                groups[name].append(path)
    return groups


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("command", choices=("files", "changed", "inventory"))
    parser.add_argument("scope", nargs="?", help="repository-relative path or inventory domain")
    parser.add_argument("--group", help="one inventory owner group; omit for group counts")
    parser.add_argument("--list", action="store_true", help="show bounded path preview")
    parser.add_argument("--limit", type=G.positive, default=24)
    parser.add_argument("--offset", type=G.nonnegative, default=0)
    parser.add_argument("--chars", type=G.char_budget, default=2400)
    args = parser.parse_args()
    try:
        repo = G.root(Path.cwd())
        if not Path(__file__).resolve().is_relative_to(repo):
            raise G.Error("run the installed skill inside its repository")
        G.configure(repo, required=True)
        if args.group and args.command != "inventory":
            raise G.Error("--group requires inventory")
        if args.command == "files":
            if not args.scope or args.scope == ".":
                raise G.Error("files requires an owner path")
            paths = [p for p in G.visible_paths(repo, paths=G.literal_paths([args.scope]))
                     if not G.protected_path(p)]
            print(f"OK files={len(paths)}")
            if args.list:
                G.output(paths, args)
        elif args.command == "changed":
            paths = [p for p in selected(G.changed_paths(repo), args.scope) if not G.protected_path(p)]
            print(f"OK changed={len(paths)}")
            if args.list:
                G.output(paths, args)
        elif args.command == "inventory":
            if args.scope not in OWNERS:
                raise G.Error("inventory domain: " + ", ".join(OWNERS))
            if args.group and args.group not in dict(OWNERS[args.scope]):
                raise G.Error("unknown inventory group")
            groups = inventory(G.visible_paths(repo, paths=owner_paths(args.scope, [args.group] if args.group else None)), args.scope)
            if args.group:
                if args.group not in groups:
                    raise G.Error("inventory group: " + ", ".join(groups))
                groups = {args.group: groups[args.group]}
            elif args.list:
                raise G.Error("inventory --list requires --group; omit --list for group counts")
            counts = " ".join(f"{key}={len(items)}" for key, items in groups.items())
            print(f"OK inventory {args.scope} files={len({p for items in groups.values() for p in items})} {counts}")
            if args.list:
                G.output((f"{key} {p}" for key, items in groups.items() for p in items), args)
        return 0
    except (G.Error, OSError, RuntimeError, ValueError) as exc:
        print("ERROR " + G.diagnostic(str(exc), "", 1), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
