#!/usr/bin/env python3
"""Aggregate checks inside a reviewed disposable validation image only.

Review each stage and its fixtures before execution. The mandatory image guard
does not provision a boundary or authorize host execution or a host fallback.
"""
from __future__ import annotations

# Refuse host execution before importing runtime helpers or creating fixtures.
from pathlib import Path as _IsolationPath
import sys as _isolation_sys
_isolation_sys.path.insert(0, str(_IsolationPath(__file__).resolve().parents[1] / 'tools'))
# Copied checker/GUI fixtures still use the verified private checkout gate.
_isolation_sys.path.insert(0, '/workspace/repository/tools')
from isolation import require_test_isolation as _require_test_isolation
_isolation_sys.path.pop(0)
_require_test_isolation()

import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import time
import tempfile

from stage_process import CleanupUnknown, run_stage

ROOT = Path(__file__).resolve().parents[1]
VALIDATION_PATH = '/usr/sbin:/usr/bin:/sbin:/bin'


def validation_environment() -> dict[str, str]:
    return {'PATH': VALIDATION_PATH, 'HOME': os.environ['HOME'],
            'TMPDIR': '/tmp', 'LC_ALL': 'C.UTF-8', 'LANG': 'C.UTF-8',
            'PYTHONDONTWRITEBYTECODE': '1'}


def resolve_python_interpreter() -> str:
    candidate = sys.executable or shutil.which('python3')
    if not candidate:
        raise ValueError('repository validation requires a Python 3 interpreter')
    path = Path(candidate)
    if not path.is_absolute() or not path.is_file() or not os.access(path, os.X_OK):
        raise ValueError(f'unsafe Python interpreter path: {candidate!r}')
    return str(path)

def unittest_counts(text: str) -> tuple[int | None, int]:
    run_match = re.search(r'Ran (\d+) tests? in ', text)
    result_match = re.search(r'^(?:OK|FAILED)(?: \(([^)]*)\))?$', text, re.M)
    result_fields = result_match.group(1) if result_match and result_match.group(1) else ''
    skipped_match = re.search(r'(?:^|, )skipped=(\d+)(?:,|$)', result_fields)
    return (int(run_match.group(1)) if run_match else None,
            int(skipped_match.group(1)) if skipped_match else 0)

# Each authored native source has an actual compiled/FFI or Lua runtime
# fixture. Do not recompile these in a second suite; require the results of
# the existing verbose unittest run and reject missing/skipped cases.
_NATIVE_NIM = 'd-i/debian/scripts/native/'
_NATIVE_RUNTIME = 'd-i/debian/hooks/target/usr/local/'
_WAYBAR_CASE = 'test_waybar_native_artifact_20261204.NativeCompilation.'
_ZRAM_CASE = 'test_zram_native_20261204.NativeZramFixture.'
_LUA_CASE = 'test_luajit_launcher_state_20261204.'
_SWITCHER_CASE = 'test_waybar_button_runtime_20261027.TaskviewRuntimeFixtures.'
_APPEARANCE_CASE = 'test_appearance_native_candidates_20261206.NativeBuildAcceptance.'
_APPEARANCE_MATRIX = _APPEARANCE_CASE + 'test_all_owner_closures_compile_and_reject_invalid_invocations'
_APPEARANCE_CORE = _APPEARANCE_CASE + 'test_native_core_protocol_and_recovery_fixtures'
_APPEARANCE_SANDBOX = 'test_appearance_native_candidates_20261206.ExtensionSandbox.'
_CALENDAR_CASE = 'test_calendar_native_core.NativeCalendarCore.'
_CALENDAR_BUILD = _CALENDAR_CASE + 'test_all_calendar_owners_production_compiler_and_admission'
_MANAGED_BUILD = 'test_native_application_capabilities.NativeApplicationProduction.test_managed_owners_production_compiler_and_admission'
_MANAGED_POLICY = 'test_native_application_capabilities.NativeApplicationCapabilities.test_native_data_compiler_exact_policy_projection'
_MANAGED_DATA_ONLY = 'test_native_application_capabilities.NativeApplicationProduction.test_registry_generation_without_legacy_package'
_HELP_CASE = 'test_help_native_candidates_20261206.HelpNativeAcceptance.'
_HELP_BUILD = _HELP_CASE + 'test_native_candidate_compiles_and_headless_cli_is_exact'
_HELP_CORE = _HELP_CASE + 'test_pure_state_search_and_mailbox_fixtures'
_HELP_CORPUS = _HELP_CASE + 'test_full_corpus_wire_search_and_latency'
_HELP_STORE = _HELP_CASE + 'test_private_state_storage_faults_and_conflicts'
_HELP_CAPTURE = _HELP_CASE + 'test_native_help_capture_shutdown_and_fault_cleanup'
_HELP_RELEASE = _HELP_CASE + 'test_native_release_verifier_accepts_only_the_published_generation'
# Mutually exclusive kernel account requirements are deliberate. The full
# repository gate is not weakened: collect these strict role-specific
# receipts separately from its single-account discovery log.
HELP_ROLE_SELECTORS = {
    'root': (
        'test_help_native_candidates_20261206.HelpCandidateInventory',
        'test_help_contracts_20261101.HelpStaticContracts',
        'test_luajit_launcher_state_20261204.HelpLauncher.test_fixed_help_launch_and_topic_validation',
        _HELP_BUILD, _HELP_CORE, _HELP_CORPUS, _HELP_RELEASE,
        'test_native_application_capabilities.NativeApplicationCapabilities.test_literal_catalog_and_native_membership',
        'test_native_application_capabilities.NativeApplicationCapabilities.test_no_lua_execution_or_capability_escalation',
        'test_managed_app_review_20260921.ManagedArgumentReviewTests.test_native_help_is_not_an_interpreted_application',
        'test_installed_failures_20260911.NativeSessionBusTests.test_native_transient_session_dispatch_contract',
        'test_installed_failures_20260911.NativeSessionBusTests.test_native_activation_discovery_contract',
        'test_kernel_veth_networking.SupervisorTests.test_native_family_argument_parity_for_existing_browser_and_electron_profiles',
    ),
    'ordinary': (_HELP_BUILD, _HELP_STORE, _HELP_CAPTURE),
}
NATIVE_CASES = {
    # Native AI publication replaced the interpreted runtime. Require an
    # actual compile/self-test for each source and owner in this closure.
    **{_NATIVE_NIM + name: ('test_native_ai_owners.NativeAIOwners.test_all_native_owners_compile_and_self_test',)
       for name in ('ai-action-contract.nim',
                    'ai-copilot-state.nim',
                    'ai-model-catalog.nim',
                    'ai-model-store.nim',
                    'ai-runtime-config.nim',
                    'ai-gguf.nim',
                    'ai-coordination-state.nim',
                    'labwc-ai-copilots-action.nim',
                    'labwc-ai-llama-server.nim',
                    'labwc-ai-model-install-root.nim',
                    'labwc-ai-model-info.nim',
                    'llama-launcher.nim',
                    'llama-whisper-coordinate.nim',
                    'labwc-mute-default-microphone.nim',
                    'whisper-artifacts.nim',
                    'whisper-audio.nim',
                    'whisper-record-server.nim',
                    'whisper-record-timed.nim',
                    'whisper-record-toggle.nim',
                    'whisper-record-transcribe.nim',
                    'whisper-speakers.nim',
                    'whisper-state.nim',
                    'whisper-cli-default-model.nim')},
    # Explicit production closure. Every authored calendar module must be
    # mapped; new source files cannot silently pass via a directory prefix.
    **{_NATIVE_NIM + 'calendar/' + name: (_CALENDAR_BUILD,) +
       ((_CALENDAR_CASE + 'test_native_journal_and_descriptor_owner',)
        if name in ('coordinator_loop.nim', 'identity.nim', 'journal.nim', 'journal_store.nim',
                    'linked_delivery.nim', 'linked_runtime.nim', 'linked_schedule.nim', 'linked_state.nim',
                    'local_link_schedule.nim', 'local_ui.nim', 'remote_ui.nim',
                    'schedule_wake.nim', 'ui_contract.nim', 'ui_dispatch.nim') else ()) +
       ((_CALENDAR_CASE + 'test_popup_controller_bounded_child_retirement',)
        if name == 'popup_control.nim' else ())
       for name in (
            'activation.nim', 'coordinator_effects.nim', 'coordinator_loop.nim', 'coordinator_main.nim',
            'credentials.nim', 'dav_client.nim', 'dav_mutations.nim', 'dav_origin.nim',
            'dav_protocol.nim', 'dav_transport.nim', 'dav_xml.nim', 'desktop_notify.nim',
            'effects.nim', 'extension_async.nim', 'extension_main.nim', 'extension_preferences.nim',
            'gtk_client.nim', 'icalendar.nim', 'identity.nim', 'journal.nim',
            'journal_store.nim', 'linked_delivery.nim', 'linked_runtime.nim', 'linked_schedule.nim',
            'linked_state.nim', 'local_form.nim', 'local_link_schedule.nim', 'local_runtime.nim', 'local_state.nim',
            'local_time.nim', 'local_ui.nim', 'mutation_contract.nim', 'mutation_exchange.nim',
            'mutation_wire.nim', 'mutation_worker.nim', 'network_main.nim', 'network_read_owner.nim',
            'network_wire.nim', 'notification_exchange.nim', 'notification_main.nim', 'notification_wire.nim',
            'notification_worker.nim', 'occurrence_expand.nim', 'phone_main.nim', 'phone_policy.nim',
            'phone_wire.nim', 'popup_cache.nim', 'popup_control.nim', 'popup_local.nim', 'popup_main.nim',
            'popup_model.nim', 'popup_owner.nim', 'popup_projection.nim', 'popup_read_projection.nim',
            'presentation.nim', 'private_worker.nim', 'provision_main.nim', 'readiness_owner.nim',
            'remote_form.nim', 'remote_ui.nim', 'schedule_wake.nim', 'scheduler.nim',
            'service_gate.nim', 'sound_main.nim', 'sound_owner.nim', 'ui_async.nim',
            'ui_contract.nim', 'ui_dispatch.nim', 'ui_endpoint.nim', 'window_route.nim',
        )},
    _NATIVE_NIM + 'labwc-adb-menu.nim': (
        'test_native_menu_acceptance.NativeMenuAcceptance.test_native_adb_menu_admission',),
    _NATIVE_NIM + 'labwc-ai-copilots.nim': (
        'test_native_menu_acceptance.NativeMenuAcceptance.test_native_ai_menu_admission',),
    _NATIVE_NIM + 'labwc-bluetooth.nim': (
        'test_native_menu_acceptance.NativeMenuAcceptance.test_native_bluetooth_menu_admission',),
    _NATIVE_NIM + 'labwc-digital-assets.nim': (
        'test_native_menu_acceptance.NativeMenuAcceptance.test_native_digital_assets_menu_admission',),
    _NATIVE_NIM + 'networking/managed_network_veth_tuning.nim': (
        'test_native_tunnel_boundary.NativeTunnelBoundary.test_isolated_egress_and_tun_lifetime',
        'test_native_tunnel_boundary.NativeTunnelBoundary.test_native_relay_projection_and_engine_contract',),
    _NATIVE_NIM + 'networking/managed_network_proxy.nim': (
        'test_native_tunnel_boundary.NativeTunnelBoundary.test_native_relay_projection_and_engine_contract',),
    _NATIVE_NIM + 'networking/firewall_policy.nim': (
        'test_native_menu_acceptance.NativeMenuAcceptance.test_native_firewall_menu_admission',
        'test_native_menu_acceptance.NativeMenuAcceptance.test_native_firewall_root_admission',),
    _NATIVE_NIM + 'labwc-firewall-action-root.nim': (
        'test_native_menu_acceptance.NativeMenuAcceptance.test_native_firewall_root_admission',),
    _NATIVE_NIM + 'labwc-firewall-menu.nim': (
        'test_native_menu_acceptance.NativeMenuAcceptance.test_native_firewall_menu_admission',),
    _NATIVE_NIM + 'labwc-network-scan-menu.nim': (
        'test_native_menu_acceptance.NativeMenuAcceptance.test_native_network_scan_menu_admission',),
    _NATIVE_NIM + 'labwc-podman-menu.nim': (
        'test_native_menu_acceptance.NativeMenuAcceptance.test_native_podman_menu_admission',),
    _NATIVE_NIM + 'labwc-remote-desktop.nim': (
        'test_native_menu_acceptance.NativeMenuAcceptance.test_native_remote_desktop_menu_admission',),
    _NATIVE_NIM + 'labwc-waybar-menu.nim': (
        'test_native_menu_acceptance.NativeMenuAcceptance.test_native_waybar_popup_menu_admission',),
    _NATIVE_NIM + 'output-topology.nim': (
        'test_native_output_transport_20261205.NativeOutputTransport.test_native_transaction_planning_idle_roundtrip_and_missing_head',),
    _NATIVE_NIM + 'labwc-terminal.nim': (
        _WAYBAR_CASE + 'test_native_terminal_policy_and_literal_dispatch',),
    _NATIVE_NIM + 'labwc-power-profile-menu.nim': (
        _WAYBAR_CASE + 'test_native_power_profile_picker_dispatches_only_observed_closed_choices',),
    _NATIVE_NIM + 'labwc-brightness-control.nim': (
        _WAYBAR_CASE + 'test_native_brightness_dispatches_exact_fixed_device_actions',),
    _NATIVE_NIM + 'labwc-waybar-run.nim': (_WAYBAR_CASE + 'test_compiled_dispatcher_argument_parity',),
    _NATIVE_NIM + 'labwc-waybar-exec.nim': (_WAYBAR_CASE + 'test_compiled_status_trampoline_argument_parity',),
    _NATIVE_NIM + 'labwc-waybar-state-read.nim': (
        _WAYBAR_CASE + 'test_native_marker_reader_rejects_unsafe_identity_and_metadata',
        _WAYBAR_CASE + 'test_native_marker_writer_owns_distinct_invocations_and_rejects_aliases',),
    _NATIVE_NIM + 'labwc-waybar-battery.nim': (_WAYBAR_CASE + 'test_native_battery_matches_reference_on_synthetic_supply',),

    # Desktop Appearance owns a separate closed fixture group; other native
    # owners can extend their inventory without changing this group.
    # Explicit Help owner and headless fixture membership.
    **{_NATIVE_NIM + 'labwc-help/' + name: (_HELP_BUILD, _HELP_CORE)
       for name in (
            'application.nim',
            'assets.nim',
            'gtk_api.nim',
            'mailbox.nim',
            'manifest.nim',
            'navigation.nim',
            'preferences.nim',
            'theme.nim',
            'workers.nim',
            'writer.nim',
        )},
    **{_NATIVE_NIM + 'labwc-help/' + name: (_HELP_CORE,)
       for name in ('core_fixtures.nim', 'search_fixtures.nim', 'mailbox_fixtures.nim')},
    **{_NATIVE_NIM + 'labwc-help/' + name: (_HELP_BUILD, _HELP_CORE, _HELP_CORPUS)
       for name in ('content.nim', 'markup.nim', 'reader_wire.nim', 'search_index.nim', 'unicode_text.nim', 'wire.nim')},
    _NATIVE_NIM + 'labwc-help/contract.nim': (_HELP_BUILD, _HELP_CORE,
        'test_installed_failures_20260911.NativeSessionBusTests.test_native_transient_session_dispatch_contract',
        'test_kernel_veth_networking.SupervisorTests.test_native_family_argument_parity_for_existing_browser_and_electron_profiles'),
    _NATIVE_NIM + 'labwc-help/corpus_fixtures.nim': (_HELP_CORPUS,),
    _NATIVE_NIM + 'labwc-help/state_store.nim': (_HELP_BUILD, _HELP_CORE, _HELP_STORE),
    _NATIVE_NIM + 'labwc-help/library_audit.nim': (_HELP_BUILD, _HELP_RELEASE),
    _NATIVE_NIM + 'labwc-help/main.nim': (_HELP_BUILD, _HELP_RELEASE),
    # Explicit reviewed membership; a new native module must receive a
    # fixture mapping instead of being silently accepted by a prefix.
    _NATIVE_NIM + 'labwc-appearance/safe_fs.nim': (
        _APPEARANCE_MATRIX, _APPEARANCE_CORE, _HELP_BUILD, _HELP_RELEASE, _HELP_STORE),
    _NATIVE_NIM + 'labwc-appearance/bounded_json.nim': (
        _APPEARANCE_MATRIX, _APPEARANCE_CORE, _HELP_BUILD, _HELP_CORE, _HELP_CORPUS),
    **{_NATIVE_NIM + 'labwc-appearance/' + name: (_APPEARANCE_MATRIX, _APPEARANCE_CORE)
       for name in (
            'bounded_transport.nim',
            'capture_data.nim',
            'capture_main.nim',
            'catalog_data.nim',
            'cli_main.nim',
            'colors.nim',
            'coordinator.nim',
            'css_colors.nim',
            'cssfile.nim',
            'editor_protocol.nim',
            'editor_view_model.nim',
            'editor_worker.nim',
            'effects.nim',
            'extension_protocol.nim',
            'gtk_editor.nim',
            'installed_data.nim',
            'journal.nim',
            'keyfile.nim',
            'mapping.nim',
            'markup.nim',
            'menu_driver.nim',
            'menu_model.nim',
            'model.nim',
            'palette_css.nim',
            'palette_math.nim',
            'prefs.nim',
            'preset_render.nim',
            'preview.nim',
            'providers.nim',
            'registry.nim',
            'root_appearance.nim',
            'root_dispatch.nim',
            'root_fields.nim',
            'root_main.nim',
            'selection.nim',
            'session_ops.nim',
            'sha256_identity.nim',
            'snapshot.nim',
            'spanedit.nim',
            'structured.nim',
            'theme_plan.nim',
            'wallpaper_account.nim',
            'wallpaper_main.nim',
            'wallpaper_plan.nim',
        )},
    **{_NATIVE_NIM + 'labwc-appearance/' + name: (_APPEARANCE_CORE,)
       for name in (
            'core_test.nim',
            'editor_protocol_test.nim',
            'editor_view_model_test.nim',
            'effects_test.nim',
            'extension_protocol_test.nim',
            'preset_test.nim',
            'wallpaper_account_test.nim',
        )},
    _NATIVE_NIM + 'labwc-appearance/extension_worker.nim': (
        _APPEARANCE_MATRIX,
        _APPEARANCE_SANDBOX + 'test_valid_table_and_absent_libraries',
        _APPEARANCE_SANDBOX + 'test_invalid_inputs_and_resource_bounds',
        _APPEARANCE_SANDBOX + 'test_filter_kills_forbidden_syscalls',
    ),
    _NATIVE_NIM + 'labwc-waybar-events.nim': (_WAYBAR_CASE + 'test_native_dbus_rendered_state_contract',),
    **{_NATIVE_NIM + leaf: (
        _WAYBAR_CASE + 'test_tomat_surface_gtk4_dependency_admission',
        _WAYBAR_CASE + 'test_tomat_surface_production_compiler_and_elf',
        _WAYBAR_CASE + 'test_all_desktop_native_outputs_have_firstboot_admission',
    ) for leaf in ('labwc-tomat-surface.nim', 'tomat_surface_gtk4.c', 'tomat_surface_gtk4.h')},
    _NATIVE_NIM + 'labwc-output-monitor.nim': (_WAYBAR_CASE + 'test_native_drm_monitor_classifies_only_relevant_events',),
    **{_NATIVE_NIM + leaf: (
        _WAYBAR_CASE + 'test_tomat_hook_native_artifact',
        _WAYBAR_CASE + 'test_all_desktop_native_outputs_have_firstboot_admission',
    ) for leaf in ('labwc-tomat-hook.nim', 'tomat_hook_toml.cpp')},
    _NATIVE_NIM + 'labwc-tomat-watch.nim': (_WAYBAR_CASE + 'test_native_tomat_status_format',),
    _NATIVE_NIM + 'labwc-tomat-overlay.nim': (
        _WAYBAR_CASE + 'test_tomat_overlay_native_artifact',
        _WAYBAR_CASE + 'test_all_desktop_native_outputs_have_firstboot_admission',
    ),
    _NATIVE_NIM + 'labwc-wallpaper-supervisor.nim': (_WAYBAR_CASE + 'test_native_wallpaper_supervisor_lifecycle',),
    _NATIVE_NIM + 'labwc-panel-run.nim': (_WAYBAR_CASE + 'test_native_panel_supervisor_preserves_diagnostics_and_child_status',),
    _NATIVE_NIM + 'labwc-greeter-client.nim': (
        _WAYBAR_CASE + 'test_native_greeter_supervisor_advisory_helpers_and_exact_handoff',
        _WAYBAR_CASE + 'test_native_greeter_session_owns_compositor_and_private_tree',),
    **{_NATIVE_NIM + 'hardware/' + name: (
        'test_native_hardware_core_20261206.NativeHardwareCore.test_pure_transactions_and_arbitration',
        'test_native_hardware_core_20261206.NativeHardwareCore.test_entrypoint_builds_and_invalid_arguments',
        'test_native_hardware_core_20261206.NativeHardwareCore.test_native_install_manifest_admission',
        'test_native_hardware_regressions_20261207.NativeHardwareRegressions',)
       for name in ('selection.nim', 'transaction.nim', 'state_store.nim', 'capability.nim',
                    'intel_backend.nim', 'nvidia_backend.nim', 'nvidia_smi.nim', 'system_state.nim',
                    'policy_owner.nim', 'nvidia_policy.nim', 'profile_policy.nim',
                    'broker_protocol.nim', 'worker.nim', 'child_runner.nim', 'root_guard.nim', 'privileged_main.nim', 'broker_owner.nim', 'local_socket.nim', 'broker_loop.nim', 'broker_main.nim', 'client_report.nim', 'client_menu.nim', 'client_main.nim', 'installer_policy.nim', 'installer_plan.nim', 'installer_main.nim', 'core_fixture.nim', 'regression_fixture.nim')},
    _NATIVE_NIM + 'hardware-tuning-lease-wait.nim': (
        _WAYBAR_CASE + 'test_native_hardware_lease_waiter_holds_connection_and_closes_extra_fds',),
    _NATIVE_NIM + 'fuzzel-frontend.nim': (
        'test_native_menu_frontends_20261205.NativeFuzzelFrontendFixtures.test_literal_settings_parity',
        'test_native_menu_frontends_20261205.NativeFuzzelFrontendFixtures.test_profile_and_picker_parity',
        'test_native_menu_frontends_20261205.NativeFuzzelFrontendFixtures.test_existing_ini_font_changes_apply_without_recompilation',
        'test_native_menu_frontends_20261205.FuzzelIniFixtures.test_native_fuzzel_accepts_rendered_font_option',
        'test_native_menu_frontends_20261205.NativeFuzzelFrontendFixtures.test_invalid_configuration_and_picker_input',
        'test_native_menu_frontends_20261205.NativeFuzzelFrontendFixtures.test_frontend_rejects_configuration_check_before_picker',
        'test_native_menu_frontends_20261205.NativeFuzzelFrontendFixtures.test_native_frontend_lifecycle_and_topology_cache',),
    _NATIVE_NIM + 'labwc-fuzzel-supervisor.nim': tuple(
        'test_fuzzel_native_20261205.NativeFuzzelFixture.' + name for name in (
            'test_native_fuzzel_preserves_selection_and_status_protocols',
            'test_prepared_state_cannot_dispatch_development_check',
            'test_native_fuzzel_bounds_diagnostics_and_inherited_writers',
            'test_native_fuzzel_owns_exact_child_and_lock_until_cancellation',
            'test_native_fuzzel_rejects_nonregular_prepared_input')),
    _NATIVE_NIM + 'desktop-picker-runtime.nim': (
        _WAYBAR_CASE + 'test_desktop_session_supervisor_production_compiler',
        'test_native_hardware_core_20261206.NativeHardwareCore.test_entrypoint_builds_and_invalid_arguments',
        'test_native_menu_frontends_20261205.NativeMainUiFixtures.test_transport_bounds_and_cancellation',
        'test_native_menu_frontends_20261205.NativeMainUiFixtures.test_quiet_child_reaping_does_not_depend_on_pipe_readiness',
        'test_native_menu_frontends_20261205.NativeMainUiFixtures.test_successful_selection_requires_complete_pipe_delivery',
        'test_native_menu_frontends_20261205.NativeFuzzelFrontendFixtures.test_native_frontend_lifecycle_and_topology_cache',),
    _NATIVE_NIM + 'labwc-main-ui.nim': (
        'test_native_menu_frontends_20261205.NativeMainUiFixtures.test_presentation_matches_reference',
        'test_native_menu_frontends_20261205.NativeMainUiFixtures.test_navigation_exact_selection_and_dismissal',
        'test_native_menu_frontends_20261205.NativeMainUiFixtures.test_native_navigation_lease_prevents_marker_overwrite',
        'test_categorized_menu.MenuUnitTests.test_reference_navigation_lease_rejects_overlap_and_unsafe_aliases',),
    _NATIVE_NIM + 'labwc-main-catalog.nim': (
        'test_categorized_menu.RealGioSemanticTests.test_native_catalog_matches_reference_gio_metadata_and_actions',
        'test_categorized_menu.RealGioSemanticTests.test_native_launch_uses_effective_id_and_revalidates_action_without_retry',),
    _NATIVE_NIM + 'timeshift-retention.nim': tuple(
        'test_timeshift_native_20261205.NativeTimeshiftFixture.' + name for name in (
            'test_native_retention_matches_independent_tag_allowances',
            'test_native_retention_rejects_invalid_masks_and_limits',
            'test_native_listing_matches_reference_and_rejects_duplicate_records',
            'test_perl_retention_dispatch_preserves_protection_and_reference_parity')),
    _NATIVE_NIM + 'zram-config.nim': tuple(
        'test_zram_config_boundaries_20261205.ZramConfigBoundaries.' + name for name in (
            'test_policy_parser_preserves_literal_values_and_rejects_duplicate_or_oversized_data',
            'test_setup_assignments_are_literal_bounded_and_keep_enable_semantics',
            'test_numeric_contracts_are_exact_and_reject_overflow',
            'test_both_config_readers_reject_aliases_fifos_and_writable_files',
            'test_native_policy_rejects_missing_required_keys_and_state_collisions')) + (
        'test_dynamic_storage_sizing_20260921.LogicalPolicyTests.test_all_rendered_profiles_pass_the_real_policy_validator',
        'test_dynamic_storage_sizing_20260921.LogicalPolicyTests.test_logical_percentage_accepts_bounded_multiples_but_other_percentages_do_not',
        'test_profile_zram_review_20260921.LoggerAndPressureReviewTests.test_logger_info_default_bounded_normalization_and_error_state',
    ),
    _NATIVE_NIM + 'zram-controller.nim': (
        'test_zram_executables_20261205.NativeZramExecutables.test_native_controller_and_client_policy_protocol_and_signals',
        'test_zram_executables_20261205.NativeZramExecutables.test_native_disabled_controller_never_acquires_runtime_authority'),
    _NATIVE_NIM + 'zram-controller-owner.nim': (
        'test_zram_executables_20261205.NativeZramExecutables.test_native_controller_and_client_policy_protocol_and_signals',) + (
        'test_zram_lifecycle_handoff.ZramLifecycleHandoffTests.test_control_requests_require_one_complete_bounded_frame',
        'test_zram_lifecycle_handoff.ZramLifecycleHandoffTests.test_lock_rejects_nonregular_or_shared_inode',
    ),
    _NATIVE_NIM + 'zram-maintenance.nim': (
        'test_zram_executables_20261205.NativeZramExecutables.test_native_controller_and_client_policy_protocol_and_signals',) + (
        'test_io_psi_review_20260921.IOParserTests.test_low_and_exact_threshold_samples',
        'test_io_psi_review_20260921.IOParserTests.test_bad_samples_are_conservative_not_fatal',
        'test_io_psi_review_20260921.IOTuningTests.test_paired_queue_sampling_deduplicates_device_aliases_and_resamples',
        'test_profile_zram_review_20260921.SysfsBudgetReviewTests.test_trigger_audits_observed_4k_deltas_and_memory',
        'test_profile_zram_review_20260921.SysfsBudgetReviewTests.test_dry_run_does_not_touch_sysfs_or_budget_date',
        'test_profile_zram_review_20260921.LoggerAndPressureReviewTests.test_pressure_bypasses_idle_fill_gate_and_avoids_second_full_scan',
        'test_zram_lifecycle_handoff.ZramLifecycleHandoffTests.test_block_state_limits_preserve_config_order_and_runtime_ceiling',
    ),
    _NATIVE_NIM + 'zram-client.nim': (
        'test_zram_executables_20261205.NativeZramExecutables.test_native_controller_and_client_policy_protocol_and_signals',
        'test_zram_executables_20261205.NativeZramExecutables.test_native_client_refuses_nonproduction_kernel_roots'),
    _NATIVE_NIM + 'zram-storage.nim': (
        'test_zram_executables_20261205.NativeZramExecutables.test_native_storage_rejects_unproven_policy_before_device_access',) + (
        'test_zram_lifecycle_handoff.ZramLifecycleHandoffTests.test_identity_survives_nvme_renumbering_but_not_changed_ownership',
    ),
    _NATIVE_NIM + 'zram-setup-owner.nim': (
        'test_zram_executables_20261205.NativeZramExecutables.test_native_setup_sizing_health_and_argument_admission',) + (
        'test_zram_lifecycle_handoff.ZramLifecycleHandoffTests.test_only_confirmed_blank_probe_can_publish_identity',
        'test_zram_lifecycle_handoff.ZramLifecycleHandoffTests.test_fresh_secondary_slots_are_configured_and_rejected_slots_skip_parameters',
        'test_zram_lifecycle_handoff.ZramLifecycleHandoffTests.test_lifecycle_status_is_not_perl_boolean',
        'test_process_capture.ProcessCaptureTests.test_native_zram_setup_child_status_and_streams',
    ),
    _NATIVE_NIM + 'zram-native.nim': tuple(_ZRAM_CASE + name for name in (
        'test_fixed_point_and_missing_pressure', 'test_io_sample_rejects_malformed_and_duplicate_records',
        'test_ambiguous_pressure_and_vmstat_are_never_valid_admission_evidence',
        'test_scan_classification_and_range_limits', 'test_scan_eof_limit_and_error_distinctions',
        'test_block_state_bad_records_cannot_authorize_targeted_writeback',
        'test_vmstat_aliases_and_missing_required_counter', 'test_nofollow_and_bounded_input',
        'test_batched_pressure_is_fresh_and_disabled_resources_are_not_read',
        'test_direct_attribute_distinguishes_empty_missing_and_oversized',
        'test_allocator_table_requires_complete_device_accounting',
        'test_batched_sysfs_stats_and_trigger_counters_preserve_reference_semantics',
        'test_native_batched_adapters_match_scalar_expectations',
        'test_native_scalar_batches_and_padded_fill_gate_match_reference',
        'test_native_reject_unsigned_counter_overflow')) + (
        'test_zram_lifecycle_handoff.ZramLifecycleHandoffTests.test_block_state_capability_does_not_read_large_stream_as_scalar',
        'test_zram_lifecycle_handoff.ZramLifecycleHandoffTests.test_einval_defers_only_rejected_selector_across_changing_page_budgets',
        'test_zram_lifecycle_handoff.ZramLifecycleHandoffTests.test_stats_parser_keeps_padded_kernel_field_positions',
        'test_zram_lifecycle_handoff.ZramLifecycleHandoffTests.test_runtime_budget_preserves_kernel_ceiling_and_charges_reset_writes',
    ),
    _NATIVE_RUNTIME + 'libexec/desktop/labwc-waybar-launcher-state': (
        _LUA_CASE + 'LauncherState.test_marker_protocol_and_no_follow_behavior',),
    _NATIVE_RUNTIME + 'libexec/desktop/labwc-window-switcher': (
        _SWITCHER_CASE + 'test_private_parent_accepts_compositor_socket_permissions',
        _SWITCHER_CASE + 'test_unsafe_runtime_or_endpoint_never_reaches_key_dispatch'),
    _NATIVE_RUNTIME + 'bin/desktop/labwc-power-settings': (
        _LUA_CASE + 'PowerDispatcher.test_fixed_argv_with_inert_backends',),
    _NATIVE_RUNTIME + 'bin/desktop/labwc-power-menu': (
        'test_menu_apparmor_integration_20260919.PickerFailureTests.test_native_power_picker_protocol',),
    _NATIVE_RUNTIME + 'bin/desktop/labwc-help': (
        _LUA_CASE + 'HelpLauncher.test_fixed_help_launch_and_topic_validation',),
    _NATIVE_RUNTIME + 'libexec/desktop/labwc-wayscriber-config': (
        _LUA_CASE + 'WayscriberConfig.test_config_editor_identity_metadata_and_fixed_argv',),
    _NATIVE_RUNTIME + 'bin/desktop/satty': (
        _LUA_CASE + 'SattyLauncher.test_private_loader_metadata_and_exact_argv',),
    _NATIVE_RUNTIME + 'bin/desktop/labwc-run': (
        _LUA_CASE + 'ApplicationLauncher.test_rendered_launcher_config_exec_and_guard',),
    _NATIVE_NIM + 'podman-devops-crun.nim': (
        'test_podman_incus_redesign.OCICgroupAdapterTests.test_native_oci_adapter_preserves_document_bytes_and_descriptor_abi',),
    _NATIVE_NIM + 'application-log-supervisor.nim': (
        _HELP_CAPTURE,
        'test_managed_logging_r3.ApplicationCaptureTests.test_native_application_capture_variants',),
    _NATIVE_NIM + 'ipc/dbus_proxy.nim': (
        'test_dbus_proxy_review_20261026.NativeDbusProxyTests.test_native_filtered_proxy_exec_preserves_direct_child_and_lifecycle',
        'test_log_followup_20260915.TutaLiveProxyTests.test_real_proxy_allows_only_the_configured_tray_name',),
    _NATIVE_NIM + 'entrypoints/dbus_proxy_start.nim': (
        _MANAGED_BUILD,
        'test_dbus_proxy_review_20261026.NativeDbusProxyTests.test_native_filtered_proxy_exec_preserves_direct_child_and_lifecycle',),
    _NATIVE_NIM + 'core/child_process.nim': (
        'test_primary_gpg_launch_gate.NativeCredentialGateTests.test_native_credential_transaction_and_exact_unit_cleanup',),
    _NATIVE_NIM + 'session/credential_gate.nim': (
        'test_primary_gpg_launch_gate.NativeCredentialGateTests.test_native_credential_transaction_and_exact_unit_cleanup',),
    _NATIVE_NIM + 'entrypoints/credential_gate.nim': (
        _MANAGED_BUILD,
        'test_primary_gpg_launch_gate.NativeCredentialGateTests.test_native_credential_transaction_and_exact_unit_cleanup',),
    _NATIVE_NIM + 'core/descriptors.nim': (
        'test_kernel_veth_networking.SupervisorTests.test_native_gate_authorization_signal_mask_and_literal_argv',
        'test_kernel_veth_networking.SupervisorTests.test_native_temporary_mount_and_environment_construction',),
    _NATIVE_NIM + 'core/process.nim': (
        'test_kernel_veth_networking.SupervisorTests.test_native_gate_authorization_signal_mask_and_literal_argv',
        'test_kernel_veth_networking.DesktopLaunchTests.test_native_configured_payload_replaces_environment_without_interpreter',),
    _NATIVE_NIM + 'core/environment.nim': (
        'test_kernel_veth_networking.DesktopLaunchTests.test_native_configured_payload_replaces_environment_without_interpreter',),
    _NATIVE_NIM + 'entrypoints/payload_gate.nim': (
        _MANAGED_BUILD,
        'test_kernel_veth_networking.SupervisorTests.test_real_startup_gate_rejects_eof_and_preserves_literal_arguments',
        'test_kernel_veth_networking.SupervisorTests.test_native_gate_authorization_signal_mask_and_literal_argv',
        'test_kernel_veth_networking.SupervisorTests.test_native_sealed_sandbox_command_admission',
        'test_kernel_veth_networking.SupervisorTests.test_native_temporary_mount_and_environment_construction',
        'test_kernel_veth_networking.SupervisorTests.test_temporary_parent_passes_private_plan_and_closes_descriptor',),
    _NATIVE_NIM + 'core/sandbox_process.nim': (
        'test_kernel_veth_networking.SupervisorTests.test_native_named_parent_contract_and_owned_child_retirement',
        'test_compat_lifecycle_ipc.RuntimeLifecycleTests.test_owned_read_buffers_preserve_prefix_and_eof',),
    _NATIVE_NIM + 'ipc/dbus_lifecycle.nim': (
        'test_kernel_veth_networking.SupervisorTests.test_native_proxy_owner_parallel_readiness_and_bounded_retirement',),
    _NATIVE_NIM + 'entrypoints/private_xwayland.nim': (_MANAGED_BUILD,),
    _NATIVE_NIM + 'application/persistent_resources.nim': (
        'test_native_application_capabilities.NativeApplicationCapabilities.test_persistent_resource_policy_uses_literal_profiles',
        'test_kernel_veth_networking.SupervisorTests.test_native_persistent_resource_discovery_and_creation',),
    _NATIVE_NIM + 'session/dispatch.nim': (
        _HELP_CORE,
        'test_installed_failures_20260911.NativeSessionBusTests.test_native_transient_session_dispatch_contract',),
    _NATIVE_NIM + 'entrypoints/session_dispatch.nim': (
        _MANAGED_BUILD,
        'test_installed_failures_20260911.NativeSessionBusTests.test_native_transient_session_dispatch_contract',),
    _NATIVE_NIM + 'session/discovery.nim': (
        'test_installed_failures_20260911.NativeSessionBusTests.test_native_transient_session_dispatch_contract',
        'test_installed_failures_20260911.NativeSessionBusTests.test_native_activation_discovery_contract',),
    _NATIVE_NIM + 'entrypoints/session_discover.nim': (
        _MANAGED_BUILD,
        'test_installed_failures_20260911.NativeSessionBusTests.test_native_activation_discovery_contract',),
    _NATIVE_NIM + 'session/account.nim': (
        _HELP_CORE, _HELP_BUILD,
        'test_installed_failures_20260911.NativeSessionBusTests.test_native_transient_session_dispatch_contract',
        'test_kernel_veth_networking.SupervisorTests.test_native_named_parent_contract_and_owned_child_retirement',
        'test_kernel_veth_networking.DesktopLaunchTests.test_configured_native_supervisor_fixed_scope',
        'test_installed_failures_20260911.NativeSessionBusTests.test_native_activation_discovery_contract',),
    _NATIVE_NIM + 'application/configured_scope.nim': (
        'test_kernel_veth_networking.DesktopLaunchTests.test_configured_native_supervisor_fixed_scope',),
    _NATIVE_NIM + 'entrypoints/configured_supervisor.nim': (
        _MANAGED_BUILD,
        'test_kernel_veth_networking.DesktopLaunchTests.test_configured_native_supervisor_fixed_scope',),
    _NATIVE_NIM + 'application/supervisor.nim': (
        _WAYBAR_CASE + 'test_native_pkgconfig_inventory_and_invocation_cache',
        'test_kernel_veth_networking.DesktopLaunchTests.test_configured_native_supervisor_fixed_scope',
        'test_kernel_veth_networking.SupervisorTests.test_native_named_parent_contract_and_owned_child_retirement',
        'test_kernel_veth_networking.SupervisorTests.test_native_proxy_owner_parallel_readiness_and_bounded_retirement',
        'test_kernel_veth_networking.SupervisorTests.test_native_parent_handoff_keeps_resource_owner_and_closes_descriptors',),
    _NATIVE_NIM + 'entrypoints/sandbox_supervisor.nim': (
        _MANAGED_BUILD,
        'test_kernel_veth_networking.SupervisorTests.test_native_named_parent_contract_and_owned_child_retirement',),
    _NATIVE_NIM + 'application/sandbox_command.nim': (
        'test_kernel_veth_networking.SupervisorTests.test_native_sealed_sandbox_command_admission',
        'test_kernel_veth_networking.SupervisorTests.test_named_supervisor_seals_and_closes_argument_descriptor',
        'test_kernel_veth_networking.SupervisorTests.test_native_temporary_mount_and_environment_construction',),
    _NATIVE_NIM + 'entrypoints/configured_payload.nim': (
        _MANAGED_BUILD,
        'test_kernel_veth_networking.DesktopLaunchTests.test_native_configured_payload_replaces_environment_without_interpreter',),
    _NATIVE_NIM + 'adapters/ozone.nim': (
        'test_kernel_veth_networking.SupervisorTests.test_native_family_argument_parity_for_existing_browser_and_electron_profiles',),
    _NATIVE_NIM + 'adapters/chromium.nim': (
        'test_kernel_veth_networking.SupervisorTests.test_native_family_argument_parity_for_existing_browser_and_electron_profiles',),
    _NATIVE_NIM + 'adapters/electron.nim': (
        'test_kernel_veth_networking.SupervisorTests.test_native_family_argument_parity_for_existing_browser_and_electron_profiles',),
    _NATIVE_NIM + 'adapters/family_arguments.nim': (
        _MANAGED_POLICY, _MANAGED_DATA_ONLY,
        'test_kernel_veth_networking.SupervisorTests.test_native_family_argument_parity_for_existing_browser_and_electron_profiles',),
    _NATIVE_NIM + 'application/sandbox_admission.nim': (
        'test_kernel_veth_networking.SupervisorTests.test_real_startup_gate_rejects_eof_and_preserves_literal_arguments',
        'test_kernel_veth_networking.SupervisorTests.test_native_named_gate_rejects_scope_backend_network_and_payload_drift',),
    _NATIVE_NIM + 'application/capabilities.nim': (
        _MANAGED_POLICY, _MANAGED_DATA_ONLY,
        'test_native_application_capabilities.NativeApplicationProduction.test_native_scope_and_mode_plans',),
    _NATIVE_NIM + 'application/launch_plan.nim': (
        _MANAGED_POLICY, _MANAGED_DATA_ONLY,
        'test_native_application_capabilities.NativeApplicationProduction.test_native_scope_and_mode_plans',
        'test_native_application_capabilities.NativeApplicationCapabilities.test_literal_catalog_and_native_membership',
        'test_native_application_capabilities.NativeApplicationCapabilities.test_no_lua_execution_or_capability_escalation',),
    _NATIVE_NIM + 'core/serialization.nim': (
        'test_installed_failures_20260911.NativeSessionBusTests.test_native_transient_session_dispatch_contract',
        'test_kernel_veth_networking.PodmanAdapterTests.test_native_policy_differential',
        'test_kernel_veth_networking.PodmanAdapterTests.test_native_input_manifest_fingerprints_every_required_module',),
    _NATIVE_NIM + 'core/deadlines.nim': (
        'test_kernel_veth_networking.PodmanAdapterTests.test_native_acquisition_worker_contract',
        'test_kernel_veth_networking.PodmanAdapterTests.test_native_input_manifest_fingerprints_every_required_module',),
    _NATIVE_NIM + 'security/trusted_paths.nim': (
        'test_installed_failures_20260911.NativeSessionBusTests.test_native_transient_session_dispatch_contract',
        'test_kernel_veth_networking.DesktopLaunchTests.test_native_configured_payload_replaces_environment_without_interpreter',
        'test_kernel_veth_networking.PodmanAdapterTests.test_native_acquisition_worker_contract',
        'test_kernel_veth_networking.PodmanAdapterTests.test_native_input_manifest_fingerprints_every_required_module',),
    _NATIVE_NIM + 'ipc/seqpacket.nim': (
        'test_kernel_veth_networking.PodmanAdapterTests.test_native_acquisition_worker_contract',
        'test_kernel_veth_networking.PodmanAdapterTests.test_native_input_manifest_fingerprints_every_required_module',),
    _NATIVE_NIM + 'networking/policy.nim': (
        'test_kernel_veth_networking.PodmanAdapterTests.test_native_policy_differential',
        'test_kernel_veth_networking.PodmanAdapterTests.test_native_input_manifest_fingerprints_every_required_module',),
    _NATIVE_NIM + 'hardware/gpu_selection.nim': (
        'test_installed_failures_20260911.NativeSessionBusTests.test_native_transient_session_dispatch_contract',
        'test_native_gpu_selection_20261025.NativeGPUSelection.test_native_gpu_discovery_contract',),
    _NATIVE_NIM + 'entrypoints/gpu_select.nim': (
        _MANAGED_BUILD,
        'test_native_gpu_selection_20261025.NativeGPUSelection.test_native_gpu_executable_admission',
        'test_native_gpu_selection_20261025.NativeGPUSelection.test_native_gpu_discovery_contract',
        'test_native_gpu_selection_20261025.NativeGPUSelection.test_native_parent_admission_rejects_bad_packets_and_never_falls_back',),
    _NATIVE_NIM + 'entrypoints/managed_lease.nim': (
        _MANAGED_BUILD,
        'test_kernel_veth_networking.PodmanAdapterTests.test_native_managed_lease_worker_handoff',
        'test_kernel_veth_networking.LeaseRecoveryTests.test_native_lease_handoff_adopts_only_one_noninheritable_socket',
        'test_kernel_veth_networking.LeaseRecoveryTests.test_native_lease_reconnect_keeps_retained_identity_and_uses_same_constructor',
        'test_kernel_veth_networking.LeaseRecoveryTests.test_native_recovery_cancellation_closes_worker_before_namespace',
        'test_kernel_veth_networking.LeaseRecoveryTests.test_native_recovery_does_not_retry_an_unreaped_worker',
        'test_kernel_veth_networking.SupervisorTests.test_payload_exit_during_native_reconnect_does_not_wait_for_worker',
        'test_kernel_veth_networking.SupervisorTests.test_named_supervisor_requires_native_lease_without_legacy_fallback',
        'test_kernel_veth_networking.SupervisorTests.test_required_proxy_exit_wakes_named_payload_wait_even_when_offline',
        'test_kernel_veth_networking.SupervisorTests.test_required_proxy_failure_before_release_keeps_payload_blocked',),
    _NATIVE_NIM + 'app-veth-podman-acquire.nim': (
        _MANAGED_BUILD,
        'test_kernel_veth_networking.PodmanAdapterTests.test_native_acquisition_worker_contract',
        'test_kernel_veth_networking.PodmanAdapterTests.test_native_policy_differential',
        'test_kernel_veth_networking.PodmanAdapterTests.test_native_input_manifest_fingerprints_every_required_module',),
    _NATIVE_NIM + 'app-veth-podman.nim': (
        'test_kernel_veth_networking.PodmanAdapterTests.test_native_descriptor_handoff_and_bounded_readiness',
        'test_kernel_veth_networking.InstallationTests.test_podman_adapter_and_import_are_staged_before_offline_setup_on_a_fresh_target',),
    _NATIVE_NIM + 'hardware-tuning-power-profiles.nim': (
        'test_hardware_tuning_profiles_20261024.NativePowerProfiles.test_native_broker_contract_and_admission',),
    _NATIVE_NIM + 'labwc-gvfs-volume-monitor.nim': (
        'test_thunar_native_drive_actions.PrivateBusTests.test_native_wire_contract_and_private_bus_removal',),
    _NATIVE_NIM + 'filen-sync-supervisor.nim': tuple(
        'test_filen_sync_20261017.RuntimeOutputTests.' + name for name in (
            'test_native_filen_monitor_handoff_and_bounded_stream',
            'test_retired_external_handoff_is_rejected')),
    _NATIVE_NIM + 'filen/bootstrap.nim': tuple(
        'test_filen_sync_20261017.RuntimeOutputTests.' + name for name in (
            'test_native_filen_monitor_handoff_and_bounded_stream',
            'test_native_credentials_reject_nonprivate_modes_and_links',
            'test_native_credential_directory_and_environment_are_fixed')),
    _NATIVE_NIM + 'codex-app-server-wait-ready.nim': (
        'test_codex_power_20260926.BackendReadinessTests.test_native_socket_readiness_and_protected_alias',),
    _NATIVE_NIM + 'entrypoints/torrent_launcher.nim': (_MANAGED_BUILD,),
    _NATIVE_NIM + 'application/torrent_session.nim': (_MANAGED_BUILD,),
    _NATIVE_NIM + 'labwc-qbittorrent-storage.nim': (
        'test_compz_qbittorrent_followup.TorrentIntegrationTests.test_native_imports_are_bounded_content_addressed_and_no_follow',
        'test_compz_qbittorrent_followup.TorrentIntegrationTests.test_copy_is_atomic_and_restores_private_permissions',
        'test_compz_qbittorrent_followup.TorrentIntegrationTests.test_copy_rejects_unsafe_profile_destinations',
        'test_compz_qbittorrent_followup.TorrentIntegrationTests.test_storage_left_on_run_fails_without_creating_a_home_fallback',
    ),
    _NATIVE_NIM + 'application/private_display.nim': (_MANAGED_BUILD,),
    _NATIVE_NIM + 'output-wayland.nim': (
        'test_native_output_transport_20261205.NativeOutputTransport.test_generation_and_complete_plan_admission',
        'test_native_output_transport_20261205.NativeOutputTransport.test_native_transaction_planning_idle_roundtrip_and_missing_head',),
    _NATIVE_NIM + 'labwc-output-engine.nim': (
        'test_native_output_transport_20261205.NativeOutputTransport.test_composed_native_engine_cli_and_read_only_menu_admission',
        'test_native_output_transport_20261205.NativeOutputPublication.test_native_output_has_one_publication_owner_and_exact_confinement',),
    _NATIVE_NIM + 'output-workspace.nim': (
        'test_native_output_transport_20261205.NativeOutputTransport.test_native_workspace_edit_preserves_unrelated_xml_and_recovery',),
    _NATIVE_NIM + 'output-state.nim': (
        'test_native_output_transport_20261205.NativeOutputTransport.test_native_state_lock_and_atomic_private_state',),
    _NATIVE_NIM + 'output-transaction.nim': (
        'test_native_output_transport_20261205.NativeOutputTransport.test_native_transaction_planning_idle_roundtrip_and_missing_head',),
    _NATIVE_NIM + 'labwc-greeter-power.nim': (
        'test_greeter_power_followup_20260922.WiringTests.test_native_confirmation_and_gtk_abi_without_power_or_display',),
    _NATIVE_NIM + 'labwc-session-supervisor.nim': (
        _WAYBAR_CASE + 'test_desktop_session_supervisor_production_compiler',
        'test_session_reliability_20260921.AtomicKMS.test_native_session_contract_and_lifetime',),
    _NATIVE_NIM + 'labwc-maintenance-menu.nim': (
        'test_menu_apparmor_integration_20260919.ActionContractTests.test_native_maintenance_catalog_and_fixed_recovery_route',),
    _NATIVE_NIM + 'labwc-network-control-menu.nim': (
        'test_menu_apparmor_integration_20260919.ActionContractTests.test_native_account_and_network_routes_use_closed_pickers',),
    _NATIVE_NIM + 'labwc-users-groups-menu.nim': (
        'test_menu_apparmor_integration_20260919.ActionContractTests.test_native_account_and_network_routes_use_closed_pickers',),
    _NATIVE_NIM + 'labwc-computer-management.nim': (
        'test_management_hardware_visibility.HardwareVisibilityTests.test_native_catalog_and_navigation_use_authored_routes',),
}


# Advisory per-file behavioral evidence, separate from syntax and mandatory
# native acceptance. Each mapping names a directly exercised contract; a
# passing subset is not proof of exhaustive behavior or installed enforcement.
RUNTIME_FIXTURE_CASES = {
    _NATIVE_RUNTIME + 'bin/desktop/labwc-keyboard-layout.tmpl': tuple(
        'test_power_keyboard_20260913.KeyboardTests.' + name for name in (
            'test_repeated_clicks_alternate_and_refresh_only_after_reconfigure',
            'test_overlapping_clicks_are_queued_not_discarded',
            'test_reconfigure_failure_rolls_back_without_success_refresh',
            'test_set_and_cli_toggle_share_the_completion_path',
            'test_offline_set_does_not_try_to_refresh_a_desktop',
            'test_status_is_read_only_and_rejects_unsafe_state',
            'test_status_rejects_hardlinks_special_files_and_unbounded_input',
            'test_keyboard_lock_rejects_replaced_inode_after_flock')),
    **{source: cases for source, cases in NATIVE_CASES.items()
       if source.startswith(_NATIVE_RUNTIME)},
    'd-i/debian/tests/fixtures/waybar-popup-legacy-oracle.py': (
        'test_waybar_button_runtime_20261027.PopupIdentityFixtures.test_popup_data_is_bounded_and_reads_the_current_file',
        'test_waybar_button_runtime_20261027.PopupIdentityFixtures.test_popdown_clears_exact_marker_but_waits_for_one_child_result',
        'test_waybar_button_runtime_20261027.PopupIdentityFixtures.test_dismissal_and_marker_failure_have_distinct_results',
        'test_waybar_button_runtime_20261027.PopupIdentityFixtures.test_gtk_deactivation_before_activation_does_not_discard_action',
        'test_waybar_button_runtime_20261027.PopupIdentityFixtures.test_menu_grab_routes_anchor_click_through_its_release',
    ),
    _NATIVE_RUNTIME + 'libexec/desktop/podman-devops-host': (
        'test_podman_incus_redesign.AtomicHostFileTests.test_atomic_write_is_private_and_idempotent',
        'test_podman_incus_redesign.AtomicHostFileTests.test_interrupted_replace_preserves_old_file',
    ),
    _NATIVE_RUNTIME + 'libexec/desktop/podman-devops-crun': (
        'test_podman_incus_redesign.OCICgroupAdapterTests.test_missing_path_changes_only_cgroups_path_and_execs_native_runtime',
        'test_podman_incus_redesign.OCICgroupAdapterTests.test_unsafe_bundle_and_config_are_rejected_without_writes',
    ),
    _NATIVE_RUNTIME + 'libexec/desktop/podman-devops-client': (
        'test_podman_incus_redesign.ClientTests.test_argv_is_preserved_without_shell_evaluation',
        'test_podman_incus_redesign.ClientTests.test_common_endpoint_overrides_are_refused',
        'test_podman_incus_redesign.ClientTests.test_native_client_handoff_and_socket_admission',
    ),
    _NATIVE_RUNTIME + 'bin/desktop/labwc-podman-menu': (
        'test_podman_incus_redesign.FuzzelTests.test_menu_rejects_freeform_selection',
        'test_podman_incus_redesign.FuzzelTests.test_cancel_does_not_confirm',
    ),
    _NATIVE_RUNTIME + 'libexec/common/incus-host': (
        'test_podman_incus_redesign.IncusReconciliationTests.test_empty_host_is_initialized_and_rerun_is_noop',
        'test_podman_incus_redesign.IncusReconciliationTests.test_remote_api_is_not_adopted',
    ),
    _NATIVE_RUNTIME + 'libexec/desktop/home-arpa-proxy': (
        'test_home_arpa_proxy.HomeArpaProxyTests.test_default_routes_never_proxy_to_unverified_backend',
        'test_home_arpa_proxy.HomeArpaProxyTests.test_reject_injection_arbitrary_endpoints_and_premature_management',
    ),
    _NATIVE_RUNTIME + 'lib/desktop/python3/dist-packages/podman_home_arpa.py': (
        'test_home_arpa_proxy.HomeArpaProxyTests.test_management_auth_and_csrf_contract',
        'test_home_arpa_proxy.HomeArpaProxyTests.test_management_inventory_resource_and_authentication_limits',
    ),
    _NATIVE_RUNTIME + 'bin/desktop/home-arpa-accept': (
        'test_home_arpa_proxy.HomeArpaProxyTests.test_wss_probe_checks_standard_handshake_and_masking',
    ),
    _NATIVE_RUNTIME + 'bin/desktop/home-arpa-route': (
        'test_home_arpa_proxy.HomeArpaProxyTests.test_route_registration_uses_only_exact_loopback_publication',
    ),
    _NATIVE_RUNTIME + 'libexec/desktop/obsidian-git-sync.py': (
        'test_obsidian_git_sync.VaultSyncTests.test_new_notes_and_deletions_commit_and_forward_atomically',
        'test_obsidian_git_sync.VaultSyncTests.test_failed_atomic_push_preserves_local_commit_for_retry',
    ),
    _NATIVE_RUNTIME + 'libexec/common/aptly-publishing': (
        'test_aptly_publication.AptlyPublicReleaseTests.test_fetch_rejects_redirects_and_oversized_releases',
        'test_aptly_publication.AptlyReceiptTests.test_unresolved_receipt_blocks_another_mutation_and_remains_private',
    ),
    _NATIVE_RUNTIME + 'libexec/common/obs-publishing': (
        'test_aptly_publication.AptlyReceiptTests.test_fifo_and_hardlinked_private_inputs_are_rejected_before_reading',
    ),
    _NATIVE_RUNTIME + 'lib/common/python3/dist-packages/key_manager/core.py': (
        'test_key_manager_lifecycle_20261014.BundlePublicationRecoveryTests.test_directory_sync_failure_after_commit_recovers_all_attempted_members',
        'test_key_manager_lifecycle_20261014.CommandCleanupTests.test_spawn_failure_restores_terminal_and_handler',
    ),
    _NATIVE_RUNTIME + 'lib/common/python3/dist-packages/key_manager/gpg.py': (
        'test_key_manager_lifecycle_20261014.GPGExpiryTests.test_primary_and_expired_subkeys_change_without_revoked_subkeys',
        'test_key_manager_lifecycle_20261014.GPGExpiryTests.test_invalid_subkey_fingerprint_fails_before_any_mutation',
    ),
    _NATIVE_RUNTIME + 'lib/common/python3/dist-packages/key_manager/tls.py': (
        'test_key_manager_lifecycle_20261014.TLSTraditionalExportTests.test_imported_rsa2048_and_ec_export_but_eddsa_is_rejected',
    ),
    _NATIVE_RUNTIME + 'libexec/desktop/labwc-wlsunset': (
        'test_wlsunset.ConfigFileTests.test_fifo_is_rejected_without_blocking',
        'test_wlsunset.LifecycleTests.test_repeated_starts_are_singleton',
        'test_wlsunset.LockTests.test_concurrent_operation_cannot_acquire_lock',
    ),
    _NATIVE_RUNTIME + 'sbin/common/nvme-pcie-status': (
        'test_nvme_link_idle_20260927.NVMeStatusTests.test_compatibility_fields_share_one_observation_and_next_snapshot_is_fresh',
        'test_nvme_link_idle_20260927.NVMeStatusTests.test_attribute_symlink_is_not_followed',
    ),
    _NATIVE_RUNTIME + 'libexec/common/dbus-broker-maintain': (
        'test_dbus_proxy_review_20261026.DbusProxyReviewFixtures.test_broker_refresh_validates_all_aliases_before_publication',
    ),
    _NATIVE_RUNTIME + 'lib/desktop/python3/dist-packages/labwc_ai_copilots/resources.py': (
        'test_llama_whisper_coordination.CoordinationTests.test_pressure_stops_then_waits_before_exec_and_records_recovery_first',
        'test_llama_whisper_coordination.CoordinationTests.test_restore_failure_is_retryable',
    ),
    _NATIVE_RUNTIME + 'bin/desktop/labwc-network-sharing': (
        'test_network_sharing.MenuTests.test_disconnect_cancel_has_no_effect',
    ),
    _NATIVE_NIM + 'network-sharing-report.nim': (
        'test_native_menu_acceptance.NativeMenuAcceptance.test_native_network_sharing_admission',
        'test_network_sharing.ReporterTests.test_bounded_reads_report_truncation_and_refuse_symlinks',
        'test_network_sharing.ReporterTests.test_legacy_or_malformed_config_never_collects_or_publishes',
    ),
    _NATIVE_NIM + 'network-sharing-control.nim': (
        'test_native_menu_acceptance.NativeMenuAcceptance.test_native_network_sharing_admission',
    ),
    _NATIVE_NIM + 'network-sharing-identity.nim': (
        'test_native_menu_acceptance.NativeMenuAcceptance.test_native_network_sharing_admission',
        'test_network_sharing.IdentityPrerequisiteTests.test_export_security_and_peer_drift_are_rejected',
        'test_network_sharing.IdentityPrerequisiteTests.test_account_uid_gid_home_drift_denied',
    ),
    _NATIVE_RUNTIME + 'lib/desktop/python3/dist-packages/labwc_managed_app/diagnostics.py': (
        'test_application_diagnostics_20261101.ApplicationDiagnosticContracts.test_profiles_preserve_native_renderer_policy_and_add_protocol_logs',
        'test_application_diagnostics_20261101.ApplicationDiagnosticContracts.test_malformed_profile_session_and_control_labels_fail',
    ),
    _NATIVE_NIM + 'labwc-debug-session.nim': (
        'test_application_diagnostics_20261101.ApplicationDiagnosticContracts.test_real_wlrctl_format_preserves_colons_in_titles',
        'test_application_diagnostics_20261101.ApplicationDiagnosticContracts.test_failed_toplevel_query_does_not_invent_identity',
    ),
    _NATIVE_RUNTIME + 'libexec/desktop/rsyslog-app-run.tmpl': (
        'test_application_diagnostics_20261101.ApplicationDiagnosticContracts.test_output_limit_records_truncation_and_closes_only_owned_descriptor',
    ),
    _NATIVE_RUNTIME + 'libexec/desktop/labwc-gvfs-volume-monitor': (
        'test_thunar_native_drive_actions.ProtocolFixtureTests.test_all_native_removals_wait_for_a_real_worker_and_return_only_after_exit',
        'test_thunar_native_drive_actions.ProtocolFixtureTests.test_forced_and_stale_ids_never_reach_a_worker',
    ),
    _NATIVE_RUNTIME + 'libexec/server/installer-serverctl.py.tmpl': (
        'test_server_runtime_20261205.ServerRuntimeFixtures.test_controller_rejects_ambiguous_documents_archive_paths_and_roles',
    ),
    _NATIVE_RUNTIME + 'lib/server/technitium_incus.py.tmpl': (
        'test_server_runtime_20261205.ServerRuntimeFixtures.test_incus_elf_dependencies_are_data_only_and_bounded',
    ),
    _NATIVE_RUNTIME + 'libexec/server/technitium-preflight.py.tmpl': (
        'test_server_runtime_20261205.ServerRuntimeFixtures.test_dns_preflight_rejects_busy_or_malformed_synthetic_socket_tables',
    ),
    _NATIVE_RUNTIME + 'bin/server/codex.tmpl': (
        'test_server_runtime_20261205.ServerRuntimeFixtures.test_headless_codex_path_identity_rejects_links_and_wrong_types',
    ),
    _NATIVE_RUNTIME + 'libexec/server/ci-github-job-start.sh.tmpl': (
        'test_server_runtime_20261205.ServerRuntimeFixtures.test_github_job_directories_reject_unsafe_metadata',
        'test_server_runtime_20261205.ServerRuntimeFixtures.test_github_job_public_policy_reads_only_trusted_regular_files',
    ),
    _NATIVE_RUNTIME + 'libexec/server/ci-runners-control': (
        'test_server_runtime_20261205.ServerRuntimeFixtures.test_ci_runner_control_checks_identity_action_and_fixed_engine_arguments',
    ),
    _NATIVE_RUNTIME + 'bin/server/ci-runners': (
        'test_server_runtime_20261205.ServerRuntimeFixtures.test_ci_runner_user_wrapper_forwards_literal_arguments_only_to_fixed_helper',
    ),
    _NATIVE_RUNTIME + 'lib/server/technitium-init.sh.tmpl': (
        'test_server_runtime_20261205.ServerRuntimeFixtures.test_dns_guest_init_dispatches_only_fixture_network_and_unprivileged_child',
    ),
    _NATIVE_RUNTIME + 'lib/common/perl5/site_perl/timeshift/TimeshiftManaged/CLI.pm': (
        'test_timeshift_runtime_20261205.TimeshiftRuntimeFixtures.test_cli_dispatch_is_closed_before_constructing_privileged_workers',),
    _NATIVE_RUNTIME + 'lib/common/perl5/site_perl/timeshift/TimeshiftManaged/Logger.pm': (
        'test_timeshift_runtime_20261205.TimeshiftRuntimeFixtures.test_logger_preserves_exception_and_closes_failed_syslog_delivery',),
    _NATIVE_RUNTIME + 'lib/common/perl5/site_perl/timeshift/TimeshiftManaged/Config.pm': (
        'test_timeshift_runtime_20261205.TimeshiftRuntimeFixtures.test_config_uses_literal_assignments_and_rejects_unsafe_file_types',),
    _NATIVE_RUNTIME + 'lib/common/perl5/site_perl/timeshift/TimeshiftManaged/Lock.pm': (
        'test_timeshift_runtime_20261205.TimeshiftRuntimeFixtures.test_lock_keeps_one_inode_rejects_aliases_and_never_steals_live_owner',),
    _NATIVE_RUNTIME + 'lib/common/perl5/site_perl/timeshift/TimeshiftManaged/EventQueue.pm': (
        'test_timeshift_runtime_20261205.TimeshiftRuntimeFixtures.test_event_queue_publishes_exact_records_and_prunes_only_old_owned_names',),
    _NATIVE_RUNTIME + 'lib/common/perl5/site_perl/timeshift/TimeshiftManaged/Snapshot.pm': (
        'test_timeshift_runtime_20261205.TimeshiftRuntimeFixtures.test_snapshot_create_and_retention_failures_never_replay_mutation',),
    _NATIVE_RUNTIME + 'lib/common/perl5/site_perl/timeshift/TimeshiftManaged/GrubRefresh.pm': (
        'test_timeshift_runtime_20261205.TimeshiftRuntimeFixtures.test_grub_replaces_only_snapshot_subvolume_flags_and_rejects_unsafe_paths',),
    _NATIVE_RUNTIME + 'libexec/common/codex-app-server-wait-ready': tuple(
        'test_codex_power_20260926.BackendReadinessTests.' + name for name in (
            'test_ready_fast_path_never_initializes_directory_watcher',
            'test_missing_endpoint_arms_before_second_probe_and_closes',
            'test_directory_event_is_only_a_wakeup_and_rearm_handles_replacement',
            'test_unavailable_directory_events_use_bounded_fallback',
            'test_bound_but_not_listening_endpoint_is_not_ready',
            'test_symlinks_and_public_sockets_are_not_ready',
        )),
    _NATIVE_RUNTIME + 'libexec/desktop/labwc-notification-send.tmpl': tuple(
        'test_session_repairs_20260920.NotificationTests.' + name for name in (
            'test_wire_signature_markup_and_details',
            'test_cli_rejects_sender_expiry_before_delivery',
            'test_rejects_invalid_category_and_nul',
            'test_native_notification_literal_argv_and_acknowledgement',
            'test_real_private_dbus_success_retry_and_failure',
        )),
    _NATIVE_RUNTIME + 'libexec/desktop/labwc-wallpaper-control': tuple(
        'test_session_repairs_20260920.WallpaperLifecycleTests.' + name for name in (
            'test_burst_coalesces_latest_request_and_reaps_children',
            'test_bad_replacement_keeps_existing_background_and_recovers',
            'test_second_supervisor_is_rejected',
        )),
    _NATIVE_RUNTIME + 'bin/desktop/labwc-wayscriber-toggle': tuple(
        'test_fuzzel_python_protocol_20261027.WayscriberDispatchFixtures.' + name for name in (
            'test_start_and_service_state_failures_never_dispatch',
            'test_reply_failure_or_timeout_never_retries_a_toggle',
            'test_success_uses_finite_phase_and_cleanup_budgets',
            'test_cold_start_checks_active_state_before_the_single_toggle',
            'test_timeout_keeps_group_identity_until_kill_and_reserves_reap_budget',
        )),
    _NATIVE_RUNTIME + 'bin/desktop/labwc-fuzzel.tmpl': tuple(
        'test_fuzzel_python_protocol_20261027.FuzzelProtocolFixtures.' + name for name in (
            'test_native_exec_failure_restores_lock_and_reuses_prepared_input',
            'test_configuration_check_is_not_a_managed_runtime_option',
            'test_input_deadline_rejects_stalled_producer_and_restores_flags',
            'test_input_byte_limit_and_complete_producer',
            'test_managed_protocol_and_aggregate_limits_reject_before_launch',
            'test_decorated_and_duplicate_rows_keep_every_raw_choice',
            'test_output_cache_hits_skip_the_live_query_and_misses_use_existing_budget',
            'test_multiple_native_results_are_never_truncated_into_a_selection',
            'test_cleanup_escalates_with_a_separate_bounded_wait',
        )) + NATIVE_CASES[_NATIVE_NIM + 'labwc-fuzzel-supervisor.nim']
           + NATIVE_CASES[_NATIVE_NIM + 'fuzzel-frontend.nim'],
    _NATIVE_NIM + 'main_menu_contract.nim': (
        'test_categorized_menu.MenuUnitTests.test_power_action_uses_fixed_picker_not_invalid_router_argument',
        'test_categorized_menu.MenuUnitTests.test_large_colliding_catalog_has_one_distinct_choice_per_action',
        'test_categorized_menu.MenuUnitTests.test_arbitrary_free_text_and_multiple_lines_cannot_execute',
        'test_categorized_menu.MenuUnitTests.test_catalog_cache_hit_skips_discovery_and_miss_keeps_fresh_worker',
        'test_categorized_menu.MenuUnitTests.test_custom_xdg_roots_remain_with_reference_catalog_owner',
        'test_categorized_menu.RealGioSemanticTests.test_advertised_actions_need_a_named_section_and_nonempty_command',
        'test_categorized_menu.RealGioSemanticTests.test_removed_or_undeclared_action_is_rejected_without_default_fallback',
        'test_categorized_menu.RealGioSemanticTests.test_native_catalog_matches_reference_gio_metadata_and_actions',
        'test_categorized_menu.RealGioSemanticTests.test_native_launch_uses_effective_id_and_revalidates_action_without_retry',
    ) + NATIVE_CASES[_NATIVE_NIM + 'labwc-main-ui.nim'],
    _NATIVE_RUNTIME + 'lib/common/perl5/site_perl/timeshift/TimeshiftManaged/Retention.pm': (
        'test_timeshift_startup.TimeshiftStartupTests.test_retention_plans_only_owned_unpinned_snapshots',
        'test_timeshift_native_20261205.NativeTimeshiftFixture.test_perl_retention_dispatch_preserves_protection_and_reference_parity',
    ),
    _NATIVE_RUNTIME + 'lib/common/perl5/site_perl/timeshift/TimeshiftManaged/Command.pm': (
        'test_process_capture.ProcessCaptureTests.test_signal_is_raw_and_adapters_decode_exactly_once',
    ),
    _NATIVE_RUNTIME + 'lib/common/perl5/site_perl/runtime/Managed/Process.pm': tuple(
        'test_process_capture.ProcessCaptureTests.' + name for name in (
            'test_simultaneous_large_input_and_output_cannot_deadlock',
            'test_capture_handles_descriptors_above_fd_setsize',
            'test_timeout_covers_term_resistant_child_and_descendant',
            'test_repeated_term_does_not_interrupt_reaping',
        )),
    _NATIVE_RUNTIME + 'lib/common/python3/dist-packages/managed_workflows/fs.py': (
        'test_managed_workflows_fs_20261205.ManagedWorkflowFilesystemFixtures.test_descriptor_relative_reads_reject_links_special_files_and_unsafe_paths',
        'test_managed_workflows_fs_20261205.ManagedWorkflowFilesystemFixtures.test_publication_copy_and_no_clobber_preserve_exact_bytes_and_modes',
        'test_managed_workflows_fs_20261205.ManagedWorkflowFilesystemFixtures.test_lock_keeps_inode_and_rejects_replaced_name_before_admission',
    ),
    _NATIVE_RUNTIME + 'lib/common/python3/dist-packages/managed_workflows/process.py': (
        'test_process_capture.ProcessCaptureTests.test_python_capture_preserves_complete_input_and_exit_deadline',
    ),
    _NATIVE_RUNTIME + 'libexec/desktop/labwc-panel-run': tuple(
        'test_scoped_desktop_fixes.PanelTests.' + name for name in (
            'test_full_output_pipe_cannot_block_termination_deadline',
            'test_supervisor_retains_error_and_exit_status',
            'test_reload_is_forwarded',
        )),
    'd-i/debian/tests/fixtures/managed-app-reference/labwc_managed_app/browsers.py': tuple(
        'test_managed_app_review_20260921.ManagedArgumentReviewTests.' + name for name in (
            'test_vivaldi_preserves_driver_safety_decisions_in_each_acceleration_mode',
        )),
    'd-i/debian/tests/fixtures/managed-app-reference/labwc_managed_app/commands.py': tuple(
        'test_managed_app_review_20260921.ManagedArgumentReviewTests.' + name for name in (
            'test_native_help_is_not_an_interpreted_application',
            'test_sandbox_disable_switch_names_are_checked_not_boolean_values',
            'test_split_or_missing_control_values_cannot_evade_validation',
            'test_native_wayland_and_opengl_arguments_remain_accepted',
            'test_gpu_disable_switch_values_are_rejected_in_accelerated_modes',
        )),
    'd-i/debian/tests/fixtures/managed-app-reference/labwc_managed_app/generic.py': tuple(
        'test_managed_app_review_20260921.ManagedArgumentReviewTests.' + name for name in (
            'test_generic_electron_rejects_single_dash_and_equals_disable_switches',
            'test_generic_electron_single_dash_control_cannot_override_enforced_platform',
            'test_generic_electron_single_dash_features_get_same_filter_as_double_dash',
        )),
    _NATIVE_RUNTIME + 'lib/desktop/python3/dist-packages/labwc_managed_app/integrity.py': tuple(
        'test_managed_app_review_20260921.ManagedTextReviewTests.' + name for name in (
            'test_inventory_metadata_is_checked_once_per_entry_per_validation',
            'test_host_supervisor_rejects_a_mutable_network_client_dependency',
        )),
    'd-i/debian/tests/fixtures/managed-app-reference/labwc_managed_app/environment.py': tuple(
        'test_managed_app_review_20260921.ManagedTextReviewTests.' + name for name in (
            'test_defaults_read_rejects_invalid_encoding_and_oversized_content',
            'test_replaced_defaults_file_is_rejected_on_the_opened_descriptor',
            'test_read_is_bounded_even_when_the_validated_size_is_stale',
        )),
    'd-i/debian/tests/fixtures/managed-app-reference/labwc_managed_app/mounts.py': tuple(
        'test_managed_app_review_20260921.TutaDocumentMountTests.' + name for name in (
            'test_missing_media_and_invalid_account_names_do_not_create_mountpoints',
        )),
    'd-i/debian/tests/fixtures/managed-app-reference/labwc_managed_app/sandbox.py': tuple(
        'test_managed_app_review_20260921.ChatGPTDownloadTests.' + name for name in (
            'test_cold_document_portal_is_activated_before_its_required_mount',
            'test_invalid_document_portal_response_cannot_expose_a_foreign_mount',
            'test_document_portal_transport_errors_are_actionable',
        )),
    'd-i/debian/tests/fixtures/managed-app-reference/labwc_managed_app/user_state.py': tuple(
        'test_managed_app_review_20260921.UserStateReviewTests.' + name for name in (
            'test_failed_seed_copy_does_not_leave_a_partial_file',
            'test_failed_copy_does_not_unlink_a_replacement_inode',
            'test_json_valid_object_and_duplicate_or_nonobject_rejection',
            'test_json_symlink_fifo_hardlink_and_directory_rejected',
            'test_json_bounded_read_even_when_reported_size_is_stale',
            'test_json_reads_validated_descriptor_not_replaced_pathname',
        )),
    'd-i/debian/tests/fixtures/managed-app-reference/labwc_managed_app/compat_protocol.py': tuple(
        'test_zoom_discord_private_xwayland.ActivationAndPolicyTests.' + name for name in (
            'test_unsafe_uris_and_multiple_inputs_are_rejected',
            'test_application_protocols_canonicalize_to_managed_argv',
            'test_real_seqpacket_transport_bounds_input_and_preserves_signal',
        )),
    'd-i/debian/tests/fixtures/managed-app-reference/labwc_managed_app/compat_instance.py': tuple(
        'test_zoom_discord_private_xwayland.ActivationAndPolicyTests.' + name for name in (
            'test_compositor_status_does_not_overwrite_an_observed_application_failure',
            'test_lock_rejects_symlink_hardlink_and_wrong_modes',
            'test_real_lock_serializes_and_has_a_monotonic_timeout',
            'test_forged_and_stale_service_identity_is_rejected',
        )),
    'd-i/debian/tests/fixtures/managed-app-reference/labwc_managed_app/compat_portal.py': tuple(
        'test_zoom_discord_private_xwayland.ActivationAndPolicyTests.' + name for name in (
            'test_approved_https_uri_is_data_and_secret_text_is_not_logged',
        )),
    'd-i/debian/tests/fixtures/managed-app-reference/labwc_managed_app/dbus_proxy.py': tuple(
        'test_zoom_discord_private_xwayland.OutcomeAndPipeTests.' + name for name in (
            'test_required_proxy_failure_is_detected_at_runtime',
        )) + (
        'test_kernel_veth_networking.DbusProxyLifecycleTests.test_invalid_proxy_policy_does_not_allocate_readiness_sockets',
        'test_kernel_veth_networking.DbusProxyLifecycleTests.test_proxy_shutdown_closes_all_lifecycles_and_shares_phase_deadlines',
    ),
    'd-i/debian/tests/fixtures/legacy-proxy-session.py': tuple(
        'test_proxy3_configuration.PeerPortControllerTests.' + name for name in (
            'test_private_controller_coalesces_selections_and_rejects_bad_frames',
            'test_port_change_saves_then_restores_config_and_restarts_without_replaying_inputs',
            'test_high_descriptor_readiness_and_invalid_descriptor',
            'test_initial_proxy_exit_prevents_payload_launch',
            'test_failed_save_refuses_restart_and_user_close_takes_priority',
        )),
    _NATIVE_RUNTIME + 'libexec/desktop/labwc-greeter-output': (
        'test_greeter_power_followup_20260922.WiringTests.test_greeter_output_lifetime_pipe_wakes_without_periodic_parent_checks',),
    _NATIVE_RUNTIME + 'libexec/desktop/labwc-greeter-power': tuple(
        'test_greeter_power_followup_20260922.ButtonDispatchTests.' + name for name in (
            'test_both_buttons_dispatch_exact_helper_after_confirmation',
            'test_running_request_cannot_dispatch_a_duplicate',
            'test_failed_job_is_visible_and_does_not_retry_automatically',
            'test_spawn_failure_is_visible_and_restores_both_buttons',
        )),
    _NATIVE_RUNTIME + 'libexec/desktop/labwc-session-state.tmpl': tuple(
        'test_session_reliability_20260921.SaveVeto.' + name for name in (
            'test_power_close_sends_one_request_without_window_or_service_gates',
            'test_logout_only_waits_for_actual_windows_without_generic_save_warning',
            'test_remaining_window_cancels_logout_and_removes_marker',
            'test_failed_window_probe_cancels_logout_without_stranding_marker',
        )),
    _NATIVE_RUNTIME + 'libexec/desktop/labwc-admin-action-worker': tuple(
        'test_session_reliability_20260921.WorkerVeto.' + name for name in (
            'test_verified_veto_is_not_permission_for_shutdown',
            'test_missing_malformed_and_failed_preparation_never_authorize',
            'test_retained_result_is_read_before_release_and_duplicate_fields_fail',
            'test_direct_transport_rejects_root_identity',
        )),
    _NATIVE_RUNTIME + 'libexec/desktop/labwc-session.tmpl': tuple(
        'test_session_reliability_20260921.AtomicKMS.' + name for name in (
            'test_environment_import_omits_unset_overrides_but_keeps_exported_empty_values',
            'test_desktop_start_requires_both_units_even_with_blank_separators',
            'test_greeter_inventory_requires_current_login_and_greeter_release',
        )),
    'd-i/debian/scripts/native/waybar-status-contract.json': tuple(
        'test_session_reliability_20260921.DescriptorBoundary.' + name for name in (
            'test_fixed_allowlist_accepts_only_status_paths',
            'test_direct_callbacks_are_separate_from_status_contract',
            'test_actual_inherited_fd_above_lowered_limit_is_closed',
        )),
    _NATIVE_RUNTIME + 'libexec/desktop/labwc-configure-session-repairs': tuple(
        'test_session_reliability_20260921.ScannerOnlyPolicy.' + name for name in (
            'test_exact_missing_daemon_only_and_idempotent_preserving_secrets_mode',
            'test_symlinked_freshclam_is_rejected',
            'test_writable_root_directory_is_rejected',
        )),
    _NATIVE_RUNTIME + 'libexec/desktop/labwc-output-watch': tuple(
        'test_native_session_followup_20260919.OutputAuthorityTests.' + name for name in (
            'test_default_disabled_policy_batches_fallback_and_skips_noop',
            'test_idle_noop_and_multihead_transaction',
            'test_pause_marker_and_stop_resume_order',
            'test_stop_failure_prevents_dpms_mutation',
            'test_rejected_transaction_is_not_replayed',
        )),
    _NATIVE_RUNTIME + 'libexec/desktop/labwc-waybar-events.tmpl': tuple(
        'test_waybar_events_20261025.EventReaderTests.' + name for name in (
            'test_event_storm_coalesces_and_obsolete_reply_cannot_restore_old_state',
            'test_recording_subscription_race_recovers_and_missing_unit_is_idle',
            'test_unchanged_status_is_cached_and_stop_cancels_only_own_request',
            'test_consumer_exit_stops_without_a_child_or_retry_loop',
        )),
    _NATIVE_RUNTIME + 'libexec/desktop/labwc-waybar-battery': tuple(
        'test_waybar_events_20261025.BatteryWatchTests.' + name for name in (
            'test_kernel_events_reconcile_without_reemitting_unchanged_output',
            'test_missing_event_socket_uses_bounded_reconciliation_and_closes_partial_socket',
        )),
    _NATIVE_RUNTIME + 'libexec/desktop/labwc-notifications.tmpl': tuple(
        'test_notifications_followup_20260920.TimedDndFixtures.' + name for name in (
            'test_newer_request_and_manual_actions_invalidate_old_expiry',
            'test_failed_start_and_busy_writer_preserve_exact_previous_bytes',
            'test_expiry_failure_retains_evidence_without_automatic_retry',
            'test_invalid_or_replaced_state_is_rejected_before_any_control',
        )),
    _NATIVE_RUNTIME + 'sbin/desktop/labwc-notify.tmpl': tuple(
        'test_notifications_followup_20260920.NotificationExpiryQueueTests.' + name for name in (
            'test_queue_writer_serializes_content_without_expiry',
        )),
    _NATIVE_RUNTIME + 'libexec/desktop/labwc-health-notify.tmpl': tuple(
        'test_notifications_followup_20260920.NotificationExpiryQueueTests.' + name for name in (
            'test_health_cycle_stops_after_transport_failure',
            'test_only_canonical_six_field_records_deliver',
            'test_failed_relay_retains_pending_record_without_acknowledging',
            'test_private_state_rejects_symlink_and_fifo_without_touching_target',
        )),
    _NATIVE_RUNTIME + 'libexec/desktop/labwc-power-profile-menu': tuple(
        'test_menu_apparmor_integration_20260919.ActionContractTests.' + name for name in (
            'test_power_profile_is_an_exact_closed_choice',
            'test_power_profile_menu_uses_single_list_snapshot_when_active_marker_exists',
        )),
    _NATIVE_RUNTIME + 'bin/desktop/labwc-power-menu': tuple(
        'test_menu_apparmor_integration_20260919.PickerFailureTests.' + name for name in (
            'test_power_and_account_menus_use_fixed_routes',
            'test_native_power_picker_protocol',
        )),
    _NATIVE_RUNTIME + 'lib/desktop/python3/dist-packages/labwc_desktop_runtime.py': tuple(
        'test_menu_apparmor_integration_20260919.PickerFailureTests.' + name for name in (
            'test_shared_picker_distinguishes_cancellation_and_failed_stdout',
            'test_network_picker_preserves_error_not_partial_stdout',
        )),
    _NATIVE_RUNTIME + 'libexec/desktop/labwc-network-scan-menu': tuple(
        'test_menu_apparmor_integration_20260919.ActionContractTests.' + name for name in (
            'test_wan_prompts_allow_text_only_after_explicit_authorization',
            'test_network_capture_discovery_is_bounded_and_read_only',
            'test_cancelled_network_address_does_not_fail_the_parent_menu',
        )),
    _NATIVE_RUNTIME + 'libexec/desktop/labwc-firewall-menu': tuple(
        'test_menu_apparmor_integration_20260919.ActionContractTests.' + name for name in (
            'test_confirmation_condition_cannot_swallow_picker_failure',
            'test_firewall_picker_distinguishes_back_dismissal_and_invalid_output',
            'test_firewall_normalizes_before_confirmation_and_never_retries_uncertain_action',
        )),
    _NATIVE_RUNTIME + 'bin/desktop/labwc-computer-management': tuple(
        'test_menu_apparmor_integration_20260919.ActionContractTests.' + name for name in (
            'test_all_twenty_five_management_routes_execute_only_their_fixed_argv',
        )),
    _NATIVE_RUNTIME + 'bin/desktop/labwc-adb-menu': tuple(
        'test_menu_apparmor_integration_20260919.ActionContractTests.' + name for name in (
            'test_adb_python_menu_replays_bounded_picker_input',
            'test_adb_python_menu_rejects_unsafe_device_serial',
        )),
    _NATIVE_RUNTIME + 'libexec/common/network-wifi-configure': tuple(
        'test_fuzzel_python_protocol_20261027.WifiLockFixtures.' + name for name in (
            'test_boot_waits_for_the_current_writer_then_acquires_the_same_lock',
            'test_busy_boot_is_bounded_and_link_hooks_never_wait',
            'test_permission_failure_is_not_retried_as_contention',
            'test_only_firstboot_waits_and_success_reaches_reconciliation_under_the_lock',
            'test_boot_lock_deadline_is_reported_as_contention_and_never_mutates',
        )),
}


def unittest_outcomes(text: str) -> dict:
    statuses = {}
    for line in text.splitlines():
        match = re.fullmatch(r'(test_\w+) \(([\w.]+)\) \.\.\. (ok|FAIL|ERROR|skipped .+)', line)
        if match and match[2].rsplit('.', 1)[-1] == match[1]:
            statuses.setdefault(match[2], []).append(match[3])
    return statuses


def help_role_outcomes(text: str, selectors: tuple[str, ...]) -> dict:
    statuses = unittest_outcomes(text)
    count, skipped = unittest_counts(text)

    def selected(case, selector):
        return case == selector or case.startswith(selector + '.')

    complete = (bool(statuses) and count == len(statuses) and skipped == 0
                and all(values == ['ok'] for values in statuses.values())
                and all(any(selected(case, selector) for case in statuses) for selector in selectors)
                and all(any(selected(case, selector) for selector in selectors) for case in statuses))
    return {'accepted': complete, 'tests_run': count, 'skipped': skipped, 'cases': statuses}


def help_snapshot_identity(root: Path) -> str:
    """Bind role reports to one private source/product snapshot, not a branch name."""
    excluded = {'.git', '.build', '__pycache__', '.pytest_cache', 'preseed.env',
                'git_ed25519', 'git_ed25519.pub', 'id_git_ed25519'}
    digest = hashlib.sha256()

    def unreadable(error):
        raise error

    for parent, directories, files in os.walk(root, followlinks=False, onerror=unreadable):
        directory = Path(parent)
        links = [name for name in directories if name not in excluded
                 and (directory / name).is_symlink()]
        directories[:] = sorted(name for name in directories
                                if name not in excluded and name not in links)
        for name in sorted(set(files + links) - excluded):
            path = directory / name
            info = path.lstat()
            digest.update(path.relative_to(root).as_posix().encode('utf-8') + b'\0')
            digest.update(str(stat.S_IMODE(info.st_mode)).encode('ascii') + b'\0')
            if stat.S_ISLNK(info.st_mode):
                digest.update(b'L' + hashlib.sha256(os.fsencode(os.readlink(path))).digest())
            elif stat.S_ISREG(info.st_mode):
                with path.open('rb') as stream:
                    digest.update(b'F' + hashlib.file_digest(stream, 'sha256').digest())
            else:
                raise ValueError('unexpected member in Help fixture snapshot')
    return digest.hexdigest()


def run_help_native_role(role: str, output: Path, interpreter: str, timeout: int) -> int:
    if os.getuid() != os.geteuid() or (os.geteuid() == 0) != (role == 'root'):
        raise ValueError('Help acceptance requires the fixture owner to select the correct account')
    selectors = HELP_ROLE_SELECTORS[role]
    snapshot = help_snapshot_identity(ROOT)
    environment = validation_environment()
    command = [interpreter, '-B', '-m', 'unittest', '-v', *selectors]
    versions = {}
    queries = {tool: ['/usr/bin/' + tool, '--version'] for tool in
               ('nim', 'gcc', 'ld', 'readelf', 'glib-compile-resources', 'pkg-config')}
    queries['luajit'] = ['/usr/bin/luajit', '-v']
    for package in ('gtk4', 'libadwaita-1', 'gio-2.0', 'pango'):
        queries[package] = ['/usr/bin/pkg-config', '--modversion', package]
    for name, query in queries.items():
        try:
            result = subprocess.run(query, cwd=ROOT, env=environment, timeout=10,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            versions[name] = {'returncode': result.returncode,
                              'output': result.stdout[:4096].decode('utf-8', 'replace').strip()}
        except (OSError, subprocess.SubprocessError) as error:
            versions[name] = {'returncode': None, 'error': type(error).__name__}
    log = output / 'help-native.log'
    with log.open('w') as stream:
        try:
            result = run_stage(command, cwd=ROOT / 'd-i/debian/tests', env=environment,
                               stdout=stream, stderr=subprocess.STDOUT, timeout=timeout)
        except CleanupUnknown as error:
            stream.write(str(error) + '\n')
            print('Help native acceptance outcome unknown; evidence retained at ' + str(output), flush=True)
            return 75
    text = log.read_text(encoding='utf-8', errors='replace')
    outcomes = help_role_outcomes(text, selectors)
    unchanged = snapshot == help_snapshot_identity(ROOT)
    accepted = (result.returncode == 0 and not result.timed_out and result.cancelled is None
                and unchanged and outcomes['accepted']
                and all(item['returncode'] == 0 for item in versions.values()))
    report = {
        'version': 1, 'role': role, 'uid': os.geteuid(), 'gid': os.getegid(),
        'source_product_sha256': snapshot, 'source_unchanged': unchanged,
        'architecture': os.uname().machine, 'kernel_release': os.uname().release,
        'os_release_sha256': hashlib.sha256(Path('/usr/lib/os-release').read_bytes()).hexdigest(),
        'tool_versions': versions, 'command': command, 'timeout_seconds': timeout,
        'returncode': result.returncode, 'timed_out': result.timed_out,
        'cancelled': result.cancelled, 'cleanup': 'completed', 'selectors': selectors,
        'outcomes': outcomes, 'log_sha256': hashlib.sha256(log.read_bytes()).hexdigest(),
        'accepted': accepted, 'scope': 'isolated Help source/compiled synthetic fixtures, not a live installed desktop',
        'required_separate_evidence': ['matching other account role', 'isolated enforcing AppArmor and GTK session',
                                       'APT solver and fresh installer', 'performance and upgrade/rollback acceptance'],
    }
    receipt = json.dumps(report, indent=2, sort_keys=True) + '\n'
    (output / 'help-native-receipt.json').write_text(receipt, encoding='utf-8')
    # The fixture has no host output mount. Emit the raw log and role receipt
    # to the operator's private capture before its disposable tmpfs vanishes.
    sys.stdout.write(text)
    print(receipt, flush=True)
    return 0 if accepted else 1


def runtime_fixture_evidence(text: str, audit: dict) -> dict:
    statuses = unittest_outcomes(text)
    records = {}
    counts = {}
    duplicate_paths = set()
    for entry in audit.get('files', []):
        if entry.get('runtime_role') is None:
            continue
        path = entry['path']
        if path in records:
            duplicate_paths.add(path)
            continue
        cases = RUNTIME_FIXTURE_CASES.get(path, ())
        outcomes = {case: statuses.get(case, []) for case in cases}
        digest = entry.get('sha256')
        if not cases:
            state = 'unmapped'
        elif not isinstance(digest, str) or not re.fullmatch(r'[0-9a-f]{64}', digest):
            state = 'missing-digest'
        elif any('FAIL' in values or 'ERROR' in values for values in outcomes.values()):
            state = 'failed'
        elif any(len(values) > 1 for values in outcomes.values()):
            state = 'ambiguous'
        elif all(values == ['ok'] for values in outcomes.values()):
            state = 'mapped-fixtures-passed'
        elif any(value.startswith('skipped ') for values in outcomes.values() for value in values):
            state = 'skipped'
        else:
            state = 'pending'
        records[path] = {'role': entry['runtime_role'], 'kind': entry.get('kind'),
                         'source_sha256': digest, 'syntax': entry.get('check'),
                         'fixture_state': state, 'cases': outcomes}
    for path in duplicate_paths:
        records[path]['fixture_state'] = 'ambiguous-inventory'
    by_role = {}
    for path, record in records.items():
        state = record['fixture_state']
        counts[state] = counts.get(state, 0) + 1
        role = by_role.setdefault(record['role'], {'total': 0, 'mapped': 0,
                                                  'fixture_passed': 0, 'unresolved': []})
        role['total'] += 1
        role['mapped'] += bool(record['cases'])
        if state == 'mapped-fixtures-passed':
            role['fixture_passed'] += 1
        else:
            role['unresolved'].append(path)
    for role in by_role.values():
        role['unresolved'].sort()
    missing = sorted(set(RUNTIME_FIXTURE_CASES) - set(records))
    expected = audit.get('runtime_inventory', {}).get('total')
    inventory_complete = (type(expected) is int and expected > 0
                          and expected == len(records) and not duplicate_paths and not missing)
    unresolved = sorted(path for path, record in records.items()
                        if record['fixture_state'] != 'mapped-fixtures-passed')
    return {'total': len(records), 'counts': counts,
            'mapped': sum(bool(record['cases']) for record in records.values()),
            'inventory_complete': inventory_complete,
            'duplicate_inventory': sorted(duplicate_paths),
            'missing_inventory': missing,
            'unmapped_paths': sorted(path for path, record in records.items() if not record['cases']),
            'unresolved_paths': unresolved,
            'by_role': by_role,
            'all_inventory_files_have_passing_mapped_fixtures': inventory_complete and not unresolved,
            'exhaustive_behavioral_verification': False,
            'scope': 'explicit isolated fixture subset; not complete runtime verification',
            'files': records}


def native_acceptance(text: str, audit: dict) -> dict:
    # Test IDs, not totals or a blanket OK, identify the native evidence.
    # An unknown inventory member requires an explicit new fixture mapping.
    statuses = unittest_outcomes(text)
    discovered = {entry['path']: entry for entry in audit.get('files', [])
                  if entry.get('kind') in ('luajit', 'nim')}
    records = {}
    for source in sorted(set(discovered) | set(NATIVE_CASES)):
        entry = discovered.get(source)
        cases = NATIVE_CASES.get(source, ())
        outcomes = {case: statuses.get(case, []) for case in cases}
        accepted = bool(entry and cases and
                        (entry['kind'] == 'nim' or entry['check'] == 'pass') and
                        all(values == ['ok'] for values in outcomes.values()))
        records[source] = {
            'source_sha256': entry.get('sha256') if entry else None,
            'syntax': entry.get('check') if entry else 'missing-inventory',
            'cases': outcomes,
            'fixture_accepted': accepted,
        }
    return {'sources': records, 'success': bool(records) and all(
        record['fixture_accepted'] for record in records.values()),
        'scope': 'compiled synthetic fixtures, not a booted or enforced target'}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output-dir', type=Path, default=ROOT/'.build/validation')
    parser.add_argument('--test-timeout', type=int, default=900,
                        help='positive per-suite timeout in seconds (default: 900)')
    parser.add_argument('--require-runtime-coverage', action='store_true',
                        help='fail unless every runtime inventory file has passing mapped behavioral fixtures')
    parser.add_argument('--help-native-role', choices=tuple(HELP_ROLE_SELECTORS),
                        help='run the strict Help fixture subset for the already admitted account')
    args = parser.parse_args()
    if args.help_native_role and args.require_runtime_coverage:
        parser.error('Help role receipts cannot substitute for the full repository coverage gate')
    if args.test_timeout < 1:
        parser.error('--test-timeout must be a positive integer')
    output = args.output_dir.resolve()
    if not output.is_relative_to(ROOT):
        parser.error('--output-dir must stay inside the private checkout')
    output.mkdir(parents=True,exist_ok=True)
    # Every report belongs to one fresh run. Never consume a prior audit.json
    # after an interrupted or failed current audit stage.
    output = Path(tempfile.mkdtemp(prefix='run-', dir=output))
    interpreter = resolve_python_interpreter()
    if args.help_native_role:
        return run_help_native_role(args.help_native_role, output, interpreter, args.test_timeout)
    stages = [
        ('perl-check', [interpreter, '-B', 'd-i/debian/tests/audit_codebase.py',
                        '--perl-only', '--prepare-suite', 'forky', '--prepare-family', 'desktop',
                        '--output', str(output / 'perl-syntax.json')], 300),
        ('browser-check', [interpreter,'-B','tools/check_browser_policies.py'],30),
        ('build-check', [interpreter,'-B','tools/check_build.py'],90),
        ('preseed-check', [interpreter,'-B','tools/check_preseeds.py'],90),
        ('shell-check', [interpreter,'-B','tools/check_shells.py','--output',str(output/'shell-check.json')],120),
        ('tests', [interpreter,'-B','-m','unittest','discover','-v','-s','d-i/debian/tests','-p','test_*.py'],args.test_timeout),
        ('tools-tests', [interpreter,'-B','-m','unittest','discover','-v','-s','tools/tests','-p','test_*.py'],args.test_timeout),
        ('audit', [interpreter,'-B','d-i/debian/tests/audit_codebase.py','--source-only','--output',str(output/'audit.json')],300),
    ]
    child_environment = validation_environment()
    results=[]
    for name,command,timeout in stages:
        print(f'[{name}] running; log: {output/name}.log',flush=True)
        start=time.monotonic()
        log=output/(name+'.log')
        timed_out=False
        with log.open('w') as stream:
            try:
                result = run_stage(command, cwd=ROOT, env=child_environment,
                                   stdout=stream, stderr=subprocess.STDOUT, timeout=timeout)
            except CleanupUnknown as error:
                print('Validation outcome unknown; evidence retained at ' + str(output), flush=True)
                stream.write(str(error) + '\n')
                return 75
            status, timed_out = result.returncode, result.timed_out
        record={'stage':name,'returncode':status,'timed_out':timed_out,
                'seconds':round(time.monotonic()-start,3),'log':log.name}
        if name in ('tests', 'tools-tests'):
            text=log.read_text()
            record['tests_run'], record['skipped'] = unittest_counts(text)
        results.append(record)
        print(f'[{name}] {"PASS" if status==0 else "FAIL"} ({status})',flush=True)
        if result.cancelled is not None:
            break
    audit={}
    if (output/'audit.json').is_file():
        audit=json.loads((output/'audit.json').read_text())
    native_log = output / 'tests.log'
    test_text = native_log.read_text() if native_log.is_file() else ''
    tools_log = output / 'tools-tests.log'
    native = native_acceptance(test_text, audit)
    runtime_evidence = runtime_fixture_evidence(
        test_text + '\n' + (tools_log.read_text() if tools_log.is_file() else ''), audit)
    runtime_gate = runtime_evidence['all_inventory_files_have_passing_mapped_fixtures']
    if args.require_runtime_coverage and not runtime_gate:
        print(f"[runtime-coverage] FAIL: {len(runtime_evidence['unresolved_paths'])} unresolved files; "
              f"inventory_complete={runtime_evidence['inventory_complete']}", flush=True)
    release_ids = [re.findall(rb'INSTALLER_RELEASE_ID=([a-f0-9]{64})', (ROOT / 'd-i' / suite / 'preseed.cfg').read_bytes())[0].decode()
                   for suite in ('forky', 'trixie')]
    if len(set(release_ids)) != 1:
        raise ValueError('suite frontends do not bind one complete release')
    release_id = release_ids[0]
    report={'repository':ROOT.name,'release_id':release_id,
            'utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
            'stages':results,'not_run':[name for name, _, _ in stages[len(results):]],
            'success':len(results)==len(stages) and all(r['returncode']==0 for r in results)
                      and native['success'] and (runtime_gate or not args.require_runtime_coverage),
            'audit_check_counts':audit.get('check_counts',{}),
            'runtime_inventory':audit.get('runtime_inventory',{}),
            'native_fixture_acceptance':native,
            'runtime_fixture_evidence':runtime_evidence,
            'runtime_fixture_gate':{'required':args.require_runtime_coverage,'success':runtime_gate},
            'runtime_product_sha256': {str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest()
                for path in (ROOT / 'd-i' / suite / name
                             for suite in ('forky', 'trixie')
                             for name in ('preseed.cfg', 'payload.manifest', 'payload.tar.gz',
                                          'source.sh', 'receipt.json', 'support-matrix.json'))},
            'limits':['Offline/loopback checks, not a booted Debian installer.',
                      'Systemd unit checks are lexical structure only.',
                      'Blocked dependencies, inventory-only files and unrendered templates are not passing runtime tests.',
                      'No package availability, partitioning, hardware, Secure Boot or service activation acceptance test was performed.',
                      'Browser policy checks are static; live extension installation and GUI import acceptance were not performed.']}
    (output/'summary.json').write_text(json.dumps(report,indent=2)+'\n')
    print('Summary: '+str(output/'summary.json'),flush=True)
    return 0 if report['success'] else 1

if __name__=='__main__':
    raise SystemExit(main())
