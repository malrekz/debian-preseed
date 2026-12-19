# Native hardware regression migration

The installed Python runtime and tests that imported it have been retired. The native core and isolated regression driver exercise production Nim code. The following inventory records the former test names for coverage review; it is **not** a declaration that all cases have a native equivalent. Old PPD mask/unmask/takeover behavior is intentionally removed. Before merge, verify native coverage of every still-applicable scenario, including fault injection, real private D-Bus transport, NVML ABI and live enforcement in the authorized guest.

## test_hardware_tuning_20260916.py

- [ ] `test_profile_data_is_accepted_by_its_owning_policy_parser`
- [ ] `test_no_shell_evaluation_in_literal_parser`
- [ ] `test_boolean_is_not_truthiness`
- [ ] `test_duplicate_nonfinite_unknown_json_rejected`
- [ ] `test_kernel_reader_rejects_fifo_and_bounds_actual_bytes`
- [ ] `test_strict_schema_types`
- [ ] `test_both_vendor_policies_have_no_temperature_ceiling`
- [ ] `test_semantic_value_injection_and_unknown_override_are_rejected`
- [ ] `test_broker_config_cannot_select_privileged_account_or_unknown_vendor`
- [ ] `test_root_configuration_file_and_ancestor_checks`
- [ ] `test_generation_vendor_matrix_and_preserved_left_click`
- [ ] `test_tuning_setup_does_not_require_packaged_activation_contents`
- [ ] `test_disabled_vendor_and_unsafe_target_rejected`
- [ ] `test_devops_shell_itself_is_not_replaced`
- [ ] `test_raise_and_lower_pairs_in_correct_order_and_restore`
- [ ] `test_persistence_enabled_first_and_disabled_after_clock_and_boost_restoration`
- [ ] `test_failed_boost_restore_retains_persistence_and_recovery_evidence`
- [ ] `test_snapshot_is_durable_before_the_first_write`
- [ ] `test_driver_error_rolls_back_earlier_writes`
- [ ] `test_failed_recovery_keeps_write_ahead_evidence`
- [ ] `test_interrupted_pending_transaction_recovers`
- [ ] `test_external_change_is_preserved_not_fought`
- [ ] `test_external_epp_change_does_not_restore_sibling_governor`
- [ ] `test_next_keep_profile_restores_previous_profile_controls`
- [ ] `test_read_only_report_has_current_bounds_and_all_profiles`
- [ ] `test_hot_sensor_is_telemetry_and_does_not_block_a_profile`
- [ ] `test_temperature_changes_do_not_latch_faults_and_reset_still_restores`
- [ ] `test_positive_offset_requires_opt_in_with_observational_temperature`
- [ ] `test_power_increase_gate_and_advertised_bounds`
- [ ] `test_unknown_bounds_are_not_fabricated`
- [ ] `test_unknown_override_fails_without_path_access`
- [ ] `test_default_optional_missing_skipped_but_explicit_change_fails`
- [ ] `test_conditional_capability_skips_absence_without_hiding_explicit_errors`
- [ ] `test_conditional_power_request_retains_permission_and_recovery_gates`
- [ ] `test_conditional_choice_rejects_a_present_but_incompatible_control`
- [ ] `test_inverted_pair_rejected_before_writes`
- [ ] `test_plan_uses_requested_pair_values_without_kernel_reads`
- [ ] `test_plan_reads_only_unrequested_pair_member_once`
- [ ] `test_plan_uses_requested_governor_and_epp`
- [ ] `test_cannot_claim_unknown_locked_clock_range_is_measured`
- [ ] `test_recovery_with_journal_does_not_depend_on_provider_configuration`
- [ ] `test_recovery_without_journal_does_not_load_a_driver`
- [ ] `test_cpufreq_pstate_and_i915_units_and_bounds`
- [ ] `test_non_intel_rejected_at_runtime_too`
- [ ] `test_optional_rapl_bounds_remain_unknown`
- [ ] `test_sysfs_escape_rejected`
- [ ] `test_clock_offset_struct_matches_versioned_24_byte_abi`
- [ ] `test_pascal_p520_does_not_offer_volta_ampere_lock_apis`
- [ ] `test_ampere_locks_are_exclusive_and_never_report_fake_current_values`
- [ ] `test_application_clocks_reset_uses_driver_reset_for_default_baseline`
- [ ] `test_memory_graphics_pair_must_be_in_driver_table`
- [ ] `test_maximum_application_clocks_use_one_advertised_pair`
- [ ] `test_p15s_performance_and_high_keep_p520_driver_defaults`
- [ ] `test_p15s_unsupported_maximum_application_clocks_remain_optional`
- [ ] `test_missing_highest_memory_graphics_table_selects_highest_available_lower_level`
- [ ] `test_signed_per_pstate_offset_preserved`
- [ ] `test_public_holds_use_power_saver_precedence_and_clear_on_manual_change`
- [ ] `test_performance_ac_baseline_survives_lower_application_leases`
- [ ] `test_manual_precedence_reset_and_automatic_preserved`
- [ ] `test_two_terminals_and_two_browsers_have_independent_lifetimes`
- [ ] `test_off_inactive_pause_and_fault_all_prevent_tuning`
- [ ] `test_underflow_is_rejected`
- [ ] `test_automatic_policy_failure_is_logged_and_recovery_remains_fail_closed`
- [ ] `test_failed_health_monitor_restores_controls_and_propagates_failure`
- [ ] `test_unexpected_health_monitor_return_is_a_failure_after_recovery`
- [ ] `test_cancelled_health_monitor_restores_controls_and_preserves_cancellation`
- [ ] `test_normal_stop_cancels_monitor_and_restores_controls`
- [ ] `test_connection_close_timeout_still_restores_every_vendor`
- [ ] `test_shutdown_rejects_a_queued_request_before_policy_or_hardware_work`
- [ ] `test_failed_monitor_keeps_service_failure_when_one_restore_fails`
- [ ] `test_public_profiles_apply_to_both_vendors_and_cancel_holds`
- [ ] `test_public_profile_rejects_unavailable_provider_and_inactive_seat`
- [ ] `test_public_profile_retains_failed_recovery_and_does_not_apply`
- [ ] `test_public_profile_thermal_fault_restores_both_vendors_and_fails`
- [ ] `test_start_stop_manual_reset_and_full_reset`
- [ ] `test_stop_auto_releases_manual_profiles_before_ppd_handback`
- [ ] `test_pause_restores_and_resume_reapplies`
- [ ] `test_losing_active_seat_restores_and_clears_manual`
- [ ] `test_worker_failure_latches_only_affected_vendor`
- [ ] `test_thermal_health_restores_and_does_not_thrash`
- [ ] `test_same_profile_explicit_start_reloads_configuration`
- [ ] `test_request_schema_and_rate_limit`
- [ ] `test_real_unix_transport_rejects_extra_privileged_fields`
- [ ] `test_pidfd_ends_when_parent_process_exits`
- [ ] `test_wrong_starttime_cannot_attach_to_reused_pid`
- [ ] `test_devops_launch_is_a_unique_sidecar_not_a_shell_replacement`
- [ ] `test_fuzzel_cancellation_and_unlisted_input_do_nothing`
- [ ] `test_menu_includes_only_installed_vendor`
- [ ] `test_both_vendors_appear_without_duplicate_reset`
- [ ] `test_root_apparmor_does_not_inherit_shell_or_environment_exec`
- [ ] `test_application_clock_getter_failure_does_not_publish_unrestorable_knob`
- [ ] `test_application_clocks_require_resetter`
- [ ] `test_verified_bounds_need_explicit_acknowledgement`
- [ ] `test_verified_bounds_cannot_target_non_rapl_controls`
- [ ] `test_verified_bounds_reject_bad_types_and_inverted_ranges`
- [ ] `test_verified_bounds_fill_missing_but_cannot_widen_hardware_limits`
- [ ] `test_verified_bounds_environment_is_complete_and_off_by_default`
- [ ] `test_out_of_policy_driver_readback_rolls_back`
- [ ] `test_temperature_disappearance_retains_telemetry_and_owned_recovery`
- [ ] `test_cpu_external_change_yields_global_and_policy_knobs_together`
- [ ] `test_joint_preflight_reports_inverted_pair_without_writing`
- [ ] `test_real_foreign_uid_rejected_and_authorized_lease_released_on_eof`
- [ ] `test_automatic_profile_transition_checks_external_interference_first`

## test_hardware_tuning_followup_20260917.py

- [ ] `test_acoustic_target_uses_driver_range_without_a_software_temperature_cap`
- [ ] `test_complete_sensor_coverage_uses_hottest_gpu`
- [ ] `test_partial_sensor_coverage_is_unknown_not_the_other_gpu_temperature`
- [ ] `test_no_readable_gpu_temperature_remains_unknown`
- [ ] `test_missing_one_sensor_is_reported_without_blocking_opted_in_offset`
- [ ] `test_sensor_loss_on_one_gpu_does_not_discard_owned_recovery`

## test_hardware_tuning_handover_20260917.py

- [ ] `test_custom_provider_keeps_public_service_available_during_tuning_and_reset`
- [ ] `test_custom_provider_still_refuses_foreign_owner_and_unrecovered_hardware`
- [ ] `test_temporary_start_masks_before_stop_and_retains_boot_enablement`
- [ ] `test_boot_enable_disables_even_when_runtime_mask_already_exists`
- [ ] `test_stop_from_boot_mode_keeps_boot_preference_but_unmasks_ppd`
- [ ] `test_disable_restores_ppd_before_removing_custom_boot_recovery`
- [ ] `test_default_reset_is_idempotent_and_does_not_restart_active_ppd`
- [ ] `test_stacked_persistent_and_runtime_masks_are_both_removed`
- [ ] `test_owned_hardware_prevents_all_ppd_handback_mutations`
- [ ] `test_prepare_boot_refuses_to_unmask_under_owned_hardware`
- [ ] `test_worker_lock_held_through_ppd_start`
- [ ] `test_existing_worker_lock_prevents_service_mutation`
- [ ] `test_lock_symlink_hardlink_and_mutable_directory_are_rejected`
- [ ] `test_journal_symlink_and_invalid_shape_fail_closed`
- [ ] `test_other_owners_are_not_stopped_on_takeover_or_handback`
- [ ] `test_incomplete_or_unknown_policy_inventory_is_not_inactive`
- [ ] `test_ppd_stop_success_must_be_read_back`
- [ ] `test_missing_ppd_not_installed_or_masked_as_phantom_unit`
- [ ] `test_nvidia_only_install_never_reads_or_mutates_ppd`
- [ ] `test_recovery_only_releases_recorded_claim_and_never_starts_at_shutdown`
- [ ] `test_power_loss_at_each_boot_prepare_step_has_a_next_boot_owner`
- [ ] `test_power_loss_at_each_disable_step_has_a_next_boot_owner`
- [ ] `test_helper_rejects_arbitrary_actions_and_units`
- [ ] `test_unconfirmed_takeover_has_no_worker_or_policy_mutation`
- [ ] `test_temporary_start_and_stop_ordering`
- [ ] `test_enable_is_immediate_and_second_enable_does_not_reapply`
- [ ] `test_disable_and_reset_stop_all_custom_modes_and_restore_ppd`
- [ ] `test_pending_restore_blocks_ppd_restart_and_explicit_reset_retries`
- [ ] `test_interrupted_restart_cannot_reapply_retained_manual_profile`
- [ ] `test_failed_ppd_takeover_never_applies_and_returns_a_fault`
- [ ] `test_failed_ppd_restart_preserves_handback_intent_without_reapplying`
- [ ] `test_failed_boot_activation_rolls_back_new_boot_enablement`
- [ ] `test_intel_fault_returns_all_remaining_controls_before_ppd`
- [ ] `test_manual_intel_confirmation_and_nvidia_independence`
- [ ] `test_new_boot_uses_autostart_without_local_seat_or_popup`
- [ ] `test_same_boot_restart_honors_stop_despite_boot_enablement`
- [ ] `test_restart_finishes_interrupted_disable`
- [ ] `test_root_sleep_and_restart_do_not_bypass_fault_interlocks`
- [ ] `test_invalid_confirmation_and_remote_start_fail_closed`
- [ ] `test_broker_defers_autostart_until_after_notify_ready`
- [ ] `test_custom_provider_confirmation_uses_available_status_without_another_request`
- [ ] `test_start_and_boot_enable_cancel_have_no_mutating_request`
- [ ] `test_confirmed_start_sends_explicit_boolean_not_user_text`
- [ ] `test_cli_confirmation_is_explicit_and_only_valid_on_acquisition`
- [ ] `test_autostart_marker_is_root_only_and_never_calls_broker`
- [ ] `test_system_and_user_units_have_correct_slice_and_lifecycle_roles`
- [ ] `test_apparmor_cgroup_read_is_owner_scoped_and_policy_domain_separate`
- [ ] `test_recover_all_skips_uninstalled_backend_but_keeps_existing_journal`
- [ ] `test_real_libsystemd_complete_round_trip_and_array_boolean_signatures`
- [ ] `test_real_denied_stop_fails_without_claiming_exclusion`
- [ ] `test_real_stop_return_without_inactive_state_is_not_success`
- [ ] `test_real_start_failure_preserves_claim_for_retry`
- [ ] `test_real_pending_job_is_cancelled_within_bounded_deadline`
- [ ] `test_real_missing_file_reply_is_not_accepted_as_absent_active_ppd`
- [ ] `test_real_other_owner_rejected_before_unit_mutations`
- [ ] `test_real_missing_ppd_and_shutdown_paths`

## test_hardware_tuning_refactor_20260917.py

- [ ] `test_many_pairs_keep_safe_order_with_linear_inventory_lookups`
- [ ] `test_pair_boundary_is_read_after_preceding_governor_yield`
- [ ] `test_unrequested_pair_member_is_not_added_or_read`
- [ ] `test_initially_equal_epp_reapplied_after_governor_side_effect`
- [ ] `test_silent_in_range_driver_ignore_is_not_success`
- [ ] `test_already_correct_independent_knob_not_owned`
- [ ] `test_reset_intent_durable_before_restore_write`
- [ ] `test_failed_paired_restore_retains_both_baselines`
- [ ] `test_power_gate_uses_original_journal_not_new_tuned_baseline`
- [ ] `test_missing_journal_reset_still_acquires_transaction_lock`
- [ ] `test_application_clocks_and_offsets_rejected_together`
- [ ] `test_active_policy_owner_blocks_before_hardware_write`
- [ ] `test_unknown_policy_bus_fails_closed`
- [ ] `test_inactive_failed_and_absent_owners_allowed_thermald_excluded`
- [ ] `test_gpu_only_values_do_not_query_cpu_policy_owner`
- [ ] `test_owner_appearance_detected_during_health`
- [ ] `test_readonly_attribute_not_offered`
- [ ] `test_generic_powersave_is_not_an_adaptive_fallback`
- [ ] `test_rapl_named_nested_flat_alias_deduplicated_zero_bound_unknown`
- [ ] `test_disabled_mmio_rapl_not_enabled_or_tuned`
- [ ] `test_uncore_cluster_preferred_over_package_aggregate`
- [ ] `test_thermal_coverage_requires_every_cpu_package`
- [ ] `test_platform_inventory_is_read_only_and_omits_serials`
- [ ] `test_health_power_inventory_does_not_scan_clocks_or_offsets`
- [ ] `test_health_offset_probes_only_owned_pstate`
- [ ] `test_constructor_failure_closes_nvml`
- [ ] `test_oversized_clock_table_is_not_silently_truncated`
- [ ] `test_close_is_idempotent`
- [ ] `test_resume_does_not_clear_safely_recovered_thermal_fault`
- [ ] `test_unrecoverable_device_not_hammered_by_periodic_poll`
- [ ] `test_busy_lock_does_not_execute_or_release_someone_elses_lock`
- [ ] `test_restart_without_active_seat_does_not_restore_manual_selection`
- [ ] `test_unknown_selected_vendor_field_rejected`
- [ ] `test_unknown_common_field_rejected_before_install`
- [ ] `test_sleep_with_safe_historical_fault_succeeds_but_pending_recovery_fails`
- [ ] `test_unknown_laptop_ac_is_battery_desktop_without_battery_is_ac`
- [ ] `test_real_typed_properties_path_encoding_and_missing_unit`
- [ ] `test_property_access_denial_is_not_treated_as_inactive`
- [ ] `test_malformed_property_value_rejected`
- [ ] `test_property_query_is_bounded`

## test_hardware_report_observation_20261119.py

- [ ] `test_count_and_display_share_one_read_and_later_report_is_fresh`
- [ ] `test_unavailable_observation_stays_an_error_until_next_report`
- [ ] `test_unqueryable_control_never_uses_a_current_value_reader`
- [ ] `test_planning_pair_and_ownership_checks_still_observe_fresh_state`
- [ ] `test_health_reads_again_after_report_and_detects_external_change`
- [ ] `test_standalone_knob_report_retains_its_fresh_reader`
- [ ] `test_unhandled_value_error_remains_a_fatal_control_report_error`

## test_intel_policy_20260919.py

- [ ] `test_hwp_matrix_and_retained_limits`
- [ ] `test_all_ten_profiles_explicit_balanced_boost`
- [ ] `test_balanced_prefers_advertised_balance_power`
- [ ] `test_balanced_fallback_is_advertised_balance_performance_only`
- [ ] `test_invalid_configured_epp_never_falls_back`
- [ ] `test_active_adaptive_is_powersave`
- [ ] `test_passive_and_generic_adaptive_are_schedutil_with_deliberate_fallback`
- [ ] `test_boost_optional_but_supported_write_is_verified`

## test_hardware_tuning_profiles_20261024.py

- [ ] `test_control_only_discovery_retains_bounds_and_live_temperature`
- [ ] `test_single_handler_has_exact_choices_and_requires_permission`
- [ ] `test_multiple_handlers_and_custom_state_are_not_flattened`
- [ ] `test_replaced_selector_is_rejected_before_write_and_gets_a_new_recovery_id`
- [ ] `test_rps_pairs_do_not_share_frequency_pair_identity`
- [ ] `test_firmware_precedes_cpu_and_original_side_effect_values_are_restored`
- [ ] `test_failed_firmware_restore_retains_dependents_without_further_writes`
- [ ] `test_disappeared_firmware_control_blocks_dependent_restore`
- [ ] `test_external_firmware_selection_preserves_the_entire_external_state`
- [ ] `test_external_gt_change_also_yields_owned_firmware`
- [ ] `test_dependent_restore_failure_keeps_the_complete_firmware_domain`
- [ ] `test_missing_temperature_is_observational_before_and_during_ownership`
- [ ] `test_hot_reading_is_reported_without_software_temperature_ceiling`
- [ ] `test_rps_hysteresis_and_restore_order`
- [ ] `test_descending_graphics_and_memory_selection_has_durable_baseline_and_exact_restore`
- [ ] `test_lower_graphics_at_highest_memory_precedes_lower_memory`
- [ ] `test_already_working_lower_pair_does_not_need_another_setter`
- [ ] `test_all_unsupported_pairs_skip_conditional_request`
- [ ] `test_permission_device_loss_and_unknown_errors_do_not_try_another_pair`
- [ ] `test_rejected_pair_with_changed_state_does_not_retry`
- [ ] `test_success_without_matching_readback_does_not_retry`
- [ ] `test_selection_deadline_prevents_first_mutation`
- [ ] `test_explicit_numeric_pair_does_not_enable_maximum_fallback`
- [ ] `test_failed_original_restore_keeps_journal_without_lower_recovery_substitution`
- [ ] `test_only_nvml_not_supported_has_the_conditional_error_type`
- [ ] `test_unsupported_persistence_skips_and_maximum_clock_selection_continues`
- [ ] `test_unsupported_conditional_power_does_not_undo_working_maximum_clocks`
- [ ] `test_explicit_persistence_request_still_fails_on_unsupported_setter`
- [ ] `test_invalid_permission_lost_device_and_unknown_errors_are_not_skipped`
- [ ] `test_unsupported_reply_with_changed_clock_is_not_skipped`
- [ ] `test_nvidia_control_only_skips_report_fields_but_retains_capabilities`
- [ ] `test_ac_scan_short_circuits_only_confirmed_online_supply`
- [ ] `test_unused_or_equal_idle_policy_avoids_power_supply_reads`
- [ ] `test_native_handoff_is_optional_and_restores_descriptor_inheritability`
- [ ] `test_parent_handoff_occurs_only_after_pidfd_and_start_time_match`
- [ ] `test_native_handoff_follows_ready_and_never_repeats_request`
- [ ] `test_unrelated_vendor_fault_does_not_reject_a_reconciled_lease`
- [ ] `test_relevant_fault_reports_bounded_cause_without_notifying_ready`
- [ ] `test_latched_refusal_exit_status_prevents_only_automatic_restarts`
- [ ] `test_ready_follows_reconciled_reply_and_reports_actual_manual_selection`
- [ ] `test_fault_or_invalid_reply_never_sends_ready_and_closes_lease`
- [ ] `test_native_broker_contract_and_admission`

## Native test entrypoints

- `test_native_hardware_core_20261206.py`: transaction, capability, journal, broker lifecycle, menu, compiler admission and manifest tests.
- `test_native_hardware_regressions_20261207.py`: native installer-plan matrix, private state admission, Intel discovery, NVIDIA policy rollback and socket deadline.
- `test_hardware_policy_handoff.py`: literal parser and generated profile snapshots using native parser.
- `test_nvidia_pika_smi.py`: actual native metadata admission, never run the device command.
- `test_hardware_tuning_profiles_20261024.py`: native Power Profiles adapter admission.

Full installation staging, device-specific NVML fixtures and service/cgroup lifecycle must still be verified; do not treat source-only review as passing these gates.

Additional native scenarios implemented after initial retirement: private D-Bus policy owner (typed array/boolean wire calls, owner conflict, lock refusal, start/stop failure, cancellation, shutdown), fake NVML ABI (power limit, partial temperature, adaptive advertised clock pair, rejected mutation, false-success readback and exact recovery), and dynamic AppArmor alias coverage for the recorded October denial set. These are authored tests, not executed results.
