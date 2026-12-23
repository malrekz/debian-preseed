-- Global admission, external-family readiness, parser bounds and lifecycle.
-- Exactly eight managed-network files; max_files also bounds approved application/service inputs.
-- max_profiles bounds each network-profile and firewall-policy registry separately, not their permitted names.
-- Fail-closed, on-demand data plane and last-reference teardown are invariants, not redundant per-profile switches.

return {
    schema = 2,
    enabled = true,
    configuration = {
        max_file_bytes = 65536,
        max_snapshot_bytes = 4194304,
        max_files = 128,
        max_identities = 96,
        max_profiles = 64,
        max_backends = 32,
        max_rules = 4096,
        max_depth = 20,
        max_string_bytes = 4096,
    },
    families = {
        ipv4 = "required",
        ipv6 = "optional",
    },
    lifecycle = {
        transaction = {
            prepare_timeout_ms = 30000,
            commit_timeout_ms = 30000,
            rollback_timeout_ms = 30000,
            retained_generations = 2,
        },
        lease = {
            admission_timeout_ms = 15000,
            drain_timeout_ms = 15000,
            stop_timeout_ms = 5000,
        },
        data_plane = {
            start_timeout_ms = 12000,
            probe_timeout_ms = 3000,
        },
        recovery = {
            max_attempts = 3,
            initial_delay_ms = 250,
            maximum_delay_ms = 4000,
            window_ms = 60000,
        },
        events = {
            route_debounce_ms = 100,
            resume_timeout_ms = 15000,
        },
    },
}
