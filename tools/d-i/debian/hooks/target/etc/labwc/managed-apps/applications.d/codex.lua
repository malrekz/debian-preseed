-- codex: authenticated CLI/service workload (no desktop alias or GUI).
-- Preserves HTTPS-only direct_tcp external policy via managed-network broker;
-- no shell/CLI fallback, desktop reentry or LAN/host override.
return {
  schema = 2,
  display = {
    backend = "none", -- headless service
  },
  network = {
    enabled = true,
    profile = "direct_tcp", -- enrolled HTTPS-only service profile
    proxy = "profile",
  },
  resources = {
    ssh_agent = false,
    gpg_agent = false,
    devops = true, -- scoped project execution and Codex agent socket
    container_api = false,
  },
  diagnostics = {
    enabled = false,
    profile = "none",
    record_environment = false,
    record_gpu = false,
    record_lifecycle = false,
    max_bytes = 1048576,
    retention_count = 3,
  },
  transient = {
    cpu_weight = 100, -- workload cgroup weight (bounded by broker class ceiling)
    nice = 0,
    memory_max_bytes = 0, -- 0 = inherit broker/service ceiling
    tasks_max = 0, -- 0 = inherit broker/service ceiling
    timeout_start_sec = 30,
    timeout_stop_sec = 20,
  },
}
