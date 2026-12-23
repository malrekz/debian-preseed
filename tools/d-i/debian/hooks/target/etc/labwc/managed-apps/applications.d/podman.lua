-- podman: authenticated rootless container service workload (no desktop alias or GUI).
-- Preserves HTTPS-only container_tcp external policy via managed-network broker;
-- enforces separate container API endpoint grant and per-container workload leases.
return {
  schema = 2,
  display = {
    backend = "none", -- headless service
  },
  network = {
    enabled = true,
    profile = "container_tcp", -- enrolled HTTPS-only container profile
    proxy = "profile",
  },
  resources = {
    ssh_agent = false,
    gpg_agent = false,
    devops = true, -- devops account rootless container runtime
    container_api = true, -- scoped Podman API service socket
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
    cpu_weight = 100, -- per-workload cgroup weight (bounded by broker class ceiling)
    nice = 0,
    memory_max_bytes = 0, -- 0 = inherit broker/service ceiling
    tasks_max = 0, -- 0 = inherit broker/service ceiling
    timeout_start_sec = 30,
    timeout_stop_sec = 20,
  },
}
