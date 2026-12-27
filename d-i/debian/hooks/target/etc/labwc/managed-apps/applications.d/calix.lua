-- calix: direct GTK calendar client (Cairo renderer, local SQLite storage).
-- Preserves com.ianswope.Calix compositor ID, primary GPG gate, local calendar
-- databases/reminders and tcp_only network profile selection.
return {
  schema = 2,
  mode = "launch", -- auto | launch | intel | nvidia | temporary
  actions = {
    Launch = true,
    Normal = true,
    IntelAccelerated = true,
    NvidiaAccelerated = true,
    PurePrivacy = false, -- direct owner has no pure-privacy backend
    TemporaryProfile = true,
  },
  display = {
    backend = "wayland",
    xwayland_compatibility = false,
    window_id = "com.ianswope.Calix",
  },
  graphics = {
    acceleration = true,
    renderer = "cairo", -- preserves GTK Cairo renderer (GDK_DISABLE=vulkan,gl,egl)
    gpu_fallback = "software",
  },
  storage = {
    mode = "account", -- direct account-owned SQLite calendars and local reminders
  },
  network = {
    enabled = true,
    profile = "tcp_only", -- broker-owned profile for optional CalDAV synchronization
    proxy = "profile",
  },
  resources = {
    gpu_devices = true,
    gpg_agent = true, -- mandatory primary GPG admission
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
    cpu_weight = 100,
    io_weight = 100,
    nice = 0,
    memory_max_bytes = 0,
    tasks_max = 0,
    timeout_start_sec = 30,
    timeout_stop_sec = 20,
    arguments = {},
  },
}
