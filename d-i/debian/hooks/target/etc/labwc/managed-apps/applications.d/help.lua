-- help: offline native GTK4 documentation reader (fixed Cairo renderer).
-- Offline-only (isolated profile, no network/Xwayland/GPU acceleration/privacy actions).
return {
  schema = 2,
  mode = "launch", -- fixed Cairo reader; no hardware-accelerated actions
  actions = {
    Launch = true,
    Normal = false,
    IntelAccelerated = false,
    NvidiaAccelerated = false,
    PurePrivacy = false,
    TemporaryProfile = false,
  },
  display = {
    backend = "wayland",
    xwayland_compatibility = false,
    window_id = "org.labwc.Help",
  },
  graphics = {
    acceleration = false, -- Cairo-only GTK4 reader (GDK_DISABLE=gl,vulkan,dmabuf)
    renderer = "cairo",
    gpu_fallback = "software",
  },
  storage = {
    mode = "account", -- read-only installed documentation catalog
  },
  network = {
    enabled = false, -- strictly offline reader confined by AppArmor
    profile = "isolated",
  },
  resources = {
    gpu_devices = false,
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
