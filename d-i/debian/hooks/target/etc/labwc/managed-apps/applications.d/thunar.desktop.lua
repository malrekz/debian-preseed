-- thunar.desktop: pinned generic Wayland file manager overlay.
-- Direct account-owned host execution (not a named persistent sandbox);
-- no network profile enrollment, private Xwayland or custom argv injection.
return {
  schema = 2,
  mode = "intel", -- auto | launch | intel | nvidia
  actions = {
    Launch = true,
    Normal = true,
    IntelAccelerated = true,
    NvidiaAccelerated = true,
    PurePrivacy = false, -- unsupported on generic Wayland entries
    TemporaryProfile = true,
  },
  display = {
    backend = "wayland",
    xwayland_compatibility = false,
  },
  graphics = {
    acceleration = true,
    renderer = "auto",
    gpu_fallback = "software",
  },
  storage = {
    mode = "account", -- direct account-owned desktop file manager
  },
  network = {
    enabled = true, -- unenrolled ordinary generic host-account launch
  },
  resources = {
    gpu_devices = true,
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
  },
}
