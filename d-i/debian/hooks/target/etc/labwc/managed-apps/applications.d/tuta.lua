-- tuta (canonical ID: tutanota): persistent Electron mail client.
-- Preserves tutanota -> tuta.lua mapping, required user-dirs.dirs, isolated
-- desktop-integration binds, StatusNotifierItem-2-1 tray ownership, secrets and
-- approved media/Syncthing mounts.
return {
  schema = 2,
  mode = "intel", -- auto | launch | intel | nvidia | temporary
  actions = {
    Launch = true,
    Normal = true,
    IntelAccelerated = true,
    NvidiaAccelerated = true,
    PurePrivacy = false,
    TemporaryProfile = true,
  },
  display = {
    backend = "wayland",
    xwayland_compatibility = false,
    window_id = "",
  },
  graphics = {
    acceleration = true,
    renderer = "opengl",
    video_decode = false,
    video_encode = false,
    webgl = true,
    webgpu = false,
    gpu_fallback = "software",
  },
  storage = {
    mode = "persistent",
    persist_config = true,
    persist_data = true,
    persist_cache = true,
    persist_state = true,
    share_temp = true,
    document_portal = true,
    home_mounts = {
      [".config/user-dirs.dirs"] = "ro", -- required by tutanota catalog
      ["Desktop"] = "rw",
      ["Documents"] = "rw",
      ["Downloads"] = "rw",
      ["Music"] = "rw",
      ["Pictures"] = "rw",
      ["Public"] = "rw",
      ["Templates"] = "rw",
      ["Videos"] = "rw",
      ["Workspace"] = "rw",
      ["Syncthing"] = "rw",
    },
    persistent_paths = {
      [".cache/tutanota-desktop"] = true,
      [".config/tutanota-desktop"] = true,
      [".local/share/tutanota-desktop"] = true,
      [".local/state/tutanota-desktop"] = true,
    },
    runtime_members = {
      ["doc"] = true,
    },
    absolute_members = {
      ["opt_tuta_mail"] = true,
    },
    integration_members = {
      ["tuta_integration_config"] = true,
      ["tuta_integration_applications"] = true,
      ["tuta_integration_icons"] = true,
    },
    integration = {
      theme = true,
      media = true,
      workspace = "rw",
      native_messaging = false,
      database = false,
      vendor_state = true,
      external_shares = false,
    },
  },
  network = {
    enabled = true,
    profile = "general",
    proxy = "profile",
  },
  resources = {
    camera = false,
    usb = false,
    usb_hotplug = false,
    hidraw = false,
    game_devices = false,
    gpu_devices = true,
    screen_capture = false,
    printing = false,
    removable_media = true,
    ssh_agent = false,
    gpg_agent = true,
    devops = false,
    container_api = false,
  },
  dbus = {
    portals = true,
    portal_services = {
      ["org.freedesktop.portal.FileChooser"] = true,
      ["org.freedesktop.portal.Documents"] = true,
      ["org.freedesktop.portal.OpenURI"] = true,
      ["org.freedesktop.portal.ScreenCast"] = false,
      ["org.freedesktop.portal.Screenshot"] = false,
      ["org.freedesktop.portal.Print"] = false,
      ["org.freedesktop.portal.Notification"] = true,
    },
    services = {
      ["org.freedesktop.Notifications"] = true,
      ["org.freedesktop.secrets"] = true,
      ["org.kde.StatusNotifierWatcher"] = true, -- owns org.freedesktop.StatusNotifierItem-2-1
      ["org.freedesktop.UPower"] = true,
      ["org.freedesktop.login1"] = false,
      ["org.mpris.MediaPlayer2"] = false,
    },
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
    timeout_start_sec = 20, -- matches Tuta kwallet startup budget
    timeout_stop_sec = 20,
    arguments = {},
  },
}
