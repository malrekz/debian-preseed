-- ledger-live: persistent Electron hardware-wallet manager.
-- Preserves vendor AppRun, private Ledger state, and scoped Ledger USB/hidraw
-- active-seat hotplug admission (including Ledger Stax and firmware modes;
-- never grants blanket /dev/bus/usb or arbitrary hidraw access).
return {
  schema = 2,
  mode = "intel", -- auto | launch | intel | nvidia | temporary
  actions = {
    Launch = true,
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
      [".config/user-dirs.dirs"] = "ro",
      [".config/gtk-3.0"] = "ro",
      [".config/gtk-4.0"] = "ro",
      [".config/l3afpad"] = "ro",
      [".config/dconf"] = "ro",
      [".config/qt5ct"] = "ro",
      [".config/qt6ct"] = "ro",
      [".config/Kvantum"] = "ro",
      [".config/fontconfig"] = "ro",
      [".local/share/icons"] = "ro",
      ["Downloads"] = "rw",
      ["Documents"] = "rw",
      ["Pictures"] = "rw",
    },
    persistent_paths = {
      [".cache/Ledger Live"] = true,
      [".config/Ledger Live"] = true,
      [".config/Ledger Wallet"] = true,
      [".config/ledger-live-desktop"] = true,
      [".local/share/Ledger Live"] = true,
    },
    runtime_members = {
      ["doc"] = true,
    },
    absolute_members = {
      ["opt_ledger_live"] = true,
    },
    integration = {
      theme = true,
      media = false,
      workspace = "deny",
      native_messaging = false,
      database = false,
      vendor_state = false,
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
    usb = true, -- scoped Ledger USB vendor/product active-seat nodes
    usb_hotplug = true, -- filtered Ledger Stax/Nano attach/remove lifecycle
    hidraw = true, -- scoped Ledger hidraw active-seat ACL nodes only
    game_devices = false,
    gpu_devices = true,
    screen_capture = false,
    printing = false,
    removable_media = false,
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
      ["org.kde.StatusNotifierWatcher"] = true,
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
    timeout_start_sec = 30,
    timeout_stop_sec = 20,
    arguments = {},
  },
}
