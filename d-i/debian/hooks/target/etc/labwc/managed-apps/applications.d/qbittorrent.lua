-- qbittorrent: dedicated native torrent owner (storage transaction, lock FD,
-- QtLocalPeer forwarding, imported torrent operands, brokered peer-port lease).
-- PurePrivacy uses the distinct disposable privacy route; never spawns a second lease.
return {
  schema = 2,
  mode = "intel", -- auto | launch | intel | nvidia | pure-privacy | temporary
  actions = {
    Launch = true,
    Normal = true,
    IntelAccelerated = true,
    NvidiaAccelerated = true,
    PurePrivacy = true,
    TemporaryProfile = true,
  },
  display = {
    backend = "wayland",
    xwayland_compatibility = false,
    window_id = "",
  },
  graphics = {
    acceleration = true,
    renderer = "auto",
    gpu_fallback = "software",
  },
  storage = {
    mode = "dedicated", -- dedicated /run/media/<user>/bittorrent/.qbittorrent-profile store
    document_portal = false,
    integration = {
      theme = true, -- qt6ct / Kvantum read-only appearance binds in torrent gate
    },
  },
  network = {
    enabled = true,
    profile = "high_concurrency", -- broker-owned profile with dedicated peer-port ingress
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
    removable_media = false,
    ssh_agent = false,
    gpg_agent = true, -- mandatory primary GPG admission
    devops = false,
    container_api = false,
  },
  dbus = {
    portals = true,
    portal_services = {
      ["org.freedesktop.portal.FileChooser"] = true,
      ["org.freedesktop.portal.Documents"] = false,
      ["org.freedesktop.portal.OpenURI"] = true,
      ["org.freedesktop.portal.ScreenCast"] = false,
      ["org.freedesktop.portal.Screenshot"] = false,
      ["org.freedesktop.portal.Print"] = false,
      ["org.freedesktop.portal.Notification"] = true,
    },
    services = {
      ["org.freedesktop.Notifications"] = true,
      ["org.freedesktop.secrets"] = false,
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
