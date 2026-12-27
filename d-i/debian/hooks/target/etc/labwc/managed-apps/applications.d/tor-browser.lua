-- tor-browser: dedicated RAM-only Mozilla browser (mandatory RAM state,
-- dedicated tor transport profile, empty session D-Bus filter, ANOM privacy action).
-- Cannot be made persistent; preserves MemorySwapMax=0 and isolated DNS/proxy routing.
return {
  schema = 2,
  mode = "intel", -- auto | launch | intel | nvidia | pure-privacy | temporary
  actions = {
    Launch = true,
    Normal = true,
    IntelAccelerated = true,
    NvidiaAccelerated = true,
    PurePrivacy = true, -- mapped from desktop ANOM action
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
    video_decode = true,
    webgl = true,
    gpu_fallback = "software",
  },
  storage = {
    mode = "ram", -- mandatory RAM-only profile; never persistent
    persist_config = false,
    persist_data = false,
    persist_cache = false,
    persist_state = false,
    share_temp = false,
    document_portal = false,
    integration = {
      theme = false,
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
    profile = "tor", -- broker-owned Tor topology; no host DNS/proxy fallback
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
    -- Tor preserves an empty session filter and read-only UPower system filter.
    portals = false,
    portal_services = {
      ["org.freedesktop.portal.FileChooser"] = false,
      ["org.freedesktop.portal.Documents"] = false,
      ["org.freedesktop.portal.OpenURI"] = false,
      ["org.freedesktop.portal.ScreenCast"] = false,
      ["org.freedesktop.portal.Screenshot"] = false,
      ["org.freedesktop.portal.Print"] = false,
      ["org.freedesktop.portal.Notification"] = false,
      ["org.freedesktop.portal.Camera"] = false,
      ["org.freedesktop.portal.Settings"] = false,
    },
    services = {
      ["org.freedesktop.Notifications"] = false,
      ["org.freedesktop.secrets"] = false,
      ["org.kde.StatusNotifierWatcher"] = false,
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
