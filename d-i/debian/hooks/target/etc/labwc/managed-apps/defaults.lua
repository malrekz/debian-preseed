-- System-wide managed application preferences (Schema 2).
-- Preferences narrow or select within compiled native capabilities; they never
-- grant executables, raw paths, environment variables or firewall rules.
-- Individual files in applications.d/<app>.lua override supported keys.
-- Explicit admitted desktop actions take precedence over the default mode.
-- app.lua.template is documentation only and is never evaluated at runtime.
return {
  schema = 2,
  -- Universally applicable defaults shared across all scopes.
  common = {
    diagnostics = {
      enabled = false,
      profile = "none", -- none | graphics | gtk | qt | electron | xwayland | full
      record_environment = false,
      record_gpu = false,
      record_lifecycle = false,
      max_bytes = 1048576, -- 65536..8388608 (64 KiB..8 MiB)
      retention_count = 3, -- 1..10
    },
    transient = {
      cpu_weight = 100, -- 1..10000 | "default"
      nice = 0, -- 0..19 | "default"
      memory_max_bytes = 0, -- 0 (inherit ceiling) | 67108864..1099511627776 (64 MiB..1 TiB)
      tasks_max = 0, -- 0 (inherit ceiling) | 1..65535
      timeout_start_sec = 30, -- 1..120
      timeout_stop_sec = 20, -- 1..20; bounded by native teardown deadline
    },
  },
  -- Defaults for named managed desktop applications (applications.d/<canonical-id>.lua).
  named = {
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
      backend = "wayland", -- wayland | none
      xwayland_compatibility = false, -- must stay false globally; opt-in per eligible app only
      window_id = "", -- app-only exact compositor app ID; must stay empty globally
    },
    graphics = {
      acceleration = true,
      renderer = "auto", -- auto | opengl | vulkan | software | cairo
      video_decode = true,
      video_encode = false,
      webgl = true,
      webgpu = false,
      gpu_fallback = "software", -- software | reject
    },
    storage = {
      mode = "persistent", -- account | persistent | private-tmpfs | ram | dedicated
      persist_config = true,
      persist_data = true,
      persist_cache = true,
      persist_state = true,
      share_temp = true,
      document_portal = true,
      integration = {
        theme = true,
        media = false,
        workspace = "deny", -- deny | ro | rw
        native_messaging = false,
        database = false,
        vendor_state = true,
        external_shares = false,
      },
    },
    network = {
      enabled = true,
      proxy = "profile", -- profile | forbid
    },
    resources = {
      -- Booleans request within compiled ceilings; false denies, true never creates a capability.
      -- Fixed audio and clipboard endpoints are outside per-app resource switches.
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
      gpg_agent = true,
      devops = false,
      container_api = false,
    },
    dbus = {
      -- Filtered xdg-dbus-proxy interfaces only; never grants a raw host bus.
      portals = true,
      portal_services = {
        ["org.freedesktop.portal.FileChooser"] = true,
        ["org.freedesktop.portal.Documents"] = true,
        ["org.freedesktop.portal.OpenURI"] = true,
        ["org.freedesktop.portal.ScreenCast"] = false,
        ["org.freedesktop.portal.Screenshot"] = false,
        ["org.freedesktop.portal.Print"] = false,
        ["org.freedesktop.portal.Notification"] = true,
        ["org.freedesktop.portal.Camera"] = false,
        ["org.freedesktop.portal.Settings"] = true,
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
    transient = {
      io_weight = 100, -- 1..10000 | "default"
    },
  },
  -- Defaults for generic desktop applications (optional applications.d/<full-desktop-id>.lua).
  -- Ordinary generic host-account launch stays unenrolled unless explicitly configured.
  generic = {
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
      renderer = "auto", -- auto | opengl | vulkan | software | cairo
      gpu_fallback = "software", -- software | reject
    },
    storage = {
      mode = "account", -- account | private-tmpfs
    },
    network = {
      enabled = true,
    },
    resources = {
      gpu_devices = true,
    },
    transient = {
      io_weight = 100, -- 1..10000 | "default"
    },
  },
  -- Defaults for headless service workloads (codex, podman).
  service = {
    display = {
      backend = "none",
    },
    network = {
      enabled = true,
      proxy = "profile", -- profile | forbid
    },
  },
}
