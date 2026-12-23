-- WPE-specific restrictions. These ceilings can only narrow existing
-- managed application, network, OS consent and immutable safety limits.
return {
  allow_http = false,
  allow_developer_extras = false,
  allow_external_open = false,
  allow_arbitrary_origins = false,
  registry_limit = 1024,
  origin_limit = 64,
  download_limit_bytes = 1073741824,
  deny_permissions = {"geolocation", "midi", "gamepad"},
}
