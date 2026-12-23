-- System break policy; upstream TOML remains the timer/user toggle authority.
return {
  schema = 1,
  overlay = true,
  pause_media = true,
  apps = {
    break_phase = { "calix", "agenda" },
    long_break_phase = { "calix", "agenda" },
  },
}
