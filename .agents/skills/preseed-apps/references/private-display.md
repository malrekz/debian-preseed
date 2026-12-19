# Private display compatibility

Use the relevant section; root execution policy applies.

## Admission and opt-in

- The private display and the `xwayland_compatibility` preference are one
  feature. The maintained implementation is
  `scripts/native/application/private_display.nim` and its native launcher,
  supervisor, payload gate, Xwayland shim and confinement contracts. It may
  be optimized and redesigned. Historical dedicated vendor compatibility
  routes are not part of the installed application inventory; do not
  resurrect them, treat them as exceptions, or infer a vendor ban from
  absence of a package or registry entry.
- Every application is intended to be able to opt into this generic feature
  by setting `xwayland_compatibility = true` in its administrator-managed
  application Lua overlay. Do not introduce an application-name, family,
  vendor or executable allowlist/denylist for display selection. Ordinary
  executable admission is still required: the display setting never grants
  arbitrary execution, resources, network, GPU, identity or filesystem access.
  Preserve the selected application's actual backend and confinement; wire
  missing backend adapters rather than weakening them. If a route is not yet
  implemented, report that limitation accurately and reject rather than
  silently ignoring a requested display or falling back to the host.
- Ship `xwayland_compatibility = false` in defaults.lua and no enabled
  application overlays. No currently installed application requires it.
  Do not disable or change other launch, action, resource, GPU or network
  preferences. A user can opt in for a particular application later; the
  global shipped default stays false. Preference publication and launch
  admission must agree.
## Exact lifecycle

- The existing application owner retains its lifetime lock, sandbox, mounts,
  network lease and backend-specific protections. Start the private nested
  Labwc compositor and Xwayland only for an opted-in launch. Retain private
  Wayland/X11 sockets, namespace-local endpoints, exact peer and descriptor
  identity, sealed authorization, validated readiness and bounded teardown.
  Do not inherit caller-supplied DISPLAY/WAYLAND_DISPLAY overrides.
- No global or shared Xwayland fallback, cross-session display/socket
  discovery, host X11 access, ambient loader injection or broad AppArmor
  grants. Reuse the application's existing reviewed execution and resource
  policy rather than adding a second application inventory. Maintain the
  ordinary Wayland path with no private-display processes when disabled.
## Consumer and fixture closure

- Trace build and publication closure, application preferences, backend
  dispatch, AppArmor transitions, mount and socket isolation and tests.
  User acceptance exercises arbitrary registered application identities, opt-in and opt-out,
  rejected or unfinished backend routes, unchanged resource grants,
  concurrent separate sessions, cancellation, readiness and deterministic
  cleanup in an approved isolated guest. Do not require installing legacy
  applications to validate this generic feature.
