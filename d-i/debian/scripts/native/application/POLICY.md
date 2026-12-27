# Native managed-application policy

> Source/operating reference only; read the affected section. Follow root AGENTS.md. Optional scoped non-executing syntax/lint/format checks are allowed; operating procedures, tests, full validation, builds, generation and runtime acceptance are user/operator-only.

`profiles.lua` declares capability and executable ownership. `policy.json`
is the complementary data-only policy for graphics, literal arguments, family
adapters, private persistent resources and specialized state. No Python module,
Lua VM, shell command or policy expression is evaluated to compile it.

The JSON is an authored source, not a generated installer product. Initial
migration projected the existing reviewed literal policies into resolved data:
tuple aliases, tuple spreads, dictionary defaults and fixed graphics overlays
have explicit values, while mode precedence is retained by the compiler.
There are no Python calls, ASTs or module references in this policy.

The installer stages only `profiles.lua`, `policy.json` and the authenticated
build-only `policy_compiler.py` for payload-gate, named/configured supervisors
and session discovery/dispatch. The compiler checks the complete policy before
writing owner-specific Nim modules, and both input catalogs and generated
products participate in the existing source fingerprint. They are never
installed as runtime modules. No legacy reference or fallback participates in
compilation.

The remaining Python launch/preparation routes still require their existing
runtime package; retiring those callers and their AppArmor and installation
contracts is a separate required source migration. The old compiler scripts
have been removed from the installer source tree and retained under
`tests/fixtures/` solely as differential oracles. The isolated parity
regression compares all three emitted Nim modules byte-for-byte; it also
exercises malformed and unauthorized policy.

## Runtime retirement boundary

The production compilation and launch-plan tests run independently of the
historical Python policy fixture. The differential tests are still a separate
migration gate until their historical reference inputs can be frozen or
replaced by native behavioral assertions.

Complete retirement requires the following ordered cutover:

1. Native public launch entrypoints must own the complete argument, required
   runtime-file, account, credential and session admission contract now held
   by the Python bootstrap and CLI. Named applications and configured generic
   Wayland/Electron applications must retain separate scoped admission.
2. Transfer the remaining runtime preparation into bounded native owners:
   environment and device selection, persistent and temporary mount
   preparation, privacy identity and RAM-backed state, proxy and network
   leases, DevOps preparation and private display routing.
   Keep explicit supervisor ownership and reverse-order cleanup of
   acquired resources. Do not silently downgrade a rejected launch to direct
   execution or introduce a legacy runtime fallback.
3. Switch every public entrypoint and remaining external consumer of
   `labwc_managed_app` to its native interface. Review AppArmor execution
   transitions, user-unit dependencies, session teardown and both desktop
   role package manifests before removing package access.
4. Only after isolated source, admission, process-lifecycle and real
   installation tests demonstrate those paths are complete, remove
   `desktop_stage_labwc_managed_app_python_modules`, the runtime package
   inventory, bootstrap scripts and old source modules. Regenerate the
   placeholder registry, suite payloads and receipts with the repository
   build. Require native ELF publication and installed-system checks rather
   than a Python package-presence check.

The language boundary is about responsibility, not blanket interpreter
removal. Use Nim for system-level authority, durable process owners, security
boundaries and performance-critical operations. LuaJIT is also appropriate for
lightweight entrypoints and dynamic desktop controls when it provides a simpler,
bounded implementation. Python remains suitable for installer orchestration,
data processing, configuration generation and tests, and may serve other
well-scoped tasks where justified. Do not retain obsolete Python entrypoints
or system lifecycle implementations as fallbacks.

The shared installer build driver and data compiler may use Python during
installation; neither is an installed managed-application runtime dependency.

## Runtime LuaJIT preferences (Schema 2)

The runtime preferences under `/etc/labwc/managed-apps/` use strict Schema 2
declarative Lua (`schema = 2` mandatory; no legacy versionless aliases or
executable expressions). A bounded pre-Lua literal scanner rejects duplicate
lexical keys, expressions, computed keys, floats, and oversized tables before
the one-shot, seccomp-confined, interpreter-only LuaJIT child evaluates the
trusted root-owned `defaults.lua` and selected `applications.d/<app>.lua` into
a fixed 16 KiB version-2 binary frame (`MAP\x02`).

Every shipped application, headless service (`codex.lua`, `podman.lua`), and
pinned generic Wayland identity (`thunar.desktop.lua`, `l3afpad.desktop.lua`, `timeshift-gtk.desktop.lua`)
enumerates all Schema 2 sections (`mode`, `actions`, `display`, `graphics`,
`storage`, `network`, `resources`, `dbus`, `diagnostics`, `transient`) with
explicit concrete decisions and catalog-keyed resource/member IDs. See
`docs/reference/managed-applications.md` for the complete field contract.

Each preference snapshot carries a SHA-256 policy revision digest bound across
session dispatch, discovery, supervisor, broker, and payload gate admission.
A disabled effective action is rejected for both explicit requests and `Default`
(`auto`) resolution. Unenforceable restrictions (such as splitting bidirectional
PipeWire/Pulse audio without mediation, denying compositor-owned Wayland
clipboard, or requesting unisolated direct-host denials) fail closed.

Registered system overrides publish `Exec=/usr/local/bin/labwc-app
%k -- <vendor operands>` with the exact field code (or no field code).
The single positional identity is required; missing or unexpanded `%k` and
multiple identities are rejected, with no alternate ID or GIO environment
fallback. Manual callers may supply a bare registered ID, local path or file
URI. Only the native policy may select an executable. A root-owned,
content-gated system reconciler owns generated desktop entries; the account
helper no longer creates overrides or a private dock catalog. Existing account
overrides remain user-owned and take precedence. A manual invocation may use
`labwc-app chromium.desktop`; use `--` before payload arguments. Desktop
consumers must retain their original file identity and expand `%k` correctly.

The public entrypoint is compiled Nim. It parses bounded argv and uses the
domain-gated native session dispatcher directly. The fixed read-only
discovery executable resolves registry identity and missing-display recovery.
Ordinary named service reentry uses native preparation, and sandboxed requests
replace themselves with the existing native supervisor after sealing the v7
request. The independent capture domain uses native session submission. ChatGPT service reentry also uses the native handoff. Its optional DevOps
resources are projected from admitted fixed paths; missing optional tools,
work areas and IPC endpoints do not prevent launch. The private Python
preparation executable is not installed. Mandatory isolation and network
admission still apply. The dedicated torrent runtime owner remains separate. The documentation-only `app.lua.template`
is never evaluated by LuaJIT or included in the policy fingerprint.

The default mode is resolved from the trusted global Lua defaults with an
optional per-application overlay. Missing overlays inherit; unsafe existing
files fail closed. Explicit desktop actions select an admitted mode. The
ChatGPT capture and dedicated torrent service remain independent authorities
behind the common entrypoint. The public legacy mode/application positional
syntax is rejected. Named manager reentry has a separate fixed option
envelope and must consume the expected marker and prove native cgroup
membership without submitting another unit. ChatGPT's fixed capture request
requires the existing enforced capture domain. Generic executable matching
uses the inverse of the same bounded Lua desktop map, not a second ID table,
and delegates ordinary and temporary named actions to the common launcher. Help retains its independent public wrapper.
A generic desktop entry uses the same `%k --` envelope as a registered
entry. The native Lua mapping lookup distinguishes absence from invalid data.
For an absent identity, native discovery admits the direct executable from the
exact trusted vendor desktop file. Complex shell/env-prefixed generic commands
are not accepted as direct desktop identities. An optional full-ID overlay
(e.g. `applications.d/thunar.desktop.lua`) extends the global `defaults.lua`;
missing overlays inherit. Unknown generic desktops use the ordinary Wayland
backend; registered Electron/browser identities keep their compiled families.
The global Lua file is the only default graphics-policy owner; desktop.conf
records hardware availability only. An unavailable implicit accelerator falls
back to ordinary launch; an explicit accelerator action is rejected.
Generic normal transient services also consume Lua CPUWeight, IOWeight, Nice,
and bounded TimeoutStopSec. Restricted internal command owners retain their
exact private family/mode worker protocol, not a public `labwc-app` option.
The inherited app-bwrap route is limited to the two pinned Wayland desktop IDs
and cannot cross the named dispatch boundary. It fails closed if the sandbox
cannot access trusted session/policy resources. Complete native replacement
of the remaining private preparation workers remains outstanding.

Crystal Dock 2.16 truncates Exec at the first field code. The same system
reconciler derives a minimal root-owned dock XDG view of receipt-owned managed
entries with `gio launch <canonical.desktop>` and only the original file/URL
field code. GIO expands `%k` from the actual canonical entry. No user desktop
files are created, copied or modified; normal consumers continue reading the
canonical system entries.

## Private display owner (development increment)

`private_display.nim` implements the internal nested Labwc lifecycle and a
bounded local readiness exchange. The separate private Xwayland exec shim
accepts only the compositor's rootless descriptor grammar, disallows TCP and
ambient loader injection, and checks the inherited Unix listeners, connected
WM/Wayland endpoints and optional writable display pipe. A private runtime
and namespace-local display socket names replace ambient display values.
The compositor uses the existing Wayland backend with a fixed config, no
session bus, and activation-environment publication disabled. The application
and compositor are directly supervised via pidfds and one cancellation FD;
the outer pinned PID namespace remains the final descendant-cleanup boundary.

The generic private-display feature is selected with the administrator's
per-application Lua preference `xwayland_compatibility = true`. The shipped
default is false and no application overlay enables it. There must be no
application-identity allowlist or blacklist for display selection. Registered
execution, backend-specific sandbox resources and confinement remain separate
mandatory admission contracts. Historical vendor compatibility owners are not
installed application routes and must not be revived as special cases.

The current native production route is identity-independent for named
persistent applications using the private network namespace and ordinary
launch/GPU modes. It projects the admitted mounts, removes the outer Wayland
bind, connects the outer stream itself and seals the private packet. The
ordinary and private standard domains share the exact same named payload
policy; the Code variant retains its separate execution policy. The sealed
gate checks the selected exact label. CONNECT payloads retain inert loader
fields and their bounded shutdown contract. Other backend adapters (direct,
host-network/synthetic identity, RAM/privacy, temporary, dedicated and
unregistered generic launchers) remain implementation work; reject unfinished
routes explicitly rather than ignoring an opt-in or weakening confinement. The ordinary named command validator never admits the private
packet. The installer publishes the fixed Labwc config and native Xwayland
shim; isolated compositor, AppArmor and fd-isolation acceptance remains
required. Do not claim universal backend support without that evidence.


## Fixed desktop favorites

Waybar's five application buttons use a separate short-lived native GIO
favorite launcher. Labwc's existing registered application shortcuts use the
same route. The file-manager shortcut follows the effective inode/directory
MIME association; the handler must be a managed, non-D-Bus-activatable
GUI desktop entry. Terminal, notes, Tuta, and Sleek resolve their exact
published desktop IDs. The dedicated favorite AppArmor domain permits only
the fixed terminal, managed and generic Wayland launchers and read-only
GIO metadata. It has no menu/debug/manager route. The root and account
reconcilers publish a canonical managed main Exec for these entries.
The private dock view retains the same entry IDs and action choices.

## Desktop action preferences

The optional `actions` table in defaults.lua or an application overlay accepts
only boolean values for Launch, IntelAccelerated, NvidiaAccelerated,
PurePrivacy and TemporaryProfile. ANOM uses the PurePrivacy restriction.
An explicit false denies that action at native admission, even if a stale
.desktop action is still visible. The configured automatic mode is independent
of explicit action visibility. True never enables an otherwise unauthorized
mode or resource. Application overlays inherit unspecified keys. Action visibility is projected by the existing native session-discovery ELF's
read-only desktop-action-policy operation. It batches the fixed registered
application inventory, checks native mode and hardware admission, and uses the
same isolated Lua evaluator. Root package reconciliation has an explicit
read-only owner exception; ordinary runtime preference reads retain their
existing owner exclusion. The package and account/dock publishers intersect
their fixed action sets with the result, including ANOM's PurePrivacy mode.
The root cache includes exact trusted Lua inputs and helper identity;
both path units observe administrator preference changes. Generic (unregistered)
launchers retain their existing policy. A rejected or malformed projection
does not authorize an action; launch admission is independent of publication.
Staged project fallback entries may retain their original actions until account
reconciliation; their activation is still subject to native admission.

## Native resource attenuation

The optional resources table admits network_lease, camera_devices,
usb_devices and game_devices as booleans. False restricts the existing
native recipe; true only removes the Lua restriction and cannot expand the
compiled policy. The named sandbox supervisor independently loads these
preferences before resource preparation. It removes the lease request and
updates the existing proxy offline argument and resolver together, or removes
complete direct device-bind operations before sealing the Bubblewrap recipe.
HID exposure is conservatively removed if either USB or game-device mounts
are restricted. These are specific lease/device-mount restrictions, not a
promise that portal services or camera/audio brokers cannot act on behalf of
clients. Direct and temporary-profile owners and the fixed ChatGPT
host-network route cannot silently ignore unsupported restrictions. Further
granular storage/IPC policy remains native work.

Normal-mode torrent now enters the common native transient-service dispatcher.
The native service has the normal session lifetime gate and torrent-specific
SIGINT stop signal. Its dedicated storage and peer-port adapter independently
rechecks the requested mode, exact service cgroup and Lua lease restriction.
An offline-restricted launch never forwards a request to an existing instance:
it requires the storage lock and no live IPC endpoint. This is new-launch
attenuation, not retroactive lease revocation; stop an existing session
before applying the offline policy. The Python torrent storage and peer-port
lifecycle adapter remains until that separate native cutover is complete.

The package and account/dock publication paths now submit their exact alias
inventory to the native batch policy operation. One confined Lua worker checks
every pair against applications.lua before action visibility is projected; a
changed or inconsistent snapshot fails before publication. Named Launch and
PurePrivacy actions are projected separately from generic accelerator actions
(Tor retains ANOM rather than a duplicate privacy action). Both system and
session path units watch individual staged overlays as well as their directory.
An additional desktop alias still needs explicit publisher metadata; the Lua
map alone does not grant a new executable or capability profile.

Named persistent peripheral discovery is now native-owned. The supervisor
selects camera, USB, hotplug, controller and shared HID classes before any
scan, verifies exact directory ownership and character-device types, retains
the active-seat DAC checks, and bounds and sorts the inventory, including an
aggregate scan budget across USB buses. The transitional
adapter cannot submit peripheral bind operations; it retains only the
independently selected GPU recipe. Privacy/RAM backends cannot gain ordinary
peripherals. The actual device and hotplug behavior requires isolated target
validation; this is not a new portal or D-Bus permission.

## Native CONNECT entrypoint

The existing labwc-proxy-session payload interface is compiled as a single
native ELF. No Python preparation handoff remains. Native admission checks
the fixed application/argument grammar, exact enforced sandbox child label,
no_new_privs and the immutable proxy configuration. Vivaldi cache seeding
preserves existing vendor data; qBittorrent rewrites only the fixed Network
proxy port field. Both use a pinned, no-symlink profile directory, bounded
reads and atomic private-file publication. The supervised peer-port restart
uses the same ELF's fixed restoration operation, not a second interpreter.
Historical Python behavioral cases are retained only in test fixtures.

### Browser transport and DNS policy

Managed browser launchers obtain their immutable network selection from
the root-owned Schema 2 application overlay's `network.profile`. The
selected profile determines topology, independent protocols and DNS view;
its named firewall is the only traffic authorization. The native
managed-network broker, not a browser proxy preference, owns transport.
Unsupported or unqualified selected transports fail closed before payload
startup; the browser is not silently moved onto a direct network.

The native supervisor constructs the per-lease mandatory browser policy
overlay. Chromium, Edge and Vivaldi use `ProxyMode = direct` and
`DnsOverHttpsMode = off`. A stale DoH URI template is removed, and a
supplemental mandatory policy file cannot declare a competing resolver
mode or URI template. Mullvad Browser uses a locked none-mode proxy
policy and locked disabled `DNSOverHTTPS`; any competing
`network.trr.mode` preference is removed after vendor/managed policy
merging. Its unrelated bundled policies, extensions and explicit
privacy preferences remain intact. Tor retains its distinct transport
role. DNS requests must use the resolver published for the effective
lease. Application-level settings complement the kernel endpoint
restrictions; arbitrary user or extension DoH concealed in otherwise
permitted HTTPS cannot generally be distinguished by L4 enforcement.

The legacy per-browser HTTP/CONNECT configuration is not the selected
Schema 2 data plane. It does not carry general UDP or qualify the live
HEV SOCKS5 association lifecycle. Ordinary permitted TCP and UDP in the
selected native profile must support their actual protocols, including
HTTPS/WebSocket and HTTP/3/ICE where the browser's own privacy policy and
remote service permit them. No additional application proxy listener,
per-site bypass, unauthenticated relay or implicit transport fallback is
authorized by browser settings.

## Native generic transient environment (development increment)

The native session dispatcher now projects the final transient-service
application environment after account/session admission, before constructing
its systemd recipe. It owns Thunar's GIO/GVfs and rendering overrides,
FocusWriter's shared runtime directory, the session marker, the exact
configured-supervisor environment inventory and the compositor PID's narrow
Tweaks-only propagation. The transitional Python caller retains unit naming,
GPU/vendor preparation and diagnostic registration. The legacy complete
transient recipe is retained only for parity regressions; it is no longer
called by the production dispatch path. Thunar's pre-dispatch diagnostic
record is labeled requested rather than final because Nim applies its
final GDK override. No new process or service is introduced.

## Native named runtime-file admission

All nine legacy runtime-file prerequisite sets now have a closed field in
the authenticated application policy and the compiled native registry. The
session-discovery owner checks them after account and exact service-cgroup
admission and before returning the named reentry environment. The check is
bounded by the existing reentry deadline; it requires a readable regular
file owned by the system owner and rejects group/world-writable targets.
Packaged soname symlinks remain supported. The discovery profile receives only
the exact prerequisite read rules (including matching versioned sonames),
not application execution or mount authority. The Python CLI no longer does
a second runtime-file availability check. The legacy profile declarations
remain an independent differential oracle until the Python package cutover.
Native compilation and package-specific AppArmor admission still require
isolated Forky and Trixie validation.

The generic dispatcher now also explicitly unsets inherited manager display
and reentry authority (including WAYLAND_SOCKET and the legacy Xwayland
selectors) and independently rejects those fields in submitted environments.
LABWC_PID is unset for every service except the exact Tweaks control surface
when its numeric value has been admitted. These are transient-environment
boundaries, not a new sandbox claim for arbitrary generic programs. The
transitional desktop env-prefix parser rejects overrides of the admitted
session identity, loader, display and internal lifecycle fields. Existing
GPU selectors still pass only through their normal selected-device path.

## Native generic GPU and vendor preparation

The existing read-only GPU selector now has one bounded generic operation.
It reads a byte-preserving, NUL-terminated argv inventory over stdin and emits
its admitted GPU selection, QtWebEngine flags and prepared vendor argv over
stdout. The pure generic adapter has no application, device or network grant.
Electron Wayland/OpenGL switches, feature merging and the exact render/video
pair are constructed in native code; Wayland toolkit argv remains literal.
The transitional Python caller checks the protocol and selected identity,
publishes diagnostics and carries native selectors forward. This replaces
its production Electron/GPU argument transformation without adding another
worker, shell or resident process. Temporary-profile mount construction and
named application delegation remain separate owners. The previous Python
argument functions remain as independent compatibility/regression fixtures.


## Independent renderer resource admission

Before sealing a named sandbox command, the native parser now validates the
complete renderer mount inventory, the single writable render node, paired
NVIDIA control devices and the corresponding renderer environment and
internal command-line pair. Read-only DRM metadata cannot become an alias
or a second renderer. This is independent of the transitional caller's
kernel discovery; it does not yet move all discovery and mount construction
into the named supervisor. PurePrivacy still grants no GPU device access.

The private-display projection additionally refuses replacement of trusted
configuration/backing-tree ancestors and clears all legacy XWayland selectors
before publishing the private endpoints. These are preparation boundaries;
the exact enforced private-display child domain and production caller are
still required before a profile can opt in.

## Native generic service identity and diagnostic ownership

The generic dispatcher allocates its own unpredictable transient-service unit
identity using the existing nonblocking kernel random source. The Python
caller no longer submits a unit name or registers a speculative diagnostic
unit. Native preparation also owns the exact footclient-to-foot normalization
and the final Pavucontrol Cairo policy (the separate temporary path retains
its existing preparation). The final unit and allowlisted renderer environment
are published only for an existing, owned, private, unexpired debug session.
Diagnostic files are opened relative to pinned directories, bounded, and
created exclusively under the existing nonblocking capture lock. No extra
worker, shell or daemon is needed. The ordinary non-debug path performs no
diagnostic filesystem access. The old caller-generated unit ABI is rejected.
