# Native desktop and system helpers

> Source reference only. Follow root AGENTS.md; read only the affected section. Optional scoped non-executing syntax/lint/format checks are allowed. Operating procedures, tests, full validation, builds, generation and runtime acceptance are user/operator-only.

Nim and the complete C build prerequisites (build-essential, gcc, libc6-dev,
binutils, make and pkg-config) are selected once by the common APT plan
(Forky native, Trixie native backports for Nim only). APT disables Recommends,
so explicit package selection is intentional. The small desktop is the
`role/desktop/base` class. It shares the same native compiler, ZRAM foundation,
Waybar session staging and AppArmor policy as medium and full; only optional
applications and their feature-specific tooling differ. LuaJIT is selected
by every desktop role.
Only authenticated repository-owned Nim helpers are compiled. Pure payload
serialization and installer-host execution never invoke the compiler.

The late target publisher creates a private directory, stages the rendered
source and compiler adapter, and runs the packaged compiler in the target
with a sanitized environment and bounded concurrency/deadline. It verifies
the matching PIE ELF before publishing it atomically at the existing
Waybar dispatcher pathname. No external build download, prebuilt release
artifact or compiler cache is required, including in offline acquisition.
If compilation fails, the previously validated Python dispatcher remains
installed and the installer reports the failure. No runtime compilation or
retry of a dispatched action occurs.

The reference command table and generated Nim allowlist share one owner.
Full differential tests, AppArmor enforcement, ABI and runtime benchmarks
remain required in an approved isolated environment.

The common foundation builds five native ZRAM executables after pkgsel and
before provisioning or service activation: zram-config, zram-storage,
zram-device-setup, zram-controller, and zram-writeback (diagnostics/control
client). The setup owner alone provisions and proves encrypted backing
identity; its bounded worker owns mapper and swap mutations. The persistent
controller owns maintenance, policy writes, PSI events, checkpoints and wear
accounting under a singleton lock. The client cannot write sysfs controls.
All runtime policy and setup configuration remains external data.

The controller directly links the Nim telemetry and bounded block-state
planner. It uses no interpreted fallback or runtime shared library. Old Perl
modules and the C ABI currently remain for regression coverage only; migrate
those remaining fixtures before deleting the reference. The three historical
Perl entrypoint templates and obsolete no-op compatibility units have been
retired. The controller service is the single maintenance systemd owner.

Compiler smoke checks use private synthetic data, argument admission and the
native owner's own signalfd. Full encrypted backing ownership, runtime
AppArmor enforcement and shutdown/recovery still require isolated target
acceptance, not merely a successful compile.

The fixed Waybar status trampoline (`labwc-waybar-exec`) is also compiled
on every desktop tier. It generates its bounded allowlist from the authored
JSON command contract without executing a Python reference, removes blocked environment variables, closes inherited
descriptors with Linux close_range and execs the exact allowed status helper.
The existing Waybar attachment remains the authority until the narrower
reader profile transition. Direct brightness/volume scroll and Calendar Popup
callbacks use a separate fixed argv contract in this same compiled
trampoline, closing panel-owned descriptors before the existing confined
backend. They do not spawn transient systemd services for each scroll tick.
The installer validates all authored callback roles, literal shell words,
native enum values and exact remaining direct routes. The existing LuaJIT launcher state reader stays
one-shot with JIT disabled; there is no new runtime interpreter or shell.

The per-action Waybar marker status reader is compiled independently. The
status trampoline substitutes its exact path only after metadata checks;
there is no installed Python status fallback. The reader does not
write markers, invoke systemctl or open D-Bus. Its separate AppArmor domain
allows only read-only marker data and the required lifecycle signals.

## Runtime migration inventory and acceptance

The source inventory covers the managed usr/local tree. Prioritize recurring
read-only computation, native event loops and small status dispatchers over
language changes to one-shot setup. A smaller source file or a compiled
binary is not by itself evidence of lower installation or runtime cost.

| Path/family | Implementation decision |
| --- | --- |
| Waybar launcher-state | LuaJIT, one-shot, JIT disabled |
| Taskview dispatcher | LuaJIT, pinned runtime directory and exact socket metadata; fixed timeout/virtual-key argv, no extra compilation or interpreter supervisor |
| Fixed desktop power dispatcher and compositor power picker | LuaJIT, fixed catalog and argv, signalfd-driven bounded output and wait ownership; separate confined interactive CPU profile menu and unchanged authorized power workers |
| Main-menu navigation, presentation and discovery | Public Nim UI with GLib Unicode folding, generated fixed actions/categories/icons, bounded picker transport, lifecycle marker and five-second cache; separately compiled read-only GIO discovery and exact launch workers; reference retained for custom XDG discovery, specialized diagnostic execution and build fallback |
| Fuzzel configuration, presentation and execution | Public Nim frontend validates literal installed configuration, options, account home, profile geometry and topology cache; generated ordered icon rules from rendered reference; same native owner prepares bounded input, holds lock, spawns and reaps exact Fuzzel child, decodes selection and logs redacted results. Python frontend and prepared supervisor remain installer fallback. Native configuration-check invocation belongs exclusively to isolated development fixtures, never to the managed launcher or target setup |
| Timeshift retention | Nim C ABI v2 for large captured listings and 64–32768 validated newest-first records; optimized one-pass Perl fallback (managed defaults: 32 desktop, 5 server allowances); original locked transaction owns all snapshot operations |
| Waybar fixed click and status dispatch | Nim AOT; authored allowlists retained |
| Waybar per-action state | Nim read-only status; existing writer retained |
| ZRAM procfs/PSI, sysfs, allocator, VMStat | Directly linked Nim policy core; exact unsigned 64-bit counters, batched telemetry, native trigger accounting and bounded scalar reads |
| ZRAM block-state and ranges | Nim bounded streaming and candidate admission; persistent native controller owns writes |
| Waybar battery | Nim netlink event loop; kernel-sender validation, debounce, signal wakeup and loss reconciliation |
| Waybar events | Nim native GLib/GIO binding; D-Bus read-only authorization and one-request-in-flight policy |
| Desktop and greeter output watch | Shared Nim libudev event monitor; separate Perl topology-policy owners retained |
| Panel supervision | Nim signalfd and posix_spawn; existing service ownership retained |
| Managed native applications | Fixed native admission, namespace and lease supervision for named and configured clients; direct read-only activation discovery on one user-manager connection; native-owned Lua/JSON compiler inputs independent of the Python runtime; remaining Python preparation adapters retained |
| Private Cage supervision | Native pidfd/signalfd owner and bounded child retirement; fail closed if a pidfd cannot be acquired; retired Python compositor supervisor removed |
| D-Bus readiness | Single live bus round trip and manager-property response; shell builtins validate all properties without four grep subprocesses |
| Hardware tuning lease lifetime | Nim AOT waiter holds the reconciled inherited socket after the Python client publishes readiness; no second process or resident interpreter, no device access |
| Hardware tuning transactions, network, power and encrypted storage | Retain audited privileged policy owners until workload measurements and behavioral parity justify a migration |
| Shared Managed::Process and managed_workflows capture | Core Perl native poll (no fd_set ceiling), Python nonblocking selector and optional pidfd readiness; preserve raw status, complete input, byte limits and cancellation; no new compiled ABI until comparative measurements justify it |
| APT hooks, installation rendering, one-shot configuration | Keep the current interpreters and optimize transaction count and I/O; compilation overhead is not a runtime improvement |

Compiler jobs are bounded by affinity and available physical memory, capped
at four. Release ELF publication requires architecture match, non-executable
stack, RELRO with immediate symbol binding, no writable/executable load
segment, no embedded library search paths or text relocations, and the correct
loader contract. Compiler errors retain the reference route and are reported.
Native regression fixtures, both suite package plans, all desktop tiers,
AppArmor parser checks and live confinement, and representative benchmark
runs remain required in the approved isolated validation environment.

The hardware lease waiter is compiled once only on enabled Intel/NVIDIA
hardware-tuning installations, using the existing authenticated cache and
ELF verification. It replaces the reconciled Python client at the same PID
and holds the existing connection until data, EOF, error or service stop.
All profile selection, JSON validation, fault classification, systemd READY
delivery and kernel hardware writes remain with their current owners. A
missing or failed native exec leaves the blocking reference path available.
A synthetic socketpair smoke check precedes cache publication, and the
isolated native fixture checks descriptor closure and lease lifetime. No
hardware tuning operation is performed during installation compilation.

The greeter client also has a cached AOT supervisor at its existing path.
It owns only the fixed output watcher, power frontend and gtkgreet child.
The output readiness pipe is bounded to 64 bytes and three seconds; missing
advisory helpers do not veto login. Child events use signalfd, direct
posix_spawn, exact-PID waitpid and a shared TERM/KILL cleanup budget. No
healthy-path polling, shell or additional authentication authority is added.
Both native and reference supervisors retain the one-way readiness reader
throughout the login lifetime. The Perl output policy owner uses IO::Poll
to wait for DRM events, actual retry deadlines and peer closure on its
stdout writer. An independent invocation without that lifetime channel
retains a bounded parent-check fallback; it never becomes a second owner.
The Python reference is staged first and remains available on build failure;
both implementations retain the same existing AppArmor attachment and exact
child transitions. Installation smoke checks only rejected arguments/missing
session command, while isolated fixtures compile with inert child paths.

The DevOps sidecar reuses the same binary and same cache artifact after
opening its parent pidfd and checking the recorded process start time. It
polls the inherited descriptor without holding a Python interpreter for
the shell's lifetime. The native parent mode has no PID argument, lookup,
signal or hardware control capability; normal parent exit returns success.
The Python fallback retains the existing pidfd wait if native exec fails.
The installer smoke and isolated fixture use only disposable child
processes to verify the normal-exit result.

Hardware apply, health and recovery workers no longer gather report-only
frequency, energy, device-name and utilization fields. Control discovery,
live temperature, driver capability and ownership validation, paired bounds
and restoration readback are unchanged. Report mode still inventories every
diagnostic field and reuses the already observed control bounds. Automatic
arbitration reads AC state only when active and when the AC/battery baseline
differs. No persistent hardware observation is reused across transactions.

## Source audit scope and pending acceptance

The 2026-12-04 continuation inventoried 553 original runtime members under
`hooks/target/usr/local/{bin,sbin,libexec,lib}` (274 entrypoints and 279
libraries across common, desktop and server roles). The follow-up split of
the interactive power profile picker adds one runtime member. All
35 Waybar module templates were inspected for direct callback versus fixed
dispatcher use, and all 82 distinct authored System Settings action identifiers
were matched against the system-menu backend. The installer checks the
rendered click/menu/status contracts before native promotion; this is not a
claim that every individual runtime file has passed behavioral acceptance.

No upgrade-only duplicate power dispatcher is installed. Fresh installation
still needs failure recovery, authenticated artifact caches, user-session
ownership checks and support for the selected hardware/vendor ABI. These are
runtime/installation contracts rather than compatibility shims for an old
target filesystem. Do not remove them solely because the target was partitioned.

Exhaustive per-file behavioral verification, live Waybar actions in enforced
profiles, and performance measurement remain outstanding. User-run native fixture and firstboot checks require the repository's isolated validation contract. The remote source review has not executed these checks.

The existing isolated source audit now identifies extensionless LuaJIT
entrypoints and compiles their source in memory with loadfile without running
the returned chunk. Nim sources are explicitly inventoried rather than treated as
generic configuration. The aggregate validator binds each authored Nim and
LuaJIT source to exact existing fixture test IDs and its source digest,
rejecting missing, skipped or duplicate required test outcomes. It does not
compile the same fixtures again. The runtime inventory reports role, language,
syntax/inventory outcome and the fact that its own scan is not behavioral
verification. Native fixture acceptance is separate from target boot and
AppArmor enforcement evidence.

The aggregate summary also emits an advisory `runtime_fixture_evidence`
record for every inventoried runtime source, keyed by its physical path and
source digest. The explicit map includes zram telemetry and
lifecycle/budget/locking/control, Timeshift retention and raw status adapters,
main-menu action/catalog validation, shared process capture, managed application argument and
namespace boundaries, greeter and desktop lifecycle, Waybar, notification
relay, fixed menus and Wi-Fi writer locking. Every mapping must resolve to
an exact physical source and a unique named unittest method; the repository
integrity fixture checks this without executing the mapped functions again.
It consumes the existing two unittest logs without re-executing fixtures.
Missing, skipped, failed or duplicate results are distinct; an unmapped
file is never counted as verified. Duplicate inventory paths, absent inventory
totals and unresolved source paths are reported independently, with counts and
unresolved paths grouped by role. Even a completely mapped inventory would
not prove exhaustive behavioral verification or installed confinement.
This is intentionally not an additional installation or validation gate.
Expand mappings only after inspecting the actual fixture and source.
Full behavioral review and installed-target acceptance remain outstanding.

## Help and notification launch paths

The public Help launcher uses LuaJIT with startup hooks and JIT disabled.
Its fixed topic grammar, detached action-wait environment and exact managed
launcher argv are tested against an inert backend. The GTK reader remains
Python/libadwaita, with lazy category widgets and cached search metadata.
The root-owned notification queue uses ASCII byte-length and character
validation in Dash builtins instead of repeated wc/tr/grep processes.
The existing queue ownership, atomic publication and acknowledgement
contracts are unchanged.

Retired vendor-specific launch entrypoints are no longer part of the installed
application catalog. The independently maintained private-display subsystem
retains its own explicit admission and process lifecycle boundaries.

## Codex backend readiness

The already-listening fast path performs only its existing socket and peer
identity checks. On a missing endpoint, an optional Linux inotify descriptor
subscribes to the fixed advertised and protected rendezvous directories,
then immediately rechecks readiness. Directory events coalesce and wake
the same validator; they never replace SO_PEERCRED or inode verification.
The bounded 250 ms missing-endpoint reconciliation covers absent/replaced
directories and lost events; an existing socket still retries at 50 ms
because bind-to-listen transitions need not generate filesystem events.
If inotify is unavailable or denied, the original short polling interval
remains available. No extra service, package or policy authority is required.

The Wayscriber configuration entrypoint uses LuaJIT rather than Python.
It resolves the real account with bounded NSS storage, reads only required
statx metadata, rejects unsafe files, and execs the existing managed
terminal with the fixed editor argument and allowlisted environment.
The desktop profile keeps the exact terminal transition and only grants
the LuaJIT runtime and standard account lookup abstraction.

## Interactive runtime command paths

The CPU power-profile menu compiles its bounded discovery, active-profile
parsing, exact picker dispatch and one provider mutation into Nim. The
rendered reference supplies only fixed paths and profile vocabulary, never
appearance values. It retains the existing power-profiles-daemon authority
and never changes the SCX scheduler; an unknown outcome is not retried.
The Python reference remains installed if compilation fails.

The per-action Waybar marker writer now shares the native bounded marker
reader without adding mutation code to the read-only status executable.
Descriptor-relative opens, no-replace publication, validated idempotent
invocations and exact-name cleanup isolate concurrent buttons. The existing
bounded advisory user-manager notification remains fixed, and the staged
Python writer remains the compiler fallback. Native fixture and AppArmor
acceptance are pending.

The public brightness controller compiles its key/scroll/set dispatch into a
small Nim executable. It validates the existing managed session identity and
decimal percentage grammar, closes inherited nonstandard descriptors and
executes only the fixed brightnessctl backlight-class vector. The installed
reference remains the menu/status presentation owner and compiler fallback;
no theme glyph or color is compiled into the native hot path. The rendered
fixed paths participate in the authenticated native cache identity. Isolated
native dispatch fixtures are required before acceptance.


The Wayscriber toggle checks its existing service first and creates a start
job only on the cold path. The eight-second reply window and two-second
cleanup budget are separate; an unreaped leader pins its process-group
identity until the final signal, and a reserved post-KILL interval permits
reaping. An uncertain toggle is never retried. The CPU profile picker takes
active and available profiles from one bounded list response; only an
unmarked response requires a second get query. Neither path changes SCX
scheduler ownership or desktop authorization.

## Whisper recording and transcription

The existing Whisper inference backend already runs native C/C++ (including
its selected accelerator). Do not replace it with an interpreted inference
loop. The recording supervisor now waits on a nonblocking signal self-pipe
and a monotonic deadline instead of waking every 20 ms while capture is
healthy. It checks the completed RIFF chunk boundaries, mono s16/16 kHz PCM
format and nonempty aligned sample data before publication or inference.
Incomplete capture is retained for inspection after releasing the pending
state; transcription never reads an unfinished recording. Previously
published transcripts can resume task delivery without re-running inference.
Completion notifications are advisory and contain no dictated text.

## Authenticated compiled artifact records

The compiler fingerprints rendered inputs, generated allowlists, the actual
owner-specific build recipe, machine architecture, suite identity and installed compiler,
linker, header and runtime package versions. Profile name and unrelated apps
are not cache identity inputs. Local cache records are root-private and
persist under /var/lib/installer-native-cache-v1. External records additionally
require HMAC-SHA256 with a 32-byte key.
The installer publishes these records only after its existing native checks.

No user-supplied key or DEBIAN_SECRETS volume is required. The installer
automatically generates a random 32-byte key on first writable use of the
validated DEBIAN_CACHE volume, in metadata/native-cache.key (root-owned,
mode 0600). Both compiled and repacked records share this authority with
separate HMAC record domains. Reuse the same volume across installations and
profiles; a missing or malformed private key on writable media is generated
or rotated, and records signed under a different key are cache misses.
Strict offline mode can read an existing key but never creates or rotates one.

The automatic mode assumes the removable volume is trusted local media.
It detects inconsistent, stale and accidentally corrupted records; HMAC
with a key on the same volume does not authenticate against someone who can
modify both the record and key. For independent trust, a private
native-cache.key in the DEBIAN_SECRETS profile or trusted initrd remains an
optional override. An explicitly supplied invalid key disables external
reuse rather than silently downgrading that authority. Keys are not printed
or retained in installed-system state. Missing/unavailable media, invalid
records, identity changes or exhausted cache space fall back to compilation
or repackaging. The existing ARTIFACTS and retention policy controls cached
records; the key is metadata, not a digest object eligible for eviction.

The Waybar battery reader now has a native event-driven implementation at
the existing profile attachment. It checks kernel-origin netlink messages,
coalesces rescans at one second, reconciles every 60 seconds, and suppresses
unchanged output. Its synthetic-data test binary does not open netlink.

The D-Bus reader uses native GIO asynchronous calls at the existing status
attachment, with bounded replies, one in-flight request, owner-generation
invalidation, a 100 ms event coalescing deadline and 60 s reconciliation.
The generated theme/status contract remains owned by the Python reference.
The shared desktop package plans explicitly include GLib development headers.

The output watcher retains one serialized Perl topology-policy owner and
uses an independent AOT libudev monitor. The child acknowledges subscription
before initial reconciliation and emits only fixed DRM refresh events. Its
profile cannot access the compositor or mutate devices. The old monitor is
retained only as startup fallback when the native reader is unavailable.
The greeter also uses this same compiled binary with a fixed greeter mode,
requiring subscription readiness before reconciliation and preserving its
broader processed DRM add/change/remove semantics. The greeter and desktop
retain their distinct topology and lifecycle owners; no extra build, compiler
invocation, device access or user-manager authority is introduced.

The fixed Crystal Dock supervisor now has an AOT implementation using
posix_spawn with descriptor closure, signalfd-based child/signal events,
bounded per-stream queues, batched writes and exact diagnostic coalescing.
No child polling is needed on the healthy path. Exit and termination signals
are propagated; stop escalation and post-exit drain remain finite. The same
AppArmor profile and exact crystal-dock child transition are retained.

The local repository caches unsigned policy transformations under its private
state/repack-cache-v1 directory. Pinned installer package inputs without
machine-local managed assets may reuse authenticated external records from
artifacts/repacked. The external index is the pinned upstream digest; the
record authenticates the complete recipe, control fields, exact source,
effective edits and revision. A different policy is a cache miss, not
permission to reuse stale bytes. Fresh local signing, index generation and
APT installation remain mandatory. Cache misses or inaccessible records do
not prevent the original transformation.

Local native records use a 256 MiB / 128-record LRU admission bound. External
entries obey removable-cache space and retention settings. Without usable
external media, the installer computes its local identity in one compiler
adapter invocation rather than a separate preparation process. A prepared
external identity is bound to the exact rendered inputs, and a mismatch
falls back to the local path. A staged external record is checked first;
verified external hits emit only a retention receipt and seed a missing
local fallback, without rereading or reconstructing the external record.
Local hits skip redundant local cache reads. Both sources retain the exact
recipe and input identity, private-file admission, digest/HMAC validation,
ELF hardening and architecture checks. A cached executable runs the bounded
rejected-argument loader check, not the fresh-build synthetic acceptance
suite; loader failure causes an ordinary rebuild. Current target menu/data
validation and Help corpus manifest generation still run on every install.
A cached Help auditor that fails its current corpus audit is rebuilt once;
a fresh auditor failure still blocks publication.
The persistent key binds the normalized compilation argv and environment,
including the Help resource generator and auditor recipes. The private
prepare/build receipt separately binds the entire staged adapter, so unrelated
adapter edits no longer force every cached native owner to rebuild. Bump
`CACHE_ADMISSION_REVISION` when a previously admitted binary no longer meets
the fresh-build acceptance contract. The first use of the new key format
requires a fresh compilation.
The cache key retains distribution and suite identity without point-release
branding. Only durable persistent records require fsync.

Local package transformations use a 2 GiB / 128-record bound. An external
repack index retains one transformed variant per pinned upstream digest;
a different recipe or policy safely misses and may replace that variant.
A local cache retains separate recipe identities. The installed system
needs no signing credential for its private local cache.

## Status consumer and dock lifecycle

Native and reference Waybar battery and D-Bus listeners now observe consumer
pipe closure independently of output changes. Healthy pipes never register
writable interest in the idle loop. The battery monitor is subscribed before
each recovery snapshot. The Crystal Dock reference uses a private signal
wakeup pipe, and both supervisors share one five-second termination and
one-second post-KILL reaping budget, with the existing service cgroup owning
any remainder. The native supervisor closes unrelated inherited descriptors
before allocation or spawn. These are source changes with native acceptance
pending.

The Satty entrypoint now uses one-shot LuaJIT for fixed private GLIBC
metadata validation and direct loader exec, avoiding the separate find
process. Its pinned amd64 release, exact library paths and original argument
bytes remain unchanged. The capture helper and final satty-runtime profile
have reciprocal TERM/KILL and CHLD permissions; the obsolete explicit find
permission is replaced by the packaged LuaJIT interpreter rule. Isolated
native fixture and loaded AppArmor verification remain required.

The desktop and greeter DRM monitor owners share a direct-child stop
routine in Managed::Process. It first proves waitpid ownership, uses one
monotonic three-second total budget (TERM then KILL), and reports unknown
cleanup even during concurrent session shutdown. Failed cleanup never
permits an in-process replacement monitor. The native event listener
closes inherited descriptors before allocating its event resources; both
readiness and consumer-close behavior have synthetic, device-free fixtures.
The capture API and its raw wait-status semantics remain unchanged.

### ZRAM telemetry and planning integrity

The read-only native ABI and Perl reference now reject ambiguous PSI/memory
records, duplicate or overflowing VM counters and inconsistent allocator
totals. The allocator verifies every aggregate column against the emitted
class rows, excluding the omitted class size and pages_per_zspage fields.
A malformed or nonascending block-state row makes a snapshot non-authoritative:
automatic targeted writeback is suppressed even if some candidate rows were
usable. The Perl controller independently verifies ordered nonoverlapping
native ranges and per-chunk/page budgets in one token pass. Sysfs class
aliases remain supported, but read-only fallback inputs and stream probes
are nonblocking and reject nonregular files. The status/metrics AppArmor
client has matching read-only telemetry paths and still cannot map the
native shared object or mutate ZRAM. ABI version 4 is unchanged; compilation,
fixture execution and loaded policy verification remain pending.

The application-launch hotkey now dispatches through one-shot LuaJIT. It decodes
only the outer quoting produced by the installer, parses the validated literal
command grammar with byte and argument bounds, and selects only the three
existing AppArmor-confined Fuzzel/menu routes by absolute path. It reads a
root-owned regular configuration snapshot and checks the Tomat break marker
only in the current user's private runtime directory. The old Python parsing
of the entire quoted value as one executable and PATH-based lookup are removed.
No shell, package, supervisor, JIT compilation or new authority is introduced.
The isolated native fixture exercises same-PID exec, literal argv, rejected
inputs and the break guard. The historical guest case ID is retained.

The launcher transition retains narrowly scoped TERM/KILL and CHLD edges
with the original compositor owner in the dispatcher and each final route.
The I/O PSI reference read also bounds consecutive EINTR retries; both native
and reference parsers reject an out-of-range unsigned total counter and
agree on duplicate versus malformed record classification. These are source
and isolated fixture contracts, not evidence of loaded policy acceptance.

## Native wallpaper supervisor

The installed swaybg service execs the native lifecycle owner. The existing
Python wallpaper-control source remains the save/current policy owner and
behavioral reference. The native supervisor pins the validated state directory,
locks one owner, watches its inode and waits on signalfd rather than a periodic
healthy-path heartbeat. Direct children retain pidfd signal authority when
available and verified waitpid ownership otherwise. A replacement must survive
the existing liveness probe; failure retains the old background. Cleanup uses
one bounded TERM/KILL budget per child. The fixed executable is compiled and
admitted through the existing authenticated native artifact publication path.
A liveness check is not a compositor frame acknowledgement. Isolated native
fixtures, generated product refresh, AppArmor enforcement and real session
acceptance remain required.

## Native Tomat status watcher

The existing Python controller retains session validation, daemon readiness,
configuration mutation and locking. After readiness it execs the native
read-only status owner with a bounded rendered palette and a reconstructed
session environment. The watcher runs only the fixed Tomat watch command,
validates bounded JSON records and escapes Pango text before applying trusted
icons. Its signalfd/pipe loop detects child exit and consumer closure without
healthy-path polling, limits blocked writes and reaps only its own child.
The original Python formatter remains a behavioral reference. No new runtime
library or daemon authority is introduced. Native compilation, differential
fixtures, generated artifacts and real Waybar/policy validation are pending.

## Native Tomat break overlay and restricted policy

The custom `labwc-tomat-surface` uses a header-checked GTK4 and gtk4-layer-shell
bridge for monitor, event, main-loop and CSS ownership. The Nim entrypoint
validates the bounded handoff and maintains an absolute monotonic countdown.
The independently confined one-shot `labwc-tomat-config` uses LuaJIT only for
the two verified root-owned policy files. Its framed reply is validated by the
hook; the renderer never executes Lua or launches applications. The existing
managed-app dispatcher constructs the application-specific transient service
recipe from the admitted profile and `transient` preferences. The fixed overlay
service journals exact app identities and layout before mutation; its stop
post-action owns recovery even after controller failure. Upstream Tomat and its
TOML timer settings are unchanged. Desktop Appearance retains the Tomat CSS
scope and applies changes on a subsequent break. See `docs/managed-tomat.md`
for configuration, bounds, precedence and validation instructions. The
GTK4 migration, evaluator, manager recovery and enforced confinement require
qualification on the matching isolated Debian target.

## Native Filen continuous monitor

The optional Filen installation compiles the same native helper for server
and desktop roles before staging credentials. Perl retains configuration and
credential validation, OTP acquisition and the fixed upstream worker launch.
The parent execs the native monitor with its two anonymous pipe descriptors
and direct child's PID; no credentials or paths enter the argument vector.
The worker emits the two bounded literal match strings before executing Filen.
The monitor validates service identity and direct parenthood, closes unrelated
inherited descriptors and watches the pipes and signalfd. After readiness it
has no periodic timer. Only complete bounded lines can trigger fixed status
categories, and no upstream text is logged. Shutdown uses bounded direct-child
TERM/KILL/reap; systemd remains the owner of the full account cgroup. Unknown
child ownership or cleanup returns 79, preserving the existing restart policy.
The reference parser and isolated native handoff fixture remain available.
Compilation, full isolated acceptance, generated products and loaded policy
validation remain pending.

## LuaJIT notification transport

The installed notification entrypoint keeps the existing exact busctl Notify
wire vector and Mako expiry ownership. LuaJIT runs with -E, disabled JIT and
no external module paths. It validates explicit options and bounded Unicode
scalar lengths, escapes markup and accepts only a nonzero uint32 notification
acknowledgement. It isolates the fixed busctl child, closes inherited handles,
uses bounded nonblocking capture and proves wait ownership before cleanup.
Interactive requests never retry; health requests retain one bounded retry.
Raw peer diagnostics and notification content are never logged. Existing
inheriting AppArmor domains receive only the exact LuaJIT interpreter rule;
D-Bus methods, socket address and child authority remain unchanged. The Python
reference is test-only. Private-bus and inert argv fixtures are registered;
execution, generated payload and policy validation remain pending.

## Native Codex backend readiness probe

The existing service interface is now published as a native ELF on both
role families. The Python source remains the reference for differential
tests, never a runtime fallback. The probe opens the two private directory
anchors with O_PATH/O_NOFOLLOW, snapshots metadata relative to the descriptors,
accepts only the exact SHA-256 protected rendezvous alias, connects using a
bounded nonblocking Unix socket and checks SO_PEERCRED plus a second identity
snapshot. Missing endpoints use the existing bounded inotify wake strategy;
bind without listen retains a short bounded retry. The already selected
native-suite libssl3t64 supplies the versioned libcrypto SHA256 ABI and its
package identity is included in the authenticated cache key. No APT changes,
external process, daemon activation or arbitrary socket path are introduced.
Isolated direct/alias/delayed socket tests and firstboot ELF validation are
registered; compilation and runtime acceptance remain pending.

## LuaJIT rootless container client dispatcher

The existing Podman/Docker client path uses one-shot LuaJIT with -E, disabled
JIT and no external Lua modules. It preserves the dedicated devops group,
fixed remote endpoint, literal package-client argv, selector filtering and
client-owned credentials. Directory-relative O_PATH/no-follow statx checks
retain the exact 0710 runtime and 0660 socket modes. The packaged client
replaces the wrapper with execv after unrelated descriptors are closed.
The wrapper-specific Python grant is removed from the client profile; the
existing native-client transition and socket authority remain unchanged.
The isolated test fixture uses a temporary socket and inert executable,
never a real engine. Generated payload and loaded policy validation remain
pending.

## Native application logging supervisors

Both normal application capture entrypoints compile from one bounded event-loop
source, using separate build kinds, destinations and fixed collector sockets.
The generic entrypoint preserves its absolute executable/identifier interface;
the ChatGPT variant admits only its existing launch modes and fixed labwc-app
route. Both retain systemd cgroup ownership, direct-child wait ownership,
separate pipe framing, signal forwarding, bounded shutdown and post-exit drain.
ChatGPT uses a session-creating spawn flag instead of a separate setsid process.
Collector loss never redirects output to inherited streams. The existing Python
and Perl implementations are installed only at fixed diagnostic paths: an
explicit syntactically valid diagnostic session execs the existing bounded and
redacted capture owner before spawning any application. This preserves its
protocol without paying interpreter residency during ordinary use. Compiler
failure remains fatal under the existing required native artifact policy.
Source/fixture review only; native build, collector load/recovery, cancellation,
loaded AppArmor and generated product acceptance remain pending.

## Native Computer Management navigation

The existing Python catalog is parsed as literal data by the authenticated
compiler; it is not installed or imported by the new native frontend. The
same ordered groups, labels, fixed argv and catalog inspection interface are
preserved. The shared desktop picker runtime owns interactive child lifetime,
exact input/output, cancellation and bounded direct-child reaping. Fuzzel
retains appearance and picker ownership, and administrative workers retain
authorization and mutation policy. Hardware Tuning remains discoverable when
gated out. Unknown cleanup aborts navigation rather than launching a new
workflow. Installer smoke checks compare the compiled catalog with the rendered
authored catalog, including cache reuse. The existing per-domain transitions
receive only reciprocal TERM/KILL edges required for the new lifecycle owner.
Native compilation, isolated picker acceptance and generated products remain
pending.

## Native greetd compositor lifetime

The existing Python greeter-session wrapper remains the short-lived configuration
and environment owner. After its private root is prepared it blocks termination
signals and execs the independently compiled greeter-session variant, preserving
the greetd-managed PID and pending shutdown requests. The native supervisor
validates the handed-off directory identity, fixed session environment and
unprivileged identity before starting the fixed labwc command. Both greeter
variants share direct-child reaping, signal delivery and the five-plus-two
second shutdown policy. Cleanup is descriptor-relative, rejects symlink and
mount traversal, and bounds recursion depth and entries. It never removes the
private tree while compositor ownership or reaping is uncertain. A native
admission check and isolated fixture cover inode mismatch, literal argv,
normal exit, termination, cleanup and an external symlink sentinel. Compiler,
AppArmor and real greetd acceptance remain pending.

## Native greeter power presentation

The installed greeter power UI is a Nim executable using the packaged GTK3,
layer-shell and GLib ABIs. The retained Python source is a test reference only.
A monotonic five-second confirmation window and a single in-flight action guard
preserve explicit user confirmation. A fixed posix_spawn session and a GLib
child watch replace interpreter residency and 250 ms polling. The helper keeps
its existing polkit and system unit authorization; closing the UI never cancels
or repeats a submitted system transaction. CSS remains runtime editable. Build
admission includes headless symbol resolution and pure state-machine acceptance,
also on cache reuse. Live GTK, power-worker and loaded-policy tests remain pending.

## Native authenticated desktop lifetime

PAM/account policy, D-Bus readiness and logind greeter handoff remain in the
one-shot login preparation wrapper. Before manager mutation the wrapper blocks
shutdown signals and execs the native lifetime owner with the held lock and
sanitized environment. The native helper verifies and pins that lock, closes
unrelated descriptors, owns the fixed user-manager stop/import/start sequence,
and requires both units active before entering a timer-free wait. On shutdown
it keeps the lock until the manager has stopped, then clears the activation
state, and bounds termination/reaping of its own waiter. Failed manager stop
retains environment state; uncertain child ownership never triggers signaling
an unrelated PID. The shared picker process runtime exposes additional waiter
operations only to the desktop-session build. The fixed environment name sets
are checked for exact parity with the original authored reference in the
isolated fixture; no real manager or compositor is contacted by the fixture.
Native compilation, service lifecycle, loaded AppArmor and generated product
acceptance remain pending.

## Native Podman crun adapter

The selected desktop Podman addon now requires a native OCI adapter before
provisioning. It preserves the exact native argument parser boundary, explicit
cgroup paths, disabled/systemd modes and inherited runtime descriptors. Missing
or empty cgroupsPath is normalized only after managed bundle identity and
unified cgroup delegation checks. The bounded strict JSON scanner rejects
ambiguous keys and malformed input while preserving unrelated bytes, including
large numeric literals and vendor annotations. Descriptor-relative publication
revalidates the original inode/metadata and atomically replaces only the
transient config. No cgroup creation, controller change or privilege operation
is introduced. The old Python file is a reference for regression fixtures, not
an installed fallback. Build admission checks pure parser cases and cache reuse;
full isolated runtime, ABI, generated payload and real Podman acceptance remain pending.

## Native account and network control navigation

Both frontends now use the shared bounded desktop picker runtime. Account
navigation retains all six closed read-only security-action routes and its
interactive terminal ownership. Network Control retains the four categories
and seven direct workflows, exact UUID and interface validation, typed
confirmation, and existing authorized network-control-action backend. The
import discovery uses descriptor-relative no-follow traversal, one global
entry/directory/time budget, and no content reads. Failed picker output never
becomes an action, and unknown mutation outcomes close the workflow without
retry. The Python originals remain source references only. Build admission,
firstboot ELF checks and isolated inert-picker/action fixtures are wired;
compilation, AppArmor enforcement and real network acceptance remain pending.

## Native maintenance navigation

The installed maintenance frontend compiles the authored system/recovery
catalogs as literal data and preserves their grouping and confirmation rules.
Security and AppArmor presentation routes use bounded closed pickers and the
same independently authorized action executables. The existing Python file
is installed only as a private discovery worker with seven fixed selectors
for NVMe, service and filesystem choices; its runtime entrypoint cannot invoke
an administrative action. Timeshift remains profile-gated. Compiler/catalog
admission and firstboot ELF checks are wired. Isolated fixture execution,
loaded AppArmor, generated products and real desktop acceptance remain pending.

## Native CONNECT session lifecycle

The existing `labwc-proxy-session` interface is now one native ELF, built from `labwc-proxy-supervisor.nim`. The named payload gate retains the two deferred loader variables across this native-owner exec; only the final vendor child receives their restored names. The CONNECT proxy and fixed restoration child receive an explicit minimal system environment, not the application environment. Shutdown signals remain blocked across the graceful handoff until the native owner admits and consumes them. It validates its enforced child confinement and immutable policy, pins private profile directories, prepares Vivaldi caches or qBittorrent state atomically, and owns the fixed foreground proxy, payload, and optional peer-port descriptor. Its steady-state wait is event-driven; stop signals cannot interrupt child registration. Peer-port changes are accepted only from the inherited Unix seqpacket socket and immutable port allowlist, after a clean save and exit. The fixed preparation worker reapplies configuration without replaying launch inputs. Proxy failure, failed save or incomplete restoration never triggers a direct-network fallback. The Python lifecycle is retained as a parity fixture, not the production entrypoint. Source integration and pure admission are registered; native build, live sandbox, AppArmor and end-to-end peer-port acceptance require the approved isolated guest.

## Native GVfs volume monitor

The installed Type=dbus user service directly executes the Nim monitor. It
retains the packaged GVfs wire signatures, independent per-client upstream
connections, typed already-mounted reconciliation, bounded inventory and
request counts, and fixed external-drive worker. Cancellation is honored before
worker dispatch; an active sync/removal is not killed by adapter shutdown.
Both upstream identity loss and session bus closure trigger service recovery.
The Python original remains a protocol reference, not an installed fallback.
Compiler admission checks pure XML and device-path parsing, and a private-bus
fixture compares the complete wire contract and inert worker lifecycle.
Compilation, private-bus execution, loaded policy and real-drive acceptance
remain pending.

## Native Power Profiles D-Bus adapter

The Intel-gated provider is a native GIO service on every selected role. Both
public bus names, property sets, peer UID checks, typed profile requests and
connection-owned holds remain unchanged. The bounded serial request queue now
uses nonblocking Unix sockets and GLib readiness/deadline sources instead of a
Python worker thread. Hold disconnection is an event; generation changes revoke
stale holds. Unknown mutation outcomes refresh status, never replay requests.
The adapter has no hardware access, worker exec or added privileges. Direct
C ABI callbacks allow MemoryDenyWriteExecute=yes. Shared GIO build dependencies
are declared for both suites. Python reference fixtures are retained but not
installed by the provider stage. Native admission is registered; full private
bus/broker and loaded-policy acceptance remain pending.

## Native Podman network lifecycle

The selected Podman addon publishes a native network_cmd_path adapter. It owns
readiness/exit descriptors, the pinned namespace, the authenticated lease socket,
signal-driven shutdown, and retry deadlines. The existing policy validator and
broker handshake remain a one-shot Python worker, transferring exactly one live
socket by SCM_RIGHTS over a private socketpair, not a resident supervisor. The
parent checks for engine exit during acquisition and compares the same address,
gateway, interface and peer-port policy on reconnect. No direct networking or
packet-proxy fallback is introduced. Native admission checks parser cases and
both adapters are included in firstboot ELF checks. Full private namespace and
AppArmor lifecycle acceptance is pending.

## Native Digital Assets navigation

The native menu validates the bounded worker action catalog, performs a bounded
same-device scan of the three allowed home directories without following
symlink entries, and owns private multiple-selection files until action return.
The original action worker owns independent operand validation and conversion.
Pure catalog admission and firstboot ELF verification are included. Interactive
and AppArmor acceptance remain pending in the isolated guest.

## Native AI & Copilots navigation

The compiler extracts the authored literal route table without executing its
Python reference. The Nim frontend owns every menu, fixed route dispatch,
model/project/audio selection and bounded controlling-terminal prompt. Fzf
receives only its explicit sanitized environment; action workers preserve their
existing authorization and execution responsibility. Pure catalog parity is
checked on new and reused artifacts. Interactive terminal and AppArmor
acceptance remain pending.

The firewall menu owns native navigation, bounded selection, confirmation and action lifecycle. A one-shot read-only grammar adapter preserves canonical rule normalization and state parsing; it neither authorizes nor applies mutations. The existing action worker validates all requests independently.

Network Scan navigation uses the authored literal catalog compiled into Nim. The native frontend retains the original private target boundaries, explicit WAN consent, bounded discovery and recent managed capture selection. It dispatches only through the existing independently validating action worker.

Bluetooth status, navigation and fixed actions are native. Compile the rendered theme constants from the authored reference. The shared child runtime supports an optional bounded split-input delay for the single six-second BlueZ discovery session; ordinary callers retain immediate input. No new BlueZ privileges are required.

Podman management uses native menu locking, immutable object identities, bounded query capture and fixed command vectors through the existing rootless clients. Explicit confirmations are retained. The desktop native artifact owner alone publishes the menu; the later Podman stage no longer overwrites it.

ADB navigation and device-list parsing are native. Keep the existing Perl action worker as the independently validating authority, including confirmation tokens and pairing-code stdin. Native diagnostics send bounded fixed event fields to the existing nonblocking collector; never log custom input.

The native Waybar GTK popup owns the layer surfaces, event/child watches, complete outside-click consumption, exact action-marker cleanup and fixed action dispatch. The existing bounded GtkBuilder preparation and action parser runs once, before GTK initialization, then exits. The compiled controller validates the handoff and never imports PyGObject.

Remote Desktop native navigation owns the main and saved-connection pickers, bounded profile records, selection and child lifecycle. The one-shot worker preserves the established profile editor, password-free schema, credential dialog, FreeRDP launch and atomic storage. A saved selection is revalidated against the current store before dispatch and before editing/deletion publication.

The desktop output watcher now uses a single native executable with direct
Wayland transport, in-process DRM events, typed planning and owned recovery.
The previous Perl watcher and planner ABI remain development-only differential
fixtures; neither is published as the desktop session output owner.

### Native publication dispatch and cache identity

The owner is assigned before the nounset-enabled dispatcher, including both
variants of the greeter source. The isolated publication fixture compares
all shell destinations/modes with the compiler's independent literal mapping
without staging or executing an installer. The cache key now also binds the
three rendered frontend source catalogs, and Network Scan's compiler reference
uses the same bounded regular-file admission as sibling references. Hardware
staging fixtures reflect the Intel-gated native adapter and reject unexpected
owners. Execution remains pending in the approved isolated guest.

### Podman descriptor and acquisition cleanup

The native lifecycle parent now closes every inherited nonstandard descriptor
except the two engine channels before acquiring a lease. Its one-byte ready
publication is nonblocking, and an unreaped acquisition worker has a two-second
cleanup bound after SIGKILL; an uncertain outcome ends the adapter rather than
opening another lease. The inert isolated socket fixture covers normal handoff,
full readiness pipes, preexisting engine exit and descriptor closure. The
publication fixture requires both native adapters and the one-shot acquisition
worker before provisioning, without running a compiler or engine. Native and
AppArmor execution remain pending.

### GVfs removal ownership and shutdown

The monitor retains both GLib signal sources while an active removal drains.
Diagnostics and optional progress delivery cannot release the outstanding
invocation or removal reservation. A vanished caller cancels its pending
non-worker requests; an already running removal keeps its completion owner.
A lost upstream client connection is not silently replaced under the same
caller identity. Unmount dispatch checks the reciprocal current mount/volume
identity. The private-bus fixture adds stale reciprocal identity and repeated
termination during an inert worker; isolated execution remains pending.

## Native desktop topology owner

`output-wayland.nim` introduces a native, bounded connection-local wlroots output-management v1 client. It uses the already selected versioned Wayland client library, rather than subprocess text parsing. The transport collects atomic done generations, rejects partial/duplicate inventories, validates one complete configuration against the exact generation and exposes the compositor's succeeded/failed/cancelled outcome. It submits no mutation for an identical plan or an all-disabled plan. The poll operation accepts the transaction owner's DRM and signal descriptors and balances every prepared Wayland read. The fixture tests preflight without opening a display. The required native executable is selected by installer source; compile and protocol acceptance remain pending. The protocol contract is documented at https://wayland.app/protocols/wlr-output-management-unstable-v1 .

`output-transaction.nim` adds typed policy values, reuses the established native mode-selection algorithm directly (without the Perl FFI/JSON call boundary), constructs complete generation-bound configurations, and has explicit prepared/acknowledgement/observation/converged/stale/rejected/unknown phases. It encodes the existing Fuzzel snapshot and v1 idle-state formats and restores stable connector/mode identity only against a fresh generation. The pure fixture covers wired selection, idle roundtrip and disappearance of a saved output. The integrated native owner supplies locking, power and service coordination.

`output-state.nim` adds the descriptor-anchored private runtime state store and the existing shared `output-refresh.lock` contract. It requires the authenticated session runtime directory, validates direct owned directories and regular state files, distinguishes absent state from malformed/unsafe state, bounds contention, checks session shutdown, and publishes replacement state with same-directory exclusive temporary files and fsync. The isolated fixture checks lock contention, symlink rejection and shutdown-marker refusal without contacting a compositor. The installer now stages these modules only as compiler inputs.

The Wayland transport also implements `zwlr_output_power_manager_v1`. It binds `wl_output` v4 connector identities, matches only enabled heads, rejects duplicate or missing mappings, waits for initial mode events and submits one generation-checked request per changed output. Completion requires a mode acknowledgement from every selected connector. Protocol failure or disappearance leaves the result uncertain, so the lifecycle owner must retain the saved idle state and reconcile against a fresh connection rather than clear recovery state. The synthetic transport fixture now checks power-target selection and acknowledgement logic without a compositor. The native output engine is the sole desktop publication owner.

The native transport now provides a nonblocking, deadline-driven Wayland sync barrier for fresh inventory revalidation after lock acquisition and before modesetting. The existing native DRM event monitor exposes the same subscription and classifier as an in-process typed monitor, and the shared native desktop lifecycle helper exports its owned signalfd. This permits one poll loop without a second DRM process or text event parser while preserving the original monitor ABI for remaining callers.

`output-workspace.nim` implements the native managed numeric workspace policy. It bounds XML parsing before constructing a tree, rejects ambiguous/custom numeric policies, edits only the existing managed number/names elements, and preserves unrelated XML bytes. The descriptor-anchored publication retains the previous configuration, fsyncs both generations and acknowledges the backup only after the owner confirms the exact published bytes. The fixture checks unchanged appearance/comments, custom names and retained recovery refusal. The integrated native owner calls this module after confirmed topology convergence.

`labwc-output-engine.nim` composes the native transport, planner, state, workspace, DRM and signal modules into the existing output-watch CLI. It subscribes before reconciliation, schedules bounded event coalescing, uses a fresh locked connection per mutation, handles direct DPMS with durable wake intent, restores geometry before chrome, and performs a read-only primary-output query. Systemd retains service ownership; the native shared process helper dispatches only fixed manager and compositor commands. The composed executable is available to the isolated build fixture, including CLI and read-only menu admission. Installer source now publishes this PIE at the existing labwc-output-watch path, binds all seven imported source files to cache identity, and requires transport, planning and workspace selftests before publication. No interpreted runtime fallback or production topology shared library is selected. Isolated compilation, firstboot, AppArmor parser/enforced execution and real compositor/DRM/DPMS lifecycle acceptance remain mandatory before merging. The standalone greeter monitor remains a distinct consumer.

### Managed application migration: Podman network worker

Podman builds its native acquisition worker before its native lifecycle owner.
The worker authenticates the existing broker, strictly parses the version-2
network policy, passes exactly the inherited namespace FD and hands the live
lease socket to its existing parent. There is no second network authority,
background worker, Python runtime fallback or early managed-app package staging.
The broker remains responsible for authorization, network namespaces and firewall
transactions; the parent remains responsible for lifetime and reconnection.
The compiler fingerprints the owner-specific required staged inputs, including
rendered policy parser modules and deterministic generated contracts, and rejects
undeclared source files. Native handoff and policy parity require isolated
acceptance; source publication is not proof of enforcement or runtime parity.

#### Reusable native runtime foundation

Repository source namespaces are capability owners, not executable scopes.
The private compiler workspace deliberately retains flat, unambiguous module
aliases. Only the exact declared closure is staged and fingerprinted per ELF.
The source libraries are linked into each owner, never installed as an
interpreter or shared service. The first reusable consumers are the existing
Podman parent and its one-shot acquisition worker; no other launcher obtains
new permissions. The veth lease result is typed independently of the Podman
handoff string. Later managed-app consumers must implement their own authorized
lifetime and notification behavior before adopting the acquisition function.

#### Capability-driven application planning (development)

`application/profiles.lua` enumerates all declared named applications, with a
closed family, scope, launch backend, executable candidates, mode admission and
initial explicit resource needs. `application/policy_compiler.py` parses a
bounded literal Lua table subset and the typed data-only `application/policy.json`
catalog. Neither legacy Python modules nor an interpreter evaluate the policy.
The generated Nim registry is deterministic, and `application/launch_plan.nim`
resolves modes, executable candidates, storage, display, graphics, networking,
identity, bus and lifecycle requirements as a pure value. Family membership
never grants privileges. Retired application identities remain closed.

This is the migration projection, not the complete launch authority. The
current Python runtime continues to own detailed argument, environment,
filesystem, credential, device, proxy, application-specific and cleanup
contracts until the respective native scoped backends have behavioral parity.
The isolated native fixture compiles the actual registry and plan module; no
production plan executable, universal runtime, extra launcher subprocess or
AppArmor grant is introduced by this increment. Later native entrypoints link
only their required plan, adapter and executor modules.

#### Native sandbox execution boundaries

The existing native Wayland, configured-network, ChatGPT, Code, Tor and
qBittorrent sandbox owners use the fixed `labwc-payload-gate` ELF instead of
an embedded Python program. The native gate consumes the same explicit pipe
byte, preserves inherited payload descriptors, restores graceful shutdown
signals only after authorization, and directly execs literal argv. The pinned
namespace parent remains the sole lifecycle owner. The application-neutral
private XWayland startup gate retains a separate admission contract.

Configured network workers serialize only their admitted environment to a
bounded private NUL-delimited file (including arbitrary non-NUL Unix bytes).
The fixed native executor reads the account-owned 0600 regular file from the
existing read-only sandbox mount, validates the byte representation and
execves the already-admitted payload with exactly that environment. No ambient
manager variables, secret-bearing argv, interpreter, or extra process owner is
introduced. Both ELF artifacts use the standard authenticated compiler,
required source fingerprints, firstboot metadata check and exact inherited
AppArmor rules. Native behavioral fixtures and live enforced execution remain
required before integration.

#### Production named-sandbox plan admission

The existing native payload gate links the rendered, statically compiled
application registry and planner. Named persistent, RAM and privacy sandbox
owners supply their resolved mode, backend and broker identity. The gate
checks that the executable or fixed proxy prefix matches the approved profile
and that the observed network state is compatible with it before consuming
parent authorization. This uses the existing gate process, not an additional
launcher or a second broker. Parent-side argument, mount, credential, GPU,
namespace and lease validation remain mandatory. Configured generic clients,
normal dedicated qBittorrent launches and private-display clients keep their
separate ownership contracts. The registry source, compiler, legacy AST and
all native dependencies enter the authenticated build fingerprint.

#### Native application-family adapters

The Chromium and Electron adapters construct the existing ordered Wayland,
OpenGL, feature, heap, background and privacy argument contracts from bounded
literal build-time family data. Shared Ozone feature handling is independent
of the per-application capability grants. The named native readiness gate
constructs the exact managed prefix and verifies the scoped GPU selector
pair and fixed inner sandbox arguments before consuming parent authorization.
The parent retains runtime GPU discovery, user-argument admission and mount
ownership. Family data are projected from the legacy literal AST during this
migration; their generator, references and emitted contract are all part of
the authenticated gate build fingerprint. No extra launcher process is added.
The private-display argument adapter has a separately confined runtime.
The differential fixture
exercises the real gate for all current native browser and Electron members
in every permitted normal and privacy mode, without executing vendor apps.

#### Native managed argument ownership

The named gate receives the already validated executable and user tail, with
an explicit internal delimiter after the executable and optional selected GPU
pair. It materializes the complete managed argv from the compiled mode and
family policy before consuming the existing one-byte authorization. The
internal delimiter is removed; user operands are copied literally. Persistent,
RAM and pure-privacy sandbox parents no longer build the managed prefix. The
fixed proxy-session and dedicated torrent interfaces retain their independent
ownership. Generic configured launches and private-display clients retain
separate paths. Python reference construction is retained for isolated parity
fixtures and the unmigrated execution scopes; no runtime fallback is added.

The native materializer independently enforces the existing ASCII switch
policy before authorization, including renderer restrictions and the vendor
operand delimiter. Parent-side full URI and Unicode validation remains
mandatory; Tor's gate also rejects multiple arguments and control bytes.
The capability plan records Code ANOM's existing explicitly opted-in
Workspace bind, without authorizing any additional mount or device.

#### Extensible native dispatch

Future applications select an explicit toolkit/argument adapter in the bounded
catalog. The compiler checks the corresponding existing argument constructors
and their mode identities rather than a second list of application names.
CONNECT integration remains a separately declared capability checked against
the exact proxy policy map; a toolkit label never enables it. Browser GPU
rasterization and privacy feature exceptions, Electron launch heap selection,
and explicit GL lists are typed policy values, not application-name branches.

The existing native payload executable also materializes the direct and
temporary-profile argv. Direct execution requires a direct plan or the
approved dedicated torrent outer wrapper, with no new network authority.
Temporary execution preserves the existing host-network, private-tmpfs
contract and explicit graphics selection; the Bubblewrap parent owns mounts
and shutdown. Both modes reject the private Xwayland scope and root execution.
The parent uses the same fixed executable, directly execs it in the direct
case, and passes it as the temporary payload in the other case. No extra
steady-state process, shell, interpreter fallback or broader vendor path
permission is added. Only the exact native executable is granted inherited
execution in the existing labwc-app profile. Existing temporary GPU discovery
is reused for both bindings and environment, eliminating one discovery pass.

Application loader fields are deferred across the named native exec boundary.
The parent translates only the existing declared LD_PRELOAD and LD_LIBRARY_PATH
fields into reserved internal environment names. The gate removes the envelope
and supplies the original exact values only to final execve, including empty
values. Agenda's GTK interposer and Electron vendor library directories cannot
change the native gate's own library resolution through this parent contract.
Other LD_* fields and reserved-name collisions fail closed; generic and private
Xwayland paths retain their existing environment owners. No environment file,
additional I/O, or additional process is required.

The extensibility fixture now clones additional literal, Chromium and Electron
profiles using AST data only. It checks catalog parity, deterministic family
contract generation, new member identities and rejection of an unowned
CONNECT declaration or mismatched mode constructor. The private-display
scope retains explicit admission rather than inheriting family capabilities.

#### Managed application native network acquisition

Named persistent, RAM, privacy and dedicated torrent launchers acquire the
broker lease through `labwc-veth-acquire`. The worker shares the existing
native policy, trusted-path and seqpacket modules with Podman. The parent
retains its exact namespace descriptor, receives one CLOEXEC connected lease
socket and validated identity, and reuses the same worker transaction on reconnect.
The worker is transient, never enters a namespace, never mutates routes or
firewall policy, and does not inherit the payload's application environment.
Only the existing named launcher parent domains admit its exact executable;
no execution rule or broker socket is added to payload/compatibility domains.
The current parent still handles live port notifications and PID teardown.
Generic, Codex and private-display clients retain separate ownership. No interpreter acquisition fallback is allowed for named launches.

Named sandbox parents pin every started D-Bus proxy with a pidfd before
releasing the payload. The same blocking readiness wait monitors the payload,
lease and required proxy children, even for an offline profile. A proxy exit
before release fails closed; during execution it ends the still-running
payload through the existing pinned namespace cleanup. A completed payload's
status remains authoritative. No recurring timer, new proxy supervisor or
extra IPC permission is introduced. Private Xwayland retains its separate
supervision contract.

Reconnect is an event-driven worker transaction, not a blocking handshake in
the live payload wait. The supervisor polls the private handoff socket and
worker pidfd together with payload and required proxy pidfds under one bounded
acquisition deadline. It admits the new connection only after a complete
handoff and successful worker exit, with the original identity and policy.
Payload exit or cancellation cancels/reaps the exact pending worker before
closing the retained namespace. A worker that cannot be reaped is an
infrastructure failure rather than an opportunity to spawn another worker.

#### Native application GPU inventory

`labwc-gpu-select` is the fixed read-only GPU identity worker for named,
configured generic and ordinary native client launchers. It shares the
trusted owner and bounded JSON primitives, and has no path override,
application-name table, device open, ioctl or privilege operation. It validates
PCI/driver and EGL identity, selects one render device, and returns bounded
relative names and unsigned metadata identities. The parent validates the
packet, preserves the existing toolkit/environment adapter and rechecks every
device before publishing binds; other primary/render nodes remain discovery-only.
Temporary generic launches reuse the same selection for environment, argv and
mounts. No hardware identity persists between launches. The old Python kernel
inventory implementation is removed, with no interpreter fallback. The
separate compositor and private Xwayland selection owners are unchanged.
The worker is transient until the native parent can import the same module.


#### Immutable named sandbox command handoff

The named leased, offline, RAM, privacy and dedicated torrent constructors
serialize their existing Bubblewrap options and exact gate payload into a
bounded NUL-delimited memfd. All write, resize and further-seal operations are
sealed before child startup. The descriptor is non-inheritable in the parent
and passed explicitly with the existing readiness descriptors. The fixed
native gate checks the immutable file, option arities, private namespace
requirements, caller UID/GID, capability drop, private procfs and device root,
broker/host audio and display-control exclusions, privacy GPU exclusion,
environment names and exact existing named payload admission. It replaces
itself with the existing Bubblewrap command, including the dedicated Code/Tor
AppArmor transition where applicable. Bubblewrap consumes the same argument
block; no shell, disk file, secret-bearing Bubblewrap argv or permanent
additional process is needed. The parent closes the descriptor on every
startup outcome.

This is command admission and transport, not independent authorization of
mount sources. Account path validation, GPU selection, required IPC, actual
mount construction and network leases remain with their current owners. The
inside-namespace native payload gate still independently authorizes execution.
The new preflight exec and bounded serialization cost require measurement.
Removing values from argv limits routine command-line exposure; it does not
make them inaccessible to authorized inspection of process memory, open
descriptors or the final application environment. Temporary host-network,
generic and private-display contracts remain separate. Only the exact
named argument memfd is allowed by the corresponding existing AppArmor
launcher and Bubblewrap domains.

The GPU selection packet version 2 includes the native renderer environment
computed from the same selected PCI identity and render node as its device
inventory. The transitional Python adapter admits the exact selector shape,
clears stale ambient selectors, applies the native values and retains existing
QtWebEngine argument adaptation and diagnostics. There is no second GPU
lookup, new process, runtime interpreter fallback or compatibility GPU policy
change. Version 1 packets are intentionally rejected; the native helper and
adapter must be published as a coherent generation.

Temporary profiles now submit bounded account/resource data through the same
sealed argument descriptor contract. The native payload gate constructs the
exact temporary Bubblewrap mount order, account HOME/XDG overrides, loader
field deferral and fixed inner payload gate, seals the resulting vector and
execs Bubblewrap directly. The transitional parent still authenticates the
account sockets, selected GPU identity and trusted executable. The native
planner admits only identity-matched GPU binds and never arbitrary mount
operations. Temporary profiles deliberately retain host networking and the
existing host session bus; this is not pure privacy. No new executable, policy
authority, runtime process or AppArmor permission is required. Native fixture
execution and target confinement acceptance remain pending.

#### Native primary-GPG session admission

All existing managed launch consumers of `require_primary_gpg` now invoke the
fixed native `labwc-credential-gate` endpoint. It constructs the exact existing
user-manager service recipe and explicit environment, owns a single direct
child using a pidfd and absolute monotonic deadline, and monitors cancellation
without recurring idle polling. The only timeout/cancellation stop request is
for the newly generated unit; systemd retains cgroup ownership and its original
125-second proof budget. Failure to confirm child retirement or the stop request
is fail-closed. No unlock caching, new credential access or permission to launch
arbitrary payloads is introduced. The actual GnuPG proof and installer
provisioning implementation remain unchanged. The native transaction modules
can be linked directly by the eventual native parent, eliminating this transient
bridge process. Native executable tests and AppArmor enforcement remain pending.

#### Native filtered D-Bus proxy startup

The fixed `labwc-dbus-proxy-start` child admits the exact existing session or
system bus, private socket destination, bounded filtered rules and connected
lifecycle FD. It authenticates the packaged proxy against the system owner,
sets its private umask and explicit environment, and replaces itself with
`xdg-dbus-proxy`. The existing parent retains the direct child and lifecycle
socket; there is no extra resident process or new bus capability. The exact
ChatGPT and private compatibility AppArmor proxy transitions remain intact.
The parent still owns startup readiness, teardown and profile-specific rule
selection until the native parent migration. Inert native exec and private
real-bus acceptance fixtures are registered; execution remains pending.

Private-display namespace startup uses its fixed native compatibility
readiness gate. Admission requires the reviewed Cage lifecycle helper,
application identity, mode and executable. The gate preserves the one-byte
authorization and shutdown-mask semantics; the compatibility coordinator
and inner Cage/Xwayland runtime own lifecycle, portal and clipboard state.
No retired vendor-specific launcher is published.

#### Native named namespace parent (development cutover)

The `labwc-sandbox-supervisor` executable now owns Bubblewrap and its bounded
readiness/authorization, the pinned private PID and network namespace, native
lease acquisition, event-driven reconnect, required proxy pidfd observation,
and namespace/child retirement for ordinary persistent, privacy and RAM
launches. The fixed named gate still admits the payload. Its sealed plan has
no configurable executable prefix, no inherited application descriptor list,
and no generic host execution mode. The Python resource owner retains scratch roots and application-specific state;
it waits for the native child before releasing those resources. Parent pipe EOF
and shutdown signals initiate bounded cleanup. Dedicated torrent callbacks,
configured generic clients and private compatibility coordination remain on
their separate existing owners. This transitional owner adds one resident
native supervisor beside the resource caller; the final native dispatcher
will absorb the resource caller. No additional polling is required on a healthy
lease. Source and acceptance fixtures are published; actual compiled and target
runtime validation is pending.

The named parent accepts proxy specifications rather than
prestarted Python proxy pidfds. It creates the exact filtered proxies as direct
children, overlaps their readiness within one monotonic budget, checks socket
identity before release, watches child and lifecycle descriptors, closes all
lifecycle endpoints before waiting, and uses shared EOF/TERM/KILL retirement
phases. Only a reaped child's exact recorded socket inode is removed. Profile
rules continue to originate from the existing typed policy selection. The
private compatibility coordinator retains its separate startup/teardown owner.
The named plan version 3 also transfers ordered mount resources, working
directory, optional hostname, and raw environment key/value fields. Native
construction owns the fixed namespace flags, caller UID/GID, proc/dev,
private temporary mounts, application-specific Bubblewrap prefix, loader
deferral, deterministic environment ordering and filtered-bus consistency.
The resource adapter still resolves the remaining actual mount sources.
The FreeRDP share is now selected, identity-checked, mapped to the one fixed
sandbox destination, and rechecked immediately before Bubblewrap startup
by the native resource owner. The parent cannot supply that destination as
a raw mount. A selected directory's O_PATH descriptor is retired on readiness
or any startup failure, and never passed into the payload. Canonical pathname
mounting remains the existing Bubblewrap ABI; descriptor revalidation narrows
but does not eliminate the interval between checking and mounting. No older
packet format or raw command fallback remains.
Proxy shutdown has a shared six-second EOF/TERM/KILL wait budget, rather than
a further timeout per unreaped child.

#### Configured generic namespace ownership

The native transient dispatcher submits the separately built
`labwc-configured-supervisor` directly; the legacy Python `app-veth-run` worker
is retired. The existing generic launcher performs GPU/argument preparation
once before submission. The native service consumes only the sorted explicit
environment-name list, independently checks the account, session, acceleration
availability, exact configured executable (including canonical alias matching
and system-owned ancestry), current network policy and exclusion of named
application profiles. It constructs the resolver from that same policy snapshot.
The native owner reads only the bounded, identity-checked systemd-resolved
stub snapshot and imports search suffixes (including international domains
through GLib IDNA conversion), never nameservers or options. Offline admission
does not read the stub. No caller-supplied resolver or network flag is accepted.
It constructs the existing fixed generic Bubblewrap namespace contract,
creates sealed, close-on-exec resolver and environment memfds. Bubblewrap
consumes the resolver through a read-only data mount, and the fixed configured
payload executor consumes the separate inherited environment descriptor directly.
The authorization gate rejects descriptor collisions; the executor admits the
seals, offset and bounded byte grammar and closes the descriptor before vendor
exec. The parent closes both copies after spawn, including failure cleanup.
The owner retains lease acquisition, recovery, cancellation and reaping.
Secrets remain in sealed descriptors rather than outer argv or named host
temporary files, with no second environment data copy into a filesystem mount.
The configured client has no named or compatibility dispatch selector, and the
named binary cannot select this scope. The service's existing log owner
supervises the native child directly. No Python worker is started for this
transaction. The outer generic launcher still has a Python preparation adapter.
Dedicated qBittorrent, Codex, Podman and private-display identities remain
outside this scope. Native compilation and isolated
acceptance are pending.

Both native namespace owners now discover their current account using bounded
NSS lookup and validate the actual private user runtime directory. They reject
launches during desktop shutdown. Named admission verifies account/synthetic
identity and the exact owned Wayland socket bind; configured admission verifies
its account environment, local session bus and owned Wayland socket. No host
HOME or runtime path can be supplied as an identity override. Namespace pinning
also checks the actual private network identity against the parent. The existing
outer session launchers still construct manager recipes and their own resource
context. Working-directory spelling is normalized before the sealed native
command grammar, including the common default `.`.

## Private-display boundary

Private-display isolation remains an application-neutral boundary, not a
fallback launch route. Explicit admission, the private X11 socket and
process lifecycle must be preserved; ordinary applications cannot acquire
host display or bus access by selecting private-display helpers. The retired
product-specific compatibility owners are not supported launch routes.
Isolated acceptance remains pending.

## Native persistent state discovery

The ordinary named persistent profiles derive their directory resource policy
from the same build-time literal profile reference. The adapter passes ordered
position markers, not directory names for this state. The native owner selects
existing Chromium/Vivaldi NSS stores, admits the full expanded mount plan,
then creates missing account directories and the exact per-application shared
runtime directory. Existing directory modes are preserved where specified.
Directory traversal uses openat2 below a pinned account root; contained
existing symlinks are supported, escaping/dangling symlinks and symlink leaves
are rejected. The dedicated compatibility and torrent paths retain their specialized
service orchestration. The torrent storage owner now admits the exact account,
managed unit and enforced wrapper domain, pins the mounted storage volume,
creates fixed directories, streams bounded content-addressed imports, and
publishes the installed profile policy atomically. ChatGPT's stable synthetic
identity is native and sealed; its writable project UUID copy remains separate.
Optional file, device, proxy-rule and other integration-resource discovery are
not yet fully native. No runtime interpreter evaluates the compiled resource
policy. Isolated native acceptance and generated-product refresh remain pending.

### Native activation discovery

Generic Electron and Wayland launchers receive the family-specific launch mode
and closed environment in a single bounded native preparation packet. The
read-only owner resolves the trusted desktop defaults and acceleration
availability without a shell or duplicate Python reader. Named reentry uses
the same translated-system-owner configuration reader. Remaining vendor argv,
GPU and diagnostic adaptation stays with the transitional launcher.

`labwc-session-discover` owns missing-display recovery for ordinary native
launches. It validates the current account and local bus address, checks that
both existing desktop units are active, then selects the four activation
fields from the user manager's typed D-Bus reply. One connection and one hard
process deadline replace the systemctl subprocess pair and temporary manager
environment capture. Explicit display names still undergo socket validation
without contacting the manager. Private-display preparation remains a
separate explicit contract. The same read-only helper now owns named
service reentry validation, including Bitwarden's separate unit prefix and
Tor's no-swap cgroup check. It consumes no manager mutation authority and
uses the shared native account/cgroup validator. The same reentry process
now prepares the common named-application environment from its validated
account and socket identities, with only explicit locale, activation and
toolkit inputs. It returns a bounded NUL-delimited packet over the existing
private pipe; the transitional caller validates its closed vocabulary and
consumes it once for the specific app. No additional discovery process,
environment capture file or interpreter fallback is introduced. The compiled registry now supplies initial application overlays and the shared
native database XDG identity in a versioned reentry packet. The transitional
caller consumes a second compiled static overlay after dynamic DevOps export
acquisition. Graphics mode, library directory and renderer precedence no
longer execute profile overlay logic in Python. Dynamic DevOps acquisition,
optional HOME-relative config validation and specialized resources remain. The installed native session dispatcher
now owns all named and private Cage transient service recipes, including Bitwarden.
It independently validates the generated app registry, account, runtime sockets,
environment vocabulary, session closing gate and executable ownership, then
replaces itself with systemd-run. The dispatcher now constructs named and Bitwarden initial service identities
and validates their bus/display metadata once. Missing native displays use
the existing bounded read-only helper; explicit displays avoid its process.
The caller forwards only launch inputs, allocates diagnostic unit identities,
and coordinates private activation locking and acknowledgement. Compatibility
activation retains its prior pre-activation account and socket checks. There is no Python service recipe
fallback. Private compatibility service reentry now produces its common
base environment in the same bounded native account/cgroup admission helper,
with an explicit outer display and local session bus requirement. The packet
is scoped to the requesting application and consumed once, with no Python
base-environment construction fallback. Native compilation, AppArmor enforcement and live
manager acceptance are pending.

ChatGPT, Bitwarden and Tuta use the compiled native persistent resource
owner for ordinary state and shared runtime mounts. ChatGPT's profile lock
and stale singleton cleanup now belong to that same native supervisor. The
first exclusive owner validates all three fixed symlinks before cleanup;
shared owners wait only within a bounded, cancellable acquisition interval.
The descriptor remains native-owned until payload and proxy teardown and is
never passed into the sandbox. ChatGPT no longer precreates ordinary Codex
profile directories in Python. The same owner now seeds Bitwarden's explicit
compiled native-messaging directory subset. It admits all destinations without
following symlinks, reads the vendor once only when a copy is missing, and
publishes complete private copies without replacing an existing inode. Healthy
repeat launches require no vendor read, write, or fsync. Bitwarden's autostart
parent is now a compiled private-state directory, not an early Python operation.
The Obsidian registry is updated by the native supervisor using the shared
strict bounded JSON parser and SHA-256 identity module. The existing vault
path and registry must be owned and contained beneath the pinned HOME;
symlink/hardlink registry files and malformed, duplicate or oversized JSON
fail closed. Existing registered vaults are not rewritten. Native launches
serialize on the registry directory with a bounded nonblocking lock; changed
registries are published as private atomic replacements after rechecking the
original bytes and inode. Uncooperative vendor writes can still race the final
pathname rename; the native lock coordinates launchers, not vendor writers.
No external hash or JSON process is involved. Native directory-pair
policy now expands both pre-state integration binds and post-state persistent
binds at the existing state marker. Tuta's private parent mounts precede
account state; Postman's CLI directory is mounted independently of host
launchers. Native resource preparation creates these sources, with strict
no-symlink ancestry for Tuta. The native owner also seeds the two fixed Tuta
integration files only when missing, using bounded descriptor-based reads
and the same no-replace publication primitive as Bitwarden. It never writes
or chmods existing account files and never fabricates absent optional seeds.
Native named persistent preparation now also admits ordered required files,
optional files and optional read-only/read-write HOME directories directly
from the compiled policy. One pinned HOME discovery descriptor is reused for
all checks, including browser NSS discovery. Missing optional resources are
not created; explicit source ownership, real-credential access, file type and
private-mode rules are retained, including ChatGPT's narrow read-only mode
exception. Named persistent Wayland, optional audio and document-portal
mounts now expand at a separate runtime marker after private runtime creation.
The already admitted Wayland socket is reused; compiled required runtime
subsets fail closed and optional absence remains harmless. The runtime owner
accepts only contained, account-owned directory/socket sources, preserving
contained parent aliases while refusing symlink leaves and unfiltered buses.
The same planner admits an optional account-specific removable-media directory
only when the existing persistent profile requests it. It checks direct
ancestry, ownership and real-credential read/search access without creating
media mountpoints or requiring parent write permission. The legacy
compatibility resource adapter remains separate.
Named persistent system resources now use compiled optional vendor/file binds,
required read-only/read-write directories, per-account database bind identity,
and direct directory-pair aliases. The ordered markers preserve read-only
parents before writable children and final log aliases. Missing optional
paths are omitted; required directories must already exist and satisfy the
original ownership/access rules. No absolute host directory is created by
this owner for ordinary system directories. The managed database exception
now plans its exact account bind and provisions only the application-owned
XDG leaves after complete sandbox argument validation. It verifies the
existing pool/database/account ownership and modes, resolves the managed
DevOps group once, requires actual group membership, and pins every directory
without symlinks. Healthy directories incur no ownership or mode writes.
FreeRDP's per-launch folder selection is admitted by the native supervisor.
Private compatibility lifecycle coordination remains transitional.

Offline named and configured launches must also prove a distinct network
namespace before payload authorization. Only online owners retain the pinned
network descriptor for broker lease acquisition. Configured client admission
checks the policy's designated desktop account and rejects prohibited final
environment names independently of the transitional Python preparer. The inert
native fixture exercises both namespace descriptor retention modes without
creating real namespaces. Compilation and live acceptance remain pending.

The retired Python Cage implementation is removed from the runtime module.
The native owner fixture now covers live stderr, direct-child outcome despite
an inherited stderr descriptor, bounded signal escalation, the actual
compositor outcome protocol and fail-closed pidfd denial with child reaping.
No periodic wait fallback is retained for Cage process supervision. The
compatibility application runtime and activation coordinator are still
Python components. The same installed Cage owner now provides the optional
native clipboard route inside the existing private compatibility namespace.
Only fixed wl-paste reads and private X11 xclip reads/writes are admitted.
The bridge drains both output pipes, pins owned foreground children, bounds
writes and readiness, and uses an interruptible monotonic poll interval.
Cleared/unavailable host selections retire the private owner; unchanged host
text never overwrites a new application selection. There is no host clipboard
writer or Python clipboard fallback. Distinct display socket identities are
required, and the obsolete clipboard lock and host-write helper permission
are removed from the compatibility child policy. Native compilation,
AppArmor enforcement and execution remain pending.

Named sandbox networking is checked against one trusted policy snapshot before
payload creation. The configured owner retains its admission snapshot as well.
Every initial or replacement lease handoff must match the admitted application,
address pool, namespace interface and ordered peer ports. The broker and native
acquisition worker remain independently authoritative; a changed incompatible
policy or grant fails closed rather than silently changing the running sandbox.

Named persistent, disposable privacy and Tor RAM sandboxes now prepare their
own resolver in the native supervisor using the same bounded resolved-stub
projection as configured clients. The admitted broker DNS address is the
only nameserver; offline scopes receive a disabled resolver and Tor receives
its no-host-DNS policy without opening the host stub. The native owner seals
the resolver bytes in a close-on-exec memfd and rejects competing mounts.
Only after ordinary caller mount grammar admission does it append the fixed
native read-only data mounts and pass the exact descriptor set to Bubblewrap.
No named resolver pathname, filesystem cleanup or mutable source remains.
Dedicated torrent ownership remains separate migration work.

Disposable privacy and Tor RAM identity files are prepared in the same sealed
data-mount transaction. A single kernel RNG read supplies independent per-launch
machine and hostname identities; account and NSS records use the admitted UID/GID
and fixed disposable HOME. Each destination receives its own sealed descriptor,
including the two matching machine-id copies. The parent adapter supplies no
hostname, synthetic identity mount or arbitrary descriptor option for these
scopes. Parent copies close after spawn or on failure. ChatGPT's persistent
synthetic identity now uses the same native sealed-data transaction, retaining
the exact version-one SHA-256 machine and boot ID derivation and synthetic
account records. Fixed optional procfs masks receive sealed empty data; the
caller cannot supply procfs bind sources or destinations. The writable Codex
project UUID override remains a separate launch-copy adapter because the
vendor opens and locks it read/write. Dedicated torrent preparation remains
separate migration work.

The Cage-selected `labwc-private-xwayland` executable is now compiled Nim.
Its installed path and direct-deny attachment are unchanged; only the
existing confined compatibility child receives executable mapping permission.
The launcher constructs the private library environment, discards ambient
loader/Qt/compositor controls, and calls the exact private server via execve.
No shell, fallback X server, additional supervisor or descriptor sweep is
introduced; Cage continues to own the server PID and inherited listener FDs.
Medium/full role selection remains the same. Build and live XWayland
acceptance are pending.

The internal private-display readiness exchange now admits only a live reporter in the owned nested compositor session, validates the private sockets, retires the readiness pathname and acknowledges the reporter before payload release. The reporter's wait is bounded and malformed acknowledgement packets, timeout and EOF fail closed. This changes neither production display eligibility nor the existing private Xwayland policy. Live integration remains pending.

### Native desktop runtime cutovers

The main-menu contract is authored as `main_menu_contract.nim`; the old menu
reference is only an isolated parity fixture. `torrent-launcher` builds the
fixed dedicated torrent owner using the shared supervisor and existing storage
receipt, and `debug-session` builds the bounded diagnostic observer. No
additional Lua runtime is needed by the diagnostic observer or menu contract.
The managed application policy still uses the shared bounded LuaJIT evaluator.
The diagnostic observer uses the trusted host user manager only to observe
services and submit its own fixed units; application payloads receive filtered
D-Bus endpoints or no bus.

These source cutovers require an approved isolated native build and lifecycle
validation before deployment. The incomplete native veth broker remains
admission-disabled; the current broker and generation publication contracts
are not represented as a completed network cutover.
