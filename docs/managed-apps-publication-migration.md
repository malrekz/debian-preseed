# Managed application publication migration — development increment

> Historical development record, not current agent instructions. Prior results describe that revision only. Root AGENTS.md allows optional scoped syntax/lint/format checks; tests, full validation, builds, generation and runtime acceptance are user-only.

This tree is a complete source snapshot including regenerated Trixie and Forky
installer products. It is not a completed native-launcher cutover or a
validated installation release. Do not remove the remaining launch workers or
promote this snapshot to unattended production before the outstanding gates.

## Publication authority

The existing root reconciler (`labwc-wrap-desktop-files`) owns its generated
system overrides under `/usr/local/share/applications/`. Actual vendor entries
in `/usr/share/applications/` take precedence as source input, with project
fallbacks staged under `/usr/local/share/labwc-app/desktop-sources/`. The reconciler
never writes vendor files or the account application directory. Explicitly
managed named applications, pinned Wayland applications, the terminal and
known vendor repairs receive overrides; unregistered applications are left as
vendor entries instead of manufacturing general-purpose GPU/temporary actions.
This deliberately changes the old generic action and private dock catalog
behavior. The independent project-provided desktop entries (e.g. Micro and
Waypaper) are published system-wide, not into the account defaults.

For registered entries, native compiled executable selection remains authoritative.
The publisher retains the vendor operand suffix without interpreting field
codes or invoking a shell. It accepts `%U`, `%u`, `%f`, `%F`, other literal field
codes and arguments, or no operands at all. It publishes only `%k` as the
identity (`labwc-app %k -- ...`). The native parser requires one explicit
identity, has no environment fallback, and does not open the referenced file. Vendor `env` assignments are not
imported into the managed environment; fixed native family and argument admission
still applies. Vendor actions on managed overrides are replaced by the explicitly
admitted policy actions, as required by the existing repository security contract.
Unmanaged vendor entries are unchanged. Locale-specific `Name`, `Comment`,
`GenericName` and `Keywords` keys are removed only from reconciled outputs.

Exact registered aliases are projected from the trusted source inventory, with
noncanonical aliases hidden from menus. An administrator-owned system override
is not adopted merely because it has the same desktop ID. Digest ownership,
atomic publication and the pending journal are retained; malformed inputs retain
the last known owned output where applicable. Systemd path events and existing
APT/dpkg hooks drive reconciliation, with source fingerprinting and unchanged
content suppression, not continuous polling.

## Account and installer responsibilities

- `labwc-sync-application-launchers` now handles explicitly selected Bitwarden
  autostart or Tuta MIME integration, never the user's application directory.
  The user service and path unit request only Bitwarden autostart normalization.
  The installer sets initial Tuta MIME policy as the target account.
- The private Crystal Dock catalog and the bind over XDG applications are no
  longer needed for the named desktop identity contract. Crystal Dock reads the normal
  directories; user-created overrides retain XDG precedence.
- Tuta, Micro and Waypaper source templates are in
  `hooks/target/usr/local/share/desktop/applications/`. The Tuta source goes
  through the reconciler; Micro and Waypaper are independent system entries.
- The native Tuta private integration seed reads the root-owned published
  desktop entry instead of an account-local desktop file. Its private sandbox
  integration directory is not the account's real application directory.
- ChatGPT servicing publishes a canonical reconciliation input rather than
  independently overwriting the reconciler's output. Related application
  staging paths are also directed to the project input directory.
- Old account overrides from earlier installations are deliberately not deleted
  or modified; users may remove obsolete entries themselves.

## LuaJIT schema

`/etc/labwc/managed-apps/applications.d/app.lua.template` documents mode,
private Xwayland compatibility, all five action switches, all four resource
switches, seven filtered D-Bus service switches, scheduling/stop limits, literal arguments and per-application window
identity. Each application overlay contains only a documentation comment
pointing at the template. The template is never evaluated or inherited; the
runtime and reconciler select exact active `.lua` files only. Resource `true` is not a capability grant. D-Bus `true` explicitly enables a reviewed filtered service group; `false` removes it. Omission inherits the global preference or native baseline. Raw network rules,
proxy routing and destination authorization remain under independent network
and firewall policy; the overlay may restrict an existing network lease only.

## Retained native / Python boundary

The current native discovery, LuaJIT preference projection, session dispatcher,
payload gate, supervisors and network lease mechanisms remain the launch
security authority. The public `labwc-app` is now a new Nim ELF build owner;
ordinary named submission is native, with a fixed, bounded read-only registry
lookup and explicit environment admission in `labwc-session-dispatch`. The
Python bootstrap has moved to the private `labwc-app-prepare` worker, which
requires enforced confinement and the existing private service/capture request.
Revision 3 removes the separate public Wayland and Electron entrypoints.
The public `labwc-app --generic=wayland|electron MODE -- EXEC ...` bridge
executes one fixed private `labwc-app-generic` worker. Confined internal
consumers retain exact private transitions and use the explicit family/mode
argument vector. In particular, pinned file-manager/editor desktop entries
use the private generic Wayland path to preserve inherited confinement for
xdg-open. The dedicated qBittorrent owner remains independent. Graphics
defaults are scalar `LABWC_{MANAGED,ELECTRON,WAYLAND}_APP_DEFAULT_MODE`
values (launch, intel, nvidia), resolved against detected hardware by the
installer; no executable string is stored in this configuration. Old public
wrapper paths and the old command-valued config schema are not supported
on fresh installs. Existing user-owned entries are untouched and must be
updated by their owners if they use removed paths. The preparation package still implements essential
persistent/ephemeral state, privacy identity, network and mount preparation,
credential checks, DevOps/capture integration and backend-specific lifecycle.
The code in `scripts/native/application/POLICY.md` describes the remaining
ordered migration gate. Simply deleting the Python launchers or combining
confinement domains would not be a correct migration. These are outstanding
requirements, not claimed completed work.

## Validation and release blockers

Completed source-only checks: changed Python AST parsing, changed shell syntax
(`sh -n`), pure data transformation checks (nine distinct field-code/operand
cases, metadata, idempotence, policy actions, alias and account separation),
placeholder registry regeneration, `make build` for both suites. The supplied
source archive's generated installer products were rebuilt rather than copied
unchanged. No installed management helper or real host service was executed.

Revision 3 replaces the redundant desktop ID fallback with strict positional
identity admission, adds generic private-worker argument and confinement
checks, and migrates graphics defaults and consumer paths. Source-only
checks include strict generated envelopes, pinned generic idempotence and
scalar mode admission. All 81 configured GPU preferences in 27 desktop
profiles/templates were compared against revision 2 and preserved. The
source inventory check also confirms that retired public generic launcher
paths and command-valued graphics keys are absent from production sources
(including installed Help). Revision 2 adds a pure native parser self-test, installer build-owner admission,
firstboot ELF validation, private-worker AppArmor rules and publication checks.
The native self-test is wired for the installed build recipe but was not run
here. The available environment lacks Nim 2.4.2, GTK 4.24, LuaJIT and GCC 16.2.0 as a
validated target toolchain, and no reviewed isolated installation image was
available. Consequently native compilation, AppArmor parser with its isolated
support tree, package transaction behavior, Crystal Dock activation, full
historical test suite reconciliation, and actual boot/installation tests remain
unverified. Historical tests asserting the retired account publisher still need
updating to the new contract. Specifically validate direct and private-user
activation; all named and generic launch modes; qBittorrent and ChatGPT handoff;
lease acquisition failure/cancellation, child kill, cgroup cleanup, reverse
resource release, restart and interrupted journal recovery. Check all remaining
native consumers and remove the Python launch preparation package only after
native parity. This document records source decisions, not runtime evidence.


## Revision 4: a single Lua policy owner and desktop identity

Revision 4 supersedes the revision 3 public generic envelope and its three
per-host default-mode settings. Every managed desktop activation supplies one
identity and preserves the vendor operand list. Registered identities keep
compiled capabilities whether or not an overlay exists. A valid but absent
mapping can select a direct root-owned vendor executable, using defaults.lua
and an optional full desktop-ID overlay. The currently published generic
file-manager and editor overrides use the same path. Other vendor applications
are not automatically rewritten. Fixed internal command owners still use the
private worker; there is no public executable/family/mode flag. Normal generic
transient units apply the global or selected overlay's scheduling and bounded
shutdown properties. Temporary generic profiles retain their existing private
Bubblewrap lifecycle; these scheduling properties do not change that backend.

The `defaults.lua` file now explicitly sets Intel as the default preference,
all supported action/resource switches, and baseline transient properties.
Hardware facts remain in desktop.conf; an unavailable implicit preference
selects ordinary launch, while unavailable explicit actions fail closed. No
runtime consumes the documentation-only application template.

Crystal Dock's Debian 2.16-2 Qt command filter truncates at the first `%`.
The system reconciler now derives a minimal system-owned view at
`/usr/local/share/labwc-dock/applications/`. Only its receipt-owned `%k`
entries are projected, with GIO activation of the canonical filename and the
original file/URL field code where applicable. This is not a second policy or
user catalog. The dock unit alone adds the view to XDG_DATA_DIRS. The view is
journaled, content-checked and atomically updated with the same root lock.
The canonical MIME database remains separate. Live dock/GIO/AppArmor behavior
and inherited private sandbox session resources still require isolated tests.
No native compiler or live installed target validation was performed here.

Vendor actions using the same executable now retain their names, icons and
literal operands through the default managed entry; actions with different
executables, malformed groups or collisions with the reserved policy action
vocabulary are not published. Terminal and VPN special owners retain their
narrow action contract. The default Crystal Dock panel uses Debian's actual
Timeshift (`timeshift-gtk`), Qalculate (`io.github.qalculate.qalculate-qt`,
normalized to lowercase by Crystal Dock) and Gnumeric (`org.gnumeric.gnumeric`)
IDs. These corrections were checked against Debian package metadata; the
panel was not started on the host. The three historical per-host graphics
preferences are intentionally superseded by the requested global Intel
preference. Named private workers and direct internal generic command owners
remain during the native preparation migration.

Revision 4 verification: the pure transformation utility passed nine literal
operand/field-code cases, seven dock projection cases, same-executable vendor
action preservation, collision rejection, idempotence, strict identity and
source contracts. Changed Python, shell, XML and JSON syntax checks passed.
The placeholder registry and both Trixie/Forky build products were regenerated.
These checks do not execute installer code or any host applications. Native
compilation, confined runtime activation, complete historical regression
coverage, installation/boot, cancellation and lease recovery remain unverified.


## Revision 5: native generic preparation and temporary-profile ownership

The existing private `labwc-app-generic` executable is now an AOT Nim build
owner, `app-generic` (`scripts/native/entrypoints/generic_prepare.nim`). There
is no public generic CLI, alternate desktop identity, interpreter adapter,
or external `--dispatch-generic` service submission route. The native worker
uses the same bounded Lua preferences and native transient service builder
as the public desktop dispatcher. `%k`, original operands and the system
reconciler/Crystal Dock projection contracts are unchanged.

The native worker accepts the existing restricted internal argv contract,
checks its exact enforced AppArmor domain and the account UID, and delegates
session discovery to its fixed, owner-checked helper over a bounded NUL
packet. The pipe and child pidfd are owned and retired on error or
cancellation. Executable aliases and privacy candidates are matched against
the compiled application registry before generic submission; configured
network clients (including disabled policies) remain routed through the
existing configured supervisor. Matching ambiguous aliases fails closed.
The inherited NNP `app-bwrap` route is limited to the exact Thunar/L3afpad
identities/executables and does not widen named or configured network access.
Environment assignments are admitted without a shell and cannot replace
session identity, loader, systemd, diagnostic or private launcher fields.
The linked credential transaction retains exact-unit cancellation/recovery
and the existing primary-GPG service owner. The final transient submission is
an internal typed call, not an externally accepted argv envelope.

Generic Temporary Profile now uses the native GPU selector, shared argument
projection and existing `OwnedChild`/pidfd lifecycle. Bubblewrap receives a
read-only system root, disposable HOME, runtime and /tmp, private user/PID/
IPC/UTS namespaces, selected GPU bindings, admitted session sockets, cleared
and explicitly rebuilt environment, and all capabilities dropped. It
retains the existing **host-network, ephemeral-state** semantics, not a pure
privacy or veth-isolated guarantee. Configured network clients are rejected
from this generic host-network temporary path rather than bypassing their
lease policy. Named temporary requests still enter their dedicated named
policy. Cancellation of the native owner signals only the pinned Bubblewrap
child, waits within the selected timeout, escalates and reports uncertain
retirement as failure. The child has a private PID namespace and a parent
death contract. The direct temporary route is caller-owned rather than a new
systemd transient service; CPU/IO/Nice settings do not become cgroup settings
for that path. Session-wide stop, mount and namespace behavior require live
testing. The AppArmor source now removes the generic Python interpreter and
obsolete helper execution edges; the fixed systemd clients retain bounded
lifecycle signal permission and the existing bwrap child label.

The installed managed Python package no longer contains `generic.py`, and
its bootstrap/integrity contracts admit only the named scope. The historical
Python generic recipes remain in the source tree as regression/parity
material, not installed or invoked at runtime. The named private
`labwc-app-prepare` worker, its persistent/RAM/privacy and capture
preparation, and dedicated qBittorrent lifecycle owner are not removed by
this increment. The historical suite still needs migration to the new
native ownership contract. Do not remove the remaining Python named package
until its full resource/argument/security contracts have native equivalents.

Validation here is source-only: existing desktop projection and field-code
fixtures, new native owner/closure and no-installed-generic-Python contracts,
syntax of changed interpreted sources, and regenerated placeholder registry
and Debian installer archives. Native self-test source is registered in the
compiler acceptance inventory, but not executed here: the requested Nim
2.4.2 target toolchain and reviewed isolated Debian runtime are unavailable.
Native compilation, live AppArmor enforcement, Crystal Dock activation,
cancellation, network lease and session shutdown behavior, and installation/
boot are outstanding. No production service or target sandbox was started.

## Revision 6: one launcher ELF, first named preparation cutover

Revision 6 links `application/generic_prepare.nim` and
`application/named_prepare.nim` into the existing `app-launcher` owner. The
separate `labwc-app-generic` installed executable and build owner are removed.
The ordinary public route calls the session dispatcher as a Nim module rather
than execing its public desktop interface. The independent session dispatcher
remains installed for its other fixed consumers. A generic launch uses the
same ELF in the narrower unattached `labwc-generic-app` AppArmor domain. A
bounded `--generic-reentry` internal transition rejects an unchanged named
domain, preventing an exec loop. Fixed internal non-desktop callers use the
private `--internal-generic` route; generated desktop entries remain `%k` and
preserve vendor field codes. The Calix and Agenda basename aliases and their
installer symlinks are retired; menu/Waybar calls carry exact desktop IDs.

The native named preparation module takes over ordinary Calix and Agenda
reentry (including an admitted temporary preference), and explicit temporary
reentry for non-browser-proxy applications without dynamic DevOps needs.
It consumes the exact service marker, independently checks the enforced
domain, real account, kernel cgroup, root ownership and session-open state,
then reads the existing confined V3 discovery packet with the same bounded
child reader as generic preparation. The compiled initial/final environment
is checked, the primary GPG transaction remains mandatory, native GPU
selection and diagnostic projection are reused, and the original arguments
are forwarded through the existing native payload gate. Agenda state is
created with directory-FD-relative, no-follow operations. Explicit temporary
profiles retain the existing sealed `temporary-v1` gate protocol, host-network
firewall admission and private namespace construction. Their child is pinned
and retired on cancellation within the configured shutdown budget. Direct
loader settings are deferred to the final payload gate.

This is NOT complete retirement of the named Python package. Browser portal
preparation, dynamic ChatGPT/DevOps environment, persistent and RAM recipes,
PurePrivacy, Codex project installation-ID selection, remaining D-Bus proxy
planning, and the dedicated qBittorrent owner still need migration. The
Python worker remains the sole route for those backends. Explicit temporary
mode is migrated only for the eligible subset; non-direct auto requests that
resolve to temporary can still enter the Python worker. `identity.py` owns the
optional writable Codex project installation-ID copy, not general synthetic
machine/account identity (already native). No runtime loads the `.lua.template`
example. No user desktop entries are written by this migration.

Source evidence: 115 native build owners, 27 distinct staged inputs for
`app-launcher` plus generated registry/session contracts; source-level
publisher checks, Python/shell/XML/JSON syntax checks, 3,623 placeholder
registry entries and deterministic Trixie/Forky build. The native parser,
V3 environment and role self-tests are wired but NOT executed. No target
compiler (Nim 2.4.2/GCC 16.2.0) or approved isolated installation image was
available. AppArmor profile compilation/attachment, actual GIO/Crystal Dock
activation, transient service admission, cancellation, lease cleanup and
unattended installation/boot remain release blockers. No host configuration,
services, kernel AppArmor policy or target runtime was used for validation.

## Revision 7: native ownership of named filtered D-Bus preparation

Keep `labwc-app` as the application policy/launch admission boundary; do not
add sandbox resource ownership or another application launcher to it. The
existing sandbox supervisor independently derives the D-Bus policy for the
admitted compiled application, backend and mode. It resolves the fixed local
account bus and, where permitted, the system bus; creates an owner-only
runtime directory; generates the sandbox endpoints, bind mounts and D-Bus
environment; starts the already confined native proxy launcher; and waits
for readiness before releasing the payload. Proxy EOF, process reaping,
socket identity checks and directory retirement remain in the supervisor's
shared bounded shutdown path. A directory is removed only if cleanup is
confirmed and the original directory identity still matches; there is no
recursive native cleanup of an uncertain path.

The sealed named handoff is now `named-supervisor-v4`. It carries application,
mode/backend, network selection, working directory, ordered mount data,
environment and literal payload arguments. It carries no caller-supplied
proxy specification, upstream bus address or D-Bus environment. No v3
compatibility route is published. The supervisor rejects direct bind operands
covering the canonical bus endpoints and rejects supplied bus environment
keys. Other mount admission and confinement remain independent requirements.
The Python adapter no longer plans these named D-Bus resources. The compiled
policy retains notifications and portal rules, required vs optional buses,
exact Bitwarden/Tuta tray ownership, Vivaldi/Spotify MPRIS names, Code's
narrow login1 inhibitor and matching lifecycle signals, ChatGPT's existing
system-bus requirement, Tor's empty session filter and mode-specific read-only
UPower policy. Optional privacy bus presence is now discovered from the
admitted local runtime socket rather than the ambient environment address.
ChatGPT's existing parent and nested proxy profile gain exact system-bus
socket permissions needed for this ownership path; no general D-Bus policy
broadening is intended. Existing systemd, network-broker and payload-gate
owners are retained. The generic and named launcher interfaces are unchanged.

The named Python preparation package is NOT completely retired. Remaining
mount/portal/environment/state preparation and orchestration, the Codex
project installation-ID copy, and dedicated torrent integration still need
migration. Historical Python proxy helpers remain for their other call sites
and regression fixtures; they are not the authority for the v4 named routes.

Source-only validation: `tools/check_named_supervisor_contract.py` checks the
actual pure Python packet encoder, host-network identity/denial fixtures,
absence of caller proxy planning, native ownership and teardown order. The
existing desktop publication checker passed. Python syntax checks (326 files)
and standalone embedded C helper syntax passed. The native policy/denial
self-test has been extended, but cannot be executed here. Historical tests
with removed Python policy fields were updated to use inert transport
fixtures or native-source assertions. These tests are not runtime validation.
The requested Nim 2.4.2 / GCC 16.2.0 environment and approved isolated Debian
fixture are unavailable. Native compilation, AppArmor enforcement, real
D-Bus protocol behavior, network-lease/cleanup/cancellation integration,
Crystal Dock launch and unattended installation/boot remain unverified. No
host target service, kernel security policy or runtime test was executed.


## Revision 8: named supervisor resource ownership

The named supervisor now accepts `named-supervisor-v5`, with the application,
mode, backend, working directory, ordered supplemental policy records,
environment key/value records and raw application argv. It derives the
network identity, host-network exception, online/offline state, browser proxy
prefix, synthetic hostname and filtered D-Bus policy. The Python named route
no longer reads network configuration or constructs any of those choices.

`native_persistent_resources.nim` owns ordinary persistent, PurePrivacy and
Tor RAM base layouts. The remaining adapter supplies exactly one layout
marker and, for the four managed browser profiles or qBittorrent privacy,
closed policy supplemental resources. The native owner rejects arbitrary
mount options, validates the exact private staging directory and admitted
snapshot leaf, and rejects duplicate destinations. The fixed ChatGPT Codex
and Podman IPC grants now use native endpoint metadata checks. Missing
optional endpoints remain absent; malformed metadata fails closed.

For ChatGPT, the native supervisor resolves the physical working directory,
reads the bounded hash-keyed project UUID record through descriptor-relative
operations, validates the strict schema, and supplies a sealed writable-copy
input to Bubblewrap. It does not rotate a project record during launch.
When an override requires a missing native installation ID target, the
native initializer publishes a complete random UUID with no-replace rename.
Existing native installation IDs are preserved. No project override means
no launch-copy or native-ID initialization by this preparation path.

Both `identity.py` and `dbus_proxy.py` are excluded from the installed
Python manifest and package read grants. Their source remains for historical
parity fixtures. Named preparation no longer imports either module. Ordinary
nonbrowser named launches no longer allocate a Python scratch directory.
The Python `cli.py` direct-execution fallback is retired; direct execution
belongs to the native launcher. No new executable, background service or
polling loop is introduced.

Remaining migration: browser policy snapshot creation and package-specific
assets, document-portal activation, dynamic environment and private reentry
orchestration, remaining temporary-profile paths, qBittorrent's dedicated
service, and shared Codex/Podman network/mount helpers. `project_identity.py`
remains for explicit CLI rotation; this is separate from launch-time identity.
The package cannot yet be deleted. Some historical regression fixtures still
assume retired APIs. This increment is not a production-validated release.

Validation performed in the permitted source-only environment: v5 data
fixtures and ownership/source contracts, managed desktop publication checks,
Python AST syntax, installer shell syntax, embedded C syntax with GCC,
placeholder registry regeneration and Trixie/Forky payload generation.
Native Nim compilation, native executable self-tests and actual namespace,
AppArmor, lease cancellation, dock and unattended boot tests were not run.
No host services or target runtime were exercised. Benchmarking is deferred
to the isolated target environment.

## Revision 9: native browser policy staging and persistent portal activation

The named supervisor consumes `named-supervisor-v6`. Its input consists only
of application identity, mode, backend, working directory, counted environment
pairs and literal application argv. It does not accept a mount count, layout
marker, supplemental mount path, proxy specification or network authority.
The old v5 envelope is rejected. Baseline mount planning and application
resource admission remain native-owned.

The existing native resource module now stages the bounded per-launch browser
CONNECT configuration, static managed policy files, and generated proxy
policy. Mullvad vendor preferences are merged by key; bundled distribution
members retain their read-only mounts and are not recursively copied. Vivaldi
codec selection reads the literal vendor version inventory without evaluating
shell or loading a codec, admits the root-owned directory and exact compatible
library metadata, and mounts the optional codec directory read-only. The
supervisor validates the fixed proxy executable, and qBittorrent PurePrivacy
uses only its four native-selected policy inputs. No caller path chooses any
of these resources.

Scratch directories and files are created with random names, exclusive
creation and no-follow descriptor-relative operations. The native supervisor
tracks their identities, verifies them before spawning Bubblewrap, and removes
only recorded objects after confirmed child/proxy retirement. Unknown identity
or failed retirement retains evidence rather than recursively deleting an
uncertain directory. These are private read-only mount inputs, not a sealed
transaction against other same-UID host processes or concurrent package
updates. No new executable, resident service or polling loop is introduced.

Persistent browser and ChatGPT document-portal activation is now native-owned.
It checks the account runtime, exact session bus and mount metadata, uses the
existing mounted optional portal without a D-Bus roundtrip, otherwise invokes
one trusted busctl child with a bounded response, timeout, PID-fd supervision
and cancellation checks. ChatGPT requires a valid mounted export; browser
activation failure remains optional unless cancellation or retirement is
uncertain. Activation precedes the runtime-resource snapshot. Browser
Temporary Profile still uses the separate Python portal path.

Retired Python browser snapshot, overlay, codec-selection and scratch cleanup
functions have been removed from the runtime sources. Regression fixtures now
exercise the v6 handoff and native policy/portal parsing source contract. The
Vivaldi filesystem fixture is wired to compile the actual native inventory
checker with isolated fixture paths instead of calling the retired Python
helper. Native fixture execution remains deferred.

Remaining migration: application-specific environment and raw argument
projection, private service/capture reentry and final named CLI orchestration,
browser Temporary Profile admission, dedicated qBittorrent normal lifecycle,
and shared Codex/Podman network/mount helpers. The installed named Python
package is not yet retired. No performance benchmark or full runtime proof
is claimed. Nim 2.4.2 and GCC 16.2.0 plus a reviewed isolated Debian target
are not available here. Native compilation, AppArmor enforcement, live portal
and browser activation, cancellation/lease recovery, the historical regression
suite and unattended boot remain unverified. Only data/source-level checks
and deterministic installer generation have been performed.


## Revision 10: Direct named native handoff and shared portal activation

* The unified launcher consumes the admitted V3 named environment, checks the
  account, exact confinement, service cgroup and credentials, selects the
  compiled executable and builds the sealed v6 request. Ordinary registered
  persistent, RAM and PurePrivacy launches replace the launcher with the
  existing sandbox supervisor instead of creating a Python waiting adapter.
  Direct and eligible temporary launches use the existing native payload gate.
* The supervisor validates the working directory against compiled writable
  roots, owns browser, mount, proxy, identity and lease preparation, and remains
  the sole sandbox lifecycle owner. Direct ownership has no parent-death pipe;
  the remaining ChatGPT service adapter retains its separate pipe contract.
* Persistent and temporary browser portal activation share one bounded,
  cancellation-aware native implementation. The gate admits the service and
  host-network policy before preparing temporary resources.
* Private renderer preferences are generated from the same authoritative
  policy data as the other static environment overlays. Tor Browser retains
  bounded single HTTP/HTTPS URI validation; ambiguous authorities, credentials,
  malformed ports and non-ASCII host spelling are rejected (use IDNA/Punycode).
* ChatGPT capture submission is native and requires the exact capture domain.
  Its dynamic DevOps service-reentry adapter is still Python; the ordinary
  launcher domain no longer has permission to execute that adapter.
* Dedicated qBittorrent storage, instance and lease coordination, plus shared
  Codex and Podman integrations, still depend on Python. The installed package
  is intentionally retained until these contracts have equivalent native owners.

This revision is a source-level migration, not proof of installed-system
parity. Native compilation, AppArmor enforcement, live launch/cancellation,
portal activation, network lease recovery, full historical regression and
unattended installation tests require the approved isolated target environment.

## Revision 11: optional ChatGPT integration and remaining runtime owners

- ChatGPT service reentry uses the same native sealed v6 request as other
  registered applications, under its distinct enforced AppArmor domain and
  independently verified service cgroup. The Python `labwc-app-prepare`
  adapter is no longer installed. Its historical source and other historical
  preparation modules remain for parity/regression work.
- Optional DevOps work-area grants, home resources, Podman/Codex endpoints,
  project identities and tool paths are omitted when absent or not admitted.
  The supervisor chooses an admitted working directory and projects fixed
  installed tool/cache paths. It does not evaluate a login shell or inherit
  arbitrary exports. This is intentionally a bounded subset of the full
  interactive DevOps shell environment, not a claim of complete profile parity.
  Required account, credentials, portal, sandbox and firewall checks remain
  mandatory. Missing optional tools do not authorize an unconfined launch.
- qBittorrent's native session discovery produces a strict v2 network policy
  snapshot with its selected mode, DNS and configured peer ports. The existing
  dedicated Python owner consumes it rather than re-reading the policy; the
  native broker still admits the actual lease. Instance ownership, storage and
  peer-port/lifecycle orchestration are not fully migrated.
- The Codex wrapper uses the existing native lease worker with an exact
  Codex-only AppArmor scope. It retains its Python orchestration and cleanup
  contract. This is a lease-path migration, not full Codex wrapper retirement.
- Podman's installed network lifecycle and OCI adapter were already native.
  The API service now uses `podman-devops-serve`, a native startup owner which
  validates its delegated cgroup, enables only missing controllers and execs
  the fixed Podman API command in place. The root setup and preflight/boot
  checks retain their separate Python owner.
- Data-only checks: `python3 -I -B tools/check_remaining_runtime_migration.py`,
  `tools/check_named_supervisor_contract.py` and
  `tools/check_managed_desktop_publication.py`. Changed Python and shell
  syntax, embedded C syntax and both installer payload builds were checked.
  No Nim compiler or isolated installed target was available; native compiler
  self-tests, historical full regression suite, real AppArmor, cgroup, network
  and application lifecycle tests remain outstanding. Do not treat this
  snapshot as a validated production installer.

## Revision 12: native torrent startup transaction and Codex policy snapshot

- The existing `labwc-qbittorrent-storage` owner now admits the complete
  startup transaction. Its native module validates launch arguments and local
  file URIs, prepares the pinned storage root, stages bounded SHA-256-named
  imports, claims the single-instance lock, and handles QtLocalPeer IPC.
  Standalone prepare/stage operations are fixture-module APIs only; the
  installed entrypoint accepts `prepare-launch` and `publish`.
- The private inherited AF_UNIX SOCK_SEQPACKET endpoint authenticates its
  parent with SO_PEERCRED and carries exactly one `torrent-launch-v1` receipt.
  A new owner receives the locked open file description with SCM_RIGHTS; the
  forwarding receipt has no descriptor. Offline contenders never forward;
  unowned but live IPC endpoints and ambiguous or partial acknowledgments
  are refused. Parent cancellation closes the channel, interrupting the lock
  acquisition and bounded import-copy loop. The parent verifies the lock
  receipt and retains it through the existing sandbox lifecycle. No new
  executable or resident daemon is introduced. The outer dedicated qBittorrent
  Python owner still constructs the sandbox, controls peer-port updates and
  owns lease recovery/teardown; this is not full qBittorrent migration.
- The native launch transaction accepts at most 64 UTF-8 operands of 8192
  bytes each, with a combined 65535-byte framing budget. It rejects malformed
  percent escapes, remote file URIs, controls, Qt's `|` parameter separator,
  option-like operands and invalid HTTP/HTTPS URIs. These stricter admission
  choices deliberately favor unambiguous bounded requests over legacy quirks.
  Same-UID host processes and underlying storage failure remain outside the
  isolation guarantee; the mount is checked while preparing the receipt, not
  pinned into the eventual Python-built sandbox.
- The existing `labwc-veth-acquire` owner adds the read-only `--codex-policy`
  request in the enforced `codex-wrapper` domain. It reads one trusted network
  policy snapshot and uses the existing native resolver projection. The
  wrapper validates the `codex-network-v1` data, uses the resulting resolver
  bytes for isolated-network launches, and leaves default host-network mode
  unchanged. The root broker independently authorizes the real lease. This
  reuses GLib's existing native IDNA support; the managed-lease build inventory
  and target source staging now include the resolver module and GLib ABI.
- Codex replaces periodic 250 ms process waits with a pidfd and live lease
  descriptor poll. Lease loss still fails closed rather than changing Codex's
  existing policy to automatic reconnect. Namespace retirement precedes lease
  release; failed lease cleanup retains control state. Its Python wrapper,
  nested sandbox probe, project and environment preparation remain installed.
- Podman API startup, OCI runtime and lease owners remain native from previous
  revisions. Root setup/preflight and boot validation are unchanged here.
- Source/data-only verification: the three `tools/check_*` migration checkers
  passed (including 14 torrent receipt and 13 Codex policy cases); changed
  Python and shell syntax passed. GCC 14.2 checked the managed-lease embedded
  C and the new lock/IPC/handoff C block against declaration-only storage
  signatures. The full GLib-dependent C translation units could not be
  checked because the environment lacks GLib development headers. Nim 2.4.2,
  GCC 16.2.0 and an approved isolated target image were unavailable. Both
  installer payloads were regenerated. Native executable/self-test,
  AppArmor enforcement, descriptor-transfer and concurrent-start tests,
  network recovery, full historical regression and actual installation/boot
  remain unverified. No host runtime or service test was performed.

## Revision 13: retire superseded Python application runtime

Production publication now contains exactly 10 Python modules, down from 23.
Twenty superseded source files (13 previously published, seven already excluded)
were removed from the target source tree. Historical parity inputs are frozen in
`d-i/debian/tests/fixtures/managed-app-reference`, excluded by the installer
builder; they are not a runtime fallback. Old launch entrypoint sources are
likewise isolated there. Actual retained modules are `__init__`, `bubblewrap`,
`diagnostics`, `events`, `gpu`, `integrity`, `network_client`,
`network_namespace`, `project_identity`, and `runtime`.

- Native payload gate derives the two fixed Qt appearance directory bindings
  for the dedicated torrent service. It admits the exact account, cgroup and
  confinement, rejects symlinks and unsafe directory modes, and revalidates the
  complete command before sealing it. Path-based Bubblewrap binds still have
  the existing same-UID mutation limitation; no claim of eliminating that race.
- Native session discovery emits `torrent-policy-v3`: mode, online status,
  native DNS/peer-port policy and bounded resolver projection. The residual
  controller validates the receipt without independently parsing host resolver
  or network configuration. Both build staging and cleanup include the shared
  resolver and descriptor modules.
- The Python network client has only native acquisition for the remaining
  torrent and Codex consumers. Its former direct broker connection, policy
  parsing, Podman mount adapter, and synchronous recovery code are removed.
  The remaining namespace controller is torrent-only; named, generic and
  compatibility branches and the named supervisor adapter are removed.
- Bitwarden servicing examines the actual root-owned native launcher and
  payload-gate ELF files, rather than obsolete Python policy modules. This is
  structural validation, not a proof of runtime behavior. Existing KWallet,
  D-Bus and AppArmor file checks remain.
- The installer/integrity manifests and explicit AppArmor Python module lists
  were reduced together; Codex has the exact runtime-module read needed by
  its native worker adapter. No new public launcher or resident process.

Remaining production Python: the qBittorrent outer controller (namespace,
peer-port coordination, instance teardown), its GPU/debug and process adapters,
the Codex CLI's project and execution orchestration, and admin/firewall/recovery
trust checks. The Podman privileged preflight is separate. This is not complete
Python retirement. No full native compile or live runtime validation was
possible; the environment provides GCC 14.2.0, not the target Nim 2.4.2/GCC
16.2.0 toolchain. Historical regression suites have not been executed; further
updates to historical assertions may be required. No host configuration or
installed services were used for validation.

Source-only verification: `tools/check_managed_runtime_retirement.py`,
`tools/check_remaining_runtime_migration.py`, `tools/check_named_supervisor_contract.py`,
`tools/check_managed_desktop_publication.py`, placeholder registry, changed
source syntax, and both generated installer payloads. Runtime performance and
security enforcement are not benchmarked or certified by these checks.
