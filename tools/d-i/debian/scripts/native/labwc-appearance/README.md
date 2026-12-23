# Labwc Appearance native development

> Source reference only. Follow root AGENTS.md; read only the affected section. Optional scoped non-executing syntax/lint/format checks are allowed. Operating procedures, tests, full validation, builds, generation and runtime acceptance are user/operator-only.

The native-only appearance implementation is selected for fresh-target installation. Its
seven build owners cover the CLI, GTK4 editor, editor worker, privileged
greeter, wallpaper bridge, isolated LuaJIT evaluator and private installer
capture. The former synthetic GTK4 feasibility prototype is superseded by
the actual editor and its protocol fixtures. It is not shipped or built.

The legacy appearance runtime package, launcher scripts, capture/export
implementation and interpreter-specific policy grants are retired from the
authored source. This development branch is not evidence that native
compilation, GUI, policy, transaction or complete installation checks have
passed. Do not integrate or deploy it before the required validation.

## Isolated build and acceptance (manual user only)

Use only the repository-approved disposable target fixture described in
AGENTS.md and docs/test-isolation.md. No host build, package installation,
desktop activation or runtime compilation. Use packaged Nim, GCC, pkg-config,
GTK4 >= 4.10 and LuaJIT >= 2.1 development ABIs. The automated test file
test_appearance_native_candidates_20261206.py compiles each exact declared
owner closure and checks native protocols, synthetic recovery and the sandbox.
The repository validation report requires successful non-skipped results for
the native source inventory. Complete installer, package, GUI and policy
acceptance on both suites and architectures remains a distinct gate.

For the additional manual pure fixtures below use the same isolated,
private guest workspace and the reviewed compiler recipe:

```bash
common=(c --cc:gcc --skipUserCfg:on --skipParentCfg:on --skipProjCfg:on
  --noNimblePath --mm:arc --threads:off -d:release --opt:speed --checks:on
  --overflowChecks:on --boundChecks:on --assertions:on --parallelBuild:1
  --passC:-D_GNU_SOURCE --passC:-fstack-protector-strong
  --passC:-D_FORTIFY_SOURCE=2 --passC:-fPIE --passL:-pie
  --passL:-Wl,-z,relro,-z,now,-z,noexecstack)
```

Record actual package/compiler versions, ELF architecture/linkage,
startup/error behavior, and GUI close/reopen and input responsiveness under
labwc. Do not deploy the native-only release until full acceptance below passes.

## Declarative catalog ownership

The authored catalog is the tracked schema-1
hooks/target/usr/local/share/desktop/labwc-appearance/catalog.json.
It preserves the ordered 42 profiles, 10 legacy CLI profile components,
20 families / 50 variants, 20 icon / 42 icon entries and 20 pointer /
48 pointer entries. The independent LABWC_MENU registry field component
does not silently become a legacy profile.

The JSON is the sole authored catalog. Native admission and isolated
installer-provider fixtures validate its roles, counts, identities and
provider pairing. Historical differential oracles remain available from the
immutable pre-retirement revision 0892e55f3302f9bc2bd5a827c6e7a8f4e4143091
for reviewed isolated parity testing; they are not shipped or imported.

## Headless native data admission

`bounded_json.nim` parses strict UTF-8 JSON with independent byte, depth,
node, member and decoded-string budgets, rejecting duplicate decoded keys,
invalid Unicode surrogates, malformed numbers, nonfinite floats, trailing
data and unknown schema members. `catalog_data.nim` materializes the
schema-1 catalog as typed Nim data with ordered collections, indexed profile
and variant identities, distinct color roles and Qt-provider validation.
Neither module imports GTK, Lua, filesystem or service APIs. These are
shared core modules linked only into the native owners that need them. The
shared JSON source retains its original source path and import leaf in each
owning compiler manifest. Appearance, Help and the independent Calendar
owners reuse the same implementation; no duplicate parser is needed.

## Field registry, mapping and draft model

`registry.nim` reads captured schema-3 data with independent field,
component and target indices; authoring fixtures require an explicit mode.
It accounts for exact duplicate descriptors without treating distinct token
positions as duplicate writes. Target ownership is explicit (including
Taskview's stylesheet and the separately privileged GtkGreet files).
`colors.nim` covers the fourteen native grammars at the lexical layer; it
does not replace consumer-parser acceptance or execute CSS expressions.

`mapping.nim` compiles each physical authored line once, bounds failed
search paths and cumulative scan cost, preserves non-owned token values and
CRLF/LF, and rejects ambiguity and changed expected line bytes. Document
adapters still must establish structural identity before requesting a unique
candidate; a coordinate or nearest-line match is not sufficient. The module
has no filesystem authority. `model.nim` represents each intended target's
observation, distinguishes divergence from missing or invalid values, and
implements the three-way draft rebase and explicit conflict resolution.

## Pure core regression fixture (manual user only)

Stage the current authored registry (without rendering or modifying it)
as `fields.json.tmpl` next to the authored `catalog.json` in the approved
private guest fixture. Compile `core_test.nim` with the same headless Nim
safety flags above, `--passC:"-I$PWD"`, a private nimcache and
explicit output name, then run that binary inside the guest. The fixture checks strict
JSON limits and duplicate keys, all fourteen lexical grammars, 580 fields,
689 authored mappings / 656 normalized mappings / 649 physical lines,
exact target ownership, captured vs authored admission, CRLF preservation,
ambiguity and expected-byte conflicts, draft reconciliation, and native capture
of every mapped target, immutable reset data, deterministic recapture, and
rejection of missing or inconsistent input. Its synthetic captured defaults
are not evidence of actual installer capture.

The isolated repository test test_native_appearance_migration_20261206.py
checks all authored catalog roles, provider pairs, collection counts,
recovery allowlist coverage and the exact 41 authored anchor inputs.
Neither fixture is executed during installer serialization. Native compile,
runtime and differential tests are still required before deployment.

## Sectioned and flat key-file adapters

`keyfile.nim` implements exact section/key anchors for all 163 registered
fields in the eight Fuzzel, Foot, Crystal-Dock, Kitty, Mako, Swaylock and
labwc menu key files. Anchors are compiled from the **authored** source
bytes, not inferred from a current user's line coordinates. Candidate
documents retain complete original bytes and indexed value spans. A
duplicate key, duplicate affected section, missing key or unknown grammar
cannot be resolved by selecting the closest line. Edits replace only the
owned value ranges and are structurally reread before return. No filesystem,
service or auth operations occur in this layer. Consumer-specific inline
comment and additional QSettings syntax must be proven in the native
consumer acceptance suite; unsupported ambiguous input is refused.

For the full key-file fixture, also stage these exact authored source
files in the private guest at the listed names under `fixture_sources/`
(remove only the physical `.tmpl` suffix from the source filenames):

- labwc/themerc-override
- crystal-dock/labwc/appearance.conf
- foot/foot.ini
- fuzzel/computer-management.ini
- fuzzel/base.ini
- kitty/kitty.conf
- mako/config
- swaylock/config

Use the repository's `hooks/target/etc/skel-desktop/.config/` source
directory. The fixture verifies every mapped key, synthetic default
readback, complete file comparison after changes, no-op bytes, shifted
coordinates, CRLF and duplicate/missing-key refusal. No installed files
are read. Publication of trusted anchor data and durable effects are still
subsequent migration increments; do not activate the native runtime yet.

## Complete mapped-format and snapshot fixtures

`spanedit.nim` provides checked non-overlapping byte-span replacement.
`cssfile.nim` binds authored markers to selector/keyframe path, property
and declaration occurrence, matches whole declaration values (including
multiline shadows and gradients), and preserves unowned bytes. The
restricted parser refuses unsupported at-rules and ambiguous structures;
native GTK parser acceptance remains mandatory. `structured.nim` binds
exact JSON object paths to the sole mapped Pango foreground attribute, or
an explicit SVG element/fill. Its JSONC admission is separate from strict
journal/IPC JSON. XML is scanned without entity expansion, DTD, external
resources or executable interpretation.

`snapshot.nim` combines all adapters into a pure operation-local planner:
119 physical slots (39 ordinary targets with three possible variants,
plus two privileged base files), 580 fields and 654 normalized mapping
positions. Captured variants remain required, unconfigured absent
variants are optional, and every selected field must have matching
expected observations from the fresh snapshot. Only changed user images
and admitted greeter field identities leave the planner.

Extend the staged fixture to **all 41** exact authored files listed in
`fields.json.tmpl`. Each mapping's `source` is relative to the repository
root. Copy those bytes into the private fixture directory as
`fixture_sources/<mapping path>`, without a .tmpl suffix. For the two
greeter templates, replace the installer ETC marker with the relative
directory `etc` (e.g. `fixture_sources/etc/greetd/gtkgreet.css`); never
copy into the host /etc. The eight paths listed above remain unchanged.

The new core fixture constructs independent synthetic before/after
images using authored coordinates, then exercises the structural
adapters and full planner across every target: no-op, exact byte
comparison, CRLF and shifted CSS, JSONC comments and Unicode escapes,
duplicate identities, rejected DTD, optional/captured variants,
mixed observations, stale expected values and unreadable targets.
These synthetic fixtures do not establish actual rendered installer
defaults, production parser parity, or target execution. Compile and run
the fixture only inside the reviewed guest boundary.


## Descriptor I/O, journal and worker lifecycle fixtures

`safe_fs.nim` owns move-only root and lock descriptors. The small Linux C
ABI shim implements descriptor-relative no-follow admission, bounded stable
file reads, mode/group retention, exclusive same-directory temporary files,
file/directory fsync and atomic replacement. Lock verification binds the
pinned lock inode to the correct account or greeter state root. These
operations serialize participating writers; an adversarial same-UID writer
is not an isolation boundary and pathname replacement cannot provide a
kernel-level byte compare-and-swap against that writer.

`journal.nim` retains schema-1 paths and recovery metadata, including the
complete managed native-file allowlist. `effects.nim` requires matching durable
journal bytes before starting or reversing effects and distinguishes
prepared work, writes started, durable commit and verified finalization.
`root_fields.nim` independently validates the caller's greeter field
identities and reconstructs its CSS plan from trusted authored templates.
No account-supplied path, raw CSS or serialized plan crosses that boundary.
Native dispatcher, theme/icon/wallpaper and GSettings source modules are
now present (see below). Entrypoint/Polkit/AppArmor integration is authored;
actual enforced-policy and target acceptance remain pending.

`bounded_transport.nim` is a headless worker primitive, not a GTK main-loop
API. It bounds authenticated input, combined stdout/stderr and the absolute
monotonic command lifetime. It uses explicit argv, a minimal fixed environment,
close-from descriptor actions, a private process group and a single
direct-child reaper. Its typed service actions select only the existing
appearance-related systemd units. The new session environment and glibc ABI
must be tested on both suites before releasing these actions in production.
A timeout or nonzero exit is not proof of no effects. Unconfirmed child
cleanup is explicitly unknown; reconcile pending journals and do not retry
blindly. Process groups are not a confinement boundary for untrusted Lua,
escaping descendants or a killed worker; cgroup/worker supervision remains
a separate acceptance gate.

Run `effects_test.nim` only in the same repository-approved disposable
guest, using the earlier headless build flags and a new private cache.
Create an empty, mode-0700, guest-account-owned `fixture_fs` directory in
the staged work directory. Do not copy real home or greeter configuration.

```bash
nim "${common[@]}" --passC:"-I$PWD" -d:appearanceTransportFixture \
  --nimcache:cache-effects --out:appearance-effects-test effects_test.nim
# Run with the approved guest harness's outer execution deadline.
./appearance-effects-test
```

The fixture refuses root, refuses a nonempty fixture root, and exercises
strict schema-1 journals, expected-image conflict, symlink/hardlink/FIFO
refusal, mode retention, missing-vs-empty images, lock contention and scope,
partial-write rollback, external conflict evidence retention, pre-write dock
save preservation, committed-journal recovery, and explicit completion.
The same binary's fixed child fixtures exercise binary stdin/stdout,
separate stderr, nonzero exit, bounded input/output and idle/descendant
timeouts. No real services or privileged helpers run. Discard the guest
fixture afterwards rather than rerunning against retained state. These
fixtures and the declarative allowlist checks are authored, not executed.


## Presets, installed providers, and privileged dispatcher

The native headless sources now include:

- `palette_math.nim` and `selection.nim`: typed catalog palette arithmetic,
  Qt5/Qt6 groups, schema-3 captured defaults and saved selection semantics.
- `prefs.nim`, `preset_render.nim`, `css_colors.nim` and `palette_css.nim`:
  broader preset and asset transformations; preserve unmanaged bytes, reject
  ambiguous preferences, and maintain explicit selector/property ownership.
- `theme_plan.nim`, `coordinator.nim`, `providers.nim` and `session_ops.nim`:
  expected-image inventories, shared recovery state machine, dock quiescence,
  metadata-only installed-provider preflight, typed GSettings and fixed
  systemd/Polkit operations. The GTK main loop must not execute these effects.
- `wallpaper_plan.nim`, `sha256_identity.nim`, `root_appearance.nim` and
  `root_dispatch.nim`: authenticated ABI dispatch, independently rendered
  greeter changes, immutable asset identity, bounded wallpaper publication
  and recovery. No privileged image decoder, user path, GTK, Lua or shell.
- `installed_data.nim` and `preview.nim`: verified root-owned input loader
  and in-memory field preset observations. Mixed mappings remain mixed and
  are not silently replaced by the first value.

The installer must publish the existing captured `fields.json` and
`defaults.json`, the authored `catalog.json`, and the 41 **exact authored**
anchor inputs, not rendered installed configurations, under the root-owned
appearance data directory. The base renderer captures only the 41 authenticated source members listed
in `anchor-sources.tsv`, before marker substitution, into its private input
tree. The late appearance owner publishes one bounded inert `anchors.tsv`
pack and the authored `catalog.json` directly. Native capture independently
validates captured mapping lines and defaults before runtime publication.
Both files are root:root, 0644 and the native loader admits only exact target
identities and canonical hex.
Greeter names omit the leading slash (for example `etc/greetd/gtkgreet.css`).
This avoids introducing a second path renderer or installing unrendered
configuration as a live asset. Prepared source is mandatory; unprepared
installs fail closed. Verify publication on both suites before release. The generated
runtime contract is provided by `runtime_contract.nim.tmpl`, rendered by the
existing path renderer in the private compiler workspace.

The user runs the new source fixture only in the same approved staged guest with the
previously documented flags and authored catalog. It imports the dispatcher,
session, coordinator and preview modules for compilation but does not call
privileged dispatch or live session effects:

```bash
nim "${common[@]}" --passC:"-I$PWD" --nimcache:cache-presets \
  --out:appearance-preset-test preset_test.nim
./appearance-preset-test
```

The fixture exercises every catalog profile/component selection, every
desktop theme variant, Qt role counts, schema-3 round trips and asset
selections, preference and stylesheet edits, no-op/recovery image planning,
SHA-256 known-answer vectors, wallpaper precedence, dispatcher grammar,
menu confirmation/cancellation and selected-provider plan validation.
It does not prove complete historical parity. In particular, verify real
consumer grammar/semantic CSS acceptance, palette role values, generated
hover rules, GTK/Qt provider installation, optional files and schema
compatibility against the pinned historical release on both suites.
The more conservative structural reset and mixed-preview behavior needs
explicit compatibility review. Live transaction failure injection, Waypaper
activation, LuaJIT sandbox execution acceptance, final packaging and
AppArmor/Polkit transition remain outstanding. These source fixtures are
authored, not executed.

## Native runtime and release acceptance gates

The native account CLI, greeter helper, editor worker, GTK4 editor and
wallpaper bridge form the only source-selected runtime for fresh targets.
No target installation has been verified. Use only a private staged compiler workspace in
a repository-approved disposable target guest. Render runtime_contract.nim
from its template with the existing installer path-rendering boundary, and
stage the shared desktop-picker-runtime.nim under its import name
desktop_picker_runtime.nim. Do not copy real account state into test fixtures.

| Source | Stable installed executable |
| --- | --- |
| cli_main.nim | labwc-desktop-appearance |
| root_main.nim | labwc-appearance-greeter |
| editor_worker.nim | labwc-appearance-editor-worker |
| gtk_editor.nim | labwc-appearance-native-editor |
| wallpaper_main.nim | labwc-appearance-wallpaper |
| extension_worker.nim | labwc-appearance-extension-worker |

The CLI --gtk path execs the fixed editor binary at the compiled libexec
location. The editor uses one lazy field editor with generation-matched
bounded responses from its fixed worker; the C GTask bridge owns the
blocking transport off the GTK main context. An unconfirmed mutation is
not retried; refresh and explicit journal recovery are required. The
wallpaper worker accepts only admitted canonical image sources and passes
immutable bytes to the existing authenticated helper. Waypaper remains the
installed image browser and retains its own Python environment. Swaybg and
Swaylock continue to use the existing wallpaper controller. GtkGreet uses
only the native wallpaper worker, after checking the exact root-owned
native release-mode readiness record. The adapter validates its response
and never falls back or repeats a mutation after failure.

Use the existing headless compiler flags and separate private nimcache for
each binary and fixture. Resolve GTK4 development and GIO flags through
the target suite's pkg-config, not a host library or vendored fallback.
The user compiles and runs the pure editor protocol, draft model, wallpaper account,
preset and bounded transport fixtures before any session smoke test.
The editor GTK4 candidate additionally requires compiling editor_async.c
and linking GTK4/GIO using the target development packages.

Do not integrate or deploy the native-only release until the following are
demonstrated in both target suites: source placeholder registry regeneration
and prepared-source capture parity; all native builds and fixture execution;
full field/preset/reset and public CLI parity; GTK lifecycle, responsiveness
and unsaved/conflicting draft behavior; user/root journal crash recovery;
Waypaper invocation and refusal/unknown outcome handling; a reviewed
AppArmor/Polkit transition and installation rollback. The optional LuaJIT
extension worker requires independent confinement and resource limits; no
embedded untrusted interpreter belongs in the editor or privileged helper.

No executable-existence probing or alternate runtime is permitted. Retain
the prior complete release through version control for reviewed rollback,
never mix old and new runtime owners or discard their recovery evidence.
No production speed or memory
improvement is claimed before measured cold/warm startup, preview, apply,
and RSS comparisons in the disposable guests.

## Optional LuaJIT extensions

An extension is never evaluated on login, installer startup, menu open,
snapshot, preset preview or Apply. The staged GTK candidate provides an
explicit **Stage Lua extension** operation. The ordinary editor worker
reads the fixed account-local file `.config/labwc-appearance/extension.lua`
under its descriptor-relative ownership, non-executable and byte checks.
There is no arbitrary script pathname, loader search path or extension
auto-discovery. The installer does not create that file. A reviewed
example is included under `resources/extension.example.lua`.

The input is one Lua text chunk returning a flat field-ID/string table.
Pure Lua arithmetic and local functions are possible, but no standard
libraries (including base, package, io, os, ffi, jit, debug and coroutine)
are opened. The worker runs in a separate process with JIT disabled,
text-only loading, no inherited descriptors beyond standard streams,
bounded input/output, an instruction hook, 128 MiB address space, a two
second CPU limit, an independent wall deadline and an architecture-
checked default-deny Linux seccomp filter installed before loading the
chunk. The filter admits only necessary private memory and process-exit
operations and writes to its output streams; it is not a general Lua
runtime. Any unavailable confinement primitive causes refusal.

The Nim caller independently validates field IDs, native grammars and
account-only mapping ownership. Extension previews do not write files,
hold transaction locks or perform any external effects. The editor admits
the entire result before modifying drafts, refuses to overwrite a
different dirty draft and never performs Apply implicitly. Manual greeter
fields continue through the existing authenticated owner. Apply still
requires fresh observation proofs under the existing transaction lock.

Build the separate extension worker using the target's packaged LuaJIT
development ABI (pkg-config module luajit). Do not link LuaJIT into the
GTK, account CLI, field editor worker or root helper. The staged evaluator
is not approved for hostile input until isolated sandbox acceptance,
including seccomp denial, bytecode, attempted imports, infinite loops,
memory pressure, descriptor inheritance and output bounds, has succeeded
on amd64 for both suites. No production transition or package
change is made solely by adding these sources.


## Candidate compiler acceptance and activation

The existing target compiler recognizes seven appearance build owners, and
the dependency inventory in build-inputs.tsv binds each owner's rendered
Nim, C and header inputs. Its cache key includes those inputs, the existing
recipe, target ABI and the applicable pkg-config versions and flags.
desktop_build_appearance_candidates() is an explicit verification helper.
Normal installation performs native capture, compiles all six runtime owners,
and admits their inventory before publication. Compiler products are root-owned
0644 ELF candidates under the existing libexec directory's
labwc-appearance-candidates/ subdirectory; their presence is not an
activation signal. They must never be directly dispatched by production
entrypoints.

The separate installation-only capture binary reconstructs the registry
and reset images from the private rendered defaults tree and captured
anchors, reads compiled GSettings defaults with the memory backend,
and verifies both schemas with the native readers. It never writes an
account file and never replaces an existing differing reset image. The
explicit verification helper invokes --verify against an existing native
capture; --capture is the fresh offline installation path. It is not a runtime helper and
must not be installed as one. Registry readiness is published last.

The authored desktop roles now select the development packages on both
suites. Validate the package closure with the existing APT solver on all
desktop tiers before accepting these changes for production. The CLI uses the existing gio-unix-2.0 development dependency;
the GTK editor additionally requires libgtk-4-dev (GTK >= 4.10); the
optional extension evaluator requires libluajit-5.1-dev (LuaJIT >= 2.1).
Headless helpers must not acquire GTK4 or LuaJIT linkage. Do not fetch
headers, compilers or libraries outside the authenticated package owner.
Actual APT closure and installation acceptance remain pending.

tests/test_appearance_native_candidates_20261206.py covers inventory
admission, all seven compiler closures and invalid invocations, the seven
native core/protocol/recovery fixtures, and the extension evaluator with
disposable, synthetic data. First boot checks the published release identity,
all six native ELF entrypoints and root-owned data. It requires the native
readiness record and refuses the retired package if present.
It compiles only inside the existing require_test_isolation boundary,
runs as an ordinary account (dropping privilege inside a root guest),
and tests valid results, unavailable libraries, invalid result shapes,
oversized and binary inputs, resource exhaustion, and direct default-deny
seccomp probes compiled as separate fixture executables. Missing packaged
development prerequisites cause a skip; acceptance requires a non-skipped
pass, not merely a successful test discovery.

The release transition has one ownership boundary. In a disposable
target guest, first establish matching runtime and recovery semantics,
including persisted old journals and interrupted writes. Drain/recover
old operations before switching any caller or helper. The old and new
privileged implementations must not concurrently interpret the same
state or journal paths. Retain the old complete release for rollback
until the new complete release passes enforced-policy and recovery tests.

The policy owner remains hooks/target/etc/apparmor.d/desktop/labwc-appearance
and the existing executable-bound desktop appearance Polkit action.
The native transitions are authored in the existing policy files. Validate their exact access under enforcement as part of the
production transition:

- Ordinary CLI and native editor: fixed execution transitions for the
  editor and field worker, existing user session operations only, and
  read-only access to the installed catalog and anchor pack.
- Editor worker: shares the existing account transaction profile (including
  direct attachment), existing account transaction paths and authenticated
  greeter dispatch, with a separate extension execution transition and
  read-only access to the single account-local extension file.
- Extension evaluator: no home or configuration access, no privileged
  execution, no services, no network and no child-process execution;
  only packaged ELF/library loading, inherited protocol streams and
  minimum runtime/signal operations. Its seccomp filter remains an
  independent irreversible barrier.
- Wallpaper worker: the gallery, admitted Pictures files and managed
  greeter images read-only; only the existing authenticated helper
  receives image bytes and owns root writes.
- Greeter helper: preserve the existing Polkit action/executable identity,
  exact root state/assets, image and icon-cache ownership. No Lua or
  GTK editor access. Verify descriptor-relative traversal, transaction
  temporary-file names, locks, renames, and signal peers under enforcement.

The fresh-target installer uses native capture, admits all six runtime
ELFs, publishes the stable entrypoints through the offline installer
journal, then records release-mode as native. The retired package and
obsolete wrappers are no longer available as a fallback. Existing runtime
files and journals are deliberately rejected by the fresh-target guard;
the old package identity remains only in absence checks. Only complete current
schema-1 journals and schema-3 selections/defaults are admitted. Missing effect
metadata or profile components are errors, not migration inputs. Current native
transaction recovery remains supported. No live upgrade or deployment is attempted.

Waypaper, shared Python utilities, and private vendor-theme archive
extraction/publication are outside the retired appearance runtime; they
remain supported. The native release is source-complete at this boundary,
but not merge-ready. Regenerate the tracked placeholder registry and
Forky/Trixie payloads with the repository's trusted generators, then run
the non-skipped isolated native build and regression matrix, APT closure,
Waypaper/GTK4 lifecycle, LuaJIT confinement, AppArmor/Polkit and complete
installation acceptance on both suites. These builds and fixtures have
not been executed as part of this source-only retirement.

## Native category navigation

The GTK editor selects authored registry categories in their existing order.
Component-local category and field choices survive refresh and searching;
changing filters never replaces or discards drafts outside the visible set.
The pure view-model fixture verifies filtering and preservation of hidden
changes. Component and preset identities survive reordered snapshot lists;
preset choices are remembered independently for each component, not shared by
row position. An uncertain recovery requires a fresh verified snapshot before
another recovery action. GUI acceptance remains pending.
