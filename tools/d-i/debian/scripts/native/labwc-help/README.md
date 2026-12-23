# Native Help candidate

> Source reference only. Follow root AGENTS.md; read only the affected section. Optional scoped non-executing syntax/lint/format checks are allowed. Operating procedures, tests, full validation, builds, generation and runtime acceptance are user/operator-only.

Development baseline: 1fea66b0c4f48d958f63b9e045680c02eb2ae430.
Specification: labwc-help-native-audit-v3, 2026-12-06 (W01-W31).

This directory owns the **native Help release source on the development branch**.
The public launcher, application identity, managed session admission and stable
GUI path remain unchanged. The authored installer route selects the native ELF
and verified manifest, never the interpreted reader. Merge and target activation
remain blocked on the isolated acceptance gates below; no deployment has run.
No runtime fallback or alternate GUI selector is introduced.

Decisions for the initial native release:
- one Nim AOT GTK4/libadwaita process; existing LuaJIT wrapper only;
- existing app ID/version, exact topic grammar, detached managed launch,
  authored catalog/article/theme and an exclusive native preference schema;
  no extra runtime interpreter;
- retain system/light/dark and use the fixed private state root
  `~/.local/state/labwc-help`; only the native preference schema is accepted;
- reject images initially (none in the shipped 47 guides); no browser, command,
  network, diagnostics, privileged action or new daemon;
- reject temporary and pure-privacy Help at both common admission before
  transient service creation and native dispatch/reentry;
- retain managed graphics policy until an isolated renderer comparison;
- keep state conflicts and unknown durability distinct from safe retry.
- keep typed navigation including special pages in session only; persist
  only the complete native preference schema and prevent clear-history from
  recreating a visit.

Core modules are independent of GTK and filesystem authority. The strict
bounded JSON parser has one shared source at `../labwc-appearance/bounded_json.nim`.
Help and all six JSON-consuming Appearance compiler owners stage it under
the unchanged import leaf, while the independent Calendar owners retain
the original hierarchy. No duplicate parser is introduced. The existing descriptor and SHA-256 capabilities remain reused
from Appearance. Help and Appearance now share the checked atomic replacement
primitive in safe_fs.c, including exact observed-inode admission, staged
file fsync, no-replace creation, identity-bound cleanup and directory fsync.
Help supplies its scoped lease guard, fixed private mode and .state- namespace;
Appearance retains its existing mode/group policy and .managed- namespace. The private compiler
owner stages the exact shared sources listed in build-inputs.tsv; standalone
fixtures use that same source closure.

## Implementation and acceptance ledger

Source work now includes strict catalog, article, markup and link admission,
manifest identity, secure descriptor-based reads, Unicode search and matching,
compact 32-bit search postings carrying verified body offsets (snippet slicing
does not renormalize articles at query time), consumed flattened text
ownership (the search index retains the only full flattened projection;
the reader cache retains typed blocks), compact retained search metadata
and moved posting buffers rather than a second posting copy,
history and native-only preferences, latest-generation persistence, atomic private state
updates, bounded independent content and state lanes with persistent per-class generation
watermarks, cancellation on query clear/navigation, and cooperative checks
between bounded search batches and find lines (state outcomes are never
superseded), adaptive GTK4/libadwaita
presentation, a single-instance main-context controller and a fixed native
entry point. Actual kernel cgroup membership, NSS identity and owned Wayland
and session bus sockets are checked independently at the final exec boundary.
The native Help submitter, managed reentry and GUI now independently read the
kernel's AppArmor-specific current label and require their exact enforcing
domains before proceeding. Missing, complain, unconfined, unexpected and
ambiguous labels fail closed; local usage/version and the separate root-only
installed-library verification retain their non-interactive contracts.
The closed payload environment does not carry the session-owner marker; it
is not an extra admission requirement. The process sets no-new-privileges
and disables dumpability only after the managed AppArmor transition.
One ten-second hard startup deadline spans application construction,
registration and primary presentation, or secondary command-line handoff.
Only the registered primary retires it after the shutdown sources are
installed and its window is presented; a secondary cannot create a shell
or workers. The primary has no interactive-lifetime alarm. The GTK bridge contains
presentation and ABI adaptation only. Cards and navigation use the admitted
catalog icon names, with theme-change refresh and text-only fallback. The
current category stays expanded while reading a guide, with unchanged sidebar
widgets retained across same-category navigation. Compact layouts keep actions
accessible through the menu. Leaving loading stops its spinner; worker/index
failure explicitly settles query/find presentation instead of leaving a stale
busy state.
The delayed state-load merge preserves the current session's forward history
and remaps pending navigation cursors, without reintroducing a cleared visit.
Lane shutdown waits for terminal results to drain; safe pre-publication
failures reconcile already committed state before consuming a retry. Find uses
one bounded worker-local guide cache and reports truncation only on an extra
match. The installer strictly admits the rendered theme, while the reader
retains a safe decorative fallback. Escape cancels global search; closing find
restores prior keyboard focus when that widget still exists. The startup
controller bounds content metadata admission to ten seconds and private state
admission to five seconds, consumes any already queued admission result before
timing out, and retires a timed-out generation without reopening it. These
are interactive recovery deadlines, not performance measurements. Corpus
index construction, article reads, global queries and in-guide find have
separate one-shot response deadlines (20, 10, 25 and 10 seconds respectively).
The longer global-query budget covers initial indexing. A deadline first
consumes available replies, then retires a stalled content owner without
affecting the independent state writer. Repeated Enter does not restart a
pending query or extend its deadline. Navigation, query changes, failure
and close cancel the corresponding sources. There is no steady-state
polling. Each submitted state transaction also has a five-second acknowledgement deadline
during ordinary use. An observer must attach before submitting; expiry first
consumes any published outcome, otherwise retires the transport, marks
durability uncertain and disables automatic replay. Late outcomes cannot
re-enable the writer. Closing retains its shorter two-second final-state
barrier. If shutdown
signal sources cannot be attached, no worker ownership begins. A fatal
projection error stops the corresponding lane, and an unobserved write
acknowledgement never authorizes replay.
Application decisions and data ownership remain in Nim. LuaJIT remains the
public launcher; it now enters the shared native session dispatcher directly.
The dispatcher allocates the same detached service recipe and uses a closed
Help reentry, the existing native mode/default and GPU selection, and the
fixed payload gate. The public submitter and final native reentry both bind
the requested display to the active Labwc manager/compositor, not merely an
account-owned Wayland socket. An absent public display is recovered through
the existing read-only discovery contract; explicit stale/foreign/nested
display identities are rejected. Reentry has only the same GetUnit and
Properties.Get manager read permissions, with submission still denied. The Help GUI, dispatcher and final payload gate use the
same pure Nim request contract; the gate rejects temporary/named scopes,
private verification switches and generic GPU argument pairs for Help.
The Help service clears inherited diagnostic fields and known loader/module
injection fields before the capture executable starts. Native capture also
excludes Help from the optional interpreter-based diagnostic fallback.
Its Help-only control path maps HUP to graceful TERM, ignores unsupported
USR signals, and allows five seconds for unexpected capture-error cleanup:
the two-second final-state barrier plus one-second worker drain and scheduling
margin. Normal manager shutdown retains the existing bounded stop contract;
other capture identifiers retain their original signal and error-cleanup
semantics. The isolated native capture regression uses a private C child
and link-time poll fault injection, without executing an installed helper.
The standalone dispatcher attachment denies service submission and permits
only the Help payload transition. The fixed public wrapper is the exclusive
Help submitter; generic application dispatch rejects Help. The declarative
Lua capability record is independently admitted as a native-only owner.
There is no interpreted Help profile or generated family argument template;
the payload gate uses the fixed ELF and native topic contract directly.
No scripting runtime is linked into the GUI.

The `help-gtk` compiler owner is available through the existing authenticated
`installer_compile_native_helper` transaction after the rendered Help assets
have been flushed to the isolated installer target. The pure class compiler
now derives `catalog/compiled/help-articles.tsv` from the exact authored
catalog and article source tree. The desktop staging loop consumes only this
authenticated, bounded inventory; no duplicate article list is maintained.
The native compiler builds with ARC and threads, verifies the exact required
GTK4/libadwaita/GIO/GLib/Pango direct ABI, uses as-needed linkage, rejects
unexpected direct libraries and dynamic loader overrides before execution,
and exercises exact CLI output and
root/headless rejection with eager symbol binding. Cache hits receive the
same dependency and CLI admission; an optional cache failing admission is
discarded from the private staging copy and rebuilt from authenticated inputs.
The separate private corpus auditor is built without thread support and must
link only C/compiler runtime libraries. The desktop base, medium and full
package selections of both suites explicitly own the Pango development ABI
alongside GTK4, libadwaita and GLib; shared APT inputs own the compiler, linker,
C runtime headers and pkg-config. These are authored package requirements,
not proof of a successful APT solve.
The compiler queues the nonempty rendered SHA-256 manifest
and native ELF at the stable libexec Help path in the existing publication
journal. Until all checks succeed, the ELF remains private compiler output;
the standalone auditor is never installed. The same read-only verification
is linked into the stable ELF for the exact root-only firstboot invocation
`--verify-installed-library`, which exits before GTK/session admission and
accepts no path arguments. Firstboot verifies only the authored native release.
Compilation and runtime have no conversion, import, deletion or cleanup
step for any earlier Help implementation. The native preferences start
from defaults when absent; invalid or unrecognized bytes at the fixed
state path are preserved in read-only mode without conversion.
Do not execute this transaction on the real host. This is development source
for a fresh installation, not a validated or deployed release.

### Roadmap status (W01-W31)

The following is a source-delivery ledger, not an acceptance receipt. Every
runtime/build gate is still open until independently executed in the approved
isolated environment; no entry in this table denotes a passed runtime test.

| Work packages | Source delivery | Outstanding acceptance / scope |
| --- | --- | --- |
| W01 | Native public contract and explicit initial-release policy | Exercise the actual launcher, menu routes and installed data |
| W02 | Native golden behavior and full-corpus fixtures; no reference implementation | Capture GTK visuals, keyboard flow, state and guest receipt |
| W03-W06 | Shared strict JSON source with its original path retained for Appearance, Help and Calendar, trusted I/O reuse, Unicode and checked private atomic writes | Run parser/Unicode/fault/Appearance regressions against the shared observed-image replacement and descriptor interfaces |
| W07-W09 | Typed schema, exact source inventory, rendered manifest verification and restricted inline spans | Render all target assets; execute corpus/rejection and trust tests |
| W10-W11 | Compact postings, verified offsets, bounded lanes and superseded-content cancellation | Run native golden and max-corpus, race and shutdown fixtures |
| W12-W14 | Exclusive native preference codec, private state identity/conflict checks, independent monotonic writer and close barrier | Run ordinary-account durability/fault/crash/restore tests |
| W15-W16 | Header-backed GTK bridge, resources, typed primary and remote lifecycle | Compile/link both suite floors and exercise primary/secondary registration |
| W17-W20 | Adaptive window, reusable sidebar, selectable reader, search/find and preference actions | Visual/keyboard/AT-SPI, layout/scroll/zoom and persistence acceptance |
| W21-W24 | Fixed LuaJIT wrapper, native submission and reentry, common CLI vectors, exact user-manager cgroup admission and separate submit/reentry/GTK AppArmor domains | Exercise real session cgroup, activation, shutdown, denied/allowed accesses and enforcing profiles |
| W25-W27 | Native compiler closure, dependencies, journaled publication, catalog-derived staging and firstboot verification | Toolchain/cache tests, APT closure on both suites and all desktop tiers, failure rollback and fresh install |
| W28 | Regression and fault fixtures supplied | Full isolated, non-skipped regression matrix remains unexecuted |
| W29 | Native headless timing fixture, source review of all 47 guide texts, and lifecycle corrections | Run and retain raw results; benchmark GUI cold/warm startup, search, PSS and idle; verify version-sensitive component instructions in the selected installed guest |
| W30 | Fresh native implementation only; no previous reader, state importer, reference engine or conversion step | Complete W28-W29, fresh installation and installed ELF/manifest checks |
| W31 | This ledger and explicit handoff gates | Regenerate products, rerun full acceptance, record actual release evidence; user controls merge |

The checked-in prepared suite payloads are not regenerated by source-only
GitLab commits. Before release, the user runs the authorized build in the approved
environment to refresh both suites' payload.tar.gz, payload.manifest,
source.sh, receipt.json, support-matrix.json and frontend preseed.cfg, plus
canonical placeholder metadata as required. The compiled help-articles.tsv
must be present in the rebuilt payloads. The user runs the repository post-change
check, diff whitespace check and approved isolated acceptance workflow
against that exact generated revision. Do not repair generated manifests by
hand, mix old and new artifacts, or present the development ledger as proof
of a successful installation.

### Nim 2.4.2 threaded GNU feature-macro diagnostics

The retained manual run `run-o6h5x90f` (Nim 2.4.2, Debian GCC
16.2.0-5) reports two `_GNU_SOURCE` redefinitions in the Help release
translation units `@pstd@stypedthreads.nim.c` (line 168) and
`@mapplication.nim.c` (line 170). The adjacent GCC notes identify
`/usr/lib/nim/lib/nimbase.h:80`, which defines the macro as 1, while the
thread header emits an empty definition before including pthread.h.
The nonthreaded library auditor does not report this pair. No authored
Help C bridge supplies the conflicting definition.

The upstream correction is to guard the GNU feature definition in
Nim's thread header declarations (including the corresponding sched.h
declaration where applicable) and retain feature availability before
system headers. Do not change the installed compiler's files, disable
threads, rewrite generated C, or suppress the warning to make a local
diagnostic gate pass. The manual reporter recognizes the specific
same-invocation evidence as an advisory signature; severity and strict
diagnostic acceptance remain unchanged. A repaired packaged toolchain
must be independently validated with the original threaded owner recipe.

### Required isolated acceptance (not executed yet)

The dedicated `test-init.py help-native --help-role root|ordinary` stage
collects the two mutually exclusive account roles without acquiring a
capability or changing identity. See `docs/test-isolation.md` for the
prepared guest boundary and exact entrypoints. Both role receipts must
match the same source/product digest, suite, architecture and toolchain
and must contain non-skipped, unambiguous passing case outcomes. The
ordinary role covers final GUI admission rejection, private state and
capture fault cleanup; the root role covers the shared source/CLI, corpus,
release verifier and native dispatch/payload contracts. These are
synthetic evidence only; the general repository gate and live target
acceptance remain separate.

User acceptance only:

1. Run the exact Help owner closure and fixture mappings in
   `tools/validate.py`, including `test_help_native_candidates_20261206`.
   Confirm the core, search, mailbox, and full-corpus fixtures and the complete
   native GUI and auditor compile on each supported Debian architecture/suite.
   Run the shared dependency-table admission vectors against the actual
   compiled GUI and headless auditor; exercise incompatible optional cache
   rejection and authenticated-source rebuild.
   Run the shared Help CLI vector cases against the LuaJIT launcher, native GUI
   and native payload gate, including the independent capability record
   and the native dispatch self-test. The shared interpreted entrypoint must
   reject Help.
2. Resolve desktop package dependencies for both suites and all tiers.
   Exercise authenticated staged publication, rendered inventory/digest
   rejection, failure rollback, firstboot checks and cache reuse. Firstboot
   verifies the stable native ELF, exact descriptor-admitted inventory,
   schema/reader round trips and SHA-256
   identities through native code without launching GTK or Python.
   The fixture suite includes corruption, symlink and metadata rejection.
3. Exercise the primary and secondary GTK application inside a private user
   manager/Wayland/D-Bus environment, including external link copy-only
   behavior, all shortcuts, narrow and wide layouts, accessibility, theme
   changes, closing, session shutdown, malformed deep links, rapid search,
   explicit stale/nested Wayland sockets and a compositor-generation change
   between submission and reentry,
   render cancellation and concurrent state writers. Inject slow metadata
   and state reads, failed signal/watch/source attachment, projection failure
   and a lost durable acknowledgement; verify no stale activation, indefinite
   loading, write replay, or abandoned managed unit. Run the ordinary-account
   native capture signal and injected poll-failure fixture; require Help to
   complete the simulated state drain while preserving the unrelated capture
   cleanup deadline.
4. Run the linked private-state fixture under an unprivileged isolated account:
   busy lock, stale writer, pre-rename file fsync failure, post-rename directory
   fsync uncertainty, mode and symlink rejection, and temporary-file cleanup.
   The full-corpus fixture checks every guide's markup/wire round trip, match
   bounds and search discoverability, recording preparation and median/p95
   search timings without environment-dependent pass thresholds. It also
   verifies native golden scores, deterministic ranking for 11 queries,
   and collects 30 per-query repetitions and native index-only timing.
   This is headless compute evidence only. Still measure GUI startup,
   first-result latency, RSS, idle wakeups and repeated activation,
   and verify native state durability and scroll restoration.
   Run the root-owned publication verifier in the fixture's uid-0 context
   and the private-state fault fixture in its separately admitted ordinary
   account context. A capability-dropped runner must never attempt setuid,
   setgid or chown to manufacture that context; skipped tests are not
   acceptance evidence.
5. Confirm the exact native AppArmor transition and least-privilege reads
   and writes through isolated policy compilation and denial traces.
   Exercise missing, complain and wrong-profile rejection at each interactive
   admission boundary, including the final GUI after the payload transition.
   Verify transactional publication and the final ELF and manifest before
   any manual integration. The fresh-target source no longer stages the
   Help-specific Python runtime, and its confinement no longer grants that
   interpreter. All fixed Help entry points, including the compositor menu,
   now select the LuaJIT wrapper and native session submission/reentry.
   The repository-wide build tooling and other application owners remain
   separate. Help has no interpreted application member, and the generic
   managed dispatcher cannot submit Help. All Help regressions exercise the
   native implementation or its authored assets directly.
6. Regenerate canonical placeholder metadata and prepared payload products
   with the repository's authorized generator; check the resulting changes.

Unverified implementation areas include GTK API/compiler compatibility,
layout-aware scroll restoration, real assistive technology behavior,
filesystem fault injection and launcher lifecycle in a private session.
The current phase is a substantial *candidate implementation*, not a tested
production release. No compiler, APT solver, GUI, or full regression test was
executed through the GitLab connector.
