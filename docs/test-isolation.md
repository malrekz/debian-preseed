# Validation boundary

**Manual user acceptance only.** Agents must never execute or delegate these full procedures, tests, builds, semantic compiler checks, generation, existing tools/ scripts or runtime commands, even inside an approved isolated guest. Root AGENTS.md permits optional scoped data-only syntax/lint/format checks separately; GitLab source-syntax is user-operated broad coverage, not native acceptance. Do not load these procedures as startup instructions or make them a publication gate.

User-run static checks and deterministic generation run in the checkout with
`TMPDIR`, `TMP`, and `TEMP` set to a private directory under
`.build/validation/`. Use the [source-only session setup](agent-development.md) for development tooling; native acceptance uses its own qualified private directories. User-run static checks may parse source and data, render placeholders,
inspect generated archives, and run `make build`. They do not execute installer
hooks, target services, package scripts, D-Bus calls, network clients, or host
management helpers.

Native tests run only after `tools/isolation.py` accepts a disposable fixture.
The fixture must provide a rootless user namespace, private PID, mount, IPC,
UTS, cgroup, and network namespaces, a read-only image root, private writable
workspace and runtime trees, loopback-only networking, dropped capabilities,
and `NoNewPrivs`. It must not expose host paths, sockets, devices,
credentials, package state, system services, or user data.

Every native run records the fixture identity, tool versions, command, hard
timeout, output, cleanup result, and deferred checks. A failed cleanup leaves
the fixture for inspection and is reported as outcome-unknown. No fallback to
the development host is permitted.

## Complete native compilation matrix (user only)

Before merging changed production inputs or attempting another unattended installation,
refresh and validate the placeholder registry as required, then rebuild the
generated payloads with the repository's normal pure `make build` gate; see the
[operator workflow](reference/operator-workflow.md). In
each matching Debian suite's prepared amd64 disposable image, run the packaged
test init as guest PID 1 with fixture uid/gid 0 (not host root):

```text
/usr/bin/python3 -I -B /opt/preseed-test-source/tools/test-init.py native-compile --native-suite forky
/usr/bin/python3 -I -B /opt/preseed-test-source/tools/test-init.py native-compile --native-suite trixie
```

The two commands require separate suite-matched images with the complete
native compiler and development dependency set preinstalled. The matrix
derives its closed owner inventory and staging requests from the actual
installer publisher, consumes the production-rendered payload, rejects
stale native input members, and forces a fresh release build and ELF check
for every declared owner (including the separate Help corpus auditor).
ZRAM also receives the existing synthetic executable acceptance checks.
No cached artifact is accepted instead of compiling. Ordinary owner failures
are collected rather than stopping the remaining independent builds; a
cancelled or unowned child stops validation. Missing tools are failures.

The outer 7200-second validation deadline and per-owner deadlines are maximum
budgets, not sleeps. Diagnostics and the final JSON report remain in the
guest's private matrix evidence directory. Require a complete report with
every owner passed for both suites, no unknown cleanup, and matching rebuilt
payload identities. This amd64 desktop-profile compilation gate does not
replace the general validation gate, per-profile and other-architecture
tests, package selection/dependency verification, complete isolated
installation or installed-runtime acceptance. No host fallback is allowed.

## Explicit manual host compilation (human developer only)

For earlier compiler-error feedback, a developer may explicitly invoke the
host-only tool from a trusted checkout on matching Debian Forky or Trixie,
amd64 only, as their normal (non-root) user:

```sh
python3 -B tools/nim_compile_test.py --refresh-apt
python3 -B tools/nim_compile_test.py --no-install-deps
python3 -B tools/nim_compile_test.py --list
python3 -B tools/nim_compile_test.py --no-install-deps --owner zram-controller
python3 -B tools/nim_compile_test.py --no-install-deps --lua --contract-variants
```

By default the tool simulates and then requests an interactive sudo/APT
installation of the compiler and library prerequisites. APT may install or
upgrade required host packages and run their maintainer scripts. It does not
request package removals, a full upgrade, repository changes or pin changes.
Trixie uses the configured signed trixie-backports archive for Nim; the tool
will not enable that archive automatically. Use `--refresh-apt` to refresh
existing indexes, or `--no-install-deps` to compile with the existing packages.
The compiler identifies the Debian development package for missing or
incompatible pkg-config ABIs. In particular, Calix requires `libsqlite3-dev`
(the `sqlite3` command-line package is not sufficient).
The compiler itself always runs unprivileged. Never run this script with sudo.

The owner list and source closures come from the installer publisher. The
tool captures the current authored sources, compiles the chosen desktop
rendering profile (default `btrfs-de-p15s`, not a detection of the physical
host's profile) and reuses the production renderer, native
compiler flags, generated input contracts and static ELF admission. It does
not require a previously regenerated payload. Use `--profile` to choose
another registered desktop profile and repeat `--owner` for focused builds.
`--timeout` sets the outer per-owner compile deadline (default 600 seconds).
Each invocation verifies the checkout's disk-backed filesystem using the
opened directory's kernel mount ID, not a Btrfs subvolume's synthetic
device number. Scratch directories must remain on the verified checkout
mount and device, with no symlink or temporary-filesystem fallback.
It creates a distinct mode-0700 directory under
`.build/validation/nim-run/run-*/` with `owners/<owner>/release`, per-owner
`logs/<owner>/compile.log`, staging plans, per-owner `result.json` files and a
cumulative `report.json`. On completion or handled failure, `report.txt`
contains the readable diagnostic report. Both reports include actual diagnostic
messages, counts, source locations (relative to `d-i/debian/` when mapped),
failed stage, exit status, timing, and retained log references. All compiler
output is preserved in complete logs, including warnings from successful
builds. The main compile.log retains Nim and build-tool output; each
gcc-invocations/invocation.* directory retains exact post-filter NUL-delimited
GCC argv and uncapped stderr independently. The report links each parsed GCC
diagnostic to its invocation and physical translation unit when identifiable,
without treating a logical Nim line map as handwritten C. Compiler versions,
actual Nim commands, rendered input fingerprint and required pkg-config
versions are recorded. The verbose follower displays both log streams;
their ordering is not a global chronological compiler trace. An explicitly zero-change APT simulation skips the redundant installation transaction;
nonzero or ambiguous plans keep the normal prerequisite installation path. Individual
packaged-tool probes retain separate logs and setup failures identify their stage. The shared
compiler recipe is rendered during setup, before attempting any owner. A
failure of that common input is reported once, with the original renderer
log and unattempted owner count; independent per-owner compilation failures
still retain complete diagnostics and do not stop the remaining owners.
By default the terminal shows each owner's status, all recognized
errors and source/unknown warnings or actionable hints, and counts for
generated C and packaged Nim library diagnostics. Use `--verbose` to stream
the complete compiler transcript. Both reports retain every diagnostic with
its original severity, origin and log location. The JSON report also includes
compiler invocation records and raw warning category spelling. Nim's manual `--lineDir:on`
adds source mappings to generated C where the compiler supports them; if no
authored location can be established, the generated C location is retained.
A backend warning is not automatically harmless; strict mode still counts
all warnings and errors, and the full reports remain available for review.
The separate compilation and diagnostic statuses show whether all requested
artifacts passed ELF admission even when strict diagnostics reject the run.
For focused investigation of generated C, repeat the affected owner with
`--keep-cache --verbose`; normal successful builds still remove C/object
caches to limit scratch-space consumption. Routine Nim configuration, C command,
link and build-summary messages remain in raw logs but are not diagnostics
and cannot cause a strict-mode failure. Nim uses `--errorMax:0` (unlimited); the
manual-only private GCC driver removes inherited `-w`, positive error caps
and `-Wfatal-errors` from the actual argv before executing `/usr/bin/gcc`.
It preserves all other compiler/linker arguments and adds `-Wall`,
`-fmax-errors=0` and non-colored diagnostics. Nim's raw command trace may
still show its original options, before the driver filters them. The
production compilation path and installed programs are unchanged. Fatal
compiler errors and the outer time budget still apply. Use `--strict-diagnostics` to return a failure for any
reported error, warning or actionable hint even if all binaries compile.
If cleanup cannot be proved, diagnostics are marked provisional and read only
from the finite observed log extent; no subsequent owners are started. Every installer owner is selected by default. `--contract-variants`
also compiles the supported test variants, and `--lua` syntax-compiles native
and managed-app and managed-Tomat LuaJIT sources to bytecode without executing them. Neither
option executes target code. Independent failures are collected; a successful complete selection returns
0, ordinary failures return 1, uncertain cleanup returns 75, and a directly
interrupted invocation returns 130. Successful compiler caches are removed
unless `--keep-cache` is requested; failed workspaces remain for diagnosis.
Built artifacts are retained as nonexecutable files, never deployed or run.

This manually initiated compilation-only convenience tool is the explicit
exception for user-requested host package prerequisites. Scratch remains
under the verified private disk-backed checkout validation directory, with
no temporary-filesystem or host /tmp fallback.
It is not a test runner or an isolation fallback and must never be invoked
from automated validation, installer phases or CI. It neither runs generated
programs nor invokes installer publication, storage or service operations.
The disposable native compilation matrix and all installed-runtime,
integration, package-selection and isolation gates above remain mandatory.
Passing a host sweep does not certify the other Debian suite, installer
completion, runtime ABI compatibility or system behavior.

## Help native role fixtures

The Help release verifier needs uid 0, while private-state and native
capture fault tests need an ordinary uid. No capability is reacquired and
no test attempts to change accounts. In two separately prepared, otherwise
matching disposable images, the fixture owner starts the packaged test init
as PID 1 with the selected identity:

```text
/usr/bin/python3 -I -B /opt/preseed-test-source/tools/test-init.py help-native --help-role root
/usr/bin/python3 -I -B /opt/preseed-test-source/tools/test-init.py help-native --help-role ordinary
```

For the ordinary image the owner must prepare a readable packaged source,
the existing `/workspace/home/<uid>` and an empty, uid-owned mode-0700
`/workspace/repository` before dropping capabilities. The root-owned,
non-writable workspace parent and all existing isolation checks remain
mandatory. These are guest entrypoints, never host commands. Each role
rejects skipped, missing, duplicate or failed test outcomes and emits its
raw log and source/product-bound receipt to the private capture. Require
both accepted receipts from the same source/product digest and the same
suite/architecture/toolchain for Help synthetic acceptance; retain the
outer image identities and capture/cleanup records. The general
`make validate` gate is unchanged and a single-account skip is not a pass.
These receipts do not certify an installed desktop, AppArmor enforcement,
the APT solver or a booted installer.

Offline AppArmor parsing is a separate source check. Use `apparmor_parser` with
`--skip-kernel-load` and `--skip-cache`, one bounded job, and private parser
configuration, include, ABI, and cache paths. It never loads policy into the
development host.
