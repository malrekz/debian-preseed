# Native compilation and lifecycle audit - 2026-12-11

> Historical development record, not current agent instructions. Prior results describe that revision only. Root AGENTS.md allows optional scoped syntax/lint/format checks; tests, full validation, builds, generation and runtime acceptance are user-only.

## Scope and baseline

This tree is a complete revision of the supplied `debian-preseed(7).zip`, not a GitLab branch, partial patch, or installed-host repair. The available diagnostic archive is `run-nns74gk4(1).zip`; the other run name in the request was not attached. The recorded source fingerprint is `59ae67dc8dfc78811ccc9362ba1cf682e34a158ed1f39555198b2153194602cd`. The baseline run used forky, amd64, rendering profile `btrfs-de-p15s` (not host detection), Nim 2.4.2, GCC 16.2.0, GNU ld 2.47.50.20261204, LuaJIT 2.1.1761786044 and pkg-config 2.5.1. Contract variants were not enabled in that run.

The original report distinguishes `compilation_status=passed` from `status=failed`. There were 114 successful native owner compilations and 34 successful Lua/policy inputs, zero compiler errors and 3,212 compiler invocations. The overall failure was `compiler evidence incomplete; retain all invocation logs for review`. There were 9,410 warnings and 3,347 notes. All recorded warnings were emitted while compiling Nim-generated C; Nim line mappings identify locations, not necessarily authored defects.

| Diagnostic category | Original count |
| --- | ---: |
| discarded qualifiers | 4269 |
| maybe uninitialized | 437 |
| unused but set variable | 3818 |
| unused label | 884 |
| GNU_SOURCE redefined | 2 |

The source-mapped warnings numbered 3,405, library-mapped 4,769, generated-C locations 1,212, and other locations 24. These are counts from the supplied run, not measurements of the revised tree. Most const and unused-variable warnings arise in generated ARC/string/array/exception paths; library warnings and logical source lines must not automatically be treated as handwritten C bugs. No broad warning flags, generated-C text rewriting, Nim library patch, global mutable-const cast, or waiver of strict evidence was introduced.

## Changes and rationale

1. `tools/nim_compile_test.py`: recognize staged `.cc`, `.cpp`, `.cxx` as authored C++ translation units alongside existing C and generated inputs. The Tomat bridge was previously unclassified despite a successful GCC invocation. Preserve exact staged path admission, compiler exit code, warning suppression checks, generated-source receipts, and release/audit/contract link evidence. Add `--hide-gcc-warnings`: a presentation-only switch; no compiler flags or diagnostic counts change. Verbose mode continues to stream the Nim/build log and reports GCC errors after the owner completes rather than printing raw GCC warning blocks; raw GCC stderr, notes, counts, `report.json`, `report.txt`, and strict-diagnostic failure rules are retained. The README documents the option. Failed owners identify their raw logs.
2. `labwc-tomat-overlay.nim`: isolate configuration FD acquisition/read/cleanup in a leaf routine with an initialized invalid descriptor and unconditional finally; explicitly initialize the integer return before recovery and assign the final renderer status. This addresses the source-mapped `runOverlay_u0__source` warning at former lines 545/539, reduces conditional ARC/defer cleanup complexity, and closes configuration files before the overlay lifecycle. Its effect on GCC's emitted warning needs a new compilation.
3. `build-waybar-run.py`: include the exact installed LZ4 development/runtime package names, architectures and Debian revisions in Archive Manager cache fingerprints. Include the corresponding LuaJIT development/runtime pairs for Download Manager. Missing pairs disable optional cache reuse (not dependency validation). Continue to bind staged input bytes, compiler commands, pkg-config version/cflags/libs, compiler configuration and package identity. Recompute the transfer fingerprint at build time instead of authorizing stale prepared receipts; only the same prepared/current key authorizes external-cache use. Recompute after fresh admission before cache publication, withholding publication if identity changed or is unavailable. This is intentionally scoped to the two transfer owners. The code continues to use existing authenticated records, ELF/loader admission, and normal compile fallback. It assumes package changes are not concurrent with target installation; it does not turn a package database check into a package-manager lock or detect manually modified system libraries at the same package revision.
4. `core/sandbox_process.nim`: retain a sticky unknown-reap state on loss of wait ownership, invalidate the numeric PID, reject further signals, and ensure repeated retirement cannot silently convert an unknown outcome into success. Treat a traced non-terminal wait as still owned. Correct invalid-PID handling in the C signal adapter and retry interrupted ancillary receive. Replace the default static stdio array with optional read-only-by-contract mapping passed to the C `const int *` parameter; null means inherit standard descriptors. The repository call sites use the default. The `OwnedChild` monitor and PID remain explicitly owned; no broader descriptor inheritance was introduced. `application/private_display.nim` preserves the sticky outcome and `application/supervisor.nim` distinguishes `CleanupError` from ordinary failures.
5. `application/sandbox_command.nim`: replace a heap hash set of a fixed, security-relevant option vocabulary with a small enum bitset. Retain all required options, duplicate rejection, order of `--unshare-all`/`--share-net`, argument validation, and exact host-network eligibility. Dynamic environment/GPU name tracking remains a hash set. `hardware/profile_policy.nim`: construct factory defaults once per plan, instead of per control, with read-only table access; no policy default changed.
6. `zram-native.nim`: bounded private-state reads also compare modification and change timestamps across the descriptor read, detecting observed same-size edits. `whisper-audio.nim`: reject an extensible WAV header whose extension exceeds its chunk and compare descriptor/path identity and timestamps after parsing. These are observation checks, not locks that exclude a writer or guarantee future path stability.
7. Regression coverage: `tools/tests/test_manual_nim_compile.py` adds C++/diagnostic presentation cases; `d-i/debian/tests/test_native_transfer_20261210.py` adds exact package selection and complete ABI pairs; `d-i/debian/tests/test_kernel_veth_networking.py` adds a lost-wait-ownership fixture to the existing isolated child process test. Native tests are provided, not claimed executed.

## Requested owner review

The following warning counts and statuses are from the supplied baseline (all had zero compiler errors). The scoped source review favors preserving existing architecture and not editing each owner solely because a generated C warning was mapped to it.

| Owner | Baseline warnings | Review and disposition |
| --- | ---: | --- |
| appearance-cli | 278 | CLI dispatch and common appearance worker/supervision interfaces; no owner-specific rewrite for generated warnings. |
| appearance-worker | 265 | Worker cancellation/transaction ownership; no speculative generated-ARC workarounds. |
| calendar-coordinator | 284 | Coordinator and worker loop ownership; no new background execution, change to scheduling policy or unverified rewrites. |
| session-dispatch | 224 | Session admission/dispatch and shared process cleanup; preserve existing authorization and runtime policy. |
| sandbox-supervisor | 273 | Shared ownership, process-group signaling and retirement, strict option validation; targeted fixes above. |
| configured-supervisor | 145 | Shared ownership and cleanup changes where linked; preserve configured-payload authorization. |
| zram-controller | 229 | Shared private-state stability check; preserve controller/transaction policy. |
| zram-writeback | 184 | Shared zram state integrity; no new kernel writeback policy. |
| help-gtk | 242 | Generated pthread-header GNU_SOURCE conflict recorded twice; preserve diagnostic evidence and audit/release variants, do not change GTK thread semantics or Nim runtime headers. |
| ai-action | 178 | Action dispatch and existing cancellation contract; no unverified changes to approved model/process invocation. |
| payload-gate | 122 | Checked sealed argument descriptor disposal, descriptor alias rejection, allowed modes, authorization consumption, restricted executor and loader environment admission. Keep explicit gate; shared sandbox option and process changes propagate. |
| firewall-root | 94 | Checked const C inputs versus mutable mkostemp/mkdtemp buffers, fixed executable admission, cancellation, rollback and retained recovery on unknown service outcomes. Preserve firewall transaction boundary. |
| hardware-policy | 113 | Shared factory default lookup optimization; no permission or policy weakening. |
| tomat-overlay | 83 | Targeted descriptor cleanup and integer return fix. |
| archive-manager | 66 | Exact dependency identity and cache admission changes. |
| download-manager | 51 | Matching LuaJIT dependency identity. |

For security-sensitive FFI, input-only buffers retain const qualifiers in the handwritten C contracts and output-only or in-place mutable buffers remain writable. In particular, the firewall's temporary path buffer is intentionally mutable, whereas its content and path-only read inputs are const. Nim-generated `nimCopyMem`, `contains`, string/seq constants and library calls are not safely fixed by coercing all pointers to mutable C pointers. The report does not claim that all 4,269 qualifier warnings were eliminated. No upstream compiler/library bug is asserted solely from a source map.

## Validation performed

- Replayed all 3,212 historical compiler record argv and exit statuses against the archived raw `argv.nul`, `exit.status` and presence of `stderr.log`; every record now classifies correctly. All 114 historical owner variant checks passed in data-only replay. Exactly one unit classification changed: `tomat-hook/invocation.jGibNCOc`, from unknown to authored-cxx, `scripts/native/tomat_hook_toml.cpp`.
- Replayed warning-presentation logic over all archived diagnostics: all 9,410 GCC warnings are eligible for terminal hiding, while the original report stays unchanged. Synthetic C++ and `cc1plus` warning/error headers were classified correctly; GCC errors and non-GCC Nim warnings remain eligible to display.
- Pure ABI fixtures passed for exact package names, complete development/runtime pairs, rejection of mixed LuaJIT families, and changed package digest on a Debian revision change. These do not query or change any host package database.
- Python AST parsing passed for all modified Python sources. Source changes and archive completeness were checked against the original ZIP; no unmodified source files are intentionally removed.
- No installed-host management helpers, root firewall operations, system services, kernel configuration, network mutation, installer, native binary or project test runner was executed. This follows the repository's AGENTS.md isolation rule. This environment has no approved target guest with the specified Nim/GCC/GTK/LuaJIT stack. No full post-edit build, Nim semantic check, LuaJIT compilation, GTK lifecycle test, kernel test or unattended installation has been performed. Performance claims are structural (fewer allocations, fewer long-lived descriptors); no benchmark result is claimed.

## Required acceptance before deployment

In an approved disposable isolated Debian guest with the repository's required toolchain and dependencies, as the normal build user, select the appropriate actual suite and explicit rendering profile. Example for forky/P15s:

```sh
python3 -B tools/nim_compile_test.py --suite forky --profile btrfs-de-p15s --no-install-deps --keep-cache --lua --contract-variants --verbose --hide-gcc-warnings
```

Compare the new source fingerprint, total owner inventory, per-owner statuses, `compiler_provenance_complete`, `variant_evidence_complete`, and full GCC diagnostics. Verify that Tomat's `runOverlay` uninitialized-result diagnostic is absent; if not, retain its generated C and diagnose the exact new control flow. A separate run with `--strict-diagnostics` must still fail if real warnings or actionable hints remain, even when hidden from the console. Do not equate warning-free terminal output with warning-free compilation.

Execute the new and existing isolated tests for native compilation evidence, transfer package/cache identity, and child process supervision. Exercise natural exit, cancellation before authorization, shutdown during authorization, duplicate retirement after wait-status loss, timeout, failed signal/descriptor operations, child/grandchild cleanup, descriptor leakage, stale recovery, and process-group/namespace separation. Exercise the transfer cold build and warm local/authenticated external hit, Debian revision bump between prepare/build, ABI absence, corrupted record, and changed compiler flags. Include archive format/EROfs and Lua policy acceptance, Tomat overlay startup/cancellation/recovery, appearance and calendar worker shutdown, GTK help audit/close, firewall uncertain reload recovery, zram private-state concurrent edit and writeback, and Whisper recorder completion/replacement checks. Finally perform unattended fresh installation and reboot in the disposable guest and verify all native services, AppArmor domains, kernel/desktop contracts and relevant logs. Do not deploy on production hosts until the post-edit target compilation and isolated runtime acceptance are successful.
