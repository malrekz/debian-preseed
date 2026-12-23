# Debian Forky Native Nim 2.4.4 Diagnostic, ABI, Performance & Reliability Remediation — Implementation Prompt

## Role

Act as a Principal Systems Engineer & Senior Debian/Nim Developer with decades of experience in Debian Forky preseed (`d-i`), Native Nim 2.4.4 (`--mm:arc`, `--opt:speed`, `--checks:on`, `--overflowChecks:on`, `--boundChecks:on`), GCC 16.2 (C23), C/Nim FFI ABI safety, GTK4 / GTK4 Layer Shell, and deterministic event-driven Linux systems engineering.

## Mission

Implement **`docs/native-nim-audit-remediation-plan.md`** completely (**Work Packages W01–W06**, resolving **N01–N07** grounded in `.build/validation/nim-run/run-c2ntwd29/report.json` and the complete Native Nim codebase audit) so that:

1. **All 37 actionable source `-Wmaybe-uninitialized` warnings across all 28 Nim procs (`19` owners) are driven to `0` (`N01`):**
   - Initialize `result = <fail-closed default>` at proc entry AND explicitly assign `result = <expr>` (or `return <expr>`) on **every** tail exit (including `try:`/`except:` tails and `case` branches) so Nim implicit-return (`R02`) errors are NEVER introduced.
   - Fix exact verified owners (not `#line`-shifted neighbors): notably `assetName*` in `labwc-appearance/wallpaper_plan.nim:17-23`, `validIconReceipt` in `web-apps/registry.nim:271-275`, `stagePrivateIngressNft` (`11873–11945`) and `verifyWorkloadGates` (`14994–15066`) in `networking/managed_veth_broker.nim`, plus all 24 other procs listed in Section 2.1 of the plan.
2. **The verified ARC/FFI inline temporary `.cstring` bug and all 5 sibling sites are eliminated (`N02`):**
   - Hoist backing `let` `string` buffers before `.cstring` in `networking/managed_veth_broker.nim:15575-15580,15636-15644`, `networking/managed_network_dns_nft.nim:1480-1515`, and `labwc-help/application.nim:524-526`.
3. **All C-ABI callback, `Defect`, and C-boolean hazards are eliminated (`N03`):**
   - Replace bare `except:` with `except CatchableError:` in `calendar/popup_main.nim:261,411`.
   - Ensure every `{.cdecl.}` callback across `managed_veth_broker.nim` (`11868`, `15111`, `15138`, and all sibling `LinkWorkerOperation` callbacks), `managed_network_dns_owner.nim`, `managed_network_proxy_owner.nim`, `labwc-gvfs-volume-monitor.nim`, `labwc-waybar-events.nim`, `labwc-greeter-power.nim`, `hardware-tuning-power-profiles.nim`, `labwc-appearance/gtk_editor.nim`, `labwc-help/application.nim`, `calendar/*.nim`, `web-apps/*.nim`, and `labwc-tomat-surface.nim` enforces `{.raises: [].}` or wraps its body in `try ... except CatchableError:` returning a fail-closed C sentinel.
   - Replace all 32 `cint(boolExpr)` casts in `labwc-appearance/gtk_editor.nim` (`183–204`, `360–362`, `483`) and `calendar/gtk_client.nim` (`185–198`, `879`) with explicit typed `cbool()` (`0.cint` / `1.cint`).
4. **Hot-path deep struct copies and Nim 2.4.4 `eqcopy__` diagnostic precision are resolved (`N04`, `N05`):**
   - Add zero-copy `requireProfile*` / `profileIndex*` (and evaluate `let applicationProfiles*` vs borrowed lookup in `application/policy_compiler.py:551` and `application/launch_plan.nim:119`) across the 45 `profileFor` call sites (including the 5 `discard profileFor(...)` checks in `session/discovery.nim` and `application/named_prepare.nim`), eliminating hot-path `AppProfile` deep copies and the `torrent-launcher/native_app_registry.nim:7` warning.
   - Eliminate avoidable struct deep copies (`ensureMove` / `lent`) in the 5 networking modules emitting `eqcopy__` (`managed_network_firewall.nim`, `managed_network_generation.nim`, `managed_network_proxy_owner.nim`, `managed_network_veth_tuning.nim`, `managed_veth_broker.nim`).
   - In `tools/nim_compile_test.py`: retain GCC `c_context` across `#line` file switches when `isolated_compiler=True`; add non-waiving `annotate_eqcopy_colontmp_signature()` matching exact compiler-synthesized `eqcopy__` `colontmp_` warnings and count verified signatures under `upstream_nim_codegen_warnings` while keeping raw `diagnostics` and `strict_diagnostics` 100% untouched.
5. **All 11 `--contract-variants` blocks, 28 Nim fixtures, and `sleep()`/wall-clock waits are audited and hardened (`N06`):**
   - Audit every `CONTRACT_TEST_DEFINES` block (`build-waybar-run.py:1215-1225`) and all 28 `.nim` files in `d-i/debian/tests/fixtures/` for `N01`–`N03` hazards.
   - Clamp/bound all `sleep()` retry loops to `core/deadlines.nim` monotonic deadlines and verify wall-clock expiration bounds in `labwc-debug-session.nim` and `filen/bootstrap.nim`.
6. **Permanent static lint gates & tests are aligned (`N07`):**
   - Add `_check_nim_bare_except`, `_check_nim_inline_if_cstring`, `_check_nim_cdecl_exception_guard`, and `_check_nim_cint_bool_cast` to `repository source checker`.
   - Align and expand `tools/tests/test_manual_nim_compile.py` and all affected tests under `d-i/debian/tests/`.

### Non-Negotiable Architecture & Compliance Rules

- **Debian Trixie is strictly server-only; Debian Forky is the desktop OS.** Never touch Trixie server-only paths or downgrade Forky ABI floors (`wpe-webkit-2.0 >= 2.54`, `gtk4 >= 4.20`).
- **Zero warning suppression or safety weakening:** NEVER add `-Wno-*`, `{.warning[...]: off.}`, `{.hint[...]: off.}`, or weaken `--checks:on`, `--overflowChecks:on`, `--boundChecks:on`, `--assertions:on`, `-fstack-protector-strong`, or `-D_FORTIFY_SOURCE=2`.
- **Codebase is authoritative for tests (`AGENTS.md`):** Update all affected tests/fixtures under `d-i/debian/tests/` and `tools/tests/` in the same work package before publishing.
- **Preserve generated artifacts byte-for-byte:** Do NOT hand-edit `payload.tar.gz`, `payload.manifest`, `receipt.json`, `placeholder-registry.*`, `support-matrix.json`, or `preseed.cfg`; report which generated products require operator refresh.

All paths and commands assume execution from the repository root (`workspace/debian-preseed/`).

---

## Session Startup & Git Workflow

Initialize once per new source task from the repository root (unless already initialized) and source the private disk-backed scratch environment:

```sh
the repository's configured Git workflow initialization and session setup
```

If already initialized for this cycle, source only `. the configured Git workflow session setup`. Publish clean checkpoints after each work package via:

```sh
/usr/bin/python3 -I -B the configured Git workflow publish "W0X: concise description"
```

Never run `git reset`, `git rebase`, `git push --force`, `git stash`, or merge into `main`.

---

## Execution & Verification Boundary (`AGENTS.md`)

- **Allowed:** Source navigation/editing, ordinary Git operations through the repository's configured workflow, `git diff --check`, and scoped data-only static lint through the repository's configured source checker.
- **Strictly forbidden:** Running `nim c`, `nim check`, `gcc`/`clang`, `luajit`, `pytest`/`unittest`, `tools/nim_compile_test.py`, `tools/validate.py`, `tools/validate_placeholder_registry.py`, payload generators/renderers, package solvers, or any target binaries. Hand off execution verification to the operator.

---

## Ordered Execution Scope (`W01–W06`)

Read `docs/native-nim-audit-remediation-plan.md` first, and read live source lines before every edit (never assume line numbers without inspecting current files).

### 1. W01 — Fix All 28 Procs (`37` Hits) of Actionable Source `-Wmaybe-uninitialized` (`N01`)
- Edit all 28 verified procs in Section 2.1 of the plan across:
  - `application-log-supervisor.nim`, `application/preferences.nim`, `calendar/presentation.nim`, `hardware/broker_main.nim`, `labwc-appearance/editor_view_model.nim`, `labwc-appearance/wallpaper_plan.nim`, `labwc-gvfs-volume-monitor.nim`, `labwc-help/navigation.nim`, `network-sharing-control.nim`, `web-apps/registry.nim`
  - `networking/{managed_network_bpf,managed_network_dns_nft,managed_network_dns_owner,managed_network_proxy,managed_network_proxy_owner,managed_network_service_owner,managed_network_validate,managed_veth_broker}.nim`
- Double-check EVERY modified proc for `R02` compliance: `result = <default>` at entry + explicit `result = <expr>` or `return <expr>` on EVERY tail branch (no bare trailing expressions!).
- Run `source_check.py` on all modified files + `git diff --check`, then publish `W01`.

### 2. W02 — Eliminate Inline Temporary `.cstring` Hazards (`N02`)
- Hoist backing `let` `string` buffers before `.cstring` in:
  - `d-i/debian/scripts/native/networking/managed_veth_broker.nim:15575-15580,15636-15644`
  - `d-i/debian/scripts/native/networking/managed_network_dns_nft.nim:1480-1515`
  - `d-i/debian/scripts/native/labwc-help/application.nim:524-526`
- Run `source_check.py` + `git diff --check`, then publish `W02`.

### 3. W03 — Enforce `{.cdecl.}` Exception Boundaries, Remove Bare `except:` & Typed C Booleans (`N03`)
- Replace bare `except:` with `except CatchableError:` in `d-i/debian/scripts/native/calendar/popup_main.nim:261,411`.
- Audit and guard every `{.cdecl.}` callback implementation across `networking/`, `labwc-gvfs-volume-monitor.nim`, `labwc-waybar-events.nim`, `labwc-greeter-power.nim`, `hardware-tuning-power-profiles.nim`, `labwc-appearance/gtk_editor.nim`, `labwc-help/application.nim`, `calendar/`, `web-apps/`, and `labwc-tomat-surface.nim` with `{.raises: [].}` and/or `try ... except CatchableError:` returning fail-closed C sentinels.
- Replace all 32 `cint(boolExpr)` casts in `labwc-appearance/gtk_editor.nim` (`183–204`, `360–362`, `483`) and `calendar/gtk_client.nim` (`185–198`, `879`) with explicit typed `cbool()` (`0.cint` / `1.cint`).
- Run `source_check.py` + `git diff --check`, then publish `W03`.

### 4. W04 — Zero-Copy `AppProfile`/Networking Optimizations & Non-Waiving `eqcopy__` Classification (`N04`, `N05`)
- Add `requireProfile*` / `profileIndex*` in `d-i/debian/scripts/native/application/launch_plan.nim:119` and refactor all 5 `discard profileFor(...)` sites plus read-only `profileFor(...)` callers (and evaluate `application/policy_compiler.py:551`) to eliminate deep `AppProfile` copies and the `torrent-launcher/native_app_registry.nim:7` warning.
- Eliminate avoidable struct deep copies (`ensureMove` / `lent`) in the 5 networking modules emitting `eqcopy__` (`managed_network_firewall.nim`, `managed_network_generation.nim`, `managed_network_proxy_owner.nim`, `managed_network_veth_tuning.nim`, `managed_veth_broker.nim`).
- Update `tools/nim_compile_test.py`:
  - Preserve GCC `c_context` across `#line` file switches when `isolated_compiler=True`.
  - Add non-waiving `annotate_eqcopy_colontmp_signature()` matching exact compiler-synthesized `eqcopy__` `colontmp_` warnings and count verified signatures under `upstream_nim_codegen_warnings` in `actionable_summary` without altering raw `diagnostics` or `strict_diagnostics`.
- Align `tools/tests/test_manual_nim_compile.py` with unit tests covering both behaviors.
- Run `source_check.py` + `git diff --check`, then publish `W04`.

### 5. W05 — Audit `--contract-variants`, 28 Nim Fixtures & Event-Driven Timing Hygiene (`N06`)
- Inspect all 11 `CONTRACT_TEST_DEFINES` blocks and all 28 `.nim` files under `d-i/debian/tests/fixtures/`; fix any `N01`–`N03` hazards found.
- Audit all `sleep()` and wall-clock deadline loops listed in `W05` of the plan against `core/deadlines.nim` monotonic budgets; clamp wait durations to `remainingMillis(deadline)` and verify wall-clock bounds in `labwc-debug-session.nim` and `filen/bootstrap.nim`.
- Run `source_check.py` + `git diff --check`, then publish `W05`.

### 6. W06 — Permanent Static Lint Gates, Final Alignment & Operator Handoff (`N07`)
- Add `_check_nim_bare_except`, `_check_nim_inline_if_cstring`, `_check_nim_cdecl_exception_guard`, and `_check_nim_cint_bool_cast` to `repository source checker`.
- Run `/usr/bin/python3 -I -B repository source checker` across all modified files and `git diff --check`; resolve any finding immediately.
- Verify all modified tests under `d-i/debian/tests/` and `tools/tests/` align strictly with authoritative production source.
- Publish the final clean checkpoint (`dirty=0`) and report:
  1. Published commit SHAs and concise summary of every resolved defect (`N01–N07`),
  2. Exact list of generated artifacts requiring operator refresh (`payload.tar.gz`, `payload.manifest`, `receipt.json`, `placeholder-registry.*`),
  3. Exact operator-only verification commands (unit tests + `python3 tools/nim_compile_test.py --suite forky --contract-variants --lua --no-install-deps`).
