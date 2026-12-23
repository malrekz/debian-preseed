# Debian Forky Native Nim 2.4.4 Diagnostic, ABI, Performance & Reliability Remediation Plan

> **Execution root:** All paths, references, and commands in this plan assume execution from the repository root (`workspace/debian-preseed/`).
> **Baseline evidence:** `.build/validation/nim-run/run-c2ntwd29/report.json` and per-invocation GCC 16 stderr logs (`suite=forky`, `architecture=amd64`, `compilation_status=passed`, `122/122` owners, `diagnostic_status=issues`), plus complete static audit of all `.nim` modules under `d-i/debian/scripts/native/` and `d-i/debian/tests/fixtures/`, `d-i/debian/scripts/native/build-waybar-run.py`, `d-i/debian/scripts/native/application/policy_compiler.py`, `tools/nim_compile_test.py`, and `repository source checker`.
> **Verified Debian Forky host toolchain (`run-c2ntwd29`):**
> - **Nim:** `Nim Compiler Version 2.4.4 [Linux: amd64]` (compiled `2026-12-15`, boot `-d:release`)
> - **GCC:** `gcc (Debian 16.2.0-8) 16.2.0`
> - **Clang (eBPF):** `Debian clang version 21.1.8 (16)`
> - **Linker:** `GNU ld (GNU Binutils for Debian) 2.47.50.20261212`
> - **LuaJIT:** `LuaJIT 2.1.1761786044`
> - **pkg-config:** `2.5.1`
> **Target runtime architecture & non-negotiable invariants:**
> - **Debian Trixie is strictly server-only** (never installs desktop roles); **Debian Forky targets both servers and all desktop roles (`desktop/{base,medium,full}`)**.
> - **Zero diagnostic suppression or safety weakening:** NEVER add `-Wno-*`, `{.warning[...]: off.}`, `{.hint[...]: off.}`, or weaken `--checks:on`, `--overflowChecks:on`, `--boundChecks:on`, `--assertions:on`, `-fstack-protector-strong`, or `-D_FORTIFY_SOURCE=2`.
> - **Codebase is authoritative for tests (`AGENTS.md`):** Align all affected tests and fixtures under `d-i/debian/tests/` and `tools/tests/` in the same work package before publication; never distort production code to satisfy stale tests.
> - **Prevent Nim implicit-return regressions (`R02` guard):** Whenever adding `result = <default>` to a Nim `proc`/`func`, explicitly assign `result = <expr>` or use `return <expr>` on **every** tail exit (including `try:`/`except:` tails and `case` branches). Never leave a bare trailing expression.

---

## 1. Executive Forensic Summary (`run-c2ntwd29` + Full Native Nim Audit)

### 1.1 Baseline `run-c2ntwd29` Telemetry

| Metric | `run-c2ntwd29` Value | Forensic Interpretation |
|---|---:|---|
| Expected / Attempted / Passed owners | `122 / 122 / 122` | `0` failed, `0` unattempted, `0` outcome-unknown |
| Provenance & variant evidence | `122 / 122` complete | `0` setup diagnostics, `0` toolchain probe failures |
| Nim errors / warnings / hints | `0 / 0 / 0` | Zero Nim frontend issues on release builds |
| Authored `.c`/`.cpp`/`.h` errors / warnings | `0 / 0` | Clean under GCC 16.2 `-Wall -fmax-errors=0` |
| `-Wbool-compare` | `0` | Clean on release builds (32 `cint(boolExpr)` casts remain to harden in GTK4 modules) |
| **`actionable_nim_source_c_warnings`** | **`64`** | **`37`** missing `result` init (`28` procs), **`1`** real ARC `.cstring` temp bug (`managed_veth_broker.nim:15578`), **`26`** upstream Nim 2.4.4 `eqcopy__` `colontmp_` codegen warnings |
| `diagnostics_by_origin["other"]` warnings | **`1`** | `torrent-launcher` -> `native_app_registry.nim:7` (`location_origin: generated-input`, `-Wdiscarded-qualifiers` inside `profileFor`) |
| `_GNU_SOURCE redefined` (`--threads:on`) | `4` | `help-gtk` (`2`) + `webapp-manager` (`2`), all 4 verified with `nim-thread-gnu-source-redefinition` signature |
| Upstream Nim 2.4.4 C codegen warnings | `13,712` | `-Wdiscarded-qualifiers` (`7,543`), `nim-library` `-Wunused-but-set-variable` (`4,331`), `-Wunused-label` (`1,528`), `nim-library` `-Wmaybe-uninitialized` (`306`), `_GNU_SOURCE` (`4`) |
| `--contract-variants` / `--lua` | Not run (`false` / `0`) | All 11 contract-test variants + LuaJIT bytecode matrix must be audited and verified by operator |

### 1.2 Forensic Root-Cause Findings

1. **Why commit `4d13da88` did not clear `wallpaper_plan.nim` and `web-apps/registry.nim`:**
   - GCC's `#line` emission at the end of `assetName*` (`wallpaper_plan.nim:17-23`) and `validIconReceipt` (`web-apps/registry.nim:271-275`) drifted onto the next proc (`wallpaperName:26` and `hasOwnedIcon:277`). Inspecting GCC's `In function '...'` header and `note: 'result' was declared here` proves the actual uninitialized procs are `assetName*` and `validIconReceipt`. The same `#line` shift applies to `stagePrivateIngressNft` (`managed_veth_broker.nim:11873-11945`, reported in inlined `mb_link_tuning_worker_mode` at line `3542`) and `verifyWorkloadGates` (`managed_veth_broker.nim:14994-15075`, reported via `managed_network_veth_tuning.nim:911`).
2. **Why all 26 `-Wunused-but-set-variable` hits in `run-c2ntwd29` are NOT `for _` loops:**
   - Zero `for _` / `for _,` / `for x, _` loops remain anywhere in `d-i/debian/scripts/native/**/*.nim` or `d-i/debian/tests/fixtures/*.nim`.
   - Every single one of the 26 hits (`managed_network_firewall.nim`, `managed_network_generation.nim`, `managed_network_proxy_owner.nim`, `managed_network_veth_tuning.nim`, `managed_veth_broker.nim`) is an upstream Nim 2.4.4 compiler-synthesized `eqcopy__u<N>__<module>` hook for structs embedding POD variant `case` objects (`std/net.IpAddress`), emitting `variable 'colontmp_[_N]' set but not used` at columns `45`/`48` (identical to `/usr/lib/nim/lib/system.nim:945:45`).
   - Additionally, `managed_veth_broker.nim:11232-11236` lost `c_context` (`null`) because `tools/nim_compile_test.py:parse_diagnostics()` drops GCC `c_context` whenever a `#line` directive changes the reported file path even inside an isolated single-TU compiler stderr log.
3. **Real ARC/FFI temporary lifetime bug (`managed_veth_broker.nim:15578`) + 5 sibling sites:**
   - `(if w.hostZoneRule==0: nil else: hostWorkloadTable(w.resourceEpoch,w.id).cstring)` forces Nim ARC to allocate a branch-local `NimStringV2 colontmpD__18` whose lifetime/initialization triggers GCC `-Wmaybe-uninitialized` and takes `.cstring` of an inline temporary. Full-tree audit located 5 sibling inline temporary `.cstring` calls across `managed_veth_broker.nim:15641`, `managed_network_dns_nft.nim:1487,1501-1503`, and `labwc-help/application.nim:525`.
4. **Hot-path deep value copies in `application/launch_plan.nim:119` (`profileFor*`):**
   - `profileFor*` is called **45 times** across 8 native modules (`session/dispatch.nim`, `session/discovery.nim`, `entrypoints/payload_gate.nim`, `application/{sandbox_admission,torrent_session,launch_plan,named_prepare,supervisor}.nim`), including 5 pure existence checks (`discard profileFor(scopeManaged, ...)` in `discovery.nim:410,421,627,747` and `named_prepare.nim:56`) that deep-copy an entire `const AppProfile` (~20 `seq` fields and up to 80+ mount entries) only to discard it. This deep copy is also the exact cause of the sole `origin: "other"` (`location_origin: "generated-input"`) warning at `torrent-launcher/native_app_registry.nim:7`.
5. **Additional ABI, exception-safety, and timing defects uncovered by full-tree audit:**
   - **Bare `except:` swallowing `Defect`s** in `calendar/popup_main.nim:261,411` (the only 2 bare `except:` blocks in native Nim).
   - **Unguarded `{.cdecl.}` callbacks** lacking `{.raises: [].}` / `try ... except CatchableError:` guards (including `managed_veth_broker.nim:11868,15111,15138` and sibling C/GLib/GTK callbacks), risking Nim exceptions unwinding across the C ABI boundary.
   - **32 `cint(boolExpr)` C-boolean casts** (`18` in `labwc-appearance/gtk_editor.nim:183-204,360-362,483` and `14` in `calendar/gtk_client.nim:185-198,879`) instead of explicit typed `cbool()` (`0.cint` / `1.cint`).

### 1.3 Verified Defect & Hardening Ledger (`N01–N07`)

| ID | Priority | Scope / Owners | Exact Locations | Root Cause & Required Fix |
|---|---|---|---|---|
| **N01** | **P0** | `19` owners (`37` hits across `28` procs) | See Section 2.1 complete table | Scalar `result` (`bool`, `int`, `cint`, `ServiceExecState`) left uninitialized before early `return` or `goto BeforeRet_` raising/bounds-check exits under Nim 2.4.4 + `--checks:on`. Initialize `result = <fail-closed default>` at proc entry and assign `result = <expr>` on every tail exit. |
| **N02** | **P0** | `managed-veth-broker`, `help-gtk` (`1` observed GCC hit + `5` audited sibling sites) | `networking/managed_veth_broker.nim:15578,15641`; `networking/managed_network_dns_nft.nim:1487,1501,1502,1503`; `labwc-help/application.nim:525` | Inline `if cond: nil else: tempString().cstring` emits uninitialized ARC `NimStringV2 colontmpD__18` (`-Wmaybe-uninitialized`) and risks dangling backing buffers across synchronous C FFI calls. Hoist backing `let` strings before taking `.cstring`. |
| **N03** | **P0** | `calendar-popup`, `managed-veth-broker`, GTK4/GLib/C-callback owners | `calendar/popup_main.nim:261,411` (bare `except:`); `networking/managed_veth_broker.nim:11868,15111,15138` (+ full `{.cdecl.}` audit); `labwc-appearance/gtk_editor.nim:183-204,360-362,483`; `calendar/gtk_client.nim:185-198,879` | (1) Replace bare `except:` with `except CatchableError:` so `Defect`s are never swallowed; (2) Guard all `{.cdecl.}` callbacks with `{.raises: [].}` + `try ... except CatchableError:` so Nim exceptions never unwind through C; (3) Replace all 32 `cint(boolExpr)` casts with explicit typed `cbool()` (`0.cint` / `1.cint`). |
| **N04** | **P1** | `managed-network-validate`, `managed-veth-broker` (`26` hits) + `tools/nim_compile_test.py` | `networking/managed_network_firewall.nim:719,912,1044`; `networking/managed_network_generation.nim:243,1165,1166,1480-1483`; `networking/managed_network_proxy_owner.nim:787`; `networking/managed_network_veth_tuning.nim:711,843`; `networking/managed_veth_broker.nim:11232-11236`; `tools/nim_compile_test.py` | All `26` hits are upstream Nim 2.4.4 `eqcopy__` codegen (`variable 'colontmp_[_N]' set but not used`) for objects embedding POD `case` objects (`std/net.IpAddress`). (1) Eliminate unnecessary deep struct value copies in those 5 networking modules via `ensureMove`/`lent`; (2) Fix `parse_diagnostics()` in `tools/nim_compile_test.py` to retain GCC `c_context` across `#line` file switches within isolated compiler invocations and add a non-waiving `nim-eqcopy-variant-colontmp-unused` signature classified under `upstream_nim_codegen_warnings`. |
| **N05** | **P1** | `torrent-launcher` + all 8 `application/launch_plan.nim` consumers (`1` `other`/`generated-input` warning + 45 call-site copies) | `d-i/debian/scripts/native/application/launch_plan.nim:119`; `d-i/debian/scripts/native/application/policy_compiler.py:551`; `session/{dispatch,discovery}.nim`; `entrypoints/payload_gate.nim`; `application/{sandbox_admission,torrent_session,named_prepare,supervisor}.nim`; `tools/nim_compile_test.py:699-715` | Add zero-copy `requireProfile*` (for all `discard profileFor(...)` validation sites) and `profileIndex*` / borrowed read-only access (evaluating `let applicationProfiles*` vs `profileIndex*` in `policy_compiler.py` without breaking any static consumer) to stop deep-copying ~20-`seq` `AppProfile` structs per lookup and clear `torrent-launcher/native_app_registry.nim:7`. |
| **N06** | **P2** | Native helpers using `sleep()` / wall-clock timers + all 11 `--contract-variants` & 28 `.nim` fixtures | `labwc-mute-default-microphone.nim:35`; `whisper-record-server.nim:91`; `whisper-record-toggle.nim:40`; `whisper-speakers.nim:104`; `whisper-state.nim:103,220`; `ai-copilot-state.nim:253`; `ai-coordination-state.nim:234`; `llama-whisper-coordinate.nim:74,225`; `labwc-ai-model-install-root.nim:201`; `zram-setup-owner.nim:238,520`; `labwc-tomat-hook.nim:480`; `hardware/system_state.nim:230,258`; `labwc-debug-session.nim:529,548`; `filen/bootstrap.nim:356-357`; all 11 `CONTRACT_TEST_DEFINES` blocks & 28 `.nim` fixtures | Audit every `sleep()` / wall-clock wait against `core/deadlines.nim` (`CLOCK_MONOTONIC` bounded deadlines, clamping sleep to `remainingMillis(deadline)`, event-driven wait where a kernel/IPC fd exists). Audit all 11 `CONTRACT_TEST_DEFINES` code paths and 28 Nim fixtures for `N01`–`N03` hazards before operator runs `--contract-variants --lua`. |
| **N07** | **P2** | `repository source checker` + `tools/tests/` & `d-i/debian/tests/` | `repository source checker`; `tools/tests/test_manual_nim_compile.py`; affected `d-i/debian/tests/` | Add 4 permanent data-only static lint gates (`nim_bare_except`, `nim_inline_if_cstring`, `nim_cdecl_exception_guard`, `nim_cint_bool_cast`) and unit-test `tools/nim_compile_test.py` `c_context` propagation + `nim-eqcopy-variant-colontmp-unused` classification. |

---

## 2. Detailed Work Packages (`W01–W06`)

### Work Package W01 — Eliminate All 37 Actionable Source `-Wmaybe-uninitialized` Hits (`N01`)

**Goal:** Drive every real source-origin `-Wmaybe-uninitialized` warning across all 28 verified Nim procs (`19` owners) to **`0`** without introducing any Nim implicit-return (`R02`) error.

#### 2.1 Complete Verified Inventory of All 28 Procs (`37` Hits)

*(Where GCC `#line` reported the line of the following proc or an inlined C helper, the authoritative Nim proc verified via GCC `In function '...'` and `note: 'result' was declared here` is listed below.)*

| # | File (`d-i/debian/scripts/native/...`) | Authoritative Proc (Lines) | Reported Line / Hits | Required Initialization & Explicit Tail Return |
|---|---|---|---|---|
| 1 | `application-log-supervisor.nim` | `sendOwned` (`351–356`) | `:364` (`2`: `app-capture`, `chatgpt-capture`) | Add `result = false`; change tail to `result = kill(c.pid, number) == 0 or osLastError() == OSErrorCode(ESRCH)`. |
| 2 | `application/preferences.nim` | `dbusConsistent` (`1085–1107`) | `:1111` (`4`: `session-discover`, `app-launcher`, `session-dispatch`, `torrent-launcher`) | Add `result = false`; change tail `true` -> `result = true`. |
| 3 | `calendar/presentation.nim` | `writeTransportLost*` (`366–373`) | `:374` (`1`: `calendar-ui`) | Add `result = false`; change tail `true` -> `result = true`. |
| 4 | `hardware/broker_main.nim` | anon `proc(): bool` in `reactor.run` (`98–102`) | `:104` (`1`: `hardware-broker`) | Add `result = false`; keep `if cancelled(): cleanup = true; return true`; change tail `false` -> `result = false`. |
| 5 | `labwc-appearance/editor_view_model.nim` | `validDraft*` (`58–62`) | `:63` (`1`: `appearance-editor`) | Add `result = false`; change tail `true` -> `result = true`. |
| 6 | `labwc-appearance/wallpaper_plan.nim` | `assetName*` (`17–23`) | `:26` (`2`: `appearance-greeter`, `appearance-wallpaper`) | Add `result = false`; change tail `true` -> `result = true`. *(GCC `#line` landed on `wallpaperName:26`; `assetName*` is the true owner.)* |
| 7 | `labwc-gvfs-volume-monitor.nim` | `validInventory` (`295–301`) | `:302` (`1`: `gvfs-monitor`) | Add `result = false`; change tail `true` -> `result = true`. |
| 8 | `labwc-help/navigation.nim` | `visitWithoutHistory*` (`113–119`) | `:122` (`1`: `help-gtk`) | Add `result = false`; change tail `true` -> `result = true`. |
| 9 | `network-sharing-control.nim` | `validMount` (`22–33`) | `:36` (`1`: `network-sharing-control`) | Add `result = false`; change tail `true` -> `result = true`. |
| 10 | `networking/managed_network_bpf.nim` | `verifyOwner` (`365–378`) | `:380` (`1`: `managed-veth-broker`) | Add `result = false`; change tail `true` -> `result = true`. |
| 11 | `networking/managed_network_bpf.nim` | `socketDrainQuotaState` (`1527–1542`) | `:1549` (`1`: `managed-veth-broker`) | Add `result = -1`; replace bare branch values with explicit `result = (if quota.live == 0: 0.cint else: 1.cint)`, `result = (if ...: 0.cint else: -1.cint)`, and `else: result = -1`. |
| 12 | `networking/managed_network_dns_nft.nim` | `gateIndex` (`699–702`) | `:703` (`1`: `managed-veth-broker`) | Add `result = -1` at entry; remove bare `-1` tail (keep `return i` in loop). |
| 13 | `networking/managed_network_dns_nft.nim` | `sealPrivateStartupHostForward*` (`2284–2291`) | `:2292` (`1`: `managed-veth-broker`) | Add `result = false`; change tail `true` -> `result = true`. |
| 14 | `networking/managed_network_dns_owner.nim` | `dnsProbeOperation` (`247–253`, `{.cdecl.}`) | `:266` (`1`: `managed-veth-broker`) | Add `result = -1` and `{.raises: [].}`; explicitly assign `result = (if probeDnsService(...): 0.cint else: -1.cint)` and `except CatchableError: result = -1`. |
| 15 | `networking/managed_network_proxy.nim` | `verifySocksFlowCompletion*` (`1194–1204`) | `:1205` (`2`: `managed-network-validate`, `managed-veth-broker`) | Add `result = false`; change tail `true` -> `result = true`. |
| 16 | `networking/managed_network_proxy_owner.nim` | `observeEngines*` (`1819–1863`) | `:1863` (`1`: `managed-veth-broker`) | Add `result = seFailed` at proc entry (line 1820) before `if instance==nil ...` / `live(...)` raising guards; keep `result = seExecuted` at line 1828. |
| 17 | `networking/managed_network_service_owner.nim` | `inspectServiceListener*` (`3298–3306`) | `:3307` (`1`: `managed-veth-broker`) | Add `result = -1`; change tail `observed` -> `result = observed`. |
| 18 | `networking/managed_network_service_owner.nim` | `inspectServiceNativeListener*` (`3308–3316`) | `:3317` (`1`: `managed-veth-broker`) | Add `result = -1`; change tail `observed` -> `result = observed`. |
| 19 | `networking/managed_network_validate.nim` | `selfTest*` (`62–64`) | `:65` (`1`: `managed-network-validate`) | Add `result = 1`; change tail `0` -> `result = 0`. |
| 20 | `networking/managed_veth_broker.nim` | `verifyWorkloadGates` (`14994–15066`) | `managed_network_veth_tuning.nim:911` (`1`: `managed-veth-broker`) | Add `result = false` at entry; assign `result = ...` in all 4 `case topology` branches (`tkHost`, `tkIsolated`, `tkApplicationHost`, `tkApplicationEgressHost` both `if attachingShared` and `else`). |
| 21 | `networking/managed_veth_broker.nim` | `stagePrivateIngressNft` (`11873–11945`) | `:3542` inlined `mb_link_tuning_worker_mode` (`1`: `managed-veth-broker`) | Add `result = -1` at entry (line 11883, before `require(...)`); change tail `status` (line 11944) -> `result = status`. |
| 22 | `networking/managed_veth_broker.nim` | `retirePrivateRoute` (`10063–10071`) | `:10074` (`1`: `managed-veth-broker`) | Add `result = false`; change tail `true` -> `result = true`. |
| 23 | `networking/managed_veth_broker.nim` | `privateEmptyListenerOperation` (`11868–11871`, `{.cdecl.}`) | `:11876` (`1`: `managed-veth-broker`) | Add `result = -1`, add `{.raises: [].}` + `try ... except CatchableError: result = -1`, assign `result = (if privateInternetSocketsEmpty(...): 0.cint else: -1.cint)`. |
| 24 | `networking/managed_veth_broker.nim` | `privateProbeRelayOperation` (`14335–14340`, `{.cdecl.}`) | `:14353` (`1`: `managed-veth-broker`) | Add `result = -1`, add `{.raises: [].}`, assign `result = (if ...: 0.cint else: -1.cint)` and `except CatchableError: result = -1`. |
| 25 | `networking/managed_veth_broker.nim` | `verifyEmptyEndpointNamespace` (`15117–15120`) | `:15125` (`1`: `managed-veth-broker`) | Add `result = false`; change tail to `result = linkTuningWorkerRaw(...) == 0`. |
| 26 | `networking/managed_veth_broker.nim` | `recoveryPrivateFlowOperation` (`18278–18302`, `{.cdecl.}`) | `:18314` (`1`: `managed-veth-broker`) | Add `result = -1`, add `{.raises: [].}`, assign `result = (if namedTableRaw(...) == 1 and handle == c.tableHandle: 0.cint else: -1.cint)` and `except CatchableError: result = -1`. |
| 27 | `networking/managed_veth_broker.nim` | `recoveryLivePrivateFlowsAbsent` (`18357–18456`) | `:18471` (`1`: `managed-veth-broker`) | Add `result = false` at proc entry (line 18361) BEFORE `if journal.phase != apRecovery or not recoveryOwnerJournalCurrent(...): return false`; keep `result = true` at line 18363. |
| 28 | `web-apps/registry.nim` | `validIconReceipt` (`271–275`) | `:277` (`4`: `app-launcher`, `sandbox-supervisor`, `webapp-cli`, `webapp-manager`) | Add `result = false`; change tail `true` -> `result = true`. *(GCC `#line` landed on `hasOwnedIcon:277`; `validIconReceipt` is the true owner.)* |

---

### Work Package W02 — Eliminate Inline Temporary `.cstring` Hazards (`N02`)

**Goal:** Resolve the verified `colontmpD__18` uninitialized-temporary warning in `managed_veth_broker.nim:15578` and harden all sibling C-FFI inline temporary `.cstring` sites so every synchronous C call holds a deterministic, initialized backing Nim `string`.

1. **`d-i/debian/scripts/native/networking/managed_veth_broker.nim:15575-15580` (`retireWorkload`):**
   ```nim
   let hostTable = if w.hostZoneRule == 0: "" else: hostWorkloadTable(w.resourceEpoch, w.id)
   let hostTablePtr = if hostTable.len == 0: nil else: hostTable.cstring
   check(hostZoneAbsentRaw(w.directHost.fd, w.directHost.device, w.directHost.inode,
     w.hostZone, hostTablePtr, w.hostZoneRule, deadline) == 0,
     "workload.retire", "unclaimed host zone is not empty")
   ```
2. **`d-i/debian/scripts/native/networking/managed_veth_broker.nim:15636-15644` (`retireWorkload`):**
   Hoist `let peer6 = if w.directLink.ipv6Ready: $schemaFirewall.ownedUlaPeer(if w.router != nil: w.directLink.routerIpv6 else: w.directLink.sourceIpv6) else: ""` before calling `retireDirectPairRaw(..., peer6.cstring, deadline)`.
3. **`d-i/debian/scripts/native/networking/managed_network_dns_nft.nim:1480-1515`:**
   Bind `source4`, `router4`, `ulaPeer`, `primary6`, `secondary6`, `routerUlaPeer`, and `router6Str` as local `let` strings before invoking `forwardIpv4Raw`, `forwardLinkRaw`, and `forwardIpv6Raw` (also eliminates redundant `$` string allocations on repeated calls).
4. **`d-i/debian/scripts/native/labwc-help/application.nim:524-526`:**
   Bind `let countLabel = $(u.matchCursor + 1) & " / " & $u.matches.len & (if u.matchesTruncated: "+" else: "")` before calling `help_shell_find_count(u.shell, countLabel.cstring)`.

---

### Work Package W03 — C-ABI Callback Safety, `Defect` Preservation & Typed C Booleans (`N03`)

**Goal:** Enforce every `preseed-nim` and `preseed-native` ABI/exception invariant across all C-interfacing Native Nim modules.

1. **Remove bare `except:` clauses (`d-i/debian/scripts/native/calendar/popup_main.nim:261,411`):**
   - Change `except:` -> `except CatchableError:` in both `transportDone` (line 261) and `event` (line 411). Both procs already carry `{.cdecl, raises: [].}`, preserving abort-on-`Defect` semantics.
2. **Audit and enforce `{.raises: [].}` + `try ... except CatchableError:` on ALL `{.cdecl.}` callbacks:**
   - Immediately harden the verified unguarded callbacks in `d-i/debian/scripts/native/networking/managed_veth_broker.nim` (`privateEmptyListenerOperation:11868`, `emptyEndpointNamespaceOperation:15111`, `privateServiceFlowOperation:15138`, plus verify every other `LinkWorkerOperation` `{.cdecl.}` proc at lines `10020`, `10328`, `10388`, `10592`, `10638`, `10760`, `11391`, `11795`, `13748`, `13783`, `13796`, `13841`, `14304`, `14335`, `14354`, `14846`, `15086`, `18133`, `18278`) and `managed_network_dns_owner.nim:247`, `managed_network_proxy_owner.nim:882`.
   - Audit every GLib/GTK/D-Bus `{.cdecl.}` callback in:
     - `labwc-gvfs-volume-monitor.nim` (`relay`, `closed`, `stopSignal`, `workerDone`, `done`, `methodCall`)
     - `labwc-waybar-events.nim` (`completed`, `refresh`, `changed`, `connected`, `connectionDeadline`, `reconcile`, `shutdown`)
     - `labwc-greeter-power.nim` (`expired`, `childDone`, `request`, `closed`)
     - `hardware-tuning-power-profiles.nim` (`holdEvent`, `timeout`, `jobEvent`, `startNext`, `poll`, `call`, `ownerChanged`, `stop`, `busClosed`)
     - `labwc-appearance/gtk_editor.nim` (all `on*`, `closeRequest`, `removed` callbacks)
     - `labwc-help/application.nim`, `calendar/*.nim`, `web-apps/*.nim`, `labwc-tomat-surface.nim`
   - Every C-invoked callback MUST declare `{.raises: [].}` (or wrap raising calls in `try: ... except CatchableError:`) and return the exact fail-closed C sentinel (`-1.cint`, `0.cint`, or `G_SOURCE_REMOVE`).
3. **Eliminate all 32 `cint(boolExpr)` C-boolean casts:**
   - Add a local inline helper `proc cbool(v: bool): cint {.inline.} = (if v: 1.cint else: 0.cint)` and convert every `cint(<boolExpr>)` call in:
     - `d-i/debian/scripts/native/labwc-appearance/gtk_editor.nim`: lines `183–195`, `200–204`, `360–362`, `483` (`18` sites)
     - `d-i/debian/scripts/native/calendar/gtk_client.nim`: lines `185–198`, `879` (`14` sites)

---

### Work Package W04 — Deep-Copy Performance Optimization & Upstream Nim 2.4.4 `eqcopy__` Classification (`N04`, `N05`)

**Goal:** Eliminate hot-path deep value copies in `launch_plan.nim` and the 5 networking modules, fix `c_context` tracking across `#line` transitions in `tools/nim_compile_test.py`, and cleanly classify verified upstream Nim 2.4.4 `eqcopy__` `colontmp_` diagnostics without waiving a single warning.

#### W04.1 — Hot-Path Zero-Copy Improvements (`N04`, `N05`)
1. **`d-i/debian/scripts/native/application/launch_plan.nim:119` (`profileFor*`) & `policy_compiler.py:551`:**
   - Add `profileIndex*(scope: EntrypointScope; id: string): int` and `requireProfile*(scope: EntrypointScope; id: string)` in `launch_plan.nim`.
   - Convert all 5 pure-validation `discard profileFor(...)` call sites (`session/discovery.nim:410,421,627,747`, `application/named_prepare.nim:56`) to `requireProfile(...)` — zero struct copies, zero allocations.
   - For the remaining 40 read-only `profileFor(...)` call sites across `session/{dispatch,discovery}.nim`, `entrypoints/payload_gate.nim`, and `application/{sandbox_admission,torrent_session,launch_plan,named_prepare,supervisor}.nim`: evaluate changing `applicationProfiles*` in `policy_compiler.py:551` (only if no compile-time `static` consumer requires `const`, verified by searching `applicationProfiles` across `d-i/debian/`) OR returning `profileIndex*` and indexing `applicationProfiles[idx]` / passing `lent AppProfile` so `profileFor` no longer deep-copies a 20-`seq` `AppProfile` struct and `torrent-launcher/native_app_registry.nim:7` (`eqcopy__u15__native95app95registry`) no longer fires.
2. **Networking `eqcopy__` value-copy audit (`managed_network_firewall.nim`, `managed_network_generation.nim`, `managed_network_proxy_owner.nim`, `managed_network_veth_tuning.nim`, `managed_veth_broker.nim`):**
   - Inspect struct copy hot paths around the `eqcopy__` sites (`InboundListenerBinding`, `OutboundProjection`, `RoutedFirewallBatch`, `TunnelAllocation`, `RoutedNftReceipt`, `ProxyTestTarget`): use `ensureMove(...)` when transferring newly constructed structs into `seq.add(...)` or `result`, and avoid unnecessary copies of read-only structs where ARC currently synthesizes deep copies.

#### W04.2 — Non-Waiving Diagnostic Precision in `tools/nim_compile_test.py` (`N04`, `N05`)
1. **Fix `c_context` retention in `parse_diagnostics()` (`tools/nim_compile_test.py:287-345`):**
   - When `isolated_compiler=True` (each GCC stderr log represents exactly ONE compilation unit, zero interleaving), preserve `c_context['context']` across `#line`-remapped diagnostics even when `#line` switches source files mid-function (fixing `c_context: null` on `managed_veth_broker.nim:11232-11236` and recording `context_confidence = 'single-compiler-invocation'`). Keep strict `c_context['path'] == path` matching for `isolated_compiler=False`.
2. **Add non-waiving `annotate_eqcopy_colontmp_signature()` in `tools/nim_compile_test.py`:**
   - Match ONLY when ALL conditions hold:
     - `severity == 'warning'` and `phase == 'c-compiler'`
     - `category == '-Wunused-but-set-variable'`
     - `compiler_unit.get('kind') == 'nim-generated-c'`
     - `c_context` matches `^In function 'eqcopy__u\d+__[A-Za-z0-9_]+'$`
     - `message` matches `^variable 'colontmp_(?:_\d+)?' set but not used \[-Wunused-but-set-variable=?\]$`
   - Attach `root_cause_signature = {'id': 'nim-eqcopy-variant-colontmp-unused', 'status': 'upstream-nim-codegen-signature'}`.
   - In `publish_matrix_report()` (`actionable_summary` loop, lines 833–839): classify diagnostics carrying `root_cause_signature['id'] == 'nim-eqcopy-variant-colontmp-unused'` under `upstream_nim_codegen_warnings` instead of `actionable_nim_source_c_warnings`.
   - **Never waive or drop** any raw diagnostic, never alter `strict_diagnostics`, `diagnostic_status`, or raw `diagnostics` counts.
3. **Verify `generated-input` origin accounting (`tools/nim_compile_test.py:699-715`):**
   - Confirm W04.1 clears `diagnostics_by_origin['other']['warning']` (`1 -> 0`) on `torrent-launcher`; keep `location_origin = 'generated-input'` and `generated_input` provenance intact.

---

### Work Package W05 — Event-Driven Timing Audit, `--contract-variants` & Nim Fixture Hygiene (`N06`)

**Goal:** Ensure zero hidden warnings or errors exist in the 11 uncompiled `CONTRACT_TEST_DEFINES` builds or 28 Nim test fixtures, and ensure every `sleep()` / wall-clock wait conforms to `preseed-native/references/event-driven.md` and `core/deadlines.nim`.

1. **Audit all 11 `CONTRACT_TEST_DEFINES` blocks** (`waybar-status`, `waybar-state`, `waybar-state-writer`, `waybar-battery`, `waybar-events`, `output-monitor`, `panel-supervisor`, `fuzzel-supervisor`, `main-ui`, `fuzzel-frontend`, `waybar` in `build-waybar-run.py:1215-1225` and their `when defined(...)` branches across `labwc-waybar-exec.nim`, `labwc-waybar-state-read.nim`, `labwc-waybar-battery.nim`, `labwc-waybar-events.nim`, `labwc-output-monitor.nim`, `labwc-panel-run.nim`, `labwc-fuzzel-supervisor.nim`, `labwc-main-ui.nim`, `fuzzel-frontend.nim`, `labwc-waybar-run.nim`) and all **28 `.nim` files in `d-i/debian/tests/fixtures/`** for:
   - Uninitialized scalar `result` before raising/early-return paths (`N01`)
   - Inline temporary `.cstring` (`N02`)
   - Bare `except:`, unguarded `{.cdecl.}`, or `cint(boolExpr)` (`N03`)
   - Any `UnusedImport`, `DuplicateModuleImport`, or `XDeclaredButNotUsed`.
2. **Audit `sleep()` & wall-clock usages in native helpers:**
   - Verify each `sleep()` site (`labwc-mute-default-microphone.nim:35`, `whisper-record-server.nim:91`, `whisper-record-toggle.nim:40`, `whisper-speakers.nim:104`, `whisper-state.nim:103,220`, `ai-copilot-state.nim:253`, `ai-coordination-state.nim:234`, `llama-whisper-coordinate.nim:74,225`, `labwc-ai-model-install-root.nim:201`, `zram-setup-owner.nim:238,520`, `labwc-tomat-hook.nim:480`, `hardware/system_state.nim:230,258`):
     - Ensure every retry/wait loop is bounded by a `CLOCK_MONOTONIC` absolute deadline (`core/deadlines.nim`) and clamps sleep duration to `remainingMillis(deadline)` (never oversleeping past the deadline).
     - Where an event fd (`poll`/`signalfd`/socket/`inotify`/D-Bus) is available, replace fixed `sleep()` polling with `core/deadlines.nim` blocking wait; preserve bounded cleanup-only fallbacks where explicitly documented.
   - Verify `labwc-debug-session.nim:529,548` wall-clock `expires_at` validation enforces a sane upper/lower bound (preventing NTP clock jumps from extending collection indefinitely) and `filen/bootstrap.nim:356-357` TOTP window wait clamps strictly to `1..30s`.

---

### Work Package W06 — Permanent Static Lint Gates, Test Alignment & Operator Handoff (`N07`)

**Goal:** Lock in zero regression via pure-data checks in `repository source checker` and align all unit tests under `tools/tests/` and `d-i/debian/tests/`.

1. **Extend `repository source checker`** with 4 pure-data static checks (wired into `inspect()` under `if is_nim:` alongside the existing 7 Nim checks at lines `1067–1074`):
   - **`_check_nim_bare_except`:** Reject bare `except:` or `except Exception:` in `d-i/debian/scripts/native/**/*.nim` (require `except CatchableError:` or concrete exception type).
   - **`_check_nim_inline_if_cstring`:** Flag inline `(if ...: nil else: <expr>(...).cstring)` and `(if ... else: ...).cstring` patterns in `d-i/debian/scripts/native/**/*.nim`.
   - **`_check_nim_cdecl_exception_guard`:** Flag `{.cdecl.}` proc implementations (excluding `type` signatures and `importc` declarations) that neither declare `{.raises: [].}` nor wrap their body in `try ... except CatchableError:`.
   - **`_check_nim_cint_bool_cast`:** Flag `cint(not ...)` and `cint(... ==/!=/</>/and/or/in/notin/isSome ...)` in `d-i/debian/scripts/native/**/*.nim` (require `cbool()` or explicit `(if ...: 1.cint else: 0.cint)`).
2. **Align & expand tests (`AGENTS.md` — codebase is authoritative):**
   - Add unit tests in `tools/tests/test_manual_nim_compile.py` covering:
     - `isolated_compiler=True` `c_context` retention across `#line` file switches (`managed_veth_broker.nim:11232` case),
     - `nim-eqcopy-variant-colontmp-unused` signature annotation and `actionable_summary` classification (verifying non-`eqcopy__` `variable 'foo' set but not used` STILL counts as `actionable_nim_source_c_warnings`),
     - preservation of raw `diagnostics` and `strict_diagnostics` behavior.
   - Audit any contract tests under `d-i/debian/tests/` touching `launch_plan.nim`, `policy_compiler.py`, `popup_main.nim`, `gtk_editor.nim`, `gtk_client.nim`, `wallpaper_plan.nim`, or `web-apps/registry.nim` and align them in the same work package.
3. **Allowed agent-side static verification only (`AGENTS.md`):**
   - Run `/usr/bin/python3 -I -B repository source checker <all-modified-files>`.
   - Run `git diff --check`.
   - Never run `nim c`, `nim check`, `gcc`/`clang`, `luajit`, `unittest`/`pytest`, `tools/nim_compile_test.py`, or payload generators as an agent.

---

## 3. Operator Verification & Acceptance Criteria (Operator-Only, Post-Publication)

After reviewing and merging the published `work` branch on the Debian Forky build host:

1. **Refresh generated artifacts (required whenever `d-i/debian/scripts/native/**` changes):**
   ```sh
   python3 tools/validate_placeholder_registry.py --refresh
   # Refresh Forky/Trixie payloads, manifests, and receipts per operator workflow
   ```
2. **Run targeted Python contract & compile-harness unit tests:**
   ```sh
   python3 -m unittest \
     tools/tests/test_manual_nim_compile.py \
     d-i/debian/tests/test_webapp_contracts.py
   ```
3. **Run full Debian Forky 122/122 Native Nim + All 11 Contract Variants + Full LuaJIT Bytecode Matrix:**
   ```sh
   python3 tools/nim_compile_test.py \
     --suite forky \
     --contract-variants \
     --lua \
     --no-install-deps
   ```
4. **Hard acceptance bar on Debian Forky amd64 (Nim 2.4.4, GCC 16.2, Clang 21.1, LuaJIT 2.1):**
   - `compilation_status == "passed"` with **`122 / 122`** owners, **`11 / 11`** `--contract-variants`, `help-gtk` audit variant, and **`100%`** `lua_results` passing.
   - `actionable_summary`:
     - `nim_errors == 0`, `nim_warnings == 0`, `nim_hints == 0`
     - `authored_c_errors == 0`, `authored_c_warnings == 0`
     - **`actionable_nim_source_c_warnings == 0`** (down from `64` in `run-c2ntwd29`)
   - `diagnostics_by_origin["other"]["warning"] == 0` (down from `1` in `run-c2ntwd29`).
   - All remaining upstream Nim 2.4.4 `eqcopy__` `colontmp_` warnings carry verified `nim-eqcopy-variant-colontmp-unused` signatures with non-null `c_context`, and all 4 `--threads:on` `_GNU_SOURCE` warnings carry verified `nim-thread-gnu-source-redefinition` signatures.
