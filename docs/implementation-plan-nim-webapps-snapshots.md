# Comprehensive Refactoring & Hardening Implementation Plan
## Native Nim/C Diagnostics & Runtime Optimization, Forky WPE Web Apps Coherence, and USB Artifact Snapshot/Restore Wiring

**Target Repository:** `debian-preseed` (current working branch; **ZERO Git operations permitted**)  
**Audit Baseline:**
- Native compile report: `.build/validation/nim-run/run-uedwabpm/report.json` (`source_fingerprint: 80374339bfba2a0cc638bc36ea0962c8bd3db9629b753b1bc29b06e3f31a67ab`, suite `forky`, profile `btrfs-de-p15s`, arch `amd64`, 122/122 owners compiled)
- Toolchain recorded: Nim `2.4.4` (`-d:release`), GCC `16.2.0-9`, Clang `21.1.8`, GNU ld `2.47.50`, LuaJIT `2.1`, pkg-config `2.5.1`
- Repository policies: `AGENTS.md`, `d-i/debian/scripts/native/AGENTS.md`, `d-i/debian/scripts/native/web-apps/AGENTS.md`, `d-i/debian/hooks/installer/AGENTS.md`, `d-i/debian/hooks/target/etc/labwc/web-apps/AGENTS.md`

---

## 0. Mandatory Execution Constraints & Guardrails

1. **NO Git Operations:** Do **not** run any `git` command (`git init`, `git status`, `git diff`, `git add`, `git commit`, `git push`, `git checkout`, `git branch`, `git-work-task`, etc.). Perform all edits directly on the current working tree and current branch.
2. **Repository Build/Test Execution Policy (`AGENTS.md`):**
   - **Never run** builds, compilers, Nim checks, `make build`/`make check`/`make test`, `tools/nim_compile_test.py`, generators/renderers, or runtime code as the agent.
   - **Allowed verification:** explicitly scoped syntax-only checks on modified files as data (e.g., `sh -n <changed-shell-files>`, `python3 -m py_compile <changed-py-files>`, and `preseed-tools/scripts/source_check.py <changed-files>` when available).
   - **Operator owns:** `python3 tools/nim_compile_test.py --suite forky --contract-variants --no-install-deps`, `make build`, `make check`, `make test`, and physical target acceptance.
3. **Template Placeholder Hygiene (`AGENTS.md`):** Never write literal `__INSTALLER_` or `__THEME_` fragments inside `.tmpl` files (including inside `grep`, regexes, or comments). Split literal pattern checks as `[_][_]INSTALLER_` / `[_][_]THEME_`.
4. **Suite & Role Authority (`AGENTS.md`):**
   - Debian **Trixie** is strictly **server-only**. Leave Trixie desktop untouched.
   - Debian **Forky** targets both servers and all desktop roles (`desktop/{base,medium,full}`). All Native Nim desktop components, Labwc, Waybar, Crystal-Dock, `labwc-appearance`, `managed-network`, `managed-apps`, and `web-apps` target **Forky desktop exclusively**.
   - Never modify generated release products (`preseed.cfg`, `source.sh`, `payload.tar.gz`, `payload.manifest`, `receipt.json`, `support-matrix.json`) by hand.
5. **Production Code Is Authoritative:** After completing each work package, update all affected tests and fixtures under `d-i/debian/tests/` and `tools/tests/` to match the refactored production code without weakening security or invariant assertions.
6. **Zero Warning-Suppression Hacks:** Never add `-Wno-*` or `-w` to silence GCC/Nim diagnostics, never mutate `/usr/lib/nim/lib/`, and never disable `MANUAL_GCC_DRIVER`'s `-Wall` audit visibility in `d-i/debian/scripts/native/build-waybar-run.py`.

---

## 1. Objective 1 — Native Nim Warning Reduction & Runtime / Memory / Self-Healing / Error-Handling Optimization

### 1.1 Exact Audit of `.build/validation/nim-run/run-uedwabpm/report.json`

| Metric | Count | Origin & Exact Root Cause |
|---|---:|---|
| Owners compiled | 122 / 122 | Passed (`0` errors, `0` hints) |
| **Actionable Nim warnings (`nim_warnings`)** | **1** | `d-i/debian/scripts/native/labwc-appearance/gtk_editor.nim:259` (`appearance-editor`) — `[CStringConv]` implicit conversion from non-const `if` expression to `cstring` |
| **Actionable Nim→C warnings (`actionable_nim_source_c_warnings`)** | **3** | `d-i/debian/scripts/native/labwc-appearance/palette_css.nim:54` (`appearance-cli`, `appearance-greeter`, `appearance-worker`) — `-Wmaybe-uninitialized` on `result` inside `keyframeOffset` |
| Authored C errors / warnings | 0 / 0 | Clean across all 27 authored C/C++ bridge units |
| `_GNU_SOURCE redefined` (`nim-generated-c`) | 4 | `help-gtk` (`@mapplication.nim.c:169`, `@pstd@stypedthreads.nim.c:167`) and `webapp-manager` (`@pstd@stypedthreads.nim.c:152`, `@mmanager_main.nim.c:158`). Upstream Nim 2.4.4 `--threads:on` emits unguarded `#define _GNU_SOURCE` after `/usr/lib/nim/lib/nimbase.h:81` (`#define _GNU_SOURCE 1`). Documented in `d-i/debian/scripts/native/labwc-help/README.md:206-235` and `build-waybar-run.py:1302-1306`. Must remain honest until upstream Nim fixes its header. |
| Source `-Wunused-but-set-variable` (`colontmp_` in `eqcopy`) | 26 | Heavy struct/variant value copies (`=copy` / `eqcopy`) in `managed_network_generation.nim` (`L243`, `L1165-1166`, `L1480-1483`), `managed_network_firewall.nim` (`L719`, `L912`, `L1044`), `managed_network_veth_tuning.nim` (`L711`, `L843`), `managed_network_proxy_owner.nim` (`L937`), `managed_veth_broker.nim` (`L11245-11249`). |
| Source `-Wdiscarded-qualifiers` | 5,371 | Nim 2.4.4 emits `static const` arrays/sets/strings and passes them to non-`const` C params in `nimCopyMem` (1,713), `contains_u1__stdZenumutils` (995), `managed_network_transport.shape` (453) / `enumField` (114), `nsuStrip` (280), `writeLine` (252), `allCharsInSet` (155), `bounded_json.exactKeys` (254) / `strictJson` (77), `colors.hexColor` (55). |
| Source `-Wunused-label` (`LA*_`) | 938 | Nim 2.4.4 C backend emits `LA*_` block labels even when control flow only uses `BeforeRet_`. |
| `nim-library` & `nim-generated-c` upstream warnings | 6,887 | `nim-library`: 3,857 `-Wunused-but-set-variable`, 699 `-Wunused-label`, 564 `-Wdiscarded-qualifiers`, 326 `-Wmaybe-uninitialized`; `nim-generated-c`: 1,441 `-Wdiscarded-qualifiers` (`TNimTypeV2.display`). |

#### WSL2 vs Physical Laptop / Stationary Target Assessment
- **Compile diagnostics are NOT WSL2 artifacts:** All 13,227 warnings stem deterministically from Debian Forky's **Nim 2.4.4 + GCC 16.2.0-9** (`x86_64`) and will reproduce identically on bare-metal laptops/desktops.
- **CPU ISA tuning (`-march=native -mtune=native`):** `build-waybar-run.py:1188-1212` (`native_tuning`) probes `/proc/cpuinfo` on the compiling machine. On WSL2 (`profile_is_host_detection: False`, `scope: manual host compile-only`), it targets the WSL2 vCPU. On real installations (`late_command`), it compiles on the target laptop/desktop CPU.
  - **Cross-Host Snapshot Risk:** If a USB snapshot built on a newer CPU (e.g., AVX2/AVX-512) is restored onto an older CPU (e.g., HP 8570p Ivy Bridge), `-march=native` binaries will `SIGILL`. Work Package 1C.4 + Work Package 3A address this explicitly with CPU ISA capability recording and an opt-in portable ISA build mode (`NATIVE_PORTABLE_ISA=1` / `-march=x86-64-v2`) when building snapshot-portable images.
- **Kernel/Hardware Runtime Probes:** Wayland/DRM/KMS, eBPF cgroup/netkit, nftables, AppArmor, systemd user bus, and ZRAM hardware probes are unexercised in WSL2 compile-only mode and remain operator bare-metal acceptance scope.

---

### 1.2 Work Package 1A — Eliminate 100% of Actionable Nim & Nim→C Warnings (4 → 0)

#### Task 1A.1: Fix `[CStringConv]` Nim Warning in `gtk_editor.nim`
- **File:** `d-i/debian/scripts/native/labwc-appearance/gtk_editor.nim`
- **Location:** Line `259` inside `proc syncAnimControl(field: EditorField; resetModeWhenOff = false)`
- **Current code:**
  ```nim
  labelText(animStateLabel, if not enabled: "Disabled" elif isCustom: "Enabled (Custom)" else: "Enabled")
  ```
- **Required change:**
  Replace the implicit `string -> cstring` branch conversion with an explicit `cstring` value:
  ```nim
  let statusText: cstring =
    if not enabled: cstring("Disabled")
    elif isCustom: cstring("Enabled (Custom)")
    else: cstring("Enabled")
  labelText(animStateLabel, statusText)
  ```
- **Expected result:** `actionable_summary.nim_warnings` drops from `1` to `0`.

#### Task 1A.2: Fix 3 Actionable `-Wmaybe-uninitialized` Warnings in `palette_css.nim`
- **File:** `d-i/debian/scripts/native/labwc-appearance/palette_css.nim`
- **Location:** Lines `53-59` inside `proc keyframeOffset(selector: string): int`
- **Current code:**
  ```nim
  proc keyframeOffset(selector: string): int =
    case selector.strip()
    of "0%", "from", "100%", "to": 0
    of "25%": 1
    of "50%": 2
    of "75%": 3
    else: -1
  ```
- **Root cause:** `selector.strip()` can raise under Nim's exception model (`*nimErr_`), causing GCC 16 to observe a path to `BeforeRet_` where `result` was never initialized. It also allocates a temporary heap `string` on every CSS keyframe token.
- **Required change:**
  Initialize `result = -1` at function entry and trim ASCII whitespace via index bounds with a zero-`unsafeAddr`, zero-allocation static-literal matcher:
  ```nim
  func matchTrimmed(s: string; lo, hi: int; lit: static string): bool {.inline.} =
    if hi - lo + 1 != lit.len: return false
    for i in 0 ..< lit.len:
      if s[lo + i] != lit[i]: return false
    true

  proc keyframeOffset(selector: string): int =
    result = -1
    var lo = 0
    var hi = selector.len - 1
    while lo <= hi and selector[lo] in {' ', '\t', '\r', '\n'}: inc lo
    while hi >= lo and selector[hi] in {' ', '\t', '\r', '\n'}: dec hi
    if lo > hi: return
    if matchTrimmed(selector, lo, hi, "0%") or matchTrimmed(selector, lo, hi, "from") or
       matchTrimmed(selector, lo, hi, "100%") or matchTrimmed(selector, lo, hi, "to"):
      result = 0
    elif matchTrimmed(selector, lo, hi, "25%"): result = 1
    elif matchTrimmed(selector, lo, hi, "50%"): result = 2
    elif matchTrimmed(selector, lo, hi, "75%"): result = 3
  ```
- **Expected result:** `actionable_summary.actionable_nim_source_c_warnings` drops from `3` to `0` across `appearance-cli`, `appearance-greeter`, and `appearance-worker` (total actionable diagnostics = `0/0/0/0/0/0`), AND eliminates heap allocation in keyframe parsing.

---

### 1.3 Work Package 1B — Eliminate Redundant Value Copies (`eqcopy` / `colontmp_`) & Reduce Source-Origin Warnings in Managed Networking

#### Task 1B.1: Eliminate Heavy Struct Copies in `managed_network_*`
- **Target files & exact audited sites:**
  1. `d-i/debian/scripts/native/networking/managed_network_generation.nim`:
     - `L1150-1190` (`compileTproxyBatch` / shared-attachment table rewrite): Mutate `result` fields directly and move strings with `ensureMove`; avoid double `result.stage = result.stage.replace(...)` full-string scans when constructing `stage` (`newStringOfCap` or construct with target table/marker directly).
     - `L1465-1482` (building `RoutedFirewallBatch` from `batch`): Accept `batch: sink TproxyBatch` or move `batch.table`, `batch.marker`, `batch.stage`, `batch.openGate`, `batch.closeGate` instead of deep-copying every `string` field under `--mm:arc`.
     - `L243`: Pass large candidate structs by `lent` / non-copying reference where read-only.
  2. `d-i/debian/scripts/native/networking/managed_network_firewall.nim`:
     - `L711-735`, `L912`, `L1044`: Iterate over large seqs (`bindings`, `uplinks`, `cells`) using index-based access (`for i in 0 ..< seq.len:`) or `lent`/`mitems` to eliminate `eqcopy` temporaries (`colontmp_`) on `ListenerUplink` / `InboundListenerBinding`.
  3. `d-i/debian/scripts/native/networking/managed_network_veth_tuning.nim`:
     - `L711`, `L843`: Return `TunnelAllocation` directly via `result` fields and avoid copying intermediate allocations in `ulaSlot` callers.
  4. `d-i/debian/scripts/native/networking/managed_network_proxy_owner.nim`:
     - `L937`: Avoid copying variant/struct state across `defer` closures; capture lightweight handles/indices or scalar state.
  5. `d-i/debian/scripts/native/networking/managed_veth_broker.nim`:
     - `L11245-11249`: Pass `staged` by `var` / read-only `lent` (avoid value-copying large staged reconciliation structs into `canReconcileRoutedStage`).
- **Impact:** Reduces the 26 source `colontmp_` `-Wunused-but-set-variable` warnings, cuts runtime heap allocations under `--mm:arc -d:useMalloc`, and trims compile time of the slowest owners (`managed-veth-broker` at 73.89s, `managed-network-validate` at 24.52s).

#### Task 1B.2: Reduce High-Volume Source `-Wdiscarded-qualifiers` Without Changing Public Contracts
- **Target files:**
  - `d-i/debian/scripts/native/networking/managed_network_transport.nim` (`L130-139` `shape`, `L168-171` `enumField`)
  - `d-i/debian/scripts/native/labwc-appearance/bounded_json.nim` (`exactKeys`, `strictJson`) and shared `bounded_json.nim`
  - `d-i/debian/scripts/native/labwc-appearance/colors.nim` (`hexColor`)
- **Required changes:**
  1. In `managed_network_transport.nim:130-139` (`shape`): Check `node.len` bounds (`check(node.len >= required.len and node.len <= required.len + optional.len, ...)`) first and write a dedicated 3-arg `shape(node, where, required)` fast path (`node.len == required.len` + check every `k in required: node.hasKey(k)` — **O(k) instead of O(k²) and eliminates empty-array literal lowering!**).
  2. Apply the same fast-path `node.len == keys.len` + `hasKey` check to `exactKeys` in `bounded_json.nim` and `labwc-appearance/bounded_json.nim`.

---

### 1.4 Work Package 1C — Stronger Memory Allocation, Runtime Optimization, Self-Healing & Error Handling Across Core Native Nim + C

#### Task 1C.1: Zero-Allocation Event Loops & Buffer Reuse (`-d:useMalloc` / `--mm:arc`)
Because all 122 owners compile with `--mm:arc -d:useMalloc` (`build-waybar-run.py:1312-1314`), every `seq` created inside a `while true:` event loop performs a live glibc `malloc` + `free` on every wakeup.
1. **`d-i/debian/scripts/native/application/webapp_supervisor.nim` (`L1071-1275`):**
   - Hoist `var fds = newSeqOfCap[TPollfd](16)`, `var peerPollIdx = newSeqOfCap[tuple[peerIdx, pollIdx: int]](maxPendingPeers)`, and `var toClose = newSeqOfCap[int](maxPendingPeers)` **above** `while true:`.
   - Call `fds.setLen(0)`, `peerPollIdx.setLen(0)`, `toClose.setLen(0)` at the start of each iteration.
2. **`d-i/debian/scripts/native/application/supervisor.nim` (`L404`, `L447`, `L483`):**
   - Pre-size and reuse `fds` outside the polling loops (`newSeqOfCap[cint](8)` + `setLen(0)`).
3. **`d-i/debian/scripts/native/web-apps/runtime_main.nim` (`L113-116`):**
   - Replace `let row = st.originCache[origin]` (which deep-copies the entire `Table[string, string]` on every permission check!) with zero-copy lookup:
     ```nim
     if origin.len > 0:
       st.originCache.withValue(origin, row):
         if row[].hasKey(feature):
           return decisionCode(row[][feature])
     ```
4. **`d-i/debian/scripts/native/web-apps/control_ipc.nim` (`L868-882`):**
   - Allocate `respBuf` and `respLens` once outside the `while offset < candidates.len:` loop sized for `min(batchMax, candidates.len)`, and wrap `allocCStringArray(paths)` with `defer: deallocCStringArray(cpaths)` inside a `block:` so an exception cannot leak the C string array.
5. **`d-i/debian/scripts/native/web-apps/registry_fs.c` (`L485-493` `matches_blob`):**
   - Currently allocates `WA_BLOB_LIMIT + 1U` on every blob verification regardless of actual file size. Check `expected_len <= WA_BLOB_LIMIT`, allocate only `expected_len + 2U` (enough to detect any oversize mismatch via `read_owned_bounded`), and check `verify == NULL` cleanly.

#### Task 1C.2: Overflow-Safe C Allocations & Leak-Free Error Paths
Audit and harden all manual heap allocations in C / inline-C blocks:
1. **`d-i/debian/scripts/native/networking/managed_network_bpf_loader.c` (`L445`):**
   - Guard `count * stride` against `size_t` overflow (`if (stride == 0 || count > SIZE_MAX / stride) goto fail;`) before `malloc(count * stride)`, and verify `sorted != NULL`.
2. **`d-i/debian/scripts/native/networking/managed_veth_broker.nim` (`L5938`, `L6947`, `L8232`, `L8299`, `L8303`):**
   - Guard `capacity * sizeof(*rows)` against `size_t` overflow (`if (capacity > SIZE_MAX / sizeof(*rows)) return -1;`) before `realloc` in `mb_ct_retire_capture` (`L8232`) and `mb_ct_expect_retire_capture` (`L8299`).
   - Verify every caller of `mb_ct_retire_capture` and `mb_ct_expect_retire_capture` invokes cleanup (`free(inventory.rows)` / `mb_ct_expect_retire_free(&inventory)`) on every early-return failure path.
3. **`d-i/debian/scripts/native/web-apps/icon_store.c` (`L236-237`, `L316-317`, `L362`, `L546`, `L565-567`):**
   - Verify every `malloc` checks `w > 0 && h > 0 && (size_t)w <= SIZE_MAX / 4U / (size_t)h` (in addition to existing pixel dimension caps) and frees all previously allocated buffers on every `NULL` return path.
4. **`d-i/debian/scripts/native/networking/managed_network_eval.c` (`L84`), `d-i/debian/scripts/native/application/preferences_eval.c` (`L1540`), & `d-i/debian/scripts/native/transfer/download_policy.c` (`L42`):**
   - Guard `size > SIZE_MAX - sizeof(*next)` (and `new_size > SIZE_MAX - sizeof(*next)`) before `realloc(block, sizeof *next + size)` so crafted oversized inputs fail closed instead of wrapping.
5. **Additional Audited C Bridge Heap Sites (defense-in-depth `size_t` overflow & `NULL` guards):**
   - `d-i/debian/scripts/native/calendar/dav_http.c:118` (`realloc(t->reply->body, cap)` — verify `cap` doubling cannot wrap `size_t` and preserves old pointer on `NULL`).
   - `d-i/debian/scripts/native/calendar/ical_adapter.c:220` (`malloc(length + 1)` — guard `length == SIZE_MAX`).
   - `d-i/debian/scripts/native/calendar/private_worker.c:276,323` (`malloc(n)`, `malloc(w->body_size)` — verify non-zero & bounded frame limit before allocation).
   - `d-i/debian/scripts/native/labwc-appearance/safe_fs.c:227` (`malloc(size + 1)` — guard `size >= SIZE_MAX`).
   - `d-i/debian/scripts/native/labwc-help/lane.c:31` (`malloc(sizeof *m + length + 1)` — guard `length > SIZE_MAX - sizeof *m - 1U`).
   - `d-i/debian/scripts/native/labwc-help/private_state.c:81` (`malloc(len + sizeof SUFFIX)` — guard `len > SIZE_MAX - sizeof SUFFIX`).
   - *(Audited clean: `d-i/debian/scripts/native/transfer/archive_mozlz4.c:61,70` already enforces `MOZ_LIMIT` and `LZ4_compressBound` with `goto done` cleanup—no changes required.)*

#### Task 1C.3: Eliminate Broken-Channel `sleep()` / `nanosleep()` Teardown Loops (Event-First Self-Healing)
Replace all 9 verified legacy polling teardown loops with the proven bounded `pidfd_open` / `signalfd(SIGCHLD)` + `poll()` cleanup pattern already implemented in `d-i/debian/scripts/native/core/child_process.nim:247`, `d-i/debian/scripts/native/core/sandbox_process.nim:439`, `d-i/debian/scripts/native/app-veth-podman.nim:150`, and `d-i/debian/scripts/native/networking/managed_veth_broker.nim:3326`:
1. `d-i/debian/scripts/native/labwc-panel-run.nim:265-266` (`teardown`)
2. `d-i/debian/scripts/native/filen-sync-supervisor.nim:155-157` (`stopChild`)
3. `d-i/debian/scripts/native/labwc-session-supervisor.nim:75-76` (`terminate`)
4. `d-i/debian/scripts/native/labwc-wallpaper-supervisor.nim:355-357` (`stopChild`)
5. `d-i/debian/scripts/native/labwc-fuzzel-supervisor.nim:444-452` (`defer` teardown — currently has NO `poll()` at all in its `defer`, spinning on `sleep(20)` for up to 4000ms!)
6. `d-i/debian/scripts/native/application-log-supervisor.nim:394-396` (`stop` — `sleep(20)` when `events(...) < 0`)
7. `d-i/debian/scripts/native/labwc-greeter-client.nim:269-271` (`stopAll` — `sleep(25)` when `events(...) < 0` or `drainSignals` fails)
8. `d-i/debian/scripts/native/labwc-tomat-watch.nim:336-337` (`cleanup` — `sleep(min(20, int(remaining)))`)
9. `d-i/debian/scripts/native/zram-setup-owner.nim:119-145` (inline C child timeout/kill teardown — currently calls `waitid(..., WNOHANG)` + `nanosleep(20ms)` in both SIGTERM and SIGKILL loops with zero `pidfd_open`/`poll()`! Upgrade to open `pidfd = syscall(SYS_pidfd_open, pid, 0)` on the child and `poll(&pfd, 1, remaining_ms)` bounded to the exact monotonic deadline, keeping bounded 10ms `nanosleep` ONLY if `pidfd_open` fails under `EMFILE`/`ENOSYS`).

For Nim supervisors (items 1–8):
- Attempt to open a fresh `pidfd_open(pid, 0)` or `signalfd(SIGCHLD)` on fallback and wait with `poll()` bounded strictly to the remaining monotonic deadline (`max(0, deadline - nowMs())`), draining `SIGCHLD` and calling `waitpid(pid, ..., WNOHANG)`. Only if both `pidfd` and fresh `signalfd` creation fail (e.g., `EMFILE` during emergency teardown), fall back to bounded `sigtimedwait(&chldMask, NULL, &remTs)` — zero `sleep()` calls!
- **Explicit Preservation Note (Audited Clean):** `d-i/debian/scripts/native/calendar/popup_control.c:148-154`, `d-i/debian/scripts/native/calendar/private_worker.c:80-84`, and `d-i/debian/scripts/native/desktop-picker-runtime.nim:199-211` ALREADY use event-driven `pidfd`/`signalfd` + `poll()` on their primary paths and only invoke a bounded 10–20ms `nanosleep` if `pidfd_open` or `poll` itself fails. Keep those emergency-only fallbacks intact.

#### Task 1C.4: Global Linker/Compiler Optimization, Portable ISA Opt-In & IPC Error-Handling Hardening
1. **`d-i/debian/scripts/native/build-waybar-run.py` (`L1188-1212`, `L1311-1375`):**
   - **Global `--as-needed` (`L1321`):** Move `--passL:-Wl,--as-needed` into the global base `command` right beside `--passL:-Wl,--gc-sections` (and remove the redundant per-kind `--passL:-Wl,--as-needed` at `L1373` on `help-gtk`). This strips unnecessary transitive `DT_NEEDED` libraries across all 122 native binaries (especially GTK4/WPE/Cairo/LuaJIT owners), cutting cold-start dynamic-linker overhead and RSS!
   - **x86_64 PIE `-fno-plt` (`L1335`):** Inside the `else:` branch (PIE executables only — NOT `--app:lib` shared libraries `timeshift-retention` and `output-topology`), append `'--passC:-fno-plt'` when `platform.machine() in ('x86_64', 'amd64')`. Because `-Wl,-z,now` is already enforced globally at `L1320`, `-fno-plt` eliminates indirect PLT jumps on every libc/GLib/GTK/WPE call with zero security or ABI regression.
   - **Portable ISA opt-in (`L1188-1212` `native_tuning`):** Preserve `-march=native -mtune=native` by default for optimal per-host performance, and add an explicit opt-in `NATIVE_PORTABLE_ISA=1` override (`('-march=x86-64-v2', '-mtune=generic')`, included in the compile cache fingerprint tuple alongside `--as-needed`/`-fno-plt`!) so operators building USB snapshots intended for heterogeneous hardware guarantee zero `SIGILL` across machines.
2. **`d-i/debian/scripts/native/web-apps/manager_gtk.c` (`L816-827` `on_worker_complete`):**
   - Currently:
     ```c
     if ((cond & (G_IO_ERR | G_IO_HUP | G_IO_NVAL)) ||
         read(fd, &count, sizeof count) != sizeof count) { ... close_now(m); }
     ```
   - **Bug:** A single `EINTR` or spurious `EAGAIN` on `eventfd` read terminates the entire manager window!
   - **Fix:** Retry `read()` while `< 0 && errno == EINTR`; if `< 0 && (errno == EAGAIN || errno == EWOULDBLOCK)`, return `G_SOURCE_CONTINUE` instead of closing!
3. **`d-i/debian/scripts/native/web-apps/engine_wpe.c` (`L1480-1495` `on_control_event`):**
   - Retry `recv()` on `EINTR` in a `do { n = recv(...); } while (n < 0 && errno == EINTR);` loop before checking `EAGAIN`/`EWOULDBLOCK` or quitting the loop.
4. **`d-i/debian/scripts/native/web-apps/manager_main.nim:230-234` & `runtime_main.nim:224-228`:**
   - Emit concise, redacted diagnostic reason (`redactLogLine(exc.msg)`) on unexpected `CatchableError` so operator `journalctl --user` logs reveal the exact failure cause without exposing secrets or URLs.

---

## 2. Objective 2 — Web App Implementations: Coherence, Speed, Performance & Reliability

### 2.1 End-to-End Coherence Audit Findings

*(Confirmed coherent and Forky-only during Pass 2 audit: role packaging in `d-i/debian/tests/test_webapp_role_packages.py`, `labwc-appearance` theme tokens in `fields.json.tmpl`, and AppArmor cross-profile rules in `app-veth.tmpl`, `labwc-session`, `labwc-appearance`, and `desktop-wrappers.tmpl`.)*

| # | Severity | Component & Exact Location | Confirmed Defect / Optimization Gap |
|---|---|---|---|
| **W1** | **CRITICAL** | `d-i/debian/hooks/installer/finish-install.d/99-normalize-finish:616-627` vs `d-i/debian/scripts/desktop/components/user-config.sh:146-148` & `d-i/debian/scripts/native/web-apps/registry_fs.c:127,466` | `user-config.sh` prunes `.local/share/applications` and `.local/share/icons/hicolor/128x128/apps` to keep `0644` projections created by `labwc-webapp seed-defaults`. Then `99-normalize-finish` runs WITHOUT pruning those directories and `chmod`s all 15 seeded `local.webapp.*.desktop` files to `0600`. Because `registry_fs.c` strictly requires `(st_mode & 07777) == 0644`, every subsequent edit/delete/icon/reconcile on predefined web apps fails closed! |
| **W2** | **CRITICAL** | `d-i/debian/scripts/native/application/webapp_supervisor.nim:784,840-842,1039`, `webapp_prepare.nim:200-202`, and `d-i/debian/hooks/target/etc/apparmor.d/desktop/web-apps.tmpl:182,267` | `webapp_supervisor.nim:784` bind-mounts `/etc/localtime` into Bubblewrap, but `L842` hardcodes `TZ=UTC` (and `LANG=C.UTF-8`, `LC_ALL=C.UTF-8`), forcing all web apps (Calendar, Gmail, Chat, Meet, Proton Mail, etc.) to render UTC time instead of the user's real local timezone. Furthermore, `/etc/localtime` symlinks to `/usr/share/zoneinfo/...`, which is MISSING from `web-apps.tmpl` (`labwc-webapp-bwrap`, `labwc-webapp-runtime`, `labwc-webapp-wpe-aux`)! |
| **W3** | **HIGH** | `d-i/debian/scripts/native/web-apps/engine_wpe.c:1231-1240` (`on_load_failed`) | Replaces the live web app with a full error page on EVERY `load-failed` signal—including normal user-aborted navigations (`WEBKIT_NETWORK_ERROR_CANCELLED`) and WebKit policy-interrupted file downloads (`WEBKIT_POLICY_ERROR_FRAME_LOAD_INTERRUPTED_BY_POLICY_CHANGE`)! Clicking a download link or navigating quickly inside an SPA clobbers the live page with a fake error screen! |
| **W4** | **HIGH** | `d-i/debian/scripts/native/web-apps/registry.nim:384-389` (`desktopText`) | Escapes every ASCII space as `\s` (`Name=Gemini\sBusiness`, `Name=Proton\sMail`). Per XDG Desktop Entry Spec, only leading/trailing spaces should be `\s`; internal spaces must remain literal `' '` so Crystal-Dock, Fuzzel, and custom menu parsers never render literal `\s`. |
| **W5** | **HIGH** | `d-i/debian/scripts/native/web-apps/engine_wpe.c:150,156,169,299-318,614-617,1695-1715` | `cfg->autoplay` (`"deny"` vs `"user-gesture"`), `cfg->webassembly`, and `cfg->resizable` are parsed, validated, and serialized over FD 3, but never applied in `webapp_engine_run()`. Additionally `on_create_popup` (`L614-617`) omits `"website-policies"`, so popup windows bypass `WEBKIT_AUTOPLAY_DENY`. |
| **W6** | **HIGH** | `d-i/debian/scripts/native/web-apps/engine_wpe.c:1253-1262` (`on_process_terminated`) | Single WebKit WebProcess crash or memory-pressure termination kills the entire web app immediately (`status = 75`) with zero self-healing recovery. |
| **W7** | **HIGH** | `d-i/debian/scripts/native/application/webapp_supervisor.nim:1149-1155,1189-1201` | When MN2 broker channel (`chanIdx`) disconnects/revokes, supervisor sets `stopRequested = true` without setting non-zero `result`, exiting `0` instead of `75`! Also `consentSock` + `consentChild` simultaneous poll events invoke `finishConsent()` twice (`L1199, L1201`). |
| **W8** | **MEDIUM** | `d-i/debian/scripts/native/web-apps/engine_wpe.c:1100,1723` | `L1723` calls `g_bus_get_sync(G_BUS_TYPE_SESSION, NULL, NULL)` unconditionally at startup even when `cfg->portal_mask == 0` (avoidable startup latency). Meanwhile `on_download_started` (`L1100`) lacks the `!e->bus` null guard present in `on_run_file_chooser:841` and `on_show_notification:1135`, risking a null-bus call during `FileChooser.SaveFile`. |
| **W9** | **MEDIUM** | `d-i/debian/scripts/native/web-apps/manager_model.nim:77-131` & `manager_gtk.c:464-514` | Every `GFileMonitor` event in `instances/` (a web app starting or stopping) triggers a full `list` job that re-opens and re-evaluates EVERY `.lua` file through LuaJIT + re-reads EVERY icon receipt file from disk, even when zero registry files changed! |
| **W10** | **MEDIUM** | `d-i/debian/scripts/desktop/components/core-renderers.sh.tmpl:586-590` & `d-i/debian/hooks/target/usr/local/share/desktop/labwc-help/articles/applications.webapps.json:15` | `write_atomic` in `desktop_enable_waybar_webapps_route` uses a predictable `.tmp` suffix instead of `tempfile.NamedTemporaryFile(dir=target.parent, delete=False)`. Help article `applications.webapps.json:15` falsely tells users to open Web Apps Manager *"from the Waybar Web Apps button"* when `core-renderers.sh.tmpl:595-598` wires it to **right-clicking the Waybar System or Settings button**. |

---

### 2.2 Work Package 2A — Fix Permissions, Timezone/Locale, AppArmor, Desktop Projections & Help Coherence

#### Task 2A.1: Preserve `0644` Web App Projections in `99-normalize-finish` + Self-Heal Mode Drift in `registry.nim`
1. **File:** `d-i/debian/hooks/installer/finish-install.d/99-normalize-finish` (Lines `613-628`):
   - Mirror `user-config.sh:145-148` by pruning `"$target_home/.local/share/applications"` and `"$target_home/.local/share/icons/hicolor/128x128/apps"` in all three `find "$target_home"` passes (`-type d`, `-type f -perm -0100`, `-type f ! -perm -0100`) using BusyBox-compatible `find` syntax:
     ```sh
     find "$target_home" -xdev \( -path "$target_home/.local/share/applications" -o -path "$target_home/.local/share/icons/hicolor/128x128/apps" -o ! -user "$account_uid" \) -prune -o -type d -exec chmod 0700 {} + || ...
     find "$target_home" -xdev \( -path "$target_home/.local/share/applications" -o -path "$target_home/.local/share/icons/hicolor/128x128/apps" -o ! -user "$account_uid" \) -prune -o -type f -perm -0100 -exec chmod 0700 {} + || ...
     find "$target_home" -xdev \( -path "$target_home/.local/share/applications" -o -path "$target_home/.local/share/icons/hicolor/128x128/apps" -o ! -user "$account_uid" \) -prune -o -type f ! -perm -0100 -exec chmod 0600 {} + || ...
     ```
   - Ensure those two directories themselves (if present, regular dirs, owned by `$account_uid`) retain safe directory permissions without touching their `0644` projection files.
2. **Files:** `d-i/debian/scripts/native/web-apps/registry_fs.c` (`L127`, `L466`) & `d-i/debian/scripts/native/web-apps/registry.nim` (`reconcile`, `L708-735`):
   - Add a strictly scoped helper `webapp_heal_projection_mode(int parent, const char *leaf, uint32_t uid)` in `registry_fs.c` (using `openat2` with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV`, `fstat` verifying `S_ISREG`, `st_uid == uid`, `st_nlink == 1`, and `(st_mode & 07777) == 0600`) that performs `fchmod(fd, 0644)` ONLY for owned `local.webapp.*` `.desktop`/`.png` projection files inside `reconcile()` (and before `save()`/`removeRegistration()` projection updates). Never weaken checks on symlinks, hardlinks, foreign UIDs, or group/world-writable modes (`0022`).

#### Task 2A.2: Fix Timezone & Locale Propagation + AppArmor `zoneinfo` Access
1. **File:** `d-i/debian/hooks/target/etc/apparmor.d/desktop/web-apps.tmpl`:
   - In `profile labwc-webapp-bwrap` (`L182`): add `zoneinfo` -> `__INSTALLER_PATH_DIR_USR__/share/{icu,glib-2.0,mime,icons,glvnd,vulkan,wayland,zoneinfo}/{,**} r,`
   - In `profile labwc-webapp-runtime` (`L267`): add `zoneinfo` -> `__INSTALLER_PATH_DIR_USR__/share/{icu,glib-2.0,mime,icons,glvnd,vulkan,wayland,zoneinfo}/{,**} r,`
   - In `profile labwc-webapp-wpe-aux` (`L322-386`): verify `/etc/localtime r,` and `__INSTALLER_PATH_DIR_USR__/share/zoneinfo/{,**} r,` are permitted so WebProcess/NetworkProcess JS `Intl.DateTimeFormat` and `Date` resolve local timezone without AppArmor denials!
   - Also verify minimal locale data read access (`/usr/lib/locale/**` or `abstractions/base` coverage) without widening confinement.
2. **File:** `d-i/debian/scripts/native/application/webapp_prepare.nim` (`L192-203`) & `webapp_supervisor.nim` (`L830-845`, `L1031-1040`):
   - Add strict scalar validators `validLangEnv(v: string): bool` (`^[A-Za-z0-9_.@-]{1,64}$`) and `validTzEnv(v: string): bool` (`^:?[A-Za-z0-9_/+.-]{1,64}$`, rejecting `..`).
   - In `webapp_prepare.nim:200-202`: pass validated session `LANG` (default `"C.UTF-8"`), omit forced `LC_ALL=C.UTF-8`, and forward validated session `TZ` only if explicitly set (do NOT force `TZ=UTC`!).
   - In `webapp_supervisor.nim:840-842` (runtime sandbox env) and `L1039` (consent prompt env): pass validated `LANG` (default `"C.UTF-8"`), do NOT set `TZ=UTC` (so glibc/ICU/WebKit read bind-mounted `/etc/localtime` -> `/usr/share/zoneinfo/...`), and only pass `TZ` if the user session explicitly exported a valid `TZ`.
   - Keep `LANG=C.UTF-8`, `LC_ALL=C.UTF-8`, `TZ=UTC` ONLY on internal `dbus-proxy` (`webapp_supervisor.nim:697`) where deterministic non-localized logs are desired.

#### Task 2A.3: Fix XDG Desktop Entry Space Escaping (`desktopText`) & Stale Help Documentation
1. **File:** `d-i/debian/scripts/native/web-apps/registry.nim` (`L384-389`):
   ```nim
   proc desktopText(text: string): string =
     # XDG Desktop Entry escaping: escape backslashes, control chars, and
     # leading/trailing spaces only; keep internal spaces literal so Crystal-Dock,
     # Fuzzel, and custom menu parsers render readable names.
     result = newStringOfCap(text.len)
     for i, c in text:
       case c
       of '\\': result.add("\\\\")
       of '\n': result.add("\\n")
       of '\r': result.add("\\r")
       of '\t': result.add("\\t")
       of ' ':
         if i == 0 or i == text.high: result.add("\\s")
         else: result.add(' ')
       else: result.add(c)
   ```
2. **File:** `d-i/debian/hooks/target/usr/local/share/desktop/labwc-help/articles/applications.webapps.json` (`L15`):
   - Update `"from the Waybar Web Apps button"` to accurately describe the actual Waybar route wired by `core-renderers.sh.tmpl:595-598`: `"by right-clicking the Waybar System or Settings button"` (alongside `labwc-webapp-manager --toggle`).

---

### 2.3 Work Package 2B — Wire Unapplied `EngineConfig` Policies, Load/Download Reliability, Bounded Self-Healing & Manager Performance

#### Task 2B.1: Wire `autoplay` (Main + Popups), `webassembly`, and `resizable` in `engine_wpe.c`
- **File:** `d-i/debian/scripts/native/web-apps/engine_wpe.c`
  1. **`autoplay` on both main view and popups (`Engine` struct, `L614-617`, `L1695-1706`):**
     - Store `WebKitWebsitePolicies *policies;` on `Engine` (created via `webkit_website_policies_new_with_policies("autoplay", (g_strcmp0(cfg->autoplay, "deny") == 0) ? WEBKIT_AUTOPLAY_DENY : WEBKIT_AUTOPLAY_ALLOW_WITHOUT_SOUND, NULL);`, keeping `webkit_settings_set_media_playback_requires_user_gesture(settings, TRUE)` so audible autoplay always requires a user gesture while `"deny"` blocks even muted autoplay; unref via `g_clear_object(&e.policies)` on teardown).
     - Pass `"website-policies", e.policies` to BOTH the main `g_object_new(WEBKIT_TYPE_WEB_VIEW, ...)` (`L1695-1706`) AND `on_create_popup` (`L614-617`) so popups inherit the exact same autoplay policy.
  2. **`webassembly` (`L299-318` `apply_webkit_features`):**
     - Extend `apply_webkit_features(settings, cfg->webgpu, cfg->service_workers, cfg->webassembly)`: inspect `WebKitFeature` identifiers in `webkit_settings_get_all_features()` for WebAssembly toggles (`"WebAssembly"` / `"JavaScriptWebAssembly"` if exposed by WPE WebKit 2.54) and apply `cfg->webassembly`. If the installed WPE WebKit 2.54 build does not expose a runtime `WebKitFeature` toggle for WebAssembly, emit `"webassembly_enforced":true|false` honestly in the `ready` frame so diagnostics accurately reflect runtime enforcement.
  3. **`resizable` (`L1264-1272`, `L1711-1715`):**
     - When `cfg->resizable == 0`, enforce fixed window dimensions in `on_view_resized` (call `wpe_toplevel_resize(e->top, e->cfg->width, e->cfg->height)` only when non-maximized/non-fullscreen and dimensions differ, with a re-entrancy guard to prevent resize loops) and do not overwrite `last_width`/`last_height`.

#### Task 2B.2: Fix Benign `on_load_failed` Clobbering, `on_download_started` Bus Guard & WebProcess Self-Healing in `engine_wpe.c`
- **File:** `d-i/debian/scripts/native/web-apps/engine_wpe.c`
  1. **Ignore benign cancellations/policy handoffs in `on_load_failed` (`L1231-1240`):**
     ```c
     if (err && (g_error_matches(err, WEBKIT_NETWORK_ERROR, WEBKIT_NETWORK_ERROR_CANCELLED) ||
                 g_error_matches(err, WEBKIT_POLICY_ERROR,
                                 WEBKIT_POLICY_ERROR_FRAME_LOAD_INTERRUPTED_BY_POLICY_CHANGE))) {
         return TRUE;
     }
     ```
     Preventing normal download triggers (`decide-policy` converting navigation into download) and rapid SPA/link cancellations from replacing the active web app with an error screen!
  2. **Add `!e->bus` guard in `on_download_started` (`L1100`) & lazy D-Bus connection (`L1723`):**
     - At `L1723`, only open `GDBusConnection *bus` when `cfg->portal_mask != 0`:
       ```c
       g_autoptr(GDBusConnection) bus = (cfg->portal_mask != 0)
           ? g_bus_get_sync(G_BUS_TYPE_SESSION, NULL, NULL)
           : NULL;
       ```
     - At `L1100` (`on_download_started`), add `!e->bus ||` to the fail-closed check alongside `!(e->cfg->portal_mask & PORTAL_BIT_FILE_CHOOSER)` (matching `on_run_file_chooser:841` and `on_show_notification:1135`).
  3. **Bounded WebProcess Crash Self-Healing (`Engine` struct, `L1253-1262` `on_process_terminated`):**
     - Add `int64_t crash_window_start_us; int crash_count;` to `Engine`.
     - Keep existing popup handling (`if (view != e->view) { close_popup_view(view, e); return; }`).
     - If `reason == WEBKIT_WEB_PROCESS_TERMINATED_BY_API`, exit cleanly (`e->status = 0; g_main_loop_quit(e->loop); return;`).
     - For `WEBKIT_WEB_PROCESS_CRASHED` or `WEBKIT_WEB_PROCESS_EXCEEDED_MEMORY_LIMIT`:
       - Using monotonic clock `g_get_monotonic_time()`: if `e->crash_window_start_us == 0` or `(now - e->crash_window_start_us) > 30 * G_USEC_PER_SEC`, reset `e->crash_window_start_us = now; e->crash_count = 0;`.
       - Increment `e->crash_count`.
       - If `e->crash_count <= 2`: cancel pending consent, set transient title `"Recovering…"`, emit `{"v":1,"op":"webprocess-recovered","count":<n>}` on control channel, and reload the current admitted URI (or `cfg->initial_uri` if current URI is empty/unadmitted) via `webkit_web_view_load_uri(e->view, target_uri)`.
       - If `e->crash_count > 2` (crash loop): fail closed with `e->status = 75; g_main_loop_quit(e->loop);`.

#### Task 2B.3: Supervisor Exit Integrity, Manager LuaJIT Cache & Atomic Waybar Patching
1. **`d-i/debian/scripts/native/application/webapp_supervisor.nim` (`L1149-1155`, `L1189-1201`):**
   - On `chanIdx` disconnect/revocation (`L1149-1155`): set `result = 75` before setting `stopRequested = true` so broker loss is never reported as exit `0`.
   - Guard `L1189-1201` (`consentSockIdx` and `consentPidIdx`) with `if consentSock >= 3 or consentChild.pid > 1:` so simultaneous close+exit never double-calls `finishConsent()`.
2. **`d-i/debian/scripts/native/web-apps/manager_model.nim` (`L77-131`):**
   - Add a per-worker-thread parsed record cache keyed by `id -> (dev, ino, mtimeSec, mtimeNsec, size, WebRecord, error)` and icon receipt cache keyed by `id -> (dev, ino, mtimeSec, mtimeNsec, size, iconRev)`.
   - On `list` refreshes (especially those triggered by `instances/` socket changes when launching/closing a web app), stat each `.lua` / `.receipt` file first (`fstatat` / `stat`) and reuse cached `WebRecord` + `iconRev` whenever `(dev, ino, mtime, size)` are unchanged, skipping LuaJIT re-evaluation for untouched registrations! Invalidate entries on any `save`/`remove`/`import`/`seed`/`icon` mutation.
3. **`d-i/debian/scripts/desktop/components/core-renderers.sh.tmpl` (`L586-590`):**
   - Replace fixed `target.with_suffix(".tmp")` in `write_atomic` with `tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=target.parent, prefix=".waybar-", suffix=".tmp", delete=False)` + `os.chmod(..., 0o644)` + `os.replace(...)` with `try/except` unlink on failure.

---

## 3. Objective 3 — USB Artifact Snapshots & Restore Wiring: Complete End-to-End `d-i` Audit & Fix Plan

### 3.1 Exact End-to-End Audit of Current Snapshot & Restore Wiring

**Where it currently runs:**
- **Profile settings** (`d-i/debian/hosts/profiles/{desktop,server,templates}/*.env`, validated in `d-i/debian/scripts/common/modules/profiles.sh:73-86`):
  - `USB_ARTIFACT_PART='3'` (defined in `shared.env`)
  - `USB_ARTIFACT_SNAPSHOT_ENABLE='false'` (`true` | `false`)
  - `USB_ARTIFACT_SNAPSHOT_MODE='snapshot'` (`snapshot` | `restore`)
  - `USB_ARTIFACT_SNAPSHOT_PATH='preseed/<desktop|server>/snapshot/<profile>'`
- **Snapshot capture hook:** `d-i/debian/hooks/installer/finish-install.d/94zz-40-usb-snapshot` (staged by `d-i/debian/hooks/installer/d-i/early.sh:141` after `94zz-10-normalize-finish`, `94zz-20-normalize-apt`, `94zz-30-custom-apt`, and before `94zz-90-usb-artifacts-cleanup`, `94zz-99-archive-logs`, `95umount`, `99reboot`). Calls `installer_usb_snapshot_capture` in `d-i/debian/scripts/common/modules/usb-artifacts.sh:877-1131`.
- **Restore trigger:** `d-i/debian/hooks/installer/partman/finish.d/99-storage-layout.sh:1245-1248` (Btrfs) and `L1645-1648` (F2FS) — immediately after partitioning, formatting, mounting, and writing fresh `/target/etc/fstab*`. Calls `installer_usb_snapshot_try_restore` in `usb-artifacts.sh:1144-1359`.
- **Phase skipping & finalization:** `d-i/debian/scripts/preseed/guard-hook.sh:105-142` checks `$LC_STATE/usb-snapshot.restored`, skips `bootstrap-base`, `apt-setup-udeb`, `pkgsel`, `07preseed` (`late_command`), and custom APT/GPU cleanup hooks, and invokes `installer_usb_snapshot_finalize_restored_target` (`usb-artifacts.sh:1435-1675`) during `hook-component-grub-installer.postinst`.
- **Verified Compatible Downstream Stages (Pass 2 Audit):** Secure Boot LUKS fresh-disk formatting (`grub.sh:1189` `finalize_target_secure_boot_mok_reset` + `grub.sh:1500-1575` `open_luks_mapping_with_passphrase`) and first-boot services (`d-i/debian/scripts/firstboot/{02-collect.sh.tmpl,03-network.sh,05-cleanup.sh}`) operate cleanly on restored targets once Showstoppers S1–S7 below are fixed.

### 3.2 Confirmed Showstopper Bugs & Optimizations

| # | Severity | File & Line | Confirmed Defect |
|---|---|---|---|
| **S1** | **SHOWSTOPPER (100% crash on every restore)** | `d-i/debian/scripts/common/modules/usb-artifacts.sh:1600-1605` + `d-i/debian/scripts/late/core.sh:492-502` | `installer_usb_snapshot_finalize_restored_target()` sources `core.sh` (`L1598`) and immediately calls `late_command_require_class_policy_env` (`L1601`), which calls `installer_fatal` because `class-policy.env` is only created by `pre-pkgsel.d/50-class-plan.sh` (inside `pkgsel`, which was intentionally skipped on restore!). **Every restore aborts here.** |
| **S2** | **SHOWSTOPPER (100% crash on LUKS2 restore)** | `d-i/debian/scripts/common/modules/usb-artifacts.sh:1584-1585` + `d-i/debian/scripts/late/crypto.sh:89-93,128-147` + `d-i/debian/scripts/firstboot/assets/var/lib/tpm2-enrollment/config.env.tmpl:2-10` + `d-i/debian/hooks/target/usr/local/libexec/common/tpm2-policy-check:80` | `usb-artifacts.sh` runs `scripts/late/crypto.sh`, which calls `installer_profile_batch_begin` (silent no-op because `BOOTSTRAP_PREPARED_SOURCE_ROOT` is unset when `00rendertarget` is skipped, leaving stale `ROOT_LUKS_UUID` / `HOME_LUKS_UUID` / `PRIMARY_USER` in `/var/lib/tpm2-enrollment/config.env` and stale `TPM2_CRYPTROOT_UUID` in `/etc/tpm2-cryptroot.conf`) AND calls `installer_run_target_setup scripts/late/crypto-bootstrap.py.tmpl` (crashes because `BOOTSTRAP_PREPARED_SOURCE_ROOT` does not exist!). |
| **S3** | **SHOWSTOPPER (corrupt/empty restore passes silently)** | `d-i/debian/scripts/common/modules/usb-artifacts.sh:841,1207-1225,1237,1322` | `try_restore` never pre-validates required archives/streams (`@.btrfs*`, `root.tar*`, `boot.tar*`) or d-i decompressor availability (`zstd`/`gzip`) BEFORE unmounting `/target` and deleting subvolumes. Worse, `usb_snapshot_tar_restore` (`L841`) and `usb_recv_btrfs_group` (`L1237`) return `0` when an archive is missing, writing `usb-snapshot.restored` on an EMPTY `/target`! |
| **S4** | **SHOWSTOPPER (stock `finish-install.d` hooks clobber restored OS)** | `d-i/debian/scripts/preseed/guard-hook.sh:108-141` | `guard-hook.sh` only skips custom finish hooks (`07preseed`, `09-cuda`, `10-nvidia`, `94zz-20/30/40`), letting stock d-i `finish-install.d` hooks (`05localechooser`, `06user-setup`, `10apt-cdrom-setup`, `55netcfg-copy-config`, `90base-installer`) execute against the restored system—clobbering `/etc/network/interfaces`, `/etc/apt/sources.list`, and user accounts! |
| **S5** | **HIGH (Timeshift broken after Btrfs restore)** | `d-i/debian/scripts/common/modules/usb-artifacts.sh:1435-1675` + `d-i/debian/scripts/common/timeshift.sh:34-48` | `/target/etc/timeshift/timeshift.json` still contains the **old disk's** `backup_device_uuid` (and `parent_device_uuid` for LUKS2) from the snapshot source machine! Timeshift and `grub-btrfs-refresh` fail on the restored system until rebound to the new root Btrfs UUID. |
| **S6** | **HIGH (F2FS BusyBox `tar` PAX incompatibility)** | `d-i/debian/scripts/common/modules/usb-artifacts.sh:808-810` | `usb_snapshot_tar_capture` `di-safe` mode emits `--format=pax` for F2FS `/`, which BusyBox `tar` in d-i may reject or unpack into stray `PaxHeaders.*` directories. Since `root.xattrs.json` already captures xattrs/ACLs/capabilities/inode flags separately, `di-safe` MUST use `--format=gnu`. |
| **S7** | **HIGH (Btrfs live device capture & ZRAM/runtime env in restore)** | `d-i/debian/scripts/common/modules/usb-artifacts.sh:1282-1286,1591-1615` | (a) Btrfs restore unmounts `/target` BEFORE resolving live mount sources (`usb_snapshot_mount_source`), unlike capture (`L1033-1038`). (b) Finalize fetches `runtime-common.sh`/`runtime.sh`/`account-runtime.sh` (`L1591-1593`) without sourcing them, and never clears stale snapshot-source `/var/lib/installer-state/*` or `/etc/initramfs-tools/conf.d/resume`! |
| **S8** | **MEDIUM (Capture performance, single-copy warning, CPU ISA guard & docs)** | `d-i/debian/scripts/common/modules/usb-artifacts.sh:643-660,968-981,1092-1105`, `d-i/debian/hosts/README.md:252` | (a) `usb_snapshot_f2fs_xattrs_capture` (`L643-660`) calls `os.lstat(cpath)` on every entry instead of `child.is_symlink()` + `child.stat(follow_symlinks=False)` on `os.scandir` `DirEntry` (~33% redundant stat syscalls across hundreds of thousands of F2FS inodes). (b) `L971` logs `installer_info` instead of `installer_warn` before destructive single-copy `rm -rf "$dest"` when USB partition 3 only fits one copy. (c) `snapshot.meta` does not record `CPU_ISA_FLAGS` to guard against restoring `-march=native` binaries onto an incompatible older CPU. (d) `hosts/README.md:252` falsely states `/var/log/journal` is tarred. |

---

### 3.3 Work Package 3A — Harden Snapshot Capture, Performance & Pre-Flight Restore Validation (`usb-artifacts.sh`)

#### Task 3A.1: Fix F2FS `di-safe` Tar Format, Capture Speed, Single-Copy Warning & Metadata
- **File:** `d-i/debian/scripts/common/modules/usb-artifacts.sh`
  1. **Line `643-660` (`usb_snapshot_f2fs_xattrs_capture` performance):**
     Replace `st = os.lstat(cpath)` + `stat.S_ISLNK(st.st_mode)` with `DirEntry` fast-path methods (which use `d_type` on F2FS and cache stat structs without redundant path walks):
     ```python
     for child in children:
         cpath = child.path
         if root == '/' and cpath in skip_dirs:
             continue
         try:
             if child.is_symlink():
                 continue
             st = child.stat(follow_symlinks=False)
         except OSError:
             continue
         if st.st_dev != root_dev:
             continue
         item = inspect(cpath, st)
         if item is not None:
             entries.append(item)
         if stat.S_ISDIR(st.st_mode):
             stack.append(cpath)
     ```
  2. **Line `808-810` (`usb_snapshot_tar_capture` `di-safe` branch):**
     Change `--format=pax` to `--format=gnu` (`chroot "$target_dir" /usr/bin/tar --format=gnu --numeric-owner --one-file-system -cf - -C "$inside_dir" "$@" .`). Keep `--format=pax` ONLY in `mode=full` (always extracted by target GNU `tar`, never BusyBox `tar`).
  3. **Lines `834-875` (`usb_snapshot_tar_restore`):**
     Add a `required` argument (or explicit `usb_snapshot_tar_restore_required` vs optional): when `required=true` (used for F2FS `/`, `/boot`, and `HAS_HOME_PART=true` `/home`; and Btrfs `/boot`), a missing archive MUST return `1` rather than `0`.
  4. **Lines `968-981` (single-copy `replace_in_place` warning):**
     Change `L971` from `installer_info` to `installer_warn` explicitly stating that prior `$dest` is being removed before capture because USB partition 3 only fits one copy (while preserving atomic `.staging.$$` -> `.prev.$$` rotation whenever two copies fit).
  5. **Lines `1091-1105` (`snapshot.meta`):**
     Keep `FORMAT=2` and all existing fields (`FAMILY`, `PROFILE`, `SUITE`, `ARCH`, `ROOT_COMPRESS`, `PART_COMPRESS`, `HAS_HOME_PART`, `HAS_POOL_PART`, `SYNCTHING_SUBVOL`, `CREATED_UTC`), and additionally record `HAS_DATA_PART`, `HAS_VAR_TMP_PART`, `CRYPTO_LUKS2_ROOT`, `CRYPTO_LUKS2_HOME`, and `CPU_ISA_FLAGS` (portable feature summary from `/proc/cpuinfo`, e.g., `avx512`/`avx2`/`sse4_2`/`baseline`, derived strictly via `awk` without external tools).
  6. **File:** `d-i/debian/hooks/installer/finish-install.d/94zz-40-usb-snapshot` (`L24-36`):
     - Confirm exact behavior: when `USB_ARTIFACT_SNAPSHOT_ENABLE='true'` and `USB_ARTIFACT_SNAPSHOT_MODE='snapshot'` (and `$state/usb-snapshot.restored` does not exist), run `installer_usb_snapshot_capture` non-fatally (warning + `exit 0` on failure).
     - Add an `installer_info` message when skipped (distinguishing `enable=false`, `mode=restore`, or `already_restored`) so installer logs make snapshot execution completely auditable.

#### Task 3A.2: Add Strict Pre-Flight Verification & Post-Restore Integrity Check to `installer_usb_snapshot_try_restore`
- **File:** `d-i/debian/scripts/common/modules/usb-artifacts.sh` (`L1144-1359`)
  1. **Add `usb_snapshot_validate_restorable()` (runs BEFORE touching `/target` or unmounting anything):**
     - Require regular non-symlink `$snap_dir/snapshot.ready` and `$snap_dir/snapshot.meta`.
     - Verify `FORMAT=2`, `FAMILY=$family`, `SUITE` match (when known), and `ARCH` match (`amd64`).
     - Verify `ROOT_COMPRESS` decompressor exists in d-i (`zstd` -> `command -v zstd`, `gz` -> `command -v gzip`, `none` -> always OK). If missing, log warning and return `1` (graceful fallback to normal install).
     - Verify required archives/streams exist and are non-empty (`-s`):
       - **Btrfs:** `btrfs/root/@.btrfs{.zst,.gz,}`, `btrfs/home/@home.btrfs{.zst,.gz,}`, `btrfs/opt/@opt.btrfs{.zst,.gz,}`, and `partitions/boot.tar{.zst,.gz,}`.
       - **F2FS:** `partitions/root.tar{.zst,.gz,}`, `partitions/boot.tar{.zst,.gz,}`, and if `HAS_HOME_PART=true` -> `partitions/home.tar{.zst,.gz,}`.
     - If `CPU_ISA_FLAGS` is recorded in `snapshot.meta` and the current target CPU lacks a required ISA level (e.g., snapshot has `avx2` or `avx512` and current CPU lacks it), log a clear warning and return `1` (graceful fallback to normal install rather than booting into `SIGILL`!).
     - If `usb_snapshot_validate_restorable` returns non-zero: log `installer_warn "USB snapshot at ${snap_rel} cannot be restored (...); falling back to normal installation"`, unmount USB cleanly, and **`exit 0` WITHOUT writing `$state/usb-snapshot.restored`**.
  2. **Btrfs live device capture BEFORE unmount (`L1282-1286`):**
     Capture `live_root_dev=$(usb_snapshot_mount_source "$target")`, `live_home_dev=$(usb_snapshot_mount_source "$target${DIR_HOME:-/home}")`, `live_opt_dev=$(usb_snapshot_mount_source "$target${DIR_OPT:-/opt}")` (falling back to `DEV_PART_ROOT` / `DEV_PART_HOME` / `DEV_PART_OPT`) **before** calling `usb_snapshot_unmount_tree "$target"`, and pass those resolved live devices to `usb_recv_btrfs_group`!
  3. **Require non-zero stream count in `usb_recv_btrfs_group` (`L1233-1280`):**
     Track `received_count=0`; for required groups (`root`, `home`, `opt`), fail (`return 1`) if `received_count -eq 0` (and for `root`, fail if `@` was not received).
  4. **Post-restore OS sanity verification (`L1346-1354`):**
     Before writing `$state/usb-snapshot.restored`, assert:
     - `[ -x "$target/bin/sh" ] && [ -d "$target/etc" ] && [ -f "$target/etc/fstab" ]`
     - `[ -x "$target/usr/sbin/grub-install" ] || [ -x "$target/sbin/init" ] || [ -x "$target/lib/systemd/systemd" ]`
     If sanity check fails, fail loudly (since `/target` was already mutated).

---

### 3.4 Work Package 3B — Fix `guard-hook.sh` Phase Skipping & `installer_usb_snapshot_finalize_restored_target`

#### Task 3B.1: Expand Stock `finish-install.d` Skips in `guard-hook.sh`
- **File:** `d-i/debian/scripts/preseed/guard-hook.sh` (`L105-142`)
- When `[ -f "$LC_STATE/usb-snapshot.restored" ] && [ ! -L "$LC_STATE/usb-snapshot.restored" ]`:
  - **Keep skipping d-i components:**
    - `hook-component-bootstrap-base.postinst`
    - `hook-component-apt-setup-udeb.postinst`
    - `hook-component-pkgsel.postinst`
  - **Keep skipping `late_command` (`hook-finish-07preseed`)** and writing `: >"$LC_STATE/late.done"`.
  - **Expand skipped `finish-install.d` hooks (`L122`) to include stock d-i hooks that clobber restored systems:**
    ```sh
    hook-finish-05localechooser|hook-finish-06user-setup|hook-finish-09-cuda-legacy-cleanup|hook-finish-10-nvidia-legacy-cleanup|hook-finish-10apt-cdrom-setup|hook-finish-55netcfg-copy-config|hook-finish-90base-installer|hook-finish-94zz-20-normalize-apt|hook-finish-94zz-30-custom-apt|hook-finish-94zz-40-usb-snapshot)
      printf '[usb-snapshot] skipping %s on restored target\n' "$id" >&2
      installer_lifecycle_complete
      trap - 0
      exit 0
      ;;
    ```
  - **Keep active on restore:**
    - `hook-component-grub-installer.postinst` -> runs `installer_usb_snapshot_finalize_restored_target`
    - `hook-finish-00-installer-guard`
    - `hook-finish-94zz-10-normalize-finish` (with Task 2A.1 web-app projection pruning!)
    - `hook-finish-94zz-90-usb-artifacts-cleanup` (wipes staged RAM USB secrets!)
    - `hook-finish-94zz-99-archive-logs` (archives restore logs!)
    - `hook-finish-95umount`
    - `hook-finish-99reboot` (verifies all `.done` markers and exits with reboot sentinel `11`!)

#### Task 3B.2: Fix ALL Showstoppers in `installer_usb_snapshot_finalize_restored_target` (`usb-artifacts.sh:1435-1675`)
- **File:** `d-i/debian/scripts/common/modules/usb-artifacts.sh`
  1. **Fix Bug S1 — Replace Unconditional `late_command_require_class_policy_env` (`L1600-1605`):**
     ```sh
     policy_env_path=
     if command -v installer_class_policy_env_path >/dev/null 2>&1; then
       policy_env_path=$(installer_class_policy_env_path 2>/dev/null || true)
     fi
     if [ -n "$policy_env_path" ] && [ -r "$policy_env_path" ] &&
        command -v late_command_require_class_policy_env >/dev/null 2>&1; then
       late_command_require_class_policy_env
     elif command -v late_command_set_grub_arch_policy >/dev/null 2>&1; then
       INSTALLER_ARCH_CLASS=${INSTALLER_ARCH_CLASS:-$(installer_selected_class_for_purpose arch 2>/dev/null || printf 'amd64\n')}
       export INSTALLER_ARCH_CLASS
       late_command_set_grub_arch_policy
     fi
     ```
  2. **Fix Bug S2 — Self-Contained `BOOTSTRAP_PREPARED_SOURCE_ROOT`-Free LUKS2 Rebind (`L1584-1585`):**
     Replace raw `/bin/sh -eu "$fin_work/crypto.sh"` with `usb_snapshot_rebind_luks2_target()` that:
     - Immediately returns `0` when `${CRYPTO_LUKS2_ROOT:-false}` != `true` AND `${CRYPTO_LUKS2_HOME:-false}` != `true`.
     - When LUKS2 is enabled:
       - Verifies selected disk identity receipt (`FILE_INSTALLER_SELECTED_DISK_IDENTITY`) via `detect-disk.sh`.
       - Reads the new root/home LUKS UUIDs (`cryptsetup luksUUID`) via inherited FDs (`5<"$DEV_PART_ROOT"`, `6<"$DEV_PART_HOME"`), matching `crypto.sh:53-78`.
       - Rewrites `$target/etc/crypttab` managed root/home rows with the new LUKS UUIDs (`0600` atomic temp-file swap).
       - Atomically rebinds `TPM2_CRYPTROOT_UUID` in `$target${FILE_TPM2_CRYPTROOT_CONFIG:-/etc/tpm2-cryptroot.conf}` (if present), AND atomically rebinds **`ROOT_LUKS_UUID`**, **`HOME_LUKS_UUID`**, and **`PRIMARY_USER`** (the exact verified keys from `d-i/debian/scripts/firstboot/assets/var/lib/tpm2-enrollment/config.env.tmpl:2-10` and `d-i/debian/hooks/target/usr/local/libexec/common/tpm2-policy-check:80`) in `$target${FILE_CRYPTO_STATE_CONFIG:-/var/lib/tpm2-enrollment/config.env}` (if present) using `usb_snapshot_rebind_shell_var`.
       - Fetches and renders `scripts/late/crypto-bootstrap.py.tmpl` via `bootstrap_fetch_seed_file` directly into a private `0700` temp directory under `$target/tmp` (with `trap` cleanup) — zero dependency on `BOOTSTRAP_PREPARED_SOURCE_ROOT` — and runs temporary TPM2 bootstrap enrollment inside target chroot!
       - Writes `$target${FILE_CRYPTO_PENDING}` (`0600`) and wipes `$state/crypto-bootstrap.key` and `$state/crypto.answers.cfg`.
  3. **Fix Bug S5 — Rebind `/etc/timeshift/timeshift.json` UUIDs + Refresh `grub-btrfs` on Btrfs Restores:**
     Add `usb_snapshot_rebind_timeshift_target()` inside `installer_usb_snapshot_finalize_restored_target`:
     - If `[ "$STORAGE_FAMILY" = btrfs ]` and `[ -f "$target${FILE_TIMESHIFT_CONFIG:-/etc/timeshift/timeshift.json}" ]` and `[ ! -L ... ]`:
       - Resolve new root Btrfs filesystem device (`installer_filesystem_device "$DEV_PART_ROOT"`) and its UUID (`blkid -s UUID -o value`).
       - If `CRYPTO_LUKS2_ROOT=true`, resolve new parent LUKS UUID (`blkid -s UUID -o value "$DEV_PART_ROOT"`), else `""`.
       - Atomically update `"backup_device_uuid"` and `"parent_device_uuid"` in `/target/etc/timeshift/timeshift.json` via `chroot "$target" /usr/bin/python3 -I -B` (preserving mode `0600` and all other JSON settings cleanly via temp-file + `os.replace`).
       - If `[ -x "$target${FILE_GRUB_BTRFS_REFRESH_HELPER:-/usr/local/libexec/grub-btrfs-refresh}" ]`, invoke it via `attempt_in_target` after GRUB config update to refresh the Btrfs snapshot menu.
  4. **Fix Bug S7 — Fresh-Install Hygiene & Runtime Variable Sourcing (`L1553-1616`):**
     - Clear cloned/stale installer and per-machine artifacts on restored target before finalization:
       - Remove stale `/target/var/lib/installer-state/installer.log`, `syslog`, `selected-disk.identity` (re-created cleanly by `94zz-99-archive-logs`).
       - Ensure `/target/etc/initramfs-tools/conf.d/resume` contains `RESUME=none` (matching ephemeral encrypted swap policy so initramfs never waits 30s on boot for an old swap UUID!).
       - Remove stale `/target/var/lib/dhcp/*`, `/target/var/lib/systemd/timesync/clock` (if present), `/target/var/lib/dbus/machine-id` (already recreated as symlink to `/etc/machine-id`).
     - Ensure `ZRAM_BACKING_RAW_DEVICE` and `SWAP_FALLBACK_RAW_DEVICE` are verified/populated before `rebind_target_personal_storage` (`L1609-1615`) by sourcing `$TMP_ENV_DIR/runtime-common.sh` and `$TMP_ENV_DIR/runtime.sh` if unset (or verifying `runtime.env` set them cleanly), and handle profiles without raw ZRAM/swap partitions cleanly without unbound-variable crashes.
     - Ensure `99-normalize-finish` (`94zz-10-normalize-finish`) runs cleanly on restored targets when `ACCOUNT_ENV` / `HOST_ENV` are loaded.
  5. **Update Documentation (`d-i/debian/hosts/README.md:247-276`):**
     - Remove the stale mention of `/var/log/journal` being archived into the snapshot (document accurately that `/var/log/journal` is excluded from capture and recreated empty `2755` on restore).
     - Document the complete fresh-install finalization steps (machine-id, hostname/hosts, SSH host keys, entropy/NM/Tailscale/CrowdSec state, LUKS2 crypttab/TPM2 rebind, Timeshift UUID rebind, ZRAM/swap PARTUUID rebind, Secure Boot signing/MOK, initramfs rebuild, GRUB/EFI reinstall, `update-grub`, and CPU ISA compatibility preflight).

---

## 4. Work Package 4 — Test & Fixture Alignment (`AGENTS.md` Mandatory Closure)

Align all affected test suites and contract fixtures under `d-i/debian/tests/`, `d-i/debian/scripts/native/web-apps/`, and `tools/tests/` to the authoritative refactored production code (without weakening any security or invariant assertions):

1. **`d-i/debian/tests/test_usb_artifact_snapshots.py`:**
   - Assert `usb_snapshot_validate_restorable` preflight validation (missing archive / missing decompressor / ISA mismatch fallback without touching `/target`).
   - Assert `--format=gnu` in `usb_snapshot_tar_capture` `di-safe` path (never `--format=pax` for BusyBox d-i extraction).
   - Assert `usb_snapshot_f2fs_xattrs_capture` uses `child.is_symlink()` and `child.stat(follow_symlinks=False)` instead of `os.lstat(cpath)`, and single-copy `replace_in_place` emits `installer_warn`.
   - Assert `installer_usb_snapshot_finalize_restored_target` guards `late_command_require_class_policy_env` on file readability, invokes `usb_snapshot_rebind_luks2_target` (updating `ROOT_LUKS_UUID`, `HOME_LUKS_UUID`, and `PRIMARY_USER` in `/var/lib/tpm2-enrollment/config.env` without requiring `BOOTSTRAP_PREPARED_SOURCE_ROOT`), invokes `usb_snapshot_rebind_timeshift_target`, writes `RESUME=none`, and captures live Btrfs mount sources before unmount.
   - Assert `guard-hook.sh` skips stock `finish-install.d` hooks (`hook-finish-05localechooser`, `hook-finish-06user-setup`, `hook-finish-10apt-cdrom-setup`, `hook-finish-55netcfg-copy-config`, `hook-finish-90base-installer`) on restored targets while preserving `94zz-10-normalize-finish`, `94zz-90-usb-artifacts-cleanup`, `94zz-99-archive-logs`, `95umount`, and `99reboot`.
   - Assert `finish-install.d/99-normalize-finish` prunes `.local/share/applications` and `.local/share/icons/hicolor/128x128/apps`.
2. **`d-i/debian/tests/test_webapp_contracts.py` & `d-i/debian/scripts/native/web-apps/contract_fixture.nim`:**
   - In `contract_fixture.nim` (`L28-40`): add a `webappSelfTest()` assertion verifying `desktopText()` preserves internal spaces (`Name=Project Mail\n`) while escaping leading/trailing spaces (`\s`).
   - In `test_webapp_contracts.py`:
     - Assert `zoneinfo` is permitted in `web-apps.tmpl` (`labwc-webapp-bwrap`, `labwc-webapp-runtime`, `labwc-webapp-wpe-aux`).
     - Assert `webapp_supervisor.nim` does NOT hardcode `TZ=UTC` in runtime/consent sandbox env, reuses pre-allocated poll sequences, and returns non-zero (`75`) on broker channel loss.
     - Assert `registry.nim` `desktopText` keeps internal spaces literal while escaping leading/trailing spaces and control chars, and `reconcile` self-heals `0600 -> 0644` owned projection mode drift.
     - Assert `engine_wpe.c` wires `WEBKIT_AUTOPLAY_DENY` via `WebKitWebsitePolicies` on BOTH main view and `on_create_popup`, ignores `WEBKIT_NETWORK_ERROR_CANCELLED` & `WEBKIT_POLICY_ERROR_FRAME_LOAD_INTERRUPTED_BY_POLICY_CHANGE` in `on_load_failed`, guards `!e->bus` in `on_download_started`, implements bounded WebProcess crash self-healing, skips `g_bus_get_sync` when `portal_mask == 0`, and retries `EINTR` on `recv()`.
     - Assert `manager_gtk.c` retries `EINTR` / ignores `EAGAIN` in `on_worker_complete`.
     - Assert `runtime_main.nim` uses zero-copy `withValue` in `permissionCb`.
     - Assert `applications.webapps.json` reflects right-clicking the Waybar System or Settings button rather than a non-existent Waybar Web Apps button.
3. **`d-i/debian/tests/test_appearance_native_candidates_20261206.py` & `tools/tests/test_manual_nim_compile.py` (audit & update if needed):**
   - Check if any assertion matches old `gtk_editor.nim:259`, `palette_css.nim:53-59`, `build-waybar-run.py` (`native_tuning`, global `--as-needed`, `-fno-plt`), or supervisor `sleep()`/`nanosleep()` cleanup snippets; align strictly to the updated production code.

---

## 5. Scoped Agent Verification & Operator Acceptance Checklist

### 5.1 Agent-Allowed Syntax-Only Verification (Run Before Completing Task — ZERO Git / Build / Test Commands)
1. `sh -n` on every modified `.sh` and `finish-install.d` / `guard-hook.sh` file:
   - `d-i/debian/scripts/common/modules/usb-artifacts.sh`
   - `d-i/debian/hooks/installer/finish-install.d/94zz-40-usb-snapshot`
   - `d-i/debian/hooks/installer/finish-install.d/99-normalize-finish`
   - `d-i/debian/scripts/preseed/guard-hook.sh`
2. `python3 -m py_compile` on every modified `.py` file:
   - `d-i/debian/scripts/native/build-waybar-run.py`
   - `d-i/debian/tests/test_usb_artifact_snapshots.py`
   - `d-i/debian/tests/test_webapp_contracts.py`
   - Any other modified test files.
3. Validate JSON syntax on `d-i/debian/hooks/target/usr/local/share/desktop/labwc-help/articles/applications.webapps.json` (`python3 -m json.tool`).
4. Run `preseed-tools/scripts/source_check.py <changed-files>` (if present in the workspace) on all modified templates, scripts, and stylesheets, verifying zero literal `__INSTALLER_` / `__THEME_` violations in `.tmpl` files.

### 5.2 Operator Verification Commands (Manual Operator Execution Only)
1. Re-run native Nim/C diagnostic compilation:
   ```bash
   python3 tools/nim_compile_test.py --suite forky --contract-variants --no-install-deps
   ```
   **Success criteria:**
   - `122/122` native owners compiled (`0` errors).
   - `Actionable: 0 nim errors, 0 nim warnings, 0 nim hints, 0 authored-C errors, 0 authored-C warnings, 0 actionable Nim->C warnings`.
   - Reduced source `colontmp_` (`-Wunused-but-set-variable`) and source `-Wdiscarded-qualifiers` counts compared to `run-uedwabpm`.
2. Regenerate release artifacts and run full repository checks/tests:
   ```bash
   make build
   make check
   make test
   ```
3. Bare-metal acceptance on target laptop/desktop:
   - Verify seeded predefined web apps can be edited, launched, reconciled, download files without false error-page clobbering, enforce autoplay across popups, and display local timezone (`date` / `Intl.DateTimeFormat().resolvedOptions().timeZone`) with zero AppArmor denials (`aa-status` / `dmesg`).
   - Verify `USB_ARTIFACT_SNAPSHOT_ENABLE='true'` + `USB_ARTIFACT_SNAPSHOT_MODE='snapshot'` captures a complete snapshot in `finish-install` (both Btrfs and F2FS profiles).
   - Verify `USB_ARTIFACT_SNAPSHOT_ENABLE='true'` + `USB_ARTIFACT_SNAPSHOT_MODE='restore'` restores immediately after partitioning, skips `bootstrap-base`/`apt-setup`/`pkgsel`/`late_command`/stock clobbering hooks, rebinds LUKS2 (`ROOT_LUKS_UUID`, `HOME_LUKS_UUID`, `PRIMARY_USER`, `TPM2_CRYPTROOT_UUID`), Timeshift, ZRAM, and GRUB/EFI, regenerates `machine-id` + SSH host keys + hostname, and boots cleanly like a fresh install.
   - Verify restore gracefully falls back to a normal online install when the snapshot is absent, mismatched, or incomplete.
