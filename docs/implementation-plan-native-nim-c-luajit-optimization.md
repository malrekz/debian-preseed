# Comprehensive Architecture Audit & Implementation Rollout Plan
## Native Nim 2.4.4+, C / C23 / eBPF, LuaJIT 2.1, Veth/Proxy Networking, Process Isolation & Systemd Lifecycle Optimization

**Target Repository:** `debian-preseed`  
**Audit Date:** 2027-01-01 (Deep Adversarial Live-Source Verification Pass 5 — Zero-Trap Compiler, Test, Packaging & Runtime Closure)  
**Audit Scope:** All 122 Native Nim owners (`d-i/debian/scripts/native/`), all 66 authored C/C++/eBPF/header files under `d-i/debian/scripts/native/` (including `managed_network_cgroup.bpf.c`, `managed_network_bpf_loader.c`, `managed_network_bpf_abi.h`, `transfer_guard.c`, `archive_mozlz4.c`, `icon_store.c`, `registry_fs.c`, `manager_control.c`, `engine_wpe.c`, `manager_gtk.c`, `identity_glib.c`, `safe_fs.c`, `bounded_transport.c`, `lane.c`, `private_state.c`, `calendar/*.c`, `tomat_surface_gtk4.c`, and `tomat_hook_toml.cpp`), all 5 LuaJIT C evaluators, all 52 Lua policy/runtime files across `d-i/debian/`, the build/staging/admission/lint/packaging pipeline (`d-i/debian/scripts/native/build-waybar-run.py`, `d-i/debian/scripts/common/modules/target-publication.sh`, `d-i/forky/classes/class-select/role/desktop/base.cfg`, `d-i/debian/apt/llvm-closure.tsv`, `tools/nim_compile_test.py`, `tools/post_change_check.py`), AppArmor confinement profiles (`d-i/debian/hooks/target/etc/apparmor.d/`), and root/user systemd units (`d-i/debian/hooks/target/etc/systemd/` and `d-i/debian/hooks/target/etc/skel-desktop/.config/systemd/user/`).

**Primary Evidence Baseline:**
- Native compile report: `.build/validation/nim-run/run-lk7_6i5t/report.json` & `.build/validation/nim-run/run-lk7_6i5t/report.txt` (`source_fingerprint: 1d3ac56a32e4371099c48fb70c34e93085f25b66be787797f083464220deb7fa`, suite `forky`, profile `btrfs-de-p15s`, arch `amd64`, scope `manual host compile-only`, `contract_variants: false`, `expected_lua_sources: 0`, `lua_results: 0`).
- Recorded toolchain (`run-lk7_6i5t/*.version.log` & `report.json`):
  - **Nim:** `2.4.4 [Linux: amd64]` (`-d:release`, compiled 2026-12-15)
  - **GCC (Forky):** `16.2.0-9` (`gcc (Debian 16.2.0-9) 16.2.0`) — **note:** Debian Trixie server builds use **GCC 14**, which does **not** support GCC 15+ flags such as `-fzero-init-padding-bits=unions` (see Trade-Off Matrix & WP1.1!).
  - **Clang / LLVM:** `Debian clang version 21.1.8 (16)` (`x86_64-pc-linux-gnu`, `/usr/lib/llvm-21/bin`)
  - **GNU ld:** `2.47.50.20261212`
  - **LuaJIT:** `2.1.1761786044`
  - **pkg-config:** `2.5.1`
- Governing policies: `AGENTS.md`, `d-i/AGENTS.md`, `tools/AGENTS.md`, `d-i/debian/scripts/native/AGENTS.md`, `d-i/debian/scripts/native/application/AGENTS.md`, `d-i/debian/scripts/native/networking/AGENTS.md`, `d-i/debian/scripts/native/web-apps/AGENTS.md`, `d-i/debian/apt/llvm-closure.tsv`, `Makefile`, and reference profile `example/nim.cfg`.

---

## 0. Mandatory Execution Guardrails & Authority Contracts

1. **Suite & Role Separation (`AGENTS.md`, `d-i/AGENTS.md`, `d-i/debian/scripts/native/AGENTS.md`):**
   - Debian **Trixie** is strictly **server-only**; never touch Trixie desktop classes/roles (`d-i/trixie/classes/class-select/role/desktop/`). Server/shared native owners compiled on Trixie (`zram-*`, `timeshift-retention`, `hardware-tuning-*`, `codex-ready`, `network-sharing-identity`, etc.) MUST remain 100% compatible with Trixie's GCC 14 + backported Nim 2.4 toolchain.
   - Debian **Forky** targets both servers and all desktop roles (`desktop/{base,medium,full}`). All Native Nim desktop components, Labwc, Waybar, Crystal-Dock, `labwc-appearance`, `managed-network`, `managed-apps`, and `web-apps` target **Forky desktop exclusively**.
   - Preserve all reviewed cross-suite APT selectors (`trixie`, `trixie-backports`, vendor Debian 13 archives, package-scoped Experimental pins, `d-i/debian/apt/llvm-closure.tsv`).
2. **Execution Restrictions (`AGENTS.md`):**
   - Agents executing this plan must **NEVER** run builds, compilers, `nim check`, `gcc`, `clang`, `luajit`, `make build`, `make check`, `make test`, `make post-change-check`, `tools/nim_compile_test.py`, generators/renderers, or any script under `tools/` or runtime code.
   - **Allowed agent checks:** explicitly scoped syntax-only checks on authored files as data (`python3 -m py_compile <changed.py>`, `sh -n <changed.sh>`, `python3 -m json.tool <changed.json>`, and `preseed-tools/scripts/source_check.py <changed-files>` when present).
   - **Operator owns:** full native compilation (`python3 tools/nim_compile_test.py --suite forky --lua --contract-variants --no-install-deps`, plus Trixie server matrix verification where applicable), placeholder registry refresh when source tokens change, `make build`, `make check`, `make post-change-check`, `make test`, `tools/tests/` unittest execution, and bare-metal runtime acceptance.
3. **Production Code Is Authoritative (`AGENTS.md`):**
   - Never weaken production security guards, AppArmor/Bubblewrap/seccomp/Landlock/eBPF/SO_PEERCRED/SO_PEERSEC confinement, or native contracts to make stale tests pass.
   - Update all affected tests, fixtures, and check scripts under `d-i/debian/tests/`, `d-i/debian/scripts/native/web-apps/contract_fixture.nim`, `tools/check_*.py`, and `tools/tests/` in the same increment as every production change.
4. **Template, Compiler-Diagnostics & Generated-Artifact Hygiene (`AGENTS.md`):**
   - Never write literal `__INSTALLER_` or `__THEME_` fragments inside `.tmpl` files (split pattern checks as `[_][_]INSTALLER_` / `[_][_]THEME_`).
   - Never hand-edit generated release products (`preseed.cfg`, `source.sh`, `payload.tar.gz`, `payload.manifest`, `receipt.json`, `support-matrix.json`, `d-i/debian/catalog/placeholder-registry.*`).
   - Never add `-Wno-*` or `-w` warning suppression hacks, never mutate `/usr/lib/nim/lib/`, and never disable `MANUAL_GCC_DRIVER`'s `-Wall` visibility in `d-i/debian/scripts/native/build-waybar-run.py`.

---

## 1. Live Architecture Audit & `.build/validation/nim-run/run-lk7_6i5t/` Baseline

### 1.1 Quantitative Compilation & Artifact Metrics (`run-lk7_6i5t/report.json` & `report.txt`)

| Metric | Live Verified Value | Architectural Analysis |
|---|---:|---|
| Owners compiled | **122 / 122** (`0` failed, `0` timed out) | All 122 owners pass release ELF admission (`help-gtk` also builds `audit` variant; `timeshift-retention` & `output-topology` build `--app:lib` shared libs). |
| Actionable diagnostics | **0 / 0 / 0 / 0 / 0 / 0** | `nim_errors=0`, `nim_warnings=0`, `nim_hints=0`, `authored_c_errors=0`, `authored_c_warnings=0`, `actionable_nim_source_c_warnings=0`. |
| Upstream / codegen warnings | **12,711** (`5,887` notes) | `source`: `6,132`; `nim-library`: `5,231`; `nim-generated-c`: `1,348`. |
| Exact warning category split | `-Wdiscarded-qualifiers`: `7,137` (`5,178` src / `1,344` gen / `615` lib)<br>`-Wunused-but-set-variable=`: `3,678` (`23` src / `3,655` lib)<br>`-Wunused-label`: `1,591` (`931` src / `660` lib)<br>`-Wmaybe-uninitialized`: `301` (`0` src / `301` lib)<br>`_GNU_SOURCE redefined`: `4` (`nim-generated-c`) | **All 301 `-Wmaybe-uninitialized`** originate strictly inside `/usr/lib/nim/lib/` (`unicode.nim`: 81, `streams.nim`: 68, `parseutils.nim`: 58, `strutils.nim`: 45, `system.nim`: 31, `times.nim`: 14, `comparisons.nim`: 4) — zero in authored source. **All 23 `source`-origin `-Wunused-but-set-variable=`** warnings (`report.txt` root-cause signature: `nim-eqcopy-variant-colontmp-unused`) come from Nim 2.4 `--mm:arc` synthesizing `eqcopy__u*` for structs transitively embedding a variant `case` object (`std/net.IpAddress` with trivial POD branches) across 4 managed-network modules when copied instead of moved/borrowed. |
| `_GNU_SOURCE redefined` | **4** (`nim-generated-c`) | `help-gtk` (2) and `webapp-manager` (2): upstream Nim 2.4.4 `--threads:on` emits unguarded `#define _GNU_SOURCE` after `/usr/lib/nim/lib/nimbase.h:81`. Must stay visible and unsuppressed. |
| Authored C/C++/H/eBPF files | **66 files** (`d-i/debian/scripts/native/`) | Clean 0-warning GCC 16 / Clang 21 compilation, zero `SOCK_CLOEXEC` omissions, zero `atoi`/`system`/`popen` defects. Live Pass-5 audit verified: `25` banned `strcpy`/`sscanf`/`getpass` hits across `15` files; redundant per-packet/per-connect `mn_socket_caps` BPF hash lookups in `managed_network_cgroup.bpf.c`; `160 KiB` + `64 KiB` stack arrays inside `web-apps/registry_fs.c` running on a `--threads:on` worker thread; `128 KiB` stack frame in `network-sharing-identity.nim:107`, `64 KiB` stack frames in `tomat_config_eval.c:243`, `podman-devops-serve.nim:32`, `session/account.nim:25`, `persistent_resources.nim:955,1212`, and `bounded_transport.c:291`; `86 KiB` recursive stack frames in `managed_network_eval.c`; obsolete `getpass()` + unlooped `write()` + unchecked `readlink` truncation in `transfer/transfer_guard.c`; missing NULL/SGID guards in `transfer/archive_mozlz4.c:45`; noisy default `libpng` stderr callbacks + unhoisted inner-loop divisions in `web-apps/icon_store.c`; `20 ms` busy-polling in `bounded_transport.c`; missing `CURLOPT_SSLVERSION`/hardening/ref-counting & error-body reset in `phone_http.c` & `dav_http.c`; `EINTR` early return in `calendar/private_worker.c`; unwiped auth buffers in `engine_wpe.c` / `manager_gtk.c` / `webapp_supervisor.nim`; missing NULL guards in `identity_glib.c`; and 5 un-`EINTR`-guarded `waitpid` calls + `POLLERR|POLLNVAL` spin risk in `app-veth-podman.nim`. |
| Authored Lua files | **52 files** (`50` in `lua_members()`) | `run-lk7_6i5t` omitted `--lua` (`expected_lua_sources: 0`, `lua_results: 0`). 50 installer/native LuaJIT files are covered by `tools/nim_compile_test.py:lua_members()`, plus `init.lua.tmpl` (Neovim LuaJIT) and `p15s-speaker-profile.lua` (WirePlumber Lua 5.4, intentionally excluded). |
| Total compile wall time (sum across owners) | **572.509 s (9.54 min)** | Top 3 owners consume **98.178 s (17.1%)**: `managed-veth-broker` (`56.529 s`), `managed-network-validate` (`21.433 s`), `sandbox-supervisor` (`20.216 s`). |
| Total release binary footprint | **49,652,408 B (47.35 MiB)** | Unstripped ELF binaries (no `-Wl,-s`). Top 5 consume **15.17 MiB (32.0%)**: `managed-veth-broker` (**7.30 MiB** / `7,657,712 B`), `managed-network-validate` (`2.47 MiB`), `sandbox-supervisor` (`2.16 MiB`), `calendar-coordinator` (`1.72 MiB`), `app-launcher` (`1.52 MiB`). |
| Embedded eBPF object (`managed_network_cgroup.bpf.o`) | **978,320 B (955.4 KiB)** | Compiled with `clang-21 -target bpfel -mcpu=v3 -O2 -g` and embedded raw via `staticRead()` in `managed_network_bpf.nim:12`. ~85–90% of this blob is unused DWARF `.debug_*` sections (libbpf reads only `.BTF`, `.BTF.ext`, `.maps`, `.symtab`, and prog sections), expanding into ~3.8 MiB of escaped C string literal in `@mmanaged_network_bpf.nim.c`. **Target packaging gap found live:** `d-i/forky/classes/class-select/role/desktop/base.cfg:65` installs `clang-21` & `llvm-21-linker-tools` without `llvm-21`, even though `d-i/debian/apt/llvm-closure.tsv:3` authorizes `llvm-21` and `build-waybar-run.py:2018` already tracks `'llvm-21'` in cache fingerprints! |

### 1.2 Top 15 Compilation & Footprint Hotspots (`run-lk7_6i5t/report.json`)

| Rank | Owner | Binary Size (bytes) | Binary Size (MiB) | Compile Time (s) | Notable Architecture |
|---:|---|---:|---:|---:|---|
| 1 | `managed-veth-broker` | 7,657,712 | 7.30 | 56.529 | Root Schema-2 network daemon + embedded eBPF + LuaJIT |
| 2 | `managed-network-validate` | 2,589,392 | 2.47 | 21.433 | Schema-2 policy validator + LuaJIT |
| 3 | `sandbox-supervisor` | 2,260,296 | 2.16 | 20.216 | Bubblewrap + AppArmor + filtered D-Bus + WPE supervisor |
| 4 | `calendar-coordinator` | 1,803,256 | 1.72 | 13.187 | Persistent user calendar/reminder coordinator + workers |
| 5 | `app-launcher` | 1,594,840 | 1.52 | 12.156 | Managed-apps admission + launcher |
| 6 | `appearance-worker` | 1,300,432 | 1.24 | 8.982 | Theme/appearance apply worker + `bounded_transport.c` |
| 7 | `appearance-cli` | 1,240,712 | 1.18 | 8.725 | Appearance CLI + `bounded_transport.c` |
| 8 | `session-dispatch` | 1,077,352 | 1.03 | 11.591 | Desktop session dispatcher |
| 9 | `managed-network-ctl` | 1,055,536 | 1.01 | 7.781 | Managed-network control CLI |
| 10 | `webapp-manager` | 919,024 | 0.88 | 8.330 | `--threads:on` GTK4 Layer Shell Web Apps Manager |
| 11 | `torrent-launcher` | 917,808 | 0.88 | 7.679 | Managed torrent session launcher |
| 12 | `hardware-worker` | 900,320 | 0.86 | 7.495 | Privileged Intel/NVIDIA hardware control worker |
| 13 | `appearance-greeter` | 784,584 | 0.75 | 6.849 | Greeter theme applicator |
| 14 | `session-discover` | 783,544 | 0.75 | 6.410 | Application discovery |
| 15 | `zram-controller` | 759,528 | 0.72 | 11.273 | Persistent single-writer root ZRAM daemon |

*(Also notable: `help-gtk` `--threads:on` GTK4 Help reader at `9.440 s`, `734,848 B`; `zram-writeback` at `9.325 s`, `635,008 B`; `configured-supervisor` at `8.427 s`.)*

### 1.3 Live Architectural Map: Entrypoints, Trust Boundaries & Failure Modes

```
+-----------------------------------------------------------------------------------+
| BUILD, STAGING, PACKAGING & STATIC ADMISSION BOUNDARY                             |
| d-i/debian/scripts/native/build-waybar-run.py (122 Nim/C/C++/eBPF owners)         |
| d-i/debian/scripts/common/modules/target-publication.sh (staging + forget sync)   |
| d-i/forky/classes/class-select/role/desktop/base.cfg (+ llvm-21 for BPF strip)    |
| tools/nim_compile_test.py (host matrix) | tools/post_change_check.py (static lint)|
+-----------------------------------------------------------------------------------+
          |                           |                           |
          v                           v                           v
+-------------------+     +-----------------------+     +---------------------------+
| ROOT SYSTEMD      |     | USER SESSION DAEMONS  |     | SANDBOXED LUAJIT EVALS    |
| DAEMONS           |     | & GTK4/WPE UI OWNERS  |     | (5 C-hosted embeddings)   |
+-------------------+     +-----------------------+     +---------------------------+
| app-veth.service  |     | sandbox-supervisor    |     | managed_network_eval.c    |
| (Forky desktop)   |     | -> bwrap + AppArmor   |     |   (in-proc bounded alloc) |
| -> managed-veth-  |     | -> webapp_supervisor  |     | preferences_eval.c        |
|    broker (19.2kL)|     |    -> engine_wpe.c    |     |   (fork+seccomp + in-proc |
| -> eBPF cgroup+LSM|     | -> transfer_guard.c   |     |    web_literal_alloc)     |
| -> nftables/veth  |     |    (Landlock+seccomp) |     | download_policy.c         |
| -> 3proxy / hev   |     | labwc-webapp-manager  |     |   (in-proc bounded alloc) |
| hardware-tuningd  |     |   (--threads:on GTK4) |     | extension_sandbox.c       |
| (common/system)   |     | labwc-help-gtk        |     |   (one-shot seccomp+RLIM) |
| -> broker_main +  |     |   (--threads:on GTK4) |     | tomat_config_eval.c       |
|    broker_loop    |     | calendar-coordinator  |     |   (one-shot seccomp+RLIM) |
| zram-setup-owner  |     |   -> private_worker.c |     |                           |
| zram-controller   |     |   -> dav_http/phone   |     |                           |
| (common/system)   |     |   -> managed_wallet.c |     |                           |
|                   |     |   -> ical_adapter.c   |     |                           |
|                   |     | appearance-worker     |     |                           |
|                   |     |   -> bounded_transport|     |                           |
+-------------------+     +-----------------------+     +---------------------------+
```

### 1.4 Explicit Design Trade-Off Matrix

| Engineering Decision | Choice | Rationale & Live Evidence | Blast Radius / Rollback |
|---|---|---|---|
| **Memory manager (`--mm:arc` vs `--mm:orc` vs `--mm:atomicArc`)** | **Keep `--mm:arc -d:useMalloc`** across all 120 single-threaded owners; retain `--mm:arc --threads:on` on `help-gtk` & `webapp-manager` with strict zero-cross-thread-`ref` isolation (`Lane` C-owned POD buffers in `labwc-help/lane.c`; value `ManagerJob`/`ManagerReply` structs under `Lock` in `web-apps/manager_main.nim`) and `{.acyclic.}` ONLY on unsplit `ref object` types. | Live audit of all **27 `ref object` types across 18 files** proved **zero reference cycles**. `--mm:arc` gives deterministic RAII with zero cycle-collector pause/overhead, and `-d:useMalloc` returns freed pages cleanly to glibc/OS in long-lived daemons. Never attach `{.acyclic.}` to split `FooObj` value objects or `ref FooObj` aliases (zero ARC benefit, risks Nim 2.4 parser/sema failure!). | Low blast radius; single-line revert in `build-waybar-run.py`. |
| **Nim 2.4 `--strings:sso` (Small-String Optimization)** | **DO NOT enable globally yet.** Execute a zero-breakage phased buffer migration (`WP6.2`) first. | Static scan proved **80+ Nim files** pass `addr s[0]` / `unsafeAddr s[0]` directly into C `read`/`recv`/`copyMem`/`pread`. Under `--strings:sso`, inline short strings have distinct internal representation and raw `addr s[0]` causes silent memory corruption unless migrated to `seq[byte]`/`array` or Nim 2.4 `readRawData`/`beginStore..endStore`. | Prevents a P0 silent memory-corruption regression across 80+ binaries. Clean incremental migration path. |
| **Nim `--panics:on`** | **Enable globally in `compile_command()`** (`build-waybar-run.py:1329`). | Static scan confirmed **0 files** in `d-i/debian/scripts/native/` catch `Defect`, `Exception`, or bare `except:` (enforced by `post_change_check.py:_check_nim_bare_except`). Enabling `--panics:on` converts unrecoverable `Defect`s (`IndexDefect`, `RangeDefect`, `OverflowDefect`, `NilAccessDefect`) into immediate fail-closed aborts while shrinking RTTI/unwind tables across all 122 owners. | Low risk; single flag revert + test contract sync. |
| **GCC 14 (Trixie) vs GCC 16 (Forky) Hardening Flags** | **Unconditionally add** `-D_FORTIFY_SOURCE=3`, `-fstack-clash-protection`, `-fno-omit-frame-pointer`; **arch-gate** `-fcf-protection=full` under `platform.machine() in ('x86_64', 'amd64')`; **dynamically probe** `-fzero-init-padding-bits=unions` via cached GCC probe `native_gcc_hardening(work)` (resilient to non-existent fixture `work = Path('/fixture')`!). | **CRITICAL DUAL-SUITE & TEST INVARIANT:** Debian Trixie server builds run GCC 14, which rejects `-fzero-init-padding-bits=unions` (GCC 15+) with a hard compile error. Probing `/usr/bin/gcc` once per process enables it automatically on Forky GCC 16 (for both C and C++ owners including `tomat-hook` / `tomat_hook_toml.cpp` via GCC's `c-family/c.opt`) while keeping Trixie server builds 100% green. Using `cwd=str(work) if work is not None and Path(work).is_dir() else '/'` and a clean fallback env when `(work / 'tmp')` is absent prevents unit tests (`test_waybar_native_artifact_20261204.py:1694, 1719`) passing `Path('/fixture')` from failing with `FileNotFoundError`. `-fcf-protection=full` degrades cleanly to NOPs on pre-CET CPUs. Do **not** add `-ftrivial-auto-var-init=zero` globally (it can mask `-Wmaybe-uninitialized`). | Zero Trixie breakage; strictly strengthens ELF security; captured automatically in `compilation_recipe_identity()`. |
| **Release ELF stripping (`-Wl,-s` / `--strip-debug`) & opt-in LTO (`NATIVE_LTO=1`)** | **Strip non-audit, non-contract release artifacts** (`--passL:-Wl,-s` for executables, `--passL:-Wl,--strip-debug` for `--app:lib` libraries `timeshift-retention` & `output-topology`); add **opt-in `NATIVE_LTO=1`** (`-d:lto`, reflected in `compilation_recipe_identity()`). | Total binary size is **47.35 MiB** unstripped; live verification of `verify_elf()` (`build-waybar-run.py:1628-1695`), `verify_*_dependencies()` (`L2169-2345`), and all `d-i/debian/tests/` confirmed zero tests read `.symtab` (`nm`/`objdump`) — only `PT_LOAD`, `PT_GNU_RELRO`, `PT_GNU_STACK`, `PT_INTERP`, and `PT_DYNAMIC` (`readelf --dynamic --wide`), all preserved by `-Wl,-s`. Keeping LTO opt-in avoids OOM spikes on small-RAM installer chroots. `timeshift-retention` / `output-topology` must still omit `--passC:-fno-plt` and `--passC:-fPIC` per `test_waybar_native_artifact_20261204.py:1742-1743`. | Reversible in 1 line; zero ABI or runtime behavior change. |
| **eBPF DWARF stripping (`managed_network_cgroup.bpf.o`)** | **Strip `.debug_*` via `/usr/bin/llvm-strip-21 --strip-debug`** (preserving `.BTF`, `.BTF.ext`, `.maps`, `.symtab`, and `.rel*` — NEVER `--strip-all`!), require `.BTF` alongside `.maps` in `validate_managed_network_bpf_elf()`, and install `llvm-21` in BOTH `d-i/forky/classes/class-select/role/desktop/base.cfg:65` (Forky desktop only!) and `tools/nim_compile_test.py:1141`. | Cuts embedded BPF ELF from **978 KiB → ~50–90 KiB**, shrinks `@mmanaged_network_bpf.nim.c` literal by ~3.4 MiB, cuts `managed-veth-broker` compile time (`56.5 s`) and binary size (`7.30 MiB`), and ensures Intel-only Forky desktop targets (without `nvidia-legacy`) actually have `/usr/bin/llvm-strip-21` (matching `d-i/debian/apt/llvm-closure.tsv:3` and `build-waybar-run.py:2018`). Graceful fallback if absent preserves dev flexibility. | Low risk; fail-closed `.BTF` + zero-`.debug*` validation prevents silent CO-RE BTF loss. |
| **Systemd Watchdog Sizing (`app-veth.service` & `hardware-tuning.service.tmpl`)** | **`WatchdogSec=120s`** on BOTH `app-veth.service` (plus `OOMPolicy=continue`) and `hardware-tuning.service.tmpl`, with heartbeats emitted at the TOP of each reactor loop (before `continue` statements!), post-poll, and between multi-step transitions (`retireWorkload`, `serveAdmin`, recovery backoff, and hardware `reactor.pump()` during 25–50 s helpers). | **CRITICAL FALSE-KILL & SPIN PREVENTION:** `defaults.lua` sets `prepare_timeout_ms=30000`, `commit_timeout_ms=30000`, `rollback_timeout_ms=30000` (so a reload takes up to 60 s and serial multi-workload retirement can take 60–90 s), and `hardware/broker_main.nim:84-86` runs 50 s `policyEffect` + 25 s Intel + 25 s NVIDIA helpers inside a single `reconcile()`. `WatchdogSec=120s` + top-of-loop / inter-step / `pump()` heartbeats catch genuinely wedged reactors while guaranteeing zero false `SIGABRT` kills and zero `timeout == 0` busy spins! | Zero false-kill risk; 2-line unit revert. |

---

## 2. Work Package 1 — Compiler/Linker Hardening, Dual-Suite GCC Probe, eBPF Stripping & Static Safety Gates

### Task 1.1: Modernize `compile_command()` Hardening, Dual-Suite GCC Probe, Stripping & Cache Identity
- **Owner File:** `d-i/debian/scripts/native/build-waybar-run.py` (`L35`, `L1187-1231`, `L1313-1420`, `L1924-1938`)
- **Live Findings:**
  1. `L1329-1356` already passes `--mm:arc`, `-d:release`, `-d:noSignalHandler`, `-d:useMalloc`, `--opt:speed`, `--checks:on`, `--overflowChecks:on`, `--boundChecks:on`, `--assertions:on`, `-fstack-protector-strong`, `-ffunction-sections`, `-fdata-sections`, `-Wl,-z,relro,-z,now,-z,noexecstack`, `-Wl,--gc-sections`, `-Wl,--as-needed`, `-fPIE`, `-pie`, `-fno-plt` (x86-64 executables), and `-march=native -mtune=native` (or `-march=x86-64-v2 -mtune=generic` under `NATIVE_PORTABLE_ISA=1`).
  2. Still missing: `--panics:on`, `-D_FORTIFY_SOURCE=3` (currently `2`), `-fstack-clash-protection`, x86-64 `-fcf-protection=full`, GCC 15+ probed `-fzero-init-padding-bits=unions`, `-fno-omit-frame-pointer`, release symbol stripping, and opt-in `NATIVE_LTO=1`.
  3. `CACHE_ADMISSION_REVISION` (`L35`) is `b'native-owner-admission-v2'`.
  4. Unit tests (`test_waybar_native_artifact_20261204.py:1694, 1719`) invoke `compile_command(Path('/fixture'), ...)` where `work` and `work / 'tmp'` do not exist on disk, and `L1742-1743` assert `--app:lib` targets (`timeshift-retention`, `output-topology`) do NOT include `--passC:-fno-plt` or `--passC:-fPIC`.
- **Implementation:**
  1. Add a cached GCC capability probe `_native_gcc_hardening_cached()` + `native_gcc_hardening(work)` next to `native_tuning(work)` (`L1227-1231`):
     - Compute `probe_cwd = str(work) if work is not None and Path(work).is_dir() else '/'`.
     - Compute `probe_env = environment(work) if work is not None and (Path(work) / 'tmp').is_dir() else {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'LANG': 'C'}`.
     - Probe `['/usr/bin/gcc', '-fzero-init-padding-bits=unions', '-x', 'c', '-c', '-o', '/dev/null', '-']` with `input=b''`, `stdout=subprocess.PIPE`, `stderr=subprocess.PIPE`, `cwd=probe_cwd`, `env=probe_env`, `timeout=10`, `check=True`.
     - Cache the result once per process (via `@functools.lru_cache(maxsize=1)` on a no-arg helper or keyed only by whether `/usr/bin/gcc` accepts the flag) returning `('-fzero-init-padding-bits=unions',)` on exit `0` (Forky GCC 16+), or `()` on `(OSError, ValueError, subprocess.SubprocessError)` (Trixie GCC 14 — fail-safe compatibility without weakening Forky!).
  2. In `compile_command()` (`L1313-1420`):
     - Add `'--panics:on'` right after `'--mm:arc'`.
     - Upgrade `'--passC:-D_FORTIFY_SOURCE=2'` → `'--passC:-D_FORTIFY_SOURCE=3'`.
     - Add `'--passC:-fstack-clash-protection'` and `'--passC:-fno-omit-frame-pointer'`.
     - Append `'--passC:' + flag for flag in native_gcc_hardening(work)`.
     - Under `if platform.machine() in ('x86_64', 'amd64'):`, add `'--passC:-fcf-protection=full'` for **both** executables and `--app:lib` shared libraries (while keeping `'--passC:-fno-plt'` strictly inside the executable `else:` branch so `timeshift-retention` / `output-topology` preserve `test_waybar_native_artifact_20261204.py:1742-1743`).
     - For non-audit, non-contract release artifacts (`if not test and not help_audit:`):
       - Shared libraries (`kind in ('timeshift-retention', 'output-topology')`): append `'--passL:-Wl,--strip-debug'` (preserving all dynamic `.dynsym` exports and symbol visibility).
       - Executables (all other 120 owners): append `'--passL:-Wl,-s'`.
     - Add opt-in LTO via `os.environ.get('NATIVE_LTO', '').strip() == '1'`: when enabled and `not help_audit`, append `'-d:lto'`. Because `compilation_recipe_identity()` (`L1928`) hashes `compile_command(work, kind, 1)`, LTO and probed GCC hardening flags are automatically bound into the durable cache key.
  3. Bump `CACHE_ADMISSION_REVISION = b'native-owner-admission-v3'` (`L35`) so pre-hardening cached ELFs in `/var/lib/installer-native-cache-v1` are deterministically invalidated and rebuilt.
  4. Preserve `MANUAL_GCC_DRIVER` (`L1250-1284`), `verify_elf()` (`L1628-1695`), and `verify_dynamic()` strictly intact. Do **not** blindly enable `--warning:UnusedImport:on` globally without checking zero `nim_warnings` across all 122 owners.

### Task 1.2: Strip Unused DWARF `.debug_*` Sections from Embedded `managed_network_cgroup.bpf.o` & Close Forky Desktop `llvm-21` Packaging Gap
- **Owner Files:**
  - `d-i/debian/scripts/native/build-waybar-run.py` (`L1422-1481`, `L1924-1938`)
  - `d-i/forky/classes/class-select/role/desktop/base.cfg` (`L65` — **Forky desktop ONLY; NEVER touch Trixie desktop!**)
  - `tools/nim_compile_test.py` (`L1141-1143`, `L1778-1786`)
- **Live Findings:**
  1. `managed_network_bpf_command()` compiles `managed_network_cgroup.bpf.c` with `clang-21 -target bpfel -mcpu=v3 -O2 -g`, producing a **978,320-byte** ELF object (`run-lk7_6i5t/owners/managed-veth-broker/managed_network_cgroup.bpf.o`). Nearly 90% is unused DWARF `.debug_*` metadata, which `staticRead()` (`managed_network_bpf.nim:12`) expands into ~3.8 MiB of escaped C string literal in `@mmanaged_network_bpf.nim.c`.
  2. `d-i/forky/classes/class-select/role/desktop/base.cfg:65` installs `clang-21 libllvm21 libclang1-21 libclang-common-21-dev libclang-cpp21 llvm-21-linker-tools libbpf-dev libelf-dev libnftables-dev` — omitting `llvm-21` (which provides `/usr/bin/llvm-strip-21`), even though `d-i/debian/apt/llvm-closure.tsv:3` already authorizes `llvm-21` for `forky desktop 21`, `medium.cfg:2` & `full.cfg:2` already include `llvm-21`, and `build-waybar-run.py:2018` already tracks `'llvm-21'` in `fingerprint()`!
  3. **Live Type Verification (`tools/nim_compile_test.py:1778-1785`):** `toolchain_tools = ['nim', 'gcc', 'pkg-config', 'ld', 'luajit']` is a list of **plain tool-name strings** (NOT tuples!); `L1782-1784` runs `root / (tool + '.version.log')` and `invoke(['/usr/bin/' + tool, '--version' if tool != 'luajit' else '-v'], ...)`.
- **Implementation:**
  1. In `d-i/forky/classes/class-select/role/desktop/base.cfg:65`: add `llvm-21` alongside `llvm-21-linker-tools` (Forky desktop only; NEVER touch `d-i/trixie/`!).
  2. In `d-i/debian/scripts/native/build-waybar-run.py`:
     - Add `managed_network_bpf_strip_command(work)` returning `['/usr/bin/llvm-strip-21', '--strip-debug', str(work / 'managed_network_cgroup.bpf.o')]` (NEVER `--strip-all`: BPF `ET_REL` objects require `.symtab`, `.BTF`, `.BTF.ext`, `.maps`, and `.rel*`!).
     - In `build_managed_network_bpf(work)` (`L1463-1481`): immediately after `clang-21` succeeds, if `Path('/usr/bin/llvm-strip-21').is_file()` is true, run `subprocess.run(managed_network_bpf_strip_command(work), cwd=work, env=environment(work), timeout=30, check=True)` and set `stripped = True` (re-statting `output.lstat()` AFTER stripping so `info.st_size` matches `len(data)`!), then call `validate_managed_network_bpf_elf(data, stripped=stripped)`.
     - In `compilation_recipe_identity(work, kind)` (`L1929-1930`): when `kind == 'managed-veth-broker'` and `Path('/usr/bin/llvm-strip-21').is_file()`, include `managed_network_bpf_strip_command(work)` in `commands` (right after `managed_network_bpf_command(work)`) so cache keys reflect stripped vs unstripped BPF objects deterministically.
     - Harden `validate_managed_network_bpf_elf(data, *, stripped=False)` (`L1431-1460`):
       - Require **both** `b'.maps'` AND `b'.BTF'` sections (`has_maps and has_btf`), failing closed if `.BTF` was lost (needed for CO-RE `lsm_cgroup/file_receive` field relocations in `managed_network_cgroup.bpf.c:1553-1583`).
       - When `stripped=True`, reject any section whose name starts with `b'.debug'` (fail closed).
       - Keep existing rejection of `.rodata`, `.data`, `.bss` sections intact.
  3. In `tools/nim_compile_test.py`:
     - At `L1141-1143`: update the `if 'libbpf' in names:` block to also include `'llvm-21/trixie-backports' if suite == 'trixie' else 'llvm-21'` (matching `d-i/debian/apt/llvm-closure.tsv`; **update `tools/tests/test_manual_nim_compile.py:133-135` exact suite-diff set assertions in WP6.3!**).
     - At `L1778-1785`: append the **plain string** `'llvm-strip-21'` (`toolchain_tools.append('llvm-strip-21')` — NEVER a tuple!) ONLY when `'managed-veth-broker' in owners and Path('/usr/bin/llvm-strip-21').is_file()`, so `--no-install-deps` runs on hosts without `llvm-21` installed do not hard-fail `toolchain_probe_failures`.

### Task 1.3: Expand Static Nim / C / LuaJIT Safety Gates & Explicit Lua Validation Reporting
- **Owner Files:** `tools/post_change_check.py` (`L560-680`, `L5806-5808`), `tools/nim_compile_test.py` (`L1673-1785`, `L1900-2045`)
- **Implementation:**
  1. In `tools/post_change_check.py`, add a small scope helper `_native_source_path(path: Path) -> bool` + `_display_path(path: Path) -> str`:
     - **CRITICAL UNIT-TEST COMPATIBILITY (`tools/tests/test_nim_static_lints.py:16-22`):** `test_nim_static_lints.py` creates fixtures inside `tempfile.TemporaryDirectory()` (which is outside `ROOT / 'd-i/debian/scripts/native'`), whereas live repo checks scan `d-i/debian/tests/fixtures/*.c` too. Therefore `_native_source_path(path)` MUST return `path.is_file() and (not path.is_relative_to(ROOT) or path.is_relative_to(ROOT / 'd-i/debian/scripts/native'))`, and `_display_path(path)` returns `str(path.relative_to(ROOT)) if path.is_relative_to(ROOT) else path.name`!
     - Add 4 targeted static checks alongside `_check_nim_bare_except` .. `_check_nim_cint_bool_cast` (using the exact `(paths: list[Path], errors: list[str], counts: dict[str, int]) -> None` signature) AND register all 4 in the `checks` tuple at `L5806-5808`:
       - `_check_nim_var_destroy`: flags deprecated Nim 1.x `proc \`=destroy\`(...: var ...)` signatures in native `.nim` files (enforcing Nim 2.4 value-based `=destroy(x: T)`).
       - `_check_c_banned_apis`: flags banned unbounded/obsolete C calls (`\b(gets|strcpy|strcat|sprintf|vsprintf|strtok|sscanf|getpass)\s*\(`) in native `.c`/`.h` files and `{.emit:}` blocks inside native `.nim` files (ignoring comments and excluding `strtok_r`!).
       - `_check_c_realloc_self_assign`: flags `ptr = realloc(ptr, ...)` OOM-leak self-assignment anti-patterns across native `.c`/`.h` and inline-C blocks (matching identical LHS/first-arg identifier, permitting safe temporary-variable `next = realloc(block, ...)`).
       - `_check_luajit_unbounded_state`: flags `luaL_newstate()` in any native `.c` file that does NOT also install both `RLIMIT_AS` and `SECCOMP_SET_MODE_FILTER` in the same translation unit (preventing accidental unbounded in-process LuaJIT states).
  2. In `tools/nim_compile_test.py`:
     - Keep `lua_members()` (`L1673-1692`) covering all **50** installer/native LuaJIT files cleanly (plus document the 2 non-installer-LuaJIT files: `init.lua.tmpl` for Neovim and `p15s-speaker-profile.lua` for WirePlumber Lua 5.4).
     - Emit an explicit summary field/line (`lua_validation: 'skipped (--lua not passed)'` vs `f'{passed}/{expected} passed'`) in `report.json` & `report.txt` so skipped Lua validation is never mistaken for `0` Lua files existing.

---

## 3. Work Package 2 — Native Nim 2.4.4+ Memory Allocation, ARC RAII Lifetimes, Move Semantics & Thread Safety

### Task 2.1: Eliminate All 23 Source `-Wunused-but-set-variable=` (`nim-eqcopy-variant-colontmp-unused`) Value Copies
- **Live Evidence (`run-lk7_6i5t/report.txt` — ALL 23 source hits verified live: `L5242, 5303, 5851, 17673-17701, 18894, 19009, 21210, 21277, 22181, 23106-23215, 23714-23721`):**
  Every single one of the 23 `source`-origin `-Wunused-but-set-variable=` diagnostics carries root-cause signature `nim-eqcopy-variant-colontmp-unused`: when Nim 2.4 `--mm:arc` synthesizes `eqcopy__u*` for any struct transitively embedding a variant `case` object with trivial POD branches (specifically `std/net.IpAddress` inside `Cidr`, `ListenerUplink`, `InboundListenerBinding`, `TupleCell`, `RoutedIngress`, `RoutedFirewallBatch`, `TproxyBatch`, `CandidateGeneration`, `RoutedNftReceipt`, `TunnelAllocation`, etc.), Nim saves the old discriminator in `colontmp_` and then emits no destructor for the trivial branch, triggering GCC's warning AND signaling a real non-moving struct copy!
- **Exact Fixes Across the 4 Modules:**
  1. **`d-i/debian/scripts/native/networking/managed_network_generation.nim`:**
     - `L242` (`eqcopy__u3`, 2 hits across validate+broker — `loadPinnedDeploymentCandidate` `L220-250`): audit `CandidateGeneration` / `CandidateSources` value copies in callers (`compileCandidate`, `loadPinnedDeploymentCandidate`, etc.) and pass `sink` / `lent` / `var` or populate directly into `result`.
     - `L1151-1152` (`eqcopy__u30`, 2 hits — `compileTproxyBatch` `L1148-1152`): make `compileTproxyBatchNamed` take `sink` string/struct args and return directly without intermediate copy bindings in callers.
     - `L1484-1487` (`eqcopy__u40` & `eqcopy__u41`, 8 hits — `privateIngressReceiptBatch` `L1461-1486`): declares `batch: sink TproxyBatch` (`L1461`), then executes **`var moved = batch`** (`L1482`) and value-copies `ingress: ingress` (`RoutedIngress` / `TproxyBatch` variant `IpAddress` fields!). Delete `var moved = batch`, accept `ingress: sink RoutedIngress`, move fields directly (`move(batch.table)`, `move(batch.marker)`, `move(batch.stage)`, `move(batch.openGate)`, `move(batch.closeGate)`, `ensureMove(ingress)`), and update callers to move/construct owned `RoutedIngress`.
  2. **`d-i/debian/scripts/native/networking/managed_network_firewall.nim`:**
     - `L719` (`eqcopy__u98`/`eqcopy__u96`, 2 hits — `InboundListenerBinding`, embedding `ListenerUplink.address*: IpAddress`) & `L912` (`eqcopy__u82`/`eqcopy__u80`, 2 hits — `TupleCell`, embedding `remote*: Cidr` → `IpAddress`): audit every `for item in seq:` / `seq.add(item)` / assignment copying `InboundListenerBinding` or `TupleCell` by value (including `L927`, `L1050`, `L1184`, `L1233-1304`); switch read-only loops to index/`lent` iteration and insertions to `move()` / `sink`.
  3. **`d-i/debian/scripts/native/networking/managed_network_veth_tuning.nim`:**
     - `L711` (`eqcopy__u58`, 1 hit — `VethCatalog` / `TunnelAllocation`) & `L843` (`eqcopy__u59`, 1 hit — `ulaSlotSelfTest` / `ulaSlot` return tuple): construct directly into `result` and eliminate value-copy bindings in callers (`L840-905`).
  4. **`d-i/debian/scripts/native/networking/managed_veth_broker.nim`:**
     - `L11247-11251` (`eqcopy__u53`, 5 hits — 5 variant fields inside `RoutedNftReceipt` / `RoutedFirewallBatch` instantiated near `routedFingerprintSelfTest`): audit all assignments copying `RoutedNftReceipt` or `RoutedFirewallBatch` by value (`w.routed = ...`, `w.attachmentIngress = ...`, `shared.routed = ...`, self-test `staged`) and pass `var`/`sink`/`lent` + `move()` so `eqcopy__u53` is never instantiated.
- **Expected Outcome:** `source`-origin `-Wunused-but-set-variable=` drops from **23 → 0**, cutting heap allocations and deep string/seq copies under `--mm:arc -d:useMalloc`.

### Task 2.2: Modernize All 14 Legacy `=destroy(var T)` Hooks & Add Missing Nim 2.4 ARC RAII Destructors on All 9 Unprotected Raw-Handle `ref object` Owners
- **Part A — Nim 2.4 Value-Based `=destroy(x: T)` Migration (all 14 hooks across 11 files):**
  Convert every deprecated `proc \`=destroy\`(x: var T)` to Nim 2.4 value-based `proc \`=destroy\`(x: T)` (calling underlying raw close C/POSIX functions directly on `x`'s fields without mutating `x`; keep explicit `close*(x: var T)` idempotent by setting `x.fd = -1` / `x.handle = nil` so explicit close + implicit unwind destroy safely with zero double-close):
  1. `d-i/debian/scripts/native/calendar/calix_store.nim:148` (`CalixDb`)
  2. `d-i/debian/scripts/native/calendar/credentials.nim:72` (`VerifiedDavSession`)
  3. `d-i/debian/scripts/native/calendar/dav_transport.nim:45` (`DavSession`)
  4. `d-i/debian/scripts/native/calendar/desktop_notify.nim:21` (`DesktopNotifier`)
  5. `d-i/debian/scripts/native/calendar/journal_store.nim:36` (`JournalOwner`)
  6. `d-i/debian/scripts/native/calendar/local_time.nim:45` (`LocalZone`)
  7. `d-i/debian/scripts/native/calendar/private_worker.nim:97,108` (`PrivateWorker`, `InheritedChannel`) — **2 hooks**
  8. `d-i/debian/scripts/native/calendar/schedule_wake.nim:89` (`ScheduleWake`)
  9. `d-i/debian/scripts/native/calendar/ui_endpoint.nim:37,44` (`UiListener`, `UiConnection`) — **2 hooks**
  10. `d-i/debian/scripts/native/labwc-appearance/safe_fs.nim:61,63` (`Tree`, `Lease`) — **2 hooks**
  11. `d-i/debian/scripts/native/labwc-help/state_store.nim:30` (`StateStore`)

- **Part B — Add Missing ARC RAII `=destroy` Safety Nets on All 9 Unprotected Raw-Handle/Secret `ref object` Owners (Nim 2.4 Object-Split, Export & Borrowed-Pin Rules!):**
  > **CRITICAL NIM 2.4 COMPILER & OWNERSHIP RULES (ALL LIVE-VERIFIED):**
  > 1. Under `--mm:arc`, `proc \`=destroy\`` MUST bind to a **value `object` type** (NEVER directly to a `ref object` alias!) and MUST have `{.raises: [].}`.
  > 2. For every exported `Foo* = ref FooObj`, **export BOTH `FooObj* = object` AND `proc \`=destroy\`*(x: FooObj) {.raises: [].}` AND `proc \`=copy\`*(dest: var FooObj; src: FooObj) {.error.}`** so Nim 2.4 binds the destructor cleanly in every importing module AND forbids accidental raw dereference copies (`let dup = x[]`) that would double-close!
  > 3. **NEVER close FD `0`/`1`/`2`** (Nim zero-initializes default `cint` fields to `0` = stdin — guard EVERY FD close with `>= 3` and initialize FD fields to `-1` on construction!).
  > 4. **NEVER close borrowed `ServicePin` handles** owned by another object! Live-verified borrowed handles: **`ResolvedOwner.host`** (`managed_network_resolved.nim:279, 489`), **`PrivateProxyOwner.{parent, network}`** (`managed_network_proxy_owner.nim:62`), **`PrivateRouterPin.{host, application}`** (`managed_veth_broker.nim:9958, 9985`), and **`DnsNftOwner.resolverFencePin`** (`managed_network_dns_nft.nim:75`). *(Note: `ServiceCgroup.parent.fd` IS an owned `dupRaw` FD per `managed_network_service_owner.nim:2990-2996`.)*
  > 5. **NEVER attach `{.acyclic.}` to split `FooObj` value objects or `ref FooObj` aliases!** Restrict `{.acyclic.}` strictly to **unsplit** `type X = ref object {.acyclic.}` definitions!

  Apply this exact Nim 2.4 pattern to all **9** live-verified raw-handle `ref object` owners:
  1. **`d-i/debian/scripts/native/networking/managed_network_proxy.nim:59-64` (`CredentialPair`):**
     - Holds `secret: ptr CredentialBytes` mapped via `mmap` + `MADV_DONTDUMP` + `mlock` (`L473-494`).
     - Split into `CredentialPairObj*` + `CredentialPair* = ref CredentialPairObj` with `proc \`=copy\`*(dest: var CredentialPairObj; src: CredentialPairObj) {.error.}` and `proc \`=destroy\`*(pair: CredentialPairObj) {.raises: [].}` calling `if pair.secret != nil: discard secretReleaseRaw(pair.secret)` so an exception unwinding before `pair.retire()` can **never** leak an unwiped, `mlock`'d secret page. Keep `pair.retire()` idempotent by setting `pair.secret = nil`.
  2. **`d-i/debian/scripts/native/networking/managed_network_proxy_owner.nim:51, 86-87, 1562-1566` (`PrivateProxyOwner`):**
     - Holds exclusively owned `probeReceipt: ptr uint64` (4 KiB `mmap`'d receipt page), `probeNotify: cint`, and `probeAck: cint` (`eventfd`s) with NO `=destroy`!
     - Split into `PrivateProxyOwnerObj*` + `PrivateProxyOwner* = ref PrivateProxyOwnerObj` with `=copy* {.error.}` and `proc \`=destroy\`*(p: PrivateProxyOwnerObj) {.raises: [].}` releasing **ONLY** exclusively owned `if p.probeReceipt != nil: discard probeReceiptCloseRaw(p.probeReceipt)`, `if p.probeNotify >= 3: discard posix.close(p.probeNotify)`, and `if p.probeAck >= 3: discard posix.close(p.probeAck)` (NEVER touching borrowed `parent`/`network` `ServicePin`s!). Keep `closeProbeReceipt` idempotent by resetting `probeReceipt = nil`, `probeNotify = -1`, `probeAck = -1`.
  3. **`d-i/debian/scripts/native/web-apps/registry.nim:30-32` (`Registry`):**
     - Holds 8 FDs (`home, config, records, state, receipts, desktops, icons, lock: cint`).
     - Split into `RegistryObj*` + `Registry* = ref RegistryObj` with `=copy* {.error.}` and `proc \`=destroy\`*(reg: RegistryObj) {.raises: [].}` closing any FD `>= 3` (all initialized to `-1` at `L148, L174`) in reverse order (`lock`, `icons`, `desktops`, `receipts`, `state`, `records`, `config`, `home`) while keeping explicit `close*(reg: Registry)` idempotent by setting each FD to `-1`.
  4. **`d-i/debian/scripts/native/hardware/nvidia_backend.nim:10-14, 65-73` (`Nvml`):**
     - Holds `library: LibHandle` and `ready: bool`; explicit cleanup is `close*(api: Nvml)` (`L65`).
     - Split into `NvmlObj*` + `Nvml* = ref NvmlObj` with `=copy* {.error.}` and `proc \`=destroy\`*(api: NvmlObj) {.raises: [].}` calling `nvmlShutdown` directly via `symAddr` (without raising `checked()`) when `api.ready and api.library != nil` and then `unloadLib(api.library)`. Keep `close*(api: Nvml)` idempotent by clearing `api.ready = false` and `api.library = nil`.
  5. **`d-i/debian/scripts/native/hardware/system_state.nim:13-15, 84-87` (`Manager`):**
     - Holds raw `bus: pointer` (`sd_bus*`) with explicit `close*(manager: Manager)`.
     - Split into `ManagerObj*` + `Manager* = ref ManagerObj` with `=copy* {.error.}` and `proc \`=destroy\`*(m: ManagerObj) {.raises: [].}` calling `if m.bus != nil: discard sd_bus_unref(m.bus)` while keeping `close*(manager: Manager)` idempotent by setting `manager.bus = nil`.
  6. **`d-i/debian/scripts/native/networking/managed_network_activation.nim:72-74, 322` (`ActivationStore`):**
     - Holds `directory, lock: cint` with explicit `closeActivationStore*(store: ActivationStore)`.
     - Split into `ActivationStoreObj*` + `ActivationStore* = ref ActivationStoreObj` with `=copy* {.error.}` and `proc \`=destroy\`*(s: ActivationStoreObj) {.raises: [].}` closing `s.lock` then `s.directory` when `>= 3` (keeping `closeActivationStore` idempotent by setting both to `-1`).
  7. **`d-i/debian/scripts/native/networking/managed_network_resolved.nim:23-40, 275-287` (`ResolvedOwner`):**
     - Holds `bus: pointer`, `watchSlots: array[3, pointer]`, owned `pidfd, directory: cint`, owned `pin: ServicePin`, and **BORROWED `host: ServicePin`** (`L279` explicitly omits `owner.host.fd`!).
     - Split into `ResolvedOwnerObj*` + `ResolvedOwner* = ref ResolvedOwnerObj` with `=copy* {.error.}` and `proc \`=destroy\`*(o: ResolvedOwnerObj) {.raises: [].}` unreferencing any non-nil `o.watchSlots[i]` then `o.bus`, and closing **ONLY** `[o.pin.fd, o.pidfd, o.directory]` when `>= 3` — **NEVER close borrowed `o.host.fd`!** Keep `closeResolvedOwner` idempotent by zeroing/resetting `pin.fd`, `pidfd`, `directory` to `-1` and `watchSlots`/`bus` to `nil`.
  8. **`d-i/debian/scripts/native/networking/managed_network_bpf.nim:55-79, 1663-1745` (`BpfOwnerReceipt`, `BpfPool`):**
     - Split into `BpfOwnerReceiptObj*` + `BpfOwnerReceipt* = ref BpfOwnerReceiptObj` and `BpfPoolObj*` + `BpfPool* = ref BpfPoolObj` with `=copy* {.error.}` and `{.raises: [].}` destructors:
       - **CRITICAL FAIL-CLOSED GUARD on `BpfOwnerReceiptObj`:** Close local un-retired `links[i] >= 3` and `pin.fd >= 3` **ONLY when `not o.prepared and not o.quarantined and not o.ownerInserted`** (aborted half-constructed receipt ONLY! NEVER use `or` — a live active workload has `prepared == true and quarantined == false`, so `or` would silently detach live kernel BPF enforcement links!).
       - **CRITICAL FAIL-CLOSED GUARD on `BpfPoolObj`:** Call `closeRaw(p.handle)` **ONLY when `p.handle != nil and p.owners.len == 0`** (never destroy a pool behind active kernel owners!).
  9. **`d-i/debian/scripts/native/networking/managed_veth_broker.nim:9957-9990` (`PrivateRouterPin`):**
     - Module-local `ref object` holding **borrowed** `host, application: ServicePin` and **exclusively owned** `network: ServicePin` (`freshRouterNamespaceRaw`).
     - Split into `PrivateRouterPinObj` + `PrivateRouterPin = ref PrivateRouterPinObj` with `=copy {.error.}` and `proc \`=destroy\`(r: PrivateRouterPinObj) {.raises: [].}` closing **ONLY** `if r.network.fd >= 3: discard posix.close(r.network.fd)` (NEVER `r.host` or `r.application`!), ensuring every explicit close sets `router.network.fd = -1`.
  10. **Explicit `{.acyclic.}` Annotations Strictly on Unsplit Acyclic `ref object` Types:**
      - Annotate verified **unsplit** `ref object` definitions (`Element` in `calendar/dav_xml.nim:41`, `Reactor` in `hardware/broker_loop.nim:19`, `Broker` in `hardware/broker_owner.nim:27`, `Job` in `hardware-tuning-power-profiles.nim:190`, `Request` in `labwc-gvfs-volume-monitor.nim:194`, `NativeBootstrap` in `managed_network_bootstrap.nim:40`, `DnsNftOwner`/`HostForwardNft`/`HostWorkloadNft` in `managed_network_dns_nft.nim:73,94,122`, `DnsGraphOwner` in `managed_network_dns_owner.nim:25`, `ServiceCgroup`/`ServiceProcess`/`WorkloadLaunch` in `managed_network_service_owner.nim:15,21,33`, `PrivateRouteReceipt`/`PrivateTunnelReceipt`/`SharedPrivateInstance`/`NativeWorkload` in `managed_veth_broker.nim:10004,10191,12781,12809`) with `= ref object {.acyclic.}`. Do **NOT** put `{.acyclic.}` on the 9 split `FooObj` / `ref FooObj` types above.

### Task 2.3: Eliminate Hot-Loop Heap Allocations, Stale-`revents` `EINTR` Bugs, O(N) Shifts & Wasted Stack Zeroing
1. **`d-i/debian/scripts/native/hardware/broker_loop.nim` (`L19-27`, `L71`, `L117`, `L149`, `L165-210`, `L238-248`):**
   - Add reusable pre-sized fields on `Reactor`: `pollRows: seq[PollRow]`, `pollIndices: seq[int]`, `releaseScratch: seq[LeaseToken]`, `pumping: bool` (pre-allocated in `initReactor` via `newSeqOfCap[PollRow](maxLeases + 1)`, `newSeqOfCap[int](maxLeases + 1)`, `newSeqOfCap[LeaseToken](16)`).
   - **CRITICAL `EINTR` SAFETY FIX (`L165-194` `pump`):** `pollSockets()` (`local_socket.nim:75,131`) ALREADY raises `IOError` on `n < 0` and maps `EINTR` to `0`. When reusing `reactor.pollRows`:
     - Guard reentrancy (`if reactor.closing or reactor.pumping: return`; set `reactor.pumping = true; defer: reactor.pumping = false`).
     - Reset `reactor.pollRows.setLen(0)` and `reactor.pollIndices.setLen(0)` (each `PollRow(...)` constructor explicitly initializes `revents: 0`).
     - Capture `let ready = pollSockets(reactor.pollRows, wait)` and ONLY walk `for rowIndex, row in reactor.pollRows:` **when `ready > 0`** (preventing stale `revents` processing after `EINTR` and skipping empty scans).
   - **`releasePending` (`L200-210`):** Replace `let pending = reactor.releases; reactor.releases = @[]` (heap copy + fresh allocation) with `swap(reactor.releaseScratch, reactor.releases); reactor.releases.setLen(0)` and `defer: reactor.releaseScratch.setLen(0)` (safe because `pump()` never reenters `releasePending()`, while nested helper `pump()` appends newly disconnected tokens to `reactor.releases`).
   - **`finish` (`L71`):** Use `ensureMove(data)` (zero copy).
   - **`receiveClient` (`L117`):** Use `var buffer {.noinit.}: array[4096, byte]` (eliminates 4 KiB `nimZeroMem` per recv; byte-sliced strictly to `0 ..< int(n)`).
   - **`run` (`L238-248`):** Sample `let now = nowMillis()` once per iteration (instead of calling `nowMillis()` up to 3× per turn).
2. **`{.noinit.}` on Bounded Hot-Loop Stack Read Buffers & Zero-Temp Metrics Builder (zero wasted `memset(0)` / string concats):**
   - `d-i/debian/scripts/native/application-log-supervisor.nim:469`: `var data {.noinit.}: array[8192, byte]` (immediately bounded to `0 ..< n`).
   - `d-i/debian/scripts/native/hardware/local_socket.nim:154`: `var buffer {.noinit.}: array[16384, byte]` (eliminates 16 KiB `nimZeroMem` per `readFrame`).
   - `d-i/debian/scripts/native/zram-controller-owner.nim:158, 396-398`: `var buffer {.noinit.}: array[4097, byte]` at `L158` (immediately bounded to `0 ..< n`); in `ownerMetrics` (`L396-398`), pre-size `var data = newStringOfCap(2048)` and append `data.add(key); data.add('='); data.add(value); data.add('\n')` instead of `key & "=" & value & "\n"` — eliminates 40+ temporary heap string allocations per periodic metrics write!
3. **Eliminate O(N) `seq.delete(...)` Shifts in Application Supervisors & Preference Cache:**
   - `d-i/debian/scripts/native/application/preferences.nim:867-890`: Replace `prefCache.delete(0)` (which shifts up to 31 heavy `PrefCacheEntry` structs on every eviction) with an O(1) circular write cursor `var prefCacheNext {.threadvar.}: int`: when `prefCache.len < maxPrefCacheEntries`, `add(...)`; otherwise overwrite `prefCache[prefCacheNext] = PrefCacheEntry(key: k, value: val)` and advance `prefCacheNext = (prefCacheNext + 1) mod maxPrefCacheEntries`.
   - `d-i/debian/scripts/native/application/webapp_supervisor.nim:1010-1016`: Replace `pendingPeers.delete(idx)` with O(1) swap-remove (`if idx != pendingPeers.high: pendingPeers[idx] = move(pendingPeers[^1]); pendingPeers.setLen(pendingPeers.len - 1)`), verified 100% index-safe with all 3 callers (`handleRuntimeMsg` `L1038` breaks immediately, `L1125-1129` iterates descending `pi`, and `L1315-1316` iterates descending over strictly ascending `toClose`).
4. **`d-i/debian/scripts/native/networking/managed_network_transport.nim:130-144` (`shape`):**
   - Add fast-fail cardinality bounds (`check(node.len >= required.len and node.len <= required.len + optional.len, where, "invalid field count")` in 4-arg `shape`, and `check(node.len == required.len, where, "invalid field count")` in 3-arg `shape`) before iterating keys, skipping the unknown-key scan completely when `node.len == required.len`.
   - *(Live audit note: `copyForwardBatch` in `managed_network_dns_nft.nim` `L2074, 2398, 2510-2669` is strictly used for transactional staging mutations and self-test isolation; preserve untouched.)*

### Task 2.4: Fix Thread Failure, Leak & Reentrancy Bugs in `--threads:on` Owners (`webapp-manager`, `help-gtk`)
1. **`d-i/debian/scripts/native/web-apps/manager_main.nim` (`L49-98`, `L201-224`):**
   - **Bug 1 (Silent worker death → permanent UI hang, `L59`):** If `executeManager(job)` raises any `CatchableError`, the worker thread dies silently while `state.shuttingDown` remains `false`; future UI jobs pile up until `maxPendingJobs == 16` and reject forever.
     - **Fix:** Wrap `executeManager(job)` in `try ... except CatchableError as exc`, emit a redacted diagnostic to `stderr` (`"labwc-webapp-manager: worker error: " & redactLogLine(exc.msg)`), and enqueue an explicit error `ManagerReply(generation: job.generation, operation: job.operation, jsonText: "{\"ok\":false,\"error\":\"internal worker error\"}")`.
   - **Bug 2 (`notifyRaw` failure leaves dead worker with `shuttingDown == false`, `L68`):** If `notifyRaw(arg.fd) != 0`, acquire `state.lock`, set `state.shuttingDown = true`, broadcast both `jobsCond` and `repliesSpaceCond`, log to `stderr`, and exit so `submit()` fails closed immediately.
   - **Bug 3 (`createThread` unwind leak, `L206-223`):** Initialize `var threadStarted = false`, register the `defer:` cleanup block **before** `createThread(...)` (so `gState = nil`, `deinitCond`, `deinitLock` ALWAYS run if `createThread` raises `ResourceExhaustedError`), guard `if threadStarted: joinThread(thread)`, and set `threadStarted = true` immediately after `createThread(...)`.
   - **Bug 4 (`drain` per-wakeup heap allocation + reentrancy safety, `L91`):** Hoist a reusable `var gDrainBatch = newSeqOfCap[ManagerReply](16)` owned by the GTK main thread, and swap it into a local sequence per wakeup (`var batch = move(gDrainBatch); batch.setLen(0); defer: (batch.setLen(0); if gDrainBatch.len == 0: gDrainBatch = move(batch))`) — zero steady-state allocations AND 100% reentrancy-safe if a GTK callback ever pumps a nested main loop!
   - *(Live audit verification: `acquireBindLock` at `L184` runs strictly single-threaded before `createThread` at `L211`, so `manager_control.c`'s `SIGALRM` handler never races the worker thread.)*
2. **`d-i/debian/scripts/native/labwc-help/application.nim` (`L831-843`, `L1153-1178`):**
   - *(Live audit verified: `readOnly()` at `L580-597` already calls `cancel(u.stateDeadline)` and `u.stateLane.stop()` when `not u.writer.writing`; `contentFailed()` at `L960-970` already calls `cancel(u.metadataDeadline)`, `u.contentLane.stop()`, and `u.contentAlive = false`; and `workers.nim` `L89-194` already wraps both worker threads in `try ... except CatchableError:` + `defer: lane.markDone()`.)*
   - For explicit local symmetry with `L826` and `L1161` (and defense-in-depth if `u.writer.writing` invariants ever change), add explicit `u.stateLane.stop()` at `L833` when `u.stateDeadline == 0`, and explicit `u.contentLane.stop()` at `L1168` when `u.metadataDeadline == 0`.

---

## 4. Work Package 3 — Veth Networking, Lightweight Proxies, eBPF, Watchdog & Self-Healing

### Task 3.1: Optimize `runSchema2Broker()` Main Event Loop (`managed_veth_broker.nim:18837-19022`)
- **Owner File:** `d-i/debian/scripts/native/networking/managed_veth_broker.nim` (`L13777`, `L18837-19022`)
- **Live Verified Findings:**
  1. **Redundant double listener stat walks (`L18841` & `L18880`):** `verifyAdminListener(listener)` and `verifyWorkloadListener(workListener)` run **both** before `waitBrokerRaw()` (`L18841`) and immediately after `waitBrokerRaw()` (`L18880`) on every poll wakeup (4 redundant `fstat`+`lstat`+ancestor walks per event).
     - **Fix:** Keep `routeInvalidatedRaw() != 0` pre-poll check at `L18842`, keep the post-wakeup `verifyAdminListener(listener)` / `verifyWorkloadListener(workListener)` check right before handling IPC/accept (`L18880`) and on route/watchdog ticks — cutting steady-state stat walks in half while preserving exact TOCTOU verification on every `acceptAdmin()` / `acceptWorkload()`.
  2. **Route-burst debounce blind spot & `EINTR` bug (`L18904-18913`):**
     - Currently polls ONLY `watch` (`rp`) for up to `routeDebounceMs` (`100 ms`), ignoring `resolvedOwnerPidfd(inputs.resolved)` and `state.graph` DNS child pidfds, and breaks immediately on `if r <= 0: break` (`L18909`), aborting debounce prematurely on `EINTR`!
     - **Fix:** Hoist `var watchPolls = newSeqOfCap[TPollfd](8)` outside the `while` loop; populate it from `polls[1 ..< busIndex]` (with `revents: 0`, covering `watch`, `resolvedOwnerPidfd`, and ALL `state.graph` DNS child pidfds without any fixed-array truncation risk!); inside the debounce loop, retry on `r < 0 and osLastError() == OSErrorCode(EINTR)`, revoke immediately on any other `r < 0`, `break` cleanly on `r == 0`, revoke immediately if any `watchPolls[k].revents != 0` for `k >= 1` (infrastructure child exit!), and drain `watch` on `watchPolls[0].revents != 0` (revoking on error flags or drain failure).
  3. **Pending-query head-of-line starvation, redundant copy, O(N²) compaction & triple sort (`L13777`, `L18900`, `L18932`, `L18954`, `L18961-19021`):**
     - Currently processes at most **one** stage of **one** pending query per wakeup (`elif readable < 0 and (flags and POLLIN) != 0: readable = i`) and then jumps to `continue` (`L19008`), starving `acceptWorkload` (`L19009-19021`).
     - `L18982` executes `pending[readable].selected = handoff` (copying heavy `EffectiveCandidate` instead of `move(handoff)`!).
     - `L18993-18994` compacts closed peers with `for i in countdown(pending.high, 0): if pending[i].peer.fd < 3: pending.delete(i)` — O(N²) shifting of heavy `PendingWorkloadQuery` structs.
     - `L18900` allocates a fresh `affected` seq each turn, and `affected.sort(SortOrder.Descending)` runs up to **three times** (`L18932`, `L13777` inside `revokeLostHostDns`, and `L18954`), even though `revokeAffectedWorkloads` (`L13748-13753`) does not require descending order!
     - **Fix:**
       - Use stack `var readyQueries: array[4, int]` + `var readyQueryCount = 0` (zero heap alloc!) for ready stage-1 queries (`query.selected.generation.len == 0`) AND `var readyAdmit = -1` for the first ready stage-2 admission (`query.selected.generation.len != 0`).
       - When `not administrative`:
         1. Run stage-1 `for qIdx in 0 ..< readyQueryCount:` with `let readable = readyQueries[qIdx]` (preserving the variable name `readable` so `pending[readable].expires=min(pending[readable].deadline,deadlineAfter(requestDeadlineMs))` matches `tools/check_managed_network_checkpoint.py:568` verbatim!), breaking immediately on `stoppingRaw() != 0 or routeInvalidatedRaw() != 0`, and storing `pending[readable].selected = move(handoff)`.
         2. If `readyAdmit >= 0 and stoppingRaw() == 0 and routeInvalidatedRaw() == 0`, move out `peer`, `selected`, `peerDeadline` from `pending[readyAdmit]` and reset `pending[readyAdmit].peer.fd = -1; pending[readyAdmit].peer.pidfd = -1`.
       - Replace the `pending.delete(i)` loop (`L18993-18994`) with a single O(N) in-place compaction pass (`var keep = 0; for i in 0 ..< pending.len: if pending[i].peer.fd >= 3: (if keep != i: pending[keep] = move(pending[i])); inc keep; pending.setLen(keep)`).
       - **Zero-starvation `acceptWorkload` ordering:** After handling `if administrative:` (which still runs first and `continue`s), when `(polls[workloadIndex].revents and POLLIN) != 0 and stoppingRaw() == 0 and int64(pending.len) < pendingLimit`, accept the waiting workload peer into `pending` **BEFORE** invoking `serveNativeWorkload` (`if peer.fd >= 3:`) — while `polls[workloadIndex]` is still fresh from the current poll and BEFORE `serveNativeWorkload`'s `continue`!
       - Hoist `var affected = newSeqOfCap[int](16)` outside the `while` loop (populating via `signaledWorkloads` after `affected.setLen(0)`) and remove the two redundant sorts at `L18932` and `L13777`, keeping ONLY the single authoritative descending sort at `L18954` right before `for i in affected: ... live.delete(i)`.

### Task 3.2: False-Kill-Proof & Spin-Proof Systemd Watchdog Heartbeats & Transient Uplink-Flap Self-Healing
- **Owner Files:**
  - `d-i/debian/scripts/native/networking/managed_veth_broker.nim` (`L150-175`, `L18837-19022`)
  - `d-i/debian/hooks/target/etc/systemd/desktop/system/app-veth.service`
  - `d-i/debian/hooks/target/etc/systemd/common/system/hardware-tuning.service.tmpl`
  - `d-i/debian/scripts/native/hardware/broker_main.nim` (`L40-106`) & `d-i/debian/scripts/native/hardware/broker_loop.nim` (`L19-27`, `L165-194`, `L229-257`)
- **Live Findings:**
  1. Neither `app-veth.service` nor `hardware-tuning.service.tmpl` enables `WatchdogSec=`, so a wedged netlink/ioctl/helper reactor goes undetected by systemd.
  2. `app-veth.service` uses `Delegate=cpu cpuset memory pids` + `DelegateSubgroup=broker` but lacks `OOMPolicy=continue` (meaning an OOM event in a workload child leaf can tear down the broker itself!).
  3. At `managed_veth_broker.nim:18914-18916`, a single transient failure of `verifyNativeBootstrap()` during a laptop Wi-Fi roam or suspend/resume tears down ALL active workloads and exits `1` (burning through `StartLimitBurst=5` in `5min`), even though `defaults.lua:40-45` already configures `lifecycle.recovery = { max_attempts = 3, initial_delay_ms = 250, maximum_delay_ms = 4000, window_ms = 60000 }`!
  4. **False-kill sizing proofs:** `defaults.lua:26-28` configures `prepare_timeout_ms=30000`, `commit_timeout_ms=30000`, `rollback_timeout_ms=30000` (so `serveAdmin` reload can take up to 60 s and retiring 3 workloads serially at `L18955` can take up to 90 s); `hardware/broker_main.nim:84-86` runs 50 s `policyEffect` + 25 s Intel + 25 s NVIDIA helpers inside a single `reconcile()` while `child_runner.nim` invokes `reactor.pump()`.
- **Implementation:**
  1. **Broker Watchdog (`managed_veth_broker.nim` + `app-veth.service`):**
     - Extend `mb_notify_progress` (`L150-175`) with phase `5` (`"WATCHDOG=1"`) and add `mb_watchdog_interval_ms()` strictly parsing `WATCHDOG_USEC` (positive decimal uint64, zero `atoi`/trailing junk) + verifying `WATCHDOG_PID` (if set, strict positive decimal equal to `getpid()`), returning `usec / 2000` clamped to `[1000, 30000]` ms (or `0` when unset/mismatched).
     - Add helper `maybeNotifyWatchdog(watchdogMs: int64; nextWatchdogAt: var int64)` checking `watchdogMs > 0 and monotonicMillis() >= nextWatchdogAt`, emitting `discard notifyProgressRaw(5)`, and advancing `nextWatchdogAt = monotonicMillis() + watchdogMs`.
     - **CRITICAL `continue` / `timeout == 0` SPIN PREVENTION (`L18840-19022`):** Notice `serveAdmin` (`L19004`) and `serveNativeWorkload` (`L19008`) execute `continue` BEFORE the bottom of the `while` loop! Therefore call `maybeNotifyWatchdog(watchdogMs, nextWatchdogAt)`:
       1. **At the TOP of the `while` loop right before computing `pollDeadline` / `timeout`** (guaranteeing `nextWatchdogAt > now` before EVERY `waitBrokerRaw` call!),
       2. Immediately after `waitBrokerRaw` returns,
       3. Between serial `retireWorkload` iterations (`L18955`),
       4. Inside the transient-flap recovery loop (`L18914`), and
       5. Right before and after `serveAdmin` (`L18997`) and `serveNativeWorkload` (`L19006`).
       Never emit `WATCHDOG=1` from a background thread.
     - Add `WatchdogSec=120s` and `OOMPolicy=continue` to `d-i/debian/hooks/target/etc/systemd/desktop/system/app-veth.service` (keeping `Restart=on-failure`, `RestartSec=2s`, `StartLimitIntervalSec=5min`, `StartLimitBurst=5`, `Delegate=cpu cpuset memory pids`, `DelegateSubgroup=broker` intact).
  2. **Transient Uplink-Flap Self-Healing (`managed_veth_broker.nim:18914-18916`):**
     - When `routeEventSeen` triggers `verifyNativeBootstrap(state, candidate, resumeDeadline, true)` and it returns `false` while `remainingMillis(resumeDeadline) > 0` and `stoppingRaw() == 0`:
       - Retry up to `candidate.transport.lifecycle.recovery.maxAttempts` with bounded exponential backoff (`initialDelayMs` → `maximumDelayMs`, capped by `remainingMillis(resumeDeadline)`).
       - During backoff, wait via `waitBrokerRaw` on `watchPolls` (`watch`, `resolvedOwnerPidfd`, and `state.graph` pidfds — zero `sleep()`!) — retrying on `EINTR`, draining any further route bursts on `watch`, pulsing `maybeNotifyWatchdog`, and aborting immediately to `revokeInfrastructure` if any infrastructure child exits or `stoppingRaw() != 0`.
       - Never relax any security gate: workloads whose pinned uplink changed are still fenced/retired immediately once bootstrap re-qualifies. Only if all recovery attempts fail or `resumeDeadline` expires, execute `revokeInfrastructure(...)` and return `1`.
  3. **Hardware Broker Watchdog (`hardware-tuning.service.tmpl` + `hardware/broker_main.nim` + `hardware/broker_loop.nim`):**
     - Add `WatchdogSec=120s` to `d-i/debian/hooks/target/etc/systemd/common/system/hardware-tuning.service.tmpl`.
     - In `hardware/broker_loop.nim`: add `watchdogNotify: proc() {.closure.}`, `watchdogIntervalMs, nextWatchdog: int64` fields onto `Reactor`, helper `maybeNotifyWatchdog(reactor: Reactor; now: int64)`, and optional default parameters `watchdogNotify: proc() {.closure.} = nil; watchdogIntervalMs = 0'i64` onto `run*` (preserving 100% source compatibility with existing 3-argument test callers!).
     - **Arming, spin-safety & shutdown order:** Arm `reactor.watchdogNotify`/`reactor.watchdogIntervalMs`/`reactor.nextWatchdog = nowMillis() + watchdogIntervalMs` **right after `readyNotify()` (`L235`)**, clear `reactor.watchdogNotify = nil` in `finally:`, pulse `reactor.maybeNotifyWatchdog(now)` at the **TOP of `run()`'s `while` loop** (preventing `if reactor.serveOne(): continue` from starving `WATCHDOG=1` under request bursts!), AND pulse inside `pump()` (clamping `wait` to `min(wait, int(max(0'i64, reactor.nextWatchdog - now)))` when `reactor.watchdogIntervalMs > 0`) so 25–50 s helper chains pumped via `child_runner.nim` never false-trip `WatchdogSec=120s`!
     - In `hardware/broker_main.nim:97-105`, parse `WATCHDOG_USEC` + verify `WATCHDOG_PID` (clamping `usec div 2000` to `[1000, 30000]` ms) and pass `proc() = notifyService(notifyPath, "WATCHDOG=1")` + interval into `reactor.run(...)`.

### Task 3.3: Eliminate Redundant Per-Packet BPF Map Lookups & Harden `app-veth-podman.nim`, `managed_network_bpf_loader.c` & Inline-C Networking Sites
- **Owner Files:**
  - `d-i/debian/scripts/native/networking/managed_network_cgroup.bpf.c` (`L75-99`, `L634-821`, `L1265-1278`, `L1377-1536`)
  - `d-i/debian/scripts/native/app-veth-podman.nim` (`L33-45`, `L90`, `L97-110`, `L153`, `L159`, `L162`, `L167`, `L169`, `L204`)
  - `d-i/debian/scripts/native/networking/managed_network_bpf_loader.c` (`L1160-1163`)
  - `d-i/debian/scripts/native/networking/managed_network_service_owner.nim` (`L363`, `L1593`, `L1624`, `L1651`)
  - `d-i/debian/scripts/native/networking/managed_network_workload_ipc.nim` (`L151`, `L227`)
  - `d-i/debian/scripts/native/networking/managed_network_resolved.nim` (`L134`)
  - `d-i/debian/scripts/native/networking/managed_veth_broker.nim` (`L1308`, `L1312`)
- **Implementation:**
  1. **`managed_network_cgroup.bpf.c` — Eliminate Redundant Second `mn_socket_caps` Hash Lookup on EVERY Packet, Connect & Socket Creation (`L75-99, 634-821, 1265-1278, 1377-1536`):**
     - **Live Verified Hot-Path Defect:** `owner(id)` (`L85-99`) already performs `socket_cap(id, o)` (`bpf_map_lookup_elem(&mn_socket_caps, &id)` + 8 validation checks + `mn_socket_fault`) and discards `q`. Then `transport_packet_rate()` (`L1381`), `related_transport_error()` (`L1273`), `address_check()` (`L666, L776`), and `mn_create()` (`L796`) perform a **100% redundant second BPF hash lookup** on `mn_socket_caps` on every single ingress/egress packet, connect, and socket creation!
     - **Fix:** Introduce `static __always_inline const struct mn_owner *owner_with_cap(__u64 id, struct mn_socket_cap **cap_out)` (keeping `owner(id)` as a 1-line wrapper `return owner_with_cap(id, 0);`):
       - In `packet()` (`L1408`): call `struct mn_socket_cap *q = 0; const struct mn_owner *o = owner_with_cap(id, &q);` ONCE and pass `q` directly into `transport_packet_rate(skb, o, q, proto, offset, ingress)` (`L1377`, checking `if (!q || mn_socket_fault(q->fault, o)) return 0;` for BPF verifier null-narrowing) and `related_transport_error(skb, o, q, id, family, offset, local, packet_bytes, ingress)` (`L1273`; **update `tools/check_managed_network_checkpoint.py:128` to match!**).
       - In `address_check()` (`L634`): **PRESERVE THE EXACT SIGNATURE** `static __always_inline int address_check(struct bpf_sock_addr *ctx,int v6,int connecting)` (required verbatim by `d-i/debian/tests/test_kernel_veth_networking.py:6825`!), call `struct mn_socket_cap *q = 0; const struct mn_owner *o = owner_with_cap(id, &q);`, and reuse `q` directly at `L666` and `L776`.
       - In `mn_create()` (`L792-798`): call `struct mn_socket_cap *q = 0; const struct mn_owner *o = owner_with_cap(id, &q);` and reuse `q` directly at `L796`.
     - **CRITICAL VERIFIER / TEST-RUNNER INVARIANT:** Do **NOT** replace `bpf_skb_load_bytes(skb, 0, &version, 1)` (`L1414`) with `skb->protocol` — synthetic `BPF_PROG_TEST_RUN` runners leave `skb->protocol == 0`!
  2. `app-veth-podman.nim`:
     - `L33-45` (`pv_init`) & `L97-110` (`pv_ready`): set `SIGPIPE` to `SIG_IGN` once in `pv_init` (never toggle process-wide `sigaction` inside `pv_ready`).
     - `L90` (`pv_wait`): wrap `read(pv_signal, &info, sizeof info)` in `do { ... } while (n < 0 && errno == EINTR);`.
     - Add `static pid_t pv_waitpid_nohang(pid_t pid, int *status)` with `do { rc = waitpid(pid, status, WNOHANG); } while (rc < 0 && errno == EINTR);` and use it at **ALL FIVE** bare `WNOHANG` sites (`L153, L159, L162, L169, L204`).
     - At `L167` (`pv_cleanup_child`): check `int prc = poll(&f, 1, left); if (prc < 0 && errno != EINTR) return -1; if (prc > 0 && (f.revents & (POLLERR | POLLNVAL))) return -1;` to prevent a 2-second 100% CPU busy-spin on a broken `pidfd`!
  3. `managed_network_bpf_loader.c:1160-1163` (`mn_bpf_pool_candidates`):
     - Clamp the transient `ENOENT` retry `poll(NULL, 0, ...)` wait to `min(10, remaining_ms)` against `deadline` so the scan never overshoots its absolute deadline.
  4. `managed_network_service_owner.nim`:
     - `L363` (`ms_cpuset_value`): explicit `if (n == SIZE_MAX) return -1;` defense-in-depth before `malloc(n + 1)`.
     - `L1593` (`ms_recover_namespace`), `L1624` (`ms_read_thread_ids`), `L1651` (`ms_worker_affinity`): assert explicit `!expected || expected > 65535` (and `cap <= 1048576`) inside `ms_read_thread_ids` & `ms_worker_affinity` directly (not solely relying on caller `ms_worker_population`), guaranteeing overflow-free `calloc`/`malloc` and `NULL` cleanup on every exit path.
  5. `managed_network_workload_ipc.nim`:
     - `L151` (`mw_listen`): replace `strcpy(a.sun_path, path)` with `size_t len = strnlen(path, sizeof a.sun_path); if (!len || len >= sizeof a.sun_path) return -1; memcpy(a.sun_path, path, len + 1);`.
     - `L227` (`mw_creds_line`): replace `sscanf(line + strlen(key), "%u%u%u%u%n", ...)` with a strict zero-allocation ASCII decimal uint32 parser (explicit tab/space delimiters, overflow check, exact trailing `\n`).
  6. `managed_network_resolved.nim`:
     - `L134` (`mnr_process`): replace `sscanf(line, "\nUid:\t%u\t%u\t%u\t%u", ...)` with a strict exact tab-separated ASCII uint32 parser (verifying exact trailing `\n` too).
  7. `managed_veth_broker.nim`:
     - `L1308`, `L1312` (`mb_qdisc_self_test`): replace `strcpy(..., "mq")` / `strcpy(..., "fq")` with `memcpy(..., "mq", 3)` / `memcpy(..., "fq", 3)`.

---

## 5. Work Package 4 — C / C23 Safety, Stack-Bloat Elimination, Secret Zeroization, `pidfd` Reaping & Transport Hardening

### Task 4.1: Eliminate All 25 Remaining Banned `strcpy`, `sscanf` & `getpass` Calls & Trim Oversized Stack Buffers Across Native C & Inline-C Files
- **Exact Live-Verified Banned-API Sites (100% of hits across `d-i/debian/scripts/native/`):**
  1. **`d-i/debian/scripts/native/web-apps/manager_gtk.c:127-151` (`j_read_string`):**
     - **Confirmed Defect:** Uses `sscanf(val + 1, "%4x", &code)` (accepts leading whitespace/`+`/`-` and partial hex) AND restricts `code >= 32 && code < 127`, **silently dropping all non-ASCII Unicode characters** (`\u00e9`, `\u2014`, emoji surrogate pairs) in Web App titles/descriptions!
     - **Fix:** Implement `static int parse_hex4(const char *p, uint32_t *out)` validating 4 exact ASCII hex digits, decode UTF-16 surrogate pairs (`0xD800..0xDBFF` + `\u` + `0xDC00..0xDFFF`), reject lone surrogates and control chars (`cp < 0x20 || cp == 0x7F || (cp >= 0x80 && cp <= 0x9F)`), and emit UTF-8 via `g_string_append_unichar(out, (gunichar)cp)`.
  2. **`d-i/debian/scripts/native/calendar/ical_adapter.c:157,163,190`:**
     - Replace `bounded_text` + `strcpy` double-scan with single-pass `static int bounded_copy(const char *src, size_t max, int empty, char *dst)` using `strnlen(src, max + 1)` + `memcpy(dst, src, len + 1)`.
  3. **All remaining inline-C `strcpy` sites (replace with `strnlen`-verified `memcpy`):**
     - `d-i/debian/scripts/native/application/configured_scope.nim:166`
     - `d-i/debian/scripts/native/application/persistent_resources.nim:1250`
     - `d-i/debian/scripts/native/application/webapp_supervisor.nim:77`
     - `d-i/debian/scripts/native/hardware/installer_main.nim:75`
     - `d-i/debian/scripts/native/hardware/nvidia_smi.nim:31,38`
     - `d-i/debian/scripts/native/network-sharing-identity.nim:36`
     - `d-i/debian/scripts/native/output-state.nim:155`
     - `d-i/debian/scripts/native/output-wayland.nim:166,251,532,634,646` (also fix error-path resource leak at `L342`: destroy `c->registry` via `wl_proxy_destroy` when non-NULL before `wl_display_disconnect`)
     - `d-i/debian/scripts/native/output-workspace.nim:230`
  4. *(Already covered in WP3.3: `managed_network_workload_ipc.nim:151,227`, `managed_network_resolved.nim:134`, `managed_veth_broker.nim:1308,1312`; and `transfer_guard.c:365,372` `getpass()` in Task 4.2 below.)*
- **Oversized C/Inline-C Stack Buffer Reductions (eliminating `-fstack-clash-protection` multi-page probe spikes):**
  - `d-i/debian/scripts/native/network-sharing-identity.nim:107` (`ni_account`): currently declares **`char buf[65536], gb[65536];`** (**128 KiB on stack** — 32 stack-clash probe pages!). Trim to 16 KiB stack buffer(s) with bounded `ERANGE` heap retry up to 64 KiB (adding `#include <stdlib.h>` if not present!).
  - `d-i/debian/scripts/native/podman-devops-serve.nim:32` (`podman_api_account`): currently declares `char buf[65536];` (**add `#include <stdlib.h>`** and trim to 16 KiB with bounded `ERANGE` heap retry up to 64 KiB).
  - `d-i/debian/scripts/native/session/account.nim:25` (`native_account` — linked into dozens of desktop apps + `--threads:on` `webapp-manager`!): currently declares `char buffer[65536];` (`<stdlib.h>` already included at `L20`) — trim to 16 KiB with bounded `ERANGE` heap retry up to 64 KiB.
  - `d-i/debian/scripts/native/application/persistent_resources.nim:955, 1212`: trim `64 KiB` / `32 KiB` `getgrnam_r` / `getpwuid_r` stack buffers to 16 KiB with bounded `ERANGE` heap retry up to 64 KiB.
  - `d-i/debian/scripts/native/labwc-appearance/bounded_transport.c:291` (`ap_account_home`): trim `64 KiB` `getpwuid_r` stack buffer to 16 KiB with bounded `ERANGE` heap retry up to 64 KiB (after adding `#include <stdlib.h>`).

### Task 4.2: Complete Secret Zeroization, `transfer_guard.c` & `archive_mozlz4.c` Hardening, `registry_fs.c` Heap Buffers, `icon_store.c` Hygiene, NULL Guards, `pidfd` Reaping & libcurl Hardening
1. **`d-i/debian/scripts/native/transfer/transfer_guard.c` (`L209-211`, `L364-384`, `L416`, `L554`) & `transfer/archive_mozlz4.c:45`:**
   - **Replace obsolete `getpass()` (`transfer_guard.c:365, 372`):** Implement a self-contained `static int read_passphrase(const char *prompt, char *out, size_t cap)` opening `/dev/tty` (`O_RDWR | O_NOCTTY | O_CLOEXEC`, falling back to `STDIN_FILENO` when non-tty), disabling `ECHO` via `tcgetattr`/`tcsetattr` (with guaranteed restore on exit), reading bounded bytes with `EINTR` handling into a caller stack buffer `char[1025]`, and wiping all buffers via `explicit_bzero` on every exit path (eliminating obsolete `getpass()` and its lingering un-wiped glibc static buffer!).
   - **Short-write / `EINTR` loops (`L378-380`, `L554`):** Add a tiny `write_all(int fd, const void *buf, size_t len)` helper with `EINTR` + partial-write loop and use it for both `secret_pipe[1]` (`L378-380`) and `.aria2-dht` (`L554`).
   - **Truncation & dumpability guards (`L209-211`, `L416`):** Check `n > 0 && (size_t)n < sizeof descriptor` and `size > 0 && (size_t)size < sizeof path - 1` on `snprintf`/`readlink` (`L209-211`); add `prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)` in `transfer_run` child (`L416`) when `password != 0`.
   - **`transfer/archive_mozlz4.c:45`:** Add `!path || !*path || getgid() != getegid()` guard at entry of `archive_mozlz4()` before calling `open(path, ...)`.
2. **End-to-End `http_auth` Secret Zeroization & Crash Recovery (`engine_wpe.c` + `manager_gtk.c` + `webapp_supervisor.nim`):**
   - **`d-i/debian/scripts/native/web-apps/engine_wpe.c`:**
     - **`L1544-1637` (`on_control_event`):** Stack buffer `char buf[MAX_CTRL_FRAME + 1]` holds raw JSON HTTP Basic/Digest `"username"` and `"password"` on `consent-reply` frames. Wipe via `explicit_bzero(buf, (size_t)n)` on **EVERY** return path after `recvmsg` succeeds (`n > 0`), including the early return at `L1561`!
     - **`L1297` (`on_process_terminated`):** Change `cancel_pending_consent(e, FALSE)` → `cancel_pending_consent(e, TRUE)` during WebProcess crash auto-recovery so any open supervisor consent dialog is dismissed cleanly instead of remaining stranded on screen after WebProcess restarts.
     - **`L1234-1242` (`on_load_changed` `WEBKIT_LOAD_FINISHED`):** When `is_main && !e->showing_error_page && !e->load_failed` and `e->crash_count > 0` and `(g_get_monotonic_time() - e->crash_window_start_us) > 30 * G_USEC_PER_SEC`, reset `e->crash_count = 0` and `e->crash_window_start_us = 0`.
   - **`d-i/debian/scripts/native/web-apps/manager_gtk.c:2900-2920`:**
     - Pre-size `GString *reply = g_string_sized_new(1024)` (avoiding unwiped heap reallocations during password JSON escaping), wipe `explicit_bzero(reply->str, reply->allocated_len)`, and clear `ctx.pass_entry` unconditionally whenever `ctx.is_http_auth && ctx.pass_entry != NULL` via `gtk_editable_set_text(GTK_EDITABLE(ctx.pass_entry), "")` before `gtk_window_destroy(win)` (even on Deny/Escape/timeout!).
   - **`d-i/debian/scripts/native/application/webapp_supervisor.nim` (`sendControlFrame`/`recvControlFrame`, `L968-984`, `L1241-1250`):**
     - Import `explicit_bzero` via `header: "<string.h>"` (NOT `<strings.h>`, matching `_GNU_SOURCE` in `compile_command()`), add safe `wipeBytes`/`wipeString(s: var string)` + `wipeJsonField(node: JsonNode; key: string)` helpers checking **`node != nil and node.kind == JObject and node.hasKey(key) and node[key].kind == JString`** (so non-`http_auth` consent replies NEVER crash with `KeyError`!), and zeroize **ALL FOUR** transient credential copies:
       1. `recvControlFrame`'s raw receive buffer,
       2. `reply["password"]`/`reply["username"]` **unconditionally in a `defer:` whenever `st == 1`** (even on nonce mismatch or `deny`!) plus **`var u` / `var p`** (change `let` → `var` at `L1246-1247` so `wipeString(u)` / `wipeString(p)` compile!),
       3. `outFrame["password"]`/`outFrame["username"]` at `L981-984`, and
       4. `sendControlFrame`'s serialized JSON payload string in a `defer:` right after `send`!
3. **`d-i/debian/scripts/native/web-apps/registry_fs.c` (`L255-282`, `L401-407`) — Eliminate 160 KiB + 64 KiB Worker-Thread Stack Buffers (EXACT RETURN SEMANTICS!):**
   - **Live Verified Stack-Clash Hazard:** `webapp_policy_read` (`L261`) declares `char verify[65537];` (**64 KiB stack**) and `matches()` (`L403`, called by `webapp_replace`/`webapp_remove`) declares `char verify[WA_LIMIT + 1U];` (**160 KiB stack**!) inside `labwc-webapp-manager`'s `--threads:on` worker thread, colliding directly with WP1.1's `-fstack-clash-protection` (40 page probes per call!).
   - **Exact Compiler- & Security-Safe Fix:**
     - In **`webapp_policy_read()` (`L255-282`)**: add NULL guards (`!defaults || !policy || !defaults_len || !policy_len || !cap || cap > 65537U`), declare `char *verify = NULL;` before `goto done;`, allocate `verify = (char *)malloc(cap); if (!verify) goto done;`, and `free(verify);` in `done:` (returns `-1` on OOM and closes `fd`).
     - In **`matches()` (`L401-407`)**: allocate `char *verify = (char *)malloc(WA_LIMIT + 1U);` and on OOM **return `0` (FALSE — NEVER `-1`!)**, matching `matches_blob()` at `L538`! (`matches()` has no local `fd` and is called as `if (!matches(...)) return -1;`; returning `-1` would make `!(-1) == 0` and bypass concurrency conflict verification!). Compute `int ok = (!len) ? (n == WA_MISSING) : (n >= 0 && (size_t)n == len && !memcmp(verify, expected, len)); free(verify); return ok;`, keeping `test_webapp_contracts.py:880-884` invariants untouched.
4. **`d-i/debian/scripts/native/web-apps/identity_glib.c` (`L34`, `L99`, `L118`) & `web-apps/icon_store.c` (`L188`, `L410-440`, `L500`):**
   - In `identity_glib.c`: add `!canonical || !origin || !canonical_cap || !origin_cap` guard in `webapp_uri` (`L34`); add `!out || (alen > 0 && !a) || (blen > 0 && !b)` guards in `webapp_revision` (`L99`) and `webapp_revision_bytes` (`L118`); guard `if (alen > 0) g_checksum_update(...)` / `if (blen > 0) g_checksum_update(...)` in `webapp_revision` so zero-length `NULL` slices never trigger GLib `g_return_if_fail(data != NULL)` critical warnings.
   - In `icon_store.c`:
     - Install static silent `png_silent_error(png_structp png_ptr, png_const_charp msg)` (`(void)msg; longjmp(png_jmpbuf(png_ptr), 1);`) and `png_silent_warn(png_structp png_ptr, png_const_charp msg)` (no-op) callbacks in BOTH `png_create_read_struct` (`L188`) and `png_create_write_struct` (`L500`) — eliminating `libpng warning: iCCP:` / `libpng error:` stderr leakage (matching `decode_jpeg_rgba`'s `jpeg_output_noop` at `L288`!).
     - In `scale_to_128_rgba` (`L406-468`), hoist `const double scale_x = (double)sw / (double)tw;`, `const double scale_y = (double)sh / (double)th;`, and `const double inv255 = 1.0 / 255.0;` outside the nested loops (eliminating ~4.2M floating-point divisions per 2048×2048 icon!).
5. **`d-i/debian/scripts/native/calendar/dav_http.c:63-97`, `calendar/phone_http.c:104-154` & `calendar/private_worker.c:310-313`:**
   - **`dav_http.c`:** Add `static unsigned dav_global_refs = 0;` with `dav_curl_global_acquire()` / `dav_curl_global_release()` helpers (called symmetrically on BOTH early `lc_dav_open` failure returns `L72`/`L76` AND `lc_dav_close`) so closing one handle never tears down global OpenSSL/libcurl state while another session is active or leaks a refcount on error!
   - **`phone_http.c`:** Bring TLS/HTTP hardening into strict parity with `dav_http.c`: add `CURLOPT_SSLVERSION, (long)CURL_SSLVERSION_TLSv1_2`, `CURLOPT_REDIR_PROTOCOLS_STR, "https"`, `CURLOPT_UNRESTRICTED_AUTH, 0L`, `CURLOPT_PATH_AS_IS, 1L`, `CURLOPT_ACCEPT_ENCODING, "identity"`, `CURLOPT_HTTP_CONTENT_DECODING, 0L`, `CURLOPT_MAXFILESIZE_LARGE, (curl_off_t)sizeof(reply->body)`; check `snprintf` truncation (`int an = snprintf(...); if (an < 0 || (size_t)an >= sizeof(authorization)) goto done;`) at `L126`; on `result != 0`, wipe `explicit_bzero(reply->body, sizeof reply->body)` **AND** reset `reply->body_len = 0`; and guard `curl_global_init`/`cleanup` with a static reference counter helper.
   - **`private_worker.c:310-313` (`lc_worker_read_step`):** Change `if (n < 0 && errno == EINTR) return 1;` to `if (n < 0 && errno == EINTR) continue;` (keeping `EAGAIN`/`EWOULDBLOCK` returning `1`) so a transient signal never prematurely truncates a 64 KiB read slice.
6. **`d-i/debian/scripts/native/labwc-appearance/bounded_transport.c:1-25, 124-140, 164-233, 291` (affects ALL 7 appearance binaries + `calendar-ui` + `calendar-extension`!):**
   - **CRITICAL HEADER & INIT-ORDER REQUIREMENTS:** Currently `bounded_transport.c` does **NOT** include `<stdlib.h>` or `<sys/syscall.h>`! Add `#include <stdlib.h>` and `#include <sys/syscall.h>`, AND declare `int pidfd = -1;` at `L164` **BEFORE** any `goto cleanup;` (`L171`) — never after `posix_spawn` (`L201`)!
   - **Eliminate 20 ms `poll(NULL, 0, 20)` busy-polling with zero `POLLERR|POLLNVAL` spin risk:** Assign `pidfd = (int)syscall(SYS_pidfd_open, pid, 0U);` immediately after `posix_spawn` (`L201`, closing `close_fd(&pidfd);` in `cleanup:`). In BOTH the post-EOF wait (`L230`) AND `terminate_and_reap(pid, &pidfd)` (`L124-140`, keeping `kill(-pid, SIGKILL)` for full process-group termination!), when `*pidfd >= 0` poll `struct pollfd pf = {*pidfd, POLLIN, 0}; int prc = poll(&pf, 1, left);` — and if `(prc < 0 && errno != EINTR) || (prc > 0 && (pf.revents & (POLLERR | POLLNVAL)))`, close `close_fd(pidfd);` so a broken `pidfd` degrades cleanly to `poll(NULL, 0, left < 20 ? left : 20)` instead of spinning at 100% CPU!
7. **`d-i/debian/scripts/native/application/preferences_eval.c`:**
   - **`L1456-1463` (`managed_preferences_evaluate`):** After `pidfd_send_signal(pidfd, SIGKILL, ...)`, loop `wait_ready(pidfd, reap_deadline)` + `reap_child(child, &status)` until reaped or `reap_deadline` expires (closing the early-wakeup zombie-leak race in long-running supervisors).
   - **`L1578-1580` (`web_literal_value`):** Add `if (!lua_checkstack(s, 4)) luaL_error(s, "literal stack");` as defense-in-depth at every recursive table depth.
8. **`d-i/debian/scripts/native/labwc-ai-model-install-root.nim:81-85`:**
   - Reduce transient SHA-256 streaming buffer from `malloc(1024 * 1024)` (1 MiB) to `131072` bytes (128 KiB, L2-cache resident, 8× lower peak RSS during model verification, identical SHA-256 throughput) with verified `free` + `EVP_MD_CTX_free` on all exit paths.

---

## 6. Work Package 5 — LuaJIT 2.1 Evaluator Hardening, Stack Efficiency & 52-File Policy Audit

### Task 5.1: Eliminate Stack Bloat & Harden All 5 LuaJIT C Evaluators
- **Live Audit Summary Across All 5 Evaluators:**
  - `networking/managed_network_eval.c`: in-process, `bounded_allocator` (8 MiB), `luaJIT_setmode(..., OFF)`, `"t"` text-only, empty env, `duplicate_key_scan`, `lua_cpcall`.
  - `transfer/download_policy.c`: in-process, `policy_alloc` (4 MiB), `luaJIT_setmode(..., OFF)`, `"t"` text-only, empty env, `lua_cpcall`.
  - `application/preferences_eval.c`:
    - `managed_preferences_evaluate`: forked worker with `close_range`, `PR_SET_DUMPABLE=0`, `RLIMIT_AS`, `RLIMIT_CPU`, seccomp BPF allowlist, `lua_atpanic`, `prepare_error_path`.
    - `managed_webapp_literal`: in-process, `web_literal_alloc` (8 MiB), `luaJIT_setmode(..., OFF)`, `"t"` text-only, `scan_declarative_limit`, `lua_cpcall`.
  - `labwc-appearance/extension_sandbox.c`: one-shot process with `RLIMIT_AS` (128 MiB), `RLIMIT_CPU=2`, `alarm(6)`, seccomp BPF allowlist, `lua_atpanic`, `prepare_error_path`.
  - `tomat_config_eval.c`: one-shot process with `RLIMIT_AS` (256 MiB), `RLIMIT_CPU=2`, `alarm(3)`, seccomp BPF allowlist, `lua_atpanic`, `prepare_error_path`.
- **Concrete Hardening & Performance Improvements:**
  1. **`d-i/debian/scripts/native/networking/managed_network_eval.c`:**
     - **Eliminate ~86 KiB recursive stack frames (`L234` `table_literal` & `L372` `write_table`) WITH ZERO `longjmp` LEAKS AND ZERO STACK-STRUCT BLOAT:**
       - **CRITICAL STACK & LEAK RULES:**
         1. Do **NOT** embed `[4096]` arrays by value inside stack structs (`4096 * 16 * 2 = 128 KiB` on stack — worse than 86 KiB!).
         2. Do **NOT** `malloc` inside `duplicate_key_scan()` or `write_table()` without storing the pointer on `evaluation e` — because `lua_pushlstring`/`lua_rawget` OOM inside `write_table()` `longjmp`s directly to `lua_cpcall`, which would leak any local `malloc`!
       - **Exact leak-free design:** Add `source_key *source_keys; json_key *json_keys; size_t source_key_used, json_key_used; int aborted;` onto `evaluation`. In `evaluate_json_internal()` (`L460-470`), allocate `e.source_keys = malloc(KEY_ARENA_LIMIT * sizeof(source_key))` and `e.json_keys = malloc(KEY_ARENA_LIMIT * sizeof(json_key))` (`KEY_ARENA_LIMIT = 4096U`) **BEFORE `lua_cpcall`**, check for `NULL` before proceeding, and `free(e.source_keys); free(e.json_keys);` **unconditionally AFTER `lua_close(state)`** (0 bytes on the C stack, 0 possible leaks even on `lua_cpcall` `longjmp`!). Inside recursive `table_literal` and `write_table`, enforce `e->source_key_used >= KEY_ARENA_LIMIT` / `e->json_key_used >= KEY_ARENA_LIMIT` fail-closed bounds, and **save & restore `size_t key_base = e->..._key_used;` on EVERY return path (both success and error)**!
     - **Eliminate `lua_getfield` (`L307` `require_schema` & `L403` `write_table`):** Replace `lua_getfield(state, 1, "schema")` and `lua_getfield(state, table, keys[n].key)` with `lua_pushlstring` + `lua_rawget` — zero `strlen` overhead and strictly metamethod-free lookup.
     - **Sticky abort flag (`L67-90`, `L299-304`, `L446-455`) — CRITICAL FREE-PATH GUARD:** Set `e->aborted = 1` in `instruction_guard` on instruction/deadline overflow. In `bounded_allocator()`, check **`if (budget->aborted) return NULL;` STRICTLY AFTER `if (!new_size)` (free path!) AND AFTER `if (block && new_size <= capacity) return old;`**! Putting `if (budget->aborted) return NULL;` before `if (!new_size)` would refuse `free()` during `lua_close(state)` and leak up to 8 MiB per aborted evaluation! Also check `e->aborted` in `evaluate_protected`.
     - **Explicit fail-closed `lua_atpanic` handler** right after `lua_newstate` at `L462` calling `_exit(2)` with zero stderr leakage.
  2. **`d-i/debian/scripts/native/transfer/download_policy.c` (`L1-97`):**
     - **Add `#include <unistd.h>`** (currently absent — required for `_exit(2)`!), install fail-closed `lua_atpanic` right after `lua_newstate` (`L94`), add sticky `int aborted;` on `struct policy_memory` set in `budget()` (`L51-54`) and checked in `policy_alloc()` **STRICTLY AFTER `if (!size)` (free path!) AND AFTER `if (block && size <= capacity) return ptr;`** (preventing 4 MiB leak on `lua_close`!), and check `if (!lua_checkstack(s, 8)) return 0;` in `evaluate` (`L62`).
  3. **`d-i/debian/scripts/native/application/preferences_eval.c`:**
     - Add `if (!lua_checkstack(state, 16)) worker_failure();` right after `luaL_newstate()` (`L1351`), and install fail-closed `lua_atpanic(s, panic_exit)` after `lua_newstate(web_literal_alloc, &w)` (`L1668`).
     - Replace all 6 `lua_getfield` calls (`L1062, 1089, 1096, 1107, 1198, 1217`) with a small `raw_field(state, idx, name)` helper using `lua_pushlstring` + `lua_rawget`.
  4. **`d-i/debian/scripts/native/tomat_config_eval.c` (`L233-262`):**
     - Move **`char first[INPUT_LIMIT], second[INPUT_LIMIT];` (`L243`, 64 KiB on C stack!)** to file-scope `static char first[INPUT_LIMIT], second[INPUT_LIMIT];` (matching sibling one-shot process `extension_sandbox.c:41` and eliminating 16 stack-clash probe pages!).
     - Add `if (!lua_checkstack(s, 16)) worker_failure();` right after `luaL_newstate()` (`L258-259`).
     - Enforce `if (geteuid() != getuid() || getegid() != getgid()) return 2;` at entry of `tomat_config_run` (verify callers in `labwc-tomat-*.nim` and tests before adding `getuid() == 0` rejection, since installer/root tests may invoke it as root with `uid == euid`).
  5. **`d-i/debian/scripts/native/labwc-appearance/extension_sandbox.c` (`L195-199`):**
     - Add `if (!lua_checkstack(state, 16)) fail();` right after `luaL_newstate()`.

### Task 5.2: Full 52-File Lua Policy Audit & Bytecode Gate Alignment
- Audit all **52** `.lua` / `.lua.tmpl` / `.lua.template` files across `d-i/debian/`:
  - `d-i/debian/hooks/target/etc/labwc/managed-network/*.lua*` (8 files)
  - `d-i/debian/hooks/target/etc/labwc/managed-apps/*.lua` & `applications.d/*.lua*` (35 files, including `app.lua.template`)
  - `d-i/debian/hooks/target/etc/labwc/web-apps/*.lua` (2 files)
  - `d-i/debian/hooks/target/etc/labwc/managed-tomat/*.lua` (2 files)
  - `d-i/debian/scripts/native/application/profiles.lua`, `transfer/download_policy.lua`, `labwc-appearance/resources/extension.example.lua` (3 files)
  - Plus the 2 non-native-evaluator files: `skel-desktop/.config/nvim/init.lua.tmpl` (Neovim LuaJIT) and `usr/share/wireplumber/scripts/p15s-speaker-profile.lua` (WirePlumber Lua 5.4, intentionally excluded from `lua_members()`).
- Confirm every declarative policy file strictly obeys the closed literal grammar (`return { ... }`, no duplicate keys, valid UTF-8, bounded depth/strings) without silently altering pinned policy values.
- **Operator-only follow-up note (`veth.lua.tmpl:95`):** `namespace_tuning.tcp.slow_start_after_idle = true` resets TCP cwnd after idle periods on interactive HTTP/2/SOCKS5 flows; do **not** alter `veth.lua.tmpl` silently because policy-snapshot tests pin authored defaults — leave `slow_start_after_idle = false` as an explicit operator tuning choice.

---

## 7. Work Package 6 — Event-First Self-Healing, Zero-Breakage SSO Buffer Foundation & Exhaustive Test Alignment

### Task 6.1: Replace Remaining Polling `sleep()` / Process-Spawn Loops with Event-First Primitives
1. **`d-i/debian/scripts/native/whisper-record-server.nim:81-98` (`waitReady`) + Staging Closure Sync (`build-waybar-run.py:1754` AND `target-publication.sh:1297, 1758`!):**
   - **Confirmed Bottleneck:** Spawns `/usr/bin/curl` every `500 ms` up to `105 s` (**up to 210 fork/execs**!) with blind `sleep(500)`.
   - **AppArmor Verification (Live Verified!):** `d-i/debian/hooks/target/etc/apparmor.d/desktop/desktop-wrappers.tmpl:4582-4637` confines `whisper-record-server` under `profile whisper-record-toggle`, which **already grants `network inet stream`** (`L4637`) — so a direct loopback IPv4 TCP probe is 100% AppArmor-compatible without altering any profile!
   - **Fix:** Replace `/usr/bin/curl` spawning with a compact inline-C/POSIX non-blocking loopback IPv4 TCP probe (`127.0.0.1:port`, `SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC`) sending `GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n`, checking `HTTP/1.x 200` via `poll()` with `signalfd(SIGTERM|SIGINT)` cancellation and bounded exponential backoff (`25 ms → 50 ms → 100 ms → 250 ms` via `poll` on `signalfd` — zero `sleep()`, zero child spawns, sub-50 ms readiness!).
   - **CRITICAL THREE-FILE STAGING CLOSURE SYNC:** When removing the unused `child_runner` import from `whisper-record-server.nim`:
     1. Remove `'child_runner.nim'` from `NATIVE_OWNER_INPUTS['whisper-record-server']` in `d-i/debian/scripts/native/build-waybar-run.py:1754`, AND
     2. Remove `[ "$native_kind" = whisper-record-server ] ||` from **BOTH** `d-i/debian/scripts/common/modules/target-publication.sh:1297` (ownership forget) **AND** `d-i/debian/scripts/common/modules/target-publication.sh:1758` (module staging)!
     *(If `target-publication.sh:1758` is not updated alongside `build-waybar-run.py:1754`, `native_input_names()` at `build-waybar-run.py:1887` will hard-fail every build of `whisper-record-server` with `ValueError: undeclared native build input: child_runner.nim`! Also note that removing `Curl`/`NullDevice` placeholders `__INSTALLER_PATH_DIR_USR__` / `__INSTALLER_PATH_DIR_DEV__` from `whisper-record-server.nim` makes `d-i/debian/catalog/placeholder-registry.{json,tsv}` stale for operator refresh via `python3 tools/validate_placeholder_registry.py --refresh` before `make check`!)*
2. **`d-i/debian/scripts/native/zram-setup-owner.nim` (`L44-56`, `L263-269`, `L287`, `L546-553`):**
   - **`L44-56` (`zs_wait_exit`):** Replace the `nanosleep(10ms)` fallback when `pidfd < 0` with bounded `signalfd(SIGCHLD)` + `poll()` — **CRITICAL:** explicitly block `SIGCHLD` via `sigprocmask(SIG_BLOCK, &chld, &oldmask)` BEFORE creating `signalfd(-1, &chld, SFD_CLOEXEC | SFD_NONBLOCK)` and restore `sigprocmask(SIG_SETMASK, &oldmask, NULL)` after closing `sfd` (matching `core/child_process.nim:100-156`, because `signalfd` cannot receive unblocked `SIGCHLD`!).
   - **`L263-269` (`setupWait`):** Open `inotify_init1(IN_CLOEXEC | IN_NONBLOCK)` watching `/dev` (`IN_CREATE | IN_MOVED_TO`) **before** the initial `setupBlock(path)` check, then wait via `poll()` on `inotify` fd (interruptible on `setupStopping()`) up to `endAt` instead of `sleep(100)` polling; fall back to bounded interruptible `poll(NULL, 0, ...)` only if `inotify` init/watch fails.
   - **`L287` (`setupWrite`):** Wrap the single `posix.write(...)` call inside an `EINTR` / short-write `while offset < data.len:` loop (preserving `zram-native.nim`'s independent `posix.write(` count of `3` verified by `test_zram_native_20261204.py:76`).
   - **`L546-553` (`setupReset`):** Replace uninterruptible `sleep(int(delay))` with interruptible `poll` wait honoring `setupStopping()`.
3. **`d-i/debian/scripts/native/filen/bootstrap.nim:210`:**
   - Remove the unnecessary `if (delay > 20) delay = 20;` cap when `pidfd >= 0` (use `pidfd >= 0 ? remaining : (remaining > 20 ? 20 : remaining)` so `pidfd` reaping sleeps in a single event-driven wait instead of 50 wakeups/sec!).
4. **Lock-Contention, Systemd-Job & Readiness Backoff Sites:**
   - Replace fixed `sleep(...)` polling loops with bounded exponential backoff checking deadline/cancellation on every iteration:
     - Lock files: `ai-coordination-state.nim:254`, `ai-copilot-state.nim:254`, `whisper-state.nim:103`, `labwc-ai-model-install-root.nim:195-204` (`5 → 10 → 25 → 50 ms`), and `labwc-tomat-hook.nim:508-520` (`5 → 10 → 25 ms`).
     - Systemd/audio/GPU readiness helpers: `hardware/system_state.nim:229-231` (`10 → 20 → 50 ms`, preserving fake-bus test compatibility; note `L259` already uses exponential backoff `50 → 500 ms`), `whisper-record-toggle.nim:41` (`25 → 50 → 100 ms`), `whisper-speakers.nim:105` (`50 → 100 → 250 → 500 ms`), `labwc-mute-default-microphone.nim:36` (`50 → 100 → 250 → 500 ms`), and `llama-whisper-coordinate.nim:75, 227` (`50 → 100 → 250 ms` for GPU release / `100 → 250 → 500 → 1000 ms` for Whisper restore).
   - **Preserve intentional wall-clock/emergency waits:** `filen/bootstrap.nim:357` (TOTP 30 s rollover), `whisper-state.nim:223` (filename-second collision), `calendar/popup_control.c:152`, `calendar/private_worker.c:83`, `desktop-picker-runtime.nim:203,211` (emergency failed-`pidfd` fallbacks), and `managed_network_bpf.nim` kernel RCU drain waits.

### Task 6.2: Zero-Breakage Nim 2.4 `--strings:sso` Buffer Foundation
- **CRITICAL STAGING RULE:** `build-waybar-run.py` stages explicit per-owner file tuples (`NATIVE_OWNER_INPUTS` / `HARDWARE_OWNERS`), `target-publication.sh` mirrors them, and standalone fixture tests (`test_native_hardware_core_20261206.py:45-53`, `hardware_native_fixture.py:30-43`) copy explicit `.nim` filenames into a temp directory. **Never** add a cross-directory import to a standalone module without updating EVERY staging list and fixture test!
- **Concrete Deliverable in This Rollout:**
  1. Migrate the 5 highest-traffic core/daemon I/O boundaries away from raw `addr string[0]` / `unsafeAddr string[0]` mutations to pure-stdlib `seq[byte]` / `{.noinit.} array[N, byte]` scratch buffers (zero new cross-module imports required, zero breakage in standalone fixture tests!):
     - `d-i/debian/scripts/native/core/descriptors.nim` (`L105`, `L125`, `L139`) — read into `seq[byte]` / build `seq[byte]` argument block, decode to `string` at boundary via `copyMem` on `newString`.
     - `d-i/debian/scripts/native/hardware/broker_loop.nim` (`L117-125`, `L149`) — receive into `{.noinit.} array[4096, byte]`, store `frameBytes`/`replyBytes: seq[byte]` (eliminating BOTH `addr client.frame[...]` AND `unsafeAddr client.reply[...]`).
     - `d-i/debian/scripts/native/hardware/local_socket.nim` (`L147`, `L154-162`) — read into `{.noinit.} array[16384, byte]` and transmit from `openArray[byte]`.
     - `d-i/debian/scripts/native/application-log-supervisor.nim` (`L342-363`, `L469`) — maintain `frames: array[2, seq[byte]]` (zero `addr string[0]` / `moveMem` on Nim `string`!).
     - `d-i/debian/scripts/native/zram-controller-owner.nim` (`L158-176`) — read into `{.noinit.} array[4097, byte]`.
  2. Verify `d-i/debian/scripts/native/ipc/seqpacket.nim` (`openArray[byte]` overload / safe `cstring` boundary).
  3. Only add a shared `d-i/debian/scripts/native/core/byte_buffers.nim` if its exact path is wired into `NATIVE_OWNER_INPUTS` in `build-waybar-run.py`, `target-publication.sh`, and every test fixture that compiles its consumers; otherwise keep zero-dep `seq[byte]` helpers local to each self-contained subsystem.

### Task 6.3: Exhaustive Test, Fixture & Check-Script Alignment (Production Code Is Authoritative)
Audit and update **every** impacted test, fixture, and checkpoint script **in the same rollout**, preserving or strengthening all security/invariant assertions:

1. **Compiler Flag, Hardening, Packaging & BPF Contract Tests (WP1.1 & WP1.2):**
   - `d-i/debian/tests/test_waybar_native_artifact_20261204.py` (`L1516`, `L1672-1673`, `L1692-1797`, `L1833`) — update expected `compile_command()` flags (`--panics:on`, `-D_FORTIFY_SOURCE=3`, `-fstack-clash-protection`, `-fcf-protection=full`, `-fno-omit-frame-pointer`, probed `-fzero-init-padding-bits=unions` mocked cleanly alongside `native_tuning`, `-Wl,-s` for executables / `-Wl,--strip-debug` for `--app:lib` while verifying `--app:lib` still omits `-fno-plt` and `-fPIC`, `NATIVE_LTO=1`, `CACHE_ADMISSION_REVISION = b'native-owner-admission-v3'`) and add unit tests for `native_gcc_hardening()` GCC 16 vs GCC 14 fallback + `managed_network_bpf_strip_command()`.
   - `d-i/debian/tests/test_kernel_veth_networking.py` (`L4859`, `L6815-6825`) — update `make_bpf_elf(...)` valid test ELFs at `L6815` & `L6818` to include `b".BTF"`, add explicit tests verifying `validate_managed_network_bpf_elf` rejects missing `b".BTF"` AND rejects leftover `b".debug_info"` when `stripped=True`, mock `native_gcc_hardening` alongside `native_tuning` at `L4859` if invoked, and **preserve `L6825`** (`static __always_inline int address_check(struct bpf_sock_addr *ctx,int v6,int connecting)` stays verbatim!).
   - `d-i/debian/tests/test_apt_llvm_runtime_selection_20261129.py` (`L98-102`) — add `"llvm-21"` to the Forky `desktop/base.cfg` required LLVM-21 package assertion tuple!
   - `d-i/debian/tests/test_hev_source_release.py` (`L88-105`) — assert `'llvm-21'` is present in Forky desktop roles (`suite == 'forky'`, including `base.cfg`, `medium.cfg`, `full.cfg`) WITHOUT adding `'llvm-21'` to the shared `role_required` checked on Trixie at `L99-104`!
   - `d-i/debian/tests/test_appearance_native_candidates_20261206.py` (`L305-306`, `L490-491`) — align fixture flags (`-D_FORTIFY_SOURCE=3`, `--panics:on`).
   - `d-i/debian/tests/test_calendar_native_core.py` — update all **14** standalone fixture `subprocess.run(['/usr/bin/nim', 'c', ...])` sites (`L649, 698, 882, 947, 1011, 1081, 1146, 1230, 1288, 1346, 1401, 1467, 1520, 1601`, all with `-d:release --opt:speed`, safe for `-D_FORTIFY_SOURCE=3` & `--panics:on`) + `dav_http.c`/`phone_http.c`/`private_worker.c` hardening regressions.
   - `d-i/debian/tests/test_help_native_candidates_20261206.py` (`L193-196`, `L418`, `L472` — align fixture flags to `--panics:on` & `-D_FORTIFY_SOURCE=3`).
2. **Static Lint & Compiler Matrix Tests (WP1.3):**
   - `tools/tests/test_nim_static_lints.py` — add positive & negative unit tests for `_check_nim_var_destroy`, `_check_c_banned_apis` (including `getpass` and allowing `strtok_r`), `_check_c_realloc_self_assign`, and `_check_luajit_unbounded_state` (exercising both temp-dir fixtures outside `ROOT` and ensuring non-native repo files under `d-i/debian/tests/fixtures/` are excluded).
   - `tools/tests/test_manual_nim_compile.py` — **CRITICAL:** update the exact suite-diff set assertions at `L133-135` (`forky - trixie == {'nim', 'clang-21', 'llvm-21', 'libwpewebkit-2.0-dev', 'libpng-dev', 'libjpeg62-turbo-dev', 'libwebp-dev'}` and `trixie - forky == {'nim/trixie-backports', 'clang-21/trixie-backports', 'llvm-21/trixie-backports'}`), plus align assertions on presence-gated `'llvm-strip-21'` string probing, `lua_validation` reporting, and `compile_command()`.
3. **Subsystem Contract, Transfer, AI, ZRAM & Checkpoint Alignment (WP2–WP6):**
   - `d-i/debian/tests/test_managed_network_schema2.py`, `tools/check_managed_network_checkpoint.py`, & `tools/check_managed_network_categories.py` — **update `check_managed_network_checkpoint.py:128`** for `related_transport_error(skb,o,q,id,family,offset,local,packet_bytes,ingress)`, verify `L539-547` (`app-veth.service` `WatchdogSec=120s`, `OOMPolicy=continue`), keep/align `L568` (`pending[readable].expires=...`), and align assertions for `managed_veth_broker.nim` watchdog + transient-flap recovery + pending-query compaction, `managed_network_eval.c` heap-allocated flat key arena + `lua_rawget` + `aborted` + `lua_atpanic`, and `CredentialPair` / `PrivateProxyOwner` / `ActivationStore` / `ResolvedOwner` / `PrivateRouterPin` RAII destructors (verifying `ResolvedOwnerObj` does NOT close borrowed `host.fd` and `BpfOwnerReceiptObj` guards `not prepared and not quarantined and not ownerInserted`!).
   - `d-i/debian/tests/test_webapp_contracts.py` & `d-i/debian/scripts/native/web-apps/contract_fixture.nim` — add regressions for `registry_fs.c` heap-allocated verification buffers (preserving `L880-884`, verifying `matches()` returns `0` on OOM), `icon_store.c` silent `libpng` callbacks, `manager_gtk.c` Unicode `\uXXXX` + surrogate pair decoding & unconditional `pass_entry` clearing, `engine_wpe.c` control buffer `explicit_bzero` on all paths + crash-recovery `cancel_pending_consent(e, TRUE)` + `crash_count` reset, `identity_glib.c` `webapp_uri`/`webapp_revision`/`webapp_revision_bytes` NULL guards, `manager_main.nim` worker error containment + reentrancy-safe `drain`, and `webapp_supervisor.nim` 4-stage `http_auth` secret wiping.
   - `d-i/debian/tests/test_native_hardware_core_20261206.py`, `d-i/debian/tests/test_native_hardware_regressions_20261207.py`, `d-i/debian/tests/hardware_native_fixture.py`, and `tools/check_hardware_tuning.py` — verify `broker_loop.nim` zero-alloc poll/release reuse + `EINTR` `ready > 0` safety + watchdog pumping in both `run()` and `pump()`, `broker_main.nim` watchdog wiring, `Nvml` & `Manager` ARC destructors, and `WatchdogSec=120s` in `hardware-tuning.service.tmpl`.
   - `d-i/debian/tests/test_zram_native_20261204.py`, `d-i/debian/tests/test_zram_redesign_contracts_20261128.py`, & `d-i/debian/tests/test_zram_executables_20261205.py` — preserve `zram-native.nim` `posix.write(` count (`3`) and verify `zram-setup-owner.nim` `inotify`/`signalfd`+`sigprocmask`/`EINTR` write & interruptible `setupReset` + `zram-controller-owner.nim` `ownerMetrics`.
   - `d-i/debian/tests/test_native_ai_owners.py` & `d-i/debian/tests/ai_native_fixture.py` — verify `whisper-record-server` native loopback TCP `/health` readiness compiles/self-tests cleanly with synchronized `NATIVE_OWNER_INPUTS['whisper-record-server']` and `target-publication.sh:1297, 1758`.
   - `d-i/debian/tests/test_native_transfer_20261210.py` — add regressions for `transfer_guard.c` (`termios` passphrase hygiene, zero `getpass()`, `EINTR`-safe `write_all`, `PR_SET_DUMPABLE`), `archive_mozlz4.c` NULL/SGID guards, and `download_policy.c` (`lua_atpanic` + sticky `aborted` post-free-path check).

---

## 8. Phased Rollout Schedule, File Ownership Matrix & Rollback Strategy

| Phase | Work Package | Owned File Paths | Rollback Surface | Allowed Agent Static Checks |
|---|---|---|---|---|
| **Phase 1** | WP1: Toolchain Hardening, Dual-Suite GCC Probe, eBPF Strip, Forky `llvm-21` & Lint Gates | `d-i/debian/scripts/native/build-waybar-run.py`, `d-i/forky/classes/class-select/role/desktop/base.cfg`, `tools/post_change_check.py`, `tools/nim_compile_test.py` | Single-commit revert of flag/probe/package additions + admission rev revert | `python3 -m py_compile` on changed `.py`; `source_check.py` |
| **Phase 2** | WP2: Nim ARC RAII (14 hooks + 9 `ref object` splits), 23 UBS Fixes, Zero-Alloc Loops & Thread Fixes | `networking/managed_network_{generation,firewall,veth_tuning,proxy,proxy_owner,bpf,activation,resolved,transport,bootstrap,dns_nft,dns_owner,service_owner}.nim`, `managed_veth_broker.nim`, `calendar/*.nim` (9 files), `labwc-appearance/safe_fs.nim`, `labwc-help/{state_store,application}.nim`, `hardware/{broker_loop,broker_owner,local_socket,nvidia_backend,system_state}.nim`, `web-apps/{manager_main,registry}.nim`, `application/{preferences,webapp_supervisor}.nim`, `application-log-supervisor.nim`, `zram-controller-owner.nim`, `labwc-gvfs-volume-monitor.nim`, `hardware-tuning-power-profiles.nim` | Isolated per-subsystem `.nim` diffs; zero ABI breaks | `source_check.py` on changed `.nim` |
| **Phase 3** | WP3: BPF Single-Lookup Hot Path, Broker Reactor, False-Kill-Proof Watchdogs, Flap Self-Healing & Podman `EINTR` | `networking/managed_network_cgroup.bpf.c`, `networking/managed_veth_broker.nim`, `managed_network_{bpf_loader.c,service_owner.nim,workload_ipc.nim,resolved.nim}`, `app-veth-podman.nim`, `hardware/{broker_main,broker_loop}.nim`, `etc/systemd/desktop/system/app-veth.service`, `etc/systemd/common/system/hardware-tuning.service.tmpl` | Revert BPF/watchdog/recovery hunks independently; systemd unit keys reversible in 2 lines | `source_check.py` on changed `.nim`/`.c`/`.service*` |
| **Phase 4** | WP4: C23 Hygiene, Stack-Bloat Trims, `registry_fs.c`, `icon_store.c`, `transfer_guard.c`, `archive_mozlz4.c`, Secret Wiping, `pidfd` Reap & Curl Hardening | `transfer/{transfer_guard,archive_mozlz4}.c`, `web-apps/{registry_fs,icon_store,manager_gtk,engine_wpe,identity_glib}.c`, `calendar/{ical_adapter,dav_http,phone_http,private_worker}.c`, `labwc-appearance/bounded_transport.c`, `application/{preferences_eval.c,configured_scope.nim,persistent_resources.nim,webapp_supervisor.nim}`, `hardware/{installer_main,nvidia_smi}.nim`, `network-sharing-identity.nim`, `podman-devops-serve.nim`, `session/account.nim`, `output-{state,wayland,workspace}.nim`, `labwc-ai-model-install-root.nim` | Per-file C bridge rollback; zero external ABI signatures altered | `source_check.py` on changed `.c`/`.nim` |
| **Phase 5** | WP5: LuaJIT Leak-Free Heap Stack Arenas, Safety & 52-File Policy Audit | `networking/managed_network_eval.c`, `transfer/download_policy.c`, `tomat_config_eval.c`, `labwc-appearance/extension_sandbox.c`, `application/preferences_eval.c` | Isolated C evaluator diffs; identical JSON/binary output wire contracts | `source_check.py` on changed `.c` |
| **Phase 6** | WP6: Event-First Waits, Staging Sync, Lock Backoff, SSO Buffers & Complete Test Alignment | `{whisper-record-server,whisper-record-toggle,whisper-speakers,labwc-mute-default-microphone,llama-whisper-coordinate,zram-setup-owner,ai-coordination-state,ai-copilot-state,whisper-state,labwc-ai-model-install-root,labwc-tomat-hook,application-log-supervisor,zram-controller-owner}.nim`, `filen/bootstrap.nim`, `core/descriptors.nim`, `hardware/{broker_loop,local_socket,system_state}.nim`, `ipc/seqpacket.nim`, `d-i/debian/scripts/common/modules/target-publication.sh`, `d-i/debian/tests/*.py`, `tools/tests/*.py`, `tools/check_*.py`, `web-apps/contract_fixture.nim` | Independent per-tool wait/buffer rollback; test updates coupled to production commits | `python3 -m py_compile` on all changed tests; `sh -n` on `target-publication.sh`; `source_check.py` |

---

## 9. Acceptance & Operator Verification Criteria

Because repository policy prohibits agents from executing compilers, builds, or test suites, the operator validates the completed rollout with the following exact commands:

```bash
# 1. Full Native Nim + C + eBPF + LuaJIT compilation & contract-variant matrix (Forky)
python3 tools/nim_compile_test.py --suite forky --lua --contract-variants --no-install-deps

# 2. Refresh placeholder registry if whisper-record-server.nim removed unused placeholders, then rebuild products
python3 tools/validate_placeholder_registry.py --refresh
make build

# 3. Full build/shell/placeholder/perl checks
make check

# 4. Changed-file static audit (exercises the 4 new WP1.3 Nim/C/LuaJIT safety gates!)
make post-change-check

# 5. Complete installer & native unit/contract test suites (both d-i/debian/tests and tools/tests!)
make test
python3 -B -m unittest discover -s tools/tests -p "test_*.py"
```

*(If validating on a Debian Trixie host/chroot, additionally run `python3 tools/nim_compile_test.py --suite trixie --no-install-deps` to confirm `native_gcc_hardening()` gracefully omits `-fzero-init-padding-bits=unions` on GCC 14.)*

### Target Quantitative Acceptance Thresholds
- **Owners compiled:** `122 / 122` passed (`0` errors, `0` timeouts, `variant_evidence_complete: true` across release + contract variants).
- **LuaJIT policies validated (`--lua`):** `50 / 50` `lua_members()` sources passed with `0` diagnostics (and explicit `skipped (--lua not passed)` reporting when `--lua` is omitted).
- **Actionable diagnostics:** `0` Nim errors, `0` Nim warnings, `0` Nim hints, `0` authored C errors, `0` authored C warnings, `0` actionable Nim→C warnings.
- **Source `-Wunused-but-set-variable=` (`nim-eqcopy-variant-colontmp-unused`):** `23 → 0`.
- **Embedded `managed_network_cgroup.bpf.o`:** Stripped of `.debug_*` (`.BTF` + `.maps` verified present, zero `.debug*` sections), reducing blob size from `978,320 B` to `< 150 KiB` on both host runs and Forky desktop target installs.
- **Total 122-owner binary footprint:** Significantly reduced from `49,652,408 B` (`47.35 MiB`) via release ELF stripping (`-Wl,-s` / `--strip-debug`) + `--panics:on` + stripped BPF object.
- **Static safety gates (`make post-change-check` / `post_change_check.py`):** `0` deprecated `=destroy(var T)` hooks (`14 → 0`), `0` banned `strcpy`/`sscanf`/`getpass` calls in native C/inline-C (`25 → 0`), `0` `realloc` self-assignment leaks, `0` unguarded `luaL_newstate()` states.
- **Unit & contract suites (`make test` + `tools/tests/`):** `100%` pass rate across all `d-i/debian/tests/` and `tools/tests/` suites with zero weakened security or invariant assertions.
