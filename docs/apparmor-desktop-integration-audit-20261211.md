# Managed desktop AppArmor incident follow-up - 2026-12-11

> Historical development record, not current agent instructions. Prior results describe that revision only. Root AGENTS.md allows optional scoped syntax/lint/format checks; tests, full validation, builds, generation and runtime acceptance are user-only.

## Scope and input

This continuation retains the prior native compilation/lifecycle refactoring and its report (`docs/native-compilation-audit-20261211.md`). It addresses all records in the supplied December 11 desktop AppArmor log. The normalized fixture contains no host/account identifiers, process IDs, or full private logs. No live host configuration was accessed or changed.

| Denied executable | /usr/bin records | /bin records | Total |
| --- | ---: | ---: | ---: |
| xdg-icon-resource | 18 | 18 | 36 |
| xdg-desktop-menu | 3 | 3 | 6 |
| thunar | 1 | 0 | 1 |
| Total | 22 | 21 | 43 |

All events are `operation=exec`, requested/denied mask `x`, root-owned executables, under `labwc-app//app-bwrap`. Five distinct recorded paths occur. The `ThreadPoolForeg` process name is consistent with Chromium/Electron desktop integration; `gio-launch-desk` is consistent with the GLib desktop launch trampoline. The records alone do not identify the originating application or prove that its subsequent file operations will succeed.

## Correct owner and narrowly scoped execution

`hooks/target/etc/apparmor.d/desktop/abstractions/managed-app-payload` now admits the two XDG registration commands, the lowercase and uppercase Thunar package aliases, and the named shell/desktop-cache helpers needed by menu/icon registration:

```apparmor
/{,usr/}bin/{xdg-desktop-menu,xdg-icon-resource} rix,
/{,usr/}bin/{chmod,cp,mktemp,rm,whoami} rix,
/{,usr/}bin/{gtk-update-icon-cache,update-desktop-database} rix,
/{,usr/}bin/{thunar,Thunar} rix,
```

The rules are exact executable names, not broad wildcard execution. Both merged-/usr spellings are intentional: the audit shows both names, and the sandbox construction may expose aliases as separate binds. `ix` retains the active AppArmor domain. No `ux`, `pux`, `PUx`, `px`, profile-change permission, new capability, network permission, D-Bus service permission, ptrace permission, mount access, write grant or explicit deny removal is introduced. Helpers remain subject to the existing DAC, private HOME, read-only system binds and IPC restrictions. Cache utilities cannot gain system-wide write permission from `rix`. Thunar is permitted to execute in the current sandbox, not to inherit the broader `desktop-launcher` domain. Host file-manager operations remain subject to the existing desktop routing and session services; no host file-manager broker or sandbox escape is added.

The shell dependency review considered `xdg-utils` menu and icon registration logic: user-mode selection, copying/removing files, constructing temporary menu fragments, and optional icon/desktop database updates. Existing `desktop-runtime` already provides the fixed shell and common parsing/creation commands; `managed-app-payload` already permits `id` and `ln`. No obsolete KDE/GNOME-specific vendor helper, wildcard command, privileged installation route or unrelated execution grant is added. Exact distribution package script parity still requires validation in the target guest.

References for the shell dependency and AppArmor mode review:
- https://manpages.debian.org/unstable/apparmor/apparmor.d.5.en.html
- https://manpages.debian.org/unstable/xdg-utils/xdg-desktop-menu.1.en.html
- https://cgit.freedesktop.org/xdg/xdg-utils/tree/scripts/xdg-icon-resource.in
- https://chromium.googlesource.com/chromium/deps/xdg-utils/+/741e06fffb562c839641673481e71dbf739dc3fd/scripts/xdg-desktop-menu.in
- https://packages.debian.org/forky/gtk-update-icon-cache
- https://packages.debian.org/trixie/gtk-update-icon-cache

## Cross-component wiring

- `desktop-wrappers.tmpl` includes the shared payload rules only in `labwc-app//app-bwrap` and `labwc-app//private-display-bwrap`. The Code, private Code and Tor children use independent policy and receive no new grant. Their existing display, ptrace and network restrictions are unchanged.
- `scripts/late/security.sh` stages the same abstraction at `/etc/apparmor.d/abstractions/managed-app-payload` with mode 0644. The parent wrapper includes that installed name. No new profile attachment, policy overlay, placeholder, startup service or manual installation step is required. The authored shared abstraction is the source of truth.
- The native application policy registry contains 25 application IDs: agenda, bitwarden, calix, chatgpt, chromium, code, filen, freerdp, keepassxc, ledger-live, liferea, microsoft-edge, mpv, mullvad-browser, obsidian, postman, qbittorrent, qoredb, retroarch, sleek, spotify, telegram-desktop, tor-browser, tutanota and vivaldi. This is the registry inventory, not an assertion that all 25 use this exact domain in every mode. The shared ordinary/private include sites are the affected contract, not all app-specific attachments. Reviewed `desktop-runtime`, `electron-runtime`, `bwrap-common`, `bwrap-desktop-runtime`, the direct Tuta profile, and `desktop-utilities`/`desktop-launcher` along that route. No additional policy consumers of this exact abstraction were found.
- The native persistent-resource adapter binds the admitted Tuta integration directories from `.local/state/tutanota-desktop/desktop-integration` into sandbox-local config, applications and icons. It keeps declared system resources read-only. The Python compatibility sandbox's system `/usr` is read-only as well. This update changes no mount destinations, resource ownership or host desktop-entry publication. Other application launch modes may have different mount sets; an executable being allowed does not mean every host file or application association is available.
- Both Trixie and Forky, desktop base/medium/full, already declared `xdg-utils`, `desktop-file-utils` and `thunar`. All six desktop-role inputs now explicitly declare `gtk-update-icon-cache`, which also provides a deterministic package dependency for the existing native appearance cache worker. The package is available in both suites. Server role packages are unchanged. Coreutils remains part of the Debian base dependency closure.
- The previous `--hide-gcc-warnings`, C++ evidence classification, cache fingerprint, child-process retirement and other native corrections are retained. The generated suite archives now include those changes too. No additional native source change is required to correct these observed AppArmor execution denials.

## Verification

- Original log replay: 43 denied events, 5 unique paths. Added normalized `tests/fixtures/installed-apparmor-20261211.json` and expanded existing isolated regression tests (`test_apparmor_incidents_20261004.py`, `test_apparmor_incidents_20261210.py`). The full-profile regression checks both ordinary/private-display scopes and negative permissions. Those repository tests have not been executed because a verified isolated target guest was not available.
- Offline parser fragment check: AppArmor parser 4.1.0, using a private empty parser config, private include tree, private apparmorfs path, and the copied packaged public feature data `/usr/share/apparmor-features/features`, SHA-256 `9dff6622948128de86b69c5b68904a3550d8b5cd386805afe3382ffdd4773dfb`. The precise Debian package revision was unavailable; no host package database was consulted. The fixture ABI refers to the copied data instead of the absolute installed package path. `--skip-kernel-load --skip-cache -j 1`, explicit feature inputs, output file and a bounded timeout were used. The four actual added rules compiled with exit 0, no parser stderr and a 4249-byte compiled fragment. Parser debug permissions were exactly `rx` for owner and non-owner. Actual parser-generated regular expressions matched all 43 incident events and 22 expected executable paths; 18 negative path/mask assertions held for both ownership classes. This validates the new fragment, not the complete installed policy. The complete private Debian abstraction package tree could not be downloaded (DNS/URL access failed), and the host `/etc/apparmor.d` was not used as a fallback.
- Static include-scope, render-path and package selection checks passed. Both changed Python test sources parse as Python ASTs. No runtime test, installer, systemd service, D-Bus session, AppArmor kernel load/reload, host package operation or native executable ran.
- Reviewed the generation-only `tools/build.py`, `class_compiler.py`, and `publication.py`; historically executed the `make build` serialization path under the former policy. It succeeded for both suites. Release identity `0fd0d9b6436dee64b1878272d005545424eaec205a7a1ceba74805956e1298a8`; source fingerprint `92253bfecaa9bda98a932decac04627a16f0e184b7321d5211e7c8b980d9c249`. Both generated payloads contain the revised abstraction exactly. Every manifest member length and SHA-256 (2925 per suite, 5850 total), receipt product hash, receipt frontend hash, both suites' rendered rule paths and all six compiled desktop plans were checked. The generated receipts explicitly mark runtime acceptance unverified.
- Compared against the previously delivered complete tarball: all 3211 baseline regular files remain, 15 existing files changed (nine authored policy/package/test inputs and six generated products), four new files were added (the normalized fixture, this report and both suite payload archives), and no original file mode changed. Private validation scratch and raw logs are excluded from the delivery.

## Required isolated acceptance

1. In a disposable Debian guest with the target AppArmor version/ABI and exact installed package closure, parse the entire staged policy tree and run the existing isolated December 10 and expanded installed-event regression suites; ensure mandatory profile transitions still compile. Reproduce the original operations under enforcing ordinary and private-display sandbox modes. Verify user-scoped desktop/icon registration and the actual subprocess exit status, not merely absence of AVCs. Confirm that system-wide modifications, unrelated executable launches, host-service access and prohibited hardware remain blocked.
2. Exercise Thunar directory opening, including GIO, the Wayland/private-display route, and the usual host desktop entry. Confirm that opening a directory does not broaden host visibility. If a separate D-Bus, file, GVfs or subprocess denial appears, collect its exact profile/path/mask and check that operation against the intended mount and IPC contracts. Do not blanket-allow it from the historical exec record.
3. User acceptance: run the prior native compilation and lifecycle acceptance in the same approved target environment (Nim 2.4.2, GTK 4.24, GCC 16.2.0) and the full unattended installation/reboot acceptance. No fresh native compiler run, cancellation fixture, target boot, complete AppArmor parser or performance result is claimed here.

This change deliberately does not redesign the existing broader namespace-construction permissions inherited by the Bubblewrap child, replace the sandbox's network architecture, or apply global `complain` mode. Separating constructor and payload privileges further is a distinct security architecture task; all application and lifecycle consumers would need review and runtime acceptance. The absence of the reported exec denials in the new fragment does not certify every AppArmor rule across the installer or eliminate potential unrelated AVCs.
