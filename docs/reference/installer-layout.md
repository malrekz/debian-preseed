# Source layout

[Repository overview](../../README.md)

> Detailed material migrated from the former root README. Historical incident descriptions, version/count claims and implementation descriptions are context, not verification of the current revision. Use the affected source and skill contract for development; run acceptance only as the operator.

- `d-i/{forky,trixie}/classes/`: plain preseed answers, packages and repositories, with one desktop role or multiple server roles.
- `d-i/{forky,trixie}/fragments/apt.cfg`: suite mirror, archive access, exclusions and universal packages.
- `d-i/{forky,trixie}/hooks/target/etc/apt/{desktop,server}/`: suite/family preferences and update policy.
- `d-i/debian/repo.env`: repository defaults and shared relative directory roots; no per-file inventory and never installed runtime configuration.
- `d-i/debian/hosts/installer/`: shared target path contract and filesystem/logging inputs.
- `d-i/debian/hosts/profiles/{desktop,server}/`: editable family defaults and explicit host policies.
- `d-i/debian/hooks/installer/`: phase hooks, `di.env` and the separate class dispatcher.
- `d-i/debian/hooks/target/`: target assets, with separate family service, network, firewall and skeleton trees.
- `d-i/debian/scripts/`: shared installer entrypoints and runtime modules.
- `d-i/{forky,trixie}/{preseed.cfg,payload.tar.gz,payload.manifest,source.sh,receipt.json,support-matrix.json}`: generated regular files, visible to Git and overwritten by each build.
- `d-i/debian/tests/`: fixtures and tests requiring the reviewed isolated image; root `tools/` owns pure generation and static inspection.
- `d-i/debian/hooks/target/etc/{vivaldi,chromium,opt/edge,opt/chrome}/policies/`: authoritative native browser policies, edited directly and staged without generation. Extension exports are cloned over SSH into `~/Workspace/netscape` from `git@gitlab.com:core-assets/helpers/netscape.git` on `mcr/main`. Extension settings remain user-editable; exports are imported manually in each extension. Current Chromium-family browsers use uBlock Origin Lite (Manifest V3).

### Installer implementation

Shared installer sources live in `d-i/debian/`. Classes and fragments remain
physical authored files in each suite. Comments and shell variables in class
files never supply installer dispatch. Edit the `.env` policy files where they are.
Shared paths, filesystem and logging policy remain in `hosts/installer/` and
`hosts/logging/`; per-host choices remain in `hosts/profiles/{desktop,server}/`.
Read class selection and role composition (historical reference: `docs/implementation/class-selection.md`, absent in this checkout)
before choosing a role or profile.

Repository configuration, d-i state and installed target paths have separate
owners. `repo.env` contains four public defaults and 109 shared directory roots
(113 assignments, 6,103 bytes), parsed as data by the one
`source_load_repo_env` loader. Fixed root-relative source members remain at
their owning callers. Build checks those physical members and produces
`catalog/compiled/source-members.tsv`; APT selection uses the smaller
`apt-assets.tsv` table. Source membership is not an exported shell inventory.

`hosts/installer/runtime.env` remains the target path contract; templates are
rendered into concrete installed values. `hooks/installer/di.env` remains the
installer mount, temporary state, hook and log contract. Installed programs do
not depend on any of these authored installer inputs. Profiles, themes and the
protected credential channel retain their existing owners. See the
configuration ownership matrix (historical reference: `docs/implementation/installer-configuration-20261119.md`, absent in this checkout)
and the measured log baseline and validation limits (historical reference: `docs/validation/installer-performance-evidence-20261119.md`, absent in this checkout).

```text
scripts/common/bootstrap.sh      shared, snapshot-backed module loader
scripts/common/lib.sh            ordered common entrypoint
scripts/common/modules/          paths, logging, profiles and class resolution
scripts/runtime/common.sh        shared storage-runtime entrypoint
scripts/runtime/modules/         arithmetic, identity, crypto and recipe helpers
scripts/desktop/components.sh    ordered desktop component entrypoint
scripts/desktop/components/      application, session and service definitions
scripts/late/devops.sh.tmpl       DevOps entrypoint and explicit main invocation
scripts/late/devops/             validation, toolchain and publication modules
```

Modules are actual runtime dependencies in the pinned payload, not fragments
concatenated back into large generated scripts. The explicit entrypoints define
load order. Missing dependencies fail closed; templates use the existing logging
renderer. The credential and debconf helpers are shared by the common and storage
runtimes instead of being embedded into both.

Custom launchers are sourced from
`hooks/target/usr/local/share/desktop/applications/`. Package-owned launchers remain in
`/usr/share/applications`; synchronization reads local overrides first. Dynamic
DevOps configuration templates are under
`hooks/target/usr/local/share/common/devops/templates/` and are rendered into their
configured state directories, not installed as unresolved templates.

Application tuning uses systemd dash-prefix drop-ins:
`labwc-native-.service.d/`, `labwc-wayland-.service.d/`,
`labwc-electron-.service.d/` and `labwc-devops-.service.d/`.
These are prefix directories, not literal wildcard names. `labwc-session.target`
owns the desktop lifecycle and is bound to the compositor. Session clients
require an already-active target and stop with it rather than starting a new
compositor themselves. Private Xwayland is available only through the admitted private-display owner.
Firefox, Blender and Kdenlive are excluded by the pre-pkgsel APT policy.

The private-display owner can bridge text selections between the host and its private
Cage session. The host uses `wl-paste --watch`; Cage does not expose the
data-control protocol, so the reverse direction polls the selection through
its already-private Xwayland socket with the packaged `xclip` tool. The bridge
validates both compositor sockets, caps text at 8 MiB, suppresses echoes and
stops with the managed application service. Native Cage clipboard behavior
still requires a logged-in desktop acceptance test.

Fail2ban uses Debian's packaged `fail2ban.conf`, `jail.conf`, paths, filters and
nftables action, with installer-owned `.local` overrides under
`hooks/target/etc/fail2ban/`. Every role installs `nftables` and
`fail2ban` through its suite APT baseline. The SSH journal jail runs even before OpenSSH is installed; it uses
the selected OpenSSH port or port 22 by default. Repeat bans increase up to
one week using the persistent database. CrowdSec is included in every role, acquires the
SSH journal independently and owns separate nftables sets. Tailscale SSH uses
tailnet identity controls and does not produce OpenSSH authentication failures
for the SSH jail. Installation validates the effective configuration with
`fail2ban-client -t` in the target.
