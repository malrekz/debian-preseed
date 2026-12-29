# Host profiles and installed policy

Forky desktop profiles inherit the shared managed-network proxy selector.
`RUNTIME_PROXY_SERVER` accepts exactly `hev` or `3proxy`. Both
`hev-socks5-server` and `3proxy` are installed, while the native broker starts
only the selected driver. The pinned HEV server release is controlled by
`HEV_SERVER_SOURCE_BUILD`, `HEV_SERVER_VERSION`, `HEV_SERVER_URL`,
`HEV_SERVER_SHA256`, `HEV_SERVER_SOURCE_URL`, and `HEV_SERVER_SOURCE_SHA256`.
These settings do not activate managed-network services on Trixie server roles.

> Source reference only. Follow root AGENTS.md; read only the affected section. Optional scoped non-executing syntax/lint/format checks are allowed. Operating procedures, tests, full validation, builds, generation and runtime acceptance are user/operator-only.

Concrete profiles live in `profiles/desktop/` and `profiles/server/`, with one
shared environment in each family and common defaults in `profiles/shared.env`.
Both suites use those same authored profiles;
there are no per-suite or per-tier copies. The corresponding physical suite
classes live under `classes/class-profile/{desktop,server}/`.

The restricted data compiler resolves suite runtime data and canonical runtime
directories, family defaults, the concrete profile, then missing common and
identity defaults. Common defaults never overwrite a family or host field.
They own the shared DevOps, non-GUI firmware, NFS and hosting policy. The former
separate hosting environment has been removed. The compiler resolves runtime
files and filesystem policy afterward.
Suite identity cannot be overridden by a profile. Each compiled environment has
field-level provenance. Profile data is never sourced as shell code.

Journal retention defaults belong to each family shared environment; concrete
hosts have no copied journal block and may add a same-name assignment only when
a deliberate host override is required. Server shared policy also owns the
rootless Podman identities, workload budgets and persistent provider paths under
`/pool/podman`; shipped concrete server profiles do not repeat those defaults.

`shared-de.env` owns the common desktop domain, hostname prefix and optional
`SYSTEM_NAMESERVERS_TLS_SAN_CUSTOM`; `shared-srv.env` owns the corresponding
server values. Concrete hosts can override them. The custom SAN defaults to
empty: each resolver retains its configured authenticated TLS hostname.
A nonempty override applies only with custom CA mode enabled. The private CA
comes from the installer USB artifact partition secrets directory and never
disables certificate validation.

Every concrete profile declares independent root/home encryption, Wi-Fi, IPv6,
primary-interface, SSH, sharing and hardware policy. Btrfs profiles own Timeshift
schedules and retention. F2FS requires explicit `snapshots=none`; the installer
does not change the filesystem. Duo and Trio profiles require an explicit
`PARTMAN_LINUX_START` identifying the first Debian GPT partition (inclusive).
Set the actual host's value before installation: 0 means unconfigured and
refuses installation, rather than treating an old reuse-only default as
authority to delete foreign partitions. For example, 5 protects slots
1–4 and selects Debian from slot 5. The shared FAT EFI System Partition must
be in the protected prefix and is never formatted. With
`PARTMAN_REUSE_ENABLE=false`, every existing slot at or above the boundary
is deleted by Partman and a new Debian layout is created from that slot
through the available disk tail. The fixed-layout owner runs directly at
Partman's initial automatic-dispatch phase, before any native guided recipe
selection. It verifies the complete reclaimed extent can fit the frozen
recipe before creating any new partition; a single old partition is not a
candidate allocation target. With `PARTMAN_REUSE_ENABLE=true`, the
configured existing Debian roles are formatted without changing geometry.
A missing or physically interleaved protected prefix refuses recreation.
`PARTMAN_CEILING_ENABLE` and `PARTMAN_CEILING_MB` optionally bound new
allocation (disabled by default); reuse ignores the ceiling. Ordinary
non-multiboot installations retain their existing fresh-install policy.

Private account, SSH, Aptly signing key, custom DNS CA, and AP credentials come
exclusively from the installer USB stick's artifact partition (`USB_ARTIFACT_PART`,
default `'3'` in `profiles/shared.env`), under the family secrets directory
(`USB_ARTIFACT_SECRETS_PATH`: `preseed/desktop/secrets` in `shared-de.env` or
`preseed/server/secrets` in `shared-srv.env`). There is no initrd `/` root
fallback. Public profile data must contain no passwords, tokens, or private keys.

The installer dynamically resolves partition `${USB_ARTIFACT_PART}` on the same
physical USB stick running `d-i` (falling back to a USB-bus `/dev/sd*${USB_ARTIFACT_PART}`
scan while always excluding `DEV_INSTALL_DISK`), mounts it read-only, stages
`preseed.env`, `git_ed25519`, `git_ed25519.pub`, `lan_ed25519.pub`,
`aptly-jcramer.xyz-gpg.asc`, and any optional custom DNS CA into root-private
installer RAM (`$state/usb-secrets/`, mode `0700`/`0600`), and unmounts the
partition immediately. `finish-install.d/94zz-90-usb-artifacts-cleanup` wipes
all staged secret copies before reboot.

Format USB partition 3 as **`ext4` or `btrfs`** (not FAT32, which caps
individual snapshot files at 4 GiB and lacks Unix filesystem semantics).
Protect physical access to the USB stick accordingly; partition 3 is not
encrypted by the installer.

## Primary operator, DevOps and runner identities

Every server host profile declares `CODEX_ONLY_ENABLE`. With another server
role, true installs the verified Codex release, clones codex-home and configures
the primary operator's headless runtime. False omits that optional setup.
Selecting `role/server/devops` always installs Codex and the full non-GUI
DevOps tools, regardless of this boolean. The frozen plan owns one Codex stage
and one full toolchain stage even when several server roles are selected.

`PRESEED_PRIMARY_USERNAME` selects the human account. Its passwd entry supplies
the home for Codex, Bash fragments, Bazel, compiler state and rootless Podman.
The installer creates the shared `devops` group if needed and adds this account;
it does not substitute a runner's `HOME`. The server DevOps role installs
`71-devops-srv.sh`; selected Codex installs `99-codex-srv.sh`. Both fragments
only configure the login environment. Setup and cloning happen during the
unattended installation. Shared build/cache/database paths remain pool-backed.

GitHub and GitLab retain distinct locked `ci-github` and `ci-gitlab` identities,
UIDs 2101 and 2102, with `nologin`, private homes, subordinate IDs, Podman
stores and sockets. They receive no primary-account Git key, password, SSH
authorized key, `devops`, KVM or Incus membership. Their native enrollment uses
only their matching `PRESEED_CI_GITHUB_TOKEN` or `PRESEED_CI_GITLAB_TOKEN` from
the staged USB secrets `preseed.env`. These tokens are independent of Codex's
private Git clone input. The locked `srv-devops` account owns optional local
BuildBuddy service data; the human account owns interactive DevOps tools.

All required private clones consume the encrypted `git_ed25519` pair from the
staged USB secrets directory and `PRESEED_GIT_SSH_PASSPHRASE` from the
staged `preseed.env` through the shared private
stdin/memfd/temporary-agent path. Every desktop tier, including base, installs
Obsidian and clones both the Obsidian vault and Netscape exports. Desktop
repository policy stays in `shared-de.env`; a server Codex install does not
require either desktop repository. Missing required Git credentials fail
clearly without using an ambient account or SSH agent. API login remains an
operator action after Codex installation.

## Desktop session and appearance

Every desktop profile explicitly declares `LABWC_WORKSPACE_COUNT_INTERNAL` and
`LABWC_WORKSPACE_COUNT_EXTERNAL`. Labwc workspaces span all outputs. An
internal-only topology uses the internal count; a topology with an enabled
external output uses the external count. The existing output watcher reconciles
this policy at startup and settled topology changes. A DPMS-off interval does
not become a new topology. Publication uses the existing output lock and keeps
the previous XML on an uncertain compositor reload; it does not start another
watcher. Counts do not imply independent per-monitor workspaces. This follows
the compositor's [native workspace model](https://labwc.github.io/labwc-config.5.html#workspaces).

All three desktop tiers stage the same Labwc, Waybar, menus, appearance editor
and native desktop services. Base includes the everyday desktop applications;
medium and full add their own application and specialist workloads. Native
Debian Python and systemd packages follow the newest eligible candidates of
the selected suite, without fixed minor-version paths or package versions.

Desktop Appearance manages the existing desktop controls, icon/pointer themes
and toolkit appearance. Its field registry contains Fuzzel, Waybar, Taskview,
Calendar Popup, Crystal Dock, GtkGreet, terminal appearance, Swaylock and Mako. It has
no L3afpad, KeePass or other application-preference pages. Field defaults are
rendered once; source-line/token mappings remain available for validated runtime
edits. The same per-account lock and recovery journal cover native file updates.
Only the authenticated greeter helper can change its fixed system files.

Theme acquisition, bounded extraction and initial default capture live under
the desktop installer sources. Private setup code is staged temporarily,
checked for root ownership and removed after each operation. Installed runtime
assets contain the editor, captured non-secret defaults, mapping registry and
greeter recovery helper, without installation-only entrypoints.

## OpenSSH server policy

All concrete profiles declare `SSH_SERVER_ENABLE` as literal `true`
or `false`. Desktop defaults are false; server defaults are true. Every profile
also declares its five-digit `SSH_SERVER_PORT` in 30000..40000 and explicit
user/source-network policy. Server role class files include `openssh-server`
and `openssh-sftp-server` directly. On desktops, a true boolean incorporates the
suite-owned `fragments/ssh.cfg` package answers into the frozen plan before
pkgsel. There is no optional SSH class.

A true value configures public-key-only SSH for the primary user. The installer
first checks the staged USB secrets `lan_ed25519.pub`. Only when absent there
does it check the authenticated payload's `ssh/lan_ed25519.pub`
member, authored at `d-i/debian/ssh/lan_ed25519.pub`. It never fetches an unpinned
moving fallback. Missing keys are nonfatal: installation and SSH configuration
continue, and authorization is reported as pending. No default or generated
login key substitutes for the missing input.

The existing SSH installer shell code validates the public key with the target
OpenSSH tool, then adds it to the primary user's `.ssh/authorized_keys`. It
preserves other entries and does not append an identical key twice. The user
owns the directory and file, with modes 0700 and 0600 respectively. This runs
during installation; no authorization wrapper is installed.

False disables and masks SSH activation, omits desktop server packages and
prevents an SSH firewall opening. Server packages remain available without
activation. Desktop socket activation uses explicit paired Ethernet/Wi-Fi
addresses and FreeBind; server access remains limited by the profile ACL and
both managed interface names. Fail2ban and CrowdSec SSH detection follow the
same boolean. Tailscale SSH retains its separate explicit policy.

These contracts have source/static evidence only. No target authentication,
service start, firewall load, boot or network acceptance is claimed.

## Sharing mount storage

The public sharing root remains empty during installation. Its backing tree is
`<parent>/.<sharing-name>-store/root` (normally `/data/.sharing-store/root`). The
backing parent is root-owned mode `0700`, so ordinary accounts cannot bypass the
public mount's restrictions through its source path. At boot it is bound to
`/data/sharing` with the existing shared propagation and safety options; the
recursive slave mount at `~/Sharing` receives later NFS mounts.

NFS and Filen installation populate the backing tree. An existing
nonempty public destination or an unowned backing tree is refused and preserved.
This layout is for fresh installs; it does not migrate an installed system's
existing sharing data.

## Native client rendering, managed apps, and panel status

Intel and NVIDIA actions resolve the requested vendor from kernel PCI, driver
and render-node identity. On the reported P15s these are Intel `0000:00:02.0`
at `renderD128` and NVIDIA `0000:2d:00.0` at `renderD129`; enumeration numbers
are discovered at each launch. Native managed sandboxes expose only the selected
render node and its required NVIDIA graphics devices. EGL vendor, Firefox and
Chromium selectors use that same identity. When an explicit GPU is unavailable,
launches fall back gracefully to the other available GPU or software rendering
unless `gpu_fallback = "reject"` is configured. Existing Vulkan restrictions
remain. An application's already-running process keeps its original renderer
until it exits; a new environment cannot migrate that process to another GPU.

Managed desktop `.desktop` launchers also emit `[Desktop Action Normal]`
directly after `Launch` whenever `actions.Normal = true` in the application's
Lua policy. `Normal` runs the application's native vendor `Exec=` directly on
the host network and global DNS, bypassing `labwc-app` and `app-veth`.
Applications configured with `network = { enabled = false, ... }` (such as
`mpv.lua`) run under local-offline isolated supervision (`--local-offline` /
`"local-isolated"`) with Bubblewrap `--unshare-all` without requiring
`app-veth.service`.

Waybar uses native Bluetooth and backlight modules. Battery, notification mode
and recording state use continuous readers with cached JSON output, bounded
event handling and reconciliation without subprocesses. Keyboard status runs
at startup and on its existing change signal. Menus and control actions remain
available. The display watcher reconciles at startup and on settled DRM events
instead of invoking output policy on an unconditional 30-second timer.
The SNI tray module is enabled in every host profile. Each profile defines the
same `LABWC_WAYBAR_TRAY_ENABLE` variable with `true` as its value.

### USB Artifact Partition Snapshot & Restore

Every concrete host profile (and profile template) declares:

```sh
# USB artifact snapshot policy.
USB_ARTIFACT_SNAPSHOT_ENABLE='false'
USB_ARTIFACT_SNAPSHOT_MODE='snapshot'
USB_ARTIFACT_SNAPSHOT_PATH='preseed/<desktop|server>/snapshot/<profile-name>'
```

USB partition `${USB_ARTIFACT_PART}` (default `3`) must be formatted **`ext4`
or `btrfs`** (not FAT32, which caps individual files at 4 GiB).

- **Snapshot mode (`USB_ARTIFACT_SNAPSHOT_ENABLE='true'`, `USB_ARTIFACT_SNAPSHOT_MODE='snapshot'`):**
  Runs at `finish-install.d/94zz-40-usb-snapshot` after final APT and volatile
  normalization. For Btrfs profiles, captures all subvolumes across `ROOT`,
  `HOME`, and `OPT` via temporary read-only snapshots + `btrfs send`, plus
  non-EFI partitions (`/boot` excluding `efi/`, `/data` excluding `run/`,
  `/pool`, `/var/tmp`) via full GNU `tar`. For F2FS profiles, captures extended
  attributes, POSIX ACLs, file capabilities, and F2FS inode flags into
  `root.xattrs.json` / `home.xattrs.json`, archives `/` using BusyBox-compatible
  GNU `tar`, and archives mounted secondary partitions (`home`, `pool`, `boot`
  excluding `efi/`) via full GNU `tar`. Explicitly excludes `/boot/efi`,
  `/var/lib/shim-signed`, `/var/log/journal` (recreated empty with mode `2755`
  on restore), raw swap/zram, and tmpfs mounts. Writes `snapshot.meta`
  (including `CPU_ISA_FLAGS`, partition flags, and LUKS2 policy metadata) and
  `snapshot.ready` last. Wrapped strictly non-fatally: any failure logs a
  warning, cleans up temporary snapshots and mounts, and exits `0` without
  breaking the installation.
- **Restore mode (`USB_ARTIFACT_SNAPSHOT_ENABLE='true'`, `USB_ARTIFACT_SNAPSHOT_MODE='restore'`):**
  Runs inside `partman/finish.d/99-storage-layout.sh` immediately after
  partitioning completes. Before mutating or unmounting `/target`,
  `usb_snapshot_validate_restorable` verifies `snapshot.ready`, `snapshot.meta`
  (`FORMAT=2`, `FAMILY`, `SUITE`, `ARCH`, `CPU_ISA_FLAGS`, and `CRYPTO_LUKS2_*`
  compatibility), d-i decompressor availability for the actual Tier-1 archive
  compression, and non-empty required archives/streams; if
  any preflight check fails (or the USB artifact partition is unavailable), it
  unmounts USB cleanly, logs a warning, and falls back seamlessly to a normal
  full online installation. On a valid snapshot hit, preserves the freshly
  generated `/etc/fstab*` (new disk UUIDs), captures live mounted Btrfs devices
  (including LUKS2 mappers) before unmount, restores all Btrfs subvolumes
  (`btrfs receive` + writable snapshot) or F2FS archives + xattrs/inode flags
  and non-EFI tarballs, re-applies the fresh `/etc/fstab*`, verifies restored
  OS root integrity, marks `$LC_STATE/usb-snapshot.restored`, and skips
  `bootstrap-base`, `apt-setup`, `pkgsel`, `late_command`, and stock/custom
  clobbering `finish-install.d` hooks (`05localechooser`, `06user-setup`,
  `10apt-cdrom-setup`, `55netcfg-copy-config`, `90base-installer`, APT/GPU
  cleanup, and snapshot capture) in `guard-hook.sh` while keeping
  `94zz-10-normalize-finish`, `94zz-90-usb-artifacts-cleanup`,
  `94zz-99-archive-logs`, `95umount`, and `99reboot` active. During
  `grub-installer.postinst`, `installer_usb_snapshot_finalize_restored_target`
  regenerates fresh `/etc/machine-id` + `/var/lib/dbus/machine-id`, clears old
  journal machine-id directories and stale `/var/lib/installer-state` / DHCP /
  timesync state, sets `/etc/initramfs-tools/conf.d/resume` to `RESUME=none`,
  writes the current install's `/etc/hostname` + `/etc/hosts`, removes cloned
  entropy/NetworkManager/Tailscale/CrowdSec state, regenerates SSH host keys,
  rebinds LUKS2 (`/etc/crypttab`, `/etc/tpm2-cryptroot.conf`,
  `/var/lib/tpm2-enrollment/config.env`, and temporary TPM2 bootstrap
  enrollment), rebinds Timeshift `/etc/timeshift/timeshift.json` UUIDs +
  `grub-btrfs` menu on Btrfs restores, rebinds ZRAM/swap raw PARTUUIDs,
  prepares Secure Boot signing/MOK state, rebuilds initramfs
  (`update-initramfs -u -k all`), reinstalls GRUB/EFI, rebinds GRUB profiles,
  and runs `update-grub`.

### Installation resource budgets

The shared profile owns `PERFORMANCE_DKMS_LIMIT_ENABLE` (default true),
`PERFORMANCE_DKMS_JOBS` (auto or 1–16), and
`PERFORMANCE_CONFIG_PREPARE_WORKERS` (auto or 1–4). Templates, resources,
logging and theme maps run as independent workers over the authenticated source.
The explicit limits are upper bounds and do not override the installer hardware
resource budget. The `INSTALLER_` namespace remains reserved for invariant
installer data.

### CUDA legacy acquisition exception

Only the explicitly selected Debian 12 amd64 flat CUDA legacy archive is
exempt from OpenPGP authentication and metadata freshness. The installer
attempts online HTTPS retrieval of NVIDIA's `3bf863cc.pub`, validates the full
primary fingerprint `EB693B3035CD5710E231E123A4B469963BF863CC` in a private
GnuPG workspace, and retires the temporary trusted source before normal
servicing. HTTPS and package checksums remain enforced. All ordinary
repositories retain their normal signing-key, signature, and date requirements.
No global authentication or TLS policy is relaxed.

### Application release pin overrides

Bitwarden, Filen Desktop and Postman have moving URLs without a pinned digest
in the default installer profile. Operators may select a known versioned URL
and an independently authenticated SHA-256 through:

- `SOFTWARE_BITWARDEN_INSTALL_SHA256`
- `SOFTWARE_FILEN_DESKTOP_INSTALL_SHA256`
- `SOFTWARE_POSTMAN_INSTALL_SHA256`

An empty setting retains ordinary online behavior; a nonempty setting is a
mandatory release identity check.
