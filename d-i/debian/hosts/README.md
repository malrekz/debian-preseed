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
still comes from the actual initrd and never disables certificate validation.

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

Private account and AP credentials come from the selected profile's
`preseed.env` on a prepared `DEBIAN_SECRETS` partition, when available, or
`/preseed.env` in the actual Debian Installer initrd. This is unrelated to the
checkout or served-tree root. Public profile data must contain no passwords,
tokens or private keys.

The installer mounts the external secrets volume read-only and selects the
profile directory (for example `btrfs-de-p15s`). No secrets marker, special
filesystem-root permissions, or exact source file ownership/modes are
required. Only bounded, direct regular inputs are copied into root-private
installer state; indirect or unusable inputs are ignored. Empty profile
directories, an absent/empty `preseed.env`, a missing volume, unavailable
tools, rejected or ambiguous media, or an incomplete Git key pair do not
block an installation with `EXTERNAL_SECRETS_REQUIRED=false`. Missing files
use the original initrd paths; a Git pair is selected as a unit. The selected
`preseed.env` is used as a whole, not merged per credential. Additional
assignments for other roles or services do not block installation; only the
requested mapped credential is decoded and checked. Required credentials
are checked by their selected consumers, not by removable-media discovery.
An explicitly required external input still requires a usable external
`preseed.env`. The chosen inputs or initrd fallback are frozen for this
installation. Unknown mount cleanup outcomes and inconsistent private local
state still stop preflight rather than risking a live mount or another
profile's private inputs.

The external partition is not encrypted by the preparation tool. Ownership
checks do not defend against someone with physical access to the drive.
Protect it accordingly; UUID pinning is an identity check, not encryption.

The shared cache stores only public digest-addressed bytes. `EXTERNAL_CACHE_RETENTION_DAYS`
(default 90; 0 disables time expiry) bounds retention by the last recorded use.
Before acquisition begins, and again after all prefetch workers and foreground
captures finish, optional pressure maintenance reclaims old direct CAS objects
when the configured utilization or reserve target cannot be met. Objects used
in the preceding day are protected from pressure eviction. Each pass is bounded;
unknown files, symlinks, hidden recovery workspaces and the secrets partition
are never pruned. Cache hints remain advisory, and an evicted object is simply a
normal download miss. The free-space policy is an admission heuristic, not a
filesystem quota.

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
the actual initrd credential file. These tokens are independent of Codex's
private Git clone input. The locked `srv-devops` account owns optional local
BuildBuddy service data; the human account owns interactive DevOps tools.

All required private clones consume the selected encrypted `git_ed25519`
pair (external profile or initrd root) and `PRESEED_GIT_SSH_PASSPHRASE` from the
selected credential input through the shared private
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
first checks the selected external profile's `lan_ed25519.pub`, then
`/lan_ed25519.pub` at the actual initrd root. Only when absent from both does it
check the authenticated payload's `ssh/lan_ed25519.pub`
member, authored at `d-i/debian/ssh/lan_ed25519.pub`. It never fetches an unpinned
moving fallback. Missing keys are nonfatal: installation and SSH configuration
continue, and authorization is reported as pending. No default or generated
login key substitutes for the missing input.

The existing SSH installer shell code validates the public key with the target
OpenSSH tool, then adds it to the primary user's `.ssh/authorized_keys`. It
preserves other entries and does not append an identical key twice. The user
owns the directory and file, with modes 0700 and 0600 respectively. This runs
during offline installation; no authorization wrapper is installed.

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

NFS and Filen installation populate the backing tree offline. An existing
nonempty public destination or an unowned backing tree is refused and preserved.
This layout is for fresh installs; it does not migrate an installed system's
existing sharing data.

## Native client rendering and panel status

Intel and NVIDIA actions resolve the requested vendor from kernel PCI, driver
and render-node identity. On the reported P15s these are Intel `0000:00:02.0`
at `renderD128` and NVIDIA `0000:2d:00.0` at `renderD129`; enumeration numbers
are discovered at each launch. Native managed sandboxes expose only the selected
render node and its required NVIDIA graphics devices. EGL vendor, Firefox and
Chromium selectors use that same identity. Missing or ambiguous explicit GPU
selection fails before client startup. Existing Vulkan restrictions remain.
An unspecified `launch` with no supported PCI GPU retains the software-capable
native launch path; that does not satisfy an explicit Intel/NVIDIA request.
An application's already-running process keeps its original renderer until it
exits; a new environment cannot migrate that process to another GPU.

Waybar uses native Bluetooth and backlight modules. Battery, notification mode
and recording state use continuous readers with cached JSON output, bounded
event handling and reconciliation without subprocesses. Keyboard status runs
at startup and on its existing change signal. Menus and control actions remain
available. The display watcher reconciles at startup and on settled DRM events
instead of invoking output policy on an unconditional 30-second timer.
The SNI tray module is enabled in every host profile. Each profile defines the
same `LABWC_WAYBAR_TRAY_ENABLE` variable with `true` as its value. The
renderer retains a boolean compatibility switch for explicit callers, while
the profile contract keeps the tray present. Managed application D-Bus proxy
permissions and application launchers are unchanged.

Audit execution telemetry remains enabled. These source changes remove the
recurring status command chains; they do not establish a measured reduction
in CPU, audit volume, CrowdSec load or power consumption.


### Early authenticated payload cache

The first source bootstrap happens before the selected profile has been
authenticated. To authorize this separate read-only lookup, add the boot
argument `preseed_payload_cache=auto` (unique prepared DEBIAN_CACHE) or
`preseed_payload_cache=<filesystem-uuid>`. Omission or `off` retains ordinary
bootstrap transport. The already verified transport probes only available
block devices, requires the prepared identity and checks both files against
the trusted preseed SHA-256 pins. Missing tools, an absent object or an
incorrect digest use the ordinary source; no removable code is executed.
An unmount with unknown outcome stops preflight before disk changes.

With that boot option, a bounded cold download is retained in private
installer RAM when sufficient memory remains. After profile selection,
`EXTERNAL_CACHE_ENABLE`, `EXTERNAL_CACHE_ARTIFACTS` and
`EXTERNAL_CACHE_PAYLOAD` govern publication into the existing artifact CAS.
The staged pair is then removed. Source code and manifests remain pinned
per release; a changed release is a normal cache miss. Early lookup requires
the installer image to have blkid and a usable Btrfs module at bootstrap.


### Application and Python release cache policy

Pinned installer archives are restored by SHA-256 and checked again by their
owning native validator where applicable. Ledger and Tuta verify
fresh vendor signature evidence before using a cached candidate. Corrupt or
missing candidates fall back to the native download.

Bitwarden, Filen Desktop and Postman have moving URLs without a pinned
digest in the default installer profile. They remain online downloads by
default. Operators may select a known versioned URL and an independently
authenticated SHA-256 through the corresponding install-time setting:

- `SOFTWARE_BITWARDEN_INSTALL_SHA256`
- `SOFTWARE_FILEN_DESKTOP_INSTALL_SHA256`
- `SOFTWARE_POSTMAN_INSTALL_SHA256`

An empty setting retains ordinary online behavior; a nonempty setting is a
mandatory release identity check. These pins do not change the installed
updater's policy. Cache indices, file names and HTTP freshness metadata alone
are not release authentication.

`EXTERNAL_CACHE_PYTHON=true` enables the optional public dependency wheel
bridge when the persistent artifact cache and sufficient target space are
available. Native pip resolves candidates; freshly obtained PyPI metadata
authenticates wheel inputs. A bounded private wheelhouse supplies candidates
to pipx while its online dependency resolver remains enabled. Unsupported
distributions, missing metadata and ordinary cache errors leave the native
acquisition path available. Neither source builds nor opaque pip HTTP cache
data are imported from removable media. The transient builder and its local
pip cache are removed after the installation.

The desktop local package repository installs SCX and compatible application
packages together. The Tor compatibility libraries belong to the full desktop
package selection; a separate no-remove repair is reserved for an actually
missing library. Crypto boot inputs precede the final shared initramfs build,
module signing and GRUB publication. Native package triggers remain enabled.
External cache capture and worker cleanup precede volatile-root normalization.

These are source-level performance changes. Measure cold and warm runs with
identical profiles, installer release, hardware and repository snapshots before
claiming a percentage reduction in installation time.


### Installation resource budgets

The shared profile owns `PERFORMANCE_DKMS_LIMIT_ENABLE` (default true),
`PERFORMANCE_DKMS_JOBS` (auto or 1–16), and
`PERFORMANCE_CONFIG_PREPARE_WORKERS` (auto or 1–4). Templates, resources,
logging and theme maps are independent workers over the authenticated source.
The canonical runtime path map is prepared once and reused by the template map. The explicit limits
are upper bounds and do not override the installer hardware resource budget.
The `INSTALLER_` namespace remains reserved for invariant installer data.

Artifact prefetch is speculative, not a competing package transaction.
The existing hardware/operator ceiling (`EXTERNAL_PREFETCH_WORKERS`) applies
when no foreground package owner is active. During native bootstrap, at most
one lane can start on a machine admitted for at least two lanes. From APT
setup through native pkgsel completion, and during private APT archive/index
checkpoints, no new speculative transfers are admitted. Already running
bounded transfers can complete; APT never waits for optional workers to
drain. Remaining work resumes automatically after the foreground boundary.
An artifact consumer encountering a queued job claims foreground demand
immediately instead of waiting 30 seconds for a parked or busy lane. The
worker yields that item without downloading it, and the normal verified
consumer path owns acquisition. Only an already-running job can incur the
existing bounded wait. The coordinator observes the guarded installer's terminal failure and stop
state even while parked. No global process priority, CPU affinity or storage
scheduler is changed.

### Native APT archive retention and cache waypoints

With `EXTERNAL_CACHE_APT=true` and an available DEBIAN_CACHE, an installer-only
APT pre-install hook retains native archives by hardlink in a private sibling
of the native archives directory. It does not copy or hash packages in the
dpkg hook, contact the external drive, or alter dependency resolution. The
spool is bounded by the current target free space, 8192 entries and a 32 GiB
ceiling. If retention is unavailable, the native acquisition continues.

At serial installation waypoints, native archive bytes are published to the
shared digest-addressed cache. Capture does not require the repository index
to still exist: the calculated digest identifies bytes, not a trusted package
version. Restore requires a matching record in the current native trusted
indexes (or the native debootstrap verification path for bootstrap
candidates). External APT candidates are staged in the native partial
directory, with their expected size and SHA-256 verified before staging.
APT retains responsibility for selecting and acquiring packages; cache hints
never select a version or authorize installation.

Restore runs before the pre-pkgsel toolchain hooks and again before pkgsel.
Late capture retains the completed transaction's archives but avoids staging
already-installed versions. Explicit boot-chain reinstalls request their own
targeted restore. Same-installation private inode receipts avoid copying
the same native archive or its spool hardlink repeatedly. They are never used
to authorize restoration from external media.

Final capture and spool cleanup run before external storage is unmounted and
volatile APT backing directories are normalized. The temporary APT hook is
not part of the installed system's policy. Cache log counters distinguish
captured bytes, unchanged archive references, rejected captures and staged
candidates. Staging is not a measurement of actual network bytes avoided:
compare native APT acquisition logs and elapsed time on equivalent cold-cache
and warm-cache installs.


### Offline installation development contract

The boot argument `installation_mode=online|prefer-offline|offline` defaults to
`online`. It is parsed before the release transport is used and the decision
is frozen before partitioning. Only explicit `offline` requests select strict
disconnected transport; boot the trusted release's local preseed for that
mode. Use the existing HTTP(S) preseed for `prefer-offline` without any
mandatory snapshot preparation or local frontend requirement.
The profile-aware acquisition path retains verified cold payloads for reuse;
`prefer-offline` and `offline` authorize the early read-only cache lookup by
default (an explicit `preseed_payload_cache` still takes precedence).

**Development status:** public receipt preparation and replay use the exact
installation plan and validated component manifests. A prepared selection is
not proof that an installation has passed native testing. The installer checks
the actual required inputs before partitioning, without requiring a test report
for every installation. No per-artifact online fallback is permitted in a
selected strict offline replay.


Online runs now collect native APT index receipts at bootstrap, pre-pkgsel
and finish, archive identities for debootstrap and target APT, a final
installed package inventory, public vendor downloads, and application-scoped
Python wheel receipts where native local-only resolution succeeds. Immutable
candidate manifests are stored below `DEBIAN_CACHE/offline/snapshots/<plan>/`.
Their header explicitly says `unqualified`; missing components and remaining
native replay boundaries are recorded, not silently promoted to readiness.
Referenced cache bytes are retained across ordinary age and pressure pruning.
Capture of public APT index data excludes credentialed and unrecognized
repository authorities. Native APT signed metadata and package verification
remain enabled; no global expiration, source-pinning or authentication policy
is weakened.


### Native APT replay preparation (manual user only)

The captured APT receipts can be exported into an isolated local acquire
catalog by invoking `tools/offline_apt_replay.py` with the cache path, frozen plan,
trusted candidate manifest SHA-256, one explicit capture phase and a new
output directory below a private root-owned directory. The exporter checks
the candidate and both component pins, verifies CAS bytes, uses reflinks on
the cache filesystem where supported and requires explicit permission for
physical copies. It decodes native compressed indexes with apt-helper, with
bounded output and execution time. It does not import signing keys, install
packages, change APT configuration or publish a complete snapshot.

The same program implements a local-only APT acquire method for use as
the http and https method in a separately owned, network-isolated test target.
The trusted code must be staged independently of the cache, with a methods
directory containing only this replay method and the required native local
methods (for example file, copy, store and gpgv/sqv). The read-only export
must be accessible to APT's sandbox user. Select its exact catalog and
digest through Acquire::OfflineReplay::Catalog and
Acquire::OfflineReplay::CatalogSHA256. Preserve original sources and pins,
prefer uncompressed index acquisition, and turn off by-hash and PDiffs
for this phase's replay. Retain all native signature, date/expiry and
package hash checks. A repository request absent from the capture fails
locally; it cannot reach a real HTTP method. Package lookup requires the
expected SHA-256 selected by native APT, not a package-name index.

This exporter is a preparation component; it never activates installer replay. The Python interpreter and local methods need to exist in
the isolated target, and native APT compatibility, dependency closure,
phase transitions, initial d-i/udeb/debootstrap acquisition and other
network owners must still be qualified before offline mode is enabled.


### Debian bootstrap archive preparation (manual user only)

After generating the independently pinned offline source bundle with the
existing `tools/offline.py` catalog compiler, retain its original metadata
cache. Use `tools/offline_boot_media.py` to materialize the Debian bootstrap
archive for one suite and native architecture:

```sh
sudo python3 -B tools/offline_boot_media.py \
  --bundle /absolute/path/offline/payload.tar.gz \
  --bundle-sha256 TRUSTED_BUNDLE_SHA256 \
  --metadata-cache /absolute/path/private-metadata-cache \
  --cache /absolute/path/DEBIAN_CACHE \
  --suite trixie --arch amd64 \
  --output /absolute/path/DEBIAN_CACHE/bootstrap-trixie-amd64
```

All input/cache directories must meet the private ownership rules and the
bundle must be a root-owned regular file. The output must be new. Prefer an
output on the same Btrfs filesystem for reflinks; use `--allow-copy` explicitly
for a filesystem without reflink support. Without `--fetch-missing` the
preparation never contacts the network. The optional preparation-only fetch
uses the configured public Debian mirror with bounded byte and time budgets,
and validates SHA-256 and exact length before publishing a CAS object.

The exporter retains the original signed Release evidence and authenticated
binary/udeb indexes, materializes the ordinary package catalog inventory for
the native suite/architecture, and retains every udeb listed in the native
udeb indexes, including hardware choices outside the authored package roots.
It does not fabricate signatures, extend Release expiry, install packages or
format devices. The `.offline-bootstrap.tsv` receipt is intentionally marked
unqualified. Missing index representations, d-i media/kernel/udeb ABI
compatibility, native debootstrap and the full target package closure must
still be checked inside the approved isolated installer qualification
environment. This preparation command does not itself activate strict offline installation.


### Native compiled artifact reuse

The installer stores accepted Nim executables and native libraries under the
validated external cache's `artifacts/compiled/` directory, with
`EXTERNAL_CACHE_ARTIFACTS=true`. These are per-owner, content-addressed records,
not a blanket profile-name cache. Matching rendered compiler inputs can be
reused across desktop profile variants (including the btrfs-de-p15s family).
Changes to an owner's source, shared recipe, compiler/toolchain, selected ABI,
or CPU compatibility identity invalidate its record. A valid change to an
unrelated appearance/calendar owner's inventory does not invalidate this
owner's record. Native CPU tuning requires compatible CPU signatures; a
profile prefix is not an ISA compatibility guarantee.

Records are authenticated using the existing native-cache authority and
validated before private staging. The local target cache remains bounded.
A cold, absent, incompatible or structurally rejected record uses the normal
required native build path. Help's GUI and headless auditor have separate
identities; the auditor always validates the current installed content and
generates a new manifest even when both executables are reused. The manual
developer compile tool intentionally continues to compile source rather than
trust installer cache records.

On writable network-enabled installations, verified matching records refresh
their retention age without rewriting binary data. Strict offline mode
does not publish new records or touch retention timestamps. The external
cache's free-space and retention policies still apply. Protect the removable
medium: its automatic local key is not a defense against physical tampering
with both the key and artifacts; an independently supplied key takes precedence.

### Cache retention by installation mode

`EXTERNAL_CACHE_RETENTION=false` disables all automatic expiry and space-pressure
eviction of persistent cache objects and hints in every mode. It does not
remove the free-space write guard or prevent cleanup of this run's transient
staging files. With retention disabled, insufficient space skips optional new
cache writes instead of deleting existing data.

When the master switch is true, the requested boot mode selects
`EXTERNAL_CACHE_RETENTION_ONLINE` (default true),
`EXTERNAL_CACHE_RETENTION_PREFER_OFFLINE` (default false), or
`EXTERNAL_CACHE_RETENTION_OFFLINE` (default false). Individual network fallbacks in
prefer-offline retain the prefer-offline policy. Each mode can override the
common `EXTERNAL_CACHE_RETENTION_DAYS` through the corresponding
`EXTERNAL_CACHE_RETENTION_*_DAYS` setting. An empty value inherits the common
age, and zero disables age expiry. `EXTERNAL_CACHE_RETENTION_PRESSURE=false`
independently disables pressure eviction. Retained snapshot objects remain
protected even when maintenance is enabled. No secret media is pruned.


### CUDA legacy acquisition exception

Only the explicitly selected Debian 12 amd64 flat CUDA legacy archive is
exempt from OpenPGP authentication and metadata freshness. Neither the
pre-pkgsel/late source publisher nor the offline catalog compiler fetches or
requires a legacy public key. The installer retires the temporary trusted
source before normal servicing. HTTPS, advertised SHA256 checks where present,
package SHA256 and size checks, and exact snapshot identities remain in use.
When no strong Release checksum is available, the catalog clearly marks its
index digest as HTTPS-observed rather than a verified upstream signature.
All ordinary repositories retain their normal signing-key, signature and date
requirements. No global authentication or TLS policy is relaxed.


### Private Git replay in an offline installation

Private Codex, Obsidian and Netscape repositories are deliberately excluded
from the shared public artifact cache. For automatic capture, explicitly set
`EXTERNAL_SECRETS_GIT_CACHE="true"` and the exact `EXTERNAL_SECRETS_UUID`
in the authenticated profile before an online installation. The existing
profile directory on the protected secrets filesystem must be root:root
0700. The installer will create private Git bundle directories as needed,
capture the verified online checkout, and atomically select its complete
bundle for the same repository and branch. No manual digest or bundle command
is needed for subsequent offline installations using that authorized media.
This setting is opt-in because it writes private repository contents to
removable storage; protect the secrets volume against unauthorized access
and modification. Existing credential files are never modified.

Alternatively, create a self-contained Git bundle
for the configured branch from a trusted checkout (no prerequisite commits),
then place it at `DEBIAN_SECRETS/<profile>/git-bundles/<scope>.bundle`, where
scope is `codex`, `obsidian` or `netscape`. Pin its SHA256 independently in
the boot arguments as `offline_git_<scope>_sha256=<64 lowercase hex>`.
The offline clone owner reads the selected secrets partition read-only,
checks the private staged copy's pin (or its trusted automatic capture digest),
and permits only Git's file transport. Required private inputs are checked
for availability during offline selection before partitioning.
The resulting checkout tracks the original configured remote and branch;
no temporary bundle path or SSH agent configuration survives installation.
Missing private bundles never fall back to an SSH clone in strict offline
mode. The public cache contains neither private Git bundles nor credentials.
Full-install qualification remains pending.


### Native APT phase replay integration

The replay exporter supports `--publish-cache` to publish a phase catalog
under `DEBIAN_CACHE/offline/replay/<plan>/<phase>/<catalog-sha256>/`.
The target-side APT method is now shared authenticated installer source, not
an executable imported from removable media. The snapshot selector must pin
all three phase catalogs and call `installer_offline_prepare_apt_replay` before
activating offline mode. Base APT uses the bootstrap catalog, the guarded
apt-setup component switches to pre-pkgsel, and the guarded finish component
switches to finish. Only public replay catalog data is bind-mounted read-only,
noexec, nodev and nosuid. Temporary local-only APT configuration survives
installer policy replacements, including the isolated CUDA legacy refresh,
and is excluded from backups. Final APT policy publication removes it and the
trusted method files after the public binds are released.

The native replay method needs Python 3 in the bootstrap closure. These phase
consumers do not by themselves establish complete offline readiness: boot
media, debootstrap, udebs, key import and isolated native validation must be
integrated before strict offline selection is enabled.

### Native bootstrap mirror consumer

`tools/offline_boot_media.py --publish-cache` publishes immutable bootstrap
media under `offline/bootstrap/<suite>/<architecture>/<manifest-sha256>/`.
The native bootstrap adapter has a separate strict-offline path: it requires
the selected mirror receipt and a supported native debootstrap command layout,
uses a local file URI, preserves Debian signature verification with the
installer keyring, and adds Python 3 to the bootstrap closure for the target
APT replay method. It never uses the CUDA legacy trust exception for Debian.

This is a consumer boundary, not a qualification declaration. Initial
installer boot/anna availability and end-to-end snapshot qualification remain
required before the strict mode selector can authorize partitioning.

### Native archive consumers and deferred enrollment

Strict offline mode is passed explicitly to Compz, fonts, Scrcpy,
SNANDer and Codex archive consumers. A missing or corrupt cached input stops
that consumer before any vendor download; online fallback is unchanged for
online and prefer-offline installations. GitHub Actions
and GitLab runner binaries may be installed locally, but provider enrollment
is deliberately deferred in strict offline mode. Existing pending-enrollment
state is preserved; no provider token is consumed or remote registration tried.

### Offline input selection

At online finish the authenticated installer automatically exports the three
native APT phase catalogs from the current capture using the installed Python
and apt-helper. Btrfs reflinks reuse cached package bytes without another full
physical copy. The first base hook records the actual installed bootstrap
package inventory. The finish owner reconstructs a local bootstrap mirror from
the captured Debian Release and its authenticated SHA-256 index entries,
reusing cached package archives and downloading only missing official index,
base package and installer udeb bytes. A prior completed identical capture
is reused. No separate source bundle or manual mirror preparation is required
for the native capture path. The current selection is published only after
the required exports and mirror have been assembled. Missing inputs or
ordinary preparation errors retain the captured bytes and do not fail an
otherwise successful online installation. An unknown mount cleanup outcome
remains fatal. The cache root and private secrets are never mounted inside
the target. Matching bootable d-i media and disconnected acceptance remain
necessary; native capture does not build a boot image.

The mode selector now prepares all pinned native replay receipts on a
read-only pre-partition cache mount. It releases that mount before disk
selection and binds the later replay mount to the same device identity.
Strict offline mounts remain read-only through finish; no expiry, pressure
pruning or capture is performed during strict replay. The requested-mode
retention settings still govern network-enabled acquisition in both
`online` and `prefer-offline`.

The native APT key owner captures selected public repository keys once before
apt-setup, when the online cache is available. It supplies the key bytes via
the native base64 fetch-url interface. If optional capture fails, the online
installer uses its original key URLs. Offline preparation restores the pinned
key bytes into private installer state, and apt-setup imports them using its
normal signature policy. CUDA legacy uses its dedicated pre-pkgsel/late
source publisher instead of a mandatory native apt-setup key answer. It
attempts HTTPS retrieval of NVIDIA's `3bf863cc.pub`, validates the full
primary fingerprint `EB693B3035CD5710E231E123A4B469963BF863CC` in a private
GnuPG workspace, and optionally caches the candidate in the existing
artifact store. Online mode tries the current upstream certificate first;
prefer-offline tries the fingerprint-checked cache first; strict offline
never fetches a key. The temporary source uses only the scoped keyring and
primary fingerprint when available. Missing, invalid or SHA-1-rejected
certificates do not block the explicitly selected legacy repository: its
existing source-scoped trust exception remains active. HTTPS and package
checksums remain enforced, but acceptance under the exception does not
establish OpenPGP authenticity. No global trust or crypto policy is changed.
Finish-install removes the temporary source and its optional scoped keyring.

The user may run tools/offline_snapshot.py with --cache, --plan, --candidate-sha256,
--bootstrap-media-sha256, --bootstrap-bundle-sha256, --arch and the three
--apt-bootstrap-sha256, --apt-pre-pkgsel-sha256, --apt-finish-sha256 pins
from the actual immutable exports. It assembles a prepared selection below
offline/selections/<plan>/, updates its private current pointer and prints its
digest. It does not install or contact the network. An explicit trusted boot pin
can select these prepared inputs directly. Alternatively, set
`EXTERNAL_CACHE_OFFLINE_TRUST="true"` in authenticated profile policy to use the
current selection automatically, with no snapshot boot argument. Only do this
for physically controlled media: an attacker able to rewrite that media could
replace unpinned moving downloads or repository keys and their hashes. The
default remains false; ordinary online installation and independently pinned
artifacts do not require this trust exception.

Native qualification for development/release acceptance is performed separately
in the approved isolated installer environment using local boot media with the
matching kernel and udeb inventory. An optional reviewed qualification report binds the prepared selection
digest to the actual evidence for each gate: boot, native-apt, applications,
private-git, no-egress and finish. The report format is
offline-qualification-v1|<prepared-selection-sha256> followed by one
gate|pass|<actual-evidence-sha256> row per gate. No gate may be duplicated
or omitted. The preparation tool neither generates pass rows nor runs tests.
If evidence is available, attach the independently approved report and its digest
using --qualification-report and --qualification-sha256. The printed
offline_snapshot_sha256 boot argument pins that selection, including any report.
Never manufacture a pass receipt.

The three installation modes have distinct acquisition contracts:

- `online` uses ordinary acquisition and the verified object cache.
- `prefer-offline` keeps the normal HTTP(S) or local frontend and normal
  native acquisition path. It never selects strict replay, requires a complete
  snapshot, or checks an offline snapshot pin at boot. It reuses independent
  cached public inputs and native dependency closures when authorized and
  downloads missing inputs. A missing unrelated object does not invalidate
  individual hits. APT still uses current authenticated repository metadata
  and restores matching cached archives; this mode is not a zero-network
  guarantee. Current repository signing keys are fetched in network-enabled
  modes rather than treating an old unpinned key as current authority.
  Successful acquisitions populate the cache for future runs. Logs distinguish
  local candidates (not yet authenticated), verified cache reuse and actual
  network transfers; an unavailable optional cache does not change mode.
- `offline` selects strict disconnected replay. It requires local boot
  media and complete prepared inputs, rejects missing or inconsistent required
  inputs before partitioning when detected there, and never falls back online.

Versioned SHA-256 artifacts continue to use their existing CAS path in both
network-enabled modes. Signature-linked metadata and archives retain their
native authentication order. Unpinned receipt-selected data still requires
explicit media trust. Boot-media construction and end-to-end isolated
qualification are not established merely by preparing these files.

### Native Wrangler dependency closure

Online cache-enabled DevOps provisioning retains a native npm v3 lockfile and only the public registry tarball bytes identified by its SHA-512 integrity fields. npm configuration, index metadata, logs, HOME and credentials never enter the closure. The selected plan and authenticated payload pin its immutable dependency receipt. Offline provisioning restores those exact contents into a new private npm cache, runs npm ci with offline mode in a network namespace, and removes the temporary package/archive paths before publication. Non-native optional dependencies may be absent from an online capture; successful disconnected native qualification remains required. The selector rejects tool-enabled profiles without the Wrangler closure before partitioning.

### Native Packer dependency closure

The Packer owner captures only the original public key, signed checksum files and selected binary archives in a private bounded ZIP. Its independent receipt is required by the offline selector for tool-enabled profiles. Offline replay restores the exact files and repeats the normal key-fingerprint, signature, archive hash and ELF checks before native local plugin installation. The entire non-root DevOps execution boundary runs inside a disconnected network namespace in strict offline mode; it never retries without that boundary. Account HOME, GnuPG state and installed plugin caches are not copied into public storage.

### Large pinned AI artifacts

Whisper and Llama runtime archives and public model files use profile-authenticated SHA-256 CAS objects, with explicit 4 GiB release and 16 GiB model ceilings. A short-lived root-private read-only object bind allows the native consuming helper to copy and hash a model directly on its destination filesystem, without a second full root-filesystem stage. The bind and helper stage are released before finish. Only actually verified public downloads are retained; credentialed Whisper downloads are excluded. Strict mode checks selected object presence before partitioning, disallows vendor download fallback, and verifies even an existing reused target model against its pin.

### Rust toolchain and public CLI release replay

Node.js, Bazelisk, Rustup bootstrap and the pinned cargo-binstall, DotSlash and uv prebuilt release archives use the shared public SHA-256 object cache. The managed account receives only temporary root-owned, read-only release inputs, never the removable-cache root. For tool-enabled profiles, the offline selector requires independent Wrangler, Packer, Rustup distribution and BPF linker release receipts. Rustup's original v2 manifest, checksum and selected component archives form a local file distribution mirror; Rustup installs the minimal toolchain, rustfmt and rust-src in one native operation. The BPF linker capture retains official release metadata and the upstream SHA-256-identified x86_64 archive. Ordinary online runs retain native fallback when optional distribution capture is unavailable. These new paths require disconnected native acceptance. The prepared bootstrap archive is not a bootable or qualified Debian installer image by itself.

When `DEVOPS_DOTSLASH_SOURCE_BUILD=1` or `DEVOPS_UV_SOURCE_BUILD=1`, the native
source owner captures the selected exact public Git commit or crates.io source
and its locked Cargo vendor tree. The offline selection requires that closure
instead of the unused prebuilt archive. The account builds from the local
source with Cargo's locked, offline resolver and the existing target CPU/linker
policy. No Cargo home, compiled objects or registry credentials are exported.
Network-enabled acquisition can fall back to the original native online Cargo
install if optional preparation fails before compilation. Strict replay cannot
fall back. The two source-build flags default to 0; prebuilt installations do
not create source-build workspaces. Native source build and disconnected
acceptance must still be demonstrated for each selected upstream version.

### Shared installation mode configuration

Set exactly one global acquisition default in `hosts/profiles/shared.env`:

```sh
INSTALLATION_MODE="online"
# Alternatives: "prefer-offline", "offline"
```

The user runs `make build` and deploys the matching generated frontend and payload. The build validates the setting and compiles it into both suite preseeds; no profile environment or external network access is needed to decide the bootstrap mode. Changing only this setting preserves the payload, manifest and runtime release identity, so the existing prepared cache remains eligible. The build receipt separately records the original authored source digest, normalized payload source digest and selected frontend mode. Changes to other profile data, compiler inputs or runtime sources still produce a new release. A single explicit kernel argument `installation_mode=online|prefer-offline|offline` overrides the shared default for one installation. The requested mode is frozen in private installer state before source acquisition. Before partitioning, the effective-mode receipt confirms the same mode (`online`, `prefer-offline` or qualified `offline`); `prefer-offline` is never rewritten to `online`. Child hooks use those same receipts and distinguish network permission from mode identity. Cache misses permit individual network fallbacks only in the two network-enabled modes. The acquisition log reports the selected mode, acquisition policy and network fallback permission separately. The setting is global rather than per-host because host selection happens after the first transport boundary.

For strict offline boot, supply the matching local preseed/source and either a trusted `offline_snapshot_sha256` boot pin or explicitly trusted cache policy. A remote preseed URL cannot be used for a zero-network boot, because d-i must load the frontend before it can read its configuration. Changing only INSTALLATION_MODE does not change the authenticated runtime release identity. Seed a build online, retain and prepare its cached inputs, then switch the frontend mode or use a boot override (use a snapshot pin unless the cache is explicitly trusted). Retention uses the requested mode; strict replay remains read-only. No snapshot pin or private credential is stored in shared.env.

### First-install verification and strict warm preflight

The network-enabled installation captures authenticated package and artifact
inputs, prepares the immutable bootstrap and three APT replay exports, and
publishes per-tree verification receipts. Selected public downloads, Python
wheels, dependency closures and independently pinned tool/model archives are
included in the artifact receipt. Native CAS admissions retain exact inode,
size, ownership, mode and nanosecond timestamp evidence for later preparation;
unchanged admitted inputs can be reflinked without rereading their contents.

The final finish-install cache owner prepares and seals the selection **after**
all capture, eviction and deployment publication. It commits the Btrfs volume
and checks that the exact selection and generation survive a clean read-only
remount. Strict preflight validates the small pinned inventories and compares
the kernel-reported Btrfs generation with the seal. On an unchanged sealed
volume it does not enumerate every exported package or run a whole-tree
checksum pass. A missing seal, changed generation or older manually prepared
selection instead follows full content verification. Any write transaction on
the cache may invalidate the volume-wide seal, even if unrelated to a package.
The installer also rechecks the generation when mounting for actual replay.

This is not a full-media scrub or a replacement for publisher authentication.
Latent physical damage may first be detected when an object is read. Native
APT/debootstrap signature and hash checks and authenticated artifact consumption
remain mandatory. Private Git bundles on DEBIAN_SECRETS retain their separate
content-verification policy; their bytes are never admitted to the public CAS.
The explicit snapshot pin or existing authenticated removable-media trust
policy is still required. No additional d-i executable is needed.

### Offline cache prerequisites and write policy

Strict offline selection requires a local preseed frontend, enabled external cache,
APT, debootstrap and artifact caches, and the Python cache for desktop profiles.
These restrictions apply only to `offline`. With an incomplete, missing,
disabled or untrusted optional cache, `prefer-offline` continues using ordinary
authenticated acquisition without a pre-partition snapshot probe. Remote
frontends are supported in both network-enabled modes. An explicitly required
external volume still follows its independent required-media setting.
Strict replay never refreshes cache object timestamps, publishes new artifacts,
retains new objects, captures package archives, or runs cache eviction. It uses
its pinned native replay catalogs rather than the opportunistic online APT
checkpoint. The installer netcfg override disables d-i network configuration in
strict replay; the installed target's selected network policy is preserved.
Local boot media must still supply the matching installer components.

In `prefer-offline`, individually complete,
trusted Rustup, BPF linker and Python wheel closures can be reused even if the
full offline selection is unavailable. Python's native no-index dry-run must
succeed before the consuming pipx installation switches to its local-only
wheelhouse. Ordinary misses continue through the existing online path. Current
component receipts are bound to the exact plan and payload; this is not an
unconditional trust of files found on removable storage.

Preferred Wrangler replay uses the native locked npm graph and a local-only
transaction before retrying ordinary online resolution on a known cache miss.
Packer reuses the authenticated exact-version release inputs independently,
fetches missing members when network acquisition is allowed, and writes a
replacement receipt only if a member was missing. Its normal signing-key,
checksum and plugin verification requirements apply in all modes.

Preferred acquisition also reuses an explicitly authorized private Git bundle
when the complete offline selection is unavailable. A missing bundle permits
the usual authenticated clone and optional capture; a failed unmount remains
fatal. Rustup and BPF release preparation retry a rejected preferred bundle in
a fresh private stage before using their ordinary online fallback. APT export
reuses a verified stable CAS inode within one preparation only, and native APT
still verifies selected content independently.

### Prepare the shared external drive manually

Run from the repository root on the Debian workstation (not in d-i):

```sh
sudo python3 scripts/prepare-external-drive.py --dry-run
sudo python3 scripts/prepare-external-drive.py
```

Without an operation flag, select a whole external drive with Up/Down and
Enter, then select an operation with the same keys. Q/Esc cancels either menu
before any unmount or write. On paired media the menu offers Verify (default),
Refresh, Refresh + Personal, Refresh + Disable Personal, Scrub, Preview
reformat (with or without Personal), Reformat and Reformat + Personal.
New and legacy layouts offer only formatting/preview choices, with preview
highlighted by default. Explicit CLI flags remain available.

Formatting/preview asks for both partition sizes independently and previews
the aligned GPT layout. Press Enter for automatic sizing (most capacity for
cache; 1–4 GiB for secrets), or supply GiB/GB/MiB. With two fixed sizes,
unused space remains unpartitioned. Only explicit `ERASE /dev/...`
confirmation permits creating a new layout. Refresh (`--refresh`, alias
`--upgrade`) repairs both managed filesystems in place: it corrects ownership
and permissions of existing cache and profile directories and regular files,
adds missing directories, restores redundant identity metadata from the valid
cache marker, and refreshes the advisory policy. It preserves cached data,
credential bytes, native export permissions and the partition layout. It does
not follow symlinks, alter hardlinked/special files, or invent missing identity
markers. Unsafe entries are reported without blocking independent ordinary
repairs on either volume; a future advisory policy schema is preserved.
Rerunning after an interrupted upgrade is supported. Use `--scrub` for explicit full
read-only filesystem scrubbing. `--reformat` destroys both partitions.

For the full personal-system checkpoint, select Refresh + Personal in the
operation menu (Reformat + Personal only when intentionally erasing the
whole drive), or explicitly authorize the trusted cache drive:

```sh
sudo python3 scripts/prepare-external-drive.py --refresh --personal
```

The refresh adds any missing deployment namespaces without deleting files.
`--refresh --disable-personal` disables authorization but does not erase
existing private checkpoint bytes. On new media use `--personal` when
formatting; for deliberate complete replacement use `--reformat --personal`
with the existing explicit erase confirmation. Personal checkpoints may
contain all persistent configured system and account data, including
credentials and private keys. The cache is not encrypted. Use only a
physically controlled drive trusted as a root system source.
See [deployment-cache.md](../../../docs/deployment-cache.md) for restore
selection, native identity regeneration, capacity and validation requirements.

Partition 1, `DEBIAN_CACHE`, is shared by all profiles and contains the existing
APT, public artifacts, Python, bootstrap, and offline receipt namespaces.
Partition 2, `DEBIAN_SECRETS`, has root-only directories named for actual
profile stems from the desktop/server profile catalog, with no fabricated
credential files. Additional profiles can be specified with repeated
`--profile STEM`. Empty or missing optional secret inputs fall back to initrd.
Both are single-device Btrfs, using xxhash by default, DUP metadata, CoW and
checksums. `--no-block-group-tree` supports deliberately older boot kernels.
The secrets filesystem is **not encrypted**: do not store plaintext credentials
or confidential Git bundles on it without independently secured storage.
The installer defaults to a 2 GiB free-space reserve and 92% maximum use;
these runtime settings live in `hosts/profiles/shared.env`, not in the advisory
policy on the prepared drive. Preparation does not manufacture any offline
readiness receipt, and does not download packages. A subsequent online install
populates the cache. Existing drives prepared with the old script name remain
compatible; there is no need to reformat them.

Native APT archive capture uses the existing hardware-limited worker ceiling
(`EXTERNAL_PREFETCH_WORKERS`, 1–4). Same-named spool and native archives
are assigned to the same worker in order when they are different inodes.
A verified same-device/inode spool hardlink is coalesced into one capture
and offline provenance operation; the native archive is never removed.
Cold content-addressed stores bypass the optional restore solver and
index scan until a digest object exists. All capture workers complete before
any native APT operation proceeds. Single-lane and multi-lane native archive
copy operations and offline APT metadata capture have a 900-second maximum
execution deadline, not a fixed wait. Completed workers are reaped immediately;
ordinary cache misses remain optional. Uncertain worker termination is fatal
and reports the owning phase rather than starting another APT mutation.
Pre-pkgsel reports the final cache checkpoint, metadata capture and native
pkgsel handoff independently; the installer must not wait for the deadline
after successful completion. Upstream DevOps acquisition and independent
private archive extraction use up to four CPU/memory-bounded workers, with
serial publication, native npm/make execution and failure cleanup. These
workers do not run concurrent APT/dpkg transactions or live services.
