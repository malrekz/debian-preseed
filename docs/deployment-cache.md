# Deployment cache

> Source/operating reference only; read the affected section. Follow root AGENTS.md. Optional scoped non-executing syntax/lint/format checks are allowed; operating procedures, tests, full validation, builds, generation and runtime acceptance are user/operator-only.

The labelled, installer-owned DEBIAN_CACHE Btrfs filesystem is the local
trust boundary. No user-supplied cache authentication key is needed.
SHA-256 detects changed data; a writable medium is not an independent
publisher signature. Strict offline mode must not write or prune the cache.

## Current implementation boundary

The normal installer still owns APT, pkgsel, storage identity, target
configuration, kernel and bootloader completion. Full-image discovery runs
after the persistent layout is created. Two disabled-by-default options
enable the independent public base and its per-volume projection.
The source-level producer and restore adapter now run through the
native finish and pre-base boundaries, respectively. They operate on
independently prepared staging volumes, not a live installed root.
There is not yet a production producer of the complete post-provisioned
package system, and neither experimental activation path is qualified. Do not enable native component skipping
by writing completion receipts, and do not send a raw installed root or
home subvolume to the public cache. Private credential data, identity,
EFI/secure-boot state, swap, zram, logs and tmpfs are not deployable payloads.

## Cache layout

- deployments/COMPATIBILITY/RECORD contains record.tsv, payload.manifest,
  packages.tsv, and (v2/v3) ownership.tsv. V3 also binds the verified
  payload.tar.gz SHA-256 from the current authenticated source receipt.
  The manifest digest identifies payload.manifest; archive bytes remain in
  the existing artifact CAS and are not duplicated by this inventory.
  latest contains the record digest.
- deployment-images/COMPATIBILITY/GENERATION contains manifest.tsv and one
  ROLE.img stream per declared persistent role. GENERATION is the SHA-256
  of the complete manifest, which pins the inventory and all stream hashes
  and byte counts.
- latest and previous are atomic generation pointers. Discovery validates
  the complete role set and associated inventory. Restore verifies every
  stream before the first write and rechecks the individual stream before
  use. A corrupt latest can fall back to previous before writes only.
- V2 image manifests additionally bind the independent public base key
  and generation. V1 generic images cannot authorize automatic base
  restoration. A .pending.* stream set has an all-zero inventory placeholder
  and a private installer receipt until the final inventory owner publishes it.
- .candidate.*, .pending.* and .prune.* directories are not discoverable generations.
  Unknown or interrupted state is retained rather than recursively deleted.

The compatibility key includes suite, architecture, selected class set,
profile, filesystem family, installation mode, and crypto/snapshot policy.
It intentionally excludes the release digest so later payloads can be
compared. Reuse/multiboot layouts do not participate in automatic discovery.

## Native staging contract

The caller creates a private stage with deployment_stage_open, publishes
layout.tsv, prepares each exclusive staging mount under volumes/ROLE, and
registers it with deployment_stage_register_volume. Capture requires a
producer that constructs a **public** image before publishing public.ready
(the layout digest). That marker is a phase-owner contract, not a sanitizer.
It must never be manufactured for a live target snapshot. Device identity,
filesystem type, UUID, absence of nested and aliased mounts, and exclusion
of the labelled cache and secrets media are checked again at use.

Btrfs uses a read-only subvolume named image, full send protocol 1 and
receive followed by a writable content snapshot. XFS uses a level-zero
dump. ext4/F2FS use GNU pax archives with ACLs, extended attributes and
sparse file support. The V2 public-base format also supports Btrfs streams
as portable transport for XFS, ext4 and F2FS destinations when the required
native toolset is unavailable in d-i. Backend selection is per role: a
missing XFS restore tool does not prevent native Btrfs or GNU pax streams
for other roles. Both the writer and reader must exist before a native
backend is chosen. The actual destination type remains
pinned in the manifest; filesystem-specific allocation and policy are
still owned by the current partman layout. This is file-content transport,
not native XFS metadata or quota replication. BusyBox tar is never used
as a metadata-preserving substitute.

All registered staging filesystems are independently owned. The native
stage allocator now supports sparse, individually formatted loop-backed
Btrfs, XFS, ext4 and F2FS scratch volumes on the fresh target root. It
requires a private mount namespace, checks the exact target and loop
identity, bounds aggregate capacity to half the available target space,
and releases each owned loop and mount without recursive deletion.
The experimental per-volume producer and activation adapter use this
allocator. They project the independent public base into each persistent
role, capture only those isolated filesystems, and reconstruct the public
base before invoking the existing guarded target activation. Native
account, storage, kernel and boot phases regenerate machine state.
restore.running and restore.complete bind only the isolated restore
operation to release, generation and layout, never Debian Installer
completion. A partially written unowned stage or an uncertain native outcome must be retained for diagnosis. An ordinary failure on a proven disposable loop stage may fall back only after its complete release.

## Experimental public base checkpoint

EXTERNAL_CACHE_DEPLOYMENT_BASE defaults to false. It is an isolated native
acceptance option, not a qualified production deployment mode. It is
restricted to fresh amd64 online acquisition with a supported signed
Debian bootstrap argument contract and a native security-upgrade plan.
Btrfs targets use a private top-level staging subvolume. A fresh non-Btrfs
root can use an optional, bounded sparse Btrfs scratch file on the target
filesystem; loop identity is checked before use and detach. This is a
portable base checkpoint representation, not a dump of a live XFS volume.
The active persistent mount set must match the current partman layout,
including live device/UUID and Btrfs subvolume identities. Missing,
read-only, foreign or mismatched mounts leave native acquisition in charge
before any restored bytes are written.
Unknown tools, arguments, media and pre-write mismatches retain the normal
bootstrap path. Strict offline may restore an existing public image only
if its entire installed package/version/architecture inventory equals the
bootstrap inventory pinned by the already selected offline candidate.
Otherwise native debootstrap uses the validated local mirror. No independent
cold image build, external-cache publication, or network fallback is enabled
by strict offline deployment.

On a miss, an independently constructed public base in a private mount
namespace is copied into the fresh target. Its signed Debian bootstrap may
also include a conservative set of explicitly selected public fonts,
translations, OCR language data and PDF encoding data. The effective
include set is part of the v2 base compatibility key; version-qualified,
release-qualified, excluded, hardware-specific and service packages remain
native APT work. Every included package must be present in the real dpkg
status with a supported architecture and installed/configured status.
Both cold and warm stages undergo the public-state sanitizer before
activation; no dpkg state or service completion is fabricated. The remaining native component
is not marked complete artificially. Only the independent staging tree is
sanitized and captured; no post-provisioned root, user data or secrets
partition enters the image. On a hit, the digest-verified Btrfs stream is
received into staging, a writable clone is copied across the actual target
mount hierarchy, and current layout/host data and dpkg health are checked.
After real-target writes start, uncertain failure must stop, not rerun
native debootstrap over an incomplete target.

deployment-base/KEY/GENERATION contains record.tsv and image.btrfs. The key
binds the current class compatibility, canonical native bootstrap package
arguments, tool and suite-script digests and archive keyring. V3 keys
normalize the public archive transport and include python3 in the public
base for offline APT replay. Previous V2 base keys remain on disk but
will not be selected by the new key; the next eligible online install
prepares a new generation. The generation binds the
stream size and SHA-256. A pending generation becomes discoverable only
after current-install final inventory capture; the latest/previous pointer
contains both the generation and inventory digests. This is a public base
checkpoint, not proof of successful final boot or a full system image.
Base checkpoints participate in the existing mode-specific expiry and
pressure maintenance. Only indexes linked to the current compatibility
family are eligible. Latest, previous and current pending generations are
protected, active streams are verified before eviction, and unknown or
interrupted directories are retained. The master retention switch still
disables all pruning.

The optional pkgsel adapter is allowed only for a recognized direct native
apt-get include boundary. It requires a restored-base receipt, exact
current requested package set, manual-installed package evidence, healthy
dpkg state and a zero-change simulation using current APT policy. Unknown
native layouts and every nonzero or ambiguous proof retain the normal
transaction. The base checkpoint does not contain the complete desktop
package selection, so ordinary pkgsel installation will generally still
be necessary. Eligible public data packages may already be configured,
but the current native solver retains authority over their final versions
and manual-selection state. The current native upgrade, boot and completion paths remain
mandatory.

## Experimental public per-volume deployment

Set both EXTERNAL_CACHE_DEPLOYMENT_BASE and
EXTERNAL_CACHE_DEPLOYMENT_VOLUMES to true only in an isolated acceptance
run. The pre-base adapter tries a V2 volume set matching the current
bootstrap identity, then the single-stream base checkpoint, then native
acquisition if no safe cache hit exists. On a cold build the still-owned public base can be projected directly
into the persistent role plan, avoiding a second receive and copy at
finish. The final inventory hook publishes the pending generation before
releasing the cache; if no projection exists, it may prepare one from the
verified single-stream base. The restored loop volumes are disposable
until activation, so their native readers verify each stream once rather
than re-reading the entire set for a redundant upfront hash pass. Personal home
descendants never contain previous user files. V3 public images explicitly
record an empty role with zero bytes and the SHA256 of empty content.
A missing or empty non-root public directory needs no temporary filesystem,
formatter, stream, or receive operation. Existing empty directory metadata
remains in the root stream, and current partman creates the real volumes.
A zero-byte file is still data: a role containing any directory entry
requires a real stream. Older native/V2 images remain readable.
A matching volume hit does not recreate its image on every install. At final inventory capture, the exact restored image identity and current inventory are linked by a small immutable record under deployment-image-links/COMPATIBILITY/IMAGE/INVENTORY. This preserves current payload association even when the originating single-stream checkpoint has been pruned. Historical links do not protect or authorize old image data after retention. Its independently restored volumes are assembled in private staging and validated as one tree; activation copies that tree directly into the fresh target without an intermediate reconstructed base. Only exact, verified loop backing files are exempt from the fresh-target check. An ordinary staging failure may select a previous generation after cleanup; after the target-write receipt exists, no native fallback is allowed.

The public volume-image finish hook deliberately does not clone
post-provisioning target contents: root, home and service volumes may
contain credentials, keys and host-specific state. The independent public
package base is the only producer authorized to populate that public volume
image. The separately authorized personal transport described below captures
the configured target instead.

## Exact package closure archive reuse

Before the native pkgsel phase, the cache asks the current APT solver for
its selected download names using the frozen package plan and current
trusted suite/vendor policy. It looks up SHA256 and size in the current
trusted Packages indexes and probes the content-addressed store directly,
without relying on mutable archive hints. This includes resolved
dependencies, version/suite selectors and multiarch archives. A solver
hash/size disagreement is a miss. URI output is not retained or logged.
A zero-download selection avoids the index scan; an unsupported solver
result retains the existing cache path. Unknown worker completion is
not an ordinary miss. Package unpack/configuration, maintainer scripts,
debconf and native completion remain owned by the original installer.

## Reconciliation and retention

Source manifests produce added, modified and removed member records.
When an image or base was restored, the comparison uses the inventory
bound to that specific checkpoint, including a previous-generation
fallback, rather than an unrelated latest inventory. The single-stream restore records its
exact immutable generation and associated inventory in private installer
state before activation. Reconciliation checks successful activation and
that reference independently of online-only publication; strict offline
does not need to modify the cache or manufacture a pending receipt.
The prior final package inventory and the actual restored base are now
compared independently with the desired APT selectors. The private
reconciliation plan records the live configured package set, its digest,
a historical comparison, and the exact installed-package delta. A package
present in the historical final inventory is not reported as installed
in a smaller restored base. Release pins and ambiguous architectures
continue to require the native solver. Public
ownership records identify repository-owned file destinations, not
credential-bearing rendered contents. The current authenticated profile and
payload still render all authoritative output. Reconciliation plans are advisory until a qualified full-image activation
adapter consumes them. The canonical renderer independently compares eligible
public 0644 configuration with newly rendered bytes and avoids unchanged
writes; current inputs remain authoritative.

Existing online/prefer-offline/offline retention policy governs deployment
images. Pruning never removes latest or previous; it verifies both protected
images before removing older complete generations, refuses unknown entries,
and never evicts referenced inventory metadata. The existing reserve and
maximum-usage admission policy limits stream writes. Ordinary acquisition
remains the fallback.

## User-only validation

tools/tests/test_deployment_cache.py contains isolated data-only fixtures
for manifests, exact volume sets, package selectors, corrupt generations,
pre-write fallback, partial-restore receipts and retention. The user runs them through the repository's isolated validation entrypoints; no direct
host-native execution is permitted.

Native acceptance remains required for clean image preparation, Btrfs
subvolumes on shared devices, XFS dump/restore, ext4/F2FS metadata, missing
tools, interrupted capture and restore, insufficient cache space, altered
payload and class plans, and end-to-end fresh installs on both supported
suites. Generated payloads and preseeds must be rebuilt from source.


### Additional native acceptance matrix

Run in a disposable, isolated installer guest under the repository's
approved validation policy, with separately provisioned test target/cache
devices and no access to production disks or credentials.

| Scenario | Required evidence |
| --- | --- |
| Feature off | Original native bootstrap and pkgsel; no checkpoint writes |
| Opt-in cold fresh Btrfs | Independent signed base, no active staging mounts, healthy native install, current inventory link |
| Opt-in warm fresh Btrfs | SHA-256 checked before receive; current fstab, account, machine ID, kernel and GRUB; actual native boot success |
| Changed verified payload | New archive/manifest inventory; current configuration rendering and package reconciliation |
| Unknown/corrupt cache, unsupported filesystem or tooling | Native acquisition before target writes; no forged completion |
| Interrupted copy or cleanup | No blind native fallback, no discovery pointer for partial state |
| APT requires a package/version change or a manual mark | Native pkgsel include transaction retained |
| All packages already configured and manual | Recognized direct include transaction skipped only after zero-change APT proof |
| Offline, cache missing or retention disabled | Existing mode and retention contracts preserved |
| XFS, ext4 and F2FS full-image deployment | Native full-volume capture/activation and identity isolation remain to be qualified |

Collect component logs, package inventory, installed file/mount metadata,
cache generation digests, reboot sentinel and real boot/service health.
Compare cold and warm timings; no speedup or acceptance is claimed without
actual measurements. Automatic final-system all-volume sanitization and
production activation are outstanding. Never create an acceptance receipt
from a mocked fixture.

### Single-stream recovery

The single-stream base transport considers distinct latest and previous
checkpoint generations in order. It validates metadata and stream bytes
before receive, then verifies installed-package evidence, the selected
strict-offline inventory (if applicable), and the public-state sanitizer.
Only a completed ordinary failure permits deletion of the exact owned
`base` and `image` staging subvolumes and retry. Unexpected stage members,
uncertain command termination, and cleanup failures stop recovery. No
checkpoint retry is permitted after the actual target write boundary.

### Native package-selection checkpoint evidence

When the opt-in deployment base is enabled, the guarded native pkgsel
component collects actual configured package names, versions, architectures
and manual-selection marks immediately before execution and after successful
execution. The final inventory may use format v4, binding the complete
before/after package closure, current frozen selector list and payload
manifest by SHA-256. A missing, incomplete or invalid capture falls back
to v3 inventory. Publication requires the real native pkgsel completion
receipt. No debconf answers, package database, maintainer-script output,
credentials or target files are exported by this ledger. It describes
package-system evidence for future restoration; it does not mark pkgsel
complete or authorize restoring a full configured desktop image.

### Exact native archive provenance

The finish-stage archive owner may extend the native pkgsel closure with
an archive row for each newly configured or version-changed package,
including dependencies. These rows bind exact APT archive names, sizes,
and SHA-256 from the currently trusted Packages indexes, and require a
matching cache object. Unchanged packages and unrelated archives are
excluded. If the current solver cannot describe its transaction on a
future installation, the previous closure is an optional cache hint only
when the frozen requested selectors still match. Current trusted indexes,
object digest checks, target space budgets and native APT remain the final
authority. A missing provenance catalog retains ordinary cache discovery.

### Public package-system cohorts

The independent signed Debian bootstrap can now include a larger, explicit
public font, icon, cursor and keyboard-data cohort selected by the current
class plan. Qualified requests, conflicting qualifiers, excluded packages,
service packages and driver packages remain native APT work. The exact
normalized include list remains part of the existing base key: extended,
original standard, and native-only checkpoint generations can coexist.
Discovery tries each distinct compatible cached cohort in that order,
without allocating scratch volumes for absent candidates. A rejected
candidate must release its entire owned staging namespace before a smaller
cohort can be tried. On an online cold miss there is one independent
signed-bootstrap attempt; a clean failure returns to the original native
bootstrap instead of repeating full downloads. Strict offline remains
restore-only and must match its pinned package inventory. This reuses
actual installed public data packages, not fabricated dpkg state or a full
preconfigured desktop closure.

### Composed deployment deadlines

The ordinary installer operation and network timeout ceiling remains 900 seconds.
A private deployment namespace can encompass several individually bounded native
operations, so the namespace supervisor has its own hard 7200-second aggregate
ceiling. A timeout or supervision failure is classified as uncertain completion,
not a cache miss. Clock preparation happens before launch, and a clock failure
while a child is running stops and reaps the owned process tree. This does not
extend the individual stream, tool or fetch limits.

### Incremental target publication

A real restored-base completion, exact prior inventory and current release
permit the early renderer to adopt existing shared Perl namespaces. The
current catalog and current rendered bytes remain authoritative. Before any
namespace changes, all existing members must be expected direct regular
files with the required ownership and mode; unknown files, directories and
symlinks are refused rather than silently removed. Exact-byte matches retain
their inode, changed members are atomically replaced, and new namespaces
retain the original complete-directory publication contract. The late batch
renderer also avoids rewriting eligible equal 0644 public local-library,
shared-data and AppArmor assets. Private/account outputs, generated inputs,
and executable publication retain the original replacement rules. This is
not permission to import arbitrary old root trees or bypass native stages.

### Public post-provisioning file pack

Inventory v5 can reference a content-addressed file pack built from final installed files. Only root-owned regular files that exactly match authenticated public source members are captured; generated settings, account data, modified files and link metadata are not exported. The next install selects unchanged source members using the current manifest, verifies the pack, and stages its bytes privately. The current Perl publication plan must match source, path, mode and rendered bytes before consuming a cached inode. Same-filesystem exclusive links avoid rewriting the staged object; other filesystems use the existing atomic writer. Removed members are never deployed. A missing pack is an ordinary optional cache miss. This is a public projection, not a byte-for-byte backup of private machine state.

### Native configured public package cohort

After successful native pkgsel and final inventory publication, the installer can independently receive its public base in a disposable Btrfs scratch filesystem. Exact archived package identities from the native pkgsel ledger are copied from the read-only public APT store; the collector admits only scriptless packages with reviewed public data or library paths, no conffiles, triggers, special files, overlapping paths or base replacements. The cache mount is removed before the network/PID-isolated native APT transaction. APT simulation must propose only the selected new packages, and the final configured dpkg state must exactly equal the original public base plus that cohort. Capture occurs only after cleanup and sanitization. The separate checkpoint key binds the original base and current requested package list. A future online fresh installation tries this cohort before the ordinary base and verifies its native package receipt before target activation; normal pkgsel and security upgrades remain responsible for all other packages. Strict offline bootstrapping retains its exact pinned inventory contract. This is intentionally a bounded public subset, not a fully configured desktop image with arbitrary package scripts or machine identity.

The configured package cohort also uses the existing native per-role projection. Its own pending receipt binds the generated base key and stream generation, and the per-volume activation path validates and consumes the exact configured package receipt before target writes. A failed optional native projection preserves the independently verified single-stream checkpoint and the ordinary base fallback. The per-volume catalogue still keeps the most recent two generations under the existing retention policy.


## Authorized personal configured-system checkpoint

The personal checkpoint is a distinct transport, not a relaxation of the
public package allowlist. It requires fresh mode, a matching supported
architecture/profile/layout/account, the configured personal cache option
and explicit authorization on the selected trusted drive. New v6 records are
indexed by the registered physical host profile, not by suite, class set,
release, or reported CPU flags. The historical suite and inventory are
separately authenticated by the private record. Older records remain
selectable through their original exact compatibility key. Both
`prefer-offline` and `offline` attempt personal recovery before cold
bootstrap. The current native plan still requires the captured target suite
for safe reconciliation: discovery of a different target suite is fatal
rather than silently falling back to a clean install. Independent cross-suite
activation requires a separate complete restore/boot contract. A differing
boot-media label is not a different target suite. Strict offline preflight
still requires independently qualified offline media.

Run `sudo python3 tools/prepare-external-drive.py`, select the existing drive
with the arrow keys, and select **Refresh + Personal**. The equivalent
explicit command-line operation remains available:

```sh
sudo python3 tools/prepare-external-drive.py --refresh --personal
```

The existing `DEBIAN_CACHE` and `DEBIAN_SECRETS` partition layout and custom
partition sizes are preserved. No reformat is necessary. `--verify` and
`--scrub` are read-only; `--refresh --disable-personal` removes permission
for new personal captures/restores, not existing private checkpoint data.
`--reformat --personal` explicitly recreates both partitions after the
existing erase confirmation. Both volumes are unencrypted. Personal
checkpoint contents may contain password hashes, private keys, SSH and
application credentials and account files. Trust this medium as a complete
root system source; hashes detect corruption, not a malicious owner of
the medium. Do not share or publish it.

The final installation hook captures the real configured dpkg database,
installed packages and maintainer-script output together with persistent
root, home, opt, data, pool and other selected mounted filesystems.
Mounts are copied separately into an owned private Btrfs tree, excluding
nested mounts from their parents, preserving numeric ownership, modes,
links, sparse files, ACLs and xattrs. A read-only Btrfs snapshot is sent
to a regular stream, and the complete SHA-256, byte length, layout and
associated exact inventory are recorded. Publication uses atomic latest
and previous pointers in `deployment-personal/<key>/<generation>/`.
It never populates public artifact stores with private filesystem bytes.

The verified stream is restored before native debootstrap. A real dpkg
audit and exact installed-package comparison run on the staging tree
before activation. No desktop package cohort restrictions apply. Storage
identity files, the ESP, separate encrypted signing state, transient
mounts, logs and installer workspaces are not restored. The current native
installer owns fresh encryption and filesystem identities, current account
policy, package selection and upgrades, initramfs rebuilding and GRUB.
Private files are restored from the finish-install checkpoint, not from
post-first-boot user activity. Subsequent native configuration may update
managed files and account credentials.

The transport is portable across the selected Btrfs, XFS, ext4 and F2FS
mounts; it is not a raw disk clone or an independent native XFS dump.
Btrfs targets prefer their fresh top-level filesystem when it has room.
For large mixed-filesystem and non-Btrfs targets, the authorized writable
cache can instead host a temporary owned Btrfs receive, exposed only
through a private executable bind of that exact stage. The cache's normal
mount stays noexec/nodev/nosuid. Strict offline never writes the cache
and may use the existing bounded Btrfs loop staging allocation. Large
systems require sufficient staging and final destination capacity. Unsupported tools, insufficient space, mismatched
layout or invalid streams cause a pre-activation cache miss; uncertain
target mutation or incomplete cleanup never triggers a blind fallback.
Strict offline keeps the existing independently qualified offline media
and package policy.

For reusable public package and artifact inputs, the final cache writer
publishes the authenticated inventories and verification receipts before
sealing the exact selection against the committed Btrfs generation. An
unchanged sealed read-only cache requires only the small manifest/receipt
checks at strict preflight; it avoids bulk payload rereads. Any changed or
unavailable generation takes the conservative full-verification path. Native
package and artifact consumption still verifies its own inputs. This seal
does not authorize private checkpoint streams or private Git bundles, and
does not guarantee discovery of latent disk errors before actual reads.

Personal checkpoint v2 and later record nested Btrfs subvolume paths
and read-only flags in a private manifest inside the verified stream.
Each discovered nested subvolume is transferred separately, so a native
single-subvolume send cannot silently omit its descendants. During
activation the installer recreates these native boundaries parent-first
in the freshly provisioned Btrfs filesystems. It verifies and restores
read-only flags child-first after the current native provisioning.
Paths containing whitespace, newlines and non-UTF-8 filename bytes are
encoded without shell interpretation. Very large exclusion sets use a
NUL-delimited native tar file list. Legacy topology manifests preserve logical hierarchy, file contents and
read-only flags only. Current native topology format 3 additionally records
filesystem groups, physical tree paths, subvolume/parent/received UUIDs,
separate mountpoints and VFS mount policy, quota modes, qgroup limits and
relations. It rebuilds snapshot parent edges when their original parent is
present and can be created on the same fresh filesystem. It maps old leaf
qgroup IDs onto newly allocated subvolumes, creates higher-level groups and
relations, and verifies native limits after transfer. Full quota mode is
rescanned; simple quota mode is enabled before copying without reflinks.
Original UUIDs, IDs, physical extent sharing and historical accounting
counters cannot be forced onto freshly formatted disks. The installed
private provenance record maps captured identities to restored ones.
Missing historical snapshot parents and partman-owned roots retain
provenance but not a recreated native parent edge.

Separately mounted, distinct Btrfs roots can be recreated at their original
physical tree paths and mounted at different logical paths on the same
authorized fresh filesystem group. Extra roots must have an active,
matching fstab mount and an existing native layout anchor. Physical
containment and snapshot ancestry determine creation order; actual mount
points are attached parent-first. A fresh UUID and newly allocated
subvolid are published to fstab after native provisioning, not copied from
the historical fstab. Capacity is charged to the physical destination
device, including cross-mount placements. The fresh layout remains the
authority for filesystem-wide mount options. Escaped physical names are
stored as data; logical mountpoints must obey the installer's existing
path grammar. Additional leaf aliases of the same Btrfs subvolume use one
canonical transfer owner (prefer the fresh layout mount). A nonrecursive view
of the canonical root, including native root ID 5, also has no independent
transfer. The topology retains each alias's logical path and VFS flags;
restore mounts it using the canonical freshly allocated subvolume ID without
copying or charging its contents twice. Duplicate fresh-layout roots,
non-root ancestor aliases, aliases shadowing another mount or overlapping
exclusions, a distinct undeclared top-level mount, unrelated devices and
cyclic dependencies remain unsupported.

The native topology format 4 additionally enumerates root backrefs through
read-only top-level views of the authenticated layout devices. Unmounted
and unlisted physical subvolume roots (including roots hidden by a logical
mount) retain raw names, identities, containment, historical parent UUIDs,
quota configuration and per-root content. Archive-only numeric directories
are charged to the corresponding fresh filesystem and copied through its
private top-level view, never into the installed root-tree namespace. The
final sealing phase reopens owned top-level views inside a private mount
namespace, verifies identities and applies read-only flags child-first.
An alternate logical mountpoint may cover an explicitly captured detached
root or directory containing it: the restore plan records the underlying
fresh device anchor and numeric root ID, and verifies both before mounting.
Unexpected occupied destinations remain a restore miss.
Projected logical exclusions and reserved staging roots remain excluded.
This is not a raw Btrfs clone: ordinary top-level files outside captured
subvolumes and historical extent sharing are not preserved. Inactive fstab
entries on authenticated Btrfs devices are resolved against the captured
physical root ID/path (including the current default selector), and their
VFS options are published against the fresh numeric subvolume identity
without mounting them during provisioning. Unlisted live Btrfs mounts are
restored for the current boot only; no new persistent fstab authority is
created. Other unlisted filesystems or selectors without a captured root
remain unsupported.

Version 3 and later also verify complete dpkg selection/status records,
native and foreign architectures, and APT manual/auto/hold selections
both before and after the target copy. Current native package transactions
still own installation changes. At completion the installer compares the
entire package state and runs native dpkg audit and a read-only APT
dependency check. Automatic retirement is limited to previously explicit
installer requests with matching historical identity and current manual
selection, no hold and an exact safe removal simulation. Every retained
installed name, version and architecture must match after removal.
Personal checkpoint v5 also records explicit request ownership from late
package providers (vendor archive installations and adopted packages,
Mullvad, Tor media, D-Bus broker, NFS, Kanshi, server SCX, GRUB, Secure Boot,
dual boot and CrowdSec). Retirement waits for the entire selected late plan
to complete; current pkgsel and late requests jointly protect retained
packages. A skipped/resumed stage or failed evidence collection invalidates
the ledger rather than authorizing removals. Boot-chain ownership is
recorded but is not an automatic retirement authorization. Dependencies and
independent selections without explicit retirement evidence are preserved;
they are not inferred to be obsolete from the old/new package difference.

Version 4 records source-backed target ownership privately, with actual
file hashes and xattr fingerprints and explicitly journaled systemd links.
The exact old manifest and ledger select removed sources in staging;
the completed current ownership journal additionally identifies deselected
or renamed target destinations. Retirement requires matching fingerprints,
an eligible managed namespace and no dpkg ownership. Mutable service
data, credentials, personal files and unproven ownership are protected.
Current assets are still rendered with the current profile inputs, and
eligible identical files (including ordinary executables) retain their
restored inode and metadata. Primary-account defaults also compare current
bytes before writing. Changed/generated files retain their atomic
publication owners. Older private checkpoint versions remain readable,
but cannot retroactively supply topology or ownership evidence that
they did not capture.
The per-mode retention policy and master disable apply to private
generations, protecting latest and previous. Refresh never erases them.

The public deployment options remain independently selectable. Source
implementation and data-only test fixtures do not establish native
acceptance: the user exercises cold capture, full warm restoration, changed payload,
all supported destination filesystems, DKMS/Secure Boot, actual login,
service recovery, corrupt/missing images and interrupted cleanup in the
reviewed isolated installation guest. The user rebuilds both suite payloads before testing.


### Private reconciliation acceptance additions

| Scenario | Required evidence |
| --- | --- |
| Btrfs nested child, grandchild and sibling subvolumes | All file bytes, metadata and hierarchy restored; each expected path is a native subvolume |
| Read-only parent and child | Provisioning completes before child-first flag sealing; final flags match |
| Large or non-ASCII subvolume name sets | No argv overflow, shell expansion, duplicate data or silently skipped roots |
| Conflicting current native mount | Pre-activation rejection and owned-stage cleanup |
| Snapshot parent and child on different logical mounts of one Btrfs device | Native parent UUID points to the newly recreated parent, provenance maps historical UUIDs |
| Full and simple qgroups, nested group assignments and byte limits | Fresh-ID remapping, correct mode, limit and relation verification |
| Distinct top-level subvolumes mounted at unrelated and nested logical paths | Correct physical roots, fresh UUID/subvolid fstab, no hidden unrelated data, boot remount |
| Late package removed from one provider but requested by another | No unintended removal; native package audit and solver prove exact retained set |
| Incomplete/resumed late stage journal | No package retirement without complete current ownership evidence |
| Package hold, residual config and foreign architecture | Exact captured/received/activated state; no unapproved removal |
| Changed explicit package selection | Current solver and full post-transaction identity comparison; unrelated packages retained |
| Removed or moved installer asset | Unmodified owned file/link retired; modified, package-owned and personal files retained |
| Interrupted native activation or flag sealing | No successful completion receipt and no blind native fallback |

Run these in addition to the prior native matrix. The data-only regression
fixtures are not proof that the actual filesystems, dpkg or boot chain work.
