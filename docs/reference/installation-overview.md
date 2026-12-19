# Debian Forky and Trixie unattended installation

[Repository overview](../../README.md)

> Detailed material migrated from the former root README. Historical incident descriptions, version/count claims and implementation descriptions are context, not verification of the current revision. Use the affected source and skill contract for development; run acceptance only as the operator.

Preseed sources, shared installer code and target configuration for Labwc
desktops and headless servers. Forky and Trixie have separate physical classes,
fragments and desktop/server APT policy; shared implementation lives in `d-i/debian/`.
Review the selected host profile, disk identifiers and credentials before use;
installation repartitions the selected disks.

This repository provisions fresh installations. Installer policy and saved runtime
state use their current formats. New installations use explicit role and host
profile selections; host-specific identities are never role defaults.

Class selection and its frozen plan stay in the installer. The installer renders
the component settings and boot expectations before reboot; it does not install
`classes.tsv` or a runtime class reader. Firstboot collects and checks the running
target and handles selected online bootstrap work. It does not render the
installed desktop configuration again.

The 2026-11-20 fresh-install correction record (historical reference: `docs/validation/fresh-install-log-remediation-20261120/README.md`, absent in this checkout)
tracks the current source changes, complete log coverage and outstanding native
acceptance gates. It does not qualify hardware or full installations from static
checks, extracted-package fixtures or generated payload equality.

The 2026-11-19 log-driven renderer repair (historical reference: `IMPLEMENTATION_LOG_REPAIR_20261119.md`, absent in this checkout)
fixes the complete-program Perl syntax failure reported by the new installer
logs, corrects service-name validation and command argument handling, and replaces
the obsolete syntax-audit scope with the shared source layout and a guarded
prepared-payload Perl gate.
The report distinguishes actual isolated passes from unavailable dependencies
and tools. Current products are in `d-i/forky/` and `d-i/trixie/`; deploy each
suite's six generated files together. The separate `offline/payload.tar.gz`
is an older historical build and is not this repaired release.

Every desktop tier, including base, installs Obsidian and clones the vault from the managed GitLab SSH
repository into `~/Syncthing/obsidian-md`. An account-local Labwc timer
commits settled edits and forwards the main branch to staging and release
hourly while the managed SSH key is unlocked. Setup and conflict behavior are
documented in `d-i/debian/hooks/target/usr/local/share/common/doc/git/README.md.tmpl`.
Netscape browser exports use the same initrd Git identity and passphrase.
Neither repository is a server dependency. Server `role/server/devops` installs
Codex/codex-home and the shared non-GUI tools for the explicit primary account,
with its `devops` group and rootless Podman configuration. Other server roles
can enable only Codex with `CODEX_ONLY_ENABLE`; false never disables Codex in
the DevOps role. Runner identities, homes, credentials and stores remain
separate. See [host policy and account ownership](../../d-i/debian/hosts/README.md).

The 2026-09-26 firstboot and AppArmor repair (historical reference: `docs/validation/firstboot-audit-20260926/README.md`, absent in this checkout)
records the reproduced audit delivery failure, focused fixes, validation results,
and remaining installed-host checks for this snapshot.

The 2026-09-24 logging repair (historical reference: `docs/validation/history/LOGGING-REPAIR-20260924.md`, absent in this checkout) documents the
shared tmpfiles prerequisite fix, unified `apps.log`, 2 MiB writer-driven rotation,
and current validation limits. It supersedes older logging descriptions.

Authentication records stay under `/var/log/managed/security/auth/`:
`auth.log` contains records with attested origin and remains the CrowdSec and
Fail2Ban input. Records without accepted origin metadata (including a missing
executable identity on a non-root sender) are retained in `unverified.log` with
an explicit diagnostic marker. They cannot trigger authentication notification
signals or automated remediation. Both files are root-owned, mode `0640`, and
use the existing 2 MiB writer-driven rotation. `apps.log` receives only the
private application-output socket; authentication fallback never writes there.

Package integrity checks are installed with `debsums` in the universal package
baseline. The packaged cron jobs remain disabled through the installed target's
`/etc/default/debsums` setting `CRON_CHECK=never`. A monthly system timer checks
only a fixed control-plane package set, skips packages that are not fully
installed, and excludes versions marked `+localrepo` or currently held by the
package manager. It uses low CPU and I/O priority and sends bounded findings
through the protected scanner socket to `/var/log/managed/security/debsums/`.
The installer stages these files after package selection and never runs the
integrity helper during installation.

The supplied historical AppArmor audit contains 748 denied records covering
nine unique profile and path combinations. The current policy explicitly
covers Chromium's system policy reads, the GLib desktop launcher, editor HSTS
and proc mount metadata, l3afpad's inherited re-exec, and the local repository
policy-lock module. The editor additions remain owner-scoped and read-only
where applicable.

The current security repair and operating gates (historical reference: `docs/security-hardening.md`, absent in this checkout)
cover their recorded A01-A09 findings, rsyslog tmpfs, and the installer
module/loading contract. User-only acceptance includes generation and the
[changed-file static audit](../../docs/test-isolation.md). Native tests and managed-module
execution require the reviewed disposable validation boundary; agents never
execute these procedures, even inside a fixture.

Optional URLhaus authentication (historical reference: `docs/clamav-urlhaus.md`, absent in this checkout) uses
`PRESEED_URLHAUS_AUTHKEY` from the private installer credential input. A missing
or empty value leaves URLhaus disabled while the other ClamAV feeds continue.

The primary account uses `primary_username=<name>` from the installer kernel
command line, falling back to `PRESEED_PRIMARY_USERNAME` in the protected
installer credential input. The historical `primary_user=<name>` spelling is
also accepted. The first occurrence of either spelling wins; an explicit
empty or invalid username fails validation. Early account creation and late
asset staging use the same selection, with no profile or inherited-account
fallback. Shared late stages resolve the username and canonical home before
rendering account-dependent assets in their own shells.

`url=` and `preseed/url=` accept HTTP, HTTPS, and local `file=` sources.
Requested HTTPS requires certificate-verifying GNU wget and CA trust for its
endpoint, without an insecure retry. Bootstrap rejects an HTTPS URL before
transfer when wget lacks the GNU `--no-config` capability. BusyBox wget remains
supported for operator-controlled HTTP seeds; local-file sources are also
supported. Its internal TLS implementation is not accepted as a verifying
HTTPS client. Explicit d-i image construction can include
`ca-certificates-udeb`; bootstrap does not silently install a downloader or
trust packages. A local preseed uses its sibling payload products. Repository
and seed HTTP sources remain supported for `preseed.cfg`, `source.sh`,
`payload.manifest`, and `payload.tar.gz`, including redirects that stay on HTTP
or upgrade to HTTPS. An HTTPS-started request refuses an HTTP downgrade, while
external vendor downloads remain HTTPS-only.

The generated preseed pins the downloaded source helper, archive and manifest.
The helper is checked before execution, and payload bytes before archive
parsing. These pins depend on the operator trusting the first preseed; they
cannot authenticate a preseed acquired through an untrusted initial channel.
The downloader follows bounded redirects, and the wrapper validates the
effective scheme and authority before publication.
Password/passphrase arguments, including the named d-i Wi-Fi
passphrase aliases, are accepted during installation and take precedence over
the protected initrd `/preseed.env` value. Tokens, access keys, bearer secrets,
private keys, generic PSKs and credential-file arguments remain forbidden.

The installer media may be any d-i image that can run the generated bootstrap.
`d-i/forky/preseed.cfg` selects the Forky target and `d-i/trixie/preseed.cfg`
selects the Trixie target. The requested suite is carried by `INSTALLER_SUITE`,
the authenticated payload qualification, and an early target
`/etc/apt/apt.conf.d/00suite-default-release` drop-in (`forky` or `trixie`).
No `/cdrom` media-suite comparison blocks a valid target preseed. Trixie desktop
policy remains blocked by `suite-policy.tsv`, and every support-matrix tuple
remains candidate/unverified until the native acceptance matrix is completed.

## Network sharing

Every desktop and server host profile has explicit NFS, Filen and hardware
tuning switches. Their implementations and common system services are shared;
only desktop menu/bookmark/Waybar integration stays in the desktop path.
`nfsmnt` and `filenmnt` use the configured operator's native administrator
authentication, including terminal authentication on headless hosts. Remote NFS
mounts start only on request. Review the selected profile and the
network-sharing contract (historical reference: `docs/network-sharing.md`, absent in this checkout) and
shared storage/Filen contract (historical reference: `docs/sharing-filen.md`, absent in this checkout) before installation.
The current redesign has static evidence only; historical native results do
not qualify the current source tree.

The 2026-10-05 supplied-log repair (historical reference: `docs/validation/installed-incidents-20261005.md`, absent in this checkout)
records the NVMe correctable-log workaround compatible with kernel lockdown,
Ethernet/Wi-Fi fallback, NFS identity startup, P15s speaker policy, the exact
`ksecretd` denial, and the remaining hardware/account/vendor incidents.

The desktop launcher and document repair (historical reference: `docs/validation/desktop-incidents-20261005.md`, absent in this checkout)
records shared Fuzzel output/geometry selection, Tuta attachment/download and
USB policy, document app access, native display recovery, Vivaldi driver safety,
and Zathura defaults. It separates the verified repository fixes from the
HDMI/translation freeze and remaining installed-host acceptance.

The 2026-10-15 browser media review (historical reference: `docs/validation/browser-media-20261015.md`, absent in this checkout)
records Vivaldi system codec provisioning and read-only mounts, Forky media
packages, Tor audio/UPower confinement, current Chromium graphics features,
and the disposition of all supplied `todo/` evidence. Live browser playback
and enforcing-policy behavior have not been accepted for the current source.
