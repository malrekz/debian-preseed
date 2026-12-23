# Fresh native deployment contract

> Source reference only. Follow root AGENTS.md; read only the affected section. Optional scoped non-executing syntax/lint/format checks are allowed. Operating procedures, tests, full validation, builds, generation and runtime acceptance are user/operator-only.

The native calendar has no import or compatibility runtime. Provisioning
creates a fresh empty native journal for the ordinary desktop account,
using a random 32-hex store ID and independent 64-hex installation binding.
Publish the matching root:root 0644 provisioning JSON under the root-owned
non-writable /etc/labwc/calendar-native directory, named by numeric UID:
version=1, uid, journal_schema, store_id, installation_binding.
Only the installer creates that record, after the new private journal is
initialized and verified. Do not initialize a missing or damaged native
journal on ordinary service startup. The desktop installer provisions the journal offline and publishes its
activation record before staging the native service enablement.

The coordinator runs at desktop session activation, not only on GUI
connection. Both service and named socket belong to the desktop session;
stopping it sends cancellation to the owner, and systemd's service cgroup
is the final cleanup barrier. The endpoint admits one exact named
inherited FD and same-UID peers. Recovery-required status retains state.

The service refuses root, foreign/stale session identity, missing or
untrusted provisioning, invalid named socket, missing/untrusted workers,
journal identity mismatch, and missing or non-enforcing AppArmor profile.
The network and phone roles are distinct; neither owns the journal.
GUI, notifier, sound and Lua roles do not read provider credentials.

The coordinator must start with no_new_privs unset: AppArmor rejects Px
transitions into its network-capable sibling domains otherwise. In a user
unit, seccomp-related sandbox directives imply no_new_privs. The coordinator
requires its exact enforcing profile, locks executable-memory gains with
PR_SET_MDWE and only admits the four fixed root-owned mode-0755 workers.
All worker domains explicitly deny capabilities; after their exec transition
and private channel admission the workers set PR_SET_NO_NEW_PRIVS. The fixed
sound player inherits the sound domain. User acceptance checks these transitions and the
absence of unexpected inherited no_new_privs in the installed guest.

The existing installer compiler now has ten calendar candidate owners,
including separate native popup and fixed lifecycle-controller owners,
and an explicit hierarchical build-inputs.tsv closure. Each output is
non-executable until promoted; the provisioner is installer-only. The
installer builds all owners before runtime publication and the provisioner
is executed only from a temporary installer workspace. Policy and unit
sources are in the desktop hook tree. Never activate an incomplete target. User acceptance covers policy enforcement,
unit ordering, cancellation, credential enrollment, provider delivery
and process isolation in the approved disposable target.

## Clock dropdown dismissal

The popup service owns a temporary transparent GTK4 layer-shell dismissal
surface on each connected output. They cover reserved areas without changing
work-area geometry and have no keyboard focus. On Labwc the actual centered
calendar panel is created last in the overlay layer, above these surfaces;
it retains the zero exclusive zone and the original top margin below Waybar.
Mouse-button press or touch begin outside the panel closes the popup without
forwarding the gesture to another application. Inside the panel, normal GTK
input is unchanged. Escape, the close button, compositor close requests and
monitor-list changes use the same teardown and retire every dismissal surface.
The service stays stopped when the popup is closed. No polling, input-device
access, new process, permissions or network access are required.

User acceptance in the approved disposable Labwc session: open from both configured
bars; navigate inside the panel and scroll the agenda; dismiss with primary,
secondary and middle button presses and touch on the desktop, Waybar, windows
and a second output; verify no work-area movement or accidental underlying
activation; unplug an output while open; repeat open/close during a pending
read and verify no remaining surface or process. Generic compositors may
order layer-shell surfaces differently; Labwc stacking is the target contract.
