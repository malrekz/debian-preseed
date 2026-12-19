# Authority, recovery and confinement

Select the exact confinement, recovery, identity or exceptional-device topic; pair with `preseed-native` for common event-first deadline and ownership patterns.

## AppArmor source contracts and user acceptance

- Keep enforced least privilege across all applications, native helpers,
  firstboot, installer-published services and private workers. Audit every
  reported denial against the exact profile, operation, path/peer, requested
  access mode and legitimate lifecycle. Correct required access at the
  authored source and audit all sibling consumers. Preserve deliberate
  denials and unrelated security boundaries; do not blindly allow every log
  line, add broad wildcards/capabilities, or disable enforcement.
- Keep executable mapping, profile transitions, loader/configuration
  reads, same-user runtime sockets, D-Bus peers, ownership and service
  hardening consistent. Where a deliberate confined exec transition requires
  a different no-new-privileges admission order, preserve the narrow
  transition and immediate child hardening; never disable hardening globally.
  Maintain the private native display compatibility isolation, exact admission
  policy and credential boundaries when modifying its implementation.
- User acceptance covers offline policy parsing, enforcing isolated runtime profiles, actual launches, firstboot and service stop/restart. Never weaken tests or claim a parser/source edit proves boot success.

## Identity, target publication and supervision

- Installation targets are Debian Forky (desktop and server) and Trixie (server/shared only; desktop roles target Forky exclusively). Native Debian packages
  follow the selected suite candidates, without fixed version assumptions. User acceptance checks the
  rendered target's interpreter, packaged modules and service contracts; do not
  infer target compatibility from the development host.
- Trace an affected entrypoint through its delegates, renderer, installed paths
  and applicable AppArmor, authorization and service policy before editing.
  At the existing installation verification boundary, reject unresolved
  installer tokens, invalid configured identifiers, missing delegates and
  incorrect code ownership or modes before consumer activation. Offline staging
  must not start services or contact a running host manager.
- Keep same-UID desktop state distinct from privileged code/import authority.
  Privileged imports consume validated private snapshots. Do not execute
  managed Perl imports or their BEGIN blocks as a host inspection technique.
- Make operation deadlines cover streaming, retries and final waits, with a
  separate bounded cleanup budget. Retain owning service cgroups for jobs that
  daemonize or escape a session. Preserve intentional interactive operations.
- In the root container-bootstrap runner, pin processes with pidfds before
  validating their current session and liveness; signal only verified pinned
  identities. Close descriptors on every path and retain the total cleanup
  deadline. Missing identity evidence must not trigger a numeric-PID fallback.
- Bind selected device, model staging, namespace and storage identities through
  mode changes and mutation. If an installed tool cannot bind the selected
  identity safely, return unavailable before mutation; do not invent selectors
  or substitute a different device.
- Preserve the rootless container engine, shared socket authority, service
  lifetime and existing-store no-reset rules when changing lifecycle helpers.

## Recovery, concurrency and bounded artifacts

- The runtime transaction validates a complete candidate before publication. Keep AppArmor parent and
  all affected local child modes consistent before the single explicit reload,
  then have the runtime transaction verify the loaded result.
- Keep standalone nftables recovery separate from the desktop transaction.
  Restore only owned tables and previous file bytes, metadata or absence;
  preserve unrelated policy.
- Retain private recovery material until restoration and any required reload
  are proven. A failure return alone does not prove rollback. On uncertainty,
  report the retained recovery path and a distinct outcome-unknown result.
- Synchronize durable published files, recovery files and their parent
  directories at the relevant transaction boundaries. Do not impose durable
  writes on unrelated transient UI state.
- Prune and reset use the same ownership locks as writers. Validate names and
  restat identity while holding the lock; skip active state. Do not introduce
  a second competing lock protocol or broaden cleanup ownership.
- Enforce aggregate parser/extraction limits during work, before member lists,
  expanded bytes or inode use can exhaust resources. Reject unsafe members,
  reuse packaged tools and existing isolation, and retain workspaces when
  worker termination cannot be proved. A watchdog is not a filesystem quota.
- Preserve final artifact identity checks when accepting staging names. Keep
  temporary files private and pass passwords through private inputs, never
  command arguments or diagnostics. Consume repaired output in the next stage
  and require a valid final artifact before reporting success.
- Document artifact trust accurately: content hashes establish byte
  consistency, vendor signatures establish the verified vendor claim, and local
  repository signing authenticates the local publisher. These are distinct.
  Check each redirect before requesting its destination under the applicable
  input policy; preserve HTTPS, credential handling and bounded hop/time limits.
- Keep failure, cancellation, unavailable and outcome-unknown results distinct
  across callers and UI adapters. Do not automatically retry an uncertain
  mutation. Keep secrets and raw hostile payloads out of diagnostics.

## Retained Perl adapter status (only when changing that ABI)

Preserve the shared Perl capture API's raw wait status, including timeout `124 << 8` and signal bits. Decode exactly once at public adapters; cover affected adapters with fixtures rather than rewriting unrelated runners. Do not revive a retired runtime or use managed Perl imports/BEGIN blocks to inspect host state.

## Expected external and installer state

CrowdSec pending enrollment, Tailscale pending enrollment, and any other
pending-enrollment state recorded in task logs are expected until the user
approves enrollment in the respective external service. Treat those records as
informational and do not classify them as installer or desktop failures.

An offline target package maintainer script may report an AppArmor reload
failure while the installer kernel is unavailable. Preserve the deferred target
activation path and verify the staged policy contract instead of loading policy
into the development host. Hardware or compositor diagnostics such as a DRM
`Device or resource busy` event require target evidence before any source change;
do not add speculative global workarounds.

The Wi-Fi helper may unlink only its exact prepared etc/network/wifi.nmconnection file after successful publication; parent directory remains read-only. Early ifupdown event before NetworkManager readiness yields bounded status=deferred, preserving the next event and ownership. Access-denied audit rules match EACCES/EPERM only; expected ELOOP alias resolution is not an access denial. Preserve active-seat device authorization, browser USB/hidraw hotplug roots and administrator firewall policy.
