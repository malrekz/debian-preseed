# Inline per-process authorization candidate (not deployed)

> Source/operating reference only; read the affected section. Follow root AGENTS.md. Optional scoped non-executing syntax/lint/format checks are allowed; operating procedures, tests, full validation, builds, generation and runtime acceptance are user/operator-only.

No capability or executable transition has been added to the existing
desktop-btop profile. The installed monitor stays unprivileged.

The Linux candidate pins a selected process with pidfd_open. The process
confirmation UI must bind its displayed row identity to that descriptor
before confirmation (including the sampled start time and a current
identity observation). Never acquire a new pidfd by numeric PID after
authentication. The same descriptor is used for ordinary-user signaling.
Only EPERM on an explicitly selected privileged signal may offer the
administrator path; other failures are not escalated. Other same-user
signals remain governed by the ordinary kernel credential checks.

The broker method accepts precisely one SCM_RIGHTS descriptor via a
system-bus UnixFD handle and one signal number. It validates the pidfd
in the broker's namespace, rejects PID 1 and dead targets, and admits
only TERM, KILL, INT, HUP, STOP and CONT. It checks PolicyKit using the
authenticated bus sender and fixed action, with an explicit target prompt.
No root shell, arbitrary command, group signal, raw-PID fallback or cached
administrator authorization is allowed. The request keeps the original
descriptor across authorization; it is never reopened or automatically
retried. The candidate bounds authorization time and in-flight work and
cancels the check when the requesting unique name disappears.

The candidate policy defaults to deny. Its separate rule requires an
active local sudo-group subject and AUTH_ADMIN for each individual request.
No policy, rule, service, capability grant or AppArmor change is installed.

## Remaining integration and acceptance

- Inspect the exact Trixie and Forky package signal-confirmation owners.
  Adapt the selected-row snapshot and existing confirmation lifecycle.
  Preserve normal same-user actions. Use an asynchronous D-Bus client
  and a transferred pidfd, never pkexec of btop or an injected preload.
- A reviewed system-bus dispatcher must accept only the fixed method,
  bind to the real system bus in a single default GLib main context,
  provide explicit shutdown cancellation/draining, and own its bus name
  and service lifetime. Reject unexpected input and descriptors. Do not
  register this handler as a peer-to-peer service.
- Establish exact sender credential, active-session and administrator
  tests; install the fail-closed dedicated action/rule only together
  with the reviewed service. Do not reuse the generic pkexec action.
- Review a minimal service identity, capability bounding set (only the
  signal authority actually required), namespace visibility, and
  reciprocal AppArmor receiver policy for the supported targets. A
  privileged service must not be added as an unused runtime surface.
- User acceptance runs the pure admission fixtures and then isolated system-bus/agent,
  cancellation, timeout, PID-reuse, exited-target, wrong-descriptor,
  unauthorized, concurrent request and service shutdown tests. Use
  only disposable processes in the approved fixture, never host targets.

The broker method core and pure admission fixtures are development
source, not proof of working inline authorization. No vendor binary
has been built or changed.
