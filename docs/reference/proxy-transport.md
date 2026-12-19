# Namespace-local 3proxy resource limits and transport diagnostics

[Repository overview](../../README.md)

> Detailed material migrated from the former root README. Historical incident descriptions, version/count claims and implementation descriptions are context, not verification of the current revision. Use the affected source and skill contract for development; run acceptance only as the operator.

The managed proxy supervisor reads the bounded, read-only resource policy
`/etc/labwc/managed-network/proxy.lua`. The existing listener settings and
3proxy configuration still supply the admitted transport and ACLs during the
transition. The central policy defines the default and application-specific
connection ceilings and exact descriptor budgets; there is no separate
resource-limit file. Each listener must fit its application ceiling, and the
combined connection count must fit the shared ceiling. The descriptor budget
must cover `3 * HTTP maxconn + 5 * SOCKS maxconn + 64`.
The child receives both the soft and hard descriptor limit without changing
its parent's limit. An unsafe budget or insufficient inherited hard limit
fails closed. Close and relaunch the affected application to adopt edits.
Coordinated generation activation remains a separate requirement.

The schema-2 controller verifies the fresh eight-file configuration and
sends bounded, authenticated administrative requests to the native broker.
There is no independent HTTP ACL publication or in-place legacy migration
command. The broker owns reload, status, effective-policy and recovery.
The production native owner integration is still a development work item:
the controller reports broker unavailability rather than inventing a
successful activation. Historical checkpoint documents do not describe
the current administrative interface.

For authenticated original-direction TCP SYNs, explicit transport, destination
port, LAN and unapproved host-service denials return a TCP reset rather than
waiting for retransmission timeouts. Source validation and pre-DNAT port
checks remain authoritative. Invalid, spoofed, offline, unsolicited and lateral
traffic still drops; the reset counter and rate-limited log are separate from
the terminal verdict. A header-only tracked refusal can return to a TCP-disabled
non-offline lease; other firewall base chains still apply.

Run `debugsys report --categories network` before and after the same
representative workload. The root-private report includes timestamped
absolute host SNMP/netstat and qdisc counters, physical NIC driver statistics,
channels, rings, offloads, coalescing, pause configuration and bounded
queue/BQL metadata, plus per-managed-3proxy namespace TCP counters and
soft/hard descriptor limits when accessible. The collector does not enter
namespaces, enumerate socket destinations or modify settings. Compare
only the same boot, interface/qdisc and network namespace, and exclude
counter resets or changed identities. In particular:

- Use `TCPOrigDataSent` and `TcpRetransSegs` deltas; compare out-of-order
  queue/drop/merge, SACK/DSACK reordering, retransmission and timeout deltas.
  Out-of-order queueing alone is not lost traffic.
- Compare physical qdisc requeues against sent packets, backlog, drops and
  driver TX busy/stop/wake counters. Requeues are not drops; driver-defined
  counters vary. Host counters and application namespace counters measure
  different layers and must not be added together.
- Verify a running proxy's actual descriptor limit, e.g.
  `sudo prlimit --pid PID --nofile`. Keep the existing offloads, qdisc,
  TCP recovery and queue depth until same-window evidence justifies a
  specific reversible change.

Private DNS requests at `10.0.2.3:53` are sent to the dedicated dnsmasq
listener, `127.0.0.1:53053`, over TCP or UDP. Its cache misses go to Stubby at
`127.0.0.1:53054`; host and VPN split DNS remain separate. Lifecycle records go to
`/var/log/managed/network/veth.log` through the managed logging/rotation policy.
Application state and selected document/device paths are retained explicitly;
each application's private temporary IPC directory supports subsequent launches.
The capability-free FreeRDP sandbox retains askpass and ordinary clipboard IPC;
privileged FUSE clipboard mounts are outside that sandbox's permissions.

Podman's internal bridges use Netavark with nftables, behind the kernel veth
uplink. Its configured helper is `/usr/local/libexec/app-veth-podman`.
The `default_rootless_network_cmd` compatibility selector in Podman's config
selects the custom helper ABI; it does not install or execute that selector's
namesake program. Codex and ChatGPT retain the existing
`/run/podman-devops/podman.sock` Unix API binding for container/custom MCP work.
User-installed MCP configuration is independent of this installer networking.

The installer renders the broker's account, network identities and peer port through the validated
scalar map, then runs `app-veth --check-config` before enabling the service.
Malformed or non-regular configuration fails during installation. The broker's
enforced AppArmor profile permits Forky's resolved `ip` executable, its immutable
iproute2 lookup files, and the adapter's exact root-owned Netavark namespace
endpoint. Broker and client profiles permit the exact nsfs root read mediated
as `/` by `attach_disconnected`, with literal namespace-name brackets escaped;
this read grants no child paths. Supervisors can inspect their caller-owned
child namespace and send the confined child SIGTERM/SIGKILL, with the existing
explicit ptrace peer rules and host capability restrictions retained. The Podman helper also supports its
side-effect-free `--version` probe. The
installed startup repair record (historical reference: `docs/validation/installed-startup-20261009/README.md`, absent in this checkout)
and LPL-746 firstboot follow-up (historical reference: `docs/validation/installed-startup-20261009/lpl746-namespace-read.md`, absent in this checkout)
document the supplied failure evidence, regression results and installed-host
acceptance requirements.

Mako starts after a five-second wait in its session-bound user service. The wait
also applies to D-Bus activation; notification producers ordered after Mako wait
for the daemon to acquire its notification bus name. Notification expiry is
enforced by Mako: low urgency (routine) lasts 5 seconds, normal urgency (the
middle warning level) lasts 10 seconds, and critical urgency lasts 15 seconds.
Application expiry requests, including requests to stay indefinitely, do not
override these durations. Repository-owned senders delegate popup expiry to
Mako: notification helpers expose no expiry option, new queued events contain
no expiry field, and the required D-Bus expiry argument is -1 (server default).
Pending records in the old queue format are still delivered, with their obsolete
expiry field ignored. Tomat has no managed notification timeout setting; Mako
also ignores the native package's built-in default.
Right-clicking Waybar's notification button enables
Do Not Disturb and then dismisses all active notifications, preserving history
where the existing notification policy permits it. Repeated right-clicks keep
Do Not Disturb enabled; middle-click still toggles it, and the left-click menu
provides the notification center and explicit DND controls.
The canonical activation file
selects `SystemdService=mako.service`; the package refresh helper preserves that
selection. Login and D-Bus activation share the same service owner.

Ctrl+Win+L runs the idle toggle through the desktop user manager so it reads
the root-owned policy in the host namespace. Policy ownership validation stays
strict; the override remains session-only and preserves explicit/manual locking.

ChatGPT binds existing standard save directories into its private home and
activates the document portal before binding `/run/user/<uid>/doc`. Exported
portal documents have confined write permissions for saving. Missing optional
save directories are skipped; an unavailable document portal produces an
actionable launch error. See the runtime validation record (historical reference: `docs/validation/desktop-runtime-20261007.md`, absent in this checkout)
for evidence and installed-desktop acceptance requirements.

The DevOps installer authenticates the exact Packer plugin releases, installs
their binaries into the account's private plugin directory, then checks local
checksums and the managed HCL constraints. The installation does not invoke
`packer init`, which would repeat remote plugin discovery.
