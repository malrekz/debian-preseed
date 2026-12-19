# Managed private networking

[Repository overview](../../README.md)

## Native desktop configuration

Fresh desktop installs publish eight files under `/etc/labwc/managed-network/`.
The installer renders `dns.lua`, `firewall.lua` and `veth.lua` from templates
and installs `defaults.lua`, `profiles.lua`, `backends.lua`, `proxies.lua` and
`limits.lua` alongside them. Keep these files root-owned. The snapshot
reader rejects unexpected members, including editor backup files.

Select a single `network.profile` in each registered managed-apps overlay.
The profile's `firewall` field names a policy in `firewall.lua`. For example,
`direct_tcp` selects `https_only` for Codex. The `browser_lan` and
`remote_access` profiles preserve the separate grants for Chromium and
FreeRDP. Changing a profile affects every workload selecting it. Adding
a profile does not enroll a new executable.

A profile may override either family using a table such as
`families = { ipv4 = "optional", ipv6 = "required" }`. Omitted fields
inherit the defaults. A disabled family cannot satisfy a required route.
Host sockets use no forwarding flowtable. The optional bulk TUN profile
and its backend ship disabled. The high-concurrency TPROXY preset opts
into `adaptive_workers` so two processes can each use two workers on four
available logical CPUs. Fixed counts remain mandatory by default.

The operator can run `python3 tools/check_managed_network_categories.py`
for source membership and publication checks. The native verifier and
guest acceptance remain separate. Profile resolution alone cannot establish
a live relay, qualify a specialized service, or authorize payload release.
The broker rejects selections whose required owners are unavailable.

Private-proxy startup qualification uses local controlled H-side responders
by default or optional explicit numeric administrator-owned endpoints. A shared
`proxies.lua` `qualification_targets` table is valid only when its lane
destinations are permitted by every selecting policy. Alternatively use
`qualification_targets_by_policy`, keyed by firewall policy name (not
application or backend), with `tcp_ipv4`, `tcp_ipv6`, `udp_ipv4` and `udp_ipv6`
lane tables containing `address` and `port`. Each actual selected family/channel
must be authorized by the compiled firewall projection and private SOCKS ACL.

All desktop, service (`codex`, `podman`), and explicitly enrolled configured
generic workloads authenticate against the single Schema 2 native broker
(`managed-veth-broker` on `/run/app-veth/workload.sock`) using the typed MN2
frame protocol (`policyRevision`, central `generation`, `topology`, typed
per-family `dns`/`dnsPort`/`dnsMode` receipts). Shared egress (`E`) instances
are keyed independently of individual workload attachments (`A`) and survive
first-attachment retirement. Legacy Schema 1 evaluators, `app-veth.json`,
`dnsmasq-app-veth.service`, per-app `3proxy/*.conf` templates, `control.sock`,
and the Python lease reconnect loop are retired.

## Historical implementation notes

> Detailed material migrated from the former root README. Historical incident descriptions, version/count claims and implementation descriptions are context, not verification of the current revision. Use the affected source and skill contract for development; run acceptance only as the operator.

The managed Chromium, Edge, Vivaldi, Mullvad Browser, Code, Postman, Bitwarden,
Obsidian, QoreDB, Sleek, Spotify, Filen, Ledger Live, Telegram, KeePassXC,
RetroArch, MPV, Liferea and FreeRDP launchers use private kernel veth networks.
Codex and Tuta use the same broker. ChatGPT's privacy lease
uses the broker; its normal persistent host-network backend is an explicit
exception. Ordinary online
PurePrivacy launches also use veth; the existing offline KeePassXC and
RetroArch PurePrivacy policies remain offline. Generic desktop wrappers route
known package executable paths back through these managed launchers.

`app-veth.service` reserves 128 policy-addressable slots by default, not 128
pre-created interfaces. Readiness follows recovery and default-deny firewall
installation; an authenticated lease lazily creates its own veth pair.
NetworkManager leaves the reserved names `veth0-app` through `veth127-app`
and matching `vethN-peer` endpoints to the service. The host end remains DOWN
until firewall policy commits. Host names and addresses are stable for each
slot; app names are recorded in structured lifecycle logs. Each application has reserved
slots, so launch order cannot change its primary address. Ordinary applications
reserve two slots; ChatGPT and Codex reserve twelve each; applications with
route pinning or peer forwarding reserve one slot because those resources are
singleton state. A host profile may set a
nonempty `APP_VETH_OVERRIDE` to generate a smaller application policy and pool;
empty override values use the installer identity defaults. A subnet conflict
fails without switching address ranges. Apps never create host adapters.

The service validates each namespace FD and its owning account before
creating its veth. Admission and lease setup share a monotonic transaction
deadline; policy and namespace authority are checked again before readiness.
Firewall changes commit before the payload startup gate opens. Source validation rejects spoofed addresses, host services and
other managed namespaces are blocked, and cleanup removes the packet path
before its rule elements, then releases the slot by deleting the owned pair.
Rollback and orderly shutdown have separate aggregate command budgets. A
cleanup failure or uncertain firewall acknowledgement keeps the default-deny guards
installed until recovery succeeds. Recovery handles tagged service endpoints
and an interrupted creation of an exact, mutually paired, DOWN, address-free
idle pair; it preserves other untagged or foreign-tagged interfaces.
The uplinks are IPv4; route
interface MTU is preserved and no traffic shaper or userspace packet router is
introduced. Actual throughput still needs measurement on the installed host.

#### Administrator filtered D-Bus preferences

Root-owned `/etc/labwc/managed-apps/defaults.lua` and the selected canonical
`/etc/labwc/managed-apps/applications.d/<application>.lua` may contain:

```lua
return {
  dbus = {
    portals = true,
    notifications = false,
    secrets = true,
    status_notifier = false,
    media_player = false,
    upower = true,
    login_inhibitor = false,
  },
}
```

Each boolean explicitly enables or disables its reviewed service group in the
session or system `xdg-dbus-proxy --filter` policy; omitted keys inherit.
Application values can override either value from defaults. Portal denial also
suppresses the native document-portal transfer or mount. Explicit UPower access
is read-only and login1 is limited to the reviewed inhibitor contract. Media
player ownership requires a reviewed application-specific MPRIS identity.
Granting a service does not expose a raw host bus. The native persistent,
privacy, temporary, configured-client and torrent owners apply these settings
at session admission; restart the application to change a live session. Direct
host launch paths without a filtered owner refuse explicit D-Bus overrides;
headless Codex remains without D-Bus. Desktop-ID overlays are used only for
non-redirected generic temporary applications; canonical redirects use the
canonical application ID and reject ambiguous explicit desktop-ID overrides.

#### Administrator application firewall policy

The root-owned `/etc/labwc/managed-network/` contains exactly six Lua files.
`defaults.lua` owns inherited transport choices; `veth.lua` owns addressing;
`firewall.lua` owns global and per-application network rules; `proxy.lua` owns
listener and resource policy; `tun2socks.lua` owns tunnel settings; `dns.lua`
owns resolver settings and application resolver exceptions. There is no
per-application directory in managed-network. The typed candidate generation
combines these files with installer-owned lease identity in `/etc/app-veth.json`.
The existing installed broker remains transitional until the native transaction
owner and coordinated activation are qualified. Firstboot validates the loaded
broker's policy and DNS readiness using that broker's own interface. Edit an
application rule in `firewall.lua`'s versioned `applications` table and preserve
the other required fields.

```lua
chromium = {
  network = true,
  lan = false,
  tcp = {53, 80, 443, 5380, 8443},
  udp = {53, 443, 3478},
  deny_tcp = {23, 137},
  deny_udp = {},
},
```

Only configured lease IDs are accepted. Omitted fields and `true` inherit
existing permissions. A TCP or UDP list restricts guest-initiated destination
ports; `false` or an empty list disables that transport. Deny lists subtract
from any allow list. Reply packets on admitted connections are not subject to
a new ephemeral-destination-port allowlist. `lan = false` restricts LAN and
host access; the exact broker DNS cache remains conditional on DNS port
and protocol permission. `network = false` retains a private lease identity
but denies external IPv4 packets in both directions, including DNS and
inbound peers. It does not revoke local IPC or Unix sockets. No custom field
can grant access denied by the baseline browser, Tor, peer or LAN policy.
The qBittorrent policy also constrains its privacy identity.

The dedicated native `app-veth-firewall-policy` helper interprets Lua in a
bounded, library-free LuaJIT worker. Nim validates and serializes the inert
projection, which the broker independently validates. The broker loads it
once at service start, attaches the applicable sets atomically before a link
comes UP, and retires the exact elements with the lease. There is no Lua or
userspace packet processing in the forwarding hot path. The current policy
is a service-start snapshot, not an in-place reload. The installed-system operator may close affected apps,
validate with `sudo /usr/local/sbin/app-veth --check-config`, restart
`app-veth.service`, then relaunch them. A changed file blocks new lease
admission until restart; already running leases retain their committed rules.

The regular `nftables.service` owns the host firewall, while
`app-veth.service` owns `inet app_veth`, including namespace NAT and
restrictions. Stopping only the regular firewall does not intentionally
destroy lease rules or connectivity; never use a global ruleset flush as a
replacement for stopping that service. Host-network Temporary Profile and
normal ChatGPT launches cannot implement lease-only rules and are refused
when an explicit restriction applies. Unrestricted diagnostic modes remain
available independently of the general firewall service. Existing
host-network processes and applications launched outside managed entrypoints
are not controlled by this lease firewall.
