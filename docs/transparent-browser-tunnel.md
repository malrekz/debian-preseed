# Transparent browser tunnel: native boundary development

> Source/operating reference only; read the affected section. Follow root AGENTS.md. Optional scoped non-executing syntax/lint/format checks are allowed; operating procedures, tests, full validation, builds, generation and runtime acceptance are user/operator-only.

The named application supervisor and dedicated torrent supervisor select
the transport from the same pinned typed generation, keyed by application
identity rather than desktop launch action. The source integration is not a production activation:
the native broker entrypoint remains blocked until its isolated acceptance
and generation-bound cross-service activation transaction are complete.
A selected transparent session fails closed if the broker cannot admit it.
The existing Python broker cannot accept the two-right transport protocol.
In particular, selecting transparent SOCKS5 for any supported application
will fail closed until native broker activation succeeds.
Do not deploy the candidate as a complete networking migration.

The native `networking/tunnel_boundary.nim` primitive creates a new network
namespace owned by the authenticated application's user namespace, but
separate from its network namespace. The worker enters that user namespace
once, creates egress, and returns the pinned egress descriptor to its future
lease owner. Only egress is to receive the existing app-veth lease. The
application namespace initially contains only loopback.

After the egress lease has been authenticated, its address and MTU can be
used to attach a non-persistent, exclusive TUN to the app namespace. The
worker returns to egress before any data-plane socket is created. The
application has exactly one route through TUN and no WAN veth. Closing the
last TUN descriptor removes the device and route. Namespace identity is
checked by kernel descriptors, not names or process IDs. Capabilities and
namespace handles must be retired before the engine runs.

The native regression fixture checks same-namespace rejection, separate
egress creation, actual UDP delivery through TUN and no route after TUN
retirement. It must run in a private disposable image with a TUN device.
There is no host-network or direct fallback in this primitive.

The candidate packet engine is tun2socks v2.7.0 from the official
prebuilt Linux release ZIP. Both release URLs and their upstream-published
SHA-256 digests are now owned by `d-i/debian/hosts/profiles/shared.env`,
rather than a duplicate documentation-only manifest. No Go compiler or
local third-party compilation is required. Baseline amd64 is the default.
Flex (Core i3-1115G4, Tiger Lake, two cores/four threads) and P15s
(Core i7-10610U, Comet Lake, four cores/eight threads) and their Duo/Trio
profiles explicitly select amd64-v3. The P15s report in `scripts/hosts/`
records AVX2, BMI1/2, FMA, F16C, MOVBE, ABM, XSAVE and an x64v3 kernel.
The Flex collector identifies its CPU, but captured Flex output is not
committed. Require usable v3 capabilities at installation; never select
an artifact based on filesystem type or core count. The desktop preflight now requires a usable x86-64-v3 glibc hwcaps result
when that variant is explicitly selected. It never silently switches pins. Its versioned source accepts `fd://<fd>`
as the device and a SOCKS5 URL as the proxy. The native
`networking/tunnel_engine.nim` adapter uses exactly those arguments,
checks exclusive non-persistent TUN mode and zero capabilities, closes
unrelated descriptors at exec, resets signal state and installs a
parent-death kill signal. The Go engine has a soft 64 MiB runtime memory
target, not a hard memory cap; use user-supplied benchmark evidence before changing TCP buffers.
The kernel boundary disables IPv6 in the two private namespaces, matching
the existing IPv4-only lease broker. There is no host sysctl write.

The desktop installer now acquires the selected pinned archive through
the shared artifact cache, prefetch and strict offline inventory. Both
cache and download candidates undergo the same bounded digest, single ZIP
member and ELF64 amd64 admission before atomic publication to
`/usr/local/libexec/labwc-tun2socks`. No vendor binary runs as root during
installation; no engine daemon, routes or namespace activation is added.
This is source-level publication wiring; an actual archive extraction
and installed-system acceptance run remain outstanding.

The shared native `networking/proxy_config.nim` validator now projects
one SOCKS-only relay from the existing browser policy, rather than adding
a separate administrator configuration. It retains the blocked TCP ports
and optional SOCKS ACL, uses the existing broker DNS address for both TCP
and UDP port 53, and leaves remote destinations dynamic by default. The
broker remains authoritative for all actual network grants.

The candidate `networking/tunnel_session.nim` parent owns the authenticated
app-veth lease. It submits both the distinct egress and protected application
namespace descriptors in one generation-bound SCM_RIGHTS request. Only the
egress namespace receives a veth. The broker and client share the typed
transparent admission predicate, and the parent uses the already admitted
installer identity rather than reopening mutable policy after the broker's
acknowledgement. The selected relay alone is rendered on the launch path.
A disposable single-threaded worker enters an exact
`labwc-app//tunnel-worker` AppArmor profile through the fixed supervisor
entrypoint. It authenticates its control socket's kernel peer PID/UID,
independently admits the same root-owned generation and constructs only its
fixed relay. The parent supplies no arbitrary executable or ACL and maps all
three standard streams to the null device. The worker starts one SOCKS
relay from sealed configuration, checks SOCKS5 negotiation, and execs the inherited-FD engine
without namespace capabilities. Parent-death signals, pidfds and one
event-driven wait couple the worker, engine and relay. Lease loss must
retire the entire session; there is no automatic direct fallback. The
startup message requires the local managed DNS round trip over TCP and UDP
through the TUN and relay. These checks are implemented as source, not yet
verified by isolated runtime acceptance.

The named supervisor prepares the application namespace while the payload
is blocked. It pins the generation and identity, starts the dedicated
worker, acquires the generation-bound lease, waits for forwarding proofs
and rechecks the policy snapshot before releasing authorization. It watches
the lease, worker and control socket for retirement throughout the payload
lifetime. No ordinary lease retry is permitted on the transparent path.

Chromium, Microsoft Edge and Vivaldi use a generated direct browser proxy
mode within their isolated TUN namespace; this does not create direct WAN
access. Both qBittorrent profiles bind to labwc-tun and disable the vendor
application proxy and port forwarding when the administrator selects
transparent SOCKS5. The native egress lease preserves the canonical pinned
uplink and reserved address, but has no peer-port mapping. An ordinary
managed-veth choice preserves the same peer-port ownership and notification
contract for both profiles.
The in-namespace session owner verifies the complete bound generation
against the digest supplied by the supervisor and skips the redundant HTTP
listener. Mullvad and Tor retain their separate transport contracts.

Remaining gates: native compilation and self-tests, archive verification on
the target, AppArmor parser checks, isolated capability/namespace acceptance,
end-to-end TCP/UDP/DNS and failure-injection tests, and generation-bound
cross-service activation including the native broker. Do not remove the
production gate or enable additional transparent profiles until these pass.

## Independent application and network policies

Launch, Intel, NVIDIA and PurePrivacy actions do not select separate
network identities. PurePrivacy keeps its ephemeral profile, synthetic
identity, filtered D-Bus and resource restrictions. Networking is selected
by the administrator in the managed-network Lua files. There is only one
torrent network identity: `qbittorrent`. The two profiles share its
singleton address reservation and cannot simultaneously own that lease.
Retired action-specific slots remain unused to avoid renumbering other
default application addresses.

Default: managed-veth transport with local 3proxy HTTP CONNECT, as selected
by the canonical qBittorrent row. Peer ingress is an independent firewall
grant, not a property of the action. To select transparent SOCKS5 instead,
edit the existing tables in these three files (do not replace the entire
configuration):

```lua
-- /etc/labwc/managed-network/defaults.lua
-- Add inside transports:
qbittorrent = "transparent-socks5",

-- /etc/labwc/managed-network/proxy.lua
-- Replace the qbittorrent entry inside applications:
qbittorrent = { protocol = "socks5", max_connections = 512, nofile = 8192 },

-- /etc/labwc/managed-network/firewall.lua
-- Set inside peer_ingress:
qbittorrent = false,
```

The example lowers the connection budget to fit the additional SOCKS
descriptors within the current global limit. To revert, use managed-veth,
HTTP and the intended explicit peer-ingress setting. Unsupported combinations
are rejected rather than silently coerced. Local SOCKS5 is not an anonymity
service: it does not change the externally visible address.

These are candidate source contracts, not installation or activation
instructions. Existing configurations with the retired action-specific
torrent identity must remove that entry from the policy files and the
installer identity inventory before generation validation. The native
broker activation and isolated acceptance gates still apply.
