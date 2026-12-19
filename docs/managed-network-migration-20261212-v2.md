# Managed network migration checkpoint 2 (2026-12-12)

> Historical development record, not current agent instructions. Prior results describe that revision only. Root AGENTS.md allows optional scoped syntax/lint/format checks; tests, full validation, builds, generation and runtime acceptance are user-only.

This continuation is based on the complete previously delivered
`debian-preseed-native-network.tar.gz`, not the original ZIP. It preserves
both installer suites and the six-file root-owned LuaJIT policy layout.
This is source-level engineering work, not an activation-ready release.
The transitional Python `app-veth` remains the only installed/active broker.

## Changes

* Destination-aware native firewall: separate typed host, LAN and WAN
  TCP/UDP grant, unrestricted and deny sets; denies precede every allow.
  Offline links retain default deny. Managed DNS is a precise authenticated
  DNAT exception, external DNS/DoT remain blocked. The transitional broker
  does not populate typed sets, so these changes do not activate independent
  scope grants on existing installations. The current transitional compiler
  still applies the global switches and blocked ports conservatively.
* Native broker startup: shared exclusive owner lock; install owned base
  deny table before stale endpoint recovery; recover only tagged veth
  identities; reject foreign reserved-name collisions and startup pool
  overlap; configure per-link route-localnet/rp_filter and guest IPv6;
  require host IPv4 forwarding and TCP listener readiness for Stubby and
  dnsmasq; track exact socket inode; notify systemd; stop admission on
  termination; release owned resources. Native default entrypoint and
  installer cutover remain intentionally gated. The listener check is not
  proof of DNSSEC or authenticated upstream forwarding.
* Controller: root-only serialized transaction journal with random identity,
  previous/candidate digest, owner inventory, phase and mutation flag. Atomic
  journal writes include file/directory synchronization. `reload` prepares
  the immutable bundle and records a blocked transaction without calling or
  mutating service owners. `recover` can abort only an unmutated transaction
  whose previous active digest is unchanged; malformed, unknown or mutated
  journals require recovery rather than silently proceeding. This is not a
  completed two-phase commit protocol. No active digest is fabricated.
* Central proxy ACLs: verified generation export and explicit HTTP browser
  publication. The command checks manifest, exact regenerated ACL, current
  LuaJIT generation, listener port and resource budget before atomically
  replacing one root-owned config. The supervisor recognizes the generated
  header, checks a closed numeric ACL grammar and hands the exact checked
  bytes to 3proxy through a sealed memfd. Browser configuration sources are
  now bound read-only directly from the system rather than copied to
  user-owned staging files. AppArmor rules and native build inputs were
  updated. Existing sessions retain their old configuration. Independent
  publication is not cross-service activation; qBittorrent's dual backend
  remains excluded from the publication command. Proxy candidates still
  conservatively exclude LAN destinations; full scoped proxy parity awaits
  the activated typed kernel policy and dynamic destination reconciliation.
* Transparent TUN: added typed-generation constructor that verifies transport,
  protocol, lease authorization, exact ACL SHA256, resource budgets and
  no-direct-fallback policy. The candidate worker opens DNS probe sockets
  in the application network namespace while privileged, returns to the
  separate egress namespace, drops capabilities, starts the sealed local
  SOCKS relay and packet engine, then requires actual local `home.arpa` DNS
  replies over UDP and TCP before signaling ready. Probes are bounded and
  closed before payload admission. This is a new source-level forwarding
  admission gate, not evidence that the kernel/data-plane test has passed.
  No production application launcher calls the constructor yet. No direct
  alternate lease path was introduced.
* DNS projections: root-only `export-prepared` exposes the exact manifest
  verified Stubby and dnsmasq bytes; native candidate startup checks both
  listeners. DNS generation adoption and transaction-bound resolver
  health acknowledgements remain outstanding.

## Controller commands on a matching built target

```sh
sudo /usr/local/libexec/managed-networkctl verify
sudo /usr/local/libexec/managed-networkctl prepare
sudo /usr/local/libexec/managed-networkctl verify-prepared GENERATION_SHA256
sudo /usr/local/libexec/managed-networkctl export-prepared GENERATION_SHA256 stubby.yml
sudo /usr/local/libexec/managed-networkctl export-prepared GENERATION_SHA256 dnsmasq.conf
sudo /usr/local/libexec/managed-networkctl export-proxy GENERATION_SHA256 chromium
sudo /usr/local/libexec/managed-networkctl publish-http-acl GENERATION_SHA256 chromium
sudo /usr/local/libexec/managed-networkctl publish-http-acls GENERATION_SHA256
sudo /usr/local/libexec/managed-networkctl activation-plan
sudo /usr/local/libexec/managed-networkctl reload
sudo /usr/local/libexec/managed-networkctl recover
sudo /usr/local/libexec/managed-networkctl status
```

The published ACL is explicit and applies on relaunch, not to running browser
sessions. The group command publishes a single root-owned
`/etc/labwc/3proxy/active-http.json` receipt for all four browser identities.
The native proxy owner reconstructs the exact selected ACL from the six
read-only LuaJIT leaves and installer identity on each new online launch.
The selector supersedes individual static browser ACLs, and individual
publication is refused while the selector exists. It is not a second
administrator configuration file. A changed or malformed generation
fails admission until the administrator prepares and republishes it.
Group publication refuses mixed transparent/SOCKS selections and existing
secondary SOCKS listeners rather than silently dropping them. Existing
processes, offline sessions and qBittorrent retain their prior paths.
This is a browser-only atomic selection, not global activation. `reload` intentionally returns failure and `status` cannot claim
owner readiness; `recover` is limited to journal state where no owner was
mutated. These commands have not been executed against an installed target.
Do not use the generated DNS exports as an automatic service-reload script.

## Outstanding production gates

1. Complete pinned route/peer reservation lifecycle, Podman namespace ABI,
   transparent egress identity admission, exact private service behavior,
   dynamic route overlap and full firewall equivalence. Native broker
   default activation is still blocked.
2. Implement actual service-owner prepare/commit/abort acknowledgements,
   admission quiescence, owner readiness, coordinated DNS/proxy/kernel/tunnel
   swap, rollback of mutations, and active-marker publication only on commit.
3. Automatically adopt the committed per-app ACL across all proxy backends;
   preserve independently authorized LAN/host grants without widening WAN
   access. Remove static configuration duplication only after client/listener
   and kernel authority are transaction-bound.
4. Wire the generation-selected TUN owner into the actual application
   lifecycle before any direct veth grant; verify packet-engine options,
   capability/AppArmor behavior, real TCP/UDP DNS and traffic, teardown and
   failure injection in a private isolated target.
5. User acceptance: compile and execute native self-tests, validate nft syntax and
   AppArmor profiles offline with declared private support data, then run
   isolated Forky/Trixie end-to-end installation and networking tests.

## Validation boundary

At this historical checkpoint the previous `AGENTS.md` constrained native tests and host operations. Current root AGENTS.md allows optional scoped source syntax/lint/format checks, but forbids tests, full validation, builds and generation even inside fixtures.
No such fixture or Nim/LuaJIT compiler toolchain is available here. The prior
package dependency download failed. Only pure source checks, embedded C
syntax checking and deterministic payload generation were performed.
The native source may still contain compiler/runtime defects. See
`.build/validation/network-migration-v2/checks.log` and `build.log` for the
actual source-check and payload-build evidence. No live kernel, DNS, proxy,
Nim self-test, AppArmor or transparent network acceptance claim is made.

## Subsequent work-branch transaction checkpoint

Prepared generation verification now reconstructs the typed policy from the
canonical generation projection and regenerates every owner output. A
manifest whose hashes agree but whose effective policy differs is rejected.
The activation journal now includes all six owners, including resolved, and
captures exact previous bytes and metadata for the three installed DNS
configuration leaves before any service mutation. The rollback records are
bounded, canonical base64 with before/target SHA-256 identities, persisted
inside the same root-only atomic journal. Status reports only hashes and
baseline/target/conflict positions. An independent administrator edit must
not be overwritten by recovery. No DNS file replacement or service restart
is enabled by this checkpoint. The journal is volatile runtime state and its
new schema is intended for a fresh rebuilt installation, not an in-place
upgrade of a prior blocked journal.
