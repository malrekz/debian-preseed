# Managed network migration checkpoint, 2026-12-12

> Historical development record, not current agent instructions. Prior results describe that revision only. Root AGENTS.md allows optional scoped syntax/lint/format checks; tests, full validation, builds, generation and runtime acceptance are user-only.

## Scope and status

This is the complete source tree from the supplied 2026-12-12 archive, with
networking changes and freshly generated Forky and Trixie installer payloads.
It is an **incomplete native migration**, not an activation-ready release.
The transitional Python `app-veth` service remains the sole active broker.
The native broker is still gated against privileged startup; neither the
controller nor a launcher declares its candidate transport active.

## Administrator policy

The installed root-owned `/etc/labwc/managed-network/` directory retains exactly
six LuaJIT data files. Do not introduce a second application-policy directory.

| File | Authority in the typed generation |
| --- | --- |
| `defaults.lua` | Default transport and per-application transport choice |
| `veth.lua` | Pool, slot/interface identities, dedicated DNS address and listener |
| `firewall.lua` | Global envelope, host-service allowlist, per-application port sets, peer-ingress policy |
| `proxy.lua` | Loopback listener ports, protocol, connection and descriptor budgets, timeouts |
| `tun2socks.lua` | Engine identity, MTU, timeouts and no-direct-fallback policy |
| `dns.lua` | Stubby, dnsmasq and resolver policy |

The installer identity document `/etc/app-veth.json` still owns stable lease
slots and must match `veth.lua`; changing topology alone is not yet a supported
live migration. The existing services still consume transitional installed
files and retain their reviewed kernel and sandbox ceilings. The six-file
model is therefore a candidate authority, not yet the only runtime authority.

## Changes in this checkpoint

* `managed_network_policy.nim`: missing per-application host overrides inherit
  the explicit global host-service allowlist; exact bounded positive port
  ranges compile global and application denies into per-app HTTP/SOCKS5
  candidate ACLs. IPv4 non-WAN destinations are conservatively denied by the
  proxy candidate; an exact managed DNS exception exists for SOCKS. HTTP
  torrent policy is CONNECT-only. Offline or role-disabled apps get no proxy
  listener. The generation projection revision is 5. Tunnel projections bind
  each transparent app's ACL SHA-256, listener and budget to the generation.
* `managed_network_ctl.nim`: the immutable generation inventory includes
  `proxy-acls.json` and the existing DNS, firewall, veth and tunnel products.
  `activation-plan` prepares the complete bundle and reports missing owner
  readiness. `verify-prepared DIGEST` checks manifest and file identities
  without asserting activation. `reload` prepares and reports the candidate,
  then exits unsuccessfully without changing the active marker. Preparation
  is atomic publication of one directory, not atomic live service activation.
* `firewall_preferences.nim`, `firewall_config.nim`, `app-veth`: the installed
  native LuaJIT firewall compiler applies the global WAN/LAN/host switches and
  global port denies to the existing lease wire format. It requires the full
  application catalog and global envelope, and rejects oversized unions.
  The existing broker registers the exact managed-DNS exception for online
  non-Tor leases so an external UDP/53 deny does not break the local cache.
  Transitional limitations are explicit: disabling WAN means offline; the
  existing coupled host/LAN gate requires both global LAN and host switches
  before allowing LAN; the per-destination host grants and configurable LAN
  CIDRs are not yet fully enforced by this legacy owner. Do not treat this as
  complete support for administrator-defined independent host/LAN/WAN grants.
* `managed_veth_broker.nim`: read-only `--check-activation` lists policy-specific
  and owner-level blockers; `--installer-self-test` runs real pure route-plan
  and ACL tests. The native broker remains uninstalled by the desktop stage
  until the kernel and lifecycle acceptance gates pass. No second active owner
  or automatic fallback has been introduced.
* `proxy_config.nim`, `tunnel_session.nim`: the candidate tunnel owner accepts
  an internally admitted SOCKS plan, including the privacy torrent identity.
  The complete SOCKS plan is checked against a closed grammar; arbitrary
  directives, extra listeners and parent proxies are rejected. The separate
  egress namespace, descriptor lease, sealed configuration and child ownership
  contracts are preserved. No launcher calls the new entry point yet, and
  no forwarding-success claim is made from the SOCKS handshake alone.
* Existing source closure checks and native pure fixtures have been extended.
  The placeholder registry and both generated installer payloads were rebuilt.

## Candidate administration commands

On a matching installed target that contains the compiled native controller:

```sh
sudo /usr/local/libexec/managed-networkctl verify
sudo /usr/local/libexec/managed-networkctl prepare
sudo /usr/local/libexec/managed-networkctl activation-plan
sudo /usr/local/libexec/managed-networkctl verify-prepared GENERATION_SHA256
sudo /usr/local/libexec/managed-networkctl status
```

`prepare` does not replace a live configuration. `status` and `reload` remain
non-successful until service-owner readiness can be proved. The native broker
preflight is a development/build-target command, not an installed service.
Do not replace the active `app-veth.service` ExecStart with the candidate.

## Required completion gates

1. Native broker startup recovery and stale endpoint/socket retirement, exact
   route pool overlap admission, per-link sysctls, resolver readiness, systemd
   readiness/signal shutdown, pinned route and peer-port transactions, Podman
   namespace ABI, and independent host/LAN/WAN enforcement. Reconcile all
   launcher and AppArmor owner contracts before replacing `app-veth`.
2. Cross-service prepare/commit/abort acknowledgements from actual kernel,
   resolver, proxy and tunnel owners; close new-lease admission while swapping
   the generation, validate all owner readiness, publish the single active
   digest only after commit, and recover/rollback after any partial failure.
3. Consume the generated ACL bundle in the live supervisor through verified,
   immutable configuration descriptors. Retire static proxy templates only
   after all listener and client settings are generated from the same policy.
4. Wire the selected transparent transport into the native application launch
   lifecycle, before any direct veth grant. Prove real TCP/UDP/DNS forwarding
   via the separate egress namespace, packet-engine readiness and failure
   handling, and no direct fallback or namespace/socket leaks. Test the pinned
   tun2socks version's supported timeout options rather than assuming them.
5. User acceptance: compile all changed native sources in both matching isolated Debian images,
   then exercise the complete unattended installation, AppArmor, kernel
   networking, proxy and native runtime acceptance matrix. No cutover before
   these checks pass.

## Evidence from this environment

| Check | Result |
| --- | --- |
| `make build` | PASS; source identity `189311e650bfb188251ae5da9951946e36d2d34626572747dd1b669fae0af648`; 2909 runtime members; Forky/Trixie payloads generated |
| `tools/validate_placeholder_registry.py --refresh` | PASS; 3621 entries, 712 canonical map keys |
| `tools/check_managed_network_categories.py` | PASS |
| `tools/check_managed_runtime_retirement.py` | PASS after generated payloads exist |
| `tools/check_remaining_runtime_migration.py` | PASS |
| `tools/check_named_supervisor_contract.py` | PASS |
| Changed Python source AST parsing | PASS |
| Native Nim + LuaJIT compile and native self-tests | NOT RUN; compiler/runtime dependencies unavailable |
| `test_kernel_veth_networking.py`, `check_browser_policies.py`, `check_modules.py` | REFUSED by repository's private fixture isolation guard |
| Live network, systemd, AppArmor, full installation and fail-closed tunnel tests | NOT RUN; no approved isolated fixture |

Package dependency retrieval was unavailable because repository DNS resolution
failed. No target services or networking rules were executed. The native changes
are source-level work and may still contain compiler or runtime defects.
