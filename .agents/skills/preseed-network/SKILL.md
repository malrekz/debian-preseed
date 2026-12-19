---
name: preseed-network
description: Change Debian Forky desktop Schema 2 managed-network profiles, firewall grants, Stubby/dnsmasq/resolved DNS, IPv4/IPv6 routing, HEV/3proxy transports, and kernel/BPF enforcement.
---

## Scope & Applicability

Use for Schema 2 managed-network Lua configuration, MN2 workload broker/IPC, DNS/proxy transports, and kernel/nftables/BPF enforcement. **Targets Debian Forky desktop roles (`desktop/{base,medium,full}`) exclusively** — never target or adapt Trixie desktop roles.

## Primary Owners

- Schema 2 configuration: `d-i/debian/hooks/target/etc/labwc/managed-network/` (inspect live files rather than assuming a fixed count).
- Native enforcement & broker: `d-i/debian/scripts/native/networking/` (`managed_veth_broker.nim`, `managed_network_*.nim`, `managed_network_eval.c`, `managed_network_cgroup.bpf.c`).
- Workload callers & units: `d-i/debian/scripts/native/{application,entrypoints}/`, `d-i/debian/hooks/target/etc/systemd/desktop/system/`, and `d-i/debian/hooks/target/etc/apparmor.d/desktop/app-veth.tmpl`.

## Core Invariants & Best Practices

- Keep authority boundaries strict: `firewall.lua` owns host/LAN/WAN grants; profiles select backend/firewall/DNS/limits/veth topology; application-to-profile mapping stays in `managed-apps`. No app overrides, duplicate grants, or Schema 1 / `tun2socks` revival.
- Preserve independent IPv4/IPv6 admission and uplinks, IPv6-only/dual-stack, ULA/route ownership, optional NAT66, and ICMP/PMTU/ND; never fall back to ambient host networking.
- Preserve Stubby upstream DoT, dnsmasq cache, and resolved host-local fallback as separate roles (single resolver choice; forbid application-owned upstream DoH/DoT). Preserve unmodified upstream HEV TPROXY/TUN and 3proxy with protected credentials.
- Keep kernel-fast/direct paths, eligible forwarding flowtables, veth offloads, and exact socket/BPF/conntrack/inbound ownership transactional and fail-closed: revoke enforcement before releasing resources and keep guards until real owners exist.
- Event-driven broker lifecycle: real netlink/socket/service/peer events, bounded deadlines/queues, explicit revocation and cancellation, zero periodic workload diagnostics daemons. Never execute builds, netlink tools, or tests.

## References & Related Skills

Read [owner map](references/owners.md) for configuration, admission, transport, and kernel details. Pair with `preseed-native` for event-first reactor rules, `preseed-web-apps-runtime` for MN2 WPE web-app instance leases, `preseed-security` for AppArmor/credential boundaries, `preseed-tools` for domain discovery (`network`), and `git-work-task` for checkpoints.
