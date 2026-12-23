# Native managed-network enforcement

## Ownership and skill
- Use `preseed-network`; pair with `preseed-native`, `preseed-security`, or `preseed-web-apps-runtime` only for their interfaces. Start at the actual admission/retirement owner and Schema 2 configuration under `hooks/target/etc/labwc/managed-network/`.

## Requirements
- Desktop managed-network enforcement targets Debian Forky desktop roles exclusively.
- Preserve independent IPv4/IPv6 routes/uplinks/admission, IPv6-only/dual stack, exact address/conntrack/socket ownership, inbound authorization, and ICMP/PMTU. NAT66 optional; no ambient host fallback.
- Preserve Stubby/dnsmasq/resolved roles, HEV TPROXY TCP/UDP and optional TUN, private/external 3proxy, and protected credentials. No tun2socks or legacy admission bypass.
- Kernel-fast/direct avoid unnecessary proxies; flowtables only eligible forwarding with policy/limits/accounting. Maintain exact veth/offload and cross-backend reservations.
- Admission, replacement, retirement, and recovery must be transactional with receipts; revoke first, never delete foreign state or remove a guard before its real owner exists.

## Change closure
- Connect workload entrypoints, real enforcing services/policy, publication, and affected regression source.
