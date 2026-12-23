# Schema 2 managed-network configuration

## Ownership and skill
- Use `preseed-network` (and `preseed-web-apps-runtime` for WPE web-app MN2 workload leases). This directory owns the authored Schema 2 inputs for `/etc/labwc/managed-network/` on Debian Forky desktop roles (inspect the live directory rather than assuming a fixed file count).

## Requirements
- Preserve template/install filenames and Schema 2 only. `firewall` owns host/LAN/WAN authorization; profiles select backend/firewall/DNS/limits/topology; app mappings stay in `managed-apps`. No per-app grants, duplicate exclusions, or Schema 1 revival.
- Maintain independent IPv4/IPv6, IPv6-only/dual stack, optional NAT66, DNS/backend selection, and resource ceilings. Stubby upstream, dnsmasq cache, and resolved host-local fallback remain separate.
- Keep policy data unevaluated during development.

## Change closure
- Connect settings to real enforcing owner, staging, and workload integration; do not remove guards before owners exist.
