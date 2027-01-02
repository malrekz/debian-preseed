# Schema 2 Managed-Network Configuration

## Scope and entrypoints
- `d-i/debian/hooks/target/etc/labwc/managed-network/` owns the authored Schema 2 configuration inputs for `/etc/labwc/managed-network/` on Debian Forky desktop roles (`backends.lua`, `defaults.lua`, `dns.lua.tmpl`, `firewall.lua.tmpl`, `limits.lua`, `profiles.lua`, `proxies.lua.tmpl`, `veth.lua.tmpl`; inspect the live directory rather than assuming a fixed file set).
- Enforcing owners live in `d-i/debian/scripts/native/networking/` (plus `d-i/debian/scripts/native/application/webapp_supervisor.nim` for WPE web-app MN2 workload leases); directory membership is validated by `tools/check_managed_network_categories.py`.

## Requirements
- Preserve template/install filenames and Schema 2 structure only. `firewall.lua.tmpl` owns host/LAN/WAN authorization; `profiles.lua` selects backend, firewall, DNS, limits, and topology; application-to-profile mappings stay in `managed-apps/`. Never add per-app grants, duplicate exclusions, or Schema 1 revivals.
- Maintain independent IPv4/IPv6 routes and admission, IPv6-only/dual-stack modes, optional NAT66, DNS/backend selection, and resource ceilings. Keep Stubby upstream, dnsmasq cache, and systemd-resolved host-local fallback strictly separate.
- Keep policy files strictly declarative Lua literals and unevaluated during agent editing.

## Change closure
- Connect settings to their real enforcing owner in `scripts/native/networking/`, staging, workload integration, and regression checks (`test_kernel_veth_networking.py`, `test_managed_network_schema2.py`, `tools/check_managed_network_*.py`); never remove guards before real owners exist.
