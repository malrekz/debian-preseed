# Native Managed-Network Enforcement

## Scope and entrypoints
- `d-i/debian/scripts/native/networking/` owns the Schema 2 broker (`managed_veth_broker.nim`), eBPF cgroup/LSM programs and loader (`managed_network_cgroup.bpf.c`, `managed_network_bpf_abi.h`, `managed_network_bpf_loader.c`, `managed_network_bpf.nim`), LuaJIT policy evaluator (`managed_network_eval.c`), nftables/DNS/veth/proxy/activation owners (`managed_network_*.nim`, `firewall_policy.nim`, `resolver.nim`), and validator/CLI (`managed_network_validate.nim`, `managed_network_ctl.nim`).
- Authored Schema 2 configuration lives in `d-i/debian/hooks/target/etc/labwc/managed-network/`; root daemon unit and confinement live in `d-i/debian/hooks/target/etc/systemd/desktop/system/app-veth.service` and `d-i/debian/hooks/target/etc/apparmor.d/desktop/app-veth.tmpl`.

## Requirements
- Desktop managed-network enforcement targets **Debian Forky desktop roles exclusively**.
- Preserve independent IPv4/IPv6 routes, uplinks, and admission, IPv6-only/dual-stack modes, exact address/conntrack/socket ownership, inbound authorization, and ICMP/PMTU handling. NAT66 remains optional with no ambient host fallback.
- Preserve Stubby/dnsmasq/systemd-resolved role separation, `hev-socks5-server` TPROXY TCP/UDP and optional TUN, private/external `3proxy`, and `mlock`'d/wiped protected credentials. No `tun2socks` or legacy admission bypasses.
- Kernel-fast and direct paths avoid unnecessary proxies; flowtables apply only to eligible forwarding with intact policy, limits, and accounting. Maintain exact veth/offload and cross-backend reservations.
- Admission, replacement, retirement, and recovery must be transactional with receipts: revoke first, never delete foreign state, never close borrowed `ServicePin` handles, and never detach live kernel BPF links or remove a guard before its real owner exists.

## Change closure
- Reconcile workload entrypoints, enforcing services/units, AppArmor profiles, staging/publication, and regression checks (`d-i/debian/tests/test_kernel_veth_networking.py`, `test_managed_network_schema2.py`, `tools/check_managed_network_checkpoint.py`, `tools/check_managed_network_categories.py`) together.
