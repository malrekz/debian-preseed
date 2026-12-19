# Managed network source map

Paths are relative to d-i/debian/; use only the affected owner.

## Configuration and admission

- Authority: hooks/target/etc/labwc/managed-network/{defaults.lua,profiles.lua,backends.lua,proxies.lua,dns.lua.tmpl,firewall.lua.tmpl,veth.lua.tmpl,limits.lua}. Preserve renderer ownership for .tmpl inputs; installed filenames have no .tmpl suffix.
- Configuration/admission: scripts/native/networking/managed_network_{catalog,validate,ctl,activation,generation}.nim, managed_network_eval.c, managed_veth_broker.nim. Trace DNS, proxy, transport, firewall, BPF/ABI, service and resolved owners in the same directory.
## Workload and publication

- Workloads: scripts/native/application/supervisor.nim, entrypoints/{payload_gate,sandbox_supervisor,managed_lease,torrent_launcher}.nim under scripts/native/, scripts/native/networking/managed_network_workload_ipc.nim, scripts/native/app-veth-podman*.nim, session and specialized adapters (all speaking MN2 over `/run/app-veth/workload.sock`).
- Publication: scripts/common/modules/target-publication.sh owns native helper declarations and closure; scripts/late/security.sh contains configure_target_fresh_managed_network; scripts/desktop/components/target-assets.sh stages desktop assets. For SOCKS5 UDP relay pairing, trace the live gates and receipts in `scripts/native/networking/managed_network_cgroup.bpf.c` and the broker/transport owners; preserve unmodified upstream HEV and 3proxy binaries. Do not equate an authored BPF path with completed live admission. Also inspect scripts/late/network.sh and scripts/firstboot/03-network.sh when relevant.
## Resolver/transport and service policy

- Installed service/policy assets: hooks/target/etc/systemd/desktop/system/{app-veth.service,stubby.service.d/,systemd-resolved.service.d/}, resolved.conf.d/60-managed-network.conf under etc/systemd/desktop, etc/apparmor.d/desktop/app-veth.tmpl and abstractions/app-veth-client, usr/lib/{sysusers.d,tmpfiles.d}/managed-network.conf under hooks/target/.

Legacy Schema 1 configuration (`scripts/late/managed-network-config/`), `app-veth.json.tmpl`, `app-veth.nft.tmpl`, the Python `app-veth` broker, `managed_network_policy.nim` and `labwc-proxy-supervisor.nim` have been retired. Do not reintroduce legacy Schema 1 fallbacks or `control.sock` consumers.

Read the affected config/native owner directly; search exact symbols only within the relevant owner directory to locate callers. Treat dated migration plans as historical evidence, not startup context.

## Kernel/direct and lifecycle

Use managed_veth_broker.nim runSchema2Broker: event waits for route/service/peer/socket/resolver owners, revoke before admitting/retiring, invalidate old poll results on replacement. READY acknowledges verified infrastructure and admission listeners, not spawned process. Trace per-family route/address/DNS, actual kernel BPF/nftables/conntrack/socket ingress and flowtable receipts; separate host-local kernel-fast from routed kernel-direct. Use flowtables only with eligible forwarding and exact policy/accounting. Revoke enforcement before releasing owned resources; distinguish uncertain netlink mutation, exact readback, rollback and crash recovery. No idle workload poll, repeated graph scan/start, new per-workload diagnostics daemon or unchecked admission. Preserve justified owner health/loss recovery, deadlines, cancellation and bounded queues. Pair with `preseed-native` for the event-first lifecycle contract; inspect current guards rather than assuming any profile/IPv6/inbound path is fully qualified.

Author affected d-i/debian/tests managed-network, kernel-veth or managed-app regression sources against actual enforcing owner. No legacy staging fallback.
