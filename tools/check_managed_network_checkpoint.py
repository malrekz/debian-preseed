#!/usr/bin/env python3
"""Pure source-contract inspection; never execute native or host network code."""
import ast
import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SEED = ROOT / 'd-i/debian'
NATIVE = SEED / 'scripts/native'
NET = NATIVE / 'networking'

def _checks():
    assert not (SEED / 'hooks/target/etc/app-veth.nft.tmpl').exists()
    assert not (SEED / 'hooks/target/etc/app-veth.json.tmpl').exists()
    assert not (SEED / 'hooks/target/usr/local/sbin/desktop/app-veth').exists()
    schema_firewall = (SEED / 'hooks/target/etc/labwc/managed-network/firewall.lua.tmpl').read_text()
    resolver_guard = schema_firewall.split('external_resolution_deny = {', 1)[1].split('known_resolution_deny = {', 1)[0]
    for zone in ('loopback', 'host', 'lan', 'wan'):
        for protocol in ('tcp', 'udp'):
            assert any(all(field in row for field in (
                'action = "deny"', 'direction = "outbound"', f'zone = "{zone}"',
                f'protocol = "{protocol}"', 'addresses = "any"', 'ports = "external_dns"',
            )) for row in resolver_guard.split('},'))
    broker = (NET / 'managed_veth_broker.nim').read_text()
    bootstrap = (NET / 'managed_network_bootstrap.nim').read_text()
    ctl = (NET / 'managed_network_ctl.nim').read_text()
    admin = (NET / 'managed_network_admin.nim').read_text()
    assert not (NATIVE / 'labwc-proxy-supervisor.nim').exists()
    assert not (NET / 'proxy_config.nim').exists()
    assert not (NET / 'lease.nim').exists()
    resources = (NATIVE / 'application/persistent_resources.nim').read_text()
    assert not (NET / 'managed_network_policy.nim').exists()
    generation = (NET / 'managed_network_generation.nim').read_text()
    evaluator = (NET / 'managed_network_eval.c').read_text()
    validate = (NET / 'managed_network_validate.nim').read_text()
    assert 'int copy=openat(dir,".",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);' in evaluator
    assert 'same_identity(&pinned_root,&s->root_identity)' in evaluator
    assert 'revision.handle = handle' in generation and 'handle = nil' in generation
    assert 'loadPinnedDeploymentCandidate(revision)' in validate
    assert 'not candidateCurrent(revision) or not candidateCurrent(revision)' in validate
    assert 'loadPinnedPolicyGeneration' not in validate
    desktop = (SEED / 'scripts/desktop/labwc.sh').read_text().split('run_desktop_late_command() {', 1)[1]
    publication_check = '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/managed-network-validate --check || return $?'
    assert desktop.index('desktop_stage_target_assets || return $?') < desktop.index(publication_check)
    assert desktop.index(publication_check) < desktop.index('desktop_enable_target_services')
    assert 'MANAGED_NETWORK_SCHEMA2_ONLY' not in evaluator
    # The unreachable schema-1 broker has been physically retired. The
    # shared kernel adapters and schema-2 generation tests remain required.
    for obsolete in ('proc admitLease(', 'proc runBroker(', 'proc installBaseRules(',
                     'proc transportAdmitted(', 'mb_recover_endpoints', 'mb_dns_ready',
                     'import managed_network_policy'):
        assert obsolete not in broker
    assert 'verifyPoolClear(veth:VethCatalog; endpoints:openArray[OwnedPoolEndpoint]' in broker
    assert 'mb_ula_pool_snapshot' in broker and 'mb_v6_owned_route' in broker
    assert 'ulaRouteOwnerSelfTestRaw()==1' in broker
    assert 'v6TransactionSelfTestRaw()==1' in broker
    assert 'mb_pair_notice_ipv6(h,p)' in broker
    assert 'static int mb_host_transit6(' in broker
    assert 'static int mb_v6_add_address(' in broker
    assert 'static int mb_v6_static_change(' in broker
    assert 'owners.sort(proc(a,b:NativeUlaRouteOwner):int=cmp(a.index,b.index))' in broker
    assert broker.count('verifyUlaPoolClear(inputs.host,qualifiedUlaPrefix(state),currentDirectEndpoints(live,w,') == 4
    assert 'verifyUlaPoolClear(inputs.host,qualifiedUlaPrefix(state),currentDirectEndpoints(live,nil,true),deadline,qualifiedDns6Receipt(state))' in broker
    assert 'mn_dns_service6_ownership' in broker
    assert 'NLM_F_CREATE|NLM_F_EXCL' in broker
    assert 'mb_dns6_addr_receipt(&addr,dns_index,dns_address)' in broker
    assert 'mb_dns6_local_route(&route,dns_index,dns_address)' in broker
    assert 'retirePreProjectionDns6(recovery,host,parent,deadline)' in broker
    assert 'containsIpv4(veth.transitPool,result.source)' in broker
    assert 'schemaGeneration.routedFirewallSelfTest()' in broker
    assert 'mb_fresh_router_namespace' in broker
    assert 'mb_same_user_namespace(host,router)' in broker
    assert 'unshare(CLONE_NEWNET)' in broker
    assert broker.count('mb_receive_worker_fd(channel[0])') == 2
    assert 'invalid||records!=1||count!=1||received<3' in broker
    for retired in ('proc peerRaw(', 'proc namespaceRaw(', 'proc receiveRaw(',
                    'static int mb_peer(', 'static int mb_namespace(', 'static int mb_receive('):
        assert retired not in broker
    assert 'createPrivatePairRaw(router.host.fd,router.application.fd,router.network.fd' in broker
    assert 'verifyPrivateRouter(receipt.router)' in broker
    assert 'proc retirePrivatePair(router:PrivateRouterPin; local,peer,tag:string;' in broker
    assert 'retirePrivatePair(w.router,w.egressAppName,w.directPeerName,w.transitTag,' in broker
    assert 'schemaGeneration.tproxyBatchSelfTest()' in broker
    assert 'dnsGraphOwnerSelfTest()' in broker and 'dnsBpfRoleSelfTest()' in broker
    assert 'bpfReservationCharge' in (NET / 'managed_network_dns_owner.nim').read_text()
    bpf = (NET / 'managed_network_bpf.nim').read_text()
    kernel = (NET / 'managed_network_cgroup.bpf.c').read_text()
    loader = (NET / 'managed_network_bpf_loader.c').read_text()
    assert 'maxBpfMaps* = 5' in bpf and 'mn_socket_caps' in kernel and 'mn_socket_ids' in kernel
    assert 'workloadBpfRequirement*' in bpf
    assert 'verifyOwner(pool,owner,0) and verifyIndex(pool,owner.index)' in bpf
    assert 'verifyOwner(pool,owner,1) and verifyIndex(pool,owner.index)' in bpf
    assert 'if selected.topology.kind==tkHost and value.channels!=0:' not in bpf
    assert 'charge[capSessions]=int64(value.socketLimit)' in bpf
    assert 'charge[capReservedFds]=int64(links+1)' in bpf
    assert 'if not privateService:' in bpf and 'charge[capReservedFds]+=int64(value.socketLimit)' in bpf
    assert 'mn_socket_metered(o,proto)' in kernel
    assert 'mn_private_socket_quota_valid(o)' in kernel
    assert 'mn_bpf_private_udp_cookie' in loader
    assert 'mn_bpf_private_tcp_cookie' in loader
    assert 'privateTcpCookieRaw(pool.handle,probe.pin.id' in bpf
    assert 'socket_owned(probe,probe_id,control_cookie,MN_INET,IPPROTO_TCP)' in kernel
    assert 'mn_startup_control_cookie(probe)' in kernel
    assert 'privateSocketLimits(role,lanes,uint32(nofile))' in bpf
    assert 'privateUdpCookieRaw(pool.handle,probe.pin.id' in bpf
    assert 'privateUdpCookieRaw(pool.handle,proxy.pin.id' in bpf
    assert 'socket_owned(probe,probe_id,client_cookie,MN_INET,IPPROTO_UDP)' in kernel
    assert 'socket_owned(proxy,proxy_id,relay_cookie,MN_INET,IPPROTO_UDP)' in kernel
    assert '__sync_val_compare_and_swap(&q->live,old,next)' in kernel
    assert kernel.count('mn_socket_count_next(') >= 2
    assert '__sync_fetch_and_sub(&q->live' not in kernel
    assert 'bpf_map_update_elem(&mn_socket_ids,&cookie,&row,BPF_NOEXIST)' in kernel
    assert 'bpf_map_delete_elem(&mn_socket_ids,&cookie)' in kernel
    assert '__sync_val_compare_and_swap(&row->tune_state,MN_TUNE_NEW,MN_TUNE_BUSY)' in kernel
    assert 'MN_TUNE_FAILED' in kernel and 'MN_TUNE_APPLIED' in kernel
    # Shared-host clients cannot opt into another owner's reusable endpoint.
    abi = (NET / 'managed_network_bpf_abi.h').read_text()
    assert 'listener_channels, host_local;' in abi
    assert 'listenerChannels,hostLocal:uint8' in bpf
    assert 'listenerAddress:array[16,uint8]' in bpf and 'listenerFamily:uint32' in bpf
    assert 'listener_address[16]' in abi and 'listener_family' in abi
    assert 'sizeof(struct mn_owner)==128' in abi and 'sizeof(BpfOwnerValue)==128' in bpf
    assert 'listener_address6[16]' in abi and 'listenerExtra6' in bpf
    assert 'dnsRoleListener6Identity(state.graph,role,deadline)' in bootstrap
    assert 'mn_dns_service6_retire_probes' in broker
    assert 'retireDns6ProbeFlows' in bootstrap
    assert 'relatedErrors:uint32' in bpf
    assert 'value.relatedErrors=uint32(ord(candidate.firewall.relatedErrors and' in bpf
    assert 'related_transport_error(skb,o,q,id,family,offset,local,packet_bytes,ingress)' in kernel
    assert 'skb->local_port!=bpf_ntohs(ports[0])' in kernel
    assert '!mn_transport_error_type(family,error[0],error[1])' in kernel
    assert '!quoted_socket_addresses(skb,family,proto,source,remote)' in kernel
    assert 'if(proto==IPPROTO_TCP&&!connected)return 0;' in kernel
    assert 'skb->local_ip4' in kernel and 'skb->remote_ip4' in kernel
    assert 'skb->local_ip6[3]' in kernel and 'skb->remote_ip6[3]' in kernel
    assert '__be16 ports[4]={};' in kernel
    firewall = (NET / 'managed_network_firewall.nim').read_text()
    assert 'relatedCodes4 = [(kind:3,last:15),(kind:11,last:1),(kind:12,last:2)]' in firewall
    assert 'relatedCodes6 = [(kind:1,last:7),(kind:2,last:0),(kind:3,last:1),(kind:4,last:10)]' in firewall
    assert 'result.add("@th,0,16 { " & ranges.join(", ") & " }")' in firewall
    assert '!same_scope(source,local)||!same_scope(source+8,local+8)' in kernel
    assert '!tuple(o,family,proto,remote,ports[1])' in kernel
    assert 'value.hostLocal=uint8(ord(selected.topology.kind==tkHost))' in bpf
    assert 'value.hostLocal==0 or value.socketLimit>0' in bpf
    options = kernel.split('int mn_sockopt(', 1)[1].split('static __always_inline int packet(', 1)[0]
    assert 'case SO_REUSEADDR:case SO_REUSEPORT:' in options
    assert 'if(o->host_local)' in options and '(unsigned long)ctx->optlen!=sizeof(*value)' in options
    assert '(void *)(value+1)>ctx->optval_end' in options and 'return *value==0;' in options
    assert 'int64(capacities[4])*(8+32)' in bpf
    assert 'socketScopeStateRaw(pool.handle,owner.pin.id,unsafeAddr owner.policy.scope[0],deadline)' in bpf
    assert 'map==4' in loader and 'mn_bpf_socket_scope_state' in loader
    assert 'socketScopeSelfTestRaw()!=1' in bpf
    assert 'hostSampleSelfTestRaw()!=1' in bpf
    assert 'mn_bpf_host_socket_sample' in loader
    assert 'mn_socket_scope_match(&row,s->cgroup,s->scope)' in loader
    assert '(match==1)!=(cg==s->cgroup)' in loader
    assert 'mn_host_diag_visit(family,sample.protocol,deadline,mn_host_sample_row,&sample)' in loader
    assert 'sampleHostSockets(pool,w.bpf,w.owner.uid,deadline)' in broker
    assert '"conntrack_ownership_proven":false' in broker
    assert 'if(same_id!=same_scope)return -1;' in loader
    assert 'if(n==p->capacities[4]||(!first&&next==current))return 2;' in loader
    assert 'mn_socket_scan_time(deadline)' in loader
    drain = bpf.split('proc awaitSocketDrain(', 1)[1].split('proc retireClientBpf*(', 1)[0]
    assert drain.count('socketDrainQuotaState(pool,owner)') == 2
    assert 'of 1,2:discard' in drain and 'remainingMillis(deadline)' in drain
    retire = bpf.split('proc retireClientBpf*(', 1)[1].split('proc closeBpfPool*(', 1)[0]
    assert retire.index('awaitSocketDrain(pool,owner,deadline)') < retire.index('retireLinkRaw(')
    assert retire.index('owner.quotaDeleteAttempted=true') < retire.index('deleteRaw(pool.handle,3,addr key)')
    assert retire.index('retainedPoolAccountingMatches(pool)') < retire.index('retireLinkRaw(')
    assert retire.rindex('awaitSocketDrain(pool,owner,deadline)') < retire.index('pool.used[i]-=needs[i]')
    assert 'if owner.quotaAttempted and not awaitSocketDrain' not in retire
    assert 'retainedPoolAccountingSelfTest()' in bpf
    assert 'owner.quotaDeleteAttempted or (not owner.quotaPublished and not owner.ownerInserted)' in bpf
    assert 'result.quotaPublished=true' in bpf
    assert 'bpf_link_detach(link)' in loader and 'li.id!=*recorded' in loader
    assert 'awaitRetiredBpfObject(boLink,owner.retiringLinks[i],deadline)' in bpf
    assert 'awaitRetiredBpfObject(boMap,pool.retiringMaps[i],deadline)' in bpf
    assert 'awaitRetiredBpfObject(boProgram,pool.retiringPrograms[i],deadline)' in bpf
    assert bpf.index('awaitRetiredBpfObject(boProgram,pool.retiringPrograms[i],deadline)') < bpf.index('awaitRetiredBpfObject(boMap,pool.retiringMaps[i],deadline)')
    assert 'programIdsRaw(pool.handle,addr result.programs[0])==0' in bpf
    assert 'mn_bpf_program_ids' in loader and 'info.nr_map_ids>MN_MAP_COUNT' in loader
    assert 'bpf_prog_get_fd_by_id(id)' in loader
    assert 'mn_bpf_pool_candidates_absent' in loader and 'poolNameSelfTestRaw()!=1' in bpf
    assert 'bpf_prog_get_next_id(current,&next)' in loader
    assert 'bpf_map_get_next_id(current,&next)' in loader
    assert 'case objectPresenceRaw(cuint(ord(kind)),id)' in bpf
    assert 'mn_bpf_object_presence' in loader
    # A surviving BPF reference must not leave the pre-projection DNS
    # gate or an authenticated child active after the broker has failed.
    recovery = broker.split('proc recoverAbsentBootstrap(', 1)[1].split('proc runSchema2Broker(', 1)[0]
    assert recovery.index('let revoked=try:') < recovery.index('terminateServiceCgroup(leaf)')
    assert 'except CatchableError:false\n    var stopped=true' in recovery
    assert recovery.index('terminateServiceCgroup(leaf)') < recovery.index('not recoveryBpfObjectAbsent(')
    assert recovery.index('not recoveryBpfObjectAbsent(') < recovery.index('poolCandidatesAbsent(deadline)')
    assert recovery.index('poolCandidatesAbsent(deadline)') < recovery.index('table.claim.objectId,true,deadline)')
    assert '{ckBpfMap,ckBpfLink,ckBpfProgram}' in recovery
    # Structural descriptor admission does not add a Lua policy key.
    assert 'maxKernelHooks* = 16' in bpf and 'descriptorCount==1' in bpf
    assert 'SEC("lsm_cgroup/file_receive")' in kernel and 'return family==1;' in kernel
    assert 'BPF_LSM_CGROUP,9' in loader and 'mn_lsm_active()' in loader
    assert 'bpf_core_read(&family' in kernel
    service_owner = (NATIVE / 'networking/managed_network_service_owner.nim').read_text()
    dns_owner = (NATIVE / 'networking/managed_network_dns_owner.nim').read_text()
    assert 'qualifyDescriptorReceipt()!=0' in dns_owner
    assert 'ms_test_right(pair[0],pair[1],0,1)' in service_owner
    assert 'ms_test_right(pair[0],pair[1],pair[0],1)' in service_owner
    assert 'count==0&&(msg.msg_flags&MSG_CTRUNC)' in service_owner
    assert 'MSG_CMSG_CLOEXEC' in service_owner
    assert 'ms_control_text(cg,"cpu.weight",w,1)' in service_owner
    assert 'ms_control_text(cg,"cpu.max",b,1)' in service_owner
    assert 'ms_control_text(cg,"cpu.max.burst",credit,0)' in service_owner
    assert 'io.weight' not in service_owner
    assert service_owner.count('ms_cpu(cgpin,cgdev,cgid,weight,quota,period,burst,1)') == 3
    assert 'ms_child_affinity(affinity)' in service_owner
    assert 'ms_cpuset(cgpin,cgdev,cgid,cpus,1)' in service_owner
    assert 'mn_packet_segments(len,headers,skb->gso_segs,skb->gso_size)' in kernel
    assert 'rate_take(&q->connect_at' in kernel
    assert 'rate_take(&q->rx_bytes_at' in kernel and 'rate_take(&q->tx_bytes_at' in kernel
    assert 'rate_take(&q->rx_packets_at' in kernel and 'rate_take(&q->tx_packets_at' in kernel
    assert 'rateSelfTestRaw()!=1' in bpf
    assert 'verifyServiceResources(child)' in service_owner
    assert service_owner.count('ms_memory(cgpin,cgdev,cgid,memory,high,1)') == 2
    assert 'ms_control_text(cg,"memory.high",expected,0)' in service_owner
    assert 'ms_memory_shape(hard,high,(uint64_t)page)' in service_owner
    assert 'candidate.transport.memoryHigh[cpuBroker]' in broker
    assert 'verifyServiceAllocation(state.probeIdentity.pin' in dns_owner
    assert 'verifyTproxyTaskModel(allocation)' in service_owner
    assert 'previewPrivateEngineCpus(state.ledger,' in broker
    assert 'serviceCpuCapacity(inputs.parent)' in broker
    assert 'candidate.transport.cpu[cpuBroker]' in broker
    assert 'w.selected.transport.workloadCpu' in broker
    ipc = (NATIVE / 'networking/managed_network_workload_ipc.nim').read_text()
    verify_peer = ipc.split('proc verifyAuthenticatedWorkload*(', 1)[1].split('proc readWorkload*(', 1)[0]
    assert 'peer.identity!=identity' in verify_peer and 'authenticateWorkload(observed,identity)' in verify_peer
    gates = broker.split('proc verifyWorkloadGates(', 1)[1].split('proc qualifyWorkloadResourceInventory(', 1)[0]
    assert 'verifyAuthenticatedWorkload(w.peer,w.owner.identity)' in gates
    assert 'verifyWorkloadLaunch(w.child)' in gates
    assert 'of "tor-browser":wlTor' in broker
    assert 'ms_workload_privacy(cgpin,cgdev,cgid,kind,1)' in service_owner
    assert 'kind==3&&ms_control_text(cg,"memory.swap.max","0\\n",apply)' in service_owner
    assert 'workloadExecCurrentRaw(child.pidfd,child.pid,child.expectedLabel.cstring,' in service_owner
    assert 'child.execDevice,child.execInode)==1' in service_owner
    assert 'workloadPrivacyRaw(child.cgroup,child.cgroupDevice,child.cgroupId,cint(ord(child.kind)),0)==0' in service_owner
    assert 'ms_controller_mask(value,1)==MS_CONTROLLERS' in service_owner
    assert 'mn_service_controllers(parent,dev,ino,0)' in service_owner
    assert 'mn_service_controllers(fd,(uint64_t)s.st_dev,(uint64_t)s.st_ino,1)' in broker
    assert 'serviceNofileRaw(child.pidfd,child.pid,uint32(child.allocation.nofile))==1' in service_owner
    assert service_owner.count('ms_nofile_limit(nofile)') == 2
    assert 'resourceSampleSelfTest()' in service_owner
    assert 'sampleBootstrapResources(state,inputs,probeDeadline)' in broker
    assert 'sampleIdentityResources(state.pool,inputs.host,request.identity,live,state.retainedCandidates,samples,probeDeadline)' in broker
    diagnostic = broker.split('proc sampleIdentityResources(',1)[1].split('proc workloadCount(',1)[0]
    assert 'retained[w.selected.generation]' in diagnostic
    assert 'hostWorkloadTable(w.resourceEpoch,w.id)' in diagnostic
    assert 'ledgerResourceSummary(state.ledger)' in broker
    assert 'mb_bootstrap_pin_mode(group,0,dev,ino)' in broker
    assert 'mb_bootstrap_pin_mode(1,1,dev,ino)' in broker
    assert 'inputs.parent.fd=bootstrapPrepareParentRaw(' in broker
    assert 'controllerTestRaw()!=1' in service_owner
    assert 'kernel/btf/vmlinux r,' in (SEED / 'hooks/target/etc/apparmor.d/desktop/app-veth.tmpl').read_text()
    native_aa = (SEED / 'hooks/target/etc/apparmor.d/desktop/app-veth.tmpl').read_text().split('profile app-veth-native ',1)[1].split('\n}\n',1)[0]
    assert 'cpuset.cpus.effective' in native_aa
    assert '/app-veth.service/cgroup.subtree_control rw,' in native_aa
    # mkdirat and unlinkat(AT_REMOVEDIR) target the delegated directory,
    # not a regular file at that name. Do not grant recursive writes.
    assert 'mkdirat(parent,tag,0700)' in service_owner
    assert 'unlinkat(parent,tag,AT_REMOVEDIR)' in service_owner
    assert '/app-veth.service/mn-*/ rw,' in native_aa
    assert '/app-veth.service/mn-* rw,' not in native_aa
    assert '/app-veth.service/mn-*/** rw,' not in native_aa
    assert '/broker/{memory.max,memory.high,cpu.weight,cpu.max,cpu.max.burst} rw,' in native_aa
    assert '/mn-*/{cgroup.kill,memory.max,memory.high,pids.max,cpu.weight,cpu.max,cpu.max.burst,cpuset.cpus} rw,' in native_aa
    assert '/mn-*-workload/memory.swap.max rw,' in native_aa
    assert 'deny @{PROC}/sys/net/ipv4/conf/{all,default}/{route_localnet,rp_filter} w,' in native_aa
    assert 'nf_flowtable_tcp_timeout,nf_flowtable_udp_timeout' in native_aa
    assert 'queues/rx-[0-9]*/{rps_cpus,rps_flow_cnt} rw,' in native_aa
    iface_control = broker.split('static int mb_direct_iface_control(', 1)[1].split('\n}', 1)[0]
    assert '!strcmp(name,"all")||!strcmp(name,"default")' in iface_control
    assert iface_control.index('mb_owned_index_until(name,tag,deadline)!=index') < iface_control.index('mb_sysctl(path,value)') < iface_control.index('mb_owned_index_until(name,tag,deadline)==index')
    assert 'mb_direct_iface_control(name,tag,index,"ipv4","route_localnet",dns?"1\\n":"0\\n",!verify_only,deadline)' in broker
    # Source-level checkpoint only: no success claim before live owner wiring.
    assert 'quit(runSchema2Broker())' in broker
    startup = broker.split('proc runSchema2Broker():int =', 1)[1]
    assert startup.index('qualifyNativeUnitContext()') < startup.index('ownerLockRaw(brokerDirectory.cstring)') < startup.index('openActivationStore()') < startup.index('openAdminListener()')
    unit_context = broker.split('proc qualifyNativeUnitContext() =', 1)[1].split('proc runSchema2Broker()', 1)[0]
    assert 'bootstrapPinRaw(0,' in unit_context and 'bootstrapPinRaw(-1,' in unit_context
    assert 'pinnedCgroupPath(parent).path=="system.slice/app-veth.service"' in unit_context
    assert 'bootstrapPrepareParentRaw' not in unit_context
    assert startup.index('require(workloadExecutable>=3') < startup.index('activateBrokerGeneration(store,state')
    assert startup.index('activateBrokerGeneration(store,state') < startup.index('var workListener=openWorkloadListener()')
    assert startup.index('var workListener=openWorkloadListener()') < startup.index('require(verifyAdminListener(listener) and verifyWorkloadListener(workListener)')
    assert startup.index('fenceSurvivingActivation(store,') < startup.index('clearDeadNativeWorkloadListener() and recoverAbsentBootstrap(')
    assert 'pathAbsentRaw(legacyWorkloadSocket.cstring)==1' in broker
    assert 'pathAbsentRaw(workloadSocket.cstring)==1' in broker
    assert 'app-veth/control.sock rw,' not in native_aa
    assert 'app-veth/workload.sock rw,' in native_aa
    # The dedicated torrent ABI requires reciprocal confinement permissions,
    # just as the already-wired ordinary named owner does. Do not grant ptrace
    # trace/write or an arbitrary peer to either side.
    for rule in ('ptrace (read) peer={', 'signal (send) set=(exists,term,kill) peer={'):
        peers = next(line for line in native_aa.splitlines() if line.strip().startswith(rule))
        assert 'labwc-qbittorrent//qbittorrent-bwrap' in peers
    assert 'verifyNativeBootstrap(state,candidate,startupDeadline,true)' in startup
    assert 'if not verifyAdminListener(listener) or not verifyWorkloadListener(workListener)' in startup
    assert 'verifyWorkloadListener(workListener)' in broker.split('proc dispatchAdmin(', 1)[1]
    ipc_source = (NET / 'managed_network_workload_ipc.nim').read_text()
    assert 'workloadSocket* = workloadDirectory & "/workload.sock"' in ipc_source
    assert 'legacyWorkloadSocket* = workloadDirectory & "/control.sock"' in ipc_source
    assert 'error!=ECONNREFUSED' in ipc_source
    assert 'deadEntrySelfTestRaw()!=1' in ipc_source
    admin_source = (NET / 'managed_network_admin.nim').read_text()
    for source, identity in ((ipc_source, 'mw_identity'), (admin_source, 'ma_admin_same')):
        assert 'SO_ACCEPTCONN' in source and 'getsockname(fd,' in source
        assert f'return {identity}(path,dev,ino);' in source
    pin_broker = service_owner.split('static int ms_broker_pin(', 1)[1].split('static int ms_broker_resources(', 1)[0]
    assert '!ms_empty_subtree(actual,ms_read_control(cg,"cgroup.subtree_control",actual,sizeof actual))' in pin_broker
    assert 'fstatat(parent,"broker",&entry,AT_SYMLINK_NOFOLLOW)' in pin_broker
    assert 'openActivationStore()' in broker
    assert 'openAdminListener()' in broker
    assert 'readAdminRequest(client,deadline)' in broker
    assert 'writeAdminReply(client,request,reply.ok,reply.payload,deadlineAfter(requestDeadlineMs))' in broker
    assert 'mb_notify_ready' not in broker
    notifier = broker.split('static int mb_notify_progress(',1)[1].split('static int mb_sysctl(',1)[0]
    assert 'strcmp(path,expected)' in notifier and 'S_ISSOCK(s.st_mode)' in notifier
    assert '"READY=1\\nSTATUS=Schema-2 infrastructure and admission qualified"' in notifier
    assert 'if(!path||!*path)return phase==3?-1:0;' in notifier
    assert '/systemd/notify w,' in native_aa
    assert 'require(notifyProgressRaw(3)==0,"cannot acknowledge Schema-2 broker readiness")' in startup
    assert startup.index('verifyNativeBootstrap(state,candidate,startupDeadline,true)') < startup.index('notifyProgressRaw(3)==0')
    assert startup.index('notifyStopping()') < startup.index('if not closeWorkloadListener(workListener)')
    assert 'adminProtocolSelfTest()' in broker
    assert 'sigprocmask(SIG_BLOCK,&stop,&previous)' in broker
    assert 'ppoll(fds,count,timeout<0?NULL:&limit,&waiting)' in broker
    assert 'waitBrokerRaw(addr pollfd,1,-1)' in broker
    assert 'stopWaitSelfTestRaw() == 1' in broker
    assert 'poolRouteSelfTest()' in broker
    assert 'pairNoticeSelfTestRaw()==1' in broker
    assert 'mn_verify_forward_ipv4' in broker
    assert 'mn_verify_forward_transit' in broker
    assert 'mb_guest_links_exact(app,app_tag,uplink,uplink_tag,0,deadline)' in broker
    assert 'mb_router_ipv4' in broker and 'mb_private_route_watch' in broker
    assert '(router_device==host_device&&router_inode==host_inode)' in broker
    assert 'qualifyPrivateActivePair' in broker
    assert '@{PROC}/sys/net/ipv4/ip_forward rw,' in native_aa
    assert 'mb_transit_route_count(&p,deadline)' in broker
    assert 'isOwnedTransitRoute(row,owned[index])' in broker
    assert 'rows[count][3]=(uint64_t)ntohl(gateway)' in broker
    assert 'transitIpv4Slot*' in (NET / 'managed_network_veth_tuning.nim').read_text()
    assert 'mb_guest_default_exact(index,a,g,deadline)' in broker
    assert 'mb_ipv4_address_current(index,name,g,dual,deadline)' in broker
    assert 'mb_retire_direct_pair' in broker
    assert 'wrong=p;wrong.retiring=1;' in broker
    assert 'directApplicationNftSelfTest()' in broker
    assert 'mn_direct_application_nft' in broker
    assert 'private_mode==2' in broker
    assert 'other!=host_index' in broker
    assert 'if(n<0&&errno==EAGAIN)return 0;' in broker
    assert 'int event=mb_route_event_read(fd,NULL);' in broker
    assert 'if(event)mb_route_invalid=1;' in broker
    assert 'if(result)mb_route_invalid=1;' in broker
    assert 'polls.len>0 and remainingMillis(deadline)>0 and stoppingRaw()==0 and\n    routeInvalidatedRaw()==0' in broker
    assert 'while stoppingRaw()==0 and routeInvalidatedRaw()==0:' in broker
    assert 'wrong=p;wrong.peer++;' in broker
    assert 'wrong.name="foreign";' in broker
    assert 'IFLA_MASTER,&master,sizeof master' in broker
    assert 'if routeEventRaw(routeWatch)!=0:return lppUncertain' in broker
    assert '"".cstring,"".cstring,1,deadline)!=0:return lppUncertain' in broker
    assert 'gateway.cstring,gateway6.cstring,0,deadline)!=0:return -2' in broker
    assert 'other==c[].otherIndex' in broker
    assert 'other==d.otherIndex' in broker
    assert 'mb_pool_route_shape(address,info->rtm_dst_len' in broker
    assert 'poolRouteShapeRaw(uint32(address),uint32(prefix),uint32(table)' in broker
    assert 'uint64_t (*rows)[5]' in broker and 'RouteRow = array[5,uint64]' in broker
    assert 'if(all_routes&&route->rtm_dst_len==1)continue;' not in broker
    assert 'if isOrdinarySplitDefault(row) and not owned.hasKey(index):continue' in broker
    assert 'row[4]==0' in broker and 'peer==endpoint.peer' in broker
    assert 'route->rtm_src_len||route->rtm_tos||route->rtm_flags' in broker
    assert 'poolFlowSelfTestRaw()==1' in broker
    native_checks = broker.split('proc installerSelfTest():int =', 1)[1].split('\ntry:', 1)[0]
    assert native_checks.index('check(ulaSlotSelfTest())') < native_checks.index('check(ulaOverlapSelfTestRaw()==1)')
    assert 'inputs.ulaPrefix=persistentUlaPrefix(store)' in broker
    assert 't->ula_prefix&&(retire||t->family!=AF_INET6' in broker
    assert 'freshUlaFlowsRaw(inputs.host.fd,addr inputs.ulaPrefix[0],deadline)' in broker
    assert 'payload["routed_ipv6_admission_open"]= %v6' in broker
    assert 'payload["forwarded_ipv6_global_source_qualified"]= %delegatedQualified' in broker
    assert 'payload["forwarded_ipv6_masquerade_uplink_qualified"]= %(v6 and candidate.veth.routing.ipv6Nat)' in broker
    assert 'inventory.ipv6Ready=w.directLink.ipv6Ready' in broker
    assert 'inventory.ipv4Ready=w.directLink.ipv4Ready' in broker
    assert 'currentPinnedUplink(candidate.veth,inputs.host,IpAddressFamily.IPv6,deadline)' in broker
    assert 'result.uplinkIndex6=int(ipv6.index)' in broker
    assert 'result.leaseMtu=min(result.leaseMtu,int(ipv6.mtu))' in broker
    assert 'directFamilySelectionSelfTest()' in broker
    assert 'mb_private_without_ipv4' in broker and 'mb_private_ipv4_loopback_routes' in broker
    assert 'mn_verify_forward_no_ipv4' in broker
    assert 'reconcileRouterLinks(w,true,deadline)' in broker
    assert 'IPv4 route on IPv6-only owned link' in broker
    assert 'mn_ipv6_pinned_uplink' in broker
    assert 'mtu<lease_mtu||strcmp(actual_name,uplink_name)' in broker
    assert 'strcmp(actual_gateway,uplink_gateway)' in broker
    assert 'rc=mb_uplink_source(AF_INET6,*index,address,deadline);' in broker
    assert 'mb_ipv6_gateway_self_test()' in broker
    assert 'mb_uplink_source_self_test()' in broker
    assert 'reconcileWorkloadV6(w,false,deadline)' in broker
    assert 'reconcileWorkloadV6(w,true,deadline)' in broker
    assert 'routedHostRoute6Claim(w,deadline)' in broker
    assert 'workload-host-route-v6' in broker
    assert 'result.nativeUlaOnly=not inventory.hostLocal and not candidate.veth.routing.ipv6Nat' in broker
    assert 'scopedControlInventory(candidate,inputs,inventory)' in broker
    assert 'candidate.veth.routing.ipv6Nat and (source.address_v6[0]' in broker
    assert 'containsUla(inputs.ulaPrefix,source)' in broker
    assert 'row.ready=(flags&(IFA_F_TENTATIVE|IFA_F_DADFAILED))==0' in broker
    assert 'fact.kind==0 and fact.ready==1 and ip.address_v6[0]!=255' in broker
    host_inventory = broker.split('proc hostInventory(', 1)[1].split('proc bootstrapDnsFloor(', 1)[0]
    assert 'if server.address.family==IpAddressFamily.IPv6:result.ipv6Ready else:result.ipv4Ready' in host_inventory
    assert 'route = dnsRouteRaw(addressText.cstring,' in host_inventory
    assert 'if endpoint.ownerAuthorized:inc reachable' in broker
    dns_catalog_source = (NET / 'managed_network_dns.nim').read_text()
    dns_owner_source = (NET / 'managed_network_dns_owner.nim').read_text()
    assert 'mn_dns_peer(address,port,&peer,&peer_len)' in dns_catalog_source
    assert 'IN6_IS_ADDR_LOOPBACK(&v6.sin6_addr)' in dns_catalog_source
    assert 'socket(family,(tcp?SOCK_STREAM:SOCK_DGRAM)' in dns_catalog_source
    assert 'if dnsPeerTestRaw()!=1:return false' in dns_catalog_source
    listener_source = (NET / 'managed_network_service_owner.nim').read_text()
    assert 'ms_native6_classify(d->id.idiag_src,address6)' in listener_source
    assert '(require_mark&&mark!=1)' in listener_source
    assert 'ms_owned_native_socket(address,proto,port,uid,cgid,bound_ifindex,1,1,0,deadline,&cookie)' in listener_source
    assert 'ms_owned_native_socket(text,proto,port,uid,cg,0,unconnected,0,allow_mapped_v4,deadline,identity)' in listener_source
    assert 'ms_mapped_v4_loopback_classify(AF_INET6,mapped,htonl(INADDR_LOOPBACK))!=1' in listener_source
    assert 'ms_native6_classify(wildcard,&loop)!=-1' in listener_source
    assert 'ms_native6_classify(mapped,&loop)!=0' in listener_source
    assert 'ms_native4_classify(AF_INET6,mapped4,local4[0])!=-1' in listener_source
    assert 'ms_native_listener_options(&option)' in listener_source
    assert 'd->id.idiag_if!=bound_ifindex' in listener_source
    assert 'proto==IPPROTO_UDP&&d->idiag_state!=7' in listener_source
    assert 'found!=1||id!=cg||options!=1' in listener_source
    assert 'ms_listener_scope(ns,nsdev,nsino,cg,cgdev,cgid)' in listener_source
    assert 'let observed=inspectLoopbackServiceSocket(address,protocol,port,uid,child.cgroupId,' in listener_source
    assert 'nativeListenerBindingVacant(inputs.host,inputs.parent,$binding.uplink.address,' in broker
    assert 'ms_vacant_row' in listener_source
    assert 'req.r.idiag_states=visit?UINT32_MAX:' in listener_source
    assert 'let bindings=schemaFirewall.effectiveListenerBindings(result)' in broker
    assert 'hostListenerBindingsAvailable(bindings,pending,live)' in broker
    assert 'for binding in bindings:' in broker
    assert 'MN_LISTENER_BIND_LANE' in abi and 'MN_LISTENER_BIND_LANE' in kernel
    assert 'MN_INBOUND_PEER_LANE' in abi and 'MN_INBOUND_PEER_LANE' in kernel
    assert 'bpfInboundPeerLane,uint16(binding.port)' in firewall
    assert 'row.key.reserved==localPort' in firewall
    assert 'listener_udp_socket_peer(o,ctx->sk,family,address' in kernel
    assert 'listener_udp_packet_peer(skb,o,family,local,address' in kernel
    # A recorded inbound listener must not fall through to the outbound ACL.
    assert 'listener_bound=receipt!=0;' in kernel
    assert 'if(listener_bound) {' in kernel
    assert 'if(!tuple_lane(o,family,proto,address,ports[ingress?0:1],lane))return 0;' in kernel
    assert 'int bound=udp_listener_bound(o,id,cookie,ctx->family);' in kernel
    assert 'return !connecting&&family==ctx->family&&' in kernel
    assert '__sync_val_compare_and_swap(&row->listener_port,0,port)' in kernel
    assert 'listener_cookie_port(o,id,cookie,family,src_port,' in kernel
    assert 'listener_cookie_port(o,id,bpf_get_socket_cookie(skb),family,skb->local_port,ifindex,0)' in kernel
    assert 'listener_ingress_ifindex(o,MN_INET,address,' in kernel and 'listener_ingress_ifindex(o,MN_INET6,(const __u8*)ip,' in kernel
    assert 'sk_src_port<=65535&&!sk_dst_port&&!sk_dst_ip4' in kernel
    relay_packet = kernel.split('if(proto==IPPROTO_UDP&&(role==MN_PRIVATE_PROXY||role==MN_PRIVATE_PROBE||',1)[1].split('if(role==MN_PRIVATE_PROXY)\n                return private_proxy_loopback_packet',1)[0]
    assert 'skb->local_port!=bpf_ntohs(local_port)' in relay_packet
    assert '!skb->remote_port&&!skb->remote_ip4' in relay_packet
    assert 'private_startup_relay(o,id,role,cookie,local_port,remote_port)' in relay_packet
    assert 'private_live_relay(o,id,role,cookie,local_port,remote_port)' in relay_packet
    assert 'private_claim_live_relay(o,id,cookie,local_port,remote_port)' in relay_packet
    assert 'MN_PRIVATE_MAPPED_V4_LOOPBACK' in abi and 'MN_PRIVATE_MAPPED_V4_LOOPBACK' in kernel
    assert 'private_socket_family_allowed(o,MN_INET6,ctx->protocol)' in kernel
    assert 'privateMappedV4Loopback=64\'u32' in bpf and 'maxLiveRelayToken* = 0x3fffffff\'u32' in bpf
    assert 'bpf_map_delete_elem(&mn_socket_ids,&port_key);' in kernel.split('static __always_inline int private_claim_live_relay(',1)[1].split('static __always_inline int private_proxy_loopback_packet(',1)[0]
    assert 'listenerBind=true' in firewall
    assert 'MN_EXPLICIT_SERVICE_REPLIES' in kernel and 'MN_SERVICE_REPLY_LANE' in kernel
    assert 'serviceReply=true' in firewall
    assert 'mb_ct_echo_receipt_valid(original,reply,ntohl(f->status))' in broker
    firewall_source = (NET / "managed_network_firewall.nim").read_text()
    assert 'proc compileInboundListenerProjection*' in firewall_source
    assert 'proc compileGeneralIcmpProjection*' in firewall_source
    assert 'proc ordinaryControlPartitions(' in firewall_source
    assert 'scopedControlInventory(candidate,inputs,inventory),true,candidate.transport.bounds.maxRules)' in broker
    assert 'not transport.profile.channels[channelIcmp].enabled' in broker
    assert 'scoped.endpoints = @[]' in firewall_source
    assert 'facts.direction=fdInbound' in firewall_source
    assert 'ambiguous listener port ownership' in firewall_source
    assert 'preflightInboundListeners(candidate,w.selected,inputs,inventory,w.directLink,\n      w.peer.uid,w,live,deadline)' in broker
    assert 'inbound listener owner unavailable' in broker
    resolved_source = (NET / "managed_network_resolved.nim").read_text()
    assert 'pinnedLoopbackIndex(owner.host)==loopback' in resolved_source
    assert resolved_source.count('inspectNativeListenerSocket(owner.host,owner.pin,hostStubAddress,') == 2
    assert 'configured DNS loopback family unavailable' in broker
    assert 'verifyResolvedStub6Vacant(inputs.resolved,deadline)' in broker
    assert 'inspectResolvedStub6' in resolved_source
    assert 'ms_loopback6_present' in listener_source
    assert 'dnsGraphUpstreamSelection(state.graph,state.infrastructureGeneration)' in broker
    assert 'dnsGraphUpstreamSelection(state.graph,active.digest)' not in broker
    assert 'dnsUpstreamSelection(graph.dns)' in dns_owner_source
    assert '"per_server_tls_verified":false' in dns_catalog_source
    # The same confined DNS owners must serve the native IPv6 endpoints
    # emitted by the compiler, including UDP as well as TCP.
    dns_policy = (SEED / 'hooks/target/etc/apparmor.d/desktop/app-veth.tmpl').read_text()
    for profile in ('app-veth-dns-cache', 'app-veth-dns-tls'):
        body = dns_policy.split('profile ' + profile + ' ', 1)[1].split('\n}', 1)[0]
        for family in ('inet', 'inet6'):
            for transport in ('stream', 'dgram'):
                assert f'network {family} {transport},' in body
        assert 'network inet6 raw,' not in body
        assert 'network inet raw,' not in body
    # Compiler support is not permission to activate a private IPv6
    # listener before the independently owned native service exists.
    generation_source = (NET / "managed_network_generation.nim").read_text()
    nft_source = (NET / "managed_network_dns_nft.nim").read_text()
    assert 'ulaDnsMatches(ingress.applicationIpv6,cell.remote.address)' in generation_source
    assert 'ulaDnsMatches(link.sourceIpv6,cell.remote.address)' in nft_source
    assert 'IPv6-only managed DNS endpoint owner unavailable' in broker
    assert 'fields,NFTA_RULE_MAX+1,NFTA_RULE_PAD' in broker
    assert 'proc qualifiedDnsCatalog*' in dns_catalog_source
    assert 'dnsUpstreamFamilyAllowed(candidate.dns,server.address.family)' in broker
    assert 'role!=dorUpstream or dnsUpstreamFamilyAllowed(dns,endpoint.address.family)' in dns_catalog_source
    assert 'projection grants disabled upstream family' in dns_catalog_source
    assert 'qualifiedDnsCatalog(dns,upstreamProjection)' in dns_owner_source
    assert 'dnsProjectionFingerprint(upstreamProjection)==dnsNftProjection(nft,dorUpstream,false)' in dns_owner_source
    assert 'mn_verify_forward_ipv6' in broker
    assert 'RTA_SRC,src,width' in broker and 'RTA_IIF,&ingress,sizeof ingress' in broker
    assert 'mb_forward_fib(host,AF_INET6,(uint32_t)index,(uint32_t)uplink,source,probe,&forwarding,NULL,deadline)' in broker
    assert 'mb_forward_fib(host,AF_INET6,(uint32_t)uplink,(uint32_t)index,probe,source,&returning,NULL,deadline)' in broker
    assert 'mb_forward_fib(host,AF_INET,(uint32_t)index,(uint32_t)uplink_index,lease,probe,NULL,forwarded_gateway,deadline)' in broker
    assert 'mb_forward_fib(host,AF_INET,(uint32_t)uplink_index,(uint32_t)index,probe,lease,&returning,NULL,deadline)' in broker
    assert 'pinnedUplinkRaw(host.fd,addr name[0]' in broker
    assert 'mb_forward_fib_self_test()' in broker
    assert 'mb_route_mtu_metric_self_test()' in broker
    assert 'mb_route_mtu_metric(a,&route_mtu)' in broker
    assert 'if(path_mtu)*path_mtu=route_mtu' in broker
    assert 'if veth.adaptMtu and pathMtu>0:' in broker
    assert '&actual_index,&mtu,&wifi,NULL,deadline)' in broker
    activation = (NET / 'managed_network_activation.nim').read_text()
    assert 'storage!=dir||!ma_file(&before)' in activation
    assert 'SYS_renameat2,storage,tmp,storage,leaf,1U' in activation
    assert 'ma_persistent_ula' in activation and 'ma_storage_valid(dir,lock,root,storage,path)' in activation
    veth_tuning = (NET / 'managed_network_veth_tuning.nim').read_text()
    assert 'ord(segment)*16384+slot' in veth_tuning
    app_veth_unit = (SEED / 'hooks/target/etc/systemd/desktop/system/app-veth.service').read_text()
    assert 'StateDirectory=app-veth' in app_veth_unit
    assert 'WatchdogSec=120s' in app_veth_unit.splitlines()
    assert 'OOMPolicy=continue' in app_veth_unit.splitlines()
    assert 'BindsTo=systemd-resolved.service' in app_veth_unit.splitlines()
    assert any(line.startswith('After=') and 'systemd-resolved.service' in line.split('=', 1)[1].split()
               for line in app_veth_unit.splitlines())
    wanted = {name for line in app_veth_unit.splitlines() if line.startswith('WantedBy=')
              for name in line.split('=', 1)[1].split()}
    assert wanted == {'multi-user.target', 'systemd-resolved.service'}
    assert '__INSTALLER_PATH_DIR_VAR_LIB__/app-veth/{ula-prefix,.ula-prefix.tmp-*} rw,' in native_aa
    assert 'IPCTNL_MSG_CT_GET' in broker and 'CTA_TUPLE_REPLY' in broker
    assert 'linkCleanupWorkerRaw(routerNs,routedNftOperation,addr work,deadline)' in broker
    assert 'mb_link_tuning_worker_mode(ns,-1,operation,context,deadline,1)' in broker
    assert 'rnVerifyClosed' in broker
    assert 'rnOpen,rnVerifyOpen' in broker
    assert 'verifyHostForwardForRouter(hostGate,receipt.batch,true,deadline)' in broker
    assert 'reconcileRoutedNft(w.directHost.fd,w.router.network.fd,-1,\n          w.routed,rnClose,deadline)!=0:result=false' in broker
    assert 'reconcileRoutedNft(w.directHost.fd,w.router.network.fd,-1,w.routed,rnClose,deadline)==0' in broker
    assert 'verifyFreshPoolFlows(candidate.veth,inputs.host,deadline)' in broker
    assert 'hostForwardNftSelfTest()' in broker
    assert 'compileNativeWorkloadOutbound(state,candidate,w.selected,inventory,deadline)' in broker
    admission = broker.split('proc admitNativeWorkload(',1)[1].split('proc serveNativeWorkload(',1)[0]
    selection = broker.split('proc nativeSelectionBlockers(',1)[1].split('proc nativeSelectionQualificationSelfTest(',1)[0]
    assert 'topology notin {tkIsolated,tkHost,tkApplicationHost,tkApplicationEgressHost}' in selection
    assert 'if transport.needsPrivateProxy:' in selection
    query = broker.split('proc queryNativeWorkload(',1)[1].split('proc admitNativeWorkload(',1)[0]
    assert query.index('nativeSelectionBlockers(candidate,result)') < query.index('operation:woGeneration')
    assert 'w.selected.generation==candidate.digest' in admission
    assert 'readWorkload(w.peer.fd,frame,rights' in admission
    assert 'waitWorkloadEvent(w.peer.fd' not in admission
    assert 'pending[readable].expires=min(pending[readable].deadline,deadlineAfter(requestDeadlineMs))' in broker
    assert 'workloadExecutable,torrentExecutable,watch,peerDeadline)' in broker
    assert 'polls.add(TPollfd(fd:query.peer.pidfd,events:cshort(POLLIN)))' in broker
    assert 'if now>=query.expires or polls[queryStart+2*i+1].revents!=0' in broker
    assert 'uidPending<candidate.transport.perUid[capPending]' in broker
    assert 'maxBpfMaps+maxKernelHooks+2*maxPendingQueries' in broker
    assert 'inventory.ipv4Ready=inventory.ipv4Ready and w.selected.transport.profile.ipv4!=frDisabled' in admission
    assert 'inventory.ipv6Ready=inventory.ipv6Ready and w.selected.transport.profile.ipv6!=frDisabled' in admission
    assert 'qualifiedDns6Address(state,deadline)' in admission
    assert 'bindPrivateDnsSelection(candidate,w.selected,w.directLink.ipv4Ready,w.directLink.ipv6Ready,' in admission
    assert 'selectedIpv4Dns(w.selected)' in broker
    assert 'boundary.serviceAddress6==address and boundary.ulaPrefix[0]' in (NET / 'managed_network_dns_nft.nim').read_text()
    preflight = broker.split('proc activationPreflight()',1)[1].split('\ntry:',1)[0]
    assert 'nativeSelectionBlockers(generation,selected)' in preflight
    assert 'bootstrapFileRaw(path.cstring,0)' in preflight
    assert 'live_cutover_qualification_not_performed' in preflight
    assert 'nativeSelectionQualificationSelfTest()' in broker
    assert admission.index('liveAdmissionIntent(') < admission.index('prepareRoutedWorkload(') < admission.index('liveAdmissionPrepared(')
    assert admission.index('liveAdmissionAuthorize(') < admission.index('releaseRoutedNft(') < admission.index('openClientBpfGate(')
    routed_full = broker.split('proc prepareRoutedWorkload(',1)[1].split('proc verifyWorkloadGates(',1)[0]
    assert 'if attachingShared:' in routed_full and routed_full.index('if attachingShared:') < routed_full.index('w.router=createPrivateRouter(')
    routed = routed_full.split('w.router=createPrivateRouter(',1)[1]
    assert routed.index('privateRouterClaim(') < routed.index('preparePrivatePair(')
    assert routed.index('stageHostWorkloadNft(') < routed.index('rnStage') < routed.index('reconcileRouterLinks(w,false,deadline)')
    assert routed.index('stageHostWorkloadNft(') < routed.index('stagePrivateIngressNft(') < routed.index('prepareDirectHostLink(')
    assert routed.index('reconcileRouterLinks(w,false,deadline)') < routed.index('stagePrivatePolicyRoutes(') < routed.index('privateRouteWatchRaw(')
    private_ingress = broker.split('proc stagePrivateIngressNft(',1)[1].split('proc stagePrivatePolicyRoutes(',1)[0]
    assert private_ingress.index('privateEmptyListenerOperation') < private_ingress.index('planCandidateDataPlane(') < private_ingress.index('preparePrivateProxy(') < private_ingress.index('stagePrivateServiceLeaves(') < private_ingress.index('privateStartupBatch(') < private_ingress.index('rnStage')
    assert private_ingress.index('rnStage') < private_ingress.index('liveAdmissionReceipts(')
    marked_routes = broker.split('proc stagePrivatePolicyRoutes(',1)[1].split('proc releaseRoutedNft(',1)[0]
    assert marked_routes.index('receipt.policyRoutes.add(route)') < marked_routes.index('stagePrivateRoute(') < marked_routes.index('liveAdmissionReceipts(') < marked_routes.index('rnVerifyClosed')
    assert 'if not w.routed.batch.interceptOnly:' in routed
    assert 'w.directLink,inventory,projection,w.routed.batch,w.forwardGate,deadline,w.privateDispatch,\n      icmpProjection=w.icmpProjection,inbound=w.inboundProjection)' in routed
    router_links = broker.split('proc reconcileRouterLinks(',1)[1].split('type DirectGuestOperation',1)[0]
    assert 'if w.directLink.ipv4Ready:' in router_links
    assert 'reconcileRouterIpv4(w.router,w.peer.fd,w.routerFacts,verifyOnly,deadline)' in router_links
    assert 'w.directLink.ipv6Ready and verifyPrivateRouter(w.router)' in router_links
    assert 'privateNoIpv4Operation' in router_links
    assert routed.index('hostTransitRaw(') < routed.index('privateRouteWatchRaw(') < routed.index('rnVerifyClosed') < routed.index('stageNativeHostForward(')
    assert 'w.budget=hostWorkloadBudget(candidate,w.selected,projection,hooks,dedicatedStorage,inbound,w.icmpProjection)' in admission
    assert 'workloadBpfRequirement(candidate,projection,w.budget,clientControlFds(w.selected,dedicatedStorage),inbound,w.icmpProjection)' in admission
    assert 'candidate.digest,w.id,w.budget,clientControlFds(w.selected,dedicatedStorage),inbound,w.icmpProjection)' in admission
    assert admission.index('w.budget=hostWorkloadBudget') < admission.index('w.id=reserveCandidate')
    assert admission.index('liveAdmissionAuthorize(') < admission.index('openHostWorkloadNft(') < admission.index('openClientBpfGate(')
    assert admission.index('openClientBpfGate(') < admission.index('liveAdmissionReleased(') < admission.index('operation:woReady')
    assert 'w.peer.uid,hostLocal)==ns' in admission
    assert 'hostWorkloadBudgetSelfTest()' in broker
    assert 'privateWorkloadBudgetSelfTest()' in broker
    assert 'let planned=privateWorkloadBudget(candidate,w.selected,projection,hooks,dedicatedStorage)' in admission
    assert admission.index('workloadCharge=planned.workload') < admission.index('w.id=reserveCandidate') < admission.index('claimLeasePreparation(')
    private_budget = broker.split('proc privateWorkloadBudget(',1)[1].split('proc privateWorkloadBudgetSelfTest(',1)[0]
    assert 'privateServiceBpfFloor(candidate.firewall,serviceLeaves)' in private_budget
    assert 'checkReservation(result.workload,floor,result.reservation,' in private_budget
    assert 'workloadBpfRequirement(candidate,projection,result,clientControlFds(selected,dedicatedStorage),inbound,icmp)' in broker
    direct = broker.split('proc prepareDirectWorkload(',1)[1].split('proc verifyWorkloadGates(',1)[0]
    assert direct.index('directSourceEmptyRaw(') < direct.index('prepareConfiguredLinkPair(')
    assert direct.index('prepareConfiguredLinkPair(') < direct.index('directVethClaims(') < direct.index('stageHostWorkloadNft(')
    assert direct.index('stageHostWorkloadNft(') < direct.index('prepareDirectHostLink(') < direct.index('qualifyActiveLinkPair(')
    assert direct.index('qualifyActiveLinkPair(') < direct.index('stageNativeHostForward(')
    assert admission.index('liveAdmissionIntent(') < admission.index('prepareDirectWorkload(') < admission.index('liveAdmissionPrepared(')
    assert admission.index('liveAdmissionAuthorize(') < admission.index('openHostForwardNft(') < admission.index('openDirectApplicationNft(') < admission.index('openClientBpfGate(')
    retiring = broker.split('proc retireWorkload(',1)[1].split('proc admitNativeWorkload(',1)[0]
    assert retiring.index('closeWorkloadGates(') < retiring.index('retireDirectPairRaw(')
    assert retiring.index('retireDirectPairRaw(') < retiring.index('retireHostForwardNft(') < retiring.index('retireApplicationEndpointFlows(') < retiring.index('retireHostWorkloadNft(w.applicationGate')
    assert retiring.index('rnRetireCache') < retiring.index('hostTransitRaw(') < retiring.index('retirePrivatePair(')
    assert retiring.index('retireDirectPairRaw(') < retiring.index('rnDelete') < retiring.index('retireApplicationEndpointFlows(')
    assert retiring.index('retireHostWorkloadNft(w.applicationGate') < retiring.index('w.resourcesRetired=true') < retiring.rindex('completeWorkloadRetirement(')
    assert 'result.add(routedHostRouteClaim(w,deadline))' in broker
    assert 'directIpv4Slot(candidate.veth,slot)' in admission
    assert admission.index('claimLeasePreparation(') < admission.index('stageClientBpf(')
    assert admission.index('verifyLeasePreparation(') < admission.index('liveAdmissionPrepared(')
    ledger = (NET / 'managed_network_generation.nim').read_text()
    assert 'result[capMemory]-=record.baseMemory+result[capBpfMemory]' in ledger
    assert 'result[capBpfMemory]=0' in ledger
    assert 'result[kind]-=record.preparationUsage[kind]' in ledger
    assert 'checkReservation(default(ResourceBudget),charge,remaining' in ledger
    atomic = ledger.split('proc claimPrivateProxyPreparation*(',1)[1].split('proc ',1)[0]
    assert atomic.index('cpuSets==expected') < atomic.index('applyLeasePreparation(record,lpPrivateProxy,charge)') < atomic.index('ledger.records[id]=record')
    assert 'proxyRequired:selected.transport.needsPrivateProxy' in ledger
    assert 'verifyLeasePreparation(ledger,id,record.owner,generation)' in ledger
    assert direct.index('w.directAttempted=true') < direct.index('directSourceEmptyRaw(')
    assert 'connected.len==owned.len and local.len==owned.len' in broker
    private_proxy = (NATIVE / 'networking/managed_network_proxy_owner.nim').read_text()
    teardown = private_proxy.split('proc retirePrivateProxy*(',1)[1]
    uncertainty = teardown.split('if uncertain:',1)[1].split('if pending:',1)[0]
    assert 'beginServiceRetirement(instance.proxy)' in uncertainty
    assert 'observeServiceRetirement(instance.proxy)' in uncertainty
    assert 'retire(instance.pair)' not in uncertainty
    assert 'result.add(supervisionWatches(instance.probe))' in private_proxy
    prepare = private_proxy.split('proc preparePrivateProxy*(',1)[1].split('proc ',1)[0]
    assert prepare.index('privatePreparationBudget(') < prepare.index('planPrivateEngineCpus(')
    graph_charge = private_proxy.split('proc privateGraphCharge(',1)[1].split('proc ',1)[0]
    assert graph_charge.index('partitionServiceResources(') < graph_charge.index('result[capSessions]=sessions')
    assert prepare.index('privateGraphCharge(') < prepare.index('claimPrivateProxyPreparation(')
    assert 'verifyPrivateGraphPreparation(ledger,instance.reservation,' in private_proxy
    assert 'record.privatePreparation=charge' in ledger
    assert 'verifyPrivateGraphBpfResources(w.privateProxy,state.ledger,state.pool)' in broker
    assert 'privateServiceCurrentRaw(child.cgroup,child.cgroupDevice,' in service_owner
    assert 'owner.charge[capReservedFds]==result[capBpfLinks]+1,' in bpf
    assert 'owner.charge[capUdpAssociations]==0' in bpf
    assert 'result[capBpfMapEntries]+=int64(index.addresses.len+index.ports.len)+int64(ownerSocketMapRows(spec.value))' in bpf
    assert 'claimPrivateEngineCpus(' not in private_proxy
    assert 'compileCandidateProxyAcl(candidate,selected,projection,ingress.ipv4Ready,ingress.ipv6Ready)' in prepare
    schema_firewall = (NET / 'managed_network_firewall.nim').read_text()
    assert 'ProxyRouteFacts' not in schema_firewall and 'ProxyRouteFacts' not in private_proxy
    acl = schema_firewall.split('proc compileProxyAcl*(',1)[1].split('proc ',1)[0]
    assert 'for ci in 0 ..< projection.cells.len:' in acl
    assert 'if projection.cells[ci].endpoint==epManagedDns:continue' in acl
    assert 'if channel notin channels:continue' in acl
    assert 'result.egress.cells.add(cloneTupleCell(projection.cells[ci]))' in acl
    assert 'proxyEgressProjection(instance.acl)' in private_proxy
    proxy_config = (NET / 'managed_network_proxy.nim').read_text()
    assert 'fakeresolve\\nlogformat' in proxy_config
    assert 'appendRule("deny * * 127.0.0.2/32")' in schema_firewall
    assert 'result.associationFamilies.incl(IpAddressFamily.IPv4)' in schema_firewall
    assert 'privateServiceLayout(transaction,reservation,plane)' in private_proxy
    assert 'let leafFds=3*int64(engineAllocations.len+2)' in graph_charge
    stage = private_proxy.split('proc stagePrivateServiceLeaves*(',1)[1].split('proc ',1)[0]
    assert stage.index('check(intent in row.intents') < stage.index('createServiceCgroup(')
    assert stage.index('createServiceCgroup(') < stage.index('liveAdmissionReceipts(') < stage.index('instance.leavesStaged=true')
    assert 'let identity=claimChild(instance,0,pool,store,ledger)' in private_proxy
    private_launch = service_owner.split('proc startService*(', 1)[1].split('proc ', 1)[0]
    assert 'executable,config,sink:cint' not in private_launch
    assert private_launch.index('privateServiceExecutable(role)') < private_launch.index('pinPrivateExecRaw(path.cstring)') < private_launch.index('startServiceInternal(role,')
    assert 'defer:discard posix.close(executable)' in private_launch
    assert 'serviceArguments(role),budget,privateCapsQualified' in private_launch
    assert service_owner.index('ms_creds(uid,gid,caps)||prctl(PR_SET_DUMPABLE,0,0,0,0)||') < service_owner.index('ms_install_engine_filter(caps)||')
    assert 'SYS_seccomp,SECCOMP_SET_MODE_FILTER,0,&program' in service_owner
    assert 'NETLINK_NETFILTER)!=MS_FILTER_DENY' in service_owner
    assert 'engineFilterTestRaw()==1' in service_owner
    assert 'privateCapsQualified=engineCapsQualified' in broker
    assert 'if(!ms_executable(fd))' in service_owner
    proxy_start = private_proxy.split('proc startProxy*(',1)[1].split('proc ',1)[0]
    credentials = private_proxy.split('proc preparePrivateCredentials*(',1)[1].split('proc ',1)[0]
    assert credentials.index('generateCredentials(instance.pair,instance.generation,instance.transaction,') < credentials.index('of crPending:return')
    assert proxy_start.index('preparePrivateCredentials(instance,ledger)') < proxy_start.index('claimChild(instance,0,pool,store,ledger)')
    assert admission.index('claimLeasePreparation(') < admission.index('allocatePrivateServices(') < admission.index('liveAdmissionIntent(')
    assert routed.index('stagePrivateIngressNft(') < routed.index('stagePrivatePolicyRoutes(') < routed.index('stagePrivateServiceBpfOwners(') < routed.index('preparePrivateTunnel(')
    assert routed.index('stagePrivateIngressNft(') < routed.index('preparePrivateCredentials(')
    assert 'allocation==allocatePrivateServices(candidate,plane,budget)' in prepare
    assert 'result[capMemory]+=privateCredentialMemory' in graph_charge
    assert 'copyProbeCredentials(instance.pair,instance.generation,instance.transaction,instance.reservation)' in private_proxy
    assert 'defer:retire(probePair)' in private_proxy
    assert 'not adoptProbeCredentials(ctx[].pair)' in private_proxy
    assert 'result=preparePrivateCredentials(instance,ledger)' in proxy_start
    assert proxy_start.index('if result!=crReady:return') < proxy_start.index('claimChild(instance,0,pool,store,ledger)')
    assert 'executable,sink:cint' not in proxy_start
    engine_start = private_proxy.split('proc startEngine*(', 1)[1].split('proc ', 1)[0]
    assert 'executable,sink:cint' not in engine_start
    proxy_probe = private_proxy.split('proc proxyProbeOperation(',1)[1].split('proc ',1)[0]
    assert proxy_probe.index('for ti in 0..<ctx[].targets.len:') < proxy_probe.index('probeReceiptPublishRaw(ctx[].receipt,listenerCookie)')
    observe_probe = private_proxy.split('proc observeProxyQualification*(',1)[1].split('proc ',1)[0]
    assert observe_probe.index('observeProbeWorker(instance.probe)') < observe_probe.index('probeReceiptReadRaw(instance.probeReceipt)') < observe_probe.index('instance.qualifiedProxyCookie=cookie')
    assert 'var proxyCookie=instance.qualifiedProxyCookie' in private_proxy
    assert 'instance.qualifiedProxyCookie==0 or instance.probeReceipt!=nil' in private_proxy
    assert 'MAP_SHARED|MAP_ANONYMOUS' in private_proxy and 'probeReceiptSelfTestRaw()!=1' in private_proxy
    assert teardown.index('releaseProxyProbeReceipt(instance)') < teardown.index('retire(instance.pair)')
    assert 'let identity=claimChild(instance,1,pool,store,ledger)' in private_proxy
    assert 'let identity=claimChild(instance,index+2,pool,store,ledger)' in private_proxy
    assert 'privateServiceLayoutSelfTest()' in broker
    assert 'privateServiceClaims(w.privateProxy,deadline)' in broker
    assert 'privateServiceIntents(w.resourceEpoch,w.id,inputs.parent,plane,hooks)' in broker
    assert 'privateServiceIntents(state.transaction,w.id,inputs.parent,plane,hooks)' not in broker
    assert 'for pin in privateServicePins(w.privateProxy):' in broker
    assert 'retirePrivateServiceLeaves(w.privateProxy,deadline)' in broker
    assert 'w.claims.add(privateServiceClaims(w.privateProxy,deadline))' in broker
    child_claim = private_proxy.split('proc claimChild(',1)[1].split('proc ',1)[0]
    assert child_claim.index('verifyPrivateGraphBpfResources(instance,ledger,pool)') < child_claim.index('privateBpfLeafClaims(instance,pool,index,false)') < child_claim.index('liveAdmissionReceipts(') < child_claim.index('openClientBpfGate(') < child_claim.index('privateBpfLeafClaims(instance,pool,index,true)') < child_claim.index('instance.cgroups.incl(')
    assert routed.index('stagePrivateIngressNft(') < routed.index('stagePrivateServiceBpfOwners(') < routed.index('preparePrivateTunnel(')
    assert 'privateServiceBpfSelfTest()' in broker
    assert 'privateServiceBpfClaims(w.privateProxy,state.pool,true)' in broker
    assert 'privateServiceBpfClaims(w.privateProxy,state.pool,false)' in broker
    assert observe_probe.index('closeClientBpfGate(pool,pin.id)') < observe_probe.index('instance.qualifiedProxyCookie=cookie')
    assert 'let owner=exactBpfOwner(pool,pin,generation,reservation)' in bpf
    assert 'w.claims.add(privateTunnelClaims(w.tunnel,w.peer.fd,deadline))' in broker
    assert 'result.add(privateTunnelClaims(w.tunnel,w.peer.fd,deadline))' in broker
    assert 'instance.tunnelPrelaunchTag.len==41' in private_proxy
    assert 'if role==srTunnel:instance.tunnelLaunchAttempted=true' in private_proxy
    assert 'if privateTunnelLaunchAttempted(w.privateProxy):' in broker
    tun_prepare = broker.split('proc preparePrivateTunnel(',1)[1].split('proc ',1)[0]
    assert tun_prepare.index('intent in row.intents') < tun_prepare.index('reconcilePrivateTunnel(result,client,0,deadline)') < tun_prepare.index('bindPrivateTunnelPrelaunch(')
    tun_claim = broker.split('proc claimPrivateTunnel(',1)[1].split('proc ',1)[0]
    assert tun_claim.index('liveAdmissionReceipts(store,transaction,t.router.reservation,ledger,[device])') < tun_claim.index('stagePrivateRoute(') < tun_claim.index('liveAdmissionReceipts(store,transaction,t.router.reservation,ledger,[route])')
    assert 't.packetRoutes[ipv6]=preparePrivateRoute(t.router,t.routing,rrPacket,ipv6' in tun_claim
    assert 'r->prefix==128' in broker and 'unsigned prefix=32;' in broker
    assert 'facts.tunnelIpv6==instance.tunnelAllocation.ipv6' in private_proxy
    assert 'for ipv6 in [true,false]:' in broker.split('proc retirePrivateTunnel(',1)[1].split('type ',1)[0]
    desktop_assets = (SEED / 'scripts/desktop/components/target-assets.sh').read_text()
    native_builds = ('managed-network-validate', 'managed-network-ctl', 'managed-veth-broker')
    kernel_abi = (NET / 'managed_network_kernel_abi.h').read_text()
    for receipt in ('mb_ct_startup_policy', 'mb_private_route', 'mb_ula_route_owner', 'mb_host_fact'):
        assert f'importc:"struct {receipt}"' in broker and f'struct {receipt} {{' in kernel_abi
    assert 'header:"\\"managed_network_kernel_abi.h\\""' in nft_source
    assert 'const char *app4' in kernel_abi and 'const char *router4' in kernel_abi
    security = (SEED / 'scripts/late/security.sh').read_text()
    fresh_installer = security.split('configure_target_fresh_managed_network() (',1)[1].split('\n)\n',1)[0]
    native_positions = []
    for owner in native_builds:
        command = f'installer_compile_native_helper {owner}'
        assert fresh_installer.count(command) == 1
        assert command not in desktop_assets
        native_positions.append(fresh_installer.index(command))
    assert native_positions == sorted(native_positions)
    assert native_positions[-1] < fresh_installer.index('--fresh-network')
    identity_owner = security.split('stage_target_native_managed_network_identities() {',1)[1].split('\n}\n',1)[0]
    assert identity_owner.index('hooks/target/usr/lib/sysusers.d/managed-network.conf') < identity_owner.index('installer_asset_batch_flush')
    assert identity_owner.index('hooks/target/usr/lib/tmpfiles.d/managed-network.conf') < identity_owner.index('installer_asset_batch_flush')
    assert identity_owner.index('installer_asset_batch_flush') < identity_owner.index('systemd-sysusers')
    assert fresh_installer.count('stage_target_native_managed_network_identities') == 1
    assert fresh_installer.index('stage_target_native_managed_network_identities') < fresh_installer.index('--fresh-network')
    active_installer = security.split('configure_target_app_veth() {',1)[1].split('\n}\n',1)[0]
    assert 'stage_target_native_managed_network_identities' not in active_installer
    assert active_installer.index('configure_target_fresh_managed_network || return $?') < active_installer.index('stage_target_systemd_unit_enabled app-veth.service system')
    accounts = (SEED / 'hooks/target/usr/lib/sysusers.d/managed-network.conf').read_text()
    for name in ('labwc-mn-proxy','labwc-mn-probe','labwc-mn-tproxy','labwc-mn-tunnel'):
        assert f'u {name} - ' in accounts
    # Vendor listener identity must survive the restricted namespace
    # worker boundary and remain immutable across parent readbacks.
    assert 'proxyClientEndpointAllowed(context.firewall,epAssociatedRelay,relay,true)' in private_proxy
    assert 'observeTproxyWorkers(child,instance.engineAllocations[i].workers,deadline)' in private_proxy
    assert 'verifyPrivateProxyListeners(c.owner,ns,c.deadline,c.fingerprint[])' in broker
    assert 'w.proxyListenerFingerprint!=receipt[]' in broker
    assert 'retirePrivateRoute(t.packetRoutes[ipv6],deadline)' in broker
    assert 'verifyPrivateRoute(t.packetRoutes[ipv6],client,deadline)' in broker
    assert 'if(!*attempted)return !routes&&!rules&&mb_namespace_current(ns)?0:-1;' in broker
    assert 'ms_tun_queue_scan(pid,nofile,name,multi_queue,&first,&q1,deadline)' in service_owner
    assert 'ms_tun_queue_scan(pid,nofile,name,multi_queue,&second,&q2,deadline)' in service_owner
    assert 'ms_tun_fdinfo_test' in service_owner
    assert 'observeTunnelQueue(child,instance.network,instance.tunnelAllocation.name,deadline,\n          instance.tunnelAllocation.multiQueue)' in private_proxy
    assert 'of dkTunnel:observeTunnelQueue(child,instance.network,instance.tunnelAllocation.name,limit,\n            instance.tunnelAllocation.multiQueue)' in private_proxy
    assert 'mb_private_route_change(r,0,1,deadline)' in broker
    assert 'mb_private_rule_change(r,1,deadline)' in broker
    assert 'mb_private_route_change(r,1,1,deadline)' in broker
    assert 'privateProxyPolicyRouteSelfTest()' in broker
    assert 'privateEngineSteeringSelfTest()' in broker
    assert 'stagePrivateGraphSteering(state,candidate,w,deadline)' in broker
    assert 'verifyPrivateGraphSteering(state,w,deadline)' in broker
    link_readback = broker.split('proc verifyWorkloadLinkTuning(',1)[1].split('proc verifyWorkloadGates(',1)[0]
    assert 'r.generation!=w.selected.generation' in link_readback
    assert 'original.veth.link!=r.tuning' in link_readback
    assert 'w.budget[kind]!=floor[kind]' in link_readback
    assert 'reserved<floor[capRfsEntries]' in link_readback
    assert 'activePeerOperation(w.directHost.fd,addr host)' in link_readback
    assert 'linkTuningWorkerRaw(w.application.fd,w.peer.fd,activePeerOperation,addr app,deadline)' in link_readback
    assert 'linkTuningWorkerRaw(w.router.network.fd,w.peer.fd,activePeerOperation,addr eApp,deadline)' in link_readback
    assert 'linkTuningWorkerRaw(w.router.network.fd,w.peer.fd,activePeerOperation,addr eHost,deadline)' in link_readback
    assert 'if not w.selected.transport.needsPrivateProxy:' in link_readback
    assert 'original.firewall.flowtable,false,false,true,deadline' in link_readback
    assert 'verifyOnly:false' not in link_readback
    assert 'verifyWorkloadLinkTuning(state,w,deadline)' in broker
    link_budget = (NET / 'managed_network_veth_tuning.nim').read_text()
    assert 'result[capMemory]=int64(ownedEndpoints)*int64(tuning.queues.rx)*perQueue' in link_budget
    assert 'result[capMemory] += leaves * int64(tuning.fqCodel.memoryLimitBytes)' in link_budget
    napi = broker.split('static int mb_reconcile_napi(',1)[1].split('static int mb_napi_self_test(',1)[0]
    assert 'thread_budget!=(values[0]?rx:0)' in napi
    assert 'if((values[0]||values[1]||values[2])&&!mapped)return -1;' in napi
    assert '!apply||!mapped||mb_napi_set' in napi
    assert 'mb_napi_same_threads(&after,&stable)' in napi
    assert 'return threads==thread_budget?0:-1;' in napi
    assert 'combineEngineSteeringFacts(facts,allocations)' in broker
    assert 'receipt.policyRoutes.add(route)' in broker
    assert 'for claim in privatePolicyRouteClaims(w.routed,w.peer.fd,deadline):' in broker
    assert 'privateProxyPolicyRouteIntents(candidate.veth.routing,' in broker
    assert 'retirePrivateRoute(receipt.policyRoutes[i],deadline)' in broker
    assert 'ms_worker_population' in service_owner
    assert 'ms_worker_affinity(cg,pid,expected,wanted,deadline)' in service_owner
    assert 'ms_read_thread_ids(cg,before,expected,deadline)' in service_owner
    assert 'ms_read_thread_ids(cg,after,expected,deadline)' in service_owner
    assert 'memcmp(combined,wanted,sizeof combined)' in service_owner
    assert 'INET_DIAG_SOCKOPT' in service_owner
    assert 'directVethClaims(w,deadline)' in broker
    assert 'workloadClaims[w.id]=currentWorkloadClaims(w,state,inputs,prepare)' in broker
    reload = broker.split('proc reloadNativeGeneration(',1)[1].split('proc dispatchAdmin(',1)[0]
    assert reload.index('closeWorkloadListener') < reload.index('beginActivation') < reload.index('closeAllWorkloadGates')
    assert 'let total=operational+int64(rollbackMs)' in reload
    assert 'let cleanup=min(total,deadlineAfter(rollbackMs))' in reload
    assert 'state.recoveryDeadline=cleanup' in reload
    emergency_revoke = broker.split('proc emergencyRevokeWorkloads(',1)[1].split('proc revokeAffectedWorkloads(',1)[0]
    assert emergency_revoke.index('closeAllWorkloadBpf(') < emergency_revoke.index('requestAllWorkloadTermination(') < emergency_revoke.index('reconcileNamespaceWorkerUntilRaw(') < emergency_revoke.index('closeAllWorkloadNft(')
    reload_failure = reload.split('let cleanup=min(total,deadlineAfter(rollbackMs))',1)[1]
    assert reload_failure.index('emergencyRevokeWorkloads(') < reload_failure.index('closeBootstrapGates(') < reload_failure.index('beginActivationRecovery(') < reload_failure.index('stopUncertainBootstrapChildren(state)')
    assert 'state.transaction=observed.transaction' in reload_failure
    assert 'stopUncertainBootstrapChildren(state)' in reload_failure
    assert 'state.recoveryDeadline=retiring' in broker
    assert reload.index('retireWorkload(') < reload.index('retireNativeReplacement') < reload.index('prepareNativeReplacement') < reload.index('commitNativeActivation')
    assert reload.index('commitNativeActivation') < reload.index('verifyCurrentWorkloads') < reload.index('listener=openWorkloadListener()')
    assert 'replaceIdleGeneration' not in broker
    assert 'revokeChangedWorkloads' not in broker
    revoke = broker.split('proc revokeInfrastructure(',1)[1].split('proc ',1)[0]
    assert revoke.index('emergencyRevokeWorkloads(') < revoke.index('closeBootstrapGates(')
    assert broker.index('proc requestAllWorkloadTermination(') < broker.index('proc revokeInfrastructure(')
    assert 'if left<=0:return min(deadline,monotonicMillis())' in broker
    termination = broker.split('proc requestWorkloadTermination(',1)[1].split('proc requestAllWorkloadTermination(',1)[0]
    assert 'beginWorkloadRetirement(w.child)' in termination
    assert 'requestPrivateProxyTermination(w.privateProxy)' in termination
    retirement = broker.split('proc retireWorkload(',1)[1].split('proc ',1)[0]
    assert retirement.index('closeWorkloadGates') < retirement.index('requestWorkloadTermination') < retirement.index('observeWorkloadRetirement')
    assert 'remainingMillis(processDeadline)' in retirement
    assert 'remainingMillis(proxyDeadline)' in retirement
    assert 'not terminationRequested' in retirement
    assert reload.index('acknowledgeOld(store,state.transaction,w.id,claims[w.id],false)') < reload.index('requestAllWorkloadTermination(affected)') < reload.index('retireWorkload(')
    assert retirement.index('liveRetirementIntent(') < retirement.index('requestWorkloadTermination')
    assert retirement.index('authorizeRecoveryOwnerRetirement(') < retirement.index('requestWorkloadTermination')
    assert retirement.index('if w.resourcesRetired:') < retirement.index('closeWorkloadGates(')
    complete_workload = broker.split('proc completeWorkloadRetirement(',1)[1].split('proc retireWorkload(',1)[0]
    assert complete_workload.index('check(w.resourcesRetired,') < complete_workload.index('confirmReservationRetired(')
    assert 'acknowledgeRecoveryOwnerRetired(' in complete_workload
    assert 'hostZoneScanRaw(' not in complete_workload and 'retirePrivateTunnel(' not in complete_workload
    recovery_journal = (NET / 'managed_network_activation.nim').read_text()
    assert 'arRecoveryRetiring,arRecoveryRetired' in recovery_journal
    assert 'claimInventory(expected)!=claimInventory(claims)' in recovery_journal
    assert 'state.journal.rows[i].phase=arRecoveryRetired' in recovery_journal
    assert 'state.journal.rows[i].phase=arRecoveryRetiring' in recovery_journal
    # Kernel-fast source qualification is selection-specific. The
    # actual live zone proof, not an obsolete preflight message, is the
    # authority for retirement.
    assert 'nativeSelectionBlockers(generation,selected)' in preflight
    assert 'reservedHostConntrackZone(state.ledger,w.id,w.owner,w.selected.generation)==w.hostZone' in retirement
    assert retirement.index('verifyHostWorkloadNft(w.hostGate') < retirement.index('hostZoneScanRaw(') < retirement.index('confirmHostConntrackZoneRetired(')
    assert 'verifiedDnsCookies(state,ownerName(2*ord(role))' in bootstrap
    assert 'compileNativeWorkloadOutbound(state,candidate,selected,inventory,deadline)==projection' in bootstrap
    assert 'caller-supplied resolver authorization' in bootstrap
    retire = bootstrap.split('proc retireNativeBootstrap*',1)[1].split('proc ',1)[0]
    assert retire.index('check(closeBootstrapGates') < retire.index('check(retirementLedgerMatches')
    assert retire.index('check(retirementJournalMatches(state,recorded),\n          ') < retire.index('retireNativeDnsResources')
    interrupted_retire = bootstrap.split('proc retireInterruptedNativeActivation(',1)[1].split('proc retireNativeBootstrap*',1)[0]
    assert interrupted_retire.index('recoveryOwnerReceiptMatches(') < interrupted_retire.index('authorizeRecoveryOwnerRetirement(')
    assert interrupted_retire.index('ledgerInventoryMatches(state.ledger,expected)') < interrupted_retire.index('authorizeRecoveryOwnerRetirement(')
    assert 'for kind in [ikDnsGraph,ikBpfPool]:' in interrupted_retire
    assert interrupted_retire.index('authorizeRecoveryOwnerRetirement(') < interrupted_retire.index('retireNativeDnsResources(')
    assert interrupted_retire.index('retireNativePoolResources(') < interrupted_retire.index('acknowledgeRecoveryOwnerRetired(')
    assert interrupted_retire.index('poolCandidatesAbsent(deadline)') < interrupted_retire.index('finishRecoveryRetirement(')
    assert 'retireInterruptedNativeActivation(state,recorded,wait,deadline)' in retire
    assert 'finishDrainedRecovery(store,journal.transaction)' in broker
    assert 'before.phase in {apBootstrapPlanned,apRecoveryDrained}' in broker
    dns_retire = bootstrap.split('proc retireNativeDnsResources(',1)[1].split('proc ',1)[0]
    assert dns_retire.index('terminateServiceCgroup(leaf)') < dns_retire.index('case retireDnsGraph')
    assert dns_retire.index('terminateServiceCgroup(leaf)') < dns_retire.index('awaitServiceCgroupEmpty(leaf,limit)')
    assert dns_retire.index('check(empty,') < dns_retire.index('retireClientBpf(')
    assert dns_retire.index('case retireDnsGraph') < dns_retire.index('dns6Ownership(') < dns_retire.index('retireDnsNft')
    graph_retire = dns_owner_source.split('proc retireDnsGraph*(',1)[1].split('proc dnsGraphOwnerSelfTest*(',1)[0]
    assert graph_retire.index('closeDnsGraphGates(') < graph_retire.index('beginServiceRetirement(child)')
    assert graph_retire.index('beginServiceRetirement(child)') < graph_retire.index('retireResolvedProjection(') < graph_retire.index('observeServiceRetirement(child)')
    assert 'graph.roles[2].service,graph.roles[0].service]' in graph_retire
    assert 'if uncertain or not hostRetired:' in graph_retire
    assert 'deadlineAfter(graph.rollbackMs)' not in dns_owner_source
    assert 'failGraph(graph,deadline)' in dns_owner_source
    dns_close = dns_owner_source.split('proc closeDnsGraphGates*(',1)[1].split('proc failGraph(',1)[0]
    assert dns_close.index('closeClientBpfGate(') < dns_close.index('closeDnsNft(')
    recovery_mark = bootstrap.split('proc markRecovery(',1)[1].split('proc stageNativePool(',1)[0]
    assert recovery_mark.index('closeBootstrapGates(') < recovery_mark.index('beginActivationRecovery(') < recovery_mark.index('stopUncertainBootstrapChildren(')
    dns_stage = bootstrap.split('proc stageNativeDns(',1)[1].split('proc ',1)[0]
    assert dns_stage.index('stageDnsNft(') < dns_stage.index('dns6Ownership(') < dns_stage.index('dns6Claims(') < dns_stage.index('stageDnsBpf(')
    replace = bootstrap.split('proc retireNativeReplacement*',1)[1].split('proc ',1)[0]
    assert replace.index('closeBootstrapGates') < replace.index('acknowledgeOld(') < replace.index('retireNativeDnsResources') < replace.index('acknowledgeOldRetired')
    assert replace.index('acknowledgeOldRetired') < replace.index('retireNativePoolResources')
    assert 'incomplete.rows.add(ActivationRow(reservation:8' in bootstrap
    assert 'state.released=false' in bootstrap.split('proc closeBootstrapGates*',1)[1].split('proc ',1)[0]
    assert 'state.released and not state.quarantined and not state.retired' in broker
    assert 'mn_verify_forward_dns_link' in broker
    assert 'private_mode==2&&!cleanup_mode' in broker
    assert 'cleanup_mode&&operation!=0&&!expected' in broker
    assert 'if i<hostForwardChains(startupOnly):ckNftChain else:ckNftRule' in bootstrap
    forward_nft = (NET / 'managed_network_dns_nft.nim').read_text()
    assert 'o.ipv6Nat and forwardIpv6Raw' not in forward_nft
    assert 'candidate.veth.routing.ipv6Nat and link.uplinkSource6' not in forward_nft
    assert 'batch.addChain("mn_forward_nat","postrouting")' in forward_nft
    closing = forward_nft.split('proc closeDnsNft*',1)[1].split('proc ',1)[0]
    assert closing.index('except CatchableError:discard', closing.index('flush set inet')) < closing.index('discard readNft(owner,gateProgram')
    assert closing.index('discard readNft(owner,gateProgram') < closing.index('let observed=readSnapshotFor')
    assert 'forwardNatTag(o.reservation)' in forward_nft
    assert 'forwardUplinkScope(o.link,v4,false)' in forward_nft
    assert 'forwardUplinkScope(o.link,v4,true)' in forward_nft
    assert 'forwardUplinkScope(o.link,false,false)' in forward_nft
    assert 'cint(o.link.uplinkIndex6)' in forward_nft
    assert 'dual.link.uplinkIndex6=9' in forward_nft
    assert 'dual.link.uplinkName6="wlan0"' in forward_nft
    assert 'hostForwardChainCount* = 4' in forward_nft
    assert 'result.localProjection.cells.add(cell)' in forward_nft
    assert 'nftRelatedReply(source,cell)' in forward_nft
    assert 'result.closedWorkloadBoundary(veth,ula)' in forward_nft
    assert 'nftNeighborPeer(peer,localAddress)' in forward_nft
    assert 'nftNeighborPeer(link.sourceIpv6,gateway)' in forward_nft
    assert 'routed.ingress.routerIpv6==link.routerIpv6' in forward_nft
    assert 'relatedErrors:candidate.firewall.relatedErrors' in forward_nft
    assert 'nftRelatedErrorType(family)' in forward_nft
    assert 'else:ulaSlot(candidate.veth,ula,segment,link.slot).application' in forward_nft
    assert 'link.sourceIpv6==expectedApp6' in forward_nft
    assert 'ct original ip6 daddr " & prefix' in forward_nft
    assert 'scoped.reservedOrdinary.add(Cidr(address:ulaPoolAddress(ula),bits:48))' in (NET / 'managed_network_bootstrap.nim').read_text()
    assert 'qualifiedUlaPrefix(state)' in broker
    assert 'ct state related ct direction reply ct status confirmed' in (NET / 'managed_network_firewall.nim').read_text()
    assert 'outputRule & "ct status expected drop' in (NET / 'managed_network_generation.nim').read_text()
    assert 'batch.addRule("mn_local_in",hostScope,"jump",local' in forward_nft
    assert 'batch.addRule("mn_local_out",hostReply,"jump",local' in forward_nft
    assert 'hostForwardObjectNames(5,true).len!=15' in forward_nft
    assert 'hostForwardObjectNames(5,false,true).len!=9' in forward_nft
    assert 'workloadFlowCeilings' in (NET / 'managed_network_generation.nim').read_text()
    assert 'ordinaryRepliesDisabled:not candidate.firewall.establishedReplies' in forward_nft
    assert 'reservedHostSlot(ledger,reservation,owner,candidate.digest)' in forward_nft
    assert 'check(expected==routed,' in forward_nft
    assert 'privateStartupProjection(candidate,selected,projection,link.ipv4Ready,link.ipv6Ready)' in forward_nft
    assert 'startupProjection==routed.startupProjection' in forward_nft
    assert 'serviceProjection==routed.liveProxyProjection' in forward_nft
    assert 'name=="startup_admission"' in broker
    assert 'batch.startupCloseGate' in broker
    assert 'closed.startupAdmissionHandle==before.startupAdmissionHandle' in forward_nft
    assert 'selected.transport.selectedBackends[channel].driver!=dkDirect:continue' in forward_nft
    assert 'if startup:result.startupProxyProjection.cells.add(cell)' in forward_nft
    assert 'let natScope=if o.routed.startupOnly:"meta iif @" & admission' in forward_nft
    assert 'addForwardDns(batch,o,quota,hostScope,hostReply)' in forward_nft
    assert 'startupBatch.stage.count("ct count ")!=3' in forward_nft
    assert 'w.selected.dnsProtocols!={},secondaryDns=w.selected.secondaryDns.protocols!={})' in broker
    assert 'expectedForward.len==0 or forwardCount!=expectedForward.len' in broker
    assert 'private_proxy_exact_relay_kernel_grant_unavailable' in broker
    assert 'o!=nil and not o.routed.interceptOnly and' in forward_nft
    assert 'owner.applicationLocal and not owner.privateProxy' in forward_nft
    assert 'forwardTransitRaw(o.boundary.host.fd' in forward_nft
    assert '$link.routerIpv4==directIpv4Slot(candidate.veth,link.slot).application' in forward_nft
    assert 'ct original ip saddr " & source & " ","masquerade"' in forward_nft
    assert 'mn_verify_forward_link' in broker
    assert 'ctExactSelfTestRaw()==1' in broker
    assert 'CTA_TUPLE_ORIG|NLA_F_NESTED' in broker
    assert 'mb_ct_exact_scan(ns,target.family,&target,0,deadline)' in broker
    assert 'routerConntrackEmptyRaw(ns,work.deadline)==0' in broker
    assert 'retireRouterFlowsRaw(ns,ipv4.cstring,ipv6.cstring,' in broker
    assert 'router4.cstring,router6.cstring,cbool(work.retireFlows),' in broker
    assert '(if r.serviceTrafficAttempted:r.startupPolicy.controlPort else:0\'u16),work.deadline)==0' in broker
    assert 'mb_router_flow_targets_self_test()' in broker
    assert 'retireApplicationFlowsRaw(ns,c.pin.device,c.pin.inode' in broker
    assert 'return mb_router_conntrack_empty(ns,deadline);' in broker
    assert broker.index('if work.operation==rnRetireCache and cache:') < broker.index('require(not cache and retireRouterFlowsRaw(')
    assert 'routedCacheRetirementCommand(batch,r.cacheHandle)' in broker
    assert 'require(not cache and r.flowRetirementProven' in broker
    assert 'r.tableRetirementAttempted and r.flowRetirementProven' in broker
    assert 'mb_flowtable_hook_matches(a,app,uplink,priority)' in broker
    assert 'flowtableHookSelfTestRaw()==1' in broker
    assert 'kind:ckNftFlowtable,role:"workload-egress"' in broker
    assert 'privateControlOperation(ns,addr controls)==0' in broker
    assert 'if hostFlowtableBoundaryState(o.boundary.host,deadline)!=1:return false' in forward_nft
    assert 'gateways==o.forwardingGateways6' in forward_nft
    assert 'hostFlowtableBoundaryState(inputs.host,deadline)==1' in broker
    assert 'payload["host_forwarding_flowtable_boundary"]' in broker
    assert 'schemaGeneration.flowtableReloadSelfTest()' in broker
    generation_flow = (NET / 'managed_network_generation.nim').read_text()
    assert 'fcSharedHostBoundary' in generation_flow
    assert 'shared_host_forward_enforcement_required' in generation_flow
    reload_forward = generation_flow.split('proc equivalentForwardingPolicy(',1)[1].split('proc equivalentEffective*(',1)[0]
    assert reload_forward.index('if f.conntrack!=n.conntrack:return false') < reload_forward.index('if before.transport.needsPrivateProxy:return true')
    nft_worker = broker.split('proc routedNftOperation(',1)[1].split('proc verifyPrivatePolicyRoutes(',1)[0]
    assert 'appPeer==r.appPeer' in nft_worker and 'upPeer==r.uplinkPeer' in nft_worker
    assert nft_worker.index('appPeer==r.appPeer') < nft_worker.index('discard privateNftCommand(ns,batch.stage')
    assert 'appPeer:w.applicationIndex,' in broker
    assert 'appPeer:appPeer,uplinkPeer:uplinkPeer' in broker
    assert 'schemaGeneration.reloadDnsSelectionSelfTest()' in broker
    generation_source = (NET / 'managed_network_generation.nim').read_text()
    assert 'bindReloadDnsSelection(candidate,selection.next,input)' in generation_source
    reload_dns = generation_source.split('proc bindReloadDnsSelection(',1)[1].split('proc reloadDnsSelectionSelfTest*(',1)[0]
    assert 'bindPrivateDnsSelection(candidate,selected,input.privateIpv4Ready,input.privateIpv6Ready,' in reload_dns
    private_dns = generation_source.split('proc bindPrivateDnsSelection*(',1)[1].split('proc bpfOwnerLinkFloor(',1)[0]
    assert 'selectDnsEndpoint(candidate,v6,$ulaDnsAddress(ula),ula)' in private_dns
    assert 'v6.dnsProtocols=={} or v6.dnsAddress==qualifiedDns6' in private_dns
    assert 'secondaryDns=selected.secondaryDns.protocols!={}' in bootstrap
    assert 'addForwardDns(batch,o,quota,hostScope,hostReply,secondary=true)' in forward_nft
    assert 'hostForwardObjectNames(5,true,secondaryDns=true).len!=20' in forward_nft
    assert 'privateDns6=qualifiedDns6Address(state,prepare)' in reload
    forward_intents = bootstrap.split('proc nativeHostForwardIntents*(',1)[1].split('proc retainedNativeHostForwardIntents*(',1)[0]
    assert 'state.released' in forward_intents
    retained_forward = bootstrap.split('proc retainedNativeHostForwardIntents*(',1)[1].split('proc stageNativeHostForward*(',1)[0]
    assert 'state.released' not in retained_forward
    assert 'replacementPresent(state.ledger,reservation,owner,generation,rpActive)' in retained_forward
    assert 'infrastructurePresent(state.ledger,state.dnsId,ikDnsGraph,state.infrastructureGeneration,rpActive)' in retained_forward
    assert 'retainedNativeHostForwardIntents(state,w.id,w.owner,w.selected.generation,' in broker
    assert broker.count('verifyFreshPoolFlows(candidate.veth,inputs.host,deadline)') == 2
    assert 'retireGuestFlows' not in broker and 'conntrackExecutable' not in broker
    assert 'pinnedUplinkRaw' in broker and 'RTM_GETROUTE' in broker
    assert 'guestInventorySelfTestRaw() == 1' in broker
    assert 'mode==MB_GUEST_PODMAN' in broker
    assert 'mode==MB_GUEST_TUTA&&mb_sysctl("/proc/sys/net/ipv4/tcp_mtu_probing"' in broker
    assert 'mode==MB_GUEST_TOR&&mb_guest_random_mac(index,deadline)' in broker
    assert 'mb_guest_default_clear(deadline)||mb_default_route(index,gateway,deadline)' in broker
    full_key = broker.split('static int mb_ct_full_key(',1)[1].split('static int mb_ct_tuple_key(',1)[0]
    assert 'mb_ct_exact_l4(RTA_DATA(info->protocol)' in full_key
    assert 'CTA_PROTO_ICMPV6_ID' in full_key and 'CTA_PROTO_ICMPV6_CODE' in full_key
    endpoint_receipt = broker.split('static int mb_ct_endpoint_receipt(',1)[1].split('struct mb_ct_private_scan {',1)[0]
    assert 'mb_ct_full_key(&f->original,family,1,original)!=1' in endpoint_receipt
    assert 'mb_ct_full_key(&f->reply,family,1,reply)!=1' in endpoint_receipt
    assert 'original->protocol!=reply->protocol' in endpoint_receipt
    assert 'f->selector.have_zone&&(f->original.have_zone||f->reply.have_zone)' in endpoint_receipt
    assert 'f->selector.have_zone&&f->selector.zone' in endpoint_receipt
    assert 'f->original.have_zone&&f->original.zone' in endpoint_receipt
    assert 'f->reply.have_zone&&f->reply.zone' in endpoint_receipt
    assert 'if(t->family!=family||t->ula_prefix||\n           memcmp(original->source,t->address,family==AF_INET?4U:16U))continue;' in endpoint_receipt
    assert 'if(!mb_ct_exact_l4_self_test()||!mb_host_ct_key_self_test()||' in broker
    assert 'mb_ct_scan_rows(ns,AF_INET,retire,mb_ct_private_visit' in broker
    assert 'mb_ct_scan_rows(ns,AF_INET6,retire,mb_ct_private_visit' in broker
    assert 'mb_ct_scan_rows(ns,AF_INET,0,mb_host_ct_visit' in broker
    assert 'mb_ct_scan_rows(ns,AF_INET6,0,mb_host_ct_visit' in broker
    ct_observer = broker.split('static int mb_host_ct_visit(',1)[1].split('static int mb_host_ct_sample(',1)[0]
    assert 'if(del>=0)return -1;' in ct_observer
    assert 'mb_ct_delete_exact(' not in ct_observer
    assert 'row->matches=2' in ct_observer
    assert 'row->id=fields.selector.id' in ct_observer
    assert 'row->zone_direction=' in ct_observer
    assert 'IPS_EXPECTED|IPS_DYING' in ct_observer
    assert 'let after=sampleHostSockets(pool,w.bpf,w.owner.uid,deadline)' in broker
    assert 'if sockets==after:' in broker
    zone_inventory = broker.split('static int mb_host_zone_inventory_visit(',1)[1].split('struct mb_ct_retire_receipt {',1)[0]
    assert 'mb_ct_delete_exact(' not in zone_inventory
    assert 'mb_ct_scan_rows(ns,AF_INET,0,mb_host_zone_inventory_visit' in zone_inventory
    assert 'mb_ct_scan_rows(ns,AF_INET6,0,mb_host_zone_inventory_visit' in zone_inventory
    assert 'mb_host_zone_inventory_self_test()' in broker
    assert 'mb_host_expectations(ns,occupied,0,&refs,deadline)' in zone_inventory
    assert zone_inventory.count('mb_nft_zone_snapshot(ns,occupied,0,NULL,0,') == 2
    assert 'before!=after' in zone_inventory
    writer_scan = broker.split('static int mb_nft_zone_exprs(',1)[1].split('static void mb_ct_zones_in_row(',1)[0]
    assert 'key==NFT_CT_ZONE&&ct[NFTA_CT_SREG]' in writer_scan
    assert '!previous.valid||reg!=previous.reg' in writer_scan
    assert '!strcmp(target,"CT")' in writer_scan
    assert 'req.f.nfgen_family=NFPROTO_UNSPEC' in writer_scan
    assert 'NFT_MSG_GETGEN' in writer_scan and 'NFT_MSG_GETRULE' in writer_scan
    assert 'before!=after' in writer_scan and 'NLM_F_DUMP_INTR' in writer_scan
    assert 'mb_nft_zone_self_test()' in broker
    writer_current = broker.split('static int mb_host_zone_writer_current(',1)[1].split('static int mb_host_zone_absent(',1)[0]
    assert 'mb_nft_zone_snapshot(ns,NULL,zone,table,handle,&generation,deadline)' in writer_current
    assert 'fstat(ns,&pinned)' in writer_current
    assert 'mb_ct_delete_exact(' not in writer_current
    workload_gates = broker.split('proc verifyWorkloadGates(',1)[1].split('proc qualifyWorkloadResourceInventory(',1)[0]
    assert 'hostZoneWriterCurrentRaw(w.directHost.fd,w.directHost.device,w.directHost.inode,' in workload_gates
    expectation = broker.split('static int mb_ct_expect_parse(',1)[1].split('static int mb_host_zone_inventory_visit(',1)[0]
    assert 'CTA_EXPECT_TUPLE|NLA_F_NESTED' in expectation
    assert 'CTA_EXPECT_ZONE,&wire,sizeof wire' in expectation
    assert 'exact&&mb_nla(request.data,sizeof request.data,&used,CTA_EXPECT_ID' in expectation
    assert 'got.id!=wanted->id' in expectation and 'got.master,wanted->master' in expectation
    assert 'error->error==-ENOENT?0:-1' in expectation
    assert 'mb_ct_expect_scan_rows(ns,AF_INET,mb_ct_expect_visit' in expectation
    assert 'mb_ct_expect_scan_rows(ns,AF_INET6,mb_ct_expect_visit' in expectation
    assert 'IPCTNL_MSG_EXP_DELETE' in expectation
    delete_request = expectation.split('static size_t mb_ct_expect_delete_request(',1)[1].split('static int mb_ct_expect_delete_reply(',1)[0]
    assert 'CTA_EXPECT_TUPLE|NLA_F_NESTED' in delete_request
    assert 'CTA_EXPECT_ZONE,&wire,sizeof wire' in delete_request
    assert 'CTA_EXPECT_ID,&e->id,sizeof e->id' in delete_request
    assert 'CTA_EXPECT_MASTER' not in delete_request and 'CTA_EXPECT_HELP_NAME' not in delete_request
    assert 'mb_ct_expect_delete_exact(' not in expectation.split('static int mb_ct_expect_visit(',1)[1]
    assert 'master.original_zone!=scan->target||master.reply_zone' in expectation
    assert 'scan->capture(scan->context,family,h,&e,&master)' in expectation
    assert 'mb_ct_expect_self_test()' in broker
    assert 'mb_ct_master_self_test()' in broker
    assert 'mb_ct_master_selector(request.data,sizeof request.data,&used,CTA_TUPLE_ORIG,master)' in expectation
    assert 'mb_ct_master_selector(request.data,sizeof request.data,&used,CTA_EXPECT_MASTER,master)' in expectation
    assert 'mb_ct_expect_master_link(scan->lookup' in expectation
    assert '!mb_ct_master_same(&master,&again)' in expectation
    assert 'mb_ct_master_tuple_capture(&f->original,&r.original)' in expectation
    assert 'mb_ct_master_tuple_capture(&f->reply,&r.reply)' in expectation
    assert 'mb_ct_master_tuple_same(&a->original,&b->original)' in expectation
    assert 'mb_ct_master_tuple_same(&a->reply,&b->reply)' in expectation
    assert 'mb_ct_master_same(&stable,&a)' in broker
    assert 'mb_ct_master_zone(&candidate)!=zone' in expectation
    assert 'matches!=1' in expectation
    assert 'mb_ct_related_master_visit' in expectation
    assert expectation.count('mb_ct_scan_rows(ns,AF_INET6,0,mb_ct_related_master_visit') == 2
    assert '!refs->related||' not in expectation
    assert expectation.count('mb_ct_reference_zones_same(refs,&scan.observed)') == 2
    assert 'mb_ct_collect_reference_zones(&scan->observed,&fields)' in expectation
    assert 'scan->target&&(scan->retiring?mb_ct_host_zone_retirement_match(&fields,scan->target):' in expectation
    assert 'mb_ct_host_zone_match(&fields,scan->target))<0' in expectation
    assert 'mb_ct_delete_exact(' not in expectation
    host_scan = broker.split('static int mb_host_zone_scan(',1)[1].split('static int mb_host_zone_inventory_self_test(',1)[0]
    assert host_scan.count('mb_host_expectations(ns,NULL,zone,&scan.refs,deadline)') == 2
    assert host_scan.index('mb_ct_retire_seal(') < host_scan.index('mb_ct_expect_retire_apply(')
    assert host_scan.index('mb_ct_expect_retire_seal(') < host_scan.index('mb_ct_expect_retire_apply(')
    assert host_scan.index('mb_ct_expect_retire_apply(') < host_scan.index('mb_host_expectations_mode(ns,NULL,zone,&scan.refs,1,NULL,NULL,deadline)')
    assert host_scan.index('mb_host_expectations_mode(ns,NULL,zone,&scan.refs,1,NULL,NULL,deadline)') < host_scan.index('mb_ct_scan_rows(ns,AF_INET,1,mb_host_zone_visit')
    exact_expect_retire = broker.split('static int mb_ct_expect_retire_apply(',1)[1].split('static int mb_ct_retire_self_test(',1)[0]
    assert exact_expect_retire.index('mb_ct_expect_verify_master(') < exact_expect_retire.index('mb_ct_expect_delete_exact(')
    assert exact_expect_retire.index('mb_ct_expect_master_owned(') < exact_expect_retire.index('mb_ct_expect_delete_exact(')
    assert exact_expect_retire.index('mb_nft_zone_stable(') < exact_expect_retire.index('mb_ct_expect_delete_exact(')
    assert exact_expect_retire.index('mb_ct_expect_lookup(') < exact_expect_retire.index('mb_ct_expect_verify_master(')
    assert exact_expect_retire.index('mb_ct_expect_delete_exact(') < exact_expect_retire.rindex('mb_ct_expect_lookup(')
    assert 'mb_ct_expect_lookup(fd,row->family,++scan.sequence,inventory->zone,&e,0,deadline)!=0' in exact_expect_retire
    assert 'mb_ct_expect_master_link(scan->guard,family,++scan->sequence,NULL,' in broker
    assert 'mb_ct_expect_retire_free(&scan.expectations)' in host_scan
    assert 'if not w.hostZoneRetirementAttempted:' in retiring
    assert 'if not claimed:' in retiring
    assert retiring.index('verifyHostWorkloadNft(w.hostGate') < retiring.index('claimHostZoneRetirement(')
    assert retiring.index('claimHostZoneRetirement(') < retiring.index('w.hostZoneRetirementAttempted=true')
    assert retiring.index('if not claimed:') < retiring.index('hostZoneAbsentRaw(') < retiring.index('hostZoneScanRaw(')
    host_claim = recovery_journal.split('proc claimHostZoneRetirement*(',1)[1].split('proc recoveryOwnerIndex(',1)[0]
    assert 'expectedTable==table and expectedWriter==writer' in host_claim
    assert 'physical.generation==generation and row.owner==owner' in host_claim
    assert host_claim.index('if state.journal.rows[found].hostZoneRetirementAttempted:return false') < host_claim.index('state.journal.rows[found].hostZoneRetirementAttempted=true') < host_claim.index('writeJournal(')
    assert retiring.index('hostZoneAbsentRaw(') < retiring.index('confirmHostConntrackZoneRetired(')
    assert 'return mb_ct_dump_rows(ns,family,0,1,visit,context,deadline);' in broker
    assert '(expectations&&retire)' in broker
    assert 'CTA_EXPECT_NAT_TUPLE' in broker and 'CTA_EXPECT_NAT_DIR' in broker
    assert 'mb_ct_expect_pool_clear(host,pools,deadline)' in broker
    assert 'const struct rtattr *refs[]={e->master,e->tuple,e->nat_tuple};' in expectation
    assert 'if(!target)return 1;' in expectation
    assert 'h->nlmsg_flags=NLM_F_MULTI;' in expectation
    assert 'h->nlmsg_flags=NLM_F_DUMP_INTR;' in expectation
    exact_scan, startup_scan = broker.split('static int mb_ct_endpoints_scan_restricted(',1)[1].split('static int mb_ct_endpoints_scan_policy(',1)
    assert 'return mb_ct_endpoints_scan_restricted(ns,targets,count,retire,startup,NULL,deadline);' in startup_scan.split('static int mb_ct_exact_scan(',1)[0]
    assert 'mb_ct_startup_policy_valid(startup)' in exact_scan
    assert 'mb_ct_startup_row(scan->startup,&original,&reply' in broker
    assert 'mb_ct_startup_self_test()' in broker
    startup = broker.split('proc startPrivateGraph(',1)[1].split('type PrivateSteeringOperation',1)[0]
    assert startup.index('openPrivateStartupHostForward(') < startup.index('startProxyQualification(')
    assert startup.index('observeProxyQualification(') < startup.index('closePrivateStartupFences(') < startup.index('drainPrivateStartupFlows(') < startup.index('startEngine(')
    assert 'w.startupTrafficAttempted=true' in startup and 'w.endpointTrafficAttempted=true' not in startup
    assert startup.index('liveStartupQualificationIntent(') < startup.index('w.startupTrafficAttempted=true') < startup.index('openPrivateStartupHostForward(')
    assert startup.index('verifyPrivateProbeRelayOwner(w,row,deadline)') < startup.index('let evidence=startupRelayEvidence(row)') < startup.index('liveStartupRelayReceipt(') < startup.index('changeStartupRelayNft(w.routed,w.peer.fd,row,true,deadline)')
    assert 'startupRelayEvidence(relay)==evidence' in startup
    assert startup.index('drainPrivateStartupFlows(') < startup.index('liveStartupQualificationRetired(') < startup.index('sealPrivateStartupHostForward(') < startup.index('startEngine(')
    assert 'forwardGateMembershipMatches' in forward_nft
    close_forward = forward_nft.split('proc closeHostForwardNft*(',1)[1].split('proc ',1)[0]
    assert 'verifyDnsNft(b,deadline,cleanup=true)' in close_forward
    assert 'verifyHostForwardNft(' not in close_forward
    assert 'not (o.link.hostIndex in b.forwardOpened)' in close_forward
    assert 'not (o.link.hostIndex in b.forwardStartupOpened)' in close_forward
    assert 'not receipt.startupRetired' in broker
    startup_drain = broker.split('proc drainPrivateStartupFlows(',1)[1].split('proc ',1)[0]
    assert startup.index('w.startupRelayPublicationPending=true') < startup.index('liveStartupRelayReceipt(') < startup.index('w.startupRelayPublicationPending=false') < startup.index('changeStartupRelayNft(w.routed,w.peer.fd,row,true,deadline)')
    assert startup_drain.index('reconcileRetiringStartupRelay(') < startup_drain.index('claimStartupFlowRetirement(store,state.transaction,w.id,w.startupEvidence,false)') < startup_drain.index('startupHostFlowsRaw(')
    assert startup_drain.index('claimStartupFlowRetirement(store,state.transaction,w.id,w.startupEvidence,true)') < startup_drain.index('rnStartupDrain,deadline')
    cold_startup = broker.split('proc recoveryStartupFlows(',1)[1].split('proc ',1)[0]
    assert cold_startup.index('claimStartupFlowRetirement(store,journal.transaction,id,evidence,false)') < cold_startup.index('startupHostFlowsRaw(')
    assert cold_startup.index('claimStartupFlowRetirement(store,journal.transaction,id,evidence,true)') < cold_startup.index('linkCleanupWorkerRaw(')
    assert 'probeRelayPublishRaw(context.receipt,udp,control,cookie,client.cookie,client.port,' in private_proxy
    flow = private_proxy.split('proc flowExchange(',1)[1].split('\nproc ',1)[0]
    assert flow.index('associationClient(flow)') < flow.index('probeRelayPublishRaw(') < flow.index('awaitRelayState(context,control,relayIndex,2,relayReceipt)') < flow.index('discard stepSocksFlowProbe(flow)')
    assert 'awaitRelayState(context,control,relayIndex,4,relayReceipt)' in flow
    assert flow.count('verifySocksFlowCompletion(flow)') == 3
    assert flow.index('if not verifySocksFlowCompletion(flow):return false') < flow.index('if target.channel==channelTcp:\n')
    assert flow.index('connectedTargetCurrent(context,controlReceipt,allowMapped,flow,target,connectCookie) and verifySocksFlowCompletion(flow)') < flow.index('awaitRelayState(context,control,relayIndex,4,relayReceipt)')
    assert flow.index('awaitRelayState(context,control,relayIndex,4,relayReceipt)') < flow.rindex('verifySocksFlowCompletion(flow)')
    await_relay = private_proxy.split('proc awaitRelayState(',1)[1].split('\nproc ',1)[0]
    assert await_relay.index('if row!=expected:return false') < await_relay.index('if state==wanted:return controlIdleRaw(control)==1')
    assert 'proto==17,deadline,identity[],allowMappedV4)' in private_proxy
    assert 'hev-socks5-server rPx -> app-veth-hev-server,' in native_aa
    assert '"/memfd:managed-network-auth{, (deleted)}" rw,' in native_aa
    assert 'profile app-veth-hev-server ' in (SEED / 'hooks/target/etc/apparmor.d/desktop/app-veth.tmpl').read_text()
    assert 'bindStartupProbeBpf(pool,instance.bpfOwners[0],instance.bpfOwners[1])' in private_proxy
    assert startup.index('verifyPrivateProbeRelayOwner(w,row,deadline)') < startup.index('changeStartupRelayNft(w.routed,w.peer.fd,row,true,deadline)') < startup.index('changePrivateProbeRelayBpf(instance,state.pool,index,row,true)') < startup.index('acknowledgePrivateProbeRelay(instance,state.pool,index,row,true)')
    assert 'changePrivateProbeRelayBpf(instance,state.pool,index,row,false)' in startup
    assert 'changeStartupRelayNft(w.routed,-1,row,false,deadline)' in startup
    grant = startup.split('of 1:',1)[1].split('of 3:',1)[0]
    assert grant.index('changePrivateProbeRelayBpf(instance,state.pool,index,row,true)') < grant.rindex('privateStartupBoundary(') < grant.rindex('verifyPrivateProbeRelayOwner(w,row,deadline)') < grant.index('acknowledgePrivateProbeRelay(instance,state.pool,index,row,true)')
    revoke = startup.split('of 3:',1)[1].split('else:reject',1)[0]
    assert revoke.index('changeStartupRelayNft(w.routed,-1,row,false,deadline)') < revoke.index('bpfRevoked and nftRevoked and') < revoke.index('privateStartupBoundary(') < revoke.index('acknowledgePrivateProbeRelay(instance,state.pool,index,row,false)')
    nft_verify = broker.split('proc routedNftOperation(',1)[1].split('\nproc ',1)[0]
    assert 'relay.clientPort,relay.relayPort,relayTtl,liveRelay=relayTtl>0' in nft_verify
    assert 'routedSnapshot(grantReadback,startup,1,false,false,true,40000,40001,5,liveRelay=true)' in broker
    control_projection = bpf.split('proc privateControlProjection(', 1)[1].split('\nproc ', 1)[0]
    assert 'endpoint:epSocks5Control' in control_projection
    assert 'endpoint:epAssociatedRelay' not in control_projection
    assert 'publishStartupProbeRelay*' in bpf and 'revokeStartupProbeRelay*' in bpf
    assert 'bpfIndexAllows(udpTransparent,loopback,fpUdp,53000)' in bpf
    assert 'let graphBatch=privateStartupBatch(candidate,w.selected,projection,graphBase,w.budget,' in broker
    assert 'check(graphBatch==w.routed.batch and' in broker
    assert 'graphBatch.tunnelName==privateTunnelAllocation(w.privateProxy).name' in broker
    assert 'w.routed.tunnel=w.tunnel' in broker
    assert 'result[capMemory]+=privateProbeReceiptMemory' in graph_charge
    assert exact_scan.count('mb_ct_endpoint_expectations_clear(ns,families,&scan,deadline)') == 5
    assert exact_scan.index('mb_ct_retire_seal(') < exact_scan.index('scan.expectCapture=1')
    assert exact_scan.index('mb_ct_expect_retire_seal(') < exact_scan.index('mb_ct_expect_retire_apply(')
    assert exact_scan.index('mb_ct_expect_retire_apply(') < exact_scan.index('mb_ct_endpoint_rows(ns,families,1,&scan,deadline)')
    assert 'scan.expectations.endpoint=1' in exact_scan
    endpoint_expect = broker.split('static int mb_ct_endpoint_expect_visit(',1)[1].split('static int mb_ct_endpoint_expectations_clear(',1)[0]
    assert 'mb_ct_expect_verify_master(&lookup,family,0,&e,&master,deadline)' in endpoint_expect
    assert endpoint_expect.index('mb_ct_expect_master_owned(') < endpoint_expect.index('mb_ct_expect_retire_capture(')
    assert '(e.have_zone&&e.zone)' in endpoint_expect
    assert 'target->probe_ports[0]||target->ula_prefix' in endpoint_expect
    assert '((zone==0)!=(endpoint==1))' in delete_request
    assert exact_scan.index('mb_ct_endpoint_rows(ns,families,0,&scan,deadline)') < exact_scan.index('mb_ct_endpoint_rows(ns,families,1,&scan,deadline)')
    assert exact_scan.index('mb_ct_retire_seal(') < exact_scan.index('mb_ct_endpoint_rows(ns,families,1,&scan,deadline)')
    assert exact_scan.index('mb_ct_endpoint_rows(ns,families,1,&scan,deadline)') < exact_scan.rindex('mb_ct_endpoint_rows(ns,families,0,&scan,deadline)')
    assert 'f->have_master' in endpoint_receipt
    assert 'f->have_helper&&(!retiring||t->probe_ports[0]||' in endpoint_receipt
    assert 'IPS_EXPECTED|IPS_DYING|IPS_OFFLOAD|IPS_HW_OFFLOAD' in endpoint_receipt
    endpoint_visit = broker.split('static int mb_ct_private_visit(',1)[1].split('static int mb_ct_endpoint_expect_visit(',1)[0]
    assert endpoint_visit.index('mb_ct_retire_match(') < endpoint_visit.index('mb_ct_delete_exact(')
    assert endpoint_visit.index('mb_ct_expect_master_link(') < endpoint_visit.index('mb_ct_delete_exact(')
    assert endpoint_visit.index('mb_nft_zone_stable(') < endpoint_visit.index('mb_ct_delete_exact(')
    assert 'if(del<0&&!scan->capture)return -1;' in endpoint_visit
    assert 'mb_ct_endpoint_self_test()' in broker
    assert 'mb_ct_host_zone_match(&fields,scan->zone)' in broker
    assert 'hostZoneLedgerSelfTest()' in broker
    assert 'w.hostZone=reserveHostConntrackZone(state.ledger,w.id,w.owner,candidate,occupied)' in broker
    assert 'hostWorkloadZoneHandle(w.hostGate,w.hostZone)==w.hostZoneRule' in broker
    assert 'w.hostZone,hostWorkloadTable(w.resourceEpoch,w.id).cstring,w.hostZoneRule,' in broker
    assert 'w.hostZone,hostWorkloadTableName.cstring,w.hostZoneRule,deadline)==0' in broker
    assert 'w.hostZone,hostWorkloadTable(state.transaction,w.id).cstring,w.hostZoneRule,' not in broker
    assert '1,addr totals[0],deadline)' in broker
    assert 'w.directHost.inode,w.hostZone,nil,0,deadline)' in broker
    assert 'mb_nft_zone_snapshot(ns,NULL,zone,table,handle,&scan.generation,deadline)' in host_scan
    assert 'mb_nft_zone_stable(scan.guard,++scan.sequence,scan.generation,deadline)' in host_scan
    visitor = broker.split('static int mb_host_zone_visit(',1)[1].split('static int mb_host_zone_scan(',1)[0]
    assert visitor.index('mb_nft_zone_stable(') < visitor.index('mb_ct_delete_exact(')
    assert 'mb_ct_delete_exact(del,family,&fields.selector,seq,deadline)' in broker
    assert 'ct original zone set ' in forward_nft
    assert 'ct reply zone 0 ' in forward_nft
    assert 'hostZonePriority = -300' in forward_nft
    assert 'hostCtSampleRaw(host.fd,host.device,host.inode,' in broker
    assert '"retirement_authority":false' in broker
    assert 'mb_ct_endpoints_scan(host,targets,count,retire,deadline)' in broker
    assert 'mb_ct_endpoints_scan(ns,targets,count,retire,deadline)' in broker
    assert 'claimFlowRetirementAttempt(w.endpointTrafficAttempted,w.applicationFlowRetirementAttempted)' in broker
    assert 'claimFlowRetirementAttempt(receipt.flowTrafficAttempted or receipt.serviceTrafficAttempted,receipt.flowRetirementAttempted)' in broker
    assert 'claimFlowRetirementAttempt(trafficOwned,o.flowRetirementAttempted)' in forward_nft
    assert 'privateRetirementAuthorized=privateHostRetirement' in broker
    assert 'w.privateFlow,pfbEgress' in broker
    assert 'w.privateFlow,pfbHost' in broker
    assert 'w.privateFlow,pfbApplication' in broker
    assert 'retireHostForwardNft(w.forwardGate,w.endpointTrafficAttempted,deadline,' in retiring
    admission = broker.split('proc admitNativeWorkload(',1)[1].split('proc serveNativeWorkload(',1)[0]
    assert admission.index('verifyPrivatePrePayloadFlows(w,deadline)') < admission.index('w.endpointTrafficAttempted=true')
    assert admission.index('livePrivateTrafficIntent(store,state.transaction,w.id,revision,state.ledger,w.claims,ptaPayload,w.privateFlow)') < admission.index('w.endpointTrafficAttempted=true')
    private_release = broker.split('proc releasePrivateServicePath(',1)[1].split('proc releasePrivatePayloadGates(',1)[0]
    assert private_release.index('livePrivateTrafficIntent(') < private_release.index('w.routed.serviceTrafficAttempted=true')
    assert 'verifyPrivateTrafficRetirement(store,state.transaction,w.id,w.selected.generation,' in retiring
    assert 'w.privateFlow=buildPrivateTrafficEvidence(w)' in private_release
    assert 'w.owner,w.claims,attempt,w.privateFlow)' in retiring
    assert 'proc recoveryLivePrivateFlowsAbsent(' in broker
    assert 'proc claimRecoveredPrivateFlowRetirement*(' in activation
    assert 'linkCleanupWorkerRaw(pin.fd,recoveryPrivateFlowOperation,addr c,limit)' in broker
    assert 'proc recoverPrivateHostFlows(' in broker
    assert 'verifyRecoveredHostForward(host,epoch,infrastructure,physical.id' in broker
    assert 'scan->live_host&&!mb_ct_live_host_row' in broker
    assert 'scan->live_host&&matched' in broker
    assert 'mb_ct_endpoints_scan_restricted(ns,targets,count,retire,NULL,&policy,deadline)' in broker
    assert 'recorded_private_live_flows_absent' in broker
    assert admission.index('verifyEmptyForwardEndpoints(w,deadline)') < admission.index('w.endpointTrafficAttempted=true')
    service_inspection = broker.split('static int mb_private_service_flows(',1)[1].split('static int mb_retire_router_flows(',1)[0]
    assert 'mb_ct_service_inspect_visit' in service_inspection
    assert 'mb_ct_endpoint_expectations_clear' in service_inspection
    assert 'mb_ct_delete_exact' not in service_inspection and 'mb_ct_retire_capture' not in service_inspection
    service_visit = broker.split('static int mb_ct_service_inspect_visit(',1)[1].split('static int mb_private_service_flows(',1)[0]
    assert 's->excluded_count' in service_visit and 'mb_ct_endpoint_receipt' in service_visit
    assert 'mb_ct_service_reply_valid' in service_visit and 'del>=0' in service_visit
    assert admission.index('verifyEmptyEndpointNamespace(w,w.application,deadline)') < admission.index('w.endpointTrafficAttempted=true')
    assert admission.index('w.endpointTrafficAttempted=true') < admission.index('operation:woReady')
    assert 'mb_ct_exact_scan(ns,target.family,&target,0,deadline)' in broker
    assert 'owned.hasKey(index) and isOwnedPoolRoute(row,owned[index])' in broker
    assert 'actual == endpoint.index' in broker
    assert 'stageAdminHttpProxy' in (NET / 'managed_network_bootstrap.nim').read_text()
    assert 'retireAdminHttpProxy' in (NET / 'managed_network_bootstrap.nim').read_text()
    browser_resources = resources.split('proc prepareBrowserResources*',1)[1].split('proc expandNamedLayout*',1)[0]
    assert 'projectBrowserPolicy(profile.id,readTrustedFile(' in browser_resources
    assert 'httpSelection' not in browser_resources and 'session.json' not in browser_resources
    assert 'proxyResourcePolicy' not in resources and 'tun2socks.lua' not in resources
    assert 'nativeTransport' not in browser_resources
    owner = (NATIVE / 'application/supervisor.nim').read_text()
    admission = (NATIVE / 'application/sandbox_admission.nim').read_text()
    named = owner.split('proc superviseSandbox(',1)[1].split('proc supervisorSelfTest',1)[0]
    assert 'generation=loadPinnedPolicyGeneration(revision)' not in named
    assert 'owner.plan.generationDigest=generation.digest' not in named
    assert 'proc reacquirePinned(' not in owner
    assert 'owner.reacquirePinned(' not in named
    torrent = (NATIVE / 'application/torrent_session.nim').read_text()
    assert 'let generation=loadPinnedPolicyGeneration(revision)' not in torrent
    assert 'owner.reacquirePinned(lease.address)' not in torrent
    assert 'installerIdentityPath,torrentDropin' not in torrent
    assert 'operation:woTorrentLaunch' in torrent and 'operation:woAttach' in torrent
    assert '[planFd,0.cint,1.cint,2.cint,lock]' in torrent
    assert 'torrentLockCurrent(lock,lockPath.cstring)' in torrent
    assert torrent.index('ready.operation!=woReady') < torrent.index('authorize(blocked[1])')
    assert 'dedicated_torrent_owner_unavailable' not in broker
    assert 'verifyTorrentStorageLock(w.torrentLock,w.peer.uid)' in broker
    assert 'openGenerationTunnelSession(' not in named
    assert 'tunnelWatchDescriptors(tunnel)' not in named
    assert 'closeTunnelSession(tunnel,deadline)' not in named
    assert named.index('receipt.operation!=woReady') < named.index('authorize(blockPipe[1])')
    ipc = (NET / 'managed_network_workload_ipc.nim').read_text()
    assert 'peer.identity==identity and peer.label==label' in ipc
    assert 'peer.groups==admittedGroups' in ipc
    payload_gate = (NATIVE / 'entrypoints/payload_gate.nim').read_text()
    assert 'if args.len<8 or not sealedNamed or args[6] notin ["broker-host","broker-private","broker-isolated","local-isolated"]:' in payload_gate
    assert 'not verifiedWorkloadChannel(brokerChannel)' in payload_gate
    assert 'requireBrokerTorrentSession()' in payload_gate
    assert 'if name.startsWith("DBUS_") or inheritedNetworkProxy(name):reject()' in owner
    ordinary = admission.split("proc admitOrdinaryNamed(", 1)[1].split("proc prepareNamedRendererArguments*", 1)[0]
    assert 'networkFlag notin ["broker-host","broker-private","broker-isolated","local-isolated"]' in ordinary
    assert "proxySession" not in ordinary and "transparent" not in ordinary
    assert 'openGenerationTunnelSession(' not in torrent
    assert 'tunnelWatchDescriptors(tunnel)' not in torrent
    assert 'closeTunnelSession(tunnel,deadline)' not in torrent
    entry = (NATIVE / 'entrypoints/sandbox_supervisor.nim').read_text()
    wrappers = (SEED / 'hooks/target/etc/apparmor.d/desktop/desktop-wrappers.tmpl').read_text()
    assert '--tunnel-worker' not in entry and 'runTunnelWorker' not in entry
    assert 'tunnel-worker' not in wrappers and 'labwc-tun2socks' not in wrappers
    assert 'not verifiedWorkloadChannel(4)' in entry
    assert 'if not brokerOwned and not brokerLaunch and not localOffline:' in entry
    assert not (NET / 'lease.nim').exists()
    for leaf in ('tunnel_boundary.nim', 'tunnel_engine.nim', 'tunnel_session.nim'):
        assert not (NET / leaf).exists()
    for operation in ('preparePrivateTunnel', 'claimPrivateTunnel', 'verifyPrivateTunnel',
                      'retirePrivateTunnel', 'verifyPrivateProbeRelayOwner',
                      'privateStartupBoundary', 'closeWorkloadGates'):
        assert operation + '(' in broker
    assert broker.index('liveStartupRelayReceipt(store,') < broker.index('acknowledgePrivateProbeRelay(instance,')
    waits = (NATIVE / 'core/deadlines.nim').read_text()
    assert "installer_native_wait_fd_cancel" in waits
    assert waits.index("if(p[i].revents)return -1;") < waits.index("if (!(p[0].revents & events)")
    assert "return installer_native_wait_fd_cancel(fd,events,deadline,NULL,0);" in waits
    assert 'proc nativeDnsReady(' in ctl
    assert 'nativeDnsReadinessSelfTest()' in ctl
    assert 'monotonicMillis()+int64(maxAdminReloadMs)' in ctl
    assert 'deadlineAfter(maxAdminReloadMs)' not in ctl
    for field in ('workload_listener_qualified', 'infrastructure_qualified',
                  'workload_inventory_qualified', 'active_revision_current',
                  'service_readiness_checked', 'recorded_active_generation',
                  'active_dns_generation', 'tcp_authorized', 'udp_authorized'):
        assert field in ctl
    assert 'loadPinnedPolicyGeneration' not in ctl and 'installedDnsReceipt' not in ctl
    assert 'import managed_network_policy' not in ctl
    root_action = (SEED / 'hooks/target/usr/local/libexec/desktop/labwc-system-action-root').read_text()
    namespace_action = root_action.split('show_network_namespace() {', 1)[1].split('\n}', 1)[0]
    policy_action = root_action.split('show_network_policy() {', 1)[1].split('\n}', 1)[0]
    assert 'managed-networkctl status' in namespace_action
    assert 'ip -brief link show type veth' not in namespace_action
    assert 'managed-networkctl status' in policy_action and 'managed-networkctl dns-status' in policy_action
    assert 'app-veth.json' not in policy_action and '|| true' not in policy_action
    assert 'ip -4 route show table main' in root_action and 'ip -6 route show table main' in root_action
    wrapper_policy = (SEED / 'hooks/target/etc/apparmor.d/desktop/desktop-wrappers.tmpl').read_text()
    action_profile = wrapper_policy.split('profile labwc-system-action-root ', 1)[1].split('\n}', 1)[0]
    assert 'managed-networkctl mrix,' in action_profile
    assert '/labwc/managed-network/admin.sock rw,' in action_profile
    assert 'workload.sock' not in action_profile
    assert 'requestAdmin(AdminRequest' in ctl
    assert 'loadPinnedDeploymentCandidate(revision)' in ctl
    assert 'SO_PEERCRED' in admin and 'MSG_TRUNC|MSG_CTRUNC' in admin
    assert 'ma_admin_same' in admin and 'adminProtocolSelfTest()' in ctl
    assert 'publish-http-acl' not in ctl and 'dnsRollback' not in ctl
    assert 'writeJournal' not in ctl and 'atomicWriteRaw' not in ctl
    firstboot = (SEED / 'scripts/firstboot/04-validation.sh.tmpl').read_text()
    network_check = firstboot.split('validate_managed_network() (', 1)[1].split('\n)', 1)[0]
    # Firstboot accepts only the native service executable and requires
    # its actual admin protocol; a legacy executable must not qualify.
    native_path = '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/managed-veth-broker'
    assert f'path={native_path} ; argv[]={native_path} ; ' in network_check
    assert 'systemctl show --property=ExecStart --value app-veth.service' in network_check
    assert 'app-veth --check-config' not in network_check
    assert 'dnsmasq-app-veth.service' not in network_check
    assert "app-veth.service has an unrecognized main executable" in network_check
    assert network_check.index('systemctl is-active --quiet app-veth.service') < network_check.index('managed-networkctl verify || return')
    assert network_check.index('managed-networkctl verify || return') < network_check.index('managed-networkctl verify-native-dns')
    assert 'check_command managed-network-policy-and-dns validate_managed_network' in firstboot
    assert 'verify-installed-dns' not in firstboot
    assert 'managed-network-validate --check' not in firstboot
    # Untranslated generated ULA sources never imply public IPv6
    # reachability. Shared projection and independent H/E checks agree.
    fw_source = (NET / 'managed_network_firewall.nim').read_text()
    gen_source = (NET / 'managed_network_generation.nim').read_text()
    nft_source = (NET / 'managed_network_dns_nft.nim').read_text()
    listener_bpf = (NET / 'managed_network_cgroup.bpf.c').read_text()
    assert 'return dns_listener_packet(skb,o,family,proto,local,address,' in listener_bpf
    assert 'skb->family!=family||skb->local_port!=bpf_ntohs(local_port)' in listener_bpf
    assert 'proto==IPPROTO_UDP&&connected' in listener_bpf
    assert 'result.addRule(chain,"ct status dnat ","jump",dnsLeaseChain(i,inbound))' in nft_source
    assert 'result.addRule(chain,"ct status expected ","drop")' in nft_source
    assert 'ct status dnat ct direction reply ct state established ct status confirmed' in nft_source
    broker_source = (NET / 'managed_veth_broker.nim').read_text()
    assert 'nativeUlaOnly*: bool' in fw_source
    assert 'not nativeUlaDestination(prefix)' in fw_source
    assert 'scoped.nativeUlaOnly=selected.transport.topology.kind' in gen_source
    assert 'check(nativeUlaDestination(cell.remote)' in gen_source
    assert 'check(v4 or o.ipv6Nat or o.delegatedIpv6 or nativeUlaDestination(cell.remote)' in nft_source
    assert 'configured IPv6 masquerade requires a qualified global-scope uplink source' in nft_source
    assert 'forwarded_ipv6_source_mode' in broker_source
    assert 'native_ula_private_only' in broker_source
    # Recovery never adopts a name-only object or clears incomplete
    # durable resource receipts. Independent revocation and population
    # waits precede any exact BPF link retirement.
    recovery = broker_source.split('proc fenceSurvivingActivation(', 1)[1].split('proc runSchema2Broker(', 1)[0]
    assert recovery.index('revokeRecoveredHostTable(') < recovery.index('terminateServiceCgroup(')
    assert recovery.index('revokeRecoveryPrivateTables(') < recovery.index('terminateServiceCgroup(')
    assert recovery.index('terminateServiceCgroup(') < recovery.index('awaitServiceCgroupEmpty(')
    assert recovery.index('awaitServiceCgroupEmpty(') < recovery.index('recoveryPhaseDeadline(deadline,2),true)')
    assert 'recovery.phase==apRecovery' in recovery
    assert 'finishBootstrapRetirement(' not in recovery
    assert 'leaves.add((target.reservation,target.generation,claim,leaf))' in recovery
    recovery_bpf = broker_source.split('proc revokeRecoveryBpf(',1)[1].split('proc recordedRecoveryBpfAbsent(',1)[0]
    assert 'owner.generation!=target.generation' in recovery_bpf
    assert recovery_bpf.index('if ambiguous or matched<0') < recovery_bpf.index('retireRecoveredBpfLink(')
    assert 'pool.maps,limit' in recovery_bpf
    assert recovery_bpf.index('duplicateLinks.incl(id)') < recovery_bpf.index('claim.objectId in duplicateLinks')
    assert recovery_bpf.index('claim.objectId in duplicateLinks') < recovery_bpf.index('retireRecoveredBpfLink(')
    pool_receipts = broker_source.split('proc recoverBpfPoolReceipts(',1)[1].split('proc revokeRecoveryBpf(',1)[0]
    assert 'slot in mapSlots' in pool_receipts and 'slot in programSlots' in pool_receipts
    assert 'mapSlots.incl(slot)' in pool_receipts and 'programSlots.incl(slot)' in pool_receipts
    assert 'recoveryPhaseDeadline(populationDeadline,max(1,pendingLeaves))' in recovery
    assert 'awaitServiceCgroupEmpty(owner.leaf,limit)' in recovery
    recovery_ns = broker_source.split('proc recoveryNamespaceLeafMatches(',1)[1].split('proc revokeRecoveryPrivateTables(',1)[0]
    assert 'owner.generation!=target.generation' in recovery_ns
    assert 'recoverServiceNamespace(owner.leaf,claim.device,claim.objectId,pinLimit)' in recovery_ns
    assert 'result.add((target.reservation,target.generation,claim,pin))' in recovery_ns
    recovery_tables = broker_source.split('proc revokeRecoveryPrivateTables(',1)[1].split('proc recoveryLinkDevicesAbsent(',1)[0]
    assert 'other.generation!=target.generation' in recovery_tables
    assert 'ns.generation!=target.generation' in recovery_tables
    assert recovery_tables.index('if ambiguous or matched<0') < recovery_tables.index('revokeRecoveredPrivateTable(')
    recovery_links = broker_source.split('proc recoveryLinkDevicesAbsent(',1)[1].split('proc recoveryHostZonesEmpty(',1)[0]
    assert 'ns.generation!=target.generation' in recovery_links
    zone_recovery = broker_source.split('proc recoveryHostZonesEmpty(', 1)[1].split('proc fenceSurvivingActivation(', 1)[0]
    assert 'hostZoneAbsentRaw(' in zone_recovery and 'recoveredHostTableState(' in zone_recovery
    assert zone_recovery.index('claimRecoveredHostZoneRetirement(') < zone_recovery.index('hostZoneScanRaw(')
    assert 'if retireWriters and recoveryOwnerJournalCurrent(store,journal)' in zone_recovery
    assert 'liveHostZoneTrafficIntent(store,state.transaction,w.id,revision,state.ledger,w.claims)' in broker_source
    assert 'row.hostZoneTrafficAttempted or row.hostZoneRetirementAttempted' in activation
    assert 'recoveryHostZoneWriterRaw(' in zone_recovery
    assert 'cbool(retireWriters)' in zone_recovery
    assert zone_recovery.index('duplicateZones.incl(zone)') < zone_recovery.index('uint16(value) in duplicateZones')
    assert zone_recovery.index('duplicateOwners.incl(ownerKey)') < zone_recovery.index('ownerKey in duplicateOwners')
    assert zone_recovery.index('ownerKey in duplicateOwners') < zone_recovery.index('recoveryHostZoneWriterRaw(')
    assert 'result.bpfLinksDetached and result.bpfObjectsAbsent' in recovery
    assert recovery.index('recordedRecoveryBpfAbsent(') < recovery.index('recoveryHostZonesEmpty(')
    assert 'recorded_host_zone_writers_absent' in broker_source
    writer_recovery = broker_source.split('static int mb_recovery_host_zone_writer(',1)[1].split('static int mb_ct_master_self_test(',1)[0]
    assert writer_recovery.index('mb_host_zone_absent(') < writer_recovery.index('mb_nft_zone_delete_exact(')
    assert writer_recovery.index('mb_nft_zone_delete_exact(') < writer_recovery.rindex('mb_host_zone_absent(')
    assert 'after!=generation||again!=present' in writer_recovery
    assert 'present||mb_host_zone_absent(ns,device,inode,zone,NULL,0,deadline)' in writer_recovery
    assert 'mb_ct_delete_exact(' not in writer_recovery
    writer_delete = broker_source.split('static size_t mb_nft_zone_delete_batch(',1)[1].split('static int mb_nft_zone_self_test(',1)[0]
    assert 'NFNL_BATCH_GENID,&wiregen,sizeof wiregen' in writer_delete
    assert 'NFTA_RULE_HANDLE,&wirehandle,sizeof wirehandle' in writer_delete
    assert 'NFNL_MSG_BATCH_BEGIN' in writer_delete and 'NFNL_MSG_BATCH_END' in writer_delete
    assert 'mb_nft_zone_delete_self_test()' in broker_source
    bpf_recovery = (NET / 'managed_network_bpf_loader.c').read_text()
    drain = bpf_recovery.split('static int mn_recovery_drained(', 1)[1].split('int mn_bpf_recovery_gate(', 1)[0]
    assert 'cap.live||mn_socket_fault(cap.fault,&o)' in drain
    assert 'mn_bpf_socket_scope_state(&p,id,o.scope,deadline)!=0' in drain
    assert 'bpf_map_delete_elem' not in drain and 'bpf_map_update_elem' not in drain
    assert 'mn_recovery_drained(cg,device,id,map_ids,deadline)' in bpf_recovery
    assert 'not closed.cacheUncertain' in nft_source
    cache_recovery = nft_source.split('proc recoveredCacheRetirable(',1)[1].split('proc closeDnsNft*(',1)[0]
    assert 'observed.flowtables.getOrDefault("forward_cache")==cache' in cache_recovery
    assert 'not observed.cacheUncertain' in cache_recovery
    assert 'elif recoveredCacheRetirable(closed,routed,cache):' in cache_recovery
    assert 'elif result.gates and routed' not in cache_recovery
    assert 'recoveryNftDeadline(deadline,3)' in cache_recovery
    assert 'result.gates=result.gates and after.chains==closed.chains' in cache_recovery
    assert 'recoveryPrivateNftSelfTest()' in nft_source
    link_recovery = broker_source.split('static int mb_recovery_link_probe(', 1)[1].split('/* The same native nftables', 1)[0]
    assert 'RTM_GETLINK' in link_recovery and 'NLM_F_DUMP' in link_recovery
    assert 'mb_recovery_link_match(name,alias,index,birth_mac,birth_group,\n                q->index!=0,kind,found,info->ifi_flags)' in link_recovery
    assert 'mb_recovery_link_match_self_test()' in broker_source
    assert 'RTM_DELLINK' not in link_recovery and 'RTM_SETLINK' not in link_recovery
    # Pass-5 hardening invariants: single-lookup BPF owner+cap, watchdog & flap recovery,
    # leak-free LuaJIT heap key arenas, and Nim 2.4 ARC RAII destructors (never closing borrowed pins).
    assert 'static __always_inline const struct mn_owner *owner_with_cap(' in kernel
    assert '"WATCHDOG=1"' in broker and 'mb_watchdog_interval_ms' in broker
    assert 'maybeNotifyWatchdog(watchdogMs, nextWatchdogAt)' in broker
    assert 'var readyQueries:array[4,int]' in broker
    assert 'candidate.transport.lifecycle.maxAttempts' in broker
    assert 'PrivateRouterPinObj' in broker and 'if r.network.fd >= 3:' in broker
    assert 'KEY_ARENA_LIMIT' in evaluator and 'e.source_keys' in evaluator and 'e.json_keys' in evaluator
    assert 'lua_rawget(' in evaluator and 'lua_getfield(' not in evaluator and 'lua_atpanic(' in evaluator
    alloc_body = evaluator.split('static void *bounded_allocator(', 1)[1].split('\n}\n', 1)[0]
    assert alloc_body.index('if (!new_size)') < alloc_body.index('if (budget->aborted) return NULL;')
    assert 'CredentialPairObj* = object' in proxy_config and 'secretReleaseRaw(' in proxy_config
    assert 'PrivateProxyOwnerObj* = object' in private_proxy and 'probeReceiptCloseRaw(' in private_proxy
    assert 'ActivationStoreObj* = object' in activation
    resolved_destroy = resolved_source.split('proc `=destroy`*(o: ResolvedOwnerObj)', 1)[1].split('\nproc ', 1)[0]
    assert 'o.host.fd' not in resolved_destroy
    assert 'not o.prepared and not o.quarantined and not o.ownerInserted' in bpf
    assert 'p.handle != nil and p.owners.len == 0' in bpf

def main():
    path = Path(__file__)
    source_text = path.read_text(encoding='utf-8')
    lines = source_text.splitlines()
    tree = ast.parse(source_text, filename=str(path))
    fn = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == '_checks')
    ns = dict(globals())
    failures = []
    failed_vars = set()
    for stmt in fn.body:
        mod = ast.Module(body=[stmt], type_ignores=[])
        ast.fix_missing_locations(mod)
        try:
            exec(compile(mod, str(path), 'exec'), ns)
        except Exception as exc:
            if isinstance(exc, NameError) and getattr(exc, 'name', None) in failed_vars:
                continue
            if isinstance(stmt, ast.Assign):
                for target in stmt.targets:
                    for node in ast.walk(target):
                        if isinstance(node, ast.Name):
                            failed_vars.add(node.id)
            snippet = lines[stmt.lineno - 1].strip() if 1 <= stmt.lineno <= len(lines) else ''
            detail = f'{type(exc).__name__}: {exc}' if str(exc) else type(exc).__name__
            failures.append(f'  line {stmt.lineno}: {detail}\n    {snippet}')
    if failures:
        print(f'FAIL: {len(failures)} check(s) failed in {path.name}:', file=sys.stderr)
        for item in failures:
            print(item, file=sys.stderr)
        raise SystemExit(1)
    print('PASS: retained legacy consumer contracts, schema-2 native broker boundary and source-level owner adapters')

if __name__ == '__main__':
    main()
