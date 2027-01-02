## Broker-owned, generation-bound private SOCKS5/HEV instance.
## The caller must own the E namespace, authenticated service accounts,
## control/test endpoint inventory and closed independent gates. The
## typed native service owner pins the selected vendor binary at launch.
## The private owner stages its
## exact journaled service leaves; it never opens an admission gate.
import std/[net, posix, sets]
import sha256_identity
import managed_network_transport, managed_network_firewall, managed_network_proxy
import managed_network_generation, managed_network_service_owner, native_deadlines
import managed_network_veth_tuning, managed_network_activation, managed_network_bpf

type
  ProxyInstancePhase* = enum piReserved,piProxyStarting,piProxyProbing,
    piEnginesStarting,piAwaitingPath,piRetiring,piRetired,piQuarantined
  PrivateAccountRole* = enum parProxy,parProbe,parTproxy,parTunnel
  PrivateServiceAccounts* = array[PrivateAccountRole,tuple[uid,gid:uint32]]
  PrivateServiceAllocations* = object
    proxy*,probe*:ServiceAllocation
    engines*:seq[ServiceAllocation]
  PrivateServiceIdentity = object
    cgroup:ServicePin
    uid,gid:uint32
  PrivateServiceSlot = object
    role,tag:string
    account:PrivateAccountRole
  ProbeRelayReceipt* {.bycopy.} = object
    clientCookie*,relayCookie*:uint64
    clientPort*,relayPort*:uint16
    reserved:uint32
    control*:PrivateControlReceipt
  ProxyProbeContext = object
    pair:CredentialPair
    receipt:ptr uint64
    driver:ProxyDriver
    service:ProxyService
    firewall:FirewallCatalog
    proxyCgroup,probeCgroup:uint64
    proxyUid,probeUid:uint32
    targets:seq[ProxyTestTarget]
    startupPorts:array[2,uint16]
    deadline:int64
    initialDelayMs,maximumDelayMs,maxAttempts:int
  LiveRelayAssociation* = object
    token*:uint32
    engineIndex*:int
    clientCookie*,relayCookie*,controlCookie*:uint64
    clientPort*,relayPort*,controlClientPort*,controlServicePort*:uint16
    family*:uint32
    active*:bool
  PrivateProxyOwnerObj* = object
    phase*:ProxyInstancePhase
    reservation*:ReservationId
    generation*:string
    sharing*:SharingKind
    instanceKey*:string
    liveRelays*:seq[LiveRelayAssociation]
    nextRelayToken:uint32
    owner:ResourceOwner
    transaction:string
    parent,network:ServicePin
    accounts:PrivateServiceAccounts
    slots:seq[PrivateServiceSlot]
    leaves:seq[ServiceCgroup]
    leavesStaged:bool
    bpfOwners:seq[BpfOwnerReceipt]
    bpfCharge:ResourceBudget
    bpfStaged:bool
    catalog:ProxyCatalog
    qualificationPolicy:string
    firewall:FirewallCatalog
    acl:ProxyAcl
    plane:DataPlanePlan
    ingressBatch:TproxyBatch
    tunnelAllocation:TunnelAllocation
    tunnelPrelaunchTag:string
    tunnelLaunchAttempted:bool
    effectiveMtu:int
    proxyAllocation,probeAllocation:ServiceAllocation
    engineAllocations:seq[ServiceAllocation]
    graphCharge:ResourceBudget
    proxy,probe:ServiceProcess
    engines:seq[ServiceProcess]
    cgroups:HashSet[uint64]
    pair:CredentialPair
    probeReceipt:ptr uint64
    probeNotify,probeAck:cint
    qualifiedProxyCookie:uint64
    probeRelays:seq[ProbeRelayReceipt]
    targets:seq[ProxyTestTarget]
    deadline:int64
    maxConfig:int
    initialDelayMs,maximumDelayMs,maxAttempts:int
    ipv4Ready,ipv6Ready:bool
    egressMark:uint32
    proxyIdentity:PrivateServiceIdentity
    probeIdentity:PrivateServiceIdentity
    engineIdentities:seq[PrivateServiceIdentity]
  PrivateProxyOwner* = ref PrivateProxyOwnerObj

const privateProbeReceiptMemory=4096'i64
static:doAssert sizeof(ProbeRelayReceipt)==56

const privateAccountNames*:array[PrivateAccountRole,string]=[
  "labwc-mn-proxy","labwc-mn-probe","labwc-mn-tproxy","labwc-mn-tunnel"]

proc privateServiceLayout(transaction:string; reservation:ReservationId;
                          plane:DataPlanePlan):seq[PrivateServiceSlot] =
  check(plane.privateProxy and plane.processes.len in 1..2046,
    "proxy.owner","invalid private service graph")
  result.add(PrivateServiceSlot(role:"private-proxy",tag:serviceCgroupTag(transaction,reservation,srProxy,0),
    account:parProxy))
  result.add(PrivateServiceSlot(role:"private-probe",tag:serviceCgroupTag(transaction,reservation,srProxy,1),
    account:parProbe))
  for i,engine in plane.processes:
    check(engine.backend.driver in {dkTproxy,dkTunnel},"proxy.owner","invalid engine role")
    let role=if engine.backend.driver==dkTproxy:srTproxy else:srTunnel
    result.add(PrivateServiceSlot(role:"private-engine-" & $i,
      tag:serviceCgroupTag(transaction,reservation,role,i),
      account:(if role==srTproxy:parTproxy else:parTunnel)))

proc privateServiceIntents*(transaction:string; reservation:ReservationId;
                            parent:ServicePin; plane:DataPlanePlan;
                            hooks:array[maxKernelHooks,bool]):seq[ResourceClaim] =
  check(parent.fd>=3 and parent.inode!=0 and parent.device!=0,
    "proxy.owner","missing private service parent")
  for i,slot in privateServiceLayout(transaction,reservation,plane):
    result.add(ResourceClaim(kind:ckCgroup,role:slot.role,tag:slot.tag,
      scope:parent.inode,device:parent.device))
    for hook,enabled in hooks:
      if enabled:result.add(ResourceClaim(kind:ckBpfLink,role:slot.role,
        tag:"hook-" & $hook,device:parent.device))
    # The qualification worker is reaped before live release. Its
    # empty leaf is retained; do not journal a PIDFD that must vanish.
    if i!=1:result.add(ResourceClaim(kind:ckService,role:slot.role,tag:"leader"))

proc validPrivateAccounts(accounts:PrivateServiceAccounts; payloadUid:uint32):bool =
  if payloadUid==0:return false
  var uids,gids=initHashSet[uint32]()
  for account in accounts:
    if account.uid==0 or account.gid==0 or account.uid==payloadUid or
        account.uid in uids or account.gid in gids:return false
    uids.incl(account.uid);gids.incl(account.gid)
  true

{.emit: """
#include <arpa/inet.h>
#include <errno.h>
#include <linux/inet_diag.h>
#include <linux/netlink.h>
#include <poll.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/mman.h>
#include <sys/timerfd.h>
#include <sys/eventfd.h>
#include <time.h>
#include <unistd.h>

/* One transient shared word, inherited only by the confined native
 * probe. No descriptor, credential bytes, path or service access.
 * The broker consumes it only after exact pidfd reap and empty leaf
 * verification. A pass without a nonzero listener identity is invalid. */
/* A single shared page, charged once in the private graph. Non-secret
 * socket/tuple receipts only. The probe publishes a UDP association
 * before its first datagram, so even a failed probe retains retirement
 * evidence. No fresh selector may be inferred after worker death. */
struct mp_control_receipt {
    uint64_t client_cookie,accepted_cookie,listener_cookie;
    uint16_t client_port,service_port;
    uint32_t reserved;
};
_Static_assert(sizeof(struct mp_control_receipt)==32,"control receipt ABI");
struct mp_relay_row {
    uint64_t client_cookie,relay_cookie;
    uint16_t client_port,relay_port;
    uint32_t ready;
    struct mp_control_receipt control;
};
struct mp_probe_receipt {
    uint64_t listener;
    struct mp_relay_row relays[2];
};
_Static_assert(sizeof(struct mp_relay_row)==56,"probe relay ABI");
_Static_assert(sizeof(struct mp_probe_receipt)<=4096,"probe receipt page");
static uint64_t *mp_probe_receipt_open(void) {
    void *p=mmap(NULL,sizeof(struct mp_probe_receipt),PROT_READ|PROT_WRITE,
                 MAP_SHARED|MAP_ANONYMOUS,-1,0);
    return p==MAP_FAILED?NULL:(uint64_t *)p;
}
static int mp_relay_valid(const struct mp_relay_row *r) {
    if(!r||!r->client_port||!r->relay_port||r->client_port==r->relay_port||
       r->ready||r->control.reserved||!r->control.client_port||!r->control.service_port||
       r->control.client_port==r->control.service_port)return 0;
    const uint64_t ids[]={r->client_cookie,r->relay_cookie,r->control.client_cookie,
                         r->control.accepted_cookie,r->control.listener_cookie};
    for(unsigned i=0;i<5;++i) {
        if(!ids[i]||ids[i]==UINT64_MAX)return 0;
        for(unsigned j=0;j<i;++j)if(ids[i]==ids[j])return 0;
    }
    return 1;
}
static int mp_relay_record(struct mp_probe_receipt *p,const struct mp_relay_row *row) {
    if(!p||!mp_relay_valid(row))return -1;
    for(unsigned i=0;i<2;++i) {
        struct mp_relay_row *out=&p->relays[i];
        if(__atomic_load_n(&out->ready,__ATOMIC_ACQUIRE)) {
            /* Each startup lane owns a different planned client socket.
             * Reject socket identity reuse across roles, and reversed
             * tuples: conntrack would identify the latter as one flow.
             * A retired relay port may be reused by a new relay cookie. */
            const uint64_t old_ids[]={out->client_cookie,out->relay_cookie,
                out->control.client_cookie,out->control.accepted_cookie};
            const uint64_t new_ids[]={row->client_cookie,row->relay_cookie,
                row->control.client_cookie,row->control.accepted_cookie};
            for(unsigned a=0;a<4;++a)for(unsigned b=0;b<4;++b)
                if(old_ids[a]==new_ids[b])return -1;
            if(out->control.listener_cookie!=row->control.listener_cookie||
               out->control.service_port!=row->control.service_port||
               out->client_port==row->client_port||
               (out->client_port==row->relay_port&&out->relay_port==row->client_port))return -1;
            continue;
        }
        /* Only the trusted, single-threaded callback writes the page.
         * A killed writer with ready==0 has not sent any datagram. */
        out->client_cookie=row->client_cookie;out->relay_cookie=row->relay_cookie;
        out->client_port=row->client_port;out->relay_port=row->relay_port;
        out->control=row->control;
        __atomic_store_n(&out->ready,1,__ATOMIC_RELEASE);
        return (int)i;
    }
    return -1;
}
/* The control FD is borrowed from the completed authentication exchange.
 * Neither a namespace cookie nor a numeric TCP port is a socket identity. */
static int mp_control_fd(int fd,uint64_t ns,unsigned service,uint64_t *cookie,uint16_t *port) {
#if defined(SO_COOKIE) && defined(SO_NETNS_COOKIE) && defined(SO_PROTOCOL)
    if(fd<3||!ns||!service||service>65535||!cookie||!port)return -1;
    struct sockaddr_in local={0},peer={0};
    socklen_t len=sizeof local;
    if(getsockname(fd,(struct sockaddr *)&local,&len)||len!=sizeof local||
       local.sin_family!=AF_INET||local.sin_addr.s_addr!=htonl(INADDR_LOOPBACK)||
       !local.sin_port||(*port&&*port!=ntohs(local.sin_port)))return -1;
    len=sizeof peer;
    if(getpeername(fd,(struct sockaddr *)&peer,&len)||len!=sizeof peer||
       peer.sin_family!=AF_INET||peer.sin_addr.s_addr!=htonl(INADDR_LOOPBACK)||
       ntohs(peer.sin_port)!=service)return -1;
    uint64_t observed=0;
    len=sizeof observed;
    if(getsockopt(fd,SOL_SOCKET,SO_NETNS_COOKIE,&observed,&len)||len!=sizeof observed||observed!=ns)return -1;
    len=sizeof observed;
    if(getsockopt(fd,SOL_SOCKET,SO_COOKIE,&observed,&len)||len!=sizeof observed||
       !observed||observed==UINT64_MAX||(*cookie&&*cookie!=observed))return -1;
    int type=0,protocol=0,error=0;
    len=sizeof type;
    if(getsockopt(fd,SOL_SOCKET,SO_TYPE,&type,&len)||len!=sizeof type||type!=SOCK_STREAM)return -1;
    len=sizeof protocol;
    if(getsockopt(fd,SOL_SOCKET,SO_PROTOCOL,&protocol,&len)||len!=sizeof protocol||protocol!=IPPROTO_TCP)return -1;
    len=sizeof error;
    if(getsockopt(fd,SOL_SOCKET,SO_ERROR,&error,&len)||len!=sizeof error||error)return -1;
    *cookie=observed;*port=ntohs(local.sin_port);
    return 0;
#else
    (void)fd;(void)ns;(void)service;(void)cookie;(void)port;return -1;
#endif
}
static int mp_probe_relay_publish(uint64_t *p,int fd,int control_fd,uint64_t ns,
                                  uint64_t expected_client,uint16_t expected_port,
                                  unsigned relay,uint64_t cookie,const void *control_data) {
#if defined(SO_COOKIE) && defined(SO_NETNS_COOKIE) && defined(SO_PROTOCOL)
    const struct mp_control_receipt *control=control_data;
    if(!p||fd<3||fd==control_fd||!ns||!expected_client||!expected_port||!relay||relay>65535||
       !cookie||!control||!control->client_cookie||!control->client_port)return -1;
    uint64_t control_cookie=control->client_cookie;
    uint16_t control_port=control->client_port;
    if(mp_control_fd(control_fd,ns,control->service_port,&control_cookie,&control_port))return -1;
    struct sockaddr_in local={0},peer={0};
    socklen_t len=sizeof local;
    if(getsockname(fd,(struct sockaddr *)&local,&len)||len!=sizeof local||
       local.sin_family!=AF_INET||local.sin_addr.s_addr!=htonl(INADDR_LOOPBACK)||
       ntohs(local.sin_port)!=expected_port)return -1;
    len=sizeof peer;
    if(!getpeername(fd,(struct sockaddr *)&peer,&len)||errno!=ENOTCONN)return -1;
    uint64_t observed=0,client=0;
    len=sizeof observed;
    if(getsockopt(fd,SOL_SOCKET,SO_NETNS_COOKIE,&observed,&len)||len!=sizeof observed||observed!=ns)return -1;
    len=sizeof client;
    if(getsockopt(fd,SOL_SOCKET,SO_COOKIE,&client,&len)||len!=sizeof client||
       client!=expected_client)return -1;
    int type=0,protocol=0;
    len=sizeof type;
    if(getsockopt(fd,SOL_SOCKET,SO_TYPE,&type,&len)||len!=sizeof type||type!=SOCK_DGRAM)return -1;
    len=sizeof protocol;
    if(getsockopt(fd,SOL_SOCKET,SO_PROTOCOL,&protocol,&len)||len!=sizeof protocol||protocol!=IPPROTO_UDP)return -1;
    struct mp_relay_row row={.client_cookie=client,.relay_cookie=cookie,
        .client_port=ntohs(local.sin_port),.relay_port=(uint16_t)relay,.control=*control};
    return mp_relay_record((struct mp_probe_receipt *)p,&row);
#else
    (void)p;(void)fd;(void)control_fd;(void)ns;(void)expected_client;(void)expected_port;
    (void)relay;(void)cookie;(void)control_data;return -1;
#endif
}
static int mp_probe_relay_read(const uint64_t *p,unsigned index,void *output) {
    struct mp_relay_row *out=output;
    if(!p||index>=2||!out)return -1;
    const struct mp_relay_row *row=&((const struct mp_probe_receipt *)p)->relays[index];
    uint32_t ready=__atomic_load_n(&row->ready,__ATOMIC_ACQUIRE);
    if(!ready)return 0;
    if(ready>4)return -1;
    /* The tuple fields are immutable after publication. Do not copy
     * the concurrently mutable phase word as a non-atomic read. */
    *out=(struct mp_relay_row){.client_cookie=row->client_cookie,.relay_cookie=row->relay_cookie,
       .client_port=row->client_port,.relay_port=row->relay_port,.control=row->control};
    return mp_relay_valid(out)?(int)ready:-1;
}
/* Requested -> kernel verified -> finished -> kernel revoked.
 * The broker owns 1->2 and 3->4; the confined worker owns 2->3. */
static int mp_probe_relay_transition(uint64_t *p,unsigned index,unsigned before,unsigned after) {
    if(!p||index>=2||before<1||before>3||after!=before+1)return -1;
    struct mp_relay_row *row=&((struct mp_probe_receipt *)p)->relays[index];
    uint32_t expected=before;
    return __atomic_compare_exchange_n(&row->ready,&expected,after,0,
               __ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE)?0:-1;
}
static int mp_probe_receipt_publish(uint64_t *p,uint64_t cookie) {
    uint64_t expected=0;
    return p&&cookie&&__atomic_compare_exchange_n(p,&expected,cookie,0,
               __ATOMIC_RELEASE,__ATOMIC_RELAXED)?0:-1;
}
static uint64_t mp_probe_receipt_read(const uint64_t *p) {
    return p?__atomic_load_n(p,__ATOMIC_ACQUIRE):0;
}
static int mp_probe_receipt_close(uint64_t *p) {
    return p?munmap(p,sizeof(struct mp_probe_receipt)):-1;
}
static int mp_probe_receipt_selftest(void) {
    struct mp_probe_receipt receipt={0};
    struct mp_relay_row row={.client_cookie=1,.relay_cookie=2,.client_port=49100,.relay_port=49200,
        .control={.client_cookie=5,.accepted_cookie=6,.listener_cookie=7,.client_port=49300,.service_port=1080}},out={0};
    struct mp_relay_row second={.client_cookie=3,.relay_cookie=4,.client_port=49101,.relay_port=49201,
        .control={.client_cookie=8,.accepted_cookie=9,.listener_cookie=7,.client_port=49301,.service_port=1080}};
    struct mp_relay_row collision=second;
    if(mp_relay_record(&receipt,&row)!=0)return 0;
    collision.client_cookie=row.relay_cookie;
    if(mp_relay_record(&receipt,&collision)!=-1)return 0;
    collision=second;collision.relay_cookie=row.client_cookie;
    if(mp_relay_record(&receipt,&collision)!=-1)return 0;
    collision=second;collision.client_port=row.client_port;
    if(mp_relay_record(&receipt,&collision)!=-1)return 0;
    collision=second;collision.control.accepted_cookie=row.control.client_cookie;
    if(mp_relay_record(&receipt,&collision)!=-1)return 0;
    collision=second;collision.control.listener_cookie=10;
    if(mp_relay_record(&receipt,&collision)!=-1)return 0;
    collision=second;collision.client_port=row.relay_port;collision.relay_port=row.client_port;
    if(mp_relay_record(&receipt,&collision)!=-1)return 0;
    if(mp_relay_record(&receipt,&second)!=1||
       mp_probe_relay_read(&receipt.listener,1,&out)!=1||memcmp(&out,&second,sizeof second))return 0;
    memset(&receipt,0,sizeof receipt);
    memset(&out,0,sizeof out);
    return !mp_probe_receipt_read(&receipt.listener)&&
        mp_probe_receipt_publish(&receipt.listener,0)==-1&&
        !mp_probe_receipt_publish(&receipt.listener,42)&&
        mp_probe_receipt_read(&receipt.listener)==42&&
        mp_probe_receipt_publish(&receipt.listener,43)==-1&&
        mp_probe_receipt_read(&receipt.listener)==42&&
        mp_probe_relay_read(&receipt.listener,0,&out)==0&&
        !mp_relay_record(&receipt,&row)&&
        mp_probe_relay_read(&receipt.listener,0,&out)==1&&!memcmp(&row,&out,sizeof row)&&
        mp_relay_record(&receipt,&row)==-1&&
        mp_probe_relay_transition(&receipt.listener,0,1,3)==-1&&
        !mp_probe_relay_transition(&receipt.listener,0,1,2)&&
        mp_probe_relay_transition(&receipt.listener,0,1,2)==-1&&
        mp_probe_relay_read(&receipt.listener,0,&out)==2&&
        !mp_probe_relay_transition(&receipt.listener,0,2,3)&&
        !mp_probe_relay_transition(&receipt.listener,0,3,4)&&
        mp_probe_relay_read(&receipt.listener,0,&out)==4&&
        mp_probe_relay_read(&receipt.listener,1,&out)==0;
}

static int64_t mp_now(void) {
    struct timespec t;
    if(clock_gettime(CLOCK_MONOTONIC,&t))return -1;
    return (int64_t)t.tv_sec*1000+t.tv_nsec/1000000;
}
static int mp_wait(int fd,short events,int control,int64_t deadline) {
    if(fd<3||fd==control)return -1;
    struct pollfd f[2]={{fd,events,0},{control,POLLIN|POLLRDHUP,0}};
    for(;;) {
        int64_t now=mp_now();
        if(now<0||now>=deadline)return -1;
        int64_t left=deadline-now;
        int n=poll(f,control>=3?2:1,left>2147483647?2147483647:(int)left);
        if(n<0&&errno==EINTR)continue;
        if(n<=0||(f[0].revents&(POLLERR|POLLNVAL))||
           (control>=3&&f[1].revents))return -1;
        /* Negative SOCKS authentication may send a final reply and FIN
         * together. Allow readable bytes; recv still rejects early EOF. */
        return (f[0].revents&events)?0:-1;
    }
}
/* Exact numeric outbound CONNECT ownership. The authenticated SOCKS
 * reply's BND tuple is only a candidate until it matches the original
 * destination and an established socket in the proxy's service leaf.
 * Reuse the bounded diagnostic receiver used by the control owner;
 * no worker process, durable socket reference or new map is needed. */
typedef int (*mp_diag_visit)(const struct inet_diag_msg *,const void *,unsigned,void *);
extern int mn_host_diag_visit(unsigned,unsigned,int64_t,mp_diag_visit,void *);
struct mp_tcp_owner {
    unsigned family,seen;
    int match_source;
    uint16_t src_port,dst_port;
    uint32_t uid;
    uint64_t cg,cookie;
    unsigned char src[16],dst[16];
};
static int mp_tcp_address(const uint32_t row[4],unsigned family,
                          const unsigned char expected[16],unsigned expected_family) {
    if(family==AF_INET)
        return expected_family==AF_INET&&!memcmp(row,expected,4)&&!row[1]&&!row[2]&&!row[3];
    if(family!=AF_INET6)return 0;
    if(expected_family==AF_INET6)return !memcmp(row,expected,16);
    const unsigned char mapped[12]={0,0,0,0,0,0,0,0,0,0,255,255};
    return !memcmp(row,mapped,12)&&!memcmp((const unsigned char *)row+12,expected,4);
}
static int mp_tcp_owner_row(const struct inet_diag_msg *d,const void *attrs,
                            unsigned bytes,void *context) {
    struct mp_tcp_owner *p=context;
    if(ntohs(d->id.idiag_dport)!=p->dst_port||
       !mp_tcp_address(d->id.idiag_dst,d->idiag_family,p->dst,p->family))return 0;
    if(p->match_source) {
        if(ntohs(d->id.idiag_sport)!=p->src_port||
           !mp_tcp_address(d->id.idiag_src,d->idiag_family,p->src,p->family))return 0;
    } else if(!d->id.idiag_sport)return 0;
    if(p->seen||d->idiag_state!=1||!d->idiag_inode||d->idiag_uid!=p->uid||
       d->id.idiag_if)return -1;
    const unsigned char *pos=attrs;
    uint64_t cg=0;
    unsigned cgroup=0,options=0,mark=0;
    while(bytes) {
        if(bytes<sizeof(struct nlattr))return -1;
        const struct nlattr *a=(const struct nlattr *)pos;
        unsigned n=a->nla_len,aligned=NLA_ALIGN(n);
        if(n<NLA_HDRLEN||aligned>bytes)return -1;
        switch(a->nla_type&NLA_TYPE_MASK) {
        case INET_DIAG_CGROUP_ID:
            if(cgroup++||n!=NLA_HDRLEN+sizeof cg)return -1;
            memcpy(&cg,pos+NLA_HDRLEN,sizeof cg);
            break;
        case INET_DIAG_SOCKOPT: {
            struct inet_diag_sockopt opt;
            if(options++||n<NLA_HDRLEN+sizeof opt)return -1;
            memcpy(&opt,pos+NLA_HDRLEN,sizeof opt);
            /* IP_BIND_ADDRESS_NO_PORT is a legitimate outbound
             * connect optimization, not a passive listener receipt. */
            if(opt.transparent||opt.freebind||opt.hdrincl)return -1;
            break;
        }
        case INET_DIAG_MARK: {
            uint32_t value=0;
            if(mark++||n!=NLA_HDRLEN+sizeof value)return -1;
            memcpy(&value,pos+NLA_HDRLEN,sizeof value);
            if(value)return -1;
            break;
        }
        default:break;
        }
        pos+=aligned;bytes-=aligned;
    }
    uint64_t cookie=(uint64_t)d->id.idiag_cookie[0]|
                    ((uint64_t)d->id.idiag_cookie[1]<<32);
    if(cgroup!=1||cg!=p->cg||options!=1||!cookie||cookie==UINT64_MAX||
       (p->cookie&&p->cookie!=cookie))return -1;
    p->cookie=cookie;p->seen=1;
    return 0;
}
static int mp_tcp_connected(const char *source,unsigned sport,const char *target,
                            unsigned dport,uint32_t uid,uint64_t cg,int64_t deadline,
                            uint64_t *cookie) {
    if(!source||!target||!sport||sport>65535||!dport||dport>65535||
       !uid||!cg||!cookie||mp_now()<0||mp_now()>=deadline)return -1;
    struct mp_tcp_owner p={.match_source=1,.src_port=(uint16_t)sport,.dst_port=(uint16_t)dport,
                           .uid=uid,.cg=cg,.cookie=*cookie};
    if(inet_pton(AF_INET,source,p.src)==1&&inet_pton(AF_INET,target,p.dst)==1)p.family=AF_INET;
    else if(inet_pton(AF_INET6,source,p.src)==1&&inet_pton(AF_INET6,target,p.dst)==1)p.family=AF_INET6;
    else return -1;
    /* Include mapped IPv4 sockets as the same lane. Duplicates,
     * ambiguous families or missing attributes fail closed. */
    if((p.family==AF_INET&&mn_host_diag_visit(AF_INET,IPPROTO_TCP,deadline,mp_tcp_owner_row,&p))||
       mn_host_diag_visit(AF_INET6,IPPROTO_TCP,deadline,mp_tcp_owner_row,&p)||
       p.seen!=1||mp_now()<0||mp_now()>=deadline)return -1;
    *cookie=p.cookie;
    return 0;
}
/* Fallback strictly for hev-socks5-server when CONNECT reply returns RFC 1928
 * unspecified BND (0.0.0.0:0 / :::0). Requires a unique ESTABLISHED socket to
 * exact target:dport owned by proxy uid+cgroup with persistent cookie. */
static int mp_tcp_connected_by_owner(const char *target,unsigned dport,
                                     uint32_t uid,uint64_t cg,int64_t deadline,
                                     uint64_t *cookie) {
    if(!target||!dport||dport>65535||!uid||!cg||!cookie||
       mp_now()<0||mp_now()>=deadline)return -1;
    struct mp_tcp_owner p={.match_source=0,.dst_port=(uint16_t)dport,
                           .uid=uid,.cg=cg,.cookie=*cookie};
    if(inet_pton(AF_INET,target,p.dst)==1)p.family=AF_INET;
    else if(inet_pton(AF_INET6,target,p.dst)==1)p.family=AF_INET6;
    else return -1;
    if((p.family==AF_INET&&mn_host_diag_visit(AF_INET,IPPROTO_TCP,deadline,mp_tcp_owner_row,&p))||
       mn_host_diag_visit(AF_INET6,IPPROTO_TCP,deadline,mp_tcp_owner_row,&p)||
       p.seen!=1||mp_now()<0||mp_now()>=deadline)return -1;
    *cookie=p.cookie;
    return 0;
}
static int mp_tcp_owner_selftest(void) {
    struct mp_tcp_owner p={.family=AF_INET,.match_source=1,.src_port=49153,.dst_port=443,.uid=101,.cg=22};
    struct inet_diag_msg d={.idiag_family=AF_INET,.idiag_state=1,.idiag_uid=101,.idiag_inode=10};
    if(inet_pton(AF_INET,"10.0.0.2",p.src)!=1||inet_pton(AF_INET,"192.0.2.1",p.dst)!=1)return 0;
    memcpy(d.id.idiag_src,p.src,4);memcpy(d.id.idiag_dst,p.dst,4);
    d.id.idiag_sport=htons(p.src_port);d.id.idiag_dport=htons(p.dst_port);
    d.id.idiag_cookie[0]=42;
    union {struct nlattr align;unsigned char data[NLA_ALIGN(NLA_HDRLEN+sizeof(uint64_t))+
            NLA_ALIGN(NLA_HDRLEN+sizeof(struct inet_diag_sockopt))];} attrs={0};
    struct nlattr *a=(struct nlattr *)attrs.data;
    a->nla_len=NLA_HDRLEN+sizeof p.cg;a->nla_type=INET_DIAG_CGROUP_ID;
    memcpy(attrs.data+NLA_HDRLEN,&p.cg,sizeof p.cg);
    a=(struct nlattr *)(attrs.data+NLA_ALIGN(a->nla_len));
    a->nla_len=NLA_HDRLEN+sizeof(struct inet_diag_sockopt);a->nla_type=INET_DIAG_SOCKOPT;
    if(mp_tcp_owner_row(&d,attrs.data,sizeof attrs.data,&p)||p.seen!=1||p.cookie!=42||
       mp_tcp_owner_row(&d,attrs.data,sizeof attrs.data,&p)!=-1)return 0;
    p.seen=0;d.id.idiag_cookie[0]=43;
    if(mp_tcp_owner_row(&d,attrs.data,sizeof attrs.data,&p)!=-1)return 0;
    d.id.idiag_cookie[0]=42;d.idiag_uid=100;
    if(mp_tcp_owner_row(&d,attrs.data,sizeof attrs.data,&p)!=-1)return 0;
    d.idiag_uid=101;d.idiag_state=8;
    if(mp_tcp_owner_row(&d,attrs.data,sizeof attrs.data,&p)!=-1)return 0;
    d.idiag_state=1;d.idiag_family=AF_INET6;
    memset(d.id.idiag_src,0,sizeof d.id.idiag_src);
    memset(d.id.idiag_dst,0,sizeof d.id.idiag_dst);
    d.id.idiag_src[2]=d.id.idiag_dst[2]=htonl(0x0000ffff);
    memcpy(&d.id.idiag_src[3],p.src,4);memcpy(&d.id.idiag_dst[3],p.dst,4);
    if(mp_tcp_owner_row(&d,attrs.data,sizeof attrs.data,&p)||p.seen!=1||p.cookie!=42)return 0;
    p.seen=0;p.match_source=0;p.src_port=0;
    return !mp_tcp_owner_row(&d,attrs.data,sizeof attrs.data,&p)&&p.seen==1&&p.cookie==42;
}
static int mp_connect(unsigned port,int64_t deadline,uint64_t *cookie) {
    if(!cookie||!port||port>65535)return -1;
    int fd=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,IPPROTO_TCP);
    if(fd<3){if(fd>=0)close(fd);return -1;}
    struct sockaddr_in a={.sin_family=AF_INET,.sin_port=htons(port),
      .sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
    int rc=connect(fd,(struct sockaddr *)&a,sizeof a);
    if(rc&&(errno!=EINPROGRESS||mp_wait(fd,POLLOUT,-1,deadline)))goto fail;
    int error=0;socklen_t size=sizeof error;
    if(getsockopt(fd,SOL_SOCKET,SO_ERROR,&error,&size)||size!=sizeof error||error)goto fail;
    size=sizeof *cookie;
    if(getsockopt(fd,SOL_SOCKET,SO_NETNS_COOKIE,cookie,&size)||
       size!=sizeof *cookie||!*cookie)goto fail;
    return fd;
fail:close(fd);return -1;
}
static int mp_udp(unsigned port) {
    if(port<1024||port>65535)return -1;
    int fd=socket(AF_INET,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,IPPROTO_UDP);
    if(fd<3){if(fd>=0)close(fd);return -1;}
    struct sockaddr_in a={.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_LOOPBACK),
      .sin_port=htons((uint16_t)port)};
    if(bind(fd,(struct sockaddr *)&a,sizeof a)){close(fd);return -1;}
    return fd;
}
/* Notifications carry no authorization data. The receipt's atomic
 * transition remains authoritative, and every grant still requires
 * the independently reconciled nft and BPF fences. */
static int mp_event_open(void) {
    int fd=eventfd(0,EFD_CLOEXEC|EFD_NONBLOCK);
    if(fd>=0&&fd<3){close(fd);return -1;}
    return fd;
}
static int mp_event_signal(int fd) {
    uint64_t one=1;
    ssize_t n;
    if(fd<3)return -1;
    do {n=write(fd,&one,sizeof one);}while(n<0&&errno==EINTR);
    return n==sizeof one?0:-1;
}
static int mp_event_drain(int fd) {
    uint64_t count=0;
    ssize_t n;
    if(fd<3)return -1;
    do {n=read(fd,&count,sizeof count);}while(n<0&&errno==EINTR);
    return (n==sizeof count&&count)||(n<0&&errno==EAGAIN)?0:-1;
}
static int mp_control_idle(int fd) {
    struct pollfd watched={fd,POLLIN|POLLRDHUP,0};
    int n;
    if(fd<3)return 0;
    do {n=poll(&watched,1,0);}while(n<0&&errno==EINTR);
    return n==0;
}
static int mp_startup_delay(int ms,int64_t deadline) {
    int64_t now=mp_now();
    if(ms<=0||now<0||now>=deadline)return -1;
    int64_t wake=now+ms;
    if(wake>=deadline)return -1;
    int fd=timerfd_create(CLOCK_MONOTONIC,TFD_CLOEXEC|TFD_NONBLOCK);
    if(fd<0)return -1;
    struct itimerspec when={.it_value={wake/1000,(wake%1000)*1000000}};
    int rc=-1;
    if(!timerfd_settime(fd,TFD_TIMER_ABSTIME,&when,NULL)&&!mp_wait(fd,POLLIN,-1,deadline)){
        uint64_t ticks=0;
        ssize_t n;
        do {n=read(fd,&ticks,sizeof ticks);}while(n<0&&errno==EINTR);
        if(n==(ssize_t)sizeof ticks&&ticks==1)rc=0;
    }
    close(fd);return rc;
}
""".}
proc waitRaw(fd:cint; events:cshort; control:cint; deadline:int64):cint
  {.importc:"mp_wait",nodecl.}
proc tcpConnectedRaw(source:cstring; sourcePort:cuint; target:cstring; targetPort:cuint;
                     uid:uint32; cg:uint64; deadline:int64; cookie:ptr uint64):cint
  {.importc:"mp_tcp_connected",nodecl.}
proc tcpConnectedByOwnerRaw(target:cstring; targetPort:cuint;
                            uid:uint32; cg:uint64; deadline:int64; cookie:ptr uint64):cint
  {.importc:"mp_tcp_connected_by_owner",nodecl.}
proc tcpOwnerSelfTestRaw():cint {.importc:"mp_tcp_owner_selftest",nodecl.}
proc connectRaw(port:cuint; deadline:int64; cookie:ptr uint64):cint
  {.importc:"mp_connect",nodecl.}
proc udpRaw(port:cuint):cint {.importc:"mp_udp",nodecl.}
proc ownedSocketRaw(proto,port:cuint; uid:uint32; cg:uint64; deadline:int64;
                    identity:ptr uint64; allowMappedV4 = false):cint =
  if identity==nil:return -1
  # UDP must use the exact unconnected-socket mode; the listener
  # verifier explicitly rejects UDP with unconnected=false.
  inspectIpv4ServiceSocket("127.0.0.1",proto,port,uid,cg,proto==17,deadline,identity[],allowMappedV4)
proc eventOpenRaw():cint {.importc:"mp_event_open",nodecl.}
proc eventSignalRaw(fd:cint):cint {.importc:"mp_event_signal",nodecl.}
proc eventDrainRaw(fd:cint):cint {.importc:"mp_event_drain",nodecl.}
proc controlIdleRaw(fd:cint):cint {.importc:"mp_control_idle",nodecl.}
proc startupDelayRaw(ms:cint; deadline:int64):cint {.importc:"mp_startup_delay",nodecl.}
proc probeReceiptOpenRaw():ptr uint64 {.importc:"mp_probe_receipt_open",nodecl.}
proc probeReceiptPublishRaw(receipt:ptr uint64; cookie:uint64):cint
  {.importc:"mp_probe_receipt_publish",nodecl.}
proc probeReceiptReadRaw(receipt:ptr uint64):uint64 {.importc:"mp_probe_receipt_read",nodecl.}
proc probeReceiptCloseRaw(receipt:ptr uint64):cint {.importc:"mp_probe_receipt_close",nodecl.}
proc probeReceiptSelfTestRaw():cint {.importc:"mp_probe_receipt_selftest",nodecl.}
proc controlFdRaw(fd:cint; ns:uint64; service:cuint; cookie:ptr uint64; port:ptr uint16):cint
  {.importc:"mp_control_fd",nodecl.}
proc probeRelayPublishRaw(receipt:ptr uint64; fd,controlFd:cint; ns,clientCookie:uint64;
                          clientPort:uint16; relay:cuint; cookie:uint64;
                          control:ptr PrivateControlReceipt):cint
  {.importc:"mp_probe_relay_publish",nodecl.}
proc probeRelayReadRaw(receipt:ptr uint64; index:cuint; row:ptr ProbeRelayReceipt):cint
  {.importc:"mp_probe_relay_read",nodecl.}

proc probeRelayTransitionRaw(receipt:ptr uint64; index,before,after:cuint):cint
  {.importc:"mp_probe_relay_transition",nodecl.}

proc `=copy`*(dest: var PrivateProxyOwnerObj; src: PrivateProxyOwnerObj)
  {.error: "private proxy owners are non-copyable".}
proc `=destroy`*(p: PrivateProxyOwnerObj) {.raises: [].} =
  # Release ONLY exclusively owned probe resources; NEVER close borrowed parent/network pins!
  if p.probeReceipt != nil:
    discard probeReceiptCloseRaw(p.probeReceipt)
  if p.probeNotify >= 3:
    discard posix.close(p.probeNotify)
  if p.probeAck >= 3:
    discard posix.close(p.probeAck)
  `=destroy`(p.generation)
  `=destroy`(p.instanceKey)
  `=destroy`(p.liveRelays)
  `=destroy`((unsafeAddr p.owner)[])
  `=destroy`(p.transaction)
  `=destroy`(p.slots)
  `=destroy`(p.leaves)
  `=destroy`(p.bpfOwners)
  `=destroy`((unsafeAddr p.catalog)[])
  `=destroy`(p.qualificationPolicy)
  `=destroy`((unsafeAddr p.firewall)[])
  `=destroy`((unsafeAddr p.acl)[])
  `=destroy`((unsafeAddr p.plane)[])
  `=destroy`((unsafeAddr p.ingressBatch)[])
  `=destroy`((unsafeAddr p.tunnelAllocation)[])
  `=destroy`(p.tunnelPrelaunchTag)
  `=destroy`((unsafeAddr p.proxyAllocation)[])
  `=destroy`((unsafeAddr p.probeAllocation)[])
  `=destroy`(p.engineAllocations)
  `=destroy`(p.proxy)
  `=destroy`(p.probe)
  `=destroy`(p.engines)
  `=destroy`((unsafeAddr p.cgroups)[])
  `=destroy`(p.pair)
  `=destroy`(p.probeRelays)
  `=destroy`(p.targets)
  `=destroy`(p.engineIdentities)

proc releaseProxyProbeReceipt(instance:PrivateProxyOwner):bool =
  if instance.probeReceipt==nil:return true
  # Called only after the one-shot worker is reaped or its leaf retired.
  # Preserve already published relay identities across a failed probe.
  var relays:seq[ProbeRelayReceipt]
  var absent=false
  for i in 0..<2:
    var row:ProbeRelayReceipt
    case probeRelayReadRaw(instance.probeReceipt,cuint(i),addr row)
    of 0:absent=true
    of 1..4:
      if absent:return false
      relays.add(row)
    else:return false
  if probeReceiptCloseRaw(instance.probeReceipt)!=0:return false
  instance.probeRelays=relays
  instance.probeReceipt=nil
  # The worker is gone; neither transient eventfd survives activation.
  for fd in [instance.probeNotify,instance.probeAck]:
    if fd>=3:discard posix.close(fd)
  instance.probeNotify= -1
  instance.probeAck= -1
  true

proc privateProbeRelays*(instance:PrivateProxyOwner):seq[ProbeRelayReceipt] =
  check(instance!=nil and instance.probeReceipt==nil and instance.phase in
    {piEnginesStarting,piAwaitingPath,piRetired},"proxy.probe","probe retirement receipt unavailable")
  instance.probeRelays

proc admitLiveRelayAssociation*(instance:PrivateProxyOwner; pool:BpfPool;
                                engineIndex:int; clientCookie,relayCookie,controlCookie:uint64;
                                clientPort,relayPort,controlClientPort,controlServicePort:uint16;
                                family:uint32; maxAssociations:int):uint32 =
  ## Authenticate and publish one live HEV <-> 3proxy UDP association.
  ## Returns the nonzero association token on success, 0 on denial.
  if instance==nil or pool==nil or not instance.bpfStaged or
      engineIndex<0 or engineIndex>=instance.engines.len or
      instance.bpfOwners.len<2+instance.engines.len:return 0
  var activeCount=0
  for row in instance.liveRelays:
    if row.active:
      inc activeCount
      if row.clientCookie==clientCookie or row.relayCookie==relayCookie:return 0
  if activeCount>=maxAssociations:return 0
  if instance.nextRelayToken>=maxLiveRelayToken:return 0
  inc instance.nextRelayToken
  let token=instance.nextRelayToken
  let proxyBpf=instance.bpfOwners[0]
  let engineBpf=instance.bpfOwners[2+engineIndex]
  if not publishLiveRelay(pool,proxyBpf,engineBpf,clientCookie,relayCookie,controlCookie,
      clientPort,relayPort,token):return 0
  instance.liveRelays.add(LiveRelayAssociation(token:token,engineIndex:engineIndex,
    clientCookie:clientCookie,relayCookie:relayCookie,controlCookie:controlCookie,
    clientPort:clientPort,relayPort:relayPort,controlClientPort:controlClientPort,
    controlServicePort:controlServicePort,family:family,active:true))
  token

proc revokeLiveRelayAssociation*(instance:PrivateProxyOwner; pool:BpfPool; token:uint32):bool =
  if instance==nil or pool==nil or token==0 or instance.bpfOwners.len<2:return false
  for row in instance.liveRelays.mitems:
    if row.token==token and row.active:
      row.active=false
      if row.engineIndex>=0 and 2+row.engineIndex<instance.bpfOwners.len:
        discard revokeLiveRelay(pool,instance.bpfOwners[0],instance.bpfOwners[2+row.engineIndex],
          row.clientCookie,row.relayCookie,row.clientPort,row.relayPort,row.token)
      return true
  false

proc revokeAllLiveRelayAssociations*(instance:PrivateProxyOwner; pool:BpfPool) =
  if instance==nil or pool==nil:return
  for row in instance.liveRelays.mitems:
    if row.active:
      row.active=false
      if row.engineIndex>=0 and 2+row.engineIndex<instance.bpfOwners.len:
        discard revokeLiveRelay(pool,instance.bpfOwners[0],instance.bpfOwners[2+row.engineIndex],
          row.clientCookie,row.relayCookie,row.clientPort,row.relayPort,row.token)

proc targetCoverage(targets:openArray[ProxyTestTarget]; acl:ProxyAcl;
                    channels:set[ChannelKind]; ipv4,ipv6:bool) =
  check(targets.len in 1..4 and (ipv4 or ipv6),"proxy.probe","incomplete test endpoints")
  var seen:array[ChannelKind,array[IpAddressFamily,bool]]
  for t in targets:
    let family=t.address.family
    check(t.channel in {channelTcp,channelUdp} and t.channel in channels and
      (if family==IpAddressFamily.IPv4:ipv4 else:ipv6) and
      not seen[t.channel][family] and t.port in 1..65535 and
      proxyAclAllows(acl,t.address,(if t.channel==channelTcp:fpTcp else:fpUdp),t.port),
      "proxy.probe","unauthorized or duplicate test endpoint")
    seen[t.channel][family]=true
  for channel in channels:
    check((not ipv4 or seen[channel][IpAddressFamily.IPv4]) and
      (not ipv6 or seen[channel][IpAddressFamily.IPv6]),
      "proxy.probe","selected family/channel has no authorized test endpoint")

proc startupClientPortPlan(plane:DataPlanePlan; controlPort:int;
                           targets:openArray[ProxyTestTarget]):array[2,uint16] =
  # Fixed within a fresh private E, not a global port allocation.
  # Avoid every immutable engine/control listener. A later bind
  # collision fails closed; never silently choose another port.
  check(controlPort in 1..65535,"proxy.probe","invalid control port")
  var used=initHashSet[int]()
  used.incl(controlPort)
  for engine in plane.processes:
    if engine.listenerPort!=0:used.incl(engine.listenerPort)
  var next=65535
  var count=0
  for target in targets:
    if target.channel!=channelUdp:continue
    check(count<result.len,"proxy.probe","too many startup UDP lanes")
    while next>=1024 and next in used:dec next
    check(next>=1024,"proxy.probe","startup client port capacity exhausted")
    result[count]=uint16(next)
    used.incl(next)
    inc count
    dec next

proc authExchange(fd:cint; cookie:uint64; context:ProxyProbeContext;
                  kind:AuthProbeKind; auth:var AuthProbe):bool =
  if kind==apkWrongPassword:
    # Prefer the same permitted TCP operation that will be positively
    # exercised below. An UDP-only selection must not invent TCP access.
    if context.targets.len==0:return false
    var target=context.targets[0]
    for row in context.targets:
      if row.channel==channelTcp:
        target=row
        break
    auth=beginAuthProbe(fd,cookie,context.service,context.pair,kind,context.deadline,
      target.address,target.port,target.channel==channelUdp)
  else:
    auth=beginAuthProbe(fd,cookie,context.service,context.pair,kind,context.deadline)
  var remaining = 512
  while remaining > 0:
    dec remaining
    case probeResult(auth)
    of aprPassed:return true
    of aprFailed:return false
    of aprNeedRead,aprNeedWrite:
      let events=if probeResult(auth)==aprNeedRead:POLLIN else:POLLOUT
      if waitRaw(fd,cshort(events),-1,context.deadline)!=0:return false
      discard stepAuthProbe(auth)
  false

proc awaitRelayState(context:ProxyProbeContext; control,index:cint; wanted:cint;
                     expected:ProbeRelayReceipt):bool =
  # One bounded startup handshake; the worker has no inherited BPF or
  # nft descriptor and cannot self-authorize. Its absolute deadline is
  # also enforced in the kernel grant.
  if index notin 0..1 or (wanted != 2.cint and wanted != 4.cint):return false
  while remainingMillis(context.deadline)>0:
    var row:ProbeRelayReceipt
    let state=probeRelayReadRaw(context.receipt,cuint(index),addr row)
    if row!=expected:return false
    if state==wanted:return controlIdleRaw(control)==1
    # The worker owns only the two fixed notification descriptors (3/4).
    # Wait for the coordinator or control death, never a periodic timer.
    if state!=wanted-1 or waitRaw(4,cshort(POLLIN),control,context.deadline)!=0 or
        eventDrainRaw(4)!=0:return false
  false

proc controlCurrent(context:ProxyProbeContext; controlReceipt:PrivateControlReceipt;
                    allowMapped:bool):bool =
  result=false
  var observed=controlReceipt
  result=inspectPrivateControlPair(context.probeUid,context.probeCgroup,
    context.proxyUid,context.proxyCgroup,context.deadline,observed,allowMapped) and
    observed==controlReceipt

proc connectedTargetCurrent(context:ProxyProbeContext; controlReceipt:PrivateControlReceipt;
                            allowMapped:bool; flow:SocksFlowProbe; target:ProxyTestTarget;
                            connectCookie:var uint64):bool =
  result=false
  if not controlCurrent(context,controlReceipt,allowMapped): return
  var observed=connectCookie
  if connectBoundUnspecified(flow):
    if tcpConnectedByOwnerRaw(($target.address).cstring,cuint(target.port),
        context.proxyUid,context.proxyCgroup,context.deadline,addr observed)!=0:
      return
  else:
    let bound=connectBoundEndpoint(flow)
    if bound.port==0 or bound.address.family!=target.address.family: return
    if tcpConnectedRaw(($bound.address).cstring,cuint(bound.port),($target.address).cstring,
        cuint(target.port),context.proxyUid,context.proxyCgroup,context.deadline,addr observed)!=0:
      return
  if observed==0'u64 or observed==controlReceipt.listenerCookie or
      observed==controlReceipt.clientCookie or observed==controlReceipt.acceptedCookie or
      not controlCurrent(context,controlReceipt,allowMapped): return
  connectCookie=observed
  result=true

proc flowExchange(control:cint; cookie,listenerCookie:uint64; context:ProxyProbeContext;
                  target:ProxyTestTarget; clientPort:uint16):bool =
  if (target.channel==channelUdp)!=(clientPort!=0):return false
  var auth:AuthProbe
  if not authExchange(control,cookie,context,apkCorrect,auth):
    cancel(auth)
    return false
  # The positive authentication must belong to a live, exact accepted
  # socket of the already qualified listener. Retain the control pair
  # throughout UDP authorization; it is not inferred from a relay port.
  let allowMapped = context.driver == pdHevServer
  var controlReceipt=PrivateControlReceipt(listenerCookie:listenerCookie,
    servicePort:uint16(context.service.port))
  if controlFdRaw(control,cookie,cuint(context.service.port),addr controlReceipt.clientCookie,
      addr controlReceipt.clientPort)!=0 or
      not inspectPrivateControlPair(context.probeUid,context.probeCgroup,
        context.proxyUid,context.proxyCgroup,context.deadline,controlReceipt,allowMapped):
    cancel(auth)
    return false
  let udp=if target.channel==channelUdp:udpRaw(cuint(clientPort)) else: -1.cint
  defer:
    if udp>=3:discard posix.close(udp)
    cancel(auth)
  if target.channel==channelUdp and udp<3:return false
  var flow=beginSocksFlowProbe(auth,
    (if target.channel==channelTcp:sfConnect else:sfAssociate),
    target.address,target.port,udp,driver=context.driver)
  defer:cancel(flow)
  var verifiedPort=0
  var relayCookie,connectCookie:uint64

  var relayReceipt:ProbeRelayReceipt
  var relayIndex= -1.cint
  defer:
    if relayIndex>=0 and probeRelayTransitionRaw(context.receipt,cuint(relayIndex),2,3)==0:
      discard eventSignalRaw(3)
  var remaining = 512
  while remaining > 0:
    dec remaining
    case flowResult(flow)
    of sfrPassed:
      if not verifySocksFlowCompletion(flow):return false
      if target.channel==channelTcp:
        return connectCookie!=0 and connectedTargetCurrent(context,controlReceipt,allowMapped,flow,target,connectCookie) and verifySocksFlowCompletion(flow)
      if verifiedPort==0 or relayIndex<0 or not controlCurrent(context,controlReceipt,allowMapped) or
          ownedSocketRaw(17,cuint(verifiedPort),
          context.proxyUid,context.proxyCgroup,context.deadline,addr relayCookie,allowMapped)!=0:return false
      if probeRelayTransitionRaw(context.receipt,cuint(relayIndex),2,3)!=0 or eventSignalRaw(3)!=0:return false
      return awaitRelayState(context,control,relayIndex,4,relayReceipt) and controlCurrent(context,controlReceipt,allowMapped) and
        ownedSocketRaw(17,cuint(verifiedPort),context.proxyUid,context.proxyCgroup,
          context.deadline,addr relayCookie,allowMapped)==0 and verifySocksFlowCompletion(flow)
    of sfrFailed:return false
    of sfrNeedControlWrite,sfrNeedControlRead:
      # Before the first CONNECT payload, bind the numeric BND reply (or
      # unique owner lookup for hev-socks5-server unspecified BND) to the
      # one actual outbound socket of the reserved local service.
      if target.channel==channelTcp and
          (connectBoundEndpoint(flow).port!=0 or connectBoundUnspecified(flow)) and
          connectCookie==0 and not connectedTargetCurrent(context,controlReceipt,allowMapped,flow,target,connectCookie):return false
      let events=if flowResult(flow)==sfrNeedControlRead:POLLIN else:POLLOUT
      if waitRaw(control,cshort(events),-1,context.deadline)!=0:return false
    of sfrNeedUdpWrite,sfrNeedUdpRead:
      let relay=relayEndpointPort(flow)
      if relay<=0:return false
      if verifiedPort!=0 and verifiedPort!=relay:return false
      if verifiedPort==0:
        if ownedSocketRaw(17,cuint(relay),context.proxyUid,
          context.proxyCgroup,context.deadline,addr relayCookie,allowMapped)!=0:return false
        if not proxyClientEndpointAllowed(context.firewall,epAssociatedRelay,relay,true):return false
        let client=associationClient(flow)
        if client.cookie==0 or client.port!=clientPort:return false
        relayReceipt=ProbeRelayReceipt(clientCookie:client.cookie,clientPort:client.port,
          relayCookie:relayCookie,relayPort:uint16(relay),control:controlReceipt)
        relayIndex=probeRelayPublishRaw(context.receipt,udp,control,cookie,client.cookie,client.port,
          cuint(relay),relayCookie,addr controlReceipt)
        if relayIndex<0 or eventSignalRaw(3)!=0 or
            not awaitRelayState(context,control,relayIndex,2,relayReceipt):return false
        verifiedPort=relay
      let events=if flowResult(flow)==sfrNeedUdpRead:POLLIN else:POLLOUT
      if waitRaw(udp,cshort(events),control,context.deadline)!=0:return false
    discard stepSocksFlowProbe(flow)
  false

proc proxyProbeOperation(raw:pointer):cint {.cdecl, raises: [].} =
  ## One child for all method/authentication and actual payload checks.
  ## All protocol sockets are opened after entry into the pinned E
  ## namespace and the dedicated probe cgroup. No inherited socket can
  ## bypass that cgroup's independent enforcement.
  if raw==nil:return -1
  let ctx=cast[ptr ProxyProbeContext](raw)
  defer:
    try: retire(ctx[].pair)
    except CatchableError: discard
  if ctx[].receipt==nil or probeReceiptReadRaw(ctx[].receipt)!=0 or
      not adoptProbeCredentials(ctx[].pair):return -1
  try:
    # Exec success races with bind; retry only a complete kernel
    # inventory proving the listener absent. Wrong identity or ambiguous
    # sockets fail immediately. A bounded startup timer is not a monitor.
    let allowMapped = ctx[].driver == pdHevServer
    var listenerCookie:uint64
    var delay=ctx[].initialDelayMs
    var bound=false
    for attempt in 0..<ctx[].maxAttempts:
      case ownedSocketRaw(6,cuint(ctx[].service.port),ctx[].proxyUid,
          ctx[].proxyCgroup,ctx[].deadline,addr listenerCookie,allowMapped)
      of 0:
        bound=true
        break
      of 1:
        if attempt+1==ctx[].maxAttempts or startupDelayRaw(cint(delay),ctx[].deadline)!=0:return -1
        delay=min(ctx[].maximumDelayMs,delay*2)
      else:return -1
    if not bound:return -1
    for kind in [apkNoAuth,apkWrongPassword,apkCorrect]:
      var cookie:uint64
      let fd=connectRaw(cuint(ctx[].service.port),ctx[].deadline,addr cookie)
      if fd<3:return -1
      var auth:AuthProbe
      let passed=authExchange(fd,cookie,ctx[],kind,auth)
      cancel(auth)
      discard posix.close(fd)
      if not passed or ownedSocketRaw(6,cuint(ctx[].service.port),ctx[].proxyUid,
          ctx[].proxyCgroup,ctx[].deadline,addr listenerCookie,allowMapped)!=0:return -1
    var udpLane=0
    for ti in 0..<ctx[].targets.len:
      var clientPort:uint16
      if ctx[].targets[ti].channel==channelUdp:
        if udpLane>=ctx[].startupPorts.len or ctx[].startupPorts[udpLane]==0:return -1
        clientPort=ctx[].startupPorts[udpLane]
        inc udpLane
      var cookie:uint64
      let fd=connectRaw(cuint(ctx[].service.port),ctx[].deadline,addr cookie)
      if fd<3:return -1
      let passed=flowExchange(fd,cookie,listenerCookie,ctx[],ctx[].targets[ti],clientPort)
      discard posix.close(fd)
      if not passed or ownedSocketRaw(6,cuint(ctx[].service.port),ctx[].proxyUid,
          ctx[].proxyCgroup,ctx[].deadline,addr listenerCookie,allowMapped)!=0:return -1
    if ownedSocketRaw(6,cuint(ctx[].service.port),ctx[].proxyUid,
      ctx[].proxyCgroup,ctx[].deadline,addr listenerCookie,allowMapped)!=0:return -1
    return probeReceiptPublishRaw(ctx[].receipt,listenerCookie)
  except CatchableError:return -1

proc privateGraphCharge(plane:DataPlanePlan; proxyAllocation,probeAllocation:ServiceAllocation;
                        engineAllocations:seq[ServiceAllocation];
                        budget:ResourceBudget):ResourceBudget =
  ## The same additive physical/session calculation is used at reservation
  ## and readback. The server and its engines share logical sessions.
  check(plane.privateProxy and plane.processes.len==engineAllocations.len and
    plane.processes.len>0 and proxyAllocation.cpus.len==0 and probeAllocation.cpus.len==0,
    "proxy.owner","private graph allocation shape changed")
  var sessions,tcp,udp:int64
  for i,engine in plane.processes:
    let allocation=engineAllocations[i]
    check(allocation.workers==engine.backend.workers and allocation.sessions>0 and
      (engine.backend.driver!=dkTproxy or verifyTproxyTaskModel(allocation)),
      "proxy.owner","engine resource allocation does not match the qualified worker model")
    let n=int64(allocation.sessions)
    check(n<=budget[capSessions]-sessions,"proxy.owner","engine session budget exceeded")
    sessions+=n
    if channelTcp in engine.channels:
      check(n<=budget[capTcpSessions]-tcp,"proxy.owner","TCP session budget exceeded")
      tcp+=n
    if channelUdp in engine.channels:
      check(n<=budget[capUdpAssociations]-udp,"proxy.owner","UDP association budget exceeded")
      udp+=n
  check(proxyAllocation.workers==0 and proxyAllocation.sessions==int(sessions) and
    int64(proxyAllocation.nofile)>=5*sessions+64 and taskLimit(probeAllocation)==1 and
    probeAllocation.workers==0 and probeAllocation.sessions==0 and probeAllocation.ownerFds>=9,
    "proxy.owner","proxy or readiness resource partition is incomplete")
  # The ledger has already deducted the physical namespace/link floor,
  # shared BPF memory and the authenticated workload's preparation charge.
  result=partitionServiceResources(@[proxyAllocation,probeAllocation] & engineAllocations,budget)
  # Each leaf retains three distinct FDs (parent, leaf, events) in
  # addition to the child/launch descriptors in ServiceAllocation.
  let leafFds=3*int64(engineAllocations.len+2)
  check(leafFds<=budget[capReservedFds]-result[capReservedFds],
    "proxy.owner","private service leaf FD budget exhausted")
  result[capReservedFds]+=leafFds
  check(privateCredentialMemory+privateProbeReceiptMemory<=budget[capMemory]-result[capMemory],
    "proxy.owner","private credential or probe receipt page budget exhausted")
  result[capMemory]+=privateCredentialMemory
  result[capMemory]+=privateProbeReceiptMemory
  # Workload socket cookies and engine sessions are independently
  # charged consumers. Do not silently give each the full lease cap.
  result[capSessions]=sessions
  result[capTcpSessions]=tcp
  result[capUdpAssociations]=udp

proc allocatePrivateServices*(candidate:CandidateGeneration; plane:DataPlanePlan;
                              budget:ResourceBudget):PrivateServiceAllocations =
  ## One deterministic bounded allocation for the already reserved
  ## application/3proxy/HEV graph. The workload and namespace charges
  ## have been subtracted by the ledger. Leave the structural BPF
  ## floor untouched; exact service socket/index capacity is additional.
  ## These are enforced hard ceilings, not measured vendor resource use.
  let n=int64(plane.processes.len)
  check(plane.privateProxy and n in 1'i64..2046 and budget[capProcesses]>=n+2 and
    plane.workers<=budget[capWorkers],"proxy.resources","invalid reserved graph shape")
  let leaves=n+2
  let floor=privateServiceBpfFloor(candidate.firewall,leaves)
  check(floor[capBpfLinks]>0,"proxy.resources","missing service BPF capacity")
  checkReservation(default(ResourceBudget),floor,budget,"proxy.resources")
  var tcp,udp:int64
  for engine in plane.processes:
    check(engine.backend.driver in {dkTproxy,dkTunnel} and
      engine.channels!={} and engine.channels<={channelTcp,channelUdp} and
      (if engine.backend.driver==dkTproxy:engine.backend.workers in 1..65535
       else:engine.backend.workers==0),
      "proxy.resources","invalid engine role")
    if channelTcp in engine.channels:inc tcp
    if channelUdp in engine.channels:inc udp
  # The existing proxy descriptor floor is 5 per logical session plus
  # 64 control descriptors. Apply the same conservative hard allowance
  # independently to each engine. This cannot multiply logical sessions.
  # Each child retains five owner FDs and its cgroup leaf retains three.
  # The probe additionally reserves both eventfds and their spawn-time duplicates.
  let fixedFds=69*(n+1)+25+3*leaves+floor[capReservedFds]
  check(budget[capReservedFds]>=fixedFds,"proxy.resources","private descriptor floor unavailable")
  var sessions=min(budget[capSessions] div n,(budget[capReservedFds]-fixedFds) div (10*n))
  sessions=min(sessions,((65536'i64-64) div 5) div n)
  if tcp>0:sessions=min(sessions,budget[capTcpSessions] div tcp)
  if udp>0:
    sessions=min(sessions,budget[capUdpAssociations] div udp)
    # Reserve the physical UDP cookie lanes for the proxy (2 rows per UDP
    # socket: primary cookie + secondary mn_relay_port_key), probe and
    # selected UDP engines. Their nofile allowances already own the
    # corresponding descriptors. Immutable tuple rows are separately
    # checked by the exact BPF preparation before its first mutation.
    let fixedRows=144+64*udp
    let freeRows=budget[capBpfMapEntries]-floor[capBpfMapEntries]
    check(freeRows>=fixedRows,"proxy.resources","private UDP cookie floor unavailable")
    sessions=min(sessions,(freeRows-fixedRows) div (5*(2*n+udp)))
  check(sessions>0,"proxy.resources","no positive session allocation for every configured engine")
  let total=n*sessions
  # Split the available non-BPF memory in page-aligned hard limits.
  # A configured infrastructure memory.high must fit; never clamp it.
  check(budget[capMemory]>privateCredentialMemory+privateProbeReceiptMemory,
    "proxy.resources","private memory floor unavailable")
  let memory=((budget[capMemory]-privateCredentialMemory-privateProbeReceiptMemory) div leaves div 4096)*4096
  check(memory>0,"proxy.resources","no page-aligned service memory allocation")
  result.proxy=ServiceAllocation(nofile:int(64+5*total),ownerFds:5,sessions:int(total),
    memoryBytes:memory,cpu:candidate.transport.cpu[cpuProxy],
    memoryHighBytes:candidate.transport.memoryHigh[cpuProxy],
    hardTasks:(if candidate.proxy.driver == pdHevServer: 8 else: int(total)+16))
  result.probe=ServiceAllocation(nofile:16,ownerFds:9,memoryBytes:memory,
    cpu:candidate.transport.cpu[cpuProbe],memoryHighBytes:candidate.transport.memoryHigh[cpuProbe],
    baseTasks:1,taskModelQualified:true)
  for engine in plane.processes:
    var allocation=ServiceAllocation(nofile:int(64+5*sessions),ownerFds:5,
      workers:engine.backend.workers,sessions:int(sessions),memoryBytes:memory,
      cpu:candidate.transport.cpu[cpuEngine],memoryHighBytes:candidate.transport.memoryHigh[cpuEngine])
    if engine.backend.driver==dkTproxy:
      # Worker zero is the leader; no extra worker or session threads.
      allocation.taskModelQualified=true
    else:
      # No fabricated Tunnel workers. Its finite pids ceiling is an
      # allowance for internal tasks, not a vendor concurrency claim.
      allocation.hardTasks=16
    result.engines.add(allocation)
  let physical=partitionServiceResources(@[result.proxy,result.probe] & result.engines,budget)
  var charge=physical
  charge[capReservedFds]+=3*leaves
  charge[capMemory]+=privateCredentialMemory
  charge[capMemory]+=privateProbeReceiptMemory
  charge[capSessions]=total
  charge[capTcpSessions]=tcp*sessions
  charge[capUdpAssociations]=udp*sessions
  checkReservation(charge,floor,budget,"proxy.resources")

proc preparePrivateProxy*(ledger:var ResourceLedger; reservation:ReservationId;
                          candidate:CandidateGeneration; selected:EffectiveCandidate;
                          transaction:string; owner:ResourceOwner; parent,network:ServicePin;
                          accounts:PrivateServiceAccounts;
                          plane:DataPlanePlan; allocation:PrivateServiceAllocations;
                          ingress:DispatchIngress; projection:OutboundProjection; effectiveMtu:int;
                          deadline:int64; instanceKey = ""):PrivateProxyOwner =
  # The enclosing transaction already authenticated a fresh empty E
  # before fixing the listener plan. Do not select different listeners
  # or service ceilings after its immutable interception batch exists.
  let budget=privatePreparationBudget(ledger,reservation,owner,candidate.digest)
  check(plane==planCandidateDataPlane(candidate,selected,[]) and
    allocation==allocatePrivateServices(candidate,plane,budget),
    "proxy.owner","retained listener or resource allocation changed")
  let proxyAllocation=allocation.proxy
  let probeAllocation=allocation.probe
  var engineAllocations=allocation.engines
  let slots=privateServiceLayout(transaction,reservation,plane)
  check(validPrivateAccounts(accounts,owner.uid),"proxy.owner","unqualified private service accounts")
  check(plane.privateProxy and plane.processes.len==engineAllocations.len and
    plane.processes.len>0 and projection.isCompiled and
    (ingress.ipv4Ready or ingress.ipv6Ready) and network.fd>=3 and
    network.inode!=0 and remainingMillis(deadline)>0,
    "proxy.owner","incomplete private instance preparation")
  check(effectiveMtu in 576..9000 and effectiveMtu<=candidate.veth.mtuMaximum and
    (not ingress.ipv6Ready or effectiveMtu>=1280),"proxy.owner","invalid verified private MTU")
  var tunnel:TunnelAllocation
  for engine in plane.processes:
    if engine.backend.driver==dkTunnel:
      check(tunnel.name.len==0,"proxy.owner","duplicate private TUN allocation")
      let hev=engine.backend.hev
      tunnel=tunnelSlot(candidate.veth,reservedHostSlot(ledger,reservation,owner,candidate.digest),
        ingress.ipv4Ready,ingress.ipv6Ready,ingress.ipv6)
      tunnel.multiQueue=hev.multiQueue
      tunnel.tso=hev.tso
      tunnel.uso=hev.uso
  let ingressBatch=compilePrivateIngressBatch(candidate,selected,plane,reservation,ingress,projection)
  let baseAcl=compileCandidateProxyAcl(candidate,selected,projection,ingress.ipv4Ready,ingress.ipv6Ready)
  var channels:set[ChannelKind]
  for engine in plane.processes:channels=channels+engine.channels
  let explicitTargets=hasExplicitQualificationTargets(candidate.proxy,selected.transport.profile.firewall)
  let targets=if explicitTargets:
    proxyTestTargetsFor(candidate.proxy,channels,ingress.ipv4Ready,ingress.ipv6Ready,
      selected.transport.profile.firewall)
  else:
    localControlledQualificationTargets(channels,ingress.ipv4Ready,ingress.ipv6Ready,
      (if ingress.ipv4Ready: $ingress.ipv4 else:""),
      (if ingress.ipv6Ready: $ingress.ipv6 else:""))
  if explicitTargets:
    targetCoverage(targets,baseAcl,channels,ingress.ipv4Ready,ingress.ipv6Ready)
  let ports=startupClientPortPlan(plane,selected.proxyPort,targets)
  let acl=withStartupAssociationPorts(baseAcl,ports,candidate.transport.bounds.maxRules)
  check(pinnedCgroupPath(parent).path=="system.slice/app-veth.service",
    "proxy.owner","private engine parent is not the authenticated broker subtree")
  let effective=serviceCpuCapacity(parent)
  let cpuSets=planPrivateEngineCpus(ledger,reservation,owner,candidate.digest,plane,effective)
  check(proxyAllocation.cpus.len==0 and probeAllocation.cpus.len==0,
    "proxy.owner","only HEV engine CPU slots are allocated here")
  for i in 0..<engineAllocations.len:engineAllocations[i].cpus=cpuSets[i]
  let charge=privateGraphCharge(plane,proxyAllocation,probeAllocation,engineAllocations,budget)
  # Service leaves have separate BPF receipts and retain their own link
  # descriptors, even while the probe is empty. Do not spend that
  # capacity on process/leaf allocations or reuse the workload's BPF
  # charge. This is only the minimum remaining space, not a proof of
  # exact tuple/association map capacity or service policy activation.
  let bpfFloor=privateServiceBpfFloor(candidate.firewall,int64(slots.len))
  check(bpfFloor[capBpfLinks]>0,"proxy.owner","private service BPF ownership required")
  checkReservation(charge,bpfFloor,budget,"proxy.owner.private_bpf")
  claimPrivateProxyPreparation(ledger,reservation,owner,candidate.digest,plane,effective,cpuSets,charge)
  result=PrivateProxyOwner(phase:piReserved,reservation:reservation,
    generation:candidate.digest,sharing:selected.transport.topology.sharing,
    instanceKey:instanceKey,owner:owner,transaction:transaction,parent:parent,
    network:network,accounts:accounts,slots:slots,leaves:newSeq[ServiceCgroup](slots.len),
    catalog:candidate.proxy,qualificationPolicy:selected.transport.profile.firewall,
    firewall:candidate.firewall,acl:acl,plane:plane,ingressBatch:ingressBatch,tunnelAllocation:tunnel,effectiveMtu:effectiveMtu,
    proxyAllocation:proxyAllocation,probeAllocation:probeAllocation,
    engineAllocations: engineAllocations,graphCharge:charge,engines:newSeq[ServiceProcess](plane.processes.len),
    engineIdentities:newSeq[PrivateServiceIdentity](plane.processes.len),
    cgroups:initHashSet[uint64](),probeNotify: -1,probeAck: -1,targets:targets,deadline:deadline,
    maxConfig:candidate.transport.bounds.maxFileBytes,
    initialDelayMs:candidate.transport.lifecycle.initialDelayMs,
    maximumDelayMs:candidate.transport.lifecycle.maximumDelayMs,
    maxAttempts:candidate.transport.lifecycle.maxAttempts,
    ipv4Ready:ingress.ipv4Ready,ipv6Ready:ingress.ipv6Ready,
    egressMark:candidate.veth.routing.marks[rrEgress])

proc verifyPrivateGraphResources*(instance:PrivateProxyOwner; ledger:ResourceLedger):bool =
  result = false
  if instance==nil:return false
  try:
    var cpus:seq[seq[int]]
    for allocation in instance.engineAllocations:cpus.add(allocation.cpus)
    let actual=privateGraphCharge(instance.plane,instance.proxyAllocation,instance.probeAllocation,
      instance.engineAllocations,instance.graphCharge)
    result = actual==instance.graphCharge and verifyPrivateGraphPreparation(ledger,instance.reservation,
      instance.owner,instance.generation,actual,cpus,instance.plane.workers)
  except ValueError:result = false

proc plan*(instance:PrivateProxyOwner):DataPlanePlan = instance.plane

proc privateProxyOutbound*(instance:PrivateProxyOwner):OutboundProjection =
  check(instance!=nil,"proxy.owner","missing private instance")
  proxyEgressProjection(instance.acl)

proc privateIngressBatch*(instance:PrivateProxyOwner):lent TproxyBatch =
  check(instance!=nil,"proxy.ingress","missing private proxy owner")
  instance.ingressBatch

proc privateTunnelAllocation*(instance:PrivateProxyOwner):lent TunnelAllocation =
  check(instance!=nil,"proxy.owner","missing private instance")
  instance.tunnelAllocation

proc bindPrivateTunnelPrelaunch*(instance:PrivateProxyOwner; network:ServicePin;
                                 name,tag:string) =
  ## The broker calls only after the actual private namespace worker
  ## has established absence under the durable TUN intent.
  check(instance!=nil and instance.phase==piReserved and
    instance.tunnelAllocation.name.len>0 and name==instance.tunnelAllocation.name and
    network.fd==instance.network.fd and network.device==instance.network.device and
    network.inode==instance.network.inode and tag.len==41 and
    tag[0..8]=="app-veth:" and instance.tunnelPrelaunchTag.len==0 and
    not instance.tunnelLaunchAttempted,"proxy.owner","invalid private TUN pre-launch receipt")
  for c in tag[9..^1]:
    check(c in {'0'..'9','a'..'f'},"proxy.owner","invalid private TUN identity")
  instance.tunnelPrelaunchTag=tag

proc privateTunnelPrelaunchMatches*(instance:PrivateProxyOwner; tag:string):bool =
  instance!=nil and tag.len==41 and instance.tunnelPrelaunchTag==tag

proc privateTunnelLaunchAttempted*(instance:PrivateProxyOwner):bool =
  instance!=nil and instance.tunnelLaunchAttempted

proc leafClaim(instance:PrivateProxyOwner; index:int):ResourceClaim =
  let leaf=instance.leaves[index]
  let slot=instance.slots[index]
  check(leaf!=nil and leaf.state==scgPinned and leaf.tag==slot.tag and
    leaf.pin.device==instance.parent.device and leaf.pin.inode!=0,
    "proxy.owner","missing exact private service leaf")
  let parent=pinnedCgroupPath(instance.parent)
  let child=pinnedCgroupPath(leaf.pin)
  check(parent.path=="system.slice/app-veth.service" and
    child.path==parent.path & "/" & slot.tag and child.level==parent.level+1,
    "proxy.owner","private service leaf identity changed")
  ResourceClaim(kind:ckCgroup,role:slot.role,tag:slot.tag,scope:instance.parent.inode,
    device:leaf.pin.device,objectId:leaf.pin.inode)

proc privateNftScopes*(instance:PrivateProxyOwner):PrivateNftScopes =
  check(instance!=nil and instance.leavesStaged and instance.leaves.len>=2 and
    instance.slots[0].account==parProxy and instance.slots[1].account==parProbe,
    "proxy.nft","missing private service leaf scopes")
  let proxy=leafClaim(instance,0)
  let probe=leafClaim(instance,1)
  let proxyPath=pinnedCgroupPath(instance.leaves[0].pin)
  let probePath=pinnedCgroupPath(instance.leaves[1].pin)
  check(proxyPath.level==3 and probePath.level==3 and proxy.objectId!=probe.objectId,
    "proxy.nft","private service leaf cgroup identity differs")
  result.proxy=PrivateNftCgroupScope(path:proxyPath.path,id:proxy.objectId)
  result.probe=PrivateNftCgroupScope(path:probePath.path,id:probe.objectId)
  check(instance.leaves.len==instance.plane.processes.len+2 and
    instance.slots.len==instance.leaves.len,"proxy.nft","incomplete engine leaf inventory")
  var ids=initHashSet[uint64]()
  ids.incl(proxy.objectId)
  ids.incl(probe.objectId)
  for i,engine in instance.plane.processes:
    let index=i+2
    let expected=if engine.backend.driver==dkTproxy:parTproxy else:parTunnel
    check(engine.backend.driver in {dkTproxy,dkTunnel} and instance.slots[index].account==expected,
      "proxy.nft","private engine role changed")
    let claim=leafClaim(instance,index)
    let path=pinnedCgroupPath(instance.leaves[index].pin)
    check(path.level==3 and claim.objectId notin ids,"proxy.nft","duplicate private engine leaf")
    ids.incl(claim.objectId)
    result.engines.add(PrivateNftCgroupScope(path:path.path,id:claim.objectId))

proc privateNftScopesMatch*(instance:PrivateProxyOwner; scopes:PrivateNftScopes):bool =
  try:privateNftScopes(instance)==scopes
  except CatchableError:false

proc serviceClaim(instance:PrivateProxyOwner; index:int; child:ServiceProcess):ResourceClaim =
  let leaf=leafClaim(instance,index)
  var identity:Stat
  check(child!=nil and child.pidfd>=3 and fstat(child.pidfd,identity)==0 and identity.st_ino!=0,
    "proxy.owner","private service leader identity unavailable")
  ResourceClaim(kind:ckService,role:leaf.role,tag:"leader",scope:leaf.objectId,
    device:uint64(identity.st_dev),objectId:uint64(identity.st_ino))

proc privateServicePins*(instance:PrivateProxyOwner):seq[ServicePin] =
  if instance==nil:return
  for leaf in instance.leaves:
    if leaf!=nil and leaf.state!=scgAbsent and leaf.pin.inode!=0:result.add(leaf.pin)

proc stagePrivateServiceLeaves*(instance:PrivateProxyOwner; store:ActivationStore;
                                ledger:ResourceLedger) =
  ## The enclosing lease intent includes all deterministic role/leaf
  ## names before any creation. Each successful identity is durably
  ## acknowledged at once. A partially created leaf stays in this owner
  ## even if the journal write fails; never adopt an existing name.
  check(instance!=nil and instance.phase==piReserved and not instance.leavesStaged and
    verifyPrivateGraphResources(instance,ledger),
    "proxy.owner","private service reservation incomplete")
  let journal=readActivationJournal(store)
  check(journal.transaction==instance.transaction and journal.target==instance.generation and
    journal.phase==apComplete,"proxy.owner","private service journal scope changed")
  var found=false
  for row in journal.rows:
    if row.reservation!=instance.reservation:continue
    check(not found and not row.infrastructure and row.owner==instance.owner and
      row.phase==arNewStaging,"proxy.owner","private service intent unavailable")
    for intent in privateServiceIntents(instance.transaction,instance.reservation,
        instance.parent,instance.plane,configuredBpfHooks(instance.firewall.bpf)):
      check(intent in row.intents,"proxy.owner","private service intent missing")
    found=true
  check(found,"proxy.owner","private service reservation not journaled")
  try:
    for i,slot in instance.slots:
      check(instance.leaves[i]==nil and remainingMillis(instance.deadline)>0,
        "proxy.owner","private service leaf already attempted or expired")
      instance.leaves[i]=createServiceCgroup(instance.parent,slot.tag)
      let claim=leafClaim(instance,i)
      liveAdmissionReceipts(store,instance.transaction,instance.reservation,ledger,[claim])
      check(recoveryCgroupEmpty(instance.leaves[i]),"proxy.owner","private service leaf not empty")
    instance.leavesStaged=true
  except CatchableError:
    instance.phase=piQuarantined
    raise

proc privateBpfPin(pin:ServicePin):BpfOwnerPin =
  BpfOwnerPin(fd:pin.fd,device:pin.device,id:pin.inode)

proc verifyPrivateGraphBpfResources*(instance:PrivateProxyOwner; ledger:ResourceLedger;
                                     pool:BpfPool):bool =
  result = false
  if instance==nil or not instance.leavesStaged or not instance.bpfStaged or
      instance.bpfOwners.len!=instance.leaves.len or
      not verifyPrivateGraphResources(instance,ledger):return false
  try:
    let ceiling=privateGraphBpfCapacity(ledger,instance.reservation,bpfPoolReservation(pool),
      instance.owner,instance.generation)
    var usage:ResourceBudget
    var seen=initHashSet[uint64]()
    for i,leaf in instance.leaves:
      let claim=leafClaim(instance,i)
      check(claim.objectId notin seen,"proxy.owner","duplicate private BPF owner")
      seen.incl(claim.objectId)
      let allocation=if i==0:instance.proxyAllocation
        elif i==1:instance.probeAllocation else:instance.engineAllocations[i-2]
      let pin=privateBpfPin(leaf.pin)
      check(instance.bpfOwners[i]!=nil and
        exactBpfOwner(pool,pin,instance.generation,instance.reservation)==instance.bpfOwners[i],
        "proxy.owner","private service BPF role receipt changed")
      let overhead=privateServiceBpfOverhead(pool,pin,
        instance.generation,instance.reservation,allocation.nofile)
      checkReservation(usage,overhead,ceiling,"proxy.owner.private_bpf")
      for kind in ResourceKind:usage[kind]+=overhead[kind]
    result = usage==instance.bpfCharge
  except ValueError:result = false

proc privateBpfLeafClaims(instance:PrivateProxyOwner; pool:BpfPool; index:int;
                          opened:bool):seq[ResourceClaim] =
  # This is exact kernel ownership/gate readback, not a substitute for
  # the independently compiled service-role policy or E nft fence.
  result = @[]
  let leaf=leafClaim(instance,index)
  let pin=privateBpfPin(instance.leaves[index].pin)
  let receipt=exactBpfOwner(pool,pin,instance.generation,instance.reservation)
  check(instance.bpfOwners.len==instance.leaves.len and instance.bpfOwners[index]==receipt,
    "proxy.owner","foreign private service BPF role")
  let actual=ownerInventory(pool,receipt)
  check(actual.gateOpen==opened,"proxy.owner","private service BPF gate changed")
  let hooks=configuredBpfHooks(instance.firewall.bpf)
  for hook,objectId in actual.links:
    check(hooks[hook]==(objectId!=0),"proxy.owner","incomplete private service BPF hooks")
    if objectId!=0:result.add(ResourceClaim(kind:ckBpfLink,role:leaf.role,
      tag:"hook-" & $hook,scope:pin.id,device:pin.device,objectId:uint64(objectId)))
  check(result.len>0,"proxy.owner","missing private service BPF hooks")

proc stagePrivateServiceBpfOwners*(instance:PrivateProxyOwner; store:ActivationStore;
                                    ledger:ResourceLedger; pool:BpfPool) =
  ## Materialize all exact service roles while every data-plane gate is
  ## closed. The full tuple/index/link overhead must fit the remaining
  ## lease partition before the first private owner mutation. Partial
  ## links remain retained in the shared pool for ordinary retirement.
  check(instance!=nil and instance.phase==piReserved and instance.leavesStaged and
    not instance.bpfStaged and instance.bpfOwners.len==0 and
    verifyPrivateGraphResources(instance,ledger),"proxy.owner","invalid private BPF preparation")
  let ceiling=privateGraphBpfCapacity(ledger,instance.reservation,bpfPoolReservation(pool),
    instance.owner,instance.generation)
  var nofiles= @[instance.proxyAllocation.nofile,instance.probeAllocation.nofile]
  for allocation in instance.engineAllocations:nofiles.add(allocation.nofile)
  let specs=privateServiceBpfSpecs(instance.firewall,instance.acl,instance.plane,
    instance.ingressBatch.ingress,selectedSocks5(instance.catalog).port,instance.egressMark,ceiling,nofiles,
    mappedV4Loopback=(instance.catalog.driver == pdHevServer))
  check(specs.len==instance.leaves.len,"proxy.owner","private BPF role inventory changed")
  let charge=privateServiceBpfRequirement(instance.firewall,specs)
  checkReservation(default(ResourceBudget),charge,ceiling,"proxy.owner.private_bpf")
  instance.bpfCharge=charge
  instance.bpfOwners=newSeq[BpfOwnerReceipt](specs.len)
  try:
    for i,spec in specs:
      check(remainingMillis(instance.deadline)>0 and recoveryCgroupEmpty(instance.leaves[i]),
        "proxy.owner","private BPF preparation expired or leaf populated")
      discard leafClaim(instance,i)
      instance.bpfOwners[i]=stagePrivateServiceBpf(ledger,pool,privateBpfPin(instance.leaves[i].pin),
        instance.firewall,spec,instance.generation,instance.reservation)
      let links=privateBpfLeafClaims(instance,pool,i,false)
      liveAdmissionReceipts(store,instance.transaction,instance.reservation,ledger,links)
    check(bindStartupProbeBpf(pool,instance.bpfOwners[0],instance.bpfOwners[1]),
      "proxy.owner","private startup probe BPF pairing failed")
    for i in 2..<instance.bpfOwners.len:
      check(bindPrivateEngineProxy(pool,instance.bpfOwners[0],instance.bpfOwners[i]),
        "proxy.owner","private engine-to-proxy BPF pairing failed")
    instance.bpfStaged=true
    check(verifyPrivateGraphBpfResources(instance,ledger,pool),
      "proxy.owner","private BPF accounting readback changed")
  except CatchableError:
    instance.phase=piQuarantined
    raise

proc privateServiceBpfClaims*(instance:PrivateProxyOwner; pool:BpfPool;
                              complete:bool):seq[ResourceClaim] =
  if instance==nil:return
  for i,leaf in instance.leaves:
    if complete:
      # Long-lived service gates remain open for their exact contracts;
      # the one-shot probe is reaped and closed before path readiness.
      result.add(privateBpfLeafClaims(instance,pool,i,i!=1))
    elif leaf!=nil and leaf.state!=scgAbsent and leaf.pin.inode!=0 and
        hasBpfOwner(pool,leaf.pin.inode):
      let pin=privateBpfPin(leaf.pin)
      let links=retainedBpfLinkIds(pool,pin,instance.generation,instance.reservation)
      for hook,objectId in links:
        if objectId!=0:result.add(ResourceClaim(kind:ckBpfLink,role:instance.slots[i].role,
          tag:"hook-" & $hook,scope:pin.id,device:pin.device,objectId:uint64(objectId)))

proc claimChild(instance:PrivateProxyOwner; index:int; pool:BpfPool;
                store:ActivationStore; ledger:ResourceLedger):PrivateServiceIdentity =
  check(instance.leavesStaged and index in 0..<instance.leaves.len and
    verifyPrivateGraphBpfResources(instance,ledger,pool) and
    remainingMillis(instance.deadline)>0,"proxy.owner","unstaged or unreserved private service leaf")
  let claim=leafClaim(instance,index)
  check(claim.objectId notin instance.cgroups and recoveryCgroupEmpty(instance.leaves[index]),
    "proxy.owner","invalid or reused service cgroup")
  # The broker must first qualify the independent private E service
  # fence. Retain the exact already journaled closed links; open just
  # this child's role immediately before spawn, never an unused leaf.
  let links=privateBpfLeafClaims(instance,pool,index,false)
  liveAdmissionReceipts(store,instance.transaction,instance.reservation,ledger,links)
  check(openClientBpfGate(pool,instance.bpfOwners[index],instance.generation,instance.reservation),
    "proxy.owner","private service BPF gate release failed")
  check(privateBpfLeafClaims(instance,pool,index,true)==links,
    "proxy.owner","private service BPF link identity changed")
  let account=instance.accounts[instance.slots[index].account]
  result=PrivateServiceIdentity(cgroup:instance.leaves[index].pin,uid:account.uid,gid:account.gid)
  instance.cgroups.incl(claim.objectId)

proc preparePrivateCredentials*(instance:PrivateProxyOwner; ledger:ResourceLedger):CredentialResult =
  check(instance!=nil and instance.phase==piReserved and instance.leavesStaged and
    verifyPrivateGraphResources(instance,ledger),"proxy.owner","invalid credential preparation phase or allocation")
  if remainingMillis(instance.deadline)<=0:
    retire(instance.pair)
    instance.phase=piQuarantined
    return crExpired
  # Entropy may be temporarily unavailable. The coordinator can retry
  # this reserved instance with the same absolute deadline; no child,
  # cgroup claim, configuration or credential fallback exists yet.
  result=generateCredentials(instance.pair,instance.generation,instance.transaction,
    instance.reservation,instance.deadline)
  case result
  of crPending:return
  of crExpired,crFailed:
    instance.phase=piQuarantined
    return
  of crReady:discard

proc startProxy*(instance:PrivateProxyOwner; store:ActivationStore; ledger:ResourceLedger;
                 pool:BpfPool; sink:cint):CredentialResult =
  check(instance!=nil and instance.phase==piReserved and instance.leavesStaged and
    verifyPrivateGraphResources(instance,ledger),"proxy.owner","invalid proxy start phase or allocation")
  result=preparePrivateCredentials(instance,ledger)
  if result!=crReady:return
  var config = -1.cint
  var authConfig = -1.cint
  try:
    let identity=claimChild(instance,0,pool,store,ledger)
    instance.proxyIdentity=identity
    instance.phase=piProxyStarting
    let role = if instance.catalog.driver == pdHevServer: srHevProxy else: srProxy
    if instance.catalog.driver == pdHevServer:
      config = stagePrivateHevServerConfig(instance.catalog,
        instance.proxyAllocation.nofile,instance.maxConfig)
      authConfig = stagePrivateHevServerAuth(instance.pair,instance.catalog,instance.maxConfig)
    else:
      config = stagePrivateProxyConfig(instance.pair,instance.catalog,instance.acl,
        instance.proxyAllocation.sessions,instance.proxyAllocation.nofile,instance.maxConfig)
    instance.proxy=startService(role,identity.cgroup,instance.network,
      config,sink,identity.uid,identity.gid,instance.owner.uid,instance.proxyAllocation,
      serviceCharge(instance.proxyAllocation),authConfig=authConfig)
    liveAdmissionReceipts(store,instance.transaction,instance.reservation,ledger,
      [serviceClaim(instance,0,instance.proxy)])
  except CatchableError:
    instance.phase=piQuarantined
    raise
  finally:
    closePrivateConfig(config)
    closePrivateConfig(authConfig)

proc proxyExecState*(instance:PrivateProxyOwner):ServiceExecState =
  if instance==nil or instance.phase!=piProxyStarting:return seFailed
  observeExec(instance.proxy)

proc privateProxyQualificationTargets*(instance:PrivateProxyOwner):seq[ProxyTestTarget] =
  check(instance!=nil and instance.phase==piReserved,"proxy.probe","invalid qualification plan phase")
  var channels:set[ChannelKind]
  for engine in instance.plane.processes:channels=channels+engine.channels
  if hasExplicitQualificationTargets(instance.catalog,instance.qualificationPolicy):
    result=proxyTestTargetsFor(instance.catalog,channels,instance.ipv4Ready,instance.ipv6Ready,
      instance.qualificationPolicy)
    targetCoverage(result,instance.acl,channels,instance.ipv4Ready,instance.ipv6Ready)
  else:
    result=instance.targets
  check(result==instance.targets and
    startupClientPortPlan(instance.plane,selectedSocks5(instance.catalog).port,result)==
      startupAssociationPorts(instance.acl),
    "proxy.probe","prepared association plan changed")

proc startProxyQualification*(instance:PrivateProxyOwner; store:ActivationStore;
                              ledger:ResourceLedger; pool:BpfPool; sink:cint;
                              targets:openArray[ProxyTestTarget]) =
  check(instance!=nil and instance.phase==piProxyStarting and
    observeExec(instance.proxy)==seExecuted,
    "proxy.probe","proxy process not ready for isolated qualification")
  check(instance.probeReceipt==nil and instance.qualifiedProxyCookie==0 and
    credentialMatches(instance.pair,instance.generation,instance.transaction,instance.reservation),
    "proxy.probe","invalid qualification receipt state")
  # Test destinations are separate from reservations. Never infer a
  # safe probe from an arbitrary allowed CIDR or contact a public host
  # merely because ordinary application policy would permit it.
  var channels:set[ChannelKind]
  for engine in instance.plane.processes:channels=channels+engine.channels
  targetCoverage(targets,instance.acl,channels,instance.ipv4Ready,instance.ipv6Ready)
  check(@targets==instance.targets and
    startupClientPortPlan(instance.plane,selectedSocks5(instance.catalog).port,targets)==
      startupAssociationPorts(instance.acl),
    "proxy.probe","qualification plan differs from sealed vendor ACL")
  try:
    instance.probeReceipt=probeReceiptOpenRaw()
    check(instance.probeReceipt!=nil,"proxy.probe","cannot allocate qualification receipt")
    instance.probeNotify=eventOpenRaw()
    instance.probeAck=eventOpenRaw()
    check(instance.probeNotify>=3 and instance.probeAck>=3,"proxy.probe","cannot allocate qualification notifications")
    let identity=claimChild(instance,1,pool,store,ledger)
    instance.probeIdentity=identity
    instance.phase=piProxyProbing
    let probePair=copyProbeCredentials(instance.pair,instance.generation,instance.transaction,instance.reservation)
    defer:retire(probePair)
    var context=ProxyProbeContext(pair:probePair,receipt:instance.probeReceipt,
      driver:instance.catalog.driver,service:selectedSocks5(instance.catalog),
      firewall:instance.firewall,proxyCgroup:instance.proxyIdentity.cgroup.inode,proxyUid:instance.proxyIdentity.uid,
      probeCgroup:identity.cgroup.inode,probeUid:identity.uid,
      targets:instance.targets,startupPorts:startupAssociationPorts(instance.acl),deadline:instance.deadline,
      initialDelayMs:instance.initialDelayMs,maximumDelayMs:instance.maximumDelayMs,
      maxAttempts:instance.maxAttempts)
    instance.probe=startProbeWorker(identity.cgroup,instance.network,sink,identity.uid,
      identity.gid,instance.owner.uid,instance.probeAllocation,
      serviceCharge(instance.probeAllocation),proxyProbeOperation,addr context,instance.probeNotify,instance.probeAck)
  except CatchableError:
    instance.phase=piQuarantined
    raise

proc privateProbeRelayState*(instance:PrivateProxyOwner; index:int;
                             row:var ProbeRelayReceipt):cint =
  if instance==nil or instance.phase!=piProxyProbing or instance.probeReceipt==nil or
      index notin 0..1:return -1
  probeRelayReadRaw(instance.probeReceipt,cuint(index),addr row)

proc verifyPrivateProbeRelaySockets*(instance:PrivateProxyOwner; row:ProbeRelayReceipt;
                                     deadline:int64):bool =
  # The broker calls this in its exact pinned E namespace, independently
  # of the unprivileged worker's initial receipt. Cookie readback is
  # seeded with the claimed identity, so a replacement socket fails.
  if instance==nil or instance.phase!=piProxyProbing or
      not live(instance.proxy) or not live(instance.probe) or
      remainingMillis(deadline)<=0 or row.clientCookie==0 or row.relayCookie==0 or
      row.clientPort==0 or row.clientPort notin startupAssociationPorts(instance.acl):return false
  var client=row.clientCookie
  var relay=row.relayCookie
  var control=row.control
  let allowMapped = instance.catalog.driver == pdHevServer
  if control.acceptedCookie==0 or control.servicePort!=uint16(selectedSocks5(instance.catalog).port) or
      not inspectPrivateControlPair(instance.probeIdentity.uid,instance.probeIdentity.cgroup.inode,
        instance.proxyIdentity.uid,instance.proxyIdentity.cgroup.inode,deadline,control,allowMapped) or
      control!=row.control:return false
  inspectIpv4ServiceSocket("127.0.0.1",17,cuint(row.clientPort),instance.probeIdentity.uid,
    instance.probeIdentity.cgroup.inode,true,deadline,client)==0 and
    inspectIpv4ServiceSocket("127.0.0.1",17,cuint(row.relayPort),instance.proxyIdentity.uid,
      instance.proxyIdentity.cgroup.inode,true,deadline,relay,allowMapped)==0 and
    client==row.clientCookie and relay==row.relayCookie and
    inspectPrivateControlPair(instance.probeIdentity.uid,instance.probeIdentity.cgroup.inode,
      instance.proxyIdentity.uid,instance.proxyIdentity.cgroup.inode,deadline,control,allowMapped) and control==row.control

proc changePrivateProbeRelayBpf*(instance:PrivateProxyOwner; pool:BpfPool; index:int;
                              row:ProbeRelayReceipt; authorize:bool):bool =
  var current:ProbeRelayReceipt
  let before=if authorize:1.cint else:3.cint
  if privateProbeRelayState(instance,index,current)!=before or current!=row or
      instance.bpfOwners.len<2:return false
  let proxy=exactBpfOwner(pool,privateBpfPin(instance.proxyIdentity.cgroup),
    instance.generation,instance.reservation)
  let probe=exactBpfOwner(pool,privateBpfPin(instance.probeIdentity.cgroup),
    instance.generation,instance.reservation)
  if proxy!=instance.bpfOwners[0] or probe!=instance.bpfOwners[1]:return false
  if authorize:
    if not live(instance.proxy) or not live(instance.probe) or
        not publishStartupProbeRelay(pool,proxy,probe,row.clientCookie,row.relayCookie,
          row.control.clientCookie,row.clientPort,row.relayPort,instance.deadline):return false
  elif not revokeStartupProbeRelay(pool,proxy,probe,row.clientCookie,row.relayCookie,
      row.control.clientCookie,row.clientPort,row.relayPort,instance.deadline):return false
  true

proc acknowledgePrivateProbeRelay*(instance:PrivateProxyOwner; pool:BpfPool; index:int;
                                   row:ProbeRelayReceipt; authorize:bool):bool =
  # The coordinator acknowledges only after both fences are verified.
  var current:ProbeRelayReceipt
  let before=if authorize:1.cint else:3.cint
  if privateProbeRelayState(instance,index,current)==before and current==row and
      probeRelayTransitionRaw(instance.probeReceipt,cuint(index),cuint(before),cuint(before+1))==0 and
      eventSignalRaw(instance.probeAck)==0:return true
  # An uncertain acknowledgement may not leave a usable grant.
  discard closeClientBpfGate(pool,instance.probeIdentity.cgroup.inode)
  false

proc observeProxyQualification*(instance:PrivateProxyOwner; pool:BpfPool):ProbeWorkerResult =
  if instance==nil or instance.phase!=piProxyProbing:return pwUncertain
  result=observeProbeWorker(instance.probe)
  if not live(instance.proxy) or remainingMillis(instance.deadline)<=0:
    discard closeClientBpfGate(pool,instance.probeIdentity.cgroup.inode)
    instance.phase=piQuarantined
    return pwFailed
  case result
  of pwPassed:
    # observeProbeWorker has reaped the authenticated child and proven
    # its leaf empty. Preserve the exact qualified listener identity;
    # exec success or a later same-UID socket is not that proof.
    let cookie=probeReceiptReadRaw(instance.probeReceipt)
    for i in 0..<2:
      var row:ProbeRelayReceipt
      let probeRc = probeRelayReadRaw(instance.probeReceipt,cuint(i),addr row)
      if probeRc != 0.cint and probeRc != 4.cint:
        discard closeClientBpfGate(pool,instance.probeIdentity.cgroup.inode)
        instance.phase=piQuarantined
        return pwFailed
    if cookie==0 or instance.qualifiedProxyCookie!=0 or
        not verifyServiceResources(instance.proxy) or not releaseProxyProbeReceipt(instance):
      instance.phase=piQuarantined
      return pwFailed
    var expectedRelays=0
    for target in instance.targets:
      if target.channel==channelUdp:inc expectedRelays
    if instance.probeRelays.len!=expectedRelays:
      instance.phase=piQuarantined
      return pwFailed
    # The probe has served its single purpose. Keep its exact link
    # identities retained but revoke its gate before admitting engines.
    try:
      let pin=privateBpfPin(instance.probeIdentity.cgroup)
      discard exactBpfOwner(pool,pin,instance.generation,instance.reservation)
      check(closeClientBpfGate(pool,pin.id),"proxy.probe","probe BPF gate revocation failed")
      discard privateBpfLeafClaims(instance,pool,1,false)
    except CatchableError:
      instance.phase=piQuarantined
      return pwFailed
    instance.qualifiedProxyCookie=cookie
    instance.phase=piEnginesStarting
  of pwFailed,pwUncertain:
    discard closeClientBpfGate(pool,instance.probeIdentity.cgroup.inode)
    instance.phase=piQuarantined
  of pwPending:discard

proc privateProxyStartupOwnerReady*(instance:PrivateProxyOwner; deadline:int64):bool =
  ## Parent retains process/cgroup handles; the namespace worker does not.
  if instance==nil or not instance.leavesStaged or instance.phase!=piEnginesStarting or
      remainingMillis(deadline)<=0 or instance.qualifiedProxyCookie==0 or
      instance.probeReceipt!=nil or instance.probeNotify>=3 or instance.probeAck>=3 or
      not credentialMatches(instance.pair,instance.generation,instance.transaction,instance.reservation) or
      observeExec(instance.proxy)!=seExecuted or not verifyServiceResources(instance.proxy) or
      observeProbeWorker(instance.probe)!=pwPassed or
      not verifyServiceAllocation(instance.probeIdentity.cgroup,instance.probeAllocation):return false
  for engine in instance.engines:
    if engine!=nil:return false
  try:
    for i in 0..<instance.leaves.len:discard leafClaim(instance,i)
  except CatchableError:return false
  true

proc privateProxyStartupSocketInventory*(instance:PrivateProxyOwner; ns:cint; deadline:int64):cint =
  ## The bounded namespace worker keeps only its remapped namespace pin.
  if instance==nil or instance.phase!=piEnginesStarting or ns<3 or
      instance.qualifiedProxyCookie==0 or instance.probeReceipt!=nil:return -1
  let pin=ServicePin(fd:ns,device:instance.network.device,inode:instance.network.inode)
  inspectPrivateStartupSockets(pin,cuint(selectedSocks5(instance.catalog).port),
    instance.proxyIdentity.uid,instance.proxyIdentity.cgroup.inode,instance.qualifiedProxyCookie,
    deadline,allowMappedV4=(instance.catalog.driver == pdHevServer))

proc privateEngineRuntimeFacts*(instance:PrivateProxyOwner; index:int):HevRuntimeFacts =
  check(instance!=nil and instance.phase==piEnginesStarting and
    index in 0..<instance.engines.len and instance.engines[index]==nil,
    "proxy.owner","invalid engine facts phase")
  let allocation=instance.engineAllocations[index]
  result=HevRuntimeFacts(ipv4Ready:instance.ipv4Ready,ipv6Ready:instance.ipv6Ready,
    egressMark:instance.egressMark,nofile:allocation.nofile,sessionLimit:allocation.sessions,
    mtu:instance.effectiveMtu)
  if instance.plane.processes[index].backend.driver==dkTunnel:
    result.tunnelName=instance.tunnelAllocation.name
    result.tunnelIpv4=instance.tunnelAllocation.ipv4
    result.tunnelIpv6=instance.tunnelAllocation.ipv6

proc privateEngineCount*(instance:PrivateProxyOwner):int =
  check(instance!=nil,"proxy.owner","missing private instance")
  instance.engines.len

proc startEngine*(instance:PrivateProxyOwner; store:ActivationStore; ledger:ResourceLedger;
                  index:int; pool:BpfPool; sink:cint; facts:HevRuntimeFacts;
                  privateCapsQualified:bool) =
  check(instance!=nil and instance.phase==piEnginesStarting and live(instance.proxy) and
    credentialMatches(instance.pair,instance.generation,instance.transaction,instance.reservation) and
    index in 0..<instance.engines.len and instance.engines[index]==nil,
    "proxy.owner","invalid engine start phase or identity")
  let engine=instance.plane.processes[index]
  let allocation=instance.engineAllocations[index]
  check(facts.nofile==allocation.nofile and facts.sessionLimit==allocation.sessions and
    facts.ipv4Ready==instance.ipv4Ready and facts.ipv6Ready==instance.ipv6Ready and
    instance.egressMark!=0 and facts.egressMark==instance.egressMark and privateCapsQualified,
    "proxy.owner","engine runtime facts do not match reserved instance")
  if engine.backend.driver==dkTunnel:
    check(instance.tunnelAllocation.name.len>0 and instance.tunnelPrelaunchTag.len==41 and
      not instance.tunnelLaunchAttempted and facts.tunnelName==instance.tunnelAllocation.name and
      facts.tunnelIpv4==instance.tunnelAllocation.ipv4 and facts.tunnelIpv6==instance.tunnelAllocation.ipv6 and
      facts.mtu==instance.effectiveMtu,"proxy.owner","TUN config differs from the reserved lease")
  let identity=claimChild(instance,index+2,pool,store,ledger)
  instance.engineIdentities[index]=identity
  var config= -1.cint
  try:
    config=stagePrivateHevConfig(instance.pair,selectedSocks5(instance.catalog),engine,facts,
      instance.maxConfig)
    let role=if engine.backend.driver==dkTproxy:srTproxy else:srTunnel
    # This is an attempted mutation even if exec or the later journal
    # ACK fails. The broker must prove device absence before retirement.
    if role==srTunnel:instance.tunnelLaunchAttempted=true
    instance.engines[index]=startService(role,identity.cgroup,instance.network,
      config,sink,identity.uid,identity.gid,instance.owner.uid,allocation,
      serviceCharge(allocation),privateCapsQualified)
    liveAdmissionReceipts(store,instance.transaction,instance.reservation,ledger,
      [serviceClaim(instance,index+2,instance.engines[index])])
  except CatchableError:
    instance.phase=piQuarantined
    raise
  finally:closePrivateConfig(config)

proc verifyPrivateProxyServices*(instance:PrivateProxyOwner; deadline:int64):bool =
  ## Read back the live process/cgroup owners separately from the launch
  ## deadline. An expired startup timer must not revoke a healthy
  ## previously qualified service, nor can a live process prove a path.
  if remainingMillis(deadline)<=0:return false
  if instance==nil or not instance.leavesStaged or
      instance.phase notin {piEnginesStarting,piAwaitingPath} or
      instance.qualifiedProxyCookie==0 or instance.probeReceipt!=nil or
      not credentialMatches(instance.pair,instance.generation,instance.transaction,instance.reservation) or
      observeExec(instance.proxy)!=seExecuted or not verifyServiceResources(instance.proxy) or
      observeProbeWorker(instance.probe)!=pwPassed or
      not verifyServiceAllocation(instance.probeIdentity.cgroup,instance.probeAllocation):
    return false
  try:
    for i in 0..<instance.leaves.len:discard leafClaim(instance,i)
  except CatchableError:return false
  for i,child in instance.engines:
    if observeExec(child)!=seExecuted or not verifyServiceResources(child):return false
    case instance.plane.processes[i].backend.driver
    of dkTproxy:
      if observeTproxyWorkers(child,instance.engineAllocations[i].workers,deadline)!=1:return false
    of dkTunnel:
      if observeTunnelQueue(child,instance.network,instance.tunnelAllocation.name,deadline,
          instance.tunnelAllocation.multiQueue)!=1:return false
    else:return false
  true

type PrivateEngineSteeringOwner* = object
  pin*:ServicePin
  cpus*:seq[int]

proc privateSteeringOwners*(instance:PrivateProxyOwner; deadline:int64):
    tuple[proxy:ServicePin,engines:seq[PrivateEngineSteeringOwner]] =
  ## These pins refer to the live, independently qualified service
  ## leaves, not the application leaf or an inferred process count.
  check(instance!=nil and instance.phase==piAwaitingPath and
    verifyPrivateProxyServices(instance,deadline),"proxy.steering","private service owners not qualified")
  result.proxy=instance.proxyIdentity.cgroup
  check(result.proxy==instance.leaves[0].pin,"proxy.steering","SOCKS owner changed")
  for i,allocation in instance.engineAllocations:
    let pin=instance.engineIdentities[i].cgroup
    check(pin==instance.leaves[i+2].pin and allocation.cpus.len>0,
      "proxy.steering","engine owner or CPU allocation changed")
    result.engines.add(PrivateEngineSteeringOwner(pin:pin,cpus:allocation.cpus))

proc privateServiceClaims*(instance:PrivateProxyOwner; deadline:int64):seq[ResourceClaim] =
  check(verifyPrivateProxyServices(instance,deadline),"proxy.owner","private service ownership changed")
  for i in 0..<instance.leaves.len:
    result.add(leafClaim(instance,i))
    if i==0:result.add(serviceClaim(instance,i,instance.proxy))
    elif i>=2:result.add(serviceClaim(instance,i,instance.engines[i-2]))

proc verifyPrivateProxyListeners*(instance:PrivateProxyOwner; ns:cint; deadline:int64;
                                  fingerprint:var array[64,char]):bool =
  ## The namespace worker retains only its remapped namespace pin.
  ## The parent authenticates process/cgroup handles before and after.
  ## Read actual socket identities twice without inheriting service FDs.
  if instance==nil or instance.phase!=piAwaitingPath or ns<3 or
      remainingMillis(deadline)<=0:return false
  var pinned,current:Stat
  if fstat(ns,pinned)!=0 or stat("/proc/self/ns/net",current)!=0 or
      uint64(pinned.st_dev)!=instance.network.device or uint64(pinned.st_ino)!=instance.network.inode or
      current.st_dev!=pinned.st_dev or current.st_ino!=pinned.st_ino:return false
  let allowMapped = instance.catalog.driver == pdHevServer
  let proxyPort=cuint(selectedSocks5(instance.catalog).port)
  var proxyCookie=instance.qualifiedProxyCookie
  if proxyCookie==0 or inspectIpv4ServiceSocket("127.0.0.1",6,proxyPort,
      instance.proxyIdentity.uid,instance.proxyIdentity.cgroup.inode,true,deadline,proxyCookie,allowMapped)!=0:return false
  var identities=newSeq[array[2,seq[uint64]]](instance.engines.len)
  var remaining = 2
  while remaining > 0:
    dec remaining
    for i,engine in instance.plane.processes:
      if engine.backend.driver!=dkTproxy:continue
      for j in 0..1:
        let channel=if j==0:channelTcp else:channelUdp
        let expected=if channel in engine.channels:0.cint else:1.cint
        if inspectTransparentSocketOwner((if j==0:6.cuint else:17.cuint),
            cuint(engine.listenerPort),instance.engineIdentities[i].uid,
            instance.engineIdentities[i].cgroup.inode,instance.engineAllocations[i].workers,
            instance.ipv4Ready,instance.ipv6Ready,deadline,identities[i][j])!=expected:
          return false
  if inspectIpv4ServiceSocket("127.0.0.1",6,proxyPort,
      instance.proxyIdentity.uid,instance.proxyIdentity.cgroup.inode,true,deadline,proxyCookie,allowMapped)!=0:
    return false
  # The parent retains this canonical identity across later ownership
  # checks. Same-UID/cgroup socket replacement is not an implicit
  # generation replacement. No credentials or packet data are included.
  var canonical=instance.generation & "|" & $instance.reservation & "|" &
    $instance.network.device & "|" & $instance.network.inode & "|" &
    $instance.proxyIdentity.uid & "|" & $instance.proxyIdentity.cgroup.inode & "|" &
    $proxyPort & "|" & $proxyCookie & "\n"
  for i,engine in instance.plane.processes:
    if engine.backend.driver!=dkTproxy:continue
    for j in 0..1:
      canonical.add($i & "|" & $j & "|" & $engine.listenerPort & "|" &
        $instance.engineIdentities[i].uid & "|" &
        $instance.engineIdentities[i].cgroup.inode & "|" & $identities[i][j].len)
      for cookie in identities[i][j]:canonical.add("|" & $cookie)
      canonical.add("\n")
  let digest=sha256Hex(canonical)
  if digest.len!=fingerprint.len:return false
  for i,c in digest:fingerprint[i]=c
  true

proc privateProxyNetworkMatches*(instance:PrivateProxyOwner; network:ServicePin):bool =
  instance!=nil and instance.network.fd==network.fd and
    instance.network.device==network.device and instance.network.inode==network.inode

proc privateProxyMtu*(instance:PrivateProxyOwner):int =
  check(instance!=nil,"proxy.owner","missing private instance")
  instance.effectiveMtu

proc observeEngines*(instance:PrivateProxyOwner; deadline:int64):ServiceExecState =
  result = seFailed
  if instance==nil or instance.phase notin {piEnginesStarting,piAwaitingPath}:return seFailed
  if instance.phase==piAwaitingPath:
    if verifyPrivateProxyServices(instance,deadline):return seExecuted
    instance.phase=piQuarantined
    return seFailed
  if not live(instance.proxy) or remainingMillis(instance.deadline)<=0:
    instance.phase=piQuarantined
    return seFailed
  result=seExecuted
  for i,child in instance.engines:
    if child==nil:result=sePending
    else:
      case observeExec(child)
      of sePending:result=sePending
      of seFailed:
        instance.phase=piQuarantined
        return seFailed
      of seExecuted:
        let limit=min(deadline,instance.deadline)
        let qualified=case instance.plane.processes[i].backend.driver
          of dkTproxy:observeTproxyWorkers(child,instance.engineAllocations[i].workers,limit)
          of dkTunnel:observeTunnelQueue(child,instance.network,instance.tunnelAllocation.name,limit,
            instance.tunnelAllocation.multiQueue)
          else: -1.cint
        case qualified
        of 0:result=sePending
        of 1:discard
        else:
          instance.phase=piQuarantined
          return seFailed
  if result==seExecuted:
    # Exec acknowledgement alone cannot qualify a private path. Confirm
    # every live service's resource controls and the retained probe leaf.
    if not verifyPrivateProxyServices(instance,deadline):
      instance.phase=piQuarantined
      return seFailed
    instance.phase=piAwaitingPath
  # This is NOT a transparent path receipt. The broker still must verify
  # each selected interception path independently before admission.

iterator serviceChildItems*(instance:PrivateProxyOwner):ServiceProcess =
  if instance!=nil:
    if instance.proxy!=nil:yield instance.proxy
    # A passed readiness probe is already reaped and its cgroup empty.
    # It remains owned by the instance for teardown accounting but is
    # not a long-lived service to monitor after qualification.
    if instance.probe!=nil and hasSupervisionWatches(instance.probe):
      yield instance.probe
    for engine in instance.engines:
      if engine!=nil:yield engine

proc serviceChildren*(instance:PrivateProxyOwner):seq[ServiceProcess] =
  for child in serviceChildItems(instance):
    result.add(child)

proc privateStartupAccountsMatch*(instance:PrivateProxyOwner; proxyUid,probeUid,tproxyUid,tunnelUid:uint32):bool =
  instance!=nil and validPrivateAccounts(instance.accounts,instance.owner.uid) and
    instance.accounts[parProxy].uid==proxyUid and instance.accounts[parProbe].uid==probeUid and
    instance.accounts[parTproxy].uid==tproxyUid and instance.accounts[parTunnel].uid==tunnelUid

proc verifyPrivateStartupBpfState*(instance:PrivateProxyOwner; pool:BpfPool):bool =
  result = false
  if instance==nil or not instance.bpfStaged:return false
  try:
    for i,leaf in instance.leaves:
      let opened=leaf.pin.inode in instance.cgroups and
        (i!=1 or instance.phase==piProxyProbing)
      discard privateBpfLeafClaims(instance,pool,i,opened)
    result = true
  except CatchableError:result = false

proc privateProbeNotification*(instance:PrivateProxyOwner):cint =
  if instance==nil or instance.phase!=piProxyProbing: -1.cint
  else:instance.probeNotify

proc consumePrivateProbeNotification*(instance:PrivateProxyOwner):bool =
  let fd=privateProbeNotification(instance)
  fd>=3 and eventDrainRaw(fd)==0

proc privateStartupWatches*(instance:PrivateProxyOwner):seq[ServiceWatch] =
  ## Only phase-specific progress events may wake an admission wait.
  ## In particular, a long-lived proxy or engine leader exit is never
  ## a successful readiness event.
  if instance==nil:return
  case instance.phase
  of piProxyStarting:
    for watched in supervisionWatches(instance.proxy):
      if watched.kind==swExec:result.add(watched)
  of piProxyProbing:
    result.add(supervisionWatches(instance.probe))
  of piEnginesStarting:
    for engine in instance.engines:
      for watched in supervisionWatches(engine):
        if watched.kind==swExec:result.add(watched)
  else:discard

proc requestPrivateProxyTermination*(instance:PrivateProxyOwner):bool =
  ## Issue termination without waiting for any child to exit. Gate
  ## revocation must already have been attempted by the coordinator.
  ## Stop the dependent engines/probe before requesting the proxy stop.
  ## Never retire credentials, receipts, leaves or reservations here.
  if instance==nil or instance.phase==piRetired:return true
  instance.phase=piRetiring
  result=true
  for child in @[instance.probe] & instance.engines & @[instance.proxy]:
    try:
      if not beginServiceRetirement(child):result=false
    except CatchableError:result=false
  # The journal can own an exact leaf before its process receipt exists.
  # A partially failed spawn must not escape termination.
  for leaf in instance.leaves:
    if leaf==nil or leaf.state==scgAbsent:continue
    try:
      if not terminateServiceCgroup(leaf):result=false
    except CatchableError:result=false
  if not result:instance.phase=piQuarantined

proc retirePrivateProxy*(instance:PrivateProxyOwner):ServiceRetireState =
  ## Called only after independently closing all workload gates. Stop
  ## probes and clients first, then the SOCKS server. The broker retains
  ## all cgroup/namespace pins and the reservation until it has also
  ## verified exact kernel resource removal. A timeout is quarantine.
  if instance==nil or instance.phase==piRetired:return stRetired
  instance.phase=piRetiring
  let dependent= @[instance.probe] & instance.engines
  var pending,uncertain:bool
  for child in dependent:
    # Stop every dependent even if an earlier child has an uncertain
    # receipt. Do not leave an otherwise stoppable engine running.
    if not beginServiceRetirement(child):
      uncertain=true
      continue
    case observeServiceRetirement(child)
    of stUncertain:uncertain=true
    of stPending:pending=true
    of stRetired:discard
  if uncertain:
    # Admission is already closed, but a failed dependent receipt must
    # not leave a credential-bearing SOCKS listener running. Attempt
    # exact proxy termination as well. Preserve the instance, credentials
    # and reservation until *all* child retirements are proven.
    if beginServiceRetirement(instance.proxy):
      discard observeServiceRetirement(instance.proxy)
    instance.phase=piQuarantined
    return stUncertain
  if pending:return stPending
  if not beginServiceRetirement(instance.proxy):
    instance.phase=piQuarantined
    return stUncertain
  result=observeServiceRetirement(instance.proxy)
  case result
  of stRetired:
    # The probe and every engine are now reaped. The temporary receipt
    # may be removed even when qualification failed partway through.
    if not releaseProxyProbeReceipt(instance):
      instance.phase=piQuarantined
      return stUncertain
    instance.qualifiedProxyCookie=0
    retire(instance.pair)
    instance.pair=nil
    instance.phase=piRetired
  of stUncertain:instance.phase=piQuarantined
  of stPending:discard

proc retirePrivateServiceLeaves*(instance:PrivateProxyOwner; deadline:int64):bool =
  ## Process retirement is not leaf retirement. The coordinator must
  ## first revoke and detach all private service BPF owners and remove
  ## their network policy. Never return a resource charge while a
  ## service leaf survives. An unresolved mkdir can prove absence but
  ## must never authorize killing an unknown colliding cgroup.
  if instance==nil:return true
  if instance.phase!=piRetired:return false
  result=true
  for leaf in instance.leaves:
    if leaf==nil or leaf.state==scgAbsent:continue
    if remainingMillis(deadline)<=0:
      result=false
      continue
    try:
      if leaf.state==scgPinned and (not terminateServiceCgroup(leaf) or
          not awaitServiceCgroupEmpty(leaf,deadline)):
        result=false
        continue
      if retireServiceCgroup(leaf)!=stRetired:result=false
    except CatchableError:result=false

proc privateServiceLayoutSelfTest*():bool =
  ## No kernel mutation. Check distinct roles and deterministic intent
  ## identities, including multiple engine processes and a Tunnel.
  if probeReceiptSelfTestRaw()!=1 or tcpOwnerSelfTestRaw()!=1:return false
  let transaction="0123456789abcdef0123456789abcdef"
  var plane=DataPlanePlan(privateProxy:true)
  var tproxy,tunnel:EngineProcess
  tproxy.backend.driver=dkTproxy
  tunnel.backend.driver=dkTunnel
  plane.processes= @[tproxy,tproxy,tunnel]
  plane.processes[0].listenerPort=65534
  let targets= @[ProxyTestTarget(channel:channelUdp,address:parseIpAddress("192.0.2.1"),port:4444),
    ProxyTestTarget(channel:channelUdp,address:parseIpAddress("2001:db8::1"),port:4444)]
  if startupClientPortPlan(plane,65535,targets)!=[65533'u16,65532'u16] or
      startupClientPortPlan(plane,65535,targets[0..0])!=[65533'u16,0'u16]:return false
  let slots=privateServiceLayout(transaction,42,plane)
  if slots.len!=5 or slots[0].account!=parProxy or slots[1].account!=parProbe or
      slots[2].account!=parTproxy or slots[3].account!=parTproxy or
      slots[4].account!=parTunnel:return false
  var tags=initHashSet[string]()
  for slot in slots:
    if slot.tag in tags:return false
    tags.incl(slot.tag)
  let parent=ServicePin(fd:3,device:1,inode:2)
  var hooks:array[maxKernelHooks,bool]
  for i in 0..<maxKernelHooks:hooks[i]=true
  let intents=privateServiceIntents(transaction,42,parent,plane,hooks)
  if intents.len!=9+5*maxKernelHooks:return false
  var bpfKeys=initHashSet[string]()
  for intent in intents:
    if intent.kind!=ckBpfLink:continue
    let key=intent.role & ":" & intent.tag
    if key in bpfKeys or intent.device!=parent.device or intent.objectId!=0:return false
    bpfKeys.incl(key)
  if bpfKeys.len!=5*maxKernelHooks:return false
  var accounts:PrivateServiceAccounts
  for role in PrivateAccountRole:
    accounts[role]=(uid:uint32(ord(role)+100),gid:uint32(ord(role)+200))
  if not validPrivateAccounts(accounts,1000):return false
  accounts[parTunnel]=accounts[parTproxy]
  not validPrivateAccounts(accounts,1000)
