// SPDX-License-Identifier: GPL-2.0-only
/* Shared precompiled cgroup programs. Outbound TCP/UDP projection and
 * explicitly permitted private-client transport errors. Attachment
 * requires independent nftables and exact nondelegated socket ownership.
 * Ingress narrows reply candidates, not authorization of inbound/new
 * connections or an independent conntrack-related relationship.
 * An explicit DNS infrastructure role additionally owns one exact native-family
 * listener. Independent nftables must authorize every request and reply;
 * the listener never grants outbound connect to an arbitrary destination.
 * Private SOCKS and HEV roles have distinct listener, local control,
 * transparent return and socket-option contracts. Their aggregate flow
 * and rate limits require the independently qualified E/H boundaries.
 * No per-packet allocation, socket redirect, address rewrite or bypass. */
#include <linux/bpf.h>
#include <linux/in.h>
#include <linux/tcp.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <asm/socket.h>
#include <bpf/bpf_helpers.h>
#ifndef barrier_var
#define barrier_var(var) asm volatile("" : "+r"(var))
#endif
#include <bpf/bpf_endian.h>
#include <bpf/bpf_core_read.h>
#include "managed_network_bpf_abi.h"

#define MN_INET 2
#define MN_INET6 10
#define MN_STREAM 1
#define MN_DGRAM 2

/* Loader sizes these maps before load from verified reservations.
 * Defaults are deliberately minimal: not usable as an open policy. */
struct {
    __uint(type,BPF_MAP_TYPE_HASH);
    __uint(max_entries,1);
    __uint(map_flags,BPF_F_RDONLY_PROG);
    __type(key,__u64);
    __type(value,struct mn_owner);
} mn_owners SEC(".maps");
struct {
    __uint(type,BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries,1);
    __uint(map_flags,BPF_F_NO_PREALLOC|BPF_F_RDONLY_PROG);
    __type(key,struct mn_address_key);
    __type(value,__u32);
} mn_addresses SEC(".maps");
struct {
    __uint(type,BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries,1);
    __uint(map_flags,BPF_F_NO_PREALLOC|BPF_F_RDONLY_PROG);
    __type(key,struct mn_port_key);
    __type(value,__u8);
} mn_ports SEC(".maps");
/* Preallocated hashes, never evict a live authorization or accounting
 * entry. Socket create/release, not packet processing, changes these. */
struct {
    __uint(type,BPF_MAP_TYPE_HASH);
    __uint(max_entries,1);
    __type(key,__u64);
    __type(value,struct mn_socket_cap);
} mn_socket_caps SEC(".maps");
struct {
    __uint(type,BPF_MAP_TYPE_HASH);
    __uint(max_entries,1);
    __type(key,__u64);
    __type(value,struct mn_socket_id);
} mn_socket_ids SEC(".maps");

static __always_inline int same_scope(const __u8 a[8],const __u8 b[8])
{
    __u64 x,y;
    __builtin_memcpy(&x,a,8);
    __builtin_memcpy(&y,b,8);
    return x==y;
}
static __always_inline struct mn_socket_cap *socket_cap(__u64 id,const struct mn_owner *o)
{
    struct mn_socket_cap *q=bpf_map_lookup_elem(&mn_socket_caps,&id);
    if(!q||(!o->socket_limit&&!o->connect_rate)||q->limit!=o->socket_limit||
       q->tcp_limit!=o->tcp_limit||q->udp_limit!=o->udp_limit||
       q->limit>MN_SOCKET_MAX||q->tcp_limit>q->limit||q->udp_limit>q->limit||
       (__u64)q->tcp_limit+q->udp_limit<q->limit||
       !same_scope(q->scope,o->scope))return 0;
    return q;
}
static __always_inline const struct mn_owner *owner_with_cap(__u64 id,
                                                             struct mn_socket_cap **cap_out)
{
    if(cap_out)*cap_out=0;
    if(!id)return 0;
    const struct mn_owner *o=bpf_map_lookup_elem(&mn_owners,&id);
    if(!o||o->open!=1)return 0;
    if((o->listener_channels&MN_PRIVATE_ROLE_MASK)&&!mn_private_socket_quota_valid(o))return 0;
    /* A private role must have an independently reserved rate row.
     * Missing or partial rate policy is never an unmetered fallback. */
    if(o->socket_limit||o->connect_rate||(o->listener_channels&MN_PRIVATE_ROLE_MASK)) {
        if(!o->rx_bytes||!o->tx_bytes||!o->rx_packets||!o->tx_packets||!o->connect_rate)return 0;
        struct mn_socket_cap *q=socket_cap(id,o);
        if(!q||mn_socket_fault(q->fault,o)||(!o->socket_limit&&q->live))return 0;
        if(cap_out)*cap_out=q;
    }
    return o;
}
static __always_inline const struct mn_owner *owner(__u64 id)
{
    return owner_with_cap(id,0);
}
static __always_inline int socket_owned(const struct mn_owner *o,__u64 id,
                                        __u64 cookie,__u32 family,__u32 protocol)
{
    if(!o)return 0;
    if(!mn_socket_metered(o,protocol))return 1;
    if(!cookie)return 0;
    const struct mn_socket_id *row=bpf_map_lookup_elem(&mn_socket_ids,&cookie);
    return row&&row->cgroup==id&&same_scope(row->scope,o->scope)&&
        row->family==family&&row->protocol==protocol;
}
/* The independent inbound lane needs a positively authorized explicit
 * post-bind on this same creation cookie, not an ephemeral autobind. */
static __always_inline int listener_cookie_port(const struct mn_owner *o,__u64 id,
                                                  __u64 cookie,__u32 family,__u32 port,
                                                  __u32 ifindex,int publish)
{
    __u64 expected=mn_udp_listener_receipt(port,ifindex);
    if(!o||!o->socket_limit||!cookie||!expected||
       (family!=MN_INET&&family!=MN_INET6))return 0;
    struct mn_socket_id *row=bpf_map_lookup_elem(&mn_socket_ids,&cookie);
    if(!row||row->cgroup!=id||!same_scope(row->scope,o->scope)||
       row->family!=family||row->protocol!=IPPROTO_UDP)return 0;
    if(!(o->related_errors&MN_HOST_UDP_LISTENERS))return 0;
    struct mn_socket_cap *q=socket_cap(id,o);
    if(!q||mn_socket_fault(q->fault,o))return 0;
    __u32 used=family==MN_INET?MN_SOCKET_LISTENER4_USED:MN_SOCKET_LISTENER6_USED;
    __u64 receipt=*(const volatile __u64 *)&row->listener_receipt;
    if(!publish||receipt)
        return (q->fault&used)&&mn_udp_listener_receipt_matches(receipt,port,ifindex);
    /* A conntrack entry in the lease zone can outlive close. A new
     * UDP cookie must never inherit that association. Each family
     * admits one exact binding per lease. Close retains the receipt
     * until the BPF gate has closed and all lease sockets have drained.
     * The separate conntrack reservation survives that drain. The
     * interface and port become visible in one indivisible publication. */
    __u32 flags=__sync_fetch_and_or(&q->fault,used);
    if((flags&used)||mn_socket_fault(flags,o))return 0;
    return __sync_val_compare_and_swap(&row->listener_receipt,0,expected)==0;
}
static __always_inline int tcp_listener_cookie_port(const struct mn_owner *o,__u64 id,
                                                    __u64 cookie,__u32 family,__u32 port)
{
    if(!o||!o->socket_limit||!cookie||!port||port>65535||
       (family!=MN_INET&&family!=MN_INET6))return 0;
    struct mn_socket_id *row=bpf_map_lookup_elem(&mn_socket_ids,&cookie);
    if(!row||row->cgroup!=id||!same_scope(row->scope,o->scope)||
       row->family!=family||row->protocol!=IPPROTO_TCP)return 0;
    if(!(o->related_errors&MN_HOST_TCP_LISTENERS))return 0;
    struct mn_socket_cap *q=socket_cap(id,o);
    if(!q||mn_socket_fault(q->fault,o))return 0;
    __u32 used=family==MN_INET?MN_SOCKET_TCP_LISTENER4_USED:MN_SOCKET_TCP_LISTENER6_USED;
    if(row->listener_port)
        return (q->fault&used)&&row->listener_port==port;
    __u32 flags=__sync_fetch_and_or(&q->fault,used);
    if((flags&used)||mn_socket_fault(flags,o))return 0;
    return __sync_val_compare_and_swap(&row->listener_port,0,port)==0;
}
/* A positive post-bind receipt makes this a listener socket for its
 * entire lifetime. It must never fall back to the ordinary outbound
 * ACL just because its selected inbound peer did not match. */
static __always_inline int udp_listener_bound(const struct mn_owner *o,__u64 id,
                                               __u64 cookie,__u32 family)
{
    struct mn_socket_id *row=bpf_map_lookup_elem(&mn_socket_ids,&cookie);
    if(!row||row->cgroup!=id||!same_scope(row->scope,o->scope)||
       row->family!=family||row->protocol!=IPPROTO_UDP)return -1;
    __u64 receipt=*(const volatile __u64 *)&row->listener_receipt;
    if(!mn_udp_listener_receipt_valid(receipt))return -1;
    return receipt!=0;
}
/* All cookie rows are published only after a successful atomic
 * reservation. Deleting a cookie exactly once authorizes subtraction
 * of its original protocol lane. Any impossible counter state closes
 * the owner instead of wrapping into a new allowance. */
static __always_inline void socket_uncharge(struct mn_socket_cap *q,__u32 protocol)
{
    #pragma clang loop unroll(disable)
    for(int i=0;i<16;++i) {
        __u64 old=*(const volatile __u64 *)&q->live,next=0;
        if(mn_socket_count_next(old,q->limit,q->tcp_limit,q->udp_limit,protocol,0,&next)!=1)
            break;
        if(__sync_val_compare_and_swap(&q->live,old,next)==old)return;
    }
    /* A lost update retains the charge. Never manufacture credit from
     * an impossible state or a failed bounded retirement CAS. */
    __sync_fetch_and_or(&q->fault,MN_SOCKET_FAULT);
}
/* Bounded atomic admission, not a shaping queue. Contention or an
 * unavailable rate denies rather than allowing an unmetered packet. */
static __always_inline int rate_take(__u64 *at,__u64 now,__u64 amount,__u32 rate)
{
    #pragma clang loop unroll(disable)
    for(int i=0;i<16;++i) {
        __u64 old=*(const volatile __u64 *)at;
        __u64 next=mn_rate_next(old,now,amount,rate);
        if(!next)return 0;
        if(__sync_val_compare_and_swap(at,old,next)==old)return 1;
    }
    return 0;
}
static __always_inline int selected(const struct mn_owner *o,__u32 family,__u32 proto)
{
    if(!o)return 0;
    if(family==MN_INET) {if(!(o->families&1))return 0;}
    else if(family==MN_INET6) {if(!(o->families&2))return 0;}
    else return 0;
    if(proto==IPPROTO_TCP)return !!(o->channels&1);
    if(proto==IPPROTO_UDP)return !!(o->channels&2);
    if(proto==IPPROTO_ICMP)return family==MN_INET&&(o->channels&4);
    if(proto==IPPROTO_ICMPV6)return family==MN_INET6&&(o->channels&4);
    return 0;
}
static __always_inline __u32 private_role(const struct mn_owner *o)
{
    if(!o||!mn_private_socket_quota_valid(o)||o->host_local||o->tune_tcp)return 0;
    __u32 tag=o->listener_channels&MN_PRIVATE_ROLE_MASK;
    if(!(o->listener_channels&MN_PRIVATE_CHANNEL_MASK)||
       (o->listener_channels&~(MN_PRIVATE_ROLE_MASK|MN_PRIVATE_CHANNEL_MASK)))return 0;
    return tag==MN_PRIVATE_PROXY||tag==MN_PRIVATE_PROBE||
        tag==MN_PRIVATE_TPROXY||tag==MN_PRIVATE_TUNNEL?tag:0;
}
static __always_inline int private_mapped_v4_proxy(const struct mn_owner *o)
{
    return private_role(o)==MN_PRIVATE_PROXY &&
        (o->related_errors&MN_PRIVATE_MAPPED_V4_LOOPBACK)!=0;
}
static __always_inline int private_socket_family_allowed(const struct mn_owner *o,
                                                         __u32 family,__u32 proto)
{
    if(!o)return 0;
    if(selected(o,family,proto))return 1;
    if(family!=MN_INET6||!(o->related_errors&MN_PRIVATE_MAPPED_V4_LOOPBACK)||
       !selected(o,MN_INET,proto))return 0;
    __u32 role=private_role(o);
    return role==MN_PRIVATE_PROXY||role==MN_PRIVATE_TPROXY||role==MN_PRIVATE_TUNNEL;
}
static __always_inline int private_channel(const struct mn_owner *o,__u32 proto)
{
    return proto==IPPROTO_TCP?(o->listener_channels&1):
           proto==IPPROTO_UDP?(o->listener_channels&2):0;
}
static __always_inline int private_loopback4(const __u8 address[16])
{
    __u32 ip=0;
    __builtin_memcpy(&ip,address,4);
    return ip==bpf_htonl(0x7f000001U);
}
static __always_inline int private_loopback4_mapped6(const __u32 ip[4])
{
    return !ip[0] && !ip[1] && ip[2]==bpf_htonl(0x0000ffffU) &&
        ip[3]==bpf_htonl(0x7f000001U);
}
static __always_inline __be16 private_listener_port(const struct mn_owner *o)
{
    __be16 port;
    __builtin_memcpy(&port,o->listener_port,2);
    return port;
}
static __always_inline __be16 private_control_port(const struct mn_owner *o,__u32 role)
{
    return role==MN_PRIVATE_TPROXY?bpf_htons((__u16)o->notsent_lowat):
        private_listener_port(o);
}
static __always_inline int private_application(const struct mn_owner *o,
                                                __u32 family,const __u8 address[16])
{
    if(family==MN_INET)
        return o->listener_family==MN_INET&&same_scope(address,o->listener_address)&&
            same_scope(address+8,o->listener_address+8);
    return family==MN_INET6&&o->listener_extra6==1&&
        same_scope(address,o->listener_address6)&&same_scope(address+8,o->listener_address6+8);
}
/* A relay requires both live, mutually referenced startup owners.
 * The probe row is still the single atomic cookie/tuple grant. */
static __always_inline int private_startup_relay(const struct mn_owner *o,__u64 id,__u32 role,
                                        __u64 cookie,__be16 local,__be16 remote)
{
    const struct mn_owner *proxy=o,*probe=o;
    __u64 proxy_id=id,probe_id=id;
    if(role==MN_PRIVATE_PROXY) {
        __builtin_memcpy(&probe_id,o->listener_address,8);
        probe=owner(probe_id);
    } else if(role==MN_PRIVATE_PROBE) {
        __builtin_memcpy(&proxy_id,o->listener_address6,8);
        proxy=owner(proxy_id);
    } else return 0;
    if(!mn_startup_pair_matches(proxy,proxy_id,probe,probe_id))return 0;
    __u64 client_cookie=0,relay_cookie=0;
    __builtin_memcpy(&client_cookie,probe->congestion,8);
    __builtin_memcpy(&relay_cookie,probe->congestion+8,8);
    __u64 control_cookie=mn_startup_control_cookie(probe);
    if(!control_cookie||!probe->tcp_limit||
       !socket_owned(probe,probe_id,control_cookie,MN_INET,IPPROTO_TCP)||
       !socket_owned(probe,probe_id,client_cookie,MN_INET,IPPROTO_UDP)||
       !(socket_owned(proxy,proxy_id,relay_cookie,MN_INET,IPPROTO_UDP)||
         (private_mapped_v4_proxy(proxy)&&
          socket_owned(proxy,proxy_id,relay_cookie,MN_INET6,IPPROTO_UDP))))return 0;
    return mn_startup_relay_matches(probe,role==MN_PRIVATE_PROXY,cookie,
        bpf_ntohs(local),bpf_ntohs(remote),bpf_ktime_get_ns());
}
/* Constant-time O(1) verification of an authenticated SOCKS5 UDP ASSOCIATE
 * live relay receipt. Published either explicitly by publishLiveRelay or
 * claimed exactly once on the first live datagram via private_claim_live_relay
 * against the broker-pinned proxy owner in engine->congestion[0..15]. */
static __always_inline int private_live_relay(const struct mn_owner *o,__u64 id,__u32 role,
                                              __u64 cookie,__be16 local,__be16 remote)
{
    if(role!=MN_PRIVATE_PROXY&&role!=MN_PRIVATE_TPROXY&&role!=MN_PRIVATE_TUNNEL)return 0;
    if(!cookie||!local||!remote||!private_channel(o,IPPROTO_UDP))return 0;
    const struct mn_socket_id *row=bpf_map_lookup_elem(&mn_socket_ids,&cookie);
    if(!row||row->cgroup!=id||!same_scope(row->scope,o->scope)||
       row->protocol!=IPPROTO_UDP||(row->family!=MN_INET&&row->family!=MN_INET6))return 0;
    __u16 lport=bpf_ntohs(local),rport=bpf_ntohs(remote);
    __u64 receipt=*(const volatile __u64 *)&row->listener_receipt;
    return mn_live_relay_receipt_matches(receipt,lport,rport);
}
/* Check whether the broker-pinned proxy owner currently holds an unclaimed
 * pending loopback UDP relay port (needed when an engine calls connect() or
 * unbound sendmsg() before the kernel assigns its ephemeral local port). */
static __always_inline int private_has_pending_relay(const struct mn_owner *engine,
                                                     __be16 relay_port)
{
    __u64 proxy_id=0;
    __u8 proxy_scope[8]={};
    __builtin_memcpy(&proxy_id,engine->congestion,8);
    __builtin_memcpy(proxy_scope,engine->congestion+8,8);
    const struct mn_owner *proxy=owner(proxy_id);
    if(!proxy_id||!proxy||private_role(proxy)!=MN_PRIVATE_PROXY||
       !private_channel(proxy,IPPROTO_UDP)||!same_scope(proxy->scope,proxy_scope))return 0;
    __u64 port_key=mn_relay_port_key(proxy_id,bpf_ntohs(relay_port));
    const struct mn_socket_id *reg=bpf_map_lookup_elem(&mn_socket_ids,&port_key);
    if(!reg||reg->protocol!=MN_RELAY_PORT_PROTO||reg->cgroup!=proxy_id||
       !same_scope(reg->scope,proxy_scope))return 0;
    __u64 proxy_cookie=reg->listener_receipt;
    const struct mn_socket_id *proxy_row=bpf_map_lookup_elem(&mn_socket_ids,&proxy_cookie);
    if(!proxy_row||proxy_row->cgroup!=proxy_id||!same_scope(proxy_row->scope,proxy_scope)||
       proxy_row->protocol!=IPPROTO_UDP)return 0;
    __u64 receipt=*(const volatile __u64 *)&proxy_row->listener_receipt;
    return mn_live_relay_pending_port(receipt)==bpf_ntohs(relay_port);
}
/* First live UDP datagram pairs only the broker-pinned engine owner with the
 * one pending proxy relay port. Each side is claimed exactly once by CAS. */
static __always_inline int private_claim_live_relay(const struct mn_owner *engine,
                                                    __u64 engine_id,__u64 engine_cookie,
                                                    __be16 engine_port,__be16 relay_port)
{
    if(!engine_cookie||!engine_port||!relay_port||engine_port==relay_port)return 0;
    __u64 proxy_id=0;
    __u8 proxy_scope[8]={};
    __builtin_memcpy(&proxy_id,engine->congestion,8);
    __builtin_memcpy(proxy_scope,engine->congestion+8,8);
    const struct mn_owner *proxy=owner(proxy_id);
    if(!proxy_id||!proxy||private_role(proxy)!=MN_PRIVATE_PROXY||
       !private_channel(proxy,IPPROTO_UDP)||!same_scope(proxy->scope,proxy_scope))return 0;
    __u64 port_key=mn_relay_port_key(proxy_id,bpf_ntohs(relay_port));
    const struct mn_socket_id *reg=bpf_map_lookup_elem(&mn_socket_ids,&port_key);
    if(!reg||reg->protocol!=MN_RELAY_PORT_PROTO||reg->cgroup!=proxy_id||
       !same_scope(reg->scope,proxy_scope))return 0;
    __u64 proxy_cookie=reg->listener_receipt;
    struct mn_socket_id *proxy_row=bpf_map_lookup_elem(&mn_socket_ids,&proxy_cookie);
    struct mn_socket_id *engine_row=bpf_map_lookup_elem(&mn_socket_ids,&engine_cookie);
    if(!proxy_row||!engine_row||proxy_row->cgroup!=proxy_id||
       !same_scope(proxy_row->scope,proxy_scope)||proxy_row->protocol!=IPPROTO_UDP||
       engine_row->cgroup!=engine_id||!same_scope(engine_row->scope,engine->scope)||
       engine_row->protocol!=IPPROTO_UDP)return 0;
    __u64 pending=*(const volatile __u64 *)&proxy_row->listener_receipt;
    if(mn_live_relay_pending_port(pending)!=bpf_ntohs(relay_port))return 0;
    __u64 live=mn_live_relay_receipt(bpf_ntohs(relay_port),bpf_ntohs(engine_port),1);
    __u64 engine_live=mn_live_relay_receipt(bpf_ntohs(engine_port),bpf_ntohs(relay_port),1);
    if(!live||!engine_live||
       __sync_val_compare_and_swap(&proxy_row->listener_receipt,pending,live)!=pending)return 0;
    if(__sync_val_compare_and_swap(&engine_row->listener_receipt,0,engine_live)!=0) {
        __sync_val_compare_and_swap(&proxy_row->listener_receipt,live,pending);
        return 0;
    }
    bpf_map_delete_elem(&mn_socket_ids,&port_key);
    return 1;
}
static __always_inline int private_proxy_loopback_packet(struct __sk_buff *skb,
                           const struct mn_owner *o,__u32 proto,__be16 local,__be16 remote)
{
    int mapped = 0;
    if(private_mapped_v4_proxy(o) && skb->family==MN_INET6) {
        __u32 local6[4]={skb->local_ip6[0],skb->local_ip6[1],skb->local_ip6[2],skb->local_ip6[3]};
        mapped = private_loopback4_mapped6(local6);
    }
    if(!local||!remote||(!mapped &&
       (skb->family!=MN_INET||skb->local_ip4!=bpf_htonl(0x7f000001U)))||
       skb->local_port!=bpf_ntohs(local))return 0;
    if(proto==IPPROTO_TCP) {
        if(local!=private_listener_port(o))return 0;
    } else if(proto!=IPPROTO_UDP||!private_channel(o,proto))return 0;
    /* An accepted stream or connected relay must still identify its
     * actual loopback peer. Unconnected listener/relay packets require
     * the independent E owner/association fence. */
    if(mapped) {
        __u32 r0=skb->remote_ip6[0],r1=skb->remote_ip6[1],r2=skb->remote_ip6[2],r3=skb->remote_ip6[3];
        __u32 remote6[4]={r0,r1,r2,r3};
        if(skb->remote_port)
            return private_loopback4_mapped6(remote6)&&
                skb->remote_port==bpf_htonl((__u32)bpf_ntohs(remote));
        __u32 any=(r0|r1)|(r2|r3);
        barrier_var(any);
        return any==0;
    }
    __u32 remote4=skb->remote_ip4;
    if(skb->remote_port)
        return remote4==bpf_htonl(0x7f000001U)&&
            skb->remote_port==bpf_htonl((__u32)bpf_ntohs(remote));
    return remote4==0;
}
static __always_inline int dns_listener(const struct mn_owner *o,__u32 family,__u32 proto,
                                        const __u8 address[16],__be16 port)
{
    if(!selected(o,family,proto)||o->listener_channels!=3||!port)return 0;
    __u8 bit=proto==IPPROTO_TCP?1:2;
    __be16 expected_port;
    __builtin_memcpy(&expected_port,o->listener_port,2);
    if(!(o->listener_channels&bit)||port!=expected_port)return 0;
    if(o->listener_family==family&&same_scope(address,o->listener_address)&&
       same_scope(address+8,o->listener_address+8))return 1;
    return family==MN_INET6&&o->listener_extra6==1&&
        same_scope(address,o->listener_address6)&&same_scope(address+8,o->listener_address6+8);
}
static __always_inline int dns_listener4(const struct mn_owner *o,__u32 proto,
                                         __be32 address,__be16 port)
{
    __u8 bytes[16]={};
    __builtin_memcpy(bytes,&address,4);
    return dns_listener(o,MN_INET,proto,bytes,port);
}
static __always_inline int dns_listener_socket(const struct mn_owner *o,
                                               struct bpf_sock *sk)
{
    if(!sk||sk->src_port>65535)return 0;
    __be16 port=bpf_htons((__u16)sk->src_port);
    if(sk->family==MN_INET)return dns_listener4(o,sk->protocol,sk->src_ip4,port);
    if(sk->family!=MN_INET6)return 0;
    __u32 ip[4]={sk->src_ip6[0],sk->src_ip6[1],sk->src_ip6[2],sk->src_ip6[3]};
    return dns_listener(o,MN_INET6,sk->protocol,(const __u8*)ip,port);
}
/* A listener packet must belong to the socket bound to that endpoint,
 * not simply to another socket in the same service cgroup that happens
 * to construct matching packet headers. The independent nft listener
 * rules still enforce the original request and reply state. */
static __always_inline int dns_listener_packet(struct __sk_buff *skb,const struct mn_owner *o,
                                               __u8 family,__u8 proto,
                                               const __u8 local[16],const __u8 remote[16],
                                               __be16 local_port,__be16 remote_port)
{
    if(!dns_listener(o,family,proto,local,local_port)||
       skb->family!=family||skb->local_port!=bpf_ntohs(local_port)||!remote_port)return 0;
    int connected=skb->remote_port!=0;
    if(proto==IPPROTO_UDP&&connected)return 0;
    if(connected&&skb->remote_port!=bpf_htonl((__u32)bpf_ntohs(remote_port)))return 0;
    if(family==MN_INET) {
        __u32 l=0,r=0;
        __builtin_memcpy(&l,local,4);
        __builtin_memcpy(&r,remote,4);
        return skb->local_ip4==l&&(connected?skb->remote_ip4==r:!skb->remote_ip4);
    }
    if(family!=MN_INET6)return 0;
    __u32 l[4]={skb->local_ip6[0],skb->local_ip6[1],skb->local_ip6[2],skb->local_ip6[3]};
    __u32 r[4]={skb->remote_ip6[0],skb->remote_ip6[1],skb->remote_ip6[2],skb->remote_ip6[3]};
    const __u8 *lip=(const __u8*)l,*rip=(const __u8*)r;
    if(!same_scope(lip,local)||!same_scope(lip+8,local+8))return 0;
    if(connected)return same_scope(rip,remote)&&same_scope(rip+8,remote+8);
    __u32 rem_any=(r[0]|r[1])|(r[2]|r[3]);
    barrier_var(rem_any);
    return rem_any==0;
}
static __always_inline int tuple_lane_keyed(const struct mn_owner *o,__u8 family,__u8 proto,
                                       const __u8 address[16],__be16 port,__u8 lane,
                                       __be16 local_port)
{
    /* A port prefix can include zero to encode the valid port range compactly. */
    if(!port||!selected(o,family,proto)||
       ((lane==MN_INBOUND_PEER_LANE)!=(local_port!=0)))return 0;
    struct mn_address_key a;
    __builtin_memset(&a,0,sizeof(a));
    a.prefix_length=family==MN_INET?128:224;
    a.family=family;
    a.protocol=proto|lane;
    __builtin_memcpy(a.scope,o->scope,sizeof(a.scope));
    __builtin_memcpy(a.reserved,&local_port,sizeof(a.reserved));
    __builtin_memcpy(a.address,address,sizeof(a.address));
    __u32 *id=bpf_map_lookup_elem(&mn_addresses,&a);
    if(!id||!*id)return 0;
    struct mn_port_key p;
    __builtin_memset(&p,0,sizeof(p));
    p.prefix_length=112;
    __builtin_memcpy(p.scope,o->scope,sizeof(p.scope));
    __be32 policy=bpf_htonl(*id);
    __builtin_memcpy(p.policy,&policy,sizeof(policy));
    __builtin_memcpy(p.port,&port,sizeof(port));
    __u8 *allow=bpf_map_lookup_elem(&mn_ports,&p);
    return allow&&*allow==1;
}
static __always_inline int tuple_lane(const struct mn_owner *o,__u8 family,__u8 proto,
                                       const __u8 address[16],__be16 port,__u8 lane)
{
    return tuple_lane_keyed(o,family,proto,address,port,lane,0);
}
static __always_inline int tuple(const struct mn_owner *o,__u8 family,__u8 proto,
                                  const __u8 address[16],__be16 port)
{
    return tuple_lane(o,family,proto,address,port,0);
}
static __always_inline int listener_bind(const struct mn_owner *o,__u8 family,__u8 proto,
                                          const __u8 address[16],__be16 port)
{
    /* The existing cookie checks in bind/post-bind are mandatory.
     * This local endpoint lane is never consulted for packet, connect
     * or sendmsg authorization. No inbound flow is released here. */
    if(!o||!(o->host_local==1||(o->related_errors&MN_ROUTED_LISTENERS))||
       !o->socket_limit||o->listener_channels)return 0;
    if(family==MN_INET6) {
        __u32 ip[4];
        __builtin_memcpy(ip,address,16);
        if((!ip[0]&&!ip[1]&&!ip[2]&&!ip[3])||
           (!ip[0]&&!ip[1]&&ip[2]==bpf_htonl(0x0000ffff)))return 0;
    } else {
        __u32 ip=0;
        __builtin_memcpy(&ip,address,4);
        if(family!=MN_INET||!ip)return 0;
    }
    return tuple_lane(o,family,proto,address,port,MN_LISTENER_BIND_LANE);
}
/* Resolve the exact immutable interface lane at post-bind as well as
 * packet time. A stale/partial index cannot produce a cookie receipt.
 * This is the selected ingress interface, not sk->bound_dev_if: a
 * non-wildcard local address may receive on another H interface. */
static __always_inline __u32 listener_ingress_ifindex(const struct mn_owner *o,__u8 family,
                                                       const __u8 local[16],__be16 port)
{
    if(!listener_bind(o,family,IPPROTO_UDP,local,port))return 0;
    struct mn_address_key key;
    __builtin_memset(&key,0,sizeof(key));
    key.prefix_length=family==MN_INET?128:224;
    key.family=family;
    key.protocol=IPPROTO_UDP|MN_LISTENER_IFINDEX_LANE;
    __builtin_memcpy(key.scope,o->scope,sizeof key.scope);
    __builtin_memcpy(key.address,local,sizeof key.address);
    const __u32 *ifindex=bpf_map_lookup_elem(&mn_addresses,&key);
    return ifindex&&*ifindex<=0x7fffffffU?*ifindex:0;
}
/* Policy match for an exact, native-family, unconnected UDP listener.
 * Callers already proved the creation cookie. The independent nft
 * owner must still prove original inbound direction, ingress device,
 * conntrack state, quotas and reply direction; this is not that grant.
 * No wildcard, mapped socket, connect authorization or passive TCP
 * child can inherit this lane. */
static __always_inline int listener_udp_peer(const struct mn_owner *o,__u8 family,
                                               const __u8 local[16],const __u8 remote[16],
                                               __be16 local_port,__be16 remote_port)
{
    return listener_bind(o,family,IPPROTO_UDP,local,local_port)&&
        tuple_lane_keyed(o,family,IPPROTO_UDP,remote,remote_port,MN_INBOUND_PEER_LANE,local_port);
}
static __always_inline int listener_udp_socket_peer(const struct mn_owner *o,
                                                     struct bpf_sock *sk,__u8 family,
                                                     const __u8 remote[16],__be16 remote_port,
                                                     __u64 id,__u64 cookie)
{
    if(!sk)return 0;
    __u32 src_port=sk->src_port;
    if(sk->family!=family||sk->protocol!=IPPROTO_UDP||
       !src_port||src_port>65535||sk->dst_port)return 0;
    __be16 local_port=bpf_htons((__u16)src_port);
    if(family==MN_INET) {
        __u8 local[16]={};
        if(sk->dst_ip4)return 0;
        __u32 ip=sk->src_ip4;
        __builtin_memcpy(local,&ip,4);
        return listener_cookie_port(o,id,cookie,family,src_port,
                   listener_ingress_ifindex(o,family,local,local_port),0)&&
            listener_udp_peer(o,family,local,remote,local_port,remote_port);
    }
    if(family!=MN_INET6)return 0;
    __u32 dst_any=(sk->dst_ip6[0]|sk->dst_ip6[1])|(sk->dst_ip6[2]|sk->dst_ip6[3]);
    barrier_var(dst_any);
    if(dst_any)return 0;
    __u32 local[4]={sk->src_ip6[0],sk->src_ip6[1],sk->src_ip6[2],sk->src_ip6[3]};
    return listener_cookie_port(o,id,cookie,family,src_port,
               listener_ingress_ifindex(o,family,(const __u8*)local,local_port),0)&&
        listener_udp_peer(o,family,(const __u8*)local,remote,local_port,remote_port);
}
static __always_inline int listener_udp_packet_peer(struct __sk_buff *skb,const struct mn_owner *o,
                                                     __u8 family,const __u8 local[16],const __u8 remote[16],
                                                     __be16 local_port,__be16 remote_port,__u64 id,
                                                     int ingress)
{
    __u32 ifindex=listener_ingress_ifindex(o,family,local,local_port);
    if(!ifindex||skb->family!=family||skb->local_port!=bpf_ntohs(local_port)||skb->remote_port||
       !listener_cookie_port(o,id,bpf_get_socket_cookie(skb),family,skb->local_port,ifindex,0)||
       !listener_udp_peer(o,family,local,remote,local_port,remote_port))return 0;
    if(ingress&&skb->ingress_ifindex!=ifindex)return 0;
    if(family==MN_INET) {
        __u32 ip=0;
        __builtin_memcpy(&ip,local,4);
        __u32 l4=skb->local_ip4;
        __u32 r4=skb->remote_ip4;
        barrier_var(r4);
        return l4==ip&&!r4;
    }
    if(family!=MN_INET6)return 0;
    __u32 rem_any=(skb->remote_ip6[0]|skb->remote_ip6[1])|(skb->remote_ip6[2]|skb->remote_ip6[3]);
    barrier_var(rem_any);
    if(rem_any)return 0;
    __u32 ip[4]={skb->local_ip6[0],skb->local_ip6[1],skb->local_ip6[2],skb->local_ip6[3]};
    return same_scope((const __u8*)ip,local)&&same_scope((const __u8*)ip+8,local+8);
}
static __always_inline int tune(struct bpf_sock_addr *ctx,const struct mn_owner *o,__u64 id)
{
    if(!o->tune_tcp)return 1;
    if(ctx->protocol!=IPPROTO_TCP||ctx->type!=MN_STREAM)return 1;
    /* Only the first authorized connect on a created, owned TCP socket
     * can install initial performance settings. A failed connection may
     * leave TCP_CLOSE and be retried; never overwrite application tuning
     * on that retry. An incomplete helper sequence is terminal for this
     * cookie, not an authorization to connect with unknown settings. */
    struct bpf_sock *sk=ctx->sk;
    if(!sk||!o->socket_limit)return 0;
    __u32 sk_state=sk->state;
    __u64 cookie=bpf_get_socket_cookie(ctx);
    if(!cookie)return 0;
    struct mn_socket_id *row=bpf_map_lookup_elem(&mn_socket_ids,&cookie);
    if(!row||row->cgroup!=id||!same_scope(row->scope,o->scope)||
       row->family!=ctx->family||row->protocol!=IPPROTO_TCP)return 0;
    if(*(const volatile __u32 *)&row->tune_state==MN_TUNE_APPLIED)return 1;
    if(sk_state!=7)return 0;
    if(o->tune_tcp!=1||o->nodelay>1||!o->notsent_lowat||
       o->notsent_lowat>0x7fffffffU)return 0;
    char cc[16]={};
    __builtin_memcpy(cc,o->congestion,sizeof(cc));
    if(!cc[0]||cc[15])return 0;
    int no=(int)o->nodelay;
    __u32 low=o->notsent_lowat;
    __u32 previous=__sync_val_compare_and_swap(&row->tune_state,MN_TUNE_NEW,MN_TUNE_BUSY);
    if(previous!=MN_TUNE_NEW)return previous==MN_TUNE_APPLIED;
    if(bpf_setsockopt(ctx,IPPROTO_TCP,TCP_CONGESTION,cc,sizeof(cc))||
       bpf_setsockopt(ctx,IPPROTO_TCP,TCP_NODELAY,&no,sizeof(no))||
       bpf_setsockopt(ctx,IPPROTO_TCP,TCP_NOTSENT_LOWAT,&low,sizeof(low))) {
        __sync_val_compare_and_swap(&row->tune_state,MN_TUNE_BUSY,MN_TUNE_FAILED);
        return 0;
    }
    return __sync_val_compare_and_swap(&row->tune_state,MN_TUNE_BUSY,MN_TUNE_APPLIED)==MN_TUNE_BUSY;
}
static __always_inline int address_check(struct bpf_sock_addr *ctx,int v6,int connecting)
{
    __u64 id=bpf_get_current_cgroup_id();
    struct mn_socket_cap *q=0;
    const struct mn_owner *o=owner_with_cap(id,&q);
    if(!o||!private_socket_family_allowed(o,ctx->family,ctx->protocol)||
       ctx->user_port>65535||
       (mn_socket_metered(o,ctx->protocol)&&!socket_owned(o,id,bpf_get_socket_cookie(ctx),ctx->family,ctx->protocol)))return 0;
    if((ctx->protocol==IPPROTO_TCP&&ctx->type!=MN_STREAM)||
       (ctx->protocol==IPPROTO_UDP&&ctx->type!=MN_DGRAM))return 0;
    __u8 address[16]={};
    __u8 family=v6?MN_INET6:MN_INET;
    if(v6) {
        if(ctx->user_ip6[0]==0&&ctx->user_ip6[1]==0&&
           ctx->user_ip6[2]==bpf_htonl(0x0000ffff)) {
            family=MN_INET;
            __u32 ip=ctx->user_ip6[3];
            __builtin_memcpy(address,&ip,4);
        } else {
            __u32 ip[4]={ctx->user_ip6[0],ctx->user_ip6[1],ctx->user_ip6[2],ctx->user_ip6[3]};
            __builtin_memcpy(address,ip,16);
        }
    } else {
        __u32 ip=ctx->user_ip4;
        __builtin_memcpy(address,&ip,4);
    }
    __u32 role=private_role(o);
    if(role) {
        __be16 port=(__be16)ctx->user_port;
        if(!port)return 0;
        /* Count private connect attempts even when the subsequent ACL
         * denies them. This is separate from conntrack admission. */
        if(connecting) {
            if(!q||mn_socket_fault(q->fault,o)||!rate_take(&q->connect_at,bpf_ktime_get_ns(),1,o->connect_rate))return 0;
        }
        if(family==MN_INET&&private_loopback4(address)) {
            if(ctx->protocol==IPPROTO_UDP&&
               (role==MN_PRIVATE_PROXY||role==MN_PRIVATE_PROBE||
                role==MN_PRIVATE_TPROXY||role==MN_PRIVATE_TUNNEL)) {
                struct bpf_sock *sk=ctx->sk;
                if(!private_channel(o,IPPROTO_UDP)||!sk)return 0;
                __u32 sk_family=sk->family;
                __u32 sk_src_port=sk->src_port;
                __u32 sk_dst_port=sk->dst_port;
                __u32 sk_src_ip4=0,sk_dst_ip4=0;
                __u32 sk_src_ip6[4]={},sk_dst_ip6[4]={};
                if(sk_family==MN_INET) {
                    sk_src_ip4=sk->src_ip4;
                    sk_dst_ip4=sk->dst_ip4;
                } else if(sk_family==MN_INET6) {
                    sk_src_ip6[0]=sk->src_ip6[0];sk_src_ip6[1]=sk->src_ip6[1];
                    sk_src_ip6[2]=sk->src_ip6[2];sk_src_ip6[3]=sk->src_ip6[3];
                    sk_dst_ip6[0]=sk->dst_ip6[0];sk_dst_ip6[1]=sk->dst_ip6[1];
                    sk_dst_ip6[2]=sk->dst_ip6[2];sk_dst_ip6[3]=sk->dst_ip6[3];
                }
                __u64 cookie=bpf_get_socket_cookie(ctx);
                if(role==MN_PRIVATE_PROBE) {
                    if(!connecting&&sk_family==MN_INET&&sk_src_port>0&&
                       sk_src_port<=65535&&!sk_dst_port&&!sk_dst_ip4&&
                       sk_src_ip4==bpf_htonl(0x7f000001U)) {
                        __be16 lport=bpf_htons((__u16)sk_src_port);
                        return private_startup_relay(o,id,role,cookie,lport,port);
                    }
                    return 0;
                }
                if(role==MN_PRIVATE_PROXY) {
                    if(connecting||sk_src_port==0||sk_src_port>65535||sk_dst_port)return 0;
                    int sk_ok=0;
                    if(sk_family==MN_INET)
                        sk_ok=!sk_dst_ip4&&sk_src_ip4==bpf_htonl(0x7f000001U);
                    else if(sk_family==MN_INET6&&private_mapped_v4_proxy(o)) {
                        sk_ok=private_loopback4_mapped6(sk_src_ip6)&&
                            ((sk_dst_ip6[0]|sk_dst_ip6[1])|(sk_dst_ip6[2]|sk_dst_ip6[3]))==0;
                    }
                    if(!sk_ok)return 0;
                    __be16 lport=bpf_htons((__u16)sk_src_port);
                    if(private_startup_relay(o,id,role,cookie,lport,port))return 1;
                    return private_live_relay(o,id,role,cookie,lport,port);
                }
                /* Live HEV engines (TPROXY/Tunnel) targeting 127.0.0.1:relay_port.
                 * Supports connected UDP (connect() then send), bound sendto(), and
                 * auto-bound sendto() while enforcing exact 1-to-1 cookie pairing.
                 * Reject transparent-bound non-loopback sockets from claiming a relay. */
                int engine_sk_ok=0;
                if(sk_family==MN_INET)
                    engine_sk_ok=!sk_src_ip4||sk_src_ip4==bpf_htonl(0x7f000001U);
                else if(sk_family==MN_INET6&&
                        ((o->related_errors&MN_PRIVATE_MAPPED_V4_LOOPBACK)||(o->families&2))) {
                    engine_sk_ok=((sk_src_ip6[0]|sk_src_ip6[1])|(sk_src_ip6[2]|sk_src_ip6[3]))==0||
                        private_loopback4_mapped6(sk_src_ip6);
                }
                if(!engine_sk_ok)return 0;
                if(connecting) {
                    if(sk_src_port>0&&sk_src_port<=65535) {
                        __be16 lport=bpf_htons((__u16)sk_src_port);
                        return private_live_relay(o,id,role,cookie,lport,port)||
                            private_claim_live_relay(o,id,cookie,lport,port);
                    }
                    return private_has_pending_relay(o,port);
                }
                if(sk_src_port==0) {
                    return !sk_dst_port&&private_has_pending_relay(o,port);
                }
                if(sk_src_port>65535)return 0;
                __be16 lport=bpf_htons((__u16)sk_src_port);
                if(private_live_relay(o,id,role,cookie,lport,port))return 1;
                return private_claim_live_relay(o,id,cookie,lport,port);
            }
            if(role==MN_PRIVATE_PROXY)return 0;
            return (ctx->protocol!=IPPROTO_TCP||port==private_control_port(o,role))&&
                tuple(o,family,ctx->protocol,address,port);
        }
        if(role!=MN_PRIVATE_PROXY) {
            /* TPROXY UDP recvmsg/sendmsg can see the exact application
             * source. The skb hook independently checks the original
             * destination tuple; the E fence proves the conntrack path.
             * No engine may connect directly to an application or WAN. */
            return role==MN_PRIVATE_TPROXY&&!connecting&&ctx->protocol==IPPROTO_UDP&&
                private_channel(o,IPPROTO_UDP)&&private_application(o,family,address);
        }
        return private_channel(o,ctx->protocol)&&tuple(o,family,ctx->protocol,address,port);
    }
    /* A DNS server's already-bound UDP socket may receive a request and
     * send its response to a client. nftables still requires the exact
     * admitted listener/conntrack relationship. A connect operation
     * always uses the independently compiled outbound destination index. */
    if(!connecting&&family==ctx->family&&ctx->protocol==IPPROTO_UDP&&ctx->user_port&&
       dns_listener_socket(o,ctx->sk))return 1;
    if(ctx->protocol==IPPROTO_UDP&&o->host_local==1&&o->socket_limit) {
        __u64 cookie=bpf_get_socket_cookie(ctx);
        int bound=udp_listener_bound(o,id,cookie,ctx->family);
        if(bound<0)return 0;
        if(bound) {
            /* Connected and mapped-family listener modes need their own
             * association ownership, not the unconnected inbound lane. */
            return !connecting&&family==ctx->family&&
                listener_udp_socket_peer(o,ctx->sk,family,address,(__be16)ctx->user_port,id,cookie);
        }
    }
    if(!tuple_lane(o,family,ctx->protocol,address,(__be16)ctx->user_port,0))return 0;
    if(connecting) {
        if(o->socket_limit) {
            if(!q||mn_socket_fault(q->fault,o)||!rate_take(&q->connect_at,bpf_ktime_get_ns(),1,o->connect_rate))return 0;
        }
        return tune(ctx,o,id);
    }
    return 1;
}

SEC("cgroup/sock_create")
int mn_create(struct bpf_sock *sk)
{
    __u64 id=bpf_get_current_cgroup_id();
    struct mn_socket_cap *q=0;
    const struct mn_owner *o=owner_with_cap(id,&q);
    if(!o||!private_socket_family_allowed(o,sk->family,sk->protocol)||
       !((sk->protocol==IPPROTO_TCP&&sk->type==MN_STREAM)||
         (sk->protocol==IPPROTO_UDP&&sk->type==MN_DGRAM)||
         ((o->related_errors&MN_GENERAL_ICMP)&&sk->type==MN_DGRAM&&
          ((sk->family==MN_INET&&sk->protocol==IPPROTO_ICMP)||
           (sk->family==MN_INET6&&sk->protocol==IPPROTO_ICMPV6)))))return 0;
    if(!mn_socket_metered(o,sk->protocol))return 1;
    __u64 cookie=bpf_get_socket_cookie(sk);
    if(!q||mn_socket_fault(q->fault,o)||!cookie)return 0;
    struct mn_socket_id row;
    __builtin_memset(&row,0,sizeof(row));
    row.cgroup=id;row.family=sk->family;row.protocol=sk->protocol;
    __builtin_memcpy(row.scope,o->scope,8);
    /* A bounded CAS loop reserves before publication. Contention may
     * deny an attempt, but cannot create a socket beyond the ceiling. */
    #pragma clang loop unroll(disable)
    for(int i=0;i<16;++i) {
        __u64 old=*(const volatile __u64 *)&q->live,next=0;
        int decision=mn_socket_count_next(old,q->limit,q->tcp_limit,q->udp_limit,
                                          sk->protocol,1,&next);
        if(decision<0) {
            __sync_fetch_and_or(&q->fault,MN_SOCKET_FAULT);
            return 0;
        }
        if(mn_socket_fault(q->fault,o)||decision==0)return 0;
        if(__sync_val_compare_and_swap(&q->live,old,next)!=old)continue;
        if(bpf_map_update_elem(&mn_socket_ids,&cookie,&row,BPF_NOEXIST)==0)return 1;
        socket_uncharge(q,sk->protocol);
        return 0;
    }
    return 0;
}
/* Release never blocks and uses the original cookie, not the current
 * task's cgroup (close may run after a task moves). Missing callbacks
 * retain their charge until independent broker reconciliation. This
 * accounts created Internet sockets, not proxy sessions or conntrack. */
SEC("cgroup/sock_release")
int mn_release(struct bpf_sock *sk)
{
    __u64 cookie=bpf_get_socket_cookie(sk);
    if(!cookie)return 1;
    const struct mn_socket_id *found=bpf_map_lookup_elem(&mn_socket_ids,&cookie);
    if(!found)return 1; /* e.g. denied creation or unmetered DNS role */
    struct mn_socket_id row=*found;
    struct mn_socket_cap *q=bpf_map_lookup_elem(&mn_socket_caps,&row.cgroup);
    if(!q||!same_scope(q->scope,row.scope))return 1;
    if(row.family!=sk->family||row.protocol!=sk->protocol||
       bpf_map_delete_elem(&mn_socket_ids,&cookie)) {
        __sync_fetch_and_or(&q->fault,MN_SOCKET_FAULT);
        return 1;
    }
    if(row.protocol==IPPROTO_UDP&&(row.family==MN_INET||row.family==MN_INET6)) {
        __u16 relay_port=mn_live_relay_pending_port(row.listener_receipt);
        if(!relay_port)relay_port=mn_live_relay_local_port(row.listener_receipt);
        if(relay_port) {
            __u64 port_key=mn_relay_port_key(row.cgroup,relay_port);
            const struct mn_socket_id *reg=bpf_map_lookup_elem(&mn_socket_ids,&port_key);
            if(reg&&reg->protocol==MN_RELAY_PORT_PROTO&&reg->cgroup==row.cgroup&&
               same_scope(reg->scope,row.scope)&&reg->listener_receipt==cookie)
                bpf_map_delete_elem(&mn_socket_ids,&port_key);
        }
    }
    socket_uncharge(q,row.protocol);
    return 1;
}

SEC("cgroup/connect4")
int mn_connect4(struct bpf_sock_addr *ctx){return address_check(ctx,0,1);}
SEC("cgroup/connect6")
int mn_connect6(struct bpf_sock_addr *ctx){return address_check(ctx,1,1);}
SEC("cgroup/sendmsg4")
int mn_send4(struct bpf_sock_addr *ctx){return address_check(ctx,0,0);}
SEC("cgroup/sendmsg6")
int mn_send6(struct bpf_sock_addr *ctx){return address_check(ctx,1,0);}

/* Ordinary clients retain ephemeral wildcard bind. Explicit host
 * listener binds require a separately compiled exact local lane and
 * the already charged creation cookie. No privileged-port bypass and
 * no inbound packet/association grant is inferred from this lane. */
SEC("cgroup/bind4")
int mn_bind4(struct bpf_sock_addr *ctx)
{
    __u64 id=bpf_get_current_cgroup_id();
    const struct mn_owner *o=owner(id);
    if(!o||!selected(o,MN_INET,ctx->protocol)||ctx->user_port>65535||
       (mn_socket_metered(o,ctx->protocol)&&!socket_owned(o,id,bpf_get_socket_cookie(ctx),ctx->family,ctx->protocol)))return 0;
    __u32 ip=ctx->user_ip4;
    if(!ip&&!ctx->user_port)return 1;
    __u32 role=private_role(o);
    if(role) {
        __be16 port=(__be16)ctx->user_port;
        if(ip==bpf_htonl(0x7f000001U)) {
            if(role==MN_PRIVATE_PROBE)
                return ctx->protocol==IPPROTO_UDP&&mn_startup_probe_port(o,bpf_ntohs(port));
            if(ctx->protocol==IPPROTO_UDP&&private_channel(o,IPPROTO_UDP)&&!port)return 1;
            return role==MN_PRIVATE_PROXY&&ctx->protocol==IPPROTO_TCP&&
                port==private_listener_port(o);
        }
        if(role!=MN_PRIVATE_TPROXY||o->listener_family!=MN_INET||
           !private_channel(o,ctx->protocol))return 0;
        if(!ip)
            return !o->listener_extra6&&port==private_listener_port(o);
        __u8 address[16]={};
        __builtin_memcpy(address,&ip,4);
        return ctx->protocol==IPPROTO_UDP&&port&&tuple(o,MN_INET,IPPROTO_UDP,address,port);
    }
    if(o->host_local||(o->related_errors&MN_ROUTED_LISTENERS)) {
        __u8 address[16]={};
        __builtin_memcpy(address,&ip,4);
        return listener_bind(o,MN_INET,ctx->protocol,address,(__be16)ctx->user_port);
    }
    return dns_listener4(o,ctx->protocol,ctx->user_ip4,(__be16)ctx->user_port);
}
SEC("cgroup/bind6")
int mn_bind6(struct bpf_sock_addr *ctx)
{
    __u64 id=bpf_get_current_cgroup_id();
    const struct mn_owner *o=owner(id);
    if(!o||!private_socket_family_allowed(o,MN_INET6,ctx->protocol)||
       ctx->user_port>65535||
       (mn_socket_metered(o,ctx->protocol)&&!socket_owned(o,id,bpf_get_socket_cookie(ctx),ctx->family,ctx->protocol)))return 0;
    __u32 ip[4]={ctx->user_ip6[0],ctx->user_ip6[1],ctx->user_ip6[2],ctx->user_ip6[3]};
    if(!(ip[0]|ip[1]|ip[2]|ip[3])&&!ctx->user_port)return 1;
    __u32 role=private_role(o);
    if(role) {
        __be16 port=(__be16)ctx->user_port;
        if(private_loopback4_mapped6(ip)) {
            if(role==MN_PRIVATE_PROXY&&private_mapped_v4_proxy(o)) {
                if(ctx->protocol==IPPROTO_UDP&&private_channel(o,IPPROTO_UDP)&&!port)return 1;
                return ctx->protocol==IPPROTO_TCP&&port==private_listener_port(o);
            }
            if((role==MN_PRIVATE_TPROXY||role==MN_PRIVATE_TUNNEL)&&
               ctx->protocol==IPPROTO_UDP&&private_channel(o,IPPROTO_UDP)&&!port&&
               ((o->related_errors&MN_PRIVATE_MAPPED_V4_LOOPBACK)||(o->families&2)))
                return 1;
            return 0;
        }
        if(role!=MN_PRIVATE_TPROXY||!private_channel(o,ctx->protocol))return 0;
        if(!(ip[0]||ip[1]||ip[2]||ip[3]))
            return o->listener_extra6==1&&port==private_listener_port(o);
        if(ctx->protocol!=IPPROTO_UDP||!port)return 0;
        if(!ip[0]&&!ip[1]&&ip[2]==bpf_htonl(0x0000ffff)) {
            __u8 address[16]={};
            __builtin_memcpy(address,&ip[3],4);
            return o->listener_family==MN_INET&&!private_loopback4(address)&&
                tuple(o,MN_INET,IPPROTO_UDP,address,port);
        }
        return o->listener_extra6==1&&tuple(o,MN_INET6,IPPROTO_UDP,(const __u8*)ip,port);
    }
    if(o->host_local||(o->related_errors&MN_ROUTED_LISTENERS))
        return listener_bind(o,MN_INET6,ctx->protocol,(const __u8*)ip,(__be16)ctx->user_port);
    return dns_listener(o,MN_INET6,ctx->protocol,(const __u8*)ip,(__be16)ctx->user_port);
}
SEC("cgroup/post_bind4")
int mn_post4(struct bpf_sock *sk)
{
    __u64 id=bpf_get_current_cgroup_id();
    const struct mn_owner *o=owner(id);
    __u32 proto=sk->protocol;
    __u32 src_port=sk->src_port;
    __u32 ip=sk->src_ip4;
    if(!o||!selected(o,MN_INET,proto)||!src_port||src_port>65535||
       (mn_socket_metered(o,proto)&&!socket_owned(o,id,bpf_get_socket_cookie(sk),sk->family,proto)))return 0;
    if(private_role(o)==MN_PRIVATE_PROXY&&proto==IPPROTO_UDP&&
       ip==bpf_htonl(0x7f000001U)&&private_channel(o,IPPROTO_UDP)) {
        __u64 cookie=bpf_get_socket_cookie(sk);
        struct mn_socket_id *row=bpf_map_lookup_elem(&mn_socket_ids,&cookie);
        if(!row||row->cgroup!=id||!same_scope(row->scope,o->scope)||
           row->protocol!=IPPROTO_UDP||(row->family!=MN_INET&&row->family!=MN_INET6))return 0;
        __u64 pending=mn_live_relay_pending((__u16)src_port);
        if(!pending||__sync_val_compare_and_swap(&row->listener_receipt,0,pending)!=0)return 0;
        __u64 port_key=mn_relay_port_key(id,(__u16)src_port);
        struct mn_socket_id reg;
        __builtin_memset(&reg,0,sizeof(reg));
        reg.cgroup=id;reg.family=MN_INET;reg.protocol=MN_RELAY_PORT_PROTO;
        reg.listener_receipt=cookie;
        __builtin_memcpy(reg.scope,o->scope,8);
        if(bpf_map_update_elem(&mn_socket_ids,&port_key,&reg,BPF_NOEXIST)!=0) {
            __sync_val_compare_and_swap(&row->listener_receipt,pending,0);
            return 0;
        }
        return 1;
    }
    if((o->host_local||(o->related_errors&MN_ROUTED_LISTENERS))&&ip) {
        __u8 address[16]={};
        __builtin_memcpy(address,&ip,4);
        __be16 lport=bpf_htons((__u16)src_port);
        if(!listener_bind(o,MN_INET,proto,address,lport))return 0;
        if(proto==IPPROTO_UDP)
            return listener_cookie_port(o,id,bpf_get_socket_cookie(sk),
                MN_INET,src_port,listener_ingress_ifindex(o,MN_INET,address,lport),1);
        if(proto==IPPROTO_TCP)
            return tcp_listener_cookie_port(o,id,bpf_get_socket_cookie(sk),MN_INET,src_port);
        return 0;
    }
    return 1;
}
SEC("cgroup/post_bind6")
int mn_post6(struct bpf_sock *sk)
{
    __u64 id=bpf_get_current_cgroup_id();
    const struct mn_owner *o=owner(id);
    __u32 proto=sk->protocol;
    __u32 src_port=sk->src_port;
    if(!o||!private_socket_family_allowed(o,MN_INET6,proto)||
       !src_port||src_port>65535||
       (mn_socket_metered(o,proto)&&!socket_owned(o,id,bpf_get_socket_cookie(sk),sk->family,proto)))return 0;
    __u32 ip[4]={sk->src_ip6[0],sk->src_ip6[1],sk->src_ip6[2],sk->src_ip6[3]};
    if(private_role(o)==MN_PRIVATE_PROXY&&private_mapped_v4_proxy(o)&&proto==IPPROTO_UDP&&
       private_loopback4_mapped6(ip)&&private_channel(o,IPPROTO_UDP)) {
        __u64 cookie=bpf_get_socket_cookie(sk);
        struct mn_socket_id *row=bpf_map_lookup_elem(&mn_socket_ids,&cookie);
        if(!row||row->cgroup!=id||!same_scope(row->scope,o->scope)||
           row->protocol!=IPPROTO_UDP||row->family!=MN_INET6)return 0;
        __u64 pending=mn_live_relay_pending((__u16)src_port);
        if(!pending||__sync_val_compare_and_swap(&row->listener_receipt,0,pending)!=0)return 0;
        __u64 port_key=mn_relay_port_key(id,(__u16)src_port);
        struct mn_socket_id reg;
        __builtin_memset(&reg,0,sizeof(reg));
        reg.cgroup=id;reg.family=MN_INET6;reg.protocol=MN_RELAY_PORT_PROTO;
        reg.listener_receipt=cookie;
        __builtin_memcpy(reg.scope,o->scope,8);
        if(bpf_map_update_elem(&mn_socket_ids,&port_key,&reg,BPF_NOEXIST)!=0) {
            __sync_val_compare_and_swap(&row->listener_receipt,pending,0);
            return 0;
        }
        return 1;
    }
    if((o->host_local||(o->related_errors&MN_ROUTED_LISTENERS))&&(ip[0]||ip[1]||ip[2]||ip[3])) {
        __be16 lport=bpf_htons((__u16)src_port);
        if(!listener_bind(o,MN_INET6,proto,(const __u8*)ip,lport))return 0;
        if(proto==IPPROTO_UDP)
            return listener_cookie_port(o,id,bpf_get_socket_cookie(sk),
                MN_INET6,src_port,listener_ingress_ifindex(o,MN_INET6,(const __u8*)ip,lport),1);
        if(proto==IPPROTO_TCP)
            return tcp_listener_cookie_port(o,id,bpf_get_socket_cookie(sk),MN_INET6,src_port);
        return 0;
    }
    return 1;
}

/* Linux cgroup/recvmsg4 and cgroup/recvmsg6 hooks require a strict [1, 1]
 * verifier return range (udp_recvmsg cannot drop packets here) and perform
 * no address rewriting. Inbound replies and peer ACLs are strictly enforced
 * by cgroup_skb/ingress (mn_ingress) and nftables. Keeping both programs
 * preserves the 16-hook ABI while eliminating per-datagram recvmsg lookups. */
SEC("cgroup/recvmsg4")
int mn_recv4(struct bpf_sock_addr *ctx){(void)ctx;return 1;}
SEC("cgroup/recvmsg6")
int mn_recv6(struct bpf_sock_addr *ctx){(void)ctx;return 1;}

/* Compile-time 128-bit socket-option bitmasks keep mn_sockopt O(1) without
 * switch-to-lookup-table lowering that would emit an internal .rodata map. */
#define MN_OPT_LO(o) ((unsigned)(o)<64U?(1ULL<<((unsigned)(o)&63U)):0ULL)
#define MN_OPT_HI(o) ((unsigned)(o)>=64U&&(unsigned)(o)<128U?(1ULL<<(((unsigned)(o)-64U)&63U)):0ULL)
_Static_assert(
    (unsigned)SO_KEEPALIVE<128U&&(unsigned)SO_SNDBUF<128U&&
    (unsigned)SO_RCVBUF<128U&&(unsigned)SO_RCVLOWAT<128U&&
    (unsigned)SO_RCVTIMEO_OLD<128U&&(unsigned)SO_SNDTIMEO_OLD<128U&&
    (unsigned)SO_RCVTIMEO_NEW<128U&&(unsigned)SO_SNDTIMEO_NEW<128U&&
    (unsigned)SO_LINGER<128U&&(unsigned)SO_PRIORITY<128U&&
    (unsigned)SO_TIMESTAMP_OLD<128U&&(unsigned)SO_TIMESTAMP_NEW<128U&&
    (unsigned)SO_TIMESTAMPNS_OLD<128U&&(unsigned)SO_TIMESTAMPNS_NEW<128U&&
    (unsigned)SO_BROADCAST<128U&&(unsigned)SO_OOBINLINE<128U&&
    (unsigned)SO_RXQ_OVFL<128U&&
    (unsigned)TCP_NODELAY<128U&&(unsigned)TCP_CORK<128U&&
    (unsigned)TCP_KEEPIDLE<128U&&(unsigned)TCP_KEEPINTVL<128U&&
    (unsigned)TCP_KEEPCNT<128U&&(unsigned)TCP_USER_TIMEOUT<128U&&
    (unsigned)TCP_CONGESTION<128U&&(unsigned)TCP_NOTSENT_LOWAT<128U&&
    (unsigned)TCP_MAXSEG<128U&&(unsigned)TCP_SYNCNT<128U&&
    (unsigned)TCP_QUICKACK<128U&&(unsigned)TCP_FASTOPEN_CONNECT<128U&&
    (unsigned)IP_TTL<128U&&(unsigned)IP_TOS<128U&&(unsigned)IP_RECVERR<128U&&
    (unsigned)IP_RECVTTL<128U&&(unsigned)IP_RECVTOS<128U&&
    (unsigned)IP_PKTINFO<128U&&(unsigned)IP_MTU_DISCOVER<128U&&
    (unsigned)IPV6_V6ONLY<128U&&(unsigned)IPV6_RECVERR<128U&&
    (unsigned)IPV6_RECVPKTINFO<128U&&(unsigned)IPV6_RECVHOPLIMIT<128U&&
    (unsigned)IPV6_RECVTCLASS<128U&&(unsigned)IPV6_TCLASS<128U&&
    (unsigned)IPV6_UNICAST_HOPS<128U&&(unsigned)IPV6_MTU_DISCOVER<128U,
    "socket option bitmask bounds");
static __always_inline int opt_in_mask(int optname,__u64 lo,__u64 hi)
{
    __u32 opt=(__u32)optname;
    if(opt<64U)return (lo&(1ULL<<(opt&63U)))!=0;
    if(opt<128U)return (hi&(1ULL<<((opt-64U)&63U)))!=0;
    return 0;
}

/* Ordinary socket options only. Applications retain the ability to tune
 * TCP performance after connect. Do not grant marking, device binding,
 * transparent/freebind, source routing, raw options, attached BPF or
 * multicast joins through this role. Service role options are separate. */
SEC("cgroup/setsockopt")
int mn_sockopt(struct bpf_sockopt *ctx)
{
    struct bpf_sock *sk=ctx->sk;
    if(!sk)return 0;
    __u32 family=sk->family;
    __u32 proto=sk->protocol;
    if(family!=MN_INET&&family!=MN_INET6)return 1; /* unrelated local IPC */
    const struct mn_owner *o=owner(bpf_get_current_cgroup_id());
    if(!o||!private_socket_family_allowed(o,family,proto)||o->host_local>1)return 0;
    if(ctx->optlen<0||ctx->optlen>256)return 0;
    __u32 role=private_role(o);
    if(ctx->level==SOL_SOCKET&&ctx->optname==SO_MARK) {
        if((role!=MN_PRIVATE_TPROXY&&role!=MN_PRIVATE_TUNNEL)||!o->nodelay)return 0;
        __u32 *value=ctx->optval;
        return (unsigned long)ctx->optlen==sizeof(*value)&&(void *)(value+1)<=ctx->optval_end&&
            *value==o->nodelay;
    }
    if((ctx->level==IPPROTO_IP&&(ctx->optname==IP_TRANSPARENT||ctx->optname==IP_RECVORIGDSTADDR))||
       (ctx->level==IPPROTO_IPV6&&(ctx->optname==IPV6_TRANSPARENT||ctx->optname==IPV6_RECVORIGDSTADDR))) {
        if(role!=MN_PRIVATE_TPROXY||
           (ctx->level==IPPROTO_IP?o->listener_family!=MN_INET:o->listener_extra6!=1))return 0;
        if((ctx->level==IPPROTO_IP?ctx->optname==IP_RECVORIGDSTADDR:ctx->optname==IPV6_RECVORIGDSTADDR)&&
           !private_channel(o,IPPROTO_UDP))return 0;
        int *value=ctx->optval;
        return (unsigned long)ctx->optlen==sizeof(*value)&&(void *)(value+1)<=ctx->optval_end&&
            (*value==0||*value==1);
    }
    if(ctx->level==SOL_SOCKET) {
        if(ctx->optname==SO_REUSEADDR||ctx->optname==SO_REUSEPORT) {
            /* A shared-H client must not opt into an endpoint shared
             * with another socket/owner. Private namespace and exact
             * service roles keep their existing option contracts. Allow
             * an explicit disable, never enabling or truncated data. */
            if(o->host_local) {
                int *value=ctx->optval;
                if((unsigned long)ctx->optlen!=sizeof(*value)||
                   (void *)(value+1)>ctx->optval_end)return 0;
                return *value==0;
            }
            return 1;
        }
        return opt_in_mask(ctx->optname,
            MN_OPT_LO(SO_KEEPALIVE)|MN_OPT_LO(SO_SNDBUF)|MN_OPT_LO(SO_RCVBUF)|
            MN_OPT_LO(SO_RCVLOWAT)|MN_OPT_LO(SO_RCVTIMEO_OLD)|MN_OPT_LO(SO_SNDTIMEO_OLD)|
            MN_OPT_LO(SO_RCVTIMEO_NEW)|MN_OPT_LO(SO_SNDTIMEO_NEW)|MN_OPT_LO(SO_LINGER)|
            MN_OPT_LO(SO_PRIORITY)|MN_OPT_LO(SO_TIMESTAMP_OLD)|MN_OPT_LO(SO_TIMESTAMP_NEW)|
            MN_OPT_LO(SO_TIMESTAMPNS_OLD)|MN_OPT_LO(SO_TIMESTAMPNS_NEW)|
            MN_OPT_LO(SO_BROADCAST)|MN_OPT_LO(SO_OOBINLINE)|MN_OPT_LO(SO_RXQ_OVFL),
            MN_OPT_HI(SO_KEEPALIVE)|MN_OPT_HI(SO_SNDBUF)|MN_OPT_HI(SO_RCVBUF)|
            MN_OPT_HI(SO_RCVLOWAT)|MN_OPT_HI(SO_RCVTIMEO_OLD)|MN_OPT_HI(SO_SNDTIMEO_OLD)|
            MN_OPT_HI(SO_RCVTIMEO_NEW)|MN_OPT_HI(SO_SNDTIMEO_NEW)|MN_OPT_HI(SO_LINGER)|
            MN_OPT_HI(SO_PRIORITY)|MN_OPT_HI(SO_TIMESTAMP_OLD)|MN_OPT_HI(SO_TIMESTAMP_NEW)|
            MN_OPT_HI(SO_TIMESTAMPNS_OLD)|MN_OPT_HI(SO_TIMESTAMPNS_NEW)|
            MN_OPT_HI(SO_BROADCAST)|MN_OPT_HI(SO_OOBINLINE)|MN_OPT_HI(SO_RXQ_OVFL));
    }
    if(ctx->level==IPPROTO_TCP) {
        return opt_in_mask(ctx->optname,
            MN_OPT_LO(TCP_NODELAY)|MN_OPT_LO(TCP_CORK)|MN_OPT_LO(TCP_KEEPIDLE)|
            MN_OPT_LO(TCP_KEEPINTVL)|MN_OPT_LO(TCP_KEEPCNT)|MN_OPT_LO(TCP_USER_TIMEOUT)|
            MN_OPT_LO(TCP_CONGESTION)|MN_OPT_LO(TCP_NOTSENT_LOWAT)|MN_OPT_LO(TCP_MAXSEG)|
            MN_OPT_LO(TCP_SYNCNT)|MN_OPT_LO(TCP_QUICKACK)|MN_OPT_LO(TCP_FASTOPEN_CONNECT),
            MN_OPT_HI(TCP_NODELAY)|MN_OPT_HI(TCP_CORK)|MN_OPT_HI(TCP_KEEPIDLE)|
            MN_OPT_HI(TCP_KEEPINTVL)|MN_OPT_HI(TCP_KEEPCNT)|MN_OPT_HI(TCP_USER_TIMEOUT)|
            MN_OPT_HI(TCP_CONGESTION)|MN_OPT_HI(TCP_NOTSENT_LOWAT)|MN_OPT_HI(TCP_MAXSEG)|
            MN_OPT_HI(TCP_SYNCNT)|MN_OPT_HI(TCP_QUICKACK)|MN_OPT_HI(TCP_FASTOPEN_CONNECT));
    }
    if(ctx->level==IPPROTO_IP) {
        return opt_in_mask(ctx->optname,
            MN_OPT_LO(IP_TTL)|MN_OPT_LO(IP_TOS)|MN_OPT_LO(IP_RECVERR)|
            MN_OPT_LO(IP_RECVTTL)|MN_OPT_LO(IP_RECVTOS)|MN_OPT_LO(IP_PKTINFO)|
            MN_OPT_LO(IP_MTU_DISCOVER),
            MN_OPT_HI(IP_TTL)|MN_OPT_HI(IP_TOS)|MN_OPT_HI(IP_RECVERR)|
            MN_OPT_HI(IP_RECVTTL)|MN_OPT_HI(IP_RECVTOS)|MN_OPT_HI(IP_PKTINFO)|
            MN_OPT_HI(IP_MTU_DISCOVER));
    }
    if(ctx->level==IPPROTO_IPV6) {
        return opt_in_mask(ctx->optname,
            MN_OPT_LO(IPV6_V6ONLY)|MN_OPT_LO(IPV6_RECVERR)|MN_OPT_LO(IPV6_RECVPKTINFO)|
            MN_OPT_LO(IPV6_RECVHOPLIMIT)|MN_OPT_LO(IPV6_RECVTCLASS)|MN_OPT_LO(IPV6_TCLASS)|
            MN_OPT_LO(IPV6_UNICAST_HOPS)|MN_OPT_LO(IPV6_MTU_DISCOVER),
            MN_OPT_HI(IPV6_V6ONLY)|MN_OPT_HI(IPV6_RECVERR)|MN_OPT_HI(IPV6_RECVPKTINFO)|
            MN_OPT_HI(IPV6_RECVHOPLIMIT)|MN_OPT_HI(IPV6_RECVTCLASS)|MN_OPT_HI(IPV6_TCLASS)|
            MN_OPT_HI(IPV6_UNICAST_HOPS)|MN_OPT_HI(IPV6_MTU_DISCOVER));
    }
    return 0;
}

/* A related ICMP error can be sent by an intermediate router, not
 * the transport peer. Only the quoted original tuple may qualify.
 * H/E independently enforce conntrack RELATED + confirmed parent.
 * Host-local H also requires the exclusive original zone and socket
 * cgroup. A's veth fence requires its owned interface and destination.
 * This hook cannot create a raw ICMP socket or a new connection. */
/* The skb socket fields are kernel-supplied (not the outer packet).
 * A connected TCP/UDP socket must own the quoted local/remote endpoint.
 * Only an unconnected UDP socket can have a wildcard address/peer;
 * H/E still require its exact admitted conntrack parent. */
static __always_inline int quoted_socket_addresses(struct __sk_buff *skb,__u8 family,__u8 proto,
                                                    const __u8 source[16],const __u8 remote[16])
{
    int connected=skb->remote_port!=0;
    if(proto==IPPROTO_TCP&&!connected)return 0;
    /* A mapped packet may only use the actual native AF_INET6 socket's
     * mapped endpoint facts, not an unrelated family or IPv4 cache. */
    if(skb->family!=family) {
        if(family!=MN_INET||skb->family!=MN_INET6)return 0;
        __u32 src=0,dst=0;
        __builtin_memcpy(&src,source,4);
        __builtin_memcpy(&dst,remote,4);
        __u32 l0=skb->local_ip6[0],l1=skb->local_ip6[1];
        __u32 l2=skb->local_ip6[2],l3=skb->local_ip6[3];
        __u32 r0=skb->remote_ip6[0],r1=skb->remote_ip6[1];
        __u32 r2=skb->remote_ip6[2],r3=skb->remote_ip6[3];
        if(l0||l1)return 0;
        if(l2!=bpf_htonl(0x0000ffff)||l3!=src) {
            if(connected||l2||l3)return 0;
        }
        if(connected)return !r0&&!r1&&r2==bpf_htonl(0x0000ffff)&&r3==dst;
        __u32 rem_any=(r0|r1)|(r2|r3);
        barrier_var(rem_any);
        return rem_any==0;
    }
    if(family==MN_INET) {
        __u32 src=0,dst=0;
        __builtin_memcpy(&src,source,4);
        __builtin_memcpy(&dst,remote,4);
        __u32 local=skb->local_ip4,peer=skb->remote_ip4;
        if(local!=src&&(local||connected))return 0;
        return connected?peer==dst:!peer;
    }
    if(family!=MN_INET6)return 0;
    __u32 local[4]={skb->local_ip6[0],skb->local_ip6[1],skb->local_ip6[2],skb->local_ip6[3]};
    __u32 peer[4]={skb->remote_ip6[0],skb->remote_ip6[1],skb->remote_ip6[2],skb->remote_ip6[3]};
    const __u8 *l=(const __u8*)local,*r=(const __u8*)peer;
    if((!same_scope(l,source)||!same_scope(l+8,source+8))&&
       (connected||local[0]||local[1]||local[2]||local[3]))return 0;
    if(connected)return same_scope(r,remote)&&same_scope(r+8,remote+8);
    __u32 peer_any=(peer[0]|peer[1])|(peer[2]|peer[3]);
    barrier_var(peer_any);
    return peer_any==0;
}
static __always_inline int related_transport_error(struct __sk_buff *skb,const struct mn_owner *o,
                                                     struct mn_socket_cap *q,
                                                     __u64 id,__u8 family,__u32 offset,
                                                     const __u8 local[16],__u32 packet_bytes,int ingress)
{
    if(!ingress||!(o->related_errors&MN_RELATED_TRANSPORT_ERRORS)||!o->socket_limit||
       o->listener_channels||skb->gso_size||skb->gso_segs>1)return 0;
    __u8 error[8]={};
    if(bpf_skb_load_bytes(skb,offset,error,sizeof error)||
       !mn_transport_error_type(family,error[0],error[1]))return 0;
    __u32 inner=offset+sizeof error;
    __u8 remote[16]={},source[16]={};
    __u8 proto=0;
    if(family==MN_INET) {
        struct iphdr ip={};
        if(bpf_skb_load_bytes(skb,inner,&ip,sizeof ip)||ip.version!=4||
           ip.ihl<5||(bpf_ntohs(ip.frag_off)&0x3fff)||
           bpf_ntohs(ip.tot_len)<(__u32)ip.ihl*4+8)return 0;
        proto=ip.protocol;
        __builtin_memcpy(remote,&ip.daddr,4);
        __builtin_memcpy(source,&ip.saddr,4);
        inner+=(__u32)ip.ihl*4;
    } else if(family==MN_INET6) {
        struct ipv6hdr ip={};
        if(bpf_skb_load_bytes(skb,inner,&ip,sizeof ip)||ip.version!=6||
           bpf_ntohs(ip.payload_len)<8)return 0;
        proto=ip.nexthdr;
        __builtin_memcpy(remote,&ip.daddr,16);
        __builtin_memcpy(source,&ip.saddr,16);
        inner+=sizeof ip;
    } else return 0;
    if(!mn_transport_error_quote_bounds(family,offset,inner,packet_bytes,skb->len))return 0;
    /* Same transport shapes as ordinary admitted packets. No quoted
     * fragments, arbitrary extensions, nested errors or mapped-family
     * shortcut to an unauthorized destination. */
    if((proto!=IPPROTO_TCP&&proto!=IPPROTO_UDP)||
       !same_scope(source,local)||!same_scope(source+8,local+8))return 0;
    /* A legitimate error quotes at least the first eight transport
     * octets. Do not accept a four-byte pseudo header or zero port. */
    __be16 ports[4]={};
    if(bpf_skb_load_bytes(skb,inner,ports,sizeof ports)||!ports[0]||!ports[1]||
       skb->local_port!=bpf_ntohs(ports[0])||
       (skb->remote_port&&skb->remote_port!=bpf_htonl((__u32)bpf_ntohs(ports[1])))||
       !quoted_socket_addresses(skb,family,proto,source,remote)||
       !tuple(o,family,proto,remote,ports[1]))return 0;
    __u64 cookie=bpf_get_socket_cookie(skb);
    if(!cookie)return 0;
    const struct mn_socket_id *row=bpf_map_lookup_elem(&mn_socket_ids,&cookie);
    if(!row||row->cgroup!=id||!same_scope(row->scope,o->scope)||
       row->protocol!=proto||row->family!=skb->family||!selected(o,row->family,proto)||row->listener_port||
       (proto==IPPROTO_UDP&&row->listener_receipt)||
       (row->family!=family&&!(row->family==MN_INET6&&family==MN_INET)))return 0;
    /* The related-error lane describes an outbound parent. An explicit
     * inbound listener has no such proof; do not infer it from the quote. */
    if(!q||mn_socket_fault(q->fault,o))return 0;
    __u64 now=bpf_ktime_get_ns();
    return rate_take(&q->rx_packets_at,now,1,o->rx_packets)&&
        rate_take(&q->rx_bytes_at,now,skb->len,o->rx_bytes);
}
/* Match the live kernel socket, not only the packet's remote ACL.
 * The cgroup owner was resolved from this skb, and E/H separately
 * authenticate the original/reply conntrack tuple. Dual-stack sockets
 * must prove their actual mapped peer rather than borrowing a v4 lane. */
static __always_inline int private_peer_tuple(struct __sk_buff *skb,__u64 cookie,
    __u8 family,__u8 proto,const __u8 local[16],const __u8 remote[16],
    __be16 local_port,__be16 remote_port)
{
    __u32 peer_port=bpf_ntohl(skb->remote_port);
    if(!mn_private_peer_ports(proto,cookie,bpf_ntohs(local_port),
        bpf_ntohs(remote_port),skb->local_port,peer_port))return 0;
    return quoted_socket_addresses(skb,family,proto,local,remote);
}
/* TPROXY's wildcard listener owns the configured interception port,
 * not the original destination port. It can only carry the separately
 * checked A source and original destination on the selected family.
 * Accepted TCP and bound UDP reply sockets must match their own tuple. */
static __always_inline int private_transparent_listener(struct __sk_buff *skb,
    const struct mn_owner *o,__u8 family)
{
    if(skb->local_port!=bpf_ntohs(private_listener_port(o))||skb->remote_port)return 0;
    __u32 sk_family=skb->family;
    /* Keep IPv4 and IPv6 context loads in distinct non-mergeable tails so
     * LLVM SimplifyCFG cannot sink a PHI of ctx offsets into *(ctx + reg). */
    if(sk_family==MN_INET) {
        if(family!=MN_INET||o->listener_family!=MN_INET||o->listener_extra6)return 0;
        __u32 l4=skb->local_ip4;
        __u32 r4=skb->remote_ip4;
        barrier_var(l4);
        barrier_var(r4);
        return (l4|r4)==0;
    }
    if(sk_family!=MN_INET6||o->listener_extra6!=1||
       (family!=MN_INET6&&(family!=MN_INET||o->listener_family!=MN_INET)))return 0;
    __u32 l0=skb->local_ip6[0],l1=skb->local_ip6[1],l2=skb->local_ip6[2],l3=skb->local_ip6[3];
    __u32 r0=skb->remote_ip6[0],r1=skb->remote_ip6[1],r2=skb->remote_ip6[2],r3=skb->remote_ip6[3];
    __u32 any=((l0|l1)|(l2|l3))|((r0|r1)|(r2|r3));
    barrier_var(any);
    return any==0;
}
static __always_inline int private_packet_allowed(struct __sk_buff *skb,
    const struct mn_owner *o,__u64 id,__u32 role,__u8 family,__u8 proto,
    const __u8 local[16],const __u8 address[16],__be16 local_port,__be16 remote_port,int ingress)
{
        __u64 cookie=bpf_get_socket_cookie(skb);
        if(!cookie||!local_port||!remote_port)return 0;
        if(family==MN_INET&&private_loopback4(address)) {
            if(!private_loopback4(local))return 0;
            if(proto==IPPROTO_UDP&&(role==MN_PRIVATE_PROXY||role==MN_PRIVATE_PROBE||
                                    role==MN_PRIVATE_TPROXY||role==MN_PRIVATE_TUNNEL)) {
                if(skb->local_port!=bpf_ntohs(local_port))return 0;
                if(role==MN_PRIVATE_PROBE) {
                    if(!(skb->family==MN_INET&&
                         skb->local_ip4==bpf_htonl(0x7f000001U)&&
                         !skb->remote_port&&!skb->remote_ip4))return 0;
                    return private_startup_relay(o,id,role,cookie,local_port,remote_port);
                }
                int mapped_sk=skb->family==MN_INET6&&
                    ((o->related_errors&MN_PRIVATE_MAPPED_V4_LOOPBACK)!=0||
                     (role!=MN_PRIVATE_PROXY&&(o->families&2)!=0));
                int sk_local_ok=0,sk_remote_ok=0;
                if(skb->family==MN_INET) {
                    __u32 l4=skb->local_ip4;
                    __u32 r4=skb->remote_ip4;
                    barrier_var(l4);
                    barrier_var(r4);
                    sk_local_ok=l4==bpf_htonl(0x7f000001U)||
                        ((role==MN_PRIVATE_TPROXY||role==MN_PRIVATE_TUNNEL)&&!l4);
                    sk_remote_ok=skb->remote_port?
                        (skb->remote_port==bpf_htonl((__u32)bpf_ntohs(remote_port))&&
                         r4==bpf_htonl(0x7f000001U)):
                        !r4;
                } else if(mapped_sk) {
                    __u32 local6[4]={skb->local_ip6[0],skb->local_ip6[1],skb->local_ip6[2],skb->local_ip6[3]};
                    __u32 remote6[4]={skb->remote_ip6[0],skb->remote_ip6[1],skb->remote_ip6[2],skb->remote_ip6[3]};
                    __u32 l6_any=(local6[0]|local6[1])|(local6[2]|local6[3]);
                    __u32 r6_any=(remote6[0]|remote6[1])|(remote6[2]|remote6[3]);
                    barrier_var(l6_any);
                    barrier_var(r6_any);
                    int zero_local=l6_any==0;
                    int zero_remote=r6_any==0;
                    sk_local_ok=private_loopback4_mapped6(local6)||
                        ((role==MN_PRIVATE_TPROXY||role==MN_PRIVATE_TUNNEL)&&zero_local);
                    sk_remote_ok=skb->remote_port?
                        (skb->remote_port==bpf_htonl((__u32)bpf_ntohs(remote_port))&&
                         private_loopback4_mapped6(remote6)):
                        zero_remote;
                }
                if(!sk_local_ok||!sk_remote_ok)return 0;
                if(role==MN_PRIVATE_PROXY&&private_startup_relay(o,id,role,cookie,local_port,remote_port))
                    return 1;
                if(private_live_relay(o,id,role,cookie,local_port,remote_port))
                    return 1;
                if(!ingress&&(role==MN_PRIVATE_TPROXY||role==MN_PRIVATE_TUNNEL))
                    return private_claim_live_relay(o,id,cookie,local_port,remote_port);
                return 0;
            }
            if(role==MN_PRIVATE_PROXY)
                return private_proxy_loopback_packet(skb,o,proto,local_port,remote_port);
            return proto==IPPROTO_TCP&&remote_port==private_control_port(o,role)&&
                private_peer_tuple(skb,cookie,family,proto,local,address,local_port,remote_port)&&
                tuple(o,family,proto,address,remote_port);
        }
        if(family==MN_INET&&private_loopback4(local))return 0;
        if(role==MN_PRIVATE_PROXY)
            return private_channel(o,proto)&&
                private_peer_tuple(skb,cookie,family,proto,local,address,local_port,remote_port)&&
                tuple(o,family,proto,address,remote_port);
        /* The transparent socket's local endpoint is the original remote
         * destination, not the wildcard listener port. Only the exact A
         * source can be its peer. E still authenticates interception and
         * the confirmed original tuple for every packet. */
        return role==MN_PRIVATE_TPROXY&&private_channel(o,proto)&&
            private_application(o,family,address)&&tuple(o,family,proto,local,local_port)&&
            (private_transparent_listener(skb,o,family)||
             private_peer_tuple(skb,cookie,family,proto,local,address,local_port,remote_port));
}
static __always_inline int transport_packet_rate(struct __sk_buff *skb,
    const struct mn_owner *o,struct mn_socket_cap *q,__u8 proto,__u32 offset,int ingress)
{
    if(!o->socket_limit&&!o->connect_rate)return 1; /* non-metered infrastructure */
    if(!q||mn_socket_fault(q->fault,o))return 0;
    /* Count logical segments, not aggregate skb objects. Include repeated
     * L3/L4 headers; these are cgroup-boundary bytes, not Ethernet wire bytes. */
    __u32 headers=offset+8;
    if(proto==IPPROTO_TCP) {
        __u8 doff=0;
        if(bpf_skb_load_bytes(skb,offset+12,&doff,1))return 0;
        __u32 tcp=(doff>>4)*4;
        if(tcp<20||tcp>60)return 0;
        headers=offset+tcp;
    }
    __u32 len=skb->len;
    __u32 segs=mn_packet_segments(len,headers,skb->gso_segs,skb->gso_size);
    if(!segs)return 0;
    __u64 bytes=(__u64)len+(__u64)(segs-1)*headers;
    __u64 now=bpf_ktime_get_ns();
    /* Packet credit is intentionally not refunded when byte admission
     * fails; no concurrent refund can open a rate-limit bypass. */
    if(ingress)return rate_take(&q->rx_packets_at,now,segs,o->rx_packets)&&
        rate_take(&q->rx_bytes_at,now,bytes,o->rx_bytes);
    return rate_take(&q->tx_packets_at,now,segs,o->tx_packets)&&
        rate_take(&q->tx_bytes_at,now,bytes,o->tx_bytes);
}
static __always_inline int packet(struct __sk_buff *skb,int ingress)
{
    __u64 id=bpf_skb_cgroup_id(skb);
    struct mn_socket_cap *q=0;
    const struct mn_owner *o=owner_with_cap(id,&q);
    if(!o)return 0;
    __u8 address[16]={},local[16]={};
    __u8 family=0,proto=0,version=0;
    __be32 local4=0;
    __u32 offset=0,packet_bytes=0;
    if(bpf_skb_load_bytes(skb,0,&version,1))return 0;
    if((version>>4)==4) {
        struct iphdr ip={};
        if(bpf_skb_load_bytes(skb,0,&ip,sizeof(ip))||ip.ihl<5||
           (bpf_ntohs(ip.frag_off)&0x3fff))return 0;
        family=MN_INET;
        proto=ip.protocol;
        __u32 remote=ingress?ip.saddr:ip.daddr;
        local4=ingress?ip.daddr:ip.saddr;
        __builtin_memcpy(local,&local4,4);
        __builtin_memcpy(address,&remote,4);
        offset=(__u32)ip.ihl*4;
        packet_bytes=bpf_ntohs(ip.tot_len);
    } else if((version>>4)==6) {
        struct ipv6hdr ip={};
        if(bpf_skb_load_bytes(skb,0,&ip,sizeof(ip)))return 0;
        family=MN_INET6;
        proto=ip.nexthdr;
        if(ingress){
            __builtin_memcpy(address,&ip.saddr,16);
            __builtin_memcpy(local,&ip.daddr,16);
        }else{
            __builtin_memcpy(address,&ip.daddr,16);
            __builtin_memcpy(local,&ip.saddr,16);
        }
        offset=sizeof(ip);
        packet_bytes=sizeof(ip)+bpf_ntohs(ip.payload_len);
    } else return 0;
    if((family==MN_INET&&proto==IPPROTO_ICMP)||
       (family==MN_INET6&&proto==IPPROTO_ICMPV6)) {
        if(related_transport_error(skb,o,q,id,family,offset,local,packet_bytes,ingress))return 1;
        if(!(o->related_errors&MN_GENERAL_ICMP)||!(o->channels&4))return 0;
        __u8 hdr[2]={};
        if(bpf_skb_load_bytes(skb,offset,hdr,sizeof(hdr)))return 0;
        /* Match exact compiled ICMP family/type/code/address/direction policy cell. */
        __u16 encoded=mn_icmp_port_key(hdr[0],hdr[1]);
        if(!encoded)return 0;
        __be16 type_code=bpf_htons(encoded);
        __u8 icmp_lane=ingress?MN_SERVICE_REPLY_LANE:0;
        if(!tuple_lane(o,family,proto,address,type_code,icmp_lane))return 0;
        return transport_packet_rate(skb,o,q,proto,offset,ingress);
    }
    /* Other control, unsupported extension and fragment headers remain
     * closed. No general ICMP permission is inferred from this grant. */
    if(proto!=IPPROTO_TCP&&proto!=IPPROTO_UDP)return 0;
    /* The packet family may differ from the original AF_INET6 socket
     * for mapped IPv4 traffic. The cookie row must still prove the
     * actual creation cgroup, generation and protocol. Ordinary client
     * sockets, private UDP sockets and client-only probe/TUN TCP sockets
     * use this charged cookie lane. Private accepted TCP sockets still
     * have separate service tuple and FD enforcement, not fabricated
     * creation-cookie records.
     * This does not substitute for an LSM FD-transfer boundary. */
    int listener_bound=0;
    __u32 bound_tcp_port=0;
    if(mn_socket_metered(o,proto)) {
        __u64 cookie=bpf_get_socket_cookie(skb);
        if(!cookie)return 0;
        const struct mn_socket_id *row=bpf_map_lookup_elem(&mn_socket_ids,&cookie);
        if(!row) {
            /* Accepted TCP child sockets are cloned from an authenticated
             * listener without passing through cgroup/sock_create. Admit
             * them strictly onto the inbound TCP listener peer lane only
             * when this cgroup already published a verified TCP listener bind. */
            if(proto!=IPPROTO_TCP||!(o->related_errors&MN_HOST_TCP_LISTENERS))return 0;
            __u32 used=family==MN_INET?MN_SOCKET_TCP_LISTENER4_USED:MN_SOCKET_TCP_LISTENER6_USED;
            if(!q||mn_socket_fault(q->fault,o)||!(q->fault&used))return 0;
            listener_bound=1;
            bound_tcp_port=skb->local_port;
            if(!bound_tcp_port||bound_tcp_port>65535)return 0;
        } else {
            if(row->cgroup!=id||!same_scope(row->scope,o->scope)||
               row->protocol!=proto||!private_socket_family_allowed(o,row->family,proto)||
               (row->family!=family&&!(row->family==MN_INET6&&family==MN_INET)))return 0;
            if(proto==IPPROTO_UDP) {
                __u64 receipt=*(const volatile __u64 *)&row->listener_receipt;
                if(private_role(o)) {
                    if(receipt&&!mn_live_relay_pending_port(receipt)&&
                       !mn_live_relay_receipt_valid(receipt))return 0;
                } else {
                    if(!mn_udp_listener_receipt_valid(receipt))return 0;
                    listener_bound=receipt!=0;
                }
            } else if(proto==IPPROTO_TCP&&row->listener_port) {
                listener_bound=1;
                bound_tcp_port=row->listener_port;
            } else if(row->listener_port)return 0;
        }
    }
    __be16 ports[2]={};
    if(bpf_skb_load_bytes(skb,offset,ports,sizeof(ports)))return 0;
    __u32 role=private_role(o);
    if(role) {
        if(!private_packet_allowed(skb,o,id,role,family,proto,local,address,
            ports[ingress?1:0],ports[ingress?0:1],ingress))return 0;
        return transport_packet_rate(skb,o,q,proto,offset,ingress);
    }
    if(dns_listener(o,family,proto,local,ports[ingress?1:0]))
        return dns_listener_packet(skb,o,family,proto,local,address,
                                   ports[ingress?1:0],ports[ingress?0:1]);
    __u8 lane=ingress&&(o->related_errors&MN_EXPLICIT_SERVICE_REPLIES)?MN_SERVICE_REPLY_LANE:0;
    if(listener_bound) {
        if(proto==IPPROTO_UDP) {
            if(!listener_udp_packet_peer(skb,o,family,local,address,ports[ingress?1:0],
                                         ports[ingress?0:1],id,ingress))return 0;
        } else if(proto==IPPROTO_TCP) {
            __be16 lport=ports[ingress?1:0];
            if(bpf_ntohs(lport)!=bound_tcp_port||
               !listener_bind(o,family,IPPROTO_TCP,local,lport)||
               !tuple_lane_keyed(o,family,IPPROTO_TCP,address,ports[ingress?0:1],MN_INBOUND_PEER_LANE,lport))
                return 0;
        } else return 0;
    } else {
        /* A connected or automatically bound socket cannot claim the
         * exact listener endpoint through the ordinary client ACL. */
        if(((proto==IPPROTO_UDP&&(o->related_errors&MN_HOST_UDP_LISTENERS))||
            (proto==IPPROTO_TCP&&(o->related_errors&MN_HOST_TCP_LISTENERS)))&&
           listener_bind(o,family,proto,local,ports[ingress?1:0]))return 0;
        if(!tuple_lane(o,family,proto,address,ports[ingress?0:1],lane))return 0;
    }
    return transport_packet_rate(skb,o,q,proto,offset,ingress);
}
SEC("cgroup_skb/ingress")
int mn_ingress(struct __sk_buff *skb){return packet(skb,1);}
SEC("cgroup_skb/egress")
int mn_egress(struct __sk_buff *skb){return packet(skb,0);}

/* Structural descriptor boundary, not a configurable traffic grant.
 * cgroup LSM file_receive operates on the receiving task's cgroup (its
 * first argument is a file, not a socket). No external socket may enter
 * this owner via SCM_RIGHTS or another file_receive-mediated operation.
 * Ordinary Unix IPC, memfds and other non-socket descriptors retain
 * the independent AppArmor/desktop IPC policy. Even same-owner INET
 * transfers are refused until an equivalent cookie-based transfer
 * contract is qualified; this cannot create an exception to quotas.
 * CO-RE resolves the actual installed kernel's BTF field offsets.
 * Reading an unknown socket/file layout fails closed, not open.
 */
struct inode { unsigned short i_mode; } __attribute__((preserve_access_index));
struct file {
    struct inode *f_inode;
    void *private_data;
} __attribute__((preserve_access_index));
struct sock_common { unsigned short skc_family; } __attribute__((preserve_access_index));
struct sock {
    struct sock_common __sk_common;
} __attribute__((preserve_access_index));
struct socket { struct sock *sk; } __attribute__((preserve_access_index));

SEC("lsm_cgroup/file_receive")
int mn_receive_file(__u64 *ctx)
{
    const struct file *file=(const struct file *)(unsigned long)ctx[0];
    struct inode *inode=0;
    unsigned short mode=0;
    if(!file||bpf_core_read(&inode,sizeof inode,&file->f_inode)||!inode||
       bpf_core_read(&mode,sizeof mode,&inode->i_mode))return 0;
    /* S_IFMT and S_IFSOCK are stable Linux UAPI values. */
    if((mode&0170000)!=0140000)return 1;
    struct socket *socket=0;
    struct sock *sk=0;
    unsigned short family=0;
    if(bpf_core_read(&socket,sizeof socket,&file->private_data)||!socket||
       bpf_core_read(&sk,sizeof sk,&socket->sk)||!sk||
       bpf_core_read(&family,sizeof family,&sk->__sk_common.skc_family))return 0;
    /* BPF_LSM_CGROUP is a grant hook: 1 allows, 0 denies. The loader
     * proves this is the only effective cgroup LSM program. AF_UNIX=1. */
    return family==1;
}

char LICENSE[] SEC("license")="GPL";
