/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef MANAGED_NETWORK_BPF_ABI_H
#define MANAGED_NETWORK_BPF_ABI_H
#include <linux/types.h>
#define MN_MAP_COUNT 5
#define MN_SOCKET_MAX 1048576U
/* Keep the 128-byte owner ABI (including surviving older map receipts).
 * listener_channels is a discriminated contract: 0 ordinary, 3 DNS,
 * or one of these private service tags OR the selected TCP/UDP bits.
 * Private services use separate immutable role-specific tuple indexes. */
#define MN_PRIVATE_PROXY  0x10U
#define MN_PRIVATE_PROBE  0x20U
#define MN_PRIVATE_TPROXY 0x30U
#define MN_PRIVATE_TUNNEL 0x40U
#define MN_PRIVATE_ROLE_MASK 0xf0U
#define MN_PRIVATE_CHANNEL_MASK 3U
/* Protocol-key discriminator, NOT an Internet protocol number or an
 * ingress grant. Exact host listener binds occupy their own LPM lane. */
#define MN_LISTENER_BIND_LANE 0x80U
/* A separately compiled remote peer of a selected local listener.
 * Local port is part of the address LPM prefix, in network order. */
#define MN_INBOUND_PEER_LANE 0x20U
/* Exact UDP listener address -> ingress ifindex in the address map.
 * The value is not a port-policy ID and never indexes mn_ports. */
#define MN_LISTENER_IFINDEX_LANE 0xa0U
/* Exact resolver reply lane, never an unsolicited listener grant. */
#define MN_SERVICE_REPLY_LANE 0x40U
#define MN_RELATED_TRANSPORT_ERRORS 1U
#define MN_EXPLICIT_SERVICE_REPLIES 2U
#define MN_HOST_UDP_LISTENERS 4U
#define MN_HOST_TCP_LISTENERS 8U
#define MN_ROUTED_LISTENERS 16U
#define MN_GENERAL_ICMP 32U
#define MN_PRIVATE_MAPPED_V4_LOOPBACK 64U
#define MN_SOCKET_FAULT 1U
#define MN_SOCKET_LISTENER4_USED 2U
#define MN_SOCKET_LISTENER6_USED 4U
#define MN_SOCKET_TCP_LISTENER4_USED 8U
#define MN_SOCKET_TCP_LISTENER6_USED 16U
#define MN_SOCKET_LISTENERS_USED (MN_SOCKET_LISTENER4_USED | MN_SOCKET_LISTENER6_USED | MN_SOCKET_TCP_LISTENER4_USED | MN_SOCKET_TCP_LISTENER6_USED)

/* Reserved bytes are zero except the address key's exact local port
 * in MN_INBOUND_PEER_LANE. LPM prefix lengths count bytes after
 * prefix_length. Scope and policy are opaque big-endian byte sequences;
 * address and ports use network order. Family/protocol use Linux UAPI.
 * Older maps have no inbound-peer rows and therefore cannot grant them. */
struct mn_address_key {
    __u32 prefix_length;
    __u8 scope[8], family, protocol, reserved[2], address[16];
};
struct mn_port_key {
    __u32 prefix_length;
    __u8 scope[8], policy[4], port[2], reserved[2];
};
struct mn_owner {
    __u8 scope[8];
    __u32 open;
    __u32 families; /* bit 0 IPv4, bit 1 IPv6 */
    __u32 channels; /* bit 0 TCP, bit 1 UDP */
    __u32 tune_tcp;
    __u32 nodelay;
    __u32 notsent_lowat;
    char congestion[16];
    /* DNS: exact native-family listener, plus optional second IPv6 lane.
     * Private proxy/probe/tunnel: listener_port is the local SOCKS port.
     * Private TPROXY: listener_port is the transparent listener; the
     * address fields are the exact A sources and not bind addresses.
     * listener_family/extra6 indicate which A sources are present.
     * For HEV roles with tune_tcp=0, nodelay stores the exact SOCKS
     * egress mark; for TPROXY notsent_lowat stores the SOCKS port.
     * Startup proxy: listener_address = exact probe cgroup ID and scope.
     * Startup probe: nodelay = two planned host-order client bind ports;
     * listener_address = monotonic ns expiry, host-order
     * client/relay ports, zero padding; congestion = client/relay cookies;
     * listener_family/extra6 = low/high halves of the exact TCP control
     * creation cookie (probe role only, zero outside a relay grant).
     * listener_address6 = exact proxy cgroup ID and scope. Both rows
     * must still be open and mutually refer to each other.
     * The probe row is the single atomic grant for both roles. These
     * fields are initially zero and never carry TCP tuning for these roles.
     * No additional map or ABI size change. Independent nft ownership
     * is required for actual requests, replies and relay associations. */
    __u8 listener_address[16], listener_port[2], listener_channels, host_local;
    __u32 listener_family; /* AF_INET, AF_INET6, or zero without a grant */
    __u32 socket_limit; /* physical cookie capacity, shared across charged protocols */
    __u32 tcp_limit, udp_limit;
    __u32 rx_bytes, tx_bytes, rx_packets, tx_packets, connect_rate;
    __u32 related_errors; /* metered client: MN_RELATED_TRANSPORT_ERRORS | MN_EXPLICIT_SERVICE_REPLIES */
    __u8 listener_address6[16]; /* second exact frontend address or startup peer reference */
    __u32 listener_extra6;
};
/* Probe and packet-TUN roles initiate TCP control connections, never
 * accept TCP children. Both created protocols share one descriptor-sized
 * cookie reservation. Proxy/TPROXY accepted clones still require their
 * own lineage and retirement contract: meter their UDP creations only.
 * Physical cookies never consume a second logical session/FD charge. */
static __inline __attribute__((always_inline)) int mn_private_tcp_client_role(__u32 role)
{
    return role==MN_PRIVATE_PROBE||role==MN_PRIVATE_TUNNEL;
}
static __inline __attribute__((always_inline)) int mn_private_socket_quota_valid(
    const struct mn_owner *o)
{
    if(!o||o->socket_limit>65536)return 0;
    __u32 role=o->listener_channels&MN_PRIVATE_ROLE_MASK;
    if(role!=MN_PRIVATE_PROXY&&role!=MN_PRIVATE_TPROXY&&
       !mn_private_tcp_client_role(role))return 0;
    int tcp=mn_private_tcp_client_role(role),udp=!!(o->listener_channels&2);
    return (!!o->socket_limit==!!(tcp||udp))&&
        o->tcp_limit==(tcp?o->socket_limit:0)&&
        o->udp_limit==(udp?o->socket_limit:0);
}
static __inline __attribute__((always_inline)) int mn_socket_metered(
    const struct mn_owner *o,__u32 protocol)
{
    if(!o||!o->socket_limit)return 0;
    __u32 role=o->listener_channels&MN_PRIVATE_ROLE_MASK;
    if(!role)return 1;
    return protocol==17?!!o->udp_limit:
        protocol==6&&mn_private_tcp_client_role(role)&&!!o->tcp_limit;
}
static __inline __attribute__((always_inline)) __u64 mn_startup_control_cookie(
    const struct mn_owner *probe)
{
    if(!probe||(probe->listener_channels&MN_PRIVATE_ROLE_MASK)!=MN_PRIVATE_PROBE)return 0;
    return ((__u64)probe->listener_extra6<<32)|probe->listener_family;
}
/* Two immutable closed-stage references bind the live startup pair.
 * Cgroup IDs alone can be reused; the scope must also match both rows.
 * Revoking either role prevents both directions of the relay grant. */
static __inline __attribute__((always_inline)) int mn_startup_pair_matches(
    const struct mn_owner *proxy,__u64 proxy_id,const struct mn_owner *probe,__u64 probe_id)
{
    if(!proxy||!probe||!proxy_id||!probe_id||proxy_id==probe_id||
       proxy->open!=1||probe->open!=1||
       (proxy->listener_channels&MN_PRIVATE_ROLE_MASK)!=MN_PRIVATE_PROXY||
       (probe->listener_channels&MN_PRIVATE_ROLE_MASK)!=MN_PRIVATE_PROBE||
       !(proxy->listener_channels&2)||!(probe->listener_channels&2)||
       proxy->listener_port[0]!=probe->listener_port[0]||
       proxy->listener_port[1]!=probe->listener_port[1]||
       !(proxy->listener_port[0]||proxy->listener_port[1]))return 0;
    __u64 expected_probe=0,expected_proxy=0,proxy_scope=0,probe_scope=0;
    __u64 expected_proxy_scope=0,expected_probe_scope=0;
    __builtin_memcpy(&expected_probe,proxy->listener_address,8);
    __builtin_memcpy(&expected_probe_scope,proxy->listener_address+8,8);
    __builtin_memcpy(&expected_proxy,probe->listener_address6,8);
    __builtin_memcpy(&expected_proxy_scope,probe->listener_address6+8,8);
    __builtin_memcpy(&proxy_scope,proxy->scope,8);
    __builtin_memcpy(&probe_scope,probe->scope,8);
    return expected_probe==probe_id&&expected_proxy==proxy_id&&
        expected_probe_scope==probe_scope&&expected_proxy_scope==proxy_scope;
}
/* A planned bind port is not a datagram grant. Only the exact startup
 * probe may bind these local endpoints; the relay still needs cookies. */
static __inline __attribute__((always_inline)) int mn_startup_probe_port(
    const struct mn_owner *probe,__u16 port)
{
    return probe&&probe->open==1&&
        (probe->listener_channels&MN_PRIVATE_ROLE_MASK)==MN_PRIVATE_PROBE&&
        (probe->listener_channels&2)&&port>=1024&&
        (port==(__u16)probe->nodelay||port==(__u16)(probe->nodelay>>16));
}
/* Exact startup-only grant. Both packet directions and both socket roles
 * consult the same probe owner value; an expired or cleared row denies.
 * Native IPv4 loopback and UDP are checked at each caller. */
static __inline __attribute__((always_inline)) int mn_startup_relay_matches(
    const struct mn_owner *probe,int proxy,__u64 cookie,__u16 local,__u16 remote,__u64 now)
{
    __u64 expiry=0,client=0,relay=0;
    __u16 cp=0,rp=0;
    if(!probe||probe->open!=1||
       (probe->listener_channels&MN_PRIVATE_ROLE_MASK)!=MN_PRIVATE_PROBE||
       !(probe->listener_channels&2)||!cookie||!now)return 0;
    __builtin_memcpy(&expiry,probe->listener_address,8);
    __builtin_memcpy(&cp,probe->listener_address+8,2);
    __builtin_memcpy(&rp,probe->listener_address+10,2);
    __builtin_memcpy(&client,probe->congestion,8);
    __builtin_memcpy(&relay,probe->congestion+8,8);
    __u64 control=mn_startup_control_cookie(probe);
    if(!client||!relay||!control||client==relay||control==client||control==relay||
       !mn_startup_probe_port(probe,cp)||
       !rp||cp==rp||now>=expiry)return 0;
    return proxy?(cookie==relay&&local==rp&&remote==cp):
                 (cookie==client&&local==cp&&remote==rp);
}
/* A connected private transport packet belongs to the kernel socket's
 * actual port pair. Unconnected UDP may select an ACL-approved peer per
 * datagram, but must still have a real socket cookie and local port.
 * All port arguments are host order. A transparent listener is a
 * separate, independently verified socket shape, not an exception here. */
static __inline __attribute__((always_inline)) int mn_private_peer_ports(
    __u32 protocol,__u64 cookie,__u16 local,__u16 remote,
    __u32 socket_local,__u32 socket_remote)
{
    if(!cookie||!local||!remote||socket_local!=local)return 0;
    if(protocol==6)return socket_remote==remote;
    return protocol==17&&(!socket_remote||socket_remote==remote);
}
/* Preallocated, shared, mutable accounting; scope prevents reuse of an
 * old cgroup row or stale socket against a new owner. */
struct mn_socket_cap {
    __u8 scope[8];
    /* One atomic value: TCP low 32 bits, UDP high 32 bits. Admission
     * checks both protocol ceilings and the aggregate in the same CAS. */
    __u64 live;
    __u32 limit, tcp_limit, udp_limit, fault; /* fault and permanent listener bind receipts */
    /* Virtual finish times, shared across every CPU and worker. Never
     * reset by gate close/reopen or failed partial admission. */
    __u64 rx_bytes_at, tx_bytes_at, rx_packets_at, tx_packets_at, connect_at;
};
static __inline __attribute__((always_inline)) int mn_socket_fault(unsigned flags,
                                                                   const struct mn_owner *o)
{
    unsigned allowed=0;
    if(o->host_local==1||(o->related_errors&MN_ROUTED_LISTENERS)) {
        if(o->related_errors&MN_HOST_UDP_LISTENERS)
            allowed|=MN_SOCKET_LISTENER4_USED|MN_SOCKET_LISTENER6_USED;
        if(o->related_errors&MN_HOST_TCP_LISTENERS)
            allowed|=MN_SOCKET_TCP_LISTENER4_USED|MN_SOCKET_TCP_LISTENER6_USED;
    }
    return (flags&~allowed)!=0;
}
/* Non-zero injective encoding of ICMP (type, code) for mn_ports lookup:
 * type 0..254 maps to ((type + 1) << 8) | code (always >= 0x0100, never 0,
 * so ICMPv4 Echo Reply (0, 0) never collides with the port-0 rejection guard). */
static __inline __attribute__((always_inline)) __u16 mn_icmp_port_key(__u8 type,__u8 code)
{
    if(type>=255U)return 0;
    return (__u16)(((__u16)(type+1U)<<8)|(__u16)code);
}
/* A packed TCP/UDP counter must never borrow across lanes or wrap.
 * Return -1 for an invalid receipt, 0 for an exhausted acquisition,
 * and 1 for an exact next value. The caller publishes with a CAS.
 * Protocol values are the Linux UAPI TCP=6 and UDP=17. */
static __inline __attribute__((always_inline)) int mn_socket_count_next(
    __u64 old,__u32 limit,__u32 tcp_limit,__u32 udp_limit,
    __u32 protocol,int acquire,__u64 *next)
{
    __u32 tcp=(__u32)old,udp=(__u32)(old>>32);
    if(!next||!limit||limit>MN_SOCKET_MAX||tcp_limit>limit||udp_limit>limit||
       (__u64)tcp_limit+udp_limit<limit||tcp>tcp_limit||udp>udp_limit||
       (__u64)tcp+udp>limit||(protocol!=6&&protocol!=17))return -1;
    __u64 unit=protocol==6?1:1ULL<<32;
    if(acquire) {
        if((__u64)tcp+udp>=limit||(protocol==6?tcp>=tcp_limit:udp>=udp_limit))return 0;
        *next=old+unit;
    } else {
        if(protocol==6?!tcp:!udp)return -1;
        *next=old-unit;
    }
    return 1;
}
/* Only error messages quoting an original transport packet. The
 * caller must separately authenticate the quoted tuple and socket.
 * In particular, echo, redirect, router discovery and NDP do not
 * inherit a transport-related grant. Linux AF_INET=2, AF_INET6=10. */
static __inline __attribute__((always_inline)) int mn_transport_error_type(__u32 family,__u8 type,__u8 code)
{
    if(family==2)
        return (type==3&&code<=15)||(type==11&&code<=1)||(type==12&&code<=2);
    if(family==10)
        return (type==1&&code<=7)||(type==2&&code==0)||
               (type==3&&code<=1)||(type==4&&code<=10);
    return 0;
}
/* Match the complete outer IP datagram and require the complete quoted
 * native-family IP header plus the first eight transport bytes. Never
 * infer transport identity from L2 padding or a truncated inner quote.
 * Offset arguments are measured from the outer L3 header. */
static __inline __attribute__((always_inline)) int mn_transport_error_quote_bounds(
    __u32 family,__u32 outer_offset,__u32 inner_offset,__u32 packet_bytes,__u32 skb_bytes)
{
    if(packet_bytes!=skb_bytes||outer_offset>inner_offset||
       inner_offset>packet_bytes||packet_bytes-inner_offset<8)return 0;
    __u32 quoted=inner_offset-outer_offset;
    if(family==2)return outer_offset>=20&&outer_offset<=60&&!(outer_offset&3)&&
        quoted>=28&&quoted<=68&&!(quoted&3);
    return family==10&&outer_offset==40&&quoted==48;
}

/* A one-second burst capacity, then monotonic virtual-time refill.
 * Return zero on insufficient credit. Charge at least one ns; rounding
 * upwards cannot grant excess credit. amount <= rate bounds arithmetic. */
#define MN_RATE_NS 1000000000ULL
static __inline __attribute__((always_inline)) __u64 mn_rate_next(__u64 old,__u64 now,__u64 amount,__u32 rate)
{
    if(!rate||!amount||amount>rate||now>~0ULL-MN_RATE_NS)return 0;
    __u64 cost=(amount*MN_RATE_NS+rate-1)/rate;
    __u64 base=old>now?old:now;
    __u64 end=now+MN_RATE_NS;
    if(base>end||cost>end-base)return 0;
    return base+cost;
}
/* Logical segments at the cgroup L3 boundary. gso_segs can be unset
 * before segmentation. Use the payload and MSS as a conservative lower
 * bound, but never undercount a larger reported total. The fragmentation
 * sentinel is not a supported TCP/UDP segmentation model here. */
static __inline __attribute__((always_inline)) __u32 mn_packet_segments(__u32 len,__u32 headers,__u32 reported,__u32 size)
{
    if(!headers||len<headers||reported>65535)return 0;
    if(!size)return reported<=1?1:0;
    if(size>=65535||len==headers)return 0;
    __u64 calculated=((__u64)(len-headers)+size-1)/size;
    if(calculated>65535)return 0;
    return calculated>reported?(__u32)calculated:reported;
}
enum mn_tune_state { MN_TUNE_NEW=0, MN_TUNE_BUSY, MN_TUNE_APPLIED, MN_TUNE_FAILED };
struct mn_socket_id {
    __u64 cgroup;
    __u8 scope[8];
    __u32 family, protocol;
    /* The existing 8-byte state is protocol-discriminated. TCP retains
     * its original tuning word. UDP publishes the selected ingress
     * device and port together, with one atomic cookie-lifetime receipt.
     * The owner scope and exact bind/address LPM lane supply the rest of
     * the endpoint identity. No additional entry, allocator or map. */
    union {
        struct { __u32 tune_state, listener_port; };
        __u64 listener_receipt;
    };
};
/* Both supported native targets (amd64 userspace and bpfel) are little
 * endian. Preserve the existing TCP tuning and UDP port word offsets,
 * including closed-gate recovery of older map objects. An old port-only
 * row must never qualify as a positive new listener receipt. */
#if __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "managed network socket receipt requires little endian"
#endif
static __inline __attribute__((always_inline)) __u64 mn_udp_listener_receipt(__u32 port,__u32 ifindex)
{
    if(!port||port>65535||!ifindex||ifindex>0x7fffffffU)return 0;
    return ((__u64)port<<32)|ifindex;
}
static __inline __attribute__((always_inline)) int mn_udp_listener_receipt_valid(__u64 receipt)
{
    return !receipt||mn_udp_listener_receipt((__u32)(receipt>>32),(__u32)receipt)==receipt;
}
static __inline __attribute__((always_inline)) int mn_udp_listener_receipt_matches(
    __u64 receipt,__u32 port,__u32 ifindex)
{
    return receipt&&mn_udp_listener_receipt(port,ifindex)==receipt;
}
#define MN_RELAY_PORT_KEY_BIT     (1ULL << 63)
#define MN_RELAY_PORT_PROTO       254U
#define MN_LIVE_RELAY_PENDING_BIT (1ULL << 30)
#define MN_LIVE_RELAY_BIT         (1ULL << 31)
static __inline __attribute__((always_inline)) __u64 mn_relay_port_key(__u64 proxy_cg,__u16 port)
{
    return MN_RELAY_PORT_KEY_BIT|((proxy_cg&0x00007fffffffffffULL)<<16)|(__u64)port;
}
static __inline __attribute__((always_inline)) __u64 mn_live_relay_pending(__u16 port)
{
    if(!port)return 0;
    return ((__u64)port<<32)|MN_LIVE_RELAY_PENDING_BIT;
}
static __inline __attribute__((always_inline)) __u16 mn_live_relay_pending_port(__u64 receipt)
{
    if((receipt&(MN_LIVE_RELAY_BIT|MN_LIVE_RELAY_PENDING_BIT))!=MN_LIVE_RELAY_PENDING_BIT)return 0;
    if((receipt>>48)!=0||(receipt&0x3fffffffULL)!=0)return 0;
    return (__u16)((receipt>>32)&0xffffU);
}
static __inline __attribute__((always_inline)) __u16 mn_live_relay_local_port(__u64 receipt)
{
    if(!(receipt&MN_LIVE_RELAY_BIT))return 0;
    return (__u16)((receipt>>32)&0xffffU);
}
static __inline __attribute__((always_inline)) __u64 mn_live_relay_receipt(
    __u16 local_port,__u16 remote_port,__u32 token)
{
    if(!local_port||!remote_port||!token||token>0x3fffffffU)return 0;
    return ((__u64)remote_port<<48)|((__u64)local_port<<32)|MN_LIVE_RELAY_BIT|(__u64)token;
}
static __inline __attribute__((always_inline)) int mn_live_relay_receipt_valid(__u64 receipt)
{
    if(!(receipt&MN_LIVE_RELAY_BIT))return 0;
    __u16 remote=(__u16)(receipt>>48);
    __u16 local=(__u16)((receipt>>32)&0xffffU);
    __u32 token=(__u32)(receipt&0x3fffffffU);
    return remote!=0&&local!=0&&token!=0&&!(receipt&MN_LIVE_RELAY_PENDING_BIT);
}
static __inline __attribute__((always_inline)) int mn_live_relay_receipt_matches(
    __u64 receipt,__u16 local_port,__u16 remote_port)
{
    if(!mn_live_relay_receipt_valid(receipt))return 0;
    return ((__u16)((receipt>>32)&0xffffU))==local_port&&((__u16)(receipt>>48))==remote_port;
}
static __inline int mn_socket_listener_port_valid(const struct mn_socket_id *row)
{
    if(row->protocol==MN_RELAY_PORT_PROTO)
        return (row->family==2||row->family==10)&&row->listener_receipt!=0;
    if(row->protocol==17)
        return (!row->listener_receipt||(row->family==2||row->family==10))&&
            (mn_udp_listener_receipt_valid(row->listener_receipt)||
             mn_live_relay_pending_port(row->listener_receipt)!=0||
             mn_live_relay_receipt_valid(row->listener_receipt));
    if(row->protocol==6)
        return !row->listener_port||((row->family==2||row->family==10)&&row->listener_port<=65535U);
    return !row->listener_port;
}
_Static_assert(sizeof(struct mn_address_key)==32,"address ABI");
_Static_assert(sizeof(struct mn_port_key)==20,"port ABI");
_Static_assert(sizeof(struct mn_owner)==128,"owner ABI");
_Static_assert(sizeof(struct mn_socket_cap)==72,"socket cap ABI");
/* Transient, on-demand SOCK_DIAG sample, NOT a new BPF map. Original
 * socket family is preserved (including v4-mapped AF_INET6). Addresses
 * and ports are network-order; the surrounding owner supplies scope. */
struct mn_host_socket_receipt {
    __u64 cookie;
    __u32 family,protocol,state,ifindex;
    __u16 local_port,remote_port;
    __u8 local_address[16],remote_address[16];
    __u32 reserved;
};
_Static_assert(sizeof(struct mn_socket_id)==32,"socket identity ABI");
_Static_assert(sizeof(struct mn_host_socket_receipt)==64,"host socket sample ABI");
#endif
