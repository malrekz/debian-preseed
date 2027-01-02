// SPDX-License-Identifier: GPL-2.0-only
/* Single broker-owned libbpf object; no pin-by-name, bpftool, runtime
 * compiler or modification of foreign programs. All cgroup pins and
 * capacities originate in the authenticated broker transaction. */
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <linux/magic.h>
#include <linux/inet_diag.h>
#include <linux/netlink.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <fcntl.h>
#include <errno.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "managed_network_bpf_abi.h"

static int mn_startup_relay_selftest(void)
{
    struct mn_owner p={.open=1,.listener_channels=MN_PRIVATE_PROBE|2};
    __u64 expiry=100,client=42,relay=43;
    __u16 cp=49100,rp=49200;
    p.nodelay=(__u32)cp|((__u32)49101<<16);
    if(!mn_startup_probe_port(&p,cp)||!mn_startup_probe_port(&p,49101)||
       mn_startup_probe_port(&p,0)||mn_startup_probe_port(&p,49200)||
       mn_startup_relay_matches(&p,0,client,cp,rp,1))return 0;
    memcpy(p.listener_address,&expiry,8);
    memcpy(p.listener_address+8,&cp,2);memcpy(p.listener_address+10,&rp,2);
    memcpy(p.congestion,&client,8);memcpy(p.congestion+8,&relay,8);
    if(mn_startup_relay_matches(&p,0,client,cp,rp,99))return 0;
    p.listener_family=44;p.listener_extra6=1;
    if(mn_startup_control_cookie(&p)!=((1ULL<<32)|44))return 0;
    if(!mn_startup_relay_matches(&p,0,client,cp,rp,99)||
       !mn_startup_relay_matches(&p,1,relay,rp,cp,99)||
       mn_startup_relay_matches(&p,0,relay,cp,rp,99)||
       mn_startup_relay_matches(&p,1,client,rp,cp,99)||
       mn_startup_relay_matches(&p,0,client,cp+1,rp,99)||
       mn_startup_relay_matches(&p,1,relay,rp,cp+1,99)||
       mn_startup_relay_matches(&p,0,client,cp,rp,100))return 0;
    p.open=0;
    if(mn_startup_relay_matches(&p,1,relay,rp,cp,99))return 0;
    p.open=1;
    struct mn_owner server={.open=1,.listener_channels=MN_PRIVATE_PROXY|2,
        .listener_port={0x13,0x88},.scope={1}};
    p.listener_port[0]=0x13;p.listener_port[1]=0x88;p.scope[0]=2;
    __u64 proxy_id=31,probe_id=32;
    memcpy(server.listener_address,&probe_id,8);
    memcpy(server.listener_address+8,p.scope,8);
    memcpy(p.listener_address6,&proxy_id,8);
    memcpy(p.listener_address6+8,server.scope,8);
    if(!mn_startup_pair_matches(&server,proxy_id,&p,probe_id)||
       mn_startup_pair_matches(&server,proxy_id+1,&p,probe_id)||
       mn_startup_pair_matches(&server,proxy_id,&p,probe_id+1))return 0;
    server.open=0;
    if(mn_startup_pair_matches(&server,proxy_id,&p,probe_id))return 0;
    server.open=1;p.open=0;
    if(mn_startup_pair_matches(&server,proxy_id,&p,probe_id))return 0;
    p.open=1;server.scope[0]=3;
    if(mn_startup_pair_matches(&server,proxy_id,&p,probe_id))return 0;
    server.scope[0]=1;p.scope[0]=4;
    if(mn_startup_pair_matches(&server,proxy_id,&p,probe_id))return 0;
    p.scope[0]=2;p.listener_port[1]=0x89;
    if(mn_startup_pair_matches(&server,proxy_id,&p,probe_id))return 0;
    p.listener_port[1]=0x88;
    if(!mn_startup_pair_matches(&server,proxy_id,&p,probe_id))return 0;
    p.listener_extra6=0;p.listener_family=(__u32)client;
    if(mn_startup_relay_matches(&p,0,client,cp,rp,99))return 0;
    p.listener_family=44;
    memset(p.congestion,0,sizeof p.congestion);
    return !mn_startup_relay_matches(&p,0,client,cp,rp,99);
}
static int mn_private_peer_ports_selftest(void)
{
    return mn_private_peer_ports(6,42,49100,443,49100,443)&&
        mn_private_peer_ports(17,42,49100,443,49100,443)&&
        mn_private_peer_ports(17,42,49100,443,49100,0)&&
        !mn_private_peer_ports(6,42,49100,443,49100,0)&&
        !mn_private_peer_ports(6,0,49100,443,49100,443)&&
        !mn_private_peer_ports(17,42,49100,443,49101,443)&&
        !mn_private_peer_ports(17,42,49100,443,49100,444)&&
        !mn_private_peer_ports(17,42,49100,443,49100,65536)&&
        !mn_private_peer_ports(6,42,0,443,0,443)&&
        !mn_private_peer_ports(6,42,49100,0,49100,0)&&
        !mn_private_peer_ports(1,42,49100,443,49100,443);
}
static int mn_private_socket_quota_selftest(void)
{
    struct mn_owner o={.listener_channels=MN_PRIVATE_PROXY|2,
        .socket_limit=16,.udp_limit=16};
    if(!mn_private_socket_quota_valid(&o)||!mn_socket_metered(&o,17)||
       mn_socket_metered(&o,6))return 0;
    o.tcp_limit=1;
    if(mn_private_socket_quota_valid(&o))return 0;
    o.tcp_limit=0;o.udp_limit=15;
    if(mn_private_socket_quota_valid(&o))return 0;
    o.udp_limit=16;o.listener_channels=MN_PRIVATE_PROXY|1;
    if(mn_private_socket_quota_valid(&o))return 0;
    o.socket_limit=0;o.udp_limit=0;
    if(!mn_private_socket_quota_valid(&o)||mn_socket_metered(&o,17))return 0;
    for(unsigned role=MN_PRIVATE_PROBE;role<=MN_PRIVATE_TUNNEL;role+=0x20U) {
        o.listener_channels=role|2;
        if(mn_private_socket_quota_valid(&o))return 0;
        o.socket_limit=16;o.tcp_limit=16;o.udp_limit=16;
        if(!mn_private_socket_quota_valid(&o)||!mn_socket_metered(&o,6)||
           !mn_socket_metered(&o,17))return 0;
        o.tcp_limit=0;
        if(mn_private_socket_quota_valid(&o))return 0;
        o.listener_channels=role|1;o.tcp_limit=16;
        if(mn_private_socket_quota_valid(&o))return 0;
        o.udp_limit=0;
        if(!mn_private_socket_quota_valid(&o)||!mn_socket_metered(&o,6)||
           mn_socket_metered(&o,17))return 0;
        o.socket_limit=0;o.tcp_limit=0;
    }
    o.listener_channels=0;o.socket_limit=16;
    return mn_socket_metered(&o,17)&&mn_socket_metered(&o,6)&&
        !mn_private_socket_quota_valid(&o);
}
static int mn_socket_count_selftest(void)
{
    /* Exhaust every state of a small mixed quota, including impossible
     * receipts and both independent saturation boundaries. */
    for(unsigned tcp=0;tcp<=5;++tcp) {
        for(unsigned udp=0;udp<=5;++udp) {
            __u64 old=((__u64)udp<<32)|tcp;
            int valid=tcp<=3&&udp<=2&&tcp+udp<=4;
            for(unsigned lane=0;lane<2;++lane) {
                unsigned proto=lane?17:6;
                __u64 unit=lane?1ULL<<32:1;
                __u64 next=~0ULL;
                int rc=mn_socket_count_next(old,4,3,2,proto,1,&next);
                int expect=!valid?-1:(tcp+udp==4||(lane?udp==2:tcp==3))?0:1;
                if(rc!=expect||(rc==1?next!=old+unit:next!=~0ULL))return 0;
                next=~0ULL;
                rc=mn_socket_count_next(old,4,3,2,proto,0,&next);
                expect=!valid||!(lane?udp:tcp)?-1:1;
                if(rc!=expect||(rc==1?next!=old-unit:next!=~0ULL))return 0;
            }
        }
    }
    __u64 next=~0ULL;
    return mn_socket_count_next(1ULL<<32,4,3,2,6,0,&next)==-1&&
        mn_socket_count_next(1,4,3,2,17,0,&next)==-1&&
        mn_socket_count_next(0,4,3,2,1,1,&next)==-1&&
        mn_socket_count_next(0,0,0,0,6,1,&next)==-1&&
        mn_socket_count_next(~0ULL,MN_SOCKET_MAX,MN_SOCKET_MAX,MN_SOCKET_MAX,6,1,&next)==-1&&
        next==~0ULL;
}
int mn_bpf_rate_selftest(void)
{
    __u64 now=MN_RATE_NS;
    __u64 half=mn_rate_next(0,now,500,1000);
    __u64 full=mn_rate_next(half,now,500,1000);
    return mn_socket_count_selftest()&&mn_startup_relay_selftest()&&
        mn_private_peer_ports_selftest()&&mn_private_socket_quota_selftest()&&mn_transport_error_type(AF_INET,3,4)&&mn_transport_error_type(AF_INET6,2,0)&&
        mn_transport_error_type(AF_INET,11,0)&&mn_transport_error_type(AF_INET6,1,0)&&
        !mn_transport_error_type(AF_INET6,2,1)&&!mn_transport_error_type(AF_INET,8,0)&&
        !mn_transport_error_type(AF_INET6,128,0)&&!mn_transport_error_type(AF_INET6,135,0)&&
        !mn_transport_error_type(AF_INET6,137,0)&&!mn_transport_error_type(AF_INET,5,0)&&
        !mn_transport_error_type(AF_INET,3,16)&&!mn_transport_error_type(AF_INET,11,2)&&
        !mn_transport_error_type(AF_INET,12,3)&&!mn_transport_error_type(AF_INET6,1,8)&&
        !mn_transport_error_type(AF_INET6,3,2)&&!mn_transport_error_type(AF_INET6,4,11)&&
        mn_transport_error_type(AF_INET,3,15)&&mn_transport_error_type(AF_INET6,4,10)&&
        mn_transport_error_quote_bounds(AF_INET,20,48,56,56)&&
        mn_transport_error_quote_bounds(AF_INET,60,128,136,136)&&
        mn_transport_error_quote_bounds(AF_INET6,40,88,96,96)&&
        !mn_transport_error_quote_bounds(AF_INET,20,48,55,55)&&
        !mn_transport_error_quote_bounds(AF_INET,20,48,56,60)&&
        !mn_transport_error_quote_bounds(AF_INET,20,47,56,56)&&
        !mn_transport_error_quote_bounds(AF_INET6,40,88,95,95)&&
        !mn_transport_error_quote_bounds(AF_INET6,40,96,104,104)&&
        !mn_transport_error_quote_bounds(AF_INET,20,19,56,56)&&
        !mn_transport_error_quote_bounds(AF_INET,20,48,40,40)&&
        !mn_transport_error_type(1,3,0)&&
        half==1500000000ULL&&full==2000000000ULL&&
        !mn_rate_next(full,now,1,1000)&&
        mn_rate_next(full,now+MN_RATE_NS,1000,1000)==3000000000ULL&&
        !mn_rate_next(0,now,1001,1000)&&!mn_rate_next(0,now,1,0)&&
        !mn_rate_next(0,~0ULL,1,1)&&mn_rate_next(0,now,1,3)==1333333334ULL&&
        mn_packet_segments(1500,40,0,0)==1&&
        mn_packet_segments(6040,40,0,1500)==4&&
        mn_packet_segments(6040,40,5,1500)==5&&
        mn_packet_segments(6041,40,1,1500)==5&&
        !mn_packet_segments(39,40,0,0)&&!mn_packet_segments(6040,40,0,65535)&&
        !mn_packet_segments(6040,40,4,0)&&!mn_packet_segments(40,40,0,1500);
}

struct mn_bpf {
    struct bpf_object *obj;
    int maps[MN_MAP_COUNT];
    uint32_t capacities[MN_MAP_COUNT],config;
    struct bpf_program *progs[16];
};
struct mn_hook {
    const char *name;
    enum bpf_attach_type type;
    unsigned config;
};
static const struct mn_hook hooks[]={
    {"mn_create",BPF_CGROUP_INET_SOCK_CREATE,0},
    {"mn_release",BPF_CGROUP_INET_SOCK_RELEASE,1},
    {"mn_connect4",BPF_CGROUP_INET4_CONNECT,2},
    {"mn_connect6",BPF_CGROUP_INET6_CONNECT,2},
    {"mn_bind4",BPF_CGROUP_INET4_BIND,3},
    {"mn_bind6",BPF_CGROUP_INET6_BIND,3},
    {"mn_post4",BPF_CGROUP_INET4_POST_BIND,3},
    {"mn_post6",BPF_CGROUP_INET6_POST_BIND,3},
    {"mn_send4",BPF_CGROUP_UDP4_SENDMSG,4},
    {"mn_send6",BPF_CGROUP_UDP6_SENDMSG,4},
    {"mn_recv4",BPF_CGROUP_UDP4_RECVMSG,5},
    {"mn_recv6",BPF_CGROUP_UDP6_RECVMSG,5},
    {"mn_ingress",BPF_CGROUP_INET_INGRESS,7},
    {"mn_egress",BPF_CGROUP_INET_EGRESS,8},
    {"mn_sockopt",BPF_CGROUP_SETSOCKOPT,6},
    {"mn_receive_file",BPF_LSM_CGROUP,9}
};
#define MN_HOOKS (sizeof(hooks)/sizeof(hooks[0]))
#define MN_DESCRIPTOR_HOOK (1U<<9)
#define MN_ALL_HOOKS 0x3ffU
_Static_assert(MN_HOOKS==16,"hook inventory ABI");
struct mn_map_contract {
    const char *name;
    enum bpf_map_type type;
    unsigned key,value,flags;
};
static const struct mn_map_contract maps[]={
    {"mn_owners",BPF_MAP_TYPE_HASH,8,sizeof(struct mn_owner),BPF_F_RDONLY_PROG},
    {"mn_addresses",BPF_MAP_TYPE_LPM_TRIE,sizeof(struct mn_address_key),4,BPF_F_NO_PREALLOC|BPF_F_RDONLY_PROG},
    {"mn_ports",BPF_MAP_TYPE_LPM_TRIE,sizeof(struct mn_port_key),1,BPF_F_NO_PREALLOC|BPF_F_RDONLY_PROG},
    {"mn_socket_caps",BPF_MAP_TYPE_HASH,8,sizeof(struct mn_socket_cap),0},
    {"mn_socket_ids",BPF_MAP_TYPE_HASH,8,sizeof(struct mn_socket_id),0}
};
#define MN_MAPS (sizeof(maps)/sizeof(maps[0]))
_Static_assert(MN_MAPS==MN_MAP_COUNT,"map inventory ABI");

int mn_bpf_hook_count(void) { return (int)MN_HOOKS; }
int mn_bpf_hook_config(unsigned n) { return n<MN_HOOKS?(int)hooks[n].config:-1; }

void mn_bpf_close(struct mn_bpf *p)
{
    if(!p)return;
    bpf_object__close(p->obj);
    free(p);
}

/* Successful program load/attach alone does not establish that the
 * BPF LSM is active. Authenticate the kernel's securityfs LSM inventory
 * and require its exact bpf token. No boot-argument assumption. */
static int mn_lsm_active(void)
{
    int fd=open("/sys/kernel/security/lsm",O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    if(fd<0)return 0;
    struct statfs fs;
    char data[512];
    ssize_t n=-1;
    int ok=!fstatfs(fd,&fs)&&fs.f_type==SECURITYFS_MAGIC;
    if(ok)do{n=read(fd,data,sizeof data-1);}while(n<0&&errno==EINTR);
    char extra;
    ssize_t tail=-1;
    if(n>0&&n<(ssize_t)sizeof data-1)do{tail=read(fd,&extra,1);}while(tail<0&&errno==EINTR);
    close(fd);
    if(n<=0||n>=(ssize_t)sizeof data-1||tail!=0)return 0;
    data[n]=0;
    if(data[n-1]=='\n')data[n-1]=0;
    char *save=NULL;
    for(char *name=strtok_r(data,",",&save);name;name=strtok_r(NULL,",",&save))
        if(!strcmp(name,"bpf"))return 1;
    return 0;
}

static int mn_bpf_validate_object(struct bpf_object *obj,
                                  const uint32_t counts[MN_MAPS],
                                  uint32_t config,
                                  struct bpf_program *progs[MN_HOOKS],
                                  int apply,
                                  const char **stage)
{
    struct bpf_map *m;
    unsigned count=0;
    bpf_object__for_each_map(m,obj)++count;
    if(count!=MN_MAPS){if(stage)*stage="map-count";return -1;}
    for(unsigned i=0;i<MN_MAPS;++i) {
        m=bpf_object__find_map_by_name(obj,maps[i].name);
        if(!m||bpf_map__type(m)!=maps[i].type||bpf_map__key_size(m)!=maps[i].key||
           bpf_map__value_size(m)!=maps[i].value||bpf_map__map_flags(m)!=maps[i].flags||
           (apply&&bpf_map__set_max_entries(m,counts[i]))) {
            if(stage)*stage="map-contract";
            return -1;
        }
    }
    struct bpf_program *prog;
    count=0;
    bpf_object__for_each_program(prog,obj)++count;
    if(count!=MN_HOOKS){if(stage)*stage="program-count";return -1;}
    for(unsigned i=0;i<MN_HOOKS;++i) {
        prog=bpf_object__find_program_by_name(obj,hooks[i].name);
        if(!prog||bpf_program__expected_attach_type(prog)!=hooks[i].type||
           (apply&&bpf_program__set_autoload(prog,!!(config&(1U<<hooks[i].config))))) {
            if(stage)*stage="program-contract";
            return -1;
        }
        if(progs)progs[i]=prog;
    }
    return 0;
}

/* Pure userspace ELF/libbpf validation for --installer-self-test: opens the
 * embedded object in memory with zero kernel BPF syscalls and verifies the
 * exact MN_MAPS/MN_HOOKS contract (catching stray .rodata/.data/.bss maps). */
int mn_bpf_object_selftest(const void *elf,size_t len)
{
    if(!elf||len<64||len>16U*1024U*1024U)return 0;
    struct bpf_object *obj=bpf_object__open_mem(elf,len,NULL);
    if(!obj||libbpf_get_error(obj))return 0;
    int ok=mn_bpf_validate_object(obj,NULL,0,NULL,0,NULL)==0;
    bpf_object__close(obj);
    return ok;
}

struct mn_bpf *mn_bpf_load(const void *elf,size_t len,
                           uint32_t owners,uint32_t addresses,uint32_t ports,
                           uint32_t socket_caps,uint32_t socket_ids,uint32_t config)
{
    const char *stage="arguments";
    if(!elf||len<64||len>16U*1024U*1024U||!owners||owners>65536||
       !addresses||addresses>1048576||!ports||ports>1048576||
       !socket_caps||socket_caps>owners||!socket_ids||socket_ids>MN_SOCKET_MAX||
       !(config&MN_DESCRIPTOR_HOOK)||(config&~MN_ALL_HOOKS)) {
        fprintf(stderr,"managed-veth-broker: bpf load failed stage=%s\n",stage);
        return NULL;
    }
    if(!mn_lsm_active()) {
        fprintf(stderr,"managed-veth-broker: bpf load failed stage=lsm-inactive\n");
        return NULL;
    }
    const uint32_t counts[]={owners,addresses,ports,socket_caps,socket_ids};
    struct mn_bpf *p=calloc(1,sizeof *p);
    if(!p)return NULL;
    errno=0;
    p->obj=bpf_object__open_mem(elf,len,NULL);
    if(!p->obj||libbpf_get_error(p->obj)) {
        int err=p->obj?(int)libbpf_get_error(p->obj):errno;
        p->obj=NULL;
        fprintf(stderr,"managed-veth-broker: bpf load failed stage=open-mem errno=%d\n",err<0?-err:err);
        goto fail;
    }
    if(mn_bpf_validate_object(p->obj,counts,config,p->progs,1,&stage)) {
        fprintf(stderr,"managed-veth-broker: bpf load failed stage=%s\n",stage);
        goto fail;
    }
    errno=0;
    int load_rc=bpf_object__load(p->obj);
    if(load_rc) {
        int err=load_rc==-1?errno:(load_rc<0?-load_rc:errno);
        fprintf(stderr,"managed-veth-broker: bpf load failed stage=object-load errno=%d\n",err);
        goto fail;
    }
    p->config=config;
    for(unsigned i=0;i<MN_MAPS;++i) {
        struct bpf_map_info info={0};
        uint32_t size=sizeof info;
        struct bpf_map *m=bpf_object__find_map_by_name(p->obj,maps[i].name);
        int fd=bpf_map__fd(m);
        if(fd<0||bpf_obj_get_info_by_fd(fd,&info,&size)||!info.id||
           info.type!=maps[i].type||info.key_size!=maps[i].key||
           info.value_size!=maps[i].value||info.map_flags!=maps[i].flags||
           info.max_entries!=counts[i]) {
            fprintf(stderr,"managed-veth-broker: bpf load failed stage=map-info index=%u\n",i);
            goto fail;
        }
        p->maps[i]=fd;
        p->capacities[i]=counts[i];
    }
    return p;
fail:
    mn_bpf_close(p);
    return NULL;
}

/* Check the actual migration controls, not merely directory ownership.
 * A delegated writable common ancestor can otherwise permit an untrusted
 * task to escape the socket hooks. Walk only the pinned cgroup filesystem
 * and require its canonical host mount root. Never chmod or chown a group.
 * The broker still has to authenticate its own leaf and inherited FDs. */
static int mn_root_controls(int fd,dev_t device)
{
    static const char *names[]={"cgroup.procs","cgroup.threads","cgroup.subtree_control"};
    struct stat s;
    if(fstat(fd,&s)||!S_ISDIR(s.st_mode)||s.st_dev!=device||
       s.st_uid||s.st_gid||(s.st_mode&0022))return -1;
    for(unsigned i=0;i<sizeof(names)/sizeof(names[0]);++i) {
        if(fstatat(fd,names[i],&s,AT_SYMLINK_NOFOLLOW)||!S_ISREG(s.st_mode)||
           s.st_dev!=device||s.st_uid||s.st_gid||(s.st_mode&0022))return -1;
    }
    return 0;
}
static int mn_root_tree(int fd,dev_t device)
{
    int root=open("/sys/fs/cgroup",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    int current=fcntl(fd,F_DUPFD_CLOEXEC,3),result=-1;
    struct stat boundary,s;struct statfs fs;
    if(root<0||current<0||fstat(root,&boundary)||fstatfs(root,&fs)||
       fs.f_type!=CGROUP2_SUPER_MAGIC||boundary.st_dev!=device)goto out;
    for(unsigned depth=0;depth<128;++depth) {
        if(fstat(current,&s)||fstatfs(current,&fs)||fs.f_type!=CGROUP2_SUPER_MAGIC||
           mn_root_controls(current,device))goto out;
        if(s.st_ino==boundary.st_ino){result=0;goto out;}
        int parent=openat(current,"..",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
        if(parent<0)goto out;
        close(current);current=parent;
    }
out:
    if(root>=0)close(root);
    if(current>=0)close(current);
    return result;
}

/* A fresh empty subtree is required before attaching or detaching hooks. */
int mn_bpf_cgroup(int fd,uint64_t device,uint64_t id,int empty)
{
    struct stat st;struct statfs fs;
    if(fd<3||!id||fstat(fd,&st)||fstatfs(fd,&fs)||fs.f_type!=CGROUP2_SUPER_MAGIC||
       !S_ISDIR(st.st_mode)||st.st_uid!=0||st.st_gid!=0||(st.st_mode&0022)||
       (uint64_t)st.st_dev!=device||(uint64_t)st.st_ino!=id||mn_root_tree(fd,st.st_dev))return -1;
    if(!empty)return 0;
    int events=openat(fd,"cgroup.events",O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
    if(events<0)return -1;
    struct stat event_state;
    if(fstat(events,&event_state)||!S_ISREG(event_state.st_mode)||
       event_state.st_dev!=st.st_dev||event_state.st_uid||event_state.st_gid||
       (event_state.st_mode&0022)){close(events);return -1;}
    char data[256];ssize_t n;
    do {n=read(events,data,sizeof data-1);}while(n<0&&errno==EINTR);
    int rc=close(events);
    if(n<=0||n>=(ssize_t)sizeof data-1||rc)return -1;
    data[n]=0;
    const char *line=data;
    int populated=-1;
    while(*line) {
        const char *end=strchr(line,'\n');
        if(!end)return -1;
        if(end-line>=10&&!memcmp(line,"populated ",10)) {
            if(populated!=-1||end-line!=11||(line[10]!='0'&&line[10]!='1'))return -1;
            populated=line[10]-'0';
        }
        line=end+1;
    }
    return populated==0?0:-1;
}

int mn_bpf_put(struct mn_bpf *p,unsigned map,const void *key,const void *value,int replace)
{
    /* Cookie rows belong exclusively to kernel create/release hooks. */
    if(!p||map>=MN_MAPS||map==4||!key||!value||(replace&&map!=0))return -1;
    unsigned char actual[sizeof(struct mn_owner)]={0};
    if(bpf_map_update_elem(p->maps[map],key,value,replace?BPF_EXIST:BPF_NOEXIST)||
       bpf_map_lookup_elem(p->maps[map],key,actual)||
       memcmp(actual,value,maps[map].value))return -1;
    return 0;
}

/* LPM lookup alone cannot prove exact key existence: it can return a
 * covering prefix after deletion. Enumerate the actual keys, bounded by
 * the map's verified physical capacity, and compare the entire scope.
 * A prefix shorter than the scope would potentially grant other owners,
 * so reject it even when its initial scope bytes appear unrelated.
 * This is transaction/readback work only, never packet processing. */
struct mn_address_row {
    struct mn_address_key key;
    uint32_t policy;
};
_Static_assert(sizeof(struct mn_address_row)==36,"address row ABI");
static int mn_keycmp(const void *a,const void *b,unsigned size)
{
    return memcmp(a,b,size);
}
static int mn_address_cmp(const void *a,const void *b)
{
    return mn_keycmp(a,b,sizeof(struct mn_address_key));
}
static int mn_port_cmp(const void *a,const void *b)
{
    return mn_keycmp(a,b,sizeof(struct mn_port_key));
}
static int mn_bpf_index_exact(struct mn_bpf *p,unsigned map,const uint8_t scope[8],
                              const void *expected,size_t count)
{
    if(!p||!scope||map<1||map>2||count>p->capacities[map]||
       (count&&!expected))return -1;
    const size_t keysize=maps[map].key;
    const size_t stride=map==1?sizeof(struct mn_address_row):sizeof(struct mn_port_key);
    int (*compare)(const void *,const void *)=map==1?mn_address_cmp:mn_port_cmp;
    unsigned char *sorted=NULL;
    int rc=-1;
    if(count) {
        if(stride==0||count>SIZE_MAX/stride)goto out;
        sorted=malloc(count*stride);
        if(!sorted)goto out;
        memcpy(sorted,expected,count*stride);
        qsort(sorted,count,stride,compare);
        for(size_t i=1;i<count;++i)
            if(!compare(sorted+(i-1)*stride,sorted+i*stride))goto out;
    }
    union {struct mn_address_key a;struct mn_port_key p;} current={0},next={0};
    size_t visited=0,matched=0;
    int first=1;
    for(;;) {
        int status=bpf_map_get_next_key(p->maps[map],first?NULL:&current,&next);
        if(status) {
            if(status==-ENOENT||(status==-1&&errno==ENOENT))
                rc=matched==count?0:-1;
            break;
        }
        if(++visited>p->capacities[map])break;
        first=0;
        memcpy(&current,&next,keysize);
        uint32_t bits=0;
        memcpy(&bits,&current,sizeof(bits));
        const uint8_t *bytes=(const uint8_t *)&current;
        if(bits<96||bits>(map==1?224U:112U))break;
        if(memcmp(bytes+sizeof(uint32_t),scope,8))continue;
        if(++matched>count)break;
        const unsigned char *row=bsearch(&current,sorted,count,stride,compare);
        if(!row)break;
        unsigned char actual[sizeof(uint32_t)]={0};
        if(bpf_map_lookup_elem(p->maps[map],&current,actual))break;
        if(map==1) {
            if(memcmp(actual,row+keysize,sizeof(uint32_t)))break;
        } else if(actual[0]!=1)break;
    }
out:
    free(sorted);
    return rc;
}
int mn_bpf_verify_scope(struct mn_bpf *p,const uint8_t scope[8],
                        const void *addresses,size_t n_addresses,
                        const void *ports,size_t n_ports)
{
    return mn_bpf_index_exact(p,1,scope,addresses,n_addresses)||
           mn_bpf_index_exact(p,2,scope,ports,n_ports)?-1:0;
}

int mn_bpf_get_owner(struct mn_bpf *p,uint64_t id,struct mn_owner *out)
{
    if(!p||!id||!out)return -1;
    return bpf_map_lookup_elem(p->maps[0],&id,out);
}
int mn_bpf_get_quota(struct mn_bpf *p,uint64_t id,struct mn_socket_cap *out)
{
    if(!p||!id||!out)return -1;
    errno=0;
    int rc=bpf_map_lookup_elem(p->maps[3],&id,out);
    if(!rc)return 0; /* present */
    return rc==-ENOENT||(rc==-1&&errno==ENOENT)?1:-1; /* absent or uncertain */
}
int mn_bpf_quota_absent(struct mn_bpf *p,uint64_t id)
{
    struct mn_socket_cap q;
    if(!p||!id)return -1;
    int rc=bpf_map_lookup_elem(p->maps[3],&id,&q);
    return rc==-ENOENT||(rc==-1&&errno==ENOENT)?0:-1;
}
/* Distinguish an exact owned row from a foreign row or a corrupt
 * half-match. Neither cgroup ID nor policy scope alone is ownership. */
static int mn_socket_scope_match(const struct mn_socket_id *row,uint64_t id,
                                 const uint8_t scope[8])
{
    int same_id=row->cgroup==id,same_scope=!memcmp(row->scope,scope,8);
    if(same_id!=same_scope)return -1;
    return same_id?1:0;
}
/* Read one authenticated creation cookie, never a global socket scan.
 * The broker separately proves the live process, namespace and tuple
 * with the private service owner before publishing an association. */
static int mn_bpf_private_cookie(struct mn_bpf *p,uint64_t id,const uint8_t scope[8],
                                 uint64_t cookie,uint32_t family,uint32_t protocol)
{
    if(!p||!id||!scope||!cookie||(family!=AF_INET&&family!=AF_INET6)||
       (protocol!=IPPROTO_TCP&&protocol!=IPPROTO_UDP))return -1;
    struct mn_owner o;
    struct mn_socket_id row;
    if(bpf_map_lookup_elem(p->maps[0],&id,&o)||o.open!=1||
       memcmp(o.scope,scope,8)||!mn_private_socket_quota_valid(&o)||
       !mn_socket_metered(&o,protocol)||
       bpf_map_lookup_elem(p->maps[4],&cookie,&row)||
       mn_socket_scope_match(&row,id,scope)!=1||row.family!=family||
       row.protocol!=protocol||!mn_socket_listener_port_valid(&row))return -1;
    if(protocol==IPPROTO_TCP&&row.listener_port)return -1;
    if(protocol==IPPROTO_UDP&&row.listener_receipt&&
       !mn_live_relay_pending_port(row.listener_receipt))return -1;
    return 0;
}
int mn_bpf_private_udp_cookie(struct mn_bpf *p,uint64_t id,const uint8_t scope[8],
                              uint64_t cookie,uint32_t family)
{
    return mn_bpf_private_cookie(p,id,scope,cookie,family,IPPROTO_UDP);
}
int mn_bpf_private_tcp_cookie(struct mn_bpf *p,uint64_t id,const uint8_t scope[8],
                              uint64_t cookie,uint32_t family)
{
    return mn_bpf_private_cookie(p,id,scope,cookie,family,IPPROTO_TCP);
}
int mn_bpf_set_live_relay(struct mn_bpf *p,uint64_t id,const uint8_t scope[8],
                          uint64_t cookie,uint16_t local_port,uint16_t remote_port,
                          uint32_t token,int enable)
{
    if(!p||!id||!scope||!cookie||p->maps[4]<3)return -1;
    struct mn_socket_id row={0};
    if(bpf_map_lookup_elem(p->maps[4],&cookie,&row)!=0)return -1;
    if(row.cgroup!=id||memcmp(row.scope,scope,8)!=0||
       (row.family!=AF_INET&&row.family!=AF_INET6)||row.protocol!=IPPROTO_UDP)return -1;
    if(enable) {
        uint64_t receipt=mn_live_relay_receipt(local_port,remote_port,token);
        uint16_t pending_port=mn_live_relay_pending_port(row.listener_receipt);
        if(!receipt||(row.listener_receipt!=0&&pending_port!=local_port))return -1;
        row.listener_receipt=receipt;
        if(bpf_map_update_elem(p->maps[4],&cookie,&row,BPF_EXIST)!=0)return -1;
        if(pending_port) {
            uint64_t port_key=mn_relay_port_key(id,pending_port);
            struct mn_socket_id reg={0};
            if(bpf_map_lookup_elem(p->maps[4],&port_key,&reg)==0&&
               reg.protocol==MN_RELAY_PORT_PROTO&&reg.cgroup==id&&
               memcmp(reg.scope,scope,8)==0&&reg.listener_receipt==cookie) {
                errno=0;
                int del=bpf_map_delete_elem(p->maps[4],&port_key);
                if(del&&del!=-ENOENT&&!(del==-1&&errno==ENOENT))return -1;
            }
        }
        return 0;
    } else {
        uint64_t expected=mn_live_relay_receipt(local_port,remote_port,token);
        if(!expected||row.listener_receipt!=expected)return -1;
        row.listener_receipt=0;
        if(bpf_map_update_elem(p->maps[4],&cookie,&row,BPF_EXIST)!=0)return -1;
        uint64_t port_key=mn_relay_port_key(id,local_port);
        struct mn_socket_id reg={0};
        if(bpf_map_lookup_elem(p->maps[4],&port_key,&reg)==0&&
           reg.protocol==MN_RELAY_PORT_PROTO&&reg.cgroup==id&&
           memcmp(reg.scope,scope,8)==0&&reg.listener_receipt==cookie) {
            errno=0;
            int del=bpf_map_delete_elem(p->maps[4],&port_key);
            if(del&&del!=-ENOENT&&!(del==-1&&errno==ENOENT))return -1;
        }
        return 0;
    }
}
int mn_bpf_socket_scope_selftest(void)
{
    uint8_t scope[8]={1},other[8]={2};
    struct mn_socket_id row={.cgroup=7,.scope={1}};
    if(!mn_socket_listener_port_valid(&row))return 0;
    row.listener_port=40000;
    if(mn_socket_listener_port_valid(&row))return 0;
    row.protocol=IPPROTO_UDP;row.family=AF_INET6;
    /* A legacy port-only row, a device-only row or an overflowing
     * interface/port never supplies a positive bind receipt. */
    if(mn_socket_listener_port_valid(&row))return 0;
    row.listener_receipt=7;
    if(mn_socket_listener_port_valid(&row))return 0;
    row.listener_receipt=mn_udp_listener_receipt(40000,7);
    if(!mn_socket_listener_port_valid(&row)||
       !mn_udp_listener_receipt_matches(row.listener_receipt,40000,7)||
       mn_udp_listener_receipt_matches(row.listener_receipt,40000,8)||
       mn_udp_listener_receipt_matches(row.listener_receipt,40001,7)||
       mn_udp_listener_receipt_matches(0,40000,7)||
       row.listener_port!=40000||row.tune_state!=7)return 0;
    row.family=AF_INET;
    if(!mn_socket_listener_port_valid(&row))return 0;
    row.family=AF_INET6;row.listener_port=65536;
    if(mn_socket_listener_port_valid(&row))return 0;
    row.listener_port=40000;row.tune_state=0x80000000U;
    if(mn_socket_listener_port_valid(&row))return 0;
    row.listener_receipt=0;
    row.protocol=IPPROTO_UDP;row.family=AF_INET6;
    row.listener_receipt=mn_live_relay_pending(41234);
    if(!mn_socket_listener_port_valid(&row)||
       mn_live_relay_pending_port(row.listener_receipt)!=41234||
       mn_live_relay_receipt_valid(row.listener_receipt))return 0;
    row.listener_receipt=mn_live_relay_receipt(41234,51234,1);
    if(!mn_socket_listener_port_valid(&row)||
       !mn_live_relay_receipt_matches(row.listener_receipt,41234,51234)||
       mn_live_relay_pending_port(row.listener_receipt)!=0)return 0;
    row.protocol=MN_RELAY_PORT_PROTO;row.family=AF_INET6;row.listener_receipt=99;
    if(!mn_socket_listener_port_valid(&row))return 0;
    row.family=AF_INET;
    if(!mn_socket_listener_port_valid(&row))return 0;
    row.protocol=IPPROTO_TCP;row.listener_receipt=0;row.tune_state=MN_TUNE_APPLIED;
    if(!mn_socket_listener_port_valid(&row))return 0;
    row.listener_receipt=0;
    return mn_socket_scope_match(&row,7,scope)==1&&
        mn_socket_scope_match(&row,8,other)==0&&
        mn_socket_scope_match(&row,7,other)==-1&&
        mn_socket_scope_match(&row,8,scope)==-1;
}
static int mn_socket_scan_time(int64_t deadline)
{
    if(!deadline)return 1; /* fresh admission: capacity bound only */
    struct timespec now;
    return !clock_gettime(CLOCK_MONOTONIC,&now)&&
        (int64_t)now.tv_sec*1000+now.tv_nsec/1000000<deadline;
}
static int mn_socket_scan_remaining_ms(int64_t deadline)
{
    if(!deadline)return 10;
    struct timespec now;
    if(clock_gettime(CLOCK_MONOTONIC,&now))return -1;
    int64_t left=deadline-((int64_t)now.tv_sec*1000+now.tv_nsec/1000000);
    if(left<=0)return 0;
    return left>10?10:(int)left;
}
/* Call only for a closed, empty owned cgroup. Zero proves an empty
 * scope, one is a positively observed exact cookie, two is concurrent
 * shared-map churn requiring another bounded scan. Other errors and
 * half-matching identities are uncertain, never an absence result.
 * Never delete or decrement a live/missed-release cookie in userspace. */
int mn_bpf_socket_scope_state(struct mn_bpf *p,uint64_t id,const uint8_t scope[8],
                              int64_t deadline)
{
    if(!p||!id||!scope||deadline<0)return -1;
    uint64_t current=0,next=0;
    int first=1;
    for(uint32_t n=0;n<=p->capacities[4];++n) {
        if(!(n&63U)&&!mn_socket_scan_time(deadline))return -1;
        errno=0;
        int rc=bpf_map_get_next_key(p->maps[4],first?NULL:&current,&next);
        if(rc) {
            if(rc!=-ENOENT&&(rc!=-1||errno!=ENOENT))return -1;
            return mn_socket_scan_time(deadline)?0:-1;
        }
        if(!next)return -1;
        if(n==p->capacities[4]||(!first&&next==current))return 2;
        struct mn_socket_id row;
        errno=0;
        rc=bpf_map_lookup_elem(p->maps[4],&next,&row);
        if(rc)return rc==-ENOENT||(rc==-1&&errno==ENOENT)?2:-1;
        int match=mn_socket_scope_match(&row,id,scope);
        if(match)return match;
        current=next;
        first=0;
    }
    return -1;
}
/* A live socket may disappear during SOCK_DIAG, and unbound sockets
 * need not appear at all. Return a bounded, independently cross-checked
 * sample; never infer empty ownership or historical flow retirement
 * from this inventory. The cookie map remains the only socket registry. */
typedef int (*mn_diag_visitor)(const struct inet_diag_msg *,const void *,unsigned,void *);
extern int mn_host_diag_visit(unsigned,unsigned,int64_t,mn_diag_visitor,void *);
struct mn_host_sample {
    struct mn_bpf *pool;
    const struct mn_owner *owner;
    uint64_t cgroup;
    const uint8_t *scope;
    uint32_t uid,protocol,capacity,count;
    struct mn_host_socket_receipt *rows;
};
static int mn_diag_cgroup(const void *attrs,unsigned bytes,uint64_t *id) {
    const unsigned char *pos=attrs;
    int seen=0;
    *id=0;
    while(bytes) {
        if(bytes<sizeof(struct nlattr))return -1;
        const struct nlattr *a=(const struct nlattr *)pos;
        unsigned n=a->nla_len,aligned=NLA_ALIGN(n);
        if(n<NLA_HDRLEN||aligned>bytes)return -1;
        if((a->nla_type&NLA_TYPE_MASK)==INET_DIAG_CGROUP_ID) {
            if(seen++||n!=NLA_HDRLEN+sizeof *id)return -1;
            memcpy(id,pos+NLA_HDRLEN,sizeof *id);
        }
        pos+=aligned;bytes-=aligned;
    }
    return seen;
}
/* SOCK_DIAG's idiag_if describes a device-bound socket, not the
 * packet's ingress device. Requalify the intended selected interface
 * against the exact immutable bind-address index; never infer it from
 * a zero idiag_if or from the local port alone. */
static int mn_sample_listener(const struct mn_socket_id *row,
                              const struct mn_host_socket_receipt *r,uint32_t expected_ifindex)
{
    if(!mn_socket_listener_port_valid(row))return 0;
    if(!row->listener_receipt)return 0;
    if(r->protocol!=IPPROTO_UDP||r->family!=row->family||
       !mn_udp_listener_receipt_matches(row->listener_receipt,ntohs(r->local_port),expected_ifindex)||
       r->remote_port||(r->ifindex&&r->ifindex!=expected_ifindex))return 0;
    const uint8_t zero[16]={0},mapped[12]={0,0,0,0,0,0,0,0,0,0,0xff,0xff};
    if(r->family!=AF_INET&&r->family!=AF_INET6)return 0;
    if(r->family==AF_INET6&&!memcmp(r->local_address,mapped,12))return 0;
    unsigned width=r->family==AF_INET?4:16;
    return memcmp(r->local_address,zero,width)!=0&&!memcmp(r->remote_address,zero,width);
}
/* Independently qualify the immutable bind entitlement and the sticky
 * family receipt against the same socket-cap owner as post-bind. A
 * positive diagnostic is not itself a pre-conntrack traffic grant. */
static int mn_listener_quota(const struct mn_owner *o,const struct mn_socket_cap *q,
                             const struct mn_socket_id *row) {
    unsigned used=row->family==AF_INET?MN_SOCKET_LISTENER4_USED:
                  row->family==AF_INET6?MN_SOCKET_LISTENER6_USED:0;
    unsigned family=row->family==AF_INET?1:row->family==AF_INET6?2:0;
    uint32_t tcp=(uint32_t)q->live,udp=(uint32_t)(q->live>>32);
    return used&&(o->families&family)&&(o->channels&2)&&row->protocol==IPPROTO_UDP&&
        o->host_local==1&&!o->listener_channels&&(o->related_errors&MN_HOST_UDP_LISTENERS)&&
        q->limit&&q->limit<=MN_SOCKET_MAX&&q->limit==o->socket_limit&&
        q->tcp_limit==o->tcp_limit&&q->udp_limit==o->udp_limit&&
        q->tcp_limit<=q->limit&&q->udp_limit<=q->limit&&
        (uint64_t)q->tcp_limit+q->udp_limit>=q->limit&&
        udp&&udp<=q->udp_limit&&tcp<=q->tcp_limit&&(uint64_t)tcp+udp<=q->limit&&
        !memcmp(q->scope,o->scope,8)&&!memcmp(row->scope,o->scope,8)&&
        !mn_socket_fault(q->fault,o)&&(q->fault&used);
}
static int mn_sample_cookie(const struct mn_host_sample *s,const struct mn_host_socket_receipt *r) {
    struct mn_socket_id row;
    if(!r->cookie||r->cookie==UINT64_MAX)return 0;
    errno=0;
    int rc=bpf_map_lookup_elem(s->pool->maps[4],&r->cookie,&row);
    if(rc)return rc==-ENOENT||(rc==-1&&errno==ENOENT)?0:-1;
    int match=mn_socket_scope_match(&row,s->cgroup,s->scope);
    if(match!=1)return match;
    if(row.family!=r->family||row.protocol!=r->protocol||!mn_socket_listener_port_valid(&row))return -1;
    if(row.protocol!=IPPROTO_UDP||!row.listener_receipt)return 1;
    struct mn_address_key key={.prefix_length=r->family==AF_INET?128:224,
        .family=(uint8_t)r->family,.protocol=IPPROTO_UDP|MN_LISTENER_IFINDEX_LANE};
    memcpy(key.scope,s->scope,8);
    memcpy(key.address,r->local_address,r->family==AF_INET?4:16);
    uint32_t ifindex=0;
    if(bpf_map_lookup_elem(s->pool->maps[1],&key,&ifindex)||
       !mn_sample_listener(&row,r,ifindex))return -1;
    struct mn_socket_cap q;
    if(bpf_map_lookup_elem(s->pool->maps[3],&s->cgroup,&q)||
       !mn_listener_quota(s->owner,&q,&row))return -1;
    key.protocol=IPPROTO_UDP|MN_LISTENER_BIND_LANE;
    uint32_t policy=0;
    if(bpf_map_lookup_elem(s->pool->maps[1],&key,&policy)||!policy)return -1;
    struct mn_port_key port={.prefix_length=112};
    memcpy(port.scope,s->scope,8);
    policy=htonl(policy);
    memcpy(port.policy,&policy,4);
    memcpy(port.port,&r->local_port,2);
    uint8_t allow=0;
    if(bpf_map_lookup_elem(s->pool->maps[2],&port,&allow)||allow!=1)return -1;
    return 1;
}
static int mn_host_sample_row(const struct inet_diag_msg *d,const void *attrs,
                              unsigned bytes,void *context) {
    struct mn_host_sample *s=context;
    uint64_t cg=0,cookie=(uint64_t)d->id.idiag_cookie[0]|
                         ((uint64_t)d->id.idiag_cookie[1]<<32);
    if(mn_diag_cgroup(attrs,bytes,&cg)<0||
       (d->idiag_family!=AF_INET&&d->idiag_family!=AF_INET6))return -1;
    struct mn_host_socket_receipt observed={0},*r=&observed;
    r->cookie=cookie;r->family=d->idiag_family;r->protocol=s->protocol;
    r->state=d->idiag_state;r->ifindex=d->id.idiag_if;
    r->local_port=d->id.idiag_sport;r->remote_port=d->id.idiag_dport;
    size_t width=r->family==AF_INET?4:16;
    memcpy(r->local_address,d->id.idiag_src,width);
    memcpy(r->remote_address,d->id.idiag_dst,width);
    int match=mn_sample_cookie(s,r);
    if(match<0)return -1;
    /* Require both the kernel socket cgroup and the authenticated
     * creation cookie. A half-match or concurrent release is uncertain,
     * not a positive observation of a foreign or transferred socket. */
    if((match==1)!=(cg==s->cgroup))return -1;
    if(!match)return 0;
    if(d->idiag_uid!=s->uid||!d->idiag_inode||s->count>=s->capacity)return -1;
    s->rows[s->count++]=observed;
    return 0;
}
static int mn_host_cookie_order(const void *a,const void *b) {
    uint64_t x=((const struct mn_host_socket_receipt *)a)->cookie;
    uint64_t y=((const struct mn_host_socket_receipt *)b)->cookie;
    return x<y?-1:x>y?1:0;
}
int mn_bpf_host_socket_sample(struct mn_bpf *p,uint64_t id,const uint8_t scope[8],
                              uint32_t uid,struct mn_host_socket_receipt *rows,
                              uint32_t cap,int64_t deadline) {
    struct mn_owner before,after;
    if(!p||!id||!scope||!uid||!rows||!cap||cap>65536U||
       deadline<=0||!mn_socket_scan_time(deadline)||
       bpf_map_lookup_elem(p->maps[0],&id,&before)||
       before.host_local!=1||before.open>1||!before.socket_limit||
       cap>before.socket_limit||memcmp(before.scope,scope,8))return -1;
    struct mn_host_sample sample={.pool=p,.owner=&before,.cgroup=id,.scope=scope,.uid=uid,
                                  .capacity=cap,.rows=rows};
    for(unsigned family=AF_INET;;family=AF_INET6) {
        const unsigned protocols[]={IPPROTO_TCP,IPPROTO_UDP};
        for(unsigned i=0;i<2;++i) {
            sample.protocol=protocols[i];
            if(mn_host_diag_visit(family,sample.protocol,deadline,mn_host_sample_row,&sample))
                return -1;
        }
        if(family==AF_INET6)break;
    }
    qsort(rows,sample.count,sizeof *rows,mn_host_cookie_order);
    for(uint32_t i=0;i<sample.count;++i) {
        if(!(i&63U)&&!mn_socket_scan_time(deadline))return -1;
        if((i&&rows[i-1].cookie==rows[i].cookie)||
           mn_sample_cookie(&sample,&rows[i])!=1)return -1;
    }
    if(!mn_socket_scan_time(deadline)||bpf_map_lookup_elem(p->maps[0],&id,&after)||
       memcmp(&before,&after,sizeof before))return -1;
    return (int)sample.count;
}
int mn_bpf_host_sample_selftest(void) {
    union {struct nlattr align;unsigned char data[32];} buf={0};
    struct nlattr *a=(struct nlattr *)buf.data;
    const uint64_t wanted=42;
    uint64_t id;
    a->nla_type=INET_DIAG_CGROUP_ID;a->nla_len=NLA_HDRLEN+sizeof wanted;
    memcpy(buf.data+NLA_HDRLEN,&wanted,sizeof wanted);
    unsigned used=NLA_ALIGN(a->nla_len);
    if(mn_diag_cgroup(buf.data,used,&id)!=1||id!=wanted||
       mn_diag_cgroup(buf.data,used-1,&id)!=-1||
       mn_diag_cgroup(buf.data,0,&id)!=0||id)return 0;
    memcpy(buf.data+used,buf.data,used);
    if(mn_diag_cgroup(buf.data,used*2,&id)!=-1)return 0;
    struct mn_socket_id row={.family=AF_INET6,.protocol=IPPROTO_UDP};
    row.listener_receipt=mn_udp_listener_receipt(51413,7);
    struct mn_host_socket_receipt r={.family=AF_INET6,.protocol=IPPROTO_UDP,
        .local_port=htons(51413),.local_address={0x20,1}};
    if(!mn_sample_listener(&row,&r,7)||mn_sample_listener(&row,&r,8))return 0;
    struct mn_owner owner={.scope={1},.host_local=1,.families=3,.channels=2,
        .related_errors=MN_HOST_UDP_LISTENERS,.socket_limit=4,.udp_limit=4};
    struct mn_socket_cap quota={.scope={1},.limit=4,.udp_limit=4,
        .live=1ULL<<32,.fault=MN_SOCKET_LISTENER6_USED};
    memcpy(row.scope,owner.scope,8);
    if(!mn_listener_quota(&owner,&quota,&row))return 0;
    quota.fault=MN_SOCKET_LISTENER4_USED;
    if(mn_listener_quota(&owner,&quota,&row))return 0;
    quota.fault=MN_SOCKET_LISTENER6_USED|MN_SOCKET_FAULT;
    if(mn_listener_quota(&owner,&quota,&row))return 0;
    quota.fault=MN_SOCKET_LISTENER6_USED;
    quota.scope[0]=2;
    if(mn_listener_quota(&owner,&quota,&row))return 0;
    quota.scope[0]=1;quota.udp_limit=3;
    if(mn_listener_quota(&owner,&quota,&row))return 0;
    quota.udp_limit=4;quota.live=0;
    if(mn_listener_quota(&owner,&quota,&row))return 0;
    quota.live=1ULL<<32;owner.families=1;
    if(mn_listener_quota(&owner,&quota,&row))return 0;
    owner.families=3;
    if(!mn_listener_quota(&owner,&quota,&row))return 0;
    const uint8_t mapped[16]={0,0,0,0,0,0,0,0,0,0,0xff,0xff,192,0,2,1};
    memcpy(r.local_address,mapped,16);
    if(mn_sample_listener(&row,&r,7))return 0;
    memset(r.local_address,0,16);r.local_address[0]=0x20;r.local_address[1]=1;
    r.remote_port=htons(53);
    if(mn_sample_listener(&row,&r,7))return 0;
    r.remote_port=0;r.remote_address[15]=1;
    if(mn_sample_listener(&row,&r,7))return 0;
    r.remote_address[15]=0;r.ifindex=8;
    if(mn_sample_listener(&row,&r,7))return 0;
    r.ifindex=0;r.local_port=htons(51414);
    if(mn_sample_listener(&row,&r,7))return 0;
    r.local_port=htons(51413);memset(r.local_address,0,16);
    if(mn_sample_listener(&row,&r,7))return 0;
    r.family=AF_INET;row.family=AF_INET;r.local_address[0]=192;
    if(!mn_sample_listener(&row,&r,7)||mn_sample_listener(&row,&r,0))return 0;
    row.listener_receipt=0; /* an autobound client has no post-bind receipt */
    return !mn_sample_listener(&row,&r,7);
}
int mn_bpf_delete(struct mn_bpf *p,unsigned map,const void *key)
{
    if(!p||map>=MN_MAPS||map==4||!key)return -1;
    int rc=bpf_map_delete_elem(p->maps[map],key);
    return !rc||rc==-ENOENT||(rc==-1&&errno==ENOENT)?0:-1;
}
static int mn_bpf_link_matches(struct mn_bpf *p,unsigned hook,int link,
                               int fd,uint64_t id)
{
    if(!p||hook>=MN_HOOKS||link<3)return -1;
    int prog=bpf_program__fd(p->progs[hook]);
    struct bpf_prog_info pi={0};uint32_t psz=sizeof pi;
    struct bpf_link_info li={0};uint32_t lsz=sizeof li;
    if(prog<0||bpf_obj_get_info_by_fd(prog,&pi,&psz)||!pi.id||
       bpf_obj_get_info_by_fd(link,&li,&lsz)||!li.id||li.type!=BPF_LINK_TYPE_CGROUP||
       li.prog_id!=pi.id||li.cgroup.cgroup_id!=id||li.cgroup.attach_type!=hooks[hook].type)
        return -1;
    uint32_t ids[256],n=256,flags=0;
    if(bpf_prog_query(fd,hooks[hook].type,BPF_F_QUERY_EFFECTIVE,&flags,ids,&n)||n>256)
        return -1;
    /* A foreign effective program is not an equivalent verified policy.
     * It might rewrite a connect destination or change dispatch semantics.
     * Reject coexistence until explicitly qualified; never detach it. */
    return n==1&&ids[0]==pi.id?0:-1;
}

int mn_bpf_attach(struct mn_bpf *p,unsigned hook,int fd,uint64_t device,uint64_t id)
{
    if(!p||hook>=MN_HOOKS||mn_bpf_cgroup(fd,device,id,1))return -1;
    int prog=bpf_program__fd(p->progs[hook]);
    if(prog<0)return -1;
    /* BPF links are separate from legacy attached programs. Never
     * replace or detach a foreign link; retain the exact owned fd. */
    int link=bpf_link_create(prog,fd,hooks[hook].type,NULL);
    if(link<0)return -1;
    if(link<3||mn_bpf_link_matches(p,hook,link,fd,id)){
        close(link);return -1;
    }
    return link;
}
int mn_bpf_verify_link(struct mn_bpf *p,unsigned hook,int link,
                       int fd,uint64_t device,uint64_t id)
{
    if(mn_bpf_cgroup(fd,device,id,0))return -1;
    return mn_bpf_link_matches(p,hook,link,fd,id);
}

int mn_bpf_owner_absent(struct mn_bpf *p,uint64_t id)
{
    struct mn_owner v;
    if(!p||!id)return -1;
    int rc=bpf_map_lookup_elem(p->maps[0],&id,&v);
    return rc==-ENOENT||(rc==-1&&errno==ENOENT)?0:-1;
}

int mn_bpf_link_absent(struct mn_bpf *p,unsigned hook,int fd,uint64_t device,uint64_t id)
{
    if(!p||hook>=MN_HOOKS||mn_bpf_cgroup(fd,device,id,1))return -1;
    int prog=bpf_program__fd(p->progs[hook]);
    struct bpf_prog_info pi={0};uint32_t size=sizeof pi;
    if(prog<0||bpf_obj_get_info_by_fd(prog,&pi,&size)||!pi.id)return -1;
    uint32_t ids[256],n=256,flags=0;
    if(bpf_prog_query(fd,hooks[hook].type,BPF_F_QUERY_EFFECTIVE,&flags,ids,&n)||n>256)
        return -1;
    for(unsigned i=0;i<n;++i)if(ids[i]==pi.id)return -1;
    return 0;
}

/* Record real kernel object IDs, never userspace FDs as durable identity. */
int mn_bpf_map_ids(struct mn_bpf *p,uint32_t ids[MN_MAP_COUNT])
{
    if(!p||!ids)return -1;
    for(unsigned i=0;i<MN_MAPS;++i) {
        struct bpf_map_info info={0};
        uint32_t size=sizeof info;
        if(bpf_obj_get_info_by_fd(p->maps[i],&info,&size)||!info.id||
           info.type!=maps[i].type||info.key_size!=maps[i].key||
           info.value_size!=maps[i].value||info.map_flags!=maps[i].flags||
           info.max_entries!=p->capacities[i])
            return -1;
        ids[i]=info.id;
    }
    return 0;
}
/* Loaded programs are independent kernel objects, including the
 * mapless descriptor boundary. Map disappearance alone cannot prove
 * that all programs from a retired pool have disappeared. */
static int mn_pool_name_equal(const void *raw,const char *expected)
{
    const unsigned char *name=raw;
    size_t n=strnlen(expected,BPF_OBJ_NAME_LEN);
    return n>0&&n<BPF_OBJ_NAME_LEN&&!memcmp(name,expected,n)&&!name[n];
}
int mn_bpf_program_ids(struct mn_bpf *p,uint32_t ids[MN_HOOKS])
{
    uint32_t map_ids[MN_MAP_COUNT];
    if(!p||!ids||mn_bpf_map_ids(p,map_ids))return -1;
    for(unsigned i=0;i<MN_HOOKS;++i) {
        ids[i]=0;
        int fd=bpf_program__fd(p->progs[i]);
        if(!(p->config&(1U<<hooks[i].config))) {
            if(fd>=0)return -1;
            continue;
        }
        uint32_t refs[MN_MAP_COUNT]={0},size=sizeof(struct bpf_prog_info);
        struct bpf_prog_info info={0};
        info.nr_map_ids=MN_MAP_COUNT;
        info.map_ids=(uint64_t)(uintptr_t)refs;
        if(fd<0||bpf_obj_get_info_by_fd(fd,&info,&size)||!info.id||
           info.type!=bpf_program__type(p->progs[i])||
           !mn_pool_name_equal(info.name,hooks[i].name)||info.nr_map_ids>MN_MAP_COUNT)return -1;
        for(unsigned j=0;j<info.nr_map_ids;++j) {
            unsigned k=0;
            while(k<MN_MAPS&&map_ids[k]!=refs[j])++k;
            if(k==MN_MAPS)return -1;
            for(unsigned prior=0;prior<j;++prior)if(refs[prior]==refs[j])return -1;
        }
        for(unsigned j=0;j<i;++j)if(ids[j]==info.id)return -1;
        ids[i]=info.id;
    }
    return 0;
}

/* Read-only map inspection opens foreign maps (e.g. frozen .rodata or
 * sched_ext struct_ops maps) with BPF_F_RDONLY instead of O_RDWR. */
static int mn_bpf_map_fd_readonly(uint32_t id)
{
    struct bpf_get_fd_by_id_opts opts={.sz=sizeof opts,.open_flags=BPF_F_RDONLY};
    errno=0;
    int fd=bpf_map_get_fd_by_id_opts(id,&opts);
    if(fd<0) {
        int err=fd==-1?errno:-fd;
        if(err==EINVAL) {
            errno=0;
            fd=bpf_map_get_fd_by_id(id);
        }
    }
    return fd;
}

/* A crash between kernel load and durable receipts can leave unknown
 * IDs. Reserved object names are only collision candidates, never
 * ownership or deletion authority. Scan once at an admission/recovery
 * boundary with a strict deadline. Unrelated objects remain untouched;
 * even a foreign candidate sharing a reserved name blocks reuse.
 * A transient ENOENT on a disappearing foreign object restarts a full
 * clean scan from ID 0 within the bounded attempt/deadline budget;
 * absence is proven only by an uninterrupted complete pass. */
static int mn_bpf_pool_candidates(unsigned program,int64_t deadline)
{
    for(unsigned attempt=0;attempt<8;++attempt) {
        uint32_t current=0,next=0;
        int retry=0;
        for(unsigned count=0;count<MN_SOCKET_MAX;++count) {
            if(!mn_socket_scan_time(deadline)) {
                fprintf(stderr,"managed-veth-broker: bpf candidate scan failed kind=%s stage=deadline\n",
                        program?"prog":"map");
                return -1;
            }
            errno=0;
            int rc=program?bpf_prog_get_next_id(current,&next):bpf_map_get_next_id(current,&next);
            if(rc) {
                int err=rc==-1?errno:-rc;
                if(err==ENOENT)return 0;
                fprintf(stderr,"managed-veth-broker: bpf candidate scan failed kind=%s stage=next-id errno=%d\n",
                        program?"prog":"map",err);
                return -1;
            }
            if(next<=current)return -1;
            errno=0;
            int fd=program?bpf_prog_get_fd_by_id(next):mn_bpf_map_fd_readonly(next);
            if(fd<0) {
                int err=fd==-1?errno:-fd;
                if(err==ENOENT&&attempt+1<8) {
                    retry=1;
                    break;
                }
                fprintf(stderr,"managed-veth-broker: bpf candidate scan failed kind=%s stage=get-fd id=%u errno=%d\n",
                        program?"prog":"map",next,err);
                return -1; /* unstable inventory, not evidence of absence */
            }
            int found=0;
            if(program) {
                struct bpf_prog_info info={0};uint32_t size=sizeof info;
                if(bpf_obj_get_info_by_fd(fd,&info,&size)||info.id!=next)found=-1;
                else for(unsigned i=0;i<MN_HOOKS;++i)
                    if(mn_pool_name_equal(info.name,hooks[i].name))found=1;
            } else {
                struct bpf_map_info info={0};uint32_t size=sizeof info;
                if(bpf_obj_get_info_by_fd(fd,&info,&size)||info.id!=next)found=-1;
                else for(unsigned i=0;i<MN_MAPS;++i)
                    if(mn_pool_name_equal(info.name,maps[i].name))found=1;
            }
            if(close(fd)||found) {
                fprintf(stderr,"managed-veth-broker: bpf candidate scan failed kind=%s stage=%s id=%u\n",
                        program?"prog":"map",found>0?"collision":"info",next);
                return -1;
            }
            current=next;
        }
        if(!retry)return -1;
        int wait_ms=mn_socket_scan_remaining_ms(deadline);
        if(wait_ms<=0)return -1;
        int wait_rc;
        do {wait_rc=poll(NULL,0,wait_ms);} while(wait_rc<0&&errno==EINTR);
        if(wait_rc<0)return -1;
    }
    return -1;
}
int mn_bpf_pool_candidates_absent(int64_t deadline)
{
    return mn_bpf_pool_candidates(0,deadline)||mn_bpf_pool_candidates(1,deadline)?-1:0;
}
int mn_bpf_pool_name_selftest(void)
{
    const unsigned char exact[BPF_OBJ_NAME_LEN]="mn_receive_file";
    const unsigned char foreign[BPF_OBJ_NAME_LEN]="mn_receive_fil";
    if(!mn_pool_name_equal(exact,hooks[MN_HOOKS-1].name)||
       mn_pool_name_equal(foreign,hooks[MN_HOOKS-1].name)||
       mn_pool_name_equal(exact,"mn_receive_fil"))return 0;
    for(unsigned i=0;i<MN_HOOKS;++i)
        if(strlen(hooks[i].name)>=BPF_OBJ_NAME_LEN)return 0;
    for(unsigned i=0;i<MN_MAPS;++i)
        if(strlen(maps[i].name)>=BPF_OBJ_NAME_LEN)return 0;
    return 1;
}

int mn_bpf_link_id(struct mn_bpf *p,unsigned hook,int link,int fd,
                   uint64_t device,uint64_t id,uint32_t *output)
{
    if(!output||mn_bpf_verify_link(p,hook,link,fd,device,id))return -1;
    struct bpf_link_info info={0};
    uint32_t size=sizeof info;
    if(bpf_obj_get_info_by_fd(link,&info,&size)||!info.id||
       info.type!=BPF_LINK_TYPE_CGROUP||info.cgroup.cgroup_id!=id||
       info.cgroup.attach_type!=hooks[hook].type)return -1;
    *output=info.id;
    return 0;
}
/* Explicit detach of an authenticated live receipt. Closing a descriptor
 * alone does not detach a link held by another reference. Preserve the
 * observed ID before any mutation so an interrupted acknowledgement can
 * be reconciled through the same FD; the live path never detaches an ID-opened object. */
int mn_bpf_retire_link(struct mn_bpf *p,unsigned hook,int link,int fd,
                       uint64_t device,uint64_t id,uint32_t *recorded)
{
    if(!p||hook>=MN_HOOKS||link<3||!recorded||mn_bpf_cgroup(fd,device,id,1))return -1;
    struct bpf_link_info li={0};
    struct bpf_prog_info pi={0};
    uint32_t lsz=sizeof li,psz=sizeof pi;
    int prog=bpf_program__fd(p->progs[hook]);
    if(prog<0||bpf_obj_get_info_by_fd(prog,&pi,&psz)||!pi.id||
       bpf_obj_get_info_by_fd(link,&li,&lsz)||!li.id||
       li.type!=BPF_LINK_TYPE_CGROUP||li.prog_id!=pi.id||
       li.cgroup.attach_type!=hooks[hook].type||
       (*recorded&&*recorded!=li.id))return -1;
    if(li.cgroup.cgroup_id==id) {
        if(mn_bpf_link_matches(p,hook,link,fd,id))return -1;
        *recorded=li.id;
        if(bpf_link_detach(link))return -1;
    } else if(li.cgroup.cgroup_id||!*recorded) {
        return -1;
    }
    memset(&li,0,sizeof li);lsz=sizeof li;
    if(bpf_obj_get_info_by_fd(link,&li,&lsz)||li.id!=*recorded||
       li.type!=BPF_LINK_TYPE_CGROUP||li.prog_id!=pi.id||
       li.cgroup.attach_type!=hooks[hook].type||li.cgroup.cgroup_id)return -1;
    return mn_bpf_link_absent(p,hook,fd,device,id);
}

int mn_bpf_dup_pin(int fd)
{
    return fd>=3?fcntl(fd,F_DUPFD_CLOEXEC,3):-1;
}

/* Recovery observes exact journalled IDs. Never detach, unpin, or close
 * any foreign owner's descriptor; close only our temporary query FD.
 * ID reuse, permission failures and unsupported queries are not absence. */
int mn_bpf_object_presence(unsigned kind,uint32_t id)
{
    if(kind>2||!id)return -1;
    errno=0;
    int fd=kind==2?bpf_prog_get_fd_by_id(id):
           kind==1?bpf_link_get_fd_by_id(id):mn_bpf_map_fd_readonly(id);
    int err=errno;
    if(fd>=0)return close(fd)==0?1:-1;
    return fd==-ENOENT||(fd==-1&&err==ENOENT)?0:-1;
}
int mn_bpf_recovery_absent(unsigned kind,uint32_t id)
{
    return mn_bpf_object_presence(kind,id)==0?0:-1;
}

/* Same-boot crash revocation. These IDs originate in the durable
 * physical owner receipts, not from a name scan. Never attach, replace
 * a program, delete a map key or adopt an ID-opened object. Retirement
 * of an exact link additionally requires independent socket-drain proof.
 * A program must still reference the exact recorded pool map IDs.
 * Independently authenticated owner rows may be closed even when a
 * different hook or another owner's resource is uncertain. */
static int mn_recovery_map_fd(unsigned slot,uint32_t id)
{
    if(slot>=MN_MAPS||!id)return -1;
    int fd=bpf_map_get_fd_by_id(id);
    if(fd<0)return -1;
    struct bpf_map_info info={0};
    uint32_t size=sizeof info;
    if(fd<3||bpf_obj_get_info_by_fd(fd,&info,&size)||info.id!=id||
       !mn_pool_name_equal(info.name,maps[slot].name)||
       info.type!=maps[slot].type||info.key_size!=maps[slot].key||
       info.value_size!=maps[slot].value||info.map_flags!=maps[slot].flags||
       !info.max_entries||info.max_entries>MN_SOCKET_MAX) {
        close(fd);return -1;
    }
    return fd;
}
static enum bpf_prog_type mn_recovery_hook_type(unsigned hook)
{
    switch(hooks[hook].type) {
    case BPF_CGROUP_INET_SOCK_CREATE:
    case BPF_CGROUP_INET_SOCK_RELEASE:
    case BPF_CGROUP_INET4_POST_BIND:
    case BPF_CGROUP_INET6_POST_BIND:return BPF_PROG_TYPE_CGROUP_SOCK;
    case BPF_CGROUP_INET_INGRESS:
    case BPF_CGROUP_INET_EGRESS:return BPF_PROG_TYPE_CGROUP_SKB;
    case BPF_CGROUP_SETSOCKOPT:return BPF_PROG_TYPE_CGROUP_SOCKOPT;
    case BPF_LSM_CGROUP:return BPF_PROG_TYPE_LSM;
    default:return BPF_PROG_TYPE_CGROUP_SOCK_ADDR;
    }
}
/* 0 exact closed/missing owner-map row, 1 recorded link absent,
 * 2 exact authenticated hook without an owner-map dependency
 * (release accounting or structural descriptor fence), -1 uncertain. */
/* Called only after independently closed firewall boundaries and empty
 * authenticated service leaves. The recovery journal remains authoritative
 * until all IDs disappear, including detached links held by other FDs. */
static int mn_recovery_drained(int cg,uint64_t device,uint64_t id,
                               const uint32_t map_ids[MN_MAP_COUNT],int64_t deadline)
{
    struct mn_bpf p={0};
    for(unsigned i=0;i<MN_MAPS;++i)p.maps[i]=-1;
    int rc=-1;
    struct mn_owner o,again;
    struct mn_socket_cap cap,after;
    if(mn_bpf_cgroup(cg,device,id,1))return -1;
    for(unsigned i=0;i<MN_MAPS;++i) {
        if(!mn_socket_scan_time(deadline))goto out;
        for(unsigned j=0;j<i;++j)if(map_ids[j]==map_ids[i])goto out;
        p.maps[i]=mn_recovery_map_fd(i,map_ids[i]);
        if(p.maps[i]<3)goto out;
        struct bpf_map_info info={0};
        uint32_t size=sizeof info;
        if(bpf_obj_get_info_by_fd(p.maps[i],&info,&size)||
           info.id!=map_ids[i]||!info.max_entries)goto out;
        p.capacities[i]=info.max_entries;
    }
    /* Unmetered roles and incomplete rows cannot prove socket absence.
     * Do not fabricate a zero counter or discard missed-release rows. */
    if(bpf_map_lookup_elem(p.maps[0],&id,&o)||o.open||!o.socket_limit||
       !memcmp(o.scope,(uint8_t[8]){0},8)||
       bpf_map_lookup_elem(p.maps[3],&id,&cap)||cap.live||mn_socket_fault(cap.fault,&o)||
       memcmp(cap.scope,o.scope,8)||cap.limit!=o.socket_limit||
       cap.tcp_limit!=o.tcp_limit||cap.udp_limit!=o.udp_limit||
       mn_bpf_socket_scope_state(&p,id,o.scope,deadline)!=0||
       bpf_map_lookup_elem(p.maps[3],&id,&after)||memcmp(&cap,&after,sizeof cap)||
       bpf_map_lookup_elem(p.maps[0],&id,&again)||memcmp(&o,&again,sizeof o)||
       mn_bpf_cgroup(cg,device,id,1)||!mn_socket_scan_time(deadline))goto out;
    rc=0;
out:
    for(unsigned i=0;i<MN_MAPS;++i)if(p.maps[i]>=0&&close(p.maps[i]))rc=-1;
    return rc;
}

int mn_bpf_recovery_gate(int cg,uint64_t device,uint64_t id,unsigned hook,
                         uint32_t link_id,uint32_t prog_id,
                         const uint32_t map_ids[MN_MAP_COUNT],int retire,int64_t deadline)
{
    if(hook>=MN_HOOKS||!link_id||!prog_id||!map_ids||(retire!=0&&retire!=1)||
       deadline<=0||!mn_socket_scan_time(deadline))return -1;
    errno=0;
    int link=bpf_link_get_fd_by_id(link_id),err=errno;
    if(link<0)return link==-ENOENT||(link==-1&&err==ENOENT)?1:-1;
    int prog=-1,owner=-1,rc=-1;
    struct bpf_link_info li={0};
    uint32_t size=sizeof li;
    if(link<3||mn_bpf_cgroup(cg,device,id,0)||
       bpf_obj_get_info_by_fd(link,&li,&size)||li.id!=link_id||
       li.type!=BPF_LINK_TYPE_CGROUP||li.prog_id!=prog_id||
       (li.cgroup.cgroup_id!=id&&li.cgroup.cgroup_id!=0)||
       li.cgroup.attach_type!=hooks[hook].type)goto done;
    prog=bpf_prog_get_fd_by_id(prog_id);
    if(prog<3)goto done;
    uint32_t refs[MN_MAP_COUNT]={0};
    struct bpf_prog_info pi={.nr_map_ids=MN_MAP_COUNT,.map_ids=(uint64_t)(uintptr_t)refs};
    size=sizeof pi;
    if(bpf_obj_get_info_by_fd(prog,&pi,&size)||pi.id!=prog_id||
       pi.type!=mn_recovery_hook_type(hook)||!mn_pool_name_equal(pi.name,hooks[hook].name)||
       pi.nr_map_ids>MN_MAP_COUNT)goto done;
    unsigned seen=0;
    for(unsigned i=0;i<pi.nr_map_ids;++i) {
        unsigned k=0;
        while(k<MN_MAPS&&map_ids[k]!=refs[i])++k;
        if(!refs[i]||k==MN_MAPS||(seen&(1U<<k)))goto done;
        int fd=mn_recovery_map_fd(k,refs[i]);
        if(fd<3)goto done;
        if(k==0)owner=fd;else close(fd);
        seen|=1U<<k;
    }
    if(!mn_socket_scan_time(deadline)||mn_bpf_cgroup(cg,device,id,0))goto done;
    /* Detached but still referenced: never report object absence. */
    if(!li.cgroup.cgroup_id){rc=2;goto done;}
    if(retire) {
        uint32_t ids[256],n=256,flags=0;
        if((owner<3&&hook!=1&&hook!=MN_HOOKS-1)||
           mn_recovery_drained(cg,device,id,map_ids,deadline)||
           bpf_prog_query(cg,hooks[hook].type,BPF_F_QUERY_EFFECTIVE,&flags,ids,&n)||
           n!=1||ids[0]!=prog_id||!mn_socket_scan_time(deadline))goto done;
        memset(&li,0,sizeof li);size=sizeof li;
        if(bpf_obj_get_info_by_fd(link,&li,&size)||li.id!=link_id||
           li.type!=BPF_LINK_TYPE_CGROUP||li.prog_id!=prog_id||
           li.cgroup.cgroup_id!=id||li.cgroup.attach_type!=hooks[hook].type||
           mn_bpf_cgroup(cg,device,id,1)||bpf_link_detach(link))goto done;
        memset(&li,0,sizeof li);size=sizeof li;
        if(bpf_obj_get_info_by_fd(link,&li,&size)||li.id!=link_id||
           li.type!=BPF_LINK_TYPE_CGROUP||li.prog_id!=prog_id||
           li.cgroup.cgroup_id||li.cgroup.attach_type!=hooks[hook].type)goto done;
        n=256;flags=0;
        if(bpf_prog_query(cg,hooks[hook].type,BPF_F_QUERY_EFFECTIVE,&flags,ids,&n)||n>256)goto done;
        for(unsigned i=0;i<n;++i)if(ids[i]==prog_id)goto done;
        if(mn_bpf_cgroup(cg,device,id,1)||!mn_socket_scan_time(deadline))goto done;
        rc=2;goto done;
    }
    if(owner<3) {
        /* Only the two deliberately non-admission hooks omit owner
         * lookup. A different program shape is uncertain. */
        if(hook==1||hook==MN_HOOKS-1)rc=2;
        goto done;
    }
    struct mn_owner value,observed;
    errno=0;
    int lookup=bpf_map_lookup_elem(owner,&id,&value);
    if(lookup) {
        if(lookup==-ENOENT||(lookup==-1&&errno==ENOENT))rc=0;
        goto done;
    }
    /* The map is referenced by the exact attached program; its key is
     * the authenticated cgroup ID. Preserve every field except open,
     * including scope and socket/rate ceilings. */
    if(!memcmp(value.scope,(uint8_t[8]){0},8))goto done;
    value.open=0;
    if(!mn_socket_scan_time(deadline)||mn_bpf_cgroup(cg,device,id,0)||
       bpf_map_update_elem(owner,&id,&value,BPF_EXIST)||
       bpf_map_lookup_elem(owner,&id,&observed)||memcmp(&observed,&value,sizeof value))goto done;
    memset(&li,0,sizeof li);size=sizeof li;
    if(bpf_obj_get_info_by_fd(link,&li,&size)||li.id!=link_id||
       li.type!=BPF_LINK_TYPE_CGROUP||li.prog_id!=prog_id||
       li.cgroup.cgroup_id!=id||li.cgroup.attach_type!=hooks[hook].type||
       mn_bpf_cgroup(cg,device,id,0)||!mn_socket_scan_time(deadline))goto done;
    rc=0;
done:
    if(owner>=0)close(owner);
    if(prog>=0)close(prog);
    close(link);
    return rc;
}
