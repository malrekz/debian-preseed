## Exact generation-bound network service process owner. No numeric PID signalling,
## process-name scans, shell, runtime compiler, or retry-by-fallback.
## The broker supplies authenticated, nondelegated cgroup and namespace pins,
## verified executable/LSM identity, and a reserved resource budget before use.
## Exec completion is deliberately distinct from application readiness.
import std/[json,posix,strutils]
import managed_network_transport, native_deadlines

type
  ServiceRole* = enum srProxy,srHevProxy,srTproxy,srTunnel,srResolver,srCache
  ServicePin* = object
    fd*:cint
    device*,inode*:uint64
  ServiceCgroupState* = enum scgAbsent,scgPinned,scgUncertain
  ServiceCgroup* {.acyclic.} = ref object
    parent:ServicePin
    pin*:ServicePin
    tag*:string
    events*:cint
    state*:ServiceCgroupState
  ServiceProcess* {.acyclic.} = ref object
    pidfd*,events*,execStatus*:cint
    cgroup:cint
    cgroupDevice,cgroupId:uint64
    pid*:uint32
    expectedLabel:string
    tunnelDescriptor:cint # zero until the selected nonpersistent queue qualifies
    privateExec:bool
    execDevice,execInode,netDevice,netInode:uint64
    allocation:ServiceAllocation
    reaped,execConfirmed,killIssued,retired:bool
    probeWorker,probePassed:bool
  WorkloadLaunch* {.acyclic.} = ref object
    pidfd*,events*,execStatus*:cint
    channel*:cint
    cgroup:cint
    cgroupDevice,cgroupId:uint64
    pid*:uint32
    expectedLabel:string
    execDevice,execInode:uint64
    kind:WorkloadLaunchKind
    executed,killIssued,reaped,retired:bool
    exitStatus*:int
  WorkloadLaunchKind* = enum wlNamed,wlChatgpt,wlTorrent,wlTor,wlWebApp
  WorkloadLaunchIdentity* = object
    uid*,gid*:uint32
    groups*:seq[uint32]
    kind*:WorkloadLaunchKind
  ServiceAllocation* = object
    nofile*,ownerFds*,workers*,sessions*:int
    memoryBytes*:int64
    memoryHighBytes*:int64 # zero means max; never derived from current usage
    cpu*:CpuPolicy
    cpus*:seq[int] # HEV only: exact cgroup cpuset and inherited child affinity
    baseTasks*,threadsPerSession*:int
    taskModelQualified*:bool
    hardTasks*:int # explicit finite pids.max, not a qualified vendor thread model
  ServiceExecState* = enum sePending,seExecuted,seFailed
  ServiceRetireState* = enum stPending,stRetired,stUncertain
  ServiceWatchKind* = enum swLeader,swExec,swPopulation
  ServiceWatch* = object
    kind*:ServiceWatchKind
    fd*:cint
    events*:cshort
  ProbeWorkerResult* = enum pwPending,pwPassed,pwFailed,pwUncertain
  ProbeOperation* = proc(context:pointer):cint {.cdecl, raises: [].}
  PrivateControlReceipt* {.bycopy.} = object
    clientCookie*,acceptedCookie*,listenerCookie*:uint64
    clientPort*,servicePort*:uint16
    reserved:uint32

static:doAssert sizeof(PrivateControlReceipt)==32

{.emit: """
#include <arpa/inet.h>
#include <net/if.h>
#include <linux/rtnetlink.h>
#include <linux/if_addr.h>
#include <errno.h>
#include <linux/inet_diag.h>
#include <linux/netlink.h>
#include <linux/sock_diag.h>
#include <sys/socket.h>
#include <time.h>
#include <fcntl.h>
#ifndef O_PATH
#define O_PATH 010000000
#endif
#include <dirent.h>
#include <linux/capability.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <linux/magic.h>
#include <linux/nsfs.h>
#include <linux/openat2.h>
#include <linux/sched.h>
#include <linux/close_range.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <grp.h>
#include <pwd.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>
#include <sched.h>

/* No caller-controlled path component in any cgroup operation. */
static int ms_pin(int fd,uint64_t dev,uint64_t ino,long magic,int mode) {
    struct stat s;struct statfs fs;
    return fd>=3&&ino&&!fstat(fd,&s)&&!fstatfs(fd,&fs)&&fs.f_type==magic&&
      (s.st_mode&S_IFMT)==(mode_t)mode&&(uint64_t)s.st_dev==dev&&(uint64_t)s.st_ino==ino;
}
static int ms_cgroup(int fd,uint64_t dev,uint64_t ino) {
    struct stat s;
    return ms_pin(fd,dev,ino,CGROUP2_SUPER_MAGIC,S_IFDIR)&&!fstat(fd,&s)&&
      s.st_uid==0&&s.st_gid==0&&!(s.st_mode&0022);
}
/* Resolve the exact pinned unified-cgroup leaf for nft's socket cgroupv2
 * expression. The path is never supplied by a client or configuration.
 * Require the broker's cgroup namespace to match PID 1 and re-open the
 * relative name under the actual cgroup2 mount with no escape or symlink. */
static int ms_cgroup_path(int fd,uint64_t dev,uint64_t ino,char *out,size_t cap) {
    static const char prefix[]="/sys/fs/cgroup/";
    struct stat self,init,root;
    struct statfs fs;
    if(!out||cap<2||cap>4096||!ms_cgroup(fd,dev,ino)||
       stat("/proc/self/ns/cgroup",&self)||stat("/proc/1/ns/cgroup",&init)||
       self.st_dev!=init.st_dev||self.st_ino!=init.st_ino)return -1;
    char link[64],path[4096];
    int n=snprintf(link,sizeof link,"/proc/self/fd/%d",fd);
    if(n<=0||(size_t)n>=sizeof link)return -1;
    ssize_t got=readlink(link,path,sizeof path-1);
    if(got<=(ssize_t)(sizeof prefix-1)||got>=(ssize_t)(sizeof path-1))return -1;
    path[got]=0;
    if(memcmp(path,prefix,sizeof prefix-1))return -1;
    const char *relative=path+sizeof prefix-1;
    size_t len=strlen(relative);
    if(!len||len>=cap)return -1;
    int level=0;
    for(const char *q=relative;*q;) {
        const char *start=q;
        while(*q&&*q!='/') {
            unsigned char c=(unsigned char)*q++;
            if(!((c>='a'&&c<='z')||(c>='A'&&c<='Z')||
                 (c>='0'&&c<='9')||c=='.'||c=='_'||c=='-'||c=='@'))return -1;
        }
        size_t part=(size_t)(q-start);
        if(!part||part>255||(part==1&&start[0]=='.')||
           (part==2&&start[0]=='.'&&start[1]=='.')||++level>255)return -1;
        if(*q=='/'&&!*++q)return -1;
    }
    int mount=open("/sys/fs/cgroup",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(mount<3){if(mount>=0)close(mount);return -1;}
    int exact=-1,rc=-1;
    if(fstat(mount,&root)||fstatfs(mount,&fs)||fs.f_type!=CGROUP2_SUPER_MAGIC||
       (uint64_t)root.st_dev!=dev||root.st_uid||root.st_gid||(root.st_mode&0022))goto done;
    struct open_how how={.flags=O_RDONLY|O_DIRECTORY|O_CLOEXEC,
      .resolve=RESOLVE_BENEATH|RESOLVE_NO_XDEV|RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS};
    exact=(int)syscall(SYS_openat2,mount,relative,&how,sizeof how);
    if(exact>=3&&ms_cgroup(exact,dev,ino)&&ms_cgroup(fd,dev,ino)) {
        memcpy(out,relative,len+1);rc=level;
    }
done:
    if(exact>=0)close(exact);
    close(mount);return rc;
}
static int ms_control(int fd,const char *name,int flags) {
    int c=openat(fd,name,flags|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
    if(c<0)return -1;
    struct stat s;struct statfs fs;
    if(fstat(c,&s)||fstatfs(c,&fs)||fs.f_type!=CGROUP2_SUPER_MAGIC||
       !S_ISREG(s.st_mode)||s.st_uid!=0||s.st_gid!=0||(s.st_mode&0022)) {
        close(c);return -1;
    }
    return c;
}
/* Bounded complete read of a root-owned control file in a pinned
 * cgroup. The call sites use only fixed kernel leaf names. */
static int ms_read_control(int cg,const char *name,char *text,size_t cap) {
    if(!text||cap<2||cap>32768)return -1;
    int fd=ms_control(cg,name,O_RDONLY);
    if(fd<0)return -1;
    size_t off=0;int result=-1;
    while(off<cap-1) {
        ssize_t got=read(fd,text+off,cap-1-off);
        if(got<0&&errno==EINTR)continue;
        if(got<0)break;
        if(!got) {
            if(!memchr(text,0,off)){text[off]=0;result=(int)off;}
            break;
        }
        off+=(size_t)got;
    }
    if(close(fd))result=-1;
    return result;
}
enum { MS_CPU=1, MS_CPUSET=2, MS_MEMORY=4, MS_PIDS=8, MS_CONTROLLERS=15 };
static int ms_controller_mask(char *value,int exact) {
    unsigned mask=0;char *save=NULL;
    for(char *t=strtok_r(value," \n",&save);t;t=strtok_r(NULL," \n",&save)) {
        unsigned bit=0;
        if(!strcmp(t,"cpu"))bit=MS_CPU;
        else if(!strcmp(t,"cpuset"))bit=MS_CPUSET;
        else if(!strcmp(t,"memory"))bit=MS_MEMORY;
        else if(!strcmp(t,"pids"))bit=MS_PIDS;
        /* Extra available controllers are not an error and are never
         * enabled by this owner. An extra enabled controller inside
         * our own subtree is a contract mismatch, not a reason to
         * change an ancestor or silently adopt the extra controller. */
        if((!bit&&exact)||(bit&&(mask&bit)))return -1;
        mask|=bit;
    }
    return (int)mask;
}
static int ms_controller_command(int enabled,char *cmd,size_t cap) {
    static const char *names[]={"cpu","cpuset","memory","pids"};
    if(!cmd||!cap||enabled<0||(enabled&~MS_CONTROLLERS))return -1;
    size_t n=0;cmd[0]=0;
    for(unsigned i=0;i<4;++i) {
        if(enabled&(1U<<i))continue;
        int got=snprintf(cmd+n,cap-n,"%s+%s",n?" ":"",names[i]);
        if(got<0||(size_t)got>=cap-n)return -1;
        n+=(size_t)got;
    }
    return (int)n;
}
/* Some kernel seqfile implementations emit a newline for an empty
 * controller set. Accept either empty representation, never an enabled
 * controller or an unsuccessful read. */
static int ms_empty_subtree(const char *text,int n) {
    return n==0||(n==1&&text[0]=='\n');
}
static int ms_controller_test(void) {
    char available[]="memory io pids cpuset cpu\n",partial[]="cpu pids\n";
    char foreign[]="cpu cpuset memory pids io\n",duplicate[]="cpu cpu\n";
    char near[]="cpuacct cpusets memory_extra pids2\n",full[]="cpu cpuset memory pids\n",cmd[64];
    return ms_empty_subtree("",0)&&ms_empty_subtree("\n",1)&&
        !ms_empty_subtree("cpu\n",4)&&!ms_empty_subtree("io\n",3)&&
        !ms_empty_subtree("",-1)&&!ms_empty_subtree(" ",1)&&
        ms_controller_mask(available,0)==MS_CONTROLLERS &&
        ms_controller_mask(near,0)==0 &&
        ms_controller_mask(foreign,1)<0&&ms_controller_mask(duplicate,1)<0&&
        ms_controller_mask(full,1)==MS_CONTROLLERS&&
        ms_controller_command(ms_controller_mask(partial,1),cmd,sizeof cmd)>0 &&
        !strcmp(cmd,"+cpuset +memory") &&
        ms_controller_command(MS_CONTROLLERS,cmd,sizeof cmd)==0 && !*cmd &&
        ms_controller_command(0,cmd,2)<0;
}
/* The native broker's bootstrap supplies the exact authenticated
 * systemd subtree. No controller writes elsewhere; recovery never
 * calls the mutating form. Readback is shared with lifecycle checks. */
int mn_service_controllers(int parent,uint64_t dev,uint64_t ino,int apply) {
    char value[4096],cmd[64];
    if((apply!=0&&apply!=1)||!ms_cgroup(parent,dev,ino)||
       ms_read_control(parent,"cgroup.type",value,sizeof value)<0||strcmp(value,"domain\n")||
       ms_read_control(parent,"cgroup.procs",value,sizeof value)!=0||
       ms_read_control(parent,"cgroup.controllers",value,sizeof value)<0||
       ms_controller_mask(value,0)!=MS_CONTROLLERS||
       ms_read_control(parent,"cgroup.subtree_control",value,sizeof value)<0)return -1;
    int enabled=ms_controller_mask(value,1);
    if(enabled<0)return -1;
    if(!apply)return enabled==MS_CONTROLLERS&&ms_cgroup(parent,dev,ino)?0:-1;
    int n=ms_controller_command(enabled,cmd,sizeof cmd);
    if(n<0)return -1;
    if(n) {
        int fd=ms_control(parent,"cgroup.subtree_control",O_WRONLY);
        if(fd<0)return -1;
        ssize_t got;do{got=write(fd,cmd,(size_t)n);}while(got<0&&errno==EINTR);
        int rc=close(fd);
        if(got!=n||rc)return -1;
    }
    return ms_read_control(parent,"cgroup.subtree_control",value,sizeof value)>=0&&
        ms_controller_mask(value,1)==MS_CONTROLLERS&&
        ms_read_control(parent,"cgroup.procs",value,sizeof value)==0&&
        ms_cgroup(parent,dev,ino)?0:-1;
}
/* Strict line parser: require one exact key/value and no truncated record. */
static int ms_value(const char *buf,size_t len,const char *key,int *value) {
    size_t k=strlen(key),off=0;int found=0;
    while(off<len) {
        const char *line=buf+off;
        const char *end=memchr(line,'\n',len-off);
        if(!end)return -1;
        size_t n=(size_t)(end-line);
        if(n>k&&line[k]==' '&&!memcmp(line,key,k)) {
            if(found++||n!=k+2||(line[k+1]!='0'&&line[k+1]!='1'))return -1;
            *value=line[k+1]-'0';
        }
        off+=n+1;
    }
    return found==1?0:-1;
}
static int ms_empty(int events) {
    char buf[512];ssize_t n;
    do {n=pread(events,buf,sizeof buf,0);}while(n<0&&errno==EINTR);
    int populated=-1;
    if(n<=0||n>=(ssize_t)sizeof buf||memchr(buf,0,(size_t)n)||
       ms_value(buf,(size_t)n,"populated",&populated))return -1;
    return !populated;
}
/* A cgroupfs write is a complete control message, not a byte stream.
 * Never retry a short write at an offset; always verify the exact readback. */
static int ms_control_text(int cg,const char *name,const char *expected,int apply) {
    size_t n=strnlen(expected,64);
    if(!n||n>=64||expected[n-1]!='\n'||(apply!=0&&apply!=1))return -1;
    ssize_t got;
    if(apply) {
        int fd=ms_control(cg,name,O_WRONLY);
        if(fd<0)return -1;
        do {got=write(fd,expected,n);}while(got<0&&errno==EINTR);
        int rc=close(fd);
        if(got!=(ssize_t)n||rc)return -1;
    }
    char actual[64];
    int fd=ms_control(cg,name,O_RDONLY);
    if(fd<0)return -1;
    do {got=pread(fd,actual,sizeof actual,0);}while(got<0&&errno==EINTR);
    int rc=close(fd);
    return got==(ssize_t)n&&!rc&&!memcmp(expected,actual,n)?0:-1;
}
#define MS_CPU_WORDS 2048U
#define MS_CPU_TEXT 32768U
static int ms_affinity_mask(uint32_t *mask) {
    memset(mask,0,MS_CPU_WORDS*sizeof *mask);
    long n=syscall(SYS_sched_getaffinity,0,MS_CPU_WORDS*sizeof *mask,mask);
    return n>0&&n<=(long)(MS_CPU_WORDS*sizeof *mask)?0:-1;
}
static int ms_affinity_inventory(int cg,uint64_t dev,uint64_t ino,char *text,size_t cap,uint32_t *mask) {
    if(!text||cap!=MS_CPU_TEXT||!mask||!ms_cgroup(cg,dev,ino)||ms_affinity_mask(mask))return -1;
    int fd=ms_control(cg,"cpuset.cpus.effective",O_RDONLY);if(fd<0)return -1;
    ssize_t got;do{got=pread(fd,text,cap,0);}while(got<0&&errno==EINTR);
    int rc=close(fd);
    return got>1&&got<(ssize_t)cap&&!rc&&text[got-1]=='\n'&&
        !memchr(text,0,(size_t)got)&&ms_cgroup(cg,dev,ino)?(int)got:-1;
}
static int ms_cpuset_value(int cg,const char *leaf,const char *expected,int apply) {
    size_t n=strnlen(expected,MS_CPU_TEXT);
    if(n<2||n>=MS_CPU_TEXT||expected[n-1]!='\n'||(apply!=0&&apply!=1))return -1;
    for(size_t i=0;i<n-1;++i)
        if((expected[i]<'0'||expected[i]>'9')&&expected[i]!=','&&expected[i]!='-')return -1;
    ssize_t got;
    if(apply) {
        int fd=ms_control(cg,leaf,O_WRONLY);if(fd<0)return -1;
        do{got=write(fd,expected,n);}while(got<0&&errno==EINTR);
        int rc=close(fd);
        if(got!=(ssize_t)n||rc)return -1;
    }
    if(n==SIZE_MAX)return -1;
    char *actual=malloc(n+1);if(!actual)return -1;
    int fd=ms_control(cg,leaf,O_RDONLY),rc=-1;
    if(fd>=0) {
        do{got=pread(fd,actual,n+1,0);}while(got<0&&errno==EINTR);
        if(!close(fd)&&got==(ssize_t)n&&!memcmp(actual,expected,n))rc=0;
    }
    free(actual);return rc;
}
static int ms_cpuset(int cg,uint64_t dev,uint64_t ino,const char *expected,int apply) {
    if(!expected)return 0; /* Other service roles do not request pinning. */
    return !ms_cgroup(cg,dev,ino)||ms_cpuset_value(cg,"cpuset.cpus",expected,apply)||
        ms_cpuset_value(cg,"cpuset.cpus.effective",expected,0)||!ms_cgroup(cg,dev,ino)?-1:0;
}
static int ms_child_affinity(const uint32_t *wanted) {
    if(!wanted)return 0;
    uint32_t observed[MS_CPU_WORDS];
    /* Only the just-created child is changed, before exec. The cgroup
     * is the hard inherited bound for all subsequently created workers. */
    if(syscall(SYS_sched_setaffinity,0,MS_CPU_WORDS*sizeof *wanted,wanted)||
       ms_affinity_mask(observed)||memcmp(wanted,observed,sizeof observed))return -1;
    return 0;
}
static int ms_numeric_control(int cg,const char *name,uint64_t limit,int apply) {
    if(!limit)return -1;
    char expected[32];
    int n=snprintf(expected,sizeof expected,"%" PRIu64 "\n",limit);
    return n>0&&(size_t)n<sizeof expected?ms_control_text(cg,name,expected,apply):-1;
}
static int ms_limit(int cg,const char *name,uint64_t limit) {
    return ms_numeric_control(cg,name,limit,1);
}
static int ms_cpu_format(unsigned weight,uint64_t quota,unsigned period,
                         char *w,size_t wn,char *b,size_t bn) {
    if(weight<1||weight>10000||period<1000||period>1000000||
       (quota&&(quota<1000||quota>UINT64_C(17592186044415))))return -1;
    int a=snprintf(w,wn,"%u\n",weight);
    int c=quota?snprintf(b,bn,"%" PRIu64 " %u\n",quota,period):
                snprintf(b,bn,"max %u\n",period);
    return a>0&&(size_t)a<wn&&c>0&&(size_t)c<bn?0:-1;
}
static int ms_cpu(int cg,uint64_t dev,uint64_t ino,unsigned weight,
                  uint64_t quota,unsigned period,uint64_t burst,int apply) {
    char w[32],b[64],credit[32];
    if(!ms_cgroup(cg,dev,ino)||ms_cpu_format(weight,quota,period,w,sizeof w,b,sizeof b)||
       burst>quota||(apply!=0&&apply!=1))return -1;
    int n=snprintf(credit,sizeof credit,"%" PRIu64 "\n",burst);
    if(n<=0||(size_t)n>=sizeof credit)return -1;
    /* Clear old burst before changing bandwidth; then apply the explicit
     * credit to the owned leaf. Never alter ancestor scheduling policy. */
    if(apply&&(ms_control_text(cg,"cpu.max.burst","0\n",1)||
       ms_control_text(cg,"cpu.weight",w,1)||ms_control_text(cg,"cpu.max",b,1)||
       (burst&&ms_control_text(cg,"cpu.max.burst",credit,1))))return -1;
    if(ms_control_text(cg,"cpu.weight",w,0)||ms_control_text(cg,"cpu.max",b,0)||
       ms_control_text(cg,"cpu.max.burst",credit,0)||
       !ms_cgroup(cg,dev,ino))return -1;
    return 0;
}
/* Reject kernel page rounding rather than silently accepting a different
 * configured threshold. No adaptive reclaim, pressure polling or swap policy.
 * Apply only to the exact owned infrastructure cgroup. */
static int ms_memory_shape(uint64_t hard,uint64_t high,uint64_t page) {
    return page&&hard&&hard%page==0&&(!high||(high<=hard&&high%page==0));
}
static int ms_memory(int cg,uint64_t dev,uint64_t ino,uint64_t hard,uint64_t high,int apply) {
    long page=sysconf(_SC_PAGESIZE);
    if(page<=0||!ms_memory_shape(hard,high,(uint64_t)page)||
       !ms_cgroup(cg,dev,ino)||(apply!=0&&apply!=1))return -1;
    char expected[32];
    int n=high?snprintf(expected,sizeof expected,"%" PRIu64 "\n",high):
               snprintf(expected,sizeof expected,"max\n");
    if(n<=0||(size_t)n>=sizeof expected)return -1;
    if(apply&&ms_limit(cg,"memory.max",hard))return -1;
    /* Fresh leaves already default to max; only write when required.
     * A retained broker may need to reset a previously configured high. */
    if(ms_control_text(cg,"memory.high",expected,0)&&
       (!apply||ms_control_text(cg,"memory.high",expected,1)))return -1;
    return !ms_numeric_control(cg,"memory.max",hard,0)&&
      ms_cgroup(cg,dev,ino)?0:-1;
}
static int ms_memory_test(void) {
    return ms_memory_shape(65536,0,4096)&&ms_memory_shape(65536,32768,4096)&&
      !ms_memory_shape(65536,65537,4096)&&!ms_memory_shape(65536,4097,4096)&&
      !ms_memory_shape(0,0,4096)&&!ms_memory_shape(65536,4096,0)&&
      ms_memory_shape(65536,65536,65536)&&!ms_memory_shape(65536,4096,65536);
}
static int ms_service_resources(int cg,uint64_t dev,uint64_t ino,uint64_t memory,uint64_t high,
                                unsigned tasks,unsigned weight,uint64_t quota,unsigned period,uint64_t burst) {
    return ms_cgroup(cg,dev,ino)&&!ms_memory(cg,dev,ino,memory,high,0)&&
      !ms_numeric_control(cg,"pids.max",tasks,0)&&!ms_cpu(cg,dev,ino,weight,quota,period,burst,0);
}
static int ms_cpu_test(void) {
    char w[32],b[64];
    return !ms_cpu_format(50,0,100000,w,sizeof w,b,sizeof b)&&
      !strcmp(w,"50\n")&&!strcmp(b,"max 100000\n")&&
      !ms_cpu_format(200,150000,100000,w,sizeof w,b,sizeof b)&&
      !strcmp(w,"200\n")&&!strcmp(b,"150000 100000\n")&&
      ms_cpu_format(0,0,100000,w,sizeof w,b,sizeof b)&&
      ms_cpu_format(10001,0,100000,w,sizeof w,b,sizeof b)&&
      ms_cpu_format(100,999,100000,w,sizeof w,b,sizeof b)&&
      ms_cpu_format(100,0,1000001,w,sizeof w,b,sizeof b)&&
      ms_cpu_format(100,UINT64_C(17592186044416),100000,w,sizeof w,b,sizeof b);
}
/* Only these fixed read-only diagnostic leaves are exposed. A missing
 * controller/statistic is unknown, never a fabricated zero. */
static int ms_resource_sample(int cg,uint64_t dev,uint64_t ino,unsigned field,
                              char *text,size_t cap) {
    static const char *names[]={"cpu.stat","cpu.weight","cpu.max","cpu.max.burst",
      "memory.current","memory.max","memory.high","memory.events",
      "pids.current","pids.max","cpuset.cpus.effective"};
    if(field>=sizeof names/sizeof names[0]||!ms_cgroup(cg,dev,ino))return -1;
    int n=ms_read_control(cg,names[field],text,cap);
    return n>0&&text[n-1]=='\n'&&ms_cgroup(cg,dev,ino)?n:-1;
}
static int ms_broker_pin(int parent,uint64_t dev,uint64_t ino,uint64_t *child) {
    if(!child||!ms_cgroup(parent,dev,ino))return -1;
    int cg=openat(parent,"broker",O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
    if(cg<3){if(cg>=0)close(cg);return -1;}
    struct stat s,entry;
    char actual[4096],expected[64];
    int n=snprintf(expected,sizeof expected,"%ld\n",(long)getpid());
    /* The main process must remain the sole member of this nondelegated
     * leaf. Its policy is never applied to a replacement subgroup or to
     * the parent that also contains ordinary application workloads. */
    if(n<=0||(size_t)n>=sizeof expected||fstat(cg,&s)||s.st_dev!=(dev_t)dev||
       !ms_cgroup(cg,dev,(uint64_t)s.st_ino)||
       ms_read_control(cg,"cgroup.type",actual,sizeof actual)!=7||strcmp(actual,"domain\n")||
       !ms_empty_subtree(actual,ms_read_control(cg,"cgroup.subtree_control",actual,sizeof actual))||
       ms_read_control(cg,"cgroup.stat",actual,sizeof actual)<0||
       strncmp(actual,"nr_descendants 0\n",17)||
       !strstr(actual,"\nnr_dying_descendants 0\n")||
       ms_read_control(cg,"cgroup.procs",actual,sizeof actual)!=n||
       memcmp(actual,expected,(size_t)n)||
       fstatat(parent,"broker",&entry,AT_SYMLINK_NOFOLLOW)||
       entry.st_dev!=s.st_dev||entry.st_ino!=s.st_ino||
       !ms_cgroup(parent,dev,ino)) {
        close(cg);return -1;
    }
    *child=(uint64_t)s.st_ino;return cg;
}
/* This exact root-owned subgroup performs all native BPF allocations.
 * Do not change the app-veth parent, another service, or a workload's
 * memory controls. Read back the configured byte ceiling before load.
 * The cap also covers broker userspace and workers: deliberately stricter
 * than an unverified claim about map-by-map kernel byte consumption. */
static int ms_broker_resources(int parent,uint64_t dev,uint64_t ino,uint64_t limit,uint64_t high,
                                unsigned weight,uint64_t quota,unsigned period,uint64_t burst,int apply) {
    if(!ms_cgroup(parent,dev,ino)||!limit||(apply!=0&&apply!=1)||
       mn_service_controllers(parent,dev,ino,0))return 0;
    long page=sysconf(_SC_PAGESIZE);
    if(page<=0||!ms_memory_shape(limit,high,(uint64_t)page))return 0;
    uint64_t child=0;
    int cg=ms_broker_pin(parent,dev,ino,&child);
    if(cg<3)return 0;
    int fd=-1,ok=0;
    char actual[64];ssize_t got;
    if(!apply) {
        ok=!ms_memory(cg,dev,child,limit,high,0)&&
          !ms_cpu(cg,dev,child,weight,quota,period,burst,0)&&
          ms_cgroup(parent,dev,ino);
        goto done;
    }
    fd=ms_control(cg,"memory.current",O_RDONLY);
    if(fd<0)goto done;
    do{got=pread(fd,actual,sizeof actual-1,0);}while(got<0&&errno==EINTR);
    if(got<=1||got>=(ssize_t)sizeof actual-1||actual[got-1]!='\n')goto done;
    actual[got-1]=0;
    char *end=NULL;errno=0;
    unsigned long long current=strtoull(actual,&end,10);
    if(errno||!end||end==actual||*end||current>=limit)goto done;
    ok=ms_memory(cg,dev,child,limit,high,1)==0&&
      !ms_cpu(cg,dev,child,weight,quota,period,burst,1)&&
      ms_cgroup(parent,dev,ino);
done:
    if(fd>=0)close(fd);
    if(ok) {
        uint64_t current=0;
        int verified=ms_broker_pin(parent,dev,ino,&current);
        ok=verified>=3&&current==child&&!mn_service_controllers(parent,dev,ino,0);
        if(verified>=0)close(verified);
    }
    close(cg);return ok;
}

static int ms_dup(int fd) {return fd>=3?fcntl(fd,F_DUPFD_CLOEXEC,8):-1;}
/* The parent is the authenticated, broker-controlled systemd subtree.
 * Leaf names are derived from a durable transaction, reservation and role,
 * not supplied by an application. No recursive deletion is permitted. */
static int ms_tag(const char *tag) {
    if(!tag||strncmp(tag,"mn-",3))return 0;
    size_t n=strnlen(tag,129);
    if(n<40||n>128)return 0;
    for(size_t i=3;i<n;++i) {
        char c=tag[i];
        if(!((c>='a'&&c<='z')||(c>='0'&&c<='9')||c=='-'||c=='_'))return 0;
    }
    return 1;
}
static int ms_leaf_pin(int parent,uint64_t pdev,uint64_t pino,const char *tag,
                       int *pin,int *events,uint64_t *dev,uint64_t *ino) {
    if(!ms_cgroup(parent,pdev,pino)||!ms_tag(tag)||!pin||!events||!dev||!ino||
       *pin!=-1||*events!=-1)return -1;
    int leaf=openat(parent,tag,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(leaf<0)return errno==ENOENT?0:-1;
    struct stat s,entry;
    int ev=-1,type=-1,rc=-1;
    if(fstat(leaf,&s)||s.st_dev!=(dev_t)pdev||!ms_cgroup(leaf,(uint64_t)s.st_dev,(uint64_t)s.st_ino)||
       (*ino&&((uint64_t)s.st_dev!=*dev||(uint64_t)s.st_ino!=*ino)))goto done;
    type=ms_control(leaf,"cgroup.type",O_RDONLY);
    if(type<0)goto done;
    char data[32];ssize_t n;
    do{n=pread(type,data,sizeof data,0);}while(n<0&&errno==EINTR);
    if(n!=7||memcmp(data,"domain\n",7))goto done;
    ev=ms_control(leaf,"cgroup.events",O_RDONLY);
    if(ev<3||ms_empty(ev)<0||fstatat(parent,tag,&entry,AT_SYMLINK_NOFOLLOW)||
       entry.st_dev!=s.st_dev||entry.st_ino!=s.st_ino||!ms_cgroup(parent,pdev,pino))goto done;
    *dev=(uint64_t)s.st_dev;*ino=(uint64_t)s.st_ino;
    *pin=leaf;leaf=-1;*events=ev;ev=-1;rc=1;
done:
    if(type>=0)close(type);
    if(ev>=0)close(ev);
    if(leaf>=0)close(leaf);
    return rc;
}
static int ms_leaf_create(int parent,uint64_t dev,uint64_t ino,const char *tag,
                          int *pin,int *events,uint64_t *leafdev,uint64_t *leafino) {
    if(!ms_cgroup(parent,dev,ino)||!ms_tag(tag)||!leafdev||!leafino||
       *leafdev||*leafino)return -1;
    /* EEXIST is never ownership evidence. Do not adopt a colliding
     * name; only an exact prior journal receipt can authorize adoption. */
    if(mkdirat(parent,tag,0700))return -1;
    int rc=ms_leaf_pin(parent,dev,ino,tag,pin,events,leafdev,leafino);
    if(rc!=1||ms_empty(*events)!=1)return -1;
    return 1;
}
static int ms_leaf_retire(int parent,uint64_t pdev,uint64_t pino,const char *tag,
                          int pin,int events,uint64_t dev,uint64_t ino) {
    if(!ms_cgroup(parent,pdev,pino)||!ms_tag(tag))return -1;
    struct stat s;
    if(fstatat(parent,tag,&s,AT_SYMLINK_NOFOLLOW))
        return errno==ENOENT?1:-1;
    if(!ino||!ms_cgroup(pin,dev,ino)||(uint64_t)s.st_dev!=dev||
       (uint64_t)s.st_ino!=ino)return -1;
    int empty=ms_empty(events);
    if(empty<0)return -1;
    if(!empty)return 0;
    if(unlinkat(parent,tag,AT_REMOVEDIR)) {
        if(errno==EBUSY||errno==ENOTEMPTY)return 0;
        if(errno!=ENOENT)return -1;
    }
    if(!fstatat(parent,tag,&s,AT_SYMLINK_NOFOLLOW)||errno!=ENOENT||
       !ms_cgroup(parent,pdev,pino))return -1;
    return 1;
}
static int ms_executable(int fd) {
    struct stat s;unsigned char hdr[4];int saved;
    if(fd<3||fstat(fd,&s)||!S_ISREG(s.st_mode)||s.st_uid!=0||s.st_gid!=0||
       !(s.st_mode&0111)||(s.st_mode&07022)||pread(fd,hdr,sizeof hdr,0)!=sizeof hdr||
       memcmp(hdr,"\177ELF",4))return 0;
    /* File capabilities/setuid would invalidate the exact credential
     * contract and may clear parent-death protection at exec. */
    errno=0;
    ssize_t n=fgetxattr(fd,"security.capability",NULL,0);saved=errno;
    return n<0&&(saved==ENODATA||saved==EOPNOTSUPP);
}
/* Open only a role-selected installed executable. Never resolve a
 * user pathname, PATH lookup, symlink, magic link or vendor fallback.
 * The same checked descriptor is inherited by the atomic child launch. */
static int ms_pin_private_exec(const char *path) {
    if(!path||path[0]!='/'||getuid()||geteuid())return -1;
    struct open_how how={.flags=O_RDONLY|O_CLOEXEC|O_NONBLOCK,
      .resolve=RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS};
    int fd=(int)syscall(SYS_openat2,AT_FDCWD,path,&how,sizeof how);
    if(!ms_executable(fd)){if(fd>=0)close(fd);return -1;}
    return fd;
}
static int ms_null(int fd) {
    struct stat s;
    return fd>=3&&!fstat(fd,&s)&&S_ISCHR(s.st_mode)&&major(s.st_rdev)==1&&minor(s.st_rdev)==3&&
      (fcntl(fd,F_GETFL)&O_ACCMODE)==O_RDWR;
}
static int ms_config(int fd,uint32_t uid,uint32_t gid) {
    struct stat s;
    const int seals=F_SEAL_SEAL|F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_WRITE;
    if(fd<3||fstat(fd,&s)||!S_ISREG(s.st_mode)||s.st_size<=0||s.st_size>1048576||
       s.st_uid!=0||s.st_nlink!=0||(s.st_mode&0777)!=0400||
       fcntl(fd,F_GET_SEALS)<0||(fcntl(fd,F_GET_SEALS)&seals)!=seals)return -1;
    /* Only the fresh, sealed, never-published file is reassigned. The
     * dedicated service (not the application UID) can reopen fd 3. */
    if(fchown(fd,uid,gid)||fstat(fd,&s)||s.st_uid!=uid||s.st_gid!=gid||
       (s.st_mode&0777)!=0400)return -1;
    return 0;
}
static int ms_creds(uint32_t uid,uint32_t gid,unsigned caps) {
    /* At most the two networking capabilities required by qualified
     * private HEV roles; the broker/LSM must independently constrain them.
     * Proxy and DNS/cache processes have no capabilities. */
    if(!uid||!gid||(caps&~((1U<<CAP_NET_ADMIN)|(1U<<CAP_NET_RAW))))return -1;
    if(prctl(PR_CAP_AMBIENT,PR_CAP_AMBIENT_CLEAR_ALL,0,0,0))return -1;
    /* Clear the bounding set except explicitly selected bits. EINVAL is
     * the end of the kernel's capability namespace, not a permission error. */
    for(unsigned i=0;i<64;++i) {
        if(prctl(PR_CAPBSET_READ,i,0,0,0)<0) {
            if(errno==EINVAL)break;
            return -1;
        }
        if(i<32&&(caps&(1U<<i)))continue;
        if(prctl(PR_CAPBSET_DROP,i,0,0,0))return -1;
    }
    if(prctl(PR_SET_KEEPCAPS,1,0,0,0)||setgroups(0,NULL)||
       setresgid(gid,gid,gid)||setresuid(uid,uid,uid))return -1;
    struct __user_cap_header_struct h={_LINUX_CAPABILITY_VERSION_3,0};
    struct __user_cap_data_struct d[2]={{0}};
    d[0].effective=caps;d[0].permitted=caps;d[0].inheritable=caps;
    if(syscall(SYS_capset,&h,d)||prctl(PR_SET_KEEPCAPS,0,0,0,0))return -1;
    for(unsigned i=0;i<32;++i)if(caps&(1U<<i))
        if(prctl(PR_CAP_AMBIENT,PR_CAP_AMBIENT_RAISE,i,0,0))return -1;
    /* Callers transition AppArmor profile before raising PR_SET_NO_NEW_PRIVS:
     * under Linux AppArmor, changeprofile or Px to a distinct non-subset
     * profile after NNP is rejected with -EPERM (or stacks the parent domain). */
    return 0;
}
static int ms_service_profile_allowed(const char *label) {
    return label&&(!strcmp(label,"app-veth-dns-tls")||
                   !strcmp(label,"app-veth-dns-cache")||
                   !strcmp(label,"app-veth-private-proxy")||
                   !strcmp(label,"app-veth-hev-server")||
                   !strcmp(label,"app-veth-hev-tproxy")||
                   !strcmp(label,"app-veth-hev-tunnel"));
}
static int ms_service_profile(const char *label) {
    if(!ms_service_profile_allowed(label))return -1;
    char value[128];
    int n=snprintf(value,sizeof value,"changeprofile %s",label);
    if(n<=0||(size_t)n>=sizeof value)return -1;
    int fd=open("/proc/self/attr/apparmor/current",O_WRONLY|O_CLOEXEC|O_NOFOLLOW);
    if(fd<0)return -1;
    ssize_t got;do{got=write(fd,value,(size_t)n);}while(got<0&&errno==EINTR);
    int rc=close(fd);
    return got==n&&!rc?0:-1;
}
/* CAP_NET_ADMIN in E is necessary for the vendor Tunnel's TUN setup,
 * but it must not grant a NETLINK_NETFILTER socket to the engine.
 * Install a role-specific, inherited seccomp filter AFTER entering E
 * and dropping credentials, BEFORE exec. No namespace or Internet
 * socket descriptor is inherited from the privileged broker. Keep
 * RTNETLINK for Tunnel only; the broker still independently owns and
 * verifies all route, TUN and nftables receipts. */
#define MS_CAP_RAW (1U<<CAP_NET_RAW)
#define MS_CAP_TUN (MS_CAP_RAW|(1U<<CAP_NET_ADMIN))
#define MS_FILTER_DENY (SECCOMP_RET_ERRNO|EPERM)
#define MS_DENY_SYSCALL(n) \
    BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,(n),0,1),BPF_STMT(BPF_RET|BPF_K,MS_FILTER_DENY)
#define MS_NR_OFFSET offsetof(struct seccomp_data,nr)
#define MS_ARCH_OFFSET offsetof(struct seccomp_data,arch)
#if defined(__x86_64__) && !defined(__ILP32__)
/* The deployed broker is amd64/Linux. The low argument word comes first. */
#define MS_ARG_OFFSET(n) offsetof(struct seccomp_data,args[n])
#define MS_ENGINE_ARCH AUDIT_ARCH_X86_64
#else
#error "managed network service owner requires the amd64 ABI"
#endif

static size_t ms_engine_filter(unsigned caps,struct sock_filter *out,size_t cap) {
#ifdef MS_ENGINE_ARCH
    if(!out||(caps!=MS_CAP_RAW&&caps!=MS_CAP_TUN))return 0;
    const struct sock_filter code[]={
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,MS_ARCH_OFFSET),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,MS_ENGINE_ARCH,1,0),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,MS_NR_OFFSET),
        /* Reject x32 (or an invalid negative syscall number). */
        BPF_JUMP(BPF_JMP|BPF_JSET|BPF_K,0x40000000U,0,1),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_KILL_PROCESS),
        MS_DENY_SYSCALL(SYS_setns),
        MS_DENY_SYSCALL(SYS_unshare),
        MS_DENY_SYSCALL(SYS_bpf),
        MS_DENY_SYSCALL(SYS_ptrace),
        MS_DENY_SYSCALL(SYS_pidfd_getfd),
        MS_DENY_SYSCALL(SYS_io_uring_setup),
        MS_DENY_SYSCALL(SYS_io_uring_enter),
        MS_DENY_SYSCALL(SYS_io_uring_register),
        /* clone3's flags live behind a userspace pointer. ENOSYS
         * preserves the libc clone fallback for ordinary HEV workers;
         * classic clone is then checked for namespace-creation flags. */
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_clone3,0,1),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|ENOSYS),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_clone,0,4),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,MS_ARG_OFFSET(0)),
        BPF_JUMP(BPF_JMP|BPF_JSET|BPF_K,CLONE_NEWUSER|CLONE_NEWNET|CLONE_NEWNS|
            CLONE_NEWPID|CLONE_NEWIPC|CLONE_NEWUTS|CLONE_NEWCGROUP,0,1),
        BPF_STMT(BPF_RET|BPF_K,MS_FILTER_DENY),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),
        /* Private in-process Unix socketpairs are not external
         * connection authority. Named/abstract Unix sockets are not
         * needed by these numeric, sealed-config network engines. */
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_socketpair,0,4),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,MS_ARG_OFFSET(0)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,AF_UNIX,1,0),
        BPF_STMT(BPF_RET|BPF_K,MS_FILTER_DENY),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_socket,1,0),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,MS_ARG_OFFSET(0)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,AF_INET,2,0),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,AF_INET6,1,0),
        BPF_STMT(BPF_JMP|BPF_JA,6),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,MS_ARG_OFFSET(1)),
        BPF_STMT(BPF_ALU|BPF_AND|BPF_K,15),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SOCK_STREAM,1,0),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SOCK_DGRAM,0,1),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET|BPF_K,MS_FILTER_DENY),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,AF_NETLINK,0,3),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,MS_ARG_OFFSET(2)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,NETLINK_ROUTE,0,1),
        BPF_STMT(BPF_RET|BPF_K,caps==MS_CAP_TUN?SECCOMP_RET_ALLOW:MS_FILTER_DENY),
        BPF_STMT(BPF_RET|BPF_K,MS_FILTER_DENY)
    };
    size_t n=sizeof code/sizeof code[0];
    if(n>cap)return 0;
    memcpy(out,code,sizeof code);
    return n;
#else
    (void)caps;(void)out;(void)cap;
    return 0;
#endif
}
static int ms_install_engine_filter(unsigned caps) {
    if(!caps)return 0;
    struct sock_filter code[96];
    size_t n=ms_engine_filter(caps,code,sizeof code/sizeof code[0]);
    if(!n||prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)!=1)return -1;
    struct sock_fprog program={.len=(unsigned short)n,.filter=code};
    if(syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,0,&program))return -1;
    return prctl(PR_GET_SECCOMP,0,0,0,0)==SECCOMP_MODE_FILTER?0:-1;
}

/* Pure fixture evaluation of the ACTUAL emitted filter, without
 * installing it in the test process or performing a test syscall. */
#ifdef MS_ENGINE_ARCH
static uint32_t ms_engine_filter_eval(unsigned caps,int nr,uint32_t arch,
                                      uint64_t a0,uint64_t a1,uint64_t a2) {
    struct sock_filter code[96];
    size_t n=ms_engine_filter(caps,code,sizeof code/sizeof code[0]);
    struct seccomp_data d={.nr=nr,.arch=arch,.args={a0,a1,a2}};
    uint32_t a=0;
    for(size_t pc=0;pc<n;) {
        const struct sock_filter *i=&code[pc++];
        switch(i->code) {
        case BPF_LD|BPF_W|BPF_ABS:
            if(i->k>sizeof d-sizeof a)return 0;
            memcpy(&a,(const unsigned char*)&d+i->k,sizeof a);
            break;
        case BPF_ALU|BPF_AND|BPF_K:a&=i->k;break;
        case BPF_JMP|BPF_JA:pc+=i->k;break;
        case BPF_JMP|BPF_JEQ|BPF_K:pc+=a==i->k?i->jt:i->jf;break;
        case BPF_JMP|BPF_JSET|BPF_K:pc+=(a&i->k)?i->jt:i->jf;break;
        case BPF_RET|BPF_K:return i->k;
        default:return 0;
        }
    }
    return 0;
}
#endif
static int ms_engine_filter_test(void) {
#ifndef MS_ENGINE_ARCH
    return 0;
#else
#define MS_EVAL(c,n,a,b,d) ms_engine_filter_eval(c,n,MS_ENGINE_ARCH,a,b,d)
    struct sock_filter invalid[96];
    if(ms_engine_filter(MS_CAP_TUN|(1U<<CAP_SYS_ADMIN),invalid,96)||
       ms_engine_filter(MS_CAP_TUN,invalid,1))return 0;
    const unsigned roles[]={MS_CAP_RAW,MS_CAP_TUN};
    for(size_t j=0;j<sizeof roles/sizeof roles[0];++j) {
        unsigned c=roles[j];
        if(MS_EVAL(c,SYS_socket,AF_INET,SOCK_STREAM|SOCK_CLOEXEC,IPPROTO_TCP)!=SECCOMP_RET_ALLOW||
           MS_EVAL(c,SYS_socket,AF_INET6,SOCK_DGRAM|SOCK_NONBLOCK,IPPROTO_UDP)!=SECCOMP_RET_ALLOW||
           MS_EVAL(c,SYS_socket,AF_INET,SOCK_RAW,IPPROTO_TCP)!=MS_FILTER_DENY||
           MS_EVAL(c,SYS_socket,AF_PACKET,SOCK_RAW,0)!=MS_FILTER_DENY||
           MS_EVAL(c,SYS_socket,AF_UNIX,SOCK_STREAM,0)!=MS_FILTER_DENY||
           MS_EVAL(c,SYS_socket,AF_NETLINK,SOCK_RAW,NETLINK_NETFILTER)!=MS_FILTER_DENY||
           MS_EVAL(c,SYS_socket,AF_NETLINK,SOCK_RAW,NETLINK_ROUTE)!=(c==MS_CAP_TUN?SECCOMP_RET_ALLOW:MS_FILTER_DENY)||
           MS_EVAL(c,SYS_socketpair,AF_UNIX,SOCK_STREAM,0)!=SECCOMP_RET_ALLOW||
           MS_EVAL(c,SYS_socketpair,AF_INET,SOCK_STREAM,0)!=MS_FILTER_DENY||
           MS_EVAL(c,SYS_clone,CLONE_VM|CLONE_THREAD,0,0)!=SECCOMP_RET_ALLOW||
           MS_EVAL(c,SYS_clone,CLONE_NEWNET,0,0)!=MS_FILTER_DENY||
           MS_EVAL(c,SYS_clone3,0,0,0)!=(SECCOMP_RET_ERRNO|ENOSYS)||
           MS_EVAL(c,SYS_setns,0,0,0)!=MS_FILTER_DENY||
           MS_EVAL(c,SYS_io_uring_setup,0,0,0)!=MS_FILTER_DENY||
           MS_EVAL(c,SYS_pidfd_getfd,0,0,0)!=MS_FILTER_DENY||
           MS_EVAL(c,SYS_execveat,0,0,0)!=SECCOMP_RET_ALLOW||
           MS_EVAL(c,SYS_socket|0x40000000U,AF_INET,SOCK_STREAM,0)!=SECCOMP_RET_KILL_PROCESS||
           ms_engine_filter_eval(c,SYS_socket,0,AF_INET,SOCK_STREAM,0)!=SECCOMP_RET_KILL_PROCESS)return 0;
    }
#undef MS_EVAL
    return 1;
#endif
}
#undef MS_DENY_SYSCALL

/* Keep authenticated workload supplementary groups, unlike a dedicated
 * network service account. No caller-supplied capability, UID or group
 * list reaches this function: the broker reads them from the peer's
 * pinned process. Drop all capabilities before the AppArmor transition. */
static int ms_workload_creds(uint32_t uid,uint32_t gid,const uint32_t *groups,size_t count) {
    if(!uid||!gid||count>256||(count&&!groups))return -1;
    gid_t list[256];
    for(size_t i=0;i<count;++i) {
        if(!groups[i])return -1;
        list[i]=(gid_t)groups[i];
    }
    if(prctl(PR_CAP_AMBIENT,PR_CAP_AMBIENT_CLEAR_ALL,0,0,0))return -1;
    for(unsigned i=0;i<64;++i) {
        if(prctl(PR_CAPBSET_READ,i,0,0,0)<0) {
            if(errno==EINVAL)break;
            return -1;
        }
        if(prctl(PR_CAPBSET_DROP,i,0,0,0))return -1;
    }
    if(setgroups(count,list)||setresgid(gid,gid,gid)||setresuid(uid,uid,uid))return -1;
    struct __user_cap_header_struct h={_LINUX_CAPABILITY_VERSION_3,0};
    struct __user_cap_data_struct d[2]={{0}};
    if(syscall(SYS_capset,&h,d)||getuid()!=uid||geteuid()!=uid||
       getgid()!=gid||getegid()!=gid)return -1;
    return 0;
}
static int ms_nofile_limit(unsigned nofile) {
    struct rlimit want={nofile,nofile},actual;
    return nofile>=8&&nofile<=65536&&!setrlimit(RLIMIT_NOFILE,&want)&&
      !getrlimit(RLIMIT_NOFILE,&actual)&&actual.rlim_cur==want.rlim_cur&&
      actual.rlim_max==want.rlim_max?0:-1;
}
static void ms_child_fail(int fd) {
    /* No vendor error, configuration, argv, or secret bytes in output. */
    const unsigned char marker=1;
    ssize_t written;
    do { written=write(fd,&marker,1); } while(written<0&&errno==EINTR);
    _exit(125);
}
static int ms_spawn(int cg,uint64_t cgdev,uint64_t cgid,
                    int ns,uint64_t nsdev,uint64_t nsino,int exe,int config,int auth_config,int sink,
                    uint32_t uid,uint32_t gid,unsigned caps,unsigned nofile,
                    uint64_t memory,uint64_t high,unsigned tasks,unsigned weight,uint64_t quota,
                    unsigned period,uint64_t burst,const char *cpus,const uint32_t *affinity,int host_dns,
                    const char *profile,char *const *argv,int *pidfd,int *events,int *status,int *owner,uint32_t *pid) {
    if(!pidfd||!events||!status||!owner||!pid||*pid||*pidfd!=-1||*events!=-1||
       *status!=-1||*owner!=-1||!ms_cgroup(cg,cgdev,cgid)||
       !ms_pin(ns,nsdev,nsino,NSFS_MAGIC,S_IFREG)||
       ioctl(ns,NS_GET_NSTYPE,0)!=CLONE_NEWNET||!ms_executable(exe)||
       (auth_config!=-1&&auth_config<3)||
       !ms_null(sink)||!uid||!gid||nofile<8||nofile>65536||!memory||!tasks||
       fcntl(0,F_GETFD)<0||fcntl(1,F_GETFD)<0||fcntl(2,F_GETFD)<0||
       !ms_service_profile_allowed(profile)||!argv||!argv[0]||
       ((cpus!=NULL)!=(affinity!=NULL)))return -1;
    /* DNS infrastructure uses the exact verified H namespace. Proxy
     * and HEV services must remain in their private E namespace. Never
     * retry a private launch in H if entering the namespace fails. */
    struct stat current;
    if((host_dns!=0&&host_dns!=1)||(host_dns&&(caps||auth_config>=0))||
       stat("/proc/self/ns/net",&current)||
       (((uint64_t)current.st_dev==nsdev&&(uint64_t)current.st_ino==nsino)!=host_dns))return -1;
    int cgpin=ms_dup(cg),nsfd=ms_dup(ns),bin=ms_dup(exe),cfg=ms_dup(config),nullfd=ms_dup(sink);
    int auth_cfg=auth_config>=3?ms_dup(auth_config):-1;
    int ev=-1,pipefd[2]={-1,-1},err=-1,pin=-1,rc=-1;
    if(cgpin<0||nsfd<0||bin<0||cfg<0||nullfd<0||(auth_config>=3&&auth_cfg<0))goto done;
    ev=ms_control(cgpin,"cgroup.events",O_RDONLY);
    if(ev<0||ms_empty(ev)!=1||ms_memory(cgpin,cgdev,cgid,memory,high,1)||
       ms_limit(cgpin,"pids.max",tasks)||ms_cpu(cgpin,cgdev,cgid,weight,quota,period,burst,1)||
       ms_cpuset(cgpin,cgdev,cgid,cpus,1)||ms_empty(ev)!=1||ms_config(cfg,uid,gid)||
       (auth_cfg>=0&&ms_config(auth_cfg,uid,gid))||
       pipe2(pipefd,O_CLOEXEC|O_NONBLOCK)||(err=ms_dup(pipefd[1]))<0)goto done;
    pid_t parent=getpid();
    struct clone_args args={.flags=CLONE_PIDFD|CLONE_INTO_CGROUP,
      .pidfd=(uint64_t)(uintptr_t)&pin,.exit_signal=SIGCHLD,.cgroup=(uint64_t)cgpin};
    long child=syscall(SYS_clone3,&args,sizeof args);
    if(child<0)goto done;
    if(!child) {
        int bin_fd=auth_cfg>=0?5:4;
        int err_fd=auth_cfg>=0?6:5;
        unsigned close_from=auth_cfg>=0?7U:6U;
        if(prctl(PR_SET_PDEATHSIG,SIGKILL,0,0,0)||getppid()!=parent||
           (!host_dns&&setns(nsfd,CLONE_NEWNET))||setsid()<0||chdir("/")||
           dup2(nullfd,0)!=0||dup2(nullfd,1)!=1||dup2(nullfd,2)!=2||
           dup3(cfg,3,0)!=3||
           (auth_cfg>=0&&dup3(auth_cfg,4,0)!=4)||
           dup3(bin,bin_fd,O_CLOEXEC)!=bin_fd||
           dup3(err,err_fd,O_CLOEXEC)!=err_fd)
            ms_child_fail(err);
        if(ms_child_affinity(affinity)||syscall(SYS_close_range,close_from,~0U,0))ms_child_fail(err_fd);
        struct rlimit zero={0,0};
        if(setrlimit(RLIMIT_CORE,&zero)||ms_nofile_limit(nofile)||
           ms_creds(uid,gid,caps)||prctl(PR_SET_DUMPABLE,0,0,0,0)||
           ms_service_profile(profile)||prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0)||
           ms_install_engine_filter(caps)||
           prctl(PR_SET_PDEATHSIG,SIGKILL,0,0,0)||getppid()!=parent)ms_child_fail(err_fd);
        sigset_t empty;struct sigaction d={.sa_handler=SIG_DFL};
        if(sigemptyset(&empty)||sigemptyset(&d.sa_mask))ms_child_fail(err_fd);
        const int reset[]={SIGINT,SIGTERM,SIGHUP,SIGPIPE,SIGCHLD,SIGQUIT};
        for(unsigned i=0;i<sizeof reset/sizeof reset[0];++i)
            if(sigaction(reset[i],&d,NULL))ms_child_fail(err_fd);
        if(sigprocmask(SIG_SETMASK,&empty,NULL))ms_child_fail(err_fd);
        char *const env[]={"PATH=/usr/bin:/bin","LANG=C","LC_ALL=C",NULL};
        syscall(SYS_execveat,bin_fd,"",argv,env,AT_EMPTY_PATH);
        ms_child_fail(err_fd);
    }
    /* CLONE_PIDFD is atomic with creation. Transfer every handle before
     * returning; no fallible post-clone action can lose the child receipt. */
    *pidfd=pin;pin=-1;*events=ev;ev=-1;*status=pipefd[0];pipefd[0]=-1;
    *owner=cgpin;cgpin=-1;*pid=(uint32_t)child;rc=0;
done:
    {int all[]={cgpin,nsfd,bin,cfg,auth_cfg,nullfd,ev,pipefd[0],pipefd[1],err,pin};
     for(unsigned i=0;i<sizeof all/sizeof all[0];++i)if(all[i]>=0)close(all[i]);}
    return rc;
}
/* No numeric PID migration is permitted. The root owner atomically
 * creates the unprivileged supervisor in the already-fenced leaf.
 * The outer user-session process remains the lifecycle client.
 * A sealed plan, private control channel and three standard streams
 * are the only passed descriptors; no namespace/cgroup/INET socket FD. */
static int ms_launch_stream(int fd) {
    struct stat s;
    if(fd<3||fstat(fd,&s))return 0;
    if(S_ISSOCK(s.st_mode)) {
        int domain=0;socklen_t n=sizeof domain;
        return !getsockopt(fd,SOL_SOCKET,SO_DOMAIN,&domain,&n)&&n==sizeof domain&&domain==AF_UNIX;
    }
    /* A TUN, GPU or arbitrary device descriptor is not a standard stream.
     * Only the ordinary terminal or /dev/null may cross this boundary. */
    if(S_ISCHR(s.st_mode))return (major(s.st_rdev)==1&&minor(s.st_rdev)==3)||isatty(fd);
    return S_ISREG(s.st_mode)||S_ISFIFO(s.st_mode);
}
static int ms_launch_plan(int fd,uint32_t uid) {
    struct stat s;
    const int needed=F_SEAL_SEAL|F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_WRITE;
    if(fd<3||fstat(fd,&s)||!S_ISREG(s.st_mode)||s.st_uid!=uid||s.st_nlink!=0||
       s.st_size<1||s.st_size>1048576)return 0;
    int seals=fcntl(fd,F_GET_SEALS);
    return seals>=0&&(seals&needed)==needed;
}
/* The dedicated storage lock must be the current, exclusive open file
 * description for the authenticated account's mounted torrent profile.
 * The broker derives the path from the UID; no caller path is accepted. */
static int ms_torrent_storage_lock(int fd,uint32_t uid) {
    if(fd<3||!uid)return 0;
    struct passwd entry,*found=NULL;char pwbuf[16384],relative[512];
    if(getpwuid_r((uid_t)uid,&entry,pwbuf,sizeof pwbuf,&found)||!found||
       entry.pw_uid!=(uid_t)uid||!entry.pw_name||!*entry.pw_name)return 0;
    const char *name=entry.pw_name;
    if(strlen(name)>128||!((*name>='a'&&*name<='z')||*name=='_'))return 0;
    for(const char *q=name;*q;++q)
        if(!((*q>='a'&&*q<='z')||(*q>='0'&&*q<='9')||*q=='_'||*q=='-'))return 0;
    int n=snprintf(relative,sizeof relative,"media/%s/bittorrent",name);
    if(n<=0||(size_t)n>=sizeof relative)return 0;
    struct stat s,rootst,mountst,profst,opened,current;
    int flags=fcntl(fd,F_GETFL);
    if(flags<0||(flags&O_ACCMODE)!=O_RDWR||fstat(fd,&s)||!S_ISREG(s.st_mode)||
       s.st_uid!=(uid_t)uid||s.st_nlink!=1||(s.st_mode&07777)!=0600)return 0;
    struct open_how how={.flags=O_PATH|O_DIRECTORY|O_CLOEXEC,
        .resolve=RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS};
    int run=(int)syscall(SYS_openat2,AT_FDCWD,"__INSTALLER_PATH_DIR_RUN__",&how,sizeof how);
    int storage=-1,profile=-1,independent=-1,ok=0;
    if(run<0||fstat(run,&rootst))goto done;
    how.flags=O_RDONLY|O_DIRECTORY|O_CLOEXEC;
    how.resolve|=RESOLVE_BENEATH;
    storage=(int)syscall(SYS_openat2,run,relative,&how,sizeof how);
    if(storage<0||fstat(storage,&mountst)||mountst.st_dev==rootst.st_dev)goto done;
    how.resolve|=RESOLVE_NO_XDEV;
    profile=(int)syscall(SYS_openat2,storage,".qbittorrent-profile",&how,sizeof how);
    if(profile<0||fstat(profile,&profst)||profst.st_uid!=(uid_t)uid||
       (profst.st_mode&07777)!=0700)goto done;
    how.flags=O_RDWR|O_NONBLOCK|O_CLOEXEC;
    independent=(int)syscall(SYS_openat2,profile,".launcher.lock",&how,sizeof how);
    if(independent<0||fstat(independent,&opened)||opened.st_dev!=s.st_dev||
       opened.st_ino!=s.st_ino)goto done;
    if(flock(independent,LOCK_EX|LOCK_NB)==0)goto done;
    if(errno!=EWOULDBLOCK&&errno!=EAGAIN)goto done;
    if(flock(fd,LOCK_EX|LOCK_NB))goto done;
    if(fstatat(profile,".launcher.lock",&current,AT_SYMLINK_NOFOLLOW)||
       !S_ISREG(current.st_mode)||current.st_uid!=(uid_t)uid||current.st_nlink!=1||
       (current.st_mode&07777)!=0600||current.st_dev!=s.st_dev||current.st_ino!=s.st_ino)goto done;
    ok=1;
done:
    if(independent>=0)close(independent);
    if(profile>=0)close(profile);
    if(storage>=0)close(storage);
    if(run>=0)close(run);
    return ok;
}
static const char *ms_workload_label(int kind) {
    switch(kind) {
    case 0:return "labwc-app";
    case 1:return "labwc-chatgpt";
    case 2:return "labwc-qbittorrent";
    case 3:return "labwc-app"; /* Tor retains the distinct child domains. */
    case 4:return "labwc-webapp-supervisor";
    default:return NULL;
    }
}
static int ms_workload_profile(int kind) {
    const char *label=ms_workload_label(kind);
    if(!label)return -1;
    char value[128];
    int n=snprintf(value,sizeof value,"changeprofile %s",label);
    if(n<=0||(size_t)n>=sizeof value)return -1;
    int fd=open("/proc/self/attr/apparmor/current",O_WRONLY|O_CLOEXEC|O_NOFOLLOW);
    if(fd<0)return -1;
    ssize_t got;do{got=write(fd,value,(size_t)n);}while(got<0&&errno==EINTR);
    int rc=close(fd);
    return got==n&&!rc?0:-1;
}
static int ms_workload_privacy(int cg,uint64_t dev,uint64_t ino,int kind,int apply) {
    if(!ms_workload_label(kind)||!ms_cgroup(cg,dev,ino)||(apply!=0&&apply!=1))return -1;
    /* Tor's original transient user unit has MemorySwapMax=0. The native
     * broker creates a sibling leaf, not a descendant of that unit.
     * Preserve the existing privacy requirement only for that workload.
     * Do not change ordinary workload memory.max/high or swap policy. */
    if(kind==3&&ms_control_text(cg,"memory.swap.max","0\n",apply))return -1;
    return ms_cgroup(cg,dev,ino)?0:-1;
}
static int ms_workload_spawn(int cg,uint64_t cgdev,uint64_t cgid,int executable,int plan,int storage_lock,
                 const int stdio[3],uint32_t uid,uint32_t gid,const uint32_t *groups,size_t n_groups,
                 int kind,const char *generation,unsigned weight,uint64_t quota,unsigned period,uint64_t burst,
                 int *pidfd,int *events,int *status,
                 int *owner,int *channel,uint32_t *pid) {
    if(!pidfd||!events||!status||!owner||!channel||!pid||*pid||*pidfd!=-1||
       *events!=-1||*status!=-1||*owner!=-1||*channel!=-1||!ms_cgroup(cg,cgdev,cgid)||
       !ms_executable(executable)||!ms_launch_plan(plan,uid)||!ms_workload_label(kind)||
       !generation||strlen(generation)!=64||!stdio||!uid||!gid||n_groups>256||
       (kind==2?!ms_torrent_storage_lock(storage_lock,uid):storage_lock!=-1))return -1;
    for(unsigned i=0;i<64;++i)
        if(!((generation[i]>='a'&&generation[i]<='f')||
             (generation[i]>='0'&&generation[i]<='9')))return -1;
    /* Duplicate to high descriptors before clone to avoid aliasing
     * fixed child destinations 0..7. Caller retains original FDs. */
    int cgpin=-1,exe=-1,packet=-1,ev=-1,err=-1,pin=-1,child_channel=-1,lock=-1;
    int stream[3]={-1,-1,-1},pipefd[2]={-1,-1},pair[2]={-1,-1},rc=-1;
    cgpin=fcntl(cg,F_DUPFD_CLOEXEC,8);
    exe=fcntl(executable,F_DUPFD_CLOEXEC,8);
    packet=fcntl(plan,F_DUPFD_CLOEXEC,8);
    if(cgpin<8||exe<8||packet<8)goto done;
    if(kind==2&&(lock=fcntl(storage_lock,F_DUPFD_CLOEXEC,8))<8)goto done;
    for(unsigned i=0;i<3;++i) {
        if(!ms_launch_stream(stdio[i])||(stream[i]=fcntl(stdio[i],F_DUPFD_CLOEXEC,8))<8)goto done;
    }
    ev=ms_control(cgpin,"cgroup.events",O_RDONLY);
    if(ev<0||ms_empty(ev)!=1||ms_cpu(cgpin,cgdev,cgid,weight,quota,period,burst,1)||
       ms_workload_privacy(cgpin,cgdev,cgid,kind,1)||
       ms_empty(ev)!=1||socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC|SOCK_NONBLOCK,0,pair)||
       pipe2(pipefd,O_CLOEXEC|O_NONBLOCK))goto done;
    int passcred=1;
    if(setsockopt(pair[0],SOL_SOCKET,SO_PASSCRED,&passcred,sizeof passcred))goto done;
    child_channel=fcntl(pair[1],F_DUPFD_CLOEXEC,8);
    err=fcntl(pipefd[1],F_DUPFD_CLOEXEC,8);
    if(child_channel<8||err<8)goto done;
    pid_t parent=getpid();
    struct clone_args args={.flags=CLONE_PIDFD|CLONE_INTO_CGROUP,
      .pidfd=(uint64_t)(uintptr_t)&pin,.exit_signal=SIGCHLD,.cgroup=(uint64_t)cgpin};
    long child=syscall(SYS_clone3,&args,sizeof args);
    if(child<0)goto done;
    if(child==0) {
        if(prctl(PR_SET_PDEATHSIG,SIGKILL,0,0,0)||getppid()!=parent||
           chdir("/")||dup2(stream[0],0)!=0||dup2(stream[1],1)!=1||dup2(stream[2],2)!=2||
           dup3(packet,3,0)!=3||dup3(child_channel,4,0)!=4||
           dup3(exe,5,O_CLOEXEC)!=5||dup3(err,6,O_CLOEXEC)!=6)ms_child_fail(err);
        if(kind==2&&dup3(lock,7,0)!=7)ms_child_fail(6);
        if(syscall(SYS_close_range,kind==2?8:7,~0U,0))ms_child_fail(6);
        struct rlimit zero={0,0};
        /* Supervisors transition into narrower *-bwrap / *-dbus-proxy / consent
         * AppArmor domains before Bubblewrap raises PR_SET_NO_NEW_PRIVS on the
         * payload; setting NNP here would make the kernel reject those child
         * transitions with -EPERM. */
        if(setrlimit(RLIMIT_CORE,&zero)||ms_workload_creds(uid,gid,groups,n_groups)||
           prctl(PR_SET_DUMPABLE,0,0,0,0)||prctl(PR_SET_PDEATHSIG,SIGKILL,0,0,0)||
           getppid()!=parent||ms_workload_profile(kind))
            ms_child_fail(6);
        sigset_t empty;struct sigaction d={.sa_handler=SIG_DFL};
        if(sigemptyset(&empty)||sigemptyset(&d.sa_mask))ms_child_fail(6);
        const int reset[]={SIGINT,SIGTERM,SIGHUP,SIGPIPE,SIGCHLD,SIGQUIT};
        for(unsigned i=0;i<sizeof reset/sizeof reset[0];++i)
            if(sigaction(reset[i],&d,NULL))ms_child_fail(6);
        if(sigprocmask(SIG_SETMASK,&empty,NULL))ms_child_fail(6);
        char *const argv[]={"labwc-sandbox-supervisor","--broker-session","3","4",
                            (char *)generation,NULL};
        char *const env[]={"PATH=/usr/bin:/bin","LANG=C","LC_ALL=C",NULL};
        char *const torrent_argv[]={"labwc-qbittorrent","--broker-session","3","4",
                                    (char *)generation,"7",NULL};
        syscall(SYS_execveat,5,"",kind==2?torrent_argv:argv,env,AT_EMPTY_PATH);
        ms_child_fail(6);
    }
    *pidfd=pin;pin=-1;*events=ev;ev=-1;*status=pipefd[0];pipefd[0]=-1;
    *owner=cgpin;cgpin=-1;*channel=pair[0];pair[0]=-1;*pid=(uint32_t)child;rc=0;
done:
    {int all[]={cgpin,exe,packet,ev,err,pin,child_channel,lock,stream[0],stream[1],stream[2],
               pipefd[0],pipefd[1],pair[0],pair[1]};
     for(unsigned i=0;i<sizeof all/sizeof all[0];++i)if(all[i]>=0)close(all[i]);}
    return rc;
}
static int ms_workload_reap(int pidfd,int *status) {
    siginfo_t info={0};
    if(pidfd<3||!status)return -1;
    int rc;
    do{rc=waitid(P_PIDFD,pidfd,&info,WEXITED|WNOHANG);}while(rc<0&&errno==EINTR);
    if(rc)return -1;
    if(!info.si_pid)return 0;
    if(info.si_code==CLD_EXITED)*status=info.si_status;
    else if(info.si_code==CLD_KILLED||info.si_code==CLD_DUMPED)*status=128+info.si_status;
    else return -1;
    return 1;
}
static int ms_exec_status(int fd,int pidfd) {
    unsigned char data;ssize_t n;
    do {n=read(fd,&data,1);}while(n<0&&errno==EINTR);
    if(n<0&&(errno==EAGAIN||errno==EWOULDBLOCK))return 0;
    if(n!=0)return -1;
    struct pollfd p={pidfd,POLLIN,0};
    int ready=poll(&p,1,0);
    return ready==0?1:-1;
}
static int ms_kill(int cg,uint64_t dev,uint64_t ino,int events) {
    if(!ms_cgroup(cg,dev,ino))return -1;
    int empty=ms_empty(events);
    if(empty==1)return 0;
    if(empty<0)return -1;
    int fd=ms_control(cg,"cgroup.kill",O_WRONLY);
    if(fd<0)return -1;
    ssize_t n;do {n=write(fd,"1",1);}while(n<0&&errno==EINTR);
    int saved=close(fd);
    return n==1&&!saved?0:-1;
}
/* Run the whole native readiness sequence in one short-lived, accounted
 * probe cgroup. No exec, shell, caller environment or service descriptor is
 * required. The callback is trusted compiled code with a fork-private copy
 * of the instance context, never a workload-supplied program. */
typedef int (*ms_probe_operation)(void *);
/* Native probe children do not exec an external program. Transition to
 * their restricted profile before invoking the compiled callback. */
static int ms_label_matches(const char *path,const char *label) {
    char value[256],expected[256];
    int n=snprintf(expected,sizeof expected,"%s (enforce)\n",label);
    if(n<=0||(size_t)n>=sizeof expected)return 0;
    int fd=open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    if(fd<0)return 0;
    ssize_t got;do{got=read(fd,value,sizeof value);}while(got<0&&errno==EINTR);
    close(fd);
    return got==n&&!memcmp(value,expected,(size_t)n);
}
static int ms_probe_profile(int host_dns) {
    const char *label=host_dns?"app-veth-dns-probe":"app-veth-proxy-probe";
    char request[128];
    int len=snprintf(request,sizeof request,"changeprofile %s",label);
    if(len<=0||(size_t)len>=sizeof request)return -1;
    int fd=open("/proc/self/attr/current",O_WRONLY|O_CLOEXEC|O_NOFOLLOW);
    if(fd<0)return -1;
    ssize_t n;do{n=write(fd,request,(size_t)len);}while(n<0&&errno==EINTR);
    int saved=close(fd);
    return n==(ssize_t)len&&!saved&&
      ms_label_matches("/proc/self/attr/current",label)?0:-1;
}
/* Run only inside the already fenced, single-task DNS probe cgroup.
 * Exercise actual descriptor receipt, not merely BPF load/attach success.
 * One queued byte and one fd per message; no external traffic, path,
 * peer process, listening socket or additional worker. */
static int ms_test_right(int tx,int rx,int fd,int allowed) {
    union { struct cmsghdr align; unsigned char data[CMSG_SPACE(sizeof(int))]; } out,in;
    memset(&out,0,sizeof out);memset(&in,0,sizeof in);
    unsigned char byte=0xa7,received=0;
    struct iovec vec={&byte,1};
    struct msghdr msg={.msg_iov=&vec,.msg_iovlen=1,
      .msg_control=out.data,.msg_controllen=sizeof out.data};
    struct cmsghdr *c=CMSG_FIRSTHDR(&msg);
    if(!c)return -1;
    c->cmsg_level=SOL_SOCKET;c->cmsg_type=SCM_RIGHTS;c->cmsg_len=CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(c),&fd,sizeof fd);
    if(sendmsg(tx,&msg,MSG_DONTWAIT|MSG_NOSIGNAL)!=1)return -1;
    vec.iov_base=&received;
    memset(&msg,0,sizeof msg);
    msg.msg_iov=&vec;msg.msg_iovlen=1;
    msg.msg_control=in.data;msg.msg_controllen=sizeof in.data;
    ssize_t n=recvmsg(rx,&msg,MSG_DONTWAIT|MSG_CMSG_CLOEXEC);
    int count=0,exact=0,valid=1;
    for(c=CMSG_FIRSTHDR(&msg);n>=0&&c;c=CMSG_NXTHDR(&msg,c)) {
        if(c->cmsg_level!=SOL_SOCKET||c->cmsg_type!=SCM_RIGHTS||
           c->cmsg_len<CMSG_LEN(0)||c->cmsg_len>CMSG_LEN(sizeof(int))||
           (c->cmsg_len-CMSG_LEN(0))%sizeof(int)){valid=0;break;}
        size_t fds=(c->cmsg_len-CMSG_LEN(0))/sizeof(int);
        for(size_t i=0;i<fds;++i) {
            int copy=-1;memcpy(&copy,CMSG_DATA(c)+i*sizeof(int),sizeof copy);
            struct stat a,b;
            if(copy>=3) {
                int flags=fcntl(copy,F_GETFD);
                exact=flags>=0&&(flags&FD_CLOEXEC)&&!fstat(fd,&a)&&!fstat(copy,&b)&&
                    a.st_dev==b.st_dev&&a.st_ino==b.st_ino&&a.st_mode==b.st_mode;
                if(close(copy))valid=0;
            } else valid=0;
            ++count;
        }
    }
    if(n!=1||received!=byte||!valid||(msg.msg_flags&MSG_TRUNC))return -1;
    if(allowed)return count==1&&exact&&!(msg.msg_flags&MSG_CTRUNC)?0:-1;
    /* Linux SCM_RIGHTS reports a refused file_receive as truncated
     * ancillary data. Success without the expected refusal is a fault. */
    return count==0&&(msg.msg_flags&MSG_CTRUNC)?0:-1;
}
static int ms_qualify_descriptor_receipt(void) {
    int pair[2]={-1,-1},inet=-1,rc=-1;
    if(socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC|SOCK_NONBLOCK,0,pair))goto done;
    /* The existing /dev/null stdio and an anonymous Unix socket must
     * remain transferable. Both TCP and UDP Internet sockets must not. */
    if(ms_test_right(pair[0],pair[1],0,1)||ms_test_right(pair[0],pair[1],pair[0],1))goto done;
    inet=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,IPPROTO_TCP);
    if(inet<0||ms_test_right(pair[0],pair[1],inet,0))goto done;
    if(close(inet)){inet=-1;goto done;}
    inet=socket(AF_INET,SOCK_DGRAM|SOCK_CLOEXEC,IPPROTO_UDP);
    if(inet<0||ms_test_right(pair[0],pair[1],inet,0))goto done;
    rc=0;
done:
    if(inet>=0)close(inet);
    if(pair[0]>=0)close(pair[0]);
    if(pair[1]>=0)close(pair[1]);
    return rc;
}
static int ms_probe_spawn(int cg,uint64_t cgdev,uint64_t cgid,
                          int ns,uint64_t nsdev,uint64_t nsino,int sink,
                          uint32_t uid,uint32_t gid,unsigned nofile,
                          uint64_t memory,uint64_t high,unsigned tasks,unsigned weight,uint64_t quota,
                          unsigned period,uint64_t burst,int host_dns,int notify,int ack,
                          ms_probe_operation operation,void *context,int *pidfd,int *events,int *owner) {
    if(!operation||!context||!pidfd||!events||!owner||
       *pidfd!=-1||*events!=-1||*owner!=-1||
       !ms_cgroup(cg,cgdev,cgid)||!ms_pin(ns,nsdev,nsino,NSFS_MAGIC,S_IFREG)||
       ioctl(ns,NS_GET_NSTYPE,0)!=CLONE_NEWNET||!ms_null(sink)||
       !uid||!gid||nofile<8||nofile>65536||!memory||tasks!=1||
       fcntl(0,F_GETFD)<0||fcntl(1,F_GETFD)<0||fcntl(2,F_GETFD)<0)return -1;
    struct stat current;
    if((host_dns!=0&&host_dns!=1)||stat("/proc/self/ns/net",&current)||
       (((uint64_t)current.st_dev==nsdev&&(uint64_t)current.st_ino==nsino)!=host_dns))return -1;
    /* Only the trusted private startup owner lends the two eventfds.
     * Preserve no caller descriptor in a host DNS probe. Duplicate above
     * the fixed child slots before replacing them, even on sparse FD tables. */
    if(host_dns?(notify!=-1||ack!=-1):(notify<3||ack<3||notify==ack))return -1;
    int cgpin=ms_dup(cg),nsfd=ms_dup(ns),nullfd=ms_dup(sink);
    int ev=-1,pin=-1,rc=-1,request=-1,response=-1;
    if(cgpin<0||nsfd<0||nullfd<0)goto done;
    if(!host_dns){
        request=fcntl(notify,F_DUPFD_CLOEXEC,5);
        response=fcntl(ack,F_DUPFD_CLOEXEC,5);
        if(request<0||response<0)goto done;
    }
    ev=ms_control(cgpin,"cgroup.events",O_RDONLY);
    if(ev<0||ms_empty(ev)!=1||ms_memory(cgpin,cgdev,cgid,memory,high,1)||
       ms_limit(cgpin,"pids.max",tasks)||ms_cpu(cgpin,cgdev,cgid,weight,quota,period,burst,1)||
       ms_empty(ev)!=1)goto done;
    pid_t parent=getpid();
    struct clone_args args={.flags=CLONE_PIDFD|CLONE_INTO_CGROUP,
      .pidfd=(uint64_t)(uintptr_t)&pin,.exit_signal=SIGCHLD,.cgroup=(uint64_t)cgpin};
    long child=syscall(SYS_clone3,&args,sizeof args);
    if(child<0)goto done;
    if(!child) {
        if(prctl(PR_SET_PDEATHSIG,SIGKILL,0,0,0)||getppid()!=parent||
           (!host_dns&&setns(nsfd,CLONE_NEWNET))||setsid()<0||chdir("/")||
           dup2(nullfd,0)!=0||dup2(nullfd,1)!=1||dup2(nullfd,2)!=2)_exit(125);
        if(!host_dns&&(dup2(request,3)!=3||dup2(response,4)!=4))_exit(125);
        if(syscall(SYS_close_range,host_dns?3:5,~0U,0))_exit(125);
        struct rlimit zero={0,0};
        if(setrlimit(RLIMIT_CORE,&zero)||ms_nofile_limit(nofile)||
           ms_creds(uid,gid,0)||prctl(PR_SET_DUMPABLE,0,0,0,0)||
           ms_probe_profile(host_dns)||prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0)||
           prctl(PR_SET_PDEATHSIG,SIGKILL,0,0,0)||getppid()!=parent)_exit(125);
        _exit(operation(context)==0?0:1);
    }
    *pidfd=pin;pin=-1;*events=ev;ev=-1;*owner=cgpin;cgpin=-1;rc=0;
done:
    {int all[]={cgpin,nsfd,nullfd,ev,pin,request,response};
     for(unsigned i=0;i<sizeof all/sizeof all[0];++i)if(all[i]>=0)close(all[i]);}
    return rc;
}
static int ms_reap(int pidfd,int *passed) {
    siginfo_t info={0};
    int rc;do {rc=waitid(P_PIDFD,(id_t)pidfd,&info,WEXITED|WNOHANG);}while(rc&&errno==EINTR);
    if(rc)return -1; /* ECHILD is not a successful retirement receipt. */
    if(!info.si_pid)return 0;
    if(passed)*passed=info.si_code==CLD_EXITED&&info.si_status==0;
    return 1;
}
static int ms_alive(int fd) {
    if(fd<3)return 0;
    struct pollfd p={fd,POLLIN,0};
    int r=poll(&p,1,0);
    return r==0?1:0;
}
/* Read only, with the original pidfd alive on both sides. A process
 * which exits or changes its own FD ceiling does not retain readiness. */
static int ms_service_nofile(int pidfd,uint32_t pid,unsigned nofile) {
    struct rlimit limit;
    return pid>1&&nofile>=8&&nofile<=65536&&ms_alive(pidfd)&&
      !prlimit((pid_t)pid,RLIMIT_NOFILE,NULL,&limit)&&
      limit.rlim_cur==(rlim_t)nofile&&limit.rlim_max==(rlim_t)nofile&&ms_alive(pidfd);
}
static int ms_service_label(int pidfd,uint32_t pid,const char *label) {
    if(pid<=1||!label||!ms_alive(pidfd))return 0;
    char path[80];int n=snprintf(path,sizeof path,"/proc/%u/attr/current",pid);
    return n>0&&(size_t)n<sizeof path&&ms_label_matches(path,label)&&ms_alive(pidfd);
}
static int ms_workload_exec_current(int pidfd,uint32_t pid,const char *label,
                                    uint64_t dev,uint64_t ino) {
    if(!ino||!ms_service_label(pidfd,pid,label))return 0;
    char path[80];struct stat actual;
    int n=snprintf(path,sizeof path,"/proc/%" PRIu32 "/exe",pid);
    return n>0&&(size_t)n<sizeof path&&!stat(path,&actual)&&S_ISREG(actual.st_mode)&&
      (uint64_t)actual.st_dev==dev&&(uint64_t)actual.st_ino==ino&&
      ms_service_label(pidfd,pid,label);
}
/* Exec ACK is not sufficient to bind the live process to the selected
 * vendor inode and private network namespace. A pidfd plus exact
 * single-process cgroup inventory prevents PID reuse or foreign
 * process adoption. No process enumeration outside this leaf. */
static int ms_private_service_current(int cg,uint64_t dev,uint64_t ino,int pidfd,uint32_t pid,
                                       uint64_t execdev,uint64_t execino,
                                       uint64_t nsdev,uint64_t nsino) {
    if(pid<=1||!execino||!nsino||!ms_alive(pidfd)||!ms_cgroup(cg,dev,ino))return 0;
    char leader[32],exe[80],net[80];struct stat es,ns;
    int a=snprintf(leader,sizeof leader,"%" PRIu32 "\n",pid);
    int b=snprintf(exe,sizeof exe,"/proc/%" PRIu32 "/exe",pid);
    int c=snprintf(net,sizeof net,"/proc/%" PRIu32 "/ns/net",pid);
    return a>0&&(size_t)a<sizeof leader&&b>0&&(size_t)b<sizeof exe&&
        c>0&&(size_t)c<sizeof net&&!ms_control_text(cg,"cgroup.procs",leader,0)&&
        !stat(exe,&es)&&S_ISREG(es.st_mode)&&(uint64_t)es.st_dev==execdev&&
        (uint64_t)es.st_ino==execino&&!stat(net,&ns)&&
        (uint64_t)ns.st_dev==nsdev&&(uint64_t)ns.st_ino==nsino&&
        ms_cgroup(cg,dev,ino)&&ms_alive(pidfd);
}
/* HEV TPROXY's configured worker count includes the leader (worker 0).
 * Check the actual single-process leaf, not pids.max, CPU allocation, or
 * exec completion. No system-wide process scan or periodic monitoring.
 * A short population is pending only during bounded startup; an excess
 * population, foreign process or unreadable receipt is always failure. */
static int ms_count_parse(const char *text,size_t n,unsigned *count) {
    if(!text||!count||n<2||n>6||text[n-1]!='\n'||
       (n>2&&text[0]=='0'))return -1;
    unsigned value=0;
    for(size_t i=0;i<n-1;++i) {
        if(text[i]<'0'||text[i]>'9')return -1;
        value=value*10U+(unsigned)(text[i]-'0');
    }
    if(value>65535)return -1;
    *count=value;return 0;
}
static int64_t ms_socket_now(void);
static int ms_worker_before(int64_t deadline) {
    int64_t now=ms_socket_now();
    return now>=0&&now<deadline;
}
/* Linux tun_chr_show_fdinfo supplies the actual attached interface name.
 * Observe only the selected leader's bounded descriptor inventory. Do not
 * duplicate the TUN file, open /dev/net/tun, or extend its lifetime. */
static int ms_tun_fdinfo(const char *text,size_t n,const char *name) {
    if(!text||!n||!name||!*name||strlen(name)>=IFNAMSIZ||text[n-1]!='\n')return -1;
    size_t off=0;int found=0,result=-1;
    while(off<n) {
        const char *end=memchr(text+off,'\n',n-off);
        if(!end)return -1;
        size_t len=(size_t)(end-(text+off));
        if(len>=4&&!memcmp(text+off,"iff:",4)) {
            if(found++||len<5||text[off+4]!='\t')return -1;
            size_t size=len-5;
            if(!size)result=0;
            else if(size==strlen(name)&&!memcmp(text+off+5,name,size))result=1;
            else return -1;
        }
        off+=len+1;
    }
    return found==1?result:-1;
}
static int ms_tun_fdinfo_test(void) {
    const char valid[]="pos:\t0\nflags:\t02\niff:\tmn-tun0\n";
    const char empty[]="pos:\t0\niff:\t\n";
    const char wrong[]="iff:\tmn-tun1\n";
    const char duplicate[]="iff:\tmn-tun0\niff:\tmn-tun0\n";
    const char truncated[]="iff:\tmn-tun0";
    return ms_tun_fdinfo(valid,sizeof valid-1,"mn-tun0")==1&&
        ms_tun_fdinfo(empty,sizeof empty-1,"mn-tun0")==0&&
        ms_tun_fdinfo(wrong,sizeof wrong-1,"mn-tun0")==-1&&
        ms_tun_fdinfo(duplicate,sizeof duplicate-1,"mn-tun0")==-1&&
        ms_tun_fdinfo(truncated,sizeof truncated-1,"mn-tun0")==-1;
}
static int ms_tun_owner_current(int cg,uint64_t dev,uint64_t ino,int pidfd,uint32_t pid,
                               int ns,uint64_t nsdev,uint64_t nsino) {
    if(pid<=1||!ms_alive(pidfd)||!ms_cgroup(cg,dev,ino)||
       !ms_pin(ns,nsdev,nsino,NSFS_MAGIC,S_IFREG))return 0;
    char leader[32],path[80];struct stat live;
    int a=snprintf(leader,sizeof leader,"%" PRIu32 "\n",pid);
    int b=snprintf(path,sizeof path,"/proc/%" PRIu32 "/ns/net",pid);
    return a>0&&(size_t)a<sizeof leader&&b>0&&(size_t)b<sizeof path&&
        !ms_control_text(cg,"cgroup.procs",leader,0)&&!stat(path,&live)&&
        (uint64_t)live.st_dev==nsdev&&(uint64_t)live.st_ino==nsino&&ms_alive(pidfd);
}
static int ms_tun_queue_scan(uint32_t pid,unsigned nofile,const char *name,
                             int multi_queue,int *descriptor,int *queue_count,int64_t deadline) {
    char path[96],target[128];
    int n=snprintf(path,sizeof path,"/proc/%" PRIu32 "/fdinfo",pid);
    if(n<=0||(size_t)n>=sizeof path||!descriptor||!ms_worker_before(deadline))return -1;
    int fd=open(path,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(fd<0)return -1;
    struct statfs fs;
    if(fstatfs(fd,&fs)||fs.f_type!=PROC_SUPER_MAGIC){close(fd);return -1;}
    DIR *directory=fdopendir(fd);
    if(!directory){close(fd);return -1;}
    int rc=-1,matched=0,attached_count=0;unsigned rows=0;*descriptor=0;*queue_count=0;
    const int max_queues=multi_queue?64:1;
    for(;;) {
        if(!ms_worker_before(deadline))break;
        errno=0;struct dirent *entry=readdir(directory);
        if(!entry) {if(!errno)rc=(attached_count>0&&attached_count==matched)?1:0;break;}
        const char *number=entry->d_name;
        if(!strcmp(number,".")||!strcmp(number,".."))continue;
        if(++rows>nofile)break;
        unsigned value=0,digits=0;
        for(;number[digits];++digits) {
            if(digits>=5||number[digits]<'0'||number[digits]>'9'||
               (digits==0&&number[digits]=='0'&&number[1]))goto done;
            value=value*10U+(unsigned)(number[digits]-'0');
        }
        if(!digits||value>=nofile)goto done;
        n=snprintf(target,sizeof target,"/proc/%" PRIu32 "/fd/%s",pid,number);
        if(n<=0||(size_t)n>=sizeof target)goto done;
        struct stat before,after;
        /* Unrelated session sockets may close during the inventory.
         * Never interpret a vanished observed TUN as a qualified queue. */
        if(stat(target,&before)){if(errno==ENOENT)continue;goto done;}
        if(!S_ISCHR(before.st_mode)||major(before.st_rdev)!=10||minor(before.st_rdev)!=200)continue;
        if(value<3||matched>=max_queues)goto done;
        matched++;
        int info=openat(dirfd(directory),number,O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
        if(info<0)goto done;
        char data[512];size_t used=0;int complete=0;
        while(used<sizeof data&&ms_worker_before(deadline)) {
            ssize_t got=read(info,data+used,sizeof data-used);
            if(got<0&&errno==EINTR)continue;
            if(got<0)break;
            if(!got){complete=1;break;}
            used+=(size_t)got;
        }
        int closed=close(info);
        if(!complete||closed||stat(target,&after)||before.st_dev!=after.st_dev||
           before.st_ino!=after.st_ino||before.st_rdev!=after.st_rdev||
           before.st_mode!=after.st_mode)goto done;
        int attached=ms_tun_fdinfo(data,used,name);
        if(attached<0)goto done;
        if(attached) {
            attached_count++;
            if(*descriptor==0||(int)value<*descriptor)*descriptor=(int)value;
        }
    }
    *queue_count=attached_count;
done:
    if(closedir(directory))return -1;
    return rc;
}
static int ms_tun_queue(int cg,uint64_t dev,uint64_t ino,int pidfd,uint32_t pid,
                        int ns,uint64_t nsdev,uint64_t nsino,unsigned nofile,
                        const char *name,int multi_queue,int *descriptor,int64_t deadline) {
    if(!descriptor||!name||!*name||strlen(name)>=IFNAMSIZ||nofile<8||nofile>65536||
       !ms_worker_before(deadline)||!ms_tun_owner_current(cg,dev,ino,pidfd,pid,ns,nsdev,nsino))return -1;
    int first=0,second=0,q1=0,q2=0;
    int a=ms_tun_queue_scan(pid,nofile,name,multi_queue,&first,&q1,deadline);
    if(a<0)return -1;
    int b=ms_tun_queue_scan(pid,nofile,name,multi_queue,&second,&q2,deadline);
    if(a!=b||first!=second||q1!=q2||!ms_worker_before(deadline)||
       !ms_tun_owner_current(cg,dev,ino,pidfd,pid,ns,nsdev,nsino))return -1;
    if(a==1) {
        if(first<3||q1<1||(*descriptor&&*descriptor!=first))return -1;
        *descriptor=first;
    } else if(*descriptor)return -1;
    return a;
}
static int ms_tid_order(const void *a,const void *b) {
    uint32_t x=*(const uint32_t *)a,y=*(const uint32_t *)b;
    return x<y?-1:x>y?1:0;
}
static int ms_thread_ids(const char *text,size_t n,uint32_t *ids,unsigned expected) {
    if(!text||!ids||!expected||expected>65535||!n||text[n-1]!='\n')return -1;
    unsigned count=0;uint64_t tid=0;unsigned digits=0;
    for(size_t i=0;i<n;++i) {
        unsigned char ch=text[i];
        if(ch=='\n'){
            if(!digits||tid<=1||count==expected)return -1;
            ids[count++]=(uint32_t)tid;tid=0;digits=0;continue;
        }
        if(ch<'0'||ch>'9'||(!digits&&ch=='0')||digits==10)return -1;
        tid=tid*10+(unsigned)(ch-'0');++digits;
        if(tid>INT32_MAX)return -1;
    }
    if(count!=expected||digits)return -1;
    qsort(ids,count,sizeof *ids,ms_tid_order);
    for(unsigned i=1;i<count;++i)if(ids[i-1]==ids[i])return -1;
    return 0;
}
/* Recover a private namespace only through a process in an exact
 * journalled, nondelegated service leaf. PID reuse, migration, a changed
 * namespace, a truncated membership list or an inaccessible proc entry
 * never becomes proof of namespace absence. No system-wide PID scan. */
static int ms_recovery_member(uint32_t pid,const char *expected) {
    char path[80],text[4096];
    int n=snprintf(path,sizeof path,"/proc/%" PRIu32 "/cgroup",pid);
    if(n<=0||(size_t)n>=sizeof path)return 0;
    int fd=open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
    if(fd<0)return 0;
    struct statfs fs;
    ssize_t got=-1;
    if(!fstatfs(fd,&fs)&&fs.f_type==PROC_SUPER_MAGIC)
        do{got=read(fd,text,sizeof text);}while(got<0&&errno==EINTR);
    char extra;
    ssize_t tail=-1;
    if(got>=0)do{tail=read(fd,&extra,1);}while(tail<0&&errno==EINTR);
    int rc=close(fd);
    size_t size=strlen(expected);
    return !rc&&tail==0&&got==(ssize_t)size&&!memcmp(text,expected,size);
}
static int ms_recover_namespace(int cg,uint64_t dev,uint64_t ino,
                                uint64_t nsdev,uint64_t nsino,int64_t deadline) {
    if(!nsino||!ms_worker_before(deadline)||!ms_cgroup(cg,dev,ino))return -1;
    char relative[4096],expected[4096],procs[32768];
    if(ms_cgroup_path(cg,dev,ino,relative,sizeof relative)<=0)return -1;
    int n=snprintf(expected,sizeof expected,"0::/%s\n",relative);
    if(n<=0||(size_t)n>=sizeof expected)return -1;
    n=ms_read_control(cg,"cgroup.procs",procs,sizeof procs);
    if(n<=0||!ms_worker_before(deadline))return -1;
    unsigned count=0;
    for(int i=0;i<n;++i)if(procs[i]=='\n')++count;
    if(!count||count>32768U/2U)return -1;
    uint32_t *ids=calloc(count,sizeof *ids);
    if(!ids)return -1;
    int result=-1;
    if(ms_thread_ids(procs,(size_t)n,ids,count))goto done;
    for(unsigned i=0;i<count&&ms_worker_before(deadline);++i) {
        uint32_t pid=ids[i];
        int pin=(int)syscall(SYS_pidfd_open,(pid_t)pid,0);
        if(pin<3){if(pin>=0)close(pin);continue;}
        char path[80];
        int len=snprintf(path,sizeof path,"/proc/%" PRIu32 "/ns/net",pid);
        int ns=-1;
        if(len>0&&(size_t)len<sizeof path&&ms_alive(pin)&&ms_recovery_member(pid,expected))
            ns=open(path,O_RDONLY|O_CLOEXEC);
        struct stat observed;
        if(ns>=3&&ms_pin(ns,nsdev,nsino,NSFS_MAGIC,S_IFREG)&&
           ioctl(ns,NS_GET_NSTYPE,0)==CLONE_NEWNET&&
           ms_recovery_member(pid,expected)&&!stat(path,&observed)&&
           (uint64_t)observed.st_dev==nsdev&&(uint64_t)observed.st_ino==nsino&&
           ms_alive(pin)&&ms_cgroup(cg,dev,ino)&&ms_worker_before(deadline)) {
            char current[4096];
            if(ms_cgroup_path(cg,dev,ino,current,sizeof current)>0&&!strcmp(current,relative)){
                result=ns;ns=-1;
            }
        }
        if(ns>=0)close(ns);
        close(pin);
        if(result>=3)break;
    }
done:free(ids);return result;
}
static int ms_read_thread_ids(int cg,uint32_t *ids,unsigned expected,int64_t deadline) {
    if(!expected||expected>65535U||!ids)return -1;
    size_t cap=(size_t)expected*11U+1U,used=0;
    if(cap>1048576U)return -1;
    char *text=malloc(cap);if(!text)return -1;
    int fd=ms_control(cg,"cgroup.threads",O_RDONLY),rc=-1;
    if(fd<0)goto done;
    while(used<cap&&ms_worker_before(deadline)) {
        ssize_t got=read(fd,text+used,cap-used);
        if(got<0&&errno==EINTR)continue;
        if(got<0)break;
        if(!got){rc=ms_thread_ids(text,used,ids,expected);break;}
        used+=(size_t)got;
    }
    if(close(fd))rc=-1;
done:free(text);return rc;
}
static int ms_mask_subset(const uint32_t *wanted,const uint32_t *actual,uint32_t *combined) {
    unsigned any=0;
    for(unsigned i=0;i<MS_CPU_WORDS;++i){
        if(actual[i]&~wanted[i])return 0;
        any|=actual[i];combined[i]|=actual[i];
    }
    return any!=0;
}
static int ms_worker_affinity(int cg,uint32_t leader,unsigned expected,const uint32_t *wanted,int64_t deadline) {
    if(!expected||expected>65535U||!wanted||!ms_worker_before(deadline))return -1;
    unsigned slots=0;
    for(unsigned i=0;i<MS_CPU_WORDS;++i)slots+=(unsigned)__builtin_popcount(wanted[i]);
    if(slots!=expected)return -1;
    uint32_t *before=calloc(expected,sizeof *before),*after=calloc(expected,sizeof *after);
    int rc=-1,found=0;
    uint32_t actual[MS_CPU_WORDS],combined[MS_CPU_WORDS]={0};
    if(!before||!after||ms_read_thread_ids(cg,before,expected,deadline))goto done;
    for(unsigned i=0;i<expected;++i) {
        if(!ms_worker_before(deadline))goto done;
        found|=before[i]==leader;memset(actual,0,sizeof actual);
        long n=syscall(SYS_sched_getaffinity,(pid_t)before[i],sizeof actual,actual);
        if(n<=0||n>(long)sizeof actual||!ms_mask_subset(wanted,actual,combined))goto done;
    }
    if(!found||memcmp(combined,wanted,sizeof combined)||
       ms_read_thread_ids(cg,after,expected,deadline)||
       memcmp(before,after,(size_t)expected*sizeof *before)||!ms_worker_before(deadline))goto done;
    rc=0;
done:free(before);free(after);return rc;
}
static int ms_worker_population(int cg,uint64_t dev,uint64_t ino,int pidfd,
                                uint32_t pid,unsigned expected,const uint32_t *wanted,int64_t deadline) {
    if(!expected||expected>65535||pid<=1||!wanted||!ms_worker_before(deadline)||
       !ms_cgroup(cg,dev,ino)||!ms_alive(pidfd))return -1;
    char leader[32],buf[16];
    int n=snprintf(leader,sizeof leader,"%" PRIu32 "\n",pid);
    if(n<=0||(size_t)n>=sizeof leader||
       ms_control_text(cg,"cgroup.procs",leader,0))return -1;
    int fd=ms_control(cg,"pids.current",O_RDONLY);if(fd<0)return -1;
    ssize_t got=pread(fd,buf,sizeof buf,0);
    int rc=close(fd);
    unsigned count=0;
    if(got<0||rc||ms_count_parse(buf,(size_t)got,&count)||
       !count||count>expected||
       ms_control_text(cg,"cgroup.procs",leader,0)||
       !ms_cgroup(cg,dev,ino)||!ms_alive(pidfd))return -1;
    if(count!=expected)return 0;
    if(ms_worker_affinity(cg,pid,expected,wanted,deadline)||
       ms_control_text(cg,"cgroup.procs",leader,0)||
       !ms_cgroup(cg,dev,ino)||!ms_alive(pidfd))return -1;
    return 1;
}
static int ms_worker_test(void) {
    unsigned n=0;
    uint32_t tids[3]={0},wanted[MS_CPU_WORDS]={0},actual[MS_CPU_WORDS]={0},combined[MS_CPU_WORDS]={0};
    if(ms_thread_ids("9\n3\n7\n",6,tids,3)||tids[0]!=3||tids[1]!=7||tids[2]!=9||
       !ms_thread_ids("9\n3\n3\n",6,tids,3)||!ms_thread_ids("9\n3\n",4,tids,3)||
       !ms_thread_ids("2147483648\n3\n7\n",15,tids,3))return 0;
    wanted[0]=1;wanted[2]=2;actual[2]=2;
    if(!ms_mask_subset(wanted,actual,combined)||combined[2]!=2)return 0;
    actual[0]=2;if(ms_mask_subset(wanted,actual,combined))return 0;
    return !ms_count_parse("4\n",2,&n)&&n==4&&
        !ms_count_parse("65535\n",6,&n)&&n==65535&&
        ms_count_parse("04\n",3,&n)&&ms_count_parse("65536\n",6,&n)&&
        ms_count_parse("4\n5\n",4,&n)&&ms_count_parse("4",1,&n);
}
/* Socket ownership evidence in the caller's already authenticated netns.
 * Only one exact native-family listener qualifies. A conflicting wildcard,
 * mapped IPv6 socket, wrong UID/cgroup, ambiguous reuseport group, truncated
 * dump or changed cookie is a denial, not absence. Never mutate a socket. */
static int64_t ms_socket_now(void) {
    struct timespec t;
    if(clock_gettime(CLOCK_MONOTONIC,&t))return -1;
    return (int64_t)t.tv_sec*1000+t.tv_nsec/1000000;
}
/* A serial admission may lend its existing independent-owner wait
 * contract to this read-only diagnostic adapter. Neither the service
 * owner nor a forked probe gains authority to consume those events. */
static int (*ms_admission_wait)(int fd,int64_t deadline);
static pid_t ms_admission_pid;
void mn_service_set_admission_wait(int (*wait)(int,int64_t)) {
    ms_admission_wait=wait;
    ms_admission_pid=wait?getpid():0;
}
static int ms_admission_active(void) {
    return ms_admission_wait&&ms_admission_pid==getpid();
}
int mn_service_admission_check(int64_t deadline) {
    if(ms_admission_active())return ms_admission_wait(-1,deadline);
    int64_t now=ms_socket_now();
    return now>=0&&now<deadline?0:-1;
}
int mn_service_admission_wait(int fd,int64_t deadline) {
    if(fd<3)return -1;
    if(ms_admission_active())return ms_admission_wait(fd,deadline);
    struct pollfd p={fd,POLLIN,0};
    for(;;) {
        int64_t now=ms_socket_now();
        if(now<0||now>=deadline)return -1;
        int64_t left=deadline-now;
        int n=poll(&p,1,left>2147483647?2147483647:(int)left);
        if(n<0&&errno==EINTR)continue;
        return n==1&&(p.revents&POLLIN)&&!(p.revents&(POLLERR|POLLNVAL|POLLHUP))?0:-1;
    }
}
typedef int (*ms_diag_visitor)(const struct inet_diag_msg *,const void *,unsigned,void *);
/* Native addresses only. Wildcards or a mapped IPv4 endpoint are never
 * receipts for a selected address, even if the same UID owns them. */
static int ms_native4_valid(uint32_t address) {
    uint32_t ip=ntohl(address);
    return (ip>>24)!=0&&(ip>>24)<224;
}
static int ms_native6_valid(const struct in6_addr *address) {
    return address&&!IN6_IS_ADDR_UNSPECIFIED(address)&&!IN6_IS_ADDR_V4MAPPED(address)&&
           !IN6_IS_ADDR_MULTICAST(address)&&!IN6_IS_ADDR_LINKLOCAL(address);
}
static int ms_native6_classify(const uint32_t src[4],const struct in6_addr *address) {
    const struct in6_addr any=IN6ADDR_ANY_INIT;
    if(!ms_native6_valid(address))return -1;
    if(!memcmp(src,address,16))return 1;
    if(!memcmp(src,&any,16))return -1;
    return 0;
}
static int ms_native4_classify(unsigned family,const uint32_t src[4],uint32_t address) {
    if(!ms_native4_valid(address))return -1;
    if(family==AF_INET) {
        if(src[1]||src[2]||src[3]||!src[0])return -1;
        return src[0]==address?1:0;
    }
    if(family!=AF_INET6)return -1;
    if(!src[0]&&!src[1]&&
       ((!src[2]&&!src[3])||(src[2]==htonl(0x0000ffff)&&
                            (src[3]==address||!src[3]))))return -1;
    return 0;
}
/* Strictly scoped dual-stack IPv4-mapped loopback matcher for hev-socks5-server
 * private proxy sockets. Wildcards (::, 0.0.0.0, ::ffff:0.0.0.0) still fail. */
static int ms_mapped_v4_loopback_classify(unsigned family,const uint32_t src[4],uint32_t address) {
    if(address!=htonl(INADDR_LOOPBACK))return -1;
    if(family==AF_INET)return ms_native4_classify(family,src,address);
    if(family!=AF_INET6)return -1;
    if(!src[0]&&!src[1]&&src[2]==htonl(0x0000ffff)&&src[3]==address)return 1;
    if(!src[0]&&!src[1]&&((!src[2]&&!src[3])||(src[2]==htonl(0x0000ffff)&&!src[3])))return -1;
    return 0;
}
static int ms_native_listener_options(const struct inet_diag_sockopt *option) {
    return option&&!option->transparent&&!option->freebind&&!option->hdrincl&&
           !option->bind_address_no_port;
}
/* systemd-resolved's extra stub explicitly uses FREEBIND even for
 * ::1. Only the dedicated, pinned ::1:53 readback may accept it.
 * Ordinary listeners must continue to reject FREEBIND. */
static int ms_resolved_stub6_options(const struct inet_diag_sockopt *option) {
    return option&&option->freebind&&!option->transparent&&!option->hdrincl&&
           !option->bind_address_no_port;
}
static int ms_socket_family(unsigned family,unsigned proto,uint32_t address,unsigned port,
                            uint32_t uid,uint64_t cg,int unconnected,int64_t deadline,
                            uint64_t *cookie,unsigned *matched,
                            unsigned transparent_family,int v6only,unsigned capacity,
                            ms_diag_visitor visit,void *context,const struct in6_addr *address6,
                            uint32_t bound_ifindex,int require_mark,int resolved_stub6,
                            int allow_mapped_v4) {
    if(mn_service_admission_check(deadline))return -1;
    if(resolved_stub6&&(family!=AF_INET6||port!=53||!address6||
       !IN6_IS_ADDR_LOOPBACK(address6)||bound_ifindex||!require_mark||
       !unconnected||transparent_family||visit||allow_mapped_v4))return -1;
    if(allow_mapped_v4&&(address!=htonl(INADDR_LOOPBACK)||address6||
       transparent_family||visit||resolved_stub6||bound_ifindex))return -1;
    int fd=socket(AF_NETLINK,SOCK_RAW|SOCK_CLOEXEC|SOCK_NONBLOCK,NETLINK_SOCK_DIAG);
    if(fd<0)return -1;
    int rc=-1,done=0;
    struct sockaddr_nl local={.nl_family=AF_NETLINK},kernel={.nl_family=AF_NETLINK};
    if(bind(fd,(struct sockaddr *)&local,sizeof local))goto out;
    struct {struct nlmsghdr h;struct inet_diag_req_v2 r;} req={0};
    req.h.nlmsg_len=NLMSG_LENGTH(sizeof req.r);
    req.h.nlmsg_type=SOCK_DIAG_BY_FAMILY;
    req.h.nlmsg_flags=NLM_F_REQUEST|NLM_F_DUMP;
    req.h.nlmsg_seq=1;
    req.r.sdiag_family=(uint8_t)family;req.r.sdiag_protocol=(uint8_t)proto;
    req.r.idiag_states=visit?UINT32_MAX:(proto==IPPROTO_TCP?(1U<<10):UINT32_MAX);
    req.r.id.idiag_sport=htons(port);
    req.r.id.idiag_cookie[0]=req.r.id.idiag_cookie[1]=INET_DIAG_NOCOOKIE;
    if(mn_service_admission_check(deadline))goto out;
    if(sendto(fd,&req,req.h.nlmsg_len,0,(struct sockaddr *)&kernel,sizeof kernel)!=(ssize_t)req.h.nlmsg_len)goto out;
    for(unsigned batch=0;batch<128&&!done;++batch) {
        if(mn_service_admission_wait(fd,deadline))goto out;
        if(mn_service_admission_check(deadline))goto out;
        union {struct nlmsghdr align;unsigned char bytes[32768];} data;
        struct sockaddr_nl from={0};
        struct iovec iov={data.bytes,sizeof data.bytes};
        struct msghdr msg={.msg_name=&from,.msg_namelen=sizeof from,
          .msg_iov=&iov,.msg_iovlen=1};
        ssize_t got=recvmsg(fd,&msg,MSG_DONTWAIT);
        if(got<0&&(errno==EINTR||errno==EAGAIN||errno==EWOULDBLOCK)){--batch;continue;}
        if(got<=0||got>(ssize_t)sizeof data.bytes||(msg.msg_flags&(MSG_TRUNC|MSG_CTRUNC))||
           msg.msg_namelen!=sizeof from||from.nl_family!=AF_NETLINK||from.nl_pid!=0)goto out;
        int left=(int)got;
        for(struct nlmsghdr *h=(struct nlmsghdr *)data.bytes;NLMSG_OK(h,left);h=NLMSG_NEXT(h,left)) {
            if(done||h->nlmsg_seq!=1||h->nlmsg_flags&NLM_F_DUMP_INTR)goto out;
            if(h->nlmsg_type==NLMSG_DONE) {
                int status=0;
                if(h->nlmsg_len<NLMSG_LENGTH(sizeof status))goto out;
                memcpy(&status,NLMSG_DATA(h),sizeof status);
                if(status)goto out;
                done=1;continue;
            }
            if(h->nlmsg_type!=SOCK_DIAG_BY_FAMILY||
               h->nlmsg_len<NLMSG_LENGTH(sizeof(struct inet_diag_msg)))goto out;
            struct inet_diag_msg *d=NLMSG_DATA(h);
            if(visit) {
                unsigned bytes=h->nlmsg_len-NLMSG_LENGTH(sizeof *d);
                const void *attrs=(const unsigned char *)d+NLMSG_ALIGN(sizeof *d);
                if(d->idiag_family!=family||visit(d,attrs,bytes,context))goto out;
                continue;
            }
            if(d->idiag_family!=family)goto out;
            if(ntohs(d->id.idiag_sport)!=port)continue;
            if(transparent_family) {
                /* The chosen listener port is private to this engine.
                 * Never qualify an alternative address/family, mapped
                 * socket, foreign reuseport member or connected socket. */
                if(family!=transparent_family||d->id.idiag_if||d->id.idiag_dport||
                   d->id.idiag_src[0]||d->id.idiag_src[1]||d->id.idiag_src[2]||d->id.idiag_src[3]||
                   d->id.idiag_dst[0]||d->id.idiag_dst[1]||d->id.idiag_dst[2]||d->id.idiag_dst[3])goto out;
            } else {
                int match;
                if(address6) {
                    if(family!=AF_INET6)goto out;
                    match=ms_native6_classify(d->id.idiag_src,address6);
                } else if(allow_mapped_v4) {
                    match=ms_mapped_v4_loopback_classify(family,d->id.idiag_src,address);
                } else match=ms_native4_classify(family,d->id.idiag_src,address);
                if(match<0)goto out;
                if(!match)continue;
                if(d->id.idiag_if!=bound_ifindex)goto out;
            }
            if(d->idiag_uid!=uid||!d->idiag_inode||
               (proto==IPPROTO_TCP&&d->idiag_state!=10)||
               (unconnected&&(d->id.idiag_dport||d->id.idiag_dst[0]||
                 d->id.idiag_dst[1]||d->id.idiag_dst[2]||d->id.idiag_dst[3]||
                 (proto==IPPROTO_UDP&&d->idiag_state!=7))))goto out;
            unsigned bytes=h->nlmsg_len-NLMSG_LENGTH(sizeof *d);
            unsigned char *pos=(unsigned char *)d+NLMSG_ALIGN(sizeof *d);
            int found=0,options=0,only=0,mark=0;uint64_t id=0;
            while(bytes) {
                if(bytes<sizeof(struct nlattr))goto out;
                struct nlattr *a=(struct nlattr *)pos;
                unsigned n=a->nla_len,aligned=NLA_ALIGN(n);
                if(n<NLA_HDRLEN||aligned>bytes)goto out;
                if((a->nla_type&NLA_TYPE_MASK)==INET_DIAG_CGROUP_ID) {
                    if(found++||n!=NLA_HDRLEN+sizeof id)goto out;
                    memcpy(&id,pos+NLA_HDRLEN,sizeof id);
                } else if((a->nla_type&NLA_TYPE_MASK)==INET_DIAG_SOCKOPT) {
                    struct inet_diag_sockopt option;
                    if(options++||n<NLA_HDRLEN+sizeof option)goto out;
                    memcpy(&option,pos+NLA_HDRLEN,sizeof option);
                    if(transparent_family?!option.transparent:
                       resolved_stub6?!ms_resolved_stub6_options(&option):
                       !ms_native_listener_options(&option))goto out;
                } else if((a->nla_type&NLA_TYPE_MASK)==INET_DIAG_SKV6ONLY) {
                    if(only++||family!=AF_INET6||n!=NLA_HDRLEN+1||
                       pos[NLA_HDRLEN]>1||
                       (transparent_family&&pos[NLA_HDRLEN]!=(unsigned)v6only)||
                       (allow_mapped_v4&&pos[NLA_HDRLEN]!=0))goto out;
                } else if(!transparent_family&&(a->nla_type&NLA_TYPE_MASK)==INET_DIAG_MARK) {
                    uint32_t value=0;
                    if(mark++||n!=NLA_HDRLEN+sizeof value)goto out;
                    memcpy(&value,pos+NLA_HDRLEN,sizeof value);
                    if(value)goto out;
                }
                pos+=aligned;bytes-=aligned;
            }
            if(found!=1||id!=cg||options!=1||(family==AF_INET6&&only!=1)||
               (require_mark&&mark!=1))goto out;
            uint64_t current=(uint64_t)d->id.idiag_cookie[0]|((uint64_t)d->id.idiag_cookie[1]<<32);
            if(!current||current==UINT64_MAX)goto out;
            if(transparent_family) {
                if(*matched>=capacity)goto out;
                cookie[(*matched)++]=current;
            } else {
                if(++*matched!=1||(*cookie&&*cookie!=current))goto out;
                *cookie=current;
            }
        }
        if(left)goto out;
    }
    if(done&&!mn_service_admission_check(deadline))rc=0;
out:close(fd);return rc;
}
/* Read-only host socket inspection reuses the authenticated, bounded
 * multipart SOCK_DIAG receiver. No socket destruction or FD duplication. */
int mn_host_diag_visit(unsigned family,unsigned proto,int64_t deadline,
                       ms_diag_visitor visit,void *context) {
    if((family!=AF_INET&&family!=AF_INET6)||
       (proto!=IPPROTO_TCP&&proto!=IPPROTO_UDP)||!visit||!context)return -1;
    return ms_socket_family(family,proto,0,0,0,0,0,deadline,NULL,NULL,0,0,0,visit,context,NULL,0,0,0,0);
}
/* A fresh E may not adopt any preexisting TCP/UDP socket, including a
 * wildcard, connected socket, or listener from a foreign service. Reuse
 * the complete bounded INET_DIAG dump rather than guessing free ports. */
static int ms_reject_internet_socket(const struct inet_diag_msg *d,const void *attrs,
                                     unsigned bytes,void *context) {
    (void)d;(void)attrs;(void)bytes;(void)context;
    return -1;
}
static int ms_current_network_pin(int ns,uint64_t dev,uint64_t ino) {
    struct stat st;
    return ms_pin(ns,dev,ino,NSFS_MAGIC,S_IFREG)&&
      !stat("/proc/self/ns/net",&st)&&(uint64_t)st.st_dev==dev&&(uint64_t)st.st_ino==ino;
}
static int ms_empty_private_internet(int ns,uint64_t dev,uint64_t ino,int64_t deadline) {
    int empty=0;
    if(!ms_current_network_pin(ns,dev,ino))return -1;
    const unsigned families[]={AF_INET,AF_INET6}, protocols[]={IPPROTO_TCP,IPPROTO_UDP};
    for(unsigned i=0;i<2;++i)for(unsigned j=0;j<2;++j) {
        if(ms_socket_now()<0||ms_socket_now()>=deadline||
           mn_host_diag_visit(families[i],protocols[j],deadline,ms_reject_internet_socket,&empty))return -1;
    }
    return ms_socket_now()>=0&&ms_socket_now()<deadline&&ms_current_network_pin(ns,dev,ino)?0:-1;
}
/* Exact listener lookup is shared by ordinary native ownership and the
 * existing private loopback services. These are readback receipts, not
 * authorization to bind or admit packets. */
static int ms_owned_native_socket(const char *text,unsigned proto,unsigned port,uint32_t uid,
                                  uint64_t cg,uint32_t bound_ifindex,int unconnected,
                                  int require_mark,int allow_mapped_v4,int64_t deadline,uint64_t *identity) {
    struct in_addr address4;
    struct in6_addr address6;
    if(!text||(proto!=IPPROTO_TCP&&proto!=IPPROTO_UDP)||!port||port>65535||
       !uid||!cg||!identity||bound_ifindex>INT32_MAX||
       (unconnected!=0&&unconnected!=1)||(!unconnected&&proto!=IPPROTO_TCP)||
       (require_mark!=0&&require_mark!=1)||(allow_mapped_v4!=0&&allow_mapped_v4!=1)||
       ms_socket_now()<0||ms_socket_now()>=deadline)return -1;
    uint64_t cookie=*identity;
    unsigned matched=0;
    if(inet_pton(AF_INET,text,&address4)==1) {
        if(!ms_native4_valid(address4.s_addr)||
           (allow_mapped_v4&&(address4.s_addr!=htonl(INADDR_LOOPBACK)||bound_ifindex))||
           ms_socket_family(AF_INET,proto,address4.s_addr,port,uid,cg,unconnected,deadline,
                            &cookie,&matched,0,0,1,NULL,NULL,NULL,bound_ifindex,require_mark,0,allow_mapped_v4)||
           ms_socket_family(AF_INET6,proto,address4.s_addr,port,uid,cg,unconnected,deadline,
                            &cookie,&matched,0,0,1,NULL,NULL,NULL,bound_ifindex,require_mark,0,allow_mapped_v4))return -1;
    } else {
        if(allow_mapped_v4||inet_pton(AF_INET6,text,&address6)!=1||!ms_native6_valid(&address6)||
           ms_socket_family(AF_INET6,proto,0,port,uid,cg,unconnected,deadline,
                            &cookie,&matched,0,0,1,NULL,NULL,&address6,bound_ifindex,require_mark,0,0))return -1;
    }
    if(ms_socket_now()<0||ms_socket_now()>=deadline)return -1;
    if(!matched)return *identity?-1:1;
    *identity=cookie;
    return 0;
}
static int ms_owned_ipv4_socket(const char *text,unsigned proto,unsigned port,uint32_t uid,
                                uint64_t cg,int unconnected,int allow_mapped_v4,
                                int64_t deadline,uint64_t *identity) {
    struct in_addr address;
    if(!text||inet_pton(AF_INET,text,&address)!=1||(ntohl(address.s_addr)>>24)!=127)return -1;
    return ms_owned_native_socket(text,proto,port,uid,cg,0,unconnected,0,allow_mapped_v4,deadline,identity);
}
/* After probe reap and fence closure, the selected private E must retain
 * only the same SOCKS listener. A file-less TCP TIME_WAIT entry is not
 * a live service socket; conntrack retirement is verified separately. */
struct ms_startup_inventory {uint64_t listener;uint32_t uid;unsigned port,proto,seen,busy;int allow_mapped_v4;};
static int ms_startup_inventory_row(const struct inet_diag_msg *d,const void *attrs,
                                    unsigned bytes,void *context) {
    (void)attrs;(void)bytes;
    struct ms_startup_inventory *q=context;
    uint64_t cookie=(uint64_t)d->id.idiag_cookie[0]|((uint64_t)d->id.idiag_cookie[1]<<32);
    if(cookie!=q->listener) {
        if(q->proto==IPPROTO_TCP&&d->idiag_state==6&&!d->idiag_inode)return 0;
        q->busy=1;return 0;
    }
    int src_ok=0;
    if(d->idiag_family==AF_INET) {
        src_ok=d->id.idiag_src[0]==htonl(INADDR_LOOPBACK)&&!d->id.idiag_src[1]&&
            !d->id.idiag_src[2]&&!d->id.idiag_src[3];
    } else if(q->allow_mapped_v4&&d->idiag_family==AF_INET6) {
        src_ok=!d->id.idiag_src[0]&&!d->id.idiag_src[1]&&
            d->id.idiag_src[2]==htonl(0x0000ffff)&&d->id.idiag_src[3]==htonl(INADDR_LOOPBACK);
    }
    if(q->proto!=IPPROTO_TCP||!src_ok||d->idiag_state!=10||
       !d->idiag_inode||d->idiag_uid!=q->uid||d->id.idiag_if||
       ntohs(d->id.idiag_sport)!=q->port||d->id.idiag_dport||
       d->id.idiag_dst[0]||d->id.idiag_dst[1]||d->id.idiag_dst[2]||
       d->id.idiag_dst[3]||q->seen++)return -1;
    return 0;
}
static int ms_private_startup_sockets(int ns,uint64_t dev,uint64_t ino,unsigned port,
                                      uint32_t uid,uint64_t cg,uint64_t listener,
                                      int allow_mapped_v4,int64_t deadline) {
    if(!listener||listener==UINT64_MAX||(allow_mapped_v4!=0&&allow_mapped_v4!=1)||
       !ms_current_network_pin(ns,dev,ino))return -1;
    uint64_t observed=listener;
    if(ms_owned_ipv4_socket("127.0.0.1",IPPROTO_TCP,port,uid,cg,1,allow_mapped_v4,deadline,&observed))return -1;
    struct ms_startup_inventory q={.listener=listener,.uid=uid,.port=port,.allow_mapped_v4=allow_mapped_v4};
    const unsigned families[]={AF_INET,AF_INET6}, protocols[]={IPPROTO_TCP,IPPROTO_UDP};
    for(unsigned i=0;i<2;++i)for(unsigned j=0;j<2;++j) {
        q.proto=protocols[j];
        if(mn_host_diag_visit(families[i],q.proto,deadline,ms_startup_inventory_row,&q))return -1;
    }
    if(q.seen!=1||ms_owned_ipv4_socket("127.0.0.1",IPPROTO_TCP,port,uid,cg,1,allow_mapped_v4,deadline,&observed)||
       !ms_current_network_pin(ns,dev,ino)||mn_service_admission_check(deadline))return -1;
    return q.busy?1:0;
}
static int ms_startup_inventory_selftest(void) {
    struct ms_startup_inventory q={.listener=11,.uid=100,.port=1080,.proto=IPPROTO_TCP};
    struct inet_diag_msg d={.idiag_family=AF_INET,.idiag_state=10,.idiag_uid=100,.idiag_inode=5};
    d.id.idiag_cookie[0]=11;d.id.idiag_src[0]=htonl(INADDR_LOOPBACK);d.id.idiag_sport=htons(1080);
    if(ms_startup_inventory_row(&d,NULL,0,&q)||q.seen!=1||q.busy||
       ms_startup_inventory_row(&d,NULL,0,&q)!=-1)return 0;
    d.id.idiag_cookie[0]=12;d.idiag_state=6;d.idiag_inode=0;
    if(ms_startup_inventory_row(&d,NULL,0,&q)||q.busy)return 0;
    d.idiag_state=1;
    if(ms_startup_inventory_row(&d,NULL,0,&q)||!q.busy)return 0;
    q.busy=0;q.proto=IPPROTO_UDP;d.idiag_state=6;
    if(ms_startup_inventory_row(&d,NULL,0,&q)||!q.busy)return 0;
    q.busy=0;q.proto=IPPROTO_TCP;d.idiag_inode=5;
    if(ms_startup_inventory_row(&d,NULL,0,&q)!=0||!q.busy)return 0;
    /* Mapped ::ffff:127.0.0.1 listener accepted only when allow_mapped_v4=1. */
    struct ms_startup_inventory qm={.listener=11,.uid=100,.port=1080,.proto=IPPROTO_TCP,.allow_mapped_v4=0};
    struct inet_diag_msg dm={.idiag_family=AF_INET6,.idiag_state=10,.idiag_uid=100,.idiag_inode=5};
    dm.id.idiag_cookie[0]=11;dm.id.idiag_sport=htons(1080);
    dm.id.idiag_src[2]=htonl(0x0000ffff);dm.id.idiag_src[3]=htonl(INADDR_LOOPBACK);
    if(ms_startup_inventory_row(&dm,NULL,0,&qm)!=-1)return 0;
    qm.allow_mapped_v4=1;
    if(ms_startup_inventory_row(&dm,NULL,0,&qm)!=0||qm.seen!=1)return 0;
    qm.seen=0;dm.id.idiag_src[2]=0;dm.id.idiag_src[3]=htonl(1);
    return ms_startup_inventory_row(&dm,NULL,0,&qm)==-1;
}
/* The private SOCKS control channel is IPv4 loopback. Validate both live TCP
 * endpoints. For hev-socks5-server (allow_mapped_v4=1), side 1 (proxy accepted
 * socket) may be dual-stack ::ffff:127.0.0.1; side 0 (probe) stays AF_INET. */
struct ms_control_receipt {
    uint64_t client_cookie,accepted_cookie,listener_cookie;
    uint16_t client_port,service_port;
    uint32_t reserved;
};
_Static_assert(sizeof(struct ms_control_receipt)==32,"control receipt ABI");
struct ms_control_pair {
    struct ms_control_receipt receipt;
    uint32_t uid[2];
    uint64_t cg[2];
    unsigned seen;
    int allow_mapped_v4;
};
static int ms_control_pair_row(const struct inet_diag_msg *d,const void *attrs,
                               unsigned bytes,void *context) {
    struct ms_control_pair *p=context;
    unsigned src=ntohs(d->id.idiag_sport),dst=ntohs(d->id.idiag_dport);
    unsigned side;
    if(src==p->receipt.client_port&&dst==p->receipt.service_port)side=0;
    else if(src==p->receipt.service_port&&dst==p->receipt.client_port)side=1;
    else return 0;
    uint32_t loop=htonl(INADDR_LOOPBACK);
    if(d->idiag_family==AF_INET6) {
        const uint32_t mapped[4]={0,0,htonl(0x0000ffff),loop};
        if(memcmp(d->id.idiag_src,mapped,sizeof mapped)||
           memcmp(d->id.idiag_dst,mapped,sizeof mapped))return 0;
        if(!(p->allow_mapped_v4&&side==1))return -1;
    } else if(d->idiag_family==AF_INET) {
        if(d->id.idiag_src[0]!=loop||d->id.idiag_dst[0]!=loop)return 0;
        if(d->id.idiag_src[1]||d->id.idiag_src[2]||d->id.idiag_src[3]||
           d->id.idiag_dst[1]||d->id.idiag_dst[2]||d->id.idiag_dst[3])return -1;
    } else return -1;
    if(d->id.idiag_if||d->idiag_state!=1||!d->idiag_inode||
       d->idiag_uid!=p->uid[side]||(p->seen&(1U<<side)))return -1;
    const unsigned char *pos=attrs;
    uint64_t cg=0;
    int seen=0,options=0,mark=0;
    while(bytes) {
        if(bytes<sizeof(struct nlattr))return -1;
        const struct nlattr *a=(const struct nlattr *)pos;
        unsigned n=a->nla_len,aligned=NLA_ALIGN(n);
        if(n<NLA_HDRLEN||aligned>bytes)return -1;
        switch(a->nla_type&NLA_TYPE_MASK) {
        case INET_DIAG_CGROUP_ID:
            if(seen++||n!=NLA_HDRLEN+sizeof cg)return -1;
            memcpy(&cg,pos+NLA_HDRLEN,sizeof cg);
            break;
        case INET_DIAG_SOCKOPT: {
            struct inet_diag_sockopt option;
            if(options++||n<NLA_HDRLEN+sizeof option)return -1;
            memcpy(&option,pos+NLA_HDRLEN,sizeof option);
            if(!ms_native_listener_options(&option))return -1;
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
    uint64_t *expected=side?&p->receipt.accepted_cookie:&p->receipt.client_cookie;
    if(seen!=1||options!=1||cg!=p->cg[side]||!cookie||cookie==UINT64_MAX||
       cookie==p->receipt.listener_cookie||(*expected&&*expected!=cookie)||
       (side?cookie==p->receipt.client_cookie:cookie==p->receipt.accepted_cookie))return -1;
    *expected=cookie;
    p->seen|=1U<<side;
    return 0;
}
static int ms_inspect_private_control_pair(uint32_t client_uid,uint64_t client_cg,
                                           uint32_t service_uid,uint64_t service_cg,
                                           int allow_mapped_v4,int64_t deadline,void *output) {
    struct ms_control_receipt *receipt=output;
    if(!receipt||receipt->reserved||!receipt->client_cookie||!receipt->listener_cookie||
       receipt->client_cookie==receipt->listener_cookie||!receipt->client_port||
       !receipt->service_port||receipt->client_port==receipt->service_port||
       !client_uid||!service_uid||client_uid==service_uid||!client_cg||!service_cg||
       client_cg==service_cg||(allow_mapped_v4!=0&&allow_mapped_v4!=1)||
       ms_socket_now()<0||ms_socket_now()>=deadline)return -1;
    struct ms_control_pair p={.receipt=*receipt,.uid={client_uid,service_uid},
                             .cg={client_cg,service_cg},.allow_mapped_v4=allow_mapped_v4};
    uint64_t listener=receipt->listener_cookie;
    if(ms_owned_ipv4_socket("127.0.0.1",IPPROTO_TCP,receipt->service_port,service_uid,
         service_cg,0,allow_mapped_v4,deadline,&listener)||
       mn_host_diag_visit(AF_INET,IPPROTO_TCP,deadline,ms_control_pair_row,&p)||
       mn_host_diag_visit(AF_INET6,IPPROTO_TCP,deadline,ms_control_pair_row,&p)||
       p.seen!=3||!p.receipt.accepted_cookie||
       ms_owned_ipv4_socket("127.0.0.1",IPPROTO_TCP,receipt->service_port,service_uid,
         service_cg,0,allow_mapped_v4,deadline,&listener)||
       ms_socket_now()<0||ms_socket_now()>=deadline)return -1;
    *receipt=p.receipt;
    return 0;
}
static int ms_control_pair_selftest(void) {
    struct ms_control_pair p={.receipt={.client_cookie=11,.listener_cookie=13,
         .client_port=40000,.service_port=1080},.uid={100,101},.cg={21,22}};
    struct inet_diag_msg d={.idiag_family=AF_INET,.idiag_state=1,.idiag_uid=100,.idiag_inode=1};
    d.id.idiag_src[0]=d.id.idiag_dst[0]=htonl(INADDR_LOOPBACK);
    d.id.idiag_sport=htons(40000);d.id.idiag_dport=htons(1080);
    d.id.idiag_cookie[0]=11;
    const unsigned cg_len=NLA_ALIGN(NLA_HDRLEN+sizeof(uint64_t));
    const unsigned opt_len=NLA_ALIGN(NLA_HDRLEN+sizeof(struct inet_diag_sockopt));
    union {struct nlattr align;unsigned char data[NLA_ALIGN(NLA_HDRLEN+sizeof(uint64_t))+
        2*NLA_ALIGN(NLA_HDRLEN+sizeof(struct inet_diag_sockopt))];} a={0};
    struct nlattr *attr=(struct nlattr *)a.data;
    attr->nla_type=INET_DIAG_CGROUP_ID;attr->nla_len=NLA_HDRLEN+sizeof(uint64_t);
    memcpy(a.data+NLA_HDRLEN,&p.cg[0],sizeof(uint64_t));
    struct nlattr *opt=(struct nlattr *)(a.data+cg_len);
    opt->nla_type=INET_DIAG_SOCKOPT;opt->nla_len=NLA_HDRLEN+sizeof(struct inet_diag_sockopt);
    const unsigned valid_bytes=cg_len+opt_len;
    /* Incomplete or ambiguous option metadata never grants identity. */
    if(ms_control_pair_row(&d,a.data,cg_len,&p)!=-1||p.seen)return 0;
    struct inet_diag_sockopt unsafe={.transparent=1};
    memcpy(a.data+cg_len+NLA_HDRLEN,&unsafe,sizeof unsafe);
    if(ms_control_pair_row(&d,a.data,valid_bytes,&p)!=-1||p.seen)return 0;
    unsafe.transparent=0;unsafe.freebind=1;
    memcpy(a.data+cg_len+NLA_HDRLEN,&unsafe,sizeof unsafe);
    if(ms_control_pair_row(&d,a.data,valid_bytes,&p)!=-1||p.seen)return 0;
    memset(a.data+cg_len+NLA_HDRLEN,0,sizeof unsafe);
    --opt->nla_len;
    if(ms_control_pair_row(&d,a.data,valid_bytes,&p)!=-1||p.seen)return 0;
    ++opt->nla_len;
    memcpy(a.data+valid_bytes,a.data+cg_len,opt_len);
    if(ms_control_pair_row(&d,a.data,valid_bytes+opt_len,&p)!=-1||p.seen)return 0;
    if(ms_control_pair_row(&d,a.data,valid_bytes,&p)||p.seen!=1||
       ms_control_pair_row(&d,a.data,valid_bytes,&p)!=-1)return 0;
    d.id.idiag_sport=htons(1080);d.id.idiag_dport=htons(40000);
    d.id.idiag_cookie[0]=12;d.idiag_uid=101;
    if(ms_control_pair_row(&d,a.data,valid_bytes,&p)!=-1)return 0;
    memcpy(a.data+NLA_HDRLEN,&p.cg[1],sizeof(uint64_t));
    if(ms_control_pair_row(&d,a.data,valid_bytes,&p)||p.seen!=3||
       p.receipt.accepted_cookie!=12)return 0;
    p.seen=1;d.id.idiag_cookie[0]=14;
    if(ms_control_pair_row(&d,a.data,valid_bytes,&p)!=-1)return 0;
    d.idiag_family=AF_INET6;
    memset(d.id.idiag_src,0,sizeof d.id.idiag_src);
    memset(d.id.idiag_dst,0,sizeof d.id.idiag_dst);
    d.id.idiag_src[2]=d.id.idiag_dst[2]=htonl(0x0000ffff);
    d.id.idiag_src[3]=d.id.idiag_dst[3]=htonl(INADDR_LOOPBACK);
    if(ms_control_pair_row(&d,a.data,valid_bytes,&p)!=-1)return 0;
    /* With allow_mapped_v4=1, side 1 (proxy accepted) accepts ::ffff:127.0.0.1
     * when cookie matches, while side 0 (probe) remains strictly AF_INET. */
    p.allow_mapped_v4=1;d.id.idiag_cookie[0]=12;
    if(ms_control_pair_row(&d,a.data,valid_bytes,&p)!=0||p.seen!=3)return 0;
    p.seen=0;d.id.idiag_sport=htons(40000);d.id.idiag_dport=htons(1080);
    d.id.idiag_cookie[0]=11;d.idiag_uid=100;
    memcpy(a.data+NLA_HDRLEN,&p.cg[0],sizeof(uint64_t));
    return ms_control_pair_row(&d,a.data,valid_bytes,&p)==-1;
}
static int ms_owned_loopback_socket(const char *text,unsigned proto,unsigned port,uint32_t uid,
                                    uint64_t cg,int unconnected,int64_t deadline,uint64_t *identity) {
    struct in_addr address4;
    if(!text)return -1;
    if(inet_pton(AF_INET,text,&address4)==1)
        return ms_owned_ipv4_socket(text,proto,port,uid,cg,unconnected,0,deadline,identity);
    struct in6_addr address6;
    if(inet_pton(AF_INET6,text,&address6)!=1||!IN6_IS_ADDR_LOOPBACK(&address6))return -1;
    return ms_owned_native_socket(text,proto,port,uid,cg,0,unconnected,0,0,deadline,identity);
}
static int ms_listener_scope(int ns,uint64_t nsdev,uint64_t nsino,int cg,uint64_t cgdev,uint64_t cgid) {
    struct stat current;
    return ms_pin(ns,nsdev,nsino,NSFS_MAGIC,S_IFREG)&&ms_cgroup(cg,cgdev,cgid)&&
           !stat("/proc/self/ns/net",&current)&&(uint64_t)current.st_dev==nsdev&&
           (uint64_t)current.st_ino==nsino;
}
/* Prospective binding ownership is not just the LISTEN inventory.
 * A bound inactive TCP socket or existing connected UDP/TCP endpoint
 * can conflict before the listener is published. Examine all states
 * at the exact candidate port, including competing wildcard/mapped
 * sockets. No socket is created, adopted or destroyed by this check. */
struct ms_vacant_endpoint {
    unsigned port;
    uint32_t address4;
    struct in6_addr address6;
    int v6;
};
static int ms_vacant_row(const struct inet_diag_msg *d,const void *attrs,unsigned bytes,void *context) {
    (void)attrs;(void)bytes;
    const struct ms_vacant_endpoint *q=context;
    if(ntohs(d->id.idiag_sport)!=q->port)return 0;
    int match=q->v6?ms_native6_classify(d->id.idiag_src,&q->address6):
                    ms_native4_classify(d->idiag_family,d->id.idiag_src,q->address4);
    return match==0?0:-1;
}
static int ms_pinned_listener_vacant(int ns,uint64_t nsdev,uint64_t nsino,int cg,uint64_t cgdev,uint64_t cgid,
                                     const char *address,unsigned proto,unsigned port,int64_t deadline) {
    struct ms_vacant_endpoint q={.port=port};
    if(!address||(proto!=IPPROTO_TCP&&proto!=IPPROTO_UDP)||!port||port>65535||
       !ms_listener_scope(ns,nsdev,nsino,cg,cgdev,cgid))return -1;
    if(inet_pton(AF_INET,address,&q.address4)==1) {
        if(!ms_native4_valid(q.address4)||
           ms_socket_family(AF_INET,proto,0,port,0,0,0,deadline,NULL,NULL,0,0,0,ms_vacant_row,&q,NULL,0,0,0,0)||
           ms_socket_family(AF_INET6,proto,0,port,0,0,0,deadline,NULL,NULL,0,0,0,ms_vacant_row,&q,NULL,0,0,0,0))return -1;
    } else {
        q.v6=1;
        if(inet_pton(AF_INET6,address,&q.address6)!=1||!ms_native6_valid(&q.address6)||
           ms_socket_family(AF_INET6,proto,0,port,0,0,0,deadline,NULL,NULL,0,0,0,ms_vacant_row,&q,NULL,0,0,0,0))return -1;
    }
    return ms_socket_now()>=0&&ms_socket_now()<deadline&&
        ms_listener_scope(ns,nsdev,nsino,cg,cgdev,cgid)?1:-1;
}
static int ms_pinned_listener(int ns,uint64_t nsdev,uint64_t nsino,int cg,uint64_t cgdev,uint64_t cgid,
                              const char *address,unsigned proto,unsigned port,uint32_t uid,
                              uint32_t bound_ifindex,int64_t deadline,uint64_t *identity) {
    if(!identity||!ms_listener_scope(ns,nsdev,nsino,cg,cgdev,cgid))return -1;
    uint64_t cookie=*identity;
    /* A privileged ordinary-listener receipt must prove a zero mark.
     * Missing privileged attributes cannot establish an ownership grant.
     * The unprivileged loopback readiness probes remain readback-only. */
    int rc=ms_owned_native_socket(address,proto,port,uid,cgid,bound_ifindex,1,1,0,deadline,&cookie);
    if(rc<0||!ms_listener_scope(ns,nsdev,nsino,cg,cgdev,cgid))return -1;
    if(rc==0)*identity=cookie;
    return rc;
}
/* Confirm that ::1 is assigned to the live loopback, not merely
 * bindable through FREEBIND. Use a deadline-bounded complete kernel
 * inventory; getifaddrs() can block while obtaining its own dumps. */
static int ms_loopback6_row(const struct nlmsghdr *h) {
    if(h->nlmsg_type!=RTM_NEWADDR||h->nlmsg_len<NLMSG_LENGTH(sizeof(struct ifaddrmsg)))return -1;
    const struct ifaddrmsg *a=NLMSG_DATA(h);
    if(a->ifa_family!=AF_INET6||a->ifa_prefixlen>128||!a->ifa_index)return -1;
    int left=IFA_PAYLOAD(h),address_seen=0,local_seen=0,flags_seen=0;
    struct in6_addr address={0},local={0};
    uint32_t flags=a->ifa_flags;
    for(struct rtattr *x=IFA_RTA(a);RTA_OK(x,left);x=RTA_NEXT(x,left)) {
        switch(x->rta_type) {
        case IFA_ADDRESS:
            if(address_seen++||RTA_PAYLOAD(x)!=sizeof address)return -1;
            memcpy(&address,RTA_DATA(x),sizeof address);break;
        case IFA_LOCAL:
            if(local_seen++||RTA_PAYLOAD(x)!=sizeof local)return -1;
            memcpy(&local,RTA_DATA(x),sizeof local);break;
        case IFA_FLAGS:
            if(flags_seen++||RTA_PAYLOAD(x)!=sizeof flags)return -1;
            memcpy(&flags,RTA_DATA(x),sizeof flags);break;
        default:break;
        }
    }
    if(left||(!address_seen&&!local_seen))return -1;
    int loop=(address_seen&&IN6_IS_ADDR_LOOPBACK(&address))||
             (local_seen&&IN6_IS_ADDR_LOOPBACK(&local));
    if(!loop)return 0;
    if((address_seen&&!IN6_IS_ADDR_LOOPBACK(&address))||
       (local_seen&&!IN6_IS_ADDR_LOOPBACK(&local))||
       a->ifa_index!=1||a->ifa_prefixlen!=128||a->ifa_scope!=RT_SCOPE_HOST||
       flags&(IFA_F_TENTATIVE|IFA_F_DADFAILED|IFA_F_DEPRECATED))return -1;
    return 1;
}
static int ms_loopback6_link(void) {
    int fd=socket(AF_INET6,SOCK_DGRAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
    if(fd<0)return 0;
    struct ifreq r={0};
    memcpy(r.ifr_name,"lo",3);
    int ok=!ioctl(fd,SIOCGIFINDEX,&r)&&r.ifr_ifindex==1&&
        !ioctl(fd,SIOCGIFFLAGS,&r)&&(r.ifr_flags&(IFF_UP|IFF_LOOPBACK))==(IFF_UP|IFF_LOOPBACK);
    close(fd);return ok;
}
static int ms_loopback6_present(int64_t deadline) {
    if(mn_service_admission_check(deadline)||!ms_loopback6_link())return 0;
    int fd=socket(AF_NETLINK,SOCK_RAW|SOCK_CLOEXEC|SOCK_NONBLOCK,NETLINK_ROUTE);
    if(fd<0)return 0;
    int ok=0,done=0,found=0;
    unsigned rows=0;
    struct sockaddr_nl local={.nl_family=AF_NETLINK},kernel={.nl_family=AF_NETLINK};
    if(bind(fd,(struct sockaddr *)&local,sizeof local))goto out;
    struct {struct nlmsghdr h;struct ifaddrmsg a;} req={0};
    req.h.nlmsg_len=NLMSG_LENGTH(sizeof req.a);
    req.h.nlmsg_type=RTM_GETADDR;
    req.h.nlmsg_flags=NLM_F_REQUEST|NLM_F_DUMP;
    req.h.nlmsg_seq=1;
    req.a.ifa_family=AF_INET6;
    if(mn_service_admission_check(deadline))goto out;
    if(sendto(fd,&req,req.h.nlmsg_len,0,(struct sockaddr *)&kernel,sizeof kernel)!=(ssize_t)req.h.nlmsg_len)goto out;
    for(unsigned batch=0;batch<128&&!done;++batch) {
        if(mn_service_admission_wait(fd,deadline))goto out;
        if(mn_service_admission_check(deadline))goto out;
        union {struct nlmsghdr align;unsigned char bytes[32768];} data;
        struct sockaddr_nl from={0};
        struct iovec iov={data.bytes,sizeof data.bytes};
        struct msghdr msg={.msg_name=&from,.msg_namelen=sizeof from,.msg_iov=&iov,.msg_iovlen=1};
        ssize_t got=recvmsg(fd,&msg,MSG_DONTWAIT);
        if(got<0&&(errno==EINTR||errno==EAGAIN||errno==EWOULDBLOCK)){--batch;continue;}
        if(got<=0||got>(ssize_t)sizeof data.bytes||(msg.msg_flags&(MSG_TRUNC|MSG_CTRUNC))||
           msg.msg_namelen!=sizeof from||from.nl_family!=AF_NETLINK||from.nl_pid!=0)goto out;
        int left=(int)got;
        for(struct nlmsghdr *h=(struct nlmsghdr *)data.bytes;NLMSG_OK(h,left);h=NLMSG_NEXT(h,left)) {
            if(done||h->nlmsg_seq!=1||h->nlmsg_flags&NLM_F_DUMP_INTR)goto out;
            if(h->nlmsg_type==NLMSG_DONE) {
                int status=0;
                if(h->nlmsg_len<NLMSG_LENGTH(sizeof status))goto out;
                memcpy(&status,NLMSG_DATA(h),sizeof status);
                if(status)goto out;
                done=1;continue;
            }
            if(++rows>65536)goto out;
            int n=ms_loopback6_row(h);
            if(n<0||(n==1&&++found!=1))goto out;
        }
        if(left)goto out;
    }
    ok=done&&found==1&&!mn_service_admission_check(deadline)&&ms_loopback6_link();
out:close(fd);return ok;
}
static int ms_loopback6_row_test(void) {
    struct {
        struct nlmsghdr h;
        struct ifaddrmsg a;
        struct rtattr r;
        struct in6_addr ip;
    } row={0};
    row.h.nlmsg_type=RTM_NEWADDR;
    row.h.nlmsg_len=NLMSG_LENGTH(sizeof row.a)+RTA_LENGTH(sizeof row.ip);
    row.a.ifa_family=AF_INET6;row.a.ifa_prefixlen=128;
    row.a.ifa_scope=RT_SCOPE_HOST;row.a.ifa_index=1;
    row.r.rta_type=IFA_ADDRESS;row.r.rta_len=RTA_LENGTH(sizeof row.ip);
    row.ip.s6_addr[15]=1;
    if(ms_loopback6_row(&row.h)!=1)return 0;
    row.a.ifa_index=2;if(ms_loopback6_row(&row.h)!=-1)return 0;
    row.a.ifa_index=1;row.a.ifa_flags=IFA_F_TENTATIVE;
    if(ms_loopback6_row(&row.h)!=-1)return 0;
    row.a.ifa_flags=0;row.ip.s6_addr[15]=2;
    if(ms_loopback6_row(&row.h)!=0)return 0;
    row.r.rta_len=RTA_LENGTH(sizeof row.ip)-1;
    return ms_loopback6_row(&row.h)==-1;
}
static int ms_pinned_resolved_stub6(int ns,uint64_t nsdev,uint64_t nsino,int cg,
                                    uint64_t cgdev,uint64_t cgid,unsigned proto,
                                    uint32_t uid,int64_t deadline,uint64_t *identity) {
    const struct in6_addr loop=IN6ADDR_LOOPBACK_INIT;
    if(!identity||!uid||(proto!=IPPROTO_TCP&&proto!=IPPROTO_UDP)||
       !ms_listener_scope(ns,nsdev,nsino,cg,cgdev,cgid)||
       !ms_loopback6_present(deadline))return -1;
    uint64_t cookie=*identity;unsigned matched=0;
    if(ms_socket_family(AF_INET6,proto,0,53,uid,cgid,1,deadline,&cookie,&matched,
                        0,0,1,NULL,NULL,&loop,0,1,1,0)||
       !ms_listener_scope(ns,nsdev,nsino,cg,cgdev,cgid)||
       !ms_loopback6_present(deadline))return -1;
    if(!matched)return *identity?-1:1;
    *identity=cookie;return 0;
}
/* The primary resolved stub uses Linux's fixed loopback ifindex.
 * Verify it in the already pinned namespace; never accept an arbitrary
 * device-bound socket as an unbound workload listener. */
static int ms_pinned_loopback(int ns,uint64_t nsdev,uint64_t nsino) {
    struct stat current;
    if(!ms_pin(ns,nsdev,nsino,NSFS_MAGIC,S_IFREG)||
       stat("/proc/self/ns/net",&current)||(uint64_t)current.st_dev!=nsdev||
       (uint64_t)current.st_ino!=nsino)return -1;
    unsigned index=if_nametoindex("lo");
    return index==1?1:-1;
}
static int ms_compare_cookie(const void *a,const void *b) {
    uint64_t x=*(const uint64_t *)a,y=*(const uint64_t *)b;
    return x<y?-1:x>y?1:0;
}
static int ms_owned_transparent_sockets(unsigned proto,unsigned port,uint32_t uid,uint64_t cg,
                                        unsigned families,uint64_t *cookies,unsigned capacity,int64_t deadline) {
    if((proto!=IPPROTO_TCP&&proto!=IPPROTO_UDP)||!port||port>65535||
       !uid||!cg||!cookies||!capacity||capacity>65535||!families||families>3)return -1;
    unsigned family=families&2?AF_INET6:AF_INET,matched=0;
    int v6only=families==2;
    if(ms_socket_family(AF_INET,proto,0,port,uid,cg,1,deadline,cookies,&matched,family,v6only,capacity,NULL,NULL,NULL,0,0,0,0)||
       ms_socket_family(AF_INET6,proto,0,port,uid,cg,1,deadline,cookies,&matched,family,v6only,capacity,NULL,NULL,NULL,0,0,0,0))return -1;
    qsort(cookies,matched,sizeof *cookies,ms_compare_cookie);
    for(unsigned i=1;i<matched;++i)if(cookies[i-1]==cookies[i])return -1;
    return (int)matched;
}
static int ms_parser_test(void) {
    const struct in6_addr loop=IN6ADDR_LOOPBACK_INIT,any=IN6ADDR_ANY_INIT;
    const uint32_t exact[4]={0,0,0,htonl(1)},wildcard[4]={0,0,0,0},
                   mapped[4]={0,0,htonl(0x0000ffff),htonl(0x7f000001)},
                   other[4]={htonl(0xfd000000),0,0,htonl(1)};
    struct in6_addr owned6;
    if(inet_pton(AF_INET6,"fd12:3456:789a::2",&owned6)!=1||
       ms_native6_classify(exact,&loop)!=1||
       ms_native6_classify(wildcard,&loop)!=-1||
       ms_native6_classify(mapped,&loop)!=0||
       ms_native6_classify(other,&loop)!=0||
       ms_native6_classify(exact,&any)!=-1||
       ms_native6_classify((const uint32_t*)&owned6,&owned6)!=1||
       ms_native6_classify(wildcard,&owned6)!=-1)return 0;
    const uint32_t local4[4]={htonl(0xc0000201),0,0,0},
                   other4[4]={htonl(0xc0000202),0,0,0},
                   mapped4[4]={0,0,htonl(0x0000ffff),htonl(0xc0000201)};
    if(ms_native4_classify(AF_INET,local4,local4[0])!=1||
       ms_native4_classify(AF_INET,other4,local4[0])!=0||
       ms_native4_classify(AF_INET,wildcard,local4[0])!=-1||
       ms_native4_classify(AF_INET6,wildcard,local4[0])!=-1||
       ms_native4_classify(AF_INET6,mapped4,local4[0])!=-1||
       ms_native4_classify(AF_INET6,other,local4[0])!=0||
       ms_mapped_v4_loopback_classify(AF_INET6,mapped,htonl(INADDR_LOOPBACK))!=1||
       ms_mapped_v4_loopback_classify(AF_INET6,wildcard,htonl(INADDR_LOOPBACK))!=-1||
       ms_mapped_v4_loopback_classify(AF_INET6,exact,htonl(INADDR_LOOPBACK))!=0||
       ms_mapped_v4_loopback_classify(AF_INET6,mapped4,local4[0])!=-1)return 0;
    if(!ms_loopback6_row_test())return 0;
    struct inet_diag_sockopt option={0};
    if(!ms_native_listener_options(&option)||ms_resolved_stub6_options(&option))return 0;
    option.freebind=1;
    if(ms_native_listener_options(&option)||!ms_resolved_stub6_options(&option))return 0;
    option.transparent=1;if(ms_resolved_stub6_options(&option))return 0;
    option.transparent=0;option.bind_address_no_port=1;
    if(ms_resolved_stub6_options(&option))return 0;
    option.bind_address_no_port=0;option.freebind=0;option.transparent=1;
    if(ms_native_listener_options(&option))return 0;
    option.transparent=0;option.bind_address_no_port=1;
    if(ms_native_listener_options(&option))return 0;
    int v=-1;
    const char good[]="populated 0\nfrozen 0\n";
    const char bad[]="populated 0\npopulated 1\n";
    return !ms_value(good,sizeof good-1,"populated",&v)&&v==0&&
      ms_value(bad,sizeof bad-1,"populated",&v)&&
      ms_value(good,sizeof good-2,"populated",&v);
}
""".}
proc dupRaw(fd:cint):cint {.importc:"ms_dup",nodecl.}
proc tagRaw(tag:cstring):cint {.importc:"ms_tag",nodecl.}
proc cgroupRaw(fd:cint; dev,ino:uint64):cint {.importc:"ms_cgroup",nodecl.}
proc cgroupPathRaw(fd:cint; dev,ino:uint64; output:cstring; capacity:csize_t):cint
  {.importc:"ms_cgroup_path",nodecl.}

proc brokerResourcesRaw(parent:cint; device,inode,limit,high:uint64;
                        weight:uint32; quota:uint64; period:uint32; burst:uint64; apply:cint):cint
  {.importc:"ms_broker_resources",nodecl.}
proc cpuRaw(cg:cint; device,inode:uint64; weight:uint32; quota:uint64;
            period:uint32; burst:uint64; apply:cint):cint {.importc:"ms_cpu",nodecl.}
proc cpuTestRaw():cint {.importc:"ms_cpu_test",nodecl.}
proc memoryTestRaw():cint {.importc:"ms_memory_test",nodecl.}
proc serviceResourcesRaw(cg:cint; device,inode,memory,high:uint64; tasks,weight:uint32;
                         quota:uint64; period:uint32; burst:uint64):cint
  {.importc:"ms_service_resources",nodecl.}

proc resourceSampleRaw(cg:cint; device,inode:uint64; field:cuint; text:cstring; cap:csize_t):cint
  {.importc:"ms_resource_sample",nodecl.}
proc brokerPinRaw(parent:cint; device,inode:uint64; child:ptr uint64):cint
  {.importc:"ms_broker_pin",nodecl.}

proc sampledUnsigned(value:string; allowMax=false):JsonNode =
  if allowMax and value=="max":return %"max"
  if value.len==0 or not value.allCharsInSet({'0'..'9'}):return newJNull()
  try:
    let n=parseBiggestUInt(value)
    if n<=uint64(high(int64)):return %int64(n)
  except ValueError:discard
  newJNull()

proc sampledCounters(text:string; keys:openArray[string]):JsonNode =
  if text.len<2 or text[^1]!='\n':return newJNull()
  result=newJObject()
  for key in keys:result[key]=newJNull()
  for line in text[0..^2].splitLines:
    let parts=line.splitWhitespace()
    if parts.len!=2:return newJNull()
    if result.hasKey(parts[0]):
      if result[parts[0]].kind!=JNull:return newJNull()
      let v=sampledUnsigned(parts[1])
      if v.kind==JNull:return newJNull()
      result[parts[0]]=v

proc sampledCpuMax(text:string):JsonNode =
  let parts=text.splitWhitespace()
  if parts.len!=2:return newJNull()
  let quota=sampledUnsigned(parts[0],true)
  let period=sampledUnsigned(parts[1])
  if quota.kind==JNull or period.kind==JNull:return newJNull()
  %*{"quota_us":quota,"period_us":period}

proc resourceSampleSelfTest():bool =
  let counters=sampledCounters("usage_usec 12\nnr_periods 2\nfuture_counter 4\n",
    ["usage_usec","nr_periods","nr_bursts"])
  counters["usage_usec"].getBiggestInt==12 and counters["nr_bursts"].kind==JNull and
    sampledCounters("usage_usec 1\nusage_usec 2\n",["usage_usec"]).kind==JNull and
    sampledCounters("usage_usec 1",["usage_usec"]).kind==JNull and
    sampledUnsigned("max",true).getStr=="max" and sampledUnsigned("-1").kind==JNull and
    sampledUnsigned("9223372036854775808").kind==JNull and
    sampledCpuMax("max 100000\n")["period_us"].getInt==100000 and
    sampledCpuMax("max 100000 extra\n").kind==JNull

proc sampleOwnedResources*(pin:ServicePin; deadline:int64):JsonNode =
  ## Only administrative callers use this bounded snapshot. Counters
  ## and controls are sampled, not atomic and not an admission receipt.
  ## Unavailable fields stay null and never revoke an otherwise valid
  ## owner merely because optional telemetry is unavailable.
  const names=["cpu_stat","cpu_weight","cpu_max","cpu_max_burst_us",
    "memory_current_bytes","memory_max_bytes","memory_high_bytes","memory_events",
    "pids_current","pids_max","effective_cpus"]
  result= %*{"sampled_non_atomic":true}
  for i,name in names:
    result[name]=newJNull()
    if remainingMillis(deadline)<=0:continue
    var raw=newString(4096)
    let n=resourceSampleRaw(pin.fd,pin.device,pin.inode,cuint(i),
      cast[cstring](addr raw[0]),csize_t(raw.len))
    if n<2 or int(n)>=raw.len:continue
    raw.setLen(int(n))
    if raw[^1]!='\n':continue
    case i
    of 0:
      result[name]=sampledCounters(raw,["usage_usec","user_usec","system_usec",
        "nr_periods","nr_throttled","throttled_usec","nr_bursts","burst_usec"])
    of 2:result[name]=sampledCpuMax(raw)
    of 7:
      result[name]=sampledCounters(raw,["low","high","max","oom","oom_kill","oom_group_kill"])
    of 10:
      try:
        # Keep replies bounded even on very large or fragmented CPU sets.
        let cpus=cpuList(parseKernelCpuList(raw))
        if cpus.len<=512:result[name]= %cpus
      except ValueError:discard
    else:result[name]=sampledUnsigned(raw[0..^2],i == 5 or i == 6 or i == 9)

proc sampleBrokerResources*(parent:ServicePin; deadline:int64):JsonNode =
  if remainingMillis(deadline)<=0:return newJNull()
  var child:uint64
  let fd=brokerPinRaw(parent.fd,parent.device,parent.inode,addr child)
  if fd<3:return newJNull()
  defer:discard posix.close(fd)
  result=sampleOwnedResources(ServicePin(fd:fd,device:parent.device,inode:child),deadline)

proc limitBrokerResources*(parent:ServicePin; limit:int64; cpu:CpuPolicy; memoryHigh:int64):bool =
  limit>0 and memoryHigh in 0'i64..limit and validCpuPolicy(cpu) and
    brokerResourcesRaw(parent.fd,parent.device,parent.inode,uint64(limit),uint64(memoryHigh),
      uint32(cpu.weight),uint64(cpu.quotaUs),uint32(cpu.periodUs),uint64(cpu.burstUs),1)==1

proc verifyBrokerResources*(parent:ServicePin; limit:int64; cpu:CpuPolicy; memoryHigh:int64):bool =
  limit>0 and memoryHigh in 0'i64..limit and validCpuPolicy(cpu) and
    brokerResourcesRaw(parent.fd,parent.device,parent.inode,uint64(limit),uint64(memoryHigh),
      uint32(cpu.weight),uint64(cpu.quotaUs),uint32(cpu.periodUs),uint64(cpu.burstUs),0)==1

proc applyServiceCpu*(pin:ServicePin; cpu:CpuPolicy):bool =
  validCpuPolicy(cpu) and cpuRaw(pin.fd,pin.device,pin.inode,uint32(cpu.weight),
    uint64(cpu.quotaUs),uint32(cpu.periodUs),uint64(cpu.burstUs),1)==0

proc verifyServiceCpu*(pin:ServicePin; cpu:CpuPolicy):bool =
  validCpuPolicy(cpu) and cpuRaw(pin.fd,pin.device,pin.inode,uint32(cpu.weight),
    uint64(cpu.quotaUs),uint32(cpu.periodUs),uint64(cpu.burstUs),0)==0

proc pinnedCgroupPath*(pin:ServicePin):tuple[path:string,level:int] =
  var value=newString(4096)
  let level=cgroupPathRaw(pin.fd,pin.device,pin.inode,cast[cstring](addr value[0]),csize_t(value.len))
  let size=value.find('\0')
  check(level in 1..255 and size in 1..4095,"service.cgroup","exact nft cgroup path unavailable")
  value.setLen(size)
  (value,int(level))
proc leafCreateRaw(parent:cint; dev,ino:uint64; tag:cstring; pin,events:ptr cint;
                   leafdev,leafino:ptr uint64):cint {.importc:"ms_leaf_create",nodecl.}
proc leafPinRaw(parent:cint; dev,ino:uint64; tag:cstring; pin,events:ptr cint;
                leafdev,leafino:ptr uint64):cint {.importc:"ms_leaf_pin",nodecl.}
proc leafRetireRaw(parent:cint; dev,ino:uint64; tag:cstring; pin,events:cint;
                   leafdev,leafino:uint64):cint {.importc:"ms_leaf_retire",nodecl.}
proc affinityInventoryRaw(cg:cint; dev,ino:uint64; text:cstring; cap:csize_t;
                          mask:ptr uint32):cint {.importc:"ms_affinity_inventory",nodecl.}
proc cpusetRaw(cg:cint; dev,ino:uint64; expected:cstring; apply:cint):cint
  {.importc:"ms_cpuset",nodecl.}

proc serviceCpuCapacity*(parent:ServicePin):seq[int] =
  ## Read once at preparation, from the exact authenticated parent and
  ## the broker's actual inherited affinity (online/cpuset intersection).
  var text=newString(32768)
  var mask:array[2048,uint32]
  let n=affinityInventoryRaw(parent.fd,parent.device,parent.inode,
    cast[cstring](addr text[0]),csize_t(text.len),addr mask[0])
  check(n in 2..32767,"service.affinity","effective CPU inventory unavailable")
  text.setLen(int(n))
  for cpu in parseKernelCpuList(text):
    if (mask[cpu div 32] and (1'u32 shl (cpu mod 32)))!=0:result.add(cpu)
  check(validCpuIds(result),"service.affinity","empty effective CPU capacity")

proc pinPrivateExecRaw(path:cstring):cint {.importc:"ms_pin_private_exec",nodecl.}
proc spawnRaw(cg:cint; cgdev,cgid:uint64; ns:cint; nsdev,nsino:uint64;
              exe,config,authConfig,sink:cint; uid,gid,caps,nofile:uint32; memory,high:uint64; tasks,weight:uint32;
              quota:uint64; period:uint32; burst:uint64; cpus:cstring; affinity:ptr uint32; hostDns:cint;
              profile:cstring; argv:cstringArray;
              pidfd,events,status,owner:ptr cint; pid:ptr uint32):cint {.importc:"ms_spawn",nodecl.}
proc torrentStorageLockRaw(fd:cint; uid:uint32):cint {.importc:"ms_torrent_storage_lock",nodecl.}
proc workloadSpawnRaw(cg:cint; device,inode:uint64; executable,plan,storageLock:cint;
                       stdio:ptr cint; uid,gid:uint32; groups:ptr uint32; count:csize_t;
                       kind:cint; generation:cstring; weight:uint32; quota:uint64; period:uint32; burst:uint64;
                       pidfd,events,status,owner,channel:ptr cint;
                       pid:ptr uint32):cint {.importc:"ms_workload_spawn",nodecl.}
proc workloadReapRaw(pidfd:cint; status:ptr cint):cint {.importc:"ms_workload_reap",nodecl.}
proc workloadPrivacyRaw(cg:cint; device,inode:uint64; kind,apply:cint):cint
  {.importc:"ms_workload_privacy",nodecl.}
proc workloadExecCurrentRaw(pidfd:cint; pid:uint32; label:cstring; device,inode:uint64):cint
  {.importc:"ms_workload_exec_current",nodecl.}
proc execStatusRaw(fd,pidfd:cint):cint {.importc:"ms_exec_status",nodecl.}
proc killRaw(cg:cint; device,id:uint64; events:cint):cint {.importc:"ms_kill",nodecl.}
proc emptyRaw(events:cint):cint {.importc:"ms_empty",nodecl.}
proc reapRaw(pidfd:cint; passed:ptr cint):cint {.importc:"ms_reap",nodecl.}
proc probeSpawnRaw(cg:cint; cgdev,cgid:uint64; ns:cint; nsdev,nsino:uint64; sink:cint;
                   uid,gid,nofile:uint32; memory,high:uint64; tasks,weight:uint32; quota:uint64;
                   period:uint32; burst:uint64; hostDns,notify,ack:cint;
                   operation:ProbeOperation; context:pointer;
                   pidfd,events,owner:ptr cint):cint {.importc:"ms_probe_spawn",nodecl.}
proc aliveRaw(pidfd:cint):cint {.importc:"ms_alive",nodecl.}
proc serviceLabelRaw(pidfd:cint; pid:uint32; label:cstring):cint {.importc:"ms_service_label",nodecl.}
proc parserTestRaw():cint {.importc:"ms_parser_test",nodecl.}
proc controllerTestRaw():cint {.importc:"ms_controller_test",nodecl.}
proc serviceNofileRaw(pidfd:cint; pid,nofile:uint32):cint {.importc:"ms_service_nofile",nodecl.}
proc privateServiceCurrentRaw(cg:cint; device,inode:uint64; pidfd:cint; pid:uint32;
                              execDevice,execInode,netDevice,netInode:uint64):cint
  {.importc:"ms_private_service_current",nodecl.}
proc workerTestRaw():cint {.importc:"ms_worker_test",nodecl.}
proc engineFilterTestRaw():cint {.importc:"ms_engine_filter_test",nodecl.}

proc privateEngineCapabilityPolicyAvailable*():bool =
  ## Pure qualification of the native filter's supported ABI and
  ## generated instructions. Actual installation is mandatory in the
  ## isolated service child before exec, and failure aborts startup.
  engineFilterTestRaw()==1

proc tunFdinfoTestRaw():cint {.importc:"ms_tun_fdinfo_test",nodecl.}
proc tunQueueRaw(cg:cint; device,inode:uint64; pidfd:cint; pid:uint32;
                 ns:cint; nsDevice,nsInode:uint64; nofile:cuint; name:cstring;
                 multiQueue:cint; descriptor:ptr cint; deadline:int64):cint {.importc:"ms_tun_queue",nodecl.}
proc workerPopulationRaw(cg:cint; device,inode:uint64; pidfd:cint; pid,expected:uint32;
                         wanted:ptr uint32; deadline:int64):cint
  {.importc:"ms_worker_population",nodecl.}
proc transparentSocketsRaw(protocol,port:cuint; uid:uint32; cg:uint64;
                           families:cuint; cookies:ptr uint64; capacity:cuint; deadline:int64):cint
  {.importc:"ms_owned_transparent_sockets",nodecl.}
proc descriptorReceiptRaw():cint {.importc:"ms_qualify_descriptor_receipt",nodecl.}

proc qualifyDescriptorReceipt*():cint =
  ## Keep the static C entrypoint within this translation unit.
  ## Only the broker's authorized probe callback invokes this wrapper.
  descriptorReceiptRaw()
proc emptyPrivateInternetRaw(ns:cint; device,inode:uint64; deadline:int64):cint
  {.importc:"ms_empty_private_internet",nodecl.}

proc privateInternetSocketsEmpty*(network:ServicePin; deadline:int64):bool =
  ## Only a pinned current network namespace and a complete empty dump qualify.
  emptyPrivateInternetRaw(network.fd,network.device,network.inode,deadline)==0

proc privateStartupSocketsRaw(ns:cint; device,inode:uint64; port:cuint; uid:uint32;
                              cgroup,listener:uint64; allowMappedV4:cint; deadline:int64):cint
  {.importc:"ms_private_startup_sockets",nodecl.}
proc startupInventoryTestRaw():cint {.importc:"ms_startup_inventory_selftest",nodecl.}

proc inspectPrivateStartupSockets*(network:ServicePin; port:cuint; uid:uint32;
                                  cgroup,listener:uint64; deadline:int64;
                                  allowMappedV4 = false):cint =
  ## 0 = only the authenticated listener remains; 1 = complete inventory
  ## still contains another live socket; -1 = uncertain or changed owner.
  privateStartupSocketsRaw(network.fd,network.device,network.inode,port,uid,cgroup,listener,
    cint(allowMappedV4),deadline)

proc ownedIpv4Raw(address:cstring; protocol,port:cuint; uid:uint32;
                  cgroup:uint64; unconnected,allowMappedV4:cint; deadline:int64;
                  identity:ptr uint64):cint {.importc:"ms_owned_ipv4_socket",nodecl.}

proc inspectIpv4ServiceSocket*(address:string; protocol,port:cuint; uid:uint32;
                               cgroup:uint64; unconnected:bool; deadline:int64;
                               identity:var uint64; allowMappedV4 = false):cint =
  ## 0 = exact verified socket; 1 = complete inventory proves absence;
  ## -1 = conflicting, changed, or unavailable inventory. The caller
  ## supplies authenticated namespace and cgroup ownership, not a path.
  ownedIpv4Raw(address.cstring,protocol,port,uid,cgroup,cint(unconnected),
    cint(allowMappedV4),deadline,addr identity)

proc controlPairRaw(clientUid:uint32; clientCgroup:uint64; serviceUid:uint32;
                    serviceCgroup:uint64; allowMappedV4:cint; deadline:int64;
                    receipt:ptr PrivateControlReceipt):cint
  {.importc:"ms_inspect_private_control_pair",nodecl.}
proc controlPairTestRaw():cint {.importc:"ms_control_pair_selftest",nodecl.}

proc inspectPrivateControlPair*(clientUid:uint32; clientCgroup:uint64; serviceUid:uint32;
                                serviceCgroup:uint64; deadline:int64;
                                receipt:var PrivateControlReceipt;
                                allowMappedV4 = false):bool =
  ## The caller owns the current private namespace and both service leaves.
  ## Seed the client/listener cookies and exact ports; once captured, the
  ## accepted cookie may only be read back, never replaced.
  controlPairRaw(clientUid,clientCgroup,serviceUid,serviceCgroup,
    cint(allowMappedV4),deadline,addr receipt)==0

proc ownedLoopbackRaw(address:cstring; protocol,port:cuint; uid:uint32;
                      cgroup:uint64; unconnected:cint; deadline:int64;
                      identity:ptr uint64):cint {.importc:"ms_owned_loopback_socket",nodecl.}

proc inspectLoopbackServiceSocket*(address:string; protocol,port:cuint; uid:uint32;
                                   cgroup:uint64; unconnected:bool; deadline:int64;
                                   identity:var uint64):cint =
  ## Exact numeric IPv4 or native IPv6 loopback owner. Never accept a
  ## wildcard, mapped socket, changed cookie or ambiguous inventory.
  ownedLoopbackRaw(address.cstring,protocol,port,uid,cgroup,cint(unconnected),deadline,addr identity)

proc pinnedListenerVacantRaw(ns:cint; nsdev,nsino:uint64; cg:cint; cgdev,cgid:uint64;
                             address:cstring; protocol,port:cuint; deadline:int64):cint
  {.importc:"ms_pinned_listener_vacant",nodecl.}

proc nativeListenerBindingVacant*(network,cgroup:ServicePin; address:string;
                                  protocol,port:cuint; deadline:int64):bool =
  ## Read-only preflight, not a reservation or positive listener receipt.
  pinnedListenerVacantRaw(network.fd,network.device,network.inode,cgroup.fd,cgroup.device,cgroup.inode,
    address.cstring,protocol,port,deadline)==1

proc pinnedListenerRaw(ns:cint; nsdev,nsino:uint64; cg:cint; cgdev,cgid:uint64;
                       address:cstring; protocol,port:cuint; uid,boundIfindex:uint32;
                       deadline:int64; identity:ptr uint64):cint
  {.importc:"ms_pinned_listener",nodecl.}

proc inspectNativeListenerSocket*(network,cgroup:ServicePin; address:string;
                                  protocol,port:cuint; uid,boundIfindex:uint32;
                                  deadline:int64; identity:var uint64):cint =
  ## Current namespace and cgroup pins must match before and after the
  ## complete dump. A previously captured cookie must remain identical.
  ## 0 = exact listener, 1 = absence (only without a previous cookie),
  ## -1 = conflict or uncertain inventory. No mutation or new grant.
  pinnedListenerRaw(network.fd,network.device,network.inode,cgroup.fd,cgroup.device,cgroup.inode,
    address.cstring,protocol,port,uid,boundIfindex,deadline,addr identity)

proc pinnedResolvedStub6Raw(ns:cint; nsdev,nsino:uint64; cg:cint; cgdev,cgid:uint64;
                            protocol:cuint; uid:uint32; deadline:int64; identity:ptr uint64):cint
  {.importc:"ms_pinned_resolved_stub6",nodecl.}

proc inspectResolvedStub6*(network,cgroup:ServicePin; protocol:cuint; uid:uint32;
                           deadline:int64; identity:var uint64):cint =
  ## Dedicated exception for the native systemd-resolved IPv6 extra stub.
  ## Exact ::1:53, live loopback, zero mark, native socket and owner pins
  ## are mandatory. No generic listener receives this option exception.
  pinnedResolvedStub6Raw(network.fd,network.device,network.inode,cgroup.fd,cgroup.device,
    cgroup.inode,protocol,uid,deadline,addr identity)

proc pinnedLoopbackRaw(fd:cint; device,inode:uint64):cint
  {.importc:"ms_pinned_loopback",nodecl.}

proc pinnedLoopbackIndex*(network:ServicePin):cint =
  pinnedLoopbackRaw(network.fd,network.device,network.inode)

proc taskLimit*(a:ServiceAllocation):int =
  ## Per-child task bounds come from a verified vendor model, not the
  ## configured worker count alone. 3proxy connection threads and HEV
  ## worker/helper tasks are different allocations. For non-worker
  ## services a conservative explicit hard limit is also enforceable;
  ## it is NOT evidence that the installed vendor can run within it.
  if a.hardTasks!=0:
    check(a.hardTasks in 1..int(high(int32)) and not a.taskModelQualified and
      a.baseTasks==0 and a.threadsPerSession==0 and a.workers==0 and
      a.sessions in 0..2147483647,"service.limits","invalid explicit task ceiling")
    return a.hardTasks
  check(a.taskModelQualified and a.baseTasks in 0..65536 and
    (a.baseTasks>0 or a.workers>0) and
    a.workers in 0..65536 and a.sessions in 0..2147483647 and
    a.threadsPerSession in 0..65536,"service.limits","unqualified task model")
  let n=int64(a.baseTasks)+int64(a.workers)+int64(a.sessions)*int64(a.threadsPerSession)
  check(n in 1'i64..int64(high(int32)),"service.limits","task ceiling overflow")
  int(n)

proc verifyTproxyTaskModel*(a:ServiceAllocation):bool =
  ## Upstream starts worker zero in the process leader, then workers-1
  ## pthreads. HEV tasks/sessions are coroutines, not kernel threads.
  ## Do not double charge the leader or invent per-session threads.
  a.taskModelQualified and a.workers in 1..65535 and a.baseTasks==0 and
    a.threadsPerSession==0 and a.cpus.len==a.workers and validCpuIds(a.cpus) and
    taskLimit(a)==a.workers

proc serviceCharge*(a:ServiceAllocation):ResourceBudget =
  discard taskLimit(a)
  check(a.cpus.len==0 or validCpuIds(a.cpus),"service.affinity","invalid reserved CPU set")
  check(a.nofile in 8..65536 and a.ownerFds in 5..65536 and a.memoryBytes>0 and
    a.memoryHighBytes in 0'i64..a.memoryBytes and validCpuPolicy(a.cpu),
    "service.limits","incomplete service FD, memory or CPU policy")
  result[capProcesses]=1
  result[capWorkers]=int64(a.workers)
  result[capReservedFds]=int64(a.nofile)+int64(a.ownerFds)
  result[capMemory]=a.memoryBytes

proc verifyServiceAllocation*(pin:ServicePin; allocation:ServiceAllocation):bool =
  ## A sealed allocation is not a kernel receipt. Read exact owned
  ## cgroup ceilings only at qualification and lifecycle boundaries.
  try:
    discard serviceCharge(allocation)
    let cpus=if allocation.cpus.len>0:cpuList(allocation.cpus) & "\n" else:""
    (cpus.len==0 or cpusetRaw(pin.fd,pin.device,pin.inode,cpus.cstring,0)==0) and
      serviceResourcesRaw(pin.fd,pin.device,pin.inode,uint64(allocation.memoryBytes),
      uint64(allocation.memoryHighBytes),
      uint32(taskLimit(allocation)),uint32(allocation.cpu.weight),uint64(allocation.cpu.quotaUs),
      uint32(allocation.cpu.periodUs),uint64(allocation.cpu.burstUs))==1
  except CatchableError:false

proc verifyServiceResources*(child:ServiceProcess):bool =
  child!=nil and not child.retired and child.cgroup>=3 and
    verifyServiceAllocation(ServicePin(fd:child.cgroup,device:child.cgroupDevice,
      inode:child.cgroupId),child.allocation) and
    (child.probeWorker or serviceNofileRaw(child.pidfd,child.pid,uint32(child.allocation.nofile))==1) and
    (not child.privateExec or privateServiceCurrentRaw(child.cgroup,child.cgroupDevice,
      child.cgroupId,child.pidfd,child.pid,child.execDevice,child.execInode,
      child.netDevice,child.netInode)==1)

proc partitionServiceResources*(allocations:openArray[ServiceAllocation];
                                reservation:ResourceBudget):ResourceBudget =
  ## Physical costs of each child are additive; logical sessions are
  ## accounted separately by the shared data-plane reservation, not
  ## granted or multiplied by this function.
  check(allocations.len in 1..65536,"service.limits","empty or excessive owner set")
  var ceiling=reservation
  check(ceiling[capBpfMemory]>=0 and ceiling[capMemory]>=ceiling[capBpfMemory],
    "service.limits","BPF memory overlaps service memory")
  ceiling[capMemory]-=ceiling[capBpfMemory]
  for a in allocations:
    let amount=serviceCharge(a)
    checkReservation(result,amount,ceiling,"service.limits")
    for kind in ResourceKind:result[kind]+=amount[kind]

proc serviceCgroupTag*(transaction:string; reservation:uint64; role:ServiceRole;
                       ordinal:int):string =
  check(transaction.len==32 and transaction.allCharsInSet({'0'..'9','a'..'f'}) and
    reservation!=0 and ordinal in 0..65535,"service.cgroup","invalid durable intent identity")
  result="mn-" & transaction & "-" & $reservation & "-" & toLowerAscii($role) & "-" & $ordinal
  check(tagRaw(result.cstring)==1,"service.cgroup","invalid owner leaf name")

proc workloadCgroupTag*(transaction:string; reservation:uint64):string =
  check(transaction.len==32 and transaction.allCharsInSet({'0'..'9','a'..'f'}) and
    reservation!=0,"workload.cgroup","invalid durable intent identity")
  result="mn-" & transaction & "-" & $reservation & "-workload"
  check(tagRaw(result.cstring)==1,"workload.cgroup","invalid owner leaf name")

proc serviceProfile(role:ServiceRole):string =
  case role
  of srProxy:"app-veth-private-proxy"
  of srHevProxy:"app-veth-hev-server"
  of srTproxy:"app-veth-hev-tproxy"
  of srTunnel:"app-veth-hev-tunnel"
  of srResolver:"app-veth-dns-tls"
  of srCache:"app-veth-dns-cache"

proc serviceArguments(role:ServiceRole):seq[string] =
  case role
  of srProxy: @["3proxy","/proc/self/fd/3"]
  of srHevProxy: @["hev-socks5-server","/proc/self/fd/3"]
  of srTproxy: @["hev-socks5-tproxy","/proc/self/fd/3"]
  of srTunnel: @["hev-socks5-tunnel","/proc/self/fd/3"]
  of srResolver: @["stubby","-C","/proc/self/fd/3"]
  of srCache: @["dnsmasq","--keep-in-foreground","-C","/proc/self/fd/3","--pid-file"]

proc privateServiceExecutable*(role:ServiceRole):string =
  # This is the packaged role registry, identical to the enforcing
  # AppArmor transitions. Neither configuration nor caller chooses a
  # binary. A missing optional Tunnel must not affect other roles.
  case role
  of srProxy:"__INSTALLER_PATH_DIR_USR__/bin/3proxy"
  of srHevProxy:"__INSTALLER_PATH_DIR_USR__/bin/hev-socks5-server"
  of srTproxy:"__INSTALLER_PATH_DIR_USR__/bin/hev-socks5-tproxy"
  of srTunnel:"__INSTALLER_PATH_DIR_USR__/bin/hev-socks5-tunnel"
  else:""

proc serviceOwnerSelfTest*():bool =
  for role in ServiceRole:
    let path=privateServiceExecutable(role)
    if role in {srProxy,srHevProxy,srTproxy,srTunnel}:
      if path!="__INSTALLER_PATH_DIR_USR__/bin/" & serviceArguments(role)[0]:return false
      for other in {srProxy,srHevProxy,srTproxy,srTunnel}:
        if role!=other and path==privateServiceExecutable(other):return false
    elif path.len!=0:return false
  for role in ServiceRole:
    if serviceProfile(role).len==0 or "/proc/self/fd/3" notin serviceArguments(role):return false
    for other in ServiceRole:
      if role!=other and (serviceProfile(role)==serviceProfile(other) or
        serviceArguments(role)==serviceArguments(other)):return false
  if workloadCgroupTag(repeat('a',32),1)!="mn-" & repeat('a',32) & "-1-workload":return false
  if parserTestRaw()!=1 or controllerTestRaw()!=1 or workerTestRaw()!=1 or tunFdinfoTestRaw()!=1 or
      controlPairTestRaw()!=1 or startupInventoryTestRaw()!=1 or
      not privateEngineCapabilityPolicyAvailable() or
      cpuTestRaw()!=1 or memoryTestRaw()!=1 or not resourceSampleSelfTest() or
      tagRaw("../foreign")==1:return false
  let tag=serviceCgroupTag(repeat('a',32),1,srProxy,0)
  if tag!="mn-" & repeat('a',32) & "-1-srproxy-0":return false
  let a=ServiceAllocation(nofile:100,ownerFds:5,workers:4,sessions:16,
    memoryBytes:4096,cpu:CpuPolicy(weight:100,periodUs:100000),
    baseTasks:2,threadsPerSession:1,taskModelQualified:true)
  if taskLimit(a)!=22:return false
  var hev=a
  hev.baseTasks=0
  hev.threadsPerSession=0
  hev.cpus= @[0,1,2,3]
  if taskLimit(hev)!=4 or not verifyTproxyTaskModel(hev):return false
  hev.baseTasks=1
  if verifyTproxyTaskModel(hev):return false
  hev.baseTasks=0
  hev.threadsPerSession=1
  if verifyTproxyTaskModel(hev):return false
  hev.threadsPerSession=0
  hev.cpus= @[0,1]
  if verifyTproxyTaskModel(hev):return false
  var cap:ResourceBudget
  cap[capProcesses]=2
  cap[capWorkers]=8
  cap[capReservedFds]=210
  cap[capMemory]=8192
  if partitionServiceResources([a,a],cap)[capReservedFds]!=210:return false
  cap[capBpfMemory]=1
  var refused=false
  try:discard partitionServiceResources([a,a],cap)
  except ValueError:refused=true
  if not refused:return false
  var invalid=a
  invalid.cpu.weight=0
  refused=false
  try:discard serviceCharge(invalid)
  except ValueError:refused=true
  if not refused:return false
  invalid=a
  invalid.taskModelQualified=false
  refused=false
  try:discard taskLimit(invalid)
  except ValueError:refused=true
  refused

proc closeFd(fd:var cint) =
  if fd>=3:discard posix.close(fd)
  fd= -1

proc ownedLeaf(parent:ServicePin; tag:string):ServiceCgroup =
  check(tagRaw(tag.cstring)==1 and cgroupRaw(parent.fd,parent.device,parent.inode)==1,
    "service.cgroup","untrusted parent or intent")
  let fd=dupRaw(parent.fd)
  check(fd>=3,"service.cgroup","cannot retain parent ownership")
  ServiceCgroup(parent:ServicePin(fd:fd,device:parent.device,inode:parent.inode),
    pin:ServicePin(fd: -1),tag:tag,events: -1,state:scgUncertain)

proc createServiceCgroup*(parent:ServicePin; tag:string):ServiceCgroup =
  ## The enclosing transaction MUST persist the tag and exact parent
  ## identity before calling. Retain the receipt even on uncertainty.
  result=ownedLeaf(parent,tag)
  if leafCreateRaw(result.parent.fd,result.parent.device,result.parent.inode,tag.cstring,
    addr result.pin.fd,addr result.events,addr result.pin.device,addr result.pin.inode)==1:
    result.state=scgPinned

proc recoverServiceCgroup*(parent:ServicePin; tag:string; device,inode:uint64):ServiceCgroup =
  ## Only a previously read-back, same-boot journal identity permits
  ## recovery of an existing leaf. An unresolved intent may prove
  ## absence but cannot authorize termination of an arbitrary cgroup.
  result=ownedLeaf(parent,tag)
  if inode!=0:
    result.pin.device=device
    result.pin.inode=inode
    case leafPinRaw(result.parent.fd,result.parent.device,result.parent.inode,tag.cstring,
      addr result.pin.fd,addr result.events,addr result.pin.device,addr result.pin.inode)
    of 1:result.state=scgPinned
    of 0:
      result.state=scgAbsent
      closeFd(result.parent.fd)
    else:discard
  else:
    if leafRetireRaw(result.parent.fd,result.parent.device,result.parent.inode,tag.cstring,
      -1,-1,0,0)==1:
      result.state=scgAbsent
      closeFd(result.parent.fd)

proc recoverNamespaceRaw(cg:cint; device,inode,nsdev,nsino:uint64; deadline:int64):cint
  {.importc:"ms_recover_namespace",nodecl.}

proc recoverServiceNamespace*(leaf:ServiceCgroup; device,inode:uint64; deadline:int64):ServicePin =
  ## Borrow an exact journalled namespace from a still-authenticated
  ## process before terminating the leaf. An unavailable pin is unknown,
  ## not proof that the kernel namespace or its references disappeared.
  result.fd= -1
  if leaf==nil or leaf.state!=scgPinned or inode==0 or remainingMillis(deadline)<=0:return
  result.fd=recoverNamespaceRaw(leaf.pin.fd,leaf.pin.device,leaf.pin.inode,device,inode,deadline)
  if result.fd>=3:
    result.device=device
    result.inode=inode

proc recoveryCgroupEmpty*(leaf:ServiceCgroup):bool =
  ## Independent population receipt. Never infer emptiness from a
  ## successful termination request or from an unresolved leaf intent.
  leaf!=nil and (leaf.state==scgAbsent or
    (leaf.state==scgPinned and
      cgroupRaw(leaf.pin.fd,leaf.pin.device,leaf.pin.inode)==1 and
      emptyRaw(leaf.events)==1))

proc closeRecoveryCgroup*(leaf:ServiceCgroup) =
  ## Release observation descriptors without removing any kernel object.
  if leaf==nil:return
  closeFd(leaf.events)
  closeFd(leaf.pin.fd)
  closeFd(leaf.parent.fd)
  if leaf.state!=scgAbsent:leaf.state=scgUncertain

proc terminateServiceCgroup*(leaf:ServiceCgroup):bool =
  ## Call only after attempting independent gate revocation. A failed
  ## gate receipt must not prevent termination of an exact owned leaf,
  ## but it forbids removing the fences or releasing its reservation.
  if leaf==nil or leaf.state==scgAbsent:return true
  if leaf.state!=scgPinned:return false
  killRaw(leaf.pin.fd,leaf.pin.device,leaf.pin.inode,leaf.events)==0

proc awaitServiceCgroupEmpty*(leaf:ServiceCgroup; deadline:int64):bool =
  ## A successful cgroup.kill write is not a population receipt. Wait
  ## only for cgroup.events notifications; the absolute cleanup deadline
  ## remains authoritative even if the broker has received SIGTERM.
  if leaf==nil or leaf.state==scgAbsent:return true
  if leaf.state!=scgPinned or leaf.events<3:return false
  while true:
    if cgroupRaw(leaf.pin.fd,leaf.pin.device,leaf.pin.inode)!=1:return false
    case emptyRaw(leaf.events)
    of 1:return true
    of 0:discard
    else:return false
    let left=remainingMillis(deadline)
    if left<=0:return false
    var watched=TPollfd(fd:leaf.events,events:cshort(POLLPRI))
    let ready=posix.poll(addr watched,Tnfds(1),cint(min(left,int64(high(cint)))))
    if ready<0 and errno==EINTR:continue
    # kernfs may deliver POLLERR together with the population event.
    if ready<=0 or (watched.revents and (POLLHUP or POLLNVAL))!=0 or
        (watched.revents and POLLPRI)==0:return false

proc retireServiceCgroup*(leaf:ServiceCgroup):ServiceRetireState =
  ## Requires prior retirement of all process/BPF references. Do not
  ## remove a populated group or an unexpected replacement object.
  if leaf==nil or leaf.state==scgAbsent:return stRetired
  case leafRetireRaw(leaf.parent.fd,leaf.parent.device,leaf.parent.inode,leaf.tag.cstring,
    leaf.pin.fd,leaf.events,leaf.pin.device,leaf.pin.inode)
  of 1:
    closeFd(leaf.events)
    closeFd(leaf.pin.fd)
    closeFd(leaf.parent.fd)
    leaf.state=scgAbsent
    stRetired
  of 0:stPending
  else:
    leaf.state=scgUncertain
    stUncertain

proc verifyTorrentStorageLock*(fd:cint; uid:uint32):bool =
  torrentStorageLockRaw(fd,uid)==1

proc startWorkload*(leaf:ServiceCgroup; executable,plan:cint; stdio:array[3,cint];
                    identity:WorkloadLaunchIdentity; generation:string; cpu:CpuPolicy;
                    storageLock= -1.cint):WorkloadLaunch =
  ## The enclosing lease transaction must have durably recorded the
  ## cgroup and all independent closed gates before this mutation.
  check(leaf!=nil and leaf.state==scgPinned and identity.uid!=0 and identity.gid!=0 and
    identity.groups.len<=256 and validCpuPolicy(cpu) and generation.len==64 and
    generation.allCharsInSet({'a'..'f','0'..'9'}),
    "workload.owner","unqualified native launch")
  var executableIdentity:Stat
  check(executable>=3 and fstat(executable,executableIdentity)==0 and
    S_ISREG(executableIdentity.st_mode) and executableIdentity.st_ino!=0,
    "workload.owner","pinned executable identity unavailable")
  result=WorkloadLaunch(pidfd: -1,events: -1,execStatus: -1,channel: -1,cgroup: -1,
    cgroupDevice:leaf.pin.device,cgroupId:leaf.pin.inode,exitStatus: -1,
    execDevice:uint64(executableIdentity.st_dev),execInode:uint64(executableIdentity.st_ino),
    kind:identity.kind,
    expectedLabel:["labwc-app","labwc-chatgpt","labwc-qbittorrent","labwc-app","labwc-webapp-supervisor"][ord(identity.kind)])
  let groups=if identity.groups.len==0:nil else:unsafeAddr identity.groups[0]
  check(workloadSpawnRaw(leaf.pin.fd,leaf.pin.device,leaf.pin.inode,executable,plan,storageLock,
    unsafeAddr stdio[0],identity.uid,identity.gid,groups,csize_t(identity.groups.len),
    cint(ord(identity.kind)),generation.cstring,uint32(cpu.weight),uint64(cpu.quotaUs),
    uint32(cpu.periodUs),uint64(cpu.burstUs),addr result.pidfd,addr result.events,
    addr result.execStatus,addr result.cgroup,addr result.channel,addr result.pid)==0,
    "workload.owner","atomic cgroup launch failed")

proc verifyWorkloadLaunch*(child:WorkloadLaunch):bool =
  child!=nil and not child.retired and not child.killIssued and child.cgroup>=3 and
    workloadExecCurrentRaw(child.pidfd,child.pid,child.expectedLabel.cstring,
      child.execDevice,child.execInode)==1 and
    workloadPrivacyRaw(child.cgroup,child.cgroupDevice,child.cgroupId,cint(ord(child.kind)),0)==0

proc observeWorkloadExec*(child:WorkloadLaunch):ServiceExecState =
  if child==nil or child.retired or child.killIssued or aliveRaw(child.pidfd)!=1:return seFailed
  if child.executed:return (if verifyWorkloadLaunch(child):seExecuted else:seFailed)
  case execStatusRaw(child.execStatus,child.pidfd)
  of 0:sePending
  of 1:
    if not verifyWorkloadLaunch(child):return seFailed
    closeFd(child.execStatus)
    child.executed=true
    seExecuted
  else:seFailed

proc workloadWatches*(child:WorkloadLaunch):seq[ServiceWatch] =
  if child==nil or child.retired:return
  if not child.reaped:result.add(ServiceWatch(kind:swLeader,fd:child.pidfd,events:cshort(POLLIN)))
  if not child.executed and not child.killIssued:
    result.add(ServiceWatch(kind:swExec,fd:child.execStatus,events:cshort(POLLIN)))
  if child.killIssued or child.reaped:
    result.add(ServiceWatch(kind:swPopulation,fd:child.events,events:cshort(POLLPRI)))

proc closeWorkloadChannel*(child:WorkloadLaunch) =
  if child!=nil:closeFd(child.channel)

proc beginWorkloadRetirement*(child:WorkloadLaunch):bool =
  if child==nil or child.retired:return true
  if child.killIssued:return true
  closeWorkloadChannel(child)
  if killRaw(child.cgroup,child.cgroupDevice,child.cgroupId,child.events)!=0:return false
  child.killIssued=true
  closeFd(child.execStatus)
  true

proc observeWorkloadRetirement*(child:WorkloadLaunch):ServiceRetireState =
  if child==nil or child.retired:return stRetired
  if not child.killIssued:return stUncertain
  if not child.reaped:
    var status:cint
    case workloadReapRaw(child.pidfd,addr status)
    of 1:
      child.exitStatus=int(status)
      child.reaped=true
    of 0:discard
    else:return stUncertain
  let empty=emptyRaw(child.events)
  if empty<0:return stUncertain
  if not child.reaped or empty==0:return stPending
  closeFd(child.pidfd)
  closeFd(child.events)
  closeFd(child.cgroup)
  child.retired=true
  stRetired

proc startServiceInternal(role:ServiceRole; cgroup,network:ServicePin; executable,config,sink:cint;
                   uid,gid,payloadUid:uint32; allocation:ServiceAllocation;
                   arguments:openArray[string]; budget:ResourceBudget;
                   privateCapsQualified=false; hostNamespace=false;
                   authConfig = -1.cint):ServiceProcess =
  ## The argument vector is constructed only by the typed service adapter
  ## from reviewed vendor CLI syntax. Config fd 3 (and sealed auth fd 4
  ## strictly for srHevProxy) are the only inherited private descriptors.
  let hostDns=role in {srResolver,srCache} or (hostNamespace and role==srProxy)
  check(uid!=0 and gid!=0 and (if hostDns:payloadUid==0 else:uid!=payloadUid and payloadUid!=0),
    "service.owner","invalid service/workload identity boundary")
  check((authConfig == -1 or authConfig >= 3) and ((role == srHevProxy) == (authConfig >= 3)),
    "service.owner","sealed auth descriptor restricted to HEV proxy server")
  let required=serviceCharge(allocation)
  let empty:ResourceBudget=default(ResourceBudget)
  checkReservation(empty,required,budget,"service.owner")
  let tasks=taskLimit(allocation)
  check(arguments.len in 2..16,"service.owner","invalid vendor invocation")
  var hasConfig=false
  for arg in arguments:
    check(arg.len in 1..256 and '\0' notin arg and '\n' notin arg,
      "service.owner","invalid vendor argument")
    if arg=="/proc/self/fd/3":hasConfig=true
  check(hasConfig,"service.owner","vendor config descriptor missing")
  # Every role, including the private data plane, has one exact argv
  # and an enforcing exec label. A different root-owned ELF or a caller-
  # supplied option must not turn a typed constructor into arbitrary exec.
  check(@arguments==serviceArguments(role) and
    (role in {srTproxy,srTunnel} or not privateCapsQualified),
    "service.owner","unqualified typed service invocation")
  check(allocation.hardTasks==0 or role in {srProxy,srHevProxy,srTunnel},
    "service.limits","explicit task ceiling restricted to non-worker private services")
  check((role==srTproxy and verifyTproxyTaskModel(allocation)) or
    (role==srTunnel and allocation.cpus.len==1 and allocation.workers==0) or
    (role notin {srTproxy,srTunnel} and allocation.cpus.len==0),
    "service.affinity","CPU allocation does not match the selected engine role")
  var caps=0'u32
  case role
  of srTproxy:
    check(privateCapsQualified and privateEngineCapabilityPolicyAvailable(),
      "service.owner","transparent capability confinement unqualified")
    caps=1'u32 shl 13 # CAP_NET_RAW (transparent bind and socket mark)
  of srTunnel:
    check(privateCapsQualified and privateEngineCapabilityPolicyAvailable(),
      "service.owner","tunnel capability confinement unqualified")
    caps=(1'u32 shl 12) or (1'u32 shl 13) # CAP_NET_ADMIN, CAP_NET_RAW
  else:discard
  var executableStat:Stat
  if not hostDns:
    check(executable>=3 and fstat(executable,executableStat)==0 and
      executableStat.st_ino!=0 and network.inode!=0,
      "service.owner","selected executable or namespace identity unavailable")
  result=ServiceProcess(pidfd: -1,events: -1,execStatus: -1,cgroup: -1,
    cgroupDevice:cgroup.device,cgroupId:cgroup.inode,expectedLabel:serviceProfile(role),
    allocation:allocation,privateExec:not hostDns,
    execDevice:uint64(executableStat.st_dev),execInode:uint64(executableStat.st_ino),
    netDevice:network.device,netInode:network.inode)
  let argv=allocCStringArray(@arguments)
  defer:deallocCStringArray(argv)
  let cpus=if allocation.cpus.len>0:cpuList(allocation.cpus) & "\n" else:""
  var mask:array[2048,uint32]
  for cpu in allocation.cpus:mask[cpu div 32]=mask[cpu div 32] or (1'u32 shl (cpu mod 32))
  let affinity=if cpus.len==0:nil else:addr mask[0]
  check(spawnRaw(cgroup.fd,cgroup.device,cgroup.inode,network.fd,network.device,network.inode,
    executable,config,authConfig,sink,uid,gid,caps,uint32(allocation.nofile),
    uint64(allocation.memoryBytes),uint64(allocation.memoryHighBytes),uint32(tasks),uint32(allocation.cpu.weight),
    uint64(allocation.cpu.quotaUs),uint32(allocation.cpu.periodUs),uint64(allocation.cpu.burstUs),(if cpus.len==0:nil else:cpus.cstring),affinity,cint(hostDns),
    result.expectedLabel.cstring,argv,addr result.pidfd,
    addr result.events,addr result.execStatus,addr result.cgroup,addr result.pid)==0,
    "service.owner","native clone/cgroup/credential preparation failed")

proc startService*(role:ServiceRole; cgroup,network:ServicePin; config,sink:cint;
                   uid,gid,payloadUid:uint32; allocation:ServiceAllocation;
                   budget:ResourceBudget; privateCapsQualified=false;
                   authConfig = -1.cint):ServiceProcess =
  let path=privateServiceExecutable(role)
  check(path.len>0,"service.owner","private service role required")
  # Acquire just the selected installed binary at actual launch. The
  # caller cannot substitute another root-owned ELF or hold an obsolete
  # optional engine pin. ms_spawn rechecks and duplicates this exact FD.
  let executable=pinPrivateExecRaw(path.cstring)
  check(executable>=3,"service.owner","selected private executable unavailable or unqualified")
  defer:discard posix.close(executable)
  startServiceInternal(role,cgroup,network,executable,config,sink,uid,gid,payloadUid,
    allocation,serviceArguments(role),budget,privateCapsQualified,authConfig=authConfig)

proc startHostAdminProxy*(cgroup,network:ServicePin; config,sink:cint;
                          uid,gid:uint32; allocation:ServiceAllocation;
                          budget:ResourceBudget):ServiceProcess =
  ## Optional independently scoped local_http 3proxy admin CONNECT owner in H.
  ## Zero capabilities, root-owned verified 3proxy binary, sealed config FD.
  let path=privateServiceExecutable(srProxy)
  check(path.len>0,"service.owner","admin proxy executable required")
  let executable=pinPrivateExecRaw(path.cstring)
  check(executable>=3,"service.owner","selected admin proxy binary unavailable")
  defer:discard posix.close(executable)
  startServiceInternal(srProxy,cgroup,network,executable,config,sink,uid,gid,0'u32,
    allocation,serviceArguments(srProxy),budget,false,hostNamespace=true)

proc startHostDnsService*(role:ServiceRole; cgroup,network:ServicePin; executable,config,sink:cint;
                          uid,gid:uint32; allocation:ServiceAllocation;
                          arguments:openArray[string]; budget:ResourceBudget):ServiceProcess =
  ## Shared infrastructure is not allocated to an arbitrary desktop UID.
  ## The enclosing broker authenticates fixed dedicated service accounts;
  ## the graph rejects identity reuse and verifies the H/BPF boundaries.
  check(role in {srResolver,srCache},"service.owner","host DNS service role required")
  startServiceInternal(role,cgroup,network,executable,config,sink,uid,gid,0,
    allocation,arguments,budget,false)

proc startProbeWorkerInternal(cgroup,network:ServicePin; sink:cint; uid,gid,payloadUid:uint32;
                              allocation:ServiceAllocation; budget:ResourceBudget;
                              operation:ProbeOperation; context:pointer; hostDns:bool; notify,ack:cint):ServiceProcess =
  check(uid!=0 and gid!=0 and (if hostDns:payloadUid==0 else:payloadUid!=0 and uid!=payloadUid) and
    taskLimit(allocation)==1 and allocation.sessions==0 and allocation.workers==0 and allocation.cpus.len==0 and
    operation!=nil and context!=nil and
    (if hostDns:notify == -1 and ack == -1 else:notify>=3 and ack>=3 and notify!=ack and allocation.ownerFds>=9),
    "service.probe","invalid isolated probe owner")
  checkReservation(default(ResourceBudget),serviceCharge(allocation),budget,"service.probe")
  result=ServiceProcess(pidfd: -1,events: -1,execStatus: -1,cgroup: -1,
    cgroupDevice:cgroup.device,cgroupId:cgroup.inode,probeWorker:true,allocation:allocation)
  check(probeSpawnRaw(cgroup.fd,cgroup.device,cgroup.inode,network.fd,network.device,
    network.inode,sink,uid,gid,uint32(allocation.nofile),uint64(allocation.memoryBytes),uint64(allocation.memoryHighBytes),
    1'u32,uint32(allocation.cpu.weight),uint64(allocation.cpu.quotaUs),uint32(allocation.cpu.periodUs),uint64(allocation.cpu.burstUs),
    cint(hostDns),notify,ack,operation,context,addr result.pidfd,addr result.events,addr result.cgroup)==0,
    "service.probe","isolated probe creation failed")

proc startProbeWorker*(cgroup,network:ServicePin; sink:cint; uid,gid,payloadUid:uint32;
                        allocation:ServiceAllocation; budget:ResourceBudget;
                        operation:ProbeOperation; context:pointer; notify,ack:cint):ServiceProcess =
  startProbeWorkerInternal(cgroup,network,sink,uid,gid,payloadUid,allocation,budget,
    operation,context,false,notify,ack)

proc startHostDnsProbeWorker*(cgroup,network:ServicePin; sink:cint; uid,gid:uint32;
                               allocation:ServiceAllocation; budget:ResourceBudget;
                               operation:ProbeOperation; context:pointer):ServiceProcess =
  ## Only a trusted DNS readiness adapter may call this entrypoint after
  ## authorizing the distinct probe owner and exact H listener endpoints.
  ## The C boundary rejects a private namespace for this owner.
  startProbeWorkerInternal(cgroup,network,sink,uid,gid,0,allocation,budget,
    operation,context,true,-1,-1)

proc observeProbeWorker*(child:ServiceProcess):ProbeWorkerResult =
  ## A successful exit and an empty cgroup are both mandatory. No
  ## readiness by pipe EOF, numeric PID, caller assertion or timeout.
  if child==nil or not child.probeWorker or child.killIssued:return pwUncertain
  if child.retired:return (if child.probePassed:pwPassed else:pwFailed)
  if not child.reaped:
    var passed:cint
    case reapRaw(child.pidfd,addr passed)
    of 1:
      child.reaped=true
      child.probePassed=passed==1
    of 0:return pwPending
    else:return pwUncertain
  let empty=emptyRaw(child.events)
  if empty<0:return pwUncertain
  if empty==0:return pwPending
  if not verifyServiceResources(child):child.probePassed=false
  closeFd(child.pidfd)
  closeFd(child.events)
  closeFd(child.cgroup)
  child.retired=true
  if child.probePassed:pwPassed else:pwFailed

proc live*(child:ServiceProcess):bool =
  child!=nil and not child.retired and not child.reaped and child.pidfd>=3 and
    aliveRaw(child.pidfd)==1 and (not child.execConfirmed or child.expectedLabel.len==0 or
      serviceLabelRaw(child.pidfd,child.pid,child.expectedLabel.cstring)==1)

proc observeTproxyWorkers*(child:ServiceProcess; expected:int; deadline:int64):cint =
  ## 1 = exact population and reserved CPU coverage, 0 = still starting,
  ## -1 = invalid/uncertain. No mutation of live worker affinity.
  if not live(child) or not child.execConfirmed or child.expectedLabel!=serviceProfile(srTproxy) or
      expected notin 1..65535 or expected!=child.allocation.workers or
      not verifyTproxyTaskModel(child.allocation) or remainingMillis(deadline)<=0:return -1
  var wanted:array[2048,uint32]
  for cpu in child.allocation.cpus:wanted[cpu div 32]=wanted[cpu div 32] or (1'u32 shl (cpu mod 32))
  let observed=workerPopulationRaw(child.cgroup,child.cgroupDevice,child.cgroupId,
    child.pidfd,child.pid,uint32(expected),addr wanted[0],deadline)
  if not live(child):return -1
  observed

proc observeTunnelQueue*(child:ServiceProcess; network:ServicePin; name:string;
                         deadline:int64; multiQueue = false):cint =
  ## The exec status FD has been closed. The three retained service FDs
  ## plus fdinfo directory/file fit the existing five-owner-FD floor.
  ## 0 is pending only before the first receipt; never adopt replacement.
  if not live(child) or not child.execConfirmed or child.expectedLabel!=serviceProfile(srTunnel) or
      child.execStatus>=0 or child.allocation.ownerFds<5 or child.allocation.workers!=0 or
      name.len notin 1..15 or not name.allCharsInSet({'a'..'z','A'..'Z','0'..'9','-','_'}) or
      remainingMillis(deadline)<=0:return -1
  let observed=tunQueueRaw(child.cgroup,child.cgroupDevice,child.cgroupId,child.pidfd,child.pid,
    network.fd,network.device,network.inode,cuint(child.allocation.nofile),name.cstring,
    (if multiQueue: 1.cint else: 0.cint),addr child.tunnelDescriptor,deadline)
  if not live(child):return -1
  observed

proc inspectTransparentSocketOwner*(protocol,port:cuint; uid:uint32; cgroup:uint64;
                                    workers:int; ipv4,ipv6:bool; deadline:int64;
                                    cookies:var seq[uint64]):cint =
  ## Called in the authenticated E namespace with immutable owner
  ## identities supplied by the coordinator. The parent must bracket
  ## this readback with live pidfd and cgroup worker proofs. The private
  ## namespace worker deliberately cannot inherit those descriptors.
  ## Shared and reuseport listener sets are both bounded by the workers.
  if uid==0 or cgroup==0 or workers notin 1..65535 or
      not (ipv4 or ipv6) or remainingMillis(deadline)<=0:return -1
  let families=cuint(ord(ipv4)+2*ord(ipv6))
  var observed=newSeq[uint64](workers)
  let count=transparentSocketsRaw(protocol,port,uid,cgroup,
    families,addr observed[0],cuint(observed.len),deadline)
  if count<0 or int(count)>observed.len:return -1
  observed.setLen(int(count))
  if cookies.len>0 and observed!=cookies:return -1
  cookies=observed
  if count==0:1 else:0

proc inspectServiceListener*(child:ServiceProcess; address:string; protocol,port:cuint;
                             uid:uint32; deadline:int64; identity:var uint64):cint =
  result = -1
  if not live(child) or cgroupRaw(child.cgroup,child.cgroupDevice,child.cgroupId)!=1:
    return -1
  let observed=inspectLoopbackServiceSocket(address,protocol,port,uid,child.cgroupId,
    true,deadline,identity)
  if not live(child):return -1
  result = observed

proc inspectServiceNativeListener*(child:ServiceProcess; network:ServicePin; address:string;
                                   protocol,port:cuint; uid:uint32; deadline:int64;
                                   identity:var uint64):cint =
  result = -1
  if not live(child) or cgroupRaw(child.cgroup,child.cgroupDevice,child.cgroupId)!=1:return -1
  let observed=inspectNativeListenerSocket(network,
    ServicePin(fd:child.cgroup,device:child.cgroupDevice,inode:child.cgroupId),
    address,protocol,port,uid,0'u32,deadline,identity)
  if not live(child):return -1
  result = observed

proc observeExec*(child:ServiceProcess):ServiceExecState =
  if child==nil or child.probeWorker or not child.live:return seFailed
  if child.execConfirmed:return seExecuted
  if child.execStatus<3:return seFailed
  case execStatusRaw(child.execStatus,child.pidfd)
  of 0:sePending
  of 1:
    if (child.expectedLabel.len!=0 and serviceLabelRaw(child.pidfd,child.pid,child.expectedLabel.cstring)!=1) or
        not verifyServiceResources(child):return seFailed
    closeFd(child.execStatus)
    child.execConfirmed=true
    seExecuted
  else:seFailed

proc isServiceLeader*(child:ServiceProcess):bool =
  child!=nil and not child.probeWorker and not child.retired

proc hasSupervisionWatches*(child:ServiceProcess):bool =
  result = false
  if child==nil or child.retired:return
  result = (not child.reaped and child.pidfd>=3) or
    (not child.killIssued and not child.probeWorker and not child.execConfirmed and child.execStatus>=3) or
    ((child.killIssued or child.reaped) and child.events>=3)

iterator supervisionWatchItems*(child:ServiceProcess):ServiceWatch =
  ## Zero-allocation watch enumeration for broker poll loops.
  if child!=nil and not child.retired:
    if not child.reaped and child.pidfd>=3:
      yield ServiceWatch(kind:swLeader,fd:child.pidfd,events:cshort(POLLIN))
    if not child.killIssued and not child.probeWorker and not child.execConfirmed and child.execStatus>=3:
      yield ServiceWatch(kind:swExec,fd:child.execStatus,events:cshort(POLLIN))
    if (child.killIssued or child.reaped) and child.events>=3:
      yield ServiceWatch(kind:swPopulation,fd:child.events,events:cshort(POLLPRI))

proc supervisionWatches*(child:ServiceProcess):seq[ServiceWatch] =
  ## Register once in the broker's existing poll set and rebuild after
  ## a state transition. A reaped leader's permanently readable pidfd
  ## must never remain armed. Population is observed only when required.
  for watched in supervisionWatchItems(child):
    result.add(watched)

proc beginServiceRetirement*(child:ServiceProcess):bool =
  ## Caller must first prove the independent nft/BPF admission gates
  ## closed. cgroup.kill terminates all owned descendants, not just the
  ## leader. Keep the cgroup pin and pidfd on every uncertain outcome.
  if child==nil or child.retired:return true
  if child.killIssued:return true
  if killRaw(child.cgroup,child.cgroupDevice,child.cgroupId,child.events)!=0:return false
  child.killIssued=true
  closeFd(child.execStatus)
  true

proc observeServiceRetirement*(child:ServiceProcess):ServiceRetireState =
  ## Invoke on pidfd or cgroup.events POLLPRI readiness, or once at
  ## retirement entry. The enclosing transaction owns the deadline;
  ## never busy-poll or release a reservation on an expired timer.
  if child==nil or child.retired:return stRetired
  if not child.killIssued:return stUncertain
  if not child.reaped:
    case reapRaw(child.pidfd,nil)
    of 1:child.reaped=true
    of 0:discard
    else:return stUncertain
  let empty=emptyRaw(child.events)
  if empty<0:return stUncertain
  if not child.reaped or empty==0:return stPending
  closeFd(child.pidfd)
  closeFd(child.events)
  closeFd(child.cgroup)
  child.retired=true
  stRetired
