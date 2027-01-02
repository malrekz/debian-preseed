## Fixed systemd-resolved owner adapter for the schema-2 DNS graph.
## No resolvectl, systemctl, PID-name search, caller-supplied service or
## configuration paths. A generated runtime drop-in is derived from dns.lua;
## per-link/VPN settings remain systemd-resolved's responsibility.
import std/[net,os,posix,strutils,sets,algorithm]
import managed_network_dns, managed_network_transport, managed_network_firewall
import managed_network_generation, managed_network_dns_nft, managed_network_service_owner
import native_deadlines

const
  resolvedBus = "org.freedesktop.resolve1"
  resolvedPath = "/org/freedesktop/resolve1"
  resolvedInterface = "org.freedesktop.resolve1.Manager"
  unitPath = "/org/freedesktop/systemd1/unit/systemd_2dresolved_2eservice"
  systemdBus = "org.freedesktop.systemd1"
  systemdUnit = "org.freedesktop.systemd1.Unit"
  systemdService = "org.freedesktop.systemd1.Service"
  dbus = "org.freedesktop.DBus"
  dbusPath = "/org/freedesktop/DBus"
  runtimeLeaf* = "90-labwc-managed-network.conf"

type
  ResolvedOwnerObj* = object
    bus:pointer
    watchSlots:array[3,pointer]
    watchDirty:cint
    unique:string
    pid:uint32
    uid*:uint32
    pin*:ServicePin
    host:ServicePin
    pidfd:cint
    directory:cint
    configDevice*,configInode*:uint64
    stubTcp,stubUdp,extraTcp,extraUdp:uint64
    stubAddress:string
    primaryIpv4,hostDualStack:bool
    generation:string
    reservation:ReservationId
    projection:string
    staged,qualified,restorePending:bool
    previous:seq[string]
  ResolvedOwner* = ref ResolvedOwnerObj

{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <linux/magic.h>
#include <linux/openat2.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <unistd.h>

/* The serial broker lends its existing independent-owner poll inventory
 * only during admission. This module is also linked by other consumers;
 * they keep the original synchronous deadline-bound read path. */
static int (*mnr_admission_wait)(int,short,int);
void mn_resolved_set_admission_wait(int (*wait)(int,short,int)) {
    mnr_admission_wait=wait;
}
static int mnr_admission_scoped(void) { return mnr_admission_wait!=NULL; }
static int mnr_poll_admission(int fd,short events,int timeout) {
    return mnr_admission_wait?mnr_admission_wait(fd,events,timeout):-1;
}

static int mnr_open(int dir,const char *path,int flags) {
    struct open_how how={.flags=(uint64_t)flags|O_CLOEXEC,
      .resolve=RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS};
    if(dir!=AT_FDCWD)how.resolve|=RESOLVE_BENEATH;
    return (int)syscall(SYS_openat2,dir,path,&how,sizeof how);
}
static int mnr_alive(int fd) {
    struct pollfd p={fd,POLLIN,0};
    return fd>=3&&poll(&p,1,0)==0;
}
static int mnr_read(int dir,const char *name,char *buf,size_t cap) {
    int fd=mnr_open(dir,name,O_RDONLY|O_NONBLOCK);
    if(fd<0)return -1;
    size_t off=0;int result=-1;
    while(off<cap-1){
        ssize_t n=read(fd,buf+off,cap-1-off);
        if(n<0&&errno==EINTR)continue;
        if(n<0)goto done;
        if(n==0){buf[off]=0;result=(int)off;goto done;}
        off+=(size_t)n;
    }
done:close(fd);return result;
}
static int mnr_dir(int fd,long magic) {
    struct stat s;struct statfs fs;
    return fd>=3&&!fstat(fd,&s)&&S_ISDIR(s.st_mode)&&!s.st_uid&&!s.st_gid&&
      !(s.st_mode&0022)&&(!magic||(!fstatfs(fd,&fs)&&fs.f_type==magic));
}
static int mnr_same(int fd,uint64_t dev,uint64_t ino) {
    struct stat s;
    return fd>=3&&ino&&!fstat(fd,&s)&&(uint64_t)s.st_dev==dev&&(uint64_t)s.st_ino==ino;
}
/* MainPID and the D-Bus name owner are checked by the Nim adapter.
 * Recheck the process's actual executable, effective identity, cgroup
 * and network namespace while the pidfd proves that PID cannot be reused. */
static int mnr_process(int pidfd,uint32_t pid,uint32_t uid,const char *group,
                       uint64_t hostdev,uint64_t hostino) {
    if(!mnr_alive(pidfd)||pid<=1||!uid||!group||group[0]!='/'||
       strlen(group)>4094)return 0;
    struct passwd pw,*found=NULL;char pwbuf[16384];
    if(getpwnam_r("systemd-resolve",&pw,pwbuf,sizeof pwbuf,&found)||
       !found||pw.pw_uid!=uid)return 0;
    char path[64],expected[4096],raw[16384];
    int n=snprintf(path,sizeof path,"/proc/%u",pid);
    if(n<=0||(size_t)n>=sizeof path)return 0;
    struct stat self;
    if(stat("/proc/self/ns/net",&self)||(uint64_t)self.st_dev!=hostdev||
       (uint64_t)self.st_ino!=hostino)return 0;
    int proc=mnr_open(AT_FDCWD,path,O_RDONLY|O_DIRECTORY);
    int exe=mnr_open(AT_FDCWD,"__INSTALLER_PATH_DIR_USR__/lib/systemd/systemd-resolved",O_RDONLY);
    int ok=0;struct stat want,actual,ns;
    if(proc<3||exe<3||fstat(exe,&want)||!S_ISREG(want.st_mode)||want.st_uid||
       want.st_gid||(want.st_mode&0022)||!(want.st_mode&0111)||
       fstatat(proc,"exe",&actual,0)||actual.st_dev!=want.st_dev||
       actual.st_ino!=want.st_ino||fstatat(proc,"ns/net",&ns,0)||
       (uint64_t)ns.st_dev!=hostdev||(uint64_t)ns.st_ino!=hostino)goto done;
    n=snprintf(expected,sizeof expected,"0::%s\n",group);
    if(n<=0||(size_t)n>=sizeof expected||
       mnr_read(proc,"cgroup",raw,sizeof raw)!=n||memcmp(raw,expected,(size_t)n))goto done;
    if(mnr_read(proc,"status",raw,sizeof raw)<=0)goto done;
    const char *line=strstr(raw,"\nUid:\t");
    if(!line)goto done;
    const char *p=line+6;
    uint32_t uids[4];
    for(int i=0;i<4;++i) {
        if(i>0) {
            if(*p!='\t')goto done;
            ++p;
        }
        if(*p<'0'||*p>'9')goto done;
        uint64_t v=0;
        while(*p>='0'&&*p<='9') {
            v=v*10U+(uint64_t)(*p-'0');
            if(v>UINT32_MAX)goto done;
            ++p;
        }
        uids[i]=(uint32_t)v;
    }
    if(*p!='\n'||uids[0]!=uid||uids[1]!=uid||uids[2]!=uid||uids[3]!=uid)goto done;
    ok=mnr_alive(pidfd);
done:if(exe>=0)close(exe);if(proc>=0)close(proc);return ok;
}
static int mnr_pin(uint32_t pid,uint32_t uid,const char *group,uint64_t hostdev,
                   uint64_t hostino,int *pidfd,int *cg,uint64_t *dev,uint64_t *ino) {
    if(!pidfd||!cg||!dev||!ino||*pidfd!=-1||*cg!=-1||!group||group[0]!='/'||!group[1])return -1;
    int root=mnr_open(AT_FDCWD,"/sys/fs/cgroup",O_RDONLY|O_DIRECTORY);
    int fd=-1,pf=-1;struct stat s;int rc=-1;
    if(!mnr_dir(root,CGROUP2_SUPER_MAGIC))goto done;
    fd=mnr_open(root,group+1,O_RDONLY|O_DIRECTORY);
    pf=(int)syscall(SYS_pidfd_open,pid,0);
    if(!mnr_dir(fd,CGROUP2_SUPER_MAGIC)||fstat(fd,&s)||
       !mnr_process(pf,pid,uid,group,hostdev,hostino))goto done;
    *pidfd=pf;pf=-1;*cg=fd;fd=-1;
    *dev=(uint64_t)s.st_dev;*ino=(uint64_t)s.st_ino;rc=0;
done:if(root>=0)close(root);if(fd>=0)close(fd);if(pf>=0)close(pf);return rc;
}
static int mnr_reload(int pidfd) {
    return mnr_alive(pidfd)?(int)syscall(SYS_pidfd_send_signal,pidfd,SIGHUP,NULL,0):-1;
}
static int mnr_runtime_dir(void) {
    int root=mnr_open(AT_FDCWD,"__INSTALLER_PATH_DIR_RUN__/systemd",O_RDONLY|O_DIRECTORY);
    if(!mnr_dir(root,TMPFS_MAGIC)){if(root>=0)close(root);return -1;}
    if(mkdirat(root,"resolved.conf.d",0755)&&errno!=EEXIST){close(root);return -1;}
    int fd=mnr_open(root,"resolved.conf.d",O_RDONLY|O_DIRECTORY);
    close(root);
    if(!mnr_dir(fd,TMPFS_MAGIC)){if(fd>=0)close(fd);return -1;}
    return fd;
}
static int mnr_dir_current(int fd) {
    struct stat s;
    int fresh=mnr_open(AT_FDCWD,"__INSTALLER_PATH_DIR_RUN__/systemd/resolved.conf.d",
                       O_RDONLY|O_DIRECTORY);
    int ok=mnr_dir(fd,TMPFS_MAGIC)&&mnr_dir(fresh,TMPFS_MAGIC)&&
      !fstat(fd,&s)&&mnr_same(fresh,(uint64_t)s.st_dev,(uint64_t)s.st_ino);
    if(fresh>=0)close(fresh);
    return ok;
}
static const char mnr_leaf[]="90-labwc-managed-network.conf";
static int mnr_config(int dir,const char *body,size_t size,uint64_t dev,uint64_t ino) {
    if(!mnr_dir_current(dir)||!body||size<1||size>65536||!ino)return 0;
    int fd=mnr_open(dir,mnr_leaf,O_RDONLY|O_NONBLOCK);
    struct stat s,entry;int ok=0;char buf[4096];size_t off=0;
    if(!mnr_same(fd,dev,ino)||fstat(fd,&s)||!S_ISREG(s.st_mode)||
       s.st_uid||s.st_gid||s.st_nlink!=1||(s.st_mode&07777)!=0644||
       (uint64_t)s.st_size!=size)goto done;
    while(off<size){
        size_t want=size-off<sizeof buf?size-off:sizeof buf;
        ssize_t n=read(fd,buf,want);
        if(n<0&&errno==EINTR)continue;
        if(n<=0||memcmp(buf,body+off,(size_t)n))goto done;
        off+=(size_t)n;
    }
    if(read(fd,buf,1)!=0||fstatat(dir,mnr_leaf,&entry,AT_SYMLINK_NOFOLLOW)||
       entry.st_dev!=s.st_dev||entry.st_ino!=s.st_ino)goto done;
    ok=mnr_dir_current(dir);
done:if(fd>=0)close(fd);return ok;
}
static int mnr_publish(int dir,const char *body,size_t size,uint64_t *dev,uint64_t *ino) {
    if(!mnr_dir_current(dir)||!body||size<1||size>65536||!dev||!ino||*ino)return -1;
    int fd=openat(dir,".",O_TMPFILE|O_WRONLY|O_CLOEXEC,0600);
    if(fd<3){if(fd>=0)close(fd);return -1;}
    struct stat s;size_t off=0;int rc=-1;
    while(off<size){
        ssize_t n=write(fd,body+off,size-off);
        if(n<0&&errno==EINTR)continue;
        if(n<=0)goto done;
        off+=(size_t)n;
    }
    if(fchmod(fd,0644)||fsync(fd)||fstat(fd,&s)||s.st_uid||s.st_gid)goto done;
    /* Never overwrite another drop-in; exact inode returned even if the
     * post-publication sync fails. The journal must predate this call. */
    char source[64];
    int n=snprintf(source,sizeof source,"/proc/self/fd/%d",fd);
    if(n<=0||(size_t)n>=sizeof source||!mnr_dir_current(dir)||
       linkat(AT_FDCWD,source,dir,mnr_leaf,AT_SYMLINK_FOLLOW))goto done;
    *dev=(uint64_t)s.st_dev;*ino=(uint64_t)s.st_ino;
    if(!fsync(dir)&&mnr_config(dir,body,size,*dev,*ino))rc=0;
done:close(fd);return rc;
}
static int mnr_remove(int dir,const char *body,size_t size,uint64_t dev,uint64_t ino) {
    if(!mnr_config(dir,body,size,dev,ino)||unlinkat(dir,mnr_leaf,0)||fsync(dir))return -1;
    return 0;
}
""".}
proc pinRaw(pid,uid:uint32; group:cstring; hostdev,hostino:uint64;
            pidfd,cg:ptr cint; device,inode:ptr uint64):cint {.importc:"mnr_pin",nodecl.}
proc processRaw(pidfd:cint; pid,uid:uint32; group:cstring; hostdev,hostino:uint64):cint
  {.importc:"mnr_process",nodecl.}
proc reloadRaw(pidfd:cint):cint {.importc:"mnr_reload",nodecl.}
proc directoryRaw():cint {.importc:"mnr_runtime_dir",nodecl.}
proc publishRaw(dir:cint; body:cstring; size:csize_t; device,inode:ptr uint64):cint
  {.importc:"mnr_publish",nodecl.}
proc configRaw(dir:cint; body:cstring; size:csize_t; device,inode:uint64):cint
  {.importc:"mnr_config",nodecl.}
proc removeRaw(dir:cint; body:cstring; size:csize_t; device,inode:uint64):cint
  {.importc:"mnr_remove",nodecl.}

type
  ResolvedBusCallback = proc(message,userdata,error:pointer):cint {.cdecl, raises: [].}
  ResolvedBusWatch* = object
    fd*:cint
    events*:cshort
    deadline*:int64
    dirty*:bool

{.push importc,cdecl,dynlib:"libsystemd.so.0".}
proc sd_bus_new(bus:ptr pointer):cint
proc sd_bus_set_address(bus:pointer; address:cstring):cint
proc sd_bus_set_bus_client(bus:pointer; enabled:cint):cint
proc sd_bus_start(bus:pointer):cint
proc sd_bus_unref(bus:pointer):pointer
proc sd_bus_add_match(bus:pointer; slot:ptr pointer; rule:cstring;
  callback:ResolvedBusCallback; userdata:pointer):cint
proc sd_bus_slot_unref(slot:pointer):pointer
proc sd_bus_get_fd(bus:pointer):cint
proc sd_bus_get_events(bus:pointer):cint
proc sd_bus_get_timeout(bus:pointer; timeout:ptr uint64):cint
proc sd_bus_process(bus:pointer; message:ptr pointer):cint
proc sd_bus_set_method_call_timeout(bus:pointer; timeout:uint64):cint
proc sd_bus_call_method(bus:pointer; dest,path,iface,member:cstring;
  error:pointer; reply:ptr pointer; signature:cstring):cint {.varargs.}
proc sd_bus_get_property(bus:pointer; dest,path,iface,key:cstring;
  error:pointer; reply:ptr pointer; signature:cstring):cint
proc sd_bus_call_method_async(bus:pointer; slot:ptr pointer; dest,path,iface,member:cstring;
  callback:ResolvedBusCallback; userdata:pointer; signature:cstring):cint {.varargs.}
proc sd_bus_message_ref(reply:pointer):pointer
proc sd_bus_message_is_method_error(reply:pointer; name:cstring):cint
proc sd_bus_message_read(reply:pointer; signature:cstring):cint {.varargs.}
proc sd_bus_message_enter_container(reply:pointer; typ:char; contents:cstring):cint
proc sd_bus_message_exit_container(reply:pointer):cint
proc sd_bus_message_at_end(reply:pointer; complete:cint):cint
proc sd_bus_message_read_array(reply:pointer; typ:char; data:ptr pointer; size:ptr csize_t):cint
proc sd_bus_message_unref(reply:pointer):pointer
{.pop.}
proc admissionScopedRaw():cint {.importc:"mnr_admission_scoped",nodecl.}
proc admissionPollRaw(fd:cint; events:cshort; timeout:cint):cint
  {.importc:"mnr_poll_admission",nodecl.}

proc `=copy`*(dest: var ResolvedOwnerObj; src: ResolvedOwnerObj)
  {.error: "resolved owners are non-copyable".}
proc `=destroy`*(o: ResolvedOwnerObj) {.raises: [].} =
  # Close ONLY owned descriptors (pin, pidfd, directory); NEVER close the borrowed host pin!
  for fd in [o.pin.fd, o.pidfd, o.directory]:
    if fd >= 3:
      discard posix.close(fd)
  for slot in o.watchSlots:
    if slot != nil:
      discard sd_bus_slot_unref(slot)
  if o.bus != nil:
    discard sd_bus_unref(o.bus)
  `=destroy`(o.unique)
  `=destroy`(o.stubAddress)
  `=destroy`(o.generation)
  `=destroy`(o.projection)
  `=destroy`(o.previous)

proc closeResolvedOwner*(owner:ResolvedOwner) =
  ## The runtime drop-in belongs to the durable transaction. Closing
  ## handles is not evidence of retirement and must never delete it.
  if owner==nil:return
  for fd in [owner.pin.fd,owner.pidfd,owner.directory]:
    if fd>=3:discard posix.close(fd)
  owner.pin.fd= -1
  owner.pidfd= -1
  owner.directory= -1
  for slot in owner.watchSlots.mitems:
    if slot!=nil:discard sd_bus_slot_unref(slot)
    slot=nil
  if owner.bus!=nil:discard sd_bus_unref(owner.bus)
  owner.bus=nil

proc bound(owner:ResolvedOwner; deadline:int64) =
  let left=remainingMillis(deadline)
  check(owner!=nil and owner.bus!=nil and left>0 and
    sd_bus_set_method_call_timeout(owner.bus,uint64(left)*1000)==0,
    "dns.resolved","system bus deadline expired")

type ScopedBusReply = object
  message:pointer

proc collectScopedReply(message,userdata,error:pointer):cint {.cdecl, raises: [].} =
  if message==nil or userdata==nil:return -1
  let receipt=cast[ptr ScopedBusReply](userdata)
  if receipt.message!=nil:return -1
  receipt.message=sd_bus_message_ref(message)
  1

proc scopedRead(owner:ResolvedOwner; dest,path,iface,member,first,second:string;
                propertyRead:bool; deadline:int64):pointer =
  ## Only fixed, read-only identity/property requests use this adapter.
  ## The reply slot is cancelled before stack storage goes out of scope.
  ## The resolver bus itself is processed here; independently signalled
  ## workload/service owners always win over a simultaneous reply.
  bound(owner,deadline)
  let fd=sd_bus_get_fd(owner.bus)
  check(fd>=3 and owner.watchDirty==0 and admissionPollRaw(fd,0,0)==0,
    "dns.resolved","read cancelled before request")
  var slot:pointer
  var receipt:ScopedBusReply
  defer:
    if slot!=nil:discard sd_bus_slot_unref(slot)
    if receipt.message!=nil:discard sd_bus_message_unref(receipt.message)
  let rc=if propertyRead:
    sd_bus_call_method_async(owner.bus,addr slot,dest.cstring,path.cstring,
      "org.freedesktop.DBus.Properties","Get",collectScopedReply,addr receipt,
      "ss",first.cstring,second.cstring)
    else:sd_bus_call_method_async(owner.bus,addr slot,dest.cstring,path.cstring,
      iface.cstring,member.cstring,collectScopedReply,addr receipt,"s",first.cstring)
  check(rc>=0 and slot!=nil,"dns.resolved","cannot submit scoped read")
  # Drain internally buffered notifications as well as the method reply;
  # accepting the reply alone could conceal a matched owner-change signal.
  # The bounded dispatcher cannot starve independent revocation.
  var remaining = 1024
  while remaining > 0:
    dec remaining
    check(remainingMillis(deadline)>0 and owner.watchDirty==0 and
      sd_bus_get_fd(owner.bus)==fd and admissionPollRaw(fd,0,0)==0,
      "dns.resolved","scoped read cancelled")
    let processed=sd_bus_process(owner.bus,nil)
    check(processed>=0 and remainingMillis(deadline)>0 and owner.watchDirty==0 and
      admissionPollRaw(fd,0,0)==0,
      "dns.resolved","owner changed during scoped read")
    if processed>0:continue
    if receipt.message!=nil:
      check(sd_bus_message_is_method_error(receipt.message,nil)==0,
        "dns.resolved","scoped read failed")
      result=receipt.message
      receipt.message=nil
      return
    let events=sd_bus_get_events(owner.bus)
    var timeout:uint64
    check(events>=0 and (events and not cint(POLLIN or POLLOUT))==0 and
      sd_bus_get_timeout(owner.bus,addr timeout)>=0,"dns.resolved","scoped bus watch unavailable")
    let until=if timeout==high(uint64):deadline
      else:min(deadline,int64(timeout div 1000)+int64(ord(timeout mod 1000!=0)))
    let left=max(0'i64,remainingMillis(until))
    check(admissionPollRaw(fd,cshort(events),cint(min(left,int64(high(cint)))))>=0,
      "dns.resolved","scoped read interrupted")
  reject("dns.resolved","scoped bus dispatch bound exceeded")

proc readProperty(owner:ResolvedOwner; dest,path,iface,key,signature:string;
                  deadline:int64):pointer =
  if admissionScopedRaw()!=0:
    result=scopedRead(owner,dest,path,"","",iface,key,true,deadline)
    if sd_bus_message_enter_container(result,'v',signature.cstring)<=0:
      discard sd_bus_message_unref(result)
      reject("dns.resolved","invalid property variant: " & key)
  else:
    bound(owner,deadline)
    if sd_bus_get_property(owner.bus,dest.cstring,path.cstring,iface.cstring,key.cstring,
        nil,addr result,signature.cstring)<0 or result==nil:
      if result!=nil:discard sd_bus_message_unref(result)
      reject("dns.resolved","property unavailable: " & key)

proc readIdentityMethod(owner:ResolvedOwner; member,argument:string; deadline:int64):pointer =
  if admissionScopedRaw()!=0:
    result=scopedRead(owner,dbus,dbusPath,dbus,member,argument,"",false,deadline)
  else:
    bound(owner,deadline)
    if sd_bus_call_method(owner.bus,dbus,dbusPath,dbus,member.cstring,nil,addr result,
        "s",argument.cstring)<0 or result==nil:
      if result!=nil:discard sd_bus_message_unref(result)
      reject("dns.resolved","identity read unavailable")

proc property(owner:ResolvedOwner; dest,path,iface,key:string; deadline:int64):string =
  let reply=readProperty(owner,dest,path,iface,key,"s",deadline)
  defer:discard sd_bus_message_unref(reply)
  var value:cstring
  check(sd_bus_message_read(reply,"s",addr value)>0 and value!=nil and
    sd_bus_message_exit_container(reply)>=0 and sd_bus_message_at_end(reply,1)>0,
    "dns.resolved","invalid property: " & key)
  result = $value
  check(result.len<=4096,"dns.resolved","property too large")

proc nameOwner(owner:ResolvedOwner; deadline:int64):string =
  let reply=readIdentityMethod(owner,"GetNameOwner",resolvedBus,deadline)
  defer:discard sd_bus_message_unref(reply)
  var name:cstring
  check(sd_bus_message_read(reply,"s",addr name)>0 and name!=nil and
    sd_bus_message_at_end(reply,1)>0,"dns.resolved","resolver has no authenticated bus owner")
  result = $name
  check(result.len in 3..128 and result[0]==':' and
    result[1..^1].allCharsInSet({'0'..'9','.'}),"dns.resolved","invalid unique bus name")

proc ownerNumber(owner:ResolvedOwner; member:string; deadline:int64):uint32 =
  let reply=readIdentityMethod(owner,member,owner.unique,deadline)
  defer:discard sd_bus_message_unref(reply)
  check(sd_bus_message_read(reply,"u",addr result)>0 and sd_bus_message_at_end(reply,1)>0,
    "dns.resolved","resolver identity unavailable")

proc mainPid(owner:ResolvedOwner; deadline:int64):uint32 =
  let reply=readProperty(owner,systemdBus,unitPath,systemdService,"MainPID","u",deadline)
  defer:discard sd_bus_message_unref(reply)
  check(sd_bus_message_read(reply,"u",addr result)>0 and result>1 and
    sd_bus_message_exit_container(reply)>=0 and sd_bus_message_at_end(reply,1)>0,
    "dns.resolved","service MainPID unavailable")

proc resolvedOwnerPidfd*(owner:ResolvedOwner):cint =
  ## Borrow the retained PIDFD for the broker's poll set; never close it here.
  if owner==nil: -1.cint else:owner.pidfd

proc verifyResolvedOwner*(owner:ResolvedOwner; deadline:int64):bool =
  result = false
  if owner==nil or owner.pin.fd<3 or owner.pidfd<3:return false
  try:
    let group=property(owner,systemdBus,unitPath,systemdService,"ControlGroup",deadline)
    result = nameOwner(owner,deadline)==owner.unique and mainPid(owner,deadline)==owner.pid and
      ownerNumber(owner,"GetConnectionUnixProcessID",deadline)==owner.pid and
      ownerNumber(owner,"GetConnectionUnixUser",deadline)==owner.uid and
      property(owner,systemdBus,unitPath,systemdUnit,"ActiveState",deadline)=="active" and
      group=="/" & pinnedCgroupPath(owner.pin).path and
      processRaw(owner.pidfd,owner.pid,owner.uid,group.cstring,
        owner.host.device,owner.host.inode)==1
  except CatchableError:result = false

proc markResolvedChange(message,userdata,error:pointer):cint {.cdecl, raises: [].} =
  # No D-Bus message is authority. The callback merely requests a fresh
  # authenticated readback outside libsystemd's dispatch stack.
  if userdata==nil:return -1
  cast[ptr cint](userdata)[]=1
  0

proc subscribeResolved(owner:ResolvedOwner; deadline:int64) =
  # Subscribe before the final pinned-owner check. Matches are scoped
  # to the actual resolved service, its manager/link objects, and the
  # one systemd unit; no polling or arbitrary bus method is introduced.
  let rules=[
    "type='signal',sender='org.freedesktop.DBus',interface='org.freedesktop.DBus',member='NameOwnerChanged',arg0='org.freedesktop.resolve1'",
    "type='signal',sender='org.freedesktop.resolve1',interface='org.freedesktop.DBus.Properties',member='PropertiesChanged',path_namespace='/org/freedesktop/resolve1'",
    "type='signal',sender='org.freedesktop.systemd1',interface='org.freedesktop.DBus.Properties',member='PropertiesChanged',path='" & unitPath & "'"]
  for i,rule in rules:
    bound(owner,deadline)
    check(sd_bus_add_match(owner.bus,addr owner.watchSlots[i],rule.cstring,
      markResolvedChange,cast[pointer](addr owner.watchDirty))>=0 and owner.watchSlots[i]!=nil,
      "dns.resolved","cannot subscribe to owner changes")

proc resolvedBusWatch*(owner:ResolvedOwner):ResolvedBusWatch =
  check(owner!=nil and owner.bus!=nil,"dns.resolved","owner bus unavailable")
  result.fd=sd_bus_get_fd(owner.bus)
  let events=sd_bus_get_events(owner.bus)
  var timeout:uint64
  check(result.fd>=3 and events>=0 and (events and not cint(POLLIN or POLLOUT))==0 and
    sd_bus_get_timeout(owner.bus,addr timeout)>=0,"dns.resolved","bus watch unavailable")
  result.events=cshort(events)
  result.deadline=if timeout==high(uint64): -1'i64
    else:int64(timeout div 1000)+int64(ord(timeout mod 1000!=0))
  # Authenticated read dispatch can consume a matched signal without
  # leaving a readable bus FD. Preserve that event for admission
  # cancellation and the broker's subsequent requalification.
  result.dirty=owner.watchDirty!=0

proc consumeResolvedChanges*(owner:ResolvedOwner):bool =
  # sd_bus_process is nonblocking. Bound dispatch work so a flooded bus
  # cannot indefinitely delay route/cgroup revocation or shutdown.
  result = false
  check(owner!=nil and owner.bus!=nil,"dns.resolved","owner bus unavailable")
  var remaining = 1024
  while remaining > 0:
    dec remaining
    let rc=sd_bus_process(owner.bus,nil)
    check(rc>=0,"dns.resolved","bus ownership lost")
    if rc==0:
      result=owner.watchDirty!=0
      owner.watchDirty=0
      return
  reject("dns.resolved","bus event boundary exceeded")

proc pinResolvedOwner*(host:ServicePin; deadline:int64):ResolvedOwner =
  check(host.fd>=3 and host.inode!=0 and getuid()==0 and geteuid()==0,
    "dns.resolved","host ownership missing")
  result=ResolvedOwner(host:host,pidfd: -1,directory: -1,pin:ServicePin(fd: -1))
  try:
    # Ignore all environment overrides for this privileged system bus.
    check(sd_bus_new(addr result.bus)>=0 and result.bus!=nil and
      sd_bus_set_address(result.bus,"unix:path=__INSTALLER_PATH_DIR_RUN__/dbus/system_bus_socket")>=0 and
      sd_bus_set_bus_client(result.bus,1)>=0,"dns.resolved","system bus setup failed")
    bound(result,deadline)
    check(sd_bus_start(result.bus)>=0,"dns.resolved","system bus unavailable")
    subscribeResolved(result,deadline)
    result.unique=nameOwner(result,deadline)
    result.pid=mainPid(result,deadline)
    result.uid=ownerNumber(result,"GetConnectionUnixUser",deadline)
    let group=property(result,systemdBus,unitPath,systemdService,"ControlGroup",deadline)
    check(result.uid!=0 and result.pid==ownerNumber(result,"GetConnectionUnixProcessID",deadline) and
      pinRaw(result.pid,result.uid,group.cstring,host.device,host.inode,addr result.pidfd,
        addr result.pin.fd,addr result.pin.device,addr result.pin.inode)==0 and
      verifyResolvedOwner(result,deadline),"dns.resolved","exact systemd owner not verified")
  except CatchableError:
    closeResolvedOwner(result)
    raise

type ResolvedServer = object
  index,family:cint
  port:uint16
  bytes:seq[uint8]
  name:string

proc dnsProperty(owner:ResolvedOwner; key:string; deadline:int64):seq[ResolvedServer] =
  let reply=readProperty(owner,owner.unique,resolvedPath,resolvedInterface,key,"a(iiayqs)",deadline)
  defer:discard sd_bus_message_unref(reply)
  check(sd_bus_message_enter_container(reply,'a',"(iiayqs)")>0,
      "dns.resolved","cannot read " & key)
  while true:
    let entered=sd_bus_message_enter_container(reply,'r',"iiayqs")
    check(entered>=0,"dns.resolved","invalid DNSEx record")
    if entered==0:break
    check(result.len<4096,"dns.resolved","excess DNS servers")
    var row:ResolvedServer
    var bytes:pointer
    var count:csize_t
    var name:cstring
    check(sd_bus_message_read(reply,"ii",addr row.index,addr row.family)>0 and
      sd_bus_message_read_array(reply,'y',addr bytes,addr count)>0 and
      sd_bus_message_read(reply,"qs",addr row.port,addr name)>0 and name!=nil and
      row.index>=0 and bytes!=nil and ((row.family==AF_INET and count==4) or
        (row.family==AF_INET6 and count==16)),
      "dns.resolved","invalid DNS server tuple")
    row.name = $name
    check(row.name.len<=253,"dns.resolved","invalid TLS name length")
    let address=cast[ptr UncheckedArray[uint8]](bytes)
    for i in 0..<int(count):row.bytes.add(address[i])
    check(sd_bus_message_exit_container(reply)>=0,"dns.resolved","invalid tuple end")
    result.add(row)
  check(sd_bus_message_exit_container(reply)>=0 and
    sd_bus_message_exit_container(reply)>=0 and sd_bus_message_at_end(reply,1)>0,
    "dns.resolved","trailing DNSEx data")

proc exactResolvedServer(row:ResolvedServer; endpoint:DnsEndpoint):bool =
  let ip=parseIpAddress(endpoint.address)
  if row.index!=0 or not dnsPrivateLoopback(ip) or endpoint.port notin 1024..65535 or
      row.port!=uint16(endpoint.port) or row.name!="":return false
  if ip.family==IpAddressFamily.IPv4:
    if row.family!=AF_INET or row.bytes.len!=4:return false
    for i in 0..<4:
      if row.bytes[i]!=ip.address_v4[i]:return false
  else:
    if row.family!=AF_INET6 or row.bytes.len!=16:return false
    for i in 0..<16:
      if row.bytes[i]!=ip.address_v6[i]:return false
  true

proc exactGlobal(owner:ResolvedOwner; endpoint:DnsEndpoint; deadline:int64):bool =
  var globals=0
  for row in dnsProperty(owner,"DNSEx",deadline):
    if row.index!=0:continue
    inc globals
    if globals!=1 or not exactResolvedServer(row,endpoint):return false
  globals==1 and dnsProperty(owner,"FallbackDNSEx",deadline).len==0

type ResolvedDomain = object
  index:cint
  name:string
  routeOnly:bool

proc domainProperty(owner:ResolvedOwner; deadline:int64):seq[ResolvedDomain] =
  let reply=readProperty(owner,owner.unique,resolvedPath,resolvedInterface,"Domains","a(isb)",deadline)
  defer:discard sd_bus_message_unref(reply)
  check(sd_bus_message_enter_container(reply,'a',"(isb)")>0,
      "dns.resolved","cannot read effective routing domains")
  while true:
    let entered=sd_bus_message_enter_container(reply,'r',"isb")
    check(entered>=0,"dns.resolved","invalid domain row")
    if entered==0:break
    check(result.len<8192,"dns.resolved","excess domain rows")
    var index,routeOnly:cint
    var raw:cstring
    check(sd_bus_message_read(reply,"isb",addr index,addr raw,addr routeOnly)>0 and
      raw!=nil and index>=0 and routeOnly in 0.cint..1.cint and
      sd_bus_message_exit_container(reply)>=0,"dns.resolved","invalid domain tuple")
    var name=($raw).toLowerAscii()
    if name!="." and name.endsWith("."):name.setLen(name.len-1)
    check(name=="." or validDnsName(name),"dns.resolved","invalid domain name")
    result.add(ResolvedDomain(index:index,name:name,routeOnly:routeOnly==1))
  check(sd_bus_message_exit_container(reply)>=0 and
    sd_bus_message_exit_container(reply)>=0 and sd_bus_message_at_end(reply,1)>0,
    "dns.resolved","trailing routing-domain data")

proc exactLocalRoutes(rows:openArray[ResolvedDomain]; dns:DnsCatalog):bool =
  let zones=toHashSet(localDnsZones(dns))
  var global=initHashSet[string]()
  for row in rows:
    if row.index==0:
      if not row.routeOnly or row.name in global:return false
      global.incl(row.name)
    else:
      # A competing root route ties the managed catch-all. More specific
      # link routes must not shadow any local-only name or reverse zone.
      # Look up label suffixes instead of scanning every configured PTR.
      # Broad reverse ancestors could route unqualified shared-address
      # queries to an unrelated link rather than the public cache's
      # local-negative zones. Explicit VPN routes use exact subdomains.
      if row.name in [".","arpa","in-addr.arpa","ip6.arpa","100.in-addr.arpa"] or row.name in zones:return false
      for i,ch in row.name:
        if ch=='.' and row.name[i+1..^1] in zones:return false
  if "." notin global or global.len!=zones.len+1:return false
  for zone in zones:
    if zone notin global:return false
  true

proc globalSnapshot(owner:ResolvedOwner; deadline:int64):seq[string] =
  ## Preserve the unrelated host global configuration when this
  ## generated projection is removed. Per-link entries can change
  ## independently and are not compared or modified.
  check(verifyResolvedOwner(owner,deadline),"dns.resolved","owner changed before readback")
  for key in ["DNSEx","FallbackDNSEx"]:
    result.add(key)
    for row in dnsProperty(owner,key,deadline):
      if row.index==0:
        result.add($row.family & ":" & $row.port & ":" & $row.bytes & ":" & row.name)
  var domains:seq[string]
  for row in domainProperty(owner,deadline):
    if row.index==0:domains.add($row.routeOnly & ":" & row.name)
  domains.sort()
  result.add("Domains")
  result.add(domains)
  for key in ["DNSOverTLS","DNSSEC","DNSStubListener"]:
    result.add(key & "=" & property(owner,owner.unique,resolvedPath,resolvedInterface,key,deadline))
  check(verifyResolvedOwner(owner,deadline),"dns.resolved","owner changed during readback")

proc effectiveResolved(owner:ResolvedOwner; dns:DnsCatalog; deadline:int64):bool =
  result = false
  try:
    result = verifyResolvedOwner(owner,deadline) and
      exactGlobal(owner,dns.cache,deadline) and
      exactLocalRoutes(domainProperty(owner,deadline),dns) and
      property(owner,owner.unique,resolvedPath,resolvedInterface,"DNSOverTLS",deadline)=="no" and
      property(owner,owner.unique,resolvedPath,resolvedInterface,"DNSSEC",deadline)=="no" and
      property(owner,owner.unique,resolvedPath,resolvedInterface,"DNSStubListener",deadline)==
        (if owner.primaryIpv4:"yes" else:"no") and
      verifyResolvedOwner(owner,deadline)
  except CatchableError:result = false

proc verifyStubSockets(owner:ResolvedOwner; deadline:int64):bool =
  if not verifyResolvedOwner(owner,deadline):return false
  let loopback=pinnedLoopbackIndex(owner.host)
  if loopback<=0:return false
  let exact=case owner.stubAddress
    of hostStubAddress:
      inspectNativeListenerSocket(owner.host,owner.pin,hostStubAddress,6,cuint(hostStubPort),
        owner.uid,uint32(loopback),deadline,owner.stubTcp)==0 and
      inspectNativeListenerSocket(owner.host,owner.pin,hostStubAddress,17,cuint(hostStubPort),
        owner.uid,uint32(loopback),deadline,owner.stubUdp)==0
    of hostStubAddress6:
      inspectResolvedStub6(owner.host,owner.pin,6,owner.uid,deadline,owner.stubTcp)==0 and
      inspectResolvedStub6(owner.host,owner.pin,17,owner.uid,deadline,owner.stubUdp)==0
    else:false
  let extra=not owner.hostDualStack or
    (inspectResolvedStub6(owner.host,owner.pin,6,owner.uid,deadline,owner.extraTcp)==0 and
     inspectResolvedStub6(owner.host,owner.pin,17,owner.uid,deadline,owner.extraUdp)==0 and
     owner.extraTcp!=0 and owner.extraUdp!=0)
  exact and extra and owner.stubTcp!=0 and owner.stubUdp!=0 and
    pinnedLoopbackIndex(owner.host)==loopback and verifyResolvedOwner(owner,deadline)

proc verifyResolvedStub6Vacant*(owner:ResolvedOwner; deadline:int64):bool =
  ## Preflight before any shared host firewall mutation, and again
  ## immediately before publication. Do not claim an unrelated listener.
  if owner==nil:return false
  var tcp,udp:uint64
  verifyResolvedOwner(owner,deadline) and
    inspectResolvedStub6(owner.host,owner.pin,6,owner.uid,deadline,tcp)==1 and
    inspectResolvedStub6(owner.host,owner.pin,17,owner.uid,deadline,udp)==1 and
    tcp==0 and udp==0 and verifyResolvedOwner(owner,deadline)

proc extraStubAbsent(owner:ResolvedOwner; deadline:int64):bool =
  (owner.stubAddress!=hostStubAddress6 and not owner.hostDualStack) or
    verifyResolvedStub6Vacant(owner,deadline)

proc hostStubIdentity*(owner:ResolvedOwner; deadline:int64):tuple[tcp,udp:uint64] =
  check(owner!=nil and owner.qualified and verifyStubSockets(owner,deadline),
    "dns.resolved","host stub ownership changed")
  (owner.stubTcp,owner.stubUdp)

proc hostStubExtraIdentity*(owner:ResolvedOwner; deadline:int64):tuple[tcp,udp:uint64] =
  check(owner!=nil and owner.qualified and owner.hostDualStack and verifyStubSockets(owner,deadline),
    "dns.resolved","additional IPv6 stub ownership changed")
  (owner.extraTcp,owner.extraUdp)

proc currentConfig(owner:ResolvedOwner):bool =
  owner!=nil and owner.directory>=3 and owner.configInode!=0 and
    configRaw(owner.directory,owner.projection.cstring,csize_t(owner.projection.len),
      owner.configDevice,owner.configInode)==1

proc stageResolvedProjection*(owner:ResolvedOwner; candidate:CandidateGeneration;
                              reservation:ReservationId; nft:DnsNftOwner;
                              stubAddress:string; primaryIpv4:bool; deadline:int64; hostDualStack=false) =
  ## Caller journals the fixed runtime leaf intent BEFORE publishing it,
  ## and records its inode immediately afterwards, even on failure.
  check(owner!=nil and not owner.staged and owner.configInode==0 and
    candidate.digest.len==64 and reservation!=0 and verifyResolvedOwner(owner,deadline) and
    verifyDnsNftOwner(nft,owner.pin,owner.uid,dorHost,false,candidate.digest,reservation,false,deadline),
    "dns.resolved","closed host owner receipt required")
  check(stubAddress in [hostStubAddress,hostStubAddress6] and
    (stubAddress!=hostStubAddress or primaryIpv4) and
    (not hostDualStack or stubAddress==hostStubAddress),
    "dns.resolved","invalid selected host stub")
  owner.stubAddress=stubAddress
  owner.primaryIpv4=primaryIpv4
  owner.hostDualStack=hostDualStack
  # Do not adopt a pre-existing ::1:53 listener or alter another
  # administrator's extra-listener configuration. Absence is established
  # before the generated runtime configuration can be published.
  check(extraStubAbsent(owner,deadline),"dns.resolved","IPv6 stub occupied or uncertain")
  owner.previous=globalSnapshot(owner,deadline)
  owner.generation=candidate.digest
  owner.reservation=reservation
  owner.projection="# managed-network generation " & candidate.digest & "\n" &
    renderResolved(candidate.dns,owner.primaryIpv4,owner.stubAddress==hostStubAddress6 or owner.hostDualStack)
  if owner.directory<3:owner.directory=directoryRaw()
  check(owner.directory>=3 and publishRaw(owner.directory,owner.projection.cstring,
    csize_t(owner.projection.len),addr owner.configDevice,addr owner.configInode)==0 and
    currentConfig(owner),"dns.resolved","runtime projection publication failed")
  owner.staged=true

proc awaitResolvedChange(owner:ResolvedOwner; cancel:cint; deadline:int64):bool =
  ## Wait for the scoped D-Bus event, the actual daemon PIDFD, or
  ## cancellation. Honor sd-bus's own absolute monotonic timeout.
  ## Unrelated/busy traffic cannot extend the transaction deadline.
  result = false
  var remaining = 1024
  while remaining > 0:
    dec remaining
    if remainingMillis(deadline)<=0 or owner.pidfd<3:return false
    var boundary=[TPollfd(fd:owner.pidfd,events:cshort(POLLIN)),TPollfd(fd:cancel,events:cshort(POLLIN))]
    if poll(addr boundary[0],Tnfds(2),0)!=0:return false
    if consumeResolvedChanges(owner):return verifyResolvedOwner(owner,deadline)
    let watch=resolvedBusWatch(owner)
    let until=if watch.deadline<0:deadline else:min(deadline,watch.deadline)
    var fds=[boundary[0],boundary[1],TPollfd(fd:watch.fd,events:watch.events)]
    let rc=poll(addr fds[0],Tnfds(3),cint(min(int64(high(cint)),remainingMillis(until))))
    if rc<0:
      if osLastError()==OSErrorCode(EINTR):continue
      return false
    if fds[0].revents!=0 or fds[1].revents!=0 or
        (fds[2].revents and cshort(POLLERR or POLLHUP or POLLNVAL))!=0:return false
  result = false


proc activateResolvedProjection*(owner:ResolvedOwner; candidate:CandidateGeneration;
                                 nft:DnsNftOwner; cancel:cint; deadline:int64):bool =
  ## SIGHUP support is mandatory (systemd >= 256). Readback is through
  ## the exact bus owner, never the signal ACK or the generated text.
  result = false
  if owner==nil or not owner.staged or owner.generation!=candidate.digest:return false
  try:
    check(currentConfig(owner) and verifyResolvedOwner(owner,deadline) and
      verifyDnsNftOwner(nft,owner.pin,owner.uid,dorHost,false,owner.generation,
        owner.reservation,false,deadline) and reloadRaw(owner.pidfd)==0,
      "dns.resolved","cannot reload pinned resolver")
    while remainingMillis(deadline)>0:
      check(currentConfig(owner) and verifyResolvedOwner(owner,deadline),
        "dns.resolved","configuration or daemon identity changed")
      if effectiveResolved(owner,candidate.dns,deadline):break
      check(awaitResolvedChange(owner,cancel,deadline),
        "dns.resolved","owner change event unavailable or activation cancelled")
    check(remainingMillis(deadline)>0 and currentConfig(owner) and
      effectiveResolved(owner,candidate.dns,deadline) and
      setDnsNftGate(nft,dorHost,false,true,deadline),
      "dns.resolved","effective global DNS differs from candidate")
    check(verifyStubSockets(owner,deadline),"dns.resolved","host stub socket owner unavailable")
    let probes=dnsReadinessProbes(candidate.dns,dorFrontendLocal)
    for address in [owner.stubAddress,(if owner.hostDualStack:hostStubAddress6 else:"")]:
      if address.len==0:continue
      let stub=DnsEndpoint(address:address,port:hostStubPort)
      for probe in probes:
        for protocol in [fpUdp,fpTcp]:
          check(probeDnsListener(stub,probe,protocol,cancel,deadline),
            "dns.resolved","host stub readiness failed")
    check(currentConfig(owner) and effectiveResolved(owner,candidate.dns,deadline) and
      verifyStubSockets(owner,deadline) and verifyDnsNftOwner(nft,owner.pin,owner.uid,dorHost,false,owner.generation,
        owner.reservation,true,deadline),"dns.resolved","host resolver changed during readiness")
    owner.qualified=true
    result = true
  except CatchableError:
    discard closeDnsNft(nft,deadlineAfter(candidate.transport.lifecycle.rollbackMs))
    owner.qualified=false
    result = false

proc verifyResolvedProjection*(owner:ResolvedOwner; candidate:CandidateGeneration;
                               nft:DnsNftOwner; deadline:int64; opened=true):bool =
  owner!=nil and owner.qualified and owner.generation==candidate.digest and
    currentConfig(owner) and effectiveResolved(owner,candidate.dns,deadline) and
    verifyStubSockets(owner,deadline) and verifyDnsNftOwner(nft,owner.pin,owner.uid,dorHost,false,owner.generation,
      owner.reservation,opened,deadline)

proc exclusiveHostStub*(owner:ResolvedOwner; candidate:CandidateGeneration;
                        nft:DnsNftOwner; deadline:int64):bool =
  ## The existing H stub is a shared service. A managed host-local lease
  ## may use it only if the selected graph is the sole resolver path.
  ## Do not rewrite an unrelated VPN's DNS or multicast configuration.
  result = false
  if not verifyResolvedProjection(owner,candidate,nft,deadline):return false
  try:
    for row in dnsProperty(owner,"DNSEx",deadline):
      if row.index!=0:return false
    for row in domainProperty(owner,deadline):
      if row.index!=0:return false
    result = property(owner,owner.unique,resolvedPath,resolvedInterface,"LLMNR",deadline)=="no" and
      property(owner,owner.unique,resolvedPath,resolvedInterface,"MulticastDNS",deadline)=="no" and
      verifyResolvedProjection(owner,candidate,nft,deadline)
  except CatchableError:result = false

proc setResolvedReleaseGate*(owner:ResolvedOwner; candidate:CandidateGeneration;
                             nft:DnsNftOwner; deadline:int64; opened:bool):bool =
  ## The private DNS owners remain available for bounded qualification.
  ## The host resolver gate must be closed at generation commit and can
  ## reopen only after the activation journal authorizes release.
  if not verifyResolvedProjection(owner,candidate,nft,deadline,not opened):return false
  setDnsNftGate(nft,dorHost,false,opened,deadline) and
    verifyResolvedProjection(owner,candidate,nft,deadline,opened)

proc retireResolvedProjection*(owner:ResolvedOwner; nft:DnsNftOwner; deadline:int64):bool =
  ## The caller has already gated all dependent workload ingress.
  result = false
  if owner==nil:return true
  owner.qualified=false
  owner.stubTcp=0
  owner.stubUdp=0
  owner.extraTcp=0
  owner.extraUdp=0
  if not closeDnsNft(nft,deadline):return false
  if owner.configInode!=0:
    if not currentConfig(owner) or
        removeRaw(owner.directory,owner.projection.cstring,csize_t(owner.projection.len),
          owner.configDevice,owner.configInode)!=0:return false
    owner.configInode=0
    owner.configDevice=0
    owner.staged=false
    owner.restorePending=true
  if not owner.restorePending:return true
  # A signal ACK is not restoration. Keep the pending state on failure
  # and verify the pre-projection global properties (not per-link state).
  if not verifyResolvedOwner(owner,deadline) or reloadRaw(owner.pidfd)!=0:return false
  try:
    while remainingMillis(deadline)>0:
      if globalSnapshot(owner,deadline)==owner.previous and extraStubAbsent(owner,deadline):
        owner.restorePending=false
        owner.stubAddress=""
        owner.hostDualStack=false
        return true
      if not awaitResolvedChange(owner,-1.cint,deadline):return false
  except CatchableError:discard
  result = false

proc resolvedOwnerSelfTest*():bool =
  let dns=DnsCatalog(upstream:DnsEndpoint(address:"127.0.0.1",port:53054),
    cache:DnsEndpoint(address:"127.0.0.2",port:53053))
  let body=renderResolved(dns)
  if "DNS=\nDNS=127.0.0.2:53053\n" notin body or
      "DNS=127.0.0.1:53054\n" in body or "FallbackDNS=\n" notin body or
      "Domains=\nDomains=~." notin body or "DNSStubListener=yes\n" notin body or
      "MulticastDNS=" in body:return false
  let body6=renderResolved(dns,false,true)
  if "DNSStubListener=no\n" notin body6 or "DNSStubListenerExtra=::1\n" notin body6 or
      "DNSStubListenerExtra=\n" in body6 or "DNSStubListenerExtra=" in body:return false
  let both=renderResolved(dns,true,true)
  if "DNSStubListener=yes\n" notin both or "DNSStubListenerExtra=::1\n" notin both:return false
  let endpoint6=DnsEndpoint(address:"::1",port:53053)
  let ip6=parseIpAddress("::1")
  var server=ResolvedServer(index:0,family:AF_INET6,port:53053,bytes: @(ip6.address_v6))
  if not exactResolvedServer(server,endpoint6) or exactResolvedServer(server,dns.cache):return false
  server.bytes[15]=2
  if exactResolvedServer(server,endpoint6):return false
  server.bytes[15]=1;server.index=3
  if exactResolvedServer(server,endpoint6):return false
  var rows= @[ResolvedDomain(index:0,name:".",routeOnly:true)]
  for zone in localDnsZones(dns):rows.add(ResolvedDomain(index:0,name:zone,routeOnly:true))
  rows.add(ResolvedDomain(index:3,name:"corp.example",routeOnly:true))
  if not exactLocalRoutes(rows,dns):return false
  for conflict in [".","arpa","in-addr.arpa","ip6.arpa","100.in-addr.arpa",
      "home.arpa","sub.home.arpa","1.10.in-addr.arpa",
      "7.2.0.192.in-addr.arpa","8.b.d.0.1.0.0.2.ip6.arpa"]:
    for routeOnly in [true,false]:
      rows.add(ResolvedDomain(index:3,name:conflict,routeOnly:routeOnly))
      if exactLocalRoutes(rows,dns):return false
      rows.setLen(rows.len-1)
  rows.add(ResolvedDomain(index:3,name:"otherhome.arpa",routeOnly:true))
  rows.add(ResolvedDomain(index:3,name:"64.100.in-addr.arpa",routeOnly:true))
  if not exactLocalRoutes(rows,dns):return false
  not verifyResolvedOwner(nil,0) and runtimeLeaf=="90-labwc-managed-network.conf"
