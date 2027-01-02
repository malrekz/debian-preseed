## Native API service entrypoint for the locked devops account. The separate
## root preflight still validates storage, account, config and unit ownership.
## Only this delegated account may enable its own child cgroup controllers.
## No child process, shell, PID change or socket-activation FD manipulation.
when not defined(linux) or not defined(amd64):
  {.error: "unsupported Podman API target".}
import std/[os, posix, strutils, sets, algorithm]

const
  cgroupRoot = "__INSTALLER_PATH_DIR_SYS__/fs/cgroup"
  membershipPath = "__INSTALLER_PATH_DIR_PROC__/self/cgroup"
  binary = "__INSTALLER_PATH_DIR_USR__/bin/podman"
  required = ["cpu","memory","pids"]
  optional = ["io","cpuset"]

{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <pwd.h>
#include <stddef.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <linux/magic.h>
#include <linux/openat2.h>
#include <unistd.h>
static int podman_api_account(void) {
    char sbuf[16384]; struct passwd entry,*found=NULL;
    uid_t uid=geteuid();
    if(!uid||uid!=getuid()||getegid()!=getgid())return 0;
    char *heap=NULL; char *buf=sbuf; size_t cap=sizeof sbuf;
    int rc=getpwuid_r(uid,&entry,buf,cap,&found);
    if(rc==ERANGE) {
        cap=65536; heap=malloc(cap);
        if(!heap)return 0;
        buf=heap;
        rc=getpwuid_r(uid,&entry,buf,cap,&found);
    }
    int ok=!rc&&found&&!strcmp(found->pw_name,"devops")&&found->pw_gid==getegid();
    free(heap);
    return ok;
}
static int podman_api_parent(const char *path) {
    struct open_how how={.flags=O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW,
        .resolve=RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS};
    int fd=syscall(SYS_openat2,AT_FDCWD,path,&how,sizeof how);
    if(fd<0)return -1;
    struct stat st; struct statfs fs;
    if(fstat(fd,&st)||fstatfs(fd,&fs)||fs.f_type!=CGROUP2_SUPER_MAGIC||
       st.st_uid!=geteuid()) {close(fd);return -1;}
    return fd;
}
/* Procfs and cgroupfs do not provide useful st_size. Read a bounded number
 * of bytes from the pinned directory, never truncate and accept a prefix. */
static int podman_api_read(int parent,const char *name,char *buf,size_t cap) {
    int fd=openat(parent,name,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
    if(fd<0)return -1;
    size_t done=0;
    while(done<cap) {
        ssize_t n=read(fd,buf+done,cap-done);
        if(n<0&&errno==EINTR)continue;
        if(n<0){close(fd);return -1;}
        if(!n){close(fd);return (int)done;}
        done+=(size_t)n;
    }
    close(fd);return -1;
}
static int podman_api_cwd(void) {return AT_FDCWD;}
static int podman_api_enable(int parent,const char *bytes,size_t size) {
    int fd=openat(parent,"cgroup.subtree_control",O_WRONLY|O_CLOEXEC|O_NOFOLLOW);
    if(fd<0)return -1;
    ssize_t n;
    do {n=write(fd,bytes,size);} while(n<0&&errno==EINTR);
    int rc=close(fd);
    return n==(ssize_t)size&&!rc?0:-1;
}
/* Verify the fixed systemd activation endpoint without consuming or changing
 * its descriptor. An absent/foreign FD must never let Podman create its own. */
static int podman_api_activation(void) {
    static const char path[]="__INSTALLER_PATH_DIR_RUN__/podman-devops/podman.sock";
    int flags=fcntl(3,F_GETFD),type=0,domain=0,accepting=0;
    socklen_t tn=sizeof type,dn=sizeof domain,an=sizeof accepting;
    struct sockaddr_un address={0}; socklen_t size=sizeof address;
    if(flags<0||(flags&FD_CLOEXEC)||
       getsockopt(3,SOL_SOCKET,SO_TYPE,&type,&tn)||tn!=sizeof type||type!=SOCK_STREAM||
       getsockopt(3,SOL_SOCKET,SO_DOMAIN,&domain,&dn)||dn!=sizeof domain||domain!=AF_UNIX||
       getsockopt(3,SOL_SOCKET,SO_ACCEPTCONN,&accepting,&an)||an!=sizeof accepting||accepting!=1||
       getsockname(3,(struct sockaddr*)&address,&size)||address.sun_family!=AF_UNIX||
       sizeof path>sizeof address.sun_path||size!=offsetof(struct sockaddr_un,sun_path)+sizeof path)
        return 0;
    return !memcmp(address.sun_path,path,sizeof path);
}
static int podman_api_exec(const char *path) {
    char *const argv[]={(char*)path,"--remote=false","--log-level=info","system","service","--time=0",NULL};
    return execv(path,argv);
}
""".}
proc cwdRaw():cint {.importc:"podman_api_cwd",nodecl.}
proc accountRaw():cint {.importc:"podman_api_account",nodecl.}
proc parentRaw(path:cstring):cint {.importc:"podman_api_parent",nodecl.}
proc readRaw(parent:cint; name:cstring; buf:pointer; cap:csize_t):cint {.importc:"podman_api_read",nodecl.}
proc enableRaw(parent:cint; data:cstring; size:csize_t):cint {.importc:"podman_api_enable",nodecl.}
proc activationRaw():cint {.importc:"podman_api_activation",nodecl.}
proc execRaw(path:cstring):cint {.importc:"podman_api_exec",nodecl.}

proc reject() {.noreturn.} = raise newException(ValueError,"invalid Podman API delegation")

proc parentPath(text:string):string =
  # The root-owned service fixes Slice=system.slice and DelegateSubgroup=podman-api.
  # A delegated descendant may create a lookalike suffix elsewhere; reject it.
  if text!="0::/system.slice/podman-devops.service/podman-api\n":reject()
  cgroupRoot & "/system.slice/podman-devops.service"

proc activationEnvValid(listenPid,listenFds:string; pid:int):bool =
  pid>1 and listenPid == $pid and listenFds=="1"

proc activationAvailable():bool =
  activationEnvValid(getEnv("LISTEN_PID"),getEnv("LISTEN_FDS"),getCurrentProcessId()) and
    activationRaw()==1

proc controllerPlan(available,enabled:string):tuple[wanted:seq[string],write:string] =
  let present=available.splitWhitespace().toHashSet()
  let active=enabled.splitWhitespace().toHashSet()
  for name in required:
    if name notin present:reject()
    result.wanted.add(name)
  for name in optional:
    if name in present:result.wanted.add(name)
  result.wanted.sort()
  var changes:seq[string]
  for name in result.wanted:
    if name notin active:changes.add("+" & name)
  if changes.len>0:result.write=changes.join(" ") & "\n"

proc readBounded(parent:cint; name:string; limit:int):string =
  result=newString(limit+1)
  let count=readRaw(parent,name.cstring,addr result[0],csize_t(result.len))
  if count<0 or int(count)>limit:reject()
  result.setLen(int(count))

proc serve() {.noreturn.} =
  if accountRaw()!=1 or not activationAvailable():reject()
  # Only the kernel's own cgroup membership supplies the path. openat2
  # pins that direct, delegated cgroupfs directory for all subsequent IO.
  let path=parentPath(readBounded(cwdRaw(),membershipPath,65535))
  let parent=parentRaw(path.cstring)
  if parent<0:reject()
  try:
    if parentPath(readBounded(cwdRaw(),membershipPath,65535))!=path:reject()
    if readBounded(parent,"cgroup.type",64).strip()!="domain" or
        readBounded(parent,"cgroup.procs",1).strip().len!=0:reject()
    let plan=controllerPlan(readBounded(parent,"cgroup.controllers",4096),
                            readBounded(parent,"cgroup.subtree_control",4096))
    if plan.write.len>0 and enableRaw(parent,plan.write.cstring,csize_t(plan.write.len))!=0:reject()
    let active=readBounded(parent,"cgroup.subtree_control",4096).splitWhitespace().toHashSet()
    for name in plan.wanted:
      if name notin active:reject()
  finally:
    discard posix.close(parent)
  # Keep the service PID, environment and inherited systemd activation FDs.
  if parentPath(readBounded(cwdRaw(),membershipPath,65535))!=path or not activationAvailable():reject()
  discard execRaw(binary.cstring)
  reject()

proc selfTest():bool =
  if parentPath("0::/system.slice/podman-devops.service/podman-api\n")!=
      cgroupRoot & "/system.slice/podman-devops.service":return false
  if not activationEnvValid("42","1",42):return false
  for bad in [("", "1"), ("042", "1"), ("43", "1"), ("42", ""), ("42", "2"), ("42", "01")]:
    if activationEnvValid(bad[0],bad[1],42):return false
  let plan=controllerPlan("cpu memory pids io cpuset","cpu pids")
  if plan.wanted != @["cpu","cpuset","io","memory","pids"] or
      plan.write!="+cpuset +io +memory\n":return false
  if controllerPlan("cpu memory pids","cpu memory pids").write.len!=0:return false
  for value in ["", "0::/system.slice/podman-api", "0::/../podman-devops.service/podman-api",
      "0::/user.slice/podman-devops.service/podman-api\n",
      "0::/system.slice/forged.slice/podman-devops.service/podman-api\n",
      "0::/system.slice/podman-devops.service/podman-api/child\n",
      "0::/podman-devops.service/podman-api\n0::/podman-devops.service/podman-api"]:
    try:
      discard parentPath(value)
      return false
    except ValueError:discard
  try:
    discard controllerPlan("cpu pids","cpu")
    return false
  except ValueError:discard
  true

try:
  let args=commandLineParams()
  if args == @["--installer-self-test"]:quit(if selfTest():0 else:1)
  if args.len!=0:reject()
  serve()
except CatchableError:
  stderr.writeLine("podman-devops: native API delegation failed")
  quit(1)
