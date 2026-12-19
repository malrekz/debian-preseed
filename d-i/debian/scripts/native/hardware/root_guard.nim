## Admission for the installed root-only native service entrypoints. This
## module never changes AppArmor, unit state, hardware or the user environment.
import std/[os,posix,strutils]
import transaction

{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <unistd.h>
static volatile sig_atomic_t ht_cancelled=0;
static void ht_interrupt(int sig) { ht_cancelled=sig; }
static int ht_install_signals(void) {
    struct sigaction action={0};
    action.sa_handler=ht_interrupt;
    if (sigemptyset(&action.sa_mask) || sigaction(SIGTERM,&action,NULL) ||
        sigaction(SIGINT,&action,NULL) || sigaction(SIGHUP,&action,NULL)) return -1;
    action.sa_handler=SIG_DFL;
    if (sigaction(SIGCHLD,&action,NULL)) return -1;
    action.sa_handler=SIG_IGN;
    return sigaction(SIGPIPE,&action,NULL);
}
static int ht_cancelled_signal(void) { return ht_cancelled; }
static int ht_root_admit(int keep_socket) {
    if (getuid()!=0 || geteuid()!=0 || getgid()!=0 || getegid()!=0) return -1;
    for(int fd=0;fd<3;fd++) if (fcntl(fd,F_GETFD)<0) return -1;
    if (close_range(keep_socket?4:3,UINT_MAX,0)) return -1;
    if (keep_socket && fcntl(3,F_SETFD,FD_CLOEXEC)) return -1;
    umask(0077);
    /* The activation broker has only explicit, separately confined Px
       helper transitions. Linux/AppArmor may reject a transition that
       increases profile authority when NNP is already set. Workers and
       the independent policy/bootstrap owners set NNP on their own entry. */
    if (keep_socket) return prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)==0 ? 0 : -1;
    return prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0);
}
static int ht_read_fixed(const char *path,void *buffer,size_t size,int trusted) {
    int fd=open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
    if (fd<0) return errno==ENOENT?-2:-1;
    struct stat st;
    if (fstat(fd,&st) || !S_ISREG(st.st_mode) ||
        (trusted && (st.st_uid!=0 || st.st_mode&0022))) { close(fd); return -1; }
    size_t used=0;
    while(used<size) {
        ssize_t n=read(fd,(char *)buffer+used,size-used);
        if (n<0 && errno==EINTR) continue;
        if (n<0) {close(fd);return -1;}
        if (!n) break;
        used+=(size_t)n;
    }
    close(fd);
    return (int)used;
}
""".}
proc installSignals():cint {.importc:"ht_install_signals",nodecl.}
proc signalNumber():cint {.importc:"ht_cancelled_signal",nodecl.}
proc rootAdmit(keep:cint):cint {.importc:"ht_root_admit",nodecl.}
proc readFixedRaw(path:cstring; buffer:pointer; size:csize_t; trusted:cint):cint {.importc:"ht_read_fixed",nodecl.}

proc readFixed*(path:string; maximum:int; trusted=true; missing=false):string =
  if maximum notin 1..4*1024*1024: raise newException(TuningError,"invalid fixed read limit")
  result=newString(maximum+1)
  let n=readFixedRaw(path.cstring,addr result[0],csize_t(result.len),(if trusted: 1.cint else: 0.cint))
  if n == -2 and missing: return ""
  if n<0 or int(n)>maximum: raise newException(TuningError,"unavailable/oversized fixed file")
  result.setLen(int(n))

proc cancelled*():bool = signalNumber()!=0
proc checkCancelled*() =
  if cancelled(): raise newException(TuningError,"hardware operation interrupted by signal " & $signalNumber())

proc admitRoot*(procRoot,label:string; keepSocket=false) =
  if getuid()!=0 or geteuid()!=0: raise newException(TuningError,"root-only hardware service")
  if readFixed(procRoot/"self/attr/current",256,trusted=false).strip()!=label & " (enforce)":
    raise newException(TuningError,"required enforced AppArmor domain is absent")
  if rootAdmit((if keepSocket: 1.cint else: 0.cint))!=0 or installSignals()!=0:
    raise newException(TuningError,"root process admission failed")
  delEnv("DBUS_SYSTEM_BUS_ADDRESS")
