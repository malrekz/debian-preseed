## Shared document-portal activation for named persistent and temporary scopes.
## Bounded response, exact account socket and mounted filesystem validation;
## child retirement is mandatory even when portal availability is optional.
import std/[json,posix]
import native_session_account, native_trusted_paths, native_serialization
import native_sandbox_process, native_deadlines

type PortalInterrupted* = object of CatchableError

proc reject() {.noreturn.} =
  raise newException(ValueError,"document portal admission rejected")

proc portalWatch(cancel,parentFd,fd:cint; deadline:int64):uint64 =
  let ready=pollUntil([cancel,parentFd,fd],deadline)
  if ready.marked(0) or ready.marked(1):
    raise newException(PortalInterrupted,"document portal activation interrupted")
  ready shr 2

{.emit: """
#include <fcntl.h>
#include <linux/stat.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
static int named_document_mount(const char *runtime,const char *doc,unsigned uid) {
  struct statx parent={0},child={0};
  unsigned mask=STATX_TYPE|STATX_UID|STATX_MNT_ID;
  if(syscall(SYS_statx,AT_FDCWD,runtime,AT_SYMLINK_NOFOLLOW,mask,&parent)||
     syscall(SYS_statx,AT_FDCWD,doc,AT_SYMLINK_NOFOLLOW,mask,&child))return 0;
  return (parent.stx_mask&mask)==mask&&(child.stx_mask&mask)==mask&&
      (parent.stx_mode&S_IFMT)==S_IFDIR&&(child.stx_mode&S_IFMT)==S_IFDIR&&
      parent.stx_uid==uid&&child.stx_uid==uid&&parent.stx_mnt_id!=child.stx_mnt_id;
}
""".}
proc documentMount(runtime,doc:cstring; uid:uint32):cint
  {.importc:"named_document_mount",nodecl.}

proc validDocumentResponse*(raw,expected:string):bool =
  let value=parseManagedJson(raw,16384)
  if value.kind!=JObject or not value.hasKey("type") or not value.hasKey("data") or
      value["type"].kind!=JString or value["type"].getStr!="ay":return false
  let data=value["data"]
  if data.kind!=JArray or data.len!=1 or data[0].kind!=JArray or data[0].len notin 1..4096:return false
  var path=newStringOfCap(data[0].len)
  var terminated=false
  for number in data[0].items:
    if number.kind!=JInt or number.getBiggestInt<0 or number.getBiggestInt>255:return false
    let byte=number.getInt
    if byte==0:terminated=true
    elif terminated:return false
    else:path.add(char(byte))
  path==expected or path==expected & "/"

proc activateDocumentPortal*(account:DesktopAccount; required:bool;
                             systemUid:uint32; cancel,parentFd:cint):bool =
  discard portalWatch(cancel,parentFd,-1,0)
  let doc=account.runtime & "/doc"
  if not required and documentMount(account.runtime.cstring,doc.cstring,account.uid)==1:return true
  const busctl="__INSTALLER_PATH_DIR_USR__/bin/busctl"
  var pipe=[-1.cint,-1.cint]
  var nullFd = -1.cint
  var child=emptyChild()
  try:
    if not trustedExecutable(busctl,systemUid):reject()
    discard runtimeSocket(account,"bus")
    discard portalWatch(cancel,parentFd,-1,0)
    let deadline=deadlineAfter(if required:12000 else:3000)
    pipe=pipePair()
    nullFd=posix.open("/dev/null",O_RDWR or O_CLOEXEC)
    if nullFd<3:reject()
    var streams=[nullFd,pipe[1],nullFd]
    let command = @[busctl,"--user",(if required:"--timeout=10" else:"--timeout=2"),"--json=short","call",
      "org.freedesktop.portal.Documents","/org/freedesktop/portal/documents",
      "org.freedesktop.portal.Documents","GetMountPoint"]
    child=spawnOwned(command,@["PATH=" & applicationPath,"LANG=C.UTF-8","LC_ALL=C.UTF-8","TZ=UTC","XDG_RUNTIME_DIR=" & account.runtime,
      "DBUS_SESSION_BUS_ADDRESS=unix:path=" & account.runtime & "/bus"],[],false,stdio=addr streams)
    closeOwned(pipe[1])
    var response=newStringOfCap(512)
    while true:
      if portalWatch(cancel,parentFd,pipe[0],deadline)==0:reject()
      let room=16385-response.len
      if room<=0:reject()
      if appendChunk(pipe[0],response,min(4096,room))==0:break
    if portalWatch(cancel,parentFd,child.monitor,deadline)==0 or reapChild(child)!=0:reject()
    if not validDocumentResponse(response,doc) or
        documentMount(account.runtime.cstring,doc.cstring,account.uid)!=1:reject()
    result=true
  except ValueError, IOError:
    # Optional browsers can launch without an activated portal. Cancellation
    # and uncertain child retirement are not optional failures.
    if required:raise
    stderr.writeLine("managed browser document portal unavailable")
  finally:
    closeOwned(pipe[0]);closeOwned(pipe[1]);closeOwned(nullFd)
    if not retireChild(child):raise newException(CleanupError,"document portal child retirement uncertain")
