## Privileged, finite firewall transaction owner. Only fixed nftables
## tables and actions are admitted. Durable recovery precedes publication.
import std/[os, posix, strutils, json]
import native_firewall_policy, native_serialization, child_runner
from native_child_process import cancellationFd, closeChildFd

const
  etcRoot="__INSTALLER_PATH_DIR_ETC__"
  stateDir=etcRoot & "/nftables"
  fragmentDir=etcRoot & "/nftables.d"
  fragmentFile=fragmentDir & "/95-firewall-security.nft"
  nftConf=etcRoot & "/nftables.conf"
  lockFile="__INSTALLER_PATH_DIR_RUN__/lock/labwc-firewall-security.lock"
  nft="__INSTALLER_PATH_DIR_USR__/sbin/nft"
  manager="__INSTALLER_PATH_DIR_USR__/bin/systemctl"
  getent="__INSTALLER_PATH_DIR_USR__/bin/getent"
  recoveryPrefix=".labwc-firewall-recovery."
  confirmation="confirmed-firewall-action"
  outputLimit=8*1024*1024
  ownedTables=[("inet","labwc_filter"),("ip","labwc_nat")]
  environment = @["HOME=__INSTALLER_PATH_DIR_ROOT_HOME__", "LANG=C", "LC_ALL=C",
    "PATH=__INSTALLER_PATH_DIR_USR__/sbin:__INSTALLER_PATH_DIR_USR__/bin:/sbin:/bin",
    "SYSTEMD_COLORS=0","SYSTEMD_PAGER=cat"]

type OutcomeUnknown = object of IOError

{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/file.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>
static int fw_directory(const char *path) {
    struct stat s;
    return !lstat(path,&s)&&S_ISDIR(s.st_mode)&&s.st_uid==0&&s.st_gid==0&&!(s.st_mode&022);
}
static int fw_executable(const char *path) {
    struct stat s;
    return !lstat(path,&s)&&S_ISREG(s.st_mode)&&s.st_uid==0&&s.st_gid==0&&
           !(s.st_mode&022)&&(s.st_mode&0111);
}
static int fw_secure(void) {
    struct rlimit zero={0,0};
    umask(077);
    return !setrlimit(RLIMIT_CORE,&zero)&&!prctl(PR_SET_DUMPABLE,0,0,0,0)&&
           !close_range(3,~0U,0);
}
static int fw_cancelled(int fd) {
    struct pollfd p={fd,POLLIN,0};
    return poll(&p,1,0)!=0;
}
static int fw_lock(const char *path,int exclusive) {
    int fd=open(path,O_CREAT|O_RDWR|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK,0600);
    if(fd<0) return -1;
    struct stat s,current;
    if(fstat(fd,&s)||!S_ISREG(s.st_mode)||s.st_uid!=0||s.st_gid!=0||
       s.st_nlink!=1||(s.st_mode&07777)!=0600||
       flock(fd,(exclusive?LOCK_EX:LOCK_SH)|LOCK_NB)||
       lstat(path,&current)||s.st_dev!=current.st_dev||s.st_ino!=current.st_ino) {
        close(fd);return -1;
    }
    return fd;
}
static int fw_sync_directory(const char *path) {
    int fd=open(path,O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
    if(fd<0)return -1;
    int rc=fsync(fd);
    if(close(fd))rc=-1;
    return rc;
}
static int fw_temporary(char *path,const char *content,size_t size,int mode) {
    int fd=mkostemp(path,O_CLOEXEC);
    if(fd<0)return -1;
    int rc=-1;
    size_t used=0;
    if(fchmod(fd,mode))goto done;
    while(used<size) {
        ssize_t n=write(fd,content+used,size-used);
        if(n<0&&errno==EINTR)continue;
        if(n<=0)goto done;
        used+=(size_t)n;
    }
    if(!fsync(fd))rc=0;
done:
    if(close(fd))rc=-1;
    if(rc)unlink(path);
    return rc;
}
static int fw_mkdir(char *path) { return mkdtemp(path)?0:-1; }
static int fw_rename(const char *source,const char *target) {return rename(source,target);}
""".}
proc directoryRaw(path:cstring):cint {.importc:"fw_directory",nodecl.}
proc executableRaw(path:cstring):cint {.importc:"fw_executable",nodecl.}
proc secureRaw():cint {.importc:"fw_secure",nodecl.}
proc cancelledRaw(fd:cint):cint {.importc:"fw_cancelled",nodecl.}
proc lockRaw(path:cstring; exclusive:cint):cint {.importc:"fw_lock",nodecl.}
proc syncRaw(path:cstring):cint {.importc:"fw_sync_directory",nodecl.}
proc temporaryRaw(path:pointer; content:cstring; size:csize_t; mode:cint):cint {.importc:"fw_temporary",nodecl.}
proc mkdirRaw(path:pointer):cint {.importc:"fw_mkdir",nodecl.}
proc renameRaw(source,target:cstring):cint {.importc:"fw_rename",nodecl.}

var cancelFd = -1.cint

proc reject(message:string) {.noreturn.}=raise newException(ValueError,message)
proc uncertain(message:string) {.noreturn.}=raise newException(OutcomeUnknown,message)
proc cancelled():bool = cancelFd>=0 and cancelledRaw(cancelFd)!=0
proc checkpoint() =
  if cancelled():uncertain("firewall action cancelled")
proc syncDirectory(path:string) =
  if syncRaw(path.cstring)!=0:raise newException(IOError,"firewall directory synchronization failed")

proc runCommand(argv:seq[string]; timeout=120000; maximum=outputLimit):ChildResult =
  checkpoint()
  if argv.len==0 or argv[0] notin [nft,manager,getent] or executableRaw(argv[0].cstring)==0:
    reject("required firewall command unavailable")
  result=runChild(argv,environment,timeout,maximum=maximum,cancelled=cancelled,longRunning=true)
  if result.outcome==childNotStarted:reject("firewall command could not start")
  if result.outcome!=childExited or result.status>=128:
    uncertain("firewall command outcome unknown")
proc capture(argv:seq[string]):string =
  let response=runCommand(argv)
  if response.status!=0:reject("cannot inspect owned live firewall policy")
  response.output
proc requireSuccess(argv:seq[string]; message:string) =
  if runCommand(argv).status!=0:reject(message)

proc requireInvoker() =
  let uid=getEnv("PKEXEC_UID")
  if decimal(uid,4294967294)==0:reject("pkexec invoking account required")
  let response=runCommand(@[getent,"passwd",uid],10000,65536)
  if response.status!=0 or response.output.strip().len==0:reject("pkexec invoking account unavailable")

proc records(data:string):JsonNode =
  let parsed=parseManagedJson(data,outputLimit)
  if parsed.kind!=JObject or not parsed.hasKey("nftables") or parsed["nftables"].kind!=JArray:
    reject("invalid nftables inspection response")
  result=parsed["nftables"]
  for row in result:
    if row.kind!=JObject:reject("invalid nftables inspection record")

proc withoutHandles(value:JsonNode):JsonNode =
  case value.kind
  of JObject:
    result=newJObject()
    for key,item in value:
      if key!="handle":result[key]=withoutHandles(item)
  of JArray:
    result=newJArray()
    for item in value:result.add(withoutHandles(item))
  else:result=value

proc tableKey(family,name:string):string = family & " " & name

proc liveIdentity():JsonNode =
  let tables=records(capture(@[nft,"-j","list","tables"]))
  result=newJObject()
  for (family,name) in ownedTables:
    var present=false
    for row in tables:
      if row.hasKey("table"):
        let table=row["table"]
        if table.kind!=JObject or not table.hasKey("family") or not table.hasKey("name") or
            table["family"].kind!=JString or table["name"].kind!=JString:
          reject("invalid nftables table record")
        if table["family"].getStr()==family and table["name"].getStr()==name:present=true
    if present:
      var identity=newJArray()
      for row in records(capture(@[nft,"-s","-j","list","table",family,name])):
        if not row.hasKey("metainfo"):identity.add(withoutHandles(row))
      result[tableKey(family,name)]=identity

proc verifyLive(rules:seq[FirewallRule]) =
  for chain in ["local_input","local_output"]:
    var expected,actual:seq[string]
    for rule in rules:
      if (chain=="local_input" and rule.direction=="incoming") or
          (chain=="local_output" and rule.direction=="outgoing"):
        expected.add("firewall-security " & rule.id)
        if rule.scope=="lan":expected.add("firewall-security " & rule.id)
    for row in records(capture(@[nft,"-j","list","chain","inet","labwc_filter",chain])):
      if not row.hasKey("rule"):continue
      let rule=row["rule"]
      if rule.kind!=JObject:reject("invalid nftables rule record")
      if rule.hasKey("comment") and rule["comment"].kind==JString:
        let comment=rule["comment"].getStr()
        if comment.startsWith("firewall-security "):actual.add(comment)
    if actual!=expected:reject("loaded managed firewall rules differ from candidate")

proc pendingRecovery():bool =
  var count=0
  for entry in walkDir(stateDir,checkDir=true):
    let path = entry.path
    inc count
    if count>4096:reject("firewall directory entry limit exceeded")
    if extractFilename(path).startsWith(recoveryPrefix):return true

proc temporary(directory,prefix,content:string; mode:int):string =
  result=directory & "/" & prefix & "XXXXXX"
  if temporaryRaw(addr result[0],content.cstring,csize_t(content.len),cint(mode))!=0:
    raise newException(IOError,"cannot write firewall candidate")
  try:syncDirectory(directory)
  except CatchableError:
    discard posix.unlink(result.cstring)
    raise

proc publishFile(candidate,target:string) =
  if renameRaw(candidate.cstring,target.cstring)!=0:raise newException(IOError,"firewall publication failed")
  syncDirectory(parentDir(target))

proc durableFile(directory,prefix,leaf,content:string; mode=0o600) =
  let candidate=temporary(directory,prefix,content,mode)
  defer:discard posix.unlink(candidate.cstring)
  publishFile(candidate,directory & "/" & leaf)

proc newRecovery():string =
  result=stateDir & "/" & recoveryPrefix & "XXXXXX"
  if mkdirRaw(addr result[0])!=0:raise newException(IOError,"cannot allocate firewall recovery")
  syncDirectory(stateDir)

proc restoreDisk(state,fragment:string) =
  var failed=false
  for (content,path) in [(state,firewallStatePath),(fragment,fragmentFile)]:
    try:durableFile(parentDir(path),".labwc-firewall-restore.",extractFilename(path),content,0o644)
    except CatchableError:failed=true
  if failed:uncertain("previous persistent firewall policy could not be restored")

proc applyRules(rules:seq[FirewallRule]; oldState,oldFragment:string) =
  let (proposedState, proposedFragment) = prepareRuleFiles(rules)
  if pendingRecovery():uncertain("pending firewall recovery requires reconciliation")
  checkpoint()
  let recovery=newRecovery()
  var stateBackup,fragmentBackup,stateCandidate,fragmentCandidate:string
  var retain=false
  defer:
    for path in [stateCandidate,fragmentCandidate]:
      if path.len>0:discard posix.unlink(path.cstring)
    if not retain:
      for path in [stateBackup,fragmentBackup,recovery & "/receipt.json",recovery & "/live.nft",recovery & "/live.json"]:
        if path.len>0:discard posix.unlink(path.cstring)
      # No recursive removal or cleanup of another transaction.
      if posix.rmdir(recovery.cstring)==0:
        discard syncRaw(stateDir.cstring)
  stateBackup=temporary(recovery,"state.",oldState,0o600)
  fragmentBackup=temporary(recovery,"fragment.",oldFragment,0o600)
  let receipt = %*{"format":1,"state":firewallStatePath,"state_backup":extractFilename(stateBackup),
    "fragment":fragmentFile,"fragment_backup":extractFilename(fragmentBackup),"nft_conf":nftConf,
    "recovery":"reconcile manager completion and owned live policy before retry"}
  durableFile(recovery,".receipt.","receipt.json",$receipt & "\n")
  stateCandidate=temporary(stateDir,".firewall-security-candidate.",proposedState,0o644)
  fragmentCandidate=temporary(fragmentDir,".95-firewall-security-candidate.",proposedFragment,0o644)
  requireSuccess(@[nft,"-c","-f",fragmentCandidate],"candidate firewall fragment failed validation")
  let previous=liveIdentity()
  var live=""
  for (family,name) in ownedTables:live.add("destroy table " & family & " " & name & "\n")
  for (family,name) in ownedTables:
    if previous.hasKey(tableKey(family,name)):
      live.add(capture(@[nft,"list","table",family,name]) & "\n")
  durableFile(recovery,".live.","live.nft",live)
  durableFile(recovery,".live.","live.json",$previous & "\n")
  if liveIdentity()!=previous:reject("owned firewall changed during snapshot")
  checkpoint()
  # From this point, interruption leaves durable evidence and blocks new
  # mutations. Disk-only failures are restored before releasing the lock.
  retain=true
  try:
    publishFile(stateCandidate,firewallStatePath)
    stateCandidate=""
    publishFile(fragmentCandidate,fragmentFile)
    fragmentCandidate=""
    requireSuccess(@[nft,"-c","-f",nftConf],"candidate nftables policy failed syntax validation")
  except OutcomeUnknown:raise
  except CatchableError:
    restoreDisk(oldState,oldFragment)
    retain=false
    reject("candidate publication or syntax validation failed; previous policy restored")
  # A timed-out systemctl request may still be executing in PID 1. Never
  # start a competing restoration in that state.
  var failure=""
  try:
    if runCommand(@[manager,"reload","nftables.service"]).status!=0:
      failure="nftables reload failed"
    else:verifyLive(rules)
  except OutcomeUnknown:raise
  except CatchableError:failure="nftables reload or verification failed"
  if failure.len==0:
    retain=false
    return
  restoreDisk(oldState,oldFragment)
  try:
    requireSuccess(@[nft,"-f",recovery & "/live.nft"],"restoring owned live firewall policy failed")
    if liveIdentity()!=previous:uncertain("restored owned live policy differs from snapshot")
  except CatchableError:
    uncertain("previous live policy could not be restored; recovery retained")
  retain=false
  reject(failure & "; previous rules restored")

proc showStatus(rules:seq[FirewallRule]) =
  if pendingRecovery():echo "Pending firewall recovery requires reconciliation."
  echo "=== Managed firewall rules ===\n"
  stdout.write(statusText(rules))
  for chain in ["local_input", "local_output"]:
    echo "\n=== nftables " & chain & " chain ==="
    stdout.write(capture(@[nft, "list", "chain", "inet", "labwc_filter", chain]))

proc selfTest():int =
  # A synthetic policy check must not depend on the serialization order or
  # spelling of a hand-written expected JSON string.
  if not policySelfTest():
    stderr.writeLine("firewall-self-test: shared-policy")
    return 1
  let document=records("""{"nftables":[{"rule":{"handle":7,"expr":[{"counter":{"handle":8,"packets":1}}]}}]}""")
  let expected = %* [{"rule":{"expr":[{"counter":{"packets":1}}]}}]
  if withoutHandles(document)!=expected:
    stderr.writeLine("firewall-self-test: recursive-handle-removal")
    return 1
  # Preserve the input tree, array order and unrelated values.
  if document[0]["rule"]["handle"].getBiggestInt()!=7 or
      document[0]["rule"]["expr"][0]["counter"]["handle"].getBiggestInt()!=8:
    stderr.writeLine("firewall-self-test: input-mutation")
    return 1
  let extra=records("""{"nftables":[{"rule":{"handle":0,"comment":"handle","expr":[{"value":1},{"value":2}]}},{"chain":{"name":"local_input","handle":9}}]}""")
  let extraExpected = %* [{"rule":{"comment":"handle","expr":[{"value":1},{"value":2}]}},
                          {"chain":{"name":"local_input"}}]
  if withoutHandles(extra)!=extraExpected:
    stderr.writeLine("firewall-self-test: identity-preservation")
    return 1
  0

proc main():int =
  let args=commandLineParams()
  if args == @["--installer-self-test"]:return selfTest()
  if args.len==0 or getuid()!=0 or geteuid()!=0:return 1
  var addition:FirewallRule
  case args[0]
  of "status":
    if args.len!=1:return 1
  of "add-rule":
    if args.len!=8 or args[^1]!=confirmation:return 1
    addition=normalizeRule(args[1..6])
  of "remove-rule":
    if args.len!=3 or args[2]!=confirmation:return 1
    validateId(args[1])
  of "reset-rules":
    if args.len!=2 or args[1]!=confirmation:return 1
  else:return 1
  if secureRaw()==0:return 1
  cancelFd=cancellationFd()
  if cancelFd<0:return 1
  defer:closeChildFd(cancelFd)
  requireInvoker()
  for path in ["/",etcRoot,stateDir,fragmentDir]:
    if directoryRaw(path.cstring)==0:reject("unsafe firewall policy directory")
  let lock=lockRaw(lockFile.cstring,(if args[0]!="status": 1.cint else: 0.cint))
  if lock<0:reject("firewall state lock unavailable or already held")
  defer:discard posix.close(lock)
  let oldState=readPolicyFile(firewallStatePath,0o644,maxStateBytes)
  let oldFragment=readPolicyFile(fragmentFile,0o644,1024*1024)
  var rules=parseRules(oldState)
  if args[0]=="status":
    showStatus(rules)
    return 0
  discard readPolicyFile(nftConf,-1,1024*1024)
  case args[0]
  of "add-rule":
    if rules.len>=maxRules:reject("managed firewall rule limit reached")
    addition.id=nextRuleId(rules)
    rules.add(addition)
  of "remove-rule":
    var kept:seq[FirewallRule]
    for rule in rules:
      if rule.id!=args[1]:kept.add(rule)
    if kept.len==rules.len:reject("managed firewall rule does not exist")
    rules=kept
  of "reset-rules":rules.setLen(0)
  else:reject("unsupported firewall action")
  applyRules(rules,oldState,oldFragment)
  case args[0]
  of "add-rule":echo "added managed firewall rule: " & addition.id
  of "remove-rule":echo "removed managed firewall rule: " & args[1]
  else:echo "removed every managed firewall rule"
  0

when isMainModule:
  try:quit(main())
  except OutcomeUnknown as error:
    stderr.writeLine("fatal: firewall outcome unknown: " & error.msg & "; reconcile before retry")
    quit(75)
  except CatchableError as error:
    stderr.writeLine("fatal: firewall action failed: " & error.msg)
    quit(1)
