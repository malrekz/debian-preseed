## Bounded, recoverable transcript and task publication.
## The Agenda ledger preserves the original inode/append-offset contract;
## equal transcript text alone is never evidence of successful delivery.
import std/[algorithm,json,os,posix,strutils,unicode]
import bounded_json,whisper_state,native_session_account

# Resolve the Linux flag from libc, not a hard-coded ABI value.
var linuxOpenNoFollow {.importc: "O_NOFOLLOW", header: "<fcntl.h>".}: cint

const
  FileLimit=16*1024*1024
  TranscriptLimit* = 8*1024*1024
  TranscriptJson=JsonLimits(bytes:TranscriptLimit,depth:16,nodes:200000,members:65536,stringBytes:TranscriptLimit)

{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <stdio.h>
#include <sys/file.h>
#include <unistd.h>
static int wa_lock(int fd){return flock(fd,LOCK_EX|LOCK_NB);}
static int wa_temp(char *path){return mkostemp(path,O_CLOEXEC);}
static int wa_rename(const char *source,const char *destination){return rename(source,destination);}
""".}
proc lockRaw(fd:cint):cint {.importc:"wa_lock",nodecl.}
proc tempRaw(path:cstring):cint {.importc:"wa_temp",nodecl.}
proc renameRaw(source,destination:cstring):cint {.importc:"wa_rename",nodecl.}

proc privateInfo(fd:cint; maximum:int):Stat =
  if fstat(fd,result)!=0 or not S_ISREG(result.st_mode) or result.st_uid!=getuid() or
      result.st_nlink!=1 or result.st_size<0 or result.st_size>maximum:
    fail("unsafe Whisper artifact")

proc openArtifact(path:string; create=false; append=false; maximum=FileLimit):cint =
  var flags=linuxOpenNoFollow or O_NONBLOCK or O_CLOEXEC
  if create:flags=flags or O_RDWR or O_CREAT
  else:flags=flags or O_RDONLY
  if append:flags=flags or O_APPEND
  result=posix.open(path.cstring,flags,Mode(0o600))
  if result<0:raiseOSError(osLastError())
  try:
    let info=privateInfo(result,maximum)
    if create:
      if (info.st_mode and Mode(0o7777))!=Mode(0o600) and fchmod(result,Mode(0o600))!=0:
        raiseOSError(osLastError())
    elif (info.st_mode and Mode(0o077))!=0:fail("non-private Whisper artifact")
  except CatchableError:
    discard posix.close(result)
    raise

proc lockArtifact(path:string):cint =
  result=openArtifact(path,true,maximum=0)
  if lockRaw(result)!=0:
    discard posix.close(result)
    fail("Whisper delivery lock busy")

proc readAt(fd:cint; offset,count:int):string =
  if count<0 or count>FileLimit or lseek(fd,Off(offset),SEEK_SET)!=Off(offset):
    fail("invalid artifact read range")
  result=newString(count)
  var used=0
  while used<count:
    let got=posix.read(fd,addr result[used],count-used)
    if got<0 and errno==EINTR:continue
    if got<=0:fail("artifact changed while reading")
    used+=got

proc readAll(fd:cint; maximum:int):string =
  let info=privateInfo(fd,maximum)
  result=readAt(fd,0,int(info.st_size))
  let after=privateInfo(fd,maximum)
  if after.st_size!=info.st_size:fail("artifact changed during read")

proc readArtifact*(path:string; maximum:int):string =
  var fd=openArtifact(path,maximum=maximum)
  defer:closeFd(fd)
  readAll(fd,maximum)

proc syncWrite(fd:cint; data:string) =
  var used=0
  while used<data.len:
    let count=posix.write(fd,unsafeAddr data[used],data.len-used)
    if count<0 and errno==EINTR:continue
    if count<=0:fail("cannot write Whisper artifact")
    used+=count
  if fsync(fd)!=0:raiseOSError(osLastError())

proc appendAt(fd:cint; expected:int; data:string) =
  if expected<0 or data.len>FileLimit-expected or int(privateInfo(fd,FileLimit).st_size)!=expected:
    fail("Whisper task file changed or exceeds bound")
  syncWrite(fd,data)

proc newTemporary*(directory:string; prefix:string):string =
  result=directory & "/" & prefix & ".XXXXXX"
  let fd=tempRaw(cstring(result))
  if fd<0:raiseOSError(osLastError())
  if posix.close(fd)!=0:
    discard posix.unlink(result.cstring)
    raiseOSError(osLastError())

proc atomicTranscript(directory,stem,text:string) =
  let temporary=newTemporary(directory,"." & stem & ".json")
  var published=false
  defer:
    if not published:discard posix.unlink(temporary.cstring)
  var fd=posix.open(temporary.cstring,O_WRONLY or linuxOpenNoFollow or O_CLOEXEC)
  if fd<0:raiseOSError(osLastError())
  defer:closeFd(fd)
  discard privateInfo(fd,TranscriptLimit)
  let data= $(%*{"text":text}) & "\n"
  if data.len>TranscriptLimit:fail("saved transcription exceeds bound")
  syncWrite(fd,data)
  closeFd(fd)
  if renameRaw(temporary.cstring,(directory & "/" & stem & ".json").cstring)!=0:
    raiseOSError(osLastError())
  published=true

proc formatControl(value:int):bool =
  value in 0..31 or value in 127..159 or value in [0x00ad,0x061c,0x06dd,0x070f,0x08e2,
    0x180e,0xfeff,0x110bd,0x110cd,0xe0001] or value in 0x0600..0x0605 or
    value in 0x0890..0x0891 or value in 0x200b..0x200f or value in 0x202a..0x202e or
    value in 0x2060..0x206f or value in 0xfff9..0xfffb or value in 0x13430..0x1343f or
    value in 0x1bca0..0x1bca3 or value in 0x1d173..0x1d17a or value in 0xe0020..0xe007f

proc normalize*(text:string):string =
  if validateUtf8(text) != -1:fail("invalid transcript UTF-8")
  var separator=false
  for rune in text.runes:
    if formatControl(int(rune)) or rune.isWhiteSpace():
      separator=result.len>0
    else:
      if separator:result.add(' ')
      separator=false
      result.add(rune.toUTF8())
    if result.len>TranscriptLimit:fail("transcript exceeds bound")

proc transcriptText*(raw:string):string =
  let node=strictJson(raw,TranscriptJson)
  if node.kind!=JObject:fail("invalid transcription object")
  var parts:seq[string]
  var supported=false
  for key in ["transcription","segments"]:
    if node.hasKey(key) and node[key].kind==JArray:
      supported=true
      for item in node[key]:
        if item.kind==JObject and item.hasKey("text") and item["text"].kind==JString:
          parts.add(item["text"].getStr())
      break
  if parts.len==0 and node.hasKey("text") and node["text"].kind==JString:
    supported=true
    parts.add(node["text"].getStr())
  if parts.len==0 and node.hasKey("result") and node["result"].kind==JObject and
      node["result"].hasKey("text") and node["result"]["text"].kind==JString:
    supported=true
    parts.add(node["result"]["text"].getStr())
  if not supported:fail("transcription JSON has no supported text field")
  normalize(parts.join(" "))

proc transcriptDirectory*(account:DesktopAccount):string =
  discard ensureDirectory(account,"Music/Whisper")
  ensureDirectory(account,"Music/Whisper/transcribed")

proc storeTranscript*(account:DesktopAccount; stem,text:string) =
  if not validStem(stem):fail("invalid transcript stem")
  atomicTranscript(transcriptDirectory(account),stem,normalize(text))

proc appendSleek*(account:DesktopAccount; stem,text:string) =
  if not validStem(stem):fail("invalid transcript stem")
  let normalized=normalize(text)
  if normalized.len==0:return
  let directory=ensureDirectory(account,"Syncthing/sleek")
  var lock=lockArtifact(directory & "/.whisper.txt.lock")
  defer:closeFd(lock)
  var fd=openArtifact(directory & "/whisper.txt",true,true)
  defer:closeFd(fd)
  let raw=readAll(fd,FileLimit)
  let marker=" +whisper @voice source:" & stem
  for line in raw.splitLines():
    if line.endsWith(marker):
      if raw.len>0 and raw[^1]!='\n' and raw.endsWith(marker):appendAt(fd,raw.len,"\n")
      else:
        if fsync(fd)!=0:raiseOSError(osLastError())
      return
  let separator=if raw.len>0 and raw[^1]!='\n':"\n" else:""
  appendAt(fd,raw.len,separator & stem[0..<10] & " " & normalized & marker & "\n")

type Pending = object
  exists,done:bool
  device,inode:string
  offset,prefix:int

proc boundedDecimal(text:string; maximum:int):int =
  if text.len==0 or text.len>20:fail("invalid Agenda ledger number")
  for ch in text:
    if ch notin {'0'..'9'}:fail("invalid Agenda ledger number")
    let digit=ord(ch)-ord('0')
    if result>maximum div 10 or (result==maximum div 10 and digit>maximum mod 10):
      fail("Agenda ledger number exceeds bound")
    result=result*10+digit

proc identityNumber(text:string):bool =
  if text.len notin 1..20:return false
  for ch in text:
    if ch notin {'0'..'9'}:return false
  true

proc ledgerState(raw,stem:string):Pending =
  for line in raw.splitLines():
    if line.len==0:continue
    if line.len>256:fail("Agenda ledger record exceeds bound")
    let fields=line.split('\t')
    if not validStem(fields[0]):fail("invalid Agenda ledger source")
    if fields.len==2 and fields[1]=="done":
      if fields[0]==stem:result=Pending(done:true)
    elif fields.len==6 and fields[1]=="pending" and identityNumber(fields[2]) and identityNumber(fields[3]):
      let offset=boundedDecimal(fields[4],FileLimit)
      let prefix=boundedDecimal(fields[5],1)
      if fields[0]==stem:
        result=Pending(exists:true,device:fields[2],inode:fields[3],offset:offset,prefix:prefix)
    else:fail("malformed Agenda source ledger; reconcile recording")

proc remainingAppend(record,existing:string; available:int):string =
  if available<0 or existing.len!=min(record.len,available) or not record.startsWith(existing):
    fail("Agenda append identity conflicts with existing content; reconcile recording")
  if existing.len<record.len:
    if available!=existing.len:fail("Agenda append offset changed")
    result=record[existing.len..^1]

proc appendAgenda*(account:DesktopAccount; stem,text:string) =
  if not validStem(stem):fail("invalid transcript stem")
  let normalized=normalize(text)
  if normalized.len==0:return
  let directory=ensureDirectory(account,".local/share/agenda")
  var lock=lockArtifact(directory & "/.whisper-agenda.lock")
  defer:closeFd(lock)
  var ledger=openArtifact(directory & "/.whisper-agenda-sources",true,true)
  defer:closeFd(ledger)
  let ledgerRaw=readAll(ledger,FileLimit)
  var ledgerBytes=ledgerRaw.len
  let pending=ledgerState(ledgerRaw,stem)
  if pending.done:return
  var fd=openArtifact(directory & "/tasks",true,true)
  defer:closeFd(fd)
  let info=privateInfo(fd,FileLimit)
  let device= $uint64(info.st_dev)
  let inode= $uint64(info.st_ino)
  let size=int(info.st_size)
  var offset=size
  var prefix=0
  if pending.exists:
    if pending.device!=device or pending.inode!=inode:fail("Agenda task inode changed")
    offset=pending.offset
    prefix=pending.prefix
  elif size>0 and readAt(fd,size-1,1)!="\n":prefix=1
  let record=(if prefix==1:"\n" else:"") & "f," & normalized & "\n"
  let start=(if ledgerBytes>0 and ledgerRaw[^1]!='\n':"\n" else:"") &
    stem & "\tpending\t" & device & "\t" & inode & "\t" & $offset & "\t" & $prefix & "\n"
  let done=stem & "\tdone\n"
  if offset>size or record.len>FileLimit-offset or
      done.len+(if pending.exists:0 else:start.len)>FileLimit-ledgerBytes:
    fail("Agenda delivery exceeds bounds or file was truncated")
  if not pending.exists:
    appendAt(ledger,ledgerBytes,start)
    ledgerBytes+=start.len
  let available=size-offset
  let existing=readAt(fd,offset,min(available,record.len))
  let remaining=remainingAppend(record,existing,available)
  if remaining.len>0:appendAt(fd,size,remaining)
  elif fsync(fd)!=0:raiseOSError(osLastError())
  appendAt(ledger,ledgerBytes,done)

proc pruneArtifacts*(directory,extension:string) =
  var names:seq[string]
  for kind,path in walkDir(directory):
    if kind!=pcFile:continue
    let leaf=extractFilename(path)
    if leaf.len!=20+extension.len or not leaf.endsWith("." & extension) or not validStem(leaf[0..<19]):continue
    var st:Stat
    if lstat(path.cstring,st)==0 and S_ISREG(st.st_mode) and st.st_uid==getuid() and st.st_nlink==1:
      names.add(path)
  names.sort(SortOrder.Descending)
  for i in 20..<names.len:
    if posix.unlink(names[i].cstring)!=0:raiseOSError(osLastError())

proc artifactsSelfTest*():bool =
  if transcriptText("{\"segments\":[{\"text\":\"  hello\\n\"},{\"text\":\"world\"}]}")!="hello world":return false
  let stem="2026-12-09-11-12-13"
  let raw=stem & "\tpending\t42\t73\t5\t1\n"
  let pending=ledgerState(raw,stem)
  if not pending.exists or pending.offset!=5 or pending.prefix!=1 or pending.device!="42":return false
  if not ledgerState(raw & stem & "\tdone\n",stem).done:return false
  for obsolete in [stem & "\n", stem & "\tpending\n",
      "2026-12-08-11-12-13\tpending\n"]:
    var rejected=false
    try:discard ledgerState(obsolete,stem)
    except ValueError:rejected=true
    if not rejected:return false
  if remainingAppend("f,hello\n","f,he",4)!="llo\n" or remainingAppend("f,hello\n","f,hello\n",12)!="":return false
  var rejected=false
  try:discard remainingAppend("f,hello\n","f,no",4)
  except ValueError:rejected=true
  rejected
