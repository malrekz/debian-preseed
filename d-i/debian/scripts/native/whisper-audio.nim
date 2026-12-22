## Native source selection and bounded WAV verification, with no audio
## samples copied into the control process.
import std/[algorithm,posix,sequtils,strutils]
import whisper_state,native_session_account,child_runner

# Resolve the Linux flag from libc, not a hard-coded ABI value.
var linuxOpenNoFollow {.importc: "O_NOFOLLOW", header: "<fcntl.h>".}: cint

const Wpctl="__INSTALLER_PATH_DIR_USR__/bin/wpctl"
type
  Source* = object
    id*,name*:string
    selected:bool
    tier,order:int
  WaveRead=proc(offset,count:int):string {.closure.}

{.emit: """
#include <errno.h>
#include <stdint.h>
#include <unistd.h>
static int whisper_wave_read(int fd,void *buffer,size_t length,int64_t offset) {
    size_t used=0;
    while(used<length){
        ssize_t n=pread(fd,(char *)buffer+used,length-used,(off_t)(offset+used));
        if(n<0&&errno==EINTR)continue;
        if(n<=0)return -1;
        used+=(size_t)n;
    }
    return 0;
}
""".}
proc waveReadRaw(fd:cint; data:pointer; length:csize_t; offset:int64):cint
  {.importc:"whisper_wave_read",nodecl.}

proc sourceTier(name:string):int =
  let s=name.toLowerAscii()
  if s.startsWith("alsa_output.") or "monitor" in s.split('.') or "hdmi" in s or
      "displayport" in s or "display.port" in s or "display_port" in s or "display-port" in s:return -1
  for prefix in ["alsa_input.pci-","alsa_input.platform-","alsa_input.soc-"]:
    if s.startsWith(prefix):return 0
  for term in ["builtin","built-in","built_in","built.in","internal"]:
    if term in s:return 0
  if s.startsWith("alsa_input."):return 1
  2

proc parseSources*(output:string):seq[Source] =
  if output.len>65536:fail("audio source list exceeds bound")
  var inAudio=false
  var inSources=false
  for raw in output.splitLines():
    let line=raw.strip(trailing=true,leading=false)
    if not inAudio:
      inAudio=line=="Audio"
      continue
    if line.len==0:continue
    if line[0] notin {' ','\t'}:break
    if not inSources:
      inSources=line.endsWith("Sources:")
      continue
    var i=0
    var matched=false
    while i<line.len:
      if line[i] notin {'0'..'9'}:
        inc i
        continue
      let first=i
      while i<line.len and line[i] in {'0'..'9'}:inc i
      if i+1>=line.len or line[i]!='.' or line[i+1] notin {' ','\t'}:continue
      let id=line[first..<i]
      var name=line[i+1..^1].strip()
      let suffix=name.rfind(" [")
      if suffix>=0 and name.endsWith("]"):name=name[0..<suffix].strip()
      matched=true
      let tier=sourceTier(name)
      if tier>=0 and validSourceName(name) and validSourceId(id):
        result.add(Source(id:id,name:name,selected:'*' in line[0..<first],tier:tier,order:result.len))
      break
    if not matched and line.endsWith(":"):break
  result.sort(proc(a,b:Source):int =
    result=cmp(a.tier,b.tier)
    if result==0:result=cmp(b.selected,a.selected)
    if result==0:result=cmp(a.order,b.order))

proc audioEnvironment*(account:DesktopAccount):seq[string] =
  @["PATH=__INSTALLER_PATH_DIR_USR__/bin:/bin","LANG=C.UTF-8","LC_ALL=C.UTF-8",
    "HOME=" & account.home,"USER=" & account.name,"LOGNAME=" & account.name,
    "XDG_RUNTIME_DIR=" & account.runtime,"DBUS_SESSION_BUS_ADDRESS=unix:path=" & account.runtime & "/bus"]

proc sources*(account:DesktopAccount; timeout=2000; strict=false):seq[Source] =
  let response=runChild(@[Wpctl,"status","--name"],audioEnvironment(account),timeout,maximum=65536)
  if response.outcome==childExited and response.status==0:
    if strict and not response.output.splitLines().anyIt(it.strip()=="Audio"):
      fail("WirePlumber audio inventory unavailable")
    result=parseSources(response.output)
  elif strict:fail("WirePlumber source enumeration failed")

proc audioCommand*(account:DesktopAccount; args:seq[string]) =
  let response=runChild(@[Wpctl] & args,audioEnvironment(account),2000,maximum=4096)
  if response.outcome!=childExited or response.status!=0:fail("WirePlumber control command failed")

proc muteSource*(account:DesktopAccount; name:string) =
  # Numeric PipeWire IDs may be reused. Re-enumerate by stable node name.
  var failed=false
  try:
    for source in sources(account,strict=true):
      if name.len==0 or source.name==name:
        try:audioCommand(account,@["set-mute",source.id,"1"])
        except CatchableError:failed=true
  except CatchableError:failed=true
  try:audioCommand(account,@["set-mute","@DEFAULT_AUDIO_SOURCE@","1"])
  except CatchableError:failed=true
  if failed:fail("microphone mute failed; service cleanup must reconcile")

proc little(data:string; start,width:int):uint64 =
  for i in 0..<width:result=result or (uint64(ord(data[start+i])) shl (8*i))

proc validWave(reader:WaveRead; size:int):bool =
  if size<=44 or size>16*1024*1024:return false
  let header=reader(0,12)
  if header.len!=12 or header[0..<4]!="RIFF" or header[8..<12]!="WAVE" or
      little(header,4,4)+8!=uint64(size):return false
  var offset=12
  var formatSeen,dataSeen=false
  var chunkRem=1024
  while chunkRem>0:
    dec chunkRem
    if offset==size:break
    if offset+8>size:return false
    let chunk=reader(offset,8)
    if chunk.len!=8:return false
    let count=little(chunk,4,4)
    if count>uint64(size-offset-8):return false
    let next=offset+8+int(count)+int(count and 1)
    if next>size:return false
    case chunk[0..<4]
    of "fmt ":
      if formatSeen or count<16 or count>4096:return false
      let fmt=reader(offset+8,int(count))
      if fmt.len!=int(count) or little(fmt,2,2)!=1 or little(fmt,4,4)!=16000 or
          little(fmt,8,4)!=32000 or little(fmt,12,2)!=2 or little(fmt,14,2)!=16:return false
      case little(fmt,0,2)
      of 1:discard
      of 65534:
        if count<40 or little(fmt,16,2)<22 or little(fmt,16,2)+18>count or little(fmt,18,2)!=16 or
            fmt[24..<40]!="\x01\x00\x00\x00\x00\x00\x10\x00\x80\x00\x00\xaa\x00\x38\x9b\x71":return false
      else:return false
      formatSeen=true
    of "data":
      if not formatSeen or dataSeen or count==0 or (count and 1)!=0:return false
      dataSeen=true
    else:discard
    offset=next
  formatSeen and dataSeen and offset==size

proc completedWav*(path:string):bool =
  result = false
  let fd=posix.open(path.cstring,O_RDONLY or linuxOpenNoFollow or O_NONBLOCK or O_CLOEXEC)
  if fd<0:return false
  defer:discard posix.close(fd)
  var st:Stat
  if fstat(fd,st)!=0 or not S_ISREG(st.st_mode) or st.st_uid!=getuid() or
      st.st_nlink!=1 or st.st_size<=44 or st.st_size>16*1024*1024:return false
  proc reader(offset,count:int):string =
    result = newString(count)
    if waveReadRaw(fd,addr result[0],csize_t(count),int64(offset))!=0:result.setLen(0)
  if not validWave(reader,int(st.st_size)):return false
  # Reject changes and replacements observed during validation; not a writer lock.
  var after,named: Stat
  if fstat(fd,after)!=0 or lstat(path.cstring,named)!=0:return false
  result = after.st_dev==st.st_dev and after.st_ino==st.st_ino and after.st_size==st.st_size and
    after.st_uid==st.st_uid and after.st_mode==st.st_mode and after.st_nlink==1 and
    after.st_mtim.tv_sec==st.st_mtim.tv_sec and after.st_mtim.tv_nsec==st.st_mtim.tv_nsec and
    after.st_ctim.tv_sec==st.st_ctim.tv_sec and after.st_ctim.tv_nsec==st.st_ctim.tv_nsec and
    named.st_dev==after.st_dev and named.st_ino==after.st_ino and
    named.st_ctim.tv_sec==after.st_ctim.tv_sec and named.st_ctim.tv_nsec==after.st_ctim.tv_nsec

proc audioSelfTest*():bool =
  let data="Audio\n  Sources:\n    * 32. alsa_input.usb-test [vol: 1.0]\n      41. alsa_input.pci-test [vol: 1.0]\n      42. alsa_output.pci-test.monitor [vol: 1.0]\n  Streams:\n      43. alsa_input.pci-not-source\nVideo\n"
  let found=parseSources(data)
  if found.len!=2 or found[0].id!="41" or found[1].id!="32":return false
  var wav="RIFF"
  proc put(value,width:int) =
    for i in 0..<width:wav.add(char((value shr (8*i)) and 255))
  put(40,4);wav.add("WAVEfmt ");put(16,4);put(1,2);put(1,2)
  put(16000,4);put(32000,4);put(2,2);put(16,2);wav.add("data");put(4,4);put(0,4)
  proc reader(offset,count:int):string=wav[offset..<offset+count]
  if not validWave(reader,wav.len):return false
  wav[24]=char(0)
  not validWave(reader,wav.len)
