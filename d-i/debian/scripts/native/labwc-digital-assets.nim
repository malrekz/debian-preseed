# Native Digital Assets navigation. The existing worker independently
# validates operands and retains conversion/authorization responsibility.
import std/[algorithm,os,posix,sets,strutils,unicode]
import desktop_picker_runtime
const
  picker="__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-fuzzel"
  worker="__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-digital-assets-action"
  runtimeBase="__INSTALLER_PATH_DIR_RUN_USER__"
  categories=["docx","pdf","image"]
  categoryRows=["DOCX Actions","PDF Actions","Image Actions"]
  back="← Back"
type Route=object
  category,action,selector,label,prompt:string

{.emit: """
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <errno.h>
static int asset_list(const char *prefix,const char *data,size_t size,char *out,size_t cap) {
    size_t n=strlen(prefix);
    if(n+7>cap)return -1;
    memcpy(out,prefix,n);memcpy(out+n,"XXXXXX",7);
    int fd=mkostemp(out,O_CLOEXEC);
    if(fd<0)return -1;
    int rc=-1;
    size_t sent=0;
    if(fchmod(fd,0600))goto done;
    while(sent<size){
        ssize_t w=write(fd,data+sent,size-sent);
        if(w<0&&errno==EINTR)continue;
        if(w<=0)goto done;
        sent+=(size_t)w;
    }
    rc=0;
done:
    if(close(fd))rc=-1;
    if(rc)unlink(out);
    return rc;
}
""".}
proc privateList(prefix,data:cstring;size:csize_t;output:pointer;cap:csize_t):cint {.importc:"asset_list",nodecl.}
proc closeRange(first,last:cuint;flags:cint):cint {.importc:"close_range",header:"<unistd.h>".}
proc invalid() {.noreturn.}=raise newException(ValueError,"invalid Digital Assets catalog or selection")

proc safeText(value:string):bool =
  if value.len==0 or value.len>4096 or validateUtf8(value) != -1:return false
  for r in value.runes:
    if dpControl(r) or int(r) in [0x2028,0x2029]:return false
  true

proc parseCatalog(data:string):seq[Route] =
  if data.len==0 or data.len>131072 or validateUtf8(data) != -1:invalid()
  var seen=initHashSet[string]()
  var labels=initHashSet[(string,string)]()
  var lines=data.splitLines()
  if lines.len>0 and lines[^1].len==0:lines.setLen(lines.len-1)
  for line in lines:
    let fields=line.split('\t')
    if fields.len!=5 or fields[0] notin categories or
       not dpRegex("^[a-z0-9]+(?:-[a-z0-9]+)*$",fields[1]) or
       fields[2] notin ["docx","pdf","image","markdown","pdf-list","image-list"] or
       not safeText(fields[3]) or not safeText(fields[4]) or fields[3]==back or
       fields[1] in seen or (fields[0],fields[3]) in labels or result.len>=128:invalid()
    seen.incl(fields[1]);labels.incl((fields[0],fields[3]))
    result.add(Route(category:fields[0],action:fields[1],selector:fields[2],
                     label:fields[3],prompt:fields[4]))
  if result.len==0:invalid()

proc choose(rows:seq[string];prompt:string):string =
  if rows.len==0:return ""
  let answer=dpRun(@[picker,"menu","--dmenu","--prompt",prompt],
                   input=rows.join("\n") & "\n",inputMode=1,timeout=120000,limit=8192)
  if answer.status==1:return ""
  if answer.status!=0:quit(answer.status)
  result=answer.output
  if result.endsWith("\n"):result.setLen(result.len-1)
  if result notin rows:invalid()

proc suffixes(kind:string):seq[string] =
  case kind
  of "docx": @[".docx"]
  of "pdf": @[".pdf"]
  of "markdown": @[".markdown",".md",".mdown",".mkdn"]
  of "image": @[".avif",".bmp",".gif",".heic",".jpeg",".jpg",".png",".tif",".tiff",".webp"]
  else: invalid()

proc candidateFiles(home,kind:string):seq[string] =
  var m:DesktopMeta
  if not dpMeta(home,m) or (m[2] and 0o170000'u64)!=0o40000'u64 or
     m[3]!=uint64(getuid()) or (m[2] and 0o022'u64)!=0:invalid()
  let allowed=suffixes(kind)
  let deadline=dpNow()+3000000000'i64
  var found=initHashSet[string]()
  var visited=initHashSet[(uint64,uint64)]()
  var scanned,dirs:int
  for leaf in ["Downloads","Documents","Desktop"]:
    let root=home/leaf
    var rootMeta:DesktopMeta
    if not dpMeta(root,rootMeta) or (rootMeta[2] and 0o170000'u64)!=0o40000'u64 or rootMeta[3]!=uint64(getuid()):continue
    var stack = @[(root,0)]
    while stack.len>0 and found.len<400 and scanned<8000 and dirs<256 and dpNow()<deadline:
      if dpCancel()!=0:break
      let (directory,depth)=stack.pop()
      if not dpMeta(directory,m) or (m[2] and 0o170000'u64)!=0o40000'u64 or
         m[0]!=rootMeta[0] or (m[0],m[1]) in visited:continue
      visited.incl((m[0],m[1]));inc dirs
      try:
        for entry in walkDir(directory):
          let path = entry.path
          if scanned>=8000 or found.len>=400 or dpNow()>=deadline or dpCancel()!=0:break
          inc scanned
          if not safeText(path):continue
          var child:DesktopMeta
          if not dpMeta(path,child) or child[0]!=rootMeta[0]:continue
          let mode=child[2] and 0o170000'u64
          if mode==0o40000'u64 and depth<3 and stack.len+dirs<256:stack.add((path,depth+1))
          elif mode==0o100000'u64 and child[6]>0 and child[6]<=209715200'u64 and
               splitFile(path).ext.toLowerAscii() in allowed:found.incl(path)
      except OSError:discard
  for path in found:result.add(path)
  result.sort()

proc dispatch(route:Route;home,runtime:string):int =
  let multiple=route.selector.endsWith("-list")
  let kind=if multiple:route.selector[0..^6] else:route.selector
  let files=candidateFiles(home,kind)
  if files.len==0:
    discard choose(@["No " & kind.toUpperAscii() & " files detected in Downloads, Documents, or Desktop"],route.prompt)
    return 0
  var operand=""
  var temporary=""
  if multiple:
    var selected:seq[string]
    while true:
      let value=choose(@["Finish selection","Cancel"] & files,route.prompt)
      if value in ["","Cancel"]:return 0
      if value=="Finish selection":break
      if value notin selected:selected.add(value)
    if selected.len<2:
      stderr.writeLine("warning: select at least two files before finishing")
      return 0
    let content=selected.join("\n") & "\n"
    var path:array[4096,char]
    if privateList((runtime/"labwc-digital-assets-list.").cstring,content.cstring,
      csize_t(content.len),addr path[0],4096)!=0:invalid()
    temporary = $cast[cstring](addr path[0])
    operand=temporary
  else:
    operand=choose(files,route.prompt)
    if operand.len==0:return 0
  defer:
    if temporary.len>0:discard posix.unlink(temporary.cstring)
  let response=dpRun(@[worker,route.action,operand],inputMode=0,outputMode=0,limit=0,timeout=900000)
  if response.status in [3,75,125] or response.status>=128:return response.status
  if response.status!=0:stderr.writeLine("Digital Assets action failed: ",route.action," status=",response.status)
  0

proc selfTest():int =
  let valid=parseCatalog("pdf\tmerge-pdf\tpdf-list\tMerge PDFs\tSelect PDFs")
  if valid.len!=1 or valid[0].selector!="pdf-list":return 1
  for bad in ["pdf\tmerge-pdf\tbad\tMerge\tSelect",
              "pdf\tmerge-pdf\tpdf\t← Back\tSelect",
              "pdf\tmerge-pdf\tpdf\tMerge\tSelect\npdf\tmerge-pdf\tpdf\tOther\tSelect",
              "pdf\tbad;command\tpdf\tMerge\tSelect"]:
    var rejected=false
    try:discard parseCatalog(bad)
    except ValueError:rejected=true
    if not rejected:return 1
  0

proc main():int =
  if commandLineParams() == @["--installer-self-test"]:return selfTest()
  if paramCount()!=0 or getuid()==0 or geteuid()!=getuid():return 1
  let runtime=runtimeBase / $getuid()
  if getEnv("XDG_RUNTIME_DIR")!=runtime or not dpPrivateDir(runtime) or
     getEnv("WAYLAND_DISPLAY").len==0 or getEnv("XDG_SESSION_TYPE","wayland")!="wayland":return 1
  if not dpExecutable(picker) or not dpExecutable(worker):return 1
  if closeRange(3,high(cuint),0)!=0 or dpInit()!=0:return 125
  let home=dpHome()
  if home.len==0:return 1
  putEnv("LABWC_MENU_ACTION_WAIT","1")
  putEnv("LABWC_FUZZEL_MANAGED_ICONS","1")
  let response=dpRun(@[worker,"--menu-catalog"],timeout=15000,limit=131072)
  if response.status!=0:return response.status
  let routes=parseCatalog(response.output)
  while true:
    let row=choose(@categoryRows & @[back],"Digital Assets")
    if row in ["",back]:return 0
    let category=categories[categoryRows.find(row)]
    var labels:seq[string]
    for route in routes:
      if route.category==category:labels.add(route.label)
    labels.add(back)
    while true:
      let selection=choose(labels,row)
      if selection in ["",back]:break
      for route in routes:
        if route.category==category and route.label==selection:
          let status=dispatch(route,home,runtime)
          if status!=0:return status
          break

try:quit(main())
except CatchableError:
  stderr.writeLine("Digital Assets menu failed")
  quit(1)
