## Native model viewer; preserves the existing field and JSON output contract.
import std/[algorithm,json,os,strutils,tables]
import ai_gguf

proc fallback(s:string):string =
  if s.len==0:"not embedded" else:s
proc terminalText(s:string):string =
  for ch in s:
    if ord(ch)<32 and ch notin {'\t','\n'} or ord(ch)==127:result.add('?')
    else:result.add(ch)
proc prettyBytes(n:uint64):string =
  if n<1024:return $n & " B"
  var unit="KiB"
  var size=float64(n)/1024
  for name in ["MiB","GiB"]:
    if size<1024:break
    size/=1024
    unit=name
  formatFloat(size,ffDecimal,2) & " " & unit
proc prettyCount(n:uint64):string =
  for (base,unit) in [(1000000000'u64,"B"),(1000000'u64,"M"),(1000'u64,"K")]:
    if n>=base:return formatFloat(float64(n)/float64(base),ffDecimal,3) & unit & " (" & $n & ")"
  $n
proc quantization(info:GgufInfo):string =
  var rows:seq[(string,int)]
  for kind,count in info.tensorTypes:rows.add((kind,count))
  rows.sort(proc(a,b:(string,int)):int =
    result=cmp(b[1],a[1])
    if result==0:result=cmp(a[0],b[0]))
  var labels:seq[string]
  for row in rows:labels.add(row[0] & " (" & $row[1] & " tensors)")
  if labels.len==0:"unknown" else:labels.join(", ")
proc render(info:GgufInfo; field:string):string =
  let context=if info.contextLength>0: $info.contextLength else:"not embedded"
  let size=prettyBytes(info.sizeBytes) & " (" & $info.sizeBytes & " bytes)"
  case field
  of "license":result=fallback(info.licenseText)
  of "architecture":result=fallback(info.architecture)
  of "parameter-count":result=prettyCount(info.parameterCount)
  of "quantization":result=quantization(info)
  of "size":result=size
  of "context-length":result=context
  of "location":result=info.path
  of "json":
    var types=newJObject()
    for name,count in info.tensorTypes:types[name]= %count
    result = $(%*{"path":info.path,"size_bytes":int64(info.sizeBytes),"version":info.version,
      "tensor_count":int64(info.tensorCount),"metadata_count":int64(info.metadataCount),
      "parameter_count":int64(info.parameterCount),"tensor_types":types,
      "architecture":(if info.architecture.len>0: %info.architecture else:newJNull()),
      "context_length":(if info.contextLength>0: %info.contextLength else:newJNull()),
      "license":(if info.licenseText.len>0: %info.licenseText else:newJNull()),"metadata":info.metadata})
    return
  of "details":
    var lines= @["Path: " & info.path,"Size: " & size,"GGUF version: " & $info.version,
      "Metadata entries: " & $info.metadataCount,"Tensors: " & $info.tensorCount,
      "Parameters: " & prettyCount(info.parameterCount),"Architecture: " & fallback(info.architecture),
      "Context length: " & context,"Quantization: " & quantization(info),
      "GGUF file type: " & (if info.metadata.hasKey("general.file_type"): $info.metadata["general.file_type"] else:"not embedded"),
      "License: " & fallback(info.licenseText)]
    for (name,key) in [("Name","general.name"),("Author","general.author"),("Description","general.description")]:
      if info.textValue(key).len>0:lines.add(name & ": " & info.textValue(key))
    result=lines.join("\n")
  else:raise newException(ValueError,"unsupported model field")
  result=terminalText(result)
proc main():int =
  let args=commandLineParams()
  if args == @["--installer-self-test"]:return (if ggufSelfTest():0 else:1)
  var field="details"
  var path:string
  if args.len==1 and not args[0].startsWith("-"):path=args[0]
  elif args.len==3 and args[0]=="--field":field=args[1];path=args[2]
  elif args.len==2 and args[0].startsWith("--field="):field=args[0][8..^1];path=args[1]
  else:return 64
  if field notin ["details","license","architecture","parameter-count","quantization","size","context-length","location","json"]:return 64
  echo render(inspectGguf(path,true),field)
  0
try:quit(main())
except CatchableError:
  stderr.writeLine("labwc-ai-model-info: model inspection rejected")
  quit(1)
