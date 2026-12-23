# Private setup regression entrypoint, never installed or staged by the installer.
import std/[json, strutils, tables]

proc testTable(node:JsonNode):Table[string,string] =
  require(node.kind==JObject,"fixture mapping expected")
  for key,value in node.pairs:
    require(value.kind==JString,"fixture string expected")
    result[key]=value.getStr()

proc testPath(node:JsonNode,root:string):string =
  result=node.getStr()
  require(result.startsWith(root & "/") and result.parentDir==root and
    result.extractFilename notin [".",".."],"fixture path outside private directory")

proc fixtureMain():int =
  require(paramCount()==1,"fixture directory required")
  let root=paramStr(1)
  require(root==getCurrentDir() and root.startsWith("/"),"fixture directory mismatch")
  let input=stdin.readLine()
  require(input.len<=65536,"fixture input too large")
  let request=parseJson(input)
  let args=request["args"]
  var answer=newJNull()
  try:
    case request["operation"].getStr()
    of "sizes":
      let cfg=testTable(args[0])
      let sizes=setupLogicalSizes(cfg,unsigned(args[1].getStr()))
      let limit=setupBackingCeiling(sizes.disk shr 20,unsigned(args[2].getStr()),
        unsigned(args[3].getStr()),cfg.u("ZRAM_WRITEBACK_LIMIT_PCT"),args[4].getBool())
      answer = %* {"disk": $(sizes.disk shr 20), "memory": $(sizes.memory shr 20), "limit": $limit}
    of "owner":
      verifyOwnerFields(testTable(args[0]),args[1].getStr(),args[2].getStr(),
        unsigned(args[3].getStr()),testTable(args[4]))
      answer = %true
    of "blank":
      answer = %setupProbeBlank(cint(args[0].getInt()),args[1].getStr(),args[2].getStr())
    of "publish":
      let path=testPath(args[0],root)
      let value=args[1].getStr()
      require(value.len in 1..16384 and '\0' notin value,"invalid fixture marker")
      answer = %(safeParent(path) and setupPublish(path.cstring,value.cstring,csize_t(value.len))==0)
    of "capture":
      # Closed fixture scenarios only. No caller-supplied executable or
      # command string is ever accepted by this test entrypoint.
      let scenario=args[0].getStr()
      let command=case scenario
        of "exit17": "raise SystemExit(17)"
        of "signal": "import os,signal;os.kill(os.getpid(),signal.SIGTERM)"
        of "streams": "import os;os.write(2,b'e'*60000);os.write(1,b'o'*60000)"
        of "oversized": "import os;os.write(2,b'e'*70000)"
        of "timeout": "import time;time.sleep(30)"
        of "inherited": "import os,time;p=os.fork();os._exit(0) if p else time.sleep(30)"
        else: raise newException(ValueError,"unsupported fixture child")
      let argv=allocCStringArray(@["/usr/bin/python3","-I","-c",command])
      defer: deallocCStringArray(argv)
      var outbuf=newString(65536)
      var errbuf=newString(65536)
      let timeout = if scenario in ["timeout","inherited"]: 200.cint else: 2000.cint
      let status=setupChild(argv,-1,timeout,
        cast[cstring](addr outbuf[0]),cint(outbuf.len),cast[cstring](addr errbuf[0]),cint(errbuf.len))
      answer = %* {"status": status, "stdout": $cast[cstring](addr outbuf[0]),
                  "stderr": $cast[cstring](addr errbuf[0])}
    of "lock":
      let lockPath=testPath(args[0],root)
      let fd=setupLock(lockPath.cstring)
      answer = %(fd>=0)
      if fd>=0:discard posix.close(fd)
    else:
      raise newException(ValueError,"unsupported fixture operation")
    stdout.writeLine($(%* {"value": answer}))
    return 0
  except CatchableError as err:
    stdout.writeLine($(%* {"error": safeLogMessage(err.msg)}))
    return 0

quit(fixtureMain())
