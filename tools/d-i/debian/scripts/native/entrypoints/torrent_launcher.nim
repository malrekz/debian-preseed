## Fixed public alias and manager-owned dedicated torrent session.
when not defined(linux) or not defined(amd64):
  {.error: "unsupported native torrent launcher target".}
import std/[os,posix]
import native_supervisor, native_process, native_session_account
try:
  let args=commandLineParams()
  if args == @["--installer-self-test"]:quit(if torrentLauncherSelfTest():0 else:1)
  if getuid()==0 or getuid()!=geteuid():quit(1)
  requireTorrentConfinement()
  if args.len>0 and args[0]=="--broker-session":
    if args.len!=5 or args[1]!="3" or args[2]!="4" or args[4]!="7":quit(1)
    quit(superviseBrokerTorrent(3.cint,4.cint,7.cint,args[3]))
  if args.len>0 and args[0]=="--managed-session":
    quit(superviseDedicatedTorrent(args))
  execInherited(torrentAlias(args))
except CatchableError:
  stderr.writeLine("native torrent launch admission failed")
  quit(1)
