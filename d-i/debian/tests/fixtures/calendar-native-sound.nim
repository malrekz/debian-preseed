## Owned fixture child, no real sound, user runtime, service or session bus.
import std/[os,options]
import posix
import ../../scripts/native/core/deadlines
import ../../scripts/native/calendar/[private_worker,sound_owner,sound_main,schedule_wake]

if paramCount()==2 and paramStr(1)=="--private-worker" and paramStr(2)=="local-sound":
  var channel=adoptWorkerChannel()
  doAssert channel.receive(deadlineAfter(2000),limit=64)==SoundPermit
  channel.close()
  sleep(80)
  quit(0)

doAssert soundMain(@["--wrong-role"])==64
if paramCount()!=2 or getuid()==0 or getuid()!=geteuid():quit(1)
let binary=paramStr(1)
let root=paramStr(2)
if not binary.isAbsolute or not root.isAbsolute or root.lastPathPart!="fixture-sound":quit(1)
var sound:SoundOwner
doAssert sound.descriptor()<0
doAssert sound.deadline().isNone
doAssert sound.offer(binary,root,root,-1)==soundPlaying
doAssert sound.offer(binary,root,root,-1)==soundCoalesced
doAssert sound.descriptor()>=0 and sound.deadline().isSome
var cancel:array[2,cint]
doAssert pipe(cancel)==0
defer:
  discard posix.close(cancel[0])
  discard posix.close(cancel[1])
var wake=openScheduleWake()
wake.arm(none(int64))
doAssert childWake in wake.wait(-1,cancel[0],sound.descriptor())
doAssert sound.retire(soundCompleted)==soundCompleted
doAssert sound.deadline().isNone
doAssert sound.offer(binary,root,root,-1)==soundPlaying
doAssert sound.retire(soundStopped)==soundStopped
