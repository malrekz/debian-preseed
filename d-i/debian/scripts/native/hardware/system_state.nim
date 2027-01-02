## Fixed systemd D-Bus ABI. Read-only manager inventory is shared with the
## Intel worker; lifecycle and file mutations are used only by the separately
## confined policy owner. No shell, systemctl or client-provided unit names.
import std/[monotimes,os,posix,strutils,tables]
import transaction

type
  BusError = object
    name,message:cstring
    needFree:cint
  BusFailure* = object of TuningError
    busName*:string
  ManagerObj* = object
    bus:pointer
    deadline:int64
  Manager* = ref ManagerObj
  PolicyUnit* = enum ppd, autostart
  UnitState* = object
    load*,active*,file*:string
  FileAction* = enum enableUnit,disableUnit
  JobAction* = enum startUnit,stopUnit

const
  systemd = "org.freedesktop.systemd1"
  managerPath = "/org/freedesktop/systemd1"
  managerInterface = "org.freedesktop.systemd1.Manager"
  unitInterface = "org.freedesktop.systemd1.Unit"
  jobInterface = "org.freedesktop.systemd1.Job"
  jobPrefix = "/org/freedesktop/systemd1/job/"
  inactive* = ["inactive","failed","not-loaded"]
  masked* = ["masked","masked-runtime"]
  absent = ["org.freedesktop.systemd1.NoSuchUnit","org.freedesktop.DBus.Error.UnknownObject",
    "org.freedesktop.systemd1.NoSuchUnitFile","org.freedesktop.DBus.Error.FileNotFound"]
  transient = ["org.freedesktop.DBus.Error.NoReply","org.freedesktop.DBus.Error.Timeout",
    "org.freedesktop.DBus.Error.Disconnected","org.freedesktop.DBus.Error.ServiceUnknown"]
  powerManagers* = ["power-profiles-daemon.service","tlp.service","tlp-pd.service","tuned.service",
    "tuned-ppd.service","auto-cpufreq.service","cpufrequtils.service","ondemand.service",
    "throttled.service","system76-power.service"]

{.push importc,cdecl,dynlib:"libsystemd.so.0".}
proc sd_bus_open_system(bus:ptr pointer):cint
proc sd_bus_set_method_call_timeout(bus:pointer; timeout:uint64):cint
proc sd_bus_get_property_string(bus:pointer; dest,path,iface,key:cstring;
  error:ptr BusError; value:ptr cstring):cint
proc sd_bus_call_method(bus:pointer; dest,path,iface,member:cstring;
  error:ptr BusError; reply:ptr pointer; signature:cstring):cint {.varargs.}
proc sd_bus_message_read(reply:pointer; signature:cstring):cint {.varargs.}
proc sd_bus_error_free(error:ptr BusError):pointer
proc sd_bus_message_unref(reply:pointer):pointer
proc sd_bus_unref(bus:pointer):pointer
proc sd_uid_is_on_seat(uid:Uid; active:cint; seat:cstring):cint
{.pop.}
proc cfree(value:pointer) {.importc:"free",header:"<stdlib.h>".}

proc `=copy`*(dest: var ManagerObj; src: ManagerObj)
  {.error: "systemd D-Bus managers are non-copyable".}
proc `=destroy`*(m: ManagerObj) {.raises: [].} =
  if m.bus != nil:
    discard sd_bus_unref(m.bus)

proc fail(message:string) {.noreturn.} = raise newException(TuningError,message)
proc nowMs():int64 = getMonoTime().ticks div 1_000_000

proc openManager*(milliseconds=40_000):Manager =
  if milliseconds notin 1..40_000: fail("invalid systemd deadline")
  # The root entrypoints own their process environment. Never consume a
  # caller-selected system bus for privileged policy or ownership queries.
  delEnv("DBUS_SYSTEM_BUS_ADDRESS")
  result=Manager(deadline:nowMs()+int64(milliseconds))
  if sd_bus_open_system(addr result.bus)<0 or result.bus==nil:
    if result.bus!=nil:
      discard sd_bus_unref(result.bus)
      result.bus=nil
    fail("system bus unavailable; no policy handover performed")

when defined(hardwareRegression):
  proc openFixtureManager*(address:string; milliseconds=40_000):Manager =
    ## Only compiled into the isolated regression executable. A production
    ## root owner never accepts a caller-selected system bus address.
    if not address.startsWith("unix:path=/root/hardware-bus-") or
        address.len>200 or '\0' in address or ',' in address or
        ';' in address or ".." in address or not address.endsWith("/bus"):
      fail("invalid private regression bus address")
    if milliseconds notin 1..40_000: fail("invalid systemd deadline")
    putEnv("DBUS_SYSTEM_BUS_ADDRESS",address)
    result=Manager(deadline:nowMs()+int64(milliseconds))
    try:
      if sd_bus_open_system(addr result.bus)<0 or result.bus==nil:
        if result.bus!=nil:
          discard sd_bus_unref(result.bus)
          result.bus=nil
        fail("private regression bus unavailable")
    finally: delEnv("DBUS_SYSTEM_BUS_ADDRESS")

proc close*(manager:Manager) =
  if manager!=nil and manager.bus!=nil:
    discard sd_bus_unref(manager.bus)
    manager.bus=nil

proc bound(manager:Manager) =
  if manager==nil or manager.bus==nil: fail("systemd manager is closed")
  let remaining=manager.deadline-nowMs()
  if remaining<=0: fail("systemd policy operation deadline expired")
  if sd_bus_set_method_call_timeout(manager.bus,uint64(min(remaining,2000'i64))*1000)<0:
    fail("could not bound systemd operation")

proc busFailure(error:BusError; operation:string) {.noreturn.} =
  var exc=newException(BusFailure,operation & ": " &
    (if error.message==nil: "systemd operation failed" else: $error.message))
  exc.busName=if error.name==nil: "unknown" else: $error.name
  raise exc

proc unitName*(unit:PolicyUnit):string =
  case unit
  of ppd: "power-profiles-daemon.service"
  of autostart: "hardware-tuning-autostart.service"

proc unitPath*(name:string):string =
  if name notin powerManagers and name!=unitName(autostart): fail("unit outside fixed allowlist")
  result=managerPath & "/unit/"
  for ch in name:
    if ch in {'A'..'Z','a'..'z','0'..'9'}: result.add(ch)
    else: result.add("_" & toHex(ord(ch),2).toLowerAscii())

proc property(manager:Manager; path,iface,key:string):string =
  manager.bound()
  var error:BusError
  var value:cstring
  defer:
    if value!=nil: cfree(cast[pointer](value))
    discard sd_bus_error_free(addr error)
  if sd_bus_get_property_string(manager.bus,systemd,path.cstring,iface.cstring,key.cstring,
      addr error,addr value)<0: busFailure(error,key)
  if value==nil: fail("empty systemd property")
  result = $value
  if result.len notin 1..128: fail("invalid systemd property size")

proc invokeMethod(manager:Manager; member:string; unit:PolicyUnit;
            signature=""; mode=""; runtime=false; expect=""):string =
  manager.bound()
  var error:BusError
  var reply:pointer
  defer:
    if reply!=nil: discard sd_bus_message_unref(reply)
    discard sd_bus_error_free(addr error)
  if unit!=autostart: fail("unit outside native mutation/query contract")
  let name=unitName(unit)
  var status:cint
  case signature
  of "":
    if member!="Reload": fail("invalid no-argument systemd method")
    status=sd_bus_call_method(manager.bus,systemd,managerPath,managerInterface,
      member.cstring,addr error,addr reply,"")
  of "s":
    if member notin ["LoadUnit","GetUnitFileState"]: fail("invalid systemd unit query")
    status=sd_bus_call_method(manager.bus,systemd,managerPath,managerInterface,
      member.cstring,addr error,addr reply,"s",name.cstring)
  of "ss":
    if member notin ["StartUnit","StopUnit"] or mode!="replace": fail("invalid systemd job method")
    status=sd_bus_call_method(manager.bus,systemd,managerPath,managerInterface,
      member.cstring,addr error,addr reply,"ss",name.cstring,"replace")
  of "asb":
    if member notin ["DisableUnitFiles"]: fail("invalid systemd file method")
    status=sd_bus_call_method(manager.bus,systemd,managerPath,managerInterface,
      member.cstring,addr error,addr reply,"asb",csize_t(1),name.cstring,(if runtime: 1.cint else: 0.cint))
  of "asbb":
    if member notin ["EnableUnitFiles"]: fail("invalid systemd file method")
    status=sd_bus_call_method(manager.bus,systemd,managerPath,managerInterface,
      member.cstring,addr error,addr reply,"asbb",csize_t(1),name.cstring,(if runtime: 1.cint else: 0.cint),0.cint)
  else: fail("unapproved systemd signature")
  if status<0: busFailure(error,member)
  if expect.len!=0:
    var value:cstring
    if reply==nil or sd_bus_message_read(reply,expect.cstring,addr value)<=0 or value==nil:
      fail("invalid systemd reply: " & member)
    result = $value
    if result.len notin 1..512: fail("invalid systemd reply length")

proc state*(manager:Manager; unit:PolicyUnit):UnitState =
  let path=unitPath(unitName(unit))
  try:
    if manager.invokeMethod("LoadUnit",unit,"s",expect="o")!=path:
      fail("unexpected systemd unit path")
  except BusFailure as exc:
    if exc.busName in absent: return UnitState(load:"not-found",active:"inactive",file:"not-found")
    raise
  result.load=manager.property(path,unitInterface,"LoadState")
  result.active=manager.property(path,unitInterface,"ActiveState")
  if result.load=="not-found" and result.active in inactive:
    result.file="not-found"
    return
  if result.load notin ["loaded","masked"]: fail("unit cannot be safely managed")
  result.file=manager.invokeMethod("GetUnitFileState",unit,"s",expect="s")
  if result.active notin ["active","inactive","failed","activating","deactivating","reloading",
      "refreshing","maintenance"] or result.file notin ["enabled","enabled-runtime","disabled",
      "masked","masked-runtime","static","indirect","linked","linked-runtime","alias","generated","transient"]:
    fail("unrecognized systemd unit state")

proc files*(manager:Manager; action:FileAction; unit:PolicyUnit; runtime=false) =
  let member=case action
    of enableUnit: "EnableUnitFiles"
    of disableUnit: "DisableUnitFiles"
  discard manager.invokeMethod(member,unit,if action==enableUnit: "asbb" else: "asb",
    runtime=runtime)
  discard manager.invokeMethod("Reload",unit)

proc validJob(path:string):bool =
  if not path.startsWith(jobPrefix) or path.len notin (jobPrefix.len+1)..(jobPrefix.len+10): return false
  for i in jobPrefix.len..<path.len:
    if path[i] notin {'0'..'9'}: return false
  true

proc cancel(manager:Manager; path:string) =
  if not validJob(path): fail("invalid job path")
  manager.bound()
  var error:BusError
  var reply:pointer
  defer:
    if reply!=nil: discard sd_bus_message_unref(reply)
    discard sd_bus_error_free(addr error)
  if sd_bus_call_method(manager.bus,systemd,path.cstring,jobInterface,"Cancel",
      addr error,addr reply,"")<0: busFailure(error,"Cancel")

proc job*(manager:Manager; action:JobAction; unit:PolicyUnit) =
  let member=if action==startUnit: "StartUnit" else: "StopUnit"
  let path=manager.invokeMethod(member,unit,"ss","replace",expect="o")
  if not validJob(path): fail("invalid systemd job reply")
  let expires=min(manager.deadline-2000,nowMs()+20_000)
  var backoff=10'i64
  try:
    while true:
      try:
        if manager.property(path,jobInterface,"State") notin ["waiting","running"]:
          fail("unexpected systemd job state")
      except BusFailure as exc:
        if exc.busName notin absent: raise
        let actual=manager.property(unitPath(unitName(unit)),unitInterface,"ActiveState")
        if (action==startUnit and actual=="active") or
            (action==stopUnit and actual in inactive): return
        fail("systemd job did not reach required state")
      if nowMs()>=expires: fail("systemd job timeout")
      let delay=min(backoff,max(0'i64,expires-nowMs()))
      if delay>0:sleep(int(delay))
      backoff=if backoff<20:20'i64 else:50'i64
  except CatchableError:
    let previous=manager.deadline
    manager.deadline=max(previous,nowMs()+1000)
    try: manager.cancel(path)
    except CatchableError: discard
    finally: manager.deadline=previous
    raise

proc stopping*(manager:Manager):bool =
  manager.property(managerPath,managerInterface,"SystemState")=="stopping"

proc observeOwners*(manager:Manager):Table[string,string] =
  for unit in powerManagers:
    var backoff=50
    while true:
      try:
        let value=manager.property(unitPath(unit),unitInterface,"ActiveState")
        if value.len notin 1..32: fail("invalid CPU policy state")
        for ch in value:
          if ch notin {'a'..'z','-'}: fail("invalid CPU policy state")
        result[unit]=value
        break
      except BusFailure as exc:
        if exc.busName in ["org.freedesktop.DBus.Error.UnknownObject","org.freedesktop.systemd1.NoSuchUnit"]:
          result[unit]="not-loaded"
          break
        if exc.busName notin transient or nowMs()>=manager.deadline: raise
        sleep(int(max(0'i64,min(int64(backoff),manager.deadline-nowMs()))))
        backoff=min(backoff*2,500)

proc activeSeat*(uid:uint32):bool =
  # SSH/lingering alone cannot acquire machine-wide tuning on a desktop.
  uid>=1000 and sd_uid_is_on_seat(Uid(uid),1,"seat0")>0
