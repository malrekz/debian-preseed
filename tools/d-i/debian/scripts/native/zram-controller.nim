# Standalone ZRAM runtime controller. Link the policy core directly; no
# interpreter, dynamic plugin or device setup authority in the daemon.
import zram_config as policy
include zram_core
include zram_maintenance

type Schedule = object
  state, tuning: cint
  lastPass, lastEmergency, normalSince, candidateSince: float64

# A deferred pass did not perform maintenance. Keep its retry admission
# separate from the durable successful-pass cooldown and pressure hysteresis.
type DeferredMaintenance = object
  state: cint
  untilTime: float64

proc blocked(retry: DeferredMaintenance, state: cint, now: float64): bool =
  state <= retry.state and now < retry.untilTime

proc deferMaintenance(retry: var DeferredMaintenance, state: cint, now, seconds: float64) =
  retry = DeferredMaintenance(state: state, untilTime: now + max(1.0, seconds))

proc newSchedule(): Schedule =
  Schedule(state: 0, tuning: 0, lastPass: -1, lastEmergency: -1,
           normalSince: -1, candidateSince: -1)

# Daemon pressure sampling is not a client operation.
when not defined(zramClient):
  proc boundedInt(cfg: policy.ZramConfig, key: string, maximum = 86400'u64): cint =
    let value = policy.u(cfg, key)
    if value > maximum: raise newException(ValueError, "native bound: " & key)
    cint(value)

  proc gate(cfg: policy.ZramConfig, key: string): cint =
    cint(policy.enabled(cfg, key))

  type PressureObservation = object
    state, decision, sampleStatus, availablePercent, reasons, workingMask: cint
    delay: float64

  proc sample(cfg: policy.ZramConfig, scheduler: var Schedule): PressureObservation =
    let procRoot = cfg["ZRAM_PROCFS_ROOT"]
    let now = float64(monoMs()) / 1000.0
    let cpu = gate(cfg, "ZRAM_CPU_PSI_ENABLE")
    let io = gate(cfg, "ZRAM_IO_PSI_ENABLE")
    var values: array[8, int64]
    let readStatus = zram_native_pressure_set(procRoot.cstring, cpu, io,
        addr values[0], addr values[1], addr values[2], addr values[3],
        addr values[4], addr values[5], addr values[6], addr values[7])
    var pct, reasons: cint
    var state = 4.cint
    if readStatus == 0:
      state = zram_native_classify_pressure(values[0], values[1], values[2], values[3],
          values[4], values[5], values[6], values[7],
          boundedInt(cfg, "ZRAM_PRESSURE_MEM_AVAILABLE_PCT", 100),
          boundedInt(cfg, "ZRAM_EMERGENCY_MEM_AVAILABLE_PCT", 100),
          policy.u(cfg, "ZRAM_PRESSURE_SOME_AVG10_THRESHOLD_UNITS"),
          policy.u(cfg, "ZRAM_PRESSURE_FULL_AVG10_THRESHOLD_UNITS"),
          policy.u(cfg, "ZRAM_EMERGENCY_SOME_AVG10_THRESHOLD_UNITS"),
          policy.u(cfg, "ZRAM_EMERGENCY_FULL_AVG10_THRESHOLD_UNITS"),
          policy.u(cfg, "ZRAM_MIN_FREE_MEMORY_BYTES"),
          policy.u(cfg, "ZRAM_CPU_PSI_SOME_AVG10_THRESHOLD_UNITS"),
          policy.u(cfg, "ZRAM_CPU_PSI_FULL_AVG10_THRESHOLD_UNITS"),
          policy.u(cfg, "ZRAM_IO_PSI_SOME_AVG10_THRESHOLD_UNITS"),
          policy.u(cfg, "ZRAM_IO_PSI_FULL_AVG10_THRESHOLD_UNITS"),
          cpu, io, addr pct, addr reasons)
    if state < 0: raise newException(ValueError, "pressure classifier rejected policy")
    let vmstat = procRoot / "vmstat"
    let working = zram_native_working_set(vmstat.cstring, now,
        boundedInt(cfg, "ZRAM_WORKING_SET_REFAULT_SUPPRESS_PERCENT", 100),
        boundedInt(cfg, "ZRAM_WORKING_SET_ACTIVATE_SUPPRESS_PERCENT", 100),
        boundedInt(cfg, "ZRAM_DAEMON_MIN_DWELL_SEC"))
    var delay = -1.0
    let decision = zram_native_observe(state, scheduler.tuning, now,
        scheduler.lastPass, scheduler.lastEmergency,
        boundedInt(cfg, "ZRAM_DAEMON_PRESSURE_COOLDOWN_SEC"),
        boundedInt(cfg, "ZRAM_DAEMON_EMERGENCY_COOLDOWN_SEC"),
        boundedInt(cfg, "ZRAM_DAEMON_RECOVERY_HYSTERESIS_SEC"),
        boundedInt(cfg, "ZRAM_DAEMON_ENTRY_DWELL_SEC"),
        boundedInt(cfg, "ZRAM_DAEMON_MIN_DWELL_SEC"),
        boundedInt(cfg, "ZRAM_DAEMON_JITTER_PERCENT", 100),
        addr scheduler.state, addr scheduler.normalSince,
        addr scheduler.candidateSince, addr delay)
    if decision < 0: raise newException(ValueError, "scheduler rejected policy")
    PressureObservation(state: state, decision: decision, sampleStatus: readStatus,
        availablePercent: (if readStatus == 0: pct else: -1.cint),
        reasons: reasons, workingMask: working, delay: delay)

proc selfTest() =
  runtimeMaintenanceSelfTest()
  var retry: DeferredMaintenance
  deferMaintenance(retry, 1, 100.0, 5.0)
  if not retry.blocked(1, 101.0) or retry.blocked(2, 101.0) or
      retry.blocked(1, 105.0):
    raise newException(ValueError, "deferred maintenance admission self-test")
  deferMaintenance(retry, 2, 105.0, 0.0)
  if not retry.blocked(1, 105.5) or not retry.blocked(2, 105.5) or
      retry.blocked(2, 106.0):
    raise newException(ValueError, "deferred emergency admission self-test")
  var state, pct, reasons: cint
  state = zram_native_classify_pressure(4, 100, 0, 0, -1, -1, -1, -1,
      12, 6, 500000, 300000, 8000000, 1500000, 0, 200000, 100000,
      10000000, 2000000, 0, 0, addr pct, addr reasons)
  if state != 2 or pct != 4: raise newException(ValueError, "classifier self-test")
  var schedule = newSchedule()
  var delay: float64
  let first = zram_native_observe(2, 0, 100.0, -1.0, -1.0,
      120, 30, 180, 3, 5, 0, addr schedule.state, addr schedule.normalSince,
      addr schedule.candidateSince, addr delay)
  if (first and 1) != 0 or delay != 3.0:
    raise newException(ValueError, "entry-dwell self-test")
  let second = zram_native_observe(2, 2, 103.0, -1.0, -1.0,
      120, 30, 180, 3, 5, 0, addr schedule.state, addr schedule.normalSince,
      addr schedule.candidateSince, addr delay)
  if (second and 1) == 0: raise newException(ValueError, "scheduler self-test")
  if recompressPages(2, 0, 15, 512, 256, 200, 0, 128, 200, 128, 64) != 64:
    raise newException(ValueError, "recompression self-test")

include zram_owner

when not defined(zramClient):
  proc main(): int =
    try:
      if paramCount() == 1 and paramStr(1) == "--installer-self-test":
        selfTest()
        ownerSelfTest()
        return 0
      if paramCount() == 3 and paramStr(1) == "--config":
        let cfg=policy.loadPolicy(paramStr(2))
        let action=paramStr(3)
        if action notin ["daemon","validate-runtime"]: return 64
        # Apply the same gate to systemd preflight and daemon admission,
        # before either acquires a lifecycle lock or inspects kernel state.
        if not renabled(cfg,"ZRAM_DAEMON_ENABLED") or not renabled(cfg,"ZRAM_PRESSURE_ENABLED"): return 0
        let defaultsPath=getEnv("ZRAM_DEFAULT_PATH",paramStr(2).parentDir / "setup.conf")
        if not policy.setupEnabled(defaultsPath): return 0
        if action=="daemon": return ownerRun(cfg)
        ownerRequire(safeStateParent(cfg["ZRAM_LOCK_FILE"]),"unsafe lock directory")
        let lock=ownerLock(cfg["ZRAM_LOCK_FILE"].cstring)
        ownerRequire(lock>=0,"singleton unavailable")
        defer: discard posix.close(lock)
        discard ownerValidate(cfg)
        return 0
      return 64
    except CatchableError as err:
      stderr.writeLine(err.msg)
      return 65

when defined(zramClient):
  include zram_client

when isMainModule:
  when defined(zramClient): quit(clientMain())
  else: quit(main())
