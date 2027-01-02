# Standalone controller owner: same lifecycle flock as setup, root-only
# bounded AF_UNIX protocol, signalfd, boot-bound checkpoint and direct policy.
# Small libc adapters are compiled in, never loaded through an interpreter.
{.emit: """
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/file.h>
#include <sys/signalfd.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <poll.h>
#include <signal.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <stddef.h>
#include <string.h>

static int zr_owned_lock(const char *path) {
    struct stat a,b;
    int fd = open(path, O_WRONLY|O_APPEND|O_CREAT|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    if (fstat(fd,&a) || !S_ISREG(a.st_mode) || a.st_uid || a.st_gid ||
        a.st_nlink != 1 || (a.st_mode & 07777) != 0600 ||
        flock(fd,LOCK_EX|LOCK_NB) || lstat(path,&b) || !S_ISREG(b.st_mode) ||
        a.st_dev != b.st_dev || a.st_ino != b.st_ino || b.st_uid || b.st_gid ||
        b.st_nlink != 1 || (b.st_mode & 07777) != 0600) {
        close(fd); return -1;
    }
    return fd;
}
""".}
when not defined(zramClient):
  {.emit: """
#include <string.h>
static dev_t zr_sock_dev;
static ino_t zr_sock_ino;
static void zr_unlink_socket(const char *path) {
    struct stat st;
    if (!lstat(path,&st) && S_ISSOCK(st.st_mode) && !st.st_uid && !st.st_gid &&
        st.st_dev == zr_sock_dev && st.st_ino == zr_sock_ino)
        (void)unlink(path);
}
static int zr_listen(const char *path) {
    struct sockaddr_un a;
    struct stat st;
    size_t n = strlen(path);
    if (!n || n >= sizeof(a.sun_path)) return -1;
    if (!lstat(path,&st)) {
        if (!S_ISSOCK(st.st_mode) || st.st_uid || st.st_gid ||
            (st.st_mode & 07777) != 0600 || unlink(path)) return -1;
    } else if (errno != ENOENT) return -1;
    int fd = socket(AF_UNIX,SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0);
    if (fd < 0) return -1;
    memset(&a,0,sizeof(a)); a.sun_family = AF_UNIX;
    memcpy(a.sun_path,path,n+1);
    mode_t old = umask(0077);
    int rc = bind(fd,(struct sockaddr *)&a,(socklen_t)(offsetof(struct sockaddr_un,sun_path)+n+1));
    umask(old);
    if (rc) { close(fd); return -1; }
    if (lstat(path,&st) || !S_ISSOCK(st.st_mode) || st.st_uid || st.st_gid) {
        close(fd); return -1;
    }
    zr_sock_dev = st.st_dev; zr_sock_ino = st.st_ino;
    if (chmod(path,0600) || listen(fd,8)) {
        close(fd); zr_unlink_socket(path); return -1;
    }
    return fd;
}
static int zr_accept_root(int fd) {
    int c = accept4(fd,NULL,NULL,SOCK_NONBLOCK|SOCK_CLOEXEC);
    if (c < 0) return -1;
    struct ucred cred;
    socklen_t len = sizeof(cred);
    if (getsockopt(c,SOL_SOCKET,SO_PEERCRED,&cred,&len) || len != sizeof(cred) ||
        cred.uid != 0) {
        close(c); return -1;
    }
    return c;
}
/* Prioritize the owner's shutdown/reload descriptor over a slow client.
 * The caller still enforces the original absolute I/O deadline. */
static int zr_wait_control(int fd, int signals, int write_ready, int timeout) {
    struct pollfd f[2] = {{fd, write_ready ? POLLOUT : POLLIN, 0},
                          {signals, POLLIN, 0}};
    int r = poll(f,2,timeout);
    if (r<0 && errno==EINTR) return 0;
    if (r<=0) return r;
    if (f[1].revents&POLLIN) return 2;
    if (f[1].revents&(POLLERR|POLLHUP|POLLNVAL)) return -1;
    return (f[0].revents&f[0].events) ? 1 : -1;
}
""".}
{.emit: """
static int zr_signal_fd(void) {
    sigset_t mask, previous;
    if (sigemptyset(&mask) || sigaddset(&mask,SIGTERM) || sigaddset(&mask,SIGINT) ||
        sigaddset(&mask,SIGHUP) || sigprocmask(SIG_BLOCK,&mask,&previous)) return -1;
    int fd = signalfd(-1,&mask,SFD_NONBLOCK|SFD_CLOEXEC);
    if (fd<0) {
        int error=errno;
        (void)sigprocmask(SIG_SETMASK,&previous,NULL);
        errno=error;
    }
    return fd;
}
static int zr_signals(int fd) {
    int result = 0;
    struct signalfd_siginfo info;
    for (int i=0;i<32;i++) {
        ssize_t n=read(fd,&info,sizeof(info));
        if (n<0 && errno==EINTR) continue;
        if (n<0 && (errno==EAGAIN || errno==EWOULDBLOCK)) break;
        if (n!=(ssize_t)sizeof(info)) return result|1;
        if (info.ssi_signo==SIGTERM || info.ssi_signo==SIGINT) result|=1;
        if (info.ssi_signo==SIGHUP) result|=2;
    }
    return result;
}
static int zr_wait_fd(int fd, int write_ready, int timeout) {
    struct pollfd f = {fd, write_ready ? POLLOUT : POLLIN, 0};
    int r=poll(&f,1,timeout);
    if (r<0 && errno==EINTR) return 0;
    if (r<=0) return r;
    return (f.revents & f.events) ? 1 : -1;
}
static ssize_t zr_send(int fd,const void *data,size_t size) {
    return send(fd,data,size,MSG_NOSIGNAL);
}
""".}
proc ownerLock(path: cstring): cint {.importc:"zr_owned_lock",nodecl.}
# Only the daemon binds, owns and accepts the control socket.
when not defined(zramClient):
  proc ownerListen(path: cstring): cint {.importc:"zr_listen",nodecl.}
  proc ownerUnlink(path: cstring) {.importc:"zr_unlink_socket",nodecl.}
  proc ownerAccept(fd: cint): cint {.importc:"zr_accept_root",nodecl.}
  proc ownerControlWait(fd,signals,writing,timeout: cint): cint {.importc:"zr_wait_control",nodecl.}

proc ownerSignalFd(): cint {.importc:"zr_signal_fd",nodecl.}
proc ownerSignals(fd: cint): cint {.importc:"zr_signals",nodecl.}
proc ownerWait(fd,writing,timeout: cint): cint {.importc:"zr_wait_fd",nodecl.}
proc ownerSend(fd: cint,data:pointer,size:csize_t): int {.importc:"zr_send",nodecl.}

when not defined(zramClient):
  var controllerSignal = -1.cint
  var controllerPendingSignals: cint
  proc controllerStop(): bool =
    if controllerSignal >= 0:
      controllerPendingSignals = controllerPendingSignals or ownerSignals(controllerSignal)
    (controllerPendingSignals and 1) != 0

proc ownerRequire(ok: bool, message: string) =
  if not ok: raise newException(ValueError,"zram controller: " & message)

when not defined(zramClient):
  proc readControl(fd: cint): string =
    let deadline = monoMs()+1000
    var buffer: array[4097, byte]
    var raw = newSeqOfCap[byte](256)
    while raw.len < buffer.len and not controllerStop():
      let left = deadline-monoMs()
      if left <= 0: return ""
      let ready = ownerControlWait(fd,controllerSignal,0,cint(left))
      if ready < 0: return ""
      if ready == 2:
        discard controllerStop()
        continue
      if ready == 0: continue
      let n = posix.read(fd,addr buffer[0],buffer.len-raw.len)
      if n < 0:
        if osLastError() in [OSErrorCode(EINTR),OSErrorCode(EAGAIN)]: continue
        return ""
      if n == 0: return ""
      let previous = raw.len
      raw.setLen(previous + n)
      copyMem(addr raw[previous], addr buffer[0], n)
      var newline = -1
      for i in previous..<raw.len:
        if raw[i] == byte('\n'):
          newline = i
          break
      if newline >= 0:
        if newline != raw.high or newline notin 1..4096: return ""
        result = newString(newline)
        for i in 0..<newline:
          let ch = char(raw[i])
          if ch notin {'a'..'z','A'..'Z','0'..'9','_','.','-',':','=',' '}: return ""
          result[i] = ch
        return
    result = ""

  proc writeControl(fd: cint, response: string): bool =
    let payload = response & "\n"
    if payload.len > 65536: return false
    let deadline = monoMs()+1000
    var offset = 0
    while offset < payload.len and not controllerStop():
      let left = deadline-monoMs()
      if left <= 0: return false
      let ready = ownerControlWait(fd,controllerSignal,1,cint(left))
      if ready < 0: return false
      if ready == 2:
        discard controllerStop()
        continue
      if ready == 0: continue
      let n = ownerSend(fd,unsafeAddr payload[offset],csize_t(payload.len-offset))
      if n < 0:
        if osLastError() in [OSErrorCode(EINTR),OSErrorCode(EAGAIN)]: continue
        return false
      if n == 0: return false
      offset += n
    offset == payload.len

proc ownerSwap(cfg: policy.ZramConfig): JsonNode =
  result = %*{"active":0}
  let source = readBounded(cfg["ZRAM_PROCFS_ROOT"] / "swaps",1048576)
  if source.reason != "ok": return
  var wanted: Stat
  if stat(cfg["ZRAM_SWAP_DEVICE"].cstring,wanted) != 0 or not S_ISBLK(wanted.st_mode): return
  for line in source.text.splitLines():
    let row = line.splitWhitespace()
    if row.len != 5: continue
    var item: Stat
    if stat(row[0].cstring,item) != 0 or not S_ISBLK(item.st_mode) or item.st_rdev != wanted.st_rdev: continue
    var size, used: uint64
    if not unsigned64(row[2],size) or not unsigned64(row[3],used): return
    try:
      result = %*{"active":1,"path":row[0],"type":row[1],"size_kib":size,"used_kib":used,"priority":parseInt(row[4])}
    except ValueError: discard
    return

proc ownerText(path: string): string =
  let data = readBounded(path,4096,false,secondaryReadback=path.extractFilename == "recomp_algorithm")
  if data.reason == "ok": data.text.strip() else: ""

proc ownerPrimary(cfg: policy.ZramConfig): string =
  let words = ownerText(cfg["ZRAM_SYSFS"] / "comp_algorithm").splitWhitespace()
  if words.len == 1 and not words[0].startsWith("["): return words[0]
  for word in words:
    if word.len > 2 and word.startsWith("[") and word.endsWith("]"):
      if result.len > 0: return ""
      result = word[1..^2]

proc ownerValidate(cfg: policy.ZramConfig): bool =
  ownerRequire(geteuid()==Uid(0),"root required")
  ownerRequire(cfg["ZRAM_SYSFS_ROOT"]=="/sys" and cfg["ZRAM_PROCFS_ROOT"]=="/proc" and
    cfg["ZRAM_DEBUGFS_ROOT"]=="/sys/kernel/debug" and cfg["ZRAM_RUNTIME_DIR"]=="/run/zram",
    "nonproduction roots")
  ownerRequire(safeStateParent(cfg["ZRAM_LOCK_FILE"]) and safeStateParent(cfg["ZRAM_CONTROL_SOCKET"]),
    "unsafe runtime path")
  let swap=ownerSwap(cfg)
  ownerRequire(ownerText(cfg["ZRAM_SYSFS"] / "initstate")=="1" and runtimeCapacity(cfg)>0 and
    nodeCount(swap,"active")==1,"swap is not initialized and active")
  ownerRequire(policy.swapPriorityMatches(parseInt(cfg["ZRAM_SWAP_PRIORITY"]),swap["priority"].getInt()),
    "active swap priority differs")
  ownerRequire(ownerPrimary(cfg)==cfg["ZRAM_COMPRESSION_ALGORITHM"],"active compressor differs")
  let attr = cfg["ZRAM_SYSFS"] / "backing_dev"
  var info: Stat
  if lstat(attr.cstring,info)!=0:
    # Setup deliberately permits RAM-only swap on a kernel without the
    # writeback ABI. Only actual absence is a supported capability fallback;
    # inaccessible, malformed or foreign attachments remain fatal.
    ownerRequire(osLastError()==OSErrorCode(ENOENT),"cannot inspect backing attribute")
    return false
  ownerRequire(S_ISREG(info.st_mode),"invalid backing attribute")
  if renabled(cfg,"ZRAM_WRITEBACK_ENABLED"):
    ownerRequire(runtimeBackingAttached(cfg),"backing identity or attachment differs")
    return true
  ownerRequire(ownerText(attr)=="none","unexpected backing attachment")
  false

when not defined(zramClient):
  const ownerStateNames = ["normal","elevated","critical","recovery","degraded"]

proc ownerState(name: string): cint =
  case name
  of "normal": 0
  of "elevated","pressure": 1
  of "critical","emergency": 2
  of "recovery": 3
  of "degraded": 4
  else: -1

when not defined(zramClient):
  proc ownerTimestamp(value: float64): string =
    if value < 0: "" else: formatFloat(value,ffDecimal,3)

  proc ownerCheckpoint(cfg: policy.ZramConfig, schedule: Schedule, operation: string) =
    let bootPath = cfg["ZRAM_PROCFS_ROOT"] / "sys/kernel/random/boot_id"
    let boot = readBootIdentity(bootPath)
    let path = cfg["ZRAM_RUNTIME_DIR"] / "controller.state"
    let data = "schema_version=1\nboot_id=" & boot & "\nstate=" & ownerStateNames[schedule.state] &
      "\ntuning_state=" & ownerStateNames[schedule.tuning] &
      "\nlast_pass_at=" & ownerTimestamp(schedule.lastPass) &
      "\nlast_emergency_pass_at=" & ownerTimestamp(schedule.lastEmergency) &
      "\nnormal_since=" & ownerTimestamp(schedule.normalSince) &
      "\ncandidate_since=" & ownerTimestamp(schedule.candidateSince) &
      "\nlast_idle_mark_generation=0\ncapability_generation=0\nlast_operation=" & operation &
      "\nlast_fault=\nrecovery_backoff_seconds=0\n"
    ownerRequire(zram_native_checkpoint_save(path.cstring,bootPath.cstring,data.cstring,runtimeNow()+0.001)==1,
      "checkpoint publication failed")

  proc ownerRestore(cfg: policy.ZramConfig): Schedule =
    result = newSchedule()
    var status: cint
    let boot = cfg["ZRAM_PROCFS_ROOT"] / "sys/kernel/random/boot_id"
    let path = cfg["ZRAM_RUNTIME_DIR"] / "controller.state"
    let text = zram_native_checkpoint_read(path.cstring,boot.cstring,runtimeNow(),addr status)
    if status == 1: return
    if status != 0 or text == nil:
      result.state = 3
      return
    var fields = initTable[string,string]()
    if not statePairs($text,fields): return
    result.state = ownerState(fields["state"])
    result.tuning = ownerState(fields["tuning_state"])
    template timestamp(key:string): float64 =
      block:
        let value = fields[key]
        if value.len == 0: -1.0 else: parseFloat(value)
    result.lastPass = timestamp("last_pass_at")
    result.lastEmergency = timestamp("last_emergency_pass_at")
    result.normalSince = timestamp("normal_since")
    result.candidateSince = timestamp("candidate_since")

proc ownerStatus(cfg: policy.ZramConfig): JsonNode =
  let root = cfg["ZRAM_SYSFS"]
  let swap = ownerSwap(cfg)
  let stats = statAttributes(root)
  var flags = newJObject()
  for (name,key) in [("writeback_enabled","ZRAM_WRITEBACK_ENABLED"),
      ("idle_writeback_enabled","ZRAM_IDLE_WRITEBACK_ENABLE"),("pressure_enabled","ZRAM_PRESSURE_ENABLED"),
      ("cold_tier_enabled","ZRAM_COLD_TIER_ENABLE"),("cold_tier_recompress_enabled","ZRAM_COLD_TIER_RECOMPRESS_ENABLE"),
      ("cold_tier_writeback_enabled","ZRAM_COLD_TIER_WRITEBACK_ENABLE"),("cold_tier_compact_enabled","ZRAM_COLD_TIER_COMPACT_ENABLE")]:
    flags[name] = %int(renabled(cfg,key))
  var features = newJObject()
  for leaf in ["backing_dev","writeback","recompress","recomp_algorithm","algorithm_params","compressed_writeback",
      "writeback_limit","writeback_limit_enable","writeback_batch_size"]:
    features[leaf] = %int(fileExists(root / leaf))
  features["block_state"] = %int(fileExists(cfg["ZRAM_BLOCK_STATE"]))
  var parsed = newJObject()
  var raw = newJObject()
  if stats.hasKey("fields"):
    raw = stats["raw"]
    for (leaf, labels) in [("mm_stat",@["orig_data_size","compr_data_size","mem_used_total","mem_limit","mem_used_max","same_pages","pages_compacted","huge_pages","huge_pages_since"]),
        ("io_stat",@["failed_reads","failed_writes","invalid_io","notify_free"]),
        ("bd_stat",@["bd_count","bd_reads","bd_writes"]),("debug_stat",@["version"])]:
      parsed[leaf] = newJObject()
      let row = stats["fields"][leaf]
      for i in 0..<min(row.len,labels.len):
        if row[i].kind == JString:
          var n:uint64
          if unsigned64(row[i].getStr(),n): parsed[leaf][labels[i]] = %n
  var info: Stat
  let exists = stat(cfg["ZRAM_SWAP_DEVICE"].cstring,info)==0 and S_ISBLK(info.st_mode)
  let active = runtimeActiveTiers(cfg)
  var secondary = newJObject()
  for i,name in active:
    if name.len>0: secondary[$(i+1)] = %name
  let io = runtimeIo(cfg,0,0)
  let backingVerified = runtimeBackingAttached(cfg)
  var media = (medium:0.cint,factor:0.cint)
  if backingVerified: media = runtimeMedia(cfg)
  var memoryLimit = 0'u64
  if parsed.hasKey("mm_stat"): memoryLimit = nodeCount(parsed["mm_stat"],"mem_limit")
  result = %*{"config":flags,"device":{"path":cfg["ZRAM_SWAP_DEVICE"],"name":cfg["ZRAM_SWAP_DEVICE_NAME"],
    "sysfs":root,"exists":int(exists),"initstate":ownerText(root/"initstate"),"disksize":readScalar(root/"disksize"),
    "mem_limit":memoryLimit,"active_swap":nodeCount(swap,"active")},
    "swap":swap,"backing":{"device":cfg["ZRAM_BACKING_DEVICE"],"raw_device":cfg["ZRAM_BACKING_RAW_DEVICE"],
      "identity_verified":int(backingVerified),"media_code":media.medium,"wear_factor_percent":media.factor},
    "features":features,"capabilities":{"backend":"native","compressors":{"active_primary":ownerPrimary(cfg),"active_secondary":secondary}},
    "debugfs":{"block_state_path":cfg["ZRAM_BLOCK_STATE"],"block_state_available":features["block_state"]},
    "algorithms":{"comp_algorithm":ownerText(root/"comp_algorithm"),"recomp_algorithm":ownerText(root/"recomp_algorithm")},
    "writeback":{"limit":readScalar(root/"writeback_limit"),"limit_enable":readScalar(root/"writeback_limit_enable"),
      "batch_size":readScalar(root/"writeback_batch_size"),"tuning":{"batch_size":io.batch,"io_throttle":io.throttled}},
    "raw":raw,"parsed":parsed}

proc metricNumber(value: int64): string =
  if value < 0: "unknown" else: $value

proc metricScalar(path: string): string =
  let sample = readBounded(path,128,false)
  var value: uint64
  if sample.reason != "ok" or not unsigned64(sample.text.strip(),value): return "unknown"
  $value

proc ownerMetrics(cfg: policy.ZramConfig, phase: string, last: RuntimePass): bool =
  let root = cfg["ZRAM_SYSFS"]
  let procRoot = cfg["ZRAM_PROCFS_ROOT"]
  let fill = runtimeFill(root)
  let budget = runtimeBudget(cfg)
  var path = cfg["ZRAM_METRICS_FILE"]
  if path.len==0: path=cfg["ZRAM_RUNTIME_DIR"] / (cfg["ZRAM_SWAP_DEVICE_NAME"] & ".metrics")
  let vm = readVmstat(procRoot / "vmstat")
  let mem = readBasic("meminfo",procRoot / "meminfo")
  let memoryPsi = readBasic("pressure",procRoot / "pressure" / "memory")
  let cpu = if renabled(cfg,"ZRAM_CPU_PSI_ENABLE"): readBasic("pressure",procRoot / "pressure" / "cpu")
            else: BasicPair(first: -1,second: -1,reason:"policy-disabled")
  let ioPsi = runtimeIoPressure(cfg)
  let io = runtimeIo(cfg,last.state,budget,ioPsi)
  let allocator = readAllocator(cfg["ZRAM_DEBUGFS_ROOT"] / "zsmalloc" / cfg["ZRAM_SWAP_DEVICE_NAME"] / "classes")
  let now = wallclock.getTime()
  var data = newStringOfCap(2048)
  data.add("phase=")
  data.add(phase)
  data.add('\n')
  template field(key, value: string) =
    data.add(key)
    data.add('=')
    data.add(value)
    data.add('\n')
  field("device",cfg["ZRAM_SWAP_DEVICE"])
  field("backing_device",cfg["ZRAM_BACKING_DEVICE"])
  field("captured_at_epoch",$wallclock.toUnix(now))
  field("captured_at_utc",wallclock.format(wallclock.utc(now),"yyyy-MM-dd'T'HH:mm:ss'Z'"))
  field("uptime_sec",$uint64(runtimeNow()))
  field("sysfs_path",root)
  field("block_state_path",cfg["ZRAM_BLOCK_STATE"])
  field("zram_fill_percent",metricNumber(int64(fillPercent(fill))))
  # Page counters describe the last maintenance sample, not a fresh scan.
  field("block_state_sampled",$int(last.scanSampled))
  field("block_state_stream_present",$int(fileExists(cfg["ZRAM_BLOCK_STATE"])))
  field("block_state_available",$last.scanAvailable)
  field("block_state_truncated",$last.scanTruncated)
  field("block_state_scanned_lines",$last.scanned)
  for key in PageMetric:
    field($key,if last.scanAvailable == 1: $last.scanStats[key] else: "unknown")
  for i, name in blockClasses:
    field("targeted_" & name & "_pages",$last.targeted[i])
    field("emitted_" & name & "_pages",$last.emitted[i])
    field(name & "_writeback_chunks",$last.chunks[i])
  field("targeted_specs_truncated",$int(last.specTruncated))
  field("targeted_specs_capped",$int(last.specCapped))
  field("mem_available_bytes",metricNumber(mem.first))
  field("mem_total_bytes",metricNumber(mem.second))
  field("psi_some_avg10_millionths",metricNumber(memoryPsi.first))
  field("psi_full_avg10_millionths",metricNumber(memoryPsi.second))
  field("cpu_psi_some_avg10_millionths",metricNumber(cpu.first))
  field("cpu_psi_full_avg10_millionths",metricNumber(cpu.second))
  field("io_psi_some_avg10_millionths",metricNumber(ioPsi.some))
  field("io_psi_full_avg10_millionths",metricNumber(ioPsi.full))
  field("io_psi_reason",ioPsi.reason)
  field("io_psi_state",ioPsi.state)
  field("writeback_batch_size_effective",$io.batch)
  field("writeback_batch_size_configured_max",cfg["ZRAM_WRITEBACK_BATCH_SIZE_MAX"])
  field("writeback_batch_size_actual",metricScalar(root/"writeback_batch_size"))
  field("writeback_pass_page_limit",$io.pass)
  field("writeback_limit_enabled",metricScalar(root/"writeback_limit_enable"))
  field("writeback_limit_remaining",metricScalar(root/"writeback_limit"))
  field("wear_budget_pages_remaining",$budget)
  field("recompression_requested_pages",$last.recompressed)
  field("writeback_requested_pages",$last.written)
  field("last_pass_reason",last.reason)
  field("zsmalloc_freeable_pages",if allocator.valid: $allocator.freeable else: "unknown")
  field("zsmalloc_total_pages",if allocator.valid: $allocator.total else: "unknown")
  field("zsmalloc_freeable_ratio_percent",if allocator.valid: $allocator.ratio else: "unknown")
  var vmValid = vm.reason == "ok"
  for fixedIndex in 0..<vmRequired.len:
    let key = vmRequired[fixedIndex]
    if not vm.counters.hasKey(key): vmValid = false
  field("vmstat_valid",$int(vmValid))
  field("vmstat_reason",if vmValid: "ok" elif vm.reason == "ok": "incomplete" else: vm.reason)
  for (label,key) in [("refault_anon","workingset_refault_anon"),
      ("refault_file","workingset_refault_file"),("activate_anon","workingset_activate_anon"),
      ("activate_file","workingset_activate_file"),("allocstall","allocstall"),
      ("compaction_stall","compaction_stall"),("pswpin","pswpin"),("pswpout","pswpout")]:
    field(label,if vm.counters.hasKey(key): $vm.counters[key] else: "unknown")
  let bd = readBounded(root/"bd_stat",maxAttr,false)
  let counters = if bd.reason == "ok": firstLine(bd.text).splitWhitespace() else: @[]
  for i,key in ["bd_pages","bd_reads","bd_writes"]:
    var value: uint64
    field(key,if counters.len == 3 and unsigned64(counters[i],value): $value else: "unknown")
  atomicPrivateState(path,data)

type OwnerRequest = object
  kind: string
  state: cint
  spec: string

proc ownerRequest(input: string, maximum: int): OwnerRequest =
  result.state = -1
  if input in ["wake","maintenance","apply","status","metrics"]:
    result.kind = input
  elif input.startsWith("maintenance --state="):
    let value = input[20..^1]
    if value in ["normal","pressure","emergency"]:
      result.kind = "maintenance"
      result.state = ownerState(value)
  elif input.startsWith("writeback-spec "):
    let spec = input[15..^1].splitWhitespace().join(" ")
    if spec.len <= maximum and nativePageSpec(spec):
      result.kind = "writeback-spec"
      result.spec = spec

when not defined(zramClient):
  proc ownerRun(cfg: policy.ZramConfig): int =
    if not renabled(cfg,"ZRAM_DAEMON_ENABLED") or not renabled(cfg,"ZRAM_PRESSURE_ENABLED"): return 0
    ownerRequire(not renabled(cfg,"ZRAM_DRY_RUN"),"dry-run controller cannot own production socket")
    ownerRequire(safeStateParent(cfg["ZRAM_LOCK_FILE"]),"unsafe lock directory")
    let lock = ownerLock(cfg["ZRAM_LOCK_FILE"].cstring)
    ownerRequire(lock>=0,"singleton unavailable")
    defer: discard posix.close(lock)
    let backingAvailable=ownerValidate(cfg)
    if renabled(cfg,"ZRAM_WRITEBACK_ENABLED") and not backingAvailable:
      stderr.writeLine("event=writeback-unavailable mode=ram-only reason=kernel-attribute-absent")
    controllerPendingSignals=0
    controllerSignal=ownerSignalFd()
    ownerRequire(controllerSignal>=0,"signal registration failed")
    defer:
      discard posix.close(controllerSignal)
      controllerSignal = -1
      runtimeStopRequested = nil
    runtimeStopRequested = controllerStop
    let socketPath=cfg["ZRAM_CONTROL_SOCKET"]
    let server=ownerListen(socketPath.cstring)
    ownerRequire(server>=0,"control socket registration failed")
    defer:
      discard posix.close(server)
      ownerUnlink(socketPath.cstring)
    let root=cfg["ZRAM_PROCFS_ROOT"]
    let registered=zram_native_reactor_open(root.cstring,gate(cfg,"ZRAM_CPU_PSI_ENABLE"),gate(cfg,"ZRAM_IO_PSI_ENABLE"),
      boundedInt(cfg,"ZRAM_DAEMON_PSI_SOME_STALL_US",10000000),boundedInt(cfg,"ZRAM_DAEMON_PSI_FULL_STALL_US",10000000),
      boundedInt(cfg,"ZRAM_DAEMON_PSI_WINDOW_US",10000000),
      boundedInt(cfg,"ZRAM_DAEMON_FALLBACK_SAMPLE_MIN_SEC"),boundedInt(cfg,"ZRAM_DAEMON_FALLBACK_SAMPLE_MAX_SEC"))
    ownerRequire(registered>=0,"PSI reactor failed")
    defer: zram_native_reactor_close()
    var schedule=ownerRestore(cfg)
    var last=RuntimePass(reason:"startup")
    var operation="startup"
    var retry: DeferredMaintenance
    var checkpointed = false
    var savedSchedule: Schedule
    var savedOperation: string
    discard runtimeRefresh(cfg)
    ownerRequire(zram_native_reactor_arm(0.001)==1,"initial scheduler deadline rejected")
    stderr.writeLine("native ZRAM controller ready, registered PSI triggers=" & $registered)
    while not controllerStop():
      # A signal may already have been drained by a control-socket wait
      # or maintenance cancellation check. Do not lose that pending HUP.
      let events=if (controllerPendingSignals and 2)!=0:0.cint
                 else:zram_native_reactor_wait(server,controllerSignal)
      ownerRequire(events>=0,"PSI event wait failed")
      if controllerStop(): break
      let hup=(controllerPendingSignals and 2)!=0
      controllerPendingSignals=controllerPendingSignals and 1
      var request=OwnerRequest(state: -1)
      if (events and 2)!=0:
        let client=ownerAccept(server)
        if client>=0:
          try:
            let input=readControl(client)
            request=ownerRequest(input,int(rnum(cfg,"ZRAM_WRITEBACK_SPEC_MAX_BYTES")))
            case request.kind
            of "status":
              discard writeControl(client,"ok " & $ownerStatus(cfg))
            of "metrics":
              let ok=ownerMetrics(cfg,"controller-query",last)
              discard writeControl(client,if ok:"ok metrics" else:"error metrics publication failed")
            of "":
              discard writeControl(client,"error unsupported request")
            else:
              discard writeControl(client,"ok queued")
          finally: discard posix.close(client)
      if controllerStop(): break
      if (events and 1)==0 and not hup and request.kind in ["","status","metrics"]: continue
      let observed=sample(cfg,schedule)
      let state=observed.state
      let decision=observed.decision
      let delay=observed.delay
      # Keep sampling pressure and processing control requests, but do not
      # let each PSI edge re-enter a pass that was deliberately deferred.
      if state notin 1.cint..2.cint: retry = DeferredMaintenance()
      if delay>=0: ownerRequire(zram_native_reactor_arm(delay)==1,"scheduler deadline rejected")
      if controllerStop(): break
      if request.kind=="apply":
        let io=runtimeIo(cfg,0,0)
        if backingAvailable and io.batch>0:
          discard runtimeAttribute(cfg,"writeback_batch_size",$io.batch)
        discard runtimeRefresh(cfg)
      elif state!=4:
        var selected = -1.cint
        if request.kind=="maintenance":
          selected=if request.state>=0: request.state else:state
        elif request.kind=="writeback-spec": selected=max(1.cint,state)
        elif (decision and 1)!=0:
          let stamp=runtimeNow()
          if retry.blocked(state,stamp):
            ownerRequire(zram_native_reactor_arm(retry.untilTime-stamp)==1,
              "deferred scheduler deadline rejected")
          else: selected=state
        if selected in 0.cint..2.cint:
          let previousReason=last.reason
          let previousOperation=operation
          last=runtimeMaintenance(cfg,selected,request.spec)
          operation="maintenance-" & runtimeStates[selected].toLowerAscii()
          if request.kind!="writeback-spec" and last.reason!="deferred":
            schedule.lastPass=runtimeNow()
            schedule.state=selected
            if selected==2: schedule.lastEmergency=schedule.lastPass
            retry = DeferredMaintenance()
          elif last.reason=="deferred":
            let seconds=max(1.0,max(float64(rnum(cfg,"ZRAM_DAEMON_FALLBACK_SAMPLE_MIN_SEC")),
              float64(rnum(cfg,"ZRAM_DAEMON_MIN_DWELL_SEC"))))
            if request.kind!="writeback-spec":
              deferMaintenance(retry,selected,runtimeNow(),seconds)
            ownerRequire(zram_native_reactor_arm(seconds)==1,
              "fallback scheduler deadline rejected")
          # Log deferred transitions, not every identical retry. Retain
          # actual evaluated outcomes and explicit control requests.
          if last.reason!="deferred" or previousReason!=last.reason or
              previousOperation!=operation or request.kind in ["maintenance","writeback-spec"]:
            stderr.writeLine(operation & ": " & last.reason & " recompression_requested=" & $last.recompressed & " writeback_requested=" & $last.written)
          discard ownerMetrics(cfg,operation,last)
      if (decision and 8)!=0 and not controllerStop():
        let tune=if state in 1.cint..2.cint:state else:0.cint
        let io=runtimeIo(cfg,tune,0)
        if not backingAvailable or
            (io.batch>0 and runtimeAttribute(cfg,"writeback_batch_size",$io.batch)==0):
          schedule.tuning=tune
      # The checkpoint contains only this schedule and operation. Avoid
      # durable publication for identical samples during a PSI event burst.
      if not checkpointed or savedSchedule!=schedule or savedOperation!=operation:
        ownerCheckpoint(cfg,schedule,operation)
        savedSchedule=schedule
        savedOperation=operation
        checkpointed=true
    discard runtimeRefresh(cfg)
    discard ownerMetrics(cfg,"controller-stop",last)
    ownerCheckpoint(cfg,schedule,operation)
    return 0

proc ownerSignalSelfTest() =
  # This is a private short-lived executable smoke test. It addresses only
  # its own PID and uses the same signal descriptor and drain as the owner.
  let fd = ownerSignalFd()
  ownerRequire(fd >= 0, "signal self-test registration")
  defer: discard posix.close(fd)
  for (sig, expected) in [(SIGHUP, 2.cint), (SIGTERM, 1.cint), (SIGINT, 1.cint)]:
    ownerRequire(posix.kill(getpid(), sig) == 0, "signal self-test send")
    when not defined(zramClient):
      ownerRequire(ownerControlWait(-1, fd, 0, 1000) == 2, "control wait signal priority")
    ownerRequire(ownerWait(fd, 0, 1000) == 1, "signal self-test readiness")
    ownerRequire(ownerSignals(fd) == expected, "signal self-test classification")
  ownerRequire(ownerSignals(fd) == 0, "signal self-test drain")

proc ownerSelfTest() =
  ownerSignalSelfTest()
  if ownerRequest("maintenance --state=emergency",4096).state!=2 or
      ownerRequest("maintenance --state=unknown",4096).kind!="" or
      ownerRequest("writeback-spec page_index=1",4096).kind!="writeback-spec" or
      ownerRequest("writeback-spec type=huge",4096).kind!="":
    raise newException(ValueError,"control protocol admission")
