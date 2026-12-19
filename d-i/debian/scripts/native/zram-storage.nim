# Privileged AOT storage mutation worker. No FFI into a scripting runtime.
# The setup transaction owns the inherited flock and supervises this process.
# Never accept a raw target, shell command, or encryption key from argv.
import std/[algorithm, os, posix, strutils, tables]
import zram_config

var noFollow {.importc: "O_NOFOLLOW", header: "<fcntl.h>".}: cint
when not defined(zramSetupOwner):
  var lockEx {.importc: "LOCK_EX", header: "<sys/file.h>".}: cint
  var lockNb {.importc: "LOCK_NB", header: "<sys/file.h>".}: cint
  var swapPrefer {.importc: "SWAP_FLAG_PREFER", header: "<sys/swap.h>".}: cint
  var swapMask {.importc: "SWAP_FLAG_PRIO_MASK", header: "<sys/swap.h>".}: cint
  proc lockFile(fd, operation: cint): cint {.importc: "flock", header: "<sys/file.h>".}
  proc swapOn(path: cstring, flags: cint): cint {.importc: "swapon", header: "<sys/swap.h>".}
  proc swapOff(path: cstring): cint {.importc: "swapoff", header: "<sys/swap.h>".}

{.emit: """extern unsigned char *SHA256(const unsigned char *, size_t, unsigned char *);""".}
proc sha256(data: pointer, size: csize_t, output: pointer): pointer {.importc: "SHA256", nodecl.}

proc refuse(reason: string) {.noreturn.} =
  raise newException(ValueError, "zram storage: " & reason)

proc require(ok: bool, reason: string) =
  if not ok: refuse(reason)

proc readBounded(path: string, limit: int, privateFile = false, secondaryReadback = false): string =
  let fd = posix.open(path.cstring, O_RDONLY or O_CLOEXEC or O_NONBLOCK or noFollow)
  require(fd >= 0, "cannot open " & path)
  defer: discard posix.close(fd)
  var before, after, named: Stat
  require(fstat(fd, before) == 0 and S_ISREG(before.st_mode), "invalid input " & path)
  if privateFile:
    require(before.st_uid == Uid(0) and before.st_gid == Gid(0) and before.st_nlink == 1 and
      (before.st_mode and Mode(0o7777)) == Mode(0o600) and before.st_size > 0 and
      before.st_size <= limit, "unsafe ownership marker")
  var buffer: array[8192, char]
  var retries = 0
  while result.len <= limit:
    let amount = min(buffer.len, limit + 1 - result.len)
    let n = posix.read(fd, addr buffer[0], amount)
    if n < 0:
      if osLastError() == OSErrorCode(EINTR) and retries < 64:
        inc retries
        continue
      refuse("read failed " & path)
    if n == 0: break
    let previous = result.len
    result.setLen(previous + n)
    copyMem(addr result[previous], addr buffer[0], n)
  require(result.len <= limit, "oversized bounded input " & path)
  if '\0' in result:
    require(not privateFile and secondaryReadback and path.extractFilename == "recomp_algorithm",
      "invalid bounded input " & path)
    result = normalizeSecondaryReadback(result)
  if privateFile:
    require(fstat(fd, after) == 0 and lstat(path.cstring, named) == 0 and
      before.st_dev == after.st_dev and before.st_ino == after.st_ino and
      before.st_dev == named.st_dev and before.st_ino == named.st_ino and
      before.st_size == result.len and after.st_size == before.st_size and
      after.st_uid == before.st_uid and after.st_gid == before.st_gid and
      after.st_mode == before.st_mode and after.st_nlink == 1, "changed ownership marker")

proc attr(path: string): string = readBounded(path, 4096).strip()

proc policyHash(cfg: ZramConfig): string =
  var keys: seq[string]
  for key in cfg.keys: keys.add(key)
  keys.sort()
  var rows: seq[string]
  for key in keys: rows.add(key & "=" & cfg[key])
  let payload = rows.join("\n")
  var digest: array[32, uint8]
  require(sha256(unsafeAddr payload[0], csize_t(payload.len), addr digest[0]) != nil,
    "cannot hash policy")
  for octet in digest: result.add(toHex(octet, 2).toLowerAscii())

when not defined(zramSetupOwner):
  proc checkLock(cfg: ZramConfig, fd: cint) =
    var held, named: Stat
    require(fd >= 3 and fstat(fd, held) == 0 and lstat(cfg["ZRAM_LOCK_FILE"].cstring, named) == 0,
      "setup lock descriptor missing")
    require(S_ISREG(held.st_mode) and S_ISREG(named.st_mode) and held.st_uid == Uid(0) and
      held.st_nlink == 1 and named.st_nlink == 1 and
      (held.st_mode and Mode(0o7777)) == Mode(0o600) and
      held.st_dev == named.st_dev and held.st_ino == named.st_ino,
      "setup lock identity mismatch")
    require(lockFile(fd, lockEx or lockNb) == 0, "setup lock is owned by another transaction")

type BlockDevice = object
  path, node, sysPath, devNumber: string
  number: uint64

proc blockDevice(cfg: ZramConfig, path: string): BlockDevice =
  require(safePath(path) and path.startsWith("/dev/"), "invalid block path")
  result.path = expandFilename(path)
  require(result.path.parentDir == "/dev", "noncanonical block device")
  result.node = result.path.extractFilename
  var info: Stat
  require(stat(result.path.cstring, info) == 0 and S_ISBLK(info.st_mode), "not a block device")
  result.number = uint64(info.st_rdev)
  let major = ((result.number shr 8) and 0xfff'u64) or
              ((result.number shr 32) and 0xfffff000'u64)
  let minor = (result.number and 0xff'u64) or ((result.number shr 12) and 0xffffff00'u64)
  result.devNumber = $major & ":" & $minor
  result.sysPath = cfg["ZRAM_SYSFS_ROOT"] / "class" / "block" / result.node
  require(attr(result.sysPath / "dev") == result.devNumber, "sysfs identity differs")

proc links(path: string): seq[string] =
  require(dirExists(path), "cannot inspect block topology " & path)
  for kind, child in walkDir(path):
    require(kind in {pcLinkToDir, pcLinkToFile}, "unexpected topology entry")
    result.add(child.extractFilename)
    require(result.len <= 64, "too many block topology entries")

proc swapObservation(cfg: ZramConfig, device: BlockDevice): tuple[active: bool, priority: int] =
  let data = readBounded(cfg["ZRAM_PROCFS_ROOT"] / "swaps", 1024 * 1024)
  var first = true
  for line in data.splitLines():
    let fields = line.splitWhitespace()
    if first:
      first = false
      require(fields.len >= 5 and fields[0] == "Filename", "invalid swaps header")
      continue
    if fields.len == 0: continue
    require(fields.len == 5, "invalid swaps record")
    var matches = fields[0] == device.path
    if not matches:
      var item: Stat
      matches = stat(fields[0].cstring, item) == 0 and S_ISBLK(item.st_mode) and
        uint64(item.st_rdev) == device.number
    if matches:
      let priority = parseInt(fields[4])
      require(priority in -32768..32767, "invalid live swap priority")
      return (true,priority)
  require(not first, "empty swaps inventory")

proc activeSwap(cfg: ZramConfig, device: BlockDevice): bool =
  swapObservation(cfg,device).active

proc requireUnused(cfg: ZramConfig, device: BlockDevice) =
  require(not activeSwap(cfg, device), "backing device is active swap")
  let mounts = readBounded(cfg["ZRAM_PROCFS_ROOT"] / "self" / "mountinfo", 4 * 1024 * 1024)
  require(mounts.len > 0, "empty mount inventory")
  for line in mounts.splitLines():
    if line.len == 0: continue
    let fields = line.splitWhitespace()
    require(fields.len >= 10, "invalid mount inventory")
    require(fields[2] != device.devNumber, "backing device is mounted")
  require(attr(device.sysPath / "ro") == "0", "read-only backing device")

proc verifyOwnerFields(cfg: ZramConfig, marker, hash: string, sectors: uint64,
                       attributes: Table[string,string]) =
  let path = cfg["ZRAM_BACKING_RAW_DEVICE"]
  require(path.parentDir == "/dev/disk/by-partuuid", "not a dedicated partition")
  let uuid = path.extractFilename.toLowerAscii()
  require(uuid.len in 8..64, "invalid PARTUUID")
  for ch in uuid:
    require(ch in {'a'..'f','0'..'9','-'}, "invalid PARTUUID")
  var fields = initTable[string,string]()
  require(marker.len in 1..16384 and '\0' notin marker, "invalid ownership marker")
  for line in marker.splitLines():
    if line.len == 0: continue
    let i = line.find('=')
    require(i > 0 and line.len <= 1024 and fields.len < 64, "invalid marker record")
    let key = line[0..<i]
    require(not fields.hasKey(key), "duplicate marker record")
    fields[key] = line[i+1..^1]
  for (key, value) in {
      "identity_schema_version": "1", "dedicated_evidence": "installer-partman-dedicated",
      "ownership_generation": "1", "raw_partuuid": uuid, "raw_path": path,
      "mapper_name": cfg["ZRAM_BACKING_MAPPER_NAME"], "mapper_path": cfg["ZRAM_BACKING_DEVICE"],
      "policy_hash": hash, "media_class": cfg["ZRAM_MEDIA_CLASS"],
      "integrity_state": cfg["ZRAM_INTEGRITY_STATE"]}:
    require(fields.getOrDefault(key) == value, "marker differs: " & key)
  let source = fields.getOrDefault("mapper_source")
  require(source == path or (source.len > 0 and source == fields.getOrDefault("raw_canonical")),
    "marker source mismatch")
  require(sectors > 0 and sectors <= high(uint64) div 512'u64 and
    fields.getOrDefault("device_size_bytes") == $(sectors * 512'u64),
    "backing size differs")
  for key in ["logical_block_size", "rotational", "removable"]:
    require(fields.hasKey(key) and attributes.hasKey(key) and fields[key] == attributes[key],
      "backing attribute differs: " & key)

proc proveOwner(cfg: ZramConfig, raw: BlockDevice, hash: string) =
  require(unsigned(attr(raw.sysPath / "partition")) > 0, "not a dedicated partition")
  let marker = readBounded(cfg["ZRAM_IDENTITY_FILE"], 16384, true)
  let sectors = unsigned(attr(raw.sysPath / "size"))
  var attributes = initTable[string,string]()
  for (key, leaf) in [("logical_block_size", "queue/logical_block_size"),
                       ("rotational", "queue/rotational"), ("removable", "removable")]:
    # Partitions do not necessarily expose the disk queue/removable attributes.
    # The original ownership marker records an empty string for absent leaves.
    let path = raw.sysPath / leaf
    var info: Stat
    var sample = ""
    if lstat(path.cstring, info) == 0:
      sample = readBounded(path, 4096).strip()
    else:
      require(osLastError() == OSErrorCode(ENOENT), "cannot inspect backing attribute: " & key)
    attributes[key] = sample
  verifyOwnerFields(cfg, marker, hash, sectors, attributes)
  requireUnused(cfg, raw)

proc proveMapper(cfg: ZramConfig, raw: BlockDevice): BlockDevice =
  result = blockDevice(cfg, cfg["ZRAM_BACKING_DEVICE"])
  let name = cfg["ZRAM_BACKING_MAPPER_NAME"]
  require(result.number != raw.number and result.node.startsWith("dm-") and
    attr(result.sysPath / "dm" / "name") == name and
    attr(result.sysPath / "dm" / "uuid") == "CRYPT-PLAIN-" & name and
    links(result.sysPath / "slaves") == @[raw.node] and
    links(raw.sysPath / "holders") == @[result.node], "foreign mapper topology")
  requireUnused(cfg, result)

proc proveZram(cfg: ZramConfig): BlockDevice =
  result = blockDevice(cfg, cfg["ZRAM_SWAP_DEVICE"])
  require(result.node == cfg["ZRAM_SWAP_DEVICE_NAME"] and
    result.node.startsWith("zram") and
    attr(cfg["ZRAM_SYSFS"] / "dev") == result.devNumber, "wrong ZRAM device")

type BackingState = enum
  backingUnavailable, backingDetached, backingAttached

proc backingState(cfg: ZramConfig): BackingState =
  let path = cfg["ZRAM_SYSFS"] / "backing_dev"
  var info: Stat
  if lstat(path.cstring, info) != 0:
    require(osLastError() == OSErrorCode(ENOENT), "cannot inspect ZRAM backing")
    return backingUnavailable
  require(S_ISREG(info.st_mode), "invalid ZRAM backing attribute")
  if attr(path) == "none": backingDetached else: backingAttached

proc detached(cfg: ZramConfig): bool =
  backingState(cfg) != backingAttached

proc proveSwapAttachment(cfg: ZramConfig, hash: string) =
  case backingState(cfg)
  of backingUnavailable: discard # Explicit kernel capability fallback.
  of backingDetached:
    require(not cfg.enabled("ZRAM_WRITEBACK_ENABLED"), "required backing is detached")
  of backingAttached:
    require(cfg.enabled("ZRAM_WRITEBACK_ENABLED"), "unexpected backing attachment")
    let raw = blockDevice(cfg, cfg["ZRAM_BACKING_RAW_DEVICE"])
    proveOwner(cfg, raw, hash)
    let mapper = proveMapper(cfg, raw)
    require(blockDevice(cfg, attr(cfg["ZRAM_SYSFS"] / "backing_dev")).number == mapper.number,
      "backing attachment mismatch")

proc requireReset(cfg: ZramConfig, zram: BlockDevice) =
  require(not activeSwap(cfg, zram) and attr(cfg["ZRAM_SYSFS"] / "initstate") == "0" and
    attr(cfg["ZRAM_SYSFS"] / "disksize") == "0" and detached(cfg),
    "ZRAM must be inactive, reset and detached")

when not defined(zramSetupOwner):
  proc execCrypt(args: seq[string]) {.noreturn.} =
    let binary = "__INSTALLER_PATH_DIR_USR__/sbin/cryptsetup"
    var argv = allocCStringArray(@[binary] & args)
    # Replace this worker, rather than spawn an unsupervised grandchild.
    # The parent still holds the setup lock and owns the process deadline.
    discard execv(binary.cstring, argv)
    deallocCStringArray(argv)
    refuse("cannot execute cryptsetup")

  proc main(): int =
    if paramCount() != 4 or paramStr(1) notin ["--mapper-open", "--mapper-close", "--swap-on", "--swap-off"]:
      return 64
    try:
      require(geteuid() == Uid(0), "root required")
      let cfg = loadPolicy(paramStr(2))
      let hash = policyHash(cfg)
      require(hash == paramStr(4), "policy changed since transaction start")
      require(not cfg.enabled("ZRAM_DRY_RUN"), "dry run cannot mutate storage")
      # Production storage operations must never use fixture roots.
      require(cfg["ZRAM_SYSFS_ROOT"] == "/sys" and cfg["ZRAM_PROCFS_ROOT"] == "/proc",
        "nonproduction kernel roots")
      let number = unsigned(paramStr(3))
      require(number <= uint64(high(cint)), "invalid lock descriptor")
      checkLock(cfg, cint(number))
      let zram = proveZram(cfg)
      case paramStr(1)
      of "--swap-off":
        if not activeSwap(cfg, zram): return 0
        # The same ownership and topology proof protects both directions.
        # Never evacuate an active swap device bound to a foreign mapper.
        proveSwapAttachment(cfg, hash)
        require(swapOff(zram.path.cstring) == 0, "swapoff syscall failed: " & $osLastError())
        require(not activeSwap(cfg, zram), "swapoff readback failed")
      of "--swap-on":
        require(attr(cfg["ZRAM_SYSFS"] / "initstate") == "1" and
          unsigned(attr(cfg["ZRAM_SYSFS"] / "disksize")) > 0, "uninitialized ZRAM")
        proveSwapAttachment(cfg, hash)
        let priority = parseInt(cfg["ZRAM_SWAP_PRIORITY"])
        let before = swapObservation(cfg,zram)
        if before.active:
          require(swapPriorityMatches(priority,before.priority), "active swap priority differs")
          return 0
        let flags = if priority < 0: 0.cint else: swapPrefer or (cint(priority) and swapMask)
        require(swapOn(zram.path.cstring, flags) == 0, "swapon syscall failed: " & $osLastError())
        let after = swapObservation(cfg,zram)
        require(after.active and swapPriorityMatches(priority,after.priority), "swapon priority readback failed")
      of "--mapper-open", "--mapper-close":
        requireReset(cfg, zram)
        require(cfg.enabled("ZRAM_WRITEBACK_ENABLED"), "backing is disabled")
        let raw = blockDevice(cfg, cfg["ZRAM_BACKING_RAW_DEVICE"])
        proveOwner(cfg, raw, hash)
        let name = cfg["ZRAM_BACKING_MAPPER_NAME"]
        require(name.len in 1..127 and name[0] != '-', "invalid mapper name")
        if paramStr(1) == "--mapper-close":
          discard proveMapper(cfg, raw)
          execCrypt(@["close", name])
        else:
          var existing: Stat
          require(lstat(cfg["ZRAM_BACKING_DEVICE"].cstring, existing) != 0 and
            osLastError() == OSErrorCode(ENOENT) and links(raw.sysPath / "holders").len == 0,
            "mapper or foreign holder already exists")
          let bits = cfg.u("DMCRYPT_EPHEMERAL_KEY_SIZE")
          require(bits in 128'u64..4096'u64 and bits mod 8 == 0 and
            cfg["DMCRYPT_RANDOM_KEY_FILE"] == "/dev/urandom", "unsafe ephemeral key policy")
          execCrypt(@["open", "--type", "plain", "--batch-mode", "--key-file",
            cfg["DMCRYPT_RANDOM_KEY_FILE"], "--keyfile-size", $(bits div 8),
            "--cipher", cfg["DMCRYPT_EPHEMERAL_CIPHER"], "--key-size", $bits,
            "--hash", cfg["DMCRYPT_EPHEMERAL_HASH"], raw.path, name])
      else: return 64
      return 0
    except CatchableError as err:
      stderr.writeLine(err.msg)
      return 65

when defined(zramSetupOwner):
  include zram_setup
  quit(setupMain())
else:
  quit(main())
