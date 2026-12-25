# Native ZRAM configuration: strict bounded data reader, typed normalization
# and cross-field validation. No shell evaluation, device writes or FFI.
# This executable owns the production configuration contract. Isolated tests
# compile and exercise its actual parser, normalization and file admission.
when not defined(linux):
  {.error: "Linux ZRAM configuration only".}
import std/[json, os, posix, strutils, tables]

type ZramConfig* = Table[string, string]
var configNoFollow {.importc: "O_NOFOLLOW", header: "<fcntl.h>".}: cint

const policySchema = [
  ("zram.device", "ZRAM_SWAP_DEVICE", "device", "__INSTALLER_PATH_DIR_DEV__/zram0", false),
  ("zram.device_name", "ZRAM_SWAP_DEVICE_NAME", "text", "", false),
  ("zram.algorithm", "ZRAM_COMPRESSION_ALGORITHM", "_validate_name_token", "lz4", false),
  ("zram.algorithm_params", "ZRAM_ALGORITHM_PARAMS", "_validate_algorithm_params", "", false),
  ("zram.disksize", "ZRAM_DISKSIZE_BYTES", "size_to_bytes", "", false),
  ("zram.size_percent", "ZRAM_SIZE_PERCENT", "size_percent", "100", false),
  ("zram.size_min_mib", "ZRAM_SIZE_MIN_MIB", "ensure_positive_uint", "2048", false),
  ("zram.size_max_mib", "ZRAM_SIZE_MAX_MIB", "ensure_positive_uint", "4096", false),
  ("zram.mem_limit", "ZRAM_MEM_LIMIT_BYTES", "size_to_bytes", "", false),
  ("zram.mem_limit_percent", "ZRAM_MEM_LIMIT_PERCENT", "ensure_percent", "65", false),
  ("zram.max_comp_streams", "ZRAM_MAX_COMP_STREAMS", "ensure_uint", "0", false),
  ("zram.swap_priority", "ZRAM_SWAP_PRIORITY", "ensure_sint", "300", false),
  ("writeback.enabled", "ZRAM_WRITEBACK_ENABLED", "ensure_bool", "1", false),
  ("writeback.backing_dev", "ZRAM_BACKING_DEVICE", "device", "__INSTALLER_PATH_DIR_DEV__/mapper/zram-writeback", false),
  ("writeback.raw_backing_dev", "ZRAM_BACKING_RAW_DEVICE", "optional_device", "", false),
  ("writeback.backing_mapper", "ZRAM_BACKING_MAPPER_NAME", "_validate_name_token", "zram-writeback", false),
  ("writeback.hot_age_seconds", "ZRAM_HOT_AGE_SEC", "ensure_positive_uint", "300", false),
  ("writeback.idle_age_seconds", "ZRAM_IDLE_AGE_SEC", "ensure_uint", "1800", false),
  ("writeback.pressure_idle_age_seconds", "ZRAM_PRESSURE_IDLE_AGE_SEC", "ensure_uint", "900", false),
  ("writeback.emergency_idle_age_seconds", "ZRAM_EMERGENCY_IDLE_AGE_SEC", "ensure_uint", "300", false),
  ("writeback.compressed_writeback", "ZRAM_COMPRESSED_WRITEBACK", "ensure_bool", "1", false),
  ("writeback.writeback_batch_size", "ZRAM_WRITEBACK_BATCH_SIZE", "ensure_positive_uint", "", true),
  ("writeback.writeback_batch_size_adaptive", "ZRAM_WRITEBACK_BATCH_SIZE_ADAPTIVE", "ensure_bool", "", true),
  ("writeback.writeback_batch_size_normal", "ZRAM_WRITEBACK_BATCH_SIZE_NORMAL", "ensure_positive_uint", "", true),
  ("writeback.writeback_batch_size_pressure", "ZRAM_WRITEBACK_BATCH_SIZE_PRESSURE", "ensure_positive_uint", "", true),
  ("writeback.writeback_batch_size_emergency", "ZRAM_WRITEBACK_BATCH_SIZE_EMERGENCY", "ensure_positive_uint", "", true),
  ("writeback.writeback_batch_size_rotational_max", "ZRAM_WRITEBACK_BATCH_SIZE_ROTATIONAL_MAX", "ensure_positive_uint", "", true),
  ("writeback.writeback_max_pages_pressure", "ZRAM_WRITEBACK_MAX_PAGES_PRESSURE", "ensure_positive_uint", "", true),
  ("writeback.writeback_max_pages_emergency", "ZRAM_WRITEBACK_MAX_PAGES_EMERGENCY", "ensure_positive_uint", "", true),
  ("writeback.writeback_limit_enabled", "ZRAM_WRITEBACK_LIMIT_ENABLE", "ensure_bool", "1", false),
  ("writeback.writeback_limit_percent", "ZRAM_WRITEBACK_LIMIT_PCT", "ensure_percent", "25", false),
  ("writeback.daily_writeback_limit", "ZRAM_DAILY_WRITEBACK_LIMIT_BYTES", "size_to_bytes", "", false),
  ("writeback.rolling_writeback_limit", "ZRAM_ROLLING_WRITEBACK_LIMIT_BYTES", "size_to_bytes", "0", false),
  ("writeback.lifetime_writeback_limit", "ZRAM_LIFETIME_WRITEBACK_LIMIT_BYTES", "size_to_bytes", "0", false),
  ("writeback.media_class", "ZRAM_MEDIA_CLASS", "_validate_name_token", "unknown", false),
  ("writeback.health_gate", "ZRAM_HEALTH_GATE", "_validate_name_token", "required", false),
  ("writeback.integrity_required", "ZRAM_INTEGRITY_REQUIRED", "ensure_bool", "0", false),
  ("writeback.integrity_state", "ZRAM_INTEGRITY_STATE", "_validate_name_token", "unavailable", false),
  ("writeback.maintenance_page_indexes", "ZRAM_MAINTENANCE_PAGE_INDEXES", "text", "", false),
  ("io_pressure.enabled", "ZRAM_IO_PSI_ENABLE", "ensure_bool", "1", false),
  ("io_pressure.some_avg10_min", "ZRAM_IO_PSI_SOME_AVG10_THRESHOLD_UNITS", "ensure_psi_millionths", "10.00", false),
  ("io_pressure.full_avg10_min", "ZRAM_IO_PSI_FULL_AVG10_THRESHOLD_UNITS", "ensure_psi_millionths", "2.00", false),
  ("io_pressure.batch_size_pressure", "ZRAM_IO_PSI_BATCH_SIZE_PRESSURE", "ensure_positive_uint", "8", false),
  ("io_pressure.batch_size_emergency", "ZRAM_IO_PSI_BATCH_SIZE_EMERGENCY", "ensure_positive_uint", "16", false),
  ("io_pressure.max_pages_pressure", "ZRAM_IO_PSI_MAX_PAGES_PRESSURE", "ensure_positive_uint", "1024", false),
  ("io_pressure.max_pages_emergency", "ZRAM_IO_PSI_MAX_PAGES_EMERGENCY", "ensure_positive_uint", "4096", false),
  ("cpu_pressure.enabled", "ZRAM_CPU_PSI_ENABLE", "ensure_bool", "1", false),
  ("cpu_pressure.some_avg10_min", "ZRAM_CPU_PSI_SOME_AVG10_THRESHOLD_UNITS", "ensure_psi_millionths", "0.20", false),
  ("cpu_pressure.full_avg10_min", "ZRAM_CPU_PSI_FULL_AVG10_THRESHOLD_UNITS", "ensure_psi_millionths", "0.10", false),
  ("backing_crypto.cipher", "DMCRYPT_EPHEMERAL_CIPHER", "_validate_name_token", "aes-xts-plain64", false),
  ("backing_crypto.key_size_bits", "DMCRYPT_EPHEMERAL_KEY_SIZE", "_validate_key_size_bits", "512", false),
  ("backing_crypto.hash", "DMCRYPT_EPHEMERAL_HASH", "_validate_name_token", "sha256", false),
  ("backing_crypto.random_key_file", "DMCRYPT_RANDOM_KEY_FILE", "device", "__INSTALLER_PATH_DIR_DEV__/urandom", false),
  ("recompression.enabled", "ZRAM_COLD_TIER_RECOMPRESS_ENABLE", "ensure_bool", "1", false),
  ("recompression.compact_after_actions", "ZRAM_COLD_TIER_COMPACT_ENABLE", "ensure_bool", "1", false),
  ("recompression.compact_freeable_ratio_percent", "ZRAM_COMPACT_FREEABLE_RATIO_PERCENT", "ensure_percent", "20", false),
  ("recompression.compact_cooldown_seconds", "ZRAM_COMPACT_COOLDOWN_SECONDS", "ensure_uint", "900", false),
  ("recompression_tier1.enabled", "ZRAM_TIER1_ENABLE", "ensure_bool", "1", false),
  ("recompression_tier1.type", "ZRAM_TIER1_TYPE", "_validate_recompression_type", "idle", false),
  ("recompression_tier1.algorithm", "ZRAM_TIER1_ALGORITHM", "_validate_name_token", "lzo-rle", false),
  ("recompression_tier1.priority", "ZRAM_TIER1_PRIORITY", "ensure_positive_uint", "1", false),
  ("recompression_tier1.level", "ZRAM_TIER1_LEVEL", "ensure_uint", "0", false),
  ("recompression_tier1.threshold_bytes", "ZRAM_TIER1_THRESHOLD_BYTES", "ensure_positive_uint", "2048", false),
  ("recompression_tier1.max_pages_normal", "ZRAM_TIER1_MAX_PAGES_NORMAL", "ensure_uint", "65536", false),
  ("recompression_tier1.max_pages_pressure", "ZRAM_TIER1_MAX_PAGES_PRESSURE", "ensure_uint", "131072", false),
  ("recompression_tier1.max_pages_emergency", "ZRAM_TIER1_MAX_PAGES_EMERGENCY", "ensure_uint", "262144", false),
  ("recompression_tier2.enabled", "ZRAM_TIER2_ENABLE", "ensure_bool", "1", false),
  ("recompression_tier2.type", "ZRAM_TIER2_TYPE", "_validate_recompression_type", "huge_idle", false),
  ("recompression_tier2.algorithm", "ZRAM_TIER2_ALGORITHM", "_validate_name_token", "zstd", false),
  ("recompression_tier2.priority", "ZRAM_TIER2_PRIORITY", "ensure_positive_uint", "2", false),
  ("recompression_tier2.level", "ZRAM_TIER2_LEVEL", "ensure_uint", "6", false),
  ("recompression_tier2.threshold_bytes", "ZRAM_TIER2_THRESHOLD_BYTES", "ensure_positive_uint", "3000", false),
  ("recompression_tier2.max_pages_normal", "ZRAM_TIER2_MAX_PAGES_NORMAL", "ensure_uint", "32768", false),
  ("recompression_tier2.max_pages_pressure", "ZRAM_TIER2_MAX_PAGES_PRESSURE", "ensure_uint", "65536", false),
  ("recompression_tier2.max_pages_emergency", "ZRAM_TIER2_MAX_PAGES_EMERGENCY", "ensure_uint", "131072", false),
  ("recompression_tier3.enabled", "ZRAM_TIER3_ENABLE", "ensure_bool", "1", false),
  ("recompression_tier3.type", "ZRAM_TIER3_TYPE", "_validate_recompression_type", "huge", false),
  ("recompression_tier3.algorithm", "ZRAM_TIER3_ALGORITHM", "_validate_name_token", "zstd", false),
  ("recompression_tier3.priority", "ZRAM_TIER3_PRIORITY", "ensure_positive_uint", "3", false),
  ("recompression_tier3.level", "ZRAM_TIER3_LEVEL", "ensure_uint", "3", false),
  ("recompression_tier3.threshold_bytes", "ZRAM_TIER3_THRESHOLD_BYTES", "ensure_positive_uint", "3584", false),
  ("recompression_tier3.max_pages_normal", "ZRAM_TIER3_MAX_PAGES_NORMAL", "ensure_uint", "0", false),
  ("recompression_tier3.max_pages_pressure", "ZRAM_TIER3_MAX_PAGES_PRESSURE", "ensure_uint", "4096", false),
  ("recompression_tier3.max_pages_emergency", "ZRAM_TIER3_MAX_PAGES_EMERGENCY", "ensure_uint", "16384", false),
  ("cold_tier.enabled", "ZRAM_COLD_TIER_ENABLE", "ensure_bool", "1", false),
  ("cold_tier.writeback_enabled", "ZRAM_COLD_TIER_WRITEBACK_ENABLE", "ensure_bool", "1", false),
  ("cold_tier.min_zram_fill_percent", "ZRAM_COLD_TIER_MIN_ZRAM_FILL_PCT", "ensure_percent", "50", false),
  ("cold_tier.min_cold_pages", "ZRAM_COLD_TIER_MIN_COLD_PAGES", "ensure_positive_uint", "256", false),
  ("cold_tier.min_idle_pages", "ZRAM_COLD_TIER_MIN_IDLE_PAGES", "ensure_positive_uint", "128", false),
  ("cold_tier.min_huge_idle_pages", "ZRAM_COLD_TIER_MIN_HUGE_IDLE_PAGES", "ensure_positive_uint", "1", false),
  ("cold_tier.min_huge_pages", "ZRAM_COLD_TIER_MIN_HUGE_PAGES", "ensure_positive_uint", "1", false),
  ("cold_tier.min_incompressible_pages", "ZRAM_COLD_TIER_MIN_INCOMPRESSIBLE_PAGES", "ensure_positive_uint", "1", false),
  ("cold_tier.recompress_idle_max_pages", "ZRAM_COLD_TIER_RECOMPRESS_IDLE_MAX_PAGES", "ensure_positive_uint", "131072", false),
  ("cold_tier.recompress_huge_idle_max_pages", "ZRAM_COLD_TIER_RECOMPRESS_HUGE_IDLE_MAX_PAGES", "ensure_positive_uint", "65536", false),
  ("cold_tier.recompress_huge_max_pages", "ZRAM_COLD_TIER_RECOMPRESS_HUGE_MAX_PAGES", "ensure_positive_uint", "4096", false),
  ("cold_tier.writeback_incompressible_max_pages", "ZRAM_COLD_TIER_WRITEBACK_INCOMPRESSIBLE_MAX_PAGES", "ensure_positive_uint", "16384", false),
  ("cold_tier.writeback_spec_chunk_page_limit", "ZRAM_COLD_TIER_WRITEBACK_SPEC_CHUNK_PAGE_LIMIT", "ensure_positive_uint", "2048", false),
  ("policy.idle_writeback_enabled", "ZRAM_IDLE_WRITEBACK_ENABLE", "ensure_bool", "1", false),
  ("policy.pressure_enabled", "ZRAM_PRESSURE_ENABLED", "ensure_bool", "1", false),
  ("policy.pressure_mem_available_percent", "ZRAM_PRESSURE_MEM_AVAILABLE_PCT", "ensure_percent", "12", false),
  ("policy.emergency_mem_available_percent", "ZRAM_EMERGENCY_MEM_AVAILABLE_PCT", "ensure_percent", "6", false),
  ("policy.memory_some_avg10_min", "ZRAM_PRESSURE_SOME_AVG10_THRESHOLD", "text", "0.50", false),
  ("policy.memory_full_avg10_min", "ZRAM_PRESSURE_FULL_AVG10_THRESHOLD", "text", "0.30", false),
  ("policy.emergency_some_avg10_min", "ZRAM_EMERGENCY_SOME_AVG10_THRESHOLD", "text", "8.00", false),
  ("policy.emergency_full_avg10_min", "ZRAM_EMERGENCY_FULL_AVG10_THRESHOLD", "text", "1.50", false),
  ("policy.min_free_memory", "ZRAM_MIN_FREE_MEMORY_BYTES", "size_to_bytes", "0", false),
  ("policy.pressure_work_max_pages", "ZRAM_PRESSURE_WORK_MAX_PAGES", "ensure_positive_uint", "32768", false),
  ("policy.emergency_work_max_pages", "ZRAM_EMERGENCY_WORK_MAX_PAGES", "ensure_positive_uint", "16384", false),
  ("policy.writeback_min_remaining_pages", "ZRAM_WRITEBACK_MIN_REMAINING_PAGES", "ensure_uint", "1", false),
  ("daemon.enabled", "ZRAM_DAEMON_ENABLED", "ensure_bool", "1", false),
  ("daemon.psi_window_us", "ZRAM_DAEMON_PSI_WINDOW_US", "ensure_positive_uint", "10000000", false),
  ("daemon.psi_some_stall_us", "ZRAM_DAEMON_PSI_SOME_STALL_US", "ensure_uint", "150000", false),
  ("daemon.psi_full_stall_us", "ZRAM_DAEMON_PSI_FULL_STALL_US", "ensure_uint", "50000", false),
  ("daemon.poll_timeout_seconds", "ZRAM_DAEMON_POLL_TIMEOUT_SEC", "ensure_positive_uint", "10", false),
  ("daemon.pressure_cooldown_seconds", "ZRAM_DAEMON_PRESSURE_COOLDOWN_SEC", "ensure_uint", "120", false),
  ("daemon.emergency_cooldown_seconds", "ZRAM_DAEMON_EMERGENCY_COOLDOWN_SEC", "ensure_uint", "30", false),
  ("daemon.recovery_hysteresis_seconds", "ZRAM_DAEMON_RECOVERY_HYSTERESIS_SEC", "ensure_uint", "180", false),
  ("daemon.fallback_sample_min_seconds", "ZRAM_DAEMON_FALLBACK_SAMPLE_MIN_SEC", "ensure_positive_uint", "1", false),
  ("daemon.fallback_sample_max_seconds", "ZRAM_DAEMON_FALLBACK_SAMPLE_MAX_SEC", "ensure_positive_uint", "60", false),
  ("daemon.entry_dwell_seconds", "ZRAM_DAEMON_ENTRY_DWELL_SEC", "ensure_uint", "3", false),
  ("daemon.minimum_dwell_seconds", "ZRAM_DAEMON_MIN_DWELL_SEC", "ensure_uint", "5", false),
  ("daemon.jitter_percent", "ZRAM_DAEMON_JITTER_PERCENT", "ensure_percent", "10", false),
  ("limits.writeback_batch_size_max", "ZRAM_WRITEBACK_BATCH_SIZE_MAX", "ensure_positive_uint", "", true),
  ("limits.writeback_pass_pages_max", "ZRAM_WRITEBACK_PASS_PAGES_MAX", "ensure_positive_uint", "", true),
  ("limits.block_state_max_lines", "ZRAM_BLOCK_STATE_MAX_LINES", "ensure_positive_uint", "", true),
  ("limits.block_state_fallback_lines", "ZRAM_BLOCK_STATE_FALLBACK_LINES", "ensure_positive_uint", "", true),
  ("limits.logical_block_size_fallback", "ZRAM_LOGICAL_BLOCK_SIZE_FALLBACK", "ensure_positive_uint", "", true),
  ("limits.writeback_spec_max_bytes", "ZRAM_WRITEBACK_SPEC_MAX_BYTES", "ensure_positive_uint", "", true),
  ("limits.writeback_chunks_per_class_max", "ZRAM_WRITEBACK_CHUNKS_PER_CLASS_MAX", "ensure_positive_uint", "", true),
  ("limits.psi_window_min_us", "ZRAM_DAEMON_PSI_WINDOW_MIN_US", "ensure_positive_uint", "", true),
  ("limits.psi_window_max_us", "ZRAM_DAEMON_PSI_WINDOW_MAX_US", "ensure_positive_uint", "", true),
  ("limits.daemon_seconds_max", "ZRAM_DAEMON_SECONDS_MAX", "ensure_positive_uint", "", true),
  ("paths.sysfs_root", "ZRAM_SYSFS_ROOT", "path", "__INSTALLER_PATH_DIR_SYS__", false),
  ("paths.debugfs_root", "ZRAM_DEBUGFS_ROOT", "path", "__INSTALLER_PATH_DIR_SYS__/kernel/debug", false),
  ("paths.procfs_root", "ZRAM_PROCFS_ROOT", "path", "__INSTALLER_PATH_DIR_PROC__", false),
  ("paths.runtime_dir", "ZRAM_RUNTIME_DIR", "path", "__INSTALLER_PATH_DIR_RUN__/zram", false),
  ("runtime.lock_file", "ZRAM_LOCK_FILE", "path", "__INSTALLER_PATH_DIR_RUN__/zram/zram-writeback.lock", false),
  ("runtime.control_socket", "ZRAM_CONTROL_SOCKET", "path", "__INSTALLER_PATH_DIR_RUN__/zram/controller.sock", false),
  ("runtime.ledger_file", "ZRAM_LEDGER_FILE", "path", "__INSTALLER_PATH_DIR_VAR_LIB__/zram-writeback/wear-ledger.state", false),
  ("runtime.identity_file", "ZRAM_IDENTITY_FILE", "path", "__INSTALLER_PATH_DIR_VAR_LIB__/zram-writeback/backing.identity", false),
  ("runtime.metrics_file", "ZRAM_METRICS_FILE", "optional_path", "", false),
  ("runtime.log_level", "ZRAM_LOG_LEVEL", "log", "info", false),
  ("runtime.dry_run", "ZRAM_DRY_RUN", "ensure_bool", "0", false),
  ("working_set.refault_suppress_percent", "ZRAM_WORKING_SET_REFAULT_SUPPRESS_PERCENT", "ensure_percent", "2", false),
  ("working_set.activate_suppress_percent", "ZRAM_WORKING_SET_ACTIVATE_SUPPRESS_PERCENT", "ensure_percent", "2", false),
  ("working_set.minimum_age_seconds", "ZRAM_WORKING_SET_MINIMUM_AGE_SEC", "ensure_uint", "900", false),
  ("mglru.observe", "ZRAM_MGLRU_OBSERVE", "ensure_bool", "1", false),
  ("mglru.ttl_policy", "ZRAM_MGLRU_TTL_POLICY", "_validate_name_token", "observe", false)
]
const setupKeys = ["ZRAM_ENABLE", "ZRAM_LOG_LEVEL", "ZRAM_SWAP_DEVICE", "ZRAM_SYSFS", "ZRAM_RUNTIME_DIR", "ZRAM_LOCK_FILE", "ZRAM_CONTROL_SOCKET", "ZRAM_LEDGER_FILE", "ZRAM_IDENTITY_FILE", "ZRAM_BACKING_RAW_DEVICE", "ZRAM_BACKING_MAPPER_NAME", "ZRAM_BACKING_DEVICE", "ZRAM_BACKING_RESERVE_MIB", "DMCRYPT_EPHEMERAL_CIPHER", "DMCRYPT_EPHEMERAL_KEY_SIZE", "DMCRYPT_EPHEMERAL_HASH", "DMCRYPT_RANDOM_KEY_FILE", "ZRAM_COMPRESSION_ALGORITHM", "ZRAM_ALGORITHM_PARAMS", "ZRAM_TIER1_ENABLE", "ZRAM_TIER1_ALGORITHM", "ZRAM_TIER1_PRIORITY", "ZRAM_TIER1_LEVEL", "ZRAM_TIER2_ENABLE", "ZRAM_TIER2_ALGORITHM", "ZRAM_TIER2_PRIORITY", "ZRAM_TIER2_LEVEL", "ZRAM_TIER3_ENABLE", "ZRAM_TIER3_ALGORITHM", "ZRAM_TIER3_PRIORITY", "ZRAM_TIER3_LEVEL", "ZRAM_SWAP_PRIORITY", "ZRAM_MAX_COMP_STREAMS", "ZRAM_WRITEBACK_ENABLE", "ZRAM_COMPRESSED_WRITEBACK", "ZRAM_WRITEBACK_BATCH_SIZE", "ZRAM_WRITEBACK_BATCH_SIZE_ADAPTIVE", "ZRAM_WRITEBACK_BATCH_SIZE_NORMAL", "ZRAM_WRITEBACK_BATCH_SIZE_ROTATIONAL_MAX", "ZRAM_WRITEBACK_BATCH_SIZE_MAX", "ZRAM_WRITEBACK_LIMIT_ENABLE", "ZRAM_PCT", "ZRAM_MIN_MIB", "ZRAM_MAX_MIB", "ZRAM_MEM_LIMIT_PCT", "ZRAM_WRITEBACK_LIMIT_PCT", "ZRAM_POLICY_CONFIG"]

proc normalizeSecondaryReadback*(text: string): string =
  # Some kernels add the absolute return offset of zcomp_available_show
  # to the current offset in recomp_algorithm_show. sysfs then includes
  # zero-filled gaps of exactly the offset preceding the compressor list.
  # Recognize that specific bounded layout only, never strip arbitrary NULs.
  if text.len > 4096: raise newException(ValueError, "oversized secondary compressor readback")
  if '\0' notin text: return text
  var cursor = 0
  var previous = '0'
  while cursor < text.len:
    let start = cursor
    if text.len - start < 5 or text[start] != '#' or text[start+1] notin {'1','2','3'} or
        text[start+1] <= previous or text[start+2] != ':' or text[start+3] != ' ':
      raise newException(ValueError, "malformed secondary compressor record")
    previous = text[start+1]
    let ending = text.find('\n', start+4)
    if ending < 0: raise newException(ValueError, "incomplete secondary compressor record")
    for ch in text[start..ending]:
      if ch == '\0' or ord(ch) > 127:
        raise newException(ValueError, "invalid secondary compressor record")
    result.add(text[start..ending])
    cursor = ending+1
    let padding = start+4
    if padding > text.len-cursor:
      raise newException(ValueError, "incomplete secondary compressor padding")
    for i in cursor..<cursor+padding:
      if text[i] != '\0':
        raise newException(ValueError, "invalid secondary compressor padding")
    cursor += padding

proc secondaryAlgorithms*(text: string): array[3,string] =
  var normalized: string
  try: normalized = normalizeSecondaryReadback(text)
  except ValueError: return
  var seen: array[3,bool]
  for line in normalized.splitLines():
    let row = line.splitWhitespace()
    if row.len == 0: continue
    if row[0].len != 3 or row[0][0] != '#' or row[0][1] notin {'1','2','3'} or row[0][2] != ':':
      return default(array[3,string])
    let slot = ord(row[0][1]) - ord('1')
    if seen[slot]: return default(array[3,string])
    seen[slot] = true
    for word in row[1..^1]:
      if word.startsWith("[") and word.endsWith("]") and word.len > 2:
        if result[slot].len != 0: return default(array[3,string])
        result[slot] = word[1..^2]

proc safeLogMessage*(value: string): string =
  const limit = 4096
  for ch in value:
    if result.len >= limit - 12:
      result.add("[truncated]")
      break
    result.add(if ch in {'\r','\n'}: ' ' elif ord(ch) < 32 or ord(ch) == 127: '?' else: ch)

proc reject(label: string) {.noreturn.} =
  raise newException(ValueError, "invalid ZRAM configuration: " & label)

proc unsigned*(value: string): uint64 =
  if value.len notin 1..20: reject("unsigned integer")
  for ch in value:
    if ch notin {'0'..'9'}: reject("unsigned integer")
    let digit = uint64(ord(ch) - ord('0'))
    if result > (high(uint64) - digit) div 10: reject("unsigned overflow")
    result = result * 10 + digit

proc u*(cfg: ZramConfig, key: string): uint64 = unsigned(cfg[key])
proc enabled*(cfg: ZramConfig, key: string): bool = cfg[key] == "1"
proc swapPriorityMatches*(expected, actual: int): bool =
  # -1 requests kernel-assigned priority, which is negative. Explicit
  # nonnegative priorities must match exactly, not merely be active.
  if expected == -1: actual < 0
  else: expected in 0..32767 and actual == expected
proc token(value: string): bool =
  if value.len == 0: return false
  for ch in value:
    if ch notin {'a'..'z','A'..'Z','0'..'9','_','.','+','-',':'}:
      return false
  true

proc safePath*(value: string): bool =
  if value.len < 2 or value.len > 4096 or value[0] != '/': return false
  for ch in value:
    if ch notin {'a'..'z','A'..'Z','0'..'9','/','_','.','+','-',':'}: return false
  for part in value.split('/')[1..^1]:
    if part.len == 0 or part in [".", ".."]: return false
  true

proc sameConfigStat(a, b: Stat): bool =
  let am = a.st_mtim
  let bm = b.st_mtim
  let ac = a.st_ctim
  let bc = b.st_ctim
  a.st_dev == b.st_dev and a.st_ino == b.st_ino and a.st_mode == b.st_mode and
    a.st_uid == b.st_uid and a.st_gid == b.st_gid and a.st_nlink == b.st_nlink and
    a.st_size == b.st_size and int64(am.tv_sec) == int64(bm.tv_sec) and
    am.tv_nsec == bm.tv_nsec and int64(ac.tv_sec) == int64(bc.tv_sec) and
    ac.tv_nsec == bc.tv_nsec

proc configBytes(path: string): string =
  if not safePath(path): reject("configuration path")
  let fd = posix.open(path.cstring, O_RDONLY or O_CLOEXEC or O_NONBLOCK or configNoFollow)
  if fd < 0: reject("configuration unavailable")
  defer: discard posix.close(fd)
  var before, after, named: Stat
  if fstat(fd, before) != 0 or not S_ISREG(before.st_mode) or
      before.st_nlink != 1 or (before.st_uid != Uid(0) and before.st_uid != geteuid()) or
      (before.st_mode and Mode(0o022)) != Mode(0) or
      before.st_size < 0 or before.st_size > 65536: reject("configuration ownership or size")
  var buffer: array[8192, char]
  var interrupts = 0
  while result.len <= 65536:
    let amount = min(buffer.len, 65537 - result.len)
    let count = posix.read(fd, addr buffer[0], amount)
    if count < 0:
      if osLastError() == OSErrorCode(EINTR) and interrupts < 64:
        inc interrupts
        continue
      reject("configuration read")
    if count == 0: break
    interrupts = 0
    let offset = result.len
    result.setLen(offset + count)
    copyMem(addr result[offset], addr buffer[0], count)
  if result.len > 65536 or int64(result.len) != int64(before.st_size) or
      fstat(fd, after) != 0 or lstat(path.cstring, named) != 0 or
      not sameConfigStat(before, after) or not sameConfigStat(after, named):
    reject("configuration changed")
  for ch in result:
    if ch == '\0' or (ord(ch) < 32 and ch notin {'\t','\r','\n'}) or ord(ch) == 127:
      reject("configuration control character")

proc identifier(name: string): bool =
  if name.len == 0 or name[0] notin {'a'..'z','A'..'Z'}: return false
  for ch in name:
    if ch notin {'a'..'z','A'..'Z','0'..'9','_','-'}: return false
  true

proc valueText(raw: string): string =
  let value = raw.strip()
  if value.len >= 2 and value[0] == '"' and value[^1] == '"':
    var i = 1
    while i < value.len - 1:
      if value[i] == '\\' and i + 1 < value.len - 1 and value[i+1] in {'\\','"'}:
        inc i
      result.add(value[i])
      inc i
  elif value.len >= 2 and value[0] == '\'' and value[^1] == '\'':
    result = value[1..^2]
  else:
    var stop = value.len
    for i, ch in value:
      if ch in {'#',';'} and (i == 0 or value[i-1] in {' ','\t'}):
        stop = i
        break
    result = value[0..<stop].strip()

proc parsePolicy(text: string): Table[string, string] =
  result = initTable[string, string]()
  var known = initTable[string, bool]()
  var sections = initTable[string, bool]()
  for fixedIndex in 0..<policySchema.len:
    let row = policySchema[fixedIndex]
    known[row[0]] = true
    sections[row[0].split('.')[0]] = true
  var section = ""
  for raw in text.split('\n'):
    if raw.len > 4096: reject("line length")
    let line = raw.strip()
    if line.len == 0 or line[0] in {'#',';'}: continue
    if line[0] == '[':
      let closing = line.find(']')
      if closing < 2: reject("section syntax")
      section = line[1..<closing].toLowerAscii()
      let suffix = line[closing+1..^1].strip()
      if not identifier(section) or not sections.hasKey(section) or
          (suffix.len != 0 and suffix[0] notin {'#',';'}): reject("unknown section")
      continue
    let equal = line.find('=')
    if equal <= 0 or section.len == 0: reject("assignment syntax")
    let key = line[0..<equal].strip().toLowerAscii()
    let full = section & "." & key
    if not identifier(key) or not known.hasKey(full) or result.hasKey(full):
      reject("unknown or duplicate key " & full)
    result[full] = valueText(line[equal+1..^1])

proc sizeBytes(value: string): uint64 =
  if value.len == 0: return 0
  var endAt = 0
  while endAt < value.len and value[endAt] in {'0'..'9'}: inc endAt
  result = unsigned(value[0..<endAt])
  if endAt == value.len: return
  var suffix = value[endAt..^1].toLowerAscii()
  if suffix.endsWith("ib"): suffix.setLen(suffix.len - 2)
  elif suffix.endsWith("b"): suffix.setLen(suffix.len - 1)
  let bits = case suffix
    of "k": 10
    of "m": 20
    of "g": 30
    of "t": 40
    else: reject("size unit")
  if result > high(uint64) shr bits: reject("size overflow")
  result = result shl bits

proc psiUnits(value: string): uint64 =
  let parts = value.split('.')
  if parts.len notin 1..2: reject("PSI decimal")
  var whole = parts[0]
  while whole.len > 1 and whole[0] == '0': whole = whole[1..^1]
  let n = unsigned(whole)
  if n > 100: reject("PSI bound")
  var fraction = 0'u64
  if parts.len == 2:
    if parts[1].len == 0: reject("PSI fraction")
    for ch in parts[1]:
      if ch notin {'0'..'9'}: reject("PSI fraction")
    let digits = (parts[1] & "000000")[0..<6]
    fraction = unsigned(digits)
  result = n * 1000000 + fraction
  if result > 100000000: reject("PSI bound")

proc normalizeValue(kind, value, label: string): string =
  case kind
  of "text": return value
  of "ensure_uint", "ensure_positive_uint", "ensure_percent", "size_percent", "_validate_key_size_bits":
    let n = unsigned(value)
    if ((kind == "ensure_positive_uint" or kind == "size_percent" or kind == "_validate_key_size_bits") and n == 0) or
        (kind == "ensure_percent" and n > 100) or (kind == "size_percent" and n > 300) or
        (kind == "_validate_key_size_bits" and (n mod 8 != 0 or n > 4096)):
      reject(label)
    return $n
  of "ensure_sint":
    let negative = value.startsWith("-")
    let magnitude = unsigned(if negative: value[1..^1] else: value)
    if magnitude > (if negative: 9223372036854775808'u64 else: 9223372036854775807'u64):
      reject(label)
    return (if negative and magnitude > 0: "-" else: "") & $magnitude
  of "ensure_bool":
    if value != "0" and value != "1": reject(label)
    return value
  of "ensure_psi_millionths": return $psiUnits(value)
  of "size_to_bytes": return $sizeBytes(value)
  of "_validate_name_token":
    if not token(value): reject(label)
    return value
  of "_validate_recompression_type":
    if value != "idle" and value != "huge_idle" and value != "huge": reject(label)
    return value
  of "_validate_algorithm_params":
    if value.len > 512: reject(label)
    for word in value.splitWhitespace():
      let parts = word.split('=')
      if parts.len != 2 or not token(parts[0]) or not token(parts[1]): reject(label)
    return value
  of "device", "optional_device", "path", "optional_path":
    if kind.startsWith("optional_") and value.len == 0: return value
    if not safePath(value) or (kind.endsWith("device") and not value.startsWith("/dev/")):
      reject(label)
    return value
  of "log":
    let level = value.toLowerAscii()
    case level
    of "warn": return "warning"
    of "fatal": return "error"
    of "debug", "info", "warning", "error", "none": return level
    else: reject(label)
  else: reject("schema type")

proc canonical(path: string): string =
  try: result = expandFilename(path)
  except OSError: result = path

# Shared kernel namespace recognition: native multipath may insert c<id>.
# Never classify a drive as NVMe using a profile label alone.
proc nvmeNamespaceName*(name: string): bool =
  if not name.startsWith("nvme"): return false
  var i = 4
  let first = i
  while i < name.len and name[i] in {'0'..'9'}: inc i
  if i == first: return false
  if i < name.len and name[i] == 'c':
    inc i
    let start = i
    while i < name.len and name[i] in {'0'..'9'}: inc i
    if i == start: return false
  if i >= name.len or name[i] != 'n': return false
  inc i
  let start = i
  while i < name.len and name[i] in {'0'..'9'}: inc i
  i > start and i == name.len

type NvmeHealth* = object
  warning*, used*, spare*, threshold*: int

proc unknownNvmeHealth*(): NvmeHealth =
  NvmeHealth(warning: -1, used: -1, spare: -1, threshold: -1)

proc nvmeWearFactor*(h: NvmeHealth): cint =
  # Unknown telemetry never derates verified NVMe. Positive health evidence
  # may restrict OPTIONAL writeback, never disable the RAM swap device.
  if h.warning notin -1..255 or h.used notin -1..255 or
      h.spare notin -1..100 or h.threshold notin -1..100: return 100
  if h.warning > 0 or (h.spare >= 0 and h.threshold >= 0 and h.spare < h.threshold):
    return 0
  if h.used >= 100: return 25
  if h.used >= 90: return 50
  if h.used >= 80: return 75
  return 100

proc nvmeHealthKnown*(h: NvmeHealth): bool =
  h.warning >= 0 or h.used >= 0 or (h.spare >= 0 and h.threshold >= 0)

proc nvmeJsonField(node: JsonNode, keys: openArray[string], maximum: int): int =
  result = -1
  for key in keys:
    if not node.hasKey(key): continue
    var value = node[key]
    # Some nvme-cli versions expose warning as a decoded object.
    if key == "critical_warning" and value.kind == JObject and value.hasKey("value"):
      value = value["value"]
    if value.kind != JInt: return -1
    let n = value.getBiggestInt()
    if n < 0 or n > maximum or (result >= 0 and result != int(n)): return -1
    result = int(n)

proc parseNvmeHealth*(data: string): NvmeHealth =
  result = unknownNvmeHealth()
  if data.len == 0 or data.len > 65535: return
  try:
    let node = parseJson(data)
    if node.kind != JObject: return
    result.warning = nvmeJsonField(node, ["critical_warning"], 255)
    result.used = nvmeJsonField(node, ["percent_used","percentage_used"], 255)
    result.spare = nvmeJsonField(node, ["avail_spare","available_spare"], 100)
    result.threshold = nvmeJsonField(node,
      ["spare_thresh","available_spare_threshold","spare_threshold"], 100)
  except CatchableError:
    result = unknownNvmeHealth()

proc nvmeHealthSelfTest*() =
  for name in ["nvme0n1","nvme12n34","nvme0c1n2"]:
    if not nvmeNamespaceName(name): reject("NVMe namespace self-test")
  for name in ["nvme0","nvme0n1p2","nvme0cn1","nvme0n","sda","nvme0c1n2p3"]:
    if nvmeNamespaceName(name): reject("NVMe namespace rejection self-test")
  for row in [
      ("{}",100),("bad JSON",100),
      ("{\"critical_warning\":0,\"percent_used\":79}",100),
      ("{\"critical_warning\":0,\"percent_used\":80}",75),
      ("{\"critical_warning\":0,\"percentage_used\":90}",50),
      ("{\"critical_warning\":0,\"percent_used\":100}",25),
      ("{\"critical_warning\":4}",0),
      ("{\"avail_spare\":9,\"spare_thresh\":10}",0),
      ("{\"available_spare\":10,\"available_spare_threshold\":10}",100),
      ("{\"critical_warning\":{\"value\":8}}",0),
      ("{\"percent_used\":999}",100),
      ("{\"percent_used\":80,\"percentage_used\":0}",100)]:
    if nvmeWearFactor(parseNvmeHealth(row[0])) != cint(row[1]):
      reject("NVMe wear factor self-test")

proc validZramName(value: string): bool =
  if not value.startsWith("zram") or value.len < 5: return false
  for ch in value[4..^1]:
    if ch notin {'0'..'9'}: return false
  true

proc validatePageSpec(value: string, maximum: uint64): string =
  if value.len == 0: return ""
  if uint64(value.len) > maximum: reject("maintenance page indexes")
  var count = 0'u64
  let words = value.splitWhitespace()
  if words.len == 0: reject("maintenance page indexes")
  for word in words:
    if word.startsWith("page_index="):
      discard unsigned(word[11..^1])
      if count == high(uint64): reject("page count overflow")
      inc count
    elif word.startsWith("page_indexes="):
      let pieces = word[13..^1].split('-')
      if pieces.len != 2: reject("page range")
      let low = unsigned(pieces[0])
      let highPage = unsigned(pieces[1])
      if low > highPage or highPage - low >= high(uint64) - count: reject("page range")
      count += highPage - low + 1
    else: reject("page token")
  value

proc normalizePolicy*(input: Table[string,string]): ZramConfig =
  result = initTable[string,string]()
  for fixedIndex in 0..<policySchema.len:
    let row = policySchema[fixedIndex]
    if row[4] and not input.hasKey(row[0]): reject("required key " & row[0])
    result[row[1]] = normalizeValue(row[2], input.getOrDefault(row[0],row[3]),row[0])
  template n(key: string): uint64 = result.u(key)
  template v(key: string): string = result[key]
  template require(test: bool, label: string) =
    if not test: reject(label)
  template ordered(low, high: string) =
    require(n(low) <= n(high), low & " exceeds " & high)
  let device = v("ZRAM_SWAP_DEVICE")
  let name = device.extractFilename
  require(validZramName(name), "zram device")
  if v("ZRAM_SWAP_DEVICE_NAME").len == 0: result["ZRAM_SWAP_DEVICE_NAME"] = name
  require(v("ZRAM_SWAP_DEVICE_NAME") == name, "zram device name mismatch")
  result["ZRAM_SYSFS"] = v("ZRAM_SYSFS_ROOT") / "block" / name
  result["ZRAM_BLOCK_STATE"] = v("ZRAM_DEBUGFS_ROOT") / "zram" / name / "block_state"
  let runtime = v("ZRAM_RUNTIME_DIR")
  require(runtime.startsWith("/run/"), "runtime path")
  for key in ["ZRAM_LOCK_FILE","ZRAM_CONTROL_SOCKET","ZRAM_METRICS_FILE"]:
    if key == "ZRAM_METRICS_FILE" and v(key).len == 0: continue
    require(v(key).startsWith(runtime & "/"), key)
  let metrics = if v("ZRAM_METRICS_FILE").len == 0: runtime / (name & ".metrics")
                else: v("ZRAM_METRICS_FILE")
  # Every mutable state file has a distinct owner and lifetime. A metrics
  # publication must never replace a lock, socket or durable wear ledger.
  let statePaths = [v("ZRAM_LOCK_FILE"), v("ZRAM_CONTROL_SOCKET"), metrics,
    runtime / "controller.state", runtime / "native-compaction.state",
    runtime / "compact.state", runtime / "nvme-health.state",
    v("ZRAM_LEDGER_FILE"), v("ZRAM_IDENTITY_FILE")]
  for i in 0..<statePaths.len:
    for j in i+1..<statePaths.len:
      require(statePaths[i] != statePaths[j] and
        canonical(statePaths[i]) != canonical(statePaths[j]), "state path collision")
  if result.enabled("ZRAM_WRITEBACK_ENABLED"):
    let raw = v("ZRAM_BACKING_RAW_DEVICE")
    let mapper = v("ZRAM_BACKING_DEVICE")
    require(raw.len > 0 and canonical(raw) != canonical(device) and
      canonical(raw) != canonical(mapper) and canonical(mapper) != canonical(device),
      "backing device collision")
    require(mapper == "/dev/mapper/" & v("ZRAM_BACKING_MAPPER_NAME"), "mapper path mismatch")
  require(v("ZRAM_MGLRU_TTL_POLICY") in ["observe","explicit"], "MGLRU policy")
  require(v("ZRAM_HEALTH_GATE") in ["required","advisory","none"], "health gate")
  require(v("ZRAM_INTEGRITY_STATE") in ["available","confidentiality-only","unavailable"], "integrity state")
  require(not result.enabled("ZRAM_INTEGRITY_REQUIRED") or v("ZRAM_INTEGRITY_STATE") == "available", "integrity required")
  for name in ["PRESSURE_SOME","PRESSURE_FULL","EMERGENCY_SOME","EMERGENCY_FULL"]:
    let key = "ZRAM_" & name & "_AVG10_THRESHOLD"
    result[key & "_UNITS"] = $psiUnits(v(key))
  ordered("ZRAM_EMERGENCY_WORK_MAX_PAGES","ZRAM_PRESSURE_WORK_MAX_PAGES")
  ordered("ZRAM_PRESSURE_WORK_MAX_PAGES","ZRAM_WRITEBACK_PASS_PAGES_MAX")
  type CompressorSlot = range[1..3]
  var slots: set[CompressorSlot]
  for tier in 1..3:
    let prefix = "ZRAM_TIER" & $tier
    if result.enabled(prefix & "_ENABLE"):
      let p = n(prefix & "_PRIORITY")
      require(p in 1'u64..3'u64, "recompression priority")
      let slot = CompressorSlot(p)
      require(slot notin slots, "duplicate compressor priority")
      slots.incl(slot)
    ordered(prefix & "_MAX_PAGES_NORMAL",prefix & "_MAX_PAGES_PRESSURE")
    ordered(prefix & "_MAX_PAGES_PRESSURE",prefix & "_MAX_PAGES_EMERGENCY")
  require(n("ZRAM_WORKING_SET_MINIMUM_AGE_SEC") <= 86400, "working-set age exceeds native clock bound")
  require(n("ZRAM_MEM_LIMIT_PERCENT") > 0, "mem_limit_percent")
  ordered("ZRAM_SIZE_MIN_MIB","ZRAM_SIZE_MAX_MIB")
  require(n("ZRAM_SIZE_MAX_MIB") <= high(uint64) shr 20, "logical size overflow")
  require(parseBiggestInt(v("ZRAM_SWAP_PRIORITY")) in -1'i64..32767'i64, "swap priority")
  if result.enabled("ZRAM_WRITEBACK_ENABLED") and result.enabled("ZRAM_WRITEBACK_LIMIT_ENABLE"):
    require(n("ZRAM_WRITEBACK_LIMIT_PCT") > 0, "writeback limit")
  # Kernel writeback and the wear ledger count 4 KiB units. An explicit
  # positive sub-unit limit must not become the zero sentinel for auto/unlimited.
  for key in ["ZRAM_DAILY_WRITEBACK_LIMIT_BYTES","ZRAM_ROLLING_WRITEBACK_LIMIT_BYTES",
              "ZRAM_LIFETIME_WRITEBACK_LIMIT_BYTES"]:
    require(n(key) == 0 or n(key) >= 4096, key)
  ordered("ZRAM_BLOCK_STATE_FALLBACK_LINES","ZRAM_BLOCK_STATE_MAX_LINES")
  ordered("ZRAM_DAEMON_PSI_WINDOW_MIN_US","ZRAM_DAEMON_PSI_WINDOW_MAX_US")
  ordered("ZRAM_DAEMON_FALLBACK_SAMPLE_MIN_SEC","ZRAM_DAEMON_FALLBACK_SAMPLE_MAX_SEC")
  ordered("ZRAM_WRITEBACK_BATCH_SIZE_NORMAL","ZRAM_WRITEBACK_BATCH_SIZE_PRESSURE")
  ordered("ZRAM_WRITEBACK_BATCH_SIZE_PRESSURE","ZRAM_WRITEBACK_BATCH_SIZE_EMERGENCY")
  ordered("ZRAM_WRITEBACK_MAX_PAGES_PRESSURE","ZRAM_WRITEBACK_MAX_PAGES_EMERGENCY")
  ordered("ZRAM_EMERGENCY_MEM_AVAILABLE_PCT","ZRAM_PRESSURE_MEM_AVAILABLE_PCT")
  ordered("ZRAM_PRESSURE_SOME_AVG10_THRESHOLD_UNITS","ZRAM_EMERGENCY_SOME_AVG10_THRESHOLD_UNITS")
  ordered("ZRAM_PRESSURE_FULL_AVG10_THRESHOLD_UNITS","ZRAM_EMERGENCY_FULL_AVG10_THRESHOLD_UNITS")
  ordered("ZRAM_EMERGENCY_IDLE_AGE_SEC","ZRAM_PRESSURE_IDLE_AGE_SEC")
  ordered("ZRAM_PRESSURE_IDLE_AGE_SEC","ZRAM_IDLE_AGE_SEC")
  for key in ["ZRAM_IDLE_AGE_SEC","ZRAM_PRESSURE_IDLE_AGE_SEC","ZRAM_EMERGENCY_IDLE_AGE_SEC"]:
    require(n(key) == 0 or n(key) >= n("ZRAM_HOT_AGE_SEC"), key)
  for suffix in ["","_NORMAL","_PRESSURE","_EMERGENCY","_ROTATIONAL_MAX"]:
    let key = "ZRAM_WRITEBACK_BATCH_SIZE" & suffix
    ordered(key,"ZRAM_WRITEBACK_BATCH_SIZE_MAX")
    ordered(key,"ZRAM_WRITEBACK_BATCH_SIZE")
  for suffix in ["PRESSURE","EMERGENCY"]:
    ordered("ZRAM_WRITEBACK_MAX_PAGES_" & suffix,"ZRAM_WRITEBACK_PASS_PAGES_MAX")
    for kind in ["BATCH_SIZE","MAX_PAGES"]:
      ordered("ZRAM_IO_PSI_" & kind & "_" & suffix,"ZRAM_WRITEBACK_" & kind & "_" & suffix)
  for kind in ["BATCH_SIZE","MAX_PAGES"]:
    ordered("ZRAM_IO_PSI_" & kind & "_PRESSURE","ZRAM_IO_PSI_" & kind & "_EMERGENCY")
  ordered("ZRAM_DAEMON_PSI_WINDOW_MIN_US","ZRAM_DAEMON_PSI_WINDOW_US")
  ordered("ZRAM_DAEMON_PSI_WINDOW_US","ZRAM_DAEMON_PSI_WINDOW_MAX_US")
  ordered("ZRAM_DAEMON_PSI_SOME_STALL_US","ZRAM_DAEMON_PSI_WINDOW_US")
  ordered("ZRAM_DAEMON_PSI_FULL_STALL_US","ZRAM_DAEMON_PSI_WINDOW_US")
  for key in ["POLL_TIMEOUT","PRESSURE_COOLDOWN","EMERGENCY_COOLDOWN","RECOVERY_HYSTERESIS",
              "FALLBACK_SAMPLE_MIN","FALLBACK_SAMPLE_MAX","ENTRY_DWELL","MIN_DWELL"]:
    ordered("ZRAM_DAEMON_" & key & "_SEC","ZRAM_DAEMON_SECONDS_MAX")
  ordered("ZRAM_DAEMON_EMERGENCY_COOLDOWN_SEC","ZRAM_DAEMON_PRESSURE_COOLDOWN_SEC")
  require(n("ZRAM_DAEMON_PSI_WINDOW_US") <= 10000000 and n("ZRAM_DAEMON_SECONDS_MAX") <= 86400,
    "native reactor bounds")
  require(not result.enabled("ZRAM_DAEMON_ENABLED") or
    n("ZRAM_DAEMON_PSI_SOME_STALL_US") > 0 or n("ZRAM_DAEMON_PSI_FULL_STALL_US") > 0,
    "missing PSI threshold")
  require(n("ZRAM_WRITEBACK_SPEC_MAX_BYTES") <= 65536, "native writeback spec bound")
  result["ZRAM_MAINTENANCE_PAGE_INDEXES"] =
    validatePageSpec(v("ZRAM_MAINTENANCE_PAGE_INDEXES"), n("ZRAM_WRITEBACK_SPEC_MAX_BYTES"))

proc loadPolicy*(path: string): ZramConfig = normalizePolicy(parsePolicy(configBytes(path)))

type SetupDefaults* = object
  enabled*: bool
  reserveMib*: uint64

proc loadSetupDefaults*(path: string): SetupDefaults =
  let contents = configBytes(path)
  var values = initTable[string,string]()
  result = SetupDefaults(enabled: true, reserveMib: 128)
  for raw in contents.split('\n'):
    if raw.len > 511: reject("setup line length")
    let line = raw.strip()
    if line.len == 0 or line[0] == '#': continue
    let equal = raw.find('=')
    if equal <= 0: reject("setup assignment")
    let key = raw[0..<equal]
    if key notin setupKeys or values.hasKey(key): reject("setup key")
    var value = raw[equal+1..^1]
    if value.endsWith("\r"): value.setLen(value.len - 1)
    if value.len >= 2 and value[0] == '"' and value[^1] == '"': value = value[1..^2]
    for ch in value:
      if ch notin {'a'..'z','A'..'Z','0'..'9','_','.','/','+','-',':','=',' '}:
        reject("setup value")
    values[key] = value
  if values.hasKey("ZRAM_ENABLE"):
    if values["ZRAM_ENABLE"] notin ["0","1"]: reject("setup enable")
    result.enabled = values["ZRAM_ENABLE"] == "1"
  if values.hasKey("ZRAM_BACKING_RESERVE_MIB"):
    result.reserveMib = unsigned(values["ZRAM_BACKING_RESERVE_MIB"])
    if result.reserveMib > high(uint64) shr 20: reject("backing reserve overflow")

proc setupEnabled*(path: string): bool = loadSetupDefaults(path).enabled

when isMainModule:
  proc main(): int =
    if paramCount() != 2 or paramStr(1) notin ["--normalize","--setup-enabled"]: return 64
    try:
      if paramStr(1) == "--setup-enabled":
        stdout.writeLine(if setupEnabled(paramStr(2)): "1" else: "0")
      else:
        let cfg = loadPolicy(paramStr(2))
        var resultNode = newJObject()
        # Decimal strings preserve every uint64 exactly through JSON.
        for key, value in cfg.pairs: resultNode[key] = newJString(value)
        stdout.writeLine($resultNode)
      return 0
    except CatchableError as err:
      stderr.writeLine(err.msg)
      return 65
  quit(main())
