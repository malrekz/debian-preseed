#!/bin/sh
# Destructive selection is fail-closed. Defaults are candidate sets, never an
# implicit authorization to erase the first enumerated disk.
set -eu

log() { printf '[detect-disk] %s\n' "$*" >&2; }
fatal() {
  detect_disk_message=$(printf '%s' "$*" | tr '\r\n\t' '   ')
  log "fatal: $detect_disk_message"
  if [ -c /dev/tty4 ] && [ -w /dev/tty4 ]; then
    printf '[detect-disk] fatal: %s\n' "$detect_disk_message" >/dev/tty4 || :
  fi
  if [ -c /dev/console ] && [ -w /dev/console ]; then
    printf '[detect-disk] fatal: %s\n' "$detect_disk_message" >/dev/console || :
  fi
  if command -v logger >/dev/null 2>&1; then
    logger -t preseed-detect-disk "fatal: $detect_disk_message" 2>/dev/null || :
  fi
  exit 1
}
disk_is_block() { [ -b "$1" ]; }

is_install_disk_name() {
  case "$1" in
    loop*|ram*|dm-*|md*|*boot*|*rpmb*) return 1 ;;
    nvme[0-9]*n[0-9]*|mmcblk[0-9]*) case "$1" in *p[0-9]*) return 1 ;; esac ;;
    sd*|vd*|xvd*) case "$1" in *[0-9]) return 1 ;; esac ;;
    *) return 1 ;;
  esac
  return 0
}

# Resolve partitions and device-mapper/RAID backing devices without depending on
# lsblk being present in the initrd. The depth bound also rejects corrupt cycles.
disk_uses() (
  name=$1; wanted=$2; depth=${3:-0}
  [ "$depth" -lt 16 ] || exit 0
  [ "$name" != "$wanted" ] || exit 0
  sys=$disk_sys_root/$name
  if [ -f "$sys/partition" ]; then
    parent=$(readlink -f "$sys") || exit 0
    parent=${parent%/*}; parent=${parent##*/}
    [ "$parent" != "$wanted" ] || exit 0
  fi
  for slave in "$sys/slaves/"*; do
    [ -e "$slave" ] || continue
    disk_uses "${slave##*/}" "$wanted" "$((depth + 1))" && exit 0
  done
  exit 1
)

disk_is_reserved_label() {
  upper=$(printf '%s' "$1" | tr '[:lower:]' '[:upper:]')
  case "$upper" in
    DEBIAN_CACHE|DEBIAN_CACHE_*|DEBIAN_SECRETS|DEBIAN_SECRETS_*) return 0 ;;
  esac
  return 1
}

disk_blkid_is_busybox() {
  blkid_path=$(command -v blkid 2>/dev/null || true)
  case "$blkid_path" in
    /*)
      blkid_real=$(readlink -f "$blkid_path" 2>/dev/null || printf '%s' "$blkid_path")
      if [ -e /bin/busybox ]; then
        busybox_real=$(readlink -f /bin/busybox 2>/dev/null || printf '/bin/busybox')
        [ "$blkid_real" != "$busybox_real" ] || return 0
      fi
      case "${blkid_real##*/}" in
        busybox|busybox.*) return 0 ;;
      esac
      ;;
  esac
  return 1
}

disk_is_external_bus() (
  base=$(readlink -f "$disk_sys_root/$1") || exit 1
  current=$base
  depth=0
  while [ "$depth" -lt 32 ]; do
    if [ -L "$current/subsystem" ]; then
      subsys=$(readlink -f "$current/subsystem" 2>/dev/null || readlink "$current/subsystem" 2>/dev/null || printf '')
      subsys_name=${subsys##*/}
      case "$subsys_name" in
        usb|thunderbolt) exit 0 ;;
        pci)
          if [ -r "$current/removable" ]; then
            rem_val=$(cat "$current/removable" 2>/dev/null || printf '')
            [ "$rem_val" = removable ] && exit 0
          fi
          if [ -r "$current/external_facing" ]; then
            ext_val=$(cat "$current/external_facing" 2>/dev/null || printf '')
            ext_val=$(printf '%s' "$ext_val" | tr '[:upper:]' '[:lower:]')
            case "$ext_val" in
              1|yes|true) exit 0 ;;
            esac
          fi
          ;;
      esac
    fi
    case "$current" in
      /|'') break ;;
    esac
    parent=${current%/*}
    [ -n "$parent" ] || parent=/
    [ "$parent" != "$current" ] || break
    current=$parent
    depth=$((depth + 1))
  done
  exit 1
)

# Reserved storage is never an installation target, regardless of optional
# caching policy or a USB bridge reporting removable=0. Inspect GPT names
# as well as filesystem labels; a damaged filesystem must not defeat protection.
disk_check_export_reserved() (
  while IFS= read -r entry; do
    case "$entry" in
      LABEL=*)
        if disk_is_reserved_label "${entry#LABEL=}"; then exit 1; fi
        ;;
      PART_ENTRY_NAME=*)
        if disk_is_reserved_label "${entry#PART_ENTRY_NAME=}"; then exit 1; fi
        ;;
    esac
  done
)

disk_check_busybox_reserved() (
  node=$1
  [ -r "$node" ] || exit 1
  if raw=$(blkid "$node" 2>/dev/null); then
    parsed=$(printf '%s\n' "$raw" | LC_ALL=C awk '
      {
        line=$0
        sub(/^[^:]*:[ \t]*/, "", line)
        while (match(line, /(LABEL|PARTLABEL)="[^"]*"/)) {
          token=substr(line, RSTART, RLENGTH)
          eq=index(token, "=")
          key=substr(token, 1, eq-1)
          val=substr(token, eq+2, length(token)-eq-2)
          if (key == "PARTLABEL") key = "PART_ENTRY_NAME"
          print key "=" val
          line=substr(line, RSTART+RLENGTH)
        }
      }
    ') || exit 1
    printf '%s\n' "$parsed" | disk_check_export_reserved || exit 1
    exit 0
  else
    status=$?
    [ "$status" -eq 2 ] || exit 1
  fi
)

disk_check_reserved_member() (
  member=$1
  node=$disk_dev_root/${member##*/}
  disk_is_block "$node" || exit 1
  if [ -f "$member/uevent" ]; then
    while IFS= read -r entry; do
      case "$entry" in
        PARTNAME=*)
          if disk_is_reserved_label "${entry#PARTNAME=}"; then
            log "excluded reserved partition label on $node"
            exit 1
          fi
          ;;
      esac
    done <"$member/uevent"
  fi
  if disk_blkid_is_busybox; then
    disk_check_busybox_reserved "$node" || exit 1
    exit 0
  fi
  # The low-level probe avoids stale blkid cache entries. Status 2 means no
  # recognizable signature. Status 8 indicates ambivalent leftover signatures
  # on a previously used disk: re-probe with blkid -o export so non-reserved
  # internal disks stay reinstallable while any reserved label fails closed.
  if signature=$(blkid -p -o export "$node" 2>/dev/null); then
    printf '%s\n' "$signature" | disk_check_export_reserved || {
      log "excluded reserved Debian storage signature on $node"
      exit 1
    }
  else
    status=$?
    case "$status" in
      2) exit 0 ;;
      8)
        if reprobe=$(blkid -o export "$node" 2>/dev/null); then
          printf '%s\n' "$reprobe" | disk_check_export_reserved || {
            log "excluded reserved Debian storage signature on ambivalent member $node"
            exit 1
          }
          log "allowing non-reserved member $node after ambivalent blkid -p exit 8"
          exit 0
        else
          reprobe_status=$?
          if [ "$reprobe_status" -eq 2 ]; then
            log "allowing non-reserved member $node with no unambiguous label after blkid -p exit 8"
            exit 0
          fi
          log "failed closed on uninspectable ambivalent signature for $node (status=$reprobe_status)"
          exit 1
        fi
        ;;
      *)
        log "failed closed on blkid probe error for $node (status=$status)"
        exit 1
        ;;
    esac
  fi
)

disk_check_reserved_storage() (
  command -v blkid >/dev/null 2>&1 || exit 1
  base=$(readlink -f "$disk_sys_root/$1") || exit 1
  disk_check_reserved_member "$base" || exit 1
  for child in "$base/"*; do
    [ -f "$child/partition" ] || continue
    disk_check_reserved_member "$child" || exit 1
  done
)

disk_safe() (
  disk=$1
  disk_is_block "$disk" || exit 1
  name=${disk##*/}
  is_install_disk_name "$name" || exit 1
  sys=$disk_sys_root/$name
  [ -d "$sys" ] && [ ! -e "$sys/partition" ] || exit 1
  [ "$(cat "$sys/removable")" = 0 ] || { log "excluded removable disk $disk"; exit 1; }
  [ "$(cat "$sys/ro")" = 0 ] || { log "excluded read-only disk $disk"; exit 1; }
  if disk_is_external_bus "$name"; then
    log "excluded external-bus disk $disk"
    exit 1
  fi
  sectors=$(cat "$sys/size")
  case "$sectors" in ''|*[!0-9]*) exit 1 ;; esac
  [ "$sectors" -gt 0 ] || exit 1
  # Linux sysfs size is ALWAYS measured in 512-byte units. Do not multiply by
  # logical_block_size: that would overestimate 4Kn disks by a factor of eight.
  case "$(cat "$sys/queue/logical_block_size")" in 512|4096) ;; *) log 'unsupported logical sector size'; exit 1 ;; esac
  while read -r source mountpoint rest; do
    case "$source" in "$disk_dev_root/"*)
      resolved=$(readlink -f "$source") || exit 1
      if disk_uses "${resolved##*/}" "$name"; then
        log "excluded mounted disk $disk (mountpoint $mountpoint)"; exit 1
      fi ;;
    esac
  done <"$disk_mounts"
  while read -r source rest; do
    case "$source" in "$disk_dev_root/"*)
      resolved=$(readlink -f "$source") || exit 1
      if disk_uses "${resolved##*/}" "$name"; then log "excluded active swap disk $disk"; exit 1; fi ;;
    esac
  done <"$disk_swaps"
  # Bootloader-selected hd-media remains protected even if /hd-media was
  # unmounted. This supplements, rather than replaces, the mounted-device test.
  set -f
  cmdline=$(cat "$disk_cmdline") || exit 1
  for arg in $cmdline; do
    case "$arg" in shared/enter_device=*|cdrom-detect/cdrom_device=*|iso-scan/device=*)
      source=${arg#*=}
      case "$source" in "$disk_dev_root/"*)
        resolved=$(readlink -f "$source") || exit 1
        if disk_uses "${resolved##*/}" "$name"; then log "excluded installer boot media $disk"; exit 1; fi ;;
      esac ;;
    esac
  done
  set +f
  # Refuse active holders on either the whole disk or any of its partitions.
  for member in "$disk_sys_root/"*; do
    [ -e "$member" ] || continue
    disk_uses "${member##*/}" "$name" || continue
    for holder in "$member/holders/"*; do
      [ ! -e "$holder" ] || { log "excluded disk with active holders $disk"; exit 1; }
    done
  done
  # Exclude reserved external media even if it is currently unmounted.
  disk_check_reserved_storage "$name" || {
    log "excluded reserved Debian storage or uninspectable signatures on $disk"; exit 1;
  }
  # A mounted multi-device Btrfs filesystem may list only one member in mounts.
  for member in "$disk_btrfs_root/"*/devices/*; do
    [ -e "$member" ] || continue
    if disk_uses "${member##*/}" "$name"; then log "excluded mounted Btrfs member $disk"; exit 1; fi
  done
)

disk_canonical() (
  resolved=$(readlink -f "$1") || exit 1
  case "$resolved" in "$disk_dev_root/"*) ;; *) exit 1 ;; esac
  leaf=${resolved#"$disk_dev_root/"}
  case "$leaf" in ''|*/*|*[!A-Za-z0-9_.-]*) exit 1 ;; esac
  disk_safe "$resolved" || exit 1
  printf '%s\n' "$resolved"
)

disk_identity() (
  disk=$(disk_canonical "$1") || exit 1
  disk_current_identity "$disk"
)

# Recheck an already authorized disk after the installer has created its own
# mounts/mappings. This does not select a disk or authorize a new target.
disk_current_identity() (
  disk=$(readlink -f "$1") || exit 1
  case "$disk" in "$disk_dev_root/"*) ;; *) exit 1 ;; esac
  leaf=${disk#"$disk_dev_root/"}
  case "$leaf" in ''|*/*|*[!A-Za-z0-9_.-]*) exit 1 ;; esac
  disk_is_block "$disk" && is_install_disk_name "$leaf" || exit 1
  sys=$disk_sys_root/${disk##*/}
  [ -d "$sys" ] && [ ! -e "$sys/partition" ] || exit 1
  sequence=$(cat "$sys/diskseq") || exit 1
  case "$sequence" in ''|*[!0-9]*) exit 1 ;; esac
  device_number=$(cat "$sys/dev") || exit 1
  case "$device_number" in *[!0-9:]*|:*|*:) exit 1 ;; *:*) ;; *) exit 1 ;; esac
  sectors=$(cat "$sys/size") || exit 1
  logical=$(cat "$sys/queue/logical_block_size") || exit 1
  identifiers=
  for field in wwid device/wwid device/serial; do
    [ -r "$sys/$field" ] || continue
    value=$(cat "$sys/$field") || exit 1
    identifiers="${identifiers}${field}=${value};"
  done
  # All fallible producers ran above, outside the pipeline. printf has only
  # validated arguments; sha256sum status is the status of this function.
  sequence_after=$(cat "$sys/diskseq") || exit 1
  [ "$sequence" = "$sequence_after" ] || exit 1
  printf 'device=%s\nsequence=%s\nnumber=%s\nsectors512=%s\nlogical=%s\nids=%s\n' \
    "$disk" "$sequence" "$device_number" "$sectors" "$logical" "$identifiers" | sha256sum
)

disk_verify_identity() (
  record=$2
  [ -f "$record" ] && [ ! -L "$record" ] || exit 1
  current=$(disk_current_identity "$1") || exit 1
  printf '%s\n' "$current" | cmp -s - "$record" || exit 1
  [ "$#" -lt 3 ] || disk_member_of "$1" "$3"
)

disk_member_of() (
  selected=$(readlink -f "$1") || exit 1
  member=$(readlink -f "$2") || exit 1
  depth=0
  while [ "$depth" -lt 16 ]; do
    disk_is_block "$member" || exit 1
    [ "$member" != "$selected" ] || exit 0
    case "$member" in "$disk_dev_root/"*) ;; *) exit 1 ;; esac
    leaf=${member#"$disk_dev_root/"}
    case "$leaf" in ''|*/*|*[!A-Za-z0-9_.-]*) exit 1 ;; esac
    sys=$disk_sys_root/$leaf
    if [ -f "$sys/partition" ]; then
      parent=$(readlink -f "$sys") || exit 1
      parent=${parent%/*}
      member=$disk_dev_root/${parent##*/}
    else
      backing=
      for slave in "$sys/slaves/"*; do
        [ -e "$slave" ] || continue
        [ -z "$backing" ] || exit 1
        backing=$disk_dev_root/${slave##*/}
      done
      [ -n "$backing" ] || exit 1
      member=$backing
    fi
    depth=$((depth + 1))
  done
  exit 1
)

detect_disk_main() {
  # These are not configurable environment overrides. Unit tests load the
  # functions without executing main and substitute private fixture roots.
  disk_sys_root=/sys/class/block
  disk_dev_root=/dev
  disk_mounts=/proc/mounts
  disk_swaps=/proc/swaps
  disk_cmdline=/proc/cmdline
  disk_btrfs_root=/sys/fs/btrfs
  detect_disk_select "$@"
}

detect_disk_select() {
  if [ "${1:-}" = --identity ]; then disk_identity "$2"; return; fi
  if [ "${1:-}" = --verify-identity ]; then shift; disk_verify_identity "$@"; return; fi
  if [ -n "${DEV_INSTALL_DISK:-}" ]; then
    disk_canonical "$DEV_INSTALL_DISK" || fatal 'explicit install disk is unavailable, unsafe, mounted, or installation media'
    return 0
  fi
  pattern=${INSTALL_DISK_CANDIDATES:-}
  [ -n "$pattern" ] || fatal 'INSTALL_DISK_CANDIDATES is required'
  chosen=
  # Deliberate glob expansion of validated device candidates, not eval.
  for candidate in $pattern; do
    if canonical=$(disk_canonical "$candidate"); then
      [ "$canonical" != "$chosen" ] || continue
      [ -z "$chosen" ] || fatal "ambiguous install disks: $chosen and $canonical; provide an explicit safe device"
      chosen=$canonical
    else
      log "skipped ineligible install disk candidate $candidate"
    fi
  done
  [ -n "$chosen" ] || fatal 'no safe install disk matches the selected class'
  log "selected unambiguous internal install disk $chosen"
  printf '%s\n' "$chosen"
}

detect_disk_main "$@"
