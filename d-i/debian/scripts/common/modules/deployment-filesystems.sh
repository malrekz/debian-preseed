#!/bin/sh
# Native full-volume stream backends. Only installer-owned, explicitly prepared
# public staging volumes are accepted. Never use /target, the cache itself,
# a live mounted subvolume, swap, EFI, a secrets partition or a raw disk image.
# This module does not authorize activation of restored system state.

deployment_volume_backend() (
  case "$1:$2" in
    root:btrfs|root-home:btrfs|srv:btrfs|usr-local:btrfs|var-spool:btrfs|\
    home:btrfs|home-documents:btrfs|home-downloads:btrfs|home-public:btrfs|\
    home-pictures:btrfs|home-workspace:btrfs|home-syncthing:btrfs|opt:btrfs|\
    data:btrfs|pool:btrfs|boot:btrfs)
      printf '%s\n' btrfs-full-v1 ;;
    root:xfs|home:xfs|opt:xfs|data:xfs|pool:xfs|srv:xfs)
      printf '%s\n' xfs-level0-v1 ;;
    root:ext4|home:ext4|opt:ext4|data:ext4|pool:ext4|srv:ext4|boot:ext4|\
    root:f2fs|home:f2fs|opt:f2fs|data:f2fs|pool:f2fs|srv:f2fs)
      printf '%s\n' pax-v1 ;;
    *) exit 1 ;;
  esac
)

# A plan describes the exact set of sanitized persistent volumes. Device
# paths/UUIDs, arbitrary names and untrusted mountpoint paths are not serialized.
deployment_volume_plan_validate() (
  plan=$1
  external_private_file "$plan" || exit 1
  bytes=$(external_regular_size "$plan") || exit 1
  [ "$bytes" -gt 0 ] && [ "$bytes" -le 16384 ] || exit 1
  LC_ALL=C awk -F '\t' '
    NF!=2 || $1 !~ /^[a-z][a-z-]*$/ || $2 !~ /^(btrfs|xfs|ext4|f2fs)$/ ||
      seen[$1]++ || ++n>32 {bad=1; exit 2}
    END {if(bad || !n) exit 2}
  ' "$plan" || exit 1
  while IFS="$(printf '\t')" read -r role fs || [ -n "$role$fs" ]; do
    deployment_volume_backend "$role" "$fs" >/dev/null || exit 1
  done <"$plan"
)

deployment_stage_open() (
  umask 077
  purpose=$1
  case "$purpose" in capture|restore) ;; *) exit 1 ;; esac
  state=$(installer_runtime_state_dir) || exit 1
  external_private_directory "$state" || exit 1
  external_digest_valid "$INSTALLER_RELEASE_ID" || exit 1
  stage=$(mktemp -d "$state/.deployment-stage.XXXXXX") || exit 1
  if ! mkdir -m 0700 "$stage/volumes" ||
     ! printf 'deployment-stage-v1\t%s\t%s\n' "$purpose" "$INSTALLER_RELEASE_ID" >"$stage/identity"; then
    rm -f "$stage/identity"
    rmdir "$stage/volumes" "$stage" 2>/dev/null || :
    exit 1
  fi
  printf '%s\n' "$stage"
)

deployment_stage_validate() (
  stage=$1; purpose=$2
  case "$purpose" in capture|restore) ;; *) exit 1 ;; esac
  state=$(installer_runtime_state_dir) || exit 1
  case "$stage" in "$state"/.deployment-stage.*) ;; *) exit 1 ;; esac
  name=${stage#"$state"/.deployment-stage.}
  case "$name" in ''|*[!A-Za-z0-9]*) exit 1 ;; esac
  [ "${#name}" -eq 6 ] || exit 1
  external_private_directory "$state" &&
    external_private_directory "$stage" &&
    external_private_directory "$stage/volumes" &&
    external_private_file "$stage/identity" || exit 1
  [ "$(external_regular_size "$stage/identity")" -le 256 ] || exit 1
  [ "$(cat "$stage/identity")" = "$(printf 'deployment-stage-v1\t%s\t%s' "$purpose" "$INSTALLER_RELEASE_ID")" ] || exit 1
  deployment_volume_plan_validate "$stage/layout.tsv"
)

# A caller must explicitly prepare and audit a public tree, then seal its
# exact role plan. This marker is an installer-owned phase contract, NOT a
# claim that arbitrary files can be sanitized by scanning for key names.
deployment_stage_public_ready() (
  stage=$1
  deployment_stage_validate "$stage" capture || exit 1
  external_private_file "$stage/public.ready" || exit 1
  [ "$(external_regular_size "$stage/public.ready")" = 65 ] || exit 1
  digest=$(deployment_digest "$stage/layout.tsv") || exit 1
  [ "$(cat "$stage/public.ready")" = "$digest" ]
)

deployment_stage_probe_volume() (
  stage=$1; purpose=$2; role=$3; fs=$4
  deployment_stage_validate "$stage" "$purpose" || exit 1
  deployment_volume_backend "$role" "$fs" >/dev/null || exit 1
  LC_ALL=C awk -F '\t' -v role="$role" -v fs="$fs" \
    '$1==role && $2==fs {n++} END {exit !(n==1)}' "$stage/layout.tsv" || exit 1
  mountpoint=$stage/volumes/$role
  [ -d "$mountpoint" ] && [ ! -L "$mountpoint" ] &&
    [ "$(readlink -f "$mountpoint")" = "$mountpoint" ] || exit 1
  installer_mounts_find_record "$mountpoint" /proc/mounts || exit 1
  [ "$INSTALLER_MOUNT_FSTYPE" = "$fs" ] || exit 1
  case ",$INSTALLER_MOUNT_OPTIONS," in *,rw,*) ;; *) exit 1 ;; esac
  case "$fs:,$INSTALLER_MOUNT_OPTIONS," in btrfs:*,subvolid=5,*) ;; btrfs:*) exit 1 ;; esac
  device=$(readlink -f "$INSTALLER_MOUNT_SOURCE") || exit 1
  case "$device" in /dev/*) ;; *) exit 1 ;; esac
  [ -b "$device" ] || exit 1
  # Pin the filesystem identity and reject reserved media, even if an
  # accidental caller has mounted it at a staging pathname.
  metadata=$(blkid -p -o export "$device" 2>/dev/null) || exit 1
  uuid=$(printf '%s\n' "$metadata" | sed -n 's/^UUID=//p')
  external_uuid_valid "$uuid" || exit 1
  [ "$(printf '%s\n' "$metadata" | sed -n 's/^TYPE=//p')" = "$fs" ] || exit 1
  label=$(printf '%s\n' "$metadata" | sed -n 's/^LABEL=//p')
  case "$label" in DEBIAN_CACHE|DEBIAN_SECRETS) exit 1 ;; esac
  case "$fs" in
    btrfs) external_mounted_single_device "$mountpoint" "$device" "$uuid" || exit 1 ;;
  esac
  number=$(cat "/sys/class/block/${device##*/}/dev") || exit 1
  case "$number" in ''|*[!0-9:]*) exit 1 ;; esac
  # mountinfo also detects bind aliases whose source is not a /dev pathname.
  # Btrfs uses anonymous device numbers for separate subvolumes; the UUID,
  # single-device membership and canonical source check remain mandatory.
  LC_ALL=C awk -v target="$mountpoint" -v number="$number" -v fs="$fs" '
    $5==target {if(++count!=1) bad=1; id=$3; if(fs!="btrfs" && id!=number) bad=1; next}
    {other[$3]++}
    END {if(bad || count!=1 || other[id]) exit 1}
  ' /proc/self/mountinfo || exit 1
  # Reject all other mounts of this device and nested mounts. No source on
  # /target or DEBIAN_CACHE may pass this gate.
  while read -r other path type options rest; do
    [ "$path" != "$mountpoint" ] || continue
    case "$path" in "$mountpoint"/*) exit 1 ;; esac
    case "$other" in
      /dev/*)
        canonical=$(readlink -f "$other") || exit 1
        [ "$canonical" != "$device" ] || exit 1 ;;
    esac
  done </proc/mounts
  printf '%s\t%s\t%s\n' "$mountpoint" "$number" "$uuid"
)

# Register only a mount prepared by the staging owner, after successful
# filesystem creation or public-tree preparation. Subsequent use must match
# the exact device and filesystem identity, not merely the mountpoint name.
deployment_stage_register_volume() (
  umask 077
  stage=$1; purpose=$2; role=$3; fs=$4
  identity=$(deployment_stage_probe_volume "$stage" "$purpose" "$role" "$fs") || exit 1
  receipt=$stage/$role.device
  [ ! -e "$receipt" ] && [ ! -L "$receipt" ] || exit 1
  (set -C; printf '%s\n' "$identity" >"$receipt")
)

deployment_stage_volume() (
  stage=$1; purpose=$2; role=$3; fs=$4
  identity=$(deployment_stage_probe_volume "$stage" "$purpose" "$role" "$fs") || exit 1
  receipt=$stage/$role.device
  external_private_file "$receipt" || exit 1
  [ "$(external_regular_size "$receipt")" -le 1024 ] &&
    [ "$(cat "$receipt")" = "$identity" ] || exit 1
  printf '%s\n' "$stage/volumes/$role"
)

deployment_loop_identity() (
  loop=$1; backing=$2
  case "$loop" in /dev/loop[0-9]*) ;; *) exit 1 ;; esac
  case "${loop#/dev/loop}" in ''|*[!0-9]*) exit 1 ;; esac
  [ -b "$loop" ] && external_private_file "$backing" &&
    [ "$(readlink -f "$backing")" = "$backing" ] || exit 1
  sys=/sys/class/block/${loop##*/}/loop/backing_file
  [ -r "$sys" ] && [ "$(cat "$sys")" = "$backing" ]
)

deployment_loop_free() (
  candidate=$1
  case "$candidate" in /dev/loop[0-9]*) ;; *) exit 1 ;; esac
  case "${candidate#/dev/loop}" in ''|*[!0-9]*) exit 1 ;; esac
  [ -b "$candidate" ] &&
    [ ! -e "/sys/class/block/${candidate##*/}/loop/backing_file" ]
)


# Scratch capacity is derived from the caller's public-tree/stream byte
# estimates, never from a cached device path. Leave at least half the
# available target capacity for native installation and final activation.
# The files are sparse, but the aggregate logical allocation is bounded.
deployment_stage_size_plan() (
  layout=$1; demand=$2; available=$3; allocation_policy=${4:-public}
  case "$allocation_policy" in public|personal) ;; *) exit 1 ;; esac
  deployment_volume_plan_validate "$layout" &&
    external_private_file "$demand" || exit 1
  [ "$(external_regular_size "$demand")" -le 16384 ] || exit 1
  case "$available" in ''|*[!0-9]*) exit 1 ;; esac
  [ "${#available}" -le 15 ] || exit 1
  LC_ALL=C awk -F '\t' -v free="$available" -v policy="$allocation_policy" '
    FILENAME==ARGV[1] {
      role[++n]=$1; fs[$1]=$2
      next
    }
    NF!=2 || !($1 in fs) || seen[$1]++ ||
      $2!~/^(0|[1-9][0-9]*)$/ || length($2)>14 {bad=1; next}
    {bytes[$1]=$2}
    END {
      if(bad || !("root" in fs)) exit 2
      if(policy=="personal" && (n!=1 || fs["root"]!="btrfs")) exit 2
      for(i=1;i<=n;i++) {
        r=role[i]
        if(seen[r]!=1) exit 2
        # The minimum covers formatter metadata, notably modern XFS.
        logical=int((bytes[r]+1048575)/1048576)
        mib[r]=2*logical+512
        if(policy=="personal") mib[r]=logical+int((logical+3)/4)+512
        if(r=="root" && mib[r]<2048) mib[r]=2048
        if(mib[r]>(policy=="personal"?1048576:65536)) exit 2
        total+=mib[r]
      }
      if(policy=="personal") {
        # The private portable stream is sparse-backed, and the final
        # destination budget is checked independently after receive.
        if(total*1024+65536>free) exit 2
      } else if(total>131072 || total*1024>int(free/2)) exit 2
      for(i=1;i<=n;i++) {
        r=role[i]
        printf "%s\t%s\t%.0f\n",r,fs[r],mib[r]
      }
    }
  ' "$layout" "$demand"
)

# Probe filesystem-specific tools separately from shared stage allocation
# tools. An unavailable XFS reader must not downgrade every other role.
deployment_volume_tools_ready() (
  role=$1; fs=$2; purpose=$3
  deployment_volume_backend "$role" "$fs" >/dev/null || exit 1
  command -v "mkfs.$fs" >/dev/null 2>&1 || exit 1
  case "$fs:$purpose" in
    btrfs:capture|btrfs:restore) command -v btrfs >/dev/null 2>&1 ;;
    xfs:capture) command -v xfsdump >/dev/null 2>&1 ;;
    xfs:restore) command -v xfsrestore >/dev/null 2>&1 ;;
    ext4:capture|ext4:restore|f2fs:capture|f2fs:restore) deployment_gnu_tar_available ;;
    *) exit 1 ;;
  esac
)

deployment_stage_tools_ready() (
  layout=$1; purpose=$2
  deployment_volume_plan_validate "$layout" || exit 1
  case "$purpose" in capture|restore) ;; *) exit 1 ;; esac
  for tool in losetup dd mount umount blkid; do
    command -v "$tool" >/dev/null 2>&1 || exit 1
  done
  while IFS="$(printf '\t')" read -r role fs; do
    deployment_volume_tools_ready "$role" "$fs" "$purpose" || exit 1
  done <"$layout"
)

# Only a stage created in this installer process's private mount namespace
# can own backing files. Pin the fresh root's identity for every operation.
deployment_stage_backing_path() (
  stage=$1; purpose=$2
  deployment_stage_validate "$stage" "$purpose" || exit 1
  receipt=$stage/allocation.identity
  # An unallocated generic stage must not probe native target ownership.
  external_private_file "$receipt" || exit 1
  [ "$(installer_plan_value mode)" = fresh ] || exit 1
  identity=$(deployment_base_target_device) || exit 1
  namespace=$(readlink /proc/self/ns/mnt) || exit 1
  [ "$(cat "$receipt")" = "$(printf 'deployment-allocation-v1\t%s\t%s' "$identity" "$namespace")" ] || exit 1
  backing=$TARGET_ROOT/${stage##*/}.backing
  external_private_directory "$backing" &&
    [ "$(readlink -f "$backing")" = "$backing" ] || exit 1
  printf '%s\n' "$backing"
)

# A nonzero native command is cleanly recoverable only if it is not an
# interruption/unknown outcome. Its caller owns cleanup of the exact stage.
deployment_stage_status() (
  status=$1
  case "$status" in 0) exit 0 ;; 76|124|125) exit 76 ;; esac
  [ "$status" -lt 128 ] || exit 76
  exit 1
)

deployment_stage_command() (
  limit=$1; shift
  if installer_run_bounded "$limit" "$@"; then exit 0; else status=$?; fi
  deployment_stage_status "$status"
)

# A private namespace orchestrates several bounded native operations. Its
# aggregate deadline is deliberately separate from individual tool limits.
deployment_stage_namespace_command() (
  if installer_run_bounded_deployment 7200 "$@"; then exit 0; else status=$?; fi
  deployment_stage_status "$status"
)

deployment_stage_allocate_role() (
  umask 077
  stage=$1; purpose=$2; role=$3; fs=$4; mib=$5; allocation_policy=${6:-public}
  case "$allocation_policy:$purpose:$role:$fs" in
    public:*) max_mib=65536 ;;
    personal:restore:root:btrfs) max_mib=1048576 ;;
    *) exit 1 ;;
  esac
  deployment_volume_backend "$role" "$fs" >/dev/null || exit 1
  external_private_file "$stage/sizes.tsv" || exit 1
  LC_ALL=C awk -F '\t' -v role="$role" -v fs="$fs" -v mib="$mib" '
    $1==role && $2==fs && $3==mib && NF==3 {n++}
    END {exit !(n==1)}
  ' "$stage/sizes.tsv" || exit 1
  case "$mib" in ''|*[!0-9]*) exit 1 ;; esac
  [ "${#mib}" -le 7 ] && [ "$mib" -ge 512 ] && [ "$mib" -le "$max_mib" ] || exit 1
  backing=$(deployment_stage_backing_path "$stage" "$purpose") || exit 1
  file=$backing/$role.fs
  mountpoint=$stage/volumes/$role
  receipt=$stage/$role.loop
  for p in "$file" "$mountpoint" "$receipt"; do
    [ ! -e "$p" ] && [ ! -L "$p" ] || exit 1
  done
  mkdir -m 0700 "$mountpoint" || exit 1
  (set -C; : >"$file") || exit 1
  external_private_file "$file" || exit 76
  deployment_stage_command 60 dd if=/dev/zero of="$file" bs=1048576 count=0 seek="$mib" >/dev/null 2>&1 || exit "$?"
  loop=$(losetup -f) || exit 1
  deployment_loop_free "$loop" || exit 1
  if deployment_stage_command 30 losetup "$loop" "$file"; then
    deployment_loop_identity "$loop" "$file" || exit 76
  else
    status=$?
    # An attach failure can still have created a loop association.
    if deployment_loop_identity "$loop" "$file"; then
      (set -C; printf '%s\n' "$loop" >"$receipt") || exit 76
      exit 76
    fi
    [ "$status" -ne 76 ] && deployment_loop_free "$loop" || exit 76
    exit 1
  fi
  (set -C; printf '%s\n' "$loop" >"$receipt") || exit 76
  [ "$(deployment_stage_backing_path "$stage" "$purpose")" = "$backing" ] &&
    deployment_loop_identity "$loop" "$file" || exit 76
  # The formatter is allowed to see ONLY this proven owned loop device.
  # Never take a device name from the profile, fstab or external manifest.
  case "$fs" in
    btrfs) deployment_stage_command 120 mkfs.btrfs -f "$loop" >/dev/null || exit "$?" ;;
    xfs) deployment_stage_command 120 mkfs.xfs -f "$loop" >/dev/null || exit "$?" ;;
    ext4) deployment_stage_command 120 mkfs.ext4 -F "$loop" >/dev/null || exit "$?" ;;
    f2fs) deployment_stage_command 120 mkfs.f2fs -f "$loop" >/dev/null || exit "$?" ;;
    *) exit 76 ;;
  esac
  deployment_loop_identity "$loop" "$file" || exit 76
  options=rw,nodev,nosuid,noatime
  [ "$fs" != btrfs ] || options=$options,subvolid=5
  if deployment_stage_command 60 mount -t "$fs" -o "$options" "$loop" "$mountpoint"; then
    :
  else
    status=$?
    [ "$status" -ne 76 ] &&
      deployment_base_stage_unmounted "$mountpoint" || exit 76
    exit 1
  fi
  deployment_stage_register_volume "$stage" "$purpose" "$role" "$fs" || exit 76
)

# Allocate distinct native filesystems, not subdirectories of the live
# target. The outer caller must already have made mount propagation private.
# An ordinary allocation failure can be released with the exact ledger.
# Status 76 retains state for diagnosis; never attempt broad cleanup.
deployment_stage_allocate() (
  umask 077
  stage=$1; purpose=$2; demand=$3; original_ns=$4; allocation_policy=${5:-public}
  case "$allocation_policy:$purpose" in public:*|personal:restore) ;; *) exit 1 ;; esac
  namespace=$(readlink /proc/self/ns/mnt) || exit 1
  [ "$namespace" != "$original_ns" ] || exit 1
  # Refuse shared/slave propagation rather than rely on caller assertion.
  LC_ALL=C awk '
    $5=="/" {
      n++
      for(i=7;i<=NF && $i!="-";i++)
        if($i~/^(shared|master|propagate_from):/) bad=1
    }
    END {exit !(n==1 && !bad)}
  ' /proc/self/mountinfo || exit 1
  deployment_stage_validate "$stage" "$purpose" &&
    deployment_stage_tools_ready "$stage/layout.tsv" "$purpose" || exit 1
  [ "$(installer_plan_value mode)" = fresh ] || exit 1
  identity=$(deployment_base_target_device) || exit 1
  free=$(LC_ALL=C df -Pk "$TARGET_ROOT" | LC_ALL=C awk 'NR==2 && $4~/^[0-9]+$/ {print $4}') || exit 1
  [ ! -e "$stage/sizes.tsv" ] && [ ! -L "$stage/sizes.tsv" ] &&
    [ ! -e "$stage/allocation.identity" ] && [ ! -L "$stage/allocation.identity" ] || exit 1
  (set -C; deployment_stage_size_plan "$stage/layout.tsv" "$demand" "$free" "$allocation_policy" >"$stage/sizes.tsv") || exit 1
  backing=$TARGET_ROOT/${stage##*/}.backing
  mkdir -m 0700 "$backing" || exit 1
  if ! (set -C; printf 'deployment-allocation-v1\t%s\t%s\n' "$identity" "$namespace" >"$stage/allocation.identity"); then
    rmdir "$backing" || exit 76
    exit 76
  fi
  [ "$(deployment_stage_backing_path "$stage" "$purpose")" = "$backing" ] || exit 76
  while IFS="$(printf '\t')" read -r role fs mib; do
    deployment_stage_allocate_role "$stage" "$purpose" "$role" "$fs" "$mib" "$allocation_policy" || exit "$?"
  done <"$stage/sizes.tsv"
)

deployment_stage_file_unattached() (
  file=$1
  external_private_file "$file" || exit 1
  for entry in /sys/class/block/loop*/loop/backing_file; do
    [ -e "$entry" ] || continue
    backing=$(cat "$entry") || exit 1
    [ "$backing" != "$file" ] || exit 1
  done
)

deployment_stage_release_role() (
  stage=$1; purpose=$2; role=$3; fs=$4
  deployment_volume_backend "$role" "$fs" >/dev/null || exit 76
  backing=$(deployment_stage_backing_path "$stage" "$purpose") || exit 76
  file=$backing/$role.fs
  mountpoint=$stage/volumes/$role
  receipt=$stage/$role.loop
  if [ -e "$receipt" ] || [ -L "$receipt" ]; then
    external_private_file "$receipt" && [ "$(external_regular_size "$receipt")" -le 64 ] || exit 76
    loop=$(cat "$receipt") || exit 76
    deployment_loop_identity "$loop" "$file" || exit 76
    if installer_mounts_find_record "$mountpoint" /proc/mounts; then
      # Registration can have failed after mount. Re-probe the actual
      # exclusive volume and verify its source before unmounting.
      [ "$(readlink -f "$INSTALLER_MOUNT_SOURCE")" = "$loop" ] &&
        deployment_stage_probe_volume "$stage" "$purpose" "$role" "$fs" >/dev/null || exit 76
      deployment_stage_command 60 umount "$mountpoint" || exit 76
    fi
    deployment_base_stage_unmounted "$mountpoint" || exit 76
    deployment_loop_identity "$loop" "$file" || exit 76
    deployment_stage_command 30 losetup -d "$loop" || exit 76
    deployment_loop_free "$loop" || exit 76
    rm -f "$receipt" || exit 76
  fi
  if [ -e "$mountpoint" ] || [ -L "$mountpoint" ]; then
    deployment_base_stage_unmounted "$mountpoint" || exit 76
    rmdir "$mountpoint" || exit 76
  fi
  if [ -e "$file" ] || [ -L "$file" ]; then
    deployment_stage_file_unattached "$file" || exit 76
    rm -f "$file" || exit 76
  fi
  if [ -e "$stage/$role.device" ] || [ -L "$stage/$role.device" ]; then
    external_private_file "$stage/$role.device" || exit 76
    rm -f "$stage/$role.device" || exit 76
  fi
)

# Release by owned role, never by recursive removal of a mounted tree.
# Incomplete cleanup retains the ledger and prevents cache release/reboot
# from being misreported as successful by the caller.
deployment_stage_release() (
  stage=$1; purpose=$2
  deployment_stage_validate "$stage" "$purpose" || exit 76
  if [ -e "$stage/allocation.identity" ] || [ -L "$stage/allocation.identity" ]; then
    backing=$(deployment_stage_backing_path "$stage" "$purpose") || exit 76
    while IFS="$(printf '\t')" read -r role fs; do
      deployment_stage_release_role "$stage" "$purpose" "$role" "$fs" || exit 76
    done <"$stage/layout.tsv"
    rmdir "$backing" || exit 76
  else
    backing=$TARGET_ROOT/${stage##*/}.backing
    [ ! -e "$backing" ] && [ ! -L "$backing" ] || exit 76
  fi
  rmdir "$stage/volumes" || exit 76
  for leaf in allocation.identity sizes.tsv public.ready restore.running restore.complete layout.tsv identity; do
    path=$stage/$leaf
    [ -e "$path" ] || [ -L "$path" ] || continue
    external_private_file "$path" || exit 76
    rm -f "$path" || exit 76
  done
  rmdir "$stage" || exit 76
)

deployment_empty_volume() (
  # Only an empty, fresh filesystem is accepted for restoration. ext4 may
  # have its formatter-created lost+found directory; it must itself be empty.
  volume=$1; fs=$2
  for child in "$volume"/* "$volume"/.[!.]* "$volume"/..?*; do
    [ -e "$child" ] || [ -L "$child" ] || continue
    [ "$fs" = ext4 ] && [ "$child" = "$volume/lost+found" ] &&
      [ -d "$child" ] && [ ! -L "$child" ] || exit 1
    for nested in "$child"/* "$child"/.[!.]* "$child"/..?*; do
      [ ! -e "$nested" ] && [ ! -L "$nested" ] || exit 1
    done
  done
)

deployment_gnu_tar_available() (
  command -v tar >/dev/null 2>&1 || exit 1
  version=$(tar --version 2>/dev/null) || exit 1
  case "$version" in 'tar (GNU tar)'*) ;; *) exit 1 ;; esac
)

deployment_volume_capture() (
  umask 077
  stage=$1; role=$2; fs=$3; stream=$4
  deployment_stage_public_ready "$stage" || exit 1
  source=$(deployment_stage_volume "$stage" capture "$role" "$fs") || exit 1
  backend=$(deployment_volume_backend "$role" "$fs") || exit 1
  [ ! -e "$stream" ] && [ ! -L "$stream" ] || exit 1
  # The enclosing publication owner sets a file-size budget and owns stream
  # cleanup. No pipelines: every native command has an individual status.
  case "$backend" in
    btrfs-full-v1)
      command -v btrfs >/dev/null 2>&1 || exit 1
      # The producer prepares only this sanitized read-only subvolume, with
      # a constant stream basename; no source mount or personal data is sent.
      [ -d "$source/image" ] && [ ! -L "$source/image" ] || exit 1
      [ "$(btrfs property get -ts "$source/image" ro)" = ro=true ] || exit 1
      # Nested subvolumes are not recursive snapshots. Refuse an incomplete
      # stream; independent volumes must be listed separately in the plan.
      nested=$(btrfs subvolume list -o "$source/image") || exit 1
      [ -z "$nested" ] || exit 1
      deployment_stage_command 900 btrfs send --proto 1 -f "$stream" "$source/image" </dev/null || exit "$?" ;;
    xfs-level0-v1)
      command -v xfsdump >/dev/null 2>&1 || exit 1
      deployment_stage_command 900 xfsdump -J -F -l 0 -L deployment -M "$role" \
        -f "$stream" "$source" </dev/null || exit "$?" ;;
    pax-v1)
      deployment_gnu_tar_available || exit 1
      deployment_stage_command 900 tar --format=pax --one-file-system --numeric-owner \
        --acls --xattrs --xattrs-include='*' --sparse --create \
        --file "$stream" --directory "$source" . </dev/null || exit "$?" ;;
    *) exit 1 ;;
  esac
  chmod 0600 "$stream" || exit 1
  external_private_file "$stream" || exit 1
)

deployment_volume_restore() (
  stage=$1; role=$2; fs=$3; stream=$4; expected_bytes=$5; expected_digest=$6
  source=$(deployment_stage_volume "$stage" restore "$role" "$fs") || exit 1
  backend=$(deployment_volume_backend "$role" "$fs") || exit 1
  deployment_empty_volume "$source" "$fs" || exit 1
  external_private_file "$stream" || exit 1
  [ "$(external_regular_size "$stream")" = "$expected_bytes" ] || exit 1
  actual_digest=$(deployment_stream_digest "$stream") || exit "$?"
  [ "$actual_digest" = "$expected_digest" ] || exit 1
  # Only an allocated, independently owned scratch filesystem can be
  # discarded after an ordinary backend error. Uncertain execution is
  # always fatal to the cache attempt, never retried on a partial stage.
  case "$backend" in
    btrfs-full-v1)
      command -v btrfs >/dev/null 2>&1 || exit 1
      deployment_stage_command 900 btrfs receive -C -m "$source" -f "$stream" "$source" </dev/null ||
        { deployment_restore_failure "$stage" "$?"; exit "$?"; }
      [ -d "$source/image" ] && [ ! -L "$source/image" ] &&
        [ "$(btrfs property get -ts "$source/image" ro)" = ro=true ] || exit 76
      for child in "$source"/* "$source"/.[!.]* "$source"/..?*; do
        [ -e "$child" ] || [ -L "$child" ] || continue
        [ "$child" = "$source/image" ] || exit 76
      done
      # Preserve the read-only parent; a distinct writable subvolume is the
      # candidate. Never clear the received UUID on the parent.
      deployment_stage_command 120 btrfs subvolume snapshot "$source/image" "$source/content" ||
        { deployment_restore_failure "$stage" "$?"; exit "$?"; } ;;
    xfs-level0-v1)
      command -v xfsrestore >/dev/null 2>&1 || exit 1
      deployment_stage_command 900 xfsrestore -J -F -f "$stream" "$source" </dev/null ||
        { deployment_restore_failure "$stage" "$?"; exit "$?"; } ;;
    pax-v1)
      deployment_gnu_tar_available || exit 1
      deployment_stage_command 900 tar --extract --file "$stream" --directory "$source" \
        --numeric-owner --same-owner --same-permissions --acls --xattrs \
        --xattrs-include='*' --delay-directory-restore </dev/null ||
        { deployment_restore_failure "$stage" "$?"; exit "$?"; } ;;
    *) exit 1 ;;
  esac
)

# For public base images, transport can be independent of the destination
# filesystem. Debian Installer often lacks xfsdump/xfsrestore or GNU tar.
# Keep the real target role/type in the manifest, while using Btrfs
# scratch streams if the complete native capture/restore toolset is absent.
deployment_stage_capture_plan() (
  layout=$1
  deployment_volume_plan_validate "$layout" || exit 1
  while IFS="$(printf '\t')" read -r role fs; do
    if deployment_volume_tools_ready "$role" "$fs" capture &&
       deployment_volume_tools_ready "$role" "$fs" restore; then
      transport=$fs
    else
      # Prefer native streams where possible. If the role cannot be
      # produced AND consumed locally, require the portable backend.
      transport=btrfs
      deployment_volume_tools_ready "$role" "$transport" capture &&
        deployment_volume_tools_ready "$role" "$transport" restore || exit 1
    fi
    printf '%s\t%s\n' "$role" "$transport"
  done <"$layout"
)

# Public base trees never contain a primary account. Home descendants are
# represented by independent empty streams; current partman creates the
# account-specific mount directories. Never serialize the actual username.
deployment_public_role_path() (
  case "$1" in
    root) printf '/\n'; exit 0 ;;
    root-home) path=${DIR_ROOT_HOME:?} ;;
    srv) path=${DIR_SRV:?} ;;
    usr-local) path=${DIR_USR_LOCAL:?} ;;
    var-spool) path=${DIR_VAR_SPOOL:?} ;;
    home) path=${DIR_HOME:?} ;;
    opt) path=${DIR_OPT:?} ;;
    data) path=${DIR_DATA:?} ;;
    pool) path=${DIR_POOL:?} ;;
    boot) path=${DIR_BOOT:?} ;;
    home-documents|home-downloads|home-public|home-pictures|home-workspace|home-syncthing)
      printf '%s\n' -; exit 0 ;;
    *) exit 1 ;;
  esac
  case "$path" in /*) ;; *) exit 1 ;; esac
  case "$path" in /|*/|*//*|*/../*|*/..|*/./*|*/.|*[!A-Za-z0-9_./+-]*) exit 1 ;; esac
  printf '%s\n' "$path"
)

deployment_stage_content_path() (
  stage=$1; purpose=$2; role=$3; fs=$4
  volume=$(deployment_stage_volume "$stage" "$purpose" "$role" "$fs") || exit 1
  content=$volume
  if [ "$fs" = btrfs ]; then content=$volume/content; fi
  [ -d "$content" ] && [ "$(readlink -f "$content")" = "$content" ] || exit 1
  if [ "$fs" = btrfs ]; then
    [ "$(btrfs property get -ts "$content" ro)" = ro=false ] || exit 1
  fi
  printf '%s\n' "$content"
)

deployment_stage_prepare_public_content() (
  stage=$1
  deployment_stage_validate "$stage" capture || exit 1
  while IFS="$(printf '\t')" read -r role fs; do
    volume=$(deployment_stage_volume "$stage" capture "$role" "$fs") || exit 1
    deployment_empty_volume "$volume" "$fs" || exit 1
    if [ "$fs" = btrfs ]; then
      deployment_stage_command 120 btrfs subvolume create "$volume/content" >/dev/null || exit "$?"
    fi
  done <"$stage/layout.tsv"
)

deployment_stage_public_root() (
  stage=$1; purpose=$2
  fs=$(LC_ALL=C awk -F '\t' '$1=="root" {n++; fs=$2} END {if(n!=1) exit 2; print fs}' "$stage/layout.tsv") || exit 1
  deployment_stage_content_path "$stage" "$purpose" root "$fs"
)

# Return the exact mountpoint map in private scratch, before any bind.
# Reject duplicate and nested public role paths. Home-child streams must
# remain empty and are never mounted under an account-specific path.
deployment_stage_public_map() (
  stage=$1; purpose=$2; root=$3
  deployment_stage_validate "$stage" "$purpose" || exit 1
  while IFS="$(printf '\t')" read -r role fs; do
    [ "$role" != root ] || continue
    path=$(deployment_public_role_path "$role") || exit 1
    content=$(deployment_stage_content_path "$stage" "$purpose" "$role" "$fs") || exit 1
    if [ "$path" = - ]; then
      deployment_empty_volume "$content" "$fs" || exit 1
      continue
    fi
    printf '%s\t%s\t%s\n' "$role" "$content" "$root$path"
  done <"$stage/layout.tsv"
)

deployment_stage_public_map_validate() (
  map=$1; root=$2
  external_private_file "$map" || exit 1
  LC_ALL=C awk -F '\t' -v root="$root" '
    NF!=3 || $1!~/^[a-z][a-z-]*$/ || seen[$1]++ ||
      index($3,root "/")!=1 || $2!~/^\/[A-Za-z0-9_.\/+-]+$/ ||
      $3!~/^\/[A-Za-z0-9_.\/+-]+$/ ||
      $3~/\/\/|(^|\/)[.][.]?(\/|$)/ {bad=1; next}
    {
      for(p in paths)
        if($3==p || index($3,p "/")==1 || index(p,$3 "/")==1) bad=1
      paths[$3]=1
    }
    END {exit bad}
  ' "$map"
)

deployment_stage_public_bind() (
  stage=$1; purpose=$2; root=$3; map=$4
  deployment_stage_public_map_validate "$map" "$root" || exit 1
  while IFS="$(printf '\t')" read -r role content destination; do
    if [ "$purpose" = capture ]; then
      mkdir -p "$destination" || exit 1
    fi
    [ -d "$destination" ] && [ "$(readlink -f "$destination")" = "$destination" ] &&
      deployment_empty_volume "$destination" btrfs || exit 1
    deployment_stage_command 60 mount --bind "$content" "$destination" || exit "$?"
  done <"$map"
)

# Only unmount the exact public role aliases. A foreign or nested mount
# means the stage cannot be safely released. The underlying stage root
# filesystem is not unmounted here.
# Fresh-target inspection may exempt only proven owned backing files.
deployment_stage_backing_files() (
  stage=$1; purpose=$2
  backing=$(deployment_stage_backing_path "$stage" "$purpose") || exit 1
  deployment_base_stage_unmounted "$backing" || exit 1
  while IFS="$(printf '\t')" read -r role fs; do
    deployment_volume_backend "$role" "$fs" >/dev/null || exit 1
    receipt=$stage/$role.loop
    external_private_file "$receipt" && [ "$(external_regular_size "$receipt")" -le 64 ] || exit 1
    loop=$(cat "$receipt") || exit 1
    file=$backing/$role.fs
    deployment_loop_identity "$loop" "$file" || exit 1
    printf '%s\n' "$file"
  done <"$stage/layout.tsv"
)

# The private map originates from validated stage volumes, never a stream.
# Recheck the assembled topology without requiring exclusive mounts after
# deliberately binding the public role aliases.
deployment_stage_public_bound() (
  stage=$1; root=$2; map=$3
  backing=$(deployment_stage_backing_path "$stage" restore) || exit 1
  deployment_stage_public_map_validate "$map" "$root" || exit 1
  rootfs=$(LC_ALL=C awk -F '\t' '$1=="root" {n++; fs=$2} END {if(n!=1) exit 2; print fs}' "$stage/layout.tsv") || exit 1
  top=$stage/volumes/root
  expected=$top
  [ "$rootfs" != btrfs ] || expected=$top/content
  [ "$root" = "$expected" ] && [ -d "$root" ] &&
    [ "$(readlink -f "$root")" = "$root" ] || exit 1
  external_private_file "$stage/root.loop" || exit 1
  loop=$(cat "$stage/root.loop") || exit 1
  deployment_loop_identity "$loop" "$backing/root.fs" &&
    installer_mounts_find_record "$top" /proc/mounts &&
    [ "$(readlink -f "$INSTALLER_MOUNT_SOURCE")" = "$loop" ] &&
    [ "$INSTALLER_MOUNT_FSTYPE" = "$rootfs" ] || exit 1
  LC_ALL=C awk -F '\t' -v root="$root" -v top="$top" '
    FILENAME==ARGV[1] {allowed[$3]=1; next}
    {split($0,a," "); p=a[5]
     if(p==root && root!=top) bad=1
     if(p==top) tops++
     if(index(p,root "/")==1 && (!(p in allowed) || seen[p]++)) bad=1}
    END {for(p in allowed) if(seen[p]!=1) bad=1; exit (bad || tops!=1)}
  ' "$map" /proc/self/mountinfo || exit 1
  count=0
  while IFS="$(printf '\t')" read -r role fs; do
    [ "$role" != root ] || continue
    path=$(deployment_public_role_path "$role") || exit 1
    [ "$path" != - ] || continue
    count=$((count+1))
    content=$stage/volumes/$role
    [ "$fs" != btrfs ] || content=$content/content
    LC_ALL=C awk -F '\t' -v r="$role" -v c="$content" -v d="$root$path" '
      $1==r && $2==c && $3==d {n++} END {exit !(n==1)}
    ' "$map" || exit 1
    external_private_file "$stage/$role.loop" || exit 1
    loop=$(cat "$stage/$role.loop") || exit 1
    deployment_loop_identity "$loop" "$backing/$role.fs" &&
      installer_mounts_find_record "$root$path" /proc/mounts &&
      [ "$(readlink -f "$INSTALLER_MOUNT_SOURCE")" = "$loop" ] &&
      [ "$INSTALLER_MOUNT_FSTYPE" = "$fs" ] || exit 1
  done <"$stage/layout.tsv"
  [ "$(LC_ALL=C awk 'END {print NR}' "$map")" -eq "$count" ]
)

# Only a proven owned loop filesystem is disposable after a normal native
# error. Timeouts, signals and ambiguous ownership are not clean misses.
deployment_restore_failure() (
  stage=$1; status=$2
  [ "$status" -eq 1 ] &&
    deployment_stage_backing_path "$stage" restore >/dev/null || exit 76
  exit 1
)

deployment_stage_public_unbind() (
  stage=$1; root=$2; map=$3
  deployment_stage_public_map_validate "$map" "$root" || exit 76
  LC_ALL=C awk -F '\t' -v root="$root" '
    FILENAME==ARGV[1] {allowed[$3]=1; next}
    {split($0,a," "); if(index(a[5],root "/")==1 && (!(a[5] in allowed) || seen[a[5]]++)) bad=1}
    END {exit bad}
  ' "$map" /proc/self/mountinfo || exit 76
  while IFS="$(printf '\t')" read -r role content destination; do
    if installer_mounts_find_record "$destination" /proc/mounts; then
      receipt=$stage/$role.loop
      external_private_file "$receipt" || exit 76
      loop=$(cat "$receipt") || exit 76
      [ "$(readlink -f "$INSTALLER_MOUNT_SOURCE")" = "$loop" ] || exit 76
      deployment_stage_command 60 umount "$destination" || exit 76
    fi
  done <"$map"
  LC_ALL=C awk -v root="$root" 'index($5,root "/")==1 {bad=1} END {exit bad}' /proc/self/mountinfo || exit 76
)

# Both trees are independently prepared, public staging trees. The source
# supplies the authenticated Debian GNU cp; the destination is exposed by
# a temporary recursive bind, never by binding the installer host root.
deployment_public_copy_tree() (
  source=$1; destination=$2
  [ -d "$source" ] && [ "$(readlink -f "$source")" = "$source" ] &&
    [ -d "$destination" ] && [ "$(readlink -f "$destination")" = "$destination" ] || exit 1
  [ -x "$source/usr/bin/cp" ] && [ -x "$source/bin/sh" ] || exit 1
  alias=$source/.installer-target
  [ ! -e "$alias" ] && [ ! -L "$alias" ] || exit 1
  mkdir -m 0700 "$alias" || exit 1
  if deployment_stage_command 60 mount --rbind "$destination" "$alias"; then :; else
    rc=$?
    deployment_base_unmount_bind "$alias" && rmdir "$alias" || exit 76
    exit "$rc"
  fi
  status=0
  deployment_stage_command 900 chroot "$source" /usr/bin/env -i PATH=/usr/bin:/bin LC_ALL=C \
    /bin/sh -eu -c '
      set --
      for entry in /* /.[!.]* /..?*; do
        [ -e "$entry" ] || [ -L "$entry" ] || continue
        [ "$entry" != /.installer-target ] || continue
        [ "$entry" != /lost+found ] || continue
        set -- "$@" "$entry"
      done
      exec /usr/bin/cp -dR --preserve=mode,ownership,timestamps,links,xattr --reflink=auto -- "$@" /.installer-target/
    ' </dev/null || status=$?
  deployment_base_unmount_bind "$alias" && rmdir "$alias" || exit 76
  exit "$status"
)

deployment_stage_seal_public_content() (
  umask 077
  stage=$1
  deployment_stage_validate "$stage" capture || exit 1
  while IFS="$(printf '\t')" read -r role fs; do
    volume=$(deployment_stage_volume "$stage" capture "$role" "$fs") || exit 1
    content=$(deployment_stage_content_path "$stage" capture "$role" "$fs") || exit 1
    if [ "$fs" = btrfs ]; then
      deployment_stage_command 120 btrfs subvolume snapshot -r "$content" "$volume/image" >/dev/null || exit "$?"
    fi
  done <"$stage/layout.tsv"
  digest=$(deployment_digest "$stage/layout.tsv") || exit 1
  (set -C; printf '%s\n' "$digest" >"$stage/public.ready") || exit 1
)
