#!/bin/sh
# GC of complete image generations only. Inventory metadata is deliberately
# retained: another image may reference it. No recursion through untrusted
# media, no unknown candidate cleanup and no eviction of active pointers.

deployment_image_self_validate() (
  root=$1; index=$2; generation=$3; layout=$4
  external_digest_valid "$generation" || exit 1
  key=${index##*/}
  directory=$index/$generation
  external_private_directory "$directory" &&
    external_private_file "$directory/manifest.tsv" || exit 1
  bytes=$(external_regular_size "$directory/manifest.tsv") || exit 1
  [ "$bytes" -gt 0 ] && [ "$bytes" -le 16384 ] || exit 1
  LC_ALL=C awk -F '\t' '$1=="volume" {print $2 "\t" $3}' \
    "$directory/manifest.tsv" >"$layout" || exit 1
  # The catalog validator now checks exact data members and explicit empty
  # roles for every format, including hidden and unexpected files.
  deployment_image_validate "$root" "$directory" "$key" "$generation" "$layout"
)

deployment_image_prune() (
  umask 077
  root=$1; age=$2; policy=$3
  source_network_acquisition_allowed || exit 0
  [ "${EXTERNAL_CACHE_RETENTION:-true}:${EXTERNAL_CACHE_OFFLINE_TRUST:-false}" = true:true ] || exit 0
  case "$policy" in expiry|pressure) ;; *) exit 1 ;; esac
  case "$age" in ''|*[!0-9]*) exit 1 ;; esac
  [ "${#age}" -le 4 ] && [ "$age" -le 3650 ] || exit 1
  [ "$(external_cache_mount_root)" = "$root" ] || exit 1
  key=$(deployment_compatibility_key) || exit 0
  parent=$root/deployment-images
  index=$parent/$key
  [ -e "$parent" ] || { [ ! -L "$parent" ]; exit $?; }
  external_private_directory "$parent" || exit 1
  [ -e "$index" ] || { [ ! -L "$index" ]; exit $?; }
  external_private_directory "$index" || exit 1
  latest=$(deployment_image_pointer "$index" latest) || exit 0
  previous=
  if [ -e "$index/previous" ] || [ -L "$index/previous" ]; then
    previous=$(deployment_image_pointer "$index" previous) || exit 0
  fi
  state=$(installer_runtime_state_dir) || exit 1
  external_private_directory "$state" || exit 1
  work=$(mktemp -d "$state/.deployment-prune.XXXXXX") || exit 1
  trap 'rm -f "$work/layout" "$work/current" "$work/list"; rmdir "$work" 2>/dev/null || :' 0
  trap 'exit 1' HUP INT TERM
  : >"$work/layout" && : >"$work/current" || exit 1
  deployment_image_self_validate "$root" "$index" "$latest" "$work/current" || exit 0
  # Never discard the only recovery option because the latest is corrupt.
  # Check the active generation once, lazily, only if deletion is possible.
  checked=false
  if [ -n "$previous" ] && [ "$previous" != "$latest" ]; then
    deployment_image_self_validate "$root" "$index" "$previous" "$work/current" || exit 0
  fi
  find "$index" -mindepth 1 -maxdepth 1 -type d -mtime "+$age" -print |
    head -n 128 >"$work/list" || exit 1
  removed=0
  while IFS= read -r directory; do
    generation=${directory##*/}
    external_digest_valid "$generation" || continue
    [ "$directory" = "$index/$generation" ] || continue
    [ "$generation" != "$latest" ] && [ "$generation" != "$previous" ] || continue
    [ "$(find "$directory" -maxdepth 0 -type d -mtime "+$age" -print)" = "$directory" ] || continue
    deployment_image_self_validate "$root" "$index" "$generation" "$work/layout" || continue
    if [ "$checked" = false ]; then
      deployment_image_verify_streams "$index/$latest" || exit 0
      if [ -n "$previous" ] && [ "$previous" != "$latest" ]; then
        deployment_image_verify_streams "$index/$previous" || exit 0
      fi
      checked=true
    fi
    [ "$(external_cache_mount_root)" = "$root" ] || exit 1
    [ "$(deployment_image_pointer "$index" latest)" = "$latest" ] || exit 1
    if [ -n "$previous" ]; then
      [ "$(deployment_image_pointer "$index" previous)" = "$previous" ] || exit 1
    else
      [ ! -e "$index/previous" ] && [ ! -L "$index/previous" ] || exit 1
    fi
    # Retire the complete generation with one rename before unlinking its
    # known members. Interrupted cleanup leaves an undiscoverable tombstone.
    tombstone=$(mktemp -d "$index/.prune.XXXXXX") || exit 1
    mv "$directory" "$tombstone/image" || { rmdir "$tombstone" || :; exit 1; }
    while IFS="$(printf '\t')" read -r role fs || [ -n "$role$fs" ]; do
      [ "$(external_cache_mount_root)" = "$root" ] || exit 76
      rm -f "$tombstone/image/$role.img" || exit 76
    done <"$work/layout"
    [ "$(external_cache_mount_root)" = "$root" ] || exit 76
    rm -f "$tombstone/image/manifest.tsv" &&
      rmdir "$tombstone/image" "$tombstone" || exit 76
    removed=$((removed+1))
    if [ "$policy" = pressure ]; then
      external_cache_pressure_needed "$root" || break
    fi
  done <"$work/list"
  installer_info "deployment cache maintenance mode=$policy generations_removed=$removed" || :
)


# Base generations have a separate key (bootstrap tools + compatibility).
# A validated inventory link proves which compatibility family owns an index.
# Only complete, unreferenced generations are eligible; unknown/partial data
# and indexes for other profiles are deliberately not traversed or deleted.
deployment_base_prune_index() (
  umask 077
  root=$1; key=$2; compatibility=$3; age=$4; policy=$5; pending_pairs=$6
  index=$root/deployment-base/$key
  latest=$(deployment_base_pointer "$root" "$key" "$compatibility" latest metadata) || exit 0
  previous=
  if [ -e "$index/previous" ] || [ -L "$index/previous" ]; then
    previous=$(deployment_base_pointer "$root" "$key" "$compatibility" previous metadata) || exit 0
  fi
  active=${latest%% *}; fallback=${previous%% *}
  checked=false
  visited=0
  for directory in "$index"/*; do
    [ -d "$directory" ] && [ ! -L "$directory" ] || continue
    generation=${directory##*/}
    external_digest_valid "$generation" || continue
    visited=$((visited+1))
    [ "$visited" -le 128 ] || break
    [ "$generation" != "$active" ] && [ "$generation" != "$fallback" ] || continue
    case " $pending_pairs " in *" $key:$generation "*) continue ;; esac
    [ "$(find "$directory" -maxdepth 0 -type d -mtime "+$age" -print)" = "$directory" ] || continue
    deployment_base_record_validate "$directory" "$key" "$generation" metadata || continue
    count=0; unknown=false
    for child in "$directory"/* "$directory"/.[!.]* "$directory"/..?*; do
      [ -e "$child" ] || [ -L "$child" ] || continue
      case "${child##*/}" in record.tsv|image.btrfs) ;; *) unknown=true; break ;; esac
      external_private_file "$child" || { unknown=true; break; }
      count=$((count+1))
    done
    [ "$unknown" = false ] && [ "$count" -eq 2 ] || continue
    # Verify both recovery generations at most once per index, and only
    # when reclamation is possible. Metadata-only scans cannot justify
    # discarding an old recovery option if the active stream is corrupt.
    if [ "$checked" = false ]; then
      [ "$(deployment_base_pointer "$root" "$key" "$compatibility" latest full)" = "$latest" ] || exit 0
      if [ -n "$previous" ] && [ "$fallback" != "$active" ]; then
        [ "$(deployment_base_pointer "$root" "$key" "$compatibility" previous full)" = "$previous" ] || exit 0
      fi
      checked=true
    fi
    [ "$(external_cache_mount_root)" = "$root" ] || exit 1
    [ "$(deployment_base_pointer "$root" "$key" "$compatibility" latest metadata)" = "$latest" ] || exit 1
    if [ -n "$previous" ]; then
      [ "$(deployment_base_pointer "$root" "$key" "$compatibility" previous metadata)" = "$previous" ] || exit 1
    else
      [ ! -e "$index/previous" ] && [ ! -L "$index/previous" ] || exit 1
    fi
    tombstone=$(mktemp -d "$index/.prune.XXXXXX") || exit 1
    mv "$directory" "$tombstone/base" || { rmdir "$tombstone" || :; exit 1; }
    [ "$(external_cache_mount_root)" = "$root" ] || exit 76
    rm -f "$tombstone/base/image.btrfs" "$tombstone/base/record.tsv" &&
      rmdir "$tombstone/base" "$tombstone" || exit 76
    installer_info "deployment base maintenance mode=$policy generation_removed=$generation" || :
    if [ "$policy" = pressure ]; then
      external_cache_pressure_needed "$root" || break
    fi
  done
)

deployment_base_prune() (
  root=$1; age=$2; policy=$3
  source_network_acquisition_allowed || exit 0
  [ "${EXTERNAL_CACHE_RETENTION:-true}:${EXTERNAL_CACHE_OFFLINE_TRUST:-false}" = true:true ] || exit 0
  case "$policy" in expiry|pressure) ;; *) exit 1 ;; esac
  case "$age" in ''|*[!0-9]*) exit 1 ;; esac
  [ "${#age}" -le 4 ] && [ "$age" -le 3650 ] || exit 1
  [ "$(external_cache_mount_root)" = "$root" ] || exit 1
  compatibility=$(deployment_compatibility_key) || exit 0
  parent=$root/deployment-base
  [ -e "$parent" ] || { [ ! -L "$parent" ]; exit $?; }
  external_private_directory "$parent" || exit 1
  state=$(installer_runtime_state_dir) || exit 1
  pending_pairs=
  # Finish-time maintenance can precede publication. Both base and desktop
  # receipts protect live generations, including reused older streams.
  # An invalid pending receipt makes retention unsafe; do not prune.
  for pending_leaf in deployment-base.pending deployment-desktop.pending; do
    pending=$state/$pending_leaf
    [ -e "$pending" ] || [ -L "$pending" ] || continue
    external_private_file "$pending" &&
      [ "$(external_regular_size "$pending")" -eq 195 ] || exit 0
    IFS=' ' read -r release pending_key pending_generation extra <"$pending" || exit 0
    [ -z "$extra" ] && [ "$release" = "$INSTALLER_RELEASE_ID" ] &&
      external_digest_valid "$pending_key" && external_digest_valid "$pending_generation" || exit 0
    pending_pairs="${pending_pairs}${pending_pairs:+ }$pending_key:$pending_generation"
  done
  visited=0
  for index in "$parent"/*; do
    [ -d "$index" ] && [ ! -L "$index" ] || continue
    key=${index##*/}
    external_digest_valid "$key" || continue
    visited=$((visited+1))
    [ "$visited" -le 128 ] || break
    external_private_directory "$index" || continue
    deployment_base_prune_index "$root" "$key" "$compatibility" "$age" "$policy" "$pending_pairs" || exit "$?"
    if [ "$policy" = pressure ]; then
      external_cache_pressure_needed "$root" || break
    fi
  done
)
