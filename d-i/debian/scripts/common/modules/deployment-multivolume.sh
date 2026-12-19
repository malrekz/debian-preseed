#!/bin/sh
# The public-volume owner connects independent bootstrap checkpoints to the
# native stream catalog. Never take a snapshot of the provisioned /target,
# or read its home, credential, service or machine-identity contents.

deployment_multivolume_policy() (
  [ "${EXTERNAL_CACHE_DEPLOYMENT_VOLUMES:-false}:${EXTERNAL_CACHE_DEPLOYMENT_BASE:-false}:${EXTERNAL_CACHE_ENABLE:-false}:${EXTERNAL_CACHE_OFFLINE_TRUST:-false}" = true:true:true:true ] || exit 1
  case "${1:-capture}" in
    capture) source_network_acquisition_allowed || exit 1 ;;
    restore) case "$(source_installation_mode_effective)" in online|prefer-offline|offline) ;; *) exit 1 ;; esac ;;
    *) exit 1 ;;
  esac
  [ "$(installer_plan_value mode)" = fresh ] || exit 1
  [ "${INSTALLER_ARCH_CLASS:-}" = amd64 ] || exit 1
  state=$(installer_runtime_state_dir) || exit 1
  deployment_volume_plan_validate "$state/deployment-layout.tsv" &&
    external_cache_mount_root >/dev/null
)

deployment_multivolume_open() (
  umask 077
  purpose=$1; layout=$2
  deployment_volume_plan_validate "$layout" || exit 1
  stage=$(deployment_stage_open "$purpose") || exit 1
  if cp "$layout" "$stage/layout.tsv" &&
     chmod 0600 "$stage/layout.tsv" &&
     deployment_stage_validate "$stage" "$purpose"; then
    printf '%s\n' "$stage"
  else
    rm -f "$stage/layout.tsv" "$stage/identity" &&
      rmdir "$stage/volumes" "$stage" || exit 76
    exit 1
  fi
)

# Public source estimates are from the independent base only. Its root
# estimate intentionally includes the other directories, providing headroom
# for metadata and avoiding a recursive traversal of any live target mount.
deployment_multivolume_demand() (
  base=$1; layout=$2
  deployment_base_stage_unmounted "$base" &&
    deployment_volume_plan_validate "$layout" || exit 1
  while IFS="$(printf '\t')" read -r role fs; do
    relative=$(deployment_public_role_path "$role") || exit 1
    bytes=0
    if [ "$relative" != - ]; then
      path=$base
      [ "$relative" = / ] || path=$base$relative
      if [ -e "$path" ] || [ -L "$path" ]; then
        [ -d "$path" ] && [ "$(readlink -f "$path")" = "$path" ] || exit 1
        usage=$(LC_ALL=C du -sk "$path") || exit 1
        bytes=$(printf '%s\n' "$usage" | LC_ALL=C awk '
          NR==1 && $1~/^[0-9]+$/ && length($1)<=11 {printf "%.0f\n",$1*1024; ok=1}
          END {if(!ok || NR!=1) exit 2}
        ') || exit 1
      fi
    fi
    printf '%s\t%s\n' "$role" "$bytes"
  done <"$layout"
)

# Decide which roles actually contain public data before allocation.
# A missing or completely empty non-root directory needs no scratch
# filesystem: its directory metadata is preserved by the root stream
# and current partman has already created the destination filesystem.
# Never infer emptiness from allocated size (zero-byte or sparse files).
deployment_multivolume_projection() (
  base=$1; layout=$2
  deployment_base_stage_unmounted "$base" &&
    deployment_volume_plan_validate "$layout" || exit 1
  while IFS="$(printf '\t')" read -r role fs; do
    disposition=stream
    relative=$(deployment_public_role_path "$role") || exit 1
    if [ "$relative" = - ]; then
      disposition=empty
    elif [ "$relative" != / ]; then
      path=$base$relative
      if [ ! -e "$path" ] && [ ! -L "$path" ]; then
        disposition=empty
      else
        [ -d "$path" ] && [ "$(readlink -f "$path")" = "$path" ] || exit 1
        if deployment_empty_volume "$path" btrfs; then disposition=empty; fi
      fi
    fi
    printf '%s\t%s\t%s\n' "$role" "$fs" "$disposition"
  done <"$layout"
)

deployment_multivolume_capture() (
  umask 077
  original_ns=$1; base=$2; base_key=$3; base_generation=$4; layout=$5
  deployment_multivolume_policy &&
    deployment_base_stage_unmounted "$base" &&
    deployment_base_sanitize "$base" || exit 1
  state=$(installer_runtime_state_dir) || exit 1
  work=$(mktemp -d "$state/.volume-projection.XXXXXX") || exit 1
  stage=; root=; map_ready=false
  cleanup_projection() {
    rc=$?
    trap - 0
    trap '' HUP INT TERM
    [ "$rc" -ne 76 ] || exit 76
    if [ "$map_ready" = true ]; then
      deployment_stage_public_unbind "$stage" "$root" "$work/map" || exit 76
    fi
    [ -z "$stage" ] || deployment_stage_release "$stage" capture || exit 76
    rm -f "$work/layout" "$work/demand" "$work/map" "$work/projection" "$work/physical" "$work/empty" &&
      rmdir "$work" || exit 76
    exit "$rc"
  }
  trap cleanup_projection 0
  trap 'exit 76' HUP INT TERM
  deployment_multivolume_projection "$base" "$layout" >"$work/projection" || exit 1
  LC_ALL=C awk -F '\t' '$3=="stream" {print $1 "\t" $2}' "$work/projection" >"$work/physical" &&
    LC_ALL=C awk -F '\t' '$3=="empty" {print $1 "\t" $2}' "$work/projection" >"$work/empty" || exit 1
  deployment_stage_capture_plan "$work/physical" >"$work/layout" || exit 1
  deployment_multivolume_demand "$base" "$work/physical" >"$work/demand" || exit 1
  stage=$(deployment_multivolume_open capture "$work/layout") || exit "$?"
  deployment_stage_allocate "$stage" capture "$work/demand" "$original_ns" || exit "$?"
  deployment_stage_prepare_public_content "$stage" || exit "$?"
  root=$(deployment_stage_public_root "$stage" capture) || exit 1
  deployment_stage_public_map "$stage" capture "$root" >"$work/map" &&
    deployment_stage_public_map_validate "$work/map" "$root" || exit 1
  map_ready=true
  deployment_stage_public_bind "$stage" capture "$root" "$work/map" || exit "$?"
  deployment_public_copy_tree "$base" "$root" || exit "$?"
  deployment_stage_public_unbind "$stage" "$root" "$work/map" || exit 76
  map_ready=false
  deployment_stage_seal_public_content "$stage" || exit "$?"
  deployment_image_capture_pending "$stage" "$base_key" "$base_generation" "$layout" "$work/empty" || exit "$?"
)

# Cold bootstrap owns an independent, sanitized public base until it
# releases its staging filesystem. Project directly from that tree to
# avoid writing, rereading and receiving the single stream at finish.
deployment_multivolume_capture_from_base() (
  original_ns=$1; base=$2; expected_key=$3
  deployment_multivolume_policy capture || exit 0
  state=$(installer_runtime_state_dir) || exit 1
  pending=$state/deployment-base.pending
  external_private_file "$pending" &&
    [ "$(external_regular_size "$pending")" -eq 195 ] || exit 1
  IFS=' ' read -r release base_key generation extra <"$pending" || exit 1
  [ "$release" = "$INSTALLER_RELEASE_ID" ] &&
    [ "$base_key" = "$expected_key" ] && [ -z "$extra" ] &&
    external_digest_valid "$base_key" && external_digest_valid "$generation" || exit 1
  deployment_multivolume_capture "$original_ns" "$base" "$base_key" "$generation" "$state/deployment-layout.tsv"
)

# Finish preparation reads the exact pending public base candidate, not
# the newly installed system. Reconstitute it in an owned Btrfs scratch
# filesystem, project its public contents, then release every native stage
# before the final inventory owner publishes discovery pointers.
deployment_multivolume_finish_namespace() (
  umask 077
  original_ns=$1; pending_leaf=${2:-deployment-base.pending}
  case "$pending_leaf" in deployment-base.pending|deployment-desktop.pending) ;; *) exit 1 ;; esac
  [ "$(readlink /proc/self/ns/mnt)" != "$original_ns" ] || exit 1
  deployment_stage_command 60 mount --make-rprivate / || exit "$?"
  deployment_multivolume_policy || exit 0
  state=$(installer_runtime_state_dir) || exit 1
  layout=$state/deployment-layout.tsv
  pending=$state/$pending_leaf
  [ -e "$pending" ] || { [ ! -L "$pending" ]; exit $?; }
  external_private_file "$pending" && [ "$(external_regular_size "$pending")" -eq 195 ] || exit 1
  IFS=' ' read -r release base_key base_generation extra <"$pending" || exit 1
  [ "$release" = "$INSTALLER_RELEASE_ID" ] && [ -z "$extra" ] &&
    external_digest_valid "$base_key" && external_digest_valid "$base_generation" || exit 1
  # A verified volume hit in this install already proved the stream set.
  # Do not recreate or rehash it merely because the payload changed.
  restored=$state/deployment-volume.restored
  if external_private_file "$restored" &&
     [ "$(cat "$restored")" = "$INSTALLER_RELEASE_ID $base_generation" ]; then exit 0; fi
  if candidates=$(deployment_image_candidates "$layout" "$base_key"); then
    while IFS= read -r candidate; do
      [ "$(LC_ALL=C awk -F '\t' 'NR==5 {print $2}' "$candidate/manifest.tsv")" = "$base_generation" ] || continue
      if deployment_image_verify_streams "$candidate"; then exit 0; else
        status=$?
        [ "$status" -ne 76 ] || exit 76
      fi
    done <<EOF
$candidates
EOF
  fi
  root=$(external_cache_mount_root) || exit 1
  directory=$root/deployment-base/$base_key/$base_generation
  external_private_directory "$root/deployment-base" &&
    external_private_directory "$root/deployment-base/$base_key" &&
    deployment_base_record_validate "$directory" "$base_key" "$base_generation" metadata || exit 1
  fields=$(LC_ALL=C awk -F '\t' '$1=="stream" {print $2 "|" $3}' "$directory/record.tsv") || exit 1
  bytes=${fields%%|*}; digest=${fields#*|}
  external_digest_valid "$digest" || exit 1
  work=$(mktemp -d "$state/.volume-source.XXXXXX") || exit 1
  stage=
  cleanup_source() {
    rc=$?
    trap - 0
    trap '' HUP INT TERM
    [ "$rc" -ne 76 ] || exit 76
    [ -z "$stage" ] || deployment_stage_release "$stage" restore || exit 76
    rm -f "$work/layout" "$work/demand" && rmdir "$work" || exit 76
    exit "$rc"
  }
  trap cleanup_source 0
  trap 'exit 76' HUP INT TERM
  printf 'root\tbtrfs\n' >"$work/layout" &&
    printf 'root\t%s\n' "$bytes" >"$work/demand" || exit 1
  stage=$(deployment_multivolume_open restore "$work/layout") || exit "$?"
  deployment_stage_allocate "$stage" restore "$work/demand" "$original_ns" || exit "$?"
  [ "$(external_cache_mount_root)" = "$root" ] || exit 1
  deployment_volume_restore "$stage" root btrfs "$directory/image.btrfs" "$bytes" "$digest" >/dev/null || exit "$?"
  base=$(deployment_stage_public_root "$stage" restore) || exit 1
  deployment_multivolume_capture "$original_ns" "$base" "$base_key" "$base_generation" "$layout" || exit "$?"
)

installer_deployment_multivolume_finish() (
  helper=$1; pending_leaf=${2:-deployment-base.pending}
  case "$pending_leaf" in deployment-base.pending|deployment-desktop.pending) ;; *) exit 1 ;; esac
  deployment_multivolume_policy || exit 0
  state=$(installer_runtime_state_dir) || exit 1
  if [ -e "$state/$pending_leaf" ]; then
    # A cold base may already have projected its streams. Finalize only;
    # never allocate/receive/copy the same public tree a second time.
    image_pending=$state/deployment-image.pending
    if [ ! -e "$image_pending" ] && [ ! -L "$image_pending" ]; then
      [ -f "$helper" ] && [ ! -L "$helper" ] || exit 1
      original_ns=$(readlink /proc/self/ns/mnt) || exit 1
      deployment_stage_namespace_command unshare -m /bin/sh -eu "$helper" "$INSTALLER_SUITE" volumes-finish "$original_ns" "$pending_leaf" || exit "$?"
    fi
    deployment_image_finish_pending "$pending_leaf" || exit "$?"
  else
    [ ! -L "$state/$pending_leaf" ] || exit 1
  fi
  deployment_image_associate_restored
)

# Restore independent volumes, verify the assembled public tree and
# activate it directly. No second staging copy is needed.
deployment_multivolume_activate_one() (
  umask 077
  original_ns=$1; base_key=$2; layout=$3; candidate=$4; args=$5; desktop=${6:-}
  state=$(installer_runtime_state_dir) || exit 1
  key=$(deployment_compatibility_key) || exit 1
  manifest=$candidate/manifest.tsv
  deployment_image_base_matches "$manifest" "$base_key" || exit 1
  generation=$(LC_ALL=C awk -F '\t' 'NR==5 {print $2}' "$manifest") || exit 1
  external_digest_valid "$generation" || exit 1
  work=$(mktemp -d "$state/.volume-restore.XXXXXX") || exit 1
  stage=; root=; map_ready=false
  cleanup_restore() {
    rc=$?
    trap - 0
    trap '' HUP INT TERM
    [ "$rc" -ne 76 ] || exit 76
    if [ "$map_ready" = true ]; then
      deployment_stage_public_unbind "$stage" "$root" "$work/map" || exit 76
    fi
    [ -z "$stage" ] || deployment_stage_release "$stage" restore || exit 76
    rm -f "$work/layout" "$work/demand" "$work/map" &&
      rmdir "$work" || exit 76
    exit "$rc"
  }
  trap cleanup_restore 0
  trap 'exit 76' HUP INT TERM
  deployment_image_transport_plan "$manifest" "$layout" "$key" >"$work/layout" || exit 1
  LC_ALL=C awk -F '\t' '$1=="volume" && $4!="empty-v1" {print $2 "\t" $5}' "$manifest" >"$work/demand" || exit 1
  stage=$(deployment_multivolume_open restore "$work/layout") || exit "$?"
  deployment_stage_allocate "$stage" restore "$work/demand" "$original_ns" || exit "$?"
  deployment_image_restore_stage "$stage" "$base_key" "$layout" "$candidate" >/dev/null || exit "$?"
  root=$(deployment_stage_public_root "$stage" restore) || exit 1
  deployment_stage_public_map "$stage" restore "$root" >"$work/map" &&
    deployment_stage_public_map_validate "$work/map" "$root" || exit 1
  map_ready=true
  deployment_stage_public_bind "$stage" restore "$root" "$work/map" || exit "$?"
  # Inspect all mounted public roles together, including home and root-home.
  deployment_base_sanitize "$root" activation "$stage" "$work/map" || exit "$?"
  deployment_base_packages_installed "$root" "$args" "$stage" "$work/map" || exit "$?"
  deployment_base_offline_match "$root" "$stage" "$work/map" || exit "$?"
  deployment_base_verify_checkpoint_kind "$root" "$desktop" || exit "$?"
  deployment_base_activate_tree "$root" "" "$stage" "$work/map" || exit "$?"
  # Record the exact volume generation, not merely its base checkpoint.
  # Cleanup failure still returns 76 and prevents successful native finish.
  layout_digest=$(deployment_digest "$layout") || exit 76
  (set -C; printf 'deployment-image-restored-v1\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$INSTALLER_RELEASE_ID" "$key" "${candidate##*/}" "$base_key" "$generation" "$layout_digest" \
    >"$state/deployment-image.restored") || exit 76
  printf '%s\n' "$generation"
)

deployment_multivolume_activate() (
  original_ns=$1; base_key=$2; args=$3; desktop=${4:-}
  deployment_multivolume_policy restore || exit 1
  state=$(installer_runtime_state_dir) || exit 1
  layout=$state/deployment-layout.tsv
  candidates=$(deployment_image_candidates "$layout" "$base_key") || exit 1
  while IFS= read -r candidate; do
    if generation=$(deployment_multivolume_activate_one "$original_ns" "$base_key" "$layout" "$candidate" "$args" "$desktop"); then
      external_digest_valid "$generation" || exit 76
      printf '%s\n' "$generation"
      exit 0
    else
      status=$?
      [ "$status" -ne 76 ] &&
        [ ! -e "$state/deployment-base.running" ] && [ ! -L "$state/deployment-base.running" ] &&
        [ ! -e "$state/deployment-base.complete" ] && [ ! -L "$state/deployment-base.complete" ] || exit 76
    fi
  done <<EOF
$candidates
EOF
  exit 1
)
