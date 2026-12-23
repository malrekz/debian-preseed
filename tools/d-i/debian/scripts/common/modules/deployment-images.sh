#!/bin/sh
# Content-addressed deployment image catalog. A verified inventory is not an
# image; only a complete independently hashed stream set may be discovered.
# All artifacts are local trusted media inputs, not cryptographic publisher
# signatures. No user authentication key is required.

# V1 native streams must match the target filesystem. V2/V3 may use
# Btrfs transport for XFS, ext4 and F2FS destinations. V3 explicitly
# describes empty public roles without formatting or storing a stream.
deployment_image_empty_record() (
  [ "$1" = deployment-image-v3 ] && [ "$2" != root ] &&
    deployment_volume_backend "$2" "$3" >/dev/null &&
    [ "$4:$5:$6" = 'empty-v1:0:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855' ]
)


deployment_image_transport_fs() (
  format=$1; role=$2; fs=$3; backend=$4
  expected=$(deployment_volume_backend "$role" "$fs") || exit 1
  if [ "$expected" = "$backend" ]; then
    printf '%s\n' "$fs"
  elif [ "$backend" = btrfs-full-v1 ] &&
       { [ "$format" = deployment-image-v2 ] || [ "$format" = deployment-image-v3 ]; }; then
    [ "$(deployment_volume_backend "$role" btrfs)" = "$backend" ] || exit 1
    printf '%s\n' btrfs
  else
    exit 1
  fi
)

deployment_image_transport_plan() (
  manifest=$1; layout=$2; key=$3
  deployment_image_manifest_validate "$manifest" "$key" "$layout" || exit 1
  format=$(sed -n '1p' "$manifest") || exit 1
  while IFS="$(printf '\t')" read -r row role fs backend bytes digest; do
    [ "$row" = volume ] || continue
    [ "$backend" != empty-v1 ] || continue
    transport=$(deployment_image_transport_fs "$format" "$role" "$fs" "$backend") || exit 1
    printf '%s\t%s\n' "$role" "$transport"
  done <"$manifest"
)

deployment_image_manifest_validate() (
  manifest=$1; expected_key=$2; layout=$3
  external_private_file "$manifest" || exit 1
  size=$(external_regular_size "$manifest") || exit 1
  [ "$size" -gt 0 ] && [ "$size" -le 16384 ] || exit 1
  external_digest_valid "$expected_key" &&
    deployment_volume_plan_validate "$layout" || exit 1
  # Compare exact volume set against the current caller-owned plan; disallow
  # excess, missing or duplicate streams, paths and unsupported formats.
  LC_ALL=C awk -F '\t' -v key="$expected_key" '
    FNR==NR {wanted[$1]=$2; next}
    FNR==1 && $0=="deployment-image-v1" {format=1; next}
    FNR==1 && $0=="deployment-image-v2" {format=2; next}
    FNR==1 && $0=="deployment-image-v3" {format=3; next}
    FNR==2 && NF==2 && $1=="compatibility" && $2==key {next}
    FNR==3 && NF==2 && $1=="inventory" && length($2)==64 && $2~/^[0-9a-f]+$/ {inventory=1; next}
    FNR==4 && format>=2 && NF==2 && $1=="base-key" && length($2)==64 && $2~/^[0-9a-f]+$/ {base=1; next}
    FNR==5 && format>=2 && NF==2 && $1=="base-generation" && length($2)==64 && $2~/^[0-9a-f]+$/ {generation=1; next}
    ((format==1 && FNR>3) || (format>=2 && FNR>5)) && NF==6 && $1=="volume" {
      if (!( $2 in wanted ) || wanted[$2]!=$3 || seen[$2]++) {bad=1; exit 2}
      if($4=="empty-v1") {
        if(format!=3 || $2=="root" || $5!="0" ||
           $6!="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") {bad=1; exit 2}
        next
      }
      if ($4 !~ /^(btrfs-full-v1|xfs-level0-v1|pax-v1)$/ ||
          $5 !~ /^[1-9][0-9]*$/ || length($5)>15 ||
          length($6)!=64 || $6 !~ /^[0-9a-f]+$/) {bad=1; exit 2}
      next
    }
    {bad=1; exit 2}
    END {
      if(bad || !format || !inventory || (format>=2 && (!base || !generation))) exit 2
      for(role in wanted) if(!seen[role]) exit 2
    }
  ' "$layout" "$manifest" || exit 1
  format=$(sed -n '1p' "$manifest") || exit 1
  while IFS="$(printf '\t')" read -r row role fs backend bytes digest || [ -n "$row$role$fs$backend$bytes$digest" ]; do
    [ "$row" = volume ] || continue
    if [ "$backend" = empty-v1 ]; then
      deployment_image_empty_record "$format" "$role" "$fs" "$backend" "$bytes" "$digest" || exit 1
    else
      deployment_image_transport_fs "$format" "$role" "$fs" "$backend" >/dev/null || exit 1
    fi
  done <"$manifest"
)

deployment_image_validate() (
  root=$1; directory=$2; key=$3; generation=$4; layout=$5
  external_digest_valid "$key" && external_digest_valid "$generation" || exit 1
  [ "$(external_cache_mount_root)" = "$root" ] || exit 1
  external_private_directory "$root/deployment-images" &&
    external_private_directory "$root/deployment-images/$key" &&
    external_private_directory "$directory" || exit 1
  [ "$directory" = "$root/deployment-images/$key/$generation" ] || exit 1
  manifest=$directory/manifest.tsv
  deployment_image_candidate_validate "$directory" "$key" "$layout" || exit 1
  [ "$(deployment_digest "$manifest")" = "$generation" ] || exit 1
  inventory=$(LC_ALL=C awk -F '\t' 'NR==3 {print $2}' "$manifest") || exit 1
  external_private_directory "$root/deployments" &&
    external_private_directory "$root/deployments/$key" &&
    deployment_inventory_validate "$root/deployments/$key/$inventory" "$key" "$inventory" || exit 1
  # Exact member/size verification above is metadata-only. The full
  # stream hashes are checked by the restoration owner before target writes.
)

deployment_image_pointer() (
  index=$1; name=$2
  case "$name" in latest|previous) ;; *) exit 1 ;; esac
  external_private_directory "$index" &&
    external_private_file "$index/$name" || exit 1
  [ "$(external_regular_size "$index/$name")" = 65 ] || exit 1
  IFS= read -r generation <"$index/$name" || exit 1
  external_digest_valid "$generation" || exit 1
  printf '%s\n' "$generation"
)

deployment_image_candidates() (
  layout=$1; base_key=${2:-}
  [ -z "$base_key" ] || external_digest_valid "$base_key" || exit 1
  [ "${EXTERNAL_CACHE_ENABLE:-false}:${EXTERNAL_CACHE_OFFLINE_TRUST:-false}" = true:true ] || exit 1
  root=$(external_cache_mount_root) || exit 1
  key=$(deployment_compatibility_key) || exit 1
  index=$root/deployment-images/$key
  external_private_directory "$root/deployment-images" &&
    external_private_directory "$index" || exit 1
  last=
  for pointer in latest previous; do
    generation=$(deployment_image_pointer "$index" "$pointer") || continue
    [ "$generation" != "$last" ] || continue
    directory=$index/$generation
    deployment_image_validate "$root" "$directory" "$key" "$generation" "$layout" || continue
    if [ -n "$base_key" ]; then
      deployment_image_base_matches "$directory/manifest.tsv" "$base_key" || continue
    fi
    printf '%s\n' "$directory"
    last=$generation
  done
  [ -n "$last" ]
)

deployment_image_select() (
  candidates=$(deployment_image_candidates "$1") || exit 1
  printf '%s\n' "$candidates" | sed -n '1p'
)

deployment_stream_digest() (
  external_private_file "$1" || exit 1
  # Unlike small record hashes, a stream read can run for minutes on USB
  # media. Supervise the complete read and never accept a truncated hash.
  hash=$(deployment_stage_command 900 source_sha256 <"$1") || exit "$?"
  digest=${hash%% *}
  external_digest_valid "$digest" || exit 1
  printf '%s\n' "$digest"
)

deployment_image_verify_streams() (
  directory=$1
  # Caller has validated the manifest, exact role set and private paths.
  # Recheck the mount identity before each expensive verification.
  root=$(external_cache_mount_root) || exit 1
  generation=${directory##*/}
  index=${directory%/*}; key=${index##*/}
  external_digest_valid "$key" && external_digest_valid "$generation" || exit 1
  [ "$index" = "$root/deployment-images/$key" ] || exit 1
  external_private_directory "$root/deployment-images" &&
    external_private_directory "$index" &&
    external_private_directory "$directory" &&
    external_private_file "$directory/manifest.tsv" || exit 1
  bytes=$(external_regular_size "$directory/manifest.tsv") || exit 1
  [ "$bytes" -gt 0 ] && [ "$bytes" -le 16384 ] &&
    [ "$(deployment_digest "$directory/manifest.tsv")" = "$generation" ] || exit 1
  format=$(sed -n '1p' "$directory/manifest.tsv") || exit 1
  while IFS="$(printf '\t')" read -r row role fs backend bytes digest || [ -n "$row$role$fs$backend$bytes$digest" ]; do
    [ "$row" = volume ] || continue
    [ "$(external_cache_mount_root)" = "$root" ] || exit 1
    deployment_volume_backend "$role" "$fs" >/dev/null || exit 1
    stream=$directory/$role.img
    if [ "$backend" = empty-v1 ]; then
      deployment_image_empty_record "$format" "$role" "$fs" "$backend" "$bytes" "$digest" &&
        [ ! -e "$stream" ] && [ ! -L "$stream" ] || exit 1
      continue
    fi
    deployment_image_transport_fs "$format" "$role" "$fs" "$backend" >/dev/null || exit 1
    external_private_file "$stream" &&
      [ "$(external_regular_size "$stream")" = "$bytes" ] || exit 1
    actual=$(deployment_stream_digest "$stream") || exit "$?"
    [ "$actual" = "$digest" ] || exit 1
  done <"$directory/manifest.tsv"
)

# Limit every new stream using the existing reserve/maximum-usage policy.
# A file-size rlimit is a hard per-process bound even if compression, sparse
# files or shared extents make du unsuitable as a stream-size estimate.
deployment_stream_budget() (
  root=$1
  percent=${EXTERNAL_CACHE_MAX_USAGE_PERCENT:-92}
  reserve=${EXTERNAL_CACHE_MIN_FREE_GIB:-2}
  case "$percent:$reserve" in *[!0-9:]*|:*|*:) exit 1 ;; esac
  [ "${#percent}" -le 2 ] && [ "$percent" -ge 1 ] && [ "$percent" -le 99 ] &&
    [ "${#reserve}" -le 5 ] || exit 1
  # df -Pk reports 1024-byte blocks; POSIX ulimit -f counts 512-byte blocks.
  # Multiply available KiB by 2 so full desktop snapshots are not artificially halved.
  LC_ALL=C df -Pk "$root" | LC_ALL=C awk -v p="$percent" -v r="$reserve" '
    NR==2 && $2~/^[0-9]+$/ && $3~/^[0-9]+$/ && $4~/^[0-9]+$/ {
      a=$4-r*1048576; b=int($2*p/100)-$3; n=(a<b?a:b)
      # Hold another 64 MiB for metadata, manifests and atomic publication.
      n-=65536; if(n<=0) exit 1; printf "%.0f\n", n*2; ok=1
    }
    END {if(!ok) exit 1}
  '
)

# V1 describes generic isolated streams. Only V2/V3 identify the
# independently generated public base for automatic base restoration.
deployment_image_base_matches() (
  manifest=$1; key=$2
  external_private_file "$manifest" && external_digest_valid "$key" || exit 1
  LC_ALL=C awk -F '\t' -v key="$key" '
    NR==1 && ($0=="deployment-image-v2" || $0=="deployment-image-v3") {format=1}
    NR==4 && NF==2 && $1=="base-key" && $2==key {base=1}
    END {exit !(format && base)}
  ' "$manifest"
)

deployment_image_capture_rows() (
  stage=$1; work=$2; root=$3; target_layout=${4:-$stage/layout.tsv}; empty_plan=${5:-}
  deployment_volume_plan_validate "$target_layout" || exit 1
  deployment_stage_public_ready "$stage" || exit 1
  external_private_directory "$work" || exit 1
  while IFS="$(printf '\t')" read -r role fs || [ -n "$role$fs" ]; do
    backend=$(deployment_volume_backend "$role" "$fs") || exit 1
    target_fs=$(LC_ALL=C awk -F '\t' -v role="$role" '$1==role {n++; fs=$2} END {if(n!=1) exit 2; print fs}' "$target_layout") || exit 1
    [ "$(external_cache_mount_root)" = "$root" ] || exit 76
    budget=$(deployment_stream_budget "$root") || exit 1
    case "$budget" in ''|*[!0-9]*) exit 1 ;; esac
    # POSIX ulimit uses 512-byte blocks in some shells and KiB in others.
    # Choosing the KiB count as the numeric bound is conservative.
    if (ulimit -f "$budget" && deployment_volume_capture "$stage" "$role" "$fs" "$work/$role.img"); then :; else
      status=$?
      case "$status" in 76|124|125|129|130|137|143) exit 76 ;; *) exit 1 ;; esac
    fi
    bytes=$(external_regular_size "$work/$role.img") || exit 1
    [ "$bytes" -gt 0 ] || exit 1
    digest=$(deployment_stream_digest "$work/$role.img") || exit "$?"
    printf 'volume\t%s\t%s\t%s\t%s\t%s\n' "$role" "$target_fs" "$backend" "$bytes" "$digest" >>"$work/manifest.tsv" || exit 1
  done <"$stage/layout.tsv"
  if [ -n "$empty_plan" ]; then
    external_private_file "$empty_plan" || exit 1
    while IFS="$(printf '\t')" read -r role fs; do
      deployment_image_empty_record deployment-image-v3 "$role" "$fs" empty-v1 0 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855' || exit 1
      printf 'volume\t%s\t%s\tempty-v1\t0\t%s\n' "$role" "$fs" 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855' >>"$work/manifest.tsv" || exit 1
    done <"$empty_plan"
  fi
)

# Inspect a not-yet-discoverable candidate. Manifest syntax, sizes and
# exact member set are checked even before the final inventory exists.
deployment_image_candidate_validate() (
  work=$1; key=$2; layout=$3
  external_private_directory "$work" &&
    deployment_image_manifest_validate "$work/manifest.tsv" "$key" "$layout" || exit 1
  count=0
  for child in "$work"/* "$work"/.[!.]* "$work"/..?*; do
    [ -e "$child" ] || [ -L "$child" ] || continue
    external_private_file "$child" || exit 1
    leaf=${child##*/}
    case "$leaf" in
      manifest.tsv) ;;
      *.img)
        role=${leaf%.img}
        bytes=$(LC_ALL=C awk -F '\t' -v role="$role" '$1=="volume" && $2==role && $4!="empty-v1" {n++; size=$5} END {if(n!=1) exit 2; print size}' "$work/manifest.tsv") || exit 1
        [ "$(external_regular_size "$child")" = "$bytes" ] || exit 1 ;;
      *) exit 1 ;;
    esac
    count=$((count+1))
  done
  [ "$count" -eq "$(LC_ALL=C awk -F '\t' '$1=="volume" && $4!="empty-v1" {n++} END {print n+1}' "$work/manifest.tsv")" ]
)

# Deferred public-volume capture. The all-zero inventory is a deliberately
# non-discoverable placeholder; no pointer or generation directory is
# created before the final authenticated inventory has been captured.
deployment_image_capture_pending() (
  umask 077
  stage=$1; base_key=$2; base_generation=$3; layout=$4; empty_plan=$5
  deployment_volume_plan_validate "$layout" && external_private_file "$empty_plan" || exit 1
  [ "${EXTERNAL_CACHE_DEPLOYMENT_VOLUMES:-false}:${EXTERNAL_CACHE_DEPLOYMENT_BASE:-false}:${EXTERNAL_CACHE_OFFLINE_TRUST:-false}" = true:true:true ] || exit 1
  source_network_acquisition_allowed || exit 1
  deployment_stage_public_ready "$stage" &&
    external_digest_valid "$base_key" && external_digest_valid "$base_generation" || exit 1
  root=$(external_cache_mount_root) || exit 1
  key=$(deployment_compatibility_key) || exit 1
  state=$(installer_runtime_state_dir) || exit 1
  pending=$state/deployment-image.pending
  [ ! -e "$pending" ] && [ ! -L "$pending" ] || exit 1
  parent=$(offline_private_child "$root" deployment-images) || exit 1
  index=$(offline_private_child "$parent" "$key") || exit 1
  work=$(mktemp -d "$index/.pending.XXXXXX") || exit 1
  retained=false
  trap '
    rc=$?
    trap - 0
    trap "" HUP INT TERM
    if [ "$retained" = true ] || [ "$rc" -eq 76 ]; then exit "$rc"; fi
    [ "$(external_cache_mount_root)" = "$root" ] || exit 76
    for child in "$work/"*.img "$work/manifest.tsv"; do
      [ -e "$child" ] || [ -L "$child" ] || continue
      rm -f "$child" || exit 76
    done
    rmdir "$work" || exit 76
    exit "$rc"
  ' 0
  trap 'exit 76' HUP INT TERM
  placeholder=$(printf '%064d' 0)
  printf 'deployment-image-v3\ncompatibility\t%s\ninventory\t%s\nbase-key\t%s\nbase-generation\t%s\n' \
    "$key" "$placeholder" "$base_key" "$base_generation" >"$work/manifest.tsv" || exit 1
  deployment_image_capture_rows "$stage" "$work" "$root" "$layout" "$empty_plan" || exit "$?"
  deployment_image_candidate_validate "$work" "$key" "$layout" || exit 1
  digest=$(deployment_digest "$work/manifest.tsv") || exit 1
  layout_digest=$(deployment_digest "$layout") || exit 1
  [ "$(external_cache_mount_root)" = "$root" ] && sync || exit 76
  # The private installer receipt is bound to this installation, layout,
  # compatibility, exact manifest bytes and a random candidate directory.
  (set -C; printf 'deployment-pending-v1\t%s\t%s\t%s\t%s\t%s\n' \
    "$INSTALLER_RELEASE_ID" "$key" "${work##*/}" "$digest" "$layout_digest" >"$pending") || exit 76
  retained=true
  installer_info "public volume streams retained pending final inventory" || :
)

# Atomic publication shared by generic staging and the deferred public base.
deployment_image_commit_generation() (
  umask 077
  root=$1; key=$2; work=$3; layout=$4
  external_digest_valid "$key" || exit 1
  index=$root/deployment-images/$key
  [ "$(external_cache_mount_root)" = "$root" ] &&
    external_private_directory "$root/deployment-images" && external_private_directory "$index" || exit 76
  case "$work" in "$index"/.candidate.??????|"$index"/.pending.??????) ;; *) exit 1 ;; esac
  pointer=
  trap '[ -z "$pointer" ] || { [ "$(external_cache_mount_root)" = "$root" ] && rm -f "$pointer"; }' 0
  trap 'exit 76' HUP INT TERM
  deployment_image_candidate_validate "$work" "$key" "$layout" || exit 1
  inventory=$(LC_ALL=C awk -F '\t' 'NR==3 {print $2}' "$work/manifest.tsv") || exit 1
  deployment_inventory_validate "$root/deployments/$key/$inventory" "$key" "$inventory" || exit 1
  generation=$(deployment_digest "$work/manifest.tsv") || exit 1
  destination=$index/$generation
  [ "$(external_cache_mount_root)" = "$root" ] || exit 1
  if [ -e "$destination" ] || [ -L "$destination" ]; then
    deployment_image_validate "$root" "$destination" "$key" "$generation" "$layout" || exit 1
    # Existing immutable generation may have suffered media corruption.
    while IFS="$(printf '\t')" read -r row role fs backend bytes digest || [ -n "$row$role$fs$backend$bytes$digest" ]; do
      [ "$row" = volume ] && [ "$backend" != empty-v1 ] || continue
      [ "$(deployment_stream_digest "$destination/$role.img")" = "$digest" ] || exit 1
    done <"$work/manifest.tsv"
  else
    sync || exit 1
    mv "$work" "$destination" || exit 1
  fi
  if [ -e "$index/latest" ] || [ -L "$index/latest" ]; then
    external_private_file "$index/latest" || exit 1
    old=$(deployment_image_pointer "$index" latest) || old=
    # Protect a previously published compatible, fully readable generation
    # before replacing its discovery pointer. Never displace a usable
    # fallback with an unreadable generation. If interrupted between the two
    # atomic renames, the old latest remains selected.
    if [ -n "$old" ] && [ "$old" != "$generation" ] &&
       deployment_image_validate "$root" "$index/$old" "$key" "$old" "$layout" &&
       deployment_image_verify_streams "$index/$old"; then
      if [ -e "$index/previous" ] || [ -L "$index/previous" ]; then
        external_private_file "$index/previous" || exit 1
      fi
      pointer=$(mktemp "$index/.previous.XXXXXX") || exit 1
      printf '%s\n' "$old" >"$pointer" || exit 1
      sync || exit 1
      mv -f "$pointer" "$index/previous" || exit 1
      pointer=
      sync || exit 1
    fi
  fi
  pointer=$(mktemp "$index/.latest.XXXXXX") || exit 1
  printf '%s\n' "$generation" >"$pointer" || exit 1
  sync || exit 1
  mv -f "$pointer" "$index/latest" || exit 1
  pointer=
  sync || exit 1
  installer_info "deployment image published compatibility=$key generation=$generation" || :
  printf '%s\n' "$generation"
)

deployment_image_publish() (
  umask 077
  stage=$1; inventory=$2
  deployment_stage_public_ready "$stage" || exit 1
  source_network_acquisition_allowed || exit 1
  [ "${EXTERNAL_CACHE_ENABLE:-false}:${EXTERNAL_CACHE_OFFLINE_TRUST:-false}" = true:true ] || exit 1
  root=$(external_cache_mount_root) || exit 1
  key=$(deployment_compatibility_key) || exit 1
  external_digest_valid "$inventory" || exit 1
  external_private_directory "$root/deployments" &&
    external_private_directory "$root/deployments/$key" &&
    deployment_inventory_validate "$root/deployments/$key/$inventory" "$key" "$inventory" || exit 1
  parent=$(offline_private_child "$root" deployment-images) || exit 1
  index=$(offline_private_child "$parent" "$key") || exit 1
  work=$(mktemp -d "$index/.candidate.XXXXXX") || exit 1
  pointer=
  # Only delete fixed files under the freshly created private candidate.
  # Never remove a prior generation, even on ENOSPC or interruption.
  deployment_image_cleanup() {
    rc=$?
    trap - 0
    trap '' HUP INT TERM
    # If the removable device vanished, the pathname is no longer an
    # authorized cleanup target. Preserve evidence and report uncertainty.
    [ "$(external_cache_mount_root)" = "$root" ] || exit 76
    for child in "$work/"*.img "$work/manifest.tsv"; do
      [ -e "$child" ] || [ -L "$child" ] || continue
      rm -f "$child" || rc=76
    done
    if [ -d "$work" ]; then rmdir "$work" || rc=76; fi
    [ -z "$pointer" ] || rm -f "$pointer" || rc=76
    exit "$rc"
  }
  trap deployment_image_cleanup 0
  trap 'exit 76' HUP INT TERM
  printf 'deployment-image-v1\ncompatibility\t%s\ninventory\t%s\n' "$key" "$inventory" >"$work/manifest.tsv" || exit 1
  deployment_image_capture_rows "$stage" "$work" "$root" || exit "$?"
  deployment_image_commit_generation "$root" "$key" "$work" "$stage/layout.tsv"

)

# Only the final inventory owner may turn a pending public stream set into
# a discoverable generation. No live target paths or old inventory are read.
deployment_image_finish_pending() (
  umask 077
  pending_leaf=${1:-deployment-base.pending}
  case "$pending_leaf" in deployment-base.pending|deployment-desktop.pending) ;; *) exit 1 ;; esac
  [ "${EXTERNAL_CACHE_DEPLOYMENT_VOLUMES:-false}" = true ] || exit 0
  source_network_acquisition_allowed || exit 0
  state=$(installer_runtime_state_dir) || exit 1
  pending=$state/deployment-image.pending
  [ -e "$pending" ] || { [ ! -L "$pending" ]; exit $?; }
  external_private_file "$pending" && [ "$(external_regular_size "$pending")" -le 400 ] || exit 1
  IFS="$(printf '\t')" read -r version release key leaf digest layout_digest extra <"$pending" || exit 1
  [ "$version" = deployment-pending-v1 ] && [ "$release" = "$INSTALLER_RELEASE_ID" ] &&
    [ "$key" = "$(deployment_compatibility_key)" ] && [ -z "$extra" ] &&
    external_digest_valid "$key" && external_digest_valid "$digest" && external_digest_valid "$layout_digest" || exit 1
  case "$leaf" in .pending.??????) ;; *) exit 1 ;; esac
  case "${leaf#.pending.}" in *[!A-Za-z0-9]*) exit 1 ;; esac
  layout=$state/deployment-layout.tsv
  deployment_volume_plan_validate "$layout" &&
    [ "$(deployment_digest "$layout")" = "$layout_digest" ] || exit 1
  root=$(external_cache_mount_root) || exit 1
  index=$root/deployment-images/$key
  work=$index/$leaf
  external_private_directory "$root/deployment-images" &&
    external_private_directory "$index" &&
    deployment_image_candidate_validate "$work" "$key" "$layout" &&
    [ "$(deployment_digest "$work/manifest.tsv")" = "$digest" ] || exit 1
  receipt=$state/deployment-inventory.complete
  external_private_file "$receipt" && [ "$(external_regular_size "$receipt")" -eq 130 ] || exit 1
  IFS=' ' read -r completed inventory extra <"$receipt" || exit 1
  [ "$completed" = "$INSTALLER_RELEASE_ID" ] && [ -z "$extra" ] &&
    external_digest_valid "$inventory" || exit 1
  external_private_directory "$root/deployments" &&
    external_private_directory "$root/deployments/$key" &&
    deployment_inventory_validate "$root/deployments/$key/$inventory" "$key" "$inventory" || exit 1
  current=${INSTALLER_RUNTIME_DIR:-/tmp/install-runtime}/bootstrap/payload.manifest
  [ "$(deployment_digest "$root/deployments/$key/$inventory/payload.manifest")" = "$(deployment_digest "$current")" ] || exit 1
  # Require the same independently generated base generation that this
  # install will publish. The cached final inventory never authorizes a
  # different base, even if its class selection matches.
  base_receipt=$state/$pending_leaf
  external_private_file "$base_receipt" && [ "$(external_regular_size "$base_receipt")" -eq 195 ] || exit 1
  IFS=' ' read -r base_release base_key base_generation extra <"$base_receipt" || exit 1
  [ "$base_release" = "$INSTALLER_RELEASE_ID" ] && [ -z "$extra" ] &&
    external_digest_valid "$base_key" && external_digest_valid "$base_generation" &&
    deployment_image_base_matches "$work/manifest.tsv" "$base_key" || exit 1
  [ "$(LC_ALL=C awk -F '\t' 'NR==5 {print $2}' "$work/manifest.tsv")" = "$base_generation" ] || exit 1
  placeholder=$(printf '%064d' 0)
  [ "$(LC_ALL=C awk -F '\t' 'NR==3 {print $2}' "$work/manifest.tsv")" = "$placeholder" ] || exit 1
  temp=$(mktemp "$state/.deployment-final-manifest.XXXXXX") || exit 1
  trap 'rm -f "$temp"' 0
  trap 'exit 76' HUP INT TERM
  LC_ALL=C awk -F '\t' -v inventory="$inventory" 'NR==3 {print "inventory\t" inventory; next} {print}' \
    "$work/manifest.tsv" >"$temp" || exit 1
  deployment_image_manifest_validate "$temp" "$key" "$layout" || exit 1
  [ "$(external_cache_mount_root)" = "$root" ] || exit 76
  # Copy only to the exact owned pending directory. An interrupted update
  # is not discoverable because the public pointer has not changed.
  final=$(mktemp "$work/.manifest.XXXXXX") || exit 1
  cp "$temp" "$final" && chmod 0600 "$final" && mv -f "$final" "$work/manifest.tsv" || exit 76
  generation=$(deployment_image_commit_generation "$root" "$key" "$work" "$layout") || exit "$?"
  external_digest_valid "$generation" || exit 76
  # If an identical generation already existed, the candidate directory
  # remains. Only remove its exact verified members.
  if [ -d "$work" ]; then
    [ "$(external_cache_mount_root)" = "$root" ] &&
      deployment_image_candidate_validate "$work" "$key" "$layout" || exit 76
    while IFS="$(printf '\t')" read -r role fs; do rm -f "$work/$role.img" || exit 76; done <"$layout"
    rm -f "$work/manifest.tsv" && rmdir "$work" || exit 76
  fi
  rm -f "$pending" || exit 76
)

# Record actual reuse against the current final inventory without
# duplicating large immutable stream files. Associations are historical
# metadata only, never discovery pointers or permission to skip APT.
deployment_image_restored_fields() (
  root=$1; expected_key=$2
  state=$(installer_runtime_state_dir) || exit 1
  receipt=$state/deployment-image.restored
  external_private_file "$receipt" &&
    [ "$(external_regular_size "$receipt")" -le 512 ] || exit 1
  IFS="$(printf '\t')" read -r version release key image base_key base_generation layout_digest extra <"$receipt" || exit 1
  [ "$version" = deployment-image-restored-v1 ] &&
    [ "$release" = "$INSTALLER_RELEASE_ID" ] &&
    [ "$key" = "$expected_key" ] && [ "$key" = "$(deployment_compatibility_key)" ] && [ -z "$extra" ] || exit 1
  for digest in "$key" "$image" "$base_key" "$base_generation" "$layout_digest"; do
    external_digest_valid "$digest" || exit 1
  done
  external_private_file "$state/deployment-base.complete" &&
    external_private_file "$state/deployment-base.restored" &&
    [ "$(cat "$state/deployment-base.complete")" = "$release" ] &&
    [ "$(cat "$state/deployment-base.restored")" = "$release" ] &&
    [ ! -e "$state/deployment-base.running" ] && [ ! -L "$state/deployment-base.running" ] || exit 1
  layout=$state/deployment-layout.tsv
  deployment_volume_plan_validate "$layout" &&
    [ "$(deployment_digest "$layout")" = "$layout_digest" ] || exit 1
  [ "$(external_cache_mount_root)" = "$root" ] || exit 1
  directory=$root/deployment-images/$key/$image
  deployment_image_validate "$root" "$directory" "$key" "$image" "$layout" &&
    deployment_image_base_matches "$directory/manifest.tsv" "$base_key" &&
    [ "$(LC_ALL=C awk -F '\t' 'NR==5 {print $2}' "$directory/manifest.tsv")" = "$base_generation" ] || exit 1
  inventory=$(LC_ALL=C awk -F '\t' 'NR==3 {print $2}' "$directory/manifest.tsv") || exit 1
  external_digest_valid "$inventory" || exit 1
  printf '%s %s %s %s %s\n' "$image" "$base_key" "$base_generation" "$layout_digest" "$inventory"
)

deployment_image_associate_restored() (
  umask 077
  [ "${EXTERNAL_CACHE_DEPLOYMENT_VOLUMES:-false}" = true ] || exit 0
  source_network_acquisition_allowed || exit 0
  state=$(installer_runtime_state_dir) || exit 1
  receipt=$state/deployment-image.restored
  [ -e "$receipt" ] || { [ ! -L "$receipt" ]; exit $?; }
  root=$(external_cache_mount_root) || exit 1
  key=$(deployment_compatibility_key) || exit 1
  release=$INSTALLER_RELEASE_ID
  fields=$(deployment_image_restored_fields "$root" "$key") || exit 1
  IFS=' ' read -r image base_key base_generation layout_digest original_inventory extra <<EOF || exit 1
$fields
EOF
  [ -z "$extra" ] || exit 1
  final=$state/deployment-inventory.complete
  external_private_file "$final" && [ "$(external_regular_size "$final")" -eq 130 ] || exit 1
  IFS=' ' read -r completed inventory extra <"$final" || exit 1
  [ "$completed" = "$release" ] && [ -z "$extra" ] &&
    external_digest_valid "$inventory" || exit 1
  previous=$root/deployments/$key/$inventory
  deployment_inventory_validate "$previous" "$key" "$inventory" || exit 1
  current=${INSTALLER_RUNTIME_DIR:-/tmp/install-runtime}/bootstrap/payload.manifest
  external_private_file "$current" &&
    [ "$(deployment_digest "$previous/payload.manifest")" = "$(deployment_digest "$current")" ] || exit 1
  [ "$(external_cache_mount_root)" = "$root" ] || exit 1
  # Each association is immutable and keyed by both identities. Inventory
  # metadata is already deliberately retained by the cache GC owner. A
  # historical link may describe an image later retired by GC.
  parent=$(offline_private_child "$root" deployment-image-links) || exit 1
  index=$(offline_private_child "$parent" "$key") || exit 1
  links=$(offline_private_child "$index" "$image") || exit 1
  path=$links/$inventory
  expected=$(printf 'deployment-image-link-v1\ncompatibility\t%s\nimage\t%s\ninventory\t%s\nbase-key\t%s\nbase-generation\t%s\nlayout\t%s\n' \
    "$key" "$image" "$inventory" "$base_key" "$base_generation" "$layout_digest") || exit 1
  if [ -e "$path" ] || [ -L "$path" ]; then
    external_private_file "$path" && [ "$(external_regular_size "$path")" -le 1024 ] &&
      [ "$(cat "$path")" = "$expected" ] || exit 1
    exit 0
  fi
  temp=$(mktemp "$links/.link.XXXXXX") || exit 1
  trap '[ "$(external_cache_mount_root)" != "$root" ] || rm -f "$temp"' 0
  trap 'exit 1' HUP INT TERM
  printf '%s\n' "$expected" >"$temp" &&
    [ "$(external_cache_mount_root)" = "$root" ] &&
    sync && mv "$temp" "$path" && sync || exit 1
  installer_info "deployment image reused generation=$image final_inventory=$inventory" || :
)

# An independently allocated, fully owned loop stage can be discarded
# after an ordinary backend error. Hash each stream exactly once, in its
# native reader before use; no real target is written until all readers
# succeed. Retain the complete upfront check for generic caller stages.
deployment_image_restore_candidate_ready() (
  stage=$1; candidate=$2
  if deployment_stage_backing_files "$stage" restore >/dev/null; then
    exit 0
  fi
  deployment_image_verify_streams "$candidate"
)

deployment_image_restore_stage() (
  umask 077
  stage=$1; base_key=${2:-}; target_layout=${3:-$stage/layout.tsv}; selected=${4:-}
  deployment_stage_validate "$stage" restore &&
    deployment_volume_plan_validate "$target_layout" || exit 1
  [ ! -e "$stage/restore.running" ] && [ ! -L "$stage/restore.running" ] &&
    [ ! -e "$stage/restore.complete" ] && [ ! -L "$stage/restore.complete" ] || exit 76
  candidates=$(deployment_image_candidates "$target_layout" "$base_key") || exit 1
  directory=
  # The owning multivolume caller may retry only after releasing its
  # complete disposable stage. Generic stages still verify all bytes
  # before their first isolated write.
  while IFS= read -r candidate; do
    [ -z "$selected" ] || [ "$candidate" = "$selected" ] || continue
    if deployment_image_restore_candidate_ready "$stage" "$candidate"; then
      directory=$candidate
      break
    else
      status=$?
      [ "$status" -ne 76 ] || exit 76
    fi
  done <<EOF
$candidates
EOF
  [ -n "$directory" ] || exit 1
  root=$(external_cache_mount_root) || exit 1
  manifest=$directory/manifest.tsv
  key=$(deployment_compatibility_key) || exit 1
  format=$(sed -n '1p' "$manifest") || exit 1
  transport_plan=$(deployment_image_transport_plan "$manifest" "$target_layout" "$key") || exit 1
  expected=$(printf '%s\n' "$transport_plan" | LC_ALL=C sort) || exit 1
  actual=$(LC_ALL=C sort "$stage/layout.tsv") || exit 1
  [ "$expected" = "$actual" ] || exit 1
  # Preflight every staging volume and native tool. Each stream is
  # authenticated by its reader before any bytes enter that volume.
  while IFS="$(printf '\t')" read -r row role fs backend bytes digest || [ -n "$row$role$fs$backend$bytes$digest" ]; do
    [ "$row" = volume ] && [ "$backend" != empty-v1 ] || continue
    transport=$(deployment_image_transport_fs "$format" "$role" "$fs" "$backend") || exit 1
    volume=$(deployment_stage_volume "$stage" restore "$role" "$transport") || exit 1
    deployment_empty_volume "$volume" "$transport" || exit 1
    case "$backend" in
      btrfs-full-v1) command -v btrfs >/dev/null 2>&1 || exit 1 ;;
      xfs-level0-v1) command -v xfsrestore >/dev/null 2>&1 || exit 1 ;;
      pax-v1) deployment_gnu_tar_available || exit 1 ;;
      *) exit 1 ;;
    esac
  done <"$manifest"
  [ ! -e "$stage/restore.running" ] && [ ! -L "$stage/restore.running" ] &&
    [ ! -e "$stage/restore.complete" ] && [ ! -L "$stage/restore.complete" ] || exit 76
  # Bind the running receipt to the exact release, image and layout. A
  # failed restore cannot be replayed or mistaken for a different image.
  layout_digest=$(deployment_digest "$stage/layout.tsv") || exit 1
  key=$(deployment_compatibility_key) || exit 1
  (set -C; printf 'deployment-restore-v1\t%s\t%s\t%s\t%s\n' \
    "$INSTALLER_RELEASE_ID" "$key" "${directory##*/}" "$layout_digest" >"$stage/restore.running") || exit 76
  trap 'exit 76' HUP INT TERM
  while IFS="$(printf '\t')" read -r row role fs backend bytes digest || [ -n "$row$role$fs$backend$bytes$digest" ]; do
    [ "$row" = volume ] && [ "$backend" != empty-v1 ] || continue
    [ "$(external_cache_mount_root)" = "$root" ] || exit 76
    transport=$(deployment_image_transport_fs "$format" "$role" "$fs" "$backend") || exit 76
    if deployment_volume_restore "$stage" "$role" "$transport" "$directory/$role.img" "$bytes" "$digest"; then :; else
      deployment_restore_failure "$stage" "$?"
      exit "$?"
    fi
  done <"$manifest"
  sync || exit 76
  mv "$stage/restore.running" "$stage/restore.complete" || exit 76
  # This is completion of isolated data restoration, NOT a native install
  # completion marker. Activation must separately regenerate host state and
  # prove package, filesystem and boot contracts.
  installer_info 'deployment streams restored to isolated staging volumes' || :
)
