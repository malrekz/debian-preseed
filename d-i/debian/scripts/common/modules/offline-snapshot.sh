#!/bin/sh
# Seal immutable evidence from the current acquisition run, not whatever
# receipts happened to be present on a removable device. A capture candidate
# is not proof of native installation success.

installer_offline_retain_payload() (
  source_network_acquisition_allowed || exit 0
  root=$(external_cache_mount_root) || exit 0
  ready=${INSTALLER_RUNTIME_DIR:-/tmp/install-runtime}/bootstrap/payload.ready
  external_private_file "$ready" || exit 1
  IFS=' ' read -r version archive manifest origin <"$ready" || exit 1
  [ "$version" = verified-v1 ] && external_digest_valid "$archive" &&
    external_digest_valid "$manifest" || exit 1
  objects=$(external_artifact_directory) || exit 0
  retain=$(offline_public_retention_dir "$root") || exit 1
  # The release's trusted frontend pins authenticate these exact objects.
  for digest in "$archive" "$manifest"; do
    external_private_file "$objects/$digest" &&
      source_verify_sha256 "$objects/$digest" "$digest" 'retained installer payload' || exit 1
    offline_apt_pin_object "$retain" "$digest" || exit 1
  done
  installer_offline_component_record payload "$archive"
)

installer_offline_capture_target_packages() (
  umask 077
  [ "${EXTERNAL_CACHE_APT:-false}" = true ] || exit 0
  source_network_acquisition_allowed || exit 0
  root=$(external_cache_mount_root) || exit 0
  target=$1; scope=${2:-target}
  case "$scope" in target|bootstrap) ;; *) exit 1 ;; esac
  [ "$target" = "${TARGET_ROOT:-/target}" ] && [ "$target" != / ] || exit 1
  state=$(installer_runtime_state_dir) || exit 1
  work=$(mktemp -d "$state/.$scope-packages.XXXXXX") || exit 1
  trap 'rm -rf "$work"' 0
  trap 'exit 1' HUP INT TERM
  LC_ALL=C installer_run_bounded 60 chroot "$target" "$DIR_USR_BIN/dpkg-query" \
    -W -f='${db:Status-Status}|${Package}|${Version}|${Architecture}\n' >"$work/raw" || exit 1
  [ "$(external_regular_size "$work/raw")" -le 8388608 ] || exit 1
  LC_ALL=C awk -F '|' '
    NF!=4 {exit 2}
    $1!="installed" {next}
    length($2)>128 || $2!~/^[a-z0-9][a-z0-9+.-]*$/ ||
    length($3)>180 || $3!~/^[A-Za-z0-9.+:~%-]+$/ ||
    length($4)>32 || $4!~/^[a-z0-9][a-z0-9-]*$/ {exit 2}
    seen[$2 "|" $4]++ {exit 2}
    {if(++count>16384) exit 2; print $2 "|" $3 "|" $4}
    END {if(!count) exit 2}
  ' "$work/raw" >"$work/packages" || exit 1
  offline_apt_manifest_header "$scope-packages-v1" all >"$work/manifest" || exit 1
  LC_ALL=C sort "$work/packages" >>"$work/manifest" || exit 1
  offline_apt_publish_manifest "$root" "$work/manifest" "$scope-package-receipts" "$scope-packages"
)

installer_offline_publish_candidate() (
  umask 077
  source_network_acquisition_allowed || exit 0
  root=$(external_cache_mount_root) || exit 0
  state=$(installer_runtime_state_dir) || exit 1
  components=$state/offline-components
  [ -e "$components" ] || { [ ! -L "$components" ]; exit $?; }
  external_private_directory "$components" || exit 1
  plan=$(installer_plan_value input_key) || exit 1
  external_digest_valid "$plan" || exit 1
  offline=$(offline_private_child "$root" offline) || exit 1
  catalog=$(offline_private_child "$offline" snapshots) || exit 1
  directory=$(offline_private_child "$catalog" "$plan") || exit 1
  temp=$(mktemp "$directory/.candidate.XXXXXX") || exit 1
  trap 'rm -f "$temp"' 0
  trap 'exit 1' HUP INT TERM
  offline_apt_manifest_header offline-candidate-v1 unqualified >"$temp" || exit 1
  count=0
  for component in payload public apt-archives apt-bootstrap apt-pre-pkgsel apt-finish target-packages bootstrap-packages python-digital-assets python-waypaper npm-wrangler packer-plugins rustup-dist bpf-linker-release cargo-dotslash cargo-uv; do
    receipt=$components/$component
    if [ -e "$receipt" ] || [ -L "$receipt" ]; then
      external_private_file "$receipt" &&
        [ "$(external_regular_size "$receipt")" = 65 ] || exit 1
      IFS= read -r digest <"$receipt" || exit 1
      external_digest_valid "$digest" || exit 1
      printf 'component|%s|%s\n' "$component" "$digest" >>"$temp" || exit 1
      count=$((count+1))
    else
      printf 'not-recorded|%s|-\n' "$component" >>"$temp" || exit 1
    fi
  done
  [ "$count" -gt 0 ] || exit 0
  # These are outstanding acquisition authorities, not optional warnings
  # to be silently ignored when constructing a ready offline snapshot.
  for gap in native-apt-replay debootstrap-udeb-boot public-native-downloads private-git network-enrollment isolated-qualification; do
    printf 'unqualified|%s|-\n' "$gap" >>"$temp" || exit 1
  done
  sum=$(source_sha256 <"$temp") || exit 1
  digest=${sum%% *}
  external_digest_valid "$digest" || exit 1
  destination=$directory/$digest.tsv
  if [ -e "$destination" ] || [ -L "$destination" ]; then
    external_private_file "$destination" && cmp -s "$temp" "$destination" || exit 1
  else
    mv -f "$temp" "$destination" || exit 1
  fi
  installer_info "offline snapshot candidate retained components=$count manifest_sha256=$digest status=captured qualification=not-tested (not a preparation failure)" || :
  printf '%s\n' "$digest"
)

# Run the authenticated native exporter after capture while the target has
# Python and apt-helper. Only public receipt/export data and the read-only
# APT and public artifact CAS are mounted read-only, never the removable
# root or the secrets volume.
installer_offline_auto_prepare() (
  source_network_acquisition_allowed || exit 0
  umask 077
  candidate=$1
  external_digest_valid "$candidate" || exit 1
  root=$(external_cache_mount_root) || {
    installer_error "offline preparation could not find the owned external cache mount" || :
    exit 1
  }
  plan=$(installer_plan_value input_key) || exit 1
  external_digest_valid "$plan" || exit 1
  [ -n "${TARGET_ROOT:-}" ] && [ "$TARGET_ROOT" != / ] || exit 1
  external_private_directory "$root/offline" &&
    external_private_directory "$root/apt" &&
    external_private_directory "$root/apt/objects" &&
    external_private_directory "$root/artifacts" &&
    external_private_directory "$root/artifacts/objects" || exit 1
  [ -x "$TARGET_ROOT$DIR_USR_BIN/python3" ] || exit 1
  arch=$(udpkg --print-architecture) || exit 1
  case "$arch" in amd64) ;; *) exit 1 ;; esac
  stage=; path=; objects_mounted=false; artifacts_mounted=false; offline_mounted=false; retained=false
  cleanup_offline_auto() {
    status=$?
    trap - 0
    trap '' HUP INT TERM
    if [ "$retained" = true ]; then
      installer_error 'offline preparation stage retained after interrupted target operation' || :
      exit 76
    fi
    if [ "$offline_mounted" = true ]; then
      umount "$path/cache/offline" || exit 76
    fi
    if [ "$artifacts_mounted" = true ]; then
      umount "$path/cache/artifacts/objects" || exit 76
    fi
    if [ "$objects_mounted" = true ]; then
      umount "$path/cache/apt/objects" || exit 76
    fi
    if [ -n "$stage" ]; then
      installer_artifact_target_stage_cleanup "$stage" || exit 76
    fi
    exit "$status"
  }
  trap cleanup_offline_auto 0
  trap 'retained=true; exit 76' HUP INT TERM
  stage=$(installer_artifact_target_stage_create offline-prepare) || exit 1
  path=$(installer_artifact_target_stage_path "$stage") || exit 1
  # The prepared target source is deliberately removed by late_command.
  # Resolve these plain Python members from the already authenticated d-i
  # payload cache, which survives until the final installer unmount.
  [ -f "$(installer_runtime_dir)/bootstrap/payload.ready" ] || exit 1
  seed=$(installer_seed_base "") || exit 1
  for member in offline-apt-method.py offline_apt_replay.py offline_snapshot.py offline_bootstrap_capture.py; do
    source_fetch "$seed" "$(installer_repo_file_value "scripts/common/$member")" "$path/$member" 0600 || exit 1
  done
  offline_selection_direct_artifacts >"$path/artifact-pins" || exit 1
  mkdir -m 0700 "$path/cache" "$path/cache/apt" "$path/cache/apt/objects" \
    "$path/cache/artifacts" "$path/cache/artifacts/objects" "$path/cache/offline" || exit 1
  mount --bind "$root/apt/objects" "$path/cache/apt/objects" || exit 1
  objects_mounted=true
  mount -o remount,bind,ro,nodev,nosuid,noexec "$path/cache/apt/objects" &&
    offline_apt_replay_mounted "$path/cache/apt/objects" || exit 1
  mount --bind "$root/artifacts/objects" "$path/cache/artifacts/objects" || exit 1
  artifacts_mounted=true
  mount -o remount,bind,ro,nodev,nosuid,noexec "$path/cache/artifacts/objects" &&
    offline_apt_replay_mounted "$path/cache/artifacts/objects" || exit 1
  mount --bind "$root/offline" "$path/cache/offline" || exit 1
  offline_mounted=true
  mount -o remount,bind,rw,nodev,nosuid,noexec "$path/cache/offline" || exit 1
  awk -v p="$path/cache/offline" '$2==p {
    n++; if($4~/(^|,)rw(,|$)/ && $4~/(^|,)nodev(,|$)/ &&
      $4~/(^|,)nosuid(,|$)/ && $4~/(^|,)noexec(,|$)/) safe++
  } END{exit !(n==1 && safe==1)}' /proc/mounts || exit 1
  status=0
  result=$(installer_run_bounded 900 chroot "$TARGET_ROOT" "$DIR_USR_BIN/python3" -I -B \
    "$stage/offline_snapshot.py" --auto --defer-current --cache "$stage/cache" --plan "$plan" \
    --candidate-sha256 "$candidate" --suite "$INSTALLER_SUITE" --arch "$arch" \
    --capture-bootstrap --archive-keyring "$FILE_APT_DEBIAN_ARCHIVE_KEYRING" \
    --artifact-pins "$stage/artifact-pins" \
    --max-usage-percent "${EXTERNAL_CACHE_MAX_USAGE_PERCENT:-85}" \
    --min-free-gib "${EXTERNAL_CACHE_MIN_FREE_GIB:-10}") || status=$?
  case "$status" in 76|124|125|129|130|137|143) retained=true; exit 76 ;; esac
  [ "$status" -eq 0 ] || exit "$status"
  case "$result" in offline_snapshot_sha256=*) ;; *) exit 1 ;; esac
  external_digest_valid "${result#offline_snapshot_sha256=}" || exit 1
  state=$(installer_runtime_state_dir) || exit 1
  temp=$(mktemp "$state/.prepared-selection.XXXXXX") || exit 1
  printf '%s\n' "${result#offline_snapshot_sha256=}" >"$temp" &&
    mv -f "$temp" "$state/offline-prepared-selection" || { rm -f "$temp"; exit 1; }
  installer_info "prepared reusable offline inputs: $result" || :
)

# Keep the expensive work on the first successful online installation.
# The final release hook calls this only after all other cache writers
# (archive capture, retention and deployment checkpoints) have stopped.
installer_offline_seal_prepared_selection() (
  source_network_acquisition_allowed || exit 0
  umask 077
  state=$(installer_runtime_state_dir) || exit 1
  prepared_file=$state/offline-prepared-selection
  external_private_file "$prepared_file" &&
    [ "$(external_regular_size "$prepared_file")" = 65 ] || exit 1
  IFS= read -r prepared <"$prepared_file" || exit 1
  external_digest_valid "$prepared" || exit 1
  root=$(external_cache_mount_root) || exit 1
  plan=$(installer_plan_value input_key) || exit 1
  external_digest_valid "$plan" || exit 1
  for directory in "$root/offline" "$root/offline/selections" "$root/offline/selections/$plan"; do
    external_private_directory "$directory" || exit 1
  done
  input=$directory/$prepared.tsv
  external_private_file "$input" &&
    [ "$(external_regular_size "$input")" -le 4096 ] &&
    source_verify_sha256 "$input" "$prepared" 'prepared offline selection' || exit 1
  for field in bootstrap-media-proof apt-bootstrap-proof apt-pre-pkgsel-proof apt-finish-proof artifact-proof; do
    proof=$(offline_selection_field "$input" "$field") && external_digest_valid "$proof" || exit 1
  done
  ! offline_selection_field "$input" cache-generation >/dev/null 2>&1 || exit 1
  ! offline_selection_field "$input" qualification >/dev/null 2>&1 || exit 1
  IFS='|' read -r device fsuuid partuuid parent diskseq number <"$state/external-cache.ready" || exit 1
  external_uuid_valid "$fsuuid" || exit 1
  if ! command -v btrfs >/dev/null 2>&1 || ! external_cache_generation_pin "$fsuuid" >/dev/null; then
    installer_warn 'Btrfs generation sealing unavailable; retaining unsealed offline selection' || :
    offline_cache_publish_current "$directory" "$prepared"
    exit $?
  fi
  # Commit all payloads and receipts before beginning the small final
  # transaction. Creating the temporary files starts that transaction.
  installer_run_bounded 120 btrfs filesystem sync "$root" || exit 76
  stage=; pointer=
  trap '[ -z "$stage" ] || rm -f "$stage"; [ -z "$pointer" ] || rm -f "$pointer"' 0
  trap 'exit 76' HUP INT TERM
  stage=$(mktemp "$directory/.sealed-selection.XXXXXX") || exit 1
  pointer=$(mktemp "$directory/.sealed-current.XXXXXX") || exit 1
  cp "$input" "$stage" && chmod 0600 "$stage" || exit 1
  generation=$(external_cache_generation_pin "$fsuuid") || exit 1
  printf 'cache-generation|%s\n' "$generation" >>"$stage" || exit 1
  hash=$(source_sha256 <"$stage") || exit 1
  sealed=${hash%% *}
  external_digest_valid "$sealed" || exit 1
  dest=$directory/$sealed.tsv
  if [ -e "$dest" ] || [ -L "$dest" ]; then
    external_private_file "$dest" && cmp -s "$stage" "$dest" || exit 1
    rm -f "$stage" || exit 1
  else
    mv -f "$stage" "$dest" || exit 1
  fi
  stage=
  current=$directory/current
  if [ -e "$current" ] || [ -L "$current" ]; then external_private_file "$current" || exit 1; fi
  printf '%s\n' "$sealed" >"$pointer" && chmod 0600 "$pointer" &&
    mv -f "$pointer" "$current" || exit 1
  pointer=
  # A generation change across publication is never rounded or guessed.
  # The selection remains usable through full verification, but it does not
  # grant the fast path unless the exact generation survived this commit.
  installer_run_bounded 120 btrfs filesystem sync "$root" || exit 76
  actual=$(external_cache_generation_pin "$fsuuid") || exit 1
  if [ "$actual" != "$generation" ]; then
    installer_warn 'offline generation seal changed during final commit; using full verification on next boot' || :
    exit 0
  fi
  # Record only local scratch evidence for post-unmount validation.
  cp "$state/external-cache.ready" "$state/offline-sealed-cache-identity" || exit 1
  printf '%s|%s\n' "$sealed" "$generation" >"$state/offline-sealed-generation" || exit 1
  installer_info "sealed reusable offline inputs: offline_snapshot_sha256=$sealed" || :
)

installer_offline_finish_preparation() (
  source_network_acquisition_allowed || exit 0
  state=$(installer_runtime_state_dir) || exit 1
  candidate_file=$state/offline-preparation-candidate
  if [ ! -e "$candidate_file" ] && [ ! -L "$candidate_file" ]; then exit 0; fi
  external_private_file "$candidate_file" &&
    [ "$(external_regular_size "$candidate_file")" = 65 ] || exit 1
  IFS= read -r candidate <"$candidate_file" || exit 1
  external_digest_valid "$candidate" || exit 1
  installer_offline_auto_prepare "$candidate" || exit $?
  installer_offline_seal_prepared_selection
)

# A clean read-only remount is the first-install acceptance gate for the
# generation seal itself. Never reopen the cache read-write for this check.
installer_offline_check_released_seal() (
  state=$(installer_runtime_state_dir) || exit 1
  receipt=$state/offline-sealed-generation
  if [ ! -e "$receipt" ] && [ ! -L "$receipt" ]; then exit 0; fi
  external_private_file "$receipt" &&
    external_private_file "$state/offline-sealed-cache-identity" || exit 1
  IFS='|' read -r selected expected extra <"$receipt" || exit 1
  [ -z "$extra" ] && external_digest_valid "$selected" && external_digest_valid "$expected" || exit 1
  installer_external_cache_prepare preflight || exit $?
  status=0
  trap 'exit 76' HUP INT TERM
  if cmp -s "$state/external-cache.ready" "$state/offline-sealed-cache-identity" &&
     [ "$(offline_selection_read_current)" = "$selected" ]; then
    IFS='|' read -r device fsuuid partuuid parent diskseq number <"$state/external-cache.ready" || status=1
    root=$(external_cache_mount_root) || status=1
    plan=$(installer_plan_value input_key) || status=1
    input=$root/offline/selections/$plan/$selected.tsv
    if [ "$status" -eq 0 ] && external_private_file "$input" &&
       [ "$(external_regular_size "$input")" -le 4096 ] &&
       source_verify_sha256 "$input" "$selected" 'sealed offline selection' &&
       [ "$(offline_selection_field "$input" cache-generation)" = "$expected" ] &&
       [ "$(external_cache_generation_pin "$fsuuid")" = "$expected" ]; then
      installer_info 'offline generation seal survived a clean read-only remount' || :
    else
      status=1
    fi
  else
    status=1
  fi
  installer_external_cache_finish || exit 76
  rm -f "$receipt" "$state/offline-sealed-cache-identity" || exit 1
  exit "$status"
)

# An independently supplied boot pin remains authoritative. Automatic
# selection is permitted only for media explicitly trusted by authenticated
# profile policy. Content hashes detect damage, not malicious media changes.
# Native qualification is development evidence, not a per-install input.
offline_selection_field() (
  awk -F '|' -v field="$2" '$1==field {count++; value=$2}
    END {if(count!=1) exit 2; print value}' "$1"
)

# Shared by online preparation and strict admission; only selected, independently
# pinned public archives enter this inventory. Keep private Git out of it.
offline_selection_direct_artifacts() (
  if installer_desktop_class_selected; then
    # Both pinned native releases belong to strict offline admission,
    # including the optional runtime Tunnel strategy.
    hev_pins=$(
      for hev_role in tproxy tunnel server; do
        installer_hev_source_select "$hev_role" || exit 1
        printf '%s|%s\n' "$hev_digest" "$hev_archive_max"
      done
    ) || exit 1
    printf '%s\n' "$hev_pins"
  fi
  if installer_tools_class_selected; then
    for digest in "${DEVOPS_NODE_22_SHA256:-}" "${DEVOPS_NODE_24_SHA256:-}" \
      "${DEVOPS_NODE_26_SHA256:-}" "${DEVOPS_BAZELISK_SHA256:-}" \
      "${DEVOPS_RUSTUP_SHA256:-}" "${DEVOPS_CARGO_BINSTALL_SHA256:-}"; do
      external_digest_valid "$digest" || exit 1
      printf '%s|2147483648\n' "$digest"
    done
    for scope in dotslash uv; do
      case "$scope" in
        dotslash) flag=${DEVOPS_DOTSLASH_SOURCE_BUILD:-0}; digest=${DEVOPS_DOTSLASH_SHA256:-} ;;
        uv) flag=${DEVOPS_UV_SOURCE_BUILD:-0}; digest=${DEVOPS_UV_SHA256:-} ;;
      esac
      case "$flag" in
        0) external_digest_valid "$digest" || exit 1; printf '%s|2147483648\n' "$digest" ;;
        1) ;;
        *) exit 1 ;;
      esac
    done
  fi
  enabled=$(installer_plan_value codex_enable) || exit 1
  case "$enabled" in
    true) external_digest_valid "${DEVOPS_CODEX_SHA256:-}" || exit 1
      printf '%s|1073741824\n' "$DEVOPS_CODEX_SHA256" ;;
    false) ;;
    *) exit 1 ;;
  esac
  for scope in whisper llama; do
    enabled=$(installer_plan_value "${scope}_enable") || exit 1
    case "$enabled" in true) ;; false) continue ;; *) exit 1 ;; esac
    case "$scope" in
      whisper) release_pin=${WHISPER_RELEASE_SHA256:-}; model_pin=${WHISPER_MODEL_SHA256:-} ;;
      llama) release_pin=${LLAMA_RELEASE_SHA256:-}; model_pin=${LLAMA_MODEL_SHA256:-} ;;
    esac
    external_digest_valid "$release_pin" && external_digest_valid "$model_pin" || exit 1
    printf '%s|4294967296\n%s|17179869184\n' "$release_pin" "$model_pin"
  done
)

# A private CAS receipt is part of the selected manifest, never authority
# supplied by an unpinned cache pointer. Seed only this preflight's scratch
# ledger after validating the whole receipt, and still check each caller's
# independently required digest, exact size and maximum.
offline_selection_prepare_artifact_proof() (
  root=$1; candidate=$2; proof=$3; verified=$4; sealed=${5:-false}
  external_digest_valid "$candidate" && external_digest_valid "$proof" || exit 1
  for parent in "$root/offline" "$root/offline/tree-proofs" "$root/offline/tree-proofs/$candidate" \
      "$root/artifacts" "$root/artifacts/objects" "$verified"; do
    external_private_directory "$parent" || exit 1
  done
  receipt=$root/offline/tree-proofs/$candidate/$proof.tsv
  external_private_file "$receipt" &&
    [ "$(external_regular_size "$receipt")" -le 67108864 ] &&
    source_verify_sha256 "$receipt" "$proof" 'offline artifact verification receipt' || exit 1
  inventory=$(mktemp "${verified%/*}/.artifact-inventory.XXXXXX") || exit 1
  trap 'rm -f "$inventory"' 0
  LC_ALL=C awk -F '|' -v header="cache-tree-proof-v1|$candidate" '
    NR==1 {if($0!=header) exit 2; next}
    NF!=9 || length($1)!=72 || $1!~/^objects\/[a-f0-9]+$/ ||
      $2!~/^[1-9][0-9]*$/ || length($2)>11 || $2>17179869184 || seen[$1]++ {exit 2}
    {print substr($1,9) "|" $2 "|" $1}
    NR>8193 {exit 2}
    END{if(NR<2) exit 2}
  ' "$receipt" >"$inventory" || exit 1
  offline_verify_tree_proof "$root" "$root/artifacts" "$inventory" "$candidate" "$proof" artifacts private "$sealed" || exit $?
  while IFS='|' read -r digest bytes relative; do
    printf '%s\n' "$bytes" >"$verified/$digest" || exit 1
  done <"$inventory"
)

# Strict offline admission precedes disk selection. A bounded, private
# regular file of the right size is not proof of its pinned content.
# The preflight ledger is populated from the pinned publication receipt.
# Legacy or individually unrecorded objects are hashed once; target consumers
# still authenticate their private copies after remount.
offline_selection_require_artifact() (
  root=$1; digest=$2; maximum=$3; verified=$4
  external_digest_valid "$digest" || exit 1
  object=$root/artifacts/objects/$digest
  external_private_file "$object" || exit 1
  bytes=$(external_regular_size "$object") || exit 1
  [ "$bytes" -gt 0 ] && [ "$bytes" -le "$maximum" ] || exit 1
  if [ -f "$verified/$digest" ] && [ ! -L "$verified/$digest" ]; then
    [ "$(cat "$verified/$digest")" = "$bytes" ] || exit 1
    exit 0
  fi
  external_artifact_digest_matches "$object" "$digest" || {
    installer_warn "strict offline artifact digest verification failed: $digest" || :
    exit 1
  }
  printf '%s\n' "$bytes" >"$verified/$digest"
)

offline_selection_prepare() (
  umask 077
  pin=$1
  external_digest_valid "$pin" || exit 1
  state=$(installer_runtime_state_dir) || exit 1
  root=$(external_cache_mount_root) || exit 1
  plan=$(installer_plan_value input_key) || exit 1
  external_digest_valid "$plan" || exit 1
  for directory in "$root/offline" "$root/offline/selections" "$root/offline/selections/$plan"; do
    external_private_directory "$directory" || exit 1
  done
  input=$root/offline/selections/$plan/$pin.tsv
  external_private_file "$input" || exit 1
  [ "$(external_regular_size "$input")" -le 4096 ] || exit 1
  work=$(mktemp -d "$state/.selection.XXXXXX") || exit 1
  trap 'rm -rf "$work"' 0
  trap 'exit 1' HUP INT TERM
  mkdir -m 0700 "$work/verified" || exit 1
  cp "$input" "$work/selection" &&
    source_verify_sha256 "$work/selection" "$pin" 'offline selection' || exit 1
  header=$(offline_apt_manifest_header offline-selection-v1 prepared) || exit 1
  LC_ALL=C awk -F '|' -v header="$header" '
    NR==1 {if($0!=header) exit 2; next}
    NF!=2 || $1!~/^(candidate|bootstrap-media|bootstrap-bundle|apt-bootstrap|apt-pre-pkgsel|apt-finish|bootstrap-media-proof|apt-bootstrap-proof|apt-pre-pkgsel-proof|apt-finish-proof|artifact-proof|cache-generation|public|python-digital-assets|python-waypaper|npm-wrangler|packer-plugins|rustup-dist|bpf-linker-release|cargo-dotslash|cargo-uv|qualification)$/ ||
      length($2)!=64 || $2~/[^0-9a-f]/ || seen[$1]++ || qualified {exit 2}
    $1=="qualification" {qualified=1}
    END {if(!(seen["candidate"] && seen["bootstrap-media"] && seen["bootstrap-bundle"] &&
      seen["apt-bootstrap"] && seen["apt-pre-pkgsel"] && seen["apt-finish"] &&
      seen["public"])) exit 2
      proofs=seen["bootstrap-media-proof"]+seen["apt-bootstrap-proof"]+seen["apt-pre-pkgsel-proof"]+seen["apt-finish-proof"]
      if(proofs!=0 && proofs!=4) exit 2
      if(seen["cache-generation"] && (proofs!=4 || !seen["artifact-proof"])) exit 2}
  ' "$work/selection" || exit 1
  # Older selections may carry independently produced evidence. Verify it if
  # present, but do not require operators to manufacture a report to boot.
  if qualification=$(offline_selection_field "$work/selection" qualification); then
    sed '$d' "$work/selection" >"$work/prepared" || exit 1
    prepared=$(source_sha256 <"$work/prepared") || exit 1
    prepared=${prepared%% *}
    for directory in "$root/offline/qualification" "$root/offline/qualification/$plan"; do
      external_private_directory "$directory" || exit 1
    done
    report=$root/offline/qualification/$plan/$qualification.tsv
    external_private_file "$report" &&
      [ "$(external_regular_size "$report")" -le 4096 ] &&
      source_verify_sha256 "$report" "$qualification" 'offline qualification report' || exit 1
    # The independently approved report binds the exact prepared selection to
    # evidence for boot, native replay, selected applications and zero egress.
    LC_ALL=C awk -F '|' -v header="offline-qualification-v1|$prepared" '
      NR==1 {if($0!=header) exit 2; next}
      NF!=3 || $1!~/^(boot|native-apt|applications|private-git|no-egress|finish)$/ ||
        $2!="pass" || length($3)!=64 || $3~/[^0-9a-f]/ || seen[$1]++ {exit 2}
      END {if(NR!=7) exit 2}
    ' "$report" || exit 1
  fi

  sealed=false
  if generation=$(offline_selection_field "$work/selection" cache-generation); then
    external_private_file "$state/external-cache.ready" || exit 1
    IFS='|' read -r device fsuuid partuuid parent diskseq number <"$state/external-cache.ready" || exit 1
    if actual=$(external_cache_generation_pin "$fsuuid") && [ "$actual" = "$generation" ]; then
      sealed=true
      printf '%s\n' "$generation" >"$work/cache-generation" || exit 1
    else
      installer_warn 'offline cache generation changed; verifying selected contents before partitioning' || :
    fi
  fi
  candidate=$(offline_selection_field "$work/selection" candidate) || exit 1
  media=$(offline_selection_field "$work/selection" bootstrap-media) || exit 1
  bundle=$(offline_selection_field "$work/selection" bootstrap-bundle) || exit 1
  proof=$(offline_selection_field "$work/selection" bootstrap-media-proof) || proof=
  installer_offline_prepare_bootstrap "$media" "$bundle" "$proof" "$sealed" || {
    installer_warn 'offline bootstrap mirror missing or inconsistent' || :
    exit 1
  }
  for phase in bootstrap pre-pkgsel finish; do
    digest=$(offline_selection_field "$work/selection" "apt-$phase") || exit 1
    proof=$(offline_selection_field "$work/selection" "apt-$phase-proof") || proof=
    installer_offline_prepare_apt_replay "$phase" "$digest" "$candidate" "$proof" "$sealed" || {
      installer_warn "offline APT catalog missing or inconsistent: $phase" || :
      exit 1
    }
  done
  if proof=$(offline_selection_field "$work/selection" artifact-proof); then
    offline_selection_prepare_artifact_proof "$root" "$candidate" "$proof" "$work/verified" "$sealed" || exit $?
  fi
  public=$(offline_selection_field "$work/selection" public) || exit 1
  installer_offline_prepare_public "$public" strict "$work/verified" || {
    installer_warn 'offline public artifact receipt or cached object unavailable' || :
    exit 1
  }
  installer_offline_stage_repository_keys offline || {
    installer_warn 'offline repository key capture incomplete' || :
    exit 1
  }
  for scope in digital-assets waypaper; do
    if digest=$(offline_selection_field "$work/selection" "python-$scope"); then
      installer_offline_prepare_python "$scope" "$digest" "$work/verified" || exit 1
    elif installer_desktop_class_selected &&
      { [ "$scope" = waypaper ] || installer_tools_class_selected; }; then
      exit 1
    fi
  done
  if installer_tools_class_selected; then
    # Require the selected native Cargo source closure, not the unused
    # prebuilt archive. Both source-build flags remain explicit 0/1 policy.
    scopes="npm-wrangler packer-plugins rustup-dist bpf-linker-release"
    for scope in dotslash uv; do
      case "$scope" in
        dotslash) flag=${DEVOPS_DOTSLASH_SOURCE_BUILD:-0} ;;
        uv) flag=${DEVOPS_UV_SOURCE_BUILD:-0} ;;
      esac
      case "$flag" in
        0) ;;
        1) scopes="$scopes cargo-$scope" ;;
        *) exit 1 ;;
      esac
    done
    for scope in $scopes; do
      digest=$(offline_selection_field "$work/selection" "$scope") || exit 1
      installer_offline_prepare_dependency "$scope" "$digest" strict "$work/verified" || exit 1
    done
  fi
  offline_selection_direct_artifacts >"$work/direct-pins" || exit 1
  while IFS='|' read -r digest maximum; do
    offline_selection_require_artifact "$root" "$digest" "$maximum" "$work/verified" || exit 1
  done <"$work/direct-pins"
  # Private Git is mandatory only for its selected owners. Discover missing
  # inputs before partitioning rather than failing during desktop setup.
  scopes=
  if installer_desktop_class_selected; then scopes="obsidian netscape"; fi
  if [ "$(installer_plan_value codex_enable)" = true ]; then scopes="$scopes codex"; fi
  for scope in $scopes; do
    if installer_private_git_bundle probe "$scope"; then :
    else
      status=$?
      [ "$status" -ne 76 ] || exit 76
      installer_warn "offline private Git bundle unavailable: $scope" || :
      exit 1
    fi
  done
  # Preserve only the identity of the validated read-only device; the actual
  # preflight mount is always released before the disk selection stage.
  cp "$state/external-cache.ready" "$work/cache-identity" &&
    chmod 0600 "$work/cache-identity" &&
    mv "$work/cache-identity" "$state/offline-cache-identity" || exit 1
  if [ "$sealed" = true ]; then
    [ "$(external_cache_generation_pin "$fsuuid")" = "$generation" ] || exit 1
    mv "$work/cache-generation" "$state/offline-cache-generation" || exit 1
  else
    rm -f "$state/offline-cache-generation" || exit 1
  fi
  chmod 0600 "$work/selection" &&
    mv "$work/selection" "$state/offline-selection.tsv"
)

offline_selection_discard() (
  state=$(installer_runtime_state_dir) || exit 1
  for leaf in offline-selection.tsv offline-cache-identity offline-cache-generation offline-bootstrap-ready \
    offline-apt-replay-bootstrap offline-apt-replay-pre-pkgsel offline-apt-replay-finish \
    offline-public.tsv offline-apt-keys.cfg offline-python-digital-assets.tsv offline-python-waypaper.tsv \
    offline-dependency-npm-wrangler offline-dependency-packer-plugins offline-dependency-rustup-dist offline-dependency-bpf-linker-release \
    offline-dependency-cargo-dotslash offline-dependency-cargo-uv; do
    rm -f "$state/$leaf" || exit 1
  done
)

# Automatic selection is deliberately separate from a boot-pinned selection.
# A writable USB can otherwise substitute both an unsigned artifact and its
# hash, or even an APT repository key. Only the authenticated host policy may
# authorize trusting the operator's physically controlled cache.
# The internal reader is used only to compare an already known local publication.
# Automatic selection must still pass the independent profile trust gate.
offline_selection_current() (
  [ "${EXTERNAL_CACHE_OFFLINE_TRUST:-false}" = true ] || exit 1
  offline_selection_read_current
)

offline_selection_read_current() (
  root=$(external_cache_mount_root) || exit 1
  plan=$(installer_plan_value input_key) || exit 1
  external_digest_valid "$plan" || exit 1
  for directory in "$root/offline" "$root/offline/selections" "$root/offline/selections/$plan"; do
    external_private_directory "$directory" || exit 1
  done
  pointer=$directory/current
  external_private_file "$pointer" &&
    [ "$(external_regular_size "$pointer")" = 65 ] || exit 1
  IFS= read -r pin <"$pointer" || exit 1
  external_digest_valid "$pin" || exit 1
  printf '%s\n' "$pin"
)

# A local trusted personal image is a complete operating system, not a
# bundle of package downloads. Account and layout identity are not frozen
# until early.sh; defer the public replay check to that pre-partition point.
offline_personal_preflight() (
  umask 077
  case "${1:-}" in /*) ;; *) exit 1 ;; esac
  [ "${EXTERNAL_CACHE_ENABLE:-false}" = true ] &&
    [ "${EXTERNAL_CACHE_DEPLOYMENT_PERSONAL:-false}" = true ] &&
    [ "${EXTERNAL_CACHE_OFFLINE_TRUST:-false}" = true ] &&
    [ "${INSTALLER_ARCH_CLASS:-}" = amd64 ] &&
    [ "$(installer_plan_value mode)" = fresh ] || exit 1
  state=$(installer_runtime_state_dir) || exit 1
  if installer_external_cache_prepare preflight; then :; else exit "$?"; fi
  admitted=false
  if root=$(external_cache_mount_root) &&
     external_private_directory "$root/metadata" &&
     external_private_file "$root/metadata/personal-deployments" &&
     [ "$(external_regular_size "$root/metadata/personal-deployments")" -le 80 ] &&
     [ "$(cat "$root/metadata/personal-deployments")" = debian-preseed-personal-deployments-v1 ] &&
     external_private_directory "$root/deployment-personal" &&
     external_private_file "$state/external-cache.ready"; then
    # Bind the later read-only mount to precisely the probed device.
    candidate=$(mktemp "$state/.offline-personal-identity.XXXXXX") || {
      installer_external_cache_finish || exit 76
      exit 1
    }
    if cp "$state/external-cache.ready" "$candidate" &&
       chmod 0600 "$candidate" &&
       mv -f "$candidate" "$state/offline-cache-identity"; then
      admitted=true
    else
      rm -f "$candidate" || :
    fi
  fi
  installer_external_cache_finish || exit 76
  [ "$admitted" = true ] || exit 1
  (set -C; printf '%s\n' "$INSTALLER_RELEASE_ID" >"$state/offline-personal-pending") || exit 76
)

# Resolve before any destructive storage command. A verified personal pin
# requires no public qualification, bootstrap, APT or Python replay data.
# An ordinary disconnected installation still needs its acquisition inputs;
# no network fallback is manufactured when both kinds of cache are absent.
installer_offline_personal_resolve() (
  state=$(installer_runtime_state_dir) || exit 76
  pending=$state/offline-personal-pending
  [ -e "$pending" ] || [ -L "$pending" ] || exit 0
  [ "$(source_installation_mode_effective)" = offline ] &&
    external_private_file "$pending" &&
    [ "$(cat "$pending")" = "$INSTALLER_RELEASE_ID" ] || exit 76
  if deployment_personal_selected >/dev/null; then
    installer_info 'offline personal image selected; public package replay is not required' || :
  else
    status=$?
    [ "$status" -eq 1 ] || exit 76
    pin=
    if pin=$(source_offline_pin offline_snapshot_sha256); then :; else
      [ "$?" -eq 1 ] || exit 76
      pin=$(offline_selection_current) || exit 1
    fi
    [ -n "$pin" ] || exit 1
    offline_selection_prepare "$pin" || exit "$?"
    installer_info 'no usable personal image; disconnected public replay inputs verified before partitioning' || :
  fi
  rm -f "$pending"
)

installer_offline_select_mode() (
  umask 077
  seed=${1:-}
  requested=$(source_installation_mode_requested) || exit 1
  state=$(installer_runtime_state_dir) || exit 1
  external_private_directory "$state" || exit 1
  receipt=$state/installation-mode
  if [ -e "$receipt" ] || [ -L "$receipt" ]; then
    source_installation_mode_effective >/dev/null
    exit $?
  fi
  # Preserve the selected acquisition policy. Only explicit offline may
  # require strict replay qualification; never relabel a cache preference.
  choice=
  case "$requested" in
    online) choice=online ;;
    prefer-offline)
      choice=prefer-offline
      # Cache misses must remain recoverable at the owning acquisition
      # boundary. Never promote this preference to all-or-nothing replay,
      # even if a complete prepared snapshot and local frontend exist.
      # Do not mount media, inspect snapshot pins or disable networking here.
      ;;
    offline)
      # Strict disconnected replay is selected only by an explicit offline
      # request. Its frontend and bootstrap must be available locally.
      local_seed=false
      case "$seed" in /*) local_seed=true ;; esac
      personal_probe=0
      if offline_personal_preflight "$seed"; then
        choice=offline
      else
        personal_probe=$?
        [ "$personal_probe" -ne 76 ] || exit 76
      fi
      if [ "$choice" = offline ]; then
        : # Account/layout preselection and public fallback are deferred.
      elif [ "$local_seed" != true ] ||
         [ "${EXTERNAL_CACHE_ENABLE:-false}" != true ] ||
         [ "${EXTERNAL_CACHE_APT:-false}" != true ] ||
         [ "${EXTERNAL_CACHE_DEBOOTSTRAP:-false}" != true ] ||
         [ "${EXTERNAL_CACHE_ARTIFACTS:-true}" != true ]; then
        installer_warn 'offline requires a local frontend and enabled external APT, bootstrap and artifact caches' || :
      elif installer_desktop_class_selected && [ "${EXTERNAL_CACHE_PYTHON:-true}" != true ]; then
        installer_warn 'offline desktop replay requires the Python cache' || :
      else
        pin=
        if pin=$(source_offline_pin offline_snapshot_sha256); then
          :
        else
          status=$?
          [ "$status" -eq 1 ] || exit 1
          case "${EXTERNAL_CACHE_OFFLINE_TRUST:-false}" in
            true) ;;
            false) installer_warn 'automatic offline selection requires trusted cache policy or an explicit snapshot pin' || : ;;
            *) exit 1 ;;
          esac
        fi
        if [ -n "$pin" ] || [ "${EXTERNAL_CACHE_OFFLINE_TRUST:-false}" = true ]; then
          # Never request missing installer tooling from the network here.
          if installer_external_cache_prepare preflight; then
            if [ -z "$pin" ]; then
              pin=$(offline_selection_current) || pin=
              [ -z "$pin" ] || installer_info 'selecting offline inputs from explicitly trusted installation media' || :
            fi
            if [ -n "$pin" ]; then
              if offline_selection_prepare "$pin"; then choice=offline
              else
                status=$?
                if [ "$status" -eq 76 ]; then
                  installer_external_cache_finish || :
                  exit 76
                fi
                installer_warn 'cached offline selection has missing or inconsistent inputs' || :
              fi
            else
              installer_warn 'no prepared offline selection for the current installation plan' || :
            fi
            installer_external_cache_finish || exit 76
          else
            status=$?
            [ "$status" -ne 76 ] || exit 76
            installer_warn 'offline installation cache unavailable' || :
          fi
        fi
      fi
      if [ "$choice" != offline ]; then
        offline_selection_discard || exit 1
        installer_error 'strict offline cache is missing required prepared inputs; no disks have been partitioned' || :
        exit 1
      fi ;;
    *) exit 1 ;;
  esac
  temp=$(mktemp "$state/.installation-mode.XXXXXX") || exit 1
  trap 'rm -f "$temp"' 0
  printf '%s\n' "$choice" >"$temp" && mv -f "$temp" "$receipt" || exit 1
  case "$choice" in
    online) policy=ordinary; fallback=enabled ;;
    prefer-offline) policy=cache-first; fallback=enabled ;;
    offline)
      if [ -f "$state/offline-personal-pending" ]; then policy=personal-first
      else policy=disconnected-replay; fi
      fallback=disabled ;;
    *) exit 1 ;;
  esac
  installer_info "installation acquisition mode selected: $choice (policy=$policy network_fallback=$fallback)" || :
)


# Derived public dependency closures are distinct from URL receipts. The
# capture owner must use a private, fresh workspace and an explicit allowlist.
# A boot-pinned selection binds the exact closure to the payload and plan.
offline_dependency_scope_valid() (
  case "$1" in npm-wrangler|packer-plugins|rustup-dist|bpf-linker-release|cargo-dotslash|cargo-uv) ;; *) exit 1 ;; esac
)

installer_offline_publish_dependency() (
  umask 077
  scope=$1; source=$2
  offline_dependency_scope_valid "$scope" || exit 1
  source_network_acquisition_allowed || exit 0
  root=$(external_cache_mount_root) || exit 0
  external_private_file "$source" || exit 1
  bytes=$(external_regular_size "$source") || exit 1
  [ "$bytes" -gt 0 ] && [ "$bytes" -le 2147483648 ] || exit 1
  sum=$(source_sha256 <"$source") || exit 1
  digest=${sum%% *}
  external_digest_valid "$digest" || exit 1
  installer_artifact_publish_verified "$digest" "$source" "$bytes" || exit 1
  retain=$(offline_public_retention_dir "$root") || exit 1
  offline_apt_pin_object "$retain" "$digest" || exit 1
  state=$(installer_runtime_state_dir) || exit 1
  temp=$(mktemp "$state/.dependency.XXXXXX") || exit 1
  trap 'rm -f "$temp"' 0
  offline_apt_manifest_header dependency-closure-v1 "$scope" >"$temp" &&
    printf '%s|%s\n' "$digest" "$bytes" >>"$temp" &&
    offline_apt_publish_manifest "$root" "$temp" dependency-receipts "$scope" || exit 1
  plan=$(installer_plan_value input_key) || exit 1
  external_digest_valid "$plan" || exit 1
  pin=$(source_sha256 <"$temp") || exit 1
  offline_cache_publish_current "$root/offline/dependency-receipts/$plan" "${pin%% *}" "current-$scope"
)

installer_offline_prepare_dependency() (
  umask 077
  scope=$1; pin=$2; policy=${3:-strict}; verified=${4:-}
  case "$policy" in strict|prefer) ;; *) exit 1 ;; esac
  offline_dependency_scope_valid "$scope" && external_digest_valid "$pin" || exit 1
  root=$(external_cache_mount_root) || exit 1
  plan=$(installer_plan_value input_key) || exit 1
  external_digest_valid "$plan" || exit 1
  for parent in "$root/offline" "$root/offline/dependency-receipts" "$root/offline/dependency-receipts/$plan"; do
    external_private_directory "$parent" || exit 1
  done
  input=$parent/$pin.tsv
  external_private_file "$input" &&
    [ "$(external_regular_size "$input")" -le 1024 ] || exit 1
  state=$(installer_runtime_state_dir) || exit 1
  temp=$(mktemp "$state/.dependency-select.XXXXXX") || exit 1
  trap 'rm -f "$temp"' 0
  cp "$input" "$temp" &&
    source_verify_sha256 "$temp" "$pin" 'offline dependency receipt' || exit 1
  header=$(offline_apt_manifest_header dependency-closure-v1 "$scope") || exit 1
  LC_ALL=C awk -F '|' -v header="$header" '
    NR==1 {if($0!=header) exit 2; next}
    NF!=2 || length($1)!=64 || $1~/[^0-9a-f]/ ||
      $2!~/^[1-9][0-9]*$/ || length($2)>10 || $2>2147483648 {exit 2}
    END {if(NR!=2) exit 2}
  ' "$temp" || exit 1
  row=$(sed -n '2p' "$temp") || exit 1
  digest=${row%%|*}; bytes=${row#*|}
  object=$root/artifacts/objects/$digest
  external_private_file "$object" &&
    [ "$(external_regular_size "$object")" = "$bytes" ] || exit 1
  case "$policy" in
    strict)
      if [ -n "$verified" ]; then
        offline_selection_require_artifact "$root" "$digest" "$bytes" "$verified" || exit 1
      else
        source_verify_sha256 "$object" "$digest" "offline dependency closure $scope" || exit 1
      fi
      destination=$state/offline-dependency-$scope ;;
    prefer) destination=$state/offline-prefer-dependency-$scope
      row="$row|$pin" ;;
  esac
  printf '%s\n' "$row" >"$temp" &&
    chmod 0600 "$temp" && mv -f "$temp" "$destination"
)

installer_offline_restore_dependency() (
  umask 077
  scope=$1; destination=$2
  offline_dependency_scope_valid "$scope" || exit 1
  [ "$(source_installation_mode_effective)" = offline ] || exit 1
  state=$(installer_runtime_state_dir) || exit 1
  receipt=$state/offline-dependency-$scope
  external_private_file "$receipt" || exit 1
  IFS='|' read -r digest bytes extra <"$receipt" || exit 1
  [ -z "$extra" ] && external_digest_valid "$digest" || exit 1
  case "$bytes" in ''|*[!0-9]*) exit 1 ;; esac
  [ "${#bytes}" -le 10 ] && [ "$bytes" -gt 0 ] && [ "$bytes" -le 2147483648 ] || exit 1
  [ ! -e "$destination" ] && [ ! -L "$destination" ] || exit 1
  installer_artifact_restore "$digest" "$destination" "$bytes" &&
    [ "$(external_regular_size "$destination")" = "$bytes" ]
)

# Restore a complete native dependency closure independently of the overall
# offline selection. Its consumer must still verify the native input graph.
installer_prefer_restore_dependency() (
  umask 077
  scope=$1; destination=$2
  installer_prefer_cache_allowed && offline_dependency_scope_valid "$scope" || exit 1
  root=$(external_cache_mount_root) || exit 1
  plan=$(installer_plan_value input_key) || exit 1
  external_digest_valid "$plan" || exit 1
  for directory in "$root/offline" "$root/offline/dependency-receipts" "$root/offline/dependency-receipts/$plan"; do
    external_private_directory "$directory" || exit 1
  done
  pin=$(offline_cache_read_current "$directory" "current-$scope") || exit 1
  installer_offline_prepare_dependency "$scope" "$pin" prefer || exit 1
  state=$(installer_runtime_state_dir) || exit 1
  IFS='|' read -r digest bytes receipt_pin extra <"$state/offline-prefer-dependency-$scope" || exit 1
  [ -z "$extra" ] && [ "$receipt_pin" = "$pin" ] || exit 1
  [ ! -e "$destination" ] && [ ! -L "$destination" ] || exit 1
  if installer_artifact_restore "$digest" "$destination" "$bytes"; then
    [ "$(external_regular_size "$destination")" = "$bytes" ] && exit 0
    # The restore published our private copy; never leave it as a valid
    # candidate when its receipt's exact length did not match.
    rm -f -- "$destination" || exit 76
  fi
  exit 1
)

# Call only after native replay succeeded. Preserve the same receipt without
# recopying and rehashing a potentially multi-gigabyte bundle.
installer_prefer_retain_dependency() (
  scope=$1
  installer_prefer_cache_allowed && offline_dependency_scope_valid "$scope" || exit 1
  state=$(installer_runtime_state_dir) || exit 1
  receipt=$state/offline-prefer-dependency-$scope
  external_private_file "$receipt" || exit 1
  IFS='|' read -r digest bytes pin extra <"$receipt" || exit 1
  [ -z "$extra" ] && external_digest_valid "$digest" && external_digest_valid "$pin" || exit 1
  installer_offline_component_record "$scope" "$pin"
)
