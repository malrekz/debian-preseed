#!/bin/sh
# A Python receipt is bound to the selected plan, public wheel bytes, the
# native Python ABI and an exact application scope. A no-index resolver check
# is useful evidence but does not qualify a complete installer snapshot.

offline_python_scope_valid() (
  case "$1" in digital-assets|waypaper) exit 0 ;; *) exit 1 ;; esac
)

offline_python_abi() (
  [ -n "${TARGET_ROOT:-}" ] && [ "$TARGET_ROOT" != / ] || exit 1
  abi=$(LC_ALL=C installer_run_bounded 10 chroot "$TARGET_ROOT" "$DIR_USR_BIN/python3" -I -B -c \
    'import sys,sysconfig; print(sys.implementation.cache_tag + ":" + sysconfig.get_platform() + ":" + ".".join(map(str,sys.version_info[:3])))') || exit 1
  case "$abi" in ''|*[!A-Za-z0-9._:-]*) exit 1 ;; esac
  [ "${#abi}" -le 128 ] || exit 1
  printf '%s\n' "$abi"
)

offline_python_header() (
  scope=$1; mode=$2; abi=$3
  offline_python_scope_valid "$scope" || exit 1
  case "$scope:$mode" in digital-assets:isolated|waypaper:system-site) ;; *) exit 1 ;; esac
  case "$abi" in ''|*[!A-Za-z0-9._:-]*) exit 1 ;; esac
  [ "${#abi}" -le 128 ] || exit 1
  header=$(offline_apt_manifest_header python-wheels-v1 "$scope") || exit 1
  printf '%s|%s|%s\n' "$header" "$mode" "$abi"
)

offline_python_wheel_row_valid() (
  digest=$1; size=$2; name=$3
  external_digest_valid "$digest" || exit 1
  case "$size" in ''|*[!0-9]*) exit 1 ;; esac
  [ "${#size}" -le 9 ] && [ "$size" -gt 0 ] && [ "$size" -le 536870912 ] || exit 1
  [ "${#name}" -le 240 ] || exit 1
  case "$name" in ''|.*|*[!A-Za-z0-9_.+!-]*) exit 1 ;; *.whl) ;; *) exit 1 ;; esac
)

offline_python_receipt_directory() (
  root=$1; scope=$2
  offline_python_scope_valid "$scope" || exit 1
  plan=$(installer_plan_value input_key) || exit 1
  external_digest_valid "$plan" || exit 1
  printf '%s/offline/python-receipts/%s/%s\n' "$root" "$plan" "$scope"
)

installer_offline_publish_python_receipt() (
  umask 077
  scope=$1; mode=$2; stage=$3
  offline_python_scope_valid "$scope" || exit 1
  root=$(external_cache_mount_root) || exit 0
  state=$(installer_runtime_state_dir) || exit 1
  abi=$(offline_python_abi) || exit 1
  [ -n "${TARGET_ROOT:-}" ] && [ "$TARGET_ROOT" != / ] || exit 1
  case "$stage" in "$TARGET_ROOT$DIR_VAR_TMP"/.installer-wheelhouse.??????) ;; *) exit 1 ;; esac
  installer_apt_safe_path "$stage/plan" &&
    external_private_file "$stage/plan" || exit 1
  retain=$(offline_public_retention_dir "$root") || exit 1
  temp=$(mktemp "$state/.python-receipt.XXXXXX") || exit 1
  trap 'rm -f "$temp"' 0
  offline_python_header "$scope" "$mode" "$abi" >"$temp" || exit 1
  count=0; total=0
  while IFS='|' read -r digest size name url extra; do
    [ -z "$extra" ] && offline_python_wheel_row_valid "$digest" "$size" "$name" || exit 1
    case "$url" in https://files.pythonhosted.org/packages/*) ;; *) exit 1 ;; esac
    source=$stage/wheels/$name
    [ -f "$source" ] && [ ! -L "$source" ] &&
      [ "$(external_regular_size "$source")" = "$size" ] || exit 1
    object=$root/artifacts/objects/$digest
    # Native wheelhouse restore/capture already authenticated these inputs.
    # An unavailable persistent object cannot be advertised for offline use.
    external_private_file "$object" &&
      [ "$(external_regular_size "$object")" = "$size" ] || exit 1
    offline_apt_pin_object "$retain" "$digest" || exit 1
    count=$((count+1)); total=$((total+size))
    [ "$count" -le 128 ] && [ "$total" -le 2147483648 ] || exit 1
    printf '%s|%s|%s\n' "$digest" "$size" "$name" >>"$temp" || exit 1
  done <"$stage/plan"
  [ "$count" -gt 0 ] || exit 1
  awk -F '|' 'NR>1 && seen[$3]++ {exit 1}' "$temp" || exit 1
  plan=$(installer_plan_value input_key) || exit 1
  external_digest_valid "$plan" || exit 1
  offline=$(offline_private_child "$root" offline) || exit 1
  catalog=$(offline_private_child "$offline" python-receipts) || exit 1
  plans=$(offline_private_child "$catalog" "$plan") || exit 1
  directory=$(offline_private_child "$plans" "$scope") || exit 1
  sum=$(source_sha256 <"$temp") || exit 1
  digest=${sum%% *}
  external_digest_valid "$digest" || exit 1
  dest=$directory/$digest.tsv
  if [ -e "$dest" ] || [ -L "$dest" ]; then
    external_private_file "$dest" && cmp -s "$temp" "$dest" || exit 1
  else
    incoming=$(mktemp "$directory/.python.XXXXXX") || exit 1
    trap 'rm -f "$temp" "$incoming"' 0
    cp "$temp" "$incoming" && chmod 0600 "$incoming" &&
      source_verify_sha256 "$incoming" "$digest" 'Python wheel receipt' &&
      mv -f "$incoming" "$dest" || exit 1
  fi
  installer_offline_component_record "python-$scope" "$digest" || exit 1
  offline_cache_publish_current "$directory" "$digest" || exit 1
  installer_info "retained Python wheel receipt scope=$scope wheels=$count manifest_sha256=$digest" || :
)

# Prepare a manifest-pinned receipt. Strict mode qualifies every object
# before destructive installation. Preferred mode admits the receipt and
# metadata only; the private consuming copy must verify all wheel bytes
# immediately afterwards, before any local-only resolver can use them.
# Neither preparation path executes Python or contacts PyPI.
installer_offline_prepare_python() (
  umask 077
  scope=$1; expected=$2; verified=${3:-}; policy=${4:-strict}
  offline_python_scope_valid "$scope" && external_digest_valid "$expected" || exit 1
  case "$policy" in
    strict) ;;
    prefer) [ -z "$verified" ] && installer_prefer_cache_allowed || exit 1 ;;
    *) exit 1 ;;
  esac
  root=$(external_cache_mount_root) || exit 1
  directory=$(offline_python_receipt_directory "$root" "$scope") || exit 1
  for parent in "$root/offline" "$root/offline/python-receipts" "${directory%/*}" "$directory"; do
    external_private_directory "$parent" || exit 1
  done
  input=$directory/$expected.tsv
  external_private_file "$input" || exit 1
  size=$(external_regular_size "$input") || exit 1
  [ "$size" -gt 0 ] && [ "$size" -le 65536 ] || exit 1
  state=$(installer_runtime_state_dir) || exit 1
  temp=$(mktemp "$state/.python-select.XXXXXX") || exit 1
  trap 'rm -f "$temp"' 0
  cp "$input" "$temp" && source_verify_sha256 "$temp" "$expected" 'offline Python receipt' || exit 1
  prefix=$(offline_apt_manifest_header python-wheels-v1 "$scope") || exit 1
  IFS='|' read -r kind suite plan archive manifest component mode abi extra <"$temp" || exit 1
  [ -z "$extra" ] && [ "$kind|$suite|$plan|$archive|$manifest|$component" = "$prefix" ] || exit 1
  expected_header=$(offline_python_header "$scope" "$mode" "$abi") || exit 1
  [ "$expected_header" = "$prefix|$mode|$abi" ] || exit 1
  awk -F '|' 'NR>1 && (NF!=3 || seen[$3]++) {exit 2} END {if(NR<2 || NR>129) exit 2}' "$temp" || exit 1
  count=0; total=0
  while IFS='|' read -r digest size name extra; do
    [ "$digest" != python-wheels-v1 ] || continue
    [ -z "$extra" ] && offline_python_wheel_row_valid "$digest" "$size" "$name" || exit 1
    object=$root/artifacts/objects/$digest
    external_private_file "$object" &&
      [ "$(external_regular_size "$object")" = "$size" ] || exit 1
    if [ -n "$verified" ]; then
      offline_selection_require_artifact "$root" "$digest" "$size" "$verified" || exit 1
    elif [ "$policy" = strict ]; then
      source_verify_sha256 "$object" "$digest" 'offline Python wheel' || exit 1
    fi
    count=$((count+1)); total=$((total+size))
    [ "$count" -le 128 ] && [ "$total" -le 2147483648 ] || exit 1
  done <"$temp"
  [ "$count" -gt 0 ] || exit 1
  chmod 0600 "$temp" && mv -f "$temp" "$state/offline-python-$scope.tsv"
)

installer_offline_restore_python() (
  umask 077
  scope=$1; mode=$2; destination=$3; policy=${4:-strict}
  offline_python_scope_valid "$scope" || exit 1
  case "$policy" in
    strict) [ "$(source_installation_mode_effective)" = offline ] || exit 1 ;;
    prefer) installer_prefer_cache_allowed || exit 1 ;;
    *) exit 1 ;;
  esac
  state=$(installer_runtime_state_dir) || exit 1
  input=$state/offline-python-$scope.tsv
  external_private_file "$input" || exit 1
  abi=$(offline_python_abi) || exit 1
  header=$(offline_python_header "$scope" "$mode" "$abi") || exit 1
  IFS= read -r actual <"$input" || exit 1
  [ "$header" = "$actual" ] || exit 1
  case "$destination" in "$TARGET_ROOT$DIR_VAR_TMP"/.installer-wheelhouse.??????/wheels) ;; *) exit 1 ;; esac
  installer_apt_safe_path "$destination" &&
    [ "$(installer_metadata_value "$destination" uid_gid_mode)" = 0:0:755 ] || exit 1
  external_artifact_directory >/dev/null || exit 1
  while IFS='|' read -r digest size name extra; do
    [ "$digest" != python-wheels-v1 ] || continue
    [ -z "$extra" ] && offline_python_wheel_row_valid "$digest" "$size" "$name" || exit 1
    file=$destination/$name
    [ ! -e "$file" ] && [ ! -L "$file" ] || exit 1
    installer_artifact_restore "$digest" "$file" "$size" &&
      [ "$(external_regular_size "$file")" = "$size" ] &&
      chmod 0644 "$file" || exit 1
  done <"$input"
)

installer_prefer_restore_python() (
  umask 077
  scope=$1; mode=$2; destination=$3
  installer_prefer_cache_allowed && offline_python_scope_valid "$scope" || exit 1
  root=$(external_cache_mount_root) || exit 1
  directory=$(offline_python_receipt_directory "$root" "$scope") || exit 1
  for parent in "$root/offline" "$root/offline/python-receipts" "${directory%/*}" "$directory"; do
    external_private_directory "$parent" || exit 1
  done
  pin=$(offline_cache_read_current "$directory") || exit 1
  installer_offline_prepare_python "$scope" "$pin" "" prefer || exit 1
  installer_offline_restore_python "$scope" "$mode" "$destination" prefer
)

installer_prefer_retain_python() (
  scope=$1
  installer_prefer_cache_allowed && offline_python_scope_valid "$scope" || exit 1
  state=$(installer_runtime_state_dir) || exit 1
  receipt=$state/offline-python-$scope.tsv
  external_private_file "$receipt" || exit 1
  pin=$(source_sha256 <"$receipt") || exit 1
  installer_offline_component_record "python-$scope" "${pin%% *}"
)
