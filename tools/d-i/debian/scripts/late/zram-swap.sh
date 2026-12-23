#!/bin/sh
# Shared late_command zram, swap, and storage-unit helpers. This file is sourced, not executed.

fstab_entry() {
  printf '%-28s %-36s %-8s %-72s %s %s\n' "$1" "$2" "$3" "$4" "$5" "$6"
}

installer_mapper_for_raw_device() {
  raw_device=$1
  raw_real=$(readlink -f "$raw_device" 2>__INSTALLER_PATH_DIR_DEV__/null || true)
  [ -n "$raw_real" ] || installer_fatal "unable to resolve encrypted raw device ${raw_device}"

  mapper_path=
  for dm_sysfs in __INSTALLER_PATH_DIR_SYS__/class/block/dm-*; do
    [ -d "$dm_sysfs" ] || continue
    [ -r "$dm_sysfs/dm/name" ] || continue
    for slave_sysfs in "$dm_sysfs"/slaves/*; do
      [ -e "$slave_sysfs" ] || continue
      slave_name=${slave_sysfs##*/}
      slave_real=$(readlink -f "__INSTALLER_PATH_DIR_DEV__/${slave_name}" 2>__INSTALLER_PATH_DIR_DEV__/null || true)
      [ "$slave_real" = "$raw_real" ] || continue
      dm_name=$(cat "$dm_sysfs/dm/name" 2>__INSTALLER_PATH_DIR_DEV__/null || true)
      [ -n "$dm_name" ] || continue
      candidate="__INSTALLER_PATH_DIR_DEV__/mapper/${dm_name}"
      [ -b "$candidate" ] || continue
      if [ -n "$mapper_path" ] && [ "$mapper_path" != "$candidate" ]; then
        installer_fatal "multiple active dm-crypt mappings reference ${raw_device}"
      fi
      mapper_path=$candidate
    done
  done

  [ -n "$mapper_path" ] || installer_fatal "unable to locate active dm-crypt mapping for ${raw_device}"
  printf '%s\n' "$mapper_path"
}

installer_filesystem_device() {
  requested_device=$1
  case "${CRYPTO_LUKS2_ROOT:-false}:${CRYPTO_LUKS2_HOME:-false}:${requested_device}" in
    true:*:"${DEV_PART_ROOT:-}"|*:true:"${DEV_PART_HOME:-}")
      installer_mapper_for_raw_device "$requested_device"
      ;;
    *)
      printf '%s\n' "$requested_device"
      ;;
  esac
}

device_source() {
  dev=$1
  if [ "$dev" = "tmpfs" ]; then
    printf 'tmpfs\n'
    return 0
  fi
  dev=$(installer_filesystem_device "$dev")
  if command -v blkid >__INSTALLER_PATH_DIR_DEV__/null 2>&1; then
    uuid=$(blkid -s UUID -o value "$dev" 2>__INSTALLER_PATH_DIR_DEV__/null || true)
    if [ -n "$uuid" ]; then
      printf 'UUID=%s\n' "$uuid"
      return 0
    fi
  fi
  printf '%s\n' "$dev"
}

# Raw partition identity/size helpers are shared through common/lib.sh.

swap_fallback_placeholder_map() {
  write_shell_config_var SWAP_FALLBACK_RAW_PARTUUID "${SWAP_FALLBACK_RAW_PARTUUID}"
  write_shell_config_var SWAP_FALLBACK_MAPPER_NAME "${SWAP_FALLBACK_MAPPER_NAME}"
  write_shell_config_var SWAP_FALLBACK_MAPPER "${SWAP_FALLBACK_MAPPER}"
  write_shell_config_var SWAP_FALLBACK_PRIORITY "${SWAP_FALLBACK_PRIORITY}"
  write_shell_config_var DMCRYPT_EPHEMERAL_CIPHER "${DMCRYPT_EPHEMERAL_CIPHER}"
  write_shell_config_var DMCRYPT_EPHEMERAL_KEY_SIZE "${DMCRYPT_EPHEMERAL_KEY_SIZE}"
  write_shell_config_var DMCRYPT_EPHEMERAL_HASH "${DMCRYPT_EPHEMERAL_HASH}"
  write_shell_config_var DMCRYPT_RANDOM_KEY_FILE "${DMCRYPT_RANDOM_KEY_FILE}"
}

write_target_swap_fallback_config() {
  validate_raw_storage_partition "$SWAP_FALLBACK_RAW_DEVICE" "$DEV_PART_RAW_SWAP_MB"
  SWAP_FALLBACK_RAW_DEVICE=$(stable_raw_partition_path "$SWAP_FALLBACK_RAW_DEVICE")
  SWAP_FALLBACK_RAW_PARTUUID=${SWAP_FALLBACK_RAW_DEVICE##*/}
  render_target_asset_with_placeholder_map \
    "$(installer_repo_file_value hooks/target/etc/swap-fallback.conf.tmpl)" \
    "$FILE_SWAP_FALLBACK_CONFIG" 0600 swap_fallback_placeholder_map
}


# Device-dependent configuration can be rebound without compiling or
# replacing the native executables already present in a personal image.
stage_target_zram_device_policy() {
  validate_raw_storage_partition "$ZRAM_BACKING_RAW_DEVICE" "$DEV_PART_RAW_ZRAM_MB"
  render_target_asset "$(installer_repo_file_value hooks/target/etc/zram-writeback/setup.conf.tmpl)" "${FILE_ZRAM_DEFAULT}" 0644
  render_target_asset "$(installer_repo_file_value hooks/target/etc/zram-writeback/policy.conf.tmpl)" "${FILE_ZRAM_CONFIG}" 0644
}

stage_target_zram_assets() {
  stage_target_zram_device_policy || return $?
  stage_target_asset "$(installer_repo_file_value hooks/target/etc/modprobe.d/90-zram.conf)" "${FILE_MODPROBE_ZRAM}" 0644
  stage_target_asset "$(installer_repo_file_value hooks/target/etc/modules-load.d/40-zram.conf)" "${FILE_MODULES_LOAD_ZRAM}" 0644
  stage_target_asset "$(installer_repo_file_value hooks/target/etc/tmpfiles.d/common/60-zram-writeback.conf.tmpl)" "${FILE_ZRAM_TMPFILES}" 0644
  stage_target_asset "$(installer_repo_file_value hooks/target/etc/rsyslog.d/36-zram.conf.tmpl)" "${FILE_ZRAM_RSYSLOG}" 0644
  stage_target_asset "$(installer_repo_file_value hooks/target/etc/logrotate.d/zram.tmpl)" "${FILE_ZRAM_LOGROTATE}" 0644
  installer_compile_native_helper zram-config || return $?
  installer_compile_native_helper zram-storage || return $?
  installer_compile_native_helper zram-device-setup || return $?
  installer_compile_native_helper zram-writeback || return $?
  installer_compile_native_helper zram-controller || return $?
  render_target_template "$TMP_ENV_DIR/zram-setup.service.tmpl" "${TARGET_ROOT}${FILE_ZRAM_SETUP_SERVICE}" 0644
  render_target_template "$TMP_ENV_DIR/zram-controller.service.tmpl" "${TARGET_ROOT}${FILE_ZRAM_CONTROLLER_SERVICE}" 0644

  configure_target_zram_runtime_state
}

configure_target_zram_runtime_state() {
  normalize_target_tmpfiles_directory_policy \
    "${FILE_ZRAM_TMPFILES}" \
    "zram runtime and managed log state"
  run_in_target \
    "create zram runtime and managed log state" \
    __INSTALLER_PATH_DIR_USR_BIN__/systemd-tmpfiles \
    --create \
    "${FILE_ZRAM_TMPFILES}"
}

set_target_default_unit() {
  stage_target_default_systemd_unit multi-user.target
}

target_unit_exists() {
  unit=$1

  target_systemd_unit_path "$unit" system >__INSTALLER_PATH_DIR_DEV__/null 2>&1
}

enable_target_required_unit() {
  unit=$1
  target_unit_exists "$unit" || installer_fatal "expected target unit is missing: ${unit}"
  stage_target_systemd_unit_enabled "$unit" system
}

enable_target_storage_units() {
  enable_target_required_unit "swap-fallback.service"
  enable_target_required_unit "fstrim.timer"
}

# Exact personal recovery preserves the captured native configuration ABI
# and all tunables. Rebind only the device identity values whose old UUID
# cannot be valid after fresh partitioning. Do not execute captured config.
rebind_target_storage_scalar() (
  target=$1; key=$2; value=$3; style=$4
  installer_apt_safe_path "$target" &&
    [ -f "$target" ] && [ ! -L "$target" ] &&
    [ "$(installer_metadata_value "$target" uid)" = 0 ] || exit 76
  case "$key:$style" in
    ZRAM_BACKING_RAW_DEVICE:shell-quoted|raw_backing_dev:ini|SWAP_FALLBACK_RAW_PARTUUID:shell) ;;
    *) exit 76 ;;
  esac
  case "$value" in ''|*[!A-Za-z0-9_./-]*) exit 76 ;; esac
  work=$(mktemp "$target.recovery.XXXXXX") || exit 76
  trap 'rm -f -- "$work"' 0
  LC_ALL=C awk -v key="$key" -v value="$value" -v style="$style" '
    $0 ~ ("^" key "[[:space:]]*=") {
      n++
      if(style=="ini") print key " = " value
      else if(style=="shell-quoted") print key "=\"" value "\""
      else print key "=" value
      next
    }
    {print}
    END {if(n!=1) exit 1}
  ' "$target" >"$work" || exit 76
  case "$style" in shell) chmod 0600 "$work" ;; *) chmod 0644 "$work" ;; esac
  mv -f "$work" "$target" || exit 76
)

rebind_target_personal_storage() (
  set -eu
  [ "$ZRAM_BACKING_RAW_DEVICE" = "$DEV_PART_RAW_ZRAM" ] &&
    [ "$SWAP_FALLBACK_RAW_DEVICE" = "$DEV_PART_RAW_SWAP" ] ||
    installer_fatal 'personal storage devices differ from frozen partman layout'
  validate_raw_storage_partition "$ZRAM_BACKING_RAW_DEVICE" "$DEV_PART_RAW_ZRAM_MB"
  validate_raw_storage_partition "$SWAP_FALLBACK_RAW_DEVICE" "$DEV_PART_RAW_SWAP_MB"
  zram_device=$(stable_raw_partition_path "$ZRAM_BACKING_RAW_DEVICE")
  swap_device=$(stable_raw_partition_path "$SWAP_FALLBACK_RAW_DEVICE")
  [ "$zram_device" != "$swap_device" ] || installer_fatal 'zram and swap backing must be distinct'
  rebind_target_storage_scalar "$TARGET_ROOT$FILE_ZRAM_DEFAULT" ZRAM_BACKING_RAW_DEVICE "$zram_device" shell-quoted
  rebind_target_storage_scalar "$TARGET_ROOT$FILE_ZRAM_CONFIG" raw_backing_dev "$zram_device" ini
  rebind_target_storage_scalar "$TARGET_ROOT$FILE_SWAP_FALLBACK_CONFIG" SWAP_FALLBACK_RAW_PARTUUID "${swap_device##*/}" shell
  # The previous identity and ledger describe the old partition generation.
  # Preserve them as private historical state; never feed them to the new
  # native owner or use them as authorization to wipe a raw device.
  dir="$TARGET_ROOT$DIR_VAR_LIB/zram-writeback"
  installer_apt_safe_path "$dir" && [ -d "$dir" ] && [ ! -L "$dir" ] ||
    installer_fatal 'unsafe restored zram ownership directory'
  history=$(mktemp -d "$dir/.recovered-state.XXXXXX")
  chmod 0700 "$history"
  for leaf in backing.identity wear-ledger.state; do
    path=$dir/$leaf
    if [ -e "$path" ] || [ -L "$path" ]; then
      [ -f "$path" ] && [ ! -L "$path" ] &&
        [ "$(installer_metadata_value "$path" uid)" = 0 ] ||
        installer_fatal 'unsafe restored zram identity or ledger'
      mv "$path" "$history/$leaf"
    fi
  done
  run_in_target 'create restored zram state directories' __INSTALLER_PATH_DIR_USR_BIN__/systemd-tmpfiles --create "$FILE_ZRAM_TMPFILES"
  # Reuse the installed owner and its blank-signature, identity and mapper
  # checks. No compiler, package manager or signature-erasing command.
  run_in_target 'bind restored zram owner to fresh dedicated partition' env \
    ZRAM_INSTALL_PROVISIONING=1 \
    ZRAM_DEDICATED_EVIDENCE=installer-partman-dedicated \
    ZRAM_OWNERSHIP_GENERATION=1 \
    "$FILE_ZRAM_SETUP_HELPER" provision --confirm=I_UNDERSTAND_ZRAM_DESTRUCTIVE_INIT
)
