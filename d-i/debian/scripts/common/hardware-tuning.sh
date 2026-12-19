#!/bin/sh
# Profile-gated shared backend. No tuning operation is performed in d-i.

profile_hardware_stage_asset() {
  case "$1" in
    FILE_*) hardware_source=$(installer_repo_file_value "$1") ;;
    *) hardware_source=$(installer_repo_asset_path DIR_HOOKS_TARGET "$1") ;;
  esac
  stage_target_asset "$hardware_source" "$2" "$3"
}

profile_hardware_intel_detected() {
  awk '$1 == "vendor_id" { seen=1; if ($3 != "GenuineIntel") bad=1 }
       END { exit !(seen && !bad) }' __INSTALLER_PATH_DIR_PROC__/cpuinfo
}

install_profile_hardware_tuning() (
  set -eu
  umask 077
  if command -v installer_operation_context_repo >/dev/null 2>&1; then
    installer_operation_context_repo scripts/common/hardware-tuning.sh 17 install_profile_hardware_tuning
  fi
  for hardware_flag in "${HARDWARE_INTEL_CPU_TUNING_ENABLE:-false}" "${HARDWARE_NVIDIA_GPU_TUNING_ENABLE:-false}"; do
    case "$hardware_flag" in true|false) ;; *) installer_fatal "hardware tuning enable flags must be literal true or false"; exit 1 ;; esac
  done
  hardware_vendors=
  if [ "${HARDWARE_INTEL_CPU_TUNING_ENABLE:-false}" = true ] && profile_hardware_intel_detected; then
    hardware_vendors=intel
  fi
  if [ "${HARDWARE_NVIDIA_GPU_TUNING_ENABLE:-false}" = true ] &&
      installer_nvidia_class_selected && installer_nvidia_selected_gpu_detected; then
    hardware_vendors="${hardware_vendors:+${hardware_vendors} }nvidia"
  fi
  if [ -z "$hardware_vendors" ]; then
    installer_info "hardware tuning not installed: disabled or hardware/class gates not satisfied"
    return 0
  fi

  : "${BOOTSTRAP_PREPARED_SOURCE_ROOT:?hardware tuning requires authenticated prepared payload}"
  : "${LATE_COMMAND_HOST_ENV:?hardware tuning requires the loaded host profile}"
  : "${ACCOUNT_USERNAME:?hardware tuning requires the configured operator}"
  hardware_stage=$(target_private_stage_dir hardware-tuning) || exit 1
  hardware_stage_host=$(target_asset_host_path "$hardware_stage") || exit 1
  hardware_config="$DIR_USR_LOCAL_LIBEXEC/hardware-tuning-config"
  hardware_config_owned=false
  hardware_cleanup() {
    hardware_status=$?
    trap - 0
    if [ "$hardware_config_owned" = true ]; then
      rm -f -- "$TARGET_ROOT$hardware_config" || hardware_status=1
      installer_target_ownership_forget "$hardware_config" || hardware_status=1
    fi
    rm -rf -- "$hardware_stage_host" || hardware_status=1
    exit "$hardware_status"
  }
  trap hardware_cleanup 0
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM
  # Only the selected, authenticated literal policy assignments enter the
  # isolated configuration producer. No interpreter or previous runtime.
  awk '/^HARDWARE_(INTEL_CPU_TUNING|NVIDIA_GPU_TUNING|TUNING)_[A-Z0-9_]+=/ {print}' \
    "$LATE_COMMAND_HOST_ENV" >"$hardware_stage_host/policy.env" || exit 1
  fetch_hook "$(installer_repo_file_value scripts/common/hardware-tuning-assets.list)" "$hardware_stage_host/assets.list" || exit 1
  while IFS= read -r hardware_asset; do
    case "$hardware_asset" in etc/systemd/*|etc/dbus-1/system.d/*|etc/udev/rules.d/72-nvidia-tuning-policy.rules) ;; *) exit 1 ;; esac
    if [ "$INSTALLER_HOST_VARIANT" = server ]; then case "$hardware_asset" in etc/systemd/user/*) continue ;; esac; fi
    case "$hardware_asset" in *..*|*//*|*[!A-Za-z0-9_./-]*) exit 1 ;; esac
    install -d -m 0700 "$hardware_stage_host/templates/${hardware_asset%/*}" || exit 1
    hardware_template_path="$hardware_stage_host/templates/$hardware_asset"
    fetch_hook "$(installer_repo_asset_path DIR_HOOKS_TARGET "$hardware_asset")" "$hardware_template_path" || exit 1
    installer_apply_scalar_placeholders "$hardware_template_path" "$hardware_template_path.rendered" || exit 1
    mv -f "$hardware_template_path.rendered" "$hardware_template_path" || exit 1
  done <"$hardware_stage_host/assets.list" || exit 1

  # All selected native owners must build successfully; a missing or invalid
  # ELF aborts this installation. Never stage interpreted entrypoints.
  installer_compile_native_helper hardware-config || exit $?
  hardware_config_owned=true
  # The root-only producer writes bounded private candidates, not installed
  # files or activation links. Its complete manifest is read only after exit 0.
  installer_target_context_init || exit 1
  # shellcheck disable=SC2086
  installer_run_bounded 60 chroot "$TARGET_ROOT" "$DIR_USR_BIN/env" -i \
    HOME="$DIR_ROOT_HOME" PATH="$DIR_USR_BIN:$DIR_BIN" LC_ALL=C \
    "$hardware_config" --plan "$hardware_stage" "$ACCOUNT_USERNAME" \
    "$INSTALLER_HOST_VARIANT" $hardware_vendors >"$hardware_stage_host/manifest" || exit $?
  [ -s "$hardware_stage_host/manifest" ] || exit 1
  # Complete manifest admission before staging any installed runtime or units.
  LC_ALL=C awk -F '|' '
    NF != 4 || ++rows > 131 || length($0) > 8192 { bad=1; exit }
    $1=="asset" {
      if (links || $2 !~ /^0(600|644)$/ || $3 !~ /^\// ||
          $3 ~ /(^\/$|\/\/|\/(\.\.?)(\/|$))/ || $3 ~ /[^A-Za-z0-9_.\/@+-]/ ||
          $4 != ("asset-" (assets+0)) || seen[$3]++) { bad=1; exit }
      ++assets; next
    }
    $1=="enable" {
      if ($3!="" || $4!="" ||
          ($2!="hardware-tuning.socket" && $2!="hardware-tuning-sleep.service" &&
           $2!="hardware-tuning-autostart.service") ||
          enabled[$2]++) { bad=1; exit }
      ++links; next
    }
    { bad=1; exit }
    END {
      if (bad || !assets || assets>128 || links<2 || links>3 ||
          !enabled["hardware-tuning.socket"] || !enabled["hardware-tuning-sleep.service"]) exit 1
    }' "$hardware_stage_host/manifest" || exit 1

  for hardware_owner in hardware-broker hardware-worker hardware-policy hardware-client hardware-lease; do
    installer_compile_native_helper "$hardware_owner" || exit $?
  done
  case " $hardware_vendors " in
    *' intel '*) installer_compile_native_helper power-profiles-adapter || exit $? ;;
  esac
  case " $hardware_vendors " in
    *' nvidia '*) installer_compile_native_helper hardware-nvidia || exit $? ;;
  esac

  # Only native policy sources are selected. AppArmor transitions, vendor
  # permission gates and the independent bootstrap remain separate domains.
  installer_profile_batch_begin hardware-policy || exit $?
  profile_hardware_stage_asset hooks/target/etc/apparmor.d/common/hardware-tuning __INSTALLER_PATH_DIR_ETC__/apparmor.d/hardware-tuning 0644 || exit 1
  hardware_bridges=
  if [ "$INSTALLER_HOST_VARIANT" = desktop ]; then hardware_bridges="desktop-parent fuzzel-parent management-parent"; fi
  for hardware_bridge in $hardware_bridges; do
    profile_hardware_stage_asset "etc/apparmor.d/abstractions/hardware-tuning-$hardware_bridge" "__INSTALLER_PATH_DIR_ETC__/apparmor.d/abstractions/hardware-tuning-$hardware_bridge" 0644 || exit 1
  done
  for hardware_vendor in $hardware_vendors; do
    profile_hardware_stage_asset "etc/apparmor.d/abstractions/hardware-tuning-$hardware_vendor" "__INSTALLER_PATH_DIR_ETC__/apparmor.d/abstractions/hardware-tuning-$hardware_vendor" 0644 || exit 1
  done
  installer_profile_batch_finish || exit $?
  run_in_target "apply selected AppArmor mode to staged native hardware tuning policy" \
    __INSTALLER_PATH_DIR_USR_LOCAL__/libexec/apparmor-modes-run --no-reload || exit 1

  # The shared publisher owns installed bytes and ownership evidence, including
  # separate primary-account and future-account defaults. No live unit starts.
  installer_asset_batch_begin hardware-config || exit $?
  while IFS='|' read -r hardware_kind hardware_mode hardware_destination hardware_leaf; do
    [ "$hardware_kind" = asset ] || continue
    hardware_candidate="$hardware_stage_host/$hardware_leaf"
    [ -f "$hardware_candidate" ] && [ ! -L "$hardware_candidate" ] &&
      [ "$(installer_metadata_value "$hardware_candidate" uid_gid_mode_links)" = 0:0:600:1 ] || exit 1
    hardware_input=$(mktemp "$INSTALLER_ASSET_BATCH_WORK/input.XXXXXX") || exit 1
    cat "$hardware_candidate" >"$hardware_input" || exit 1
    installer_asset_batch_add stdin scripts/native/hardware/installer_plan.nim \
      "$hardware_destination" "$hardware_mode" INPUT_FILE "${hardware_input##*/}" || exit $?
  done <"$hardware_stage_host/manifest"
  installer_asset_batch_finish || exit $?

  # Activation is the final publication boundary. Reuse the unit's own
  # Install section, rather than duplicating link target ownership.
  while IFS='|' read -r hardware_kind hardware_unit hardware_unused hardware_leaf; do
    [ "$hardware_kind" = enable ] || continue
    case "$hardware_unit" in hardware-tuning.socket|hardware-tuning-sleep.service|hardware-tuning-autostart.service) ;; *) exit 1 ;; esac
    installer_stage_offline_unit_link "$DIR_SYSTEMD_SYSTEM/$hardware_unit" || exit $?
  done <"$hardware_stage_host/manifest"
  installer_info "installed native hardware tuning vendors=$hardware_vendors autostart=${HARDWARE_TUNING_AUTOSTART_ENABLE:-false}"
)
