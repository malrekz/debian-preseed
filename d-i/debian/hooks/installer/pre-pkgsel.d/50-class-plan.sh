#!/bin/sh
# The one pre-pkgsel dispatcher reads the same frozen plan as every other phase.
set -eu
runtime_dir=${INSTALLER_RUNTIME_DIR:-/tmp/install-runtime}
bootstrap_lib=${INSTALLER_BOOTSTRAP_LIB:-${runtime_dir}/bootstrap/bootstrap.sh}
# shellcheck disable=SC1090
. "$bootstrap_lib"
bootstrap_source_common_lib ""
installer_init_log_file "$(installer_runtime_log_file)" "" "pre-pkgsel class plan" pre-pkgsel package_install
installer_operation_context_repo hooks/installer/pre-pkgsel.d/50-class-plan.sh 10 pre_pkgsel_plan
trap 'installer_finalize_log "$?"' EXIT
seed_base=$(installer_seed_base "")
installer_ensure_context_loaded "$seed_base"
installer_assert_class_plan
[ -n "${BOOTSTRAP_PREPARED_SOURCE_ROOT:-}" ] ||
  installer_fatal 'pre-pkgsel requires the target payload prepared by the first base-stage hook'
# This dispatcher runs in a new shell after apt-setup. Context carries the
# selected profile, not its target paths; load the authenticated policy before
# using the already rendered installer/DKMS helpers.
class_plan_host_env="${DIR_INSTALLER_ENV}/host.env"
[ -r "$class_plan_host_env" ] || installer_fatal 'pre-pkgsel host policy is unavailable'
if installer_load_data_env "$class_plan_host_env"; then
  :
else
  class_plan_status=$?
  installer_fatal_status "$class_plan_status" 'pre-pkgsel host policy could not be loaded'
fi
# Validate every stage before any optional cache transaction or target mutation.
stage_file="$(installer_runtime_state_dir)/pre-pkgsel-stages.list"
installer_plan_stage_records pre-pkgsel >"$stage_file" ||
  installer_fatal 'invalid pre-pkgsel stage record'

# Use the actual APT solver against current suite/vendor policy to stage
# the requested package closure before the selected DKMS/toolchain hooks.
# Unknown native selection contracts retain the ordinary cache path.
installer_info 'pre-pkgsel: starting initial APT cache selection checkpoint'
installer_operation_context_repo scripts/common/modules/external-apt-cache.sh 1 pre_pkgsel_initial_apt_cache
installer_external_apt_checkpoint_optional "$TARGET_ROOT" selection
installer_info 'pre-pkgsel: initial APT cache selection checkpoint returned'
# The DKMS framework reads its drop-ins before native compilation and signing.
# Set a temporary hardware-bounded budget; do not replace vendor make commands.
installer_dkms_budget_prepare || installer_warn 'optional DKMS build budget unavailable'
# Inhibit vendor listeners without masking them during package configuration.
# deb-systemd-helper invokes systemctl preset; a mask makes that operation fail.
# An early disable preset plus an always-false Unit condition also prevents
# a direct start if a package attempts it. Seal both masks after pkgsel.
if installer_plan_package_selected caddy; then
  (
    set -eu
    : "${TARGET_ROOT:?missing mounted target}" "${DIR_SYSTEMD_SYSTEM:?missing target systemd path}" "${DIR_ETC:?missing target etc path}" "${DIR_DEV:?missing target device root}"
    [ "$TARGET_ROOT" != / ] && awk -v p="$TARGET_ROOT" '$2==p {found=1} END {exit !found}' /proc/mounts ||
      installer_fatal 'Caddy package inhibition requires the mounted target'
    caddy_unit_dir="${TARGET_ROOT}${DIR_SYSTEMD_SYSTEM}"
    caddy_preset_dir="${TARGET_ROOT}${DIR_ETC}/systemd/system-preset"
    caddy_publish_guard() (
      caddy_guard=$1
      shift
      installer_apt_safe_path "$caddy_guard" || exit 1
      install -d -m 0755 "${caddy_guard%/*}" || exit 1
      caddy_temp=$(mktemp "${caddy_guard%/*}/.installer-caddy.XXXXXX") || exit 1
      trap 'rm -f -- "$caddy_temp"' 0
      trap 'exit 1' HUP INT TERM
      printf '%s\n' "$@" >"$caddy_temp" && chmod 0644 "$caddy_temp" || exit 1
      if [ -e "$caddy_guard" ]; then
        [ -f "$caddy_guard" ] && cmp -s "$caddy_guard" "$caddy_temp" || exit 1
      else
        mv -fT -- "$caddy_temp" "$caddy_guard" || exit 1
      fi
    )
    installer_apt_safe_path "$caddy_unit_dir" || exit 1
    install -d -m 0755 "$caddy_unit_dir" || exit 1
    caddy_publish_guard "$caddy_preset_dir/00-installer-caddy.preset" \
      'disable caddy.service' 'disable caddy-api.service' || exit 1
    for caddy_unit in caddy.service caddy-api.service; do
      caddy_publish_guard "$caddy_unit_dir/$caddy_unit.d/00-installer-inhibit.conf" \
        '[Unit]' 'ConditionPathExists=!/' || exit 1
    done
    # A previous personal deployment may already contain the installer masks.
    # Remove only the exact root-owned masks, after both guards are durable.
    for caddy_unit in caddy.service caddy-api.service; do
      caddy_mask="$caddy_unit_dir/$caddy_unit"
      if [ -L "$caddy_mask" ]; then
        [ "$(readlink "$caddy_mask")" = "${DIR_DEV}/null" ] &&
          [ "$(installer_metadata_value "$caddy_mask" uid_gid)" = '0:0' ] || exit 1
        rm -- "$caddy_mask" || exit 1
      else
        [ ! -e "$caddy_mask" ] || exit 1
      fi
    done
  ) || installer_fatal 'cannot safely inhibit vendor Caddy units before pkgsel'
  installer_info 'inhibited vendor Caddy listeners with preset and start guard before pkgsel'
fi
# Several desktop cursor packages inspect the alternatives group from their
# maintainer scripts. Comix queries the group before creating its first entry;
# Bibata only registers its themes if the group already exists. The native
# Adwaita package is selected by every desktop role and owns a real default.
# Configure it before the bulk pkgsel transaction instead of depending on
# dpkg's incidental ordering or changing vendor scripts/alternatives priority.
installer_prepare_cursor_alternatives() (
  set -eu
  installer_target_context_init || exit 1
  bootstrap_source_module "$(bootstrap_repo_file_value scripts/common/target.sh)" || exit 1
  cursor_group_ready() {
    installer_run_bounded 20 target_exec /bin/sh -eu -c '
      command -v update-alternatives >/dev/null || exit 125
      if update-alternatives --query x-cursor-theme >/dev/null 2>&1; then
        [ -L "$1" ] && [ -f "$1" ] && exit 0
        exit 42
      else
        case "$?" in 2) exit 42 ;; *) exit 125 ;; esac
      fi
    ' sh "$DIR_USR_SHARE/icons/default/index.theme" </dev/null
  }
  if cursor_group_ready; then
    installer_info 'cursor alternatives group already initialized; preserving selected default'
    exit 0
  else
    cursor_probe_status=$?
    [ "$cursor_probe_status" -eq 42 ] || exit "$cursor_probe_status"
  fi
  # The initial cache checkpoint already staged the selected package closure.
  # Strict offline mode must not gain a network path through this prerequisite.
  cursor_mode=$(source_installation_mode_effective) || exit 1
  set -- -q -y --no-remove --no-install-recommends
  case "$cursor_mode" in
    online|prefer-offline) ;;
    offline) set -- "$@" --no-download ;;
    *) exit 125 ;;
  esac
  installer_info 'initializing native Adwaita cursor alternatives before pkgsel'
  # A fully configured provider with a missing group needs its own native
  # configure script again, not a fabricated alternative or forced selection.
  if cursor_provider_status=$(installer_run_bounded 20 target_exec "$DIR_USR_BIN/dpkg-query" \
      -W -f='${db:Status-Status}' adwaita-icon-theme </dev/null 2>/dev/null); then
    case "$cursor_provider_status" in
      installed)
        installer_run_bounded 300 run_in_target 'reconfigure native Adwaita cursor provider' \
          "$DIR_USR_BIN/env" DEBIAN_FRONTEND=noninteractive \
          "$DIR_USR_SBIN/dpkg-reconfigure" -f noninteractive adwaita-icon-theme </dev/null || exit "$?"
        ;;
      *) installer_run_bounded 300 run_in_target 'configure native Adwaita cursor provider before pkgsel' \
           "$DIR_USR_BIN/env" DEBIAN_FRONTEND=noninteractive APT_LISTCHANGES_FRONTEND=none \
           "$DIR_USR_BIN/apt-get" "$@" install -- adwaita-icon-theme </dev/null || exit "$?" ;;
    esac
  else
    cursor_provider_status=$?
    [ "$cursor_provider_status" -eq 1 ] || exit "$cursor_provider_status"
    installer_run_bounded 300 run_in_target 'configure native Adwaita cursor provider before pkgsel' \
      "$DIR_USR_BIN/env" DEBIAN_FRONTEND=noninteractive APT_LISTCHANGES_FRONTEND=none \
      "$DIR_USR_BIN/apt-get" "$@" install -- adwaita-icon-theme </dev/null || exit "$?"
  fi
  cursor_group_ready || exit "$?"
  installer_info 'verified native x-cursor-theme alternatives before pkgsel'
)

if installer_plan_package_selected adwaita-icon-theme &&
   { installer_plan_package_selected comixcursors-righthanded ||
     installer_plan_package_selected comixcursors-righthanded-opaque ||
     installer_plan_package_selected bibata-cursor-theme; }; then
  installer_operation_context_repo hooks/installer/pre-pkgsel.d/50-class-plan.sh 102 prepare_cursor_alternatives
  if installer_phase_stage_begin pre-pkgsel installer.cursor-alternatives; then
    if installer_prepare_cursor_alternatives; then
      installer_phase_stage_finish pre-pkgsel installer.cursor-alternatives
    else
      cursor_status=$?
      installer_fatal_status "$cursor_status" 'native cursor alternatives could not be initialized before pkgsel'
    fi
  else
    cursor_status=$?
    [ "$cursor_status" -eq 1 ] || installer_fatal_status "$cursor_status" 'cannot claim cursor alternatives prerequisite'
  fi
fi
# Only a stage that changes APT acquisition state can require another restore.
# Unknown future stages are conservatively treated as mutators.
post_stage_checkpoint=capture
while IFS='|' read -r stage_id stage_phase stage_selector || [ -n "$stage_id" ]; do
  if installer_phase_stage_begin pre-pkgsel "$stage_id"; then
    installer_info "starting pre-pkgsel stage ${stage_id} (${stage_selector})"
    installer_operation_context_repo "$stage_selector" 1 "pre_pkgsel:${stage_id}"
    destination=$(installer_pre_pkgsel_stage_path "$stage_id") ||
      installer_fatal 'invalid pre-pkgsel stage destination'
    installer_fetch_file "$seed_base" "$(installer_repo_file_value "$stage_selector")" "$destination" 0755
    if installer_run_supervised "$destination" </dev/null; then
      :
    else
      stage_status=$?
      installer_fatal_status "$stage_status" "pre-pkgsel stage ${stage_id} failed (${stage_selector})"
    fi
    installer_phase_stage_finish pre-pkgsel "$stage_id"
    installer_info "completed pre-pkgsel stage ${stage_id}"
  else
    stage_status=$?
    [ "$stage_status" -eq 1 ] || installer_fatal_status "$stage_status" 'cannot claim pre-pkgsel stage ownership'
    installer_info "pre-pkgsel stage already completed: ${stage_id}"
  fi
  # Include previously completed mutators in the final checkpoint decision.
  case "$stage_id" in
    installer.firmware|installer.os-prober|installer.namespace|installer.dkms) ;;
    *) post_stage_checkpoint=selection-both ;;
  esac
done <"$stage_file"
# Report the remaining work separately from the last stage completion.
installer_info "pre-pkgsel: stages complete; starting final APT cache checkpoint action=$post_stage_checkpoint"
installer_operation_context_repo scripts/common/modules/external-apt-cache.sh 1 pre_pkgsel_final_apt_cache
installer_external_apt_checkpoint_optional "$TARGET_ROOT" "$post_stage_checkpoint"
installer_info 'pre-pkgsel: final APT cache checkpoint returned; starting optional offline APT index capture'
installer_operation_context_repo scripts/common/modules/offline-apt.sh 1 pre_pkgsel_offline_apt_metadata
installer_offline_capture_apt_metadata "$TARGET_ROOT" pre-pkgsel ||
  installer_warn 'optional offline pre-pkgsel APT metadata capture failed'
installer_info 'pre-pkgsel: handoff to native pkgsel; APT dependency resolution, downloads and package configuration may follow'
