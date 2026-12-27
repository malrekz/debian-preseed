#!/bin/sh
# Installer-only resource budget. Never reuse compiled modules from media:
# native DKMS must build and sign for the selected kernel and this target.

installer_dkms_job_budget() (
  configured=${PERFORMANCE_DKMS_JOBS:-auto}
  case "$configured" in auto|[1-9]|1[0-6]) ;; *) exit 1 ;; esac
  cpus=$(awk '/^processor[[:space:]]*:/ {n++} END {print n+0}' /proc/cpuinfo) || exit 1
  memory=$(awk '/^MemAvailable:/ {print $2; exit}' /proc/meminfo) || exit 1
  case "$cpus:$memory" in *[!0-9:]*|:*|*:) exit 1 ;; esac
  # Reserve a CPU for the installer and 1 GiB for its other owners.
  # Budget at least 1 GiB per compiler and cap at 16; the configured
  # value is an upper bound, not permission to overcommit low-memory hosts.
  jobs=$((cpus-1))
  memory_jobs=$(((memory-1048576)/1048576))
  [ "$jobs" -le "$memory_jobs" ] || jobs=$memory_jobs
  [ "$jobs" -ge 1 ] || jobs=1
  [ "$jobs" -le 16 ] || jobs=16
  if [ "$configured" != auto ] && [ "$jobs" -gt "$configured" ]; then jobs=$configured; fi
  printf '%s\n' "$jobs"
)

installer_dkms_budget_prepare() (
  set -eu
  umask 077
  [ "${PERFORMANCE_DKMS_LIMIT_ENABLE:-true}" = true ] || exit 0
  installer_plan_package_selected dkms || installer_nvidia_legacy_selected || exit 0
  jobs=$(installer_dkms_job_budget) || exit 1
  [ -n "${TARGET_ROOT:-}" ] && [ "$TARGET_ROOT" != / ] || exit 1
  case "${DIR_FRAMEWORK_CONF_D:-}" in /*) ;; *) exit 1 ;; esac
  target=$TARGET_ROOT$DIR_FRAMEWORK_CONF_D/99-installer-performance.conf
  state=$(installer_runtime_state_dir) || exit 1
  installer_private_directory "$state" && installer_apt_safe_path "$target" || exit 1
  receipt=$state/dkms-budget.conf
  if [ -e "$receipt" ] || [ -L "$receipt" ]; then
    installer_private_file "$receipt" && [ -f "$target" ] && [ ! -L "$target" ] &&
      cmp -s "$receipt" "$target" || exit 1
    exit 0
  fi
  [ ! -e "$target" ] && [ ! -L "$target" ] || exit 1
  mkdir -p -m 0755 "${target%/*}" || exit 1
  tmp=$(mktemp "$state/.dkms-budget.XXXXXX") || exit 1
  stage=
  trap 'rm -f "$tmp"; if [ -n "$stage" ]; then rm -f "$stage"; fi' 0
  trap 'exit 1' HUP INT TERM
  printf '%s\n' '# Installer-owned temporary DKMS resource limit' "parallel_jobs=$jobs" >"$tmp" || exit 1
  stage=$(mktemp "${target%/*}/.installer-dkms.XXXXXX") || exit 1
  cp "$tmp" "$stage" && chmod 0644 "$stage" || exit 1
  # Record exact content before publishing. Failed publication must not
  # authorize cleanup of a pre-existing, unrelated target configuration.
  mv "$tmp" "$receipt" || exit 1
  if ! ln -T "$stage" "$target"; then
    rm -f "$receipt" || :
    exit 1
  fi
  rm -f "$stage" || exit 1
  stage=
  installer_info "temporary DKMS build budget: parallel_jobs=$jobs" || :
)

installer_dkms_budget_finish() (
  set -eu
  state=$(installer_runtime_state_dir) || exit 1
  receipt=$state/dkms-budget.conf
  [ -e "$receipt" ] || { [ ! -L "$receipt" ]; exit $?; }
  installer_private_file "$receipt" || exit 1
  [ -n "${TARGET_ROOT:-}" ] && [ "$TARGET_ROOT" != / ] || exit 1
  case "${DIR_FRAMEWORK_CONF_D:-}" in /*) ;; *) exit 1 ;; esac
  target=$TARGET_ROOT$DIR_FRAMEWORK_CONF_D/99-installer-performance.conf
  installer_apt_safe_path "$target" || exit 1
  if [ -e "$target" ] || [ -L "$target" ]; then
    [ -f "$target" ] && [ ! -L "$target" ] &&
      [ "$(installer_metadata_value "$target" links)" = 1 ] &&
      cmp -s "$receipt" "$target" || exit 1
    rm -f "$target" || exit 1
  fi
  rm -f "$receipt"
)

# Read-only configuration producers depend on the frozen profile, account,
# layout and GRUB architecture, not on each other's output. No target
# package transaction or installed configuration publication is concurrent.
installer_config_worker_budget() (
  configured=${PERFORMANCE_CONFIG_PREPARE_WORKERS:-auto}
  case "$configured" in auto|1|2|3|4) ;; *) exit 1 ;; esac
  [ "$configured" != 1 ] || { printf '1\n'; exit 0; }
  cpus=$(awk '/^processor[[:space:]]*:/ {n++} END {print n+0}' /proc/cpuinfo) || cpus=0
  memory=$(awk '/^MemAvailable:/ {print $2; exit}' /proc/meminfo) || memory=0
  case "$cpus:$memory" in *[!0-9:]*|:*|*:) cpus=0; memory=0 ;; esac
  workers=1
  if [ "$cpus" -ge 4 ] && [ "$memory" -ge 2097152 ]; then workers=2; fi
  if [ "$cpus" -ge 8 ] && [ "$memory" -ge 3145728 ]; then workers=3; fi
  if [ "$cpus" -ge 12 ] && [ "$memory" -ge 4194304 ]; then workers=4; fi
  if [ "$configured" != auto ] && [ "$configured" -lt "$workers" ]; then workers=$configured; fi
  printf '%s\n' "$workers"
)

installer_render_resource_input() (
  systemd_resource_placeholder_map || exit $?
  printf 'SYSTEMD_IOWEIGHT_ENABLE=%s\nSYSTEMD_CPUWEIGHT_ENABLE=%s\n' \
    "$SYSTEMD_IOWEIGHT_ENABLE" "$SYSTEMD_CPUWEIGHT_ENABLE"
)

# The complete selected source was already authenticated and copied into the
# private target candidate by 00rendertarget. Read its literal data directly;
# there is no need to re-fetch/copy the validators, schemas or theme inputs.
installer_render_logging_input() (
  source=$1
  set -- "$source/scripts/common/logging-validate.awk" \
    "$source/hosts/logging/observability-schema.tsv" \
    "$source/hosts/logging/observability.env"
  for member do
    [ -f "$member" ] && [ ! -L "$member" ] || exit 1
  done
  LC_ALL=C awk -f "$@"
)

installer_render_theme_input() (
  source=$1
  set -- "$source/scripts/late/theme-validate.awk" \
    "$source/hosts/themes/theme-schema.tsv" \
    "$source/hosts/themes/base.env" "$source/hosts/themes/apps.env" \
    "$source/hosts/themes/office.env"
  for member do
    [ -f "$member" ] && [ ! -L "$member" ] || exit 1
  done
  LC_ALL=C awk -f "$@"
)

installer_render_map_candidate() (
  name=$1; input=$2; source=$3
  case "$name" in
    templates) render_target_template_placeholder_map "$input/paths.map" ;;
    resources) installer_render_resource_input ;;
    logging) installer_render_logging_input "$source" ;;
    themes) installer_render_theme_input "$source" ;;
    *) exit 125 ;;
  esac >"$input/$name.candidate"
)

# The caller owns a fresh private workspace and bounds the group through
# installer_run_bounded. All producers have disjoint candidate outputs.
# Publish no final map until the complete group has been reaped successfully.
installer_render_input_maps() (
  set -eu
  umask 077
  input=$1; workers=$2; source=$3
  case "$workers" in 1|2|3|4) ;; *) exit 125 ;; esac
  installer_private_directory "$input" && installer_private_directory "$source" &&
    installer_private_file "$input/paths.map" || exit 125
  for name in templates resources logging themes; do
    for leaf in "$input/$name.map" "$input/$name.candidate"; do
      [ ! -e "$leaf" ] && [ ! -L "$leaf" ] || exit 125
    done
  done
  pids=; active=0; outcome=0
  finish_map_group() {
    group_status=$?
    trap - 0
    trap '' HUP INT TERM
    if [ -n "$pids" ]; then
      for pid in $pids; do installer_stop_tree "$pid" || :; wait "$pid" 2>/dev/null || :; done
      group_status=76
    fi
    exit "$group_status"
  }
  reap_maps() {
    while [ -n "$pids" ]; do
      pid=${pids%% *}
      if wait "$pid"; then
        :
      else
        map_status=$?
        [ "$outcome" -ne 0 ] || outcome=$map_status
      fi
      if [ "$pids" = "$pid" ]; then pids=; else pids=${pids#* }; fi
    done
    active=0
    return "$outcome"
  }
  trap finish_map_group 0
  trap 'exit 76' HUP INT TERM
  for name in templates resources logging themes; do
    if [ "$workers" -eq 1 ]; then
      installer_render_map_candidate "$name" "$input" "$source" || exit "$?"
    else
      installer_render_map_candidate "$name" "$input" "$source" </dev/null &
      pids="${pids:+$pids }$!"
      active=$((active+1))
      if [ "$active" -eq "$workers" ]; then reap_maps || exit "$?"; fi
    fi
  done
  reap_maps || exit "$?"
  for name in templates resources logging themes; do
    installer_private_file "$input/$name.candidate" &&
      [ -s "$input/$name.candidate" ] || exit 125
  done
  # The encompassing renderer-ready receipt is the publication barrier.
  for name in templates resources logging themes; do
    mv "$input/$name.candidate" "$input/$name.map" || exit 1
  done
)
