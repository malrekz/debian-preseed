#!/bin/sh
# Role-independent target publication, using the one placeholder renderer.
# The target must be offline, root-owned and private from account processes.
unset INSTALLER_TARGET_CONTEXT_READY INSTALLER_TARGET_CONTEXT_ROOT \
  INSTALLER_TARGET_CONTEXT_INODE INSTALLER_TARGET_CONTEXT_MOUNT
installer_target_context_init() {
  target_context_root=${TARGET_ROOT:-}
  case "$target_context_root" in /*) ;; *) installer_fatal 'target context requires the authenticated di.env target root'; return 1 ;; esac
  case "$target_context_root" in /|*//*|*/../*|*/..|*/./*|*/.|*/|*[!A-Za-z0-9_./@+-]*)
    installer_fatal 'target context root is not normalized'; return 1 ;; esac
  [ -z "${INSTALLER_TARGET_DIR:-}" ] || [ "$INSTALLER_TARGET_DIR" = "$target_context_root" ] || {
    installer_fatal 'target context disagrees with the mounted target contract'; return 1;
  }
  for target_context_forbidden in "${INSTALLER_ROOT:-}" "${DIR_INSTALLER_ROOT:-}"; do
    [ -z "$target_context_forbidden" ] || [ "$target_context_root" != "$target_context_forbidden" ] || {
      installer_fatal 'target context aliases the installer root'; return 1;
    }
  done
  [ -d "$target_context_root" ] && [ ! -L "$target_context_root" ] &&
    [ "$(readlink -f -- "$target_context_root")" = "$target_context_root" ] || {
      installer_fatal 'target context root is absent or a symlink alias'; return 1;
    }
  command -v installer_mounts_find_record >/dev/null 2>&1 &&
    installer_mounts_find_record "$target_context_root" "${INSTALLER_MOUNTS_FILE:-/proc/mounts}" &&
    [ "$INSTALLER_MOUNT_POINT" = "$target_context_root" ] || {
      installer_fatal 'target context is not the mounted d-i target'; return 1;
    }
  target_context_listing=$(LC_ALL=C ls -id -- "$target_context_root") || return 1
  IFS=' ' read -r target_context_inode target_context_ignored <<EOF
$target_context_listing
EOF
  case "$target_context_inode" in ''|*[!0-9]*) return 1 ;; esac
  target_context_mount="${INSTALLER_MOUNT_SOURCE:-}:${INSTALLER_MOUNT_FSTYPE:-}:${INSTALLER_MOUNT_OPTIONS:-}"
  if [ "${INSTALLER_TARGET_CONTEXT_READY:-0}" = 1 ]; then
    [ "$INSTALLER_TARGET_CONTEXT_ROOT" = "$target_context_root" ] &&
      [ "$INSTALLER_TARGET_CONTEXT_INODE" = "$target_context_inode" ] &&
      [ "$INSTALLER_TARGET_CONTEXT_MOUNT" = "$target_context_mount" ] || {
        installer_fatal 'validated target context identity changed'; return 1;
      }
    return 0
  fi
  [ "$(installer_metadata_value "$target_context_root" uid)" = 0 ] || {
    installer_fatal 'target context must be root-owned'; return 1;
  }
  case "$(installer_metadata_value "$target_context_root" mode)" in 700|750|755) ;;
    *) installer_fatal 'target context has unsafe permissions'; return 1 ;;
  esac
  INSTALLER_TARGET_CONTEXT_ROOT=$target_context_root
  INSTALLER_TARGET_CONTEXT_INODE=$target_context_inode
  INSTALLER_TARGET_CONTEXT_MOUNT=$target_context_mount
  INSTALLER_TARGET_CONTEXT_READY=1
}

installer_target_context_path() {
  installer_target_context_init || return 1
  printf '%s\n' "$INSTALLER_TARGET_CONTEXT_ROOT"
}

# Publication state has one serial owner: installer phase dispatch. Records
# are an append-only private journal keyed by the exact destination string,
# not path hashes. A last-record-wins snapshot removes updates/tombstones in one
# AWK pass at finish-install. A partial row after interruption is rejected.
installer_target_ownership_prepare() {
  ownership_root=${DIR_INSTALLER_TARGET_OWNERSHIP:?installer ownership contract is unavailable}
  installer_lifecycle_parent_safe "$ownership_root" || installer_fatal 'unsafe target ownership ancestry'
  [ -d "$ownership_root" ] || mkdir -m 0700 "$ownership_root" || return 1
  [ ! -L "$ownership_root" ] &&
    [ "$(installer_metadata_value "$ownership_root" uid_gid_mode)" = '0:0:700' ] ||
    installer_fatal 'target ownership directory is not private'
  ownership_journal=$ownership_root/journal.tsv
  if [ ! -e "$ownership_journal" ] && [ ! -L "$ownership_journal" ]; then
    (umask 077; set -C; : >"$ownership_journal") || return 1
  fi
  [ -f "$ownership_journal" ] && [ ! -L "$ownership_journal" ] &&
    [ "$(installer_metadata_value "$ownership_journal" uid_gid_mode_links)" = '0:0:600:1' ] ||
    installer_fatal 'unsafe target ownership journal'
}

installer_target_ownership_record() (
  set -eu
  umask 077
  ownership_source=$1; ownership_target=$2; ownership_kind=$3; ownership_mode=$4
  case "$ownership_target" in
    "${DIR_TMP:-}/installer-"*|"${DIR_TMP:-}/install-"*/*) ownership_kind=template-input ;;
  esac
  ownership_phase=${INSTALLER_PHASE:-late-command}
  case "$ownership_source" in -) ownership_source=generated ;; esac
  case "$ownership_source" in
    *[!A-Za-z0-9_./@+:\ -]*|'') installer_fatal 'invalid target ownership source'; exit 1 ;;
  esac
  for ownership_context in "$ownership_phase" "$ownership_kind"; do
    case "$ownership_context" in *[!A-Za-z0-9_./@+:-]*|'') installer_fatal 'invalid target ownership context'; exit 1 ;; esac
  done
  case "$ownership_target" in /*) ;; *) installer_fatal 'target ownership path is not absolute'; exit 1 ;; esac
  case "$ownership_target" in
    /|*//*|*/../*|*/..|*/./*|*/.|*[!A-Za-z0-9_./@+\ -]*) installer_fatal 'target ownership path is not normalized'; exit 1 ;;
  esac
  case "$ownership_mode" in [0-7][0-7][0-7]|0[0-7][0-7][0-7]) ;; *) exit 1 ;; esac
  installer_target_ownership_prepare
  printf '%s\t%s\t%s\t%s\t%s\n' "$ownership_target" "$ownership_source" \
    "$ownership_kind" "$ownership_phase" "$ownership_mode" >>"$ownership_journal"
)

installer_target_ownership_forget() {
  installer_target_ownership_record generated "$1" deleted 0000
}

# One grammar owns imported batches and journal snapshots. BusyBox AWK ends
# slash-delimited expressions even inside character classes, so every literal
# slash is escaped. Import validation does not retain rows or build arrays.
installer_target_ownership_filter() {
  case "$1" in validate|snapshot) ;; *) return 1 ;; esac
  LC_ALL=C awk -F '\t' -v ownership_action="$1" '
    NF != 5 || length($0) > 16384 || ++count > 20000 { bad=1; exit }
    $1 !~ /^\// || $1 ~ /(^\/$|\/\/|\/(\.\.?)(\/|$))/ { bad=1; exit }
    $1 ~ /[^A-Za-z0-9_.\/@+ -]/ || $2 !~ /^[A-Za-z0-9_.\/@+: -]+$/ { bad=1; exit }
    $3 !~ /^[A-Za-z0-9_.\/@+:-]+$/ || $4 !~ /^[A-Za-z0-9_.\/@+:-]+$/ { bad=1; exit }
    $5 !~ /^0?[0-7][0-7][0-7]$/ { bad=1; exit }
    ownership_action == "snapshot" { rows[$1]=$0; kinds[$1]=$3 }
    END {
      if (bad || !count) exit 1
      if (ownership_action == "snapshot")
        for (path in rows) if (kinds[path] != "deleted") print rows[path]
    }
  ' "$2"
}

# Import a complete batch after its last successful atomic publication. The
# private source is produced by the shared renderer, never a target program.
installer_target_ownership_import() (
  set -eu
  ownership_input=$1
  [ -f "$ownership_input" ] && [ ! -L "$ownership_input" ] &&
    [ "$(installer_metadata_value "$ownership_input" uid_gid_mode_links)" = '0:0:600:1' ] ||
    installer_fatal 'unsafe target ownership batch'
  installer_target_ownership_prepare
  installer_target_ownership_filter validate "$ownership_input" ||
    installer_fatal 'malformed target ownership batch'
  cat "$ownership_input" >>"$ownership_journal"
)

installer_target_ownership_snapshot() (
  set -eu
  installer_target_ownership_prepare
  [ "$(wc -c <"$ownership_journal")" -le 16777216 ] || installer_fatal 'excessive target ownership journal'
  installer_target_ownership_filter snapshot "$ownership_journal"
)

# Plans and candidates stay in the already authenticated target workspace.
# Each flush is a dependency barrier: only then may a target program or a
# shell-side reader observe the files. No Perl is required in early d-i.
installer_asset_batch_begin() {
  [ -n "${BOOTSTRAP_PREPARED_SOURCE_ROOT:-}" ] || {
    installer_fatal 'asset publication requires the prepared base-stage payload'; return 1;
  }
  if [ -n "${INSTALLER_ASSET_BATCH_WORK:-}" ]; then
    INSTALLER_ASSET_BATCH_DEPTH=$((INSTALLER_ASSET_BATCH_DEPTH + 1))
    export INSTALLER_ASSET_BATCH_DEPTH
    return 0
  fi
  installer_target_context_init || return 1
  installer_asset_group=$1
  case "$installer_asset_group" in ''|*[!a-z0-9-]*) installer_fatal 'invalid publication group'; return 1 ;; esac
  installer_asset_stage=${BOOTSTRAP_PREPARED_SOURCE_ROOT%/source}
  installer_apt_safe_path "$installer_asset_stage/inputs" || return 1
  INSTALLER_ASSET_BATCH_WORK=$(umask 077; mktemp -d "$installer_asset_stage/inputs/publish.XXXXXX") || return 1
  INSTALLER_ASSET_BATCH_DEPTH=1
  INSTALLER_ASSET_BATCH_GROUP=$installer_asset_group
  export INSTALLER_ASSET_BATCH_WORK INSTALLER_ASSET_BATCH_DEPTH INSTALLER_ASSET_BATCH_GROUP
  (umask 077
    : >"$INSTALLER_ASSET_BATCH_WORK/plan"
    printf 'FORMAT=1\nSUITE=%s\nFAMILY=%s\nPHASE=%s\nGROUP=%s\nDEFAULTS_ROOT=%s\nTEMP_ROOT=%s\nSKELETON_BASE=%s\nSKELETON_DESKTOP=%s\nSKELETON_SERVER=%s\nACCOUNT_HOME=%s\nSOURCE_ARCHIVE_SHA256=%s\nSOURCE_TARGET_ROOT=%s\n' \
      "$INSTALLER_SUITE" "$INSTALLER_HOST_VARIANT" "${INSTALLER_PHASE:-late-command}" \
      "$installer_asset_group" "$DIR_INSTALLER_TARGET_DEFAULTS" "$DIR_TMP" \
      "$DIR_ETC_SKEL_BASE" "$DIR_ETC_SKEL_DESKTOP" "$DIR_ETC_SKEL_SERVER" \
      "${ACCOUNT_HOME:-$DIR_ROOT_HOME}" "$BOOTSTRAP_PREPARED_ARCHIVE_SHA256" "$DIR_HOOKS_TARGET" \
      >"$INSTALLER_ASSET_BATCH_WORK/context"
    printf 'SOURCE_AA_ROOT=%s\nSOURCE_APPARMOR_ROOT=%s\nSOURCE_TMPFILES_ROOT=%s\nSOURCE_SYSCTL_ROOT=%s\nSOURCE_BIN_ROOT=%s\nSOURCE_SBIN_ROOT=%s\nSOURCE_LIBEXEC_ROOT=%s\nSOURCE_LIB_ROOT=%s\nSOURCE_SHARE_ROOT=%s\nSOURCE_SYSTEMD_ROOT=%s\nSOURCE_SYSTEMD_COMMON=%s\nSOURCE_SYSTEMD_DESKTOP=%s\nSOURCE_SYSTEMD_SERVER=%s\nSOURCE_APT_ROOT=%s\nSOURCE_APT_DESKTOP=%s\nSOURCE_APT_SERVER=%s\nSOURCE_FRONTEND_ROOT=%s\n' \
      "$DIR_TARGET_AA" "$DIR_TARGET_APPARMOR" "$DIR_TARGET_TMPFILES_D" "$DIR_TARGET_SYSCTL_D" \
      "$DIR_TARGET_BIN" "$DIR_TARGET_SBIN" "$DIR_TARGET_LIBEXEC" "$DIR_TARGET_LIB" "$DIR_TARGET_SHARE" \
      "$DIR_TARGET_SYSTEMD" "$DIR_TARGET_SYSTEMD_COMMON" "$DIR_TARGET_SYSTEMD_DESKTOP" "$DIR_TARGET_SYSTEMD_SERVER" \
      "$DIR_TARGET_APT" "$DIR_TARGET_APT_DESKTOP" "$DIR_TARGET_APT_SERVER" "$DIR_FRONTEND" \
      >>"$INSTALLER_ASSET_BATCH_WORK/context"
  )
}

installer_asset_plan_fields() {
  for installer_asset_field do
    [ "${#installer_asset_field}" -le 1048576 ] || return 1
    printf '%s:%s,' "${#installer_asset_field}" "$installer_asset_field" || return 1
  done
}

installer_asset_batch_add() {
  [ -n "${INSTALLER_ASSET_BATCH_WORK:-}" ] && [ ! -e "$INSTALLER_ASSET_BATCH_WORK/failed" ] || return 1
  installer_asset_kind=$1; installer_asset_source=$2; installer_asset_target=$3; installer_asset_mode=$4
  case "$installer_asset_target" in
    "$TARGET_ROOT"/*) installer_asset_target=${installer_asset_target#"$TARGET_ROOT"} ;;
  esac
  shift 4
  [ "$#" -le 1024 ] && [ $(( $# % 2 )) -eq 0 ] || return 1
  # POSIX parameter length must count bytes, including under UTF-8 locales.
  installer_asset_lc_set=${LC_ALL+x}; installer_asset_lc=${LC_ALL-}
  LC_ALL=C
  {
    [ -s "$INSTALLER_ASSET_BATCH_WORK/plan" ] || printf 'publication-plan-v1\n'
    printf '%s\n' "$((9 + $#))"
    installer_asset_plan_fields "$installer_asset_kind" "$installer_asset_source" \
      "$installer_asset_target" "$installer_asset_mode" 0:0 "$INSTALLER_HOST_VARIANT" \
      "$INSTALLER_SUITE" "${INSTALLER_PHASE:-late-command}" "$INSTALLER_ASSET_BATCH_GROUP" "$@"
  } >>"$INSTALLER_ASSET_BATCH_WORK/plan"
  installer_asset_plan_status=$?
  if [ "$installer_asset_lc_set" = x ]; then LC_ALL=$installer_asset_lc; else unset LC_ALL; fi
  return "$installer_asset_plan_status"
}

installer_asset_batch_flush() {
  [ -n "${INSTALLER_ASSET_BATCH_WORK:-}" ] || return 0
  [ ! -e "$INSTALLER_ASSET_BATCH_WORK/failed" ] || return 1
  [ -s "$INSTALLER_ASSET_BATCH_WORK/plan" ] || return 0
  installer_target_context_init || return 1
  installer_asset_stage=${BOOTSTRAP_PREPARED_SOURCE_ROOT%/source}
  if installer_run_bounded 120 chroot "$TARGET_ROOT" "${DIR_USR_BIN}/env" -i \
      HOME="$DIR_ROOT_HOME" PATH="${DIR_USR_BIN}:${DIR_BIN}" LC_ALL=C \
      "${DIR_USR_BIN}/perl" -f "${installer_asset_stage#"$TARGET_ROOT"}/render.pl" \
      --publish "${INSTALLER_ASSET_BATCH_WORK#"$TARGET_ROOT"}" "${installer_asset_stage#"$TARGET_ROOT"}" \
      >"$INSTALLER_ASSET_BATCH_WORK/log" 2>&1; then
    :
  else
    installer_asset_status=$?
    : >"$INSTALLER_ASSET_BATCH_WORK/failed"
    cat "$INSTALLER_ASSET_BATCH_WORK/log" >&2
    installer_error "asset publication failed; private plan and recovery evidence retained: ${INSTALLER_ASSET_BATCH_WORK#"$TARGET_ROOT"}"
    return "$installer_asset_status"
  fi
  if ! installer_target_ownership_import "$INSTALLER_ASSET_BATCH_WORK/ownership.tsv"; then
    : >"$INSTALLER_ASSET_BATCH_WORK/failed"
    installer_error 'asset publication completed but ownership import failed; private plan retained'
    return 1
  fi
  cat "$INSTALLER_ASSET_BATCH_WORK/log" >&2
  if ! rm -f -- "$INSTALLER_ASSET_BATCH_WORK/ownership.tsv" "$INSTALLER_ASSET_BATCH_WORK/report" \
      "$INSTALLER_ASSET_BATCH_WORK/log" "$INSTALLER_ASSET_BATCH_WORK"/input.*; then
    : >"$INSTALLER_ASSET_BATCH_WORK/failed"
    installer_error 'published asset batch cleanup failed; retained plan must not be replayed'
    return 1
  fi
  : >"$INSTALLER_ASSET_BATCH_WORK/plan" || {
    : >"$INSTALLER_ASSET_BATCH_WORK/failed"
    return 1
  }
}

installer_asset_batch_finish() {
  [ -n "${INSTALLER_ASSET_BATCH_WORK:-}" ] || return 0
  if [ "$INSTALLER_ASSET_BATCH_DEPTH" -gt 1 ]; then
    INSTALLER_ASSET_BATCH_DEPTH=$((INSTALLER_ASSET_BATCH_DEPTH - 1))
    return 0
  fi
  installer_asset_batch_flush || return $?
  rm -f -- "$INSTALLER_ASSET_BATCH_WORK/plan" "$INSTALLER_ASSET_BATCH_WORK/context" || return 1
  rmdir "$INSTALLER_ASSET_BATCH_WORK" || return 1
  unset INSTALLER_ASSET_BATCH_WORK INSTALLER_ASSET_BATCH_DEPTH INSTALLER_ASSET_BATCH_GROUP
}

installer_asset_publish() {
  if [ -n "${INSTALLER_ASSET_BATCH_WORK:-}" ]; then
    installer_asset_batch_add "$@"
  else
    (set -eu; installer_asset_batch_begin single-asset; installer_asset_batch_add "$@"; installer_asset_batch_finish)
  fi
}

# Web applications are selected only from the authenticated installer
# suite/role context. All feature publication callers must use this predicate;
# package presence or user configuration is not feature authorization.
installer_webapp_target_enabled() {
  case "${INSTALLER_SUITE:-}:${INSTALLER_HOST_VARIANT:-}:${INSTALLER_DESKTOP_ROLE:-}" in
    forky:desktop:desktop/base|forky:desktop:desktop/medium|forky:desktop:desktop/full)
      return 0 ;;
    *) return 1 ;;
  esac
}

# Compile authenticated project helpers after pkgsel, never in the pure
# serializer or on the installer host. Foundation and desktop use one owner.
installer_compile_native_helper() (
  set -eu
  [ "$#" -eq 1 ] || { installer_fatal 'native helper build requires one owner'; exit 1; }
  # Pin the mounted target before allocating any compiler scratch or staging.
  installer_target_context_init || exit $?
  native_kind=$1
  case "$native_kind" in
    waybar)
      native_source=scripts/native/labwc-waybar-run.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-waybar-run"
      native_mode=0755
      ;;
    waybar-status)
      native_source=scripts/native/labwc-waybar-exec.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-waybar-exec"
      native_mode=0755
      ;;
    waybar-state)
      native_source=scripts/native/labwc-waybar-state-read.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-waybar-state-read"
      native_mode=0755
      ;;
    waybar-state-writer)
      native_source=scripts/native/labwc-waybar-state-read.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-waybar-state"
      native_mode=0755
      ;;
    waybar-battery)
      native_source=scripts/native/labwc-waybar-battery.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-waybar-battery"
      native_mode=0755
      ;;
    waybar-events)
      native_source=scripts/native/labwc-waybar-events.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-waybar-events"
      native_mode=0755
      ;;
    gvfs-monitor)
      native_source=scripts/native/labwc-gvfs-volume-monitor.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-gvfs-volume-monitor"
      native_mode=0755
      ;;
    output-monitor)
      native_source=scripts/native/labwc-output-monitor.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-output-monitor"
      native_mode=0755
      ;;
    panel-supervisor)
      native_source=scripts/native/labwc-panel-run.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-panel-run"
      native_mode=0755
      ;;
    app-capture)
      native_source=scripts/native/application-log-supervisor.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/rsyslog-app-run"
      native_mode=0755
      ;;
    chatgpt-capture)
      native_source=scripts/native/application-log-supervisor.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-chatgpt-log-runner"
      native_mode=0755
      ;;
    codex-ready)
      native_source=scripts/native/codex-app-server-wait-ready.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/codex-app-server-wait-ready"
      native_mode=0755
      ;;
    network-sharing-report)
      native_source=scripts/native/network-sharing-report.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/network-sharing-report"
      native_mode=0755
      ;;
    network-sharing-identity)
      native_source=scripts/native/network-sharing-identity.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/network-sharing-identity"
      native_mode=0755
      ;;
    network-sharing-control)
      native_source=scripts/native/network-sharing-control.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/network-sharing-control"
      native_mode=0755
      ;;
    managed-network-validate)
      native_source=scripts/native/networking/managed_network_validate.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/managed-network-validate"
      native_mode=0755
      ;;
    managed-network-ctl)
      native_source=scripts/native/networking/managed_network_ctl.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/managed-networkctl"
      native_mode=0755
      ;;
    managed-veth-broker)
      native_source=scripts/native/networking/managed_veth_broker.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/managed-veth-broker"
      native_mode=0755
      ;;
    filen-supervisor)
      native_source=scripts/native/filen-sync-supervisor.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/filen-sync-supervisor"
      native_mode=0755
      ;;
    tomat-watch)
      native_source=scripts/native/labwc-tomat-watch.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-tomat-watch"
      native_mode=0755
      ;;
    wallpaper-supervisor)
      native_source=scripts/native/labwc-wallpaper-supervisor.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-wallpaper-supervisor"
      native_mode=0755
      ;;
    configured-supervisor)
      native_source=scripts/native/entrypoints/configured_supervisor.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-configured-supervisor"
      native_mode=0755
      ;;
    session-discover)
      native_source=scripts/native/entrypoints/session_discover.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-session-discover"
      native_mode=0755
      ;;
    app-launcher)
      native_source=scripts/native/entrypoints/application_launcher.nim
      native_output="$DIR_USR_LOCAL_BIN/labwc-app"
      native_mode=0755
      ;;
    session-dispatch)
      native_source=scripts/native/entrypoints/session_dispatch.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-session-dispatch"
      native_mode=0755
      ;;
    private-xwayland)
      native_source=scripts/native/entrypoints/private_xwayland.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-private-xwayland"
      native_mode=0755
      ;;
    torrent-launcher)
      native_source=scripts/native/entrypoints/torrent_launcher.nim
      native_output="$DIR_USR_LOCAL_BIN/labwc-qbittorrent"
      native_mode=0755
      ;;
    sandbox-supervisor)
      native_source=scripts/native/entrypoints/sandbox_supervisor.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-sandbox-supervisor"
      native_mode=0755
      ;;
    payload-gate)
      native_source=scripts/native/entrypoints/payload_gate.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-payload-gate"
      native_mode=0755
      ;;
    configured-payload)
      native_source=scripts/native/entrypoints/configured_payload.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-configured-payload"
      native_mode=0755
      ;;
    dbus-proxy-start)
      native_source=scripts/native/entrypoints/dbus_proxy_start.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-dbus-proxy-start"
      native_mode=0755
      ;;
    credential-gate)
      native_source=scripts/native/entrypoints/credential_gate.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-credential-gate"
      native_mode=0755
      ;;
    gpu-select)
      native_source=scripts/native/entrypoints/gpu_select.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-gpu-select"
      native_mode=0755
      ;;
    managed-lease)
      native_source=scripts/native/entrypoints/managed_lease.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-veth-acquire"
      native_mode=0755
      ;;
    podman-acquire)
      native_source=scripts/native/app-veth-podman-acquire.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/app-veth-podman-acquire"
      native_mode=0755
      ;;
    podman-network)
      native_source=scripts/native/app-veth-podman.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/app-veth-podman"
      native_mode=0755
      ;;
    podman-serve)
      native_source=scripts/native/podman-devops-serve.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/podman-devops-serve"
      native_mode=0755
      ;;
    podman-crun)
      native_source=scripts/native/podman-devops-crun.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/podman-devops-crun"
      native_mode=0755
      ;;
    archive-manager|download-manager)
      native_source="scripts/native/transfer/${native_kind}.nim"
      native_output="$DIR_USR_LOCAL_BIN/$native_kind"
      native_mode=0755
      ;;
    torrent-storage)
      native_source=scripts/native/labwc-qbittorrent-storage.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-qbittorrent-storage"
      native_mode=0755
      ;;
    desktop-session)
      native_source=scripts/native/labwc-session-supervisor.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-session-supervisor"
      native_mode=0755
      ;;
    greeter-power)
      native_source=scripts/native/labwc-greeter-power.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-greeter-power"
      native_mode=0755
      ;;
    greeter-client|greeter-session)
      native_source=scripts/native/labwc-greeter-client.nim
      case "$native_kind" in
        greeter-client) native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-greeter-client" ;;
        greeter-session) native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-greeter-supervisor" ;;
      esac
      native_mode=0755
      ;;
    power-profiles-adapter)
      native_source=scripts/native/hardware-tuning-power-profiles.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/hardware-tuning-power-profiles"
      native_mode=0755
      ;;
    hardware-config)
      native_source=scripts/native/hardware/installer_main.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/hardware-tuning-config"
      native_mode=0700
      ;;
    hardware-broker)
      native_source=scripts/native/hardware/broker_main.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/hardware-tuningd"
      native_mode=0755
      ;;
    hardware-worker)
      native_source=scripts/native/hardware/privileged_main.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/hardware-tuning-worker"
      native_mode=0755
      ;;
    hardware-policy)
      native_source=scripts/native/hardware/privileged_main.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/hardware-tuning-policy"
      native_mode=0755
      ;;
    hardware-nvidia)
      native_source=scripts/native/hardware/privileged_main.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/nvidia-tuning-policy"
      native_mode=0755
      ;;
    hardware-client)
      native_source=scripts/native/hardware/client_main.nim
      native_output="$DIR_USR_LOCAL_BIN/labwc-hardware-tuning"
      native_mode=0755
      ;;
    hardware-lease)
      native_source=scripts/native/hardware-tuning-lease-wait.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/hardware-tuning-lease-wait"
      native_mode=0755
      ;;
    main-catalog)
      native_source=scripts/native/labwc-main-catalog.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-main-catalog"
      native_mode=0755
      ;;
    fuzzel-frontend)
      native_source=scripts/native/labwc-fuzzel-supervisor.nim
      native_output="$DIR_USR_LOCAL_BIN/labwc-fuzzel"
      native_mode=0755
      ;;
    fuzzel-supervisor)
      native_source=scripts/native/labwc-fuzzel-supervisor.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-fuzzel-supervisor"
      native_mode=0755
      ;;
    debug-session)
      native_source=scripts/native/labwc-debug-session.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-debug-session"
      native_mode=0755
      ;;
    main-ui)
      native_source=scripts/native/labwc-main-ui.nim
      native_output="$DIR_USR_LOCAL_BIN/labwc-main-menu"
      native_mode=0755
      ;;
    main-launch)
      native_source=scripts/native/labwc-main-catalog.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-main-launch"
      native_mode=0755
      ;;
    desktop-favorite)
      native_source=scripts/native/labwc-desktop-favorite.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-desktop-favorite"
      native_mode=0755
      ;;
    network-control-menu)
      native_source=scripts/native/labwc-network-control-menu.nim
      native_output="$DIR_USR_LOCAL_BIN/labwc-network-control-menu"
      native_mode=0755
      ;;
    users-groups-menu)
      native_source=scripts/native/labwc-users-groups-menu.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-users-groups-menu"
      native_mode=0755
      ;;
    maintenance-menu)
      native_source=scripts/native/labwc-maintenance-menu.nim
      native_output="$DIR_USR_LOCAL_BIN/labwc-maintenance-menu"
      native_mode=0755
      ;;
    digital-assets-menu)
      native_source=scripts/native/labwc-digital-assets.nim
      native_output="$DIR_USR_LOCAL_BIN/labwc-digital-assets"
      native_mode=0755
      ;;
    remote-desktop-menu)
      native_source=scripts/native/labwc-remote-desktop.nim
      native_output="$DIR_USR_LOCAL_BIN/labwc-remote-desktop"
      native_mode=0755
      ;;
    waybar-popup)
      native_source=scripts/native/labwc-waybar-menu.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-waybar-menu"
      native_mode=0755
      ;;
    adb-menu)
      native_source=scripts/native/labwc-adb-menu.nim
      native_output="$DIR_USR_LOCAL_BIN/labwc-adb-menu"
      native_mode=0755
      ;;
    podman-menu)
      native_source=scripts/native/labwc-podman-menu.nim
      native_output="$DIR_USR_LOCAL_BIN/labwc-podman-menu"
      native_mode=0755
      ;;
    bluetooth-menu)
      native_source=scripts/native/labwc-bluetooth.nim
      native_output="$DIR_USR_LOCAL_BIN/labwc-bluetooth"
      native_mode=0755
      ;;
    network-scan-menu)
      native_source=scripts/native/labwc-network-scan-menu.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-network-scan-menu"
      native_mode=0755
      ;;
    firewall-root)
      native_source=scripts/native/labwc-firewall-action-root.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-firewall-action-root"
      native_mode=0755
      ;;
    firewall-menu)
      native_source=scripts/native/labwc-firewall-menu.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-firewall-menu"
      native_mode=0755
      ;;
    ai-coordinate)
      native_source=scripts/native/llama-whisper-coordinate.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/llama-whisper-coordinate"
      native_mode=0755
      ;;
    llama-launcher)
      native_source=scripts/native/llama-launcher.nim
      native_output="$DIR_DATA/llama/lib/llama"
      native_mode=0755
      ;;
    ai-llama-server)
      native_source=scripts/native/labwc-ai-llama-server.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-ai-llama-server"
      native_mode=0755
      ;;
    ai-action)
      native_source=scripts/native/labwc-ai-copilots-action.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-ai-copilots-action"
      native_mode=0755
      ;;
    ai-model-install-root)
      native_source=scripts/native/labwc-ai-model-install-root.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-ai-model-install-root"
      native_mode=0755
      ;;
    whisper-record-toggle)
      native_source=scripts/native/whisper-record-toggle.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/whisper-record-toggle"
      native_mode=0755
      ;;
    microphone-privacy)
      native_source=scripts/native/labwc-mute-default-microphone.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-mute-default-microphone"
      native_mode=0755
      ;;
    whisper-record-transcribe)
      native_source=scripts/native/whisper-record-transcribe.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/whisper-record-transcribe"
      native_mode=0755
      ;;
    whisper-record-timed)
      native_source=scripts/native/whisper-record-timed.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/whisper-record-timed"
      native_mode=0755
      ;;
    whisper-record-server)
      native_source=scripts/native/whisper-record-server.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/whisper-record-server"
      native_mode=0755
      ;;
    whisper-cli)
      native_source=scripts/native/whisper-cli-default-model.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/whisper-cli-default-model"
      native_mode=0755
      ;;
    ai-model-info)
      native_source=scripts/native/labwc-ai-model-info.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-ai-model-info"
      native_mode=0755
      ;;
    ai-menu)
      native_source=scripts/native/labwc-ai-copilots.nim
      native_output="$DIR_USR_LOCAL_BIN/labwc-ai-copilots"
      native_mode=0755
      ;;
    management-menu)
      native_source=scripts/native/labwc-computer-management.nim
      native_output="$DIR_USR_LOCAL_BIN/labwc-computer-management"
      native_mode=0755
      ;;
    power-profile-menu)
      native_source=scripts/native/labwc-power-profile-menu.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-power-profile-menu"
      native_mode=0755
      ;;
    terminal)
      native_source=scripts/native/labwc-terminal.nim
      native_output="$DIR_USR_LOCAL_BIN/labwc-terminal"
      native_mode=0755
      ;;
    tomat-hook)
      native_source=scripts/native/labwc-tomat-hook.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-tomat-hook"
      native_mode=0755
      ;;
    tomat-config)
      native_source=scripts/native/labwc-tomat-config.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-tomat-config"
      native_mode=0755
      ;;
    tomat-overlay)
      native_source=scripts/native/labwc-tomat-overlay.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-tomat-overlay"
      native_mode=0755
      ;;
    tomat-surface)
      native_source=scripts/native/labwc-tomat-surface.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-tomat-surface"
      native_mode=0755
      ;;
    brightness)
      native_source=scripts/native/labwc-brightness-control.nim
      native_output="$DIR_USR_LOCAL_BIN/labwc-brightness-control"
      native_mode=0755
      ;;
    output-engine)
      native_source=scripts/native/labwc-output-engine.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-output-watch"
      native_mode=0755
      ;;
    timeshift-retention)
      native_source=scripts/native/timeshift-retention.nim
      native_output="$DIR_PERL5_SITE_PERL/timeshift/timeshift-native.so"
      native_mode=0644
      ;;
    zram-writeback)
      native_source=scripts/native/zram-controller.nim
      native_output="$FILE_ZRAM_WRITEBACK_HELPER"
      native_mode=0755
      ;;
    zram-controller)
      native_source=scripts/native/zram-controller.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/zram-controller"
      native_mode=0755
      ;;
    zram-device-setup)
      native_source=scripts/native/zram-storage.nim
      native_output="$FILE_ZRAM_SETUP_HELPER"
      native_mode=0755
      ;;
    zram-storage)
      native_source=scripts/native/zram-storage.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/zram-storage"
      native_mode=0755
      ;;
    zram-config)
      native_source=scripts/native/zram-config.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/zram-config"
      native_mode=0755
      ;;
    help-gtk)
      native_source=scripts/native/labwc-help/main.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-help-gtk"
      native_mode=0755
      ;;
    appearance-capture)
      native_source=scripts/native/labwc-appearance/capture_main.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-appearance-candidates/capture"
      native_mode=0644
      ;;
    appearance-cli)
      native_source=scripts/native/labwc-appearance/cli_main.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-appearance-candidates/cli"
      native_mode=0644
      ;;
    appearance-greeter)
      native_source=scripts/native/labwc-appearance/root_main.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-appearance-candidates/greeter"
      native_mode=0644
      ;;
    appearance-worker)
      native_source=scripts/native/labwc-appearance/editor_worker.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-appearance-candidates/worker"
      native_mode=0644
      ;;
    appearance-editor)
      native_source=scripts/native/labwc-appearance/gtk_editor.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-appearance-candidates/editor"
      native_mode=0644
      ;;
    appearance-wallpaper)
      native_source=scripts/native/labwc-appearance/wallpaper_main.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-appearance-candidates/wallpaper"
      native_mode=0644
      ;;
    appearance-extension)
      native_source=scripts/native/labwc-appearance/extension_worker.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-appearance-candidates/extension"
      native_mode=0644
      ;;
    webapp-cli)
      installer_webapp_target_enabled ||
        { installer_fatal 'web app compiler requires Forky desktop base, medium or full'; exit 1; }
      native_source=scripts/native/web-apps/cli_main.nim
      native_output="$DIR_USR_LOCAL_BIN/labwc-webapp"
      native_mode=0755
      ;;
    webapp-manager)
      installer_webapp_target_enabled ||
        { installer_fatal 'web app compiler requires Forky desktop base, medium or full'; exit 1; }
      native_source=scripts/native/web-apps/manager_main.nim
      native_output="$DIR_USR_LOCAL_BIN/labwc-webapp-manager"
      native_mode=0755
      ;;
    webapp-runtime)
      installer_webapp_target_enabled ||
        { installer_fatal 'web app compiler requires Forky desktop base, medium or full'; exit 1; }
      native_source=scripts/native/web-apps/runtime_main.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-webapp-runtime"
      native_mode=0755
      ;;
    calendar-coordinator)
      native_source=scripts/native/calendar/coordinator_main.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-calendar-candidates/coordinator"
      native_mode=0644
      ;;
    calendar-ui)
      native_source=scripts/native/calendar/gtk_client.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-calendar-candidates/ui"
      native_mode=0644
      ;;
    calendar-popup)
      native_source=scripts/native/calendar/popup_main.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-calendar-candidates/popup"
      native_mode=0644
      ;;
    calendar-popup-control)
      native_source=scripts/native/calendar/popup_control.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-calendar-candidates/popup-control"
      native_mode=0644
      ;;
    calendar-network)
      native_source=scripts/native/calendar/network_main.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-calendar-candidates/network"
      native_mode=0644
      ;;
    calendar-calix)
      native_source=scripts/native/calendar/calix_main.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-calendar-candidates/calix"
      native_mode=0644
      ;;
    calendar-notifier)
      native_source=scripts/native/calendar/notification_main.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-calendar-candidates/notifier"
      native_mode=0644
      ;;
    calendar-phone)
      native_source=scripts/native/calendar/phone_main.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-calendar-candidates/phone"
      native_mode=0644
      ;;
    calendar-sound)
      native_source=scripts/native/calendar/sound_main.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-calendar-candidates/sound"
      native_mode=0644
      ;;
    calendar-extension)
      native_source=scripts/native/calendar/extension_main.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-calendar-candidates/extension"
      native_mode=0644
      ;;
    calendar-provision)
      native_source=scripts/native/calendar/provision_main.nim
      native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-calendar-candidates/provision"
      native_mode=0644
      ;;
    *) installer_fatal 'unknown native helper build owner'; exit 1 ;;
  esac
  native_reference=
  case "$native_kind" in
    waybar) native_reference=hooks/target/usr/local/libexec/desktop/labwc-waybar-run ;;
    waybar-events) native_reference=hooks/target/usr/local/libexec/desktop/labwc-waybar-events.tmpl ;;
    power-profile-menu) native_reference=hooks/target/usr/local/libexec/desktop/labwc-power-profile-menu ;;
    bluetooth-menu) native_reference=hooks/target/usr/local/bin/desktop/labwc-bluetooth.tmpl ;;
    network-scan-menu) native_reference=hooks/target/usr/local/libexec/desktop/labwc-network-scan-menu ;;
    ai-menu) native_reference=hooks/target/usr/local/bin/desktop/labwc-ai-copilots ;;
    management-menu) native_reference=hooks/target/usr/local/bin/desktop/labwc-computer-management ;;
    maintenance-menu) native_reference=hooks/target/usr/local/bin/desktop/labwc-maintenance-menu.tmpl ;;
  esac
  native_help_rows=
  if [ "$native_kind" = help-gtk ]; then
    [ "$INSTALLER_HOST_VARIANT" = desktop ] && [ -n "${BOOTSTRAP_PREPARED_SOURCE_ROOT:-}" ] ||
      { installer_fatal 'Help candidate requires a prepared desktop target'; exit 1; }
    native_inventory_member=$(installer_repo_file_value scripts/native/labwc-help/build-inputs.tsv)
    native_inventory="$BOOTSTRAP_PREPARED_SOURCE_ROOT/$native_inventory_member"
    installer_apt_safe_path "$native_inventory" || exit 1
    [ -f "$native_inventory" ] && [ ! -L "$native_inventory" ] &&
      [ "$(wc -c <"$native_inventory")" -le 32768 ] ||
      { installer_fatal 'unsafe Help compiler inventory'; exit 1; }
    case "$(installer_metadata_value "$native_inventory" uid_gid_mode_links)" in
      0:0:600:1|0:0:644:1) ;;
      *) installer_fatal 'unsafe Help compiler inventory metadata'; exit 1 ;;
    esac
    native_help_rows=$(LC_ALL=C awk -F '\t' '
      NF != 3 || $1 != "help-gtk" ||
        $2 !~ /^scripts\/native\/(labwc-help\/([a-z][a-z0-9_]*\.(nim|nim\.tmpl|c|h)|resources\/help\.(css|gresource\.xml))|labwc-appearance\/(safe_fs\.(nim|c|h)|sha256_identity\.nim|bounded_json\.nim)|session\/account\.nim)$/ ||
        $3 !~ /^[a-z][a-z0-9_]*\.(nim|c|h|css|gresource\.xml)$/ ||
        $3 == "source.nim" || seen[$3]++ || ++rows > 64 { bad=1; exit }
      { leaf=$2; sub(/^.*\//, "", leaf); sub(/\.tmpl$/, "", leaf); if (leaf != $3) { bad=1; exit }; print $2 "|" $3 }
      END { if (bad || !rows) exit 1 }
    ' "$native_inventory") || { installer_fatal 'invalid Help compiler input inventory'; exit 1; }
  fi
  native_appearance_rows=
  case "$native_kind" in
    appearance-capture|appearance-cli|appearance-greeter|appearance-worker|appearance-editor|appearance-wallpaper|appearance-extension)
      [ "$INSTALLER_HOST_VARIANT" = desktop ] && [ -n "${BOOTSTRAP_PREPARED_SOURCE_ROOT:-}" ] ||
        { installer_fatal 'appearance candidates require a prepared desktop target'; exit 1; }
      native_inventory_member=$(installer_repo_file_value scripts/native/labwc-appearance/build-inputs.tsv)
      native_inventory="$BOOTSTRAP_PREPARED_SOURCE_ROOT/$native_inventory_member"
      installer_apt_safe_path "$native_inventory" || exit 1
      [ -f "$native_inventory" ] && [ ! -L "$native_inventory" ] &&
        [ "$(wc -c <"$native_inventory")" -le 32768 ] ||
        { installer_fatal 'unsafe appearance compiler input inventory'; exit 1; }
      case "$(installer_metadata_value "$native_inventory" uid_gid_mode_links)" in
        0:0:600:1|0:0:644:1) ;;
        *) installer_fatal 'unsafe appearance compiler inventory metadata'; exit 1 ;;
      esac
      native_appearance_rows=$(LC_ALL=C awk -F '\t' -v kind="$native_kind" '
        NF != 3 || $1 !~ /^appearance-(capture|cli|greeter|worker|editor|wallpaper|extension)$/ ||
          $2 !~ /^scripts\/native\/(labwc-appearance\/[a-z][a-z0-9_]*\.(nim|nim\.tmpl|c|h)|desktop-picker-runtime\.nim)$/ ||
          $3 !~ /^[a-z][a-z0-9_]*\.(nim|c|h)$/ || $3 == "source.nim" ||
          ($3 == "bounded_json.nim" && $2 != "scripts/native/labwc-appearance/bounded_json.nim") ||
          seen[$1 SUBSEP $3]++ || ++rows > 256 { bad=1; exit }
        $1 == kind { print $2 "|" $3; ++selected }
        END { if (bad || !selected) exit 1 }
      ' "$native_inventory") || { installer_fatal 'invalid appearance compiler input inventory'; exit 1; }
      ;;
  esac
  native_calendar_rows=
  native_hierarchical_inventory=
  case "$native_kind" in
    calendar-coordinator|calendar-ui|calendar-popup|calendar-popup-control|calendar-network|calendar-calix|calendar-notifier|calendar-phone|calendar-sound|calendar-extension|calendar-provision|webapp-cli|webapp-manager|webapp-runtime)
      case "$native_kind" in
        webapp-cli|webapp-manager|webapp-runtime)
          native_inventory_label=web-apps
          native_inventory_member=$(installer_repo_file_value scripts/native/web-apps/build-inputs.tsv)
          native_hierarchical_inventory=webapp-build-inputs.tsv
          ;;
        *)
          native_inventory_label=calendar
          native_inventory_member=$(installer_repo_file_value scripts/native/calendar/build-inputs.tsv)
          native_hierarchical_inventory=calendar-build-inputs.tsv
          ;;
      esac
      [ "$INSTALLER_HOST_VARIANT" = desktop ] && [ -n "${BOOTSTRAP_PREPARED_SOURCE_ROOT:-}" ] ||
        { installer_fatal "$native_inventory_label candidates require a prepared desktop target"; exit 1; }
      native_inventory="$BOOTSTRAP_PREPARED_SOURCE_ROOT/$native_inventory_member"
      installer_apt_safe_path "$native_inventory" || exit 1
      [ -f "$native_inventory" ] && [ ! -L "$native_inventory" ] &&
        [ "$(wc -c <"$native_inventory")" -le 32768 ] ||
        { installer_fatal "unsafe $native_inventory_label compiler input inventory"; exit 1; }
      case "$(installer_metadata_value "$native_inventory" uid_gid_mode_links)" in
        0:0:600:1|0:0:644:1) ;;
        *) installer_fatal "unsafe $native_inventory_label compiler inventory metadata"; exit 1 ;;
      esac
      native_calendar_rows=$(LC_ALL=C awk -F '\t' -v kind="$native_kind" -v entry="$native_source" '
        NF != 3 ||
          (kind ~ /^webapp-/ && ($1 !~ /^webapp-(cli|manager|runtime)$/ || $3 !~ /^(web-apps|application|session)\/[a-z][a-z0-9_]*\.(nim|c|h)$/)) ||
          (kind !~ /^webapp-/ && ($1 !~ /^calendar-(coordinator|ui|popup|popup-control|network|calix|notifier|phone|sound|extension|provision)$/ ||
            $3 !~ /^(calendar|core|session|labwc-appearance)\/[a-z][a-z0-9_]*\.(nim|c|h)$/)) ||
          $2 != "scripts/native/" $3 || seen[$1 SUBSEP $3]++ || ++rows > 256 { bad=1; exit }
        $1 == kind { print $2 "|" $3; ++selected; if ($2 == entry) ++entry_found }
        END { if (bad || !selected || entry_found != 1) exit 1 }
      ' "$native_inventory") || { installer_fatal "invalid $native_inventory_label compiler input inventory"; exit 1; }
      ;;
  esac
  # Closed per-owner native hardware imports. Hardware configuration is
  # installer-only; runtime ELF owners are published before unit enablement.
  native_hardware_modules=
  case "$native_kind" in
    hardware-config) native_hardware_modules='selection transaction state_store capability profile_policy installer_policy installer_plan' ;;
    hardware-broker) native_hardware_modules='selection transaction state_store broker_protocol broker_owner broker_loop local_socket child_runner root_guard system_state' ;;
    hardware-worker) native_hardware_modules='root_guard state_store transaction selection worker capability profile_policy intel_backend nvidia_backend nvidia_smi child_runner nvidia_policy system_state sha256_identity' ;;
    hardware-policy) native_hardware_modules='root_guard state_store transaction selection policy_owner system_state' ;;
    hardware-nvidia) native_hardware_modules='root_guard state_store transaction selection child_runner nvidia_policy sha256_identity' ;;
    hardware-client) native_hardware_modules='selection transaction state_store broker_protocol local_socket client_report client_menu desktop_picker_runtime' ;;
  esac
  native_parent="$TARGET_ROOT$DIR_TMP"
  installer_apt_safe_path "$native_parent" || exit 1
  native_host=$(umask 077; mktemp -d "$native_parent/installer-native-helper.XXXXXX") || exit $?
  native_stage="${native_host#"$TARGET_ROOT"}"
  native_log_dir=
  native_worker_uncertain=false
  native_cleanup() {
    native_status=$?
    trap - 0
    if [ "$native_worker_uncertain" = true ]; then
      # A timeout, signal or failed supervisor cannot certify that every
      # compiler descendant has stopped. Retain the private workspace and
      # diagnostic relay; do not remove files beneath a possibly live worker.
      installer_warn "native compiler outcome uncertain; retained workspace $native_host (logs: $native_log_dir)" || :
      [ "$native_status" -ne 0 ] || native_status=76
      exit "$native_status"
    fi
    # Never clean a path on a replaced/unmounted target. Retain the workspace
    # if its owning mount can no longer be proved.
    installer_target_context_init || exit 76
    rm -rf -- "$native_host" || native_status=1
    if [ -n "$native_log_dir" ]; then
      rm -rf -- "$native_log_dir" || native_status=1
    fi
    installer_target_ownership_forget "$native_stage/build.py" || native_status=1
    if [ -n "$native_calendar_rows" ]; then
      installer_target_ownership_forget "$native_stage/$native_hierarchical_inventory" || native_status=1
      while IFS='|' read -r native_dependency native_leaf; do
        [ -n "$native_dependency" ] && [ -n "$native_leaf" ] || { native_status=1; continue; }
        installer_target_ownership_forget "$native_stage/$native_leaf" || native_status=1
      done <<EOF
$native_calendar_rows
EOF
    else
      installer_target_ownership_forget "$native_stage/source.nim" || native_status=1
    fi
    if [ -n "$native_appearance_rows" ]; then
      installer_target_ownership_forget "$native_stage/appearance-build-inputs.tsv" || native_status=1
      while IFS='|' read -r native_dependency native_leaf; do
        [ -n "$native_dependency" ] && [ -n "$native_leaf" ] || { native_status=1; continue; }
        installer_target_ownership_forget "$native_stage/$native_leaf" || native_status=1
      done <<EOF
$native_appearance_rows
EOF
    fi
    if [ -n "$native_help_rows" ]; then
      installer_target_ownership_forget "$native_stage/help-build-inputs.tsv" || native_status=1
      while IFS='|' read -r native_dependency native_leaf; do
        [ -n "$native_dependency" ] && [ -n "$native_leaf" ] || { native_status=1; continue; }
        installer_target_ownership_forget "$native_stage/$native_leaf" || native_status=1
      done <<EOF
$native_help_rows
EOF
    fi
    for native_module in $native_hardware_modules; do
      installer_target_ownership_forget "$native_stage/$native_module.nim" || native_status=1
    done
    if [ -n "$native_reference" ]; then
      installer_target_ownership_forget "$native_stage/reference.py" || native_status=1
    fi
    if [ "$native_kind" = tomat-hook ]; then
      for native_module in tomat_hook_toml.cpp child_runner.nim native_serialization.nim; do
        installer_target_ownership_forget "$native_stage/$native_module" || native_status=1
      done
    fi
    if [ "$native_kind" = tomat-config ]; then
      for native_module in tomat_config_eval.c tomat_config_eval.h; do
        installer_target_ownership_forget "$native_stage/$native_module" || native_status=1
      done
    fi
    if [ "$native_kind" = tomat-overlay ]; then
      for native_module in child_runner.nim native_serialization.nim; do
        installer_target_ownership_forget "$native_stage/$native_module" || native_status=1
      done
    fi
    if [ "$native_kind" = tomat-surface ]; then
      for native_module in tomat_surface_gtk4.c tomat_surface_gtk4.h; do
        installer_target_ownership_forget "$native_stage/$native_module" || native_status=1
      done
    fi
    case "$native_kind" in
      waybar|waybar-status) installer_target_ownership_forget "$native_stage/status-contract.json" || native_status=1 ;;
    esac
    if [ "$native_kind" = waybar ]; then
      installer_target_ownership_forget "$native_stage/menu-validation.py" || native_status=1
    fi
    case "$native_kind" in
      main-ui|fuzzel-frontend|waybar-state-writer|power-profile-menu|management-menu|maintenance-menu|ai-menu|digital-assets-menu|firewall-menu|network-scan-menu|bluetooth-menu|podman-menu|adb-menu|waybar-popup|remote-desktop-menu|network-control-menu|users-groups-menu|desktop-session|terminal|brightness|output-engine)
        installer_target_ownership_forget "$native_stage/desktop_picker_runtime.nim" || native_status=1
        ;;
    esac
    if [ "$native_kind" = payload-gate ]; then
      for native_module in native_session_account.nim native_serialization.nim native_document_portal.nim native_dbus_proxy.nim native_dbus_lifecycle.nim native_app_preferences.nim managed_network_workload_ipc.nim managed_network_transport.nim native_seqpacket.nim; do
        installer_target_ownership_forget "$native_stage/$native_module" || native_status=1
      done
    fi
    if [ "$native_kind" = sandbox-supervisor ] || [ "$native_kind" = torrent-launcher ] || [ "$native_kind" = configured-supervisor ]; then
      for native_module in native_supervisor.nim native_sandbox_process.nim native_child_process.nim native_deadlines.nim native_serialization.nim native_trusted_paths.nim native_veth_policy.nim native_dbus_proxy.nim native_dbus_lifecycle.nim native_session_account.nim native_resolver.nim; do
        installer_target_ownership_forget "$native_stage/$native_module" || native_status=1
      done
    fi
    if [ "$native_kind" = torrent-launcher ]; then
      installer_target_ownership_forget "$native_stage/native_torrent_session.nim" || native_status=1
    fi
    if [ "$native_kind" = sandbox-supervisor ] || [ "$native_kind" = torrent-launcher ]; then
      for native_module in native_persistent_resources.nim native_document_portal.nim bounded_json.nim sha256_identity.nim native_app_preferences.nim native_app_preferences_eval.c native_gpu_selection.nim native_diagnostic_records.nim native_seqpacket.nim managed_network_workload_ipc.nim managed_network_transport.nim; do
        installer_target_ownership_forget "$native_stage/$native_module" || native_status=1
      done
    fi
    if [ "$native_kind" = payload-gate ] || [ "$native_kind" = sandbox-supervisor ] || [ "$native_kind" = torrent-launcher ] || [ "$native_kind" = configured-supervisor ]; then
      for native_module in native_descriptors.nim native_process.nim native_app_capabilities.nim native_app_plan.nim native_help_contract.nim native_sandbox_admission.nim native_sandbox_command.nim application_policy_compiler.py application_profiles.lua application_policy.json native_ozone.nim native_chromium_adapter.nim native_electron_adapter.nim native_family_arguments.nim; do
        installer_target_ownership_forget "$native_stage/$native_module" || native_status=1
      done
    fi
    if [ "$native_kind" = configured-supervisor ]; then
      for native_module in native_configured_scope.nim native_environment.nim native_app_preferences.nim native_app_preferences_eval.c native_seqpacket.nim managed_network_workload_ipc.nim managed_network_transport.nim managed_network_catalog.nim managed_network_eval.c; do
        installer_target_ownership_forget "$native_stage/$native_module" || native_status=1
      done
    fi
    if [ "$native_kind" = session-discover ]; then
      for native_module in native_resolver.nim native_descriptors.nim native_veth_policy.nim native_serialization.nim native_session_account.nim native_session_discovery.nim native_app_preferences.nim native_app_preferences_eval.c native_trusted_paths.nim native_app_capabilities.nim native_app_plan.nim application_policy_compiler.py application_profiles.lua application_policy.json; do
        installer_target_ownership_forget "$native_stage/$native_module" || native_status=1
      done
    fi
    if [ "$native_kind" = app-launcher ]; then
      for native_module in native_generic_prepare.nim native_named_prepare.nim native_descriptors.nim native_credential_gate.nim native_child_process.nim native_deadlines.nim native_sandbox_process.nim native_dbus_proxy.nim native_dbus_lifecycle.nim; do
        installer_target_ownership_forget "$native_stage/$native_module" || native_status=1
      done
      if installer_webapp_target_enabled; then
        installer_target_ownership_forget "$native_stage/native_webapp_prepare.nim" || native_status=1
      fi
    fi
    if { [ "$native_kind" = session-dispatch ] || [ "$native_kind" = app-launcher ]; } && installer_webapp_target_enabled; then
      for native_module in native_webapp_identity.nim native_webapp_identity_glib.c native_webapp_literal.nim native_webapp_preferences.nim native_webapp_registry.nim native_webapp_registry_fs.c native_webapp_control_ipc.nim; do
        installer_target_ownership_forget "$native_stage/$native_module" || native_status=1
      done
    fi
    if [ "$native_kind" = sandbox-supervisor ] && installer_webapp_target_enabled; then
      for native_module in native_webapp_identity.nim native_webapp_identity_glib.c native_webapp_literal.nim native_webapp_preferences.nim native_webapp_registry.nim native_webapp_registry_fs.c native_webapp_runtime_policy.nim native_webapp_control_ipc.nim native_webapp_supervisor.nim; do
        installer_target_ownership_forget "$native_stage/$native_module" || native_status=1
      done
    fi
    if [ "$native_kind" = session-dispatch ] || [ "$native_kind" = app-launcher ]; then
      for native_module in native_veth_policy.nim native_session_dispatch.nim native_diagnostic_records.nim native_generic_arguments.nim native_session_account.nim native_session_discovery.nim native_app_preferences.nim native_app_preferences_eval.c native_gpu_selection.nim native_help_contract.nim native_serialization.nim native_trusted_paths.nim native_process.nim native_app_capabilities.nim native_app_plan.nim application_policy_compiler.py application_profiles.lua application_policy.json; do
        installer_target_ownership_forget "$native_stage/$native_module" || native_status=1
      done
    fi
    if [ "$native_kind" = payload-gate ] || [ "$native_kind" = sandbox-supervisor ] || [ "$native_kind" = torrent-launcher ] || [ "$native_kind" = configured-supervisor ]; then
      installer_target_ownership_forget "$native_stage/native_private_display.nim" || native_status=1
    fi
    if [ "$native_kind" = payload-gate ]; then
      for native_module in native_sandbox_process.nim native_child_process.nim native_deadlines.nim native_trusted_paths.nim; do
        installer_target_ownership_forget "$native_stage/$native_module" || native_status=1
      done
    fi
    if [ "$native_kind" = private-xwayland ]; then
      for native_module in native_process.nim native_private_display.nim native_sandbox_process.nim native_child_process.nim native_deadlines.nim; do
        installer_target_ownership_forget "$native_stage/$native_module" || native_status=1
      done
    fi
    case "$native_kind" in
      archive-manager|download-manager)
        for native_module in transfer_common.nim transfer_guard.c; do
          installer_target_ownership_forget "$native_stage/$native_module" || native_status=1
        done
        if [ "$native_kind" = archive-manager ]; then
          for native_module in archive_formats.nim archive_mozlz4.c; do
            installer_target_ownership_forget "$native_stage/$native_module" || native_status=1
          done
        elif [ "$native_kind" = download-manager ]; then
          for native_module in download_policy.c download_policy.lua; do
            installer_target_ownership_forget "$native_stage/$native_module" || native_status=1
          done
        fi
        ;;
    esac
    if [ "$native_kind" = torrent-storage ]; then
      for native_module in native_session_account.nim native_trusted_paths.nim; do
        installer_target_ownership_forget "$native_stage/$native_module" || native_status=1
      done
    fi
    if [ "$native_kind" = configured-payload ]; then
      for native_module in native_environment.nim native_process.nim native_descriptors.nim; do
        installer_target_ownership_forget "$native_stage/$native_module" || native_status=1
      done
    fi
    if [ "$native_kind" = dbus-proxy-start ]; then
      for native_module in native_dbus_proxy.nim native_descriptors.nim native_process.nim native_trusted_paths.nim; do
        installer_target_ownership_forget "$native_stage/$native_module" || native_status=1
      done
    fi
    if [ "$native_kind" = credential-gate ]; then
      for native_module in native_child_process.nim native_deadlines.nim native_trusted_paths.nim native_credential_gate.nim; do
        installer_target_ownership_forget "$native_stage/$native_module" || native_status=1
      done
    fi
    if [ "$native_kind" = firewall-menu ] || [ "$native_kind" = firewall-root ]; then
      installer_target_ownership_forget "$native_stage/native_firewall_policy.nim" || native_status=1
    fi
    if [ "$native_kind" = firewall-root ]; then
      for native_module in native_serialization.nim child_runner.nim native_child_process.nim native_deadlines.nim; do
        installer_target_ownership_forget "$native_stage/$native_module" || native_status=1
      done
    fi
    if [ "$native_kind" = network-sharing-identity ]; then
      for native_module in native_serialization.nim child_runner.nim; do
        installer_target_ownership_forget "$native_stage/$native_module" || native_status=1
      done
    fi
    if [ "$native_kind" = network-sharing-control ]; then
      for native_module in native_serialization.nim native_trusted_paths.nim native_process.nim; do
        installer_target_ownership_forget "$native_stage/$native_module" || native_status=1
      done
    fi
    if [ "$native_kind" = managed-network-validate ]; then
      for native_module in native_trusted_paths.nim native_app_capabilities.nim native_app_preferences.nim native_app_preferences_eval.c native_serialization.nim managed_network_catalog.nim managed_network_eval.c managed_network_transport.nim managed_network_firewall.nim managed_network_proxy.nim managed_network_veth_tuning.nim managed_network_dns.nim managed_network_generation.nim sha256_identity.nim; do
        installer_target_ownership_forget "$native_stage/$native_module" || native_status=1
      done
    fi
    if [ "$native_kind" = managed-network-ctl ] || [ "$native_kind" = managed-veth-broker ]; then
      for native_module in native_trusted_paths.nim native_app_capabilities.nim native_app_preferences.nim native_app_preferences_eval.c native_serialization.nim managed_network_catalog.nim managed_network_eval.c native_veth_policy.nim sha256_identity.nim native_deadlines.nim; do
        installer_target_ownership_forget "$native_stage/$native_module" || native_status=1
      done
    fi
    if [ "$native_kind" = managed-network-ctl ]; then
      for native_module in managed_network_transport.nim managed_network_firewall.nim managed_network_proxy.nim managed_network_veth_tuning.nim managed_network_dns.nim managed_network_generation.nim managed_network_admin.nim; do
        installer_target_ownership_forget "$native_stage/$native_module" || native_status=1
      done
    fi
    if [ "$native_kind" = managed-veth-broker ]; then
      for native_module in native_sandbox_process.nim managed_network_transport.nim managed_network_veth_tuning.nim managed_network_firewall.nim managed_network_proxy.nim managed_network_dns.nim managed_network_generation.nim managed_network_bpf.nim managed_network_bpf_loader.c managed_network_bpf_abi.h managed_network_kernel_abi.h managed_network_cgroup.bpf.c managed_network_service_owner.nim managed_network_proxy_owner.nim managed_network_dns_nft.nim managed_network_resolved.nim managed_network_dns_owner.nim managed_network_activation.nim managed_network_bootstrap.nim managed_network_admin.nim managed_network_workload_ipc.nim native_session_account.nim native_seqpacket.nim; do
        installer_target_ownership_forget "$native_stage/$native_module" || native_status=1
      done
    fi
    if [ "$native_kind" = network-sharing-report ]; then
      for native_module in native_serialization.nim native_trusted_paths.nim; do
        installer_target_ownership_forget "$native_stage/$native_module" || native_status=1
      done
    fi
    if [ "$native_kind" = filen-supervisor ]; then
      for native_module in native_filen_bootstrap.nim native_serialization.nim; do
        installer_target_ownership_forget "$native_stage/$native_module" || native_status=1
      done
    fi
    if [ "$native_kind" = gpu-select ]; then
      for native_module in native_gpu_selection.nim native_serialization.nim native_trusted_paths.nim native_generic_arguments.nim; do
        installer_target_ownership_forget "$native_stage/$native_module" || native_status=1
      done
    fi
    if [ "$native_kind" = payload-gate ]; then
      installer_target_ownership_forget "$native_stage/native_app_preferences_eval.c" || native_status=1
    fi
    if [ "$native_kind" = payload-gate ] || [ "$native_kind" = sandbox-supervisor ] || [ "$native_kind" = torrent-launcher ]; then
      installer_target_ownership_forget "$native_stage/managed_network_eval.c" || native_status=1
      installer_target_ownership_forget "$native_stage/managed_network_catalog.nim" || native_status=1
    fi
    if [ "$native_kind" = managed-lease ]; then
      installer_target_ownership_forget "$native_stage/native_descriptors.nim" || native_status=1
      installer_target_ownership_forget "$native_stage/native_resolver.nim" || native_status=1
    fi
    if [ "$native_kind" = podman-acquire ] || [ "$native_kind" = managed-lease ]; then
      for native_module in native_serialization.nim native_deadlines.nim native_trusted_paths.nim native_seqpacket.nim managed_network_workload_ipc.nim managed_network_transport.nim managed_network_catalog.nim managed_network_eval.c native_session_account.nim; do
        installer_target_ownership_forget "$native_stage/$native_module" || native_status=1
      done
    fi
    if [ "$native_kind" = output-engine ]; then
      for native_module in output_wayland.nim output_transaction.nim output_topology.nim output_state.nim output_workspace.nim labwc_output_monitor.nim; do
        installer_target_ownership_forget "$native_stage/$native_module" || native_status=1
      done
    fi
    if [ "$native_kind" = ai-model-info ] || [ "$native_kind" = ai-coordinate ] || [ "$native_kind" = ai-llama-server ]; then
      installer_target_ownership_forget "$native_stage/ai_gguf.nim" || native_status=1
    fi
    if [ "$native_kind" = whisper-cli ] || [ "$native_kind" = ai-llama-server ] || [ "$native_kind" = llama-launcher ] || [ "$native_kind" = whisper-record-server ] || [ "$native_kind" = whisper-record-transcribe ]; then
      for native_module in ai_runtime_config.nim native_trusted_paths.nim native_process.nim; do
        installer_target_ownership_forget "$native_stage/$native_module" || native_status=1
      done
    fi
    if [ "$native_kind" = ai-llama-server ]; then
      for native_module in bounded_json.nim native_session_account.nim ai_copilot_state.nim; do
        installer_target_ownership_forget "$native_stage/$native_module" || native_status=1
      done
    fi
    if [ "$native_kind" = whisper-record-server ] || [ "$native_kind" = whisper-record-timed ] || [ "$native_kind" = whisper-record-transcribe ] || [ "$native_kind" = whisper-record-toggle ] || [ "$native_kind" = microphone-privacy ]; then
      installer_target_ownership_forget "$native_stage/child_runner.nim" || native_status=1
    fi
    if [ "$native_kind" = ai-action ]; then
      for native_module in ai_copilot_state.nim ai_model_catalog.nim ai_model_store.nim ai_action_contract.nim ai_runtime_config.nim bounded_json.nim native_session_account.nim native_trusted_paths.nim native_process.nim whisper_state.nim desktop_picker_runtime.nim; do
        installer_target_ownership_forget "$native_stage/$native_module" || native_status=1
      done
    fi
    if [ "$native_kind" = ai-model-install-root ]; then
      for native_module in ai_model_catalog.nim bounded_json.nim native_trusted_paths.nim child_runner.nim; do
        installer_target_ownership_forget "$native_stage/$native_module" || native_status=1
      done
    fi
    if [ "$native_kind" = whisper-record-toggle ]; then
      installer_target_ownership_forget "$native_stage/native_process.nim" || native_status=1
    fi
    if [ "$native_kind" = microphone-privacy ]; then
      installer_target_ownership_forget "$native_stage/whisper_speakers.nim" || native_status=1
    fi
    if [ "$native_kind" = whisper-record-transcribe ]; then
      installer_target_ownership_forget "$native_stage/whisper_artifacts.nim" || native_status=1
    fi
    if [ "$native_kind" = whisper-record-timed ] || [ "$native_kind" = whisper-record-toggle ] || [ "$native_kind" = microphone-privacy ]; then
      installer_target_ownership_forget "$native_stage/native_trusted_paths.nim" || native_status=1
    fi
    if [ "$native_kind" = whisper-record-timed ] || [ "$native_kind" = whisper-record-transcribe ] || [ "$native_kind" = whisper-record-toggle ] || [ "$native_kind" = microphone-privacy ]; then
      for native_module in whisper_state.nim whisper_audio.nim bounded_json.nim native_session_account.nim; do
        installer_target_ownership_forget "$native_stage/$native_module" || native_status=1
      done
    fi
    if [ "$native_kind" = ai-coordinate ]; then
      for native_module in ai_coord_state.nim bounded_json.nim child_runner.nim native_process.nim; do
        installer_target_ownership_forget "$native_stage/$native_module" || native_status=1
      done
    fi
    if [ "$native_kind" = zram-storage ] || [ "$native_kind" = zram-device-setup ] || [ "$native_kind" = zram-controller ] || [ "$native_kind" = zram-writeback ]; then
      installer_target_ownership_forget "$native_stage/zram_config.nim" || native_status=1
    fi
    if [ "$native_kind" = zram-device-setup ]; then
      installer_target_ownership_forget "$native_stage/zram_setup.nim" || native_status=1
    fi
    if [ "$native_kind" = zram-controller ] || [ "$native_kind" = zram-writeback ]; then
      installer_target_ownership_forget "$native_stage/zram_core.nim" || native_status=1
      installer_target_ownership_forget "$native_stage/zram_maintenance.nim" || native_status=1
      installer_target_ownership_forget "$native_stage/zram_owner.nim" || native_status=1
    fi
    if [ "$native_kind" = zram-writeback ]; then
      installer_target_ownership_forget "$native_stage/zram_client.nim" || native_status=1
    fi
    if [ "$native_kind" = debug-session ]; then
      for native_module in native_session_account.nim native_sandbox_process.nim native_child_process.nim native_deadlines.nim sha256_identity.nim bounded_json.nim; do
        installer_target_ownership_forget "$native_stage/$native_module" || native_status=1
      done
    fi
    if [ "$native_kind" = main-ui ]; then
      installer_target_ownership_forget "$native_stage/main_menu_contract.nim" || native_status=1
    fi
    if [ "$native_kind" = fuzzel-frontend ]; then
      installer_target_ownership_forget "$native_stage/fuzzel_frontend.nim" || native_status=1
      installer_target_ownership_forget "$native_stage/fuzzel-data.py" || native_status=1
    fi
    exit "$native_status"
  }
  trap native_cleanup 0
  trap 'exit 129' HUP; trap 'exit 130' INT; trap 'exit 143' TERM
  installer_asset_batch_begin native-helper || exit $?
  installer_asset_batch_add plain scripts/native/build-waybar-run.py "$native_stage/build.py" 0600 || exit $?
  if [ -n "$native_calendar_rows" ]; then
    installer_asset_batch_add plain "$native_inventory_member" "$native_stage/$native_hierarchical_inventory" 0600 || exit $?
    while IFS='|' read -r native_dependency native_leaf; do
      installer_asset_batch_add plain "$native_dependency" "$native_stage/$native_leaf" 0600 || exit $?
    done <<EOF
$native_calendar_rows
EOF
  else
    installer_asset_batch_add plain "$native_source" "$native_stage/source.nim" 0600 || exit $?
  fi
  if [ "$native_kind" = tomat-hook ]; then
    installer_asset_batch_add plain scripts/native/tomat_hook_toml.cpp "$native_stage/tomat_hook_toml.cpp" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/hardware/child_runner.nim "$native_stage/child_runner.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/core/serialization.nim "$native_stage/native_serialization.nim" 0600 || exit $?
  fi
  if [ "$native_kind" = tomat-config ]; then
    installer_asset_batch_add plain scripts/native/tomat_config_eval.c "$native_stage/tomat_config_eval.c" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/tomat_config_eval.h "$native_stage/tomat_config_eval.h" 0600 || exit $?
  fi
  if [ "$native_kind" = tomat-overlay ]; then
    installer_asset_batch_add plain scripts/native/hardware/child_runner.nim "$native_stage/child_runner.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/core/serialization.nim "$native_stage/native_serialization.nim" 0600 || exit $?
  fi
  if [ "$native_kind" = tomat-surface ]; then
    installer_asset_batch_add plain scripts/native/tomat_surface_gtk4.c "$native_stage/tomat_surface_gtk4.c" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/tomat_surface_gtk4.h "$native_stage/tomat_surface_gtk4.h" 0600 || exit $?
  fi
  if [ -n "$native_appearance_rows" ]; then
    installer_asset_batch_add plain "$native_inventory_member" "$native_stage/appearance-build-inputs.tsv" 0600 || exit $?
    while IFS='|' read -r native_dependency native_leaf; do
      installer_asset_batch_add plain "$native_dependency" "$native_stage/$native_leaf" 0600 || exit $?
    done <<EOF
$native_appearance_rows
EOF
  fi
  if [ -n "$native_help_rows" ]; then
    installer_asset_batch_add plain "$native_inventory_member" "$native_stage/help-build-inputs.tsv" 0600 || exit $?
    while IFS='|' read -r native_dependency native_leaf; do
      installer_asset_batch_add plain "$native_dependency" "$native_stage/$native_leaf" 0600 || exit $?
    done <<EOF
$native_help_rows
EOF
  fi
  for native_module in $native_hardware_modules; do
    case "$native_module" in
      sha256_identity) native_dependency=scripts/native/labwc-appearance/sha256_identity.nim ;;
      desktop_picker_runtime) native_dependency=scripts/native/desktop-picker-runtime.nim ;;
      *) native_dependency=scripts/native/hardware/$native_module.nim ;;
    esac
    installer_asset_batch_add plain "$native_dependency" "$native_stage/$native_module.nim" 0600 || exit $?
  done
  # Compiler-only reference definitions are never installed at runtime paths.
  # Preserve an existing authenticated native ELF until its replacement is
  # fully built and admitted by the same atomic publication owner.
  if [ -n "$native_reference" ]; then
    installer_asset_batch_add plain "$native_reference" "$native_stage/reference.py" 0600 || exit $?
  fi
  case "$native_kind" in
    waybar|waybar-status)
      installer_asset_batch_add plain scripts/native/waybar-status-contract.json "$native_stage/status-contract.json" 0600 || exit $?
      ;;
  esac
  if [ "$native_kind" = waybar ]; then
    installer_asset_batch_add plain scripts/desktop/waybar-menus.py "$native_stage/menu-validation.py" 0600 || exit $?
  fi
  case "$native_kind" in
    main-ui|fuzzel-frontend|waybar-state-writer|power-profile-menu|management-menu|maintenance-menu|ai-menu|digital-assets-menu|firewall-menu|network-scan-menu|bluetooth-menu|podman-menu|adb-menu|waybar-popup|remote-desktop-menu|network-control-menu|users-groups-menu|desktop-session|terminal|brightness|output-engine)
      installer_asset_batch_add plain scripts/native/desktop-picker-runtime.nim "$native_stage/desktop_picker_runtime.nim" 0600 || exit $?
      ;;
  esac
  if [ "$native_kind" = payload-gate ]; then
    installer_asset_batch_add plain scripts/native/application/preferences.nim "$native_stage/native_app_preferences.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/session/account.nim "$native_stage/native_session_account.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/core/serialization.nim "$native_stage/native_serialization.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/networking/managed_network_workload_ipc.nim "$native_stage/managed_network_workload_ipc.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/networking/managed_network_transport.nim "$native_stage/managed_network_transport.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/ipc/seqpacket.nim "$native_stage/native_seqpacket.nim" 0600 || exit $?
  fi
  if [ "$native_kind" = payload-gate ] || [ "$native_kind" = sandbox-supervisor ] || [ "$native_kind" = torrent-launcher ]; then
    installer_asset_batch_add plain scripts/native/application/document_portal.nim "$native_stage/native_document_portal.nim" 0600 || exit $?
  fi
  if [ "$native_kind" = sandbox-supervisor ] || [ "$native_kind" = torrent-launcher ] || [ "$native_kind" = configured-supervisor ]; then
    installer_asset_batch_add plain scripts/native/application/supervisor.nim "$native_stage/native_supervisor.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/session/account.nim "$native_stage/native_session_account.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/networking/resolver.nim "$native_stage/native_resolver.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/ipc/dbus_proxy.nim "$native_stage/native_dbus_proxy.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/ipc/dbus_lifecycle.nim "$native_stage/native_dbus_lifecycle.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/core/sandbox_process.nim "$native_stage/native_sandbox_process.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/core/child_process.nim "$native_stage/native_child_process.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/core/deadlines.nim "$native_stage/native_deadlines.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/core/serialization.nim "$native_stage/native_serialization.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/security/trusted_paths.nim "$native_stage/native_trusted_paths.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/networking/policy.nim "$native_stage/native_veth_policy.nim" 0600 || exit $?
  fi
  if [ "$native_kind" = torrent-launcher ]; then
    installer_asset_batch_add plain scripts/native/application/torrent_session.nim "$native_stage/native_torrent_session.nim" 0600 || exit $?
  fi
  if [ "$native_kind" = sandbox-supervisor ] || [ "$native_kind" = torrent-launcher ]; then
    installer_asset_batch_add plain scripts/native/application/persistent_resources.nim "$native_stage/native_persistent_resources.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/hardware/gpu_selection.nim "$native_stage/native_gpu_selection.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/core/diagnostic_records.nim "$native_stage/native_diagnostic_records.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/labwc-appearance/bounded_json.nim "$native_stage/bounded_json.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/labwc-appearance/sha256_identity.nim "$native_stage/sha256_identity.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/ipc/seqpacket.nim "$native_stage/native_seqpacket.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/networking/managed_network_workload_ipc.nim "$native_stage/managed_network_workload_ipc.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/networking/managed_network_transport.nim "$native_stage/managed_network_transport.nim" 0600 || exit $?
  fi
  if [ "$native_kind" = payload-gate ] || [ "$native_kind" = sandbox-supervisor ] || [ "$native_kind" = torrent-launcher ] || [ "$native_kind" = configured-supervisor ]; then
    installer_asset_batch_add plain scripts/native/core/descriptors.nim "$native_stage/native_descriptors.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/core/process.nim "$native_stage/native_process.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/application/capabilities.nim "$native_stage/native_app_capabilities.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/application/launch_plan.nim "$native_stage/native_app_plan.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/labwc-help/contract.nim "$native_stage/native_help_contract.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/application/sandbox_admission.nim "$native_stage/native_sandbox_admission.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/application/sandbox_command.nim "$native_stage/native_sandbox_command.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/application/policy_compiler.py "$native_stage/application_policy_compiler.py" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/application/profiles.lua "$native_stage/application_profiles.lua" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/application/policy.json "$native_stage/application_policy.json" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/adapters/ozone.nim "$native_stage/native_ozone.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/adapters/chromium.nim "$native_stage/native_chromium_adapter.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/adapters/electron.nim "$native_stage/native_electron_adapter.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/adapters/family_arguments.nim "$native_stage/native_family_arguments.nim" 0600 || exit $?
  fi
  if [ "$native_kind" = configured-supervisor ]; then
    installer_asset_batch_add plain scripts/native/application/preferences.nim "$native_stage/native_app_preferences.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/application/preferences_eval.c "$native_stage/native_app_preferences_eval.c" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/application/configured_scope.nim "$native_stage/native_configured_scope.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/core/environment.nim "$native_stage/native_environment.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/ipc/seqpacket.nim "$native_stage/native_seqpacket.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/networking/managed_network_workload_ipc.nim "$native_stage/managed_network_workload_ipc.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/networking/managed_network_transport.nim "$native_stage/managed_network_transport.nim" 0600 || exit $?
  fi
  if [ "$native_kind" = session-discover ] || [ "$native_kind" = session-dispatch ] || [ "$native_kind" = app-launcher ] || [ "$native_kind" = sandbox-supervisor ] || [ "$native_kind" = torrent-launcher ]; then
    installer_asset_batch_add plain scripts/native/application/preferences.nim "$native_stage/native_app_preferences.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/application/preferences_eval.c "$native_stage/native_app_preferences_eval.c" 0600 || exit $?
  fi
  if [ "$native_kind" = session-discover ]; then
    installer_asset_batch_add plain scripts/native/networking/resolver.nim "$native_stage/native_resolver.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/core/descriptors.nim "$native_stage/native_descriptors.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/networking/policy.nim "$native_stage/native_veth_policy.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/core/serialization.nim "$native_stage/native_serialization.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/security/trusted_paths.nim "$native_stage/native_trusted_paths.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/session/account.nim "$native_stage/native_session_account.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/session/discovery.nim "$native_stage/native_session_discovery.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/application/capabilities.nim "$native_stage/native_app_capabilities.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/application/launch_plan.nim "$native_stage/native_app_plan.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/application/policy_compiler.py "$native_stage/application_policy_compiler.py" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/application/profiles.lua "$native_stage/application_profiles.lua" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/application/policy.json "$native_stage/application_policy.json" 0600 || exit $?
  fi
  if [ "$native_kind" = app-launcher ] || [ "$native_kind" = payload-gate ]; then
    installer_asset_batch_add plain scripts/native/ipc/dbus_proxy.nim "$native_stage/native_dbus_proxy.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/ipc/dbus_lifecycle.nim "$native_stage/native_dbus_lifecycle.nim" 0600 || exit $?
  fi
  if [ "$native_kind" = app-launcher ]; then
    installer_asset_batch_add plain scripts/native/application/generic_prepare.nim "$native_stage/native_generic_prepare.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/application/named_prepare.nim "$native_stage/native_named_prepare.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/core/descriptors.nim "$native_stage/native_descriptors.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/core/sandbox_process.nim "$native_stage/native_sandbox_process.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/session/credential_gate.nim "$native_stage/native_credential_gate.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/core/child_process.nim "$native_stage/native_child_process.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/core/deadlines.nim "$native_stage/native_deadlines.nim" 0600 || exit $?
    if installer_webapp_target_enabled; then
      installer_asset_batch_add plain scripts/native/application/webapp_prepare.nim "$native_stage/native_webapp_prepare.nim" 0600 || exit $?
    fi
  fi
  if { [ "$native_kind" = session-dispatch ] || [ "$native_kind" = app-launcher ]; } && installer_webapp_target_enabled; then
    installer_asset_batch_add plain scripts/native/web-apps/identity.nim "$native_stage/native_webapp_identity.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/web-apps/identity_glib.c "$native_stage/native_webapp_identity_glib.c" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/web-apps/literal.nim "$native_stage/native_webapp_literal.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/web-apps/preferences.nim "$native_stage/native_webapp_preferences.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/web-apps/registry.nim "$native_stage/native_webapp_registry.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/web-apps/registry_fs.c "$native_stage/native_webapp_registry_fs.c" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/web-apps/control_ipc.nim "$native_stage/native_webapp_control_ipc.nim" 0600 || exit $?
  fi
  if [ "$native_kind" = sandbox-supervisor ] && installer_webapp_target_enabled; then
    installer_asset_batch_add plain scripts/native/web-apps/identity.nim "$native_stage/native_webapp_identity.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/web-apps/identity_glib.c "$native_stage/native_webapp_identity_glib.c" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/web-apps/literal.nim "$native_stage/native_webapp_literal.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/web-apps/preferences.nim "$native_stage/native_webapp_preferences.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/web-apps/registry.nim "$native_stage/native_webapp_registry.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/web-apps/registry_fs.c "$native_stage/native_webapp_registry_fs.c" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/web-apps/runtime_policy.nim "$native_stage/native_webapp_runtime_policy.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/web-apps/control_ipc.nim "$native_stage/native_webapp_control_ipc.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/application/webapp_supervisor.nim "$native_stage/native_webapp_supervisor.nim" 0600 || exit $?
  fi
  if [ "$native_kind" = session-dispatch ] || [ "$native_kind" = app-launcher ]; then
    installer_asset_batch_add plain scripts/native/networking/policy.nim "$native_stage/native_veth_policy.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/session/dispatch.nim "$native_stage/native_session_dispatch.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/adapters/generic.nim "$native_stage/native_generic_arguments.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/core/diagnostic_records.nim "$native_stage/native_diagnostic_records.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/labwc-help/contract.nim "$native_stage/native_help_contract.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/session/discovery.nim "$native_stage/native_session_discovery.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/hardware/gpu_selection.nim "$native_stage/native_gpu_selection.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/core/serialization.nim "$native_stage/native_serialization.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/security/trusted_paths.nim "$native_stage/native_trusted_paths.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/session/account.nim "$native_stage/native_session_account.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/core/process.nim "$native_stage/native_process.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/application/capabilities.nim "$native_stage/native_app_capabilities.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/application/launch_plan.nim "$native_stage/native_app_plan.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/application/policy_compiler.py "$native_stage/application_policy_compiler.py" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/application/profiles.lua "$native_stage/application_profiles.lua" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/application/policy.json "$native_stage/application_policy.json" 0600 || exit $?
  fi
  if [ "$native_kind" = payload-gate ] || [ "$native_kind" = sandbox-supervisor ] || [ "$native_kind" = torrent-launcher ] || [ "$native_kind" = configured-supervisor ]; then
    installer_asset_batch_add plain scripts/native/application/private_display.nim "$native_stage/native_private_display.nim" 0600 || exit $?
  fi
  if [ "$native_kind" = payload-gate ]; then
    installer_asset_batch_add plain scripts/native/core/sandbox_process.nim "$native_stage/native_sandbox_process.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/core/child_process.nim "$native_stage/native_child_process.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/core/deadlines.nim "$native_stage/native_deadlines.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/security/trusted_paths.nim "$native_stage/native_trusted_paths.nim" 0600 || exit $?
  fi
  if [ "$native_kind" = private-xwayland ]; then
    installer_asset_batch_add plain scripts/native/core/process.nim "$native_stage/native_process.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/application/private_display.nim "$native_stage/native_private_display.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/core/sandbox_process.nim "$native_stage/native_sandbox_process.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/core/child_process.nim "$native_stage/native_child_process.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/core/deadlines.nim "$native_stage/native_deadlines.nim" 0600 || exit $?
  fi
  case "$native_kind" in
    archive-manager|download-manager)
      for native_module in transfer_common.nim transfer_guard.c; do
        installer_asset_batch_add plain "scripts/native/transfer/$native_module" "$native_stage/$native_module" 0600 || exit $?
      done
      if [ "$native_kind" = archive-manager ]; then
        for native_module in archive_formats.nim archive_mozlz4.c; do
          installer_asset_batch_add plain "scripts/native/transfer/$native_module" "$native_stage/$native_module" 0600 || exit $?
        done
      elif [ "$native_kind" = download-manager ]; then
        for native_module in download_policy.c download_policy.lua; do
          installer_asset_batch_add plain "scripts/native/transfer/$native_module" "$native_stage/$native_module" 0600 || exit $?
        done
      fi
      ;;
  esac
  if [ "$native_kind" = torrent-storage ]; then
    installer_asset_batch_add plain scripts/native/session/account.nim "$native_stage/native_session_account.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/security/trusted_paths.nim "$native_stage/native_trusted_paths.nim" 0600 || exit $?
  fi
  if [ "$native_kind" = configured-payload ]; then
    installer_asset_batch_add plain scripts/native/core/environment.nim "$native_stage/native_environment.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/core/process.nim "$native_stage/native_process.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/core/descriptors.nim "$native_stage/native_descriptors.nim" 0600 || exit $?
  fi
  if [ "$native_kind" = dbus-proxy-start ]; then
    installer_asset_batch_add plain scripts/native/ipc/dbus_proxy.nim "$native_stage/native_dbus_proxy.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/core/descriptors.nim "$native_stage/native_descriptors.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/core/process.nim "$native_stage/native_process.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/security/trusted_paths.nim "$native_stage/native_trusted_paths.nim" 0600 || exit $?
  fi
  if [ "$native_kind" = credential-gate ]; then
    installer_asset_batch_add plain scripts/native/core/child_process.nim "$native_stage/native_child_process.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/core/deadlines.nim "$native_stage/native_deadlines.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/security/trusted_paths.nim "$native_stage/native_trusted_paths.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/session/credential_gate.nim "$native_stage/native_credential_gate.nim" 0600 || exit $?
  fi
  if [ "$native_kind" = firewall-menu ] || [ "$native_kind" = firewall-root ]; then
    installer_asset_batch_add plain scripts/native/networking/firewall_policy.nim "$native_stage/native_firewall_policy.nim" 0600 || exit $?
  fi
  if [ "$native_kind" = firewall-root ]; then
    installer_asset_batch_add plain scripts/native/core/serialization.nim "$native_stage/native_serialization.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/hardware/child_runner.nim "$native_stage/child_runner.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/core/child_process.nim "$native_stage/native_child_process.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/core/deadlines.nim "$native_stage/native_deadlines.nim" 0600 || exit $?
  fi
  if [ "$native_kind" = network-sharing-identity ]; then
    installer_asset_batch_add plain scripts/native/core/serialization.nim "$native_stage/native_serialization.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/hardware/child_runner.nim "$native_stage/child_runner.nim" 0600 || exit $?
  fi
  if [ "$native_kind" = network-sharing-control ]; then
    installer_asset_batch_add plain scripts/native/core/serialization.nim "$native_stage/native_serialization.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/security/trusted_paths.nim "$native_stage/native_trusted_paths.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/core/process.nim "$native_stage/native_process.nim" 0600 || exit $?
  fi
  if [ "$native_kind" = managed-network-validate ]; then
    installer_asset_batch_add plain scripts/native/security/trusted_paths.nim "$native_stage/native_trusted_paths.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/application/capabilities.nim "$native_stage/native_app_capabilities.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/application/preferences.nim "$native_stage/native_app_preferences.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/application/preferences_eval.c "$native_stage/native_app_preferences_eval.c" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/networking/managed_network_transport.nim "$native_stage/managed_network_transport.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/networking/managed_network_firewall.nim "$native_stage/managed_network_firewall.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/networking/managed_network_proxy.nim "$native_stage/managed_network_proxy.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/networking/managed_network_veth_tuning.nim "$native_stage/managed_network_veth_tuning.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/networking/managed_network_dns.nim "$native_stage/managed_network_dns.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/networking/managed_network_generation.nim "$native_stage/managed_network_generation.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/core/serialization.nim "$native_stage/native_serialization.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/networking/managed_network_catalog.nim "$native_stage/managed_network_catalog.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/networking/managed_network_eval.c "$native_stage/managed_network_eval.c" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/labwc-appearance/sha256_identity.nim "$native_stage/sha256_identity.nim" 0600 || exit $?
  fi
  if [ "$native_kind" = managed-network-ctl ] || [ "$native_kind" = managed-veth-broker ]; then
    installer_asset_batch_add plain scripts/native/security/trusted_paths.nim "$native_stage/native_trusted_paths.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/application/capabilities.nim "$native_stage/native_app_capabilities.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/application/preferences.nim "$native_stage/native_app_preferences.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/application/preferences_eval.c "$native_stage/native_app_preferences_eval.c" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/core/serialization.nim "$native_stage/native_serialization.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/networking/managed_network_catalog.nim "$native_stage/managed_network_catalog.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/networking/managed_network_eval.c "$native_stage/managed_network_eval.c" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/networking/policy.nim "$native_stage/native_veth_policy.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/labwc-appearance/sha256_identity.nim "$native_stage/sha256_identity.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/core/deadlines.nim "$native_stage/native_deadlines.nim" 0600 || exit $?
  fi
  if [ "$native_kind" = managed-network-ctl ]; then
    installer_asset_batch_add plain scripts/native/networking/managed_network_transport.nim "$native_stage/managed_network_transport.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/networking/managed_network_firewall.nim "$native_stage/managed_network_firewall.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/networking/managed_network_proxy.nim "$native_stage/managed_network_proxy.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/networking/managed_network_veth_tuning.nim "$native_stage/managed_network_veth_tuning.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/networking/managed_network_dns.nim "$native_stage/managed_network_dns.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/networking/managed_network_generation.nim "$native_stage/managed_network_generation.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/networking/managed_network_admin.nim "$native_stage/managed_network_admin.nim" 0600 || exit $?
  fi
  if [ "$native_kind" = managed-veth-broker ]; then
    installer_asset_batch_add plain scripts/native/networking/managed_network_bpf.nim "$native_stage/managed_network_bpf.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/networking/managed_network_bpf_loader.c "$native_stage/managed_network_bpf_loader.c" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/networking/managed_network_bpf_abi.h "$native_stage/managed_network_bpf_abi.h" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/networking/managed_network_kernel_abi.h "$native_stage/managed_network_kernel_abi.h" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/networking/managed_network_cgroup.bpf.c "$native_stage/managed_network_cgroup.bpf.c" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/networking/managed_network_service_owner.nim "$native_stage/managed_network_service_owner.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/networking/managed_network_proxy_owner.nim "$native_stage/managed_network_proxy_owner.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/networking/managed_network_dns_nft.nim "$native_stage/managed_network_dns_nft.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/networking/managed_network_resolved.nim "$native_stage/managed_network_resolved.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/networking/managed_network_dns_owner.nim "$native_stage/managed_network_dns_owner.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/networking/managed_network_bootstrap.nim "$native_stage/managed_network_bootstrap.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/networking/managed_network_workload_ipc.nim "$native_stage/managed_network_workload_ipc.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/session/account.nim "$native_stage/native_session_account.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/ipc/seqpacket.nim "$native_stage/native_seqpacket.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/networking/managed_network_activation.nim "$native_stage/managed_network_activation.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/networking/managed_network_admin.nim "$native_stage/managed_network_admin.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/networking/managed_network_proxy.nim "$native_stage/managed_network_proxy.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/networking/managed_network_dns.nim "$native_stage/managed_network_dns.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/networking/managed_network_generation.nim "$native_stage/managed_network_generation.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/networking/managed_network_transport.nim "$native_stage/managed_network_transport.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/networking/managed_network_veth_tuning.nim "$native_stage/managed_network_veth_tuning.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/networking/managed_network_firewall.nim "$native_stage/managed_network_firewall.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/core/sandbox_process.nim "$native_stage/native_sandbox_process.nim" 0600 || exit $?
  fi
  if [ "$native_kind" = network-sharing-report ]; then
    installer_asset_batch_add plain scripts/native/core/serialization.nim "$native_stage/native_serialization.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/security/trusted_paths.nim "$native_stage/native_trusted_paths.nim" 0600 || exit $?
  fi
  if [ "$native_kind" = filen-supervisor ]; then
    installer_asset_batch_add plain scripts/native/filen/bootstrap.nim "$native_stage/native_filen_bootstrap.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/core/serialization.nim "$native_stage/native_serialization.nim" 0600 || exit $?
  fi
  if [ "$native_kind" = gpu-select ]; then
    installer_asset_batch_add plain scripts/native/adapters/generic.nim "$native_stage/native_generic_arguments.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/hardware/gpu_selection.nim "$native_stage/native_gpu_selection.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/core/serialization.nim "$native_stage/native_serialization.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/security/trusted_paths.nim "$native_stage/native_trusted_paths.nim" 0600 || exit $?
  fi
  if [ "$native_kind" = payload-gate ]; then
    installer_asset_batch_add plain scripts/native/application/preferences_eval.c "$native_stage/native_app_preferences_eval.c" 0600 || exit $?
  fi
  if [ "$native_kind" = payload-gate ] || [ "$native_kind" = sandbox-supervisor ] || [ "$native_kind" = torrent-launcher ] || [ "$native_kind" = configured-supervisor ]; then
    installer_asset_batch_add plain scripts/native/networking/managed_network_eval.c "$native_stage/managed_network_eval.c" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/networking/managed_network_catalog.nim "$native_stage/managed_network_catalog.nim" 0600 || exit $?
  fi
  if [ "$native_kind" = managed-lease ]; then
    installer_asset_batch_add plain scripts/native/core/descriptors.nim "$native_stage/native_descriptors.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/networking/resolver.nim "$native_stage/native_resolver.nim" 0600 || exit $?
  fi
  if [ "$native_kind" = podman-acquire ] || [ "$native_kind" = managed-lease ]; then
    installer_asset_batch_add plain scripts/native/core/serialization.nim "$native_stage/native_serialization.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/core/deadlines.nim "$native_stage/native_deadlines.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/security/trusted_paths.nim "$native_stage/native_trusted_paths.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/ipc/seqpacket.nim "$native_stage/native_seqpacket.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/networking/managed_network_workload_ipc.nim "$native_stage/managed_network_workload_ipc.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/networking/managed_network_transport.nim "$native_stage/managed_network_transport.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/networking/managed_network_catalog.nim "$native_stage/managed_network_catalog.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/networking/managed_network_eval.c "$native_stage/managed_network_eval.c" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/session/account.nim "$native_stage/native_session_account.nim" 0600 || exit $?
  fi
  if [ "$native_kind" = output-engine ]; then
    installer_asset_batch_add plain scripts/native/output-wayland.nim "$native_stage/output_wayland.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/output-transaction.nim "$native_stage/output_transaction.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/output-topology.nim "$native_stage/output_topology.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/output-state.nim "$native_stage/output_state.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/output-workspace.nim "$native_stage/output_workspace.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/labwc-output-monitor.nim "$native_stage/labwc_output_monitor.nim" 0600 || exit $?
  fi
  if [ "$native_kind" = ai-model-info ] || [ "$native_kind" = ai-coordinate ] || [ "$native_kind" = ai-llama-server ]; then
    installer_asset_batch_add plain scripts/native/ai-gguf.nim "$native_stage/ai_gguf.nim" 0600 || exit $?
  fi
  if [ "$native_kind" = whisper-cli ] || [ "$native_kind" = ai-llama-server ] || [ "$native_kind" = llama-launcher ] || [ "$native_kind" = whisper-record-server ] || [ "$native_kind" = whisper-record-transcribe ]; then
    installer_asset_batch_add plain scripts/native/ai-runtime-config.nim "$native_stage/ai_runtime_config.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/security/trusted_paths.nim "$native_stage/native_trusted_paths.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/core/process.nim "$native_stage/native_process.nim" 0600 || exit $?
  fi
  if [ "$native_kind" = ai-llama-server ]; then
    installer_asset_batch_add plain scripts/native/ai-copilot-state.nim "$native_stage/ai_copilot_state.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/labwc-appearance/bounded_json.nim "$native_stage/bounded_json.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/session/account.nim "$native_stage/native_session_account.nim" 0600 || exit $?
  fi
  if [ "$native_kind" = whisper-record-server ] || [ "$native_kind" = whisper-record-timed ] || [ "$native_kind" = whisper-record-transcribe ] || [ "$native_kind" = whisper-record-toggle ] || [ "$native_kind" = microphone-privacy ]; then
    installer_asset_batch_add plain scripts/native/hardware/child_runner.nim "$native_stage/child_runner.nim" 0600 || exit $?
  fi
  if [ "$native_kind" = ai-action ]; then
    installer_asset_batch_add plain scripts/native/ai-copilot-state.nim "$native_stage/ai_copilot_state.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/ai-model-catalog.nim "$native_stage/ai_model_catalog.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/ai-model-store.nim "$native_stage/ai_model_store.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/ai-action-contract.nim "$native_stage/ai_action_contract.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/ai-runtime-config.nim "$native_stage/ai_runtime_config.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/labwc-appearance/bounded_json.nim "$native_stage/bounded_json.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/session/account.nim "$native_stage/native_session_account.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/security/trusted_paths.nim "$native_stage/native_trusted_paths.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/core/process.nim "$native_stage/native_process.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/whisper-state.nim "$native_stage/whisper_state.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/desktop-picker-runtime.nim "$native_stage/desktop_picker_runtime.nim" 0600 || exit $?
  fi
  if [ "$native_kind" = ai-model-install-root ]; then
    installer_asset_batch_add plain scripts/native/ai-model-catalog.nim "$native_stage/ai_model_catalog.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/labwc-appearance/bounded_json.nim "$native_stage/bounded_json.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/security/trusted_paths.nim "$native_stage/native_trusted_paths.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/hardware/child_runner.nim "$native_stage/child_runner.nim" 0600 || exit $?
  fi
  if [ "$native_kind" = whisper-record-toggle ]; then
    installer_asset_batch_add plain scripts/native/core/process.nim "$native_stage/native_process.nim" 0600 || exit $?
  fi
  if [ "$native_kind" = microphone-privacy ]; then
    installer_asset_batch_add plain scripts/native/whisper-speakers.nim "$native_stage/whisper_speakers.nim" 0600 || exit $?
  fi
  if [ "$native_kind" = whisper-record-transcribe ]; then
    installer_asset_batch_add plain scripts/native/whisper-artifacts.nim "$native_stage/whisper_artifacts.nim" 0600 || exit $?
  fi
  if [ "$native_kind" = whisper-record-timed ] || [ "$native_kind" = whisper-record-toggle ] || [ "$native_kind" = microphone-privacy ]; then
    installer_asset_batch_add plain scripts/native/security/trusted_paths.nim "$native_stage/native_trusted_paths.nim" 0600 || exit $?
  fi
  if [ "$native_kind" = whisper-record-timed ] || [ "$native_kind" = whisper-record-transcribe ] || [ "$native_kind" = whisper-record-toggle ] || [ "$native_kind" = microphone-privacy ]; then
    installer_asset_batch_add plain scripts/native/whisper-state.nim "$native_stage/whisper_state.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/whisper-audio.nim "$native_stage/whisper_audio.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/labwc-appearance/bounded_json.nim "$native_stage/bounded_json.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/session/account.nim "$native_stage/native_session_account.nim" 0600 || exit $?
  fi
  if [ "$native_kind" = ai-coordinate ]; then
    installer_asset_batch_add plain scripts/native/ai-coordination-state.nim "$native_stage/ai_coord_state.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/labwc-appearance/bounded_json.nim "$native_stage/bounded_json.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/hardware/child_runner.nim "$native_stage/child_runner.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/core/process.nim "$native_stage/native_process.nim" 0600 || exit $?
  fi
  if [ "$native_kind" = zram-storage ] || [ "$native_kind" = zram-device-setup ] || [ "$native_kind" = zram-controller ] || [ "$native_kind" = zram-writeback ]; then
    installer_asset_batch_add plain scripts/native/zram-config.nim "$native_stage/zram_config.nim" 0600 || exit $?
  fi
  if [ "$native_kind" = zram-device-setup ]; then
    installer_asset_batch_add plain scripts/native/zram-setup-owner.nim "$native_stage/zram_setup.nim" 0600 || exit $?
  fi
  if [ "$native_kind" = zram-controller ] || [ "$native_kind" = zram-writeback ]; then
    installer_asset_batch_add plain scripts/native/zram-native.nim "$native_stage/zram_core.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/zram-maintenance.nim "$native_stage/zram_maintenance.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/zram-controller-owner.nim "$native_stage/zram_owner.nim" 0600 || exit $?
  fi
  if [ "$native_kind" = zram-writeback ]; then
    installer_asset_batch_add plain scripts/native/zram-client.nim "$native_stage/zram_client.nim" 0600 || exit $?
  fi
  if [ "$native_kind" = debug-session ]; then
    installer_asset_batch_add plain scripts/native/session/account.nim "$native_stage/native_session_account.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/core/sandbox_process.nim "$native_stage/native_sandbox_process.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/core/child_process.nim "$native_stage/native_child_process.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/core/deadlines.nim "$native_stage/native_deadlines.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/labwc-appearance/sha256_identity.nim "$native_stage/sha256_identity.nim" 0600 || exit $?
    installer_asset_batch_add plain scripts/native/labwc-appearance/bounded_json.nim "$native_stage/bounded_json.nim" 0600 || exit $?
  fi
  if [ "$native_kind" = main-ui ]; then
    installer_asset_batch_add plain scripts/native/main_menu_contract.nim "$native_stage/main_menu_contract.nim" 0600 || exit $?
  fi
  if [ "$native_kind" = fuzzel-frontend ]; then
    installer_asset_batch_add plain scripts/native/fuzzel-frontend.nim "$native_stage/fuzzel_frontend.nim" 0600 || exit $?
    # Render the fixed option/icon contract only into the private compiler
    # workspace. It is parsed as data, never installed as an entrypoint.
    installer_asset_batch_add plain hooks/target/usr/local/bin/desktop/labwc-fuzzel.tmpl "$native_stage/fuzzel-data.py" 0600 || exit $?
  fi
  installer_asset_batch_flush || exit $?
  # A plain chroot need not mount procfs. Carry only the bounded installer
  # CPU and memory descriptions into this root-owned private compiler workspace.
  (umask 077; head -c 2097153 /proc/cpuinfo >"$native_host/cpuinfo") ||
    rm -f -- "$native_host/cpuinfo"
  (umask 077; head -c 65537 /proc/meminfo >"$native_host/meminfo") ||
    rm -f -- "$native_host/meminfo"
  if installer_webapp_target_enabled; then
    case "$native_kind" in
      managed-network-validate|managed-network-ctl|managed-veth-broker|app-launcher|session-discover|session-dispatch|sandbox-supervisor|payload-gate|waybar|waybar-status)
        (umask 077; printf '1\n' >"$native_host/webapp-enabled") || exit $?
        ;;
    esac
  fi
  # Resolve an external identity only when the validated cache and automatic
  # authority are available. Without external media, the compiler resolves
  # the local identity in its normal single invocation.
  native_cache_root=; native_key=; native_cache_dir=
  native_cache_slots=cache
  [ "$native_kind" != help-gtk ] || native_cache_slots='cache audit-cache'
  if [ "${EXTERNAL_CACHE_ARTIFACTS:-true}" = true ] &&
      native_cache_root=$(external_cache_mount_root) &&
      external_private_directory "$native_cache_root/artifacts"; then
    native_secret=$(external_cache_auth_key "$native_cache_root") || native_secret=
    native_prepare_status=skipped
    if [ -n "$native_secret" ] &&
        external_copy_secret "$native_secret" "$native_host/cache.secret" 65; then
      native_prepare_status=0
      native_worker_uncertain=true
      installer_run_bounded 60 chroot "$TARGET_ROOT" "$DIR_USR_BIN/env" -i \
        HOME="$native_stage" TMPDIR="$native_stage" PATH="$DIR_USR_BIN:$DIR_BIN" LC_ALL=C \
        "$DIR_USR_BIN/python3" -I -B "$native_stage/build.py" "$native_kind" "$native_output" prepare ||
        native_prepare_status=$?
      case "$native_prepare_status" in
        0|1|2|126|127) native_worker_uncertain=false ;;
      esac
      # The Python preparer handles optional fingerprint misses itself (zero
      # exit, no key). A nonzero result is a failed required input admission
      # or an interrupted/uncertain worker, never a cache miss to retry.
      if [ "$native_prepare_status" -ne 0 ]; then
        [ "$native_worker_uncertain" = true ] || installer_asset_batch_finish || exit $?
        installer_fatal_status "$native_prepare_status" "native input preparation failed ($native_kind, exit=$native_prepare_status)"
        exit "$native_prepare_status"
      fi
    fi
    if [ "$native_prepare_status" = 0 ] &&
        external_private_file "$native_host/cache-key"; then
      native_cache_dir="$native_cache_root/artifacts/compiled"
      for native_slot in $native_cache_slots; do
        external_private_file "$native_host/$native_slot-key" || continue
        IFS= read -r native_key <"$native_host/$native_slot-key" || continue
        external_digest_valid "$native_key" || continue
        if external_private_directory "$native_cache_dir"; then
          native_record="$native_cache_dir/$native_key"
          if external_private_file "$native_record" &&
              [ "$(external_regular_size "$native_record")" -le 16777472 ]; then
            # Bound actual copy as well as pre-read metadata. Authentication
            # and exact size checks happen on the private target copy.
            (umask 077; head -c 16777473 "$native_record" >"$native_host/$native_slot.incoming") ||
              rm -f "$native_host/$native_slot.incoming"
          fi
        fi
      done
    fi
  fi
  # Never execute a production action or touch a real device for build
  # acceptance. The compiler publishes only after its synthetic checks.
  # Stream compiler diagnostics to tty4 and preserve their complete redacted
  # text in the parent phase log. Supervise the relay and compiler together.
  native_build_status=0
  native_build_budget=300
  [ "$native_kind" != help-gtk ] || native_build_budget=420
  # The diagnostic relay creates a private .stream directory beside its log.
  # Keep both outside the compiler input tree: flat owners intentionally reject
  # every directory, symlink and nonregular object in that tree, and structured
  # owners have their own closed source inventories. Never relax those checks.
  native_log_dir=$(umask 077; mktemp -d "$native_parent/installer-native-log.XXXXXX") || exit $?
  installer_target_context_init || exit $?
  native_worker_uncertain=true
  installer_run_bounded "$native_build_budget" installer_exec_logged "$native_log_dir/build.log" \
      chroot "$TARGET_ROOT" "$DIR_USR_BIN/env" -i \
      HOME="$native_stage" TMPDIR="$native_stage" PATH="$DIR_USR_BIN:$DIR_BIN" LC_ALL=C \
      "$DIR_USR_BIN/python3" -I -B "$native_stage/build.py" "$native_kind" "$native_output" ||
    native_build_status=$?
  case "$native_build_status" in
    0|1|2|126|127) native_worker_uncertain=false ;;
  esac
  if [ -f "$native_log_dir/build.log" ] && [ ! -L "$native_log_dir/build.log" ]; then
    installer_redact_log_stream <"$native_log_dir/build.log" >&2 || :
  fi
  if [ "$native_build_status" -ne 0 ]; then
    # A selected native helper is a required implementation, not an
    # optional accelerator. In particular, an interpreted entry point staged
    # as compiler input is never sufficient evidence of a successful build.
    [ "$native_worker_uncertain" = true ] || installer_asset_batch_finish || exit $?
    installer_fatal_status "$native_build_status" "required native helper build failed ($native_kind, exit=$native_build_status); no runtime fallback"
    exit "$native_build_status"
  fi
  installer_target_context_init || exit $?
  [ -f "$native_host/release" ] && [ ! -L "$native_host/release" ] &&
    [ "$(installer_metadata_value "$native_host/release" uid_gid_mode_links)" = 0:0:644:1 ] ||
      { installer_fatal 'native build output has unsafe metadata'; exit 1; }
  # Strict offline mode remains read-only, including retention timestamps.
  # Each fixed slot has its own prepared identity and authenticated record.
  if [ -n "$native_cache_dir" ] &&
      source_network_acquisition_allowed &&
      [ "$(external_cache_mount_root)" = "$native_cache_root" ] &&
      external_private_directory "$native_cache_root/artifacts"; then
    for native_slot in $native_cache_slots; do
      external_private_file "$native_host/$native_slot-key" || continue
      IFS= read -r native_key <"$native_host/$native_slot-key" || continue
      external_digest_valid "$native_key" || continue
      if external_private_file "$native_host/$native_slot.hit" &&
          [ "$(external_regular_size "$native_host/$native_slot.hit")" -eq 65 ] &&
          [ "$(cat "$native_host/$native_slot.hit")" = "$native_key" ] &&
          external_private_directory "$native_cache_dir" &&
          external_private_file "$native_cache_dir/$native_key"; then
        # The private compiler receipt proves the exact record was admitted.
        # Avoid rewriting a potentially multi-megabyte warm record.
        touch -c "$native_cache_dir/$native_key" ||
          installer_warn 'optional native cache retention refresh unavailable' || :
        continue
      fi
      external_private_file "$native_host/$native_slot.outgoing" &&
        external_cache_space_allows "$native_cache_root" "$(external_regular_size "$native_host/$native_slot.outgoing")" || continue
      (
        umask 077
        [ "$(external_cache_mount_root)" = "$native_cache_root" ] || exit 1
        if [ ! -e "$native_cache_dir" ] && [ ! -L "$native_cache_dir" ]; then
          mkdir -m 0700 "$native_cache_dir" || exit 1
        fi
        external_private_directory "$native_cache_dir" || exit 1
        native_record="$native_cache_dir/$native_key"
        [ ! -L "$native_record" ] && { [ ! -e "$native_record" ] || external_private_file "$native_record"; } || exit 1
        incoming=$(mktemp "$native_cache_dir/.native.XXXXXX") || exit 1
        trap 'rm -f "$incoming"' 0
        trap 'exit 1' HUP INT TERM
        cp "$native_host/$native_slot.outgoing" "$incoming" && chmod 0600 "$incoming" &&
          mv -f "$incoming" "$native_record"
      ) || installer_warn 'optional native cache export unavailable' || :
    done
  fi
  native_input=$(mktemp "$INSTALLER_ASSET_BATCH_WORK/input.XXXXXX") || exit $?
  cat "$native_host/release" >"$native_input" || exit $?
  if [ "$native_kind" = help-gtk ]; then
    [ -f "$native_host/help-manifest.json" ] && [ -s "$native_host/help-manifest.json" ] &&
      [ ! -L "$native_host/help-manifest.json" ] &&
      [ "$(installer_metadata_value "$native_host/help-manifest.json" uid_gid_mode_links)" = 0:0:600:1 ] &&
      [ "$(wc -c <"$native_host/help-manifest.json")" -le 65536 ] ||
      { installer_fatal 'invalid Help manifest output'; exit 1; }
    native_manifest_input=$(mktemp "$INSTALLER_ASSET_BATCH_WORK/input.XXXXXX") || exit $?
    cat "$native_host/help-manifest.json" >"$native_manifest_input" || exit $?
    [ -s "$native_manifest_input" ] ||
      { installer_fatal 'empty staged Help manifest'; exit 1; }
    installer_asset_batch_add stdin scripts/native/labwc-help/library_audit.nim \
      "$DIR_USR_LOCAL_SHARE_LABWC_HELP/manifest.json" 0644 INPUT_FILE "${native_manifest_input##*/}" || exit $?
  fi
  # The journal binds the generated ELF to its authored Nim source member.
  installer_asset_batch_add stdin "$native_source" "$native_output" "$native_mode" INPUT_FILE "${native_input##*/}" || exit $?
  installer_asset_batch_flush || exit $?
  installer_asset_batch_finish || exit $?
  installer_log "validated and published native helper ($native_kind)"
)

installer_primary_default_path() (
  case "$1" in
    "${DIR_ETC_SKEL_DESKTOP}/"*) default_family=desktop; default_relative=${1#"${DIR_ETC_SKEL_DESKTOP}/"} ;;
    "${DIR_ETC_SKEL_SERVER}/"*) default_family=server; default_relative=${1#"${DIR_ETC_SKEL_SERVER}/"} ;;
    *) exit 1 ;;
  esac
  printf '%s/%s/%s\n' "$DIR_INSTALLER_TARGET_DEFAULTS" "$default_family" "$default_relative"
)

installer_capture_primary_default() (
  set -eu
  umask 077
  default_input=$1; default_target=$2; default_mode=$3
  default_output=$(installer_primary_default_path "$default_target") || exit 0
  default_output="${TARGET_ROOT}${default_output}"
  installer_apt_safe_path "$default_output" || installer_fatal 'unsafe primary payload default ancestry'
  default_family=${default_output#"${TARGET_ROOT}${DIR_INSTALLER_TARGET_DEFAULTS}/"}
  default_family=${default_family%%/*}
  install -d -m 0700 -- "${TARGET_ROOT}${DIR_INSTALLER_TARGET_DEFAULTS}" \
    "${TARGET_ROOT}${DIR_INSTALLER_TARGET_DEFAULTS}/${default_family}"
  install -d -m 0700 -- "${default_output%/*}"
  default_work=$(mktemp "${default_output%/*}/.payload-default.XXXXXX")
  trap 'rm -f -- "$default_work"' 0
  trap 'exit 129' HUP; trap 'exit 130' INT; trap 'exit 143' TERM
  install -m "$default_mode" -- "$default_input" "$default_work"
  chown root:root "$default_work"
  mv -fT -- "$default_work" "$default_output"
)

installer_publish_primary_defaults() {
  case "$#" in
    3)
      installer_run_target_setup scripts/common/primary-defaults.py 'publish rendered payload defaults for the primary account' \
        publish "${DIR_INSTALLER_TARGET_DEFAULTS}/$1" "$2" "$3"
      ;;
    4)
      installer_run_target_setup scripts/common/primary-defaults.py 'publish one rendered payload default for the primary account' \
        publish "${DIR_INSTALLER_TARGET_DEFAULTS}/$1" "$2" "$3" --relative "$4"
      ;;
    *) installer_fatal 'primary payload publication requires a family, account, home and optional relative file'; return 1 ;;
  esac
}

installer_stage_account_creation() {
  # This is the only installed helper permitted to read private templates:
  # an administrator explicitly creates an account and selects its type.
  installer_apt_safe_path "${TARGET_ROOT}${DIR_USR_LOCAL_SBIN}" || installer_fatal 'unsafe account helper ancestry'
  install -d -m 0755 -- "${TARGET_ROOT}${DIR_USR_LOCAL_SBIN}"
  installer_profile_batch_begin account-defaults || return $?
  installer_queue_profile_file hooks/target/usr/local/sbin/common/account-create "$FILE_ACCOUNT_CREATE" 0755
  installer_queue_profile_file hooks/target/etc/skel-base/.profile \
    "${DIR_ETC_SKEL_BASE}/.profile" 0644
  installer_queue_profile_file hooks/target/etc/skel-base/.bash_profile \
    "${DIR_ETC_SKEL_BASE}/.bash_profile" 0644
  installer_queue_profile_file hooks/target/etc/skel-base/.bashrc \
    "${DIR_ETC_SKEL_BASE}/.bashrc" 0644
  installer_queue_profile_file hooks/target/etc/skel-base/.bash_logout \
    "${DIR_ETC_SKEL_BASE}/.bash_logout" 0644
  installer_profile_batch_finish || return $?
}

installer_stage_profile_asset() (
  set -eu
  [ -z "${INSTALLER_ASSET_BATCH_WORK:-}" ] || installer_asset_batch_flush || exit $?
  installer_target_context_init || exit 1
  source_path=$1; target_path=$2; asset_mode=$3
  if command -v installer_operation_context >/dev/null 2>&1; then
    installer_operation_context "$source_path" 1 stage_profile_asset
  fi
  installer_repo_assert_asset_family "$source_path"
  case "$target_path" in /*) ;; *) installer_fatal 'target path must be absolute' ;; esac
  case "$asset_mode" in 0[0-7][0-7][0-7]) ;; *) installer_fatal 'invalid target asset mode' ;; esac
  if bootstrap_prepared_asset_published "$source_path" "$target_path" "$asset_mode"; then
    exit 0
  fi
  installer_apt_safe_path "${TARGET_ROOT}${target_path}" || installer_fatal 'untrusted target asset ancestry'
  # Skeletons are private defaults for privileged account provisioning. Target
  # users consume their own published files, never the root-owned defaults.
  for skeleton in "${DIR_ETC_SKEL_BASE:-}" "${DIR_ETC_SKEL_DESKTOP:-}" "${DIR_ETC_SKEL_SERVER:-}"; do
    [ -n "$skeleton" ] || continue
    case "$target_path" in
      "$skeleton"|"$skeleton/"*)
        install -d -m 0700 -- "${TARGET_ROOT}${skeleton}"
        chown root:root "${TARGET_ROOT}${skeleton}"
        chmod 0700 "${TARGET_ROOT}${skeleton}"
        ;;
    esac
  done
  parent="${TARGET_ROOT}${target_path%/*}"
  if [ ! -d "$parent" ]; then install -d -m 0755 "$parent"; fi
  installer_apt_safe_path "$parent" || installer_fatal 'target ancestry changed before publication'
  input=$(mktemp "${DIR_INSTALLER_LATE_ENV}/profile-asset.XXXXXX")
  output=$(mktemp "$parent/.profile-asset.XXXXXX")
  trap 'rm -f "$input" "$output"' 0
  trap 'exit 129' HUP; trap 'exit 130' INT; trap 'exit 143' TERM
  if command -v installer_info >/dev/null 2>&1; then
    installer_info "staging target asset source=${source_path} destination=${target_path}"
  fi
  installer_fetch_file "$(installer_seed_base "")" "$source_path" "$input" 0600
  # An identifier segment cannot consume the closing delimiter and an adjacent
  # token. Greedy underscore matching turns two required fields into one name.
  case "$source_path" in
    *.tmpl) profile_token_pattern='__(INSTALLER_)?[A-Z][A-Z0-9]*(_[A-Z0-9]+)*__' ;;
    *) profile_token_pattern='__INSTALLER_[A-Z][A-Z0-9]*(_[A-Z0-9]+)*__' ;;
  esac
  names=$(LC_ALL=C grep -oE "$profile_token_pattern" "$input" | sort -u || true)
  set --
  for token in $names; do
    name=${token#__}; name=${name%__}; name=${name#INSTALLER_}
    # Perl's package pseudo-constant is language syntax, not template data.
    case "$name" in PATH_*|PACKAGE) continue ;; *[!A-Z0-9_]*|'') installer_fatal 'invalid placeholder name' ;; esac
    # Only a validated identifier enters indirection. Profile bytes are data.
    present=; value=
    eval "present=\${$name+x}; value=\${$name-}"
    [ "$present" = x ] || installer_fatal "profile asset lacks required field: $name (asset=$source_path)"
    set -- "$@" "$name" "$value"
  done
  if [ "$#" -eq 0 ] && [ -n "${BOOTSTRAP_PREPARED_SOURCE_ROOT:-}" ]; then
    cat "$input" >"$output"
  else
    installer_apply_scalar_placeholders "$input" "$output" "$@"
  fi
  installer_assert_no_unresolved_installer_placeholders "$output" "$source_path"
  remaining=$(LC_ALL=C grep -oE "$profile_token_pattern" "$output" | sort -u || true)
  for token in $remaining; do
    case "$token" in __PACKAGE__) ;; *) installer_fatal "unresolved target asset field: $token (asset=$source_path)" ;; esac
  done
  installer_capture_primary_default "$output" "$target_path" "$asset_mode"
  installer_apt_safe_path "${TARGET_ROOT}${target_path}" || installer_fatal 'target identity changed before publication'
  chmod "$asset_mode" "$output"
  installer_target_ownership_record "$source_path" "$target_path" plain "$asset_mode"
  mv -f "$output" "${TARGET_ROOT}${target_path}"
)

# Explicit queued profile assets: only dependency-audited owners use this
# interface. Do not silently defer the synchronous stage_profile_file API.
installer_profile_batch_begin() {
  # Preserve the existing synchronous acquisition path for unprepared sources.
  # A failed prepared transaction is never downgraded to that path.
  if [ -z "${BOOTSTRAP_PREPARED_SOURCE_ROOT:-}" ]; then return 0; fi
  installer_asset_batch_begin "$1"
}

installer_profile_batch_finish() {
  if [ -z "${BOOTSTRAP_PREPARED_SOURCE_ROOT:-}" ]; then return 0; fi
  # The profile scope promises synchronous completion to its next reader,
  # including when invoked from an already active outer asset batch.
  if [ "${INSTALLER_ASSET_BATCH_DEPTH:-0}" -gt 1 ]; then
    installer_asset_batch_flush || return $?
  fi
  installer_asset_batch_finish
}

installer_queue_profile_asset() (
  set -eu
  if [ -z "${BOOTSTRAP_PREPARED_SOURCE_ROOT:-}" ]; then
    installer_stage_profile_asset "$@"
    exit $?
  fi
  [ -n "${INSTALLER_ASSET_BATCH_WORK:-}" ] || installer_fatal 'profile queue requires an active publication batch'
  source_path=$1; target_path=$2; asset_mode=$3
  installer_repo_assert_asset_family "$source_path"
  case "$target_path" in /*) ;; *) installer_fatal 'target path must be absolute' ;; esac
  case "$asset_mode" in 0[0-7][0-7][0-7]) ;; *) installer_fatal 'invalid target asset mode' ;; esac
  if bootstrap_prepared_asset_published "$source_path" "$target_path" "$asset_mode"; then
    exit 0
  fi
  # The prepared source is immutable and already authenticated. Resolve the
  # exact template member without making a temporary copy for each asset.
  case "$source_path" in
    *.tmpl) ;;
    *) if [ -e "$BOOTSTRAP_PREPARED_SOURCE_ROOT/$source_path.tmpl" ] ||
          [ -L "$BOOTSTRAP_PREPARED_SOURCE_ROOT/$source_path.tmpl" ]; then
         [ ! -e "$BOOTSTRAP_PREPARED_SOURCE_ROOT/$source_path" ] &&
           [ ! -L "$BOOTSTRAP_PREPARED_SOURCE_ROOT/$source_path" ] ||
           installer_fatal 'ambiguous queued profile asset'
         source_path=$source_path.tmpl
       fi ;;
  esac
  input=$(bootstrap_prepared_member_path "$source_path") || exit $?
  case "$source_path" in
    *.tmpl) profile_token_pattern='__(INSTALLER_)?[A-Z][A-Z0-9]*(_[A-Z0-9]+)*__' ;;
    *) profile_token_pattern='__INSTALLER_[A-Z][A-Z0-9]*(_[A-Z0-9]+)*__' ;;
  esac
  names=$(LC_ALL=C grep -oE "$profile_token_pattern" "$input" | sort -u || true)
  set --
  queued_names=
  for token in $names; do
    name=${token#__}; name=${name%__}; name=${name#INSTALLER_}
    case "$name" in PATH_*|PACKAGE) continue ;; *[!A-Z0-9_]*|'') installer_fatal 'invalid placeholder name' ;; esac
    eval "present=\${$name+x}; value=\${$name-}"
    [ "$present" = x ] || installer_fatal "profile asset lacks required field: $name (asset=$source_path)"
    # Some sources use both spellings of a token; the renderer accepts one
    # value for both. The netstring plan permits no duplicate scalar keys.
    found=false
    for existing in $queued_names; do
      if [ "$existing" = "$name" ]; then found=true; break; fi
    done
    [ "$found" = false ] || continue
    queued_names="$queued_names $name"
    set -- "$@" "$name" "$value"
  done
  installer_asset_batch_add profile "$source_path" "$target_path" "$asset_mode" "$@"
)

installer_queue_profile_file() {
  installer_queue_profile_asset "$(installer_repo_file_value "$1")" "$2" "$3"
}

installer_stage_profile_file() {
  installer_stage_profile_asset "$(installer_repo_file_value "$1")" "$2" "$3"
}

# Installation-only Python programs run in a private temporary target directory.
# Always remove the program, including on failure; recovery data has its own
# explicit owner and is never removed here. This publishes no runtime wrapper.
installer_run_target_setup() (
  set -eu
  setup_selector=$1
  setup_context=$2
  shift 2
  setup_parent="${TARGET_ROOT}${DIR_TMP}"
  installer_apt_safe_path "$setup_parent" || installer_fatal 'unsafe installer setup staging ancestry'
  setup_stage=$(mktemp -d "$setup_parent/install-setup.XXXXXX") || exit "$?"
  chmod 0700 "$setup_stage"
  setup_program="${setup_stage#"$TARGET_ROOT"}/setup.py"
  setup_cleanup() {
    setup_status=$?
    trap - 0
    if [ -d "$setup_stage/artifacts" ] && [ ! -L "$setup_stage/artifacts" ]; then
      # This exact workspace was created by this invocation, not the cache.
      rm -f "$setup_stage/artifacts"/input-* "$setup_stage/artifacts"/output-* || setup_status=1
      rmdir "$setup_stage/artifacts" || setup_status=1
    fi
    if ! rm -f "$setup_stage/setup.py" "$setup_stage/artifact-plan" || ! rmdir "$setup_stage"; then
      installer_error 'temporary installer program cleanup failed'
      [ "$setup_status" -ne 0 ] || setup_status=1
    fi
    installer_target_ownership_forget "$setup_program" || setup_status=1
    exit "$setup_status"
  }
  trap setup_cleanup 0
  trap 'exit 129' HUP; trap 'exit 130' INT; trap 'exit 143' TERM
  setup_capture=false
  setup_mode=online
  if [ "$setup_selector" = scripts/server/setup.py.tmpl ]; then
    setup_mode=$(source_installation_mode_effective) || exit 1
    case "${1:-}" in
      install|profile-packages)
        if [ "$setup_mode" = offline ] || external_artifact_directory >/dev/null 2>&1; then
          setup_capture=true
        fi ;;
    esac
    SERVER_SELECTED_ROLES=$INSTALLER_ROLE_IDS
    SERVER_CODEX_ENABLE=$(installer_plan_value codex_enable) || exit "$?"
    set -- --defaults-root "${DIR_INSTALLER_TARGET_DEFAULTS}/server" "$@"
  fi
  installer_stage_profile_file "$setup_selector" "$setup_program" 0600
  if [ "$setup_capture" = true ]; then
    mkdir -m 0700 "$setup_stage/artifacts" || exit 1
    installer_run_bounded 30 chroot "$TARGET_ROOT" "${DIR_USR_BIN}/python3" -I -B "$setup_program" \
      --acquisition-plan "$@" >"$setup_stage/artifact-plan" || exit 1
    while IFS='|' read -r algorithm expected url extra; do
      [ -z "$extra" ] || exit 1
      case "$algorithm" in
        sha256) external_digest_valid "$expected" || exit 1 ;;
        sha512) [ "${#expected}" -eq 128 ] || exit 1
          case "$expected" in *[!a-f0-9]*) exit 1 ;; esac ;;
        *) exit 1 ;;
      esac
      offline_public_request_key artifact "$url" >/dev/null || exit 1
      candidate=$setup_stage/artifacts/input-$expected
      if [ "$setup_mode" = offline ]; then
        if [ "$algorithm" = sha256 ]; then
          installer_artifact_stage_candidate "$expected" "$candidate" 2147483648 ||
            installer_offline_restore_public artifact "$url" "$candidate" "$expected" || exit 1
        else
          installer_offline_restore_public artifact "$url" "$candidate" || exit 1
        fi
      elif [ "$algorithm" = sha256 ]; then
        installer_artifact_stage_candidate "$expected" "$candidate" 2147483648 || :
      else
        installer_prefer_cached_public artifact "$url" "$candidate" || :
      fi
    done <"$setup_stage/artifact-plan"
    set -- --artifact-stage "$@"
  fi
  if [ "$setup_mode" = offline ]; then set -- --offline "$@"; fi
  run_in_target "$setup_context" "${DIR_USR_BIN}/python3" -I -B "$setup_program" "$@"
  if [ "$setup_capture" = true ] && [ "$setup_mode" != offline ]; then
    while IFS='|' read -r algorithm expected url extra; do
      [ -z "$extra" ] || exit 1
      output=$setup_stage/artifacts/output-$expected
      if [ -f "$output" ] && [ ! -L "$output" ]; then
        pin=
        [ "$algorithm" != sha256 ] || pin=$expected
        installer_offline_record_public artifact "$url" "$output" "$pin" ||
          installer_warn 'optional server artifact capture failed'
      fi
    done <"$setup_stage/artifact-plan"
  fi
)

installer_stage_offline_unit_link() (
  set -eu
  [ -z "${INSTALLER_ASSET_BATCH_WORK:-}" ] || installer_asset_batch_flush || exit $?
  unit_path=$1
  case "$unit_path" in
    "${DIR_SYSTEMD_SYSTEM}/"*|"${DIR_USR_LIB}/systemd/system/"*) ;;
    *) installer_fatal 'unit is outside the managed/native systemd unit roots' ;;
  esac
  case "${unit_path##*/}" in
    *[!A-Za-z0-9_.@-]*|'') installer_fatal 'invalid offline unit name' ;;
    *.service|*.timer|*.path|*.socket) ;;
    *) installer_fatal 'invalid offline unit type' ;;
  esac
  [ -f "${TARGET_ROOT}${unit_path}" ] && [ ! -L "${TARGET_ROOT}${unit_path}" ] || installer_fatal 'offline unit file is missing or indirect'
  # The native Install section owns activation: suffix guessing puts early
  # services and path watchers under the wrong target.
  entries=$(awk '
    /^[[:space:]]*[#;]/ { next }
    /^[[:space:]]*\[/ { section=$0; gsub(/[[:space:]]/, "", section); next }
    section=="[Install]" && /^[[:space:]]*(WantedBy|RequiredBy|Alias)[[:space:]]*=/ {
      key=$0; sub(/=.*/, "", key); gsub(/[[:space:]]/, "", key)
      value=$0; sub(/^[^=]*=/, "", value)
      n=split(value, words, /[[:space:]]+/)
      for(i=1;i<=n;i++) if(words[i]!="") print key "|" words[i]
    }' "${TARGET_ROOT}${unit_path}")
  [ -n "$entries" ] || installer_fatal 'offline activation requires an explicit unit Install section'
  # Validate every entry before writing any activation link.
  while IFS='|' read -r kind name; do
    case "$name" in ''|*[!A-Za-z0-9_.@-]*|.*|*..*) installer_fatal 'invalid offline activation name' ;; esac
    case "$kind:$name" in
      WantedBy:*.target|WantedBy:*.service|RequiredBy:*.target|RequiredBy:*.service|Alias:*.service|Alias:*.socket) ;;
      *) installer_fatal 'unsupported offline activation entry' ;;
    esac
  done <<EOF
$entries
EOF
  while IFS='|' read -r kind name; do
    case "$kind" in
      WantedBy) relative="$name.wants/${unit_path##*/}" ;;
      RequiredBy) relative="$name.requires/${unit_path##*/}" ;;
      Alias) relative=$name ;;
    esac
    link="${TARGET_ROOT}${DIR_SYSTEMD_SYSTEM}/$relative"
    parent=${link%/*}
    installer_apt_safe_path "$parent" || installer_fatal 'unsafe unit activation ancestry'
    install -d -m 0755 "$parent"
    if [ -L "$link" ]; then [ "$(readlink "$link")" = "$unit_path" ] || installer_fatal 'competing unit owner'
    elif [ -e "$link" ]; then installer_fatal 'unit activation is not a link'
    else ln -s "$unit_path" "$link"; fi
    if [ "${EXTERNAL_CACHE_DEPLOYMENT_PERSONAL:-false}" = true ]; then
      installer_target_ownership_record "$unit_path" "${link#"$TARGET_ROOT"}" unit-link 0777 || exit 1
    fi
  done <<EOF
$entries
EOF
)
