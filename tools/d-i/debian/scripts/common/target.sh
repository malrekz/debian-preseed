#!/bin/sh

target_is_mounted() {
  if command -v installer_target_is_mounted >/dev/null 2>&1; then
    installer_target_is_mounted
    return "$?"
  fi
  [ -d "$TARGET_ROOT" ] || return 1
  installer_mounts_has_mountpoint "$TARGET_ROOT" /proc/mounts
}

target_mount_source() {
  mountpoint=$1
  installer_mount_source_for_mountpoint "$mountpoint" /proc/mounts
}

target_normalize_systemd_config_parent_modes() {
  target_systemd_config_path=$1
  target_systemd_config_root=${2:-${INSTALLER_TARGET_DIR:-${TARGET_ROOT}}}

  case "$target_systemd_config_path" in
    /etc/systemd/system|/etc/systemd/system/*)
      target_systemd_config_scope=system
      ;;
    /etc/systemd/user|/etc/systemd/user/*)
      target_systemd_config_scope=user
      ;;
    *)
      return 0
      ;;
  esac
  case "$target_systemd_config_root" in
    /*) target_systemd_config_root=${target_systemd_config_root%/} ;;
    *) installer_fatal "target root must be absolute before normalizing systemd config parents: ${target_systemd_config_root:-unset}" ;;
  esac

  install -d -m 0755 \
    "${target_systemd_config_root}/etc/systemd" \
    "${target_systemd_config_root}/etc/systemd/${target_systemd_config_scope}"
  chmod 0755 \
    "${target_systemd_config_root}/etc/systemd" \
    "${target_systemd_config_root}/etc/systemd/${target_systemd_config_scope}"
}

ensure_target_sys_rbind_mount() {
  target_root=${1:-${TARGET_ROOT}}

  case "$target_root" in
    /*) ;;
    *)
      installer_fatal "target root must be absolute before binding /sys: ${target_root:-unset}"
      ;;
  esac

  [ -d /sys ] || installer_fatal "installer /sys is unavailable before binding into target"

  target_sys="${target_root%/}/sys"
  install -d -m 0755 "$target_sys"

  if ! target_mount_source "$target_sys" >/dev/null 2>&1; then
    installer_info "binding installer /sys into ${target_sys} for target package configuration"
    mount --rbind /sys "$target_sys" || \
      installer_fatal "failed to bind installer /sys into ${target_sys}"
  fi

  mount --make-rslave "$target_sys" || \
    installer_fatal "failed to mark ${target_sys} as rslave after binding installer /sys"
}

live_mount_options() {
  printf '%s\n' "$1" | sed \
    -e 's/\(^\|,\)x-systemd[^,]*//g' \
    -e 's/,,*/,/g' \
    -e 's/^,//' \
    -e 's/,$//'
}

canonical_device_path() {
  dev=$1
  readlink -f "$dev" 2>/dev/null || printf '%s\n' "$dev"
}

same_device_path() {
  left=$(canonical_device_path "$1")
  right=$(canonical_device_path "$2")
  [ "$left" = "$right" ]
}

ensure_target_mount() {
  dev=$1
  mountpoint=$2
  fstype=$3
  options=$4
  label=$5
  live_options=$(live_mount_options "$options")

  [ -b "$dev" ] || installer_fatal "${label} device is missing or not a block device: ${dev}"
  [ -n "$live_options" ] || installer_fatal "live mount options are empty for ${label}"

  install -d -m 0755 "$mountpoint"
  if mounted_src=$(target_mount_source "$mountpoint"); then
    if ! same_device_path "$mounted_src" "$dev"; then
      installer_fatal "${mountpoint} is mounted from ${mounted_src}, expected ${dev}"
    fi
    return 0
  fi

  installer_info "mounting ${label}: ${dev} -> ${mountpoint}"
  if ! mount -t "$fstype" -o "$live_options" "$dev" "$mountpoint"; then
    installer_fatal "failed to mount ${label} device ${dev} on ${mountpoint}"
  fi
}

shell_single_quote() {
  printf "'"
  printf '%s' "$1" | sed "s/'/'\\\\''/g"
  printf "'"
}

write_shell_config_var() {
  key=$1
  value=$2

  case "$key" in
    [A-Z_][A-Z0-9_]*) ;;
    *)
      installer_fatal "invalid shell config key: ${key}"
      ;;
  esac

  printf '%s=' "$key"
  shell_single_quote "$value"
  printf '\n'
}

filter_in_target_noise() {
  target_root_pattern=$(printf '%s\n' "$TARGET_ROOT" |
    sed 's/[.[\\*^$\\\\]/\\\\&/g; s|/|\\/|g')
  sed "/^in-target: warning: .*${target_root_pattern}\/etc\/mtab .*symlink/d"
}

target_root_dir() {
  printf '%s\n' "${INSTALLER_TARGET_DIR:-${TARGET_ROOT}}"
}

target_exec_available() {
  target_root=$(target_root_dir)

  case "$target_root" in
    "${TARGET_ROOT}"|"${TARGET_ROOT}/")
      command -v in-target >/dev/null 2>&1 && return 0
      ;;
  esac

  command -v chroot >/dev/null 2>&1 && [ -d "$target_root" ]
}

target_exec() (
  # Every target-command wrapper crosses this one publication barrier, including
  # quiet, capture, test and interactive consumers. The publisher uses its own
  # bounded chroot invocation, so this cannot recursively flush a batch.
  [ -z "${INSTALLER_ASSET_BATCH_WORK:-}" ] || installer_asset_batch_flush || exit $?
  # Scope normalization to this call: do not alter the live installer's locale.
  # Clear individual categories as well as LC_ALL so a target tool that unsets
  # LC_ALL cannot reactivate stale installer settings. Use shell builtins here;
  # /usr/bin/env below is the TARGET's tool, not an installer dependency.
  # Set LC_ALL first: Bash recomputes its locale as categories are unset.
  LC_ALL=C
  LANG=C
  export LANG LC_ALL
  unset LANGUAGE \
    LC_CTYPE LC_NUMERIC LC_TIME LC_COLLATE LC_MONETARY LC_MESSAGES \
    LC_PAPER LC_NAME LC_ADDRESS LC_TELEPHONE LC_MEASUREMENT LC_IDENTIFICATION \
    LOCPATH NLSPATH GCONV_PATH IT_LANG_OVERRIDE

  target_root=$(target_root_dir)

  case "$target_root" in
    "${TARGET_ROOT}"|"${TARGET_ROOT}/")
      if command -v in-target >/dev/null 2>&1; then
        # chroot-setup calls debconf-get BEFORE entering the target. Its live
        # frontend state, especially DEBCONF_REDIR, must survive until then.
        # Clearing it here sends requests into a command-substitution pipe and
        # blocks forever waiting for a reply that the frontend never received.
        if [ -n "${DEBIAN_HAS_FRONTEND:-}" ]; then
          if [ "${INSTALLER_DEBCONF_STDIN_SAVED:-}" != 1 ] ||
             [ -z "${DEBCONF_REDIR:-}" ] ||
             ! ( : <&8 && : >&3 ) 2>/dev/null; then
            printf '%s\n' '[in-target] error: frontend descriptors are not initialized; refusing target execution' >&2
            return 125
          fi
          # FD 8 is the saved protocol input; FD 9 is this invocation's data
          # input (/dev/null, a file, a pipe or /dev/tty). Restore protocol stdin
          # only for in-target, then select the independent data input in the
          # target. No command arguments are interpolated as shell source.
          exec 9<&0
          exec 0<&8
          set -- /bin/sh -c '
            DEBCONF_READFD=8
            export DEBCONF_READFD
            exec "$@" <&9 9<&-
          ' installer-target "$@"
        fi
        # chroot-setup.sh otherwise resets LANG from installer debconf. Its
        # setup/cleanup commands must use C too, not an unavailable locale.
        IT_LANG_OVERRIDE=C
        export IT_LANG_OVERRIDE
        # Retain in-target's Debconf passthrough/proxy environment (no env -i).
        # Defend the target boundary again in case the bridge adds locale state.
        in-target --pass-stdout /usr/bin/env \
          -u LANGUAGE -u LC_CTYPE -u LC_NUMERIC -u LC_TIME -u LC_COLLATE \
          -u LC_MONETARY -u LC_MESSAGES -u LC_PAPER -u LC_NAME -u LC_ADDRESS \
          -u LC_TELEPHONE -u LC_MEASUREMENT -u LC_IDENTIFICATION \
          -u LOCPATH -u NLSPATH -u GCONV_PATH -u IT_LANG_OVERRIDE \
          -u DEBCONF_DB_REPLACE -u DEBCONF_REDIR -u DEBCONF_FRONTEND \
          -u DEBCONF_NONINTERACTIVE_SEEN -u DEBCONF_SYSTEMRC -u DEBCONF_PIPE \
          -u DEBCONF_USE_CDEBCONF -u DEBCONF_DEBUG -u DEBCONF_NOWARNINGS \
          -u DEBCONF_TERSE -u DEBIAN_HAS_FRONTEND -u INSTALLER_DEBCONF_STDIN_SAVED \
          HOME=/root USER=root LOGNAME=root LANG=C.UTF-8 LC_ALL=C.UTF-8 \
          XDG_CONFIG_HOME=/root/.config XDG_CACHE_HOME=/root/.cache \
          XDG_DATA_HOME=/root/.local/share XDG_STATE_HOME=/root/.local/state \
          "$@"
        return
      fi
      ;;
  esac

  if command -v chroot >/dev/null 2>&1 && [ -d "$target_root" ]; then
    target_path_default=${ENV_PATH_DEFAULT:?ENV_PATH_DEFAULT must be loaded before target command execution}
    chroot "$target_root" /usr/bin/env -i \
      HOME=/root USER=root LOGNAME=root LANG=C.UTF-8 LC_ALL=C.UTF-8 \
      XDG_CONFIG_HOME=/root/.config XDG_CACHE_HOME=/root/.cache \
      XDG_DATA_HOME=/root/.local/share XDG_STATE_HOME=/root/.local/state \
      PATH="$target_path_default" \
      "$@"
    return
  fi

  if command -v in-target >/dev/null 2>&1; then
    installer_fatal "in-target cannot execute non-default installer target root: ${target_root}"
  fi

  installer_fatal "neither chroot nor in-target is available for target command execution"
)

# d-i log-output consumes target stderr even with --pass-stdout. Merge command
# diagnostics inside the target so installer.log and tty4 receive them too.
# Keep target_exec/capture_in_target stdout-only for machine-readable results.
target_exec_diagnostic() {
  # /bin/sh is the immutable Debian shell interface inside the target.
  target_exec /bin/sh -c 'exec "$@" 2>&1' installer-target-diagnostic "$@"
}

target_command_failure_state_path() {
  printf '%s/state/last-target-command.failure\n' "$(installer_runtime_dir)"
}

target_clear_command_failure_state() {
  target_failure_state_path=$(target_command_failure_state_path)
  rm -f "$target_failure_state_path"
}

target_record_command_failure() {
  target_failure_label=$1
  target_failure_status=$2
  target_failure_detail=$target_failure_label
  # Managed helpers already emit a stage-specific error. Preserve that bounded,
  # redacted cause in the first-failure receipt, not only in the long phase log.
  # Never copy arbitrary child output or a truncated line lacking its prefix.
  if [ -n "${3:-}" ] && [ -r "$3" ] &&
     command -v tail >/dev/null 2>&1 &&
     command -v installer_redact_log_stream >/dev/null 2>&1; then
    target_failure_cause=$(
      tail -c 4096 "$3" 2>/dev/null | installer_redact_log_stream | awk '
        /^(ChatGPT bootstrap |apt-repo-local: |AppArmor parser error )/ {
          gsub(/https?:\/\/[^[:space:]]+/, "[redacted-url]")
          gsub(/[[:cntrl:]]/, " ")
          cause=substr($0, 1, 768)
        }
        END { if (cause != "") print cause }
      '
    ) || target_failure_cause=
    [ -z "$target_failure_cause" ] ||
      target_failure_detail="${target_failure_label}: ${target_failure_cause}"
  fi
  target_failure_state_path=$(target_command_failure_state_path)
  if [ "${INSTALLER_LIFECYCLE_ACTIVE:-0}" = 1 ]; then
    installer_record_failure "$target_failure_status" "${INSTALLER_LOG_CONTEXT:-in-target}" "$target_failure_detail" || :
  fi
  [ ! -e "$target_failure_state_path" ] || return 0
  install -d -m 0700 "$(dirname "$target_failure_state_path")" || return 1
  target_failure_state_tmp=$(mktemp "${target_failure_state_path}.XXXXXX") || return 1
  target_failure_state_dir=$(dirname "$target_failure_state_path")
  target_failure_label=$(printf '%s' "$target_failure_label" | tr '\r\n' '  ')

  case "$target_failure_status" in
    ''|*[!0-9]*) target_failure_status=1 ;;
  esac

  install -d -m 0700 "$target_failure_state_dir"
  {
    printf 'status=%s\n' "$target_failure_status"
    printf 'label=%s\n' "$target_failure_label"
  } >"$target_failure_state_tmp"
  chmod 0600 "$target_failure_state_tmp" 2>/dev/null || true
  ln "$target_failure_state_tmp" "$target_failure_state_path" 2>/dev/null || :
  rm -f "$target_failure_state_tmp"
}

print_command() {
  for arg in "$@"; do
    printf ' %s' "$arg"
  done
  printf '\n'
}

target_log_should_emit() {
  if command -v installer_log_should_emit >/dev/null 2>&1; then
    installer_log_should_emit "$1"
    return "$?"
  fi
  return 0
}

target_log_route_for_label() {
  target_route_label=$1

  TARGET_LOG_CATEGORY=$(installer_log_category_for_target_command "$target_route_label" 2>/dev/null || printf '%s\n' late)
  case "$TARGET_LOG_CATEGORY" in
    apt|package) TARGET_LOG_STAGE=package_install ;;
    bootloader) TARGET_LOG_STAGE=bootloader ;;
    *) TARGET_LOG_STAGE=target_customization ;;
  esac
}

target_log_epoch() {
  if command -v installer_log_epoch >/dev/null 2>&1; then
    installer_log_epoch
  else
    date -u '+%s' 2>/dev/null || printf '\n'
  fi
}

target_log_duration_field() {
  target_log_end_epoch=$(target_log_epoch)
  case "$target_log_end_epoch:${TARGET_LOG_START_EPOCH:-}" in
    [0-9]*:[0-9]*)
      printf ' duration_seconds=%s' "$((target_log_end_epoch - TARGET_LOG_START_EPOCH))"
      ;;
  esac
}

target_output_line_count() {
  target_output_file=$1
  [ -s "$target_output_file" ] || {
    printf '%s\n' 0
    return 0
  }
  target_output_lines=$(wc -l <"$target_output_file" 2>/dev/null || printf '0')
  target_output_lines=${target_output_lines##* }
  case "$target_output_lines" in
    ''|*[!0-9]*) target_output_lines=0 ;;
  esac
  printf '%s\n' "$target_output_lines"
}

target_log_command_start() {
  target_log_route_for_label "$1"
  TARGET_LOG_START_EPOCH=$(target_log_epoch)
  installer_append_log_category "$TARGET_LOG_CATEGORY" "$TARGET_LOG_STAGE" info in-target "start $1" || true
}

target_log_command_complete() {
  target_output_lines=$(target_output_line_count "$2")
  installer_log_target_command_output "$TARGET_LOG_CATEGORY" "$TARGET_LOG_STAGE" in-target "$2" info "${3:-tail}" || true
  installer_append_log_category "$TARGET_LOG_CATEGORY" "$TARGET_LOG_STAGE" info in-target "completed $1$(target_log_duration_field) output_lines=${target_output_lines}" || true
}

target_log_command_failure() {
  target_output_lines=$(target_output_line_count "$4")
  if [ "$3" = error ]; then
    target_record_command_failure "$1" "$2" "$4"
  fi
  installer_append_log_category "$TARGET_LOG_CATEGORY" "$TARGET_LOG_STAGE" "$3" in-target "failed $1 status=$2$(target_log_duration_field) output_lines=${target_output_lines}" || true
  installer_log_target_command_output "$TARGET_LOG_CATEGORY" "$TARGET_LOG_STAGE" in-target "$4" "$3" "${5:-tail}" || true
}

# Copy diagnostic text to the capture descriptor and the console pipe using
# shell builtins only. Debian Installer does not necessarily provide tee.
# Keep backslashes, whitespace and the final line's original newline state.
# A failed sink must not stop draining the target command's output.
target_copy_diagnostic_output() {
  target_relay_capture_ok=true
  target_relay_console_ok=true
  while :; do
    target_relay_line=
    if IFS= read -r target_relay_line; then
      target_relay_terminated=true
    else
      [ -n "$target_relay_line" ] || break
      target_relay_terminated=false
    fi
    if [ "$target_relay_capture_ok" = true ]; then
      if [ "$target_relay_terminated" = true ]; then
        printf '%s\n' "$target_relay_line" >&4
      else
        printf '%s' "$target_relay_line" >&4
      fi || target_relay_capture_ok=false
    fi
    if [ "$target_relay_console_ok" = true ]; then
      if [ "$target_relay_terminated" = true ]; then
        printf '%s\n' "$target_relay_line"
      else
        printf '%s' "$target_relay_line"
      fi 2>/dev/null || target_relay_console_ok=false
    fi
    [ "$target_relay_terminated" = true ] || break
  done
  [ "$target_relay_capture_ok" = true ]
}

# Installer and target commands share one diagnostic stream and exact status.
# Explicit status records avoid the POSIX pipeline-status loss without Bash
# pipefail, a detached follower, or a long-lived FIFO reader.
installer_exec_logged() (
  target_stream_output=$1
  shift
  target_stream_work=$(mktemp -d "${target_stream_output}.stream.XXXXXX") || exit 125
  trap 'rm -f "$target_stream_work/status" "$target_stream_work/copied"; rmdir "$target_stream_work"' 0
  trap 'exit 129' HUP; trap 'exit 130' INT; trap 'exit 143' TERM
  (
    if "$@" </dev/null 2>&1; then target_stream_status=0; else target_stream_status=$?; fi
    printf '%s\n' "$target_stream_status" >"$target_stream_work/status" || exit 125
  ) | (
    umask 077
    # Scope SIGPIPE handling to this relay. A lost console must not terminate
    # the target command or prevent its remaining output from being captured.
    trap '' PIPE
    if target_copy_diagnostic_output 4>"$target_stream_output"; then
      : >"$target_stream_work/copied"
    else
      # Opening/writing the capture can fail too. Consume the remaining input
      # without invoking another optional installer applet or retrying work.
      cat >/dev/null
    fi
  ) | installer_stream_tty4
  IFS= read -r target_stream_status <"$target_stream_work/status" || exit 125
  case "$target_stream_status" in ''|*[!0-9]*) exit 125 ;; esac
  [ "$target_stream_status" -le 255 ] || exit 125
  if [ ! -f "$target_stream_work/copied" ]; then
    printf '%s\n' '[in-target] error: target command output capture failed' >&2
  fi
  # A failed command remains the primary failure, even if output capture fails.
  [ "$target_stream_status" -eq 0 ] || exit "$target_stream_status"
  [ -f "$target_stream_work/copied" ] || exit 125
)

target_exec_logged() (
  target_logged_output=$1
  shift
  installer_exec_logged "$target_logged_output" target_exec_diagnostic "$@"
)

run_in_target() {
  label=$1
  shift
  output=$(installer_runtime_temp_log_path install-in-target.log)

  installer_info "in-target: ${label}"
  target_log_command_start "$label"
  if target_exec_logged "$output" "$@"; then
    # The relay already streamed tty4. Archive once, not as both a
    # structured tail and a second raw replay into the same installer log.
    target_log_command_complete "$label" "$output" full
    rm -f "$output"
    return 0
  else
    code=$?
  fi

  installer_error "in-target failed during ${label} (status ${code}):"
  # Preserve the complete redacted diagnostic in the single log owner.
  target_log_command_failure "$label" "$code" error "$output" full
  rm -f "$output"
  exit "$code"
}

attempt_in_target() {
  label=$1
  shift
  output=$(installer_runtime_temp_log_path install-in-target.log)

  installer_info "in-target: ${label}"
  target_log_command_start "$label"
  if target_exec_logged "$output" "$@"; then
    # The relay already streamed tty4. Archive once, not as both a
    # structured tail and a second raw replay into the same installer log.
    target_log_command_complete "$label" "$output" full
    rm -f "$output"
    return 0
  else
    code=$?
  fi

  installer_warn "in-target failed during ${label} (status ${code}):"
  target_log_command_failure "$label" "$code" warning "$output" full
  rm -f "$output"
  return "$code"
}

run_in_target_quiet() {
  label=$1
  shift
  output=$(installer_runtime_temp_log_path install-in-target.log)

  installer_info "in-target: ${label}"
  target_log_command_start "$label"
  if target_exec_diagnostic "$@" </dev/null >"$output" 2>&1; then
    target_log_command_complete "$label" "$output"
    rm -f "$output"
    return 0
  else
    code=$?
  fi

  installer_error "in-target failed during ${label} (status ${code}):"
  # Preserve the complete redacted diagnostic in the single log owner.
  target_log_command_failure "$label" "$code" error "$output" full
  rm -f "$output"
  exit "$code"
}

run_in_target_interactive() {
  label=$1
  shift

  [ -c /dev/tty ] || {
    installer_fatal "interactive in-target command requires /dev/tty: ${label}"
  }

  installer_info "in-target interactive: ${label}"
  target_log_command_start "$label"
  if target_exec "$@" </dev/tty >/dev/tty 2>&1; then
    target_log_command_complete "$label" /dev/null
    return 0
  else
    code=$?
  fi

  installer_error "in-target interactive command failed during ${label} (status ${code}):"
  if target_log_should_emit error; then
    : # Do not log argv: it can contain passwords, keys or inline secret material.
  fi
  target_log_command_failure "$label" "$code" error /dev/null
  exit "$code"
}

capture_in_target() {
  label=$1
  shift
  stdout_file=$(installer_runtime_temp_log_path install-in-target-stdout.log)
  stderr_file=$(installer_runtime_temp_log_path install-in-target-stderr.log)

  target_log_command_start "$label"

  if target_exec "$@" </dev/null >"$stdout_file" 2>"$stderr_file"; then
    installer_log_target_command_output "$TARGET_LOG_CATEGORY" "$TARGET_LOG_STAGE" in-target "$stdout_file" || true
    target_log_command_complete "$label" "$stderr_file" full
    cat "$stdout_file"
    rm -f "$stdout_file" "$stderr_file"
    return 0
  else
    code=$?
  fi

  installer_error "in-target failed during ${label} (status ${code}):"
  # Do not log argv or replay raw stderr; the canonical archive owns it.
  installer_append_log_category "$TARGET_LOG_CATEGORY" "$TARGET_LOG_STAGE" error in-target "failed ${label} status=${code}" || true
  target_record_command_failure "$label" "$code"
  installer_log_target_command_output "$TARGET_LOG_CATEGORY" "$TARGET_LOG_STAGE" in-target "$stdout_file" error || true
  installer_log_target_command_output "$TARGET_LOG_CATEGORY" "$TARGET_LOG_STAGE" in-target "$stderr_file" error full || true
  rm -f "$stdout_file" "$stderr_file"
  exit "$code"
}

# Read the three required scalar control fields in one native dpkg-deb call.
# The multi-field form includes field names; do not rely on their order.
# No target command or parser failure may be hidden by a shell pipeline.
capture_target_deb_identity() (
  deb_path=$1
  case "$deb_path" in /*) ;; *) exit 1 ;; esac
  fields=$(capture_in_target "read Debian archive package identity" \
    "$DIR_USR_BIN/dpkg-deb" -f "$deb_path" Package Version Architecture) || exit $?
  printf '%s\n' "$fields" | LC_ALL=C awk '
    /^Package: [a-z0-9][a-z0-9+.-]*$/ {p=substr($0,10); np++; next}
    /^Version: [0-9][0-9A-Za-z.+:~-]*$/ {v=substr($0,10); nv++; next}
    /^Architecture: [a-z0-9][a-z0-9-]*$/ {a=substr($0,15); na++; next}
    {bad=1}
    END {
      if(bad || np!=1 || nv!=1 || na!=1) exit 1
      printf "%s|%s|%s\n",p,v,a
    }
  '
)

test_in_target() {
  output=$(installer_runtime_temp_log_path install-in-target-test.log)

  if target_exec_diagnostic "$@" </dev/null >"$output" 2>&1; then
    filter_in_target_noise <"$output"
    rm -f "$output"
    return 0
  fi

  filter_in_target_noise <"$output" >&2
  rm -f "$output"
  return 1
}

# Resolve the real target unshare binary even while pre-pkgsel's temporary
# success-only shim is active. Fail closed if only the shim is present.
target_real_unshare_command() {
  target_unshare_root=${INSTALLER_TARGET_DIR:-${TARGET_ROOT:-}}
  [ -n "$target_unshare_root" ] || {
    installer_fatal 'target root is unset while resolving real unshare executable'
    return 1
  }
  target_unshare_real="${DIR_USR_BIN}/unshare.installer-real"
  target_unshare_path="${DIR_USR_BIN}/unshare"
  if [ -x "${target_unshare_root}${target_unshare_real}" ] &&
     [ ! -L "${target_unshare_root}${target_unshare_real}" ]; then
    printf '%s\n' "$target_unshare_real"
    return 0
  fi
  if [ -x "${target_unshare_root}${target_unshare_path}" ] &&
     ! grep -Fqx '# INSTALLER_TEMPORARY_FAKE_UNSHARE_V1' "${target_unshare_root}${target_unshare_path}" 2>/dev/null; then
    printf '%s\n' "$target_unshare_path"
    return 0
  fi
  installer_fatal 'real target unshare executable is unavailable; refusing to use temporary no-op shim'
  return 1
}
