#!/bin/sh
# Canonical d-i lifecycle. Embedded in source.sh before the first network fetch.
# Explicit delimiters also permit embedding in a single preseed command.
# Numeric ls is available in busybox-udeb; stat is deliberately not built.
# Only fixed metadata columns are parsed, never the filename or its whitespace.
installer_metadata_value() (
  set -f;
  lc_metadata=$(LC_ALL=C ls -ldn "$1" 2>/dev/null) || exit 1;
  lc_field=$2;
  set -- $lc_metadata;
  [ "$#" -ge 4 ] || exit 1;
  case "$2:$3:$4" in *[!0-9:]*|:*|*:|*::*) exit 1 ;; esac;
  case "$lc_field" in
    uid) printf '%s\n' "$3" ;;
    gid) printf '%s\n' "$4" ;;
    uid_gid) printf '%s:%s\n' "$3" "$4" ;;
    links) printf '%s\n' "$2" ;;
    mode|uid_gid_mode|uid_gid_mode_links)
      lc_mode=$(printf '%s\n' "$1" | awk '
        length($0) < 10 {exit 1}
        { special=0; value=0;
          for (i=2; i<=10; i++) {
            c=substr($0,i,1); bit=(i%3==2 ? 4 : (i%3==0 ? 2 : 1));
            if (c!="-") {
              if (c!="r" && c!="w" && c!="x" && c!="s" && c!="S" && c!="t" && c!="T") exit 1;
              if (c!="S" && c!="T") value+=bit;
              if (c=="s" || c=="S") special+=(i==4 ? 4 : 2);
              if (c=="t" || c=="T") special+=1;
            };
            if (i==4 || i==7) value*=8;
          };
          printf "%o\n", special*512+value;
        }') || exit 1;
      case "$lc_field" in
        mode) printf '%s\n' "$lc_mode" ;;
        uid_gid_mode) printf '%s:%s:%s\n' "$3" "$4" "$lc_mode" ;;
        uid_gid_mode_links) printf '%s:%s:%s:%s\n' "$3" "$4" "$lc_mode" "$2" ;;
      esac ;;
    *) exit 1 ;;
  esac;
);
installer_lifecycle_parent_safe() (
  set -f;
  lc_parent=$1;
  lc_current_uid=$(id -u) || exit 1;
  while [ "$lc_parent" != / ]; do
    if [ -e "$lc_parent" ] || [ -L "$lc_parent" ]; then
      [ -d "$lc_parent" ] && [ ! -L "$lc_parent" ] || exit 1;
      # Directory link counts grow with legitimate child directories. The
      # private runtime directories are protected by type, owner and mode;
      # single-link checks belong to regular files, not directory ancestors.
      lc_parent_meta=$(installer_metadata_value "$lc_parent" uid_gid_mode) || exit 1;
      lc_parent_uid=${lc_parent_meta%%:*};
      [ "$lc_parent_uid" = 0 ] || [ "$lc_parent_uid" = "$lc_current_uid" ] || exit 1;
      case "${lc_parent_meta##*:}" in
        700|750|755|1700|1750|1755|1770|1775|1777) ;;
        *) exit 1 ;;
      esac;
    fi;
    lc_parent=${lc_parent%/*}; [ -n "$lc_parent" ] || lc_parent=/;
  done;
);
installer_lifecycle_paths() {
  LC_ROOT=${INSTALLER_RUNTIME_DIR:-/tmp/install-runtime};
  LC_STATE=$LC_ROOT/state;
  case "$LC_ROOT" in /*) ;; *) return 1 ;; esac;
  case "/${LC_ROOT#/}/" in *'/../'*|*'/./'*|*'//'*) return 1 ;; esac;
  [ "$LC_ROOT" != / ] || return 1;
  lc_ancestor=${LC_ROOT%/*}; [ -n "$lc_ancestor" ] || lc_ancestor=/;
  installer_lifecycle_parent_safe "$lc_ancestor" || return 1;
  lc_current_uid=$(id -u) || return 1;
  for lc_path in "$LC_ROOT" "$LC_STATE"; do
    # The normal path already exists. Only create a missing directory, and
    # validate the type, owner and mode before descending into it.
    if [ ! -e "$lc_path" ] && [ ! -L "$lc_path" ]; then
      (umask 077; mkdir -p "$lc_path") || return 1;
    fi;
    [ -d "$lc_path" ] && [ ! -L "$lc_path" ] || return 1;
    lc_meta=$(installer_metadata_value "$lc_path" uid_gid_mode) || return 1;
    case "$lc_meta" in "$lc_current_uid":*:700) ;; *) return 1 ;; esac;
  done;
  return 0;
};
installer_failure_component() (
  # Log contexts are prose, while the frontend accepts bounded identifiers.
  # Keep descriptive/private diagnostics in the log; never sanitize their text
  # into public UI data. Prefer a supplied identifier, then the owning log tag
  # or supervised phase, without weakening the frontend's validation.
  for lc_component_candidate in "${1:-}" "${INSTALLER_LOG_TAG:-}" "${INSTALLER_PHASE:-}"; do
    case "$lc_component_candidate" in
      ''|unknown|unavailable|*://*|*[!A-Za-z0-9_./:+-]*) continue ;;
    esac;
    [ "${#lc_component_candidate}" -le 240 ] || continue;
    printf '%s\n' "$lc_component_candidate"; exit 0;
  done;
  printf '%s\n' unknown;
);
installer_record_failure() (
  # Atomic first-writer-wins publication, never replaced by cleanup errors.
  set +e; umask 077;
  installer_lifecycle_paths || exit 1;
  lc_status=${1:-1}; lc_detail=${3:-unspecified};
  case "$lc_status" in ''|*[!0-9]*|0) lc_status=1 ;; esac;
  lc_component=$(installer_failure_component "${2:-}") || lc_component=unknown;
  lc_detail=$(printf '%s' "$lc_detail" | tr '\r\n\t' '   ');
  lc_source=${INSTALLER_FAILURE_SOURCE:-unknown};
  lc_line=${INSTALLER_FAILURE_LINE:-unknown};
  lc_operation=${INSTALLER_FAILURE_OPERATION:-unknown};
  lc_source=$(printf '%s' "$lc_source" | tr '\r\n\t' '   ');
  lc_operation=$(printf '%s' "$lc_operation" | tr '\r\n\t' '   ');
  case "$lc_line" in
    ''|*[!A-Za-z0-9_.-]*) lc_line=unknown ;;
  esac;
  rm -f "$LC_STATE/installation.success";
  [ ! -e "$LC_STATE/first-failure" ] && [ ! -L "$LC_STATE/first-failure" ] || exit 0;
  lc_tmp=$(mktemp "$LC_STATE/.failure.XXXXXX") || exit 1;
  trap 'rm -f "$lc_tmp"' 0;
  { printf 'format=1\nstate=FATAL\nstatus=%s\n' "$lc_status";
    printf 'phase=%s\ncomponent=%s\nsource=%s\nline=%s\noperation=%s\n' "${INSTALLER_PHASE:-unknown}" "$lc_component" "$lc_source" "$lc_line" "$lc_operation";
    # Publication fields contain only identifiers and target paths.
    # The owning boundary never puts seed URLs or input values in this context.
    for lc_field in \
      "suite=${INSTALLER_SUITE:-unknown}" \
      "profile=${INSTALLER_HOST_PROFILE:-unknown}" \
      "publication_kind=${INSTALLER_PUBLICATION_KIND:-unknown}" \
      "member=${INSTALLER_PUBLICATION_MEMBER:-unknown}" \
      "acquisition=${INSTALLER_PUBLICATION_ACQUISITION:-unknown}" \
      "source_identity=${INSTALLER_PUBLICATION_IDENTITY:-unknown}" \
      "map_owner=${INSTALLER_PUBLICATION_MAP_OWNER:-unknown}" \
      "target=${INSTALLER_PUBLICATION_TARGET:-unknown}"; do
      case "$lc_field" in *[!A-Za-z0-9_./@+\ =:-]*) continue ;; esac;
      [ "${#lc_field}" -le 1024 ] || continue;
      printf '%s\n' "$lc_field";
    done;
    printf 'timestamp=%s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')";
    printf 'detail=%s\n' "$lc_detail";
  } >"$lc_tmp" || exit 1;
  chmod 0600 "$lc_tmp" || exit 1;
  ln "$lc_tmp" "$LC_STATE/first-failure" 2>/dev/null || [ -f "$LC_STATE/first-failure" ];
);
installer_redact_log_stream() {
  # Explicit AWK delimiters also survive preseed's flattened bootstrap.
  # fflush is supported by the d-i and target AWK implementations.
  LC_ALL=C awk '
    function redact(value, pattern, result, end) {
      result = "";
      while (match(tolower(value), pattern)) {
        end = RSTART + RLENGTH;
        result = result substr(value, 1, end - 1) "REDACTED";
        value = substr(value, end);
        sub(/^[^[:space:]]*/, "", value);
      };
      return result value;
    }
    {
      line = redact($0, "pass[^=[:space:]]*[= ][= ]*");
      line = redact(line, "secret[^=[:space:]]*[= ][= ]*");
      line = redact(line, "token[^=[:space:]]*[= ][= ]*");
      line = redact(line, "(telegram_chat_id|api[_-]?key|telegram_api_key|ntfy_topic|ntfy_access_token)[= ][= ]*");
      line = redact(line, "wpa[^=[:space:]]*[= ][= ]*");
      line = redact(line, "authorization:[[:space:]]*(bearer|basic)[[:space:]]+");
      gsub(/\/\/[^\/[:space:]@]+@/, "//REDACTED@", line);
      gsub(/[[:cntrl:]]/, " ", line);
      print line;
      fflush();
    }';
};
installer_persist_diagnostics() (
  set +e; set -f; umask 077;
  lc_mode=${1:-checkpoint};
  case "$lc_mode" in checkpoint|strict|failure) ;; *) exit 2 ;; esac;
  installer_lifecycle_paths || exit 1;
  lc_target=${INSTALLER_TARGET_DIR:-${TARGET_ROOT:-/target}};
  case "$lc_target" in /*) ;; *) exit 1 ;; esac;
  case "/${lc_target#/}/" in *'/../'*|*'/./'*|*'//'*) exit 1 ;; esac;
  [ "$lc_target" != / ] || exit 1;
  if ! awk -v p="$lc_target" '$2==p {found=1} END {exit !found}' /proc/mounts; then
    [ "$lc_mode" != strict ]; exit "$?";
  fi;
  # This is also the early-bootstrap fallback when host.env is unavailable.
  lc_state_path=${DIR_VAR_LIB_INSTALLER_STATE:-/var/lib/installer-state};
  [ "$lc_state_path" = /var/lib/installer-state ] || exit 1;
  lc_dest=$lc_target$lc_state_path;
  installer_lifecycle_parent_safe "$lc_dest" || exit 1;
  # This is shared installer state, not a dedicated private log directory.
  # Preserve its existing traversal permissions; each diagnostic is 0600.
  if [ ! -e "$lc_dest" ] && [ ! -L "$lc_dest" ]; then
    (umask 022; mkdir -p "$lc_dest") || exit 1;
  fi;
  [ -d "$lc_dest" ] && [ ! -L "$lc_dest" ] || exit 1;
  case "$(installer_metadata_value "$lc_dest" uid_gid_mode)" in 0:0:700|0:0:750|0:0:755) ;; *) exit 1 ;; esac;
  lc_tmp=;
  trap '[ -z "$lc_tmp" ] || rm -f -- "$lc_tmp"' 0;
  trap 'exit 1' HUP INT TERM;
  lc_status=0;
  for lc_name in first-failure installer.log syslog; do
    case "$lc_name" in
      first-failure) lc_source=$LC_STATE/first-failure ;;
      installer.log) lc_source=${FILE_INSTALLER_LOG:-/tmp/installer.log} ;;
      syslog) lc_source=/var/log/syslog ;;
    esac;
    if [ ! -e "$lc_source" ] && [ ! -L "$lc_source" ]; then
      if [ "$lc_mode" = strict ] && [ "$lc_name" != first-failure ]; then lc_status=1; fi;
      continue;
    fi;
    if [ ! -f "$lc_source" ] || [ -L "$lc_source" ] || [ "$(installer_metadata_value "$lc_source" uid)" != 0 ]; then
      lc_status=1; continue;
    fi;
    lc_output=$lc_dest/$lc_name;
    if [ -e "$lc_output" ] || [ -L "$lc_output" ]; then
      if [ ! -f "$lc_output" ] || [ -L "$lc_output" ] || [ "$(installer_metadata_value "$lc_output" uid_gid_mode_links)" != 0:0:600:1 ]; then
        lc_status=1; continue;
      fi;
    fi;
    lc_tmp=$(mktemp "$lc_dest/.diagnostic.XXXXXX") || exit 1;
    if installer_redact_log_stream <"$lc_source" >"$lc_tmp" &&
       chmod 0600 "$lc_tmp" && mv -fT -- "$lc_tmp" "$lc_output"; then
      lc_tmp=;
    else
      rm -f -- "$lc_tmp"; lc_tmp=; lc_status=1;
    fi;
  done;
  exit "$lc_status";
);
installer_preserve_failure() (
  # The first-failure record and complete redacted streams share the final
  # archive location; never publish an unredacted copy under /var/log.
  installer_persist_diagnostics failure;
);
installer_failure_frontend_prepare() {
  # Use the running cdebconf frontend, including its in-memory template DB.
  # The public Debian shell API is already initialized; it must not exec a
  # second frontend or replace the phase-owned protocol descriptors here.
  db_x_loadtemplatefile "$lf_template" unattended-installer || return 1;
  db_progress STOP || return 1;
  db_clear || return 1;
  db_capb '' || return 1;
  db_settitle "$lf_question" || return 1;
  db_subst "$lf_question" PHASE "$lf_phase" || return 1;
  db_subst "$lf_question" COMPONENT "$lf_component" || return 1;
  db_subst "$lf_question" SOURCE "$lf_source" || return 1;
  db_subst "$lf_question" LINE "$lf_line" || return 1;
  db_subst "$lf_question" OPERATION "$lf_operation" || return 1;
  db_subst "$lf_question" STATUS "$lf_status" || return 1;
  db_fset "$lf_question" seen false || return 1;
  db_input critical "$lf_question" || return 1;
};
installer_failure_frontend() (
  set +e; set +x; set +v; umask 077;
  # FDs 3 and 8 belong to the inherited d-i connection. Never create a new
  # frontend/database writer, guess stdout, or consume a redirected stdin.
  [ -n "${DEBIAN_HAS_FRONTEND:-}" ] && [ -n "${DEBCONF_REDIR:-}" ] || exit 1;
  [ "${INSTALLER_DEBCONF_STDIN_SAVED:-}" = 1 ] || exit 1;
  [ -z "${LC_CHILD_PID:-}" ] || exit 1;
  ( : >&3 <&8 ) 2>/dev/null || exit 1;
  exec 0<&8;
  installer_lifecycle_paths || exit 1;
  case "$LC_STATE" in *[!A-Za-z0-9_./-]*) exit 1 ;; esac;
  # Keep the one-shot claim even after a broken connection or an uncertain
  # reply: nested fatal handlers must not race or retry the same UI mutation.
  lf_dir=$LC_STATE/frontend-error;
  if ! mkdir "$lf_dir" 2>/dev/null; then
    # A previous failed/unfinished presentation is not an acknowledgement.
    # Never retry a potentially desynchronized protocol session.
    [ -d "$lf_dir" ] && [ ! -L "$lf_dir" ] &&
      [ -f "$lf_dir/result" ] && [ ! -L "$lf_dir/result" ] &&
      [ "$(cat "$lf_dir/result")" = acknowledged ]; exit "$?";
  fi;
  printf '%s\n' preparing >"$lf_dir/result" || exit 1;
  lf_phase=unknown; lf_component=unknown; lf_source=unknown;
  lf_line=unknown; lf_operation=unknown; lf_status=unknown;
  lf_record=$LC_STATE/first-failure;
  if [ -f "$lf_record" ] && [ ! -L "$lf_record" ] &&
     [ "$(installer_metadata_value "$lf_record" uid_gid_mode_links)" = "$(id -u):$(id -g):600:1" ] &&
     [ "$(wc -c <"$lf_record")" -le 16384 ]; then
    while IFS='=' read -r lf_key lf_value; do
      # Only bounded structured context is public UI data. Raw failure detail,
      # command lines, credentials, URLs and frontend replies never reach GTK.
      case "$lf_key" in phase|component|source|line|operation|status) ;; *) continue ;; esac;
      case "$lf_value" in ''|*://*|*[!A-Za-z0-9_./:+-]*) lf_value=unavailable ;; esac;
      [ "${#lf_value}" -le 240 ] || lf_value=unavailable;
      case "$lf_key" in
        phase) lf_phase=$lf_value ;; component) lf_component=$lf_value ;;
        source) lf_source=$lf_value ;; line) lf_line=$lf_value ;;
        operation) lf_operation=$lf_value ;; status) lf_status=$lf_value ;;
      esac;
    done <"$lf_record";
  fi;
  lf_question=unattended-installer/fatal-error;
  lf_template=$lf_dir/templates;
  # Native Type:error is an acknowledged GTK installer error dialog (also
  # supported by the text frontend). No target GUI program is needed in d-i.
  # Keep explicit delimiters and printf lines: this library is flattened into
  # preseed shell commands before the first authenticated payload fetch.
  printf '%s\n' 'Template: unattended-installer/fatal-error' 'Type: error' 'Description: Unattended installation failed' ' A required installer operation failed. Installation has stopped.' ' .' ' Phase: ${PHASE}' ' Component: ${COMPONENT}' ' Operation: ${OPERATION}' ' Source: ${SOURCE}:${LINE}' ' Status: ${STATUS}' ' .' ' See terminal 4 for detailed diagnostics. Automatic reboot is disabled.' ' Manual recovery is required; Continue only acknowledges this error.' '' >"$lf_template" || exit 1;
  # Immutable Debian confmodule interface, not a target or checkout path.
  [ -r /usr/share/debconf/confmodule ] || exit 1;
  . /usr/share/debconf/confmodule;
  # Setup must not leave a dead frontend looking like an installer hang.
  # Silence library protocol errors: a malformed reply may contain private data.
  installer_run_bounded 15 installer_failure_frontend_prepare >/dev/null 2>&1 || {
    printf '%s\n' unavailable >"$lf_dir/result"; exit 1;
  };
  printf '%s\n' queued >"$lf_dir/result" || exit 1;
  # GO is intentionally interactive. Never dismiss the error on a timer.
  # Acknowledgement cannot resume any installer operation or automatic reboot.
  if db_go >/dev/null 2>&1; then
    printf '%s\n' acknowledged >"$lf_dir/result"; exit 0;
  fi;
  printf '%s\n' unavailable >"$lf_dir/result";
  exit 1;
);
# A native component owns the live frontend while it waits for its hooks.
# Nested failures can occur with redirected stdin or closed protocol FDs.
# Transfer fatal presentation only to the verified running ancestor, never
# to an arbitrary PID from a stale or inherited environment.
installer_failure_guard_ancestor() (
  lc_guard_pid=${INSTALLER_FAILURE_GUARD_PID:-};
  lc_guard_phase=${INSTALLER_FAILURE_GUARD_PHASE:-};
  case "$lc_guard_pid" in ''|*[!0-9]*|0|1|0*) exit 1 ;; esac;
  [ "${#lc_guard_pid}" -le 10 ] && [ "$lc_guard_pid" != "$$" ] || exit 1;
  case "$lc_guard_phase" in hook-component-*) ;; *) exit 1 ;; esac;
  case "$lc_guard_phase" in *[!A-Za-z0-9_.-]*) exit 1 ;; esac;
  installer_lifecycle_paths || exit 1;
  [ -d "$LC_STATE/$lc_guard_phase.running" ] && [ ! -L "$LC_STATE/$lc_guard_phase.running" ] || exit 1;
  lc_guard_cursor=$$; lc_guard_depth=0;
  while [ "$lc_guard_cursor" -gt 1 ] && [ "$lc_guard_depth" -lt 128 ]; do
    lc_guard_parent=$(awk '/^PPid:/ {print $2}' "/proc/$lc_guard_cursor/status" 2>/dev/null) || exit 1;
    case "$lc_guard_parent" in ''|*[!0-9]*) exit 1 ;; esac;
    [ "$lc_guard_parent" != "$lc_guard_cursor" ] || exit 1;
    [ "$lc_guard_parent" != "$lc_guard_pid" ] || exit 0;
    lc_guard_cursor=$lc_guard_parent;
    lc_guard_depth=$(expr "$lc_guard_depth" + 1) || exit 1;
  done;
  exit 1;
);
installer_failure_guard_notify() (
  installer_failure_guard_ancestor || exit 1;
  installer_lifecycle_paths || exit 1;
  [ -f "$LC_STATE/first-failure" ] && [ ! -L "$LC_STATE/first-failure" ] || exit 1;
  # Publish a handoff only after the nested failure-record writer returned.
  # The parent's immediate post-launch check must not interrupt that writer
  # while its private temporary hardlink is still being removed.
  lc_guard_handoff=$LC_STATE/frontend-handoff-$INSTALLER_FAILURE_GUARD_PID;
  (umask 077; mkdir "$lc_guard_handoff") 2>/dev/null ||
    { [ -d "$lc_guard_handoff" ] && [ ! -L "$lc_guard_handoff" ]; } || exit 1;
  kill -USR1 "$INSTALLER_FAILURE_GUARD_PID";
);
installer_failure_guard_signal() {
  [ "${INSTALLER_FAILURE_GUARD_PID:-}" = "$$" ] || return 0;
  [ -n "${LC_CHILD_PID:-}" ] || return 0;
  lc_guard_handoff=$LC_STATE/frontend-handoff-$$;
  [ -d "$lc_guard_handoff" ] && [ ! -L "$lc_guard_handoff" ] || return 0;
  [ -f "$LC_STATE/first-failure" ] && [ ! -L "$LC_STATE/first-failure" ] || return 0;
  trap '' USR1;
  # Only stop a still-owned direct child. Do not act on a recycled PID.
  lc_guard_child_parent=$(awk '/^PPid:/ {print $2}' "/proc/$LC_CHILD_PID/status" 2>/dev/null) || lc_guard_child_parent=;
  if [ "$lc_guard_child_parent" = "$$" ]; then installer_stop_tree "$LC_CHILD_PID" || :; fi;
  wait "$LC_CHILD_PID" 2>/dev/null || :;
  LC_CHILD_PID=;
  installer_terminal_hold;
};
installer_failure_guard_arm() {
  case "${INSTALLER_PHASE:-}" in hook-component-*) ;; *) return 0 ;; esac;
  installer_failure_guard_ancestor && return 0;
  unset INSTALLER_FAILURE_GUARD_PID INSTALLER_FAILURE_GUARD_PHASE;
  [ -n "${DEBIAN_HAS_FRONTEND:-}" ] && [ -n "${DEBCONF_REDIR:-}" ] &&
    [ "${INSTALLER_DEBCONF_STDIN_SAVED:-}" = 1 ] || return 0;
  ( : >&3 <&8 ) 2>/dev/null || return 0;
  # Install the handler before exporting the owner identity or launching a
  # child. wait is interrupted on failure, not periodically polled on success.
  trap 'installer_failure_guard_signal' USR1;
  INSTALLER_FAILURE_GUARD_PID=$$;
  INSTALLER_FAILURE_GUARD_PHASE=$INSTALLER_PHASE;
  export INSTALLER_FAILURE_GUARD_PID INSTALLER_FAILURE_GUARD_PHASE;
};
installer_terminal_hold() {
  # A nonzero late_command is NOT terminal: preseed_command may swallow it,
  # and finish-install logs most hook failures then continues toward reboot.
  # Do not return to either caller. SIGSTOP the actual main-menu ancestor too,
  # so killing this leaf cannot restart unattended installation work.
  trap '' HUP INT TERM; trap - 0;
  set +e;
  if installer_failure_guard_notify; then
    # Stay stopped at this boundary until the ancestor terminates its owned
    # tree. Native hook runners must not be allowed to swallow the failure.
    # If the owner disappears, fall back to local terminal diagnostics.
    while installer_failure_guard_ancestor; do sleep 1; done;
  fi;
  # The first failure is already recorded in private installer state. Do not
  # block the frontend on a slow or failing target filesystem.
  lc_failure_file=${INSTALLER_RUNTIME_DIR:-/tmp/install-runtime}/state/first-failure;
  if [ -r "$lc_failure_file" ]; then
    printf '\nINSTALLER TERMINAL FAILURE: no further installation or reboot is permitted.\nDiagnostics: %s and %s\n' "$lc_failure_file" "${FILE_INSTALLER_LOG:-/tmp/installer.log}" >&2;
  else
    printf '\nINSTALLER TERMINAL FAILURE: no further installation or reboot is permitted.\nFailure record unavailable; inspect %s\n' "${FILE_INSTALLER_LOG:-/tmp/installer.log}" >&2;
  fi;
  if [ -r "$lc_failure_file" ]; then
    lc_failure_status=$(sed -n 's/^status=//p' "$lc_failure_file" | sed -n '1p');
    lc_failure_component=$(sed -n 's/^component=//p' "$lc_failure_file" | sed -n '1p');
    lc_failure_source=$(sed -n 's/^source=//p' "$lc_failure_file" | sed -n '1p');
    lc_failure_line=$(sed -n 's/^line=//p' "$lc_failure_file" | sed -n '1p');
    lc_failure_operation=$(sed -n 's/^operation=//p' "$lc_failure_file" | sed -n '1p');
    lc_failure_detail=$(sed -n 's/^detail=//p' "$lc_failure_file" | sed -n '1p');
    lc_failure_summary="status=${lc_failure_status:-unknown} component=${lc_failure_component:-unknown} source=${lc_failure_source:-unknown} line=${lc_failure_line:-unknown} operation=${lc_failure_operation:-unknown} detail=${lc_failure_detail:-unknown}";
    printf 'INSTALLER FAILURE DETAIL: %s\n' "$lc_failure_summary" >&2;
  fi;
  if [ -c /dev/console ] && [ -w /dev/console ]; then
    if [ -r "$lc_failure_file" ]; then
      printf '\nINSTALLER TERMINAL FAILURE. Inspect %s; manual recovery required.\n' "$lc_failure_file" >/dev/console;
    else
      printf '\nINSTALLER TERMINAL FAILURE. Failure record unavailable; inspect %s.\n' "${FILE_INSTALLER_LOG:-/tmp/installer.log}" >/dev/console;
    fi;
    [ -n "${lc_failure_summary:-}" ] && printf 'INSTALLER FAILURE DETAIL: %s\n' "$lc_failure_summary" >/dev/console;
  fi;
  if [ -c /dev/tty4 ] && [ -w /dev/tty4 ]; then
    if [ -r "$lc_failure_file" ]; then
      printf '\nINSTALLER TERMINAL FAILURE. Inspect %s; manual recovery required.\n' "$lc_failure_file" >/dev/tty4;
    else
      printf '\nINSTALLER TERMINAL FAILURE. Failure record unavailable; inspect %s.\n' "${FILE_INSTALLER_LOG:-/tmp/installer.log}" >/dev/tty4;
    fi;
    [ -n "${lc_failure_summary:-}" ] && printf 'INSTALLER FAILURE DETAIL: %s\n' "$lc_failure_summary" >/dev/tty4;
  fi;
  # Present the error before stopping main-menu. Otherwise GTK can remain on
  # its last progress screen forever, with the failure visible only on tty4.
  installer_failure_frontend || {
    printf '%s\n' 'Installer frontend error dialog unavailable; diagnostics remain on tty4.' >&2;
    if [ -c /dev/tty4 ] && [ -w /dev/tty4 ]; then
      printf '%s\n' 'Installer frontend error dialog unavailable; manual recovery required.' >/dev/tty4;
    fi;
  };
  # Once the error is acknowledged or unavailable, persist redacted evidence
  # with a deadline. Neither target I/O nor diagnostics gate initial display.
  installer_run_bounded 30 installer_preserve_failure </dev/null || :;
  lc_pid=$$; lc_depth=0;
  while [ "$lc_pid" -gt 1 ] && [ "$lc_depth" -lt 64 ]; do
    lc_name=$(cat "/proc/$lc_pid/comm" 2>/dev/null);
    if [ "$lc_name" = main-menu ]; then kill -STOP "$lc_pid"; break; fi;
    lc_pid=$(awk '/^PPid:/ {print $2}' "/proc/$lc_pid/status" 2>/dev/null);
    case "$lc_pid" in ''|*[!0-9]*) break ;; esac;
    lc_depth=$(expr "$lc_depth" + 1) || break;
  done;
  sync;
  # This is an intentional terminal wait, not a retry loop. No commands that
  # customize the target, run a phase, or reboot occur inside it.
  while :; do sleep 3600; done;
};
installer_lifecycle_now() (
  if [ -r /proc/uptime ]; then
    IFS=' ' read -r lc_now_seconds lc_now_remainder </proc/uptime || exit 1;
    lc_now_seconds=${lc_now_seconds%%.*};
  else
    lc_now_seconds=$(date +%s) || exit 1;
  fi;
  case "$lc_now_seconds" in ''|*[!0-9]*) exit 1 ;; esac;
  printf '%s\n' "$lc_now_seconds";
);
installer_process_zombie() (
  lc_zombie_pid=$1;
  case "$lc_zombie_pid" in ''|*[!0-9]*|0|1) exit 1 ;; esac;
  lc_zombie_state=$(sed -n 's/^State:[[:space:]]*//p' "/proc/$lc_zombie_pid/status" 2>/dev/null) || exit 1;
  case "$lc_zombie_state" in Z*) exit 0 ;; esac;
  exit 1;
);
# Freeze the owned child before enumerating descendants. Frozen parents cannot
# reap/reuse their child PIDs or launch subsequent installer commands. No process
# group, host-wide kill, setsid, Python, or stat applet is needed in busybox-udeb.
installer_stop_tree() (
  # Callers may disable globbing while parsing URLs. The private /proc fallback
  # must still expand its trusted numeric PID pattern. Never inherit noglob here.
  set +f;
  lc_stop_pid=$1; lc_stop_depth=${2:-0};
  case "$lc_stop_depth" in ''|*[!0-9]*) exit 1 ;; esac;
  case "$lc_stop_pid" in ''|*[!0-9]*|0|1) exit 1 ;; esac;
  [ "$lc_stop_depth" -lt 128 ] || exit 1;
  [ -d "/proc/$lc_stop_pid" ] || exit 0;
  installer_process_zombie "$lc_stop_pid" && exit 0;
  kill -STOP "$lc_stop_pid" 2>/dev/null || exit 0;
  lc_children=$(cat "/proc/$lc_stop_pid/task/$lc_stop_pid/children" 2>/dev/null) || {
    # Some kernels omit CONFIG_CHECKPOINT_RESTORE and therefore children.
    lc_children=;
    for lc_proc_status in /proc/[0-9]*/status; do
      lc_proc_parent=$(awk '/^PPid:/ {print $2}' "$lc_proc_status" 2>/dev/null) || continue;
      [ "$lc_proc_parent" = "$lc_stop_pid" ] || continue;
      lc_proc_id=${lc_proc_status%/status}; lc_proc_id=${lc_proc_id##*/};
      lc_children="$lc_children $lc_proc_id";
    done;
  };
  for lc_child in $lc_children; do
    case "$lc_child" in ''|*[!0-9]*) continue ;; esac;
    lc_parent=$(awk '/^PPid:/ {print $2}' "/proc/$lc_child/status" 2>/dev/null);
    [ "$lc_parent" = "$lc_stop_pid" ] || continue;
    lc_stop_next_depth=$(expr "$lc_stop_depth" + 1) || exit 1;
    installer_stop_tree "$lc_child" "$lc_stop_next_depth" || :;
  done;
  kill -KILL "$lc_stop_pid" 2>/dev/null || :;
);

# External commands run as a direct child, with responsive signal traps while
# waiting. Shell child statuses are retained, not replaced by diagnostic output.
# Snapshot stdin in the PARENT before starting an asynchronous list. In ash and
# dash, <&0 on an async command duplicates the /dev/null the shell has already
# installed, not the caller's stdin. d-i uses stdin for cdebconf replies; losing
# it makes confmodule return an empty (illegal) status. FD 9 is launch-local:
# preserve d-i's FDs 3-6, close the extra copy in the child, and let the function
# redirection restore the caller's previous FD 9 on return.
installer_run_supervised() {
  "$@" <&9 9<&- &
  LC_CHILD_PID=$!;
  # A very fast nested failure may notify before the PID assignment. Check
  # the completed handoff receipt once after launch to close that signal race.
  if [ "${INSTALLER_FAILURE_GUARD_PID:-}" = "$$" ]; then installer_failure_guard_signal; fi;
  if wait "$LC_CHILD_PID"; then lc_child_status=0; else lc_child_status=$?; fi;
  LC_CHILD_PID=;
  return "$lc_child_status";
} 9<&0;

# Normalize bounded durations before numeric comparison or child creation.
# test(1) accepts leading zeroes as decimal, while shell arithmetic treats them
# as octal: 0180 passes a range check but raises a fatal ash arithmetic error.
# The bootstrap must not depend on a shell's arithmetic parser at all.
installer_bounded_seconds() (
  lc_seconds=${1-};
  # The wider ceiling is internal to composed deployment operations only.
  case "${2-single}" in
    single) lc_max=900; lc_digits=3 ;;
    deployment) lc_max=7200; lc_digits=4 ;;
    *) exit 125 ;;
  esac;
  case "$lc_seconds" in ''|*[!0-9]*) exit 125 ;; esac;
  while [ "${lc_seconds#0}" != "$lc_seconds" ]; do lc_seconds=${lc_seconds#0}; done;
  [ -n "$lc_seconds" ] && [ "${#lc_seconds}" -le "$lc_digits" ] || exit 125;
  [ "$lc_seconds" -ge 1 ] && [ "$lc_seconds" -le "$lc_max" ] || exit 125;
  printf '%s\n' "$lc_seconds";
);

# Keep ordinary commands and network fetches at the existing 900s ceiling.
# A composed deployment spans multiple individually bounded operations, so its
# outer namespace has a separate hard ceiling. No environment override.
installer_run_bounded() {
  installer_run_bounded_scope single "$@";
};
installer_run_bounded_deployment() {
  installer_run_bounded_scope deployment "$@";
};

# Use integer sleep and a monotonic deadline; no fractional sleep, seq,
# timeout, or setsid applet is needed. Prepare the deadline before starting
# any child. Every error after launch must stop and reap the owned tree.
installer_run_bounded_scope() (
  lc_bound_scope=$1;
  shift;
  lc_limit=$(installer_bounded_seconds "${1-}" "$lc_bound_scope") || exit 125;
  shift;
  [ "$#" -gt 0 ] || exit 125;
  lc_bounded_started=$(installer_lifecycle_now) || exit 125;
  lc_bounded_deadline=$(expr "$lc_bounded_started" + "$lc_limit") || exit 125;
  set -f;
  "$@" <&9 9<&- &
  lc_bounded_pid=$!;
  trap 'installer_stop_tree "$lc_bounded_pid" || :; wait "$lc_bounded_pid" 2>/dev/null || :; exit 129' HUP;
  trap 'installer_stop_tree "$lc_bounded_pid" || :; wait "$lc_bounded_pid" 2>/dev/null || :; exit 130' INT;
  trap 'installer_stop_tree "$lc_bounded_pid" || :; wait "$lc_bounded_pid" 2>/dev/null || :; exit 143' TERM;
  while :; do
    # Reap a completed child, including a zombie not yet reaped by the shell.
    # The deadline is a ceiling, not a required elapsed time.
    if ! kill -0 "$lc_bounded_pid" 2>/dev/null || installer_process_zombie "$lc_bounded_pid"; then
      if wait "$lc_bounded_pid"; then lc_bounded_status=0; else lc_bounded_status=$?; fi;
      exit "$lc_bounded_status";
    fi;
    lc_bounded_now=$(installer_lifecycle_now) || {
      installer_stop_tree "$lc_bounded_pid" || :;
      wait "$lc_bounded_pid" 2>/dev/null || :;
      exit 125;
    };
    if [ "$lc_bounded_now" -ge "$lc_bounded_deadline" ]; then
      # The child may have exited and been reaped while the monotonic clock
      # was read. A zombie and a now-absent PID both mean we must collect
      # the real status, not report an artificial timeout or signal it.
      if ! kill -0 "$lc_bounded_pid" 2>/dev/null || installer_process_zombie "$lc_bounded_pid"; then
        if wait "$lc_bounded_pid"; then lc_bounded_status=0; else lc_bounded_status=$?; fi;
        exit "$lc_bounded_status";
      fi;
      installer_stop_tree "$lc_bounded_pid" || :;
      wait "$lc_bounded_pid" 2>/dev/null || :;
      exit 124;
    fi;
    if ! sleep 1; then
      installer_stop_tree "$lc_bounded_pid" || :;
      wait "$lc_bounded_pid" 2>/dev/null || :;
      exit 125;
    fi;
  done;
) 9<&0;

installer_lifecycle_signal() {
  lc_signal_status=$1;
  trap '' HUP INT TERM;
  installer_record_failure "$lc_signal_status" "${INSTALLER_PHASE:-unknown}" 'supervisor received a termination signal' || :;
  if [ -n "${LC_CHILD_PID:-}" ]; then
    installer_stop_tree "$LC_CHILD_PID" || :;
    wait "$LC_CHILD_PID" 2>/dev/null || :;
    LC_CHILD_PID=;
  fi;
  exit "$lc_signal_status";
};

installer_lifecycle_abort() {
  lc_abort_status=${1:-1};
  lc_abort_component=${2:-${INSTALLER_PHASE:-unknown}};
  lc_abort_detail=${3:-mandatory operation failed};
  if [ "$lc_abort_detail" = 'mandatory operation failed' ]; then
    lc_abort_detail="${lc_abort_detail}; status=${lc_abort_status}; source=${INSTALLER_FAILURE_SOURCE:-unknown}; line=${INSTALLER_FAILURE_LINE:-unknown}; operation=${INSTALLER_FAILURE_OPERATION:-unknown}";
  fi;
  installer_record_failure "$lc_abort_status" "$lc_abort_component" "$lc_abort_detail" || :;
  installer_terminal_hold;
};
installer_lifecycle_exit() {
  lc_exit=$1; trap - 0;
  if [ "$lc_exit" -ne 0 ]; then
    installer_lifecycle_abort "$lc_exit" "${INSTALLER_PHASE:-unknown}" "phase exited unsuccessfully; status=${lc_exit}; source=${INSTALLER_FAILURE_SOURCE:-unknown}; line=${INSTALLER_FAILURE_LINE:-unknown}; operation=${INSTALLER_FAILURE_OPERATION:-unknown}";
  fi;
  if [ -e "${INSTALLER_RUNTIME_DIR:-/tmp/install-runtime}/state/first-failure" ]; then installer_terminal_hold; fi;
  [ "${INSTALLER_LIFECYCLE_COMPLETE:-0}" = 1 ] || installer_lifecycle_abort 125 "${INSTALLER_PHASE:-unknown}" 'phase exited without explicit completion';
};
installer_lifecycle_arm() {
  INSTALLER_PHASE=$1; INSTALLER_LIFECYCLE_ACTIVE=1; INSTALLER_LIFECYCLE_COMPLETE=0;
  export INSTALLER_PHASE INSTALLER_LIFECYCLE_ACTIVE;
  case "$INSTALLER_PHASE" in ''|*[!A-Za-z0-9_.-]*) installer_lifecycle_abort 125 lifecycle 'invalid phase identifier' ;; esac;
  # main-menu may launch a component before the shell confmodule has redirected
  # protocol stdout onto FD 3. Do this before any repository logger captures it.
  # Never unset DEBIAN_HAS_FRONTEND or start a competing database writer.
  if [ -n "${DEBIAN_HAS_FRONTEND:-}" ] && [ -z "${DEBCONF_REDIR:-}" ]; then
    [ -r /usr/share/debconf/confmodule ] || installer_lifecycle_abort 125 debconf 'shell confmodule is unavailable';
    . /usr/share/debconf/confmodule;
  fi;
  # Keep one phase-owned copy of the frontend reply stream. Target-command
  # wrappers, pipelines and class-helper loops may legitimately replace stdin.
  # FDs 3-6 belong to d-i; FD 7 is used by record readers and FD 9 is launch-local.
  # Never overwrite an unrelated open FD or silently recapture redirected stdin.
  if [ -n "${DEBIAN_HAS_FRONTEND:-}" ]; then
    case "${INSTALLER_DEBCONF_STDIN_SAVED:-}" in
      1)
        ( : <&8 ) 2>/dev/null || installer_lifecycle_abort 125 debconf 'saved frontend reply descriptor is unavailable';
        ;;
      '')
        if ( : <&8 ) 2>/dev/null; then
          installer_lifecycle_abort 125 debconf 'frontend reply descriptor 8 is already in use';
        fi;
        ( : <&0 ) 2>/dev/null || installer_lifecycle_abort 125 debconf 'frontend reply stream is unavailable';
        exec 8<&0;
        INSTALLER_DEBCONF_STDIN_SAVED=1;
        export INSTALLER_DEBCONF_STDIN_SAVED;
        ;;
      *) installer_lifecycle_abort 125 debconf 'invalid saved frontend descriptor state' ;;
    esac;
  fi;
  installer_lifecycle_paths || installer_lifecycle_abort 125 lifecycle 'unsafe or unavailable lifecycle state directory';
  trap 'installer_lifecycle_exit "$?"' 0;
  trap 'installer_lifecycle_signal 129' HUP; trap 'installer_lifecycle_signal 130' INT; trap 'installer_lifecycle_signal 143' TERM;
  [ ! -e "$LC_STATE/first-failure" ] && [ ! -L "$LC_STATE/first-failure" ] || installer_terminal_hold;
};
installer_lifecycle_begin() {
  installer_lifecycle_arm "$1";
  # A completed phase is a no-op; an interrupted phase must never be guessed
  # resumable (particularly partman). Both decisions precede target changes.
  if [ -f "$LC_STATE/$INSTALLER_PHASE.done" ] && [ ! -L "$LC_STATE/$INSTALLER_PHASE.done" ]; then
    INSTALLER_LIFECYCLE_COMPLETE=1; return 10;
  fi;
  mkdir "$LC_STATE/$INSTALLER_PHASE.running" 2>/dev/null || installer_lifecycle_abort 125 "$INSTALLER_PHASE" 'interrupted or concurrent invocation';
};
installer_lifecycle_complete() {
  installer_lifecycle_paths || installer_lifecycle_abort 125 lifecycle 'cannot publish completion';
  [ ! -e "$LC_STATE/first-failure" ] || installer_terminal_hold;
  lc_done=$(mktemp "$LC_STATE/.done.XXXXXX") || installer_lifecycle_abort 125 lifecycle 'cannot stage completion';
  printf 'phase=%s\nstate=complete\n' "$INSTALLER_PHASE" >"$lc_done" || installer_lifecycle_abort 125 lifecycle 'cannot write completion';
  chmod 0600 "$lc_done" && mv -f "$lc_done" "$LC_STATE/$INSTALLER_PHASE.done" || installer_lifecycle_abort 125 lifecycle 'cannot publish completion';
  rmdir "$LC_STATE/$INSTALLER_PHASE.running" 2>/dev/null || :;
  INSTALLER_LIFECYCLE_COMPLETE=1;
};
installer_guard_hook() (
  set -eu; umask 077;
  lc_hook=$1; lc_group=$2;
  installer_lifecycle_paths || exit 1;
  case "$LC_ROOT" in *[!A-Za-z0-9_./-]*) exit 1 ;; esac;
  lc_name=${lc_hook##*/}; lc_id=hook-$lc_group-$lc_name;
  case "$lc_id" in *[!A-Za-z0-9_.-]*) exit 1 ;; esac;
  [ -f "$lc_hook" ] && [ ! -L "$lc_hook" ] || exit 1;
  if grep -Fqx '# INSTALLER_GUARDED_HOOK_V1' "$lc_hook"; then exit 0; fi;
  lc_runner=$LC_ROOT/bootstrap/guard-hook.sh;
  [ -x "$lc_runner" ] && [ ! -L "$lc_runner" ] || exit 1;
  lc_backup_dir=$LC_ROOT/bootstrap/supervised/$lc_id;
  lc_backup=$lc_backup_dir/$lc_name;
  mkdir -p "$lc_backup_dir" || exit 1;
  chmod 0700 "$lc_backup_dir" || exit 1;
  if [ -e "$lc_backup" ] || [ -L "$lc_backup" ]; then
    [ -f "$lc_backup" ] && [ ! -L "$lc_backup" ] && cmp -s "$lc_hook" "$lc_backup" || exit 1;
  else
    lc_tmp=$(mktemp "$lc_backup_dir/.original.XXXXXX") || exit 1;
    cp "$lc_hook" "$lc_tmp" && chmod 0700 "$lc_tmp" && mv "$lc_tmp" "$lc_backup" || exit 1;
  fi;
  lc_tmp=$(mktemp "${lc_hook}.guard.XXXXXX") || exit 1;
  trap 'rm -f "$lc_tmp"' 0;
  printf '#!/bin/sh\n# INSTALLER_GUARDED_HOOK_V1\nexec "%s" "%s" "%s" "$@"\n' "$lc_runner" "$lc_id" "$lc_backup" >"$lc_tmp" || exit 1;
  chmod 0755 "$lc_tmp" && mv -f "$lc_tmp" "$lc_hook" || exit 1;
);
