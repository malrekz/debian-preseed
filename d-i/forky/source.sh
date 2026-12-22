#!/bin/sh
# Repository transport. POSIX shell; wget-udeb supplies controlled redirects.
# The bootstrap core is embedded by tools/build.py, not maintained twice.
# BEGIN BOOTSTRAP CORE
# BEGIN EMBEDDED LIFECYCLE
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
# END EMBEDDED LIFECYCLE
source_error() {
  printf '[repository] fatal: %s\n' "$*" >&2;
  if [ -w /dev/tty4 ] && [ -c /dev/tty4 ]; then printf '[repository] fatal: %s\n' "$*" >/dev/tty4; fi;
  if command -v logger >/dev/null 2>&1; then logger -t preseed-repository "fatal: $*" 2>/dev/null || :; fi;
  return 1;
};
source_cmdline_registered_credential() {
  case "${1:-}" in
    wifi_interface|wifi_essid|wifi_security|wifi_cidr|wifi_wep|netcfg/wireless_wpa|wireless_wpa|wifi_wpa|fruux_username|fruux_password|primary_username|primary_user|primary_fullname|primary_password|primary_gpg_passphrase|git_ssh_passphrase|shim_signed_passphrase|dns_upstream_tls_ca_name_custom|root_password|crowdsec_token|crowdsec_enroll_token|crowdsec_attachment_key|urlhaus_authkey|tailscale_authkey|tailscale_auth_key|filen_priv_email|filen_priv_password|filen_priv_2fa_seed|filen_offsec_email|filen_offsec_password|filen_offsec_2fa_seed|telegram_chat_id|telegram_api_key|ntfy_topic|ntfy_access_token|cf_r2_access_key|cf_r2_secret_key|obs_username|obs_password|ci_github_token|ci_gitlab_token|technitium_username|technitium_password|technitium_web_username|technitium_web_password|technitium_tls_passphrase|technitium_backup_passphrase)
      return 0 ;;
  esac;
  return 1;
};
source_cmdline_secret_key() {
  case "${1:-}" in
    # Selectors and descriptive identity fields are safe to carry in the
    # kernel command line. Registered credential fields fall through to the
    # secret filter below and are accepted only from /preseed.env.
    wifi_interface|wifi_essid|wifi_security|wifi_cidr|primary_username|primary_user|primary_fullname|\
    dns_upstream_tls_ca_name_custom|\
    fruux_username|filen_priv_email|filen_offsec_email|telegram_chat_id|obs_username|\
    technitium_username|technitium_web_username)
      return 1 ;;
  esac;
  source_cmdline_registered_credential "${1:-}" && return 0;
  case "${1:-}" in
    # Unknown password/passphrase names are filtered just like unknown token
    # names. Registered account and Wi-Fi keys returned above remain available.
    password|passphrase|*[._/-]password*|*[._/-]passphrase*|*[._/-]psk*)
      return 0 ;;
    crowdsec_token|crowdsec_enroll_token|crowdsec_attachment_key|urlhaus_authkey|tailscale_authkey|tailscale_auth_key|filen_priv_2fa_seed|filen_offsec_2fa_seed|telegram_api_key|ntfy_topic|ntfy_access_token|cf_r2_access_key|cf_r2_secret_key|ci_github_token|ci_gitlab_token|token|secret|psk|key|credential|*[._/-]token*|*[._/-]secret*|*[._/-]psk*|*[._/-]key*|*[._/-]credential*|*authkey*)
      return 0 ;;
  esac;
  return 1;
};
# Compatibility name retained for the transport entrypoint; every secret
# argument is silently filtered from the forwarded cmdline.
source_cmdline_reject_secrets() (
  set -f;
  IFS=' ';
  source_cmdline_filtered=;
  for source_cmdline_arg in $1; do
    source_cmdline_key=${source_cmdline_arg%%=*};
    if source_cmdline_secret_key "$source_cmdline_key"; then
      continue;
    fi;
    source_cmdline_filtered="${source_cmdline_filtered:+$source_cmdline_filtered }$source_cmdline_arg";
  done;
  printf '%s\n' "$source_cmdline_filtered";
);
source_cmdline() {
  if [ "${INSTALLER_CMDLINE+x}" = x ]; then
    source_cmdline_reject_secrets "$INSTALLER_CMDLINE";
  else
    source_cmdline_value=$(cat /proc/cmdline 2>/dev/null || :);
    source_cmdline_reject_secrets "$source_cmdline_value";
  fi;
};
# Freeze the generated shared.env default before the first repository fetch.
# An explicit operator boot argument overrides it. The private receipt is
# independent of exported shell variables and remains available to every hook.
source_installation_mode_with_default() (
  set -f;
  selection=$1; count=0;
  case "$selection" in online|prefer-offline|offline) ;; *) source_error 'invalid compiled installation mode'; exit 1 ;; esac;
  tokens=$(source_cmdline) || exit 1;
  for token in $tokens; do
    case "$token" in
      installation_mode=*) selection=${token#*=}; count=$((count+1)) ;;
    esac;
  done;
  [ "$count" -le 1 ] || { source_error 'duplicate installation_mode boot argument'; exit 1; };
  case "$selection" in online|prefer-offline|offline) printf '%s\n' "$selection" ;; *) source_error 'installation_mode must be online, prefer-offline or offline'; exit 1 ;; esac;
);
source_installation_mode_freeze() (
  umask 077;
  installer_lifecycle_paths || exit 1;
  selection=$(source_installation_mode_with_default "$1") || exit 1;
  receipt=$LC_STATE/installation-mode-requested;
  if [ -e "$receipt" ] || [ -L "$receipt" ]; then
    [ "$(source_installation_mode_requested)" = "$selection" ] || { source_error 'installation mode changed after bootstrap'; exit 1; };
    exit 0;
  fi;
  temp=$(mktemp "$LC_STATE/.installation-mode-requested.XXXXXX") || exit 1;
  trap 'rm -f "$temp"' 0;
  printf '%s\n' "$selection" >"$temp" && chmod 0600 "$temp" && mv -f "$temp" "$receipt" || exit 1;
);
source_installation_mode_requested() (
  receipt=${INSTALLER_RUNTIME_DIR:-/tmp/install-runtime}/state/installation-mode-requested;
  if [ -e "$receipt" ] || [ -L "$receipt" ]; then
    [ -f "$receipt" ] && [ ! -L "$receipt" ] && [ "$(installer_metadata_value "$receipt" uid_gid_mode_links)" = 0:0:600:1 ] || exit 1;
    choice=$(cat "$receipt") || exit 1;
    case "$choice" in online|prefer-offline|offline) printf '%s\n' "$choice" ;; *) exit 1 ;; esac;
  else
    source_installation_mode_with_default online;
  fi;
);
source_installation_mode_effective() (
  requested=$(source_installation_mode_requested) || exit 1;
  receipt=${INSTALLER_RUNTIME_DIR:-/tmp/install-runtime}/state/installation-mode;
  if [ -e "$receipt" ] || [ -L "$receipt" ]; then
    [ -f "$receipt" ] && [ ! -L "$receipt" ] && [ "$(installer_metadata_value "$receipt" uid_gid_mode_links)" = 0:0:600:1 ] || exit 1;
    choice=$(cat "$receipt") || exit 1;
    case "$requested:$choice" in online:online|prefer-offline:prefer-offline|offline:offline) printf '%s\n' "$choice" ;; *) exit 1 ;; esac;
  else
    printf '%s\n' "$requested";
  fi;
);
# Offline pins are operator-supplied boot inputs, never selected by cache
# contents. Absence, duplicate declarations and malformed pins are distinct
# from a valid explicit identity.
source_offline_pin() (
  set -f;
  case "$1" in offline_snapshot_sha256|offline_git_codex_sha256|offline_git_obsidian_sha256|offline_git_netscape_sha256) ;; *) exit 2 ;; esac;
  name=$1; value=; count=0;
  tokens=$(source_cmdline) || exit 2;
  for token in $tokens; do
    case "$token" in "$name="*) value=${token#*=}; count=$((count+1)) ;; esac;
  done;
  [ "$count" -ne 0 ] || exit 1;
  [ "$count" -eq 1 ] || exit 2;
  case "$value" in ''|*[!a-f0-9]*) exit 2 ;; esac;
  [ "${#value}" -eq 64 ] || exit 2;
  printf '%s\n' "$value";
);
source_network_acquisition_allowed() (
  mode=$(source_installation_mode_effective) || exit 1;
  case "$mode" in online|prefer-offline) exit 0 ;; *) exit 1 ;; esac;
);
source_state_key() {
  # Small selector/device identity keys only. Never read or verify payload files
  # with this helper; installer asset publication performs no content hashing.
  if command -v sha256sum >/dev/null 2>&1; then sha256sum; else busybox sha256sum; fi;
};
source_sha256() {
  # Content verification is distinct from path/device indexing. This helper
  # reads protected acquisition bytes once at their owning trust boundary.
  if command -v sha256sum >/dev/null 2>&1; then sha256sum; else busybox sha256sum; fi;
};
source_verify_sha256() (
  set -eu;
  source_verify_file=$1; source_verify_expected=$2; source_verify_label=$3;
  case "$source_verify_expected" in ''|*[!a-f0-9]*) source_error 'invalid trusted SHA-256 pin'; exit 1 ;; esac;
  [ "${#source_verify_expected}" -eq 64 ] && [ -f "$source_verify_file" ] && [ ! -L "$source_verify_file" ] || exit 1;
  source_verify_actual=$(source_sha256 <"$source_verify_file") || exit 1;
  source_verify_actual=${source_verify_actual%% *};
  [ "$source_verify_actual" = "$source_verify_expected" ] || {
    source_error "$source_verify_label SHA-256 differs from trusted preseed pin"; exit 1;
  };
);
source_monotonic_seconds() (
  IFS=' ' read -r seconds remainder </proc/uptime || exit 1;
  seconds=${seconds%%.*};
  case "$seconds" in ''|*[!0-9]*) exit 1 ;; esac;
  [ "${#seconds}" -le 12 ] || exit 1;
  printf '%s\n' "$seconds";
);
source_effective_url() {
  awk -v initial="$1" 'function join(b,l, a,n,i,out,scheme,host,path,q) { if(l ~ /^[A-Za-z][A-Za-z0-9+.-]*:\/\//) return l; if(l ~ /^[A-Za-z][A-Za-z0-9+.-]*:/) return l; scheme=b; sub(/:.*/,"",scheme); host=b; sub(/^[A-Za-z][A-Za-z0-9+.-]*:\/\//,"",host); sub(/\/.*/,"",host); if(l ~ /^\/\//) return scheme ":" l; sub(/[?#].*/,"",b); if(l ~ /^\//) path=l; else if(l ~ /^\?/) return b l; else {path=b; sub(/^[A-Za-z][A-Za-z0-9+.-]*:\/\/[^\/]+/,"",path); sub(/[^\/]*$/,"",path); path=path l}; q=path; sub(/^[^?#]*/,"",q); sub(/[?#].*/,"",path); n=split(path,a,"/"); out=""; for(i=1;i<=n;i++){if(a[i]=="" || a[i]==".") continue; if(a[i]=="..") sub(/\/[^\/]*$/,"",out); else out=out "/" a[i]}; return scheme "://" host out q } BEGIN {url=initial; count=0} {line=$0; sub(/^[ \t]+/,"",line); if(tolower(line) ~ /^location:/) {sub(/^[^:]*:[ \t]*/,"",line); sub(/\r$/,"",line); sub(/[ \t]+\[following\].*$/,"",line); sub(/[ \t]+$/,"",line); nexturl=join(url,line); if(nexturl != "") url=nexturl; count++}} END {if(count>50) exit 1; print url}' "$2";
};
source_url_authority() {
  source_url_value=$1;
  case "$source_url_value" in
    http://*) source_url_scheme=http; source_url_authority_value=${source_url_value#http://} ;;
    https://*) source_url_scheme=https; source_url_authority_value=${source_url_value#https://} ;;
    *) source_error 'transport URL has an unsupported scheme'; return 1 ;;
  esac;
  source_url_authority_value=${source_url_authority_value%%/*};
  source_url_authority_value=${source_url_authority_value%%[\?#]*};
  case "$source_url_authority_value" in
    ''|*@*|*\[*|*\]*|*[!A-Za-z0-9.:-]*)
      source_error 'transport URL has an unsafe authority'; return 1 ;;
  esac;
  source_url_host=${source_url_authority_value%%:*};
  if [ "$source_url_authority_value" != "$source_url_host" ]; then
    source_url_port=${source_url_authority_value#*:};
    case "$source_url_port" in ''|*[!0-9]*) source_error 'transport URL has an invalid port'; return 1 ;; esac;
    case "$source_url_port" in ???????????*)
      source_error 'transport URL has an invalid port'; return 1 ;;
    esac;
    # Normalize leading zeroes before the bounded decimal comparison.  The
    # installer shell must accept ordinary values such as :08000 while never
    # handing an oversized or octal-looking token to test(1).
    source_url_port_decimal=$source_url_port;
    while [ "${source_url_port_decimal#0}" != "$source_url_port_decimal" ]; do
      source_url_port_decimal=${source_url_port_decimal#0};
    done;
    [ -n "$source_url_port_decimal" ] || {
      source_error 'transport URL has an invalid port'; return 1;
    };
    case "$source_url_port_decimal" in ??????*)
      source_error 'transport URL has an invalid port'; return 1 ;;
    esac;
    # This function runs in the preseed's embedded bootstrap before the
    # target-path placeholder renderer is available.  `/dev/null` is the
    # installer-provided fixed device interface and must remain literal here.
    [ "$source_url_port_decimal" -le 65535 ] 2>/dev/null || {
      source_error 'transport URL has an invalid port'; return 1;
    };
  fi;
  source_url_host=$(printf '%s' "$source_url_host" |
    tr 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' 'abcdefghijklmnopqrstuvwxyz');
  case "$source_url_host" in
    ''|.*|*.|*..*|*[!a-z0-9.-]*)
      source_error 'transport URL has an invalid host'; return 1 ;;
  esac;
  printf '%s\n' "$source_url_host";
};
source_validate_effective_url() {
  source_requested_url=$1;
  source_effective_candidate=$2;
  source_redirect_scope=$3;
  source_url_authority "$source_requested_url" >/dev/null || return 1;
  source_requested_scheme=${source_requested_url%%:*};
  source_effective_scheme=${source_effective_candidate%%:*};
  source_url_authority "$source_effective_candidate" >/dev/null || return 1;
  if [ "$source_redirect_scope" = external ] ||
      [ "$source_requested_scheme" = https ]; then
    [ "$source_effective_scheme" = https ] || {
      source_error 'transport redirect would downgrade HTTPS'; return 1;
    };
  fi;
};
source_seed_base_from_effective() (
  value=$1;
  value=${value%%\#*}; value=${value%%\?*};
  case "$value" in */*.cfg) value=${value%/*} ;; esac;
  while [ "$value" != / ] && [ "${value%/}" != "$value" ]; do value=${value%/}; done;
  case "$value" in http://*|https://*) printf '%s\n' "$value" ;; *) source_error 'unsupported effective preseed source'; exit 1 ;; esac;
);
source_http_get() (
  set -eu;
  umask 077;
  url=$1; destination=$2; effective=${3:-}; redirect_scope=${4:-repository};
  case "$redirect_scope" in repository|seed|external) ;; *) source_error 'invalid transport redirect scope'; exit 125 ;; esac;
  source_network_acquisition_allowed || { source_error 'offline policy prohibits network acquisition'; exit 125; };
  read_timeout=$(installer_bounded_seconds "${INSTALLER_FETCH_TIMEOUT:-45}") || {
    source_error 'INSTALLER_FETCH_TIMEOUT must be 1 through 900 integer seconds' || :; exit 125;
  };
  wall_timeout=$(installer_bounded_seconds "${INSTALLER_FETCH_WALL_TIMEOUT:-180}") || {
    source_error 'INSTALLER_FETCH_WALL_TIMEOUT must be 1 through 900 integer seconds' || :; exit 125;
  };
  case "$url" in http://*|https://*) ;; *) source_error 'unsupported transport scheme'; exit 1 ;; esac;
  if [ "$redirect_scope" = external ]; then
    case "$url" in https://*) ;; *) source_error 'external downloads require HTTPS'; exit 1 ;; esac;
  fi;
  command -v wget >/dev/null 2>&1 || { source_error 'wget is required in the installer'; exit 1; };
  mkdir -p "$(dirname "$destination")" || exit 1;
  temp=$(mktemp "${destination}.part.XXXXXX") || exit 1; headers=${temp}.headers;
  trap 'rm -f "$temp" "$headers"' 0;
  trap 'exit 130' INT; trap 'exit 143' TERM; trap 'exit 129' HUP;
  # GNU wget offers configuration suppression and retry control; BusyBox wget
  # has neither config files nor its own retry loop. Its internal TLS backend
  # does not authenticate peers, so it is supported for explicit HTTP only.
  # This wrapper remains the sole retry owner.
  source_wget_help=$(wget --help 2>&1) || exit 125;
  source_validate_effective_url "$url" "$url" "$redirect_scope" || exit 1;
  case "$source_wget_help" in
    *--no-config*)
      set -- wget --no-config -S -T "$read_timeout" -O "$temp" --tries=1;
      case "$url" in
        https://*)
          case "$source_wget_help" in
            *--https-only*) set -- "$@" --https-only ;;
            *) source_error 'HTTPS requires a downloader that can reject insecure redirects'; exit 125 ;;
          esac
          ;;
      esac
      ;;
    *)
      case "$url" in https://*) source_error 'HTTPS requires certificate-verifying GNU wget and configured CA trust'; exit 125 ;; esac;
      set -- wget -S -T "$read_timeout" -O "$temp" ;;
  esac;
  # Requested HTTPS uses GNU wget's certificate verification.
  # The installer image must supply its CA trust; there is no insecure retry.
  # Local/LAN HTTP seeds retain their operator trust model. Executed source,
  # archive and manifest bytes are separately compared with the trusted preseed
  # pins at acquisition; a neighboring checksum download is not authentication.
  # One deadline covers every transfer attempt and retry.
  started=$(source_monotonic_seconds) || exit 125;
  deadline=$(expr "$started" + "$wall_timeout") || exit 125;
  attempts=0;
  success=false; fetch_status=1;
  for attempt in 1 2 3; do
    now=$(source_monotonic_seconds) || exit 125;
    remaining=$(expr "$deadline" - "$now") || :;
    if [ "$remaining" -le 0 ]; then fetch_status=124; break; fi;
    attempts=$(expr "$attempts" + 1);
    if installer_run_bounded "$remaining" "$@" "$url" >"$headers" 2>&1; then
      success=true; break;
    else fetch_status=$?; fi;
    # Invalid options, local I/O and supervisor errors do not become valid by
    # retrying. Retry only potentially transient failures.
    case "$fetch_status" in 2|3|5|6|125|126|127|129|130|143) break ;; esac;
    if grep -Eq 'HTTP/[0-9.]+ (401|403|404|410)' "$headers"; then break; fi;
    [ "$attempt" -eq 3 ] || sleep 1;
  done;
  if [ "$success" != true ]; then
    # Never follow an existing diagnostic symlink or lose the downloader's
    # status behind a generic fetch error. The first failure owns the record.
    { printf 'status=%s\nattempts=%s\n' "$fetch_status" "$attempts"; cat "$headers"; } >"$temp";
    chmod 0600 "$temp" && mv -f "$temp" "${destination}.fetch-error" || :;
    source_error "repository HTTP fetch failed status=$fetch_status attempts=$attempts; response details: ${destination}.fetch-error" || :;
    exit "$fetch_status";
  fi;
  resolved=$(source_effective_url "$url" "$headers") || { source_error 'cannot determine the effective preseed URL'; exit 1; };
  source_validate_effective_url "$url" "$resolved" "$redirect_scope" || exit 1;
  chmod 0600 "$temp" && mv -f "$temp" "$destination" || exit 1;
  if [ -n "$effective" ]; then printf '%s\n' "$resolved" >"$effective"; chmod 0600 "$effective"; fi;
);
source_validate_relative() {
  # The payload validator runs before repo.env can be selected and
  # parsed. Keep this one space-bearing archive member in the immutable
  # bootstrap protocol; tools/build.py carries the matching allow-list entry.
  # All other paths stay space-free and repository-relative.
  case "${1:-}" in
    'hooks/target/etc/skel-desktop/.config/vivaldi/Local State') ;;
    ''|/*|*[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._/@+-]*) source_error 'unsafe repository-relative path'; return 1 ;;
  esac;
  case "/$1/" in */../*|*/./*|*//*) source_error 'repository path contains traversal or empty components'; return 1 ;; esac;
};
source_validate_selector_path() {
  source_selector_name=$1;
  source_selector_value=$2;
  [ -n "$source_selector_value" ] || {
    source_error "${source_selector_name} is unset in selected repo.env"; return 1;
  };
  source_validate_relative "$source_selector_value" || {
    source_error "${source_selector_name} is unsafe in selected repo.env"; return 1;
  };
};
source_transfer() (
  set -eu;
  base=$1; rel=$2; destination=$3;
  source_validate_relative "$rel" || exit 1;
  case "$base" in
    /*)
      candidate=${base%/}/$rel;
      [ -f "$candidate" ] && [ ! -L "$candidate" ] || { source_error "missing or non-regular repository file: $rel"; exit 1; };
      canonical=$(readlink -f "$candidate") || exit 1; root=$(readlink -f "$base") || exit 1;
      case "$canonical" in "${root%/}/"*) ;; *) source_error 'repository file escapes source root'; exit 1 ;; esac;
      mkdir -p "$(dirname "$destination")" || exit 1; temp=$(mktemp "${destination}.part.XXXXXX") || exit 1;
      trap 'rm -f "$temp"' 0; cp "$candidate" "$temp" && chmod 0600 "$temp" && mv -f "$temp" "$destination" || exit 1 ;;
    http://*|https://*) source_http_get "${base%/}/$rel" "$destination" ;;
    *) source_error 'unsupported repository source'; exit 1 ;;
  esac;
);
source_validate_target_suite() (
  set -eu;
  source_requested_suite=${INSTALLER_SUITE:-};
  case "$source_requested_suite" in forky|trixie) ;; *) source_error 'requested installer suite is unknown'; exit 1 ;; esac;
  case "${1:-}" in /*|http://*|https://*) ;; *) source_error 'unsupported target repository source'; exit 1 ;; esac;
);
source_resolve_seed() (
  set -eu;
  set -f;
  runtime=${INSTALLER_RUNTIME_DIR:-/tmp/install-runtime}; boot=$runtime/bootstrap;
  installer_lifecycle_paths || { source_error 'unsafe or unavailable installer runtime root'; exit 1; };
  umask 077; mkdir -p "$boot" || exit 1;
  [ "$(installer_metadata_value "$boot" uid)" = "$(id -u)" ] || exit 1;
  [ "$(installer_metadata_value "$boot" mode)" = 700 ] || exit 1;
  if [ -s "$boot/seed.file" ] && [ -s "$boot/seed.url" ]; then source_error 'ambiguous persisted repository source'; exit 1; fi;
  for kind in file url; do
    if [ -s "$boot/seed.$kind" ]; then
      source_persisted_base=$(cat "$boot/seed.$kind");
      source_validate_target_suite "$source_persisted_base" || exit "$?";
      printf '%s\n' "$source_persisted_base";
      exit 0;
    fi;
  done;
  url=; file=;
  source_cmdline_value=$(source_cmdline) || exit "$?";
  for item in $source_cmdline_value; do
    case "$item" in
      url=*|preseed/url=*) value=${item#*=}; [ -z "$url" ] || [ "$url" = "$value" ] || { source_error 'conflicting url= parameters'; exit 1; }; url=$value ;;
      file=*|preseed/file=*) value=${item#*=}; [ -z "$file" ] || [ "$file" = "$value" ] || { source_error 'conflicting file= parameters'; exit 1; }; file=$value ;;
    esac;
  done;
  if [ -z "$url$file" ] && command -v debconf-get >/dev/null 2>&1; then url=$(debconf-get preseed/url 2>/dev/null || :); file=$(debconf-get preseed/file 2>/dev/null || :); fi;
  if [ -z "$url$file" ] && [ -r /var/run/preseed.last_location ]; then url=$(cat /var/run/preseed.last_location); fi;
  [ -z "$url" ] || [ -z "$file" ] || { source_error 'specify either file= or url=, not both'; exit 1; };
  case "$url" in /*) file=$url; url= ;; file://localhost/*) file=/${url#file://localhost/}; url= ;; file:///*) file=${url#file://}; url= ;; esac;
  if [ -n "$file" ]; then
    case "$file" in /*) ;; *) source_error 'file= must name an absolute preseed file'; exit 1 ;; esac;
    [ -f "$file" ] || { source_error 'file= does not name a readable preseed file'; exit 1; };
    case "/${file#/}/" in */../*|*//*) source_error 'local frontend path contains traversal'; exit 1 ;; esac;
    file=$(readlink -f "$file");
    base=${file%/*}; [ -n "$base" ] || base=/;
    printf '%s\n' "$base" >"$boot/seed.file";
  elif [ -n "$url" ]; then
    # d-i gives /./ a special auto-install-root meaning. Preserve it before
    # URL normalization; it never relaxes class/member traversal validation.
    case "$url" in */./*)
      auto_root=${url%%/./*}; auto_leaf=${url#*/./};
      case "$auto_leaf" in */./*) source_error 'multiple auto-install root markers'; exit 1 ;; esac;
      printf '%s\n' "$auto_root" >"$boot/auto-install.root";
      url=$auto_root/$auto_leaf ;;
    esac;
    source_http_get "$url" "$boot/seed.document" "$boot/seed.effective-url" seed || exit "$?";
    resolved=$(cat "$boot/seed.effective-url");
    base=$(source_seed_base_from_effective "$resolved") || exit 1;
    printf '%s\n' "$base" >"$boot/seed.url";
  else source_error 'no repository source: pass file=, preseed/file=, url=, or preseed/url='; exit 1;
  fi;
  source_validate_target_suite "$base" || exit "$?";
  for state in "$boot/seed.file" "$boot/seed.url" "$boot/seed.effective-url"; do [ ! -f "$state" ] || chmod 0600 "$state"; done; printf '%s\n' "$base";
);
# END BOOTSTRAP CORE

# Payload-only helpers stay outside the single-line embedded bootstrap. A
# here-document needs its physical newlines and cannot be flattened into it.
# One data-only loader is shared by preseed, bootstrap and common adapters.
# The supported vocabulary contains configuration and shared roots, never an
# inventory of source files. read assigns a validated variable name as data;
# neither eval nor dot sourcing evaluates configuration as shell code.
source_load_repo_env() {
  source_repo_input=$1
  [ -f "$source_repo_input" ] && [ ! -L "$source_repo_input" ] && [ -r "$source_repo_input" ] || {
    source_error 'repository environment is not a direct readable file'; return 1;
  }
  case "${INSTALLER_SUITE:-}" in forky|trixie) ;; *) source_error 'repository environment requires a supported suite'; return 1 ;; esac
  source_repo_supported='REPOSITORY_FAMILIES REPOSITORY_NAME DEBIAN_APT_PREFERENCES DEBIAN_DEFAULT_CLASSES DIR_REPO_ROOT DIR_REPO_BUILD_STATE DIR_OFFLINE_WORK DIR_CATALOG DIR_CATALOG_COMPILED DIR_FRONTENDS DIR_FRONTEND DIR_CLASSES DIR_REPO_DI DIR_REPO_HOOKS DIR_REPO_HOSTS DIR_REPO_SCRIPTS DIR_CLASSES_AUTO DIR_CLASSES_PROFILE DIR_CLASSES_PROFILE_DESKTOP DIR_CLASSES_PROFILE_SERVER DIR_CLASSES_SELECT DIR_REPO_DEBIAN DIR_HOOKS_INSTALLER DIR_HOOKS_TARGET DIR_HOSTS_PROFILES DIR_HOSTS_PROFILES_DESKTOP DIR_HOSTS_PROFILES_SERVER DIR_HOSTS_PROFILES_TEMPLATES DIR_HOSTS_THEMES DIR_SCRIPTS_COMMON DIR_SCRIPTS_DESKTOP DIR_SCRIPTS_EARLY DIR_SCRIPTS_FIRSTBOOT DIR_SCRIPTS_LATE DIR_SCRIPTS_PARTMAN DIR_SCRIPTS_PRESEED DIR_SCRIPTS_RUNTIME DIR_TARGET_DATA DIR_TARGET DIR_TARGET_USR DIR_SCRIPTS_COMMON_MODULES DIR_SCRIPTS_DESKTOP_COMPONENTS DIR_SCRIPTS_DESKTOP_TEMPLATES DIR_SCRIPTS_LATE_DEVOPS DIR_SCRIPTS_LATE_SSH DIR_SCRIPTS_RUNTIME_MODULES DIR_SCRIPTS_RUNTIME_TEMPLATES DIR_TARGET_CONFIG DIR_TARGET_DOCS DIR_TARGET_APPARMOR DIR_TARGET_AA DIR_FRONTEND_HOOKS DIR_FRONTEND_TARGET DIR_FRONTEND_TARGET_ETC DIR_TARGET_APT DIR_TARGET_APT_APT_CONF_D DIR_TARGET_CROWDSEC_ROOT DIR_TARGET_CROWDSEC DIR_TARGET_DEFAULT DIR_TARGET_FAIL2BAN DIR_TARGET_LABWC DIR_TARGET_MODPROBE_D DIR_TARGET_NFTABLES_ROOT DIR_TARGET_NFTABLES DIR_TARGET_SKEL DIR_TARGET_SYSCTL_D DIR_TARGET_SYSTEMD DIR_TARGET_SYSTEMD_COMMON DIR_TARGET_SYSTEMD_DESKTOP DIR_TARGET_SYSTEMD_SERVER DIR_TARGET_COMMON_UNIT DIR_TARGET_TMPFILES_D DIR_TARGET_USR_LOCAL DIR_TARGET_CONFIG_PODMAN DIR_TARGET_DEFAULT_GRUB_D DIR_TARGET_LABWC_3PROXY DIR_TARGET_NFTABLES_PROFILES DIR_TARGET_NFTABLES_SERVICES DIR_TARGET_SKEL_CONFIG DIR_TARGET_UNIT DIR_TARGET_USER_UNIT DIR_TARGET_BIN DIR_TARGET_LIB DIR_TARGET_LIBEXEC DIR_TARGET_SBIN DIR_TARGET_SHARE DIR_TARGET_CONFIG_PODMAN_TEMPLATES DIR_TARGET_SKEL_VIVALDI DIR_TARGET_CONFIG_PODMAN_TEMPLATES_DEVOPS DIR_TARGET_APT_DESKTOP DIR_TARGET_APT_DESKTOP_APT_CONF_D DIR_TARGET_APT_SERVER DIR_TARGET_APT_SERVER_APT_CONF_D DIR_TARGET_AA_COMMON DIR_TARGET_AA_DESKTOP DIR_TARGET_LIB_COMMON DIR_TARGET_LIB_DESKTOP DIR_TARGET_BIN_SERVER DIR_TARGET_SHARE_COMMON DIR_TARGET_SHARE_DESKTOP DIR_TARGET_AA_ABSTRACTIONS DIR_TARGET_AA_LOCAL DIR_TARGET_LIB_PERL5 DIR_TARGET_LIB_PYTHON3 DIR_TARGET_SHARE_GRUB_PROFILES DIR_TARGET_SHARE_LABWC_APPEARANCE DIR_TARGET_PERL DIR_TARGET_PY DIR_TARGET_PERL_APPARMOR_MODES DIR_TARGET_PERL_APT_REPO_LOCAL DIR_TARGET_PERL_NETWORK DIR_TARGET_PERL_WHISPER DIR_TARGET_PERL_ZRAM_WRITEBACK'
  source_repo_rows=$(LC_ALL=C awk -v suite="$INSTALLER_SUITE" -v supported="$source_repo_supported" '
    function reject(message) {
      print "repo.env:" NR ": " message > "/dev/stderr"
      failed=1; exit 1
    }
    BEGIN {
      n=split(supported, names, " ")
      for(i=1;i<=n;i++) allowed[names[i]]=1
      values["INSTALLER_SUITE"]=suite
    }
    length($0)>4096 || NR>512 {reject("input exceeds configuration limits")}
    /^#/ || /^$/ {next}
    {
      if($0 !~ /^[A-Z][A-Z0-9_]*="[^"]*"$/) reject("invalid data assignment")
      boundary=index($0,"="); name=substr($0,1,boundary-1)
      if(!(name in allowed)) reject("unsupported key")
      if(seen[name]++) reject("duplicate key")
      value=substr($0,boundary+2,length($0)-boundary-2)
      while(match(value,/\$\{[A-Z][A-Z0-9_]*\}/)) {
        parent=substr(value,RSTART+2,RLENGTH-3)
        if(!(parent in values)) reject("undefined parent")
        value=substr(value,1,RSTART-1) values[parent] substr(value,RSTART+RLENGTH)
        if(length(value)>4096) reject("expanded value exceeds configuration limit")
      }
      if(value ~ /[$`\\]/ || value ~ /[[:cntrl:]]/) reject("unsupported data expansion")
      if(name ~ /^DIR_/) {
        if(name=="DIR_REPO_ROOT" && value==".") {}
        else if(value=="" || value ~ /^\// || value ~ /[^A-Za-z0-9_.\/@+-]/ ||
                ("/" value "/") ~ /\/\.\.?\/|\/\//) reject("unsafe repository root")
      } else if(name=="REPOSITORY_FAMILIES") {
        if(value!="desktop server") reject("unsupported repository families")
      } else if(name=="REPOSITORY_NAME") {
        if(value !~ /^[a-z0-9][a-z0-9-]*$/) reject("invalid repository name")
      } else if(value ~ /[^A-Za-z0-9_.\/@+:,; -]/) reject("invalid selection data")
      values[name]=value
      printf "%s\t%s\n",name,value
      count++
    }
    END {if(!failed && count!=n) reject("missing supported key")}
  ' "$source_repo_input") || {
    source_error 'invalid repository configuration'; return 1;
  }
  source_repo_tab=$(printf '\t')
  while IFS="$source_repo_tab" read -r source_repo_name source_repo_value; do
    IFS= read -r "$source_repo_name" <<EOF
$source_repo_value
EOF
  done <<EOF
$source_repo_rows
EOF
}

source_normalize_base() (
  value=$1
  case "$value" in file://localhost/*) value=/${value#file://localhost/} ;; file:///*) value=${value#file://} ;; esac
  value=${value%%\#*}; value=${value%%\?*}
  case "$value" in */*.cfg) value=${value%/*} ;; esac
  while [ "$value" != / ] && [ "${value%/}" != "$value" ]; do value=${value%/}; done
  case "$value" in /*|http://*|https://*) ;; *) source_error 'unsupported repository base'; exit 1 ;; esac
  printf '%s\n' "$value"
)

source_cache_root() (
  base=$(source_normalize_base "$1") || exit 1
  runtime=${INSTALLER_RUNTIME_DIR:-/tmp/install-runtime}
  marker=$runtime/bootstrap/payload.ready
  if [ -f "$marker" ]; then
    [ ! -L "$marker" ] || { source_error 'indirect payload verification receipt'; exit 1; }
    IFS=' ' read -r verification archive manifest selected_base <"$marker" || exit 1
    if [ "$verification" = verified-v1 ]; then
      [ "$selected_base" = "$base" ] || { source_error 'repository source differs from the selected payload'; exit 1; }
    else
      [ "${2:-}" = prepare ] || { source_error 'payload verification receipt requires reacquisition'; exit 1; }
    fi
  fi
  printf '%s/cache/seed\n' "$runtime"
)

# The verified transport is loaded before the profile, so it also owns the
# shared media probe. Filesystem labels and markers identify a format only;
# the trusted digest is the sole authority for public release bytes.
source_cache_private_directory() (
  [ -d "$1" ] && [ ! -L "$1" ] &&
    [ "$(installer_metadata_value "$1" uid_gid_mode)" = 0:0:700 ]
)

source_cache_private_file() (
  [ -f "$1" ] && [ ! -L "$1" ] || exit 1
  case "$(installer_metadata_value "$1" uid_gid_mode_links)" in
    0:0:400:1|0:0:600:1) ;;
    *) exit 1 ;;
  esac
)

external_uuid_valid() (
  case "$1" in ????????-????-????-????-????????????) ;; *) exit 1 ;; esac
  case "$1" in *[!0-9a-f-]*) exit 1 ;; esac
  printf '%s\n' "$1" | grep -Eq '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
)


external_blkid_supports_lowlevel_export() (
  blkid_path=$(command -v blkid 2>/dev/null || true)
  [ -n "$blkid_path" ] || exit 1
  case "$blkid_path" in
    /*)
      blkid_real=$(readlink -f "$blkid_path" 2>/dev/null || printf '%s' "$blkid_path")
      if [ -e /bin/busybox ]; then
        busybox_real=$(readlink -f /bin/busybox 2>/dev/null || printf '/bin/busybox')
        [ "$blkid_real" != "$busybox_real" ] || exit 1
      fi
      case "${blkid_real##*/}" in
        busybox|busybox.*) exit 1 ;;
      esac
      ;;
  esac
  if blkid -p -o export /dev/null >/dev/null 2>&1; then
    exit 0
  else
    blkid_rc=$?
  fi
  [ "$blkid_rc" -eq 2 ]
)

# Emit KEY=VALUE lines for a block device using util-linux blkid -p -o export
# when available, or fall back to BusyBox blkid + sysfs uevent during early
# pre-anna bootstrap payload cache lookup.
external_probe_block_export() (
  device=$1
  if external_blkid_supports_lowlevel_export; then
    blkid -p -o export "$device" 2>/dev/null
    exit "$?"
  fi
  command -v blkid >/dev/null 2>&1 || exit 1
  if ! raw=$(blkid "$device" 2>/dev/null); then
    exit "$?"
  fi
  leaf=${device##*/}
  parsed=$(printf '%s\n' "$raw" | LC_ALL=C awk '
    {
      line=$0
      sub(/^[^:]*:[ \t]*/, "", line)
      while (match(line, /(LABEL|UUID|TYPE|PARTUUID|PARTLABEL)="[^"]*"/)) {
        token=substr(line, RSTART, RLENGTH)
        eq=index(token, "=")
        key=substr(token, 1, eq-1)
        val=substr(token, eq+2, length(token)-eq-2)
        if (key == "PARTUUID") key = "PART_ENTRY_UUID"
        else if (key == "PARTLABEL") key = "PART_ENTRY_NAME"
        print key "=" val
        line=substr(line, RSTART+RLENGTH)
      }
    }
  ') || exit 1
  if [ -n "$parsed" ]; then
    printf '%s\n' "$parsed"
  fi
  uevent=/sys/class/block/$leaf/uevent
  if [ -r "$uevent" ]; then
    has_partname=false
    has_partuuid=false
    case "$parsed" in
      *PART_ENTRY_NAME=*) has_partname=true ;;
    esac
    case "$parsed" in
      *PART_ENTRY_UUID=*) has_partuuid=true ;;
    esac
    while IFS= read -r entry; do
      case "$entry" in
        PARTNAME=*)
          [ "$has_partname" = true ] || printf 'PART_ENTRY_NAME=%s\n' "${entry#PARTNAME=}"
          ;;
        PARTUUID=*)
          [ "$has_partuuid" = true ] || printf 'PART_ENTRY_UUID=%s\n' "${entry#PARTUUID=}"
          ;;
      esac
    done <"$uevent"
  fi
  [ -n "$parsed" ] || exit 2
)


external_find_volume() (
  label=$1; pin=$2; auto=$3
  case "$label" in DEBIAN_CACHE|DEBIAN_SECRETS) ;; *) exit 2 ;; esac
  case "$auto" in true|false) ;; *) exit 2 ;; esac
  [ -z "$pin" ] || external_uuid_valid "$pin" || exit 2
  [ "$auto" = true ] || [ -n "$pin" ] || exit 2
  found=; count=0; seen_uuids=
  for entry in /sys/class/block/*; do
    [ -f "$entry/partition" ] || continue
    path=$(readlink -f "$entry") || exit 2
    parent=${path%/*}; parent=${parent##*/}
    case "$parent" in sd[a-z]*|nvme[0-9]*n[0-9]*) ;; *) continue ;; esac
    device=/dev/${entry##*/}
    [ -b "$device" ] || continue
    probe=$(external_probe_block_export "$device" 2>/dev/null) || continue
    observed_label=$(printf '%s\n' "$probe" | sed -n 's/^LABEL=//p')
    observed_uuid=$(printf '%s\n' "$probe" | sed -n 's/^UUID=//p')
    if external_uuid_valid "$observed_uuid"; then
      seen_uuids="$seen_uuids $observed_uuid"
    fi
    [ "$observed_label" = "$label" ] || continue
    count=$((count + 1))
    observed_type=$(printf '%s\n' "$probe" | sed -n 's/^TYPE=//p')
    if [ "$observed_type" != btrfs ]; then
      printf '[external-storage] rejected %s for %s: filesystem type is %s (expected btrfs)\n' "$device" "$label" "${observed_type:-unknown}" >&2
      exit 2
    fi
    observed_partname=$(printf '%s\n' "$probe" | sed -n 's/^PART_ENTRY_NAME=//p')
    if [ -n "$observed_partname" ] && [ "$observed_partname" != "$label" ]; then
      printf '[external-storage] rejected %s for %s: GPT PART_ENTRY_NAME mismatch (%s)\n' "$device" "$label" "$observed_partname" >&2
      exit 2
    fi
    part_scheme=$(printf '%s\n' "$probe" | sed -n 's/^PART_ENTRY_SCHEME=//p')
    partuuid=$(printf '%s\n' "$probe" | sed -n 's/^PART_ENTRY_UUID=//p')
    if ! external_uuid_valid "$observed_uuid"; then
      printf '[external-storage] rejected %s for %s: missing or invalid filesystem UUID\n' "$device" "$label" >&2
      exit 2
    fi
    if [ -n "$partuuid" ] || [ "$part_scheme" = gpt ]; then
      if ! external_uuid_valid "$partuuid"; then
        printf '[external-storage] rejected %s for %s: missing or invalid partition UUID\n' "$device" "$label" >&2
        exit 2
      fi
    fi
    found="$device|$observed_uuid|$partuuid|$parent"
    if [ -n "$pin" ] && [ "$observed_uuid" != "$pin" ]; then
      printf '[external-storage] rejected %s for %s: UUID %s does not match pinned UUID\n' "$device" "$label" "$observed_uuid" >&2
      exit 2
    fi
  done
  if [ "$count" -gt 1 ]; then
    printf '[external-storage] ambiguous %s volumes detected (count=%s)\n' "$label" "$count" >&2
    exit 2
  fi
  [ "$count" -eq 1 ] || exit 1
  rest=${found#*|}; selected_uuid=${rest%%|*}
  matching=0
  for observed_uuid in $seen_uuids; do
    if [ "$observed_uuid" = "$selected_uuid" ]; then matching=$((matching+1)); fi
  done
  if [ "$matching" -ne 1 ]; then
    printf '[external-storage] duplicate filesystem UUID %s detected for %s\n' "$selected_uuid" "$label" >&2
    exit 2
  fi
  printf '%s\n' "$found"
)


external_mount_source() (
  awk -v p="$1" '$2==p {print $1; n++} END {if(n!=1) exit 1}' /proc/mounts
)


external_mounted_single_device() (
  mountpoint=$1; device=$2; fsuuid=$3
  source=$(external_mount_source "$mountpoint") || exit 1
  [ "$(readlink -f "$source")" = "$device" ] || exit 1
  count=0
  for member in "/sys/fs/btrfs/$fsuuid/devices/"*; do
    [ -e "$member" ] || continue
    [ "${member##*/}" = "${device##*/}" ] || exit 1
    count=$((count + 1))
  done
  [ "$count" -eq 1 ]
)


external_marker_matches() (
  marker=$1; kind=$2; label=$3; fsuuid=$4; partuuid=$5
  source_cache_private_file "$marker" || exit 1
  [ "$(wc -c <"$marker")" -le 65536 ] || exit 1
  LC_ALL=C awk -v kind="$kind" -v label="$label" -v fs="$fsuuid" -v part="$partuuid" '
    BEGIN {
      expected["kind"]="\"" kind "\""
      expected["label"]="\"" label "\""
      expected["filesystem"]="\"btrfs\""
      expected["filesystem_uuid"]="\"" fs "\""
      expected["partition_uuid"]="\"" part "\""
      expected["scope"]="\"all-profiles\""
      expected["schema_version"]="1"
    }
    /^[ \t]*"/ {
      line=$0
      sub(/^[ \t]*"/,"",line)
      key=line; sub(/".*$/,"",key)
      if(key in expected) {
        sub(/^[^"]*"[ \t]*:[ \t]*/,"",line)
        sub(/,?[ \t]*$/,"",line)
        if(line!=expected[key] || ++seen[key]!=1) bad=1
      }
    }
    END {for(k in expected) if(seen[k]!=1) bad=1; exit bad}
  ' "$marker"
)


external_cache_identity() (
  device=$1
  parent=$(readlink -f "/sys/class/block/${device##*/}") || exit 1
  parent=${parent%/*}
  sequence=$(cat "$parent/diskseq") || exit 1
  number=$(cat "/sys/class/block/${device##*/}/dev") || exit 1
  case "$sequence:$number" in *[!0-9:]*) exit 1 ;; esac
  [ -n "$sequence" ] && [ -n "$number" ] || exit 1
  printf '%s|%s\n' "$sequence" "$number"
)


external_volume_unused() (
  device=$1; fsuuid=$2
  [ ! -e "/sys/fs/btrfs/$fsuuid" ] || exit 1
  for holder in "/sys/class/block/${device##*/}/holders/"*; do
    [ ! -e "$holder" ] || exit 1
  done
  for table in /proc/mounts /proc/swaps; do
    [ -r "$table" ] || exit 1
    while read -r source ignored; do
      case "$source" in /dev/*)
        [ "$(readlink -f "$source")" != "$device" ] || exit 1 ;;
      esac
    done <"$table"
  done
)


external_regular_size() (
  [ -f "$1" ] && [ ! -L "$1" ] || exit 1
  set -f
  fields=$(LC_ALL=C ls -ldn "$1") || exit 1
  set -- $fields
  [ "$#" -ge 5 ] || exit 1
  case "$5" in ''|*[!0-9]*) exit 1 ;; esac
  printf '%s\n' "$5"
)


# Before profile authentication, early lookup is separately opt-in. A UUID
# pin or auto selects only the cache filesystem, never the secrets partition.
source_payload_cache_mode() (
  set -f
  requested=$(source_installation_mode_requested) || exit 1
  mode=off; count=0
  case "$requested" in prefer-offline|offline) mode=auto ;; esac
  tokens=$(source_cmdline) || exit 1
  for token in $tokens; do
    case "$token" in
      preseed_payload_cache=*) mode=${token#*=}; count=$((count+1)) ;;
    esac
  done
  [ "$count" -le 1 ] || exit 1
  case "$mode" in off|auto) ;; *) external_uuid_valid "$mode" || exit 1 ;; esac
  printf '%s\n' "$mode"
)

source_payload_cache_copy() (
  object=$1; destination=$2; expected=$3; maximum=$4
  source_cache_private_file "$object" || exit 1
  size=$(external_regular_size "$object") || exit 1
  [ "$size" -gt 0 ] && [ "$size" -le "$maximum" ] || exit 1
  # The private staged copy is hashed before it becomes a parser input.
  cp "$object" "$destination" && chmod 0600 "$destination" || exit 1
  actual=$(source_sha256 <"$destination") || exit 1
  [ "${actual%% *}" = "$expected" ]
)

source_payload_cache_restore() (
  mode=$1; work=$2; archive=$3; manifest=$4
  [ "$mode" != off ] && [ "$(id -u)" = 0 ] || exit 1
  command -v blkid >/dev/null 2>&1 || exit 1
  pin=$mode
  [ "$mode" != auto ] || pin=
  record=$(external_find_volume DEBIAN_CACHE "$pin" true) || exit 1
  IFS='|' read -r device fsuuid partuuid parent <<EOF
$record
EOF
  if ! grep -qw btrfs /proc/filesystems; then
    command -v modprobe >/dev/null 2>&1 && modprobe btrfs >/dev/null 2>&1 || exit 1
  fi
  external_volume_unused "$device" "$fsuuid" || exit 1
  identity=$(external_cache_identity "$device") || exit 1
  root=$work/cache-volume
  mkdir -m 0700 "$root" || exit 1
  mounted=false
  release_payload_mount() {
    status=$?
    trap - 0
    if [ "$mounted" = true ]; then
      umount "$root" || { source_error 'bootstrap cache unmount failed; retained mountpoint'; exit 76; }
    fi
    rmdir "$root" || exit 76
    exit "$status"
  }
  trap release_payload_mount 0
  trap 'exit 1' HUP INT TERM
  mount -t btrfs -o ro,nodev,nosuid,noexec,noatime,rescue=nologreplay,subvolid=5 "$device" "$root" || exit 1
  mounted=true
  [ "$(external_cache_identity "$device")" = "$identity" ] || exit 1
  external_mounted_single_device "$root" "$device" "$fsuuid" || exit 1
  source_cache_private_directory "$root" || exit 1
  external_marker_matches "$root/.debian-preseed-cache" debian-preseed-installation-cache DEBIAN_CACHE "$fsuuid" "$partuuid" || exit 1
  source_cache_private_directory "$root/artifacts" &&
    source_cache_private_directory "$root/artifacts/objects" || exit 1
  objects=$root/artifacts/objects
  source_payload_cache_copy "$objects/$manifest" "$work/payload.manifest" "$manifest" 8388608 &&
    source_payload_cache_copy "$objects/$archive" "$work/payload.tar.gz" "$archive" 268435456 || exit 1
  printf '[repository] reused authenticated release payload from external cache\n' >&2
)

# Retain a bounded, already verified cold download only until early_command
# resolves the real profile and mounts its cache. A rename avoids another
# archive copy in the installer RAM filesystem.
source_payload_cache_stage() (
  work=$1; runtime=$2; archive=$3; manifest=$4
  destination=$runtime/bootstrap/payload-candidate
  [ ! -e "$destination" ] && [ ! -L "$destination" ] || exit 1
  archive_bytes=$(external_regular_size "$work/payload.tar.gz") || exit 1
  manifest_bytes=$(external_regular_size "$work/payload.manifest") || exit 1
  [ "$archive_bytes" -le 268435456 ] && [ "$manifest_bytes" -le 8388608 ] || exit 1
  # Avoid retaining a second compressed representation on small RAM hosts.
  memory=$(awk '/^MemAvailable:/ {print $2; exit}' /proc/meminfo) || exit 1
  case "$memory" in ''|*[!0-9]*) exit 1 ;; esac
  [ "$memory" -ge 1048576 ] || exit 1
  stage=$(mktemp -d "$runtime/bootstrap/.payload-candidate.XXXXXX") || exit 1
  trap 'if [ -n "$stage" ]; then rm -f "$stage/payload.tar.gz" "$stage/payload.manifest" "$stage/pins"; rmdir "$stage"; fi' 0
  printf '%s %s\n' "$archive" "$manifest" >"$stage/pins" &&
    mv "$work/payload.tar.gz" "$stage/payload.tar.gz" &&
    mv "$work/payload.manifest" "$stage/payload.manifest" &&
    mv "$stage" "$destination" || exit 1
  stage=
)

# One content snapshot per install. A release is built before it is served;
# modifying profiles/assets requires tools/build.py, which updates preseed pins.
source_prepare_payload() (
  set -eu
  umask 077
  installer_lifecycle_paths || exit 1
  base=$(source_normalize_base "$1") || exit 1
  expected_archive=$2; expected_manifest=$3
  case "$expected_archive$expected_manifest" in *[!a-f0-9]*) source_error 'invalid payload digest'; exit 1 ;; esac
  [ "${#expected_archive}" -eq 64 ] && [ "${#expected_manifest}" -eq 64 ] || exit 1
  runtime=${INSTALLER_RUNTIME_DIR:-/tmp/install-runtime}
  root=$(source_cache_root "$base" prepare)
  marker=$runtime/bootstrap/payload.ready
  # This receipt can only be published after actual trusted-pin comparison.
  # Its schema invalidates older receipts that merely repeated expected hashes.
  # Reuse is confined to this install's protected source tree; never import it
  # as a cache across boots or after a source-root mutation.
  if [ -f "$marker" ] && [ ! -L "$marker" ] && [ -d "$root" ] && [ ! -L "$root" ] &&
     [ -f "$runtime/bootstrap/payload.manifest" ] && [ ! -L "$runtime/bootstrap/payload.manifest" ] &&
     [ "$(cat "$marker")" = "verified-v1 $expected_archive $expected_manifest $base" ]; then exit 0; fi
  mkdir -p "$runtime/bootstrap" || exit 1
  work=$(mktemp -d "$runtime/bootstrap/payload.XXXXXX") || exit 1
  retain_work=false
  # A signal may arrive before the cache reader has returned. Never traverse
  # its mount directory, including when a failed unmount retained that path.
  trap 'if [ "$retain_work" = false ] && [ ! -e "$work/cache-volume" ] && [ ! -L "$work/cache-volume" ]; then rm -rf "$work"; fi' 0
  trap 'exit 130' INT; trap 'exit 143' TERM
  payload_cache_mode=$(source_payload_cache_mode) || exit 1
  requested_mode=$(source_installation_mode_requested) || exit 1
  # Prefer a complete local release pair. The read-only cache probe is
  # authorized explicitly by the payload-cache or offline boot selection.
  local_pair=false
  case "$base" in
    /*) if [ -f "$base/payload.manifest" ] && [ ! -L "$base/payload.manifest" ] &&
           [ -f "$base/payload.tar.gz" ] && [ ! -L "$base/payload.tar.gz" ]; then
          local_pair=true
        fi ;;
  esac
  payload_cache_hit=false
  if [ "$payload_cache_mode" != off ] && [ "$local_pair" = false ]; then
    if source_payload_cache_restore "$payload_cache_mode" "$work" "$expected_archive" "$expected_manifest"; then
      payload_cache_hit=true
    else
      cache_status=$?
      if [ "$cache_status" -eq 76 ]; then retain_work=true; exit 76; fi
      rm -f "$work/payload.manifest" "$work/payload.tar.gz" || exit 1
    fi
  fi
  if [ "$payload_cache_hit" = false ]; then
    source_transfer "$base" payload.manifest "$work/payload.manifest" || exit 1
    source_transfer "$base" payload.tar.gz "$work/payload.tar.gz" || exit 1
    # Both network and cache inputs require the trusted preseed pins before
    # any archive parser sees their contents; a cached pair was checked above.
    source_verify_sha256 "$work/payload.manifest" "$expected_manifest" 'payload manifest' || exit 1
    source_verify_sha256 "$work/payload.tar.gz" "$expected_archive" 'payload archive' || exit 1
  fi
  # A bundle must contain regular files only; reject links, devices, directories,
  # duplicate entries and escaping paths BEFORE extraction into a private tree.
  tar -tzf "$work/payload.tar.gz" >"$work/members" || { source_error 'cannot list payload archive'; exit 1; }
  tar -tvzf "$work/payload.tar.gz" >"$work/types" || exit 1
  if grep -q '^[^-]' "$work/types"; then source_error 'payload contains a non-regular archive member'; exit 1; fi
  awk 'NF < 6 || $3 !~ /^[0-9]+$/ || $3 > 16777216 {exit 1} {count++; total += $3; if(count>10000 || total>268435456) exit 1}' "$work/types" || { source_error 'payload exceeds member/expanded-byte limits before extraction'; exit 1; }
  while IFS= read -r path; do source_validate_relative "$path" || exit 1; done <"$work/members"
  sort "$work/members" >"$work/members.sorted"
  sort -u "$work/members" >"$work/members.unique"
  cmp -s "$work/members.sorted" "$work/members.unique" || { source_error 'duplicate payload archive member'; exit 1; }
  # Keep the filename as the complete suffix after the fixed checksum field;
  # a valid payload member may contain spaces (the Vivaldi Local State file).
  awk -F '\t' 'NR==1 {if($0!="format=3") exit 1; next} NF!=3 || $1 !~ /^[0-9]+$/ || $1>16777216 || length($2)!=64 || $2 ~ /[^a-f0-9]/ {exit 1} {count++;total+=$1;if(count>10000 || total>268435456)exit 1; print $3}' "$work/payload.manifest" >"$work/expected" || { source_error 'malformed or excessive versioned payload manifest'; exit 1; }
  while IFS= read -r path; do source_validate_relative "$path" || exit 1; done <"$work/expected"
  sort "$work/expected" >"$work/expected.sorted"
  cmp -s "$work/expected.sorted" "$work/members.sorted" || { source_error 'payload member set differs from manifest'; exit 1; }
  mkdir "$work/tree" || exit 1
  tar -xzf "$work/payload.tar.gz" -C "$work/tree" || { source_error 'cannot extract payload archive'; exit 1; }
  case "${INSTALLER_SUITE:-}" in forky|trixie) ;; *) source_error 'requested suite is unavailable while validating the payload'; exit 1 ;; esac
  payload_suite_policy=$work/tree/catalog/compiled/suite-qualification.tsv
  [ -f "$payload_suite_policy" ] && [ ! -L "$payload_suite_policy" ] || { source_error 'selected payload lacks suite qualification metadata'; exit 1; }
  awk -F '\t' -v suite="$INSTALLER_SUITE" '
    NR == 1 { if ($0 != "format\t1") exit 2; next }
    NF != 5 || $1 !~ /^(forky|trixie)$/ || $2 !~ /^(desktop|server)$/ ||
      $3 !~ /^(source-candidate|blocked)$/ || $4 !~ /^[a-z0-9-]+$/ { exit 2 }
    $1 == suite { count++ }
    END { if (count != 2) exit 1 }
  ' "$payload_suite_policy" || { source_error 'payload suite qualification does not match the requested suite'; exit 1; }
  payload_scripts_dir=${DIR_REPO_SCRIPTS:-scripts}
  payload_profiles_dir=${DIR_HOSTS_PROFILES:-hosts/profiles}
  payload_common_dir=${DIR_SCRIPTS_COMMON:-${payload_scripts_dir}/common}
  [ -s "$work/tree/repo.env" ] && [ -s "$work/tree/${payload_common_dir}/lib.sh" ] || { source_error 'payload lacks installer entry files'; exit 1; }
  [ -f "$work/tree/${payload_profiles_dir}/shared.env" ] &&
    [ -f "$work/tree/${payload_profiles_dir}/desktop/shared-de.env" ] &&
    [ -f "$work/tree/${payload_profiles_dir}/server/shared-srv.env" ] ||
    { source_error 'payload lacks mandatory shared host profile environment'; exit 1; }
  mkdir -p "$(dirname "$root")" || exit 1
  if [ -e "$root" ]; then rm -rf "$root" || exit 1; fi
  mv "$work/tree" "$root" || exit 1
  cp "$work/payload.manifest" "$runtime/bootstrap/payload.manifest" || exit 1
  printf '%s\n' "verified-v1 $expected_archive $expected_manifest $base" >"$marker"
  chmod 0600 "$marker"
  if [ "$payload_cache_hit" = false ] && [ "$requested_mode" != offline ]; then
    # The profile-aware owner decides whether to persist the verified pair.
    # This never authorizes an early disk probe in the default online mode.
    source_payload_cache_stage "$work" "$runtime" "$expected_archive" "$expected_manifest" || :
  fi
)

source_fetch() (
  set -eu
  umask 077
  base=$(source_normalize_base "$1") || exit 1
  rel=$2; destination=$3; mode=${4:-0600}
  source_validate_relative "$rel" || exit 1
  case "$mode" in [0-7][0-7][0-7]|0[0-7][0-7][0-7]) ;; *) source_error 'invalid fetched file mode'; exit 1 ;; esac
  root=$(source_cache_root "$base") || exit 1
  cache=$root/$rel
  # A .tmpl is a source distinction, never an installed filename. Resolve only
  # regular snapshot members; never probe a moving remote source for aliases.
  case "$rel" in
    # Operator APT drop-ins are opaque files, never template aliases.
    frontends/*/hooks/target/etc/apt/*/sources.list.d/custom/*|frontends/*/hooks/target/etc/apt/*/preferences.d/custom/*) ;;
    *.tmpl) ;;
    *)
      if [ -e "$cache.tmpl" ] || [ -L "$cache.tmpl" ]; then
        [ ! -e "$cache" ] && [ ! -L "$cache" ] &&
          [ -f "$cache.tmpl" ] && [ ! -L "$cache.tmpl" ] || {
            source_error "ambiguous or unsafe template source: $rel"; exit 1;
          }
        rel=$rel.tmpl; cache=$cache.tmpl
      fi
      ;;
  esac
  # Resolve an explicit local source only before a snapshot is selected.
  # Never probe moving remote aliases or bypass a verified payload.
  if [ ! -e "$cache" ] && [ ! -L "$cache" ] &&
     [ ! -f "${INSTALLER_RUNTIME_DIR:-/tmp/install-runtime}/bootstrap/payload.ready" ]; then
    case "$base:$rel" in
      /*:frontends/*/hooks/target/etc/apt/*/sources.list.d/custom/*|/*:frontends/*/hooks/target/etc/apt/*/preferences.d/custom/*) : ;;
      /*:*.tmpl) : ;;
      /*:*)
        if [ -e "${base%/}/$rel.tmpl" ] || [ -L "${base%/}/$rel.tmpl" ]; then
          [ ! -e "${base%/}/$rel" ] && [ ! -L "${base%/}/$rel" ] &&
            [ -f "${base%/}/$rel.tmpl" ] && [ ! -L "${base%/}/$rel.tmpl" ] || {
              source_error "ambiguous or unsafe local template: $rel"; exit 1;
            }
          rel=$rel.tmpl; cache=$root/$rel
        fi ;;
    esac
  fi
  [ ! -L "$cache" ] || { source_error "symlinked repository source: $rel"; exit 1; }
  if [ ! -f "$cache" ]; then
    # Once a snapshot is validated, never mix it with a moving remote branch.
    if [ -f "${INSTALLER_RUNTIME_DIR:-/tmp/install-runtime}/bootstrap/payload.ready" ]; then source_error "file absent from validated payload: $rel"; exit 1; fi
    source_transfer "$base" "$rel" "$cache" || exit 1
  fi
  if [ ! -s "$cache" ]; then
    profile_dir=${DIR_CLASSES_PROFILE:-${DIR_CLASSES:-classes}/class-profile}
    case "$rel" in
      "$profile_dir"/*.cfg|frontends/*/hooks/target/etc/apt/*/sources.list.d/custom/*|frontends/*/hooks/target/etc/apt/*/preferences.d/custom/*) ;;
      *) source_error "unexpected empty repository file: $rel"; exit 1 ;;
    esac
  fi
  [ "$cache" != "$destination" ] || { chmod "$mode" "$destination"; exit 0; }
  mkdir -p "$(dirname "$destination")" || exit 1
  temporary=$(mktemp "${destination}.part.XXXXXX") || exit 1
  trap 'rm -f "$temporary"' 0
  cp "$cache" "$temporary" && chmod "$mode" "$temporary" && mv -f "$temporary" "$destination" || exit 1
)

source_exists() (
  set -eu
  source_validate_relative "$2" || exit 1
  root=$(source_cache_root "$1") || exit 1
  if [ -f "$root/$2" ] || [ -f "$root/$2.tmpl" ]; then
    [ ! -L "$root/$2" ] && [ ! -L "$root/$2.tmpl" ] || exit 1
    [ ! -e "$root/$2" ] || [ ! -e "$root/$2.tmpl" ] || exit 1
    exit 0
  fi
  [ ! -f "${INSTALLER_RUNTIME_DIR:-/tmp/install-runtime}/bootstrap/payload.ready" ] || exit 1
  # Never create a logical alias inside the immutable source cache.
  mkdir -p "$(dirname "$root")" || exit 1
  probe=$(mktemp "${root}.exists.XXXXXX") || exit 1
  trap 'rm -f -- "$probe"' 0
  source_fetch "$1" "$2" "$probe" 0600
)

source_bootstrap() (
  set -eu
  base=$1; archive_digest=$2; manifest_digest=$3; requested_suite=${4:-${INSTALLER_SUITE:-}}
  # The generated preseed frontend passes the suite explicitly. Do not rely
  # on an environment exported by an earlier d-i shell: preseed/bootstrap is
  # launched as a separate process and must receive the identity at this
  # boundary before source or payload validation can inspect it.
  case "$requested_suite" in
    forky|trixie) INSTALLER_SUITE=$requested_suite; export INSTALLER_SUITE ;;
    *) source_error 'pinned suite is missing or unsupported'; exit 1 ;;
  esac
  runtime=${INSTALLER_RUNTIME_DIR:-/tmp/install-runtime}
  boot=$runtime/bootstrap
  source_prepare_payload "$base" "$archive_digest" "$manifest_digest" || exit 1
  # The payload is selected before repo.env is trusted.  Load its
  # selectors before choosing any further bootstrap source, so a customized
  # repository layout cannot silently fall back to a stale hard-coded path.
  source_fetch "$base" repo.env "$boot/repo.env" 0600 || {
    source_error 'selected payload is missing repo.env'; exit 1;
  }
  source_load_repo_env "$boot/repo.env" || exit 1
  source_validate_selector_path DIR_REPO_SCRIPTS "${DIR_REPO_SCRIPTS:-}" || exit 1
  source_validate_selector_path DIR_SCRIPTS_COMMON "${DIR_SCRIPTS_COMMON:-}" || exit 1
  source_validate_selector_path DIR_SCRIPTS_PRESEED "${DIR_SCRIPTS_PRESEED:-}" || exit 1
  for pair in scripts/common/source.sh:source.sh scripts/preseed/bootstrap-entry.sh:preseed-bootstrap-entry.sh scripts/preseed/apply.sh:preseed-apply.sh scripts/preseed/guard-hook.sh:guard-hook.sh; do
    source_rel=${pair%:*}
    source_validate_relative "$source_rel" || exit 1
    source_name=${pair##*:}
    source_fetch "$base" "$source_rel" "$boot/$source_name" 0700 || {
      source_error "cannot stage selected bootstrap file: $source_rel"; exit 1;
    }
  done
  preseed_apply=$boot/preseed-apply.sh
  [ -f "$preseed_apply" ] && [ ! -L "$preseed_apply" ] && [ -x "$preseed_apply" ] || {
    source_error "selected payload did not create executable preseed runner: $preseed_apply"; exit 1;
  }
  "$boot/preseed-bootstrap-entry.sh" prepare-context "${FILE_INSTALLER_LOG:-/tmp/installer.log}" "$base" "$requested_suite" || { source_error "class/profile preflight failed; see ${FILE_INSTALLER_LOG:-/tmp/installer.log} (console 4)"; exit 1; }
  # All includes are local, absolute URIs: preseed.last_location can no longer
  # accidentally anchor them to a shortener, CDN host root or previous include.
  for include_selector in frontends/${INSTALLER_SUITE}/common.cfg frontends/${INSTALLER_SUITE}/fragments/network.cfg frontends/${INSTALLER_SUITE}/fragments/partman.cfg frontends/${INSTALLER_SUITE}/fragments/apt.cfg frontends/${INSTALLER_SUITE}/fragments/finish.cfg; do
    rel=$include_selector
    source_validate_relative "$rel" || exit 1
    destination=$boot/includes/$rel
    source_fetch "$base" "$rel" "$destination" 0600 || {
      source_error "cannot stage selected preseed include: $rel"; exit 1;
    }
    printf 'file://%s\n' "$destination"
  done
  # preseed/run is a second-stage include.  Do not publish it until the
  # selected payload has staged the runner it names; otherwise d-i can
  # report a misleading "file could not be retrieved" before the real
  # payload/bootstrap diagnostic is visible.
  run_control=$boot/preseed-run.cfg
  run_control_tmp=$(mktemp "${run_control}.XXXXXX") || {
    source_error "cannot stage preseed/run control: $run_control"; exit 1;
  }
  trap 'rm -f "$run_control_tmp"' 0
  printf '%s\n' "d-i preseed/run string file://${preseed_apply}" >"$run_control_tmp" || {
    source_error "cannot write preseed/run control: $run_control"; exit 1;
  }
  chmod 0600 "$run_control_tmp" || {
    source_error "cannot protect preseed/run control: $run_control"; exit 1;
  }
  mv -f "$run_control_tmp" "$run_control" || {
    source_error "cannot publish preseed/run control: $run_control"; exit 1;
  }
  trap - 0
  : >"$boot/preflight.ok"
  printf 'file://%s\n' "$run_control"
)

# External vendor data is NOT part of the immutable repository snapshot. Keep
# this deliberately separate from source_fetch: a missing snapshot member must
# still fail closed. Its HTTPS scheme requirement is independent of the
# installer preseed transport's certificate policy.
source_fetch_external() (
  set -eu
  umask 077
  base=$1; rel=$2; destination=$3; mode=${4:-0600}
  case "$base" in https://*) ;; *) source_error 'external downloads require HTTPS'; exit 1 ;; esac
  source_validate_relative "$rel" || exit 1
  case "$mode" in 0600|0644) ;; *) source_error 'external data must not be executable'; exit 1 ;; esac
  mkdir -p "$(dirname "$destination")"
  scratch=$(mktemp -d "${destination}.external.XXXXXX") || exit 1
  trap 'rm -rf "$scratch"' 0
  trap 'exit 130' INT; trap 'exit 143' TERM; trap 'exit 129' HUP
  source_http_get "${base%/}/$rel" "$scratch/data" "" external || exit "$?"
  [ -s "$scratch/data" ] || { source_error 'empty external download'; exit 1; }
  chmod "$mode" "$scratch/data"
  mv -f "$scratch/data" "$destination"
)
