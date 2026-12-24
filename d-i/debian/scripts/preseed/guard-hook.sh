#!/bin/sh
# The supervisor is an independent shell; `if external-command` cannot disable
# errexit inside the child. Stock d-i must never receive a fatal hook status.
set -eu
runtime=${INSTALLER_RUNTIME_DIR:-/tmp/install-runtime}
. "$runtime/bootstrap/source.sh"
# Claim lifecycle and preserve the live frontend descriptors before reading
# path/context files: a failure in those files must also reach the frontend.
id=$1
script=$2
shift 2
guard_begin_status=0
installer_lifecycle_begin "$id" || guard_begin_status=$?
case "$guard_begin_status" in 0|10) ;; *) exit "$guard_begin_status" ;; esac
# Stock d-i maintainer scripts are invoked by basename (for example,
# partman-base.postinst contains only `partman`).  The supervised process is a
# new shell and cannot rely on the PATH of the main-menu process that launched
# it.  Load the installer-only path contract and publish the standard d-i
# search path before any component is executed.
[ -f "$runtime/bootstrap/di.env" ] && [ ! -L "$runtime/bootstrap/di.env" ] && [ -r "$runtime/bootstrap/di.env" ] || {
  INSTALLER_FAILURE_SOURCE=$runtime/bootstrap/di.env
  INSTALLER_FAILURE_LINE=path-contract
  INSTALLER_FAILURE_OPERATION=guard-hook-path
  export INSTALLER_FAILURE_SOURCE INSTALLER_FAILURE_LINE INSTALLER_FAILURE_OPERATION
  installer_lifecycle_abort 127 guard-hook-path 'installer path environment is unavailable for supervised d-i component'
}
# shellcheck disable=SC1090,SC1091
. "$runtime/bootstrap/di.env"
PATH="${DIR_INSTALLER_USR_LOCAL_SBIN}:${DIR_INSTALLER_USR_LOCAL_BIN}:${DIR_INSTALLER_USR_SBIN}:${DIR_INSTALLER_USR_BIN}:${DIR_INSTALLER_SBIN}:${DIR_INSTALLER_BIN}${PATH:+:${PATH}}"
export PATH
# d-i calls maintainer scripts after the preseed command has exited.  Restore
# the generated installer context before loading any guarded component so the
# suite, selected classes, profile and target selectors are available in this
# fresh shell.  Do not silently accept an indirect or malformed state file.
context="$runtime/state/context.env"
[ -f "$context" ] && [ ! -L "$context" ] && [ -r "$context" ] || {
  INSTALLER_FAILURE_SOURCE=$context
  INSTALLER_FAILURE_LINE=context-contract
  INSTALLER_FAILURE_OPERATION=guard-hook-context
  export INSTALLER_FAILURE_SOURCE INSTALLER_FAILURE_LINE INSTALLER_FAILURE_OPERATION
  installer_lifecycle_abort 125 guard-hook-context 'installer context is unavailable for supervised d-i component'
}
/bin/sh -n "$context" || {
  INSTALLER_FAILURE_SOURCE=$context
  INSTALLER_FAILURE_LINE=context-syntax
  INSTALLER_FAILURE_OPERATION=guard-hook-context
  export INSTALLER_FAILURE_SOURCE INSTALLER_FAILURE_LINE INSTALLER_FAILURE_OPERATION
  installer_lifecycle_abort 125 guard-hook-context 'installer context has invalid shell syntax'
}
# The guarded child is a separate process.  Context assignments are deliberately
# data-only and must be exported so bootstrap/common-lib and every d-i hook see
# the same suite, profile, class, and target identity as this supervisor shell.
set -a
# shellcheck disable=SC1090,SC1091
. "$context"
set +a
case "${INSTALLER_SUITE:-}" in
  forky|trixie) ;;
  *)
    INSTALLER_FAILURE_SOURCE=$context
    INSTALLER_FAILURE_LINE=suite-identity
    INSTALLER_FAILURE_OPERATION=guard-hook-context
    export INSTALLER_FAILURE_SOURCE INSTALLER_FAILURE_LINE INSTALLER_FAILURE_OPERATION
    installer_lifecycle_abort 125 guard-hook-context 'installer context has no supported suite identity'
    ;;
esac
# chroot-setup.sh uses this Debian Installer interface before target locales
# are generated. Keep stock component APT/debconf operations in the portable C
# locale without changing the selected installed-system language.
LANG=C
LC_ALL=C
IT_LANG_OVERRIDE=C
export LANG LC_ALL IT_LANG_OVERRIDE
if [ "$guard_begin_status" -eq 10 ]; then
  case "$id" in
    hook-finish-99reboot|hook-component-finish-install.postinst)
      [ -f "$LC_STATE/installation.success" ] || installer_lifecycle_abort 125 "$id" 'missing final success record'
      trap - 0
      exit 11
      ;;
  esac
  exit 0
fi
[ -f "$script" ] && [ -x "$script" ] && [ ! -L "$script" ] ||
  installer_lifecycle_abort 125 "$id" 'missing or indirect supervised executable'
# The reboot sentinel follows successful selected stages and clean unmount.
if [ "$id" = hook-finish-99reboot ]; then
  for required in prepare-context apply early partman late hook-component-bootstrap-base.postinst hook-component-apt-setup-udeb.postinst hook-component-pkgsel.postinst hook-component-grub-installer.postinst; do
    [ -f "$LC_STATE/$required.done" ] || installer_lifecycle_abort 125 "$id" "missing completion: $required"
  done
  [ -s "$LC_STATE/finish-hooks.list" ] || installer_lifecycle_abort 125 "$id" 'finish hook inventory missing'
  while IFS= read -r name; do
    [ "$name" = 99reboot ] && continue
    [ -f "$LC_STATE/hook-finish-$name.done" ] || installer_lifecycle_abort 125 "$id" "finish hook not completed: $name"
  done <"$LC_STATE/finish-hooks.list"
  for hook in ${DIR_INSTALLER_FINISH_INSTALL_D}/*; do
    [ -x "$hook" ] || continue
    grep -Fqx "${hook##*/}" "$LC_STATE/finish-hooks.list" || installer_lifecycle_abort 125 "$id" 'finish hook inventory changed'
  done
fi
# Establish the next native index set before apt-setup's first generator or
# finish-install's package operations, never while an APT child is active.
guard_mode=$(source_installation_mode_effective) ||
  installer_lifecycle_abort 125 "$id" 'invalid frozen installation mode'
# A selected personal generation has its own lifecycle. Never run the
# selected installer's APT, pkgsel or late provisioning against that image.
recovery=false
recovery_action=
if [ -e "$LC_STATE/deployment-personal.selected" ] || [ -L "$LC_STATE/deployment-personal.selected" ]; then
  recovery=true
  case "$id" in
    hook-component-bootstrap-base.postinst) recovery_action=restore ;;
    hook-component-apt-setup-udeb.postinst|hook-component-pkgsel.postinst) recovery_action=verify ;;
    hook-component-grub-installer.postinst) recovery_action=boot ;;
    hook-finish-00-installer-guard|hook-finish-07preseed|hook-finish-94zz-05-external-storage|hook-finish-94zz-10-normalize-finish|hook-finish-94zz-40-deployment-inventory|hook-finish-94zz-99-archive-logs|hook-finish-95umount|hook-finish-99reboot) ;;
    hook-finish-*) recovery_action=preserve ;;
  esac
fi
# Prepare keys once at their native import waypoint on ordinary installation.
# External capture is optional; network-enabled misses retain original answers.
if [ "$recovery" = false ] && [ "$id" = hook-component-apt-setup-udeb.postinst ]; then
  . "$runtime/bootstrap/common-lib.sh" ||
    installer_lifecycle_abort 125 "$id" 'cannot load APT key acquisition owner'
  installer_load_data_env "$DIR_INSTALLER_ENV/host.env" ||
    installer_lifecycle_abort 125 "$id" 'cannot load APT key acquisition policy'
  if [ "$guard_mode" = offline ]; then
    installer_offline_apply_repository_keys ||
      installer_lifecycle_abort 125 "$id" 'required offline repository keys unavailable'
  else
    if installer_offline_stage_repository_keys "$guard_mode"; then
      installer_offline_apply_repository_keys ||
        installer_lifecycle_abort 125 "$id" 'cannot apply prepared repository keys'
    else
      key_status=$?
      case "$key_status" in
        76|129|130|137|143)
          installer_lifecycle_abort "$key_status" "$id" 'APT key preparation interrupted' ;;
      esac
      installer_warn 'optional APT key preparation unavailable; using original repository key URLs'
    fi
  fi
fi
if [ "$recovery" = false ] && [ "$guard_mode" = offline ]; then
  replay_phase=
  case "$id" in
    hook-component-apt-setup-udeb.postinst) replay_phase=pre-pkgsel ;;
    hook-component-finish-install.postinst) replay_phase=finish ;;
  esac
  if [ -n "$replay_phase" ]; then
    . "$runtime/bootstrap/common-lib.sh" ||
      installer_lifecycle_abort 125 "$id" 'cannot load offline APT replay owner'
    installer_load_data_env "$DIR_INSTALLER_ENV/host.env" ||
      installer_lifecycle_abort 125 "$id" 'cannot load offline APT target policy'
    installer_offline_apt_activate_phase "$TARGET_ROOT" "$replay_phase" ||
      installer_lifecycle_abort 125 "$id" 'cannot activate the required offline APT phase'
  fi
fi
# Optional read-only package evidence brackets the real native component.
# Isolate library variables and traps from the lifecycle supervisor. No
# metadata failure can authorize skipping pkgsel or synthesize completion.
guard_pkgsel_capture() (
  trap - 0
  [ -r "$DIR_INSTALLER_ENV/host.env" ] || exit 0
  . "$runtime/bootstrap/common-lib.sh" || exit 1
  installer_load_data_env "$DIR_INSTALLER_ENV/host.env" || exit 1
  installer_deployment_pkgsel_capture "$1"
)
if [ "$recovery" = false ] && [ "$id" = hook-component-pkgsel.postinst ] && [ "$guard_mode" != offline ]; then
  printf '%s\n' '[pkgsel] collecting optional pre-install package inventory' >&2
  guard_pkgsel_capture before || printf '%s\n' 'optional pre-pkgsel package inventory unavailable' >&2
fi
if [ "$id" = hook-component-pkgsel.postinst ]; then
  # Use d-i logging, never the debconf reply channel.
  printf '%s\n' '[pkgsel] entering native package-selection component (including pre-pkgsel hooks)' >&2
fi
# Log native component boundaries immediately to d-i syslog. main-menu may
# buffer a postinst's stderr until it returns, including during a fatal hold.
guard_component_log() {
  case "$id" in hook-component-*) ;; *) return 0 ;; esac
  if command -v logger >/dev/null 2>&1 &&
     logger -t preseed-component "$id: $1" >/dev/null 2>&1; then
    return 0
  fi
  printf '[preseed-component] %s: %s\n' "$id" "$1" >&2 || :
}
# Flush bounded redacted stderr for failed native components before entering
# terminal hold, because SIGSTOP on main-menu otherwise discards buffered FD 2.
guard_component_stderr_flush() {
  guard_stderr_path=$1
  guard_stderr_rc=$2
  [ -n "$guard_stderr_path" ] && [ -f "$guard_stderr_path" ] && [ ! -L "$guard_stderr_path" ] || return 0
  if [ "$guard_stderr_rc" -eq 0 ] ||
     { [ "$guard_stderr_rc" -eq 11 ] && [ "$id" = hook-component-finish-install.postinst ]; }; then
    [ ! -s "$guard_stderr_path" ] || cat "$guard_stderr_path" >&2 || :
    rm -f -- "$guard_stderr_path" || :
    return 0
  fi
  if [ -s "$guard_stderr_path" ]; then
    guard_stderr_redacted=$(mktemp "$LC_STATE/.component-stderr-redacted.XXXXXX") || guard_stderr_redacted=
    if [ -n "$guard_stderr_redacted" ]; then
      chmod 0600 "$guard_stderr_redacted" 2>/dev/null || :
      if command -v installer_redact_log_stream >/dev/null 2>&1; then
        LC_ALL=C awk '{buf[NR%40]=$0; n=NR} END {start=(n>40 ? n-39 : 1); for (i=start; i<=n; i++) print buf[i%40]}' \
          "$guard_stderr_path" 2>/dev/null | installer_redact_log_stream >"$guard_stderr_redacted" 2>/dev/null || :
      else
        LC_ALL=C awk '{buf[NR%40]=$0; n=NR} END {start=(n>40 ? n-39 : 1); for (i=start; i<=n; i++) print buf[i%40]}' \
          "$guard_stderr_path" >"$guard_stderr_redacted" 2>/dev/null || :
      fi
      while IFS= read -r guard_stderr_line || [ -n "$guard_stderr_line" ]; do
        [ -n "$guard_stderr_line" ] || continue
        guard_component_log "stderr: $guard_stderr_line"
        if [ -n "${FILE_INSTALLER_LOG:-}" ] && [ -f "$FILE_INSTALLER_LOG" ] && [ ! -L "$FILE_INSTALLER_LOG" ]; then
          printf '%s stage=component level=error component=%s stderr: %s\n' \
            "$(date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || printf unknown-time)" \
            "$id" "$guard_stderr_line" >>"$FILE_INSTALLER_LOG" 2>/dev/null || :
        fi
        if [ -c /dev/tty4 ] && [ -w /dev/tty4 ]; then
          printf '[preseed-component] %s stderr: %s\n' "$id" "$guard_stderr_line" >/dev/tty4 2>/dev/null || :
        fi
      done <"$guard_stderr_redacted"
      cat "$guard_stderr_redacted" >&2 || :
      rm -f -- "$guard_stderr_redacted" || :
    else
      LC_ALL=C awk '{buf[NR%40]=$0; n=NR} END {start=(n>40 ? n-39 : 1); for (i=start; i<=n; i++) print buf[i%40]}' \
        "$guard_stderr_path" >&2 2>/dev/null || :
    fi
  fi
  rm -f -- "$guard_stderr_path" || :
}
# Verify mounted target preconditions before native grub-installer runs so a
# missing target mount or absent /target/run directory produces a clear cause.
if [ "$recovery" = false ] && [ "$id" = hook-component-grub-installer.postinst ]; then
  if [ -n "${TARGET_ROOT:-}" ] && [ "$TARGET_ROOT" != / ]; then
    awk -v p="$TARGET_ROOT" '$2==p {found=1} END {exit !found}' /proc/mounts ||
      installer_lifecycle_abort 125 "$id" "target root is not mounted before grub-installer: ${TARGET_ROOT}"
    if [ ! -d "$TARGET_ROOT/run" ] && [ ! -L "$TARGET_ROOT/run" ]; then
      install -d -m 0755 "$TARGET_ROOT/run" ||
        installer_lifecycle_abort 125 "$id" "cannot prepare target /run directory before grub-installer"
    fi
  fi
fi
# A native component may execute guarded hooks with a redirected stdin.
# Keep one frontend owner above that component for nested fatal handoff.
# Reject mixed bootstrap interfaces explicitly, before launching the child.
command -v installer_failure_guard_arm >/dev/null 2>&1 || {
  INSTALLER_FAILURE_SOURCE=$runtime/bootstrap/source.sh
  INSTALLER_FAILURE_LINE=lifecycle-abi
  INSTALLER_FAILURE_OPERATION=guard-hook-lifecycle
  export INSTALLER_FAILURE_SOURCE INSTALLER_FAILURE_LINE INSTALLER_FAILURE_OPERATION
  guard_component_log 'incompatible bootstrap lifecycle: missing component guard'
  installer_lifecycle_abort 125 "$id" 'bootstrap lifecycle lacks the required native component guard'
}
if [ -n "$recovery_action" ]; then
  script=$runtime/bootstrap/personal-recovery.sh
  [ -f "$script" ] && [ -x "$script" ] && [ ! -L "$script" ] ||
    installer_lifecycle_abort 125 "$id" 'missing exact personal recovery phase owner'
  set -- "$recovery_action"
  guard_component_log "starting supervised personal recovery: $recovery_action"
else
  guard_component_log 'starting supervised native component'
fi
guard_stderr=
case "$id" in
  hook-component-*)
    guard_stderr=$(mktemp "$LC_STATE/.component-stderr.XXXXXX") ||
      installer_lifecycle_abort 125 "$id" 'cannot create component stderr capture file'
    chmod 0600 "$guard_stderr" ||
      installer_lifecycle_abort 125 "$id" 'cannot protect component stderr capture file'
    ;;
esac
installer_failure_guard_arm
if [ -n "$guard_stderr" ]; then
  if installer_run_supervised "$script" "$@" 2>"$guard_stderr"; then rc=0; else rc=$?; fi
else
  if installer_run_supervised "$script" "$@"; then rc=0; else rc=$?; fi
fi
guard_component_log "native component returned status=$rc"
guard_component_stderr_flush "$guard_stderr" "$rc"
if [ "$id" = hook-component-pkgsel.postinst ]; then
  printf '[pkgsel] native package-selection component returned status=%s\n' "$rc" >&2
fi
if [ "$recovery" = false ] && [ "$id" = hook-component-pkgsel.postinst ] && [ "$rc" -eq 0 ]; then
  # Package retirement is deferred until the complete late-provider request ledger.
  if [ "$guard_mode" != offline ]; then
    printf '%s\n' '[pkgsel] collecting optional post-install package inventory' >&2
    guard_pkgsel_capture after || printf '%s\n' 'optional post-pkgsel package inventory unavailable' >&2
  fi
fi
case "$id:$rc" in
  hook-finish-99reboot:11)
    installer_lifecycle_complete
    tmp=$(mktemp "$LC_STATE/.success.XXXXXX")
    printf 'state=SUCCESS\nconfigured=target\nfinish_hooks=complete\nunmount=complete\n' >"$tmp"
    chmod 0600 "$tmp"
    mv "$tmp" "$LC_STATE/installation.success"
    sync
    trap - 0
    exit 11
    ;;
  hook-component-finish-install.postinst:11)
    [ -f "$LC_STATE/installation.success" ] || installer_lifecycle_abort 125 "$id" 'finish-install requested exit without completed reboot handoff'
    installer_lifecycle_complete
    trap - 0
    exit 11
    ;;
  hook-finish-99reboot:0|hook-component-finish-install.postinst:0)
    installer_lifecycle_abort 125 "$id" 'missing d-i reboot sentinel status 11' ;;
  *:0) installer_lifecycle_complete ;;
  *)
    INSTALLER_FAILURE_SOURCE=$script
    INSTALLER_FAILURE_LINE=child
    INSTALLER_FAILURE_OPERATION=$id
    export INSTALLER_FAILURE_SOURCE INSTALLER_FAILURE_LINE INSTALLER_FAILURE_OPERATION
    installer_lifecycle_abort "$rc" "$id" "supervised hook failed: ${script} exited with status ${rc}; automatic re-entry is forbidden" ;;
esac
