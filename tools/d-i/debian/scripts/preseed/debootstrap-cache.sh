#!/bin/sh
# Native bootstrap-base invokes this immediately before run-debootstrap. A
# cache miss or unavailable tool leaves debootstrap's own acquisition intact.
set -eu
runtime=${INSTALLER_RUNTIME_DIR:-/tmp/install-runtime}
. "$runtime/bootstrap/source.sh"
. "$runtime/bootstrap/di.env"
. "$runtime/bootstrap/common-lib.sh"
. "$runtime/bootstrap/apt-sources.sh"
host_env="$DIR_INSTALLER_ENV/host.env"
mode=$(source_installation_mode_effective) || exit 1
case "${2:-restore}" in
  mirror)
    [ "$mode" = offline ] || exit 1
    [ -r "$host_env" ] && installer_load_context_if_present && installer_load_data_env "$host_env" || exit 1
    # The boot medium may call itself Trixie while the frozen plan is Forky.
    case "${INSTALLER_SUITE:-}" in forky|trixie) ;; *) exit 1 ;; esac
    installer_offline_bootstrap_mirror "$INSTALLER_SUITE"
    exit "$?" ;;
  personal-finish|personal-restore|personal-seal)
    [ "$#" -eq 3 ] || exit 1
    installer_load_context_if_present && installer_load_data_env "$host_env" || exit 1
    if [ "$2" = personal-finish ]; then
      [ "$mode" != offline ] || exit 1
      deployment_personal_capture_namespace "$3"
    elif [ "$2" = personal-seal ]; then
      deployment_personal_seal_namespace "$3"
    else
      deployment_personal_restore_namespace "$3"
    fi
    exit "$?" ;;
  desktop-finish)
    [ "$mode" != offline ] && [ "$#" -eq 3 ] || exit 1
    installer_load_context_if_present && installer_load_data_env "$host_env" || exit 1
    deployment_desktop_finish_namespace "$3"
    exit "$?" ;;
  volumes-finish)
    [ "$mode" != offline ] && { [ "$#" -eq 3 ] || [ "$#" -eq 4 ]; } || exit 1
    installer_load_context_if_present && installer_load_data_env "$host_env" || exit 1
    deployment_multivolume_finish_namespace "$3" "${4:-deployment-base.pending}"
    exit "$?" ;;
  namespace)
    [ "$#" -eq 6 ] || exit 1
    installer_load_context_if_present && installer_load_data_env "$host_env" || exit 1
    deployment_base_namespace "$3" "$1" "$4" "$5" "$6"
    exit "$?" ;;
  run)
    suite=$1; shift 2
    if [ "$mode" = offline ]; then
      # First refusal belongs to the validated personal checkpoint. Only
      # a genuine unpinned miss may resolve a public acquisition mirror.
      installer_load_context_if_present && installer_load_data_env "$host_env" || exit 1
      if installer_deployment_personal_try "$0"; then exit 0; else
        status=$?
        case "$status" in 76|124|125|129|130|137|143) exit "$status" ;; esac
      fi
      selected=${INSTALLER_SUITE:-}
      case "$selected" in forky|trixie) ;; *) exit 1 ;; esac
      local_mirror=$(installer_offline_bootstrap_mirror "$selected") || exit 1
      # Replace the adapter's non-acquisition protocol value before any
      # native debootstrap invocation, without splitting arguments. A legacy
      # already-qualified file URI must match the current offline selection.
      # No pending marker or arbitrary URI may escape this boundary.
      found=0; keyrings=0; signatures=0; remaining=$#
      while [ "$remaining" -gt 0 ]; do
        arg=$1; shift; remaining=$((remaining-1))
        case "$arg" in
          installer-offline-mirror-pending://unresolved|"$local_mirror")
            found=$((found+1)); arg=$local_mirror ;;
          *://*) exit 1 ;;
          --keyring=*)
            keyring=${arg#--keyring=}
            case "$keyring" in /usr/share/keyrings/*) ;; *) exit 1 ;; esac
            [ -s "$keyring" ] && [ -f "$keyring" ] || exit 1
            keyrings=$((keyrings+1)) ;;
          --force-check-gpg) signatures=$((signatures+1)) ;;
          --no-check-gpg) exit 1 ;;
        esac
        set -- "$@" "$arg"
      done
      [ "$found:$keyrings:$signatures" = 1:1:1 ] && command -v gpgv >/dev/null 2>&1 || exit 1
      if [ "$suite" != "$selected" ]; then
        [ -r "/usr/share/debootstrap/scripts/$selected" ] || exit 1
        normalized=$(deployment_bootstrap_retarget "$selected" "$suite" "$local_mirror" "$@") || exit 1
        old_ifs=$IFS
        IFS='
'
        set -f
        # The pure transformer allows only whitespace-free options and paths.
        # shellcheck disable=SC2086
        set -- $normalized
        IFS=$old_ifs
        suite=$selected
      fi
      if installer_deployment_base_try "$0" "$suite" "$@"; then exit 0; else
        status=$?
        case "$status" in 76|124|125|129|130|137|143) exit "$status" ;; esac
      fi
      exec run-debootstrap "$@"
    fi
    if [ -r "$host_env" ] && installer_load_context_if_present && installer_load_data_env "$host_env"; then
      if installer_deployment_personal_try "$0"; then exit 0; else
        status=$?
        case "$status" in 76|124|125|129|130|137|143) exit "$status" ;; esac
      fi
      # Align the cold bootstrap with the signed target archive rather than
      # building a mixed-suite receipt from the CD and later network metadata.
      # Personal restore was already tried, so no download is added on a hit.
      selected=${INSTALLER_SUITE:-}
      case "$selected" in forky|trixie) ;; *) exit 1 ;; esac
      if [ "$suite" != "$selected" ]; then
        mirror=${INSTALLER_BOOTSTRAP_NETWORK_MIRROR:-}
        if command -v gpgv >/dev/null 2>&1 &&
           [ -s /usr/share/keyrings/archive.gpg ] &&
           [ -r "/usr/share/debootstrap/scripts/$selected" ] &&
           normalized=$(deployment_bootstrap_retarget "$selected" "$suite" "$mirror" "$@"); then
          old_ifs=$IFS
          IFS='
'
          set -f
          # shellcheck disable=SC2086
          set -- $normalized
          IFS=$old_ifs
          suite=$selected
          installer_info "cold bootstrap aligned with signed target suite $selected" || :
        else
          # A legacy CD install may still proceed; exact offline preparation
          # must continue to reject incompatible package/version receipts.
          installer_warn 'selected-suite cold bootstrap unavailable; retaining native media acquisition'
        fi
      fi
      if installer_deployment_base_try "$0" "$suite" "$@"; then
        exit 0
      else
        status=$?
        case "$status" in 76|124|125|129|130|137|143) exit "$status" ;; esac
      fi
      if installer_external_debootstrap_checkpoint "$TARGET_ROOT" restore "$suite"; then :; else
        status=$?
        case "$status" in 76|124|125|129|130|137|143) exit "$status" ;; esac
        installer_warn 'optional external bootstrap cache restore failed; using ordinary acquisition'
      fi
    fi
    exec run-debootstrap "$@" ;;
  restore) [ "$mode" != offline ] || exit 1 ;;
  *) exit 1 ;;
esac
[ -r "$host_env" ] || exit 0
installer_load_data_env "$host_env" || exit 0
if installer_external_debootstrap_checkpoint "$TARGET_ROOT" restore "$1"; then
  exit 0
else
  status=$?
  case "$status" in
    76|124|125|129|130|137|143) exit "$status" ;;
    *) installer_warn 'optional external bootstrap cache restore failed; using ordinary acquisition' ;;
  esac
fi
