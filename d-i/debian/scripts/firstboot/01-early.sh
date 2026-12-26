#!/bin/sh
set -u

PATH=__INSTALLER_PATH_DIR_USR_LOCAL_SBIN__:__INSTALLER_PATH_DIR_USR_LOCAL_BIN__:__INSTALLER_PATH_DIR_USR_SBIN__:__INSTALLER_PATH_DIR_USR_BIN__:__INSTALLER_PATH_DIR_SBIN__:__INSTALLER_PATH_DIR_BIN__
export PATH
umask 077

FIRSTBOOT_LOG_DIR=${FIRSTBOOT_LOG_DIR:-__INSTALLER_PATH_DIR_FIRSTBOOT_LOG__}
FIRSTBOOT_DATA_DIR=${FIRSTBOOT_DATA_DIR:-${FIRSTBOOT_LOG_DIR}__INSTALLER_PATH_DIR_DATA__}
FIRSTBOOT_LOG_FILE=${FIRSTBOOT_LOG_FILE:-${FIRSTBOOT_LOG_DIR}/20-firstboot.log}

mkdir -p "$FIRSTBOOT_LOG_DIR" "$FIRSTBOOT_DATA_DIR" 2>__INSTALLER_PATH_DIR_DEV__/null || exit 1
: >>"$FIRSTBOOT_LOG_FILE" 2>__INSTALLER_PATH_DIR_DEV__/null || exit 1

# The published shared library owns logging and bounded capture in every stage.
firstboot_logging="${FIRSTBOOT_SCRIPT_DIR:-__INSTALLER_PATH_DIR_FIRSTBOOT_LIB__}/logging.sh"
[ -f "$firstboot_logging" ] && [ ! -L "$firstboot_logging" ] || {
  printf '%s\n' 'fatal: shared firstboot logging library is unavailable' >&2
  exit 1
}
# shellcheck disable=SC1090
. "$firstboot_logging" || exit 1
unset firstboot_logging

desktop_defaults=__INSTALLER_PATH_DIR_ETC_LABWC__/desktop.conf
if [ -e "$desktop_defaults" ] || [ -L "$desktop_defaults" ]; then
  if [ ! -f "$desktop_defaults" ] || [ -L "$desktop_defaults" ]; then
    log_line early error desktop-defaults "unsafe_path=${desktop_defaults}"
    exit 1
  fi
  if [ "$(find -P "$desktop_defaults" -maxdepth 0 -printf '%U:%G:%m:%n')" != 0:0:644:1 ]; then
    log_line early error desktop-defaults 'installed_metadata_invalid=true'
    exit 1
  fi
  log_line early info desktop-defaults 'installed_metadata_verified=true owner=root:root mode=0644'
fi
unset desktop_defaults

redacted_cmdline() {
  redacted=
  if [ -r __INSTALLER_PATH_DIR_PROC__/cmdline ]; then
    for arg in $(cat __INSTALLER_PATH_DIR_PROC__/cmdline 2>__INSTALLER_PATH_DIR_DEV__/null || true); do
      case "$arg" in
        iommu.passthrough=0|iommu.passthrough=1) ;;
        primary_gpg_passphrase=*|fruux_username=*|fruux_password=*|obs_username=*|netcfg/wireless_wpa=*|wireless_wpa=*|wifi_wpa=*|*[Pp][Aa][Ss][Ss]*=*|*[Ss][Ee][Cc][Rr][Ee][Tt]*=*|*[Tt][Oo][Kk][Ee][Nn]*=*|*[Kk][Ee][Yy]*=*)
          arg=${arg%%=*}=REDACTED
          ;;
      esac
      redacted="${redacted:+$redacted }$arg"
    done
  fi
  printf '%s\n' "$redacted"
}

{
  printf 'timestamp=%s\n' "$(timestamp)"
  printf 'hostname=%s\n' "$(hostname 2>__INSTALLER_PATH_DIR_DEV__/null || printf unknown)"
  printf 'kernel_release=%s\n' "$(uname -r 2>__INSTALLER_PATH_DIR_DEV__/null || printf unknown)"
  printf 'machine=%s\n' "$(uname -m 2>__INSTALLER_PATH_DIR_DEV__/null || printf unknown)"
  printf 'boot_id=%s\n' "$(cat __INSTALLER_PATH_DIR_PROC__/sys/kernel/random/boot_id 2>__INSTALLER_PATH_DIR_DEV__/null || printf unknown)"
  if [ -r __INSTALLER_PATH_DIR_ETC__/os-release ]; then
    grep -E '^(ID|VERSION_ID|PRETTY_NAME)=' __INSTALLER_PATH_DIR_ETC__/os-release || true
  fi
} >"${FIRSTBOOT_DATA_DIR}__INSTALLER_PATH_DIR_BOOT__.env" 2>&1 || true
chmod 0600 "${FIRSTBOOT_DATA_DIR}__INSTALLER_PATH_DIR_BOOT__.env" 2>__INSTALLER_PATH_DIR_DEV__/null || true

redacted_cmdline >"${FIRSTBOOT_DATA_DIR}/cmdline.txt" 2>__INSTALLER_PATH_DIR_DEV__/null || true
chmod 0600 "${FIRSTBOOT_DATA_DIR}/cmdline.txt" 2>__INSTALLER_PATH_DIR_DEV__/null || true

if command -v systemctl >__INSTALLER_PATH_DIR_DEV__/null 2>&1; then
  capture systemd-version.txt systemctl --version
  capture systemd-targets.txt systemctl list-units --type=target --all --no-pager --plain
  capture systemd-failed.txt systemctl --failed --no-pager --plain
  capture systemd-boot-state.txt systemctl status local-fs.target sysinit.target basic.target multi-user.target network-online.target --no-pager --lines=30
  for target_name in local-fs sysinit basic multi-user; do
    target_state=$(systemctl is-active "${target_name}.target" 2>__INSTALLER_PATH_DIR_DEV__/null || true)
    case "$target_name" in
      local-fs) log_stage=local-filesystems ;;
      *) log_stage=$target_name ;;
    esac
    log_line "$log_stage" info systemd "${target_name}.target=${target_state:-unknown}"
  done
fi

if command -v journalctl >__INSTALLER_PATH_DIR_DEV__/null 2>&1; then
  capture journal-warnings.txt journalctl -b -p warning --no-pager -n 200
fi

log_line early info firstboot "early_collection_complete=true"
exit 0
