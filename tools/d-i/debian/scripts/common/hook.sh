#!/bin/sh

hook_prepend_path_dir() {
  hook_path_dir=$1

  case ":${PATH:-}:" in
    *":${hook_path_dir}:"*) ;;
    *)
      if [ -n "${PATH:-}" ]; then
        PATH="${hook_path_dir}:$PATH"
      else
        PATH=$hook_path_dir
      fi
      ;;
  esac
}

hook_prepare_installer_path() {
  for hook_path_dir in \
    "${DIR_INSTALLER_USR_LOCAL_SBIN}" \
    "${DIR_INSTALLER_USR_LOCAL_BIN}" \
    "${DIR_INSTALLER_SBIN}" \
    "${DIR_INSTALLER_USR_SBIN}" \
    "${DIR_INSTALLER_BIN}" \
    "${DIR_INSTALLER_USR_BIN}"
  do
    hook_prepend_path_dir "$hook_path_dir"
  done
  export PATH
}

hook_prepare_installer_path

hook_target_is_mounted() {
  installer_mounts_has_mountpoint ${TARGET_ROOT} /proc/mounts
}

hook_persist_log() {
  log_path=$1
  target_log_file=$2

  installer_persist_log_file "$log_path" "$target_log_file"
}

hook_ensure_installer_command() {
  cmd=$1
  udeb=$2

  hook_prepare_installer_path
  command -v "$cmd" >/dev/null 2>&1 && return 0
  command -v anna-install >/dev/null 2>&1 || {
    installer_fatal "anna-install is unavailable while preparing installer tool ${cmd} from ${udeb}"
  }
  installer_info "installing installer udeb ${udeb} to provide ${cmd}"
  anna-install "$udeb" >/dev/null 2>&1 || {
    installer_fatal "anna-install ${udeb} failed while preparing ${cmd}"
  }
  command -v "$cmd" >/dev/null 2>&1 || {
    installer_fatal "required installer tool ${cmd} is still unavailable after anna-install ${udeb}"
  }
}

hook_ensure_installer_udeb() {
  udeb=$1

  command -v anna-install >/dev/null 2>&1 || {
    installer_fatal "anna-install is unavailable while preparing installer udeb ${udeb}"
  }
  installer_info "installing installer udeb ${udeb}"
  anna-install "$udeb" >/dev/null 2>&1 || {
    installer_fatal "anna-install ${udeb} failed while preparing installer runtime"
  }
}

hook_anna_install_optional() {
  udeb=$1

  command -v anna-install >/dev/null 2>&1 || return 1
  anna-install "$udeb" >/dev/null 2>&1
}

hook_preload_installer_udeb() {
  udeb=$1

  command -v anna-install >/dev/null 2>&1 || {
    installer_warn "anna-install is unavailable while preloading installer udeb ${udeb}"
    return 1
  }
  installer_info "preloading installer udeb ${udeb}"
  anna-install "$udeb" >/dev/null 2>&1 || {
    installer_warn "anna-install ${udeb} failed during optional preload"
    return 1
  }
}

hook_preload_installer_command() {
  cmd=$1
  udeb=$2

  hook_prepare_installer_path
  command -v "$cmd" >/dev/null 2>&1 && return 0
  command -v anna-install >/dev/null 2>&1 || {
    installer_warn "anna-install is unavailable while preloading installer tool ${cmd} from ${udeb}"
    return 1
  }
  if ! anna-install "$udeb" >/dev/null 2>&1; then
    installer_warn "anna-install ${udeb} failed while preloading ${cmd}"
    return 1
  fi
  if command -v "$cmd" >/dev/null 2>&1; then
    installer_info "preloaded installer tool ${cmd} via ${udeb}"
    return 0
  fi
  installer_warn "${cmd} is still unavailable after anna-install ${udeb}"
  return 1
}

hook_storage_probe_settle() {
  if command -v modprobe >/dev/null 2>&1; then
    for hook_storage_module in \
      nvme nvme_core \
      ahci libahci sd_mod scsi_mod \
      virtio_blk virtio_pci virtio_scsi \
      xen-blkfront \
      mmc_block
    do
      modprobe "$hook_storage_module" >/dev/null 2>&1 || true
    done
  fi
  if command -v udevadm >/dev/null 2>&1; then
    udevadm settle --timeout=5 >/dev/null 2>&1 || true
  fi
}

hook_selected_storage_class() {
  if [ -n "${INSTALLER_DISK_CLASS:-}" ]; then
    printf '%s\n' "$INSTALLER_DISK_CLASS"
    return 0
  fi
  installer_selected_class_for_purpose storage 2>/dev/null || true
}

hook_nvme_install_disk_candidates() {
  hook_candidates=${1:-}
  hook_nvme_candidates=

  case $- in
    *f*) hook_restore_glob=false ;;
    *)
      hook_restore_glob=true
      set -f
      ;;
  esac
  for hook_candidate in $hook_candidates; do
    case "$hook_candidate" in
      /dev/nvme*)
        hook_nvme_candidates="${hook_nvme_candidates:+$hook_nvme_candidates }$hook_candidate"
        ;;
    esac
  done
  if [ "$hook_restore_glob" = true ]; then
    set +f
  fi

  if [ -n "$hook_nvme_candidates" ]; then
    printf '%s\n' "$hook_nvme_candidates"
  else
    printf '%s\n' "/dev/nvme0n1 /dev/nvme*n*"
  fi
}

hook_normalize_install_disk_candidates() {
  # Class metadata is authored as a human-readable comma-separated list, while
  # the detector consumes shell words. Normalize the separator before glob
  # expansion so a device never reaches validation with a trailing comma.
  hook_candidate_text=$(printf '%s\n' "${1:-}" | tr ',' ' ')
  printf '%s\n' "$hook_candidate_text"
}

hook_blkid_supports_lowlevel_export() {
  blkid_path=$(command -v blkid 2>/dev/null || true)
  [ -n "$blkid_path" ] || return 1
  case "$blkid_path" in
    /*)
      blkid_real=$(readlink -f "$blkid_path" 2>/dev/null || printf '%s' "$blkid_path")
      if [ -e /bin/busybox ]; then
        busybox_real=$(readlink -f /bin/busybox 2>/dev/null || printf '/bin/busybox')
        [ "$blkid_real" != "$busybox_real" ] || return 1
      fi
      case "${blkid_real##*/}" in
        busybox|busybox.*) return 1 ;;
      esac
      ;;
  esac
  if blkid -p -o export /dev/null >/dev/null 2>&1; then
    return 0
  else
    blkid_rc=$?
  fi
  [ "$blkid_rc" -eq 2 ]
}

hook_ensure_util_linux_blkid() {
  hook_prepare_installer_path
  hook_blkid_supports_lowlevel_export && return 0
  command -v anna-install >/dev/null 2>&1 || {
    installer_fatal "anna-install is unavailable while preparing util-linux blkid from util-linux-udeb"
  }
  installer_info "installing installer udeb util-linux-udeb to provide full blkid (-p -o export)"
  anna-install util-linux-udeb >/dev/null 2>&1 || {
    installer_fatal "anna-install util-linux-udeb failed while preparing util-linux blkid"
  }
  hook_prepare_installer_path
  hash -r 2>/dev/null || true
  hook_blkid_supports_lowlevel_export || {
    installer_fatal "required util-linux blkid (-p -o export) is still unavailable after anna-install util-linux-udeb"
  }
}

hook_preload_partition_tooling() {
  # Each tool's actual availability is the guard across installer phases.
  # The fdisk udeb provides sfdisk; requesting it unconditionally as well
  # duplicated anna calls in early and partman even after successful loading.
  hook_preload_installer_command parted parted-udeb || true
  hook_preload_installer_command sfdisk fdisk-udeb || true
  hook_ensure_util_linux_blkid
}

hook_ensure_partition_tooling() {
  hook_ensure_installer_command parted parted-udeb
  hook_ensure_installer_command sfdisk fdisk-udeb
  hook_ensure_util_linux_blkid
}

hook_resolve_install_disk() {
  detect_disk_helper=$1
  host_profile=$2
  if command -v installer_operation_context >/dev/null 2>&1; then
    if command -v installer_operation_context_repo >/dev/null 2>&1; then
      installer_operation_context_repo scripts/common/hook.sh 194 hook_resolve_install_disk
    else
      installer_operation_context unknown 194 hook_resolve_install_disk
    fi
  fi
  explicit_install_disk=${DEV_INSTALL_DISK:-}
  installer_resolve_install_target_defaults
  hook_storage_probe_settle
  # Disk authorization must be able to identify reserved cache/secrets media.
  # BusyBox blkid lacks -p -o export, so verify util-linux blkid capability.
  hook_ensure_util_linux_blkid
  storage_class=$(hook_selected_storage_class)
  disk_candidates=${INSTALL_DISK_CANDIDATES:-}
  disk_candidates=$(hook_normalize_install_disk_candidates "$disk_candidates")
  # disk/nvme is the unified bare-metal Btrfs/XFS class covering both NVMe and
  # internal SATA targets. Prefer NVMe-only candidates first when an eligible
  # internal NVMe exists (avoiding ambiguity with secondary SATA data drives),
  # but keep the full normalized candidate set when the only NVMe present is
  # reserved DEBIAN_CACHE/DEBIAN_SECRETS or external media and the real install
  # disk is SATA (/dev/sd*).
  detected_disk=
  if [ "$storage_class" = nvme ] && [ -z "$explicit_install_disk" ]; then
    nvme_candidates=$(hook_nvme_install_disk_candidates "$disk_candidates")
    if detected_disk=$(INSTALL_DISK_CANDIDATES="$nvme_candidates" \
        DEV_INSTALL_DISK="" "$detect_disk_helper" "$host_profile" 2>/dev/null) && [ -n "$detected_disk" ]; then
      :
    else
      detected_disk=
    fi
  fi
  # A policy default is not an explicit override. Validate every path, including
  # explicit devices and the disk selected by the earlier phase.
  if [ -z "$detected_disk" ]; then
    if detected_disk=$(INSTALL_DISK_CANDIDATES="$disk_candidates" \
        DEV_INSTALL_DISK="$explicit_install_disk" "$detect_disk_helper" "$host_profile"); then
      [ -n "$detected_disk" ] || installer_fatal 'disk detector returned an empty selection'
    else
      disk_status=$?
      installer_fatal "install disk selection rejected (status $disk_status); no destructive operation is permitted"
    fi
  fi
  DEV_INSTALL_DISK=$detected_disk
  export DEV_INSTALL_DISK
  if command -v installer_operation_context >/dev/null 2>&1; then
    if command -v installer_operation_context_repo >/dev/null 2>&1; then
      installer_operation_context_repo scripts/common/hook.sh 231 detect_disk_identity
    else
      installer_operation_context unknown 231 detect_disk_identity
    fi
  fi
  disk_identity=$("$detect_disk_helper" --identity "$DEV_INSTALL_DISK") ||
    installer_fatal 'cannot verify selected disk identity'
  installer_lifecycle_paths || installer_fatal 'cannot create private disk identity state'
  disk_record=${FILE_INSTALLER_SELECTED_DISK_IDENTITY:?selected disk identity path must be loaded}
  [ "${disk_record%/*}" = "$LC_STATE" ] || installer_fatal 'disk identity state differs from the installer lifecycle root'
  disk_temp=$(mktemp "$LC_STATE/.disk-identity.XXXXXX") || installer_fatal 'cannot stage disk identity'
  printf '%s\n' "$disk_identity" >"$disk_temp" || installer_fatal 'cannot record disk identity'
  if [ -e "$disk_record" ] || [ -L "$disk_record" ]; then
    [ -f "$disk_record" ] && [ ! -L "$disk_record" ] && cmp -s "$disk_temp" "$disk_record" ||
      installer_fatal 'selected disk identity changed between installer phases'
    rm -f "$disk_temp"
  else
    chmod 0600 "$disk_temp"
    mv "$disk_temp" "$disk_record"
  fi
  installer_info "using validated install disk ${DEV_INSTALL_DISK}"
}
