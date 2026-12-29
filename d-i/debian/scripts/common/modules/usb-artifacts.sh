#!/bin/sh
# USB artifact partition secrets staging, non-fatal Btrfs & F2FS snapshot
# capture, and immediate post-partitioning snapshot restore with fresh-install
# identity, storage rebinding, and bootloader finalization.
# Strictly BusyBox/Dash-portable: uses /sys/class/block, /proc/mounts,
# /proc/cmdline, df -kP, du -sk, readlink -f, awk, and installer_metadata_value.

usb_artifact_part_valid() {
  case "${1:-}" in
    [1-9]|[1-9][0-9]|1[01][0-9]|12[0-8]) return 0 ;;
    *) return 1 ;;
  esac
}

usb_artifact_relpath_valid() {
  usb_rel=${1:-}
  [ -n "$usb_rel" ] || return 1
  [ "${#usb_rel}" -le 256 ] || return 1
  case "$usb_rel" in
    /*|*/|*//*|.|..|./*|../*|*/.|*/../*|*/..) return 1 ;;
  esac
  case "$usb_rel" in
    *[!A-Za-z0-9._/-]*) return 1 ;;
  esac
  return 0
}

usb_artifact_partition_path() {
  usb_parent=$1
  usb_part_num=$2
  case "$usb_parent" in
    nvme*n*|mmcblk*|loop*) printf '/dev/%sp%s\n' "$usb_parent" "$usb_part_num" ;;
    *) printf '/dev/%s%s\n' "$usb_parent" "$usb_part_num" ;;
  esac
}

usb_artifact_parent_disk() (
  dev_path=${1:-}
  [ -n "$dev_path" ] || exit 1
  real=$(readlink -f "$dev_path" 2>/dev/null) || exit 1
  leaf=${real##*/}
  [ -n "$leaf" ] && [ -e "/sys/class/block/$leaf" ] || exit 1
  if [ -e "/sys/class/block/$leaf/partition" ]; then
    sys=$(readlink -f "/sys/class/block/$leaf" 2>/dev/null) || exit 1
    parent=${sys%/*}
    printf '%s\n' "${parent##*/}"
  else
    printf '%s\n' "$leaf"
  fi
)

usb_artifact_is_install_disk() (
  cand=${1:-}
  [ -n "${DEV_INSTALL_DISK:-}" ] || exit 1
  cand_parent=$(usb_artifact_parent_disk "$cand") || exit 1
  inst_parent=$(usb_artifact_parent_disk "$DEV_INSTALL_DISK") || exit 1
  [ "$cand_parent" = "$inst_parent" ]
)

usb_artifact_disk_is_usb() (
  disk=${1:-}
  sys_disk="/sys/class/block/$disk"
  [ -d "$sys_disk" ] && [ ! -e "$sys_disk/partition" ] || exit 1
  real=$(readlink -f "$sys_disk" 2>/dev/null) || exit 1
  case "$real" in
    */usb*) exit 0 ;;
  esac
  cur=$real
  while [ -n "$cur" ] && [ "$cur" != /sys ] && [ "$cur" != / ]; do
    if [ -L "$cur/subsystem" ]; then
      sub=$(readlink -f "$cur/subsystem" 2>/dev/null || true)
      case "$sub" in
        */usb) exit 0 ;;
      esac
    fi
    cur=${cur%/*}
  done
  if [ -r "$sys_disk/removable" ] && [ "$(cat "$sys_disk/removable" 2>/dev/null || printf 0)" = 1 ]; then
    exit 0
  fi
  exit 1
)

usb_artifact_persist_partition() (
  umask 077
  state=$1
  part=$2
  tmp=$(mktemp "$state/.usb-artifacts.part.XXXXXX") || exit 1
  if printf '%s\n' "$part" >"$tmp" && chmod 0600 "$tmp" && mv -f "$tmp" "$state/usb-artifacts.part"; then
    exit 0
  fi
  rm -f "$tmp" || :
  exit 1
)

usb_artifact_resolve_partition() (
  set +x
  set +v
  umask 077
  part_num=${USB_ARTIFACT_PART:-3}
  usb_artifact_part_valid "$part_num" || exit 2

  state=
  if command -v installer_runtime_state_dir >/dev/null 2>&1; then
    state=$(installer_runtime_state_dir) || exit 2
  elif [ -n "${DIR_INSTALLER_RUNTIME_STATE:-}" ]; then
    state=$DIR_INSTALLER_RUNTIME_STATE
  fi

  # Cache hit from earlier installer phase.
  if [ -n "$state" ] && [ -f "$state/usb-artifacts.part" ] && [ ! -L "$state/usb-artifacts.part" ]; then
    cached=$(cat "$state/usb-artifacts.part" 2>/dev/null || true)
    if [ -n "$cached" ] && [ -b "$cached" ] && ! usb_artifact_is_install_disk "$cached"; then
      printf '%s\n' "$cached"
      exit 0
    fi
  fi

  # Optional explicit kernel cmdline override (usb_artifact_dev=/dev/...).
  cmdline_file=${INSTALLER_CMDLINE_FILE:-/proc/cmdline}
  if [ -r "$cmdline_file" ]; then
    for token in $(cat "$cmdline_file" 2>/dev/null || true); do
      case "$token" in
        usb_artifact_dev=/dev/*)
          override=${token#usb_artifact_dev=}
          if [ -b "$override" ] && ! usb_artifact_is_install_disk "$override"; then
            [ -z "$state" ] || usb_artifact_persist_partition "$state" "$override" || :
            printf '%s\n' "$override"
            exit 0
          fi
          ;;
      esac
    done
  fi

  # Primary resolution: find the physical USB boot media mounted at /cdrom,
  # /hd-media, or /media in /proc/mounts and select partition USB_ARTIFACT_PART
  # on that exact same parent disk.
  mounts_file=${INSTALLER_MOUNTS_FILE:-/proc/mounts}
  if [ -r "$mounts_file" ]; then
    for msrc in $(awk '
      $2 == "/cdrom" || $2 == "/hd-media" || $2 == "/media" || index($2, "/media/") == 1 {
        if (substr($1, 1, 5) == "/dev/") print $1
      }
    ' "$mounts_file" 2>/dev/null); do
      parent=$(usb_artifact_parent_disk "$msrc" 2>/dev/null || true)
      [ -n "$parent" ] || continue
      case "$parent" in
        loop*|sr*|ram*|dm-*) continue ;;
      esac
      cand=$(usb_artifact_partition_path "$parent" "$part_num")
      if [ -b "$cand" ] && ! usb_artifact_is_install_disk "$cand"; then
        [ -z "$state" ] || usb_artifact_persist_partition "$state" "$cand" || :
        printf '%s\n' "$cand"
        exit 0
      fi
    done
  fi

  # Secondary resolution: check kernel cmdline root/preseed/boot media hints.
  if [ -r "$cmdline_file" ]; then
    for token in $(cat "$cmdline_file" 2>/dev/null || true); do
      case "$token" in
        cdrom-detect/try-usb=*|preseed/file=/cdrom/*|preseed/file=/hd-media/*) ;;
        iso-scan/filename=*|findiso=*) ;;
        root=/dev/*|boot_dev=/dev/*)
          hint=${token#*=}
          parent=$(usb_artifact_parent_disk "$hint" 2>/dev/null || true)
          if [ -n "$parent" ]; then
            cand=$(usb_artifact_partition_path "$parent" "$part_num")
            if [ -b "$cand" ] && ! usb_artifact_is_install_disk "$cand"; then
              [ -z "$state" ] || usb_artifact_persist_partition "$state" "$cand" || :
              printf '%s\n' "$cand"
              exit 0
            fi
          fi
          ;;
      esac
    done
  fi

  # Fallback: unique USB-bus/removable disk carrying partition USB_ARTIFACT_PART,
  # strictly excluding the selected target installation disk.
  found=
  count=0
  for sys_entry in /sys/class/block/*; do
    [ -d "$sys_entry" ] && [ ! -e "$sys_entry/partition" ] || continue
    disk=${sys_entry##*/}
    case "$disk" in
      loop*|ram*|dm-*|sr*|fd*|zram*|md*) continue ;;
    esac
    usb_artifact_disk_is_usb "$disk" || continue
    cand=$(usb_artifact_partition_path "$disk" "$part_num")
    [ -b "$cand" ] || continue
    if usb_artifact_is_install_disk "$cand"; then
      continue
    fi
    found=$cand
    count=$((count + 1))
  done

  if [ "$count" -eq 1 ] && [ -n "$found" ]; then
    [ -z "$state" ] || usb_artifact_persist_partition "$state" "$found" || :
    printf '%s\n' "$found"
    exit 0
  fi

  exit 1
)

usb_artifact_copy_secret() (
  set +x
  set +v
  umask 077
  src=$1
  dst=$2
  max_bytes=$3
  [ -f "$src" ] && [ ! -L "$src" ] && [ -r "$src" ] || exit 1
  size=$(wc -c <"$src" | tr -d '[:space:]') || exit 1
  case "$size" in ''|*[!0-9]*) exit 1 ;; esac
  [ "$size" -gt 0 ] && [ "$size" -le "$max_bytes" ] || exit 1
  cp "$src" "$dst" || exit 1
  chmod 0600 "$dst" || exit 1
  exit 0
)

installer_usb_artifact_secrets_prepare() (
  set -eu
  set +x
  set +v
  umask 077

  state=$(installer_runtime_state_dir) || exit 2
  dest="$state/usb-secrets"
  profile=${INSTALLER_HOST_PROFILE_ENV_NAME:-${HOST_PROFILE:-default}}

  # Idempotent fast path if secrets were already staged in this installer session.
  if [ -d "$dest" ] && [ ! -L "$dest" ] && [ -f "$dest/.ready" ] && [ ! -L "$dest/.ready" ]; then
    if [ -f "$dest/.profile" ] && [ "$(cat "$dest/.profile" 2>/dev/null || true)" = "$profile" ]; then
      exit 0
    fi
    rm -rf "$dest"
  fi

  secrets_rel=${USB_ARTIFACT_SECRETS_PATH:-}
  if [ -z "$secrets_rel" ]; then
    case "${INSTALLER_HOST_VARIANT:-}" in
      server) secrets_rel='preseed/server/secrets' ;;
      *) secrets_rel='preseed/desktop/secrets' ;;
    esac
  fi
  usb_artifact_relpath_valid "$secrets_rel" || {
    installer_error "invalid USB_ARTIFACT_SECRETS_PATH: $secrets_rel" || :
    exit 2
  }

  usb_part=$(usb_artifact_resolve_partition) || {
    installer_error "unable to resolve USB artifact partition (USB_ARTIFACT_PART=${USB_ARTIFACT_PART:-3})" || :
    exit 1
  }

  mnt=$(mktemp -d "$state/.usb-secrets-mnt.XXXXXX") || exit 2
  chmod 0700 "$mnt"
  stage=
  mounted=false

  cleanup_usb_secrets() {
    rc=$?
    trap - 0
    trap '' HUP INT TERM
    if [ "$mounted" = true ]; then
      if ! umount "$mnt" >/dev/null 2>&1; then
        [ "$rc" -ne 0 ] || rc=76
      else
        mounted=false
      fi
    fi
    if [ "$mounted" = false ]; then
      rmdir "$mnt" 2>/dev/null || :
    fi
    if [ -n "$stage" ] && [ -d "$stage" ]; then
      rm -rf "$stage" || :
    fi
    exit "$rc"
  }
  trap cleanup_usb_secrets 0
  trap 'exit 76' HUP INT TERM

  if ! mount -o ro,nodev,nosuid,noexec "$usb_part" "$mnt"; then
    installer_error "unable to mount USB artifact partition read-only: $usb_part" || :
    exit 1
  fi
  mounted=true

  src="$mnt/$secrets_rel"
  [ -d "$src" ] && [ ! -L "$src" ] || {
    installer_error "USB secrets directory missing or unsafe on $usb_part: $secrets_rel" || :
    exit 1
  }

  stage=$(mktemp -d "$state/.usb-secrets.XXXXXX") || exit 2
  chmod 0700 "$stage"

  if [ -e "$src/preseed.env" ] || [ -L "$src/preseed.env" ]; then
    usb_artifact_copy_secret "$src/preseed.env" "$stage/preseed.env" 65536 || {
      installer_error "invalid preseed.env on USB secrets directory $secrets_rel" || :
      exit 1
    }
  fi

  if [ -e "$src/git_ed25519" ] || [ -L "$src/git_ed25519" ] ||
     [ -e "$src/git_ed25519.pub" ] || [ -L "$src/git_ed25519.pub" ]; then
    usb_artifact_copy_secret "$src/git_ed25519" "$stage/git_ed25519" 16384 &&
      usb_artifact_copy_secret "$src/git_ed25519.pub" "$stage/git_ed25519.pub" 4096 || {
      installer_error "incomplete or invalid Git SSH keypair on USB secrets directory $secrets_rel" || :
      exit 1
    }
  fi

  if [ -e "$src/lan_ed25519.pub" ] || [ -L "$src/lan_ed25519.pub" ]; then
    usb_artifact_copy_secret "$src/lan_ed25519.pub" "$stage/lan_ed25519.pub" 4096 || {
      installer_error "invalid lan_ed25519.pub on USB secrets directory $secrets_rel" || :
      exit 1
    }
  fi

  aptly_name=${DEVOPS_APTLY_SIGNING_KEY_FILE_NAME:-aptly-jcramer.xyz-gpg.asc}
  if [ -e "$src/$aptly_name" ] || [ -L "$src/$aptly_name" ]; then
    usb_artifact_copy_secret "$src/$aptly_name" "$stage/aptly-jcramer.xyz-gpg.asc" 1048576 || {
      installer_error "invalid Aptly signing key on USB secrets directory $secrets_rel/$aptly_name" || :
      exit 1
    }
  fi

  if [ -f "$stage/preseed.env" ]; then
    ca_name=$(INSTALLER_PRESEED_ENV_FILE="$stage/preseed.env" preseed_env_read_value dns_upstream_tls_ca_name_custom 2>/dev/null || true)
    if [ -n "$ca_name" ]; then
      if installer_secret_ca_name_valid "$ca_name"; then
        if [ -e "$src/$ca_name" ] || [ -L "$src/$ca_name" ]; then
          usb_artifact_copy_secret "$src/$ca_name" "$stage/dns-upstream-ca" 262144 &&
            printf '%s\n' "$ca_name" >"$stage/dns-upstream-ca.name" &&
            chmod 0600 "$stage/dns-upstream-ca.name" || {
            installer_error "invalid custom DNS CA file on USB secrets directory: $ca_name" || :
            exit 1
          }
        fi
      elif [ "${SYSTEM_DNS_UPSTREAM_TLS_CA_CUSTOM_ENABLE:-false}" = true ]; then
        installer_error "invalid custom DNS CA filename in preseed.env" || :
        exit 1
      else
        installer_warn "ignoring unused invalid custom DNS CA filename in preseed.env" || :
      fi
    fi
  fi

  printf '%s\n' "$profile" >"$stage/.profile" && chmod 0600 "$stage/.profile" || exit 1
  printf 'ready\n' >"$stage/.ready" && chmod 0600 "$stage/.ready" || exit 1

  mounted=false
  if ! umount "$mnt"; then
    installer_error 'USB secrets partition unmount failed; retained mountpoint' || :
    exit 76
  fi
  rmdir "$mnt" 2>/dev/null || :

  [ ! -e "$dest" ] && [ ! -L "$dest" ] || exit 2
  mv "$stage" "$dest" || exit 1
  stage=
  installer_info "staged installer secrets from USB partition ${usb_part} (${secrets_rel})" || :
  exit 0
)

# ---------------------------------------------------------------------------
# USB Snapshot & Restore Helpers (Btrfs & F2FS)
# ---------------------------------------------------------------------------

usb_snapshot_family_name() {
  fam=${STORAGE_FAMILY:-${INSTALLER_STORAGE_FAMILY:-}}
  case "$fam" in
    btrfs|vm) printf 'btrfs\n'; return 0 ;;
    f2fs) printf 'f2fs\n'; return 0 ;;
  esac
  case "${INSTALLER_HOST_PROFILE_ENV_NAME:-}" in
    f2fs-*) printf 'f2fs\n' ;;
    *) printf 'btrfs\n' ;;
  esac
}

# Resolve the live mounted block device for a mountpoint from /proc/mounts.
# Transparently returns dm-crypt mappers (/dev/mapper/cryptroot, crypthome)
# as well as plain block partitions.
usb_snapshot_mount_source() {
  awk -v mp="$1" '
    $2 == mp { src = $1 }
    END { if (src != "") print src }
  ' "${INSTALLER_MOUNTS_FILE:-/proc/mounts}" 2>/dev/null
}

usb_snapshot_meta_value() {
  awk -F= -v k="$2" '$1 == k { sub(/^[^=]*=/, ""); print; exit }' "$1" 2>/dev/null
}

usb_snapshot_cpu_isa_flags() {
  cpuinfo_path=${INSTALLER_CPUINFO_FILE:-/proc/cpuinfo}
  [ -r "$cpuinfo_path" ] || { printf 'unknown\n'; return 0; }
  LC_ALL=C awk -F: '
    $1 ~ /^flags[ \t]*$/ {
      n = split($2, f, /[ \t]+/)
      for (i = 1; i <= n; i++) has[f[i]] = 1
      if (has["avx512f"]) print "avx512"
      else if (has["avx2"]) print "avx2"
      else if (has["sse4_2"]) print "sse4_2"
      else print "baseline"
      found = 1
      exit
    }
    END { if (!found) print "unknown" }
  ' "$cpuinfo_path" 2>/dev/null
}

usb_snapshot_cpu_isa_rank() {
  case "$1" in
    baseline) printf '0\n' ;;
    sse4_2|x86-64-v2|portable) printf '1\n' ;;
    avx2) printf '2\n' ;;
    avx512) printf '3\n' ;;
    *) printf -- '-1\n' ;;
  esac
}

usb_snapshot_cpu_isa_compatible() {
  snap_isa=$1
  host_isa=${2:-$(usb_snapshot_cpu_isa_flags)}
  [ -n "$snap_isa" ] && [ "$snap_isa" != unknown ] || return 0
  [ -n "$host_isa" ] && [ "$host_isa" != unknown ] || return 0
  snap_rank=$(usb_snapshot_cpu_isa_rank "$snap_isa")
  host_rank=$(usb_snapshot_cpu_isa_rank "$host_isa")
  [ "$snap_rank" -ge 0 ] && [ "$host_rank" -ge 0 ] || return 0
  [ "$host_rank" -ge "$snap_rank" ]
}

usb_snapshot_archive_nonempty() {
  cand=$(usb_snapshot_find_archive "$1") || return 1
  [ -s "$cand" ]
}

usb_snapshot_di_decompressor_available() {
  case "$1" in
    zstd) command -v zstd >/dev/null 2>&1 ;;
    gz) command -v gzip >/dev/null 2>&1 ;;
    none|'') return 0 ;;
    *) return 1 ;;
  esac
}

usb_snapshot_archive_di_ready() {
  cand=$(usb_snapshot_find_archive "$1") || return 1
  [ -s "$cand" ] || return 1
  case "$cand" in
    *.zst) usb_snapshot_di_decompressor_available zstd ;;
    *.gz) usb_snapshot_di_decompressor_available gz ;;
    *) return 0 ;;
  esac
}

# Pre-flight validation BEFORE touching or unmounting /target.
# Verifies snapshot.ready, snapshot.meta (FORMAT=2, FAMILY, SUITE, ARCH,
# CPU_ISA_FLAGS, CRYPTO_LUKS2_*), d-i decompressor availability, and required non-empty archives.
usb_snapshot_validate_restorable() {
  v_snap_dir=$1
  v_family=$2
  v_meta="$v_snap_dir/snapshot.meta"

  if [ ! -f "$v_snap_dir/snapshot.ready" ] || [ -L "$v_snap_dir/snapshot.ready" ] ||
     [ ! -f "$v_meta" ] || [ -L "$v_meta" ]; then
    installer_warn "USB snapshot preflight failed: missing snapshot.ready or snapshot.meta" || :
    return 1
  fi
  v_format=$(usb_snapshot_meta_value "$v_meta" FORMAT)
  if [ "$v_format" != 2 ]; then
    installer_warn "USB snapshot preflight failed: unsupported FORMAT=${v_format:-missing} (expected 2)" || :
    return 1
  fi
  v_snap_family=$(usb_snapshot_meta_value "$v_meta" FAMILY)
  if [ "$v_snap_family" != "$v_family" ]; then
    installer_warn "USB snapshot preflight failed: family mismatch (snapshot=${v_snap_family:-missing}, target=${v_family})" || :
    return 1
  fi
  v_snap_suite=$(usb_snapshot_meta_value "$v_meta" SUITE)
  if [ -n "$v_snap_suite" ] && [ "$v_snap_suite" != unknown ] &&
     [ -n "${INSTALLER_SUITE:-}" ] && [ "$v_snap_suite" != "$INSTALLER_SUITE" ]; then
    installer_warn "USB snapshot preflight failed: suite mismatch (snapshot=${v_snap_suite}, target=${INSTALLER_SUITE})" || :
    return 1
  fi
  v_snap_arch=$(usb_snapshot_meta_value "$v_meta" ARCH)
  v_target_arch=${INSTALLER_ARCH_CLASS:-amd64}
  if [ -n "$v_snap_arch" ] && [ "$v_snap_arch" != "$v_target_arch" ]; then
    installer_warn "USB snapshot preflight failed: arch mismatch (snapshot=${v_snap_arch}, target=${v_target_arch})" || :
    return 1
  fi
  v_snap_isa=$(usb_snapshot_meta_value "$v_meta" CPU_ISA_FLAGS)
  v_host_isa=$(usb_snapshot_cpu_isa_flags)
  if ! usb_snapshot_cpu_isa_compatible "$v_snap_isa" "$v_host_isa"; then
    installer_warn "USB snapshot preflight failed: CPU ISA incompatible (snapshot=${v_snap_isa}, target=${v_host_isa})" || :
    return 1
  fi
  v_snap_luks_root=$(usb_snapshot_meta_value "$v_meta" CRYPTO_LUKS2_ROOT)
  v_target_luks_root=${CRYPTO_LUKS2_ROOT:-false}
  if [ -n "$v_snap_luks_root" ] && [ "$v_snap_luks_root" != "$v_target_luks_root" ]; then
    installer_warn "USB snapshot preflight failed: root LUKS2 policy mismatch (snapshot=${v_snap_luks_root}, target=${v_target_luks_root})" || :
    return 1
  fi
  v_snap_luks_home=$(usb_snapshot_meta_value "$v_meta" CRYPTO_LUKS2_HOME)
  v_target_luks_home=${CRYPTO_LUKS2_HOME:-false}
  if [ -n "$v_snap_luks_home" ] && [ "$v_snap_luks_home" != "$v_target_luks_home" ]; then
    installer_warn "USB snapshot preflight failed: home LUKS2 policy mismatch (snapshot=${v_snap_luks_home}, target=${v_target_luks_home})" || :
    return 1
  fi
  v_root_codec=$(usb_snapshot_meta_value "$v_meta" ROOT_COMPRESS)
  if ! usb_snapshot_di_decompressor_available "$v_root_codec"; then
    installer_warn "USB snapshot preflight failed: d-i decompressor unavailable for ROOT_COMPRESS=${v_root_codec}" || :
    return 1
  fi

  if [ "$v_family" = btrfs ]; then
    for req_stream in \
      "$v_snap_dir/btrfs/root/@.btrfs" \
      "$v_snap_dir/btrfs/home/@home.btrfs" \
      "$v_snap_dir/btrfs/opt/@opt.btrfs"
    do
      if ! usb_snapshot_archive_di_ready "$req_stream"; then
        installer_warn "USB snapshot preflight failed: missing, empty, or undecompressible Btrfs artifact ${req_stream##*/}" || :
        return 1
      fi
    done
    if ! usb_snapshot_archive_nonempty "$v_snap_dir/partitions/boot.tar"; then
      installer_warn "USB snapshot preflight failed: missing or empty required Btrfs artifact boot.tar" || :
      return 1
    fi
  else
    if ! usb_snapshot_archive_di_ready "$v_snap_dir/partitions/root.tar"; then
      installer_warn "USB snapshot preflight failed: missing, empty, or undecompressible F2FS artifact root.tar" || :
      return 1
    fi
    if ! usb_snapshot_archive_nonempty "$v_snap_dir/partitions/boot.tar"; then
      installer_warn "USB snapshot preflight failed: missing or empty required F2FS artifact boot.tar" || :
      return 1
    fi
    v_has_home=$(usb_snapshot_meta_value "$v_meta" HAS_HOME_PART)
    if [ "$v_has_home" = true ] && ! usb_snapshot_archive_nonempty "$v_snap_dir/partitions/home.tar"; then
      installer_warn "USB snapshot preflight failed: missing or empty required F2FS artifact home.tar" || :
      return 1
    fi
  fi
  return 0
}

# Tier-1 compressor: MUST be decompressible inside the d-i initrd BEFORE /target
# root exists (used for Btrfs `btrfs send` streams and F2FS root bootstrap tar).
usb_snapshot_select_di_compressor() {
  target_dir=$1
  if command -v zstd >/dev/null 2>&1; then
    printf 'zstd\n'
  elif [ -x "$target_dir/usr/bin/pigz" ] || [ -x "$target_dir/usr/bin/gzip" ] || command -v gzip >/dev/null 2>&1; then
    printf 'gz\n'
  else
    printf 'none\n'
  fi
}

# Tier-2 compressor: decompressed AFTER /target root is restored and mounted
# (used for secondary partitions: /boot, /data, /pool, /var/tmp, F2FS /home).
# Prefers target multi-threaded zstd (installed via base-installer/includes).
usb_snapshot_select_target_compressor() {
  target_dir=$1
  if [ -x "$target_dir/usr/bin/zstd" ] || command -v zstd >/dev/null 2>&1; then
    printf 'zstd\n'
  else
    usb_snapshot_select_di_compressor "$target_dir"
  fi
}

usb_snapshot_compress_ext() {
  case "$1" in
    zstd) printf '.zst\n' ;;
    gz) printf '.gz\n' ;;
    *) printf '\n' ;;
  esac
}

usb_snapshot_compress_stream() {
  codec=$1
  target_dir=$2
  case "$codec" in
    zstd)
      if [ -x "$target_dir/usr/bin/zstd" ]; then
        chroot "$target_dir" /usr/bin/zstd -q -T0 -3 -c
      else
        zstd -q -T0 -3 -c
      fi
      ;;
    gz)
      if [ -x "$target_dir/usr/bin/pigz" ]; then
        chroot "$target_dir" /usr/bin/pigz -1 -c
      elif [ -x "$target_dir/usr/bin/gzip" ]; then
        chroot "$target_dir" /usr/bin/gzip -1 -c
      else
        gzip -1 -c
      fi
      ;;
    none)
      cat
      ;;
    *)
      return 1
      ;;
  esac
}

usb_snapshot_decompress_file() {
  archive=$1
  target_dir=$2
  use_target=${3:-false}
  case "$archive" in
    *.zst)
      if [ "$use_target" = true ] && [ -x "$target_dir/usr/bin/zstd" ]; then
        chroot "$target_dir" /usr/bin/zstd -q -d -T0 -c <"$archive"
      elif command -v zstd >/dev/null 2>&1; then
        zstd -q -d -T0 -c <"$archive"
      else
        return 1
      fi
      ;;
    *.gz)
      if [ "$use_target" = true ] && [ -x "$target_dir/usr/bin/pigz" ]; then
        chroot "$target_dir" /usr/bin/pigz -d -c <"$archive"
      elif [ "$use_target" = true ] && [ -x "$target_dir/usr/bin/gzip" ]; then
        chroot "$target_dir" /usr/bin/gzip -d -c <"$archive"
      elif command -v gzip >/dev/null 2>&1; then
        gzip -d -c <"$archive"
      else
        return 1
      fi
      ;;
    *)
      cat <"$archive"
      ;;
  esac
}

# Locate an archive matching base.zst, base.gz, or legacy uncompressed base.
usb_snapshot_find_archive() {
  base=$1
  for cand in "${base}.zst" "${base}.gz" "$base"; do
    if [ -f "$cand" ] && [ ! -L "$cand" ]; then
      printf '%s\n' "$cand"
      return 0
    fi
  done
  return 1
}

usb_snapshot_usb_avail_kb() {
  df -kP "$1" 2>/dev/null | awk 'NR == 2 { print $4 }'
}

usb_snapshot_dir_used_kb() {
  if [ -d "$1" ]; then
    du -sk "$1" 2>/dev/null | awk '{ print $1 }'
  else
    printf '0\n'
  fi
}

# Estimate required USB snapshot KiB from mounted persistent target filesystems
# using POSIX `df -kP` (excludes tmpfs, virtual filesystems, /boot/efi,
# /var/lib/shim-signed, and /var/log/journal).
usb_snapshot_estimate_required_kb() {
  target_dir=$1
  codec=$2
  used_kb=$(awk -v root="$target_dir" '
    ($2 == root || index($2, root "/") == 1) {
      fs = $3
      if (fs == "tmpfs" || fs == "devtmpfs" || fs == "proc" || fs == "sysfs" ||
          fs == "devpts" || fs == "efivarfs" || fs == "cgroup" || fs == "cgroup2" ||
          fs == "securityfs" || fs == "pstore" || fs == "debugfs" || fs == "tracefs") {
        next
      }
      rel = ($2 == root) ? "/" : substr($2, length(root) + 1)
      if (rel == "/boot/efi" || rel == "/var/lib/shim-signed" || rel == "/var/log/journal") {
        next
      }
      if (!seen[$1]++) print $2
    }
  ' "${INSTALLER_MOUNTS_FILE:-/proc/mounts}" 2>/dev/null | while IFS= read -r mp; do
    [ -n "$mp" ] || continue
    df -kP "$mp" 2>/dev/null | awk 'NR == 2 { print $3 }'
  done | awk '{ sum += $1 } END { print sum + 0 }')

  case "$used_kb" in ''|*[!0-9]*) used_kb=0 ;; esac
  if [ "$codec" = none ]; then
    printf '%s\n' $((used_kb + 262144))
  else
    # Conservative 50% compressed ratio estimate plus 256 MiB safety headroom.
    printf '%s\n' $(( (used_kb / 2) + 262144 ))
  fi
}

# F2FS-specific metadata capture: walks one single filesystem (bounded by st_dev)
# inside target chroot and records all extended attributes (security.capability,
# system.posix_acl_*, user.*, trusted.*) and F2FS/ext4 inode flags via
# FS_IOC_GETFLAGS (FS_COMPR_FL, FS_NOCOMP_FL, FS_NOCOW_FL, FS_IMMUTABLE_FL,
# FS_APPEND_FL) as compact JSON on stdout without writing inside /target.
usb_snapshot_f2fs_xattrs_capture() {
  target_dir=$1
  inside_root=$2
  out_json=$3
  [ -x "$target_dir/usr/bin/python3" ] || return 0
  chroot "$target_dir" /usr/bin/python3 -I -B - "$inside_root" >"$out_json" <<'PYEOF'
import array, base64, errno, fcntl, json, os, stat, struct, sys

_LONG_SIZE = struct.calcsize('L')
FS_IOC_GETFLAGS = 0x80006601 | (_LONG_SIZE << 16)
# FS_COMPR_FL(0x4) | FS_IMMUTABLE_FL(0x10) | FS_APPEND_FL(0x20) |
# FS_NOCOMP_FL(0x400) | FS_NOCOW_FL(0x800000)
TRACKED_FLAGS = 0x00800434
SPECIAL_MODE_BITS = 0o7000  # setuid | setgid | sticky

root = os.path.normpath(sys.argv[1])
root_st = os.lstat(root)
root_dev = root_st.st_dev
skip_dirs = {
    '/boot/efi', '/var/lib/shim-signed', '/proc', '/sys', '/dev',
    '/run', '/tmp', '/var/tmp', '/data/run', '/var/log/journal',
}

def read_flags(path, is_dir):
    open_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    if is_dir:
        open_flags |= os.O_DIRECTORY
    try:
        fd = os.open(path, open_flags)
    except OSError:
        return 0
    try:
        buf = array.array('L', [0])
        fcntl.ioctl(fd, FS_IOC_GETFLAGS, buf, True)
        return int(buf[0]) & TRACKED_FLAGS
    except OSError:
        return 0
    finally:
        os.close(fd)

def inspect(path, st):
    xattrs = {}
    try:
        names = os.listxattr(path, follow_symlinks=False)
    except OSError:
        names = []
    for name in sorted(names):
        if name == 'security.selinux':
            continue
        try:
            val = os.getxattr(path, name, follow_symlinks=False)
            xattrs[name] = base64.b64encode(val).decode('ascii')
        except OSError:
            pass
    flags = 0
    if stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode):
        flags = read_flags(path, stat.S_ISDIR(st.st_mode))
    special_mode = stat.S_IMODE(st.st_mode) if (st.st_mode & SPECIAL_MODE_BITS) else 0
    if not xattrs and not flags and not special_mode:
        return None
    rel = os.path.relpath(path, root)
    entry = {'p': rel}
    if xattrs:
        entry['x'] = xattrs
    if flags:
        entry['f'] = flags
    if special_mode:
        entry['m'] = special_mode
    return entry

entries = []
root_entry = inspect(root, root_st)
if root_entry is not None:
    entries.append(root_entry)

stack = [root]
while stack:
    current = stack.pop()
    try:
        it = os.scandir(current)
    except OSError:
        continue
    with it:
        children = sorted(it, key=lambda e: e.name)
    for child in children:
        cpath = child.path
        if root == '/' and cpath in skip_dirs:
            continue
        try:
            if child.is_symlink():
                continue
            st = child.stat(follow_symlinks=False)
        except OSError:
            continue
        if st.st_dev != root_dev:
            continue
        item = inspect(cpath, st)
        if item is not None:
            entries.append(item)
        if stat.S_ISDIR(st.st_mode):
            stack.append(cpath)

entries.sort(key=lambda e: e['p'])
json.dump({'format': 1, 'root': root, 'entries': entries}, sys.stdout, separators=(',', ':'))
sys.stdout.write('\n')
PYEOF
}

# Replay F2FS/ext4 extended attributes (security.capability, POSIX ACLs, user.*)
# and inode flags via FS_IOC_SETFLAGS inside the restored target chroot.
# Mutable flags (compression/nocow) are applied before immutable/append flags.
usb_snapshot_f2fs_xattrs_restore() {
  target_dir=$1
  inside_root=$2
  in_json=$3
  [ -f "$in_json" ] && [ ! -L "$in_json" ] || return 0
  [ -x "$target_dir/usr/bin/python3" ] || return 0
  py_restore=$(cat <<'PYEOF'
import array, base64, errno, fcntl, json, os, stat, struct, sys

_LONG_SIZE = struct.calcsize('L')
FS_IOC_GETFLAGS = 0x80006601 | (_LONG_SIZE << 16)
FS_IOC_SETFLAGS = 0x40006602 | (_LONG_SIZE << 16)
TRACKED_FLAGS = 0x00800434
MUTABLE_FLAGS = 0x00800404   # FS_COMPR_FL | FS_NOCOMP_FL | FS_NOCOW_FL
LOCK_FLAGS = 0x00000030      # FS_IMMUTABLE_FL | FS_APPEND_FL

root = os.path.normpath(sys.argv[1])
doc = json.load(sys.stdin)
if not isinstance(doc, dict) or doc.get('format') != 1:
    raise SystemExit('invalid F2FS xattr metadata manifest')

def safe_join(base, rel):
    if not isinstance(rel, str) or '\x00' in rel or rel.startswith('/'):
        return None
    parts = [] if rel == '.' else rel.split('/')
    if any(part in ('', '.', '..') for part in parts):
        return None
    return base if not parts else os.path.join(base, *parts)

def apply_flags(path, is_dir, mask_flags):
    if not mask_flags:
        return
    open_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    if is_dir:
        open_flags |= os.O_DIRECTORY
    try:
        fd = os.open(path, open_flags)
    except OSError:
        return
    try:
        buf = array.array('L', [0])
        fcntl.ioctl(fd, FS_IOC_GETFLAGS, buf, True)
        desired = (int(buf[0]) & ~TRACKED_FLAGS) | (mask_flags & TRACKED_FLAGS)
        if desired != int(buf[0]):
            buf[0] = desired
            fcntl.ioctl(fd, FS_IOC_SETFLAGS, buf, True)
    except OSError:
        pass
    finally:
        os.close(fd)

locked = []
for item in doc.get('entries', ()):
    if not isinstance(item, dict):
        continue
    path = safe_join(root, item.get('p'))
    if path is None:
        continue
    try:
        st = os.lstat(path)
    except OSError:
        continue
    if stat.S_ISLNK(st.st_mode):
        continue
    is_dir = stat.S_ISDIR(st.st_mode)
    flags = int(item.get('f', 0)) & TRACKED_FLAGS
    if flags & MUTABLE_FLAGS:
        apply_flags(path, is_dir, flags & MUTABLE_FLAGS)
    # Restore setuid/setgid/sticky mode bits BEFORE setting security.capability
    # so chmod never strips restored file capabilities.
    special_mode = int(item.get('m', 0)) & 0o7777
    if special_mode:
        try:
            os.chmod(path, special_mode)
        except OSError:
            pass
    xattrs = item.get('x') or {}
    if isinstance(xattrs, dict):
        for name, b64val in xattrs.items():
            if not isinstance(name, str) or not isinstance(b64val, str):
                continue
            try:
                raw = base64.b64decode(b64val.encode('ascii'), validate=True)
                os.setxattr(path, name, raw, follow_symlinks=False)
            except (OSError, ValueError):
                pass
    if flags & LOCK_FLAGS:
        locked.append((path, is_dir, flags))

for path, is_dir, flags in locked:
    apply_flags(path, is_dir, flags)
PYEOF
)
  chroot "$target_dir" /usr/bin/python3 -I -B -c "$py_restore" "$inside_root" <"$in_json"
}

# Delete a Btrfs subvolume safely, including any nested child subvolumes first.
usb_snapshot_btrfs_delete_subvol() {
  sub_path=$1
  [ -d "$sub_path" ] || return 0
  nested=$(btrfs subvolume list -o "$sub_path" 2>/dev/null | awk '{print $NF}' | sort -r || true)
  if [ -n "$nested" ]; then
    top_root=${sub_path%/*}
    for child in $nested; do
      [ -d "$top_root/$child" ] && btrfs subvolume delete "$top_root/$child" >/dev/null 2>&1 || :
    done
  fi
  btrfs subvolume delete "$sub_path"
}

# Stream-archive one partition from inside target chroot (or d-i fallback)
# directly into a compressed archive file on the USB staging directory.
# mode="di-safe": BusyBox-tar-compatible GNU format without --sparse/--xattrs (for F2FS /).
# mode="full":    GNU tar PAX with --xattrs --xattrs-include='*' --acls --sparse.
usb_snapshot_tar_capture() {
  mode=$1
  codec=$2
  target_dir=$3
  inside_dir=$4
  out_file=$5
  rc_file=$6
  shift 6

  rm -f "$rc_file" "$out_file"
  cons_rc=0
  if [ -x "$target_dir/usr/bin/tar" ]; then
    if [ "$mode" = full ]; then
      (
        chroot "$target_dir" /usr/bin/tar \
          --format=pax --numeric-owner --one-file-system \
          --xattrs --xattrs-include='*' --acls --sparse \
          -cf - -C "$inside_dir" "$@" .
        rc=$?
        printf '%s\n' "$rc" >"$rc_file"
        exit "$rc"
      ) | usb_snapshot_compress_stream "$codec" "$target_dir" >"$out_file" || cons_rc=$?
    else
      (
        chroot "$target_dir" /usr/bin/tar \
          --format=gnu --numeric-owner --one-file-system \
          -cf - -C "$inside_dir" "$@" .
        rc=$?
        printf '%s\n' "$rc" >"$rc_file"
        exit "$rc"
      ) | usb_snapshot_compress_stream "$codec" "$target_dir" >"$out_file" || cons_rc=$?
    fi
  else
    host_src="${target_dir}${inside_dir}"
    [ "$inside_dir" = / ] && host_src="$target_dir"
    (
      tar -cf - -C "$host_src" "$@" .
      rc=$?
      printf '%s\n' "$rc" >"$rc_file"
      exit "$rc"
    ) | usb_snapshot_compress_stream "$codec" "$target_dir" >"$out_file" || cons_rc=$?
  fi
  prod_rc=$(cat "$rc_file" 2>/dev/null || printf 1)
  rm -f "$rc_file"
  [ "$cons_rc" -eq 0 ] && [ "$prod_rc" = 0 ] && [ -s "$out_file" ]
}

# Stream-extract one partition archive (auto-detecting .zst/.gz/uncompressed).
# mode="di":     Extract using d-i tools (used to bootstrap F2FS / before chroot exists).
# mode="target": Pipe into restored target chroot's GNU tar + zstd/gzip (full xattrs/ACLs/sparse).
usb_snapshot_tar_restore() {
  mode=$1
  target_dir=$2
  inside_dir=$3
  archive_base=$4
  rc_file=$5
  required=${6:-false}

  if ! archive=$(usb_snapshot_find_archive "$archive_base"); then
    [ "$required" = true ] && return 1
    return 0
  fi
  if [ ! -s "$archive" ]; then
    [ "$required" = true ] && return 1
    return 0
  fi
  host_dst="${target_dir}${inside_dir}"
  [ "$inside_dir" = / ] && host_dst="$target_dir"
  mkdir -p "$host_dst"

  rm -f "$rc_file"
  cons_rc=0
  if [ "$mode" = target ] && [ -x "$target_dir/usr/bin/tar" ]; then
    (
      usb_snapshot_decompress_file "$archive" "$target_dir" true
      rc=$?
      printf '%s\n' "$rc" >"$rc_file"
      exit "$rc"
    ) | (
      umask 000
      chroot "$target_dir" /usr/bin/tar \
        --numeric-owner --preserve-permissions \
        --xattrs --xattrs-include='*' --acls --sparse \
        -xf - -C "$inside_dir"
    ) || cons_rc=$?
  else
    (
      usb_snapshot_decompress_file "$archive" "$target_dir" false
      rc=$?
      printf '%s\n' "$rc" >"$rc_file"
      exit "$rc"
    ) | (
      umask 000
      tar -xpf - -C "$host_dst"
    ) || cons_rc=$?
  fi
  prod_rc=$(cat "$rc_file" 2>/dev/null || printf 1)
  rm -f "$rc_file"
  [ "$cons_rc" -eq 0 ] && [ "$prod_rc" = 0 ]
}

installer_usb_snapshot_capture() (
  set -eu
  umask 077
  [ "${USB_ARTIFACT_SNAPSHOT_ENABLE:-false}" = true ] || exit 0
  [ "${USB_ARTIFACT_SNAPSHOT_MODE:-snapshot}" = snapshot ] || exit 0
  state=$(installer_runtime_state_dir) || exit 1
  [ ! -e "$state/usb-snapshot.restored" ] || exit 0

  snap_rel=${USB_ARTIFACT_SNAPSHOT_PATH:-}
  usb_artifact_relpath_valid "$snap_rel" || {
    installer_warn "invalid USB_ARTIFACT_SNAPSHOT_PATH; skipping snapshot capture" || :
    exit 1
  }
  usb_part=$(usb_artifact_resolve_partition) || {
    installer_warn "USB artifact partition unavailable; skipping snapshot capture" || :
    exit 1
  }
  target=${TARGET_ROOT:-/target}
  family=$(usb_snapshot_family_name)
  di_codec=$(usb_snapshot_select_di_compressor "$target")
  part_codec=$(usb_snapshot_select_target_compressor "$target")
  di_ext=$(usb_snapshot_compress_ext "$di_codec")
  part_ext=$(usb_snapshot_compress_ext "$part_codec")

  work=$(mktemp -d "$state/.usb-snapshot-capture.XXXXXX") || exit 1
  chmod 0700 "$work"
  usb_mnt="$work/usb"
  top_mnt="$work/top"
  pipe_rc="$work/pipe.rc"
  mkdir -p "$usb_mnt" "$top_mnt"
  usb_mounted=false
  top_mounted=false
  active_snap=
  stage_dest=

  cleanup_capture() {
    status=$?
    trap - 0
    trap '' HUP INT TERM
    if [ -n "$active_snap" ] && [ -d "$active_snap" ]; then
      btrfs subvolume delete "$active_snap" >/dev/null 2>&1 || :
    fi
    if [ "$top_mounted" = true ]; then
      if umount "$top_mnt" >/dev/null 2>&1; then
        top_mounted=false
      else
        installer_error "failed to unmount Btrfs top-level mountpoint ${top_mnt}; retaining work directory to prevent data loss" || :
        [ "$status" -ne 0 ] || status=76
      fi
    fi
    if [ -n "$stage_dest" ] && [ -d "$stage_dest" ]; then
      rm -rf "$stage_dest" >/dev/null 2>&1 || :
    fi
    if [ "$usb_mounted" = true ]; then
      sync || :
      if umount "$usb_mnt" >/dev/null 2>&1; then
        usb_mounted=false
      else
        installer_error "failed to unmount USB snapshot mountpoint ${usb_mnt}; retaining work directory to prevent data loss" || :
        [ "$status" -ne 0 ] || status=76
      fi
    fi
    if [ "$top_mounted" = false ] && [ "$usb_mounted" = false ]; then
      rm -rf "$work" >/dev/null 2>&1 || :
    fi
    exit "$status"
  }
  trap cleanup_capture 0
  trap 'exit 1' HUP INT TERM

  mount -o rw,nodev,nosuid,noexec "$usb_part" "$usb_mnt" || exit 1
  usb_mounted=true

  dest="$usb_mnt/$snap_rel"
  dest_parent=${dest%/*}
  mkdir -p "$dest_parent"

  # Reclaim any orphaned staging/previous directories from an interrupted prior run
  # without ever touching the currently published snapshot directory.
  for stale_dir in "${dest}.staging."* "${dest}.prev."*; do
    [ -d "$stale_dir" ] && [ ! -L "$stale_dir" ] || continue
    rm -rf "$stale_dir" >/dev/null 2>&1 || :
  done

  # Preflight USB free space before mutating anything.
  required_kb=$(usb_snapshot_estimate_required_kb "$target" "$di_codec")
  avail_kb=$(usb_snapshot_usb_avail_kb "$usb_mnt")
  existing_kb=$(usb_snapshot_dir_used_kb "$dest")
  case "$avail_kb" in ''|*[!0-9]*) avail_kb=0 ;; esac
  case "$existing_kb" in ''|*[!0-9]*) existing_kb=0 ;; esac

  replace_in_place=false
  if [ "$avail_kb" -lt "$required_kb" ]; then
    if [ $((avail_kb + existing_kb)) -ge "$required_kb" ] && [ -d "$dest" ]; then
      installer_warn "USB partition only fits one snapshot copy (avail=${avail_kb}KiB, existing=${existing_kb}KiB, need~${required_kb}KiB); removing prior snapshot at ${dest} before capture" || :
      replace_in_place=true
    else
      installer_warn "insufficient free space on ${usb_part} for snapshot (avail=${avail_kb}KiB, need~${required_kb}KiB); preserving any prior snapshot" || :
      exit 1
    fi
  fi

  if [ "$replace_in_place" = true ]; then
    rm -rf "$dest"
  fi

  stage_dest="${dest}.staging.$$"
  mkdir -p "$stage_dest/partitions"

  syncthing_subvol=false
  has_home_part=false
  has_pool_part=false
  has_data_part=false
  has_var_tmp_part=false

  usb_send_btrfs_group() {
    grp_dev=$1
    grp_name=$2
    shift 2
    [ -n "$grp_dev" ] && [ -b "$grp_dev" ] || return 0
    mkdir -p "$stage_dest/btrfs/$grp_name"
    mount -t btrfs -o rw,noatime,nodev,nosuid,noexec,subvolid=5 "$grp_dev" "$top_mnt" || return 1
    top_mounted=true
    for sub in "$@"; do
      [ -d "$top_mnt/$sub" ] || continue
      snap="$top_mnt/.usb-snap-$sub"
      if [ -d "$snap" ]; then
        usb_snapshot_btrfs_delete_subvol "$snap" || return 1
      fi
      btrfs subvolume snapshot -r "$top_mnt/$sub" "$snap" || return 1
      active_snap=$snap
      out_stream="$stage_dest/btrfs/$grp_name/${sub}.btrfs${di_ext}"
      rm -f "$pipe_rc" "$out_stream"
      cons_rc=0
      (
        btrfs send "$snap"
        rc=$?
        printf '%s\n' "$rc" >"$pipe_rc"
        exit "$rc"
      ) | usb_snapshot_compress_stream "$di_codec" "$target" >"$out_stream" || cons_rc=$?
      prod_rc=$(cat "$pipe_rc" 2>/dev/null || printf 1)
      rm -f "$pipe_rc"
      btrfs subvolume delete "$snap" || return 1
      active_snap=
      [ "$cons_rc" -eq 0 ] && [ "$prod_rc" = 0 ] && [ -s "$out_stream" ] || return 1
      if [ "$sub" = @home_syncthing ]; then
        syncthing_subvol=true
      fi
    done
    umount "$top_mnt" || return 1
    top_mounted=false
  }

  # Flush dirty target buffers so both Btrfs snapshots and F2FS checkpoints are quiescent.
  sync

  if [ "$family" = btrfs ]; then
    # Resolve live mounted block devices (handles both plain partitions and LUKS2 dm-crypt mappers).
    live_root_dev=$(usb_snapshot_mount_source "$target")
    [ -n "$live_root_dev" ] || live_root_dev=${DEV_PART_ROOT:-}
    live_home_dev=$(usb_snapshot_mount_source "$target${DIR_HOME:-/home}")
    [ -n "$live_home_dev" ] || live_home_dev=${DEV_PART_HOME:-}
    live_opt_dev=$(usb_snapshot_mount_source "$target${DIR_OPT:-/opt}")
    [ -n "$live_opt_dev" ] || live_opt_dev=${DEV_PART_OPT:-}

    usb_send_btrfs_group "$live_root_dev" root @ @root @srv @usr_local @var_spool
    usb_send_btrfs_group "$live_home_dev" home @home @home_documents @home_downloads @home_public @home_pictures @home_workspace @home_syncthing
    usb_send_btrfs_group "$live_opt_dev" opt @opt

    if [ -d "$target/boot" ] && installer_mounts_has_mountpoint "$target/boot"; then
      usb_snapshot_tar_capture full "$part_codec" "$target" /boot "$stage_dest/partitions/boot.tar${part_ext}" "$pipe_rc" \
        --exclude=./efi --exclude='./efi/*'
    fi
    if [ -d "$target/data" ] && installer_mounts_has_mountpoint "$target/data"; then
      has_data_part=true
      usb_snapshot_tar_capture full "$part_codec" "$target" /data "$stage_dest/partitions/data.tar${part_ext}" "$pipe_rc" \
        --exclude=./run --exclude='./run/*'
    fi
    if [ -d "$target/pool" ] && installer_mounts_has_mountpoint "$target/pool"; then
      has_pool_part=true
      usb_snapshot_tar_capture full "$part_codec" "$target" /pool "$stage_dest/partitions/pool.tar${part_ext}" "$pipe_rc"
    fi
    if [ -d "$target/var/tmp" ] && installer_mounts_has_mountpoint "$target/var/tmp"; then
      has_var_tmp_part=true
      usb_snapshot_tar_capture full "$part_codec" "$target" /var/tmp "$stage_dest/partitions/var_tmp.tar${part_ext}" "$pipe_rc" \
        --exclude='./.installer-*'
    fi
  else
    # F2FS profile capture (no subvolumes):
    # Stage 1 captures F2FS xattrs/ACLs/capabilities/inode-flags separately into
    # root.xattrs.json and streams / as a BusyBox-d-i-safe compressed GNU tar.
    # Stage 2 captures separately mounted /home (with F2FS inode flags), /pool,
    # and /boot using full GNU tar + target zstd compression.
    usb_snapshot_f2fs_xattrs_capture "$target" / "$stage_dest/partitions/root.xattrs.json"
    usb_snapshot_tar_capture di-safe "$di_codec" "$target" / "$stage_dest/partitions/root.tar${di_ext}" "$pipe_rc" \
      --exclude=./boot/efi --exclude='./boot/efi/*' \
      --exclude=./var/lib/shim-signed --exclude='./var/lib/shim-signed/*' \
      --exclude='./proc/*' --exclude='./sys/*' --exclude='./dev/*' \
      --exclude='./run/*' --exclude='./tmp/*' --exclude='./data/run/*' \
      --exclude='./var/tmp/*' --exclude='./var/log/journal/*' \
      --exclude='./var/cache/apt/archives/*.deb' \
      --exclude='./var/cache/apt/archives/partial/*'

    if [ -d "$target/home" ] && installer_mounts_has_mountpoint "$target/home"; then
      has_home_part=true
      usb_snapshot_f2fs_xattrs_capture "$target" /home "$stage_dest/partitions/home.xattrs.json"
      usb_snapshot_tar_capture full "$part_codec" "$target" /home "$stage_dest/partitions/home.tar${part_ext}" "$pipe_rc"
    fi
    if [ -d "$target/pool" ] && installer_mounts_has_mountpoint "$target/pool"; then
      has_pool_part=true
      usb_snapshot_tar_capture full "$part_codec" "$target" /pool "$stage_dest/partitions/pool.tar${part_ext}" "$pipe_rc"
    fi
    if [ -d "$target/boot" ] && installer_mounts_has_mountpoint "$target/boot"; then
      usb_snapshot_tar_capture full "$part_codec" "$target" /boot "$stage_dest/partitions/boot.tar${part_ext}" "$pipe_rc" \
        --exclude=./efi --exclude='./efi/*'
    fi
  fi

  created_utc=$(date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || printf unknown)
  cpu_isa_flags=$(usb_snapshot_cpu_isa_flags)
  if [ "${NATIVE_PORTABLE_ISA:-0}" = 1 ]; then
    cpu_isa_flags=sse4_2
  fi
  {
    printf 'FORMAT=2\n'
    printf 'FAMILY=%s\n' "$family"
    printf 'PROFILE=%s\n' "${INSTALLER_HOST_PROFILE_ENV_NAME:-unknown}"
    printf 'SUITE=%s\n' "${INSTALLER_SUITE:-unknown}"
    printf 'ARCH=%s\n' "${INSTALLER_ARCH_CLASS:-amd64}"
    printf 'ROOT_COMPRESS=%s\n' "$di_codec"
    printf 'PART_COMPRESS=%s\n' "$part_codec"
    printf 'HAS_HOME_PART=%s\n' "$has_home_part"
    printf 'HAS_POOL_PART=%s\n' "$has_pool_part"
    printf 'HAS_DATA_PART=%s\n' "$has_data_part"
    printf 'HAS_VAR_TMP_PART=%s\n' "$has_var_tmp_part"
    printf 'CRYPTO_LUKS2_ROOT=%s\n' "${CRYPTO_LUKS2_ROOT:-false}"
    printf 'CRYPTO_LUKS2_HOME=%s\n' "${CRYPTO_LUKS2_HOME:-false}"
    printf 'CPU_ISA_FLAGS=%s\n' "$cpu_isa_flags"
    printf 'SYNCTHING_SUBVOL=%s\n' "$syncthing_subvol"
    printf 'CREATED_UTC=%s\n' "$created_utc"
  } >"$stage_dest/snapshot.meta"
  printf 'ready\n' >"$stage_dest/snapshot.ready"
  sync

  # Atomically promote staging snapshot into final destination; rotate any
  # existing snapshot only after the complete new snapshot is flushed to disk.
  prev_dest=
  if [ -e "$dest" ]; then
    prev_dest="${dest}.prev.$$"
    mv "$dest" "$prev_dest" || exit 1
  fi
  if ! mv "$stage_dest" "$dest"; then
    if [ -n "$prev_dest" ] && [ -d "$prev_dest" ]; then
      mv "$prev_dest" "$dest" >/dev/null 2>&1 || :
    fi
    exit 1
  fi
  stage_dest=
  sync
  if [ -n "$prev_dest" ] && [ -d "$prev_dest" ]; then
    rm -rf "$prev_dest" >/dev/null 2>&1 || :
  fi

  umount "$usb_mnt"
  usb_mounted=false
  installer_info "captured USB snapshot to ${usb_part}:${snap_rel} (family=${family}, root_codec=${di_codec}, part_codec=${part_codec})" || :
  exit 0
)

usb_snapshot_unmount_tree() (
  root=$1
  [ -r /proc/mounts ] || exit 0
  mountpoints=$(awk -v r="$root" '
    $2 == r || index($2, r "/") == 1 { print length($2) " " $2 }
  ' /proc/mounts | sort -rn | awk '{ $1=""; sub(/^ /, ""); print }')
  for mp in $mountpoints; do
    umount "$mp" || exit 1
  done
)

installer_usb_snapshot_try_restore() (
  set -eu
  umask 077
  family=${1:-$(usb_snapshot_family_name)}
  [ "${USB_ARTIFACT_SNAPSHOT_ENABLE:-false}" = true ] || exit 0
  [ "${USB_ARTIFACT_SNAPSHOT_MODE:-snapshot}" = restore ] || exit 0

  state=$(installer_runtime_state_dir) || exit 1
  snap_rel=${USB_ARTIFACT_SNAPSHOT_PATH:-}
  if ! usb_artifact_relpath_valid "$snap_rel"; then
    installer_info 'USB snapshot restore enabled, but USB_ARTIFACT_SNAPSHOT_PATH is invalid; continuing normal installation' || :
    exit 0
  fi
  if ! usb_part=$(usb_artifact_resolve_partition); then
    installer_info 'USB snapshot restore enabled, but USB artifact partition unavailable; continuing normal installation' || :
    exit 0
  fi

  target=${TARGET_ROOT:-/target}
  work=$(mktemp -d "$state/.usb-snapshot-restore.XXXXXX") || exit 1
  chmod 0700 "$work"
  usb_mnt="$work/usb"
  top_mnt="$work/top"
  fresh_etc="$work/fresh-etc"
  pipe_rc="$work/pipe.rc"
  mkdir -p "$usb_mnt" "$top_mnt" "$fresh_etc"
  usb_mounted=false
  top_mounted=false

  cleanup_restore() {
    status=$?
    trap - 0
    trap '' HUP INT TERM
    if [ "$top_mounted" = true ]; then
      if umount "$top_mnt" >/dev/null 2>&1; then
        top_mounted=false
      else
        installer_error "failed to unmount Btrfs top-level mountpoint ${top_mnt}; retaining work directory to prevent data loss" || :
        [ "$status" -ne 0 ] || status=76
      fi
    fi
    if [ "$usb_mounted" = true ]; then
      if umount "$usb_mnt" >/dev/null 2>&1; then
        usb_mounted=false
      else
        installer_error "failed to unmount USB snapshot mountpoint ${usb_mnt}; retaining work directory to prevent data loss" || :
        [ "$status" -ne 0 ] || status=76
      fi
    fi
    if [ "$top_mounted" = false ] && [ "$usb_mounted" = false ]; then
      rm -rf "$work" >/dev/null 2>&1 || :
    fi
    exit "$status"
  }
  trap cleanup_restore 0
  trap 'exit 1' HUP INT TERM

  if ! mount -o ro,nodev,nosuid,noexec "$usb_part" "$usb_mnt"; then
    installer_info "USB snapshot restore enabled, but unable to mount ${usb_part}; continuing normal installation" || :
    exit 0
  fi
  usb_mounted=true

  snap_dir="$usb_mnt/$snap_rel"
  if ! usb_snapshot_validate_restorable "$snap_dir" "$family"; then
    installer_warn "USB snapshot at ${snap_rel} cannot be restored; falling back to normal installation" || :
    exit 0
  fi

  snap_has_home=$(usb_snapshot_meta_value "$snap_dir/snapshot.meta" HAS_HOME_PART)
  snap_has_pool=$(usb_snapshot_meta_value "$snap_dir/snapshot.meta" HAS_POOL_PART)
  snap_has_data=$(usb_snapshot_meta_value "$snap_dir/snapshot.meta" HAS_DATA_PART)
  snap_has_var_tmp=$(usb_snapshot_meta_value "$snap_dir/snapshot.meta" HAS_VAR_TMP_PART)

  installer_info "restoring USB snapshot from ${usb_part}:${snap_rel} (family=${family})" || :

  # Preserve fresh partitioning fstab and crypttab generated for this target disk.
  for etc_file in fstab fstab.layout-cache fstab.orig crypttab; do
    if [ -f "$target/etc/$etc_file" ] && [ ! -L "$target/etc/$etc_file" ]; then
      cp -p "$target/etc/$etc_file" "$fresh_etc/$etc_file"
    fi
  done

  usb_recv_btrfs_group() {
    grp_dev=$1
    grp_name=$2
    grp_required=${3:-true}
    grp_dir="$snap_dir/btrfs/$grp_name"
    if [ -z "$grp_dev" ] || [ ! -b "$grp_dev" ] || [ ! -d "$grp_dir" ]; then
      [ "$grp_required" = true ] && return 1
      return 0
    fi
    mount -t btrfs -o rw,noatime,nodev,nosuid,noexec,subvolid=5 "$grp_dev" "$top_mnt" || return 1
    top_mounted=true
    received_count=0
    root_received=false
    for stream in "$grp_dir"/*.btrfs.zst "$grp_dir"/*.btrfs.gz "$grp_dir"/*.btrfs; do
      [ -f "$stream" ] && [ ! -L "$stream" ] || continue
      leaf=${stream##*/}
      sub=$leaf
      case "$sub" in
        *.zst) sub=${sub%.zst} ;;
        *.gz) sub=${sub%.gz} ;;
      esac
      sub=${sub%.btrfs}
      case "$sub" in
        @[A-Za-z0-9_]*) ;;
        *) return 1 ;;
      esac
      if [ -d "$top_mnt/$sub" ]; then
        usb_snapshot_btrfs_delete_subvol "$top_mnt/$sub" || return 1
      fi
      if [ -d "$top_mnt/.usb-snap-$sub" ]; then
        usb_snapshot_btrfs_delete_subvol "$top_mnt/.usb-snap-$sub" || return 1
      fi
      rm -f "$pipe_rc"
      cons_rc=0
      (
        usb_snapshot_decompress_file "$stream" "$target" false
        rc=$?
        printf '%s\n' "$rc" >"$pipe_rc"
        exit "$rc"
      ) | btrfs receive "$top_mnt" || cons_rc=$?
      prod_rc=$(cat "$pipe_rc" 2>/dev/null || printf 1)
      rm -f "$pipe_rc"
      [ "$cons_rc" -eq 0 ] && [ "$prod_rc" = 0 ] || return 1
      btrfs subvolume snapshot "$top_mnt/.usb-snap-$sub" "$top_mnt/$sub" || return 1
      btrfs subvolume delete "$top_mnt/.usb-snap-$sub" || return 1
      received_count=$((received_count + 1))
      if [ "$sub" = @ ]; then
        root_received=true
      fi
    done
    if [ "$grp_required" = true ] && [ "$received_count" -eq 0 ]; then
      return 1
    fi
    if [ "$grp_name" = root ] && [ "$root_received" != true ]; then
      return 1
    fi
    # Ensure optional @home_syncthing exists if required by the target profile.
    if [ "$grp_name" = home ] && command -v layout_syncthing_home_enabled >/dev/null 2>&1 &&
       layout_syncthing_home_enabled && [ ! -d "$top_mnt/@home_syncthing" ]; then
      btrfs subvolume create "$top_mnt/@home_syncthing" || return 1
    fi
    umount "$top_mnt" || return 1
    top_mounted=false
  }

  if [ "$family" = btrfs ]; then
    # Capture live mounted Btrfs devices BEFORE unmounting /target (transparently
    # resolves dm-crypt mappers on LUKS2 installs as well as plain partitions).
    live_root_dev=$(usb_snapshot_mount_source "$target")
    [ -n "$live_root_dev" ] || live_root_dev=${DEV_PART_ROOT:-}
    live_home_dev=$(usb_snapshot_mount_source "$target${DIR_HOME:-/home}")
    [ -n "$live_home_dev" ] || live_home_dev=${DEV_PART_HOME:-}
    live_opt_dev=$(usb_snapshot_mount_source "$target${DIR_OPT:-/opt}")
    [ -n "$live_opt_dev" ] || live_opt_dev=${DEV_PART_OPT:-}

    usb_snapshot_unmount_tree "$target"
    usb_recv_btrfs_group "$live_root_dev" root true
    usb_recv_btrfs_group "$live_home_dev" home true
    usb_recv_btrfs_group "$live_opt_dev" opt true

    prep_dir "$target"
    mount_block_device "$DEV_PART_ROOT" "$target" btrfs "$MNT_BTRFS_ROOT_OPTS"
    mount_block_device "$DEV_PART_ROOT" "$target$DIR_ROOT_HOME" btrfs "$MNT_ROOT_HOME_OPTS"
    mount_block_device "$DEV_PART_ROOT" "$target$DIR_SRV" btrfs "$MNT_SRV_OPTS"
    mount_block_device "$DEV_PART_ROOT" "$target$DIR_USR_LOCAL" btrfs "$MNT_USR_LOCAL_OPTS"
    mount_block_device "$DEV_PART_ROOT" "$target$DIR_VAR_SPOOL" btrfs "$MNT_VAR_SPOOL_OPTS"
    mount_block_device "$DEV_PART_HOME" "$target$DIR_HOME" btrfs "$MNT_BTRFS_HOME_OPTS"
    mount_block_device "$DEV_PART_HOME" "$target$DIR_HOME_DOCUMENTS" btrfs "$MNT_HOME_DOCUMENTS_OPTS"
    mount_block_device "$DEV_PART_HOME" "$target$DIR_HOME_DOWNLOADS" btrfs "$MNT_HOME_DOWNLOADS_OPTS"
    mount_block_device "$DEV_PART_HOME" "$target$DIR_HOME_PUBLIC" btrfs "$MNT_HOME_PUBLIC_OPTS"
    mount_block_device "$DEV_PART_HOME" "$target$DIR_HOME_PICTURES" btrfs "$MNT_HOME_PICTURES_OPTS"
    mount_block_device "$DEV_PART_HOME" "$target$DIR_HOME_WORKSPACE" btrfs "$MNT_HOME_WORKSPACE_OPTS"
    if layout_syncthing_home_enabled; then
      mount_block_device "$DEV_PART_HOME" "$target$DIR_HOME_SYNCTHING" btrfs "$MNT_HOME_SYNCTHING_OPTS"
    fi
    mount_block_device "$DEV_PART_OPT" "$target$DIR_OPT" btrfs "$MNT_OPT_OPTS"
    mount_block_device "$DEV_PART_DATA" "$target$DIR_DATA" xfs "$MNT_XFS_DATA_OPTS"
    mount_block_device "$DEV_PART_POOL" "$target$DIR_POOL" xfs "$MNT_XFS_POOL_OPTS"
    mount_block_device "$DEV_PART_BOOT" "$target$DIR_BOOT" ext4 "$MNT_BOOT_OPTS"
    mount_block_device "$DEV_PART_EFI" "$target$DIR_BOOT_EFI" vfat "$MNT_EFI_OPTS"
    mount_block_device "$DEV_PART_VAR_TMP" "$target$DIR_VAR_TMP" ext4 "$MNT_VAR_TMP_OPTS"
    install -d -m 0700 "$target$DIR_VAR_LIB_SHSIGNED"
    mount_block_device "$DEV_PART_VAR_LOG_JOURNAL" "$target$DIR_VAR_LOG_JOURNAL" ext4 "$MNT_VAR_LOG_JOURNAL_OPTS"
    prepare_install_volatile_dirs

    # Root @ is mounted, so target GNU tar + zstd can restore non-Btrfs tiers with full fidelity.
    usb_snapshot_tar_restore target "$target" /boot "$snap_dir/partitions/boot.tar" "$pipe_rc" true
    usb_snapshot_tar_restore target "$target" /data "$snap_dir/partitions/data.tar" "$pipe_rc" "${snap_has_data:-false}"
    usb_snapshot_tar_restore target "$target" /pool "$snap_dir/partitions/pool.tar" "$pipe_rc" "${snap_has_pool:-false}"
    usb_snapshot_tar_restore target "$target" /var/tmp "$snap_dir/partitions/var_tmp.tar" "$pipe_rc" "${snap_has_var_tmp:-false}"
    install -d -m 2755 "$target$DIR_VAR_LOG_JOURNAL"
  else
    # F2FS two-stage restore:
    # Stage 1: bootstrap-extract F2FS / using d-i decompressor + tar.
    usb_snapshot_tar_restore di "$target" / "$snap_dir/partitions/root.tar" "$pipe_rc" true
    # Stage 2: replay security.capability, POSIX ACLs, xattrs, and F2FS inode flags on /.
    usb_snapshot_f2fs_xattrs_restore "$target" / "$snap_dir/partitions/root.xattrs.json"
    # Stage 3: extract secondary partitions via restored target GNU tar + zstd.
    # Extract home/pool archives whenever present in the snapshot (handles both
    # dedicated /home|/pool partitions and inline /home|/pool directories seamlessly).
    usb_snapshot_tar_restore target "$target" /home "$snap_dir/partitions/home.tar" "$pipe_rc" "${snap_has_home:-false}"
    usb_snapshot_f2fs_xattrs_restore "$target" /home "$snap_dir/partitions/home.xattrs.json"
    usb_snapshot_tar_restore target "$target" /pool "$snap_dir/partitions/pool.tar" "$pipe_rc" "${snap_has_pool:-false}"
    usb_snapshot_tar_restore target "$target" /boot "$snap_dir/partitions/boot.tar" "$pipe_rc" true
    install -d -m 2755 "$target${DIR_VAR_LOG_JOURNAL:-/var/log/journal}"
    if command -v f2fs_prepare_volatile_dirs >/dev/null 2>&1; then
      f2fs_prepare_volatile_dirs
    fi
  fi

  # Re-apply freshly generated fstab files so the new target disk UUIDs remain authoritative.
  install -d -m 0755 "$target/etc"
  for etc_file in fstab fstab.layout-cache fstab.orig crypttab; do
    if [ -f "$fresh_etc/$etc_file" ]; then
      cp -f "$fresh_etc/$etc_file" "$target/etc/$etc_file"
      case "$etc_file" in
        crypttab) chmod 0600 "$target/etc/$etc_file" ;;
        *) chmod 0644 "$target/etc/$etc_file" ;;
      esac
    fi
  done
  sync

  # Assert restored OS root integrity before recording usb-snapshot.restored.
  if [ ! -x "$target/bin/sh" ] || [ ! -d "$target/etc" ] || [ ! -f "$target/etc/fstab" ] ||
     { [ ! -x "$target/usr/sbin/grub-install" ] && [ ! -x "$target/sbin/init" ] && [ ! -x "$target/lib/systemd/systemd" ]; }; then
    installer_fatal "restored USB snapshot failed post-restore OS root integrity check under ${target}"
    exit 1
  fi

  {
    printf 'FAMILY=%s\n' "$family"
    printf 'PROFILE=%s\n' "${INSTALLER_HOST_PROFILE_ENV_NAME:-unknown}"
    printf 'PATH=%s\n' "$snap_rel"
  } >"$state/usb-snapshot.restored"
  chmod 0600 "$state/usb-snapshot.restored"

  umount "$usb_mnt"
  usb_mounted=false
  installer_info "USB snapshot restored onto ${target} (family=${family}); marked ${state}/usb-snapshot.restored" || :
  exit 0
)

# Atomically rebind one single-quoted scalar assignment in a restored target
# shell configuration file without executing captured config or requiring
# BOOTSTRAP_PREPARED_SOURCE_ROOT.
usb_snapshot_rebind_shell_var() (
  set -eu
  cfg=$1
  key=$2
  value=$3
  mode=${4:-0600}
  [ -f "$cfg" ] && [ ! -L "$cfg" ] || {
    installer_fatal "unable to rebind missing or symlink target config: $cfg"
    exit 1
  }
  if command -v installer_metadata_value >/dev/null 2>&1; then
    [ "$(installer_metadata_value "$cfg" uid)" = 0 ] || {
      installer_fatal "refusing to rebind non-root target config: $cfg"
      exit 1
    }
  fi
  case "$key" in
    [A-Za-z_][A-Za-z0-9_]*) ;;
    *) installer_fatal "invalid target config key: $key"; exit 1 ;;
  esac
  case "$value" in
    *[!A-Za-z0-9_./:-]*)
      installer_fatal "unsafe scalar value for ${key} in ${cfg}"
      exit 1
      ;;
  esac
  work=$(mktemp "${cfg}.rebind.XXXXXX") || exit 1
  trap 'rm -f -- "$work"' 0
  LC_ALL=C awk -v key="$key" -v val="$value" '
    $0 ~ ("^" key "=") {
      n++
      printf "%s=\047%s\047\n", key, val
      next
    }
    { print }
    END { if (n != 1) exit 1 }
  ' "$cfg" >"$work" || {
    installer_fatal "failed to rebind ${key} in ${cfg}"
    exit 1
  }
  chmod "$mode" "$work" || exit 1
  mv -f "$work" "$cfg" || exit 1
)

# Rebind disk UUID device scalars in the restored /etc/default/grub-profiles
# and regenerate /etc/grub.d/40_custom entries without requiring the
# bootstrap-base template renderer (which is intentionally skipped on restore).
usb_snapshot_rebind_grub_profiles() (
  set -eu
  ensure_target_grub_profile_mounts || exit 1
  ensure_target_grubenv_ready || exit 1
  ensure_target_bootable_kernel_pairs || exit 1
  grub_root_device=$(installer_filesystem_device "${DEV_PART_ROOT}") || exit 1
  grub_boot_path=$(grub_profile_filesystem_path "${DEV_PART_BOOT}") || exit 1
  grub_efi_path=$(grub_profile_filesystem_path "${DEV_PART_EFI}") || exit 1
  grub_root_path=$(grub_profile_filesystem_path "$grub_root_device") || exit 1
  grub_rescue_uuid=$(installer_rescue_usb_search_uuid) || exit 1

  profiles_cfg="${TARGET_ROOT}${DIR_ETC:-/etc}/default/grub-profiles"
  usb_snapshot_rebind_shell_var "$profiles_cfg" dev_part_boot "$grub_boot_path" 0600
  usb_snapshot_rebind_shell_var "$profiles_cfg" dev_part_root "$grub_root_path" 0600
  usb_snapshot_rebind_shell_var "$profiles_cfg" dev_part_efi "$grub_efi_path" 0600
  usb_snapshot_rebind_shell_var "$profiles_cfg" rescue_usb_uuid "$grub_rescue_uuid" 0600

  attempt_in_target "install GRUB profile entries" /bin/sh "${DIR_ETC:-/etc}/grub.d/40_custom" --install || {
    installer_fatal "failed to install GRUB profile entries"
    exit 1
  }
  disable_stock_kernel_menu || exit 1
)

# Self-contained LUKS2/TPM2 rebind for snapshot-restored targets.
# Never requires BOOTSTRAP_PREPARED_SOURCE_ROOT (which does not exist when
# 00rendertarget/bootstrap-base was skipped on restore).
usb_snapshot_rebind_luks2_target() (
  set -eu
  [ "${CRYPTO_LUKS2_ROOT:-false}" = true ] || [ "${CRYPTO_LUKS2_HOME:-false}" = true ] || exit 0
  target=${TARGET_ROOT:-/target}
  state=$(installer_runtime_state_dir) || exit 1
  fin_dir=${TMP_ENV_DIR:?missing finalization workspace}
  seed_base=${SEED_BASE:-$(installer_seed_base "")}

  if [ -z "${ACCOUNT_USERNAME:-}" ] && command -v installer_load_primary_account >/dev/null 2>&1; then
    installer_load_primary_account
  fi
  crypto_operator=${ACCOUNT_USERNAME:-}
  case "$crypto_operator" in ''|*[!a-z0-9_-]*) installer_fatal 'invalid crypto operator identity' ;; esac

  crypto_bootstrap="$state/crypto-bootstrap.key"
  [ -f "$crypto_bootstrap" ] && [ ! -L "$crypto_bootstrap" ] || installer_fatal 'private bootstrap key is unavailable'
  crypto_bootstrap_value=$(cat "$crypto_bootstrap")
  [ "${#crypto_bootstrap_value}" -eq 64 ] || installer_fatal 'invalid bootstrap key length'
  case "$crypto_bootstrap_value" in *[!0-9a-f]*) installer_fatal 'invalid bootstrap key encoding' ;; esac
  unset crypto_bootstrap_value

  crypto_disk_record=${FILE_INSTALLER_SELECTED_DISK_IDENTITY:?selected disk identity path must be loaded}
  [ -f "$crypto_disk_record" ] && [ ! -L "$crypto_disk_record" ] || installer_fatal 'selected disk identity receipt is unavailable'
  IFS= read -r crypto_disk_identity <"$crypto_disk_record" || installer_fatal 'selected disk identity receipt cannot be read'
  crypto_disk_digest=${crypto_disk_identity%"  -"}
  [ "${#crypto_disk_digest}" -eq 64 ] && [ "$crypto_disk_identity" = "$crypto_disk_digest  -" ] ||
    installer_fatal 'invalid selected disk identity receipt'
  case "$crypto_disk_digest" in *[!0-9a-f]*) installer_fatal 'invalid selected disk identity digest' ;; esac

  crypto_detector="$fin_dir/crypto-detect-disk.sh"
  bootstrap_fetch_seed_file "$seed_base" "$(installer_repo_file_value scripts/partman/detect-disk.sh)" "$crypto_detector" 0700
  "$crypto_detector" --verify-identity "$DEV_INSTALL_DISK" "$crypto_disk_record" ||
    installer_fatal 'selected physical disk changed before snapshot LUKS2 rebind'

  exec 4<"$crypto_bootstrap" 7<"$DEV_INSTALL_DISK"
  crypto_root_uuid=
  crypto_home_uuid=
  crypto_root_slot=
  crypto_home_slot=
  if [ "${CRYPTO_LUKS2_ROOT:-false}" = true ]; then
    "$crypto_detector" --verify-identity "$DEV_INSTALL_DISK" "$crypto_disk_record" "$DEV_PART_ROOT" ||
      installer_fatal 'root crypto partition differs from the selected disk'
    exec 5<"$DEV_PART_ROOT"
    crypto_root_uuid=$(capture_in_target 'read the selected root LUKS identity' \
      "${DIR_USR_BIN:-/usr/bin}/timeout" --signal=TERM --kill-after=5s 30s \
      "${DIR_USR_SBIN:-/usr/sbin}/cryptsetup" luksUUID /proc/self/fd/5) || installer_fatal 'root crypto UUID cannot be read'
    crypto_root_slot=${RUNTIME_ROOT_SLOT:?frozen root partition slot must be set}
  fi
  if [ "${CRYPTO_LUKS2_HOME:-false}" = true ]; then
    "$crypto_detector" --verify-identity "$DEV_INSTALL_DISK" "$crypto_disk_record" "$DEV_PART_HOME" ||
      installer_fatal 'home crypto partition differs from the selected disk'
    exec 6<"$DEV_PART_HOME"
    crypto_home_uuid=$(capture_in_target 'read the selected home LUKS identity' \
      "${DIR_USR_BIN:-/usr/bin}/timeout" --signal=TERM --kill-after=5s 30s \
      "${DIR_USR_SBIN:-/usr/sbin}/cryptsetup" luksUUID /proc/self/fd/6) || installer_fatal 'home crypto UUID cannot be read'
    crypto_home_slot=${RUNTIME_HOME_SLOT:?frozen home partition slot must be set}
  fi
  "$crypto_detector" --verify-identity "$DEV_INSTALL_DISK" "$crypto_disk_record" ||
    installer_fatal 'selected physical disk changed during snapshot LUKS2 descriptor capture'

  # Purge stale source-machine TPM2 enrollment transaction, credential, and
  # marker files so crypto-bootstrap.py sees a clean target state instead of
  # failing closed with exit 76 (OutcomeUnknown) on the source machine's receipt.
  crypto_state_dir="${target}${DIR_CRYPTO_STATE:-/var/lib/tpm2-enrollment}"
  [ -d "$crypto_state_dir" ] && [ ! -L "$crypto_state_dir" ] ||
    installer_fatal 'restored target is missing /var/lib/tpm2-enrollment state directory'
  crypto_cred_path="${target}${FILE_CRYPTO_BOOTSTRAP_CREDENTIAL:-/var/lib/tpm2-enrollment/install-passphrase.cred}"
  rm -f -- \
    "${target}${FILE_CRYPTO_BOOTSTRAP_TRANSACTION:-/var/lib/tpm2-enrollment/bootstrap-transaction.json}" \
    "$crypto_cred_path" \
    "${crypto_cred_path}.candidate" \
    "${target}${FILE_CRYPTO_MUTATION:-/var/lib/tpm2-enrollment/mutation.json}" \
    "${target}${FILE_CRYPTO_COMPLETE:-/var/lib/tpm2-enrollment/tpm2-enroll.complete}" \
    "${target}${FILE_CRYPTO_PENDING:-/var/lib/tpm2-enrollment/tpm2-enroll.pending}" \
    "${crypto_state_dir}/boot-artifacts-cleaned" \
    "${crypto_state_dir}/enrollment.lock"

  # Rebind /var/lib/tpm2-enrollment/config.env before running crypto-bootstrap.py
  # so enrollment reads the new disk's ROOT_LUKS_UUID, HOME_LUKS_UUID, PRIMARY_USER.
  crypto_state_cfg="${target}${FILE_CRYPTO_STATE_CONFIG:-/var/lib/tpm2-enrollment/config.env}"
  [ -f "$crypto_state_cfg" ] && [ ! -L "$crypto_state_cfg" ] ||
    installer_fatal 'restored target is missing /var/lib/tpm2-enrollment/config.env'
  usb_snapshot_rebind_shell_var "$crypto_state_cfg" PRIMARY_USER "$crypto_operator" 0600
  usb_snapshot_rebind_shell_var "$crypto_state_cfg" CRYPTO_LUKS2_ROOT "${CRYPTO_LUKS2_ROOT:-false}" 0600
  usb_snapshot_rebind_shell_var "$crypto_state_cfg" CRYPTO_LUKS2_HOME "${CRYPTO_LUKS2_HOME:-false}" 0600
  usb_snapshot_rebind_shell_var "$crypto_state_cfg" ROOT_LUKS_UUID "$crypto_root_uuid" 0600
  usb_snapshot_rebind_shell_var "$crypto_state_cfg" HOME_LUKS_UUID "$crypto_home_uuid" 0600
  usb_snapshot_rebind_shell_var "$crypto_state_cfg" ROOT_CRYPT_NAME "${ROOT_CRYPT_NAME:-cryptroot}" 0600
  usb_snapshot_rebind_shell_var "$crypto_state_cfg" HOME_CRYPT_NAME "${HOME_CRYPT_NAME:-crypthome}" 0600

  tpm2_root_cfg="${target}${FILE_TPM2_CRYPTROOT_CONFIG:-/etc/tpm2-cryptroot.conf}"
  if [ "${CRYPTO_LUKS2_ROOT:-false}" = true ]; then
    [ -f "$tpm2_root_cfg" ] && [ ! -L "$tpm2_root_cfg" ] ||
      installer_fatal 'restored target is missing /etc/tpm2-cryptroot.conf'
    usb_snapshot_rebind_shell_var "$tpm2_root_cfg" TPM2_CRYPTROOT_NAME "${ROOT_CRYPT_NAME:-cryptroot}" 0600
    usb_snapshot_rebind_shell_var "$tpm2_root_cfg" TPM2_CRYPTROOT_UUID "$crypto_root_uuid" 0600
  fi

  crypto_crypttab="${target}${DIR_ETC:-/etc}/crypttab"
  [ ! -L "$crypto_crypttab" ] || installer_fatal 'refusing symlinked target crypttab'
  crypto_candidate=$(mktemp "${target}${DIR_ETC:-/etc}/.crypttab.XXXXXX")
  if [ -f "$crypto_crypttab" ]; then
    awk -v root="${ROOT_CRYPT_NAME:-cryptroot}" -v home="${HOME_CRYPT_NAME:-crypthome}" \
        -v ru="$crypto_root_uuid" -v hu="$crypto_home_uuid" '
      /^[[:space:]]*#/ || NF==0 { print; next }
      ru!="" && ($1==root || $2=="UUID=" ru) { next }
      hu!="" && ($1==home || $2=="UUID=" hu) { next }
      { print }
    ' "$crypto_crypttab" >"$crypto_candidate"
  fi
  if [ "${CRYPTO_LUKS2_ROOT:-false}" = true ]; then
    printf '%s UUID=%s none luks,initramfs\n' "${ROOT_CRYPT_NAME:-cryptroot}" "$crypto_root_uuid" >>"$crypto_candidate"
  fi
  if [ "${CRYPTO_LUKS2_HOME:-false}" = true ]; then
    printf '%s UUID=%s none luks,tpm2-device=auto\n' "${HOME_CRYPT_NAME:-crypthome}" "$crypto_home_uuid" >>"$crypto_candidate"
  fi
  chmod 0600 "$crypto_candidate"
  mv -f "$crypto_candidate" "$crypto_crypttab"

  setup_stage=$(mktemp -d "${target}${DIR_TMP:-/tmp}/install-setup.XXXXXX") || exit 1
  chmod 0700 "$setup_stage"
  setup_cleanup() {
    sc_rc=$?
    trap - 0
    exec 4<&- 5<&- 6<&- 7<&- 2>/dev/null || :
    rm -rf -- "$setup_stage" >/dev/null 2>&1 || sc_rc=1
    exit "$sc_rc"
  }
  trap setup_cleanup 0
  trap 'exit 1' HUP INT TERM
  bootstrap_fetch_seed_file "$seed_base" "$(installer_repo_file_value scripts/late/crypto-bootstrap.py.tmpl)" "$setup_stage/setup.py" 0600
  setup_inside="${setup_stage#"$target"}/setup.py"
  run_in_target 'verify selected-device temporary TPM enrollment and sealed recovery' \
    "${DIR_USR_BIN:-/usr/bin}/python3" -I -B "$setup_inside" \
    "$DEV_INSTALL_DISK" "$crypto_disk_digest" "$crypto_root_slot" "$crypto_home_slot"
  exec 4<&- 5<&- 6<&- 7<&-

  install -d -m 0700 "$crypto_state_dir"
  crypto_pending_path="${target}${FILE_CRYPTO_PENDING:-/var/lib/tpm2-enrollment/tpm2-enroll.pending}"
  printf '%s\n' "$crypto_operator" >"$crypto_pending_path"
  chmod 0600 "$crypto_pending_path"
  rm -f "$crypto_bootstrap" "$state/crypto.answers.cfg"
  installer_info 'rebound restored LUKS2 crypttab, TPM2 enrollment config, and temporary bootstrap credentials' || :
)

# Atomically rebind backup_device_uuid and parent_device_uuid in restored
# /etc/timeshift/timeshift.json to the newly formatted Btrfs root filesystem.
usb_snapshot_rebind_timeshift_target() (
  set -eu
  [ "${STORAGE_FAMILY:-}" = btrfs ] || exit 0
  target=${TARGET_ROOT:-/target}
  ts_cfg_rel=${FILE_TIMESHIFT_CONFIG:-/etc/timeshift/timeshift.json}
  ts_cfg="${target}${ts_cfg_rel}"
  [ -f "$ts_cfg" ] && [ ! -L "$ts_cfg" ] || exit 0

  root_fs_dev=$(installer_filesystem_device "${DEV_PART_ROOT}") || exit 1
  [ -b "$root_fs_dev" ] || installer_fatal 'Timeshift root filesystem device is unavailable'
  backup_uuid=$(blkid -s UUID -o value "$root_fs_dev") || exit 1
  case "$backup_uuid" in ''|*[!a-fA-F0-9-]*) installer_fatal 'invalid restored Timeshift backup_device_uuid' ;; esac
  parent_uuid=
  if [ "${CRYPTO_LUKS2_ROOT:-false}" = true ]; then
    parent_uuid=$(blkid -s UUID -o value "$DEV_PART_ROOT") || exit 1
    case "$parent_uuid" in ''|*[!a-fA-F0-9-]*) installer_fatal 'invalid restored Timeshift parent_device_uuid' ;; esac
  fi

  chroot "$target" /usr/bin/python3 -I -B - "$ts_cfg_rel" "$backup_uuid" "$parent_uuid" <<'PYEOF'
import json, os, sys, tempfile

cfg_path, backup_uuid, parent_uuid = sys.argv[1], sys.argv[2], sys.argv[3]
if os.path.islink(cfg_path) or not os.path.isfile(cfg_path):
    raise SystemExit('refusing symlink or missing timeshift config')
with open(cfg_path, 'r', encoding='utf-8') as fh:
    doc = json.load(fh)
if not isinstance(doc, dict):
    raise SystemExit('invalid timeshift config JSON object')
doc['backup_device_uuid'] = backup_uuid
doc['parent_device_uuid'] = parent_uuid
parent_dir = os.path.dirname(cfg_path) or '/etc/timeshift'
tmp_path = None
try:
    with tempfile.NamedTemporaryFile(
        mode='w', encoding='utf-8', dir=parent_dir,
        prefix='.timeshift-', suffix='.tmp', delete=False
    ) as tf:
        tmp_path = tf.name
        json.dump(doc, tf, indent=2, ensure_ascii=False)
        tf.write('\n')
        tf.flush()
        os.fsync(tf.fileno())
    os.chmod(tmp_path, 0o600)
    os.replace(tmp_path, cfg_path)
except Exception:
    if tmp_path is not None:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
    raise
PYEOF
  installer_info "rebound restored Timeshift backup_device_uuid=${backup_uuid}" || :
)

installer_usb_snapshot_finalize_restored_target() (
  set -eu
  umask 022
  target=${TARGET_ROOT:-/target}
  state=$(installer_runtime_state_dir) || exit 1
  [ -f "$state/usb-snapshot.restored" ] || exit 0

  installer_load_context_if_present || :
  if command -v installer_target_context_init >/dev/null 2>&1; then
    installer_target_context_init || :
  fi

  # Load host, runtime, and account metadata for this new installation.
  [ -r "${DIR_INSTALLER_ENV}/host.env" ] && installer_load_data_env "${DIR_INSTALLER_ENV}/host.env"
  if [ -r "${DIR_INSTALLER_ENV}/runtime.env" ]; then
    # shellcheck disable=SC1090,SC1091
    . "${DIR_INSTALLER_ENV}/runtime.env"
  elif [ -r "${state}/runtime.env" ]; then
    # shellcheck disable=SC1090,SC1091
    . "${state}/runtime.env"
  fi
  [ -r "${DIR_INSTALLER_ENV}/account.env" ] && installer_load_data_env "${DIR_INSTALLER_ENV}/account.env"

  fin_work=$(mktemp -d "$state/.usb-snapshot-finalize.XXXXXX") || exit 1
  chmod 0700 "$fin_work"
  own_dev=0
  own_devpts=0
  own_proc=0
  own_sys=0
  own_efivars=0
  own_sb_mounted=0
  cleanup_finalize() {
    rc=$?
    trap - 0
    trap '' HUP INT TERM
    if [ "$own_sb_mounted" -eq 1 ] && command -v close_target_secure_boot_state >/dev/null 2>&1; then
      close_target_secure_boot_state >/dev/null 2>&1 || :
      own_sb_mounted=0
    fi
    [ "$own_efivars" -eq 0 ] || umount "$target/sys/firmware/efi/efivars" >/dev/null 2>&1 || :
    [ "$own_sys" -eq 0 ] || umount "$target/sys" >/dev/null 2>&1 || :
    [ "$own_proc" -eq 0 ] || umount "$target/proc" >/dev/null 2>&1 || :
    [ "$own_devpts" -eq 0 ] || umount "$target/dev/pts" >/dev/null 2>&1 || :
    [ "$own_dev" -eq 0 ] || umount "$target/dev" >/dev/null 2>&1 || :
    rm -rf "$fin_work" >/dev/null 2>&1 || :
    exit "$rc"
  }
  trap cleanup_finalize 0
  trap 'exit 1' HUP INT TERM

  install -d -m 0755 "$target/dev" "$target/dev/pts" "$target/proc" "$target/sys" "$target/run"
  if ! installer_mounts_has_mountpoint "$target/dev"; then
    mount --bind /dev "$target/dev"
    own_dev=1
  fi
  if ! installer_mounts_has_mountpoint "$target/dev/pts"; then
    mount --bind /dev/pts "$target/dev/pts"
    own_devpts=1
  fi
  if ! installer_mounts_has_mountpoint "$target/proc"; then
    mount -t proc proc "$target/proc"
    own_proc=1
  fi
  if ! installer_mounts_has_mountpoint "$target/sys"; then
    mount -t sysfs sysfs "$target/sys"
    own_sys=1
  fi
  if [ -d /sys/firmware/efi/efivars ] && [ -d "$target/sys/firmware/efi/efivars" ] &&
     ! installer_mounts_has_mountpoint "$target/sys/firmware/efi/efivars"; then
    if ! grep -qs ' /sys/firmware/efi/efivars efivarfs ' /proc/mounts; then
      mount -t efivarfs efivarfs /sys/firmware/efi/efivars 2>/dev/null || :
    fi
    if grep -qs ' /sys/firmware/efi/efivars efivarfs ' /proc/mounts &&
       mount --bind /sys/firmware/efi/efivars "$target/sys/firmware/efi/efivars" 2>/dev/null; then
      own_efivars=1
    fi
  fi

  # 1. Fresh machine-id and clean journal machine-id subdirectories.
  rm -f "$target/etc/machine-id" "$target/var/lib/dbus/machine-id"
  if [ -d "$target/var/log/journal" ] && [ ! -L "$target/var/log/journal" ]; then
    for jdir in "$target/var/log/journal"/*; do
      [ -e "$jdir" ] || [ -L "$jdir" ] || continue
      rm -rf "$jdir"
    done
    chmod 2755 "$target/var/log/journal" || :
  fi
  chroot "$target" /usr/bin/systemd-machine-id-setup
  if [ -d "$target/var/lib/dbus" ]; then
    ln -sf /etc/machine-id "$target/var/lib/dbus/machine-id"
  fi

  # 2. Fresh hostname and /etc/hosts 127.0.1.1 entry (runtime.env exports SYSTEM_HOSTNAME).
  new_host=${SYSTEM_HOSTNAME:-${INSTALLER_HOSTNAME:-}}
  if [ -n "$new_host" ]; then
    printf '%s\n' "$new_host" >"$target/etc/hostname"
    chmod 0644 "$target/etc/hostname"
    if [ -n "${SYSTEM_DOMAIN:-}" ]; then
      host_entry="127.0.1.1	${new_host}.${SYSTEM_DOMAIN} ${new_host}"
    else
      host_entry="127.0.1.1	${new_host}"
    fi
    if [ -f "$target/etc/hosts" ] && [ ! -L "$target/etc/hosts" ]; then
      hosts_tmp=$(mktemp "$target/etc/.hosts.XXXXXX")
      awk -v repl="$host_entry" '
        BEGIN { updated = 0 }
        $1 == "127.0.1.1" { print repl; updated = 1; next }
        { print }
        END { if (!updated) print repl }
      ' "$target/etc/hosts" >"$hosts_tmp"
      chmod 0644 "$hosts_tmp"
      mv -f "$hosts_tmp" "$target/etc/hosts"
    else
      printf '127.0.0.1\tlocalhost\n%s\n' "$host_entry" >"$target/etc/hosts"
      chmod 0644 "$target/etc/hosts"
    fi
  fi

  # 3. Fresh entropy seed, SSH host keys, initramfs resume hygiene, and cloned per-machine service state.
  rm -f "$target/var/lib/systemd/random-seed" \
        "$target/var/lib/systemd/timesync/clock" \
        "$target/var/lib/installer-state/installer.log" \
        "$target/var/lib/installer-state/syslog" \
        "$target/var/lib/installer-state/selected-disk.identity"
  if [ -d "$target/var/lib/dhcp" ] && [ ! -L "$target/var/lib/dhcp" ]; then
    rm -f "$target"/var/lib/dhcp/*
  fi
  if [ -d "$target/etc/initramfs-tools" ] && [ ! -L "$target/etc/initramfs-tools" ]; then
    install -d -m 0755 "$target/etc/initramfs-tools/conf.d"
    printf 'RESUME=none\n' >"$target/etc/initramfs-tools/conf.d/resume"
    chmod 0644 "$target/etc/initramfs-tools/conf.d/resume"
  fi
  if [ -x "$target/usr/bin/ssh-keygen" ] && [ -d "$target/etc/ssh" ]; then
    rm -f "$target"/etc/ssh/ssh_host_*_key "$target"/etc/ssh/ssh_host_*_key.pub
    chroot "$target" /usr/bin/ssh-keygen -A
  fi
  rm -f "$target"/var/lib/NetworkManager/*.lease \
        "$target/var/lib/NetworkManager/timestamps" \
        "$target/var/lib/NetworkManager/secret_key" \
        "$target/var/lib/tailscale/tailscaled.state" \
        "$target/etc/crowdsec/local_api_credentials.yaml" \
        "$target/etc/crowdsec/online_api_credentials.yaml"

  # 4. Stage rendered late-command modules cleanly (bootstrap-base / 00rendertarget
  # was skipped on restore, so bootstrap_fetch_seed_file renders every path token).
  TARGET_ROOT=$target
  INSTALLER_TARGET_DIR=$target
  TMP_ENV_DIR=$fin_work
  STORAGE_FAMILY=$(usb_snapshot_family_name)
  HOOK_FAMILY=${INSTALLER_HOOK_FAMILY:-${INSTALLER_HOST_FAMILY:-$STORAGE_FAMILY}}
  HOST_PROFILE=${HOST_PROFILE:-${INSTALLER_HOST_PROFILE:-}}
  export TARGET_ROOT INSTALLER_TARGET_DIR TMP_ENV_DIR STORAGE_FAMILY HOOK_FAMILY HOST_PROFILE

  if command -v installer_seed_base >/dev/null 2>&1 &&
     command -v bootstrap_fetch_seed_file >/dev/null 2>&1; then
    SEED_BASE=$(installer_seed_base "")
    export SEED_BASE
    if command -v bootstrap_source_common_support_libs >/dev/null 2>&1; then
      bootstrap_source_common_support_libs "$SEED_BASE" "$fin_work/support" fetch hook target
    fi
    install -d -m 0700 "${DIR_INSTALLER_LATE_ENV:-$fin_work/late-env}"

    case "$STORAGE_FAMILY" in
      f2fs) runtime_script_selector='scripts/runtime/f2fs.sh' ;;
      *) runtime_script_selector='scripts/runtime/btrfs.sh' ;;
    esac
    bootstrap_fetch_seed_file "$SEED_BASE" "$(installer_repo_file_value scripts/runtime/common.sh)" "$TMP_ENV_DIR/runtime-common.sh" 0600
    bootstrap_fetch_seed_file "$SEED_BASE" "$(installer_repo_file_value "$runtime_script_selector")" "$TMP_ENV_DIR/runtime.sh" 0600
    bootstrap_fetch_seed_file "$SEED_BASE" "$(installer_repo_file_value scripts/runtime/account.sh)" "$TMP_ENV_DIR/account-runtime.sh" 0600
    RUNTIME_COMMON_LIB="$TMP_ENV_DIR/runtime-common.sh"
    export RUNTIME_COMMON_LIB

    for late_mod in core.sh target-assets.sh zram-swap.sh grub.sh; do
      bootstrap_fetch_seed_file "$SEED_BASE" "$(installer_repo_file_value "scripts/late/$late_mod")" "$fin_work/$late_mod" 0600
      # shellcheck disable=SC1090,SC1091
      . "$fin_work/$late_mod"
    done
    policy_env_path=
    if command -v installer_class_policy_env_path >/dev/null 2>&1; then
      policy_env_path=$(installer_class_policy_env_path 2>/dev/null || true)
    fi
    if [ -n "$policy_env_path" ] && [ -r "$policy_env_path" ] &&
       command -v late_command_require_class_policy_env >/dev/null 2>&1; then
      late_command_require_class_policy_env
    elif command -v late_command_set_grub_arch_policy >/dev/null 2>&1; then
      INSTALLER_ARCH_CLASS=${INSTALLER_ARCH_CLASS:-$(installer_selected_class_for_purpose arch 2>/dev/null || printf 'amd64\n')}
      export INSTALLER_ARCH_CLASS
      late_command_set_grub_arch_policy
    fi

    usb_snapshot_rebind_luks2_target
  fi

  # 5. Rebind Timeshift UUIDs (Btrfs) and dedicated raw ZRAM/swap PARTUUIDs.
  usb_snapshot_rebind_timeshift_target
  ZRAM_BACKING_RAW_DEVICE=${ZRAM_BACKING_RAW_DEVICE:-${DEV_PART_RAW_ZRAM:-}}
  SWAP_FALLBACK_RAW_DEVICE=${SWAP_FALLBACK_RAW_DEVICE:-${DEV_PART_RAW_SWAP:-}}
  export ZRAM_BACKING_RAW_DEVICE SWAP_FALLBACK_RAW_DEVICE
  if command -v rebind_target_personal_storage >/dev/null 2>&1 &&
     [ -n "${ZRAM_BACKING_RAW_DEVICE:-}" ] && [ -n "${SWAP_FALLBACK_RAW_DEVICE:-}" ] &&
     [ -n "${FILE_ZRAM_DEFAULT:-}" ] && [ -f "$target$FILE_ZRAM_DEFAULT" ] &&
     [ -n "${FILE_ZRAM_CONFIG:-}" ] && [ -f "$target$FILE_ZRAM_CONFIG" ] &&
     [ -n "${FILE_SWAP_FALLBACK_CONFIG:-}" ] && [ -f "$target$FILE_SWAP_FALLBACK_CONFIG" ] &&
     [ -n "${FILE_ZRAM_SETUP_HELPER:-}" ] && [ -x "$target$FILE_ZRAM_SETUP_HELPER" ]; then
    rebind_target_personal_storage
  fi

  # 6. Prepare per-host Secure Boot state, sign kernels/DKMS + rebuild initramfs,
  # refresh UEFI GRUB payload, rebind GRUB profiles & grub.cfg, and queue MOK reset.
  sb_mode=
  if command -v target_secure_boot_state_mode >/dev/null 2>&1; then
    sb_mode=$(target_secure_boot_state_mode)
    ensure_target_secure_boot_state_mount
    own_sb_mounted=1
    if [ "$sb_mode" = luks ] &&
       [ -n "${DEV_PART_VAR_LIB_SHSIGNED:-}" ] &&
       [ -f "$target${FILE_SECURE_BOOT_CONFIG:-/etc/secure-boot.conf}" ]; then
      usb_snapshot_rebind_shell_var \
        "$target${FILE_SECURE_BOOT_CONFIG:-/etc/secure-boot.conf}" \
        SECURE_BOOT_LUKS_DEVICE \
        "$DEV_PART_VAR_LIB_SHSIGNED" \
        0600
    fi
    prepare_target_secure_boot_runtime
  fi

  if command -v repair_target_installed_kernels >/dev/null 2>&1 &&
     [ -n "${FILE_SECURE_BOOT_TOOL:-}" ] && [ -x "$target$FILE_SECURE_BOOT_TOOL" ]; then
    repair_target_installed_kernels
  else
    chroot "$target" /usr/sbin/update-initramfs -u -k all
  fi
  if command -v refresh_target_grub_efi >/dev/null 2>&1; then
    refresh_target_grub_efi
  fi
  if [ -f "$target${DIR_ETC:-/etc}/default/grub-profiles" ] &&
     [ -x "$target${DIR_ETC:-/etc}/grub.d/40_custom" ] &&
     command -v ensure_target_grub_profile_mounts >/dev/null 2>&1; then
    usb_snapshot_rebind_grub_profiles
  fi
  if command -v run_target_grub_config_update >/dev/null 2>&1; then
    run_target_grub_config_update
  else
    chroot "$target" /usr/sbin/update-grub
  fi
  if [ "$STORAGE_FAMILY" = btrfs ] &&
     [ -x "$target${FILE_GRUB_BTRFS_REFRESH_HELPER:-/usr/local/libexec/grub-btrfs-refresh}" ]; then
    attempt_in_target 'refresh managed GRUB Btrfs snapshot menu' \
      "${FILE_GRUB_BTRFS_REFRESH_HELPER:-/usr/local/libexec/grub-btrfs-refresh}" ||
      installer_warn 'grub-btrfs-refresh failed during snapshot restore finalization'
  fi
  if [ -n "$sb_mode" ] && command -v finalize_target_secure_boot_mok_reset >/dev/null 2>&1; then
    if (finalize_target_secure_boot_mok_reset); then
      :
    else
      case " ${GRUB_SECURITY_CORE_FLAGS:-} " in
        *" module.sig_enforce=1 "*)
          installer_fatal "MOK reset/boot preparation failed during snapshot restore while module signature enforcement is enabled" ;;
        *)
          installer_warn "Secure Boot MOK reset deferred during snapshot restore finalization" ;;
      esac
    fi
  fi
  if [ "$own_sb_mounted" -eq 1 ] && command -v close_target_secure_boot_state >/dev/null 2>&1; then
    close_target_secure_boot_state
    own_sb_mounted=0
  fi

  sync
  installer_info "finalized restored USB snapshot identity, storage bindings, initramfs, and GRUB/EFI boot chain (family=${STORAGE_FAMILY})" || :
  exit 0
)
