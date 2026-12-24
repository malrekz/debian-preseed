#!/bin/sh
# External installation media belongs exclusively to d-i. Neither filesystem
# is mounted in the installed target. Application credentials are never cached
# as artifacts; the separate local cache-integrity key lives in metadata.






external_tools_ready() (
  if ! external_blkid_supports_lowlevel_export; then
    command -v anna-install >/dev/null 2>&1 || exit 1
    anna-install util-linux-udeb >/dev/null 2>&1 || exit 1
    hash -r 2>/dev/null || true
  fi
  external_blkid_supports_lowlevel_export || exit 1
  if ! grep -qw btrfs /proc/filesystems; then
    command -v modprobe >/dev/null 2>&1 || exit 1
    modprobe btrfs >/dev/null 2>&1 || exit 1
  fi
  grep -qw btrfs /proc/filesystems
)

# Read only the allowlisted direct files from the read-only source volume.
# Desktop copying may leave ordinary ownership/modes on the removable media.
# They are not a condition for optional import; the new local copy is private.
# Refuse indirect/special files and bound the copy; never execute media data.
external_copy_secret() (
  umask 077
  source=$1; destination=$2; limit=$3
  [ -f "$source" ] && [ ! -L "$source" ] || exit 1
  size=$(external_regular_size "$source") || exit 1
  [ "$size" -gt 0 ] && [ "$size" -le "$limit" ] || exit 1
  # Never leave a partial credential at its published destination.
  incoming="$destination.incoming"
  trap 'rm -f "$incoming" || :' 0
  trap 'exit 1' HUP INT TERM
  cp "$source" "$incoming" && chmod 0600 "$incoming" &&
    mv "$incoming" "$destination" || exit 1
)

# Freeze the initrd fallback for the installation. Do not retry removable
# discovery when the profile is subsequently loaded by early_command.
external_secrets_freeze_initrd() (
  umask 077
  state=$1; profile=$2; dest=$state/external-secrets
  external_private_directory "$state" || exit 2
  [ ! -e "$dest" ] && [ ! -L "$dest" ] || exit 2
  stage=$(mktemp -d "$state/.external-secrets.XXXXXX") || exit 2
  trap 'if [ -n "$stage" ]; then rm -f "$stage/.profile"; rmdir "$stage"; fi' 0
  printf '%s\n' "$profile" >"$stage/.profile" || exit 2
  mv "$stage" "$dest" || exit 2
  stage=
)

# Acquire a candidate only. All ordinary discovery, mount, directory and
# input failures are misses. Status 76 is reserved for an unreleased mount
# or interrupted ownership; do not proceed to destructive partitioning
# with an unknown live mount.
external_secrets_try_stage() (
  umask 077
  state=$1; profile=$2; required=$3
  dest=$state/external-secrets
  [ "${EXTERNAL_SECRETS_LABEL:-DEBIAN_SECRETS}" = DEBIAN_SECRETS ] || exit 1
  external_tools_ready || exit 1
  record=$(external_find_volume DEBIAN_SECRETS "${EXTERNAL_SECRETS_UUID:-}" "${EXTERNAL_SECRETS_AUTODETECT:-true}") || exit 1
  IFS='|' read -r device fsuuid partuuid parent <<EOF
$record
EOF
  external_volume_unused "$device" "$fsuuid" || exit 1
  identity=$(external_cache_identity "$device") || exit 1
  mountpoint=$(mktemp -d "$state/.secrets-mount.XXXXXX") || exit 1
  mounted=false; stage=
  cleanup() {
    status=$?
    trap - 0
    trap '' HUP INT TERM
    if [ "$mounted" = true ]; then
      umount "$mountpoint" || { installer_error 'credential media unmount failed; retained mountpoint' || :; exit 76; }
    fi
    if [ -n "$stage" ]; then
      rm -f "$stage/.profile" "$stage/preseed.env" "$stage/git_ed25519" \
        "$stage/git_ed25519.pub" "$stage/lan_ed25519.pub" \
        "$stage/dns-upstream-ca" "$stage/dns-upstream-ca.name" "$stage/native-cache.key" || :
      for leaf in preseed.env git_ed25519 git_ed25519.pub lan_ed25519.pub dns-upstream-ca native-cache.key; do
        rm -f "$stage/$leaf.incoming" || :
      done
      rmdir "$stage" || :
    fi
    # The owned mount is released. An empty local directory cleanup failure
    # is not an acquisition failure and cannot change credential authority.
    rmdir "$mountpoint" || :
    exit "$status"
  }
  trap cleanup 0
  trap 'exit 76' HUP INT TERM
  if ! mount -t btrfs -o ro,nodev,nosuid,noexec,noatime,rescue=nologreplay,subvolid=5 "$device" "$mountpoint"; then
    exit 1
  fi
  mounted=true
  [ "$(external_cache_identity "$device")" = "$identity" ] || exit 1
  external_mounted_single_device "$mountpoint" "$device" "$fsuuid" || exit 1

  # The secrets filesystem is identified by its label and optional UUID.
  # Unlike the writable cache, it needs no schema marker or special on-media
  # directory permissions. An empty prepared volume is an ordinary miss.
  folder=$mountpoint/$profile
  [ -d "$folder" ] && [ ! -L "$folder" ] || exit 1
  stage=$(mktemp -d "$state/.external-secrets.XXXXXX") || exit 1

  # Missing or empty preseed.env means the original initrd file as a whole.
  # Actual credential values are validated only by their selected consumers.
  if ! external_copy_secret "$folder/preseed.env" "$stage/preseed.env" 65536; then
    [ "$required" = false ] || exit 1
  fi
  # Never stage half a Git key pair. A partial/invalid pair simply leaves
  # both original initrd paths available.
  if installer_desktop_class_selected || installer_class_selected role/server/devops ||
     [ "${INSTALLER_PROFILE_CODEX_ONLY_ENABLE:-false}" = true ]; then
    if external_copy_secret "$folder/git_ed25519" "$stage/git_ed25519" 16384 &&
       external_copy_secret "$folder/git_ed25519.pub" "$stage/git_ed25519.pub" 4096; then
      :
    else
      rm -f "$stage/git_ed25519" "$stage/git_ed25519.pub" || exit 1
    fi
  fi
  if [ "${SSH_SERVER_ENABLE:-false}" = true ]; then
    external_copy_secret "$folder/lan_ed25519.pub" "$stage/lan_ed25519.pub" 4096 || :
  fi
  # Only try the explicitly requested CA. An absent/invalid name or file
  # must not turn external discovery into a requirement. Its eventual
  # consumer still owns certificate and required-value validation.
  if [ "${SYSTEM_DNS_UPSTREAM_TLS_CA_CUSTOM_ENABLE:-false}" = true ]; then
    input=/preseed.env
    [ ! -f "$stage/preseed.env" ] || input=$stage/preseed.env
    if ca_name=$(INSTALLER_PRESEED_ENV_FILE="$input" installer_cmdline_value dns_upstream_tls_ca_name_custom 2>/dev/null) &&
       installer_secret_ca_name_valid "$ca_name" &&
       external_copy_secret "$folder/$ca_name" "$stage/dns-upstream-ca" 262144; then
      if ! printf '%s\n' "$ca_name" >"$stage/dns-upstream-ca.name"; then
        rm -f "$stage/dns-upstream-ca" "$stage/dns-upstream-ca.name" || exit 1
      fi
    fi
  fi
  # Optional build-cache authentication is separate from application
  # credentials. Its absence never affects installation.
  external_copy_secret "$folder/native-cache.key" "$stage/native-cache.key" 65 || :
  # No eligible inputs means a normal cache miss, not a credential error.
  if [ ! -f "$stage/preseed.env" ] && [ ! -f "$stage/git_ed25519" ] &&
     [ ! -f "$stage/lan_ed25519.pub" ] && [ ! -f "$stage/dns-upstream-ca" ] &&
     [ ! -f "$stage/native-cache.key" ]; then
    exit 1
  fi
  # No unfinished copy may survive publication. They are private local
  # scratch, not media contents, and never become credential inputs.
  for leaf in preseed.env git_ed25519 git_ed25519.pub lan_ed25519.pub dns-upstream-ca native-cache.key; do
    rm -f "$stage/$leaf.incoming" || exit 1
  done
  # Release exactly once; an uncertain result must retain its mountpoint.
  mounted=false
  if ! umount "$mountpoint"; then
    installer_error 'credential media unmount failed; retained mountpoint' || :
    exit 76
  fi
  printf '%s\n' "$profile" >"$stage/.profile" || exit 1
  [ ! -e "$dest" ] && [ ! -L "$dest" ] || exit 2
  mv "$stage" "$dest" || exit 1
  stage=
  installer_info 'selected available profile credential inputs from removable media' || :
  exit 0
)

installer_external_secrets_prepare() (
  set +x
  set +v
  umask 077
  required=${EXTERNAL_SECRETS_REQUIRED:-false}
  case "${EXTERNAL_SECRETS_ENABLE:-false}:$required" in
    false:false) exit 0 ;;
    true:true|true:false) ;;
    *) exit 2 ;;
  esac
  state=$(installer_runtime_state_dir) || exit 2
  external_private_directory "$state" || exit 2
  profile=${INSTALLER_HOST_PROFILE_ENV_NAME:-}
  case "$profile" in btrfs-de*|btrfs-srv*|f2fs-de*|f2fs-srv*) ;; *) exit 2 ;; esac
  case "$profile" in *[!a-z0-9-]*) exit 2 ;; esac
  dest=$state/external-secrets
  if [ -e "$dest" ] || [ -L "$dest" ]; then
    # Reuse the private decision, even if it is only an initrd fallback.
    # An inconsistent local receipt is not a removable-media failure.
    external_private_directory "$dest" && external_private_file "$dest/.profile" &&
      [ "$(cat "$dest/.profile")" = "$profile" ] || exit 2
    [ "$required" = false ] || external_private_file "$dest/preseed.env" || exit 2
    exit 0
  fi
  if external_secrets_try_stage "$state" "$profile" "$required"; then
    exit 0
  else
    status=$?
  fi
  [ "$status" -ne 76 ] || exit 76
  [ "$required" = false ] || exit 2
  # All optional source failures, including an empty profile directory,
  # result in the same frozen initrd decision. No secret value is logged.
  external_secrets_freeze_initrd "$state" "$profile" || exit 2
  installer_info 'no usable optional profile credential inputs; using initrd inputs' || :
  exit 0
)

# Private Git repository bytes never enter DEBIAN_CACHE or the installer
# credential staging tree. Automatic capture writes only an explicitly
# authorized, UUID-selected secrets filesystem; all ordinary secret imports
# and strict offline replay remain read-only.
installer_private_git_cache_enabled() (
  [ "${EXTERNAL_SECRETS_ENABLE:-false}" = true ] &&
    [ "${EXTERNAL_SECRETS_GIT_CACHE:-false}" = true ] &&
    [ "${EXTERNAL_SECRETS_LABEL:-DEBIAN_SECRETS}" = DEBIAN_SECRETS ] &&
    external_uuid_valid "${EXTERNAL_SECRETS_UUID:-}"
)

installer_private_git_cache_key() (
  case "$1" in
    codex) url=${DEVOPS_CODEX_REPOSITORY_URL:-}; branch=${DEVOPS_CODEX_REPOSITORY_BRANCH:-} ;;
    obsidian) url=${OBSIDIAN_GIT_REPOSITORY_URL:-}; branch=${OBSIDIAN_GIT_REPOSITORY_BRANCH:-} ;;
    netscape) url=${BROWSER_NETSCAPE_REPOSITORY_URL:-}; branch=${BROWSER_NETSCAPE_REPOSITORY_BRANCH:-} ;;
    *) exit 2 ;;
  esac
  [ -n "$url" ] && [ -n "$branch" ] || exit 1
  key=$(printf '%s\n' "$1" "$url" "$branch" | source_state_key) || exit 1
  key=${key%% *}
  external_digest_valid "$key" || exit 1
  printf '%s\n' "$key"
)

installer_private_git_bundle() (
  set +x
  set +v
  umask 077
  operation=$1; scope=$2; stage=${3:-}
  case "$scope" in codex|obsidian|netscape) ;; *) exit 2 ;; esac
  [ "${EXTERNAL_SECRETS_ENABLE:-false}" = true ] &&
    [ "${EXTERNAL_SECRETS_LABEL:-DEBIAN_SECRETS}" = DEBIAN_SECRETS ] || exit 1
  automatic=false; expected=
  case "$operation" in
    capture)
      source_network_acquisition_allowed && installer_private_git_cache_enabled || exit 1
      automatic=true ;;
    restore|probe|prefer)
      case "$operation" in
        restore) [ "$(source_installation_mode_effective)" = offline ] || exit 2 ;;
        prefer)
          [ "$(source_installation_mode_requested)" = prefer-offline ] &&
            source_network_acquisition_allowed || exit 2 ;;
        probe)
          case "$(source_installation_mode_requested)" in offline|prefer-offline) ;; *) exit 2 ;; esac ;;
      esac
      if expected=$(source_offline_pin "offline_git_${scope}_sha256"); then
        :
      else
        status=$?
        [ "$status" -eq 1 ] && installer_private_git_cache_enabled || exit "$status"
        automatic=true
      fi ;;
    *) exit 2 ;;
  esac
  profile=${INSTALLER_HOST_PROFILE_ENV_NAME:-}
  case "$profile" in btrfs-de*|btrfs-srv*|f2fs-de*|f2fs-srv*) ;; *) exit 2 ;; esac
  case "$profile" in *[!a-z0-9-]*) exit 2 ;; esac
  if [ "$operation" != probe ]; then
    target=${INSTALLER_TARGET_DIR:-${TARGET_ROOT:-}}
    case "$target" in /*) ;; *) exit 2 ;; esac
    [ "$target" != / ] || exit 2
    case "$stage" in "$target"/tmp/git-ssh.??????) ;; *) exit 2 ;; esac
    installer_apt_safe_path "$stage" || exit 2
    case "$(installer_metadata_value "$stage" uid_gid_mode)" in 0:*:700) ;; *) exit 2 ;; esac
    [ -d "$stage" ] && [ ! -L "$stage" ] || exit 2
    if [ "$operation" = capture ]; then
      external_private_file "$stage/repository.capture.bundle" || exit 1
    else
      [ ! -e "$stage/repository.bundle" ] && [ ! -L "$stage/repository.bundle" ] || exit 2
    fi
  fi
  # Probing/replaying offline must never install missing udebs from a mirror.
  if [ "$operation" = capture ]; then external_tools_ready || exit 1
  else command -v blkid >/dev/null 2>&1 && grep -qw btrfs /proc/filesystems || exit 1
  fi
  record=$(external_find_volume DEBIAN_SECRETS "${EXTERNAL_SECRETS_UUID:-}" "${EXTERNAL_SECRETS_AUTODETECT:-true}") || exit "$?"
  IFS='|' read -r device fsuuid partuuid parent <<EOF
$record
EOF
  if [ "$automatic" = true ]; then
    [ "$fsuuid" = "$EXTERNAL_SECRETS_UUID" ] || exit 2
    key=$(installer_private_git_cache_key "$scope") || exit 1
  fi
  if [ -n "${DEV_INSTALL_DISK:-}" ]; then
    [ "/dev/$parent" != "$(readlink -f "$DEV_INSTALL_DISK")" ] || exit 2
  elif [ "$operation" = capture ]; then
    # Never write an external volume before the installation disk is known.
    exit 2
  fi
  external_volume_unused "$device" "$fsuuid" || exit 1
  identity=$(external_cache_identity "$device") || exit 1
  state=$(installer_runtime_state_dir) || exit 2
  external_private_directory "$state" || exit 2
  mountpoint=$(mktemp -d "$state/.git-bundle-mount.XXXXXX") || exit 1
  mounted=false; temp=
  cleanup_bundle() {
    status=$?
    trap - 0
    trap '' HUP INT TERM
    [ -z "$temp" ] || rm -f "$temp" || :
    if [ "$mounted" = true ]; then
      umount "$mountpoint" || { installer_error 'private Git bundle mount release failed; retained mountpoint' || :; exit 76; }
    fi
    rmdir "$mountpoint" || :
    exit "$status"
  }
  trap cleanup_bundle 0
  trap 'exit 76' HUP INT TERM
  options=ro,nodev,nosuid,noexec,noatime,rescue=nologreplay,subvolid=5
  [ "$operation" != capture ] || options=rw,nodev,nosuid,noexec,noatime,subvolid=5
  mount -t btrfs -o "$options" "$device" "$mountpoint" || exit 1
  mounted=true
  [ "$(external_cache_identity "$device")" = "$identity" ] &&
    external_mounted_single_device "$mountpoint" "$device" "$fsuuid" || exit 1
  folder=$mountpoint/$profile
  [ -d "$folder" ] && [ ! -L "$folder" ] || exit 1
  if [ "$automatic" = true ]; then
    external_private_directory "$folder" || exit 1
    directory=$folder/git-bundles
    for path in "$directory" "$directory/$scope-$key"; do
      if [ "$operation" = capture ] && [ ! -e "$path" ] && [ ! -L "$path" ]; then
        mkdir -m 0700 "$path" || exit 1
      fi
      external_private_directory "$path" || exit 1
    done
    directory=$directory/$scope-$key
    pointer=$directory/current
    if [ "$operation" = capture ]; then
      input=$stage/repository.capture.bundle
      bytes=$(external_regular_size "$input") || exit 1
      [ "$bytes" -gt 0 ] && [ "$bytes" -le 2147483648 ] || exit 1
      expected=$(source_sha256 <"$input") || exit 1
      expected=${expected%% *}
      external_digest_valid "$expected" || exit 1
      object=$directory/$expected.bundle
      if [ -e "$object" ] || [ -L "$object" ]; then
        external_private_file "$object" || exit 1
      fi
      if ! external_private_file "$object" || ! source_verify_sha256 "$object" "$expected" 'private Git capture'; then
        temp=$(mktemp "$directory/.bundle.XXXXXX") || exit 1
        cp "$input" "$temp" && chmod 0600 "$temp" &&
          [ "$(external_regular_size "$temp")" = "$bytes" ] &&
          source_verify_sha256 "$temp" "$expected" 'private Git capture' &&
          mv -f "$temp" "$object" || exit 1
        temp=
      fi
      if [ -e "$pointer" ] || [ -L "$pointer" ]; then external_private_file "$pointer" || exit 1; fi
      temp=$(mktemp "$directory/.current.XXXXXX") || exit 1
      printf '%s\n' "$expected" >"$temp" && chmod 0600 "$temp" &&
        mv -f "$temp" "$pointer" || exit 1
      temp=
      exit 0
    fi
    external_private_file "$pointer" &&
      [ "$(external_regular_size "$pointer")" = 65 ] || exit 1
    IFS= read -r expected <"$pointer" || exit 1
    external_digest_valid "$expected" || exit 1
    input=$directory/$expected.bundle
    external_private_file "$input" || exit 1
  else
    [ -d "$folder/git-bundles" ] && [ ! -L "$folder/git-bundles" ] || exit 1
    input=$folder/git-bundles/$scope.bundle
  fi
  [ -f "$input" ] && [ ! -L "$input" ] || exit 1
  bytes=$(external_regular_size "$input") || exit 1
  [ "$bytes" -gt 0 ] && [ "$bytes" -le 2147483648 ] || exit 1
  # Strict admission proves private Git bundle content before disk selection.
  # Authenticate the private staged copy again on consumption after remount.
  # Never copy any private bundle bytes into the public CAS.
  if [ "$operation" = probe ]; then
    source_verify_sha256 "$input" "$expected" 'private Git bundle preflight' || exit 1
    exit 0
  fi
  temp=$(mktemp "$stage/.bundle.XXXXXX") || exit 1
  cp "$input" "$temp" && chmod 0600 "$temp" &&
    [ "$(external_regular_size "$temp")" = "$bytes" ] &&
    source_verify_sha256 "$temp" "$expected" 'private Git bundle' || exit 1
  # The removable secrets mount is not needed by Git itself.
  mounted=false
  if ! umount "$mountpoint"; then
    installer_error 'private Git bundle mount release failed; retained mountpoint' || :
    exit 76
  fi
  mv "$temp" "$stage/repository.bundle" || exit 1
  temp=
)

installer_offline_stage_git_bundle() (
  installer_private_git_bundle restore "$@"
)

external_cache_mount_root() (
  state=$(installer_runtime_state_dir) || exit 1
  ready=$state/external-cache.ready
  root=$state/external-cache
  external_private_file "$ready" || exit 1
  IFS='|' read -r device fsuuid partuuid parent generation number <"$ready" || exit 1
  case "$device" in /dev/sd*|/dev/nvme*) ;; *) exit 1 ;; esac
  case "${device#/dev/}" in *[!a-z0-9]*|'') exit 1 ;; esac
  external_uuid_valid "$fsuuid" && external_uuid_valid "$partuuid" || exit 1
  [ "$(external_cache_identity "$device")" = "$generation|$number" ] || exit 1
  external_mounted_single_device "$root" "$device" "$fsuuid" || exit 1
  external_private_directory "$root" || exit 1
  printf '%s\n' "$root"
)

# The Btrfs generation is a volume-wide transaction identity, not a byte
# checksum. Read only the kernel-owned entry for the already validated
# mounted filesystem. Never use a cache-supplied generation as authority.
external_cache_generation_pin() (
  fsuuid=$1
  external_uuid_valid "$fsuuid" || exit 1
  generation=$(cat "/sys/fs/btrfs/$fsuuid/generation") || exit 1
  case "$generation" in ''|0|0*|*[!0-9]*) exit 1 ;; esac
  [ "${#generation}" -le 20 ] || exit 1
  hash=$(printf 'btrfs-cache-generation-v1|%s|%s\n' "$fsuuid" "$generation" | source_sha256) || exit 1
  hash=${hash%% *}
  external_digest_valid "$hash" || exit 1
  printf '%s\n' "$hash"
)

installer_external_cache_prepare() (
  umask 077
  stage=${1:-install}
  case "$stage" in preflight|install) ;; *) exit 2 ;; esac
  case "${EXTERNAL_CACHE_ENABLE:-false}:${EXTERNAL_CACHE_REQUIRED:-false}" in
    false:false) exit 0 ;;
    true:true|true:false) ;;
    *) exit 2 ;;
  esac
  # Observe the frozen policy once, before tool discovery or storage I/O.
  # A failed command substitution must never imply network or write access.
  acquisition_mode=$(source_installation_mode_effective) || exit 2
  case "$acquisition_mode" in online|prefer-offline|offline) ;; *) exit 2 ;; esac
  state=$(installer_runtime_state_dir) || exit 2
  external_private_directory "$state" || exit 2
  ready=$state/external-cache.ready
  root=$state/external-cache
  if [ -e "$ready" ] || [ -L "$ready" ]; then
    # A probe must be released before any later disk acquisition.
    [ "$stage" = install ] || exit 2
    external_cache_mount_root >/dev/null || exit 2
    IFS='|' read -r device fsuuid partuuid parent generation number <"$ready" || exit 2
    [ -n "${DEV_INSTALL_DISK:-}" ] && [ "/dev/$parent" != "$(readlink -f "$DEV_INSTALL_DISK")" ] || exit 2
    exit 0
  fi
  [ "${EXTERNAL_CACHE_LABEL:-DEBIAN_CACHE}" = DEBIAN_CACHE ] || exit 2
  if [ "$stage" = preflight ] || [ "$acquisition_mode" = offline ]; then
    # Do not ask anna to retrieve tools from a network before deciding offline.
    if ! external_blkid_supports_lowlevel_export; then
      command -v blkid >/dev/null 2>&1 || exit 1
      installer_warn 'util-linux blkid (-p -o export) unavailable in preflight/offline; using bounded fallback parser' || :
    fi
    if ! grep -qw btrfs /proc/filesystems; then
      command -v modprobe >/dev/null 2>&1 && modprobe btrfs >/dev/null 2>&1 || exit 1
    fi
    grep -qw btrfs /proc/filesystems || exit 1
  else
    external_tools_ready || exit 1
  fi
  record=$(external_find_volume DEBIAN_CACHE "${EXTERNAL_CACHE_UUID:-}" "${EXTERNAL_CACHE_AUTODETECT:-true}") || exit $?
  IFS='|' read -r device fsuuid partuuid parent <<EOF
$record
EOF
  if [ "$stage" = install ]; then
    [ -n "${DEV_INSTALL_DISK:-}" ] && [ "/dev/$parent" != "$(readlink -f "$DEV_INSTALL_DISK")" ] || exit 2
  fi
  external_volume_unused "$device" "$fsuuid" || exit 2
  identity=$(external_cache_identity "$device") || exit 2
  if [ "$stage" = install ] && [ "$acquisition_mode" = offline ]; then
    selected=$state/offline-cache-identity
    external_private_file "$selected" &&
      [ "$(cat "$selected")" = "$record|$identity" ] || exit 2
  fi
  [ ! -e "$root" ] && [ ! -L "$root" ] || exit 2
  mkdir -m 0700 "$root" || exit 2
  mounted=false; temp=
  cleanup_cache_prepare() {
    status=$?
    trap - 0
    [ -z "$temp" ] || rm -f "$temp"
    if [ "$status" -ne 0 ]; then
      if [ "$mounted" = true ]; then
        umount "$root" || { installer_error 'external cache unmount failed; retained mountpoint'; exit 76; }
      fi
      rmdir "$root" || exit 2
    fi
    exit "$status"
  }
  trap cleanup_cache_prepare 0
  trap 'exit 2' HUP INT TERM
  mount -t btrfs -o ro,nodev,nosuid,noexec,noatime,rescue=nologreplay,subvolid=5 "$device" "$root" || exit 1
  mounted=true
  external_mounted_single_device "$root" "$device" "$fsuuid" || exit 2
  external_private_directory "$root" || exit 2
  external_marker_matches "$root/.debian-preseed-cache" debian-preseed-installation-cache DEBIAN_CACHE "$fsuuid" "$partuuid" || exit 2
  for directory in metadata apt apt/objects apt/index artifacts artifacts/objects artifacts/index python python/wheels bootstrap partial locks; do
    external_private_directory "$root/$directory" || exit 2
  done
  # A preflight mount and strict replay are read-only. Both network-enabled
  # modes may reopen the validated volume for object capture and eviction.
  access=read-only
  if [ "$stage" = install ] && [ "$acquisition_mode" = offline ]; then
    # The medium was released before partitioning. Recheck the exact sealed
    # generation before allowing any fast-preflight selection to be consumed.
    generation_file=$state/offline-cache-generation
    if [ -e "$generation_file" ] || [ -L "$generation_file" ]; then
      external_private_file "$generation_file" &&
        [ "$(external_regular_size "$generation_file")" = 65 ] || exit 2
      IFS= read -r selected_generation <"$generation_file" || exit 2
      external_digest_valid "$selected_generation" &&
        [ "$(external_cache_generation_pin "$fsuuid")" = "$selected_generation" ] || exit 2
    fi
  fi
  if [ "$stage" = install ] && [ "$acquisition_mode" != offline ]; then
    umount "$root" || exit 2
    mounted=false
    [ "$(external_cache_identity "$device")" = "$identity" ] || exit 2
    external_volume_unused "$device" "$fsuuid" || exit 2
    mount -t btrfs -o rw,nodev,nosuid,noexec,noatime,nodiscard,subvolid=5 "$device" "$root" || exit 1
    mounted=true
    external_mounted_single_device "$root" "$device" "$fsuuid" || exit 2
    external_private_directory "$root" || exit 2
    access=read-write
  fi
  temp=$(mktemp "$state/.external-cache-ready.XXXXXX") || exit 2
  printf '%s|%s\n' "$record" "$identity" >"$temp" && mv "$temp" "$ready" || exit 2
  temp=
  installer_info "external installation cache mounted in private installer state mode=$acquisition_mode stage=$stage access=$access" || :
  exit 0
)

installer_external_cache_finish() (
  state=$(installer_runtime_state_dir) || exit 1
  ready=$state/external-cache.ready
  if [ ! -e "$ready" ]; then
    [ ! -L "$ready" ] && [ ! -e "$state/external-cache" ] && [ ! -L "$state/external-cache" ]
    exit $?
  fi
  root=$(external_cache_mount_root) || exit 1
  # Never force/lazy unmount or remove a live mountpoint on cleanup failure.
  umount "$root" || exit 1
  rm -f "$ready" && rmdir "$root" || exit 1
  installer_info 'external installation cache unmounted' || :
)

external_digest_valid() (
  [ "${#1}" -eq 64 ] || exit 1
  case "$1" in *[!a-f0-9]*) exit 1 ;; esac
)

# Automatic cross-install cache authority. The removable cache is a trusted
# local installation medium, not an adversarial artifact distribution channel.
# An independently supplied key, when present, takes precedence. Never expose
# its bytes through argv, stdout or logs; callers receive only a private path.
external_cache_key_valid() (
  external_private_file "$1" || exit 1
  case "$(external_regular_size "$1")" in 64|65) ;; *) exit 1 ;; esac
  LC_ALL=C awk '
    NR != 1 || length($0) != 64 || $0 ~ /[^0-9a-f]/ { bad=1 }
    END { exit !(NR==1 && !bad) }
  ' "$1"
)

external_cache_generate_auth_key() (
  # Both native and repack cache owners run after pkgsel. Use the already
  # installed target Python CSPRNG, not an optional d-i BusyBox applet (od
  # is absent on real netinst media). The bounded direct chroot does not
  # send the key through the in-target logging adapter or command arguments.
  set +x
  set +v
  [ -n "${TARGET_ROOT:-}" ] && [ "$TARGET_ROOT" != / ] &&
    [ -n "${DIR_USR_BIN:-}" ] && [ -n "${DIR_BIN:-}" ] || exit 1
  installer_run_bounded 10 chroot "$TARGET_ROOT" "$DIR_USR_BIN/env" -i \
    PATH="$DIR_USR_BIN:$DIR_BIN" LC_ALL=C \
    "$DIR_USR_BIN/python3" -I -B -c 'import secrets; print(secrets.token_hex(32))'
)

external_cache_auth_key() (
  umask 077
  root=$1
  [ "${EXTERNAL_CACHE_ARTIFACTS:-true}" = true ] || exit 1
  [ "$(external_cache_mount_root)" = "$root" ] &&
    external_private_directory "$root/metadata" || exit 1

  supplied=$(installer_secret_asset_path native-cache.key) || exit 1
  if [ -e "$supplied" ] || [ -L "$supplied" ]; then
    # Do not silently downgrade an explicitly supplied but unsafe authority.
    external_cache_key_valid "$supplied" || exit 1
    printf '%s\n' "$supplied"
    exit 0
  fi

  key_file=$root/metadata/native-cache.key
  if external_cache_key_valid "$key_file"; then
    printf '%s\n' "$key_file"
    exit 0
  fi
  # The validated mount is exclusively owned by this installation. The
  # native/repack publication phases are serialized; never replace an
  # indirect, special or non-private path. A malformed private key can be
  # rotated; records signed with the previous key will miss and rebuild.
  if [ -e "$key_file" ] || [ -L "$key_file" ]; then
    external_private_file "$key_file" || exit 1
  fi
  source_network_acquisition_allowed || exit 1
  external_cache_space_allows "$root" 4096 || exit 1
  temporary=$(mktemp "$root/metadata/.native-key.XXXXXX") || exit 1
  trap 'rm -f "$temporary" || :' 0
  trap 'exit 1' HUP INT TERM
  external_cache_generate_auth_key >"$temporary" &&
    chmod 0600 "$temporary" &&
    external_cache_key_valid "$temporary" || exit 1
  [ "$(external_cache_mount_root)" = "$root" ] &&
    external_private_directory "$root/metadata" || exit 1
  # A valid key may have appeared since the first read; preserve it.
  if ! external_cache_key_valid "$key_file"; then
    if [ -e "$key_file" ] || [ -L "$key_file" ]; then
      external_private_file "$key_file" || exit 1
    fi
    mv -f "$temporary" "$key_file" || exit 1
    # Only on initial generation/rotation; do not flush on warm hits.
    sync || exit 1
  fi
  external_cache_key_valid "$key_file" || exit 1
  printf '%s\n' "$key_file"
)

# A cache index cannot choose a digest. The owning consumer supplies its
# trusted expected pin from authenticated release or repository metadata.
external_artifact_directory() (
  [ "${EXTERNAL_CACHE_ARTIFACTS:-true}" = true ] || exit 1
  root=$(external_cache_mount_root) || exit 1
  external_private_directory "$root/artifacts" && external_private_directory "$root/artifacts/objects" || exit 1
  printf '%s/artifacts/objects\n' "$root"
)

# The private local spool is a per-install fallback, not an installed cache.
# It is allocated on the already mounted target only when persistent media is
# absent, and removed after the last consumer and worker have completed.
external_prefetch_local_directory() (
  work=$1
  external_private_directory "$work" || exit 1
  external_private_file "$work/local-store" || exit 1
  IFS= read -r directory <"$work/local-store" || exit 1
  parent=${TARGET_ROOT:?mounted target required}${DIR_VAR_TMP:?target temporary path required}
  case "$directory" in "$parent"/.installer-prefetch.??????) ;; *) exit 1 ;; esac
  case "${directory#"$parent"/}" in */*|*[!A-Za-z0-9._-]*) exit 1 ;; esac
  installer_apt_safe_path "$directory" && external_private_directory "$directory" || exit 1
  awk -v root="$TARGET_ROOT" -v spool="$directory" '
    $2==root {mounted=1}
    $2==spool || index($2,spool "/")==1 {foreign=1}
    END {exit !(mounted && !foreign)}
  ' /proc/mounts || exit 1
  printf '%s\n' "$directory"
)

installer_artifact_directory() (
  if external_artifact_directory; then exit 0; fi
  state=$(installer_runtime_state_dir) || exit 1
  external_prefetch_local_directory "$state/external-prefetch"
)

external_prefetch_create_local() (
  umask 077
  [ "${EXTERNAL_PREFETCH_LOCAL:-true}" = true ] || exit 1
  work=$1
  [ -n "${TARGET_ROOT:-}" ] && [ "$TARGET_ROOT" != / ] &&
    [ -n "${DIR_VAR_TMP:-}" ] || exit 1
  parent=$TARGET_ROOT$DIR_VAR_TMP
  [ -d "$parent" ] && installer_apt_safe_path "$parent" || exit 1
  awk -v target="$TARGET_ROOT" '$2==target {mounted=1} END{exit !mounted}' /proc/mounts || exit 1
  directory=$(mktemp -d "$parent/.installer-prefetch.XXXXXX") || exit 1
  if external_private_directory "$directory" &&
     printf '%s\n' "$directory" >"$work/local-store"; then
    printf '%s\n' "$directory"
  else
    rm -f "$work/local-store"
    rmdir "$directory" || :
    exit 1
  fi
)

external_prefetch_cleanup_local() (
  work=$1
  [ -e "$work/local-store" ] || { [ ! -L "$work/local-store" ]; exit $?; }
  directory=$(external_prefetch_local_directory "$work") || exit 1
  # The exact mktemp-owned root is private and is not a mountpoint. Never
  # recursively clean the parent or any persistent external cache tree.
  rm -rf "$directory" || exit 1
  rm -f "$work/local-store"
)

external_artifact_digest_matches() (
  [ -f "$1" ] && [ ! -L "$1" ] || exit 1
  external_digest_valid "$2" || exit 1
  actual=$(sha256sum <"$1") || exit 1
  [ "${actual%% *}" = "$2" ]
)

# BusyBox ls exposes the logical size; avoid a second full content read.

# Native target installers own their existing digest/format/architecture gate.
# Stage only a bounded candidate; do not hash it here and again in the target.
installer_artifact_stage_candidate() (
  umask 077
  digest=$1; destination=$2; maximum=$3
  external_digest_valid "$digest" || exit 1
  directory=$(installer_artifact_directory) || exit 1
  object=$directory/$digest
  external_private_file "$object" || exit 1
  bytes=$(external_regular_size "$object") || exit 1
  [ "$bytes" -gt 0 ] && [ "$bytes" -le "$maximum" ] || exit 1
  [ ! -e "$destination" ] && [ ! -L "$destination" ] || exit 1
  temp=$(mktemp "${destination}.cache.XXXXXX") || exit 1
  trap 'rm -f "$temp"' 0
  trap 'exit 1' HUP INT TERM
  cp "$object" "$temp" &&
    [ "$(external_regular_size "$temp")" = "$bytes" ] &&
    chmod 0600 "$temp" && mv -f "$temp" "$destination" || exit 1
  # Candidate use is advisory; the owning consumer still authenticates it.
  if source_network_acquisition_allowed; then
    if [ "${directory%/artifacts/objects}" = "$directory" ] ||
       ! external_private_file "${directory%/artifacts/objects}/offline/retained/$digest"; then
      touch -m -c "$object" 2>/dev/null || :
    fi
  fi
)

# Only a privately owned installer archive workspace on the mounted target
# can receive cache bytes. The target-relative path is passed explicitly to
# the native helper, never installed as runtime configuration.
installer_artifact_target_stage_path() (
  stage=$1
  parent=${DIR_VAR_TMP:?canonical target temporary directory required}
  case "$stage" in "$parent"/.installer-artifact-*.??????) ;; *) exit 1 ;; esac
  case "${stage#"$parent"/}" in */*|*[!A-Za-z0-9._-]*) exit 1 ;; esac
  [ -n "${TARGET_ROOT:-}" ] && [ "$TARGET_ROOT" != / ] || exit 1
  path=$TARGET_ROOT$stage
  installer_apt_safe_path "$path" && external_private_directory "$path" || exit 1
  awk -v target="$TARGET_ROOT" -v owned="$path" '
    $2==target {mounted=1}
    $2==owned || index($2,owned "/")==1 {foreign=1}
    END{exit !(mounted && !foreign)}
  ' /proc/mounts || exit 1
  printf '%s\n' "$path"
)

installer_artifact_target_stage_create() (
  umask 077
  label=$1
  case "$label" in ''|*[!a-z0-9-]*) exit 1 ;; esac
  [ "${#label}" -le 24 ] || exit 1
  installer_artifact_directory >/dev/null || exit 1
  [ -n "${TARGET_ROOT:-}" ] && [ "$TARGET_ROOT" != / ] &&
    [ -n "${DIR_VAR_TMP:-}" ] || exit 1
  parent=$TARGET_ROOT$DIR_VAR_TMP
  [ -d "$parent" ] && installer_apt_safe_path "$parent" || exit 1
  awk -v target="$TARGET_ROOT" '$2==target {found=1} END{exit !found}' /proc/mounts || exit 1
  path=$(mktemp -d "$parent/.installer-artifact-$label.XXXXXX") || exit 1
  trap 'if [ -n "$path" ]; then rm -f "$path/.publish" "$path/bridge.py"; rmdir "$path"; fi' 0
  external_private_directory "$path" || exit 1
  # The bridge is trusted repository code, never external artifact data.
  # Finish hooks run after late_command has retired the prepared target tree.
  # In that phase, source_fetch resolves the same authenticated payload cache.
  bridge_member=$(installer_repo_file_value scripts/common/artifact-input.py) || exit 1
  if [ -n "${BOOTSTRAP_PREPARED_SOURCE_ROOT:-}" ]; then
    bridge=$(bootstrap_prepared_member_path "$bridge_member") || exit 1
    cp "$bridge" "$path/bridge.py" && chmod 0600 "$path/bridge.py" || exit 1
  else
    [ -f "$(installer_runtime_dir)/bootstrap/payload.ready" ] || exit 1
    bridge_seed=$(installer_seed_base "") || exit 1
    source_fetch "$bridge_seed" "$bridge_member" "$path/bridge.py" 0600 || exit 1
  fi
  if source_network_acquisition_allowed && external_artifact_directory >/dev/null; then
    : >"$path/.publish" || exit 1
  fi
  printf '%s\n' "${path#"$TARGET_ROOT"}"
  path=
)

installer_artifact_target_prepare() (
  stage=$1; digest=$2; maximum=$3
  external_digest_valid "$digest" || exit 1
  path=$(installer_artifact_target_stage_path "$stage") || exit 1
  installer_external_prefetch_wait "$digest" || :
  installer_artifact_stage_candidate "$digest" "$path/input-$digest" "$maximum"
)

installer_artifact_target_collect() (
  stage=$1; digest=$2; maximum=$3
  external_digest_valid "$digest" || exit 1
  path=$(installer_artifact_target_stage_path "$stage") || exit 1
  external_private_file "$path/.publish" || exit 0
  [ -e "$path/output-$digest" ] || exit 0
  external_private_file "$path/output-$digest" || exit 1
  installer_artifact_publish_verified "$digest" "$path/output-$digest" "$maximum"
)

installer_artifact_target_stage_cleanup() (
  [ -n "$1" ] || exit 0
  path=$(installer_artifact_target_stage_path "$1") || exit 1
  # Only the mktemp-owned private workspace, never its parent.
  rm -rf "$path"
)

installer_artifact_native_cleanup() {
  artifact_status=$1; artifact_stage=$2; helper=$3
  trap - EXIT HUP INT TERM
  case "$artifact_status" in
    76|124|125|129|130|137|143) ;;
    *) if [ -n "$artifact_stage" ]; then
         installer_artifact_target_stage_cleanup "$artifact_stage" ||
           installer_warn 'optional native artifact workspace cleanup failed'
       fi ;;
  esac
  cleanup_target_assets "$artifact_status" "$helper"
}

# Small shell consumers share this optional handoff; the digest is always
# supplied by their validated profile rather than by a cache index.
installer_artifact_restore_wait() (
  installer_external_prefetch_wait "$1" || :
  installer_artifact_restore "$@"
)

# Only the shared copy/publication owner calls this after authenticating the
# actual bytes. Recording a public request is advisory and never changes
# the digest authority or the result of the artifact operation.
external_artifact_record_use() (
  directory=$1; digest=$2; bytes=$3; public_url=${4:-}
  source_network_acquisition_allowed || exit 0
  case "$directory" in
    */artifacts/objects) root=${directory%/artifacts/objects} ;;
    *) exit 0 ;;
  esac
  [ "$(external_cache_mount_root)" = "$root" ] || exit 0
  if [ -n "$public_url" ] && command -v installer_offline_record_cached_artifact >/dev/null 2>&1; then
    if installer_offline_record_cached_artifact "$root" "$public_url" "$digest" "$bytes"; then
      exit 0
    fi
    installer_warn 'optional public artifact receipt unavailable' || :
  fi
  if command -v installer_offline_retain_artifact_digest >/dev/null 2>&1; then
    installer_offline_retain_artifact_digest "$root" "$digest" || :
  fi
)

# Cache misses, corruption, full media and ordinary I/O errors all fall back
# to the existing downloader. Only publish an authenticated staged copy.
installer_artifact_restore() (
  umask 077
  digest=$1; destination=$2; maximum=$3; public_url=${4:-}
  external_digest_valid "$digest" || exit 1
  directory=$(installer_artifact_directory) || exit 1
  object=$directory/$digest
  external_private_file "$object" || exit 1
  bytes=$(external_regular_size "$object") || exit 1
  [ "$bytes" -gt 0 ] && [ "$bytes" -le "$maximum" ] || exit 1
  temp=$(mktemp "${destination}.cache.XXXXXX") || exit 1
  trap 'rm -f "$temp"' 0
  trap 'exit 1' HUP INT TERM
  # Bound the actual copied bytes as well as the pre-read metadata. A
  # growing/truncated record is a miss; never hash an unbounded copy.
  head -c "$((bytes+1))" "$object" >"$temp" &&
    [ "$(external_regular_size "$temp")" = "$bytes" ] &&
    external_artifact_digest_matches "$temp" "$digest" || exit 1
  chmod 0600 "$temp" && mv -f "$temp" "$destination" || exit 1
  # Candidate use is advisory; the owning consumer still authenticates it.
  if source_network_acquisition_allowed; then
    if [ "${directory%/artifacts/objects}" = "$directory" ] ||
       ! external_private_file "${directory%/artifacts/objects}/offline/retained/$digest"; then
      touch -m -c "$object" 2>/dev/null || :
    fi
  fi
  external_artifact_record_use "$directory" "$digest" "$bytes" "$public_url" || :
)

external_cache_space_allows() (
  root=$1; bytes=$2
  percent=${EXTERNAL_CACHE_MAX_USAGE_PERCENT:-85}
  reserve=${EXTERNAL_CACHE_MIN_FREE_GIB:-10}
  case "$percent:$reserve" in *[!0-9:]*|:*|*:) exit 1 ;; esac
  [ "${#percent}" -le 2 ] && [ "$percent" -ge 1 ] && [ "$percent" -le 99 ] || exit 1
  [ "${#reserve}" -le 5 ] || exit 1
  # df is an admission heuristic, not a filesystem quota. Metadata ENOSPC
  # and simultaneous writers remain optional cache failures.
  LC_ALL=C df -Pk "$root" | awk -v bytes="$bytes" -v pct="$percent" -v reserve="$reserve" '
    NR==2 {
      need=int((bytes+1023)/1024)
      if ($2<=0 || $4-need<reserve*1048576 || ($3+need)*100>$2*pct) exit 1
      ok=1
    }
    END {if(!ok) exit 1}
  '
)

# Distinguish actual reclaimable pressure from an impossible reserve or
# unavailable filesystem statistics. Invalid policy must never authorize rm.
external_cache_pressure_needed() (
  root=$1
  percent=${EXTERNAL_CACHE_MAX_USAGE_PERCENT:-85}
  reserve=${EXTERNAL_CACHE_MIN_FREE_GIB:-10}
  case "$percent:$reserve" in *[!0-9:]*|:*|*:) exit 1 ;; esac
  [ "${#percent}" -le 2 ] && [ "$percent" -ge 1 ] && [ "$percent" -le 99 ] || exit 1
  [ "${#reserve}" -le 5 ] || exit 1
  stats=$(LC_ALL=C df -Pk "$root") || exit 1
  printf '%s\n' "$stats" | awk -v pct="$percent" -v reserve="$reserve" '
    NR==2 && $2 ~ /^[0-9]+$/ && $3 ~ /^[0-9]+$/ && $4 ~ /^[0-9]+$/ {
      if ($2 > reserve*1048576 && $2 > 0 &&
          ($4 < reserve*1048576 || $3*100 > $2*pct)) needed=1
    }
    END {exit !needed}
  '
)

# Source was already authenticated by the owning consumer and resides in
# its private staging directory. Concurrent identical publications commute.
installer_artifact_publish_verified() (
  source_network_acquisition_allowed || exit 1
  umask 077
  digest=$1; source=$2; maximum=$3; public_url=${4:-}
  external_digest_valid "$digest" || exit 1
  directory=$(external_artifact_directory) || exit 1
  bytes=$(external_regular_size "$source") || exit 1
  [ "$bytes" -gt 0 ] && [ "$bytes" -le "$maximum" ] || exit 1
  object=$directory/$digest
  [ ! -L "$object" ] && { [ ! -e "$object" ] || external_private_file "$object"; } || exit 1
  # Cache publication is idempotent. Validate an existing immutable object
  # before reserving space or rewriting flash; a corrupt object is repairable.
  if external_private_file "$object" &&
     [ "$(external_regular_size "$object")" = "$bytes" ] &&
     external_artifact_digest_matches "$object" "$digest"; then
    if [ "${directory%/artifacts/objects}" = "$directory" ] ||
       ! external_private_file "${directory%/artifacts/objects}/offline/retained/$digest"; then
      touch -m -c "$object" 2>/dev/null || :
    fi
    external_artifact_record_use "$directory" "$digest" "$bytes" "$public_url" || :
    exit 0
  fi
  external_cache_space_allows "$directory" "$bytes" || exit 1
  temp=$(mktemp "$directory/.partial.XXXXXX") || exit 1
  trap 'rm -f "$temp"' 0
  trap 'exit 1' HUP INT TERM
  cp "$source" "$temp" && chmod 0600 "$temp" || exit 1
  # Authenticate the actual destination bytes, not just the previously
  # verified source. A source change or copy fault must not poison the
  # digest-addressed object or its offline retention receipt.
  [ "$(external_regular_size "$temp")" = "$bytes" ] &&
    external_artifact_digest_matches "$temp" "$digest" || exit 1
  mv -f "$temp" "$object" || exit 1
  external_artifact_record_use "$directory" "$digest" "$bytes" "$public_url" || :
)

# The finite prefetch plan contains only explicitly selected public, pinned
# release data. No mutable URL, secret, target mutation, or apt/dpkg operation
# belongs to the queue. Consumers remain responsible for their trust gates.

external_prefetch_workers() (
  configured=${EXTERNAL_PREFETCH_WORKERS:-auto}
  case "$configured" in auto|1|2|3|4) ;; *) exit 1 ;; esac
  cpus=$(awk '/^processor[[:space:]]*:/ {n++} END {print n+0}' /proc/cpuinfo) || exit 1
  memory=$(awk '/^MemAvailable:/ {print $2; exit}' /proc/meminfo) || exit 1
  case "$cpus:$memory" in *[!0-9:]*|:*|*:) exit 1 ;; esac
  workers=1
  if [ "$cpus" -ge 4 ] && [ "$memory" -ge 2097152 ]; then workers=2; fi
  if [ "$cpus" -ge 8 ] && [ "$memory" -ge 4194304 ]; then workers=3; fi
  if [ "$cpus" -ge 16 ] && [ "$memory" -ge 8388608 ]; then workers=4; fi
  if [ "$configured" != auto ] && [ "$configured" -lt "$workers" ]; then workers=$configured; fi
  printf '%s\n' "$workers"
)

external_prefetch_state() (
  work=$1; digest=$2; value=$3
  external_private_directory "$work" && external_digest_valid "$digest" || exit 1
  case "$value" in queued|running|ready|failed|deferred|unknown) ;; *) exit 1 ;; esac
  temp=$(mktemp "$work/.state.XXXXXX") || exit 1
  trap 'rm -f "$temp"' 0
  printf '%s\n' "$value" >"$temp" && mv -f "$temp" "$work/$digest"
)

external_prefetch_job() (
  umask 077
  work=$1; digest=$2; url=$3; maximum=$4
  external_digest_valid "$digest" || exit 76
  stage=; status=failed; reason=admission; fetch_rc=0
  finish_prefetch_job() {
    rc=$?
    trap - 0
    trap '' HUP INT TERM
    if [ -n "$stage" ] && [ "$status" != unknown ]; then
      # Exact owned directory and bounded set of known downloader output.
      # A cleanup failure is not an ordinary cache miss: retain the
      # workspace and prevent the coordinator from declaring clean teardown.
      if ! rm -rf "$stage"; then
        status=unknown; reason=cleanup; rc=76
      fi
    fi
    if ! external_prefetch_state "$work" "$digest" "$status"; then
      status=unknown; reason=state-publication; rc=76
    fi
    case "$status" in
      failed|unknown)
        # The downloader's private fetch-error path is transient. Persist the
        # trusted artifact identity and fixed failure class without raw URLs,
        # response headers or credentials in the installer syslog.
        message="artifact prefetch result=$status reason=$reason digest=$digest transport_status=$fetch_rc"
        installer_warn "$message" || :
        if command -v logger >/dev/null 2>&1; then
          logger -t preseed-artifact-prefetch "$message" || :
        fi
        ;;
    esac
    [ "$status" != unknown ] || rc=76
    exit "$rc"
  }
  trap finish_prefetch_job 0
  trap 'status=unknown; reason=interrupted; exit 76' HUP INT TERM
  if ! external_prefetch_state "$work" "$digest" running; then
    status=unknown; reason=state-publication; exit 76
  fi
  # Publish running before checking demand. A foreground consumer that sees
  # queued can publish its claim, then recheck running to resolve the race.
  # A deferred job has not acquired data; the normal verified consumer owns
  # acquisition and can still use any cache object that becomes available.
  demand=$work/demand.$digest
  if [ -e "$demand" ] || [ -L "$demand" ]; then
    external_private_directory "$demand" || exit 1
    status=deferred
    exit 0
  fi
  reason=artifact-store-unavailable
  directory=$(installer_artifact_directory) || exit 1
  object=$directory/$digest
  if external_private_file "$object"; then
    # Warm-cache bytes are verified at the consumer, not twice in advance.
    status=ready
    exit 0
  fi
  reason=unsafe-existing-object
  [ ! -e "$object" ] && [ ! -L "$object" ] || exit 1
  reason=capacity
  external_cache_space_allows "$directory" "$maximum" || exit 1
  reason=staging
  stage=$(mktemp -d "$directory/.prefetch.XXXXXX") || exit 1
  # The existing downloader owns HTTPS, retries and the wall deadline. The
  # file-size limit additionally bounds bytes written even without length.
  blocks=$((maximum / 512))
  [ "$blocks" -gt 0 ] || exit 1
  reason=transport
  if (ulimit -f "$blocks" && INSTALLER_FETCH_WALL_TIMEOUT=180 installer_fetch_url "${url%/*}" "${url##*/}" "$stage/data" 0600); then
    :
  else
    fetch_rc=$?
    case "$fetch_rc" in
      76|125|129|130|137|143) status=unknown; exit 76 ;;
      *) exit 1 ;;
    esac
  fi
  reason=size
  size=$(external_regular_size "$stage/data") || exit 1
  [ "$size" -gt 0 ] && [ "$size" -le "$maximum" ] || exit 1
  reason=digest-verification
  external_artifact_digest_matches "$stage/data" "$digest" || exit 1
  reason=publication
  [ ! -L "$object" ] && { [ ! -e "$object" ] || external_private_file "$object"; } || exit 1
  # Same-filesystem rename avoids another full copy of the large archive.
  chmod 0600 "$stage/data" && mv -f "$stage/data" "$object" || exit 1
  status=ready
)

# Share the native lifecycle's existing private state, rather than maintaining
# a second phase flag that can be left stale by an interrupted package owner.
# APT setup through pkgsel completion has exclusive new-transfer admission:
# network and storage bandwidth belong to the native transaction. Already
# running downloads may finish their bounded operation; never stop a child
# mid-publication or make the native component wait for speculative work.
# Base installation can overlap one lane on a host admitted for >=2 lanes.
# The cache workspaces are owned by serial native archive/metadata checkpoints;
# retained workspaces also prevent speculative work after uncertain cleanup.
external_prefetch_lane_admission() {
  if [ -e "$1/stop" ] || [ -L "$1/stop" ]; then return 2; fi
  if [ -e "$2/first-failure" ] || [ -L "$2/first-failure" ]; then
    (umask 077; : >"$1/stop") || return 76
    return 2
  fi
  if [ -d "$2/hook-component-apt-setup-udeb.postinst.running" ] ||
     [ -d "$2/hook-component-pkgsel.postinst.running" ] ||
     [ -d "$2/hook-component-grub-installer.postinst.running" ] ||
     { [ -f "$2/hook-component-apt-setup-udeb.postinst.done" ] &&
       [ ! -f "$2/hook-component-grub-installer.postinst.done" ]; }; then
    return 1
  fi
  for prefetch_foreground in "$2"/.apt-cache.* "$2"/.bootstrap-cache.* "$2"/.offline-apt.*; do
    if [ -e "$prefetch_foreground" ] || [ -L "$prefetch_foreground" ]; then return 1; fi
  done
  if [ -d "$2/hook-component-bootstrap-base.postinst.running" ] &&
     { [ "$3" -ne 1 ] || [ "$4" -lt 2 ]; }; then
    return 1
  fi
  return 0
}

# Poll only when admission is closed, using inexpensive shell metadata tests.
# Stop and terminal failure remain observable even with every lane parked.
external_prefetch_wait_admission() {
  while :; do
    if external_prefetch_lane_admission "$@"; then
      return 0
    else
      prefetch_admission_status=$?
    fi
    case "$prefetch_admission_status" in
      1) sleep 2 || return 76 ;;
      2) return 2 ;;
      *) return 76 ;;
    esac
  done
}

# Workers claim the next unclaimed item in plan order, not a fixed batch.
# Atomic private mkdir claims prevent duplicate transfer ownership. Only
# parked lanes poll; no global barrier or non-portable wait -n is required.
external_prefetch_lane() (
  umask 077
  work=$1; state=$2; lane_id=$3; lane_count=$4
  lane_exit() {
    rc=$?
    trap - 0
    if [ "$rc" -ne 0 ]; then
      : >"$work/stop" || :
      exit 76
    fi
    exit 0
  }
  trap lane_exit 0
  trap 'exit 76' HUP INT TERM
  while IFS='|' read -r digest url maximum; do
    [ ! -e "$work/stop" ] || exit 0
    claim=$work/claim.$digest
    # Skip a completed/claimed record before parking on the foreground gate.
    if [ -d "$claim" ] && [ ! -L "$claim" ]; then continue; fi
    if external_prefetch_wait_admission "$work" "$state" "$lane_id" "$lane_count"; then :; else
      admission_status=$?
      [ "$admission_status" -eq 2 ] && exit 0
      exit 76
    fi
    if mkdir -m 0700 "$claim" 2>/dev/null; then
      # Recheck after the atomic claim: a foreground phase or stop request
      # may have arrived between the first admission and claiming the job.
      if external_prefetch_wait_admission "$work" "$state" "$lane_id" "$lane_count"; then :; else
        admission_status=$?
        [ "$admission_status" -eq 2 ] || exit 76
        external_prefetch_state "$work" "$digest" failed || exit 76
        exit 0
      fi
      if external_prefetch_job "$work" "$digest" "$url" "$maximum" </dev/null; then
        :
      else
        child_rc=$?
        case "$child_rc" in
          1) ;; # ordinary optional acquisition miss
          *) exit 76 ;;
        esac
      fi
    elif [ -d "$claim" ] && [ ! -L "$claim" ]; then
      continue
    else
      exit 76
    fi
  done <"$work/plan"
)

# The group has at most the hardware-selected worker count. Reap every lane
# before writing the done receipt. If ownership is uncertain, retain the
# existing failure contract so finalization cannot unmount active storage.
external_prefetch_coordinator() (
  work=$1; workers=$2; state=$3
  pids=; outcome=0
  coordinator_exit() {
    rc=$?
    trap - 0
    trap '' HUP INT TERM
    if [ -n "$pids" ]; then
      rc=76
      for pid in $pids; do installer_stop_tree "$pid" || :; wait "$pid" || :; done
    fi
    [ "$outcome" -eq 0 ] || rc=76
    temp=$(mktemp "$work/.done.XXXXXX") || exit 76
    printf '%s\n' "$rc" >"$temp" && mv "$temp" "$work/done" || exit 76
    exit "$rc"
  }
  trap coordinator_exit 0
  trap 'outcome=76; exit 76' HUP INT TERM
  case "$workers" in 1|2|3|4) ;; *) exit 76 ;; esac
  count=$(wc -l <"$work/plan") || exit 76
  [ "$count" -gt 0 ] && [ "$count" -le 48 ] || exit 76
  if [ "$count" -lt "$workers" ]; then workers=$count; fi
  lane=1
  while [ "$lane" -le "$workers" ]; do
    external_prefetch_lane "$work" "$state" "$lane" "$workers" </dev/null &
    pids="${pids:+$pids }$!"
    lane=$((lane + 1))
  done
  while [ -n "$pids" ]; do
    pid=${pids%% *}
    if wait "$pid"; then :; else outcome=76; fi
    if [ "$pids" = "$pid" ]; then pids=; else pids=${pids#* }; fi
  done
  # The stop flag prevents any further acquisitions. Mark unclaimed queued
  # jobs only after all claim owners are gone; never overwrite their results.
  while IFS='|' read -r digest url maximum; do
    if ! external_private_file "$work/$digest"; then
      outcome=76
      continue
    fi
    case "$(cat "$work/$digest")" in
      queued)
        if [ -e "$work/stop" ]; then
          external_prefetch_state "$work" "$digest" failed || outcome=76
        else
          outcome=76
        fi
        ;;
      ready|failed|deferred) ;;
      *) outcome=76 ;;
    esac
  done <"$work/plan"
  exit "$outcome"
)
# Single release selector shared by the desktop installer, prefetch and
# strict offline inventory. Cache metadata never chooses the artifact.
installer_hev_source_select() {
  case "$1" in
    tproxy)
      hev_source_build=${HEV_TPROXY_SOURCE_BUILD:-}
      hev_version=${HEV_TPROXY_VERSION:-}
      hev_binary_url=${HEV_TPROXY_URL:-}
      hev_binary_digest=${HEV_TPROXY_SHA256:-}
      hev_source_url=${HEV_TPROXY_SOURCE_URL:-}
      hev_source_digest=${HEV_TPROXY_SOURCE_SHA256:-}
      ;;
    tunnel)
      hev_source_build=${HEV_TUNNEL_SOURCE_BUILD:-}
      hev_version=${HEV_TUNNEL_VERSION:-}
      hev_binary_url=${HEV_TUNNEL_URL:-}
      hev_binary_digest=${HEV_TUNNEL_SHA256:-}
      hev_source_url=${HEV_TUNNEL_SOURCE_URL:-}
      hev_source_digest=${HEV_TUNNEL_SOURCE_SHA256:-}
      ;;
    server)
      hev_source_build=${HEV_SERVER_SOURCE_BUILD:-}
      hev_version=${HEV_SERVER_VERSION:-}
      hev_binary_url=${HEV_SERVER_URL:-}
      hev_binary_digest=${HEV_SERVER_SHA256:-}
      hev_source_url=${HEV_SERVER_SOURCE_URL:-}
      hev_source_digest=${HEV_SERVER_SOURCE_SHA256:-}
      ;;
    *) return 1 ;;
  esac
  case "$hev_source_build" in
    0) hev_url=$hev_binary_url; hev_digest=$hev_binary_digest ;;
    1) hev_url=$hev_source_url; hev_digest=$hev_source_digest ;;
    *) return 1 ;;
  esac
  [ "${#hev_version}" -le 24 ] &&
    printf '%s\n' "$hev_version" | LC_ALL=C grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' &&
    external_digest_valid "$hev_digest" || return 1
  case "$hev_url" in
    https://*/*) ;;
    *) return 1 ;;
  esac
  case "$hev_url" in
    *..*|*[!A-Za-z0-9._:/+-]*) return 1 ;;
  esac
  hev_name="hev-socks5-$1"
  case "$hev_source_build" in
    0)
      [ "$hev_url" = "https://github.com/heiher/$hev_name/releases/download/$hev_version/$hev_name-linux-x86_64" ] || return 1
      ;;
    1)
      [ "$hev_url" = "https://github.com/heiher/$hev_name/releases/download/$hev_version/$hev_name-$hev_version.tar.xz" ] || return 1
      ;;
  esac
  hev_archive_max=16777216
  hev_extracted_max=67108864
}

external_prefetch_add() (
  work=$1; digest=$2; url=$3; maximum=$4
  external_digest_valid "$digest" || exit 1
  # The data source must be a public HTTPS path with no credential/userinfo,
  # query parameters, fragments or shell/control syntax.
  case "$url" in https://*/*) ;; *) exit 1 ;; esac
  case "$url" in *[!A-Za-z0-9._:/+-]*) exit 1 ;; esac
  case "$maximum" in ''|*[!0-9]*) exit 1 ;; esac
  [ "$maximum" -ge 512 ] && [ "$maximum" -le 2147483648 ] || exit 1
  [ ! -e "$work/$digest" ] || exit 0
  [ "$(wc -l <"$work/plan")" -lt 48 ] || exit 1
  external_prefetch_state "$work" "$digest" queued || exit 1
  if ! printf '%s|%s|%s\n' "$digest" "$url" "$maximum" >>"$work/plan"; then
    rm -f "$work/$digest"
    exit 1
  fi
)

# Reserve only the largest possible simultaneous missing transfers, not the
# largest plan member multiplied by the worker count. Already-cached members
# need no download space. A low-space result reduces concurrency rather than
# disabling smaller jobs: the per-job admission check is still authoritative.
external_prefetch_admit_workers() (
  directory=$1; work=$2; workers=$3
  case "$workers" in 1|2|3|4) ;; *) exit 1 ;; esac
  : >"$work/cold-sizes" && : >"$work/cold-plan" || exit 1
  while IFS='|' read -r digest url maximum; do
    external_digest_valid "$digest" || exit 1
    case "$maximum" in ''|*[!0-9]*) exit 1 ;; esac
    [ "$maximum" -ge 512 ] && [ "$maximum" -le 2147483648 ] || exit 1
    if external_private_file "$directory/$digest"; then
      # This is only an availability hint, never a signature decision.
      # Consumers still verify their own staged copies. Do not make them
      # wait behind unrelated downloads for bytes already present.
      external_prefetch_state "$work" "$digest" ready || exit 1
      continue
    fi
    printf '%s|%s|%s\n' "$digest" "$url" "$maximum" >>"$work/cold-plan" &&
      printf '%s\n' "$maximum" >>"$work/cold-sizes" || exit 1
  done <"$work/plan"
  # Publish before the coordinator exists; it sees only missing objects.
  mv -f "$work/cold-plan" "$work/plan" || exit 1
  if [ ! -s "$work/cold-sizes" ]; then
    printf '0\n'
    exit 0
  fi
  # The plan is bounded to 48 jobs. Compute the descending top four once,
  # using decimal arithmetic for sums above the 32-bit shell integer range.
  LC_ALL=C sort -nr "$work/cold-sizes" >"$work/cold-sorted" || exit 1
  count=$(wc -l <"$work/cold-sorted") || exit 1
  [ "$workers" -le "$count" ] || workers=$count
  while [ "$workers" -gt 1 ]; do
    budget=$(LC_ALL=C awk -v n="$workers" 'NR<=n {sum+=$1} END{printf "%.0f\n",sum}' "$work/cold-sorted") || exit 1
    if external_cache_space_allows "$directory" "$budget"; then
      break
    fi
    workers=$((workers-1))
  done
  # Even when the largest single job will not fit, smaller jobs may. Each
  # worker checks its own maximum before writing; no space check is bypassed.
  printf '%s\n' "$workers"
)

installer_external_prefetch_start() (
  umask 077
  [ "${EXTERNAL_CACHE_PREFETCH:-true}" = true ] || exit 0
  source_network_acquisition_allowed || exit 0
  phase=${1:-target}
  case "$phase" in early|target) ;; *) exit 1 ;; esac
  directory=$(external_artifact_directory) || directory=
  # Never allocate an initrd/RAM spool or access the target before partman.
  [ "$phase" != early ] || [ -n "$directory" ] || exit 0
  state=$(installer_runtime_state_dir) || exit 1
  external_private_directory "$state" || exit 1
  work=$state/external-prefetch
  if [ -e "$work" ] || [ -L "$work" ]; then
    # The same install owns both calls. A live early coordinator (or its
    # completion receipt) must not be restarted or have its plan overwritten.
    external_private_directory "$work" && external_private_file "$work/owner" &&
      [ "$(cat "$work/owner")" = "early-external-v1 ${INSTALLER_RELEASE_ID:-}" ] &&
      [ -n "$directory" ] || exit 1
    exit 0
  fi
  if [ "$phase" = early ]; then
    plan=$(installer_class_plan_path) || exit 1
    external_private_file "$plan" && external_private_file "$plan.ready" &&
      [ "$(installer_plan_value release)" = "${INSTALLER_RELEASE_ID:-}" ] || exit 0
  fi
  workers=$(external_prefetch_workers) || exit 1
  mkdir -m 0700 "$work" || exit 1
  launched=false
  trap 'if [ "$launched" = false ]; then external_prefetch_cleanup_local "$work" && rm -rf "$work"; fi' 0
  : >"$work/plan" || exit 1
  # Add only consumers already wired to verified local acquisition. Each
  # selected role's native validation still runs at the consuming stage.
  if installer_desktop_class_selected; then
    external_prefetch_add "$work" "${LABWC_DESKTOP_THEMES_SHA256:-}" "${LABWC_DESKTOP_THEMES_URL:-}" 2147483648 || :
    external_prefetch_add "$work" "${LABWC_WALLPAPERS_SHA256:-}" "${LABWC_WALLPAPERS_URL:-}" 2147483648 || :
    external_prefetch_add "$work" "${LABWC_FONT_FIRACODE_SHA256:-}" "${LABWC_FONT_FIRACODE_URL:-}" 536870912 || :
    external_prefetch_add "$work" "${LABWC_FONT_SYMBOLS_SHA256:-}" "${LABWC_FONT_SYMBOLS_URL:-}" 536870912 || :
    external_prefetch_add "$work" "${LABWC_FONT_PROFONT_SHA256:-}" "${LABWC_FONT_PROFONT_URL:-}" 536870912 || :
    external_prefetch_add "$work" "${LABWC_FONT_APTOS_SHA256:-}" "${LABWC_FONT_APTOS_URL:-}" 536870912 || :
    external_prefetch_add "$work" "${LABWC_FONT_MICROSOFT_SHA256:-}" "${LABWC_FONT_MICROSOFT_URL:-}" 536870912 || :
    external_prefetch_add "$work" "${LABWC_7ZIP_ZSTD_AMD64_SHA256:-}" "${LABWC_7ZIP_ZSTD_AMD64_URL:-}" 134217728 || :
    # Prepare both Schema-2 engines in the content-addressed cache.
    for hev_role in tproxy tunnel server; do
      if installer_hev_source_select "$hev_role"; then
        external_prefetch_add "$work" "$hev_digest" "$hev_url" "$hev_archive_max" || :
      fi
    done
    external_prefetch_add "$work" "${LABWC_SATTY_SHA256:-}" "${LABWC_SATTY_URL:-}" 536870912 || :
    external_prefetch_add "$work" "${LABWC_XWAYLAND_SHA256:-}" "${LABWC_XWAYLAND_URL:-}" 536870912 || :
    external_prefetch_add "$work" "${LABWC_XWAYLAND_COMMON_SHA256:-}" "${LABWC_XWAYLAND_COMMON_URL:-}" 536870912 || :
    external_prefetch_add "$work" "${LABWC_XWAYLAND_XCB_CURSOR_SHA256:-}" "${LABWC_XWAYLAND_XCB_CURSOR_URL:-}" 536870912 || :
    external_prefetch_add "$work" "${LABWC_XWAYLAND_XKBCOMP_SHA256:-}" "${LABWC_XWAYLAND_XKBCOMP_URL:-}" 536870912 || :
    external_prefetch_add "$work" "${SOFTWARE_OBSIDIAN_SHA256:-}" "${SOFTWARE_OBSIDIAN_URL:-}" 1073741824 || :
    external_prefetch_add "$work" "${SOFTWARE_SLEEK_SHA256:-}" "${SOFTWARE_SLEEK_URL:-}" 1073741824 || :
    if [ "${HARDWARE_CPU_SCHEDULER_SCX_ENABLE:-false}" = true ]; then
      external_prefetch_add "$work" "${HARDWARE_CPU_SCHEDULER_SCX_PACKAGE_SHA256:-}" "${HARDWARE_CPU_SCHEDULER_SCX_PACKAGE_URL:-}" 1073741824 || :
      external_prefetch_add "$work" "${HARDWARE_CPU_SCHEDULER_SCX_LOADER_PACKAGE_SHA256:-}" "${HARDWARE_CPU_SCHEDULER_SCX_LOADER_PACKAGE_URL:-}" 1073741824 || :
    fi
    if installer_class_selected role/desktop/full; then
      external_prefetch_add "$work" "${SOFTWARE_QOREDB_SHA256:-}" "${SOFTWARE_QOREDB_URL:-}" 1073741824 || :
      external_prefetch_add "$work" "${SOFTWARE_TOR_BROWSER_SHA256:-}" "${SOFTWARE_TOR_BROWSER_URL:-}" 1073741824 || :
    fi
    # Moving vendor URLs remain network-only unless the operator supplies a
    # trusted install-time digest. No cache index may establish that digest.
    external_prefetch_add "$work" "${SOFTWARE_BITWARDEN_INSTALL_SHA256:-}" "${SOFTWARE_BITWARDEN_URL:-}" 1073741824 || :
    if installer_class_selected_any role/desktop/medium role/desktop/full; then
      external_prefetch_add "$work" "${SOFTWARE_FILEN_DESKTOP_INSTALL_SHA256:-}" "${SOFTWARE_FILEN_DESKTOP_URL:-}" 1073741824 || :
    fi
    if installer_class_selected role/desktop/full; then
      external_prefetch_add "$work" "${SOFTWARE_POSTMAN_INSTALL_SHA256:-}" "${SOFTWARE_POSTMAN_URL:-}" 1073741824 || :
    fi
    external_prefetch_add "$work" "${SOFTWARE_TOMAT_SHA256:-}" "${SOFTWARE_TOMAT_URL:-}" 1073741824 || :
    if installer_tools_class_selected; then
      external_prefetch_add "$work" "${ANDROID_PLATFORM_TOOLS_SHA256:-}" "${ANDROID_PLATFORM_TOOLS_URL:-}" "${ANDROID_PLATFORM_TOOLS_MAXIMUM_ARCHIVE_BYTES:-}" || :
      external_prefetch_add "$work" "${SCRCPY_SHA256:-}" "${SCRCPY_URL:-}" "${SCRCPY_MAXIMUM_ARCHIVE_BYTES:-}" || :
      external_prefetch_add "$work" "${SAMLOADER_SHA256:-}" "${SAMLOADER_URL:-}" 134217728 || :
      external_prefetch_add "$work" "${DIGITAL_ASSETS_PDFCPU_SHA256:-}" "${DIGITAL_ASSETS_PDFCPU_URL:-}" 536870912 || :
      external_prefetch_add "$work" "${DIGITAL_ASSETS_TYPST_SHA256:-}" "${DIGITAL_ASSETS_TYPST_URL:-}" 536870912 || :
    fi
    if [ "${EXTERNAL_CACHE_PYTHON:-true}" = true ]; then
      external_prefetch_add "$work" "${LABWC_WAYPAPER_SHA256:-}" "${LABWC_WAYPAPER_URL:-}" 67108864 || :
    fi
    if [ -n "${LABWC_SATTY_GLIBC_SNAPSHOT_BASE_URL:-}" ] &&
       [ -n "${LABWC_SATTY_GLIBC_VERSION:-}" ] &&
       [ -n "${LABWC_SATTY_GLIBC_ARCHITECTURE:-}" ]; then
      external_prefetch_add "$work" "${LABWC_SATTY_GLIBC_LIBC6_SHA256:-}" \
        "$LABWC_SATTY_GLIBC_SNAPSHOT_BASE_URL/libc6_${LABWC_SATTY_GLIBC_VERSION}_${LABWC_SATTY_GLIBC_ARCHITECTURE}.deb" 134217728 || :
      external_prefetch_add "$work" "${LABWC_SATTY_GLIBC_GCONV_SHA256:-}" \
        "$LABWC_SATTY_GLIBC_SNAPSHOT_BASE_URL/libc-gconv-modules-extra_${LABWC_SATTY_GLIBC_VERSION}_${LABWC_SATTY_GLIBC_ARCHITECTURE}.deb" 134217728 || :
    fi
  fi
  if [ "${FILEN_CLI_PRIV_ENABLE:-false}" = true ] || [ "${FILEN_CLI_OFFSEC_ENABLE:-false}" = true ]; then
    external_prefetch_add "$work" "${FILEN_CLI_SHA256:-}" "${FILEN_CLI_URL:-}" 536870912 || :
  fi
  if installer_tools_class_selected; then
    external_prefetch_add "$work" "${SNANDER_ARCHIVE_SHA256:-}" "${SNANDER_SOURCE_URL:-}" 33554432 || :
  fi
  if [ "$(installer_plan_value codex_enable 2>/dev/null || :)" = true ]; then
    external_prefetch_add "$work" "${DEVOPS_CODEX_SHA256:-}" "${DEVOPS_CODEX_URL:-}" 1073741824 || :
  fi
  # AI release objects share the ordinary content-addressed store. Keep
  # credential-bearing model acquisitions with their existing owner, and
  # leave models above the prefetch size limit to the streaming downloader.
  if [ "$(installer_plan_value whisper_enable 2>/dev/null || :)" = true ]; then
    external_prefetch_add "$work" "${WHISPER_RELEASE_SHA256:-}" "${WHISPER_RELEASE_URL:-}" 536870912 || :
    if [ -z "${WHISPER_HF_TOKEN:-}" ]; then
      external_prefetch_add "$work" "${WHISPER_MODEL_SHA256:-}" "${WHISPER_DOWNLOAD_URL:-}" 2147483648 || :
    fi
  fi
  if [ "$(installer_plan_value llama_enable 2>/dev/null || :)" = true ]; then
    external_prefetch_add "$work" "${LLAMA_RELEASE_SHA256:-}" "${LLAMA_RELEASE_URL:-}" 1073741824 || :
  fi
  [ -s "$work/plan" ] || exit 0
  if [ -z "$directory" ]; then
    directory=$(external_prefetch_create_local "$work") || exit 0
  fi
  planned=$(wc -l <"$work/plan") || exit 1
  workers=$(external_prefetch_admit_workers "$directory" "$work" "$workers") || exit 1
  cold_jobs=$(wc -l <"$work/plan") || exit 1
  # Local candidates have not yet passed consumer verification; these
  # counts deliberately do not claim that every candidate is a cache hit.
  installer_info "artifact prefetch plan: phase=$phase local_candidates=$((planned-cold_jobs)) download_jobs=$cold_jobs workers=$workers" || :
  # A fully warm persistent cache needs neither a coordinator nor a spool.
  [ "$workers" -gt 0 ] || exit 0
  if [ "$phase" = early ]; then
    printf 'early-external-v1 %s\n' "$INSTALLER_RELEASE_ID" >"$work/owner" || exit 1
  fi
  # Detach from the live cdebconf frontend and failure-guard state before
  # backgrounding: FD 8 holds the saved frontend reply stream from lifecycle
  # initialization and must never remain open in a background worker tree.
  (
    unset DEBIAN_HAS_FRONTEND DEBCONF_REDIR DEBCONF_USE_CDEBCONF DEBCONF_OLD_FD_BASE \
      INSTALLER_DEBCONF_STDIN_SAVED INSTALLER_FAILURE_GUARD_PID INSTALLER_FAILURE_GUARD_PHASE
    external_prefetch_coordinator "$work" "$workers" "$state"
  ) </dev/null >"$work/log" 2>&1 3>&- 4>&- 5>&- 6>&- 7<&- 8<&- 9>&- &
  launched=true
  installer_info "started bounded artifact prefetch workers=$workers jobs=$cold_jobs policy=native-package-priority" || :
)

# Only an already-running acquisition justifies a bounded wait. An unstarted
# job (including one parked for a native package phase) yields to its consumer.
# The consumer always verifies staged bytes or uses its ordinary downloader.
installer_external_prefetch_wait() (
  umask 077
  digest=$1
  external_digest_valid "$digest" || exit 1
  work=$(installer_runtime_state_dir)/external-prefetch
  external_private_directory "$work" || exit 0
  external_private_file "$work/$digest" || exit 0
  if [ "$(cat "$work/$digest")" = queued ]; then
    demand=$work/demand.$digest
    if ! mkdir -m 0700 "$demand" 2>/dev/null; then
      external_private_directory "$demand" || exit 1
    fi
    # The worker publishes running before testing demand. If it has already
    # passed that check, wait for that transfer rather than knowingly compete.
  fi
  remaining=30
  while [ "$remaining" -gt 0 ]; do
    external_private_file "$work/$digest" || exit 0
    case "$(cat "$work/$digest")" in
      running) sleep 1; remaining=$((remaining - 1)) ;;
      *) exit 0 ;;
    esac
  done
)

external_prefetch_finish_receipt() (
  work=$1
  external_private_file "$work/done" || exit 76
  [ "$(cat "$work/done")" = 0 ] || {
    installer_error 'external prefetch ended without proven worker cleanup; retaining owned storage'
    exit 76
  }
  external_prefetch_cleanup_local "$work"
)

installer_external_prefetch_finish() (
  work=$(installer_runtime_state_dir)/external-prefetch
  [ -e "$work" ] || { [ ! -L "$work" ]; exit $?; }
  external_private_directory "$work" || exit 1
  # Stop launching unused work. Only the currently active transfers can remain.
  # A nonresponsive worker is an unknown cleanup outcome, not permission to
  # forcibly unmount the external volume.
  if external_private_file "$work/done"; then
    external_prefetch_finish_receipt "$work"
    exit $?
  fi
  (umask 077; : >"$work/stop") || exit 1
  for tick in $(seq 1 210); do
    if external_private_file "$work/done"; then
      external_prefetch_finish_receipt "$work"
      exit $?
    fi
    sleep 1
  done
  installer_error 'external prefetch completion is unknown; retaining owned mount'
  exit 76
)


# Cache garbage collection is serial: early pressure maintenance runs before
# any acquisition worker, final maintenance after prefetch has been reaped
# and all foreground APT/artifact captures have completed. The mount receipt
# remains the same installation's ownership boundary throughout.
external_cache_prune_dir() (
  root=$1; directory=$2; kind=$3; age=$4; mode=$5
  external_private_directory "$directory" || exit 1
  case "$directory" in
    "$root/apt/objects"|"$root/artifacts/objects"|"$root/artifacts/compiled"|"$root/artifacts/repacked") [ "$kind" = object ] || exit 1 ;;
    "$root/apt/index"|"$root/bootstrap/forky"|"$root/bootstrap/trixie") [ "$kind" = hint ] || exit 1 ;;
    "$root/artifacts/index") [ "$kind" = artifact-hint ] || exit 1 ;;
    *) exit 1 ;;
  esac
  case "$age" in ''|*[!0-9]*) exit 1 ;; esac
  case "$mode" in expiry|pressure) ;; *) exit 1 ;; esac
  work=$(mktemp "$(installer_runtime_state_dir)/.cache-prune.XXXXXX") || exit 1
  trap 'rm -f "$work"' 0
  trap 'exit 1' HUP INT TERM
  # Enumerate only direct, old, regular files. Limit each pass; never recurse
  # through media directories or remove hidden/unknown recovery workspaces.
  find "$directory" -maxdepth 1 -type f -mtime "+$age" -print |
    head -n 4096 >"$work" || exit 1
  removed=0; retained=
  case "$directory" in
    "$root/artifacts/objects") retained=$root/offline/retained ;;
    "$root/apt/objects") retained=$root/offline/apt-retained ;;
  esac
  if [ -n "$retained" ]; then
    if ! external_private_directory "$root/offline" || ! external_private_directory "$retained"; then
      retained=
    fi
  fi
  while IFS= read -r candidate; do
    case "$candidate" in "$directory"/*) ;; *) continue ;; esac
    name=${candidate#"$directory"/}
    case "$name" in ''|*/*) continue ;; esac
    case "$kind" in
      object) external_digest_valid "$name" || continue ;;
      hint) external_apt_name_valid "$name" || continue ;;
      artifact-hint) external_artifact_hint_key_valid "$name" || continue ;;
    esac
    external_private_file "$candidate" || continue
    # Offline receipts pin CAS bytes independently of ordinary age.
    if [ -n "$retained" ] && external_private_file "$retained/$name"; then
      continue
    fi
    # Recheck age on the exact validated name. A newline in an unrelated
    # filename cannot make a newer object eligible for deletion.
    [ "$(find "$candidate" -maxdepth 0 -type f -mtime "+$age" -print)" = "$candidate" ] || continue
    rm -f "$candidate" || continue
    removed=$((removed+1))
    if [ "$mode" = pressure ]; then
      external_cache_pressure_needed "$root" || break
    fi
  done <"$work"
  installer_info "external cache maintenance kind=$kind mode=$mode removed=$removed" || :
)

installer_external_cache_maintain() (
  mode=$1
  case "$mode" in early|finish) ;; *) exit 1 ;; esac
  # Strict replay is deliberately read-only, including its final checkpoint.
  source_network_acquisition_allowed || exit 0
  # Resolve the policy before touching the removable filesystem. The master
  # switch dominates every subordinate setting, including low-space eviction.
  case "${EXTERNAL_CACHE_RETENTION:-true}" in
    false) exit 0 ;;
    true) ;;
    *) exit 1 ;;
  esac
  requested=$(source_installation_mode_requested) || exit 1
  case "$requested" in
    online)
      enabled=${EXTERNAL_CACHE_RETENTION_ONLINE:-true}
      days=${EXTERNAL_CACHE_RETENTION_ONLINE_DAYS:-${EXTERNAL_CACHE_RETENTION_DAYS:-90}} ;;
    prefer-offline)
      enabled=${EXTERNAL_CACHE_RETENTION_PREFER_OFFLINE:-false}
      days=${EXTERNAL_CACHE_RETENTION_PREFER_OFFLINE_DAYS:-${EXTERNAL_CACHE_RETENTION_DAYS:-90}} ;;
    offline)
      enabled=${EXTERNAL_CACHE_RETENTION_OFFLINE:-false}
      days=${EXTERNAL_CACHE_RETENTION_OFFLINE_DAYS:-${EXTERNAL_CACHE_RETENTION_DAYS:-90}} ;;
    *) exit 1 ;;
  esac
  case "$enabled" in false) exit 0 ;; true) ;; *) exit 1 ;; esac
  pressure=${EXTERNAL_CACHE_RETENTION_PRESSURE:-true}
  case "$pressure" in true|false) ;; *) exit 1 ;; esac
  root=$(external_cache_mount_root) || exit 0
  case "$days" in ''|*[!0-9]*) exit 1 ;; esac
  [ "${#days}" -le 4 ] && [ "$days" -le 3650 ] || exit 1
  command -v find >/dev/null 2>&1 || exit 1
  # Expiry is independent of the free-space target. No secrets volume is
  # ever passed to this function.
  if [ "$mode" = finish ] && [ "$days" -gt 0 ]; then
    for parent in apt artifacts; do
      external_private_directory "$root/$parent" || exit 1
      external_cache_prune_dir "$root" "$root/$parent/objects" object "$days" expiry || exit 1
    done
    if [ -d "$root/artifacts/compiled" ] && [ ! -L "$root/artifacts/compiled" ]; then
      external_cache_prune_dir "$root" "$root/artifacts/compiled" object "$days" expiry || exit 1
    fi
    if [ -d "$root/artifacts/repacked" ] && [ ! -L "$root/artifacts/repacked" ]; then
      external_cache_prune_dir "$root" "$root/artifacts/repacked" object "$days" expiry || exit 1
    fi
    if command -v deployment_personal_prune >/dev/null 2>&1; then
      deployment_personal_prune "$root" "$days" expiry || exit "$?"
    fi
    if command -v deployment_image_prune >/dev/null 2>&1; then
      deployment_image_prune "$root" "$days" expiry || exit "$?"
    fi
    if command -v deployment_base_prune >/dev/null 2>&1; then
      deployment_base_prune "$root" "$days" expiry || exit "$?"
    fi
    external_cache_prune_dir "$root" "$root/apt/index" hint "$days" expiry || exit 1
    external_cache_prune_dir "$root" "$root/artifacts/index" artifact-hint "$days" expiry || exit 1
    external_private_directory "$root/bootstrap" || exit 1
    for suite in forky trixie; do
      if [ -e "$root/bootstrap/$suite" ] || [ -L "$root/bootstrap/$suite" ]; then
        external_cache_prune_dir "$root" "$root/bootstrap/$suite" hint "$days" expiry || exit 1
      fi
    done
  fi
  [ "$pressure" = true ] || exit 0
  external_cache_space_allows "$root" 0 && exit 0
  external_cache_pressure_needed "$root" || exit 0
  # Prefer reclaiming old, unreferenced deployment generations rather than
  # the package/artifact CAS needed for ordinary installation fallback.
  if command -v deployment_personal_prune >/dev/null 2>&1; then
    deployment_personal_prune "$root" 0 pressure || exit "$?"
    external_cache_space_allows "$root" 0 && exit 0
  fi
  if command -v deployment_image_prune >/dev/null 2>&1; then
    deployment_image_prune "$root" 0 pressure || exit "$?"
    external_cache_space_allows "$root" 0 && exit 0
  fi
  if command -v deployment_base_prune >/dev/null 2>&1; then
    deployment_base_prune "$root" 0 pressure || exit "$?"
    external_cache_space_allows "$root" 0 && exit 0
  fi
  # Space pressure can reclaim older objects, but never objects used within
  # the preceding day. Keep hints as discovery-only records until expiry.
  for parent in apt artifacts; do
    external_private_directory "$root/$parent" || exit 1
    external_cache_prune_dir "$root" "$root/$parent/objects" object 0 pressure || exit 1
    external_cache_space_allows "$root" 0 && exit 0
  done
  if [ -d "$root/artifacts/compiled" ] && [ ! -L "$root/artifacts/compiled" ]; then
    external_cache_prune_dir "$root" "$root/artifacts/compiled" object 0 pressure || exit 1
    external_cache_space_allows "$root" 0 && exit 0
  fi
  if [ -d "$root/artifacts/repacked" ] && [ ! -L "$root/artifacts/repacked" ]; then
    external_cache_prune_dir "$root" "$root/artifacts/repacked" object 0 pressure || exit 1
    external_cache_space_allows "$root" 0 && exit 0
  fi
  installer_warn 'external cache remains above the free-space target; new writes may be skipped' || :
)


# The first profile-aware early phase is the only publisher of the cold
# authenticated bootstrap pair. It never trusts a candidate's own digest.
installer_external_payload_publish() (
  runtime=${INSTALLER_RUNTIME_DIR:-/tmp/install-runtime}
  candidate=$runtime/bootstrap/payload-candidate
  [ -e "$candidate" ] || { [ ! -L "$candidate" ]; exit $?; }
  external_private_directory "$candidate" || exit 1
  for leaf in pins payload.tar.gz payload.manifest; do
    external_private_file "$candidate/$leaf" || exit 1
  done
  IFS=' ' read -r archive manifest extra <"$candidate/pins" || exit 1
  [ -z "$extra" ] && external_digest_valid "$archive" && external_digest_valid "$manifest" || exit 1
  ready=$runtime/bootstrap/payload.ready
  external_private_file "$ready" || exit 1
  IFS=' ' read -r version ready_archive ready_manifest origin <"$ready" || exit 1
  [ "$version" = verified-v1 ] && [ "$archive" = "$ready_archive" ] &&
    [ "$manifest" = "$ready_manifest" ] || exit 1
  if [ "${EXTERNAL_CACHE_ENABLE:-false}" = true ] &&
     [ "${EXTERNAL_CACHE_PAYLOAD:-true}" = true ] &&
     source_network_acquisition_allowed &&
     external_artifact_directory >/dev/null; then
    installer_artifact_publish_verified "$archive" "$candidate/payload.tar.gz" 268435456 || :
    installer_artifact_publish_verified "$manifest" "$candidate/payload.manifest" 8388608 || :
  fi
  rm -f "$candidate/pins" "$candidate/payload.tar.gz" "$candidate/payload.manifest" &&
    rmdir "$candidate"
)


# Dynamic release hints select candidates only. Their key comes from freshly
# obtained vendor proof, and the owning consumer must independently verify
# every staged candidate against that proof before extraction or execution.
external_artifact_hint_key_valid() (
  key=$1
  case "$key" in
    ledger-sha512-*) value=${key#ledger-sha512-}; [ "${#value}" -eq 128 ] || exit 1 ;;
    tuta-signature-*) value=${key#tuta-signature-}; [ "${#value}" -eq 64 ] || exit 1 ;;
    cuda-legacy-key-*) value=${key#cuda-legacy-key-}; [ "${#value}" -eq 40 ] || exit 1 ;;
    *) exit 1 ;;
  esac
  case "$value" in *[!0-9a-f]*) exit 1 ;; esac
)

installer_artifact_hint_candidate() (
  key=$1; destination=$2; maximum=$3
  external_artifact_hint_key_valid "$key" || exit 1
  objects=$(external_artifact_directory) || exit 1
  index=${objects%/objects}/index
  external_private_directory "$index" || exit 1
  hint=$index/$key
  external_private_file "$hint" && [ "$(external_regular_size "$hint")" = 65 ] || exit 1
  IFS= read -r digest <"$hint" || exit 1
  external_digest_valid "$digest" || exit 1
  installer_artifact_stage_candidate "$digest" "$destination" "$maximum" || exit 1
  if source_network_acquisition_allowed; then
    touch -m -c "$hint" 2>/dev/null || :
  fi
)

installer_artifact_hint_publish() (
  source_network_acquisition_allowed || exit 1
  umask 077
  key=$1; digest=$2; source=$3; maximum=$4
  external_artifact_hint_key_valid "$key" && external_digest_valid "$digest" || exit 1
  objects=$(external_artifact_directory) || exit 1
  index=${objects%/objects}/index
  external_private_directory "$index" || exit 1
  hint=$index/$key
  [ ! -L "$hint" ] && { [ ! -e "$hint" ] || external_private_file "$hint"; } || exit 1
  # The consumer has verified the fresh proof and supplied the SHA256 of
  # these exact private bytes. Publish the object before the advisory hint.
  installer_artifact_publish_verified "$digest" "$source" "$maximum" || exit 1
  temp=$(mktemp "$index/.hint.XXXXXX") || exit 1
  trap 'rm -f "$temp"' 0
  trap 'exit 1' HUP INT TERM
  printf '%s\n' "$digest" >"$temp" && chmod 0600 "$temp" &&
    mv -f "$temp" "$hint"
)


# AI models can exceed the normal 2 GiB transport-receipt bound. These
# already profile-pinned objects need no URL hint or mutable-name index.
# Bind only the root-private public object directory read-only into a
# temporary target stage; the native owner streams its consuming copy
# directly to the intended filesystem. Never bind secrets or cache metadata.
# A target consumer has independently verified the copied object. Refresh
# retention metadata only, without copying or hashing the multi-GiB file a
# second time. This receipt is advisory: every future reader verifies bytes.
installer_ai_retain_used() (
  digest=$1; maximum=$2
  external_digest_valid "$digest" || exit 1
  directory=$(external_artifact_directory) || exit 1
  object=$directory/$digest
  external_private_file "$object" || exit 1
  bytes=$(external_regular_size "$object") || exit 1
  [ "$bytes" -gt 0 ] && [ "$bytes" -le "$maximum" ] || exit 1
  if ! external_private_file "${directory%/artifacts/objects}/offline/retained/$digest"; then
    touch -m -c "$object" 2>/dev/null || :
  fi
  if command -v installer_offline_retain_artifact_digest >/dev/null 2>&1; then
    installer_offline_retain_artifact_digest "${directory%/artifacts/objects}" "$digest" || :
  fi
)

installer_ai_cache_run() (
  set -eu
  umask 077
  scope=$1; release_pin=$2; model_pin=$3; model=$4; public_model=$5; label=$6
  shift 6
  case "$scope" in whisper|llama) ;; *) exit 1 ;; esac
  case "$public_model" in true|false) ;; *) exit 1 ;; esac
  external_digest_valid "$release_pin" && external_digest_valid "$model_pin" || exit 1
  case "$model" in "$DIR_POOL_CACHE"/"$scope"/models/*) ;; *) exit 1 ;; esac
  case "${model#"$DIR_POOL_CACHE"/"$scope"/models/}" in ''|*/*|.|..) exit 1 ;; esac
  mode=$(source_installation_mode_effective) || exit 1
  stage=; path=; mounted=false; retained=false
  cleanup_ai_cache() {
    rc=$?
    trap - 0
    trap '' HUP INT TERM
    if [ "$retained" = true ]; then
      installer_error "AI cache stage retained for interrupted target operation: $scope" || :
      exit "$rc"
    fi
    if [ "$mounted" = true ]; then
      umount "$path/objects" || { installer_error "AI cache bind cleanup failed: $scope" || :; exit 76; }
      mounted=false
    fi
    if [ -n "$path" ]; then
      [ ! -d "$path/objects" ] || rmdir "$path/objects" || exit 76
    fi
    if [ -n "$stage" ]; then
      installer_artifact_target_stage_cleanup "$stage" || exit 76
    fi
    exit "$rc"
  }
  trap cleanup_ai_cache 0
  trap 'retained=true; exit 129' HUP
  trap 'retained=true; exit 130' INT
  trap 'retained=true; exit 143' TERM
  # Allow an already running bounded acquisition to complete before the
  # consuming helper decides that an object is missing.
  installer_external_prefetch_wait "$release_pin" || :
  if [ "$public_model" = true ]; then
    installer_external_prefetch_wait "$model_pin" || :
  fi
  if objects=$(installer_artifact_directory) && stage=$(installer_artifact_target_stage_create "$scope-ai"); then
    path=$(installer_artifact_target_stage_path "$stage") || exit 1
    mkdir -m 0700 "$path/objects" || exit 1
    if mount --bind "$objects" "$path/objects"; then
      mounted=true
      if ! mount -o remount,bind,ro,nodev,nosuid,noexec "$path/objects" ||
         ! offline_apt_replay_mounted "$path/objects"; then
        umount "$path/objects" || exit 76
        mounted=false
      fi
    fi
    if [ "$mounted" = false ]; then
      rmdir "$path/objects" || exit 76
      installer_artifact_target_stage_cleanup "$stage" || exit 76
      stage=; path=
    fi
  else
    stage=; path=
  fi
  [ "$mode" != offline ] || [ "$mounted" = true ] || {
    installer_error "required offline AI artifact stage unavailable: $scope" || :
    exit 1
  }
  status=0
  if [ "$mode" = offline ]; then
    ai_unshare=$(target_real_unshare_command) || exit $?
    set -- "$ai_unshare" --net -- "$@"
  fi
  (run_in_target "$label" "$DIR_USR_BIN/env" AI_CACHE_MODE="$mode" AI_CACHE_STAGE="$stage" "$@") || status=$?
  # A stopped/uncertain helper can still own the stage. Never publish from it.
  case "$status" in 76|124|125|129|130|137|143) retained=true; exit "$status" ;; esac
  # A definite later failure need not discard already verified inputs.
  if [ -n "$path" ] && [ "$mode" != offline ] && external_private_file "$path/.publish"; then
    if external_private_file "$path/release-verified"; then
      installer_artifact_publish_verified "$release_pin" "$path/release-verified" 4294967296 ||
        installer_warn "optional $scope release capture failed"
    elif external_private_file "$path/release-reused" &&
         [ "$(cat "$path/release-reused")" = "$release_pin" ]; then
      installer_ai_retain_used "$release_pin" 4294967296 || :
    fi
    if [ "$public_model" = true ] && external_private_file "$path/model-reused" &&
       [ "$(cat "$path/model-reused")" = "$model_pin" ]; then
      installer_ai_retain_used "$model_pin" 17179869184 || :
    fi
    if [ "$public_model" = true ] && external_private_file "$path/model-verified" &&
       [ "$(cat "$path/model-verified")" = "$model_pin" ]; then
      model_source=$TARGET_ROOT$model
      # The target helper owns the model directory, verifies the content
      # and publishes the marker only after atomically installing that model.
      [ -f "$model_source" ] && [ ! -L "$model_source" ] &&
        installer_artifact_publish_verified "$model_pin" "$model_source" 17179869184 ||
        installer_warn "optional $scope large model capture failed"
    fi
  fi
  exit "$status"
)
