#!/bin/sh
# Google Android SDK Platform-Tools installation for the managed desktop role.

desktop_android_platform_tools_fail() {
  installer_fatal "Android SDK Platform-Tools: $*"
}

desktop_android_platform_tools_validate_unsigned_integer() {
  value_name=$1
  value=$2

  case "$value" in
    ''|*[!0123456789]*)
      desktop_android_platform_tools_fail "${value_name} must be an unsigned integer"
      ;;
  esac
}

desktop_android_platform_tools_validate_policy() {
  : "${ANDROID_PLATFORM_TOOLS_ARCHITECTURE:?ANDROID_PLATFORM_TOOLS_ARCHITECTURE must be set}"
  : "${ANDROID_PLATFORM_TOOLS_VERSION:?ANDROID_PLATFORM_TOOLS_VERSION must be set}"
  : "${ANDROID_PLATFORM_TOOLS_URL:?ANDROID_PLATFORM_TOOLS_URL must be set}"
  : "${ANDROID_PLATFORM_TOOLS_SHA256:?ANDROID_PLATFORM_TOOLS_SHA256 must be set}"
  : "${ANDROID_PLATFORM_TOOLS_MAXIMUM_ARCHIVE_BYTES:?ANDROID_PLATFORM_TOOLS_MAXIMUM_ARCHIVE_BYTES must be set}"
  : "${ANDROID_PLATFORM_TOOLS_MAXIMUM_EXTRACTED_BYTES:?ANDROID_PLATFORM_TOOLS_MAXIMUM_EXTRACTED_BYTES must be set}"
  : "${ANDROID_PLATFORM_TOOLS_MAXIMUM_MEMBERS:?ANDROID_PLATFORM_TOOLS_MAXIMUM_MEMBERS must be set}"

  [ "$ANDROID_PLATFORM_TOOLS_ARCHITECTURE" = amd64 ] ||
    desktop_android_platform_tools_fail \
      "Google's Linux Platform-Tools archive is unsupported for ${ANDROID_PLATFORM_TOOLS_ARCHITECTURE}"
  desktop_android_platform_tools_validate_revision "$ANDROID_PLATFORM_TOOLS_VERSION"
  android_platform_tools_expected_url="https://dl.google.com/android/repository/platform-tools_r${ANDROID_PLATFORM_TOOLS_VERSION}-linux.zip"
  [ "$ANDROID_PLATFORM_TOOLS_URL" = "$android_platform_tools_expected_url" ] ||
    desktop_android_platform_tools_fail \
      "download URL must be the pinned Google Platform-Tools ${ANDROID_PLATFORM_TOOLS_VERSION} archive"
  case "$ANDROID_PLATFORM_TOOLS_SHA256" in
    *[!0123456789abcdef]*|'')
      desktop_android_platform_tools_fail "pinned archive SHA-256 is invalid"
      ;;
  esac
  [ "${#ANDROID_PLATFORM_TOOLS_SHA256}" -eq 64 ] ||
    desktop_android_platform_tools_fail "pinned archive SHA-256 has an invalid length"
  android_platform_tools_filename=${ANDROID_PLATFORM_TOOLS_URL##*/}
  [ -n "$android_platform_tools_filename" ] ||
    desktop_android_platform_tools_fail "download URL has no archive filename"
  case "$android_platform_tools_filename" in
    *.zip) ;;
    *) desktop_android_platform_tools_fail "download URL must name a ZIP archive" ;;
  esac

  desktop_android_platform_tools_validate_unsigned_integer \
    ANDROID_PLATFORM_TOOLS_MAXIMUM_ARCHIVE_BYTES \
    "$ANDROID_PLATFORM_TOOLS_MAXIMUM_ARCHIVE_BYTES"
  desktop_android_platform_tools_validate_unsigned_integer \
    ANDROID_PLATFORM_TOOLS_MAXIMUM_EXTRACTED_BYTES \
    "$ANDROID_PLATFORM_TOOLS_MAXIMUM_EXTRACTED_BYTES"
  desktop_android_platform_tools_validate_unsigned_integer \
    ANDROID_PLATFORM_TOOLS_MAXIMUM_MEMBERS \
    "$ANDROID_PLATFORM_TOOLS_MAXIMUM_MEMBERS"

  [ "$ANDROID_PLATFORM_TOOLS_MAXIMUM_MEMBERS" -ge 12 ] ||
    desktop_android_platform_tools_fail "archive member ceiling is too small"
  [ "$ANDROID_PLATFORM_TOOLS_MAXIMUM_ARCHIVE_BYTES" -gt 0 ] ||
    desktop_android_platform_tools_fail "compressed archive ceiling is too small"
}

desktop_android_platform_tools_preflight_target_architecture() {
  desktop_android_platform_tools_validate_policy

  ANDROID_PLATFORM_TOOLS_TARGET_ARCHITECTURE=$(
    capture_in_target \
      "detect target architecture for Google Android SDK Platform-Tools" \
      __INSTALLER_PATH_DIR_USR_BIN__/dpkg --print-architecture
  )
  [ -n "$ANDROID_PLATFORM_TOOLS_TARGET_ARCHITECTURE" ] ||
    desktop_android_platform_tools_fail "target architecture detection returned no output"
  [ "$ANDROID_PLATFORM_TOOLS_TARGET_ARCHITECTURE" = "$ANDROID_PLATFORM_TOOLS_ARCHITECTURE" ] ||
    desktop_android_platform_tools_fail \
      "official Google Linux Platform-Tools require ${ANDROID_PLATFORM_TOOLS_ARCHITECTURE}, but the target architecture is ${ANDROID_PLATFORM_TOOLS_TARGET_ARCHITECTURE}"
}

desktop_android_platform_tools_validate_revision() {
  revision=$1

  printf '%s\n' "$revision" |
    awk -F. '
      NF < 2 || NF > 4 { exit 1 }
      {
        for (field = 1; field <= NF; field++) {
          if ($field !~ /^[0-9]+$/) {
            exit 1
          }
        }
      }
    ' ||
    desktop_android_platform_tools_fail "downloaded archive has an invalid Pkg.Revision: ${revision:-unset}"
}

desktop_install_android_platform_tools() {
  [ -n "${ANDROID_PLATFORM_TOOLS_TARGET_ARCHITECTURE:-}" ] ||
    desktop_android_platform_tools_preflight_target_architecture

  platform_tools_work_dir=$(target_private_stage_dir android-platform-tools) || return 1
  platform_tools_filename=${ANDROID_PLATFORM_TOOLS_URL##*/}
  platform_tools_archive="${platform_tools_work_dir}/${platform_tools_filename}"
  platform_tools_extract_dir="${platform_tools_work_dir}/extract"
  platform_tools_archive_host="${TARGET_ROOT}${platform_tools_archive}"
  platform_tools_extract_host="${TARGET_ROOT}${platform_tools_extract_dir}"
  platform_tools_source_host="${platform_tools_extract_host}/platform-tools/source.properties"
  platform_tools_install_root_host="${TARGET_ROOT}${DIR_USR_LOCAL_LIB}/android-sdk"
  platform_tools_install_host="${platform_tools_install_root_host}/platform-tools"
  platform_tools_staged_host="${platform_tools_install_root_host}/.platform-tools.new.$$"

  rm -rf -- "$platform_tools_staged_host"
  install -d -m 0700 "$platform_tools_extract_host"

  platform_tools_cache_hit=false
  if command -v installer_artifact_restore >/dev/null 2>&1; then
    installer_external_prefetch_wait "$ANDROID_PLATFORM_TOOLS_SHA256" || :
    if installer_artifact_restore "$ANDROID_PLATFORM_TOOLS_SHA256" "$platform_tools_archive_host" "$ANDROID_PLATFORM_TOOLS_MAXIMUM_ARCHIVE_BYTES"; then
      platform_tools_cache_hit=true
    fi
  fi
  if [ "$platform_tools_cache_hit" = false ]; then
  if ! attempt_in_target "download latest Google Android SDK Platform-Tools" \
    __INSTALLER_PATH_DIR_USR_BIN__/env -i \
      HOME=__INSTALLER_PATH_DIR_ROOT_HOME__ \
      LC_ALL=C \
      PATH=__INSTALLER_PATH_DIR_USR_LOCAL__/sbin:__INSTALLER_PATH_DIR_USR_LOCAL__/bin:__INSTALLER_PATH_DIR_USR_SBIN__:__INSTALLER_PATH_DIR_USR_BIN__:__INSTALLER_PATH_DIR_SBIN__:__INSTALLER_PATH_DIR_BIN__ \
      __INSTALLER_PATH_DIR_USR_BIN__/curl \
        --fail \
        --silent \
        --show-error \
        --location \
        --proto '=https' \
        --proto-redir '=https' \
        --connect-timeout 15 \
        --max-time 300 \
        --max-redirs 4 \
        --retry 3 \
        --retry-all-errors \
        --max-filesize "$ANDROID_PLATFORM_TOOLS_MAXIMUM_ARCHIVE_BYTES" \
        --user-agent 'unattended-installer-android-platform-tools/1.0' \
        --header 'Accept: application/zip, application/octet-stream;q=0.9, */*;q=0.1' \
        --output "$platform_tools_archive" \
        --url "$ANDROID_PLATFORM_TOOLS_URL"
  then
    desktop_android_platform_tools_fail "latest Google archive download failed"
  fi
  fi

  [ -f "$platform_tools_archive_host" ] && [ ! -L "$platform_tools_archive_host" ] ||
    desktop_android_platform_tools_fail "downloaded archive is not a regular file"
  # Read metadata rather than streaming the archive merely to count bytes.
  if command -v external_regular_size >/dev/null 2>&1; then
    platform_tools_archive_bytes=$(external_regular_size "$platform_tools_archive_host") ||
      desktop_android_platform_tools_fail "cannot inspect archive size"
  else
    platform_tools_archive_bytes=$(wc -c <"$platform_tools_archive_host")
  fi
  desktop_android_platform_tools_validate_unsigned_integer \
    "downloaded archive size" "$platform_tools_archive_bytes"
  [ "$platform_tools_archive_bytes" -le "$ANDROID_PLATFORM_TOOLS_MAXIMUM_ARCHIVE_BYTES" ] ||
    desktop_android_platform_tools_fail "downloaded archive exceeds the compressed size ceiling"
  if [ "$platform_tools_cache_hit" = true ]; then
    platform_tools_archive_sha256=$ANDROID_PLATFORM_TOOLS_SHA256
  else
  platform_tools_archive_sha256=$(
    capture_in_target \
      "hash downloaded Google Android SDK Platform-Tools archive" \
      __INSTALLER_PATH_DIR_USR_BIN__/sha256sum "$platform_tools_archive" |
      awk '{print $1}'
  )
  case "$platform_tools_archive_sha256" in
    *[!0123456789abcdef]*|'')
      desktop_android_platform_tools_fail "downloaded archive SHA-256 is invalid"
      ;;
  esac
  [ "${#platform_tools_archive_sha256}" -eq 64 ] ||
    desktop_android_platform_tools_fail "downloaded archive SHA-256 has an invalid length"
  [ "$platform_tools_archive_sha256" = "$ANDROID_PLATFORM_TOOLS_SHA256" ] ||
    desktop_android_platform_tools_fail "downloaded archive SHA-256 does not match the pinned Platform-Tools receipt"
  if command -v installer_artifact_publish_verified >/dev/null 2>&1; then
    installer_artifact_publish_verified "$ANDROID_PLATFORM_TOOLS_SHA256" "$platform_tools_archive_host" "$ANDROID_PLATFORM_TOOLS_MAXIMUM_ARCHIVE_BYTES" || :
  fi
  fi

  platform_tools_extract_helper="${platform_tools_work_dir}/extract-platform-tools.py"
  stage_target_asset \
    "$(installer_repo_file_value scripts/desktop/android-platform-tools-extract.py)" \
    "$platform_tools_extract_helper" 0700
  if ! attempt_in_target "validate and extract Google Android SDK Platform-Tools within limits" \
    __INSTALLER_PATH_DIR_USR_BIN__/env -i HOME=__INSTALLER_PATH_DIR_ROOT_HOME__ LC_ALL=C PATH=__INSTALLER_PATH_DIR_USR_SBIN__:__INSTALLER_PATH_DIR_USR_BIN__:__INSTALLER_PATH_DIR_SBIN__:__INSTALLER_PATH_DIR_BIN__ \
    __INSTALLER_PATH_DIR_USR_BIN__/timeout --signal=TERM --kill-after=5s 315s \
    __INSTALLER_PATH_DIR_USR_BIN__/python3 -I "$platform_tools_extract_helper" \
    "$platform_tools_archive" "$platform_tools_extract_dir" \
    "$ANDROID_PLATFORM_TOOLS_MAXIMUM_ARCHIVE_BYTES" \
    "$ANDROID_PLATFORM_TOOLS_MAXIMUM_EXTRACTED_BYTES" \
    "$ANDROID_PLATFORM_TOOLS_MAXIMUM_MEMBERS"
  then
    desktop_android_platform_tools_fail "bounded archive extraction failed; private staging retained"
  fi

  [ -d "${platform_tools_extract_host}/platform-tools" ] &&
    [ ! -L "${platform_tools_extract_host}/platform-tools" ] ||
    desktop_android_platform_tools_fail "extracted platform-tools directory is invalid"
  unsupported_platform_tools_node=$(
    find "${platform_tools_extract_host}/platform-tools" \
      -mindepth 1 \
      ! -type f \
      ! -type d \
      -print |
      sed -n '1p'
  )
  [ -z "$unsupported_platform_tools_node" ] ||
    desktop_android_platform_tools_fail \
      "downloaded archive extracted an unsupported node: ${unsupported_platform_tools_node}"

  platform_tools_extracted_kib=$(
    desktop_target_tree_size_kib \
      "measure extracted Google Android SDK Platform-Tools size" \
      "${platform_tools_extract_dir}/platform-tools"
  )
  desktop_android_platform_tools_validate_unsigned_integer \
    "extracted archive size" \
    "$platform_tools_extracted_kib"
  platform_tools_extracted_bytes=$((platform_tools_extracted_kib * 1024))
  [ "$platform_tools_extracted_bytes" -le "$ANDROID_PLATFORM_TOOLS_MAXIMUM_EXTRACTED_BYTES" ] ||
    desktop_android_platform_tools_fail \
      "downloaded archive expands beyond the managed size ceiling: ${platform_tools_extracted_bytes} bytes"

  [ -r "$platform_tools_source_host" ] && [ ! -L "$platform_tools_source_host" ] ||
    desktop_android_platform_tools_fail "extracted source.properties is invalid"
  platform_tools_revision=$(
    sed -n 's/^Pkg\.Revision=//p' "$platform_tools_source_host"
  )
  [ "$(printf '%s\n' "$platform_tools_revision" | awk 'NF { count++ } END { print count + 0 }')" -eq 1 ] ||
    desktop_android_platform_tools_fail "extracted source.properties must contain one Pkg.Revision"
  desktop_android_platform_tools_validate_revision "$platform_tools_revision"
  [ "$platform_tools_revision" = "$ANDROID_PLATFORM_TOOLS_VERSION" ] ||
    desktop_android_platform_tools_fail \
      "downloaded archive revision ${platform_tools_revision} differs from pinned ${ANDROID_PLATFORM_TOOLS_VERSION}"

  for platform_tools_binary in adb fastboot; do
    platform_tools_binary_host="${platform_tools_extract_host}/platform-tools/${platform_tools_binary}"
    [ -f "$platform_tools_binary_host" ] &&
      [ ! -L "$platform_tools_binary_host" ] &&
      [ -x "$platform_tools_binary_host" ] ||
      desktop_android_platform_tools_fail \
        "extracted ${platform_tools_binary} binary is invalid"
    platform_tools_file_type=$(
      capture_in_target \
        "inspect extracted Google ${platform_tools_binary} binary" \
        __INSTALLER_PATH_DIR_USR_BIN__/file -b "${platform_tools_extract_dir}/platform-tools/${platform_tools_binary}"
    )
    case "$platform_tools_file_type" in
      *"ELF 64-bit"*"x86-64"*) ;;
      *)
        desktop_android_platform_tools_fail \
          "extracted ${platform_tools_binary} has an unexpected file type: ${platform_tools_file_type:-unset}"
        ;;
    esac
  done

  install -d -m 0755 "$platform_tools_install_root_host" ${TARGET_ROOT}${DIR_USR_LOCAL_BIN}
  cp -a "${platform_tools_extract_host}/platform-tools" "$platform_tools_staged_host"
  chown -R root:root "$platform_tools_staged_host"
  find "$platform_tools_staged_host" -type d -exec chmod 0755 {} \;
  find "$platform_tools_staged_host" -type f -exec chmod 0644 {} \;
  for platform_tools_binary in \
    adb \
    etc1tool \
    fastboot \
    hprof-conv \
    make_f2fs \
    make_f2fs_casefold \
    mke2fs \
    sqlite3
  do
    if [ -f "${platform_tools_staged_host}/${platform_tools_binary}" ]; then
      chmod 0755 "${platform_tools_staged_host}/${platform_tools_binary}"
    fi
  done

  cat >"${platform_tools_staged_host}/.release" <<EOF
version=${platform_tools_revision}
url=${ANDROID_PLATFORM_TOOLS_URL}
archive_sha256=${platform_tools_archive_sha256}
architecture=${ANDROID_PLATFORM_TOOLS_TARGET_ARCHITECTURE}
EOF
  chmod 0644 "${platform_tools_staged_host}/.release"

  # The d-i BusyBox build has no stat applet. Use the shared numeric metadata
  # reader; directories do not have portable single-link semantics.
  [ "$(installer_metadata_value "$platform_tools_staged_host" uid_gid_mode)" = '0:0:755' ] ||
    desktop_android_platform_tools_fail "staged Platform-Tools tree has unsafe metadata"
  desktop_android_platform_tools_validate_managed_installation
  desktop_android_platform_tools_publish "$platform_tools_staged_host"

  rm -rf -- "${TARGET_ROOT}${platform_tools_work_dir}"
  desktop_log \
    "installed_android_platform_tools version=${platform_tools_revision} architecture=${ANDROID_PLATFORM_TOOLS_TARGET_ARCHITECTURE} archive_sha256=${platform_tools_archive_sha256}"
}

desktop_android_platform_tools_validate_managed_installation() {
  [ ! -e "$platform_tools_install_host" ] && [ ! -L "$platform_tools_install_host" ] && return 0
  [ -d "$platform_tools_install_host" ] && [ ! -L "$platform_tools_install_host" ] ||
    desktop_android_platform_tools_fail "existing Platform-Tools destination is not a managed directory"
  [ "$(installer_metadata_value "$platform_tools_install_host" uid_gid_mode)" = '0:0:755' ] ||
    desktop_android_platform_tools_fail "existing Platform-Tools directory ownership or mode is not managed"
  release_file="$platform_tools_install_host/.release"
  [ -f "$release_file" ] && [ ! -L "$release_file" ] ||
    desktop_android_platform_tools_fail "existing Platform-Tools directory has no managed release record"
  [ "$(installer_metadata_value "$release_file" uid_gid_mode_links)" = '0:0:644:1' ] ||
    desktop_android_platform_tools_fail "existing Platform-Tools release record is not managed"
  [ "$(sed -n 's/^version=//p' "$release_file")" = "$ANDROID_PLATFORM_TOOLS_VERSION" ] ||
    desktop_android_platform_tools_fail "existing Platform-Tools release version is not managed"
  [ "$(sed -n 's/^url=//p' "$release_file")" = "$ANDROID_PLATFORM_TOOLS_URL" ] ||
    desktop_android_platform_tools_fail "existing Platform-Tools release URL is not managed"
  existing_release_sha256=$(sed -n 's/^archive_sha256=//p' "$release_file")
  case "$existing_release_sha256" in
    ''|*[!0123456789abcdef]*) desktop_android_platform_tools_fail "existing Platform-Tools release hash is invalid" ;;
  esac
  [ "${#existing_release_sha256}" -eq 64 ] ||
    desktop_android_platform_tools_fail "existing Platform-Tools release hash is invalid"
  [ "$(sed -n 's/^architecture=//p' "$release_file")" = "$ANDROID_PLATFORM_TOOLS_ARCHITECTURE" ] ||
    desktop_android_platform_tools_fail "existing Platform-Tools architecture is not managed"
  for required_file in adb fastboot; do
    required_path="$platform_tools_install_host/$required_file"
    [ -f "$required_path" ] && [ ! -L "$required_path" ] ||
      desktop_android_platform_tools_fail "existing Platform-Tools tree is missing $required_file"
    [ "$(installer_metadata_value "$required_path" uid_gid_mode_links)" = '0:0:755:1' ] ||
      desktop_android_platform_tools_fail "existing Platform-Tools file is not managed: $required_file"
  done
  source_properties_path="$platform_tools_install_host/source.properties"
  [ -f "$source_properties_path" ] && [ ! -L "$source_properties_path" ] ||
    desktop_android_platform_tools_fail "existing Platform-Tools tree is missing source.properties"
  [ "$(installer_metadata_value "$source_properties_path" uid_gid_mode_links)" = '0:0:644:1' ] ||
    desktop_android_platform_tools_fail "existing Platform-Tools source.properties is not managed"
  # Default find traversal does not follow symlinks; BusyBox need not support -P.
  unsupported_platform_tools_node=$(find "$platform_tools_install_host" -mindepth 1 ! -type f ! -type d -print) ||
    desktop_android_platform_tools_fail "existing Platform-Tools tree cannot be inspected"
  [ -z "$unsupported_platform_tools_node" ] ||
    desktop_android_platform_tools_fail "existing Platform-Tools tree contains an unmanaged node"
}

desktop_android_platform_tools_validate_public_link() {
  link_path=$1
  expected_target=$2
  if [ -e "$link_path" ] || [ -L "$link_path" ]; then
    [ -L "$link_path" ] ||
      desktop_android_platform_tools_fail "public Platform-Tools path is a foreign non-symlink: $link_path"
    [ "$(installer_metadata_value "$link_path" uid_gid_mode_links)" = '0:0:777:1' ] ||
      desktop_android_platform_tools_fail "public Platform-Tools link is not a managed symlink: $link_path"
    [ "$(readlink "$link_path")" = "$expected_target" ] ||
      desktop_android_platform_tools_fail "public Platform-Tools link target is not managed: $link_path"
  fi
}

desktop_android_platform_tools_publish() {
  staged_path=$1
  public_bin_host=${TARGET_ROOT}${DIR_USR_LOCAL_BIN}
  adb_link=${public_bin_host}/adb
  fastboot_link=${public_bin_host}/fastboot
  adb_target=..__INSTALLER_PATH_DIR_LIB__/android-sdk/platform-tools/adb
  fastboot_target=..__INSTALLER_PATH_DIR_LIB__/android-sdk/platform-tools/fastboot
  desktop_android_platform_tools_validate_public_link "$adb_link" "$adb_target"
  desktop_android_platform_tools_validate_public_link "$fastboot_link" "$fastboot_target"
  old_tree=${platform_tools_install_root_host}/.platform-tools.old.$$ 
  old_adb=${public_bin_host}/.adb.old.$$ 
  old_fastboot=${public_bin_host}/.fastboot.old.$$ 
  [ ! -e "$old_tree" ] && [ ! -L "$old_tree" ] || desktop_android_platform_tools_fail "Platform-Tools rollback path already exists"
  [ ! -e "$old_adb" ] && [ ! -L "$old_adb" ] || desktop_android_platform_tools_fail "ADB rollback path already exists"
  [ ! -e "$old_fastboot" ] && [ ! -L "$old_fastboot" ] || desktop_android_platform_tools_fail "fastboot rollback path already exists"
  for link_tmp in "$public_bin_host/.adb.new.$$" "$public_bin_host/.fastboot.new.$$"; do
    [ ! -e "$link_tmp" ] && [ ! -L "$link_tmp" ] ||
      desktop_android_platform_tools_fail "Platform-Tools temporary link path already exists"
  done
  if [ -e "$platform_tools_install_host" ]; then mv "$platform_tools_install_host" "$old_tree" || desktop_android_platform_tools_fail "cannot stage the previous Platform-Tools tree"; fi
  if [ -L "$adb_link" ]; then mv "$adb_link" "$old_adb" || { mv "$old_tree" "$platform_tools_install_host" 2>/dev/null || true; desktop_android_platform_tools_fail "cannot stage the previous adb link"; }; fi
  if [ -L "$fastboot_link" ]; then mv "$fastboot_link" "$old_fastboot" || { mv "$old_adb" "$adb_link" 2>/dev/null || true; mv "$old_tree" "$platform_tools_install_host" 2>/dev/null || true; desktop_android_platform_tools_fail "cannot stage the previous fastboot link"; }; fi
  if ! mv "$staged_path" "$platform_tools_install_host"; then
    mv "$old_fastboot" "$fastboot_link" 2>/dev/null || true
    mv "$old_adb" "$adb_link" 2>/dev/null || true
    mv "$old_tree" "$platform_tools_install_host" 2>/dev/null || true
    desktop_android_platform_tools_fail "cannot publish the staged Platform-Tools tree"
  fi
  link_tmp=${public_bin_host}/.adb.new.$$
  if ! ln -s "$adb_target" "$link_tmp" || ! mv "$link_tmp" "$adb_link"; then
    rm -f "$link_tmp"
    rm -rf -- "$platform_tools_install_host"
    mv "$old_fastboot" "$fastboot_link" 2>/dev/null || true
    mv "$old_adb" "$adb_link" 2>/dev/null || true
    mv "$old_tree" "$platform_tools_install_host" 2>/dev/null || true
    desktop_android_platform_tools_fail "cannot publish the managed adb link"
  fi
  link_tmp=${public_bin_host}/.fastboot.new.$$
  if ! ln -s "$fastboot_target" "$link_tmp" || ! mv "$link_tmp" "$fastboot_link"; then
    rm -f "$link_tmp" "$adb_link"
    rm -rf -- "$platform_tools_install_host"
    mv "$old_fastboot" "$fastboot_link" 2>/dev/null || true
    mv "$old_adb" "$adb_link" 2>/dev/null || true
    mv "$old_tree" "$platform_tools_install_host" 2>/dev/null || true
    desktop_android_platform_tools_fail "cannot publish the managed fastboot link"
  fi
  if [ ! -d "$platform_tools_install_host" ] || [ -L "$platform_tools_install_host" ] ||
     [ "$(installer_metadata_value "$platform_tools_install_host" uid_gid_mode)" != '0:0:755' ] ||
     [ ! -L "$adb_link" ] || [ "$(readlink "$adb_link")" != "$adb_target" ] ||
     [ "$(installer_metadata_value "$adb_link" uid_gid_mode_links)" != '0:0:777:1' ] ||
     [ ! -L "$fastboot_link" ] || [ "$(readlink "$fastboot_link")" != "$fastboot_target" ] ||
     [ "$(installer_metadata_value "$fastboot_link" uid_gid_mode_links)" != '0:0:777:1' ]; then
    rm -f -- "$adb_link" "$fastboot_link"
    rm -rf -- "$platform_tools_install_host"
    mv "$old_fastboot" "$fastboot_link" 2>/dev/null || true
    mv "$old_adb" "$adb_link" 2>/dev/null || true
    mv "$old_tree" "$platform_tools_install_host" 2>/dev/null || true
    desktop_android_platform_tools_fail "published Platform-Tools metadata or links failed verification"
  fi
  rm -rf -- "$old_tree" "$old_adb" "$old_fastboot"
}
