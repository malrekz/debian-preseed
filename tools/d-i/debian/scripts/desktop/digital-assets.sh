#!/bin/sh
# Pinned Digital Assets helper installation. This file is sourced, not executed.

desktop_digital_assets_fail() {
  installer_fatal "Digital Assets: $*"
}

desktop_digital_assets_validate_sha256() {
  value_name=$1
  value=$2

  case "$value" in
    ''|*[!0123456789abcdef]*)
      desktop_digital_assets_fail "${value_name} must contain lowercase hexadecimal characters"
      ;;
  esac
  [ "${#value}" -eq 64 ] ||
    desktop_digital_assets_fail "${value_name} must contain 64 characters"
}

desktop_digital_assets_validate_policy() {
  : "${DIGITAL_ASSETS_PDFCPU_URL:?DIGITAL_ASSETS_PDFCPU_URL must be set}"
  : "${DIGITAL_ASSETS_PDFCPU_VERSION:?DIGITAL_ASSETS_PDFCPU_VERSION must be set}"
  : "${DIGITAL_ASSETS_PDFCPU_SHA256:?DIGITAL_ASSETS_PDFCPU_SHA256 must be set}"
  : "${DIGITAL_ASSETS_PDFCPU_MAXIMUM_EXTRACTED_BYTES:?DIGITAL_ASSETS_PDFCPU_MAXIMUM_EXTRACTED_BYTES must be set}"
  : "${DIGITAL_ASSETS_PDFCPU_MAXIMUM_MEMBERS:?DIGITAL_ASSETS_PDFCPU_MAXIMUM_MEMBERS must be set}"
  : "${DIGITAL_ASSETS_TYPST_URL:?DIGITAL_ASSETS_TYPST_URL must be set}"
  : "${DIGITAL_ASSETS_TYPST_VERSION:?DIGITAL_ASSETS_TYPST_VERSION must be set}"
  : "${DIGITAL_ASSETS_TYPST_SHA256:?DIGITAL_ASSETS_TYPST_SHA256 must be set}"
  : "${DIGITAL_ASSETS_TYPST_MAXIMUM_EXTRACTED_BYTES:?DIGITAL_ASSETS_TYPST_MAXIMUM_EXTRACTED_BYTES must be set}"
  : "${DIGITAL_ASSETS_TYPST_MAXIMUM_MEMBERS:?DIGITAL_ASSETS_TYPST_MAXIMUM_MEMBERS must be set}"
  : "${ACCOUNT_USERNAME:?ACCOUNT_USERNAME must be set}"
  : "${ACCOUNT_HOME:?ACCOUNT_HOME must be set}"

  case "$DIGITAL_ASSETS_PDFCPU_URL" in https://*/*.tar.xz) ;; *) desktop_digital_assets_fail "pdfcpu URL must be an HTTPS archive" ;; esac
  case "$DIGITAL_ASSETS_TYPST_URL" in https://*/*.tar.xz) ;; *) desktop_digital_assets_fail "Typst URL must be an HTTPS archive" ;; esac

  desktop_digital_assets_validate_sha256 \
    DIGITAL_ASSETS_PDFCPU_SHA256 \
    "$DIGITAL_ASSETS_PDFCPU_SHA256"
  desktop_digital_assets_validate_sha256 \
    DIGITAL_ASSETS_TYPST_SHA256 \
    "$DIGITAL_ASSETS_TYPST_SHA256"

  case "$ACCOUNT_USERNAME" in
    ''|*[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-]*)
      desktop_digital_assets_fail "ACCOUNT_USERNAME contains unsupported characters"
      ;;
  esac
  desktop_require_absolute_account_home
}

desktop_digital_assets_preflight_target_architecture() {
  desktop_digital_assets_validate_policy

  DIGITAL_ASSETS_TARGET_ARCHITECTURE=$(
    capture_in_target \
      "detect target architecture for Digital Assets tools" \
      __INSTALLER_PATH_DIR_USR_BIN__/dpkg --print-architecture
  )
  [ "$DIGITAL_ASSETS_TARGET_ARCHITECTURE" = amd64 ] ||
    desktop_digital_assets_fail \
      "the pinned Linux x86-64 tools require amd64, got ${DIGITAL_ASSETS_TARGET_ARCHITECTURE:-unset}"
}

desktop_digital_assets_install_release_tool() {
  tool_name=$1
  tool_version=$2
  tool_url=$3
  tool_sha256=$4
  tool_maximum_extracted_bytes=$5
  tool_maximum_members=$6
  shift 6

  [ "$#" -ge 1 ] ||
    desktop_digital_assets_fail "release validation command is missing for ${tool_name}"

  tool_work_dir="/tmp/digital-assets-${tool_name}-install.$$"
  tool_archive="${tool_work_dir}/release.tar.xz"
  tool_extract_dir="${tool_work_dir}/extract"
  tool_member_list="${tool_work_dir}/members"
  tool_archive_host="${TARGET_ROOT}${tool_archive}"
  tool_extract_host="${TARGET_ROOT}${tool_extract_dir}"
  tool_member_list_host="${TARGET_ROOT}${tool_member_list}"
  tool_install_parent_host=${TARGET_ROOT}${DIR_USR_LOCAL_LIB}
  tool_install_host="${tool_install_parent_host}/${tool_name}"
  tool_staged_host="${tool_install_parent_host}/.${tool_name}.new.$$"
  tool_member_list_maximum_bytes=$((tool_maximum_members * 8192))
  tool_member_list_maximum_blocks=$(((tool_member_list_maximum_bytes + 511) / 512))

  rm -rf -- "${TARGET_ROOT}${tool_work_dir}" "$tool_staged_host"
  install -d -m 0700 "$tool_extract_host"

  tool_cache_hit=false
  if command -v installer_artifact_restore_wait >/dev/null 2>&1 &&
     installer_artifact_restore_wait "$tool_sha256" "$tool_archive_host" 536870912; then
    tool_cache_hit=true
  elif ! attempt_in_target "download pinned ${tool_name} release" \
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
        --user-agent "unattended-installer-digital-assets-${tool_name}/1.0" \
        --header 'Accept: application/x-xz, application/octet-stream;q=0.9, */*;q=0.1' \
        --output "$tool_archive" \
        --url "$tool_url"
  then
    desktop_digital_assets_fail "official ${tool_name} release archive download failed"
  fi

  [ -f "$tool_archive_host" ] && [ ! -L "$tool_archive_host" ] ||
    desktop_digital_assets_fail "downloaded ${tool_name} archive is not a regular file"
  if [ "$tool_cache_hit" = false ]; then
    tool_archive_sha256=$(
      capture_in_target \
        "hash downloaded ${tool_name} archive" \
        __INSTALLER_PATH_DIR_USR_BIN__/sha256sum "$tool_archive"
    ) || desktop_digital_assets_fail "could not hash downloaded ${tool_name} archive"
    tool_archive_sha256=${tool_archive_sha256%% *}
    [ "$tool_archive_sha256" = "$tool_sha256" ] ||
      desktop_digital_assets_fail "downloaded ${tool_name} archive SHA-256 does not match the pinned digest"
    if command -v installer_artifact_publish_verified >/dev/null 2>&1; then
      installer_artifact_publish_verified "$tool_sha256" "$tool_archive_host" 536870912 || :
    fi
  fi

  # Tar member names can compress exceptionally well. Keep the private member
  # list bounded before parsing it so a malformed archive cannot consume
  # unbounded installer memory or target disk space.
  # shellcheck disable=SC2016
  if ! attempt_in_target "list downloaded ${tool_name} archive" __INSTALLER_PATH_DIR_BIN__/sh -eu -c '
archive_path=$1
member_list_path=$2
maximum_blocks=$3
umask 077
__INSTALLER_PATH_DIR_USR_BIN__/rm -f -- "$member_list_path"
ulimit -f "$maximum_blocks"
__INSTALLER_PATH_DIR_USR_BIN__/tar -tJf "$archive_path" >"$member_list_path"
[ -s "$member_list_path" ]
' sh \
    "$tool_archive" \
    "$tool_member_list" \
    "$tool_member_list_maximum_blocks"
  then
    desktop_digital_assets_fail "downloaded ${tool_name} archive member list is invalid or exceeds its size ceiling"
  fi
  [ -f "$tool_member_list_host" ] && [ ! -L "$tool_member_list_host" ] ||
    desktop_digital_assets_fail "downloaded ${tool_name} archive member list is not a regular file"
  if ! awk -v maximum_members="$tool_maximum_members" '
    {
      count++
      if (count > maximum_members) {
        bad = 1
        exit
      }
      if ($0 == "" ||
          $0 ~ /^\// ||
          $0 ~ /\\/ ||
          $0 ~ /(^|\/)\.\.($|\/)/ ||
          $0 ~ /\/\// ||
          $0 !~ /^[ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._\/-]+$/ ||
          seen[$0]++) {
        bad = 1
      }
    }
    END {
      exit (bad || count == 0 || count > maximum_members) ? 1 : 0
    }
  ' "$tool_member_list_host"
  then
    desktop_digital_assets_fail "downloaded ${tool_name} archive contains unsafe or excessive member paths"
  fi

  if ! attempt_in_target "extract pinned ${tool_name} release archive" \
    __INSTALLER_PATH_DIR_USR_BIN__/tar \
      --extract \
      --xz \
      --file "$tool_archive" \
      --directory "$tool_extract_dir" \
      --no-same-owner \
      --no-same-permissions
  then
    desktop_digital_assets_fail "failed to extract the downloaded ${tool_name} archive"
  fi

  unsupported_tool_node=$(
    find "$tool_extract_host" \
      -mindepth 1 \
      ! -type f \
      ! -type d \
      -print
  ) || desktop_digital_assets_fail "could not inspect extracted ${tool_name} archive"
  [ -z "$unsupported_tool_node" ] ||
    desktop_digital_assets_fail "downloaded ${tool_name} archive extracted an unsupported node"

  tool_binary_host=$(find "$tool_extract_host" -type f -name "$tool_name" -print) ||
    desktop_digital_assets_fail "could not locate extracted ${tool_name} binary"
  # Member names were validated above and cannot contain a newline.
  case "$tool_binary_host" in
    ''|*'
'*) desktop_digital_assets_fail "downloaded ${tool_name} archive must contain exactly one ${tool_name} binary" ;;
  esac
  [ -f "$tool_binary_host" ] && [ ! -L "$tool_binary_host" ] ||
    desktop_digital_assets_fail "extracted ${tool_name} binary is invalid"
  tool_binary_target=${tool_binary_host#${TARGET_ROOT}}

  tool_extracted_kib=$(
    desktop_target_tree_size_kib \
      "measure extracted ${tool_name} release size" \
      "$tool_extract_dir"
  )
  case "$tool_extracted_kib" in
    ''|*[!0123456789]*)
      desktop_digital_assets_fail "extracted ${tool_name} release size is invalid"
      ;;
  esac
  tool_extracted_bytes=$((tool_extracted_kib * 1024))
  [ "$tool_extracted_bytes" -le "$tool_maximum_extracted_bytes" ] ||
    desktop_digital_assets_fail "downloaded ${tool_name} archive expands beyond its size ceiling"

  tool_file_type=$(
    capture_in_target \
      "inspect extracted ${tool_name} binary" \
      __INSTALLER_PATH_DIR_USR_BIN__/file -b "$tool_binary_target"
  )
  case "$tool_file_type" in
    *"ELF 64-bit"*"x86-64"*) ;;
    *)
      desktop_digital_assets_fail "extracted ${tool_name} binary is not an x86-64 ELF executable"
      ;;
  esac

  install -d -m 0755 "$tool_install_parent_host" ${TARGET_ROOT}${DIR_USR_LOCAL_BIN}
  install -d -m 0755 "$tool_staged_host"
  install -m 0755 "$tool_binary_host" "${tool_staged_host}/${tool_name}"
  cat >"${tool_staged_host}/.release" <<EOF
version=${tool_version}
url=${tool_url}
archive_sha256=${tool_sha256}
architecture=${DIGITAL_ASSETS_TARGET_ARCHITECTURE}
EOF
  chmod 0644 "${tool_staged_host}/.release"
  chown -R root:root "$tool_staged_host"

  [ ! -L "$tool_install_host" ] ||
    desktop_digital_assets_fail "managed ${tool_name} installation path must not be a symbolic link"
  rm -rf -- "$tool_install_host"
  mv "$tool_staged_host" "$tool_install_host"
  ln -sfn "..__INSTALLER_PATH_DIR_LIB__/${tool_name}/${tool_name}" "${TARGET_ROOT}${DIR_USR_LOCAL_BIN}/${tool_name}"

  rm -rf -- "${TARGET_ROOT}${tool_work_dir}"
  desktop_log \
    "installed_digital_assets_tool tool=${tool_name} version=${tool_version} archive_sha256=${tool_sha256}"
}

desktop_digital_assets_seal_python_tools() {
  digital_assets_root=$1
  digital_assets_pipx_home=$2
  digital_assets_pipx_bin_dir=$3
  digital_assets_pipx_man_dir=$4
  digital_assets_python=$5

  # Third-party Python package installation runs under a transient unprivileged
  # builder. Seal the completed runtime before a desktop session can execute it
  # so the desktop account cannot alter its interpreter, dependencies, or pipx
  # entry points.
  # shellcheck disable=SC2016 # The quoted program executes inside the target.
  run_in_target "seal root-owned Digital Assets Python tools" __INSTALLER_PATH_DIR_BIN__/sh -eu -c '
root=$1
pipx_home=$2
pipx_bin_dir=$3
pipx_man_dir=$4
python=$5

[ -d "$root" ] && [ ! -L "$root" ] ||
  { printf "%s\n" "Digital Assets Python root is missing or symbolic" >&2; exit 1; }
[ -d "$pipx_home" ] && [ ! -L "$pipx_home" ] ||
  { printf "%s\n" "Digital Assets pipx home is missing or symbolic" >&2; exit 1; }
[ -d "$pipx_bin_dir" ] && [ ! -L "$pipx_bin_dir" ] ||
  { printf "%s\n" "Digital Assets pipx bin directory is missing or symbolic" >&2; exit 1; }
[ -d "$pipx_man_dir" ] && [ ! -L "$pipx_man_dir" ] ||
  { printf "%s\n" "Digital Assets pipx man directory is missing or symbolic" >&2; exit 1; }
[ -d "${pipx_home}/venvs" ] && [ ! -L "${pipx_home}/venvs" ] ||
  { printf "%s\n" "Digital Assets pipx venv directory is missing or symbolic" >&2; exit 1; }
[ -d "${pipx_home}/venvs/pdf2docx" ] && [ ! -L "${pipx_home}/venvs/pdf2docx" ] ||
  { printf "%s\n" "Digital Assets pdf2docx environment is missing or symbolic" >&2; exit 1; }
[ -d "${pipx_home}/venvs/pdf2docx/bin" ] && [ ! -L "${pipx_home}/venvs/pdf2docx/bin" ] ||
  { printf "%s\n" "Digital Assets pdf2docx bin directory is missing or symbolic" >&2; exit 1; }
[ -x "$python" ] ||
  { printf "%s\n" "Digital Assets pdf2docx Python interpreter is missing or not executable" >&2; exit 1; }

unsafe_node=$(
  __INSTALLER_PATH_DIR_USR_BIN__/find "$root" -xdev \( ! -type d -a ! -type f -a ! -type l \) -print -quit
) || {
  printf "%s\n" "Digital Assets Python node inspection failed" >&2
  exit 1
}
[ -z "$unsafe_node" ] || {
  printf "%s\n" "Digital Assets Python environment contains an unsupported filesystem node" >&2
  exit 1
}
unsafe_link=$(
  __INSTALLER_PATH_DIR_USR_BIN__/find "$root" -xdev -type l \
    ! -exec __INSTALLER_PATH_DIR_BIN__/sh -eu -c '"'"'
root=$1
shift
for link_path; do
  [ -L "$link_path" ] || exit 1
  resolved_path=$(__INSTALLER_PATH_DIR_USR_BIN__/readlink -f -- "$link_path") || exit 1
  case "$resolved_path" in
    "$root"/*|__INSTALLER_PATH_DIR_USR_BIN__/python3|__INSTALLER_PATH_DIR_USR_BIN__/python3.[0-9]*) ;;
    *) exit 1 ;;
  esac
done
'"'"' sh "$root" {} \; -print -quit
) || {
  printf "%s\n" "Digital Assets Python symbolic-link inspection failed" >&2
  exit 1
}
[ -z "$unsafe_link" ] || {
  printf "%s\n" "Digital Assets Python environment has an unsafe symbolic-link target" >&2
  exit 1
}

__INSTALLER_PATH_DIR_USR_BIN__/find "$root" -xdev -type d -exec __INSTALLER_PATH_DIR_USR_BIN__/chown root:root {} +
__INSTALLER_PATH_DIR_USR_BIN__/find "$root" -xdev -type f -exec __INSTALLER_PATH_DIR_USR_BIN__/chown root:root {} +
__INSTALLER_PATH_DIR_USR_BIN__/find "$root" -xdev -type l -exec __INSTALLER_PATH_DIR_USR_BIN__/chown -h root:root {} +
__INSTALLER_PATH_DIR_USR_BIN__/find "$root" -xdev -type d -exec __INSTALLER_PATH_DIR_USR_BIN__/chmod 0755 {} +
__INSTALLER_PATH_DIR_USR_BIN__/find "$root" -xdev -type f -exec __INSTALLER_PATH_DIR_USR_BIN__/chmod u-s,g-s,go-w {} +

unsafe_path=$(
  __INSTALLER_PATH_DIR_USR_BIN__/find "$root" -xdev \( -type d -o -type f \) \
    \( ! -user root -o ! -group root -o -perm /022 -o -perm /6000 \) -print -quit
) || {
  printf "%s\n" "Digital Assets Python ownership inspection failed" >&2
  exit 1
}
[ -z "$unsafe_path" ] || {
  printf "%s\n" "Digital Assets Python environment has unsafe ownership or permissions" >&2
  exit 1
}
unsafe_link_owner=$(
  __INSTALLER_PATH_DIR_USR_BIN__/find "$root" -xdev -type l \
    \( ! -user root -o ! -group root \) -print -quit
) || {
  printf "%s\n" "Digital Assets Python symbolic-link ownership inspection failed" >&2
  exit 1
}
[ -z "$unsafe_link_owner" ] || {
  printf "%s\n" "Digital Assets Python environment has unsafe symbolic-link ownership" >&2
  exit 1
}

resolved_python=$(__INSTALLER_PATH_DIR_USR_BIN__/readlink -f -- "$python") || exit 1
case "$resolved_python" in
  __INSTALLER_PATH_DIR_USR_BIN__/python3|__INSTALLER_PATH_DIR_USR_BIN__/python3.[0-9]*) ;;
  *)
    printf "%s\n" "Digital Assets Python interpreter does not resolve to the managed system Python" >&2
    exit 1
    ;;
esac
' sh \
    "$digital_assets_root" \
    "$digital_assets_pipx_home" \
    "$digital_assets_pipx_bin_dir" \
    "$digital_assets_pipx_man_dir" \
    "$digital_assets_python"
}

desktop_digital_assets_install_python_tools() {
  desktop_digital_assets_validate_policy

  digital_assets_root=__INSTALLER_PATH_DIR_USR_LOCAL__/lib/digital-assets
  digital_assets_pipx_home="${digital_assets_root}/pipx"
  digital_assets_pipx_bin_dir="${digital_assets_root}__INSTALLER_PATH_DIR_BIN__"
  digital_assets_pipx_man_dir="${digital_assets_root}/man"
  digital_assets_build_home="${digital_assets_root}/.pipx-build-home"
  digital_assets_build_account=installer-pipx-build
  digital_assets_python="${digital_assets_pipx_home}/venvs/pdf2docx/bin/python"

  for digital_assets_path in \
    "$digital_assets_root" \
    "$digital_assets_pipx_home" \
    "$digital_assets_pipx_bin_dir" \
    "$digital_assets_pipx_man_dir" \
    "$digital_assets_build_home"
  do
    [ ! -L "${TARGET_ROOT}${digital_assets_path}" ] ||
      desktop_digital_assets_fail "managed Digital Assets path must not be a symbolic link: ${digital_assets_path}"
  done

  install -d -m 0755 \
    "${TARGET_ROOT}${digital_assets_root}" \
    "${TARGET_ROOT}${digital_assets_pipx_home}" \
    "${TARGET_ROOT}${digital_assets_pipx_bin_dir}" \
    "${TARGET_ROOT}${digital_assets_pipx_man_dir}" \
    "${TARGET_ROOT}${digital_assets_build_home}"
  desktop_transient_pipx_build_account_prepare \
    "$digital_assets_build_account" \
    "$digital_assets_build_home" \
    "$digital_assets_pipx_home" \
    "$digital_assets_pipx_bin_dir" \
    "$digital_assets_pipx_man_dir"

  digital_assets_wheel_links=
  digital_assets_offline_mode=$(source_installation_mode_effective) || installer_fatal 'invalid installation mode'
  digital_assets_no_index=0
  digital_assets_binary_policy=:none:
  if [ "$digital_assets_offline_mode" = offline ]; then
    digital_assets_no_index=1
    digital_assets_binary_policy=:all:
  fi
  if digital_assets_wheel_links=$(desktop_python_wheelhouse_prepare digital-assets isolated \
      "$digital_assets_build_account" "$digital_assets_build_home" \
      'pdf2docx==0.5.13' 'pymupdf4llm==1.28.0'); then
    :
  else
    wheel_status=$?
    [ "$wheel_status" -ne 76 ] || installer_fatal_status 76 'Python wheel acquisition outcome unknown'
    digital_assets_wheel_links=
    [ "$digital_assets_offline_mode" != offline ] || installer_fatal 'required offline Python wheelhouse unavailable'
  fi
  if desktop_python_wheelhouse_local_only "$digital_assets_wheel_links"; then
    digital_assets_no_index=1
    digital_assets_binary_policy=:all:
  fi

  # Build as a dedicated non-login account, not as installer root or the
  # eventual desktop account. It receives a private build home while the
  # root-owned sealing step makes the shared runtime immutable before first
  # login.
  if ! attempt_in_target "install pinned PDF conversion tools with pipx" \
    __INSTALLER_PATH_DIR_USR_BIN__/timeout \
      --signal=TERM \
      --kill-after=15s \
      900s \
      __INSTALLER_PATH_DIR_USR_SBIN__/runuser \
        -u "$digital_assets_build_account" \
        -- \
        __INSTALLER_PATH_DIR_USR_BIN__/env -i \
          HOME="$digital_assets_build_home" \
          USER="$digital_assets_build_account" \
          LOGNAME="$digital_assets_build_account" \
          PATH="__INSTALLER_PATH_DIR_USR_LOCAL__/bin:__INSTALLER_PATH_DIR_USR_BIN__:__INSTALLER_PATH_DIR_BIN__:$digital_assets_pipx_bin_dir" \
          TMPDIR="$digital_assets_build_home/tmp" \
          XDG_CACHE_HOME="$digital_assets_build_home/cache" \
          XDG_CONFIG_HOME="$digital_assets_build_home/config" \
          XDG_DATA_HOME="$digital_assets_build_home/data" \
          XDG_STATE_HOME="$digital_assets_build_home/state" \
          PIPX_HOME="$digital_assets_pipx_home" \
          PIPX_BIN_DIR="$digital_assets_pipx_bin_dir" \
          PIPX_MAN_DIR="$digital_assets_pipx_man_dir" \
          PIPX_DEFAULT_PYTHON=__INSTALLER_PATH_DIR_USR_BIN__/python3 \
          PIP_CONFIG_FILE=__INSTALLER_PATH_DIR_DEV__/null \
          PIP_DISABLE_PIP_VERSION_CHECK=1 \
          PIP_CACHE_DIR="$digital_assets_build_home/cache/pip" \
          PIP_FIND_LINKS="$digital_assets_wheel_links" \
          PIP_NO_INDEX="$digital_assets_no_index" \
          PIPX_DISABLE_SHARED_LIBS_AUTO_UPGRADE="$digital_assets_no_index" \
          PIP_ONLY_BINARY="$digital_assets_binary_policy" \
          PIP_NO_INPUT=1 \
          PYTHONNOUSERSITE=1 \
          PIP_DEFAULT_TIMEOUT=30 \
          PIP_RETRIES=3 \
          __INSTALLER_PATH_DIR_USR_BIN__/pipx \
            install \
            --force \
            --python __INSTALLER_PATH_DIR_USR_BIN__/python3 \
            "pdf2docx==0.5.13"
  then
    desktop_digital_assets_fail "pdf2docx pipx installation failed or timed out"
  fi

  if ! attempt_in_target "inject pinned PyMuPDF4LLM into PDF conversion tools" \
    __INSTALLER_PATH_DIR_USR_BIN__/timeout \
      --signal=TERM \
      --kill-after=15s \
      900s \
      __INSTALLER_PATH_DIR_USR_SBIN__/runuser \
        -u "$digital_assets_build_account" \
        -- \
        __INSTALLER_PATH_DIR_USR_BIN__/env -i \
          HOME="$digital_assets_build_home" \
          USER="$digital_assets_build_account" \
          LOGNAME="$digital_assets_build_account" \
          PATH="__INSTALLER_PATH_DIR_USR_LOCAL__/bin:__INSTALLER_PATH_DIR_USR_BIN__:__INSTALLER_PATH_DIR_BIN__:$digital_assets_pipx_bin_dir" \
          TMPDIR="$digital_assets_build_home/tmp" \
          XDG_CACHE_HOME="$digital_assets_build_home/cache" \
          XDG_CONFIG_HOME="$digital_assets_build_home/config" \
          XDG_DATA_HOME="$digital_assets_build_home/data" \
          XDG_STATE_HOME="$digital_assets_build_home/state" \
          PIPX_HOME="$digital_assets_pipx_home" \
          PIPX_BIN_DIR="$digital_assets_pipx_bin_dir" \
          PIPX_MAN_DIR="$digital_assets_pipx_man_dir" \
          PIPX_DEFAULT_PYTHON=__INSTALLER_PATH_DIR_USR_BIN__/python3 \
          PIP_CONFIG_FILE=__INSTALLER_PATH_DIR_DEV__/null \
          PIP_DISABLE_PIP_VERSION_CHECK=1 \
          PIP_CACHE_DIR="$digital_assets_build_home/cache/pip" \
          PIP_FIND_LINKS="$digital_assets_wheel_links" \
          PIP_NO_INDEX="$digital_assets_no_index" \
          PIPX_DISABLE_SHARED_LIBS_AUTO_UPGRADE="$digital_assets_no_index" \
          PIP_ONLY_BINARY="$digital_assets_binary_policy" \
          PIP_NO_INPUT=1 \
          PYTHONNOUSERSITE=1 \
          PIP_DEFAULT_TIMEOUT=30 \
          PIP_RETRIES=3 \
          __INSTALLER_PATH_DIR_USR_BIN__/pipx \
            inject \
            --force \
            pdf2docx \
            "pymupdf4llm==1.28.0"
  then
    desktop_digital_assets_fail "pymupdf4llm pipx injection failed or timed out"
  fi

  desktop_transient_pipx_build_account_destroy \
    "$digital_assets_build_account" \
    "$digital_assets_build_home"
  desktop_python_wheelhouse_release "$digital_assets_wheel_links" || desktop_digital_assets_fail "wheelhouse cleanup failed"
  desktop_digital_assets_seal_python_tools \
    "$digital_assets_root" \
    "$digital_assets_pipx_home" \
    "$digital_assets_pipx_bin_dir" \
    "$digital_assets_pipx_man_dir" \
    "$digital_assets_python"

  desktop_log \
    "installed_digital_assets_python_tools build_user=${digital_assets_build_account} runtime_owner=root execution_user=${ACCOUNT_USERNAME} pdf2docx=0.5.13 pymupdf4llm=1.28.0"
}

desktop_install_digital_assets() {
  [ -n "${DIGITAL_ASSETS_TARGET_ARCHITECTURE:-}" ] ||
    desktop_digital_assets_preflight_target_architecture

  desktop_digital_assets_install_release_tool \
    pdfcpu \
    "$DIGITAL_ASSETS_PDFCPU_VERSION" \
    "$DIGITAL_ASSETS_PDFCPU_URL" \
    "$DIGITAL_ASSETS_PDFCPU_SHA256" \
    "$DIGITAL_ASSETS_PDFCPU_MAXIMUM_EXTRACTED_BYTES" \
    "$DIGITAL_ASSETS_PDFCPU_MAXIMUM_MEMBERS" \
    version
  desktop_digital_assets_install_release_tool \
    typst \
    "$DIGITAL_ASSETS_TYPST_VERSION" \
    "$DIGITAL_ASSETS_TYPST_URL" \
    "$DIGITAL_ASSETS_TYPST_SHA256" \
    "$DIGITAL_ASSETS_TYPST_MAXIMUM_EXTRACTED_BYTES" \
    "$DIGITAL_ASSETS_TYPST_MAXIMUM_MEMBERS" \
    --version
  desktop_digital_assets_install_python_tools
}
