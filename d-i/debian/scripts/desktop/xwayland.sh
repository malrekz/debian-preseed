#!/bin/sh
# Private Xwayland package payloads. This file is sourced, not executed.
#
# Debian ships Xwayland's common data in xserver-common. There is no separate
# xwayland-common binary package.
#
# Forky keeps Xwayland, xserver-common and x11-xkb-utils private. Trixie may
# install those packages to satisfy native compositor/keyboard dependencies.
# The private runtime and its application eligibility remain the same.
# Pinned server/common/cursor/keyboard packages use Debian Snapshot. The
# private X11/XCB and keyboard-tool library closure is acquired in one
# authenticated APT batch and extracted into __INSTALLER_PATH_DIR_OPT__/xwayland.
# Core libc, graphics-driver and Wayland libraries remain target ABI-owned;
# verify the actual loader resolution before publishing the private tree.

XWAYLAND_PRIVATE_DEPENDENCY_RELEASE=${LABWC_XWAYLAND_PRIVATE_DEPENDENCY_RELEASE:?LABWC_XWAYLAND_PRIVATE_DEPENDENCY_RELEASE must be set}
XWAYLAND_PRIVATE_DEPENDENCY_SPECS='
libfontenc1:libfontenc.so.1
libxau6:libXau.so.6
libxcb-image0:libxcb-image.so.0
libxcb-render-util0:libxcb-render-util.so.0
libxcb-render0:libxcb-render.so.0
libxcb-shm0:libxcb-shm.so.0
libxcb-util1:libxcb-util.so.1
libxcb1:libxcb.so.1
libxcvt0:libxcvt.so.0
libxdmcp6:libXdmcp.so.6
libxfont2:libXfont2.so.2
libxshmfence1:libxshmfence.so.1
libice6:libICE.so.6
libsm6:libSM.so.6
libx11-6:libX11.so.6
libx11-xcb1:libX11-xcb.so.1
libxaw7:libXaw.so.7
libxext6:libXext.so.6
libxkbfile1:libxkbfile.so.1
libxmu6:libXmu.so.6
libxpm4:libXpm.so.4
libxrandr2:libXrandr.so.2
libxrender1:libXrender.so.1
libxt6t64:libXt.so.6
'
readonly \
  XWAYLAND_PRIVATE_DEPENDENCY_RELEASE \
  XWAYLAND_PRIVATE_DEPENDENCY_SPECS

desktop_xwayland_fail() {
  rm -rf -- "${TARGET_ROOT}${xwayland_work_dir:-/tmp/invalid-xwayland-work-dir}" 2>__INSTALLER_PATH_DIR_DEV__/null || true
  installer_fatal "$*"
}

desktop_xwayland_validate_unsigned_integer() {
  xwayland_value_name=$1
  xwayland_value=$2

  case "$xwayland_value" in
    ''|*[!0-9]*)
      installer_fatal "${xwayland_value_name} must be an unsigned integer"
      ;;
  esac
}

desktop_xwayland_validate_sha256() {
  xwayland_sha_name=$1
  xwayland_sha_value=$2

  case "$xwayland_sha_value" in
    *[!0123456789abcdef]*|'')
      installer_fatal "${xwayland_sha_name} must contain lowercase hexadecimal characters"
      ;;
  esac
  [ "${#xwayland_sha_value}" -eq 64 ] ||
    installer_fatal "${xwayland_sha_name} must contain 64 characters"
}

desktop_xwayland_validate_token() {
  xwayland_token_name=$1
  xwayland_token_value=$2

  case "$xwayland_token_value" in
    ''|*[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.+:~_-]*)
      installer_fatal "${xwayland_token_name} contains unsupported release syntax"
      ;;
  esac
}

desktop_xwayland_find_first_path() {
  xwayland_find_description=$1
  xwayland_find_output=$2
  shift 2

  if ! find "$@" -print >"$xwayland_find_output"; then
    desktop_xwayland_fail \
      "failed to inspect private Xwayland package payload for ${xwayland_find_description}"
  fi
  if ! xwayland_find_result=$(sed -n '1p' "$xwayland_find_output"); then
    desktop_xwayland_fail \
      "failed to read private Xwayland ${xwayland_find_description} scan results"
  fi
  printf '%s\n' "$xwayland_find_result"
}

desktop_xwayland_validate_policy() {
  : "${LABWC_XWAYLAND_VERSION:?LABWC_XWAYLAND_VERSION must be set}"
  : "${LABWC_XWAYLAND_ARCHITECTURE:?LABWC_XWAYLAND_ARCHITECTURE must be set}"
  : "${LABWC_XWAYLAND_URL:?LABWC_XWAYLAND_URL must be set}"
  : "${LABWC_XWAYLAND_SHA256:?LABWC_XWAYLAND_SHA256 must be set}"
  : "${LABWC_XWAYLAND_COMMON_VERSION:?LABWC_XWAYLAND_COMMON_VERSION must be set}"
  : "${LABWC_XWAYLAND_COMMON_ARCHITECTURE:?LABWC_XWAYLAND_COMMON_ARCHITECTURE must be set}"
  : "${LABWC_XWAYLAND_COMMON_URL:?LABWC_XWAYLAND_COMMON_URL must be set}"
  : "${LABWC_XWAYLAND_COMMON_SHA256:?LABWC_XWAYLAND_COMMON_SHA256 must be set}"
  : "${LABWC_XWAYLAND_XCB_CURSOR_VERSION:?LABWC_XWAYLAND_XCB_CURSOR_VERSION must be set}"
  : "${LABWC_XWAYLAND_XCB_CURSOR_URL:?LABWC_XWAYLAND_XCB_CURSOR_URL must be set}"
  : "${LABWC_XWAYLAND_XCB_CURSOR_SHA256:?LABWC_XWAYLAND_XCB_CURSOR_SHA256 must be set}"
  : "${LABWC_XWAYLAND_XKBCOMP_VERSION:?LABWC_XWAYLAND_XKBCOMP_VERSION must be set}"
  : "${LABWC_XWAYLAND_XKBCOMP_ARCHITECTURE:?LABWC_XWAYLAND_XKBCOMP_ARCHITECTURE must be set}"
  : "${LABWC_XWAYLAND_XKBCOMP_URL:?LABWC_XWAYLAND_XKBCOMP_URL must be set}"
  : "${LABWC_XWAYLAND_XKBCOMP_SHA256:?LABWC_XWAYLAND_XKBCOMP_SHA256 must be set}"
  : "${LABWC_XWAYLAND_RUNTIME_ROOT:?LABWC_XWAYLAND_RUNTIME_ROOT must be set}"

  desktop_xwayland_validate_token LABWC_XWAYLAND_VERSION "$LABWC_XWAYLAND_VERSION"
  desktop_xwayland_validate_token LABWC_XWAYLAND_ARCHITECTURE "$LABWC_XWAYLAND_ARCHITECTURE"
  case "$LABWC_XWAYLAND_URL" in https://*/*) ;; *) installer_fatal "LABWC_XWAYLAND_URL must be an HTTPS package URL" ;; esac
  desktop_xwayland_validate_sha256 LABWC_XWAYLAND_SHA256 "$LABWC_XWAYLAND_SHA256"

  desktop_xwayland_validate_token LABWC_XWAYLAND_COMMON_VERSION "$LABWC_XWAYLAND_COMMON_VERSION"
  desktop_xwayland_validate_token LABWC_XWAYLAND_COMMON_ARCHITECTURE "$LABWC_XWAYLAND_COMMON_ARCHITECTURE"
  case "$LABWC_XWAYLAND_COMMON_URL" in https://*/*) ;; *) installer_fatal "LABWC_XWAYLAND_COMMON_URL must be an HTTPS package URL" ;; esac
  desktop_xwayland_validate_sha256 \
    LABWC_XWAYLAND_COMMON_SHA256 \
    "$LABWC_XWAYLAND_COMMON_SHA256"

  desktop_xwayland_validate_token LABWC_XWAYLAND_XCB_CURSOR_VERSION "$LABWC_XWAYLAND_XCB_CURSOR_VERSION"
  case "$LABWC_XWAYLAND_XCB_CURSOR_URL" in https://*/*) ;; *) installer_fatal "LABWC_XWAYLAND_XCB_CURSOR_URL must be an HTTPS package URL" ;; esac
  desktop_xwayland_validate_sha256 \
    LABWC_XWAYLAND_XCB_CURSOR_SHA256 \
    "$LABWC_XWAYLAND_XCB_CURSOR_SHA256"

  desktop_xwayland_validate_token LABWC_XWAYLAND_XKBCOMP_VERSION "$LABWC_XWAYLAND_XKBCOMP_VERSION"
  desktop_xwayland_validate_token LABWC_XWAYLAND_XKBCOMP_ARCHITECTURE "$LABWC_XWAYLAND_XKBCOMP_ARCHITECTURE"
  [ "$LABWC_XWAYLAND_XKBCOMP_ARCHITECTURE" = "$LABWC_XWAYLAND_ARCHITECTURE" ] ||
    installer_fatal "LABWC_XWAYLAND_XKBCOMP_ARCHITECTURE must match LABWC_XWAYLAND_ARCHITECTURE"
  case "$LABWC_XWAYLAND_XKBCOMP_URL" in https://*/*) ;; *) installer_fatal "LABWC_XWAYLAND_XKBCOMP_URL must be an HTTPS package URL" ;; esac
  desktop_xwayland_validate_sha256 \
    LABWC_XWAYLAND_XKBCOMP_SHA256 \
    "$LABWC_XWAYLAND_XKBCOMP_SHA256"

  case "$LABWC_XWAYLAND_RUNTIME_ROOT" in
    /|*..*|*//*|*[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._/@%:+,-]*)
      installer_fatal "LABWC_XWAYLAND_RUNTIME_ROOT contains unsupported path syntax"
      ;;
  esac

  [ "$LABWC_XWAYLAND_RUNTIME_ROOT" = "$DIR_OPT/xwayland" ] ||
    installer_fatal "private Xwayland must use the fixed managed runtime root"

  desktop_xwayland_validate_token \
    LABWC_XWAYLAND_PRIVATE_DEPENDENCY_RELEASE \
    "$XWAYLAND_PRIVATE_DEPENDENCY_RELEASE"
}

desktop_xwayland_preflight_target_architecture() {
  desktop_xwayland_validate_policy

  XWAYLAND_TARGET_ARCHITECTURE=$(capture_in_target "detect target architecture for private Xwayland" __INSTALLER_PATH_DIR_USR_BIN__/dpkg --print-architecture)
  [ -n "$XWAYLAND_TARGET_ARCHITECTURE" ] ||
    installer_fatal "target architecture detection returned no output before private Xwayland installation"
  [ "$XWAYLAND_TARGET_ARCHITECTURE" = "$LABWC_XWAYLAND_ARCHITECTURE" ] ||
    installer_fatal "private Xwayland is pinned for ${LABWC_XWAYLAND_ARCHITECTURE}, but the target architecture is ${XWAYLAND_TARGET_ARCHITECTURE}"
}

desktop_xwayland_download_private_deb() {
  xwayland_download_label=$1
  xwayland_download_url=$2
  xwayland_download_path=$3
  xwayland_download_sha256=${4:-}
  xwayland_download_cache_hit=false
  if [ -n "$xwayland_download_sha256" ] &&
     command -v installer_artifact_restore_wait >/dev/null 2>&1 &&
     installer_artifact_restore_wait "$xwayland_download_sha256" "${TARGET_ROOT}$xwayland_download_path" 134217728; then
    xwayland_download_cache_hit=true
    return 0
  fi

  if ! attempt_in_target "download private ${xwayland_download_label} package from Debian Snapshot" \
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
        --max-time 180 \
        --max-redirs 4 \
        --retry 3 \
        --retry-all-errors \
        --user-agent 'unattended-installer-xwayland/1.0' \
        --header 'Accept: application/vnd.debian.binary-package, application/octet-stream;q=0.9, */*;q=0.1' \
        --output "$xwayland_download_path" \
        --url "$xwayland_download_url"
  then
    desktop_xwayland_fail "failed to download private ${xwayland_download_label} package from Debian Snapshot"
  fi
}

# One native APT acquisition owns the complete fixed dependency set. This
# avoids loading the same package indexes and opening the same repository
# connections for every library, without installing any of these packages.
desktop_xwayland_download_repository_debs() (
  architecture=$1
  directory=$2
  case "$architecture" in
    ''|*[!a-z0-9-]*) desktop_xwayland_fail "invalid private Xwayland repository architecture" ;;
  esac
  [ "$directory" = "$xwayland_work_dir/packages" ] ||
    desktop_xwayland_fail "private Xwayland repository download directory is outside the managed work tree"

  set --
  for spec in $XWAYLAND_PRIVATE_DEPENDENCY_SPECS; do
    package=${spec%%:*}
    [ "$package" != "$spec" ] && [ -n "${spec#*:}" ] ||
      desktop_xwayland_fail "malformed private Xwayland dependency specification"
    case "$package" in
      [a-z0-9]*) ;;
      *) desktop_xwayland_fail "invalid private Xwayland repository package name" ;;
    esac
    case "$package" in
      *[!a-z0-9+.-]*) desktop_xwayland_fail "invalid private Xwayland repository package name" ;;
    esac
    for request do
      [ "$request" != "$package:$architecture" ] ||
        desktop_xwayland_fail "duplicate private Xwayland dependency"
    done
    set -- "$@" "$package:$architecture"
  done
  [ "$#" -gt 0 ] || desktop_xwayland_fail "empty private Xwayland dependency set"

  if ! attempt_in_target \
    "download private Xwayland library batch from authenticated ${XWAYLAND_PRIVATE_DEPENDENCY_RELEASE} APT metadata" \
    __INSTALLER_PATH_DIR_USR_BIN__/env -i \
      DEBIAN_FRONTEND=noninteractive \
      HOME=__INSTALLER_PATH_DIR_ROOT_HOME__ \
      LC_ALL=C \
      PATH=__INSTALLER_PATH_DIR_USR_LOCAL__/sbin:__INSTALLER_PATH_DIR_USR_LOCAL__/bin:__INSTALLER_PATH_DIR_USR_SBIN__:__INSTALLER_PATH_DIR_USR_BIN__:__INSTALLER_PATH_DIR_SBIN__:__INSTALLER_PATH_DIR_BIN__ \
      __INSTALLER_PATH_DIR_BIN__/sh -eu -c '
        umask 077
        cd "$1"
        release=$2
        shift 2
        exec __INSTALLER_PATH_DIR_USR_BIN__/apt-get \
          -q \
          -o Acquire::Retries=2 \
          -o Acquire::http::Timeout=30 \
          -o Acquire::https::Timeout=30 \
          -o Acquire::AllowInsecureRepositories=false \
          -o Acquire::AllowDowngradeToInsecureRepositories=false \
          -o APT::Get::AllowUnauthenticated=false \
          -o APT::Install-Recommends=false \
          -o APT::Install-Suggests=false \
          -o APT::Sandbox::User=root \
          -t "$release" \
          download "$@"
      ' \
      xwayland-private-apt-download \
      "$directory" "$XWAYLAND_PRIVATE_DEPENDENCY_RELEASE" "$@"
  then
    desktop_xwayland_fail \
      "failed to download private Xwayland library batch from authenticated ${XWAYLAND_PRIVATE_DEPENDENCY_RELEASE} APT metadata"
  fi
)

# A private directory must contain exactly the expected number of direct
# regular .deb members, including no hidden entries or indirect objects.
# The per-package lookup and native control-field check then establish each
# distinct identity before its archive can be extracted.
desktop_xwayland_assert_repository_batch() (
  set +f
  directory=$1
  [ -d "$directory" ] && [ ! -L "$directory" ] ||
    desktop_xwayland_fail "private Xwayland download directory is invalid"
  count=0
  for member in "$directory"/* "$directory"/.[!.]* "$directory"/..?*; do
    [ -e "$member" ] || [ -L "$member" ] || continue
    [ -f "$member" ] && [ ! -L "$member" ] ||
      desktop_xwayland_fail "private Xwayland download contains an indirect or nonregular member"
    case "${member##*/}" in
      .*|*[!a-zA-Z0-9._+~:%-]*) desktop_xwayland_fail "invalid private Xwayland archive filename" ;;
      *.deb) ;;
      *) desktop_xwayland_fail "unexpected private Xwayland download member" ;;
    esac
    count=$((count+1))
  done
  # The readonly specification contains one package:library word per package.
  # shellcheck disable=SC2086
  set -- $XWAYLAND_PRIVATE_DEPENDENCY_SPECS
  [ "$count" -eq "$#" ] ||
    desktop_xwayland_fail "private Xwayland download produced $count entries instead of $#"
)

desktop_xwayland_repository_deb_for() (
  set +f
  directory=$1
  package=$2
  # APT encodes version (including any epoch) in the basename. Package names
  # cannot contain underscores, so the exact package prefix is unambiguous.
  set -- "$directory/${package}_"*.deb
  [ "$#" -eq 1 ] && [ -f "$1" ] && [ ! -L "$1" ] ||
    desktop_xwayland_fail "private $package download must contain exactly one matching archive"
  printf '%s\n' "$1"
)

desktop_xwayland_validate_repository_deb() {
  xwayland_repository_deb=$1
  xwayland_repository_deb_host=$2
  xwayland_repository_expected_package=$3
  xwayland_repository_expected_architecture=$4

  xwayland_repository_identity=$(capture_target_deb_identity "$xwayland_repository_deb") ||
    desktop_xwayland_fail "failed to read private repository Debian archive identity"
  IFS='|' read -r xwayland_repository_package xwayland_repository_version xwayland_repository_architecture <<EOF_DEB_IDENTITY
$xwayland_repository_identity
EOF_DEB_IDENTITY
  [ "$xwayland_repository_package" = "$xwayland_repository_expected_package" ] ||
    desktop_xwayland_fail \
      "downloaded private repository package has unexpected Package: ${xwayland_repository_package:-unset}"
  [ -n "$xwayland_repository_version" ] ||
    desktop_xwayland_fail \
      "downloaded ${xwayland_repository_expected_package} package has no Version"
  [ "$xwayland_repository_architecture" = "$xwayland_repository_expected_architecture" ] ||
    desktop_xwayland_fail \
      "downloaded ${xwayland_repository_expected_package} package has unexpected Architecture: ${xwayland_repository_architecture:-unset}"
  xwayland_repository_sha256=$(
    capture_in_target \
      "hash private ${xwayland_repository_expected_package} package" \
      __INSTALLER_PATH_DIR_USR_BIN__/sha256sum \
      "$xwayland_repository_deb" |
      awk '{print $1}'
  )
  desktop_xwayland_validate_sha256 \
    "private ${xwayland_repository_expected_package} package SHA-256" \
    "$xwayland_repository_sha256"
  XWAYLAND_PRIVATE_PACKAGE_VERSION=$xwayland_repository_version
  XWAYLAND_PRIVATE_PACKAGE_ARCHITECTURE=$xwayland_repository_architecture
  XWAYLAND_PRIVATE_PACKAGE_SHA256=$xwayland_repository_sha256
}

desktop_xwayland_extract_private_deb() {
  xwayland_extract_label=$1
  xwayland_extract_deb=$2
  xwayland_extract_directory=$3

  if ! attempt_in_target \
    "extract private ${xwayland_extract_label} package" \
    __INSTALLER_PATH_DIR_USR_BIN__/dpkg-deb \
    -x \
    "$xwayland_extract_deb" \
    "$xwayland_extract_directory"
  then
    desktop_xwayland_fail \
      "failed to extract the private ${xwayland_extract_label} package"
  fi
}

desktop_xwayland_extract_private_debs() {
  xwayland_extract_batch_label=$1
  xwayland_extract_directory=$2
  shift 2

  [ "$#" -gt 0 ] || desktop_xwayland_fail "empty private ${xwayland_extract_batch_label} extraction batch"
  case "$xwayland_extract_directory" in
    /*) ;;
    *) desktop_xwayland_fail "private Xwayland extraction directory must be absolute" ;;
  esac
  for xwayland_extract_deb do
    case "$xwayland_extract_deb" in
      /*) ;;
      *) desktop_xwayland_fail "private Xwayland archive path must be absolute: ${xwayland_extract_deb:-unset}" ;;
    esac
  done

  if ! attempt_in_target \
    "extract private ${xwayland_extract_batch_label} packages" \
    __INSTALLER_PATH_DIR_BIN__/sh -eu -c '
      extract_dir=$1
      shift
      for deb do
        __INSTALLER_PATH_DIR_USR_BIN__/dpkg-deb -x "$deb" "$extract_dir"
      done
    ' \
    xwayland-private-extract \
    "$xwayland_extract_directory" \
    "$@"
  then
    desktop_xwayland_fail \
      "failed to extract private ${xwayland_extract_batch_label} packages"
  fi
  unset xwayland_extract_batch_label xwayland_extract_deb xwayland_extract_directory
}

# Read Package, Version, Architecture and SHA-256 for the entire private
# repository archive batch in one in-target round-trip instead of two per .deb.
desktop_xwayland_inspect_repository_debs() (
  [ "$#" -gt 0 ] || desktop_xwayland_fail "empty private Xwayland inspection batch"
  for deb do
    case "$deb" in
      /*) ;;
      *) desktop_xwayland_fail "private Xwayland archive path must be absolute: ${deb:-unset}" ;;
    esac
  done
  raw=$(
    capture_in_target \
      "inspect and hash private Xwayland library batch" \
      __INSTALLER_PATH_DIR_BIN__/sh -eu -c '
        for deb do
          printf "DEB %s\n" "$deb"
          fields=$(__INSTALLER_PATH_DIR_USR_BIN__/dpkg-deb -f "$deb" Package Version Architecture)
          printf "%s\n" "$fields"
          hash_line=$(__INSTALLER_PATH_DIR_USR_BIN__/sha256sum "$deb")
          printf "SHA256 %s\n" "${hash_line%% *}"
        done
      ' \
      xwayland-private-inspect \
      "$@"
  ) || desktop_xwayland_fail "failed to inspect private repository Debian archive batch"

  printf '%s\n' "$raw" | LC_ALL=C awk '
    function flush_record() {
      if (!in_rec) return
      if (np != 1 || nv != 1 || na != 1 || ns != 1) { bad = 1; exit 1 }
      printf "%s|%s|%s|%s|%s\n", d, p, v, a, s
      in_rec = 0; d = ""; p = ""; v = ""; a = ""; s = ""
      np = 0; nv = 0; na = 0; ns = 0
    }
    /^DEB \/[A-Za-z0-9._\/+~:%-]+$/ {
      flush_record()
      in_rec = 1
      d = substr($0, 5)
      next
    }
    in_rec && /^Package: [a-z0-9][a-z0-9+.-]*$/ { p = substr($0, 10); np++; next }
    in_rec && /^Version: [0-9][0-9A-Za-z.+:~-]*$/ { v = substr($0, 10); nv++; next }
    in_rec && /^Architecture: [a-z0-9][a-z0-9-]*$/ { a = substr($0, 15); na++; next }
    in_rec && /^SHA256 [0-9a-f]+$/ && length($2) == 64 { s = $2; ns++; next }
    { bad = 1; exit 1 }
    END {
      if (bad) exit 1
      flush_record()
      if (bad) exit 1
    }
  '
)

desktop_xwayland_validate_repository_records() {
  xwayland_rec_expected_arch=$1
  xwayland_rec_payload=$2
  shift 2

  xwayland_rec_pairs=''
  for xwayland_rec_spec in $XWAYLAND_PRIVATE_DEPENDENCY_SPECS; do
    [ "$#" -gt 0 ] || desktop_xwayland_fail "private repository archive list is shorter than dependency specification"
    xwayland_rec_expected_pkg=${xwayland_rec_spec%%:*}
    xwayland_rec_pairs="${xwayland_rec_pairs}${xwayland_rec_expected_pkg}|$1
"
    shift
  done
  [ "$#" -eq 0 ] || desktop_xwayland_fail "private repository archive list has unexpected extra paths"

  case "$-" in
    *f*) xwayland_restore_noglob=false ;;
    *) set -f; xwayland_restore_noglob=true ;;
  esac
  xwayland_saved_ifs=$IFS
  IFS='
'
  # shellcheck disable=SC2086
  set -- $xwayland_rec_pairs
  IFS=$xwayland_saved_ifs
  [ "$xwayland_restore_noglob" = false ] || set +f

  xwayland_rec_seen=0
  while IFS='|' read -r \
    xwayland_rec_deb \
    xwayland_rec_pkg \
    xwayland_rec_ver \
    xwayland_rec_arch \
    xwayland_rec_sha256
  do
    [ -n "$xwayland_rec_deb" ] || continue
    [ "$#" -gt 0 ] || desktop_xwayland_fail "unexpected extra private repository archive metadata record"
    xwayland_rec_pair=$1
    shift
    xwayland_rec_expected_pkg=${xwayland_rec_pair%%|*}
    xwayland_rec_expected_deb=${xwayland_rec_pair#*|}
    [ "$xwayland_rec_deb" = "$xwayland_rec_expected_deb" ] ||
      desktop_xwayland_fail "private repository archive metadata path mismatch: ${xwayland_rec_deb}"
    [ "$xwayland_rec_pkg" = "$xwayland_rec_expected_pkg" ] ||
      desktop_xwayland_fail \
        "downloaded private repository package has unexpected Package: ${xwayland_rec_pkg:-unset}"
    [ -n "$xwayland_rec_ver" ] ||
      desktop_xwayland_fail \
        "downloaded ${xwayland_rec_expected_pkg} package has no Version"
    [ "$xwayland_rec_arch" = "$xwayland_rec_expected_arch" ] ||
      desktop_xwayland_fail \
        "downloaded ${xwayland_rec_expected_pkg} package has unexpected Architecture: ${xwayland_rec_arch:-unset}"
    desktop_xwayland_validate_sha256 \
      "private ${xwayland_rec_expected_pkg} package SHA-256" \
      "$xwayland_rec_sha256"
    desktop_xwayland_append_package_receipt \
      "$xwayland_rec_pkg" \
      "$xwayland_rec_ver" \
      "$xwayland_rec_arch" \
      "$xwayland_rec_sha256" \
      apt-metadata
    xwayland_rec_seen=$((xwayland_rec_seen + 1))
  done <<EOF_REPOSITORY_RECORDS
$xwayland_rec_payload
EOF_REPOSITORY_RECORDS

  [ "$#" -eq 0 ] || desktop_xwayland_fail "private repository archive batch metadata is incomplete"
  [ "$xwayland_rec_seen" -gt 0 ] || desktop_xwayland_fail "private repository archive batch metadata is empty"
  unset \
    xwayland_rec_arch \
    xwayland_rec_deb \
    xwayland_rec_expected_arch \
    xwayland_rec_expected_deb \
    xwayland_rec_expected_pkg \
    xwayland_rec_pair \
    xwayland_rec_pairs \
    xwayland_rec_payload \
    xwayland_rec_pkg \
    xwayland_rec_seen \
    xwayland_rec_sha256 \
    xwayland_rec_spec \
    xwayland_rec_ver \
    xwayland_restore_noglob \
    xwayland_saved_ifs
}

desktop_xwayland_validate_and_extract_repository_debs() {
  xwayland_batch_root_host=$1
  xwayland_batch_arch=$2
  xwayland_batch_extract_dir=$3

  set --
  for xwayland_private_dependency_spec in $XWAYLAND_PRIVATE_DEPENDENCY_SPECS; do
    xwayland_private_dependency_package=${xwayland_private_dependency_spec%%:*}
    xwayland_private_dependency_library=${xwayland_private_dependency_spec#*:}
    [ "$xwayland_private_dependency_package" != "$xwayland_private_dependency_spec" ] ||
      desktop_xwayland_fail \
        "private Xwayland dependency specification is malformed: ${xwayland_private_dependency_spec}"

    xwayland_repository_deb_host=$(
      desktop_xwayland_repository_deb_for \
        "$xwayland_batch_root_host" "$xwayland_private_dependency_package"
    ) || desktop_xwayland_fail "missing private $xwayland_private_dependency_package archive"
    case "$xwayland_repository_deb_host" in
      "$xwayland_batch_root_host"/*.deb) ;;
      *)
        desktop_xwayland_fail \
          "private $xwayland_private_dependency_package package escaped its managed download directory"
        ;;
    esac
    xwayland_repository_deb=${xwayland_repository_deb_host#${TARGET_ROOT}}
    set -- "$@" "$xwayland_repository_deb"
  done
  [ "$#" -gt 0 ] || desktop_xwayland_fail "empty private Xwayland dependency set"

  xwayland_repository_records=$(desktop_xwayland_inspect_repository_debs "$@") ||
    desktop_xwayland_fail "failed to inspect private repository Debian archive batch"

  desktop_xwayland_validate_repository_records \
    "$xwayland_batch_arch" \
    "$xwayland_repository_records" \
    "$@"

  desktop_xwayland_extract_private_debs \
    "Xwayland repository library" \
    "$xwayland_batch_extract_dir" \
    "$@"

  unset \
    xwayland_batch_arch \
    xwayland_batch_extract_dir \
    xwayland_batch_root_host \
    xwayland_private_dependency_library \
    xwayland_private_dependency_package \
    xwayland_private_dependency_spec \
    xwayland_repository_deb \
    xwayland_repository_deb_host \
    xwayland_repository_records
}

desktop_xwayland_validate_extracted_library() {
  xwayland_private_library_directory=$1
  xwayland_private_library_name=$2
  xwayland_private_library_path="${xwayland_private_library_directory}/${xwayland_private_library_name}"

  case "$xwayland_private_library_name" in
    ''|*/*|*[!A-Za-z0-9._-]*)
      desktop_xwayland_fail \
        "private Xwayland library name is invalid: ${xwayland_private_library_name:-unset}"
      ;;
  esac

  if [ -L "$xwayland_private_library_path" ]; then
    if ! xwayland_private_library_target=$(readlink -f -- "$xwayland_private_library_path"); then
      desktop_xwayland_fail \
        "private Xwayland library has an unreadable target: ${xwayland_private_library_name}"
    fi
    case "$xwayland_private_library_target" in
      "$xwayland_private_library_directory"/*) ;;
      *)
        desktop_xwayland_fail \
          "private Xwayland library target escapes its managed directory: ${xwayland_private_library_name}"
        ;;
    esac
    [ -f "$xwayland_private_library_target" ] &&
      [ ! -L "$xwayland_private_library_target" ] &&
      [ -r "$xwayland_private_library_target" ] ||
      desktop_xwayland_fail \
        "private Xwayland library target is not a readable regular file: ${xwayland_private_library_name}"
  elif [ -f "$xwayland_private_library_path" ] &&
    [ -r "$xwayland_private_library_path" ]
  then
    :
  else
    desktop_xwayland_fail \
      "private Xwayland runtime is missing ${xwayland_private_library_name}"
  fi
}

desktop_xwayland_prepare_private_deb() {
  xwayland_private_deb=$1
  xwayland_private_deb_host=$2
  xwayland_private_expected_package=$3
  xwayland_private_expected_version=$4
  xwayland_private_expected_architecture=$5
  xwayland_private_expected_sha256=$6
  xwayland_private_url=$7

  [ "$xwayland_private_deb_host" = "${TARGET_ROOT}$xwayland_private_deb" ] ||
    desktop_xwayland_fail "private archive target and host paths disagree"
  desktop_xwayland_download_private_deb "$xwayland_private_expected_package" \
    "$xwayland_private_url" "$xwayland_private_deb" "$xwayland_private_expected_sha256" ||
    desktop_xwayland_fail "failed to acquire private Debian archive"

  [ -f "$xwayland_private_deb_host" ] && [ ! -L "$xwayland_private_deb_host" ] ||
    desktop_xwayland_fail "private Xwayland download is missing package: ${xwayland_private_expected_package}"

  # A successful restore authenticated the exact private staged bytes.
  # Fresh network downloads still require the same configured SHA-256 pin.
  if [ "$xwayland_download_cache_hit" = true ]; then
    xwayland_private_deb_sha256=$xwayland_private_expected_sha256
  else
    xwayland_private_deb_sha256=$(
      capture_in_target "hash private ${xwayland_private_expected_package} package" __INSTALLER_PATH_DIR_USR_BIN__/sha256sum "$xwayland_private_deb" |
        awk '{print $1}'
    )
    [ "$xwayland_private_deb_sha256" = "$xwayland_private_expected_sha256" ] ||
      desktop_xwayland_fail "downloaded ${xwayland_private_expected_package} package SHA-256 does not match the pinned Debian package"
  fi

  xwayland_private_identity=$(capture_target_deb_identity "$xwayland_private_deb") ||
    desktop_xwayland_fail "failed to read private Debian archive identity"
  IFS='|' read -r xwayland_private_package xwayland_private_version xwayland_private_architecture <<EOF_DEB_IDENTITY
$xwayland_private_identity
EOF_DEB_IDENTITY
  [ "$xwayland_private_package" = "$xwayland_private_expected_package" ] ||
    desktop_xwayland_fail "downloaded private package has unexpected Package: ${xwayland_private_package:-unset}"
  [ "$xwayland_private_version" = "$xwayland_private_expected_version" ] ||
    desktop_xwayland_fail "downloaded ${xwayland_private_expected_package} package has unexpected Version: ${xwayland_private_version:-unset}"
  [ "$xwayland_private_architecture" = "$xwayland_private_expected_architecture" ] ||
    desktop_xwayland_fail "downloaded ${xwayland_private_expected_package} package has unexpected Architecture: ${xwayland_private_architecture:-unset}"

  if [ "$xwayland_download_cache_hit" = false ] &&
     command -v installer_artifact_publish_verified >/dev/null 2>&1; then
    installer_artifact_publish_verified "$xwayland_private_expected_sha256" "$xwayland_private_deb_host" 134217728 || :
  fi
  XWAYLAND_PRIVATE_PACKAGE_SHA256=$xwayland_private_deb_sha256
}

desktop_xwayland_append_package_receipt() {
  xwayland_receipt_package=$1
  xwayland_receipt_version=$2
  xwayland_receipt_architecture=$3
  xwayland_receipt_sha256=$4
  xwayland_receipt_source=$5

  case "$xwayland_receipt_source" in
    snapshot|apt-metadata) ;;
    *) desktop_xwayland_fail "private Xwayland receipt source is invalid: ${xwayland_receipt_source:-unset}" ;;
  esac
  desktop_xwayland_validate_token XWAYLAND_RECEIPT_PACKAGE "$xwayland_receipt_package"
  desktop_xwayland_validate_token XWAYLAND_RECEIPT_VERSION "$xwayland_receipt_version"
  desktop_xwayland_validate_token XWAYLAND_RECEIPT_ARCHITECTURE "$xwayland_receipt_architecture"
  desktop_xwayland_validate_sha256 XWAYLAND_RECEIPT_SHA256 "$xwayland_receipt_sha256"
  [ -n "${xwayland_receipt_work_host:-}" ] &&
    [ -f "$xwayland_receipt_work_host" ] &&
    [ ! -L "$xwayland_receipt_work_host" ] ||
    desktop_xwayland_fail 'private Xwayland package receipt workspace is unavailable'
  printf '%s\t%s\t%s\t%s\t%s\n' \
    "$xwayland_receipt_package" \
    "$xwayland_receipt_version" \
    "$xwayland_receipt_architecture" \
    "$xwayland_receipt_sha256" \
    "$xwayland_receipt_source" >>"$xwayland_receipt_work_host"
}

desktop_xwayland_require_target_package() {
  xwayland_required_package=$1
  xwayland_required_status=$(
    capture_in_target \
      "check target ${xwayland_required_package} runtime for private Xwayland" \
      __INSTALLER_PATH_DIR_USR_BIN__/dpkg-query \
      -W \
      -f='${Status}' \
      "$xwayland_required_package"
  )
  [ "$xwayland_required_status" = "install ok installed" ] ||
    desktop_xwayland_fail "target package is not installed for private Xwayland: ${xwayland_required_package}"
}

desktop_xwayland_require_target_packages() {
  [ "$#" -gt 0 ] || desktop_xwayland_fail "empty required target package set for private Xwayland"
  for xwayland_required_package do
    case "$xwayland_required_package" in
      ''|*[!a-z0-9+.-]*)
        desktop_xwayland_fail "invalid required target package name for private Xwayland: ${xwayland_required_package:-unset}"
        ;;
    esac
  done
  # Query all required target runtime packages in one in-target dpkg-query call
  # instead of spawning a separate chroot round-trip per package.
  # The in-target dpkg-query expands the format tokens; pass them literally.
  # shellcheck disable=SC2016
  xwayland_required_statuses=$(
    capture_in_target \
      "check target runtime packages for private Xwayland" \
      __INSTALLER_PATH_DIR_USR_BIN__/dpkg-query \
      -W \
      -f='${Package}|${Architecture}|${Status}\n' \
      "$@"
  ) || desktop_xwayland_fail "failed to inspect required target packages for private Xwayland"

  xwayland_verified_packages='|'
  while IFS='|' read -r xwayland_seen_package xwayland_seen_arch xwayland_seen_status; do
    [ -n "$xwayland_seen_package" ] || continue
    if [ "$xwayland_seen_status" = "install ok installed" ] &&
       { [ -z "${XWAYLAND_TARGET_ARCHITECTURE:-}" ] ||
         [ "$xwayland_seen_arch" = "$XWAYLAND_TARGET_ARCHITECTURE" ] ||
         [ "$xwayland_seen_arch" = "all" ]; }; then
      case "$xwayland_verified_packages" in
        *"|${xwayland_seen_package}|"*) ;;
        *) xwayland_verified_packages="${xwayland_verified_packages}${xwayland_seen_package}|" ;;
      esac
    fi
  done <<EOF_REQUIRED_PACKAGES
$xwayland_required_statuses
EOF_REQUIRED_PACKAGES

  for xwayland_required_package do
    case "$xwayland_verified_packages" in
      *"|${xwayland_required_package}|"*) ;;
      *)
        desktop_xwayland_fail "target package is not installed for private Xwayland: ${xwayland_required_package}"
        ;;
    esac
  done
  unset \
    xwayland_required_package \
    xwayland_required_statuses \
    xwayland_seen_arch \
    xwayland_seen_package \
    xwayland_seen_status \
    xwayland_verified_packages
}

desktop_xwayland_suite_requires_public_runtime() {
  case "${TARGET_SUITE:?target suite required}" in
    trixie) return 0 ;;
    forky) return 1 ;;
    *) desktop_xwayland_fail "unsupported target suite for Xwayland dependency policy" ;;
  esac
}

# Resolve the real shared-library graph, including transitive dependencies,
# with the target's own dynamic linker. --list does not launch either
# executable's main function. Never put the private path in the installer's
# environment, and never rely on the install host's library resolution.
desktop_xwayland_verify_elf_dependencies() {
  for xwayland_elf in Xwayland xkbcomp; do
    if ! xwayland_link_report=$(capture_in_target \
      "verify private ${xwayland_elf} ELF dependencies" \
      __INSTALLER_PATH_DIR_USR_BIN__/env -i LC_ALL=C \
      __INSTALLER_PATH_DIR_USR_LIB__/x86_64-linux-gnu/ld-linux-x86-64.so.2 \
      --library-path "${xwayland_extract_dir}__INSTALLER_PATH_DIR_USR_LIB__/x86_64-linux-gnu" \
      --list "${xwayland_extract_dir}__INSTALLER_PATH_DIR_USR_BIN__/${xwayland_elf}"); then
      desktop_xwayland_fail "private ${xwayland_elf} ELF dependency resolution failed"
    fi
    case "$xwayland_link_report" in
      ''|*'not found'*) desktop_xwayland_fail "private ${xwayland_elf} ELF dependency graph is incomplete" ;;
    esac
  done
  unset xwayland_elf xwayland_link_report
}

desktop_xwayland_prepare_xkbcomp_overlay() {
  xwayland_system_xkbcomp_host=${TARGET_ROOT}${DIR_USR_BIN}/xkbcomp
  xwayland_xkbcomp_source="${xwayland_extract_host}__INSTALLER_PATH_DIR_USR_BIN__/xkbcomp"
  xwayland_xkbcomp_overlay_directory="${xwayland_extract_host}__INSTALLER_PATH_DIR_USR_LIB__/xkbcomp-overlay"
  xwayland_xkbcomp_overlay_entry="${xwayland_xkbcomp_overlay_directory}/xkbcomp"

  [ -d ${TARGET_ROOT}${DIR_USR_BIN} ] && [ ! -L ${TARGET_ROOT}${DIR_USR_BIN} ] ||
    desktop_xwayland_fail "target __INSTALLER_PATH_DIR_USR_BIN__ is unavailable or unsafe for private Xwayland"
  if ! desktop_xwayland_suite_requires_public_runtime &&
    { [ -e "$xwayland_system_xkbcomp_host" ] || [ -L "$xwayland_system_xkbcomp_host" ]; }
  then
    desktop_xwayland_fail \
      "target __INSTALLER_PATH_DIR_USR_BIN__/xkbcomp must remain absent; x11-xkb-utils must not be installed system-wide"
  fi
  if [ -e "$xwayland_xkbcomp_overlay_directory" ] ||
    [ -L "$xwayland_xkbcomp_overlay_directory" ]
  then
    desktop_xwayland_fail "private xkbcomp overlay directory already exists"
  fi

  install -d -m 0700 "$xwayland_xkbcomp_overlay_directory" ||
    desktop_xwayland_fail "failed to create the private xkbcomp overlay directory"
  ln "$xwayland_xkbcomp_source" "$xwayland_xkbcomp_overlay_entry" ||
    desktop_xwayland_fail "failed to link the private xkbcomp overlay entry"
  chown root:root "$xwayland_xkbcomp_overlay_directory" ||
    desktop_xwayland_fail "failed to normalize private xkbcomp overlay ownership"
  chmod 0555 "$xwayland_xkbcomp_overlay_directory" ||
    desktop_xwayland_fail "failed to lock the private xkbcomp overlay directory"

  [ -f "$xwayland_xkbcomp_overlay_entry" ] &&
    [ ! -L "$xwayland_xkbcomp_overlay_entry" ] &&
    [ -x "$xwayland_xkbcomp_overlay_entry" ] &&
    [ "$xwayland_xkbcomp_source" -ef "$xwayland_xkbcomp_overlay_entry" ] ||
    desktop_xwayland_fail "private xkbcomp overlay entry is not the prepared private executable"

  unset \
    xwayland_system_xkbcomp_host \
    xwayland_xkbcomp_overlay_directory \
    xwayland_xkbcomp_overlay_entry \
    xwayland_xkbcomp_source
}

desktop_xwayland_assert_public_runtime_absent() {
  if desktop_xwayland_suite_requires_public_runtime; then
    # Native Trixie dependencies coexist with the unchanged private runtime.
    # Neither package installation nor this check enables global Xwayland.
    desktop_xwayland_require_target_package xwayland
    desktop_xwayland_require_target_package xserver-common
    desktop_xwayland_require_target_package x11-xkb-utils
    return 0
  fi
  # The in-target dpkg-query expands the format token; pass it literally.
  # shellcheck disable=SC2016
  xwayland_public_status=$(
    capture_in_target \
      "inspect public Xwayland package status" \
      __INSTALLER_PATH_DIR_BIN__/sh -eu -c '
dpkg-query -W -f="\${Status}" xwayland 2>__INSTALLER_PATH_DIR_DEV__/null || true
'
  )
  [ "$xwayland_public_status" != "install ok installed" ] ||
    desktop_xwayland_fail "public xwayland package must not remain installed"
  if [ -e ${TARGET_ROOT}${DIR_USR_BIN}/Xwayland ] || [ -L ${TARGET_ROOT}${DIR_USR_BIN}/Xwayland ]; then
    desktop_xwayland_fail "public __INSTALLER_PATH_DIR_USR_BIN__/Xwayland must not exist"
  fi
  unset xwayland_public_status
}

desktop_xwayland_remove_public_runtime() {
  if desktop_xwayland_suite_requires_public_runtime; then
    desktop_xwayland_assert_public_runtime_absent
    return 0
  fi
  # Skip the ~25s no-op apt-get purge when public xwayland is already absent.
  # The in-target dpkg-query expands the format token; pass it literally.
  # shellcheck disable=SC2016
  xwayland_public_precheck=$(
    capture_in_target \
      "check public Xwayland package status before purge" \
      __INSTALLER_PATH_DIR_BIN__/sh -eu -c '
dpkg-query -W -f="\${Status}" xwayland 2>__INSTALLER_PATH_DIR_DEV__/null || true
'
  )
  case "$xwayland_public_precheck" in
    ''|'unknown ok not-installed'|'deinstall ok not-installed')
      ;;
    *)
      run_in_target_quiet \
        "purge public Xwayland package" \
        __INSTALLER_PATH_DIR_USR_BIN__/env \
          DEBIAN_FRONTEND=noninteractive \
          DEBCONF_NONINTERACTIVE_SEEN=true \
          NEEDRESTART_SUSPEND=1 \
          __INSTALLER_PATH_DIR_USR_BIN__/apt-get \
            -o DPkg::Lock::Timeout=60 \
            -o DPkg::Use-Pty=0 \
            -y \
            purge xwayland
      ;;
  esac
  unset xwayland_public_precheck
  desktop_xwayland_assert_public_runtime_absent
}

desktop_install_xwayland() {
  [ -n "${XWAYLAND_TARGET_ARCHITECTURE:-}" ] || desktop_xwayland_preflight_target_architecture

  desktop_xwayland_remove_public_runtime

  xwayland_work_dir="/tmp/xwayland-install.$$"
  xwayland_extract_dir="${xwayland_work_dir}/extract"
  xwayland_work_host="${TARGET_ROOT}${xwayland_work_dir}"
  xwayland_extract_host="${TARGET_ROOT}${xwayland_extract_dir}"
  xwayland_runtime_host="${TARGET_ROOT}${LABWC_XWAYLAND_RUNTIME_ROOT}"
  xwayland_deb="${xwayland_work_dir}/xwayland.deb"
  xwayland_deb_host="${TARGET_ROOT}${xwayland_deb}"
  xwayland_common_deb="${xwayland_work_dir}/xserver-common.deb"
  xwayland_common_deb_host="${TARGET_ROOT}${xwayland_common_deb}"
  xwayland_xcb_cursor_deb="${xwayland_work_dir}/libxcb-cursor0.deb"
  xwayland_xcb_cursor_deb_host="${TARGET_ROOT}${xwayland_xcb_cursor_deb}"
  xwayland_xkbcomp_deb="${xwayland_work_dir}/x11-xkb-utils.deb"
  xwayland_xkbcomp_deb_host="${TARGET_ROOT}${xwayland_xkbcomp_deb}"
  xwayland_repository_root="${xwayland_work_dir}/packages"
  xwayland_repository_root_host="${TARGET_ROOT}${xwayland_repository_root}"
  xwayland_find_output="${xwayland_work_host}/find-output"
  xwayland_receipt_work_host="${xwayland_work_host}/private-xwayland-package-receipt.tsv"

  rm -rf -- "$xwayland_work_host"
  install -d -m 0700 "$xwayland_extract_host" "$xwayland_repository_root_host"
  {
    printf '%s\n' 'FORMAT=1'
    printf 'RUNTIME_ROOT=%s\n' "$LABWC_XWAYLAND_RUNTIME_ROOT"
    printf '%s\n' 'PACKAGE VERSION ARCHITECTURE SHA256 SOURCE'
  } >"$xwayland_receipt_work_host"
  chmod 0600 "$xwayland_receipt_work_host"

  desktop_xwayland_prepare_private_deb \
    "$xwayland_deb" \
    "$xwayland_deb_host" \
    xwayland \
    "$LABWC_XWAYLAND_VERSION" \
    "$LABWC_XWAYLAND_ARCHITECTURE" \
    "$LABWC_XWAYLAND_SHA256" \
    "$LABWC_XWAYLAND_URL"
  desktop_xwayland_append_package_receipt \
    "$xwayland_private_package" \
    "$xwayland_private_version" \
    "$xwayland_private_architecture" \
    "$xwayland_private_deb_sha256" \
    snapshot

  desktop_xwayland_prepare_private_deb \
    "$xwayland_common_deb" \
    "$xwayland_common_deb_host" \
    xserver-common \
    "$LABWC_XWAYLAND_COMMON_VERSION" \
    "$LABWC_XWAYLAND_COMMON_ARCHITECTURE" \
    "$LABWC_XWAYLAND_COMMON_SHA256" \
    "$LABWC_XWAYLAND_COMMON_URL"
  desktop_xwayland_append_package_receipt \
    "$xwayland_private_package" \
    "$xwayland_private_version" \
    "$xwayland_private_architecture" \
    "$xwayland_private_deb_sha256" \
    snapshot

  desktop_xwayland_prepare_private_deb \
    "$xwayland_xcb_cursor_deb" \
    "$xwayland_xcb_cursor_deb_host" \
    libxcb-cursor0 \
    "$LABWC_XWAYLAND_XCB_CURSOR_VERSION" \
    "$LABWC_XWAYLAND_ARCHITECTURE" \
    "$LABWC_XWAYLAND_XCB_CURSOR_SHA256" \
    "$LABWC_XWAYLAND_XCB_CURSOR_URL"
  desktop_xwayland_append_package_receipt \
    "$xwayland_private_package" \
    "$xwayland_private_version" \
    "$xwayland_private_architecture" \
    "$xwayland_private_deb_sha256" \
    snapshot

  desktop_xwayland_prepare_private_deb \
    "$xwayland_xkbcomp_deb" \
    "$xwayland_xkbcomp_deb_host" \
    x11-xkb-utils \
    "$LABWC_XWAYLAND_XKBCOMP_VERSION" \
    "$LABWC_XWAYLAND_XKBCOMP_ARCHITECTURE" \
    "$LABWC_XWAYLAND_XKBCOMP_SHA256" \
    "$LABWC_XWAYLAND_XKBCOMP_URL"
  desktop_xwayland_append_package_receipt \
    "$xwayland_private_package" \
    "$xwayland_private_version" \
    "$xwayland_private_architecture" \
    "$xwayland_private_deb_sha256" \
    snapshot

  xwayland_depends=$(capture_in_target "read private Xwayland dependencies" __INSTALLER_PATH_DIR_USR_BIN__/dpkg-deb -f "$xwayland_deb" Depends)
  for xwayland_required_dependency in \
    libc6 \
    libdecor-0-0 \
    libdrm2 \
    libei1 \
    libepoxy0 \
    libgbm1 \
    libgcrypt20 \
    libgl1 \
    liboeffis1 \
    libpixman-1-0 \
    libtirpc3t64 \
    libwayland-client0 \
    libxau6 \
    libxcvt0 \
    libxdmcp6 \
    libxfont2 \
    libxshmfence1 \
    xserver-common
  do
    case "$xwayland_depends" in
      *"$xwayland_required_dependency"*) ;;
      *)
        desktop_xwayland_fail "downloaded xwayland package no longer declares ${xwayland_required_dependency}: ${xwayland_depends}"
        ;;
    esac
  done
  unset xwayland_required_dependency

  xwayland_xcb_cursor_depends=$(capture_in_target "read private libxcb-cursor0 dependencies" __INSTALLER_PATH_DIR_USR_BIN__/dpkg-deb -f "$xwayland_xcb_cursor_deb" Depends)
  for xwayland_required_dependency in libc6 libxcb-image0 libxcb-render-util0 libxcb-render0 libxcb1; do
    case "$xwayland_xcb_cursor_depends" in
      *"$xwayland_required_dependency"*) ;;
      *)
        desktop_xwayland_fail "downloaded libxcb-cursor0 package no longer declares ${xwayland_required_dependency}: ${xwayland_xcb_cursor_depends}"
        ;;
    esac
  done
  unset xwayland_required_dependency

  xwayland_xkbcomp_depends=$(capture_in_target "read private x11-xkb-utils dependencies" __INSTALLER_PATH_DIR_USR_BIN__/dpkg-deb -f "$xwayland_xkbcomp_deb" Depends)
  for xwayland_required_dependency in \
    libc6 \
    libx11-6 \
    libxaw7 \
    libxkbfile1 \
    libxrandr2 \
    libxt6t64
  do
    case "$xwayland_xkbcomp_depends" in
      *"$xwayland_required_dependency"*) ;;
      *)
        desktop_xwayland_fail "downloaded x11-xkb-utils package no longer declares ${xwayland_required_dependency}: ${xwayland_xkbcomp_depends}"
        ;;
    esac
  done
  unset xwayland_required_dependency xwayland_xkbcomp_depends

  desktop_xwayland_require_target_packages \
    libc6 \
    libdecor-0-0 \
    libdecor-0-plugin-1-gtk \
    libdrm2 \
    libei1 \
    libepoxy0 \
    libgbm1 \
    libgcrypt20 \
    libgl1 \
    liboeffis1 \
    libpixman-1-0 \
    libtirpc3t64 \
    libwayland-client0 \
    libx11-6 \
    libxaw7 \
    libxkbfile1 \
    libxrandr2 \
    libxt6t64 \
    xkb-data

  desktop_xwayland_extract_private_debs \
    "Xwayland snapshot" \
    "$xwayland_extract_dir" \
    "$xwayland_deb" \
    "$xwayland_common_deb" \
    "$xwayland_xcb_cursor_deb" \
    "$xwayland_xkbcomp_deb"

  desktop_xwayland_download_repository_debs "$XWAYLAND_TARGET_ARCHITECTURE" "$xwayland_repository_root" ||
    desktop_xwayland_fail "private Xwayland library acquisition failed"
  desktop_xwayland_assert_repository_batch "$xwayland_repository_root_host" ||
    desktop_xwayland_fail "private Xwayland library batch is incomplete"
  desktop_xwayland_validate_and_extract_repository_debs \
    "$xwayland_repository_root_host" \
    "$XWAYLAND_TARGET_ARCHITECTURE" \
    "$xwayland_extract_dir"

  [ -f "$xwayland_extract_host/usr/bin/Xwayland" ] &&
    [ ! -L "$xwayland_extract_host/usr/bin/Xwayland" ] &&
    [ -x "$xwayland_extract_host/usr/bin/Xwayland" ] ||
    desktop_xwayland_fail "extracted private Xwayland runtime is missing usr/bin/Xwayland"
  [ -f "$xwayland_extract_host/usr/lib/xorg/protocol.txt" ] &&
    [ ! -L "$xwayland_extract_host/usr/lib/xorg/protocol.txt" ] &&
    [ -r "$xwayland_extract_host/usr/lib/xorg/protocol.txt" ] ||
    desktop_xwayland_fail "extracted private Xwayland runtime is missing usr/lib/xorg/protocol.txt"
  [ -f "$xwayland_extract_host/usr/bin/xkbcomp" ] &&
    [ ! -L "$xwayland_extract_host/usr/bin/xkbcomp" ] &&
    [ -x "$xwayland_extract_host/usr/bin/xkbcomp" ] ||
    desktop_xwayland_fail "extracted private Xwayland runtime is missing executable usr/bin/xkbcomp"

  xwayland_private_library_directory="${xwayland_extract_host}__INSTALLER_PATH_DIR_USR_LIB__/x86_64-linux-gnu"
  desktop_xwayland_validate_extracted_library \
    "$xwayland_private_library_directory" \
    libxcb-cursor.so.0
  for xwayland_private_dependency_spec in $XWAYLAND_PRIVATE_DEPENDENCY_SPECS; do
    xwayland_private_dependency_library=${xwayland_private_dependency_spec#*:}
    desktop_xwayland_validate_extracted_library \
      "$xwayland_private_library_directory" \
      "$xwayland_private_dependency_library"
  done
  unset \
    xwayland_private_dependency_library \
    xwayland_private_dependency_spec \
    xwayland_private_library_directory \
    xwayland_private_library_name \
    xwayland_private_library_path \
    xwayland_private_library_target

  xwayland_special_member=$(
    desktop_xwayland_find_first_path \
      "unsupported special files" \
      "$xwayland_find_output" \
      "$xwayland_extract_host" -xdev \
      \( -type b -o -type c -o -type p -o -type s \) \
  )
  [ -z "$xwayland_special_member" ] ||
    desktop_xwayland_fail "private Xwayland packages contain an unsupported special file: ${xwayland_special_member}"
  xwayland_setid_member=$(
    desktop_xwayland_find_first_path \
      "set-ID files" \
      "$xwayland_find_output" \
      "$xwayland_extract_host" -xdev -type f -perm /6000
  )
  [ -z "$xwayland_setid_member" ] ||
    desktop_xwayland_fail "private Xwayland packages contain a set-ID file: ${xwayland_setid_member}"

  xwayland_symlink_scan="${xwayland_work_host}/symlinks"
  if ! find "$xwayland_extract_host" -xdev -type l -print >"$xwayland_symlink_scan"; then
    desktop_xwayland_fail 'failed to inspect private Xwayland symlink members'
  fi
  while IFS= read -r xwayland_symlink_member || [ -n "$xwayland_symlink_member" ]; do
    [ -n "$xwayland_symlink_member" ] || continue
    xwayland_symlink_target=$(readlink -- "$xwayland_symlink_member") ||
      desktop_xwayland_fail "private Xwayland symlink is unreadable: ${xwayland_symlink_member}"
    case "$xwayland_symlink_target" in
      /*) xwayland_symlink_resolution="${xwayland_extract_host}${xwayland_symlink_target}" ;;
      *) xwayland_symlink_resolution="${xwayland_symlink_member%/*}/${xwayland_symlink_target}" ;;
    esac
    xwayland_symlink_resolution=$(readlink -f -- "$xwayland_symlink_resolution") ||
      desktop_xwayland_fail "private Xwayland symlink target is unresolved: ${xwayland_symlink_member}"
    case "$xwayland_symlink_resolution" in
      "$xwayland_extract_host"/*) ;;
      *) desktop_xwayland_fail "private Xwayland symlink escapes its managed runtime: ${xwayland_symlink_member}" ;;
    esac
  done <"$xwayland_symlink_scan"

  xwayland_writable_directory=$(
    find "$xwayland_extract_host" -xdev -type d -perm /022 -print | sed -n '1p'
  )
  [ -z "$xwayland_writable_directory" ] ||
    desktop_xwayland_fail "private Xwayland runtime contains a writable directory: ${xwayland_writable_directory}"

  xwayland_unexpected_top_level=$(
    desktop_xwayland_find_first_path \
      "top-level entries" \
      "$xwayland_find_output" \
      "$xwayland_extract_host" -mindepth 1 -maxdepth 1 \
      ! -name usr \
      ! -name var
  )
  [ -z "$xwayland_unexpected_top_level" ] ||
    desktop_xwayland_fail "private Xwayland root contains a non-package top-level entry: ${xwayland_unexpected_top_level}"

  chown -R root:root "$xwayland_extract_host"
  chmod -R go-w "$xwayland_extract_host"
  # The extraction workspace is private to root. Publish a traversable
  # root-owned runtime directory without granting any write access.
  chmod 0755 "$xwayland_extract_host" ||
    desktop_xwayland_fail 'failed to normalize private Xwayland runtime root mode'
  xwayland_unsafe_xkbcomp=$(
    desktop_xwayland_find_first_path \
      "prepared xkbcomp ownership and mode" \
      "$xwayland_find_output" \
      "$xwayland_extract_host/usr/bin/xkbcomp" \
      \( ! -type f -o ! -user 0 -o ! -group 0 -o -perm /022 \)
  )
  [ -z "$xwayland_unsafe_xkbcomp" ] ||
    desktop_xwayland_fail "prepared private xkbcomp is not a root-owned regular file with a safe mode"

  desktop_xwayland_verify_elf_dependencies
  desktop_xwayland_prepare_xkbcomp_overlay

  [ -n "${DIR_VAR_LIB_INSTALLER_STATE:-}" ] ||
    desktop_xwayland_fail 'installer state root is unavailable for the private Xwayland receipt'
  xwayland_receipt_target="${TARGET_ROOT}${DIR_VAR_LIB_INSTALLER_STATE}/private-xwayland-package-receipt.tsv"
  xwayland_receipt_target_dir=${xwayland_receipt_target%/*}
  [ -d "$xwayland_receipt_target_dir" ] && [ ! -L "$xwayland_receipt_target_dir" ] ||
    desktop_xwayland_fail 'installer state directory is unavailable for the private Xwayland receipt'
  # An existing immutable receipt must agree before the previous runtime
  # is touched. A mismatched resumed installation remains unchanged.
  if [ -e "$xwayland_receipt_target" ] || [ -L "$xwayland_receipt_target" ]; then
    [ -f "$xwayland_receipt_target" ] && [ ! -L "$xwayland_receipt_target" ] ||
      desktop_xwayland_fail 'existing private Xwayland receipt is not a regular file'
    cmp -s "$xwayland_receipt_work_host" "$xwayland_receipt_target" ||
      desktop_xwayland_fail 'existing private Xwayland receipt differs from the validated package set'
  fi

  # Stage on the runtime filesystem before replacing the validated tree.
  # Preserve the old directory if either publication step fails.
  install -d -m 0755 "${TARGET_ROOT}${DIR_OPT}"
  [ ! -L "$xwayland_runtime_host" ] ||
    desktop_xwayland_fail 'existing private Xwayland runtime is a symlink'
  xwayland_publish_stage=$(mktemp -d "${TARGET_ROOT}${DIR_OPT}/.xwayland-stage.XXXXXXXX") ||
    desktop_xwayland_fail 'failed to allocate private Xwayland publication directory'
  if ! mv -T -- "$xwayland_extract_host" "$xwayland_publish_stage/new"; then
    rm -rf -- "$xwayland_publish_stage"
    desktop_xwayland_fail 'failed to stage private Xwayland runtime'
  fi
  if [ -e "$xwayland_runtime_host" ]; then
    if [ ! -d "$xwayland_runtime_host" ] ||
      ! mv -T -- "$xwayland_runtime_host" "$xwayland_publish_stage/previous"; then
      rm -rf -- "$xwayland_publish_stage"
      desktop_xwayland_fail 'failed to retain previous private Xwayland runtime'
    fi
  fi
  if ! mv -T -- "$xwayland_publish_stage/new" "$xwayland_runtime_host"; then
    if [ -d "$xwayland_publish_stage/previous" ]; then
      mv -T -- "$xwayland_publish_stage/previous" "$xwayland_runtime_host" ||
        desktop_xwayland_fail 'private Xwayland rollback failed; retained previous runtime in publication directory'
    fi
    rm -rf -- "$xwayland_publish_stage"
    desktop_xwayland_fail 'failed to publish private Xwayland runtime'
  fi
  if [ ! -e "$xwayland_receipt_target" ]; then
    if ! install -m 0644 "$xwayland_receipt_work_host" "$xwayland_receipt_target"; then
      rm -rf -- "$xwayland_runtime_host"
      if [ -d "$xwayland_publish_stage/previous" ]; then
        mv -T -- "$xwayland_publish_stage/previous" "$xwayland_runtime_host" ||
          desktop_xwayland_fail 'private Xwayland rollback failed; retained previous runtime in publication directory'
      fi
      rm -rf -- "$xwayland_publish_stage"
      desktop_xwayland_fail 'failed to publish private Xwayland receipt'
    fi
  fi
  rm -rf -- "$xwayland_publish_stage"
  unset xwayland_publish_stage

  rm -rf -- "$xwayland_work_host"
  desktop_xwayland_assert_public_runtime_absent
  unset \
    xwayland_find_output \
    xwayland_setid_member \
    xwayland_special_member \
    xwayland_unexpected_top_level \
    xwayland_unsafe_xkbcomp \
    xwayland_work_dir \
    xwayland_receipt_target \
    xwayland_receipt_target_dir \
    xwayland_receipt_work_host \
    xwayland_symlink_member \
    xwayland_symlink_resolution \
    xwayland_symlink_scan \
    xwayland_symlink_target \
    xwayland_writable_directory
}
