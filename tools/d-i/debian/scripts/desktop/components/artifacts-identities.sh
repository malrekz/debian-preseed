#!/bin/sh
# Sourced installer module; edit this file directly.

desktop_extract_role_wallpaper_archive() {
  archive_host="${TMP_ENV_DIR}/desktop-wallpapers.$$.tar.gz"
  archive_target=/tmp/installer-desktop-wallpapers.tar.gz
  archive_target_host=$(target_asset_host_path "$archive_target")

  rm -f -- "$archive_host" "$archive_target_host"
  if ! desktop_download_release_archive \
      'desktop wallpapers' \
      "$LABWC_WALLPAPERS_TAG" \
      "$LABWC_WALLPAPERS_URL" \
      "$LABWC_WALLPAPERS_SHA256" \
      wallpapers.tar.gz \
      "$archive_host"; then
    rm -f -- "$archive_host" "$archive_target_host"
    installer_fatal "failed to fetch desktop wallpaper release archive: ${LABWC_WALLPAPERS_URL}"
  fi
  [ -f "$archive_host" ] && [ ! -L "$archive_host" ] ||
    installer_fatal "desktop wallpaper release archive is not a regular file: ${LABWC_WALLPAPERS_URL}"

  install -m 0600 "$archive_host" "$archive_target_host"
  rm -f -- "$archive_host"

  # shellcheck disable=SC2016
  if ! attempt_in_target "extract managed desktop wallpaper archive" __INSTALLER_PATH_DIR_BIN__/sh -eu -c '
archive=$1
destination=$2
__INSTALLER_PATH_DIR_USR_BIN__/install -d -m 0755 -- "$destination"
__INSTALLER_PATH_DIR_USR_BIN__/tar -xzf "$archive" -C "$destination" \
  --no-same-owner \
  --no-same-permissions
# The installer umask is deliberately restrictive. Normalize the authenticated
# public asset tree recursively so nested gallery directories and images remain
# traversable/readable by the desktop account after extraction.
__INSTALLER_PATH_DIR_USR_BIN__/find -P "$destination" -xdev -type d -exec __INSTALLER_PATH_DIR_USR_BIN__/chown root:root -- {} +
__INSTALLER_PATH_DIR_USR_BIN__/find -P "$destination" -xdev -type d -exec __INSTALLER_PATH_DIR_USR_BIN__/chmod 0755 -- {} +
__INSTALLER_PATH_DIR_USR_BIN__/find -P "$destination" -xdev -type f -exec __INSTALLER_PATH_DIR_USR_BIN__/chown root:root -- {} +
__INSTALLER_PATH_DIR_USR_BIN__/find -P "$destination" -xdev -type f -exec __INSTALLER_PATH_DIR_USR_BIN__/chmod 0644 -- {} +
__INSTALLER_PATH_DIR_USR_BIN__/rm -f -- "$archive"
' sh "$archive_target" __INSTALLER_PATH_DIR_USR_SHARE__/backgrounds/desktop
  then
    rm -f -- "$archive_target_host"
    installer_fatal "failed to extract the verified desktop wallpaper release archive"
  fi

  [ ! -e "$archive_target_host" ] && [ ! -L "$archive_target_host" ] ||
    installer_fatal "desktop wallpaper archive remained in the target after extraction"
  desktop_log \
    "extracted_wallpaper_archive source=${LABWC_WALLPAPERS_URL} tag=${LABWC_WALLPAPERS_TAG} target=__INSTALLER_PATH_DIR_USR_SHARE__/backgrounds/desktop"
}

desktop_target_tree_size_kib() {
  size_label=$1
  target_path=$2

  case "$target_path" in
    /*) ;;
    *)
      installer_fatal "desktop target size path must be absolute: ${target_path:-unset}"
      ;;
  esac
  case "$target_path" in
    /|*..*|*//*|*[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._/-]*)
      installer_fatal "desktop target size path is unsafe: ${target_path}"
      ;;
  esac

  target_size_output=$(
    capture_in_target \
      "$size_label" \
      __INSTALLER_PATH_DIR_USR_BIN__/du -sk -- "$target_path"
  ) || installer_fatal "desktop target size measurement failed for ${target_path}"
  target_size_kib=$(printf '%s\n' "$target_size_output" | awk 'NR == 1 { print $1; exit }')
  case "$target_size_kib" in
    ''|*[!0123456789]*)
      installer_fatal \
        "desktop target size measurement returned an invalid value for ${target_path}: ${target_size_kib:-unset}"
      ;;
  esac

  printf '%s\n' "$target_size_kib"
}

desktop_double_quote_escape() {
  printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'
}

desktop_toml_escape() {
  desktop_double_quote_escape "$1"
}

desktop_xml_attribute_escape() {
  printf '%s' "$1" | sed 's/&/\&amp;/g; s/"/\&quot;/g; s/</\&lt;/g; s/>/\&gt;/g'
}

desktop_primary_account_ids() {
  wanted_user=${1:-${ACCOUNT_USERNAME:-}}

  [ -n "$wanted_user" ] || return 1
  awk -F: -v wanted_user="$wanted_user" '$1 == wanted_user { print $3 ":" $4; exit }' ${TARGET_ROOT}${DIR_ETC}/passwd 2>__INSTALLER_PATH_DIR_DEV__/null
}

desktop_transient_pipx_build_account_prepare() {
  build_account=$1
  build_home=$2
  shift 2

  case "$build_account" in
    ''|*[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-]*)
      installer_fatal "transient pipx build account contains unsupported characters"
      ;;
  esac
  case "$build_home" in
    /|*..*|*//*|*[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._/-]*)
      installer_fatal "transient pipx build home contains unsupported syntax: ${build_home}"
      ;;
  esac
  [ "$#" -ge 1 ] ||
    installer_fatal "transient pipx build account requires managed writable paths"
  for build_path in "$@"; do
    case "$build_path" in
      /|*..*|*//*|*[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._/-]*)
        installer_fatal "transient pipx managed path contains unsupported syntax: ${build_path}"
        ;;
    esac
  done

  # The installer runs third-party pipx package hooks under this locked,
  # short-lived identity, with a private HOME rather than the eventual desktop
  # account's home. The installer grants managed write access only to the
  # caller-created runtime paths.
  # shellcheck disable=SC2016 # The quoted program executes inside the target.
  run_in_target "prepare transient pipx build account ${build_account}" __INSTALLER_PATH_DIR_BIN__/sh -eu -c '
account=$1
build_home=$2
shift 2

case "$account" in
  ""|*[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-]*)
    printf "%s\n" "transient pipx build account contains unsupported characters" >&2
    exit 1
    ;;
esac
case "$build_home" in
  /|*..*|*//*|*[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._/-]*)
    printf "%s\n" "transient pipx build home contains unsupported syntax" >&2
    exit 1
    ;;
esac
[ "$#" -ge 1 ] || {
  printf "%s\n" "transient pipx build account requires managed writable paths" >&2
  exit 1
}
for build_path; do
  case "$build_path" in
    /|*..*|*//*|*[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._/-]*)
      printf "%s\n" "transient pipx managed path contains unsupported syntax" >&2
      exit 1
      ;;
  esac
  [ -d "$build_path" ] && [ ! -L "$build_path" ] || {
    printf "%s\n" "transient pipx managed path is missing or symbolic" >&2
    exit 1
  }
done
[ -d "$build_home" ] && [ ! -L "$build_home" ] || {
  printf "%s\n" "transient pipx build home is missing or symbolic" >&2
  exit 1
}
[ -x __INSTALLER_PATH_DIR_USR_BIN__/awk ] &&
  [ -x __INSTALLER_PATH_DIR_USR_SBIN__/useradd ] &&
  [ -x __INSTALLER_PATH_DIR_USR_BIN__/chown ] &&
  [ -x __INSTALLER_PATH_DIR_USR_BIN__/chmod ] &&
  [ -x __INSTALLER_PATH_DIR_USR_BIN__/install ] ||
  {
    printf "%s\n" "transient pipx build account prerequisites are unavailable" >&2
    exit 1
  }

if __INSTALLER_PATH_DIR_USR_BIN__/awk -F: -v account="$account" '"'"'$1 == account { found = 1; exit } END { exit !found }'"'"' __INSTALLER_PATH_DIR_ETC__/passwd ||
  __INSTALLER_PATH_DIR_USR_BIN__/awk -F: -v account="$account" '"'"'$1 == account { found = 1; exit } END { exit !found }'"'"' __INSTALLER_PATH_DIR_ETC__/group
then
  printf "%s\n" "transient pipx build account or group already exists" >&2
  exit 1
fi

__INSTALLER_PATH_DIR_USR_SBIN__/useradd \
  --system \
  --no-create-home \
  --shell __INSTALLER_PATH_DIR_USR_SBIN__/nologin \
  --user-group \
  -- "$account"

for build_path; do
  __INSTALLER_PATH_DIR_USR_BIN__/chown "$account:$account" "$build_path"
  __INSTALLER_PATH_DIR_USR_BIN__/chmod 0755 "$build_path"
done
__INSTALLER_PATH_DIR_USR_BIN__/chown "$account:$account" "$build_home"
__INSTALLER_PATH_DIR_USR_BIN__/chmod 0700 "$build_home"
__INSTALLER_PATH_DIR_USR_BIN__/install -d -o "$account" -g "$account" -m 0700 "$build_home/tmp"
' sh "$build_account" "$build_home" "$@"
}

desktop_transient_pipx_build_account_destroy() {
  build_account=$1
  build_home=$2

  case "$build_account" in
    ''|*[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-]*)
      installer_fatal "transient pipx build account contains unsupported characters"
      ;;
  esac
  case "$build_home" in
    /|*..*|*//*|*[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._/-]*)
      installer_fatal "transient pipx build home contains unsupported syntax: ${build_home}"
      ;;
  esac

  # Do not use a UID-wide kill here: in-target is chroot-based and may share
  # the installer process namespace. A non-forced userdel fails closed if the
  # transient builder cannot be removed, before root seals the runtime.
  # shellcheck disable=SC2016 # The quoted program executes inside the target.
  run_in_target "destroy transient pipx build account ${build_account}" __INSTALLER_PATH_DIR_BIN__/sh -eu -c '
account=$1
build_home=$2

case "$account" in
  ""|*[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-]*)
    printf "%s\n" "transient pipx build account contains unsupported characters" >&2
    exit 1
    ;;
esac
case "$build_home" in
  /|*..*|*//*|*[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._/-]*)
    printf "%s\n" "transient pipx build home contains unsupported syntax" >&2
    exit 1
    ;;
esac
[ -d "$build_home" ] && [ ! -L "$build_home" ] || {
  printf "%s\n" "transient pipx build home is missing or symbolic" >&2
  exit 1
}
[ -x __INSTALLER_PATH_DIR_USR_BIN__/awk ] &&
  [ -x __INSTALLER_PATH_DIR_USR_BIN__/find ] &&
  [ -x __INSTALLER_PATH_DIR_USR_BIN__/rmdir ] &&
  [ -x __INSTALLER_PATH_DIR_USR_SBIN__/userdel ] &&
  [ -x __INSTALLER_PATH_DIR_USR_SBIN__/groupdel ] ||
  {
    printf "%s\n" "transient pipx build account cleanup prerequisites are unavailable" >&2
    exit 1
  }
__INSTALLER_PATH_DIR_USR_SBIN__/userdel -- "$account"
if __INSTALLER_PATH_DIR_USR_BIN__/awk -F: -v account="$account" '"'"'$1 == account { found = 1; exit } END { exit !found }'"'"' __INSTALLER_PATH_DIR_ETC__/group
then
  __INSTALLER_PATH_DIR_USR_SBIN__/groupdel -- "$account"
fi
if __INSTALLER_PATH_DIR_USR_BIN__/awk -F: -v account="$account" '"'"'$1 == account { found = 1; exit } END { exit !found }'"'"' __INSTALLER_PATH_DIR_ETC__/passwd ||
  __INSTALLER_PATH_DIR_USR_BIN__/awk -F: -v account="$account" '"'"'$1 == account { found = 1; exit } END { exit !found }'"'"' __INSTALLER_PATH_DIR_ETC__/group
then
  printf "%s\n" "transient pipx build account cleanup left an identity behind" >&2
  exit 1
fi
__INSTALLER_PATH_DIR_USR_BIN__/find "$build_home" -xdev -depth -mindepth 1 -delete
__INSTALLER_PATH_DIR_USR_BIN__/rmdir -- "$build_home"
' sh "$build_account" "$build_home"
}


# Optional public wheel acquisition. The native resolver selects candidates;
# fresh PyPI release digests authenticate cache reads and cold publications.
# Never import pip's opaque HTTP cache from removable storage.
desktop_python_wheelhouse_prepare() (
  set -eu
  umask 077
  [ "${EXTERNAL_CACHE_PYTHON:-true}" = true ] || exit 1
  command -v external_artifact_directory >/dev/null 2>&1 || exit 1
  external_artifact_directory >/dev/null || exit 1
  wheel_scope=$1; wheel_mode=$2; wheel_account=$3; wheel_home=$4
  shift 4
  case "$wheel_scope:$wheel_mode" in digital-assets:isolated|waypaper:system-site) ;; *) exit 1 ;; esac
  wheel_installation_mode=$(source_installation_mode_effective) || exit 1
  [ "$#" -gt 0 ] && [ -n "${TARGET_ROOT:-}" ] && [ "$TARGET_ROOT" != / ] || exit 1
  wheel_parent=$TARGET_ROOT$DIR_VAR_TMP
  installer_apt_safe_path "$wheel_parent" || exit 1
  # The private resolver download, verified wheelhouse and pip cache share
  # the mounted target. Leave room for the ordinary installation.
  LC_ALL=C df -Pk "$wheel_parent" | awk 'NR==2 && $4>=4194304 {ok=1} END{exit !ok}' || exit 1
  wheel_stage=$(mktemp -d "$wheel_parent/.installer-wheelhouse.XXXXXX") || exit 1
  wheel_target=${wheel_stage#"$TARGET_ROOT"}
  wheel_keep=false
  trap 'if [ "$wheel_keep" = false ]; then rm -rf "$wheel_stage"; fi' 0
  trap 'wheel_keep=true; exit 76' HUP INT TERM
  chmod 0755 "$wheel_stage" || exit 1
  mkdir -m 0755 "$wheel_stage/wheels" || exit 1
  installer_fetch_file "$(installer_seed_base '')" "$(installer_repo_file_value scripts/desktop/python-wheelhouse.py)" "$wheel_stage/helper.py" 0600 >&2 || exit 1
  wheel_target_attempt() {
    if attempt_in_target "$@" >&2; then
      return 0
    else
      wheel_rc=$?
      case "$wheel_rc" in
        76|124|129|130|137|143) wheel_keep=true; exit 76 ;;
        *) return "$wheel_rc" ;;
      esac
    fi
  }
  if [ "$wheel_installation_mode" = offline ]; then
    installer_offline_restore_python "$wheel_scope" "$wheel_mode" "$wheel_stage/wheels" || exit 1
    wheel_target_attempt "inspect local Python wheel requirements" \
      "$DIR_USR_BIN/timeout" --signal=TERM --kill-after=5s 90s \
      "$DIR_USR_BIN/python3" -I -B "$wheel_target/helper.py" check-local "$wheel_target" "$wheel_account" "$@" || exit 1
    : >"$wheel_stage/local-only" || exit 1
    wheel_keep=true
    printf '%s\n' "$wheel_target/wheels"
    exit 0
  fi
  mkdir -m 0700 "$wheel_stage/download" || exit 1
  wheel_target_attempt "prepare private Python wheel download directory" \
    "$DIR_USR_BIN/chown" "$wheel_account:$wheel_account" "$wheel_target/download" || exit 1
  # Use a disposable venv so the resolver never requires python3-pip in the
  # system interpreter or installs into Debian's externally managed Python.
  wheel_venv=$wheel_home/.wheel-resolver
  if [ "$wheel_mode" = system-site ]; then
    wheel_site=--system-site-packages
  else
    wheel_site=
  fi
  wheel_as_builder() {
    wheel_label=$1
    shift
    wheel_target_attempt "$wheel_label" "$DIR_USR_BIN/timeout" --signal=TERM --kill-after=15s 180s \
      "$DIR_USR_SBIN/runuser" -u "$wheel_account" -- "$DIR_USR_BIN/env" -i \
      HOME="$wheel_home" USER="$wheel_account" LOGNAME="$wheel_account" \
      PATH="$DIR_USR_BIN:$DIR_BIN" TMPDIR="$wheel_home/tmp" \
      PIP_CACHE_DIR="$wheel_home/cache/pip" PIP_CONFIG_FILE="$DIR_DEV/null" \
      PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_INPUT=1 PIP_DEFAULT_TIMEOUT=20 PIP_RETRIES=1 \
      PYTHONNOUSERSITE=1 "$@"
  }
  # shellcheck disable=SC2086 # one fixed optional venv switch
  wheel_as_builder "prepare disposable Python wheel resolver" "$DIR_USR_BIN/python3" -m venv $wheel_site "$wheel_venv" || exit 1
  if installer_prefer_cache_allowed; then
    if installer_prefer_restore_python "$wheel_scope" "$wheel_mode" "$wheel_stage/wheels" &&
       wheel_target_attempt "inspect cached Python wheel requirements" \
         "$DIR_USR_BIN/timeout" --signal=TERM --kill-after=5s 90s \
         "$DIR_USR_BIN/python3" -I -B "$wheel_target/helper.py" check-local "$wheel_target" "$wheel_account" "$@" &&
       wheel_as_builder "resolve cached Python dependency closure without an index" "$wheel_venv/bin/python" -m pip install \
         --dry-run --no-index --find-links "$wheel_target/wheels" --only-binary=:all: "$@"; then
      installer_prefer_retain_python "$wheel_scope" || :
      : >"$wheel_stage/local-only" || exit 1
      wheel_keep=true
      printf '%s\n' "$wheel_target/wheels"
      exit 0
    fi
    # Failed or partial restoration is confined to this root-owned stage.
    rm -rf "$wheel_stage/wheels" && mkdir -m 0755 "$wheel_stage/wheels" || exit 1
  fi
  wheel_as_builder "resolve current Python wheel candidates" "$wheel_venv/bin/python" -m pip install \
    --dry-run --only-binary=:all: --index-url https://pypi.org/simple/ \
    --report "$wheel_target/download/report.json" "$@" || exit 1
  # pipx may create/refresh a separate shared pip environment. Retain its
  # native resolver-selected wheel as a separate optional public input.
  wheel_as_builder "resolve shared pip wheel" "$wheel_venv/bin/python" -m pip install \
    --dry-run --ignore-installed --only-binary=:all: --index-url https://pypi.org/simple/ \
    --report "$wheel_target/download/pip-report.json" pip || :
  wheel_target_attempt "authenticate current Python wheel metadata" \
    "$DIR_USR_BIN/timeout" --signal=TERM --kill-after=5s 90s \
    "$DIR_USR_BIN/python3" -I -B "$wheel_target/helper.py" plan "$wheel_target" "$wheel_account" || exit 1
  [ -s "$wheel_stage/plan" ] || exit 1
  : >"$wheel_stage/missing" || exit 1
  : >"$wheel_stage/requirements" || exit 1
  chmod 0644 "$wheel_stage/requirements" || exit 1
  while IFS='|' read -r wheel_digest wheel_size wheel_name wheel_url; do
    external_digest_valid "$wheel_digest" || exit 1
    case "$wheel_size" in ''|*[!0-9]*) exit 1 ;; esac
    [ "${#wheel_size}" -le 10 ] && [ "$wheel_size" -gt 0 ] && [ "$wheel_size" -le 536870912 ] || exit 1
    case "$wheel_name" in ''|.*|*[!A-Za-z0-9_.+!-]*) exit 1 ;; *.whl) ;; *) exit 1 ;; esac
    case "$wheel_url" in https://files.pythonhosted.org/packages/*) ;; *) exit 1 ;; esac
    wheel_file=$wheel_stage/wheels/$wheel_name
    if installer_artifact_restore "$wheel_digest" "$wheel_file" "$wheel_size" &&
       [ "$(external_regular_size "$wheel_file")" = "$wheel_size" ]; then
      chmod 0644 "$wheel_file" || exit 1
    else
      rm -f "$wheel_file" || exit 1
      printf '%s|%s|%s|%s\n' "$wheel_digest" "$wheel_size" "$wheel_name" "$wheel_url" >>"$wheel_stage/missing" || exit 1
      printf '%s --hash=sha256:%s\n' "$wheel_url" "$wheel_digest" >>"$wheel_stage/requirements" || exit 1
    fi
  done <"$wheel_stage/plan"
  if [ -s "$wheel_stage/missing" ]; then
    # Reuse the resolver's native, disposable pip HTTP cache for exact cold
    # wheels; no source builds, dependency mutation or cache metadata import.
    if wheel_as_builder "acquire hash-bound Python wheel misses" "$wheel_venv/bin/python" -m pip download \
      --no-deps --only-binary=:all: --require-hashes --no-index \
      --dest "$wheel_target/download" -r "$wheel_target/requirements"; then
      wheel_target_attempt "authenticate acquired Python wheel bytes" \
        "$DIR_USR_BIN/timeout" --signal=TERM --kill-after=5s 90s \
        "$DIR_USR_BIN/python3" -I -B "$wheel_target/helper.py" capture "$wheel_target" "$wheel_account" || exit 1
      while IFS='|' read -r wheel_digest wheel_size wheel_name wheel_url; do
        installer_artifact_publish_verified "$wheel_digest" "$wheel_stage/wheels/$wheel_name" "$wheel_size" || :
      done <"$wheel_stage/captured"
    fi
  fi
  # Record a candidate wheel closure only if native pip can resolve using
  # the verified local wheelhouse. Online installation remains unchanged.
  if wheel_target_attempt "inspect local Python wheel requirements" \
      "$DIR_USR_BIN/timeout" --signal=TERM --kill-after=5s 90s \
      "$DIR_USR_BIN/python3" -I -B "$wheel_target/helper.py" check-local "$wheel_target" "$wheel_account" "$@" &&
     wheel_as_builder "check local Python wheel dependency closure" "$wheel_venv/bin/python" -m pip install \
      --dry-run --no-index --find-links "$wheel_target/wheels" --only-binary=:all: "$@"; then
    installer_offline_publish_python_receipt "$wheel_scope" "$wheel_mode" "$wheel_stage" ||
      installer_warn 'optional offline Python wheel receipt capture failed'
  fi
  # pip still uses its online index and platform/dependency resolver. These
  # freshly verified files are acceleration candidates, never a lock or
  # replacement package authority.
  wheel_keep=true
  printf '%s\n' "$wheel_target/wheels"
)

desktop_python_wheelhouse_local_only() (
  [ -n "$1" ] && [ -n "${TARGET_ROOT:-}" ] && [ "$TARGET_ROOT" != / ] || exit 1
  case "$1" in "$DIR_VAR_TMP"/.installer-wheelhouse.??????/wheels) ;; *) exit 1 ;; esac
  stage=$TARGET_ROOT${1%/wheels}
  installer_apt_safe_path "$stage" &&
    [ "$(installer_metadata_value "$stage" uid_gid_mode)" = 0:0:755 ] &&
    external_private_file "$stage/local-only"
)

desktop_python_wheelhouse_release() (
  wheel_links=$1
  [ -n "$wheel_links" ] || exit 0
  case "$wheel_links" in "$DIR_VAR_TMP"/.installer-wheelhouse.??????/wheels) ;; *) exit 1 ;; esac
  wheel_stage=$TARGET_ROOT${wheel_links%/wheels}
  wheel_leaf=${wheel_stage##*/}
  case "$wheel_leaf" in *[!A-Za-z0-9._-]*) exit 1 ;; esac
  [ -n "${TARGET_ROOT:-}" ] && [ "$TARGET_ROOT" != / ] || exit 1
  installer_apt_safe_path "$wheel_stage" || exit 1
  [ "$(installer_metadata_value "$wheel_stage" uid_gid_mode)" = 0:0:755 ] || exit 1
  awk -v target="$TARGET_ROOT" -v owned="$wheel_stage" '
    $2==target {mounted=1}
    $2==owned || index($2,owned "/")==1 {foreign=1}
    END{exit !(mounted && !foreign)}
  ' /proc/mounts || exit 1
  # The caller has already removed the disposable build identity.
  rm -rf "$wheel_stage"
)
