#!/bin/sh
# shellcheck disable=SC2154
# Sourced installer module; edit this file directly.

devops_install_upstream_tools() {
  helper_repo_path=$(installer_repo_file_value scripts/late/devops-tools.py)
  helper_target_path=/tmp/installer-devops-tools.py
  helper_host_path="${target_root}${helper_target_path}"
  policy_target_path=/tmp/installer-devops-tools-policy.json
  policy_host_path="${target_root}${policy_target_path}"
  plugins_manifest_target_path=/tmp/installer-yt-dlp-plugins.json
  plugins_manifest_host_path="${target_root}${plugins_manifest_target_path}"
  plugins_manifest_source_path="${tmp_env_dir}/yt-dlp-plugins.json.tmpl.$$"
  plugins_manifest_rendered_path="${tmp_env_dir}/yt-dlp-plugins.json.$$"

  [ ! -e "$helper_host_path" ] && [ ! -L "$helper_host_path" ] ||
    devops_fatal "temporary upstream DevOps tool installer path already exists"
  [ ! -e "$policy_host_path" ] && [ ! -L "$policy_host_path" ] ||
    devops_fatal "temporary upstream DevOps tool policy path already exists"
  [ ! -e "$plugins_manifest_host_path" ] && [ ! -L "$plugins_manifest_host_path" ] ||
    devops_fatal "temporary yt-dlp plugin manifest path already exists"

  bootstrap_fetch_seed_file \
    "$seed_base" \
    "$helper_repo_path" \
    "$helper_host_path" \
    0700 \
    "DevOps upstream-tool installer ${helper_repo_path}"
  chown root:root "$helper_host_path"

  bootstrap_fetch_seed_file \
    "$seed_base" \
    "$(installer_repo_file_value scripts/late/devops/yt-dlp-plugins.json)" \
    "$plugins_manifest_source_path" \
    0600 \
    "yt-dlp plugin manifest"
  installer_apply_scalar_placeholders \
    "$plugins_manifest_source_path" \
    "$plugins_manifest_rendered_path" \
    DEVOPS_YT_DLP_VERSION "$DEVOPS_YT_DLP_VERSION" \
    DEVOPS_YT_DLP_EJS_VERSION "$DEVOPS_YT_DLP_EJS_VERSION" \
    DEVOPS_YT_DLP_PLUGIN_BGUTIL_VERSION "$DEVOPS_YT_DLP_PLUGIN_BGUTIL_VERSION" \
    DEVOPS_YT_DLP_PLUGIN_BGUTIL_ZIP_URL "$DEVOPS_YT_DLP_PLUGIN_BGUTIL_ZIP_URL" \
    DEVOPS_YT_DLP_PLUGIN_BGUTIL_ZIP_SHA256 "$DEVOPS_YT_DLP_PLUGIN_BGUTIL_ZIP_SHA256" \
    DEVOPS_YT_DLP_PLUGIN_BGUTIL_BINARY_URL "$DEVOPS_YT_DLP_PLUGIN_BGUTIL_BINARY_URL" \
    DEVOPS_YT_DLP_PLUGIN_BGUTIL_BINARY_SHA256 "$DEVOPS_YT_DLP_PLUGIN_BGUTIL_BINARY_SHA256" \
    DEVOPS_YT_DLP_PLUGIN_RAJIKO_VERSION "$DEVOPS_YT_DLP_PLUGIN_RAJIKO_VERSION" \
    DEVOPS_YT_DLP_PLUGIN_RAJIKO_ZIP_URL "$DEVOPS_YT_DLP_PLUGIN_RAJIKO_ZIP_URL" \
    DEVOPS_YT_DLP_PLUGIN_RAJIKO_ZIP_SHA256 "$DEVOPS_YT_DLP_PLUGIN_RAJIKO_ZIP_SHA256" \
    DEVOPS_YT_DLP_PLUGIN_APPLE_DEVELOPER_VERSION "$DEVOPS_YT_DLP_PLUGIN_APPLE_DEVELOPER_VERSION" \
    DEVOPS_YT_DLP_PLUGIN_APPLE_DEVELOPER_MODULE_URL "$DEVOPS_YT_DLP_PLUGIN_APPLE_DEVELOPER_MODULE_URL" \
    DEVOPS_YT_DLP_PLUGIN_APPLE_DEVELOPER_MODULE_SHA256 "$DEVOPS_YT_DLP_PLUGIN_APPLE_DEVELOPER_MODULE_SHA256" \
    DEVOPS_YT_DLP_PLUGIN_SRT_FIX_VERSION "$DEVOPS_YT_DLP_PLUGIN_SRT_FIX_VERSION" \
    DEVOPS_YT_DLP_PLUGIN_SRT_FIX_MODULE_URL "$DEVOPS_YT_DLP_PLUGIN_SRT_FIX_MODULE_URL" \
    DEVOPS_YT_DLP_PLUGIN_SRT_FIX_MODULE_SHA256 "$DEVOPS_YT_DLP_PLUGIN_SRT_FIX_MODULE_SHA256" \
    DEVOPS_YT_DLP_PLUGIN_RETURN_YOUTUBE_DISLIKE_VERSION "$DEVOPS_YT_DLP_PLUGIN_RETURN_YOUTUBE_DISLIKE_VERSION" \
    DEVOPS_YT_DLP_PLUGIN_RETURN_YOUTUBE_DISLIKE_MODULE_URL "$DEVOPS_YT_DLP_PLUGIN_RETURN_YOUTUBE_DISLIKE_MODULE_URL" \
    DEVOPS_YT_DLP_PLUGIN_RETURN_YOUTUBE_DISLIKE_MODULE_SHA256 "$DEVOPS_YT_DLP_PLUGIN_RETURN_YOUTUBE_DISLIKE_MODULE_SHA256" \
    DEVOPS_YT_DLP_PLUGIN_FIXUP_MTIME_VERSION "$DEVOPS_YT_DLP_PLUGIN_FIXUP_MTIME_VERSION" \
    DEVOPS_YT_DLP_PLUGIN_FIXUP_MTIME_MODULE_URL "$DEVOPS_YT_DLP_PLUGIN_FIXUP_MTIME_MODULE_URL" \
    DEVOPS_YT_DLP_PLUGIN_FIXUP_MTIME_MODULE_SHA256 "$DEVOPS_YT_DLP_PLUGIN_FIXUP_MTIME_MODULE_SHA256" || {
      rm -f -- "$plugins_manifest_source_path" "$plugins_manifest_rendered_path"
      devops_fatal "failed to render yt-dlp plugin manifest"
    }
  installer_assert_no_unresolved_installer_placeholders \
    "$plugins_manifest_rendered_path" \
    "yt-dlp plugin manifest" || {
      rm -f -- "$plugins_manifest_source_path" "$plugins_manifest_rendered_path"
      devops_fatal "yt-dlp plugin manifest has unresolved installer placeholders"
    }
  install -m 0600 "$plugins_manifest_rendered_path" "$plugins_manifest_host_path"
  rm -f -- "$plugins_manifest_source_path" "$plugins_manifest_rendered_path"
  chown root:root "$plugins_manifest_host_path"

  if ! run_in_target \
    "render private upstream DevOps tool policy" \
    __INSTALLER_PATH_DIR_USR_BIN__/python3 -c \
      'import json, os, pathlib, sys
path = pathlib.Path(sys.argv[1])
items = sys.argv[2:]
if len(items) % 2:
    raise SystemExit("policy key/value arguments are unbalanced")
keys = items[0::2]
if len(keys) != len(set(keys)):
    raise SystemExit("policy contains duplicate keys")
payload = dict(zip(keys, items[1::2]))
flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
if hasattr(os, "O_NOFOLLOW"):
    flags |= os.O_NOFOLLOW
descriptor = os.open(path, flags, 0o600)
try:
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, sort_keys=True)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
except BaseException:
    path.unlink(missing_ok=True)
    raise' \
      "$policy_target_path" \
      DEVOPS_UPSTREAM_POLICY_SCHEMA "$DEVOPS_UPSTREAM_POLICY_SCHEMA" \
      DEVOPS_UPSTREAM_ARCHITECTURE "$DEVOPS_UPSTREAM_ARCHITECTURE" \
      DEVOPS_UPSTREAM_DOWNLOAD_TIMEOUT_SECONDS "$DEVOPS_UPSTREAM_DOWNLOAD_TIMEOUT_SECONDS" \
      DEVOPS_UPSTREAM_NPM_TIMEOUT_SECONDS "$DEVOPS_UPSTREAM_NPM_TIMEOUT_SECONDS" \
      DEVOPS_UPSTREAM_MAKE_TIMEOUT_SECONDS "$DEVOPS_UPSTREAM_MAKE_TIMEOUT_SECONDS" \
      DEVOPS_UPSTREAM_VERIFY_TIMEOUT_SECONDS "$DEVOPS_UPSTREAM_VERIFY_TIMEOUT_SECONDS" \
      DEVOPS_UPSTREAM_MAX_ARCHIVE_MEMBERS "$DEVOPS_UPSTREAM_MAX_ARCHIVE_MEMBERS" \
      DEVOPS_UPSTREAM_MAX_EXTRACTED_BYTES "$DEVOPS_UPSTREAM_MAX_EXTRACTED_BYTES" \
      DEVOPS_DENO_VERSION "$DEVOPS_DENO_VERSION" \
      DEVOPS_DENO_URL "$DEVOPS_DENO_URL" \
      DEVOPS_DENO_SHA256 "$DEVOPS_DENO_SHA256" \
      DEVOPS_DENO_ARCHITECTURE "$DEVOPS_DENO_ARCHITECTURE" \
      DEVOPS_DENO_ARCHIVE_FILENAME "$DEVOPS_DENO_ARCHIVE_FILENAME" \
      DEVOPS_DENO_ARCHIVE_FILES "$DEVOPS_DENO_ARCHIVE_FILES" \
      DEVOPS_DENO_INSTALL_ROOT "$DEVOPS_DENO_INSTALL_ROOT" \
      DEVOPS_DENO_BINARY_PATH "$DEVOPS_DENO_BINARY_PATH" \
      DEVOPS_YT_DLP_VERSION "$DEVOPS_YT_DLP_VERSION" \
      DEVOPS_YT_DLP_URL "$DEVOPS_YT_DLP_URL" \
      DEVOPS_YT_DLP_SHA256 "$DEVOPS_YT_DLP_SHA256" \
      DEVOPS_YT_DLP_ARCHITECTURE "$DEVOPS_YT_DLP_ARCHITECTURE" \
      DEVOPS_YT_DLP_ARCHIVE_FILENAME "$DEVOPS_YT_DLP_ARCHIVE_FILENAME" \
      DEVOPS_YT_DLP_INSTALL_ROOT "$DEVOPS_YT_DLP_INSTALL_ROOT" \
      DEVOPS_YT_DLP_BINARY_PATH "$DEVOPS_YT_DLP_BINARY_PATH" \
      DEVOPS_YT_DLP_PAYLOAD_PATH "$DEVOPS_YT_DLP_PAYLOAD_PATH" \
      DEVOPS_YT_DLP_EJS_VERSION "$DEVOPS_YT_DLP_EJS_VERSION" \
      DEVOPS_YT_DLP_PLUGINS_MANIFEST_PATH "$plugins_manifest_target_path" \
      DEVOPS_ANSIBLE_CORE_VERSION "$DEVOPS_ANSIBLE_CORE_VERSION" \
      DEVOPS_ANSIBLE_CORE_URL "$DEVOPS_ANSIBLE_CORE_URL" \
      DEVOPS_ANSIBLE_CORE_SHA256 "$DEVOPS_ANSIBLE_CORE_SHA256" \
      DEVOPS_ANSIBLE_CORE_ARCHITECTURE "$DEVOPS_ANSIBLE_CORE_ARCHITECTURE" \
      DEVOPS_ANSIBLE_CORE_ARCHIVE_FILENAME "$DEVOPS_ANSIBLE_CORE_ARCHIVE_FILENAME" \
      DEVOPS_ANSIBLE_CORE_PACKAGE_ROOTS "$DEVOPS_ANSIBLE_CORE_PACKAGE_ROOTS" \
      DEVOPS_ANSIBLE_CORE_DIST_INFO_ROOT "$DEVOPS_ANSIBLE_CORE_DIST_INFO_ROOT" \
      DEVOPS_ANSIBLE_CORE_MAX_ARCHIVE_MEMBERS "$DEVOPS_ANSIBLE_CORE_MAX_ARCHIVE_MEMBERS" \
      DEVOPS_ANSIBLE_CORE_MAX_EXTRACTED_BYTES "$DEVOPS_ANSIBLE_CORE_MAX_EXTRACTED_BYTES" \
      DEVOPS_ANSIBLE_CORE_INSTALL_ROOT "$DEVOPS_ANSIBLE_CORE_INSTALL_ROOT" \
      DEVOPS_ANSIBLE_CORE_BINARY_PATH "$DEVOPS_ANSIBLE_CORE_BINARY_PATH" \
      DEVOPS_OPENTOFU_VERSION "$DEVOPS_OPENTOFU_VERSION" \
      DEVOPS_OPENTOFU_URL "$DEVOPS_OPENTOFU_URL" \
      DEVOPS_OPENTOFU_SHA256 "$DEVOPS_OPENTOFU_SHA256" \
      DEVOPS_OPENTOFU_ARCHITECTURE "$DEVOPS_OPENTOFU_ARCHITECTURE" \
      DEVOPS_OPENTOFU_ARCHIVE_FILENAME "$DEVOPS_OPENTOFU_ARCHIVE_FILENAME" \
      DEVOPS_OPENTOFU_ARCHIVE_FILES "$DEVOPS_OPENTOFU_ARCHIVE_FILES" \
      DEVOPS_OPENTOFU_INSTALL_ROOT "$DEVOPS_OPENTOFU_INSTALL_ROOT" \
      DEVOPS_OPENTOFU_BINARY_PATH "$DEVOPS_OPENTOFU_BINARY_PATH" \
      DEVOPS_TERRAFORM_VERSION "$DEVOPS_TERRAFORM_VERSION" \
      DEVOPS_TERRAFORM_URL "$DEVOPS_TERRAFORM_URL" \
      DEVOPS_TERRAFORM_SHA256 "$DEVOPS_TERRAFORM_SHA256" \
      DEVOPS_TERRAFORM_ARCHITECTURE "$DEVOPS_TERRAFORM_ARCHITECTURE" \
      DEVOPS_TERRAFORM_ARCHIVE_FILENAME "$DEVOPS_TERRAFORM_ARCHIVE_FILENAME" \
      DEVOPS_TERRAFORM_ARCHIVE_FILES "$DEVOPS_TERRAFORM_ARCHIVE_FILES" \
      DEVOPS_TERRAFORM_INSTALL_ROOT "$DEVOPS_TERRAFORM_INSTALL_ROOT" \
      DEVOPS_TERRAFORM_BINARY_PATH "$DEVOPS_TERRAFORM_BINARY_PATH" \
      DEVOPS_PACKER_VERSION "$DEVOPS_PACKER_VERSION" \
      DEVOPS_PACKER_URL "$DEVOPS_PACKER_URL" \
      DEVOPS_PACKER_SHA256 "$DEVOPS_PACKER_SHA256" \
      DEVOPS_PACKER_ARCHITECTURE "$DEVOPS_PACKER_ARCHITECTURE" \
      DEVOPS_PACKER_ARCHIVE_FILENAME "$DEVOPS_PACKER_ARCHIVE_FILENAME" \
      DEVOPS_PACKER_ARCHIVE_FILES "$DEVOPS_PACKER_ARCHIVE_FILES" \
      DEVOPS_PACKER_INSTALL_ROOT "$DEVOPS_PACKER_INSTALL_ROOT" \
      DEVOPS_PACKER_BINARY_PATH "$DEVOPS_PACKER_BINARY_PATH" \
      DEVOPS_WRANGLER_VERSION "$DEVOPS_WRANGLER_VERSION" \
      DEVOPS_WRANGLER_URL "$DEVOPS_WRANGLER_URL" \
      DEVOPS_WRANGLER_SHA512 "$DEVOPS_WRANGLER_SHA512" \
      DEVOPS_WRANGLER_NPM_INTEGRITY "$DEVOPS_WRANGLER_NPM_INTEGRITY" \
      DEVOPS_WRANGLER_ARCHITECTURE "$DEVOPS_WRANGLER_ARCHITECTURE" \
      DEVOPS_WRANGLER_ARCHIVE_FILENAME "$DEVOPS_WRANGLER_ARCHIVE_FILENAME" \
      DEVOPS_WRANGLER_ARCHIVE_ROOT "$DEVOPS_WRANGLER_ARCHIVE_ROOT" \
      DEVOPS_WRANGLER_PACKAGE_NAME "$DEVOPS_WRANGLER_PACKAGE_NAME" \
      DEVOPS_WRANGLER_NODE_REQUIREMENT "$DEVOPS_WRANGLER_NODE_REQUIREMENT" \
      DEVOPS_WRANGLER_NODE_ROOT "$DEVOPS_WRANGLER_NODE_ROOT" \
      DEVOPS_WRANGLER_NPM_REGISTRY_URL "$DEVOPS_WRANGLER_NPM_REGISTRY_URL" \
      DEVOPS_WRANGLER_INSTALL_ROOT "$DEVOPS_WRANGLER_INSTALL_ROOT" \
      DEVOPS_WRANGLER_BINARY_PATH "$DEVOPS_WRANGLER_BINARY_PATH" \
      DEVOPS_APTLY_RELEASE_VERSION "$DEVOPS_APTLY_RELEASE_VERSION" \
      DEVOPS_APTLY_RELEASE_URL "$DEVOPS_APTLY_RELEASE_URL" \
      DEVOPS_APTLY_RELEASE_SHA256 "$DEVOPS_APTLY_RELEASE_SHA256" \
      DEVOPS_APTLY_RELEASE_ARCHITECTURE "$DEVOPS_APTLY_RELEASE_ARCHITECTURE" \
      DEVOPS_APTLY_RELEASE_ARCHIVE_FILENAME "$DEVOPS_APTLY_RELEASE_ARCHIVE_FILENAME" \
      DEVOPS_APTLY_RELEASE_ARCHIVE_ROOT "$DEVOPS_APTLY_RELEASE_ARCHIVE_ROOT" \
      DEVOPS_APTLY_RELEASE_ARCHIVE_FILES "$DEVOPS_APTLY_RELEASE_ARCHIVE_FILES" \
      DEVOPS_APTLY_INSTALL_ROOT "$DEVOPS_APTLY_INSTALL_ROOT" \
      DEVOPS_APTLY_BINARY_PATH "$DEVOPS_APTLY_BINARY_PATH" \
      DEVOPS_OSC_RELEASE_VERSION "$DEVOPS_OSC_RELEASE_VERSION" \
      DEVOPS_OSC_RELEASE_URL "$DEVOPS_OSC_RELEASE_URL" \
      DEVOPS_OSC_RELEASE_SHA256 "$DEVOPS_OSC_RELEASE_SHA256" \
      DEVOPS_OSC_RELEASE_ARCHITECTURE "$DEVOPS_OSC_RELEASE_ARCHITECTURE" \
      DEVOPS_OSC_RELEASE_ARCHIVE_FILENAME "$DEVOPS_OSC_RELEASE_ARCHIVE_FILENAME" \
      DEVOPS_OSC_RELEASE_PACKAGE_ROOT "$DEVOPS_OSC_RELEASE_PACKAGE_ROOT" \
      DEVOPS_OSC_RELEASE_DIST_INFO_ROOT "$DEVOPS_OSC_RELEASE_DIST_INFO_ROOT" \
      DEVOPS_OSC_INSTALL_ROOT "$DEVOPS_OSC_INSTALL_ROOT" \
      DEVOPS_OSC_BINARY_PATH "$DEVOPS_OSC_BINARY_PATH" \
      DEVOPS_OBS_BUILD_TAG "$DEVOPS_OBS_BUILD_TAG" \
      DEVOPS_OBS_BUILD_COMMIT "$DEVOPS_OBS_BUILD_COMMIT" \
      DEVOPS_OBS_BUILD_URL "$DEVOPS_OBS_BUILD_URL" \
      DEVOPS_OBS_BUILD_SHA256 "$DEVOPS_OBS_BUILD_SHA256" \
      DEVOPS_OBS_BUILD_ARCHITECTURE "$DEVOPS_OBS_BUILD_ARCHITECTURE" \
      DEVOPS_OBS_BUILD_ARCHIVE_FILENAME "$DEVOPS_OBS_BUILD_ARCHIVE_FILENAME" \
      DEVOPS_OBS_BUILD_ARCHIVE_ROOT "$DEVOPS_OBS_BUILD_ARCHIVE_ROOT" \
      DEVOPS_OBS_BUILD_INSTALL_ROOT "$DEVOPS_OBS_BUILD_INSTALL_ROOT" \
      DEVOPS_OBS_BUILD_BINARY_PATH "$DEVOPS_OBS_BUILD_BINARY_PATH" \
      DEVOPS_OBS_BUILD_ENTRYPOINTS "$DEVOPS_OBS_BUILD_ENTRYPOINTS"
  then
    rm -f -- "$helper_host_path" "$policy_host_path" "$plugins_manifest_host_path"
    devops_fatal "failed to render upstream DevOps tool policy"
  fi
  chown root:root "$policy_host_path"
  chmod 0600 "$policy_host_path"

  devops_mode=$(source_installation_mode_effective) || devops_fatal "invalid installation mode"
  devops_artifact_stage=
  set -- --policy "$policy_target_path"
  if [ "$devops_mode" = offline ] || external_artifact_directory >/dev/null 2>&1; then
    if devops_artifact_stage=$(installer_artifact_target_stage_create devops-upstream); then
      devops_artifact_path=$(installer_artifact_target_stage_path "$devops_artifact_stage") ||
        devops_fatal "invalid DevOps archive stage"
      (umask 077; installer_run_bounded 30 chroot "$target_root" \
        __INSTALLER_PATH_DIR_USR_BIN__/python3 -I -B "$helper_target_path" \
        --policy "$policy_target_path" --acquisition-plan >"$devops_artifact_path/plan") ||
        devops_fatal "cannot resolve DevOps acquisition plan"
      while IFS='|' read -r algorithm expected url extra; do
        [ -z "$extra" ] || devops_fatal "invalid DevOps archive plan"
        case "$algorithm" in
          sha256) external_digest_valid "$expected" || devops_fatal "invalid DevOps SHA-256" ;;
          sha512) case "$expected" in ''|*[!a-f0-9]*) devops_fatal "invalid DevOps SHA-512" ;; esac
            [ "${#expected}" -eq 128 ] || devops_fatal "invalid DevOps SHA-512 length" ;;
          *) devops_fatal "invalid DevOps archive digest algorithm" ;;
        esac
        offline_public_request_key artifact "$url" >/dev/null ||
          devops_fatal "invalid public DevOps release URL"
        candidate=$devops_artifact_path/input-$expected
        if [ "$devops_mode" = offline ]; then
          if [ "$algorithm" = sha256 ]; then
            installer_artifact_target_prepare "$devops_artifact_stage" "$expected" 2147483648 ||
              installer_offline_restore_public artifact "$url" "$candidate" "$expected" ||
              devops_fatal "required offline DevOps archive unavailable"
          else
            installer_offline_restore_public artifact "$url" "$candidate" ||
              devops_fatal "required offline DevOps archive unavailable"
          fi
        elif [ "$algorithm" = sha256 ]; then
          installer_artifact_target_prepare "$devops_artifact_stage" "$expected" 2147483648 || :
        else
          installer_prefer_cached_public artifact "$url" "$candidate" || :
        fi
      done <"$devops_artifact_path/plan"
      if [ "$devops_mode" = offline ]; then
        installer_offline_restore_dependency npm-wrangler "$devops_artifact_path/npm-wrangler.tar" ||
          devops_fatal "required offline Wrangler dependency closure unavailable"
      else
        installer_prefer_restore_dependency npm-wrangler "$devops_artifact_path/npm-wrangler.tar" || :
      fi
      set -- "$@" --artifact-stage "$devops_artifact_stage"
    elif [ "$devops_mode" = offline ]; then
      devops_fatal "offline DevOps archive stage unavailable"
    fi
  fi
  if [ "$devops_mode" = offline ]; then
    # Native npm/build subprocesses must not bypass the offline downloader.
    devops_unshare=$(target_real_unshare_command) || exit $?
    set -- "$devops_unshare" --net -- \
      __INSTALLER_PATH_DIR_USR_BIN__/python3 -I -B "$helper_target_path" "$@" --offline
  else
    set -- __INSTALLER_PATH_DIR_USR_BIN__/python3 -I -B "$helper_target_path" "$@"
  fi
  devops_status=0
  (run_in_target "provision pinned upstream DevOps tools" "$@") || devops_status=$?
  case "$devops_status" in
    76|124|125|129|130|137|143) devops_fatal "upstream DevOps provisioning interrupted; private stage retained" ;;
  esac
  if [ -n "$devops_artifact_stage" ]; then
    if [ "$devops_mode" != offline ]; then
      # Workers have been joined. Preserve individually authenticated inputs
      # even after a definite provisioning failure. Never collect on an
      # uncertain timeout/signal outcome or trust an unused cache candidate.
      while IFS='|' read -r algorithm expected url extra; do
        output=$devops_artifact_path/output-$expected
        if ! external_private_file "$output" &&
           external_private_file "$devops_artifact_path/verified-$expected"; then
          output=$devops_artifact_path/input-$expected
        fi
        if external_private_file "$output"; then
          pin=
          [ "$algorithm" != sha256 ] || pin=$expected
          installer_offline_record_public artifact "$url" "$output" "$pin" ||
            installer_warn "optional DevOps archive capture failed"
        fi
      done <"$devops_artifact_path/plan"
    fi
    if [ "$devops_mode" != offline ]; then
      if external_private_file "$devops_artifact_path/.npm-wrangler-reused"; then
        installer_prefer_retain_dependency npm-wrangler || :
      elif external_private_file "$devops_artifact_path/.npm-wrangler-captured" &&
           external_private_file "$devops_artifact_path/npm-wrangler.tar"; then
        installer_offline_publish_dependency npm-wrangler "$devops_artifact_path/npm-wrangler.tar" ||
          installer_warn "optional Wrangler dependency closure capture failed"
      fi
    fi
    installer_artifact_target_stage_cleanup "$devops_artifact_stage" ||
      installer_warn "optional DevOps archive stage cleanup failed"
  fi
  rm -f -- "$helper_host_path" "$policy_host_path" "$plugins_manifest_host_path"
  [ "$devops_status" -eq 0 ] || devops_fatal "upstream DevOps tool provisioning failed"
  unset plugins_manifest_target_path plugins_manifest_host_path \
    plugins_manifest_source_path plugins_manifest_rendered_path
}

devops_install_pinned_rustup() {
  # Rustup's official archive publishes a checksum-addressed bootstrap
  # executable. Stage that profile-selected executable atomically at the
  # requested global path; account toolchains remain in /pool-backed state.
  # shellcheck disable=SC2016
  devops_run_pinned_shell "acquire and install pinned Rustup bootstrap" rustup "$DEVOPS_RUSTUP_SHA256" '
umask 022

rustup_fatal() {
  printf "fatal: %s\n" "$*" >&2
  exit 1
}

[ "$#" -eq 7 ] || rustup_fatal "Rustup argument contract requires 7 values (received $#)"

rustup_require_command() {
  command -v "$1" >__INSTALLER_PATH_DIR_DEV__/null 2>&1 ||
    rustup_fatal "required command is unavailable: $1"
}

rustup_validate_positive_integer() {
  label=$1
  value=$2

  case "$value" in
    ""|*[!0123456789]*) rustup_fatal "${label} must be a positive integer" ;;
  esac
  [ "$value" -gt 0 ] || rustup_fatal "${label} must be greater than zero"
}

rustup_version=$1
rustup_url=$2
expected_sha256=$3
target_triple=$4
install_dir=$5
rustup_init_path=$6
download_timeout=$7
rustup_archive_filename=${rustup_url##*/}
install_parent=${install_dir%/*}
binary_dir=${rustup_init_path%/*}

printf "%s\n" "$rustup_version" |
  grep -Eq "^[0-9]+\.[0-9]+\.[0-9]+$" ||
  rustup_fatal "Rustup version is not semantic"
[ "$target_triple" = x86_64-unknown-linux-gnu ] ||
  rustup_fatal "Rustup target triple is not the managed Linux AMD64 target"
case "$rustup_url" in
  https://*/*) ;;
  *) rustup_fatal "Rustup source URL must be HTTPS and include a release filename" ;;
esac
[ -n "$rustup_archive_filename" ] ||
  rustup_fatal "Rustup source URL has no release filename"
case "$rustup_archive_filename" in
  */*) rustup_fatal "Rustup source URL filename must not contain a slash" ;;
esac
case "$install_dir" in
  /*|/*/*) ;;
  *) rustup_fatal "Rustup install root must be absolute" ;;
esac
case "$rustup_init_path" in
  "$install_dir"/*) ;;
  *) rustup_fatal "Rustup binary path must be below the managed install root" ;;
esac
[ "${#expected_sha256}" -eq 64 ] ||
  rustup_fatal "Rustup SHA-256 must contain 64 lowercase hexadecimal characters"
case "$expected_sha256" in
  *[!0123456789abcdef]*)
    rustup_fatal "Rustup SHA-256 must contain 64 lowercase hexadecimal characters"
    ;;
esac
rustup_validate_positive_integer "download timeout" "$download_timeout"

for required_command in awk chown curl grep install mktemp rm sha256sum tr wc; do
  rustup_require_command "$required_command"
done
unset required_command

[ -d "$install_parent" ] || install -d -m 0755 "$install_parent"
[ ! -L "$install_parent" ] ||
  rustup_fatal "${install_parent} must not be a symlink"
[ ! -e "$install_dir" ] && [ ! -L "$install_dir" ] ||
  rustup_fatal "Rustup install path already exists; this fresh-install helper will not replace it: $install_dir"

staging_dir=$(mktemp -d "${install_parent}/.devops-rustup.XXXXXXXX") ||
  rustup_fatal "unable to allocate Rustup staging directory"
cleanup() {
  rm -rf -- "$staging_dir"
}
trap cleanup EXIT HUP INT TERM

payload_path="${staging_dir}/${rustup_archive_filename}"
devops_pinned_acquire "$rustup_url" "$expected_sha256" "$payload_path" "$download_timeout" ||
  rustup_fatal "unable to acquire verified Rustup bootstrap"

install -d -m 0755 "$binary_dir"
install -m 0755 "$payload_path" "$rustup_init_path"
chown root:root "$install_dir" "$binary_dir" "$rustup_init_path"
{
  printf "version=%s\n" "$rustup_version"
  printf "source_url=%s\n" "$rustup_url"
  printf "sha256=%s\n" "$expected_sha256"
  printf "architecture=%s\n" "$target_triple"
} >"${install_dir}/.rustup-bootstrap"
chmod 0644 "${install_dir}/.rustup-bootstrap"
chown root:root "${install_dir}/.rustup-bootstrap"

printf "installed Rustup %s bootstrap at %s\n" "$rustup_version" "$rustup_init_path"
' \
    "$DEVOPS_RUSTUP_VERSION" \
    "$DEVOPS_RUSTUP_URL" \
    "$DEVOPS_RUSTUP_SHA256" \
    "$DEVOPS_RUSTUP_TARGET_TRIPLE" \
    "$DEVOPS_RUSTUP_INSTALL_ROOT" \
    "$DEVOPS_RUSTUP_BINARY_PATH" \
    "$DEVOPS_UPSTREAM_DOWNLOAD_TIMEOUT_SECONDS"
}

# Account-owned native installation stays separate from root acquisition.
# Never give the account access to the private removable cache or root stage.
devops_stage_rust_cli_archive() (
  set -eu
  stage=$1; digest=$2; url=$3; mode=$4; capture=$5
  external_digest_valid "$digest" || exit 1
  case "$capture" in true|false) ;; *) exit 1 ;; esac
  [ "$mode" != offline ] || [ "$capture" = false ] || exit 1
  destination=$target_root$stage/$digest
  if ! installer_artifact_restore_wait "$digest" "$destination" 2147483648; then
    [ "$mode" != offline ] || exit 1
    body=$(devops_pinned_acquisition_code) || exit 1
    body="$body
devops_pinned_acquire \"\$1\" \"\$2\" \"\$3\" \"\$4\""
    (run_in_target "acquire pinned public Rust CLI archive" "$DIR_USR_BIN/env" \
      DEVOPS_INSTALL_MODE="$mode" DEVOPS_ARTIFACT_STAGE= \
      "$DIR_BIN/sh" -eu -c "$body" sh "$url" "$digest" \
      "$stage/$digest" "$DEVOPS_UPSTREAM_DOWNLOAD_TIMEOUT_SECONDS") || exit "$?"
    if [ "$capture" = true ]; then
      installer_artifact_publish_verified "$digest" "$destination" 2147483648 ||
        installer_warn "optional Rust CLI archive capture failed digest=$digest" || :
    fi
  fi
  chmod 0444 "$destination"
)

devops_install_pinned_rust_cli_binaries() (
  set -eu
  mode=$(source_installation_mode_effective) || exit 1
  public_stage=; helper_owned=false; retained=false
  cleanup_rust_cli() {
    rc=$?
    trap - 0
    trap '' HUP INT TERM
    if [ "$retained" = true ]; then
      installer_error "Rust CLI acquisition workspace retained after interrupted operation" || :
      exit "$rc"
    fi
    if [ "$helper_owned" = true ]; then
      rm -f -- "$helper_host_path" || exit 76
    fi
    if [ -n "$public_stage" ]; then
      chmod 0700 "$public_stage" && rm -rf -- "$public_stage" || exit 76
    fi
    exit "$rc"
  }
  trap cleanup_rust_cli 0
  trap 'retained=true; exit 129' HUP
  trap 'retained=true; exit 130' INT
  trap 'retained=true; exit 143' TERM
  stage_arg=
  # installer_artifact_directory also accepts the per-install local spool.
  # That spool can supply verified input, but is not persistent cache media.
  # Admit persistent capture once, and let publication revalidate its mount
  # and digest for every actual write. An unavailable store is not a failed
  # archive installation or three separate failed capture attempts.
  capture=false
  if [ "$mode" != offline ]; then
    if [ "${EXTERNAL_CACHE_ARTIFACTS:-true}" != true ]; then
      installer_info "Rust CLI persistent artifact capture disabled" || :
    elif external_artifact_directory >/dev/null; then
      capture=true
    else
      installer_info "Rust CLI persistent artifact store unavailable; retaining verified installation path without persistent capture" || :
    fi
  fi
  prepare_rust_cli_stage() {
    parent=$target_root$DIR_VAR_TMP
    [ -d "$parent" ] && installer_apt_safe_path "$parent" || return 1
    public_stage=$(umask 077; mktemp -d "$parent/.installer-rust-cli.XXXXXX") || return 1
    stage_arg=${public_stage#"$target_root"}
    devops_stage_rust_cli_archive "$stage_arg" "$DEVOPS_CARGO_BINSTALL_SHA256" "$DEVOPS_CARGO_BINSTALL_URL" "$mode" "$capture" || return "$?"
    if [ "$DEVOPS_DOTSLASH_SOURCE_BUILD" = 0 ]; then
      devops_stage_rust_cli_archive "$stage_arg" "$DEVOPS_DOTSLASH_SHA256" "$DEVOPS_DOTSLASH_URL" "$mode" "$capture" || return "$?"
    fi
    if [ "$DEVOPS_UV_SOURCE_BUILD" = 0 ]; then
      devops_stage_rust_cli_archive "$stage_arg" "$DEVOPS_UV_SHA256" "$DEVOPS_UV_URL" "$mode" "$capture" || return "$?"
    fi
    chmod 0711 "$public_stage"
  }
  if [ "$capture" = true ] || installer_artifact_directory >/dev/null; then
    stage_status=0
    prepare_rust_cli_stage || stage_status=$?
    case "$stage_status" in
      0) ;;
      76|124|125|129|130|137|143) retained=true; exit "$stage_status" ;;
      *)
        [ "$mode" != offline ] || exit "$stage_status"
        if [ -n "$public_stage" ]; then
          chmod 0700 "$public_stage" && rm -rf -- "$public_stage" || exit 76
        fi
        public_stage=; stage_arg=
        installer_warn "optional Rust CLI cache stage unavailable; using native online installation"
        ;;
    esac
  else
    [ "$mode" != offline ] || devops_fatal "required offline Rust CLI archives unavailable"
  fi
  helper_repo_path=$(installer_repo_file_value scripts/late/devops-rust-tools.py)
  helper_target_path=/tmp/installer-devops-rust-tools.py
  helper_host_path="${target_root}${helper_target_path}"

  [ ! -e "$helper_host_path" ] && [ ! -L "$helper_host_path" ] ||
    devops_fatal "temporary prebuilt Rust tool installer path already exists"
  bootstrap_fetch_seed_file \
    "$seed_base" \
    "$helper_repo_path" \
    "$helper_host_path" \
    0755 \
    "prebuilt Rust tool installer ${helper_repo_path}"
  helper_owned=true
  chown root:root "$helper_host_path"

  status=0
  devops_run_as_account \
    "validate and install selected pinned Rust CLI archives" \
    __INSTALLER_PATH_DIR_USR_BIN__/python3 "$helper_target_path" \
      --install-root "$CARGO_INSTALL_ROOT" \
      --artifact-stage "$stage_arg" \
      --download-timeout-seconds "$DEVOPS_UPSTREAM_DOWNLOAD_TIMEOUT_SECONDS" \
      --max-archive-members "$DEVOPS_UPSTREAM_MAX_ARCHIVE_MEMBERS" \
      --max-extracted-bytes "$DEVOPS_UPSTREAM_MAX_EXTRACTED_BYTES" \
      --binstall-version "$DEVOPS_CARGO_BINSTALL_VERSION" \
      --binstall-url "$DEVOPS_CARGO_BINSTALL_URL" \
      --binstall-sha256 "$DEVOPS_CARGO_BINSTALL_SHA256" \
      --binstall-architecture "$DEVOPS_CARGO_BINSTALL_ARCHITECTURE" \
      --binstall-archive-filename "$DEVOPS_CARGO_BINSTALL_ARCHIVE_FILENAME" \
      --binstall-archive-files "$DEVOPS_CARGO_BINSTALL_ARCHIVE_FILES" \
      --dotslash-source-build "$DEVOPS_DOTSLASH_SOURCE_BUILD" \
      --dotslash-version "$DEVOPS_DOTSLASH_VERSION" \
      --dotslash-url "$DEVOPS_DOTSLASH_URL" \
      --dotslash-sha256 "$DEVOPS_DOTSLASH_SHA256" \
      --dotslash-architecture "$DEVOPS_DOTSLASH_ARCHITECTURE" \
      --dotslash-archive-filename "$DEVOPS_DOTSLASH_ARCHIVE_FILENAME" \
      --dotslash-archive-files "$DEVOPS_DOTSLASH_ARCHIVE_FILES" \
      --uv-source-build "$DEVOPS_UV_SOURCE_BUILD" \
      --uv-version "$DEVOPS_UV_VERSION" \
      --uv-url "$DEVOPS_UV_URL" \
      --uv-sha256 "$DEVOPS_UV_SHA256" \
      --uv-architecture "$DEVOPS_UV_ARCHITECTURE" \
      --uv-archive-filename "$DEVOPS_UV_ARCHIVE_FILENAME" \
      --uv-archive-root "$DEVOPS_UV_ARCHIVE_ROOT" \
      --uv-archive-files "$DEVOPS_UV_ARCHIVE_FILES" || status=$?
  case "$status" in 76|124|125|129|130|137|143) retained=true ;; esac
  [ "$status" -eq 0 ] || exit "$status"
)


# Let native Rustup install the original distribution packages from a local
# file mirror. Capture is optional online; strict replay has no fallback.
devops_install_rustup_toolchain() (
  set -eu
  mode=$(source_installation_mode_effective) || exit 1
  work=; retain=false; prepared=false
  trap 'if [ -n "$work" ] && [ "$retain" = false ]; then rm -rf -- "$work" || exit 76; fi' 0
  trap 'retain=true; exit 129' HUP
  trap 'retain=true; exit 130' INT
  trap 'retain=true; exit 143' TERM
  if [ "$mode" = offline ] || external_artifact_directory >/dev/null 2>&1; then
    parent=$target_root$DIR_VAR_TMP
    [ -d "$parent" ] && installer_apt_safe_path "$parent" || exit 1
    new_dependency_stage() {
      work=$(umask 077; mktemp -d "$parent/.installer-rustup-dist.XXXXXX") || exit 1
      inside=${work#"$target_root"}
      bootstrap_fetch_seed_file "$seed_base" \
        "$(installer_repo_file_value scripts/late/rustup-dist.py)" \
        "$work/prepare.py" 0600 "Rustup public distribution preparer" || exit 1
    }
    new_dependency_stage
    action=capture
    if [ "$mode" = offline ]; then
      installer_offline_restore_dependency rustup-dist "$work/inputs.zip" ||
        devops_fatal "required offline Rustup distribution unavailable"
      action=restore
    elif installer_prefer_restore_dependency rustup-dist "$work/inputs.zip"; then
      action=restore
    fi
    while :; do
      status=0
      # Preparation is recoverable before any account/toolchain mutation.
      # run_in_target would publish a permanent first-failure even if fallback succeeds.
      (attempt_in_target "prepare native Rustup distribution mirror" \
        "$DIR_USR_BIN/python3" -I -B "$inside/prepare.py" "$action" \
        "$inside/mirror" "$inside/inputs.zip" "$DEVOPS_RUSTUP_TOOLCHAIN" \
        "$DEVOPS_RUSTUP_TARGET_TRIPLE" "$DIR_USR_BIN/curl") || status=$?
      case "$status" in
        76|124|125|129|130|137|143) retain=true; exit "$status" ;;
      esac
      if [ "$status" -ne 0 ] && [ "$mode" != offline ] && [ "$action" = restore ]; then
        installer_warn "preferred rustup-dist inputs rejected; capturing fresh native inputs"
        rm -rf -- "$work" || { retain=true; exit 76; }
        work=
        new_dependency_stage
        action=capture
      else
        break
      fi
    done
    if [ "$status" -eq 0 ]; then
      prepared=true
      chmod 0711 "$work"
    elif [ "$mode" = offline ]; then
      exit "$status"
    else
      installer_warn "optional Rustup distribution capture unavailable; using native online installation"
    fi
  fi
  # The root preparer authenticated the complete closure. Retain it before
  # running the account-owned installer; a later build failure cannot
  # invalidate these already verified public inputs.
  if [ "$prepared" = true ] && [ "$mode" != offline ]; then
    if [ "$action" = restore ]; then
      installer_prefer_retain_dependency rustup-dist || :
    else
      installer_offline_publish_dependency rustup-dist "$work/inputs.zip" ||
        installer_warn "optional Rustup distribution capture failed"
    fi
  fi
  set --
  if [ "$prepared" = true ]; then
    set -- "$DIR_USR_BIN/env" "RUSTUP_DIST_SERVER=file://$inside/mirror"
  fi
  status=0
  devops_run_as_account "initialize Rustup toolchain and selected components" \
    "$@" "$DIR_USR_BIN/timeout" --signal=TERM --kill-after=30s 1200s \
    "$DEVOPS_RUSTUP_BINARY_PATH" -y --no-modify-path \
    --default-toolchain "$DEVOPS_RUSTUP_TOOLCHAIN" \
    --profile minimal --component rustfmt,rust-src || status=$?
  case "$status" in 76|124|125|129|130|137|143) retain=true ;; esac
  [ "$status" -eq 0 ] || exit "$status"

)


# The native upstream release archive is suitable for direct offline replay;
# never retain opaque cargo-binstall caches or CPU-specific fallback builds.
devops_install_bpf_linker() (
  set -eu
  mode=$(source_installation_mode_effective) || exit 1
  work=; retain=false; prepared=false
  trap 'if [ -n "$work" ] && [ "$retain" = false ]; then rm -rf -- "$work" || exit 76; fi' 0
  trap 'retain=true; exit 129' HUP
  trap 'retain=true; exit 130' INT
  trap 'retain=true; exit 143' TERM
  if [ "$mode" = offline ] || external_artifact_directory >/dev/null 2>&1; then
    parent=$target_root$DIR_VAR_TMP
    [ -d "$parent" ] && installer_apt_safe_path "$parent" || exit 1
    new_dependency_stage() {
      work=$(umask 077; mktemp -d "$parent/.installer-bpf-linker.XXXXXX") || exit 1
      inside=${work#"$target_root"}
      bootstrap_fetch_seed_file "$seed_base" \
        "$(installer_repo_file_value scripts/late/bpf-linker-release.py)" \
        "$work/prepare.py" 0600 "BPF linker upstream release preparer" || exit 1
    }
    new_dependency_stage
    action=capture
    if [ "$mode" = offline ]; then
      installer_offline_restore_dependency bpf-linker-release "$work/inputs.zip" ||
        devops_fatal "required offline BPF linker release unavailable"
      action=restore
    elif installer_prefer_restore_dependency bpf-linker-release "$work/inputs.zip"; then
      action=restore
    fi
    while :; do
      status=0
      # Preparation is recoverable before any account/toolchain mutation.
      # run_in_target would publish a permanent first-failure even if fallback succeeds.
      (attempt_in_target "prepare verified BPF linker release" "$DIR_USR_BIN/python3" -I -B \
        "$inside/prepare.py" "$action" "$inside" "$DIR_USR_BIN/curl" "$DIR_USR_BIN/zstd") || status=$?
      case "$status" in
        76|124|125|129|130|137|143) retain=true; exit "$status" ;;
      esac
      if [ "$status" -ne 0 ] && [ "$mode" != offline ] && [ "$action" = restore ]; then
        installer_warn "preferred bpf-linker-release inputs rejected; capturing fresh native inputs"
        rm -rf -- "$work" || { retain=true; exit 76; }
        work=
        new_dependency_stage
        action=capture
      else
        break
      fi
    done
    if [ "$status" -eq 0 ]; then
      prepared=true
      chmod 0711 "$work"
    elif [ "$mode" = offline ]; then
      exit "$status"
    else
      installer_warn "optional BPF linker release capture unavailable; using native online installation"
    fi
  fi
  # The root preparer authenticated the complete closure. Retain it before
  # running the account-owned installer; a later build failure cannot
  # invalidate these already verified public inputs.
  if [ "$prepared" = true ] && [ "$mode" != offline ]; then
    if [ "$action" = restore ]; then
      installer_prefer_retain_dependency bpf-linker-release || :
    else
      installer_offline_publish_dependency bpf-linker-release "$work/inputs.zip" ||
        installer_warn "optional BPF linker release capture failed"
    fi
  fi
  status=0
  if [ "$prepared" = true ]; then
    # Publish only as the managed account, with no overwrite of a competing
    # path. The source is root-owned, read-only and independently verified.
    devops_run_as_account "install verified upstream BPF linker" "$DIR_BIN/sh" -eu -c '
      directory=$CARGO_INSTALL_ROOT/bin
      [ -d "$directory" ] && [ ! -L "$directory" ] || exit 1
      destination=$directory/bpf-linker
      [ ! -e "$destination" ] && [ ! -L "$destination" ] || exit 1
      temp=$(mktemp "$directory/.bpf-linker.XXXXXX") || exit 1
      trap "rm -f -- \"\$temp\"" 0
      install -m 0755 "$1" "$temp" &&
        ln -- "$temp" "$destination"
    ' sh "$inside/bpf-linker" || status=$?
  else
    [ "$mode" != offline ] || exit 1
    devops_run_as_account "install BPF linker using cargo-binstall" \
      "$DIR_USR_BIN/env" CARGO_NET_RETRY=3 "$DIR_USR_BIN/timeout" \
      --signal=TERM --kill-after=30s 3600s cargo binstall \
      --no-confirm --locked --root "$CARGO_INSTALL_ROOT" bpf-linker || status=$?
  fi
  case "$status" in 76|124|125|129|130|137|143) retain=true ;; esac
  [ "$status" -eq 0 ] || exit "$status"

)

# Copy only a completed account-created public bundle into root-owned staging.
# The account must not control the root publication path or any ancestor of
# the opened input directory. No chmod/chown of an account-controlled inode.
devops_copy_account_public_bundle() (
  directory=$1; leaf=$2; destination=$3; uid=$4
  # Cache handoff happens only after the producer completed a verified
  # closure and all account-owned operations have stopped definitively.
  # Failure is advisory unless the caller cannot establish the outcome.
  (attempt_in_target "stage completed public dependency bundle" "$DIR_USR_BIN/python3" -I -B -c '
import os, stat, sys
directory, leaf, destination, uid = sys.argv[1:]
uid = int(uid)
if uid <= 0 or leaf not in ("capture.tar.gz", "inputs.zip"):
    raise SystemExit("invalid account artifact handoff")
parent = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
try:
    info = os.fstat(parent)
    if info.st_uid != uid or stat.S_IMODE(info.st_mode) != 0o700:
        raise SystemExit("unsafe account capture directory")
    fd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
    try:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != uid or before.st_nlink != 1
                or before.st_mode & 0o077 or not 0 < before.st_size <= 2147483648):
            raise SystemExit("unsafe account public bundle")
        total = 0
        out = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(out, "wb") as target, os.fdopen(os.dup(fd), "rb") as source:
            while block := source.read(1024 * 1024):
                total += len(block)
                if total > before.st_size:
                    raise SystemExit("account public bundle grew")
                target.write(block)
        after = os.fstat(fd)
        if total != before.st_size or (before.st_mtime_ns, before.st_ctime_ns, before.st_size) != (after.st_mtime_ns, after.st_ctime_ns, after.st_size):
            raise SystemExit("account public bundle changed")
    finally:
        os.close(fd)
finally:
    os.close(parent)
' "$directory" "$leaf" "$destination" "$uid")
)

devops_install_source_rust_cli() (
  set -eu
  tool=$1; version=$2; repository=$3; commit=$4; seconds=$5
  case "$tool" in dotslash|uv) ;; *) exit 1 ;; esac
  case "$seconds" in 3600|7200) ;; *) exit 1 ;; esac
  mode=$(source_installation_mode_effective) || exit 1
  work=; retain=false
  trap 'if [ -n "$work" ] && [ "$retain" = false ]; then rm -rf -- "$work" || exit 76; fi' 0
  trap 'retain=true; exit 76' HUP INT TERM
  action=online
  # The helper is always authenticated installer source, and the account
  # never receives access to the private removable cache itself.
  parent=$target_root$DIR_VAR_TMP
  [ -d "$parent" ] && installer_apt_safe_path "$parent" || exit 1
  work=$(umask 077; mktemp -d "$parent/.installer-cargo-source.XXXXXX") || exit 1
  inside=${work#"$target_root"}
  bootstrap_fetch_seed_file "$seed_base" \
    "$(installer_repo_file_value scripts/late/cargo-source-closure.py)" \
    "$work/helper.py" 0444 "native locked Cargo source preparer" || exit 1
  uid=${account_ids%%:*}; gid=${account_ids#*:}
  case "$uid:$gid" in 0:*|:*|*:|*[!0-9:]*) exit 1 ;; esac
  install -d -m 0700 -o "$uid" -g "$gid" "$work/output" || exit 1
  if [ "$mode" = offline ]; then
    installer_offline_restore_dependency "cargo-$tool" "$work/input.tar.gz" ||
      devops_fatal "required offline Cargo source closure unavailable: $tool"
    action=offline
  elif installer_prefer_restore_dependency "cargo-$tool" "$work/input.tar.gz"; then
    action=prefer
  elif external_artifact_directory >/dev/null 2>&1; then
    action=capture
  fi
  if [ "$action" = offline ] || [ "$action" = prefer ]; then
    chmod 0444 "$work/input.tar.gz" || exit 1
  fi
  chmod 0711 "$work"
  status=0
  devops_run_as_account "install selected locked Cargo source: $tool" \
    "$DIR_USR_BIN/timeout" --signal=TERM --kill-after=30s "${seconds}s" \
    "$DIR_USR_BIN/python3" -I -B "$inside/helper.py" "$action" "$tool" "$version" \
    "$repository" "$commit" "$inside/input.tar.gz" "$inside/output" || status=$?
  case "$status" in 76|124|125|129|130|137|143) retain=true; exit "$status" ;; esac
  install_status=$status
  if [ "$action" = prefer ] && [ -f "$work/output/reused" ] && [ ! -L "$work/output/reused" ]; then
    installer_prefer_retain_dependency "cargo-$tool" || :
  elif [ "$mode" != offline ] && [ -f "$work/output/capture.tar.gz" ] && [ ! -L "$work/output/capture.tar.gz" ]; then
    if devops_copy_account_public_bundle "$inside/output" capture.tar.gz "$inside/capture.tar.gz" "$uid"; then
      installer_offline_publish_dependency "cargo-$tool" "$work/capture.tar.gz" ||
        installer_warn "optional Cargo source closure publication failed: $tool"
    else
      status=$?
      case "$status" in
        76|124|125|129|130|137|143) retain=true; exit "$status" ;;
      esac
      installer_warn "optional Cargo source closure staging failed: $tool"
    fi
  fi
  exit "$install_status"
)
