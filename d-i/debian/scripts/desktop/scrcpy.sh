#!/bin/sh
# Install the profile-pinned official scrcpy release for managed ADB actions.

desktop_scrcpy_fail() {
  installer_fatal "scrcpy: $*"
}

desktop_scrcpy_validate_policy() {
  : "${SCRCPY_VERSION:?SCRCPY_VERSION must be set}"
  : "${SCRCPY_TAG:?SCRCPY_TAG must be set}"
  : "${SCRCPY_ARCHITECTURE:?SCRCPY_ARCHITECTURE must be set}"
  : "${SCRCPY_URL:?SCRCPY_URL must be set}"
  : "${SCRCPY_SHA256:?SCRCPY_SHA256 must be set}"
  : "${SCRCPY_MAXIMUM_ARCHIVE_BYTES:?SCRCPY_MAXIMUM_ARCHIVE_BYTES must be set}"
  : "${SCRCPY_MAXIMUM_EXTRACTED_BYTES:?SCRCPY_MAXIMUM_EXTRACTED_BYTES must be set}"
  : "${SCRCPY_MAXIMUM_MEMBERS:?SCRCPY_MAXIMUM_MEMBERS must be set}"

  [ "$SCRCPY_ARCHITECTURE" = amd64 ] ||
    desktop_scrcpy_fail "the pinned Linux x86-64 release requires an amd64 target"
  [ "$SCRCPY_TAG" = "v${SCRCPY_VERSION}" ] ||
    desktop_scrcpy_fail "release tag must match the pinned version"
  scrcpy_expected_url="https://github.com/Genymobile/scrcpy/releases/download/v${SCRCPY_VERSION}/scrcpy-linux-x86_64-v${SCRCPY_VERSION}.tar.gz"
  [ "$SCRCPY_URL" = "$scrcpy_expected_url" ] ||
    desktop_scrcpy_fail "download URL must be the pinned official Genymobile release archive"
  case "$SCRCPY_SHA256" in
    ''|*[!0123456789abcdef]*)
      desktop_scrcpy_fail "archive SHA-256 must be 64 lowercase hexadecimal characters"
      ;;
  esac
  [ "${#SCRCPY_SHA256}" -eq 64 ] ||
    desktop_scrcpy_fail "archive SHA-256 must be 64 lowercase hexadecimal characters"
  for scrcpy_limit in \
    "$SCRCPY_MAXIMUM_ARCHIVE_BYTES" \
    "$SCRCPY_MAXIMUM_EXTRACTED_BYTES" \
    "$SCRCPY_MAXIMUM_MEMBERS"
  do
    case "$scrcpy_limit" in
      ''|*[!0123456789]*) desktop_scrcpy_fail "archive limits must be unsigned integers" ;;
    esac
  done
  [ "$SCRCPY_MAXIMUM_ARCHIVE_BYTES" -gt 0 ] ||
    desktop_scrcpy_fail "compressed archive ceiling is too small"
  [ "$SCRCPY_MAXIMUM_EXTRACTED_BYTES" -gt 0 ] ||
    desktop_scrcpy_fail "extracted ceiling must be positive"
  [ "$SCRCPY_MAXIMUM_MEMBERS" -ge 4 ] ||
    desktop_scrcpy_fail "archive member ceiling is too small"
}

desktop_scrcpy_preflight_target_architecture() {
  desktop_scrcpy_validate_policy
  SCRCPY_TARGET_ARCHITECTURE=$(
    capture_in_target "detect target architecture for scrcpy" __INSTALLER_PATH_DIR_USR_BIN__/dpkg --print-architecture
  )
  [ "$SCRCPY_TARGET_ARCHITECTURE" = "$SCRCPY_ARCHITECTURE" ] ||
    desktop_scrcpy_fail \
      "pinned Linux x86-64 release requires ${SCRCPY_ARCHITECTURE}, target is ${SCRCPY_TARGET_ARCHITECTURE:-unset}"
}

desktop_install_scrcpy() (
  set -eu
  desktop_scrcpy_preflight_target_architecture
  helper=__INSTALLER_PATH_DIR_USR_LOCAL__/libexec/installer-scrcpy
  artifact_stage=
  artifact_mode=$(source_installation_mode_effective) || installer_fatal 'invalid installation mode'
  trap 'status=$?; if command -v installer_artifact_native_cleanup >/dev/null 2>&1; then installer_artifact_native_cleanup "$status" "$artifact_stage" "$helper"; else cleanup_target_assets "$status" "$helper"; fi' EXIT
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM
  stage_target_asset \
    "$(installer_repo_file_value scripts/desktop/scrcpy-install.py)" \
    "$helper" 0700
  if command -v installer_artifact_target_stage_create >/dev/null 2>&1; then
    artifact_stage=$(installer_artifact_target_stage_create scrcpy) || artifact_stage=
    if [ -n "$artifact_stage" ]; then
      installer_artifact_target_prepare "$artifact_stage" "$SCRCPY_SHA256" "$SCRCPY_MAXIMUM_ARCHIVE_BYTES" || :
    fi
  fi
  run_in_target "install pinned scrcpy release" \
    __INSTALLER_PATH_DIR_USR_BIN__/env -i HOME=__INSTALLER_PATH_DIR_ROOT_HOME__ LC_ALL=C PATH=__INSTALLER_PATH_DIR_USR_SBIN__:__INSTALLER_PATH_DIR_USR_BIN__:__INSTALLER_PATH_DIR_SBIN__:__INSTALLER_PATH_DIR_BIN__ \
    INSTALLER_ARTIFACT_STAGE="$artifact_stage" INSTALLER_ARTIFACT_MODE="$artifact_mode" \
    __INSTALLER_PATH_DIR_USR_BIN__/timeout --signal=TERM --kill-after=5s 900s \
    __INSTALLER_PATH_DIR_USR_BIN__/python3 -I "$helper" \
    --version "$SCRCPY_VERSION" --tag "$SCRCPY_TAG" \
    --url "$SCRCPY_URL" --sha256 "$SCRCPY_SHA256" \
    --architecture "$SCRCPY_ARCHITECTURE" \
    --max-archive "$SCRCPY_MAXIMUM_ARCHIVE_BYTES" \
    --max-extracted "$SCRCPY_MAXIMUM_EXTRACTED_BYTES" \
    --max-members "$SCRCPY_MAXIMUM_MEMBERS"
  if [ -n "$artifact_stage" ]; then
    installer_artifact_target_collect "$artifact_stage" "$SCRCPY_SHA256" "$SCRCPY_MAXIMUM_ARCHIVE_BYTES" ||
      installer_warn 'optional native artifact cache publication failed'
  fi
  desktop_log "installed_scrcpy version=${SCRCPY_VERSION} tag=${SCRCPY_TAG} archive_sha256=${SCRCPY_SHA256} activation=adb-menu"
)
