#!/bin/sh
# Authenticated desktop archive tooling and its pinned prebuilt FLZMA2 codec.

desktop_stage_archive_codecs() (
  set -eu
  # Retain only the authenticated vendor codec. The native archive owner
  # is compiled by the common publisher; no interpreted runtime is staged.
  for obsolete in "$DIR_USR_LOCAL_BIN/compz" \
    "$DIR_USR_LOCAL_LIBEXEC/compz-worker" "$DIR_USR_LOCAL_LIBEXEC/compz-sandbox" \
    "$DIR_USR_LOCAL_LIBEXEC/compz-pipeline" "$DIR_USR_LOCAL_LIBEXEC/labwc-download-files.py" \
    "$DIR_USR_LOCAL_LIBEXEC/labwc-torrent-download.py"; do
    remove_target_asset "$obsolete" || return $?
  done
  helper="${DIR_USR_LOCAL_LIBEXEC}/installer-compz-codecs"
  artifact_stage=
  artifact_mode=$(source_installation_mode_effective) || installer_fatal 'invalid installation mode'
  trap 'status=$?; if command -v installer_artifact_native_cleanup >/dev/null 2>&1; then installer_artifact_native_cleanup "$status" "$artifact_stage" "$helper"; else cleanup_target_assets "$status" "$helper"; fi' EXIT
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM
  stage_target_asset \
    "$(installer_repo_file_value scripts/desktop/compz-codecs-install.py)" \
    "$helper" 0700
  if command -v installer_artifact_target_stage_create >/dev/null 2>&1; then
    artifact_stage=$(installer_artifact_target_stage_create compz) || artifact_stage=
    if [ -n "$artifact_stage" ]; then
      installer_artifact_target_prepare "$artifact_stage" "$LABWC_7ZIP_ZSTD_AMD64_SHA256" 134217728 || :
    fi
  fi
  run_in_target "install pinned compz FLZMA2 codec" \
    __INSTALLER_PATH_DIR_USR_BIN__/env -i HOME=__INSTALLER_PATH_DIR_ROOT_HOME__ LC_ALL=C PATH=__INSTALLER_PATH_DIR_USR_SBIN__:__INSTALLER_PATH_DIR_USR_BIN__:__INSTALLER_PATH_DIR_SBIN__:__INSTALLER_PATH_DIR_BIN__ \
    INSTALLER_ARTIFACT_STAGE="$artifact_stage" INSTALLER_ARTIFACT_MODE="$artifact_mode" \
    LABWC_7ZIP_ZSTD_TAG="$LABWC_7ZIP_ZSTD_TAG" \
    LABWC_7ZIP_ZSTD_AMD64_URL="$LABWC_7ZIP_ZSTD_AMD64_URL" \
    LABWC_7ZIP_ZSTD_AMD64_SHA256="$LABWC_7ZIP_ZSTD_AMD64_SHA256" \
    LABWC_7ZIP_ZSTD_MAXIMUM_EXTRACTED_BYTES="$LABWC_7ZIP_ZSTD_MAXIMUM_EXTRACTED_BYTES" \
    LABWC_7ZIP_ZSTD_MAXIMUM_MEMBERS="$LABWC_7ZIP_ZSTD_MAXIMUM_MEMBERS" \
    __INSTALLER_PATH_DIR_USR_BIN__/timeout --signal=TERM --kill-after=10s 600s \
    __INSTALLER_PATH_DIR_USR_BIN__/python3 -I -B "$helper"
  if [ -n "$artifact_stage" ]; then
    installer_artifact_target_collect "$artifact_stage" "$LABWC_7ZIP_ZSTD_AMD64_SHA256" 134217728 ||
      installer_warn 'optional native artifact cache publication failed'
  fi
  desktop_log "staged_archive_codecs native_archive_owner=yes flzma2=pinned_prebuilt"
)
