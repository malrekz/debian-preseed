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
  trap 'cleanup_target_assets "$?" "$helper"' EXIT
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM
  stage_target_asset \
    "$(installer_repo_file_value scripts/desktop/compz-codecs-install.py)" \
    "$helper" 0700
  run_in_target "install pinned compz FLZMA2 codec" \
    __INSTALLER_PATH_DIR_USR_BIN__/env -i HOME=__INSTALLER_PATH_DIR_ROOT_HOME__ LC_ALL=C PATH=__INSTALLER_PATH_DIR_USR_SBIN__:__INSTALLER_PATH_DIR_USR_BIN__:__INSTALLER_PATH_DIR_SBIN__:__INSTALLER_PATH_DIR_BIN__ \
    INSTALLER_ARTIFACT_STAGE="" INSTALLER_ARTIFACT_MODE=online \
    LABWC_7ZIP_ZSTD_TAG="$LABWC_7ZIP_ZSTD_TAG" \
    LABWC_7ZIP_ZSTD_AMD64_URL="$LABWC_7ZIP_ZSTD_AMD64_URL" \
    LABWC_7ZIP_ZSTD_AMD64_SHA256="$LABWC_7ZIP_ZSTD_AMD64_SHA256" \
    LABWC_7ZIP_ZSTD_MAXIMUM_EXTRACTED_BYTES="$LABWC_7ZIP_ZSTD_MAXIMUM_EXTRACTED_BYTES" \
    LABWC_7ZIP_ZSTD_MAXIMUM_MEMBERS="$LABWC_7ZIP_ZSTD_MAXIMUM_MEMBERS" \
    __INSTALLER_PATH_DIR_USR_BIN__/timeout --signal=TERM --kill-after=10s 600s \
    __INSTALLER_PATH_DIR_USR_BIN__/python3 -I -B "$helper"
  desktop_log "staged_archive_codecs native_archive_owner=yes flzma2=pinned_prebuilt"
)
