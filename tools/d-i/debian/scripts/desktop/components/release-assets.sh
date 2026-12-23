#!/bin/sh
# Verified release archives used by the desktop role.

desktop_validate_release_pin() {
  release_label=$1
  release_tag=$2
  release_url=$3
  release_sha256=$4
  release_filename=$5

  case "$release_filename:$release_tag" in
    desktop-themes.tar.gz:themes-v[0-9]*.[0-9]*.[0-9]*) ;;
    wallpapers.tar.gz:wallpapers-v[0-9]*.[0-9]*.[0-9]*) ;;
    *) installer_fatal "${release_label} release tag is invalid: ${release_tag:-unset}" ;;
  esac
  case "$release_url" in
    https://*/"${release_tag}"/"${release_filename}") ;;
    *) installer_fatal "${release_label} release URL does not match its configured tag and filename" ;;
  esac
  [ "${#release_sha256}" -eq 64 ] ||
    installer_fatal "${release_label} release SHA-256 must contain 64 hexadecimal characters"
  case "$release_sha256" in
    *[!0123456789abcdef]*)
      installer_fatal "${release_label} release SHA-256 is not lowercase hexadecimal" ;;
  esac
}

desktop_download_release_archive() (
  set -eu
  release_label=$1
  release_tag=$2
  release_url=$3
  release_sha256=$4
  release_filename=$5
  destination=$6

  desktop_validate_release_pin "$release_label" "$release_tag" "$release_url" \
    "$release_sha256" "$release_filename"
  # Cache hits are hashed on their private staged copy. The same trusted
  # profile pin remains authoritative whether the bytes come from disk or HTTPS.
  release_maximum=2147483648
  if command -v installer_external_prefetch_wait >/dev/null 2>&1; then
    installer_external_prefetch_wait "$release_sha256" || :
  fi
  if command -v installer_artifact_restore >/dev/null 2>&1 &&
     installer_artifact_restore "$release_sha256" "$destination" "$release_maximum" "$release_url"; then
    desktop_log "reused_verified_release label=${release_label} tag=${release_tag} sha256=${release_sha256}"
    exit 0
  fi
  if command -v source_network_acquisition_allowed >/dev/null 2>&1 &&
     ! source_network_acquisition_allowed; then
    installer_fatal "offline release unavailable: ${release_label}"
    exit 1
  fi
  # The role runs in a fresh shell. Repository/module fetches load their
  # transport in subshells, so use the public API that loads it for this call.
  installer_fetch_url "${release_url%/*}" "${release_url##*/}" "$destination" 0600 ||
    installer_fatal "failed to download ${release_label} release archive"
  [ -f "$destination" ] && [ ! -L "$destination" ] ||
    installer_fatal "downloaded ${release_label} release archive is not a regular file"

  release_actual_sha256=$(sha256sum "$destination" | awk '{print $1}')
  [ "$release_actual_sha256" = "$release_sha256" ] ||
    installer_fatal "${release_label} release archive SHA-256 mismatch"
  if command -v installer_artifact_publish_verified >/dev/null 2>&1; then
    installer_artifact_publish_verified "$release_sha256" "$destination" "$release_maximum" "$release_url" || :
  elif command -v installer_offline_record_public >/dev/null 2>&1; then
    installer_offline_record_public artifact "$release_url" "$destination" "$release_sha256" || :
  fi
  desktop_log "downloaded_verified_release label=${release_label} tag=${release_tag} sha256=${release_sha256}"
)
