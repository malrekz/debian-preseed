#!/bin/sh
# The same canonical role serialization is used before and after partman.
# The planned role set never authorizes writing a target device.
deployment_layout_record() (
  umask 077
  state=$(installer_runtime_state_dir) || exit 1
  external_private_directory "$state" || exit 1
  work=$(mktemp "$state/.deployment-layout.XXXXXX") || exit 1
  trap 'rm -f "$work"' 0
  trap 'exit 1' HUP INT TERM
  [ "$#" -gt 0 ] || exit 1
  for entry in "$@"; do
    role=${entry%%:*}; fs=${entry#*:}
    deployment_volume_backend "$role" "$fs" >/dev/null || exit 1
    printf '%s\t%s\n' "$role" "$fs" >>"$work" || exit 1
  done
  deployment_volume_plan_validate "$work" || exit 1
  LC_ALL=C sort -o "$work" "$work" || exit 1
  # The live layout plan is installer-owned. Record no UUIDs, user paths,
  # device names, keys, or partition sizes in the external cache.
  plan=$state/deployment-layout.tsv
  if [ -e "$plan" ] || [ -L "$plan" ]; then
    external_private_file "$plan" &&
      [ "$(deployment_digest "$plan")" = "$(deployment_digest "$work")" ] || exit 1
  else
    mv "$work" "$plan" || exit 1
  fi
)

# Record and compare the actual role set after partman mounts the layout.
installer_deployment_layout_preflight() (
  umask 077
  [ "${EXTERNAL_CACHE_ENABLE:-false}:${EXTERNAL_CACHE_OFFLINE_TRUST:-false}" = true:true ] || exit 0
  root=$(external_cache_mount_root) || exit 0
  state=$(installer_runtime_state_dir) || exit 1
  external_private_directory "$state" || exit 1
  [ "$(installer_plan_value mode)" = fresh ] || exit 0
  deployment_layout_record "$@" || exit 76
  plan=$state/deployment-layout.tsv
  key=$(deployment_compatibility_key) || exit 1
  receipt=
  trap '[ -z "$receipt" ] || rm -f "$receipt"' 0
  trap 'exit 1' HUP INT TERM
  candidate=$state/deployment-candidate.ready
  [ ! -e "$candidate" ] && [ ! -L "$candidate" ] || exit 1
  directory=$(deployment_image_select "$plan") || {
    installer_info "deployment discovery: no compatible public image; personal checkpoint selection follows before native bootstrap" || :
    exit 0
  }
  layout_digest=$(deployment_digest "$plan") || exit 1
  [ "$(external_cache_mount_root)" = "$root" ] || exit 1
  receipt=$(mktemp "$state/.deployment-candidate.XXXXXX") || exit 1
  printf 'deployment-discovery-v1\t%s\t%s\t%s\t%s\n' \
    "$INSTALLER_RELEASE_ID" "$key" "${directory##*/}" "$layout_digest" >"$receipt" || exit 1
  mv "$receipt" "$candidate" || exit 1
  receipt=
  installer_info "deployment discovery: compatible image metadata present; native installation remains authoritative" || :
)
