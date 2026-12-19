#!/bin/sh
# Appearance data, offline native capture and coherent native runtime publication.

# Mapping templates describe already-rendered native lines. Their six shadow
# markers remain literal grammar for value capture/editing, never runtime
# configuration. Every other installer marker is an unresolved input.
desktop_assert_appearance_registry_placeholders() {
  if ! LC_ALL=C awk '
    {
      gsub(/__INSTALLER_LABWC_WAYBAR_((INTERNAL|EXTERNAL)_(ACTIVE|PANEL)|SHARED_MENU(_HOVER)?)_SHADOW__/, "")
      if ($0 ~ /__INSTALLER_[[:alnum:]_]/) exit 1
    }
  ' "$1"; then
    installer_fatal 'appearance registry has unresolved installer fields outside its literal mapping grammar'
    return 1
  fi
}

# Only the native release is published. This installer path is for a fresh
# offline target, not a live upgrade; never delete existing runtime files or
# discard pending journal evidence to manufacture an empty target.
desktop_stage_appearance() (
  set -eu
  [ -n "${BOOTSTRAP_PREPARED_SOURCE_ROOT:-}" ] ||
    { installer_fatal 'native appearance requires prepared source'; exit 1; }
  for old in "${DIR_PYTHON3_SITE_PACKAGES}/labwc_appearance" \
             "${DIR_USR_LOCAL_BIN}/labwc-desktop-appearance" \
             "${DIR_USR_LOCAL_LIBEXEC}/labwc-appearance-greeter" \
             "${DIR_USR_LOCAL_LIBEXEC}/labwc-appearance-editor-worker" \
             "${DIR_USR_LOCAL_LIBEXEC}/labwc-appearance-native-editor" \
             "${DIR_USR_LOCAL_LIBEXEC}/labwc-appearance-wallpaper" \
             "${DIR_USR_LOCAL_LIBEXEC}/labwc-appearance-extension-worker" \
             "${DIR_USR_LOCAL_SHARE_LABWC_APPEARANCE}/release-mode" \
             "${DIR_VAR_LIB}/labwc-appearance/pending.json" \
             "${DIR_VAR_LIB}/labwc-appearance/fields-pending.json" \
             "${DIR_VAR_LIB}/labwc-appearance/wallpaper-pending.json"; do
    old_host=$(target_asset_host_path "$old")
    [ ! -e "$old_host" ] && [ ! -L "$old_host" ] ||
      { installer_fatal 'existing appearance runtime requires explicit migration'; exit 1; }
  done
  for directory in \
    "${DIR_USR_LOCAL_LIB}" \
    "${DIR_PYTHON3_LOCAL}" \
    "${DIR_PYTHON3_SITE_PACKAGES}" \
    "${DIR_PYTHON3_SITE_MANAGED_WORKFLOWS}" \
    "${DIR_USR_LOCAL_LIBEXEC}" \
    "${DIR_USR_LOCAL_SHARE}" \
    "${DIR_USR_LOCAL_SHARE_LABWC_APPEARANCE}" \
    "${DIR_VAR_LIB}/labwc-appearance" \
    __INSTALLER_PATH_DIR_USR_SHARE__/polkit-1/actions
  do
    ensure_target_asset_parent "${directory}/.installer-directory"
    directory_host=$(target_asset_host_path "$directory")
    [ -d "$directory_host" ] && [ ! -L "$directory_host" ] ||
      installer_fatal "unsafe appearance asset directory: ${directory}"
    chown root:root "$directory_host"
    chmod 0755 "$directory_host"
  done
  state_host=$(target_asset_host_path "${DIR_VAR_LIB}/labwc-appearance")
  chmod 0700 "$state_host"
  desktop_stage_role_asset hooks/target/usr/local/share/desktop/labwc-appearance/catalog.json \
    "${DIR_USR_LOCAL_SHARE_LABWC_APPEARANCE}/catalog.json" 0644
  desktop_render_role_target_template \
    hooks/target/usr/local/share/desktop/labwc-appearance/menu-icons.json.tmpl \
    "${DIR_USR_LOCAL_SHARE_LABWC_APPEARANCE}/menu-icons.json" 0644
  for path in \
    usr/local/lib/python3/dist-packages/managed_workflows/__init__.py \
    usr/local/lib/python3/dist-packages/managed_workflows/fs.py \
    usr/local/lib/python3/dist-packages/managed_workflows/process.py
  do
    desktop_stage_role_asset "$path" "/$path" 0644
  done
  # fetch_hook renders only field defaults before atomic publication. Keep
  # the mapping markers literal for the later native-defaults capture.
  if desktop_role_owns_target "${DIR_USR_LOCAL_SHARE_LABWC_APPEARANCE}/fields.json"; then
    publish_target_asset "$(installer_repo_file_value hooks/target/usr/local/share/desktop/labwc-appearance/fields.json.tmpl)" \
      "${DIR_USR_LOCAL_SHARE_LABWC_APPEARANCE}/fields.json" 0644 appearance-registry
  fi
  desktop_stage_role_asset hooks/target/usr/share/polkit-1/actions/org.labwc.desktop-appearance.policy \
    __INSTALLER_PATH_DIR_USR_SHARE__/polkit-1/actions/org.labwc.desktop-appearance.policy 0644
)

# Vendor theme archive extraction and provider publication use a private,
# temporary target import root. No setup program survives this invocation.
desktop_run_appearance_setup() (
  set -eu
  setup_action=$1
  shift
  case "$setup_action:$#" in themes:0|extract:2) ;; *) installer_fatal 'invalid appearance setup action' ;; esac
  setup_parent="${TARGET_ROOT}${DIR_TMP}"
  installer_apt_safe_path "$setup_parent" || installer_fatal 'unsafe appearance setup ancestry'
  setup_stage=$(mktemp -d "$setup_parent/install-appearance.XXXXXX")
  chmod 0700 "$setup_stage"
  setup_target=${setup_stage#"$TARGET_ROOT"}
  setup_package="$setup_stage/appearance_setup"
  setup_cleanup() {
    setup_status=$?
    trap - 0
    if ! rm -f "$setup_stage/setup.py" "$setup_package/__init__.py" \
        "$setup_package/release.py" "$setup_package/theme_archive.py" \
        "$setup_package/theme_assets.py" "$setup_package/theme_catalog.py" "$setup_package/theme_resources.py" \
        "$setup_package/theme_install.py" ||
        ! rmdir "$setup_package" "$setup_stage"; then
      installer_error 'private appearance setup cleanup failed'
      [ "$setup_status" -ne 0 ] || setup_status=1
    fi
    exit "$setup_status"
  }
  trap setup_cleanup 0
  trap 'exit 129' HUP; trap 'exit 130' INT; trap 'exit 143' TERM
  install -d -m 0700 "$setup_package"
  installer_profile_batch_begin appearance-setup || exit $?
  installer_queue_profile_file scripts/desktop/appearance-setup.py "$setup_target/setup.py" 0600
  while IFS='|' read -r selector leaf; do
    installer_queue_profile_file "$selector" "$setup_target/appearance_setup/$leaf" 0600
  done <<'EOF'
scripts/desktop/appearance_setup/__init__.py|__init__.py
scripts/desktop/appearance_setup/release.py|release.py
scripts/desktop/appearance_setup/theme_archive.py|theme_archive.py
scripts/desktop/appearance_setup/theme_assets.py|theme_assets.py
scripts/desktop/appearance_setup/theme_catalog.py|theme_catalog.py
scripts/desktop/appearance_setup/theme_resources.py|theme_resources.py
scripts/desktop/appearance_setup/theme_install.py|theme_install.py
EOF
  installer_profile_batch_finish || exit $?
  run_in_target "prepare native desktop appearance: $setup_action" \
    "${DIR_USR_BIN}/python3" -I -B "$setup_target/setup.py" "$setup_action" "$@"
)

desktop_extract_theme_release() (
  set -eu
  source_root=$1
  archive_host="${TMP_ENV_DIR}/desktop-themes.tar.gz"
  archive_target="${DIR_TMP}/installer-desktop-themes.tar.gz"
  archive_target_host=$(target_asset_host_path "$archive_target")
  trap 'rm -f -- "$archive_host" "$archive_target_host"' EXIT
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM

  desktop_download_release_archive \
    'desktop themes' \
    "$LABWC_DESKTOP_THEMES_TAG" \
    "$LABWC_DESKTOP_THEMES_URL" \
    "$LABWC_DESKTOP_THEMES_SHA256" \
    desktop-themes.tar.gz \
    "$archive_host"

  install -m 0600 "$archive_host" "$archive_target_host"
  rm -f -- "$archive_host"

  desktop_run_appearance_setup extract "$archive_target" "$source_root"
  rm -f -- "$archive_target_host"
  desktop_log "extracted_verified_release label=desktop-themes tag=${LABWC_DESKTOP_THEMES_TAG}"
)

desktop_install_appearance_themes() (
  set -eu
  source_root="${DIR_USR_LOCAL_SHARE_LABWC_APPEARANCE}/.installer-themes"
  source_host=$(target_asset_host_path "$source_root")
  [ ! -e "$source_host" ] && [ ! -L "$source_host" ] ||
    installer_fatal "theme installation staging already exists; retained evidence: ${source_root}"
  ensure_target_asset_parent "${source_root}/.anchor"
  [ -d "$source_host" ] && [ ! -L "$source_host" ] ||
    installer_fatal 'unsafe desktop theme staging directory'
  chown root:root "$source_host"
  chmod 0700 "$source_host"
  desktop_extract_theme_release "$source_root"
  desktop_run_appearance_setup themes
)

# The verified base renderer preserves the authored bytes in its private
# input tree. Use the existing generated-data publisher, not a second
# placeholder renderer or a copy of the live desktop configuration.
desktop_stage_native_appearance_anchors() (
  set -eu
  case "${BOOTSTRAP_PREPARED_SOURCE_ROOT:-}" in
    */source) ;;
    *) installer_fatal 'native appearance requires prepared source identity'; exit 1 ;;
  esac
  anchor_pack="${BOOTSTRAP_PREPARED_SOURCE_ROOT%/source}/inputs/native-appearance-anchors.tsv"
  installer_apt_safe_path "$anchor_pack" || { installer_fatal 'unsafe native appearance anchor ancestry'; exit 1; }
  [ -f "$anchor_pack" ] && [ ! -L "$anchor_pack" ] || { installer_fatal 'native appearance anchor capture missing'; exit 1; }
  [ "$(installer_metadata_value "$anchor_pack" uid_gid_mode_links)" = 0:0:600:1 ] ||
    { installer_fatal 'unsafe native appearance anchor metadata'; exit 1; }
  anchor_size=$(wc -c <"$anchor_pack") || exit $?
  [ "$anchor_size" -gt 0 ] && [ "$anchor_size" -le 16777216 ] ||
    { installer_fatal 'native appearance anchor capture exceeds byte limit'; exit 1; }
  publish_target_asset "$(installer_repo_file_value scripts/native/labwc-appearance/anchor-sources.tsv)" \
    "${DIR_USR_LOCAL_SHARE_LABWC_APPEARANCE}/anchors.tsv" 0644 stdin <"$anchor_pack" || exit $?
  installer_asset_batch_flush
)

desktop_capture_appearance_defaults() {
  desktop_stage_native_appearance_anchors || return $?
  desktop_run_native_appearance_capture --capture || return $?
  desktop_build_appearance_runtime_candidates || return $?
  desktop_publish_native_appearance_runtime || return $?
  # Record readiness only after the complete six-executable publication.
  # Waypaper checks the exact root-owned marker and has no legacy route.
  publish_target_asset "$(installer_repo_file_value scripts/desktop/components/appearance.sh)" \
    "${DIR_USR_LOCAL_SHARE_LABWC_APPEARANCE}/release-mode" 0644 stdin <<'EOF' || return $?
native
EOF
  installer_asset_batch_flush
}

# Private installer-only execution of the dedicated capture candidate.
# The compiler publishes 0644 data, not a root executable in a public path.
# Capture is the only normal installation path. --verify independently
# checks an already captured native data set in offline acceptance.
desktop_run_native_appearance_capture() (
  set -eu
  [ "$#" -eq 1 ] || exit 1
  case "$1" in --verify|--capture) ;; *) exit 1 ;; esac
  [ "$INSTALLER_HOST_VARIANT" = desktop ] && [ -n "${BOOTSTRAP_PREPARED_SOURCE_ROOT:-}" ] ||
    { installer_fatal 'native capture requires prepared desktop source'; exit 1; }
  installer_compile_native_helper appearance-capture || exit $?
  installer_asset_batch_flush || exit $?
  capture_candidate=$(target_asset_host_path "${DIR_USR_LOCAL_LIBEXEC}/labwc-appearance-candidates/capture") || exit $?
  installer_apt_safe_path "$capture_candidate" || exit 1
  [ -f "$capture_candidate" ] && [ ! -L "$capture_candidate" ] &&
    [ "$(installer_metadata_value "$capture_candidate" uid_gid_mode_links)" = 0:0:644:1 ] ||
    { installer_fatal 'unsafe native appearance capture candidate'; exit 1; }
  capture_parent="${TARGET_ROOT}${DIR_TMP}"
  installer_apt_safe_path "$capture_parent" || exit 1
  capture_stage=$(umask 077; mktemp -d "$capture_parent/install-appearance-capture.XXXXXX") || exit $?
  trap 'rm -f -- "$capture_stage/capture"; rmdir -- "$capture_stage"' EXIT
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM
  install -m 0700 "$capture_candidate" "$capture_stage/capture" || exit $?
  run_in_target "verify native installer appearance capture: $1" \
    "${capture_stage#"$TARGET_ROOT"}/capture" "$1" "${DIR_INSTALLER_TARGET_DEFAULTS}/desktop"
)

# Explicit verification helper for reviewed disposable-target acceptance.
# Normal installation captures then builds the same six runtime owners.
# All seven compiler outputs are root-owned 0644 data until promotion.
desktop_build_appearance_candidates() (
  set -eu
  desktop_run_native_appearance_capture --verify || exit $?
  desktop_build_appearance_runtime_candidates
)

desktop_build_appearance_runtime_candidates() (
  set -eu
  for candidate in appearance-cli appearance-greeter appearance-worker \
                   appearance-editor appearance-wallpaper appearance-extension; do
    installer_compile_native_helper "$candidate" || exit $?
  done
)

# Called only by fresh-target native installation, after successful
# capture and all six authenticated compiler admissions. Validate
# the whole candidate inventory before queuing any production path. This
# is the installer's existing offline publication journal, not a live
# upgrade transaction. An interrupted install must not activate services.
desktop_publish_native_appearance_runtime() (
  set -eu
  [ "$INSTALLER_HOST_VARIANT" = desktop ] && [ -n "${BOOTSTRAP_PREPARED_SOURCE_ROOT:-}" ] ||
    { installer_fatal 'native appearance publication requires prepared desktop source'; exit 1; }
  runtime_inventory() {
    cat <<EOF
cli|cli_main.nim|${DIR_USR_LOCAL_BIN}/labwc-desktop-appearance
greeter|root_main.nim|${DIR_USR_LOCAL_LIBEXEC}/labwc-appearance-greeter
worker|editor_worker.nim|${DIR_USR_LOCAL_LIBEXEC}/labwc-appearance-editor-worker
editor|gtk_editor.nim|${DIR_USR_LOCAL_LIBEXEC}/labwc-appearance-native-editor
wallpaper|wallpaper_main.nim|${DIR_USR_LOCAL_LIBEXEC}/labwc-appearance-wallpaper
extension|extension_worker.nim|${DIR_USR_LOCAL_LIBEXEC}/labwc-appearance-extension-worker
EOF
  }
  while IFS='|' read -r leaf source destination; do
    candidate_host=$(target_asset_host_path "${DIR_USR_LOCAL_LIBEXEC}/labwc-appearance-candidates/$leaf") || exit $?
    installer_apt_safe_path "$candidate_host" || exit $?
    [ -f "$candidate_host" ] && [ ! -L "$candidate_host" ] &&
      [ "$(installer_metadata_value "$candidate_host" uid_gid_mode_links)" = 0:0:644:1 ] ||
      { installer_fatal 'unsafe native appearance release candidate'; exit 1; }
    [ -s "$candidate_host" ] || { installer_fatal 'empty native appearance candidate'; exit 1; }
    runtime_host=$(target_asset_host_path "$destination") || exit $?
    installer_apt_safe_path "${runtime_host%/*}" || exit $?
    [ ! -e "$runtime_host" ] && [ ! -L "$runtime_host" ] ||
      { installer_fatal 'appearance runtime destination changed before publication'; exit 1; }
  done <<EOF
$(runtime_inventory)
EOF
  installer_asset_batch_begin native-appearance-release || exit $?
  while IFS='|' read -r leaf source destination; do
    candidate_host=$(target_asset_host_path "${DIR_USR_LOCAL_LIBEXEC}/labwc-appearance-candidates/$leaf") || exit $?
    runtime_input=$(umask 077; mktemp "$INSTALLER_ASSET_BATCH_WORK/input.XXXXXX") || exit $?
    cat "$candidate_host" >"$runtime_input" || exit $?
    installer_asset_batch_add stdin "scripts/native/labwc-appearance/$source" "$destination" 0755 \
      INPUT_FILE "${runtime_input##*/}" || exit $?
  done <<EOF
$(runtime_inventory)
EOF
  installer_asset_batch_flush || exit $?
  installer_asset_batch_finish
)
