#!/bin/sh
# Labwc target asset staging and service enablement helpers.

# A role's package records and stage declarations are the selection authority.
# Shared libraries remain available, but a base desktop receives no specialist
# entrypoint, shell activation or user service merely because it is in payload.
desktop_role_owns_target() {
  case "$1" in
    */.profile.d/71-devops-de.sh|*/.profile.d/72-incus.sh|*/.profile.d/75-firmware-workspace.sh|*/.config/cargo/*|*/.config/mise/*|\
    */labwc-ai-copilots*|*/labwc-ai-llama-server|*/labwc-ai-model-*|\
    */llama-whisper-coordinate|*/llama-whisper-guard.service|*/llama-whisper-guard.path|*/llama-server.service|\
    */whisper-record*|*/whisper-transcribe*|*/whisper-server.service|\
    */labwc-adb-*|*/labwc-samsung-*|*/labwc-podman-menu|\
    */labwc-devops-*.service.d/*|*/labwc-digital-assets*|\
    */labwc-chatgpt-session|*/code.desktop|*/telbot|\
    */labwc-qbittorrent|\
    */clamav-signature-update.*|*/clamav-fangfrisch)
      installer_class_selected_any role/desktop/medium role/desktop/full
      ;;
    *) return 0 ;;
  esac
}

desktop_stage_role_asset() {
  role_relpath=$1
  target_path=$2
  mode=$3
  desktop_role_owns_target "$target_path" || return 0
  # Root-relative members and role-relative leaves are resolved together from
  # the prepared member index in the Perl batch, without a shell catalog scan.
  stage_target_asset "$role_relpath" "$target_path" "$mode"
}

desktop_normalize_proxy3_directories() {
  # The vendor owns __INSTALLER_PATH_DIR_ETC__/3proxy and recursively removes public access there.
  # Namespace clients use these separate, root-owned, non-secret assets.
  for proxy3_directory in __INSTALLER_PATH_DIR_ETC__/labwc __INSTALLER_PATH_DIR_ETC__/labwc/3proxy; do
    ensure_target_asset_parent "${proxy3_directory}/.installer-directory"
    proxy3_directory_host=$(target_asset_host_path "$proxy3_directory")
    [ -d "$proxy3_directory_host" ] && [ ! -L "$proxy3_directory_host" ] ||
      installer_fatal "managed proxy directory is unsafe: ${proxy3_directory}"
    chown root:root "$proxy3_directory_host"
    chmod 0755 "$proxy3_directory_host"
  done
  unset proxy3_directory proxy3_directory_host
}

desktop_stage_waybar_theme_icons() {
  # Absolute paths refer to installed package artwork. Relative icon paths are
  # explicit authenticated payload assets, not a hard-coded default filename.
  for waybar_theme_icon in \
    "$WAYBAR_BUTTON_APPS_NORMAL_ICON_PATH" \
    "$WAYBAR_BUTTON_APPS_HOVER_ICON_PATH" \
    "$WAYBAR_BUTTON_WAYSCRIBER_NORMAL_ICON_PATH" \
    "$WAYBAR_BUTTON_WAYSCRIBER_HOVER_ICON_PATH"
  do
    case "$waybar_theme_icon" in
      icons/*)
        desktop_stage_role_asset "etc/skel-desktop/.config/waybar/$waybar_theme_icon" \
          "__INSTALLER_PATH_DIR_ETC__/skel-desktop/.config/waybar/$waybar_theme_icon" 0644 || return $?
        ;;
      __INSTALLER_PATH_DIR_USR_SHARE__/*) : ;;
      *) installer_fatal 'invalid validated Waybar icon path'; return 1 ;;
    esac
  done
}

desktop_normalize_public_desktop_directories() {
  # d-i uses BusyBox install: under umask 077, -d -m 0755 sets only the
  # final directory's mode. Existing/intermediate parents can remain 0700.
  # Name public asset parents explicitly; never widen private user data.
  for public_directory in \
    "${DIR_USR_LOCAL_SHARE}" \
    "${DIR_USR_LOCAL_SHARE_APPLICATIONS}" \
    "${DIR_USR_LOCAL_SHARE}/agenda" \
    "${DIR_USR_LOCAL_SHARE}/agenda/schemas" \
    "${DIR_USR_LOCAL_SHARE_ICONS}" \
    "${DIR_USR_LOCAL_SHARE_ICONS}/hicolor" \
    "${DIR_USR_LOCAL_SHARE_ICONS}/hicolor/64x64" \
    "${DIR_USR_LOCAL_SHARE_ICONS}/hicolor/64x64/apps"
  do
    ensure_target_asset_parent "${public_directory}/.installer-directory"
    public_directory_host=$(target_asset_host_path "$public_directory")
    [ -d "$public_directory_host" ] && [ ! -L "$public_directory_host" ] ||
      installer_fatal "public desktop directory is unsafe: ${public_directory}"
    chown root:root "$public_directory_host"
    chmod 0755 "$public_directory_host"
  done
  unset public_directory public_directory_host
  desktop_log "normalized_public_desktop_directories owner=root:root mode=0755"
}

desktop_normalize_system_dbus_service_directories() {
  for dbus_service_directory in \
    "${DIR_USR_LOCAL_SHARE_DBUS}" \
    "${DIR_DBUS_LOCAL_SESSION_SERVICES}"
  do
    ensure_target_asset_parent "${dbus_service_directory}/.installer-directory"
    dbus_service_directory_host=$(target_asset_host_path "$dbus_service_directory")
    [ -d "$dbus_service_directory_host" ] && [ ! -L "$dbus_service_directory_host" ] ||
      installer_fatal "system D-Bus service directory is unsafe: ${dbus_service_directory}"
    chown root:root "$dbus_service_directory_host"
    chmod 0755 "$dbus_service_directory_host"
  done
  unset dbus_service_directory dbus_service_directory_host
  desktop_log "normalized_system_dbus_service_directories owner=root:root mode=0755"
}

desktop_stage_wallpaper_defaults() {
  # The three selectors may intentionally share a source and destination.
  # Collapse only identical pairs within this publication operation. Distinct
  # sources or destinations retain their own staging and validation boundary.
  desktop_stage_role_asset "${LABWC_WALLPAPER_DESKTOP_SWAYBG#"${DIR_HOOKS_TARGET}"/}" "$LABWC_WALLPAPER_PATH" 0644 || return $?
  if [ "$LABWC_WALLPAPER_LOCKSCREEN_SWAYLOCK" != "$LABWC_WALLPAPER_DESKTOP_SWAYBG" ] ||
     [ "$LABWC_LOCK_BACKGROUND_PATH" != "$LABWC_WALLPAPER_PATH" ]; then
    desktop_stage_role_asset "${LABWC_WALLPAPER_LOCKSCREEN_SWAYLOCK#"${DIR_HOOKS_TARGET}"/}" "$LABWC_LOCK_BACKGROUND_PATH" 0644 || return $?
  fi
  if { [ "$LABWC_WALLPAPER_LOGIN_GTKGREET" != "$LABWC_WALLPAPER_DESKTOP_SWAYBG" ] ||
       [ "$LABWC_GREETER_BACKGROUND_PATH" != "$LABWC_WALLPAPER_PATH" ]; } &&
     { [ "$LABWC_WALLPAPER_LOGIN_GTKGREET" != "$LABWC_WALLPAPER_LOCKSCREEN_SWAYLOCK" ] ||
       [ "$LABWC_GREETER_BACKGROUND_PATH" != "$LABWC_LOCK_BACKGROUND_PATH" ]; }; then
    desktop_stage_role_asset "${LABWC_WALLPAPER_LOGIN_GTKGREET#"${DIR_HOOKS_TARGET}"/}" "$LABWC_GREETER_BACKGROUND_PATH" 0644 || return $?
  fi
}

desktop_normalize_background_directories() {
  for background_directory in \
    __INSTALLER_PATH_DIR_USR_SHARE__/backgrounds \
    __INSTALLER_PATH_DIR_USR_SHARE__/backgrounds/desktop \
    __INSTALLER_PATH_DIR_USR_SHARE__/backgrounds/login
  do
    ensure_target_asset_parent "${background_directory}/.installer-directory"
    background_directory_host=$(target_asset_host_path "$background_directory")
    [ -d "$background_directory_host" ] && [ ! -L "$background_directory_host" ] ||
      installer_fatal "managed background directory is unsafe: ${background_directory}"
    chown root:root -- "$background_directory_host"
    chmod 0755 -- "$background_directory_host"
  done
  unset background_directory background_directory_host
  desktop_log "normalized_background_directories owner=root:root mode=0755"
}

desktop_reconcile_wtmpdb_common_session() {
  wtmpdb_target_root=${1:-${TARGET_ROOT}}
  case "$wtmpdb_target_root" in
    /*) ;;
    *) installer_fatal "wtmpdb target root must be an absolute path" ;;
  esac
  [ "$wtmpdb_target_root" != / ] ||
    installer_fatal "wtmpdb target root must not be the host root"

  wtmpdb_common_session_path="${wtmpdb_target_root%/}__INSTALLER_PATH_DIR_ETC__/pam.d/common-session"
  [ -f "$wtmpdb_common_session_path" ] && [ ! -L "$wtmpdb_common_session_path" ] ||
    installer_fatal "target common-session PAM policy is unavailable or unsafe"

  wtmpdb_common_session_matches=$(awk '
    $1 == "session" &&
    $2 == "optional" &&
    $3 == "pam_wtmpdb.so" &&
    $4 == "skip_if=sshd" &&
    NF == 4 {
      count++
    }
    END { print count + 0 }
  ' "$wtmpdb_common_session_path") ||
    installer_fatal "failed to inspect target common-session PAM policy"
  [ "$wtmpdb_common_session_matches" -eq 1 ] ||
    installer_fatal "target common-session must contain exactly one Debian wtmpdb entry"

  wtmpdb_rules_tmp=$(mktemp "${TMP_ENV_DIR}/pam-wtmpdb.XXXXXX") ||
    installer_fatal "cannot stage native wtmpdb policy fragment"
  if ! fetch_hook "$(installer_repo_file_value scripts/desktop/templates/pam-wtmpdb.fragment)" "$wtmpdb_rules_tmp"; then
    rm -f -- "$wtmpdb_rules_tmp"
    installer_fatal "cannot fetch native wtmpdb policy fragment"
  fi
  wtmpdb_common_session_tmp="${wtmpdb_common_session_path}.tmp.$$"
  rm -f "$wtmpdb_common_session_tmp"
  if ! awk '
    FILENAME == ARGV[1] { replacement = replacement $0 "\n"; next }
    $1 == "session" &&
    $2 == "optional" &&
    $3 == "pam_wtmpdb.so" &&
    $4 == "skip_if=sshd" &&
    NF == 4 {
      printf "%s", replacement
      next
    }
    { print }
  ' "$wtmpdb_rules_tmp" "$wtmpdb_common_session_path" >"$wtmpdb_common_session_tmp"; then
    rm -f -- "$wtmpdb_rules_tmp" "$wtmpdb_common_session_tmp"
    installer_fatal "failed to render native common-session wtmpdb policy"
  fi
  rm -f -- "$wtmpdb_rules_tmp"
  [ -s "$wtmpdb_common_session_tmp" ] || {
    rm -f "$wtmpdb_common_session_tmp"
    installer_fatal "managed common-session wtmpdb policy is empty"
  }
  if ! install -m 0644 "$wtmpdb_common_session_tmp" "$wtmpdb_common_session_path"; then
    rm -f "$wtmpdb_common_session_tmp"
    installer_fatal "failed to install managed common-session wtmpdb policy"
  fi
  rm -f "$wtmpdb_common_session_tmp"
  desktop_log "reconciled_wtmpdb_common_session path=__INSTALLER_PATH_DIR_ETC__/pam.d/common-session matched_entries=1 pam_auth_update=false"
}

desktop_role_target_source_dir() {
  role_relpath=$1
  case "$role_relpath" in
    DIR_*) repo_relpath=$(installer_repo_dir_value "$role_relpath") || return $? ;;
    *) repo_relpath=$(installer_repo_join_var DIR_HOOKS_TARGET "$role_relpath") || return $? ;;
  esac

  if [ -n "${BOOTSTRAP_PREPARED_SOURCE_ROOT:-}" ]; then
    printf '%s\n' "${BOOTSTRAP_PREPARED_SOURCE_ROOT}/${repo_relpath}"
    return 0
  fi
  if [ -n "${INSTALLER_SOURCE_ROOT:-}" ]; then
    printf '%s\n' "${INSTALLER_SOURCE_ROOT%/}/${repo_relpath}"
    return 0
  fi

  seed_base=$(installer_current_seed_base 2>__INSTALLER_PATH_DIR_DEV__/null || true)
  [ -n "$seed_base" ] || return 1
  [ "$(installer_seed_source_type "$seed_base")" = file ] || return 1
  printf '%s\n' "${seed_base%/}/${repo_relpath}"
}

desktop_stage_role_asset_tree() (
  set -eu
  role_relpath=$1
  target_path=$2
  source_dir=$(desktop_role_target_source_dir "$role_relpath" || true)
  target_host_path=$(target_asset_host_path "$target_path")

  [ -n "$source_dir" ] || installer_fatal "desktop asset tree requires local source access: ${role_relpath}"
  [ -d "$source_dir" ] && [ ! -L "$source_dir" ] || installer_fatal "desktop asset tree is missing or unsafe: ${source_dir}"
  ensure_target_asset_parent "$target_path/.installer-tree-parent"
  tree_work=$(mktemp -d "${TMP_ENV_DIR}/desktop-tree.XXXXXX") || exit 1
  trap 'rm -rf "$tree_work"' EXIT
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM
  mkdir "$tree_work/rendered" || exit 1
  cp -a "$source_dir/." "$tree_work/rendered/" || exit 1
  installer_theme_render_tree "$tree_work/rendered" || exit 1
  install -d -m 0755 "$target_host_path" || exit 1
  cp -a "$tree_work/rendered/." "$target_host_path/" || exit 1
  chown -R root:root "$target_host_path" || exit 1
  desktop_log "staged_asset_tree source=${source_dir} target=${target_path}"
)

desktop_digital_assets_perl_modules() {
  cat <<'EOF'
DigitalAssets/Actions.pm
DigitalAssets/Catalog.pm
DigitalAssets/CLI.pm
DigitalAssets/Context.pm
DigitalAssets/Document.pm
DigitalAssets/Image.pm
DigitalAssets/Logger.pm
DigitalAssets/Metadata.pm
DigitalAssets/PDF.pm
DigitalAssets/Policy.pm
DigitalAssets/Runtime.pm
DigitalAssets/Session.pm
EOF
}

desktop_stage_digital_assets_perl_modules() {
  desktop_digital_assets_perl_modules |
    while IFS= read -r digital_assets_module; do
      [ -n "$digital_assets_module" ] || continue
      desktop_stage_role_asset \
        "usr/local/lib/perl5/site_perl/digital-assets/${digital_assets_module}" \
        "${DIR_PERL5_SITE_PERL}/digital-assets/${digital_assets_module}" \
        0644
    done
}

desktop_stage_ai_copilots_catalogs() {
  desktop_stage_role_asset \
    hooks/target/usr/local/share/desktop/labwc-ai-copilots/llama-models.tsv \
    "${DIR_USR_LOCAL_SHARE}/labwc-ai-copilots/llama-models.tsv" \
    0644
  desktop_stage_role_asset \
    hooks/target/usr/local/share/desktop/labwc-ai-copilots/whisper-models.tsv \
    "${DIR_USR_LOCAL_SHARE}/labwc-ai-copilots/whisper-models.tsv" \
    0644
}

desktop_ai_copilots_python_modules() {
  cat <<'EOF'
__init__.py
cli.py
gguf.py
resources.py
EOF
}

desktop_stage_ai_copilots_python_modules() {
  desktop_ai_copilots_python_modules |
    while IFS= read -r ai_copilots_module; do
      [ -n "$ai_copilots_module" ] || continue
      desktop_stage_role_asset \
        "usr/local/lib/python3/dist-packages/labwc_ai_copilots/${ai_copilots_module}" \
        "${DIR_PYTHON3_SITE_PACKAGES}/labwc_ai_copilots/${ai_copilots_module}" \
        0644
    done
}

desktop_labwc_security_action_perl_modules() {
  cat <<'EOF'
LabwcSecurityAction/AppArmor.pm
LabwcSecurityAction/AppArmor/AuditLog.pm
LabwcSecurityAction/AppArmor/ProfileIndex.pm
LabwcSecurityAction/AppArmor/RuleGenerator.pm
LabwcSecurityAction/AppArmor/RuleRenderer.pm
LabwcSecurityAction/Client.pm
LabwcSecurityAction/Command.pm
LabwcSecurityAction/Logger.pm
LabwcSecurityAction/Root.pm
LabwcSecurityAction/ScannerLog.pm
EOF
}

desktop_stage_labwc_security_action_perl_modules() {
  desktop_labwc_security_action_perl_modules |
    while IFS= read -r labwc_security_action_module; do
      [ -n "$labwc_security_action_module" ] || continue
      desktop_stage_role_asset \
        "usr/local/lib/perl5/site_perl/labwc-security-action/${labwc_security_action_module}" \
        "${DIR_PERL5_SITE_PERL}/labwc-security-action/${labwc_security_action_module}" \
        0644
    done
}

desktop_labwc_network_control_action_perl_modules() {
  cat <<'EOF'
LabwcNetworkControlAction/Client.pm
LabwcNetworkControlAction/Command.pm
LabwcNetworkControlAction/Root.pm
LabwcNetworkControlAction/Validation.pm
EOF
}

desktop_stage_labwc_network_control_action_perl_modules() {
  desktop_stage_role_asset \
    hooks/target/usr/local/libexec/common/network-openvpn-import \
    "__INSTALLER_PATH_DIR_USR_LOCAL__/libexec/network-openvpn-import" \
    0755
  desktop_labwc_network_control_action_perl_modules |
    while IFS= read -r labwc_network_control_action_module; do
      [ -n "$labwc_network_control_action_module" ] || continue
      desktop_stage_role_asset \
        "usr/local/lib/perl5/site_perl/labwc-network-control-action/${labwc_network_control_action_module}" \
        "${DIR_PERL5_SITE_PERL}/labwc-network-control-action/${labwc_network_control_action_module}" \
        0644
    done
}

desktop_labwc_network_scan_action_perl_modules() {
  cat <<'EOF'
LabwcNetworkScanAction/Client.pm
LabwcNetworkScanAction/Command.pm
LabwcNetworkScanAction/Validation.pm
EOF
}

desktop_stage_labwc_network_scan_action_perl_modules() {
  desktop_labwc_network_scan_action_perl_modules |
    while IFS= read -r labwc_network_scan_action_module; do
      [ -n "$labwc_network_scan_action_module" ] || continue
      desktop_stage_role_asset \
        "usr/local/lib/perl5/site_perl/labwc-network-scan-action/${labwc_network_scan_action_module}" \
        "${DIR_PERL5_SITE_PERL}/labwc-network-scan-action/${labwc_network_scan_action_module}" \
        0644
    done
}

desktop_render_labwc_network_scan_action_perl_root_module() {
  desktop_render_role_target_template \
    hooks/target/usr/local/lib/desktop/perl5/site_perl/labwc-network-scan-action/LabwcNetworkScanAction/Root.pm.tmpl \
    "${DIR_PERL5_SITE_PERL}/labwc-network-scan-action/LabwcNetworkScanAction/Root.pm" \
    0644 \
    ACCOUNT_USERNAME "$ACCOUNT_USERNAME"
}
