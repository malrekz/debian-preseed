#!/bin/sh
# Sourced installer module; edit this file directly.

desktop_unit_has_install_entry() {
  unit=$1
  scope=$2
  unit_path=$3

  for install_key in WantedBy RequiredBy Alias Also; do
    for install_value in $(target_systemd_install_values "$unit_path" "$install_key"); do
      [ -n "$install_value" ] || continue
      return 0
    done
  done
  installer_info "target ${scope} unit has no [Install] entry; leaving static unit unmanaged: ${unit}"
  return 1
}

desktop_enable_unit_if_available() {
  unit=$1
  scope=$2
  unit_path=$(target_systemd_unit_path "$unit" "$scope" 2>__INSTALLER_PATH_DIR_DEV__/null || true)

  if [ -z "$unit_path" ]; then
    installer_warn "target ${scope} unit is unavailable; skipping enablement: ${unit}"
    return 0
  fi
  desktop_unit_has_install_entry "$unit" "$scope" "$unit_path" || return 0
  stage_target_systemd_unit_enabled "$unit" "$scope"
  desktop_log "staged_${scope}_unit_enabled unit=${unit} unit_path=${unit_path}"
}

# These project-owned boot services are required, unlike optional package
# units. Check enablement only after the link writer has completed. Absolute
# symlink targets name the installed filesystem, so never test their readability
# through the installer's host namespace.
desktop_enable_required_system_unit() (
  set -eu
  required_unit=$1
  validate_systemd_unit_name "$required_unit" || exit 1
  required_source="${DIR_SYSTEMD_SYSTEM}/${required_unit}"
  required_host=$(target_asset_host_path "$required_source") || exit 1
  [ -f "$required_host" ] && [ -r "$required_host" ] &&
    [ "$(installer_metadata_value "$required_host" uid_gid_mode_links)" = '0:0:644:1' ] || {
      installer_fatal "required desktop system unit is absent or unsafe: $required_unit"
      exit 1
    }
  required_link="${DIR_SYSTEMD_SYSTEM}/multi-user.target.wants/${required_unit}"
  # Validate destination ancestry before creation and again after mutation.
  target_asset_entry_host_path "$required_link" >/dev/null || exit 1
  stage_target_systemd_unit_enabled "$required_unit" system || exit 1
  required_link_host=$(target_asset_entry_host_path "$required_link") || exit 1
  [ -L "$required_link_host" ] &&
    [ "$(readlink -- "$required_link_host")" = "$required_source" ] &&
    [ "$(installer_metadata_value "$required_link_host" uid_gid)" = '0:0' ] || {
      installer_fatal "required desktop system unit enablement is absent or incorrect: $required_unit"
      exit 1
    }
  desktop_log "staged_system_unit_enabled unit=${required_unit} unit_path=${required_source} required=true"
)

desktop_disable_unit_if_available() {
  unit=$1
  scope=$2
  unit_path=$(target_systemd_unit_path "$unit" "$scope" 2>__INSTALLER_PATH_DIR_DEV__/null || true)

  [ -n "$unit_path" ] || return 0
  if command -v unstage_target_systemd_unit_enabled >__INSTALLER_PATH_DIR_DEV__/null 2>&1; then
    unstage_target_systemd_unit_enabled "$unit" "$scope"
  fi
  desktop_log "staged_${scope}_unit_disabled unit=${unit} unit_path=${unit_path}"
}

desktop_unit_mask_link_path() {
  unit=$1
  scope=$2
  base_dir=$(target_systemd_scope_base_dir "$scope")

  printf '%s%s/%s\n' "$TARGET_ROOT" "$base_dir" "$unit"
}

desktop_unit_is_masked() {
  unit=$1
  scope=$2
  mask_path=$(desktop_unit_mask_link_path "$unit" "$scope")

  [ -L "$mask_path" ] || return 1
  [ "$(readlink "$mask_path" 2>__INSTALLER_PATH_DIR_DEV__/null || true)" = __INSTALLER_PATH_DIR_DEV__/null ]
}

desktop_mask_unit_if_available() {
  unit=$1
  scope=$2

  if desktop_unit_is_masked "$unit" "$scope"; then
    desktop_log "staged_${scope}_unit_masked unit=${unit} unit_path=__INSTALLER_PATH_DIR_DEV__/null already_masked=true"
    return 0
  fi

  unit_path=$(target_systemd_unit_path "$unit" "$scope" 2>__INSTALLER_PATH_DIR_DEV__/null || true)

  [ -n "$unit_path" ] || return 0
  desktop_disable_unit_if_available "$unit" "$scope"
  base_dir=$(target_systemd_scope_base_dir "$scope")
  install -d -m 0755 "${TARGET_ROOT}${base_dir}"
  ln -sfn __INSTALLER_PATH_DIR_DEV__/null "${TARGET_ROOT}${base_dir}/${unit}"
  desktop_log "staged_${scope}_unit_masked unit=${unit} unit_path=${unit_path}"
}

desktop_configure_obsidian_git_timer() {
  installer_desktop_class_selected || installer_fatal "Obsidian timer requires a desktop role"
  desktop_validate_obsidian_git_auto_enable
  if [ "$OBSIDIAN_GIT_AUTO_ENABLE" = true ]; then
    desktop_stage_user_unit_wanted_by obsidian-git-sync.timer labwc-session.target
    return 0
  fi

  desktop_log "obsidian_git_auto_disabled account=${ACCOUNT_USERNAME}"
}

desktop_enable_target_services() {
  # Boot reconciliation handles inputs that predate path activation. The same
  # helper already runs synchronously during desktop installation.
  desktop_enable_required_system_unit labwc-system-desktop-overrides.service
  desktop_enable_required_system_unit labwc-system-desktop-overrides.path
  desktop_enable_unit_if_available greetd.service system
  desktop_enable_unit_if_available fruux-firstboot.service system
  desktop_enable_unit_if_available seatd.service system
  desktop_enable_unit_if_available bluetooth-controller-init.service system
  desktop_enable_unit_if_available bluetooth.service system
  desktop_enable_unit_if_available rtkit-daemon.service system
  desktop_enable_unit_if_available upower.service system
  desktop_enable_unit_if_available power-profiles-daemon.service system
  desktop_enable_unit_if_available udisks2.service system
  # Keep the clock synchronized after installation; do not block desktop
  # startup on external NTP reachability or add a competing custom daemon.
  desktop_enable_unit_if_available systemd-timesyncd.service system
  desktop_enable_unit_if_available NetworkManager.service system
  desktop_enable_unit_if_available NetworkManager-dispatcher.service system
  if desktop_mullvad_selected; then
    desktop_disable_unit_if_available mullvad-daemon.service system
  fi
  desktop_enable_unit_if_available rsyslog.service system
  desktop_enable_unit_if_available logrotate.timer system
  # Renew the installer-owned PKI state with its dedicated configuration.
  desktop_disable_unit_if_available certbot.timer system
  desktop_enable_unit_if_available key-manager-acme-renew.timer system
  desktop_mask_unit_if_available systemd-journald-audit.socket system
  # 3proxy runs only inside managed browser/torrent namespaces, never on the host.
  desktop_mask_unit_if_available 3proxy.service system
  # Netavark's firewalld reload hook is irrelevant on the managed nftables
  # profile and otherwise leaves firstboot validation reporting a failed unit.
  desktop_mask_unit_if_available netavark-firewalld-reload.service system
  desktop_mask_unit_if_available fwupd-refresh.service system
  desktop_mask_unit_if_available fwupd-refresh.timer system
  desktop_disable_unit_if_available mpris-proxy.service user
  desktop_disable_unit_if_available waybar.service user
  desktop_disable_unit_if_available foot-server.service user
  if installer_plan_package_selected clamav; then
  desktop_enable_unit_if_available clamav-signature-update.timer system
  desktop_mask_unit_if_available clamav-freshclam.service system
  desktop_mask_unit_if_available fangfrisch.timer system
  fi
  if [ "${LABWC_NVIDIA_ACCELERATION_AVAILABLE:-false}" = true ]; then
    desktop_enable_unit_if_available nvidia-char-links.service system
    desktop_mask_unit_if_available nvidia-persistenced.service system
    desktop_mask_unit_if_available nvidia-powerd.service system
  fi

  run_in_target "scope packaged SSH agent activation to the desktop account" \
    __INSTALLER_PATH_DIR_USR_BIN__/systemctl --global disable ssh-agent.socket

  for unit in \
    labwc-output-watch.service \
    swaybg.service \
    swayidle.service \
    crystal-dock.service \
    labwc-mute-default-microphone.service \
    labwc-kwallet-portal.service \
    labwc-calendar-credentials.service \
    labwc-calendar-native.service \
    labwc-calendar-native.socket \
    ssh-agent.socket \
    foot-server.socket \
    mako.service \
    filter-chain.service \
    labwc-sync-application-launchers.service \
    labwc-sync-application-launchers.path \
    labwc-wlsunset-apply.path \
    wayscriber.service \
    labwc-polkit-agent.service \
    xdg-desktop-portal.service \
    xdg-desktop-portal-gtk.service \
    xdg-desktop-portal-wlr.service \
    xdg-desktop-portal-lxqt.service
  do
    desktop_stage_user_unit_wanted_by "$unit" labwc-session.target
  done

  if installer_class_selected_any role/desktop/medium role/desktop/full; then
    desktop_stage_user_unit_wanted_by llama-whisper-guard.path labwc-session.target
  fi
  desktop_configure_obsidian_git_timer


  if desktop_whisper_persistent_memory_enabled; then
    desktop_stage_user_unit_wanted_by whisper-server.service labwc-session.target
  fi

  if [ -r "${TARGET_ROOT}$(desktop_user_unit_template_dir)/apt-repo-local-software-notify.path" ]; then
    desktop_stage_user_unit_wanted_by apt-repo-local-software-notify.path labwc-session.target
  fi

  stage_target_default_systemd_unit "${LABWC_DESKTOP_DEFAULT_TARGET:-graphical.target}"
  desktop_log "staged_default_target target=${LABWC_DESKTOP_DEFAULT_TARGET:-graphical.target}"
}
