#!/bin/sh
# Sourced installer module; edit this file directly.

desktop_require_absolute_account_home() {
  case "${ACCOUNT_HOME:-}" in
    /*) ;;
    *)
      installer_fatal "ACCOUNT_HOME must be an absolute path for desktop account configuration"
      ;;
  esac
  case "$ACCOUNT_HOME" in
    /|*..*|*//*|*[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._/-]*)
      installer_fatal "ACCOUNT_HOME contains unsupported path syntax for desktop account configuration: ${ACCOUNT_HOME}"
      ;;
  esac
}

desktop_validate_required_cmdline_token() {
  label=$1
  key=$2
  value=$3
  seen=$4
  channel=${5:-cmdline-or-preseed}

  if [ "$seen" != true ] || [ -z "$value" ]; then
    case "$channel" in
      protected) installer_fatal "${label} is required in the protected installer credential file" ;;
      *) installer_fatal "${label} is required on the validated kernel cmdline (${key}=...) or in /preseed.env" ;;
    esac
  fi
  case "$value" in
    *[![:print:]]*|*[[:space:]]*)
      installer_fatal "${label} must be a single printable token without whitespace: ${key}=..."
      ;;
  esac
}

desktop_validate_required_calendar_token() {
  label=$1
  cmdline_key=$2
  fallback_key=$3
  value=$4
  channel=${5:-cmdline-or-preseed}

  if [ -z "$value" ]; then
    case "$channel" in
      protected) installer_fatal "${label} is required in the protected installer credential file or account.env (${fallback_key})" ;;
      *) installer_fatal "${label} is required on the validated kernel cmdline (${cmdline_key}=...), in /preseed.env, or in account.env (${fallback_key})" ;;
    esac
  fi
  case "$value" in
    *[![:print:]]*|*[[:space:]]*)
      installer_fatal "${label} must be a single printable token without whitespace: ${cmdline_key}=... or ${fallback_key}"
      ;;
  esac
}

desktop_validate_iface_name() {
  label=$1
  value=$2

  case "$value" in
    ''|.|..|lo)
      desktop_fatal "${label} must be a non-loopback interface name"
      ;;
  esac
  case "$value" in
    *[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-]*)
      desktop_fatal "${label} contains unsupported characters: ${value}"
      ;;
  esac
  [ "${#value}" -le 15 ] || desktop_fatal "${label} must be 15 characters or fewer: ${value}"
}

desktop_target_managed_network_default_value() {
  key=$1
  defaults_path=${TARGET_ROOT}${DIR_NETWORK}/host.conf
  value=

  [ -r "$defaults_path" ] || return 1
  value=$(sed -n "s/^${key}='\\([^']*\\)'$/\\1/p" "$defaults_path" | sed -n '1p')
  [ -n "$value" ] || return 1
  printf '%s\n' "$value"
}

desktop_waybar_modules_left_json() {
  # Stock wlr/taskbar has output filtering, NOT workspace filtering. Never
  # expose a global window list as a supposedly workspace-local taskbar.
  # With one configured workspace its native per-window buttons are safe.
  desktop_validate_uint_range LABWC_WORKSPACE_COUNT_INTERNAL "$LABWC_WORKSPACE_COUNT_INTERNAL" 1 12
  desktop_validate_uint_range LABWC_WORKSPACE_COUNT_EXTERNAL "$LABWC_WORKSPACE_COUNT_EXTERNAL" 1 12
  printf '"custom/launcher", "ext/workspaces", "custom/tomat", "custom/wayscriber", "custom/window-switcher", "group/apps"'
  if [ "$LABWC_WORKSPACE_COUNT_INTERNAL" -eq 1 ] && [ "$LABWC_WORKSPACE_COUNT_EXTERNAL" -eq 1 ]; then
    printf ', "wlr/taskbar"'
  fi
}

desktop_waybar_apps_drawer_json() {
  # Every desktop uses this one drawer and the same fixed action owners.
  printf '"custom/apps", "custom/app-terminal", "custom/app-files", "custom/app-tuta", "custom/app-notes", "custom/app-sleek"'
}

desktop_waybar_modules_right_json() {
  # Keep the SNI tray enabled in every host profile. The policy switch remains
  # permissive for explicitly rendered compatibility overrides.
  case "${LABWC_WAYBAR_TRAY_ENABLE:-true}" in
    true|yes|1|on)
      printf '"pulseaudio", "backlight", "custom/battery", "disk", "cpu", "memory", "tray", "group/quick-controls", "custom/notifications", "custom/lock", "custom/power"'
      ;;
    false|no|0|off)
      printf '"pulseaudio", "backlight", "custom/battery", "disk", "cpu", "memory", "group/quick-controls", "custom/notifications", "custom/lock", "custom/power"'
      ;;
    *)
      desktop_fatal "invalid LABWC_WAYBAR_TRAY_ENABLE: ${LABWC_WAYBAR_TRAY_ENABLE}"
      ;;
  esac
}

desktop_waybar_output_selectors_json() {
  selector_mode=$1
  desktop_validate_internal_output_prefixes || return 1
  selector_prefixes=$LABWC_OUTPUT_INTERNAL_PREFIXES
  selector_index_max=32
  selector_first=true
  selector_seen="|"

  case "$selector_mode" in
    internal|external) ;;
    *) desktop_fatal "unsupported Waybar output selector mode: ${selector_mode:-unset}" ;;
  esac
  [ -n "$selector_prefixes" ] || desktop_fatal "LABWC_OUTPUT_INTERNAL_PREFIXES must not be empty"

  for selector_prefix in $selector_prefixes; do
    case "$selector_prefix" in
      ''|*[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-]*)
        desktop_fatal "Waybar internal output prefix contains unsupported characters: ${selector_prefix:-unset}"
        ;;
    esac
    [ "${#selector_prefix}" -le 32 ] ||
      desktop_fatal "Waybar internal output prefix is longer than 32 characters: ${selector_prefix}"

    selector_index=1
    while [ "$selector_index" -le "$selector_index_max" ]; do
      for selector_output in "${selector_prefix}-${selector_index}" "${selector_prefix}${selector_index}"; do
        case "$selector_seen" in *"|${selector_output}|"*) continue ;; esac
        selector_seen="${selector_seen}${selector_output}|"
        if [ "$selector_mode" = external ]; then
          selector_output="!${selector_output}"
        fi
        [ "$selector_first" = true ] || printf ', '
        printf '"%s"' "$selector_output"
        selector_first=false
      done
      selector_index=$((selector_index + 1))
    done
  done

  # Native Waybar matches exact connector names, not prefix globs. Include
  # detected/nonstandard internal names and disabled DRM connectors as well.
  selector_known=${LABWC_DETECTED_INTERNAL_OUTPUTS:-}
  for selector_path in __INSTALLER_PATH_DIR_SYS__/class/drm/card*-*/status; do
    [ -r "$selector_path" ] || continue
    selector_output=${selector_path%/status}
    selector_output=${selector_output##*/}
    selector_output=${selector_output#card*-}
    selector_known="$selector_known $selector_output"
  done
  for selector_output in $selector_known; do
    case "$selector_output" in
      ''|*[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-]*)
        desktop_fatal "invalid detected Waybar connector name" ;;
    esac
    [ "${#selector_output}" -le 128 ] || desktop_fatal "detected Waybar connector name too long"
    desktop_is_internal_output "$selector_output" || continue
    case "$selector_seen" in *"|${selector_output}|"*) continue ;; esac
    selector_seen="${selector_seen}${selector_output}|"
    [ "$selector_mode" != external ] || selector_output="!${selector_output}"
    [ "$selector_first" = true ] || printf ', '
    printf '"%s"' "$selector_output"
    selector_first=false
  done

  if [ "$selector_mode" = external ]; then
    [ "$selector_first" = true ] || printf ', '
    printf '"*"'
  fi
}

desktop_waybar_internal_outputs_json() {
  desktop_waybar_output_selectors_json internal
}

desktop_waybar_external_outputs_json() {
  desktop_waybar_output_selectors_json external
}

desktop_load_calendar_cmdline_tokens() {
  [ "${DESKTOP_CALENDAR_CMDLINE_TOKENS_READY:-0}" = 1 ] && return 0

  DESKTOP_FRUUX_USERNAME=
  DESKTOP_FRUUX_PASSWORD=
  desktop_fruux_username_seen=false
  desktop_fruux_password_seen=false

  if DESKTOP_FRUUX_USERNAME=$(installer_cmdline_value fruux_username); then
    desktop_fruux_username_seen=true
  else
    desktop_calendar_status=$?
    [ "$desktop_calendar_status" -eq 1 ] || installer_fatal 'private calendar username input is invalid'
  fi
  if DESKTOP_FRUUX_PASSWORD=$(installer_cmdline_password_value fruux_password); then
    desktop_fruux_password_seen=true
  else
    desktop_calendar_status=$?
    [ "$desktop_calendar_status" -eq 1 ] || installer_fatal 'private calendar password input is invalid'
  fi

  if [ "$desktop_fruux_username_seen" != true ] && [ -n "${FRUUX_CALENDAR_USERNAME:-}" ]; then
    DESKTOP_FRUUX_USERNAME=$FRUUX_CALENDAR_USERNAME
  fi
  if [ "$desktop_fruux_password_seen" != true ] && [ -n "${FRUUX_CALENDAR_PASSWORD:-}" ]; then
    DESKTOP_FRUUX_PASSWORD=$FRUUX_CALENDAR_PASSWORD
  fi
  if [ -z "$DESKTOP_FRUUX_USERNAME" ] && [ -z "$DESKTOP_FRUUX_PASSWORD" ]; then
    DESKTOP_CALENDAR_CMDLINE_TOKENS_READY=1
    installer_info 'local calendar remains available; remote CalDAV enrollment is pending private credentials'
    return 0
  fi

  desktop_validate_required_calendar_token "Fruux username" fruux_username FRUUX_CALENDAR_USERNAME "$DESKTOP_FRUUX_USERNAME"
  desktop_validate_required_calendar_token "Fruux password" fruux_password FRUUX_CALENDAR_PASSWORD "$DESKTOP_FRUUX_PASSWORD"
  DESKTOP_CALENDAR_CMDLINE_TOKENS_READY=1
}

desktop_load_plans_cmdline_tokens() {
  [ "${DESKTOP_PLANS_CMDLINE_TOKENS_READY:-0}" = 1 ] && return 0

  # Both providers are optional and independent. ntfy topic names and
  # access tokens are protected inputs; never accept them from cmdline.
  DESKTOP_TELEGRAM_API_KEY=
  DESKTOP_TELEGRAM_CHAT_ID=
  DESKTOP_NTFY_TOPIC=
  DESKTOP_NTFY_ACCESS_TOKEN=
  if DESKTOP_TELEGRAM_API_KEY=$(installer_cmdline_value telegram_api_key); then :; else
    desktop_plans_status=$?
    [ "$desktop_plans_status" -eq 1 ] || installer_fatal 'private plans API input is invalid'
  fi
  if DESKTOP_TELEGRAM_CHAT_ID=$(installer_cmdline_value telegram_chat_id); then :; else
    desktop_plans_status=$?
    [ "$desktop_plans_status" -eq 1 ] || installer_fatal 'private plans recipient input is invalid'
  fi
  if DESKTOP_NTFY_TOPIC=$(installer_cmdline_value ntfy_topic); then :; else
    desktop_plans_status=$?
    [ "$desktop_plans_status" -eq 1 ] || installer_fatal 'private ntfy topic input is invalid'
  fi
  if DESKTOP_NTFY_ACCESS_TOKEN=$(installer_cmdline_value ntfy_access_token); then :; else
    desktop_plans_status=$?
    [ "$desktop_plans_status" -eq 1 ] || installer_fatal 'private ntfy token input is invalid'
  fi

  if [ -n "$DESKTOP_TELEGRAM_API_KEY" ] || [ -n "$DESKTOP_TELEGRAM_CHAT_ID" ]; then
    desktop_validate_required_cmdline_token "Telegram API key" telegram_api_key "$DESKTOP_TELEGRAM_API_KEY" true protected
    desktop_validate_required_cmdline_token "Telegram chat ID" telegram_chat_id "$DESKTOP_TELEGRAM_CHAT_ID" true
    printf '%s\n' "$DESKTOP_TELEGRAM_API_KEY" |
      LC_ALL=C grep -Eq '^[0-9]{5,16}:[A-Za-z0-9_-]{20,128}$' ||
      installer_fatal 'Telegram API key has an invalid format'
    printf '%s\n' "$DESKTOP_TELEGRAM_CHAT_ID" |
      LC_ALL=C grep -Eq '^-?[0-9]{1,20}$' ||
      installer_fatal 'Telegram chat ID has an invalid format'
  fi
  if [ -n "$DESKTOP_NTFY_TOPIC" ] || [ -n "$DESKTOP_NTFY_ACCESS_TOKEN" ]; then
    desktop_validate_required_cmdline_token "ntfy topic" ntfy_topic "$DESKTOP_NTFY_TOPIC" true protected
    desktop_validate_required_cmdline_token "ntfy access token" ntfy_access_token "$DESKTOP_NTFY_ACCESS_TOKEN" true protected
    printf '%s\n' "$DESKTOP_NTFY_TOPIC" |
      LC_ALL=C grep -Eq '^[A-Za-z0-9_-]{1,64}$' ||
      installer_fatal 'ntfy topic has an invalid format'
    printf '%s\n' "$DESKTOP_NTFY_ACCESS_TOKEN" |
      LC_ALL=C grep -Eq '^[A-Za-z0-9_-]{1,512}$' ||
      installer_fatal 'ntfy access token has an invalid format'
  fi
  DESKTOP_PLANS_CMDLINE_TOKENS_READY=1
}

desktop_preflight_required_cmdline_tokens() {
  desktop_load_calendar_cmdline_tokens
  desktop_load_plans_cmdline_tokens
  desktop_log 'validated private calendar and reminder inputs; missing complete pairs remain pending'
}

desktop_write_labwc_plans_config() {
  : "${ACCOUNT_USERNAME:?ACCOUNT_USERNAME must be set}"
  : "${ACCOUNT_HOME:?ACCOUNT_HOME must be set}"

  desktop_require_absolute_account_home
  desktop_load_plans_cmdline_tokens
  plans_telegram_enabled=$LABWC_PLANS_TELEGRAM_ENABLED
  if [ -z "$DESKTOP_TELEGRAM_API_KEY" ]; then plans_telegram_enabled=false; fi
  plans_ntfy_enabled=$LABWC_PLANS_NTFY_ENABLED
  if [ -z "$DESKTOP_NTFY_TOPIC" ] || [ "$LABWC_PLANS_NTFY_READER_ACCESS_CONFIRMED" != true ]; then
    plans_ntfy_enabled=false
  fi
  primary_account_ids=$(desktop_primary_account_ids "$ACCOUNT_USERNAME" || true)
  case "$primary_account_ids" in
    [0-9]*:[0-9]*)
      primary_account_gid=${primary_account_ids#*:}
      ;;
    *)
      installer_fatal "failed to resolve target account group for labwc-plans"
      ;;
  esac

  # The replacement script and rendered temporary file contain private phone credentials.
  (
    umask 077
    desktop_render_role_target_template \
      hooks/target/etc/labwc/plans.conf.tmpl \
      __INSTALLER_PATH_DIR_ETC__/labwc/plans.conf \
      0640 \
      LABWC_PLANS_ENABLED "$(desktop_shell_config_value "$LABWC_PLANS_ENABLED")" \
      LABWC_PLANS_TELEGRAM_ENABLED "$(desktop_shell_config_value "$plans_telegram_enabled")" \
      LABWC_PLANS_TELEGRAM_API_BASE "$(desktop_shell_config_value "$LABWC_PLANS_TELEGRAM_API_BASE")" \
      TELEGRAM_API_KEY "$(desktop_shell_config_value "$DESKTOP_TELEGRAM_API_KEY")" \
      TELEGRAM_CHAT_ID "$(desktop_shell_config_value "$DESKTOP_TELEGRAM_CHAT_ID")" \
      LABWC_PLANS_NTFY_ENABLED "$(desktop_shell_config_value "$plans_ntfy_enabled")" \
      LABWC_PLANS_NTFY_BASE_URL "$(desktop_shell_config_value "$LABWC_PLANS_NTFY_BASE_URL")" \
      NTFY_TOPIC "$(desktop_shell_config_value "$DESKTOP_NTFY_TOPIC")" \
      NTFY_ACCESS_TOKEN "$(desktop_shell_config_value "$DESKTOP_NTFY_ACCESS_TOKEN")" \
      LABWC_PLANS_NTFY_READER_ACCESS_CONFIRMED "$(desktop_shell_config_value "$LABWC_PLANS_NTFY_READER_ACCESS_CONFIRMED")"
  )
  chown "root:${primary_account_gid}" ${TARGET_ROOT}${DIR_ETC}/labwc/plans.conf
  chmod 0640 ${TARGET_ROOT}${DIR_ETC}/labwc/plans.conf
  desktop_log "rendered_labwc_plans_config telegram_enabled=$plans_telegram_enabled ntfy_enabled=$plans_ntfy_enabled mode=0640"
}

desktop_install_primary_account_calendar_stack() (
  set -eu
  set +x
  set +v
  desktop_require_absolute_account_home
  desktop_load_calendar_cmdline_tokens
  calendar_stage=$(target_private_stage_dir calendar)
  calendar_stage_host=$(target_asset_host_path "$calendar_stage")
  trap 'rm -rf -- "$calendar_stage_host"' 0
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM
  stage_target_asset "$(installer_repo_file_value scripts/desktop/calendar-install.py)" \
    "${calendar_stage}/install.py" 0600
  (umask 077; printf '%s' "$DESKTOP_FRUUX_USERNAME" >"$calendar_stage_host/username")
  (umask 077; printf '%s' "$DESKTOP_FRUUX_PASSWORD" >"$calendar_stage_host/password")
  unset DESKTOP_FRUUX_USERNAME DESKTOP_FRUUX_PASSWORD
  run_in_target "install pinned calendar releases with private account bootstrap" \
    __INSTALLER_PATH_DIR_USR_BIN__/env -i HOME=__INSTALLER_PATH_DIR_ROOT_HOME__ LC_ALL=C.UTF-8 PATH=__INSTALLER_PATH_DIR_USR_SBIN__:__INSTALLER_PATH_DIR_USR_BIN__:__INSTALLER_PATH_DIR_SBIN__:__INSTALLER_PATH_DIR_BIN__ \
    ACCOUNT_USERNAME="$ACCOUNT_USERNAME" ACCOUNT_HOME="$ACCOUNT_HOME" \
    CALIX_VERSION="$CALIX_VERSION" CALIX_URL="$CALIX_URL" CALIX_COMMIT="$CALIX_COMMIT" \
    CALIX_SHA256="$CALIX_SHA256" \
    AGENDA_VERSION="$AGENDA_VERSION" AGENDA_URL="$AGENDA_URL" AGENDA_COMMIT="$AGENDA_COMMIT" \
    AGENDA_SHA256="$AGENDA_SHA256" \
    CALENDAR_ARCHIVE_MAXIMUM_EXTRACTED_BYTES="$CALENDAR_ARCHIVE_MAXIMUM_EXTRACTED_BYTES" \
    CALENDAR_ARCHIVE_MAXIMUM_MEMBER_BYTES="$CALENDAR_ARCHIVE_MAXIMUM_MEMBER_BYTES" \
    CALENDAR_NATIVE_ARCHIVE_MAXIMUM_MEMBERS="$CALENDAR_NATIVE_ARCHIVE_MAXIMUM_MEMBERS" \
    AGENDA_ARCHIVE_MAXIMUM_MEMBERS="$AGENDA_ARCHIVE_MAXIMUM_MEMBERS" \
    AGENDA_COMPILED_SCHEMA_MAXIMUM_BYTES="$AGENDA_COMPILED_SCHEMA_MAXIMUM_BYTES" \
    CALENDAR_CALDAV_SERVER_URL="$CALENDAR_CALDAV_SERVER_URL" \
    __INSTALLER_PATH_DIR_USR_BIN__/python3 -I -B "${calendar_stage}/install.py" "$calendar_stage"
)
