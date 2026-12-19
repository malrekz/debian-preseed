#!/bin/sh
# Fresh, offline desktop installation. No runtime fallback or state import.

desktop_build_calendar_runtime() (
  set -eu
  [ "$INSTALLER_HOST_VARIANT" = desktop ] && [ -n "${BOOTSTRAP_PREPARED_SOURCE_ROOT:-}" ] ||
    { installer_fatal 'native calendar requires prepared desktop source'; exit 1; }
  for role in coordinator ui popup popup-control network calix notifier phone sound extension provision; do
    installer_compile_native_helper "calendar-$role" || exit $?
  done
  installer_asset_batch_flush || exit $?
  runtime_inventory() {
    cat <<EOF
coordinator|coordinator_main.nim|${DIR_USR_LOCAL_LIBEXEC}/labwc-calendar-native-coordinator
ui|gtk_client.nim|${DIR_USR_LOCAL_LIBEXEC}/labwc-calendar-native-ui
popup|popup_main.nim|${DIR_USR_LOCAL_LIBEXEC}/labwc-calendar-popup
popup-control|popup_control.nim|${DIR_USR_LOCAL_LIBEXEC}/labwc-calendar-popup-control
network|network_main.nim|${DIR_USR_LOCAL_LIBEXEC}/labwc-calendar-native-network
calix|calix_main.nim|${DIR_USR_LOCAL_LIBEXEC}/labwc-calendar-native-calix
notifier|notification_main.nim|${DIR_USR_LOCAL_LIBEXEC}/labwc-calendar-native-notifier
phone|phone_main.nim|${DIR_USR_LOCAL_LIBEXEC}/labwc-calendar-native-phone
sound|sound_main.nim|${DIR_USR_LOCAL_LIBEXEC}/labwc-calendar-native-sound
extension|extension_main.nim|${DIR_USR_LOCAL_LIBEXEC}/labwc-calendar-extension-worker
EOF
  }
  while IFS='|' read -r leaf source destination; do
    candidate_host=$(target_asset_host_path "${DIR_USR_LOCAL_LIBEXEC}/labwc-calendar-candidates/$leaf") || exit $?
    installer_apt_safe_path "$candidate_host" || exit $?
    [ -f "$candidate_host" ] && [ ! -L "$candidate_host" ] &&
      [ "$(installer_metadata_value "$candidate_host" uid_gid_mode_links)" = 0:0:644:1 ] &&
      [ -s "$candidate_host" ] ||
      { installer_fatal 'unsafe calendar release candidate'; exit 1; }
    runtime_host=$(target_asset_host_path "$destination") || exit $?
    installer_apt_safe_path "${runtime_host%/*}" || exit $?
    [ ! -e "$runtime_host" ] && [ ! -L "$runtime_host" ] ||
      { installer_fatal 'calendar runtime destination is not fresh'; exit 1; }
  done <<EOF
$(runtime_inventory)
EOF
  installer_asset_batch_begin native-calendar-release || exit $?
  while IFS='|' read -r leaf source destination; do
    candidate_host=$(target_asset_host_path "${DIR_USR_LOCAL_LIBEXEC}/labwc-calendar-candidates/$leaf") || exit $?
    runtime_input=$(umask 077; mktemp "$INSTALLER_ASSET_BATCH_WORK/input.XXXXXX") || exit $?
    cat "$candidate_host" >"$runtime_input" || exit $?
    installer_asset_batch_add stdin "scripts/native/calendar/$source" "$destination" 0755 \
      INPUT_FILE "${runtime_input##*/}" || exit $?
  done <<EOF
$(runtime_inventory)
EOF
  installer_asset_batch_flush || exit $?
  installer_asset_batch_finish || exit $?

  # Only project-owned Tasks/Events and reminder actions select the new UI.
  # The existing managed Calix and Agenda launchers remain untouched.
  for alias in "${DIR_USR_LOCAL_LIBEXEC}/labwc-calendar-actions" "${DIR_USR_LOCAL_LIBEXEC}/labwc-new-local-reminder" \
    "${DIR_USR_LOCAL_LIBEXEC}/labwc-reminder-manager"; do
    ensure_target_asset_parent "$alias" || exit $?
    alias_host=$(target_asset_entry_host_path "$alias") || exit $?
    [ ! -e "$alias_host" ] && [ ! -L "$alias_host" ] ||
      { installer_fatal 'calendar launcher destination is not fresh'; exit 1; }
    ln -s "${DIR_USR_LOCAL_LIBEXEC}/labwc-calendar-native-ui" "$alias_host" || exit $?
  done
)

desktop_provision_calendar() (
  set -eu
  [ "$INSTALLER_HOST_VARIANT" = desktop ] && [ -n "${BOOTSTRAP_PREPARED_SOURCE_ROOT:-}" ] ||
    { installer_fatal 'native calendar requires fresh desktop provisioning'; exit 1; }
  installer_run_target_setup scripts/desktop/calendar-native-provision.py \
    'initialize fresh native calendar journal' "$ACCOUNT_USERNAME" "$ACCOUNT_HOME"
)
