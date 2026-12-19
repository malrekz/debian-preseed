#!/bin/sh
# Exact personal recovery owns package-free base, boot and completion phases.
# The installer suite stays frozen; the captured suite owns the target.
set -eu
umask 077
runtime=${INSTALLER_RUNTIME_DIR:-/tmp/install-runtime}
. "$runtime/bootstrap/bootstrap.sh"
bootstrap_source_common_lib ""
seed=$(installer_seed_base "")
installer_ensure_context_loaded "$seed"
installer_load_data_env "$DIR_INSTALLER_ENV/host.env"
state=$(installer_runtime_state_dir)
pin=$(deployment_personal_selected) || exit 76
action=${1:-}
[ "$#" -eq 1 ] || exit 2
boot_receipt=$state/deployment-personal.boot
boot_verified() {
  external_private_file "$boot_receipt" &&
    [ "$(cat "$boot_receipt")" = "$INSTALLER_RELEASE_ID $pin" ]
}
case "$action" in
  restore)
    installer_deployment_personal_try "$runtime/bootstrap/debootstrap-cache.sh" || exit $?
    deployment_personal_verify_exact
    (set -C; printf '%s %s\n' "$INSTALLER_RELEASE_ID" "$pin" >"$state/deployment-personal.exact")
    "$DIR_INSTALLER_BASE_INSTALLER_D/00rendertarget"
    ;;
  verify)
    deployment_personal_verify_exact
    ;;
  boot)
    deployment_personal_verify_exact
    [ ! -e "$boot_receipt" ] && [ ! -L "$boot_receipt" ] || exit 76
    [ -n "${BOOTSTRAP_PREPARED_SOURCE_ROOT:-}" ] || exit 76
    for module in core target-assets iocost volatile-storage storage-maintenance mullvad templates network network-sharing grub security dbus-broker podman zram-swap btrfs-family f2fs-family account; do
      path="$BOOTSTRAP_PREPARED_SOURCE_ROOT/$DIR_SCRIPTS_LATE/$module.sh"
      [ -f "$path" ] && [ ! -L "$path" ] || exit 76
      . "$path"
    done
    family=${INSTALLER_HOOK_FAMILY:-${INSTALLER_HOST_FAMILY}}
    HOOK_FAMILY=$family
    late_command_shared_init "$seed" "$INSTALLER_HOST_PROFILE" "$family"
    case "$family" in
      btrfs|vm) late_command_fetch_common_assets_file scripts/runtime/btrfs.sh ;;
      f2fs) late_command_fetch_common_assets_file scripts/runtime/f2fs.sh ;;
      *) exit 76 ;;
    esac
    late_command_load_runtime_env
    late_command_load_host_env
    late_command_require_class_policy_env
    late_command_fetch_repo_file hooks/target/etc/default/grub-profiles.tmpl "$TMP_ENV_DIR/grub-profiles" grub-profiles.tmpl
    late_command_fetch_repo_file hooks/target/etc/grub.d/40_custom.tmpl "$TMP_ENV_DIR/grub-profile-generator" grub-profile-generator.tmpl
    installer_deployment_personal_publish_mounts
    # Fresh LUKS and TPM identities must be published before initramfs.
    crypto="$BOOTSTRAP_PREPARED_SOURCE_ROOT/$(installer_repo_file_value scripts/late/crypto.sh)"
    [ -f "$crypto" ] && [ ! -L "$crypto" ] || exit 76
    /bin/sh -eu "$crypto"
    stage_target_secure_boot_runtime_assets
    rebind_target_personal_storage
    refresh_target_grub_efi
    prepare_target_secure_boot_runtime
    repair_target_installed_kernels
    install_target_grub_profiles
    run_target_grub_config_update
    if ! (finalize_target_secure_boot_mok_reset); then
      case " ${GRUB_SECURITY_CORE_FLAGS:-} " in
        *" module.sig_enforce=1 "*) installer_fatal 'restored kernel requires confirmed MOK enrollment boot' ;;
        *) installer_warn 'restored system MOK reset not confirmed' ;;
      esac
    fi
    close_target_secure_boot_state
    deployment_personal_verify_exact
    (set -C; printf '%s %s\n' "$INSTALLER_RELEASE_ID" "$pin" >"$boot_receipt")
    installer_info 'exact personal recovery boot chain finalized without package acquisition'
    ;;
  late)
    boot_verified || exit 76
    deployment_personal_verify_exact
    installer_run_bounded 180 chroot "$TARGET_ROOT" "${DIR_USR_BIN}/env" -i \
      HOME="$DIR_ROOT_HOME" PATH="${DIR_USR_BIN}:${DIR_BIN}" LC_ALL=C.UTF-8 \
      "${DIR_USR_BIN}/perl" -f "${DIR_INSTALLER_TARGET_STAGE}/render.pl" \
      "$DIR_INSTALLER_TARGET_STAGE" --cleanup
    rm -f -- "$FILE_INSTALLER_TARGET_RENDER_READY"
    ;;
  preserve)
    # Suppressed native finish hooks cannot mutate the captured package
    # closure. The independent final verifier runs before native unmount.
    boot_verified || exit 76
    ;;
  finish)
    boot_verified || exit 76
    deployment_personal_verify_exact
    installer_deployment_personal_finalize_packages
    installer_deployment_personal_finalize_topology "$runtime/bootstrap/debootstrap-cache.sh"
    deployment_personal_verify_exact
    installer_info 'exact personal recovery package inventory and topology verified'
    ;;
  *) exit 2 ;;
esac
