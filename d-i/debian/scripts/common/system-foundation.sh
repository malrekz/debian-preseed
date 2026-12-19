#!/bin/sh
# Universal target support: Perl modules and zram; no desktop or enrollment.
set -eu
runtime_dir=${INSTALLER_RUNTIME_DIR:-/tmp/install-runtime}
bootstrap_lib=${INSTALLER_BOOTSTRAP_LIB:-${runtime_dir}/bootstrap/bootstrap.sh}
# shellcheck disable=SC1090
. "$bootstrap_lib"
bootstrap_source_common_lib ""
seed_base=$(installer_seed_base "")
installer_ensure_context_loaded "$seed_base"
profile_env="${DIR_INSTALLER_LATE_ENV}/foundation-profile.env"
installer_fetch_host_env "$seed_base" "$INSTALLER_HOST_PROFILE" "$profile_env" 0600
installer_load_data_env "$profile_env"
installer_load_primary_account
installer_operation_context_repo scripts/common/system-foundation.sh 16 load_foundation_layout
installer_assert_class_plan
bootstrap_source_common_support_libs "$seed_base" "${DIR_INSTALLER_LATE_ENV}/foundation-support" fetch target
layout_env="$(installer_runtime_state_dir)/runtime.env"
if [ -f "${DIR_INSTALLER_ENV}/runtime.env" ]; then layout_env="${DIR_INSTALLER_ENV}/runtime.env"; fi
[ -f "$layout_env" ] && [ ! -L "$layout_env" ] || installer_fatal 'frozen partman layout is unavailable'
# Installer-generated private layout state, never sourced profile data.
# shellcheck disable=SC1090
. "$layout_env"
# The account resolver owns its diagnostic only while resolving the account.
# All subsequent storage errors must identify this provider, not credentials.
installer_operation_context_repo scripts/common/system-foundation.sh 27 validate_zram_backing
: "${ZRAM_BACKING_RAW_DEVICE:?partman did not bind the raw zram partition}"
[ "$ZRAM_BACKING_RAW_DEVICE" = "$DEV_PART_RAW_ZRAM" ] ||
  installer_fatal 'zram backing differs from frozen raw partition'
validate_raw_storage_partition "$ZRAM_BACKING_RAW_DEVICE" "$DEV_PART_RAW_ZRAM_MB"
ZRAM_BACKING_RAW_DEVICE=$(stable_raw_partition_path "$ZRAM_BACKING_RAW_DEVICE")
# The stable path already proves the PARTUUID resolves to the same partition.
ZRAM_BACKING_RAW_PARTUUID=${ZRAM_BACKING_RAW_DEVICE##*/}
: "${SWAP_FALLBACK_RAW_DEVICE:?missing raw swap partition}"
[ "$SWAP_FALLBACK_RAW_DEVICE" = "$DEV_PART_RAW_SWAP" ] ||
  installer_fatal 'swap fallback differs from frozen raw partition'
validate_raw_storage_partition "$SWAP_FALLBACK_RAW_DEVICE" "$DEV_PART_RAW_SWAP_MB"
SWAP_FALLBACK_RAW_DEVICE=$(stable_raw_partition_path "$SWAP_FALLBACK_RAW_DEVICE")
SWAP_FALLBACK_RAW_PARTUUID=${SWAP_FALLBACK_RAW_DEVICE##*/}
[ "$ZRAM_BACKING_RAW_DEVICE" != "$SWAP_FALLBACK_RAW_DEVICE" ] ||
  installer_fatal 'zram backing partition must differ from fallback swap partition'
# Do not probe signatures through the installer initrd's reduced utilities.
# The target provisioning transaction holds the lifecycle lock, checks the
# canonical device against mount/swap state, and uses target util-linux.
# It refuses existing signatures or probe failures before publishing ownership.
# The installed setup unit, not d-i, opens the ephemeral mapper.
ZRAM_ENABLE=1
# Unit dependencies and sysfs names are derived from the canonical layout,
# rather than requiring redundant fields in every host profile.
ZRAM_SETUP_UNIT=${FILE_ZRAM_SETUP_SERVICE##*/}
ZRAM_SWAP_DEVICE_NAME=${ZRAM_SWAP_DEVICE##*/}
ZRAM_SYSFS="${DIR_SYS}/block/${ZRAM_SWAP_DEVICE##*/}"
ZRAM_RUNTIME_DIR="${DIR_RUN}/zram"
ZRAM_LOCK_FILE="${ZRAM_RUNTIME_DIR}/zram-writeback.lock"
: "${ZRAM_BACKING_RESERVE_MIB:=128}"
ZRAM_POLICY_CONFIG=$FILE_ZRAM_CONFIG

installer_operation_context_repo scripts/common/system-foundation.sh 59 publish_foundation_assets
if [ -z "${BOOTSTRAP_PREPARED_SOURCE_ROOT:-}" ]; then
perl_assets=$(installer_class_metadata_read_path catalog/compiled/shared-perl-assets.tsv)
while IFS="$(printf '\t')" read -r source_path relative_path source_family || [ -n "$source_path" ]; do
  [ -n "$source_path" ] || continue
  case "$source_family" in common|"$INSTALLER_HOST_VARIANT") ;; desktop|server) continue ;; *) installer_fatal 'invalid Perl source family' ;; esac
  case "$relative_path" in zram-writeback/*) continue ;; timeshift/*) installer_snapshots_enabled || continue ;; esac
  installer_stage_profile_asset "$source_path" "${DIR_PERL5_SITE_PERL}/${relative_path}" 0644
done <"$perl_assets"
fi
install -d -m 0755 "${TARGET_ROOT}${DIR_PYTHON3_SITE_PACKAGES}"
# Debian's unversioned system dist-packages interface loads this data-only
# path entry even with -I. Managed modules do not depend on a minor ABI path.
installer_profile_batch_begin foundation-policy
installer_queue_profile_file hooks/target/usr/lib/python3/dist-packages/installer-managed.pth \
  "${DIR_PYTHON3_SYSTEM_PACKAGES}/installer-managed.pth" 0644
installer_queue_profile_file hooks/target/usr/local/libexec/common/installer-artifact-fetch \
  "${DIR_USR_LOCAL_LIBEXEC}/installer-artifact-fetch" 0755

# The shared mode writer and its confinement precede every role-specific policy.
# Only offline files/activation links are published; policy is loaded at boot.
for abstraction in wrapper-base wrapper-perl wrapper-python wrapper-terminal; do
  installer_queue_profile_asset "$(installer_repo_asset_path DIR_TARGET_AA_ABSTRACTIONS "$abstraction")" \
    "${DIR_APPARMOR}/abstractions/$abstraction" 0644
done
installer_queue_profile_file hooks/target/etc/apparmor.d/common/system-wrappers.tmpl "${DIR_APPARMOR}/system-wrappers" 0644
installer_queue_profile_file hooks/target/etc/apparmor.d/common/apparmor-modes "${DIR_APPARMOR}/apparmor-modes" 0644
installer_queue_profile_file hooks/target/usr/local/libexec/common/apparmor-modes-run "${DIR_USR_LOCAL_LIBEXEC}/apparmor-modes-run" 0755
installer_queue_profile_file hooks/target/etc/systemd/common/system/apparmor-modes.service "${DIR_SYSTEMD_SYSTEM}/apparmor-modes.service" 0644
installer_queue_profile_file hooks/target/etc/apparmor/common/modes-common.conf "${DIR_ETC}/apparmor/modes.conf" 0644
installer_profile_batch_finish
installer_stage_offline_unit_link "${DIR_SYSTEMD_SYSTEM}/apparmor-modes.service"

installer_apt_install_target_policy "$TARGET_ROOT" install
run_in_target 'create managed scanner logging group' __INSTALLER_PATH_DIR_BIN__/sh -eu -c '
  getent group securitylogger >/dev/null 2>&1 || groupadd --system securitylogger
'
# The raw fallback is distinct from the writeback device; both identities come
# from the frozen partman layout. Never activate swap in the installer here.
SWAP_FALLBACK_MAPPER="${DIR_DEV}/mapper/${SWAP_FALLBACK_MAPPER_NAME}"
installer_profile_batch_begin foundation-storage
installer_queue_profile_file hooks/target/etc/swap-fallback.conf.tmpl "$FILE_SWAP_FALLBACK_CONFIG" 0600
installer_queue_profile_file hooks/target/usr/local/libexec/common/swap-fallback-setup.tmpl "$FILE_SWAP_FALLBACK_HELPER" 0755
installer_queue_profile_file hooks/target/etc/systemd/common/system/swap-fallback.service.tmpl "$FILE_SWAP_FALLBACK_SERVICE" 0644
installer_queue_profile_file hooks/target/etc/modprobe.d/90-zram.conf "$FILE_MODPROBE_ZRAM" 0644
installer_queue_profile_file hooks/target/etc/modules-load.d/40-zram.conf "$FILE_MODULES_LOAD_ZRAM" 0644
installer_queue_profile_file hooks/target/etc/zram-writeback/setup.conf.tmpl "$FILE_ZRAM_DEFAULT" 0644
installer_queue_profile_file hooks/target/etc/zram-writeback/policy.conf.tmpl "$FILE_ZRAM_CONFIG" 0644
installer_queue_profile_file hooks/target/etc/tmpfiles.d/common/60-zram-writeback.conf.tmpl "$FILE_ZRAM_TMPFILES" 0644
installer_queue_profile_file hooks/target/etc/rsyslog.d/36-zram.conf.tmpl "$FILE_ZRAM_RSYSLOG" 0644
installer_queue_profile_file hooks/target/etc/logrotate.d/zram.tmpl "$FILE_ZRAM_LOGROTATE" 0644
installer_queue_profile_file hooks/target/etc/systemd/common/system/zram-setup.service.tmpl "$FILE_ZRAM_SETUP_SERVICE" 0644
installer_queue_profile_file hooks/target/etc/systemd/common/system/zram-controller.service.tmpl "$FILE_ZRAM_CONTROLLER_SERVICE" 0644
installer_profile_batch_finish
# Build and admit the native configuration owner before the provisioning CLI
# reads the policy. There is no interpreted production configuration fallback.
installer_compile_native_helper zram-config || exit $?
installer_compile_native_helper zram-storage || exit $?
installer_compile_native_helper zram-device-setup || exit $?
installer_compile_native_helper zram-controller || exit $?
installer_compile_native_helper zram-writeback || exit $?
# Create the root-owned state directory before the explicit provisioning
# transaction writes its durable identity record.
run_in_target 'create zram state directories' __INSTALLER_PATH_DIR_USR_BIN__/systemd-tmpfiles --create "$FILE_ZRAM_TMPFILES"
# Only this explicit installer transaction may establish a new backing owner.
# The target helper checks signatures and records the durable identity marker;
# it must never erase an existing signature to make the installation succeed.
installer_operation_context_repo scripts/common/system-foundation.sh 120 provision_zram_backing
run_in_target 'provision dedicated zram backing identity' env \
  ZRAM_INSTALL_PROVISIONING=1 \
  ZRAM_DEDICATED_EVIDENCE=installer-partman-dedicated \
  ZRAM_OWNERSHIP_GENERATION=1 \
  "$FILE_ZRAM_SETUP_HELPER" provision --confirm=I_UNDERSTAND_ZRAM_DESTRUCTIVE_INIT
# The directly linked controller and native setup owner were admitted above.
# No ZRAM runtime shared library is staged or loaded.
# The identity must exist before any managed storage service is enabled.
installer_operation_context_repo scripts/common/system-foundation.sh 127 enable_storage_units
for unit_path in "$FILE_ZRAM_SETUP_SERVICE" "$FILE_ZRAM_CONTROLLER_SERVICE" "$FILE_SWAP_FALLBACK_SERVICE"; do
  installer_stage_offline_unit_link "$unit_path"
done
installer_info 'universal Perl runtime and zram staged for the selected role family'
