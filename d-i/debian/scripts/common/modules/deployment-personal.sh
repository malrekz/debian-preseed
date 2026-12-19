#!/bin/sh
# Explicitly authorized PERSONAL system checkpoint. Unlike the public
# transports, this format may contain account credentials and private files.
# Never put these streams in public artifact/offline object stores.
deployment_personal_policy() (
  diagnostic=${1:-quiet}
  personal_policy_refuse() {
    # Reasons are fixed identifiers, never account data or cache paths.
    if [ "$diagnostic" = diagnose ]; then
      installer_info "personal checkpoint admission denied: reason=$1" || :
    fi
    exit 1
  }
  [ "${EXTERNAL_CACHE_DEPLOYMENT_PERSONAL:-false}" = true ] || personal_policy_refuse disabled
  [ "${EXTERNAL_CACHE_ENABLE:-false}" = true ] || personal_policy_refuse cache-disabled
  [ "${EXTERNAL_CACHE_OFFLINE_TRUST:-false}" = true ] || personal_policy_refuse cache-not-trusted
  [ "$(installer_plan_value mode)" = fresh ] || personal_policy_refuse not-fresh-layout
  [ "${INSTALLER_ARCH_CLASS:-}" = amd64 ] || personal_policy_refuse unsupported-architecture
  case "$(source_installation_mode_effective)" in online|prefer-offline|offline) ;; *) personal_policy_refuse invalid-installation-mode ;; esac
  root=$(external_cache_mount_root) || personal_policy_refuse cache-not-mounted
  external_private_directory "$root/metadata" || personal_policy_refuse unsafe-cache-metadata
  external_private_file "$root/metadata/personal-deployments" ||
    personal_policy_refuse personal-authorization-absent-or-unsafe
  [ "$(external_regular_size "$root/metadata/personal-deployments")" -le 80 ] &&
    [ "$(cat "$root/metadata/personal-deployments")" = debian-preseed-personal-deployments-v1 ] ||
    personal_policy_refuse invalid-personal-authorization
  [ "${2:-tools}" != authorization-only ] || exit 0
  for tool in btrfs mount umount chroot blkid; do
    command -v "$tool" >/dev/null 2>&1 || personal_policy_refuse "missing-tool-$tool"
  done
)

# When authenticated profile policy explicitly enables personal checkpoints on
# a trusted external cache volume, initialize the marker atomically if absent
# so fresh cache drives capture full reusable snapshots on the first install.
deployment_personal_ensure_authorization() (
  umask 077
  [ "${EXTERNAL_CACHE_DEPLOYMENT_PERSONAL:-false}" = true ] &&
    [ "${EXTERNAL_CACHE_ENABLE:-false}" = true ] &&
    [ "${EXTERNAL_CACHE_OFFLINE_TRUST:-false}" = true ] || exit 0
  root=$(external_cache_mount_root) || exit 0
  metadata=$(offline_private_child "$root" metadata) || exit 1
  marker=$metadata/personal-deployments
  if [ -e "$marker" ] || [ -L "$marker" ]; then
    external_private_file "$marker" &&
      [ "$(external_regular_size "$marker")" -le 80 ] &&
      [ "$(cat "$marker")" = debian-preseed-personal-deployments-v1 ]
    exit $?
  fi
  temp=$(mktemp "$metadata/.personal-deployments.XXXXXX") || exit 1
  trap 'rm -f "$temp"' 0
  printf '%s\n' debian-preseed-personal-deployments-v1 >"$temp" &&
    chmod 0600 "$temp" &&
    [ "$(external_cache_mount_root)" = "$root" ] &&
    mv -f "$temp" "$marker" || exit 1
  trap - 0
  installer_info 'initialized personal snapshot authorization on trusted external cache' || :
)

# The installed util-linux executable is not on the installer PATH. Use
# the boot environment where possible; only a configured, mounted target
# may supply the late capture/seal tool. Never run the temporary shim.
deployment_personal_target_unshare_ready() (
  [ "${INSTALLER_ARCH_CLASS:-}" = amd64 ] || exit 1
  installer_target_is_mounted || exit 1
  [ -n "${FILE_INSTALLER_UNSHARE:-}" ] &&
    [ -n "${FILE_INSTALLER_UNSHARE_REAL:-}" ] &&
    [ -n "${FILE_INSTALLER_UNSHARE_STATE:-}" ] || exit 1
  for path in "$TARGET_ROOT$FILE_INSTALLER_UNSHARE_REAL" "$TARGET_ROOT$FILE_INSTALLER_UNSHARE_STATE"; do
    [ ! -e "$path" ] && [ ! -L "$path" ] || exit 1
  done
  libdir=$TARGET_ROOT$DIR_INSTALLER_USR/lib/x86_64-linux-gnu
  for path in "$TARGET_ROOT$FILE_INSTALLER_UNSHARE" "$libdir/ld-linux-x86-64.so.2" "$libdir/libc.so.6"; do
    [ -f "$path" ] && [ ! -L "$path" ] &&
      installer_lifecycle_parent_safe "${path%/*}" || exit 1
    meta=$(installer_metadata_value "$path" uid_gid_mode_links) || exit 1
    case "$meta" in 0:0:755:1|0:0:644:1) ;; *) exit 1 ;; esac
  done
  [ -x "$TARGET_ROOT$FILE_INSTALLER_UNSHARE" ] &&
    [ -x "$libdir/ld-linux-x86-64.so.2" ]
)

# The personal medium is an explicitly authorized root-code source.
# Retain a small, independent tool closure so early recovery never requires
# a mounted target, network access, or the public package replay inventory.
deployment_personal_namespace_bundle_verify() (
  directory=$1; kind=$2
  external_private_directory "$directory" || exit 1
  external_private_file "$directory/receipt.tsv" || exit 1
  [ "$(external_regular_size "$directory/receipt.tsv")" -le 512 ] || exit 1
  for member in "$directory"/* "$directory"/.[!.]* "$directory"/..?*; do
    [ -e "$member" ] || [ -L "$member" ] || continue
    case "$member" in
      "$directory/receipt.tsv"|"$directory/unshare"|"$directory/ld-linux-x86-64.so.2"|"$directory/libc.so.6") ;;
      *) exit 1 ;;
    esac
  done
  {
    IFS= read -r header && [ "$header" = personal-namespace-amd64-v1 ] || exit 1
    for name in unshare ld-linux-x86-64.so.2 libc.so.6; do
      IFS=' ' read -r digest bytes leaf extra || exit 1
      [ "$leaf" = "$name" ] && [ -z "$extra" ] &&
        external_digest_valid "$digest" || exit 1
      case "$bytes" in ''|*[!0-9]*) exit 1 ;; esac
      [ "${#bytes}" -le 8 ] && [ "$bytes" -gt 0 ] && [ "$bytes" -le 16777216 ] || exit 1
      file=$directory/$name
      [ -f "$file" ] && [ ! -L "$file" ] || exit 1
      case "$kind:$name" in
        data:*|runtime:libc.so.6) external_private_file "$file" || exit 1 ;;
        runtime:*) [ "$(installer_metadata_value "$file" uid_gid_mode_links)" = 0:0:700:1 ] || exit 1 ;;
        *) exit 1 ;;
      esac
      [ "$(external_regular_size "$file")" = "$bytes" ] &&
        [ "$(deployment_digest "$file")" = "$digest" ] || exit 1
    done
    extra=
    if IFS= read -r extra || [ -n "$extra" ]; then exit 1; fi
  } <"$directory/receipt.tsv"
)

deployment_personal_namespace_clean_loader() {
  unset LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT LD_DEBUG LD_DEBUG_OUTPUT \
    LD_PROFILE LD_PROFILE_OUTPUT LD_ORIGIN_PATH LD_HWCAP_MASK \
    LD_ASSUME_KERNEL LD_BIND_NOT LD_BIND_NOW LD_DYNAMIC_WEAK \
    LD_SHOW_AUXV LD_USE_LOAD_BIAS LD_TRACE_LOADED_OBJECTS GLIBC_TUNABLES
}

deployment_personal_namespace_runtime() (
  state=$(installer_runtime_state_dir) || exit 1
  external_private_directory "$state" || exit 1
  printf '%s/personal-namespace-amd64\n' "$state"
)

deployment_personal_namespace_bundle_stage() (
  umask 077
  deployment_personal_policy quiet authorization-only || exit 1
  destination=$(deployment_personal_namespace_runtime) || exit 1
  if [ -e "$destination" ] || [ -L "$destination" ]; then
    deployment_personal_namespace_bundle_verify "$destination" runtime
    exit "$?"
  fi
  root=$(external_cache_mount_root) || exit 1
  external_private_directory "$root/metadata" || exit 1
  source=$root/metadata/personal-namespace-amd64
  deployment_personal_namespace_bundle_verify "$source" data || exit 1
  stage=$(mktemp -d "${destination%/*}/.personal-namespace.XXXXXX") || exit 1
  trap 'rm -f "$stage/receipt.tsv" "$stage/unshare" "$stage/ld-linux-x86-64.so.2" "$stage/libc.so.6"; rmdir "$stage"' 0
  trap 'exit 1' HUP INT TERM
  for name in receipt.tsv unshare ld-linux-x86-64.so.2 libc.so.6; do
    cp "$source/$name" "$stage/$name" && chmod 0600 "$stage/$name" || exit 1
  done
  [ "$(external_cache_mount_root)" = "$root" ] || exit 76
  # Only the private runtime copy becomes executable; keep the medium noexec.
  chmod 0700 "$stage/unshare" "$stage/ld-linux-x86-64.so.2" || exit 1
  deployment_personal_namespace_bundle_verify "$stage" runtime || exit 1
  deployment_personal_namespace_clean_loader
  dependencies=$(LC_ALL=C deployment_stage_command 15 "$stage/ld-linux-x86-64.so.2" --inhibit-cache --library-path "$stage" \
    --list "$stage/unshare") || exit "$?"
  # Reject any unexpected host DSO instead of relying on its ABI.
  printf '%s\n' "$dependencies" | LC_ALL=C awk -v dir="$stage" '
    $1=="linux-vdso.so.1" && NF==2 {next}
    $1=="libc.so.6" && $2=="=>" && $3==dir "/libc.so.6" && NF==4 {libc++; next}
    $1=="/lib64/ld-linux-x86-64.so.2" && NF==2 {loader++; next}
    $1=="/lib64/ld-linux-x86-64.so.2" && $2=="=>" && $3==dir "/ld-linux-x86-64.so.2" && NF==4 {loader++; next}
    $1==dir "/ld-linux-x86-64.so.2" && NF==2 {loader++; next}
    {bad=1}
    END {exit !(libc==1 && loader==1 && !bad)}
  ' || exit 1
  [ ! -e "$destination" ] && [ ! -L "$destination" ] &&
    mv "$stage" "$destination" || exit 76
  trap - 0 HUP INT TERM
)

deployment_personal_namespace_bundle_publish() (
  umask 077
  deployment_personal_policy quiet authorization-only || exit 1
  root=$(external_cache_mount_root) || exit 1
  external_private_directory "$root/metadata" || exit 1
  destination=$root/metadata/personal-namespace-amd64
  if [ -e "$destination" ] || [ -L "$destination" ]; then
    deployment_personal_namespace_bundle_verify "$destination" data
    exit "$?"
  fi
  deployment_personal_target_unshare_ready || exit 1
  libdir=$TARGET_ROOT$DIR_INSTALLER_USR/lib/x86_64-linux-gnu
  stage=$(mktemp -d "$root/metadata/.personal-namespace.XXXXXX") || exit 1
  trap '[ "$(external_cache_mount_root)" != "$root" ] || { rm -f "$stage/receipt.tsv" "$stage/unshare" "$stage/ld-linux-x86-64.so.2" "$stage/libc.so.6"; rmdir "$stage"; }' 0
  trap 'exit 76' HUP INT TERM
  printf 'personal-namespace-amd64-v1\n' >"$stage/receipt.tsv" || exit 1
  for name in unshare ld-linux-x86-64.so.2 libc.so.6; do
    case "$name" in unshare) file=$TARGET_ROOT$FILE_INSTALLER_UNSHARE ;; *) file=$libdir/$name ;; esac
    bytes=$(external_regular_size "$file") || exit 1
    [ "$bytes" -gt 0 ] && [ "$bytes" -le 16777216 ] || exit 1
    cp "$file" "$stage/$name" && chmod 0600 "$stage/$name" || exit 1
    digest=$(deployment_digest "$stage/$name") || exit 1
    [ "$(external_regular_size "$stage/$name")" = "$bytes" ] &&
      printf '%s %s %s\n' "$digest" "$bytes" "$name" >>"$stage/receipt.tsv" || exit 1
  done
  deployment_personal_namespace_bundle_verify "$stage" data || exit 1
  [ "$(external_cache_mount_root)" = "$root" ] &&
    [ ! -e "$destination" ] && [ ! -L "$destination" ] &&
    sync && mv "$stage" "$destination" && sync || exit 76
  trap - 0 HUP INT TERM
)

deployment_personal_namespace_exec() (
  provider=$1; shift
  case "$provider" in
    native) exec unshare "$@" ;;
    busybox) exec busybox unshare "$@" ;;
    cached)
      directory=$(deployment_personal_namespace_runtime) || exit 1
      deployment_personal_namespace_bundle_verify "$directory" runtime || exit 1
      deployment_personal_namespace_clean_loader
      exec "$directory/ld-linux-x86-64.so.2" --inhibit-cache --library-path "$directory" \
        "$directory/unshare" "$@" ;;
    target)
      deployment_personal_target_unshare_ready || exit 1
      libdir=$TARGET_ROOT$DIR_INSTALLER_USR/lib/x86_64-linux-gnu
      # Do not chroot: the child is an installer command, not a target
      # command. The target loader supplies only the executable ABI.
      deployment_personal_namespace_clean_loader
      exec "$libdir/ld-linux-x86-64.so.2" --inhibit-cache --library-path "$libdir" \
        "$TARGET_ROOT$FILE_INSTALLER_UNSHARE" "$@" ;;
    *) exit 1 ;;
  esac
)

deployment_personal_namespace_probe() (
  provider=$1; original=$2
  proof=$(deployment_stage_command 15 deployment_personal_namespace_exec "$provider" -m /bin/sh -eu -c \
    'actual=$(readlink /proc/self/ns/mnt); [ -n "$actual" ] && [ "$actual" != "$1" ] && mount --make-rprivate / && printf "namespace-verified\n"' \
    sh "$original" 2>/dev/null) || exit "$?"
  [ "$proof" = namespace-verified ]
)

deployment_personal_namespace_provider() (
  phase=$1
  case "$phase" in installer) providers="native busybox cached" ;;
    finish) providers="native busybox cached target" ;; *) exit 1 ;; esac
  original=$(readlink /proc/self/ns/mnt) || exit 1
  [ -n "$original" ] || exit 1
  for provider in $providers; do
    case "$provider" in
      native) command -v unshare >/dev/null 2>&1 || continue ;;
      busybox) command -v busybox >/dev/null 2>&1 || continue ;;
      cached)
        if deployment_personal_namespace_bundle_stage; then :; else
          [ "$?" -ne 76 ] || exit 76
          continue
        fi ;;
      target) deployment_personal_target_unshare_ready || continue ;;
    esac
    if deployment_personal_namespace_probe "$provider" "$original"; then
      printf '%s\n' "$provider"
      exit 0
    else
      [ "$?" -ne 76 ] || exit 76
    fi
  done
  exit 1
)

# The identity is deliberately independent of the current payload digest.
# New code/configuration can reconcile against the exact old inventory.
# Never select another account's data simply because the role matches.
deployment_personal_account() (
  set +x
  set +v
  # The early/partman credential owner has already frozen the effective account.
  # This helper has no debconf frontend, especially inside the finish namespace.
  account=$DIR_INSTALLER_ENV/account.env
  external_private_file "$account" && installer_load_data_env "$account" || exit 1
  user=${ACCOUNT_USERNAME:-}
  case "$user" in ''|root|nobody|nogroup|*[!a-z0-9_-]*) exit 1 ;; esac
  case "$user" in [a-z_]*) ;; *) exit 1 ;; esac
  [ "${#user}" -le 32 ] && [ "${ACCOUNT_HOME:-}" = "$DIR_HOME/$user" ] || exit 1
  printf '%s\n' "$user"
)

# Personal checkpoints include native executables and potentially host-built
# dependencies. Public package/object caches remain architecture-scoped;
# private configured images require the complete effective CPU capability set.
deployment_personal_cpu_key() (
  records=$(LC_ALL=C awk '
    BEGIN {RS=""; FS="\n"}
    {
      delete values
      for(i=1;i<=NF;i++) {
        pos=index($i,":"); if(!pos) continue
        key=substr($i,1,pos-1); value=substr($i,pos+1)
        gsub(/^[[:space:]]+|[[:space:]]+$/,"",key)
        gsub(/^[[:space:]]+|[[:space:]]+$/,"",value)
        if(key=="processor" || key=="vendor_id" || key=="cpu family" ||
           key=="model" || key=="stepping" || key=="flags") {
          if(key in values) bad=1
          values[key]=value
        }
      }
      if(!("processor" in values)) next
      if(values["vendor_id"]!~/^[A-Za-z0-9_]+$/ ||
         values["cpu family"]!~/^[0-9]+$/ || values["model"]!~/^[0-9]+$/ ||
         values["stepping"]!~/^[0-9]+$/ || values["flags"]!~/^[A-Za-z0-9_ ]+$/ ||
         ++count>8192) {bad=1; next}
      print values["vendor_id"] "|" values["cpu family"] "|" values["model"] "|" values["stepping"] "|" values["flags"]
    }
    END {if(bad || !count) exit 1}
  ' "$1") || exit 1
  records=$(printf '%s\n' "$records" | LC_ALL=C sort -u) || exit 1
  digest=$(printf 'deployment-personal-cpu-v1\n%s\n' "$records" | source_sha256) || exit 1
  digest=${digest%% *}
  external_digest_valid "$digest" || exit 1
  printf '%s\n' "$digest"
)

# New personal images are indexed by the registered physical host profile,
# account, architecture and persistent role topology. A kernel update or
# changed microcode/CPU flag report, Debian suite, class list or payload
# revision is not a new computer. Public package caches remain suite-scoped.
deployment_personal_key() (
  plan=$(installer_class_plan_path) || exit 1
  external_private_file "$plan" && external_private_file "$plan.ready" || exit 1
  [ "$(installer_plan_value release)" = "$INSTALLER_RELEASE_ID" ] || exit 1
  profile=$(installer_plan_value profile) || exit 1
  case "$profile" in */*) ;; *) exit 1 ;; esac
  case "$profile" in *[!A-Za-z0-9_./-]*|*..*|/*|*/|*//* ) exit 1 ;; esac
  case "${INSTALLER_ARCH_CLASS:-}" in amd64) ;; *) exit 1 ;; esac
  state=$(installer_runtime_state_dir) || exit 1
  layout=$state/deployment-layout.tsv
  deployment_volume_plan_validate "$layout" || exit 1
  layout_digest=$(deployment_digest "$layout") || exit 1
  user=$(deployment_personal_account) || exit 1
  digest=$(printf 'deployment-personal-profile-v1\n%s\n%s\n%s\n%s\n' "$profile" "$INSTALLER_ARCH_CLASS" "$layout_digest" "$user" | source_sha256) || exit 1
  digest=${digest%% *}
  external_digest_valid "$digest" || exit 1
  printf '%s\n' "$digest"
)

# Discover old images only through their original exact identity. Never scan
# unrelated private images or infer an old image's owner from a directory name.
deployment_personal_legacy_key() (
  compatibility=$(deployment_compatibility_key "${1:-$INSTALLER_SUITE}") || exit 1
  state=$(installer_runtime_state_dir) || exit 1
  layout=$state/deployment-layout.tsv
  deployment_volume_plan_validate "$layout" || exit 1
  layout_digest=$(deployment_digest "$layout") || exit 1
  user=$(deployment_personal_account) || exit 1
  cpu=$(deployment_personal_cpu_key /proc/cpuinfo) || exit 1
  digest=$(printf 'deployment-personal-v2\n%s\n%s\n%s\n%s\n' "$compatibility" "$layout_digest" "$user" "$cpu" | source_sha256) || exit 1
  digest=${digest%% *}
  external_digest_valid "$digest" || exit 1
  printf '%s\n' "$digest"
)

deployment_personal_keys() (
  primary=$(deployment_personal_key) || exit 1
  printf '%s\n' "$primary"
  for suite in "$INSTALLER_SUITE" forky trixie; do
    case " ${seen_suites:-} " in *" $suite "*) continue ;; esac
    seen_suites="${seen_suites:-} $suite"
    legacy=$(deployment_personal_legacy_key "$suite") || continue
    [ "$legacy" = "$primary" ] || printf '%s\n' "$legacy"
  done
)

# Use the existing deployment-specific supervisor for large private streams.
# Do not expand the timeout allowed for ordinary installer commands.
deployment_personal_command() (
  limit=$1; shift
  case "$limit" in 1800|3600) ;; *) exit 76 ;; esac
  if installer_run_bounded_deployment "$limit" "$@"; then exit 0; else status=$?; fi
  deployment_stage_status "$status"
)

deployment_personal_stream_digest() (
  external_private_file "$1" || exit 1
  sum=$(deployment_personal_command 3600 sha256sum "$1") || exit "$?"
  digest=${sum%% *}
  external_digest_valid "$digest" || exit 1
  printf '%s\n' "$digest"
)

# A private generation links the entire configured package database and
# exact payload/ownership manifest through the final inventory digest.
# Fixed record fields contain no archive-selected filesystem paths.
deployment_personal_record() (
  directory=$1; key=$2; generation=$3; validation=${4:-metadata}
  case "$validation" in metadata|full) ;; *) exit 1 ;; esac
  external_digest_valid "$key" && external_digest_valid "$generation" &&
    external_private_directory "$directory" || exit 1
  root=$(external_cache_mount_root) || exit 1
  [ "$directory" = "$root/deployment-personal/$key/$generation" ] || exit 1
  external_private_directory "$root/deployment-personal" &&
    external_private_directory "$root/deployment-personal/$key" || exit 1
  record=$directory/record.tsv
  external_private_file "$record" &&
    [ "$(external_regular_size "$record")" -le 1024 ] &&
    [ "$(deployment_digest "$record")" = "$generation" ] || exit 1
  state=$(installer_runtime_state_dir) || exit 1
  layout=$(deployment_digest "$state/deployment-layout.tsv") || exit 1
  format=$(head -n 1 "$record") || exit 1
  legacy_compat=
  record_suite=$INSTALLER_SUITE
  case "$format" in
    deployment-personal-v6)
      [ "$key" = "$(deployment_personal_key)" ] || exit 1 ;;
    deployment-personal-v[12345])
      # Discover a pre-v6 record only by recomputing its original identity.
      # Never scan or trust an unrelated private image directory.
      for suite in "$INSTALLER_SUITE" forky trixie; do
        if [ "$key" = "$(deployment_personal_legacy_key "$suite")" ]; then
          legacy_compat=$(deployment_compatibility_key "$suite") || exit 1
          record_suite=$suite
          break
        fi
      done
      [ -n "$legacy_compat" ] || exit 1 ;;
    *) exit 1 ;;
  esac
  fields=$(LC_ALL=C awk -F '\t' -v key="$key" -v compat="$legacy_compat" -v layout="$layout" -v suite="$record_suite" '
    NR==1 && $0~/^deployment-personal-v[123456]$/ {format=$0; next}
    NR==2 && NF==2 && $1=="key" && $2==key {next}
    NR==3 && NF==2 && $1=="compatibility" && $2~/^[a-f0-9]+$/ && length($2)==64 &&
      (format=="deployment-personal-v6" || $2==compat) {historical=$2; next}
    NR==4 && NF==2 && $1=="layout" && $2==layout {next}
    NR==5 && NF==2 && $1=="inventory" && $2~/^[a-f0-9]+$/ && length($2)==64 {inventory=$2; next}
    NR==6 && NF==3 && $1=="stream" && $2~/^[1-9][0-9]*$/ && length($2)<=15 &&
      $3~/^[a-f0-9]+$/ && length($3)==64 {bytes=$2; digest=$3; next}
    NR==7 && format=="deployment-personal-v6" && NF==2 && $1=="suite" &&
      $2~/^[a-z][a-z0-9-]*$/ && length($2)<=64 {suite=$2; next}
    {bad=1}
    END {
      if(bad || NR!=(format=="deployment-personal-v6"?7:6) ||
         !historical || !inventory || !bytes || !digest || !suite) exit 2
      print inventory " " bytes " " digest " " historical " " suite
    }
  ' "$record") || exit 1
  IFS=' ' read -r inventory bytes digest compatibility captured_suite extra <<EOF || exit 1
$fields
EOF
  [ -z "$extra" ] || exit 1
  external_private_directory "$root/deployments" &&
    external_private_directory "$root/deployments/$compatibility" &&
    deployment_inventory_validate "$root/deployments/$compatibility/$inventory" "$compatibility" "$inventory" || exit 1
  for member in "$directory"/* "$directory"/.[!.]* "$directory"/..?*; do
    [ -e "$member" ] || [ -L "$member" ] || continue
    case "$member" in "$directory/record.tsv"|"$directory/image.btrfs") ;; *) exit 1 ;; esac
    external_private_file "$member" || exit 1
  done
  stream=$directory/image.btrfs
  external_private_file "$stream" &&
    [ "$(external_regular_size "$stream")" = "$bytes" ] || exit 1
  if [ "$validation" = full ]; then
    actual=$(deployment_personal_stream_digest "$stream") || exit "$?"
    [ "$actual" = "$digest" ] || exit 1
  fi
  printf '%s\n' "$fields"
)

deployment_personal_pointer() (
  root=$1; key=$2; pointer=$3
  case "$pointer" in latest|previous) ;; *) exit 1 ;; esac
  [ "$(external_cache_mount_root)" = "$root" ] &&
    external_digest_valid "$key" &&
    external_private_directory "$root/deployment-personal" &&
    external_private_directory "$root/deployment-personal/$key" || exit 1
  path=$root/deployment-personal/$key/$pointer
  external_private_file "$path" &&
    [ "$(external_regular_size "$path")" -eq 65 ] || exit 1
  generation=$(cat "$path") || exit 1
  external_digest_valid "$generation" || exit 1
  deployment_personal_record "$root/deployment-personal/$key/$generation" "$key" "$generation" >/dev/null || exit 1
  printf '%s\n' "$generation"
)

# Only the persistent mounted target filesystems belong to the backup.
# The final normalization hook already closed the separate signing store
# and removed volatile backing content. Do not copy host binds, ESP, raw
# devices, runtime mounts, or stale disk identity files.
deployment_personal_exclusions() (
  for path in "$DIR_DEV" "$DIR_PROC" "$DIR_SYS" "$DIR_RUN" "$DIR_TMP" "$DIR_VAR_TMP" \
    "$DIR_BOOT_EFI" "$DIR_VAR_LIB_SHSIGNED" "$DIR_VAR_LOG" "$DIR_INSTALLER_TARGET_STAGE" \
    "$DIR_VAR_LIB_INSTALLER_STATE/installer.log" "$DIR_VAR_LIB_INSTALLER_STATE/syslog" "$DIR_VAR_LIB_INSTALLER_STATE/first-failure" \
    "$DIR_INSTALLER_TARGET_DEFAULTS" "$DIR_CRYPTO_STATE" "/.installer-personal-owned.tsv" "/.installer-personal-ownership.json" "/.installer-personal-subvolumes.json" "/.installer-personal-package-state.json" \
    "$DIR_ETC/fstab" "$DIR_ETC/fstab.orig" "$DIR_ETC/fstab.layout-cache" "$DIR_ETC/crypttab" \
    "$DIR_ETC/machine-id" "$DIR_VAR_LIB/dbus/machine-id" "$DIR_VAR_LIB/systemd/random-seed"; do
    case "$path" in /*) ;; *) exit 1 ;; esac
    case "$path" in /|*/|*//*|*/../*|*/..|*/./*|*/.|*[!A-Za-z0-9_./+@-]*) exit 1 ;; esac
    printf '%s\n' "$path"
  done
)

# Filter only the current authenticated storage layout, then reuse the
# existing native mount source/UUID/subvolume verification. Unknown local
# persistent mounts are a miss, never an invitation to archive host data.
deployment_personal_mounts() (
  work=$1
  fstab=$TARGET_ROOT$DIR_ETC/fstab
  [ -f "$fstab" ] && [ ! -L "$fstab" ] &&
    installer_apt_safe_path "$fstab" || exit 1
  deployment_personal_exclusions >"$work/exclude" || exit 1
  # Runtime tmpfs mounts must never be copied, even where their st_dev
  # happens to coincide with another declared filesystem.
  LC_ALL=C awk -v t="$TARGET_ROOT" '$3=="tmpfs" && index($2,t "/")==1 {print substr($2,length(t)+1)}' \
    /proc/mounts >>"$work/exclude" || exit 1
  LC_ALL=C awk '$1=="tmpfs" && $3=="tmpfs" && $2~/^\// {print $2}' "$fstab" >>"$work/exclude" || exit 1
  LC_ALL=C sort -u -o "$work/exclude" "$work/exclude" || exit 1
  LC_ALL=C awk '
    FILENAME==ARGV[1] {excluded[$0]=1; next}
    function omit(p, x) {for(x in excluded) if(p==x || index(p,x "/")==1) return 1; return 0}
    $0!~/^[[:space:]]*#/ && $3~/^(btrfs|xfs|ext4|f2fs)$/ && !omit($2) {print}
  ' "$work/exclude" "$fstab" >"$work/fstab" || exit 1
  LC_ALL=C awk -v target="$TARGET_ROOT" '
    FILENAME==ARGV[1] {excluded[$0]=1; next}
    function omit(p, x) {for(x in excluded) if(p==x || index(p,x "/")==1) return 1; return 0}
    $2==target || index($2,target "/")==1 {
      p=substr($2,length(target)+1); if(p=="") p="/"
      if(omit(p)) next
      if($3~/^(btrfs|xfs|ext4|f2fs)$/) print
      else if($3!="tmpfs") bad=1
    }
    END {exit bad}
  ' "$work/exclude" /proc/mounts >"$work/mounts" || exit 1
  # Separate inactive Btrfs fstab records from live mounts. Only an
  # authenticated native device may supply an additional root. Unlisted
  # live Btrfs mounts retain their transient (non-fstab) ownership.
  mv "$work/fstab" "$work/listed-fstab" || exit 1
  : >"$work/inactive-fstab" && : >"$work/unlisted-mounts" || exit 1
  LC_ALL=C awk -v t="$TARGET_ROOT" -v inactive="$work/inactive-fstab" '
    FILENAME==ARGV[1] {live[$2]=1; next}
    NF!=6 || $2!~/^\/[A-Za-z0-9_.\/+@-]*$/ || seen[$2]++ {bad=1; next}
    {
      p=($2=="/"?t:t $2)
      if(p in live) print
      else if($3=="btrfs" && $2!="/") print >inactive
      else bad=1
    }
    END {exit bad}
  ' "$work/mounts" "$work/listed-fstab" >"$work/fstab" || exit 1
  LC_ALL=C awk -v t="$TARGET_ROOT" -v unlisted="$work/unlisted-mounts" '
    FILENAME==ARGV[1] {listed[($2=="/"?t:t $2)]=1; next}
    !($2 in listed) {
      p=substr($2,length(t)+1)
      if($3!="btrfs" || p!~/^\/[A-Za-z0-9_.\/+@-]+$/ || seen[p]++) {bad=1; next}
      count=split($4,opts,","); options=""; id=""
      for(i=1;i<=count;i++) {
        if(opts[i]~/^subvol=/) continue
        if(opts[i]~/^subvolid=/) {if(id!="") bad=1; id=substr(opts[i],10)}
        options=options (options==""?"":",") opts[i]
      }
      if(id!~/^[0-9]+$/) {bad=1; next}
      print $1,p,"btrfs",options,0,0
      print p >unlisted
    }
    END {exit bad}
  ' "$work/listed-fstab" "$work/mounts" >>"$work/fstab" || exit 1
  deployment_base_mount_sources "$work/fstab" "$work/mounts" "$TARGET_ROOT" personal || exit 1
  native=$TARGET_ROOT$DIR_ETC/fstab.layout-cache
  [ -f "$native" ] && [ ! -L "$native" ] && installer_apt_safe_path "$native" || exit 1
  LC_ALL=C awk '
    FILENAME==ARGV[1] {excluded[$0]=1; next}
    function omit(p, x) {for(x in excluded) if(p==x || index(p,x "/")==1) return 1; return 0}
    $0!~/^[[:space:]]*#/ && $3~/^(btrfs|xfs|ext4|f2fs)$/ && !omit($2) {print}
  ' "$work/exclude" "$native" >"$work/native-fstab" || exit 1
  LC_ALL=C awk -v t="$TARGET_ROOT" '
    FILENAME==ARGV[1] {wanted[($2=="/"?t:t $2)]=1; next}
    $2 in wanted {print}
  ' "$work/native-fstab" "$work/mounts" >"$work/native-mounts" || exit 1
  deployment_base_mount_sources "$work/native-fstab" "$work/native-mounts" "$TARGET_ROOT" || exit 1
  : >"$work/native-devices" && : >"$work/inactive-mounts" || exit 1
  if [ -s "$work/inactive-fstab" ]; then
    while read -r source logical fs options dump pass extra; do
      [ "$fs" = btrfs ] || continue
      device=$(deployment_personal_anchor_device "$logical") || exit 1
      uuid=$(blkid -s UUID -o value "$device") || exit 1
      external_uuid_valid "$uuid" || exit 1
      printf '%s\t%s\t%s\n' "$logical" "$device" "$uuid" >>"$work/native-devices" || exit 1
    done <"$work/native-fstab"
    while read -r source logical fs options dump pass extra; do
      case "$source" in
        UUID=*)
          anchor=$(LC_ALL=C awk -F '\t' -v uuid="${source#UUID=}" '$3==uuid {print $1; exit}' "$work/native-devices") || exit 1 ;;
        /dev/*)
          device=$(readlink -f "$source") || exit 1
          [ -b "$device" ] || exit 1
          anchor=$(LC_ALL=C awk -F '\t' -v dev="$device" '$2==dev {print $1; exit}' "$work/native-devices") || exit 1 ;;
        *) exit 1 ;;
      esac
      [ -n "$anchor" ] && [ -z "$extra" ] || exit 1
      printf '%s\t%s\t%s\n' "$logical" "$anchor" "$options" >>"$work/inactive-mounts" || exit 1
    done <"$work/inactive-fstab"
  fi
  LC_ALL=C awk -v t="$TARGET_ROOT" '
    FILENAME==ARGV[1] {wanted[$2]=1; next}
    $5==t || index($5,t "/")==1 {
      p=substr($5,length(t)+1); if(p=="") p="/"
      if(!(p in wanted)) next
      for(i=7;i<=NF;i++) if($i=="-") {
        if($(i+1)=="btrfs") print p "\t" $4
        break
      }
    }
  ' "$work/fstab" /proc/self/mountinfo >"$work/mount-roots" || exit 1
  LC_ALL=C awk '
    $2~/^\/[A-Za-z0-9_./+@-]*$/ && $2!~/\/\/|(^|\/)[.][.]?(\/|$)/ && !seen[$2]++ {print $2; if($2=="/") root++; next}
    {bad=1}
    END {exit !(root==1 && !bad)}
  ' "$work/fstab" >"$work/paths" || exit 1
  LC_ALL=C sort -o "$work/paths" "$work/paths" || exit 1
  [ "$(grep -c '^/$' "$work/paths")" -eq 1 ]
)

# Match actual package state, not just package requests. Package-managed
# files, maintainer-script output, debconf and application configuration
# are kept together. Nothing here reconstructs/fabricates dpkg status.
deployment_personal_verify_packages() (
  base=$1; inventory=$2
  deployment_packages_validate "$inventory/packages.tsv" || exit 1
  state=$(installer_runtime_state_dir) || exit 1
  work=$(mktemp -d "$state/.personal-packages.XXXXXX") || exit 1
  trap 'rm -f "$work/audit" "$work/raw" "$work/packages"; rmdir "$work" || exit 76' 0
  LC_ALL=C deployment_stage_command 120 chroot "$base" /usr/bin/dpkg --audit >"$work/audit" || exit "$?"
  [ ! -s "$work/audit" ] || exit 1
  LC_ALL=C deployment_stage_command 120 chroot "$base" /usr/bin/dpkg-query \
    -W -f='${db:Status-Status}\t${Package}\t${Version}\t${Architecture}\n' >"$work/raw" || exit "$?"
  [ "$(external_regular_size "$work/raw")" -le 8388608 ] || exit 1
  LC_ALL=C awk -F '\t' 'NF!=4 {bad=1; next} $1=="installed" {print $2 "\t" $3 "\t" $4} END {exit bad}' \
    "$work/raw" >"$work/packages" || exit 1
  LC_ALL=C sort -o "$work/packages" "$work/packages" || exit 1
  deployment_packages_validate "$work/packages" &&
    cmp -s "$work/packages" "$inventory/packages.tsv"
)

# Retire only old installer-owned paths whose original source disappeared
# and whose installed bytes are still exactly those in the captured ledger.
# This happens inside a disposable received tree, not the live target.
deployment_personal_retire_owned() (
  base=$1; inventory=$2
  ledger=$base/.installer-personal-owned.tsv
  external_private_file "$ledger" && [ "$(external_regular_size "$ledger")" -le 8388608 ] || exit 1
  previous=$inventory/payload.manifest
  current=${INSTALLER_RUNTIME_DIR:-/tmp/install-runtime}/bootstrap/payload.manifest
  ownership=$inventory/ownership.tsv
  deployment_payload_delta "$previous" "$current" >/dev/null &&
    deployment_public_ownership_validate "$ownership" "$previous" || exit 1
  state=$(installer_runtime_state_dir) || exit 1
  work=$(mktemp "$state/.personal-retired.XXXXXX") || exit 1
  trap 'rm -f "$work"' 0
  LC_ALL=C awk -F '\t' '
    FILENAME==ARGV[1] {if(FNR>1) current[$3]=1; next}
    FILENAME==ARGV[2] {source[$1]=$2; mode[$1]=$5; sub(/^0/,"",mode[$1]); next}
    NF!=3 || !($1 in source) || seen[$1]++ || $2!=mode[$1] ||
      $3!~/^[a-f0-9]+$/ || length($3)!=64 {bad=1; next}
    !(source[$1] in current) {print}
    END {if(bad) exit 2}
  ' "$current" "$ownership" "$ledger" >"$work" || exit 1
  retired=0
  while IFS="$(printf '\t')" read -r target mode digest; do
    path=$base$target
    [ -f "$path" ] && [ ! -L "$path" ] &&
      [ "$(readlink -f "$path")" = "$path" ] &&
      [ "$(installer_metadata_value "$path" uid_gid_mode_links)" = "0:0:$mode:1" ] || continue
    actual=$(sha256sum "$path") || exit 1
    [ "${actual%% *}" = "$digest" ] || continue
    # Package-managed paths must remain under dpkg ownership.
    if chroot "$base" /usr/bin/dpkg-query -S "$target" >/dev/null 2>&1; then continue; else
      [ "$?" -eq 1 ] || exit 1
    fi
    rm -f "$path" || exit 1
    retired=$((retired+1))
    # A retired Perl namespace may contain now-empty managed directories.
    # Never recursively delete a directory or remove the namespace root.
    parent=${path%/*}
    case "$parent" in "$base$DIR_PERL5_SITE_PERL"/*)
      while [ "$parent" != "$base$DIR_PERL5_SITE_PERL" ]; do
        [ ! -L "$parent" ] && rmdir "$parent" 2>/dev/null || break
        parent=${parent%/*}
      done ;;
    esac
  done <"$work"
  rm -f "$ledger" || exit 1
  installer_info "personal checkpoint retired installer assets=$retired" || :
)

# Verify the account identity on both sides of the activation boundary.
# Only non-secret UID/GID/HOME data leaves this function.
deployment_personal_account_identity() (
  base=$1
  user=$(deployment_personal_account) || exit 1
  [ -d "$base/etc" ] && [ "$(readlink -f "$base/etc")" = "$base/etc" ] &&
    [ -f "$base/etc/passwd" ] && [ ! -L "$base/etc/passwd" ] || exit 1
  LC_ALL=C awk -F ':' -v user="$user" -v home="$DIR_HOME/$user" '
    $1==user {
      n++
      if(NF!=7 || $3!~/^[1-9][0-9]*$/ || length($3)>10 || $3+0>=4294967295 ||
        $3==65534 || $4!~/^[1-9][0-9]*$/ || length($4)>10 || $4+0>=4294967295 ||
        $4==65534 || $6!=home) bad=1
      else identity=$1 ":" $3 ":" $4 ":" $6
    }
    END {if(n!=1 || bad) exit 2; print identity}
  ' "$base/etc/passwd"
)

deployment_personal_prepare_tree() (
  base=$1; inventory=$2; format=$3; work=$4; exact=${5:-false}
  case "$exact" in true|false) ;; *) exit 76 ;; esac
  deployment_base_stage_unmounted "$base" || exit 1
  deployment_personal_account_identity "$base" >/dev/null || exit 1
  deployment_personal_verify_packages "$base" "$inventory" || exit "$?"
  if { [ "$format" = deployment-personal-v4 ] || [ "$format" = deployment-personal-v5 ] || [ "$format" = deployment-personal-v6 ]; }; then
    member=$base/.installer-personal-ownership.json
    external_private_file "$member" &&
      [ "$(external_regular_size "$member")" -le 8388608 ] || exit 1
    [ ! -e "$base/.installer-personal-owned.tsv" ] &&
      [ ! -L "$base/.installer-personal-owned.tsv" ] || exit 1
    current=${INSTALLER_RUNTIME_DIR:-/tmp/install-runtime}/bootstrap/payload.manifest
    deployment_payload_delta "$inventory/payload.manifest" "$current" >/dev/null || exit 1
    cp "$member" "$work/ownership" && rm -f "$member" || exit 1
    if [ "$exact" != true ]; then
      deployment_personal_metadata_command "$base" ownership-early "$work/ownership" \
        "$inventory/payload.manifest" "$current" || exit "$?"
    fi
  else
    [ ! -e "$base/.installer-personal-ownership.json" ] &&
      [ ! -L "$base/.installer-personal-ownership.json" ] || exit 1
    if [ "$exact" = true ]; then
      member=$base/.installer-personal-owned.tsv
      external_private_file "$member" || exit 1
      rm -f "$member" || exit 1
    else
      deployment_personal_retire_owned "$base" "$inventory" || exit 1
    fi
  fi
  deployment_personal_reset_crypto_state "$base" || exit 1
  # Fresh partitioning remains authoritative; never restore old storage
  # identities or ESP. Preserve account/service credentials unrelated to disk enrollment.
  for leaf in etc/fstab etc/fstab.orig etc/fstab.layout-cache etc/crypttab \
    etc/machine-id etc/hostname etc/hosts etc/resolv.conf var/lib/dbus/machine-id var/lib/systemd/random-seed; do
    path=$base/$leaf
    [ -e "$path" ] || [ -L "$path" ] || continue
    [ "$(readlink -f "${path%/*}")" = "${path%/*}" ] &&
      { [ -f "$path" ] || [ -L "$path" ]; } || exit 1
    rm -f "$path" || exit 1
  done
  # Do not import another installation's failure state or raw diagnostics.
  for leaf in installer.log syslog first-failure; do
    path=$base$DIR_VAR_LIB_INSTALLER_STATE/$leaf
    [ -e "$path" ] || [ -L "$path" ] || continue
    [ "$(readlink -f "${path%/*}")" = "${path%/*}" ] &&
      { [ -f "$path" ] || [ -L "$path" ]; } || exit 1
    rm -f -- "$path" || exit 1
  done
  (umask 022; : >"$base/etc/machine-id") || exit 1
  for leaf in "$DIR_VAR_LOG" "$DIR_VAR_CACHE"; do
    path=$base$leaf
    if [ -e "$path" ] || [ -L "$path" ]; then
      [ -d "$path" ] && [ "$(readlink -f "$path")" = "$path" ] || exit 1
    else
      # The restore namespace's private umask must not turn public system
      # directories into inaccessible 0700 directories on the new target.
      install -d -m 0755 "$path" || exit 1
    fi
  done
  deployment_personal_prepare_mountpoints "$base" || exit 1
  # Do not let an old installation workspace or internal restore sentinel
  # enter a new installer lifecycle.
  for path in "$base/.installer-target" "$base/.installer-native-top" "$base$DIR_INSTALLER_TARGET_STAGE" "$base$DIR_INSTALLER_TARGET_DEFAULTS"; do
    [ ! -e "$path" ] && [ ! -L "$path" ] || exit 1
  done
)

# The previous install may have captured the pre-first-boot TPM transaction.
# Its sealed key and device UUIDs cannot authorize the newly formatted disk.
# New captures omit this entire installer-owned state directory. Older images
# are normalized only within the verified, disposable received tree.
deployment_personal_reset_crypto_state() (
  base=$1
  case "$DIR_CRYPTO_STATE" in /var/lib/tpm2-enrollment) ;; *) exit 1 ;; esac
  path=$base$DIR_CRYPTO_STATE
  [ -e "$path" ] || [ -L "$path" ] || exit 0
  [ -d "$path" ] && [ "$(readlink -f "$path")" = "$path" ] &&
    [ "$(installer_metadata_value "$path" uid_gid_mode)" = "0:0:700" ] || exit 1
  # Validate the entire known state namespace before removing anything.
  # Unexpected children, links or non-regular files are a clean restore miss.
  for entry in "$path"/* "$path"/.[!.]* "$path"/..?*; do
    [ -e "$entry" ] || [ -L "$entry" ] || continue
    case "${entry##*/}" in
      config.env|install-passphrase.cred|install-passphrase.cred.candidate|\
      bootstrap-transaction.json|tpm2-enroll.pending|tpm2-enroll.complete|\
      mutation.json|device-session.json|boot-artifacts-cleaned|enrollment.lock|\
      enrollment.json|.enrollment-*) ;;
      *) exit 1 ;;
    esac
    [ -f "$entry" ] && [ ! -L "$entry" ] || exit 1
    case "$(installer_metadata_value "$entry" uid_gid_mode_links)" in
      0:0:400:1|0:0:600:1|0:0:644:1) ;;
      *) exit 1 ;;
    esac
  done
  for entry in "$path"/* "$path"/.[!.]* "$path"/..?*; do
    [ -e "$entry" ] || continue
    rm -f "$entry" || exit 1
  done
  rmdir "$path"
)

# Restore never publishes an entry over the fresh ESP or signing mount.
# GNU cp -R --preserve would otherwise try to chmod/chown the mounted
# filesystem even when the checkpoint contains only an empty directory.
deployment_personal_prepare_mountpoints() (
  base=$1
  for leaf in "$DIR_BOOT_EFI" "$DIR_VAR_LIB_SHSIGNED"; do
    path=$base$leaf
    [ -e "$path" ] || [ -L "$path" ] || continue
    [ -d "$path" ] && [ "$(readlink -f "$path")" = "$path" ] || exit 1
    # rmdir proves emptiness in one operation; never recurse into old
    # credential state or disk data. Current partman/boot owns these roots.
    rmdir "$path" || exit 1
  done
  for leaf in "$DIR_DEV" "$DIR_PROC" "$DIR_SYS" "$DIR_RUN" "$DIR_TMP" "$DIR_VAR_TMP"; do
    path=$base$leaf
    if [ -e "$path" ] || [ -L "$path" ]; then
      [ -d "$path" ] && [ "$(readlink -f "$path")" = "$path" ] || exit 1
      contents=$(find "$path" -mindepth 1 -maxdepth 1 -print) || exit 1
      [ -z "$contents" ] || exit 1
    else
      install -d -m 0755 "$path" || exit 1
    fi
    case "$leaf" in "$DIR_TMP"|"$DIR_VAR_TMP") mode=1777 ;; *) mode=0755 ;; esac
    chmod "$mode" "$path" || exit 1
  done
)

# A metadata-valid latest record may still contain corrupt stream bytes.
# Never displace the last usable fallback with such a record. If the current
# install restored a generation, its full receive and activation already
# verified it; otherwise validate the old stream before advancing pointers.
deployment_personal_rotation_candidate() (
  root=$1; key=$2; generation=$3
  latest=$(deployment_personal_pointer "$root" "$key" latest) || latest=
  [ "$latest" != "$generation" ] || exit 1
  state=$(installer_runtime_state_dir) || exit 1
  if external_private_file "$state/deployment-personal.restored" &&
      [ "$(external_regular_size "$state/deployment-personal.restored")" -le 400 ] &&
      IFS=' ' read -r release restored_key restored_generation inventory extra <"$state/deployment-personal.restored" &&
      [ "$release" = "$INSTALLER_RELEASE_ID" ] && [ "$restored_key" = "$key" ] &&
      [ -z "$extra" ] && [ "$restored_generation" != "$generation" ] &&
      external_digest_valid "$restored_generation" &&
      deployment_personal_reference "$root" "$(deployment_compatibility_key)" >/dev/null; then
    printf '%s\n' "$restored_generation"
    exit 0
  fi
  [ -n "$latest" ] || exit 1
  # If the previous pointer is already the same generation there is no
  # rotation to perform, and no reason to scan a large stream.
  previous=$(deployment_personal_pointer "$root" "$key" previous) || previous=
  [ "$latest" != "$previous" ] || exit 1
  if deployment_personal_record "$root/deployment-personal/$key/$latest" "$key" "$latest" full >/dev/null; then
    printf '%s\n' "$latest"
  else
    status=$?
    [ "$status" -ne 76 ] || exit 76
    exit 1
  fi
)

deployment_personal_publish() (
  root=$1; key=$2; work=$3
  generation=$(deployment_digest "$work/record.tsv") || exit 1
  index=$root/deployment-personal/$key
  destination=$index/$generation
  [ "$(external_cache_mount_root)" = "$root" ] || exit 76
  if [ -e "$destination" ] || [ -L "$destination" ]; then
    deployment_personal_record "$destination" "$key" "$generation" full >/dev/null || exit "$?"
  else
    sync && mv "$work" "$destination" && sync || exit 76
  fi
  deployment_personal_record "$destination" "$key" "$generation" >/dev/null || exit 76
  temp=$(mktemp "$index/.latest.XXXXXX") || exit 1
  trap '[ "$(external_cache_mount_root)" != "$root" ] || rm -f "$temp"' 0
  if old=$(deployment_personal_rotation_candidate "$root" "$key" "$generation"); then
    if [ -e "$index/previous" ] || [ -L "$index/previous" ]; then
      external_private_file "$index/previous" || exit 1
    fi
    if [ "$(deployment_personal_pointer "$root" "$key" previous || :)" != "$old" ]; then
      printf '%s\n' "$old" >"$temp" &&
        [ "$(external_cache_mount_root)" = "$root" ] &&
        sync && mv -f "$temp" "$index/previous" || exit 76
      temp=$(mktemp "$index/.latest.XXXXXX") || exit 1
    fi
  else
    status=$?
    [ "$status" -ne 76 ] || exit 76
  fi
  if [ -e "$index/latest" ] || [ -L "$index/latest" ]; then
    external_private_file "$index/latest" || exit 1
  fi
  printf '%s\n' "$generation" >"$temp" &&
    [ "$(external_cache_mount_root)" = "$root" ] &&
    sync && mv -f "$temp" "$index/latest" && sync || exit 76
  installer_info "personal configured system checkpoint published generation=$generation" || :
)

deployment_personal_send_stream() (
  budget=$1; work=$2
  # Hash during publication instead of rereading the entire external stream.
  # The bounded deployment supervisor owns every process. Check both upstream
  # exit receipts as well as SHA256; a short/failed tee cannot publish an image.
  # A minimal installer without tee keeps the original fully verified path.
  if command -v tee >/dev/null 2>&1; then
    sum=$(deployment_personal_command 3600 /bin/sh -c '
      set +e; umask 077
      budget=$1; work=$2
      (btrfs send --proto 1 "$work/image" </dev/null; rc=$?; printf "%s\n" "$rc" >"$work/send.status") |
        ( (ulimit -f "$budget" && tee "$work/image.btrfs"); rc=$?; printf "%s\n" "$rc" >"$work/tee.status") |
        sha256sum
      rc=$?
      [ "$rc" -eq 0 ] && [ "$(cat "$work/send.status")" = 0 ] &&
        [ "$(cat "$work/tee.status")" = 0 ] || exit 1
    ' sh "$budget" "$work") || exit "$?"
    digest=${sum%% *}
    external_digest_valid "$digest" || exit 1
    rm -f "$work/send.status" "$work/tee.status" || exit 1
  else
    (ulimit -f "$budget" && deployment_personal_command 3600 btrfs send --proto 1 -f "$work/image.btrfs" "$work/image" </dev/null) || exit "$?"
    chmod 0600 "$work/image.btrfs" || exit 1
    digest=$(deployment_personal_stream_digest "$work/image.btrfs") || exit "$?"
  fi
  chmod 0600 "$work/image.btrfs" || exit 1
  external_private_file "$work/image.btrfs" || exit 1
  bytes=$(external_regular_size "$work/image.btrfs") || exit 1
  [ "$bytes" -gt 0 ] || exit 1
  printf '%s|%s\n' "$digest" "$bytes"
)

deployment_personal_capture_namespace() (
  umask 077
  original_ns=$1
  current_ns=$(readlink /proc/self/ns/mnt) || exit 1
  [ -n "$original_ns" ] && [ -n "$current_ns" ] && [ "$current_ns" != "$original_ns" ] || exit 1
  deployment_stage_command 60 mount --make-rprivate / || exit "$?"
  deployment_personal_policy || exit 0
  installer_target_context_init || exit 1
  deployment_base_target_device >/dev/null || exit 1
  root=$(external_cache_mount_root) || exit 1
  key=$(deployment_personal_key) || exit 1
  compatibility=$(deployment_compatibility_key) || exit 1
  state=$(installer_runtime_state_dir) || exit 1
  layout=$(deployment_digest "$state/deployment-layout.tsv") || exit 1
  receipt=$state/deployment-inventory.complete
  external_private_file "$receipt" && [ "$(external_regular_size "$receipt")" -eq 130 ] || exit 1
  IFS=' ' read -r release inventory extra <"$receipt" || exit 1
  [ "$release" = "$INSTALLER_RELEASE_ID" ] && [ -z "$extra" ] &&
    external_digest_valid "$inventory" || exit 1
  inventory_dir=$root/deployments/$compatibility/$inventory
  deployment_inventory_validate "$inventory_dir" "$compatibility" "$inventory" &&
    deployment_personal_verify_packages "$TARGET_ROOT" "$inventory_dir" || exit "$?"
  parent=$(offline_private_child "$root" deployment-personal) || exit 1
  index=$(offline_private_child "$parent" "$key") || exit 1
  work=$(mktemp -d "$index/.candidate.XXXXXX") || exit 1
  target_work=; mounted=false
  cleanup_personal() {
    rc=$?
    trap - 0
    trap '' HUP INT TERM
    [ "$rc" -ne 76 ] || exit 76
    [ "$(external_cache_mount_root)" = "$root" ] || exit 76
    if [ "$mounted" = true ]; then
      deployment_stage_command 60 umount "$target_work/output" || exit 76
    fi
    if [ -n "$target_work" ]; then
      if [ -d "$target_work/.installer-native-top" ]; then
        deployment_personal_top_views_close "$target_work" || exit 76
      fi
      deployment_base_stage_unmounted "$target_work" || exit 76
      rm -f "$target_work/helper.py" "$target_work/exclude" "$target_work/fstab" "$target_work/mounts" "$target_work/paths" "$target_work/ownership.tsv" "$target_work/payload.manifest" "$target_work/late-requests" "$target_work/native-fstab" "$target_work/native-mounts" "$target_work/mount-roots" \
        "$target_work/listed-fstab" "$target_work/inactive-fstab" "$target_work/unlisted-mounts" \
        "$target_work/native-devices" "$target_work/inactive-mounts" || exit 76
      if [ -e "$target_work/output" ] || [ -L "$target_work/output" ]; then
        [ ! -L "$target_work/output" ] && rmdir "$target_work/output" || exit 76
      fi
      rmdir "$target_work" || exit 76
    fi
    if [ -d "$work" ]; then
      for leaf in tree image; do
        if [ -e "$work/$leaf" ] || [ -L "$work/$leaf" ]; then
          deployment_base_stage_unmounted "$work/$leaf" &&
            deployment_stage_command 120 btrfs subvolume delete "$work/$leaf" >/dev/null || exit 76
        fi
      done
      rm -f "$work/record.tsv" "$work/image.btrfs" "$work/send.status" "$work/tee.status" && rmdir "$work" || exit 76
    fi
    exit "$rc"
  }
  trap cleanup_personal 0
  trap 'exit 76' HUP INT TERM
  [ -d "$TARGET_ROOT$DIR_VAR_TMP" ] &&
    installer_apt_safe_path "$TARGET_ROOT$DIR_VAR_TMP" || exit 1
  target_work=$(mktemp -d "$TARGET_ROOT$DIR_VAR_TMP/.personal-checkpoint.XXXXXX") || exit 1
  mkdir -m 0700 "$target_work/output" || exit 1
  deployment_personal_mounts "$target_work" || exit 1
  deployment_personal_top_views_open "$target_work" ro || exit "$?"
  installer_target_ownership_snapshot >"$target_work/ownership.tsv" || exit 1
  cp "$inventory_dir/payload.manifest" "$target_work/payload.manifest" || exit 1
  if [ -e "$state/deployment-late-requests.complete" ] || [ -L "$state/deployment-late-requests.complete" ]; then
    deployment_late_requests_validate "$state/deployment-late-requests.complete" &&
      cp "$state/deployment-late-requests.complete" "$target_work/late-requests" || exit 1
  else
    : >"$target_work/late-requests" && chmod 0600 "$target_work/late-requests" || exit 1
  fi
  seed=$(installer_seed_base "") || exit 1
  source_fetch "$seed" "$(installer_repo_file_value scripts/common/deployment-personal.py)" "$target_work/helper.py" 0600 || exit 1
  # Check admission before allocating the private tree. The stream budget
  # is re-evaluated after staging and enforced with a file-size limit.
  external_cache_space_allows "$root" 1073741824 || exit 1
  deployment_stage_command 120 btrfs subvolume create "$work/tree" >/dev/null || exit "$?"
  if deployment_stage_command 60 mount --bind "$work/tree" "$target_work/output"; then
    mounted=true
  else
    status=$?
    deployment_base_stage_unmounted "$target_work/output" || exit 76
    exit "$status"
  fi
  deployment_stage_command 60 mount -o remount,bind,rw,nodev,nosuid,noexec "$target_work/output" || exit "$?"
  relative=${target_work#"$TARGET_ROOT"}
  deployment_personal_command 3600 chroot "$TARGET_ROOT" "$DIR_USR_BIN/env" -i \
    PATH="$DIR_USR_BIN:$DIR_BIN" HOME="$relative" LC_ALL=C \
    "$DIR_USR_BIN/python3" -I -B "$relative/helper.py" "$relative" </dev/null || exit "$?"
  deployment_stage_command 60 umount "$target_work/output" || exit 76
  mounted=false
  deployment_personal_top_views_close "$target_work" || exit 76
  deployment_base_stage_unmounted "$work/tree" || exit 76
  deployment_stage_command 120 btrfs subvolume snapshot -r "$work/tree" "$work/image" >/dev/null || exit "$?"
  deployment_stage_command 120 btrfs subvolume delete "$work/tree" >/dev/null || exit 76
  budget=$(deployment_stream_budget "$root") || exit 1
  stream=$(deployment_personal_send_stream "$budget" "$work") || exit "$?"
  digest=${stream%%|*}; bytes=${stream#*|}
  external_digest_valid "$digest" || exit 1
  deployment_stage_command 120 btrfs subvolume delete "$work/image" >/dev/null || exit 76
  printf 'deployment-personal-v6\nkey\t%s\ncompatibility\t%s\nlayout\t%s\ninventory\t%s\nstream\t%s\t%s\nsuite\t%s\n' \
    "$key" "$compatibility" "$layout" "$inventory" "$bytes" "$digest" "$INSTALLER_SUITE" >"$work/record.tsv" || exit 1
  deployment_personal_publish "$root" "$key" "$work" || exit "$?"
)

installer_deployment_personal_finish() (
  helper=$1
  deployment_personal_ensure_authorization ||
    installer_warn 'could not initialize optional personal snapshot authorization marker' || :
  if ! deployment_personal_policy diagnose; then
    exit 0
  fi
  installer_info "personal checkpoint capture: configured target and exact package state" || :
  [ -f "$helper" ] && [ ! -L "$helper" ] || exit 1
  original_ns=$(readlink /proc/self/ns/mnt) || exit 1
  installer_target_context_init || exit 1
  if deployment_personal_namespace_bundle_publish &&
      deployment_personal_namespace_bundle_stage &&
      deployment_personal_namespace_probe cached "$original_ns"; then
    :
  else
    installer_warn "early cached namespace bundle unavailable; continuing snapshot capture with active mount-namespace provider" || :
  fi
  provider=$(deployment_personal_namespace_provider finish) || {
    status=$?
    installer_warn "personal checkpoint capture unavailable: no verified mount-namespace provider" || :
    exit "$status"
  }
  deployment_stage_namespace_command deployment_personal_namespace_exec "$provider" -m /bin/sh -eu "$helper" "$INSTALLER_SUITE" personal-finish "$original_ns"
)

# For the live restore the exact generation is retained in installer-only
# state, so a mutable 'latest' pointer cannot select a different inventory.
deployment_personal_reference() (
  root=$1; compatibility=$2
  state=$(installer_runtime_state_dir) || exit 1
  receipt=$state/deployment-personal.restored
  external_private_file "$receipt" &&
    [ "$(external_regular_size "$receipt")" -le 400 ] &&
    external_private_file "$state/deployment-base.complete" &&
    [ "$(cat "$state/deployment-base.complete")" = "$INSTALLER_RELEASE_ID" ] &&
    [ ! -e "$state/deployment-base.running" ] && [ ! -L "$state/deployment-base.running" ] || exit 1
  IFS=' ' read -r release key generation inventory extra <"$receipt" || exit 1
  [ "$release" = "$INSTALLER_RELEASE_ID" ] && [ -z "$extra" ] &&
    [ "$(deployment_compatibility_key)" = "$compatibility" ] || exit 1
  for digest in "$key" "$generation" "$inventory"; do external_digest_valid "$digest" || exit 1; done
  # The record validates the profile/legacy key, layout, and exact historical
  # inventory. The current public package key is not that inventory's path.
  fields=$(deployment_personal_record "$root/deployment-personal/$key/$generation" "$key" "$generation") || exit 1
  IFS=' ' read -r historical_inventory bytes digest historical_key captured_suite extra <<EOF || exit 1
$fields
EOF
  [ "$historical_inventory" = "$inventory" ] && [ -z "$extra" ] || exit 1
  printf '%s\n' "$root/deployments/$historical_key/$inventory"
)

# Current authenticated helper code; the private topology travels on fd 3,
# never through shell interpolation, process arguments or installer logs.
deployment_personal_metadata_command() (
  base=$1; action=$2; data=$3; old=${4:-/dev/null}; current=${5:-/dev/null}
  case "$action" in
    topology-validate|topology-create|topology-seal|topology-copy-policy|topology-views|topology-seal-views|topology-capacity-map|package-verify|package-reconcile|late-catalog) ;;
    ownership-early|ownership-final)
      external_private_file "$old" && external_private_file "$current" &&
        [ "$(external_regular_size "$old")" -le 8388608 ] &&
        [ "$(external_regular_size "$current")" -le 16777216 ] || exit 1 ;;
    *) exit 1 ;;
  esac
  external_private_file "$data" &&
    [ "$(external_regular_size "$data")" -le 8388608 ] || exit 1
  state=$(installer_runtime_state_dir) || exit 1
  helper=$(mktemp "$state/.personal-topology.XXXXXX") || exit 1
  trap 'rm -f "$helper"' 0
  seed=$(installer_seed_base "") || exit 1
  source_fetch "$seed" "$(installer_repo_file_value scripts/common/deployment-personal.py)" "$helper" 0600 || exit 1
  deployment_personal_command 1800 chroot "$base" "$DIR_USR_BIN/env" -i \
    PATH="$DIR_USR_BIN:$DIR_USR_SBIN:$DIR_BIN:$DIR_SBIN" HOME="$DIR_ROOT_HOME" LC_ALL=C \
    "$DIR_USR_BIN/python3" -I -B - "$action" 3<"$data" 4<"$old" 5<"$current" <"$helper"
)

deployment_personal_topology_command() (
  deployment_personal_metadata_command "$1" "topology-$2" "$3"
)

installer_deployment_personal_finalize_ownership() (
  state=$(installer_runtime_state_dir) || exit 1
  receipt=$state/deployment-personal.ownership
  old=$state/deployment-personal.old-payload
  [ -e "$receipt" ] || [ -L "$receipt" ] || exit 0
  external_private_file "$state/deployment-personal.restored" &&
    external_private_file "$state/deployment-base.complete" &&
    [ "$(cat "$state/deployment-base.complete")" = "$INSTALLER_RELEASE_ID" ] &&
    external_private_file "$old" || exit 76
  installer_target_context_init || exit 76
  deployment_base_target_device >/dev/null || exit 76
  journal=$(mktemp "$state/.personal-final-ownership.XXXXXX") || exit 76
  trap 'rm -f "$journal"' 0
  installer_target_ownership_snapshot >"$journal" || exit 76
  deployment_personal_metadata_command "$TARGET_ROOT" ownership-final "$receipt" "$old" "$journal" || exit 76
  rm -f "$receipt" "$old" || exit 76
)

installer_deployment_personal_finalize_packages() (
  state=$(installer_runtime_state_dir) || exit 1
  receipt=$state/deployment-personal.package-state
  [ -e "$receipt" ] || [ -L "$receipt" ] || exit 0
  external_private_file "$state/deployment-personal.restored" &&
    external_private_file "$state/deployment-base.complete" &&
    [ "$(cat "$state/deployment-base.complete")" = "$INSTALLER_RELEASE_ID" ] || exit 76
  installer_target_context_init || exit 76
  deployment_base_target_device >/dev/null || exit 76
  if [ -e "$state/deployment-personal.selected" ] || [ -L "$state/deployment-personal.selected" ]; then
    deployment_personal_selected >/dev/null || exit 76
    deployment_personal_metadata_command "$TARGET_ROOT" package-verify "$receipt" || exit 76
  else
    deployment_personal_metadata_command "$TARGET_ROOT" package-reconcile "$receipt" || exit 76
  fi
  rm -f "$receipt" || exit 76
)

installer_deployment_personal_finalize_topology() (
  helper=$1
  state=$(installer_runtime_state_dir) || exit 1
  receipt=$state/deployment-personal.topology
  [ -e "$receipt" ] || [ -L "$receipt" ] || exit 0
  [ -f "$helper" ] && [ ! -L "$helper" ] || exit 76
  original_ns=$(readlink /proc/self/ns/mnt) || exit 76
  provider=$(deployment_personal_namespace_provider finish) || exit 76
  deployment_stage_namespace_command deployment_personal_namespace_exec "$provider" -m /bin/sh -eu "$helper" "$INSTALLER_SUITE" personal-seal "$original_ns" || exit 76
)

deployment_personal_seal_namespace() (
  original_ns=$1
  current_ns=$(readlink /proc/self/ns/mnt) || exit 76
  [ -n "$original_ns" ] && [ -n "$current_ns" ] && [ "$current_ns" != "$original_ns" ] || exit 76
  deployment_stage_command 60 mount --make-rprivate / || exit 76
  state=$(installer_runtime_state_dir) || exit 1
  receipt=$state/deployment-personal.topology
  [ -e "$receipt" ] || [ -L "$receipt" ] || exit 0
  external_private_file "$state/deployment-personal.restored" &&
    external_private_file "$state/deployment-base.complete" &&
    [ "$(cat "$state/deployment-base.complete")" = "$INSTALLER_RELEASE_ID" ] || exit 76
  installer_target_context_init || exit 76
  deployment_base_target_device >/dev/null || exit 76
  views=$(deployment_personal_topology_command "$TARGET_ROOT" seal-views "$receipt") || exit 76
  case "$views" in
    yes)
      if deployment_personal_top_views_open "$TARGET_ROOT"; then :; else
        [ ! -d "$TARGET_ROOT/.installer-native-top" ] ||
          deployment_personal_top_views_close "$TARGET_ROOT" || exit 76
        exit 76
      fi ;;
    no) ;;
    *) exit 76 ;;
  esac
  status=0
  deployment_personal_topology_command "$TARGET_ROOT" seal "$receipt" || status=$?
  [ "$views" = no ] || deployment_personal_top_views_close "$TARGET_ROOT" || exit 76
  [ "$status" -eq 0 ] || exit 76
  rm -f "$receipt" || exit 76
  installer_info 'restored nested Btrfs subvolume read-only flags verified' || :
)

# Current Btrfs anchor devices have already been authenticated by
# deployment_base_target_pristine. Recheck each anchor and exclude cache
# devices before mounting the top-level view or an additional subvolume.
deployment_personal_anchor_device() (
  logical=$1
  case "$logical" in /*) ;; *) exit 1 ;; esac
  case "$logical" in *//*|*/../*|*/..|*/./*|*/.|*[!A-Za-z0-9_./+@-]*) exit 1 ;; esac
  path=$TARGET_ROOT
  [ "$logical" = / ] || path=$TARGET_ROOT$logical
  layout=$TARGET_ROOT$DIR_ETC/fstab.layout-cache
  [ -f "$layout" ] && [ ! -L "$layout" ] && installer_apt_safe_path "$layout" || exit 1
  expected=$(LC_ALL=C awk -v p="$logical" '$2==p && $3=="btrfs" {print $1; n++} END {exit n!=1}' "$layout") || exit 1
  installer_mounts_find_record "$path" /proc/mounts &&
    [ "$INSTALLER_MOUNT_FSTYPE" = btrfs ] || exit 1
  device=$(readlink -f "$INSTALLER_MOUNT_SOURCE") || exit 1
  case "$device" in /dev/*) ;; *) exit 1 ;; esac
  [ -b "$device" ] || exit 1
  uuid=$(blkid -s UUID -o value "$device") || exit 1
  external_uuid_valid "$uuid" &&
    external_mounted_single_device "$path" "$device" "$uuid" || exit 1
  case "$expected" in
    UUID=*) [ "$uuid" = "${expected#UUID=}" ] || exit 1 ;;
    /dev/*) [ "$(readlink -f "$expected")" = "$device" ] || exit 1 ;;
    *) exit 1 ;;
  esac
  case "$(blkid -s LABEL -o value "$device" 2>/dev/null || :)" in
    DEBIAN_CACHE|DEBIAN_SECRETS) exit 1 ;;
  esac
  printf '%s\n' "$device"
)

deployment_personal_top_views_open() (
  base=$1; views=$base/.installer-native-top
  access=${2:-rw}
  case "$access" in ro|rw) ;; *) exit 1 ;; esac
  [ ! -e "$views" ] && [ ! -L "$views" ] || exit 1
  mkdir -m 0700 "$views" || exit 1
  devices=
  anchors=$(LC_ALL=C awk '$0!~/^[[:space:]]*#/ && $3=="btrfs" {print $2}' "$TARGET_ROOT$DIR_ETC/fstab.layout-cache") || exit 1
  set -f
  i=0
  for anchor in $anchors; do
    device=$(deployment_personal_anchor_device "$anchor") || exit 1
    case " $devices " in *" $device "*) continue ;; esac
    devices="$devices $device"
    i=$((i+1))
    mkdir -m 0700 "$views/$i" || exit 1
    deployment_stage_command 60 mount -t btrfs -o "$access,subvolid=5,nodev,nosuid,noexec" "$device" "$views/$i" || exit "$?"
    installer_mounts_find_record "$views/$i" /proc/mounts &&
      [ "$INSTALLER_MOUNT_FSTYPE" = btrfs ] &&
      [ "$(readlink -f "$INSTALLER_MOUNT_SOURCE")" = "$device" ] || exit 76
    LC_ALL=C awk -v p="$views/$i" -v access="$access" '
      $2==p && $3=="btrfs" && $4~("(^|,)" access "(,|$)") && $4~/(^|,)subvolid=5(,|$)/ {n++}
      END {exit n!=1}
    ' /proc/mounts || exit 76
  done
)

deployment_personal_top_views_close() (
  views=$1/.installer-native-top
  [ -d "$views" ] && [ ! -L "$views" ] || exit 1
  deployment_base_unmount_bind "$views" || exit 1
  for view in "$views"/*; do
    [ -e "$view" ] || continue
    rmdir "$view" || exit 1
  done
  rmdir "$views"
)

deployment_personal_mount_plan_validate() (
  external_private_file "$1" && [ "$(external_regular_size "$1")" -le 65536 ] || exit 1
  LC_ALL=C awk -F '\t' '
    function path(p) {return p~/^\/[A-Za-z0-9_.\/+@-]*$/ && p!~/\/\/|(^|\/)[.][.]?(\/|$)/ && (p=="/" || p!~/\/$/)}
    function rootid(v) {return v~/^[1-9][0-9]*$/ && length(v)<=15 && (v+0==5 || v+0>=256)}
    (NF!=4 && NF!=6 && NF!=7) || !path($1) || $1=="/" || !path($2) || !rootid($3) ||
      seen[$1]++ || ++n>128 {bad=1}
    NF==6 && (!path($5) || !rootid($6)) {bad=1}
    NF==7 && ($7!~/^(inactive|transient)$/ ||
      !(($5=="-" && $6=="-") || ($7=="transient" && path($5) && rootid($6)))) {bad=1}
    {
      count=split($4,opts,",")
      for(i=1;i<=count;i++) if(opts[i]!~/^(defaults|ro|suid|nosuid|dev|nodev|exec|noexec|atime|noatime|relatime|strictatime|diratime|nodiratime|lazytime|nolazytime|nofail|noauto)$/) bad=1
    }
    END {exit bad}
  ' "$1"
)

deployment_personal_mount_apply() (
  plan=$1; prefix=$2
  deployment_personal_mount_plan_validate "$plan" || exit 1
  while IFS="$(printf '\t')" read -r logical anchor id flags cover_anchor cover_id policy; do
    [ "$policy" != inactive ] || continue
    [ "$cover_anchor" != - ] || cover_anchor=
    device=$(deployment_personal_anchor_device "$anchor") || exit 1
    path=$prefix$logical
    # Mounts are created parent-first. Check existing ancestors before
    # mkdir, then never cover unrelated data. A subvolume mounted at its
    # own visible physical path can already contain the copied data.
    parent=$path
    while [ "$parent" != "$prefix" ]; do
      [ ! -L "$parent" ] || exit 1
      if [ -e "$parent" ]; then
        [ -d "$parent" ] && [ "$(readlink -f "$parent")" = "$parent" ] || exit 1
      fi
      parent=${parent%/*}
    done
    [ -z "$cover_anchor" ] || [ -d "$path" ] || exit 1
    mkdir -p "$path" || exit 1
    [ -d "$path" ] && [ "$(readlink -f "$path")" = "$path" ] || exit 1
    if installer_mounts_find_record "$path" /proc/mounts; then exit 1; fi
    # The explicit cover record already requires an identity check. Avoid
    # listing it, and retain the restricted installer's portable ls path
    # for the ordinary mountpoint case.
    entries=
    if [ -n "$cover_anchor" ]; then
      expected_device=$(deployment_personal_anchor_device "$cover_anchor") || exit 1
      expected_id=$cover_id
    else
      expected_device=$device
      expected_id=$id
      entries=$(ls -A "$path") || exit 1
    fi
    if [ -n "$entries" ] || [ -n "$cover_anchor" ]; then
      if [ -z "$cover_anchor" ]; then
        # rootid alone also accepts ordinary directories.
        deployment_stage_command 60 btrfs subvolume show "$path" >/dev/null || exit 1
      fi
      actual_id=$(deployment_stage_command 60 btrfs inspect-internal rootid "$path") || exit "$?"
      [ "$actual_id" = "$expected_id" ] || exit 1
      containing=$(LC_ALL=C awk -v p="$path" '
        p==$2 || index(p,$2 "/")==1 {
          if(length($2)>longest) {longest=length($2); source=$1; fs=$3}
        }
        END {if(!longest || fs!="btrfs") exit 1; print source}
      ' /proc/mounts) || exit 1
      [ "$(readlink -f "$containing")" = "$expected_device" ] || exit 1
    fi
    # Temporarily writable for provisioning. Persistent fstab keeps the
    # recorded VFS policy; filesystem-wide options are the fresh ones.
    options=$(printf '%s\n' "$flags" | LC_ALL=C awk -F, '{for(i=1;i<=NF;i++) if($i!~/^(ro|defaults|noauto|nofail)$/) printf ",%s",$i}') || exit 1
    deployment_stage_command 60 mount -t btrfs -o "rw,subvolid=$id$options" "$device" "$path" || exit "$?"
    installer_mounts_find_record "$path" /proc/mounts &&
      [ "$INSTALLER_MOUNT_FSTYPE" = btrfs ] &&
      [ "$(readlink -f "$INSTALLER_MOUNT_SOURCE")" = "$device" ] || exit 1
    LC_ALL=C awk -v p="$path" -v id="$id" '$2==p && $3=="btrfs" && $4~("(^|,)subvolid=" id "(,|$)") {n++} END {exit n!=1}' /proc/mounts || exit 1
  done <"$plan"
)

installer_deployment_personal_publish_mounts() (
  state=$(installer_runtime_state_dir) || exit 1
  plan=$state/deployment-personal.mounts
  [ -e "$plan" ] || exit 0
  external_private_file "$state/deployment-personal.restored" &&
    deployment_personal_mount_plan_validate "$plan" || exit 76
  [ -s "$plan" ] || exit 0
  fstab=$TARGET_ROOT$DIR_ETC/fstab
  [ -f "$fstab" ] && [ ! -L "$fstab" ] && installer_apt_safe_path "$fstab" || exit 76
  candidate=$(mktemp "$TARGET_ROOT$DIR_ETC/.personal-fstab.XXXXXX") || exit 76
  trap 'rm -f "$candidate"' 0
  cp -p "$fstab" "$candidate" || exit 76
  while IFS="$(printf '\t')" read -r logical anchor id flags cover_anchor cover_id policy; do
    # A runtime-only mount is recreated for this boot, not added to fstab.
    [ "$policy" != transient ] || continue
    device=$(deployment_personal_anchor_device "$anchor") || exit 76
    uuid=$(blkid -s UUID -o value "$device") || exit 76
    external_uuid_valid "$uuid" || exit 76
    # Revalidate the fresh root identity. Inactive records must not
    # be mounted merely to publish their original fstab policy.
    path=$TARGET_ROOT$logical
    if [ "$policy" = inactive ]; then
      if installer_mounts_find_record "$path" /proc/mounts; then exit 76; fi
      anchor_path=$TARGET_ROOT
      [ "$anchor" = / ] || anchor_path=$TARGET_ROOT$anchor
      deployment_stage_command 60 btrfs subvolume show --rootid "$id" "$anchor_path" >/dev/null || exit 76
    else
      installer_mounts_find_record "$path" /proc/mounts &&
        [ "$INSTALLER_MOUNT_FSTYPE" = btrfs ] &&
        [ "$(readlink -f "$INSTALLER_MOUNT_SOURCE")" = "$device" ] || exit 76
      LC_ALL=C awk -v p="$path" -v id="$id" '$2==p && $3=="btrfs" && $4~("(^|,)subvolid=" id "(,|$)") {n++} END {exit n!=1}' /proc/mounts || exit 76
    fi
    line=$(printf 'UUID=%s\t%s\tbtrfs\t%s,subvolid=%s\t0\t0' "$uuid" "$logical" "$flags" "$id") || exit 76
    # Idempotent late dispatch may encounter its own exact entry.
    existing=$(LC_ALL=C awk -v p="$logical" '$0!~/^[[:space:]]*#/ && $2==p {print; n++} END{exit n>1}' "$candidate") || exit 76
    if [ -n "$existing" ]; then
      [ "$existing" = "$line" ] || exit 76
    else
      printf '\n%s\n' "$line" >>"$candidate" || exit 76
    fi
  done <"$plan"
  mv "$candidate" "$fstab" || exit 76
)

deployment_personal_capacity() (
  base=$1; topology=${2:-}
  state=$(installer_runtime_state_dir) || exit 1
  work=$(mktemp -d "$state/.personal-capacity.XXXXXX") || exit 1
  trap 'rm -f "$work/paths" "$work/sizes" "$work/demand" "$work/helper.py" "$work/extra" "$work/extended"; rmdir "$work" || exit 76' 0
  trap 'exit 76' HUP INT TERM
  # The current layout is already validated before receive. Use its exact
  # persistent mountpoints, not the historical tree's fstab or st_dev values.
  LC_ALL=C awk -v t="$TARGET_ROOT" '
    $2==t || index($2,t "/")==1 {
      if($3~/^(btrfs|ext4|xfs|f2fs)$/) {
        p=substr($2,length(t)+1); if(p=="") p="/"
        if(p!~/^\/[A-Za-z0-9_.\/+@-]*$/ || seen[p]++ || ++n>128) bad=1
        print p "\t" $1
      }
    }
    END {if(bad || !("/" in seen)) exit 2}
  ' /proc/mounts >"$work/paths" || exit 1
  if [ -n "$topology" ]; then
    deployment_personal_topology_command "$base" capacity-map "$topology" >"$work/extra" || exit "$?"
    LC_ALL=C awk -F '\t' '
      FILENAME==ARGV[1] {device[$1]=$2; print $1 "\t" $2 "\t" $1; next}
      NF!=2 || $1 in device || !($2 in device) {bad=1; next}
      {print $1 "\t" device[$2] "\t" $2}
      END {exit bad}
    ' "$work/paths" "$work/extra" >"$work/extended" || exit 1
  else
    LC_ALL=C awk -F '\t' '{print $0 "\t" $1}' "$work/paths" >"$work/extended" || exit 1
  fi
  seed=$(installer_seed_base "") || exit 1
  source_fetch "$seed" "$(installer_repo_file_value scripts/common/deployment-personal.py)" "$work/helper.py" 0600 || exit 1
  # Run only current authenticated helper bytes in the owned received tree.
  # The helper walks the staged tree once and never follows symlinks.
  set -f
  set -- $(cut -f 1 "$work/extended")
  deployment_personal_command 1800 chroot "$base" "$DIR_USR_BIN/env" -i \
    PATH="$DIR_USR_BIN:$DIR_BIN" HOME="$DIR_ROOT_HOME" LC_ALL=C \
    "$DIR_USR_BIN/python3" -I -B - capacity "$@" <"$work/helper.py" >"$work/demand" || exit "$?"
  [ "$(external_regular_size "$work/demand")" -le 65536 ] || exit 1
  : >"$work/sizes" || exit 1
  while IFS="$(printf '\t')" read -r logical device anchor; do
    canonical=$(readlink -f "$device") || exit 1
    case "$canonical" in /dev/*) ;; *) exit 1 ;; esac
    [ -b "$canonical" ] || exit 1
    mountpoint=$TARGET_ROOT
    [ "$anchor" = / ] || mountpoint=$TARGET_ROOT$anchor
    available=$(LC_ALL=C df -Pk "$mountpoint" | LC_ALL=C awk 'NR==2 && $4~/^[0-9]+$/ {print $4}') || exit 1
    [ -n "$available" ] || exit 1
    printf '%s\t%s\t%s\n' "$logical" "$canonical" "$available" >>"$work/sizes" || exit 1
  done <"$work/extended"
  deployment_personal_capacity_matches "$work/sizes" "$work/demand"
)

# A copy across filesystems cannot rely on Btrfs compression, and reflink=auto
# may fall back even on one device. Charge the full sparse-aware allocation.
# Aggregate shared-device mountpoints once and retain metadata headroom.
deployment_personal_capacity_matches() (
  LC_ALL=C awk -F '\t' '
    FILENAME==ARGV[1] {
      if(NF!=3 || $1!~/^\/[A-Za-z0-9_.\/+@-]*$/ || $2!~/^\/dev\/[A-Za-z0-9_.\/+-]+$/ ||
         $3!~/^[0-9]+$/ || length($3)>15 || seen[$1]++) {bad=1; next}
      dev[$1]=$2
      if(!($2 in free) || $3+0<free[$2]) free[$2]=$3+0
      next
    }
    NF!=2 || !($1 in dev) || $2!~/^[0-9]+$/ || length($2)>15 || supplied[$1]++ {bad=1; next}
    {need[dev[$1]]+=$2}
    END {
      if(bad || !("/" in dev)) exit 2
      for(p in dev) if(supplied[p]!=1) exit 2
      for(d in need) if(free[d]<need[d]+65536) exit 3
    }
  ' "$1" "$2"
)

deployment_personal_placement_choice() (
  fs=$1; bytes=$2; available=$3; cache=$4
  case "$fs" in btrfs|xfs|ext4|f2fs) ;; *) exit 1 ;; esac
  for amount in "$bytes" "$available"; do
    case "$amount" in ''|*[!0-9]*) exit 1 ;; esac
  done
  [ "${#bytes}" -le 15 ] && [ "${#available}" -le 15 ] || exit 1
  case "$cache" in true|false) ;; *) exit 1 ;; esac
  # The uncompressed send stream is an estimate, not the final filesystem
  # footprint. Prefer the direct target when staging plus copying fit,
  # otherwise use the authorized cache instead of consuming target space.
  if [ "$fs" = btrfs ] &&
     LC_ALL=C awk -v bytes="$bytes" -v free="$available" 'BEGIN {exit !(free*1024 > 2*bytes+536870912)}'; then
    printf 'target\n'
  elif [ "$cache" = true ]; then
    printf 'cache\n'
  elif [ "$fs" = btrfs ]; then
    printf 'target\n'
  else
    printf 'loop\n'
  fi
)

deployment_personal_placement() (
  fs=$1; bytes=$2; root=$3
  available=$(LC_ALL=C df -Pk "$TARGET_ROOT" | LC_ALL=C awk 'NR==2 && $4~/^[0-9]+$/ {print $4}') || exit 1
  [ -n "$available" ] || exit 1
  cache=false
  if source_network_acquisition_allowed && external_cache_space_allows "$root" "$bytes"; then cache=true; fi
  deployment_personal_placement_choice "$fs" "$bytes" "$available" "$cache"
)

deployment_personal_receive() (
  top=$1; directory=$2; stream=$3; leaf=${4:-base}
  case "$leaf" in base|content) ;; *) exit 1 ;; esac
  deployment_personal_command 3600 btrfs receive -C -m "$top" -f "$stream" "$directory" </dev/null >/dev/null || exit "$?"
  [ -d "$directory/image" ] && [ ! -L "$directory/image" ] &&
    [ "$(btrfs property get -ts "$directory/image" ro)" = ro=true ] || exit 76
  for child in "$directory"/* "$directory"/.[!.]* "$directory"/..?*; do
    [ -e "$child" ] || [ -L "$child" ] || continue
    [ "$child" = "$directory/image" ] || exit 76
  done
  deployment_stage_command 120 btrfs subvolume snapshot "$directory/image" "$directory/$leaf" >/dev/null || exit "$?"
)

# Prefer a direct Btrfs top-level receive on the fresh target when it can
# contain the full staging tree. For a large mixed-filesystem installation
# the authorized writable cache can host temporary Btrfs staging instead.
# Strict offline never writes external media; its existing owned loop
# transport remains the portable fallback. No target writes before admission.
deployment_personal_restore_one() (
  umask 077
  original_ns=$1; root=$2; key=$3; generation=$4; requested_placement=${5:-auto}
  state=$(installer_runtime_state_dir) || exit 1
  directory=$root/deployment-personal/$key/$generation
  fields=$(deployment_personal_record "$directory" "$key" "$generation") || exit "$?"
  IFS=' ' read -r inventory bytes digest compatibility captured_suite extra <<EOF || exit 1
$fields
EOF
  [ -z "$extra" ] || exit 1
  # Only the separately supervised exact-recovery phase can consume a
  # different suite. The normal native APT path remains suite-local.
  exact=false
  if pin=$(deployment_personal_selected); then
    [ "$pin" = "$key $generation" ] || exit 76
    exact=true
  else
    [ "$?" -eq 1 ] || exit 76
  fi
  if [ "$exact" != true ] && [ "$captured_suite" != "$INSTALLER_SUITE" ]; then
    installer_warn "personal checkpoint found for this host profile, but its captured suite ($captured_suite) differs from the frozen target plan ($INSTALLER_SUITE); refusing destructive cross-suite reconciliation" || :
    # The namespace supervisor maps 125 to a fatal, non-fallback outcome.
    exit 125
  fi
  fields=$(deployment_personal_record "$directory" "$key" "$generation" full) || exit "$?"
  inventory_dir=$root/deployments/$compatibility/$inventory
  identity=$(deployment_base_target_device) || exit 1
  IFS='|' read -r device fs uuid <<EOF || exit 1
$identity
EOF
  work=$(mktemp -d "$state/.personal-restore.XXXXXX") || exit 1
  top=$work/top; direct=; stage=; mounted=false; external_stage=false; stage_parent=
  cleanup_restore() {
    rc=$?
    trap - 0
    trap '' HUP INT TERM
    [ "$rc" -ne 76 ] || exit 76
    # A cache stage is exposed through a bind of the exact owned stage
    # only, never the entire cache. Unmount that alias before deleting.
    if [ "$external_stage" = true ]; then
      if [ "$mounted" = true ]; then
        deployment_stage_command 60 umount "$top" || exit 76
        mounted=false
      fi
      [ "$(external_cache_mount_root)" = "$root" ] || exit 76
    fi
    if [ -n "$direct" ]; then
      deployment_base_stage_reset "$stage_parent" "$direct" && rmdir "$direct" || exit 76
    fi
    if [ "$mounted" = true ]; then
      deployment_stage_command 60 umount "$top" || exit 76
    fi
    [ -z "$stage" ] || deployment_stage_release "$stage" restore || exit 76
    rm -f "$work/layout" "$work/demand" "$work/map" "$work/topology" "$work/package-state" "$work/ownership" || exit 76
    if [ -e "$top" ] || [ -L "$top" ]; then
      [ ! -L "$top" ] && rmdir "$top" || exit 76
    fi
    rmdir "$work" || exit 76
    exit "$rc"
  }
  trap cleanup_restore 0
  trap 'exit 76' HUP INT TERM
  mkdir -m 0700 "$top" || exit 1
  case "$requested_placement" in
    auto) placement=$(deployment_personal_placement "$fs" "$bytes" "$root") || exit "$?" ;;
    cache)
      source_network_acquisition_allowed && external_cache_space_allows "$root" "$bytes" || exit 1
      placement=cache ;;
    loop) [ "$fs" != btrfs ] || exit 1; placement=loop ;;
    *) exit 1 ;;
  esac
  installer_info "personal checkpoint restore: placement=$placement filesystem=$fs stream_bytes=$bytes" || :
  if [ "$placement" = target ]; then
    [ "$fs" = btrfs ] || exit 1
    if deployment_stage_command 60 mount -t btrfs -o rw,subvolid=5,noatime,nosuid,nodev "$device" "$top"; then
      mounted=true
    else
      status=$?
      deployment_base_stage_unmounted "$top" || exit 76
      exit "$status"
    fi
    installer_mounts_find_record "$top" /proc/mounts &&
      [ "$INSTALLER_MOUNT_FSTYPE" = btrfs ] &&
      [ "$(readlink -f "$INSTALLER_MOUNT_SOURCE")" = "$device" ] || exit 76
    stage_parent=$top
    direct=$(mktemp -d "$stage_parent/.deployment-base.XXXXXX") || exit 1
    deployment_personal_receive "$top" "$direct" "$directory/image.btrfs" || exit "$?"
    base=$direct/base
  elif [ "$placement" = cache ]; then
    # The cache itself stays nodev,nosuid,noexec. Only a disposable stage
    # in this private mount namespace can be executed for dpkg audit/copy.
    external_stage=true
    stage_parent=$root/deployment-personal/$key
    external_private_directory "$stage_parent" || exit 1
    [ "$(external_cache_mount_root)" = "$root" ] || exit 76
    direct=$(mktemp -d "$stage_parent/.deployment-base.XXXXXX") || exit 1
    deployment_personal_receive "$root" "$direct" "$directory/image.btrfs" || exit "$?"
    if ! external_cache_space_allows "$root" 0; then
      [ "$fs" = btrfs ] && exit 1
      exit 78
    fi
    if deployment_stage_command 60 mount --bind "$direct" "$top"; then
      mounted=true
    else
      status=$?
      deployment_base_stage_unmounted "$top" || exit 76
      exit "$status"
    fi
    deployment_stage_command 60 mount -o remount,bind,rw,nodev,nosuid,exec "$top" || exit "$?"
    installer_mounts_find_record "$top" /proc/mounts &&
      [ "$INSTALLER_MOUNT_FSTYPE" = btrfs ] &&
      [ "$(installer_metadata_value "$top" uid_gid_mode)" = 0:0:700 ] || exit 76
    base=$top/base
  elif [ "$placement" = loop ]; then
    printf 'root\tbtrfs\n' >"$work/layout" &&
      printf 'root\t%s\n' "$bytes" >"$work/demand" || exit 1
    stage=$(deployment_multivolume_open restore "$work/layout") || exit "$?"
    deployment_stage_allocate "$stage" restore "$work/demand" "$original_ns" personal || exit "$?"
    # The exact stream was already verified with the personal deadline.
    # Reuse the proven loop owner but avoid hashing the large image twice.
    volume=$(deployment_stage_volume "$stage" restore root btrfs) || exit 1
    deployment_empty_volume "$volume" btrfs || exit 1
    deployment_personal_receive "$volume" "$volume" "$directory/image.btrfs" content || exit "$?"
    base=$(deployment_stage_public_root "$stage" restore) || exit 1
    : >"$work/map" || exit 1
  else
    exit 1
  fi
  [ "$(external_cache_mount_root)" = "$root" ] &&
    [ "$(deployment_base_target_device)" = "$identity" ] || exit 76
  format=$(head -n 1 "$directory/record.tsv") || exit 1
  if [ "$exact" = true ]; then
    [ "$(deployment_personal_tree_suite "$base")" = "$captured_suite" ] || exit 1
  fi
  deployment_personal_prepare_tree "$base" "$inventory_dir" "$format" "$work" "$exact" || exit "$?"
  topology=; package_state=; ownership=
  if [ "$exact" != true ]; then
    case "$format" in deployment-personal-v4|deployment-personal-v5|deployment-personal-v6) ownership=$work/ownership ;; esac
  fi
  if [ "$format" = deployment-personal-v3 ] || { [ "$format" = deployment-personal-v4 ] || [ "$format" = deployment-personal-v5 ] || [ "$format" = deployment-personal-v6 ]; }; then
    member=$base/.installer-personal-package-state.json
    external_private_file "$member" &&
      [ "$(external_regular_size "$member")" -le 8388608 ] || exit 1
    package_state=$work/package-state
    cp "$member" "$package_state" && rm -f "$member" || exit 1
    deployment_personal_metadata_command "$base" package-verify "$package_state" || exit "$?"
  else
    [ ! -e "$base/.installer-personal-package-state.json" ] &&
      [ ! -L "$base/.installer-personal-package-state.json" ] || exit 1
  fi
  if [ "$format" != deployment-personal-v1 ]; then
    member=$base/.installer-personal-subvolumes.json
    external_private_file "$member" &&
      [ "$(external_regular_size "$member")" -le 8388608 ] || exit 1
    topology=$work/topology
    cp "$member" "$topology" && rm -f "$member" || exit 1
  else
    [ ! -e "$base/.installer-personal-subvolumes.json" ] &&
      [ ! -L "$base/.installer-personal-subvolumes.json" ] || exit 1
    installer_warn 'legacy personal checkpoint does not contain nested subvolume topology'
  fi
  # Preflight the full receive before the irreversible activation receipt.
  # Account for sparse data and compression expansion without assuming that
  # reflink=auto must succeed.
  if deployment_personal_capacity "$base" "$topology"; then :; else
    status=$?
    # A clean capacity miss on target staging can be retried with cache
    # staging, releasing the original copy before any activation begins.
    if [ "$status" -eq 3 ] && [ "$placement" = target ] &&
       source_network_acquisition_allowed; then exit 77; fi
    exit "$status"
  fi
  if [ -n "$stage" ]; then
    deployment_base_activate_tree "$base" "" "$stage" "$work/map" 3600 "$inventory_dir" "$topology" "$package_state" "$ownership" || exit "$?"
  else
    deployment_base_activate_tree "$base" "" "" "" 3600 "$inventory_dir" "$topology" "$package_state" "$ownership" || exit "$?"
  fi
  (set -C; printf '%s %s %s %s\n' "$INSTALLER_RELEASE_ID" "$key" "$generation" "$inventory" \
    >"$state/deployment-personal.restored") || exit 76
  (set -C; printf '%s\n' "$INSTALLER_RELEASE_ID" >"$state/deployment-base.restored") || exit 76
  installer_info 'complete personal configured system restored; current native configuration retained' || :
)

# Select a known generation while the target disk is still untouched.
# This receipt is local private state, not an instruction from the cache.
# Validate the large stream at the restore boundary; do not hash it twice.
installer_deployment_personal_preselect() (
  umask 077
  case "$(source_installation_mode_effective)" in prefer-offline|offline) ;; *) exit 0 ;; esac
  # A missing runtime tool must not hide an otherwise valid checkpoint
  # and permit destructive cold installation before recovery is considered.
  deployment_personal_policy quiet authorization-only || exit 0
  family=$1
  case "$family" in
    btrfs|vm)
      set -- root:btrfs root-home:btrfs srv:btrfs usr-local:btrfs var-spool:btrfs \
        home:btrfs home-documents:btrfs home-downloads:btrfs home-public:btrfs \
        home-pictures:btrfs home-workspace:btrfs opt:btrfs data:xfs pool:xfs boot:ext4
      if installer_class_selected_any role/desktop/medium role/desktop/full; then
        set -- "$@" home-syncthing:btrfs
      fi ;;
    f2fs)
      set -- root:f2fs boot:ext4
      if [ -n "${DEV_PART_HOME:-}" ] && [ "${DEV_PART_HOME_MB:-0}" -gt 0 ]; then
        set -- "$@" home:f2fs
      fi
      if [ -n "${DEV_PART_POOL:-}" ] && [ "${DEV_PART_POOL_MB:-0}" -gt 0 ]; then
        set -- "$@" pool:ext4
      fi ;;
    *) exit 1 ;;
  esac
  deployment_layout_record "$@" || exit 76
  root=$(external_cache_mount_root) || exit 76
  state=$(installer_runtime_state_dir) || exit 76
  keys=$(deployment_personal_keys) || exit 76
  for key in $keys; do
    for pointer in latest previous; do
      generation=$(deployment_personal_pointer "$root" "$key" "$pointer") || continue
      fields=$(deployment_personal_record "$root/deployment-personal/$key/$generation" "$key" "$generation") || exit 76
      captured_suite=${fields##* }
      case "$captured_suite" in forky|trixie) ;; *) continue ;; esac
      # Check the complete stream before partitioning. The restore namespace
      # validates it again against the pinned generation.
      if deployment_personal_record "$root/deployment-personal/$key/$generation" "$key" "$generation" full >/dev/null; then :; else
        status=$?
        [ "$status" -ne 76 ] || exit 76
        installer_warn 'personal checkpoint stream failed verification; checking previous generation' || :
        continue
      fi
      deployment_personal_policy diagnose || exit 76
      deployment_personal_namespace_provider installer >/dev/null || {
        installer_warn "personal recovery requires a verified installer mount-namespace provider; use Refresh + Personal on the cache drive; refusing partitioning" || :
        exit 76
      }
      installer_info "personal recovery preserves captured suite $captured_suite (installer suite $INSTALLER_SUITE)" || :
      (set -C; printf '%s %s %s\n' "$INSTALLER_RELEASE_ID" "$key" "$generation" \
        >"$state/deployment-personal.selected") || exit 76
      installer_info 'personal checkpoint generation selected before partitioning; cold fallback disabled for this recovery' || :
      exit 0
    done
  done
  installer_info 'no complete personal checkpoint generation found before partitioning' || :
)

deployment_personal_selected() (
  state=$(installer_runtime_state_dir) || exit 76
  selected=$state/deployment-personal.selected
  if [ ! -e "$selected" ] && [ ! -L "$selected" ]; then exit 1; fi
  external_private_file "$selected" &&
    [ "$(external_regular_size "$selected")" -le 400 ] || exit 76
  IFS=' ' read -r release key generation extra <"$selected" || exit 76
  [ "$release" = "$INSTALLER_RELEASE_ID" ] && [ -z "$extra" ] &&
    external_digest_valid "$key" && external_digest_valid "$generation" || exit 76
  keys=$(deployment_personal_keys) || exit 76
  case " $(printf '%s\n' "$keys" | tr '\n' ' ') " in *" $key "*) ;; *) exit 76 ;; esac
  printf '%s %s\n' "$key" "$generation"
)

deployment_personal_restore_namespace() (
  original_ns=$1
  current_ns=$(readlink /proc/self/ns/mnt) || exit 1
  [ -n "$original_ns" ] && [ -n "$current_ns" ] && [ "$current_ns" != "$original_ns" ] || exit 1
  deployment_stage_command 60 mount --make-rprivate / || exit "$?"
  deployment_personal_policy && deployment_base_target_pristine || exit 1
  root=$(external_cache_mount_root) || exit 1
  keys=$(deployment_personal_keys) || exit 1
  state=$(installer_runtime_state_dir) || exit 1
  pinned=
  if pinned=$(deployment_personal_selected); then
    keys=${pinned%% *}
  else
    [ "$?" -eq 1 ] || exit 76
  fi
  for key in $keys; do
    external_digest_valid "$key" || exit 1
    last=
    for pointer in latest previous; do
      if [ -n "$pinned" ]; then
        [ "$pointer" = latest ] || break
        generation=${pinned#* }
      else
        generation=$(deployment_personal_pointer "$root" "$key" "$pointer") || continue
      fi
      [ "$generation" != "$last" ] || continue
      last=$generation
      placement=auto
      for attempt in 1 2; do
        if deployment_personal_restore_one "$original_ns" "$root" "$key" "$generation" "$placement"; then exit 0; else status=$?; fi
        [ "$status" -ne 76 ] &&
          [ ! -e "$state/deployment-base.running" ] && [ ! -L "$state/deployment-base.running" ] &&
          [ ! -e "$state/deployment-base.complete" ] && [ ! -L "$state/deployment-base.complete" ] || exit 76
        # A foreign-suite profile match is not a cold-cache miss. Do not
        # quietly install a different OS over a requested full recovery.
        [ "$status" -ne 125 ] || exit 125
        [ "$attempt" -eq 1 ] || break
        case "$status" in 77) placement=cache ;; 78) placement=loop ;; *) break ;; esac
        installer_info "personal checkpoint retry using $placement staging" || :
      done
    done
  done
  [ -z "$pinned" ] || exit 76
  exit 1
)

installer_deployment_personal_try() (
  helper=$1
  state=$(installer_runtime_state_dir) || exit 76
  pinned=
  if pinned=$(deployment_personal_selected); then :; else
    [ "$?" -eq 1 ] || exit 76
  fi
  if ! deployment_personal_policy diagnose; then
    [ -z "$pinned" ] || exit 76
    exit 1
  fi
  deployment_base_target_pristine || {
    installer_info "personal checkpoint restore unavailable: target not pristine" || :
    [ -z "$pinned" ] || exit 76
    exit 1
  }
  root=$(external_cache_mount_root) || {
    [ -z "$pinned" ] || exit 76
    exit 1
  }
  keys=$(deployment_personal_keys) || {
    installer_info "personal checkpoint restore unavailable: host profile, account or layout identity incomplete" || :
    [ -z "$pinned" ] || exit 76
    exit 1
  }
  found=false
  if [ -n "$pinned" ]; then
    deployment_personal_record "$root/deployment-personal/${pinned%% *}/${pinned#* }" "${pinned%% *}" "${pinned#* }" >/dev/null || exit 76
    found=true
  else
    for key in $keys; do
      if deployment_personal_pointer "$root" "$key" latest >/dev/null ||
         deployment_personal_pointer "$root" "$key" previous >/dev/null; then
        found=true; break
      fi
    done
  fi
  if [ "$found" = true ]; then
    installer_info "personal checkpoint candidate found: starting validated restore" || :
  else
    installer_info "personal checkpoint cache miss: no complete generation for this host profile, account and layout" || :
    exit 1
  fi
  state=$(installer_runtime_state_dir) || exit 1
  original_ns=$(readlink /proc/self/ns/mnt) || exit 1
  provider=$(deployment_personal_namespace_provider installer) || {
    status=$?
    [ -z "$pinned" ] && [ "$status" -ne 76 ] || exit 76
    exit 1
  }
  if deployment_stage_namespace_command deployment_personal_namespace_exec "$provider" -m /bin/sh -eu "$helper" "$INSTALLER_SUITE" personal-restore "$original_ns"; then
    external_private_file "$state/deployment-personal.restored" &&
      external_private_file "$state/deployment-base.complete" &&
      [ "$(cat "$state/deployment-base.complete")" = "$INSTALLER_RELEASE_ID" ] || exit 76
    if [ -e "$state/deployment-personal.mounts" ]; then
      deployment_personal_mount_apply "$state/deployment-personal.mounts" "$TARGET_ROOT" || exit 76
    fi
    exit 0
  else
    status=$?
    [ "$status" -ne 76 ] &&
      [ ! -e "$state/deployment-base.running" ] && [ ! -L "$state/deployment-base.running" ] &&
      [ ! -e "$state/deployment-base.complete" ] && [ ! -L "$state/deployment-base.complete" ] || exit 76
    [ -z "$pinned" ] || exit 76
    exit 1
  fi
)

# Retention of private data is explicitly opt-in through the existing
# per-mode retention policy. Only verified unreferenced generations of this
# account/layout may be removed; unknown entries and interrupted candidates
# are left alone for the owner.
deployment_personal_prune() (
  umask 077
  root=$1; age=$2; policy=$3
  [ "${EXTERNAL_CACHE_RETENTION:-true}" = true ] || exit 0
  deployment_personal_policy && source_network_acquisition_allowed || exit 0
  case "$policy:$age" in expiry:*|pressure:*) ;; *) exit 1 ;; esac
  case "$age" in ''|*[!0-9]*) exit 1 ;; esac
  [ "${#age}" -le 4 ] && [ "$age" -le 3650 ] || exit 1
  [ "$(external_cache_mount_root)" = "$root" ] || exit 1
  key=$(deployment_personal_key) || exit 0
  index=$root/deployment-personal/$key
  [ -d "$index" ] && [ ! -L "$index" ] || exit 0
  latest=$(deployment_personal_pointer "$root" "$key" latest) || exit 0
  previous=
  if [ -e "$index/previous" ] || [ -L "$index/previous" ]; then
    previous=$(deployment_personal_pointer "$root" "$key" previous) || exit 0
  fi
  checked=false
  visited=0
  for directory in "$index"/*; do
    [ -d "$directory" ] && [ ! -L "$directory" ] || continue
    generation=${directory##*/}
    external_digest_valid "$generation" || continue
    visited=$((visited+1))
    [ "$visited" -le 128 ] || break
    [ "$generation" != "$latest" ] && [ "$generation" != "$previous" ] || continue
    [ "$(find "$directory" -maxdepth 0 -type d -mtime "+$age" -print)" = "$directory" ] || continue
    deployment_personal_record "$directory" "$key" "$generation" metadata >/dev/null || continue
    if [ "$checked" = false ]; then
      deployment_personal_record "$index/$latest" "$key" "$latest" full >/dev/null || exit 0
      if [ -n "$previous" ] && [ "$previous" != "$latest" ]; then
        deployment_personal_record "$index/$previous" "$key" "$previous" full >/dev/null || exit 0
      fi
      checked=true
    fi
    [ "$(external_cache_mount_root)" = "$root" ] &&
      [ "$(deployment_personal_pointer "$root" "$key" latest)" = "$latest" ] || exit 1
    if [ -n "$previous" ]; then
      [ "$(deployment_personal_pointer "$root" "$key" previous)" = "$previous" ] || exit 1
    else
      [ ! -e "$index/previous" ] && [ ! -L "$index/previous" ] || exit 1
    fi
    tombstone=$(mktemp -d "$index/.prune.XXXXXX") || exit 1
    mv "$directory" "$tombstone/image" || { rmdir "$tombstone" || :; exit 1; }
    [ "$(external_cache_mount_root)" = "$root" ] || exit 76
    rm -f "$tombstone/image/image.btrfs" "$tombstone/image/record.tsv" &&
      rmdir "$tombstone/image" "$tombstone" || exit 76
    installer_info "personal checkpoint retention removed generation=$generation" || :
    if [ "$policy" = pressure ]; then
      external_cache_pressure_needed "$root" || break
    fi
  done
)

# Read os-release as data, never source a file supplied by the received image.
deployment_personal_tree_suite() (
  tree=$1
  release_file=$tree/usr/lib/os-release
  [ -f "$release_file" ] && [ ! -L "$release_file" ] &&
    [ "$(readlink -f "$release_file")" = "$release_file" ] &&
    [ "$(external_regular_size "$release_file")" -le 16384 ] || exit 1
  LC_ALL=C awk -F= '
    $1=="VERSION_CODENAME" {
      n++; value=$2
      sub(/^"/,"",value); sub(/"$/,"",value)
      if (value!="forky" && value!="trixie") bad=1
    }
    END {if(n!=1 || bad) exit 1; print value}
  ' "$release_file"
)

# Verify the selected generation, suite and complete historical inventory.
deployment_personal_verify_exact() (
  deployment_personal_policy || exit 76
  state=$(installer_runtime_state_dir) || exit 76
  pin=$(deployment_personal_selected) || exit 76
  root=$(external_cache_mount_root) || exit 76
  receipt=$state/deployment-personal.restored
  external_private_file "$receipt" || exit 76
  IFS=' ' read -r release key generation inventory extra <"$receipt" || exit 76
  [ "$release" = "$INSTALLER_RELEASE_ID" ] && [ "$key $generation" = "$pin" ] &&
    [ -z "$extra" ] || exit 76
  reference=$(deployment_personal_reference "$root" "$(deployment_compatibility_key)") || exit 76
  fields=$(deployment_personal_record "$root/deployment-personal/$key/$generation" "$key" "$generation") || exit 76
  [ "$(deployment_personal_tree_suite "$TARGET_ROOT")" = "${fields##* }" ] || exit 76
  deployment_personal_verify_packages "$TARGET_ROOT" "$reference" || exit 76
)
