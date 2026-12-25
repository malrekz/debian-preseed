#!/bin/sh
# Shared late_command account helpers. This file is sourced, not executed.

provision_target_identity() {
  render_target_asset "$(installer_repo_file_value hooks/target/etc/hostname.tmpl)" __INSTALLER_PATH_DIR_ETC__/hostname 0644
  render_target_asset "$(installer_repo_file_value hooks/target/etc/hosts.tmpl)" __INSTALLER_PATH_DIR_ETC__/hosts 0644
}

stage_target_account_shell_assets() {
  [ ! -L ${TARGET_ROOT}${DIR_ETC_SKEL_DESKTOP} ] ||
    installer_fatal "desktop skeleton root must not be a symlink: ${TARGET_ROOT}${DIR_ETC_SKEL_DESKTOP}"
  [ ! -L ${TARGET_ROOT}${DIR_ETC_SKEL_DESKTOP}/.profile.d ] ||
    installer_fatal "desktop skeleton profile directory must not be a symlink: ${TARGET_ROOT}${DIR_ETC_SKEL_DESKTOP}/.profile.d"
  install -d -m 0700 ${TARGET_ROOT}${DIR_ETC_SKEL_DESKTOP}
  install -d -m 0755 ${TARGET_ROOT}${DIR_ETC_SKEL_DESKTOP}/.profile.d
  chown root:root ${TARGET_ROOT}${DIR_ETC_SKEL_DESKTOP} ${TARGET_ROOT}${DIR_ETC_SKEL_DESKTOP}/.profile.d
  chmod 0700 ${TARGET_ROOT}${DIR_ETC_SKEL_DESKTOP}
  chmod 0755 ${TARGET_ROOT}${DIR_ETC_SKEL_DESKTOP}/.profile.d
  stage_target_asset "$(installer_repo_file_value scripts/late/assets/etc/skel-desktop/.profile.installer-base)" __INSTALLER_PATH_DIR_ETC__/skel-desktop/.profile 0644
  stage_target_asset "$(installer_repo_file_value scripts/late/assets/etc/skel-desktop/.bash_profile.installer-base)" __INSTALLER_PATH_DIR_ETC__/skel-desktop/.bash_profile 0644
  stage_target_asset "$(installer_repo_file_value scripts/late/assets/etc/skel-desktop/.bashrc.installer-base)" __INSTALLER_PATH_DIR_ETC__/skel-desktop/.bashrc 0644
  stage_target_asset "$(installer_repo_file_value hooks/target/etc/skel-desktop/.dircolors)" __INSTALLER_PATH_DIR_ETC__/skel-desktop/.dircolors 0644
  stage_target_asset "$(installer_repo_file_value hooks/target/etc/skel-desktop/.vimrc)" __INSTALLER_PATH_DIR_ETC__/skel-desktop/.vimrc 0644
  chown root:root ${TARGET_ROOT}${DIR_ETC_SKEL_DESKTOP}/.profile ${TARGET_ROOT}${DIR_ETC_SKEL_DESKTOP}/.bash_profile ${TARGET_ROOT}${DIR_ETC_SKEL_DESKTOP}/.bashrc
  chown root:root \
    ${TARGET_ROOT}${DIR_ETC_SKEL_DESKTOP}/.dircolors \
    ${TARGET_ROOT}${DIR_ETC_SKEL_DESKTOP}/.vimrc
}

install_target_account_shell_assets() {
  : "${ACCOUNT_USERNAME:?ACCOUNT_USERNAME must be set}"
  : "${ACCOUNT_HOME:?ACCOUNT_HOME must be set}"
  installer_publish_primary_defaults desktop "$ACCOUNT_USERNAME" "$ACCOUNT_HOME"
}

account_home_managed_paths() {
  printf '%s\n' "${DIR_HOME_DESKTOP:-}"
  printf '%s\n' "${DIR_HOME_DOCUMENTS:-}"
  printf '%s\n' "${DIR_HOME_DOWNLOADS:-}"
  printf '%s\n' "${DIR_HOME_MUSIC:-}"
  printf '%s\n' "${DIR_HOME_PUBLIC:-}"
  printf '%s\n' "${DIR_HOME_PICTURES:-}"
  printf '%s\n' "${DIR_HOME_TEMPLATES:-}"
  printf '%s\n' "${DIR_HOME_VIDEOS:-}"
  printf '%s\n' "${DIR_HOME_WORKSPACE:-}"
  printf '%s\n' "${DIR_HOME_LOCAL_STATE:-}"
  if command -v installer_selected_class_reference_is_selected >__INSTALLER_PATH_DIR_DEV__/null 2>&1 &&
     installer_class_selected_any role/desktop/medium role/desktop/full 2>__INSTALLER_PATH_DIR_DEV__/null; then
    printf '%s\n' "${DIR_HOME_SYNCTHING:-}"
    printf '%s\n' "${DIR_HOME_SYNCTHING_STATE:-}"
  fi
}

ensure_target_account_home_ownership() {
  : "${ACCOUNT_USERNAME:?ACCOUNT_USERNAME must be set}"
  : "${ACCOUNT_HOME:?ACCOUNT_HOME must be set}"

  case "$ACCOUNT_USERNAME" in
    [abcdefghijklmnopqrstuvwxyz_]*)
      ;;
    *)
      installer_fatal "ACCOUNT_USERNAME must start with a lowercase letter or underscore"
      ;;
  esac
  case "$ACCOUNT_USERNAME" in
    *[!abcdefghijklmnopqrstuvwxyz0123456789_-]*)
      installer_fatal "ACCOUNT_USERNAME contains unsupported characters"
      ;;
  esac
  case "$ACCOUNT_HOME" in
    /*) ;;
    *)
      installer_fatal "ACCOUNT_HOME must be an absolute path"
      ;;
  esac
  case "$ACCOUNT_HOME" in
    /|*..*|*//*|*[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._/-]*)
      installer_fatal "ACCOUNT_HOME contains unsupported path syntax"
      ;;
  esac

  managed_paths_file=$(mktemp)
  account_home_managed_paths >"$managed_paths_file"
  set --
  while IFS= read -r managed_path; do
    [ -n "$managed_path" ] || continue
    set -- "$@" "$managed_path"
  done <"$managed_paths_file"
  rm -f "$managed_paths_file"

  # shellcheck disable=SC2016
  run_in_target "fix account home and home-subvolume ownership" __INSTALLER_PATH_DIR_BIN__/sh -c '
set -eu
account_user=$1
account_home=$2
shift 2

fatal() {
  printf "fatal: %s\n" "$*" >&2
  exit 1
}

case "$account_home" in
  /*) ;;
  *) fatal "account home must be absolute: $account_home" ;;
esac
case "$account_home" in
  /|*..*|*//*|*[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._/-]*)
    fatal "account home contains unsupported path syntax: $account_home"
    ;;
esac

uid=$(id -u "$account_user")
gid=$(id -g "$account_user")

install -d -m 0700 "$account_home"
chown "$uid:$gid" "$account_home"

for path in "$@"; do
  [ -n "$path" ] || continue
  case "$path" in
    "$account_home"/*) ;;
    *) fatal "managed home subvolume path is outside account home: $path" ;;
  esac
  rel=${path#"$account_home"/}
  cur=$account_home
  while :; do
    case "$rel" in
      */*)
        seg=${rel%%/*}
        rel=${rel#*/}
        ;;
      *)
        seg=$rel
        rel=
        ;;
    esac
    [ -n "$seg" ] || fatal "managed home path contains empty component: $path"
    cur="$cur/$seg"
    [ ! -L "$cur" ] || fatal "managed home path component is a symlink: $cur"
    install -d -m 0700 "$cur"
    chown "$uid:$gid" "$cur"
    [ -n "$rel" ] || break
  done
done

for path in "$account_home" "$@"; do
  [ -n "$path" ] || continue
  if [ "$path" = "$account_home" ]; then
    [ ! -L "$path" ] && [ -d "$path" ] || fatal "managed home path is not a directory: $path"
    owner=$(find -P "$path" -maxdepth 0 -printf "%U:%G")
    [ "$owner" = "$uid:$gid" ] || fatal "managed home path has owner $owner, expected $uid:$gid: $path"
    continue
  fi
  rel=${path#"$account_home"/}
  cur=$account_home
  while :; do
    case "$rel" in
      */*)
        seg=${rel%%/*}
        rel=${rel#*/}
        ;;
      *)
        seg=$rel
        rel=
        ;;
    esac
    cur="$cur/$seg"
    [ ! -L "$cur" ] && [ -d "$cur" ] || fatal "managed home path is not a directory: $cur"
    owner=$(find -P "$cur" -maxdepth 0 -printf "%U:%G")
    [ "$owner" = "$uid:$gid" ] || fatal "managed home path has owner $owner, expected $uid:$gid: $cur"
    [ -n "$rel" ] || break
  done
done
  ' sh \
    "$ACCOUNT_USERNAME" \
    "$ACCOUNT_HOME" \
    "$@"
}

install_target_account_sudoers() {
  : "${ACCOUNT_USERNAME:?ACCOUNT_USERNAME must be set}"

  case "$ACCOUNT_USERNAME" in
    [abcdefghijklmnopqrstuvwxyz_]*)
      ;;
    *)
      installer_fatal "ACCOUNT_USERNAME must start with a lowercase letter or underscore"
      ;;
  esac
  case "$ACCOUNT_USERNAME" in
    *[!abcdefghijklmnopqrstuvwxyz0123456789_-]*)
      installer_fatal "ACCOUNT_USERNAME contains unsupported characters for sudoers"
      ;;
  esac

  sudoers_dir=${TARGET_ROOT}${DIR_ETC}/sudoers.d
  sudoers_target="${sudoers_dir}/${ACCOUNT_USERNAME}"
  sudoers_tmp="${TMP_ENV_DIR}/account.sudoers.rendered"
  install -d -m 0750 "$sudoers_dir"
  installer_apply_scalar_placeholders \
    "$TMP_ENV_DIR/account.sudoers.tmpl" \
    "$sudoers_tmp" \
    ACCOUNT_USERNAME "$ACCOUNT_USERNAME"
  installer_assert_no_unresolved_installer_placeholders "$sudoers_tmp" "account sudoers template ${TMP_ENV_DIR}/account.sudoers.tmpl"
  install -m 0440 "$sudoers_tmp" "$sudoers_target"
  chown root:root "$sudoers_target"
}

configure_target_shared_account_access() {
  : "${ACCOUNT_USERNAME:?ACCOUNT_USERNAME must be set}"
  : "${ACCOUNT_DEFAULT_GROUPS:?ACCOUNT_DEFAULT_GROUPS must be set}"
  : "${DIR_UDEV_CONF_D:?DIR_UDEV_CONF_D must be set}"
  : "${FILE_UDEV_HARDENING_CONF:?FILE_UDEV_HARDENING_CONF must be set}"

  case "$ACCOUNT_USERNAME" in
    [abcdefghijklmnopqrstuvwxyz_]*)
      ;;
    *)
      installer_fatal "ACCOUNT_USERNAME must start with a lowercase letter or underscore"
      ;;
  esac
  case "$ACCOUNT_USERNAME" in
    *[!abcdefghijklmnopqrstuvwxyz0123456789_-]*)
      installer_fatal "ACCOUNT_USERNAME contains unsupported characters for shared account access"
      ;;
  esac

  # shellcheck disable=SC2016
  run_in_target "configure primary account access groups" __INSTALLER_PATH_DIR_BIN__/sh -c '
set -eu
account_user=$1
default_groups=$2

getent passwd "$account_user" >__INSTALLER_PATH_DIR_DEV__/null 2>&1 || {
  printf "fatal: primary account is missing from target passwd: %s\n" "$account_user" >&2
  exit 1
}
account_uid=$(id -u "$account_user")
account_gid=$(id -g "$account_user")
case "$account_uid:$account_gid" in
  0:*|65534:*|*:65534)
    printf "fatal: refusing unsafe primary account uid/gid mapping for %s: %s:%s\n" \
      "$account_user" "$account_uid" "$account_gid" >&2
    exit 1
    ;;
esac

getent group devops >__INSTALLER_PATH_DIR_DEV__/null 2>&1 || groupadd --system devops
required_groups="${default_groups} devops"
current_groups=$(id -nG "$account_user")
missing_groups=

for group_name in $required_groups; do
  case "$group_name" in
    [abcdefghijklmnopqrstuvwxyz_]*)
      ;;
    *)
      printf "fatal: invalid primary account group name: %s\n" "$group_name" >&2
      exit 1
      ;;
  esac
  case "$group_name" in
    *[!abcdefghijklmnopqrstuvwxyz0123456789_-]*)
      printf "fatal: invalid primary account group name: %s\n" "$group_name" >&2
      exit 1
      ;;
  esac
  getent group "$group_name" >__INSTALLER_PATH_DIR_DEV__/null 2>&1 || {
    printf "fatal: required primary account group is missing: %s\n" "$group_name" >&2
    exit 1
  }
  case " $current_groups " in
    *" $group_name "*) ;;
    *) missing_groups="${missing_groups:+$missing_groups,}$group_name" ;;
  esac
done

if [ -n "$missing_groups" ]; then
  usermod -a -G "$missing_groups" -- "$account_user"
  current_groups=$(id -nG "$account_user")
fi

for group_name in $required_groups; do
  case " $current_groups " in
    *" $group_name "*) ;;
    *)
      printf "fatal: primary account group assignment failed for %s: missing %s\n" \
        "$account_user" "$group_name" >&2
      exit 1
      ;;
  esac
done

for authentication_path in __INSTALLER_PATH_DIR_ETC__/shadow __INSTALLER_PATH_DIR_USR_SBIN__/unix_chkpwd; do
  [ -f "$authentication_path" ] && [ ! -L "$authentication_path" ] || {
    printf "fatal: required authentication path must be a direct regular file: %s\n" \
      "$authentication_path" >&2
    exit 1
  }
done
helper_package=$(dpkg-query -S __INSTALLER_PATH_DIR_USR_SBIN__/unix_chkpwd 2>__INSTALLER_PATH_DIR_DEV__/null) || {
  printf "fatal: unix_chkpwd is not owned by an installed package\n" >&2
  exit 1
}
printf "%s\n" "$helper_package" |
  grep -Eq "^libpam-modules-bin(:[^:[:space:]]+)?: __INSTALLER_PATH_DIR_USR_SBIN__/unix_chkpwd$" || {
    printf "fatal: unix_chkpwd has an unexpected package owner: %s\n" \
      "$helper_package" >&2
    exit 1
  }
shadow_group_entry=$(getent group shadow) || {
  printf "fatal: required shadow group is missing\n" >&2
  exit 1
}
shadow_gid=$(printf "%s\n" "$shadow_group_entry" | cut -d: -f3)
case "$shadow_gid" in
  ""|*[!0-9]*)
    printf "fatal: shadow group has an invalid gid: %s\n" "$shadow_gid" >&2
    exit 1
    ;;
esac

# Debian pam_unix deliberately uses the narrow shadow-group helper
# privilege chain. Reconcile package metadata here so graphical PAM clients
# can obtain the password hash without granting them direct shadow access.
chown root:shadow -- __INSTALLER_PATH_DIR_ETC__/shadow __INSTALLER_PATH_DIR_USR_SBIN__/unix_chkpwd
chmod 0640 -- __INSTALLER_PATH_DIR_ETC__/shadow
chmod 2755 -- __INSTALLER_PATH_DIR_USR_SBIN__/unix_chkpwd

shadow_metadata=$(find -P __INSTALLER_PATH_DIR_ETC__/shadow -maxdepth 0 -printf "%U:%G:%m")
[ "$shadow_metadata" = "0:${shadow_gid}:640" ] || {
  printf "fatal: __INSTALLER_PATH_DIR_ETC__/shadow metadata is unsafe: %s\n" "$shadow_metadata" >&2
  exit 1
}
helper_metadata=$(find -P __INSTALLER_PATH_DIR_USR_SBIN__/unix_chkpwd -maxdepth 0 -printf "%U:%G:%m")
[ "$helper_metadata" = "0:${shadow_gid}:2755" ] || {
  printf "fatal: __INSTALLER_PATH_DIR_USR_SBIN__/unix_chkpwd metadata is unsafe: %s\n" \
    "$helper_metadata" >&2
  exit 1
}

for root_owned_path in / __INSTALLER_PATH_DIR_ETC__ __INSTALLER_PATH_DIR_USR__ __INSTALLER_PATH_DIR_USR__/bin __INSTALLER_PATH_DIR_ETC__/passwd __INSTALLER_PATH_DIR_ETC__/group __INSTALLER_PATH_DIR_ETC__/sudo.conf; do
  [ -e "$root_owned_path" ] || {
    printf "fatal: required root-owned target path is missing: %s\n" "$root_owned_path" >&2
    exit 1
  }
  root_owned_ids=$(find -P "$root_owned_path" -maxdepth 0 -printf "%U:%G")
  [ "$root_owned_ids" = 0:0 ] || {
    printf "fatal: target path must be owned by root:root, found %s: %s\n" \
      "$root_owned_ids" "$root_owned_path" >&2
    exit 1
  }
done

sudo_metadata=$(find -P __INSTALLER_PATH_DIR_USR_BIN__/sudo -maxdepth 0 -printf "%U:%G:%m")
case "$sudo_metadata" in
  0:0:[4567][0-7][0-7][0-7])
    ;;
  *)
    printf "fatal: __INSTALLER_PATH_DIR_USR_BIN__/sudo must be root-owned with setuid enabled, found %s\n" \
      "$sudo_metadata" >&2
    exit 1
    ;;
esac

printf "account_access user=%s uid=%s gid=%s groups=%s\n" \
  "$account_user" "$account_uid" "$account_gid" "$current_groups"
' sh "$ACCOUNT_USERNAME" "$ACCOUNT_DEFAULT_GROUPS"

  install -d -m 0755 "${TARGET_ROOT}${DIR_UDEV_CONF_D}" "${TARGET_ROOT}${DIR_UDEV_RULES}"
  stage_target_asset "$(installer_repo_file_value hooks/target/etc/udev/udev.conf.d/90-hardening.conf)" "${FILE_UDEV_HARDENING_CONF}" 0644
}
