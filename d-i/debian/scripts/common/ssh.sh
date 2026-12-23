#!/bin/sh

validate_target_ssh_user() {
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
      installer_fatal "ACCOUNT_USERNAME contains unsupported characters for SSH provisioning"
      ;;
  esac
  case "$ACCOUNT_HOME" in
    /*) ;;
    *)
      installer_fatal "ACCOUNT_HOME must be an absolute path for SSH provisioning"
      ;;
  esac
  case "$ACCOUNT_HOME" in
    /|*..*|*//*|*[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._/-]*)
      installer_fatal "ACCOUNT_HOME contains unsupported path syntax for SSH provisioning"
      ;;
  esac
}

validate_ssh_public_key_file() {
  key_file=$1
  key_count=0
  key_line=

  while IFS= read -r line || [ -n "$line" ]; do
    trimmed_line=$(printf '%s' "$line" | sed 's/[[:space:]]*#.*$//; s/^[[:space:]]*//; s/[[:space:]]*$//')
    [ -n "$trimmed_line" ] || continue
    key_count=$((key_count + 1))
    [ "$key_count" -le 1 ] || break
    key_line=$trimmed_line
  done <"$key_file"

  if [ "$key_count" -ne 1 ]; then
    installer_fatal "SSH public key source must contain exactly one key"
  fi

  # shellcheck disable=SC2086
  set -- $key_line
  [ "$#" -ge 2 ] || installer_fatal "SSH public key must be a single ssh-ed25519 public key without authorized_keys options"
  [ "$1" = "ssh-ed25519" ] || installer_fatal "SSH public key must be a single ssh-ed25519 public key without authorized_keys options"
  case "$2" in
    ''|*[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=]*)
      installer_fatal "SSH public key must be a single ssh-ed25519 public key without authorized_keys options"
      ;;
  esac
  [ "${#2}" -le 2048 ] || installer_fatal "SSH public key must be a single ssh-ed25519 public key without authorized_keys options"
}

write_authorized_keys_from_public_key() {
  key_file=$1
  dest=$2
  key_line=

  while IFS= read -r line || [ -n "$line" ]; do
    trimmed_line=$(printf '%s' "$line" | sed 's/[[:space:]]*#.*$//; s/^[[:space:]]*//; s/[[:space:]]*$//')
    [ -n "$trimmed_line" ] || continue
    key_line=$trimmed_line
    break
  done <"$key_file"
  [ -n "$key_line" ] || installer_fatal "SSH public key source did not contain a usable key"
  # shellcheck disable=SC2086
  set -- $key_line
  printf '%s %s\n' "$1" "$2" >"$dest"
  chmod 0600 "$dest"
}

# Resolve only the initrd root input or a member of the authenticated payload.
# Missing keys are an expected pending-authorization state, never a fetch error.
installer_stage_lan_public_key() (
  set -eu
  key_destination=$1
  key_source=${FILE_INSTALLER_SSH_LAN_PUBLIC_KEY:?initrd LAN public key interface required}
  if [ "$key_source" = /lan_ed25519.pub ]; then
    key_source=$(installer_secret_asset_path lan_ed25519.pub) || exit 2
  fi
  if [ ! -e "$key_source" ] && [ ! -L "$key_source" ]; then
    key_payload=$(installer_repo_file_value ssh/lan_ed25519.pub) || exit "$?"
    key_seed=$(installer_seed_base "") || exit "$?"
    key_source=$(installer_seed_cache_path "$key_seed" "$key_payload") || exit "$?"
  fi
  if [ ! -e "$key_source" ] && [ ! -L "$key_source" ]; then
    installer_info 'LAN SSH public key absent from initrd and payload; key authorization remains pending'
    exit 1
  fi
  # The metadata check uses real BusyBox interfaces, not stat or target tools.
  if ! preseed_env_check_file "$key_source"; then
    installer_warn 'LAN SSH public key input is unsafe; no key installed'
    exit 1
  fi
  key_bytes=$(wc -c <"$key_source") || exit 2
  if [ "$key_bytes" -gt "${SSH_PUBLIC_KEY_MAX_BYTES:-4096}" ]; then
    installer_warn 'LAN SSH public key exceeds its bound; no key installed'
    exit 1
  fi
  cp "$key_source" "$key_destination" && chmod 0600 "$key_destination" || exit 2
  if ! (validate_ssh_public_key_file "$key_destination"); then
    rm -f "$key_destination"
    installer_warn 'LAN SSH public key is invalid; no key installed'
    exit 1
  fi
  # Remove only the optional key comment. The target checks the binary key too.
  key_normalized="${key_destination}.normalized"
  write_authorized_keys_from_public_key "$key_destination" "$key_normalized" || exit 2
  mv -f "$key_normalized" "$key_destination"
)

provision_target_lan_ssh_key() (
  set -eu
  key_user=$1
  key_work=$(mktemp -d "${DIR_INSTALLER_LATE_ENV}/ssh-key.XXXXXX") || exit "$?"
  key_target_stage=
  trap 'rm -rf "$key_work"; if [ -n "$key_target_stage" ]; then rm -rf "$key_target_stage"; fi' 0
  trap 'exit 129' HUP; trap 'exit 130' INT; trap 'exit 143' TERM
  if installer_stage_lan_public_key "$key_work/public"; then
    :
  else
    key_status=$?
    [ "$key_status" -eq 1 ] && exit 0
    exit "$key_status"
  fi
  key_target_stage=$(mktemp -d "${TARGET_ROOT}${DIR_TMP}/ssh-authorize.XXXXXX") || exit "$?"
  chmod 0700 "$key_target_stage"
  key_target_input="$key_target_stage/key.pub"
  cp "$key_work/public" "$key_target_input"
  chmod 0600 "$key_target_input"
  # The target is offline. Use the existing shell boundary and native OpenSSH
  # validation, then atomically append without replacing unrelated keys.
  # shellcheck disable=SC2016
  run_in_target 'add the LAN public key to the primary user authorized_keys' /bin/sh -eu -c '
account_user=$1
input=$2
home_root=$3
record=$(getent passwd "$account_user")
IFS=: read -r name password uid gid gecos account_home account_shell <<EOF
$record
EOF
[ "$name" = "$account_user" ] && [ "$uid" -ge 1000 ]
[ "$account_home" = "$home_root/$account_user" ]
[ -d "$account_home" ] && [ ! -L "$account_home" ]
IFS= read -r key <"$input"
if ! /usr/bin/ssh-keygen -l -f "$input" >/dev/null 2>&1; then
  printf "%s\n" "LAN SSH key is invalid; authorization remains pending" >&2
  exit 0
fi
ssh_directory="$account_home/.ssh"
authorized_keys="$ssh_directory/authorized_keys"
[ ! -L "$ssh_directory" ] && [ ! -L "$authorized_keys" ]
install -d -m 0700 -o "$uid" -g "$gid" "$ssh_directory"
if [ -e "$authorized_keys" ]; then
  [ -f "$authorized_keys" ] && [ ! -L "$authorized_keys" ]
  # This command executes inside the installed target, not d-i.
  [ "$(/usr/bin/find -P "$authorized_keys" -maxdepth 0 -printf "%U:%n")" = "$uid:1" ]
  [ "$(wc -c <"$authorized_keys")" -le 65536 ]
fi
if [ -f "$authorized_keys" ] && grep -Fqx -- "$key" "$authorized_keys"; then
  chmod 0600 "$authorized_keys"
  chown "$uid:$gid" "$authorized_keys"
else
  candidate=$(mktemp "$ssh_directory/.authorized_keys.XXXXXX")
  cleanup_authorized_key() { rm -f "$candidate"; }
  trap cleanup_authorized_key 0
  if [ -f "$authorized_keys" ]; then
    cat "$authorized_keys" >"$candidate"
    [ ! -s "$candidate" ] || printf "\n" >>"$candidate"
  fi
  printf "%s\n" "$key" >>"$candidate"
  [ "$(wc -c <"$candidate")" -le 65536 ]
  chmod 0600 "$candidate"
  chown "$uid:$gid" "$candidate"
  mv -f "$candidate" "$authorized_keys"
fi
' sh "$key_user" "${key_target_input#"$TARGET_ROOT"}" "$DIR_HOME"
)

# Offline activation only; masks prevent package-created enablement bypassing a
# false profile policy. /dev/null is systemd's immutable mask interface.
stage_target_ssh_disabled() {
  for ssh_unit in ssh.service ssh.socket; do
    unstage_target_systemd_unit_enabled "$ssh_unit" system
    ssh_mask="${TARGET_ROOT}${DIR_SYSTEMD_SYSTEM}/$ssh_unit"
    installer_apt_safe_path "${ssh_mask%/*}" || installer_fatal 'unsafe SSH unit ancestry'
    install -d -m 0755 "${ssh_mask%/*}"
    if [ -L "$ssh_mask" ]; then
      [ "$(readlink "$ssh_mask")" = "${DIR_DEV}/null" ] || installer_fatal 'competing SSH unit override'
    elif [ -e "$ssh_mask" ]; then
      installer_fatal 'SSH unit override is not a mask'
    else
      ln -s "${DIR_DEV}/null" "$ssh_mask"
    fi
  done
}

render_ssh_template() {
  src=$1
  dest=$2
  mode=$3
  fqdn="${SYSTEM_HOSTNAME}.${SYSTEM_DOMAIN}"

  installer_apply_scalar_placeholders "$src" "$dest" \
    ACCOUNT_USERNAME "$ACCOUNT_USERNAME" \
    ACCOUNT_HOME "$ACCOUNT_HOME" \
    SSH_PORT "$SSH_PORT" \
    SSH_SERVER_CIDR_ALLOW "$SSH_SERVER_CIDR_ALLOW" \
    SSH_SERVER_USER_ALLOW "$SSH_SERVER_USER_ALLOW" \
    SSH_SERVER_LISTEN_ADDRESS_ETHERNET "$SSH_SERVER_LISTEN_ADDRESS_ETHERNET" \
    SSH_SERVER_LISTEN_ADDRESS_WIFI_LINE "$SSH_SERVER_LISTEN_ADDRESS_WIFI_LINE" \
    SYSTEM_HOSTNAME "$SYSTEM_HOSTNAME" \
    SYSTEM_DOMAIN "$SYSTEM_DOMAIN" \
    SYSTEM_FQDN "$fqdn"
  installer_assert_no_unresolved_installer_placeholders "$dest" "SSH template ${src}"
  chmod "$mode" "$dest"
}

validate_ssh_server_profile_context() {
  ssh_cidr=${SSH_SERVER_CIDR_ALLOW:-}
  ssh_cidr_address=${ssh_cidr%/*}
  ssh_cidr_prefix=${ssh_cidr#*/}
  case "$ssh_cidr" in
    */*) ;;
    *) installer_fatal "SSH_SERVER_CIDR_ALLOW must be an IPv4 CIDR" ;;
  esac
  case "$ssh_cidr" in
    ''|*[!0123456789./]*) installer_fatal "SSH_SERVER_CIDR_ALLOW contains unsupported characters" ;;
  esac
  case "$ssh_cidr_prefix" in
    ''|*[!0-9]*) installer_fatal "SSH_SERVER_CIDR_ALLOW has an invalid prefix" ;;
  esac
  [ "$ssh_cidr_prefix" -le 32 ] ||
    installer_fatal "SSH_SERVER_CIDR_ALLOW prefix must be in range 0..32"
  printf '%s\n' "$ssh_cidr_address" | awk -F. '
    NF != 4 { exit 1 }
    { for (i = 1; i <= 4; i++) if ($i !~ /^[0-9]+$/ || $i > 255) exit 1 }
  ' || installer_fatal "SSH_SERVER_CIDR_ALLOW must contain a valid IPv4 address"

  case "${SSH_SERVER_USER_ALLOW:-}" in
    ''|*[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-]*)
      installer_fatal "SSH_SERVER_USER_ALLOW contains unsupported username characters" ;;
  esac
  [ "$SSH_SERVER_USER_ALLOW" = "$ACCOUNT_USERNAME" ] ||
    installer_fatal "SSH_SERVER_USER_ALLOW must match the provisioned account username"
}

ssh_ipv4_increment() {
  ssh_base_address=$1
  printf '%s\n' "$ssh_base_address" | awk -F. '
    NF != 4 { exit 1 }
    { for (i = 1; i <= 4; i++) if ($i !~ /^[0-9]+$/ || $i > 255) exit 1 }
    { value = (($1 * 256 + $2) * 256 + $3) * 256 + $4 + 1 }
    value > 4294967295 { exit 1 }
    { printf "%d.%d.%d.%d\n", int(value / 16777216) % 256,
        int(value / 65536) % 256, int(value / 256) % 256, value % 256 }
  '
}

resolve_ssh_server_listen_addresses() {
  ssh_server_base_address=${MANAGED_NETWORK_IPV4_ADDRESS:-}
  if [ -z "$ssh_server_base_address" ] && command -v network_answer_value >/dev/null 2>&1; then
    ssh_server_base_address=$(network_answer_value netcfg/get_ipaddress ip 2>/dev/null || true)
  fi
  [ -n "$ssh_server_base_address" ] ||
    installer_fatal "static IPv4 address is required before enabling the SSH server"
  printf '%s\n' "$ssh_server_base_address" | awk -F. '
    NF == 4 { for (i = 1; i <= 4; i++) if ($i !~ /^[0-9]+$/ || $i > 255) exit 1; next }
    { exit 1 }
  ' || installer_fatal "managed static IPv4 address is invalid for SSH ListenAddress"

  SSH_SERVER_LISTEN_ADDRESS_ETHERNET=$ssh_server_base_address
  ssh_server_wifi_address=
  SSH_SERVER_LISTEN_ADDRESS_WIFI_LINE='# Wi-Fi ListenAddress omitted: no managed Wi-Fi link'
  ssh_server_link_types=
  if command -v target_managed_network_link_types >/dev/null 2>&1; then
    ssh_server_link_types=$(target_managed_network_link_types 2>/dev/null || true)
  fi
  case " $ssh_server_link_types " in
    *" wifi "*)
      ssh_server_wifi_address=$(ssh_ipv4_increment "$ssh_server_base_address") ||
        installer_fatal "managed static IPv4 address cannot derive the Wi-Fi ListenAddress"
      SSH_SERVER_LISTEN_ADDRESS_WIFI_LINE="ListenAddress ${ssh_server_wifi_address}"
      ;;
  esac
}

validate_ssh_template_context() {
  case "${SSH_PORT:-}" in
    ''|*[!0-9]*)
      installer_fatal "SSH_PORT is not safe for SSH template rendering"
      ;;
  esac
  [ "$SSH_PORT" -ge 1 ] && [ "$SSH_PORT" -le 65535 ] || {
    installer_fatal "SSH_PORT must be in range 1..65535"
  }
  case "$SYSTEM_HOSTNAME" in
    ''|*[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-]*|-*|*-)
      installer_fatal "SYSTEM_HOSTNAME is not safe for SSH template rendering"
      ;;
  esac
  case "$SYSTEM_DOMAIN" in
    ''|*[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.-]*|.*|*.|*..*)
      installer_fatal "SYSTEM_DOMAIN is not safe for SSH template rendering"
      ;;
  esac
  validate_ssh_server_profile_context
  resolve_ssh_server_listen_addresses
}

xssh_helpers_role_selected() {
  if ! command -v installer_selected_class_reference_is_selected >/dev/null 2>&1; then
    installer_fatal "installer class selection helpers are unavailable for xssh helper staging"
  fi

  [ "${INSTALLER_HOST_VARIANT:-}" = desktop ]
}

render_ssh_user_config_template() {
  src=$1
  dest=$2
  mode=$3

  installer_apply_scalar_placeholders "$src" "$dest" \
    ACCOUNT_USERNAME "$ACCOUNT_USERNAME" \
    ACCOUNT_HOME "$ACCOUNT_HOME" \
    DIR_DATA_PKI "$DIR_DATA_PKI"
  installer_assert_no_unresolved_installer_placeholders "$dest" "SSH user template ${src}"
  chmod "$mode" "$dest"
}

stage_target_xssh_helpers() {
  xssh_helpers_role_selected || return 0

  if ! test_in_target dpkg-query -s openssh-client >/dev/null; then
    installer_fatal "openssh-client must be preinstalled by pkgsel when xssh helper staging is enabled"
  fi

  [ -z "${BOOTSTRAP_PREPARED_SOURCE_ROOT:-}" ] || installer_profile_batch_begin xssh-policy || return $?
  stage_target_asset "$(installer_repo_file_value hooks/target/usr/local/lib/common/python3/dist-packages/managed_xssh.py)" "${DIR_PYTHON3_SITE_PACKAGES}/managed_xssh.py" 0644
  stage_target_asset "$(installer_repo_file_value hooks/target/usr/local/bin/common/xssh-send)" "${FILE_XSSH_SEND}" 0755
  stage_target_asset "$(installer_repo_file_value hooks/target/usr/local/bin/common/xssh-retrieve)" "${FILE_XSSH_RETRIEVE}" 0755
  [ -z "${BOOTSTRAP_PREPARED_SOURCE_ROOT:-}" ] || installer_profile_batch_finish || return $?
}

provision_target_ssh_client() {
  xssh_helpers_role_selected || return 0

  : "${SSH_USER_CONFIG_SOURCE:?SSH_USER_CONFIG_SOURCE must be set}"
  : "${SSH_USER_CONFIG_TARGET:?SSH_USER_CONFIG_TARGET must be set}"

  validate_target_ssh_user

  if ! test_in_target dpkg-query -s openssh-client >/dev/null; then
    installer_fatal "openssh-client must be preinstalled by pkgsel when SSH client provisioning is enabled"
  fi

  case "$SSH_USER_CONFIG_TARGET" in
    "${ACCOUNT_HOME}/.ssh/config") ;;
    *)
      installer_fatal "SSH_USER_CONFIG_TARGET must be ${ACCOUNT_HOME}/.ssh/config"
      ;;
  esac

  ssh_tmp="${TMP_ENV_DIR}/ssh-client"
  ssh_stage="/tmp/install-ssh-client.$$"
  target_ssh_stage="${TARGET_ROOT}${ssh_stage}"
  install -d -m 0700 "$ssh_tmp" "$target_ssh_stage"
  fetch_ssh_asset "$SSH_USER_CONFIG_SOURCE" "$ssh_tmp/user_config"
  render_ssh_user_config_template "$ssh_tmp/user_config" "$target_ssh_stage/user_config.rendered" 0600

  # shellcheck disable=SC2016
  run_in_target "install managed SSH client config" /bin/sh -c '
set -eu
account_user=$1
account_home=$2
user_config_target=$3
stage=$4

uid=$(id -u "$account_user")
gid=$(id -g "$account_user")

install -d -m 0700 "$account_home"
install -d -m 0700 "$account_home/.ssh"
install -m 0600 "$stage/user_config.rendered" "$user_config_target"
chown "$uid:$gid" "$account_home" "$account_home/.ssh" "$user_config_target"
rm -rf "$stage"
' sh "$ACCOUNT_USERNAME" "$ACCOUNT_HOME" "$SSH_USER_CONFIG_TARGET" "$ssh_stage"
}

provision_target_ssh_server() {
  if [ "${SSH_SERVER_ENABLED:-false}" != true ]; then
    stage_target_ssh_disabled
    return 0
  fi


  : "${SSHD_CONFIG_SOURCE:?SSHD_CONFIG_SOURCE must be set}"
  : "${SSH_USER_CONFIG_SOURCE:?SSH_USER_CONFIG_SOURCE must be set}"
  : "${SSH_AUTHORIZED_KEYS_TARGET:?SSH_AUTHORIZED_KEYS_TARGET must be set}"
  : "${SSH_USER_CONFIG_TARGET:?SSH_USER_CONFIG_TARGET must be set}"

  if ! command -v in-target >/dev/null 2>&1; then
    installer_fatal "in-target is unavailable during SSH provisioning"
  fi

  validate_target_ssh_user
  validate_ssh_template_context

  ssh_tmp="${TMP_ENV_DIR}/ssh"
  install -d -m 0700 "$ssh_tmp"
  fetch_ssh_asset "$SSHD_CONFIG_SOURCE" "$ssh_tmp/sshd_config"

  if ! test_in_target dpkg-query -s openssh-server >/dev/null; then
    installer_fatal "openssh-server must be preinstalled by pkgsel when SSH server provisioning is enabled"
  fi
  run_in_target "generate SSH host keys" /usr/bin/ssh-keygen -A

  case "$SSH_AUTHORIZED_KEYS_TARGET" in
    "${ACCOUNT_HOME}/.ssh/authorized_keys") ;;
    *)
      installer_fatal "SSH_AUTHORIZED_KEYS_TARGET must be ${ACCOUNT_HOME}/.ssh/authorized_keys"
      ;;
  esac
  case "$SSH_USER_CONFIG_TARGET" in
    "${ACCOUNT_HOME}/.ssh/config") ;;
    *)
      installer_fatal "SSH_USER_CONFIG_TARGET must be ${ACCOUNT_HOME}/.ssh/config"
      ;;
  esac

  ssh_stage="/tmp/install-ssh.$$"
  target_ssh_stage="${TARGET_ROOT}${ssh_stage}"
  install -d -m 0700 "$target_ssh_stage"
  render_ssh_template "$ssh_tmp/sshd_config" "$target_ssh_stage/sshd_config" 0644

  # shellcheck disable=SC2016
  run_in_target "install SSH configuration and keys" /bin/sh -c '
set -eu
account_user=$1
account_home=$2
authorized_keys_target=$3
stage=$4

uid=$(id -u "$account_user")
gid=$(id -g "$account_user")
usermod -d "$account_home" "$account_user"

install -d -m 0755 /etc/ssh
if [ -f /etc/ssh/sshd_config ] && [ ! -f /etc/ssh/sshd_config.install.orig ]; then
  cp -p /etc/ssh/sshd_config /etc/ssh/sshd_config.install.orig
fi
install -m 0644 "$stage/sshd_config" /etc/ssh/sshd_config

rm -rf "$stage"
' sh "$ACCOUNT_USERNAME" "$ACCOUNT_HOME" "$SSH_AUTHORIZED_KEYS_TARGET" "$ssh_stage"

  provision_target_lan_ssh_key "$ACCOUNT_USERNAME"

  if command -v stage_target_systemd_unit_enabled >/dev/null 2>&1 &&
    command -v target_unit_exists >/dev/null 2>&1; then
    if target_unit_exists ssh.service && target_unit_exists ssh.socket; then
      # Wi-Fi's configured address is always Ethernet +1. The interface need
      # not have that address assigned while disconnected or suppressed by
      # Ethernet preference. FreeBind keeps both explicit listeners at boot.
      # The packaged Debian sshd consumes systemd's listening descriptors.
      ssh_socket_wifi_line='# No managed Wi-Fi listener'
      if [ -n "$ssh_server_wifi_address" ]; then
        ssh_socket_wifi_line="ListenStream=${ssh_server_wifi_address}:${SSH_PORT}"
      fi
      write_target_file "${DIR_SYSTEMD_SYSTEM_SSH_SOCKET_DROPIN}/40-managed-listeners.conf" 0644 <<EOF
[Socket]
ListenStream=
ListenStream=${SSH_SERVER_LISTEN_ADDRESS_ETHERNET}:${SSH_PORT}
${ssh_socket_wifi_line}
FreeBind=yes
EOF
      for ssh_unit in ssh.service ssh.socket; do
        ssh_mask="${TARGET_ROOT}${DIR_SYSTEMD_SYSTEM}/$ssh_unit"
        if [ -L "$ssh_mask" ] && [ "$(readlink "$ssh_mask")" = "${DIR_DEV}/null" ]; then rm -f "$ssh_mask"; fi
      done
      stage_target_systemd_unit_enabled ssh.socket system
      # Debian's socket activation guidance requires ssh.service to be
      # disabled when ssh.socket is enabled. Otherwise sshd starts at boot
      # and attempts the same explicit binds itself, defeating FreeBind.
      command -v unstage_target_systemd_unit_enabled >/dev/null 2>&1 ||
        installer_fatal "systemd unstage helper is unavailable for SSH socket activation"
      unstage_target_systemd_unit_enabled ssh.service system
    else
      installer_fatal "packaged ssh.service and ssh.socket units are required during SSH server provisioning"
    fi
  else
    installer_fatal "systemd staging helpers are unavailable during SSH server provisioning"
  fi
}

# Subshell: tracing is disabled before reading any secret; neither the caller's
# environment nor generated account.env ever receives the passphrase. The
# normal run_in_target wrapper redirects stdin to /dev/null, so use a direct
# chroot here with a clean environment and a private pipe instead.
managed_git_ssh_target_action() (
  set +x
  set +v
  set -eu
  umask 077
  [ "$#" -ge 1 ] || exit 64
  action=$1
  shift
  case "$action" in provision|seal|clone-codex|clone-obsidian|clone-netscape) ;; *) exit 64 ;; esac
  case "$action:${INSTALLER_HOST_VARIANT:-}" in
    clone-obsidian:desktop|clone-netscape:desktop) ;;
    clone-obsidian:*|clone-netscape:*) installer_fatal 'Obsidian and browser clones require a desktop role' ;;
  esac
  target=${INSTALLER_TARGET_DIR:-${TARGET_ROOT}}
  # This common helper also runs from standalone add-on hooks. It must not
  # depend on late/core.sh's theme-aware fetch_hook wrapper.
  command -v fetch_hook_file >/dev/null 2>&1 ||
    installer_fatal "shared SSH asset fetch helper is unavailable"
  case "$target" in
    /*) ;;
    *) installer_fatal "private SSH target must be an absolute directory" ;;
  esac
  case "$target" in
    /|*//*|*/../*|*/..|*/./*|*/.)
      installer_fatal "private SSH target must be a normalized non-root directory" ;;
  esac
  target=${target%/}
  [ -d "$target" ] && [ ! -L "$target" ] &&
    [ -d "$target/tmp" ] && [ ! -L "$target/tmp" ] ||
    installer_fatal "private SSH target and its /tmp must be real directories"
  validate_target_ssh_user || exit 1
  # Fixed source contract: do not permit a seed URL or target-side substitute.
  [ "${GIT_SSH_PRIVATE_KEY_INITRD:-/git_ed25519}" = /git_ed25519 ] &&
    [ "${GIT_SSH_PUBLIC_KEY_INITRD:-/git_ed25519.pub}" = /git_ed25519.pub ] ||
    installer_fatal "Git SSH inputs must use the fixed private initrd paths"
  git_private_source=$(installer_secret_asset_path git_ed25519) ||
    installer_fatal 'unsafe profile-specific Git SSH key selection'
  git_public_source=$(installer_secret_asset_path git_ed25519.pub) ||
    installer_fatal 'unsafe profile-specific Git SSH public key selection'
  preseed_env_check_file "$git_private_source" || installer_fatal "missing/unsafe private Git SSH key"
  preseed_env_check_file "$git_public_source" || installer_fatal "missing/unsafe private Git SSH public key"
  [ "$(wc -c <"$git_private_source")" -le 16384 ] || installer_fatal "Git SSH private key exceeds size limit"
  [ "$(wc -c <"$git_public_source")" -le 4096 ] || installer_fatal "Git SSH public key exceeds size limit"
  validate_ssh_public_key_file "$git_public_source" || exit 1
  stage=$(mktemp -d "${target}/tmp/git-ssh.XXXXXX") ||
    installer_fatal "cannot allocate private Git SSH staging directory"
  own_proc=0
  own_dev=0
  managed_ssh_cleanup() {
    saved_status=$?
    trap - 0
    if [ "$saved_status" -eq 76 ] || [ -e "$stage/cleanup-outcome-unknown" ]; then
      unset secret
      printf '%s\n' "SSH cleanup outcome unknown; staging and owned runtime mounts retained: $stage" >&2
      exit 76
    fi
    rm -rf -- "$stage" || { [ "$saved_status" -ne 0 ] || saved_status=1; }
    unset secret
    if [ "$own_proc" -eq 1 ]; then
      umount "${target}/proc" || { [ "$saved_status" -ne 0 ] || saved_status=1; }
    fi
    if [ "$own_dev" -eq 1 ]; then
      umount "${target}/dev" || { [ "$saved_status" -ne 0 ] || saved_status=1; }
    fi
    exit "$saved_status"
  }
  trap managed_ssh_cleanup 0
  trap 'exit 129' 1
  trap 'exit 130' 2
  trap 'exit 143' 15
  # Clear inherited special bits as well as ordinary permissions. Python
  # requires an exact root-owned 0700 stage, including on a setgid /tmp.
  chmod 0700 "$stage" && chmod a-s "$stage" ||
    installer_fatal "cannot secure private Git SSH staging directory"
  stage_metadata=$(installer_metadata_value "$stage" uid_gid_mode) ||
    installer_fatal "cannot inspect private Git SSH staging directory"
  # A setgid parent may contribute a non-root group; 0700 excludes that group.
  case "$stage_metadata" in
    0:*:700) ;;
    *) installer_fatal "private Git SSH staging directory must be root-owned mode 0700" ;;
  esac
  # Fetch and verify ALL inputs before mounting or executing anything in the
  # target. Explicit guards are essential: callers use this function in ||
  # lists, where POSIX shells ignore errexit even after a local set -e.
  for ssh_install_asset in ssh-install.py ssh-install-askpass clone.conf.tmpl; do
    ssh_install_source=$(installer_repo_asset_path DIR_SCRIPTS_LATE_SSH "$ssh_install_asset") ||
      installer_fatal "cannot resolve private SSH asset: $ssh_install_asset"
    (fetch_hook_file "$ssh_install_source" "$stage/$ssh_install_asset") ||
      installer_fatal "cannot fetch private SSH asset: $ssh_install_asset"
    [ -f "$stage/$ssh_install_asset" ] && [ -s "$stage/$ssh_install_asset" ] &&
      [ ! -L "$stage/$ssh_install_asset" ] ||
      installer_fatal "missing or unsafe private SSH asset: $ssh_install_asset"
    case "$ssh_install_asset" in *.tmpl) ssh_install_mode=0600 ;; *) ssh_install_mode=0700 ;; esac
    chmod "$ssh_install_mode" "$stage/$ssh_install_asset" ||
      installer_fatal "cannot secure private SSH asset: $ssh_install_asset"
  done
  install -m 0600 "$git_private_source" "$stage/private" &&
    install -m 0600 "$git_public_source" "$stage/public" ||
    installer_fatal "cannot stage the private initrd Git SSH identity"
  secret=$(installer_cmdline_password_value git_ssh_passphrase) ||
    installer_fatal "git_ssh_passphrase or PRESEED_GIT_SSH_PASSPHRASE is required in installer credential input"
  case "$secret" in ''|*[![:print:]]*) installer_fatal "Git SSH passphrase must be nonempty printable single-line text" ;; esac
  [ "${#secret}" -le 4096 ] || installer_fatal "Git SSH passphrase exceeds size limit"
  # in-target normally manages these mounts, but its debconf/logging bridge is
  # deliberately bypassed for the private stdin pipe. Mount only missing paths
  # and remove only mounts owned by this action; preserve installer mounts.
  for mount_dir in proc dev; do
    [ ! -L "${target}/${mount_dir}" ] || installer_fatal "unsafe target runtime mountpoint"
    install -d -m 0755 "${target}/${mount_dir}" ||
      installer_fatal "cannot prepare target runtime mountpoint"
  done
  if ! installer_mounts_has_mountpoint "${target}/proc" /proc/mounts; then
    mount -t proc proc "${target}/proc" || installer_fatal "cannot mount target proc for private askpass"
    own_proc=1
  fi
  if ! installer_mounts_has_mountpoint "${target}/dev" /proc/mounts; then
    mount --bind /dev "${target}/dev" || installer_fatal "cannot bind target devices for SSH/GPG"
    own_dev=1
  fi
  # These files are encrypted key material only. The passphrase goes through
  # stdin, then a sealed Linux memfd used by SSH_ASKPASS, never a disk file.
  case "$action" in
    clone-*)
      mode=$(source_installation_mode_effective) ||
        installer_fatal 'invalid installation mode for private Git acquisition'
      capture_bundle=false
      if [ "$mode" = offline ]; then
        if installer_offline_stage_git_bundle "${action#clone-}" "$stage"; then
          set -- "$@" --offline
        else
          bundle_status=$?
          [ "$bundle_status" -ne 76 ] || exit 76
          installer_fatal 'required trusted private Git bundle is unavailable; network fallback is forbidden'
        fi
      elif [ "$(source_installation_mode_requested)" = prefer-offline ]; then
        if installer_private_git_bundle prefer "${action#clone-}" "$stage"; then
          set -- "$@" --offline
        else
          bundle_status=$?
          [ "$bundle_status" -ne 76 ] || exit 76
          if installer_private_git_cache_enabled; then
            capture_bundle=true
            set -- "$@" --capture-bundle
          fi
        fi
      elif installer_private_git_cache_enabled; then
        capture_bundle=true
        set -- "$@" --capture-bundle
      fi
      case "$action" in
        clone-codex)
          : "${DEVOPS_CODEX_REPOSITORY_URL:?shared Codex repository URL is required}"
          : "${DEVOPS_CODEX_REPOSITORY_BRANCH:?shared Codex branch is required}"
          : "${DEVOPS_CODEX_ROOT:?shared Codex root is required}"
          ;;
        clone-obsidian)
          : "${OBSIDIAN_GIT_REPOSITORY_URL:?shared Obsidian repository URL is required}"
          : "${OBSIDIAN_GIT_REPOSITORY_BRANCH:?shared Obsidian branch is required}"
          : "${OBSIDIAN_GIT_DIRECTORY:?shared Obsidian checkout path is required}"
          ;;
        clone-netscape)
          : "${BROWSER_NETSCAPE_REPOSITORY_URL:?shared browser repository URL is required}"
          : "${BROWSER_NETSCAPE_REPOSITORY_BRANCH:?shared browser branch is required}"
          : "${BROWSER_NETSCAPE_DIRECTORY:?shared browser checkout path is required}"
          ;;
      esac
      printf '%s' "$secret" | chroot "$target" /usr/bin/env -i \
      HOME=/root USER=root LOGNAME=root PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C.UTF-8 \
      DEVOPS_CODEX_REPOSITORY_URL="${DEVOPS_CODEX_REPOSITORY_URL:-}" \
      DEVOPS_CODEX_REPOSITORY_BRANCH="${DEVOPS_CODEX_REPOSITORY_BRANCH:-}" \
      OBSIDIAN_GIT_REPOSITORY_URL="${OBSIDIAN_GIT_REPOSITORY_URL:-}" \
      OBSIDIAN_GIT_REPOSITORY_BRANCH="${OBSIDIAN_GIT_REPOSITORY_BRANCH:-}" \
      OBSIDIAN_GIT_DIRECTORY="${OBSIDIAN_GIT_DIRECTORY:-}" \
      BROWSER_NETSCAPE_REPOSITORY_URL="${BROWSER_NETSCAPE_REPOSITORY_URL:-}" \
      BROWSER_NETSCAPE_REPOSITORY_BRANCH="${BROWSER_NETSCAPE_REPOSITORY_BRANCH:-}" \
      BROWSER_NETSCAPE_DIRECTORY="${BROWSER_NETSCAPE_DIRECTORY:-}" \
      DEVOPS_CODEX_ROOT="${DEVOPS_CODEX_ROOT:-}" \
      /usr/bin/python3 -I -B "${stage#"$target"}/ssh-install.py" \
      "$action" "$ACCOUNT_USERNAME" "${stage#"$target"}" "$@" || exit "$?"
      if [ "$capture_bundle" = true ]; then
        if installer_private_git_bundle capture "${action#clone-}" "$stage"; then
          installer_info 'captured private Git repository on authorized secrets media' || :
        else
          bundle_status=$?
          [ "$bundle_status" -ne 76 ] || exit 76
          installer_warn 'optional private Git bundle capture unavailable' || :
        fi
      fi
      ;;
    *)
      printf '%s' "$secret" | chroot "$target" /usr/bin/env -i \
      HOME=/root USER=root LOGNAME=root PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C.UTF-8 \
      /usr/bin/python3 -I -B "${stage#"$target"}/ssh-install.py" \
      "$action" "$ACCOUNT_USERNAME" "${stage#"$target"}" "$@"
      ;;
  esac
)

provision_target_git_ssh_identity() {
  xssh_helpers_role_selected || return 0
  stage_target_asset "$(installer_repo_file_value hooks/target/etc/ssh/git_known_hosts)" /etc/ssh/git_known_hosts 0644
  managed_git_ssh_target_action provision || installer_fatal "managed Git SSH identity provisioning failed"
}
