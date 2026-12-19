#!/bin/sh
# Shared late_command network handoff helpers. This file is sourced.

target_network_selected_class() {
  installer_selected_class_for_purpose network 2>__INSTALLER_PATH_DIR_DEV__/null || printf '%s' "${INSTALLER_NETWORK_CLASS:-}"
}

target_wifi_setting() {
  case "$1:${WIFI_ENABLE:?explicit profile Wi-Fi boolean required}" in
    wifi_essid:false|wifi_security:false|wifi_wpa:false|wifi_wep:false) return 1 ;;
  esac
  # AP policy and credentials belong to typed installer inputs. Registered
  # values use the explicit cmdline override when present and /preseed.env as
  # the fallback; host profiles own activation and stable target names.
  case "$1" in wifi_interface|wifi_essid|wifi_security|wifi_cidr|wifi_wpa|wifi_wep) ;; *) return 2 ;; esac
  case "$1" in
    wifi_wpa|wifi_wep) installer_cmdline_password_value "$1" ;;
    *) installer_cmdline_value "$1" ;;
  esac
}

target_wifi_essid_answer() {
  target_wifi_setting wifi_essid
}

target_wifi_essid_again_answer() {
  network_answer_value \
    netcfg/wireless_essid_again \
    wireless_essid_again \
    wifi_essid_again \
    essid_again
}

target_wifi_security_answer() {
  if wifi_value=$(target_wifi_setting wifi_security); then
    case "$wifi_value" in
      '') wifi_value=open ;;
      legacy|wep-legacy|'legacy wep') wifi_value=legacy-wep ;;
    esac
    printf '%s\n' "$wifi_value"
    return 0
  else
    return "$?"
  fi
}

target_wifi_wpa_answer() {
  target_wifi_setting wifi_wpa
}

target_wifi_wep_answer() {
  target_wifi_setting wifi_wep
}

target_wifi_static_config_requested() {
  wifi_essid=$(target_wifi_essid_answer 2>__INSTALLER_PATH_DIR_DEV__/null || true)
  [ -n "$wifi_essid" ]
}

target_wifi_handoff_requested() {
  target_static_network_selected || return 1
  # Address ownership must not depend on having installation-time credentials.
  # Otherwise NetworkManager can create a DHCP profile for the same adapter.
  return 0
}

target_static_network_selected() {
  network_class=$(target_network_selected_class)
  [ "$network_class" = static ] && return 0
  installer_selected_class_reference_is_selected network/static 2>__INSTALLER_PATH_DIR_DEV__/null
}

target_managed_network_handoff_requested() {
  target_static_network_selected
}

target_managed_network_mode() {
  if target_static_network_selected; then
    printf '%s\n' static
  else
    printf '%s\n' dhcp
  fi
}

target_managed_network_link_type() {
  link_types=$(target_managed_network_link_types)
  printf '%s\n' "${link_types%% *}"
}

target_managed_network_link_types() {
  if target_static_network_selected; then
    link_types=
    if installer_network_interface_for_handoff ethernet >__INSTALLER_PATH_DIR_DEV__/null 2>&1; then
      link_types=ethernet
    fi
    if target_wifi_handoff_requested; then
      if installer_network_interface_for_handoff wifi >__INSTALLER_PATH_DIR_DEV__/null; then
        link_types="${link_types:+$link_types }wifi"
      else
        wifi_status=$?
        [ "$wifi_status" -eq 1 ] || installer_fatal "could not select the configured Wi-Fi adapter"
      fi
    fi
    [ -n "$link_types" ] ||
      installer_fatal "no Ethernet or Wi-Fi adapter detected for static target networking"
    printf '%s\n' "$link_types"
  else
    printf '%s\n' ethernet
  fi
}

network_link_types_has() {
  link_types=$1
  wanted=$2

  case " ${link_types} " in
    *" ${wanted} "*) return 0 ;;
  esac
  return 1
}

target_host_variant_class() {
  installer_selected_class_for_purpose host-variant 2>__INSTALLER_PATH_DIR_DEV__/null || printf '%s\n' "${INSTALLER_HOST_VARIANT:-}"
}

network_answer_value() {
  for answer_key in "$@"; do
    value=$(installer_cmdline_value "$answer_key" 2>__INSTALLER_PATH_DIR_DEV__/null || true)
    if [ -n "$value" ]; then
      printf '%s\n' "$value"
      return 0
    fi
  done

  for answer_key in "$@"; do
    value=$(installer_debconf_value "$answer_key" 2>__INSTALLER_PATH_DIR_DEV__/null || true)
    if [ -n "$value" ]; then
      printf '%s\n' "$value"
      return 0
    fi
  done

  return 1
}

valid_installer_network_interface_name() {
  iface=$1

  case "$iface" in
    ''|.|..|lo|*[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-]*)
      return 1
      ;;
  esac
  [ "${#iface}" -le 15 ] || return 1
  return 0
}

installer_interface_is_wireless() {
  iface=$1
  valid_installer_network_interface_name "$iface" || return 1

  [ -d "__INSTALLER_PATH_DIR_SYS__/class/net/${iface}/wireless" ] || [ -d "__INSTALLER_PATH_DIR_SYS__/class/net/${iface}/phy80211" ]
}

installer_interface_matches_link_type() {
  iface=$1
  link_type=$2
  type_file="__INSTALLER_PATH_DIR_SYS__/class/net/${iface}/type"
  device_path="__INSTALLER_PATH_DIR_SYS__/class/net/${iface}/device"

  valid_installer_network_interface_name "$iface" || return 1
  [ -r "$type_file" ] || return 1
  [ -e "$device_path" ] || return 1
  IFS= read -r iface_type <"$type_file" || return 1
  [ "$iface_type" = 1 ] || return 1

  case "$link_type" in
    wifi)
      installer_interface_is_wireless "$iface"
      ;;
    ethernet)
      installer_interface_is_wireless "$iface" && return 1
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

valid_installer_mac_address() {
  mac=$1

  case "$mac" in
    00:00:00:00:00:00)
      return 1
      ;;
    [0123456789abcdefABCDEF][0123456789abcdefABCDEF]:[0123456789abcdefABCDEF][0123456789abcdefABCDEF]:[0123456789abcdefABCDEF][0123456789abcdefABCDEF]:[0123456789abcdefABCDEF][0123456789abcdefABCDEF]:[0123456789abcdefABCDEF][0123456789abcdefABCDEF]:[0123456789abcdefABCDEF][0123456789abcdefABCDEF])
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

installer_default_route_interface() {
  command -v ip >__INSTALLER_PATH_DIR_DEV__/null 2>&1 || return 1
  ip -4 route show default 2>__INSTALLER_PATH_DIR_DEV__/null | sed -n '1{s/.* dev \([^ ]*\).*/\1/p;}'
}

installer_global_ipv4_interface() {
  link_type=$1

  command -v ip >__INSTALLER_PATH_DIR_DEV__/null 2>&1 || return 1
  ip -o -4 addr show scope global 2>__INSTALLER_PATH_DIR_DEV__/null | while IFS= read -r line || [ -n "$line" ]; do
    iface=$(printf '%s\n' "$line" | sed -n 's/^[0-9][0-9]*: \([^ :]*\).*/\1/p')
    [ -n "$iface" ] || continue
    installer_interface_matches_link_type "$iface" "$link_type" || continue
    printf '%s\n' "$iface"
    break
  done
}

installer_first_interface_for_link_type() {
  link_type=$1

  for sys_iface in __INSTALLER_PATH_DIR_SYS__/class/net/*; do
    [ -e "$sys_iface" ] || continue
    iface=${sys_iface##*/}
    installer_interface_matches_link_type "$iface" "$link_type" || continue
    printf '%s\n' "$iface"
    return 0
  done
  return 1
}

installer_network_interface_for_handoff() {
  link_type=$1
  iface=

  if [ "$link_type" = wifi ]; then
    if iface=$(target_wifi_setting wifi_interface); then
      case "$iface" in
        auto) ;;
        *)
          if ! valid_installer_network_interface_name "$iface"; then
            printf '%s\n' 'error: invalid Wi-Fi interface policy' >&2
            return 2
          fi
          installer_interface_matches_link_type "$iface" wifi || return 1
          printf '%s\n' "$iface"
          return 0
          ;;
      esac
    else
      wifi_status=$?
      [ "$wifi_status" -eq 1 ] || return "$wifi_status"
    fi
  fi

  iface=$(installer_default_route_interface 2>__INSTALLER_PATH_DIR_DEV__/null || true)
  if [ -n "$iface" ] && installer_interface_matches_link_type "$iface" "$link_type"; then
    printf '%s\n' "$iface"
    return 0
  fi

  iface=$(network_answer_value netcfg/choose_interface choose_interface 2>__INSTALLER_PATH_DIR_DEV__/null || true)
  case "$iface" in
    auto|'') ;;
    *)
      if installer_interface_matches_link_type "$iface" "$link_type"; then
        printf '%s\n' "$iface"
        return 0
      fi
      ;;
  esac

  iface=$(installer_global_ipv4_interface "$link_type" 2>__INSTALLER_PATH_DIR_DEV__/null || true)
  if [ -n "$iface" ]; then
    printf '%s\n' "$iface"
    return 0
  fi

  installer_first_interface_for_link_type "$link_type"
}

installer_interface_mac_address() {
  iface=$1
  address_file="__INSTALLER_PATH_DIR_SYS__/class/net/${iface}/address"

  valid_installer_network_interface_name "$iface" || return 1
  [ -r "$address_file" ] || return 1
  IFS= read -r mac <"$address_file" || return 1
  valid_installer_mac_address "$mac" || return 1
  printf '%s\n' "$mac" | tr 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' 'abcdefghijklmnopqrstuvwxyz'
}

validate_network_single_line_token() {
  label=$1
  value=$2

  case "$value" in
    ''|*[![:print:]]*|*[[:space:]]*)
      installer_fatal "${label} must be a single printable token"
      ;;
  esac
}

validate_network_iface_name() {
  label=$1
  value=$2

  case "$value" in
    ''|.|..|lo)
      installer_fatal "${label} must be a non-loopback interface name"
      ;;
  esac
  case "$value" in
    *[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-]*)
      installer_fatal "${label} contains unsupported characters"
      ;;
  esac
  [ "${#value}" -le 15 ] || installer_fatal "${label} must be 15 characters or fewer"
}

validate_network_hostname_component() {
  label=$1
  value=$2

  case "$value" in
    ''|*[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.-]*|.*|*.|*..*)
      installer_fatal "${label} must contain only hostname-safe labels"
      ;;
  esac
}

validate_network_ipv4_address() {
  label=$1
  value=$2
  old_ifs=$IFS

  case "$value" in
    ''|*[!0123456789.]*|.*|*.|*..*)
      installer_fatal "${label} must be an IPv4 dotted-quad address"
      ;;
  esac

  IFS=.
  # shellcheck disable=SC2086
  set -- $value
  IFS=$old_ifs

  [ "$#" -eq 4 ] || installer_fatal "${label} must contain four IPv4 octets"
  for octet in "$@"; do
    case "$octet" in
      ''|*[!0123456789]*|????*)
        installer_fatal "${label} contains an invalid IPv4 octet"
        ;;
    esac
    [ "$octet" -le 255 ] || installer_fatal "${label} octet is outside 0-255"
  done
}

validate_network_ipv4_address_list() {
  label=$1
  value=$2
  count=0

  case "$value" in
    *','*) installer_fatal "${label} must use spaces between IPv4 addresses, not commas" ;;
  esac

  for address in $value; do
    count=$((count + 1))
    validate_network_ipv4_address "${label} entry" "$address"
  done

  [ "$count" -ge 1 ] || installer_fatal "${label} must contain at least one IPv4 address"
  [ "$count" -le 3 ] || installer_fatal "${label} must contain no more than three IPv4 addresses"
}

validate_network_wifi_wpa() {
  label=$1
  value=$2
  length=${#value}

  case "$value" in ''|*[![:print:]]*) installer_fatal "${label} must be printable single-line data" ;; esac
  if [ "$length" -ge 8 ] && [ "$length" -le 63 ]; then
    return 0
  fi
  case "$value" in
    *[!0123456789ABCDEFabcdef]*)
      installer_fatal "${label} must be 8-63 printable characters or a 64-character hexadecimal PSK"
      ;;
  esac
  [ "$length" -eq 64 ] || installer_fatal "${label} must be 8-63 printable characters or a 64-character hexadecimal PSK"
}

validate_network_wifi_essid() {
  label=$1
  value=$2

  case "$value" in ''|*[![:print:]]*) installer_fatal "${label} must be printable single-line data" ;; esac
  [ "${#value}" -le 32 ] || installer_fatal "${label} must be 32 characters or shorter"
}

# shellcheck disable=SC2034
# These MANAGED_NETWORK_* values are sourced state consumed by security.sh.
target_prepare_managed_network_handoff_state() {
  if [ "${MANAGED_NETWORK_STATE_PREPARED:-false}" = true ]; then
    return 0
  fi
  MANAGED_NETWORK_STATE_PREPARED=true
  MANAGED_NETWORK_IPV4_ENABLED=false
  MANAGED_NETWORK_IPV6_ENABLED=false
  MANAGED_NETWORK_IPV6_ADDRESS=
  MANAGED_NETWORK_IPV6_PREFIXLEN=
  MANAGED_NETWORK_IPV6_GATEWAY=
  MANAGED_NETWORK_IPV6_DNS=
  MANAGED_NETWORK_IPV6_CIDR=
  MANAGED_NETWORK_IPV6_HOST_CIDR=
  MANAGED_NETWORK_IPV6_NETWORK_CIDR=

  MANAGED_NETWORK_IPV4_HOST_CIDRS=
  MANAGED_NETWORK_IPV4_NETWORK_CIDRS=
  MANAGED_NETWORK_IPV6_HOST_CIDRS=
  MANAGED_NETWORK_IPV6_NETWORK_CIDRS=

  state_env=$(target_managed_network_state_env)
  [ -r "$state_env" ] || return 0
  # shellcheck disable=SC1090
  . "$state_env"
  [ "${MANAGED_NETWORK_IPV4_ENABLED:-false}" = true ] ||
    [ "${MANAGED_NETWORK_IPV6_ENABLED:-false}" = true ] ||
    return 0
  MANAGED_NETWORK_IPV6_HOST_CIDR=${MANAGED_NETWORK_IPV6_HOST_CIDR:-}
  MANAGED_NETWORK_IPV6_NETWORK_CIDR=${MANAGED_NETWORK_IPV6_NETWORK_CIDR:-}
  MANAGED_NETWORK_IPV6_CIDR=${MANAGED_NETWORK_IPV6_CIDR:-}
  installer_info "loaded static network CIDRs for nftables: ipv4_hosts=${MANAGED_NETWORK_IPV4_HOST_CIDRS:-none} ipv6_hosts=${MANAGED_NETWORK_IPV6_HOST_CIDRS:-none}"
}

target_prepare_managed_network_ipv6_handoff() {
  target_prepare_managed_network_handoff_state
}

normalize_network_address_list() {
  printf '%s\n' "${1:-}" |
    tr ',\015\012\011' '    ' |
    sed 's/[[:space:]][[:space:]]*/ /g; s/^ //; s/ $//'
}

target_managed_network_state_env() {
  printf '%s\n' "${TMP_ENV_DIR:-/tmp}/network-state.env"
}

target_managed_network_generator_target_path() {
  printf '%s/network-generate.pl\n' "${network_stage_target:?network staging is not initialized}"
}

target_managed_network_input_target_path() {
  printf '%s/network-input.env\n' "${network_stage_target:?network staging is not initialized}"
}

target_managed_network_state_target_path() {
  printf '%s/network-state.env\n' "${network_stage_target:?network staging is not initialized}"
}

validate_network_wifi_psk_security() {
  label=$1
  value=$2

  case "$value" in
    open|wep|legacy-wep|open/wep|wpa|sae) ;;
    *) installer_fatal "${label} must be open, wep, legacy-wep, open/wep, wpa, or sae" ;;
  esac
}

network_input_placeholder_map() {
  write_shell_config_var MANAGED_NETWORK_WAIT_SECONDS 8
  write_shell_config_var MANAGED_NETWORK_PRIMARY_IFACE "$MANAGED_NETWORK_PRIMARY_IFACE"
  write_shell_config_var MANAGED_NETWORK_WIFI_PRECONFIGURE "$WIFI_ENABLE"
  write_shell_config_var MANAGED_NETWORK_MODE "$network_mode"
  # Do not persist installer bootstrap DNS as a link-level public upstream.
  # Global DNS uses Stubby; VPN-managed link DNS remains owned by resolved.
  if [ -n "${SYSTEM_NAMESERVERS_HOSTNAME_DNS1:-}" ]; then
    write_shell_config_var MANAGED_NETWORK_DNS_MODE global
  else
    write_shell_config_var MANAGED_NETWORK_DNS_MODE link
  fi
  write_shell_config_var MANAGED_NETWORK_LINK_TYPES "$link_types"
  write_shell_config_var MANAGED_NETWORK_TARGET_ROOT /
  write_shell_config_var MANAGED_NETWORK_SYS_CLASS_NET __INSTALLER_PATH_DIR_SYS__/class/net
  write_shell_config_var MANAGED_NETWORK_STATE_ENV "$(target_managed_network_state_target_path)"
  write_shell_config_var MANAGED_NETWORK_HOSTNAME "${SYSTEM_HOSTNAME:-host}"
  write_shell_config_var MANAGED_NETWORK_DOMAIN "$static_domain"
  write_shell_config_var MANAGED_NETWORK_HOST_VARIANT "${MANAGED_NETWORK_HOST_VARIANT:-$(target_host_variant_class)}"
  write_shell_config_var MANAGED_NETWORK_CLASSES_RAW "${INSTALLER_CLASSES_RAW:-}"
  write_shell_config_var MANAGED_NETWORK_SELECTED_CLASS_REFS "${INSTALLER_SELECTED_CLASS_REFS:-}"
  write_shell_config_var MANAGED_NETWORK_INSTALLER_MAC "$installer_mac"
  write_shell_config_var MANAGED_NETWORK_ETHERNET_MAC "$ethernet_mac"
  write_shell_config_var MANAGED_NETWORK_ETHERNET_IFACE "$target_ethernet_iface"
  write_shell_config_var MANAGED_NETWORK_WIFI_MAC "$wifi_mac"
  write_shell_config_var MANAGED_NETWORK_WIFI_IFACE "$target_wifi_iface"
  write_shell_config_var MANAGED_NETWORK_WIFI_ESSID "$wifi_essid"
  write_shell_config_var MANAGED_NETWORK_WIFI_ESSID_AGAIN "$wifi_essid_again"
  write_shell_config_var MANAGED_NETWORK_WIFI_PSK_SECURITY "${wifi_security:-wpa}"
  write_shell_config_var MANAGED_NETWORK_WIFI_CIDR "$wifi_cidr"
  write_shell_config_var MANAGED_NETWORK_WIFI_WPA "$wifi_wpa"
  write_shell_config_var MANAGED_NETWORK_WIFI_WEP "$wifi_wep"
  write_shell_config_var MANAGED_NETWORK_IPV4_ADDRESS "$static_ip"
  write_shell_config_var MANAGED_NETWORK_IPV4_NETMASK "$static_netmask"
  write_shell_config_var MANAGED_NETWORK_IPV4_GATEWAY "$static_gateway"
  write_shell_config_var MANAGED_NETWORK_IPV4_DNS "$ipv4_dns"
  write_shell_config_var MANAGED_NETWORK_IPV6_ENABLED "$ipv6_enabled"
  write_shell_config_var MANAGED_NETWORK_IPV6_ADDRESS "$ipv6_address"
  write_shell_config_var MANAGED_NETWORK_IPV6_GATEWAY "$ipv6_gateway"
  write_shell_config_var MANAGED_NETWORK_IPV6_DNS "$ipv6_dns"
}

managed_network_wifi_udev_placeholder_map() {
  carrier_iface=${MANAGED_NETWORK_ETHERNET_IFACE:-eth0}
  validate_network_iface_name MANAGED_NETWORK_ETHERNET_IFACE "$carrier_iface"
  printf 'MANAGED_NETWORK_ETHERNET_IFACE=%s\n' "$carrier_iface"
}

write_target_managed_network_input() {
  # This operation handles the private passphrase; caller tracing must not echo it.
  set +x
  set +v
  network_mode=$1
  link_types=$2
  installer_mac=
  ethernet_mac=
  wifi_mac=
  static_domain=${SYSTEM_DOMAIN:-}
  static_ip=
  static_netmask=
  static_gateway=
  static_nameservers=
  ipv6_address=
  ipv6_gateway=
  ipv6_dns_raw=
  ipv6_enabled=false
  ipv4_dns=
  ipv6_dns=
  wifi_essid=
  wifi_essid_again=
  wifi_security=
  wifi_wpa=
  wifi_wep=
  wifi_cidr=

  [ "$network_mode" = static ] ||
    installer_fatal "managed network generator only supports static target networking"
  static_ip=$(network_answer_value netcfg/get_ipaddress ip 2>__INSTALLER_PATH_DIR_DEV__/null || true)
  static_netmask=$(network_answer_value netcfg/get_netmask netmask 2>__INSTALLER_PATH_DIR_DEV__/null || true)
  static_gateway=$(network_answer_value netcfg/get_gateway gateway 2>__INSTALLER_PATH_DIR_DEV__/null || true)
  static_nameservers=$(network_answer_value netcfg/get_nameservers nameservers dns 2>__INSTALLER_PATH_DIR_DEV__/null || true)
  [ -n "$static_ip" ] || installer_fatal "netcfg/get_ipaddress is required for static target networking"
  [ -n "$static_netmask" ] || installer_fatal "netcfg/get_netmask is required for static target networking"
  [ -n "$static_gateway" ] || installer_fatal "netcfg/get_gateway is required for static target networking"

  validate_network_ipv4_address MANAGED_NETWORK_IPV4_ADDRESS "$static_ip"
  validate_network_ipv4_address MANAGED_NETWORK_IPV4_NETMASK "$static_netmask"
  validate_network_ipv4_address MANAGED_NETWORK_IPV4_GATEWAY "$static_gateway"
  validate_network_hostname_component SYSTEM_DOMAIN "$static_domain"
  ipv4_dns=$(normalize_network_address_list "$static_nameservers")
  [ -n "$ipv4_dns" ] || ipv4_dns=${STATIC_INSTALLER_NAMESERVER:-}
  validate_network_ipv4_address_list MANAGED_NETWORK_IPV4_DNS "$ipv4_dns"

  case "${IPV6_ENABLE:?explicit IPv6 profile boolean required}" in true|false) ;; *) installer_fatal 'invalid IPv6 enable boolean' ;; esac
  if [ "$IPV6_ENABLE" = true ]; then
    ipv6_address=$(installer_cmdline_value ipv6_address 2>__INSTALLER_PATH_DIR_DEV__/null || true)
    ipv6_gateway=$(installer_cmdline_value ipv6_gateway 2>__INSTALLER_PATH_DIR_DEV__/null || true)
    ipv6_dns_raw=$(installer_cmdline_value ipv6_nameservers 2>__INSTALLER_PATH_DIR_DEV__/null || true)
    [ -n "$ipv6_address" ] || installer_fatal "ipv6_gateway and ipv6_nameservers require ipv6_address=<address/prefix> on the kernel cmdline"
    [ -n "$ipv6_gateway" ] || installer_fatal "ipv6_address and ipv6_nameservers require ipv6_gateway=<address> on the kernel cmdline"
    [ -n "$ipv6_dns_raw" ] || installer_fatal "ipv6_address and ipv6_gateway require ipv6_nameservers=<address[,address]> on the kernel cmdline"
    validate_network_single_line_token MANAGED_NETWORK_IPV6_ADDRESS "$ipv6_address"
    case "$ipv6_address" in
      */*) ;;
      *) installer_fatal "ipv6_address must use CIDR notation, for example 2001:db8::82/64" ;;
    esac
    validate_network_single_line_token MANAGED_NETWORK_IPV6_GATEWAY "$ipv6_gateway"
    ipv6_dns=$(normalize_network_address_list "$ipv6_dns_raw")
    [ -n "$ipv6_dns" ] || installer_fatal "ipv6_nameservers must contain at least one IPv6 address"
    ipv6_enabled=true
  fi

  case " $link_types " in
    *" wifi "*)
      if wifi_cidr=$(target_wifi_setting wifi_cidr); then
        :
      else
        wifi_status=$?
        [ "$wifi_status" -eq 1 ] || installer_fatal "could not read private Wi-Fi address range"
        wifi_cidr=
      fi
      if wifi_essid=$(target_wifi_essid_answer); then
        :
      else
        wifi_status=$?
        [ "$wifi_status" -eq 1 ] || installer_fatal "could not read Wi-Fi SSID policy"
        wifi_essid=
      fi
      if wifi_security=$(target_wifi_security_answer); then
        :
      else
        wifi_status=$?
        [ "$wifi_status" -eq 1 ] || installer_fatal "could not read Wi-Fi security policy"
        wifi_security=open
      fi
      if [ -n "$wifi_essid" ]; then
        validate_network_wifi_essid MANAGED_NETWORK_WIFI_ESSID "$wifi_essid"
        if wifi_wpa=$(target_wifi_wpa_answer); then
          :
        else
          wifi_status=$?
          [ "$wifi_status" -eq 1 ] || installer_fatal "could not read Wi-Fi passphrase"
          wifi_wpa=
        fi
        wifi_wep=$wifi_wpa
        validate_network_wifi_psk_security MANAGED_NETWORK_WIFI_PSK_SECURITY "$wifi_security"
        case "$wifi_security" in
          wpa|sae)
            [ -n "$wifi_wpa" ] || installer_fatal "MANAGED_NETWORK_WIFI_WPA is required for ${wifi_security} Wi-Fi"
            validate_network_wifi_wpa MANAGED_NETWORK_WIFI_WPA "$wifi_wpa"
            ;;
          wep|legacy-wep)
            [ -n "$wifi_wep" ] || installer_fatal "MANAGED_NETWORK_WIFI_WEP is required when Wi-Fi security is set to wep"
            case "$wifi_wep" in *[![:print:]]*) installer_fatal "Wi-Fi WEP key must be printable single-line data" ;; esac
            ;;
          open/wep)
            if [ -n "$wifi_wep" ]; then
              validate_network_single_line_token MANAGED_NETWORK_WIFI_WEP "$wifi_wep"
            fi
            ;;
        esac
      else
        validate_network_wifi_psk_security MANAGED_NETWORK_WIFI_PSK_SECURITY "$wifi_security"
        installer_info "retaining Wi-Fi static address policy; credentials can be configured after installation"
      fi
      ;;
  esac

  for handoff_link_type in $link_types; do
    installer_iface=$(installer_network_interface_for_handoff "$handoff_link_type" 2>__INSTALLER_PATH_DIR_DEV__/null || true)
    installer_mac_for_type=
    if [ -n "$installer_iface" ]; then
      installer_mac_for_type=$(installer_interface_mac_address "$installer_iface" 2>__INSTALLER_PATH_DIR_DEV__/null || true)
    fi
    case "$handoff_link_type" in
      ethernet) ethernet_mac=$installer_mac_for_type ;;
      wifi) wifi_mac=$installer_mac_for_type ;;
    esac
    [ -n "$installer_mac" ] || installer_mac=$installer_mac_for_type
  done

  if [ -z "$wifi_mac" ]; then
    detected_wifi_iface=$(installer_network_interface_for_handoff wifi 2>__INSTALLER_PATH_DIR_DEV__/null || true)
    if [ -n "$detected_wifi_iface" ]; then
      wifi_mac=$(installer_interface_mac_address "$detected_wifi_iface" 2>__INSTALLER_PATH_DIR_DEV__/null || true)
    fi
  fi

  target_ethernet_iface=${MANAGED_NETWORK_ETHERNET_IFACE:-eth0}
  target_wifi_iface=${MANAGED_NETWORK_WIFI_IFACE:-wifi0}
  validate_network_iface_name MANAGED_NETWORK_ETHERNET_IFACE "$target_ethernet_iface"
  validate_network_iface_name MANAGED_NETWORK_WIFI_IFACE "$target_wifi_iface"
  [ "$target_ethernet_iface" != "$target_wifi_iface" ] ||
    installer_fatal "MANAGED_NETWORK_ETHERNET_IFACE and MANAGED_NETWORK_WIFI_IFACE must differ"

  render_target_asset_with_placeholder_map \
    "$(installer_repo_file_value scripts/late/templates/network-input.env.tmpl)" \
    "$(target_managed_network_input_target_path)" 0600 network_input_placeholder_map
}

stage_target_managed_network_config() (
  set -eu
  umask 077
  network_stage_target=$(target_private_stage_dir network) || exit 1
  network_stage=$(target_asset_host_path "$network_stage_target") || exit 1
  trap 'rm -rf -- "$network_stage"' 0
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM
  network_mode=$1
  link_types=$2
  generator_target=$(target_managed_network_generator_target_path)
  input_target=$(target_managed_network_input_target_path)
  state_target=$(target_managed_network_state_target_path)
  state_env=$(target_managed_network_state_env)

  # Explicit failure guards are required: this subshell is also called from
  # an || list, where POSIX shells suppress errexit even after set -e.
  stage_target_asset "$(installer_repo_file_value scripts/late/network-generate.pl)" "$generator_target" 0700 || exit 1
  fetch_hook "$(installer_repo_file_value scripts/late/templates/network-assets.list)" "$network_stage/assets.list" || exit 1
  while IFS=' ' read -r network_kind network_selector network_asset; do
    case "$network_asset" in ''|*..*|*//*|*[!A-Za-z0-9_./-]*) installer_fatal "invalid network template path"; exit 1 ;; esac
    case "$network_kind" in
      target|fragments) network_source=$(installer_repo_file_value "$network_selector") ;;
      *) installer_fatal "invalid network template class"; exit 1 ;;
    esac
    case "$network_asset" in
      */*) mkdir -p "$network_stage/$network_kind/${network_asset%/*}" || exit 1 ;;
      *) mkdir -p "$network_stage/$network_kind" || exit 1 ;;
    esac
    network_asset_stage="$network_stage/$network_kind/$network_asset"
    fetch_hook "$network_source" "$network_asset_stage" || exit 1
    network_asset_rendered="${network_asset_stage}.paths"
    installer_apply_scalar_placeholders \
      "$network_asset_stage" "$network_asset_rendered" || exit 1
    mv -f "$network_asset_rendered" "$network_asset_stage" || exit 1
    chmod 0600 "$network_stage/$network_kind/$network_asset" || exit 1
  done < "$network_stage/assets.list" || exit 1
  write_target_managed_network_input "$network_mode" "$link_types" || exit 1
  if ! attempt_in_target "generate managed static target network config" \
    __INSTALLER_PATH_DIR_USR_BIN__/env "SYSTEMD_LOG_LEVEL=${SYSTEMD_LOG_LEVEL:-error}" \
    __INSTALLER_PATH_DIR_USR_BIN__/perl "$generator_target" --input "$input_target" --state-env "$state_target" \
      --target-templates "$network_stage_target/target" --fragments "$network_stage_target/fragments"; then
    installer_fatal "failed to generate managed static target network config"
    exit 1
  fi
  if [ ! -f "$network_stage/network-state.env" ] || [ -L "$network_stage/network-state.env" ]; then
    installer_fatal "network generator did not produce a regular state file"
    exit 1
  fi
  if ! cp "$network_stage/network-state.env" "$state_env"; then
    installer_fatal "failed to copy network generator state"
    exit 1
  fi
  if ! chmod 0600 "$state_env"; then
    installer_fatal "failed to protect network generator state"
    exit 1
  fi
)

generate_target_managed_network_config() {
  stage_target_managed_network_config "$@" || return $?
  # shellcheck disable=SC1090
  . "$(target_managed_network_state_env)"
}

enable_target_networking_service_if_available() {
  if target_systemd_unit_path networking.service system >__INSTALLER_PATH_DIR_DEV__/null 2>&1; then
    stage_target_systemd_unit_enabled networking.service system
  else
    installer_warn "target networking.service is unavailable; managed network handoff is staged but ifupdown service enablement was skipped"
  fi
}

render_target_networkmanager_unit_override() {
  networkmanager_source_unit=$1

  awk '
    function emit_before(before_line, dependency_count, dependency_index, dependency, rendered_dependencies, removed_dependencies) {
      sub(/^[[:space:]]*Before[[:space:]]*=[[:space:]]*/, "", before_line)
      dependency_count = split(before_line, dependencies, /[[:space:]]+/)
      rendered_dependencies = ""
      removed_dependencies = 0
      for (dependency_index = 1; dependency_index <= dependency_count; dependency_index++) {
        dependency = dependencies[dependency_index]
        if (dependency == "" ) {
          continue
        }
        if (dependency == "networking.service") {
          before_replacements++
          removed_dependencies++
          continue
        }
        rendered_dependencies = rendered_dependencies \
          (rendered_dependencies == "" ? "" : " ") dependency
      }
      if (rendered_dependencies != "") {
        print "Before=" rendered_dependencies
      } else if (removed_dependencies == 0) {
        # Preserve an existing empty assignment because list-valued systemd
        # directives use it to reset dependencies accumulated earlier.
        print "Before="
      }
    }

    {
      current_line = $0
    }

    collecting_before {
      sub(/^[[:space:]]*/, "", current_line)
      has_continuation = current_line ~ /\\[[:space:]]*$/
      sub(/\\[[:space:]]*$/, "", current_line)
      before_line = before_line " " current_line
      if (!has_continuation) {
        emit_before(before_line)
        before_line = ""
        collecting_before = 0
      }
      next
    }

    current_line ~ /^[[:space:]]*Before[[:space:]]*=/ {
      has_continuation = current_line ~ /\\[[:space:]]*$/
      sub(/\\[[:space:]]*$/, "", current_line)
      before_line = current_line
      if (has_continuation) {
        collecting_before = 1
      } else {
        emit_before(before_line)
        before_line = ""
      }
      next
    }

    { print current_line }

    END {
      if (collecting_before) {
        exit 42
      }
      # Status 3 means that the resolved target unit has no conflicting edge
      # and therefore does not need a full-unit override.
      if (before_replacements == 0) {
        exit 3
      }
    }
  ' "$networkmanager_source_unit"
}

stage_target_networkmanager_dispatcher_activation_if_available() {
  if ! command -v target_systemd_unit_path >__INSTALLER_PATH_DIR_DEV__/null 2>&1 ||
     ! command -v stage_target_systemd_unit_alias_to_path >__INSTALLER_PATH_DIR_DEV__/null 2>&1 ||
     ! command -v stage_target_asset >__INSTALLER_PATH_DIR_DEV__/null 2>&1; then
    installer_warn "systemd staging helpers are unavailable; NetworkManager dispatcher lifecycle was not staged"
    return 0
  fi

  stage_target_asset \
    "$(installer_repo_file_value hooks/target/etc/systemd/common/system/networking.service.d/20-resolved-shutdown-order.conf)" \
    __INSTALLER_PATH_DIR_SYSTEMD_SYSTEM_NETWORKING_DROPIN__/20-resolved-shutdown-order.conf \
    0644

  networkmanager_unit_path=$(target_systemd_unit_path NetworkManager.service system 2>__INSTALLER_PATH_DIR_DEV__/null || true)
  dispatcher_unit_path=$(target_systemd_unit_path NetworkManager-dispatcher.service system 2>__INSTALLER_PATH_DIR_DEV__/null || true)
  if [ -z "$networkmanager_unit_path" ] || [ -z "$dispatcher_unit_path" ]; then
    return 0
  fi

  dispatcher_dbus_service=__INSTALLER_PATH_DIR_USR_SHARE__/dbus-1/system-services/org.freedesktop.nm_dispatcher.service
  target_dbus_service="${TARGET_ROOT}${dispatcher_dbus_service}"
  target_networkmanager_unit="${TARGET_ROOT}${networkmanager_unit_path}"
  target_dispatcher_unit="${TARGET_ROOT}${dispatcher_unit_path}"

  [ -x "${TARGET_ROOT}${DIR_USR_LIBEXEC}/nm-dispatcher" ] ||
    installer_fatal "NetworkManager dispatcher executable is missing from the target: ${DIR_USR_LIBEXEC}/nm-dispatcher"
  [ -r "$target_networkmanager_unit" ] ||
    installer_fatal "NetworkManager unit is missing from the target: ${networkmanager_unit_path}"
  grep -Fqx 'Type=dbus' "$target_networkmanager_unit" ||
    installer_fatal "NetworkManager unit must use Type=dbus: ${networkmanager_unit_path}"
  grep -Fqx 'BusName=org.freedesktop.NetworkManager' "$target_networkmanager_unit" ||
    installer_fatal "NetworkManager unit must own org.freedesktop.NetworkManager: ${networkmanager_unit_path}"
  [ -r "$target_dbus_service" ] ||
    installer_fatal "NetworkManager dispatcher D-Bus service is missing from the target: ${dispatcher_dbus_service}"
  grep -Fqx 'Name=org.freedesktop.nm_dispatcher' "$target_dbus_service" ||
    installer_fatal "NetworkManager dispatcher D-Bus service has an unexpected bus name: ${dispatcher_dbus_service}"
  grep -Fqx 'SystemdService=dbus-org.freedesktop.nm-dispatcher.service' "$target_dbus_service" ||
    installer_fatal "NetworkManager dispatcher D-Bus service must request dbus-org.freedesktop.nm-dispatcher.service: ${dispatcher_dbus_service}"
  grep -Fqx 'Type=dbus' "$target_dispatcher_unit" ||
    installer_fatal "NetworkManager dispatcher unit must use Type=dbus: ${dispatcher_unit_path}"
  grep -Fqx 'BusName=org.freedesktop.nm_dispatcher' "$target_dispatcher_unit" ||
    installer_fatal "NetworkManager dispatcher unit must own org.freedesktop.nm_dispatcher: ${dispatcher_unit_path}"

  networkmanager_override_tmp=$(mktemp "${TMP_ENV_DIR:-/tmp}/NetworkManager.service.XXXXXX") ||
    installer_fatal "could not allocate temporary NetworkManager unit override"
  if render_target_networkmanager_unit_override \
    "$target_networkmanager_unit" >"$networkmanager_override_tmp"; then
    write_target_file __INSTALLER_PATH_DIR_ETC__/systemd/system/NetworkManager.service 0644 <"$networkmanager_override_tmp" || {
      rm -f -- "$networkmanager_override_tmp"
      installer_fatal "could not publish NetworkManager unit override: ${networkmanager_unit_path}"
      return 1
    }
    installer_info "removed NetworkManager Before=networking.service ordering from ${networkmanager_unit_path}"
  else
    networkmanager_render_status=$?
    case "$networkmanager_render_status" in
      3)
        installer_info "NetworkManager unit has no Before=networking.service ordering; full override is unnecessary: ${networkmanager_unit_path}"
        ;;
      *)
        rm -f -- "$networkmanager_override_tmp"
        installer_fatal "could not safely remove NetworkManager Before=networking.service ordering from ${networkmanager_unit_path}"
        ;;
    esac
  fi
  rm -f -- "$networkmanager_override_tmp"

  [ -z "${BOOTSTRAP_PREPARED_SOURCE_ROOT:-}" ] || installer_profile_batch_begin networkmanager-policy || return $?
  stage_target_asset \
    "$(installer_repo_file_value hooks/target/etc/systemd/common/system/NetworkManager.service.d/20-dispatcher.conf)" \
    __INSTALLER_PATH_DIR_SYSTEMD_SYSTEM_NETWORKMANAGER_DROPIN__/20-dispatcher.conf \
    0644
  stage_target_asset \
    "$(installer_repo_file_value hooks/target/etc/systemd/common/system/NetworkManager-dispatcher.service.d/20-persistent.conf)" \
    __INSTALLER_PATH_DIR_SYSTEMD_SYSTEM_NETWORKMANAGER_DISPATCHER_DROPIN__/20-persistent.conf \
    0644
  [ -z "${BOOTSTRAP_PREPARED_SOURCE_ROOT:-}" ] || installer_profile_batch_finish || return $?
  stage_target_systemd_unit_alias_to_path \
    dbus-org.freedesktop.nm-dispatcher.service \
    system \
    "$dispatcher_unit_path"
  installer_info "staged persistent NetworkManager dispatcher lifecycle unit=${dispatcher_unit_path} service=${dispatcher_dbus_service}"
}

remove_target_managed_network_handoff() {
  remove_target_asset "${FILE_MANAGED_NETWORK_INTERFACES:-__INSTALLER_PATH_DIR_ETC__/network/interfaces.d/50-network}"
  remove_target_asset "${FILE_MANAGED_NETWORK_DEFAULT:-__INSTALLER_PATH_DIR_ETC__/network/host.conf}"
  remove_target_asset "${FILE_MANAGED_NETWORK_HELPER:-__INSTALLER_PATH_DIR_USR_LOCAL__/libexec/network-run}"
  # Shared Perl modules were published by base-stage. This handoff owns the
  # configuration and entrypoint; disabling or refreshing it keeps the library.
  remove_target_asset "${FILE_MANAGED_NETWORK_SERVICE:-__INSTALLER_PATH_DIR_ETC__/systemd/system/network.service}"
  remove_target_asset "${FILE_NETWORKMANAGER_MANAGED_UNMANAGED_CONF:-__INSTALLER_PATH_DIR_ETC__/NetworkManager/conf.d/90-network-external.conf}"
  remove_target_asset __INSTALLER_PATH_DIR_ETC__/network/if-up.d/90-managed-wifi-preference
  remove_target_asset __INSTALLER_PATH_DIR_ETC__/network/if-post-down.d/90-managed-wifi-preference
  remove_target_asset __INSTALLER_PATH_DIR_ETC__/udev/rules.d/90-managed-wifi-preference.rules
  remove_target_asset __INSTALLER_PATH_DIR_ETC__/systemd/system/network-wifi-carrier@.service
  remove_target_asset __INSTALLER_PATH_DIR_ETC__/systemd/system/network-wifi-carrier.timer
  remove_target_asset __INSTALLER_PATH_DIR_ETC__/systemd/system/timers.target.wants/network-wifi-carrier.timer
  remove_target_asset "__INSTALLER_PATH_DIR_ETC__/systemd/system/sysinit.target.wants/network.service"
  remove_target_asset "__INSTALLER_PATH_DIR_ETC__/systemd/network/10-ethernet.link"
  remove_target_asset "__INSTALLER_PATH_DIR_ETC__/systemd/network/11-wifi.link"
}

managed_network_perl_modules() {
  cat <<'EOF'
ManagedNetwork/CLI.pm
ManagedNetwork/Config.pm
ManagedNetwork/Logger.pm
ManagedNetwork/Validator.pm
EOF
}

stage_target_managed_network_perl_modules() {
  managed_network_perl_modules |
    while IFS= read -r managed_network_module; do
      [ -n "$managed_network_module" ] || continue
      stage_target_asset \
        "$(installer_repo_asset_path DIR_TARGET_PERL_NETWORK "${managed_network_module}")" \
        "${DIR_PERL5_SITE_PERL}/network/${managed_network_module}" \
        0644
    done
}

install_target_managed_network_handoff() {
  : "${DIR_NETWORK:?DIR_NETWORK must be set}"
  : "${DIR_NETWORK_INTERFACES_D:?DIR_NETWORK_INTERFACES_D must be set}"
  : "${FILE_NETWORK_INTERFACES:?FILE_NETWORK_INTERFACES must be set}"
  : "${FILE_MANAGED_NETWORK_INTERFACES:?FILE_MANAGED_NETWORK_INTERFACES must be set}"
  : "${FILE_MANAGED_NETWORK_DEFAULT:?FILE_MANAGED_NETWORK_DEFAULT must be set}"
  : "${FILE_MANAGED_NETWORK_HELPER:?FILE_MANAGED_NETWORK_HELPER must be set}"
  : "${FILE_MANAGED_NETWORK_SERVICE:?FILE_MANAGED_NETWORK_SERVICE must be set}"
  : "${FILE_NETWORKMANAGER_MANAGED_UNMANAGED_CONF:?FILE_NETWORKMANAGER_MANAGED_UNMANAGED_CONF must be set}"

  stage_target_networkmanager_dispatcher_activation_if_available

  if ! target_managed_network_handoff_requested; then
    installer_info "skipping target managed network handoff; selected networking is not managed by this helper"
    remove_target_managed_network_handoff
    return 0
  fi

  network_mode=$(target_managed_network_mode)
  link_types=$(target_managed_network_link_types)

  require_in_target "managed network handoff prerequisite verification"
  if ! test_in_target __INSTALLER_PATH_DIR_BIN__/sh -c 'command -v ifup >__INSTALLER_PATH_DIR_DEV__/null 2>&1'; then
    installer_fatal "ifupdown is required for target networking handoff, but ifup is missing in ${TARGET_ROOT}"
  fi
  if network_link_types_has "$link_types" wifi && ! test_in_target __INSTALLER_PATH_DIR_BIN__/sh -c 'command -v wpa_supplicant >__INSTALLER_PATH_DIR_DEV__/null 2>&1'; then
    installer_fatal "wpasupplicant is required for Wi-Fi target networking, but wpa_supplicant is missing in ${TARGET_ROOT}"
  fi

  install -d -m 0755 "${TARGET_ROOT}${DIR_NETWORK}" "${TARGET_ROOT}${DIR_NETWORK_INTERFACES_D}"
  remove_target_managed_network_handoff
  install -d -m 0755 "${TARGET_ROOT}${DIR_NETWORK}" "${TARGET_ROOT}${DIR_NETWORK_INTERFACES_D}"
  generate_target_managed_network_config "$network_mode" "$link_types"
  [ -z "${BOOTSTRAP_PREPARED_SOURCE_ROOT:-}" ] || installer_profile_batch_begin network-handoff-policy || return $?
  stage_target_managed_network_perl_modules
  stage_target_asset \
    "$(installer_repo_file_value hooks/target/usr/local/libexec/common/network-run)" \
    "${FILE_MANAGED_NETWORK_HELPER}" \
    0755
  stage_target_asset \
    "$(installer_repo_file_value hooks/target/etc/systemd/common/system/network.service)" \
    "${FILE_MANAGED_NETWORK_SERVICE}" \
    0644
  stage_target_asset \
    "$(installer_repo_file_value hooks/target/usr/local/libexec/common/network-ifup-hotplug)" \
    __INSTALLER_PATH_DIR_USR_LOCAL__/libexec/network-ifup-hotplug 0755
  stage_target_asset \
    "$(installer_repo_file_value hooks/target/etc/systemd/common/system/ifup@.service.d/40-device-lifecycle.conf)" \
    __INSTALLER_PATH_DIR_SYSTEMD_SYSTEM_IFUP_TEMPLATE_DROPIN__/40-device-lifecycle.conf 0644
  if network_link_types_has "$link_types" ethernet && network_link_types_has "$link_types" wifi; then
    stage_target_asset \
      "$(installer_repo_file_value hooks/target/etc/network/desktop/if-up.d/90-managed-wifi-preference)" \
      __INSTALLER_PATH_DIR_ETC__/network/if-up.d/90-managed-wifi-preference 0755
    stage_target_asset \
      "$(installer_repo_file_value hooks/target/etc/network/desktop/if-post-down.d/90-managed-wifi-preference)" \
      __INSTALLER_PATH_DIR_ETC__/network/if-post-down.d/90-managed-wifi-preference 0755
    stage_target_asset \
      "$(installer_repo_file_value hooks/target/etc/systemd/common/system/network-wifi-carrier@.service)" \
      __INSTALLER_PATH_DIR_ETC__/systemd/system/network-wifi-carrier@.service 0644
    # Reconciliation is event-driven. A periodic timer caused needless
    # start/finish churn while Ethernet remained healthy and also made every
    # transient veth event look like a reason to revisit Wi-Fi policy.
    remove_target_asset __INSTALLER_PATH_DIR_ETC__/systemd/system/network-wifi-carrier.timer
    remove_target_asset __INSTALLER_PATH_DIR_ETC__/systemd/system/timers.target.wants/network-wifi-carrier.timer
    render_target_asset_with_placeholder_map \
      "$(installer_repo_file_value hooks/target/etc/udev/rules.d/90-managed-wifi-preference.rules.tmpl)" \
      __INSTALLER_PATH_DIR_ETC__/udev/rules.d/90-managed-wifi-preference.rules 0644 \
      managed_network_wifi_udev_placeholder_map
  fi
  [ -z "${BOOTSTRAP_PREPARED_SOURCE_ROOT:-}" ] || installer_profile_batch_finish || return $?
  stage_target_systemd_unit_enabled network.service system
  enable_target_networking_service_if_available
  installer_append_log_category late target_customization info network \
    "staged managed network handoff mode=${network_mode} link_types=${link_types} ipv6=${MANAGED_NETWORK_IPV6_CIDR:-none} helper=${FILE_MANAGED_NETWORK_HELPER} service=${FILE_MANAGED_NETWORK_SERVICE}" || true
}
