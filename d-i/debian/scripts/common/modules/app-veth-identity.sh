#!/bin/sh
# Shared installer-only network identity and rendering inputs.
# Values cross into awk through stdin as data; no eval or environment dump.

# Runtime selector shared by installer staging and native network initialization.
# Empty, mixed-case, and otherwise unknown values fail closed.
installer_runtime_proxy_server_driver() {
  case "${RUNTIME_PROXY_SERVER:-}" in
    hev) printf '%s\n' 'hev-socks5-server' ;;
    3proxy) printf '%s\n' '3proxy' ;;
    *) return 1 ;;
  esac
}

qbittorrent_peer_port_placeholder_map() (
  printf '%s\n' "${LABWC_QBITTORRENT_PORT:-50309}" | LC_ALL=C awk '
    function fail() { failed = 1; print "fatal: LABWC_QBITTORRENT_PORT requires one decimal port or Ethernet,Wi-Fi ports in 1024..65535" > "/dev/stderr"; exit 1 }
    {
      if (NR != 1 || length($0) > 11) fail()
      count = split($0, ports, /,/)
      if (count < 1 || count > 2) fail()
      for (i = 1; i <= count; i++)
        if (ports[i] !~ /^[1-9][0-9]*$/ || length(ports[i]) > 5 || ports[i]+0 < 1024 || ports[i]+0 > 65535) fail()
      if (count == 2 && ports[1] == ports[2]) fail()
      print "LABWC_QBITTORRENT_ETHERNET_PORT=" ports[1]
      print "LABWC_QBITTORRENT_WIFI_PORT=" (count == 2 ? ports[2] : ports[1])
    }
  '
)

proxy3_placeholder_map() (
  printf '%s=%s\n' \
    PROXY3_PORTS_ALLOW_WEB_BROWSER "${PROXY3_PORTS_ALLOW_WEB_BROWSER:-443,5380,8443,53443}" \
    PROXY3_PORTS_ALLOW_QBITTORRENT "${PROXY3_PORTS_ALLOW_QBITTORRENT:-443}" \
    PROXY3_PORT_LISTEN_WEB_BROWSER "${PROXY3_PORT_LISTEN_WEB_BROWSER:-3128}" \
    PROXY3_PORT_LISTEN_QBITTORRENT "${PROXY3_PORT_LISTEN_QBITTORRENT:-3128}" \
    PROXY3_MAXCONN_WEB_BROWSER "${PROXY3_MAXCONN_WEB_BROWSER:-512}" \
    PROXY3_MAXCONN_QBITTORRENT "${PROXY3_MAXCONN_QBITTORRENT:-64}" \
    PROXY3_TIMEOUTS_WEB_BROWSER "${PROXY3_TIMEOUTS_WEB_BROWSER:-1 5 30 60 180 1800 15 60 15 5}" \
    PROXY3_TIMEOUTS_QBITTORRENT "${PROXY3_TIMEOUTS_QBITTORRENT:-1 5 15 30 15 1800 5 30 10 5}" |
  LC_ALL=C awk '
    function fail(key) { failed = 1; print "fatal: invalid " key " in 3proxy policy" > "/dev/stderr"; exit 1 }
    function uint(key, value, low, high) {
      if (value !~ /^[1-9][0-9]*$/ || length(value) > 5 || value + 0 < low || value + 0 > high) fail(key)
    }
    {
      equal = index($0, "="); key = substr($0, 1, equal - 1); value = substr($0, equal + 1)
      if (key in values) fail(key)
      if (key ~ /^PROXY3_PORTS_ALLOW_/) {
        count = split(value, ports, /,/)
        if (count < 1 || count > 32) fail(key)
        for (member in seen) delete seen[member]
        for (i = 1; i <= count; i++) {
          uint(key, ports[i], 1, 65535)
          # Plain HTTP remains forbidden independently in the broker firewall.
          if (ports[i] == 80 || ports[i] in seen) fail(key)
          seen[ports[i]] = 1
        }
      } else if (key ~ /^PROXY3_PORT_LISTEN_/) uint(key, value, 1024, 65535)
      else if (key ~ /^PROXY3_MAXCONN_/) uint(key, value, 1, 4096)
      else if (key ~ /^PROXY3_TIMEOUTS_/) {
        if (value !~ /^[0-9]+( [0-9]+)*$/ || split(value, times, / /) != 10) fail(key)
        for (i = 1; i <= 10; i++) uint(key, times[i], 1, 3600)
      } else fail(key)
      values[key] = value
      records++
    }
    END { if (!failed && records == 8) for (key in values) print key "=" values[key] }
  '
)

app_veth_identity_placeholder_map() (
  printf '%s=%s\n' \
    APP_VETH_IPV4_CIDR "${APP_VETH_IPV4_CIDR:-}" \
    APP_VETH_MAX_LEASES "${APP_VETH_MAX_LEASES:-}" \
    APP_VETH_HOST_INTERFACE_PREFIX "${APP_VETH_HOST_INTERFACE_PREFIX:-}" \
    APP_VETH_HOST_INTERFACE_SUFFIX "${APP_VETH_HOST_INTERFACE_SUFFIX:-}" \
    APP_VETH_PEER_INTERFACE_SUFFIX "${APP_VETH_PEER_INTERFACE_SUFFIX:-}" \
    APP_VETH_NAMESPACE_INTERFACE "${APP_VETH_NAMESPACE_INTERFACE:-}" \
    APP_VETH_DNS_ADDRESS "${APP_VETH_DNS_ADDRESS:-}" \
    APP_VETH_DNS_HOST_ADDRESS "${APP_VETH_DNS_HOST_ADDRESS:-}" \
    APP_VETH_DNS_HOST_PORT "${APP_VETH_DNS_HOST_PORT:-}" \
    APP_VETH_TLS_HOST_ADDRESS "${APP_VETH_TLS_HOST_ADDRESS:-}" \
    APP_VETH_TLS_HOST_PORT "${APP_VETH_TLS_HOST_PORT:-}" |
  LC_ALL=C awk '
    function fail(key) { failed = 1; print "fatal: invalid " key " in app-veth identity" > "/dev/stderr"; exit 1 }
    function integer(key, low, high, value) {
      value = values[key]
      if (value !~ /^(0|[1-9][0-9]*)$/ || length(value) > 5 || value + 0 < low || value + 0 > high) fail(key)
      return value + 0
    }
    function ipv4(key, value, parts, count, i, number) {
      value = values[key]; count = split(value, parts, /\./)
      if (count != 4) fail(key)
      for (i = 1; i <= 4; i++) {
        if (parts[i] !~ /^(0|[1-9][0-9]*)$/ || length(parts[i]) > 3 || parts[i] + 0 > 255) fail(key)
        number = number * 256 + parts[i]
      }
      return number
    }
    function private_ipv4(number, first, second) {
      first = int(number / 16777216); second = int(number / 65536) % 256
      return first == 10 || (first == 172 && second >= 16 && second <= 31) || (first == 192 && second == 168)
    }
    function name(key, value) {
      value = values[key]
      if (value !~ /^[a-z][a-z0-9]*$/ || length(value) > 15) fail(key)
      return value
    }
    function suffix(key, value) {
      value = values[key]
      if (value !~ /^-[a-z][a-z0-9]*$/ || length(value) > 10) fail(key)
      return value
    }
    function loopback(key, number) {
      number = ipv4(key)
      if (int(number / 16777216) != 127) fail(key)
      return values[key]
    }
    {
      position = index($0, "="); key = substr($0, 1, position - 1)
      if (!position || key !~ /^[A-Z][A-Z0-9_]+$/ || key in values || length($0) > 1024) fail(key)
      values[key] = substr($0, position + 1)
    }
    END {
      if (failed) exit 1
      if (NR != 11) fail("managed network seed fields")
      cidr = values["APP_VETH_IPV4_CIDR"]
      if (split(cidr, parts, /\//) != 2 || parts[2] !~ /^(1[6-9]|2[0-9]|30)$/) fail("APP_VETH_IPV4_CIDR")
      values["pool_address"] = parts[1]; base = ipv4("pool_address")
      # busybox-udeb omits AWK math support (including exponentiation).
      # Prefix validation above bounds this to at most 16 integer doublings.
      size = 1
      for (bit = parts[2] + 0; bit < 32; bit++) size *= 2
      if (!private_ipv4(base) || base % size) fail("APP_VETH_IPV4_CIDR")
      leases = integer("APP_VETH_MAX_LEASES", 1, 128)
      if (leases * 4 > size) fail("APP_VETH_MAX_LEASES")
      prefix = name("APP_VETH_HOST_INTERFACE_PREFIX")
      host_suffix = suffix("APP_VETH_HOST_INTERFACE_SUFFIX")
      peer_suffix = suffix("APP_VETH_PEER_INTERFACE_SUFFIX")
      guest = name("APP_VETH_NAMESPACE_INTERFACE")
      if (guest == "lo" || host_suffix == peer_suffix || length(prefix (leases - 1) host_suffix) > 15 || length(prefix (leases - 1) peer_suffix) > 15) fail("APP_VETH interface names")
      dns = ipv4("APP_VETH_DNS_ADDRESS")
      if (!private_ipv4(dns) || (dns >= base && dns < base + size)) fail("APP_VETH_DNS_ADDRESS")
      loopback("APP_VETH_DNS_HOST_ADDRESS"); loopback("APP_VETH_TLS_HOST_ADDRESS")
      integer("APP_VETH_DNS_HOST_PORT", 1024, 65535); integer("APP_VETH_TLS_HOST_PORT", 1024, 65535)
      if (values["APP_VETH_DNS_HOST_ADDRESS"] == values["APP_VETH_TLS_HOST_ADDRESS"] && values["APP_VETH_DNS_HOST_PORT"] == values["APP_VETH_TLS_HOST_PORT"]) fail("APP_VETH DNS listener collision")
      values["APP_VETH_UNMANAGED_MATCH"] = "match-device="
      host_interfaces = "["
      for (slot = 0; slot < leases; slot++) {
        values["APP_VETH_UNMANAGED_MATCH"] = values["APP_VETH_UNMANAGED_MATCH"] (slot ? ";" : "") "interface-name:=" prefix slot host_suffix ";interface-name:=" prefix slot peer_suffix
        host_interfaces = host_interfaces (slot ? "," : "") "\"" prefix slot host_suffix "\""
      }
      values["APP_VETH_HOST_INTERFACES"] = host_interfaces "]"
      for (key in values) if (key ~ /^APP_VETH_/) print key "=" values[key]
    }
  '
)

# Deterministic non-colliding loopback port for desktop standalone stubby.service.
# Avoids the broker's internal Stubby (APP_VETH_TLS_HOST_PORT), local dnsmasq
# cache (APP_VETH_DNS_HOST_PORT), and privacy dnsmasq (1054).
app_veth_host_stubby_port() (
  tls_port=${APP_VETH_TLS_HOST_PORT:-53054}
  dns_port=${APP_VETH_DNS_HOST_PORT:-53053}
  case "$tls_port" in ''|*[!0-9]*) exit 1 ;; esac
  case "$dns_port" in ''|*[!0-9]*) exit 1 ;; esac
  for candidate in 53055 53056 53057 53058; do
    if [ "$candidate" -ne "$tls_port" ] && [ "$candidate" -ne "$dns_port" ] && [ "$candidate" -ne 1054 ]; then
      printf '%s\n' "$candidate"
      exit 0
    fi
  done
  exit 1
)
