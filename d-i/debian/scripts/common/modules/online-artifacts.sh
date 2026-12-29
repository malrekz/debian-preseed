#!/bin/sh
# Lean online-only artifact helpers: SHA-256 validation, private target-side
# staging directories for Python/native installers, bounded target HTTPS key
# retrieval, and HEV release selection.

installer_digest_valid() {
  case "${1:-}" in
    *[!0-9a-f]*|'') return 1 ;;
  esac
  [ "${#1}" -eq 64 ]
}

installer_key_size_valid() (
  [ -f "$1" ] && [ ! -L "$1" ] && [ -r "$1" ] || exit 1
  size=$(wc -c <"$1" | tr -d '[:space:]') || exit 1
  case "$size" in ''|*[!0-9]*) exit 1 ;; esac
  [ "$size" -gt 0 ] && [ "$size" -le 32768 ]
)

installer_target_https_key() (
  umask 077
  url=$1
  destination=$2
  wall_timeout=$3
  read_timeout=$4
  target=${TARGET_ROOT:-/target}
  [ "$target" != / ] && installer_apt_safe_path "$target" || exit 1
  ca=$DIR_ETC/ssl/certs/ca-certificates.crt
  [ -s "$target$ca" ] && installer_apt_safe_path "$target$ca" || exit 1
  [ -x "$target$DIR_USR_BIN/python3" ] || exit 1
  temp=$(mktemp "$destination.XXXXXX") || exit 1
  trap 'rm -f "$temp"' 0
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM
  if installer_run_bounded "$wall_timeout" chroot "$target" \
      "$DIR_USR_BIN/python3" -I -B -c '
import http.client
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

MAX_BYTES = 32768

def verify_url(url):
    parsed = urllib.parse.urlsplit(url)
    if (parsed.scheme != "https" or not parsed.hostname
            or parsed.username is not None or parsed.password is not None
            or any(ord(char) < 33 or ord(char) == 127 for char in url)):
        raise ValueError("repository key requires credential-free HTTPS")
    return url

class HTTPSRedirect(urllib.request.HTTPRedirectHandler):
    max_redirections = 5
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        verify_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)

def build_handler(context, deadline, read_timeout):
    class BoundedHTTPSConnection(http.client.HTTPSConnection):
        def connect(self):
            remaining = deadline - time.monotonic()
            if remaining <= 0.1:
                raise TimeoutError("repository key HTTPS deadline expired")
            infos = socket.getaddrinfo(self.host, self.port, 0, socket.SOCK_STREAM)
            if not infos:
                raise OSError("repository key host resolution returned no addresses")
            last_error = None
            per_addr_cap = min(read_timeout, 4.0) if len(infos) > 1 else read_timeout
            for family, socktype, proto, _, sockaddr in infos:
                remaining = deadline - time.monotonic()
                if remaining <= 0.1:
                    break
                sock = None
                try:
                    sock = socket.socket(family, socktype, proto)
                    sock.settimeout(min(remaining, per_addr_cap))
                    sock.connect(sockaddr)
                    if self._tunnel_host:
                        self.sock = sock
                        self._tunnel()
                    wrapped = self._context.wrap_socket(sock, server_hostname=self.host)
                    rem_read = deadline - time.monotonic()
                    if rem_read <= 0.1:
                        wrapped.close()
                        raise TimeoutError("repository key HTTPS deadline expired")
                    wrapped.settimeout(min(read_timeout, rem_read))
                    self.sock = wrapped
                    return
                except OSError as error:
                    last_error = error
                    if sock is not None:
                        try:
                            sock.close()
                        except OSError:
                            pass
            raise last_error or TimeoutError("repository key HTTPS connect failed")

    class BoundedHTTPSHandler(urllib.request.HTTPSHandler):
        def https_open(self, req):
            return self.do_open(BoundedHTTPSConnection, req, context=context)

    return BoundedHTTPSHandler(context=context)

try:
    url, ca, read_timeout_s, wall_timeout_s = sys.argv[1:]
    read_timeout = max(1.0, float(int(read_timeout_s)))
    wall_timeout = max(read_timeout, float(int(wall_timeout_s)))
    deadline = time.monotonic() + max(1.0, wall_timeout - 2.0)
    context = ssl.create_default_context(cafile=ca)
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        build_handler(context, deadline, read_timeout), HTTPSRedirect())
    request = urllib.request.Request(verify_url(url),
                                     headers={"User-Agent": "debian-preseed/apt-key"})
    last_error = None
    key = None
    for attempt in range(2):
        remaining = deadline - time.monotonic()
        if remaining <= 0.25:
            break
        try:
            with opener.open(request, timeout=min(read_timeout, remaining)) as response:
                verify_url(response.geturl())
                if response.status != 200:
                    raise ValueError("unexpected repository key HTTP status")
                key = response.read(MAX_BYTES + 1)
            break
        except urllib.error.HTTPError as error:
            if 400 <= error.code < 500:
                raise
            last_error = error
        except (OSError, http.client.HTTPException, urllib.error.URLError) as error:
            last_error = error
        if attempt == 0 and deadline - time.monotonic() >= 2.0:
            time.sleep(0.25)
    if key is None:
        raise last_error or TimeoutError("repository key HTTPS acquisition timed out")
    if not 0 < len(key) <= MAX_BYTES:
        raise ValueError("invalid repository key size")
    sys.stdout.buffer.write(key)
except (OSError, ValueError, http.client.HTTPException) as error:
    print("repository key HTTPS acquisition failed: " + type(error).__name__,
          file=sys.stderr)
    sys.exit(1)
' "$url" "$ca" "$read_timeout" "$wall_timeout" >"$temp"; then
    installer_key_size_valid "$temp" || exit 1
    mv -f "$temp" "$destination"
  else
    exit "$?"
  fi
)

installer_artifact_stage_candidate() (
  umask 077
  destination=$1
  digest=$2
  maximum=$3
  installer_digest_valid "$digest" || exit 1
  [ -f "$destination" ] && [ ! -L "$destination" ] && [ -r "$destination" ] || exit 1
  size=$(wc -c <"$destination" | tr -d '[:space:]') || exit 1
  case "$size" in ''|*[!0-9]*) exit 1 ;; esac
  [ "$size" -gt 0 ] && [ "$size" -le "$maximum" ] || exit 1
  actual=$(sha256sum "$destination" 2>/dev/null | awk '{print $1}') || exit 1
  [ "$actual" = "$digest" ]
)

installer_hev_source_select() {
  case "$1" in
    tproxy)
      hev_source_build=${HEV_TPROXY_SOURCE_BUILD:-}
      hev_version=${HEV_TPROXY_VERSION:-}
      hev_binary_url=${HEV_TPROXY_URL:-}
      hev_binary_digest=${HEV_TPROXY_SHA256:-}
      hev_source_url=${HEV_TPROXY_SOURCE_URL:-}
      hev_source_digest=${HEV_TPROXY_SOURCE_SHA256:-}
      ;;
    tunnel)
      hev_source_build=${HEV_TUNNEL_SOURCE_BUILD:-}
      hev_version=${HEV_TUNNEL_VERSION:-}
      hev_binary_url=${HEV_TUNNEL_URL:-}
      hev_binary_digest=${HEV_TUNNEL_SHA256:-}
      hev_source_url=${HEV_TUNNEL_SOURCE_URL:-}
      hev_source_digest=${HEV_TUNNEL_SOURCE_SHA256:-}
      ;;
    server)
      hev_source_build=${HEV_SERVER_SOURCE_BUILD:-}
      hev_version=${HEV_SERVER_VERSION:-}
      hev_binary_url=${HEV_SERVER_URL:-}
      hev_binary_digest=${HEV_SERVER_SHA256:-}
      hev_source_url=${HEV_SERVER_SOURCE_URL:-}
      hev_source_digest=${HEV_SERVER_SOURCE_SHA256:-}
      ;;
    *) return 1 ;;
  esac
  case "$hev_source_build" in
    0) hev_url=$hev_binary_url; hev_digest=$hev_binary_digest ;;
    1) hev_url=$hev_source_url; hev_digest=$hev_source_digest ;;
    *) return 1 ;;
  esac
  [ "${#hev_version}" -le 24 ] &&
    printf '%s\n' "$hev_version" | LC_ALL=C grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' &&
    installer_digest_valid "$hev_digest" || return 1
  case "$hev_url" in
    https://*/*) ;;
    *) return 1 ;;
  esac
  case "$hev_url" in
    *..*|*[!A-Za-z0-9._:/+-]*) return 1 ;;
  esac
  hev_name="hev-socks5-$1"
  case "$hev_source_build" in
    0)
      [ "$hev_url" = "https://github.com/heiher/$hev_name/releases/download/$hev_version/$hev_name-linux-x86_64" ] || return 1
      ;;
    1)
      [ "$hev_url" = "https://github.com/heiher/$hev_name/releases/download/$hev_version/$hev_name-$hev_version.tar.xz" ] || return 1
      ;;
  esac
  hev_archive_max=16777216
  hev_extracted_max=67108864
}
